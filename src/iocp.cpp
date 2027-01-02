/*
 * I/O completion ports and asynchronous I/O on pipes, sockets and character devices.
 *
 * A port is a packet queue with a stack of waiting threads: a post hands its packet to the most
 * recent waiter (LIFO, as Windows) and wakes it through its wake word, the futex alertable waits
 * sleep on, so an APC ends an alertable GetQueuedCompletionStatusEx. Native threads (the
 * child-process monitor, async I/O workers) post without touching a TEB.
 *
 * Overlapped I/O:
 *   - seekable files complete at once (pread/pwrite) and still queue a packet, as on Windows,
 *     unless FILE_SKIP_COMPLETION_PORT_ON_SUCCESS is set
 *   - pipes, sockets and devices of handles opened with FILE_FLAG_OVERLAPPED complete at once when
 *     data (or buffer space) is ready; otherwise the call returns ERROR_IO_PENDING and a worker
 *     thread waits for readiness (poll on the fd and a per-operation cancel eventfd), transfers,
 *     and completes the OVERLAPPED: Internal/InternalHigh, its event, the port
 *   - CancelIo/CancelIoEx end pending operations with STATUS_CANCELLED
 *   - CloseHandle of an object's last handle (tt_object.handles) cancels its pending operations
 *     as well; the last close of a port wakes its waiters with ERROR_ABANDONED_WAIT_0
 *
 * A port is also a waitable object, as on Windows: WaitForSingleObject/WaitForMultipleObjects on it return
 * while packets are queued (the wait takes none; programs then dequeue with a zero timeout, as DirectStorage's
 * worker does). tt_object.u.iocp.queued mirrors the queue length for sync.cpp's waits (bug: a port was always
 * signaled, so such a worker spun at 100% CPU).
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/retire_drain.h"
#include "util/retire_obj.h"
#include "util/handle_rights.h"
#include "util/sa_copy.h"
#include "util/wine_frame.h"
#include "nt_internal.h"
#include "frame_trace.h"
#include "nt_due.h"
#include "nt_io.h"
#include "iocp_post.h"
#include "async_behind.h"
#include "util/byte_lock.h"
#include "util/code_ptr.h"
#include "util/count_lock.h"
#include "util/open_eintr.h"
#include "console_session.h"
#include "nt_hook_call.h"
#include "hid.h"
#include "util/sig_entry.h"
#include "util/known_wait.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/plain_lock.h"
#include "util/try_alloc.h"
#include "util/apc_due.h"
#include "util/sleep_flag.h"
#include "util/apc_hold.h"
#include "util/guest_copy.h"
#include "util/poll_eintr.h"
#include "util/keep_errno.h"
#include "util/muldiv64.h"
#include "util/io_threads.h"
#include "stack_room.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include "util/io_closed.h"
#include "util/wow64_out.h"
#include <time.h>
#include <unistd.h>
#include <vector>
#include <unordered_map>
#include <new>

extern bool tt_vm_cow_materialize(void *addr, size_t len);   /* kernel32_vm.cpp */
extern __thread uint32_t tt_stops;   /* sync.cpp: incremented whenever a thread is suspended */

#define TT_NOSP __attribute__((no_stack_protector))
#define TT_AI inline __attribute__((always_inline))
extern WINAPI tt_object *tt_handle_get_ms(HANDLE h, int type, DWORD *access_out);
extern WINAPI void tt_object_destroy_ms(tt_object *o);
extern WINAPI bool tt_handle_iocp_empty_ms(HANDLE h, DWORD need_right, uint32_t slow_mask, uint64_t *id_out);
extern WINAPI NTSTATUS tt_wcp_associate_ms(tt_object *wcp_obj, tt_object *iocp_obj, tt_object *target_obj,
                                           ULONG_PTR key, void *apc, NTSTATUS status, ULONG_PTR info, bool *already_signaled);
extern WINAPI NTSTATUS tt_wcp_cancel_ms(tt_object *wcp_obj, bool remove_signaled);
static TT_AI void iocp_oref_drop(tt_object *o)
{
    if (o && __atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0) tt_object_destroy_ms(o);
}

typedef struct { ULONG_PTR Internal, InternalHigh; union { struct { DWORD Offset, OffsetHigh; }; void *Pointer; }; HANDLE hEvent; } OVERLAPPED_;
constexpr DWORD ST_PENDING = 0x103, ST_CANCELLED = 0xC0000120, ST_PIPE_BROKEN = 0xC000014B, ST_END_OF_FILE = 0xC0000011,
                ST_BUFFER_OVERFLOW = 0x80000005, ST_PIPE_CLOSING = 0xC00000B1;

/* Sharded waiter count for OVERLAPPED::Internal futex sleeps (Dekker-paired with SEQ_CST store of Internal):
 * eliminates unconditional FUTEX_WAKE(INT_MAX) on every completed overlapped I/O when nobody is sleeping in
 * GetOverlappedResultEx / WSAGetOverlappedResult / NtReadFile / NtWriteFile. */
struct alignas(64) ov_wait_bucket { uint32_t waiters; };
static ov_wait_bucket ov_wait_buckets[64];
static inline uint32_t *ov_wait_slot(const void *ov)
{
    uintptr_t h = (uintptr_t)ov >> 5;
    h ^= h >> 6;
    return &ov_wait_buckets[h & 63].waiters;
}
static inline void ov_wake_if_needed(OVERLAPPED_ *ov)
{
    if (__atomic_load_n(ov_wait_slot(ov), __ATOMIC_SEQ_CST)) {
        tt::KeepErrno ke;
        syscall(SYS_futex, (uint32_t *)&ov->Internal, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL, NULL, 0);
    }
}
void tt_ov_wake_if_needed(void *ovp) { ov_wake_if_needed((OVERLAPPED_ *)ovp); }

static void ov_wait_slot_undo(void *p)
{
    if (p) __atomic_sub_fetch((uint32_t *)p, 1, __ATOMIC_RELAXED);
}
/* Fault-safe acquire load of ov->Internal (low 32-bit NTSTATUS) against concurrent unmap/PAGE_NOACCESS. */
static inline bool ov_peek_internal_pending(const OVERLAPPED_ *ov)
{
    uint32_t v = 0;
    if (!tt_peek_u32((const uint32_t *)&ov->Internal, &v)) return false;
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    return v == ST_PENDING;
}
/* file.cpp (NtReadFile/NtWriteFile) & ws2_32_sock.cpp (WSAGetOverlappedResult):
 * wait on an OVERLAPPED participating in the ov_wait_buckets Dekker protocol */
void tt_ov_wait_sync(void *ovp)
{
    OVERLAPPED_ *ov = (OVERLAPPED_ *)ovp;
    if (!ov_peek_internal_pending(ov)) return;
    uint32_t *slot = ov_wait_slot(ov);
    tt::UnwindUndo slot_undo(nullptr, ov_wait_slot_undo, /*at_end=*/true);
    tt_nosuspend_enter();
    __atomic_add_fetch(slot, 1, __ATOMIC_SEQ_CST);
    slot_undo.held(slot);
    tt_nosuspend_leave();
    {
        tt::KeepErrno ke;
        while (ov_peek_internal_pending(ov))
            tt_wait_syscall(SYS_futex, (uint32_t *)&ov->Internal, FUTEX_WAIT_PRIVATE, ST_PENDING, NULL, NULL, 0);
    }
    tt_nosuspend_enter();
    slot_undo.end();
    __atomic_sub_fetch(slot, 1, __ATOMIC_RELAXED);
    tt_nosuspend_leave();
}
/* WSAGetOverlappedResult told to wait: Windows waits for the OVERLAPPED's event when it has one, not for the status,
 * so a program that signals the event itself gets its answer while the status still says pending (bug: only the
 * status was waited for, such a call never returned). False: no event, the caller waits for the status.
 * With a completion routine hEvent is the program's own value and nothing signals it: a real event handle there
 * is waited for all the same, as on Windows. */
/* the event of an OVERLAPPED as a handle: bit 0 means "no completion packet" and is not part of it (the one
 * place for GetOverlappedResult and WSAGetOverlappedResult) */
static inline HANDLE ov_event(const OVERLAPPED_ *ov) { return (HANDLE)((ULONG_PTR)ov->hEvent & ~(ULONG_PTR)1); }
/* Cold-path grace wait when an OVERLAPPED event/handle wait succeeded while ov->Internal is still
 * STATUS_PENDING: hooks (e.g. Denuvo) can SetEvent(h) before storing ov->Internal = 0 on their worker
 * thread. Waiting up to min(ms, 10 ms) lets the worker finish writing ov->Internal before the caller
 * reuses ov, while preserving Win11/Wine conformance when ov->Internal stays pending. */
static __attribute__((noinline, cold)) bool ov_wait_pending_grace(OVERLAPPED_ *ov, DWORD ms)
{
    tt::KeepErrno ke;
    if (!ov_peek_internal_pending(ov)) return true;
    for (int i = 0; i < 64; i++) {
        __builtin_ia32_pause();
        if (!ov_peek_internal_pending(ov)) return true;
    }
    if (!ms) return false;
    for (int i = 0; i < 4; i++) {
        sched_yield();
        if (!ov_peek_internal_pending(ov)) return true;
    }
    uint64_t cap_ms = (ms == 0xFFFFFFFF || ms > 10) ? 10 : ms;
    uint64_t end = tt_monotonic_100ns() + cap_ms * 10000ULL;
    while (ov_peek_internal_pending(ov)) {
        uint64_t now = tt_monotonic_100ns();
        if (now >= end) return false;
        uint64_t rem_ns = (end - now) * 100ULL;
        struct timespec ts = { 0, (long)(rem_ns < 50000ULL ? rem_ns : 50000ULL) };
        nanosleep(&ts, NULL);
    }
    return true;
}
bool tt_ov_wait_event(void *ovp)
{
    OVERLAPPED_ *ov = (OVERLAPPED_ *)ovp;
    void *hevp = nullptr;
    if (!tt_peek_ptr(&ov->hEvent, &hevp)) return false;
    HANDLE ev = (HANDLE)((uintptr_t)hevp & ~(uintptr_t)1);
    if (!ev || !tt::handle(ev, TT_OBJ_EVENT)) return false;
    if (tt_wait_single(ev, 0xFFFFFFFF, false) == WAIT_OBJECT_0 &&
        ov_peek_internal_pending(ov))
        ov_wait_pending_grace(ov, 0xFFFFFFFF);
    return true;
}

/* Cached fd kind in o->u.file.waits bits 5..6 (bits 0..1: sync_waits, bit 2: NO_NOWAIT, bits 3..4: seekable, bit 7: O_NONBLOCK kept). */
enum { FD_KIND_SHIFT = 5, FD_KIND_MASK = 3u << FD_KIND_SHIFT,
       FD_KIND_SOCK = 1u << FD_KIND_SHIFT, FD_KIND_OTHER = 2u << FD_KIND_SHIFT,
       FD_NONBLOCK_SET = 0x80u };
constexpr uint8_t TT_PORT_ELSEWHERE = 0x80u;   /* bit 7: spawn.cpp: another process has, or had, a handle to the file object too */
constexpr uint8_t TT_PORT_IO_SHARED_CLOSE = 0x40u;   /* bit 6: last handle in this process closed while another process holds a pipe dup */
static inline bool fd_is_socket(tt_object *o, int fd)
{
    if (o->type == TT_OBJ_SOCKET) return true;
    if (o->type != TT_OBJ_FILE) return false;
    uint8_t k = __atomic_load_n(&o->u.file.waits, __ATOMIC_RELAXED) & FD_KIND_MASK;
    if (__builtin_expect(!k, 0)) {
        int type; socklen_t tl = sizeof type;
        k = !getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) ? FD_KIND_SOCK : FD_KIND_OTHER;
        __atomic_or_fetch(&o->u.file.waits, k, __ATOMIC_RELAXED);
    }
    return k == FD_KIND_SOCK;
}

extern int wait_spin;   /* sync.cpp */
extern WINAPI void tt_count_lock_acquire_slow(uint32_t *l, int max_spin);   /* sync.cpp */
namespace {
struct packet { ULONG_PTR key; void *ov; DWORD status; uint32_t wcp_pid; ULONG_PTR bytes; uint64_t wcp_tag; void *deferred_iosb; };
/* A thread blocked on a port: an entry on the port's waiter stack (on its own stack). A post hands
 * the packet to the most recent waiter (Windows releases port waiters LIFO) and bumps that thread's
 * wake word, the one alertable waits sleep on, so an APC queued to it (tt_queue_apc bumps the same
 * word) ends the wait as well. */
enum { W_WAITING, W_PACKET, W_ABANDONED, W_GONE, W_CANCELLED };
struct port;
struct shared_port;
/* outer, p: it is one of the thread's wait blocks (tt_thread::wait_q, low bits 2; sync.cpp): whoever ends the thread, or takes it
 * out of the wait, finds it there (tt_iocp_wait_cancel) */
struct waiter { tt_thread *t; packet pk; uint32_t state; waiter *next; const uint32_t *cancel_flag; void *outer; port *p; uint8_t looking; };
static_assert(alignof(waiter) >= 4);
struct iocp_member {
    port *p = nullptr;
    tt_thread *t = nullptr;
    pid_t tid = 0;
    uint32_t *wait_mark = nullptr;
    uint8_t parked = 0;
    iocp_member *prev = nullptr, *next = nullptr;
};
static uint64_t g_port_id_seq = 0;
static __thread uint64_t tls_iocp_id = 0;
static pthread_mutex_t g_lim_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<tt_thread *, iocp_member *> g_lim_members;
static uint32_t g_lim_count = 0;
static __thread iocp_member *tls_lim_member = nullptr;
enum : uint8_t { PF_SINK = 1, PF_LIMITED = 2 };
struct alignas(64) port {
    uint32_t lock = 0;                   /* bit 0 = locked, bits 1..31 = sleeper count (Waiter-Count futex lock) */
    alignas(64) uint64_t id = __atomic_add_fetch(&g_port_id_seq, 1, __ATOMIC_RELAXED);
    packet *ring = nullptr; uint32_t cap = 0, head = 0, count = 0;
    uint32_t pub_sig = 0;                /* last value published to obj->u.iocp.queued (avoids redundant cross-core writes) */
    uint32_t announced = 0;              /* packets on their way whose result the program may have seen (iocp_post.h) */
    waiter *waiters = nullptr;           /* most recent first */
    uint8_t closed = 0;                  /* PORT_ENDED: its last handle was closed, waiters return ERROR_ABANDONED_WAIT_0; PORT_SHARED: look at sh */
    uint8_t fast_flags = 0;              /* PF_SINK | PF_LIMITED: single-byte fast-path check in post/get */
    uint8_t look_full = 0;               /* SCALE-5: cached result of last /proc look (valid for 50 us) */
    uint32_t limit = 0;                  /* SCALE-5: NumberOfConcurrentThreads when PF_LIMITED */
    uint32_t unparked = 0;               /* H8LP-2: exact count of unparked members under p->lock */
    uint64_t look_ns = 0;                /* SCALE-5: CLOCK_MONOTONIC ns of last /proc look */
    uint64_t take_seq = 0;               /* SCALE-5: bumped on every limited-port packet take (closes off-lock /proc TOCTOU) */
    iocp_member *members = nullptr;      /* SCALE-5: threads associated with this limited port (g_lim_lock + p->lock) */
    tt_object *obj = nullptr;            /* the port object (u.iocp.queued mirrors signaled state) */
    tt_iocp_sink_fn sink = nullptr;      /* a thread pool's port: packets go to it, not to the queue */
    tt_iocp_unbind_fn unbind = nullptr;  /* (a thread pool's port, always) a bound file was destroyed */
    shared_port *sh = nullptr;           /* another process has a handle too; then obj is NULL */
    port *retired_next = nullptr;        /* g_iocp_retire_lock: intrusive retired-ref list */
    tt_object *retired_obj = nullptr;    /* g_iocp_retire_lock: owning tt_object* (avoids p->sh/p->obj race with port_share) */
    uint32_t retired_refs = 0;           /* g_iocp_retire_lock: deferred tt_object refs to drop off-tt_nosuspend */
    uint32_t wait_q_pins = 0;            /* atomic count of live waiter nodes on thread wait_q pointing at this port */
    uint32_t psn_dirty = 0;              /* H45-PRF-01: atomic count of SN_LEVEL|SN_PERSISTENT sockets pending pre-dequeue re-eval */
    uint32_t psn_queued = 0;             /* H45-PRF-01: atomic count of SN_LEVEL|SN_PERSISTENT sockets currently queued on this port */
    ~port() { free(ring); }
};
static pthread_mutex_t g_iocp_retire_lock = PTHREAD_MUTEX_INITIALIZER;
static port *g_retired_ports = nullptr;
static void *g_retired_pks = nullptr;
static uint32_t g_iocp_retired_pending = 0;
enum : uint8_t { PORT_ENDED = 1, PORT_SHARED = 2 };
constexpr uint32_t ANN_WAIT = 0x80000000u;   /* bit 31 of port::announced: waiter sleeping in ms_announced_wait */
static inline bool announced_has(const port *p) { return (__atomic_load_n(&p->announced, __ATOMIC_ACQUIRE) & ~ANN_WAIT) != 0u; }
WINAPI TT_NOSP __attribute__((noinline, cold)) int ms_futex_wake(uint32_t *a, int n);
static void announced_wake_sysv(port *p)
{
    __atomic_and_fetch(&p->announced, ~ANN_WAIT, __ATOMIC_ACQ_REL);
    syscall(SYS_futex, &p->announced, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
}
WINAPI TT_NOSP __attribute__((noinline, cold)) void ms_announced_wake(port *p)
{
    __atomic_and_fetch(&p->announced, ~ANN_WAIT, __ATOMIC_ACQ_REL);
    ms_futex_wake(&p->announced, INT_MAX);
}
TT_AI port *port_of(tt_object *o) { return o && o->type == TT_OBJ_IOCP ? (port *)o->u.iocp.port : NULL; }
static void port_bind_obj(tt_object *o, port *p)
{
    p->obj = o;
    o->u.iocp.port = p;
    o->u.iocp.port_id_lo = (uint32_t)p->id;
    o->u.iocp.port_id_hi = (uint32_t)(p->id >> 32);
}
static WINAPI __attribute__((noinline, cold)) void iocp_drain_retired(void);
static void iocp_drain_retired_hook(void) { iocp_drain_retired(); }
TT_RETIRE_DRAIN_HOOK(g_iocp_drain_hook, iocp_drain_retired_hook)
static void iocp_retire_obj(void *vp)
{
    tt_object *o = (tt_object *)vp;
    if (!o) return;
    port *p = port_of(o);
    if (!p) return;
    {
        tt::PlainLock lk(g_iocp_retire_lock);
        p->retired_obj = o;
        if (p->retired_refs++ == 0) {
            p->retired_next = g_retired_ports;
            g_retired_ports = p;
        }
        __atomic_store_n(&g_iocp_retired_pending, 1u, __ATOMIC_SEQ_CST);
    }
    tt_retire_drain_mark(&g_iocp_drain_hook);
}
static inline void iocp_wait_q_unpin(port *p)
{
    if (__atomic_sub_fetch(&p->wait_q_pins, 1u, __ATOMIC_SEQ_CST) == 0 &&
        __atomic_load_n(&g_iocp_retired_pending, __ATOMIC_SEQ_CST) != 0)
        tt_retire_drain_mark(&g_iocp_drain_hook);
}
static void iocp_retire_pk(void *vp)
{
    if (!vp) return;
    void *head = __atomic_load_n(&g_retired_pks, __ATOMIC_RELAXED);
    do {
        *(void **)vp = head;
    } while (!__atomic_compare_exchange_n(&g_retired_pks, &head, vp, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_iocp_drain_hook);
}
static TT_AI void iocp_maybe_drain(void)
{
    if (__builtin_expect(__atomic_load_n(&g_iocp_retired_pending, __ATOMIC_ACQUIRE) != 0 ||
                         __atomic_load_n(&g_retired_pks, __ATOMIC_ACQUIRE) != nullptr, 0))
        iocp_drain_retired();
}
WINAPI __attribute__((noinline, cold)) DWORD status_to_error(DWORD st)
{
    return tt_ntstatus_to_dos_error((NTSTATUS)st);
}
WINAPI __attribute__((noinline, cold)) void ms_set_last_nt_error(DWORD st)
{
    tt_set_last_nt_error((NTSTATUS)st);
}
static constexpr uint64_t IOCP_INF = UINT64_MAX;
static __attribute__((noinline, cold)) int futex_wait_abs_sysv(uint32_t *a, uint32_t v, const struct timespec *abs)
{
    tt::KeepErrno ke;
    long r = tt_wait_syscall(SYS_futex, a, FUTEX_WAIT_BITSET_PRIVATE, v, abs, NULL, FUTEX_BITSET_MATCH_ANY);
    return r < 0 ? -errno : 0;
}
#if defined(__x86_64__)
extern "C" WINAPI __attribute__((visibility("hidden"))) long tt_host_syscall6_ms(long nr, long a1, long a2, long a3, long a4, long a5, long a6);
static WINAPI __attribute__((noinline, cold)) int ms_futex_wake_trace(uint32_t *a, int n) { tt::KeepErrno ke; return tt_futex_wake(a, n); }
#endif
WINAPI TT_NOSP __attribute__((noinline, cold)) int ms_futex_wake(uint32_t *a, int n)
{
#if defined(__x86_64__)
    if (__builtin_expect(tt_wake_syscall == syscall, 1)) {
        long r = tt_host_syscall6_ms(SYS_futex, (long)(uintptr_t)a, FUTEX_WAKE_PRIVATE, (long)n, 0, 0, 0);
        return (unsigned long)r >= (unsigned long)-4095L ? -1 : (int)r;
    }
    return ms_futex_wake_trace(a, n);
#else
    tt::KeepErrno ke;
    return tt_futex_wake(a, n);
#endif
}
WINAPI __attribute__((noinline, cold)) void ms_nosuspend_slow(void) { tt_nosuspend_leave_slow(); }
static void clock_mono_sysv(struct timespec *ts) { tt::KeepErrno ke; clock_gettime(CLOCK_MONOTONIC, ts); }
extern "C" WINAPI uint64_t tt_qpc_fast_100ns(void);   /* kernel32.cpp: leaf invariant-TSC QPC (0 XMM spills) */
static void iocp_deadline_init_sysv(struct timespec *deadline, uint64_t *qpc_target, bool *have_qpc, uint64_t timeout_100ns)
{
    uint64_t q0 = tt_qpc_fast_100ns();
    *qpc_target = q0 + timeout_100ns;
    *have_qpc = *qpc_target >= q0;
    uint32_t rem;
    uint64_t sec = tt_div64_32(timeout_100ns, 10000000u, &rem);
    if (sec > 86400ull) { sec = 86400ull; rem = 0; }   /* 1 day cap: safe on 32-bit time_t */
    clock_mono_sysv(deadline);
    deadline->tv_sec += (time_t)sec;
    deadline->tv_nsec += (long)rem * 100L;
    if (deadline->tv_nsec >= 1000000000L) { deadline->tv_sec++; deadline->tv_nsec -= 1000000000L; }
}
/* Absorb tiny (<= 25 us) CLOCK_MONOTONIC vs disciplined-TSC negative-slew shortfalls via a brief pause
 * spin instead of paying a second kernel futex sleep; re-arm the absolute deadline for larger remainders. */
static bool iocp_rearm_qpc_sysv(struct timespec *deadline, uint64_t qpc_target, const uint32_t *watch_word, uint32_t watch_val, const uint32_t *cancel_flag)
{
    uint64_t qnow = tt_qpc_fast_100ns();
    if (qnow >= qpc_target) return true;
    if (qpc_target - qnow <= 250u) {
        for (;;) {
            if ((watch_word && __atomic_load_n(watch_word, __ATOMIC_ACQUIRE) != watch_val) ||
                (cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE)))
                return false;
            qnow = tt_qpc_fast_100ns();
            if (qnow >= qpc_target) return true;
            __builtin_ia32_pause();
        }
    }
    uint64_t rem_100ns = qpc_target - qnow;
    uint32_t rem;
    uint64_t sec = tt_div64_32(rem_100ns, 10000000u, &rem);
    if (sec > 86400ull) { sec = 86400ull; rem = 0; }
    clock_mono_sysv(deadline);
    deadline->tv_sec += (time_t)sec;
    deadline->tv_nsec += (long)rem * 100L;
    if (deadline->tv_nsec >= 1000000000L) { deadline->tv_sec++; deadline->tv_nsec -= 1000000000L; }
    return false;
}
static void obj_wake_port_sysv(tt_object *o) { tt_obj_lock(o); tt_obj_wake_locked(o); tt_obj_unlock(o); }
WINAPI __attribute__((noinline, cold)) void ms_obj_wake_port(tt_object *o) { obj_wake_port_sysv(o); }
static __attribute__((noinline, cold)) void thread_unref_zero_sysv(tt_thread *t) { __atomic_add_fetch(&t->refs, 1, __ATOMIC_RELAXED); tt_thread_unref(t); }
WINAPI __attribute__((noinline, cold)) void ms_thread_unref_zero(tt_thread *t) { thread_unref_zero_sysv(t); }
static __attribute__((noinline, cold)) void write_deferred_iosb_sysv(void *iosb, DWORD status, ULONG_PTR bytes)
{
    char *io = (char *)iosb;
    if (tt_poke((ULONG_PTR *)(io + sizeof(void *)), bytes)) tt_poke<true>((DWORD *)io, status);
    tt_ov_wake_if_needed(iosb);
}
WINAPI __attribute__((noinline, cold)) void ms_write_deferred_iosb(void *iosb, DWORD status, ULONG_PTR bytes) { write_deferred_iosb_sysv(iosb, status, bytes); }
TT_AI void iocp_thread_ref(tt_thread *t) { __atomic_add_fetch(&t->refs, 1, __ATOMIC_RELAXED); }
template <bool ms_fast = true>
TT_AI void iocp_thread_unref(tt_thread *t)
{
    if (__builtin_expect(__atomic_sub_fetch(&t->refs, 1, __ATOMIC_ACQ_REL) == 0, 0)) {
        if constexpr (ms_fast) ms_thread_unref_zero(t);
        else thread_unref_zero_sysv(t);
    }
}
WINAPI __attribute__((noinline, cold)) void port_lock_slow(port *p)
{
    tt_count_lock_acquire_slow(&p->lock, 160);
}
/* (a no-suspend region, titania.h: a thread stopped or terminated with the port's lock blocked the port) */
TT_AI void port_lock(port *p) { tt_nosuspend_enter(); uint32_t z = 0; if (__builtin_expect(!__atomic_compare_exchange_n(&p->lock, &z, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 0)) port_lock_slow(p); }
TT_AI void port_release(port *p) { if (__builtin_expect(__atomic_sub_fetch(&p->lock, 1u, __ATOMIC_RELEASE) != 0, 0)) ms_futex_wake(&p->lock, 1); }   /* (the region goes on) */
template <bool ms_fast = true>
TT_AI void port_region_leave(void)
{
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(--tt_nosuspend == 0, 1)) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0)) {
            if constexpr (ms_fast) ms_nosuspend_slow();
            else tt_nosuspend_leave_slow();
        }
    }
}
template <bool ms_fast = true>
TT_AI void port_unlock(port *p) { port_release(p); port_region_leave<ms_fast>(); }
/* lock held; false: no memory for a bigger ring (Windows: the post fails with STATUS_INSUFFICIENT_RESOURCES) */
static __attribute__((noinline, cold)) bool ring_grow_sysv(port *p)
{
    uint32_t nc = p->cap ? p->cap * 2 : 64;
    size_t len;
    if (nc <= p->cap || __builtin_mul_overflow((size_t)nc, sizeof(packet), &len)) return false;
    packet *n = (packet *)malloc(len);
    if (!n) return false;
    for (uint32_t i = 0; i < p->count; i++) n[i] = p->ring[(p->head + i) & (p->cap - 1)];
    free(p->ring);
    p->ring = n; p->cap = nc; p->head = 0;
    return true;
}
WINAPI __attribute__((noinline, cold)) bool ring_grow(port *p) { return ring_grow_sysv(p); }
/* front: before the queued ones (it was posted before them) */
template <bool front = false, bool ms_fast = true>
TT_AI bool ring_push(port *p, const packet &pk)
{
    if (__builtin_expect(p->count == p->cap, 0)) {
        if constexpr (ms_fast) { if (!ring_grow(p)) return false; }
        else { if (!ring_grow_sysv(p)) return false; }
    }
    uint32_t c = p->count;
    if constexpr (front) p->head = (p->head - 1) & (p->cap - 1);
    p->ring[(p->head + (front ? 0 : c)) & (p->cap - 1)] = pk;
    __atomic_store_n(&p->count, c + 1, __ATOMIC_RELEASE);
    return true;
}
TT_AI size_t ring_take(port *p, packet *out, size_t max)
{
    size_t n = 0;
    uint32_t c = p->count;
    for (; n < max && c; n++, c--) { out[n] = p->ring[p->head]; p->head = (p->head + 1) & (p->cap - 1); }
    if (n) __atomic_store_n(&p->count, c, __ATOMIC_RELEASE);
    return n;
}
/* lock held: publish non-empty/closed state to waits on the port object only on transitions */
constexpr uint32_t PORT_CLOSED_BIT = TT_IOCP_CLOSED_BIT;
TT_AI void publish_count(port *p)
{
    uint32_t sig = (p->count != 0 ? 1u : 0u) | (uint32_t)p->closed << 31;   /* (PORT_SHARED falls out) */
    static_assert(PORT_CLOSED_BIT == (uint32_t)PORT_ENDED << 31);
    if (__builtin_expect(sig != p->pub_sig, 0)) {
        p->pub_sig = sig;
        /* Dekker pair with sync.cpp entry_link/obj_signaled. An exchange: gcc -march=i686 makes a SEQ_CST store mov + mfence,
         * several times an xchg, twice per post/get pair */
        if (p->obj) (void)__atomic_exchange_n(&p->obj->u.iocp.queued, sig, __ATOMIC_SEQ_CST);
    }
}
static __attribute__((noinline, cold)) void wake_sleeper_sysv(tt_thread *t)
{
    tt_test_io_pause_if_on(12);
    tt_futex_wake(&t->wake_seq, 1);
}
static WINAPI __attribute__((noinline, cold)) void ms_test_io_pause(int when)
{
    tt_test_io_pause_slow(when);
}
WINAPI TT_NOSP __attribute__((noinline, cold)) void ms_wake_sleeper(tt_thread *t)
{
    if (__builtin_expect(tt_test_io_pauses_on, 0)) ms_test_io_pause(12);
    ms_futex_wake(&t->wake_seq, 1);
}
/* the waiting thread's wake word (the wake_sleeping protocol of sync.cpp: no syscall while it is awake) */
template <bool ms_fast = true>
TT_AI void wake_thread(tt_thread *t)
{
    __atomic_add_fetch(&t->wake_seq, 1, __ATOMIC_SEQ_CST);
    if (__builtin_expect(__atomic_load_n(&t->wake_sleeping, __ATOMIC_SEQ_CST) != 0, 0)) {
        if constexpr (ms_fast) ms_wake_sleeper(t);
        else wake_sleeper_sysv(t);
    }
}
/* lock held: take w off the stack (false: a post or the close already did) */
TT_AI bool unlink_waiter(port *p, waiter *w)
{
    for (waiter **pp = &p->waiters; *pp; pp = &(*pp)->next)
        if (*pp == w) { *pp = w->next; return true; }
    return false;
}
/* lock held: skip suspended waiters (RUN22 FP 6 / POR2-Q1 / SUSW-2) */
TT_AI bool waiter_suspended(const waiter *w) { return (__atomic_load_n(&w->t->susp_in, __ATOMIC_ACQUIRE) & 3u) == 1u; }
/* lock held: newest non-suspended waiter, unlinked, with packet handed over; nullptr if none */
TT_AI tt_thread *hand_over_first(port *p, const packet &pk)
{
    for (waiter **pp = &p->waiters; *pp; pp = &(*pp)->next) {
        waiter *w = *pp;
        if (__builtin_expect(waiter_suspended(w), 0)) continue;
        *pp = w->next;
        tt_thread *t = w->t;   /* w lives on the waiter's stack: gone once it sees the state */
        iocp_thread_ref(t);    /* pin t across unlock + wake_thread so reap_threads cannot free t first */
        w->pk = pk;
        __atomic_store_n(&w->state, (uint32_t)W_PACKET, __ATOMIC_RELEASE);
        return t;
    }
    return nullptr;
}
static uint32_t iocp_ncpus(void)
{
    static const uint32_t n = [] { long c = sysconf(_SC_NPROCESSORS_ONLN); return c > 0 ? (uint32_t)c : 1u; }();
    return n;
}
static void port_init_limit(port *p, DWORD threads)
{
    uint32_t n = iocp_ncpus();
    if (threads > 0 && (threads < n || threads == 1)) {
        p->limit = threads;
        p->fast_flags |= PF_LIMITED;
        if (p->obj) __atomic_or_fetch(&p->obj->u.iocp.slow_flags, TT_IOCP_SLOW_LIMITED, __ATOMIC_RELEASE);
    }
}
static uint64_t mono_ns(void)
{
    tt::KeepErrno ke;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
static bool tid_is_running(pid_t tid)
{
    tt::KeepErrno ke;
    if (tid <= 0) return false;
    char path[48], buf[256];
    snprintf(path, sizeof path, "/proc/self/task/%d/stat", (int)tid);
    int fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n;
    do n = read(fd, buf, sizeof buf - 1); while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    const char *rp = strrchr(buf, ')');
    return rp && rp[1] == ' ' && rp[2] == 'R';
}
/* lock held: newest non-suspended waiter to wake on a limited port (only_idle: skip already-looking waiters) */
static tt_thread *lim_pick_wake_locked(port *p, bool only_idle)
{
    for (waiter *w = p->waiters; w; w = w->next) {
        if (waiter_suspended(w)) continue;
        if (only_idle && w->looking) continue;
        w->looking = 1;
        tt_thread *t = w->t;
        iocp_thread_ref(t);
        return t;
    }
    return nullptr;
}
/* lock held: at least one non-suspended waiter is queued on p */
static bool has_runnable_waiter(const port *p)
{
    for (waiter *w = p->waiters; w; w = w->next)
        if (!waiter_suspended(w)) return true;
    return false;
}
/* lock held (after leaving was unlinked, or leaving == nullptr to ensure a looker exists): if packets wait
 * on a limited port and no other non-suspended waiter is looking, hand the looking role to an idle waiter. */
static WINAPI __attribute__((noinline)) tt_thread *lim_handoff_looker_locked(port *p, const waiter *leaving)
{
    if ((leaving && !leaving->looking) || p->count == 0 || !p->waiters || !(p->fast_flags & PF_LIMITED) || (p->closed & PORT_SHARED))
        return nullptr;
    for (waiter *w = p->waiters; w; w = w->next)
        if (w->looking && !waiter_suspended(w)) return nullptr;
    return lim_pick_wake_locked(p, true);
}
/* g_lim_lock held: unlink m from its old limited port and wake a waiter there if packets wait */
static void member_leave_locked(iocp_member *m)
{
    port *old = m->p;
    if (!old) return;
    tt_thread *wt = nullptr;
    port_lock(old);
    if (m->p == old) {
        if (m->prev) m->prev->next = m->next; else old->members = m->next;
        if (m->next) m->next->prev = m->prev;
        m->prev = m->next = nullptr;
        if (!m->parked && old->unparked) old->unparked--;
        __atomic_store_n(&m->p, (port *)nullptr, __ATOMIC_RELEASE);
        __atomic_store_n(&m->parked, (uint8_t)0, __ATOMIC_RELEASE);
        old->look_ns = 0;
        if (old->count != 0) wt = lim_pick_wake_locked(old, false);
    }
    port_release(old);
    if (wt) { wake_thread<false>(wt); iocp_thread_unref<false>(wt); }
    port_region_leave<false>();
}
/* off port_lock: leave any previous limited port (DI-3), and attach to p if p is limited */
WINAPI __attribute__((noinline, cold)) void ms_lim_enter(port *p, tt_thread *me)
{
    iocp_member *m = tls_lim_member;
    if (m && __atomic_load_n(&m->p, __ATOMIC_ACQUIRE) == p) return;
    bool need_lim = (p->fast_flags & PF_LIMITED) != 0 && !(p->closed & PORT_SHARED);
    if (!m && !need_lim) return;
    tt::SysvScopedLock l(g_lim_lock);
    if (m && m->p != p) member_leave_locked(m);
    if (!need_lim) return;
    if (!m) {
        m = new (std::nothrow) iocp_member();
        if (!m) return;
        if (!g_lim_members.count(me) && !tt::try_hash_insert_probe(g_lim_members)) {
            delete m;
            return;
        }
        m->t = me;
        m->tid = __atomic_load_n(&me->tid, __ATOMIC_ACQUIRE);
        if (!m->tid) { tt::KeepErrno ke; m->tid = (pid_t)syscall(SYS_gettid); }
        m->wait_mark = tt_wait_mark(me);
        iocp_thread_ref(me);
        g_lim_members[me] = m;
        __atomic_add_fetch(&g_lim_count, 1u, __ATOMIC_RELEASE);
        tls_lim_member = m;
    }
    port_lock(p);
    if (!(p->closed & PORT_ENDED)) {
        m->parked = 1;
        m->prev = nullptr;
        m->next = p->members;
        if (p->members) p->members->prev = m;
        p->members = m;
        __atomic_store_n(&m->p, p, __ATOMIC_RELEASE);
    }
    port_unlock<false>(p);
}
static void lim_port_detach_all(port *p)
{
    if (!(p->fast_flags & PF_LIMITED)) return;
    tt::SysvScopedLock l(g_lim_lock);
    port_lock(p);
    for (iocp_member *m = p->members, *nx; m; m = nx) {
        nx = m->next;
        m->prev = m->next = nullptr;
        __atomic_store_n(&m->p, (port *)nullptr, __ATOMIC_RELEASE);
        __atomic_store_n(&m->parked, (uint8_t)0, __ATOMIC_RELEASE);
    }
    p->members = nullptr;
    p->unparked = 0;
    port_unlock<false>(p);
}
static void lim_thread_exit(tt_thread *t)
{
    iocp_member *m = nullptr;
    {
        tt::SysvScopedLock l(g_lim_lock);
        auto it = g_lim_members.find(t);
        if (it == g_lim_members.end()) return;
        m = it->second;
        member_leave_locked(m);
        g_lim_members.erase(it);
        __atomic_sub_fetch(&g_lim_count, 1u, __ATOMIC_RELEASE);
    }
    iocp_thread_unref<false>(m->t);
    delete m;
}
/* p->lock held (may briefly release and re-acquire p->lock!): slow path when unparked >= limit */
static __attribute__((noinline, cold)) bool port_is_full_slow_sysv(port *p, tt_thread *me)
{
    uint64_t now = mono_ns();
    if (p->look_ns && now >= p->look_ns && now - p->look_ns < 50000ull) return p->look_full != 0;
    pid_t stack_tids[64];
    std::vector<pid_t> more_tids;
    size_t ntids = 0;
    for (iocp_member *m = p->members; m; m = m->next) {
        if (m->t == me || __atomic_load_n(&m->parked, __ATOMIC_ACQUIRE)) continue;
        if ((__atomic_load_n(&m->t->susp_in, __ATOMIC_ACQUIRE) & 3u) == 1u) continue;
        if (m->wait_mark && __atomic_load_n(m->wait_mark, __ATOMIC_ACQUIRE) != 0) continue;
        if (ntids < 64) stack_tids[ntids++] = m->tid;
        else if (tt::try_vec_grow(more_tids, more_tids.size() + 1)) more_tids.push_back(m->tid);
    }
    if (ntids < p->limit && more_tids.empty()) {
        p->look_ns = now;
        p->look_full = 0;
        return false;
    }
    uint32_t lim = p->limit;
    uint64_t seq = p->take_seq;
    port_unlock<false>(p);
    uint32_t running = 0;
    for (size_t i = 0; i < ntids && running < lim; i++)
        if (tid_is_running(stack_tids[i])) running++;
    for (size_t i = 0; i < more_tids.size() && running < lim; i++)
        if (tid_is_running(more_tids[i])) running++;
    port_lock(p);
    uint64_t delta = p->take_seq - seq;
    p->look_ns = mono_ns();
    p->look_full = (running + delta >= lim) ? 1 : 0;
    return p->look_full != 0;
}
static WINAPI __attribute__((noinline, cold)) bool port_is_full_slow(port *p, tt_thread *me) { return port_is_full_slow_sysv(p, me); }
/* p->lock held (may briefly release and re-acquire p->lock!): true if >= p->limit OTHER members run right now */
template <bool ms_fast = true>
static inline __attribute__((always_inline)) bool port_is_full_locked(port *p, tt_thread *me)
{
    if (__builtin_expect(p->unparked < p->limit, 1)) {
        p->look_full = 0;
        return false;
    }
    if constexpr (ms_fast) return port_is_full_slow(p, me);
    else return port_is_full_slow_sysv(p, me);
}
/* A port that another process has a handle of (Windows 11 26100, q1440.procs.port.*: one port): its packets are in a pipe that
 * every such process holds open. The kernel keeps them in order and whole, whoever ends. Posts get here by `sink`, looks by
 * `closed`: a port that is not shared pays for neither. One thread per process gives the packets to the threads that wait; while
 * some wait, the process has byte 0 of the pipe locked, so that no other one takes what is theirs.
 * shortcut: a full pipe (32768 packets) leaves the rest in the poster's process (shared_port::more) until there is room; they end with it */
struct shared_port {
    int pipe, kick; tt_object *obj;
    port more;   /* its ring: what did not fit into the pipe, newer than what is there. p's own stays empty, so that a look asks here */
    bool parked, end, waiting, theirs;   /* parked: packets, but no waiter: the thread looks at `kick` only; theirs: they are for waiting threads of another process */
    int rounds;                          /* ... which have not taken them for so long (it may be stopped) */
};
static void iocp_retire_pks_push_list(void *list)
{
    if (!list) return;
    void *tail = list;
    while (*(void **)tail) tail = *(void **)tail;
    void *head = __atomic_load_n(&g_retired_pks, __ATOMIC_RELAXED);
    do {
        *(void **)tail = head;
    } while (!__atomic_compare_exchange_n(&g_retired_pks, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_iocp_drain_hook);
}
static WINAPI __attribute__((noinline, cold)) void iocp_drain_retired(void)
{
    if (tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb()) {
        tt_retire_drain_mark(&g_iocp_drain_hook);
        return;
    }
    {
        tt::UnwindUndo repush_pks((void *)nullptr, [](void *p) {
            if (p) iocp_retire_pks_push_list(p);
        }, /*at_end=*/true);
        void *pks = nullptr;
        {
            tt::NoStop ns;
            pks = __atomic_exchange_n(&g_retired_pks, (void *)nullptr, __ATOMIC_ACQ_REL);
            repush_pks.held(pks);
        }
        while (pks) {
            void *next = *(void **)pks;
            {
                tt::NoStop ns;
                repush_pks.held(next);
                *(void **)pks = nullptr;
            }
            free(pks);
            pks = next;
        }
        repush_pks.end();
    }
    if (!__atomic_load_n(&g_iocp_retired_pending, __ATOMIC_ACQUIRE)) return;
    tt::UnwindUndo repush_mark((void *)1, [](void *p) {
        if (p && __atomic_load_n(&g_iocp_retired_pending, __ATOMIC_ACQUIRE))
            tt_retire_drain_mark(&g_iocp_drain_hook);
    }, /*at_end=*/true);
    for (;;) {
        tt_object *o = nullptr;
        uint32_t n = 0;
        bool more = false;
        {
            tt::SysvScopedLock lk(g_iocp_retire_lock);
            port **pp = &g_retired_ports;
            while (*pp) {
                port *p = *pp;
                if (__atomic_load_n(&p->wait_q_pins, __ATOMIC_ACQUIRE) != 0) {
                    pp = &p->retired_next;
                    continue;
                }
                *pp = p->retired_next;
                p->retired_next = nullptr;
                n = p->retired_refs;
                p->retired_refs = 0;
                o = p->retired_obj;
                p->retired_obj = nullptr;
                if (o && n) {
                    if (n > 1) __atomic_sub_fetch(&o->refs, (int)(n - 1), __ATOMIC_ACQ_REL);
                    break;
                }
                o = nullptr;
                n = 0;
            }
            more = (g_retired_ports != nullptr);
            __atomic_store_n(&g_iocp_retired_pending, more ? 1u : 0u, __ATOMIC_SEQ_CST);
        }
        if (!o) {
            if (more) tt_retire_drain_mark(&g_iocp_drain_hook);
            break;
        }
        tt_object_release(o);
        if (!more) break;
    }
    repush_mark.end();
}
struct wire { uint64_t key, ov, bytes, wcp_tag; uint32_t status, wcp_pid, pad[6]; };
static_assert(sizeof(wire) == 64 && PIPE_BUF % sizeof(wire) == 0, "one layout for 32- and 64-bit processes, written whole");
bool pipe_put(const port *p, const packet &pk)
{
    tt::KeepErrno ke;
    const wire w = { pk.key, (uintptr_t)pk.ov, pk.bytes, pk.wcp_tag, pk.status, pk.wcp_pid, {} };
    ssize_t r;
    do { r = write(p->sh->pipe, &w, sizeof w); } while (r < 0 && errno == EINTR);
    return r == (ssize_t)sizeof w;
}
size_t pipe_take(const port *p, packet *out, size_t max)
{
    tt::KeepErrno ke;
    wire w[32];
    size_t n = 0;
    while (n < max) {
        ssize_t r;
        do { r = read(p->sh->pipe, w, std::min(max - n, std::size(w)) * sizeof *w); } while (r < 0 && errno == EINTR);
        if (r <= 0) break;
        for (size_t i = 0; i < (size_t)r / sizeof *w; i++)
            out[n++] = { (ULONG_PTR)w[i].key, (void *)(uintptr_t)w[i].ov, w[i].status, w[i].wcp_pid, (ULONG_PTR)w[i].bytes, w[i].wcp_tag, nullptr };
    }
    return n;
}
void port_kick(port *p)
{
    tt::KeepErrno ke;
    const uint64_t one = 1;
    p->sh->parked = false;
    ssize_t r;
    do { r = write(p->sh->kick, &one, sizeof one); } while (r < 0 && errno == EINTR);
    (void)r;
}
/* lock held */
bool pipe_some(const port *p) { tt::KeepErrno ke; return tt_poll_fd_eintr(p->sh->pipe, POLLIN, 0) > 0; }
bool others_wait(const port *p) { tt::KeepErrno ke; return tt_byte_held(p->sh->pipe, 0); }
void shared_waiting(port *p, bool on) { tt::KeepErrno ke; if (p->sh->waiting != on) { tt_byte_lock(p->sh->pipe, 0, on ? F_RDLCK : F_UNLCK); p->sh->waiting = on; } }
/* lock held: what is in p's own ring (from before it was shared, or of a post that began then) */
void ring_to_more(port *p)
{
    for (packet k; p->count && ring_push<false, false>(&p->sh->more, p->ring[p->head]);) {
        ring_take(p, &k, 1);
        if (k.deferred_iosb) write_deferred_iosb_sysv(k.deferred_iosb, k.status, k.bytes);   /* (nobody else can) */
    }
}
/* lock held: are there packets? The object is signaled then. *wake: with a reference, when threads wait for it */
bool shared_publish(port *p, tt_object **wake = nullptr)
{
    const bool in = pipe_some(p);
    if (!in) p->sh->rounds = 0;
    p->sh->theirs = in && p->sh->rounds < 200 && others_wait(p);
    const bool some = p->count || p->sh->more.count || (in && !p->sh->theirs);
    tt_object *o = p->sh->obj;
    (void)__atomic_exchange_n(&o->u.iocp.queued, (some ? 1u : 0u) | (uint32_t)p->closed << 31, __ATOMIC_SEQ_CST);
    if (some && wake && __atomic_load_n(&o->wait_head, __ATOMIC_SEQ_CST) && tt_object_try_ref(o)) *wake = o;
    return some;
}
void *port_pump(void *a)
{
    port *p = (port *)a;
    for (int early = 200;;) {   /* early: a post that began before the port was shared may still put its packet into the ring */
        packet pk;
        tt_thread *t = nullptr;
        tt_object *o = nullptr;
        port_lock(p);
        if (p->sh->end) break;
        port &m = p->sh->more;
        ring_to_more(p);
        while (m.count && pipe_put(p, m.ring[m.head])) ring_take(&m, &pk, 1);
        const bool runnable = has_runnable_waiter(p);
        if (runnable && pipe_take(p, &pk, 1)) {
            t = hand_over_first(p, pk);
            if (!t) ring_push<true, false>(&m, pk);
        }
        shared_waiting(p, runnable);
        const bool some = shared_publish(p, &o), theirs = p->sh->theirs && !runnable, more = runnable && (some || p->sh->theirs);
        p->sh->parked = some && !runnable;
        p->sh->rounds += theirs;
        pollfd x[2] = { { p->sh->kick, POLLIN, 0 }, { p->sh->pipe, (short)((p->sh->parked || theirs ? 0 : POLLIN) | (m.count ? POLLOUT : 0)), 0 } };
        port_release(p);
        if (t) { wake_thread<false>(t); iocp_thread_unref<false>(t); }
        port_region_leave<false>();
        if (o) { obj_wake_port_sysv(o); tt_object_release(o); }
        if (more) continue;
        uint64_t n;
        if (tt_poll_eintr(x, x[1].events ? 2 : 1, theirs ? 1 : early > 0 ? 10 : -1) > 0 && x[0].revents) {
            ssize_t r;
            do { r = read(x[0].fd, &n, sizeof n); } while (r < 0 && errno == EINTR);
            (void)r;
        }
        early -= early > 0;
    }
    port_unlock<false>(p);
    close(p->sh->pipe); close(p->sh->kick);
    delete p->sh; delete p;
    return nullptr;
}
/* lock held: a look at a shared port, of a thread that waits if there is nothing (wait). 0 for a port that is not shared */
WINAPI __attribute__((noinline, cold)) size_t ms_shared_take(port *p, packet *out, size_t max, bool wait)
{
    tt::KeepErrno ke;
    if (!p->sh) return 0;
    /* Windows gives a packet to a waiting thread as it is posted, never to one that looks later (at most 50 ms: it may be stopped) */
    uint64_t wait_us = 0, step_us = 50;
    while (wait_us < 50000 && (has_runnable_waiter(p) || others_wait(p)) && pipe_some(p)) {
        port_unlock<false>(p);
        usleep((useconds_t)step_us);
        wait_us += step_us;
        if (step_us < 500) step_us *= 2;
        port_lock(p);
    }
    size_t n = pipe_take(p, out, max);
    n += ring_take(&p->sh->more, out + n, max - n);
    if (!n && wait) shared_waiting(p, true);
    if ((!shared_publish(p) || (!n && wait)) && p->sh->parked) port_kick(p);
    return n;
}
/* a post to a port with a sink: a thread pool's, or a shared one */
static __attribute__((noinline, cold)) int call_sink_sysv(port *p, ULONG_PTR key, void *ov, DWORD status, ULONG_PTR bytes, uint64_t wcp_tag, void *deferred_iosb, bool announced)
{
    if (!__atomic_load_n(&p->sh, __ATOMIC_ACQUIRE)) { p->sink(key, ov, status, bytes); return 0; }
    tt::KeepErrno ke;
    if (deferred_iosb) write_deferred_iosb_sysv(deferred_iosb, status, bytes);   /* (nobody else can) */
    const packet pk = { key, ov, status, wcp_tag ? (uint32_t)tt_self_pid() : 0u, bytes, wcp_tag, nullptr };
    tt_object *wake = nullptr;
    port_lock(p);
    bool ok = !p->sh->more.count && pipe_put(p, pk);
    if (!ok && (ok = ring_push<false, false>(&p->sh->more, pk))) port_kick(p);
    shared_publish(p, &wake);
    if (announced && (__atomic_fetch_sub(&p->announced, 1u, __ATOMIC_ACQ_REL) & ANN_WAIT))
        announced_wake_sysv(p);
    port_unlock<false>(p);
    if (wake) { obj_wake_port_sysv(wake); tt_object_release(wake); }
    return ok ? 1 : -1;
}
void shared_sink(ULONG_PTR, void *, DWORD, ULONG_PTR) { }   /* (marks the port, ms_call_sink) */
/* makes the port a shared one, with the pipe of another process or a new one (-1); takes from. (Opened again: the lock is the open file's) */
bool port_share(port *p, int from)
{
    tt::KeepErrno ke;
    int e[2] = { from, -1 }; char path[40];
    if (from < 0 && pipe2(e, O_CLOEXEC)) return false;
    if (from < 0) fcntl(e[1], F_SETPIPE_SZ, 1 << 20);   /* (refused: it stays smaller) */
    snprintf(path, sizeof path, "/proc/self/fd/%d", e[0]);
    int pipe;
    do { pipe = open(path, O_RDWR | O_CLOEXEC | O_NONBLOCK); } while (pipe < 0 && errno == EINTR);
    close(e[0]); if (e[1] >= 0) close(e[1]);
    if (pipe < 0) return false;
    const int kick = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    shared_port *sh = kick >= 0 ? new (std::nothrow) shared_port{ pipe, kick, p->obj, {}, false, false, false, false, 0 } : nullptr;
    pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 128 << 10);
    port_lock(p);
    const bool was = p->sh, made = !was && sh && !pthread_create(&t, &at, port_pump, p);   /* (it waits for the lock) */
    if (made) {
        if (p->obj) __atomic_or_fetch(&p->obj->u.iocp.slow_flags, TT_IOCP_SLOW_SHARED, __ATOMIC_RELEASE);
        __atomic_store_n(&p->sh, sh, __ATOMIC_RELEASE);
        __atomic_store_n(&p->obj, (tt_object *)nullptr, __ATOMIC_RELEASE);
        shared_waiting(p, has_runnable_waiter(p));
        __atomic_or_fetch(&p->closed, PORT_SHARED, __ATOMIC_RELEASE);
        ring_to_more(p);
        __atomic_store_n(&p->sink, &shared_sink, __ATOMIC_SEQ_CST);
        __atomic_or_fetch(&p->fast_flags, PF_SINK, __ATOMIC_RELEASE);
    }
    port_unlock<false>(p);
    pthread_attr_destroy(&at);
    if (!made) { close(pipe); if (kick >= 0) close(kick); delete sh; }
    return made || was;
}
/* Spinning before sleeping, as wait_core does for kernel objects (sync.cpp): a packet that comes
 * within a few microseconds (ping-pong between threads, a busy server) costs no context switch.
 * Adaptive per thread, so idle IOCP workers do not burn CPU. */
__thread unsigned spin_misses, spin_skips;

enum { PR_OK, PR_TIMEOUT, PR_ABANDONED, PR_ALERTED };
/* A look at the port that found nothing while a packet was announced: the completer is a few instructions away, or lost
 * its processor there. self: the looking thread's own entry on the stack, if any (another thread's gets the packet).
 * true: look again; false: enough (1 s) */
static __attribute__((noinline, cold)) bool announced_wait_sysv(port *p, const waiter *self)
{
    tt::KeepErrno ke;
    for (unsigned round = 0; round < 64; round++) {
        if (!announced_has(p) || __atomic_load_n(&p->count, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&p->waiters, __ATOMIC_ACQUIRE) != self || (__atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) & PORT_ENDED)) return true;
        if (round < 32) for (int i = 0; i < 32; i++) __builtin_ia32_pause();
        else sched_yield();
    }
    const uint64_t deadline = mono_ns() + 1000000000ULL;   /* 1 s cap */
    for (;;) {
        uint32_t cur = __atomic_load_n(&p->announced, __ATOMIC_ACQUIRE);
        if (!(cur & ~ANN_WAIT) || __atomic_load_n(&p->count, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&p->waiters, __ATOMIC_ACQUIRE) != self || (__atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) & PORT_ENDED)) return true;
        uint64_t now = mono_ns();
        if (now >= deadline) return false;
        if (!(cur & ANN_WAIT)) {
            if (!__atomic_compare_exchange_n(&p->announced, &cur, cur | ANN_WAIT, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) continue;
            cur |= ANN_WAIT;
        }
        if (__atomic_load_n(&p->count, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&p->waiters, __ATOMIC_ACQUIRE) != self || (__atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) & PORT_ENDED)) return true;
        uint64_t rem = deadline - now;
        if (rem > 20000000ULL) rem = 20000000ULL;   /* 20 ms bounded slice in case waiters changed without announced_dec */
        struct timespec rel = { (time_t)(rem / 1000000000ULL), (long)(rem % 1000000000ULL) };
        syscall(SYS_futex, &p->announced, FUTEX_WAIT_PRIVATE, cur, &rel, NULL, 0);
    }
}
WINAPI __attribute__((noinline, cold)) bool ms_announced_wait(port *p, const waiter *self) { return announced_wait_sysv(p, self); }
/* Slow path of port_remove: entered with port_lock held and the ring empty; queues w, then drops the lock to sleep. */
WINAPI __attribute__((noinline)) int port_remove_wait(port *p, tt_thread *me, packet *out, size_t max, size_t *got, uint64_t timeout_100ns, bool alertable, const uint32_t *cancel_flag)
{
    waiter w;   /* (pk: written by the post that hands it over) */
    w.t = me; w.state = W_WAITING; w.next = p->waiters; w.cancel_flag = cancel_flag; w.outer = me->wait_q; w.p = p; w.looking = 0;
    p->waiters = &w;
    __atomic_add_fetch(&p->wait_q_pins, 1u, __ATOMIC_RELAXED);
    __atomic_store_n(&me->wait_q, (void *)((uintptr_t)&w | 2u), __ATOMIC_RELEASE);
    uint32_t stops = __atomic_load_n(&tt_stops, __ATOMIC_ACQUIRE);
    port_unlock<false>(p);

    struct timespec deadline = {};
    bool have_deadline = false;
    bool last_timed_out = false;
    uint64_t qpc_target = 0;
    bool have_qpc = false;
    bool spun = false;
    int r = PR_OK;
    for (;;) {
        uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&w.state, __ATOMIC_ACQUIRE) != W_WAITING) break;
        uint32_t now_stops = __atomic_load_n(&tt_stops, __ATOMIC_ACQUIRE);
        if (__builtin_expect(now_stops != stops, 0)) {
            stops = now_stops;
            if (__atomic_load_n(&p->count, __ATOMIC_ACQUIRE) != 0 ||
                (__atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) & PORT_SHARED) != 0) {
                port_lock(p);
                if (w.state == W_WAITING) {
                    if (p->count != 0 && unlink_waiter(p, &w)) {
                        w.state = W_GONE;
                        *got = ring_take(p, out, max);
                        publish_count(p);
                        __atomic_store_n(&me->wait_q, w.outer, __ATOMIC_RELEASE);
                        iocp_wait_q_unpin(p);
                        port_unlock<false>(p);
                        for (size_t i = 0; i < *got; i++)
                            if (__builtin_expect(out[i].deferred_iosb != nullptr, 0))
                                write_deferred_iosb_sysv(out[i].deferred_iosb, out[i].status, out[i].bytes);
                        return PR_OK;
                    }
                    if (p->sh) {
                        size_t n = pipe_take(p, out, max);
                        n += ring_take(&p->sh->more, out + n, max - n);
                        if (n && unlink_waiter(p, &w)) {
                            w.state = W_GONE;
                            *got = n;
                            shared_waiting(p, has_runnable_waiter(p));
                            if (!shared_publish(p) && p->sh->parked) port_kick(p);
                            __atomic_store_n(&me->wait_q, w.outer, __ATOMIC_RELEASE);
                            iocp_wait_q_unpin(p);
                            port_unlock<false>(p);
                            return PR_OK;
                        }
                        for (size_t i = n; i > 0; i--) ring_push<true, false>(&p->sh->more, out[i - 1]);
                        shared_waiting(p, true);
                        if (p->sh->parked) port_kick(p);
                    }
                }
                port_unlock<false>(p);
                if (__atomic_load_n(&w.state, __ATOMIC_ACQUIRE) != W_WAITING) break;
            }
        }
        bool cancelled = cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE);
        bool alerted = !cancelled && alertable && tt_apc_due(me);
        if (!cancelled && !alerted && !spun) {
            spun = true;
            int n = __atomic_load_n(&wait_spin, __ATOMIC_RELAXED);
            if (__builtin_expect(n < 0, 0)) n = tt_wait_spin_budget();
            if (n) {
                if (spin_misses >= 3) {
                    if (++spin_skips < 16) n = 0;
                    else { spin_skips = 0; n >>= 2; if (!n) n = 1; }
                } else if (spin_misses) {
                    spin_skips = 0;
                    n >>= spin_misses;
                    if (!n) n = 1;
                } else {
                    spin_skips = 0;
                }
            }
            if (n) {
                int i = 0;
                for (; i < n; i++) {
                    if (__atomic_load_n(&w.state, __ATOMIC_RELAXED) != W_WAITING || __atomic_load_n(&me->wake_seq, __ATOMIC_RELAXED) != seq) break;
                    __builtin_ia32_pause();
                }
                if (i < n) { if (spin_misses) spin_misses--; continue; }
                if (spin_misses < 3) spin_misses++;
            }
        }
        const struct timespec *pabs = NULL;
        bool expired = false;
        if (!cancelled && !alerted && timeout_100ns != IOCP_INF) {
            if (!have_deadline) {
                iocp_deadline_init_sysv(&deadline, &qpc_target, &have_qpc, timeout_100ns);
                have_deadline = true;
            } else {
                bool mono_expired = last_timed_out;
                last_timed_out = false;
                if (!mono_expired) {
                    struct timespec now; clock_mono_sysv(&now);
                    mono_expired = now.tv_sec > deadline.tv_sec || (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec);
                }
                if (mono_expired) {
                    if (have_qpc) {
                        uint64_t qnow = tt_qpc_fast_100ns();
                        if (__builtin_expect(qnow < qpc_target, 0))
                            expired = iocp_rearm_qpc_sysv(&deadline, qpc_target, &w.state, W_WAITING, cancel_flag);
                        else
                            expired = true;
                    } else {
                        expired = true;
                    }
                }
            }
            pabs = &deadline;
        }
        if (cancelled || alerted || expired) {
            port_lock(p);
            bool coming = !cancelled && !alerted && p->waiters == &w && announced_has(p);
            if (__builtin_expect(coming, 0)) {
                port_unlock<false>(p);
                if (announced_wait_sysv(p, &w)) continue;
                port_lock(p);
            }
            bool mine = __atomic_load_n(&w.state, __ATOMIC_RELAXED) == W_WAITING && unlink_waiter(p, &w);
            if (mine) w.state = W_GONE;
            port_unlock<false>(p);
            if (mine) { r = alerted ? PR_ALERTED : PR_TIMEOUT; break; }
            continue;   /* a packet (or close/cancel) came first */
        }
        __atomic_exchange_n(&me->wake_sleeping, 1, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&w.state, __ATOMIC_ACQUIRE) == W_WAITING &&
            __atomic_load_n(&tt_stops, __ATOMIC_ACQUIRE) == stops &&
            !(cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE)))
            last_timed_out = futex_wait_abs_sysv(&me->wake_seq, seq, pabs) == -ETIMEDOUT;
        __atomic_store_n(&me->wake_sleeping, 0, __ATOMIC_RELAXED);
    }
    uint32_t st = __atomic_load_n(&w.state, __ATOMIC_ACQUIRE);
    if (st == W_PACKET) out[0] = w.pk;
    tt_nosuspend_enter();
    __atomic_store_n(&me->wait_q, w.outer, __ATOMIC_RELEASE);   /* (after the copy: until here the packet goes back if the thread is ended) */
    iocp_wait_q_unpin(p);
    port_region_leave<false>();
    if (st == W_ABANDONED) return PR_ABANDONED;
    if (st == W_CANCELLED) return PR_TIMEOUT;
    if (st != W_PACKET) return r;
    *got = 1;
    if (max > 1) {   /* GetQueuedCompletionStatusEx: whatever else is queued */
        port_lock(p);
        *got += ring_take(p, out + 1, max - 1);
        publish_count(p);
        port_unlock<false>(p);
    }
    for (size_t i = 0; i < *got; i++)
        if (__builtin_expect(out[i].deferred_iosb != nullptr, 0))
            write_deferred_iosb_sysv(out[i].deferred_iosb, out[i].status, out[i].bytes);
    return PR_OK;
}
static inline __attribute__((always_inline)) void lim_restore_running_locked(port *p, iocp_member *m, bool was_running)
{
    if (was_running && m && m->p == p && !(p->closed & PORT_ENDED)) {
        if (m->parked) {
            __atomic_store_n(&m->parked, (uint8_t)0, __ATOMIC_RELEASE);
            p->unparked++;
        }
        if (!p->look_full && p->unparked >= p->limit) p->look_ns = 0;
        p->take_seq++;
    }
}
static void lim_restore_running_sysv(port *p, iocp_member *m, bool was_running)
{
    if (!was_running) return;
    port_lock(p);
    lim_restore_running_locked(p, m, was_running);
    port_unlock<false>(p);
}
static WINAPI __attribute__((noinline, cold)) void lim_restore_running(port *p, iocp_member *m, bool was_running)
{
    if (!was_running) return;
    port_lock(p);
    lim_restore_running_locked(p, m, was_running);
    port_unlock(p);
}
template <bool ms_fast = true>
static inline __attribute__((always_inline)) void lim_finish_take(port *p, iocp_member *m, packet *out, size_t max, size_t *got)
{
    *got = ring_take(p, out, max);
    publish_count(p);
    if (m && m->p == p) {
        if (m->parked) {
            __atomic_store_n(&m->parked, (uint8_t)0, __ATOMIC_RELEASE);
            p->unparked++;
        }
        if (!p->look_full && p->unparked >= p->limit) p->look_ns = 0;
        p->take_seq++;
    }
    tls_iocp_id = p->id;
    tt_thread *handoff = (p->count != 0 && p->waiters) ? lim_handoff_looker_locked(p, nullptr) : nullptr;
    if (__builtin_expect(handoff != nullptr, 0)) {
        port_release(p);
        wake_thread<ms_fast>(handoff);
        iocp_thread_unref<ms_fast>(handoff);
        port_region_leave<ms_fast>();
    } else {
        port_unlock<ms_fast>(p);
    }
    for (size_t i = 0; i < *got; i++)
        if (__builtin_expect(out[i].deferred_iosb != nullptr, 0)) {
            if constexpr (ms_fast) ms_write_deferred_iosb(out[i].deferred_iosb, out[i].status, out[i].bytes);
            else write_deferred_iosb_sysv(out[i].deferred_iosb, out[i].status, out[i].bytes);
        }
}
/* SCALE-5 blocking wait path for a limited port (entered with p->lock held, me parked) */
static WINAPI __attribute__((noinline, cold)) int port_remove_limited_wait(port *p, tt_thread *me, iocp_member *m, bool was_running, packet *out, size_t max, size_t *got, uint64_t timeout_100ns, bool alertable, const uint32_t *cancel_flag)
{
    waiter w;
    w.t = me; w.state = W_WAITING; w.next = p->waiters; w.cancel_flag = cancel_flag; w.outer = me->wait_q; w.p = p;
    w.looking = p->count != 0 ? 1 : 0;
    p->waiters = &w;
    __atomic_add_fetch(&p->wait_q_pins, 1u, __ATOMIC_RELAXED);
    __atomic_store_n(&me->wait_q, (void *)((uintptr_t)&w | 2u), __ATOMIC_RELEASE);
    uint32_t stops = __atomic_load_n(&tt_stops, __ATOMIC_ACQUIRE);
    port_unlock<false>(p);

    struct timespec deadline = {};
    bool have_deadline = false;
    bool last_timed_out = false;
    uint64_t qpc_target = 0;
    bool have_qpc = false;
    uint64_t look_start = w.looking ? mono_ns() : 0;
    int r = PR_OK;
    for (;;) {
        uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&w.state, __ATOMIC_ACQUIRE) != W_WAITING) break;
        bool cancelled = cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE);
        bool alerted = !cancelled && alertable && tt_apc_due(me);
        const struct timespec *pabs = NULL;
        bool expired = false;
        if (!cancelled && !alerted && timeout_100ns != IOCP_INF) {
            if (!have_deadline) {
                iocp_deadline_init_sysv(&deadline, &qpc_target, &have_qpc, timeout_100ns);
                have_deadline = true;
            } else {
                bool mono_expired = last_timed_out;
                last_timed_out = false;
                if (!mono_expired) {
                    struct timespec now; clock_mono_sysv(&now);
                    mono_expired = now.tv_sec > deadline.tv_sec || (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec);
                }
                if (mono_expired) {
                    if (have_qpc) {
                        uint64_t qnow = tt_qpc_fast_100ns();
                        if (__builtin_expect(qnow < qpc_target, 0))
                            expired = iocp_rearm_qpc_sysv(&deadline, qpc_target, &w.state, W_WAITING, cancel_flag);
                        else
                            expired = true;
                    } else expired = true;
                }
            }
            pabs = &deadline;
        }
        if (cancelled || alerted || expired) {
            port_lock(p);
            bool coming = !cancelled && !alerted && p->count == 0 && p->waiters == &w && announced_has(p);
            if (__builtin_expect(coming, 0)) {
                port_unlock<false>(p);
                if (announced_wait_sysv(p, &w)) continue;
                port_lock(p);
            }
            bool mine = __atomic_load_n(&w.state, __ATOMIC_RELAXED) == W_WAITING && unlink_waiter(p, &w);
            tt_thread *handoff = nullptr;
            if (mine) {
                w.state = W_GONE;
                handoff = lim_handoff_looker_locked(p, &w);
            }
            if (handoff) {
                port_release(p);
                wake_thread<false>(handoff);
                iocp_thread_unref<false>(handoff);
                port_region_leave<false>();
            } else {
                port_unlock<false>(p);
            }
            if (mine) { r = alerted ? PR_ALERTED : PR_TIMEOUT; break; }
            continue;
        }
        uint32_t now_stops = __atomic_load_n(&tt_stops, __ATOMIC_ACQUIRE);
        bool stop_changed = __builtin_expect(now_stops != stops, 0);
        if (stop_changed) stops = now_stops;
        bool is_looking = __atomic_load_n(&w.looking, __ATOMIC_ACQUIRE) != 0;
        struct timespec step_abs;
        if (is_looking) {
            uint64_t now_n = mono_ns();
            if (!look_start) look_start = now_n;
            uint64_t elapsed = now_n - look_start;
            uint64_t step_ns = elapsed < 500000ull ? 50000ull
                             : elapsed < 2000000ull ? 200000ull
                             : elapsed < 8000000ull ? 500000ull
                             : elapsed < 25000000ull ? 1000000ull : 2000000ull;
            uint64_t tgt = now_n + step_ns;
            uint32_t snsec;
            step_abs.tv_sec = (time_t)tt_div64_32(tgt, 1000000000u, &snsec);
            step_abs.tv_nsec = (long)snsec;
            if (!pabs || step_abs.tv_sec < pabs->tv_sec || (step_abs.tv_sec == pabs->tv_sec && step_abs.tv_nsec < pabs->tv_nsec))
                pabs = &step_abs;
        }
        if (!stop_changed || (__atomic_load_n(&p->count, __ATOMIC_ACQUIRE) == 0 &&
                              (__atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) & PORT_SHARED) == 0)) {
            __atomic_exchange_n(&me->wake_sleeping, 1, __ATOMIC_SEQ_CST);
            if (__atomic_load_n(&w.state, __ATOMIC_ACQUIRE) == W_WAITING &&
                __atomic_load_n(&tt_stops, __ATOMIC_ACQUIRE) == stops &&
                !(cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE))) {
                int fr = futex_wait_abs_sysv(&me->wake_seq, seq, pabs);
                last_timed_out = (pabs == &deadline && fr == -ETIMEDOUT);
            }
            __atomic_store_n(&me->wake_sleeping, 0, __ATOMIC_RELAXED);
        }
        port_lock(p);
        if (w.state != W_WAITING) {
            port_unlock<false>(p);
            break;
        }
        if (p->sh) {
            __atomic_store_n(&w.looking, (uint8_t)0, __ATOMIC_RELEASE);
            look_start = 0;
            if (stop_changed) {
                shared_waiting(p, true);
                if (p->sh->parked) port_kick(p);
            }
            port_unlock<false>(p);
            continue;
        }
        if (p->count == 0) {
            __atomic_store_n(&w.looking, (uint8_t)0, __ATOMIC_RELEASE);
            look_start = 0;
            port_unlock<false>(p);
            continue;
        }
        bool full = port_is_full_locked<false>(p, me);
        if (w.state != W_WAITING) {
            port_unlock<false>(p);
            break;
        }
        if (p->count != 0 && !full && unlink_waiter(p, &w)) {
            w.state = W_GONE;
            __atomic_store_n(&me->wait_q, w.outer, __ATOMIC_RELEASE);
            iocp_wait_q_unpin(p);
            lim_finish_take<false>(p, m, out, max, got);
            return PR_OK;
        }
        __atomic_store_n(&w.looking, (uint8_t)(p->count != 0 ? 1 : 0), __ATOMIC_RELEASE);
        if (!w.looking) look_start = 0;
        port_unlock<false>(p);
    }
    uint32_t st = __atomic_load_n(&w.state, __ATOMIC_ACQUIRE);
    if (st == W_PACKET) out[0] = w.pk;
    tt_nosuspend_enter();
    __atomic_store_n(&me->wait_q, w.outer, __ATOMIC_RELEASE);
    iocp_wait_q_unpin(p);
    port_region_leave<false>();
    if (st == W_ABANDONED) return PR_ABANDONED;
    if (st == W_CANCELLED) { lim_restore_running_sysv(p, m, was_running); return PR_TIMEOUT; }
    if (st == W_PACKET) {
        *got = 1;
        port_lock(p);
        if (m && m->p == p) {
            if (m->parked) {
                __atomic_store_n(&m->parked, (uint8_t)0, __ATOMIC_RELEASE);
                p->unparked++;
            }
            if (!p->look_full && p->unparked >= p->limit) p->look_ns = 0;
            p->take_seq++;
        }
        if (max > 1) {
            *got += ring_take(p, out + 1, max - 1);
            publish_count(p);
        }
        port_unlock<false>(p);
        for (size_t i = 0; i < *got; i++)
            if (__builtin_expect(out[i].deferred_iosb != nullptr, 0))
                write_deferred_iosb_sysv(out[i].deferred_iosb, out[i].status, out[i].bytes);
        return PR_OK;
    }
    lim_restore_running_sysv(p, m, was_running);
    return r;
}
/* SCALE-5: dequeue from a limited port (entered with p->lock held, me attached via ms_lim_enter) */
WINAPI __attribute__((noinline)) TT_NOSP int port_remove_limited(port *p, tt_thread *me, packet *out, size_t max, size_t *got, uint64_t timeout_100ns, bool alertable, const uint32_t *cancel_flag)
{
    iocp_member *m = tls_lim_member;
    bool was_running = false;
    if (m && m->p == p && !m->parked) {
        was_running = true;
        __atomic_store_n(&m->parked, (uint8_t)1, __ATOMIC_RELEASE);
        if (p->unparked) p->unparked--;
        if (p->look_full) p->look_ns = 0;
    }
again_lim:
    if (__builtin_expect(cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE), 0)) { lim_restore_running_locked(p, m, was_running); port_unlock(p); return PR_TIMEOUT; }
    if (__builtin_expect(alertable && tls_iocp_id != p->id && tt_apc_due(me), 0)) { lim_restore_running_locked(p, m, was_running); port_unlock(p); return PR_ALERTED; }
    if (__builtin_expect(p->count != 0, 1)) {
        bool full = port_is_full_locked(p, me);
        if (__builtin_expect((p->closed & PORT_ENDED) != 0, 0)) { port_unlock(p); return PR_ABANDONED; }
        if (__builtin_expect(p->count != 0 && !full, 1)) { lim_finish_take(p, m, out, max, got); return PR_OK; }
    }
    if (__builtin_expect((p->closed & PORT_ENDED) != 0, 0)) { port_unlock(p); return PR_ABANDONED; }
    if (__builtin_expect(alertable && tt_apc_due(me), 0)) { lim_restore_running_locked(p, m, was_running); port_unlock(p); return PR_ALERTED; }
    tls_iocp_id = p->id;
    if (timeout_100ns == 0) {
        bool coming = p->count == 0 && !p->waiters && announced_has(p);
        if (!coming) lim_restore_running_locked(p, m, was_running);
        port_unlock(p);
        if (__builtin_expect(coming, 0)) {
            if (ms_announced_wait(p, nullptr)) { port_lock(p); goto again_lim; }
            lim_restore_running(p, m, was_running);
        }
        return PR_TIMEOUT;
    }
    return port_remove_limited_wait(p, me, m, was_running, out, max, got, timeout_100ns, alertable, cancel_flag);
}
/* GetQueuedCompletionStatus(Ex), NtRemoveIoCompletion(Ex): up to max packets, waiting up to timeout_100ns (IOCP_INF: infinite) */
WINAPI TT_NOSP int port_remove(port *p, packet *out, size_t max, size_t *got, uint64_t timeout_100ns, bool alertable, const uint32_t *cancel_flag = nullptr)
{
    *got = 0;
    tt_thread *me = tt_current();
    /* lockless empty poll (H46-RMW-04): the object's announced units first (their decrement follows the whole post,
     * p->announced drops before the push under the lock), then count/closed; po is NULL once shared */
    tt_object *po = __atomic_load_n(&p->obj, __ATOMIC_RELAXED);
    if (timeout_100ns == 0 && __builtin_expect(po && !tls_lim_member &&
                                    (p->fast_flags & PF_LIMITED) == 0 &&
                                    __atomic_load_n(&po->u.iocp.slow_flags, __ATOMIC_ACQUIRE) == 0 &&
                                    __atomic_load_n(&p->count, __ATOMIC_ACQUIRE) == 0 &&
                                    __atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) == 0 &&
                                    (!cancel_flag || !__atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE)) &&
                                    !(alertable && tt_apc_due(me)), 0)) {
        tls_iocp_id = p->id;
        return PR_TIMEOUT;
    }
    iocp_member *lm = tls_lim_member;
    port *lp = lm ? __atomic_load_n(&lm->p, __ATOMIC_ACQUIRE) : nullptr;
    bool want_lim = (p->fast_flags & PF_LIMITED) != 0 && !(p->closed & PORT_SHARED);
    if (__builtin_expect(want_lim ? (lp != p) : (lp != nullptr), 0))
        ms_lim_enter(p, me);
again:
    port_lock(p);
    if (__builtin_expect((p->fast_flags & PF_LIMITED) != 0 && !(p->closed & PORT_SHARED), 0))
        return port_remove_limited(p, me, out, max, got, timeout_100ns, alertable, cancel_flag);
    if (__builtin_expect(cancel_flag && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE), 0)) { port_unlock(p); return PR_TIMEOUT; }
    if (__builtin_expect(alertable && tls_iocp_id != p->id && tt_apc_due(me), 0)) { port_unlock(p); return PR_ALERTED; }
    if (__builtin_expect(p->count != 0, 1)) {
        tls_iocp_id = p->id;
        *got = ring_take(p, out, max);
        publish_count(p);
        port_unlock(p);
        for (size_t i = 0; i < *got; i++)
            if (__builtin_expect(out[i].deferred_iosb != nullptr, 0))
                ms_write_deferred_iosb(out[i].deferred_iosb, out[i].status, out[i].bytes);
        return PR_OK;
    }
    if (__builtin_expect(p->closed, 0)) {
        *got = ms_shared_take(p, out, max, timeout_100ns != 0);
        const bool ended = p->closed & PORT_ENDED;
        if (*got || ended) { port_unlock(p); return *got ? PR_OK : PR_ABANDONED; }
    }
    if (__builtin_expect(alertable && tt_apc_due(me), 0)) { port_unlock(p); return PR_ALERTED; }
    tls_iocp_id = p->id;
    if (timeout_100ns == 0) {
        bool coming = !p->waiters && announced_has(p);   /* (a waiting thread gets it, not this one) */
        port_unlock(p);
        if (__builtin_expect(coming, 0) && ms_announced_wait(p, nullptr)) goto again;
        return PR_TIMEOUT;
    }
    return port_remove_wait(p, me, out, max, got, timeout_100ns, alertable, cancel_flag);
}
/* an APC ended an alertable wait: run the queued APCs without touching user_alerted */
WINAPI __attribute__((noinline, cold)) void run_apcs_now(void) { tt_run_apcs(); }
/* slow path of iocp_post_wcp_ms for ports with a sink (threadpool/shared) or concurrency limit (SCALE-5) */
WINAPI __attribute__((noinline, cold)) int ms_post_special(tt_object *o, port *p, ULONG_PTR key, void *ov, DWORD status, ULONG_PTR bytes, uint64_t wcp_tag, void *deferred_iosb, bool announced, bool front)
{
    if (__atomic_load_n(&p->sink, __ATOMIC_ACQUIRE) != NULL)
        return call_sink_sysv(p, key, ov, status, bytes, wcp_tag, deferred_iosb, announced);
    packet pk = { key, ov, status, wcp_tag ? (uint32_t)tt_self_pid() : 0u, bytes, wcp_tag, deferred_iosb };
    port_lock(p);
    bool ok = front ? ring_push<true, false>(p, pk) : ring_push<false, false>(p, pk);
    if (!ok) {
        bool ann_wake = announced && (__atomic_fetch_sub(&p->announced, 1u, __ATOMIC_ACQ_REL) & ANN_WAIT);
        port_release(p);
        if (ann_wake) announced_wake_sysv(p);
        port_region_leave<false>();
        return -1;
    }
    publish_count(p);
    bool ann_wake = announced && (__atomic_fetch_sub(&p->announced, 1u, __ATOMIC_ACQ_REL) & ANN_WAIT);
    bool first = p->count == 1;
    tt_thread *wt = lim_pick_wake_locked(p, true);
    port_release(p);
    if (ann_wake) announced_wake_sysv(p);
    if (wt) { wake_thread<false>(wt); iocp_thread_unref<false>(wt); }
    if (first && __builtin_expect(__atomic_load_n(&o->wait_head, __ATOMIC_SEQ_CST) != nullptr, 0))
        obj_wake_port_sysv(o);
    port_region_leave<false>();
    return 1;
}
/* 1: queued in the ring, 0: handed to a waiting thread (or the sink, or no port), -1: no memory to queue it */
template <bool announced = false, bool front = false>
WINAPI TT_NOSP int iocp_post_wcp_ms(tt_object *o, ULONG_PTR key, void *ov, DWORD status, ULONG_PTR bytes, uint64_t wcp_tag, void *deferred_iosb = nullptr)
{
    port *p = port_of(o);
    if (__builtin_expect(!p, 0)) return 0;
    if (__builtin_expect(__atomic_load_n(&p->fast_flags, __ATOMIC_ACQUIRE) != 0, 0))
        return ms_post_special(o, p, key, ov, status, bytes, wcp_tag, deferred_iosb, announced, front);
    packet pk = { key, ov, status, wcp_tag ? (uint32_t)tt_self_pid() : 0u, bytes, wcp_tag, deferred_iosb };
    port_lock(p);
    bool ann_wake = false;
    tt_thread *t = p->waiters ? hand_over_first(p, pk) : nullptr;
    if (!t) {
        if (__builtin_expect(!ring_push<front>(p, pk), 0)) {
            if constexpr (announced)
                ann_wake = (__atomic_fetch_sub(&p->announced, 1u, __ATOMIC_ACQ_REL) & ANN_WAIT) != 0;
            port_release(p);
            if (__builtin_expect(ann_wake, 0)) ms_announced_wake(p);
            port_region_leave();
            return -1;
        }
        publish_count(p);
        if constexpr (announced)
            ann_wake = (__atomic_fetch_sub(&p->announced, 1u, __ATOMIC_ACQ_REL) & ANN_WAIT) != 0;
        bool first = p->count == 1;
        port_release(p);
        if (__builtin_expect(ann_wake, 0)) ms_announced_wake(p);
        if (first && __builtin_expect(__atomic_load_n(&o->wait_head, __ATOMIC_SEQ_CST) != nullptr, 0))
            ms_obj_wake_port(o);   /* threads waiting on the port object (in the region too, as below) */
        port_region_leave();
        return 1;
    }
    if constexpr (announced)
        ann_wake = (__atomic_fetch_sub(&p->announced, 1u, __ATOMIC_ACQ_REL) & ANN_WAIT) != 0;
    port_release(p);
    wake_thread(t);        /* (still in the region: a poster stopped or ended before it left the taker asleep with its packet) */
    iocp_thread_unref(t);
    if (__builtin_expect(ann_wake, 0)) ms_announced_wake(p);
    port_region_leave();
    return 0;
}
}
/* Cross-TU wait_q unwind hook (tag == nullptr distinguishes from iocp.cpp waiter whose first field t is non-NULL).
 * Registered on t->wait_q with low bits 2 so SetThreadContext, SEH/longjmp, and TerminateThread all invoke cancel(). */
struct alignas(8) tt_wait_q_hook {
    void *tag;
    void *outer;
    void (*cancel)(void *ctx);
    void *ctx;
};
static_assert(alignof(tt_wait_q_hook) >= 4);
void tt_wait_q_push(tt_wait_q_hook *h, void (*cancel)(void *), void *ctx)
{
    h->tag = nullptr;
    h->cancel = cancel;
    h->ctx = ctx;
    tt_thread *me = tt_thread_has_teb() ? tt_current() : nullptr;
    if (!me) { h->outer = nullptr; return; }
    tt_nosuspend_enter();
    h->outer = __atomic_load_n(&me->wait_q, __ATOMIC_RELAXED);
    __atomic_store_n(&me->wait_q, (void *)((uintptr_t)h | 2u), __ATOMIC_RELEASE);
    tt_nosuspend_leave();
}
static void wait_q_unlink(tt_thread *me, void *tagged)
{
    if (!me) return;
    auto next_of = [](void *tptr) -> void ** {
        void *raw = (void *)((uintptr_t)tptr & ~(uintptr_t)3);
        if (*(void **)raw == nullptr) return &((tt_wait_q_hook *)raw)->outer;
        if (*(void **)raw == (void *)(uintptr_t)1) return (void **)&((tt_sio_on *)raw)->prev;
        return nullptr;
    };
    tt_nosuspend_enter();
    void *cur = __atomic_load_n(&me->wait_q, __ATOMIC_ACQUIRE);
    if (cur == tagged) {
        void **np = next_of(cur);
        __atomic_store_n(&me->wait_q, np ? *np : nullptr, __ATOMIC_RELEASE);
    } else {
        /* Interleaved pop (e.g. file_lock.cpp pushes wait_hook before tt_sio_on and pops wait_hook first). */
        void *p = cur;
        while (p && ((uintptr_t)p & 3) == 2) {
            void **np = next_of(p);
            if (!np) break;
            if (*np == tagged) {
                void **tnp = next_of(tagged);
                *np = tnp ? *tnp : nullptr;
                break;
            }
            p = *np;
        }
    }
    tt_nosuspend_leave();
}
void tt_wait_q_pop(tt_wait_q_hook *h)
{
    tt_thread *me = tt_thread_has_teb() ? tt_current() : nullptr;
    wait_q_unlink(me, (void *)((uintptr_t)h | 2u));
}

void tt_sio_on_unlink(tt_sio_on *s);
/* sync.cpp (cancel_wait, tt_wait_unwound): the thread this wait block belongs to was ended, or left the wait in a way of its own.
 * Off the port before its stack goes; a packet it was handed and did not take goes to the next waiter or to the head of the queue.
 * (Bug: the entry stayed, the next packet went into the ended thread's stack and was lost.) */
void tt_iocp_wait_cancel(void *block, void **outer)
{
    if (*(void **)block == nullptr) {
        tt_wait_q_hook *h = (tt_wait_q_hook *)block;
        *outer = h->outer;
        if (h->cancel) h->cancel(h->ctx);
        return;
    }
    if (*(void **)block == (void *)(uintptr_t)1) {
        tt_sio_on *s = (tt_sio_on *)block;
        *outer = (void *)s->prev;
        s->o = nullptr;
        s->prev = nullptr;
        tt_sio_on_unlink(s);
        return;
    }
    waiter *w = (waiter *)block;
    port *p = w->p;
    *outer = w->outer;
    tt_nosuspend_enter();   /* (off the list and posted again, or neither) */
    port_lock(p);
    const uint32_t st = w->state;
    tt_object *obj = p->sh ? p->sh->obj : p->obj;
    tt_thread *handoff = nullptr;
    if (st == W_WAITING) {
        unlink_waiter(p, w);
        handoff = lim_handoff_looker_locked(p, w);
    }
    w->state = W_GONE;
    if (handoff) {
        port_release(p);
        wake_thread<false>(handoff);
        iocp_thread_unref<false>(handoff);
        port_region_leave<false>();
    } else {
        port_unlock<false>(p);
    }
    if (st == W_PACKET) {
        uint64_t tag = w->pk.wcp_pid == (uint32_t)tt_self_pid() ? w->pk.wcp_tag : 0;
        iocp_post_wcp_ms<false, true>(obj, w->pk.key, w->pk.ov, w->pk.status, w->pk.bytes, tag, w->pk.deferred_iosb);
    }
    iocp_wait_q_unpin(p);
    tt_nosuspend_leave();
}

bool tt_iocp_post_wcp(tt_object *o, ULONG_PTR key, void *ov, DWORD status, ULONG_PTR bytes, uint64_t wcp_tag)
{
    return iocp_post_wcp_ms(o, key, ov, status, bytes, wcp_tag) > 0;
}
void tt_iocp_post(tt_object *o, ULONG_PTR key, void *ov, DWORD status, ULONG_PTR bytes)
{
    iocp_post_wcp_ms(o, key, ov, status, bytes, 0);
}
/* (a thread pool's port has no queue anybody could look into) */
void tt_iocp_announce(tt_object *o)
{
    port *p = port_of(o);
    if (!p || p->unbind) return;
    tt_nosuspend_enter();
    __atomic_add_fetch(&o->u.iocp.slow_flags, TT_IOCP_SLOW_ANNOUNCED_UNIT, __ATOMIC_SEQ_CST);
    __atomic_add_fetch(&p->announced, 1u, __ATOMIC_SEQ_CST);
}
void tt_iocp_post_announced(tt_object *o, ULONG_PTR key, void *ov, DWORD status, ULONG_PTR bytes)
{
    tt_test_io_pause_if_on(11);
    port *p = port_of(o);
    if (!p) return;
    if (p->unbind) { iocp_post_wcp_ms(o, key, ov, status, bytes, 0); return; }
    iocp_post_wcp_ms<true>(o, key, ov, status, bytes, 0);
    __atomic_sub_fetch(&o->u.iocp.slow_flags, TT_IOCP_SLOW_ANNOUNCED_UNIT, __ATOMIC_RELEASE);
    tt_nosuspend_leave();
}
void tt_iocp_post_deferred(tt_object *o, ULONG_PTR key, void *ov, DWORD status, ULONG_PTR bytes, void *deferred_iosb)
{
    iocp_post_wcp_ms(o, key, ov, status, bytes, 0, deferred_iosb);
}
/* lock held: inspect or remove a matching wcp_tag entry in ring r (0: absent, 1: removed, 2: present) */
static int ring_wcp_op(port *r, uint64_t wcp_tag, uint32_t wcp_pid, bool remove)
{
    for (uint32_t i = 0; i < r->count; i++) {
        uint32_t pos = (r->head + i) & (r->cap - 1);
        if (r->ring[pos].wcp_tag == wcp_tag && r->ring[pos].wcp_pid == wcp_pid) {
            if (!remove) return 2;
            if (i == 0) {
                r->head = (r->head + 1) & (r->cap - 1);
            } else {
                for (uint32_t j = i; j + 1 < r->count; j++)
                    r->ring[(r->head + j) & (r->cap - 1)] = r->ring[(r->head + j + 1) & (r->cap - 1)];
            }
            __atomic_store_n(&r->count, r->count - 1, __ATOMIC_RELEASE);
            return 1;
        }
    }
    return 0;
}
/* WaitCompletionPacket queue inspection/removal: returns 0 (not in ring / already dequeued),
 * 1 (removed from ring when remove==true), 2 (still in ring when remove==false). */
int tt_iocp_wcp_queue_op(tt_object *o, uint64_t wcp_tag, bool remove)
{
    if (!o || !wcp_tag) return 0;
    port *p = port_of(o);
    if (!p) return 0;
    const uint32_t self_pid = (uint32_t)tt_self_pid();
    port_lock(p);
    if (int r = ring_wcp_op(p, wcp_tag, self_pid, remove)) {
        if (r == 1) {
            if (p->sh) {
                if (!shared_publish(p) && p->sh->parked) port_kick(p);
            } else {
                publish_count(p);
            }
        }
        port_unlock<false>(p);
        return r;
    }
    if (p->sh) {
        if (int r = ring_wcp_op(&p->sh->more, wcp_tag, self_pid, remove)) {
            if (r == 1 && !shared_publish(p) && p->sh->parked) port_kick(p);
            port_unlock<false>(p);
            return r;
        }
        if (pipe_some(p)) {
            packet sbo[16];
            size_t sn = pipe_take(p, sbo, std::size(sbo));
            std::vector<packet> extra;
            if (sn == std::size(sbo)) {
                for (;;) {
                    packet tmp[16];
                    size_t got = pipe_take(p, tmp, std::size(tmp));
                    if (!got) break;
                    if (!tt::try_vec_grow(extra, extra.size() + got)) {
                        /* OOM: push this unread-into-vector batch back to front of more after rewrite */
                        for (size_t i = got; i > 0; i--) ring_push<true, false>(&p->sh->more, tmp[i - 1]);
                        port_kick(p);
                        break;
                    }
                    extra.insert(extra.end(), tmp, tmp + got);
                    if (got < std::size(tmp)) break;
                }
            }
            const size_t total = sn + extra.size();
            auto at = [&](size_t i) -> const packet & { return i < sn ? sbo[i] : extra[i - sn]; };
            size_t hit = SIZE_MAX;
            for (size_t i = 0; i < total; i++) {
                if (at(i).wcp_tag == wcp_tag && at(i).wcp_pid == self_pid) { hit = i; break; }
            }
            size_t spill = total;
            for (size_t i = 0; i < total; i++) {
                if (remove && i == hit) continue;
                if (!pipe_put(p, at(i))) { spill = i; break; }
            }
            if (spill < total) {
                for (size_t i = total; i > spill; i--) {
                    if (remove && i - 1 == hit) continue;
                    ring_push<true, false>(&p->sh->more, at(i - 1));
                }
                port_kick(p);
            }
            if (hit != SIZE_MAX && remove && !shared_publish(p) && p->sh->parked) port_kick(p);
            port_unlock<false>(p);
            return hit != SIZE_MAX ? (remove ? 1 : 2) : 0;
        }
    }
    port_unlock<false>(p);
    return 0;
}
/* threadpool.cpp: the port of thread-pool I/O (CreateThreadpoolIo, BindIoCompletionCallback). It has no handle,
 * so only completions of the files bound to it reach it, and each goes straight to sink (on the completing thread:
 * no thread waits on a queue, a completion costs no extra thread switch) */
tt_object *tt_iocp_new_sink(tt_iocp_sink_fn sink, tt_iocp_unbind_fn unbind)
{
    tt_object *o = tt_object_new(TT_OBJ_IOCP);
    if (!o) return NULL;
    port *p = new (std::nothrow) port();
    if (!p) { tt_object_release(o); return NULL; }
    port_bind_obj(o, p); p->sink = sink; p->unbind = unbind; p->fast_flags |= PF_SINK;
    return o;
}
/* ports a file was bound to before FileReplaceCompletionInformation (file, port; bind_lock): a completion that read
 * file->port before the change may still post to the old one, so its reference goes with the file */
static pthread_mutex_t bind_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<std::pair<tt_object *, tt_object *>> *g_retired_ports_vec = nullptr;
static WINAPI __attribute__((noinline, cold)) std::vector<std::pair<tt_object *, tt_object *>> *retired_ports_init()
{
    alignas(std::vector<std::pair<tt_object *, tt_object *>>) static unsigned char buf[sizeof(std::vector<std::pair<tt_object *, tt_object *>>)];
    static auto *v = new (buf) std::vector<std::pair<tt_object *, tt_object *>>();
    __atomic_store_n(&g_retired_ports_vec, v, __ATOMIC_RELEASE);
    return v;
}
static inline std::vector<std::pair<tt_object *, tt_object *>> &retired_ports()
{
    auto *v = __atomic_load_n(&g_retired_ports_vec, __ATOMIC_ACQUIRE);
    return __builtin_expect(v != nullptr, 1) ? *v : *retired_ports_init();
}
/* sync.cpp object_destroy: a file/socket bound to a port (or bound before) is gone (no completion of it can come any more) */
void tt_iocp_file_gone(tt_object *file)
{
    port *p = port_of(file->port);
    if (p && p->unbind) p->unbind(file->port_key);
    if (!(__atomic_load_n(&file->port_flags, __ATOMIC_ACQUIRE) & TT_PORT_RETIRED)) return;
    tt_object *sbo[16];
    for (;;) {
        size_t n = 0;
        bool more = false;
        {
            tt::SysvScopedLock l(bind_lock);
            auto &v = retired_ports();
            for (size_t i = 0; i < v.size(); ) {
                if (v[i].first == file) {
                    if (n == 16) { more = true; break; }
                    sbo[n++] = v[i].second;
                    v[i] = v.back();
                    v.pop_back();
                } else i++;
            }
        }
        for (size_t i = 0; i < n; i++) tt_object_release(sbo[i]);
        if (!more) break;
    }
}
/* Publish (port_obj, key) coherently for lock-free tt_iocp_load_binding readers (caller holds bind_lock). */
static void iocp_store_binding_locked(tt_object *f, tt_object *port_obj, ULONG_PTR key)
{
    uint32_t s = __atomic_load_n(&f->port_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&f->port_seq, s + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_ACQ_REL);
    __atomic_store_n(&f->port_key, key, __ATOMIC_RELAXED);
    __atomic_store_n(&f->port, port_obj, __ATOMIC_RELEASE);
    __atomic_store_n(&f->port_seq, s + 2u, __ATOMIC_RELEASE);
}
extern bool tt_sock_synchronous(tt_object *o);   /* ws2_32.cpp */
/* a file or socket opened for synchronous I/O (no FILE_FLAG_OVERLAPPED / no WSA_FLAG_OVERLAPPED) takes no port:
 * Windows fails the association with ERROR_INVALID_PARAMETER, as NtSetInformationFile(FileCompletionInformation) does. */
static bool iocp_sync_file(const tt_object *f)
{
    return f->type == TT_OBJ_FILE &&
           (!f->u.file.overlapped || (f->u.file.sock && tt_sock_synchronous(const_cast<tt_object *>(f))));
}
/* FileReplaceCompletionInformation: f's completions go to port_obj with key from now on (NULL: to no port; Go's
 * net.Conn.File() disassociates a socket this way). false: a thread-pool handle, whose port is not the program's */
bool tt_iocp_replace(tt_object *f, tt_object *port_obj, ULONG_PTR key)
{
    if (port_obj && iocp_sync_file(f)) return false;
    tt::SysvScopedLock l(bind_lock);
    tt_object *old = __atomic_load_n(&f->port, __ATOMIC_ACQUIRE);
    if (port *op = port_of(old); op && op->unbind) return false;
    if (old == port_obj) {   /* the same port again: only the key changes (bug: one more entry and reference per call) */
        iocp_store_binding_locked(f, port_obj, key);
        return true;
    }
    if (old) {
        auto &v = retired_ports();
        bool kept = false;
        for (auto &e : v)
            if (e.first == f && e.second == old) { kept = true; break; }
        if (!kept && !tt::try_vec_grow(v, v.size() + 1)) return false;
        if (port_obj) __atomic_add_fetch(&port_obj->refs, 1, __ATOMIC_ACQ_REL);   /* the association's reference */
        iocp_store_binding_locked(f, port_obj, key);
        if (kept) {
            tt_object_release(old);   /* kept already: that entry's reference stays, so this drop never destroys */
        } else {
            v.push_back({ f, old });
            __atomic_or_fetch(&f->port_flags, TT_PORT_RETIRED, __ATOMIC_RELEASE);
        }
        return true;
    }
    if (port_obj) __atomic_add_fetch(&port_obj->refs, 1, __ATOMIC_ACQ_REL);   /* the association's reference */
    iocp_store_binding_locked(f, port_obj, key);
    return true;
}
/* every association of a file with a port (CreateIoCompletionPort, the thread pool's tt_iocp_bind) checks and sets
 * f->port under it: a handle is bound once (review 251 L3: CreateIoCompletionPort did it without the lock, so it and
 * a racing CreateThreadpoolIo, or two CreateIoCompletionPort, both succeeded; one association was overwritten and its
 * port reference leaked) */
extern bool tt_http_queue_is(const tt_object *o);
extern bool tt_http_queue_cancel(tt_object *o, void *ov, tt_thread *only);
/* binds a file or socket handle to port with key, as CreateIoCompletionPort does: 0, or the error (an invalid
 * handle, a synchronous one, one bound to a port already) */
DWORD tt_iocp_bind(HANDLE file, tt_object *port_obj, ULONG_PTR key)
{
    tt::Ref f = file && file != (HANDLE)(LONG_PTR)-1 ? tt::handle(file, 0) : tt::Ref();
    if (!f || (f->type != TT_OBJ_FILE && f->type != TT_OBJ_SOCKET && !tt_http_queue_is(f.get()))) return ERROR_INVALID_HANDLE;
    if (iocp_sync_file(f.get())) return ERROR_INVALID_PARAMETER;
    pthread_mutex_lock(&bind_lock);
    DWORD err = 0;
    if (__atomic_load_n(&f->port, __ATOMIC_ACQUIRE)) err = ERROR_INVALID_PARAMETER;
    else {
        __atomic_add_fetch(&port_obj->refs, 1, __ATOMIC_ACQ_REL);   /* the association's reference (sync.cpp drops it) */
        iocp_store_binding_locked(f.get(), port_obj, key);
    }
    pthread_mutex_unlock(&bind_lock);
    return err;
}
static bool iocp_unregister_named_if_last(tt_object *o);
void tt_iocp_destroy(tt_object *o)
{
    port *p = port_of(o);
    o->u.iocp.port = NULL;
    if (p) lim_port_detach_all(p);
    if (!p || !p->sh) { delete p; return; }
    port_lock(p);
    p->sh->end = true;   /* (port_pump frees it) */
    port_kick(p);
    port_unlock<false>(p);
}
/* sync.cpp: the last handle of the port was closed: threads waiting on it return */
void tt_iocp_last_close(tt_object *o)
{
    if (!iocp_unregister_named_if_last(o)) return;
    port *p = port_of(o);
    if (!p) return;
    lim_port_detach_all(p);
    tt_thread *wake[64]; int n = 0;
    tt_nosuspend_enter();   /* (taken off the port and woken, or neither) */
    for (;;) {
        port_lock(p);
        __atomic_or_fetch(&p->closed, PORT_ENDED, __ATOMIC_RELEASE);
        if (__builtin_expect((__atomic_load_n(&p->announced, __ATOMIC_ACQUIRE) & ANN_WAIT) != 0, 0))
            announced_wake_sysv(p);
        while (p->waiters && n < 64) {
            waiter *w = p->waiters;
            p->waiters = w->next;
            tt_thread_ref(w->t);
            wake[n++] = w->t;
            __atomic_store_n(&w->state, (uint32_t)W_ABANDONED, __ATOMIC_RELEASE);
        }
        bool more = p->waiters != nullptr;
        port_unlock<false>(p);
        for (int i = 0; i < n; i++) { wake_thread<false>(wake[i]); tt_thread_unref(wake[i]); }
        n = 0;
        if (!more) break;
    }
    /* Threads waiting on the port object itself (WaitForSingleObject) return too: Windows signals a port whose
     * last handle is closed (bug: they slept for good, a worker that waits on its port never saw the shutdown). */
    tt_obj_lock(o);
    __atomic_or_fetch(&o->u.iocp.queued, PORT_CLOSED_BIT, __ATOMIC_RELEASE);
    tt_obj_wake_locked(o);
    tt_obj_unlock(o);
    tt_nosuspend_leave();
    iocp_maybe_drain();
}

void tt_overlapped_complete(tt_object *o, void *ovp, DWORD status, ULONG_PTR bytes, bool sync_success)
{
    OVERLAPPED_ *ov = (OVERLAPPED_ *)ovp;
    if (__builtin_expect(tt_is_nt_req(ovp), 0)) {
        tt_nt_req *r = (tt_nt_req *)ovp;
        if (o && (__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & TT_PORT_IO_SHARED_CLOSE) && status == ST_CANCELLED) {
            if (!r->ev && !r->apc && r->ctx && __atomic_load_n(&o->port, __ATOMIC_ACQUIRE))
                tt_nt_req_complete_iocp_only(o, r, status, 0);
            else
                tt_nt_req_abandon(r);
            return;
        }
        tt_nt_req_complete(o, r, status, bytes, sync_success);
        return;
    }
    /* Everything needed from the OVERLAPPED is read before Internal says done: from then on it is
     * the program's again, which may free it or reuse it for the next operation (bug: hEvent was
     * read after Internal was written, so a program that reused its OVERLAPPED with a new event at
     * once had that event set by the old completion; tests/pipe.c test_cancelio_thread failed now
     * and then) */
    void *hevp = nullptr;
    tt_peek_ptr(&ov->hEvent, &hevp);   /* (the program freed its OVERLAPPED: no event, the packet still comes, as on Windows) */
    uintptr_t hev = (uintptr_t)hevp;
    bool no_port = hev & 1;   /* the low bit of hEvent: do not queue a packet */
    HANDLE ev = (HANDLE)(hev & ~(uintptr_t)1);
    tt::Ref e;
    if (ev) e = tt::handle(ev, TT_OBJ_EVENT);
    /* the port too: a port the handle is associated with once the program has seen the completion gets
     * no packet for it (bug: read after the event was set, a CancelIoEx'd lock wait that completed on
     * the waiter thread could post its packet to a port associated right after GetOverlappedResult
     * returned; tests/files.c line 277 failed now and then) */
    bool want_port = o && !no_port && !(sync_success && (__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & 1));
    tt_object *port = nullptr;
    ULONG_PTR key = 0;
    if (want_port) tt_iocp_load_binding(o, &port, &key);
    tt_iocp_announce(port);
    tt_ov_store(ov, status, bytes);
    ov_wake_if_needed(ov);
    if (e) tt_event_set(e.get());
    if (port) tt_iocp_post_announced(port, key, ov, status, bytes);
    else if (want_port && o->type == TT_OBJ_FILE && o->u.file.pipe) {
        extern void tt_pipe_rioc_complete(tt_object *o, void *ov, DWORD status, ULONG_PTR bytes);
        tt_pipe_rioc_complete(o, ov, status, bytes);
    }
}

void tt_overlapped_start(void *ovp)
{
    void *hev = nullptr;
    if (!ovp || !tt_peek_ptr(&((OVERLAPPED_ *)ovp)->hEvent, &hev)) return;
    HANDLE ev = (HANDLE)((uintptr_t)hev & ~(uintptr_t)1);
    if (!ev) return;
    tt::Ref e = tt::handle(ev, TT_OBJ_EVENT);
    if (e) tt_event_reset(e.get());
}

/* ================================================================== ports */

/* the port for another process: a descriptor of ours that stays open, -1: no descriptors */
int tt_iocp_export(tt_object *o)
{
    port *p = port_of(o);
    if (!p) return -1;
    shared_port *sh = __atomic_load_n(&p->sh, __ATOMIC_ACQUIRE);
    if (!sh && port_share(p, -1)) sh = __atomic_load_n(&p->sh, __ATOMIC_ACQUIRE);
    return sh ? sh->pipe : -1;
}
tt_object *tt_iocp_import(int fd)   /* takes fd */
{
    tt_object *o = tt_object_new(TT_OBJ_IOCP);
    port *p = o ? new (std::nothrow) port() : nullptr;
    if (!o || !p) { { tt::KeepErrno ke; close(fd); } if (o) tt_object_release(o); return NULL; }
    port_bind_obj(o, p);
    if (!port_share(p, fd)) { tt_object_release(o); return NULL; }
    return o;
}

static WINAPI HANDLE tt_CreateIoCompletionPort(HANDLE file, HANDLE existing, ULONG_PTR key, DWORD threads)
{
    iocp_maybe_drain();
    if (file == (HANDLE)(LONG_PTR)-1) {
        if (existing) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
        tt_object *o = tt_object_new(TT_OBJ_IOCP);
        if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        port *np = new (std::nothrow) port();
        if (!np) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        port_bind_obj(o, np);
        port_init_limit(np, threads);
        HANDLE h = tt_handle_alloc(o);
        if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        return h;
    }
    tt::Ref f = tt::handle(file, 0);
    if (!f || (f->type != TT_OBJ_FILE && f->type != TT_OBJ_SOCKET && !tt_http_queue_is(f.get()))) { tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    if (iocp_sync_file(f.get())) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    HANDLE ret = existing;
    tt_object *p;
    pthread_mutex_lock(&bind_lock);
    if (__atomic_load_n(&f->port, __ATOMIC_ACQUIRE)) { pthread_mutex_unlock(&bind_lock); tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    if (existing) {
        DWORD iocp_acc = 0;
        p = tt_handle_get_ms(existing, TT_OBJ_IOCP, &iocp_acc);   /* the association keeps this reference */
        if (!p) { pthread_mutex_unlock(&bind_lock); tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
        if (iocp_acc && !(iocp_acc & 0x2u /* IO_COMPLETION_MODIFY_STATE */)) {
            pthread_mutex_unlock(&bind_lock);
            tt_object_release(p);
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return NULL;
        }
    } else {
        p = tt_object_new(TT_OBJ_IOCP);
        if (!p) { pthread_mutex_unlock(&bind_lock); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        port *np = new (std::nothrow) port();
        if (!np) { pthread_mutex_unlock(&bind_lock); tt_object_release(p); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        port_bind_obj(p, np);
        port_init_limit(np, threads);
        __atomic_add_fetch(&p->refs, 1, __ATOMIC_ACQ_REL);
        ret = tt_handle_alloc(p);
        if (!ret) {
            pthread_mutex_unlock(&bind_lock);
            tt_object_release(p);
            tt_object_release(p);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return NULL;
        }
    }
    iocp_store_binding_locked(f.get(), p, key);
    pthread_mutex_unlock(&bind_lock);
    return ret;
}
/* H16F-1 / H45-PRF-01: ws2_32_ext.cpp ProcessSocketNotifications SN_LEVEL|SN_PERSISTENT hooks (zero overhead per port when inactive). */
struct tt_psn_deq_entry { ULONG_PTR key; void *ov; DWORD bytes; };
extern void tt_ws2_psn_pre_dequeue(tt_object *port);
extern void tt_ws2_psn_on_dequeue(tt_object *port, const tt_psn_deq_entry *entries, size_t n);
void tt_iocp_set_psn_counts(tt_object *o, uint32_t dirty, uint32_t queued)
{
    if (port *p = port_of(o)) {
        __atomic_store_n(&p->psn_dirty, dirty, __ATOMIC_RELEASE);
        __atomic_store_n(&p->psn_queued, queued, __ATOMIC_RELEASE);
        uint32_t cur = __atomic_load_n(&o->u.iocp.slow_flags, __ATOMIC_RELAXED);
        if (dirty) {
            if (!(cur & TT_IOCP_SLOW_PSN_DIRTY))
                __atomic_or_fetch(&o->u.iocp.slow_flags, TT_IOCP_SLOW_PSN_DIRTY, __ATOMIC_RELEASE);
        } else {
            if (cur & TT_IOCP_SLOW_PSN_DIRTY)
                __atomic_and_fetch(&o->u.iocp.slow_flags, ~TT_IOCP_SLOW_PSN_DIRTY, __ATOMIC_RELEASE);
        }
    }
}
static WINAPI __attribute__((noinline, cold)) void ms_psn_pre_dequeue(tt_object *o) { tt_ws2_psn_pre_dequeue(o); }
static WINAPI __attribute__((noinline, cold)) void ms_psn_on_dequeue(tt_object *o, const packet *pk, size_t n)
{
    size_t null_n = 0;
    for (size_t i = 0; i < n; i++) if (pk[i].ov == nullptr) null_n++;
    if (!null_n) return;
    tt_psn_deq_entry stk[64];
    std::unique_ptr<tt_psn_deq_entry[]> heap;
    tt_psn_deq_entry *e = stk;
    if (null_n > 64) {
        heap.reset(new (std::nothrow) tt_psn_deq_entry[null_n]);
        if (heap) e = heap.get();
        else {
            size_t k = 0;
            for (size_t i = 0; i < n; i++) {
                if (pk[i].ov != nullptr) continue;
                stk[k++] = { pk[i].key, nullptr, (DWORD)pk[i].bytes };
                if (k == 64) { tt_ws2_psn_on_dequeue(o, stk, k); k = 0; }
            }
            if (k) tt_ws2_psn_on_dequeue(o, stk, k);
            return;
        }
    }
    size_t k = 0;
    for (size_t i = 0; i < n; i++)
        if (pk[i].ov == nullptr) e[k++] = { pk[i].key, nullptr, (DWORD)pk[i].bytes };
    tt_ws2_psn_on_dequeue(o, e, k);
}

static void iocp_undo_noop(void *) {}
static TT_AI void iocp_undo_end(tt::UnwindUndo &undo)
{
    for (auto *t = tt_undos.top; t-- != tt_undos.e;)
        if (t->self == (uintptr_t)&undo) { t->undo = iocp_undo_noop; break; }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
}
static TT_AI void iocp_undo_held(tt::UnwindUndo &undo, void *obj)
{
    for (auto *t = tt_undos.top; t-- != tt_undos.e;)
        if (t->self == (uintptr_t)&undo) { t->obj = obj; break; }
}
static WINAPI __attribute__((noinline)) bool iocp_mem_writable(void *p, size_t n) { return tt_mem_writable(p, n); }
static TT_AI void iocp_oref_drop_unguard(tt_object *o, tt::UnwindUndo &undo)
{
    tt_nosuspend_enter();
    iocp_undo_end(undo);
    bool last = __atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0;
    port_region_leave();
    if (__builtin_expect(last, 0)) tt_object_destroy_ms(o);
}
static WINAPI TT_NOSP BOOL tt_GetQueuedCompletionStatus(HANDLE h, DWORD *bytes, ULONG_PTR *key, OVERLAPPED_ **ov, DWORD ms)
{
    iocp_maybe_drain();
    NTSTATUS pst = 0;
    if (ov) {
        if (!tt_probe_write_range(ov, sizeof *ov, &pst) || !tt_poke(ov, (OVERLAPPED_ *)NULL)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return FALSE;
        }
    }
    if (__builtin_expect((bytes && !tt_probe_write_range(bytes, sizeof *bytes, &pst)) ||
                         (key && !tt_probe_write_range(key, sizeof *key, &pst)), 0)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (ms == 0 && __builtin_expect(bytes && key && ov && !tls_lim_member, 1)) {
        uint64_t pid = 0;
        if (tt_handle_iocp_empty_ms(h, 0x2 /* IO_COMPLETION_MODIFY_STATE */, ~0u, &pid)) {
            tls_iocp_id = pid;
            tt_set_last_error(WAIT_TIMEOUT);
            return FALSE;
        }
    }
    tt::UnwindUndo o_undo(nullptr, iocp_retire_obj, /*at_end=*/true);
    DWORD rights = 0;
    tt_nosuspend_enter();
    tt_object *o = tt_handle_get_ms(h, TT_OBJ_IOCP, &rights);
    if (o) iocp_undo_held(o_undo, o);
    port_region_leave();
    if (__builtin_expect(!o || !bytes || !key || !ov, 0)) {
        tt_set_last_error(o ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE);
        if (o) iocp_oref_drop_unguard(o, o_undo);
        return FALSE;
    }
    if (__builtin_expect(rights && !(rights & 0x2 /* IO_COMPLETION_MODIFY_STATE */), 0)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        iocp_oref_drop_unguard(o, o_undo);
        return FALSE;
    }
    port *p = port_of(o);
    if (__builtin_expect(p && __atomic_load_n(&p->psn_dirty, __ATOMIC_ACQUIRE) != 0, 0))
        ms_psn_pre_dequeue(o);
    packet pk; size_t n;
    uint64_t t100 = ms == INFINITE ? IOCP_INF : (uint64_t)ms * 10000ull;
    int r = port_remove(p, &pk, 1, &n, t100, false);
    if (__builtin_expect(r == PR_OK && n > 0 && p && __atomic_load_n(&p->psn_queued, __ATOMIC_ACQUIRE) != 0, 0))
        ms_psn_on_dequeue(o, &pk, n);
    iocp_oref_drop_unguard(o, o_undo);
    if (__builtin_expect(r != PR_OK, 0)) {
        tt_set_last_error(r == PR_ABANDONED ? 735 /* ERROR_ABANDONED_WAIT_0 */ : WAIT_TIMEOUT);
        return FALSE;
    }
    DWORD b = (DWORD)pk.bytes;
    OVERLAPPED_ *o_ov = (OVERLAPPED_ *)pk.ov;
    if (__builtin_expect(!iocp_mem_writable(bytes, sizeof b) ||
                         !iocp_mem_writable(key, sizeof pk.key) ||
                         !iocp_mem_writable(ov, sizeof o_ov) ||
                         !tt_poke_copy(bytes, &b, sizeof b) ||
                         !tt_poke_copy(key, &pk.key, sizeof pk.key) ||
                         !tt_poke_copy(ov, &o_ov, sizeof o_ov), 0)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (__builtin_expect((int32_t)pk.status < 0, 0)) { ms_set_last_nt_error(pk.status); return FALSE; }
    return TRUE;
}
struct OVERLAPPED_ENTRY_ { ULONG_PTR lpCompletionKey; OVERLAPPED_ *lpOverlapped; ULONG_PTR Internal; DWORD dwNumberOfBytesTransferred; };
/* Slow-path heap buffer for batch dequeues > 64 entries: WINAPI noinline keeps hot TT_NOSP fast paths free of SysV calls / XMM spills. */
static WINAPI __attribute__((noinline)) packet *iocp_alloc_packets(size_t count)
{
    size_t bytes = 0;
    if (__builtin_mul_overflow(count, sizeof(packet), &bytes)) return nullptr;
    return (packet *)malloc(bytes);
}
static WINAPI __attribute__((noinline)) void iocp_free_packets(packet *p) { free(p); }
static TT_AI void iocp_free_packets_unguard(packet *pk, packet *pk_buf, tt::UnwindUndo &undo)
{
    if (__builtin_expect(pk != pk_buf, 0)) {
        tt_nosuspend_enter();
        iocp_undo_end(undo);
        iocp_free_packets(pk);
        port_region_leave();
    }
}
/* alertable: no packet but an APC: the APCs run and it fails with WAIT_IO_COMPLETION; queued packets
 * come first (bug: the port waited on a condition variable, so APCs never ran and
 * WAIT_IO_COMPLETION never came) */
static WINAPI TT_NOSP BOOL tt_GetQueuedCompletionStatusEx(HANDLE h, OVERLAPPED_ENTRY_ *e, ULONG count, ULONG *removed, DWORD ms, BOOL alertable)
{
    iocp_maybe_drain();
    size_t ebytes = 0;
    NTSTATUS pst = 0;
    if (__builtin_expect((removed && !tt_probe_write_range(removed, sizeof *removed, &pst)) ||
                         (e && count && (__builtin_mul_overflow((size_t)count, sizeof *e, &ebytes) || !tt_probe_write_range(e, ebytes, &pst))), 0)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (ms == 0 && __builtin_expect(e && count && removed && !tls_lim_member && !(alertable && tt_apc_due(tt_current())), 1)) {
        uint64_t pid = 0;
        if (tt_handle_iocp_empty_ms(h, 0x2 /* IO_COMPLETION_MODIFY_STATE */, ~0u, &pid)) {
            tls_iocp_id = pid;
            ULONG zero = 0;
            if (__builtin_expect(!tt_poke(removed, zero), 0)) {
                tt_set_last_error(998 /* ERROR_NOACCESS */);
                return FALSE;
            }
            tt_set_last_error(WAIT_TIMEOUT);
            return FALSE;
        }
    }
    tt::UnwindUndo o_undo(nullptr, iocp_retire_obj, /*at_end=*/true);
    DWORD rights = 0;
    tt_nosuspend_enter();
    tt_object *o = tt_handle_get_ms(h, TT_OBJ_IOCP, &rights);
    if (o) iocp_undo_held(o_undo, o);
    port_region_leave();
    if (__builtin_expect(!o || !e || !count || !removed, 0)) {
        if (!o && removed) *removed = 0;
        tt_set_last_error(o ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE);
        if (o) iocp_oref_drop_unguard(o, o_undo);
        return FALSE;
    }
    if (__builtin_expect(rights && !(rights & 0x2 /* IO_COMPLETION_MODIFY_STATE */), 0)) {
        *removed = 0;
        tt_set_last_error(ERROR_ACCESS_DENIED);
        iocp_oref_drop_unguard(o, o_undo);
        return FALSE;
    }
    port *p = port_of(o);
    if (__builtin_expect(p && __atomic_load_n(&p->psn_dirty, __ATOMIC_ACQUIRE) != 0, 0))
        ms_psn_pre_dequeue(o);
    packet pk_buf[64];
    packet *pk = pk_buf;
    tt::UnwindUndo pk_undo(nullptr, iocp_retire_pk, /*at_end=*/true);
    if (__builtin_expect(count > 64, 0)) {
        tt_nosuspend_enter();
        pk = iocp_alloc_packets(count);
        if (pk) iocp_undo_held(pk_undo, pk);
        port_region_leave();
        if (!pk) {
            iocp_oref_drop_unguard(o, o_undo);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    }
    size_t n = 0;
    uint64_t t100 = ms == INFINITE ? IOCP_INF : (uint64_t)ms * 10000ull;
    int r = port_remove(p, pk, count, &n, t100, alertable);
    if (__builtin_expect(r == PR_OK && n > 0 && p && __atomic_load_n(&p->psn_queued, __ATOMIC_ACQUIRE) != 0, 0))
        ms_psn_on_dequeue(o, pk, n);
    iocp_oref_drop_unguard(o, o_undo);
    if (__builtin_expect(r != PR_OK, 0)) {
        iocp_free_packets_unguard(pk, pk_buf, pk_undo);
        ULONG zero = 0;
        if (__builtin_expect(!tt_poke(removed, zero), 0)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return FALSE;
        }
        if (r == PR_ALERTED) run_apcs_now();
        tt_set_last_error(r == PR_ABANDONED ? 735 /* ERROR_ABANDONED_WAIT_0 */ : r == PR_ALERTED ? WAIT_IO_COMPLETION : WAIT_TIMEOUT);
        return FALSE;
    }
    size_t nbytes = n * sizeof(*e);
    bool copy_ok = iocp_mem_writable(removed, sizeof(*removed)) &&
                   (!nbytes || iocp_mem_writable(e, nbytes));
    for (size_t i = 0; copy_ok && i < n; i++) {
        OVERLAPPED_ *o_ov = (OVERLAPPED_ *)pk[i].ov;
        DWORD b = (DWORD)pk[i].bytes;
        if (__builtin_expect(!tt_poke(&e[i].lpCompletionKey, pk[i].key) ||
                             !tt_poke(&e[i].lpOverlapped, o_ov) ||
                             !tt_poke(&e[i].Internal, (ULONG_PTR)pk[i].status) ||
                             !tt_poke(&e[i].dwNumberOfBytesTransferred, b), 0)) { copy_ok = false; break; }
    }
    iocp_free_packets_unguard(pk, pk_buf, pk_undo);
    if (__builtin_expect(!copy_ok, 0)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    ULONG rem_n = (ULONG)n;
    if (__builtin_expect(!tt_poke(removed, rem_n), 0)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_PostQueuedCompletionStatus(HANDLE h, DWORD bytes, ULONG_PTR key, OVERLAPPED_ *ov)
{
    DWORD rights = 0;
    tt_object *o = tt_handle_get_ms(h, TT_OBJ_IOCP, &rights);
    if (__builtin_expect(!o, 0)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (__builtin_expect(rights && !(rights & 0x2 /* IO_COMPLETION_MODIFY_STATE */), 0)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        iocp_oref_drop(o);
        return FALSE;
    }
    int r = iocp_post_wcp_ms(o, key, ov, 0, bytes, 0);
    iocp_oref_drop(o);
    if (__builtin_expect(r < 0, 0)) { tt_set_last_error(ERROR_NO_SYSTEM_RESOURCES); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetFileCompletionNotificationModes(HANDLE h, UCHAR flags)
{
    extern void tt_pipe_transfer_pends(tt_object *o);
    if (flags & ~3u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::Ref o = tt::handle(h, 0);
    if (!o || (o->type != TT_OBJ_FILE && o->type != TT_OBJ_SOCKET && !tt_http_queue_is(o.get()))) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (o->type == TT_OBJ_FILE && !o->u.file.overlapped) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags) __atomic_or_fetch(&o->port_flags, flags, __ATOMIC_RELEASE);
    if (flags & 2u /* FILE_SKIP_SET_EVENT_ON_HANDLE */) {
        __atomic_and_fetch(&o->port_flags, (uint8_t)~0x20u, __ATOMIC_RELEASE);
        if (o->type == TT_OBJ_FILE && o->u.file.pipe) tt_pipe_transfer_pends(o.get());
    }
    return TRUE;
}

/* ================================================================== async transfers */

extern bool tt_pipe_nb_transfer(tt_object *o, int fd, void *buf, DWORD n, bool write, DWORD *status, DWORD *bytes);
extern void tt_pipe_accept_done(tt_object *o, int fd);
extern void tt_pipe_transfer_pends(tt_object *o);
extern void tt_pipe_transfer_done(tt_object *o);
extern bool tt_pipe_is_shared(const tt_object *o);
struct PipeConnFd;
extern PipeConnFd *tt_pipe_conn_fd_acquire(tt_object *o, int *fd_out, DWORD *err_out = nullptr);
extern void tt_pipe_conn_fd_release(PipeConnFd *cf);
extern uint64_t tt_pipe_read_pend_begin(tt_object *o, DWORD n);
extern void tt_pipe_read_pend_end(tt_object *o, DWORD n, uint64_t gen);
extern bool tt_pipe_has_xpw(tt_object *o);
extern bool tt_pipe_xpw_write_busy(tt_object *o);
extern bool tt_pipe_xpw_wait(tt_object *o, int cancel_fd);
extern int tt_pipe_xpw_defer_write(tt_object *o, void *ovp, const void *buf, DWORD n, DWORD *err_out = nullptr);
extern bool tt_pipe_quota_blocked(tt_object *o, DWORD rem);
extern uint64_t tt_pipe_qw_add(tt_object *o, DWORD bytes);
extern void tt_pipe_qw_sub(tt_object *o, DWORD bytes, uint64_t gen);
extern bool tt_pipe_quota_wait(tt_object *o, int fd, DWORD rem, int cancel_fd, bool allow_retry);
struct PipePeerSync { tt_object *peer; uint32_t seq; };
extern PipePeerSync tt_pipe_peer_sync_begin(tt_object *o);
extern void tt_pipe_peer_sync_end(PipePeerSync &s, bool wrote_any);
namespace {
typedef void (WINAPI *completion_t)(DWORD, DWORD, void *);
enum PendState : uint8_t { PS_QUEUED = 0, PS_REACTOR = 1, PS_WORKER = 2, PS_FINISHING = 3 };
/* fd: for named pipes, borrowed from refcounted conn_fd (zero per-op fcntl/close, H8HP-8);
 * for non-pipe/non-sock files (> 2), borrowed from o->u.file.fd (kept open by o->refs until
 * tt_file_object_destroy); only stdio (<= 2) / sockets dup with F_DUPFD_CLOEXEC (owns_fd = true). */
struct pending { tt_object *o; OVERLAPPED_ *ov; void *buf; DWORD n; bool write; int worker_cancel_fd; HANDLE h; int listen_fd = -1; int fd = -1; int accepted = -1;
                 PipeConnFd *conn_fd = nullptr;
                 completion_t apc = nullptr; tt_thread *thread = nullptr; uint64_t issuer = 0 /* tt_issuer() */; bool cancelled = false;
                 bool finishing = false; /* pend_lock: completes it; stays listed until the last use of o, ov and the thread */
                 DWORD cancel_status = ST_CANCELLED; /* set with cancelled (pend_lock): a pipe end's last close says PIPE_BROKEN */
                 DWORD done = 0; /* cumulative bytes transferred across EAGAIN resumptions (pipes) */
                 uint64_t pipe_rd_gen = 0;
                 bool pipe_rd_pend = false;
                 DWORD pipe_qw_bytes = 0;
                 uint64_t pipe_qw_gen = 0;
                 bool skip_pipe_done = false;
                 tt_thread *issuer_th = nullptr;
                 bool inflight_tracked = false;
                 bool busy = false;
                 bool owns_fd = false;
                 bool no_reactor = false;
                 bool untried = false; /* try nb_transfer/accept4 before first poll/epoll */
                 bool wait_uring = false; /* an older op on (o, write) was in uring.cpp when this head queued */
                 PendState state = PS_QUEUED;
                 pending *ahead = nullptr, *behind = nullptr; /* URR-5: per-(o, write/listen) FIFO chain */
                 pending *shard_prev = nullptr, *shard_next = nullptr;
                 pending *dispatch_next = nullptr; /* reactor inbox / worker pool queue / cancel_shard batch */
                 bool in_shard = false;
                 bool counted_queued = false; };
enum { PENDING_POOL_CAP = 64 };
pthread_mutex_t g_pend_pool_lock = PTHREAD_MUTEX_INITIALIZER;
pending *g_pend_pool_head = nullptr;
size_t g_pend_pool_n = 0;
pending *pending_alloc_raw()
{
    if (__atomic_load_n(&g_pend_pool_n, __ATOMIC_RELAXED) > 0) {
        tt::SysvScopedLock l(g_pend_pool_lock);
        if (pending *p = g_pend_pool_head) {
            g_pend_pool_head = p->dispatch_next;
            __atomic_store_n(&g_pend_pool_n, g_pend_pool_n - 1, __ATOMIC_RELAXED);
            return p;
        }
    }
    return static_cast<pending *>(::operator new(sizeof(pending), std::nothrow));
}
pending *pending_alloc(const pending &src)
{
    pending *p = pending_alloc_raw();
    return p ? new (p) pending(src) : nullptr;
}
pending *pending_alloc_accept(tt_object *o, OVERLAPPED_ *ov, HANDLE h, int listen_fd)
{
    pending *p = pending_alloc_raw();
    return p ? new (p) pending{ o, ov, NULL, 0, false, -1, h, listen_fd } : nullptr;
}
void pending_free(pending *p)
{
    if (!p) return;
    p->~pending();
    if (__atomic_load_n(&g_pend_pool_n, __ATOMIC_RELAXED) < PENDING_POOL_CAP) {
        tt::SysvScopedLock l(g_pend_pool_lock);
        if (g_pend_pool_n < PENDING_POOL_CAP) {
            p->dispatch_next = g_pend_pool_head;
            g_pend_pool_head = p;
            __atomic_store_n(&g_pend_pool_n, g_pend_pool_n + 1, __ATOMIC_RELAXED);
            return;
        }
    }
    ::operator delete(p);
}
enum { PEND_SHARDS = 64 };
struct alignas(64) PendShard {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pending *head = nullptr;
    alignas(64) uint32_t active = 0; /* atomic: requests currently listed in this shard */
    uint32_t finishing = 0;          /* atomic: finishing requests in this shard */
    uint32_t queued[2] = { 0, 0 };   /* atomic: non-listen, non-cancelled requests per direction */
};
static_assert(alignof(PendShard) >= 64 && (sizeof(PendShard) % 64) == 0 && offsetof(PendShard, active) >= 64);
PendShard pend_shards[PEND_SHARDS];
inline size_t pend_shard_idx(const tt_object *o)
{
    uintptr_t p = (uintptr_t)o;
    return (size_t)(((p >> 5) ^ (p >> 11) ^ (p >> 17)) & (PEND_SHARDS - 1u));
}
inline PendShard &pend_shard_for(const tt_object *o) { return pend_shards[pend_shard_idx(o)]; }
inline pending *pend_find_tail_locked(PendShard &S, const tt_object *o, bool write, bool is_listen)
{
    for (pending *q = S.head; q; q = q->shard_next) {
        if (q->o != o || q->cancelled || q->behind) continue;
        if (is_listen ? (q->listen_fd >= 0) : (q->listen_fd < 0 && q->write == write))
            return q;
    }
    return nullptr;
}
inline void pend_push_with_tail_locked(PendShard &S, pending *p, pending *tail)
{
    if (tail) {
        p->ahead = tail;
        tail->behind = p;
    }
    if (p->listen_fd < 0) {
        p->counted_queued = true;
        __atomic_add_fetch(&S.queued[p->write ? 1 : 0], 1u, __ATOMIC_RELEASE);
    }
    p->shard_prev = nullptr;
    p->shard_next = S.head;
    if (S.head) S.head->shard_prev = p;
    S.head = p;
    p->in_shard = true;
    __atomic_add_fetch(&S.active, 1u, __ATOMIC_SEQ_CST);
}
static inline bool iocp_signal_eventfd(int fd)
{
    tt::KeepErrno ke;
    uint64_t one = 1;
    ssize_t w;
    do { w = write(fd, &one, sizeof one); } while (w < 0 && errno == EINTR);
    return w == (ssize_t)sizeof one || (w < 0 && errno == EAGAIN);
}
static inline void iocp_drain_eventfd(int fd)
{
    tt::KeepErrno ke;
    uint64_t evv = 0;
    ssize_t r;
    do { r = read(fd, &evv, sizeof evv); } while (r < 0 && errno == EINTR);
}
inline pending *pend_erase_and_promote_locked(PendShard &S, pending *p, PendState next_state, int next_cancel_fd)
{
    pending *a = p->ahead, *b = p->behind;
    p->ahead = p->behind = nullptr;
    if (a) a->behind = b;
    pending *promoted = nullptr;
    if (b) {
        b->ahead = a;
        if (!a && !b->cancelled) {
            if (p->wait_uring) b->wait_uring = true;
            b->untried = true;
            b->state = next_state;
            b->worker_cancel_fd = (next_state == PS_WORKER) ? next_cancel_fd : -1;
            promoted = b;
        }
    }
    if (!p->in_shard) return promoted;
    p->in_shard = false;
    if (p->counted_queued) {
        p->counted_queued = false;
        __atomic_sub_fetch(&S.queued[p->write ? 1 : 0], 1u, __ATOMIC_RELEASE);
    }
    if (p->shard_prev) p->shard_prev->shard_next = p->shard_next;
    else S.head = p->shard_next;
    if (p->shard_next) p->shard_next->shard_prev = p->shard_prev;
    p->shard_prev = p->shard_next = nullptr;
    __atomic_sub_fetch(&S.active, 1u, __ATOMIC_SEQ_CST);
    return promoted;
}
inline void pend_erase_locked(PendShard &S, pending *p)
{
    (void)pend_erase_and_promote_locked(S, p, PS_QUEUED, -1);
}
inline bool pend_queued(const tt_object *o, bool write)
{
    if (__builtin_expect(__atomic_load_n(&o->async_io_inflight, __ATOMIC_ACQUIRE) == 0, 1)) return false;
    PendShard &S = pend_shard_for(o);
    if (__builtin_expect(__atomic_load_n(&S.queued[write ? 1 : 0], __ATOMIC_ACQUIRE) == 0, 1)) return false;
    tt::SysvScopedLock l(S.lock);
    for (const pending *p = S.head; p; p = p->shard_next)
        if (p->o == o && p->write == write && p->listen_fd < 0 && !p->cancelled) return true;
    return false;
}
void inflight_begin(pending *p)
{
    p->inflight_tracked = true;
    __atomic_add_fetch(&p->o->async_io_inflight, 1u, __ATOMIC_SEQ_CST);
    if (p->issuer_th) {
        tt_thread_ref(p->issuer_th);
        __atomic_add_fetch(&p->issuer_th->async_io_inflight, 1u, __ATOMIC_SEQ_CST);
    }
}
void inflight_end(pending *p)
{
    if (!p->inflight_tracked) return;
    p->inflight_tracked = false;
    __atomic_sub_fetch(&p->o->async_io_inflight, 1u, __ATOMIC_RELEASE);
    if (p->issuer_th) {
        tt_thread *th = p->issuer_th;
        p->issuer_th = nullptr;
        __atomic_sub_fetch(&th->async_io_inflight, 1u, __ATOMIC_RELEASE);
        tt_thread_unref(th);
    }
}
/* cancelled operations taken off the pending lists (both engines) whose completion is not posted yet; cancel_seq
 * (futex) moves when one is, for the waiters in cancel_wait */
uint32_t cancel_left, cancel_seq, cancel_waiters;   /* cancel_waiters: a flag, each waiter sets it, a waker clears it */
}
uint32_t tt_iocp_lock_sleepers(tt_object *o) { port *p = port_of(o); return p ? __atomic_load_n(&p->lock, __ATOMIC_ACQUIRE) >> 1 : 0; }   /* TitaniaTestWaitQueued */
/* TITANIA_TEST_IO_PAUSE=<ms>,... + TITANIA_TEST_HOOKS=1: 0: a completer pauses before it publishes a completion,
 * 1: before it lets go of the object: the two moments the program's next call may fall into; 2: LockFileEx and a request
 * for the ring or a thread of its own pause before they are waited for, and the last CloseHandle before it releases what the file holds;
 * 3: a primary thread that ends, once its creator has its exit code (process_suspend.cpp); pipe.cpp: 4: a blocking write
 * that is queued, before it sleeps, 5: the thread that finishes it, before it wakes it, 6: ConnectNamedPipe that listens,
 * 7: a thread that has completed a connection's requests, before it counts itself out, 8: after that, before it looks for sleepers,
 * and who waits for it, between its look at the count and its sleep, 9: a blocking write that was taken back out of the queue;
 * 10: tt_test_until_closed; 11: a completion between the program's view of it (status, event) and its packet or APC;
 * 12: a thread that has handed a packet to one that sleeps in the port, or closed the port, before it wakes it;
 * 13: a read or write that found an older one waiting, before it is listed behind it;
 * 14: pipe.cpp: a read for which the rest of a message is there, once it has found an older one waiting */
static int test_io_pause_table[15];
static pthread_once_t test_io_pause_once = PTHREAD_ONCE_INIT;
static void test_io_pause_init(void)
{
    const char *hooks = getenv("TITANIA_TEST_HOOKS"), *e = getenv("TITANIA_TEST_IO_PAUSE");
    if (hooks && !strcmp(hooks, "1") && e)
        sscanf(e, "%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d",
               &test_io_pause_table[0], &test_io_pause_table[1], &test_io_pause_table[2], &test_io_pause_table[3], &test_io_pause_table[4],
               &test_io_pause_table[5], &test_io_pause_table[6], &test_io_pause_table[7], &test_io_pause_table[8], &test_io_pause_table[9],
               &test_io_pause_table[10], &test_io_pause_table[11], &test_io_pause_table[12], &test_io_pause_table[13], &test_io_pause_table[14]);
}
bool tt_test_io_pauses_on = false;
__attribute__((constructor(101))) static void init_test_io_pauses_on(void)
{
    const char *hooks = getenv("TITANIA_TEST_HOOKS"), *e = getenv("TITANIA_TEST_IO_PAUSE");
    tt_test_io_pauses_on = hooks && !strcmp(hooks, "1") && e != nullptr;
}
static __attribute__((noinline, cold)) int test_io_pause_ms(int when)
{
    pthread_once(&test_io_pause_once, test_io_pause_init);
    return test_io_pause_table[when];
}
__attribute__((noinline, cold)) void tt_test_io_pause_slow(int when)
{
    int ms = test_io_pause_ms(when);
    if (__builtin_expect(ms > 0, 0)) { tt::KeepErrno ke; usleep((useconds_t)ms * 1000u); }
}
void tt_test_io_pause(int when)
{
    tt_test_io_pause_if_on(when);
}
__attribute__((noinline, cold)) void tt_test_until_closed_slow(const tt_object *o)
{
    int ms = test_io_pause_ms(10);
    if (__builtin_expect(ms <= 0, 1)) return;
    tt::KeepErrno ke;
    while (ms-- > 0 && !tt_io_closed(o)) usleep(1000);
    usleep(10000);   /* the close takes the queue's lock right after the mark: let it be first */
}
void tt_cancel_wake(void)   /* something cancel_wait looks at is done */
{
    if (!tt_sleep_flag_take(&cancel_waiters)) return;
    __atomic_add_fetch(&cancel_seq, 1u, __ATOMIC_SEQ_CST);
    tt::KeepErrno ke;
    syscall(SYS_futex, &cancel_seq, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL, NULL, 0);
}
/* both on one thread, which cannot be stopped in between (util/completing.h; bug: a terminated one left cancel_left raised,
 * and every later CancelIoEx took its 100 ms) */
void tt_cancel_finishing(bool begin)
{
    if (begin) { tt_nosuspend_enter(); __atomic_add_fetch(&cancel_left, 1u, __ATOMIC_SEQ_CST); return; }
    __atomic_sub_fetch(&cancel_left, 1u, __ATOMIC_SEQ_CST);
    tt_cancel_wake();
    tt_nosuspend_leave();
}
namespace {

DWORD errno_status(int e)
{
    if (e == EPIPE || e == ECONNRESET) return ST_PIPE_BROKEN;
    if (e == EAGAIN) return ST_PENDING;
    if (tt_errno_to_win(e) == 112 /* ERROR_DISK_FULL */) return 0xC000007F;   /* STATUS_DISK_FULL */
    if (e == EFAULT) return 0xC0000005;   /* STATUS_ACCESS_VIOLATION */
    if (e == EBADF) return 0xC0000008;    /* STATUS_INVALID_HANDLE */
    if (e == ENOMEM) return 0xC0000017;   /* STATUS_NO_MEMORY */
    if (e == ECANCELED) return ST_CANCELLED;
    return 0xC0000185;                    /* STATUS_IO_DEVICE_ERROR */
}
/* one transfer attempt on a ready fd: true when it finished (status/bytes set) */
bool transfer(int fd, pending *p, DWORD *status, DWORD *bytes, bool *need_cow = nullptr)
{
    tt::KeepErrno ke;
    ssize_t r;
    do r = p->write ? write(fd, p->buf, p->n) : read(fd, p->buf, p->n); while (r < 0 && errno == EINTR);
    if (r < 0 && !p->write && errno == EFAULT) {
        if (need_cow) { *need_cow = true; return false; }
        (void)tt_vm_cow_materialize(p->buf, p->n);   /* PRACE-2: retry once even if another thread materialized first */
        do r = read(fd, p->buf, p->n); while (r < 0 && errno == EINTR);
    }
    if (r < 0 && errno == EAGAIN) return false;
    if (r < 0) { *status = errno_status(errno); *bytes = 0; return true; }
    if (r == 0 && !p->write && p->n) { *status = ST_PIPE_BROKEN; *bytes = 0; return true; }   /* the writer closed: ERROR_BROKEN_PIPE */
    *status = 0; *bytes = (DWORD)r;
    return true;
}
/* Sharded O_NONBLOCK toggle locks for non-overlapped/stdio fds lacking RWF_NOWAIT; overlapped fds
 * (> 2) keep O_NONBLOCK persistently (FD_NONBLOCK_SET) so the io_uring reaper does zero locks/fcntls. */
struct alignas(64) nb_lock_bucket { pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER; };
nb_lock_bucket nb_locks[64];
/* Map stdio fds (<= 2, which share one terminal open file description) to shared bucket 0 */
inline pthread_mutex_t &nb_lock_for(int fd) { return nb_locks[fd <= 2 ? 0u : (1u + ((unsigned)fd % 63u))].m; }
bool nb_transfer(int fd, pending *p, DWORD *status, DWORD *bytes)
{
    tt::KeepErrno ke;
    /* named pipe ends: messages, partial message reads (STATUS_BUFFER_OVERFLOW), disconnects (pipe.cpp) */
    if (p->o->type == TT_OBJ_FILE && p->o->u.file.pipe) {
        *bytes = p->done;
        bool fin = tt_pipe_nb_transfer(p->o, fd, p->buf, p->n, p->write, status, bytes);
        if (!fin) p->done = *bytes;
        return fin;
    }
    if (fd_is_socket(p->o, fd)) {
        ssize_t r;
        do r = p->write ? send(fd, p->buf, p->n, MSG_DONTWAIT | MSG_NOSIGNAL) : recv(fd, p->buf, p->n, MSG_DONTWAIT); while (r < 0 && errno == EINTR);
        if (r < 0 && !p->write && errno == EFAULT) {
            (void)tt_vm_cow_materialize(p->buf, p->n);   /* PRACE-2 */
            do r = recv(fd, p->buf, p->n, MSG_DONTWAIT); while (r < 0 && errno == EINTR);
        }
        if (r < 0 && errno == EAGAIN) return false;
        if (r < 0) { *status = errno_status(errno); *bytes = 0; return true; }
        if (r == 0 && !p->write && p->n) { *status = ST_PIPE_BROKEN; *bytes = 0; return true; }
        *status = 0; *bytes = (DWORD)r;
        return true;
    }
    if (p->o->type == TT_OBJ_FILE && !(__atomic_load_n(&p->o->u.file.waits, __ATOMIC_RELAXED) & tt::SyncIo::NO_NOWAIT)) {
        struct iovec v = { p->buf, p->n };
        ssize_t r;
        do r = p->write ? pwritev2(fd, &v, 1, -1, RWF_NOWAIT) : preadv2(fd, &v, 1, -1, RWF_NOWAIT); while (r < 0 && errno == EINTR);
        if (r < 0 && !p->write && errno == EFAULT) {
            (void)tt_vm_cow_materialize(p->buf, p->n);   /* PRACE-2 */
            do r = preadv2(fd, &v, 1, -1, RWF_NOWAIT); while (r < 0 && errno == EINTR);
        }
        if (r >= 0) {
            if (r == 0 && !p->write && p->n) { *status = ST_PIPE_BROKEN; *bytes = 0; return true; }
            *status = 0; *bytes = (DWORD)r;
            return true;
        }
        if (errno == EAGAIN) return false;
        if (errno != EOPNOTSUPP && errno != EINVAL && errno != ENOSYS) { *status = errno_status(errno); *bytes = 0; return true; }
        __atomic_or_fetch(&p->o->u.file.waits, tt::SyncIo::NO_NOWAIT, __ATOMIC_RELAXED);
    }
    if (p->o->type == TT_OBJ_FILE && p->o->u.file.overlapped && p->o->u.file.fd > 2) {
        if (!(__atomic_load_n(&p->o->u.file.waits, __ATOMIC_ACQUIRE) & FD_NONBLOCK_SET)) {
            tt::SysvScopedLock l(nb_lock_for(p->o->u.file.fd));
            if (!(__atomic_load_n(&p->o->u.file.waits, __ATOMIC_RELAXED) & FD_NONBLOCK_SET)) {
                int fl = fcntl(fd, F_GETFL);
                if (fl >= 0 && ((fl & O_NONBLOCK) || !fcntl(fd, F_SETFL, fl | O_NONBLOCK)))
                    __atomic_or_fetch(&p->o->u.file.waits, FD_NONBLOCK_SET, __ATOMIC_RELEASE);
            }
        }
        if (__atomic_load_n(&p->o->u.file.waits, __ATOMIC_ACQUIRE) & FD_NONBLOCK_SET)
            return transfer(fd, p, status, bytes);
    }
    int lfd = p->o->type == TT_OBJ_FILE && p->o->u.file.fd >= 0 ? p->o->u.file.fd : fd;
    auto locked_transfer = [&](bool *need_cow) -> bool {
        tt::SysvScopedLock l(nb_lock_for(lfd));
        int fl = fcntl(fd, F_GETFL); bool nb = fl < 0 || (fl & O_NONBLOCK);
        if (!nb) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        bool done = transfer(fd, p, status, bytes, need_cow);
        if (!nb) fcntl(fd, F_SETFL, fl);
        return done;
    };
    bool need_cow = false;
    bool done = locked_transfer(&need_cow);
    if (need_cow) {
        (void)tt_vm_cow_materialize(p->buf, p->n);   /* PRACE-2 */
        bool retry_cow = false;
        done = locked_transfer(&retry_cow);
        if (retry_cow) { *status = errno_status(EFAULT); *bytes = 0; done = true; }
    }
    return done;
}
/* ConnectNamedPipe: wait for a client on the (non-blocking) listening socket; the end gets its socket
 * after the completion (tt_pipe_accept_done), so a transfer waiting for it finds the connect done */
DWORD accept_client(pending *p, int cancel_fd)
{
    for (;;) {
        if (__atomic_load_n(&p->cancelled, __ATOMIC_ACQUIRE)) return __atomic_load_n(&p->cancel_status, __ATOMIC_ACQUIRE);
        struct pollfd pf[2] = { { p->listen_fd, POLLIN, 0 }, { cancel_fd, POLLIN, 0 } };
        if (poll(pf, 2, -1) < 0) { if (errno == EINTR) continue; return 0xC0000185; }
        if (pf[1].revents) {
            iocp_drain_eventfd(cancel_fd);
            if (__atomic_load_n(&p->cancelled, __ATOMIC_ACQUIRE)) return __atomic_load_n(&p->cancel_status, __ATOMIC_ACQUIRE);
            continue;
        }
        int c = accept4(p->listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (c >= 0) { p->accepted = c; return 0; }
        if (errno != EAGAIN && errno != EINTR && errno != ECONNABORTED) return 0xC0000185;
    }
}
struct ex_apc { completion_t fn; DWORD err, bytes; void *ov; };
WINAPI void ex_apc_thunk(ULONG_PTR a)
{
    ex_apc *x = (ex_apc *)a;
    ex_apc c = *x;
    free(x);
    if (c.fn && tt_code_callable((const void *)c.fn)) c.fn(c.err, c.bytes, c.ov);
}
void complete_io_apc_impl(tt_thread *th, completion_t apc, void *ov, DWORD nt_status, DWORD bytes)
{
    /* a warning is no error for the routine (10.0.26100: own-tests wave_1348:740, a message longer than the buffer) */
    const DWORD err = nt_status && nt_status >> 30 != 2 ? (nt_status == ST_END_OF_FILE ? 38u /* ERROR_HANDLE_EOF */ : ::tt_ntstatus_to_dos_error((NTSTATUS)nt_status)) : 0u;
    struct tt_apc *a = apc ? tt_apc_hold(th, ex_apc_thunk, ex_apc{ apc, err, bytes, ov }) : nullptr;
    tt_ov_store(ov, nt_status, bytes);
    ov_wake_if_needed((OVERLAPPED_ *)ov);
    tt_apc_let_go(th, a);
}
/* ReadFileEx/WriteFileEx: the OVERLAPPED and an APC to the issuing thread; otherwise the usual completion */
void complete_pending(pending *p, DWORD status, DWORD bytes)
{
    if (p->apc && p->thread) complete_io_apc_impl(p->thread, p->apc, p->ov, status, bytes);
    else tt_overlapped_complete(p->o, p->ov, status, bytes, false);
}
/* io_uring readiness (uring.cpp): the fd is ready, transfer without blocking */
bool uring_ready(void *ctx, int revents, DWORD *status, DWORD *bytes)
{
    pending *p = (pending *)ctx;
    if (p->listen_fd >= 0) {
        int c = accept4(p->listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (c >= 0) { p->accepted = c; *status = 0; *bytes = 0; return true; }
        if (errno == EAGAIN || errno == EINTR || errno == ECONNABORTED) return false;
        *status = 0xC0000185; return true;
    }
    int fd = p->fd;
    if (revents & POLLNVAL) { *status = ST_PIPE_BROKEN; *bytes = 0; return true; }
    bool done = nb_transfer(fd, p, status, bytes);
    if (!done && (revents & (POLLERR | POLLHUP)) && !p->write) { *status = p->done ? 0 : ST_PIPE_BROKEN; *bytes = p->done; return true; }
    return done;
}
inline bool ov_has_event(const OVERLAPPED_ *ov)
{
    if (!ov) return false;
    if (tt_is_nt_req(ov)) return ((const tt_nt_req *)ov)->ev != nullptr;
    void *hevp = nullptr;
    tt_peek_ptr(&ov->hEvent, &hevp);
    return ((uintptr_t)hevp & ~(uintptr_t)1) != 0;
}
/* a pipe end is signaled again (pipe.cpp's tt_pipe_busy) */
inline void transfer_done(tt_object *o, bool skip = false)
{
    if (!skip && o->type == TT_OBJ_FILE && o->u.file.pipe) tt_pipe_transfer_done(o);
}
inline void clear_busy(pending *p)
{
    if (!p->busy) return;
    p->busy = false;
    tt_obj_lock(p->o);
    if (__atomic_sub_fetch(&p->o->nt_busy, 1u, __ATOMIC_ACQ_REL) == 0) tt_obj_wake_locked(p->o);
    tt_obj_unlock(p->o);
}
inline void release_pending_fd(pending *p)
{
    if (p->conn_fd) {
        tt_pipe_conn_fd_release(p->conn_fd);
        p->conn_fd = nullptr;
        p->fd = -1;
        p->owns_fd = false;
    } else if (p->owns_fd && p->fd >= 0) {
        tt::KeepErrno ke;
        close(p->fd);
        p->fd = -1;
        p->owns_fd = false;
    } else {
        p->fd = -1;
    }
}
void uring_done(void *ctx)
{
    pending *p = (pending *)ctx;
    if (p->listen_fd >= 0) {
        transfer_done(p->o, p->skip_pipe_done);
        tt_pipe_accept_done(p->o, p->accepted);   /* the reaper completed the ConnectNamedPipe */
    } else {
        transfer_done(p->o, p->skip_pipe_done);
        if (p->pipe_rd_pend) tt_pipe_read_pend_end(p->o, p->n, p->pipe_rd_gen);
    }
    clear_busy(p);
    release_pending_fd(p);
    pending_free(p);
}

/* Complete a PendShard head op and atomically promote its next FIFO follower (if any).
 * tt_object_release runs BEFORE S.finishing-- + tt_cancel_wake so CloseHandle sees the
 * pipe instance destroyed as soon as cancel_wait returns. */
pending *complete_and_promote(pending *p, DWORD status, DWORD bytes, PendState next_state, int next_cancel_fd)
{
    PendShard &S = pend_shard_for(p->o);
    if (p->pipe_qw_bytes) { tt_pipe_qw_sub(p->o, p->pipe_qw_bytes, p->pipe_qw_gen); p->pipe_qw_bytes = 0; }
    if (status == ST_PIPE_CLOSING) status = ST_PIPE_BROKEN;   /* it pended (q1440.broken.write.*.overlapped.other_end_closed: C000014B) */
    {
        tt::SysvScopedLock l(S.lock);
        p->state = PS_FINISHING;
        p->finishing = true;
        p->worker_cancel_fd = -1;
        __atomic_add_fetch(&S.finishing, 1u, __ATOMIC_SEQ_CST);
    }
    if (next_cancel_fd >= 0) iocp_drain_eventfd(next_cancel_fd);
    tt_test_io_pause_if_on(0);
    complete_pending(p, status, bytes);
    clear_busy(p);
    if (p->listen_fd >= 0) {
        transfer_done(p->o, p->skip_pipe_done);
        tt_pipe_accept_done(p->o, p->accepted);
    } else {
        transfer_done(p->o, p->skip_pipe_done);
        if (p->pipe_rd_pend) tt_pipe_read_pend_end(p->o, p->n, p->pipe_rd_gen);
    }
    release_pending_fd(p);
    inflight_end(p);
    tt_test_io_pause_if_on(1);
    tt_object *rel_o = p->o;
    pending *next = nullptr;
    {
        tt::SysvScopedLock l(S.lock);
        next = pend_erase_and_promote_locked(S, p, next_state, next_cancel_fd);
        tt_cancel_finishing(true);
    }
    tt_object_release(rel_o);
    __atomic_sub_fetch(&S.finishing, 1u, __ATOMIC_SEQ_CST);
    tt_cancel_finishing(false);
    pending_free(p);
    return next;
}

/* Shared fallback epoll reactor (used for non-quota/non-xpw readiness & ConnectNamedPipe when
 * io_uring is unavailable, and for non-blocking heads promoted out of a quota-wait chain) plus
 * a reusable idle-cached worker pool (used only for blocking pipe_quota_wait / xpw_write_busy /
 * epoll-EPERM fds). Eliminates per-op pthread_create + 64 KiB mmap + eventfd explosion (H46-PRF-01). */
struct EpollSlot {
    int fd = -1;
    pending *rd = nullptr, *wr = nullptr, *acc = nullptr;
    uint32_t armed_events = 0;   /* currently armed kernel mask (0 when disarmed by EPOLLONESHOT) */
    bool in_epoll = false;       /* fd currently registered in g_reactor.epfd */
    bool dispatching = false;
    bool in_idle = false;
    EpollSlot *next = nullptr;
    EpollSlot *idle_prev = nullptr, *idle_next = nullptr;
};
struct AsyncReactor {
    alignas(64) int state = 0;        /* 0 = untried, 1 = ready, -1 = unavailable */
    int epfd = -1;
    int kick_fd = -1;
    alignas(64) pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pending *inbox_head = nullptr, *inbox_tail = nullptr;
    std::vector<int> cancel_fds;
    bool cancel_all = false;
    alignas(64) uint32_t kicked = 0;
    uint32_t cancel_dirty = 0;
};
AsyncReactor g_reactor;

struct AsyncPool {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pending *q_head = nullptr, *q_tail = nullptr;
    uint32_t idle = 0;
    uint32_t starting = 0;
    uint32_t reserved = 0;
    uint32_t total = 0;
    uint32_t wake_seq = 0;
};
AsyncPool g_pool;

bool reactor_ensure(void);
void reactor_submit(pending *p);
bool pool_reserve(void);
void pool_unreserve(void);
void pool_submit(pending *p);

void reactor_kick(void)
{
    if (!__atomic_exchange_n(&g_reactor.kicked, 1u, __ATOMIC_SEQ_CST))
        (void)iocp_signal_eventfd(g_reactor.kick_fd);
}

void reactor_submit(pending *p)
{
    p->dispatch_next = nullptr;
    {
        tt::SysvScopedLock l(g_reactor.lock);
        if (g_reactor.inbox_tail) g_reactor.inbox_tail->dispatch_next = p;
        else g_reactor.inbox_head = p;
        g_reactor.inbox_tail = p;
    }
    reactor_kick();
}

void *reactor_main(void *)
{
    pthread_setname_np(pthread_self(), "tt-iocp-ep");
    constexpr size_t BUCKETS = 256;
    constexpr size_t IDLE_CACHE_MAX = 256;
    constexpr size_t FREE_CACHE_MAX = 64;
    EpollSlot *buckets[BUCKETS] = {};
    EpollSlot *idle_head = nullptr, *idle_tail = nullptr;
    size_t idle_count = 0;
    EpollSlot *free_head = nullptr;
    size_t free_count = 0;
    auto bucket_of = [](int fd) -> size_t { return ((size_t)(unsigned)fd * 2654435761u) & (BUCKETS - 1u); };
    auto alloc_slot = [&]() -> EpollSlot * {
        if (free_head) {
            EpollSlot *s = free_head;
            free_head = s->next;
            free_count--;
            *s = EpollSlot{};
            return s;
        }
        return new (std::nothrow) EpollSlot();
    };
    auto recycle_slot = [&](EpollSlot *s) {
        if (free_count < FREE_CACHE_MAX) {
            s->next = free_head;
            free_head = s;
            free_count++;
        } else {
            delete s;
        }
    };
    auto idle_unlink = [&](EpollSlot *s) {
        if (!s->in_idle) return;
        if (s->idle_prev) s->idle_prev->idle_next = s->idle_next;
        else idle_head = s->idle_next;
        if (s->idle_next) s->idle_next->idle_prev = s->idle_prev;
        else idle_tail = s->idle_prev;
        s->idle_prev = s->idle_next = nullptr;
        s->in_idle = false;
        idle_count--;
    };
    auto find_slot = [&](int fd) -> EpollSlot * {
        for (EpollSlot *s = buckets[bucket_of(fd)]; s; s = s->next)
            if (s->fd == fd) return s;
        return nullptr;
    };
    auto erase_slot = [&](int fd) {
        EpollSlot **pp = &buckets[bucket_of(fd)];
        while (*pp) {
            if ((*pp)->fd == fd) {
                EpollSlot *s = *pp;
                idle_unlink(s);
                *pp = s->next;
                recycle_slot(s);
                return;
            }
            pp = &(*pp)->next;
        }
    };
    auto idle_push = [&](EpollSlot *s) {
        if (s->in_idle) return;
        s->idle_prev = idle_tail;
        s->idle_next = nullptr;
        if (idle_tail) idle_tail->idle_next = s;
        else idle_head = s;
        idle_tail = s;
        s->in_idle = true;
        idle_count++;
        while (idle_count > IDLE_CACHE_MAX && idle_head) {
            EpollSlot *old = idle_head;
            if (old->in_epoll) (void)epoll_ctl(g_reactor.epfd, EPOLL_CTL_DEL, old->fd, nullptr);
            erase_slot(old->fd);
        }
    };
    auto sync_slot = [&](EpollSlot *s) -> bool {
        uint32_t want = ((s->rd || s->acc) ? (uint32_t)EPOLLIN : 0u) | (s->wr ? (uint32_t)EPOLLOUT : 0u);
        if (!want) {
            if (s->in_epoll)
                (void)epoll_ctl(g_reactor.epfd, EPOLL_CTL_DEL, s->fd, nullptr);
            erase_slot(s->fd);
            return true;
        }
        if (s->in_epoll && want == s->armed_events) return true;
        struct epoll_event ev = {};
        ev.events = want | EPOLLONESHOT;
        ev.data.fd = s->fd;
        if (s->in_epoll) {
            if (epoll_ctl(g_reactor.epfd, EPOLL_CTL_MOD, s->fd, &ev) == 0) {
                s->armed_events = want;
                return true;
            }
            if (errno != ENOENT) return false;
            /* Old FD was closed and this number reused for a new file description: re-add. */
            s->in_epoll = false;
            s->armed_events = 0;
        }
        if (epoll_ctl(g_reactor.epfd, EPOLL_CTL_ADD, s->fd, &ev) < 0) return false;
        s->in_epoll = true;
        s->armed_events = want;
        return true;
    };
    auto arm_op = [&](pending *p) -> bool {
        int fd = p->listen_fd >= 0 ? p->listen_fd : p->fd;
        EpollSlot *s = find_slot(fd);
        if (!s) {
            s = alloc_slot();
            if (!s) return false;
            s->fd = fd;
            size_t b = bucket_of(fd);
            s->next = buckets[b];
            buckets[b] = s;
        } else {
            idle_unlink(s);
        }
        pending **dst = p->listen_fd >= 0 ? &s->acc : (p->write ? &s->wr : &s->rd);
        if (*dst != nullptr) return false;   /* duplicate fd from a distinct tt_object: fall back to pool worker */
        *dst = p;
        if (s->dispatching) return true;
        if (!sync_slot(s)) {
            *dst = nullptr;
            if (!s->rd && !s->wr && !s->acc) {
                if (s->in_epoll)
                    (void)epoll_ctl(g_reactor.epfd, EPOLL_CTL_DEL, s->fd, nullptr);
                erase_slot(fd);
            }
            return false;
        }
        return true;
    };
    auto process_chain = [&](pending *p) {
        while (p) {
            PendShard &S = pend_shard_for(p->o);
            DWORD status = ST_CANCELLED, bytes = 0;
            bool fin = false;
            if (__atomic_load_n(&p->cancelled, __ATOMIC_ACQUIRE)) {
                status = __atomic_load_n(&p->cancel_status, __ATOMIC_ACQUIRE);
                fin = true;
            } else if (p->listen_fd >= 0) {
                if (p->untried) {
                    p->untried = false;
                    int c = accept4(p->listen_fd, NULL, NULL, SOCK_CLOEXEC);
                    if (c >= 0) { p->accepted = c; status = 0; bytes = 0; fin = true; }
                    else if (errno != EAGAIN && errno != EINTR && errno != ECONNABORTED) { status = 0xC0000185; fin = true; }
                }
            } else if (p->untried) {
                p->untried = false;
                DWORD prev_done = p->done;
                fin = nb_transfer(p->fd, p, &status, &bytes);
                if (!fin && p->pipe_qw_bytes && p->done > prev_done) {
                    DWORD d = p->done - prev_done;
                    if (d > p->pipe_qw_bytes) d = p->pipe_qw_bytes;
                    tt_pipe_qw_sub(p->o, d, p->pipe_qw_gen);
                    p->pipe_qw_bytes -= d;
                }
            }
            if (fin) {
                p = complete_and_promote(p, status, bytes, PS_REACTOR, -1);
                continue;
            }
            bool pipe_end = p->listen_fd < 0 && p->o->type == TT_OBJ_FILE && p->o->u.file.pipe;
            bool need_worker = pipe_end && p->write &&
                               (tt_pipe_xpw_write_busy(p->o) || tt_pipe_quota_blocked(p->o, p->n - p->done));
            if (!need_worker && !p->no_reactor && arm_op(p)) break;
            if (!need_worker) p->no_reactor = true;
            if (pool_reserve()) {
                bool was_cancelled = false;
                {
                    tt::SysvScopedLock l(S.lock);
                    if (p->cancelled) {
                        status = __atomic_load_n(&p->cancel_status, __ATOMIC_ACQUIRE);
                        was_cancelled = true;
                    } else {
                        p->state = PS_WORKER;
                        p->worker_cancel_fd = -1;
                    }
                }
                if (was_cancelled) {
                    pool_unreserve();
                    p = complete_and_promote(p, status, 0, PS_REACTOR, -1);
                    continue;
                }
                pool_submit(p);
                break;
            }
            p = complete_and_promote(p, 0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */, 0, PS_REACTOR, -1);
        }
    };
    auto handle_ready = [&](EpollSlot *s, pending *p, uint32_t revents) {
        DWORD status = ST_CANCELLED, bytes = 0;
        bool fin = false;
        if (__atomic_load_n(&p->cancelled, __ATOMIC_ACQUIRE)) {
            status = __atomic_load_n(&p->cancel_status, __ATOMIC_ACQUIRE);
            fin = true;
        } else if (p->listen_fd >= 0) {
            int c = accept4(p->listen_fd, NULL, NULL, SOCK_CLOEXEC);
            if (c >= 0) { p->accepted = c; status = 0; bytes = 0; fin = true; }
            else if (errno != EAGAIN && errno != EINTR && errno != ECONNABORTED) { status = 0xC0000185; fin = true; }
        } else {
            bool pipe_end = p->o->type == TT_OBJ_FILE && p->o->u.file.pipe;
            if ((revents & EPOLLERR) && !pipe_end) {
                status = p->write ? ST_PIPE_CLOSING : (p->done ? 0 : ST_PIPE_BROKEN);
                bytes = p->done;
                fin = true;
            } else {
                DWORD prev_done = p->done;
                fin = nb_transfer(p->fd, p, &status, &bytes);
                if (!fin && p->pipe_qw_bytes && p->done > prev_done) {
                    DWORD d = p->done - prev_done;
                    if (d > p->pipe_qw_bytes) d = p->pipe_qw_bytes;
                    tt_pipe_qw_sub(p->o, d, p->pipe_qw_gen);
                    p->pipe_qw_bytes -= d;
                }
                if (!fin && (revents & EPOLLERR)) {
                    status = p->write ? ST_PIPE_CLOSING : (p->done ? 0 : ST_PIPE_BROKEN);
                    bytes = p->done;
                    fin = true;
                }
                if (!fin && (revents & EPOLLHUP) && !p->write) {
                    status = p->done ? 0 : ST_PIPE_BROKEN;
                    bytes = p->done;
                    fin = true;
                }
            }
        }
        if (fin) {
            if (p->owns_fd && p->fd >= 0 && s && s->in_epoll) {
                (void)epoll_ctl(g_reactor.epfd, EPOLL_CTL_DEL, p->fd, nullptr);
                s->in_epoll = false;
            }
            pending *next = complete_and_promote(p, status, bytes, PS_REACTOR, -1);
            process_chain(next);
        } else {
            p->untried = false;
            process_chain(p);
        }
    };
    struct epoll_event evs[64];
    std::vector<int> cfds;
    bool kick_fired = true;
    for (;;) {
        if (kick_fired || __atomic_load_n(&g_reactor.kicked, __ATOMIC_ACQUIRE) != 0u) {
            iocp_drain_eventfd(g_reactor.kick_fd);
            kick_fired = false;
            __atomic_store_n(&g_reactor.kicked, 0u, __ATOMIC_SEQ_CST);
            for (;;) {
                pending *batch = nullptr;
                cfds.clear();
                bool scan_all = false;
                {
                    tt::SysvScopedLock l(g_reactor.lock);
                    batch = g_reactor.inbox_head;
                    g_reactor.inbox_head = g_reactor.inbox_tail = nullptr;
                    if (!g_reactor.cancel_fds.empty()) cfds.swap(g_reactor.cancel_fds);
                    scan_all = g_reactor.cancel_all;
                    g_reactor.cancel_all = false;
                }
                bool do_cancel = (__atomic_exchange_n(&g_reactor.cancel_dirty, 0u, __ATOMIC_SEQ_CST) != 0) || !cfds.empty() || scan_all;
                if (!batch && !do_cancel) break;
                while (batch) {
                    pending *p = batch;
                    batch = p->dispatch_next;
                    p->dispatch_next = nullptr;
                    process_chain(p);
                }
                if (do_cancel) {
                    pending *clist = nullptr;
                    auto cancel_slot = [&](EpollSlot **pp) -> EpollSlot ** {
                        EpollSlot *s = *pp;
                        bool took = false;
                        auto take_if = [&](pending *&sp) {
                            if (sp && __atomic_load_n(&sp->cancelled, __ATOMIC_ACQUIRE)) {
                                sp->dispatch_next = clist;
                                clist = sp;
                                sp = nullptr;
                                took = true;
                            }
                        };
                        take_if(s->rd); take_if(s->wr); take_if(s->acc);
                        if (!took) return &s->next;
                        uint32_t want = ((s->rd || s->acc) ? (uint32_t)EPOLLIN : 0u) | (s->wr ? (uint32_t)EPOLLOUT : 0u);
                        if (!want) {
                            if (s->in_epoll) (void)epoll_ctl(g_reactor.epfd, EPOLL_CTL_DEL, s->fd, nullptr);
                            idle_unlink(s);
                            *pp = s->next;
                            recycle_slot(s);
                            return pp;
                        }
                        if (want != s->armed_events) {
                            struct epoll_event ev = {};
                            ev.events = want | EPOLLONESHOT;
                            ev.data.fd = s->fd;
                            if (epoll_ctl(g_reactor.epfd, EPOLL_CTL_MOD, s->fd, &ev) == 0) s->armed_events = want;
                        }
                        return &s->next;
                    };
                    if (!scan_all && !cfds.empty()) {
                        for (int cfd : cfds) {
                            size_t b = bucket_of(cfd);
                            for (EpollSlot **pp = &buckets[b]; *pp; ) {
                                if ((*pp)->fd == cfd) { cancel_slot(pp); break; }
                                pp = &(*pp)->next;
                            }
                        }
                    } else if (scan_all) {
                        for (size_t b = 0; b < BUCKETS; b++) {
                            for (EpollSlot **pp = &buckets[b]; *pp; ) pp = cancel_slot(pp);
                        }
                    }
                    while (clist) {
                        pending *p = clist;
                        clist = p->dispatch_next;
                        p->dispatch_next = nullptr;
                        DWORD st = __atomic_load_n(&p->cancel_status, __ATOMIC_ACQUIRE);
                        pending *next = complete_and_promote(p, st, 0, PS_REACTOR, -1);
                        process_chain(next);
                    }
                }
            }
        }
        int n;
        do { n = epoll_wait(g_reactor.epfd, evs, 64, -1); } while (n < 0 && errno == EINTR);
        if (n <= 0) continue;
        for (int i = 0; i < n; i++) {
            int fd = evs[i].data.fd;
            if (fd == g_reactor.kick_fd) { kick_fired = true; continue; }
            EpollSlot *s = find_slot(fd);
            if (!s) continue;
            s->armed_events = 0;   /* EPOLLONESHOT automatically disarmed this fd in the kernel */
            uint32_t rev = evs[i].events;
            pending *acc = (rev & (EPOLLIN | EPOLLERR | EPOLLHUP)) ? s->acc : nullptr;
            pending *rd = (rev & (EPOLLIN | EPOLLERR | EPOLLHUP)) ? s->rd : nullptr;
            pending *wr = (rev & (EPOLLOUT | EPOLLERR | EPOLLHUP)) ? s->wr : nullptr;
            bool owned_fd = (acc && acc->owns_fd) || (rd && rd->owns_fd) || (wr && wr->owns_fd);
            if (acc) s->acc = nullptr;
            if (rd) s->rd = nullptr;
            if (wr) s->wr = nullptr;
            s->dispatching = true;
            if (acc) handle_ready(s, acc, rev);
            if (rd) handle_ready(s, rd, rev);
            if (wr) handle_ready(s, wr, rev);
            s->dispatching = false;
            uint32_t want = ((s->rd || s->acc) ? (uint32_t)EPOLLIN : 0u) | (s->wr ? (uint32_t)EPOLLOUT : 0u);
            if (!want) {
                if (owned_fd || (rev & (EPOLLERR | EPOLLHUP))) {
                    if (s->in_epoll)
                        (void)epoll_ctl(g_reactor.epfd, EPOLL_CTL_DEL, s->fd, nullptr);
                    erase_slot(s->fd);
                } else {
                    idle_push(s);
                }
            } else if (!sync_slot(s)) {
                pending *rem[3] = { s->acc, s->rd, s->wr };
                s->acc = s->rd = s->wr = nullptr;
                if (s->in_epoll) (void)epoll_ctl(g_reactor.epfd, EPOLL_CTL_DEL, s->fd, nullptr);
                erase_slot(s->fd);
                for (pending *rp : rem) {
                    if (!rp) continue;
                    rp->no_reactor = true;
                    rp->untried = false;
                    process_chain(rp);
                }
            }
        }
    }
    return nullptr;
}

bool reactor_ensure(void)
{
    int st = __atomic_load_n(&g_reactor.state, __ATOMIC_ACQUIRE);
    if (__builtin_expect(st != 0, 1)) return st > 0;
    tt::KeepErrno ke;
    tt::SysvScopedLock l(g_reactor.lock);
    st = __atomic_load_n(&g_reactor.state, __ATOMIC_RELAXED);
    if (st != 0) return st > 0;
    int ep = epoll_create1(EPOLL_CLOEXEC);
    int kfd = ep >= 0 ? eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) : -1;
    if (ep < 0 || kfd < 0) {
        if (kfd >= 0) close(kfd);
        if (ep >= 0) close(ep);
        __atomic_store_n(&g_reactor.state, -1, __ATOMIC_RELEASE);
        return false;
    }
    struct epoll_event ev = {};
    ev.events = EPOLLIN;
    ev.data.fd = kfd;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, kfd, &ev) < 0) {
        close(kfd); close(ep);
        __atomic_store_n(&g_reactor.state, -1, __ATOMIC_RELEASE);
        return false;
    }
    g_reactor.epfd = ep;
    g_reactor.kick_fd = kfd;
    pthread_t th; pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 128 << 10);
    int rc = pthread_create(&th, &a, reactor_main, nullptr);
    pthread_attr_destroy(&a);
    if (rc != 0) {
        close(kfd); close(ep);
        g_reactor.epfd = g_reactor.kick_fd = -1;
        return false;
    }
    __atomic_store_n(&g_reactor.state, 1, __ATOMIC_RELEASE);
    return true;
}

void worker_run_chain(pending *p, int cancel_fd)
{
    while (p) {
        PendShard &S = pend_shard_for(p->o);
        bool pre_cancelled = false;
        DWORD status = ST_CANCELLED, bytes = 0;
        {
            tt::SysvScopedLock l(S.lock);
            if (p->cancelled) {
                status = __atomic_load_n(&p->cancel_status, __ATOMIC_ACQUIRE);
                pre_cancelled = true;
            } else {
                p->worker_cancel_fd = cancel_fd;
            }
        }
        if (pre_cancelled) {
            p = complete_and_promote(p, status, 0, PS_WORKER, cancel_fd);
            continue;
        }
        if (p->wait_uring) {
            tt_uring_wait_behind(p->o, p->write, cancel_fd, &p->cancelled);
            if (__atomic_load_n(&p->cancelled, __ATOMIC_ACQUIRE)) {
                status = __atomic_load_n(&p->cancel_status, __ATOMIC_ACQUIRE);
                pre_cancelled = true;
            } else {
                p->wait_uring = false;
                p->untried = true;
            }
        }
        if (pre_cancelled) {
            p = complete_and_promote(p, status, 0, PS_WORKER, cancel_fd);
            continue;
        }
        int fd = p->fd;
        bool handed_to_reactor = false;
        if (p->listen_fd >= 0) {
            status = accept_client(p, cancel_fd);
        } else {
            bool quota_retried = false;
            for (;;) {
                if (__atomic_load_n(&p->cancelled, __ATOMIC_ACQUIRE)) {
                    status = __atomic_load_n(&p->cancel_status, __ATOMIC_ACQUIRE);
                    break;
                }
                if (p->untried) {
                    p->untried = false;
                    DWORD prev_done = p->done;
                    if (nb_transfer(fd, p, &status, &bytes)) break;
                    if (p->done > prev_done) {
                        quota_retried = false;
                        if (p->pipe_qw_bytes) {
                            DWORD d = p->done - prev_done;
                            if (d > p->pipe_qw_bytes) d = p->pipe_qw_bytes;
                            tt_pipe_qw_sub(p->o, d, p->pipe_qw_gen);
                            p->pipe_qw_bytes -= d;
                        }
                    }
                }
                bool pipe_end = p->o->type == TT_OBJ_FILE && p->o->u.file.pipe;
                if (pipe_end && p->write && tt_pipe_xpw_write_busy(p->o)) {
                    /* Do not busy-poll POLLOUT while an active xpw sidecar/queue holds FIFO order. */
                    if (tt_pipe_xpw_wait(p->o, cancel_fd)) {
                        iocp_drain_eventfd(cancel_fd);
                        tt::SysvScopedLock l(S.lock);
                        if (p->cancelled) { status = __atomic_load_n(&p->cancel_status, __ATOMIC_ACQUIRE); break; }
                    }
                    continue;
                }
                if (pipe_end && p->write) {
                    if (!p->pipe_qw_bytes && p->n > p->done && tt_pipe_quota_blocked(p->o, p->n - p->done)) {
                        p->pipe_qw_bytes = p->n - p->done;
                        p->pipe_qw_gen = tt_pipe_qw_add(p->o, p->pipe_qw_bytes);
                    }
                    if (tt_pipe_quota_wait(p->o, fd, p->n - p->done, cancel_fd, !quota_retried)) {
                        quota_retried = true;
                        iocp_drain_eventfd(cancel_fd);
                        {
                            tt::SysvScopedLock l(S.lock);
                            if (p->cancelled) { status = __atomic_load_n(&p->cancel_status, __ATOMIC_ACQUIRE); break; }
                        }
                        p->untried = true;
                        continue;
                    }
                }
                quota_retried = false;
                /* If no longer blocked on quota/xpw and reactor is up, hand off so idle waits don't pin a pool worker. */
                if (pipe_end && !p->no_reactor && reactor_ensure()) {
                    bool cancelled_now = false;
                    {
                        tt::SysvScopedLock l(S.lock);
                        p->worker_cancel_fd = -1;
                        if (p->cancelled) {
                            status = __atomic_load_n(&p->cancel_status, __ATOMIC_ACQUIRE);
                            cancelled_now = true;
                        } else {
                            p->state = PS_REACTOR;
                        }
                    }
                    iocp_drain_eventfd(cancel_fd);
                    if (cancelled_now) break;
                    reactor_submit(p);
                    handed_to_reactor = true;
                    break;
                }
                struct pollfd pf[2] = { { fd, (short)(p->write ? POLLOUT : POLLIN), 0 }, { cancel_fd, POLLIN, 0 } };
                if (poll(pf, 2, -1) < 0) { if (errno == EINTR) continue; status = 0xC0000185; break; }
                if (pf[1].revents) {
                    iocp_drain_eventfd(cancel_fd);
                    tt::SysvScopedLock l(S.lock);
                    if (p->cancelled) { status = __atomic_load_n(&p->cancel_status, __ATOMIC_ACQUIRE); break; }
                    continue;
                }
                /* a pipe end reads what is still queued first: AF_UNIX reports a peer that closed with data of its own unread
                 * as POLLERR (bug: the answer the server wrote before it disconnected was lost; pipe.cpp's recv_locked) */
                if ((pf[0].revents & POLLNVAL) || ((pf[0].revents & POLLERR) && !pipe_end)) { status = p->write ? ST_PIPE_CLOSING : (p->done ? 0 : ST_PIPE_BROKEN); bytes = p->done; break; }
                DWORD prev_done = p->done;
                if (nb_transfer(fd, p, &status, &bytes)) break;   /* readiness can be stale when several readers share a pipe */
                if (p->pipe_qw_bytes && p->done > prev_done) {
                    DWORD d = p->done - prev_done;
                    if (d > p->pipe_qw_bytes) d = p->pipe_qw_bytes;
                    tt_pipe_qw_sub(p->o, d, p->pipe_qw_gen);
                    p->pipe_qw_bytes -= d;
                }
                if (pf[0].revents & POLLERR) { status = p->write ? ST_PIPE_CLOSING : (p->done ? 0 : ST_PIPE_BROKEN); bytes = p->done; break; }
            }
        }
        if (handed_to_reactor) break;
        p = complete_and_promote(p, status, bytes, PS_WORKER, cancel_fd);
    }
}

void *pool_worker_main(void *arg)
{
    pthread_setname_np(pthread_self(), "tt-iocp-wrk");
    int cancel_fd = (int)(intptr_t)arg;
    bool was_starting = true;
    for (;;) {
        pending *p = nullptr;
        pthread_mutex_lock(&g_pool.lock);
        if (was_starting) { g_pool.starting--; g_pool.total++; was_starting = false; }
        for (;;) {
            if (g_pool.q_head) {
                p = g_pool.q_head;
                g_pool.q_head = p->dispatch_next;
                if (!g_pool.q_head) g_pool.q_tail = nullptr;
                p->dispatch_next = nullptr;
                if (g_pool.reserved) g_pool.reserved--;
                pthread_mutex_unlock(&g_pool.lock);
                break;
            }
            uint32_t seq = __atomic_load_n(&g_pool.wake_seq, __ATOMIC_ACQUIRE);
            g_pool.idle++;
            const bool keep_warm = g_pool.total <= 2u;
            pthread_mutex_unlock(&g_pool.lock);
            bool timed_out = false;
            if (keep_warm) {
                for (;;) {
                    if (__atomic_load_n(&g_pool.wake_seq, __ATOMIC_ACQUIRE) != seq) break;
                    long fr = syscall(SYS_futex, &g_pool.wake_seq, FUTEX_WAIT_PRIVATE, seq, NULL, NULL, 0);
                    if (fr == 0 || errno == EAGAIN) break;
                }
            } else {
                struct timespec end = {};
                clock_gettime(CLOCK_MONOTONIC, &end);
                end.tv_sec += 20;
                for (;;) {
                    if (__atomic_load_n(&g_pool.wake_seq, __ATOMIC_ACQUIRE) != seq) break;
                    struct timespec now = {};
                    clock_gettime(CLOCK_MONOTONIC, &now);
                    int64_t left = (int64_t)(end.tv_sec - now.tv_sec) * 1000000000LL + (end.tv_nsec - now.tv_nsec);
                    if (left <= 0) { timed_out = true; break; }
                    struct timespec rel = { (time_t)(left / 1000000000LL), (long)(left % 1000000000LL) };
                    long fr = syscall(SYS_futex, &g_pool.wake_seq, FUTEX_WAIT_PRIVATE, seq, &rel, NULL, 0);
                    if (fr == 0 || errno == EAGAIN) break;
                    if (errno == ETIMEDOUT) { timed_out = true; break; }
                }
            }
            pthread_mutex_lock(&g_pool.lock);
            g_pool.idle--;
            if (!g_pool.q_head && timed_out && g_pool.total > 2u && g_pool.idle + g_pool.starting >= g_pool.reserved) {
                g_pool.total--;
                pthread_mutex_unlock(&g_pool.lock);
                close(cancel_fd);
                return nullptr;
            }
        }
        worker_run_chain(p, cancel_fd);
        iocp_drain_eventfd(cancel_fd);
    }
    return nullptr;
}

bool pool_reserve(void)
{
    tt::KeepErrno ke;
    {
        tt::SysvScopedLock l(g_pool.lock);
        if (g_pool.idle + g_pool.starting > g_pool.reserved) {
            g_pool.reserved++;
            return true;
        }
        g_pool.starting++;
        g_pool.reserved++;
    }
    int efd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    int pt_rc = -1;
    if (efd >= 0) {
        pthread_t th; pthread_attr_t a; pthread_attr_init(&a);
        pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&a, 64 << 10);
        pt_rc = pthread_create(&th, &a, pool_worker_main, (void *)(intptr_t)efd);
        pthread_attr_destroy(&a);
    }
    if (efd < 0 || pt_rc != 0) {
        if (efd >= 0) close(efd);
        tt::SysvScopedLock l(g_pool.lock);
        g_pool.starting--;
        g_pool.reserved--;
        return false;
    }
    return true;
}

void pool_unreserve(void)
{
    tt::SysvScopedLock l(g_pool.lock);
    if (g_pool.reserved) g_pool.reserved--;
}

void pool_submit(pending *p)
{
    tt::KeepErrno ke;
    p->dispatch_next = nullptr;
    bool wake = false;
    {
        tt::SysvScopedLock l(g_pool.lock);
        if (g_pool.q_tail) g_pool.q_tail->dispatch_next = p;
        else g_pool.q_head = p;
        g_pool.q_tail = p;
        __atomic_add_fetch(&g_pool.wake_seq, 1u, __ATOMIC_RELEASE);
        wake = g_pool.idle > 0;
    }
    if (wake) syscall(SYS_futex, &g_pool.wake_seq, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
}
}

void tt_complete_io_apc(tt_thread *th, void (WINAPI *apc)(DWORD, DWORD, void *), void *ov, DWORD nt_status, DWORD bytes)
{
    complete_io_apc_impl(th, apc, ov, nt_status, bytes);
}

/* ReadFile/WriteFile with an OVERLAPPED on a non-seekable fd of an overlapped handle.
 * Returns 1 (completed now), 0 (failed now: error set), -1 (pending: ERROR_IO_PENDING set). */
extern bool tt_uring_poll(HANDLE h, tt_object *o, void *ovp, int fd, short events, completion_t apc,
                          bool (*ready)(void *, int, DWORD *, DWORD *), void (*done)(void *), void *ctx,
                          uint64_t issuer_override = 0, tt_thread *issuer_th = nullptr, bool untried = false);
extern bool tt_uring_cancel(HANDLE h, tt_object *o, void *ov, tt_thread *only, DWORD status = ST_CANCELLED);
/* apc: ReadFileEx/WriteFileEx's completion routine (queued to this thread instead of the event/port) */
extern "C++" int tt_async_io(HANDLE h, tt_object *o, void *ovp, void *buf, DWORD n, bool write, DWORD *done, completion_t apc, bool already_pending, uint64_t issuer_override, DWORD *err_out, tt_thread *issuer_th_override)
{
    OVERLAPPED_ *ov = (OVERLAPPED_ *)ovp;
    bool is_pipe = o->type == TT_OBJ_FILE && o->u.file.pipe;
    auto set_err = [&](DWORD e) {
        if (err_out) *err_out = e;
        else if (tt_thread_has_teb()) tt_set_last_error(e);
    };
    auto win_to_status = [](DWORD e) -> DWORD {
        switch (e) {
            case 536 /* ERROR_PIPE_LISTENING */: return 0xC00000B3u;     /* STATUS_PIPE_LISTENING */
            case 233 /* ERROR_PIPE_NOT_CONNECTED */: return 0xC00000B0u; /* STATUS_PIPE_DISCONNECTED */
            case 232 /* ERROR_NO_DATA */: return ST_PIPE_CLOSING;
            case 109 /* ERROR_BROKEN_PIPE */: return ST_PIPE_BROKEN;
            case ERROR_NOACCESS: return 0xC0000005u;                     /* STATUS_ACCESS_VIOLATION */
            case ERROR_NOT_ENOUGH_MEMORY: return 0xC000009Au;            /* STATUS_INSUFFICIENT_RESOURCES */
            default: return 0xC0000185u;                                 /* STATUS_IO_DEVICE_ERROR */
        }
    };
    auto fail_ov = [&](DWORD st) {
        if (ov && !already_pending && !tt_is_nt_req(ov)) {
            tt_ov_store(ov, st, 0);
            ov_wake_if_needed(ov);
        }
    };
    struct PipePin {
        PipeConnFd *cf = nullptr;
        ~PipePin() { if (cf) tt_pipe_conn_fd_release(cf); }
        PipeConnFd *take() { PipeConnFd *r = cf; cf = nullptr; return r; }
    } pipe_pin;
    auto bind_pending_fd = [&](pending *dst, int raw_fd) -> bool {
        if (pipe_pin.cf) {
            dst->conn_fd = pipe_pin.take();
            dst->fd = raw_fd;
            dst->owns_fd = false;
            return true;
        }
        if (o->type == TT_OBJ_FILE && !o->u.file.sock && raw_fd > 2) {
            dst->fd = raw_fd;
            dst->owns_fd = false;
            return true;
        }
        tt::KeepErrno ke;
        dst->fd = fcntl(raw_fd, F_DUPFD_CLOEXEC, 0);
        dst->owns_fd = (dst->fd >= 0);
        return dst->fd >= 0;
    };
    int fd = -1;
    if (is_pipe) {
        pipe_pin.cf = tt_pipe_conn_fd_acquire(o, &fd, err_out);
        if (!pipe_pin.cf) {
            DWORD e = err_out ? *err_out : (tt_thread_has_teb() ? tt_get_last_error() : 0);
            fail_ov(win_to_status(e));
            return 0;   /* error set: listening, disconnected */
        }
    } else {
        fd = o->u.file.fd;
    }
    pending probe = { o, ov, buf, n, write, -1, h };
    bool skip_pipe_done = tt_is_nt_req(ov) || ov_has_event(ov);
    probe.skip_pipe_done = skip_pipe_done;
    if (apc) tt_thread_pin(tt_current());   /* the APC goes to it whenever the operation completes */
    probe.apc = apc; probe.thread = apc ? tt_current() : nullptr; probe.issuer = already_pending ? issuer_override : tt_issuer();
    probe.issuer_th = already_pending ? issuer_th_override : (tt_thread_has_teb() ? tt_current() : nullptr);
    bool direct_nb = fd >= 0 && (is_pipe || ((write || n > 0) && fd_is_socket(o, fd)));   /* (a pipe's rest of a message is not in the socket) */
    bool try_now = direct_nb;
    const bool uring_behind = tt_async_behind(o, write);
    const bool behind = uring_behind || pend_queued(o, write);
    if (__builtin_expect(behind, 0)) {
        try_now = false;
        probe.untried = true;
        tt_test_io_pause_if_on(13);
    } else if (!try_now) {
        tt::KeepErrno ke;
        struct pollfd pf = { fd, (short)(write ? POLLOUT : POLLIN), 0 };
        try_now = poll(&pf, 1, 0) == 1;
    }
    if (try_now) {
        PipePeerSync psync = (is_pipe && write) ? tt_pipe_peer_sync_begin(o) : PipePeerSync{ nullptr, 0 };
        DWORD status = 0, bytes = 0;
        bool fin = nb_transfer(fd, &probe, &status, &bytes);
        if (fin) {
            if (done) *done = bytes;
            /* a failure at once completes nothing (no event, no packet: the caller handles it);
             * writing to a pipe whose reader is gone is ERROR_NO_DATA */
            if (status == ST_BUFFER_OVERFLOW) {   /* part of a message: the operation completes, the call says ERROR_MORE_DATA */
                tt_pipe_peer_sync_end(psync, false);
                if (done) *done = 0;
                if (apc) complete_pending(&probe, status, bytes);
                else tt_overlapped_complete(o, ov, status, bytes, false);
                transfer_done(o, skip_pipe_done);
                /* ReadFileEx/WriteFileEx: completion APC was queued above, so return TRUE (1) to avoid caller UAF */
                if (apc) return 1;
                /* Win11: on a handle bound to a port the warning is the packet's alone, the call says ERROR_IO_PENDING */
                if (__atomic_load_n(&o->port, __ATOMIC_ACQUIRE)) { set_err(997 /* ERROR_IO_PENDING */); return -1; }
                set_err(234 /* ERROR_MORE_DATA */);
                return 0;
            }
            if (status) {
                tt_pipe_peer_sync_end(psync, false);
                bool pipe_nodata = write && (status == ST_PIPE_BROKEN || status == ST_PIPE_CLOSING);
                fail_ov(pipe_nodata ? ST_PIPE_CLOSING : status);
                if (err_out) *err_out = pipe_nodata ? 232 /* ERROR_NO_DATA */ : status_to_error(status);
                else if (tt_thread_has_teb()) { tt_set_last_nt_error((NTSTATUS)status); if (pipe_nodata) tt_set_last_error(232 /* ERROR_NO_DATA */); }
                return 0;
            }
            if (apc) complete_pending(&probe, 0, bytes);
            else tt_overlapped_complete(o, ov, 0, bytes, !already_pending);
            transfer_done(o, skip_pipe_done);
            tt_pipe_peer_sync_end(psync, bytes > 0);
            return 1;
        }
        tt_pipe_peer_sync_end(psync, false);
    }
    if (is_pipe && __atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE) != fd) {
        fail_ov(0xC00000B0u /* STATUS_PIPE_DISCONNECTED */);
        set_err(233 /* ERROR_PIPE_NOT_CONNECTED */);
        return 0;
    }
    /* not ready: poll on io_uring (no thread), else shared epoll reactor / pooled worker */
    if (is_pipe && !write) {
        probe.pipe_rd_gen = tt_pipe_read_pend_begin(o, n);
        probe.pipe_rd_pend = true;
        /* Dekker re-check against cross-process xpw_try_start_write: if the peer published a sidecar
         * before our SEQ_CST rd_pend increment, drain it immediately rather than parking on AF_UNIX POLLIN. */
        if (!behind && tt_pipe_has_xpw(o)) {
            DWORD status = 0, bytes = 0;
            if (nb_transfer(fd, &probe, &status, &bytes)) {
                tt_pipe_read_pend_end(o, n, probe.pipe_rd_gen);
                if (done) *done = bytes;
                if (status == ST_BUFFER_OVERFLOW) {
                    if (done) *done = 0;
                    if (apc) complete_pending(&probe, status, bytes);
                    else tt_overlapped_complete(o, ov, status, bytes, false);
                    transfer_done(o, skip_pipe_done);
                    if (apc) return 1;
                    if (__atomic_load_n(&o->port, __ATOMIC_ACQUIRE)) { set_err(997 /* ERROR_IO_PENDING */); return -1; }
                    set_err(234 /* ERROR_MORE_DATA */);
                    return 0;
                }
                if (status) {
                    fail_ov(status);
                    if (err_out) *err_out = status_to_error(status);
                    else if (tt_thread_has_teb()) tt_set_last_nt_error((NTSTATUS)status);
                    return 0;
                }
                if (apc) complete_pending(&probe, 0, bytes);
                else tt_overlapped_complete(o, ov, 0, bytes, !already_pending);
                transfer_done(o, skip_pipe_done);
                return 1;
            }
        }
    }
    if (is_pipe && write && !apc && !behind && tt_pipe_xpw_write_busy(o)) {
        int xr = tt_pipe_xpw_defer_write(o, ov, buf, n, err_out);
        if (xr > 0) { if (done) *done = 0; set_err(997 /* ERROR_IO_PENDING */); return -1; }
        if (xr < 0) {
            DWORD e = err_out ? *err_out : (tt_thread_has_teb() ? tt_get_last_error() : 0);
            fail_ov(win_to_status(e));
            return 0;
        }
    }
    /* (already pending: tt_pipe_shared, in a no-suspend region; the program may have given the memory back meanwhile. Bug: an
     * access violation in CreateProcess, or the end of the process) */
    if (!already_pending && !tt_poke<true>(&ov->Internal, (ULONG_PTR)ST_PENDING)) {
        if (probe.pipe_rd_pend) tt_pipe_read_pend_end(o, probe.n, probe.pipe_rd_gen);
        set_err(ERROR_NOACCESS);
        return 0;
    }
    if (o->u.file.pipe) tt_pipe_transfer_pends(o);
    bool evless = !is_pipe && !tt_is_nt_req(ov) && !ov_has_event(ov) &&
                  !(__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & 2u /* FILE_SKIP_SET_EVENT_ON_HANDLE */);
    const bool pipe_quota_wait = is_pipe && write && tt_pipe_quota_blocked(o, n - probe.done);
    const bool pipe_xpw_busy = is_pipe && write && tt_pipe_xpw_write_busy(o);
    const bool p_queued = pend_queued(o, write);
    if (!pipe_quota_wait && !p_queued && (behind || !pipe_xpw_busy)) {
        pending *u = pending_alloc(probe);
        if (u) {
            if (bind_pending_fd(u, fd)) {
                if (evless) {
                    __atomic_and_fetch(&o->port_flags, (uint8_t)~0x20u, __ATOMIC_RELEASE);
                    __atomic_add_fetch(&o->nt_busy, 1u, __ATOMIC_ACQ_REL);
                    u->busy = true;
                }
                if (tt_uring_poll(h, o, ov, u->fd, (short)(write ? POLLOUT : POLLIN), apc, uring_ready, uring_done, u, probe.issuer, probe.issuer_th, behind)) {
                    if (done) *done = 0;
                    set_err(997 /* ERROR_IO_PENDING */);
                    return -1;
                }
                clear_busy(u);
                if (u->conn_fd) { pipe_pin.cf = u->conn_fd; u->conn_fd = nullptr; u->fd = -1; }
                else if (u->owns_fd && u->fd >= 0) { tt::KeepErrno ke; close(u->fd); u->fd = -1; u->owns_fd = false; }
            }
            pending_free(u);
        }
    }
    pending *p = pending_alloc(probe);
    if (!p || !bind_pending_fd(p, fd)) {
        if (__builtin_expect(tt_debug >= 2 && p, 0))
            TT_TRACE("iocp async io: bind fd failed fd=%d errno=%d -> STATUS_INSUFFICIENT_RESOURCES\n", fd, errno);
        if (p) { release_pending_fd(p); pending_free(p); }
        if (probe.pipe_rd_pend) tt_pipe_read_pend_end(o, probe.n, probe.pipe_rd_gen);
        transfer_done(o, skip_pipe_done);
        fail_ov(0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */);
        set_err(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    bool use_worker = pipe_quota_wait || pipe_xpw_busy || uring_behind;
    bool have_reactor = false, have_pool_res = false;
    if (!p_queued) {
        if (!use_worker) {
            have_reactor = reactor_ensure();
            if (!have_reactor) use_worker = true;
        }
        if (use_worker) {
            have_pool_res = pool_reserve();
            if (!have_pool_res) {
                if (__builtin_expect(tt_debug >= 2, 0))
                    TT_TRACE("iocp async io: pool_reserve failed -> STATUS_INSUFFICIENT_RESOURCES\n");
                release_pending_fd(p);
                if (p->pipe_rd_pend) tt_pipe_read_pend_end(o, p->n, p->pipe_rd_gen);
                pending_free(p);
                transfer_done(o, skip_pipe_done);
                fail_ov(0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */);
                set_err(ERROR_NOT_ENOUGH_MEMORY);
                return 0;
            }
        }
    }
    /* not stopped until the request is queued/dispatched: nobody else could complete or cancel it */
    tt_nosuspend_enter();
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    if (evless) {
        __atomic_and_fetch(&o->port_flags, (uint8_t)~0x20u, __ATOMIC_RELEASE);
        __atomic_add_fetch(&o->nt_busy, 1u, __ATOMIC_ACQ_REL);
        p->busy = true;
    }
    PendShard &S = pend_shard_for(o);
    bool closed = false;
    PendState assigned = PS_QUEUED;
    for (;;) {
        {
            tt::SysvScopedLock l(S.lock);
            closed = (__atomic_load_n(&o->port_flags, __ATOMIC_SEQ_CST) & TT_PORT_IO_CLOSED) != 0 ||
                     __atomic_load_n(&o->handles, __ATOMIC_ACQUIRE) <= 0;
            if (closed) {
                inflight_begin(p);
                tt_cancel_finishing(true);
                break;
            }
            pending *tail = pend_find_tail_locked(S, o, write, /*is_listen=*/false);
            if (tail || have_reactor || have_pool_res) {
                inflight_begin(p);
                if (is_pipe && write && (pipe_quota_wait || behind || tail) && n > p->done) {
                    p->pipe_qw_bytes = n - p->done;
                    p->pipe_qw_gen = tt_pipe_qw_add(o, p->pipe_qw_bytes);
                    p->untried = true;
                }
                assigned = tail ? PS_QUEUED : (use_worker ? PS_WORKER : PS_REACTOR);
                p->state = assigned;
                p->wait_uring = (!tail && uring_behind);
                pend_push_with_tail_locked(S, p, tail);
                break;
            }
        }
        if (!use_worker) {
            have_reactor = reactor_ensure();
            if (!have_reactor) use_worker = true;
        }
        if (use_worker && !have_pool_res) {
            have_pool_res = pool_reserve();
            if (!have_pool_res) {
                clear_busy(p);
                release_pending_fd(p);
                if (p->pipe_rd_pend) tt_pipe_read_pend_end(o, p->n, p->pipe_rd_gen);
                transfer_done(o, skip_pipe_done);
                fail_ov(0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */);
                tt_object_release(o);
                tt_nosuspend_leave();
                pending_free(p);
                set_err(ERROR_NOT_ENOUGH_MEMORY);
                return 0;
            }
        }
    }
    if (closed) {
        if (have_pool_res) pool_unreserve();
        complete_pending(p, (is_pipe && !tt_pipe_is_shared(o)) ? ST_PIPE_BROKEN : ST_CANCELLED, 0);
        clear_busy(p);
        transfer_done(o, skip_pipe_done);
        if (p->pipe_rd_pend) tt_pipe_read_pend_end(o, p->n, p->pipe_rd_gen);
        release_pending_fd(p);
        inflight_end(p);
        tt_cancel_finishing(false);
        tt_object_release(o);
        tt_nosuspend_leave();
        pending_free(p);
        if (done) *done = 0;
        set_err(997 /* ERROR_IO_PENDING */);
        return -1;
    }
    if (assigned == PS_QUEUED) {
        if (have_pool_res) pool_unreserve();
        tt_nosuspend_leave();
        if (done) *done = 0;
        set_err(997 /* ERROR_IO_PENDING */);
        return -1;
    }
    tt_test_io_pause_if_on(2);
    if (assigned == PS_REACTOR) reactor_submit(p);
    else pool_submit(p);
    tt_nosuspend_leave();
    if (done) *done = 0;
    set_err(997 /* ERROR_IO_PENDING */);
    return -1;
}

/* ConnectNamedPipe on an overlapped server instance with no client waiting */
extern "C++" bool tt_async_accept(HANDLE h, tt_object *o, void *ovp, int listen_fd)
{
    OVERLAPPED_ *ov = (OVERLAPPED_ *)ovp;
    bool skip_pipe_done = tt_is_nt_req(ov) || ov_has_event(ov);
    if (!tt_poke<true>(&ov->Internal, (ULONG_PTR)ST_PENDING)) {
        transfer_done(o, skip_pipe_done);
        tt_set_last_error(ERROR_NOACCESS);
        return false;
    }
    {
        pending *u = pending_alloc_accept(o, ov, h, listen_fd);
        if (u) {
            u->issuer = tt_issuer();
            u->skip_pipe_done = skip_pipe_done;
            /* (its own events: a connect that waits is no older read for tt_uring_queued) */
            if (tt_uring_poll(h, o, ov, listen_fd, (short)(POLLIN | POLLRDNORM), nullptr, uring_ready, uring_done, u)) return true;
            pending_free(u);
        }
    }
    pending *p = pending_alloc_accept(o, ov, h, listen_fd);
    if (!p) {
        if (!tt_is_nt_req(ov)) {
            tt_ov_store(ov, 0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */, 0);
            ov_wake_if_needed(ov);
        }
        transfer_done(o, skip_pipe_done);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    p->issuer = tt_issuer();
    p->issuer_th = tt_thread_has_teb() ? tt_current() : nullptr;
    p->skip_pipe_done = skip_pipe_done;
    bool have_reactor = reactor_ensure();
    bool have_pool_res = !have_reactor && pool_reserve();
    if (!have_reactor && !have_pool_res) {
        if (__builtin_expect(tt_debug >= 2, 0))
            TT_TRACE("iocp connect_pipe: reactor/pool unavailable -> STATUS_INSUFFICIENT_RESOURCES\n");
        pending_free(p);
        if (!tt_is_nt_req(ov)) {
            tt_ov_store(ov, 0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */, 0);
            ov_wake_if_needed(ov);
        }
        transfer_done(o, skip_pipe_done);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    tt_nosuspend_enter();
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    PendShard &S = pend_shard_for(o);
    bool closed;
    PendState assigned = PS_QUEUED;
    {
        tt::SysvScopedLock l(S.lock);
        inflight_begin(p);
        closed = (__atomic_load_n(&o->port_flags, __ATOMIC_SEQ_CST) & TT_PORT_IO_CLOSED) != 0 ||
                 __atomic_load_n(&o->handles, __ATOMIC_ACQUIRE) <= 0;
        if (!closed) {
            pending *tail = pend_find_tail_locked(S, o, false, /*is_listen=*/true);
            assigned = tail ? PS_QUEUED : (have_reactor ? PS_REACTOR : PS_WORKER);
            p->state = assigned;
            pend_push_with_tail_locked(S, p, tail);
        } else {
            tt_cancel_finishing(true);
        }
    }
    if (closed) {
        if (have_pool_res) pool_unreserve();
        complete_pending(p, (o->type == TT_OBJ_FILE && o->u.file.pipe && !tt_pipe_is_shared(o)) ? ST_PIPE_BROKEN : ST_CANCELLED, 0);
        transfer_done(o, skip_pipe_done);
        tt_pipe_accept_done(o, -1);
        inflight_end(p);
        tt_cancel_finishing(false);
        tt_object_release(o);
        tt_nosuspend_leave();
        pending_free(p);
        return true;
    }
    if (assigned == PS_QUEUED) {
        if (have_pool_res) pool_unreserve();
        tt_nosuspend_leave();
        return true;
    }
    tt_test_io_pause_if_on(2);
    if (assigned == PS_REACTOR) reactor_submit(p);
    else pool_submit(p);
    tt_nosuspend_leave();
    return true;
}
/* DisconnectNamedPipe: end the operations still waiting on a handle (with status: STATUS_PIPE_DISCONNECTED) */
extern "C++" void tt_async_cancel_all(HANDLE h, tt_object *o, DWORD status);

extern bool tt_comm_cancel(tt_object *o, void *ov, tt_thread *only);   /* comm.cpp */
extern uint32_t tt_winusb_dev_count;                                    /* winusb.cpp */
extern bool tt_winusb_cancel(tt_object *o, void *ov, tt_thread *only);  /* winusb.cpp */
extern void tt_winusb_thread_gone(tt_thread *t);                        /* winusb.cpp */
extern bool tt_flocks_cancel(tt_object *o, void *ov, tt_thread *only);   /* file_lock.cpp: waiting LockFileEx */
extern bool tt_pipe_cancel_conn(tt_object *o, void *ov, tt_thread *only, DWORD status);   /* pipe.cpp */
extern bool tt_mailslot_any(void);                                       /* kernel32_p3_ext.cpp */
extern bool tt_mailslot_cancel(tt_object *o, void *ov, tt_thread *only);
extern void tt_mailslot_last_close(tt_object *o);
extern bool tt_mailslot_cancel_sync(uint64_t serial);
/* the object's pending operations: all, the one with this OVERLAPPED, or those a thread issued. ST_PIPE_BROKEN is the last close of a pipe
 * end: its writes wait on (tt_pipe_last_close) */
static bool cancel_shard(PendShard &S, tt_object *o, OVERLAPPED_ *ov, tt_thread *only, DWORD status)
{
    bool any = false;
    bool kick_reactor = false;
    int reactor_cfds[32];
    size_t reactor_cfds_n = 0;
    std::vector<int> reactor_cfds_ovf;
    bool reactor_cancel_all = false;
    pending *cancel_now = nullptr;
    {
        tt::SysvScopedLock l(S.lock);
        for (pending *p = S.head; p; p = p->shard_next)
            if ((!o || p->o == o) && (!ov || p->ov == ov) && (!only || p->issuer == only->serial) && !p->cancelled && !p->finishing && !(status == ST_PIPE_BROKEN && p->write)) {
                __atomic_store_n(&p->cancel_status, status, __ATOMIC_RELAXED);
                __atomic_store_n(&p->cancelled, true, __ATOMIC_SEQ_CST);
                if (p->counted_queued) {
                    p->counted_queued = false;
                    __atomic_sub_fetch(&S.queued[p->write ? 1 : 0], 1u, __ATOMIC_RELEASE);
                }
                any = true;
                if (p->state == PS_QUEUED) {
                    /* Follower waiting in FIFO chain: unlink and claim directly (zero worker/eventfd needed). */
                    pending *a = p->ahead, *b = p->behind;
                    p->ahead = p->behind = nullptr;
                    if (a) a->behind = b;
                    if (b) b->ahead = a;
                    p->state = PS_FINISHING;
                    p->finishing = true;
                    __atomic_add_fetch(&S.finishing, 1u, __ATOMIC_SEQ_CST);
                    tt_cancel_finishing(true);
                    p->dispatch_next = cancel_now;
                    cancel_now = p;
                } else if (p->state == PS_REACTOR) {
                    int rfd = p->listen_fd >= 0 ? p->listen_fd : p->fd;
                    if (rfd >= 0) {
                        if (reactor_cfds_n < 32) reactor_cfds[reactor_cfds_n++] = rfd;
                        else if (tt::try_vec_grow(reactor_cfds_ovf, reactor_cfds_ovf.size() + 1)) reactor_cfds_ovf.push_back(rfd);
                        else reactor_cancel_all = true;
                    } else {
                        reactor_cancel_all = true;
                    }
                    kick_reactor = true;
                } else if (p->state == PS_WORKER && p->worker_cancel_fd >= 0) {
                    (void)iocp_signal_eventfd(p->worker_cancel_fd);
                }
            }
    }
    if (kick_reactor) {
        {
            tt::SysvScopedLock rl(g_reactor.lock);
            if (reactor_cancel_all) {
                g_reactor.cancel_all = true;
            } else {
                const size_t add = reactor_cfds_n + reactor_cfds_ovf.size();
                if (tt::try_vec_grow(g_reactor.cancel_fds, g_reactor.cancel_fds.size() + add)) {
                    for (size_t i = 0; i < reactor_cfds_n; i++) g_reactor.cancel_fds.push_back(reactor_cfds[i]);
                    for (int fd : reactor_cfds_ovf) g_reactor.cancel_fds.push_back(fd);
                } else {
                    g_reactor.cancel_all = true;
                }
            }
        }
        __atomic_store_n(&g_reactor.cancel_dirty, 1u, __ATOMIC_SEQ_CST);
        reactor_kick();
    }
    while (cancel_now) {
        pending *p = cancel_now;
        cancel_now = p->dispatch_next;
        p->dispatch_next = nullptr;
        DWORD st = __atomic_load_n(&p->cancel_status, __ATOMIC_ACQUIRE);
        if (p->pipe_qw_bytes) { tt_pipe_qw_sub(p->o, p->pipe_qw_bytes, p->pipe_qw_gen); p->pipe_qw_bytes = 0; }
        complete_pending(p, st, 0);
        clear_busy(p);
        if (p->listen_fd >= 0) {
            transfer_done(p->o, p->skip_pipe_done);
            tt_pipe_accept_done(p->o, -1);
        } else {
            transfer_done(p->o, p->skip_pipe_done);
            if (p->pipe_rd_pend) tt_pipe_read_pend_end(p->o, p->n, p->pipe_rd_gen);
        }
        release_pending_fd(p);
        inflight_end(p);
        tt_object *rel_o = p->o;
        {
            tt::SysvScopedLock l(S.lock);
            pend_erase_locked(S, p);
        }
        tt_object_release(rel_o);
        __atomic_sub_fetch(&S.finishing, 1u, __ATOMIC_SEQ_CST);
        tt_cancel_finishing(false);
        pending_free(p);
    }
    return any;
}
static bool cancel_matching(tt_object *o, OVERLAPPED_ *ov, tt_thread *only, DWORD status = ST_CANCELLED)
{
    if (o) return cancel_shard(pend_shard_for(o), o, ov, only, status);
    bool any = false;
    for (size_t i = 0; i < PEND_SHARDS; i++)
        if (__atomic_load_n(&pend_shards[i].active, __ATOMIC_SEQ_CST) != 0 && cancel_shard(pend_shards[i], nullptr, ov, only, status))
            any = true;
    return any;
}
/* a write of the object waits in a thread of its own (no io_uring), which tt_async_behind does not know */
bool tt_async_write_thread(const tt_object *o)
{
    if (__atomic_load_n(&o->async_io_inflight, __ATOMIC_SEQ_CST) == 0) return false;
    PendShard &S = pend_shard_for(o);
    tt::SysvScopedLock l(S.lock);
    for (const pending *p = S.head; p; p = p->shard_next) if (p->o == o && p->write) return true;
    return false;
}
extern bool tt_uring_cancel_busy(tt_object *o, void *ov, tt_thread *only, bool files = false);
extern bool tt_uring_finishing(const tt_object *o);
extern "C" volatile int tt_process_exiting;
/* a request of the object (worker(): in its shard) is completing right now */
static bool any_finishing(const tt_object *o)
{
    if (o) return __atomic_load_n(&pend_shard_for(o).finishing, __ATOMIC_SEQ_CST) != 0 || tt_uring_finishing(o);
    for (size_t i = 0; i < PEND_SHARDS; i++)
        if (__atomic_load_n(&pend_shards[i].finishing, __ATOMIC_SEQ_CST) != 0) return true;
    return tt_uring_finishing(o);
}
static bool shard_cancel_busy(PendShard &S, tt_object *o, OVERLAPPED_ *ov, tt_thread *only)
{
    tt::SysvScopedLock l(S.lock);
    for (pending *p = S.head; p; p = p->shard_next)
        if ((!o || p->o == o) && (!ov || p->ov == ov) && (!only || p->issuer == only->serial) && (p->cancelled || p->finishing)) return true;
    return false;
}
static bool pend_cancel_busy(tt_object *o, OVERLAPPED_ *ov, tt_thread *only)
{
    if (o) return shard_cancel_busy(pend_shard_for(o), o, ov, only);
    for (size_t i = 0; i < PEND_SHARDS; i++)
        if (__atomic_load_n(&pend_shards[i].active, __ATOMIC_SEQ_CST) != 0 && shard_cancel_busy(pend_shards[i], nullptr, ov, only))
            return true;
    return false;
}
/* the lists first: an operation leaves them and enters cancel_left in one critical section */
static bool cancel_busy(tt_object *o, OVERLAPPED_ *ov, tt_thread *only)
{
    return pend_cancel_busy(o, ov, only) || tt_uring_cancel_busy(o, ov, only) || __atomic_load_n(&cancel_left, __ATOMIC_SEQ_CST);
}
/* A pipe end: until what was cancelled has completed (OVERLAPPED, event, port packet), as NPFS completes it inside
 * CancelIoEx. A program that cancels, drains its port and closes the handle on that completion (mio) has the instance
 * gone before it creates the next one (bug: the completion came a moment later from the worker or the reaper, the
 * instance was still there, and a CreateNamedPipeW with another access mode failed with ERROR_ACCESS_DENIED: tokio's
 * test_named_pipe_access). Bounded (100 ms): an operation that does not finish (a pipe's lock may be held by another
 * process) does not hold the caller. drain: the handle or the thread goes away, and the kernel or fallback worker()
 * writes into the buffer/OVERLAPPED until it is done, so those are waited for up to 5 minutes. */
static void cancel_wait(tt_object *o, OVERLAPPED_ *ov, tt_thread *only, bool drain = false)
{
    tt::KeepErrno ke;
    uint64_t start = tt_monotonic_100ns();
    for (;;) {
        uint32_t seq = __atomic_load_n(&cancel_seq, __ATOMIC_SEQ_CST);
        tt_sleep_flag_set(&cancel_waiters);   /* (after seq is read: whoever clears it moves seq) */
        if (!cancel_busy(o, ov, only)) break;
        if (uint64_t t = tt_monotonic_100ns() - start; t >= 1000000 &&
            !(drain && t < 5 * 60 * 10000000ull && !__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) &&
              (tt_uring_cancel_busy(o, ov, only, true) || pend_cancel_busy(o, ov, only)))) break;
        struct timespec ts = { 0, 10000000 };
        syscall(SYS_futex, &cancel_seq, FUTEX_WAIT_PRIVATE, seq, &ts, NULL, 0);
    }
}
struct SioNode;
static bool sio_cancel_on(tt_object *o);
static SioNode *sio_on_head;
static void sio_close_wait(tt_object *o);
extern uint32_t tt_wah_notify_waiter_count;
extern bool tt_wah_notify_cancel(tt_object *o, void *ov, tt_thread *only);
static void sio_on_thread_gone(tt_thread *t);
/* what Windows has a file object for (a console's buffers too) */
static bool cancelable(const tt_object *o) { return o->type == TT_OBJ_FILE || o->type == TT_OBJ_SOCKET || tt_http_queue_is(o) || tt_console_is_object(o); }
static bool cancel_all_kinds(tt_object *o, OVERLAPPED_ *ov, tt_thread *only)
{
    bool any = cancel_matching(o, ov, only);
    if (!ov && !only && sio_cancel_on(o)) any = true;   /* CancelIoEx(h, NULL): the synchronous transfers too */
    if (tt_uring_cancel(NULL, o, ov, only)) any = true;
    /* also for a request that is completing right now: ERROR_NOT_FOUND means that its OVERLAPPED is final (bug: it still
     * said STATUS_PENDING, and the completer wrote to it after the program had reused it) */
    if (any || any_finishing(o)) cancel_wait(o, ov, only);
    if (tt_http_queue_is(o)) return tt_http_queue_cancel(o, ov, only) || any;
    if (o->type != TT_OBJ_FILE) return any;
    if (o->u.file.pipe && tt_pipe_cancel_conn(o, ov, only, ST_CANCELLED)) any = true;
    if (o->u.file.sock && tt_sock_cancel(o, ov, only)) any = true;
    if (o->u.file.watch && tt_dirwatch_cancel(o, ov, only)) any = true;
    if (o->u.file.hid && tt_hid_cancel(o, ov, only, true)) any = true;   /* (as xusb) */
    if (o->u.file.xusb && tt_xusb_cancel(o, ov, only, true)) any = true;   /* CancelIoEx(h, NULL) ends synchronous waits too */
    if (o->u.file.comm && tt_comm_cancel(o, ov, only)) any = true;
    if (__builtin_expect(__atomic_load_n(&tt_winusb_dev_count, __ATOMIC_ACQUIRE), 0) && tt_winusb_cancel(o, ov, only)) any = true;
    if (__builtin_expect(__atomic_load_n(&tt_wah_notify_waiter_count, __ATOMIC_ACQUIRE), 0) && tt_wah_notify_cancel(o, ov, only)) any = true;
    if (o->u.file.fd < 0 && tt_mailslot_any() && tt_mailslot_cancel(o, ov, only)) any = true;
    if (tt_flocks_cancel(o, ov, only)) any = true;
    return any;
}
void tt_async_cancel_all(HANDLE h, tt_object *o, DWORD status)
{
    (void)h;
    if (o->type == TT_OBJ_FILE && o->u.file.pipe) tt_pipe_cancel_conn(o, NULL, NULL, status);
    bool any = cancel_matching(o, NULL, NULL, status);
    if (tt_uring_cancel(NULL, o, NULL, NULL, status) || any || cancel_busy(o, NULL, NULL)) cancel_wait(o, NULL, NULL);   /* (not under the pipe's guard) */
}
extern void tt_sock_last_close(tt_object *o);
extern void tt_pipe_last_close(tt_object *o);
extern void tt_file_last_close(tt_object *o);
/* the last handle of the object was closed (sync.cpp): every pending operation ends with
 * STATUS_CANCELLED, whichever thread issued it (Windows: IRP_MJ_CLEANUP); on a pipe end with STATUS_PIPE_BROKEN,
 * as NPFS completes the reads and listens it still holds (Win11: ERROR_BROKEN_PIPE, not 995; an overlapped write
 * goes on, tt_pipe_last_close). The operations keep
 * their references until they complete, so the object goes away after the last completion. One that is completing
 * right now is waited for. The share mode and delete on close do not wait for the references (tt_file_last_close).
 * A synchronous ReadDirectoryChangesW ends too (Windows' CloseHandle would wait for it: see tt_dirwatch_cancel). */
void tt_io_last_close(tt_object *o)
{
    if (__atomic_load_n(&sio_on_head, __ATOMIC_SEQ_CST) && o->type == TT_OBJ_FILE && !o->u.file.overlapped) sio_close_wait(o);
    bool pipe = o->type == TT_OBJ_FILE && o->u.file.pipe;
    bool shared_pipe = pipe && tt_pipe_is_shared(o);
    __atomic_or_fetch(&o->port_flags, (uint8_t)(TT_PORT_IO_CLOSED | (shared_pipe ? TT_PORT_IO_SHARED_CLOSE : 0u)), __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&o->async_io_inflight, __ATOMIC_SEQ_CST) != 0 || any_finishing(o)) {
        DWORD st = (pipe && !shared_pipe) ? ST_PIPE_BROKEN : ST_CANCELLED;
        bool any = cancel_matching(o, NULL, NULL, st);
        if (tt_uring_cancel(NULL, o, NULL, NULL, st) || any || cancel_busy(o, NULL, NULL)) cancel_wait(o, NULL, NULL, true);
    }
    if (o->type != TT_OBJ_FILE) return;
    if (o->u.file.sock) tt_sock_last_close(o);
    if (o->u.file.pipe) tt_pipe_last_close(o);
    if (o->u.file.watch) tt_dirwatch_cancel(o, NULL);
    if (o->u.file.hid) tt_hid_cancel(o, NULL);
    if (o->u.file.xusb) tt_xusb_cancel(o, NULL);
    if (o->u.file.comm) tt_comm_cancel(o, NULL, NULL);
    if (__builtin_expect(__atomic_load_n(&tt_winusb_dev_count, __ATOMIC_ACQUIRE), 0)) tt_winusb_cancel(o, NULL, NULL);
    if (__builtin_expect(__atomic_load_n(&tt_wah_notify_waiter_count, __ATOMIC_SEQ_CST), 0)) tt_wah_notify_cancel(o, NULL, NULL);
    if (o->u.file.fd < 0 && tt_mailslot_any()) tt_mailslot_last_close(o);
    tt_flocks_cancel(o, NULL, NULL);
    tt_test_io_pause_if_on(2);
    tt_file_last_close(o);
}
/* LOCK-18 / H49-DLK-02: object reference retired via lock-free tt_retire_obj_at_end on TerminateThread / SEH unwind,
 * and released atomically (non-last CAS) or retired+drained off-tt_nosuspend on normal exit with zero leak window. */
extern __thread bool tt_unwind_ending;
static inline bool obj_try_unref_nonlast(tt_object *o)
{
    int r = __atomic_load_n(&o->refs, __ATOMIC_RELAXED);
    while (r > 1)
        if (__atomic_compare_exchange_n(&o->refs, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return true;
    return false;
}
static inline bool nt_req_try_unref_nonlast(tt_nt_req *q)
{
    LONG r = __atomic_load_n(&q->refs, __ATOMIC_RELAXED);
    while (r > 1)
        if (__atomic_compare_exchange_n(&q->refs, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return true;
    return false;
}
struct UnwindRef : tt_unwind_entry {
    tt_object *p = nullptr;
    tt_retire_obj_node *node = nullptr;
    [[gnu::always_inline]] explicit UnwindRef(HANDLE h, int type = 0, DWORD *rights_out = nullptr) : tt_unwind_entry(nullptr, tt_retire_obj_at_end) {
        if (rights_out) *rights_out = 0;
        if (!h) return;
        tt_nosuspend_enter();
        tt_retire_obj_node *n = tt_retire_obj_alloc(nullptr, nullptr);
        if (n) {
            p = rights_out ? tt_handle_get_ms(h, type, rights_out) : tt::handle(h, type).release();
            if (p) {
                n->obj = p;
                node = n;
                if (at < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e) {
                    tt_unwind_locks.e[at].obj = n;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                }
            } else {
                tt_retire_obj_free(n);
            }
        }
        tt_nosuspend_leave();
    }
    [[gnu::always_inline]] ~UnwindRef() {
        bool need_drain = false;
        tt_nosuspend_enter();
        tt_object *o = p;
        tt_retire_obj_node *n = node;
        p = nullptr;
        node = nullptr;
        if (o && n) {
            if (obj_try_unref_nonlast(o)) {
                if (at < tt_unwind_locks.n) tt_unwind_locks.n = at;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_retire_obj_free(n);
            } else {
                tt_retire_obj_at_end(n);
                if (at < tt_unwind_locks.n) tt_unwind_locks.n = at;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                need_drain = true;
            }
        } else {
            if (at < tt_unwind_locks.n) tt_unwind_locks.n = at;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (n) tt_retire_obj_free(n);
        }
        tt_nosuspend_leave();
        if (__builtin_expect(need_drain, 0)) tt_retire_obj_drain();
    }
    UnwindRef(const UnwindRef &) = delete;
    UnwindRef &operator=(const UnwindRef &) = delete;
    tt_object *get() const { return p; }
    tt_object *operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
};
struct NtPinsBox {
    NtPinsBox *retire_next = nullptr;
    size_t idx = 0, count = 0;
    tt_nt_req *pins[32];
};
static NtPinsBox *g_retired_nt_pins = nullptr;
static pthread_mutex_t g_nt_pins_pool_lock = PTHREAD_MUTEX_INITIALIZER;
static NtPinsBox *g_nt_pins_pool_head = nullptr;
static size_t g_nt_pins_pool_cnt = 0;
static constexpr size_t NT_PINS_POOL_CAP = 16;

static NtPinsBox *nt_pins_box_alloc(void)
{
    NtPinsBox *b = nullptr;
    {
        tt::SysvScopedLock l(g_nt_pins_pool_lock);
        if (g_nt_pins_pool_head) {
            b = g_nt_pins_pool_head;
            g_nt_pins_pool_head = b->retire_next;
            g_nt_pins_pool_cnt--;
        }
    }
    if (!b) b = (NtPinsBox *)malloc(sizeof(NtPinsBox));
    if (b) { b->retire_next = nullptr; b->idx = 0; b->count = 0; }
    return b;
}
static void nt_pins_box_free(NtPinsBox *b)
{
    if (!b) return;
    {
        tt::SysvScopedLock l(g_nt_pins_pool_lock);
        if (g_nt_pins_pool_cnt < NT_PINS_POOL_CAP) {
            b->retire_next = g_nt_pins_pool_head;
            b->idx = 0;
            b->count = 0;
            g_nt_pins_pool_head = b;
            g_nt_pins_pool_cnt++;
            return;
        }
    }
    free(b);
}
static struct NtPinsPoolCleanup {
    ~NtPinsPoolCleanup() {
        if (pthread_mutex_trylock(&g_nt_pins_pool_lock) == 0) {
            while (g_nt_pins_pool_head) {
                NtPinsBox *b = g_nt_pins_pool_head;
                g_nt_pins_pool_head = b->retire_next;
                free(b);
            }
            g_nt_pins_pool_cnt = 0;
            pthread_mutex_unlock(&g_nt_pins_pool_lock);
        }
    }
} g_nt_pins_pool_cleanup;
static void unpin_nt_pins_box(NtPinsBox *b)
{
    if (!b) return;
    for (size_t i = 0; i < b->count; i++)
        if (b->pins[i]) { tt_nt_req *q = b->pins[i]; b->pins[i] = nullptr; tt_nt_req_unpin(q); }
    nt_pins_box_free(b);
}
static void drain_retired_nt_pins(void);
TT_RETIRE_DRAIN_HOOK(g_nt_pins_drain_hook, drain_retired_nt_pins)
static void retire_nt_pins_push_list(NtPinsBox *list)
{
    if (!list) return;
    NtPinsBox *tail = list;
    while (tail->retire_next) tail = tail->retire_next;
    NtPinsBox *head = __atomic_load_n(&g_retired_nt_pins, __ATOMIC_RELAXED);
    do { tail->retire_next = head; }
    while (!__atomic_compare_exchange_n(&g_retired_nt_pins, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_nt_pins_drain_hook);
}
static void drain_retired_nt_pins(void)
{
    if (tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb()) {
        tt_retire_drain_mark(&g_nt_pins_drain_hook);
        return;
    }
    tt::UnwindUndo repush((void *)nullptr, [](void *p) {
        if (p) retire_nt_pins_push_list((NtPinsBox *)p);
    }, /*at_end=*/true);
    NtPinsBox *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_nt_pins, (NtPinsBox *)nullptr, __ATOMIC_SEQ_CST);
        repush.held(list);
    }
    while (list) {
        NtPinsBox *b = list;
        NtPinsBox *nxt = b->retire_next;
        {
            tt::NoStop ns;
            repush.held(nxt);
            b->retire_next = nullptr;
        }
        list = nxt;
        unpin_nt_pins_box(b);
    }
    repush.end();
}
static void retire_nt_pins_box(void *v)
{
    auto *b = (NtPinsBox *)v;
    if (!b) return;
    NtPinsBox *head = __atomic_load_n(&g_retired_nt_pins, __ATOMIC_RELAXED);
    do { b->retire_next = head; }
    while (!__atomic_compare_exchange_n(&g_retired_nt_pins, &head, b, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_nt_pins_drain_hook);
}
struct UnwindNtPins : tt_unwind_entry {
    NtPinsBox *box = nullptr;
    size_t count = 0;
    [[gnu::always_inline]] explicit UnwindNtPins(void *key) : tt_unwind_entry(nullptr, retire_nt_pins_box) {
        if (__builtin_expect(__atomic_load_n(&tt_nt_req_live, __ATOMIC_ACQUIRE) == 0, 1)) return;
        NtPinsBox *pre = nt_pins_box_alloc();
        if (!pre) return;
        bool keep = false;
        tt_nosuspend_enter();
        size_t n = tt_nt_req_find_pin_all(key, pre->pins, 32);
        if (n) {
            pre->retire_next = nullptr;
            pre->idx = 0;
            pre->count = n;
            box = pre;
            count = n;
            if (at < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e) {
                tt_unwind_locks.e[at].obj = box;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
            }
            keep = true;
        }
        tt_nosuspend_leave();
        if (!keep) nt_pins_box_free(pre);
    }
    tt_nt_req *pin_at(size_t i) const { return box ? box->pins[i] : nullptr; }
    void unpin_next() {
        if (!box) return;
        tt_nosuspend_enter();
        if (box->idx < box->count) {
            tt_nt_req *q = box->pins[box->idx];
            if (!q || nt_req_try_unref_nonlast(q)) box->pins[box->idx] = nullptr;
            box->idx++;
        }
        tt_nosuspend_leave();
    }
    [[gnu::always_inline]] ~UnwindNtPins() {
        bool need_drain = false;
        NtPinsBox *free_box = nullptr;
        tt_nosuspend_enter();
        NtPinsBox *b = box;
        box = nullptr;
        if (b) {
            bool any_last = false;
            for (size_t i = 0; i < b->count; i++) {
                tt_nt_req *q = b->pins[i];
                if (!q) continue;
                if (nt_req_try_unref_nonlast(q)) b->pins[i] = nullptr;
                else any_last = true;
            }
            if (any_last) {
                retire_nt_pins_box(b);
                if (at < tt_unwind_locks.n) tt_unwind_locks.n = at;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                need_drain = true;
            } else {
                if (at < tt_unwind_locks.n) tt_unwind_locks.n = at;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                free_box = b;
            }
        } else {
            if (at < tt_unwind_locks.n) tt_unwind_locks.n = at;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
        }
        tt_nosuspend_leave();
        if (free_box) nt_pins_box_free(free_box);
        if (__builtin_expect(need_drain, 0)) tt_retire_obj_drain();
    }
    UnwindNtPins(const UnwindNtPins &) = delete;
    UnwindNtPins &operator=(const UnwindNtPins &) = delete;
};

/* Windows IoCancelThreadIo: cancel and drain every pending async I/O issued by a dying thread
 * BEFORE its stack is unmapped / tt_thread_finished signals waiters (prevents guest OVERLAPPED/buffer UAF). */
void tt_io_thread_exit(tt_thread *t)
{
    if (!t || !t->serial) return;
    extern void tt_http_thread_gone(tt_thread *);
    extern void tt_iphlp_thread_gone(uint64_t);
    extern void tt_nsp_thread_gone(uint64_t);
    extern void tt_hid_thread_gone(uint64_t);
    extern void tt_xusb_thread_gone(uint64_t);
    extern void tt_ktm_thread_gone(uint64_t);
    extern void tt_qwave_thread_gone(uint64_t);
    extern void tt_sock_cancel_thread(tt_thread *);
    extern void tt_pipe_thread_gone(tt_thread *);
    extern void tt_dirwatch_thread_gone(tt_thread *);
    extern void tt_comm_thread_gone(tt_thread *);
    extern void tt_mailslot_thread_gone(tt_thread *);
    extern void tt_flocks_thread_gone(tt_thread *);
    if (__builtin_expect(__atomic_load_n(&g_lim_count, __ATOMIC_ACQUIRE) != 0, 0)) lim_thread_exit(t);
    sio_on_thread_gone(t);
    tt_pipe_thread_gone(t);   /* before async_io_inflight check so any op migrated onto tt_async_io is seen */
    if (__atomic_load_n(&t->async_io_inflight, __ATOMIC_SEQ_CST) != 0) {
        bool any = cancel_matching(nullptr, nullptr, t, ST_CANCELLED);
        if (tt_uring_cancel(NULL, nullptr, nullptr, t, ST_CANCELLED) || any || cancel_busy(nullptr, nullptr, t)) cancel_wait(nullptr, nullptr, t, true);
    }
    tt_sock_cancel_thread(t);
    tt_dirwatch_thread_gone(t);
    tt_comm_thread_gone(t);
    if (__builtin_expect(__atomic_load_n(&tt_winusb_dev_count, __ATOMIC_ACQUIRE), 0)) tt_winusb_thread_gone(t);
    if (__builtin_expect(__atomic_load_n(&tt_wah_notify_waiter_count, __ATOMIC_SEQ_CST), 0)) tt_wah_notify_cancel(NULL, NULL, t);
    tt_mailslot_thread_gone(t);
    tt_flocks_thread_gone(t);
    tt_http_thread_gone(t);
    tt_iphlp_thread_gone(t->serial);
    tt_nsp_thread_gone(t->serial);
    tt_hid_thread_gone(t->serial);
    tt_xusb_thread_gone(t->serial);
    tt_ktm_thread_gone(t->serial);
    tt_qwave_thread_gone(t->serial);
}
static __attribute__((noinline)) WINAPI TT_NOSP BOOL cancel_io_via_nt(void *fn, HANDLE h, OVERLAPPED_ *ov, bool ex)
{
    struct iosb_t { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; };
    tt::GuestScratch<iosb_t> io;
    if (!io) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    NTSTATUS st = ex ? tt_hooked_nt(fn, h, ov, io.get()) : tt_hooked_nt(fn, h, io.get());
    if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}
/* CancelIoEx: every thread's operations on the object (ov NULL) or the one with ov */
static WINAPI BOOL tt_CancelIoEx(HANDLE h, OVERLAPPED_ *ov)
{
    static void *s_ntcioex;
    if (void *fn = tt_ntdll_hooked(&s_ntcioex, "NtCancelIoFileEx")) return cancel_io_via_nt(fn, h, ov, true);
    UnwindRef o(h);
    if (!o || !cancelable(o.get())) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    bool any = false;
    if (ov) {
        UnwindNtPins up(ov);
        if (up.count) {
            for (size_t i = 0; i < up.count; i++) {
                if (cancel_all_kinds(o.get(), (OVERLAPPED_ *)up.pin_at(i), NULL)) any = true;
                up.unpin_next();
            }
        } else {
            any = cancel_all_kinds(o.get(), ov, NULL);
        }
    } else {
        any = cancel_all_kinds(o.get(), NULL, NULL);
    }
    if (!any) { tt_set_last_error(1168 /* ERROR_NOT_FOUND */); return FALSE; }
    return TRUE;
}
/* CancelIo: only the operations the calling thread issued on the object (bug: it cancelled every
 * thread's, so one thread's CancelIo aborted the reads of the others sharing the handle) */
static WINAPI BOOL tt_CancelIo(HANDLE h)
{
    static void *s_ntcio;
    if (void *fn = tt_ntdll_hooked(&s_ntcio, "NtCancelIoFile")) return cancel_io_via_nt(fn, h, nullptr, false);
    UnwindRef o(h);
    if (!o || !cancelable(o.get())) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    cancel_all_kinds(o.get(), NULL, tt_current());
    return TRUE;
}

/* ------------------------------------------------------------------ synchronous I/O cancellation (tt::SyncIo, titania.h) */
extern bool tt_signal_foreign(int sig, siginfo_t *si, void *ucv);   /* syscall.cpp: a host handler took a delivery from outside */
extern void tt_ws2_iowake_on_reactor(void);                         /* ws2_32.cpp: clear reactor_kicked bit on SIG_SOCKWAKE delivery */
[[gnu::noinline, gnu::noipa]] static void iowake_handler(int sig, siginfo_t *si, void *ucv)
{
    if (tt_signal_foreign(sig, si, ucv)) return;
    tt_ws2_iowake_on_reactor();
    if (tt_thread_has_teb())
        __atomic_and_fetch(&tt_current()->sock_wait, ~2u, __ATOMIC_SEQ_CST);
}
static int iowake_ready;
void tt_iowake_prepare(void)
{
    if (__atomic_load_n(&iowake_ready, __ATOMIC_ACQUIRE)) return;   /* idempotent: a racing second sigaction installs the same */
    struct sigaction sa = {}; sa.sa_sigaction = tt_sig_entry<iowake_handler, false, true>; sigemptyset(&sa.sa_mask); sa.sa_flags = SA_SIGINFO | SA_ONSTACK;   /* no SA_RESTART */
    sigaction(SIG_IOWAKE, &sa, nullptr);
    __atomic_store_n(&iowake_ready, 1, __ATOMIC_RELEASE);
}
__attribute__((visibility("hidden"), tls_model("local-exec"))) __thread void *tt_sio_io;
/* the pending kick of a cancel that ended the mark (blocked meanwhile): taken, so it does not interrupt a later wait */
static void sio_drain()
{
    int e = errno;   /* (the caller's ECANCELED) */
    sigset_t m; sigemptyset(&m); sigaddset(&m, SIG_IOWAKE);
    timespec z = {};
    for (;;) {
        int r = sigtimedwait(&m, nullptr, &z);
        if (r > 0 || (r < 0 && errno == EINTR)) continue;
        break;
    }
    errno = e;
}
/* Coalesced SIG_IOWAKE/SIG_SOCKWAKE kick (bit 1 of tt_thread::sock_wait caps queued RT signals to <= 1 per thread). */
bool tt_iowake_kick(tt_thread *t)
{
    if (!t) return false;
    pid_t tid = __atomic_load_n(&t->tid, __ATOMIC_ACQUIRE);
    if (!tid) return false;
    if (__atomic_fetch_or(&t->sock_wait, 2u, __ATOMIC_SEQ_CST) & 2u) return true;
    pid_t pid = getpid();
    for (int tries = 0; tries < 8; tries++) {
        if (syscall(SYS_tgkill, pid, tid, SIG_IOWAKE) == 0) return true;
        if (errno != EAGAIN) break;
        syscall(SYS_sched_yield);
    }
    int e = errno;
    __atomic_and_fetch(&t->sock_wait, ~2u, __ATOMIC_RELEASE);
    errno = e;
    return false;
}
void tt_iowake_drain(tt_thread *t)
{
    sio_drain();
    if (t) __atomic_and_fetch(&t->sock_wait, ~2u, __ATOMIC_SEQ_CST);
}
static inline void *iocp_live_stack_base(const tt_thread *t)
{
    void *sb = nullptr;
    uint8_t *teb = t ? __atomic_load_n(&t->teb, __ATOMIC_ACQUIRE) : nullptr;
    if (teb && tt_peek_ptr(teb + TEB_StackBase, &sb) && sb) return sb;
    return t ? __atomic_load_n(&t->stack_base, __ATOMIC_ACQUIRE) : nullptr;
}
bool tt::SyncIo::begin()
{
    if (t_ || !on_) return on_;
    if (!tt_thread_has_teb()) { on_ = false; return false; }   /* a native thread: nobody can name it */
    t_ = tt_current();
    tt_iowake_prepare();
    /* blocked on every wait, as Winsock does: the mask may have been restored behind our back */
    sigset_t m; sigemptyset(&m); sigaddset(&m, SIG_IOWAKE);
    pthread_sigmask(SIG_BLOCK, &m, &open_); sigdelset(&open_, SIG_IOWAKE);
    void *live_sb = iocp_live_stack_base(t_);
    uint32_t v = __atomic_load_n(&t_->sio, __ATOMIC_ACQUIRE);
    for (;;) {
        /* marked: an outer wait owns it (synchronous I/O from an APC inside a Winsock call), unless its frame is not
           above ours on the same stack: an exception or longjmp out of an APC inside that wait skipped its destructor.
           Take that over. A frame on another stack (a fiber switched to inside an APC) is not comparable: stay out. */
        if ((v & 3) && (t_->sio_stack != live_sb || (uintptr_t)t_->sio_frame > (uintptr_t)this)) return true;
        /* a takeover stores its IOSB after the CAS: before it, v still holds the dead generation, which a cancel
           naming our IOSB would end in our stead (and we would drain its kick) */
        __atomic_store_n(&t_->sio_iosb, (v & 3) ? nullptr : tt_sio_io, __ATOMIC_RELAXED);   /* (published by the CAS) */
        if (__atomic_compare_exchange_n(&t_->sio, &v, ((v + 4) & ~3u) | 1 /* a new generation */, false, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) break;
    }
    if (v & 3) __atomic_store_n(&t_->sio_iosb, tt_sio_io, __ATOMIC_RELEASE);
    if ((v & 3) == 2) tt_iowake_drain(t_);
    t_->sio_frame = this;
    t_->sio_stack = live_sb;
    own_ = true;
    return true;
}
void tt::SyncIo::end()
{
    uint32_t old = __atomic_fetch_and(&t_->sio, ~3u, __ATOMIC_ACQ_REL);
    if ((old & 3) == 2 || (__atomic_load_n(&t_->sock_wait, __ATOMIC_ACQUIRE) & 2u)) tt_iowake_drain(t_);
}
/* t is the caller (or terminated victim on TerminateThread): clear sio mark; only drain SIG_IOWAKE on t's own thread. */
void tt_sio_drop(tt_thread *t)
{
    if (!t) return;
    uint32_t old = __atomic_fetch_and(&t->sio, ~3u, __ATOMIC_ACQ_REL);
    if (tt_thread_has_teb() && t == tt_current() &&
        ((old & 3) == 2 || (__atomic_load_n(&t->sock_wait, __ATOMIC_ACQUIRE) & 2u)))
        tt_iowake_drain(t);
}
int tt::SyncIo::poll(struct pollfd *p, unsigned long n, int ms)
{
    if (!begin()) {
        if (ms <= 0) {
            int r;
            do { tt_known_wait known; r = ::poll(p, n, ms); } while (r < 0 && errno == EINTR);
            return r;
        }
        timespec end;
        clock_gettime(CLOCK_MONOTONIC, &end);
        int64_t ns_add = (int64_t)ms * 1000000LL;
        end.tv_sec += (time_t)(ns_add / 1000000000LL);
        end.tv_nsec += (long)(ns_add % 1000000000LL);
        if (end.tv_nsec >= 1000000000L) { end.tv_sec++; end.tv_nsec -= 1000000000L; }
        for (;;) {
            timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            int64_t left_ms = ((int64_t)(end.tv_sec - now.tv_sec) * 1000000000LL + (end.tv_nsec - now.tv_nsec) + 999999LL) / 1000000LL;
            if (left_ms < 0) left_ms = 0;
            int r;
            { tt_known_wait known; r = ::poll(p, n, left_ms > INT_MAX ? INT_MAX : (int)left_ms); }
            if (r >= 0 || errno != EINTR) return r;
            if (left_ms == 0) return 0;
        }
    }
    timespec end = {}, ts, *tp = nullptr;
    bool have_end = false;
    for (;;) {
        if (cancelled()) { errno = ECANCELED; return -1; }
        if (ms >= 0) {
            if (!have_end) {
                ts = { (time_t)(ms / 1000), (long)(ms % 1000) * 1000000L };
                if (ms > 0) {
                    clock_gettime(CLOCK_MONOTONIC, &end);
                    end.tv_sec += ts.tv_sec; end.tv_nsec += ts.tv_nsec;
                    if (end.tv_nsec >= 1000000000L) { end.tv_sec++; end.tv_nsec -= 1000000000L; }
                    have_end = true;
                }
                tp = &ts;
            } else {
                timespec now; clock_gettime(CLOCK_MONOTONIC, &now);
                int64_t left = (int64_t)(end.tv_sec - now.tv_sec) * 1000000000LL + (end.tv_nsec - now.tv_nsec);
                if (left < 0) left = 0;
                ts = { (time_t)(left / 1000000000LL), (long)(left % 1000000000LL) };
                tp = &ts;
            }
        }
        int r;
        { tt_known_wait known; r = ppoll(p, n, tp, &open_); }
        if (r >= 0 || errno != EINTR) return r;   /* (EINTR: the kick, a suspension, a stale kick: look again) */
    }
}
/* not O_NONBLOCK: the caller asked for a wait (a non-blocking descriptor answers EAGAIN at once, as before) */
static bool fd_blocks(int fd) { tt::KeepErrno ke; int fl = fcntl(fd, F_GETFL); return fl < 0 || !(fl & O_NONBLOCK); }
/* RWF_NOWAIT first: no syscall more than a plain read when data is there. Not for regular files, where it may
 * return less than is in the file (only what the page cache holds). Terminals refuse it (EOPNOTSUPP), remembered
 * in *hint: they poll (a ready ppoll returns at once), then read. */
/* Non-blocking single read/write for NO_NOWAIT fds (pipes/FIFOs/terminals) after poll() reports
 * readiness: avoids blocking inside ::read/::write while SIG_IOWAKE is masked (CancelSynchronousIo). */
static ssize_t sio_nb_rw(int fd, void *buf, size_t n, bool write)
{
    tt::SysvScopedLock l(nb_lock_for(fd));
    int fl = fcntl(fd, F_GETFL);
    bool nb = fl < 0 || (fl & O_NONBLOCK);
    if (!nb) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    ssize_t r;
    do { r = write ? ::write(fd, buf, n) : ::read(fd, buf, n); } while (r < 0 && errno == EINTR);
    int e = errno;
    if (!nb) fcntl(fd, F_SETFL, fl);
    errno = e;
    return r;
}
/* PIPE_NOWAIT on an anonymous pipe (pipe.cpp tt_pipe_anon_io): one try, whatever mode the descriptor is in, which Linux
 * programs may hold too; EAGAIN: nothing there, or no room */
ssize_t tt_pipe_try_io(int fd, void *buf, size_t n, bool write)
{
    for (bool cow_retried = false;;) {
        iovec v = { buf, n };
        ssize_t r = write ? pwritev2(fd, &v, 1, -1, RWF_NOWAIT) : preadv2(fd, &v, 1, -1, RWF_NOWAIT);
        if (r >= 0) return r;
        if (errno == EINTR) continue;
        if (errno == EFAULT && !write && !cow_retried) {
            cow_retried = true;
            (void)tt_vm_cow_materialize(buf, n);   /* PRACE-2 */
            continue;
        }
        if (errno != EOPNOTSUPP && errno != EINVAL && errno != ENOSYS) return -1;
        return sio_nb_rw(fd, buf, n, write);
    }
}
ssize_t tt::SyncIo::read(int fd, void *buf, size_t n, uint8_t *hint)
{
    bool nowait = !hint || !(__atomic_load_n(hint, __ATOMIC_RELAXED) & NO_NOWAIT);
    bool cow_retried = false;
    for (;;) {
        ssize_t r;
        if (nowait) { iovec v = { buf, n }; r = preadv2(fd, &v, 1, -1, RWF_NOWAIT); }
        else {
            pollfd pf = { fd, POLLIN, 0 };
            if (poll(&pf, 1, -1) < 0) return -1;
            r = sio_nb_rw(fd, buf, n, false);
        }
        if (r >= 0) return r;
        if (errno == EINTR) continue;
        if (errno == EFAULT && !cow_retried) {
            cow_retried = true;
            (void)tt_vm_cow_materialize(buf, n);   /* PRACE-2 */
            continue;
        }
        if (errno == EAGAIN && !nowait) continue;   /* ready, but another reader drained it first: poll again */
        if ((errno == EOPNOTSUPP || errno == EINVAL || errno == ENOSYS) && nowait) {
            nowait = false; if (hint) __atomic_or_fetch(hint, NO_NOWAIT, __ATOMIC_RELAXED); continue;
        }
        if (errno != EAGAIN || !nowait || !fd_blocks(fd)) return -1;
        pollfd pf = { fd, POLLIN, 0 };
        if (poll(&pf, 1, -1) < 0) return -1;
    }
}
ssize_t tt::SyncIo::write(int fd, const void *buf, size_t n, uint8_t *hint)
{
    bool nowait = !hint || !(__atomic_load_n(hint, __ATOMIC_RELAXED) & NO_NOWAIT);
    size_t done = 0;
    bool waited = false;
    for (;;) {
        ssize_t r;
        if (nowait) { iovec v = { (char *)buf + done, n - done }; r = pwritev2(fd, &v, 1, -1, RWF_NOWAIT); }
        else {
            pollfd pf = { fd, POLLOUT, 0 };
            if (poll(&pf, 1, -1) < 0) return errno == ECANCELED || !done ? -1 : (ssize_t)done;
            r = sio_nb_rw(fd, (char *)buf + done, n - done, true);
        }
        if (r >= 0) { done += (size_t)r; if (done >= n) return (ssize_t)done; continue; }
        if (errno == EINTR) continue;
        if (errno == EAGAIN && !nowait) continue;   /* ready, but another writer filled it: poll again */
        if ((errno == EOPNOTSUPP || errno == EINVAL || errno == ENOSYS) && nowait) {
            nowait = false; if (hint) __atomic_or_fetch(hint, NO_NOWAIT, __ATOMIC_RELAXED); continue;
        }
        /* the reader has gone during the write: ECONNRESET, nothing counts as written (Win11 26100:
         * q1440.broken.write.CreatePipe.sync.other_end_closed: 0/109 transferred=0; bug: TRUE for the part before) */
        if (errno == EPIPE && (done || waited)) { errno = ECONNRESET; return -1; }
        if (errno != EAGAIN || !nowait || !fd_blocks(fd)) return done ? (ssize_t)done : -1;
        waited = true;
        pollfd pf = { fd, POLLOUT, 0 };
        if (poll(&pf, 1, -1) < 0) return errno == ECANCELED || !done ? -1 : (ssize_t)done;   /* cancelled after a part: aborted (the part stays written) */
    }
}
/* t's synchronous I/O (with the IO_STATUS_BLOCK iosb, NULL: any) ends with ERROR_OPERATION_ABORTED. */
static bool sio_cancel(tt_thread *t, void *iosb)
{
    tt::KeepErrno ke;
    uint32_t v = __atomic_load_n(&t->sio, __ATOMIC_ACQUIRE);
    do {   /* the IOSB belongs to v's generation: a request that ended meanwhile fails the CAS, not its successor */
        if ((v & 3) != 1) return false;
        if (iosb && __atomic_load_n(&t->sio_iosb, __ATOMIC_RELAXED) != iosb) return false;
    } while (!__atomic_compare_exchange_n(&t->sio, &v, v ^ 3 /* 1 -> 2 */, false, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE));
    if (!tt_iowake_kick(t) && errno == EAGAIN) {
        uint32_t cur = v ^ 3;
        __atomic_compare_exchange_n(&t->sio, &cur, v, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
        return false;
    }
    return true;
}
/* the synchronous transfers that may block (tt_sio_on, nt_io.h); heap-pooled nodes keep guest stack addresses off
 * sio_on_head so SetThreadContext/SEH/TerminateThread stack clobber or unmap can never corrupt the global list. */
struct SioNode {
    tt_object *o;
    tt_thread *t;
    tt_sio_on *owner;
    SioNode *prev, *next;
    SioNode *free_next;
};
static_assert(alignof(tt_sio_on) >= 4);
static pthread_mutex_t sio_on_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t sio_out_cv = PTHREAD_COND_INITIALIZER;
static uint32_t sio_out_waiters;
static SioNode *sio_free_head;
static inline void sio_out_wake_locked()
{
    if (sio_out_waiters) pthread_cond_broadcast(&sio_out_cv);
}
static inline void sio_node_unlink_locked(SioNode *w)
{
    if (w->prev) w->prev->next = w->next;
    else __atomic_store_n(&sio_on_head, w->next, __ATOMIC_RELEASE);
    if (w->next) w->next->prev = w->prev;
    w->o = nullptr;
    w->t = nullptr;
    w->owner = nullptr;
    w->prev = w->next = nullptr;
    w->free_next = sio_free_head;
    sio_free_head = w;
}
#ifdef __x86_64__
extern "C" { __attribute__((visibility("hidden"))) extern __thread uintptr_t tt_wine_frame_root; }
#endif
static inline bool sio_addr_on_thread_stack(const tt_thread *t, uintptr_t addr)
{
    uint8_t *teb = t ? __atomic_load_n(&t->teb, __ATOMIC_ACQUIRE) : nullptr;
    if (teb) {
        uintptr_t hi = *(const uintptr_t *)(teb + TEB_StackBase);
        uintptr_t lo = *(const uintptr_t *)(teb + TEB_DeallocationStack);
        if (!lo) lo = *(const uintptr_t *)(teb + TEB_StackLimit);
        if (lo && hi) {
            lo = tt_low_in_room(lo);
            if (addr >= lo && addr < hi) return true;
        }
    }
    uintptr_t slo = 0, shi = 0;
    if (tt_syscall_stack_bounds(&slo, &shi)) {
#ifdef __x86_64__
        if (tt_wine_frame_root && tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN > shi)
            shi = tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN;
#endif
        if (addr >= slo && addr < shi) return true;
    }
#ifdef __x86_64__
    uintptr_t nlo = 0, nhi = 0;
    if (tt_ntb_stack_bounds(&nlo, &nhi) && addr >= nlo && addr < nhi) return true;
#endif
    return false;
}
/* until no other live thread is inside a synchronous transfer on o. No lock is held in the sleep. */
void tt_sio_wait_out(tt_object *o)
{
    if (!tt_thread_has_teb()) return;
    tt::UnwindUndo wait_undo(nullptr, [](void *arg) {
        if (!arg) return;
        tt::PlainLock l(sio_on_lock);
        if (sio_out_waiters) sio_out_waiters--;
    }, /*at_end=*/true);
    bool waiting = false;
    pthread_mutex_lock(&sio_on_lock);
    while (!tt_process_exiting && !tt_process_is_terminating() && !tt_process_only_exiter()) {
        bool in = false;
        for (SioNode *w = sio_on_head; w; w = w->next) {
            if (w->o != o || w->t == tt_current()) continue;
            if (!w->t || __atomic_load_n(&w->t->finished, __ATOMIC_ACQUIRE) ||
                (w->t->tid > 0 && tt_thread_tid_stopped(w->t->tid, false)))
                continue;
            in = true;
            break;
        }
        if (!in) break;
        if (!waiting) {
            sio_out_waiters++;
            wait_undo.held(&sio_out_waiters);
            waiting = true;
        }
        tt_cond_wait_look(&sio_out_cv, &sio_on_lock);
    }
    if (waiting) {
        sio_out_waiters--;
        wait_undo.end();
    }
    pthread_mutex_unlock(&sio_on_lock);
}
/* The last handle of a synchronous file object: Windows' CloseHandle waits for the object's lock, which a ReadFile, WriteFile,
 * ConnectNamedPipe or LockFileEx in another thread holds, and does not disturb the call (Win11 26100: sweep116
 * q1440.broken.*.own_handle_closed close_waits=1 ends=0; bug: it came back at once and the call failed, or never ended).
 * Only for what is recorded: pipes and byte-range locks. Not when another process has the file object too: there this is
 * not the last handle. */
static void sio_close_wait(tt_object *o)
{
    if (__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & TT_PORT_ELSEWHERE) return;
    if (o->u.file.pipe ? tt_pipe_is_shared(o) : (!o->u.file.is_dir && !__atomic_load_n(&o->u.file.locks, __ATOMIC_ACQUIRE))) {
        tt::KeepErrno ke;
        struct stat st;
        if (o->u.file.pipe || o->u.file.fd <= 2 || !(__atomic_load_n(&o->u.file.waits, __ATOMIC_SEQ_CST) & 1) /* sync_waits */ || fstat(o->u.file.fd, &st) || !S_ISFIFO(st.st_mode)) return;
    }
    tt_sio_wait_out(o);
}
tt_sio_on::tt_sio_on(tt_object *obj) : o(nullptr), t(obj && tt_thread_has_teb() ? tt_current() : nullptr), prev(nullptr), next(nullptr)
{
    if (!t) return;
    SioNode *n = nullptr;
    {
        tt::SysvScopedLock l(sio_on_lock);
        if (sio_free_head) { n = sio_free_head; sio_free_head = n->free_next; }
    }
    if (!n) {
        n = new (std::nothrow) SioNode{};
        if (!n) { t = nullptr; return; }
    }
    n->o = obj;
    n->t = t;
    n->owner = this;
    n->prev = nullptr;
    n->free_next = nullptr;
    const bool stack_node = sio_addr_on_thread_stack(t, (uintptr_t)this);
    tt_nosuspend_enter();
    {
        tt::SysvScopedLock l(sio_on_lock);
        n->next = sio_on_head;
        if (n->next) n->next->prev = n;
        __atomic_store_n(&sio_on_head, n, __ATOMIC_SEQ_CST);
        __atomic_store_n(&next, (tt_sio_on *)n, __ATOMIC_RELEASE);
    }
    if (stack_node) {
        o = (tt_object *)(uintptr_t)1;
        prev = (tt_sio_on *)__atomic_load_n(&t->wait_q, __ATOMIC_RELAXED);
        __atomic_store_n(&t->wait_q, (void *)((uintptr_t)this | 2u), __ATOMIC_RELEASE);
    }
    tt_nosuspend_leave();
}
tt_sio_on::~tt_sio_on()
{
    if (o == (tt_object *)(uintptr_t)1) {
        tt_nosuspend_enter();
        tt_thread *me = tt_thread_has_teb() ? tt_current() : nullptr;
        wait_q_unlink(me, (void *)((uintptr_t)this | 2u));
        o = nullptr;
        prev = nullptr;
        tt_sio_on_unlink(this);
        tt_nosuspend_leave();
        return;
    }
    tt_sio_on_unlink(this);
}
void tt_sio_on_unlink(tt_sio_on *s)
{
    if (!s || !__atomic_load_n(&s->t, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock l(sio_on_lock);
    SioNode *target = (SioNode *)__atomic_load_n(&s->next, __ATOMIC_ACQUIRE);
    bool found = false;
    if (target) {
        for (SioNode *w = sio_on_head; w; w = w->next) {
            if (w == target && w->owner == s) {
                sio_node_unlink_locked(w);
                found = true;
                break;
            }
        }
    }
    __atomic_store_n(&s->next, (tt_sio_on *)nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&s->t, (tt_thread *)nullptr, __ATOMIC_RELEASE);
    if (found) sio_out_wake_locked();
}
/* a terminated thread's transfer: its stack goes, and with it the entry (bug: CancelIoEx said that it ended the read) */
static void sio_on_thread_gone(tt_thread *t)
{
    if (!__atomic_load_n(&sio_on_head, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock l(sio_on_lock);
    bool any = false;
    for (SioNode *w = sio_on_head, *nx; w; w = nx) {
        nx = w->next;
        if (w->t != t) continue;
        sio_node_unlink_locked(w);
        any = true;
    }
    if (any) sio_out_wake_locked();
}
/* under the lock the waiter is still inside its transfer (its tt::SyncIo, if marked, is this one) */
static bool sio_cancel_on(tt_object *o)
{
    bool any = false;
    tt::SysvScopedLock l(sio_on_lock);
    for (SioNode *w = sio_on_head; w; w = w->next)
        if (w->o == o && w->t && sio_cancel(w->t, nullptr)) any = true;
    return any;
}
/* STATUS_INVALID_HANDLE, STATUS_ACCESS_DENIED (no THREAD_TERMINATE), STATUS_NOT_FOUND (nothing synchronous pending), 0 */
static NTSTATUS cancel_sync(HANDLE th, void *iosb)
{
    DWORD rights = 0;
    UnwindRef r(th == (HANDLE)(LONG_PTR)-2 ? nullptr : th, TT_OBJ_THREAD, &rights);
    tt_thread *t;
    uint64_t serial;
    if (th == (HANDLE)(LONG_PTR)-2) {   /* the caller: never blocked, unless from an APC */
        t = tt_thread_has_teb() ? tt_current() : nullptr;
        serial = tt_issuer();
    } else {
        if (!r) return (NTSTATUS)0xC0000008;
        if (!tt_rights_any(rights, 0x1 /* THREAD_TERMINATE */)) return (NTSTATUS)0xC0000022;
        t = r->u.thread.t;   /* (NULL: another process's thread; gap: its I/O is not reached) */
        if (t && __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) t = nullptr;
        serial = t ? t->serial : 0;
    }
    /* XUSB device waits (topic 176) and synchronous HID reads have their own cancellation; with an IOSB filter they are reached once
       NtDeviceIoControlFile has a SyncIoBlock. */
    bool any = t && sio_cancel(t, iosb);
    if (!iosb) {
        extern bool tt_dirwatch_cancel_sync(uint64_t serial);   /* dirwatch.cpp: synchronous ReadDirectoryChangesW */
        any |= tt_xusb_cancel_sync(serial); any |= tt_hid_cancel_sync(serial); any |= tt_dirwatch_cancel_sync(serial);
        any |= tt_flocks_cancel_sync(serial); any |= tt_comm_cancel_sync(serial);
        if (tt_mailslot_any()) any |= tt_mailslot_cancel_sync(serial);
    }
    return any ? 0 : (NTSTATUS)0xC0000225;
}
/* CancelSynchronousIo: the synchronous I/O the thread is blocked in (pipes, FIFOs, terminals, synchronous sockets'
 * blocking calls) fails with ERROR_OPERATION_ABORTED; nothing pending: ERROR_NOT_FOUND. Needs THREAD_TERMINATE. */
static WINAPI BOOL tt_CancelSynchronousIo(HANDLE th)
{
    NTSTATUS st = cancel_sync(th, nullptr);
    if (!st) return TRUE;
    tt_set_last_error(st == (NTSTATUS)0xC0000008 ? ERROR_INVALID_HANDLE : st == (NTSTATUS)0xC0000022 ? ERROR_ACCESS_DENIED : 1168 /* ERROR_NOT_FOUND */);
    return FALSE;
}
struct sio_status { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; };
/* NtCancelSynchronousIoFile(thread, iosb: only the request with that IO_STATUS_BLOCK (NULL: any), status): the status
 * goes to *status too (STATUS_SUCCESS or STATUS_NOT_FOUND, Information 0) */
static inline bool iocp_pseudo_handle(HANDLE h, bool include_thread)
{
    LONG_PTR v = (LONG_PTR)h;
    return v == -1 || v == -4 || v == -5 || v == -6 || (include_thread && v == -2);
}
static WINAPI NTSTATUS tt_NtCancelSynchronousIoFile(HANDLE th, void *iosb, sio_status *status)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(status, sizeof *status, &pst)) return pst;
    if (!th) return (NTSTATUS)0xC0000008;
    if (th != (HANDLE)(LONG_PTR)-2) {
        if (iocp_pseudo_handle(th, false)) return (NTSTATUS)0xC0000024;   /* STATUS_OBJECT_TYPE_MISMATCH */
        tt::Ref tr = tt::handle(th, 0);
        if (!tr) return (NTSTATUS)0xC0000008;
        if (tr->type != TT_OBJ_THREAD) return (NTSTATUS)0xC0000024;
    }
    NTSTATUS st = cancel_sync(th, iosb);
    if (st == (NTSTATUS)0xC0000022) return st;
    sio_status out = { { st }, 0 };
    if (!tt_poke_copy(status, &out, sizeof out)) return (NTSTATUS)0xC0000005;
    return st;
}

static WINAPI __attribute__((noinline, cold)) BOOL ov_fail_status(DWORD st)
{
    tt_set_last_nt_error((NTSTATUS)st);
    if (st == ST_END_OF_FILE) tt_set_last_error(38 /* ERROR_HANDLE_EOF */);
    return FALSE;
}
/* Windows waits on hEvent, without one on the handle. true: *res is the function's result (the wait failed, timed
 * out, was alerted, or ended with Internal still pending: a program that signals the event of an OVERLAPPED it
 * completes itself; bug: such a wait slept forever on Internal, which only Titania's own completions wake).
 * false: Internal is final, or the wait is the futex wait below.
 * Bit 0 of the file handle (the caller's "compatibility" mark) is not part of the handle; with it a timeout is
 * not an error: the status is reported as it is.
 * shortcut: without hEvent only an event passed as the handle is waited for; files, pipes, sockets and devices
 * keep the futex wait, which every completion in Titania wakes (they do not signal the file object). */
static bool ov_wait_handle(HANDLE h, OVERLAPPED_ *ov, DWORD *n, DWORD ms, BOOL alertable, BOOL *res)
{
    bool compat = (uintptr_t)h & 1;
    HANDLE target = ov_event(ov);
    if (!target) {
        target = (HANDLE)((uintptr_t)h & ~(uintptr_t)1);
        tt::Ref o = tt::handle(target, 0);
        if (o && o->type != TT_OBJ_EVENT) return false;
    }
    DWORD r = tt_wait_single(target, ms, alertable);
    *res = FALSE;
    if (r == WAIT_FAILED) return true;   /* last error from the wait */
    if (r && !(compat && r == WAIT_TIMEOUT)) { tt_set_last_error(r); return true; }   /* WAIT_TIMEOUT, WAIT_IO_COMPLETION */
    if (__atomic_load_n(&ov->Internal, __ATOMIC_ACQUIRE) != ST_PENDING) return false;
    if (!r && ov_wait_pending_grace(ov, ms)) return false;
    *n = (DWORD)__atomic_load_n(&ov->InternalHigh, __ATOMIC_RELAXED);
    tt_set_last_error(997 /* ERROR_IO_PENDING */);
    *res = TRUE;
    return true;
}
/* The alertable wait for a status without an event: on the status word, and on the word a user APC wakes the thread
 * by. True: an APC ran; false: the status is final, or ms is over. */
static __attribute__((noinline, cold)) bool ov_wait_alerted(OVERLAPPED_ *ov, DWORD ms, bool *timed_out)
{
    tt_thread *me = tt_current();
    uint32_t *slot = ov_wait_slot(ov);
    tt::UnwindUndo slot_undo(nullptr, ov_wait_slot_undo, /*at_end=*/true);
    uint64_t end = 0;
    int64_t end_ts[2] = { 0, 0 };   /* __kernel_timespec, 32-bit processes too */
    uint64_t qpc_target = 0;
    bool have_qpc = false;
    if (ms != 0xFFFFFFFF) {
        end = tt_monotonic_100ns() + (uint64_t)ms * 10000;
        end_ts[0] = (int64_t)(end / 10000000);
        end_ts[1] = (int64_t)(end % 10000000) * 100;
        uint64_t q0 = tt_qpc_fast_100ns();
        qpc_target = q0 + (uint64_t)ms * 10000ull;
        have_qpc = qpc_target >= q0;
    }
    if (tt_wait_single((HANDLE)(LONG_PTR)-2 /* this thread */, 0, true) == WAIT_IO_COMPLETION) return true;
    while (__atomic_load_n(&ov->Internal, __ATOMIC_ACQUIRE) == ST_PENDING) {
        uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
        if (tt_wait_single((HANDLE)(LONG_PTR)-2 /* this thread */, 0, true) == WAIT_IO_COMPLETION) return true;
        if (ms != 0xFFFFFFFF && tt_monotonic_100ns() >= end) {
            uint64_t qnow = have_qpc ? tt_qpc_fast_100ns() : 0;
            if (!have_qpc || qnow >= qpc_target) { *timed_out = true; break; }
            end = tt_monotonic_100ns() + (qpc_target - qnow);
            end_ts[0] = (int64_t)(end / 10000000);
            end_ts[1] = (int64_t)(end % 10000000) * 100;
        }
        struct { uint64_t val, uaddr; uint32_t flags, reserved; } w[2] = {
            { seq, (uintptr_t)&me->wake_seq, 2 /* FUTEX_32 */ | FUTEX_PRIVATE_FLAG, 0 },
            { ST_PENDING, (uintptr_t)&ov->Internal, 2 | FUTEX_PRIVATE_FLAG, 0 } };
        __atomic_exchange_n(&me->wake_sleeping, 1, __ATOMIC_SEQ_CST);
        tt_nosuspend_enter();
        __atomic_add_fetch(slot, 1, __ATOMIC_SEQ_CST);
        slot_undo.held(slot);
        tt_nosuspend_leave();
        bool slept = tt_wait_syscall(SYS_futex_waitv, w, 2, 0, ms != 0xFFFFFFFF ? end_ts : NULL, CLOCK_MONOTONIC) >= 0
            || errno == EAGAIN || errno == EINTR || errno == ETIMEDOUT;
        tt_nosuspend_enter();
        slot_undo.held(nullptr);
        __atomic_sub_fetch(slot, 1, __ATOMIC_RELAXED);
        tt_nosuspend_leave();
        __atomic_store_n(&me->wake_sleeping, 0, __ATOMIC_RELAXED);
        /* no futex_waitv here (a kernel before 5.16, a seccomp filter), or an OVERLAPPED it refuses (not aligned) */
        if (!slept && tt_wait_single((HANDLE)(LONG_PTR)-2, 1, true) == WAIT_IO_COMPLETION) return true;
    }
    return false;
}
static __attribute__((noinline, cold)) BOOL ov_wait_futex(OVERLAPPED_ *ov, DWORD *n, DWORD ms, BOOL alertable, bool compat)
{
    bool timed_out = false;
    if (alertable && ov_wait_alerted(ov, ms, &timed_out)) { tt_set_last_error(WAIT_IO_COMPLETION); return FALSE; }
    tt::KeepErrno ke;
    uint32_t *slot = ov_wait_slot(ov);
    tt::UnwindUndo slot_undo(nullptr, ov_wait_slot_undo, /*at_end=*/true);
    tt_nosuspend_enter();
    __atomic_add_fetch(slot, 1, __ATOMIC_SEQ_CST);
    slot_undo.held(slot);
    tt_nosuspend_leave();
    struct timespec end = {};
    bool have_end = false;
    bool last_timed_out = false;
    uint64_t qpc_target = 0;
    bool have_qpc = false;
    while (!timed_out && __atomic_load_n(&ov->Internal, __ATOMIC_SEQ_CST) == ST_PENDING) {
        const struct timespec *tp = NULL;
        if (ms != 0xFFFFFFFF) {
            if (!have_end) {
                iocp_deadline_init_sysv(&end, &qpc_target, &have_qpc, (uint64_t)ms * 10000ull);
                have_end = true;
            } else {
                bool mono_expired = last_timed_out;
                last_timed_out = false;
                if (!mono_expired) {
                    struct timespec now; clock_gettime(CLOCK_MONOTONIC, &now);
                    mono_expired = now.tv_sec > end.tv_sec || (now.tv_sec == end.tv_sec && now.tv_nsec >= end.tv_nsec);
                }
                if (mono_expired) {
                    if (!have_qpc || iocp_rearm_qpc_sysv(&end, qpc_target, (const uint32_t *)&ov->Internal, (uint32_t)ST_PENDING, NULL)) {
                        timed_out = true;
                        break;
                    }
                }
            }
            tp = &end;
        }
        long fr = tt_wait_syscall(SYS_futex, (uint32_t *)&ov->Internal, FUTEX_WAIT_BITSET_PRIVATE, ST_PENDING, tp, NULL, FUTEX_BITSET_MATCH_ANY);
        last_timed_out = (tp != NULL && fr < 0 && errno == ETIMEDOUT);
    }
    tt_nosuspend_enter();
    slot_undo.end();
    __atomic_sub_fetch(slot, 1, __ATOMIC_RELAXED);
    tt_nosuspend_leave();
    if (timed_out && !compat) { tt_set_last_error(WAIT_TIMEOUT); return FALSE; }
    DWORD st = (DWORD)__atomic_load_n(&ov->Internal, __ATOMIC_ACQUIRE);
    *n = (DWORD)__atomic_load_n(&ov->InternalHigh, __ATOMIC_RELAXED);
    if (st == ST_PENDING) { tt_set_last_error(997 /* ERROR_IO_PENDING */); return TRUE; }   /* the marked handle's timeout */
    if ((int32_t)st < 0) return ov_fail_status(st);
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI __attribute__((noinline, cold)) BOOL ov_wait_slow(HANDLE h, OVERLAPPED_ *ov, DWORD *n, DWORD ms, BOOL alertable)
{
    BOOL res;
    if (ov_wait_handle(h, ov, n, ms, alertable, &res)) return res;
    return ov_wait_futex(ov, n, ms, alertable, ((uintptr_t)h & 1) != 0);
}
BOOL tt_ov_wait_file_obj(void *ovp, DWORD *n)
{
    OVERLAPPED_ *ov = (OVERLAPPED_ *)ovp;
    if (!ov || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ULONG_PTR cur = __atomic_load_n(&ov->Internal, __ATOMIC_ACQUIRE);
    if (cur == ST_PENDING) return ov_wait_futex(ov, n, 0xFFFFFFFFu, FALSE, false);
    *n = (DWORD)__atomic_load_n(&ov->InternalHigh, __ATOMIC_RELAXED);
    DWORD st = (DWORD)cur;
    if ((int32_t)st < 0) return ov_fail_status(st);
    tt_set_last_error(0);
    return TRUE;
}
/* The result of an OVERLAPPED. Complete: one load, no system call. Windows (10 1809 and later) sets the last error
 * on success too (0). always_wait: GetOverlappedResultEx with a timeout waits for the event (or handle) even when
 * the status is already final, unless bit 0 of the file handle is set; GetOverlappedResult does not. */
static inline __attribute__((always_inline)) BOOL ov_result(HANDLE h, OVERLAPPED_ *ov, DWORD *n, DWORD ms, BOOL alertable, bool always_wait)
{
    if (__builtin_expect(!ov || !n, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ULONG_PTR cur = __atomic_load_n(&ov->Internal, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur == ST_PENDING, 0) || (always_wait && ms && !((uintptr_t)h & 1))) {
        if (!ms) { tt_set_last_error(996 /* ERROR_IO_INCOMPLETE */); return FALSE; }
        return ov_wait_slow(h, ov, n, ms, alertable);
    }
    *n = (DWORD)__atomic_load_n(&ov->InternalHigh, __ATOMIC_RELAXED);
    DWORD st = (DWORD)cur;
    if (__builtin_expect((int32_t)st < 0, 0)) return ov_fail_status(st);
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI __attribute__((noinline, cold)) BOOL ov_result_diag(HANDLE h, OVERLAPPED_ *ov, DWORD *n, DWORD ms, BOOL alertable, bool always_wait)
{
    if (!ov || !n) return ov_result(h, ov, n, ms, alertable, always_wait);
    static __thread uint32_t s_cnt_wait, s_cnt_poll;
    uint32_t *cap = ms ? &s_cnt_wait : &s_cnt_poll;
    uint32_t lim = ms ? 256u : 32u;
    void *int_in = nullptr, *hev = nullptr;
    tt_peek_ptr(&ov->Internal, &int_in);
    tt_peek_ptr(&ov->hEvent, &hev);
    BOOL ret = ov_result(h, ov, n, ms, alertable, always_wait);
    DWORD gle = tt_get_last_error();
    bool err = !ret && !(ms == 0 && gle == 996u /* ERROR_IO_INCOMPLETE */);
    if (!err && *cap >= lim) return ret;
    int type = -1;
    tt::Ref o = tt::handle((HANDLE)((uintptr_t)h & ~(uintptr_t)1), 0);
    if (o) {
        if (o->type == TT_OBJ_SOCKET || (o->type == TT_OBJ_FILE && (o->u.file.sock || o->u.file.pipe)))
            return ret;
        type = o->type;
    }
    if (!err) (*cap)++;
    void *int_out = nullptr;
    tt_peek_ptr(&ov->Internal, &int_out);
    uint32_t n_out = 0;
    tt_peek_u32(n, &n_out);
    tt_log("ov_res: h=%p (type=%d) ov=%p hEvent=%p wait=%u always=%d int_in=0x%lx -> ret=%d n=%u int_out=0x%lx gle=%u\n",
           h, type, (const void *)ov, hev, (unsigned)ms, (int)always_wait,
           (unsigned long)(uintptr_t)int_in, (int)ret, (unsigned)n_out,
           (unsigned long)(uintptr_t)int_out, (unsigned)gle);
    return ret;
}
static WINAPI __attribute__((noinline)) BOOL ov_result_ex_slow(HANDLE h, OVERLAPPED_ *ov, DWORD *n, DWORD ms, BOOL alertable)
{
    if (__builtin_expect(tt_debug >= 1, 0)) return ov_result_diag(h, ov, n, ms, alertable, true);
    return ov_result(h, ov, n, ms, alertable, true);
}
static WINAPI __attribute__((noinline)) BOOL ov_result_slow(HANDLE h, OVERLAPPED_ *ov, DWORD *n, BOOL wait)
{
    DWORD ms = wait ? 0xFFFFFFFFu : 0u;
    if (__builtin_expect(tt_debug >= 1, 0)) return ov_result_diag(h, ov, n, ms, FALSE, false);
    return ov_result(h, ov, n, ms, FALSE, false);
}
static WINAPI TT_NOSP BOOL tt_GetOverlappedResultEx(HANDLE h, OVERLAPPED_ *ov, DWORD *n, DWORD ms, BOOL alertable)
{
    if (__builtin_expect(tt_debug <= 0 && ov && n, 1)) {
        ULONG_PTR cur = __atomic_load_n(&ov->Internal, __ATOMIC_ACQUIRE);
        if (__builtin_expect(cur != ST_PENDING, 1)) {
            if (__builtin_expect((!ms || ((uintptr_t)h & 1)) && (int32_t)(DWORD)cur >= 0, 1)) {
                *n = (DWORD)__atomic_load_n(&ov->InternalHigh, __ATOMIC_RELAXED);
                tt_set_last_error(0);
                return TRUE;
            }
        } else if (!ms) {
            tt_set_last_error(996 /* ERROR_IO_INCOMPLETE */);
            return FALSE;
        }
    }
    return ov_result_ex_slow(h, ov, n, ms, alertable);
}
static WINAPI TT_NOSP BOOL tt_GetOverlappedResult(HANDLE h, OVERLAPPED_ *ov, DWORD *n, BOOL wait)
{
    if (__builtin_expect(tt_debug <= 0 && ov && n, 1)) {
        ULONG_PTR cur = __atomic_load_n(&ov->Internal, __ATOMIC_ACQUIRE);
        if (__builtin_expect(cur != ST_PENDING, 1)) {
            if (__builtin_expect((int32_t)(DWORD)cur >= 0, 1)) {
                *n = (DWORD)__atomic_load_n(&ov->InternalHigh, __ATOMIC_RELAXED);
                tt_set_last_error(0);
                return TRUE;
            }
        } else if (!wait) {
            tt_set_last_error(996 /* ERROR_IO_INCOMPLETE */);
            return FALSE;
        }
    }
    return ov_result_slow(h, ov, n, wait);
}

/* ================================================================== ntdll */

struct IOSB_ { union { LONG Status; void *Pointer; }; ULONG_PTR Information; };
static_assert(sizeof(IOSB_) == (TT_64 ? 16 : 8), "IO_STATUS_BLOCK size");
static_assert(offsetof(IOSB_, Information) == (TT_64 ? 8 : 4), "IO_STATUS_BLOCK.Information");
struct IOCP_OA_ { ULONG Length; HANDLE RootDirectory; UNICODE_STRING *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; };

static DWORD map_iocp_access(DWORD a)
{
    DWORD g = a & 0x001F0003u;
    if (a & 0x80000000u) g |= 0x00020001u;   /* GENERIC_READ -> STANDARD_RIGHTS_READ | IO_COMPLETION_QUERY_STATE */
    if (a & 0x40000000u) g |= 0x00020002u;   /* GENERIC_WRITE -> STANDARD_RIGHTS_WRITE | IO_COMPLETION_MODIFY_STATE */
    if (a & 0x20000000u) g |= 0x00120000u;   /* GENERIC_EXECUTE -> STANDARD_RIGHTS_EXECUTE | SYNCHRONIZE */
    if (a & 0x10000000u) g |= 0x001F0003u;   /* GENERIC_ALL -> IO_COMPLETION_ALL_ACCESS */
    if (a & 0x02000000u) g |= 0x001F0003u;   /* MAXIMUM_ALLOWED */
    return g | 0x00800000u;                  /* TT_ACCESS_TRACKED / TT_ACCESS_NONE sentinel */
}

static WINAPI NTSTATUS tt_NtCancelIoFile(HANDLE h, IOSB_ *iosb)
{
    if (iocp_pseudo_handle(h, true)) return (NTSTATUS)0xC0000024;                     /* STATUS_OBJECT_TYPE_MISMATCH */
    UnwindRef o(h);
    if (!o) return (NTSTATUS)0xC0000008;                                              /* STATUS_INVALID_HANDLE */
    if (!cancelable(o.get())) return (NTSTATUS)0xC0000024; /* STATUS_OBJECT_TYPE_MISMATCH */
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(iosb, sizeof *iosb, &pst)) return pst;
    cancel_all_kinds(o.get(), NULL, tt_current());
    IOSB_ out = {};
    if (!tt_poke_copy(iosb, &out, sizeof out)) return (NTSTATUS)0xC0000005;
    return 0;
}

static WINAPI NTSTATUS tt_NtCancelIoFileEx(HANDLE h, IOSB_ *req, IOSB_ *iosb)
{
    if (iocp_pseudo_handle(h, true)) return (NTSTATUS)0xC0000024;                     /* STATUS_OBJECT_TYPE_MISMATCH */
    UnwindRef o(h);
    if (!o) return (NTSTATUS)0xC0000008;                                              /* STATUS_INVALID_HANDLE */
    if (!cancelable(o.get())) return (NTSTATUS)0xC0000024; /* STATUS_OBJECT_TYPE_MISMATCH */
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(iosb, sizeof *iosb, &pst)) return pst;
    bool any = false;
    if (req) {
        UnwindNtPins up(req);
        if (up.count) {
            for (size_t i = 0; i < up.count; i++) {
                if (cancel_all_kinds(o.get(), (OVERLAPPED_ *)up.pin_at(i), NULL)) any = true;
                up.unpin_next();
            }
        } else {
            any = cancel_all_kinds(o.get(), (OVERLAPPED_ *)req, NULL);
        }
    } else {
        any = cancel_all_kinds(o.get(), NULL, NULL);
    }
    NTSTATUS st = any ? 0 : (NTSTATUS)0xC0000225;                                     /* STATUS_NOT_FOUND */
    IOSB_ out = {};
    out.Status = (LONG)st;
    if (!tt_poke_copy(iosb, &out, sizeof out)) return (NTSTATUS)0xC0000005;
    return st;
}
/* Named IoCompletion registry + NtAllocateReserveObject ('RESV', distinct from KTM 'R') */
extern NTSTATUS tt_nt_own_list_name(const void *oa);   /* ntdll_obj.cpp */
namespace {
constexpr int RESERVE_KIND = 0x52455356;
struct reserve_obj { ULONG type; }; /* 0 = UserApc, 1 = IoCompletion */
void reserve_destroy(void *p) { delete (reserve_obj *)p; }

pthread_mutex_t iocp_name_lock = PTHREAD_MUTEX_INITIALIZER;
struct named_iocp_entry { std::u16string name; tt_object *obj; };
std::vector<named_iocp_entry> *g_named_iocps = nullptr;
WINAPI __attribute__((noinline, cold)) std::vector<named_iocp_entry> *named_iocps_init()
{
    alignas(std::vector<named_iocp_entry>) static unsigned char buf[sizeof(std::vector<named_iocp_entry>)];
    static auto *v = new (buf) std::vector<named_iocp_entry>();
    __atomic_store_n(&g_named_iocps, v, __ATOMIC_RELEASE);
    return v;
}
inline std::vector<named_iocp_entry> &named_iocps()
{
    auto *v = __atomic_load_n(&g_named_iocps, __ATOMIC_ACQUIRE);
    return __builtin_expect(v != nullptr, 1) ? *v : *named_iocps_init();
}
} // namespace
/* Returns false if a concurrent open/create re-acquired a handle before we could unregister. */
static bool iocp_unregister_named_if_last(tt_object *o)
{
    tt_object *drop = nullptr;
    {
        tt::SysvScopedLock l(iocp_name_lock);
        if (__atomic_load_n(&o->handles, __ATOMIC_ACQUIRE) > 0) return false;
        auto &v = named_iocps();
        for (size_t i = 0; i < v.size(); ++i) {
            if (v[i].obj == o) {
                drop = v[i].obj;
                if (i + 1 < v.size()) v[i] = std::move(v.back());
                v.pop_back();
                break;
            }
        }
    }
    if (drop) tt_object_release(drop);
    return true;
}
namespace {
bool iocp_name_eq(const std::u16string &a, const std::u16string &b, bool ci)
{
    if (a.size() != b.size()) return false;
    if (!ci) return a == b;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + 32);
        if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + 32);
        if (ca != cb) return false;
    }
    return true;
}
/* the name of a new object against everything that is not in these lists; name: as given, not empty */
LONG iocp_new_name(const IOCP_OA_ &oa_copy, std::u16string &name)
{
    UNICODE_STRING us = {};
    us.Length = us.MaximumLength = (USHORT)(name.size() * 2);
    us.Buffer = (WCHAR *)name.data();
    IOCP_OA_ c = oa_copy; c.ObjectName = &us;
    return (LONG)tt_nt_own_list_name(&c);
}
LONG iocp_expand_root(const IOCP_OA_ &oa_copy, std::u16string &name, bool &has_name, bool is_create = true)
{
    if (!oa_copy.RootDirectory) return 0;
    if (!oa_copy.ObjectName) return (LONG)0xC0000033; /* STATUS_OBJECT_NAME_INVALID (before RootDirectory handle lookup) */
    if (is_create && !has_name) return 0;   /* Win11: empty ObjectName on Create creates unnamed, ignoring RootDirectory */
    if (iocp_pseudo_handle(oa_copy.RootDirectory, true)) return (LONG)0xC0000024;
    tt::Ref r = tt::handle(oa_copy.RootDirectory, 0);
    if (!r) return (LONG)0xC0000008;
    std::u16string dpath;
    if (!tt_nt_dir_path(oa_copy.RootDirectory, dpath)) return (LONG)0xC0000024;
    if (!has_name || name.empty()) return (LONG)0xC0000024; /* STATUS_OBJECT_TYPE_MISMATCH */
    if (name[0] == u'\\') return (LONG)0xC000003B; /* STATUS_OBJECT_PATH_SYNTAX_BAD */
    name = (dpath == u"\\" ? dpath : dpath + u'\\') + name;
    has_name = true;
    return 0;
}
} // namespace

extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
extern HANDLE tt_handle_alloc_counted(tt_object *o, DWORD access, bool inherit, bool counted);
/* A further handle to a named port or packet. false: its last handle was closed since it was found, so its name is free
 * again and the port shut down (H17E-1: pin o->handles so reopen never resurrects 0 -> 1). */
static bool named_reopen(tt_object *o, DWORD access, bool inherit, HANDLE *h)
{
    if (!tt_object_handle_pin(o)) return false;
    *h = tt_handle_alloc_counted(o, access, inherit, /*counted=*/true);
    if (!*h) tt_object_release(o);
    return true;
}

bool tt_iocp_object_name(const tt_object *o, std::u16string &out)
{
    if (!o || o->type != TT_OBJ_IOCP) return false;
    tt::SysvScopedLock l(iocp_name_lock);
    for (const auto &e : named_iocps()) {
        if (e.obj == o) { out = e.name; return true; }
    }
    return false;
}

static WINAPI LONG create_iocp(HANDLE *out, DWORD access, void *oa, ULONG threads)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof *out, &pst)) return (LONG)pst;
    IOCP_OA_ oa_copy = {};
    std::u16string name_u16;
    bool has_name = false;
    if (oa) {
        if (tt_oa_misaligned(oa)) return (LONG)0x80000002; /* STATUS_DATATYPE_MISALIGNMENT */
        if (!tt_probe_read_val((const IOCP_OA_ *)oa, &oa_copy, &pst)) return (LONG)pst;
        if (!tt_oa_header_ok(oa_copy.Length, oa_copy.Attributes)) return (LONG)0xC000000D;                 /* STATUS_INVALID_PARAMETER */
        if (oa_copy.ObjectName) {
            UNICODE_STRING us{};
            if (!tt_probe_read_val(oa_copy.ObjectName, &us, &pst)) return (LONG)pst;
            if (us.Length && ((uintptr_t)us.Buffer & 1)) return (LONG)0x80000002; /* STATUS_DATATYPE_MISALIGNMENT */
            if (us.Length && !tt_probe_read_range(us.Buffer, us.Length, &pst)) return (LONG)pst;
            if ((us.Length & 1) || us.Length >= 0xFFFE) return (LONG)0xC0000033; /* STATUS_OBJECT_NAME_INVALID */
            if (us.Length) {
                if (!tt::try_str_reserve(name_u16, us.Length / 2)) return (LONG)0xC0000017; /* STATUS_NO_MEMORY */
                name_u16.resize(us.Length / 2);
                if (!tt_probe_peek_copy(name_u16.data(), us.Buffer, us.Length))
                    return (LONG)(tt_peek_fault_vm == 1 ? 0x80000001u : 0xC0000005u);
                has_name = true;
            }
        }
        if (LONG nst = has_name ? iocp_new_name(oa_copy, name_u16) : 0) return nst;
        if (LONG rst = iocp_expand_root(oa_copy, name_u16, has_name, true)) return rst;
    }
    if (oa && (oa_copy.Attributes & 0x10u /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
        return (LONG)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    if (access & ~0xF31F0003u) return (LONG)0xC0000022; /* STATUS_ACCESS_DENIED */
    const bool priv_sec = !(access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) || tt_privilege_enabled(8 /* SeSecurityPrivilege */);
    if (has_name) {
        bool ci = (oa_copy.Attributes & 0x40 /* OBJ_CASE_INSENSITIVE */) != 0;
    again:   /* another thread created or closed the object of that name meanwhile */
        tt::Ref existing;
        {
            tt::SysvScopedLock l(iocp_name_lock);
            auto &v = named_iocps();
            for (const auto &e : v) {
                if (iocp_name_eq(e.name, name_u16, ci)) {
                    if (__atomic_load_n(&e.obj->handles, __ATOMIC_ACQUIRE) <= 0) continue;
                    if (!(oa_copy.Attributes & 0x80 /* OBJ_OPENIF */))
                        return (LONG)0xC0000035; /* STATUS_OBJECT_NAME_COLLISION */
                    if (!tt_object_try_ref(e.obj)) continue;
                    existing = tt::Ref(e.obj);
                    break;
                }
            }
        }
        if (existing) {
            if (!access) return (LONG)0xC0000022; /* STATUS_ACCESS_DENIED */
            if (!priv_sec) return (LONG)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
            extern DWORD tt_object_access_check(tt_object *o, DWORD desired, bool thread_only, DWORD *granted_out);
            DWORD granted_sd = 0;
            if (DWORD se = tt_object_access_check(existing.get(), access, false, &granted_sd))
                return se == 1314 ? (LONG)0xC0000061 : (LONG)0xC0000022;
            DWORD tracked = ((access & 0x02000000u) && granted_sd ? (granted_sd | (access & 0x01000000u)) : ((map_iocp_access(access) & ~0x00800000u) | (access & 0x01000000u))) | 0x00800000u;
            HANDLE h = NULL;
            if (!named_reopen(existing.get(), tracked, (oa_copy.Attributes & 2) != 0, &h)) goto again;
            if (!h) return (LONG)0xC0000017;
            if (!tt_poke_copy(out, &h, sizeof h)) { tt_handle_close_if(h, existing.get()); return (LONG)0xC0000005; }
            return (LONG)0x40000000; /* STATUS_OBJECT_NAME_EXISTS */
        }
        if (!priv_sec) return (LONG)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
        struct { DWORD len; void *sd; BOOL inh; } sa = { sizeof sa, oa_copy.SecurityDescriptor, (oa_copy.Attributes & 2) != 0 };
        std::vector<BYTE> init_sd;
        if (sa.sd) {
            tt_sa_copy own;
            const void *sa_p = &sa;
            if (DWORD se = own.check(sa_p))
                return (LONG)tt_sa_status(se, (NTSTATUS)0xC000000D);
            extern bool tt_sa_build_sd_for_type(int obj_type, int custom_kind, const void *sa, std::vector<BYTE> *out);
            tt_sa_build_sd_for_type(TT_OBJ_IOCP, 0, sa_p, &init_sd);
        }
        HANDLE h = NULL;
        tt_object *expect = nullptr;
        {
            tt::SysvScopedLock l(iocp_name_lock);
            auto &v = named_iocps();
            for (const auto &e : v) {
                if (iocp_name_eq(e.name, name_u16, ci) && __atomic_load_n(&e.obj->handles, __ATOMIC_ACQUIRE) > 0) {
                    if (oa_copy.Attributes & 0x80 /* OBJ_OPENIF */) goto again;   /* open it (bug: a collision) */
                    return (LONG)0xC0000035;
                }
            }
            if (!tt::try_vec_grow(v, v.size() + 1)) return (LONG)0xC0000017;
            tt_object *o = tt_object_new(TT_OBJ_IOCP);
            if (!o) return (LONG)0xC0000017;
            port *np = new (std::nothrow) port();
            if (!np) { tt_object_release(o); return (LONG)0xC0000017; }
            port_bind_obj(o, np);
            port_init_limit(np, threads);
            if (!init_sd.empty()) {
                extern void tt_object_sd_set_raw(tt_object *o, const BYTE *data, size_t len);
                tt_object_sd_set_raw(o, init_sd.data(), init_sd.size());
            }
            __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL); /* registry ref before publishing h */
            h = tt_handle_alloc_flags_access(o, (oa_copy.Attributes & 2) ? 1u : 0u, map_iocp_access(access) | (access & 0x01000000u));
            if (!h) { tt_object_release(o); tt_object_release(o); return (LONG)0xC0000017; }
            expect = o;
            v.push_back({ std::move(name_u16), o });
        }
        if (!tt_poke_copy(out, &h, sizeof h)) { tt_handle_close_if(h, expect); return (LONG)0xC0000005; }
        return 0;
    }
    if (!priv_sec) return (LONG)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    struct { DWORD len; void *sd; BOOL inh; } sa = { sizeof sa, oa ? oa_copy.SecurityDescriptor : nullptr, (oa && (oa_copy.Attributes & 2)) != 0 };
    tt_sa_copy own;
    const void *sa_p = &sa;
    if (sa.sd) {
        if (DWORD se = own.check(sa_p))
            return (LONG)tt_sa_status(se, (NTSTATUS)0xC000000D);
    }
    tt_object *o = tt_object_new(TT_OBJ_IOCP);
    if (!o) return (LONG)0xC0000017;
    port *np = new (std::nothrow) port();
    if (!np) { tt_object_release(o); return (LONG)0xC0000017; }
    port_bind_obj(o, np);
    port_init_limit(np, threads);
    if (sa.sd) tt_object_created(o, sa_p);
    HANDLE h = tt_handle_alloc_flags_access(o, (oa && (oa_copy.Attributes & 2 /* OBJ_INHERIT */)) ? 1u : 0u, map_iocp_access(access) | (access & 0x01000000u));
    if (!h) { tt_object_release(o); return (LONG)0xC0000017; }
    if (!tt_poke_copy(out, &h, sizeof h)) { tt_handle_close_if(h, o); return (LONG)0xC0000005; }
    return 0;
}

static WINAPI LONG tt_NtCreateIoCompletion(HANDLE *out, DWORD access, void *oa, ULONG threads) { iocp_maybe_drain(); return tt_wow64_out(create_iocp(out, access, oa, threads), out, oa); }

static LONG open_iocp(HANDLE *out, DWORD access, const void *oa)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof *out, &pst)) return (LONG)pst;
    IOCP_OA_ oa_copy = {};
    if (!oa || !tt_probe_read_val((const IOCP_OA_ *)oa, &oa_copy, &pst)) return oa ? (LONG)pst : (LONG)0xC000000D;
    if (!tt_oa_header_ok(oa_copy.Length, oa_copy.Attributes)) return (LONG)0xC000000D;
    if (!oa_copy.ObjectName) return oa_copy.RootDirectory ? (LONG)0xC0000033 : (LONG)0xC000003B;
    UNICODE_STRING us{};
    if (!tt_probe_read_val(oa_copy.ObjectName, &us, &pst)) return (LONG)pst;
    if (us.Length && ((uintptr_t)us.Buffer & 1)) return (LONG)0x80000002;
    if (us.Length && !tt_probe_read_range(us.Buffer, us.Length, &pst)) return (LONG)pst;
    if ((us.Length & 1) || us.Length >= 0xFFFE || us.Length > us.MaximumLength) return (LONG)0xC0000033;
    std::u16string name_u16;
    if (us.Length) {
        if (!tt::try_str_reserve(name_u16, us.Length / 2)) return (LONG)0xC0000017; /* STATUS_NO_MEMORY */
        name_u16.resize(us.Length / 2);
        if (!tt_probe_peek_copy(name_u16.data(), us.Buffer, us.Length))
            return (LONG)(tt_peek_fault_vm == 1 ? 0x80000001u : 0xC0000005u);
    }
    bool has_name = !name_u16.empty();
    std::u16string given = name_u16;
    if (LONG rst = iocp_expand_root(oa_copy, name_u16, has_name, false)) return rst;
    if (!has_name) return (LONG)0xC000003B;
    bool ci = (oa_copy.Attributes & 0x40) != 0;
    tt::Ref found;
    {
        tt::SysvScopedLock l(iocp_name_lock);
        for (const auto &e : named_iocps()) {
            if (iocp_name_eq(e.name, name_u16, ci)) {
                if (__atomic_load_n(&e.obj->handles, __ATOMIC_ACQUIRE) <= 0) continue;
                if (!tt_object_try_ref(e.obj)) continue;
                found = tt::Ref(e.obj);
                break;
            }
        }
    }
    if (!found) {
        const LONG nst = iocp_new_name(oa_copy, given);   /* another type's, or no such directory */
        return nst && nst != (LONG)0xC0000022 ? nst : (LONG)0xC0000034; /* STATUS_OBJECT_NAME_NOT_FOUND */
    }
    if (!access) return (LONG)0xC0000022; /* STATUS_ACCESS_DENIED */
    extern DWORD tt_object_access_check(tt_object *o, DWORD desired, bool thread_only, DWORD *granted_out);
    DWORD granted_sd = 0;
    if (DWORD se = tt_object_access_check(found.get(), access, false, &granted_sd))
        return se == 1314 ? (LONG)0xC0000061 : (LONG)0xC0000022;
    DWORD tracked = ((access & 0x02000000u) && granted_sd ? (granted_sd | (access & 0x01000000u)) : ((map_iocp_access(access) & ~0x00800000u) | (access & 0x01000000u))) | 0x00800000u;
    HANDLE h = NULL;
    if (!named_reopen(found.get(), tracked, (oa_copy.Attributes & 2) != 0, &h)) return (LONG)0xC0000034;
    if (!h) return (LONG)0xC0000017;
    if (!tt_poke_copy(out, &h, sizeof h)) { tt_handle_close_if(h, found.get()); return (LONG)0xC0000005; }
    return 0;
}

static WINAPI LONG tt_NtOpenIoCompletion(HANDLE *out, DWORD access, const void *oa) { return tt_wow64_out(open_iocp(out, access, oa), out, oa); }

static WINAPI LONG tt_NtAllocateReserveObject(HANDLE *out, const void *oa, ULONG type)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof *out, &pst)) return (LONG)pst;
    if (type > 1 /* MemoryReserveObjectTypeUserApc=0, IoCompletion=1 */) return (LONG)0xC000000D;
    IOCP_OA_ oa_copy = {};
    if (oa) {
        if (!tt_probe_read_val((const IOCP_OA_ *)oa, &oa_copy, &pst)) return (LONG)pst;
        if (!tt_oa_header_ok(oa_copy.Length, oa_copy.Attributes)) return (LONG)0xC000000D;
        if (oa_copy.ObjectName) return (LONG)0xC0000033; /* STATUS_OBJECT_NAME_INVALID (reserve objects cannot be named) */
    }
    if (oa && (oa_copy.Attributes & 0x10u /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
        return (LONG)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) return (LONG)0xC0000017;
    o->u.custom.kind = RESERVE_KIND;
    o->u.custom.data = new (std::nothrow) reserve_obj{ type };
    if (!o->u.custom.data) { tt_object_release(o); return (LONG)0xC0000017; }
    o->u.custom.destroy = reserve_destroy;
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    HANDLE h = tt_handle_alloc_flags_access(o, (oa && (oa_copy.Attributes & 2)) ? 1u : 0u, 0x000F0003u);
    if (!h) { tt_object_release(o); tt_object_release(o); return (LONG)0xC0000017; }
    bool poked = tt_poke_copy(out, &h, sizeof h);
    if (!poked) tt_handle_close_if(h, o);
    tt_object_release(o);
    return poked ? 0 : (LONG)0xC0000005;
}

static WINAPI __attribute__((noinline, cold)) uint64_t ms_nt_timeout_val_100ns(int64_t tv)
{
    uint64_t d = tv > 0 ? tt_kuser_until_100ns((uint64_t)tv) : tt_due_100ns(tv, 0);
    return d >= (1ull << 62) ? IOCP_INF : d;
}
static WINAPI __attribute__((noinline, cold)) void ms_kuser_reach(int64_t tv) { tt_kuser_reach(tv); }
static TT_AI LONG iocp_ref_ms(HANDLE h, DWORD need_right, tt_object **out)
{
    if (__builtin_expect(iocp_pseudo_handle(h, true), 0)) return (LONG)0xC0000024;       /* STATUS_OBJECT_TYPE_MISMATCH */
    DWORD rights = 0;
    tt_object *o = tt_handle_get_ms(h, 0, &rights);
    if (__builtin_expect(!o, 0)) return (LONG)0xC0000008;                               /* STATUS_INVALID_HANDLE */
    if (__builtin_expect(o->type != TT_OBJ_IOCP, 0)) { iocp_oref_drop(o); return (LONG)0xC0000024; }
    if (need_right && __builtin_expect(rights && !(rights & need_right), 0)) { iocp_oref_drop(o); return (LONG)0xC0000022; }
    *out = o;
    return 0;
}
static WINAPI __attribute__((noinline, cold)) ULONG iocp_query_shared_depth_ms(port *p)
{
    tt::KeepErrno ke;
    port_lock(p);
    shared_port *sh = p->sh;
    ULONG more = sh ? (ULONG)sh->more.count : 0u;
    int pipe_fd = sh ? sh->pipe : -1;
    port_unlock<false>(p);
    int n = 0;
    return (pipe_fd >= 0 && !ioctl(pipe_fd, FIONREAD, &n)) ? (more + (ULONG)n / (ULONG)sizeof(wire)) : more;
}
static WINAPI TT_NOSP LONG tt_NtQueryIoCompletion(HANDLE h, ULONG info_class, void *buf, ULONG len, ULONG *ret_len)
{
    if (__builtin_expect(info_class != 0 /* IoCompletionBasicInformation */, 0)) return (LONG)0xC0000003; /* STATUS_INVALID_INFO_CLASS */
    ULONG need = sizeof(ULONG);
    if (__builtin_expect(len != need, 0)) return (LONG)0xC0000004; /* STATUS_INFO_LENGTH_MISMATCH */
    NTSTATUS pst = 0;
    if (__builtin_expect(!tt_probe_write_aligned(buf, len, 4, &pst), 0)) return (LONG)pst;
    if (__builtin_expect(ret_len && !tt_probe_write_range(ret_len, sizeof *ret_len, &pst), 0)) return (LONG)pst;   /* at any address, as on Windows */
    if (tt_handle_iocp_empty_ms(h, 0x1 /* IO_COMPLETION_QUERY_STATE */, TT_IOCP_SLOW_SHARED, nullptr)) {
        ULONG depth = 0;
        if (__builtin_expect(!tt_poke((ULONG *)buf, depth) ||
                             (ret_len && !tt_poke_copy(ret_len, &need, sizeof need)), 0))
            return (LONG)0xC0000005;
        return 0;
    }
    tt_object *o = NULL;
    if (LONG err = iocp_ref_ms(h, 0x1 /* IO_COMPLETION_QUERY_STATE */, &o)) return err;
    port *p = port_of(o);
    ULONG depth = p ? (ULONG)__atomic_load_n(&p->count, __ATOMIC_ACQUIRE) : 0;
    if (__builtin_expect(p && __atomic_load_n(&p->sh, __ATOMIC_ACQUIRE) != NULL, 0)) depth += iocp_query_shared_depth_ms(p);
    iocp_oref_drop(o);
    if (__builtin_expect(!iocp_mem_writable(buf, sizeof depth) ||
                         (ret_len && !iocp_mem_writable(ret_len, sizeof need)) ||
                         !tt_poke_copy(buf, &depth, sizeof depth) ||
                         (ret_len && !tt_poke_copy(ret_len, &need, sizeof need)), 0))
        return (LONG)0xC0000005;
    return 0;
}
static WINAPI TT_NOSP LONG tt_NtSetIoCompletion(HANDLE h, ULONG_PTR key, void *ctx, LONG status, ULONG_PTR info)
{
    tt_object *o = NULL;
    if (LONG err = iocp_ref_ms(h, 0x2 /* IO_COMPLETION_MODIFY_STATE */, &o)) return err;
    int r = iocp_post_wcp_ms(o, key, ctx, (DWORD)status, info, 0);
    iocp_oref_drop(o);
    return r < 0 ? (LONG)0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */ : 0;
}
static WINAPI TT_NOSP __attribute__((noinline)) LONG iocp_set_ex_body(HANDLE h, HANDLE reserve_h, ULONG_PTR key, void *ctx, LONG status, ULONG_PTR info)
{
    tt_object *o = NULL;
    if (LONG err = iocp_ref_ms(h, 0x2 /* IO_COMPLETION_MODIFY_STATE */, &o)) return err;
    if (__builtin_expect(iocp_pseudo_handle(reserve_h, true), 0)) { iocp_oref_drop(o); return (LONG)0xC0000024; }
    tt_object *res = tt_handle_get_ms(reserve_h, 0, NULL);
    if (__builtin_expect(!res, 0)) { iocp_oref_drop(o); return (LONG)0xC0000008; }
    bool ok = res->type == TT_OBJ_CUSTOM && res->u.custom.kind == RESERVE_KIND &&
              ((const reserve_obj *)res->u.custom.data)->type == 1 /* IoCompletion */;
    iocp_oref_drop(res);
    if (__builtin_expect(!ok, 0)) { iocp_oref_drop(o); return (LONG)0xC0000024; }
    int r = iocp_post_wcp_ms(o, key, ctx, (DWORD)status, info, 0);
    iocp_oref_drop(o);
    return r < 0 ? (LONG)0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */ : 0;
}
static WINAPI TT_NOSP LONG tt_NtSetIoCompletionEx(HANDLE h, HANDLE reserve_h, ULONG_PTR key, void *ctx, LONG status, ULONG_PTR info)
{
    if (__builtin_expect(iocp_pseudo_handle(h, true), 0)) return (LONG)0xC0000024;
    return iocp_set_ex_body(h, reserve_h, key, ctx, status, info);
}
static WINAPI TT_NOSP LONG tt_NtRemoveIoCompletion(HANDLE h, ULONG_PTR *key, void **ctx, IOSB_ *io, LONGLONG *timeout)
{
    iocp_maybe_drain();
    /* I/O Manager handle-before-probe (matches Windows / Wine / all Group B file syscalls):
     * validate IoCompletionHandle BEFORE probing output/timeout pointers so invalid/wrong-type
     * handles (e.g. (HANDLE)-1 with NULL/misaligned out pointers) return STATUS_OBJECT_TYPE_MISMATCH
     * (0xC0000024) / STATUS_INVALID_HANDLE (0xC0000008). Once the handle is valid, probe required
     * _Out_ pointers (4-byte aligned, matching ProbeForWriteUlong_ptr/ProbeForWriteIoStatus) and
     * optional Timeout (4-byte aligned via tt_probe_read_i64) before dequeuing. */
    bool already_probed = false;
    int64_t tv = 0;
    if (timeout && __builtin_expect(!tls_lim_member, 1)) {
        uint64_t pid = 0;
        if (tt_handle_iocp_empty_ms(h, 0x2 /* IO_COMPLETION_MODIFY_STATE */, ~0u, &pid)) {
            NTSTATUS pst = 0;
            if (__builtin_expect(!tt_probe_write_aligned(key, sizeof *key, 4, &pst) ||
                                 !tt_probe_write_aligned(ctx, sizeof *ctx, 4, &pst) ||
                                 !tt_probe_write_iosb(io, &pst), 0))
                return (LONG)pst;
            if (__builtin_expect(!tt_probe_read_i64(timeout, &tv, &pst), 0))
                return (LONG)pst;
            if (tv == 0) {
                tls_iocp_id = pid;
                return 0x102;   /* STATUS_TIMEOUT */
            }
            already_probed = true;
        }
    }
    tt::UnwindUndo o_undo(nullptr, iocp_retire_obj, /*at_end=*/true);
    tt_object *o = NULL;
    tt_nosuspend_enter();
    LONG ref_err = iocp_ref_ms(h, 0x2 /* IO_COMPLETION_MODIFY_STATE */, &o);
    if (!ref_err) iocp_undo_held(o_undo, o);
    port_region_leave();
    if (ref_err) return ref_err;
    uint64_t t100 = IOCP_INF;
    if (already_probed) {
        t100 = ms_nt_timeout_val_100ns(tv);
    } else {
        NTSTATUS st = 0;
        if (__builtin_expect(!tt_probe_write_aligned(key, sizeof *key, 4, &st) ||
                             !tt_probe_write_aligned(ctx, sizeof *ctx, 4, &st) ||
                             !tt_probe_write_iosb(io, &st), 0)) {
            iocp_oref_drop_unguard(o, o_undo);
            return (LONG)st;
        }
        if (timeout) {
            if (__builtin_expect(!tt_probe_read_i64(timeout, &tv, &st), 0)) { iocp_oref_drop_unguard(o, o_undo); return (LONG)st; }
            t100 = ms_nt_timeout_val_100ns(tv);
        }
    }
    port *p = port_of(o);
    if (__builtin_expect(p && __atomic_load_n(&p->psn_dirty, __ATOMIC_ACQUIRE) != 0, 0))
        ms_psn_pre_dequeue(o);
    packet pk; size_t n;
    int r = port_remove(p, &pk, 1, &n, t100, false);
    if (__builtin_expect(r == PR_OK && n > 0 && p && __atomic_load_n(&p->psn_queued, __ATOMIC_ACQUIRE) != 0, 0))
        ms_psn_on_dequeue(o, &pk, n);
    iocp_oref_drop_unguard(o, o_undo);
    if (__builtin_expect(r != PR_OK, 0)) {
        if (r == PR_ABANDONED) return 0x80;   /* STATUS_ABANDONED_WAIT_0 */
        if (tv > 0) ms_kuser_reach(tv);
        return 0x102;   /* STATUS_TIMEOUT */
    }
    void *st_ptr = (void *)(uintptr_t)(uint32_t)pk.status;
    if (__builtin_expect(!iocp_mem_writable(key, sizeof *key) ||
                         !iocp_mem_writable(ctx, sizeof *ctx) ||
                         !iocp_mem_writable(io, sizeof *io) ||
                         !tt_poke(key, pk.key) ||
                         !tt_poke(ctx, pk.ov) ||
                         !tt_poke(&io->Pointer, st_ptr) ||
                         !tt_poke(&io->Information, pk.bytes), 0))
        return (LONG)0xC0000005;
    return 0;
}
/* FILE_IO_COMPLETION_INFORMATION */
struct FIOCI_ { ULONG_PTR CompletionKey; ULONG_PTR CompletionValue; IOSB_ IoStatusBlock; };
static WINAPI TT_NOSP LONG tt_NtRemoveIoCompletionEx(HANDLE h, FIOCI_ *info, ULONG count, ULONG *written, LONGLONG *timeout, BOOLEAN alertable)
{
    iocp_maybe_drain();
    if (__builtin_expect(!count, 0)) return (LONG)0xC000000D;
    bool already_probed = false;
    int64_t tv = 0;
    if (timeout && __builtin_expect(!tls_lim_member && !(alertable && tt_apc_due(tt_current())), 1)) {
        uint64_t pid = 0;
        if (tt_handle_iocp_empty_ms(h, 0x2 /* IO_COMPLETION_MODIFY_STATE */, ~0u, &pid)) {
            if (__builtin_expect((size_t)count > (~(size_t)0) / sizeof(FIOCI_), 0)) return (LONG)0xC0000005;
            NTSTATUS pst = 0;
            if (__builtin_expect(!tt_probe_write_aligned(info, (size_t)count * sizeof(FIOCI_), 4, &pst) ||
                                 !tt_probe_write_aligned(written, sizeof *written, 4, &pst), 0))
                return (LONG)pst;
            if (__builtin_expect(!tt_probe_read_i64(timeout, &tv, &pst), 0))
                return (LONG)pst;
            if (tv == 0) {
                tls_iocp_id = pid;
                ULONG w0 = 0;
                if (__builtin_expect(!tt_poke(written, w0), 0)) return (LONG)0xC0000005;
                return 0x102;   /* STATUS_TIMEOUT */
            }
            already_probed = true;
        }
    }
    tt::UnwindUndo o_undo(nullptr, iocp_retire_obj, /*at_end=*/true);
    tt_object *o = NULL;
    tt_nosuspend_enter();
    LONG ref_err = iocp_ref_ms(h, 0x2 /* IO_COMPLETION_MODIFY_STATE */, &o);
    if (!ref_err) iocp_undo_held(o_undo, o);
    port_region_leave();
    if (ref_err) return ref_err;
    uint64_t t100 = IOCP_INF;
    if (already_probed) {
        t100 = ms_nt_timeout_val_100ns(tv);
    } else {
        NTSTATUS st = 0;
        if (__builtin_expect((size_t)count > (~(size_t)0) / sizeof(FIOCI_), 0)) { iocp_oref_drop_unguard(o, o_undo); return (LONG)0xC0000005; }
        if (__builtin_expect(!tt_probe_write_aligned(info, (size_t)count * sizeof(FIOCI_), 4, &st) ||
                             !tt_probe_write_aligned(written, sizeof *written, 4, &st), 0)) {
            iocp_oref_drop_unguard(o, o_undo);
            return (LONG)st;
        }
        if (timeout) {
            if (__builtin_expect(!tt_probe_read_i64(timeout, &tv, &st), 0)) { iocp_oref_drop_unguard(o, o_undo); return (LONG)st; }
            t100 = ms_nt_timeout_val_100ns(tv);
        }
    }
    port *p = port_of(o);
    if (__builtin_expect(p && __atomic_load_n(&p->psn_dirty, __ATOMIC_ACQUIRE) != 0, 0))
        ms_psn_pre_dequeue(o);
    packet pk_buf[64];
    packet *pk = pk_buf;
    tt::UnwindUndo pk_undo(nullptr, iocp_retire_pk, /*at_end=*/true);
    if (__builtin_expect(count > 64, 0)) {
        tt_nosuspend_enter();
        pk = iocp_alloc_packets(count);
        if (pk) iocp_undo_held(pk_undo, pk);
        port_region_leave();
        if (!pk) {
            iocp_oref_drop_unguard(o, o_undo);
            return (LONG)0xC000009A; /* STATUS_INSUFFICIENT_RESOURCES */
        }
    }
    size_t n = 0;
    int r = port_remove(p, pk, count, &n, t100, alertable);
    if (__builtin_expect(r == PR_OK && n > 0 && p && __atomic_load_n(&p->psn_queued, __ATOMIC_ACQUIRE) != 0, 0))
        ms_psn_on_dequeue(o, pk, n);
    iocp_oref_drop_unguard(o, o_undo);
    if (__builtin_expect(r == PR_OK &&
                         (!iocp_mem_writable(written, sizeof *written) ||
                          (n && !iocp_mem_writable(info, n * sizeof(FIOCI_)))), 0)) {
        iocp_free_packets_unguard(pk, pk_buf, pk_undo);
        return (LONG)0xC0000005;
    }
    ULONG w = (ULONG)n;
    if (__builtin_expect(!tt_poke(written, w), 0)) {
        iocp_free_packets_unguard(pk, pk_buf, pk_undo);
        return (LONG)0xC0000005;
    }
    if (__builtin_expect(r == PR_ALERTED, 0)) {
        iocp_free_packets_unguard(pk, pk_buf, pk_undo);
        run_apcs_now();
        return 0xC0; /* STATUS_USER_APC */
    }
    if (__builtin_expect(r != PR_OK, 0)) {
        iocp_free_packets_unguard(pk, pk_buf, pk_undo);
        if (r == PR_ABANDONED) return 0x80;
        if (tv > 0) ms_kuser_reach(tv);
        return 0x102;
    }
    bool copy_ok = true;
    for (size_t i = 0; i < n; i++) {
        void *st_ptr = (void *)(uintptr_t)(uint32_t)pk[i].status;
        if (__builtin_expect(!tt_poke(&info[i].CompletionKey, pk[i].key) ||
                             !tt_poke(&info[i].CompletionValue, (ULONG_PTR)pk[i].ov) ||
                             !tt_poke(&info[i].IoStatusBlock.Pointer, st_ptr) ||
                             !tt_poke(&info[i].IoStatusBlock.Information, pk[i].bytes), 0)) { copy_ok = false; break; }
    }
    iocp_free_packets_unguard(pk, pk_buf, pk_undo);
    return copy_ok ? 0 : (LONG)0xC0000005;
}

/* WorkerFactory (ntdll_workerfactory.cpp): dequeue completion mini-packets directly from a referenced
 * TT_OBJ_IOCP object into a caller-validated buffer of FILE_IO_COMPLETION_INFORMATION entries. */
LONG tt_iocp_dequeue_fioci(tt_object *o, void *fioci_buf, size_t max, size_t *got, const int64_t *nt_timeout, bool alertable, const uint32_t *cancel_flag)
{
    iocp_maybe_drain();
    if (got) *got = 0;
    port *p = port_of(o);
    if (!p || !max) return (LONG)0xC000000D;
    int64_t tv = nt_timeout ? *nt_timeout : 0;
    uint64_t t100 = nt_timeout ? ms_nt_timeout_val_100ns(tv) : IOCP_INF;
    if (__builtin_expect(__atomic_load_n(&p->psn_dirty, __ATOMIC_ACQUIRE) != 0, 0))
        ms_psn_pre_dequeue(o);
    packet pk_buf[64];
    packet *pk = pk_buf;
    tt::UnwindUndo pk_undo(nullptr, iocp_retire_pk, /*at_end=*/true);
    if (__builtin_expect(max > 64, 0)) {
        tt_nosuspend_enter();
        pk = iocp_alloc_packets(max);
        if (pk) iocp_undo_held(pk_undo, pk);
        port_region_leave();
        if (!pk) return (LONG)0xC000009A; /* STATUS_INSUFFICIENT_RESOURCES */
    }
    size_t n = 0;
    int r = port_remove(p, pk, max, &n, t100, alertable, cancel_flag);
    if (__builtin_expect(r == PR_OK && n > 0 && __atomic_load_n(&p->psn_queued, __ATOMIC_ACQUIRE) != 0, 0))
        ms_psn_on_dequeue(o, pk, n);
    if (got) *got = n;
    if (r == PR_ALERTED) { iocp_free_packets_unguard(pk, pk_buf, pk_undo); run_apcs_now(); return 0xC0; /* STATUS_USER_APC */ }
    if (r != PR_OK) {
        iocp_free_packets_unguard(pk, pk_buf, pk_undo);
        if (r == PR_ABANDONED) return 0x80;
        if (nt_timeout && tv > 0) ms_kuser_reach(tv);
        return 0x102;
    }
    FIOCI_ *out = (FIOCI_ *)fioci_buf;
    for (size_t i = 0; i < n; i++) {
        FIOCI_ fi = {};
        fi.CompletionKey = pk[i].key;
        fi.CompletionValue = (ULONG_PTR)pk[i].ov;
        fi.IoStatusBlock.Status = (LONG)pk[i].status;
        fi.IoStatusBlock.Information = pk[i].bytes;
        if (__builtin_expect(!tt_poke_copy(out + i, &fi, sizeof fi), 0)) {
            iocp_free_packets_unguard(pk, pk_buf, pk_undo);
            if (got) *got = i;
            return (LONG)0xC0000005;
        }
    }
    iocp_free_packets_unguard(pk, pk_buf, pk_undo);
    return 0;
}

void tt_iocp_cancel_waiters(tt_object *o, const uint32_t *cancel_flag)
{
    if (!o || !cancel_flag) return;
    port *p = port_of(o);
    if (!p) return;
    tt_thread *wake[64];
    tt_nosuspend_enter();   /* (taken off the port and woken, or neither) */
    bool had_looker = false;
    for (;;) {
        int n = 0;
        bool more = false;
        port_lock(p);
        for (waiter **pp = &p->waiters; *pp; ) {
            waiter *w = *pp;
            if (w->cancel_flag == cancel_flag) {
                if (n == 63) { more = true; break; }
                *pp = w->next;
                if (w->looking) had_looker = true;
                tt_thread *t = w->t;
                tt_thread_ref(t);
                __atomic_store_n(&w->state, (uint32_t)W_CANCELLED, __ATOMIC_RELEASE);
                wake[n++] = t;
            } else {
                pp = &w->next;
            }
        }
        if (had_looker && !more) {
            waiter dummy{};
            dummy.looking = 1;
            if (tt_thread *handoff = lim_handoff_looker_locked(p, &dummy))
                wake[n++] = handoff;
        }
        port_unlock<false>(p);
        for (int i = 0; i < n; i++) {
            wake_thread<false>(wake[i]);
            tt_thread_unref(wake[i]);
        }
        if (!more) break;
    }
    tt_nosuspend_leave();
}

/* ---- WaitCompletionPacket syscalls (Windows 10 ntdll) ---- */
namespace {
pthread_mutex_t wcp_name_lock = PTHREAD_MUTEX_INITIALIZER;
struct named_wcp_entry { std::u16string name; tt_object *obj; };
std::vector<named_wcp_entry> *g_named_wcps = nullptr;
WINAPI __attribute__((noinline, cold)) std::vector<named_wcp_entry> *named_wcps_init()
{
    alignas(std::vector<named_wcp_entry>) static unsigned char buf[sizeof(std::vector<named_wcp_entry>)];
    static auto *v = new (buf) std::vector<named_wcp_entry>();
    __atomic_store_n(&g_named_wcps, v, __ATOMIC_RELEASE);
    return v;
}
inline std::vector<named_wcp_entry> &named_wcps()
{
    auto *v = __atomic_load_n(&g_named_wcps, __ATOMIC_ACQUIRE);
    return __builtin_expect(v != nullptr, 1) ? *v : *named_wcps_init();
}
bool wcp_unregister_named_if_last(tt_object *o)
{
    tt_object *drop = nullptr;
    {
        tt::SysvScopedLock l(wcp_name_lock);
        if (__atomic_load_n(&o->handles, __ATOMIC_ACQUIRE) > 0) return false;
        auto &v = named_wcps();
        for (size_t i = 0; i < v.size(); ++i) {
            if (v[i].obj == o) {
                drop = v[i].obj;
                if (i + 1 < v.size()) v[i] = std::move(v.back());
                v.pop_back();
                break;
            }
        }
    }
    if (drop) tt_object_release(drop);
    return true;
}
struct wcp_ms_ref {
    tt_object *p = nullptr;
    TT_AI ~wcp_ms_ref() { iocp_oref_drop(p); }
};
TT_AI LONG wcp_ref_ms(HANDLE h, DWORD need_right, tt_object **out)
{
    if (__builtin_expect(iocp_pseudo_handle(h, true), 0)) return (LONG)0xC0000024;   /* STATUS_OBJECT_TYPE_MISMATCH */
    DWORD rights = 0;
    tt_object *o = tt_handle_get_ms(h, 0, &rights);
    if (__builtin_expect(!o, 0)) return (LONG)0xC0000008;                            /* STATUS_INVALID_HANDLE */
    if (__builtin_expect(o->type != TT_OBJ_CUSTOM || o->u.custom.kind != TT_WCP_KIND, 0)) {
        iocp_oref_drop(o);
        return (LONG)0xC0000024;                                                     /* STATUS_OBJECT_TYPE_MISMATCH */
    }
    if (need_right && __builtin_expect(rights && !(rights & need_right), 0)) {
        iocp_oref_drop(o);
        return (LONG)0xC0000022;                                                     /* STATUS_ACCESS_DENIED */
    }
    *out = o;
    return 0;
}
TT_AI bool wcp_target_waitable(const tt_object *o)
{
    switch (o->type) {
    case TT_OBJ_EVENT:
    case TT_OBJ_SEMAPHORE:
    case TT_OBJ_TIMER:
    case TT_OBJ_THREAD:
    case TT_OBJ_PROCESS:
    case TT_OBJ_IOCP:
        return true;
    default:
        return false;
    }
}
} // namespace

static WINAPI LONG create_wcp(HANDLE *out, DWORD access, const void *oa)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof *out, &pst)) return (LONG)pst;
    IOCP_OA_ oa_copy = {};
    std::u16string name_u16;
    bool has_name = false;
    if (oa) {
        if (tt_oa_misaligned(oa)) return (LONG)0x80000002; /* STATUS_DATATYPE_MISALIGNMENT */
        if (!tt_probe_read_val((const IOCP_OA_ *)oa, &oa_copy, &pst)) return (LONG)pst;
        if (!tt_oa_header_ok(oa_copy.Length, oa_copy.Attributes)) return (LONG)0xC000000D;                 /* STATUS_INVALID_PARAMETER */
        if (oa_copy.ObjectName) {
            UNICODE_STRING us;
            if (!tt_probe_read_val(oa_copy.ObjectName, &us, &pst)) return (LONG)pst;
            if (us.Length && ((uintptr_t)us.Buffer & 1)) return (LONG)0x80000002; /* STATUS_DATATYPE_MISALIGNMENT */
            if (us.Length & 1) return (LONG)0xC0000033; /* STATUS_OBJECT_NAME_INVALID */
            if (us.Length) {
                if (!tt_probe_read_range(us.Buffer, us.Length, &pst)) return (LONG)pst;
                if (!tt::try_str_reset_resize(name_u16, us.Length / 2u)) return (LONG)0xC0000017; /* STATUS_NO_MEMORY */
                tt_peek_fault_vm = 0;
                if (!tt_probe_peek_copy(name_u16.data(), us.Buffer, us.Length))
                    return (LONG)(tt_peek_fault_vm == 1 ? 0x80000001u : 0xC0000005u);
                has_name = true;
            }
        }
        if (LONG nst = has_name ? iocp_new_name(oa_copy, name_u16) : 0) return nst;
        if (LONG rst = iocp_expand_root(oa_copy, name_u16, has_name)) return rst;
    }
    if (oa && (oa_copy.Attributes & 0x10u /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
        return (LONG)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    if (access & ~0xF31F0001u) return (LONG)0xC0000022; /* STATUS_ACCESS_DENIED */
    const bool priv_sec = !(access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) || tt_privilege_enabled(8 /* SeSecurityPrivilege */);
    DWORD tracked = tt_wcp_rights(access) | (access & 0x01000000u);
    if (has_name) {
        bool ci = (oa_copy.Attributes & 0x40 /* OBJ_CASE_INSENSITIVE */) != 0;
    again:   /* another thread created or closed the object of that name meanwhile */
        tt::Ref existing;
        {
            tt::SysvScopedLock l(wcp_name_lock);
            auto &v = named_wcps();
            for (const auto &e : v) {
                if (iocp_name_eq(e.name, name_u16, ci)) {
                    if (__atomic_load_n(&e.obj->handles, __ATOMIC_ACQUIRE) <= 0) continue;
                    if (!(oa_copy.Attributes & 0x80 /* OBJ_OPENIF */))
                        return (LONG)0xC0000035; /* STATUS_OBJECT_NAME_COLLISION */
                    if (!tt_object_try_ref(e.obj)) continue;
                    existing = tt::Ref(e.obj);
                    break;
                }
            }
        }
        if (existing) {
            if (!access) return (LONG)0xC0000022; /* STATUS_ACCESS_DENIED */
            if (!priv_sec) return (LONG)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
            extern DWORD tt_object_access_check(tt_object *o, DWORD desired, bool thread_only, DWORD *granted_out);
            DWORD granted_sd = 0;
            if (DWORD se = tt_object_access_check(existing.get(), access, false, &granted_sd))
                return se == 1314 ? (LONG)0xC0000061 : (LONG)0xC0000022;
            DWORD eff = ((access & 0x02000000u) && granted_sd ? (granted_sd | (access & 0x01000000u)) : tracked) | 0x00800000u;
            HANDLE h = NULL;
            if (!named_reopen(existing.get(), eff, (oa_copy.Attributes & 2) != 0, &h)) goto again;
            if (!h) return (LONG)0xC0000017;
            if (!tt_poke_copy(out, &h, sizeof h)) { tt_handle_close_if(h, existing.get()); return (LONG)0xC0000005; }
            return (LONG)0x40000000; /* STATUS_OBJECT_NAME_EXISTS */
        }
        if (!priv_sec) return (LONG)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
        struct { DWORD len; void *sd; BOOL inh; } sa = { sizeof sa, oa_copy.SecurityDescriptor, (oa_copy.Attributes & 2) != 0 };
        std::vector<BYTE> init_sd;
        if (sa.sd) {
            tt_sa_copy own;
            const void *sa_p = &sa;
            if (DWORD se = own.check(sa_p))
                return (LONG)tt_sa_status(se, (NTSTATUS)0xC000000D);
            extern bool tt_sa_build_sd_for_type(int obj_type, int custom_kind, const void *sa, std::vector<BYTE> *out);
            tt_sa_build_sd_for_type(TT_OBJ_CUSTOM, TT_WCP_KIND, sa_p, &init_sd);
        }
        HANDLE h = NULL;
        tt_object *expect = nullptr;
        {
            tt::SysvScopedLock l(wcp_name_lock);
            auto &v = named_wcps();
            for (const auto &e : v) {
                if (iocp_name_eq(e.name, name_u16, ci) && __atomic_load_n(&e.obj->handles, __ATOMIC_ACQUIRE) > 0) {
                    if (oa_copy.Attributes & 0x80 /* OBJ_OPENIF */) goto again;   /* open it (bug: a collision) */
                    return (LONG)0xC0000035;
                }
            }
            if (!tt::try_vec_grow(v, v.size() + 1)) return (LONG)0xC0000017;
            tt_object *o = tt_wcp_object_new();
            if (!o) return (LONG)0xC0000017;
            if (!init_sd.empty()) {
                extern void tt_object_sd_set_raw(tt_object *o, const BYTE *data, size_t len);
                tt_object_sd_set_raw(o, init_sd.data(), init_sd.size());
            }
            tt_wcp_set_last_close_cb(o, wcp_unregister_named_if_last);
            __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL); /* registry ref before publishing h */
            h = tt_handle_alloc_flags_access(o, (oa_copy.Attributes & 2) ? 1u : 0u, tracked);
            if (!h) { tt_object_release(o); tt_object_release(o); return (LONG)0xC0000017; }
            expect = o;
            v.push_back({ std::move(name_u16), o });
        }
        if (!tt_poke_copy(out, &h, sizeof h)) { tt_handle_close_if(h, expect); return (LONG)0xC0000005; }
        return 0;
    }
    if (!priv_sec) return (LONG)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    struct { DWORD len; void *sd; BOOL inh; } sa = { sizeof sa, oa ? oa_copy.SecurityDescriptor : nullptr, (oa && (oa_copy.Attributes & 2)) != 0 };
    tt_sa_copy own;
    const void *sa_p = &sa;
    if (sa.sd) {
        if (DWORD se = own.check(sa_p))
            return (LONG)tt_sa_status(se, (NTSTATUS)0xC000000D);
    }
    tt_object *o = tt_wcp_object_new();
    if (!o) return (LONG)0xC0000017;
    if (sa.sd) tt_object_created(o, sa_p);
    HANDLE h = tt_handle_alloc_flags_access(o, (oa && (oa_copy.Attributes & 2 /* OBJ_INHERIT */)) ? 1u : 0u, tracked);
    if (!h) { tt_object_release(o); return (LONG)0xC0000017; }
    if (!tt_poke_copy(out, &h, sizeof h)) { tt_handle_close_if(h, o); return (LONG)0xC0000005; }
    return 0;
}

static WINAPI LONG tt_NtCreateWaitCompletionPacket(HANDLE *out, DWORD access, const void *oa) { return tt_wow64_out(create_wcp(out, access, oa), out, oa); }

static WINAPI TT_NOSP LONG tt_NtAssociateWaitCompletionPacket(HANDLE wcp_h, HANDLE iocp_h, HANDLE target_h,
                                                              void *key_ctx, void *apc_ctx, LONG io_status,
                                                              ULONG_PTR io_info, BOOLEAN *already_signaled)
{
    NTSTATUS pst = 0;
    if (already_signaled && !tt_probe_write_range(already_signaled, sizeof(BOOLEAN), &pst))
        return (LONG)pst;
    wcp_ms_ref wcp_obj, iocp_obj, target_obj;
    if (LONG err = wcp_ref_ms(wcp_h, 0x1 /* WAIT_COMPLETION_PACKET_MODIFY_STATE */, &wcp_obj.p)) return err;
    if (LONG err = iocp_ref_ms(iocp_h, 0x2 /* IO_COMPLETION_MODIFY_STATE */, &iocp_obj.p)) return err;
    LONG_PTR tv = (LONG_PTR)target_h;
    if (tv == -4 || tv == -5 || tv == -6) return (LONG)0xC0000024;   /* STATUS_OBJECT_TYPE_MISMATCH */
    if (tv != -1) {
        DWORD tr = 0;
        target_obj.p = tt_handle_get_ms(target_h, 0, &tr);
        if (!target_obj.p) return (LONG)0xC0000008;                     /* STATUS_INVALID_HANDLE */
        if (!wcp_target_waitable(target_obj.p)) return (LONG)0xC0000024; /* STATUS_OBJECT_TYPE_MISMATCH */
        if (tv != -2 && tr && !(tr & 0x00100000u /* SYNCHRONIZE */)) return (LONG)0xC0000022;
    }
    bool signaled = false;
    NTSTATUS st = tt_wcp_associate_ms(wcp_obj.p, iocp_obj.p, target_obj.p,
                                      (ULONG_PTR)key_ctx, apc_ctx, (NTSTATUS)io_status, io_info, &signaled);
    if (st) return (LONG)st;
    if (already_signaled) {
        BOOLEAN b = signaled ? 1 : 0;
        if (!tt_poke_copy(already_signaled, &b, sizeof b)) return (LONG)0xC0000005;
    }
    return 0;
}

static WINAPI TT_NOSP LONG tt_NtCancelWaitCompletionPacket(HANDLE wcp_h, BOOLEAN remove_signaled)
{
    wcp_ms_ref wcp_obj;
    if (LONG err = wcp_ref_ms(wcp_h, 0x1 /* WAIT_COMPLETION_PACKET_MODIFY_STATE */, &wcp_obj.p)) return err;
    return (LONG)tt_wcp_cancel_ms(wcp_obj.p, remove_signaled != 0);
}

/* x86-64: through tt_ntb_bridge while ntdll is patched (they may call a program hook on an ntdll export) */
TT_NT_BRIDGE(CancelIoEx)
TT_NT_BRIDGE(CancelIo)
TT_EXPORTS("kernel32", iocp,
    TT_X(CreateIoCompletionPort), TT_X(GetQueuedCompletionStatus), TT_X(GetQueuedCompletionStatusEx), TT_X(PostQueuedCompletionStatus),
    TT_X(SetFileCompletionNotificationModes), TT_XNT(CancelIoEx), TT_XNT(CancelIo), TT_X(CancelSynchronousIo),
    TT_X(GetOverlappedResult), TT_X(GetOverlappedResultEx))
TT_EXPORTS("ntdll", iocp_nt,
    TT_X(NtCancelIoFile), TT_X(NtCancelIoFileEx), TT_X(NtCancelSynchronousIoFile),
    TT_X(NtCreateIoCompletion), TT_X(NtOpenIoCompletion), TT_X(NtQueryIoCompletion),
    TT_X(NtSetIoCompletion), TT_X(NtSetIoCompletionEx), TT_X(NtRemoveIoCompletion), TT_X(NtRemoveIoCompletionEx),
    TT_X(NtAllocateReserveObject),
    TT_X(NtCreateWaitCompletionPacket), TT_X(NtAssociateWaitCompletionPacket), TT_X(NtCancelWaitCompletionPacket),
    { "ZwCancelIoFile", (void *)tt_NtCancelIoFile }, { "ZwCancelIoFileEx", (void *)tt_NtCancelIoFileEx },
    { "ZwOpenIoCompletion", (void *)tt_NtOpenIoCompletion }, { "ZwQueryIoCompletion", (void *)tt_NtQueryIoCompletion },
    { "ZwSetIoCompletionEx", (void *)tt_NtSetIoCompletionEx }, { "ZwAllocateReserveObject", (void *)tt_NtAllocateReserveObject },
    { "ZwCreateWaitCompletionPacket", (void *)tt_NtCreateWaitCompletionPacket },
    { "ZwAssociateWaitCompletionPacket", (void *)tt_NtAssociateWaitCompletionPacket },
    { "ZwCancelWaitCompletionPacket", (void *)tt_NtCancelWaitCompletionPacket })
