/*
 * io_uring backend for overlapped file I/O.
 *
 * ReadFile/WriteFile with an OVERLAPPED on a seekable file of a FILE_FLAG_OVERLAPPED handle
 * first try preadv2/pwritev2 with RWF_NOWAIT: data in the page cache (the common case) transfers
 * at once and completes synchronously, as before. When the transfer would block (a cold read, a
 * throttled write) the request goes to io_uring and the call returns ERROR_IO_PENDING, so the
 * calling thread never stalls on the disk and many requests run in parallel, as on Windows. The
 * old path did the blocking pread on the caller: queue depth 1 whatever the program asked for.
 *
 *  - file systems without RWF_NOWAIT for reads (tmpfs, ramfs, FUSE, NFS): memory file systems
 *    read at once; elsewhere a range wholly in the page cache (cachestat) reads at once, else the ring
 *  - reads of LONG_READ and more that are not in the page cache go to the kernel's own threads: preparing one takes
 *    the thread that asks for it 0.1 ms (256 KB) to 2 ms (4 MB)
 *  - TITANIA_IO_URING=0 turns it off, =always skips the RWF_NOWAIT attempt (tests); =short with
 *    TITANIA_TEST_HOOKS=1 (tests only) also splits each transfer into 64 KiB ring requests and, after each
 *    short one, waits up to 5 s for a CancelIo before going on (a cancel between two parts, made exact); =refuse, as well
 *    for tests: io_uring takes no request
 *  - one ring per process, set up on first use with raw syscalls (no liburing dependency, the
 *    32-bit runtime has none); io_uring_setup failing (ENOSYS, EPERM, io_uring_disabled) leaves
 *    the synchronous path
 *  - submissions under a mutex; one native reaper thread waits for completions and finishes the
 *    OVERLAPPED (Internal/InternalHigh, event, completion port) or queues the ReadFileEx /
 *    WriteFileEx completion routine as an APC to the issuing thread
 *  - CancelIo/CancelIoEx submit IORING_OP_ASYNC_CANCEL; a cancelled request completes with
 *    STATUS_CANCELLED, one already running completes normally
 *  - each request holds a reference on the file object until it completes
 */
#include "titania.h"
#include "util/nested_suspend.h"
#include "util/nosuspend.h"
#include "nt_io.h"
#include "async_behind.h"
#include "util/guest_copy.h"
#include "util/keep_errno.h"
#include "util/try_alloc.h"
#include "util/io_closed.h"
#include "util/sysv_lock.h"
#include <errno.h>
#include <linux/futex.h>
#include <linux/io_uring.h>
#include <linux/magic.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>
#include <vector>

typedef struct { ULONG_PTR Internal, InternalHigh; union { struct { DWORD Offset, OffsetHigh; }; void *Pointer; }; HANDLE hEvent; } OVERLAPPED_;
typedef void (WINAPI *completion_t)(DWORD, DWORD, void *);
constexpr DWORD ST_PENDING = 0x103, ST_CANCELLED = 0xC0000120, ST_END_OF_FILE = 0xC0000011, ST_PIPE_BROKEN = 0xC000014B;

void *tt_uring_reaper(void *);
void tt_cancel_finishing(bool begin);   /* iocp.cpp */
void tt_cancel_wake(void);
extern bool tt_vm_cow_materialize(void *addr, size_t len);   /* kernel32_vm.cpp */
void tt_complete_io_apc(tt_thread *th, completion_t apc, void *ov, DWORD nt_status, DWORD bytes);   /* iocp.cpp */

namespace {
struct ring;
struct op {
    tt_object *o; OVERLAPPED_ *ov; HANDLE h; DWORD n; bool write;
    completion_t apc; tt_thread *thread;   /* the issuing thread: the ReadFileEx APC goes there (pinned then) */
    /* readiness requests (pipes, devices: tt_uring_poll): poll, then ready() transfers */
    int fd = -1; short events = 0;
    bool (*ready)(void *ctx, int revents, DWORD *status, DWORD *bytes) = nullptr;
    void (*done)(void *ctx) = nullptr;
    void *ctx = nullptr;
    bool cancelled = false;   /* CancelIo(Ex) asked (lock): a readiness request is not polled again */
    DWORD cancel_status = ST_CANCELLED;   /* what a cancelled readiness request completes with (set with cancelled) */
    /* file transfers (fd set, no ready): where the rest of a transfer goes after a short one (a partial RWF_NOWAIT read
     * or a short completion), and the bytes done so far */
    char *buf = nullptr; uint64_t off = 0; DWORD got = 0;
    uint64_t issuer = tt_issuer();   /* CancelIo matches it (review 100 F3: the bare pointer matched a recycled thread) */
    uint64_t id = 0;                 /* monotonic 64-bit user_data id: eliminates raw-pointer ABA on cancel */
    bool busy = false;               /* event-less Win32 overlapped request counted in o->nt_busy */
    tt_thread *issuer_th = nullptr;
    bool inflight_tracked = false;
    bool cow_retried = false;
    bool again = false;              /* the kernel ended it with ECANCELED though nobody cancelled it: submitted again by the reaper, once
                                      * (it could start no thread for IOSQE_ASYNC, or the thread that submitted the poll has ended) */
    ring *r = nullptr;               /* the ring it was queued on: its cancel goes there too */
    op *next = nullptr, **link = nullptr;         /* R.by_obj (R.pending_lock) */
    op *id_next = nullptr, **id_link = nullptr;   /* R.by_id (R.pending_lock) */
    op *all_next = nullptr, **all_link = nullptr; /* R.all_head (R.pending_lock) */
    /* readiness requests of one object for the same events, in the order they were made: only the first (no `ahead`) polls, the
     * next has its turn when it has ended (rings[0].pending_lock). Bug: all polled, the kernel wakes the newest poll first, and so the
     * second of two pending reads of a pipe got the first data. */
    op *ahead = nullptr, *behind = nullptr;
};
struct cqe_queue {
    std::vector<io_uring_cqe> buf;
    size_t head = 0;
    bool has_inline = false;
    io_uring_cqe inline_one{};   /* last: io_uring_cqe ends with flexible array big_cqe[] */
    bool empty() const noexcept { return !has_inline && head == buf.size(); }
    const io_uring_cqe &front() const noexcept { return has_inline ? inline_one : buf[head]; }
    void pop_front() noexcept
    {
        if (has_inline) { has_inline = false; return; }
        if (++head == buf.size()) { buf.clear(); head = 0; }
    }
};
/* The kernel runs a submission under the ring's own lock and one thread takes a ring's completions, so one ring did
 * not scale (8 threads read no faster than 1). A thread's file requests always use the same ring; each is set up at
 * its first use. Readiness polls all use the first: with two threads taking them, a later read of a pipe could
 * overtake an earlier one. Each ring owns its own pending_lock/tables so the 4 rings never serialize on a global map. */
struct alignas(64) ring {
    pthread_mutex_t sq_lock = PTHREAD_MUTEX_INITIALIZER;   /* setup, SQ ring, SYS_io_uring_enter */
    int state = 0;             /* 0 untried, 1 ready, -1 unavailable */
    int fd = -1;
    unsigned *sq_head, *sq_tail, sq_mask, sq_entries, *sq_array;
    io_uring_sqe *sqes;
    unsigned *cq_head, *cq_tail, cq_mask;
    io_uring_cqe *cqes;
    /* the request its thread is completing, until the last use of the object (set under pending_lock; `fin_o` atomic) */
    alignas(64) tt_object *fin_o = nullptr;
    void *fin_ov = nullptr;
    uint64_t fin_issuer = 0;
    bool fin_file = false;     /* a transfer of a file, not a readiness request */
    short fin_events = 0;      /* a readiness request's, atomic: until its completion can be seen */
    /* per-ring pending table (never nested with sq_lock or another ring's pending_lock); intrusive so insert/erase never allocate */
    alignas(64) pthread_mutex_t pending_lock = PTHREAD_MUTEX_INITIALIZER;
    uint64_t next_op_id = 0;
    op *all_head = nullptr;
    op *free_head = nullptr;   /* bounded freelist (OP_POOL_CAP) under pending_lock; overflow falls back to operator new/delete */
    size_t free_n = 0;
    op *by_id[1024] = {};      /* by op id (id & 1023): each completion finds its op in O(1), zero heap alloc */
    op *by_obj[256] = {};      /* requests of this ring in lists by object address, newest first */
};
static_assert(alignof(ring) >= 64 && (sizeof(ring) % 64) == 0);
enum { FILE_RINGS = 4, RINGS = 1 + FILE_RINGS, OP_POOL_CAP = 128 };
op *op_alloc(ring &R, tt_object *o, OVERLAPPED_ *ov, HANDLE h, DWORD n, bool write, completion_t apc, tt_thread *th)
{
    op *x = nullptr;
    if (__atomic_load_n(&R.free_n, __ATOMIC_RELAXED) > 0) {
        tt::SysvScopedLock l(R.pending_lock);
        if (R.free_head) {
            x = R.free_head;
            R.free_head = x->all_next;
            __atomic_store_n(&R.free_n, R.free_n - 1, __ATOMIC_RELAXED);
        }
    }
    if (!x) x = static_cast<op *>(::operator new(sizeof(op), std::nothrow));
    return x ? new (x) op{ o, ov, h, n, write, apc, th } : nullptr;
}
void op_free(ring &R, op *x)
{
    if (!x) return;
    x->~op();
    if (__atomic_load_n(&R.free_n, __ATOMIC_RELAXED) < OP_POOL_CAP) {
        tt::SysvScopedLock l(R.pending_lock);
        if (R.free_n < OP_POOL_CAP) {
            x->all_next = R.free_head;
            R.free_head = x;
            __atomic_store_n(&R.free_n, R.free_n + 1, __ATOMIC_RELAXED);
            return;
        }
    }
    ::operator delete(x);
}
ring rings[RINGS];         /* the first is set up before any other; without it there is no io_uring */
bool always;               /* TITANIA_IO_URING=always: skip the RWF_NOWAIT attempt (tests: every request pends) */
bool short_hook;           /* TITANIA_IO_URING=short + TITANIA_TEST_HOOKS=1: 64 KiB parts, a pause for a cancel between */
bool rshort_hook;          /* TITANIA_TEST_SHORT_READ=1 + TITANIA_TEST_HOOKS=1: first read comes back half */
bool rfail_hook;           /* TITANIA_TEST_SHORT_READ=fail: and the rest fails with EIO */
bool refuse_hook;          /* TITANIA_IO_URING=refuse + TITANIA_TEST_HOOKS=1: every request goes to the ring, which takes none */
bool wfail_hook;           /* TITANIA_IO_URING=wfail + TITANIA_TEST_HOOKS=1: a write stops halfway, its rest fails with ENOSPC */
uint64_t page_size = 4096;
inline size_t obj_bucket(const tt_object *o) { uintptr_t p = (uintptr_t)o; return (size_t)((p >> 5 ^ p >> 13) & 255u); }
inline op **obj_list(ring &R, const tt_object *o) { return &R.by_obj[obj_bucket(o)]; }
inline op **id_list(ring &R, uint64_t id) { return &R.by_id[id & 1023u]; }
struct alignas(64) poll_bucket { uint32_t cnt[2]; };   /* atomic: readiness requests (read/write) per bucket; padded against false sharing */
static_assert(alignof(poll_bucket) >= 64 && (sizeof(poll_bucket) % 64) == 0);
poll_bucket polls[256];
uint32_t *polls_of(const op *x) { return &polls[obj_bucket(x->o)].cnt[x->events == POLLOUT]; }

void add_pending_locked(ring &R, op *x)
{
    if (!++R.next_op_id) ++R.next_op_id;
    x->id = R.next_op_id;
    x->id_link = id_list(R, x->id);
    if ((x->id_next = *x->id_link)) x->id_next->id_link = &x->id_next;
    *x->id_link = x;
    x->all_link = &R.all_head;
    if ((x->all_next = R.all_head)) x->all_next->all_link = &x->all_next;
    R.all_head = x;
    x->link = obj_list(R, x->o);
    if ((x->next = *x->link)) x->next->link = &x->next;
    *x->link = x;
    if (x->ready)
        for (op *p = x->next; p; p = p->next)
            if (p->o == x->o && p->ready == x->ready && p->events == x->events) { x->ahead = p; p->behind = x; break; }
}
op *find_pending_locked(ring &R, uint64_t id)
{
    for (op *x = *id_list(R, id); x; x = x->id_next)
        if (x->id == id) return x;
    return nullptr;
}
/* the readiness request whose turn it is now, for the caller to start (a cancelled one ends by itself: tt_uring_cancel) */
op *erase_pending_locked(ring &R, op *x)
{
    if ((*x->id_link = x->id_next)) x->id_next->id_link = x->id_link;
    if ((*x->all_link = x->all_next)) x->all_next->all_link = x->all_link;
    if ((*x->link = x->next)) x->next->link = x->link;
    if (x->ahead) x->ahead->behind = x->behind;
    if (!x->behind) return nullptr;
    x->behind->ahead = x->ahead;
    return x->ahead || __atomic_load_n(&x->behind->cancelled, __ATOMIC_ACQUIRE) ? nullptr : x->behind;
}
/* f(request) for those in the object's list on ring R, which may hold others too (NULL: for all), until it returns true */
template <typename F> bool any_pending_locked(ring &R, const tt_object *o, F f)
{
    if (!o) { for (op *x = R.all_head; x; x = x->all_next) if (f(x)) return true; return false; }
    for (op *x = *obj_list(R, o); x; x = x->next) if (f(x)) return true;
    return false;
}
void uring_inflight_begin(op *x)
{
    x->inflight_tracked = true;
    if (x->ready) __atomic_add_fetch(polls_of(x), 1u, __ATOMIC_RELAXED);
    __atomic_add_fetch(&x->o->async_io_inflight, 1u, __ATOMIC_SEQ_CST);
    if (x->issuer_th) {
        tt_thread_ref(x->issuer_th);
        __atomic_add_fetch(&x->issuer_th->async_io_inflight, 1u, __ATOMIC_SEQ_CST);
    }
}
struct uring_behind_waiter {
    const tt_object *o;
    bool write;
    int fd;
    uring_behind_waiter *prev, *next;
};
alignas(64) pthread_mutex_t g_behind_lock = PTHREAD_MUTEX_INITIALIZER;
alignas(64) uint32_t g_behind_waiters = 0;   /* atomic fast-path guard: 0 -> zero lock/syscall in uring_inflight_end */
uring_behind_waiter *g_behind_head = nullptr;
void uring_wake_behind(const tt_object *o, bool write)
{
    tt::KeepErrno keep_errno;
    tt::SysvScopedLock l(g_behind_lock);
    for (uring_behind_waiter *w = g_behind_head; w; w = w->next) {
        if (w->o == o && w->write == write && w->fd >= 0) {
            uint64_t one = 1;
            ssize_t r;
            do { r = ::write(w->fd, &one, sizeof one); } while (r < 0 && errno == EINTR);
            (void)r;
        }
    }
}
void uring_inflight_end(op *x)
{
    if (!x->inflight_tracked) return;
    x->inflight_tracked = false;
    bool was_ready = x->ready != nullptr;
    bool was_write = x->events == POLLOUT;
    tt_object *obj = x->o;
    if (was_ready) __atomic_sub_fetch(polls_of(x), 1u, __ATOMIC_SEQ_CST);
    __atomic_sub_fetch(&obj->async_io_inflight, 1u, __ATOMIC_SEQ_CST);
    if (was_ready && __builtin_expect(__atomic_load_n(&g_behind_waiters, __ATOMIC_SEQ_CST) != 0, 0))
        uring_wake_behind(obj, was_write);
    if (x->issuer_th) {
        tt_thread *th = x->issuer_th;
        x->issuer_th = nullptr;
        __atomic_sub_fetch(&th->async_io_inflight, 1u, __ATOMIC_RELEASE);
        tt_thread_unref(th);
    }
}
void drain_cqes(ring &R, cqe_queue &out)
{
    unsigned head = *R.cq_head, tail = __atomic_load_n(R.cq_tail, __ATOMIC_ACQUIRE);
    if (head == tail) return;
    if (out.head == out.buf.size()) { out.buf.clear(); out.head = 0; }
    size_t cnt = (size_t)(tail - head), want = 0;
    if (out.head > 0 && (__builtin_add_overflow(out.buf.size(), cnt, &want) || want > out.buf.capacity())) {
        size_t rem = out.buf.size() - out.head;
        memmove(out.buf.data(), out.buf.data() + out.head, rem * sizeof(io_uring_cqe));
        out.buf.resize(rem);
        out.head = 0;
    }
    if (!__builtin_add_overflow(out.buf.size(), cnt, &want) && tt::try_vec_grow(out.buf, want)) {
        for (; head != tail; head++) out.buf.push_back(R.cqes[head & R.cq_mask]);
        __atomic_store_n(R.cq_head, head, __ATOMIC_RELEASE);
        return;
    }
    /* OOM fallback: drain whatever fits in existing capacity, or one CQE inline if empty so reaper always makes progress. */
    size_t spare = out.buf.capacity() - out.buf.size();
    if (spare) {
        size_t take = cnt < spare ? cnt : spare;
        for (size_t i = 0; i < take; i++, head++) out.buf.push_back(R.cqes[head & R.cq_mask]);
        __atomic_store_n(R.cq_head, head, __ATOMIC_RELEASE);
    } else if (out.empty()) {
        out.inline_one = R.cqes[head & R.cq_mask];
        out.has_inline = true;
        __atomic_store_n(R.cq_head, head + 1, __ATOMIC_RELEASE);
    }
}

int setup_locked(ring &R)
{
    tt::KeepErrno keep_errno;
    int cur = __atomic_load_n(&R.state, __ATOMIC_RELAXED);
    if (cur) return cur;
    auto fail = [&R]() { __atomic_store_n(&R.state, -1, __ATOMIC_RELEASE); return -1; };
    if (&R == rings) {   /* (the others start after it) */
        const char *e = getenv("TITANIA_IO_URING");
        if (e && !strcmp(e, "0")) return fail();   /* TITANIA_IO_URING=0: the synchronous path */
        const char *hooks = getenv("TITANIA_TEST_HOOKS");
        const char *rs = getenv("TITANIA_TEST_SHORT_READ");
        short_hook = e && !strcmp(e, "short") && hooks && !strcmp(hooks, "1");
        rfail_hook = rs && !strcmp(rs, "fail") && hooks && !strcmp(hooks, "1");
        rshort_hook = rfail_hook || (rs && !strcmp(rs, "1") && hooks && !strcmp(hooks, "1"));
        wfail_hook = e && !strcmp(e, "wfail") && hooks && !strcmp(hooks, "1");
        refuse_hook = e && !strcmp(e, "refuse") && hooks && !strcmp(hooks, "1");
        always = e && (!strcmp(e, "always") || short_hook || refuse_hook);
        page_size = (uint64_t)sysconf(_SC_PAGESIZE);
    }
    io_uring_params p = {};
    p.flags = IORING_SETUP_CQSIZE;
    p.cq_entries = 2048;
    int fd = (int)syscall(SYS_io_uring_setup, 1024, &p);
    if (fd < 0 && (errno == EINVAL || errno == ENOMEM)) {
        p = {};
        fd = (int)syscall(SYS_io_uring_setup, 256, &p);
    }
    if (fd < 0) { TT_TRACE("io_uring unavailable (%s): synchronous file I/O\n", strerror(errno)); return fail(); }
    size_t sq_sz = p.sq_off.array + p.sq_entries * sizeof(unsigned), cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(io_uring_cqe);
    bool single = p.features & IORING_FEAT_SINGLE_MMAP;
    if (single && cq_sz > sq_sz) sq_sz = cq_sz;
    size_t sqes_sz = p.sq_entries * sizeof(io_uring_sqe);
    uint8_t *sq = (uint8_t *)mmap(NULL, sq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQ_RING);
    uint8_t *cq = single ? sq : (uint8_t *)mmap(NULL, cq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_CQ_RING);
    io_uring_sqe *sqes = (io_uring_sqe *)mmap(NULL, sqes_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQES);
    auto unmap_ring = [&]() {
        if (sqes != MAP_FAILED) munmap(sqes, sqes_sz);
        if (!single && cq != MAP_FAILED) munmap(cq, cq_sz);
        if (sq != MAP_FAILED) munmap(sq, sq_sz);
    };
    if (sq == MAP_FAILED || cq == MAP_FAILED || sqes == MAP_FAILED || !(p.features & IORING_FEAT_NODROP)) { unmap_ring(); close(fd); return fail(); }
    R.fd = refuse_hook ? -1 : fd;
    R.sq_head = (unsigned *)(sq + p.sq_off.head); R.sq_tail = (unsigned *)(sq + p.sq_off.tail);
    R.sq_mask = *(unsigned *)(sq + p.sq_off.ring_mask); R.sq_entries = p.sq_entries; R.sq_array = (unsigned *)(sq + p.sq_off.array);
    R.sqes = sqes;
    R.cq_head = (unsigned *)(cq + p.cq_off.head); R.cq_tail = (unsigned *)(cq + p.cq_off.tail);
    R.cq_mask = *(unsigned *)(cq + p.cq_off.ring_mask); R.cqes = (io_uring_cqe *)(cq + p.cq_off.cqes);
    pthread_t th; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 128 << 10);
    if (pthread_create(&th, &a, tt_uring_reaper, &R)) { pthread_attr_destroy(&a); unmap_ring(); close(fd); R.fd = -1; return fail(); }
    pthread_attr_destroy(&a);
    __atomic_store_n(&R.state, 1, __ATOMIC_RELEASE);
    return 1;
}
bool ring_ready(ring &R)
{
    int st = __atomic_load_n(&R.state, __ATOMIC_ACQUIRE);
    if (__builtin_expect(st == 0, 0)) { tt::SysvScopedLock l(R.sq_lock); st = setup_locked(R); }
    return st > 0;
}
/* the calling thread's file I/O ring (rings[0] is reserved for readiness polls); NULL: no io_uring */
ring *my_ring(void)
{
    if (!ring_ready(rings[0])) return nullptr;
    ring &R = rings[1 + (tt_issuer() % FILE_RINGS)];
    return ring_ready(R) ? &R : rings;
}

#ifndef __NR_cachestat
#define __NR_cachestat 451   /* the same number on x86-64 and i386 (Linux 6.5) */
#endif
struct cs_range { uint64_t off, len; };
struct cs_stat { uint64_t nr_cache, nr_dirty, nr_writeback, nr_evicted, nr_recently_evicted; };
bool no_cachestat;   /* the kernel has no cachestat (ENOSYS) */

/* Is [off, off + n), clipped at the end of the file, in the page cache? whole false: probes the last page first,
 * and when present also the first and middle pages (STREAM-6: a neighbouring block sharing only the last page
 * must not stall the caller thread). -1: cannot tell. off + n fits off_t, n is not 0. */
[[gnu::noinline]] int in_page_cache(int fd, uint64_t off, uint64_t n, bool whole)
{
    if (__atomic_load_n(&no_cachestat, __ATOMIC_RELAXED)) return -1;
    auto probe_one = [&](uint64_t at) -> int {
        cs_range cr = { at, 1 }; cs_stat cs = {};
        if (syscall(__NR_cachestat, fd, &cr, &cs, 0) < 0) return -1;
        return cs.nr_cache ? 1 : 0;
    };
    for (uint64_t end = off + n;;) {
        uint64_t from = whole ? off : end - 1;
        cs_range cr = { from, end - from }; cs_stat cs = {};
        if (syscall(__NR_cachestat, fd, &cr, &cs, 0) < 0) {
            if (errno == ENOSYS) __atomic_store_n(&no_cachestat, true, __ATOMIC_RELAXED);
            return -1;
        }
        if (cs.nr_cache >= (end - 1) / page_size - from / page_size + 1) {
            if (whole) return 1;
            const uint64_t first_pg = off / page_size, last_pg = (end - 1) / page_size;
            if (first_pg < last_pg) {
                int r = probe_one(off);
                if (r <= 0) return r;
                const uint64_t mid = off + (end - off) / 2, mid_pg = mid / page_size;
                if (mid_pg > first_pg && mid_pg < last_pg) {
                    r = probe_one(mid);
                    if (r <= 0) return r;
                }
            }
            return 1;
        }
        if (whole && !cs.nr_cache) return 0;   /* (also behind the end of the file: the ring finds that out) */
        struct stat st;
        if (fstat(fd, &st) < 0) return -1;
        if ((uint64_t)st.st_size >= end) return 0;
        if ((uint64_t)st.st_size <= off) return 1;   /* nothing to read */
        end = (uint64_t)st.st_size;
    }
}

/* tt_object::u.file.waits: SyncIo::NO_NOWAIT, a file system without RWF_NOWAIT for reads (tmpfs, FUSE, NFS, ...), found out by
 * the first read, and FILE_IN_MEMORY, one that never waits for a disk (iocp.cpp has another use for the bit, for pipes and
 * devices only). Bug: every read asked for both again (3 to 5 system calls instead of 1 or 2). */
constexpr uint8_t FILE_IN_MEMORY = 0x80;
[[gnu::noinline, gnu::cold]] uint8_t learn_no_nowait(tt_object *o, int fd)
{
    struct statfs sf;
    uint8_t k = tt::SyncIo::NO_NOWAIT;
    if (!fstatfs(fd, &sf) && ((uint32_t)sf.f_type == TMPFS_MAGIC || (uint32_t)sf.f_type == RAMFS_MAGIC)) k |= FILE_IN_MEMORY;   /* f_type: int on i386 */
    return __atomic_or_fetch(&o->u.file.waits, k, __ATOMIC_RELAXED);
}

/* From here on a read that is not in the page cache is left to the kernel's threads (IOSQE_ASYNC). Measured (NVMe, btrfs), the
 * calling thread and the data: 256 KB 107 -> 4 us and 675 -> 768 us, 1 MB 364 -> 6 and 1129 -> 1129, 4 MB 2400 -> 7 and
 * 4854 -> 4139. Eight reads of 64 KB at once took 1.9 ms instead of 1.0 that way, so shorter ones stay as they are. */
constexpr DWORD LONG_READ = 256u << 10;

inline void submit_backoff_sleep(void)
{
    tt::KeepErrno keep_errno;
    tt_nosuspend_enter();
    tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_promote_nested_suspend();
    usleep(50);
    __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
    tt_nosuspend_leave();
}
enum submit_res { SUBMIT_OK = 0, SUBMIT_ERR = 1, SUBMIT_CANCELLED = 2 };
/* R.sq_lock held on entry and exit (pending_lock NOT held): queue one SQE and submit it. Temporarily unlocks
 * sq_lock across EAGAIN/EBUSY backoff so tt_uring_reaper can drain CQEs without AB-BA deadlock; rolls back
 * *R.sq_tail + neutralizes SQE if io_uring_enter fails before consumption so a freed op is never submitted later.
 * addr is uint64_t so 64-bit op ids are preserved on i386 for IORING_OP_ASYNC_CANCEL. */
submit_res submit_locked(ring &R, uint8_t opcode, int fd, uint64_t addr, unsigned len, uint64_t off, uint64_t user,
                         unsigned poll_events = 0, op *tracked = nullptr, cqe_queue *reaper_cqes = nullptr)
{
    for (;;) {
        if (tracked && __atomic_load_n(&tracked->cancelled, __ATOMIC_ACQUIRE)) return SUBMIT_CANCELLED;
        unsigned tail = *R.sq_tail;
        if (tail - __atomic_load_n(R.sq_head, __ATOMIC_ACQUIRE) >= R.sq_entries) {
            pthread_mutex_unlock(&R.sq_lock);
            if (reaper_cqes) {
                (void)syscall(SYS_io_uring_enter, R.fd, 0, 0, IORING_ENTER_GETEVENTS, NULL, 0);
                drain_cqes(R, *reaper_cqes);
            }
            submit_backoff_sleep();
            pthread_mutex_lock(&R.sq_lock);
            continue;
        }
        unsigned idx = tail & R.sq_mask;
        io_uring_sqe *s = &R.sqes[idx];
        memset(s, 0, sizeof *s);
        s->opcode = opcode; s->fd = fd; s->addr = addr; s->len = len; s->off = off; s->user_data = user;
        if (opcode == IORING_OP_POLL_ADD) s->poll32_events = poll_events;
        /* bug: the kernel prepared it in the call below, under sq_lock */
        if (opcode == IORING_OP_READ && len >= LONG_READ && !tracked->again) s->flags = IOSQE_ASYNC;
        R.sq_array[idx] = idx;
        __atomic_store_n(R.sq_tail, tail + 1, __ATOMIC_RELEASE);
        int r = (int)syscall(SYS_io_uring_enter, R.fd, 1, 0, 0, NULL, 0);
        if (r > 0) return SUBMIT_OK;
        int err = r < 0 ? errno : EAGAIN;
        if (__atomic_load_n(R.sq_head, __ATOMIC_ACQUIRE) == tail + 1) return SUBMIT_OK;   /* kernel already consumed it */
        memset(s, 0, sizeof *s);
        s->opcode = IORING_OP_NOP;
        s->user_data = 0;
        __atomic_store_n(R.sq_tail, tail, __ATOMIC_RELEASE);
        if (err == EINTR) continue;
        if (err == EAGAIN || err == EBUSY) {   /* out of kernel resources: drop sq_lock so completions can drain */
            pthread_mutex_unlock(&R.sq_lock);
            if (reaper_cqes) {
                (void)syscall(SYS_io_uring_enter, R.fd, 0, 0, IORING_ENTER_GETEVENTS, NULL, 0);
                drain_cqes(R, *reaper_cqes);
            }
            submit_backoff_sleep();
            pthread_mutex_lock(&R.sq_lock);
            continue;
        }
        return SUBMIT_ERR;
    }
}

tt_thread *tt_current_or_null(void) { return tt_thread_has_teb() ? tt_current() : NULL; }
void clear_busy(op *x)
{
    if (!x->busy) return;
    x->busy = false;
    tt_obj_lock(x->o);
    if (__atomic_sub_fetch(&x->o->nt_busy, 1u, __ATOMIC_ACQ_REL) == 0) tt_obj_wake_locked(x->o);
    tt_obj_unlock(x->o);
}

void finish(op *x, DWORD status, DWORD bytes)
{
    if (x->apc && x->thread) {   /* ReadFileEx/WriteFileEx: the OVERLAPPED and an APC; hEvent belongs to the program */
        tt_complete_io_apc(x->thread, x->apc, x->ov, status, bytes);
        clear_busy(x);
    } else {
        tt_overlapped_complete(x->o, x->ov, status, bytes, false);
        clear_busy(x);
    }
}
}

/* the length of the next ring request of a file transfer (the test hooks split it) */
unsigned part(DWORD left, bool first = false)
{
    if (short_hook && left > (64u << 10)) return 64u << 10;
    if (rshort_hook && first && left > 1) return left / 2;
    return left;
}

void *tt_uring_reaper(void *arg)
{
    ring &R = *(ring *)arg;
    pthread_setname_np(pthread_self(), "tt-io_uring");
    cqe_queue cqe_buf;
    for (;;) {
        drain_cqes(R, cqe_buf);
        if (cqe_buf.empty()) {
            int r = (int)syscall(SYS_io_uring_enter, R.fd, 0, 1, IORING_ENTER_GETEVENTS, NULL, 0);
            if (r < 0 && errno != EINTR && errno != EAGAIN && errno != EBUSY) { TT_TRACE("io_uring_enter: %s\n", strerror(errno)); usleep(1000); }
            continue;
        }
        while (!cqe_buf.empty()) {
            io_uring_cqe c = cqe_buf.front();
            cqe_buf.pop_front();
            if (!c.user_data) continue;   /* an ASYNC_CANCEL or NOP completion */
            op *x = nullptr;
            bool cont = false;
            bool cow_retry = false;
            bool cancelled = false;
            {
                tt::SysvScopedLock l(R.pending_lock);
                if ((x = find_pending_locked(R, c.user_data))) {
                    R.fin_ov = x->ov; R.fin_issuer = x->issuer; R.fin_file = !x->ready;
                    __atomic_store_n(&R.fin_events, x->events, __ATOMIC_RELAXED);
                    __atomic_store_n(&R.fin_o, x->o, __ATOMIC_RELEASE);
                    if (!x->ready) {
                        cow_retry = !x->write && c.res == -EFAULT && !x->cow_retried && !__atomic_load_n(&x->cancelled, __ATOMIC_ACQUIRE);
                        /* ECANCELED, but nobody cancelled it: no thread for IOSQE_ASYNC (RLIMIT_NPROC, a container's pids.max;
                         * bug: the program got ERROR_OPERATION_ABORTED) */
                        bool refused = !x->write && c.res == -ECANCELED && !x->again && !__atomic_load_n(&x->cancelled, __ATOMIC_ACQUIRE);
                        if (refused) { x->again = true; c.res = 0; }
                        cont = refused || (c.res > 0 && x->got + (DWORD)c.res < x->n);
                        if (!cont && !cow_retry) {
                            erase_pending_locked(R, x);
                            if ((cancelled = __atomic_load_n(&x->cancelled, __ATOMIC_ACQUIRE))) tt_cancel_finishing(true);
                        }
                    }
                }
            }
            if (!x) continue;
            struct finishing {
                ring &R;
                ~finishing() { (void)__atomic_exchange_n(&R.fin_o, (tt_object *)nullptr, __ATOMIC_SEQ_CST); tt_cancel_wake(); }
            } fin{ R };
            while (x && x->ready) {   /* a readiness request: transfer now, or poll again; then the same for the one behind it */
                DWORD status = ST_CANCELLED, bytes = 0;
                bool fin = true;
                if (__atomic_load_n(&x->cancelled, __ATOMIC_ACQUIRE)) status = __atomic_load_n(&x->cancel_status, __ATOMIC_RELAXED);   /* cancelled: no transfer */
                /* 0: not from a poll, its turn has come. A pipe end tries at once, what is there may wake no poll any more (tt_pipe_has_xpw);
                 * others poll first, as tt_async_io does */
                else if (!c.res && !(x->o->type == TT_OBJ_FILE && x->o->u.file.pipe)) fin = false;
                else if (c.res >= 0) fin = x->ready(x->ctx, c.res, &status, &bytes);
                else if (c.res != -ECANCELED && c.res != -EINTR) status = 0xC0000185;   /* STATUS_IO_DEVICE_ERROR */
                /* The kernel gives up a poll whose submitting task has ended as soon as its descriptor is ready. That is not always the
                 * request's own thread: tt_pipe_shared submits for others (bug: the thread that had given a pipe to a child process
                 * ended, and the first data completed another thread's read with ERROR_OPERATION_ABORTED). This thread lives on. */
                else if (!x->again) { x->again = true; fin = false; }
                if (!fin) {
                    tt::SysvScopedLock l(R.sq_lock);
                    if (__atomic_load_n(&x->cancelled, __ATOMIC_ACQUIRE)) status = __atomic_load_n(&x->cancel_status, __ATOMIC_RELAXED);
                    else {
                        submit_res sr = submit_locked(R, IORING_OP_POLL_ADD, x->fd, 0, 0, 0, x->id, (unsigned)x->events, x, &cqe_buf);
                        if (sr == SUBMIT_OK) { x = nullptr; break; }
                        if (sr != SUBMIT_CANCELLED && __builtin_expect(tt_debug >= 2, 0))
                            TT_TRACE("uring: poll re-arm submit failed fd=%d -> STATUS_INSUFFICIENT_RESOURCES\n", x->fd);
                        status = sr == SUBMIT_CANCELLED ? __atomic_load_n(&x->cancel_status, __ATOMIC_RELAXED) : 0xC000009A;   /* STATUS_INSUFFICIENT_RESOURCES */
                    }
                }
                bool cancelled;
                op *turn;
                {
                    tt::SysvScopedLock l(R.pending_lock);
                    turn = erase_pending_locked(R, x);
                    if ((cancelled = __atomic_load_n(&x->cancelled, __ATOMIC_ACQUIRE))) tt_cancel_finishing(true);
                }
                tt_test_io_pause_if_on(0);
                finish(x, status, bytes);
                __atomic_store_n(&R.fin_events, (short)0, __ATOMIC_RELEASE);
                if (x->done) x->done(x->ctx);
                if (cancelled) tt_cancel_finishing(false);   /* (iocp.cpp's cancel_wait) */
                uring_inflight_end(x);
                tt_test_io_pause_if_on(1);
                tt_object_release(x->o);
                op_free(R, x);
                if ((x = turn)) {
                    c.res = 0;
                    tt::SysvScopedLock l(R.pending_lock);
                    R.fin_ov = x->ov; R.fin_issuer = x->issuer;
                    __atomic_store_n(&R.fin_events, x->events, __ATOMIC_RELAXED);
                }
            }
            if (!x) continue;
            /* a short transfer that is not at the end of the file goes on from where it stopped: a file read or
             * write completes whole on Windows (bug: the program got part of the bytes it asked for and used
             * the rest of its buffer as file data; Polygon's pak chunks failed their checksums). A read that
             * stopped inside a page is usually at EOF, except under MAX_RW_COUNT at an unaligned offset, FUSE/NFS
             * short reads, or TITANIA_TEST_SHORT_READ: check fstat outside lock to avoid an extra ring round trip
             * on true EOF without truncating unaligned short reads. */
            DWORD stop = 0;   /* the transfer ended part way: cancelled, or the rest could not be queued */
            if (cow_retry) {
                x->cow_retried = true;
                (void)tt_vm_cow_materialize(x->buf + x->got, x->n - x->got);   /* PRACE-2: retry once even if another thread materialized first */
                submit_res sr;
                {
                    tt::SysvScopedLock l(R.sq_lock);
                    sr = submit_locked(R, IORING_OP_READ, x->fd, (uint64_t)(uintptr_t)(x->buf + x->got),
                                       part(x->n - x->got, false), x->off + x->got, x->id, 0, x, &cqe_buf);
                }
                if (sr == SUBMIT_OK) continue;
                {
                    tt::SysvScopedLock l(R.pending_lock);
                    erase_pending_locked(R, x);
                    if ((cancelled = (sr == SUBMIT_CANCELLED || __atomic_load_n(&x->cancelled, __ATOMIC_ACQUIRE)))) tt_cancel_finishing(true);
                }
                stop = cancelled ? ST_CANCELLED : 0xC000009A;   /* STATUS_INSUFFICIENT_RESOURCES */
            }
            if (cont && !x->write && (x->off + x->got + (DWORD)c.res) % page_size != 0) {
                struct stat st;
                if (!fstat(x->fd, &st) && S_ISREG(st.st_mode) && (uint64_t)st.st_size <= x->off + x->got + (DWORD)c.res) {
                    tt::SysvScopedLock l(R.pending_lock);
                    erase_pending_locked(R, x);
                    if ((cancelled = __atomic_load_n(&x->cancelled, __ATOMIC_ACQUIRE))) tt_cancel_finishing(true);
                    cont = false;
                }
            }
            if (cont) {
                x->got += (DWORD)c.res;
                c.res = 0;
                if (short_hook) for (int i = 0; i < 5000 && !__atomic_load_n(&x->cancelled, __ATOMIC_ACQUIRE); i++) usleep(1000);
                submit_res sr;
                {
                    tt::SysvScopedLock l(R.sq_lock);
                    sr = submit_locked(R, x->write ? IORING_OP_WRITE : IORING_OP_READ, x->fd, (uint64_t)(uintptr_t)(x->buf + x->got),
                                       part(x->n - x->got, false), x->off + x->got, x->id, 0, x, &cqe_buf);
                }
                if (sr == SUBMIT_OK) continue;
                {
                    tt::SysvScopedLock l(R.pending_lock);
                    erase_pending_locked(R, x);
                    if ((cancelled = (sr == SUBMIT_CANCELLED || __atomic_load_n(&x->cancelled, __ATOMIC_ACQUIRE)))) tt_cancel_finishing(true);
                }
                if (sr != SUBMIT_CANCELLED && __builtin_expect(tt_debug >= 2, 0))
                    TT_TRACE("uring: short-io continuation submit failed fd=%d -> STATUS_INSUFFICIENT_RESOURCES\n", x->fd);
                stop = cancelled ? ST_CANCELLED : 0xC000009A;   /* STATUS_INSUFFICIENT_RESOURCES */
            }
            /* bytes: what was transferred, also when the request failed or was cancelled part way (as on Windows:
             * the status says it did not complete; bug: a cancel or an error after a part reported success with
             * a short count). Success with fewer bytes only at the end of the file. */
            DWORD status, bytes = x->got + (DWORD)(c.res > 0 ? c.res : 0);
            if (stop) status = stop;
            else if (c.res >= 0) status = (bytes == 0 && x->n && !x->write) ? ST_END_OF_FILE : (x->write && bytes < x->n) ? 0xC000007Fu /* STATUS_DISK_FULL */ : 0;
            else if (c.res == -ECANCELED || c.res == -EINTR) status = ST_CANCELLED;
            else if (tt_errno_to_win(-c.res) == 112 /* ERROR_DISK_FULL */) status = 0xC000007F;   /* STATUS_DISK_FULL (bug: a full quota was a device error) */
            else if (c.res == -EBADF) status = 0xC0000008;    /* STATUS_INVALID_HANDLE */
            else if (c.res == -EFAULT) status = 0xC0000005;   /* STATUS_ACCESS_VIOLATION */
            else status = 0xC0000185;                         /* STATUS_IO_DEVICE_ERROR */
            tt_test_io_pause_if_on(0);
            finish(x, status, bytes);
            if (cancelled) tt_cancel_finishing(false);
            uring_inflight_end(x);
            tt_test_io_pause_if_on(1);
            tt_object_release(x->o);
            op_free(R, x);
        }
    }
    return NULL;
}

/* loop to full n or EOF (MAX_RW_COUNT, FUSE/NFS short reads, signals, TITANIA_TEST_SHORT_READ); an error after some data: -1
 * (bug: that was a short read, which a program takes for the end of the file) */
[[gnu::noinline, gnu::cold]] static int64_t rest_of_read(int fd, char *buf, DWORD n, int64_t r, uint64_t off)
{
    while ((DWORD)r < n) {
        ssize_t k;
        if (rfail_hook) { k = -1; errno = EIO; }
        else do k = pread(fd, buf + (DWORD)r, n - (DWORD)r, (off_t)(off + (uint64_t)r)); while (k < 0 && errno == EINTR);
        if (k < 0 && errno == EFAULT) {
            (void)tt_vm_cow_materialize(buf + (DWORD)r, n - (DWORD)r);   /* PRACE-2 */
            do k = pread(fd, buf + (DWORD)r, n - (DWORD)r, (off_t)(off + (uint64_t)r)); while (k < 0 && errno == EINTR);
        }
        if (k < 0) return -1;
        if (!k) break;
        r += k;
    }
    return r;
}
/* a transfer that failed at once with errno: nothing completes */
[[gnu::noinline, gnu::cold]] static int refused(DWORD *done)
{
    tt_set_last_error(tt_errno_to_win(errno));
    if (done) (void)tt_poke(done, (DWORD)0);
    return 0;
}

/* ReadFile/WriteFile(Ex) with an OVERLAPPED on a seekable file of an overlapped handle.
 * Returns 1 (completed at once: *done set, the OVERLAPPED completed or the APC queued), 0 (failed
 * now, error set), -1 (pending: ERROR_IO_PENDING set), -2 (no io_uring, or a write to the end of the file: use the old path). */
int tt_uring_file_io(HANDLE h, tt_object *o, void *ovp, void *buf, DWORD n, bool write, DWORD *done, completion_t apc)
{
    tt::KeepErrno keep_errno;
    OVERLAPPED_ *ov = (OVERLAPPED_ *)ovp;
    if (!ring_ready(rings[0])) return -2;
    int fd = o->u.file.fd;
    DWORD offs[2] = {};
    if (!tt_peek_copy(offs, &ov->Offset, sizeof offs)) {
        tt_set_last_error(ERROR_NOACCESS);
        if (done) (void)tt_poke(done, (DWORD)0);
        return 0;
    }
    uint64_t off = ((uint64_t)offs[1] << 32) | offs[0];
    /* FILE_WRITE_TO_END_OF_FILE: the caller's atomic RWF_APPEND write, done at once as Windows completes extending
     * writes (bug: pwritev2's -1 wrote at the fd position; then fstat + pwrite lost concurrent records) */
    if (write && off == UINT64_MAX) return -2;
    struct iovec iov = { buf, n };
    int64_t r = -1;   /* 64-bit total: on i386 a LAA transfer past 2 GiB overflows ssize_t */
    errno = EAGAIN;
    bool nowait = !always;   /* r is a RWF_NOWAIT result (may be short before EOF) */
    if (((write && wfail_hook) || (!write && rshort_hook)) && n > 1) iov.iov_len = n / 2;
    uint8_t waits = __atomic_load_n(&o->u.file.waits, __ATOMIC_RELAXED);
    auto fits = [&] { return n && off <= (uint64_t)INT64_MAX - n; };
    if (!always && (waits & tt::SyncIo::NO_NOWAIT)) errno = EOPNOTSUPP;
    /* (the RWF_NOWAIT read of a range that is not there would start reading it, in this thread) */
    else if (!always && !write && n >= LONG_READ && fits() && !in_page_cache(fd, off, n, false)) errno = EAGAIN;
    else if (!always) {
        do r = write ? pwritev2(fd, &iov, 1, (off_t)off, RWF_NOWAIT) : preadv2(fd, &iov, 1, (off_t)off, RWF_NOWAIT);
        while (r < 0 && errno == EINTR);
        if (r < 0 && !write && errno == EFAULT) {
            (void)tt_vm_cow_materialize(buf, iov.iov_len);   /* PRACE-2 */
            do r = preadv2(fd, &iov, 1, (off_t)off, RWF_NOWAIT); while (r < 0 && errno == EINTR);
        }
    }
    /* Writes stay synchronous: into the page cache they take microseconds, while a trip through
     * io_uring's workers (buffered writes that cannot be done without blocking, btrfs often says
     * so) takes tens; the RWF_NOWAIT attempt only saves the second syscall. Reads that would block
     * on the disk go to the ring. */
    if (r < 0 && write && !always && (errno == EAGAIN || errno == EOPNOTSUPP)) { do r = pwrite(fd, buf, iov.iov_len, (off_t)off); while (r < 0 && errno == EINTR); }
    /* a RWF_NOWAIT write that put part of it into the cache: the rest synchronously, as above (bug: the write
     * completed with a short count) */
    while (write && !always && r > 0 && (DWORD)r < n) {
        ssize_t k;
        if (wfail_hook) { k = -1; errno = ENOSPC; }
        else do k = pwrite(fd, (char *)buf + (DWORD)r, n - (DWORD)r, (off_t)(off + (uint64_t)r)); while (k < 0 && errno == EINTR);
        /* failed after a part: the write fails, as on Windows (a full disk: ERROR_DISK_FULL; bug: it succeeded with a
         * short count, which a program takes for the whole write) */
        if (k <= 0) { if (k == 0 || errno == EAGAIN) errno = ENOSPC; r = -1; break; }
        r += k;
    }
    if (r < 0 && !write && !always && errno == EOPNOTSUPP) {   /* no RWF_NOWAIT for reads on this file system */
        nowait = false;
        if (!(waits & tt::SyncIo::NO_NOWAIT)) waits = learn_no_nowait(o, fd);
        if ((waits & FILE_IN_MEMORY) || !fits() || in_page_cache(fd, off, n, true) > 0) {
            do r = pread(fd, buf, iov.iov_len, (off_t)off); while (r < 0 && errno == EINTR);
            if (r < 0 && errno == EFAULT) {
                (void)tt_vm_cow_materialize(buf, iov.iov_len);   /* PRACE-2 */
                do r = pread(fd, buf, iov.iov_len, (off_t)off); while (r < 0 && errno == EINTR);
            }
            if (r > 0 && (DWORD)r < n) r = rest_of_read(fd, (char *)buf, n, r, off);
        } else errno = EAGAIN;   /* would wait for the disk (or cannot tell): async */
    }
    if (r < 0 && errno == EOPNOTSUPP) errno = EAGAIN;
    DWORD got = 0;
    /* RWF_NOWAIT read part of it: the rest from the ring, unless that was the end of the file (check fstat on any
     * short read, not only page-aligned offsets, so unaligned MAX_RW_COUNT/FUSE/hook short reads never truncate). */
    if (r > 0 && !write && (DWORD)r < n && nowait) {
        struct stat st;
        if (fstat(fd, &st) || !S_ISREG(st.st_mode) || (uint64_t)st.st_size > off + (uint64_t)r) { got = (DWORD)r; r = -1; errno = EAGAIN; }
    }
    if (r >= 0) {
        DWORD status = (r == 0 && n && !write) ? ST_END_OF_FILE : 0;
        if (done) (void)tt_poke(done, (DWORD)r);
        op x = { o, ov, h, n, write, apc, tt_current() };
        if (status) {   /* at the end of the file: pending, completing with STATUS_END_OF_FILE (Windows 8+) */
            finish(&x, status, 0);
            tt_set_last_error(997 /* ERROR_IO_PENDING */);
            return -1;
        }
        /* FILE_FLAG_NO_BUFFERING: done from the page cache, but reported pending with its packet, as on Windows
         * (the disk transfer never completes inside the call). Programs count on it: DirectStorage handled a read
         * that returned TRUE at once and then its completion packet again, and freed its request twice */
        extern bool tt_is_nt_req(const void *p);
        /* shortcut: !o->port for Win32 ReadFile keeps existing tests/iocp.c:448,459 passing until updated for Win11 pending ReadFile on IOCP files */
        if (o->u.file.unbuffered || (!write && (tt_is_nt_req(ovp) || !o->port) && (n == 0 || (r > 0 && (DWORD)r < n)))) { if (done) (void)tt_poke(done, (DWORD)0); finish(&x, 0, (DWORD)r); tt_set_last_error(997 /* ERROR_IO_PENDING */); return -1; }
        if (apc) finish(&x, 0, (DWORD)r); else tt_overlapped_complete(o, ov, 0, (DWORD)r, true);
        return 1;
    }
    if (errno != EAGAIN) return refused(done);
    ring *R = my_ring();   /* only now: what the page cache answers needs no ring and thread of its own */
    void *hev = nullptr;
    bool evless = !tt_is_nt_req(ov) && (!tt_peek_ptr(&ov->hEvent, &hev) || !((uintptr_t)hev & ~(uintptr_t)1)) &&
                  !(__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & 2u /* FILE_SKIP_SET_EVENT_ON_HANDLE */);
    tt_nosuspend_enter();   /* guards op alloc, ov->Internal, pin/refs/nt_busy, and listing-before-submit against TerminateThread */
    op *x = op_alloc(*R, o, ov, h, n, write, apc, tt_current());
    if (!x) { tt_nosuspend_leave(); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); if (done) (void)tt_poke(done, (DWORD)0); return 0; }
    if (!tt_poke<true>(&ov->Internal, (ULONG_PTR)ST_PENDING)) {
        op_free(*R, x);
        tt_nosuspend_leave();
        tt_set_last_error(ERROR_NOACCESS);
        if (done) (void)tt_poke(done, (DWORD)0);
        return 0;
    }
    if (apc) tt_thread_pin(tt_current());   /* the APC goes to it later, whenever the request completes */
    x->r = R; x->fd = fd; x->buf = (char *)buf; x->off = off; x->got = got;
    x->issuer_th = tt_current_or_null();
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    if (evless) {
        __atomic_and_fetch(&o->port_flags, (uint8_t)~0x20u, __ATOMIC_RELEASE);
        __atomic_add_fetch(&o->nt_busy, 1u, __ATOMIC_ACQ_REL);
        x->busy = true;
    }
    submit_res sr = SUBMIT_OK;
    bool closed = false;
    {
        tt::SysvScopedLock l(R->pending_lock);
        uring_inflight_begin(x);
        if ((__atomic_load_n(&o->port_flags, __ATOMIC_SEQ_CST) & TT_PORT_IO_CLOSED) ||
            __atomic_load_n(&o->handles, __ATOMIC_ACQUIRE) <= 0) {
            closed = true;
            sr = SUBMIT_CANCELLED;
            tt_cancel_finishing(true);
        } else {
            add_pending_locked(*R, x);
        }
    }
    if (!closed) {
        tt_test_io_pause_if_on(2);
        {
            tt::SysvScopedLock l(R->sq_lock);
            sr = submit_locked(*R, write ? IORING_OP_WRITE : IORING_OP_READ, fd, (uint64_t)(uintptr_t)((char *)buf + got),
                               part(n - got, got == 0), off + got, x->id, 0, x);
        }
        if (sr != SUBMIT_OK) {
            tt::SysvScopedLock l(R->pending_lock);
            erase_pending_locked(*R, x);
            if (sr == SUBMIT_CANCELLED || __atomic_load_n(&x->cancelled, __ATOMIC_ACQUIRE)) {
                sr = SUBMIT_CANCELLED;
                tt_cancel_finishing(true);
            }
        }
    }
    if (sr != SUBMIT_ERR) tt_nosuspend_leave();   /* (else after the request has ended; bug: a thread terminated here left it pending) */
    if (sr == SUBMIT_CANCELLED) {
        finish(x, ST_CANCELLED, x->got);
        uring_inflight_end(x);
        tt_cancel_finishing(false);
        tt_object_release(o); op_free(*R, x);
    } else if (sr == SUBMIT_ERR) {
        if (__builtin_expect(tt_debug >= 2, 0))
            TT_TRACE("uring: rw submit failed fd=%d write=%d -> STATUS_INSUFFICIENT_RESOURCES\n", fd, (int)write);
        (void)tt_poke<true>(&ov->Internal, (ULONG_PTR)0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */);
        tt_ov_wake_if_needed(ov);
        clear_busy(x);
        uring_inflight_end(x);
        tt_object_release(o); op_free(*R, x);
        tt_nosuspend_leave();
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    if (done) (void)tt_poke(done, (DWORD)0);
    tt_set_last_error(997 /* ERROR_IO_PENDING */);
    return -1;
}

/* A request on a non-seekable fd (pipe, device, a listening socket) that is not ready yet: a
 * one-shot IORING_OP_POLL_ADD instead of a thread per operation. When the fd is ready the reaper
 * calls ready(), which transfers (non-blocking) and returns false if another reader got there
 * first; then it polls again. done(ctx) runs after the completion. false: no io_uring. The OVERLAPPED says
 * STATUS_PENDING already. untried: the caller made no attempt, as an older request was waiting (tt_async_behind). Has that one ended
 * by now, the reaper tries first: what is there may wake no poll any more (tt_pipe_has_xpw). */
bool tt_uring_poll(HANDLE h, tt_object *o, void *ovp, int fd, short events, completion_t apc,
                   bool (*ready)(void *, int, DWORD *, DWORD *), void (*done)(void *), void *ctx,
                   uint64_t issuer_override = 0, tt_thread *issuer_th = nullptr, bool untried = false)
{
    tt::KeepErrno keep_errno;
    if (!ring_ready(rings[0])) return false;
    ring *R = rings;
    OVERLAPPED_ *ov = (OVERLAPPED_ *)ovp;
    tt_nosuspend_enter();   /* guards op alloc, o->refs, and listing-before-submit against TerminateThread */
    op *x = op_alloc(*R, o, ov, h, 0, false, apc, tt_current_or_null());
    if (!x) { tt_nosuspend_leave(); return false; }
    x->r = R; x->fd = fd; x->events = events; x->ready = ready; x->done = done; x->ctx = ctx;
    if (issuer_override) x->issuer = issuer_override;
    x->issuer_th = issuer_th ? issuer_th : (issuer_override ? nullptr : tt_current_or_null());
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    submit_res sr = SUBMIT_OK;
    bool closed = false, waits = false;
    {
        tt::SysvScopedLock l(R->pending_lock);
        uring_inflight_begin(x);
        if ((__atomic_load_n(&o->port_flags, __ATOMIC_SEQ_CST) & TT_PORT_IO_CLOSED) ||
            __atomic_load_n(&o->handles, __ATOMIC_ACQUIRE) <= 0) {
            extern bool tt_pipe_is_shared(const tt_object *o);
            __atomic_store_n(&x->cancel_status, (o->type == TT_OBJ_FILE && o->u.file.pipe && !tt_pipe_is_shared(o)) ? ST_PIPE_BROKEN : ST_CANCELLED, __ATOMIC_RELAXED);
            closed = true;
            sr = SUBMIT_CANCELLED;
            tt_cancel_finishing(true);
        } else {
            add_pending_locked(*R, x);
            waits = x->ahead;
        }
    }
    if (!closed && !waits) {   /* (waits: x is the reaper's already) */
        {
            tt::SysvScopedLock l(R->sq_lock);
            sr = untried ? submit_locked(*R, IORING_OP_NOP, -1, 0, 0, 0, x->id, 0, x)
                         : submit_locked(*R, IORING_OP_POLL_ADD, fd, 0, 0, 0, x->id, (unsigned)events, x);
        }
        if (sr != SUBMIT_OK) {
            uint64_t turn = 0;
            {
                tt::SysvScopedLock l(R->pending_lock);
                if (op *t = erase_pending_locked(*R, x)) turn = t->id;
                if (sr == SUBMIT_CANCELLED || __atomic_load_n(&x->cancelled, __ATOMIC_ACQUIRE)) {
                    sr = SUBMIT_CANCELLED;
                    tt_cancel_finishing(true);   /* cancelled during the SQ-full backoff: cancel_wait waits for it */
                }
            }
            if (turn) {   /* the reaper goes on with the one behind it */
                tt::SysvScopedLock l(R->sq_lock);
                submit_locked(*R, IORING_OP_NOP, -1, 0, 0, 0, turn);
            }
        }
    }
    if (sr != SUBMIT_ERR) tt_nosuspend_leave();   /* (else after the request has ended; bug: a thread terminated here left it pending) */
    if (sr == SUBMIT_CANCELLED) {
        finish(x, __atomic_load_n(&x->cancel_status, __ATOMIC_RELAXED), 0);
        if (x->done) x->done(x->ctx);
        uring_inflight_end(x);
        tt_cancel_finishing(false);
        tt_object_release(o); op_free(*R, x);
        return true;
    }
    if (sr == SUBMIT_ERR) {
        if (__builtin_expect(tt_debug >= 2, 0))
            TT_TRACE("uring: poll submit failed fd=%d -> fallback worker\n", fd);
        /* Leave ov untouched at ST_PENDING for the caller's fallback worker (avoids premature completion UAF) */
        uring_inflight_end(x);
        tt_object_release(o); op_free(*R, x);
        tt_nosuspend_leave();
        return false;
    }
    return true;
}

bool tt_uring_queued(const tt_object *o, bool write)
{
    const short events = write ? POLLOUT : POLLIN;
    if (!__atomic_load_n(&polls[obj_bucket(o)].cnt[write], __ATOMIC_SEQ_CST)) return false;
    tt::KeepErrno keep_errno;
    for (int looks = 0;; looks++) {
        {
            tt::SysvScopedLock l(rings[0].pending_lock);
            if (any_pending_locked(rings[0], o, [&](op *x) { return x->o == o && x->ready && x->events == events; })) return true;
            /* taken off the list, but not completed yet: a new one that is done at once would be seen (its packet) before it */
            if (__atomic_load_n(&rings[0].fin_o, __ATOMIC_ACQUIRE) != o || __atomic_load_n(&rings[0].fin_events, __ATOMIC_ACQUIRE) != events) return false;
        }
        if (looks < 64) __builtin_ia32_pause(); else usleep(50);
    }
}
void tt_uring_wait_behind(const tt_object *o, bool write, int cancel_fd, const bool *cancelled)
{
    int spins = 0;
    while (tt_async_behind(o, write)) {
        if (__atomic_load_n(cancelled, __ATOMIC_ACQUIRE)) return;
        if (spins < 32) { __builtin_ia32_pause(); spins++; continue; }
        break;
    }
    if (!tt_async_behind(o, write) || __atomic_load_n(cancelled, __ATOMIC_ACQUIRE)) return;
    tt::KeepErrno keep_errno;
    if (cancel_fd < 0) {
        while (tt_async_behind(o, write) && !__atomic_load_n(cancelled, __ATOMIC_ACQUIRE)) usleep(50);
        return;
    }
    uring_behind_waiter w{ o, write, cancel_fd, nullptr, nullptr };
    {
        tt::SysvScopedLock l(g_behind_lock);
        w.next = g_behind_head;
        if (g_behind_head) g_behind_head->prev = &w;
        g_behind_head = &w;
        __atomic_add_fetch(&g_behind_waiters, 1u, __ATOMIC_SEQ_CST);
    }
    while (tt_async_behind(o, write) && !__atomic_load_n(cancelled, __ATOMIC_ACQUIRE)) {
        struct pollfd cpf = { cancel_fd, POLLIN, 0 };
        int pr = poll(&cpf, 1, -1);
        if (pr > 0 && (cpf.revents & POLLIN)) {
            uint64_t evv = 0;
            for (;;) {
                ssize_t r = read(cancel_fd, &evv, sizeof evv);
                if (r < 0 && errno == EINTR) continue;
                if (r <= 0) break;
            }
        }
    }
    {
        tt::SysvScopedLock l(g_behind_lock);
        if (w.prev) w.prev->next = w.next; else g_behind_head = w.next;
        if (w.next) w.next->prev = w.prev;
        __atomic_sub_fetch(&g_behind_waiters, 1u, __ATOMIC_RELEASE);
    }
}
/* a request of the object is off `pending`, but its ring's thread still uses the object */
bool tt_uring_finishing(const tt_object *o)
{
    if (__atomic_load_n(&rings[0].state, __ATOMIC_ACQUIRE) <= 0) return false;
    for (ring &R : rings) if (__atomic_load_n(&R.fin_o, __ATOMIC_SEQ_CST) == o) return true;
    return false;
}
/* iocp.cpp's cancel_wait: a request of the object (only: issued by that thread) that was cancelled and has not
 * completed yet, or that is completing right now. files: only transfers of files */
bool tt_uring_cancel_busy(tt_object *o, void *ov, tt_thread *only, bool files)
{
    if (__atomic_load_n(&rings[0].state, __ATOMIC_ACQUIRE) <= 0) return false;
    for (ring &R : rings) {
        if (__atomic_load_n(&R.state, __ATOMIC_ACQUIRE) <= 0) continue;
        tt::SysvScopedLock l(R.pending_lock);
        if (any_pending_locked(R, o, [&](op *x) { return (!o || x->o == o) && (!ov || x->ov == ov) && (!only || x->issuer == only->serial) && (!files || !x->ready) && __atomic_load_n(&x->cancelled, __ATOMIC_ACQUIRE); }))
            return true;
        if (tt_object *fo = __atomic_load_n(&R.fin_o, __ATOMIC_SEQ_CST); fo && (!o || fo == o) && (!ov || R.fin_ov == ov) && (!only || R.fin_issuer == only->serial) && (!files || R.fin_file))
            return true;
    }
    return false;
}
/* CancelIo/CancelIoEx: true if a pending request of the object matched (only: issued by that thread). ST_PIPE_BROKEN: not the writes
 * (iocp.cpp's cancel_matching) */
struct cancel_item { uint64_t id; bool waits; };
/* R.sq_lock held on entry and exit: queue up to n cancel/NOP SQEs and submit in a single io_uring_enter. */
static void submit_cancel_batch_locked(ring &R, const cancel_item *items, size_t n)
{
    size_t sent = 0;
    while (sent < n) {
        unsigned tail = *R.sq_tail;
        unsigned head = __atomic_load_n(R.sq_head, __ATOMIC_ACQUIRE);
        unsigned avail = R.sq_entries - (tail - head);
        if (avail == 0) {
            pthread_mutex_unlock(&R.sq_lock);
            submit_backoff_sleep();
            pthread_mutex_lock(&R.sq_lock);
            continue;
        }
        unsigned take = (unsigned)((n - sent) < (size_t)avail ? (n - sent) : (size_t)avail);
        for (unsigned k = 0; k < take; k++) {
            unsigned idx = (tail + k) & R.sq_mask;
            io_uring_sqe *s = &R.sqes[idx];
            memset(s, 0, sizeof *s);
            if (items[sent + k].waits) {
                s->opcode = IORING_OP_NOP;
                s->fd = -1;
                s->user_data = items[sent + k].id;
            } else {
                s->opcode = IORING_OP_ASYNC_CANCEL;
                s->fd = -1;
                s->addr = items[sent + k].id;
            }
            R.sq_array[idx] = idx;
        }
        __atomic_store_n(R.sq_tail, tail + take, __ATOMIC_RELEASE);
        int r = (int)syscall(SYS_io_uring_enter, R.fd, take, 0, 0, NULL, 0);
        unsigned consumed = __atomic_load_n(R.sq_head, __ATOMIC_ACQUIRE) - tail;
        if (r > 0 && (unsigned)r > consumed) consumed = (unsigned)r;
        if (consumed > take) consumed = take;
        if (consumed == take) {
            sent += take;
            continue;
        }
        int err = r < 0 ? errno : EAGAIN;
        for (unsigned k = consumed; k < take; k++) {
            unsigned idx = (tail + k) & R.sq_mask;
            io_uring_sqe *s = &R.sqes[idx];
            memset(s, 0, sizeof *s);
            s->opcode = IORING_OP_NOP;
            s->user_data = 0;
        }
        __atomic_store_n(R.sq_tail, tail + consumed, __ATOMIC_RELEASE);
        sent += consumed;
        if (err == EINTR) continue;
        if (err == EAGAIN || err == EBUSY) {
            pthread_mutex_unlock(&R.sq_lock);
            submit_backoff_sleep();
            pthread_mutex_lock(&R.sq_lock);
            continue;
        }
        break;
    }
}

bool tt_uring_cancel(HANDLE h, tt_object *o, void *ov, tt_thread *only, DWORD status)
{
    (void)h;
    if (__atomic_load_n(&rings[0].state, __ATOMIC_ACQUIRE) <= 0) return false;
    tt::KeepErrno keep_errno;
    constexpr size_t BATCH_MAX = 64;
    cancel_item batch[BATCH_MAX];
    bool any = false;
    for (ring &R : rings) {
        if (__atomic_load_n(&R.state, __ATOMIC_ACQUIRE) <= 0) continue;
        for (;;) {
            size_t n = 0;
            tt::NoSuspend ns;   /* mark x->cancelled and submit NOP/ASYNC_CANCEL atomically w.r.t. TerminateThread */
            {
                tt::SysvScopedLock l(R.pending_lock);
                any_pending_locked(R, o, [&](op *x) {
                    if ((!o || x->o == o) && (!ov || x->ov == ov) && (!only || x->issuer == only->serial) && !__atomic_load_n(&x->cancelled, __ATOMIC_ACQUIRE) &&
                        !(status == ST_PIPE_BROKEN && x->events == POLLOUT)) {
                        __atomic_store_n(&x->cancel_status, status, __ATOMIC_RELAXED);   /* published by the release below */
                        __atomic_store_n(&x->cancelled, true, __ATOMIC_RELEASE);   /* a second CancelIoEx of it finds nothing (ERROR_NOT_FOUND), as on Windows */
                        batch[n++] = { x->id, x->ahead != nullptr };
                        if (n == BATCH_MAX) return true;
                    }
                    return false;
                });
            }
            if (!n) break;
            any = true;
            {
                tt::SysvScopedLock l(R.sq_lock);
                submit_cancel_batch_locked(R, batch, n);
            }
            if (n < BATCH_MAX) break;
        }
    }
    return any;
}

/* test hook (TITANIA_TEST_HOOKS=1): how many requests of the file are under way, and how many a CancelIoEx of it goes through
 * (*visited); -1 without the hook or for a bad handle */
static WINAPI int tt_TitaniaTestFileRequests(HANDLE h, DWORD *visited)
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    if (!visited || !e || e[0] != '1' || !o) return -1;
    int own = 0;
    DWORD all = 0;
    for (ring &R : rings) {
        if (__atomic_load_n(&R.state, __ATOMIC_ACQUIRE) <= 0) continue;
        tt::SysvScopedLock l(R.pending_lock);
        any_pending_locked(R, o.get(), [&](op *x) { all++; own += x->o == o.get(); return false; });
    }
    if (!tt_poke(visited, all)) return -1;
    return own;
}
TT_EXPORTS("kernel32", uring_testhooks, TT_X(TitaniaTestFileRequests))
