/* file_lock.cpp: byte-range locks (LockFile/LockFileEx, NtLockFile), the session hint page (split from file.cpp) */
#include "file_internal.h"
#include "util/nested_suspend.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "nt_io.h"
#include "iocp_post.h"
#include <optional>
#include "nt_hook_call.h"
#include "frame_trace.h"
#include "util/known_wait.h"
#include "util/handle_rights.h"
#include "util/apc_hold.h"
#include "util/keep_errno.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/retire_obj.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include "util/unflocked_mmap.h"
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <limits>
#include <linux/magic.h>
#include <signal.h>
#include <unordered_map>
#include <unordered_set>

/* ---- byte-range locks (LockFile/LockFileEx, NtLockFile) with Windows' rules, kept process-wide per file (device
 * and inode) so they hold across every handle of the process:
 *  - ranges [off, off+len) overlap unless one starts at or after the other's end. A zero-length lock
 *    at X is a real lock: it conflicts with a range that strictly contains X (a < X < b), never with
 *    another zero-length lock or with a range that starts or ends at X (Samba's brl_overlap, verified
 *    against Windows by smbtorture; Wine's server does the same).
 *  - a range may end exactly at 2^64 (LockFile(h, ~0, ~0, 1, 0)); beyond that it is ERROR_INVALID_PARAMETER.
 *  - an exclusive request conflicts with any overlapping lock; a shared one only with another owner's
 *    exclusive lock (a handle may stack a shared lock on its own exclusive one). The owner is the file object
 *    (a handle and its duplicates) with the lock's key (NtLockFile's Key; 0 for LockFile/LockFileEx).
 *  - an unlock must name exactly a range the handle locked with that key (ERROR_NOT_LOCKED), zero-length too.
 *  - the handle needs FILE_READ_DATA or FILE_WRITE_DATA access (ERROR_ACCESS_DENIED).
 * The locks are mandatory for ReadFile/WriteFile, ReadFileEx/WriteFileEx and NtReadFile/NtWriteFile: a transfer
 * whose range [offset, offset + n) overlaps (same rule) a lock it may not enter fails with ERROR_LOCK_VIOLATION
 * (STATUS_FILE_LOCK_CONFLICT) before anything moves; the file pointer stays and an overlapped call completes
 * nothing (no event, packet or routine). A read may not enter another owner's exclusive lock; a write may not
 * enter another owner's exclusive lock nor any shared lock, its own included. A transfer's owner is its handle's
 * file object with the call's key (NtReadFile/NtWriteFile's Key, else 0), as FsRtlFastCheckLockForRead/Write
 * test it. Zero-byte transfers are not checked.
 * Other processes: the process holds Linux open-file-description locks on a private descriptor per file,
 * reopened read-write from the handle's (so a GENERIC_READ handle's exclusive lock is a write lock too),
 * covering the union of the process's locks. A transfer asks the kernel (F_OFD_GETLK through that descriptor, so
 * the process's own locks do not count, else through the handle's) for another process's write lock on its range
 * (a read) or any lock (a write). That syscall is only made while a hint says someone may hold locks on the file:
 * the session's page /dev/shm/titania-<uid>-flocks has 1023 counters by hash of device and inode plus their total
 * (word 0); a process counts each file it holds locks on there, before it takes the kernel lock, while it holds a
 * shared OFD lock on the counter's byte of the page. A process that dies leaves its counts behind: they only cost
 * that syscall, and the slow path clears counters whose byte nobody holds (at most once a second). Without the
 * page (no /dev/shm) only this process's locks are enforced on transfers.
 * What the kernel cannot hold is enforced in this process only:
 *  - zero-length locks (l_len 0 means "to the end of the file");
 *  - locks starting at or above 2^63 (beyond off_t; a lock that starts below and reaches past it is held to
 *    the end of off_t's range and beyond), as Wine's server does;
 *  - exclusive locks on files the process may not open for writing (held as shared: other processes can
 *    still take shared locks there and read the range), and files on file systems without locks (ENOLCK, ...). */
struct kpt {
    uint64_t v;
    bool top;   /* v + 2^64 when top: an end at 2^64 */
    bool operator<(const kpt &o) const { return top != o.top ? o.top : v < o.v; }
    bool operator==(const kpt &o) const { return top == o.top && v == o.v; }
};
static inline kpt kend(uint64_t off, uint64_t len) { return off && len == 0 - off ? kpt{ 0, true } : kpt{ off + len, false }; }
struct tt_flock_rec { tt_object *owner; uint64_t off, len; bool excl; ULONG key; kpt max_end; };   /* off + len may be 2^64 */
/* a thread that waits for another process's lock (fl_wait_other); fd is -1 while it has no descriptor for that */
struct fl_kwait { int fd = -1; pid_t tid = 0; bool excl = false, listed = false, kicked = false; };
namespace { struct lk_wait; }
struct tt_flocks {
    dev_t dev;
    ino_t ino;
    int handles;
    int kfd;
    std::vector<tt_flock_rec> r;
    bool hinted;
    uint32_t wait_gen = 0;   /* per-inode futex word bumped on unlock/release/cancel of this file */
    bool sleepers = false;   /* a thread may sleep in fl_wait/fl_pause on this file (l->mu held): each sets it, a waker clears it
                              * (bug: a count, which a terminated thread left raised: a system call for each later unlock) */
    int refs = 1;            /* atomic lifetime refcount: table entry + active waiters + pending wakes */
    bool dead = false;       /* last handle closed; removed from flocks_files (l->mu held) */
    std::vector<fl_kwait *> kw;   /* the threads in fl_wait_other (l->mu held) */
    lk_wait *async_waiters = nullptr; /* intra-process contended async LockFileEx waiters parked off-thread (l->mu held) */
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;   /* per-file lock guarding r, kfd, hinted, sleepers, dead, kw, async_waiters */
    tt_flocks *next_free = nullptr;   /* deferred retire list for async-signal-safe wait_q cancel */
};   /* one per file */
struct alignas(8) tt_wait_q_hook { void *tag; void *outer; void (*cancel)(void *); void *ctx; };
extern void tt_wait_q_push(tt_wait_q_hook *h, void (*cancel)(void *), void *ctx);   /* iocp.cpp */
extern void tt_wait_q_pop(tt_wait_q_hook *h);
extern void tt_sio_on_unlink(tt_sio_on *s);
namespace {
tt_flocks *g_fl_retire = nullptr;
void fl_reap_retired();
TT_RETIRE_DRAIN_HOOK(g_fl_drain_hook, fl_reap_retired)
void fl_repush_retired(void *p)
{
    auto *list = static_cast<tt_flocks *>(p);
    if (!list) return;
    tt_flocks *tail = list;
    while (tail->next_free) tail = tail->next_free;
    tt_flocks *head = __atomic_load_n(&g_fl_retire, __ATOMIC_RELAXED);
    do { tail->next_free = head; }
    while (!__atomic_compare_exchange_n(&g_fl_retire, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_fl_drain_hook);
}
void fl_reap_retired()
{
    if (__builtin_expect(!__atomic_load_n(&g_fl_retire, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_fl_drain_hook);
        return;
    }
    tt::UnwindUndo repush_u(nullptr, fl_repush_retired, /*at_end=*/true);
    tt_flocks *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_fl_retire, (tt_flocks *)nullptr, __ATOMIC_ACQ_REL);
        repush_u.held(list);
    }
    while (list) {
        tt_flocks *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_free;
            cur->next_free = nullptr;
            repush_u.held(list);
        }
        pthread_mutex_destroy(&cur->mu);
        delete cur;
    }
    repush_u.end();
}
void fl_retire_at_end(void *p)
{
    auto *l = (tt_flocks *)p;
    if (l && __atomic_sub_fetch(&l->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        tt_flocks *head = __atomic_load_n(&g_fl_retire, __ATOMIC_RELAXED);
        do { l->next_free = head; }
        while (!__atomic_compare_exchange_n(&g_fl_retire, &head, l, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_fl_drain_hook);
    }
}
/* how a lock request completes: LockFileEx's OVERLAPPED, or NtLockFile's IO_STATUS_BLOCK, event, APC and context */
struct lk_nt { IO_STATUS_BLOCK_ *io; tt_object *ev; void *apc; void *ctx; };
/* a lock request that waits on an overlapped handle: multiplexed on a pooled native worker */
struct lk_wait { tt_flocks *l; tt_object *o; OVERLAPPED *ov; lk_nt nt; uint64_t off, len; bool excl; ULONG key; uint64_t issuer;
                 tt_object *issuer_obj /* a reference to the issuer's thread object, for the APC */; bool cancelled; bool completing; bool busy;
                 lk_wait *next = nullptr; };
struct sync_lk_wait { tt_flocks *l; tt_object *o; uint64_t issuer; bool cancelled; fl_kwait kw; };
static inline void fl_ref(tt_flocks *l) { if (l) __atomic_add_fetch(&l->refs, 1, __ATOMIC_RELAXED); }
static inline void fl_unref(tt_flocks *l) { if (l && __atomic_sub_fetch(&l->refs, 1, __ATOMIC_ACQ_REL) == 0) { pthread_mutex_destroy(&l->mu); delete l; } }
static inline void fl_clear_busy(tt_object *o, bool &busy)
{
    if (!busy) return;
    busy = false;
    tt_obj_lock(o);
    if (__atomic_sub_fetch(&o->nt_busy, 1u, __ATOMIC_ACQ_REL) == 0) tt_obj_wake_locked(o);
    tt_obj_unlock(o);
}
volatile uint32_t *hint_page;      /* the session's hint page (see above), NULL without one */
int hint_fd = -1;                  /* OFD for this process's F_RDLCK byte holds */
int hint_sweep_fd = -1;            /* separate OFD for F_WRLCK sweeps so intra-process locks conflict */
pthread_once_t hint_once = PTHREAD_ONCE_INIT;
pthread_mutex_t hint_sweep_m = PTHREAD_MUTEX_INITIALIZER;
uint32_t hint_sweep_gen;           /* bumped when hint_sweep releases a byte lock */
struct alignas(64) HintStripe { pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER; };
HintStripe hint_stripes[32];       /* serializes 0<->1 F_RDLCK/F_UNLCK transitions per hint_local[b] bucket */
uint32_t hint_local[1024];         /* this process's locked files per counter (changed under hint_stripes[b&31], read atomically) */
uint64_t hint_cleaned_ms;          /* the last sweep for counters of dead processes */
}
/* Lock hierarchy (strict acyclic order, each mutex is a no-suspend region):
 *   1) flocks_map_m (leaf: flocks_files, o->u.file.locks, l->handles only — never nested with other locks)
 *   2) flocks_wait_m -> l->mu -> hint_stripes[b & 31].mu
 * Waits for another handle of the process to unlock sleep on l->wait_gen with l->mu released. */
static pthread_mutex_t flocks_map_m = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t flocks_wait_m = PTHREAD_MUTEX_INITIALIZER;
static uint32_t flocks_done_gen;                                /* bumped when a lock_waiter finishes completing */
static bool flocks_cancel_sleepers;                             /* a thread may sleep in tt_flocks_cancel() (flocks_wait_m held) */
static pthread_mutex_t fl_pool_m = PTHREAD_MUTEX_INITIALIZER;   /* leaf lock: never nests flocks_wait_m or l->mu */
static pthread_cond_t  fl_pool_cv = PTHREAD_COND_INITIALIZER;
static lk_wait *fl_pool_head = nullptr, *fl_pool_tail = nullptr;
static int fl_pool_total = 0, fl_pool_idle = 0, fl_pool_blocking = 0;
static void fl_pool_kick(void);
static void fl_lock(tt_flocks *l) { pthread_mutex_lock(&l->mu); }
static void fl_unlock(tt_flocks *l) { pthread_mutex_unlock(&l->mu); }
namespace { struct FLock { tt_flocks *l; FLock(tt_flocks *x) : l(x) { fl_lock(l); } ~FLock() { fl_unlock(l); } }; }
static tt_flocks *fl_mark_wake(tt_flocks *l)   /* l->mu held; caller invokes fl_wake_now() after fl_unlock(l) */
{
    if (!l) return nullptr;
    __atomic_add_fetch(&l->wait_gen, 1, __ATOMIC_SEQ_CST);
    lk_wait *aw = l->async_waiters;
    l->async_waiters = nullptr;
    bool had_aw = aw != nullptr;
    if (aw) {
        pthread_mutex_lock(&fl_pool_m);
        while (aw) {
            lk_wait *nx = aw->next;
            aw->next = nullptr;
            if (fl_pool_tail) fl_pool_tail->next = aw;
            else fl_pool_head = aw;
            fl_pool_tail = aw;
            aw = nx;
        }
        pthread_cond_broadcast(&fl_pool_cv);
        pthread_mutex_unlock(&fl_pool_m);
    }
    if (!l->sleepers && !had_aw) return nullptr;
    l->sleepers = false;
    fl_ref(l);
    return l;
}
static void fl_wake_now(tt_flocks *l)    /* outside l->mu */
{
    if (!l) return;
    syscall(SYS_futex, &l->wait_gen, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
    fl_pool_kick();
    fl_unref(l);
}
static bool fl_mark_done(void)   /* flocks_wait_m held; caller invokes fl_wake_done() after unlocking flocks_wait_m if true */
{
    __atomic_add_fetch(&flocks_done_gen, 1, __ATOMIC_SEQ_CST);
    bool any = flocks_cancel_sleepers;
    flocks_cancel_sleepers = false;
    return any;
}
static void fl_wake_done(void)   /* outside flocks_wait_m */
{
    syscall(SYS_futex, &flocks_done_gen, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
}
static void fl_wait(tt_flocks *l)   /* l->mu held (caller holds a ref on l), and held again on return */
{
    uint32_t g = __atomic_load_n(&l->wait_gen, __ATOMIC_SEQ_CST);
    l->sleepers = true;
    fl_unlock(l);
    tt_wait_syscall(SYS_futex, &l->wait_gen, FUTEX_WAIT_PRIVATE, g, NULL, NULL, 0);
    fl_lock(l);
}
static void fl_pause(tt_flocks *l)   /* poll, waking early on cancel/unlock: only where fl_wait_other cannot wait */
{
    uint32_t g = __atomic_load_n(&l->wait_gen, __ATOMIC_SEQ_CST);
    l->sleepers = true;
    fl_unlock(l);
    struct timespec ts = { 0, 5000000 };   /* 5 ms */
    tt_wait_syscall(SYS_futex, &l->wait_gen, FUTEX_WAIT_PRIVATE, g, &ts, NULL, 0);
    fl_lock(l);
}
/* what a kicked waiter's descriptor becomes: a lock on it never waits (all of them share its one description) */
static int fl_dummy(void)
{
    static const int fd = [] { int p[2]; if (pipe2(p, O_CLOEXEC)) return -1; close(p[1]); return p[0]; }();
    return fd;
}
/* flocks_m held: the threads that wait for another process look again. The descriptor changes before the signal, so a
 * thread that is only about to wait does not (and one that sleeps already leaves with EINTR). */
static void fl_kick(tt_flocks *l, bool shared_only = false)
{
    tt::KeepErrno ke;
    const pid_t pid = getpid();
    for (fl_kwait *w : l->kw) {
        if (w->kicked || (shared_only && w->excl)) continue;
        int dr;
        do { dr = dup3(fl_dummy(), w->fd, O_CLOEXEC); } while (dr < 0 && errno == EINTR);
        bool dup_ok = (dr >= 0 || errno == EBADF);
        bool sent = false;
        for (int tries = 0; tries < 8; tries++) {
            if (syscall(SYS_tgkill, pid, w->tid, SIG_IOWAKE) == 0 || errno != EAGAIN) { sent = true; break; }
            syscall(SYS_sched_yield);
        }
        if (dup_ok && sent) w->kicked = true;
    }
}
static void fl_unlist(tt_flocks *l, fl_kwait &w)   /* flocks_m held */
{
    if (!w.listed) return;
    w.listed = false;
    l->kw.erase(std::remove(l->kw.begin(), l->kw.end(), &w), l->kw.end());
}
/* flocks_m held, and held again on return: sleeps while another process holds the range busy. The kernel ends the wait
 * at every unlock, close and end of the holder (killed too), of either bitness, Titania's or not (bug: a look every 5 ms).
 * An exclusive request waits on the file's private description: what it gets there already is the process's lock. A
 * shared one waits on a description of its own, since on the private one it could turn an exclusive lock of this process
 * into a shared one. The caller tries again, then calls fl_wait_end. In a no-suspend region with tt_ns_blocked, so that a
 * thread is stopped or terminated in the wait, but not between the kernel's lock and its record. */
static void fl_close_fd_undo(void *p) { if (p) close((int)(intptr_t)p - 1); }
static void fl_wait_other(tt_flocks *l, tt_object *o, fl_kwait &w, struct flock busy, bool excl, tt::UnwindUndo &fd_undo)
{
    int fd = -1;
    if (fl_dummy() >= 0) {
        if (excl) {
            tt::NoStop ns;
            fd = fcntl(l->kfd, F_DUPFD_CLOEXEC, 3);
            if (fd >= 0) fd_undo.held((void *)(intptr_t)(fd + 1));
        } else {   /* (opened outside l->mu, a no-suspend region) */
            uint32_t g = __atomic_load_n(&l->wait_gen, __ATOMIC_SEQ_CST);
            fl_unlock(l);
            char p[48]; snprintf(p, sizeof p, "/proc/self/fd/%d", o->u.file.fd);
            {
                tt::NoStop ns;
                do fd = open(p, O_RDONLY | O_CLOEXEC | O_NOCTTY); while (fd < 0 && errno == EINTR);
                if (fd >= 0) fd_undo.held((void *)(intptr_t)(fd + 1));
            }
            fl_lock(l);
            if (g != __atomic_load_n(&l->wait_gen, __ATOMIC_SEQ_CST)) {
                if (fd >= 0) { tt::NoStop ns; fd_undo.held(nullptr); close(fd); }
                return;
            }
        }
    }
    if (fd < 0) { fd_undo.held(nullptr); fl_pause(l); return; }
    tt_iowake_prepare();
    pid_t self_tid = 0;
    if (tt_thread_has_teb()) self_tid = __atomic_load_n(&tt_current()->tid, __ATOMIC_RELAXED);
    if (self_tid <= 0) {
        static __thread pid_t tls_tid;
        if (!tls_tid) tls_tid = (pid_t)syscall(SYS_gettid);
        self_tid = tls_tid;
    }
    if (!tt::try_vec_grow(l->kw, l->kw.size() + 1u)) {
        { tt::NoStop ns; fd_undo.held(nullptr); close(fd); }
        fl_pause(l);
        return;
    }
    {
        tt::NoStop ns;
        fd_undo.held(nullptr);
        w = { fd, self_tid, excl, true, false };
        l->kw.push_back(&w);
    }
    tt_nosuspend_enter();
    fl_unlock(l);
    sigset_t m, old;
    sigemptyset(&m); sigaddset(&m, SIG_IOWAKE);
    pthread_sigmask(SIG_UNBLOCK, &m, &old);
    busy.l_type = excl ? F_WRLCK : F_RDLCK; busy.l_whence = SEEK_SET; busy.l_pid = 0;
    int e;
    for (;;) {
        tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
            tt_ns_blocked--; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_nosuspend_leave(); tt_nosuspend_enter();
            continue;
        }
        tt_promote_nested_suspend();
        { tt_known_wait known; e = fcntl(fd, F_OFD_SETLKW, &busy) ? errno : 0; }
        __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (e != EBADF || busy.l_type == F_RDLCK) break;
        busy.l_type = F_RDLCK;   /* a read-only private descriptor (kset) */
    }
    fl_lock(l);
    fl_unlist(l, w);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    tt_nosuspend_leave();
    if (e && e != EINTR && !w.kicked) fl_pause(l);   /* a file system without waits, or the lock table is full */
}
static void fl_wait_hint(tt_flocks *l, uint32_t sg)   /* l->mu held, and held again on return */
{
    fl_unlock(l);
    struct timespec ts = { 0, 100000 };   /* 100 us */
    syscall(SYS_futex, &hint_sweep_gen, FUTEX_WAIT_PRIVATE, sg, &ts, NULL, 0);
    fl_lock(l);
}
struct FlockKey {
    dev_t dev;
    ino_t ino;
    bool operator==(const FlockKey &o) const { return dev == o.dev && ino == o.ino; }
};
struct FlockKeyHash {
    size_t operator()(const FlockKey &k) const
    {
        uint64_t x = (uint64_t)k.dev * 0x9E3779B97F4A7C15ull ^ (uint64_t)k.ino;
        x ^= x >> 29; x *= 0xBF58476D1CE4E5B9ull;
        return (size_t)(x ^ (x >> 32));
    }
};
static std::unordered_map<FlockKey, tt_flocks *, FlockKeyHash> flocks_files;   /* files with a handle that ever locked */
static inline tt_flocks *fl_find_file(dev_t dev, ino_t ino)
{
    auto it = flocks_files.find({ dev, ino });
    return it != flocks_files.end() ? it->second : nullptr;
}
/* l->r is sorted by off ascending with prefix-max max_end = max_{j<=i} kend(r[j]):
 * binary search narrows any overlap check to [lo, hi) in O(log N) + O(overlaps). */
static void fl_overlap_bounds(const std::vector<tt_flock_rec> &v, uint64_t off, uint64_t len, size_t &lo, size_t &hi)
{
    const kpt start = { off, false }, end = kend(off, len);
    lo = (size_t)(std::upper_bound(v.begin(), v.end(), start,
        [](const kpt &s, const tt_flock_rec &r) { return s < r.max_end; }) - v.begin());
    if (!end.top) {
        hi = (size_t)(std::lower_bound(v.begin() + (ptrdiff_t)lo, v.end(), end.v,
            [](const tt_flock_rec &r, uint64_t e) { return r.off < e; }) - v.begin());
    } else {
        hi = v.size();
    }
}
static size_t fl_insert(std::vector<tt_flock_rec> &v, tt_flock_rec rec)
{
    auto it = std::upper_bound(v.begin(), v.end(), rec.off,
        [](uint64_t o, const tt_flock_rec &r) { return o < r.off; });
    size_t pos = (size_t)(it - v.begin());
    kpt prev = pos ? v[pos - 1].max_end : kpt{ 0, false };
    kpt e = kend(rec.off, rec.len);
    rec.max_end = prev < e ? e : prev;
    v.insert(it, rec);
    for (size_t i = pos + 1; i < v.size(); i++) {
        if (!(v[i].max_end < v[i - 1].max_end)) break;
        v[i].max_end = v[i - 1].max_end;
    }
    return pos;
}
static void fl_erase(std::vector<tt_flock_rec> &v, size_t pos)
{
    v.erase(v.begin() + (ptrdiff_t)pos);
    kpt prev = pos ? v[pos - 1].max_end : kpt{ 0, false };
    for (size_t i = pos; i < v.size(); i++) {
        kpt e = kend(v[i].off, v[i].len);
        kpt m = prev < e ? e : prev;
        if (m == v[i].max_end) break;
        v[i].max_end = m;
        prev = m;
    }
}
static void fl_rebuild_max_end(std::vector<tt_flock_rec> &v)
{
    kpt prev = { 0, false };
    for (auto &r : v) {
        kpt e = kend(r.off, r.len);
        if (prev < e) prev = e;
        r.max_end = prev;
    }
}
static std::vector<lk_wait *> flocks_waits;
static std::vector<sync_lk_wait *> flocks_sync_waits;
static int flocks_nwaits;                                       /* waits.size() + sync_waits.size(), read without lock */
static inline void fl_update_nwaits(void)
{
    __atomic_store_n(&flocks_nwaits, (int)(flocks_waits.size() + flocks_sync_waits.size()), __ATOMIC_RELEASE);
}
/* s1 at or after the end of [s2, s2 + len2), without forming s2 + len2 (it may be 2^64) */
static bool lk_after(uint64_t s1, uint64_t s2, uint64_t len2) { return s1 >= s2 && s1 - s2 >= len2; }
static bool lk_overlap(uint64_t s1, uint64_t len1, uint64_t s2, uint64_t len2) { return !lk_after(s1, s2, len2) && !lk_after(s2, s1, len1); }
static bool kernel_range(uint64_t off, uint64_t len, struct flock *fl)
{
    const uint64_t max = (uint64_t)INT64_MAX;              /* the last byte off_t can name */
    if (!len || off > max) return false;
    fl->l_whence = SEEK_SET; fl->l_start = (off_t)off; fl->l_pid = 0;
    fl->l_len = len - 1 > max - off ? 0 /* to the end and beyond */ : (off_t)len;
    return true;
}
/* ---- the hint page */
static uint32_t hint_counter(dev_t dev, ino_t ino)
{
    uint64_t x = (uint64_t)dev * 0x9E3779B97F4A7C15ull ^ (uint64_t)ino;
    x ^= x >> 29; x *= 0xBF58476D1CE4E5B9ull; x ^= x >> 32;
    return 1 + (uint32_t)(x % 1023);
}
/* the lock on n bytes of the hint file from b on, without waiting; false: another process (or separate OFD) holds one there */
static bool hint_byte(int fd, short type, uint32_t b, uint32_t n = 1)
{
    if (fd < 0) return false;
    struct flock fl = {};
    fl.l_type = type; fl.l_whence = SEEK_SET; fl.l_start = b; fl.l_len = n;
    int r;
    do r = fcntl(fd, F_OFD_SETLK, &fl); while (r < 0 && errno == EINTR);
    return !r;
}
/* The pages of a file in memory (tmpfs) that the kernel would put into a huge page (mount option huge=always: st_blksize is the huge
 * page's size), as small ones: a mapping that is smaller than a huge page gets no other. fallocate and write do not know the file will
 * stay small. (Bug: every named event, pipe and process took 2 MB of XDG_RUNTIME_DIR and 0.2 ms.) False: nothing done, or no room;
 * the size may have grown. No step shrinks the file for callers that use one size; one that others grow besides needs their lock. */
static bool fill_small(int fd, const struct stat &st, size_t size)
{
    struct statfs sf;
    if (st.st_blksize <= 4096 || size >= (size_t)st.st_blksize || fstatfs(fd, &sf) || sf.f_type != TMPFS_MAGIC) return false;
    if (st.st_size < (off_t)size) {
        int tr;
        do tr = ftruncate(fd, (off_t)size); while (tr < 0 && errno == EINTR);
        if (tr) return false;
    }
#ifdef __x86_64__
    extern bool tt_anticheat_eos_game(void);
    void *p = tt::mmap_unflocked(fd, size, PROT_READ | PROT_WRITE, 0, tt_anticheat_eos_game());
#else
    void *p = tt::mmap_unflocked(fd, size, PROT_READ | PROT_WRITE, 0, false);
#endif
    if (p == MAP_FAILED) return false;
    madvise(p, size, MADV_NOHUGEPAGE);   /* (kernels before about 6.11 look at this only, not at the size of the mapping) */
    const bool ok = !madvise(p, size, 23 /* MADV_POPULATE_WRITE, Linux 5.14: an error where a touch would be a SIGBUS */);
    munmap(p, size);
    return ok;
}
/* A small file shared by mapping gets its pages here: one left out (a hole, as ftruncate leaves it) is a SIGBUS at the
 * first touch when tmpfs has no room for it. Any error: false, the caller goes on without the file, whose size may be there all the
 * same: who opens one that others make calls this, too, and does not go by the size. (Not cut again here: another process may have
 * filled and mapped it meanwhile. A caller whose lock keeps the others out does that.) */
bool tt_fd_fill(int fd, size_t size)
{
    /* already backed (its first hole at or after size: st_blocks would also count pages past it): no fallocate, which
     * would touch the file's mtime at every start. (SEEK_HOLE moves the offset: put back for a caller that reads.) */
    struct stat st;
    const bool known = !fstat(fd, &st);
    if (known && st.st_size >= (off_t)size) {
        off_t cur = lseek(fd, 0, SEEK_CUR), hole = lseek(fd, 0, SEEK_HOLE);
        if (cur >= 0) lseek(fd, cur, SEEK_SET);
        if (hole >= (off_t)size) return true;
    }
    if (known && fill_small(fd, st, size)) return true;
    int e;
    do e = posix_fallocate(fd, 0, (off_t)size); while (e == EINTR);
    if (e) { errno = e; return false; }
    return true;
}
/* A file of size from grown to to with the tail's space allocated, as Windows extends a section or file mapping: a hole
 * would be a SIGBUS at a write through a view when the disk is full. 0 or an errno (ENOSPC/EFBIG: the disk is full).
 * The free space is checked first, as NTFS does: ext4 grows the file chunk by chunk and fills the disk before its
 * ENOSPC. Linux fallocate, not posix_fallocate: glibc emulates the latter with a pread+pwrite per block (FUSE, NFS);
 * such a file system gets a sparse ftruncate instead, and so does a file marked sparse (FSCTL_SET_SPARSE): NTFS gives
 * it space only where data is written (bug: ENOSPC for a section larger than the free space).
 * No step can shrink the file, which another thread or process may grow at the same time (bug: fstat, then ftruncate cut
 * off what WriteFile had just added). The space is taken past the end first (FALLOC_FL_KEEP_SIZE), the size follows in
 * one step with the last byte's block: a failure leaves the size as it was (blocks past the end may stay allocated). */
int tt_file_grow(int fd, uint64_t from, uint64_t to)
{
    if (to <= from) return 0;
    /* RLIMIT_FSIZE here: with FALLOC_FL_KEEP_SIZE the kernel looks at it only after the space is taken */
    struct rlimit rl;
    if (to > (uint64_t)std::numeric_limits<off_t>::max() || (!getrlimit(RLIMIT_FSIZE, &rl) && rl.rlim_cur != RLIM_INFINITY && to > rl.rlim_cur)) return EFBIG;
    extern DWORD tt_fd_dosattrib(int fd);
    const bool sparse = tt_fd_dosattrib(fd) & 0x200 /* FILE_ATTRIBUTE_SPARSE_FILE */;
    struct statfs sf;
    uint64_t avail;
    /* (f_blocks 0: no limit known, as a tmpfs without size= or a memfd reports) */
    if (!sparse && !fstatfs(fd, &sf) && sf.f_blocks && (sf.f_frsize ? sf.f_frsize : sf.f_bsize) &&
        !__builtin_mul_overflow((uint64_t)sf.f_bavail, (uint64_t)sf.f_bsize, &avail) && avail < to - from)
        return ENOSPC;
    auto alloc = [fd](int mode, uint64_t at, uint64_t n) {
        int r;
        do r = fallocate(fd, mode, (off_t)at, (off_t)n) ? errno : 0; while (r == EINTR);
        return r;
    };
    auto unsupported = [](int r) { return r == EOPNOTSUPP || r == ENOSYS || r == EINVAL; };
    int e = 0;
    if (!sparse) {
        e = alloc(FALLOC_FL_KEEP_SIZE, from, to - from);
        if (unsupported(e)) e = alloc(0, from, to - from);   /* (NFS 4.2 has only this one) */
    }
    if (!e) e = alloc(0, to - 1, 1);
    if (!unsupported(e)) return e;
    /* shortcut: without fallocate a zero is written as the last byte; one another program wrote at just that place since
     * the fstat is lost. No call of such a file system grows a file without this or the risk of shrinking it. */
    struct stat st;
    if (fstat(fd, &st)) return errno;
    if (st.st_size >= (off_t)to) return 0;
    const char zero = 0;
    ssize_t w;
    do w = pwrite(fd, &zero, 1, (off_t)(to - 1)); while (w < 0 && errno == EINTR);
    return w == 1 ? 0 : w ? errno : EIO;
}
/* a session page in /dev/shm (also user32's input word): ours only (no link, our uid, no group or other bits) and
 * at least one page long, else NULL: another user's file could otherwise be zeroed (no cross-process
 * enforcement), kept raised, or truncated under us (SIGBUS) */
void *tt_session_page(const char *name, int *fd_out)
{
    int fd = shm_open(name, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return nullptr;
    struct stat st;
    void *p = MAP_FAILED;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == getuid() && !(st.st_mode & 077) &&
        tt_fd_fill(fd, 4096) && !fstat(fd, &st) && st.st_size >= 4096) {
        /* Map an un-flocked OFD so vma->vm_file never pins hint_fd's F_OFD_SETLK past exit_files(),
         * then pre-fault without FOLL_WRITE so fallocated pages become uptodate without touching mtime. */
#ifdef __x86_64__
        extern bool tt_anticheat_eos_game(void);
        p = tt::mmap_unflocked(fd, 4096, PROT_READ | PROT_WRITE, 0, tt_anticheat_eos_game());
#else
        p = tt::mmap_unflocked(fd, 4096, PROT_READ | PROT_WRITE, 0, false);
#endif
        if (p != MAP_FAILED) madvise(p, 4096, 22 /* MADV_POPULATE_READ */);
    }
    if (p == MAP_FAILED) { close(fd); return nullptr; }
    if (fd_out) *fd_out = fd; else close(fd);
    return p;
}
static void hint_init_once(void)   /* called outside flocks_m via pthread_once */
{
    char name[64]; snprintf(name, sizeof name, "/titania-%u-flocks", (unsigned)getuid());
    int fd = -1;
    void *p = tt_session_page(name, &fd);
    if (!p) {
        __atomic_store_n(&flocks_any, &flocks_zero, __ATOMIC_RELEASE);   /* this process's locks only */
        return;
    }
    hint_fd = fd;
    char pfd[48]; snprintf(pfd, sizeof pfd, "/proc/self/fd/%d", fd);
    do hint_sweep_fd = open(pfd, O_RDWR | O_CLOEXEC); while (hint_sweep_fd < 0 && errno == EINTR);
    __atomic_store_n(&hint_page, (volatile uint32_t *)p, __ATOMIC_RELEASE);
    __atomic_store_n(&flocks_any, (const volatile uint32_t *)p, __ATOMIC_RELEASE);
}
static void hint_ensure_init(void) { pthread_once(&hint_once, hint_init_once); }
/* l->mu held: the file acquires its hint count (before its first kernel lock). If a sweeper holds the
 * counter's byte exclusively, returns false without mutating state so the caller drops l->mu and retries
 * (capped at 500 tries = 50 ms so a stopped sweeper cannot wedge lockers; see comment on hint_sweep). */
static bool hint_set_on(tt_flocks *l, int *retries, uint32_t *sweep_gen_out)
{
    if (l->hinted) return true;
    uint32_t b = hint_counter(l->dev, l->ino);
    tt::SysvScopedLock hl(hint_stripes[b & 31].mu);
    volatile uint32_t *page = __atomic_load_n(&hint_page, __ATOMIC_ACQUIRE);
    if (page && !__atomic_load_n(&hint_local[b], __ATOMIC_RELAXED)) {
        uint32_t sg = __atomic_load_n(&hint_sweep_gen, __ATOMIC_SEQ_CST);
        if (!hint_byte(hint_fd, F_RDLCK, b) && (errno == EAGAIN || errno == EACCES) && *retries < 500) {
            (*retries)++;
            *sweep_gen_out = sg;
            return false;
        }
    }
    l->hinted = true;
    __atomic_add_fetch(&flocks_locked_files, 1, __ATOMIC_SEQ_CST);
    __atomic_add_fetch(&hint_local[b], 1, __ATOMIC_SEQ_CST);
    if (page) {
        __atomic_add_fetch(&page[0], 1, __ATOMIC_SEQ_CST);
        __atomic_add_fetch(&page[b], 1, __ATOMIC_SEQ_CST);
    }
    return true;
}
/* l->mu held: the file drops its hint count (no lock records left). Counter goes down before total, and
 * both go down before F_UNLCK releases this process's byte hold. */
static void hint_set_off(tt_flocks *l)
{
    if (!l->hinted) return;
    uint32_t b = hint_counter(l->dev, l->ino);
    tt::SysvScopedLock hl(hint_stripes[b & 31].mu);
    l->hinted = false;
    __atomic_sub_fetch(&flocks_locked_files, 1, __ATOMIC_SEQ_CST);
    volatile uint32_t *page = __atomic_load_n(&hint_page, __ATOMIC_ACQUIRE);
    if (page) {
        __atomic_sub_fetch(&page[b], 1, __ATOMIC_SEQ_CST);
        __atomic_sub_fetch(&page[0], 1, __ATOMIC_SEQ_CST);
    }
    uint32_t left = __atomic_sub_fetch(&hint_local[b], 1, __ATOMIC_SEQ_CST);
    if (page && !left) hint_byte(hint_fd, F_UNLCK, b);
}
static void hint_sweep_wake(void)
{
    __atomic_add_fetch(&hint_sweep_gen, 1, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, &hint_sweep_gen, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
}
/* outside flocks_m: clear the counts of processes that died holding locks. Uses hint_sweep_fd (a separate OFD
 * from hint_fd) so this process's own F_RDLCK byte holds conflict with F_WRLCK just like another process's,
 * allowing the sweep to run completely outside flocks_m (and outside tt_nosuspend). */
static void hint_sweep(void)
{
    volatile uint32_t *page = __atomic_load_n(&hint_page, __ATOMIC_ACQUIRE);
    if (!page || hint_sweep_fd < 0 || !__atomic_load_n(&page[0], __ATOMIC_ACQUIRE)) return;
    uint64_t now = tt_tick_ms();
    if (now - __atomic_load_n(&hint_cleaned_ms, __ATOMIC_RELAXED) < 1000) return;
    if (pthread_mutex_trylock(&hint_sweep_m)) return;
    now = tt_tick_ms();
    if (now - __atomic_load_n(&hint_cleaned_ms, __ATOMIC_RELAXED) < 1000) {
        pthread_mutex_unlock(&hint_sweep_m);
        return;
    }
    __atomic_store_n(&hint_cleaned_ms, now, __ATOMIC_RELAXED);
    bool idle = true;
    for (uint32_t b = 1; b < 1024; b++) {
        uint32_t v = __atomic_load_n(&page[b], __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&hint_local[b], __ATOMIC_RELAXED)) { idle = false; continue; }
        if (!v) continue;
        if (!hint_byte(hint_sweep_fd, F_WRLCK, b)) { idle = false; continue; }   /* a live holder (or another sweeper) */
        v = __atomic_exchange_n(&page[b], 0, __ATOMIC_SEQ_CST);
        __atomic_sub_fetch(&page[0], v, __ATOMIC_SEQ_CST);
        hint_byte(hint_sweep_fd, F_UNLCK, b);
        hint_sweep_wake();
    }
    uint32_t t = __atomic_load_n(&page[0], __ATOMIC_SEQ_CST);
    if (idle && t) {
        bool any = false;
        for (uint32_t b = 1; b < 1024 && !any; b++) if (__atomic_load_n(&page[b], __ATOMIC_SEQ_CST)) any = true;
        if (!any && hint_byte(hint_sweep_fd, F_WRLCK, 1, 1023)) {
            bool none = true;
            for (uint32_t b = 1; b < 1024 && none; b++) if (__atomic_load_n(&page[b], __ATOMIC_SEQ_CST)) none = false;
            if (none) __atomic_store_n(&page[0], 0, __ATOMIC_SEQ_CST);
            hint_byte(hint_sweep_fd, F_UNLCK, 1, 1023);
            hint_sweep_wake();
        }
    }
    pthread_mutex_unlock(&hint_sweep_m);
}
/* without flocks_m: the sweep, when one is due. Every transfer on a file without locks comes through here while
 * any lock exists in the session: the clock is looked at on every 64th call of a thread only. */
static void hint_sweep_due(void)
{
    static __thread uint8_t calls;
    if (++calls & 63) return;
    hint_sweep();
}
/* the slow path of io_locked: some process holds locks somewhere. true: the transfer may not run. A file whose
 * counter (cached in the object) is 0 on the hint page and in this process has no locks anywhere: no syscall and no
 * mutex for it (bug: every transfer of every process paid fstat, lseek and the process-wide mutex then). */
__attribute__((noinline)) bool tt_file::io_lock_conflict(tt_object *o, int fd, const OVERLAPPED *ov, bool seek, DWORD n, bool write, ULONG key)
{
    if (__atomic_load_n(&flocks_any, __ATOMIC_ACQUIRE) == &flocks_one) hint_ensure_init();
    uint16_t idx = __atomic_load_n(&o->u.file.lk_hint, __ATOMIC_RELAXED);
    struct stat st;
    bool have_st = false;
    if (!idx) {
        if (fstat(fd, &st)) return false;
        have_st = true;
        idx = S_ISREG(st.st_mode) ? (uint16_t)hint_counter(st.st_dev, st.st_ino) : 0xFFFF;   /* 0xFFFF: no locks possible */
        __atomic_store_n(&o->u.file.lk_hint, idx, __ATOMIC_RELAXED);
    }
    volatile uint32_t *page = __atomic_load_n(&hint_page, __ATOMIC_ACQUIRE);
    bool others = idx != 0xFFFF && page && __atomic_load_n(&page[idx], __ATOMIC_SEQ_CST);
    if (idx == 0xFFFF || (!others && !__atomic_load_n(&hint_local[idx], __ATOMIC_SEQ_CST))) { hint_sweep_due(); return false; }
    off_t p = 0;
    bool at_end = write && (o->u.file.append || (seek && (ov->Offset & ov->OffsetHigh) == ~0u /* FILE_WRITE_TO_END_OF_FILE */));
    if ((!have_st && fstat(fd, &st)) || (!seek && !at_end && (p = lseek(fd, 0, SEEK_CUR)) < 0)) return false;
    uint64_t off;
    if (at_end) off = (uint64_t)st.st_size;   /* appends at the end */
    else if (seek) off = (uint64_t)ov->OffsetHigh << 32 | ov->Offset;
    else off = (uint64_t)p;
    uint64_t len = off && n > 0 - off ? 0 - off : n;
    tt_flocks *l = nullptr;
    {
        tt::SysvScopedLock mg(flocks_map_m);
        l = o->u.file.locks;
        if (!l) l = fl_find_file(st.st_dev, st.st_ino);
        if (l) fl_ref(l);
    }
    struct FlRef { tt_flocks *p; ~FlRef() { fl_unref(p); } } l_guard{ l };
    if (l) {
        FLock g(l);
        size_t lo, hi;
        fl_overlap_bounds(l->r, off, len, lo, hi);
        for (size_t i = lo; i < hi; i++) {
            const tt_flock_rec &r = l->r[i];
            if (!lk_overlap(off, len, r.off, r.len)) continue;
            bool own = r.owner == o && r.key == key;
            if (write ? !r.excl || !own : r.excl && !own) return true;
        }
        struct flock fl;
        if (others && kernel_range(off, len, &fl)) {
            fl.l_type = write ? F_WRLCK : F_RDLCK;
            int r, kfd = l->kfd >= 0 ? l->kfd : fd;
            do r = fcntl(kfd, F_OFD_GETLK, &fl); while (r < 0 && errno == EINTR);
            if (!r && fl.l_type != F_UNLCK) return true;
        }
    } else if (others) {
        struct flock fl;
        if (kernel_range(off, len, &fl)) {
            fl.l_type = write ? F_WRLCK : F_RDLCK;
            int r;
            do r = fcntl(fd, F_OFD_GETLK, &fl); while (r < 0 && errno == EINTR);
            if (!r && fl.l_type != F_UNLCK) return true;
        }
    }
    hint_sweep();
    return false;
}
/* flocks_m held: 0, or EAGAIN when another process holds a conflicting lock */
static int kset(tt_flocks *l, uint64_t off, uint64_t len, short type)
{
    struct flock fl;
    if (l->kfd < 0 || !kernel_range(off, len, &fl)) return 0;
    fl.l_type = type;
    for (;;) {
        if (!fcntl(l->kfd, F_OFD_SETLK, &fl)) return 0;
        if (errno == EINTR) continue;
        if (errno == EBADF && fl.l_type == F_WRLCK) { fl.l_type = F_RDLCK; continue; }   /* read-only private descriptor */
        if (errno == EAGAIN || errno == EACCES) return EAGAIN;
        /* no locks on this file system: this process only. ENOLCK is the system's lock table being full: an
         * unlock or a downgrade that fails that way leaves a kernel lock without a record until the handle closes */
        if (errno == ENOLCK) TT_TRACE("byte-range lock: fcntl(F_OFD_SETLK, type %d) failed: no lock records left (ENOLCK)\n", (int)type);
        return 0;
    }
}
/* flocks_m held: the kernel's locks over [off, off + len) set to what the process's records say, piece by piece:
 * exclusive where an exclusive record covers, shared where only shared ones do, none elsewhere. Each piece changes
 * with one F_OFD_SETLK, a conversion the kernel makes atomically, so a range never passes through "unlocked" for
 * another process to take (bug: an unlock dropped the whole range and re-applied the remaining records; a shared
 * lock over the process's own exclusive one downgraded it for a moment). EAGAIN when another process holds a
 * conflicting lock on a piece that had to go up. */
static int kapply(tt_flocks *l, uint64_t off, uint64_t len, struct flock *busy = nullptr /* such a piece */)
{
    if (l->kfd < 0 || !len) return 0;
    const kpt start = { off, false }, end = kend(off, len);
    struct kev { kpt p; int32_t d_excl, d_sh; };
    kev sbo[16];
    size_t n_sbo = 0;
    std::vector<kev> heap_evs;
    bool ev_oom = false;
    auto push_ev = [&](const kev &e) {
        if (ev_oom) return;
        if (heap_evs.empty() && n_sbo < 16) { sbo[n_sbo++] = e; return; }
        if (heap_evs.empty()) {
            if (!tt::try_vec_grow(heap_evs, 32)) { ev_oom = true; return; }
            heap_evs.assign(sbo, sbo + n_sbo);
        }
        if (!tt::try_vec_grow(heap_evs, heap_evs.size() + 1u)) { ev_oom = true; return; }
        heap_evs.push_back(e);
    };
    size_t lo, hi;
    fl_overlap_bounds(l->r, off, len, lo, hi);
    int64_t excl_cnt = 0, sh_cnt = 0;
    for (size_t i = lo; i < hi; i++) {
        const tt_flock_rec &r = l->r[i];
        if (!r.len || !lk_overlap(off, len, r.off, r.len)) continue;
        kpt a = { r.off, false }, b = kend(r.off, r.len);
        int32_t de = r.excl ? 1 : 0, ds = r.excl ? 0 : 1;
        if (start < a) push_ev({ a, de, ds });
        else { excl_cnt += de; sh_cnt += ds; }
        if (b < end) push_ev({ b, -de, -ds });
    }
    if (ev_oom) return ENOMEM;
    kev *evs = heap_evs.empty() ? sbo : heap_evs.data();
    size_t nevs = heap_evs.empty() ? n_sbo : heap_evs.size();
    if (nevs > 1) std::sort(evs, evs + nevs, [](const kev &x, const kev &y) { return x.p < y.p; });
    int res = 0;
    auto set = [&](uint64_t at, uint64_t n, short type) {
        if (!kset(l, at, n, type)) return;
        res = EAGAIN;
        if (busy) kernel_range(at, n, busy);
    };
    uint64_t run = off;
    short run_type = excl_cnt > 0 ? F_WRLCK : (sh_cnt > 0 ? F_RDLCK : F_UNLCK);
    for (size_t i = 0; i < nevs; ) {
        kpt p = evs[i].p;
        while (i < nevs && evs[i].p == p) {
            excl_cnt += evs[i].d_excl;
            sh_cnt += evs[i].d_sh;
            i++;
        }
        short t = excl_cnt > 0 ? F_WRLCK : (sh_cnt > 0 ? F_RDLCK : F_UNLCK);
        if (t != run_type) {
            set(run, p.v - run, run_type);
            run = p.v;
            run_type = t;
        }
    }
    /* end.v - run wraps to 2^64 - run when end.top is true */
    set(run, end.v - run, run_type);
    return res;
}
/* flocks_m held: 0 granted, 1 held by a handle of this process, 2 held by another process (busy: a piece of it), 3 hint byte busy, 4 OOM */
static int try_lock(tt_flocks *l, tt_object *o, uint64_t off, uint64_t len, bool excl, ULONG key, int *hint_retries, uint32_t *sweep_gen, struct flock *busy)
{
    size_t lo, hi;
    fl_overlap_bounds(l->r, off, len, lo, hi);
    for (size_t i = lo; i < hi; i++) {
        const tt_flock_rec &r = l->r[i];
        if (lk_overlap(off, len, r.off, r.len) && (excl || (r.excl && (r.owner != o || r.key != key)))) return 1;
    }
    if (!tt::try_vec_grow(l->r, l->r.size() + 1u)) return 4;
    if (!hint_set_on(l, hint_retries, sweep_gen)) return 3;   /* sweeper holds counter byte: caller drops lock and retries */
    size_t pos = fl_insert(l->r, { o, off, len, excl, key, { 0, false } });
    int kr = kapply(l, off, len, busy);
    if (kr) {                                                /* another process or OOM: back to what the others say */
        fl_erase(l->r, pos);
        if (kr == ENOMEM) {
            if (l->r.empty()) hint_set_off(l);
            return 4;
        }
        kapply(l, off, len);
        if (l->r.empty()) hint_set_off(l);
        return 2;
    }
    /* a shared request of this handle waits for less now: also one that opens its descriptor just now and is not in kw yet
     * (bug: it slept on this very lock until the program gave it up) */
    if (excl) { __atomic_add_fetch(&l->wait_gen, 1, __ATOMIC_SEQ_CST); fl_kick(l, true); }
    return 0;
}
/* flocks_m held: after fl_wait_other and the try_lock that followed it (its result, 1 when there was none): what the wait
 * got from the kernel and nobody recorded goes back */
static void fl_wait_end(tt_flocks *l, fl_kwait &w, uint64_t off, uint64_t len, int r)
{
    if (w.fd < 0) return;
    if (w.excl && (r == 1 || r == 3 || r == 4) && !l->dead) kapply(l, off, len);   /* (dead: with the last descriptor, here) */
    if (!w.excl) {   /* unlocked, not only closed: a child before its exec has the description too */
        struct flock fl = {};
        fl.l_type = F_UNLCK; fl.l_whence = SEEK_SET;
        while (fcntl(w.fd, F_OFD_SETLK, &fl) < 0 && errno == EINTR) {}
    }
    close(w.fd);
    w.fd = -1;
}
/* the handle is done with locking (its object goes away): its records go, waiters retry */
void tt_flocks_release(tt_object *o)
{
    tt_flocks *l = nullptr;
    {
        tt::SysvScopedLock mg(flocks_map_m);
        l = o->u.file.locks;
        if (!l) return;
        __atomic_store_n(&o->u.file.locks, (tt_flocks *)nullptr, __ATOMIC_RELEASE);
        fl_ref(l);   /* keep l in flocks_files until o's kernel OFD locks are unlocked below */
    }
    tt_flocks *wake = nullptr, *wake2 = nullptr, *drop = nullptr;
    {
        FLock g(l);
        size_t n_gone = 0;
        for (const tt_flock_rec &r : l->r) if (r.owner == o) n_gone++;
        tt_flock_rec gone_sbo[32];
        std::vector<tt_flock_rec> gone_heap;
        tt_flock_rec *gone_ptr = nullptr;
        size_t gone_cnt = 0;
        bool gone_oom = false;
        if (n_gone > 0) {
            if (n_gone <= 32) {
                gone_ptr = gone_sbo;
            } else if (tt::try_vec_grow(gone_heap, n_gone)) {
                gone_heap.resize(n_gone);
                gone_ptr = gone_heap.data();
            } else {
                gone_oom = true;
            }
        }
        uint64_t oom_min = UINT64_MAX;
        kpt oom_max = { 0, false };
        bool oom_any_len = false;
        size_t keep = 0;
        for (size_t i = 0; i < l->r.size(); i++) {
            const tt_flock_rec &r = l->r[i];
            if (r.owner == o) {
                if (gone_ptr) {
                    gone_ptr[gone_cnt++] = r;
                } else if (r.len) {
                    if (!oom_any_len || r.off < oom_min) oom_min = r.off;
                    kpt e = kend(r.off, r.len);
                    if (!oom_any_len || oom_max < e) oom_max = e;
                    oom_any_len = true;
                }
            } else {
                if (keep != i) l->r[keep] = r;
                keep++;
            }
        }
        l->r.resize(keep);
        if (n_gone && !l->r.empty()) fl_rebuild_max_end(l->r);
        if (l->r.empty()) {
            if (n_gone && l->kfd >= 0) kset(l, 0, UINT64_MAX, F_UNLCK);
            hint_set_off(l);
        } else if (gone_oom) {
            if (oom_any_len) {
                if (oom_min == 0 && oom_max.top) {
                    kapply(l, 0, UINT64_MAX);
                    kapply(l, UINT64_MAX, 1);
                } else {
                    kapply(l, oom_min, oom_max.v - oom_min);
                }
            }
        } else {
            /* gone is sorted by off: coalesce contiguous/overlapping ranges (never across gaps) */
            for (size_t i = 0; i < gone_cnt; ) {
                if (!gone_ptr[i].len) { i++; continue; }
                uint64_t coff = gone_ptr[i].off;
                kpt cend = kend(coff, gone_ptr[i].len);
                i++;
                while (i < gone_cnt) {
                    if (!gone_ptr[i].len) { i++; continue; }
                    kpt ns = { gone_ptr[i].off, false };
                    kpt ne = kend(gone_ptr[i].off, gone_ptr[i].len);
                    /* Never form [0, 2^64): its length 2^64 wraps to 0 in uint64_t */
                    if (cend < ns || (coff == 0 && ne.top)) break;
                    if (cend < ne) cend = ne;
                    i++;
                }
                kapply(l, coff, cend.v - coff);
            }
        }
        wake = fl_mark_wake(l);
        fl_kick(l);
    }
    bool last = false;
    {
        tt::SysvScopedLock mg(flocks_map_m);
        if (!--l->handles) {
            flocks_files.erase({ l->dev, l->ino });
            last = true;
        }
    }
    if (last) {
        FLock g(l);
        /* unlocked above before erasing from flocks_files; now close the private OFD and mark dead */
        if (l->kfd >= 0) { close(l->kfd); l->kfd = -1; }
        hint_set_off(l);
        l->dead = true;
        fl_kick(l);
        wake2 = fl_mark_wake(l);
        drop = l;
    }
    fl_wake_now(wake);
    fl_wake_now(wake2);
    fl_unref(drop);
    fl_unref(l);
}
/* O(1)-amortized deduplicated wake set (inline first slot avoids allocation for 0–1 files). */
namespace {
struct FlWakeSet {
    tt_flocks *first = nullptr;
    std::unordered_set<tt_flocks *> more;
    void add(tt_flocks *l)   /* l->mu held */
    {
        if (!l) return;
        fl_kick(l);
        tt_flocks *w = fl_mark_wake(l);
        if (!w) return;
        if (!first) { first = w; return; }
        if (w == first || !more.insert(w).second) fl_unref(w);
    }
    bool empty() const { return !first; }
    void wake_all()   /* outside flocks_wait_m and l->mu */
    {
        if (first) { fl_wake_now(first); first = nullptr; }
        for (tt_flocks *l : more) fl_wake_now(l);
        more.clear();
    }
};
}
/* CancelIo(Ex), the last CloseHandle (iocp.cpp): end matching waiting lock requests; ov is the
 * OVERLAPPED or NtLockFile's IO_STATUS_BLOCK */
bool tt_flocks_cancel(tt_object *o, void *ov, tt_thread *only)
{
    /* every CloseHandle comes here; a file with lock state may be about to list a wait (bug: missed, it got the lock later) */
    if (!__atomic_load_n(&flocks_nwaits, __ATOMIC_ACQUIRE) && !(o && __atomic_load_n(&o->u.file.locks, __ATOMIC_ACQUIRE))) return false;
    uint64_t only_serial = only ? only->serial : 0;
    auto matches = [&](const lk_wait *w) {
        return (!o || w->o == o) && (!ov || (w->ov ? (void *)w->ov : (void *)w->nt.io) == ov) && (!only || w->issuer == only_serial);
    };
    bool any = false;
    FlWakeSet to_wake;
    pthread_mutex_lock(&flocks_wait_m);
    for (lk_wait *w : flocks_waits) {
        if (!matches(w)) continue;
        FLock g(w->l);
        if (!w->cancelled && !w->completing) {
            __atomic_store_n(&w->cancelled, true, __ATOMIC_RELEASE);
            any = true;
            to_wake.add(w->l);
        }
    }
    if (!ov) {
        for (sync_lk_wait *sw : flocks_sync_waits) {
            if ((o && sw->o != o) || (only && sw->issuer != only_serial)) continue;
            FLock g(sw->l);
            if (!sw->cancelled) {
                __atomic_store_n(&sw->cancelled, true, __ATOMIC_RELEASE);
                any = true;
                to_wake.add(sw->l);
            }
        }
    }
    if (!to_wake.empty()) {
        pthread_mutex_unlock(&flocks_wait_m);
        to_wake.wake_all();
        pthread_mutex_lock(&flocks_wait_m);
    }
    auto has_inflight = [&]() {
        for (lk_wait *w : flocks_waits)
            if (matches(w) && (__atomic_load_n(&w->cancelled, __ATOMIC_ACQUIRE) || __atomic_load_n(&w->completing, __ATOMIC_ACQUIRE)))
                return true;
        return false;
    };
    while (has_inflight()) {
        uint32_t g = __atomic_load_n(&flocks_done_gen, __ATOMIC_SEQ_CST);
        flocks_cancel_sleepers = true;
        pthread_mutex_unlock(&flocks_wait_m);
        syscall(SYS_futex, &flocks_done_gen, FUTEX_WAIT_PRIVATE, g, NULL, NULL, 0);
        pthread_mutex_lock(&flocks_wait_m);
    }
    pthread_mutex_unlock(&flocks_wait_m);
    return any;
}
bool tt_flocks_cancel_sync(uint64_t serial)
{
    if (!serial || !__atomic_load_n(&flocks_nwaits, __ATOMIC_ACQUIRE)) return false;
    bool any = false;
    FlWakeSet to_wake;
    pthread_mutex_lock(&flocks_wait_m);
    for (sync_lk_wait *sw : flocks_sync_waits) {
        if (sw->issuer != serial) continue;
        FLock g(sw->l);
        if (!sw->cancelled) {
            __atomic_store_n(&sw->cancelled, true, __ATOMIC_RELEASE);
            any = true;
            to_wake.add(sw->l);
        }
    }
    pthread_mutex_unlock(&flocks_wait_m);
    to_wake.wake_all();
    return any;
}
void tt_flocks_thread_gone(tt_thread *t)
{
    if (__atomic_load_n(&g_fl_retire, __ATOMIC_ACQUIRE)) fl_reap_retired();
    if (!t || !t->serial || !__atomic_load_n(&flocks_nwaits, __ATOMIC_ACQUIRE)) return;
    uint64_t serial = t->serial;
    for (;;) {
        tt_flocks *batch[32];
        size_t bn = 0;
        bool more = false;
        {
            tt::SysvScopedLock wg(flocks_wait_m);
            bool removed = false;
            size_t w = 0;
            for (size_t i = 0; i < flocks_sync_waits.size(); i++) {
                sync_lk_wait *sw = flocks_sync_waits[i];   /* (its stack is still there) */
                if (sw->issuer == serial) {
                    if (bn < 32) {
                        {
                            FLock g(sw->l);
                            fl_unlist(sw->l, sw->kw);
                            if (sw->kw.fd >= 0) { close(sw->kw.fd); sw->kw.fd = -1; }
                        }
                        batch[bn++] = sw->l;   /* (lock_range's FlRef) */
                        removed = true;
                        continue;
                    }
                    more = true;
                }
                flocks_sync_waits[w++] = sw;
            }
            flocks_sync_waits.resize(w);
            if (removed) fl_update_nwaits();
        }
        for (size_t i = 0; i < bn; i++) fl_unref(batch[i]);
        if (!more) break;
    }
    tt_flocks_cancel(nullptr, nullptr, t);
}
/* NtLockFile's completion: the IO_STATUS_BLOCK, the event, then the APC (to the issuing thread) or, without one, a
 * packet with the APC context to the handle's completion port */
struct nt_apc { void (WINAPI *fn)(void *, IO_STATUS_BLOCK_ *, ULONG); void *ctx; IO_STATUS_BLOCK_ *io; };
static WINAPI void nt_apc_thunk(ULONG_PTR p) { nt_apc a = *(nt_apc *)p; free((void *)p); a.fn(a.ctx, a.io, 0); }
static void nt_lock_complete(tt_object *o, const lk_nt &nt, NTSTATUS st, tt_thread *issuer, bool sync)
{
    tt_object *port = nullptr;
    ULONG_PTR key = 0;
    if (!nt.apc && nt.ctx && !(sync && (__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & 1)))
        tt_iocp_load_binding(o, &port, &key);
    struct tt_apc *a = nt.apc ? tt_apc_hold(issuer, nt_apc_thunk, nt_apc{ (void (WINAPI *)(void *, IO_STATUS_BLOCK_ *, ULONG))nt.apc, nt.ctx, nt.io }) : nullptr;
    tt_iocp_announce(port);
    if (tt_poke(&nt.io->Information, (ULONG_PTR)0)) {
        tt_poke<true>((DWORD *)&nt.io->Status, (DWORD)st);
        tt_ov_wake_if_needed(nt.io);
    }
    if (nt.ev) tt_event_set(nt.ev);
    if (nt.apc) tt_apc_let_go(issuer, a);
    else if (port) tt_iocp_post_announced(port, key, nt.ctx, (DWORD)st, 0);
}
static void *fl_pool_worker(void *);
static bool fl_pool_spawn_thread(void)
{
    pthread_t th; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setstacksize(&a, 64 << 10);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    int e = pthread_create(&th, &a, fl_pool_worker, nullptr);
    pthread_attr_destroy(&a);
    return e == 0;
}
static void fl_pool_kick(void)
{
    bool spawn = false;
    pthread_mutex_lock(&fl_pool_m);
    if (fl_pool_head) {
        if (fl_pool_idle > 0) pthread_cond_broadcast(&fl_pool_cv);
        else if (fl_pool_total == 0 || fl_pool_blocking >= fl_pool_total) {
            fl_pool_total++;
            spawn = true;
        }
    }
    pthread_mutex_unlock(&fl_pool_m);
    if (spawn && !fl_pool_spawn_thread()) {
        pthread_mutex_lock(&fl_pool_m);
        fl_pool_total--;
        pthread_mutex_unlock(&fl_pool_m);
    }
}
static bool fl_pool_submit(lk_wait *w)
{
    bool spawn = false;
    bool must_spawn = false;
    w->next = nullptr;
    pthread_mutex_lock(&fl_pool_m);
    if (fl_pool_tail) fl_pool_tail->next = w;
    else fl_pool_head = w;
    fl_pool_tail = w;
    if (fl_pool_idle > 0) {
        pthread_cond_signal(&fl_pool_cv);
    } else if (fl_pool_total == 0 || fl_pool_blocking >= fl_pool_total) {
        fl_pool_total++;
        spawn = true;
        must_spawn = true;
    }
    pthread_mutex_unlock(&fl_pool_m);
    if (spawn && !fl_pool_spawn_thread()) {
        pthread_mutex_lock(&fl_pool_m);
        fl_pool_total--;
        bool failed = must_spawn && (fl_pool_total == 0 || fl_pool_blocking >= fl_pool_total);
        if (failed) {
            /* Unlink w if it has not been picked up by another worker yet. */
            lk_wait *prev = nullptr, *cur = fl_pool_head;
            bool unlinked = false;
            while (cur) {
                if (cur == w) {
                    if (prev) prev->next = cur->next;
                    else fl_pool_head = cur->next;
                    if (fl_pool_tail == cur) fl_pool_tail = prev;
                    cur->next = nullptr;
                    unlinked = true;
                    break;
                }
                prev = cur;
                cur = cur->next;
            }
            pthread_mutex_unlock(&fl_pool_m);
            return !unlinked;
        }
        pthread_mutex_unlock(&fl_pool_m);
    }
    return true;
}
static void lock_waiter_run(lk_wait *w)
{
    DWORD st = 0;
    int hint_retries = 0;
    fl_kwait kw;
    bool parked = false;
    bool spawn_failed = false;
    tt::UnwindUndo fd_undo(nullptr, fl_close_fd_undo, /*at_end=*/true);
    fl_lock(w->l);
    for (;;) {
        if (__atomic_load_n(&w->cancelled, __ATOMIC_ACQUIRE) || w->l->dead || __atomic_load_n(&w->o->handles, __ATOMIC_ACQUIRE) <= 0) {
            fl_wait_end(w->l, kw, w->off, w->len, 1);
            /* the last CloseHandle: STATUS_RANGE_NOT_LOCKED (sweep120 lastclose.LockFileEx.*; bug: STATUS_CANCELLED) */
            st = __atomic_load_n(&w->o->handles, __ATOMIC_ACQUIRE) <= 0 ? 0xC000007E : 0xC0000120 /* STATUS_CANCELLED */;
            break;
        }
        uint32_t sg = 0;
        struct flock busy = {};
        int r = try_lock(w->l, w->o, w->off, w->len, w->excl, w->key, &hint_retries, &sg, &busy);
        fl_wait_end(w->l, kw, w->off, w->len, r);
        if (!r) { st = 0; break; }
        if (r == 4) { st = 0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */; break; }
        if (r == 1) {
            /* Intra-process contention: park off-thread on w->l->async_waiters; unlock/close/cancel wakes via fl_mark_wake. */
            w->next = w->l->async_waiters;
            w->l->async_waiters = w;
            parked = true;
            break;
        }
        /* Cross-process contention (r == 2) or hint sweep (r == 3): ensure another pool worker can drain queued work. */
        bool need_spawn = false;
        pthread_mutex_lock(&fl_pool_m);
        fl_pool_blocking++;
        if (!spawn_failed && fl_pool_head && fl_pool_idle == 0 && fl_pool_blocking >= fl_pool_total) {
            fl_pool_total++;
            need_spawn = true;
        }
        pthread_mutex_unlock(&fl_pool_m);
        if (need_spawn) {
            fl_unlock(w->l);
            if (!fl_pool_spawn_thread()) {
                spawn_failed = true;
                pthread_mutex_lock(&fl_pool_m);
                fl_pool_total--;
                pthread_mutex_unlock(&fl_pool_m);
            }
            fl_lock(w->l);
            pthread_mutex_lock(&fl_pool_m);
            fl_pool_blocking--;
            pthread_mutex_unlock(&fl_pool_m);
            continue;
        }
        if (r == 3) fl_wait_hint(w->l, sg);
        else fl_wait_other(w->l, w->o, kw, busy, w->excl, fd_undo);
        pthread_mutex_lock(&fl_pool_m);
        fl_pool_blocking--;
        pthread_mutex_unlock(&fl_pool_m);
    }
    if (parked) {
        fl_unlock(w->l);
        return;
    }
    __atomic_store_n(&w->completing, true, __ATOMIC_RELEASE);
    fl_unlock(w->l);
    if (w->ov) tt_overlapped_complete(w->o, w->ov, st, 0, false);
    else {   /* the APC goes to the issuer only while it runs; its thread object keeps the structure alive */
        tt_thread *t = w->issuer_obj && !__atomic_load_n(&w->issuer_obj->u.thread.t->finished, __ATOMIC_ACQUIRE) ? w->issuer_obj->u.thread.t : nullptr;
        nt_lock_complete(w->o, w->nt, (NTSTATUS)st, t, false);
    }
    fl_clear_busy(w->o, w->busy);
    tt_object_release(w->o);   /* before the wait leaves the list: the last CloseHandle waits for that, then lets go of the locks (bug: they stayed a moment longer) */
    bool wake_done = false;
    {
        tt::SysvScopedLock wg(flocks_wait_m);
        for (size_t i = 0; i < flocks_waits.size(); i++) if (flocks_waits[i] == w) { flocks_waits[i] = flocks_waits.back(); flocks_waits.pop_back(); break; }
        fl_update_nwaits();
        wake_done = fl_mark_done();
    }
    if (wake_done) fl_wake_done();
    if (w->nt.ev) tt_object_release(w->nt.ev);
    if (w->issuer_obj) tt_object_release(w->issuer_obj);
    fl_unref(w->l);
    delete w;
}
static void *fl_pool_worker(void *)
{
    for (;;) {
        lk_wait *w = nullptr;
        pthread_mutex_lock(&fl_pool_m);
        while (!fl_pool_head) {
            if (tt_process_only_exiter()) {
                fl_pool_total--;
                pthread_mutex_unlock(&fl_pool_m);
                return NULL;
            }
            struct timespec ts = {};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            ts.tv_sec += 10;
            fl_pool_idle++;
            int rc = pthread_cond_clockwait(&fl_pool_cv, &fl_pool_m, CLOCK_MONOTONIC, &ts);
            fl_pool_idle--;
            if (rc == ETIMEDOUT && !fl_pool_head &&
                (fl_pool_total > 1 || !__atomic_load_n(&flocks_nwaits, __ATOMIC_ACQUIRE))) {
                fl_pool_total--;
                pthread_mutex_unlock(&fl_pool_m);
                return NULL;
            }
        }
        w = fl_pool_head;
        fl_pool_head = w->next;
        if (!fl_pool_head) fl_pool_tail = nullptr;
        w->next = nullptr;
        pthread_mutex_unlock(&fl_pool_m);
        lock_waiter_run(w);
    }
}
/* the file object of a lock call: a data file opened with FILE_READ_DATA or FILE_WRITE_DATA */
static tt::Ref lock_target(HANDLE h)
{
    DWORD a = 0;
    tt::Ref o = file_handle(h, &a);
    if (!o || o->u.file.fd < 0 || o->u.file.is_dir || o->u.file.pipe || o->u.file.sock || o->u.file.hid || o->u.file.comm) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return tt::Ref();
    }
    if (!a) a = o->u.file.access;                           /* 0: not opened by CreateFile, unchecked */
    if (a && !(a & 3 /* FILE_READ_DATA | FILE_WRITE_DATA */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return tt::Ref(); }
    struct stat st;   /* devices (NUL, CON, ...) take no byte-range locks: ERROR_INVALID_FUNCTION (bug: NUL took them) */
    if (!fstat(o->u.file.fd, &st) && !S_ISREG(st.st_mode)) { tt_set_last_error(1 /* ERROR_INVALID_FUNCTION */); return tt::Ref(); }
    return o;
}
/* ov: LockFileEx's OVERLAPPED, nt: NtLockFile's completion (completed on success; on an overlapped handle a wait
 * pends through it) */
extern void tt_test_io_pause(int when);   /* iocp.cpp */
static WINAPI BOOL lock_range(HANDLE h, uint64_t off, uint64_t len, bool excl, bool wait, OVERLAPPED *ov, const lk_nt *nt = nullptr, ULONG key = 0)
{
    tt_retire_obj_drain();
    tt::RetireObjPin o;
    {
        tt::NoStop ns;
        tt::Ref r = lock_target(h);
        o.adopt_under_nostop(r);
    }
    if (!o) return FALSE;
    if (off && len > 0 - off) { tt_set_last_nt_error((NTSTATUS)0xC00001A1 /* STATUS_INVALID_LOCK_RANGE */); return FALSE; }   /* wraps around */
    if (ov && !tt_mem_writable(ov, sizeof(*ov))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    struct stat st;
    if (fstat(o->u.file.fd, &st)) { tt_set_last_error(tt_errno_to_win(errno)); return FALSE; }
    bool ov_started = false;
    if (ov && wait && o->u.file.overlapped) {
        tt_overlapped_start(ov);
        ov->InternalHigh = 0;
        __atomic_store_n(&ov->Internal, (ULONG_PTR)0x103 /* STATUS_PENDING */, __ATOMIC_RELEASE);
        ov_started = true;
    }
    hint_ensure_init();
    tt_test_io_pause(2);
    tt::UnwindUndo l_undo((void *)nullptr, fl_retire_at_end, /*at_end=*/true);
    pthread_mutex_lock(&flocks_map_m);
    tt_flocks *l = o->u.file.locks;
    if (!l) {
        l = fl_find_file(st.st_dev, st.st_ino);
        if (!l) {
            /* Open the private OFD outside flocks_map_m (which is a tt_nosuspend lock) */
            pthread_mutex_unlock(&flocks_map_m);
            char p[48]; snprintf(p, sizeof p, "/proc/self/fd/%d", o->u.file.fd);
            int kfd;
            do kfd = open(p, O_RDWR | O_CLOEXEC | O_NOCTTY); while (kfd < 0 && errno == EINTR);
            if (kfd < 0) do kfd = open(p, O_RDONLY | O_CLOEXEC | O_NOCTTY); while (kfd < 0 && errno == EINTR);
            pthread_mutex_lock(&flocks_map_m);
            l = o->u.file.locks;
            if (!l) {
                l = fl_find_file(st.st_dev, st.st_ino);
                if (!l) {
                    l = new (std::nothrow) tt_flocks{ st.st_dev, st.st_ino, 0, kfd, {}, false };
                    if (!l || !tt::try_hash_insert_probe(flocks_files)) {
                        pthread_mutex_unlock(&flocks_map_m);
                        delete l;
                        if (kfd >= 0) close(kfd);
                        if (ov_started) {
                            tt_poke<true>(&ov->Internal, (ULONG_PTR)0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */);
                            tt_ov_wake_if_needed(ov);
                        }
                        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                        return FALSE;
                    }
                    flocks_files.emplace(FlockKey{ st.st_dev, st.st_ino }, l);
                    kfd = -1;
                }
                l->handles++;
                __atomic_store_n(&o->u.file.locks, l, __ATOMIC_RELEASE);
            }
            if (kfd >= 0) close(kfd);
        } else {
            l->handles++;
            __atomic_store_n(&o->u.file.locks, l, __ATOMIC_RELEASE);
        }
    }
    fl_ref(l);
    l_undo.held(l);
    pthread_mutex_unlock(&flocks_map_m);
    struct FlRef {
        tt_flocks *p; tt::UnwindUndo &u;
        [[gnu::always_inline]] ~FlRef() { tt::NoStop ns; u.end(); fl_unref(p); }
    } l_guard{ l, l_undo };
    if (__atomic_load_n(&g_fl_retire, __ATOMIC_ACQUIRE)) fl_reap_retired();
    int hint_retries = 0;
    sync_lk_wait sw = { l, o.get(), tt_issuer(), false, {} };
    bool sw_listed = false;
    std::optional<tt_sio_on> on;   /* a synchronous handle: the last CloseHandle waits for this call (iocp.cpp sio_close_wait) */
    bool close_waits = false;
    tt_wait_q_hook wait_hook;
    struct FlSyncCancelCtx {
        sync_lk_wait *sw;
        bool *sw_listed;
        std::optional<tt_sio_on> *on;
    } wait_ctx = { &sw, &sw_listed, &on };
    auto fl_sync_wait_cancel = [](void *cp) {
        auto *c = (FlSyncCancelCtx *)cp;
        sync_lk_wait *w = c->sw;
        bool removed = false;
        {
            tt::SysvScopedLock wg(flocks_wait_m);
            for (size_t i = 0; i < flocks_sync_waits.size(); i++) {
                if (flocks_sync_waits[i] == w) {
                    flocks_sync_waits[i] = flocks_sync_waits.back();
                    flocks_sync_waits.pop_back();
                    removed = true;
                    break;
                }
            }
            if (removed) {
                *c->sw_listed = false;
                fl_update_nwaits();
                FLock g(w->l);
                fl_unlist(w->l, w->kw);
                if (w->kw.fd >= 0) {
                    if (!w->kw.excl) {
                        struct flock fl = {};
                        fl.l_type = F_UNLCK; fl.l_whence = SEEK_SET;
                        while (fcntl(w->kw.fd, F_OFD_SETLK, &fl) < 0 && errno == EINTR) {}
                    }
                    close(w->kw.fd);
                    w->kw.fd = -1;
                }
            }
        }
        if (c->on && c->on->has_value()) tt_sio_on_unlink(&(**c->on));
    };
    auto sw_unlist = [&]() {       /* outside l->mu */
        if (!sw_listed && !on.has_value()) return;
        tt::NoStop ns;
        if (sw_listed) {
            tt::SysvScopedLock wg(flocks_wait_m);
            tt_wait_q_pop(&wait_hook);
            sw_listed = false;
            for (size_t i = 0; i < flocks_sync_waits.size(); i++)
                if (flocks_sync_waits[i] == &sw) { flocks_sync_waits[i] = flocks_sync_waits.back(); flocks_sync_waits.pop_back(); break; }
            fl_update_nwaits();
        }
        on.reset();
    };
    tt::UnwindUndo fd_undo(nullptr, fl_close_fd_undo, /*at_end=*/true);
    fl_lock(l);
    for (;;) {
        /* no handle left: the close may have come before the wait was listed, and a lock taken now could stay for good
         * (tt_file_last_close released them) */
        if (__atomic_load_n(&sw.cancelled, __ATOMIC_ACQUIRE) || l->dead || (!close_waits && __atomic_load_n(&o->handles, __ATOMIC_SEQ_CST) <= 0)) {
            fl_wait_end(l, sw.kw, off, len, 1);
            fl_unlock(l);
            sw_unlist();
            if (ov) {
                tt_poke<true>(&ov->Internal, (ULONG_PTR)0xC0000120 /* STATUS_CANCELLED */);   /* (RUN14 of win-26100-q1440: CancelSynchronousIo) */
                tt_ov_wake_if_needed(ov);
            }
            tt_set_last_error(995 /* ERROR_OPERATION_ABORTED */);
            return FALSE;
        }
        uint32_t sg = 0;
        struct flock busy = {};
        int r = try_lock(l, o.get(), off, len, excl, key, &hint_retries, &sg, &busy);
        fl_wait_end(l, sw.kw, off, len, r);
        if (!r) break;
        if (r == 4) {
            fl_unlock(l);
            sw_unlist();
            if (ov_started) {
                tt_poke<true>(&ov->Internal, (ULONG_PTR)0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */);
                tt_ov_wake_if_needed(ov);
            }
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (wait && !sw_listed && !((ov || nt) && o->u.file.overlapped)) {
            fl_unlock(l);
            bool oom = false;
            {
                tt::SysvScopedLock wg(flocks_wait_m);
                if (!tt::try_vec_grow(flocks_sync_waits, flocks_sync_waits.size() + 1)) {
                    oom = true;
                } else {
                    flocks_sync_waits.push_back(&sw);
                    sw_listed = true;
                    fl_update_nwaits();
                    tt_wait_q_push(&wait_hook, fl_sync_wait_cancel, &wait_ctx);
                }
            }
            if (oom) {
                if (ov_started) {
                    tt_poke<true>(&ov->Internal, (ULONG_PTR)0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */);
                    tt_ov_wake_if_needed(ov);
                }
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            fl_lock(l);
            continue;   /* re-check sw.cancelled and try_lock after lock drop */
        }
        if (r == 3) { fl_wait_hint(l, sg); continue; }
        if (!wait) { fl_unlock(l); sw_unlist(); tt_set_last_error(ERROR_LOCK_VIOLATION); return FALSE; }
        if ((ov || nt) && o->u.file.overlapped) {          /* pends: a native thread waits */
            fl_unlock(l);
            sw_unlist();
            tt_thread *me = tt_thread_has_teb() ? tt_current() : nullptr;
            tt_object *me_obj = nt && nt->apc && me ? me->handle_obj : nullptr;
            if (me_obj) __atomic_add_fetch(&me_obj->refs, 1, __ATOMIC_ACQ_REL);
            void *ov_hev = nullptr;
            bool ov_has_ev = ov && !tt_is_nt_req(ov) && tt_peek_ptr(&ov->hEvent, &ov_hev) && ((uintptr_t)ov_hev & ~(uintptr_t)1) != 0;
            bool evless = !(__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & 2u /* FILE_SKIP_SET_EVENT_ON_HANDLE */) &&
                          (ov ? (!tt_is_nt_req(ov) && !ov_has_ev) : (nt && !nt->ev));
            if (evless) {
                __atomic_and_fetch(&o->port_flags, (uint8_t)~0x20u, __ATOMIC_RELEASE);
                __atomic_add_fetch(&o->nt_busy, 1u, __ATOMIC_ACQ_REL);
            }
            lk_wait *w = new (std::nothrow) lk_wait{ l, o.get(), ov, nt ? *nt : lk_nt{}, off, len, excl, key, me ? me->serial : 0, me_obj, false, false, evless };
            if (!w) {
                if (ov_started) {
                    tt_poke<true>(&ov->Internal, (ULONG_PTR)0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */);
                    tt_ov_wake_if_needed(ov);
                }
                fl_clear_busy(o.get(), evless);
                if (me_obj) tt_object_release(me_obj);
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            fl_ref(l);
            if (w->nt.ev) __atomic_add_fetch(&w->nt.ev->refs, 1, __ATOMIC_ACQ_REL);
            __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
            bool closed = false, oom = false;
            {
                tt::SysvScopedLock wg(flocks_wait_m);
                if (__atomic_load_n(&o->handles, __ATOMIC_SEQ_CST) <= 0) {
                    closed = true;
                } else if (!tt::try_vec_grow(flocks_waits, flocks_waits.size() + 1)) {
                    oom = true;
                } else {
                    flocks_waits.push_back(w);
                    fl_update_nwaits();
                }
            }
            if (closed || oom) {
                if (w->nt.ev) tt_object_release(w->nt.ev);
                if (me_obj) tt_object_release(me_obj);
                if (ov) {
                    tt_poke<true>(&ov->Internal, (ULONG_PTR)(oom ? 0xC000009A : 0xC0000120));
                    tt_ov_wake_if_needed(ov);
                }
                fl_clear_busy(o.get(), w->busy);
                tt_object_release(o.get()); fl_unref(w->l); delete w;
                tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 995 /* ERROR_OPERATION_ABORTED */);
                return FALSE;
            }
            if (!fl_pool_submit(w)) {
                bool wake_done = false;
                {
                    tt::SysvScopedLock wg(flocks_wait_m);
                    for (size_t i = 0; i < flocks_waits.size(); i++)
                        if (flocks_waits[i] == w) { flocks_waits[i] = flocks_waits.back(); flocks_waits.pop_back(); break; }
                    fl_update_nwaits();
                    wake_done = fl_mark_done();
                }
                if (wake_done) fl_wake_done();
                if (w->nt.ev) tt_object_release(w->nt.ev);
                if (me_obj) tt_object_release(me_obj);
                if (ov) {
                    tt_poke<true>(&ov->Internal, (ULONG_PTR)0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */);
                    tt_ov_wake_if_needed(ov);
                }
                fl_clear_busy(o.get(), w->busy);
                tt_object_release(o.get()); fl_unref(w->l); delete w;
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            tt_set_last_error(ERROR_IO_PENDING);
            return FALSE;
        }
        if (!on) {
            on.emplace(o.get());
            close_waits = on->t && __atomic_load_n(&o->handles, __ATOMIC_SEQ_CST) > 0;
            if (!close_waits) continue;   /* (no handle left: ends above) */
        }
        if (r == 1) fl_wait(l);                             /* a handle of this process holds it */
        else fl_wait_other(l, o.get(), sw.kw, busy, excl, fd_undo);
    }
    fl_unlock(l);
    sw_unlist();
    if (ov) { if (!ov_started) tt_overlapped_start(ov); tt_overlapped_complete(o.get(), ov, 0, 0, true); }   /* event, completion port */
    else if (nt) nt_lock_complete(o.get(), *nt, 0, tt_thread_has_teb() ? tt_current() : nullptr, true);
    return TRUE;
}
static WINAPI BOOL unlock_range(HANDLE h, uint64_t off, uint64_t len, ULONG key = 0)
{
    tt::Ref o = lock_target(h);
    if (!o) return FALSE;
    tt_flocks *l = nullptr;
    {
        tt::SysvScopedLock mg(flocks_map_m);
        l = o->u.file.locks;
        if (l) fl_ref(l);
    }
    if (!l) { tt_set_last_error(158 /* ERROR_NOT_LOCKED */); return FALSE; }
    bool ok = false;
    tt_flocks *wake = nullptr;
    {
        FLock g(l);
        long hit = -1;   /* an exclusive lock goes before a shared one on the same range (Windows) */
        auto it = std::lower_bound(l->r.begin(), l->r.end(), off,
            [](const tt_flock_rec &r, uint64_t o) { return r.off < o; });
        for (; it != l->r.end() && it->off == off; ++it) {
            if (it->owner == o.get() && it->len == len && it->key == key && (hit < 0 || it->excl)) {
                hit = (long)(it - l->r.begin());
                if (it->excl) break;
            }
        }
        if (hit >= 0) {
            fl_erase(l->r, (size_t)hit);
            kapply(l, off, len);
            if (l->r.empty()) hint_set_off(l);
            wake = fl_mark_wake(l);
            ok = true;
        }
    }
    fl_wake_now(wake);
    fl_unref(l);
    if (ok) return TRUE;
    tt_set_last_error(158 /* ERROR_NOT_LOCKED */);
    return FALSE;
}
static uint64_t u64(DWORD lo, DWORD hi) { return (uint64_t)hi << 32 | lo; }
static __attribute__((noinline)) WINAPI BOOL lock_file_via_nt(void *fn, HANDLE h, uint64_t off, uint64_t len, bool excl, bool block, OVERLAPPED *o)
{
    struct sc_t { IO_STATUS_BLOCK_ io; LONGLONG off, len; };
    tt::GuestScratch<sc_t> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    sc->off = (LONGLONG)off; sc->len = (LONGLONG)len;
    HANDLE ev = o ? (HANDLE)((uintptr_t)o->hEvent & ~(uintptr_t)1) : NULL;
    void *apc_ctx = (o && !((uintptr_t)o->hEvent & 1)) ? o : NULL;
    IO_STATUS_BLOCK_ *iop = o ? (IO_STATUS_BLOCK_ *)o : &sc->io;
    if (o) o->Internal = 0x103 /* STATUS_PENDING */;
    NTSTATUS st = tt_hooked_nt(fn, h, ev, NULL, apc_ctx, iop, &sc->off, &sc->len, 0, block ? FALSE : TRUE, excl ? TRUE : FALSE);
    if (st == (NTSTATUS)0x103) { tt_set_last_error(ERROR_IO_PENDING); return FALSE; }
    if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}
static __attribute__((noinline)) WINAPI TT_NOSP NTSTATUS unlock_file_call_nt(void *fn, HANDLE h, void *iop, void *off, void *len)
{
    return tt_hooked_nt(fn, h, iop, off, len, 0);
}
static __attribute__((noinline)) WINAPI TT_NOSP BOOL unlock_file_via_nt(void *fn, HANDLE h, uint64_t off, uint64_t len, OVERLAPPED *o)
{
    struct sc_t { IO_STATUS_BLOCK_ io; LONGLONG off, len; };
    tt::GuestScratch<sc_t> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    sc->off = (LONGLONG)off; sc->len = (LONGLONG)len;
    IO_STATUS_BLOCK_ *iop = o ? (IO_STATUS_BLOCK_ *)o : &sc->io;
    NTSTATUS st = unlock_file_call_nt(fn, h, iop, &sc->off, &sc->len);
    if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}
/* LockFile: exclusive, fails at once */
static WINAPI BOOL tt_LockFile(HANDLE h, DWORD lo, DWORD hi, DWORD nlo, DWORD nhi)
{
    static void *s_ntlf;
    if (void *fn = tt_ntdll_hooked(&s_ntlf, "NtLockFile")) return lock_file_via_nt(fn, h, u64(lo, hi), u64(nlo, nhi), true, false, nullptr);
    return lock_range(h, u64(lo, hi), u64(nlo, nhi), true, false, nullptr);
}
static WINAPI BOOL tt_UnlockFile(HANDLE h, DWORD lo, DWORD hi, DWORD nlo, DWORD nhi)
{
    static void *s_ntuf;
    if (void *fn = tt_ntdll_hooked(&s_ntuf, "NtUnlockFile")) return unlock_file_via_nt(fn, h, u64(lo, hi), u64(nlo, nhi), nullptr);
    return unlock_range(h, u64(lo, hi), u64(nlo, nhi));
}
static WINAPI void overlapped_done(OVERLAPPED *o)
{
    /* Snapshot hEvent (masking bit 0) and pin its object before publishing Internal = 0. */
    tt::Ref ev;
    void *hev = nullptr;
    if (tt_peek_ptr(&o->hEvent, &hev)) {
        HANDLE h = (HANDLE)((uintptr_t)hev & ~(uintptr_t)1);
        if (h) ev = tt::handle(h, TT_OBJ_EVENT);
    }
    (void)tt_poke(&o->InternalHigh, (ULONG_PTR)0);
    if (tt_poke<true>(&o->Internal, (ULONG_PTR)0))
        tt_ov_wake_if_needed(o);
    if (ev) tt_event_set(ev.get());
}
static WINAPI BOOL tt_LockFileEx(HANDLE h, DWORD flags, DWORD reserved, DWORD nlo, DWORD nhi, OVERLAPPED *o)
{
    if (!o || reserved) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(o, sizeof(*o))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    static void *s_ntlf;
    if (void *fn = tt_ntdll_hooked(&s_ntlf, "NtLockFile"))
        return lock_file_via_nt(fn, h, u64(o->Offset, o->OffsetHigh), u64(nlo, nhi), flags & 2, !(flags & 1), o);
    return lock_range(h, u64(o->Offset, o->OffsetHigh), u64(nlo, nhi), flags & 2 /* LOCKFILE_EXCLUSIVE_LOCK */, !(flags & 1 /* FAIL_IMMEDIATELY */), o);
}
static WINAPI BOOL tt_UnlockFileEx(HANDLE h, DWORD reserved, DWORD nlo, DWORD nhi, OVERLAPPED *o)
{
    if (!o || reserved) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(o, sizeof(*o))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    static void *s_ntuf;
    if (void *fn = tt_ntdll_hooked(&s_ntuf, "NtUnlockFile")) {
        BOOL ok = unlock_file_via_nt(fn, h, u64(o->Offset, o->OffsetHigh), u64(nlo, nhi), o);
        if (ok) overlapped_done(o);
        return ok;
    }
    BOOL ok = unlock_range(h, u64(o->Offset, o->OffsetHigh), u64(nlo, nhi));
    if (ok) overlapped_done(o);
    return ok;
}
/* NtLockFile/NtUnlockFile: the same locks with a key. A request that fails at once leaves the IO_STATUS_BLOCK and
 * the event alone (the I/O manager writes neither for a synchronous error); the event is reset on entry. Bad
 * pointers are STATUS_ACCESS_VIOLATION (the system service's probe), a handle of another type
 * STATUS_OBJECT_TYPE_MISMATCH. The last error is not touched. */
static WINAPI NTSTATUS lock_status(DWORD e, NTSTATUS conflict)
{
    switch (e) {
    case ERROR_LOCK_VIOLATION: return conflict;
    case 158: return (NTSTATUS)0xC000007E;               /* ERROR_NOT_LOCKED -> STATUS_RANGE_NOT_LOCKED */
    case 307: return (NTSTATUS)0xC00001A1;               /* ERROR_INVALID_LOCK_RANGE -> STATUS_INVALID_LOCK_RANGE */
    case ERROR_IO_PENDING: return (NTSTATUS)0x103;        /* STATUS_PENDING */
    case ERROR_INVALID_HANDLE: return (NTSTATUS)0xC0000008;
    case ERROR_ACCESS_DENIED: return (NTSTATUS)0xC0000022;
    case ERROR_INVALID_PARAMETER: return (NTSTATUS)0xC000000D;
    case ERROR_NOT_ENOUGH_MEMORY: return (NTSTATUS)0xC000009A;
    case 995: return (NTSTATUS)0xC0000120;                /* ERROR_OPERATION_ABORTED -> STATUS_CANCELLED */
    default: return (NTSTATUS)0xC0000001;                 /* STATUS_UNSUCCESSFUL */
    }
}
static inline bool lock_pseudo_handle(HANDLE h)
{
    LONG_PTR v = (LONG_PTR)h;
    return v == -1 || v == -2 || v == -4 || v == -5 || v == -6;
}
static WINAPI NTSTATUS nt_lock_handle(HANDLE h)
{
    if (lock_pseudo_handle(h)) return (NTSTATUS)0xC0000024;   /* STATUS_OBJECT_TYPE_MISMATCH */
    tt::Ref o = tt::handle(h, 0);
    if (!o) return (NTSTATUS)0xC0000008;                       /* STATUS_INVALID_HANDLE */
    return o->type == TT_OBJ_FILE ? 0 : (NTSTATUS)0xC0000024; /* STATUS_OBJECT_TYPE_MISMATCH */
}
static WINAPI NTSTATUS tt_NtLockFile(HANDLE h, HANDLE ev, void *apc, void *ctx, IO_STATUS_BLOCK_ *io, const LARGE_INTEGER_ *off,
                                     const LARGE_INTEGER_ *len, ULONG key, BOOLEAN fail_now, BOOLEAN excl)
{
    if (NTSTATUS st = nt_lock_handle(h)) return st;
    NTSTATUS pst = 0;
    int64_t off_val = 0, len_val = 0;
    if (!tt_probe_write_iosb(io, &pst)) return pst;
    if (!tt_probe_read_i64((const LONGLONG *)off, &off_val, &pst)) return pst;
    if (!tt_probe_read_i64((const LONGLONG *)len, &len_val, &pst)) return pst;
    if (apc) { tt::Ref f = tt::handle(h, TT_OBJ_FILE); if (f && __atomic_load_n(&f->port, __ATOMIC_ACQUIRE)) return (NTSTATUS)0xC000000D; }   /* an APC and a port: STATUS_INVALID_PARAMETER */
    tt::RetireObjPin ev_ref;
    if (ev) {
        if (lock_pseudo_handle(ev)) return (NTSTATUS)0xC0000024;
        DWORD ea = 0;
        {
            tt::NoStop ns;
            tt::Ref er = tt_ref_rights(ev, 0, &ea);
            ev_ref.adopt_under_nostop(er);
        }
        if (!ev_ref) return (NTSTATUS)0xC0000008;
        if (ev_ref->type != TT_OBJ_EVENT) return (NTSTATUS)0xC0000024;
        if (ea && !(ea & 0x2 /* EVENT_MODIFY_STATE */)) return (NTSTATUS)0xC0000022;
        tt_event_reset(ev_ref.get());
    }
    DWORD saved = tt_get_last_error();
    lk_nt nt = { io, ev_ref.get(), apc, ctx };
    BOOL ok = lock_range(h, (uint64_t)off_val, (uint64_t)len_val, excl, !fail_now, nullptr, &nt, key);
    NTSTATUS st = ok ? 0 : lock_status(tt_get_last_error(), (NTSTATUS)0xC0000055 /* STATUS_LOCK_NOT_GRANTED */);
    tt_set_last_error(saved);
    return st;
}
static WINAPI TT_NOSP NTSTATUS tt_NtUnlockFile(HANDLE h, IO_STATUS_BLOCK_ *io, const LARGE_INTEGER_ *off, const LARGE_INTEGER_ *len, ULONG key)
{
    if (NTSTATUS st = nt_lock_handle(h)) return st;
    NTSTATUS pst = 0;
    int64_t off_val = 0, len_val = 0;
    if (!tt_probe_write_iosb(io, &pst)) return pst;
    if (!tt_probe_read_i64((const LONGLONG *)off, &off_val, &pst)) return pst;
    if (!tt_probe_read_i64((const LONGLONG *)len, &len_val, &pst)) return pst;
    DWORD saved = tt_get_last_error();
    BOOL ok = unlock_range(h, (uint64_t)off_val, (uint64_t)len_val, key);
    NTSTATUS st = ok ? 0 : lock_status(tt_get_last_error(), (NTSTATUS)0xC0000054);
    tt_set_last_error(saved);
    if (ok || st == (NTSTATUS)0xC000007E /* STATUS_RANGE_NOT_LOCKED */) {
        IO_STATUS_BLOCK_ out = { st, 0 };
        if (!tt_poke_copy(io, &out, sizeof out)) return (NTSTATUS)0xC0000005;
    }
    return st;
}
TT_EXPORTS("ntdll", file_nt_lock, TT_X(NtLockFile), TT_X(NtUnlockFile),
    { "ZwLockFile", (void *)tt_NtLockFile }, { "ZwUnlockFile", (void *)tt_NtUnlockFile })

/* x86-64: through tt_ntb_bridge while ntdll is patched (they may call a program hook on an ntdll export) */
TT_NT_BRIDGE(LockFile)
TT_NT_BRIDGE(UnlockFile)
TT_NT_BRIDGE(LockFileEx)
TT_NT_BRIDGE(UnlockFileEx)
TT_EXPORTS("kernel32", file_lock, TT_XNT(LockFile), TT_XNT(UnlockFile), TT_XNT(LockFileEx), TT_XNT(UnlockFileEx))
