/* file_lock.cpp: byte-range locks (LockFile/LockFileEx, NtLockFile), the session hint page (split from file.cpp) */
#include "file_internal.h"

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
struct tt_flock_rec { tt_object *owner; uint64_t off, len; bool excl; ULONG key; };   /* off + len may be 2^64 */
struct tt_flocks { dev_t dev; ino_t ino; int handles; int kfd; std::vector<tt_flock_rec> r; bool hinted; };   /* one per file */
namespace {
/* how a lock request completes: LockFileEx's OVERLAPPED, or NtLockFile's IO_STATUS_BLOCK, event, APC and context */
struct lk_nt { IO_STATUS_BLOCK_ *io; HANDLE ev; void *apc; void *ctx; };
/* a lock request that waits on an overlapped handle: a native thread grants it and completes it */
struct lk_wait { tt_flocks *l; tt_object *o; OVERLAPPED *ov; lk_nt nt; uint64_t off, len; bool excl; ULONG key; tt_thread *issuer;
                 tt_object *issuer_obj /* a reference to the issuer's thread object, for the APC */; bool cancelled; };
volatile uint32_t *hint_page;      /* the session's hint page (see above), NULL without one */
int hint_fd = -1;
bool hint_tried;                   /* under flocks_m */
uint32_t hint_local[1024];         /* this process's locked files per counter (changed under flocks_m, read atomically) */
uint64_t hint_cleaned_ms;          /* the last sweep for counters of dead processes */
}
/* flocks_m is a no-suspend region (as share.cpp's lock): a thread suspended while holding it would stop every
 * transfer of the process that has to look at the locks (bug). Waits for another handle of the process to unlock
 * sleep on a generation word with the mutex released and the region left. */
static pthread_mutex_t flocks_m = PTHREAD_MUTEX_INITIALIZER;
static uint32_t flocks_gen;                                     /* bumped when a lock went away or a wait was cancelled */
static void fl_lock(void) { tt_nosuspend_enter(); pthread_mutex_lock(&flocks_m); }
static void fl_unlock(void) { pthread_mutex_unlock(&flocks_m); tt_nosuspend_leave(); }
namespace { struct FLock { FLock() { fl_lock(); } ~FLock() { fl_unlock(); } }; }
static void fl_wake(void)   /* flocks_m held */
{
    __atomic_add_fetch(&flocks_gen, 1, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, &flocks_gen, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
}
static void fl_wait(void)   /* flocks_m held, and held again on return */
{
    uint32_t g = __atomic_load_n(&flocks_gen, __ATOMIC_SEQ_CST);
    fl_unlock();
    syscall(SYS_futex, &flocks_gen, FUTEX_WAIT_PRIVATE, g, NULL, NULL, 0);
    fl_lock();
}
static void fl_pause(void) { fl_unlock(); usleep(5000); fl_lock(); }   /* another process holds it: poll */
static std::vector<tt_flocks *> flocks_files;                  /* files with a handle that ever locked */
static std::vector<lk_wait *> flocks_waits;
static int flocks_nwaits;                                       /* flocks_waits.size(), read without the lock */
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
/* the lock on n bytes of the hint file from b on, without waiting; false: another process holds one there */
static bool hint_byte(short type, uint32_t b, uint32_t n = 1)
{
    struct flock fl = {};
    fl.l_type = type; fl.l_whence = SEEK_SET; fl.l_start = b; fl.l_len = n;
    int r;
    do r = fcntl(hint_fd, F_OFD_SETLK, &fl); while (r < 0 && errno == EINTR);
    return !r;
}
/* a locker's shared lock on its counter's byte. A sweep holds the byte exclusively for a few system calls while
 * it clears the counter (hint_sweep): that is waited out, 50 ms at most (a sweeper stopped right there), so the
 * count that follows is never the one a sweep is about to clear.
 * Known limit: after the 50 ms the locker counts anyway. A sweeper stopped for longer between its three system
 * calls (SIGSTOP, a starved process) that was clearing a dead process's stale count on this very byte then
 * erases the live count with its exchange: until that locker's unlock other processes are not told of its lock
 * on files of this counter (1 of 1023). It needs the stale count, the same counter and the stall at once. The
 * unlock's decrement then wraps counter and total below zero, on purpose not saturating: a wrapped counter
 * reads as "locks exist" (the safe side), and the next sweep that clears it subtracts the same wrapped value
 * from the total, which is exact again. */
static void hint_byte_shared(uint32_t b)
{
    for (int i = 0; i < 500 && !hint_byte(F_RDLCK, b); i++) {
        if (errno != EAGAIN && errno != EACCES) return;   /* no locks on this file system */
        usleep(100);
    }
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
        (st.st_size >= 4096 || !ftruncate(fd, 4096)) && !fstat(fd, &st) && st.st_size >= 4096)
        p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) { close(fd); return nullptr; }
    if (fd_out) *fd_out = fd; else close(fd);
    return p;
}
static void hint_init(void)   /* flocks_m held */
{
    if (hint_tried) return;
    hint_tried = true;
    char name[64]; snprintf(name, sizeof name, "/titania-%u-flocks", (unsigned)getuid());
    int fd = -1;
    void *p = tt_session_page(name, &fd);
    if (!p) {
        __atomic_store_n(&flocks_any, &flocks_zero, __ATOMIC_RELEASE);   /* this process's locks only */
        return;
    }
    hint_fd = fd;
    __atomic_store_n(&hint_page, (volatile uint32_t *)p, __ATOMIC_RELEASE);
    __atomic_store_n(&flocks_any, (const volatile uint32_t *)p, __ATOMIC_RELEASE);
}
/* flocks_m held: the file has lock records (on: before its first kernel lock) or none left. The order keeps the
 * total (word 0) at or above the sum of the counters even for a process killed in between: the counter's byte
 * first, the total before the counter going up, the counter before the total going down. */
static void hint_set(tt_flocks *l, bool on)
{
    if (l->hinted == on) return;
    l->hinted = on;
    __atomic_add_fetch(&flocks_locked_files, on ? 1 : -1, __ATOMIC_SEQ_CST);
    hint_init();
    uint32_t b = hint_counter(l->dev, l->ino);
    if (on) {
        uint32_t was = __atomic_fetch_add(&hint_local[b], 1, __ATOMIC_SEQ_CST);
        if (!hint_page) return;
        if (!was) hint_byte_shared(b);                      /* first: a sweep must see the count is alive */
        __atomic_add_fetch(&hint_page[0], 1, __ATOMIC_SEQ_CST);
        __atomic_add_fetch(&hint_page[b], 1, __ATOMIC_SEQ_CST);
    } else {
        uint32_t left = __atomic_sub_fetch(&hint_local[b], 1, __ATOMIC_SEQ_CST);
        if (!hint_page) return;
        __atomic_sub_fetch(&hint_page[b], 1, __ATOMIC_SEQ_CST);
        __atomic_sub_fetch(&hint_page[0], 1, __ATOMIC_SEQ_CST);
        if (!left) hint_byte(F_UNLCK, b);
    }
}
/* flocks_m held: clear the counts of processes that died holding locks. The sweep takes a counter's byte
 * exclusively (no live process has a count there then, and none can add one until the byte is free again: a
 * locker takes the byte before it counts), clears the counter and lets go. Then the total: with every counter's
 * byte held exclusively and every counter 0, a total still above 0 (a process killed between its two steps) goes
 * back to 0. (Bug: the sweep only asked whether the byte was held and cleared afterwards by compare-and-swap: a
 * process that unlocked and another that locked the same file in between restored the value read, and the swap
 * erased the live count: transfers on that file were not checked against its lock.) */
static void hint_sweep(void)
{
    if (!hint_page || !__atomic_load_n(&hint_page[0], __ATOMIC_ACQUIRE)) return;
    uint64_t now = tt_tick_ms();
    if (now - __atomic_load_n(&hint_cleaned_ms, __ATOMIC_RELAXED) < 1000) return;
    __atomic_store_n(&hint_cleaned_ms, now, __ATOMIC_RELAXED);
    bool idle = true;
    for (uint32_t b = 1; b < 1024; b++) {
        uint32_t v = __atomic_load_n(&hint_page[b], __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&hint_local[b], __ATOMIC_RELAXED)) { idle = false; continue; }
        if (!v) continue;
        if (!hint_byte(F_WRLCK, b)) { idle = false; continue; }   /* a live holder (or another sweeper) */
        v = __atomic_exchange_n(&hint_page[b], 0, __ATOMIC_SEQ_CST);
        __atomic_sub_fetch(&hint_page[0], v, __ATOMIC_SEQ_CST);
        hint_byte(F_UNLCK, b);
    }
    uint32_t t = __atomic_load_n(&hint_page[0], __ATOMIC_SEQ_CST);
    if (!idle || !t) return;
    for (uint32_t b = 1; b < 1024; b++) if (__atomic_load_n(&hint_page[b], __ATOMIC_SEQ_CST)) return;
    if (!hint_byte(F_WRLCK, 1, 1023)) return;   /* a live holder */
    bool none = true;
    for (uint32_t b = 1; b < 1024 && none; b++) if (__atomic_load_n(&hint_page[b], __ATOMIC_SEQ_CST)) none = false;
    if (none) __atomic_store_n(&hint_page[0], 0, __ATOMIC_SEQ_CST);
    hint_byte(F_UNLCK, 1, 1023);
}
/* without flocks_m: the sweep, when one is due. Every transfer on a file without locks comes through here while
 * any lock exists in the session: the clock is looked at on every 64th call of a thread only. */
static void hint_sweep_due(void)
{
    static __thread uint8_t calls;
    if (++calls & 63) return;
    volatile uint32_t *page = __atomic_load_n(&hint_page, __ATOMIC_ACQUIRE);
    if (!page || !__atomic_load_n(&page[0], __ATOMIC_RELAXED) || tt_tick_ms() - __atomic_load_n(&hint_cleaned_ms, __ATOMIC_RELAXED) < 1000) return;
    FLock g;
    hint_sweep();
}
/* the slow path of io_locked: some process holds locks somewhere. true: the transfer may not run. A file whose
 * counter (cached in the object) is 0 on the hint page and in this process has no locks anywhere: no syscall and no
 * mutex for it (bug: every transfer of every process paid fstat, lseek and the process-wide mutex then). */
__attribute__((noinline)) bool tt_file::io_lock_conflict(tt_object *o, int fd, const OVERLAPPED *ov, bool seek, DWORD n, bool write, ULONG key)
{
    if (__atomic_load_n(&flocks_any, __ATOMIC_ACQUIRE) == &flocks_one) { FLock g; hint_init(); }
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
    if ((!have_st && fstat(fd, &st)) || (!seek && !(write && o->u.file.append) && (p = lseek(fd, 0, SEEK_CUR)) < 0)) return false;
    uint64_t off;
    if (write && o->u.file.append) off = (uint64_t)st.st_size;   /* appends at the end */
    else if (seek) off = (uint64_t)ov->OffsetHigh << 32 | ov->Offset;
    else off = (uint64_t)p;
    uint64_t len = off && n > 0 - off ? 0 - off : n;
    FLock g;
    tt_flocks *l = o->u.file.locks;
    if (!l) for (tt_flocks *f : flocks_files) if (f->dev == st.st_dev && f->ino == st.st_ino) { l = f; break; }
    if (l) for (auto &r : l->r) {
        if (!lk_overlap(off, len, r.off, r.len)) continue;
        bool own = r.owner == o && r.key == key;
        if (write ? !r.excl || !own : r.excl && !own) return true;
    }
    struct flock fl;
    if (others && kernel_range(off, len, &fl)) {
        fl.l_type = write ? F_WRLCK : F_RDLCK;
        int r, kfd = l && l->kfd >= 0 ? l->kfd : fd;
        do r = fcntl(kfd, F_OFD_GETLK, &fl); while (r < 0 && errno == EINTR);
        if (!r && fl.l_type != F_UNLCK) return true;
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
namespace { struct kpt { uint64_t v; bool top; /* v + 2^64 when top: an end at 2^64 */ bool operator<(const kpt &o) const { return top != o.top ? o.top : v < o.v; } bool operator==(const kpt &o) const { return top == o.top && v == o.v; } }; }
static kpt kend(uint64_t off, uint64_t len) { return off && len == 0 - off ? kpt{ 0, true } : kpt{ off + len, false }; }
static int kapply(tt_flocks *l, uint64_t off, uint64_t len)
{
    if (l->kfd < 0 || !len) return 0;
    const kpt start = { off, false }, end = kend(off, len);
    std::vector<kpt> pts = { start, end };
    for (auto &r : l->r) {
        if (!r.len || !lk_overlap(off, len, r.off, r.len)) continue;
        kpt a = { r.off, false }, b = kend(r.off, r.len);
        if (start < a) pts.push_back(a);
        if (b < end) pts.push_back(b);
    }
    std::sort(pts.begin(), pts.end());
    pts.erase(std::unique(pts.begin(), pts.end()), pts.end());
    int res = 0;
    uint64_t run = pts[0].v;                                /* interval starts are never at 2^64 */
    short run_type = -1;
    for (size_t i = 0; i < pts.size(); i++) {
        short t = -2;                                       /* at the end: flushes the last run */
        if (i + 1 < pts.size()) {
            t = F_UNLCK;
            for (auto &r : l->r)
                if (r.len && pts[i].v >= r.off && !lk_after(pts[i].v, r.off, r.len)) { if (r.excl) { t = F_WRLCK; break; } t = F_RDLCK; }
        }
        if (t != run_type) {
            if (run_type >= 0 && kset(l, run, pts[i].v - run /* wraps to 2^64 - run at the top */, run_type)) res = EAGAIN;
            run = pts[i].v; run_type = t;
        }
    }
    return res;
}
/* flocks_m held: 0 granted, 1 held by a handle of this process, 2 held by another process */
static int try_lock(tt_flocks *l, tt_object *o, uint64_t off, uint64_t len, bool excl, ULONG key)
{
    for (auto &r : l->r)
        if (lk_overlap(off, len, r.off, r.len) && (excl || (r.excl && (r.owner != o || r.key != key)))) return 1;
    hint_set(l, true);                                      /* before the kernel lock: transfers elsewhere look */
    l->r.push_back({ o, off, len, excl, key });
    if (kapply(l, off, len)) {                              /* another process: back to what the others say */
        l->r.pop_back();
        kapply(l, off, len);
        if (l->r.empty()) hint_set(l, false);
        return 2;
    }
    return 0;
}
/* the handle is done with locking (its object goes away): its records go, waiters retry */
void tt_flocks_release(tt_object *o)
{
    FLock g;
    tt_flocks *l = o->u.file.locks;
    if (!l) return;
    o->u.file.locks = nullptr;
    std::vector<tt_flock_rec> gone;
    for (size_t i = 0; i < l->r.size();) if (l->r[i].owner == o) { gone.push_back(l->r[i]); l->r.erase(l->r.begin() + (long)i); } else i++;
    if (!--l->handles) {
        for (size_t i = 0; i < flocks_files.size(); i++) if (flocks_files[i] == l) { flocks_files.erase(flocks_files.begin() + (long)i); break; }
        if (l->kfd >= 0) close(l->kfd);                     /* drops its kernel locks */
        hint_set(l, false);
        delete l;
    } else {
        for (auto &r : gone) kapply(l, r.off, r.len);
        if (l->r.empty()) hint_set(l, false);
    }
    fl_wake();
}
/* CancelIo(Ex), the last CloseHandle (iocp.cpp): end matching waiting lock requests (STATUS_CANCELLED); ov is the
 * OVERLAPPED or NtLockFile's IO_STATUS_BLOCK */
bool tt_flocks_cancel(tt_object *o, void *ov, tt_thread *only)
{
    if (!__atomic_load_n(&flocks_nwaits, __ATOMIC_ACQUIRE)) return false;   /* every CloseHandle comes here */
    FLock g;
    bool any = false;
    for (lk_wait *w : flocks_waits)
        if (w->o == o && !w->cancelled && (!ov || (w->ov ? (void *)w->ov : (void *)w->nt.io) == ov) && (!only || w->issuer == only)) { w->cancelled = true; any = true; }
    if (any) fl_wake();
    return any;
}
/* NtLockFile's completion: the IO_STATUS_BLOCK, the event, then the APC (to the issuing thread) or, without one, a
 * packet with the APC context to the handle's completion port */
struct nt_apc { void (WINAPI *fn)(void *, IO_STATUS_BLOCK_ *, ULONG); void *ctx; IO_STATUS_BLOCK_ *io; };
static WINAPI void nt_apc_thunk(ULONG_PTR p) { nt_apc a = *(nt_apc *)p; free((void *)p); a.fn(a.ctx, a.io, 0); }
static void nt_lock_complete(tt_object *o, const lk_nt &nt, NTSTATUS st, tt_thread *issuer, bool sync)
{
    nt.io->Information = 0;
    __atomic_store_n(&nt.io->Status, st, __ATOMIC_RELEASE);
    if (nt.ev) { tt::Ref e = tt::handle(nt.ev, TT_OBJ_EVENT); if (e) tt_event_set(e.get()); }
    if (nt.apc) {
        nt_apc *a = issuer ? (nt_apc *)malloc(sizeof *a) : nullptr;
        if (a) { *a = { (void (WINAPI *)(void *, IO_STATUS_BLOCK_ *, ULONG))nt.apc, nt.ctx, nt.io }; tt_queue_apc(issuer, nt_apc_thunk, (ULONG_PTR)a); }
    } else if (nt.ctx && o->port && !(sync && (o->port_flags & 1))) tt_iocp_post(o->port, o->port_key, nt.ctx, (DWORD)st, 0);
}
static void *lock_waiter(void *arg)
{
    lk_wait *w = (lk_wait *)arg;
    DWORD st;
    fl_lock();
    for (;;) {
        if (w->cancelled) { st = 0xC0000120; /* STATUS_CANCELLED */ break; }
        int r = try_lock(w->l, w->o, w->off, w->len, w->excl, w->key);
        if (!r) { st = 0; break; }
        if (r == 1) fl_wait();
        else fl_pause();
    }
    for (size_t i = 0; i < flocks_waits.size(); i++) if (flocks_waits[i] == w) { flocks_waits.erase(flocks_waits.begin() + (long)i); break; }
    __atomic_store_n(&flocks_nwaits, (int)flocks_waits.size(), __ATOMIC_RELEASE);
    fl_unlock();
    if (w->ov) tt_overlapped_complete(w->o, w->ov, st, 0, false);
    else {   /* the APC goes to the issuer only while it runs; its thread object keeps the structure alive */
        tt_thread *t = w->issuer_obj && !__atomic_load_n(&w->issuer_obj->u.thread.t->finished, __ATOMIC_ACQUIRE) ? w->issuer_obj->u.thread.t : nullptr;
        nt_lock_complete(w->o, w->nt, (NTSTATUS)st, t, false);
    }
    if (w->issuer_obj) tt_object_release(w->issuer_obj);
    tt_object_release(w->o);
    delete w;
    return NULL;
}
/* the file object of a lock call: a data file opened with FILE_READ_DATA or FILE_WRITE_DATA */
static tt::Ref lock_target(HANDLE h)
{
    tt::Ref o = file_handle(h);
    if (!o || o->u.file.fd < 0 || o->u.file.is_dir || o->u.file.pipe || o->u.file.sock || o->u.file.hid || o->u.file.comm) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return tt::Ref();
    }
    DWORD a = tt_handle_access(h);
    if (!a) a = o->u.file.access;                           /* 0: not opened by CreateFile, unchecked */
    if (a && !(a & 3 /* FILE_READ_DATA | FILE_WRITE_DATA */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return tt::Ref(); }
    struct stat st;   /* devices (NUL, CON, ...) take no byte-range locks: ERROR_INVALID_FUNCTION (bug: NUL took them) */
    if (!fstat(o->u.file.fd, &st) && !S_ISREG(st.st_mode)) { tt_set_last_error(1 /* ERROR_INVALID_FUNCTION */); return tt::Ref(); }
    return o;
}
/* ov: LockFileEx's OVERLAPPED, nt: NtLockFile's completion (completed on success; on an overlapped handle a wait
 * pends through it) */
static BOOL lock_range(HANDLE h, uint64_t off, uint64_t len, bool excl, bool wait, OVERLAPPED *ov, const lk_nt *nt = nullptr, ULONG key = 0)
{
    tt::Ref o = lock_target(h);
    if (!o) return FALSE;
    if (off && len > 0 - off) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* wraps around */
    struct stat st;
    if (fstat(o->u.file.fd, &st)) { tt_set_last_error(tt_errno_to_win(errno)); return FALSE; }
    fl_lock();
    tt_flocks *l = o->u.file.locks;
    if (!l) {
        for (tt_flocks *f : flocks_files) if (f->dev == st.st_dev && f->ino == st.st_ino) { l = f; break; }
        if (!l) {
            char p[48]; snprintf(p, sizeof p, "/proc/self/fd/%d", o->u.file.fd);
            int kfd = open(p, O_RDWR | O_CLOEXEC | O_NOCTTY);
            if (kfd < 0) kfd = open(p, O_RDONLY | O_CLOEXEC | O_NOCTTY);
            l = new tt_flocks{ st.st_dev, st.st_ino, 0, kfd, {}, false };
            flocks_files.push_back(l);
        }
        l->handles++;
        o->u.file.locks = l;
    }
    for (;;) {
        int r = try_lock(l, o.get(), off, len, excl, key);
        if (!r) break;
        if (!wait) { fl_unlock(); tt_set_last_error(ERROR_LOCK_VIOLATION); return FALSE; }
        if ((ov || nt) && o->u.file.overlapped) {          /* pends: a native thread waits */
            tt_thread *me = tt_thread_has_teb() ? tt_current() : nullptr;
            tt_object *me_obj = nt && nt->apc && me ? me->handle_obj : nullptr;
            if (me_obj) __atomic_add_fetch(&me_obj->refs, 1, __ATOMIC_ACQ_REL);
            lk_wait *w = new lk_wait{ l, o.get(), ov, nt ? *nt : lk_nt{}, off, len, excl, key, me, me_obj, false };
            __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
            if (ov) {
                tt_overlapped_start(ov);
                ov->InternalHigh = 0;
                __atomic_store_n(&ov->Internal, (ULONG_PTR)0x103 /* STATUS_PENDING */, __ATOMIC_RELEASE);
            }
            flocks_waits.push_back(w);
            __atomic_store_n(&flocks_nwaits, (int)flocks_waits.size(), __ATOMIC_RELEASE);
            pthread_t th; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setstacksize(&a, 64 << 10);
            pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
            int e = pthread_create(&th, &a, lock_waiter, w);
            pthread_attr_destroy(&a);
            if (e) {
                flocks_waits.pop_back();
                __atomic_store_n(&flocks_nwaits, (int)flocks_waits.size(), __ATOMIC_RELEASE);
                fl_unlock();
                if (me_obj) tt_object_release(me_obj);
                if (ov) __atomic_store_n(&ov->Internal, (ULONG_PTR)0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */, __ATOMIC_RELEASE);
                tt_object_release(o.get()); delete w;
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            fl_unlock();
            tt_set_last_error(ERROR_IO_PENDING);
            return FALSE;
        }
        if (r == 1) fl_wait();                              /* a handle of this process holds it */
        else fl_pause();                                    /* another process: no wakeup, poll */
    }
    fl_unlock();
    if (ov) { tt_overlapped_start(ov); tt_overlapped_complete(o.get(), ov, 0, 0, true); }   /* event, completion port */
    else if (nt) nt_lock_complete(o.get(), *nt, 0, tt_thread_has_teb() ? tt_current() : nullptr, true);
    return TRUE;
}
static BOOL unlock_range(HANDLE h, uint64_t off, uint64_t len, ULONG key = 0)
{
    tt::Ref o = lock_target(h);
    if (!o) return FALSE;
    FLock g;
    tt_flocks *l = o->u.file.locks;
    long hit = -1;   /* an exclusive lock goes before a shared one on the same range (Windows) */
    for (size_t i = 0; l && i < l->r.size(); i++) {
        tt_flock_rec &r = l->r[i];
        if (r.owner == o.get() && r.off == off && r.len == len && r.key == key && (hit < 0 || r.excl)) { hit = (long)i; if (r.excl) break; }
    }
    if (hit >= 0) {
        l->r.erase(l->r.begin() + hit);
        kapply(l, off, len);
        if (l->r.empty()) hint_set(l, false);
        fl_wake();
        return TRUE;
    }
    tt_set_last_error(158 /* ERROR_NOT_LOCKED */);
    return FALSE;
}
static uint64_t u64(DWORD lo, DWORD hi) { return (uint64_t)hi << 32 | lo; }
/* LockFile: exclusive, fails at once */
static WINAPI BOOL tt_LockFile(HANDLE h, DWORD lo, DWORD hi, DWORD nlo, DWORD nhi) { return lock_range(h, u64(lo, hi), u64(nlo, nhi), true, false, nullptr); }
static WINAPI BOOL tt_UnlockFile(HANDLE h, DWORD lo, DWORD hi, DWORD nlo, DWORD nhi) { return unlock_range(h, u64(lo, hi), u64(nlo, nhi)); }
static void overlapped_done(OVERLAPPED *o)
{
    o->Internal = 0; o->InternalHigh = 0;
    if (o->hEvent) ((BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "SetEvent"))(o->hEvent);
}
static WINAPI BOOL tt_LockFileEx(HANDLE h, DWORD flags, DWORD reserved, DWORD nlo, DWORD nhi, OVERLAPPED *o)
{
    if (!o || reserved || (flags & ~3u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return lock_range(h, u64(o->Offset, o->OffsetHigh), u64(nlo, nhi), flags & 2 /* LOCKFILE_EXCLUSIVE_LOCK */, !(flags & 1 /* FAIL_IMMEDIATELY */), o);
}
static WINAPI BOOL tt_UnlockFileEx(HANDLE h, DWORD reserved, DWORD nlo, DWORD nhi, OVERLAPPED *o)
{
    if (!o || reserved) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BOOL ok = unlock_range(h, u64(o->Offset, o->OffsetHigh), u64(nlo, nhi));
    if (ok) overlapped_done(o);
    return ok;
}
/* NtLockFile/NtUnlockFile: the same locks with a key. A request that fails at once leaves the IO_STATUS_BLOCK and
 * the event alone (the I/O manager writes neither for a synchronous error); the event is reset on entry. Bad
 * pointers are STATUS_ACCESS_VIOLATION (the system service's probe), a handle of another type
 * STATUS_OBJECT_TYPE_MISMATCH. The last error is not touched. */
static NTSTATUS lock_status(DWORD e, NTSTATUS conflict)
{
    switch (e) {
    case ERROR_LOCK_VIOLATION: return conflict;
    case 158: return (NTSTATUS)0xC000007E;               /* ERROR_NOT_LOCKED -> STATUS_RANGE_NOT_LOCKED */
    case ERROR_IO_PENDING: return (NTSTATUS)0x103;        /* STATUS_PENDING */
    case ERROR_INVALID_HANDLE: return (NTSTATUS)0xC0000008;
    case ERROR_ACCESS_DENIED: return (NTSTATUS)0xC0000022;
    case ERROR_INVALID_PARAMETER: return (NTSTATUS)0xC000000D;
    case ERROR_NOT_ENOUGH_MEMORY: return (NTSTATUS)0xC000009A;
    default: return (NTSTATUS)0xC0000001;                 /* STATUS_UNSUCCESSFUL */
    }
}
static NTSTATUS nt_lock_handle(HANDLE h)
{
    if (tt::handle(h, TT_OBJ_FILE)) return 0;
    return tt::handle(h, 0) ? (NTSTATUS)0xC0000024 /* STATUS_OBJECT_TYPE_MISMATCH */ : (NTSTATUS)0xC0000008 /* STATUS_INVALID_HANDLE */;
}
static WINAPI NTSTATUS tt_NtLockFile(HANDLE h, HANDLE ev, void *apc, void *ctx, IO_STATUS_BLOCK_ *io, const LARGE_INTEGER_ *off,
                                     const LARGE_INTEGER_ *len, ULONG key, BOOLEAN fail_now, BOOLEAN excl)
{
    if (NTSTATUS st = nt_lock_handle(h)) return st;
    if (!io || !off || !len) return (NTSTATUS)0xC0000005;   /* STATUS_ACCESS_VIOLATION */
    if (apc) { tt::Ref f = tt::handle(h, TT_OBJ_FILE); if (f && f->port) return (NTSTATUS)0xC000000D; }   /* an APC and a port: STATUS_INVALID_PARAMETER */
    if (ev) {
        tt::Ref e = tt::handle(ev, 0);
        if (!e) return (NTSTATUS)0xC0000008;
        if (e->type != TT_OBJ_EVENT) return (NTSTATUS)0xC0000024;
        tt_event_reset(e.get());
    }
    DWORD saved = tt_get_last_error();
    lk_nt nt = { io, ev, apc, ctx };
    BOOL ok = lock_range(h, (uint64_t)off->QuadPart, (uint64_t)len->QuadPart, excl, !fail_now, nullptr, &nt, key);
    NTSTATUS st = ok ? 0 : lock_status(tt_get_last_error(), (NTSTATUS)0xC0000055 /* STATUS_LOCK_NOT_GRANTED */);
    tt_set_last_error(saved);
    return st;
}
static WINAPI NTSTATUS tt_NtUnlockFile(HANDLE h, IO_STATUS_BLOCK_ *io, const LARGE_INTEGER_ *off, const LARGE_INTEGER_ *len, ULONG key)
{
    if (NTSTATUS st = nt_lock_handle(h)) return st;
    if (!io || !off || !len) return (NTSTATUS)0xC0000005;
    DWORD saved = tt_get_last_error();
    BOOL ok = unlock_range(h, (uint64_t)off->QuadPart, (uint64_t)len->QuadPart, key);
    NTSTATUS st = ok ? 0 : lock_status(tt_get_last_error(), (NTSTATUS)0xC0000054);
    tt_set_last_error(saved);
    if (ok) { io->Information = 0; io->Status = 0; }
    return st;
}
TT_EXPORTS("ntdll", file_nt_lock, TT_X(NtLockFile), TT_X(NtUnlockFile),
    { "ZwLockFile", (void *)tt_NtLockFile }, { "ZwUnlockFile", (void *)tt_NtUnlockFile })

TT_EXPORTS("kernel32", file_lock, TT_X(LockFile), TT_X(UnlockFile), TT_X(LockFileEx), TT_X(UnlockFileEx))
