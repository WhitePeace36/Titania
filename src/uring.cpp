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
 *  - TITANIA_IO_URING=0 turns it off, =always skips the RWF_NOWAIT attempt (tests)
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
constexpr DWORD ST_PENDING = 0x103, ST_CANCELLED = 0xC0000120, ST_END_OF_FILE = 0xC0000011;

void *tt_uring_reaper(void *);

namespace {
struct op {
    tt_object *o; OVERLAPPED_ *ov; HANDLE h; DWORD n; bool write;
    completion_t apc; tt_thread *thread;   /* the issuing thread: the ReadFileEx APC goes there (pinned then) */
    /* readiness requests (pipes, devices: tt_uring_poll): poll, then ready() transfers */
    int fd = -1; short events = 0;
    bool (*ready)(void *ctx, int revents, DWORD *status, DWORD *bytes) = nullptr;
    void (*done)(void *ctx) = nullptr;
    void *ctx = nullptr;
    bool cancelled = false;   /* CancelIo(Ex) asked (lock): a readiness request is not polled again */
    uint64_t issuer = tt_issuer();   /* CancelIo matches it (review 100 F3: the bare pointer matched a recycled thread) */
};
struct ring {
    int fd = -1;
    unsigned *sq_head, *sq_tail, sq_mask, sq_entries, *sq_array;
    io_uring_sqe *sqes;
    unsigned *cq_head, *cq_tail, cq_mask;
    io_uring_cqe *cqes;
};
ring R;
int state;                 /* 0 untried, 1 ready, -1 unavailable */
bool always;               /* TITANIA_IO_URING=always: skip the RWF_NOWAIT attempt (tests: every request pends) */
pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;   /* submissions, setup, the pending list */
std::vector<op *> pending;

int setup_locked(void)
{
    if (state) return state;
    state = -1;
    const char *e = getenv("TITANIA_IO_URING");
    if (e && !strcmp(e, "0")) return state;   /* TITANIA_IO_URING=0: the synchronous path */
    always = e && !strcmp(e, "always");
    io_uring_params p = {};
    int fd = (int)syscall(SYS_io_uring_setup, 256, &p);
    if (fd < 0) { TT_TRACE("io_uring unavailable (%s): synchronous file I/O\n", strerror(errno)); return state; }
    size_t sq_sz = p.sq_off.array + p.sq_entries * sizeof(unsigned), cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(io_uring_cqe);
    bool single = p.features & IORING_FEAT_SINGLE_MMAP;
    if (single && cq_sz > sq_sz) sq_sz = cq_sz;
    uint8_t *sq = (uint8_t *)mmap(NULL, sq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQ_RING);
    uint8_t *cq = single ? sq : (uint8_t *)mmap(NULL, cq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_CQ_RING);
    io_uring_sqe *sqes = (io_uring_sqe *)mmap(NULL, p.sq_entries * sizeof(io_uring_sqe), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQES);
    if (sq == MAP_FAILED || cq == MAP_FAILED || sqes == MAP_FAILED || !(p.features & IORING_FEAT_NODROP)) { close(fd); return state; }
    R.fd = fd;
    R.sq_head = (unsigned *)(sq + p.sq_off.head); R.sq_tail = (unsigned *)(sq + p.sq_off.tail);
    R.sq_mask = *(unsigned *)(sq + p.sq_off.ring_mask); R.sq_entries = p.sq_entries; R.sq_array = (unsigned *)(sq + p.sq_off.array);
    R.sqes = sqes;
    R.cq_head = (unsigned *)(cq + p.cq_off.head); R.cq_tail = (unsigned *)(cq + p.cq_off.tail);
    R.cq_mask = *(unsigned *)(cq + p.cq_off.ring_mask); R.cqes = (io_uring_cqe *)(cq + p.cq_off.cqes);
    pthread_t th; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 128 << 10);
    if (pthread_create(&th, &a, tt_uring_reaper, NULL)) { pthread_attr_destroy(&a); close(fd); R.fd = -1; return state; }
    pthread_attr_destroy(&a);
    state = 1;
    return state;
}

#ifndef __NR_cachestat
#define __NR_cachestat 451   /* the same number on x86-64 and i386 (Linux 6.5) */
#endif
struct cs_range { uint64_t off, len; };
struct cs_stat { uint64_t nr_cache, nr_dirty, nr_writeback, nr_evicted, nr_recently_evicted; };
bool no_cachestat;   /* the kernel has no cachestat (ENOSYS): memory file systems only */

/* A file system without RWF_NOWAIT for reads (tmpfs, ramfs, FUSE, NFS, ...): can [off, off + n)
 * be read without waiting for a disk? A memory file system always can; elsewhere cachestat says
 * whether every page of the range (clipped at the end of the file) is in the page cache. Bug: the
 * read went to the ring whatever the answer, so on tmpfs an overlapped ReadFile of data just
 * written returned ERROR_IO_PENDING where btrfs/ext4 (and Windows, from its cache) complete at once. */
bool readable_now(int fd, uint64_t off, DWORD n)
{
    struct statfs sf;
    if (!fstatfs(fd, &sf) && ((uint32_t)sf.f_type == TMPFS_MAGIC || (uint32_t)sf.f_type == RAMFS_MAGIC)) return true;   /* f_type: int on i386 */
    struct stat st;
    if (fstat(fd, &st) < 0) return false;
    if (!n || off >= (uint64_t)st.st_size) return true;   /* nothing to read: the end of the file at once */
    uint64_t end = off + n < (uint64_t)st.st_size ? off + n : (uint64_t)st.st_size;
    if (__atomic_load_n(&no_cachestat, __ATOMIC_RELAXED)) return false;
    cs_range cr = { off, end - off }; cs_stat cs = {};
    if (syscall(__NR_cachestat, fd, &cr, &cs, 0) < 0) {
        if (errno == ENOSYS) __atomic_store_n(&no_cachestat, true, __ATOMIC_RELAXED);
        return false;
    }
    uint64_t pg = (uint64_t)sysconf(_SC_PAGESIZE);
    return cs.nr_cache >= (end + pg - 1) / pg - off / pg;
}

/* lock held: queue one SQE and submit it */
bool submit_locked(uint8_t opcode, int fd, void *addr, unsigned len, uint64_t off, uint64_t user, unsigned poll_events = 0)
{
    unsigned tail = *R.sq_tail;
    if (tail - __atomic_load_n(R.sq_head, __ATOMIC_ACQUIRE) >= R.sq_entries) return false;   /* cannot happen: submitted at once */
    unsigned idx = tail & R.sq_mask;
    io_uring_sqe *s = &R.sqes[idx];
    memset(s, 0, sizeof *s);
    s->opcode = opcode; s->fd = fd; s->addr = (uint64_t)(uintptr_t)addr; s->len = len; s->off = off; s->user_data = user;
    if (opcode == IORING_OP_POLL_ADD) s->poll32_events = poll_events;
    R.sq_array[idx] = idx;
    __atomic_store_n(R.sq_tail, tail + 1, __ATOMIC_RELEASE);
    for (;;) {
        int r = (int)syscall(SYS_io_uring_enter, R.fd, 1, 0, 0, NULL, 0);
        if (r >= 0) return true;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EBUSY) { usleep(50); continue; }   /* out of kernel resources: completions free them */
        return false;
    }
}

DWORD status_to_error(DWORD st)
{
    typedef DWORD (WINAPI *conv_t)(LONG);
    static conv_t conv = (conv_t)tt_builtin_lookup("ntdll", "RtlNtStatusToDosError");
    return conv ? conv((LONG)st) : 31;
}

tt_thread *tt_current_or_null(void) { return tt_thread_has_teb() ? tt_current() : NULL; }
struct apc_data { completion_t fn; DWORD err, bytes; void *ov; };
WINAPI void apc_thunk(ULONG_PTR p)
{
    apc_data *a = (apc_data *)p;
    completion_t fn = a->fn; DWORD err = a->err, bytes = a->bytes; void *ov = a->ov;
    free(a);
    fn(err, bytes, ov);
}

void finish(op *x, DWORD status, DWORD bytes)
{
    if (x->apc && x->thread) {   /* ReadFileEx/WriteFileEx: the OVERLAPPED and an APC; hEvent belongs to the program */
        x->ov->InternalHigh = bytes;
        __atomic_store_n(&x->ov->Internal, (ULONG_PTR)status, __ATOMIC_RELEASE);
        syscall(SYS_futex, (uint32_t *)&x->ov->Internal, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL, NULL, 0);
        apc_data *a = (apc_data *)malloc(sizeof *a);
        a->fn = x->apc; a->err = status == ST_END_OF_FILE ? 38 /* ERROR_HANDLE_EOF */ : status ? status_to_error(status) : 0; a->bytes = bytes; a->ov = x->ov;
        tt_queue_apc(x->thread, apc_thunk, (ULONG_PTR)a);
    } else tt_overlapped_complete(x->o, x->ov, status, bytes, false);
}
}

void *tt_uring_reaper(void *)
{
    pthread_setname_np(pthread_self(), "tt-io_uring");
    for (;;) {
        unsigned head = *R.cq_head, tail = __atomic_load_n(R.cq_tail, __ATOMIC_ACQUIRE);
        if (head == tail) {
            int r = (int)syscall(SYS_io_uring_enter, R.fd, 0, 1, IORING_ENTER_GETEVENTS, NULL, 0);
            if (r < 0 && errno != EINTR && errno != EAGAIN && errno != EBUSY) { TT_TRACE("io_uring_enter: %s\n", strerror(errno)); usleep(1000); }
            continue;
        }
        for (; head != tail; head++) {
            io_uring_cqe c = R.cqes[head & R.cq_mask];
            __atomic_store_n(R.cq_head, head + 1, __ATOMIC_RELEASE);
            op *x = (op *)(uintptr_t)c.user_data;
            if (!x) continue;   /* an ASYNC_CANCEL's own completion */
            if (x->ready) {   /* a readiness request: transfer now, or poll again */
                DWORD status = ST_CANCELLED, bytes = 0;
                bool fin = true;
                if (__atomic_load_n(&x->cancelled, __ATOMIC_RELAXED)) fin = true;   /* cancelled: no transfer (status stays CANCELLED) */
                else if (c.res >= 0) fin = x->ready(x->ctx, c.res, &status, &bytes);
                else if (c.res != -ECANCELED && c.res != -EINTR) status = 0xC0000185;   /* STATUS_IO_DEVICE_ERROR */
                if (!fin) {
                    tt::ScopedLock l(lock);
                    bool still = false;
                    for (op *y : pending) if (y == x) still = true;
                    if (still && !x->cancelled && submit_locked(IORING_OP_POLL_ADD, x->fd, NULL, 0, 0, (uint64_t)(uintptr_t)x, (unsigned)x->events)) continue;
                    status = ST_CANCELLED;   /* cancelled while it was being serviced (bug: the cancel found the poll
                                              * already completed, matched nothing, and the poll was armed again: the
                                              * request never completed) */
                }
                {
                    tt::ScopedLock l(lock);
                    for (size_t i = 0; i < pending.size(); i++) if (pending[i] == x) { pending[i] = pending.back(); pending.pop_back(); break; }
                }
                finish(x, status, bytes);
                if (x->done) x->done(x->ctx);
                tt_object_release(x->o);
                delete x;
                continue;
            }
            {
                tt::ScopedLock l(lock);
                for (size_t i = 0; i < pending.size(); i++) if (pending[i] == x) { pending[i] = pending.back(); pending.pop_back(); break; }
            }
            DWORD status, bytes = 0;
            if (c.res >= 0) { bytes = (DWORD)c.res; status = (c.res == 0 && x->n && !x->write) ? ST_END_OF_FILE : 0; }
            else if (c.res == -ECANCELED || c.res == -EINTR) status = ST_CANCELLED;
            else status = 0xC0000000 | 0x185;   /* STATUS_IO_DEVICE_ERROR, refined below */
            if (c.res == -ENOSPC) status = 0xC000007F;        /* STATUS_DISK_FULL */
            else if (c.res == -EBADF) status = 0xC0000008;   /* STATUS_INVALID_HANDLE */
            else if (c.res == -EFAULT) status = 0xC0000005;  /* STATUS_ACCESS_VIOLATION */
            finish(x, status, bytes);
            tt_object_release(x->o);
            delete x;
        }
    }
    return NULL;
}

/* ReadFile/WriteFile(Ex) with an OVERLAPPED on a seekable file of an overlapped handle.
 * Returns 1 (completed at once: *done set, the OVERLAPPED completed or the APC queued), 0 (failed
 * now, error set), -1 (pending: ERROR_IO_PENDING set), -2 (no io_uring: use the old path). */
int tt_uring_file_io(HANDLE h, tt_object *o, void *ovp, void *buf, DWORD n, bool write, DWORD *done, completion_t apc)
{
    OVERLAPPED_ *ov = (OVERLAPPED_ *)ovp;
    if (__atomic_load_n(&state, __ATOMIC_ACQUIRE) <= 0) {
        tt::ScopedLock l(lock);
        if (setup_locked() < 0) return -2;
    }
    int fd = o->u.file.fd;
    uint64_t off = (uint64_t)ov->OffsetHigh << 32 | ov->Offset;
    struct iovec iov = { buf, n };
    ssize_t r = -1;
    errno = EAGAIN;
    if (!always) do r = write ? pwritev2(fd, &iov, 1, (off_t)off, RWF_NOWAIT) : preadv2(fd, &iov, 1, (off_t)off, RWF_NOWAIT);
    while (r < 0 && errno == EINTR);
    /* Writes stay synchronous: into the page cache they take microseconds, while a trip through
     * io_uring's workers (buffered writes that cannot be done without blocking, btrfs often says
     * so) takes tens; the RWF_NOWAIT attempt only saves the second syscall. Reads that would block
     * on the disk go to the ring. */
    if (r < 0 && write && !always && (errno == EAGAIN || errno == EOPNOTSUPP)) { do r = pwrite(fd, buf, n, (off_t)off); while (r < 0 && errno == EINTR); }
    if (r < 0 && !write && !always && errno == EOPNOTSUPP) {   /* no RWF_NOWAIT for reads on this file system */
        if (readable_now(fd, off, n)) do r = pread(fd, buf, n, (off_t)off); while (r < 0 && errno == EINTR);
        else errno = EAGAIN;   /* would wait for the disk (or cannot tell): async */
    }
    if (r < 0 && errno == EOPNOTSUPP) errno = EAGAIN;
    if (r >= 0) {
        DWORD status = (r == 0 && n && !write) ? ST_END_OF_FILE : 0;
        if (done) *done = (DWORD)r;
        op x = { o, ov, h, n, write, apc, tt_current() };
        if (status) {   /* at the end of the file: pending, completing with STATUS_END_OF_FILE (Windows 8+) */
            finish(&x, status, 0);
            tt_set_last_error(997 /* ERROR_IO_PENDING */);
            return -1;
        }
        if (apc) finish(&x, 0, (DWORD)r); else tt_overlapped_complete(o, ov, 0, (DWORD)r, true);
        return 1;
    }
    if (errno != EAGAIN) { tt_set_last_error(tt_errno_to_win(errno)); if (done) *done = 0; return 0; }
    if (apc) tt_thread_pin(tt_current());   /* the APC goes to it later, whenever the request completes */
    op *x = new op{ o, ov, h, n, write, apc, tt_current() };
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    ov->InternalHigh = 0;
    __atomic_store_n(&ov->Internal, (ULONG_PTR)ST_PENDING, __ATOMIC_RELEASE);
    {
        tt::ScopedLock l(lock);
        pending.push_back(x);
        if (!submit_locked(write ? IORING_OP_WRITE : IORING_OP_READ, fd, buf, n, off, (uint64_t)(uintptr_t)x)) {
            pending.pop_back();
            tt_object_release(o); delete x;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
    }
    if (done) *done = 0;
    tt_set_last_error(997 /* ERROR_IO_PENDING */);
    return -1;
}

/* A request on a non-seekable fd (pipe, device, a listening socket) that is not ready yet: a
 * one-shot IORING_OP_POLL_ADD instead of a thread per operation. When the fd is ready the reaper
 * calls ready(), which transfers (non-blocking) and returns false if another reader got there
 * first; then it polls again. done(ctx) runs after the completion. false: no io_uring. */
bool tt_uring_poll(HANDLE h, tt_object *o, void *ovp, int fd, short events, completion_t apc,
                   bool (*ready)(void *, int, DWORD *, DWORD *), void (*done)(void *), void *ctx)
{
    if (__atomic_load_n(&state, __ATOMIC_ACQUIRE) <= 0) {
        tt::ScopedLock l(lock);
        if (setup_locked() < 0) return false;
    }
    OVERLAPPED_ *ov = (OVERLAPPED_ *)ovp;
    op *x = new op{ o, ov, h, 0, false, apc, tt_current_or_null() };
    x->fd = fd; x->events = events; x->ready = ready; x->done = done; x->ctx = ctx;
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    ov->InternalHigh = 0;
    __atomic_store_n(&ov->Internal, (ULONG_PTR)ST_PENDING, __ATOMIC_RELEASE);
    tt::ScopedLock l(lock);
    pending.push_back(x);
    if (!submit_locked(IORING_OP_POLL_ADD, fd, NULL, 0, 0, (uint64_t)(uintptr_t)x, (unsigned)events)) {
        pending.pop_back();
        tt_object_release(o); delete x;
        return false;
    }
    return true;
}

/* CancelIo/CancelIoEx: true if a pending request of the object matched (only: issued by that thread) */
bool tt_uring_cancel(HANDLE h, tt_object *o, void *ov, tt_thread *only)
{
    (void)h;
    if (__atomic_load_n(&state, __ATOMIC_ACQUIRE) <= 0) return false;
    bool any = false;
    tt::ScopedLock l(lock);
    for (op *x : pending)
        if (x->o == o && (!ov || x->ov == ov) && (!only || x->issuer == only->serial) && !x->cancelled) {
            __atomic_store_n(&x->cancelled, true, __ATOMIC_RELAXED);   /* a second CancelIoEx of it finds nothing (ERROR_NOT_FOUND), as on Windows */
            submit_locked(IORING_OP_ASYNC_CANCEL, -1, (void *)x, 0, 0, 0);
            any = true;
        }
    return any;
}
