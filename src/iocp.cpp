/*
 * I/O completion ports and asynchronous I/O on pipes, sockets and character devices.
 *
 * A port is a packet queue (mutex + condition variable): native threads (the child-process
 * monitor, async I/O workers) post to it without touching a TEB.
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
 */
#include "titania.h"
#include "hid.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <time.h>
#include <unistd.h>
#include <deque>
#include <vector>

typedef struct { ULONG_PTR Internal, InternalHigh; union { struct { DWORD Offset, OffsetHigh; }; void *Pointer; }; HANDLE hEvent; } OVERLAPPED_;
constexpr DWORD ST_PENDING = 0x103, ST_CANCELLED = 0xC0000120, ST_PIPE_BROKEN = 0xC000014B, ST_END_OF_FILE = 0xC0000011;

namespace {
struct packet { ULONG_PTR key; void *ov; DWORD status; ULONG_PTR bytes; };
struct port {
    pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t c;
    std::deque<packet> q;
    bool closed = false;   /* its last handle was closed: waiters return ERROR_ABANDONED_WAIT_0 */
    port() { pthread_condattr_t a; pthread_condattr_init(&a); pthread_condattr_setclock(&a, CLOCK_MONOTONIC); pthread_cond_init(&c, &a); pthread_condattr_destroy(&a); }
    ~port() { pthread_cond_destroy(&c); }
};
port *port_of(tt_object *o) { return o && o->type == TT_OBJ_IOCP ? (port *)o->u.iocp.port : NULL; }
DWORD status_to_error(DWORD st)
{
    typedef DWORD (WINAPI *conv_t)(LONG);
    static conv_t conv = (conv_t)tt_builtin_lookup("ntdll", "RtlNtStatusToDosError");
    return conv ? conv((LONG)st) : 31;
}
/* wait for one packet; false on timeout (*abandoned: the port was closed meanwhile) */
bool pop(port *p, DWORD ms, packet *out, size_t max, size_t *got, bool *abandoned)
{
    *abandoned = false;
    struct timespec dl;
    if (ms != 0xFFFFFFFF) { clock_gettime(CLOCK_MONOTONIC, &dl); dl.tv_sec += ms / 1000; dl.tv_nsec += (long)(ms % 1000) * 1000000; if (dl.tv_nsec >= 1000000000) { dl.tv_sec++; dl.tv_nsec -= 1000000000; } }
    pthread_mutex_lock(&p->m);
    while (p->q.empty()) {
        if (p->closed) { *abandoned = true; break; }
        if (ms == 0) break;
        int r = ms == 0xFFFFFFFF ? pthread_cond_wait(&p->c, &p->m) : pthread_cond_timedwait(&p->c, &p->m, &dl);
        if (r == ETIMEDOUT) break;
    }
    size_t n = 0;
    while (n < max && !p->q.empty()) { out[n++] = p->q.front(); p->q.pop_front(); }
    pthread_mutex_unlock(&p->m);
    *got = n;
    return n > 0;
}
}

void tt_iocp_post(tt_object *o, ULONG_PTR key, void *ov, DWORD status, ULONG_PTR bytes)
{
    port *p = port_of(o);
    if (!p) return;
    pthread_mutex_lock(&p->m);
    p->q.push_back({ key, ov, status, bytes });
    pthread_cond_signal(&p->c);
    pthread_mutex_unlock(&p->m);
}
void tt_iocp_destroy(tt_object *o) { delete port_of(o); o->u.iocp.port = NULL; }
/* sync.cpp: the last handle of the port was closed: threads waiting on it return */
void tt_iocp_last_close(tt_object *o)
{
    port *p = port_of(o);
    if (!p) return;
    pthread_mutex_lock(&p->m);
    p->closed = true;
    pthread_cond_broadcast(&p->c);
    pthread_mutex_unlock(&p->m);
}

void tt_overlapped_complete(tt_object *o, void *ovp, DWORD status, ULONG_PTR bytes, bool sync_success)
{
    OVERLAPPED_ *ov = (OVERLAPPED_ *)ovp;
    ov->InternalHigh = bytes;
    __atomic_store_n(&ov->Internal, (ULONG_PTR)status, __ATOMIC_RELEASE);
    syscall(SYS_futex, (uint32_t *)&ov->Internal, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL, NULL, 0);
    bool no_port = (uintptr_t)ov->hEvent & 1;   /* the low bit of hEvent: do not queue a packet */
    HANDLE ev = (HANDLE)((uintptr_t)ov->hEvent & ~(uintptr_t)1);
    if (ev) {
        tt::Ref e = tt::handle(ev, TT_OBJ_EVENT);
        if (e) tt_event_set(e.get());
    }
    if (o && o->port && !no_port && !(sync_success && (o->port_flags & 1))) tt_iocp_post(o->port, o->port_key, ov, status, bytes);
}

void tt_overlapped_start(void *ovp)
{
    HANDLE ev = (HANDLE)((uintptr_t)((OVERLAPPED_ *)ovp)->hEvent & ~(uintptr_t)1);
    if (!ev) return;
    tt::Ref e = tt::handle(ev, TT_OBJ_EVENT);
    if (e) tt_event_reset(e.get());
}

/* ================================================================== ports */

static WINAPI HANDLE tt_CreateIoCompletionPort(HANDLE file, HANDLE existing, ULONG_PTR key, DWORD threads)
{
    (void)threads;
    if (file == (HANDLE)(LONG_PTR)-1) {
        if (existing) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
        tt_object *o = tt_object_new(TT_OBJ_IOCP);
        o->u.iocp.port = new port();
        return tt_handle_alloc(o);
    }
    tt::Ref f = tt::handle(file, 0);
    if (!f || (f->type != TT_OBJ_FILE && f->type != TT_OBJ_SOCKET)) { tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    if (f->port) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    HANDLE ret = existing;
    tt_object *p;
    if (existing) {
        p = tt_handle_get(existing, TT_OBJ_IOCP);   /* the association keeps this reference */
        if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    } else {
        p = tt_object_new(TT_OBJ_IOCP);
        p->u.iocp.port = new port();
        __atomic_add_fetch(&p->refs, 1, __ATOMIC_ACQ_REL);
        ret = tt_handle_alloc(p);
    }
    f->port_key = key;
    __atomic_store_n(&f->port, p, __ATOMIC_RELEASE);
    return ret;
}
static WINAPI BOOL tt_GetQueuedCompletionStatus(HANDLE h, DWORD *bytes, ULONG_PTR *key, OVERLAPPED_ **ov, DWORD ms)
{
    tt::Ref o = tt::handle(h, TT_OBJ_IOCP);
    if (!o || !bytes || !key || !ov) { tt_set_last_error(o ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE); return FALSE; }
    packet pk; size_t n; bool ab;
    if (!pop(port_of(o.get()), ms, &pk, 1, &n, &ab)) { *ov = NULL; tt_set_last_error(ab ? 735 /* ERROR_ABANDONED_WAIT_0 */ : WAIT_TIMEOUT); return FALSE; }
    *bytes = (DWORD)pk.bytes; *key = pk.key; *ov = (OVERLAPPED_ *)pk.ov;
    if (pk.status && pk.status != ST_PENDING) { tt_set_last_error(status_to_error(pk.status)); return FALSE; }
    return TRUE;
}
struct OVERLAPPED_ENTRY_ { ULONG_PTR lpCompletionKey; OVERLAPPED_ *lpOverlapped; ULONG_PTR Internal; DWORD dwNumberOfBytesTransferred; };
static WINAPI BOOL tt_GetQueuedCompletionStatusEx(HANDLE h, OVERLAPPED_ENTRY_ *e, ULONG count, ULONG *removed, DWORD ms, BOOL alertable)
{
    (void)alertable;
    tt::Ref o = tt::handle(h, TT_OBJ_IOCP);
    if (!o || !e || !count || !removed) { tt_set_last_error(o ? ERROR_INVALID_PARAMETER : ERROR_INVALID_HANDLE); return FALSE; }
    std::vector<packet> pk(count); size_t n; bool ab;
    if (!pop(port_of(o.get()), ms, pk.data(), count, &n, &ab)) { *removed = 0; tt_set_last_error(ab ? 735 /* ERROR_ABANDONED_WAIT_0 */ : WAIT_TIMEOUT); return FALSE; }
    for (size_t i = 0; i < n; i++) { e[i].lpCompletionKey = pk[i].key; e[i].lpOverlapped = (OVERLAPPED_ *)pk[i].ov; e[i].Internal = pk[i].status; e[i].dwNumberOfBytesTransferred = (DWORD)pk[i].bytes; }
    *removed = (ULONG)n;
    return TRUE;
}
static WINAPI BOOL tt_PostQueuedCompletionStatus(HANDLE h, DWORD bytes, ULONG_PTR key, OVERLAPPED_ *ov)
{
    tt::Ref o = tt::handle(h, TT_OBJ_IOCP);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_iocp_post(o.get(), key, ov, 0, bytes);
    return TRUE;
}
static WINAPI BOOL tt_SetFileCompletionNotificationModes(HANDLE h, UCHAR flags)
{
    tt::Ref o = tt::handle(h, 0);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    o->port_flags = flags;
    return TRUE;
}

/* ================================================================== async transfers */

namespace {
typedef void (WINAPI *completion_t)(DWORD, DWORD, void *);
struct pending { tt_object *o; OVERLAPPED_ *ov; void *buf; DWORD n; bool write; int cancel; HANDLE h; int listen_fd = -1;
                 completion_t apc = nullptr; tt_thread *thread = nullptr; tt_thread *issuer = nullptr; };
pthread_mutex_t pend_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<pending *> pend;

DWORD errno_status(int e) { return e == EPIPE || e == ECONNRESET ? ST_PIPE_BROKEN : e == EAGAIN ? ST_PENDING : 0xC0000185; /* STATUS_IO_DEVICE_ERROR */ }
/* one transfer attempt on a ready fd: true when it finished (status/bytes set) */
bool transfer(int fd, pending *p, DWORD *status, DWORD *bytes)
{
    ssize_t r;
    do r = p->write ? write(fd, p->buf, p->n) : read(fd, p->buf, p->n); while (r < 0 && errno == EINTR);
    if (r < 0 && errno == EAGAIN) return false;
    if (r < 0) { *status = errno_status(errno); *bytes = 0; return true; }
    if (r == 0 && !p->write && p->n) { *status = ST_PIPE_BROKEN; *bytes = 0; return true; }   /* the writer closed: ERROR_BROKEN_PIPE */
    *status = 0; *bytes = (DWORD)r;
    return true;
}
/* ConnectNamedPipe: wait for a client on the (non-blocking) listening socket */
DWORD accept_client(pending *p)
{
    for (;;) {
        struct pollfd pf[2] = { { p->listen_fd, POLLIN, 0 }, { p->cancel, POLLIN, 0 } };
        if (poll(pf, 2, -1) < 0) { if (errno == EINTR) continue; return 0xC0000185; }
        if (pf[1].revents) return ST_CANCELLED;
        int c = accept4(p->listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (c >= 0) { p->o->u.file.fd = c; return 0; }
        if (errno != EAGAIN && errno != EINTR && errno != ECONNABORTED) return 0xC0000185;
    }
}
struct ex_apc { completion_t fn; DWORD err, bytes; void *ov; };
WINAPI void ex_apc_thunk(ULONG_PTR a) { ex_apc *x = (ex_apc *)a; ex_apc c = *x; free(x); c.fn(c.err, c.bytes, c.ov); }
/* ReadFileEx/WriteFileEx: the OVERLAPPED and an APC to the issuing thread; otherwise the usual completion */
void complete_pending(pending *p, DWORD status, DWORD bytes)
{
    if (p->apc && p->thread) {
        p->ov->InternalHigh = bytes;
        __atomic_store_n(&p->ov->Internal, (ULONG_PTR)status, __ATOMIC_RELEASE);
        syscall(SYS_futex, (uint32_t *)&p->ov->Internal, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL, NULL, 0);
        ex_apc *a = (ex_apc *)malloc(sizeof *a);
        a->fn = p->apc; a->err = status ? status_to_error(status) : 0; a->bytes = bytes; a->ov = p->ov;
        tt_queue_apc(p->thread, ex_apc_thunk, (ULONG_PTR)a);
    } else tt_overlapped_complete(p->o, p->ov, status, bytes, false);
}
/* io_uring readiness (uring.cpp): the fd is ready, transfer without blocking */
bool uring_ready(void *ctx, int revents, DWORD *status, DWORD *bytes)
{
    pending *p = (pending *)ctx;
    if (p->listen_fd >= 0) {
        int c = accept4(p->listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (c >= 0) { p->o->u.file.fd = c; *status = 0; *bytes = 0; return true; }
        if (errno == EAGAIN || errno == EINTR || errno == ECONNABORTED) return false;
        *status = 0xC0000185; return true;
    }
    int fd = p->o->u.file.fd;
    if (revents & POLLNVAL) { *status = ST_PIPE_BROKEN; *bytes = 0; return true; }
    int fl = fcntl(fd, F_GETFL); bool nb = fl & O_NONBLOCK;
    if (!nb) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    bool done = transfer(fd, p, status, bytes);
    if (!nb) fcntl(fd, F_SETFL, fl);
    if (!done && (revents & (POLLERR | POLLHUP)) && !p->write) { *status = ST_PIPE_BROKEN; *bytes = 0; return true; }
    return done;
}
void uring_done(void *ctx) { pending *p = (pending *)ctx; delete p; }
void *worker(void *arg)
{
    pending *p = (pending *)arg;
    int fd = p->o->u.file.fd;
    DWORD status = ST_CANCELLED, bytes = 0;
    if (p->listen_fd >= 0) status = accept_client(p);
    else for (;;) {
        struct pollfd pf[2] = { { fd, (short)(p->write ? POLLOUT : POLLIN), 0 }, { p->cancel, POLLIN, 0 } };
        if (poll(pf, 2, -1) < 0) { if (errno == EINTR) continue; status = 0xC0000185; break; }
        if (pf[1].revents) { status = ST_CANCELLED; break; }
        if (pf[0].revents & (POLLERR | POLLNVAL)) { status = ST_PIPE_BROKEN; break; }
        int fl = fcntl(fd, F_GETFL); bool nb = fl & O_NONBLOCK;
        if (!nb) fcntl(fd, F_SETFL, fl | O_NONBLOCK);   /* readiness can be stale when several readers share a pipe */
        bool done = transfer(fd, p, &status, &bytes);
        if (!nb) fcntl(fd, F_SETFL, fl);
        if (done) break;
    }
    { tt::ScopedLock l(pend_lock); for (size_t i = 0; i < pend.size(); i++) if (pend[i] == p) { pend[i] = pend.back(); pend.pop_back(); break; } }
    complete_pending(p, status, bytes);
    close(p->cancel);
    tt_object_release(p->o);
    delete p;
    return NULL;
}
}

/* ReadFile/WriteFile with an OVERLAPPED on a non-seekable fd of an overlapped handle.
 * Returns 1 (completed now), 0 (failed now: error set), -1 (pending: ERROR_IO_PENDING set). */
extern bool tt_uring_poll(HANDLE h, tt_object *o, void *ovp, int fd, short events, completion_t apc,
                          bool (*ready)(void *, int, DWORD *, DWORD *), void (*done)(void *), void *ctx);
extern bool tt_uring_cancel(HANDLE h, tt_object *o, void *ov, tt_thread *only);
/* apc: ReadFileEx/WriteFileEx's completion routine (queued to this thread instead of the event/port) */
extern "C++" int tt_async_io(HANDLE h, tt_object *o, void *ovp, void *buf, DWORD n, bool write, DWORD *done, completion_t apc)
{
    OVERLAPPED_ *ov = (OVERLAPPED_ *)ovp;
    pending probe = { o, ov, buf, n, write, -1, h };
    probe.apc = apc; probe.thread = apc ? tt_current() : nullptr; probe.issuer = tt_thread_has_teb() ? tt_current() : nullptr;
    struct pollfd pf = { o->u.file.fd, (short)(write ? POLLOUT : POLLIN), 0 };
    if (poll(&pf, 1, 0) == 1) {
        int fl = fcntl(pf.fd, F_GETFL); bool nb = fl & O_NONBLOCK;
        if (!nb) fcntl(pf.fd, F_SETFL, fl | O_NONBLOCK);
        DWORD status = 0, bytes = 0;
        bool fin = transfer(pf.fd, &probe, &status, &bytes);
        if (!nb) fcntl(pf.fd, F_SETFL, fl);
        if (fin) {
            if (done) *done = bytes;
            /* a failure at once completes nothing (no event, no packet: the caller handles it);
             * writing to a pipe whose reader is gone is ERROR_NO_DATA */
            if (status) { tt_set_last_error(write && status == ST_PIPE_BROKEN ? 232 /* ERROR_NO_DATA */ : status_to_error(status)); return 0; }
            if (apc) complete_pending(&probe, 0, bytes);
            else tt_overlapped_complete(o, ov, 0, bytes, true);
            return 1;
        }
    }
    /* not ready: poll on io_uring (no thread), else a worker thread */
    {
        pending *u = new pending(probe);
        if (tt_uring_poll(h, o, ov, o->u.file.fd, (short)(write ? POLLOUT : POLLIN), apc, uring_ready, uring_done, u)) {
            if (done) *done = 0;
            tt_set_last_error(997 /* ERROR_IO_PENDING */);
            return -1;
        }
        delete u;
    }
    pending *p = new pending(probe);
    p->cancel = eventfd(0, EFD_CLOEXEC);
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    ov->InternalHigh = 0;
    __atomic_store_n(&ov->Internal, (ULONG_PTR)ST_PENDING, __ATOMIC_RELEASE);
    { tt::ScopedLock l(pend_lock); pend.push_back(p); }
    pthread_t th; pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&a, 64 << 10);
    if (pthread_create(&th, &a, worker, p)) {
        pthread_attr_destroy(&a);
        { tt::ScopedLock l(pend_lock); pend.pop_back(); }
        close(p->cancel); tt_object_release(o); delete p;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    pthread_attr_destroy(&a);
    if (done) *done = 0;
    tt_set_last_error(997 /* ERROR_IO_PENDING */);
    return -1;
}

/* ConnectNamedPipe on an overlapped server instance with no client waiting */
extern "C++" bool tt_async_accept(HANDLE h, tt_object *o, void *ovp, int listen_fd)
{
    OVERLAPPED_ *ov = (OVERLAPPED_ *)ovp;
    {
        pending *u = new pending{ o, ov, NULL, 0, false, -1, h, listen_fd };
        u->issuer = tt_thread_has_teb() ? tt_current() : nullptr;
        if (tt_uring_poll(h, o, ov, listen_fd, POLLIN, nullptr, uring_ready, uring_done, u)) return true;
        delete u;
    }
    pending *p = new pending{ o, ov, NULL, 0, false, eventfd(0, EFD_CLOEXEC), h, listen_fd };
    p->issuer = tt_thread_has_teb() ? tt_current() : nullptr;
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    ov->InternalHigh = 0;
    __atomic_store_n(&ov->Internal, (ULONG_PTR)ST_PENDING, __ATOMIC_RELEASE);
    { tt::ScopedLock l(pend_lock); pend.push_back(p); }
    pthread_t th; pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&a, 64 << 10);
    bool ok = pthread_create(&th, &a, worker, p) == 0;
    pthread_attr_destroy(&a);
    if (!ok) { { tt::ScopedLock l(pend_lock); pend.pop_back(); } close(p->cancel); tt_object_release(o); delete p; }
    return ok;
}
/* DisconnectNamedPipe: end the operations still waiting on a handle */
extern "C++" void tt_async_cancel_all(HANDLE h, tt_object *o);

/* the object's pending operations: all, the one with this OVERLAPPED, or those a thread issued */
static bool cancel_matching(tt_object *o, OVERLAPPED_ *ov, tt_thread *only)
{
    bool any = false;
    tt::ScopedLock l(pend_lock);
    for (pending *p : pend)
        if (p->o == o && (!ov || p->ov == ov) && (!only || p->issuer == only)) { uint64_t one = 1; if (write(p->cancel, &one, 8) == 8) any = true; }
    return any;
}
static bool cancel_all_kinds(tt_object *o, OVERLAPPED_ *ov, tt_thread *only)
{
    bool any = cancel_matching(o, ov, only);
    if (tt_uring_cancel(NULL, o, ov, only)) any = true;
    if (o->type != TT_OBJ_FILE) return any;
    if (o->u.file.sock && tt_sock_cancel(o, ov, only)) any = true;
    if (o->u.file.watch && tt_dirwatch_cancel(o, ov, only)) any = true;
    if (o->u.file.hid && tt_hid_cancel(o, ov, only)) any = true;
    return any;
}
void tt_async_cancel_all(HANDLE h, tt_object *o) { (void)h; cancel_matching(o, NULL, NULL); tt_uring_cancel(NULL, o, NULL, NULL); }
extern void tt_sock_last_close(tt_object *o);
/* the last handle of the object was closed (sync.cpp): every pending operation ends with
 * STATUS_CANCELLED, whichever thread issued it (Windows: IRP_MJ_CLEANUP). The operations keep
 * their references until they complete, so the object goes away after the last completion.
 * Not a synchronous ReadDirectoryChangesW: Windows' CloseHandle waits for those. */
void tt_io_last_close(tt_object *o)
{
    cancel_matching(o, NULL, NULL);
    tt_uring_cancel(NULL, o, NULL, NULL);
    if (o->type != TT_OBJ_FILE) return;
    if (o->u.file.sock) tt_sock_last_close(o);
    if (o->u.file.watch) tt_dirwatch_cancel(o, NULL);
    if (o->u.file.hid) tt_hid_cancel(o, NULL);
}
/* CancelIoEx: every thread's operations on the object (ov NULL) or the one with ov */
static WINAPI BOOL tt_CancelIoEx(HANDLE h, OVERLAPPED_ *ov)
{
    tt::Ref o = tt::handle(h, 0);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!cancel_all_kinds(o.get(), ov, NULL)) { tt_set_last_error(1168 /* ERROR_NOT_FOUND */); return FALSE; }
    return TRUE;
}
/* CancelIo: only the operations the calling thread issued on the object (bug: it cancelled every
 * thread's, so one thread's CancelIo aborted the reads of the others sharing the handle) */
static WINAPI BOOL tt_CancelIo(HANDLE h)
{
    tt::Ref o = tt::handle(h, 0);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    cancel_all_kinds(o.get(), NULL, tt_current());
    return TRUE;
}
static WINAPI BOOL tt_CancelSynchronousIo(HANDLE t) { (void)t; tt_set_last_error(1168); return FALSE; }

static WINAPI BOOL tt_GetOverlappedResultEx(HANDLE h, OVERLAPPED_ *ov, DWORD *n, DWORD ms, BOOL alertable)
{
    (void)h; (void)alertable;
    if (!ov || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (__atomic_load_n(&ov->Internal, __ATOMIC_ACQUIRE) == ST_PENDING) {
        if (!ms) { tt_set_last_error(996 /* ERROR_IO_INCOMPLETE */); return FALSE; }
        struct timespec start; clock_gettime(CLOCK_MONOTONIC, &start);
        while (__atomic_load_n(&ov->Internal, __ATOMIC_ACQUIRE) == ST_PENDING) {
            struct timespec ts = { 0, 0 }, *tp = NULL;
            if (ms != 0xFFFFFFFF) {
                struct timespec now; clock_gettime(CLOCK_MONOTONIC, &now);
                int64_t left = (int64_t)ms * 1000000 - ((now.tv_sec - start.tv_sec) * 1000000000LL + (now.tv_nsec - start.tv_nsec));
                if (left <= 0) { tt_set_last_error(WAIT_TIMEOUT); return FALSE; }
                ts.tv_sec = left / 1000000000; ts.tv_nsec = left % 1000000000; tp = &ts;
            }
            syscall(SYS_futex, (uint32_t *)&ov->Internal, FUTEX_WAIT_PRIVATE, ST_PENDING, tp, NULL, 0);
        }
    }
    *n = (DWORD)ov->InternalHigh;
    DWORD st = (DWORD)ov->Internal;
    if (st) { tt_set_last_error(st == ST_END_OF_FILE ? 38 /* ERROR_HANDLE_EOF */ : status_to_error(st)); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetOverlappedResult(HANDLE h, OVERLAPPED_ *ov, DWORD *n, BOOL wait) { return tt_GetOverlappedResultEx(h, ov, n, wait ? 0xFFFFFFFF : 0, FALSE); }

/* ================================================================== ntdll */

struct IOSB_ { union { LONG Status; void *Pointer; }; ULONG_PTR Information; };
static WINAPI LONG tt_NtCreateIoCompletion(HANDLE *out, DWORD access, void *oa, ULONG threads)
{
    (void)access; (void)oa;
    if (!out) return (LONG)0xC000000D;
    *out = tt_CreateIoCompletionPort((HANDLE)(LONG_PTR)-1, NULL, 0, threads);
    return *out ? 0 : (LONG)0xC0000017;
}
static WINAPI LONG tt_NtSetIoCompletion(HANDLE h, ULONG_PTR key, void *ctx, LONG status, ULONG_PTR info)
{
    tt::Ref o = tt::handle(h, TT_OBJ_IOCP);
    if (!o) return (LONG)0xC0000008;
    tt_iocp_post(o.get(), key, ctx, (DWORD)status, info);
    return 0;
}
static WINAPI LONG tt_NtRemoveIoCompletion(HANDLE h, ULONG_PTR *key, void **ctx, IOSB_ *io, LONGLONG *timeout)
{
    tt::Ref o = tt::handle(h, TT_OBJ_IOCP);
    if (!o) return (LONG)0xC0000008;
    DWORD ms = 0xFFFFFFFF;
    if (timeout) { LONGLONG t = *timeout; ms = t < 0 ? (DWORD)((-t + 9999) / 10000) : 0; }
    packet pk; size_t n; bool ab;
    if (!pop(port_of(o.get()), ms, &pk, 1, &n, &ab)) return ab ? 0x80 /* STATUS_ABANDONED_WAIT_0 */ : 0x102;   /* STATUS_TIMEOUT */
    if (key) *key = pk.key;
    if (ctx) *ctx = pk.ov;
    if (io) { io->Status = (LONG)pk.status; io->Information = pk.bytes; }
    return 0;
}

TT_EXPORTS("kernel32", iocp,
    TT_X(CreateIoCompletionPort), TT_X(GetQueuedCompletionStatus), TT_X(GetQueuedCompletionStatusEx), TT_X(PostQueuedCompletionStatus),
    TT_X(SetFileCompletionNotificationModes), TT_X(CancelIoEx), TT_X(CancelIo), TT_X(CancelSynchronousIo),
    TT_X(GetOverlappedResult), TT_X(GetOverlappedResultEx))
TT_EXPORTS("ntdll", iocp_nt, TT_X(NtCreateIoCompletion), TT_X(NtSetIoCompletion), TT_X(NtRemoveIoCompletion))
