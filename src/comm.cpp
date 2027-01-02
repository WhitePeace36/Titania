/*
 * Serial ports: CreateFile("COMn") on a Linux tty and the kernel32 communications API.
 *
 * COMn opens the target of the prefix's dosdevices/comn symlink (Wine's convention), else
 * /dev/ttyS<n-1>. The port is exclusive (TIOCEXCL: a second open fails with ERROR_ACCESS_DENIED, as
 * on Windows) and raw: a Windows serial port has no line discipline.
 *
 * Each open port has an engine thread (native, no TEB) that owns the I/O. It moves received bytes
 * into the port's input queue (SetupComm's size; when it is full the thread stops reading, so the
 * kernel's buffer and the hardware flow control hold the rest), records the events the mask asks for
 * (EV_RXCHAR, EV_RXFLAG, EV_RX80FULL, EV_TXEMPTY, modem line changes, breaks and line errors from
 * TIOCGICOUNT), and completes reads, writes and WaitCommEvent with Windows' COMMTIMEOUTS rules.
 * Synchronous calls queue the same operations and wait for them; calls on overlapped handles pend
 * (ERROR_IO_PENDING) and complete through the OVERLAPPED (event, completion port). CancelIo(Ex),
 * PurgeComm and the last CloseHandle end pending operations with STATUS_CANCELLED.
 *
 * Devices without modem lines (pseudo terminals: TIOCMGET fails with ENOTTY/EINVAL) report no line
 * asserted and accept DTR/RTS changes, as a port whose lines are not wired.
 * DCB fields Linux cannot express (DSR flow control/sensitivity, fTXContinueOnXoff, XonLim/XoffLim,
 * ErrorChar, EofChar) are kept and returned by GetCommState, as the Windows driver keeps them.
 */
#include "titania.h"
#include "nt_io.h"
#include "util/completing.h"
#include "util/io_closed.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/open_eintr.h"
#include "util/poll_eintr.h"
#include "util/io_threads.h"
#include "util/keep_errno.h"
#include "util/retire_obj.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <linux/serial.h>
#include <deque>
#include <string>
#include <new>
#include <vector>

static int comm_ioctl(int fd, unsigned long req, void *arg = nullptr, int *err_out = nullptr)
{
    tt::KeepErrno keep_errno;
    int r;
    do { r = arg ? ioctl(fd, req, arg) : ioctl(fd, req); } while (r < 0 && errno == EINTR);
    if (r < 0 && err_out) *err_out = errno;
    return r;
}

#ifndef BOTHER
#define BOTHER 0010000
#endif
#ifndef CMSPAR
#define CMSPAR 010000000000
#endif

extern void tt_complete_io_apc(tt_thread *th, void (WINAPI *apc)(DWORD, DWORD, void *), void *ov, DWORD nt_status, DWORD bytes);

namespace {
/* the kernel's struct termios2 (arbitrary baud rates through BOTHER) */
struct k_termios2 { tcflag_t c_iflag, c_oflag, c_cflag, c_lflag; cc_t c_line; cc_t c_cc[19]; speed_t c_ispeed, c_ospeed; };
const unsigned long TCGETS2_ = _IOR('T', 0x2A, struct k_termios2), TCSETS2_ = _IOW('T', 0x2B, struct k_termios2);
constexpr int K_VSTART = 8, K_VSTOP = 9, K_VTIME = 5, K_VMIN = 6;

struct DCB_ {
    DWORD DCBlength, BaudRate;
    DWORD fBinary : 1, fParity : 1, fOutxCtsFlow : 1, fOutxDsrFlow : 1, fDtrControl : 2, fDsrSensitivity : 1, fTXContinueOnXoff : 1,
          fOutX : 1, fInX : 1, fErrorChar : 1, fNull : 1, fRtsControl : 2, fAbortOnError : 1, fDummy2 : 17;
    WORD wReserved, XonLim, XoffLim;
    BYTE ByteSize, Parity, StopBits;
    char XonChar, XoffChar, ErrorChar, EofChar, EvtChar;
    WORD wReserved1;
};
static_assert(sizeof(DCB_) == 28, "DCB layout");
struct COMMTIMEOUTS_ { DWORD ReadIntervalTimeout, ReadTotalTimeoutMultiplier, ReadTotalTimeoutConstant, WriteTotalTimeoutMultiplier, WriteTotalTimeoutConstant; };
struct COMSTAT_ { DWORD flags, cbInQue, cbOutQue; };
struct COMMPROP_ {
    WORD wPacketLength, wPacketVersion;
    DWORD dwServiceMask, dwReserved1, dwMaxTxQueue, dwMaxRxQueue, dwMaxBaud, dwProvSubType, dwProvCapabilities, dwSettableParams, dwSettableBaud;
    WORD wSettableData, wSettableStopParity;
    DWORD dwCurrentTxQueue, dwCurrentRxQueue, dwProvSpec1, dwProvSpec2;
    WCHAR wcProvChar[1];
};
static_assert(sizeof(COMMPROP_) == 64, "COMMPROP layout");
struct COMMCONFIG_ { DWORD dwSize; WORD wVersion, wReserved; DCB_ dcb; DWORD dwProviderSubType, dwProviderOffset, dwProviderSize; WCHAR wcProviderData[1]; };
static_assert(sizeof(COMMCONFIG_) == 52, "COMMCONFIG layout");
typedef struct { ULONG_PTR Internal, InternalHigh; union { struct { DWORD Offset, OffsetHigh; }; void *Pointer; }; HANDLE hEvent; } OVL;

/* a read or write that timed out succeeds with what was transferred (the serial driver's STATUS_TIMEOUT
 * is a success code; Titania's completion paths take only 0 as success) */
constexpr DWORD ST_PENDING = 0x103, ST_TIMEOUT = 0, ST_CANCELLED = 0xC0000120;
constexpr DWORD ERROR_OPERATION_ABORTED_ = 995, ERROR_INSUFFICIENT_BUFFER_ = 122, ERROR_IO_DEVICE_ = 1117;
constexpr DWORD EV_RXCHAR = 0x1, EV_RXFLAG = 0x2, EV_TXEMPTY = 0x4, EV_CTS = 0x8, EV_DSR = 0x10, EV_RLSD = 0x20, EV_BREAK = 0x40,
                EV_ERR = 0x80, EV_RING = 0x100, EV_RX80FULL = 0x400, EV_ALL = 0x1FFF;
constexpr DWORD CE_RXOVER = 1, CE_OVERRUN = 2, CE_RXPARITY = 4, CE_FRAME = 8, CE_BREAK = 0x10;
constexpr DWORD MS_CTS_ON = 0x10, MS_DSR_ON = 0x20, MS_RING_ON = 0x40, MS_RLSD_ON = 0x80;
constexpr DWORD DEFAULT_RXQUEUE = 4096;

uint64_t now_ms() { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000; }

constexpr size_t COMM_ISSUER_SLOTS = 256;
alignas(64) uint32_t g_comm_issuer_ops[COMM_ISSUER_SLOTS];
inline size_t comm_issuer_slot(uint64_t serial) { return (size_t)((serial * 0x9e3779b97f4a7c15ULL) >> 56); }

enum op_kind { OP_READ, OP_WRITE, OP_WAIT };
using comm_apc_t = void (WINAPI *)(DWORD, DWORD, void *);
struct comm_op {
    op_kind kind;
    OVL *ov;                 /* NULL: a synchronous caller waits on the port's condition */
    uint8_t *buf; DWORD n, done = 0;
    DWORD *mask_out = nullptr;
    uint64_t deadline = 0;   /* absolute ms, 0 = none */
    DWORD interval = 0;      /* read interval timeout (ms), 0 = none */
    uint64_t last_byte = 0;
    bool first_byte_ends = false;   /* ReadIntervalTimeout = ReadTotalTimeoutMultiplier = MAXDWORD */
    bool queued_ends = false;       /* ReadIntervalTimeout = MAXDWORD with a total timeout: bytes queued when the
                                       read starts complete it at once (serial.sys "os2ssreturn") */
    bool started = false;           /* serviced at the head of the queue once */
    uint64_t issuer;   /* tt_issuer() */
    bool finished = false; DWORD status = 0;
    bool busy = false; /* event-less Win32 overlapped request counted in o->nt_busy */
    bool abandoned = false;
    pid_t issuer_tid = 0;
    tt_comm *comm = nullptr;
    comm_op *next_free = nullptr;
    comm_op *next_done = nullptr;
    comm_apc_t apc = nullptr;
    tt_thread *apc_th = nullptr;
    bool issuer_tracked = false;
    void track_issuer()
    {
        if (issuer && !issuer_tracked) {
            __atomic_add_fetch(&g_comm_issuer_ops[comm_issuer_slot(issuer)], 1u, __ATOMIC_ACQ_REL);
            issuer_tracked = true;
        }
    }
    ~comm_op()
    {
        if (issuer_tracked)
            __atomic_sub_fetch(&g_comm_issuer_ops[comm_issuer_slot(issuer)], 1u, __ATOMIC_RELEASE);
    }
};
comm_op *g_comm_op_retire = nullptr;
void comm_op_reap();
TT_RETIRE_DRAIN_HOOK(g_comm_op_drain_hook, comm_op_reap)
void comm_op_repush(void *p)
{
    auto *list = static_cast<comm_op *>(p);
    if (!list) return;
    comm_op *tail = list;
    while (tail->next_free) tail = tail->next_free;
    comm_op *head = __atomic_load_n(&g_comm_op_retire, __ATOMIC_RELAXED);
    do { tail->next_free = head; }
    while (!__atomic_compare_exchange_n(&g_comm_op_retire, &head, list, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_comm_op_drain_hook);
}
void comm_op_retire_async(comm_op *op)
{
    comm_op *head = __atomic_load_n(&g_comm_op_retire, __ATOMIC_RELAXED);
    do { op->next_free = head; }
    while (!__atomic_compare_exchange_n(&g_comm_op_retire, &head, op, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_comm_op_drain_hook);
}
void comm_op_pre_unwind(void *p) { if (p) comm_op_retire_async((comm_op *)p); }
void comm_op_reap()
{
    if (__builtin_expect(!__atomic_load_n(&g_comm_op_retire, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_comm_op_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, comm_op_repush, /*at_end=*/true);
    comm_op *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_comm_op_retire, (comm_op *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        comm_op *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_free;
            repush.held(list);
            cur->next_free = nullptr;
        }
        delete cur;
    }
    repush.end();
}
alignas(64) pthread_mutex_t g_comm_list_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<tt_comm *> g_comm_list;
uint64_t g_comm_next_id = 0;
alignas(64) uint32_t g_comm_count;
static inline void comm_clear_busy(tt_object *o, bool &busy)
{
    if (!busy) return;
    busy = false;
    tt_obj_lock(o);
    if (__atomic_sub_fetch(&o->nt_busy, 1u, __ATOMIC_ACQ_REL) == 0) tt_obj_wake_locked(o);
    tt_obj_unlock(o);
}
}

struct tt_comm {
    tt_object *obj;
    int fd, wake;
    pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t c;
    pthread_t th; bool th_started = false, stop = false;
    pthread_t modem_th; pthread_cond_t modem_cv;
    bool modem_started = false, modem_stop = false, modem_exited = false, modem_wait_ok = true, modem_want = false;
    bool modem_waiting = false, modem_kicked = false;
    bool gone = false;       /* the device hung up and all it sent is read: nothing more comes from it (engine only) */
    bool hup = false;        /* POLLHUP seen while the input ring was full; stop polling fd until space opens */
    uint8_t *ring = nullptr; size_t ring_cap = 0, head = 0, count = 0;
    DWORD out_queue = 0;
    COMMTIMEOUTS_ to = {};
    DCB_ kept = {};          /* the fields termios cannot hold */
    DWORD mask = 0, history = 0, errors = 0;
    bool tx_pending = false, rx80 = false;
    bool lines = true;       /* the device has modem lines */
    bool pty = false;        /* a pseudo terminal: Linux forces CS8 and no parity on it */
    int mstat = 0;           /* last TIOCMGET */
    bool have_ic = false; struct serial_icounter_struct ic = {};
    std::deque<comm_op *> reads, writes;
    comm_op *wait = nullptr;
    comm_op *done_head = nullptr, *done_tail = nullptr;   /* finished overlapped ops to complete outside the lock */
    tt_completing completing;          /* complete_overlapped() calls (barrier for cancel/purge/close) */
    uint64_t list_id = 0;              /* monotonic id under g_comm_list_lock for OOM-safe batched scan */
    uint32_t wake_pending = 0;         /* atomic: wake eventfd already signaled and not yet drained */
    ~tt_comm() { free(ring); }
};

namespace {
void wake_engine(tt_comm *c)
{
    if (!c || c->wake < 0) return;
    tt::NoStop ns;
    if (__atomic_exchange_n(&c->wake_pending, 1u, __ATOMIC_SEQ_CST)) return;
    tt::KeepErrno keep_errno;
    uint64_t one = 1;
    ssize_t r;
    do { r = write(c->wake, &one, 8); } while (r < 0 && errno == EINTR);
    if (r < 0 && errno != EAGAIN) __atomic_store_n(&c->wake_pending, 0u, __ATOMIC_SEQ_CST);
}

int modem_bits(tt_comm *c)
{
    int b = 0, err = 0;
    if (!c->lines || comm_ioctl(c->fd, TIOCMGET, &b, &err) < 0) { if (c->lines && (err == ENOTTY || err == EINVAL)) c->lines = false; return 0; }
    return b;
}

void finish(tt_comm *c, comm_op *op, DWORD status)
{
    op->finished = true; op->status = status;
    if (op->ov) {
        op->next_done = nullptr;
        if (c->done_tail) c->done_tail->next_done = op;
        else c->done_head = op;
        c->done_tail = op;
    }
    else if (op->abandoned) comm_op_retire_async(op);
    else pthread_cond_broadcast(&c->c);
}

bool sync_issuer_gone(const comm_op *op)
{
    return !op->ov && (op->abandoned || (op->issuer_tid > 0 && tt_thread_tid_stopped(op->issuer_tid, false)));
}

void record(tt_comm *c, DWORD ev)
{
    ev &= c->mask;
    if (!ev) return;
    c->history |= ev;
    if (c->wait) {
        comm_op *w = c->wait; c->wait = nullptr;
        if (sync_issuer_gone(w)) {
            finish(c, w, ST_CANCELLED);
            return;
        }
        if (w->mask_out) tt_poke(w->mask_out, c->history);
        c->history = 0;
        w->done = sizeof(DWORD);
        finish(c, w, 0);
    }
}

size_t ring_take(tt_comm *c, uint8_t *dst, size_t n, bool *fault = nullptr)
{
    if (fault) *fault = false;
    size_t k = n < c->count ? n : c->count, cap = c->ring_cap;
    if (k && cap) {
        size_t first = cap - c->head;
        if (first > k) first = k;
        if (!tt_poke_copy(dst, c->ring + c->head, first) ||
            (k > first && !tt_poke_copy(dst + first, c->ring, k - first))) {
            if (fault) *fault = true;
            return 0;
        }
    }
    c->head = cap ? (c->head + k) % cap : 0; c->count -= k;
    if ((uint64_t)c->count * 5 < (uint64_t)cap * 4) c->rx80 = false;
    return k;
}

/* lock held: read what the device has into the input queue */
void pull(tt_comm *c)
{
    size_t cap = c->ring_cap;
    while (c->count < cap) {
        uint8_t tmp[1024];
        size_t want = cap - c->count; if (want > sizeof tmp) want = sizeof tmp;
        ssize_t r = read(c->fd, tmp, want);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        DWORD ev = 0;
        for (ssize_t i = 0; i < r; i++) {
            ev |= EV_RXCHAR;
            if (c->kept.EvtChar == (char)tmp[i]) ev |= EV_RXFLAG;
            if (c->kept.fNull && !tmp[i]) continue;   /* fNull: null bytes are discarded */
            c->ring[(c->head + c->count) % cap] = tmp[i]; c->count++;
        }
        if (!c->rx80 && (uint64_t)c->count * 5 >= (uint64_t)cap * 4) { c->rx80 = true; ev |= EV_RX80FULL; }
        record(c, ev);
    }
}

/* lock held: modem lines, line errors and the transmitter */
void poll_status(tt_comm *c)
{
    if (c->lines && (c->mask & (EV_CTS | EV_DSR | EV_RLSD | EV_RING))) {
        int b = modem_bits(c), x = b ^ c->mstat;
        DWORD ev = 0;
        if (x & TIOCM_CTS) ev |= EV_CTS;
        if (x & TIOCM_DSR) ev |= EV_DSR;
        if (x & TIOCM_CD) ev |= EV_RLSD;
        if (x & TIOCM_RNG) ev |= EV_RING;
        c->mstat = b;
        record(c, ev);
    }
    if (c->have_ic) {
        struct serial_icounter_struct ic;
        if (comm_ioctl(c->fd, TIOCGICOUNT, &ic) == 0) {
            DWORD e = 0, ev = 0;
            if (ic.frame != c->ic.frame) e |= CE_FRAME;
            if (ic.overrun != c->ic.overrun) e |= CE_OVERRUN;
            if (ic.parity != c->ic.parity) e |= CE_RXPARITY;
            if (ic.buf_overrun != c->ic.buf_overrun) e |= CE_RXOVER;
            if (ic.brk != c->ic.brk) { e |= CE_BREAK; ev |= EV_BREAK; }
            if (e & (CE_FRAME | CE_OVERRUN | CE_RXPARITY)) ev |= EV_ERR;
            c->errors |= e; c->ic = ic;
            record(c, ev);
        } else c->have_ic = false;
    }
    if (c->tx_pending && c->writes.empty()) {
        int q = 0;
        if (comm_ioctl(c->fd, TIOCOUTQ, &q) < 0 || q == 0) { c->tx_pending = false; record(c, EV_TXEMPTY); }
    }
}

/* lock held: move data and finish what can be finished now; returns the next deadline (0: none) */
uint64_t service(tt_comm *c)
{
    pull(c);
    if (c->hup && c->count < c->ring_cap) c->gone = true;
    poll_status(c);
    uint64_t now = now_ms(), next = 0;
    auto later = [&](uint64_t t) { if (t && (!next || t < next)) next = t; };
    bool abort = c->kept.fAbortOnError && c->errors;
    while (!c->reads.empty()) {
        comm_op *op = c->reads.front();
        if (abort || sync_issuer_gone(op)) { c->reads.pop_front(); finish(c, op, ST_CANCELLED); continue; }
        bool fault = false;
        size_t got = ring_take(c, op->buf + op->done, op->n - op->done, &fault);
        if (fault) { op->done = 0; c->reads.pop_front(); finish(c, op, 0xC0000005u /* STATUS_ACCESS_VIOLATION */); continue; }
        if (got) { op->done += (DWORD)got; op->last_byte = now; pull(c); if (c->hup && c->count < c->ring_cap) c->gone = true; }
        bool end = op->done == op->n;
        DWORD st = 0;
        if (!end && op->queued_ends && !op->started && op->done) end = true;
        op->started = true;
        if (!end && op->first_byte_ends && op->done) end = true;
        if (!end && op->interval && op->done && now - op->last_byte >= op->interval) { end = true; st = ST_TIMEOUT; }
        if (!end && op->deadline && now >= op->deadline) { end = true; st = ST_TIMEOUT; }
        if (!end) {
            later(op->deadline);
            if (op->interval && op->done) later(op->last_byte + op->interval);
            break;
        }
        c->reads.pop_front();
        finish(c, op, st);
    }
    bool had_writes = !c->writes.empty();
    while (!c->writes.empty()) {
        comm_op *op = c->writes.front();
        if (abort || sync_issuer_gone(op)) { c->writes.pop_front(); finish(c, op, ST_CANCELLED); continue; }
        DWORD err_st = 0;
        while (op->done < op->n) {
            ssize_t r = write(c->fd, op->buf + op->done, op->n - op->done);
            if (r < 0 && errno == EINTR) continue;
            if (r < 0) {
                int e = errno;
                if (e == EAGAIN || e == EWOULDBLOCK || ((c->hup || c->gone) && c->count >= c->ring_cap && (e == EIO || e == EPIPE))) break;
                if (e == EFAULT) { op->done = 0; err_st = 0xC0000005u /* STATUS_ACCESS_VIOLATION */; }
                else { err_st = 0xC0000185u /* STATUS_IO_DEVICE_ERROR */; }
                break;
            }
            if (r == 0) break;
            op->done += (DWORD)r; c->tx_pending = true;
        }
        bool end = err_st != 0 || op->done == op->n;
        DWORD st = err_st;
        if (!end && op->deadline && now >= op->deadline) { end = true; st = ST_TIMEOUT; }
        if (!end) { later(op->deadline); break; }
        c->writes.pop_front();
        finish(c, op, st);
    }
    if (c->wait && sync_issuer_gone(c->wait)) { comm_op *w = c->wait; c->wait = nullptr; finish(c, w, ST_CANCELLED); }
    if (had_writes && c->writes.empty()) pthread_cond_broadcast(&c->c);
    if (c->writes.empty()) poll_status(c);   /* EV_TXEMPTY right after the last write left */
    return next;
}

void complete_overlapped(tt_comm *c)
{
    if (!c->done_head) return;
    comm_op *list = c->done_head;
    c->done_head = c->done_tail = nullptr;
    c->completing.begin();
    pthread_mutex_unlock(&c->m);
    while (list) {
        comm_op *op = list;
        list = list->next_done;
        op->next_done = nullptr;
        if (op->apc) tt_complete_io_apc(op->apc_th, op->apc, op->ov, op->status, op->done);
        else tt_overlapped_complete(c->obj, op->ov, op->status, op->done, false);
        comm_clear_busy(c->obj, op->busy);
        delete op;
    }
    pthread_mutex_lock(&c->m);
    c->completing.end(&c->c);
}

void drain_overlapped(tt_comm *c)
{
    for (;;) {
        if (c->done_head) { complete_overlapped(c); continue; }
        if (!c->completing.under_way) break;
        c->completing.wait(&c->c, &c->m);
    }
}

void *modem_watcher(void *arg)
{
    tt_comm *c = (tt_comm *)arg;
    sigset_t m; sigemptyset(&m); sigaddset(&m, SIG_IOWAKE);
    pthread_sigmask(SIG_UNBLOCK, &m, nullptr);
    pthread_mutex_lock(&c->m);
    while (!c->modem_stop) {
        while (!c->modem_stop && !c->modem_want)
            pthread_cond_wait(&c->modem_cv, &c->m);
        if (c->modem_stop) break;
        int fd = c->fd;
        c->modem_waiting = true;
        c->modem_kicked = false;
        pthread_mutex_unlock(&c->m);
        int r = ioctl(fd, TIOCMIWAIT, TIOCM_CTS | TIOCM_DSR | TIOCM_CD | TIOCM_RNG);
        int err = errno;
        pthread_mutex_lock(&c->m);
        c->modem_waiting = false;
        c->modem_kicked = false;
        if (c->modem_stop) break;
        if (r == 0) {
            wake_engine(c);
        } else if (err != EINTR) {
            c->modem_wait_ok = false;
            wake_engine(c);
            break;
        }
    }
    c->modem_exited = true;
    pthread_cond_broadcast(&c->modem_cv);
    pthread_mutex_unlock(&c->m);
    return NULL;
}

void *engine(void *arg)
{
    tt_comm *c = (tt_comm *)arg;
    pthread_mutex_lock(&c->m);
    while (!c->stop) {
        uint64_t next = service(c);
        if (c->done_head) { complete_overlapped(c); continue; }
        int timeout = -1;
        const DWORD line_ev = c->mask & (EV_CTS | EV_DSR | EV_RLSD | EV_RING);
        const bool need_lines = !c->gone && c->lines && (line_ev & ~c->history) != 0;
        if (need_lines && c->modem_wait_ok && !c->modem_started) {
            tt_iowake_prepare();
            c->modem_want = true;
            pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setstacksize(&a, 64 << 10);
            c->modem_started = pthread_create(&c->modem_th, &a, modem_watcher, c) == 0;
            pthread_attr_destroy(&a);
            if (!c->modem_started) c->modem_wait_ok = false;
        } else if (c->modem_started && c->modem_want != need_lines) {
            c->modem_want = need_lines;
            pthread_cond_broadcast(&c->modem_cv);
            if (!need_lines && !c->modem_exited && c->modem_waiting && !c->modem_kicked) {
                for (int tries = 0; tries < 8; tries++) {
                    int r = pthread_kill(c->modem_th, SIG_IOWAKE);
                    if (r == 0 || r != EAGAIN) { c->modem_kicked = (r == 0); break; }
                    sched_yield();
                }
            }
        }
        const DWORD ic_ev = c->mask & (EV_BREAK | EV_ERR);
        const bool need_ic = !c->gone && c->have_ic && (((ic_ev & ~c->history) != 0) || (c->kept.fAbortOnError && (!c->reads.empty() || !c->writes.empty())));
        const bool need_tx = !c->gone && c->tx_pending && (c->mask & EV_TXEMPTY) && !(c->history & EV_TXEMPTY);
        const bool watch = (need_lines && !c->modem_wait_ok) || need_ic || need_tx;
        if (next) {
            uint64_t now = now_ms();
            if (next <= now) timeout = 0;
            else { uint64_t rem = next - now; timeout = rem > (uint64_t)INT_MAX ? INT_MAX : (int)rem; }
        }
        if (watch && (timeout < 0 || timeout > 10)) timeout = 10;   /* error counters and TX drain have no poll readiness */
        const bool poll_dev = !c->gone && !(c->hup && c->count >= c->ring_cap);
        struct pollfd pf[2] = { { c->wake, POLLIN, 0 }, { poll_dev ? c->fd : -1, 0, 0 } };
        if (poll_dev && c->count < c->ring_cap) pf[1].events |= POLLIN;
        if (poll_dev && !c->writes.empty()) pf[1].events |= POLLOUT;
        pthread_mutex_unlock(&c->m);
        int r = poll(pf, 2, timeout);
        if (r < 0 && errno == EINTR) { pthread_mutex_lock(&c->m); continue; }
        if (r > 0 && pf[0].revents) {
            uint64_t v;
            while (read(c->wake, &v, 8) < 0 && errno == EINTR) {}
            __atomic_store_n(&c->wake_pending, 0u, __ATOMIC_SEQ_CST);
        }
        pthread_mutex_lock(&c->m);
        if (r > 0 && (pf[1].revents & (POLLERR | POLLNVAL))) c->gone = true;
        /* a hung-up device (USB adapter unplugged) never comes back: drain into the ring and stop polling
         * once drained or while the ring is full (wake_engine re-checks when a read/purge makes room) */
        if (r > 0 && (pf[1].revents & POLLHUP)) {
            pull(c);
            if (c->count < c->ring_cap) c->gone = true;
            else c->hup = true;
        }
    }
    pthread_mutex_unlock(&c->m);
    return NULL;
}

tt_comm *comm_of(HANDLE h, tt::Ref &ref)
{
    ref = tt::handle(h, TT_OBJ_FILE);
    if (!ref) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    if (!ref->u.file.comm) { tt_set_last_error(ERROR_INVALID_FUNCTION); return nullptr; }   /* STATUS_INVALID_DEVICE_REQUEST */
    return ref->u.file.comm;
}

bool get_tio(tt_comm *c, k_termios2 *t, int *err_out = nullptr) { return comm_ioctl(c->fd, TCGETS2_, t, err_out) == 0; }

/* the communications device a name stands for: "COMn", "COMn:", "\\.\COMn", "\\?\COMn", or
 * a GUID_DEVINTERFACE_COMPORT path "\\?\...#com<n>#{86e0d1e0-8089-11d0-9ce4-08003e301f73}" (n 1..256) */
int com_number(const char *p)
{
    if ((p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/') && (p[2] == '.' || p[2] == '?') && (p[3] == '\\' || p[3] == '/')) p += 4;
    static const char COMPORT_SUFFIX[] = "#{86e0d1e0-8089-11d0-9ce4-08003e301f73}";
    size_t plen = strlen(p), slen = sizeof(COMPORT_SUFFIX) - 1;
    if (plen > slen && !strcasecmp(p + plen - slen, COMPORT_SUFFIX)) {
        const char *end = p + plen - slen;
        const char *hash = end;
        while (hash > p && hash[-1] != '#') hash--;
        if ((size_t)(end - hash) >= 4 && !strncasecmp(hash, "COM", 3) && hash[3] >= '1' && hash[3] <= '9') {
            int n = 0;
            const char *q = hash + 3;
            while (q < end && *q >= '0' && *q <= '9' && n <= 256) n = n * 10 + (*q++ - '0');
            if (q == end && n >= 1 && n <= 256) return n;
        }
        return 0;
    }
    if (strncasecmp(p, "COM", 3) || p[3] < '1' || p[3] > '9') return 0;
    int n = 0; p += 3;
    while (*p >= '0' && *p <= '9' && n <= 256) n = n * 10 + (*p++ - '0');
    if (*p == ':') p++;
    return !*p && n >= 1 && n <= 256 ? n : 0;
}

std::string com_device(int n)
{
    std::string link = std::string(tt_prefix) + "/dosdevices/com" + std::to_string(n);
    struct stat st;
    if (!lstat(link.c_str(), &st)) return link;
    char dev[32];
    if (n >= 1 && n <= 32) {
        snprintf(dev, sizeof dev, "/dev/ttyS%d", n - 1);
        return dev;
    }
    if (n >= 33 && n <= 64) {
        snprintf(dev, sizeof dev, "/dev/ttyUSB%d", n - 33);
        if (!stat(dev, &st)) return dev;
    }
    if (n >= 65 && n <= 96) {
        snprintf(dev, sizeof dev, "/dev/ttyACM%d", n - 65);
        if (!stat(dev, &st)) return dev;
    }
    snprintf(dev, sizeof dev, "/dev/ttyS%d", n - 1);
    return dev;
}

void fill_dcb(tt_comm *c, const k_termios2 &t, DCB_ *d)
{
    *d = c->kept;
    d->DCBlength = sizeof *d;
    d->BaudRate = t.c_ospeed;
    d->fBinary = 1;
    d->fParity = (t.c_iflag & INPCK) != 0;
    switch (t.c_cflag & CSIZE) { case CS5: d->ByteSize = 5; break; case CS6: d->ByteSize = 6; break; case CS7: d->ByteSize = 7; break; default: d->ByteSize = 8; }
    if (!(t.c_cflag & PARENB)) d->Parity = 0;
    else if (t.c_cflag & CMSPAR) d->Parity = (t.c_cflag & PARODD) ? 3 /* MARKPARITY */ : 4 /* SPACEPARITY */;
    else d->Parity = (t.c_cflag & PARODD) ? 1 : 2;
    d->StopBits = !(t.c_cflag & CSTOPB) ? 0 : d->ByteSize == 5 ? 1 /* ONE5STOPBITS */ : 2;
    d->fOutX = (t.c_iflag & IXON) != 0;
    d->fInX = (t.c_iflag & IXOFF) != 0;
    d->XonChar = (char)t.c_cc[K_VSTART];
    d->XoffChar = (char)t.c_cc[K_VSTOP];
    if (c->pty && c->kept.ByteSize) {   /* no wire: what was asked for, as a virtual serial port reports it */
        d->ByteSize = c->kept.ByteSize; d->Parity = c->kept.Parity; d->StopBits = c->kept.StopBits; d->fParity = c->kept.fParity;
    }
    bool rtscts = (t.c_cflag & CRTSCTS) != 0;
    if (!rtscts) { d->fOutxCtsFlow = 0; if (d->fRtsControl == 2) d->fRtsControl = 1; }
    else if (!d->fOutxCtsFlow && d->fRtsControl != 2) { d->fOutxCtsFlow = 1; d->fRtsControl = 2; }   /* set by someone else */
}

void set_lines(tt_comm *c, int set, int clear)
{
    if (!c->lines) return;
    int err = 0;
    if (set && comm_ioctl(c->fd, TIOCMBIS, &set, &err) < 0 && (err == ENOTTY || err == EINVAL)) c->lines = false;
    if (c->lines && clear && comm_ioctl(c->fd, TIOCMBIC, &clear, &err) < 0 && (err == ENOTTY || err == EINVAL)) c->lines = false;
}

/* the queued operation: completes now, pends (overlapped handles) or waits (synchronous ones) */
BOOL submit(tt_comm *c, comm_op *op, DWORD *out, OVL *ov, bool overlapped, tt::UnwindUndo *op_u = nullptr)
{
    tt::KeepErrno keep_errno;
    tt_object *o = c->obj;
    if (__atomic_load_n(&g_comm_op_retire, __ATOMIC_ACQUIRE)) comm_op_reap();
    tt_test_until_closed(o);
    auto sync_op_unwind = [](void *p) {
        comm_op *uop = (comm_op *)p;
        if (!uop) return;
        tt_comm *uc = uop->comm;
        tt_mutex_lock_plain(&uc->m);
        if (uc->wait == uop) { uc->wait = nullptr; uop->finished = true; }
        uop->abandoned = true;
        bool retire_now = uop->finished;
        tt_mutex_unlock_plain(&uc->m);
        if (retire_now) comm_op_retire_async(uop);
        else wake_engine(uc);
    };
    tt::UnwindUndo sync_u(nullptr, sync_op_unwind, true);
    pthread_mutex_lock(&c->m);
    if (tt_io_closed(o)) {   /* nobody would end it any more (bug: it waited for ever) */
        if (op_u) op_u->end();
        delete op;
        pthread_mutex_unlock(&c->m);
        tt_set_last_error(ERROR_OPERATION_ABORTED_);
        return FALSE;
    }
    if (op->kind == OP_WAIT && (!c->mask || c->wait)) {   /* re-checked under the lock: two threads waiting at once */
        if (op_u) op_u->end();
        delete op;
        pthread_mutex_unlock(&c->m);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((op->kind == OP_READ && !tt::try_deque_push_ok(c->reads)) ||
        (op->kind == OP_WRITE && !tt::try_deque_push_ok(c->writes))) {
        if (op_u) op_u->end();
        delete op;
        pthread_mutex_unlock(&c->m);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    bool is_ex = op->apc != nullptr;
    if (ov && !is_ex) {
        void *hev = nullptr;
        if (tt_is_nt_req(ov)) {
            hev = ov->hEvent;
        } else if (!tt_peek_ptr(&ov->hEvent, &hev)) {
            if (op_u) op_u->end();
            delete op;
            pthread_mutex_unlock(&c->m);
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        if (HANDLE ev = (HANDLE)((uintptr_t)hev & ~(uintptr_t)1)) {
            tt::Ref e = tt::handle(ev, TT_OBJ_EVENT);
            if (e) tt_event_reset(e.get());
        }
    }
    if (op->kind == OP_READ) c->reads.push_back(op);
    else if (op->kind == OP_WRITE) c->writes.push_back(op);
    else if (c->history & c->mask) {   /* recorded since the last wait: done, under the lock that would install it */
        if (op->mask_out) tt_poke(op->mask_out, c->history & c->mask);
        c->history = 0;
        op->done = sizeof(DWORD); op->finished = true; op->status = 0;
    } else c->wait = op;
    op->ov = overlapped ? ov : nullptr;
    service(c);
    const bool rearm_watch = op->kind == OP_WAIT && op->finished &&
        (c->mask & (EV_CTS | EV_DSR | EV_RLSD | EV_RING | EV_BREAK | EV_ERR | EV_TXEMPTY)) != 0;
    if (overlapped) {
        bool fin = op->finished;
        if (fin) {   /* finished at once: completes through the OVERLAPPED like any other */
            comm_op *prev = nullptr;
            for (comm_op *cur = c->done_head; cur; prev = cur, cur = cur->next_done) {
                if (cur == op) {
                    if (prev) prev->next_done = cur->next_done;
                    else c->done_head = cur->next_done;
                    if (c->done_tail == cur) c->done_tail = prev;
                    cur->next_done = nullptr;
                    break;
                }
            }
        } else {
            if (!tt_poke(&ov->InternalHigh, (ULONG_PTR)0) || !tt_poke<true>(&ov->Internal, (ULONG_PTR)ST_PENDING)) {
                auto erase_op = [&](std::deque<comm_op *> &v) {
                    for (size_t i = 0; i < v.size(); i++) if (v[i] == op) { v.erase(v.begin() + (long)i); break; }
                };
                if (op->kind == OP_READ) erase_op(c->reads);
                else if (op->kind == OP_WRITE) erase_op(c->writes);
                else if (c->wait == op) c->wait = nullptr;
                if (c->done_head) complete_overlapped(c);
                if (op_u) op_u->end();
                delete op;
                pthread_mutex_unlock(&c->m);
                tt_set_last_error(ERROR_NOACCESS);
                return FALSE;
            }
            if (is_ex) {
                tt_thread_pin(op->apc_th);
            } else {
                void *hev = nullptr;
                bool evless = !tt_is_nt_req(ov) && (!tt_peek_ptr(&ov->hEvent, &hev) || !((uintptr_t)hev & ~(uintptr_t)1)) &&
                              !(__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & 2u /* FILE_SKIP_SET_EVENT_ON_HANDLE */);
                if (evless) {
                    __atomic_and_fetch(&o->port_flags, (uint8_t)~0x20u, __ATOMIC_RELEASE);
                    __atomic_add_fetch(&o->nt_busy, 1u, __ATOMIC_ACQ_REL);
                    op->busy = true;
                }
            }
        }
        if (c->done_head) complete_overlapped(c);
        if (!fin) {
            if (op_u) op_u->end();
            pthread_mutex_unlock(&c->m);
            wake_engine(c);
            if (is_ex) return TRUE;
            if (out) (void)tt_poke(out, (DWORD)0);
            tt_set_last_error(ERROR_IO_PENDING);
            return FALSE;
        }
        DWORD st = op->status, n = op->done;
        comm_apc_t apc = op->apc;
        tt_thread *apc_th = op->apc_th;
        if (op_u) op_u->end();
        delete op;
        pthread_mutex_unlock(&c->m);
        if (rearm_watch) wake_engine(c);
        if (st >= 0xC0000000) {
            if (out && !tt_poke(out, n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
            tt_set_last_error(st == 0xC0000005u ? ERROR_NOACCESS :
                              st == 0xC0000185u ? ERROR_IO_DEVICE_ : ERROR_OPERATION_ABORTED_);
            return FALSE;
        }
        if (out && !tt_poke(out, n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        if (apc) tt_complete_io_apc(apc_th, apc, ov, st, n);
        else tt_overlapped_complete(o, ov, st, n, true);
        return TRUE;
    }
    op->issuer_tid = tt_thread_has_teb() ? tt_current()->tid : 0;
    op->comm = c;
    sync_u.held(op);
    if (op_u) op_u->end();
    if (!op->finished || rearm_watch) wake_engine(c);
    while (!op->finished && !tt_process_only_exiter()) tt_cond_wait_look(&c->c, &c->m);
    if (!op->finished) {
        bool had_writes = !c->writes.empty();
        auto unlink_q = [&](std::deque<comm_op *> &q) {
            for (size_t i = 0; i < q.size(); i++) if (q[i] == op) { q.erase(q.begin() + (long)i); return; }
        };
        if (op->kind == OP_READ) unlink_q(c->reads);
        else if (op->kind == OP_WRITE) unlink_q(c->writes);
        else if (c->wait == op) c->wait = nullptr;
        op->finished = true;
        op->status = ST_CANCELLED;
        if (had_writes && c->writes.empty()) pthread_cond_broadcast(&c->c);
    }
    if (c->done_head) complete_overlapped(c);
    DWORD st = op->status, n = op->done;
    comm_apc_t apc = op->apc;
    tt_thread *apc_th = op->apc_th;
    sync_u.end();
    delete op;
    pthread_mutex_unlock(&c->m);
    if (st >= 0xC0000000) {
        if (out && !tt_poke(out, (DWORD)0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt_set_last_error(st == 0xC0000005u ? ERROR_NOACCESS :
                          st == 0xC0000185u ? ERROR_IO_DEVICE_ : ERROR_OPERATION_ABORTED_);
        return FALSE;
    }
    if (out && !tt_poke(out, n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (apc) tt_complete_io_apc(apc_th, apc, ov, st, n);
    else if (ov) tt_overlapped_complete(o, ov, st, n, true);
    return TRUE;
}
}

/* ------------------------------------------------------------------ open, close, I/O hooks (file.cpp, iocp.cpp) */

/* CreateFile: NULL when the name is no COM port */
HANDLE tt_comm_open(const char *wpath, DWORD access, DWORD flags)
{
    int n = com_number(wpath);
    if (!n) return NULL;
    tt::KeepErrno keep_errno;
    std::string dev = com_device(n);
    bool rd = access & (0x80000000u | 0x10000000u | 1), wr = access & (0x40000000u | 0x10000000u | 2 | 4);
    int fd = tt_open_eintr(dev.c_str(), (rd && wr ? O_RDWR : wr ? O_WRONLY : O_RDONLY) | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        TT_TRACE("comm: open COM%d (%s): %s\n", n, dev.c_str(), strerror(e));
        tt_set_last_error(e == EACCES || e == EPERM || e == EBUSY ? ERROR_ACCESS_DENIED : ERROR_FILE_NOT_FOUND);   /* EIO: no UART behind ttySn */
        return INVALID_HANDLE_VALUE;
    }
    k_termios2 t;
    if (!isatty(fd) || comm_ioctl(fd, TCGETS2_, &t) < 0) { close(fd); tt_set_last_error(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    if (comm_ioctl(fd, TIOCEXCL) < 0) {}
    /* raw: no input/output processing, no echo, no signals; DCD ignored */
    t.c_iflag &= ~(tcflag_t)(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IUCLC | IMAXBEL);
    t.c_oflag &= ~(tcflag_t)OPOST;
    t.c_lflag &= ~(tcflag_t)(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    t.c_cflag |= CREAD | CLOCAL;
    t.c_cc[K_VMIN] = 0; t.c_cc[K_VTIME] = 0;
    if ((t.c_cflag & CBAUD) != BOTHER) { t.c_cflag = (t.c_cflag & ~(tcflag_t)CBAUD) | BOTHER; t.c_ispeed = t.c_ospeed; }   /* c_ospeed is valid on Linux >= 2.6.20 */
    comm_ioctl(fd, TCSETS2_, &t);
    uint8_t *ring_buf = (uint8_t *)malloc(DEFAULT_RXQUEUE);
    if (!ring_buf) { comm_ioctl(fd, TIOCNXCL); close(fd); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    if (!o) { free(ring_buf); comm_ioctl(fd, TIOCNXCL); close(fd); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    constexpr size_t comm_probe = sizeof(tt_comm) + 2u * (512u + 32u * sizeof(void *));
    tt_comm *c = tt::try_alloc_probe(comm_probe) ? new (std::nothrow) tt_comm() : nullptr;
    if (!c) { free(ring_buf); tt_object_release(o); comm_ioctl(fd, TIOCNXCL); close(fd); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    c->fd = fd;
    pthread_cond_init(&c->c, NULL);
    pthread_cond_init(&c->modem_cv, NULL);
    c->ring = ring_buf;
    c->ring_cap = DEFAULT_RXQUEUE;
    c->kept.fBinary = 1; c->kept.fDtrControl = 1; c->kept.fRtsControl = 1; c->kept.fTXContinueOnXoff = 1;
    c->kept.XonLim = 2048; c->kept.XoffLim = 512;
    struct stat st;
    c->pty = !fstat(fd, &st) && S_ISCHR(st.st_mode) && major(st.st_rdev) >= 136 && major(st.st_rdev) <= 143;
    c->mstat = modem_bits(c);
    c->have_ic = comm_ioctl(fd, TIOCGICOUNT, &c->ic) == 0;
    c->wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    o->u.file.fd = fd;
    o->u.file.path = strdup(dev.c_str());
    o->u.file.overlapped = (flags & 0x40000000 /* FILE_FLAG_OVERLAPPED */) != 0;
    o->u.file.access = 0x120089u | (wr ? 0x120116u : 0);
    o->u.file.comm = c;
    c->obj = o;
    if (!o->u.file.path) { comm_ioctl(fd, TIOCNXCL); tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setstacksize(&a, 64 << 10);
    c->th_started = c->wake >= 0 && pthread_create(&c->th, &a, engine, c) == 0;
    pthread_attr_destroy(&a);
    if (!c->th_started) { comm_ioctl(fd, TIOCNXCL); tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    bool listed = false;
    {
        tt::SysvScopedLock lk(g_comm_list_lock);
        if (tt::try_vec_grow(g_comm_list, g_comm_list.size() + 1u)) {
            c->list_id = ++g_comm_next_id;
            g_comm_list.push_back(c);
            __atomic_add_fetch(&g_comm_count, 1u, __ATOMIC_RELEASE);
            listed = true;
        }
    }
    if (!listed) { comm_ioctl(fd, TIOCNXCL); tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    HANDLE h = tt_handle_alloc_access(o, o->u.file.access | 0x00800000u);
    if (!h) { comm_ioctl(fd, TIOCNXCL); tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }   /* handle table full */
    tt_set_last_error(0);
    return h;
}

/* the object goes away (file.cpp, before the fd closes) */
void tt_comm_release(tt_object *o)
{
    tt_comm *c = o->u.file.comm;
    if (!c) return;
    tt::KeepErrno keep_errno;
    {
        tt::SysvScopedLock lk(g_comm_list_lock);
        for (size_t i = 0; i < g_comm_list.size(); i++)
            if (g_comm_list[i] == c) { g_comm_list.erase(g_comm_list.begin() + (long)i); __atomic_sub_fetch(&g_comm_count, 1u, __ATOMIC_RELEASE); break; }
    }
    if (c->th_started) {
        pthread_mutex_lock(&c->m); c->stop = true; pthread_cond_broadcast(&c->c); pthread_mutex_unlock(&c->m);
        wake_engine(c);
        pthread_join(c->th, NULL);
    }
    if (c->modem_started) {
        pthread_mutex_lock(&c->m);
        c->modem_stop = true;
        pthread_cond_broadcast(&c->modem_cv);
        while (!c->modem_exited) {
            if (c->modem_waiting) {
                for (int tries = 0; tries < 8; tries++) {
                    int r = pthread_kill(c->modem_th, SIG_IOWAKE);
                    if (r == 0 || r != EAGAIN) break;
                    sched_yield();
                }
            }
            struct timespec ts;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            ts.tv_nsec += 5000000;
            if (ts.tv_nsec >= 1000000000) { ts.tv_sec++; ts.tv_nsec -= 1000000000; }
            pthread_cond_clockwait(&c->modem_cv, &c->m, CLOCK_MONOTONIC, &ts);
        }
        pthread_mutex_unlock(&c->m);
        pthread_join(c->modem_th, NULL);
    }
    {
        pthread_mutex_lock(&c->m);
        for (auto *v : { &c->reads, &c->writes }) {
            for (comm_op *op : *v) finish(c, op, ST_CANCELLED);
            v->clear();
        }
        if (c->wait) { finish(c, c->wait, ST_CANCELLED); c->wait = nullptr; }
        drain_overlapped(c);
        pthread_mutex_unlock(&c->m);
    }
    if (c->wake >= 0) close(c->wake);
    comm_ioctl(c->fd, TIOCNXCL);   /* the flag belongs to the tty, which outlives this open when others hold it */
    pthread_cond_destroy(&c->modem_cv);
    pthread_cond_destroy(&c->c);
    pthread_mutex_destroy(&c->m);
    delete c;
    o->u.file.comm = NULL;
    if (__atomic_load_n(&g_comm_op_retire, __ATOMIC_ACQUIRE)) comm_op_reap();
}

/* CancelIo(Ex), PurgeComm, the last CloseHandle (iocp.cpp): end matching pending operations */
static bool cancel_ops(tt_comm *c, void *ov, tt_thread *only, int kinds /* bit per op_kind */)
{
    bool any = false;
    bool had_writes = !c->writes.empty();
    auto hit = [&](comm_op *op) { return (kinds & (1 << op->kind)) && (!ov || op->ov == ov) && (!only || op->issuer == only->serial); };
    for (auto *v : { &c->reads, &c->writes })
        for (size_t i = 0; i < v->size();)
            if (hit((*v)[i])) { comm_op *op = (*v)[i]; v->erase(v->begin() + i); finish(c, op, ST_CANCELLED); any = true; }
            else i++;
    if (c->wait && hit(c->wait)) { comm_op *w = c->wait; c->wait = nullptr; finish(c, w, ST_CANCELLED); any = true; }
    if (c->wait && sync_issuer_gone(c->wait)) { comm_op *w = c->wait; c->wait = nullptr; finish(c, w, ST_CANCELLED); }
    if (had_writes && c->writes.empty()) pthread_cond_broadcast(&c->c);
    return any;
}
bool tt_comm_cancel(tt_object *o, void *ov, tt_thread *only)
{
    tt_comm *c = o->u.file.comm;
    pthread_mutex_lock(&c->m);
    bool any = cancel_ops(c, ov, only, 7);
    drain_overlapped(c);
    pthread_mutex_unlock(&c->m);
    return any;
}
bool tt_comm_cancel_sync(uint64_t serial)
{
    if (!serial || !__atomic_load_n(&g_comm_count, __ATOMIC_ACQUIRE) ||
        !__atomic_load_n(&g_comm_issuer_ops[comm_issuer_slot(serial)], __ATOMIC_ACQUIRE))
        return false;
    bool any = false;
    tt::SysvScopedLock lk(g_comm_list_lock);
    for (tt_comm *c : g_comm_list) {
        pthread_mutex_lock(&c->m);
        bool had_writes = !c->writes.empty();
        for (auto *v : { &c->reads, &c->writes })
            for (size_t i = 0; i < v->size();)
                if (!(*v)[i]->ov && (*v)[i]->issuer == serial) {
                    comm_op *op = (*v)[i]; v->erase(v->begin() + (long)i);
                    finish(c, op, ST_CANCELLED); any = true;
                } else i++;
        if (c->wait && !c->wait->ov && c->wait->issuer == serial) {
            comm_op *w = c->wait; c->wait = nullptr;
            finish(c, w, ST_CANCELLED); any = true;
        }
        if (c->wait && sync_issuer_gone(c->wait)) { comm_op *w = c->wait; c->wait = nullptr; finish(c, w, ST_CANCELLED); }
    if (had_writes && c->writes.empty()) pthread_cond_broadcast(&c->c);
        pthread_mutex_unlock(&c->m);
    }
    return any;
}
void tt_comm_thread_gone(tt_thread *t)
{
    if (!t || !t->serial || !__atomic_load_n(&g_comm_count, __ATOMIC_ACQUIRE) ||
        !__atomic_load_n(&g_comm_issuer_ops[comm_issuer_slot(t->serial)], __ATOMIC_ACQUIRE))
        return;
    std::vector<tt_object *> snap;
    bool snapped = false;
    {
        tt::SysvScopedLock lk(g_comm_list_lock);
        if (tt::try_vec_grow(snap, g_comm_list.size())) {
            for (tt_comm *c : g_comm_list)
                if (c->obj && tt_object_try_ref(c->obj)) snap.push_back(c->obj);
            snapped = true;
        }
    }
    if (snapped) {
        for (tt_object *o : snap) {
            if (o->u.file.comm) tt_comm_cancel(o, nullptr, t);
            tt_object_release(o);
        }
        return;
    }
    uint64_t after_id = 0;
    for (;;) {
        tt_object *batch[64];
        size_t bn = 0;
        {
            tt::SysvScopedLock lk(g_comm_list_lock);
            for (tt_comm *c : g_comm_list) {
                if (bn >= 64) break;
                if (c->list_id <= after_id) continue;
                after_id = c->list_id;
                if (c->obj && tt_object_try_ref(c->obj)) batch[bn++] = c->obj;
            }
        }
        if (!bn) break;
        for (size_t i = 0; i < bn; i++) {
            if (batch[i]->u.file.comm) tt_comm_cancel(batch[i], nullptr, t);
            tt_object_release(batch[i]);
        }
    }
}

static inline uint64_t comm_add_deadline(uint64_t now, DWORD mul, DWORD n, DWORD constant)
{
    uint64_t prod = (uint64_t)mul * (uint64_t)n;
    uint64_t add = (UINT64_MAX - prod < (uint64_t)constant) ? UINT64_MAX : prod + (uint64_t)constant;
    return (UINT64_MAX - now < add) ? UINT64_MAX : now + add;
}
static BOOL transfer(tt_object *o, void *buf, DWORD n, DWORD *done, void *ovp, bool write,
                     comm_apc_t apc = nullptr, tt_thread *apc_th = nullptr)
{
    tt_comm *c = o->u.file.comm;
    OVL *ov = (OVL *)ovp;
    if (done) {
        if (!tt_mem_writable(done, sizeof *done)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        *done = 0;
    }
    if (o->u.file.overlapped && !ov) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (ov && !tt_is_nt_req(ov) && !tt_mem_writable(ov, sizeof(OVL))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (n) {
        NTSTATUS pst = 0;
        if (!buf || (write ? !tt_probe_read_range(buf, n, &pst) : !tt_probe_write_range(buf, n, &pst))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    }
    if (!n) {   /* serial.sys: a zero-byte transfer needs a byte offset (>= 0; -1 FILE_WRITE_TO_END_OF_FILE for writes) */
        int64_t off = ov ? (int64_t)((uint64_t)ov->OffsetHigh << 32 | ov->Offset) : -3;
        if (off < 0 && !(write && off == -1)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* OVERLAPPED untouched */
        if (apc) {
            tt_complete_io_apc(apc_th, apc, ov, 0, 0);
        } else {
            tt_overlapped_start(ov);
            tt_overlapped_complete(o, ov, 0, 0, true);
        }
        return TRUE;
    }
    comm_op *op = new (std::nothrow) comm_op{ write ? OP_WRITE : OP_READ, nullptr, (uint8_t *)buf, n };
    if (!op) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    op->issuer = tt_issuer();
    op->apc = apc;
    op->apc_th = apc_th;
    tt::UnwindUndo op_u(nullptr, comm_op_pre_unwind, true);
    {
        tt::NoStop ns;
        op->track_issuer();
        op_u.held(op);
    }
    pthread_mutex_lock(&c->m);
    COMMTIMEOUTS_ to = c->to;
    pthread_mutex_unlock(&c->m);
    uint64_t now = now_ms();
    if (write) {
        if (to.WriteTotalTimeoutMultiplier || to.WriteTotalTimeoutConstant)
            op->deadline = comm_add_deadline(now, to.WriteTotalTimeoutMultiplier, n, to.WriteTotalTimeoutConstant);
    } else if (to.ReadIntervalTimeout == 0xFFFFFFFF && !to.ReadTotalTimeoutMultiplier && !to.ReadTotalTimeoutConstant) {
        op->deadline = now;   /* return at once with what is there */
    } else if (to.ReadIntervalTimeout == 0xFFFFFFFF && to.ReadTotalTimeoutMultiplier == 0xFFFFFFFF && to.ReadTotalTimeoutConstant != 0xFFFFFFFF) {
        op->first_byte_ends = true;   /* what is there, else the first byte to arrive within the constant */
        op->deadline = comm_add_deadline(now, 0, 0, to.ReadTotalTimeoutConstant);
    } else if (to.ReadIntervalTimeout == 0xFFFFFFFF && to.ReadTotalTimeoutMultiplier != 0xFFFFFFFF && to.ReadTotalTimeoutConstant != 0xFFFFFFFF) {
        op->queued_ends = true;       /* what is there, else all n bytes within the total timeout */
        op->deadline = comm_add_deadline(now, to.ReadTotalTimeoutMultiplier, n, to.ReadTotalTimeoutConstant);
    } else {
        if (to.ReadTotalTimeoutMultiplier || to.ReadTotalTimeoutConstant)
            op->deadline = comm_add_deadline(now, to.ReadTotalTimeoutMultiplier, n, to.ReadTotalTimeoutConstant);
        if (to.ReadIntervalTimeout != 0xFFFFFFFF) op->interval = to.ReadIntervalTimeout;
    }
    return submit(c, op, done, ov, o->u.file.overlapped, &op_u);
}
BOOL tt_comm_read(tt_object *o, void *buf, DWORD n, DWORD *done, void *ov,
                  void (WINAPI *apc)(DWORD, DWORD, void *), tt_thread *apc_th)
{ return transfer(o, buf, n, done, ov, false, apc, apc_th); }
BOOL tt_comm_write(tt_object *o, const void *buf, DWORD n, DWORD *done, void *ov,
                   void (WINAPI *apc)(DWORD, DWORD, void *), tt_thread *apc_th)
{ return transfer(o, (void *)buf, n, done, ov, true, apc, apc_th); }

/* FlushFileBuffers: until the queued writes and the device's output are sent */
BOOL tt_comm_flush(tt_object *o)
{
    tt::KeepErrno keep_errno;
    tt_comm *c = o->u.file.comm;
    {
        tt::SysvScopedLock l(c->m);
        while (!c->writes.empty() && !c->stop && !tt_process_only_exiter())
            tt_cond_wait_look(&c->c, &c->m);
    }
    if (tt_process_only_exiter()) return TRUE;
    while (tcdrain(c->fd) < 0 && errno == EINTR) {}
    return TRUE;
}

/* ------------------------------------------------------------------ the communications API */

static WINAPI BOOL tt_GetCommState(HANDLE h, DCB_ *d)
{
    tt::Ref r; tt_comm *c = comm_of(h, r);
    if (!c) return FALSE;
    if (!d || !tt_mem_writable(d, sizeof *d)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    k_termios2 t;
    int err = 0;
    if (!get_tio(c, &t, &err)) { tt_set_last_error(tt_errno_to_win(err)); return FALSE; }
    DCB_ out{};
    { tt::SysvScopedLock l(c->m); fill_dcb(c, t, &out); }
    if (!tt_poke_copy(d, &out, sizeof out)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_SetCommState(HANDLE h, const DCB_ *d)
{
    tt::Ref r; tt_comm *c = comm_of(h, r);
    if (!c) return FALSE;
    DCB_ dcb{};
    if (!d || !tt_peek_copy(&dcb, d, sizeof dcb)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    /* what the Windows serial driver refuses (STATUS_INVALID_PARAMETER) */
    if (!dcb.BaudRate || dcb.ByteSize < 5 || dcb.ByteSize > 8 || dcb.Parity > 4 || dcb.StopBits > 2 ||
        (dcb.ByteSize == 5 && dcb.StopBits == 2) || (dcb.ByteSize != 5 && dcb.StopBits == 1) ||
        ((dcb.fOutX || dcb.fInX) && dcb.XonChar == dcb.XoffChar)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    k_termios2 t;
    int err = 0;
    if (!get_tio(c, &t, &err)) { tt_set_last_error(tt_errno_to_win(err)); return FALSE; }
    t.c_cflag &= ~(tcflag_t)(CBAUD | CSIZE | CSTOPB | PARENB | PARODD | CMSPAR | CRTSCTS);
    t.c_cflag |= BOTHER | (dcb.ByteSize == 5 ? CS5 : dcb.ByteSize == 6 ? CS6 : dcb.ByteSize == 7 ? CS7 : CS8);
    t.c_ispeed = t.c_ospeed = dcb.BaudRate;
    if (dcb.StopBits) t.c_cflag |= CSTOPB;
    switch (dcb.Parity) {
    case 1: t.c_cflag |= PARENB | PARODD; break;
    case 2: t.c_cflag |= PARENB; break;
    case 3: t.c_cflag |= PARENB | PARODD | CMSPAR; break;
    case 4: t.c_cflag |= PARENB | CMSPAR; break;
    }
    t.c_iflag &= ~(tcflag_t)(INPCK | IXON | IXOFF | IXANY);
    if (dcb.fParity) t.c_iflag |= INPCK;
    if (dcb.fOutX) t.c_iflag |= IXON;
    if (dcb.fInX) t.c_iflag |= IXOFF;
    if (dcb.fOutxCtsFlow || dcb.fRtsControl == 2) t.c_cflag |= CRTSCTS;
    t.c_cc[K_VSTART] = (cc_t)dcb.XonChar; t.c_cc[K_VSTOP] = (cc_t)dcb.XoffChar;
    if (comm_ioctl(c->fd, TCSETS2_, &t, &err) < 0) { tt_set_last_error(err == EINVAL ? ERROR_INVALID_PARAMETER : tt_errno_to_win(err)); return FALSE; }
    tt::SysvScopedLock l(c->m);
    c->kept = dcb;
    set_lines(c, (dcb.fDtrControl ? TIOCM_DTR : 0) | (dcb.fRtsControl ? TIOCM_RTS : 0), (dcb.fDtrControl ? 0 : TIOCM_DTR) | (dcb.fRtsControl ? 0 : TIOCM_RTS));
    return TRUE;
}

static WINAPI BOOL tt_GetCommTimeouts(HANDLE h, COMMTIMEOUTS_ *to)
{
    tt::Ref r; tt_comm *c = comm_of(h, r);
    if (!c) return FALSE;
    if (!to || !tt_mem_writable(to, sizeof *to)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    COMMTIMEOUTS_ out;
    { tt::SysvScopedLock l(c->m); out = c->to; }
    if (!tt_poke_copy(to, &out, sizeof out)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetCommTimeouts(HANDLE h, const COMMTIMEOUTS_ *to)
{
    tt::Ref r; tt_comm *c = comm_of(h, r);
    if (!c) return FALSE;
    COMMTIMEOUTS_ in{};
    if (!to || !tt_peek_copy(&in, to, sizeof in)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    /* MAXDWORD for both read totals is not a valid combination (serial driver) */
    if (in.ReadIntervalTimeout == 0xFFFFFFFF && in.ReadTotalTimeoutMultiplier == 0xFFFFFFFF && in.ReadTotalTimeoutConstant == 0xFFFFFFFF) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    tt::SysvScopedLock l(c->m);
    c->to = in;
    return TRUE;
}

static WINAPI BOOL tt_SetupComm(HANDLE h, DWORD in, DWORD out)
{
    tt::Ref r; tt_comm *c = comm_of(h, r);
    if (!c) return FALSE;
    bool need_grow = false;
    {
        tt::SysvScopedLock l(c->m);
        need_grow = (in > c->ring_cap);
    }
    uint8_t *nbuf = nullptr;
    if (need_grow) {
        nbuf = (uint8_t *)malloc(in);
        if (!nbuf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    bool grew = false;
    uint8_t *old_ring = nullptr;
    {
        tt::SysvScopedLock l(c->m);
        if (in > c->ring_cap && nbuf) {   /* the queue only grows; its contents stay */
            size_t k = c->count;
            ring_take(c, nbuf, k);
            old_ring = c->ring;
            c->ring = nbuf;
            c->ring_cap = in;
            c->head = 0;
            c->count = k;
            nbuf = nullptr;
            grew = true;
        }
        c->out_queue = out;
    }
    free(old_ring);
    free(nbuf);
    if (grew) wake_engine(c);
    return TRUE;
}

static WINAPI BOOL tt_GetCommProperties(HANDLE h, COMMPROP_ *p)
{
    tt::Ref r; tt_comm *c = comm_of(h, r);
    if (!c) return FALSE;
    if (!p || !tt_mem_writable(p, sizeof *p)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    memset(p, 0, sizeof *p);
    p->wPacketLength = sizeof *p;
    p->wPacketVersion = 2;
    p->dwServiceMask = 1;                  /* SP_SERIALCOMM */
    p->dwMaxBaud = 0x10000000;             /* BAUD_USER: any rate (BOTHER) */
    p->dwProvSubType = 1;                  /* PST_RS232 */
    p->dwProvCapabilities = 0xFF;          /* DTRDSR RTSCTS RLSD PARITY_CHECK XONXOFF SETXCHAR TOTALTIMEOUTS INTTIMEOUTS */
    p->dwSettableParams = 0x7F;            /* PARITY BAUD DATABITS STOPBITS HANDSHAKING PARITY_CHECK RLSD */
    p->dwSettableBaud = 0x1007FFFF;        /* BAUD_075 .. BAUD_57600 and BAUD_USER */
    p->wSettableData = 0x0F;               /* DATABITS_5 .. DATABITS_8 */
    p->wSettableStopParity = 0x1F07;       /* STOPBITS_10/15/20, PARITY_NONE/ODD/EVEN/MARK/SPACE */
    DWORD out_q = 0, rx_q = 0;
    { tt::ScopedLock l(c->m); out_q = c->out_queue; rx_q = (DWORD)c->ring_cap; }
    p->dwCurrentTxQueue = out_q;
    p->dwCurrentRxQueue = rx_q;
    return TRUE;
}

static WINAPI BOOL tt_PurgeComm(HANDLE h, DWORD flags)
{
    tt::KeepErrno keep_errno;
    tt::Ref r; tt_comm *c = comm_of(h, r);
    if (!c) return FALSE;
    if (!flags || (flags & ~0xFu)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    {
        tt::SysvScopedLock l(c->m);
        cancel_ops(c, nullptr, nullptr, ((flags & 1) ? 1 << OP_WRITE : 0) | ((flags & 2) ? 1 << OP_READ : 0));
        if (flags & 4) tcflush(c->fd, TCOFLUSH);
        if (flags & 8) { tcflush(c->fd, TCIFLUSH); c->head = c->count = 0; c->rx80 = false; }
        drain_overlapped(c);
        pthread_cond_broadcast(&c->c);
    }
    if (flags & 8) wake_engine(c);
    return TRUE;
}

static WINAPI BOOL tt_ClearCommError(HANDLE h, DWORD *errors, COMSTAT_ *st)
{
    tt::KeepErrno keep_errno;
    tt::Ref r; tt_comm *c = comm_of(h, r);
    if (!c) return FALSE;
    if ((errors && !tt_mem_writable(errors, sizeof *errors)) || (st && !tt_mem_writable(st, sizeof *st))) {
        tt_set_last_error(ERROR_NOACCESS); return FALSE;
    }
    DWORD err_out = 0;
    COMSTAT_ st_out = {};
    {
        tt::SysvScopedLock l(c->m);
        service(c);
        err_out = c->errors;
        c->errors = 0;
        if (st) {
            int inq = 0, outq = 0;
            if (comm_ioctl(c->fd, TIOCINQ, &inq) < 0) inq = 0;
            if (comm_ioctl(c->fd, TIOCOUTQ, &outq) < 0) outq = 0;
            DWORD pending = 0;
            for (comm_op *op : c->writes) pending += op->n - op->done;
            st_out.flags = 0;
            st_out.cbInQue = (DWORD)c->count + (DWORD)inq;
            st_out.cbOutQue = (DWORD)outq + pending;
        }
        if (c->done_head) complete_overlapped(c);
    }
    if (errors) *errors = err_out;
    if (st) *st = st_out;
    return TRUE;
}

static WINAPI BOOL tt_EscapeCommFunction(HANDLE h, DWORD fn)
{
    if (fn < 1 || fn > 9) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::Ref r; tt_comm *c = comm_of(h, r);
    if (!c) return FALSE;
    tt::KeepErrno keep_errno;
    tt::SysvScopedLock l(c->m);
    switch (fn) {
    case 1: tcflow(c->fd, TCOOFF); return TRUE;    /* SETXOFF: transmit as if XOFF was received */
    case 2: tcflow(c->fd, TCOON); return TRUE;     /* SETXON */
    case 3: set_lines(c, TIOCM_RTS, 0); return TRUE;
    case 4: set_lines(c, 0, TIOCM_RTS); return TRUE;
    case 5: set_lines(c, TIOCM_DTR, 0); return TRUE;
    case 6: set_lines(c, 0, TIOCM_DTR); return TRUE;
    case 7: return TRUE;                            /* RESETDEV: printers only, nothing for a serial port */
    case 8: { int err = 0; if (comm_ioctl(c->fd, TIOCSBRK, nullptr, &err) < 0 && err != ENOTTY && err != EINVAL) { tt_set_last_error(tt_errno_to_win(err)); return FALSE; } return TRUE; }
    case 9: { int err = 0; if (comm_ioctl(c->fd, TIOCCBRK, nullptr, &err) < 0 && err != ENOTTY && err != EINVAL) { tt_set_last_error(tt_errno_to_win(err)); return FALSE; } return TRUE; }
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}
static WINAPI BOOL tt_SetCommBreak(HANDLE h) { return tt_EscapeCommFunction(h, 8); }
static WINAPI BOOL tt_ClearCommBreak(HANDLE h) { return tt_EscapeCommFunction(h, 9); }

static WINAPI BOOL tt_GetCommModemStatus(HANDLE h, DWORD *st)
{
    tt::Ref r; tt_comm *c = comm_of(h, r);
    if (!c) return FALSE;
    if (!st || !tt_mem_writable(st, sizeof *st)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    int b = 0;
    { tt::SysvScopedLock l(c->m); b = modem_bits(c); }
    DWORD val = ((b & TIOCM_CTS) ? MS_CTS_ON : 0) | ((b & TIOCM_DSR) ? MS_DSR_ON : 0) | ((b & TIOCM_RNG) ? MS_RING_ON : 0) | ((b & TIOCM_CD) ? MS_RLSD_ON : 0);
    if (!tt_poke_copy(st, &val, sizeof val)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_GetCommMask(HANDLE h, DWORD *mask)
{
    tt::Ref r; tt_comm *c = comm_of(h, r);
    if (!c) return FALSE;
    if (!mask || !tt_mem_writable(mask, sizeof *mask)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DWORD out = 0;
    { tt::SysvScopedLock l(c->m); out = c->mask; }
    if (!tt_poke_copy(mask, &out, sizeof out)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
/* a new mask ends a pending WaitCommEvent (its mask 0) and forgets recorded events it no longer asks for */
static WINAPI BOOL tt_SetCommMask(HANDLE h, DWORD mask)
{
    tt::Ref r; tt_comm *c = comm_of(h, r);
    if (!c) return FALSE;
    if (mask & ~EV_ALL) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    pthread_mutex_lock(&c->m);
    if (c->wait) { comm_op *w = c->wait; c->wait = nullptr; if (w->mask_out) tt_poke(w->mask_out, (DWORD)0); w->done = sizeof(DWORD); finish(c, w, 0); }
    c->mask = mask; c->history &= mask;   /* events the new mask still asks for stay */
    c->mstat = modem_bits(c);
    if (c->have_ic) comm_ioctl(c->fd, TIOCGICOUNT, &c->ic);
    if (c->tx_pending && c->writes.empty()) {
        int q = 0;
        if (comm_ioctl(c->fd, TIOCOUTQ, &q) < 0 || q <= 0) c->tx_pending = false;
    }
    drain_overlapped(c);
    pthread_mutex_unlock(&c->m);
    wake_engine(c);
    return TRUE;
}

static WINAPI BOOL tt_WaitCommEvent(HANDLE h, DWORD *mask, OVL *ov)
{
    tt::RetireObjPin r;
    tt_comm *c = nullptr;
    {
        tt::Ref tmp;
        {
            tt::NoStop ns;
            c = comm_of(h, tmp);
            if (c) r.take_locked(tmp.release());
        }
    }
    if (!c) return FALSE;
    tt_object *o = r.get();
    if (o->u.file.overlapped && !ov) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!mask || !tt_mem_writable(mask, sizeof(*mask))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (ov && !tt_is_nt_req(ov) && !tt_mem_writable(ov, sizeof(OVL))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    {
        tt::SysvScopedLock l(c->m);
        /* no events asked for, or another wait still pending: STATUS_INVALID_PARAMETER */
        if (!c->mask || c->wait) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    if (!tt_poke(mask, (DWORD)0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    comm_op *op = new (std::nothrow) comm_op{ OP_WAIT, nullptr, nullptr, 0 };
    if (!op) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    op->mask_out = mask;
    op->issuer = tt_issuer();
    tt::UnwindUndo op_u(nullptr, comm_op_pre_unwind, true);
    {
        tt::NoStop ns;
        op->track_issuer();
        op_u.held(op);
    }
    DWORD n;
    return submit(c, op, &n, ov, o->u.file.overlapped, &op_u);
}

static WINAPI BOOL tt_TransmitCommChar(HANDLE h, char ch)
{
    tt::RetireObjPin r;
    tt_comm *c = nullptr;
    {
        tt::Ref tmp;
        {
            tt::NoStop ns;
            c = comm_of(h, tmp);
            if (c) r.take_locked(tmp.release());
        }
    }
    if (!c) return FALSE;
    tt::KeepErrno keep_errno;
    uint64_t end = now_ms() + 1000;
    for (;;) {
        ssize_t w = write(c->fd, &ch, 1);
        if (w == 1) { tt::SysvScopedLock l(c->m); c->tx_pending = true; wake_engine(c); return TRUE; }
        if (w < 0 && errno != EAGAIN && errno != EINTR) { tt_set_last_error(tt_errno_to_win(errno)); return FALSE; }
        if (now_ms() >= end) { tt_set_last_error(ERROR_TIMEOUT); return FALSE; }
        tt_poll_fd_eintr(c->fd, POLLOUT, 10);
    }
}

/* ---- COMMCONFIG ---- */
static WINAPI BOOL tt_GetCommConfig(HANDLE h, COMMCONFIG_ *cc, DWORD *size)
{
    DWORD sz = 0;
    if (!size || !cc || !tt_peek_copy(&sz, size, sizeof sz) || !tt_mem_writable(size, sizeof *size)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    tt::Ref r; tt_comm *c = comm_of(h, r);
    if (!c) return FALSE;
    DWORD need = sizeof *cc;
    if (sz < need) {
        if (!tt_poke_copy(size, &need, sizeof need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return FALSE;
    }
    if (!tt_mem_writable(cc, sizeof *cc)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    COMMCONFIG_ out{};
    out.dwSize = sizeof out; out.wVersion = 1; out.dwProviderSubType = 1;   /* PST_RS232 */
    if (!tt_GetCommState(h, &out.dcb)) return FALSE;
    if (!tt_poke_copy(cc, &out, sizeof out) || !tt_poke_copy(size, &need, sizeof need)) {
        tt_set_last_error(ERROR_NOACCESS); return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_SetCommConfig(HANDLE h, const COMMCONFIG_ *cc, DWORD size)
{
    tt::Ref r; tt_comm *c = comm_of(h, r);
    if (!c) return FALSE;
    if (!cc || size < sizeof *cc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    COMMCONFIG_ in{};
    if (!tt_peek_copy(&in, cc, sizeof in)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return tt_SetCommState(h, &in.dcb);
}

/* The default configuration of a port (serialui): 9600 baud, 8 data bits, no parity, one stop bit
 * until SetDefaultCommConfig stores another, in HKLM\System\CurrentControlSet\Services\Serial\Defaults. */
namespace {
#define COMM_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })
typedef LONG (WINAPI *create_key_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *set_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *close_t)(HANDLE);
const HANDLE HKLM_ = (HANDLE)(LONG_PTR)(LONG)0x80000002;
const char16_t defaults_key[] = u"System\\CurrentControlSet\\Services\\Serial\\Defaults";
/* "COMn" of a port that exists (a dosdevices link or the tty) */
int port_name(const WCHAR *name, WCHAR *val)
{
    tt::KeepErrno keep_errno;
    if (!name) return 0;
    char a[16]; int i = 0;
    for (; name[i] && i < 15; i++) { if (name[i] > 0x7F) return 0; a[i] = (char)name[i]; }
    if (name[i]) return 0;
    a[i] = 0;
    if (a[0] == '\\') return 0;
    int n = com_number(a);
    if (!n) return 0;
    struct stat st;
    if (stat(com_device(n).c_str(), &st)) return 0;
    char v[8]; snprintf(v, sizeof v, "COM%d", n);
    for (i = 0; v[i]; i++) val[i] = (WCHAR)v[i];
    val[i] = 0;
    return n;
}
bool read_comm_wstr(const WCHAR *p, std::u16string &out)
{
    return tt_peek_guest_wstr(p, out);
}
bool read_comm_astr(const char *p, std::string &out)
{
    return tt_peek_guest_astr(p, out);
}
}
static WINAPI BOOL tt_GetDefaultCommConfigW(const WCHAR *name, COMMCONFIG_ *cc, DWORD *size)
{
    std::u16string nbuf;
    if (!size || !cc || !tt_mem_writable(size, sizeof *size) || !read_comm_wstr(name, nbuf) || nbuf.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    WCHAR val[8];
    if (!port_name((const WCHAR *)nbuf.c_str(), val)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    DWORD sz = *size;
    if (sz < sizeof *cc) { *size = sizeof *cc; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return FALSE; }
    if (!tt_mem_writable(cc, sizeof *cc)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    memset(cc, 0, sizeof *cc);
    cc->dwSize = sizeof *cc; cc->wVersion = 1; cc->dwProviderSubType = 1;
    DCB_ &d = cc->dcb;
    d.DCBlength = sizeof d; d.BaudRate = 9600; d.fBinary = 1; d.fDtrControl = 1; d.fRtsControl = 1; d.fTXContinueOnXoff = 1;
    d.ByteSize = 8; d.XonChar = 0x11; d.XoffChar = 0x13; d.XonLim = 2048; d.XoffLim = 512;
    HANDLE k;
    if (!COMM_API("advapi32", "RegCreateKeyExW", create_key_t)(HKLM_, (const WCHAR *)defaults_key, 0, nullptr, 0, 0x20019 /* KEY_READ */, nullptr, &k, nullptr)) {
        DCB_ stored; DWORD type, len = sizeof stored;
        if (!COMM_API("advapi32", "RegQueryValueExW", query_t)(k, val, nullptr, &type, (BYTE *)&stored, &len) && type == 3 /* REG_BINARY */ && len == sizeof stored) d = stored;
        COMM_API("advapi32", "RegCloseKey", close_t)(k);
    }
    *size = sizeof *cc;
    return TRUE;
}
static WINAPI BOOL tt_SetDefaultCommConfigW(const WCHAR *name, const COMMCONFIG_ *cc, DWORD size)
{
    WCHAR val[8];
    if (!cc || size < sizeof *cc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(cc, sizeof *cc)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::u16string nbuf;
    if (!read_comm_wstr(name, nbuf) || !port_name((const WCHAR *)nbuf.c_str(), val)) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE;
    }
    const DCB_ &d = cc->dcb;
    if (!d.BaudRate || d.ByteSize < 5 || d.ByteSize > 8 || d.Parity > 4 || d.StopBits > 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    HANDLE k;
    LONG e = COMM_API("advapi32", "RegCreateKeyExW", create_key_t)(HKLM_, (const WCHAR *)defaults_key, 0, nullptr, 0, 0xF003F /* KEY_ALL_ACCESS */, nullptr, &k, nullptr);
    if (!e) { e = COMM_API("advapi32", "RegSetValueExW", set_t)(k, val, 0, 3, (const BYTE *)&d, sizeof d); COMM_API("advapi32", "RegCloseKey", close_t)(k); }
    if (e) { tt_set_last_error((DWORD)e); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetDefaultCommConfigA(const char *name, COMMCONFIG_ *cc, DWORD *size)
{
    std::string aname;
    if (!read_comm_astr(name, aname)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (aname.size() > (size_t)INT_MAX - 1) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    WCHAR *w = tt_acp2w(aname.c_str(), -1);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    BOOL ok = tt_GetDefaultCommConfigW(w, cc, size);
    free(w);
    return ok;
}
static WINAPI BOOL tt_SetDefaultCommConfigA(const char *name, const COMMCONFIG_ *cc, DWORD size)
{
    std::string aname;
    if (!read_comm_astr(name, aname)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    if (aname.size() > (size_t)INT_MAX - 1) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    WCHAR *w = tt_acp2w(aname.c_str(), -1);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    BOOL ok = tt_SetDefaultCommConfigW(w, cc, size);
    free(w);
    return ok;
}

/* ---- BuildCommDCB: mode.com syntax ("baud=9600 parity=n data=8 stop=1" or "96,n,8,1[,x|p]"), an
 * optional "COMn:" in front. Only the fields the string names change; on failure nothing does. */
namespace {
struct parser { const char *p; };
bool eat_ws(parser &s) { bool any = false; while (*s.p == ' ' || *s.p == '\t') { s.p++; any = true; } return any; }
bool number(parser &s, DWORD *out)
{
    if (*s.p < '0' || *s.p > '9') return false;
    uint64_t v = 0;
    while (*s.p >= '0' && *s.p <= '9') { v = v * 10 + (uint64_t)(*s.p++ - '0'); if (v > 0xFFFFFFFFu) return false; }
    *out = (DWORD)v;
    return true;
}
bool word(parser &s, const char *w)
{
    size_t n = strlen(w);
    if (strncasecmp(s.p, w, n)) return false;
    s.p += n;
    return true;
}
/* "1", "1.5", "2" */
bool stop_bits(parser &s, BYTE *out)
{
    if (word(s, "1.5")) { *out = 1; return true; }
    if (*s.p == '1' && (s.p[1] < '0' || s.p[1] > '9') && s.p[1] != '.') { s.p++; *out = 0; return true; }
    if (*s.p == '2' && (s.p[1] < '0' || s.p[1] > '9') && s.p[1] != '.') { s.p++; *out = 2; return true; }
    return false;
}
bool parity(parser &s, BYTE *out)
{
    static const char letters[] = "noems";   /* NOPARITY ODDPARITY EVENPARITY MARKPARITY SPACEPARITY */
    char ch = (char)tolower((unsigned char)*s.p);
    const char *f = ch ? strchr(letters, ch) : nullptr;
    if (!f) return false;
    s.p++;
    *out = (BYTE)(f - letters);
    return true;
}
bool end_of_value(parser &s) { return !*s.p || *s.p == ' ' || *s.p == '\t'; }

bool parse_old(parser &s, DCB_ &d)
{
    DWORD baud;
    if (!number(s, &baud)) return false;
    switch (baud) {   /* mode.com's two-digit abbreviations */
    case 11: baud = 110; break; case 15: baud = 150; break; case 30: baud = 300; break; case 60: baud = 600; break;
    case 12: baud = 1200; break; case 24: baud = 2400; break; case 48: baud = 4800; break; case 96: baud = 9600; break;
    case 19: baud = 19200; break;
    }
    BYTE par, stop;
    eat_ws(s); if (*s.p++ != ',') return false; eat_ws(s);
    if (!parity(s, &par)) return false;
    eat_ws(s); if (*s.p++ != ',') return false; eat_ws(s);
    if (*s.p < '5' || *s.p > '8') return false;
    BYTE size = (BYTE)(*s.p++ - '0');
    eat_ws(s); if (*s.p++ != ',') return false; eat_ws(s);
    if (!stop_bits(s, &stop)) return false;
    eat_ws(s);
    char flow = 0;
    if (*s.p == ',') {
        s.p++; eat_ws(s);
        flow = (char)tolower((unsigned char)*s.p);
        if (flow != 'x' && flow != 'p') return false;
        s.p++; eat_ws(s);
    }
    if (*s.p) return false;
    d.BaudRate = baud; d.Parity = par; d.ByteSize = size; d.StopBits = stop;
    d.fOutX = d.fInX = flow == 'x';
    d.fOutxCtsFlow = d.fOutxDsrFlow = flow == 'p';
    d.fDtrControl = d.fRtsControl = flow == 'p' ? 2 /* HANDSHAKE */ : 1 /* ENABLE */;
    return true;
}

bool on_off(parser &s, bool *v)
{
    if (word(s, "on")) *v = true; else if (word(s, "off")) *v = false; else return false;
    return end_of_value(s);
}
bool parse_new(parser &s, DCB_ &d, COMMTIMEOUTS_ *to, bool *to_set)
{
    bool stop_given = false, baud_given = false;
    for (;;) {
        bool v;
        if (word(s, "baud=")) { DWORD b; if (!number(s, &b) || !end_of_value(s)) return false; d.BaudRate = b; baud_given = true; }
        else if (word(s, "parity=")) { BYTE p; if (!parity(s, &p) || !end_of_value(s)) return false; d.Parity = p; }
        else if (word(s, "data=")) { if (*s.p < '5' || *s.p > '8') return false; d.ByteSize = (BYTE)(*s.p++ - '0'); if (!end_of_value(s)) return false; }
        else if (word(s, "stop=")) { BYTE b; if (!stop_bits(s, &b) || !end_of_value(s)) return false; d.StopBits = b; stop_given = true; }
        else if (word(s, "to=")) {
            if (!on_off(s, &v)) return false;
            memset(to, 0, sizeof *to);
            if (v) to->WriteTotalTimeoutConstant = 60000;
            *to_set = true;
        }
        else if (word(s, "xon=")) { if (!on_off(s, &v)) return false; d.fOutX = d.fInX = v; }
        else if (word(s, "odsr=")) { if (!on_off(s, &v)) return false; d.fOutxDsrFlow = v; }
        else if (word(s, "octs=")) { if (!on_off(s, &v)) return false; d.fOutxCtsFlow = v; }
        else if (word(s, "idsr=")) { if (!on_off(s, &v)) return false; d.fDsrSensitivity = v; }
        else if (word(s, "dtr=")) { if (!on_off(s, &v)) return false; d.fDtrControl = v ? 1 : 0; }
        else if (word(s, "rts=")) { if (!on_off(s, &v)) return false; d.fRtsControl = v ? 1 : 0; }
        else return false;
        eat_ws(s);
        if (!*s.p) break;
    }
    if (!stop_given) d.StopBits = baud_given && d.BaudRate == 110 ? 2 : 0;   /* mode.com: two stop bits at 110 baud */
    return true;
}

bool build_dcb(const char *str, DCB_ *out, COMMTIMEOUTS_ *tout)
{
    parser s = { str };
    if (!*s.p) return true;   /* Win11 26100 (S133-RP-02): empty string succeeds leaving DCB/timeouts/LastError untouched */
    DCB_ d = *out;
    COMMTIMEOUTS_ to = {};
    if (tout) to = *tout;
    bool to_set = false;
    bool ok = (*s.p >= '0' && *s.p <= '9') ? parse_old(s, d) : parse_new(s, d, &to, &to_set);
    if (!ok) return false;
    *out = d;
    if (tout && to_set) *tout = to;
    return true;
}
}

void tt_comm_enumerate_ports(std::vector<std::pair<int, std::string>> &out)
{
    tt::KeepErrno keep_errno;
    out.clear();
    struct stat st;
    for (int n = 1; n <= 256; n++) {
        std::string link = std::string(tt_prefix) + "/dosdevices/com" + std::to_string(n);
        if (!stat(link.c_str(), &st)) {
            out.push_back({ n, link });
            continue;
        }
        char dev[64], sys[96];
        if (n <= 32) {
            snprintf(dev, sizeof dev, "/dev/ttyS%d", n - 1);
            snprintf(sys, sizeof sys, "/sys/class/tty/ttyS%d/device", n - 1);
            if (!stat(dev, &st) && !stat(sys, &st)) out.push_back({ n, dev });
        } else if (n <= 64) {
            snprintf(dev, sizeof dev, "/dev/ttyUSB%d", n - 33);
            if (!stat(dev, &st)) out.push_back({ n, dev });
        } else if (n <= 96) {
            snprintf(dev, sizeof dev, "/dev/ttyACM%d", n - 65);
            if (!stat(dev, &st)) out.push_back({ n, dev });
        }
    }
}

static WINAPI BOOL tt_BuildCommDCBAndTimeoutsA(const char *str, DCB_ *d, COMMTIMEOUTS_ *to)
{
    std::string s;
    if (!d || !tt_mem_writable(d, sizeof *d) || (to && !tt_mem_writable(to, sizeof *to)) ||
        !read_comm_astr(str, s)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (!build_dcb(s.c_str(), d, to)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_BuildCommDCBAndTimeoutsW(const WCHAR *str, DCB_ *d, COMMTIMEOUTS_ *to)
{
    std::u16string ws;
    if (!d || !tt_mem_writable(d, sizeof *d) || (to && !tt_mem_writable(to, sizeof *to)) ||
        !read_comm_wstr(str, ws)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (ws.size() > (size_t)INT_MAX - 1) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    char *a = tt_w2u((const WCHAR *)ws.c_str(), -1);
    BOOL ok = a && build_dcb(a, d, to);
    free(a);
    if (!ok) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_BuildCommDCBA(const char *str, DCB_ *d) { return tt_BuildCommDCBAndTimeoutsA(str, d, nullptr); }
static WINAPI BOOL tt_BuildCommDCBW(const WCHAR *str, DCB_ *d) { return tt_BuildCommDCBAndTimeoutsW(str, d, nullptr); }

TT_EXPORTS("kernel32", comm,
    TT_X(GetCommState), TT_X(SetCommState), TT_X(GetCommTimeouts), TT_X(SetCommTimeouts), TT_X(SetupComm), TT_X(GetCommProperties),
    TT_X(PurgeComm), TT_X(ClearCommError), TT_X(EscapeCommFunction), TT_X(SetCommBreak), TT_X(ClearCommBreak), TT_X(GetCommModemStatus),
    TT_X(GetCommMask), TT_X(SetCommMask), TT_X(WaitCommEvent), TT_X(TransmitCommChar), TT_X(GetCommConfig), TT_X(SetCommConfig),
    TT_X(GetDefaultCommConfigW), TT_X(GetDefaultCommConfigA), TT_X(SetDefaultCommConfigW), TT_X(SetDefaultCommConfigA),
    TT_X(BuildCommDCBA), TT_X(BuildCommDCBW), TT_X(BuildCommDCBAndTimeoutsA), TT_X(BuildCommDCBAndTimeoutsW))
