/*
 * Named pipes.
 *
 * \\.\pipe\<name> (names compare case-insensitively) is a set of server instances that every
 * Titania process of the user sees. Per name there is a namespace file,
 * $XDG_RUNTIME_DIR/titania-pipes/<hash>.ns, mapped shared: the pipe's parameters (from its first
 * instance) and one slot per instance with its state (listening, connected, disconnected), owner and
 * connection id. Each instance listens on its own Unix socket, <hash>.<slot>. A slot is alive while
 * its server holds a shared OFD lock on byte 1+slot of the namespace file, so the instances of a
 * crashed process disappear with it; byte 0 is the guard every state change takes.
 *
 * A client takes a listening instance under the guard, connects to its socket and marks the slot
 * connected with a new connection id. No listening instance is ERROR_PIPE_BUSY, no instance at all
 * ERROR_FILE_NOT_FOUND. After DisconnectNamedPipe the instance takes no client until
 * ConnectNamedPipe; the client it dropped sees ERROR_PIPE_NOT_CONNECTED (the slot remembers which
 * connection was disconnected), a closed server end ERROR_BROKEN_PIPE after the data. Every state
 * change bumps a futex word in the page; WaitNamedPipe sleeps on it.
 *
 * Message pipes are SOCK_SEQPACKET (one message per packet), byte pipes SOCK_STREAM. A message read
 * into a smaller buffer returns ERROR_MORE_DATA and keeps the rest for the next read (the end's
 * leftover); a byte-mode read of a message pipe joins messages. Overlapped handles pend through
 * iocp.cpp, whose transfers come back here (tt_pipe_nb_transfer).
 *
 * Not done: messages larger than the socket buffer (about 200 KiB) on message pipes.
 */
#include "titania.h"
#include "util/endian.h"
#include "nt_io.h"
#include "proclist.h"
#include <errno.h>
#include <new>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <linux/sockios.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <linux/futex.h>
#include <time.h>
#include <dirent.h>
#include <limits.h>
#include <unistd.h>
#include <algorithm>
#include <map>
#include <string>
#include <vector>

extern bool tt_async_accept(HANDLE h, tt_object *o, void *ov, int listen_fd);
extern void tt_async_cancel_all(HANDLE h, tt_object *o, DWORD status);
extern int tt_async_io(HANDLE h, tt_object *o, void *ov, void *buf, DWORD n, bool write, DWORD *done, void (WINAPI *apc)(DWORD, DWORD, void *));

namespace {
constexpr int NSLOTS = 256;
enum { S_FREE, S_LISTENING, S_CONNECTED, S_DISCONNECTED };
struct ns_slot { uint32_t state, server_pid, client_pid, open_mode; uint64_t gen, disc_gen; uint32_t out_size, in_size, sock_id, accepting /* atomic: the server's overlapped ConnectNamedPipe operations not completed yet */; uint64_t s_wr, c_rd, c_wr, s_rd;
                 uint32_t c_sqos /* the client's SECURITY_QUALITY_OF_SERVICE: level | SQOS_STATIC */,
                 listen_seq /* when it began to listen (the page's seq): a client takes the longest-listening instance */; };
struct ns_page { uint32_t magic, seq, max_inst, pipe_mode, timeout, nslots /* slots ever used */; uint64_t next_gen; char name[256]; ns_slot slots[NSLOTS]; };
static_assert(sizeof(ns_slot) == 88 && offsetof(ns_slot, gen) == 16 && offsetof(ns_slot, out_size) == 32 &&
              offsetof(ns_slot, s_wr) == 48 &&
              offsetof(ns_page, next_gen) == 24 && offsetof(ns_page, name) == 32 &&
              offsetof(ns_page, slots) == 288 && sizeof(ns_page) == 288 + NSLOTS * 88, "one layout for 32- and 64-bit processes");
constexpr uint32_t NS_MAGIC = 0x54504E35;   /* "TPN5" */
constexpr uint32_t SQOS_STATIC = 0x100;   /* c_sqos: static context tracking, captured at open */
constexpr DWORD ERROR_PIPE_BUSY_ = 231, ERROR_NO_DATA_ = 232, ERROR_PIPE_NOT_CONNECTED_ = 233, ERROR_PIPE_CONNECTED_ = 535,
                ERROR_PIPE_LISTENING_ = 536, ERROR_BROKEN_PIPE_ = 109, ERROR_BAD_PIPE_ = 230, ERROR_SEM_TIMEOUT_ = 121,
                ERROR_INVALID_NAME_ = 123, ERROR_NOT_FOUND_ = 1168, ERROR_INVALID_FUNCTION_ = 1;
constexpr NTSTATUS ST_PENDING = 0x103, ST_BUFFER_OVERFLOW = (NTSTATUS)0x80000005, ST_PIPE_BROKEN = (NTSTATUS)0xC000014B,
                   ST_PIPE_DISCONNECTED = (NTSTATUS)0xC00000B0, ST_PIPE_CLOSING = (NTSTATUS)0xC00000B1,
                   ST_PIPE_LISTENING = (NTSTATUS)0xC00000B3, ST_PIPE_EMPTY = (NTSTATUS)0xC00000D9,
                   ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D, ST_IO_DEVICE_ERROR = (NTSTATUS)0xC0000185,
                   ST_CANCELLED = (NTSTATUS)0xC0000120;

/* a pipe name's namespace, mapped once per process */
struct ns { std::string base; int fd; ns_page *pg; int refs; pthread_mutex_t lock; };
pthread_mutex_t ns_lock = PTHREAD_MUTEX_INITIALIZER;   /* protects nss list and n->refs only */
std::vector<ns *> nss;

std::string pipe_dir(void)
{
    const char *rt = getenv("XDG_RUNTIME_DIR");
    if (rt && *rt) {
        std::string d = std::string(rt) + "/titania-pipes";
        if ((!mkdir(d.c_str(), 0700) || errno == EEXIST) && !access(d.c_str(), W_OK | X_OK)) return d;
    }
    char b[PATH_MAX];
    return tt_tmp_private_dir("titania-pipes", b, sizeof b) ? b : "/nonexistent/titania-pipes";   /* none: no pipe opens */
}
/* <dir>/<hash of the lowercased name>: any name fits sun_path, "a/b" and "a\b" stay apart */
std::string pipe_base(const char *name)
{
    uint64_t h = 1469598103934665603ull;
    for (const char *p = name; *p; p++) { h ^= (unsigned char)tolower((unsigned char)*p); h *= 1099511628211ull; }
    char b[32]; snprintf(b, sizeof b, "/%016llx", (unsigned long long)h);
    return pipe_dir() + b;
}
/* the listening socket of an instance: <base>.<slot>.<id of the process that listens> */
std::string sock_path(const ns *n, int slot, uint32_t id) { return n->base + "." + std::to_string(slot) + "." + std::to_string(id); }
bool fill_addr(sockaddr_un &a, const std::string &path)
{
    memset(&a, 0, sizeof a); a.sun_family = AF_UNIX;
    if (path.size() >= sizeof a.sun_path) return false;
    memcpy(a.sun_path, path.c_str(), path.size() + 1);
    return true;
}
bool lk(int fd, int cmd, short type, int byte)
{
    struct flock f = {};
    f.l_type = type; f.l_whence = SEEK_SET; f.l_start = byte; f.l_len = 1;
    int r;
    do r = fcntl(fd, cmd, &f); while (r < 0 && errno == EINTR);
    return r == 0;
}
bool slot_alive(ns *n, int i)
{
    struct flock f = {};
    f.l_type = F_WRLCK; f.l_whence = SEEK_SET; f.l_start = 1 + i; f.l_len = 1;
    return !fcntl(n->fd, F_OFD_GETLK, &f) && f.l_type != F_UNLCK;
}
void guard(ns *n) { tt_nosuspend_enter(); pthread_mutex_lock(&n->lock); lk(n->fd, F_OFD_SETLKW, F_WRLCK, 0); }
void unguard(ns *n) { lk(n->fd, F_OFD_SETLK, F_UNLCK, 0); pthread_mutex_unlock(&n->lock); tt_nosuspend_leave(); }
void bump(ns *n)
{
    __atomic_add_fetch(&n->pg->seq, 1, __ATOMIC_RELEASE);
    syscall(SYS_futex, &n->pg->seq, FUTEX_WAKE, 0x7FFFFFFF, NULL, NULL, 0);   /* shared: other processes wait too */
}
/* a slot in use: not freed, and its server still holds it (a crashed one does not); the scans stop
 * at the highest slot ever used */
bool slot_used(ns *n, int i) { return n->pg->slots[i].state != S_FREE && slot_alive(n, i); }
int slot_end(ns *n) { uint32_t e = n->pg->nslots; return e < (uint32_t)NSLOTS ? (int)e : NSLOTS; }
int live_count(ns *n) { int c = 0; for (int i = 0, e = slot_end(n); i < e; i++) if (slot_used(n, i)) c++; return c; }

/* n's file is still the name's namespace file (the last instance unlinks it under the guard) */
bool ns_current(ns *n)
{
    struct stat a, b;
    return !fstat(n->fd, &a) && !stat((n->base + ".ns").c_str(), &b) && a.st_ino == b.st_ino && a.st_dev == b.st_dev;
}
/* attach to the namespace of a name (create: make the file); NULL when there is none */
ns *ns_open(const std::string &base, bool create)
{
    std::string path = base + ".ns";
    for (int tries = 0; tries < 100; tries++) {
        {
            tt::ScopedLock l(ns_lock);
            for (size_t i = 0; i < nss.size(); i++) {
                ns *n = nss[i];
                if (n->base != base) continue;
                /* the last instance removed the file (under the guard) while ends of the pipe still
                 * hold the mapping: a new pipe of the name gets a new file */
                if (ns_current(n)) { n->refs++; return n; }
                nss[i] = nss.back(); nss.pop_back();   /* its holders keep it; ns_release frees it */
                break;
            }
        }
        int fd = open(path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW | (create ? O_CREAT : 0), 0600);
        if (fd < 0) return NULL;
        tt_nosuspend_enter();
        lk(fd, F_OFD_SETLKW, F_WRLCK, 0);
        struct stat a, b;
        if (fstat(fd, &a) || stat(path.c_str(), &b) || a.st_ino != b.st_ino || a.st_dev != b.st_dev) {   /* removed meanwhile */
            lk(fd, F_OFD_SETLK, F_UNLCK, 0);
            tt_nosuspend_leave();
            close(fd);
            if (!create) return NULL;
            continue;
        }
        if ((size_t)a.st_size < sizeof(ns_page)) {
            if (!create || !tt_fd_fill(fd, sizeof(ns_page))) {
                lk(fd, F_OFD_SETLK, F_UNLCK, 0);
                tt_nosuspend_leave();
                close(fd);
                return NULL;
            }
        }
        void *m = mmap(NULL, sizeof(ns_page), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        lk(fd, F_OFD_SETLK, F_UNLCK, 0);
        tt_nosuspend_leave();
        if (m == MAP_FAILED) { close(fd); return NULL; }
        ns *existing = nullptr;
        {
            tt::ScopedLock l(ns_lock);
            for (size_t i = 0; i < nss.size(); i++) {
                ns *n = nss[i];
                if (n->base != base) continue;
                struct stat c;
                if (!fstat(n->fd, &c) && c.st_ino == a.st_ino && c.st_dev == a.st_dev) {
                    n->refs++;
                    existing = n;
                    break;
                }
                if (!ns_current(n)) { nss[i] = nss.back(); nss.pop_back(); break; }
            }
            if (!existing) {
                ns *n = new ns{ base, fd, (ns_page *)m, 1, {} };
                pthread_mutex_init(&n->lock, nullptr);
                nss.push_back(n);
                return n;
            }
        }
        munmap(m, sizeof(ns_page));
        close(fd);
        return existing;
    }
    return NULL;
}
void ns_release(ns *n)
{
    {
        tt::ScopedLock l(ns_lock);
        if (--n->refs) return;
        for (size_t i = 0; i < nss.size(); i++) if (nss[i] == n) { nss[i] = nss.back(); nss.pop_back(); break; }
    }
    pthread_mutex_destroy(&n->lock);
    munmap(n->pg, sizeof(ns_page));
    close(n->fd);
    delete n;
}
/* ns_open, then the guard on a namespace that is still current: the last instance can unlink the file between
 * the two (bug: CreateNamedPipe right after the previous instance closed failed with ERROR_NO_SYSTEM_RESOURCES
 * opening the removed file, and a client found no instance of a pipe that had a new one) */
ns *ns_open_guarded(const std::string &base, bool create)
{
    for (int tries = 0; tries < 100; tries++) {
        ns *n = ns_open(base, create);
        if (!n) return NULL;
        guard(n);
        if (ns_current(n)) return n;
        unguard(n);
        ns_release(n);
    }
    return NULL;
}
static bool path_sep(char c) { return c == '\\' || c == '/'; }
/* "\\.\" or "\\?\": Win32 takes '/' for '\' here (CPython's "//./PIPE/name", Win11); inside a pipe name they differ */
bool dev_prefix(const char *n) { return path_sep(n[0]) && path_sep(n[1]) && (n[2] == '.' || n[2] == '?') && path_sep(n[3]); }
const char *strip_prefix(const char *n)
{
    return n && dev_prefix(n) && !strncasecmp(n + 4, "pipe", 4) && path_sep(n[8]) ? n + 9 : NULL;
}
DWORD status_error(NTSTATUS st)
{
    typedef DWORD (WINAPI *conv_t)(NTSTATUS);
    static conv_t conv = (conv_t)tt_builtin_lookup("ntdll", "RtlNtStatusToDosError");
    return conv(st);
}
}

/* one end of a named pipe (o->u.file.pipe); o->u.file.fd is the connected socket */
struct tt_pipe {
    ns *n = nullptr;
    int slot = -1;
    uint64_t gen = 0;                /* client: the connection it got */
    int inst_fd = -1;                /* server: the namespace descriptor holding the slot's lock */
    int listen_fd = -1;              /* server: the instance's listening socket */
    uint32_t sock_id = 0;            /* server: its name (sock_path) */
    bool server = false, message = false, nowait = false;
    bool alertable = false;          /* FILE_SYNCHRONOUS_IO_ALERT: sync waits break on user APC / alert */
    bool dir = false;                /* \Device\NamedPipe\ itself (NtOpenFile): the root of pipe names */
    DWORD read_mode = 0;             /* PIPE_READMODE_MESSAGE (2) or byte (0) */
    std::string name;                /* as given after \\.\pipe\ */
    pthread_mutex_t rl = PTHREAD_MUTEX_INITIALIZER;   /* reads and the leftover */
    std::vector<char> left; size_t loff = 0;          /* the unread rest of a message */
    size_t left_size() const { return left.size() - loff; }
    uint32_t msg_rem = 0;                             /* remaining unread bytes of current multi-chunk message (rl) */
    uint32_t pend_reads = 0;                          /* atomic: pending overlapped reads on this pipe end */
    uint64_t pend_read_bytes = 0;                     /* atomic: total byte capacity of pending overlapped reads */
    uint32_t read_seq = 0;                            /* atomic/futex: bumped when a pending read progresses or finishes */
    bool released = false;           /* server: the instance was given up (last CloseHandle) */
    uint32_t closed = 0;             /* last handle of this end closed (wakes tt_pipe_flush) */
    bool shared = false;             /* another process holds this end too (inheritance, DuplicateHandle; atomic) */
    uint32_t accepts = 0;            /* server: overlapped ConnectNamedPipe operations not completed yet (futex) */
    uint32_t sync_connects = 0;      /* server: threads waiting in a synchronous ConnectNamedPipe (atomic) */
    uint32_t transfer_busy = 0;      /* an overlapped transfer pends since the last operation that completed (atomic) */
    uint32_t slot_accepts = 0;       /* atomic, server: what this end added to its slot's `accepting` */
    uint64_t read_gen = 0;           /* atomic, server: slot gen on which a read succeeded (ImpersonateNamedPipeClient) */
    pthread_mutex_t fd_lock = PTHREAD_MUTEX_INITIALIZER;
    uint32_t fd_inflight = 0;        /* threads using a borrowed connected fd (atomic, SEQ_CST) */
    std::vector<int> fd_retired;     /* disconnected fds deferred until fd_inflight == 0 (under fd_lock) */
    uint32_t fd_nretired = 0;        /* non-zero while fd_retired is non-empty (atomic, SEQ_CST) */
    std::map<std::pair<DWORD, std::string>, std::vector<uint8_t>> attrs; /* Set/GetNamedPipeAttribute, guarded by rl */
};

namespace {
tt_pipe *pipe_of(HANDLE h, tt::Ref &ref)
{
    ref = tt::handle(h, TT_OBJ_FILE);
    return ref ? ref->u.file.pipe : NULL;
}
/* an anonymous pipe end (CreatePipe: a host FIFO), the only non-named handle the pipe calls answer for */
static bool anon_pipe(tt_object *o)
{
    struct stat st;
    return !o->u.file.sock && o->u.file.fd >= 0 && !fstat(o->u.file.fd, &st) && S_ISFIFO(st.st_mode);
}
/* a pipe FSCTL on a handle that is no named pipe: a disk file or another device rejects it (STATUS_INVALID_DEVICE_REQUEST,
 * ERROR_INVALID_FUNCTION, Win11); only a bad handle is ERROR_INVALID_HANDLE */
static DWORD not_pipe_error(const tt::Ref &ref) { return ref && !anon_pipe(ref.get()) ? 1 /* ERROR_INVALID_FUNCTION */ : ERROR_INVALID_HANDLE; }
ns_slot *slot_of(tt_pipe *p) { return p->n && p->slot >= 0 ? &p->n->pg->slots[p->slot] : NULL; }
uint32_t slot_state(tt_pipe *p) { ns_slot *s = slot_of(p); return s ? __atomic_load_n(&s->state, __ATOMIC_ACQUIRE) : (uint32_t)S_CONNECTED; }
/* the client end whose connection DisconnectNamedPipe ended */
bool client_dropped(tt_pipe *p)
{
    if (p->server) return false;
    ns_slot *s = slot_of(p);
    return s && p->gen && __atomic_load_n(&s->disc_gen, __ATOMIC_ACQUIRE) == p->gen;
}
/* until the pending overlapped ConnectNamedPipe operations of a server end have completed, or (o)
 * one of them has completed with a client: the end has its socket (a second pending connect does
 * not complete until DisconnectNamedPipe) */
void wait_accepts(tt_pipe *p, tt_object *o)
{
    for (uint32_t v; (v = __atomic_load_n(&p->accepts, __ATOMIC_ACQUIRE)) && !(o && __atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE) >= 0);) {
        struct timespec ts = { 0, 100000000 };
        syscall(SYS_futex, &p->accepts, FUTEX_WAIT_PRIVATE, v, &ts, NULL, 0);
    }
}
void pipe_fd_unref(tt_pipe *p)
{
    if (__atomic_sub_fetch(&p->fd_inflight, 1u, __ATOMIC_SEQ_CST) != 0) return;
    if (!__atomic_load_n(&p->fd_nretired, __ATOMIC_SEQ_CST)) return;
    std::vector<int> to_close;
    {
        tt::ScopedLock l(p->fd_lock);
        if (!__atomic_load_n(&p->fd_inflight, __ATOMIC_SEQ_CST) && !p->fd_retired.empty()) {
            to_close.swap(p->fd_retired);
            __atomic_store_n(&p->fd_nretired, 0u, __ATOMIC_SEQ_CST);
        }
    }
    for (int rfd : to_close) close(rfd);
}
void pipe_retire_fd(tt_pipe *p, int fd)
{
    if (fd < 0) return;
    shutdown(fd, SHUT_RDWR);   /* wake any concurrent poll/recv/send before retiring */
    if (!__atomic_load_n(&p->fd_inflight, __ATOMIC_SEQ_CST)) { close(fd); return; }
    std::vector<int> to_close;
    {
        tt::ScopedLock l(p->fd_lock);
        if (!__atomic_load_n(&p->fd_inflight, __ATOMIC_SEQ_CST)) { close(fd); return; }
        p->fd_retired.push_back(fd);
        __atomic_store_n(&p->fd_nretired, (uint32_t)p->fd_retired.size(), __ATOMIC_SEQ_CST);
        if (!__atomic_load_n(&p->fd_inflight, __ATOMIC_SEQ_CST)) {
            to_close.swap(p->fd_retired);
            __atomic_store_n(&p->fd_nretired, 0u, __ATOMIC_SEQ_CST);
        }
    }
    for (int rfd : to_close) close(rfd);
}
struct PipeFdPin {
    tt_pipe *p = nullptr;
    int fd = -1;
    PipeFdPin() = default;
    PipeFdPin(const PipeFdPin &) = delete;
    PipeFdPin &operator=(const PipeFdPin &) = delete;
    ~PipeFdPin() { release(); }
    void release() {
        if (!p) return;
        tt_pipe *q = p; p = nullptr; fd = -1;
        pipe_fd_unref(q);
    }
};
/* Bound AF_UNIX SO_SNDBUF on connected named-pipe sockets so hosts with large net.core.wmem_default
 * (e.g. 8 MiB -> 16 MiB kernel SO_SNDBUF) still give Windows backpressure for large writes (CPython
 * test_stdin_broken_pipe 4 MiB write on an 8 KiB pipe), while keeping >= 128 KiB (256 KiB kernel)
 * on SOCK_SEQPACKET message pipes so 64 KiB framed chunks never fail with EMSGSIZE. */
void pipe_apply_bufsize(int fd, bool message, uint32_t hint)
{
    if (fd < 0) return;
    uint32_t v;
    if (message) {
        v = hint ? hint : 131072u;
        if (v < 131072u) v = 131072u;
    } else {
        v = hint ? hint : 65536u;
        if (v < 16384u) v = 16384u;
    }
    if (v > (1u << 20)) v = (1u << 20);
    int sz = (int)v;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
}
/* the server's connected socket; a client that connected before ConnectNamedPipe is accepted now */
int server_fd(tt_object *o, tt_pipe *p)
{
    int cur = __atomic_load_n(&o->u.file.fd, __ATOMIC_SEQ_CST);
    if (cur >= 0 || p->listen_fd < 0) return cur;
    if (slot_state(p) != S_CONNECTED) return -1;
    /* A pending overlapped ConnectNamedPipe takes the client and completes, as on Windows, where it
     * completes when the client opens the pipe (bug: a ReadFile/WriteFile that came first accepted
     * the client itself, so the connect stayed pending until DisconnectNamedPipe or CloseHandle
     * cancelled it, and that late completion wrote into an OVERLAPPED the program had long since
     * dropped: a stack frame of a function that had returned, a crash) */
    if (__atomic_load_n(&p->accepts, __ATOMIC_ACQUIRE)) {
        wait_accepts(p, o);
        cur = __atomic_load_n(&o->u.file.fd, __ATOMIC_SEQ_CST);
        if (cur >= 0) return cur;   /* else it was cancelled: accept here */
    }
    for (int i = 0; i < 1000; i++) {   /* the client connects before it marks the slot: it is queued */
        int c = accept4(p->listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (c >= 0) {
            ns_slot *sl = slot_of(p);
            pipe_apply_bufsize(c, p->message, sl ? sl->out_size : 0);
            int expected = -1;
            if (!__atomic_compare_exchange_n(&o->u.file.fd, &expected, c, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
                close(c);
                return expected;
            }
            return c;
        }
        if (errno != EAGAIN && errno != EINTR) break;
        cur = __atomic_load_n(&o->u.file.fd, __ATOMIC_SEQ_CST);
        if (cur >= 0) return cur;
        if (slot_state(p) != S_CONNECTED) return -1;
        struct pollfd pf = { p->listen_fd, POLLIN, 0 };
        poll(&pf, 1, 10);
    }
    return __atomic_load_n(&o->u.file.fd, __ATOMIC_SEQ_CST);
}
/* why a pipe end cannot transfer now: an NTSTATUS, or 0 with *fd set */
NTSTATUS end_fd(tt_object *o, tt_pipe *p, int *fd)
{
    if (p->server) {
        *fd = server_fd(o, p);
        if (*fd >= 0) return 0;
        return slot_state(p) == S_DISCONNECTED ? ST_PIPE_DISCONNECTED : ST_PIPE_LISTENING;
    }
    if (client_dropped(p)) return ST_PIPE_DISCONNECTED;
    *fd = __atomic_load_n(&o->u.file.fd, __ATOMIC_SEQ_CST);
    return *fd >= 0 ? 0 : ST_PIPE_DISCONNECTED;
}
NTSTATUS end_fd_pin(tt_object *o, tt_pipe *p, PipeFdPin &pin)
{
    __atomic_add_fetch(&p->fd_inflight, 1u, __ATOMIC_SEQ_CST);
    pin.p = p;
    NTSTATUS st = end_fd(o, p, &pin.fd);
    if (st || pin.fd < 0) { pin.release(); return st ? st : ST_PIPE_DISCONNECTED; }
    return 0;
}
/* end of data from the other end: closed (broken), or this client was disconnected */
NTSTATUS eof_status(tt_pipe *p) { return client_dropped(p) ? ST_PIPE_DISCONNECTED : ST_PIPE_BROKEN; }

/* Message-mode pipes (AF_UNIX SOCK_SEQPACKET) frame every message with a 4-byte total payload
 * length prefix on packet 0 and split messages > PIPE_MSG_CHUNK into continuation packets so
 * arbitrarily large messages (e.g. 16 MiB) stream cleanly within Linux's default wmem_max. */
constexpr DWORD PIPE_MSG_CHUNK = 65536u;

/* Exact unread payload bytes on a message pipe from the shared-memory counters (excluding 4-byte headers). */
DWORD msg_avail_bytes(tt_pipe *p, int q, DWORD msg_hint)
{
    if (!q && !p->left_size() && !p->msg_rem) return 0;
    DWORD total = 0;
    if (ns_slot *sl = slot_of(p)) {
        if (p->server || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == p->gen) {
            uint64_t wr = __atomic_load_n(p->server ? &sl->c_wr : &sl->s_wr, __ATOMIC_ACQUIRE);
            uint64_t rd = __atomic_load_n(p->server ? &sl->s_rd : &sl->c_rd, __ATOMIC_ACQUIRE);
            if (wr > rd) total = (DWORD)(wr - rd > UINT32_MAX ? UINT32_MAX : wr - rd);
        }
    }
    if (total < msg_hint) total = msg_hint;
    if (!total && q > (int)sizeof(uint32_t)) total = (DWORD)((size_t)q - sizeof(uint32_t));
    return total;
}

/* One read attempt that never blocks (pipe read lock held). *got is IN/OUT progress so multi-chunk
 * message reads resume across EAGAIN without premature ST_BUFFER_OVERFLOW. Message read mode returns
 * one message (ST_BUFFER_OVERFLOW with the rest kept when it does not fit); byte mode fills the
 * buffer from as many messages as are there. ST_PENDING: nothing there (or next chunk not yet ready). */
NTSTATUS recv_locked_body(tt_pipe *p, int fd, char *buf, DWORD n, DWORD *got)
{
    bool msg_mode = p->message && p->read_mode;
    if (p->left_size()) {
        size_t k = std::min<size_t>(p->left_size(), (size_t)(n - *got));
        if (k && !tt_poke_copy(buf + *got, p->left.data() + p->loff, k))
            return (msg_mode || !*got) ? (NTSTATUS)0xC0000005 : 0;
        p->loff += k; *got += (DWORD)k;
        if (p->left_size()) return msg_mode ? ST_BUFFER_OVERFLOW : 0;
        p->left.clear(); p->loff = 0;
        if (!p->msg_rem && (msg_mode || *got == n)) return 0;
        if (p->msg_rem && *got == n) return msg_mode ? ST_BUFFER_OVERFLOW : 0;
    }
    /* AF_UNIX reports a peer that closed with data of ours unread as ECONNRESET once, and a SOCK_SEQPACKET socket
     * reports it before the data still queued for us (bug: the answer the server wrote before it disconnected or
     * closed was lost; a pending read gets it on Windows). Reporting clears the error: read on once. */
    bool reset_seen = false;
    for (;;) {
        if (!p->message) {
            if (n == 0) {
                int q = 0;
                if (ioctl(fd, FIONREAD, &q) == 0 && q > 0) return 0;
                struct pollfd pf = { fd, POLLIN | POLLRDHUP, 0 };
                if (poll(&pf, 1, 0) == 1 && (pf.revents & (POLLHUP | POLLRDHUP)))   /* closed: the count is final (eof_recheck) */
                    return ioctl(fd, FIONREAD, &q) == 0 && q > 0 ? 0 : eof_status(p);
                return ST_PENDING;
            }
            ssize_t r;
            do r = recv(fd, buf + *got, n - *got, MSG_DONTWAIT); while (r < 0 && errno == EINTR);
            if (r < 0 && errno == ECONNRESET && !reset_seen) { reset_seen = true; continue; }
            if (r > 0) { *got += (DWORD)r; return 0; }
            if (r == 0) return *got ? 0 : eof_status(p);
            if (errno == EAGAIN) return *got ? 0 : ST_PENDING;
            return *got ? 0 : errno == EFAULT ? (NTSTATUS)0xC0000005 : (errno == ECONNRESET || errno == EPIPE ? eof_status(p) : ST_IO_DEVICE_ERROR);
        }
        if (p->msg_rem > 0) {
            if (*got >= n) return msg_mode ? ST_BUFFER_OVERFLOW : 0;
            ssize_t sz;
            do sz = recv(fd, NULL, 0, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT); while (sz < 0 && errno == EINTR);
            if (sz < 0 && errno == ECONNRESET && !reset_seen) { reset_seen = true; continue; }
            if (sz < 0 && errno == EAGAIN) return (p->nowait && *got) ? (msg_mode ? ST_BUFFER_OVERFLOW : 0) : ST_PENDING;
            if (sz < 0) { p->msg_rem = 0; return *got ? 0 : (errno == ECONNRESET || errno == EPIPE ? eof_status(p) : ST_IO_DEVICE_ERROR); }
            if (sz == 0) {
                struct pollfd pf = { fd, POLLIN | POLLRDHUP, 0 };
                if (poll(&pf, 1, 0) == 1 && (pf.revents & (POLLRDHUP | POLLHUP))) {
                    do sz = recv(fd, NULL, 0, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT); while (sz < 0 && errno == EINTR);
                    if (sz != 0) continue;
                }
                p->msg_rem = 0;
                return *got ? 0 : eof_status(p);
            }
            if ((size_t)sz <= (size_t)(n - *got)) {
                ssize_t r;
                do r = recv(fd, buf + *got, (size_t)sz, MSG_DONTWAIT); while (r < 0 && errno == EINTR);
                if (r < 0 && errno == ECONNRESET && !reset_seen) { reset_seen = true; continue; }
                if (r < 0) {
                    if (errno == EAGAIN) return (p->nowait && *got) ? (msg_mode ? ST_BUFFER_OVERFLOW : 0) : ST_PENDING;
                    if (errno == EFAULT) return (msg_mode || !*got) ? (NTSTATUS)0xC0000005 : 0;
                    p->msg_rem = 0;
                    return *got ? 0 : (errno == ECONNRESET || errno == EPIPE ? eof_status(p) : ST_IO_DEVICE_ERROR);
                }
                if (r == 0) { p->msg_rem = 0; return *got ? 0 : eof_status(p); }
                *got += (DWORD)r;
                p->msg_rem = p->msg_rem > (DWORD)r ? p->msg_rem - (DWORD)r : 0u;
                if (!p->msg_rem) {
                    if (msg_mode || *got == n) return 0;
                    continue;
                }
                if (*got == n) return msg_mode ? ST_BUFFER_OVERFLOW : 0;
                continue;
            }
            std::vector<char> tmp((size_t)sz);
            ssize_t r;
            do r = recv(fd, tmp.data(), tmp.size(), MSG_DONTWAIT); while (r < 0 && errno == EINTR);
            if (r < 0 && errno == ECONNRESET && !reset_seen) { reset_seen = true; continue; }
            if (r < 0) {
                if (errno == EAGAIN) return (p->nowait && *got) ? (msg_mode ? ST_BUFFER_OVERFLOW : 0) : ST_PENDING;
                p->msg_rem = 0;
                return *got ? 0 : (errno == ECONNRESET || errno == EPIPE ? eof_status(p) : ST_IO_DEVICE_ERROR);
            }
            if (r == 0) { p->msg_rem = 0; return *got ? 0 : eof_status(p); }
            size_t k = std::min<size_t>(n - *got, (size_t)r);
            p->msg_rem = p->msg_rem > (DWORD)r ? p->msg_rem - (DWORD)r : 0u;
            if (k && !tt_poke_copy(buf + *got, tmp.data(), k)) {
                p->left.assign(tmp.begin(), tmp.begin() + (ptrdiff_t)r);
                p->loff = 0;
                return (msg_mode || !*got) ? (NTSTATUS)0xC0000005 : 0;
            }
            *got += (DWORD)k;
            if ((size_t)r > k) {
                p->left.assign(tmp.begin() + (ptrdiff_t)k, tmp.begin() + (ptrdiff_t)r);
                p->loff = 0;
            }
            if (p->left_size() || p->msg_rem) return msg_mode ? ST_BUFFER_OVERFLOW : 0;
            if (msg_mode || *got == n) return 0;
            continue;
        }
        uint32_t hdr = 0;
        ssize_t sz;
        do sz = recv(fd, &hdr, sizeof hdr, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT); while (sz < 0 && errno == EINTR);
        if (sz < 0 && errno == ECONNRESET && !reset_seen) { reset_seen = true; continue; }
        if (sz < 0 && errno == EAGAIN) return *got ? 0 : ST_PENDING;
        if (sz < 0) return *got ? 0 : errno == ECONNRESET || errno == EPIPE ? eof_status(p) : ST_IO_DEVICE_ERROR;
        if (sz == 0) {   /* EOF (empty messages are 4-byte {0} packets) */
            struct pollfd pf = { fd, POLLIN | POLLRDHUP, 0 };
            if (poll(&pf, 1, 0) == 1 && (pf.revents & (POLLRDHUP | POLLHUP))) {
                do sz = recv(fd, &hdr, sizeof hdr, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT); while (sz < 0 && errno == EINTR);
                if (sz != 0) continue;
            }
            return *got ? 0 : eof_status(p);
        }
        DWORD pkt_pay = (size_t)sz > sizeof hdr ? (DWORD)((size_t)sz - sizeof hdr) : 0u;
        DWORD total_msg = hdr < pkt_pay ? pkt_pay : hdr;
        if (total_msg == 0) {
            recv(fd, &hdr, sizeof hdr, MSG_DONTWAIT);
            return 0;
        }
        if (n == 0) return msg_mode ? ST_BUFFER_OVERFLOW : 0;
        if (pkt_pay <= n - *got) {
            uint32_t dhdr = 0;
            struct iovec iov[2] = { { &dhdr, sizeof dhdr }, { buf + *got, pkt_pay } };
            struct msghdr mh = {};
            mh.msg_iov = iov;
            mh.msg_iovlen = pkt_pay ? 2 : 1;
            ssize_t r;
            do r = recvmsg(fd, &mh, MSG_DONTWAIT); while (r < 0 && errno == EINTR);
            if (r < 0 && errno == ECONNRESET && !reset_seen) { reset_seen = true; continue; }
            if (r < 0) {
                if (errno == EFAULT) return (msg_mode || !*got) ? (NTSTATUS)0xC0000005 : 0;
                if (errno == EAGAIN) return *got ? 0 : ST_PENDING;
                return *got ? 0 : (errno == ECONNRESET || errno == EPIPE ? eof_status(p) : ST_IO_DEVICE_ERROR);
            }
            if (r == 0) return *got ? 0 : eof_status(p);
            DWORD got_pay = (size_t)r > sizeof dhdr ? (DWORD)((size_t)r - sizeof dhdr) : 0u;
            *got += got_pay;
            p->msg_rem = total_msg > got_pay ? total_msg - got_pay : 0u;
            if (p->msg_rem > 0) {
                if (*got == n) return msg_mode ? ST_BUFFER_OVERFLOW : 0;
                continue;
            }
            if (msg_mode || *got == n) return 0;
            continue;
        }
        std::vector<char> tmp(pkt_pay);
        uint32_t dhdr = 0;
        struct iovec iov[2] = { { &dhdr, sizeof dhdr }, { tmp.data(), pkt_pay } };
        struct msghdr mh = {};
        mh.msg_iov = iov;
        mh.msg_iovlen = 2;
        ssize_t r;
        do r = recvmsg(fd, &mh, MSG_DONTWAIT); while (r < 0 && errno == EINTR);
        if (r < 0 && errno == ECONNRESET && !reset_seen) { reset_seen = true; continue; }
        if (r < 0) return *got ? 0 : errno == EAGAIN ? ST_PENDING : (errno == ECONNRESET || errno == EPIPE ? eof_status(p) : ST_IO_DEVICE_ERROR);
        if (r == 0) return *got ? 0 : eof_status(p);
        DWORD got_pay = (size_t)r > sizeof dhdr ? (DWORD)((size_t)r - sizeof dhdr) : 0u;
        size_t k = std::min<size_t>(n - *got, got_pay);
        p->msg_rem = total_msg > got_pay ? total_msg - got_pay : 0u;
        if (k && !tt_poke_copy(buf + *got, tmp.data(), k)) {
            p->left.assign(tmp.begin(), tmp.begin() + (ptrdiff_t)got_pay);
            p->loff = 0;
            return (msg_mode || !*got) ? (NTSTATUS)0xC0000005 : 0;
        }
        *got += (DWORD)k;
        if (got_pay > k) {
            p->left.assign(tmp.begin() + (ptrdiff_t)k, tmp.begin() + (ptrdiff_t)got_pay);
            p->loff = 0;
        }
        if (p->left_size() || p->msg_rem) return msg_mode ? ST_BUFFER_OVERFLOW : 0;
        if (msg_mode || *got == n) return 0;
        continue;
    }
}
NTSTATUS recv_locked(tt_pipe *p, int fd, char *buf, DWORD n, DWORD *got)
{
    DWORD prev = *got;
    NTSTATUS st = recv_locked_body(p, fd, buf, n, got);
    if (ns_slot *sl = slot_of(p)) {
        DWORD delta = *got > prev ? *got - prev : 0u;
        if (delta) {
            if (p->server || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == p->gen)
                __atomic_add_fetch(p->server ? &sl->s_rd : &sl->c_rd, (uint64_t)delta, __ATOMIC_RELEASE);
        }
        if (p->server && (st == 0 || st == ST_BUFFER_OVERFLOW))
            __atomic_store_n(&p->read_gen, __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
    }
    return st;
}
/* block: wait for data without holding the read lock (a peek from another thread does not wait). What arrives
 * while the read waits is the read's, even when the server disconnects right after writing it: Windows completes a
 * pending read at the write, and only data nobody was waiting for goes with DisconnectNamedPipe (bug: a client woken
 * by the answer found the instance disconnected and failed with ERROR_PIPE_NOT_CONNECTED; crashpad's handler
 * answers its registration pipe with WriteFile and DisconnectNamedPipe at once, so Chromium's children ran
 * unregistered). sio: a synchronous handle's wait, which CancelSynchronousIo ends (ST_CANCELLED). */
/* Synchronous poll that wakes on queued user APCs / NtAlertThread when opened with FILE_SYNCHRONOUS_IO_ALERT. */
int pipe_sio_poll(tt::SyncIo &sio, bool alertable, struct pollfd *pf, int timeout_ms)
{
    if (!alertable) return sio.poll(pf, 1, timeout_ms);
    tt_thread *me = tt_current();
    if (!me) return sio.poll(pf, 1, timeout_ms);
    auto has_alert = [&]() -> bool {
        return __atomic_load_n(&me->apcs, __ATOMIC_ACQUIRE) != nullptr ||
               __atomic_load_n(&me->user_alerted, __ATOMIC_ACQUIRE) != 0;
    };
    auto consume_alert = [&]() -> bool {
        if (__atomic_load_n(&me->apcs, __ATOMIC_ACQUIRE) ||
            __atomic_exchange_n(&me->user_alerted, 0, __ATOMIC_ACQ_REL)) {
            tt_run_apcs();
            return true;
        }
        return false;
    };
    if (consume_alert()) { errno = ECANCELED; return -1; }
    int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (efd < 0) return sio.poll(pf, 1, timeout_ms);
    int prev = __atomic_exchange_n(&me->msg_wake_fd1, efd + 1, __ATOMIC_SEQ_CST);
    auto disarm = [&](bool fwd_prev) {
        __atomic_store_n(&me->msg_wake_fd1, prev, __ATOMIC_SEQ_CST);
        while (__atomic_load_n(&me->msg_wake_busy, __ATOMIC_SEQ_CST)) sched_yield();
        close(efd);
        if (fwd_prev && prev > 0) { uint64_t one = 1; (void)!write(prev - 1, &one, sizeof one); }
    };
    if (has_alert()) {
        disarm(false);
        consume_alert();
        errno = ECANCELED;
        return -1;
    }
    uint64_t deadline_ns = 0;
    if (timeout_ms > 0) {
        timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        deadline_ns = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec + (uint64_t)timeout_ms * 1000000ull;
    }
    for (;;) {
        int rem = timeout_ms;
        if (timeout_ms > 0) {
            timespec ts;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            uint64_t now_ns = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
            if (now_ns >= deadline_ns) {
                pf->revents = 0;
                disarm(false);
                return 0;
            }
            uint64_t diff_ms = (deadline_ns - now_ns + 999999ull) / 1000000ull;
            rem = diff_ms > 0x7FFFFFFFull ? 0x7FFFFFFF : (int)diff_ms;
        }
        struct pollfd pfs[2] = { *pf, { efd, POLLIN, 0 } };
        int r = sio.poll(pfs, 2, rem);
        int saved_err = errno;
        pf->revents = pfs[0].revents;
        if (r > 0 && !pf->revents && (pfs[1].revents & POLLIN)) {
            uint64_t v = 0;
            (void)!read(efd, &v, sizeof v);
            if (has_alert()) {
                disarm(false);
                consume_alert();
                errno = ECANCELED;
                return -1;
            }
            /* Non-APC wake (e.g. PostMessage): forward to outer wake fd and keep waiting. */
            if (prev > 0) { uint64_t one = 1; (void)!write(prev - 1, &one, sizeof one); }
            continue;
        }
        disarm(r >= 0 && (pfs[1].revents & POLLIN));
        if (r >= 0 && !pf->revents && consume_alert()) {
            errno = ECANCELED;
            return -1;
        }
        errno = saved_err;
        return r;
    }
}

NTSTATUS pipe_recv(tt_pipe *p, int fd, void *buf, DWORD n, bool block, DWORD *got, bool sio_on = false, tt_object *owner = nullptr)
{
    tt_sio_on on(sio_on && block ? owner : nullptr);   /* CancelIoEx(h, NULL) reaches the wait */
    tt::SyncIo sio(sio_on);
    for (;;) {
        if (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd) return ST_PIPE_DISCONNECTED;
        NTSTATUS st;
        { tt::ScopedLock l(p->rl); st = recv_locked(p, fd, (char *)buf, n, got); }
        if (st != ST_PENDING) {
            if (st == ST_PIPE_BROKEN && owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd) return ST_PIPE_DISCONNECTED;
            return st;
        }
        if (!block) return st;
        if (client_dropped(p) || (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd)) return ST_PIPE_DISCONNECTED;   /* dropped with nothing for us */
        struct pollfd pf = { fd, POLLIN | POLLRDHUP, 0 };
        if (pipe_sio_poll(sio, sio_on && p->alertable, &pf, -1) < 0) { if (errno == ECANCELED) return ST_CANCELLED; if (errno != EINTR) return ST_IO_DEVICE_ERROR; }
        if ((pf.revents & POLLNVAL) || (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd)) return ST_PIPE_DISCONNECTED;   /* DisconnectNamedPipe from another thread */
    }
}
/* the free part of the buffer a PIPE_NOWAIT write goes to: the quota of what the other end has not read (the
 * server's out size for what the server writes, its in size for the client's); none while the other end is gone,
 * so that the send reports it. shortcut: a quota of 0 (Windows: the system default) and the socket buffer limit
 * nothing here, and a read the other end waits in does not take the write beyond the quota as on Windows. */
static DWORD nowait_room(tt_pipe *p, int fd)
{
    ns_slot *sl = slot_of(p);
    uint32_t quota = sl ? (p->server ? sl->out_size : sl->in_size) : 0;
    struct pollfd pf = { fd, 0, 0 };
    if (!quota || (!p->server && __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) != p->gen)
        || (poll(&pf, 1, 0) == 1 && (pf.revents & (POLLHUP | POLLERR | POLLNVAL)))) return UINT32_MAX;
    uint64_t wr = __atomic_load_n(p->server ? &sl->s_wr : &sl->c_wr, __ATOMIC_ACQUIRE);
    uint64_t rd = __atomic_load_n(p->server ? &sl->c_rd : &sl->s_rd, __ATOMIC_ACQUIRE);
    uint64_t used = wr > rd ? wr - rd : 0;
    return used >= quota ? 0 : (DWORD)(quota - used);
}
/* a blocking send waits for room in poll (sio as in pipe_recv; cancelled after a part: ST_CANCELLED, the part stays
 * written). PIPE_NOWAIT, as on Windows (npfs NpCommonWrite): a write that does not fit in the buffer is not written
 * at all, in byte and message mode alike, and succeeds with 0 bytes (bug: a write larger than the buffer was
 * written, so a program never saw a write without progress) */
}
static uint64_t peer_pending_read_bytes(tt_pipe *p);
namespace {
NTSTATUS pipe_send(tt_pipe *p, int fd, const void *buf, DWORD n, bool block, DWORD *done, bool sio_on = false, tt_object *owner = nullptr)
{
    if (client_dropped(p) || (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd)) return ST_PIPE_DISCONNECTED;
    if (!block && p->nowait && *done == 0) {
        DWORD room = nowait_room(p, fd);
        if (room != UINT32_MAX && n > room) {
            uint64_t prd = ::peer_pending_read_bytes(p);
            uint64_t total_room = (uint64_t)room + prd;
            if (n > total_room) {
                if (!p->message && prd > 0) n = (DWORD)(prd < n ? prd : n);
                else return 0;
            }
        }
    }
    /* PIPE_NOWAIT multi-chunk message write: never emit a 4-byte framing header unless all chunks
     * are guaranteed to fit in the socket send buffer without EAGAIN (otherwise a partial write
     * leaves a dangling header that desynchronizes the peer's msg_rem framing). */
    if (!block && p->nowait && *done == 0 && p->message && n > PIPE_MSG_CHUNK) {
        int sb = 0, oq = 0; socklen_t sl = sizeof sb;
        if (getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sb, &sl) < 0) sb = 0;
        if (ioctl(fd, SIOCOUTQ, &oq) < 0) oq = 0;
        uint64_t nchunks = ((uint64_t)n + PIPE_MSG_CHUNK - 1u) / PIPE_MSG_CHUNK;
        uint64_t need = (uint64_t)n + nchunks * 8192u + 4u;
        uint64_t avail = sb > oq ? (uint64_t)(sb - oq) : 0;
        if (nchunks > 256u || need > avail) return 0;
    }
    const char *b = (const char *)buf;
    tt_sio_on on(sio_on && block ? owner : nullptr);
    tt::SyncIo sio(sio_on);
    if (p->message) {
        for (;;) {
            if (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd) return ST_PIPE_DISCONNECTED;
            bool first = (*done == 0);
            DWORD left = n - *done;
            DWORD chunk = left > PIPE_MSG_CHUNK ? PIPE_MSG_CHUNK : left;
            ssize_t r;
            if (first) {
                uint32_t hdr = n;
                struct iovec iov[2] = { { &hdr, sizeof hdr }, { (void *)b, chunk } };
                struct msghdr mh = {};
                mh.msg_iov = iov;
                mh.msg_iovlen = chunk ? 2 : 1;
                do r = sendmsg(fd, &mh, MSG_NOSIGNAL | MSG_DONTWAIT); while (r < 0 && errno == EINTR);
            } else {
                do r = send(fd, b + *done, chunk, MSG_NOSIGNAL | MSG_DONTWAIT); while (r < 0 && errno == EINTR);
            }
            if (r < 0 && errno == EAGAIN) {
                if (block) {
                    struct pollfd pf = { fd, POLLOUT, 0 };
                    if (pipe_sio_poll(sio, sio_on && p->alertable, &pf, -1) < 0) { if (errno == ECANCELED) return ST_CANCELLED; if (errno != EINTR) return ST_IO_DEVICE_ERROR; }
                    if ((pf.revents & POLLNVAL) || (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd)) return ST_PIPE_DISCONNECTED;
                    continue;
                }
                return ST_PENDING;
            }
            if (r < 0) {
                if (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd) return ST_PIPE_DISCONNECTED;
                return errno == EFAULT ? (NTSTATUS)0xC0000005 : (errno == EPIPE || errno == ECONNRESET ? (client_dropped(p) ? ST_PIPE_DISCONNECTED : ST_PIPE_CLOSING) : ST_IO_DEVICE_ERROR);
            }
            DWORD payload = first ? ((size_t)r > sizeof(uint32_t) ? (DWORD)((size_t)r - sizeof(uint32_t)) : 0u) : (DWORD)r;
            *done += payload;
            if (payload > 0) {
                if (ns_slot *sl = slot_of(p)) {
                    if (p->server || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == p->gen)
                        __atomic_add_fetch(p->server ? &sl->s_wr : &sl->c_wr, (uint64_t)payload, __ATOMIC_RELEASE);
                }
            }
            if (*done >= n) return 0;
        }
    }
    for (;;) {
        if (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd) return ST_PIPE_DISCONNECTED;
        ssize_t r;
        do r = send(fd, b + *done, n - *done, MSG_NOSIGNAL | MSG_DONTWAIT); while (r < 0 && errno == EINTR);
        if (r < 0 && errno == EAGAIN && block) {
            struct pollfd pf = { fd, POLLOUT, 0 };
            if (pipe_sio_poll(sio, sio_on && p->alertable, &pf, -1) < 0) { if (errno == ECANCELED) return ST_CANCELLED; if (errno != EINTR) return ST_IO_DEVICE_ERROR; }
            if ((pf.revents & POLLNVAL) || (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd)) return ST_PIPE_DISCONNECTED;
            continue;
        }
        if (r < 0 && errno == EAGAIN) return (p->nowait && *done) ? 0 : ST_PENDING;
        if (r < 0) {
            if (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd) return ST_PIPE_DISCONNECTED;
            return errno == EFAULT ? (NTSTATUS)0xC0000005 : (errno == EPIPE || errno == ECONNRESET ? (client_dropped(p) ? ST_PIPE_DISCONNECTED : ST_PIPE_CLOSING) : ST_IO_DEVICE_ERROR);
        }
        *done += (DWORD)r;
        if (r > 0) {
            if (ns_slot *sl = slot_of(p)) {
                if (p->server || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == p->gen)
                    __atomic_add_fetch(p->server ? &sl->s_wr : &sl->c_wr, (uint64_t)r, __ATOMIC_RELEASE);
            }
        }
        if (*done >= n || (!block && p->nowait)) return 0;
    }
}
}

/* sync.cpp: a wait on a pipe end. Windows clears a file object's signal when an operation on it starts and sets it
 * when it completes; programs poll the handle to see that another thread's ConnectNamedPipe has begun, or wait on
 * it for an overlapped transfer without an event. A client end that the server disconnected is not signaled.
 * shortcut: a read or write another thread waits in on a synchronous handle does not make the end busy; it would
 * cost every such transfer. */
WINAPI bool tt_pipe_busy(tt_object *o)   /* WINAPI: called from the wait functions, which make no SysV calls */
{
    tt_pipe *p = o->u.file.pipe;
    return __atomic_load_n(&p->accepts, __ATOMIC_ACQUIRE) || __atomic_load_n(&p->sync_connects, __ATOMIC_ACQUIRE) ||
           __atomic_load_n(&p->transfer_busy, __ATOMIC_ACQUIRE) || client_dropped(p);
}
/* iocp.cpp: an overlapped transfer on a pipe end is about to pend; one has completed (at once or later) */
void tt_pipe_transfer_pends(tt_object *o)
{
    __atomic_and_fetch(&o->port_flags, (uint8_t)~0x20u, __ATOMIC_RELEASE);
    __atomic_store_n(&o->u.file.pipe->transfer_busy, 1u, __ATOMIC_RELEASE);
}
void tt_pipe_transfer_done(tt_object *o)
{
    tt_pipe *p = o->u.file.pipe;
    if (!__atomic_load_n(&p->transfer_busy, __ATOMIC_ACQUIRE)) return;
    tt_obj_lock(o);
    __atomic_store_n(&p->transfer_busy, 0u, __ATOMIC_RELEASE);
    tt_obj_wake_locked(o);
    tt_obj_unlock(o);
}
/* a ConnectNamedPipe ended: the count goes down under the object lock (waiter-visible state), threads waiting on
 * the handle look again */
static void pipe_idle_wake(tt_object *o, uint32_t *count)
{
    tt_obj_lock(o);
    __atomic_sub_fetch(count, 1, __ATOMIC_ACQ_REL);
    tt_obj_wake_locked(o);
    tt_obj_unlock(o);
}
/* `accepting` of a slot counts the overlapped ConnectNamedPipe calls of its owner that may still complete; each
 * end remembers what it added (slot_accepts), so that an end that has given up its slot (all it added taken back
 * under the guard) never takes from the slot's next owner. (Bug: it did; the count wrapped and every client open
 * waited 2 s.) Both counts never go below 0. */
static uint32_t sub_floor(uint32_t *v, uint32_t count)   /* what it took */
{
    uint32_t have = __atomic_load_n(v, __ATOMIC_ACQUIRE);
    while (have && !__atomic_compare_exchange_n(v, &have, have > count ? have - count : 0, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
    return have < count ? have : count;
}
static void slot_accept_add(tt_pipe *p, ns_slot *s)   /* guard held */
{
    if (__atomic_load_n(&p->released, __ATOMIC_ACQUIRE)) return;
    __atomic_add_fetch(&p->slot_accepts, 1, __ATOMIC_ACQ_REL);
    __atomic_add_fetch(&s->accepting, 1, __ATOMIC_ACQ_REL);
}
static void slot_accept_drop_locked(tt_pipe *p, uint32_t count)
{
    if (!(count = sub_floor(&p->slot_accepts, count))) return;
    sub_floor(&slot_of(p)->accepting, count);
    bump(p->n);
}
/* without the guard: the io_uring reaper calls it, and the guard (shared with other processes) could hold it while
 * DisconnectNamedPipe waits for the reaper (bug: a deadlock with a full completion queue). shortcut: a completion that
 * races release_instance between the two subtractions can take 1 from the slot's next owner; that owner's client
 * then only skips its wait for the accept (wait_accepted), it never hangs */
static void slot_accept_drop(tt_pipe *p)
{
    if (p->n) slot_accept_drop_locked(p, 1);
}
static void end_disconnect(tt_object *o, tt_pipe *p);
/* iocp.cpp: an overlapped ConnectNamedPipe has completed (OVERLAPPED, event and port written), with
 * the client's socket fd or -1 */
void tt_pipe_accept_done(tt_object *o, int fd)
{
    tt_pipe *p = o->u.file.pipe;
    if (fd >= 0) {
        if (p) { ns_slot *sl = slot_of(p); pipe_apply_bufsize(fd, p->message, sl ? sl->out_size : 0); }
        int expected = -1;
        if (!__atomic_compare_exchange_n(&o->u.file.fd, &expected, fd, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) close(fd);
    }
    if (!p) return;
    if (fd >= 0 && __atomic_load_n(&p->closed, __ATOMIC_SEQ_CST)) end_disconnect(o, p);   /* a connect that completed after the last CloseHandle */
    pipe_idle_wake(o, &p->accepts);
    syscall(SYS_futex, &p->accepts, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL, NULL, 0);
    slot_accept_drop(p);   /* the client that waits in its open for this completion (wait_accepted) */
}
/* A client's open returns when the server's pending ConnectNamedPipe has completed, as on Windows, where the open
 * completes it. (Bug: the completion came a moment later from another thread: a server that looked right after the
 * client's CreateFile found its OVERLAPPED still pending, and one that had given up on it by then had the result
 * written into memory it used for something else: a stack frame, in Wine's pipe test.) Bounded: a server that
 * died, or whose completion thread is stopped, does not hold the client. pending: the operations that were
 * pending when the client connected; one of them completes (a second one stays until DisconnectNamedPipe). */
static void wait_accepted(ns *n, int slot, uint64_t gen, uint32_t pending)
{
    if (!pending || pending > 0x10000) return;   /* the page is shared: not held by another process's bad value */
    ns_slot *s = &n->pg->slots[slot];
    uint64_t start = tt_monotonic_100ns();
    for (;;) {
        uint32_t seq = __atomic_load_n(&n->pg->seq, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&s->accepting, __ATOMIC_ACQUIRE) < pending ||
            __atomic_load_n(&s->gen, __ATOMIC_ACQUIRE) != gen ||
            __atomic_load_n(&s->state, __ATOMIC_ACQUIRE) != S_CONNECTED) return;
        if (tt_monotonic_100ns() - start > 20000000) {   /* 2 s */
            TT_TRACE("pipe %s: the server's ConnectNamedPipe did not complete within 2 s of the client's open (accepting %u, pending %u)\n",
                     n->base.c_str(), __atomic_load_n(&s->accepting, __ATOMIC_ACQUIRE), pending);
            return;
        }
        struct timespec ts = { 0, 100000000 };
        syscall(SYS_futex, &n->pg->seq, FUTEX_WAIT, seq, &ts, NULL, 0);
    }
}
/* iocp.cpp: pin/unpin a pipe end's connected fd across non-blocking transfers and F_DUPFD_CLOEXEC */
int tt_pipe_fd_acquire(tt_object *o)
{
    tt_pipe *p = o && o->type == TT_OBJ_FILE ? o->u.file.pipe : nullptr;
    if (!p) return -1;
    __atomic_add_fetch(&p->fd_inflight, 1u, __ATOMIC_SEQ_CST);
    int fd = -1;   /* a server end takes its connected client here, as ReadFile does (ReadFileEx came first) */
    NTSTATUS st = end_fd(o, p, &fd);
    if (st || fd < 0) { pipe_fd_unref(p); tt_set_last_error(status_error(st ? st : ST_PIPE_DISCONNECTED)); return -1; }
    return fd;
}
void tt_pipe_fd_release(tt_object *o)
{
    tt_pipe *p = o && o->type == TT_OBJ_FILE ? o->u.file.pipe : nullptr;
    if (p) pipe_fd_unref(p);
}
/* In-process pending overlapped pipe read sync: Windows NPFS satisfies a peer's pending ReadFile
 * synchronously inside WriteFile before WriteFile returns (CPython test_pipe_overlapped). Track
 * pipe ends with active pending overlapped reads so a same-process write waits for the already-woken
 * io_uring/worker completion to finish setting OVERLAPPED::Internal before returning. Zero overhead
 * when g_pend_rd_count == 0 (one atomic load). */
static pthread_mutex_t g_pend_rd_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<tt_object *> g_pend_rd_objs;
static uint32_t g_pend_rd_count = 0;

void tt_pipe_read_pend_begin(tt_object *o, DWORD n)
{
    if (!o || o->type != TT_OBJ_FILE || !o->u.file.pipe) return;
    tt_pipe *p = o->u.file.pipe;
    tt::ScopedLock lk(g_pend_rd_lock);
    __atomic_add_fetch(&p->pend_read_bytes, (uint64_t)n, __ATOMIC_RELEASE);
    if (__atomic_add_fetch(&p->pend_reads, 1u, __ATOMIC_ACQ_REL) == 1u) g_pend_rd_objs.push_back(o);
    __atomic_add_fetch(&g_pend_rd_count, 1u, __ATOMIC_RELEASE);
}
void tt_pipe_read_pend_end(tt_object *o, DWORD n)
{
    if (!o || o->type != TT_OBJ_FILE || !o->u.file.pipe) return;
    tt_pipe *p = o->u.file.pipe;
    {
        tt::ScopedLock lk(g_pend_rd_lock);
        __atomic_sub_fetch(&p->pend_read_bytes, (uint64_t)n, __ATOMIC_RELEASE);
        if (__atomic_sub_fetch(&p->pend_reads, 1u, __ATOMIC_ACQ_REL) == 0u) {
            for (size_t i = 0; i < g_pend_rd_objs.size(); i++) {
                if (g_pend_rd_objs[i] == o) { g_pend_rd_objs[i] = g_pend_rd_objs.back(); g_pend_rd_objs.pop_back(); break; }
            }
        }
        __atomic_sub_fetch(&g_pend_rd_count, 1u, __ATOMIC_RELEASE);
    }
    __atomic_add_fetch(&p->read_seq, 1u, __ATOMIC_RELEASE);
    tt_futex_wake(&p->read_seq, INT32_MAX);
}
static uint64_t peer_pending_read_bytes(tt_pipe *p)
{
    if (!__atomic_load_n(&g_pend_rd_count, __ATOMIC_ACQUIRE)) return 0;
    if (!p || !p->n || p->slot < 0) return 0;
    ns_slot *sl = slot_of(p);
    uint64_t cur_gen = sl ? __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) : 0;
    tt::ScopedLock lk(g_pend_rd_lock);
    for (tt_object *cand : g_pend_rd_objs) {
        tt_pipe *cp = cand->u.file.pipe;
        if (!cp || cp == p || cp->server == p->server || cp->slot != p->slot || !cp->n) continue;
        if (cp->n->base != p->n->base) continue;
        if (!cp->server && cp->gen != cur_gen) continue;
        if (!p->server && p->gen != cur_gen) continue;
        return __atomic_load_n(&cp->pend_read_bytes, __ATOMIC_ACQUIRE);
    }
    return 0;
}
struct PipePeerSync { tt_object *peer; uint32_t seq; };
PipePeerSync tt_pipe_peer_sync_begin(tt_object *o)
{
    if (!__atomic_load_n(&g_pend_rd_count, __ATOMIC_ACQUIRE)) return { nullptr, 0 };
    if (!o || o->type != TT_OBJ_FILE || !o->u.file.pipe) return { nullptr, 0 };
    tt_pipe *p = o->u.file.pipe;
    if (!p->n || p->slot < 0) return { nullptr, 0 };
    ns_slot *sl = slot_of(p);
    uint64_t cur_gen = sl ? __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) : 0;
    tt::ScopedLock lk(g_pend_rd_lock);
    for (tt_object *cand : g_pend_rd_objs) {
        tt_pipe *cp = cand->u.file.pipe;
        if (!cp || cp == p || cp->server == p->server || cp->slot != p->slot || !cp->n) continue;
        if (cp->n->base != p->n->base) continue;
        if (!cp->server && cp->gen != cur_gen) continue;
        if (!p->server && p->gen != cur_gen) continue;
        __atomic_add_fetch(&cand->refs, 1, __ATOMIC_ACQ_REL);
        return { cand, __atomic_load_n(&cp->read_seq, __ATOMIC_ACQUIRE) };
    }
    return { nullptr, 0 };
}
void tt_pipe_peer_sync_end(PipePeerSync &s, bool wrote_any)
{
    tt_object *peer = s.peer;
    if (!peer) return;
    s.peer = nullptr;
    if (wrote_any) {
        tt_pipe *cp = peer->u.file.pipe;
        if (cp) {
            struct timespec ts = { 0, 50 * 1000000 };   /* 50 ms safety cap; normally wakes in ~10 us */
            if (__atomic_load_n(&cp->read_seq, __ATOMIC_ACQUIRE) == s.seq &&
                __atomic_load_n(&cp->pend_reads, __ATOMIC_ACQUIRE) > 0) {
                tt_futex_wait(&cp->read_seq, s.seq, &ts);
            }
        }
    }
    tt_object_release(peer);
}

/* iocp.cpp: one non-blocking transfer for a pending operation on a pipe end; false: not ready */
bool tt_pipe_nb_transfer(tt_object *o, int fd, void *buf, DWORD n, bool write, DWORD *status, DWORD *bytes)
{
    tt_pipe *p = o->u.file.pipe;
    NTSTATUS st = write ? pipe_send(p, fd, buf, n, false, bytes) : pipe_recv(p, fd, buf, n, false, bytes);
    if (st == ST_PENDING) return false;
    *status = (DWORD)st;
    return true;
}

/* a server end gives up its instance: the slot (unless an inheriting process still holds it) and
 * the socket name, so no client can open it any more */
static void release_instance(tt_pipe *p)
{
    if (!p->server || !p->n || __atomic_load_n(&p->released, __ATOMIC_ACQUIRE)) return;
    guard(p->n);
    if (__atomic_exchange_n(&p->released, true, __ATOMIC_ACQ_REL)) { unguard(p->n); return; }
    if (p->slot >= 0) slot_accept_drop_locked(p, UINT32_MAX);   /* its pending connects no longer count (they complete or are cancelled later) */
    if (p->inst_fd >= 0) { close(p->inst_fd); p->inst_fd = -1; }   /* drops this process' hold on the slot */
    if (p->listen_fd >= 0 && p->slot >= 0) unlink(sock_path(p->n, p->slot, p->sock_id).c_str());
    if (p->slot >= 0 && !slot_alive(p->n, p->slot)) {   /* (an inheriting process may hold it too) */
        ns_slot *s = &p->n->pg->slots[p->slot];
        __atomic_store_n(&s->state, (uint32_t)S_FREE, __ATOMIC_RELEASE);   /* disc_gen stays: a client DisconnectNamedPipe dropped is still told so (connection numbers are not reused) */
        if (!live_count(p->n)) unlink((p->n->base + ".ns").c_str());
        bump(p->n);
    }
    unguard(p->n);
}
/* The last handle of an end: NPFS disconnects the pipe at once, so the other end's writes fail with ERROR_NO_DATA and its
 * reads end with ERROR_BROKEN_PIPE after the data already sent. An operation that is completing still holds the object
 * and its own copy of the socket (bug: the connection lasted until then, and the server's write right after the
 * client's CloseHandle succeeded: mio's write_disconnected, tokio's test_named_pipe_client_drop). The data the end
 * wrote is in the peer's queue already (AF_UNIX); an end another process holds too stays connected. */
static void end_disconnect(tt_object *o, tt_pipe *p)
{
    if (__atomic_load_n(&p->shared, __ATOMIC_ACQUIRE)) return;
    __atomic_add_fetch(&p->fd_inflight, 1u, __ATOMIC_SEQ_CST);   /* a retired fd stays open (its number not reused) meanwhile */
    int fd = __atomic_load_n(&o->u.file.fd, __ATOMIC_SEQ_CST);
    if (fd >= 0) shutdown(fd, SHUT_RDWR);
    pipe_fd_unref(p);
}
/* the last handle of a pipe end was closed (iocp.cpp's tt_io_last_close): the instance goes away now,
 * as on Windows, although an operation that is completing may still hold the object (bug: the
 * instance lived until that operation dropped its reference, so a CreateFile right after the
 * server's CloseHandle found it and failed with ERROR_PIPE_BUSY instead of ERROR_FILE_NOT_FOUND).
 * The listening socket stays open until then: a pending ConnectNamedPipe still polls it. */
void tt_pipe_last_close(tt_object *o)
{
    if (tt_pipe *p = o->u.file.pipe) {
        __atomic_store_n(&p->closed, 1u, __ATOMIC_SEQ_CST);
        release_instance(p);
        end_disconnect(o, p);
    }
}
void tt_pipe_release(tt_object *o)
{
    tt_pipe *p = o->u.file.pipe;
    o->u.file.pipe = NULL;
    if (!p) return;
    release_instance(p);
    for (int rfd : p->fd_retired) close(rfd);
    p->fd_retired.clear();
    if (p->listen_fd >= 0) close(p->listen_fd);
    if (p->n) ns_release(p->n);
    delete p;
}

bool tt_pipe_set_attr(tt_object *o, DWORD attr_type, const std::string &name,
                      const uint8_t *val, size_t val_len)
{
    if (!o || o->type != TT_OBJ_FILE || !o->u.file.pipe) return false;
    tt_pipe *p = o->u.file.pipe;
    auto key = std::make_pair(attr_type, name);
    tt::ScopedLock lk(p->rl);
    if (val_len == 0) {
        p->attrs.erase(key);
        return true;
    }
    if (!p->attrs.count(key) && p->attrs.size() >= 256u) return false;
    p->attrs[std::move(key)].assign(val, val + val_len);
    return true;
}

bool tt_pipe_get_attr(tt_object *o, DWORD attr_type, const std::string &name,
                      std::vector<uint8_t> &out)
{
    if (!o || o->type != TT_OBJ_FILE || !o->u.file.pipe) return false;
    tt_pipe *p = o->u.file.pipe;
    auto key = std::make_pair(attr_type, name);
    tt::ScopedLock lk(p->rl);
    auto it = p->attrs.find(key);
    if (it == p->attrs.end()) return false;
    out = it->second;
    return true;
}

/* ================================================================== server */

static unsigned pipe_dbg_trace_n;
static inline bool pipe_dbg_budget(void)
{
    if (!__builtin_expect(tt_debug >= 2, 0)) return false;
    extern bool tt_trace_budget(unsigned *n, const char *what);
    int se = errno;
    bool ok = tt_trace_budget(&pipe_dbg_trace_n, "named pipe");
    errno = se;
    return ok;
}
static WINAPI HANDLE tt_CreateNamedPipeW(const WCHAR *wname, DWORD open_mode, DWORD pipe_mode, DWORD max_inst, DWORD out_size, DWORD in_size, DWORD timeout, void *sa)
{
    DWORD access = open_mode & 3;
    if (!access || (open_mode & ~0xC10C0003u) || max_inst - 1 > 254u || (pipe_mode & ~0xFu) || ((pipe_mode & 2 /* READMODE_MESSAGE */) && !(pipe_mode & 4 /* TYPE_MESSAGE */))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE;
    }
    if (!wname || !*wname) {
        if (pipe_dbg_budget()) { int se = errno; TT_TRACE("CreateNamedPipeW(empty/NULL) -> err=%u\n", (unsigned)ERROR_PATH_NOT_FOUND); errno = se; }
        tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE;
    }
    if (DWORD e = tt_sa_check(sa)) {
        if (pipe_dbg_budget()) { int se = errno; TT_TRACE("CreateNamedPipeW bad sa -> err=%u\n", (unsigned)e); errno = se; }
        tt_set_last_error(e); return INVALID_HANDLE_VALUE;
    }
    tt::U8 u(wname);
    const char *name = strip_prefix(u);
    if (!name || !*name) {
        DWORD ne = (!name && u.c_str() && dev_prefix(u) && u.c_str()[4])
                 ? ERROR_FILE_NOT_FOUND : ERROR_INVALID_NAME_;
        if (pipe_dbg_budget()) { int se = errno; TT_TRACE("CreateNamedPipeW('%s') bad name -> err=%u\n", u.c_str() ? u.c_str() : "", (unsigned)ne); errno = se; }
        tt_set_last_error(ne); return INVALID_HANDLE_VALUE;
    }
    ns *n = ns_open_guarded(pipe_base(name), true);
    if (!n) {
        if (pipe_dbg_budget())
            TT_TRACE("CreateNamedPipeW('%s') ns_open failed errno=%d -> err=1450\n", name, errno);
        tt_set_last_error(1450 /* ERROR_NO_SYSTEM_RESOURCES */);
        return INVALID_HANDLE_VALUE;
    }
    bool message = pipe_mode & 4;
    ns_page *pg = n->pg;
    int live = live_count(n);
    DWORD err = 0;
    if (!live) {   /* the first instance (or what a dead process left): the pipe's parameters */
        uint64_t g = pg->magic == NS_MAGIC ? pg->next_gen : 0;
        memset(pg, 0, sizeof *pg);
        pg->magic = NS_MAGIC; pg->next_gen = g; pg->max_inst = max_inst; pg->pipe_mode = pipe_mode & 4;
        pg->timeout = timeout ? timeout : 50;
        snprintf(pg->name, sizeof pg->name, "%s", name);
    } else if (pg->max_inst != 255 && (DWORD)live >= pg->max_inst) err = ERROR_PIPE_BUSY_;
    else if (open_mode & 0x00080000 /* FILE_FLAG_FIRST_PIPE_INSTANCE */) err = ERROR_ACCESS_DENIED;
    else {
        for (int i = 0, e = slot_end(n); i < e; i++) if (slot_used(n, i) && pg->slots[i].open_mode != access) { err = ERROR_ACCESS_DENIED; break; }
    }
    int slot = -1;
    if (!err) { for (int i = 0; i < NSLOTS && slot < 0; i++) if (!slot_used(n, i)) slot = i; if (slot < 0) err = ERROR_PIPE_BUSY_; }
    int inst = -1, ls = -1;
    tt_object *o = nullptr;
    tt_pipe *p = nullptr;
    int saved_errno = 0;
    if (!err) {
        inst = open((n->base + ".ns").c_str(), O_RDWR | O_CLOEXEC);
        std::string sp = sock_path(n, slot, (uint32_t)getpid());
        unlink(sp.c_str());
        ls = socket(AF_UNIX, (pg->pipe_mode & 4 ? SOCK_SEQPACKET : SOCK_STREAM) | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        sockaddr_un a;
        if (inst < 0 || !lk(inst, F_OFD_SETLK, F_RDLCK, 1 + slot) || ls < 0 || !fill_addr(a, sp) || bind(ls, (sockaddr *)&a, sizeof a) || listen(ls, SOMAXCONN)) {
            saved_errno = errno;
            err = 1450;
        } else {
            o = tt_object_new(TT_OBJ_FILE);
            p = o ? new (std::nothrow) tt_pipe() : nullptr;
            if (!p) err = ERROR_NOT_ENOUGH_MEMORY;
        }
    }
    if (err) {
        if (pipe_dbg_budget())
            TT_TRACE("CreateNamedPipeW('%s') failed err=%u errno=%d inst=%d ls=%d live=%d slot=%d\n",
                     name, (unsigned)err, saved_errno, inst, ls, live, slot);
        if (inst >= 0) close(inst);
        if (ls >= 0) close(ls);
        if (!live_count(n)) unlink((n->base + ".ns").c_str());
        unguard(n); ns_release(n);
        if (o) tt_object_release(o);
        tt_set_last_error(err);
        return INVALID_HANDLE_VALUE;
    }
    message = pg->pipe_mode & 4;
    ns_slot *s = &pg->slots[slot];
    if ((uint32_t)slot >= pg->nslots) pg->nslots = (uint32_t)slot + 1;
    __atomic_store_n(&s->server_pid, (uint32_t)getpid(), __ATOMIC_RELEASE);
    __atomic_store_n(&s->client_pid, (uint32_t)0, __ATOMIC_RELEASE);
    s->open_mode = access;
    s->listen_seq = __atomic_add_fetch(&pg->seq, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&s->gen, (uint64_t)0, __ATOMIC_RELEASE);
    s->out_size = out_size; s->in_size = in_size; s->sock_id = (uint32_t)getpid(); s->accepting = 0;
    __atomic_store_n(&s->s_wr, (uint64_t)0, __ATOMIC_RELEASE);
    __atomic_store_n(&s->c_rd, (uint64_t)0, __ATOMIC_RELEASE);
    __atomic_store_n(&s->c_wr, (uint64_t)0, __ATOMIC_RELEASE);
    __atomic_store_n(&s->s_rd, (uint64_t)0, __ATOMIC_RELEASE);
    __atomic_store_n(&s->state, (uint32_t)S_LISTENING, __ATOMIC_RELEASE);
    bump(n);
    unguard(n);
    o->u.file.fd = -1;
    o->u.file.overlapped = (open_mode & 0x40000000) != 0;
    if (o->u.file.overlapped) p->transfer_busy = 1u;   /* Win11 26100 (ntdll:pipe:1117,1754; kernel32:pipe:3206): overlapped server pipe starts non-signaled */
    p->n = n; p->slot = slot; p->inst_fd = inst; p->listen_fd = ls; p->sock_id = (uint32_t)getpid(); p->server = true; p->message = message;
    p->nowait = pipe_mode & 1; p->read_mode = message ? (pipe_mode & 2) : 0; p->name = name;
    o->u.file.pipe = p;
    DWORD granted = (access & 1 ? 0x120089u : 0) | (access & 2 ? 0x120116u : 0)
                  | (open_mode & (0x00040000u /* WRITE_DAC */ | 0x00080000u /* WRITE_OWNER */));
    o->u.file.access = granted;
    tt_object_created(o, sa);
    HANDLE h = tt_handle_alloc_access(o, granted | 0x00800000u);
    if (!h) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    if (sa && tt_sa_inherit(sa)) tt_handle_set_flags(h, 1, 1);
    if (pipe_dbg_budget()) {
        int se = errno;
        TT_TRACE("CreateNamedPipeW('%s' om=%#x pm=%#x max=%u) -> %p (slot=%d)\n", name, (unsigned)open_mode, (unsigned)pipe_mode, (unsigned)max_inst, h, slot);
        errno = se;
    }
    tt_set_last_error(0);
    return h;
}
static WINAPI HANDLE tt_CreateNamedPipeA(const char *name, DWORD om, DWORD pm, DWORD mi, DWORD os, DWORD is, DWORD to, void *sa)
{
    tt::A16 w(name);
    return tt_CreateNamedPipeW(w, om, pm, mi, os, is, to, sa);
}
/* a client came first: ERROR_PIPE_CONNECTED, or ERROR_NO_DATA when it has gone again (the server
 * must DisconnectNamedPipe; what it wrote can still be read) */
static BOOL came_first(int fd)
{
    struct pollfd pf = { fd, POLLIN | POLLRDHUP, 0 };
    bool gone = poll(&pf, 1, 0) == 1 && (pf.revents & (POLLHUP | POLLRDHUP));
    tt_set_last_error(gone ? ERROR_NO_DATA_ : ERROR_PIPE_CONNECTED_);
    return FALSE;
}
/* atomically install an accepted client socket on a server pipe object; closes c if disconnected or already set */
static int install_accepted_fd(tt_object *o, tt_pipe *p, int c)
{
    if (p->n) {
        guard(p->n);
        ns_slot *s = slot_of(p);
        if (__atomic_load_n(&p->released, __ATOMIC_ACQUIRE) || (s && s->state == S_DISCONNECTED)) {
            unguard(p->n);
            close(c);
            return -1;
        }
        pipe_apply_bufsize(c, p->message, s ? s->out_size : 0);
        int expected = -1;
        if (!__atomic_compare_exchange_n(&o->u.file.fd, &expected, c, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            unguard(p->n);
            close(c);
            return expected;
        }
        unguard(p->n);
        return c;
    }
    int expected = -1;
    if (!__atomic_compare_exchange_n(&o->u.file.fd, &expected, c, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
        close(c);
        return expected;
    }
    return c;
}
static WINAPI BOOL tt_ConnectNamedPipe(HANDLE h, void *ov)
{
    tt::Ref ref; tt_pipe *p = pipe_of(h, ref);
    auto trace_ret = [&](BOOL r) -> BOOL {
        if (__builtin_expect(tt_debug >= 2, 0)) {
            DWORD se_err = tt_get_last_error();
            int se = errno;
            if ((!r && se_err != ERROR_IO_PENDING) || r) {
                if (pipe_dbg_budget()) {
                    if (!r) TT_TRACE("ConnectNamedPipe(%p '%s' ov=%p) -> FALSE err=%u\n", h, p ? p->name.c_str() : "?", ov, (unsigned)se_err);
                    else TT_TRACE("ConnectNamedPipe(%p '%s' ov=%p) -> TRUE\n", h, p ? p->name.c_str() : "?", ov);
                }
            }
            errno = se;
            tt_set_last_error(se_err);
        }
        return r;
    };
    if (!p) { tt_set_last_error(not_pipe_error(ref)); return trace_ret(FALSE); }
    if (!p->server || p->listen_fd < 0 || !p->n) { tt_set_last_error(ERROR_INVALID_FUNCTION_); return trace_ret(FALSE); }
    guard(p->n);
    if (__atomic_load_n(&p->released, __ATOMIC_ACQUIRE)) { unguard(p->n); tt_set_last_error(ERROR_INVALID_HANDLE); return trace_ret(FALSE); }
    ns_slot *s = slot_of(p);
    if (s->state == S_DISCONNECTED) {   /* takes a client again, after the instances listening already */
        s->listen_seq = __atomic_add_fetch(&p->n->pg->seq, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&s->state, (uint32_t)S_LISTENING, __ATOMIC_RELEASE);
        bump(p->n);
    }
    uint32_t st = s->state;
    /* counted before the guard is released, so a client that connects from now on waits for this call's completion
     * (wait_accepted); taken back on every return that does not leave it pending */
    struct Counted { tt_pipe *p; bool on; ~Counted() { if (on) slot_accept_drop(p); } } counted = { p, ref->u.file.overlapped && ov && !p->nowait && !__atomic_load_n(&p->released, __ATOMIC_ACQUIRE) };
    if (counted.on) slot_accept_add(p, s);
    unguard(p->n);
    auto mark_ov_pending = [&]() {
        if (ov && ref->u.file.overlapped && tt_mem_writable(ov, sizeof(ULONG_PTR)))
            __atomic_store_n((ULONG_PTR *)ov, (ULONG_PTR)ST_PENDING, __ATOMIC_RELEASE);
    };
    if (__atomic_load_n(&ref->u.file.fd, __ATOMIC_ACQUIRE) >= 0 || st == S_CONNECTED) {
        PipeFdPin pin;
        if (!end_fd_pin(ref.get(), p, pin) && pin.fd >= 0) {
            mark_ov_pending();
            return trace_ret(came_first(pin.fd));
        }
    }
    int c = accept4(p->listen_fd, NULL, NULL, SOCK_CLOEXEC);
    if (c >= 0) {
        PipeFdPin pin;
        __atomic_add_fetch(&p->fd_inflight, 1u, __ATOMIC_SEQ_CST);
        pin.p = p;
        int fd = install_accepted_fd(ref.get(), p, c);
        if (fd < 0) { tt_set_last_error(ERROR_PIPE_NOT_CONNECTED_); return trace_ret(FALSE); }
        pin.fd = fd;
        mark_ov_pending();
        return trace_ret(came_first(fd));
    }
    if (ov) tt_overlapped_start(ov);
    if (p->nowait) { tt_set_last_error(ERROR_PIPE_LISTENING_); return trace_ret(FALSE); }
    if (ref->u.file.overlapped && ov) {
        __atomic_and_fetch(&ref->port_flags, (uint8_t)~0x20u, __ATOMIC_RELEASE);
        __atomic_add_fetch(&p->accepts, 1, __ATOMIC_ACQ_REL);
        counted.on = false;   /* tt_pipe_accept_done takes it back */
        if (!tt_async_accept(h, ref.get(), ov, p->listen_fd)) { tt_pipe_accept_done(ref.get(), -1); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return trace_ret(FALSE); }
        tt_set_last_error(ERROR_IO_PENDING);
        return FALSE;
    }
    tt_sio_on on(ref->u.file.overlapped ? nullptr : ref.get());   /* and CancelIoEx(h, NULL) */
    tt::SyncIo sio(!ref->u.file.overlapped);   /* a synchronous handle's wait: CancelSynchronousIo ends it */
    struct Busy {   /* the handle is not signaled while this thread waits here (tt_pipe_busy) */
        tt_object *o; tt_pipe *p;
        Busy(tt_object *o_, tt_pipe *p_) : o(o_), p(p_) {
            __atomic_and_fetch(&o->port_flags, (uint8_t)~0x20u, __ATOMIC_RELEASE);
            __atomic_add_fetch(&p->sync_connects, 1, __ATOMIC_ACQ_REL);
        }
        ~Busy() { pipe_idle_wake(o, &p->sync_connects); }
    } busy(ref.get(), p);
    for (;;) {
        struct pollfd pf = { p->listen_fd, POLLIN, 0 };
        if (pipe_sio_poll(sio, !ref->u.file.overlapped && p->alertable, &pf, -1) < 0) {
            if (errno == ECANCELED) { tt_set_last_error(995 /* ERROR_OPERATION_ABORTED */); return trace_ret(FALSE); }
            if (errno != EINTR) { tt_set_last_error(ERROR_BROKEN_PIPE_); return trace_ret(FALSE); }
        }
        if (slot_state(p) == S_DISCONNECTED) { tt_set_last_error(ERROR_PIPE_NOT_CONNECTED_); return trace_ret(FALSE); }   /* DisconnectNamedPipe from another thread */
        c = accept4(p->listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (c >= 0) {
            int fd = install_accepted_fd(ref.get(), p, c);
            if (fd < 0) { tt_set_last_error(ERROR_PIPE_NOT_CONNECTED_); return trace_ret(FALSE); }
            break;
        }
        if (errno != EAGAIN && errno != EINTR && errno != ECONNABORTED) { tt_set_last_error(ERROR_BROKEN_PIPE_); return trace_ret(FALSE); }
    }
    if (ov) tt_overlapped_complete(ref.get(), ov, 0, 0, true);
    else tt_pipe_transfer_done(ref.get());
    return trace_ret(TRUE);
}
/* DisconnectNamedPipe: the client (connected or still queued) is dropped with what it had not read,
 * the instance takes no client until ConnectNamedPipe; a second call is ERROR_PIPE_NOT_CONNECTED */
static WINAPI BOOL tt_DisconnectNamedPipe(HANDLE h)
{
    tt::Ref ref; tt_pipe *p = pipe_of(h, ref);
    if (!p) { tt_set_last_error(not_pipe_error(ref)); return FALSE; }
    if (!p->server || !p->n) {
        tt_set_last_error(client_dropped(p) ? ERROR_PIPE_NOT_CONNECTED_ : ERROR_INVALID_FUNCTION_);
        return FALSE;
    }
    guard(p->n);
    ns_slot *s = slot_of(p);
    if (__atomic_load_n(&p->released, __ATOMIC_ACQUIRE) || s->state == S_DISCONNECTED) { unguard(p->n); tt_set_last_error(ERROR_PIPE_NOT_CONNECTED_); return FALSE; }
    /* a pending ConnectNamedPipe has completed (cancelled, or with the client it took) when this returns, as on
     * Windows. Not under the guard: the io_uring reaper that completes it may be releasing another pipe end, which
     * takes the guard, and the cancel can wait for the reaper (bug: both waited for each other) */
    unguard(p->n);
    tt_async_cancel_all(h, ref.get(), (DWORD)ST_PIPE_DISCONNECTED);   /* Windows: ERROR_PIPE_NOT_CONNECTED, not 995 */
    if (__atomic_load_n(&p->accepts, __ATOMIC_ACQUIRE)) wait_accepts(p, NULL);
    guard(p->n);
    if (__atomic_load_n(&p->released, __ATOMIC_ACQUIRE) || s->state == S_DISCONNECTED) { unguard(p->n); tt_set_last_error(ERROR_PIPE_NOT_CONNECTED_); return FALSE; }   /* another thread's DisconnectNamedPipe */
    int fd = __atomic_exchange_n(&ref->u.file.fd, -1, __ATOMIC_SEQ_CST);
    int queued_fd = -1;
    if (fd < 0 && s->state == S_CONNECTED && p->listen_fd >= 0) do { queued_fd = accept4(p->listen_fd, NULL, NULL, SOCK_CLOEXEC); } while (queued_fd < 0 && errno == EINTR);   /* queued, never accepted */
    /* the client is marked dropped before its connection closes: a read it has waiting wakes to
     * ERROR_PIPE_NOT_CONNECTED, as on Windows (bug: it could see the closed socket first, ERROR_BROKEN_PIPE) */
    __atomic_store_n(&s->disc_gen, s->gen, __ATOMIC_RELEASE);
    __atomic_store_n(&s->state, (uint32_t)S_DISCONNECTED, __ATOMIC_RELEASE);
    __atomic_store_n(&s->client_pid, (uint32_t)0, __ATOMIC_RELEASE);
    __atomic_and_fetch(&ref->port_flags, (uint8_t)~0x20u, __ATOMIC_RELEASE);
    bump(p->n);
    unguard(p->n);
    if (fd >= 0) pipe_retire_fd(p, fd);
    if (queued_fd >= 0) { shutdown(queued_fd, SHUT_RDWR); close(queued_fd); }
    { tt::ScopedLock l(p->rl); p->left.clear(); p->loff = 0; p->msg_rem = 0; }
    return TRUE;
}

/* ================================================================== client */

void tt_pipe_set_alertable(tt_pipe *p, bool on)
{
    if (p) p->alertable = on;
}

static HANDLE pipe_open_dir(DWORD access, bool overlapped, bool inherit)
{
    DWORD granted = tt_file_access(access | 0x00100080u);
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    tt_pipe *p = new (std::nothrow) tt_pipe();
    if (!p) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    p->dir = true;
    o->u.file.fd = -1;
    o->u.file.is_dir = true;
    o->u.file.overlapped = overlapped;
    o->u.file.access = granted;
    o->u.file.pipe = p;
    HANDLE h = tt_handle_alloc_access(o, granted | 0x00800000u);
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    if (inherit) tt_handle_set_flags(h, 1, 1);
    tt_set_last_error(0);
    return h;
}

HANDLE tt_pipe_open_client(const char *name, DWORD access, DWORD flags)
{
    if (!name || !*name) return pipe_open_dir(access, (flags & 0x40000000) != 0, false);
    std::string base = pipe_base(name);
    DWORD granted = tt_file_access(access | 0x00100080u);
    DWORD rights = tt_file_access(access) & ~0x100000u;
    bool rd = rights & 1 /* FILE_READ_DATA */, wr = rights & 2 /* FILE_WRITE_DATA */;
    tt_object *o = tt_object_new(TT_OBJ_FILE);   /* before a slot is taken: nothing to undo on the server's side */
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    ns *n = nullptr;
    int slot = -1, live = 0, s = -1;
    DWORD err = 0;
    uint64_t gen = 0;
    uint32_t pending = 0, in_size = 0;
    bool message = false;
    for (int attempt = 0; attempt < 50; attempt++) {
        n = ns_open_guarded(base, false);
        if (!n) {
            if (pipe_dbg_budget()) { int se = errno; TT_TRACE("pipe_open_client('%s' acc=%#x) ns_open missing -> err=%u\n", name, (unsigned)access, (unsigned)ERROR_FILE_NOT_FOUND); errno = se; }
            err = ERROR_FILE_NOT_FOUND;
            break;
        }
        ns_page *pg = n->pg;
        slot = -1; live = 0; err = 0;
        for (int i = 0, e = slot_end(n); i < e; i++) {
            if (!slot_used(n, i)) continue;
            live++;
            /* the instance listening longest (Windows: FIFO, not the lowest one; seq wraps) */
            if (pg->slots[i].state == S_LISTENING && (slot < 0 || (int32_t)(pg->slots[i].listen_seq - pg->slots[slot].listen_seq) < 0)) slot = i;
        }
        if (slot < 0) {
            err = live ? ERROR_PIPE_BUSY_ : ERROR_FILE_NOT_FOUND;
            unguard(n);
            break;
        }
        if ((rd && !(pg->slots[slot].open_mode & 2)) || (wr && !(pg->slots[slot].open_mode & 1))) {
            err = ERROR_ACCESS_DENIED;   /* PIPE_ACCESS_INBOUND/OUTBOUND */
            unguard(n);
            break;
        }
        ns_slot *sl = &pg->slots[slot];
        message = (pg->pipe_mode & 4) != 0;
        in_size = sl->in_size;
        pending = __atomic_load_n(&sl->accepting, __ATOMIC_ACQUIRE);
        uint64_t prev_gen = sl->gen;
        uint32_t prev_sqos = sl->c_sqos;
        gen = pg->next_gen + 1;
        /* Publish client metadata before non-blocking connect() so the server's accept4()
         * (including on the tt-io_uring reaper thread) observes client_pid/gen/S_CONNECTED
         * without ever acquiring guard(n). */
        sl->c_sqos = flags & 0x00100000u ? (flags >> 16 & 3) | (flags & 0x00040000u /* SECURITY_CONTEXT_TRACKING */ ? 0 : SQOS_STATIC) : 2;
        __atomic_store_n(&sl->client_pid, (uint32_t)getpid(), __ATOMIC_RELEASE);
        __atomic_store_n(&sl->gen, gen, __ATOMIC_RELEASE);
        __atomic_store_n(&sl->s_wr, (uint64_t)0, __ATOMIC_RELEASE);
        __atomic_store_n(&sl->c_rd, (uint64_t)0, __ATOMIC_RELEASE);
        __atomic_store_n(&sl->c_wr, (uint64_t)0, __ATOMIC_RELEASE);
        __atomic_store_n(&sl->s_rd, (uint64_t)0, __ATOMIC_RELEASE);
        __atomic_store_n(&sl->state, (uint32_t)S_CONNECTED, __ATOMIC_RELEASE);
        sockaddr_un a;
        s = socket(AF_UNIX, (message ? SOCK_SEQPACKET : SOCK_STREAM) | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (s < 0 || !fill_addr(a, sock_path(n, slot, sl->sock_id)) || connect(s, (sockaddr *)&a, sizeof a)) {
            int cerr = errno;
            if (s >= 0) { close(s); s = -1; }
            sl->c_sqos = prev_sqos;
            __atomic_store_n(&sl->client_pid, (uint32_t)0, __ATOMIC_RELEASE);
            __atomic_store_n(&sl->gen, prev_gen, __ATOMIC_RELEASE);
            __atomic_store_n(&sl->state, (uint32_t)S_LISTENING, __ATOMIC_RELEASE);
            unguard(n);
            ns_release(n);
            n = nullptr;
            if (cerr == EAGAIN && attempt + 1 < 50) { usleep(1000); continue; }
            err = ERROR_PIPE_BUSY_;
            break;
        }
        pg->next_gen = gen;
        bump(n);
        unguard(n);
        break;
    }
    if (err || !n) {
        if (!err) err = ERROR_PIPE_BUSY_;
        if (pipe_dbg_budget()) { int se = errno; TT_TRACE("pipe_open_client('%s' acc=%#x) failed err=%u live=%d slot=%d\n", name, (unsigned)access, (unsigned)err, live, slot); errno = se; }
        tt_object_release(o); if (n) ns_release(n); tt_set_last_error(err); return INVALID_HANDLE_VALUE;
    }
    int fl = fcntl(s, F_GETFL);
    if (fl >= 0 && (fl & O_NONBLOCK)) fcntl(s, F_SETFL, fl & ~O_NONBLOCK);
    pipe_apply_bufsize(s, message, in_size);
    wait_accepted(n, slot, gen, pending);
    o->u.file.fd = s;
    o->u.file.overlapped = (flags & 0x40000000) != 0;
    o->u.file.access = granted;
    tt_pipe *p = new tt_pipe();
    p->n = n; p->slot = slot; p->gen = gen; p->message = message; p->name = name;   /* byte read mode until SetNamedPipeHandleState */
    o->u.file.pipe = p;
    HANDLE h = tt_handle_alloc_access(o, granted | 0x00800000u);
    if (!h) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    if (pipe_dbg_budget()) { int se = errno; TT_TRACE("pipe_open_client('%s' acc=%#x flags=%#x) -> %p (slot=%d)\n", name, (unsigned)access, (unsigned)flags, h, slot); errno = se; }
    tt_set_last_error(0);
    return h;
}
/* WaitNamedPipe: until an instance listens (TRUE), the timeout passes (ERROR_SEM_TIMEOUT) or no
 * instance is left (ERROR_FILE_NOT_FOUND, also at once when there is none). NMPWAIT_USE_DEFAULT_WAIT
 * (0) waits the server's nDefaultTimeOut, NMPWAIT_WAIT_FOREVER for ever. */
static WINAPI BOOL tt_WaitNamedPipeW(const WCHAR *wname, DWORD timeout)
{
    tt::U8 u(wname);
    const char *name = u.c_str() ? strip_prefix(u) : NULL;
    if (!name) {
        if (pipe_dbg_budget()) { int se = errno; TT_TRACE("WaitNamedPipeW('%s' to=%u) bad name -> err=161\n", u.c_str() ? u.c_str() : "", (unsigned)timeout); errno = se; }
        tt_set_last_error(161 /* ERROR_BAD_PATHNAME */); return FALSE;
    }
    ns *n = ns_open_guarded(pipe_base(name), false);
    if (!n) {
        if (pipe_dbg_budget()) { int se = errno; TT_TRACE("WaitNamedPipeW('%s' to=%u) missing -> err=%u\n", name, (unsigned)timeout, (unsigned)ERROR_FILE_NOT_FOUND); errno = se; }
        tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE;
    }
    uint64_t start = tt_monotonic_100ns();
    BOOL ok = FALSE;
    for (bool first = true;; first = false) {
        if (!first) guard(n);   /* (ns_open_guarded took it the first time) */
        uint32_t seq = __atomic_load_n(&n->pg->seq, __ATOMIC_ACQUIRE);
        int live = 0; bool listening = false;
        for (int i = 0, e = slot_end(n); i < e; i++) if (slot_used(n, i)) { live++; if (n->pg->slots[i].state == S_LISTENING) listening = true; }
        if (first && !timeout) timeout = n->pg->timeout ? n->pg->timeout : 50;
        unguard(n);
        if (listening) { ok = TRUE; break; }
        if (!live) { tt_set_last_error(ERROR_FILE_NOT_FOUND); break; }
        uint64_t waited = (tt_monotonic_100ns() - start) / 10000;
        if (timeout != INFINITE && waited >= timeout) { tt_set_last_error(ERROR_SEM_TIMEOUT_); break; }
        uint64_t left = timeout == INFINITE ? 100 : timeout - waited;
        if (left > 100) left = 100;   /* a server that died does not wake anyone: look again */
        struct timespec ts = { (time_t)(left / 1000), (long)(left % 1000) * 1000000 };
        syscall(SYS_futex, &n->pg->seq, FUTEX_WAIT, seq, &ts, NULL, 0);
    }
    ns_release(n);
    if (pipe_dbg_budget()) {
        DWORD se_err = tt_get_last_error();
        int se = errno;
        if (ok) TT_TRACE("WaitNamedPipeW('%s' to=%u) -> TRUE\n", name, (unsigned)timeout);
        else TT_TRACE("WaitNamedPipeW('%s' to=%u) -> FALSE err=%u\n", name, (unsigned)timeout, (unsigned)se_err);
        errno = se;
        tt_set_last_error(se_err);
    }
    return ok;
}
static WINAPI BOOL tt_WaitNamedPipeA(const char *name, DWORD timeout) { tt::A16 w(name); return tt_WaitNamedPipeW(w, timeout); }

/* ================================================================== I/O (file.cpp's ReadFile/WriteFile) */

typedef struct { ULONG_PTR Internal, InternalHigh; union { struct { DWORD Offset, OffsetHigh; }; void *Pointer; }; HANDLE hEvent; } OVERLAPPED_;
typedef struct { DWORD nLength; void *lpSecurityDescriptor; BOOL bInheritHandle; } SECURITY_ATTRIBUTES_;
/* ReadFile/WriteFile on a pipe end. An overlapped handle pends through iocp.cpp; a synchronous one
 * waits (PIPE_NOWAIT: ERROR_NO_DATA at once). A failure before the transfer leaves the OVERLAPPED
 * pending and signals nothing, as Windows does. */
static BOOL pipe_io_on(HANDLE h, tt_object *o, int fd, void *buf, DWORD n, DWORD *done, OVERLAPPED_ *ov, bool write);
BOOL tt_pipe_io(HANDLE h, tt_object *o, void *buf, DWORD n, DWORD *done, void *ovp, bool write)
{
    tt_pipe *p = o->u.file.pipe;
    OVERLAPPED_ *ov = (OVERLAPPED_ *)ovp;
    if (done) *done = 0;
    if (ov) { tt_overlapped_start(ov); __atomic_store_n(&ov->Internal, (ULONG_PTR)ST_PENDING, __ATOMIC_RELEASE); }
    auto fail_trace = [&]() -> BOOL {
        if (__builtin_expect(tt_debug >= 2, 0)) {
            DWORD se_err = tt_get_last_error();
            int se = errno;
            if (se_err != ERROR_IO_PENDING && se_err != ERROR_MORE_DATA && pipe_dbg_budget())
                TT_TRACE("pipe_io(%p '%s' %s n=%u ov=%p) failed err=%u\n", h, p ? p->name.c_str() : "?", write ? "W" : "R", (unsigned)n, ovp, (unsigned)se_err);
            errno = se;
            tt_set_last_error(se_err);
        }
        return FALSE;
    };
    if (o->u.file.access && !(o->u.file.access & (write ? 6u : 1u))) { tt_set_last_error(ERROR_ACCESS_DENIED); return fail_trace(); }
    PipeFdPin pin;
    NTSTATUS st = end_fd_pin(o, p, pin);
    if (st) { tt_set_last_error(status_error(st)); return fail_trace(); }
    BOOL r = pipe_io_on(h, o, pin.fd, buf, n, done, ov, write);
    return r ? TRUE : fail_trace();
}
/* the transfer on an end whose state was checked (fd: its socket) */
static BOOL pipe_io_on(HANDLE h, tt_object *o, int fd, void *buf, DWORD n, DWORD *done, OVERLAPPED_ *ov, bool write)
{
    tt_pipe *p = o->u.file.pipe;
    NTSTATUS st;
    DWORD got = 0;
    if (ov && o->u.file.overlapped && !p->nowait) {
        bool leftover = false;
        if (!write) { tt::ScopedLock l(p->rl); leftover = p->left_size() != 0 && (n == 0 || n <= p->left_size()); }
        if (!leftover) {
            int r = tt_async_io(h, o, ov, buf, n, write, done, nullptr);
            return r == 1;
        }
    }
    bool sio = !o->u.file.overlapped;   /* CancelSynchronousIo reaches a synchronous handle's wait */
    PipePeerSync psync = write ? tt_pipe_peer_sync_begin(o) : PipePeerSync{ nullptr, 0 };
    st = write ? pipe_send(p, fd, buf, n, !p->nowait, &got, sio, o) : pipe_recv(p, fd, buf, n, !p->nowait, &got, sio, o);
    if (st == ST_PENDING) st = write ? 0 : ST_PIPE_EMPTY;   /* PIPE_NOWAIT: nothing to read is ERROR_NO_DATA */
    if (st && st != ST_BUFFER_OVERFLOW) { tt_pipe_peer_sync_end(psync, false); tt_set_last_error(write && st == ST_PIPE_CLOSING ? ERROR_NO_DATA_ : status_error(st)); return FALSE; }
    if (ov) tt_overlapped_complete(o, ov, (DWORD)st, got, !st);
    tt_pipe_transfer_done(o);
    if (write) tt_pipe_peer_sync_end(psync, !st && got > 0);
    if (done) *done = ov && st ? 0 : got;
    /* as iocp.cpp's tt_async_io: a partial message on an overlapped handle bound to a port is ERROR_IO_PENDING */
    if (st) { tt_set_last_error(ov && o->u.file.overlapped && o->port ? ERROR_IO_PENDING : ERROR_MORE_DATA); return FALSE; }
    return TRUE;
}

/* FlushFileBuffers on a pipe end: until the other end has read everything written (what it has not
 * read stays charged to this socket), or has gone */
BOOL tt_pipe_flush(tt_object *o)
{
    tt_pipe *p = o->u.file.pipe;
    PipeFdPin pin;
    NTSTATUS st = end_fd_pin(o, p, pin);
    if (st) { tt_set_last_error(status_error(st)); return FALSE; }
    int fd = pin.fd;
    auto peer_read_all = [&]() -> bool {
        ns_slot *sl = slot_of(p);
        if (!sl) return false;
        uint64_t wr = __atomic_load_n(p->server ? &sl->s_wr : &sl->c_wr, __ATOMIC_ACQUIRE);
        uint64_t rd = __atomic_load_n(p->server ? &sl->c_rd : &sl->s_rd, __ATOMIC_ACQUIRE);
        return rd >= wr;
    };
    tt_sio_on on(o);
    tt::SyncIo sio(true);
    bool had_unread = false;
    int wait_ms = 1;
    for (;;) {
        if (__atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE) != fd ||
            client_dropped(p)) {
            tt_set_last_error(ERROR_PIPE_NOT_CONNECTED_);
            return FALSE;
        }
        int q = 0;
        if (ioctl(fd, SIOCOUTQ, &q) < 0) {
            if (__atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) ||
                __atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE) != fd ||
                client_dropped(p)) {
                tt_set_last_error(ERROR_PIPE_NOT_CONNECTED_);
                return FALSE;
            }
            return TRUE;
        }
        if (q <= 0) {
            if (had_unread && !peer_read_all()) {
                struct pollfd pf0 = { fd, POLLRDHUP, 0 };
                if (poll(&pf0, 1, 0) == 1 && (pf0.revents & (POLLHUP | POLLRDHUP | POLLERR | POLLNVAL))) {
                    tt_set_last_error((__atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) ||
                                       __atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE) != fd ||
                                       client_dropped(p))
                                      ? ERROR_PIPE_NOT_CONNECTED_ : ERROR_BROKEN_PIPE_);
                    return FALSE;
                }
            }
            return TRUE;
        }
        had_unread = true;
        struct pollfd pf = { fd, POLLRDHUP, 0 };
        int pr = pipe_sio_poll(sio, !o->u.file.overlapped && p->alertable, &pf, wait_ms);
        if (pr < 0) {
            if (errno == ECANCELED) { tt_set_last_error(995 /* ERROR_OPERATION_ABORTED */); return FALSE; }
            if (errno == EINTR) continue;
        }
        if (pr == 1 && (pf.revents & (POLLHUP | POLLRDHUP | POLLERR | POLLNVAL))) {
            bool local_gone = __atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) ||
                              __atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE) != fd ||
                              client_dropped(p);
            if (!local_gone && peer_read_all()) return TRUE;
            tt_set_last_error(local_gone ? ERROR_PIPE_NOT_CONNECTED_ : ERROR_BROKEN_PIPE_);
            return FALSE;
        }
        if (wait_ms < 16) wait_ms *= 2;
    }
}

/* ================================================================== state and queries */

static WINAPI BOOL tt_SetNamedPipeHandleState(HANDLE h, DWORD *mode, DWORD *max_coll, DWORD *timeout)
{
    /* Windows validates the mode before it looks at the handle, and with nothing to set it does no call at all */
    if (mode && (*mode & ~3u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!mode && !max_coll && !timeout) return TRUE;
    tt::Ref ref = tt::handle(h, TT_OBJ_FILE);
    if (!ref) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_pipe *p = ref->u.file.pipe;
    if (p && p->dir) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (max_coll || timeout) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* client ends of remote pipes only */
    if (mode) {
        /* anonymous pipes accept the call; a file or another device fails it as a query for pipe information (bug:
         * TRUE for a disk file, so libuv took a file for a pipe: pipe_connect_to_file) */
        if (!p) { if (!anon_pipe(ref.get())) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; } return TRUE; }
        if ((*mode & 2) && !p->message) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* message reads need a message pipe */
        p->read_mode = *mode & 2;
        p->nowait = *mode & 1;
    }
    return TRUE;
}
static pthread_mutex_t g_anon_sz_lock = PTHREAD_MUTEX_INITIALIZER;
static std::map<tt_object *, DWORD> g_anon_sz;
static uint32_t g_anon_sz_count = 0;
void tt_pipe_set_anon_size(tt_object *o, DWORD sz)
{
    if (!o) return;
    tt::ScopedLock lk(g_anon_sz_lock);
    auto r = g_anon_sz.emplace(o, sz);
    if (r.second) __atomic_add_fetch(&g_anon_sz_count, 1, __ATOMIC_RELEASE);
    else r.first->second = sz;
}
void tt_pipe_anon_object_destroyed(tt_object *o)
{
    if (!o || !__atomic_load_n(&g_anon_sz_count, __ATOMIC_ACQUIRE)) return;
    tt::ScopedLock lk(g_anon_sz_lock);
    if (g_anon_sz.erase(o)) __atomic_sub_fetch(&g_anon_sz_count, 1, __ATOMIC_RELEASE);
}
static DWORD anon_pipe_size(tt_object *o)
{
    if (!o || !__atomic_load_n(&g_anon_sz_count, __ATOMIC_ACQUIRE)) return 4096;
    tt::ScopedLock lk(g_anon_sz_lock);
    auto it = g_anon_sz.find(o);
    return it != g_anon_sz.end() ? it->second : 4096;
}
static WINAPI BOOL tt_GetNamedPipeInfo(HANDLE h, DWORD *flags, DWORD *out_size, DWORD *in_size, DWORD *max_inst)
{
    tt::Ref ref = tt::handle(h, TT_OBJ_FILE);
    if (!ref) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_pipe *p = ref->u.file.pipe;
    if (p && p->dir) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* Not a named pipe: an anonymous one (CreatePipe: a Linux pipe; Windows makes its read end the server end of
     * a byte pipe of one instance) answers, anything else fails as the file system fails a query for pipe
     * information it has no answer to (STATUS_INVALID_PARAMETER, the FAT/NTFS default for an unknown
     * FILE_INFORMATION_CLASS): ERROR_INVALID_PARAMETER, outputs untouched. Programs use this to tell pipes
     * from files and consoles (bug: TRUE with made-up values for a disk file). */
    bool anon_read = false;
    if (!p) {
        if (!anon_pipe(ref.get())) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        anon_read = (fcntl(ref->u.file.fd, F_GETFL) & O_ACCMODE) == O_RDONLY;
    }
    ns_slot *s = p ? slot_of(p) : NULL;
    DWORD def_sz = p ? 4096u : anon_pipe_size(ref.get());
    if (flags) *flags = ((p && p->server) || anon_read ? 1 /* PIPE_SERVER_END */ : 0) | (p && p->message ? 4 /* PIPE_TYPE_MESSAGE */ : 0);
    if (out_size) *out_size = s ? s->out_size : def_sz;
    if (in_size) *in_size = s ? s->in_size : def_sz;
    if (max_inst) *max_inst = p && p->n ? p->n->pg->max_inst : 1;
    return TRUE;
}
static BOOL handle_state(HANDLE h, DWORD *state, DWORD *cur, DWORD *max_coll, DWORD *timeout, bool want_user, std::string *user)
{
    if (!state && !cur && !max_coll && !timeout && !want_user) return TRUE;   /* Win11: all-NULL outputs perform no query */
    tt::Ref ref = tt::handle(h, TT_OBJ_FILE);
    if (!ref) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_pipe *p = ref->u.file.pipe;
    if (p && p->dir) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!p && !anon_pipe(ref.get())) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* the collection count and timeout exist only for the client end of a remote pipe; the user
     * name only for a server end */
    if (max_coll || timeout || (want_user && !(p && p->server))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (state) *state = p ? (p->read_mode | (p->nowait ? 1 : 0)) : 0;
    if (cur) {
        *cur = 1;
        if (p && p->n) { guard(p->n); *cur = (DWORD)live_count(p->n); unguard(p->n); }
    }
    if (want_user) *user = tt_user_name();   /* the client is this user */
    return TRUE;
}
static WINAPI BOOL tt_GetNamedPipeHandleStateW(HANDLE h, DWORD *state, DWORD *cur, DWORD *max_coll, DWORD *timeout, WCHAR *user, DWORD user_len)
{
    std::string u;
    if (!handle_state(h, state, cur, max_coll, timeout, user != NULL, &u)) return FALSE;
    if (user) {
        tt::U16 w(u.c_str());
        size_t l = tt_wcslen(w);
        if (l >= user_len) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        memcpy(user, w.c_str(), (l + 1) * 2);
    }
    return TRUE;
}
static WINAPI BOOL tt_GetNamedPipeHandleStateA(HANDLE h, DWORD *state, DWORD *cur, DWORD *max_coll, DWORD *timeout, char *user, DWORD user_len)
{
    std::string u;
    if (!handle_state(h, state, cur, max_coll, timeout, user != NULL, &u)) return FALSE;
    if (user) {   /* the ANSI code page (bug: the UTF-8 name) */
        tt::UA a(u.c_str());
        size_t n = strlen(a.c_str());
        if (n >= user_len) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        memcpy(user, a.c_str(), n + 1);
    }
    return TRUE;
}
/* the process ids: the server end knows its client while connected (ERROR_NOT_FOUND otherwise),
 * a dropped client end knows nothing (ERROR_PIPE_NOT_CONNECTED) */
static BOOL pipe_pid(HANDLE h, ULONG *pid, bool want_client)
{
    tt::Ref ref; tt_pipe *p = pipe_of(h, ref);
    /* no buffer: ERROR_INSUFFICIENT_BUFFER (the attribute query's STATUS_BUFFER_TOO_SMALL, Win11) */
    if (!p || !pid) { tt_set_last_error(!p ? not_pipe_error(ref) : ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    ns_slot *s = slot_of(p);
    if (p->server) {
        if (!want_client) { *pid = s ? __atomic_load_n(&s->server_pid, __ATOMIC_ACQUIRE) : (ULONG)getpid(); return TRUE; }
        if (!s || __atomic_load_n(&s->state, __ATOMIC_ACQUIRE) != S_CONNECTED) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
        *pid = __atomic_load_n(&s->client_pid, __ATOMIC_ACQUIRE);
        return TRUE;
    }
    if (client_dropped(p) || ref->u.file.fd < 0) { tt_set_last_error(ERROR_PIPE_NOT_CONNECTED_); return FALSE; }
    if (want_client) { *pid = (ULONG)getpid(); return TRUE; }
    *pid = s ? __atomic_load_n(&s->server_pid, __ATOMIC_ACQUIRE) : 0;
    if (!*pid) {   /* an inherited end without the namespace: the peer of the socket */
        struct ucred cr = {}; socklen_t l = sizeof cr;
        if (!getsockopt(ref->u.file.fd, SOL_SOCKET, SO_PEERCRED, &cr, &l)) *pid = (ULONG)cr.pid;
    }
    return TRUE;
}
static WINAPI BOOL tt_GetNamedPipeClientProcessId(HANDLE h, ULONG *pid) { return pipe_pid(h, pid, true); }
static WINAPI BOOL tt_GetNamedPipeServerProcessId(HANDLE h, ULONG *pid) { return pipe_pid(h, pid, false); }
static WINAPI BOOL tt_GetNamedPipeClientSessionId(HANDLE h, ULONG *id)
{
    ULONG pid;
    if (!pipe_pid(h, &pid, true)) return FALSE;
    if (!id) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *id = tt_process_session(pid);
    return TRUE;
}
/* no buffer: the server function fails with ERROR_INSUFFICIENT_BUFFER, the client function faults (both as Windows) */
static WINAPI BOOL tt_GetNamedPipeServerSessionId(HANDLE h, ULONG *id)
{
    ULONG pid;
    if (!pipe_pid(h, &pid, false)) return FALSE;
    if (!id) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    *id = tt_process_session(pid);
    return TRUE;
}
static WINAPI BOOL tt_GetNamedPipeClientComputerNameW(HANDLE h, WCHAR *name, ULONG size)
{
    tt::Ref ref; tt_pipe *p = pipe_of(h, ref);
    if (!p) { tt_set_last_error(not_pipe_error(ref)); return FALSE; }
    if (size < sizeof(WCHAR)) { tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */); return FALSE; }
    if (p->server && slot_state(p) != S_CONNECTED) { tt_set_last_error(ERROR_PIPE_NOT_CONNECTED_); return FALSE; }
    tt_set_last_error(229 /* ERROR_PIPE_LOCAL */);   /* a local client has no computer name */
    (void)name;
    return FALSE;
}
static WINAPI BOOL tt_GetNamedPipeClientComputerNameA(HANDLE h, char *name, ULONG size)
{
    tt::Ref ref; tt_pipe *p = pipe_of(h, ref);
    if (!p) { tt_set_last_error(not_pipe_error(ref)); return FALSE; }
    if (size == 0) { tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */); return FALSE; }
    if (p->server && slot_state(p) != S_CONNECTED) { tt_set_last_error(ERROR_PIPE_NOT_CONNECTED_); return FALSE; }
    tt_set_last_error(229 /* ERROR_PIPE_LOCAL */);
    (void)name;
    return FALSE;
}

/* PeekNamedPipe: bytes in the pipe (all messages), what fits of the first message (message pipes)
 * or of everything (byte pipes), and the bytes left of that message (byte pipes: 0 minus what was
 * read, as Windows reports it). A closed writer with nothing left is ERROR_BROKEN_PIPE. */
/* caller buffers are written fault-safe (under p->rl a fault would leave the lock held): a bad one is ERROR_NOACCESS */
static BOOL peek_out(bool buf_fault, DWORD *read, DWORD got, DWORD *avail, DWORD av, DWORD *left, DWORD lf)
{
    if (buf_fault || (read && !tt_poke_copy(read, &got, sizeof got)) || (avail && !tt_poke_copy(avail, &av, sizeof av)) ||
        (left && !tt_poke_copy(left, &lf, sizeof lf))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}
static BOOL peek_pipe(tt_object *o, tt_pipe *p, void *buf, DWORD n, DWORD *read, DWORD *avail, DWORD *left)
{
    if (p->server && slot_state(p) != S_CONNECTED && __atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE) < 0) { tt_set_last_error(ERROR_BAD_PIPE_); return FALSE; }
    if (p->server && slot_state(p) == S_DISCONNECTED) { tt_set_last_error(ERROR_BAD_PIPE_); return FALSE; }
    PipeFdPin pin;
    NTSTATUS st = end_fd_pin(o, p, pin);
    if (st) { tt_set_last_error(p->server ? ERROR_BAD_PIPE_ : status_error(st)); return FALSE; }
    int fd = pin.fd;
    tt::ScopedLock l(p->rl);
    int q = 0;
    if (ioctl(fd, FIONREAD, &q) < 0) q = 0;
    DWORD lft = (DWORD)p->left_size(), total = lft + (DWORD)q, msg = 0, got = 0;
    bool bad = false;
    if (!total && !p->msg_rem) {
        struct pollfd pf = { fd, POLLIN | POLLRDHUP, 0 };
        if (poll(&pf, 1, 0) == 1 && (pf.revents & (POLLHUP | POLLRDHUP)) && (ioctl(fd, FIONREAD, &q) < 0 || !(total = (DWORD)q))) {   /* eof_recheck */
            NTSTATUS e = eof_status(p);
            tt_set_last_error(status_error(e));
            return FALSE;
        }
    }
    if (p->message) {
        if (lft || p->msg_rem) msg = lft + p->msg_rem;
        else if (q) {
            uint32_t hdr = 0;
            ssize_t sz = recv(fd, &hdr, sizeof hdr, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT);
            if (sz >= (ssize_t)sizeof hdr) {
                DWORD pkt_pay = (DWORD)((size_t)sz - sizeof hdr);
                msg = hdr < pkt_pay ? pkt_pay : hdr;
            }
        }
        total = msg_avail_bytes(p, q, msg);
        DWORD want = buf ? (n < msg ? n : msg) : 0;
        if (want && lft) {
            DWORD k = want < lft ? want : lft;
            if (tt_poke_copy(buf, p->left.data() + p->loff, k)) got = k; else bad = true;
        } else if (want && p->msg_rem) {
            ssize_t r = recv(fd, buf, want, MSG_PEEK | MSG_DONTWAIT);
            got = r > 0 ? (DWORD)r : 0;
            if (r < 0 && errno == EFAULT) bad = true;
        } else if (want) {
            uint32_t dhdr = 0;
            struct iovec iov[2] = { { &dhdr, sizeof dhdr }, { buf, want } };
            struct msghdr mh = {};
            mh.msg_iov = iov;
            mh.msg_iovlen = 2;
            ssize_t r = recvmsg(fd, &mh, MSG_PEEK | MSG_DONTWAIT);
            got = r > (ssize_t)sizeof dhdr ? (DWORD)((size_t)r - sizeof dhdr) : 0u;
            if (r < 0 && errno == EFAULT) bad = true;
        }
    } else if (buf && n && q) {
        ssize_t r = recv(fd, buf, n, MSG_PEEK | MSG_DONTWAIT);
        got = r > 0 ? (DWORD)r : 0;
        if (r < 0 && errno == EFAULT) bad = true;
    }
    return peek_out(bad, read, got, avail, total, left, msg - got);
}
/* an anonymous pipe or another fd: bytes available, peeked without consuming (tee) */
static BOOL peek_fd(tt_object *o, void *buf, DWORD n, DWORD *read, DWORD *avail, DWORD *left)
{
    int fd = o->u.file.fd, a = 0;
    if (fd < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    struct stat st;
    if (fstat(fd, &st) < 0 || (!S_ISFIFO(st.st_mode) && !S_ISSOCK(st.st_mode))) {
        tt_set_last_error(1 /* ERROR_INVALID_FUNCTION */);
        return FALSE;
    }
    if (ioctl(fd, FIONREAD, &a) < 0) a = 0;
    if (!a) {
        struct pollfd pf = { fd, POLLIN, 0 };
        if (poll(&pf, 1, 0) == 1 && (pf.revents & POLLHUP) && (ioctl(fd, FIONREAD, &a) < 0 || !a)) {   /* eof_recheck */
            tt_set_last_error(ERROR_BROKEN_PIPE_);
            return FALSE;
        }
    }
    DWORD got = 0;
    bool bad = false;
    if (buf && n && a && S_ISFIFO(st.st_mode)) {
        int t[2];
        if (!pipe2(t, O_CLOEXEC | O_NONBLOCK)) {
            DWORD want = n < (DWORD)a ? n : (DWORD)a;
            fcntl(t[1], F_SETPIPE_SZ, (int)(want < (1u << 20) ? want : (1u << 20)));   /* best effort: room for all of it */
            ssize_t c = tee(fd, t[1], want, SPLICE_F_NONBLOCK);
            if (c > 0) { ssize_t k = ::read(t[0], buf, (size_t)c); got = k > 0 ? (DWORD)k : 0; if (k < 0 && errno == EFAULT) bad = true; }
            close(t[0]); close(t[1]);
        }
    }
    return peek_out(bad, read, got, avail, (DWORD)a, left, 0);
}
static WINAPI BOOL tt_PeekNamedPipe(HANDLE h, void *buf, DWORD n, DWORD *read, DWORD *avail, DWORD *left)
{
    tt::Ref ref = tt::handle(h, TT_OBJ_FILE);
    if (!ref) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    DWORD hacc = tt_handle_access(h);
    if ((ref->u.file.access && !(ref->u.file.access & 0x0001u /* FILE_READ_DATA */)) ||
        (hacc && !(hacc & 0x0001u /* FILE_READ_DATA */))) {
        tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE;
    }
    if (ref->u.file.pipe) return peek_pipe(ref.get(), ref->u.file.pipe, buf, n, read, avail, left);
    return peek_fd(ref.get(), buf, n, read, avail, left);
}
/* TransactNamedPipe: write a message and read the answer, on an end in message read mode
 * (ERROR_BAD_PIPE otherwise); unread data in the pipe is ERROR_PIPE_BUSY. An overlapped handle
 * pends on the read. */
typedef BOOL (WINAPI *rw_t)(HANDLE, void *, DWORD, DWORD *, void *);
static WINAPI BOOL tt_TransactNamedPipe(HANDLE h, void *in, DWORD in_len, void *out, DWORD out_len, DWORD *read, void *ov)
{
    tt::Ref ref; tt_pipe *p = pipe_of(h, ref);
    auto fail_trace = [&]() -> BOOL {
        if (__builtin_expect(tt_debug >= 2, 0)) {
            DWORD se_err = tt_get_last_error();
            int se = errno;
            if (se_err != ERROR_IO_PENDING && se_err != ERROR_MORE_DATA && pipe_dbg_budget())
                TT_TRACE("TransactNamedPipe(%p '%s' in=%u out=%u ov=%p) failed err=%u\n", h, p ? p->name.c_str() : "?", (unsigned)in_len, (unsigned)out_len, ov, (unsigned)se_err);
            errno = se;
            tt_set_last_error(se_err);
        }
        return FALSE;
    };
    if (!p) { tt_set_last_error(not_pipe_error(ref)); return fail_trace(); }
    if (ref->u.file.overlapped && !ov) { tt_set_last_error(ERROR_INVALID_PARAMETER); return fail_trace(); }
    /* FSCTL_PIPE_TRANSCEIVE wants FILE_READ_DATA and FILE_WRITE_DATA, before anything is written (bug: a handle without
     * the read right sent the question, then failed); the I/O manager checks that before the pipe looks at its read mode
     * (bug: ERROR_BAD_PIPE for a write-only end in byte read mode) */
    if (ref->u.file.access && (ref->u.file.access & 3u) != 3u) { tt_set_last_error(ERROR_ACCESS_DENIED); return fail_trace(); }
    /* What the pipe refuses (not connected, then byte read mode, then unread data) an overlapped call learns from its
     * completion: Win11 returns FALSE/ERROR_IO_PENDING and completes the OVERLAPPED with the error (event, port packet) */
    OVERLAPPED_ *o = (OVERLAPPED_ *)ov;
    auto refuse = [&](NTSTATUS rst) -> BOOL {
        if (!o || !ref->u.file.overlapped) { tt_set_last_error(status_error(rst)); return fail_trace(); }
        tt_overlapped_start(o);
        tt_overlapped_complete(ref.get(), o, (DWORD)rst, 0, false);
        tt_set_last_error(ERROR_IO_PENDING);
        return FALSE;
    };
    PipeFdPin pin;
    NTSTATUS st = end_fd_pin(ref.get(), p, pin);
    if (st) return refuse(st);
    if (!p->message || !p->read_mode) return refuse((NTSTATUS)0xC00000AD /* STATUS_INVALID_PIPE_STATE */);
    int fd = pin.fd;
    bool busy = false;
    {
        tt::ScopedLock l(p->rl);
        int q = 0;
        if (p->left_size() || p->msg_rem || (ioctl(fd, FIONREAD, &q) == 0 && q > 0)) {
            struct pollfd pf = { fd, POLLRDHUP, 0 };
            bool hup = poll(&pf, 1, 0) == 1 && (pf.revents & (POLLRDHUP | POLLHUP));
            busy = !hup || p->left_size() || p->msg_rem || q;
        }
    }
    if (busy) return refuse((NTSTATUS)0xC00000AE /* STATUS_PIPE_BUSY */);   /* completes outside the read lock */
    DWORD w = 0;
    st = pipe_send(p, fd, in, in_len, true, &w, !ref->u.file.overlapped, ref.get());
    if (st) return refuse(st);
    if (read) *read = 0;
    /* the read is part of the transaction, pending from the write on (Windows' FSCTL_PIPE_TRANSCEIVE): the answer is
     * ours even when the server has already disconnected again (bug: the read checked the end anew and failed with
     * ERROR_PIPE_NOT_CONNECTED, so crashpad's registration failed) */
    if (o) { tt_overlapped_start(o); __atomic_store_n(&o->Internal, (ULONG_PTR)ST_PENDING, __ATOMIC_RELEASE); }
    BOOL r = pipe_io_on(h, ref.get(), fd, out, out_len, read, o, false);
    return r ? TRUE : fail_trace();
}
static WINAPI BOOL tt_CallNamedPipeW(const WCHAR *name, void *in, DWORD in_len, void *out, DWORD out_len, DWORD *read, DWORD timeout)
{
    typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static cf_t cf = (cf_t)tt_builtin_lookup("kernel32", "CreateFileW");
    static ch_t ch = (ch_t)tt_builtin_lookup("kernel32", "CloseHandle");
    uint64_t start = tt_monotonic_100ns();
    DWORD limit = timeout;
    bool limit_resolved = (timeout != 0);
    HANDLE h = cf(name, 0xC0000000, 0, NULL, 3 /* OPEN_EXISTING */, 0, NULL);
    while (h == INVALID_HANDLE_VALUE) {   /* every instance busy: wait & retry until deadline */
        if (tt_get_last_error() != ERROR_PIPE_BUSY_) return FALSE;
        if (timeout == 1 /* NMPWAIT_NOWAIT */) { tt_set_last_error(ERROR_PIPE_BUSY_); return FALSE; }
        DWORD rem = INFINITE;
        if (timeout != INFINITE) {
            if (!limit_resolved) {
                limit = 50;
                tt::U8 u(name);
                const char *pn = u.c_str() ? strip_prefix(u) : NULL;
                if (ns *n = pn ? ns_open_guarded(pipe_base(pn), false) : NULL) {
                    if (n->pg->timeout) limit = n->pg->timeout;
                    unguard(n);
                    ns_release(n);
                }
                limit_resolved = true;
            }
            uint64_t waited = (tt_monotonic_100ns() - start) / 10000;
            if (waited >= limit) { tt_set_last_error(ERROR_PIPE_BUSY_); return FALSE; }
            rem = (DWORD)(limit - waited);
            if (!rem) rem = 1;
        }
        if (!tt_WaitNamedPipeW(name, rem)) {
            if (tt_get_last_error() == ERROR_SEM_TIMEOUT_) tt_set_last_error(ERROR_PIPE_BUSY_);
            return FALSE;
        }
        h = cf(name, 0xC0000000, 0, NULL, 3, 0, NULL);
    }
    DWORD mode = 0x2;
    BOOL ok = tt_SetNamedPipeHandleState(h, &mode, NULL, NULL) && tt_TransactNamedPipe(h, in, in_len, out, out_len, read, NULL);
    DWORD e = tt_get_last_error();
    ch(h);
    tt_set_last_error(e);
    return ok;
}
static WINAPI BOOL tt_CallNamedPipeA(const char *name, void *in, DWORD in_len, void *out, DWORD out_len, DWORD *read, DWORD timeout)
{
    tt::A16 w(name);
    return tt_CallNamedPipeW(w, in, in_len, out, out_len, read, timeout);
}

/* ================================================================== inheritance, information */

/* CreateProcess inheritance and DuplicateHandle into other processes: a waiting server instance
 * travels as its hold on the slot (flags 4: the namespace descriptor whose lock keeps the instance
 * alive, so the instance survives the parent closing its copy at once, as crashpad's does); the
 * receiver listens on a socket of its own and points the slot at it. A connected end travels as its
 * socket. Flags 8: message pipe, 32: server end. The path is
 * "<namespace base>\n<slot>\n<connection>\n<read mode>\n<pipe name>". */
/* the client's impersonation level for ImpersonateNamedPipeClient, or -1: a client with static tracking gave its
 * context at open, a dynamic one (the default) with its data, so until the server read some there is none (Windows) */
int tt_pipe_client_imp_level(tt_object *o)
{
    tt_pipe *p = o && o->type == TT_OBJ_FILE ? o->u.file.pipe : nullptr;
    if (!p || !p->server) return -1;
    ns_slot *sl = slot_of(p);
    if (!sl || __atomic_load_n(&sl->state, __ATOMIC_ACQUIRE) != S_CONNECTED) return -1;
    uint64_t g = __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE);
    uint32_t q = __atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE);
    if (g == 0) return -1;
    if (!(q & SQOS_STATIC) && __atomic_load_n(&p->read_gen, __ATOMIC_ACQUIRE) != g &&
        __atomic_load_n(&sl->s_rd, __ATOMIC_ACQUIRE) == 0) return -1;
    return (int)(q & 3);
}

/* spawn.cpp: the end goes to another process (inherited, duplicated, a child's standard handle): its last handle here
 * leaves the connection to the other holders */
void tt_pipe_shared(tt_object *o)
{
    if (tt_pipe *p = o->u.file.pipe) __atomic_store_n(&p->shared, true, __ATOMIC_RELEASE);
}
bool tt_pipe_inherit_info(tt_object *o, int *fd, std::string *path, uint32_t *flags)
{
    tt_pipe *p = o->u.file.pipe;
    if (!p || p->dir) return false;
    *flags = 16 | (p->message ? 8 : 0) | (p->server ? 32 : 0);
    tt_pipe_shared(o);
    if (p->server && o->u.file.fd < 0) server_fd(o, p);   /* accept an already-connected client before passing to child (Go TestStdinOverlappedPipe) */
    if (p->server && o->u.file.fd < 0) { *fd = p->inst_fd; *flags |= 4; }
    else *fd = o->u.file.fd;
    *path = (p->n ? p->n->base : std::string()) + "\n" + std::to_string(p->slot) + "\n" + std::to_string(p->gen) + "\n" +
            std::to_string(p->read_mode) + "\n" + p->name;
    return *fd >= 0;
}
tt_object *tt_pipe_inherited(int fd, const char *packed, uint32_t flags, bool overlapped)
{
    std::string s = packed ? packed : "", f[5];
    for (int i = 0; i < 4; i++) { size_t nl = s.find('\n'); f[i] = s.substr(0, nl); s = nl == std::string::npos ? "" : s.substr(nl + 1); }
    f[4] = s;
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    if (!o) return NULL;   /* (tt_object_import closes fd) */
    o->u.file.overlapped = overlapped;
    tt_pipe *p = new tt_pipe();
    p->message = flags & 8; p->server = flags & 32; p->name = f[4];
    p->shared = true;   /* (the sender holds it too) */
    p->slot = f[1].empty() ? -1 : atoi(f[1].c_str());
    p->gen = strtoull(f[2].c_str(), NULL, 10);
    p->read_mode = (DWORD)atoi(f[3].c_str()) & (p->message ? 2 : 0);
    if (!f[0].empty() && p->slot >= 0 && p->slot < NSLOTS) p->n = ns_open(f[0], false);
    if (!p->n) p->slot = -1;
    if (flags & 4) {   /* a waiting instance: its hold on the slot came along; listen here now */
        p->inst_fd = fd; o->u.file.fd = -1;
        if (p->n) {
            guard(p->n);
            uint32_t id = (uint32_t)getpid();
            std::string sp = sock_path(p->n, p->slot, id);
            unlink(sp.c_str());
            int ls = socket(AF_UNIX, (p->message ? SOCK_SEQPACKET : SOCK_STREAM) | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
            sockaddr_un a;
            if (ls >= 0 && fill_addr(a, sp) && !bind(ls, (sockaddr *)&a, sizeof a) && !listen(ls, SOMAXCONN)) {
                p->listen_fd = ls; p->sock_id = id;
                p->n->pg->slots[p->slot].sock_id = id;
                __atomic_store_n(&p->n->pg->slots[p->slot].server_pid, id, __ATOMIC_RELEASE);
                bump(p->n);
            } else if (ls >= 0) close(ls);
            unguard(p->n);
        }
    } else {
        o->u.file.fd = fd;
        if (p->server && p->n) {   /* a connected server end: hold the instance too */
            p->inst_fd = open((p->n->base + ".ns").c_str(), O_RDWR | O_CLOEXEC);
            if (p->inst_fd >= 0) lk(p->inst_fd, F_OFD_SETLK, F_RDLCK, 1 + p->slot);
        }
    }
    o->u.file.pipe = p;
    return o;
}

/* GetFileInformationByHandleEx on a pipe end (a waiting server instance has no fd):
 * FileBasicInfo (0), FileStandardInfo (1), FileNameInfo (2, "\<pipe name>" as NPFS reports it) */
bool tt_pipe_file_info(tt_object *o, int cls, void *buf, DWORD size, BOOL *ok)
{
    tt_pipe *p = o->u.file.pipe;
    if (!p) return false;
    *ok = TRUE;
    uint8_t *b = (uint8_t *)buf;
    ns_slot *s = slot_of(p);
    if (cls == 0 && size >= 40) { memset(b, 0, 40); tt_wr32_le(b + 32, p->dir ? 0x10u /* FILE_ATTRIBUTE_DIRECTORY */ : 0x80u /* FILE_ATTRIBUTE_NORMAL */); }
    else if (cls == 1 && size >= 24) { memset(b, 0, 24); tt_wr64_le(b, p->dir ? 0ull : (uint64_t)(s ? s->in_size : 4096)); tt_wr32_le(b + 16, 1u); b[21] = p->dir ? 1 : 0; }
    else if (cls == 2 && size >= 4) {
        std::string n = "\\" + p->name;
        WCHAR *w = tt_u2w(n.c_str(), -1); DWORD l = (DWORD)tt_wcslen(w) * 2;
        tt_wr32_le(b, l);
        if (size < 4 + l) { *ok = FALSE; tt_set_last_error(ERROR_MORE_DATA); }
        else memcpy(b + 4, w, l);
        free(w);
    } else if (cls == 16) { *ok = FALSE; tt_set_last_error(ERROR_NOT_SUPPORTED); }
    else if (cls == 17 && size >= 4) { tt_wr32_le(b, 0u); }
    else { *ok = FALSE; tt_set_last_error(ERROR_INVALID_PARAMETER); }
    return true;
}

bool tt_pipe_is_dir(const tt_object *o)
{
    return o && o->type == TT_OBJ_FILE && o->u.file.pipe && o->u.file.pipe->dir;
}
std::string tt_pipe_get_name(const tt_object *o)
{
    return (o && o->type == TT_OBJ_FILE && o->u.file.pipe) ? o->u.file.pipe->name : std::string();
}
void tt_pipe_enum(void (*cb)(const char *name, uint32_t cur_inst, uint32_t max_inst, void *ctx), void *ctx)
{
    if (!cb) return;
    struct ent { std::string name; uint32_t cur_inst, max_inst; };
    std::vector<ent> found;
    std::string dir = pipe_dir();
    DIR *d = opendir(dir.c_str());
    if (!d) return;
    for (struct dirent *de; (de = readdir(d));) {
        size_t nl = strlen(de->d_name);
        if (nl < 4 || strcmp(de->d_name + nl - 3, ".ns") != 0) continue;
        std::string p = dir + "/" + de->d_name;
        int fd = open(p.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) continue;
        char nm[sizeof(((ns_page *)0)->name)] = {};
        uint32_t live = 0, max_inst = 0;
        tt_nosuspend_enter();
        if (lk(fd, F_OFD_SETLKW, F_RDLCK, 0)) {   /* do NOT hold ns_lock: avoids lock inversion with guard(n) */
            struct stat st;
            if (!fstat(fd, &st) && (size_t)st.st_size >= sizeof(ns_page)) {
                void *m = mmap(NULL, sizeof(ns_page), PROT_READ, MAP_SHARED, fd, 0);
                if (m != MAP_FAILED) {
                    const ns_page *pg = (const ns_page *)m;
                    if (pg->magic == NS_MAGIC && pg->name[0] != '\0' && strncmp(pg->name, "<unnamed>\\", 10) != 0) {
                        memcpy(nm, pg->name, sizeof nm);
                        nm[sizeof nm - 1] = '\0';
                        max_inst = pg->max_inst;
                        uint32_t end = pg->nslots < (uint32_t)NSLOTS ? pg->nslots : (uint32_t)NSLOTS;
                        for (uint32_t i = 0; i < end; i++) {
                            if (pg->slots[i].state == S_FREE) continue;
                            struct flock f = {};
                            f.l_type = F_WRLCK; f.l_whence = SEEK_SET; f.l_start = 1 + (off_t)i; f.l_len = 1;
                            if (!fcntl(fd, F_OFD_GETLK, &f) && f.l_type != F_UNLCK) live++;
                        }
                    }
                    munmap(m, sizeof(ns_page));
                }
            }
            lk(fd, F_OFD_SETLK, F_UNLCK, 0);
        }
        close(fd);
        tt_nosuspend_leave();
        if (live > 0 && nm[0]) found.push_back({ nm, live, max_inst });
    }
    closedir(d);
    for (const ent &e : found) cb(e.name.c_str(), e.cur_inst, e.max_inst, ctx);
}

/* ================================================================== the NT layer (ntdll.cpp) */

/* \Device\NamedPipe\ opened as a directory: the root of relative pipe names, FSCTL_PIPE_WAIT, enumeration */
HANDLE tt_pipe_nt_dir(DWORD access, bool overlapped, bool inherit)
{
    return pipe_open_dir(access, overlapped, inherit);
}
/* the pipe name a relative NT name stands for: under the pipe directory, or "" under a server end
 * (its own instance: how unnamed pipes get their client); false: not a pipe root */
bool tt_pipe_nt_root(HANDLE root, const char *rel, std::string *name, bool *is_dir)
{
    tt::Ref ref; tt_pipe *p = pipe_of(root, ref);
    if (!p) return false;
    *is_dir = p->dir;
    if (p->dir) { *name = rel; return true; }
    if (*rel) return false;
    *name = p->name;
    return true;
}
/* NtCreateNamedPipeFile: an instance of "name" ("" makes an unnamed pipe); share and options give
 * the direction and overlapped mode, the disposition FILE_CREATE is FILE_FLAG_FIRST_PIPE_INSTANCE */
NTSTATUS tt_pipe_nt_create(HANDLE *out, DWORD access, ULONG share, const char *name, ULONG disp, ULONG opts, ULONG type, ULONG rmode,
                           ULONG cmode, ULONG max_inst, ULONG in_quota, ULONG out_quota, const LONGLONG *timeout, bool inherit)
{
    static uint32_t unnamed;
    std::string n = name;
    if (n.empty()) {   /* an unnamed pipe: a name nobody else can guess */
        char b[96]; uint64_t r = tt_monotonic_100ns();
        snprintf(b, sizeof b, "<unnamed>\\%u.%u.%llx", (unsigned)getpid(), __atomic_add_fetch(&unnamed, 1, __ATOMIC_RELAXED), (unsigned long long)r);
        n = b;
    }
    /* what the client may do with it says which way it goes: FILE_SHARE_WRITE inbound, FILE_SHARE_READ outbound */
    DWORD open_mode = ((share & 2) ? 1u : 0u) | ((share & 1) ? 2u : 0u);
    if (!open_mode) return ST_INVALID_PARAMETER;
    if (!(opts & 0x30 /* FILE_SYNCHRONOUS_IO_* */)) open_mode |= 0x40000000;   /* FILE_FLAG_OVERLAPPED */
    if (disp == 2 /* FILE_CREATE */) open_mode |= 0x00080000;
    else if (disp != 3 /* FILE_OPEN_IF */ && disp != 1 /* FILE_OPEN */) return ST_INVALID_PARAMETER;
    if (type > 1 || rmode > 1 || cmode > 1) return ST_INVALID_PARAMETER;
    DWORD mode = type << 2 | rmode << 1 | cmode;
    DWORD ms = 0;
    if (timeout && *timeout < 0) ms = (DWORD)(-*timeout / 10000);
    std::string full = "\\\\.\\pipe\\" + n;
    tt::U16 w(full.c_str());
    SECURITY_ATTRIBUTES_ sa = { sizeof sa, NULL, inherit };
    HANDLE h = tt_CreateNamedPipeW(w, open_mode, mode, max_inst == 0xFFFFFFFF ? 255 : max_inst, out_quota, in_quota, ms, &sa);
    if (h == INVALID_HANDLE_VALUE) {
        switch (tt_get_last_error()) {
        case ERROR_ACCESS_DENIED: return (NTSTATUS)0xC0000022;
        case ERROR_PIPE_BUSY_: return (NTSTATUS)0xC000020E;   /* STATUS_INSTANCE_NOT_AVAILABLE */
        case ERROR_INVALID_PARAMETER: return ST_INVALID_PARAMETER;
        case ERROR_INVALID_NAME_: return (NTSTATUS)0xC0000033;
        default: return (NTSTATUS)0xC000009A;   /* INSUFFICIENT_RESOURCES */
        }
    }
    tt::Ref ref;
    if (pipe_of(h, ref)) {
        DWORD eff = tt_file_access(access);
        ref->u.file.access = eff | 0x100080;   /* the server end's own rights (never 0, which is "unchecked") */
        ref->u.file.pipe->alertable = (opts & 0x10 /* FILE_SYNCHRONOUS_IO_ALERT */) != 0;
        if (!(eff & 3u /* FILE_READ_DATA | FILE_WRITE_DATA */) && ref->u.file.pipe->n) {
            /* Win10/11 (ntdll:pipe:403,877,954): server handle without data access is not auto-listening until FSCTL_PIPE_LISTEN */
            guard(ref->u.file.pipe->n);
            if (!__atomic_load_n(&ref->u.file.pipe->released, __ATOMIC_ACQUIRE)) {
                ns_slot *sl = slot_of(ref->u.file.pipe);
                if (sl->state == S_LISTENING) __atomic_store_n(&sl->state, (uint32_t)S_DISCONNECTED, __ATOMIC_RELEASE);
            }
            unguard(ref->u.file.pipe->n);
        }
    }
    *out = h;
    return 0;
}
/* FSCTL_PIPE_*: synchronous here (an overlapped handle's LISTEN waits too) */
/* ov: the request of an NT call on an overlapped handle (nt_io.h); the codes that may wait then pend (STATUS_PENDING) */
NTSTATUS tt_pipe_fsctl(HANDLE h, ULONG code, void *in, ULONG inl, void *out, ULONG outl, ULONG_PTR *info, void *ov)
{
    tt::Ref ref; tt_pipe *p = pipe_of(h, ref);
    *info = 0;
    if (!p) return (NTSTATUS)0xC0000010;   /* STATUS_INVALID_DEVICE_REQUEST */
    auto fail = [](void) -> NTSTATUS {
        switch (tt_get_last_error()) {
        case ERROR_PIPE_CONNECTED_: return (NTSTATUS)0xC00000B2;
        case ERROR_PIPE_LISTENING_: return ST_PIPE_LISTENING;
        case ERROR_PIPE_NOT_CONNECTED_: return ST_PIPE_DISCONNECTED;
        case ERROR_NO_DATA_: return ST_PIPE_CLOSING;
        case ERROR_BAD_PIPE_: return (NTSTATUS)0xC00000AD;   /* STATUS_INVALID_PIPE_STATE */
        case ERROR_PIPE_BUSY_: return (NTSTATUS)0xC00000AE;
        case ERROR_SEM_TIMEOUT_: return (NTSTATUS)0xC00000B5;   /* STATUS_IO_TIMEOUT */
        case ERROR_FILE_NOT_FOUND: return (NTSTATUS)0xC0000034;
        case ERROR_MORE_DATA: return ST_BUFFER_OVERFLOW;
        case ERROR_BROKEN_PIPE_: return ST_PIPE_BROKEN;
        case ERROR_INVALID_FUNCTION_: return (NTSTATUS)0xC00000AF;   /* STATUS_ILLEGAL_FUNCTION */
        case 997: return (NTSTATUS)0x103;   /* STATUS_PENDING */
        case 995: return ST_CANCELLED;   /* ERROR_OPERATION_ABORTED: CancelSynchronousIo */
        default: return (NTSTATUS)0xC0000001;
        }
    };
    switch (code) {
    case 0x110000:   /* FSCTL_PIPE_ASSIGN_EVENT */
    case 0x110010:   /* FSCTL_PIPE_QUERY_EVENT */
    case 0x110020:   /* FSCTL_PIPE_SET_CLIENT_PROCESS */
        return (NTSTATUS)0xC00000BB;   /* STATUS_NOT_SUPPORTED */
    case 0x110008: {   /* FSCTL_PIPE_LISTEN */
        if (p->dir) return (NTSTATUS)0xC00000AF;   /* STATUS_ILLEGAL_FUNCTION */
        return tt_ConnectNamedPipe(h, ov) ? 0 : fail();
    }
    case 0x110004:   /* FSCTL_PIPE_DISCONNECT */
        if (p->dir) return ST_PIPE_DISCONNECTED;
        return tt_DisconnectNamedPipe(h) ? 0 : fail();
    case 0x11001C:   /* FSCTL_PIPE_IMPERSONATE */
        if (p->dir) return (NTSTATUS)0xC00000AF;   /* STATUS_ILLEGAL_FUNCTION */
        return (NTSTATUS)0xC0000010;
    case 0x11400C: {   /* FSCTL_PIPE_PEEK: FILE_PIPE_PEEK_BUFFER { state, available, messages, message length, data } */
        if (p->dir) return ST_INVALID_PARAMETER;
        DWORD hacc = tt_handle_access(h);
        if ((ref->u.file.access && !(ref->u.file.access & 0x0001u /* FILE_READ_DATA */)) ||
            (hacc && !(hacc & 0x0001u /* FILE_READ_DATA */)))
            return (NTSTATUS)0xC0000022;
        if (outl < 16) return (NTSTATUS)0xC0000023;
        DWORD got = 0, avail = 0, left = 0;
        if (!peek_pipe(ref.get(), p, (char *)out + 16, outl - 16, &got, &avail, &left)) return fail();
        ULONG *b = (ULONG *)out;
        b[0] = 3;   /* FILE_PIPE_CONNECTED_STATE */
        b[1] = avail; b[2] = p->message && avail ? 1 : 0; b[3] = p->message ? got + left : 0;
        *info = 16 + got;
        return p->message && left ? ST_BUFFER_OVERFLOW : 0;
    }
    case 0x11C017: {   /* FSCTL_PIPE_TRANSCEIVE */
        if (p->dir) return ST_PIPE_DISCONNECTED;
        DWORD n = 0;
        BOOL ok = tt_TransactNamedPipe(h, in, inl, out, outl, &n, ov);
        *info = n;
        return ok ? 0 : fail();
    }
    case 0x110018: {   /* FSCTL_PIPE_WAIT on the pipe directory: FILE_PIPE_WAIT_FOR_BUFFER */
        if (!p->dir) return (NTSTATUS)0xC0000010;
        if (inl < 14) return ST_INVALID_PARAMETER;
        if (!in || !tt_mem_readable(in, inl)) return (NTSTATUS)0xC0000005;
        LONGLONG t = *(LONGLONG *)in;
        ULONG nl = *(ULONG *)((char *)in + 8);
        bool specified = *((BOOLEAN *)in + 12);
        if (nl > inl - 14 || (nl & 1)) return ST_INVALID_PARAMETER;
        std::u16string nm((const char16_t *)((char *)in + 14), nl / 2);
        std::u16string full = u"\\\\.\\pipe\\" + nm;
        uint64_t rel_ms = t < 0 ? (-(uint64_t)t) / 10000 : 0;
        DWORD ms = !specified ? 0 /* the server's default */ : t < 0 ? (rel_ms > 0xFFFFFFFEu ? 0xFFFFFFFEu : (DWORD)rel_ms) : t == 0 ? 0 : 0xFFFFFFFF;
        if (specified && t < 0 && !ms) ms = 1;
        return tt_WaitNamedPipeW((const WCHAR *)full.c_str(), ms) ? 0 : fail();
    }
    case 0x110024:   /* FSCTL_PIPE_QUERY_CLIENT_PROCESS */
    case 0x11C028: { /* legacy alias */
        if (p->dir) return ST_INVALID_PARAMETER;
        if (outl < sizeof(ULONG_PTR)) return (NTSTATUS)0xC0000023;
        ULONG pid = 0;
        if (!pipe_pid(h, &pid, true)) return fail();
        *(ULONG_PTR *)out = pid; *info = sizeof(ULONG_PTR);
        return 0;
    }
    case 0x110030:   /* FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE */
        if (p->dir) return ST_INVALID_PARAMETER;
        return (NTSTATUS)0xC0000010;
    }
    return (NTSTATUS)0xC0000010;
}
/* FilePipeInformation (23: read mode, completion mode) and FilePipeLocalInformation (24) */
NTSTATUS tt_pipe_query_info(tt_object *o, int cls, void *buf, ULONG len, ULONG_PTR *info)
{
    tt_pipe *p = o->u.file.pipe;
    ULONG *b = (ULONG *)buf;
    *info = 0;
    if (!p || p->dir) return ST_INVALID_PARAMETER;
    if (cls == 23) {
        if (len < 8) return (NTSTATUS)0xC0000004;
        b[0] = p->read_mode ? 1 : 0; b[1] = p->nowait ? 1 : 0;
        *info = 8;
        return 0;
    }
    if (cls == 24) {
        if (len < 40) return (NTSTATUS)0xC0000004;
        ns_slot *s = slot_of(p);
        memset(b, 0, 40);
        b[0] = p->message ? 1 : 0;                                   /* NamedPipeType */
        b[1] = s ? (s->open_mode == 3 ? 2 : s->open_mode == 1 ? 0 : 1) : 2;   /* NamedPipeConfiguration: inbound 0, outbound 1, full duplex 2 */
        b[2] = p->n ? p->n->pg->max_inst : 1;                         /* MaximumInstances */
        ULONG cur_inst = 1;
        if (p->n) { guard(p->n); cur_inst = (ULONG)live_count(p->n); unguard(p->n); }
        b[3] = cur_inst;                                              /* CurrentInstances */
        b[4] = s ? s->in_size : 4096;                                 /* InboundQuota */
        int q = 0, oq = 0;
        size_t lft = 0;
        DWORD msg_avail = 0;
        DWORD le = tt_get_last_error();
        int pfd = tt_pipe_fd_acquire(o);
        if (pfd < 0) tt_set_last_error(le);   /* a query: no end yet is not an error of the caller's */
        {
            tt::ScopedLock l(p->rl);
            if (pfd >= 0) {
                if (ioctl(pfd, FIONREAD, &q) < 0) q = 0;
                if (ioctl(pfd, SIOCOUTQ, &oq) < 0) oq = 0;
            }
            lft = p->left_size();
            if (p->message) msg_avail = msg_avail_bytes(p, q, (DWORD)lft + p->msg_rem);
        }
        if (pfd >= 0) tt_pipe_fd_release(o);
        b[5] = p->message ? msg_avail : ((ULONG)q + (ULONG)lft);     /* ReadDataAvailable */
        b[6] = s ? s->out_size : 4096;                                /* OutboundQuota */
        b[7] = (oq > 0 && (ULONG)oq < b[6]) ? (b[6] - (ULONG)oq) : (oq > 0 ? 0u : b[6]);   /* WriteQuotaAvailable */
        uint32_t st = p->server ? slot_state(p) : client_dropped(p) ? (uint32_t)S_DISCONNECTED : (uint32_t)S_CONNECTED;
        b[8] = st == S_LISTENING ? 2 : st == S_CONNECTED ? 3 : 1;    /* NamedPipeState: disconnected 1, listening 2, connected 3 */
        b[9] = p->server ? 1 : 0;                                     /* NamedPipeEnd: client 0, server 1 */
        *info = 40;
        return 0;
    }
    return (NTSTATUS)0xC0000003;
}
NTSTATUS tt_pipe_set_info(tt_object *o, int cls, void *buf, ULONG len)
{
    tt_pipe *p = o->u.file.pipe;
    if (!p || p->dir) return ST_INVALID_PARAMETER;
    if (cls != 23) return (NTSTATUS)0xC0000003;
    if (len < 8) return (NTSTATUS)0xC0000004;
    ULONG *b = (ULONG *)buf;
    if (b[0] > 1 || b[1] > 1) return ST_INVALID_PARAMETER;
    if (b[0] && !p->message) return (NTSTATUS)0xC00000B4;   /* STATUS_INVALID_READ_MODE */
    p->read_mode = b[0] ? 2 : 0;
    p->nowait = b[1];
    return 0;
}

TT_EXPORTS("kernel32", pipes,
    TT_X(CreateNamedPipeW), TT_X(CreateNamedPipeA), TT_X(ConnectNamedPipe), TT_X(DisconnectNamedPipe), TT_X(WaitNamedPipeW),
    TT_X(WaitNamedPipeA), TT_X(SetNamedPipeHandleState), TT_X(GetNamedPipeInfo), TT_X(GetNamedPipeHandleStateW),
    TT_X(GetNamedPipeHandleStateA), TT_X(GetNamedPipeClientProcessId), TT_X(GetNamedPipeServerProcessId),
    TT_X(GetNamedPipeClientSessionId), TT_X(GetNamedPipeServerSessionId), TT_X(GetNamedPipeClientComputerNameW),
    TT_X(GetNamedPipeClientComputerNameA), TT_X(PeekNamedPipe), TT_X(TransactNamedPipe), TT_X(CallNamedPipeW), TT_X(CallNamedPipeA))
