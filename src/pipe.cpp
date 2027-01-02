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
 * Message pipes are SOCK_SEQPACKET (one message per packet, a long one as a memory file: long_msg), byte pipes SOCK_STREAM. A message read
 * into a smaller buffer returns ERROR_MORE_DATA and keeps the rest for the next read (the end's
 * leftover); a byte-mode read of a message pipe joins messages. Overlapped handles pend through
 * iocp.cpp, whose transfers come back here (tt_pipe_nb_transfer).
 */
#include "titania.h"
#include "util/nested_suspend.h"
#include "util/handle_rights.h"
#include "util/sa_copy.h"
#include "util/ascii.h"
#include "util/byte_lock.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/open_eintr.h"
#include "util/fd_pass.h"
#include "util/keep_errno.h"
#include "util/guest_probe.h"
#include "util/unflocked_mmap.h"
#include "util/nosuspend.h"
#include "util/retire_obj.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/plain_lock.h"
#include "util/sd_tail.h"
#include "util/completing.h"
#include "util/poll_eintr.h"
#include "util/run_dir.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/apc_due.h"
#include "util/sleep_flag.h"
#include "util/apc_hold.h"
#include "util/code_ptr.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/io_threads.h"
#include "util/named_object.h"
#include "util/try_alloc.h"
#include "util/counting_bloom.h"
#include "util/unwind_lock.h"

extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_blocked_futex;   /* process_suspend.cpp */
#include "nt_io.h"
#include "nt_due.h"
#include "async_behind.h"
#include "proclist.h"
#include <errno.h>
#include <new>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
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

extern bool tt_vm_cow_materialize(void *addr, size_t len);   /* src/kernel32_vm.cpp */
struct alignas(8) tt_wait_q_hook { void *tag; void *outer; void (*cancel)(void *); void *ctx; };
extern void tt_wait_q_push(tt_wait_q_hook *h, void (*cancel)(void *), void *ctx);   /* iocp.cpp */
extern void tt_wait_q_pop(tt_wait_q_hook *h);
extern void tt_sio_on_unlink(tt_sio_on *s);
#include <limits.h>
#include <unistd.h>
#include <algorithm>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>
#include "util/fnv1a.h"
#include "util/win_id.h"
#include "frame_trace.h"

extern bool tt_async_accept(HANDLE h, tt_object *o, void *ov, int listen_fd);
extern void tt_async_cancel_all(HANDLE h, tt_object *o, DWORD status);
extern bool tt_async_write_thread(const tt_object *o);   /* iocp.cpp */
extern int tt_async_io(HANDLE h, tt_object *o, void *ov, void *buf, DWORD n, bool write, DWORD *done, void (WINAPI *apc)(DWORD, DWORD, void *), bool already_pending = false, uint64_t issuer_override = 0, DWORD *err_out = nullptr, tt_thread *issuer_th_override = nullptr);
extern uint64_t tt_sec_effective_token_serial(void);
extern void *tt_sec_capture_pipe_token(int level, bool effective_only);
extern std::vector<uint8_t> tt_sec_pipe_token_blob(void *tok);
extern void *tt_sec_pipe_token_from_blob(const uint8_t *buf, size_t size, int level);
extern void tt_sec_ref_pipe_token(void *tok);
extern void tt_sec_release_pipe_token(void *tok);
void tt_pipe_transfer_pends(tt_object *o);
void tt_pipe_transfer_done(tt_object *o);
extern void tt_test_io_pause(int when);   /* iocp.cpp */
static const bool test_pauses = getenv("TITANIA_TEST_IO_PAUSE") != nullptr;   /* asked first where every completion passes */
void tt_sio_wait_out(tt_object *o);       /* iocp.cpp */

#define TT_NOSP __attribute__((no_stack_protector))
extern WINAPI void tt_object_destroy_ms(tt_object *o);
static inline __attribute__((always_inline)) void pipe_oref_drop(tt_object *o)
{
    if (o && __atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0) tt_object_destroy_ms(o);
}
static inline bool pipe_efd_signal(int fd)
{
    tt::KeepErrno keep;
    uint64_t one = 1;
    ssize_t r;
    do { r = write(fd, &one, sizeof one); } while (r < 0 && errno == EINTR);
    return r == (ssize_t)sizeof one || (r < 0 && errno == EAGAIN);
}
static inline bool pipe_efd_drain(int fd)
{
    tt::KeepErrno keep;
    uint64_t v;
    ssize_t r;
    do { r = read(fd, &v, sizeof v); } while (r < 0 && errno == EINTR);
    return r == (ssize_t)sizeof v || (r < 0 && errno == EAGAIN);
}

namespace {
constexpr int NSLOTS = 256;
enum { S_FREE, S_LISTENING, S_CONNECTED, S_DISCONNECTED };
struct stream_void { uint64_t from, to; };
constexpr uint32_t STREAM_VOIDS_MAX = 16;
struct dir_stream {
    uint32_t wr_lock;     /* 0 = free, else owner Linux tid (bit 31 = contended) */
    uint32_t wr_pid;      /* owner Linux pid while blocking byte-pipe write is waiting (bit 31 = claiming), else 0 */
    uint64_t wr_base;     /* monotonic socket stream offset where active blocking write began */
    uint64_t wr_sent;     /* monotonic socket stream offset up to which active blocking write sent */
    uint64_t wr_total;    /* total bytes of active blocking write (for PeekNamedPipe) */
    uint32_t void_n;      /* active void ranges in voids[0..void_n-1] (sorted, disjoint) */
    uint32_t void_lock;   /* spin/futex lock (owner Linux tid) protecting voids[] & void_n */
    stream_void voids[STREAM_VOIDS_MAX];
    uint32_t qw_bytes;    /* atomic: cross-process quota-waiting write bytes for this direction */
    uint8_t pad_[20];     /* cache-line pad to 320 bytes so full-duplex directions & adjacent slots never false-share */
};
struct ns_slot { uint32_t state, server_pid, client_pid, open_mode; uint64_t gen, disc_gen; uint32_t out_size, in_size, sock_id, accepting /* atomic: the server's overlapped ConnectNamedPipe operations not completed yet */; uint64_t s_wr, c_rd, c_wr, s_rd;
                 uint32_t c_sqos /* the client's SECURITY_QUALITY_OF_SERVICE: level | SQOS_STATIC | SQOS_EFFECTIVE_ONLY */,
                 listen_seq /* when it began to listen (the page's seq): a client takes the longest-listening instance */;
                 uint32_t pw_pid, pw_total, pw_off, pw_flags /* cross-process pending write sidecar: bit 0 msg, bit 1 active, bit 2 from_client, bit 3 somebody waits for its end (side_ms) */;
                 uint32_t s_rd_pend, c_rd_pend /* atomic SEQ_CST: pending readers per end for xpw Dekker guard */; };
struct ns_page { uint32_t magic, seq, max_inst, pipe_mode, timeout, nslots /* slots ever used */; uint64_t next_gen; char name[256]; ns_slot slots[NSLOTS]; };
struct ns_page_ext {
    ns_page base;
    uint8_t pad_ext[32];                    /* align ds[0][0] to 64B; first 4B hold atomic seq_waiters for bump() */
    dir_stream ds[NSLOTS][2];               /* 0 = server->client, 1 = client->server (PIB-3 in-socket serialization & void ranges) */
    alignas(8) uint64_t rd_pend_bytes[NSLOTS][2]; /* atomic SEQ_CST: pending reader buffer bytes (0=server, 1=client) */
};
/* Overflow slab (<base>.ns.<chunk>, chunk >= 1) for PIPE_UNLIMITED_INSTANCES beyond NSLOTS. */
struct ns_slab {
    ns_slot slots[NSLOTS];
    dir_stream ds[NSLOTS][2];
    alignas(8) uint64_t rd_pend_bytes[NSLOTS][2];
};
static_assert(sizeof(dir_stream) == 320 && (sizeof(dir_stream) % 64) == 0 &&
              sizeof(ns_slot) == 112 && offsetof(ns_slot, gen) == 16 && offsetof(ns_slot, out_size) == 32 &&
              offsetof(ns_slot, s_wr) == 48 && offsetof(ns_slot, c_sqos) == 80 && offsetof(ns_slot, pw_pid) == 88 &&
              offsetof(ns_page, next_gen) == 24 && offsetof(ns_page, name) == 32 &&
              offsetof(ns_page, slots) == 288 && sizeof(ns_page) == 288 + NSLOTS * 112 &&
              (offsetof(ns_page_ext, ds) % 64) == 0 &&
              offsetof(ns_page_ext, rd_pend_bytes) == sizeof(ns_page) + 32 + NSLOTS * 2 * sizeof(dir_stream) &&
              sizeof(ns_page_ext) == sizeof(ns_page) + 32 + NSLOTS * 2 * sizeof(dir_stream) + NSLOTS * 16 &&
              (offsetof(ns_slab, ds) % 64) == 0 &&
              offsetof(ns_slab, ds) == NSLOTS * 112 &&
              offsetof(ns_slab, rd_pend_bytes) == NSLOTS * 112 + NSLOTS * 2 * sizeof(dir_stream) &&
              sizeof(ns_slab) == NSLOTS * 112 + NSLOTS * 2 * sizeof(dir_stream) + NSLOTS * 16,
              "one layout for 32- and 64-bit processes");
constexpr uint32_t NS_MAGIC = 0x54504E38;   /* "TPN8" (64B-aligned dir_stream with per-dir qw_bytes) */
constexpr uint32_t SQOS_STATIC = 0x100;   /* c_sqos: static context tracking, captured at open */
constexpr uint32_t SQOS_EFFECTIVE_ONLY = 0x200;   /* c_sqos: strip disabled privileges */
/* c_sqos: two bits each, the server's end and (<< 1) the client's (end_bit). A new client clears all but SHARED_END of the server */
constexpr uint32_t STREAM_VOID = 0x400,    /* that end has cancelled/dead byte-pipe ranges in ds[dir].voids */
                   STREAM_ACTIVE = 0x1000, /* that end has a blocking byte-pipe write waiting in ds[dir] */
                   SPILL_DATA = 0x4000,    /* that end spilled small quota-fitting writes beside the socket (PAN-1) */
                   FLUSH_OF = 0x10000,     /* a FlushFileBuffers of that end waits for the other's reads */
                   SHARED_END = 0x40000,   /* another process got that end */
                   HOLDS_REST = 0x100000,  /* a read of that end left a part of a message, which is no longer in the socket */
                   TOOK_BACK = 0x400000,   /* that end took back a long message: its empty packet may still be there (long_msg) */
                   MANY = 0x2000000,       /* the limit of that end's socket is raised for many small pieces (quota_send) */
                   WRITES_ON = 0x8000000,  /* that end is closed, writes of its own still wait to be read (end_disconnect) */
                   QUOTA_WAIT = 0x20000000; /* a cross-process writer of that end waits for quota room (PAN-2) */
/* The packets of long messages (long_msg) are younger than the page: an end that knows them says so where a program of an older Titania,
 * which may have the other end, writes anew: the client in c_sqos, the server in sock_id (in the name of its socket, too; no process id
 * has this bit). */
constexpr uint32_t CLIENT_KNOWS_LONG = 0x1000000, SERVER_KNOWS_LONG = 0x80000000;
constexpr uint32_t end_bit(uint32_t b, bool server) { return server ? b : b << 1; }
constexpr uint8_t TT_PORT_IO_CLOSED = 8u;         /* bit 3 of tt_object::port_flags: set by tt_io_last_close */
constexpr DWORD ERROR_PIPE_BUSY_ = 231, ERROR_NO_DATA_ = 232, ERROR_PIPE_NOT_CONNECTED_ = 233, ERROR_PIPE_CONNECTED_ = 535,
                ERROR_PIPE_LISTENING_ = 536, ERROR_BROKEN_PIPE_ = 109, ERROR_BAD_PIPE_ = 230, ERROR_SEM_TIMEOUT_ = 121,
                ERROR_INVALID_NAME_ = 123, ERROR_NOT_FOUND_ = 1168, ERROR_INVALID_FUNCTION_ = 1;
constexpr NTSTATUS ST_PENDING = 0x103, ST_BUFFER_OVERFLOW = (NTSTATUS)0x80000005, ST_PIPE_BROKEN = (NTSTATUS)0xC000014B,
                   ST_PIPE_DISCONNECTED = (NTSTATUS)0xC00000B0, ST_PIPE_CLOSING = (NTSTATUS)0xC00000B1,
                   ST_PIPE_LISTENING = (NTSTATUS)0xC00000B3, ST_PIPE_EMPTY = (NTSTATUS)0xC00000D9,
                   ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D, ST_IO_DEVICE_ERROR = (NTSTATUS)0xC0000185,
                   ST_CANCELLED = (NTSTATUS)0xC0000120;

typedef struct { ULONG_PTR Internal, InternalHigh; union { struct { DWORD Offset, OffsetHigh; }; void *Pointer; }; HANDLE hEvent; } OVERLAPPED_;
typedef void (WINAPI *pipe_apc_fn)(DWORD, DWORD, void *);
struct pipe_ex_apc { pipe_apc_fn fn; DWORD err, bytes; void *ov; };
static WINAPI void pipe_ex_apc_thunk(ULONG_PTR a)
{
    pipe_ex_apc *x = (pipe_ex_apc *)a;
    pipe_ex_apc c = *x;
    free(x);
    if (c.fn && tt_code_callable((const void *)c.fn)) c.fn(c.err, c.bytes, c.ov);
}
struct pipe_issuer_entry { uint64_t serial; uint32_t count; };
struct alignas(64) pipe_issuer_shard {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<pipe_issuer_entry> entries;
    uint32_t total = 0;
};
static pipe_issuer_shard g_pipe_issuer_shards[64];
static void pipe_issuer_inc(uint64_t s)
{
    if (!s) return;
    pipe_issuer_shard &sh = g_pipe_issuer_shards[s & 63u];
    tt::SysvScopedLock l(sh.lock);
    for (pipe_issuer_entry &e : sh.entries) {
        if (e.serial == s) { e.count++; __atomic_add_fetch(&sh.total, 1u, __ATOMIC_RELEASE); return; }
    }
    if (!tt::try_vec_grow(sh.entries, sh.entries.size() + 1u)) return;
    sh.entries.push_back({ s, 1u });
    __atomic_add_fetch(&sh.total, 1u, __ATOMIC_RELEASE);
}
static void pipe_issuer_dec(uint64_t s)
{
    if (!s) return;
    pipe_issuer_shard &sh = g_pipe_issuer_shards[s & 63u];
    tt::SysvScopedLock l(sh.lock);
    for (size_t i = 0; i < sh.entries.size(); i++) {
        if (sh.entries[i].serial == s) {
            if (--sh.entries[i].count == 0) {
                sh.entries[i] = sh.entries.back();
                sh.entries.pop_back();
            }
            __atomic_sub_fetch(&sh.total, 1u, __ATOMIC_RELEASE);
            return;
        }
    }
}
static bool pipe_issuer_has(uint64_t s)
{
    if (!s) return false;
    pipe_issuer_shard &sh = g_pipe_issuer_shards[s & 63u];
    if (!__atomic_load_n(&sh.total, __ATOMIC_ACQUIRE)) return false;
    tt::SysvScopedLock l(sh.lock);
    for (const pipe_issuer_entry &e : sh.entries)
        if (e.serial == s) return true;
    return false;
}
struct PipeIssuerTrack {
    uint64_t serial = 0;
    PipeIssuerTrack() = default;
    PipeIssuerTrack(const PipeIssuerTrack &) = delete;
    PipeIssuerTrack &operator=(const PipeIssuerTrack &) = delete;
    void set(uint64_t s)
    {
        if (serial == s) return;
        if (serial) pipe_issuer_dec(serial);
        serial = s;
        if (serial) pipe_issuer_inc(serial);
    }
    ~PipeIssuerTrack() { if (serial) pipe_issuer_dec(serial); }
};
struct pipe_pw {
    tt_object *writer_obj;
    OVERLAPPED_ *ov;
    uint64_t issuer;
    char *data;
    size_t len;
    size_t off;
    DWORD orig_n;
    bool is_msg;
    pipe_apc_fn apc = nullptr;
    tt_thread *apc_thread = nullptr;
    int sync_efd = -1;
    uint32_t sync_done = 0;
    NTSTATUS sync_st = 0;
    bool sync_shared = false;
    uint32_t owners = 1;   /* atomic: the queue; with sync_efd the waiting thread too */
    size_t cap = 0;
    PipeIssuerTrack issuer_track;
    pipe_pw *next_free = nullptr;
    ~pipe_pw() { free(data); if (sync_efd >= 0) close(sync_efd); }
};
static pipe_pw *g_pipe_pw_retire = nullptr;
static void pipe_pw_reap();
static void pipe_conn_reap();
static void pipe_drain_retired_all()
{
    pipe_pw_reap();
    pipe_conn_reap();
}
TT_RETIRE_DRAIN_HOOK(g_pipe_retire_drain_hook, pipe_drain_retired_all)
static void pipe_pw_repush(void *p)
{
    auto *list = static_cast<pipe_pw *>(p);
    if (!list) return;
    pipe_pw *tail = list;
    while (tail->next_free) tail = tail->next_free;
    pipe_pw *head = __atomic_load_n(&g_pipe_pw_retire, __ATOMIC_RELAXED);
    do { tail->next_free = head; }
    while (!__atomic_compare_exchange_n(&g_pipe_pw_retire, &head, list, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_pipe_retire_drain_hook);
}
static void pipe_pw_reap()
{
    if (__builtin_expect(!__atomic_load_n(&g_pipe_pw_retire, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_pipe_retire_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, pipe_pw_repush, /*at_end=*/true);
    pipe_pw *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_pipe_pw_retire, (pipe_pw *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        pipe_pw *cur = list;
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
/* The last owner closes the eventfd (bug: the waiter, which saw sync_done, closed it while the other thread was about to
 * write to it: 8 bytes went into whatever file or socket had got the number) */
static void pipe_pw_drop(pipe_pw *w, uint32_t shares = 1) { if (__atomic_sub_fetch(&w->owners, shares, __ATOMIC_ACQ_REL) == 0) delete w; }
static void pipe_pw_drop_async(pipe_pw *w, uint32_t shares = 1)
{
    if (__atomic_sub_fetch(&w->owners, shares, __ATOMIC_ACQ_REL) == 0) {
        pipe_pw *head = __atomic_load_n(&g_pipe_pw_retire, __ATOMIC_RELAXED);
        do { w->next_free = head; }
        while (!__atomic_compare_exchange_n(&g_pipe_pw_retire, &head, w, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_pipe_retire_drain_hook);
    }
}
struct pipe_pr {
    tt_object *reader_obj;
    OVERLAPPED_ *ov;
    HANDLE h;
    uint64_t issuer;
    void *buf;
    DWORD n;
    pipe_apc_fn apc = nullptr;
    tt_thread *apc_thread = nullptr;
    tt_thread *issuer_thread = nullptr;
    PipeIssuerTrack issuer_track;
    NTSTATUS ovf_st = 0;
    DWORD ovf_bytes = 0;
    pipe_pr *next_free = nullptr;
    ~pipe_pr() { if (issuer_thread) tt_thread_unref(issuer_thread); }
};
struct sync_rd_efd_ent {
    int fd;
    bool signaled;
};
struct pipe_dir_q {
    std::deque<pipe_pw *> writes;
    std::deque<pipe_pr *> reads;
    std::vector<sync_rd_efd_ent> sync_rd_efds;
    std::vector<int> sync_rd_efd_pool;   /* reusable eventfds (capped at 4) to avoid eventfd()+close() per sync read */
    size_t write_bytes = 0;
    size_t waiting_writes = 0;   /* entries in writes that actually pend (writer_obj != nullptr || sync_efd >= 0) */
    uint32_t flush_seq = 0;
    uint32_t flush_waiters = 0;   /* sleep_flag.h */
    uint32_t broken = 0;   /* 1: peer closed with pending writes, 2: disconnected */
};
struct pipe_conn {
    uint64_t gen = 0;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    tt_object *ends[2] = { nullptr, nullptr };   /* 0: server, 1: client (non-owning, cleared under mu) */
    pipe_dir_q dir[2];                           /* 0: server->client, 1: client->server */
    bool closed = false;                         /* mu: an end's last handle was closed; its socket is shut down a moment later */
    uint32_t shared = 0;                         /* atomic: exported cross-process */
    uint32_t completing = 0;                     /* atomic futex: in-flight flush_pipe_done count; bit 31 = waiter mark (WT-2b) */
    int refs = 1;
    pipe_conn *next_free = nullptr;
};
static pipe_conn *g_pipe_conn_retire = nullptr;
static constexpr uint32_t CONN_WAIT = 0x80000000u;
static void conn_ref(pipe_conn *c) { if (c) __atomic_add_fetch(&c->refs, 1, __ATOMIC_RELAXED); }
static void conn_destroy(pipe_conn *c);
static void pipe_conn_repush(void *p)
{
    auto *list = static_cast<pipe_conn *>(p);
    if (!list) return;
    pipe_conn *tail = list;
    while (tail->next_free) tail = tail->next_free;
    pipe_conn *head = __atomic_load_n(&g_pipe_conn_retire, __ATOMIC_RELAXED);
    do { tail->next_free = head; }
    while (!__atomic_compare_exchange_n(&g_pipe_conn_retire, &head, list, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_pipe_retire_drain_hook);
}
static void pipe_conn_reap()
{
    if (__builtin_expect(!__atomic_load_n(&g_pipe_conn_retire, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_pipe_retire_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, pipe_conn_repush, /*at_end=*/true);
    pipe_conn *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_pipe_conn_retire, (pipe_conn *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        pipe_conn *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_free;
            repush.held(list);
            cur->next_free = nullptr;
        }
        conn_destroy(cur);
    }
    repush.end();
}
static void conn_unref(pipe_conn *c)
{
    if (!c || __atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL) != 0) return;
    conn_destroy(c);
}
static void conn_unref_async(pipe_conn *c)
{
    if (!c || __atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL) != 0) return;
    pipe_conn *head = __atomic_load_n(&g_pipe_conn_retire, __ATOMIC_RELAXED);
    do { c->next_free = head; }
    while (!__atomic_compare_exchange_n(&g_pipe_conn_retire, &head, c, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_pipe_retire_drain_hook);
}
static void conn_destroy(pipe_conn *c)
{
    for (int d = 0; d < 2; d++) {
        for (pipe_pw *w : c->dir[d].writes) { if (w->writer_obj) tt_object_release(w->writer_obj); pipe_pw_drop(w); }
        for (pipe_pr *r : c->dir[d].reads) { if (r->reader_obj) tt_object_release(r->reader_obj); delete r; }
        for (int efd : c->dir[d].sync_rd_efd_pool) if (efd >= 0) close(efd);
    }
    pthread_mutex_destroy(&c->mu);
    delete c;
}
static inline bool ov_skip_pipe_done(OVERLAPPED_ *ov)
{
    if (!ov) return false;
    if (tt_is_nt_req(ov)) return true;   /* nt_io.cpp already handles tt_pipe_transfer_done when !ev */
    void *hv = nullptr;
    return tt_peek_ptr(&ov->hEvent, &hv) && ((uintptr_t)hv & ~(uintptr_t)1) != 0;
}
struct PipeDone {
    tt_object *o;
    OVERLAPPED_ *ov;
    NTSTATUS st;
    DWORD bytes;
    pipe_apc_fn apc = nullptr;
    tt_thread *apc_thread = nullptr;
    bool is_write = false;
};
static void pipe_complete_apc(OVERLAPPED_ *ov, NTSTATUS st, DWORD bytes, pipe_apc_fn apc, tt_thread *th, bool write);
static void flush_pipe_done_one(const PipeDone &d)
{
    bool skip_done = !d.apc && ov_skip_pipe_done(d.ov);
    if (d.apc && d.ov) pipe_complete_apc(d.ov, d.st, d.bytes, d.apc, d.apc_thread, d.is_write);
    else if (d.ov) tt_overlapped_complete(d.o, d.ov, (DWORD)d.st, d.bytes, false);
    if (!skip_done) tt_pipe_transfer_done(d.o);
    tt_object_release(d.o);
}
static void flush_pipe_done(std::vector<PipeDone> &done)
{
    for (PipeDone &d : done) flush_pipe_done_one(d);
    done.clear();
}
struct PipeDoneList {
    std::vector<PipeDone> v;
    pipe_pw *pw_head = nullptr, *pw_tail = nullptr;
    pipe_pr *pr_head = nullptr, *pr_tail = nullptr;
    bool empty() const { return v.empty() && !pw_head && !pr_head; }
    void push_pw(pipe_pw *w, NTSTATUS st) {
        if (tt::try_vec_grow(v, v.size() + 1u)) {
            v.push_back({ w->writer_obj, w->ov, st, st ? 0u : w->orig_n, w->apc, w->apc_thread, true });
            delete w;
        } else {
            w->sync_st = st;
            w->next_free = nullptr;
            if (pw_tail) pw_tail->next_free = w; else pw_head = w;
            pw_tail = w;
        }
    }
    void push_pr(pipe_pr *r, NTSTATUS st, DWORD bytes) {
        if (tt::try_vec_grow(v, v.size() + 1u)) {
            v.push_back({ r->reader_obj, r->ov, st, bytes, r->apc, r->apc_thread, false });
            delete r;
        } else {
            r->ovf_st = st;
            r->ovf_bytes = bytes;
            r->next_free = nullptr;
            if (pr_tail) pr_tail->next_free = r; else pr_head = r;
            pr_tail = r;
        }
    }
};
static void flush_pipe_done(PipeDoneList &done)
{
    flush_pipe_done(done.v);
    pipe_pw *pw = done.pw_head;
    done.pw_head = done.pw_tail = nullptr;
    while (pw) {
        pipe_pw *nx = pw->next_free;
        flush_pipe_done_one({ pw->writer_obj, pw->ov, pw->sync_st, pw->sync_st ? 0u : pw->orig_n, pw->apc, pw->apc_thread, true });
        delete pw;
        pw = nx;
    }
    pipe_pr *pr = done.pr_head;
    done.pr_head = done.pr_tail = nullptr;
    while (pr) {
        pipe_pr *nx = pr->next_free;
        flush_pipe_done_one({ pr->reader_obj, pr->ov, pr->ovf_st, pr->ovf_bytes, pr->apc, pr->apc_thread, false });
        delete pr;
        pr = nx;
    }
}
/* (tt_completing's rules, util/completing.h: the thread cannot be stopped between the two) */
static inline void pipe_conn_completing_add(pipe_conn *c)
{
    tt_nosuspend_enter();
    __atomic_add_fetch(&c->completing, 1u, __ATOMIC_ACQ_REL);
}
static inline void pipe_conn_completing_done(pipe_conn *c)
{
    if (__builtin_expect(test_pauses, 0)) tt_test_io_pause(7);
    uint32_t left = __atomic_sub_fetch(&c->completing, 1u, __ATOMIC_SEQ_CST);
    if (__builtin_expect(test_pauses, 0)) tt_test_io_pause(8);
    if (left == CONN_WAIT) {
        __atomic_and_fetch(&c->completing, ~CONN_WAIT, __ATOMIC_SEQ_CST);
        syscall(SYS_futex, &c->completing, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
    }
    tt_nosuspend_leave();
}
static void pipe_conn_finishing(pipe_conn *c)
{
    if (!c || (__atomic_load_n(&c->completing, __ATOMIC_ACQUIRE) & ~CONN_WAIT) == 0) return;
    for (;;) {
        uint32_t v = __atomic_load_n(&c->completing, __ATOMIC_SEQ_CST);
        if (!(v & ~CONN_WAIT)) break;
        if (!(v & CONN_WAIT)) {
            if (!__atomic_compare_exchange_n(&c->completing, &v, v | CONN_WAIT, true, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) continue;
            v |= CONN_WAIT;
        }
        tt_test_io_pause(8);
        tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
            tt_ns_blocked--; tt_nosuspend_leave();
            continue;
        }
        tt_promote_nested_suspend();
        syscall(SYS_futex, &c->completing, FUTEX_WAIT_PRIVATE, v, NULL, NULL, 0);
        __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
    }
}
struct ConnDone {
    pipe_conn *c;
    bool armed = false;
    PipeDoneList items;
    explicit ConnDone(pipe_conn *conn) : c(conn) {}
    void mark_locked() {
        if (c && !armed && !items.empty()) {
            pipe_conn_completing_add(c);
            armed = true;
        }
    }
    void flush() {
        if (!items.empty()) flush_pipe_done(items);
        if (armed) {
            armed = false;
            pipe_conn_completing_done(c);
        }
    }
    ~ConnDone() { flush(); }
};
static inline void pipe_pw_finish_locked(pipe_pw *w, NTSTATUS st, PipeDoneList &done)
{
    if (w->sync_efd >= 0) {
        w->sync_st = st;
        __atomic_store_n(&w->sync_done, 1u, __ATOMIC_RELEASE);
        tt_test_io_pause(5);
        pipe_efd_signal(w->sync_efd);
        pipe_pw_drop(w);
        return;
    }
    if (w->ov) { done.push_pw(w, st); return; }
    if (w->writer_obj) tt_object_release(w->writer_obj);
    delete w;
}
static pipe_pw *pipe_pw_alloc(pipe_dir_q &dq, tt_object *wo, OVERLAPPED_ *ov, uint64_t issuer,
                              const char *src, size_t rem, DWORD orig_n, bool is_msg, NTSTATUS *st_out,
                              pipe_apc_fn apc = nullptr, tt_thread *apc_thread = nullptr)
{
    size_t next_wb = 0;
    if (!tt::checked_add(dq.write_bytes, rem, &next_wb)) {
        *st_out = (NTSTATUS)0xC000009A;
        return nullptr;
    }
    char *buf = nullptr;
    if (rem > 0) {
        buf = (char *)malloc(rem);
        if (!buf) { *st_out = (NTSTATUS)0xC000009A; return nullptr; }
        if (!tt_peek_copy(buf, src, rem)) { free(buf); *st_out = (NTSTATUS)0xC0000005; return nullptr; }
    }
    pipe_pw *pw = new (std::nothrow) pipe_pw{ wo, ov, issuer, buf, rem, 0, orig_n, is_msg, apc, apc_thread };
    if (!pw) { free(buf); *st_out = (NTSTATUS)0xC000009A; return nullptr; }
    pw->cap = rem;
    if (wo && ov && issuer) pw->issuer_track.set(issuer);
    /* Non-reserving deque probe MUST run after all preceding allocations so zero allocs occur before dq.writes.push_back. */
    if (!tt::try_deque_push_ok(dq.writes)) {
        delete pw;
        *st_out = (NTSTATUS)0xC000009A;
        return nullptr;
    }
    dq.write_bytes = next_wb;
    return pw;
}
static inline bool pw_is_waiting(const pipe_pw *w) { return w->writer_obj != nullptr || w->sync_efd >= 0; }
static inline void dq_push_pw(pipe_dir_q &dq, pipe_pw *w) { dq.writes.push_back(w); if (pw_is_waiting(w)) dq.waiting_writes++; }
static inline pipe_pw *dq_pop_pw(pipe_dir_q &dq) { pipe_pw *w = dq.writes.front(); dq.writes.pop_front(); if (pw_is_waiting(w) && dq.waiting_writes) dq.waiting_writes--; return w; }
static inline std::deque<pipe_pw *>::iterator dq_erase_pw(pipe_dir_q &dq, std::deque<pipe_pw *>::iterator it) { if (pw_is_waiting(*it) && dq.waiting_writes) dq.waiting_writes--; return dq.writes.erase(it); }
static NTSTATUS pipe_pw_append_bytes(pipe_dir_q &dq, pipe_pw *w, const char *src, size_t rem)
{
    if (!rem) return 0;
    size_t next_wb = 0, need_len = 0;
    if (!tt::checked_add(dq.write_bytes, rem, &next_wb)) return (NTSTATUS)0xC000009A;
    if (!tt::checked_add(w->len, rem, &need_len) || need_len > w->cap) {
        if (w->off > 0) {
            size_t live = w->len - w->off;
            if (live) memmove(w->data, w->data + w->off, live);
            w->len = live;
            w->off = 0;
        }
        if (!tt::checked_add(w->len, rem, &need_len)) return (NTSTATUS)0xC000009A;
        if (need_len > w->cap) {
            size_t ncap = (w->cap && w->cap <= SIZE_MAX / 2) ? w->cap * 2 : 4096;
            if (ncap < need_len) ncap = need_len;
            char *nb = (char *)realloc(w->data, ncap);
            if (!nb) return (NTSTATUS)0xC000009A;
            w->data = nb;
            w->cap = ncap;
        }
    }
    if (!tt_peek_copy(w->data + w->len, src, rem)) return (NTSTATUS)0xC0000005;
    w->len += rem;
    dq.write_bytes += rem;
    return 0;
}
static inline void pipe_pw_dec_bytes(pipe_dir_q &dq, size_t n)
{
    dq.write_bytes = dq.write_bytes > n ? dq.write_bytes - n : 0;
}
struct xpw_deferred {
    tt_object *o = nullptr;
    OVERLAPPED_ *ov = nullptr;
    uint64_t issuer = 0;
    char *data = nullptr;
    size_t len = 0;
    size_t off = 0;
    DWORD orig_n = 0;
    bool is_msg = false;
    bool skip_done = false;
    pipe_apc_fn apc = nullptr;
    tt_thread *apc_thread = nullptr;
    uint32_t cancel_status = 0;   /* atomic: 0 = not cancelled */
    PipeIssuerTrack issuer_track;
    xpw_deferred *orphan_next = nullptr;
    ~xpw_deferred() { free(data); }
};
struct xpw_op;
/* a pipe name's namespace, mapped once per process */
struct ns { std::string base; int fd; ns_page *pg; int refs; pthread_mutex_t lock; pthread_mutex_t slab_lock; std::vector<ns_slab *> slabs; std::vector<uint32_t> local_slot_refs; std::map<int, std::pair<uint64_t, void *>> client_toks; std::map<int, pipe_conn *> conns; };
static inline uint32_t *ns_seq_waiters(ns *n)
{
    static_assert((offsetof(ns_page_ext, pad_ext) % 4) == 0);
    return reinterpret_cast<uint32_t *>(((ns_page_ext *)n->pg)->pad_ext);
}
static inline void ns_local_slot_inc(ns *n, int slot)
{
    if (!n || slot < 0) return;
    size_t idx = (size_t)slot;
    if (idx >= n->local_slot_refs.size()) {
        if (!tt::try_vec_grow(n->local_slot_refs, idx + 1u)) return;
        n->local_slot_refs.resize(idx + 1u, 0u);
    }
    n->local_slot_refs[idx]++;
}
static inline void ns_local_slot_dec(ns *n, int slot)
{
    if (!n || slot < 0) return;
    size_t idx = (size_t)slot;
    if (idx < n->local_slot_refs.size() && n->local_slot_refs[idx] > 0u) n->local_slot_refs[idx]--;
}
static inline bool ns_local_slot_has(const ns *n, int slot)
{
    return n && slot >= 0 && (size_t)slot < n->local_slot_refs.size() && n->local_slot_refs[(size_t)slot] > 0u;
}
static std::string pw_sidecar_path(const ns *n, int slot, uint64_t gen)
{
    return n->base + ".pw." + std::to_string(slot) + "." + std::to_string((unsigned long long)gen);
}
static std::string tok_sidecar_path(const ns *n, int slot, uint64_t gen)
{
    return n->base + ".tk." + std::to_string(slot) + "." + std::to_string((unsigned long long)gen);
}
static std::string spill_path(const ns *n, int slot, uint64_t gen, int dir)
{
    return n->base + ".sp." + std::to_string(slot) + "." + std::to_string((unsigned long long)gen) + "." + std::to_string(dir);
}
static void spill_unlink_all(const ns *n, int slot, uint64_t gen)
{
    unlink(spill_path(n, slot, gen, 0).c_str());
    unlink(spill_path(n, slot, gen, 1).c_str());
}
static void write_tok_sidecar(const ns *n, int slot, uint64_t gen, void *tok)
{
    std::vector<uint8_t> blob = tt_sec_pipe_token_blob(tok);
    if (blob.empty()) return;
    std::string dst = tok_sidecar_path(n, slot, gen);
    static uint64_t tok_tmp_seq = 0;
    std::string tmp = dst + ".tmp." + std::to_string((unsigned long)tt_self_pid()) + "." +
                      std::to_string((unsigned long long)__atomic_add_fetch(&tok_tmp_seq, 1u, __ATOMIC_RELAXED));
    int fd = tt_open_eintr(tmp.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return;
    /* Back small tmpfs sidecars with 4 KB pages instead of 2 MB huge pages (CRS-1). */
    bool ok = tt_fd_fill(fd, blob.size()) && tt_write_all_fd(fd, blob.data(), blob.size()) && !rename(tmp.c_str(), dst.c_str());
    close(fd);
    if (!ok) unlink(tmp.c_str());
}
static void publish_client_token(ns *n, int slot, uint64_t gen, uint32_t sqos, bool cross_proc,
                                 uint64_t *cached_serial = nullptr, uint64_t *cached_gen = nullptr, bool guard_held = false)
{
    bool shared_any = (sqos & (3u * SHARED_END)) != 0;
    uint64_t ser = cached_serial ? tt_sec_effective_token_serial() : 0;
    if (!shared_any && cached_serial && cached_gen &&
        __atomic_load_n(cached_gen, __ATOMIC_ACQUIRE) == gen &&
        __atomic_load_n(cached_serial, __ATOMIC_ACQUIRE) == ser) return;
    void *tok = tt_sec_capture_pipe_token((int)(sqos & 3u), (sqos & SQOS_EFFECTIVE_ONLY) != 0);
    if (cross_proc) write_tok_sidecar(n, slot, gen, tok);
    void *old_tok = nullptr;
    bool stored = false;
    auto store_locked = [&]() {
        auto it = n->client_toks.find(slot);
        if (it != n->client_toks.end()) {
            old_tok = it->second.second;
            it->second = { gen, tok };
            stored = true;
        } else if (tt::try_alloc_probe(sizeof(decltype(n->client_toks)::value_type) + 64u)) {
            n->client_toks.emplace(slot, std::make_pair(gen, tok));
            stored = true;
        } else {
            old_tok = tok;
        }
    };
    if (guard_held) {
        store_locked();
    } else {
        tt::SysvScopedLock l(n->lock);
        store_locked();
    }
    tt_sec_release_pipe_token(old_tok);
    if (stored && cached_serial && cached_gen) {
        __atomic_store_n(cached_serial, ser, __ATOMIC_RELEASE);
        __atomic_store_n(cached_gen, gen, __ATOMIC_RELEASE);
    }
}
pthread_rwlock_t ns_lock = PTHREAD_RWLOCK_INITIALIZER;   /* protects nss list and n->refs only */
std::vector<ns *> nss;

std::string pipe_dir(void)
{
    char *b = (char *)malloc(PATH_MAX);
    if (!b) return "/nonexistent/titania-pipes";
    std::string r = tt_shared_run_dir("titania-pipes", b, PATH_MAX) ? b : "/nonexistent/titania-pipes";   /* none: no pipe opens */
    free(b);
    return r;
}
/* <dir>/<hash of the lowercased name>: any name fits sun_path, "a/b" and "a\b" stay apart */
std::string pipe_base(const char *name)
{
    uint64_t h = TT_FNV1A_64_OFFSET;
    for (const char *p = name; *p; p++) { h ^= (unsigned char)tt_ascii_tolower((unsigned char)*p); h *= TT_FNV1A_64_PRIME; }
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
bool lk(int fd, int cmd, short type, off_t byte)
{
    return cmd == F_OFD_SETLKW ? tt_byte_lock_wait(fd, byte, type) : tt_byte_lock(fd, byte, type);
}
bool slot_alive(ns *n, int i)
{
    if (ns_local_slot_has(n, i)) return true;   /* this process's own inst_fd holds F_RDLCK on byte 1 + i */
    struct flock f = {};
    f.l_type = F_WRLCK; f.l_whence = SEEK_SET; f.l_start = 1 + (off_t)i; f.l_len = 1;
    return !fcntl(n->fd, F_OFD_GETLK, &f) && f.l_type != F_UNLCK;
}
static ns_slab *ns_slab_get(ns *n, int chunk, bool create)
{
    if (!n || chunk <= 0) return nullptr;
    size_t idx = (size_t)(chunk - 1);
    char suf[32];
    int sn = snprintf(suf, sizeof suf, ".ns.%d", chunk);
    if (sn <= 0 || (size_t)sn >= sizeof suf) return nullptr;
    std::string sp;
    size_t need = 0;
    if (!tt::checked_add(n->base.size(), (size_t)sn, &need) || !tt::try_str_reserve(sp, need)) return nullptr;
    sp.assign(n->base);
    sp.append(suf, (size_t)sn);
    tt::SysvScopedLock sl(n->slab_lock);
    if (idx < n->slabs.size() && n->slabs[idx]) return n->slabs[idx];
    int fd = tt_open_eintr(sp.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW | (create ? O_CREAT : 0), 0600);
    if (fd < 0) return nullptr;
    struct stat a = {};
    bool ok = !fstat(fd, &a) && S_ISREG(a.st_mode) && a.st_uid == geteuid() &&
              (create || (a.st_size >= 0 && (uint64_t)a.st_size >= (uint64_t)sizeof(ns_slab))) &&
              tt_fd_fill(fd, sizeof(ns_slab));
    void *m = ok ? mmap(NULL, sizeof(ns_slab), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) : MAP_FAILED;
    close(fd);
    if (m == MAP_FAILED) return nullptr;
    if (idx >= n->slabs.size()) {
        if (!tt::try_vec_grow(n->slabs, idx + 1u)) { munmap(m, sizeof(ns_slab)); return nullptr; }
        n->slabs.resize(idx + 1u, nullptr);
    }
    n->slabs[idx] = (ns_slab *)m;
    return (ns_slab *)m;
}
static ns_slot *ns_slot_at(ns *n, int slot, bool create = false)
{
    if (!n || slot < 0) return nullptr;
    if (slot < NSLOTS) return &n->pg->slots[slot];
    ns_slab *sb = ns_slab_get(n, slot / NSLOTS, create);
    return sb ? &sb->slots[slot % NSLOTS] : nullptr;
}
/* n's file is still the name's namespace file (the last instance unlinks it under the guard) */
bool ns_current(ns *n)
{
    struct stat a, b;
    return !fstat(n->fd, &a) && !stat((n->base + ".ns").c_str(), &b) && a.st_ino == b.st_ino && a.st_dev == b.st_dev;
}
static void ns_unlink_files(ns *n)
{
    if (!ns_current(n)) return;
    uint32_t nslots = __atomic_load_n(&n->pg->nslots, __ATOMIC_ACQUIRE);
    uint32_t max_chunk = nslots > (uint32_t)NSLOTS ? (nslots - 1u) / (uint32_t)NSLOTS : 0u;
    for (uint32_t c = 1; ; c++) {
        if (unlink((n->base + ".ns." + std::to_string(c)).c_str()) < 0 && errno == ENOENT && c > max_chunk)
            break;
    }
    unlink((n->base + ".ns").c_str());
}
/* pthread_mutex_lock already enters tt_nosuspend (level 1); nest a second level for the OFD lock so
 * a suspend during F_OFD_SETLKW uses susp_in=4 (immediate ack, deferred stop) instead of freezing while holding n->lock. */
void guard(ns *n) { pthread_mutex_lock(&n->lock); tt_nosuspend_enter(); lk(n->fd, F_OFD_SETLKW, F_WRLCK, 0); }
void unguard(ns *n) { lk(n->fd, F_OFD_SETLK, F_UNLCK, 0); tt_nosuspend_leave(); pthread_mutex_unlock(&n->lock); }
void bump(ns *n)
{
    __atomic_add_fetch(&n->pg->seq, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(ns_seq_waiters(n), __ATOMIC_SEQ_CST) > 0u)
        syscall(SYS_futex, &n->pg->seq, FUTEX_WAKE, 0x7FFFFFFF, NULL, NULL, 0);   /* shared: other processes wait too */
}
/* a slot in use: not freed, and its server still holds it (a crashed one does not); the scans stop
 * at the highest slot ever used */
bool slot_used(ns *n, int i) { ns_slot *s = ns_slot_at(n, i, false); return s && s->state != S_FREE && slot_alive(n, i); }
int slot_end(ns *n) { uint32_t e = __atomic_load_n(&n->pg->nslots, __ATOMIC_ACQUIRE); return e < (uint32_t)INT_MAX ? (int)e : INT_MAX; }
int live_count(ns *n) { int c = 0; for (int i = 0, e = slot_end(n); i < e; i++) if (slot_used(n, i)) c++; return c; }
/* Confine IPC/namespace base paths strictly to <pipe_dir>/<16 lowercase hex chars> (no traversal). */
static bool ns_base_valid(const std::string &base)
{
    std::string dir = pipe_dir();
    if (base.size() != dir.size() + 17 || base[dir.size()] != '/' || base.compare(0, dir.size(), dir) != 0)
        return false;
    for (size_t i = dir.size() + 1; i < base.size(); i++) {
        char c = base[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}
/* attach to the namespace of a name (create: make the file); NULL when there is none */
ns *ns_open(const std::string &base, bool create)
{
    if (!ns_base_valid(base)) return NULL;
    std::string path = base + ".ns";
    for (int tries = 0; tries < 100; tries++) {
        ns *stale = nullptr;
        {
            tt::SysvScopedRdLock l(ns_lock);
            for (size_t i = 0; i < nss.size(); i++) {
                ns *n = nss[i];
                if (n->base != base) continue;
                /* the last instance removed the file (under the guard) while ends of the pipe still
                 * hold the mapping: a new pipe of the name gets a new file */
                if (ns_current(n)) { __atomic_add_fetch(&n->refs, 1, __ATOMIC_RELAXED); return n; }
                stale = n;
                break;
            }
        }
        if (stale) {
            tt::SysvScopedWrLock l(ns_lock);
            for (size_t i = 0; i < nss.size(); i++) {
                if (nss[i] == stale && !ns_current(stale)) {
                    nss[i] = nss.back(); nss.pop_back();   /* its holders keep it; ns_release frees it */
                    break;
                }
            }
        }
        int fd = tt_open_eintr(path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW | (create ? O_CREAT : 0), 0600);
        if (fd < 0) return NULL;
        tt_nosuspend_enter();
        lk(fd, F_OFD_SETLKW, F_WRLCK, 0);
        struct stat a = {}, b = {};
        bool stat_ok = !fstat(fd, &a);
        bool trusted = stat_ok && S_ISREG(a.st_mode) && a.st_uid == geteuid();
        if (!trusted || stat(path.c_str(), &b) || a.st_ino != b.st_ino || a.st_dev != b.st_dev) {   /* removed or untrusted */
            lk(fd, F_OFD_SETLK, F_UNLCK, 0);
            tt_nosuspend_leave();
            close(fd);
            if (!create || (stat_ok && !trusted)) return NULL;
            continue;
        }
        const bool short_ns = a.st_size < 0 || (uint64_t)a.st_size < (uint64_t)sizeof(ns_page);
        if ((!create && short_ns) || !tt_fd_fill(fd, sizeof(ns_page_ext))) {   /* (the size alone: its maker was killed) */
            if (short_ns && a.st_size >= 0) (void)!tt_ftruncate_eintr(fd, a.st_size);   /* (nobody has it mapped. Bug: tt_pipe_enum did, by the size, and died) */
            lk(fd, F_OFD_SETLK, F_UNLCK, 0);
            tt_nosuspend_leave();
            close(fd);
            return NULL;
        }
        void *m = tt::mmap_unflocked(fd, sizeof(ns_page_ext), PROT_READ | PROT_WRITE);
        lk(fd, F_OFD_SETLK, F_UNLCK, 0);
        tt_nosuspend_leave();
        if (m == MAP_FAILED) { close(fd); return NULL; }
        ns *existing = nullptr;
        {
            tt::SysvScopedWrLock l(ns_lock);
            for (size_t i = 0; i < nss.size(); i++) {
                ns *n = nss[i];
                if (n->base != base) continue;
                struct stat c;
                if (!fstat(n->fd, &c) && c.st_ino == a.st_ino && c.st_dev == a.st_dev) {
                    __atomic_add_fetch(&n->refs, 1, __ATOMIC_RELAXED);
                    existing = n;
                    break;
                }
                if (!ns_current(n)) { nss[i] = nss.back(); nss.pop_back(); break; }
            }
            if (!existing) {
                ns *n = new (std::nothrow) ns{ base, fd, (ns_page *)m, 1, {}, {}, {}, {}, {} };
                if (!n || !tt::try_vec_grow(nss, nss.size() + 1u)) {
                    delete n;
                    munmap(m, sizeof(ns_page_ext));
                    close(fd);
                    return NULL;
                }
                pthread_mutex_init(&n->lock, nullptr);
                pthread_mutex_init(&n->slab_lock, nullptr);
                nss.push_back(n);
                return n;
            }
        }
        munmap(m, sizeof(ns_page_ext));
        close(fd);
        return existing;
    }
    return NULL;
}
void ns_release(ns *n)
{
    {
        tt::SysvScopedWrLock l(ns_lock);
        if (__atomic_sub_fetch(&n->refs, 1, __ATOMIC_ACQ_REL) > 0) return;
        for (size_t i = 0; i < nss.size(); i++) if (nss[i] == n) { nss[i] = nss.back(); nss.pop_back(); break; }
    }
    for (auto &kv : n->client_toks) tt_sec_release_pipe_token(kv.second.second);
    n->client_toks.clear();
    for (auto &kv : n->conns) conn_unref(kv.second);
    n->conns.clear();
    for (ns_slab *sb : n->slabs) if (sb) munmap(sb, sizeof(ns_slab));
    n->slabs.clear();
    pthread_mutex_destroy(&n->slab_lock);
    pthread_mutex_destroy(&n->lock);
    munmap(n->pg, sizeof(ns_page_ext));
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
    return tt_ntstatus_to_dos_error(st);
}
static void pipe_complete_apc(OVERLAPPED_ *ov, NTSTATUS st, DWORD bytes, pipe_apc_fn apc, tt_thread *th, bool write)
{
    if (!ov) return;
    DWORD err = st && st != ST_BUFFER_OVERFLOW /* part of a message: 0, as iocp.cpp */ ? (write && st == ST_PIPE_CLOSING ? ERROR_NO_DATA_ : status_error(st)) : 0u;
    struct tt_apc *a = apc ? tt_apc_hold(th, pipe_ex_apc_thunk, pipe_ex_apc{ apc, err, bytes, ov }) : nullptr;
    tt_ov_store(ov, (DWORD)st, bytes);
    tt_ov_wake_if_needed(ov);
    tt_apc_let_go(th, a);
}
}

/* refcounted host socket for a pipe connection (H8HP-8): swapped only on connect/disconnect so
 * overlapped async I/O pins the FD with an atomic refcount instead of per-op fcntl(F_DUPFD_CLOEXEC)+close. */
struct PipeConnFd {
    int fd;
    uint32_t refs;
    PipeConnFd *next_free = nullptr;
    PipeConnFd *next_retired = nullptr;
};
static PipeConnFd *g_pipe_cf_retire = nullptr;
static void pipe_cf_reap();
TT_RETIRE_DRAIN_HOOK(g_pipe_cf_drain_hook, pipe_cf_reap)
static void pipe_cf_repush(void *p)
{
    auto *list = static_cast<PipeConnFd *>(p);
    if (!list) return;
    PipeConnFd *tail = list;
    while (tail->next_free) tail = tail->next_free;
    PipeConnFd *head = __atomic_load_n(&g_pipe_cf_retire, __ATOMIC_RELAXED);
    do { tail->next_free = head; }
    while (!__atomic_compare_exchange_n(&g_pipe_cf_retire, &head, list, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_pipe_cf_drain_hook);
}
static void pipe_cf_reap()
{
    if (__builtin_expect(!__atomic_load_n(&g_pipe_cf_retire, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_pipe_cf_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, pipe_cf_repush, /*at_end=*/true);
    PipeConnFd *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_pipe_cf_retire, (PipeConnFd *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        PipeConnFd *cur = list;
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
void tt_pipe_conn_fd_release(PipeConnFd *cf)
{
    if (!cf) return;
    if (__atomic_sub_fetch(&cf->refs, 1u, __ATOMIC_ACQ_REL) == 0) {
        if (cf->fd > 2) close(cf->fd);
        delete cf;
    }
}

/* one end of a named pipe (o->u.file.pipe); o->u.file.fd mirrors conn_fd->fd while connected */
struct alignas(64) tt_pipe {
    ns *n = nullptr;
    ns_slab *slab = nullptr;         /* cached slab pointer for slot >= NSLOTS (valid for lifetime of n) */
    int slot = -1;
    uint64_t gen = 0;                /* client: the connection it got */
    int inst_fd = -1;                /* server: the namespace descriptor holding the slot's lock */
    int listen_fd = -1;              /* server: the instance's listening socket */
    uint32_t sock_id = 0;            /* server: its name (sock_path) */
    bool server = false, message = false, nowait = false;
    bool alertable = false;          /* FILE_SYNCHRONOUS_IO_ALERT: sync waits break on user APC / alert */
    bool dir = false;                /* \Device\NamedPipe\ itself (NtOpenFile): the root of pipe names */
    bool dir_dev = false;            /* \Device\NamedPipe without trailing '\' (device handle, not root dir) */
    DWORD read_mode = 0;             /* PIPE_READMODE_MESSAGE (2) or byte (0) */
    std::string name;                /* as given after \\.\pipe\ */
    pthread_mutex_t rl = PTHREAD_MUTEX_INITIALIZER;   /* reads and the leftover */
    tt::TryBuf left; size_t loff = 0;                 /* the unread rest of a message */
    int lmem = -1, ltold = -1;                        /* or that of a long one: its memory file, and who waits until it is taken (long_msg) */
    uint64_t moff = 0, mlen = 0;
    size_t left_size() const { return left.size() - loff + (size_t)(mlen - moff); }
    bool left_get(void *to, size_t k)
    {
        if (lmem < 0) return tt_poke_copy(to, left.data() + loff, k);
        tt_vm_cow_materialize(to, k);
        return tt_pread_all(lmem, to, k, moff);
    }
    void left_drop()
    {
        left.drop_front(left.size()); loff = 0; moff = mlen = 0;
        if (lmem >= 0) { close(lmem); lmem = -1; }
        left_told(false);
    }
    bool left_set(const void *s, size_t n)
    {
        left.drop_front(left.size()); loff = 0;
        return !n || left.append(s, n);
    }
    void left_told(bool taken) { if (ltold >= 0) { if (taken) tt_write_all_fd(ltold, "", 1); close(ltold); ltold = -1; } }
    char *over = nullptr;                             /* rl; PIPE_MSG_CHUNK bytes: what is longer than the buffer of a read of a shared end */
    int rest_fd = -1; bool rest_told = false;         /* rl; eventfd, readable (told): there is a rest and reads sleep. Made by the first that sleeps */
    uint32_t sleepers = 0;                            /* atomic, counted up under rl: the reads that sleep in pipe_recv */
    uint32_t pend_reads = 0;                          /* atomic: pending overlapped reads on this pipe end */
    uint64_t pend_read_bytes = 0;                     /* atomic: total byte capacity of pending overlapped reads */
    uint32_t read_seq = 0;                            /* atomic/futex: bumped when a pending read progresses or finishes */
    uint32_t read_waiters = 0;                        /* gates the read_seq futex wakes (sleep_flag.h) */
    bool released = false;           /* server: the instance was given up (last CloseHandle) */
    uint32_t closed = 0;             /* last handle of this end closed (wakes tt_pipe_flush) */
    bool shared = false;             /* another process holds this end too (inheritance, DuplicateHandle; atomic) */
    uint32_t accepts = 0;            /* server: overlapped ConnectNamedPipe operations not completed yet; bit 31 = waiter mark (WT-2b) */
    uint32_t sync_connects = 0;      /* server: threads waiting in a synchronous ConnectNamedPipe (atomic) */
    uint32_t transfer_busy = 0;      /* an overlapped transfer pends since the last operation that completed (atomic) */
    uint32_t slot_accepts = 0;       /* atomic, server: what this end added to its slot's `accepting` */
    uint64_t read_gen = 0;           /* atomic, server: slot gen on which a read succeeded (ImpersonateNamedPipeClient) */
    uint64_t cap_tok_serial = 0, cap_tok_gen = 0;   /* client: cached effective token serial for dynamic SQOS */
    /* Isolate hot atomic fd_inflight / fd_nretired onto their own 64B cache line away from fd_lock and rl (H46-RMW-12). */
    alignas(64) uint32_t fd_inflight = 0;        /* threads using a borrowed connected fd (atomic, SEQ_CST) */
    uint32_t fd_nretired = 0;                    /* non-zero while fd_retired is non-empty (atomic, SEQ_CST) */
    alignas(64) pthread_mutex_t fd_lock = PTHREAD_MUTEX_INITIALIZER;
    PipeConnFd *conn_fd = nullptr;   /* refcounted connected socket (written under fd_lock, read under fd_inflight or fd_lock) */
    PipeConnFd *fd_retired = nullptr; /* intrusive list of disconnected conn_fds deferred until fd_inflight == 0 (under fd_lock) */
    std::map<std::pair<DWORD, std::string>, tt::TryBuf> attrs; /* Set/GetNamedPipeAttribute, guarded by rl */
    pipe_conn *conn = nullptr;                       /* in-process NPFS pending-write/read coordinator (guarded by fd_lock) */
    xpw_op *xpw = nullptr;                           /* active cross-process pending write / drainer op (guarded by fd_lock) */
    std::deque<xpw_deferred *> xpw_q;                /* FIFO deferred writes behind active xpw / migrated pipe_pw (guarded by fd_lock) */
    uint32_t xpw_busy = 0;                           /* atomic: non-zero while xpw or xpw_q is active */
    uint64_t xpw_seq = 0;                            /* monotonic id for xpw / cur_d cancel barriers (guarded by fd_lock) */
    pthread_cond_t xpw_cv = PTHREAD_COND_INITIALIZER;/* guarded by fd_lock: xpw_completing & op->ov/cur_d completion barrier */
    uint32_t xpw_cv_waiters = 0;                     /* waiters blocked on xpw_cv for op->ov/cur_d/xpw barriers (guarded by fd_lock) */
    tt_completing xpw_completing;                    /* xpw_q flush_pipe_done barrier (guarded by fd_lock) */
    tt_object *live_prev = nullptr, *live_next = nullptr; /* intrusive list in g_live_pipes (g_live_pipes_lock) */
    uint64_t live_id = 0;                            /* monotonic id for OOM-safe batched scan */
    bool live_linked = false;
    int remote_iocp_fd = -1;                         /* cross-process SOCK_SEQPACKET relay to owning process's IOCP */
    struct msg_w_waiter { msg_w_waiter *prev = nullptr, *next = nullptr; int efd = -1; bool linked = false; };
    msg_w_waiter *msg_wq_head = nullptr, *msg_wq_tail = nullptr; /* intrusive FIFO queue for blocking message-pipe writes (fd_lock) */
    uint32_t msg_wq_n = 0;                           /* atomic: non-zero while msg_wq is non-empty */
    ~tt_pipe() { left_drop(); delete[] over; if (rest_fd >= 0) close(rest_fd); pthread_cond_destroy(&xpw_cv); pthread_mutex_destroy(&rl); pthread_mutex_destroy(&fd_lock); }
};
static_assert(alignof(tt_pipe) >= 64, "tt_pipe must be 64B-aligned for cache-line isolation");
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Winvalid-offsetof"
static_assert(__builtin_offsetof(tt_pipe, fd_inflight) % 64 == 0, "tt_pipe::fd_inflight must start a 64B cache line");
static_assert(__builtin_offsetof(tt_pipe, fd_lock) - __builtin_offsetof(tt_pipe, fd_inflight) >= 64, "tt_pipe::fd_inflight must not share a cache line with fd_lock");
static_assert(__builtin_offsetof(tt_pipe, fd_inflight) - __builtin_offsetof(tt_pipe, rl) >= 64, "tt_pipe::fd_inflight must not share a cache line with rl");
#pragma GCC diagnostic pop

namespace {
tt_pipe *pipe_of(HANDLE h, tt::Ref &ref, DWORD *rights = nullptr)
{
    DWORD r = 0;
    ref = rights ? tt_ref_rights(h, TT_OBJ_FILE, &r) : tt::handle(h, TT_OBJ_FILE);
    if (rights) *rights = r;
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
static inline ns_slot *slot_of(tt_pipe *p)
{
    if (!p->n || p->slot < 0) return NULL;
    if (p->slot < NSLOTS) return &p->n->pg->slots[p->slot];
    return p->slab ? &p->slab->slots[p->slot % NSLOTS] : NULL;
}
static inline dir_stream *slot_ds(ns *n, int slot, int dir)
{
    if (!n || slot < 0) return nullptr;
    if (slot < NSLOTS) return &((ns_page_ext *)n->pg)->ds[slot][dir];
    ns_slab *sb = ns_slab_get(n, slot / NSLOTS, false);
    return sb ? &sb->ds[slot % NSLOTS][dir] : nullptr;
}
static inline dir_stream *slot_ds(tt_pipe *p, int dir)
{
    if (!p->n || p->slot < 0) return nullptr;
    if (p->slot < NSLOTS) return &((ns_page_ext *)p->n->pg)->ds[p->slot][dir];
    return p->slab ? &p->slab->ds[p->slot % NSLOTS][dir] : nullptr;
}
static inline uint32_t *slot_qw_bytes(ns *n, int slot, int dir)
{
    dir_stream *d = slot_ds(n, slot, dir);
    return d ? &d->qw_bytes : nullptr;
}
static inline uint32_t *slot_qw_bytes(tt_pipe *p, int dir)
{
    dir_stream *d = slot_ds(p, dir);
    return d ? &d->qw_bytes : nullptr;
}
static inline uint64_t *slot_rd_pend_bytes(ns *n, int slot, int end)
{
    if (!n || slot < 0) return nullptr;
    if (slot < NSLOTS) return &((ns_page_ext *)n->pg)->rd_pend_bytes[slot][end];
    ns_slab *sb = ns_slab_get(n, slot / NSLOTS, false);
    return sb ? &sb->rd_pend_bytes[slot % NSLOTS][end] : nullptr;
}
static inline uint64_t *slot_rd_pend_bytes(tt_pipe *p, int end)
{
    if (!p->n || p->slot < 0) return nullptr;
    if (p->slot < NSLOTS) return &((ns_page_ext *)p->n->pg)->rd_pend_bytes[p->slot][end];
    return p->slab ? &p->slab->rd_pend_bytes[p->slot % NSLOTS][end] : nullptr;
}
static inline void slot_ext_reset(ns *n, int slot)
{
    if (!n || slot < 0) return;
    if (uint32_t *q0 = slot_qw_bytes(n, slot, 0)) __atomic_store_n(q0, 0u, __ATOMIC_RELEASE);
    if (uint32_t *q1 = slot_qw_bytes(n, slot, 1)) __atomic_store_n(q1, 0u, __ATOMIC_RELEASE);
    if (uint64_t *r0 = slot_rd_pend_bytes(n, slot, 0)) __atomic_store_n(r0, 0ull, __ATOMIC_RELEASE);
    if (uint64_t *r1 = slot_rd_pend_bytes(n, slot, 1)) __atomic_store_n(r1, 0ull, __ATOMIC_RELEASE);
    if (dir_stream *ds = slot_ds(n, slot, 0)) {
        const bool w0 = (__atomic_load_n(&ds[0].wr_lock, __ATOMIC_ACQUIRE) & 0x80000000u) != 0;
        const bool w1 = (__atomic_load_n(&ds[1].wr_lock, __ATOMIC_ACQUIRE) & 0x80000000u) != 0;
        memset(ds, 0, 2 * sizeof(dir_stream));
        if (w0) syscall(SYS_futex, &ds[0].wr_lock, FUTEX_WAKE, 0x7FFFFFFF, nullptr, nullptr, 0);
        if (w1) syscall(SYS_futex, &ds[1].wr_lock, FUTEX_WAKE, 0x7FFFFFFF, nullptr, nullptr, 0);
    }
}
uint32_t slot_state(tt_pipe *p) { ns_slot *s = slot_of(p); return s ? __atomic_load_n(&s->state, __ATOMIC_ACQUIRE) : (uint32_t)S_CONNECTED; }
/* the client end whose connection DisconnectNamedPipe ended */
static inline bool client_dropped(tt_pipe *p)
{
    if (p->server) return false;
    ns_slot *s = slot_of(p);
    return s && p->gen && __atomic_load_n(&s->disc_gen, __ATOMIC_ACQUIRE) == p->gen;
}
/* until the pending overlapped ConnectNamedPipe operations of a server end have completed, or (o)
 * one of them has completed with a client: the end has its socket (a second pending connect does
 * not complete until DisconnectNamedPipe) */
static constexpr uint32_t ACCEPT_WAIT = 0x80000000u;
void wait_accepts(tt_pipe *p, tt_object *o)
{
    for (;;) {
        uint32_t v = __atomic_load_n(&p->accepts, __ATOMIC_SEQ_CST);
        if (!(v & ~ACCEPT_WAIT) || (o && __atomic_load_n(&o->u.file.fd, __ATOMIC_SEQ_CST) >= 0)) break;
        if (!(v & ACCEPT_WAIT)) {
            if (!__atomic_compare_exchange_n(&p->accepts, &v, v | ACCEPT_WAIT, true, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) continue;
            v |= ACCEPT_WAIT;
        }
        if (o && __atomic_load_n(&o->u.file.fd, __ATOMIC_SEQ_CST) >= 0) break;
        struct timespec ts = { 0, 100000000 };
        syscall(SYS_futex, &p->accepts, FUTEX_WAIT_PRIVATE, v, &ts, NULL, 0);
    }
}
void pipe_fd_unref(tt_pipe *p)
{
    if (__atomic_sub_fetch(&p->fd_inflight, 1u, __ATOMIC_SEQ_CST) != 0) return;
    if (!__atomic_load_n(&p->fd_nretired, __ATOMIC_SEQ_CST)) return;
    PipeConnFd *to_release = nullptr;
    {
        tt::SysvScopedLock l(p->fd_lock);
        if (!__atomic_load_n(&p->fd_inflight, __ATOMIC_SEQ_CST) && p->fd_retired) {
            to_release = p->fd_retired;
            p->fd_retired = nullptr;
            __atomic_store_n(&p->fd_nretired, 0u, __ATOMIC_SEQ_CST);
        }
    }
    while (to_release) {
        PipeConnFd *nx = to_release->next_retired;
        to_release->next_retired = nullptr;
        tt_pipe_conn_fd_release(to_release);
        to_release = nx;
    }
}
void pipe_fd_unref_async(tt_pipe *p)
{
    if (__atomic_sub_fetch(&p->fd_inflight, 1u, __ATOMIC_SEQ_CST) != 0) return;
    if (!__atomic_load_n(&p->fd_nretired, __ATOMIC_SEQ_CST)) return;
    tt::SysvScopedLock l(p->fd_lock);
    if (__atomic_load_n(&p->fd_inflight, __ATOMIC_SEQ_CST) != 0 || !p->fd_retired) return;
    PipeConnFd *cur = p->fd_retired;
    p->fd_retired = nullptr;
    __atomic_store_n(&p->fd_nretired, 0u, __ATOMIC_SEQ_CST);
    while (cur) {
        PipeConnFd *nx = cur->next_retired;
        cur->next_retired = nullptr;
        if (__atomic_sub_fetch(&cur->refs, 1u, __ATOMIC_ACQ_REL) == 0) {
            if (cur->fd > 2) { close(cur->fd); cur->fd = -1; }
            PipeConnFd *head = __atomic_load_n(&g_pipe_cf_retire, __ATOMIC_RELAXED);
            do { cur->next_free = head; }
            while (!__atomic_compare_exchange_n(&g_pipe_cf_retire, &head, cur, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            tt_retire_drain_mark(&g_pipe_cf_drain_hook);
        }
        cur = nx;
    }
}
void pipe_retire_conn_fd(tt_pipe *p, PipeConnFd *cf)
{
    if (!cf) return;
    if (cf->fd >= 0) shutdown(cf->fd, SHUT_RDWR);   /* wake any concurrent poll/recv/send before retiring */
    if (!__atomic_load_n(&p->fd_inflight, __ATOMIC_SEQ_CST)) { tt_pipe_conn_fd_release(cf); return; }
    PipeConnFd *to_release = nullptr;
    bool release_now = false;
    {
        tt::SysvScopedLock l(p->fd_lock);
        if (!__atomic_load_n(&p->fd_inflight, __ATOMIC_SEQ_CST)) {
            release_now = true;
        } else {
            cf->next_retired = p->fd_retired;
            p->fd_retired = cf;
            __atomic_add_fetch(&p->fd_nretired, 1u, __ATOMIC_SEQ_CST);
            if (!__atomic_load_n(&p->fd_inflight, __ATOMIC_SEQ_CST)) {
                to_release = p->fd_retired;
                p->fd_retired = nullptr;
                __atomic_store_n(&p->fd_nretired, 0u, __ATOMIC_SEQ_CST);
            }
        }
    }
    if (release_now) tt_pipe_conn_fd_release(cf);
    while (to_release) {
        PipeConnFd *nx = to_release->next_retired;
        to_release->next_retired = nullptr;
        tt_pipe_conn_fd_release(to_release);
        to_release = nx;
    }
}
int pipe_install_conn_fd(tt_object *o, tt_pipe *p, int fd)
{
    if (fd < 0) return -1;
    PipeConnFd *cf = new (std::nothrow) PipeConnFd{ fd, 1u };
    if (!cf) { if (fd > 2) close(fd); return -1; }
    int res = fd;
    {
        tt::SysvScopedLock l(p->fd_lock);
        PipeConnFd *cur = __atomic_load_n(&p->conn_fd, __ATOMIC_RELAXED);
        if (cur) {
            res = cur->fd;
            delete cf;
            cf = nullptr;
        } else {
            __atomic_store_n(&o->u.file.fd, fd, __ATOMIC_SEQ_CST);
            __atomic_store_n(&p->conn_fd, cf, __ATOMIC_SEQ_CST);
        }
    }
    if (!cf && fd > 2) close(fd);
    return res;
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
    if (__atomic_load_n(&p->accepts, __ATOMIC_ACQUIRE) & ~ACCEPT_WAIT) {
        wait_accepts(p, o);
        cur = __atomic_load_n(&o->u.file.fd, __ATOMIC_SEQ_CST);
        if (cur >= 0) return cur;   /* else it was cancelled: accept here */
    }
    for (int i = 0; i < 1000; i++) {   /* the client connects before it marks the slot: it is queued */
        int c = accept4(p->listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (c >= 0) {
            ns_slot *sl = slot_of(p);
            pipe_apply_bufsize(c, p->message, sl ? sl->out_size : 0);
            return pipe_install_conn_fd(o, p, c);
        }
        if (errno != EAGAIN && errno != EINTR) break;
        cur = __atomic_load_n(&o->u.file.fd, __ATOMIC_SEQ_CST);
        if (cur >= 0) return cur;
        if (slot_state(p) != S_CONNECTED) return -1;
        tt_poll_fd_eintr(p->listen_fd, POLLIN, 10);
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
    {
        tt::NoSuspend ns;
        __atomic_add_fetch(&p->fd_inflight, 1u, __ATOMIC_SEQ_CST);
        pin.p = p;
    }
    NTSTATUS st = end_fd(o, p, &pin.fd);
    if (st || pin.fd < 0) { tt::NoSuspend ns; pin.release(); return st ? st : ST_PIPE_DISCONNECTED; }
    return 0;
}
/* what poll says of the socket without what the close of this end itself has brought (end_disconnect shuts it down for reads) */
static short own_close(tt_pipe *p, short events) { return __atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) ? events & ~POLLRDHUP : events; }
/* the other end is closed, but its socket is not shut down yet (end_disconnect) */
bool writes_on(tt_pipe *p)
{
    ns_slot *sl = slot_of(p);
    return sl && ((!p->server && __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) != p->gen) || (__atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE) & end_bit(WRITES_ON, !p->server)));
}
bool other_closed(tt_pipe *p, int fd)
{
    struct pollfd pf = { fd, own_close(p, POLLRDHUP), 0 };
    return (poll(&pf, 1, 0) == 1 && (own_close(p, pf.revents) & (POLLHUP | POLLRDHUP | POLLERR | POLLNVAL))) || writes_on(p);
}
/* end of data from the other end: closed (broken), or this client was disconnected */
NTSTATUS eof_status(tt_pipe *p) { return client_dropped(p) ? ST_PIPE_DISCONNECTED : ST_PIPE_BROKEN; }

/* ---- PIB-3: per-direction in-socket serialization and monotonic void-range tracking for byte pipes ---- */
constexpr uint32_t WR_LOCK_CONT = 0x80000000u;
static inline uint32_t pipe_self_tid(void)
{
    if (tt_thread_has_teb()) {
        pid_t t = __atomic_load_n(&tt_current()->tid, __ATOMIC_RELAXED);
        if (t > 0) return (uint32_t)t;
    }
    return (uint32_t)syscall(SYS_gettid);
}
static bool tid_is_dead(pid_t tid)
{
    if (tid <= 0) return true;
    if (kill(tid, 0) < 0 && errno == ESRCH) return true;
    char path[48], buf[256];
    snprintf(path, sizeof path, "/proc/%d/stat", (int)tid);
    int fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT || errno == ESRCH;
    ssize_t n;
    do n = read(fd, buf, sizeof buf - 1); while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    const char *rp = strrchr(buf, ')');
    return rp && rp[1] == ' ' && (rp[2] == 'Z' || rp[2] == 'X');
}
static inline void ds_vlock(dir_stream *ds)
{
    tt_nosuspend_enter();
    const uint32_t my_tid = pipe_self_tid();
    uint32_t z = 0;
    if (__builtin_expect(__atomic_compare_exchange_n(&ds->void_lock, &z, my_tid, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 1))
        return;
    const bool outer_ns = tt_nosuspend > 1;
    uint32_t last_otid = 0;
    uint64_t dead_since = 0;
    uint32_t want = my_tid;
    for (int i = 0; ; i++) {
        uint32_t cur = __atomic_load_n(&ds->void_lock, __ATOMIC_ACQUIRE);
        if (cur == 0) {
            if (__atomic_compare_exchange_n(&ds->void_lock, &cur, want, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                return;
            continue;
        }
        if (i < 64 && !(cur & WR_LOCK_CONT)) { __builtin_ia32_pause(); continue; }
        uint32_t otid = cur & ~WR_LOCK_CONT;
        if (otid != 0) {
            uint64_t now = tt_monotonic_100ns();
            if (otid != last_otid) { last_otid = otid; dead_since = now; }
            else if (now - dead_since >= 500000u /* 50 ms */) {
                dead_since = now;
                if (tid_is_dead((pid_t)otid)) {
                    if (__atomic_compare_exchange_n(&ds->void_lock, &cur, want | (cur & WR_LOCK_CONT), false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                        return;
                    continue;
                }
            }
        }
        if (!(cur & WR_LOCK_CONT)) {
            if (!__atomic_compare_exchange_n(&ds->void_lock, &cur, cur | WR_LOCK_CONT, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                continue;
            cur |= WR_LOCK_CONT;
        }
        want = my_tid | WR_LOCK_CONT;
        struct timespec ts = { 0, 10000000L }; /* 10 ms bounded wait for dead-owner recheck */
        uintptr_t prev_futex = tt_blocked_futex;
        tt_blocked_futex = (uintptr_t)&ds->void_lock | 1u; /* pshared */
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked++;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (!outer_ns && __builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
            tt_ns_blocked--; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_blocked_futex = prev_futex; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_nosuspend_leave();
            tt_nosuspend_enter();
            continue;
        }
        tt_promote_nested_suspend();
        syscall(SYS_futex, &ds->void_lock, FUTEX_WAIT, cur, &ts, nullptr, 0);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked--;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_blocked_futex = prev_futex;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    }
}
static inline void ds_vunlock(dir_stream *ds)
{
    if (__builtin_expect(__atomic_exchange_n(&ds->void_lock, 0u, __ATOMIC_RELEASE) & WR_LOCK_CONT, 0))
        syscall(SYS_futex, &ds->void_lock, FUTEX_WAKE, 1, nullptr, nullptr, 0);
    tt_nosuspend_leave();
}
static inline bool ds_wr_try_lock(dir_stream *ds, uint32_t tid)
{
    uint32_t z = 0;
    return __atomic_compare_exchange_n(&ds->wr_lock, &z, tid, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}
static inline void ds_wr_unlock(dir_stream *ds)
{
    if (__builtin_expect(__atomic_exchange_n(&ds->wr_lock, 0u, __ATOMIC_RELEASE) & WR_LOCK_CONT, 0))
        syscall(SYS_futex, &ds->wr_lock, FUTEX_WAKE, 1, nullptr, nullptr, 0);
}
/* Record cancelled/dead stream range [from, to) in monotonic socket coordinates (strictly sorted, merging only
 * overlapping/adjacent intervals; never overwrites valid data) and expand SO_SNDBUF headroom. */
static void ds_add_void(tt_pipe *p, ns_slot *sl, int dir, int fd, uint64_t from, uint64_t to)
{
    dir_stream *ds = p ? slot_ds(p, dir) : nullptr;
    if (!sl || !ds || to <= from) return;
    const bool from_server = (dir == 0);
    for (int wait_round = 0; ; wait_round++) {
        uint64_t rd = __atomic_load_n(from_server ? &sl->c_rd : &sl->s_rd, __ATOMIC_SEQ_CST);
        if (to <= rd) return;
        if (from < rd) from = rd;
        ds_vlock(ds);
        uint32_t dst = 0;
        uint32_t n = ds->void_n <= STREAM_VOIDS_MAX ? ds->void_n : STREAM_VOIDS_MAX;
        for (uint32_t i = 0; i < n; i++)
            if (ds->voids[i].to > rd) ds->voids[dst++] = ds->voids[i];
        uint32_t ins = 0;
        while (ins < dst && ds->voids[ins].to < from) ins++;
        uint32_t end = ins;
        uint64_t mf = from, mt = to;
        while (end < dst && ds->voids[end].from <= mt) {
            if (ds->voids[end].from < mf) mf = ds->voids[end].from;
            if (ds->voids[end].to > mt) mt = ds->voids[end].to;
            end++;
        }
        if (end > ins) {
            ds->voids[ins] = { mf, mt };
            uint32_t shift = end - ins - 1;
            if (shift) {
                for (uint32_t i = end; i < dst; i++) ds->voids[i - shift] = ds->voids[i];
                dst -= shift;
            }
        } else if (dst < STREAM_VOIDS_MAX) {
            for (uint32_t i = dst; i > ins; i--) ds->voids[i] = ds->voids[i - 1];
            ds->voids[ins] = { mf, mt };
            dst++;
        } else {
            ds->void_n = dst;
            ds_vunlock(ds);
            if ((fd >= 0 && p && other_closed(p, fd)) || wait_round >= 2000) return;
            usleep(500);
            continue;
        }
        ds->void_n = dst;
        __atomic_or_fetch(&sl->c_sqos, end_bit(STREAM_VOID, from_server), __ATOMIC_SEQ_CST);
        ds_vunlock(ds);
        break;
    }
    if (fd >= 0) {
        const int most = 32 << 20;
        __atomic_or_fetch(&sl->c_sqos, end_bit(MANY, from_server), __ATOMIC_SEQ_CST);
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &most, sizeof most);
        __atomic_or_fetch(&sl->c_sqos, end_bit(MANY, from_server), __ATOMIC_SEQ_CST);
    }
    if (p && p->n && (__atomic_load_n(&sl->c_sqos, __ATOMIC_SEQ_CST) & end_bit(FLUSH_OF, from_server)))
        fchmod(p->n->fd, 0600);
}
static uint64_t ds_void_after(tt_pipe *p, ns_slot *sl, int dir, uint64_t rd)
{
    if (!sl || !p) return 0;
    const bool from_server = (dir == 0);
    if (__builtin_expect(!(__atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE) & end_bit(STREAM_VOID, from_server)), 1))
        return 0;
    dir_stream *ds = slot_ds(p, dir);
    if (!ds) return 0;
    ds_vlock(ds);
    uint64_t sum = 0;
    uint32_t n = ds->void_n <= STREAM_VOIDS_MAX ? ds->void_n : STREAM_VOIDS_MAX;
    for (uint32_t i = 0; i < n; i++) {
        if (ds->voids[i].to > rd) {
            uint64_t f = ds->voids[i].from > rd ? ds->voids[i].from : rd;
            sum += ds->voids[i].to - f;
        }
    }
    ds_vunlock(ds);
    return sum;
}
static uint64_t ds_active_pending(tt_pipe *p, ns_slot *sl, int dir)
{
    if (!sl || !p) return 0;
    const bool from_server = (dir == 0);
    if (__builtin_expect(!(__atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE) & end_bit(STREAM_ACTIVE, from_server)), 1))
        return 0;
    dir_stream *ds = slot_ds(p, dir);
    if (!ds) return 0;
    uint32_t wpid = __atomic_load_n(&ds->wr_pid, __ATOMIC_ACQUIRE);
    if (!wpid || (wpid & WR_LOCK_CONT)) return 0;
    uint64_t base = __atomic_load_n(&ds->wr_base, __ATOMIC_ACQUIRE);
    uint64_t sent = __atomic_load_n(&ds->wr_sent, __ATOMIC_ACQUIRE);
    uint64_t tot = __atomic_load_n(&ds->wr_total, __ATOMIC_ACQUIRE);
    if (__atomic_load_n(&ds->wr_pid, __ATOMIC_ACQUIRE) != wpid) return 0;
    return base + tot > sent ? (base + tot - sent) : 0;
}
/* Reader side (p->rl held): detect dead blocking writer and drain any void bytes at current read position;
 * sets *cap_out (if non-null) to max valid bytes before next void range. */
static void stream_drain_voids_locked(tt_pipe *p, int fd, ns_slot *sl, DWORD *cap_out)
{
    if (!sl || p->message) return;
    const bool from_server = !p->server;
    const int dir = from_server ? 0 : 1;
    const uint32_t watch = end_bit(STREAM_VOID, from_server) | end_bit(STREAM_ACTIVE, from_server);
    uint32_t sq = __atomic_load_n(&sl->c_sqos, __ATOMIC_SEQ_CST);
    if (__builtin_expect(!(sq & watch), 1)) return;
    dir_stream *ds = slot_ds(p, dir);
    if (!ds) return;
    if (sq & end_bit(STREAM_ACTIVE, from_server)) {
        uint32_t wpid = __atomic_load_n(&ds->wr_pid, __ATOMIC_ACQUIRE);
        if (wpid && !(wpid & WR_LOCK_CONT) && (other_closed(p, fd) || tid_is_dead((pid_t)wpid))) {
            if (__atomic_compare_exchange_n(&ds->wr_pid, &wpid, wpid | WR_LOCK_CONT, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                uint64_t base = __atomic_load_n(&ds->wr_base, __ATOMIC_ACQUIRE);
                uint64_t sent = __atomic_load_n(&ds->wr_sent, __ATOMIC_ACQUIRE);
                if (sent > base) ds_add_void(p, sl, dir, -1, base, sent);
                __atomic_and_fetch(&sl->c_sqos, ~end_bit(STREAM_ACTIVE, from_server), __ATOMIC_SEQ_CST);
                __atomic_store_n(&ds->wr_pid, 0u, __ATOMIC_RELEASE);
            }
            sq = __atomic_load_n(&sl->c_sqos, __ATOMIC_SEQ_CST);
        }
    }
    if (!(sq & end_bit(STREAM_VOID, from_server))) return;
    char trash[2048];
    for (;;) {
        uint64_t rd = __atomic_load_n(p->server ? &sl->s_rd : &sl->c_rd, __ATOMIC_SEQ_CST);
        uint64_t skip = 0, until = UINT64_MAX;
        ds_vlock(ds);
        uint32_t dst = 0, n = ds->void_n <= STREAM_VOIDS_MAX ? ds->void_n : STREAM_VOIDS_MAX;
        for (uint32_t i = 0; i < n; i++)
            if (ds->voids[i].to > rd) ds->voids[dst++] = ds->voids[i];
        ds->void_n = dst;
        if (dst == 0) {
            __atomic_and_fetch(&sl->c_sqos, ~end_bit(STREAM_VOID, from_server), __ATOMIC_SEQ_CST);
        } else if (rd >= ds->voids[0].from) {
            skip = ds->voids[0].to - rd;
        } else {
            until = ds->voids[0].from - rd;
        }
        ds_vunlock(ds);
        if (skip == 0) {
            if (cap_out && until < (uint64_t)*cap_out) *cap_out = (DWORD)until;
            return;
        }
        size_t chunk = skip > sizeof trash ? sizeof trash : (size_t)skip;
        ssize_t r;
        do r = recv(fd, trash, chunk, MSG_DONTWAIT); while (r < 0 && errno == EINTR);
        if (r > 0) {
            __atomic_add_fetch(p->server ? &sl->s_rd : &sl->c_rd, (uint64_t)r, __ATOMIC_SEQ_CST);
            continue;
        }
        if (r < 0 && errno == ECONNRESET) continue;
        return;   /* EOF or EAGAIN */
    }
}
/* Remaining pipe quota room for the calling end's writes (UINT64_MAX if quota is 0).
 * Waiting cross-process readers supply direct read-buffer capacity beyond the pipe quota Q (as on Windows NPFS). */
uint64_t quota_room(tt_pipe *p)
{
    ns_slot *sl = slot_of(p);
    if (!sl || (!p->server && __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) != p->gen)) return 0;
    const uint32_t q = p->server ? sl->out_size : sl->in_size;
    if (!q) return UINT64_MAX;
    const uint64_t wr = __atomic_load_n(p->server ? &sl->s_wr : &sl->c_wr, __ATOMIC_SEQ_CST);
    const uint64_t rd = __atomic_load_n(p->server ? &sl->c_rd : &sl->s_rd, __ATOMIC_SEQ_CST);
    const uint64_t vd = p->message ? 0 : ds_void_after(p, sl, p->server ? 0 : 1, rd);
    const uint64_t used = wr > rd + vd ? wr - rd - vd : 0;
    const uint64_t prd = __atomic_load_n(slot_rd_pend_bytes(p, p->server ? 1 : 0), __ATOMIC_SEQ_CST);
    const uint64_t cap = (uint64_t)q + prd;
    return used < cap ? (cap - used) : 0;
}
bool quota_needs_wait(tt_pipe *p, size_t rem)
{
    ns_slot *sl = slot_of(p);
    if (!sl || (!p->server && __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) != p->gen)) return false;
    const uint32_t q = p->server ? sl->out_size : sl->in_size;
    if (!q || !rem) return false;
    const uint64_t wr = __atomic_load_n(p->server ? &sl->s_wr : &sl->c_wr, __ATOMIC_SEQ_CST);
    const uint64_t rd = __atomic_load_n(p->server ? &sl->c_rd : &sl->s_rd, __ATOMIC_SEQ_CST);
    const uint64_t vd = p->message ? 0 : ds_void_after(p, sl, p->server ? 0 : 1, rd);
    const uint64_t used = wr > rd + vd ? wr - rd - vd : 0;
    const uint64_t cap = (uint64_t)q + __atomic_load_n(slot_rd_pend_bytes(p, p->server ? 1 : 0), __ATOMIC_SEQ_CST);
    if (p->message) return rem <= cap ? (used + rem > cap) : (used > 0);
    return used >= cap;
}
/* n more bytes fit in the buffer the pipe was made with (a quota of 0: never, unless unread void bytes occupy the socket) */
bool quota_fits(tt_pipe *p, size_t n)
{
    ns_slot *sl = slot_of(p);
    if (!sl || (!p->server && __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) != p->gen)) return false;
    const uint64_t wr = __atomic_load_n(p->server ? &sl->s_wr : &sl->c_wr, __ATOMIC_ACQUIRE), rd = __atomic_load_n(p->server ? &sl->c_rd : &sl->s_rd, __ATOMIC_ACQUIRE);
    const uint64_t vd = p->message ? 0 : ds_void_after(p, sl, p->server ? 0 : 1, rd);
    const uint64_t used = wr > rd + vd ? wr - rd - vd : 0;
    uint32_t q = p->server ? sl->out_size : sl->in_size;
    if (!q && vd) q = 65536u;
    if (!q) return false;
    const uint64_t cap = (uint64_t)q + __atomic_load_n(slot_rd_pend_bytes(p, p->server ? 1 : 0), __ATOMIC_ACQUIRE);
    return used + n <= cap;
}
int8_t g_wmem_cap_ready = 0;
int g_wmem_cap_val = 0;
WINAPI __attribute__((noinline, cold)) int pipe_test_wmem_cap_cold()
{
    const char *h = getenv("TITANIA_TEST_HOOKS"), *v = getenv("TITANIA_TEST_PIPE_WMEM_MAX");
    int cap = h && h[0] == '1' && v ? atoi(v) : 0;
    __atomic_store_n(&g_wmem_cap_val, cap, __ATOMIC_RELAXED);
    __atomic_store_n(&g_wmem_cap_ready, 1, __ATOMIC_RELEASE);
    return cap;
}
int pipe_test_wmem_cap()
{
    if (__builtin_expect(__atomic_load_n(&g_wmem_cap_ready, __ATOMIC_ACQUIRE) != 0, 1))
        return __atomic_load_n(&g_wmem_cap_val, __ATOMIC_RELAXED);
    return pipe_test_wmem_cap_cold();
}
struct spill_hdr { uint64_t head, tail; };
template <class F> ssize_t spill_put(tt_pipe *p, const void *buf, size_t n, bool msg, F retry_put)
{
    ns_slot *sl = slot_of(p);
    if (!sl || !p->n) { errno = EAGAIN; return -1; }
    if (n && !tt_mem_readable(buf, n)) { errno = EFAULT; return -1; }
    const int dir = p->server ? 0 : 1;
    const uint32_t sp_bit = end_bit(SPILL_DATA, p->server);
    guard(p->n);
    const uint64_t gen = p->server ? __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) : p->gen;
    if (!gen || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) != gen) { unguard(p->n); errno = EPIPE; return -1; }
    if (!(__atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE) & sp_bit)) {
        ssize_t rr;
        do rr = retry_put(); while (rr < 0 && errno == EINTR);
        if (rr >= 0 || errno != EAGAIN) { int e = errno; unguard(p->n); errno = e; return rr; }
    }
    std::string path = spill_path(p->n, p->slot, gen, dir);
    int sfd = tt_open_eintr(path.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (sfd < 0) { int e = errno; unguard(p->n); errno = e; return -1; }
    struct stat st = {};
    spill_hdr h = { sizeof(spill_hdr), sizeof(spill_hdr) };
    const bool st_ok = fstat(sfd, &st) == 0;
    const bool fresh = !st_ok || st.st_size == 0;
    if (st_ok && st.st_size >= 0 && (uint64_t)st.st_size >= (uint64_t)sizeof(spill_hdr)) {
        if (!tt_pread_all(sfd, &h, sizeof h, 0) || h.head < sizeof(spill_hdr) || h.tail < h.head)
            h = { sizeof(spill_hdr), sizeof(spill_hdr) };
    }
    uint64_t pos = h.tail;
    const uint64_t hdr_len = msg ? (uint64_t)sizeof(uint32_t) : 0u;
    bool ok = true;
    int we = 0;
    if ((uint64_t)n > (uint64_t)SIZE_MAX - hdr_len || pos > (uint64_t)SIZE_MAX - hdr_len - (uint64_t)n) {
        we = EFBIG;
        ok = false;
    } else {
        /* Back small tmpfs spill files with 4 KB pages instead of 2 MB huge pages (CRS-1);
         * tt_fd_fill has a SEEK_HOLE fast path when already backed. */
        ok = tt_fd_fill(sfd, (size_t)(pos + hdr_len + (uint64_t)n));
        if (!ok) we = errno;
    }
    if (ok && msg) {
        uint32_t mlen = (uint32_t)n;
        ok = tt_pwrite_all(sfd, &mlen, sizeof mlen, pos);
        if (!ok) we = errno;
        pos += sizeof mlen;
    }
    if (ok && n) {
        size_t csz = std::min<size_t>(n, 65536u);
        std::unique_ptr<char[]> chunk(new (std::nothrow) char[csz]);
        if (!chunk) {
            ok = false;
            we = ENOMEM;
        } else {
            for (size_t off = 0; off < n; ) {
                size_t take = std::min<size_t>(n - off, csz);
                if (!tt_peek_copy(chunk.get(), (const char *)buf + off, take)) { ok = false; we = EFAULT; break; }
                if (!tt_pwrite_all(sfd, chunk.get(), take, pos)) { ok = false; we = errno; break; }
                off += take;
                pos += take;
            }
        }
    }
    if (ok) {
        h.tail = pos;
        ok = tt_pwrite_all(sfd, &h, sizeof h, 0);
        if (!ok) we = errno;
    }
    if (!ok && !fresh) (void)!tt_ftruncate_eintr(sfd, st.st_size);
    close(sfd);
    if (!ok && fresh) unlink(path.c_str());
    if (ok) __atomic_or_fetch(&sl->c_sqos, sp_bit, __ATOMIC_SEQ_CST);
    unguard(p->n);
    if (!ok) { errno = we ? we : EIO; return -1; }
    return (ssize_t)n;
}
NTSTATUS spill_read(tt_pipe *p, char *buf, DWORD n, DWORD *got, bool msg_mode)
{
    ns_slot *sl = slot_of(p);
    if (!sl || !p->n) return ST_PENDING;
    const int dir = p->server ? 1 : 0;
    const uint32_t sp_bit = end_bit(SPILL_DATA, !p->server);
    guard(p->n);
    if (!(__atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE) & sp_bit)) { unguard(p->n); return ST_PENDING; }
    const uint64_t gen = p->server ? __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) : p->gen;
    if (!gen || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) != gen) { unguard(p->n); return ST_PENDING; }
    std::string path = spill_path(p->n, p->slot, gen, dir);
    int sfd = tt_open_eintr(path.c_str(), O_RDWR | O_CLOEXEC);
    if (sfd < 0) {
        if (errno == ENOENT) __atomic_and_fetch(&sl->c_sqos, ~sp_bit, __ATOMIC_SEQ_CST);
        unguard(p->n);
        return ST_PENDING;
    }
    spill_hdr h = {};
    if (!tt_pread_all(sfd, &h, sizeof h, 0) || h.head < sizeof(spill_hdr) || h.head >= h.tail) {
        close(sfd);
        unlink(path.c_str());
        __atomic_and_fetch(&sl->c_sqos, ~sp_bit, __ATOMIC_SEQ_CST);
        unguard(p->n);
        return ST_PENDING;
    }
    NTSTATUS st = 0;
    auto stream_to_guest = [&](uint64_t foff, size_t len) -> NTSTATUS {
        if (!len) return 0;
        size_t csz = std::min<size_t>(len, 65536u);
        std::unique_ptr<char[]> chunk(new (std::nothrow) char[csz]);
        if (!chunk) return (NTSTATUS)0xC0000017;
        for (size_t off = 0; off < len; ) {
            size_t take = std::min<size_t>(len - off, csz);
            if (!tt_pread_all(sfd, chunk.get(), take, foff + off)) return ST_IO_DEVICE_ERROR;
            if (!tt_poke_copy(buf + *got + off, chunk.get(), take)) return (NTSTATUS)0xC0000005;
            off += take;
        }
        return 0;
    };
    if (!p->message) {
        if (n == 0) { close(sfd); unguard(p->n); return 0; }
        size_t avail = (size_t)(h.tail - h.head);
        size_t k = std::min<size_t>(avail, (size_t)(n - *got));
        NTSTATUS rst = stream_to_guest(h.head, k);
        if (rst) { close(sfd); unguard(p->n); return rst; }
        h.head += k;
        *got += (DWORD)k;
    } else {
        uint32_t mlen = 0;
        if (h.tail - h.head < sizeof mlen || !tt_pread_all(sfd, &mlen, sizeof mlen, h.head) || h.tail - h.head - sizeof mlen < mlen) {
            close(sfd);
            unlink(path.c_str());
            __atomic_and_fetch(&sl->c_sqos, ~sp_bit, __ATOMIC_SEQ_CST);
            unguard(p->n);
            return ST_PENDING;
        }
        if (n == 0 && mlen) { close(sfd); unguard(p->n); return msg_mode ? ST_BUFFER_OVERFLOW : 0; }
        size_t k = std::min<size_t>(mlen, (size_t)(n - *got));
        tt::TryBuf tail_buf;
        if (mlen > k) {
            size_t tail = mlen - k;
            size_t csz = std::min<size_t>(tail, 65536u);
            std::unique_ptr<char[]> chunk(new (std::nothrow) char[csz]);
            if (!chunk) { close(sfd); unguard(p->n); return (NTSTATUS)0xC0000017; }
            for (size_t off = 0; off < tail; ) {
                size_t take = std::min<size_t>(tail - off, csz);
                if (!tt_pread_all(sfd, chunk.get(), take, h.head + sizeof mlen + k + off)) { close(sfd); unguard(p->n); return ST_IO_DEVICE_ERROR; }
                if (!tail_buf.append(chunk.get(), take)) { close(sfd); unguard(p->n); return (NTSTATUS)0xC0000017; }
                off += take;
            }
        }
        NTSTATUS rst = stream_to_guest(h.head + sizeof mlen, k);
        if (rst) { close(sfd); unguard(p->n); return rst; }
        h.head += sizeof mlen + mlen;
        *got += (DWORD)k;
        if (mlen > k) {
            p->left = std::move(tail_buf);
            p->loff = 0;
            __atomic_or_fetch(&sl->c_sqos, end_bit(HOLDS_REST, p->server), __ATOMIC_SEQ_CST);
            if (msg_mode) st = ST_BUFFER_OVERFLOW;
        }
    }
    if (h.head >= h.tail) {
        close(sfd);
        unlink(path.c_str());
        __atomic_and_fetch(&sl->c_sqos, ~sp_bit, __ATOMIC_SEQ_CST);
    } else {
        if (h.head >= 65536u) {
            size_t rem = (size_t)(h.tail - h.head);
            size_t csz = std::min<size_t>(rem, 65536u);
            std::unique_ptr<char[]> chunk(new (std::nothrow) char[csz]);
            bool moved = chunk != nullptr;
            for (size_t off = 0; moved && off < rem; ) {
                size_t take = std::min<size_t>(rem - off, csz);
                if (!tt_pread_all(sfd, chunk.get(), take, h.head + off) ||
                    !tt_pwrite_all(sfd, chunk.get(), take, sizeof(spill_hdr) + off))
                    moved = false;
                off += take;
            }
            if (moved) {
                h.head = sizeof(spill_hdr);
                h.tail = sizeof(spill_hdr) + rem;
                (void)tt_pwrite_all(sfd, &h, sizeof h, 0);
                (void)!tt_ftruncate_eintr(sfd, (off_t)h.tail);
            } else {
                (void)tt_pwrite_all(sfd, &h, sizeof h, 0);
            }
        } else {
            (void)tt_pwrite_all(sfd, &h, sizeof h, 0);
        }
        close(sfd);
    }
    unguard(p->n);
    return st;
}
DWORD msg_avail_bytes(tt_pipe *p, int q, DWORD msg_hint);
void spill_peek(tt_pipe *p, void *buf, DWORD n, DWORD &got, DWORD &total, DWORD &msg, bool &bad, bool &eof, ULONG &count)
{
    ns_slot *sl = slot_of(p);
    if (!sl || !p->n) return;
    const uint32_t sp_bit = end_bit(SPILL_DATA, !p->server);
    if (!(__atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE) & sp_bit)) return;
    const int dir = p->server ? 1 : 0;
    guard(p->n);
    if (!(__atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE) & sp_bit)) { unguard(p->n); return; }
    const uint64_t gen = p->server ? __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) : p->gen;
    if (!gen || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) != gen) { unguard(p->n); return; }
    std::string path = spill_path(p->n, p->slot, gen, dir);
    int sfd = tt_open_eintr(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (sfd < 0) { unguard(p->n); return; }
    spill_hdr h = {};
    auto peek_copy = [&](uint64_t foff, void *dst, size_t len, DWORD &out_got) {
        size_t csz = std::min<size_t>(len, 65536u);
        std::unique_ptr<char[]> chunk(new (std::nothrow) char[csz]);
        if (!chunk) return;
        for (size_t off = 0; off < len; ) {
            size_t take = std::min<size_t>(len - off, csz);
            if (!tt_pread_all(sfd, chunk.get(), take, foff + off)) return;
            if (!tt_poke_copy((char *)dst + off, chunk.get(), take)) { bad = true; return; }
            off += take;
        }
        out_got += (DWORD)len;
    };
    if (tt_pread_all(sfd, &h, sizeof h, 0) && h.head >= sizeof(spill_hdr) && h.tail > h.head) {
        eof = false;
        if (!p->message) {
            size_t avail = (size_t)(h.tail - h.head);
            if (buf && got < n) {
                size_t k = std::min<size_t>(avail, (size_t)(n - got));
                peek_copy(h.head, (char *)buf + got, k, got);
            }
            uint64_t t64 = (uint64_t)total + avail;
            total = t64 > UINT32_MAX ? UINT32_MAX : (DWORD)t64;
        } else {
            uint64_t pos = h.head;
            bool first = (count == 0);
            while (pos + sizeof(uint32_t) <= h.tail) {
                uint32_t mlen = 0;
                if (!tt_pread_all(sfd, &mlen, sizeof mlen, pos) || h.tail - pos - sizeof mlen < mlen) break;
                count++;
                if (first) {
                    first = false;
                    msg = mlen;
                    if (buf && n && mlen) {
                        size_t k = std::min<size_t>(mlen, n);
                        DWORD tmp_got = 0;
                        peek_copy(pos + sizeof mlen, buf, k, tmp_got);
                        if (tmp_got) got = tmp_got;
                    }
                }
                pos += sizeof mlen + mlen;
            }
            total = msg_avail_bytes(p, 1, msg);
        }
    }
    close(sfd);
    unguard(p->n);
}
/* `put` sends n bytes and does not wait. Linux charges 768 bytes and more for the smallest piece, Windows counts what is in it (26100, run 25
 * HO 2: 256 writes of 16 bytes go into 4096). Enforces exact pipe quota Q (PAN-2 / PCP-13) and spills to a per-direction sidecar file when
 * the host's net.core.wmem_max is too small for the socket to hold all quota-fitting pieces (PAN-1). */
template <class F> [[gnu::always_inline]] inline ssize_t quota_send(tt_pipe *p, int fd, const void *buf, size_t n, F put)
{
    ssize_t r;
    ns_slot *sl = slot_of(p);
    const uint32_t many = end_bit(MANY, p->server), sp_bit = end_bit(SPILL_DATA, p->server);
    if (sl && (p->server || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == p->gen)) {
        if (n && quota_needs_wait(p, n)) {
            if (other_closed(p, fd)) { errno = EPIPE; return -1; }
            errno = EAGAIN;
            return -1;
        }
        const uint32_t sq = __atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE);
        if (__builtin_expect(sq & sp_bit, 0)) {
            if (other_closed(p, fd)) { errno = EPIPE; return -1; }
            return spill_put(p, buf, n, p->message, put);
        }
        if (__builtin_expect(sq & many, 0) && !quota_fits(p, n)) {
            const uint32_t q = p->server ? sl->out_size : sl->in_size;
            pipe_apply_bufsize(fd, p->message, q);
            __atomic_and_fetch(&sl->c_sqos, ~many, __ATOMIC_SEQ_CST);
            pipe_apply_bufsize(fd, p->message, q);
        }
    }
    do r = put(); while (r < 0 && errno == EINTR);
    if (r >= 0 || errno != EAGAIN || !quota_fits(p, n)) return r;
    int most = 32 << 20;   /* (the kernel doubles it) */
    if (int cap = pipe_test_wmem_cap(); cap > 0 && cap < most) most = cap;
    __atomic_or_fetch(&sl->c_sqos, many, __ATOMIC_SEQ_CST);
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &most, sizeof most);
    __atomic_or_fetch(&sl->c_sqos, many, __ATOMIC_SEQ_CST);
    do r = put(); while (r < 0 && errno == EINTR);
    if (r < 0 && errno == EAGAIN && quota_fits(p, n))
        return spill_put(p, buf, n, p->message, put);
    return r;
}

/* A message is one packet of a SOCK_SEQPACKET socket: 4 bytes with its length, then its bytes. A long one is its length alone and
 * the bytes are in a memory file that goes along: whole or not at all, whoever writes at the same time in whatever process, and
 * whichever side is killed (bugs: several packets, with a short message of another writer in between; the rest of a write that was
 * cancelled never came, and the next messages were taken for it). */
constexpr DWORD PIPE_MSG_CHUNK = 65536u;
/* what may be unread before a write of a long message waits: the socket's buffer (pipe_apply_bufsize) */
uint64_t long_room(tt_pipe *p, bool of_server)
{
    ns_slot *sl = slot_of(p);
    const uint32_t q = sl ? (of_server ? sl->out_size : sl->in_size) : 0;
    return 2ull * std::min(std::max(q, 131072u), 1u << 20);
}
void count_sent(tt_pipe *p, uint64_t n)
{
    ns_slot *sl = slot_of(p);
    if (sl && n && (p->server || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == p->gen))
        __atomic_add_fetch(p->server ? &sl->s_wr : &sl->c_wr, n, __ATOMIC_RELEASE);
}
/* A long message on its way. Who waits until it is taken (`waits`) has the end of a pipe: the reader writes a byte to the other when
 * no more than long_room of it is unread, and an end of file says that nobody can read it any more. Until then the message can be taken
 * back (the file is cut off), and it is void when its writer dies: Windows leaves nothing of either, also when a part has been read
 * (26100, run 25 HO 4). The reader seals the file before it says "taken", so both sides agree on what happened. The place in the file is
 * common to both: what has been read of it. */
struct long_msg {
    int mem = -1, told = -1;
    bool waits = false, sent = false;
    uint32_t n = 0;
    uint64_t gen = 0;
    ~long_msg() { drop(); }
    void drop() { if (mem >= 0) close(mem); if (told >= 0) close(told); mem = told = -1; waits = sent = false; n = 0; gen = 0; }
    ssize_t send(tt_pipe *p, int fd, const void *buf, uint32_t size);
    NTSTATUS state()   /* 0: taken, ST_PENDING, ST_PIPE_CLOSING: it never will be */
    {
        char c; ssize_t r;
        if (told < 0) return 0;
        do r = ::read(told, &c, 1); while (r < 0 && errno == EINTR);
        return r == 1 ? 0 : r < 0 && errno == EAGAIN ? ST_PENDING : ST_PIPE_CLOSING;
    }
    /* the write is cancelled: true, and what is unread of it is gone; false: it is taken, the write is done */
    bool take_back(tt_pipe *p)
    {
        if (!sent) return true;
        if (told < 0 || tt_ftruncate_eintr(mem, 0)) return false;
        const uint64_t unread = n - (uint64_t)lseek(mem, 0, SEEK_CUR);
        ns_slot *sl = slot_of(p);
        if (!sl || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) != gen) return true;
        __atomic_or_fetch(&sl->c_sqos, end_bit(TOOK_BACK, p->server), __ATOMIC_SEQ_CST);
        __atomic_sub_fetch(p->server ? &sl->s_wr : &sl->c_wr, unread, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&sl->c_sqos, __ATOMIC_SEQ_CST) & end_bit(FLUSH_OF, p->server)) fchmod(p->n->fd, 0600);
        return true;
    }
};
ssize_t long_msg::send(tt_pipe *p, int fd, const void *buf, uint32_t size)
{
    ns_slot *sl = slot_of(p);
    if (sl && !(p->server ? __atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE) & CLIENT_KNOWS_LONG : __atomic_load_n(&sl->sock_id, __ATOMIC_ACQUIRE) & SERVER_KNOWS_LONG)) {
        errno = ENOMEM;   /* the other end would take it for something else: it fails (1450) */
        return -1;
    }
    if (mem < 0 && ((mem = memfd_create("titania-pipe", MFD_CLOEXEC | MFD_ALLOW_SEALING)) < 0 || !tt_pwrite_all(mem, buf, size, 0))) return -1;
    int ends[2] = { -1, -1 };
    if (waits && sl) {
        const uint64_t wr = __atomic_load_n(p->server ? &sl->s_wr : &sl->c_wr, __ATOMIC_ACQUIRE), rd = __atomic_load_n(p->server ? &sl->c_rd : &sl->s_rd, __ATOMIC_ACQUIRE);
        if ((wr > rd ? wr - rd : 0) + size > long_room(p, p->server) && pipe2(ends, O_CLOEXEC | O_NONBLOCK)) return -1;
    }
    struct iovec iov = { &size, sizeof size };
    const int fds[2] = { mem, ends[1] };
    const ssize_t r = tt_send_fds(fd, &iov, 1, fds, ends[1] >= 0 ? 2 : 1, MSG_NOSIGNAL | MSG_DONTWAIT);
    const int e = errno;
    if (ends[1] >= 0) close(ends[1]);
    if (r >= 0) { told = ends[0]; sent = true; n = size; gen = sl ? __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) : 0; }
    else if (ends[0] >= 0) close(ends[0]);
    errno = e;
    return r;
}
/* one message into the socket: 0 or errno */
int msg_put(tt_pipe *p, int fd, const void *buf, uint32_t n, long_msg &m)
{
    if (n > PIPE_MSG_CHUNK) {
        ns_slot *sl = slot_of(p);
        if (sl && (p->server || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == p->gen)) {
            if (quota_needs_wait(p, n)) return other_closed(p, fd) ? EPIPE : EAGAIN;
            if (__builtin_expect(__atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE) & end_bit(SPILL_DATA, p->server), 0)) {
                if (other_closed(p, fd)) return EPIPE;
                ssize_t r = spill_put(p, buf, n, true, [&] { return m.send(p, fd, buf, n); });
                if (r < 0) return errno ? errno : EIO;
                count_sent(p, n);
                return 0;
            }
        }
        ssize_t r = m.send(p, fd, buf, n);
        if (r < 0) return errno ? errno : EIO;
        count_sent(p, n);
        return 0;
    }
    uint32_t hdr = n;
    struct iovec iov[2] = { { &hdr, sizeof hdr }, { (void *)buf, n } };
    struct msghdr mh = {};
    mh.msg_iov = iov;
    mh.msg_iovlen = n ? 2 : 1;
    ssize_t r = quota_send(p, fd, buf, n, [&] { return sendmsg(fd, &mh, MSG_NOSIGNAL | MSG_DONTWAIT); });
    if (r < 0) return errno ? errno : EIO;
    count_sent(p, n);
    return 0;
}
char *over_buf(tt_pipe *p) { return p->over ? p->over : (p->over = new (std::nothrow) char[PIPE_MSG_CHUNK]); }
/* the long message at the head of the socket, taken out (or, peek, looked at): its length, or -1 and errno. EMFILE: no descriptor is free,
 * it is still there (looked at first; bug: it was gone). EBADMSG: the first part of a long message of an older Titania.
 * 0: another process that has this end took it, and the short one that came instead is p's rest now */
int64_t long_recv(tt_pipe *p, int fd, bool peek, int *mem, int *told)
{
    uint32_t hdr = 0, taken = 0;
    struct iovec iov = { &hdr, sizeof hdr };
    int fds[2] = { -1, -1 }, tfds[2] = { -1, -1 }, n;
    ssize_t r;
    {
        bool reset_retried = false;
        for (;;) {
            r = tt_recv_fds(fd, &iov, 1, fds, 2, &n, MSG_DONTWAIT | MSG_PEEK | MSG_TRUNC);
            if (r < 0 && errno == ECONNRESET && !reset_retried) { reset_retried = true; continue; }
            break;
        }
    }
    if (r < 0) return -1;
    if (!n) { errno = r >= (ssize_t)sizeof hdr && hdr > (size_t)r - sizeof hdr ? EBADMSG : EAGAIN; return -1; }
    if (!peek && !__atomic_load_n(&p->shared, __ATOMIC_ACQUIRE)) {
        ssize_t dr;
        bool reset_retried = false;
        for (;;) {
            dr = recv(fd, &taken, sizeof taken, MSG_DONTWAIT);
            if (dr < 0 && errno == EINTR) continue;
            if (dr < 0 && errno == ECONNRESET && !reset_retried) { reset_retried = true; continue; }
            break;
        }
    }   /* the same one: its descriptors are here */
    else if (!peek) {   /* another process that has this end may have taken that one: what comes now counts */
        close(fds[0]); if (fds[1] >= 0) close(fds[1]);
        fds[0] = fds[1] = -1;
        struct iovec tiov[2] = { { &taken, sizeof taken }, { over_buf(p), PIPE_MSG_CHUNK } };
        ssize_t t = -1;
        if (!tiov[1].iov_base) {
            errno = ENOMEM;
        } else {
            bool reset_retried = false;
            for (;;) {
                t = tt_recv_fds(fd, tiov, 2, tfds, 2, &n, MSG_DONTWAIT);
                if (t < 0 && errno == ECONNRESET && !reset_retried) { reset_retried = true; continue; }
                break;
            }
        }
        if (t < 0 && (errno == EMFILE || errno == ENOMEM)) return -1;
        if (t <= 0) { errno = EAGAIN; return -1; }   /* (0: the end, an empty message has 4 bytes) */
        if (!n) {
            if (!p->left_set(p->over, t > (ssize_t)sizeof taken ? (size_t)t - sizeof taken : 0u)) { errno = ENOMEM; return -1; }
            return 0;
        }
        fds[0] = tfds[0]; fds[1] = tfds[1]; hdr = taken;
    }
    *mem = fds[0]; *told = fds[1];
    return hdr;
}
/* Its other parts would be taken for messages: the connection ends, and what is in the socket goes */
void end_old_peer(int fd)
{
    char c; ssize_t r;
    shutdown(fd, SHUT_RDWR);
    do r = recv(fd, &c, 1, MSG_TRUNC | MSG_DONTWAIT); while (r > 0 || (r < 0 && (errno == EINTR || errno == ECONNRESET)));
}
/* 0: still there; 1: its writer took it back; 2: it died before the message was taken */
int long_void(int mem, int told)
{
    struct stat st;
    if (told < 0) return 0;
    if (!fstat(mem, &st) && !st.st_size) return 1;
    struct pollfd pf = { told, 0, 0 };
    return poll(&pf, 1, 0) == 1 && (pf.revents & POLLERR) ? 2 : 0;
}
void wake_flush(tt_pipe *p, ns_slot *sl);
/* the rest of a message is void: away with it (rl held) */
bool left_void(tt_pipe *p)
{
    const int v = long_void(p->lmem, p->ltold);
    if (!v) return false;
    ns_slot *sl = slot_of(p);
    if (sl && v == 2 && (p->server || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == p->gen))
        __atomic_add_fetch(p->server ? &sl->s_rd : &sl->c_rd, (uint64_t)p->left_size(), __ATOMIC_SEQ_CST);
    p->left_drop();
    if (sl) wake_flush(p, sl);
    return true;
}
/* k bytes of the rest, and when no more than long_room stays the writer may go: 1, 0: it is void, -1: bad buffer */
int left_take(tt_pipe *p, char *to, size_t k)
{
    if (p->lmem < 0) {
        if (k && !tt_poke_copy(to, p->left.data() + p->loff, k)) return -1;
        p->loff += k;
        return 1;
    }
    if (left_void(p)) return 0;
    const bool taken = p->ltold >= 0 && p->left_size() - k <= long_room(p, !p->server);
    if (taken) { fcntl(p->lmem, F_ADD_SEALS, F_SEAL_SHRINK); if (left_void(p)) return 0; }
    tt_vm_cow_materialize(to, k);
    size_t r = 0;
    for (ssize_t x; r < k; r += (size_t)x) {
        do x = read(p->lmem, to + r, k - r); while (x < 0 && errno == EINTR);
        if (x > 0) continue;
        if (left_void(p)) return 0;
        lseek(p->lmem, (off_t)p->moff, SEEK_SET);
        return -1;
    }
    p->moff += k;
    if (taken) p->left_told(true);
    return 1;
}
/* FIONREAD (rl held), after what is void at the head of the pipe is gone */
int unread_bytes(tt_pipe *p, int fd)
{
    for (int q = 0;;) {
        if (ioctl(fd, FIONREAD, &q) < 0) q = 0;
        if (left_void(p)) continue;
        uint32_t hdr = 0;
        int mem, told;
        if (!q || !p->message || p->left_size()) return q;
        ssize_t sz;
        do sz = recv(fd, &hdr, sizeof hdr, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT); while (sz < 0 && errno == EINTR);
        if (sz < (ssize_t)sizeof hdr || hdr <= (size_t)sz - sizeof hdr) return q;
        if (long_recv(p, fd, true, &mem, &told) < 0) {
            if (errno != EBADMSG) return q;
            end_old_peer(fd);
            return 0;
        }
        const int v = long_void(mem, told);
        close(mem);
        if (told >= 0) close(told);
        int64_t len;
        if (!v || (len = long_recv(p, fd, false, &p->lmem, &p->ltold)) < 0) return q;
        p->mlen = (uint64_t)len;
    }
}

/* Exact unread payload bytes on a message pipe from the shared-memory counters (excluding 4-byte headers). */
DWORD msg_avail_bytes(tt_pipe *p, int q, DWORD msg_hint)
{
    ns_slot *sl = slot_of(p);
    bool has_spill = sl && (__atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE) & end_bit(SPILL_DATA, !p->server)) != 0;
    if (!q && !p->left_size() && !has_spill) return 0;
    DWORD total = 0;
    if (sl) {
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

/* p's end takes a message out of the socket that it cannot give away whole: said before it does, so a flush that finds the socket
 * empty knows that something is unread (recv_locked clears it) */
void hold_rest(tt_pipe *p)
{
    ns_slot *sl = slot_of(p);
    if (sl && (p->server || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == p->gen)) __atomic_or_fetch(&sl->c_sqos, end_bit(HOLDS_REST, p->server), __ATOMIC_SEQ_CST);
}
/* One read attempt that never blocks (pipe read lock held). *got counts up. Message read mode returns
 * one message (ST_BUFFER_OVERFLOW with the rest kept when it does not fit); byte mode fills the
 * buffer from as many messages as are there. ST_PENDING: nothing there. */
NTSTATUS recv_locked_body(tt_pipe *p, int fd, char *buf, DWORD n, DWORD *got)
{
    bool msg_mode = p->message && p->read_mode;
    /* AF_UNIX reports a peer that closed with data of ours unread as ECONNRESET once, and a SOCK_SEQPACKET socket
     * reports it before the data still queued for us (bug: the answer the server wrote before it disconnected or
     * closed was lost; a pending read gets it on Windows). Reporting clears the error: read on once. */
    bool reset_seen = false;
    for (;;) {
        if (p->left_size()) {
            size_t k = std::min<size_t>(p->left_size(), (size_t)(n - *got));
            const int r = left_take(p, buf + *got, k);
            if (r < 0) return (msg_mode || !*got) ? (NTSTATUS)0xC0000005 : 0;
            if (!r) continue;
            *got += (DWORD)k;
            if (p->left_size()) return msg_mode ? ST_BUFFER_OVERFLOW : 0;
            p->left_drop();
            if (msg_mode || *got == n) return 0;
        }
        if (!p->message) {
            ns_slot *sl = slot_of(p);
            DWORD cap = n - *got;
            if (sl) stream_drain_voids_locked(p, fd, sl, n ? &cap : nullptr);
            if (n == 0) {
                int q = 0;
                if (ioctl(fd, FIONREAD, &q) == 0 && q > 0) return 0;
                if (sl && (__atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE) & end_bit(SPILL_DATA, !p->server))) return 0;
                struct pollfd pf = { fd, POLLIN | POLLRDHUP, 0 };
                if (poll(&pf, 1, 0) == 1 && (pf.revents & (POLLHUP | POLLRDHUP)))   /* closed: the count is final (eof_recheck) */
                    return (ioctl(fd, FIONREAD, &q) == 0 && q > 0) || (sl && (__atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE) & end_bit(SPILL_DATA, !p->server))) ? 0 : eof_status(p);
                return ST_PENDING;
            }
            if (!cap) cap = n - *got;
            tt_vm_cow_materialize(buf + *got, cap);
            ssize_t r;
            do r = recv(fd, buf + *got, cap, MSG_DONTWAIT); while (r < 0 && errno == EINTR);
            if (r < 0 && errno == ECONNRESET && !reset_seen) { reset_seen = true; continue; }
            if (r > 0) { *got += (DWORD)r; return 0; }
            if (sl && __builtin_expect(__atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE) & end_bit(SPILL_DATA, !p->server), 0) &&
                (r == 0 || errno == EAGAIN || errno == ECONNRESET || errno == EPIPE)) {
                NTSTATUS sst = spill_read(p, buf, n, got, false);
                if (sst != ST_PENDING) return sst;
            }
            if (r == 0) return *got ? 0 : eof_status(p);
            if (errno == EAGAIN) return *got ? 0 : ST_PENDING;
            return *got ? 0 : errno == EFAULT ? (NTSTATUS)0xC0000005 : (errno == ECONNRESET || errno == EPIPE ? eof_status(p) : ST_IO_DEVICE_ERROR);
        }
        uint32_t hdr = 0;
        ssize_t sz;
        do sz = recv(fd, &hdr, sizeof hdr, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT); while (sz < 0 && errno == EINTR);
        if (sz < 0 && errno == ECONNRESET && !reset_seen) { reset_seen = true; continue; }
        if (sz <= 0) {
            ns_slot *sl = slot_of(p);
            if (sl && __builtin_expect(__atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE) & end_bit(SPILL_DATA, !p->server), 0) &&
                (sz == 0 || errno == EAGAIN || errno == ECONNRESET || errno == EPIPE)) {
                NTSTATUS sst = spill_read(p, buf, n, got, msg_mode);
                if (sst != ST_PENDING) {
                    if (sst == 0 && !msg_mode && *got < n) continue;
                    return sst;
                }
            }
        }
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
        if (hdr > pkt_pay) {   /* a long one: its rest, all of it, comes from its file (the top of the loop) */
            if (hdr > n - *got || __atomic_load_n(&p->shared, __ATOMIC_ACQUIRE)) hold_rest(p);
            const int64_t len = long_recv(p, fd, false, &p->lmem, &p->ltold);
            if (len > 0) p->mlen = (uint64_t)len;
            else if (!len) { if (!p->left_size()) return 0; }   /* (an empty message) */
            else if (errno == EMFILE) return *got ? 0 : (NTSTATUS)0xC000009A;   /* (none of the hard limit's descriptors is free) */
            else if (errno == ENOMEM) return *got ? 0 : (NTSTATUS)0xC0000017;   /* STATUS_NO_MEMORY */
            else if (errno == EBADMSG) end_old_peer(fd);
            continue;
        }
        if (n == 0 && pkt_pay) return msg_mode ? ST_BUFFER_OVERFLOW : 0;
        if (__atomic_load_n(&p->shared, __ATOMIC_ACQUIRE)) {   /* another process may have taken the one looked at: what comes now is taken whole (bug: the end of a longer one was lost) */
            struct iovec iov[3] = { { &hdr, sizeof hdr }, { buf + *got, n - *got }, { over_buf(p), PIPE_MSG_CHUNK } };
            int fds[2] = { -1, -1 }, m;
            if (!iov[2].iov_base) return *got ? 0 : (NTSTATUS)0xC000009A;
            hold_rest(p);   /* (recv_locked takes it back) */
            if (n > *got) tt_vm_cow_materialize(buf + *got, n - *got);
            const ssize_t r = tt_recv_fds(fd, iov, 3, fds, 2, &m, MSG_DONTWAIT);
            if (r < 0 && errno == ECONNRESET && !reset_seen) { reset_seen = true; continue; }
            if (r < 0) return *got ? 0 : errno == EAGAIN ? ST_PENDING : errno == EFAULT ? (NTSTATUS)0xC0000005 : errno == EMFILE ? (NTSTATUS)0xC000009A : errno == ECONNRESET || errno == EPIPE ? eof_status(p) : ST_IO_DEVICE_ERROR;
            if (r == 0) return *got ? 0 : eof_status(p);
            if (m) { p->lmem = fds[0]; p->ltold = fds[1]; p->mlen = hdr; continue; }
            const size_t pay = (size_t)r > sizeof hdr ? (size_t)r - sizeof hdr : 0, k = std::min<size_t>(pay, n - *got);
            if (hdr > pay) { end_old_peer(fd); continue; }
            *got += (DWORD)k;
            if (pay > k) {
                if (!p->left_set(p->over, pay - k)) return (NTSTATUS)0xC0000017;
                return msg_mode ? ST_BUFFER_OVERFLOW : 0;
            }
            if (msg_mode || *got == n || !pay) return 0;
            continue;
        }
        if (pkt_pay == 0) {
            ssize_t dr;
            bool reset_retried = false;
            for (;;) {
                dr = recv(fd, &hdr, sizeof hdr, MSG_DONTWAIT);
                if (dr < 0 && errno == EINTR) continue;
                if (dr < 0 && errno == ECONNRESET && !reset_retried) { reset_retried = true; continue; }
                break;
            }
            return 0;
        }
        if (pkt_pay <= n - *got) {
            if (pkt_pay) tt_vm_cow_materialize(buf + *got, pkt_pay);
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
            if (msg_mode || *got == n) return 0;
            continue;
        }
        tt::Malloc<char> tmp((char *)malloc(pkt_pay));
        if (!tmp) return *got ? 0 : (NTSTATUS)0xC0000017;
        hold_rest(p);
        uint32_t dhdr = 0;
        struct iovec iov[2] = { { &dhdr, sizeof dhdr }, { tmp.get(), pkt_pay } };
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
        if (k && !tt_poke_copy(buf + *got, tmp.get(), k)) {
            (void)p->left_set(tmp.get(), got_pay);
            return (msg_mode || !*got) ? (NTSTATUS)0xC0000005 : 0;
        }
        *got += (DWORD)k;
        if (got_pay > k && !p->left_set(tmp.get() + k, got_pay - k)) return (NTSTATUS)0xC0000017;
        if (p->left_size()) return msg_mode ? ST_BUFFER_OVERFLOW : 0;
        if (msg_mode || *got == n) return 0;
        continue;
    }
}
/* p's end has read (rl held): it says whether it holds a rest now, and a FlushFileBuffers may wait for that: when nothing is unread any
 * more it looks again; it watches the namespace file (SidecarWatch). Asked after the count went up, as the flush sets its flag before it
 * looks at the count. */
[[gnu::noinline, gnu::cold]] void wake_flush(tt_pipe *p, ns_slot *sl)
{
    if (!p->server && __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) != p->gen) return;
    const uint32_t flag = end_bit(FLUSH_OF, !p->server), rest = end_bit(HOLDS_REST, p->server), qw = end_bit(QUOTA_WAIT, !p->server);
    if (p->left_size()) __atomic_or_fetch(&sl->c_sqos, rest, __ATOMIC_SEQ_CST);
    else __atomic_and_fetch(&sl->c_sqos, ~rest, __ATOMIC_SEQ_CST);
    bool woke = false;
    if ((__atomic_load_n(&sl->c_sqos, __ATOMIC_SEQ_CST) & qw) && (__atomic_fetch_and(&sl->c_sqos, ~qw, __ATOMIC_SEQ_CST) & qw))
        woke = true;
    const uint64_t wr = __atomic_load_n(p->server ? &sl->c_wr : &sl->s_wr, __ATOMIC_SEQ_CST);
    const uint64_t rd = __atomic_load_n(p->server ? &sl->s_rd : &sl->c_rd, __ATOMIC_SEQ_CST);
    const uint64_t vd = p->message ? 0 : ds_void_after(p, sl, p->server ? 1 : 0, rd);
    if (rd + vd >= wr && (__atomic_fetch_and(&sl->c_sqos, ~flag, __ATOMIC_SEQ_CST) & flag)) woke = true;
    if (woke) fchmod(p->n->fd, 0600);
}
NTSTATUS recv_locked(tt_pipe *p, int fd, char *buf, DWORD n, DWORD *got)
{
    DWORD prev = *got;
    NTSTATUS st = recv_locked_body(p, fd, buf, n, got);
    if (ns_slot *sl = slot_of(p)) {
        DWORD delta = *got > prev ? *got - prev : 0u;
        if (delta) {
            if (p->server || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == p->gen)
                __atomic_add_fetch(p->server ? &sl->s_rd : &sl->c_rd, (uint64_t)delta, __ATOMIC_SEQ_CST);
        }
        if (__builtin_expect((__atomic_load_n(&sl->c_sqos, __ATOMIC_SEQ_CST) & (3 * FLUSH_OF | 3 * HOLDS_REST | 3 * QUOTA_WAIT)) || p->left_size(), 0)) wake_flush(p, sl);
        if (p->server && (st == 0 || st == ST_BUFFER_OVERFLOW))
            __atomic_store_n(&p->read_gen, __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
    }
    return st;
}
/* What a call holds while its thread sleeps in it. TerminateThread, or ExitThread from an APC, ends the thread there and no
 * destructor runs: tt_pipe_thread_gone then calls undo, the newest first (bug: descriptors of later clients stayed open, a write
 * stayed queued, the handle never counted as idle again). Made after what it gives back is held, gone before that is given back. */
struct pipe_hold { uint64_t thread; pipe_hold *prev, *next; void (*gone)(pipe_hold *); };
pthread_mutex_t hold_lock = PTHREAD_MUTEX_INITIALIZER;
pipe_hold *hold_head;   /* hold_lock; read without it for NULL */
template <class F> struct PipeHold : pipe_hold {
    F &undo;
    explicit PipeHold(F &f, bool defer = false) : pipe_hold{ 0, nullptr, nullptr, [](pipe_hold *h) { static_cast<PipeHold *>(h)->undo(); } }, undo(f)
    {
        if (!defer) arm();
    }
    void arm()
    {
        thread = tt_issuer();
        if (!thread) return;
        tt::SysvScopedLock l(hold_lock);
        next = hold_head;
        if (next) next->prev = this;
        __atomic_store_n(&hold_head, (pipe_hold *)this, __ATOMIC_RELEASE);
    }
    void disarm()
    {
        if (!thread) return;
        tt::SysvScopedLock l(hold_lock);
        if (!thread) return;
        if (prev) prev->next = next; else __atomic_store_n(&hold_head, next, __ATOMIC_RELEASE);
        if (next) next->prev = prev;
        prev = next = nullptr;
        thread = 0;
    }
    ~PipeHold() { disarm(); }
    PipeHold(const PipeHold &) = delete;
    PipeHold &operator=(const PipeHold &) = delete;
};
bool hold_unlink(pipe_hold *h)
{
    if (!h || !h->thread) return false;
    tt::SysvScopedLock l(hold_lock);
    if (!h->thread) return false;
    if (h->prev) h->prev->next = h->next; else __atomic_store_n(&hold_head, h->next, __ATOMIC_RELEASE);
    if (h->next) h->next->prev = h->prev;
    h->prev = h->next = nullptr;
    h->thread = 0;
    return true;
}
void hold_thread_gone(uint64_t serial)
{
    while (__atomic_load_n(&hold_head, __ATOMIC_ACQUIRE)) {
        pipe_hold *h;
        {
            tt::SysvScopedLock l(hold_lock);
            for (h = hold_head; h && h->thread != serial; h = h->next) {}
            if (!h) return;
            if (h->prev) h->prev->next = h->next; else __atomic_store_n(&hold_head, h->next, __ATOMIC_RELEASE);
            if (h->next) h->next->prev = h->prev;
            h->prev = h->next = nullptr;
            h->thread = 0;
        }
        h->gone(h);
    }
}
/* block: wait for data without holding the read lock (a peek from another thread does not wait). What arrives
 * while the read waits is the read's, even when the server disconnects right after writing it: Windows completes a
 * pending read at the write, and only data nobody was waiting for goes with DisconnectNamedPipe (bug: a client woken
 * by the answer found the instance disconnected and failed with ERROR_PIPE_NOT_CONNECTED; crashpad's handler
 * answers its registration pipe with WriteFile and DisconnectNamedPipe at once, so Chromium's children ran
 * unregistered). sio: a synchronous handle's wait, which CancelSynchronousIo ends (ST_CANCELLED). */
/* Synchronous poll that wakes on queued user APCs / NtAlertThread when opened with FILE_SYNCHRONOUS_IO_ALERT. */
/* Per-thread cached eventfds for alertable synchronous pipe waits, registered in a process list
 * so tt_pipe_thread_gone() closes them on both normal thread exit and TerminateThread (zero FD leak). */
struct PipeEfdSlot {
    uint64_t serial = 0;
    int sio_fd = -1;
    int mqw_fd = -1;
    PipeEfdSlot *prev = nullptr, *next = nullptr;
};
static pthread_mutex_t g_pipe_efd_lock = PTHREAD_MUTEX_INITIALIZER;
static PipeEfdSlot *g_pipe_efd_head = nullptr;
static uint32_t g_pipe_efd_count = 0;
static thread_local PipeEfdSlot *tl_pipe_efd = nullptr;

static PipeEfdSlot *pipe_efd_slot_get(bool create)
{
    uint64_t serial = tt_issuer();
    if (!serial) return nullptr;
    PipeEfdSlot *s = tl_pipe_efd;
    if (s) return s;
    if (!create || tt_unwind_ending || tt_nosuspend) return nullptr;
    s = new (std::nothrow) PipeEfdSlot();
    if (!s) return nullptr;
    s->serial = serial;
    {
        tt::SysvScopedLock l(g_pipe_efd_lock);
        s->next = g_pipe_efd_head;
        if (g_pipe_efd_head) g_pipe_efd_head->prev = s;
        g_pipe_efd_head = s;
        __atomic_add_fetch(&g_pipe_efd_count, 1u, __ATOMIC_RELEASE);
    }
    tl_pipe_efd = s;
    return s;
}
static int pipe_efd_take(bool mqw)
{
    PipeEfdSlot *s = pipe_efd_slot_get(false);
    if (!s) return -1;
    return __atomic_exchange_n(mqw ? &s->mqw_fd : &s->sio_fd, -1, __ATOMIC_ACQ_REL);
}
static void pipe_efd_put(bool mqw, int fd)
{
    if (fd < 0) return;
    PipeEfdSlot *s = pipe_efd_slot_get(true);
    if (!s) { close(fd); return; }
    pipe_efd_drain(fd);
    int expected = -1;
    if (!__atomic_compare_exchange_n(mqw ? &s->mqw_fd : &s->sio_fd, &expected, fd, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        close(fd);
}
static void pipe_efd_thread_gone(uint64_t serial)
{
    if (!serial || !__atomic_load_n(&g_pipe_efd_count, __ATOMIC_ACQUIRE)) return;
    PipeEfdSlot *found = nullptr;
    {
        tt::SysvScopedLock l(g_pipe_efd_lock);
        for (PipeEfdSlot *s = g_pipe_efd_head; s; s = s->next) {
            if (s->serial == serial) {
                if (s->prev) s->prev->next = s->next; else g_pipe_efd_head = s->next;
                if (s->next) s->next->prev = s->prev;
                s->prev = s->next = nullptr;
                __atomic_sub_fetch(&g_pipe_efd_count, 1u, __ATOMIC_RELEASE);
                found = s;
                break;
            }
        }
    }
    if (!found) return;
    if (tt_issuer() == serial) tl_pipe_efd = nullptr;
    int f0 = __atomic_exchange_n(&found->sio_fd, -1, __ATOMIC_ACQ_REL);
    int f1 = __atomic_exchange_n(&found->mqw_fd, -1, __ATOMIC_ACQ_REL);
    if (f0 >= 0) close(f0);
    if (f1 >= 0) close(f1);
    delete found;
}

int pipe_sio_poll_n(tt::SyncIo &sio, bool alertable, struct pollfd *pfs, size_t nfds, int timeout_ms)
{
    if (!alertable || nfds > 3) return sio.poll(pfs, nfds, timeout_ms);
    tt_thread *me = tt_current();
    if (!me) return sio.poll(pfs, nfds, timeout_ms);
    auto has_alert = [&]() -> bool {
        return tt_apc_due(me) ||
               __atomic_load_n(&me->user_alerted, __ATOMIC_ACQUIRE) != 0;
    };
    auto consume_alert = [&]() -> bool {
        if (tt_apc_due(me) ||
            __atomic_exchange_n(&me->user_alerted, 0, __ATOMIC_ACQ_REL)) {
            tt_run_apcs();
            return true;
        }
        return false;
    };
    if (consume_alert()) { errno = ECANCELED; return -1; }
    int efd = -1;
    int prev = 0;
    auto disarm = [&](bool fwd_prev, bool recycle) {
        if (efd < 0) return;
        int f = efd;
        efd = -1;
        __atomic_store_n(&me->msg_wake_fd1, prev, __ATOMIC_SEQ_CST);
        for (unsigned spins = 0; __atomic_load_n(&me->msg_wake_busy, __ATOMIC_SEQ_CST); ++spins) {
            if (spins < 64) {
                __builtin_ia32_pause();
            } else if (spins < 128) {
                sched_yield();
            } else {
                struct timespec ts = { 0, 50000 }; /* 50 us */
                nanosleep(&ts, nullptr);
            }
        }
        if (recycle) pipe_efd_put(false, f);
        else close(f);
        if (fwd_prev && prev > 0) pipe_efd_signal(prev - 1);
    };
    auto undo = [&]() { disarm(false, false); };
    std::optional<PipeHold<decltype(undo)>> hold;
    tt_wait_q_hook poll_wh;
    bool poll_wh_on = false;
    struct PollWhCtx {
        pipe_hold *ph;
        void (*fn)(void *);
        void *env;
    } poll_wh_ctx = { nullptr, [](void *e) { (*static_cast<decltype(undo) *>(e))(); }, &undo };
    auto poll_wh_cancel = [](void *cp) {
        auto *c = (PollWhCtx *)cp;
        if (c->ph && hold_unlink(c->ph)) c->fn(c->env);
    };
    struct PollWhPop {
        tt_wait_q_hook *h; bool *on;
        ~PollWhPop() { if (*on) { *on = false; tt_wait_q_pop(h); } }
    } poll_wh_pop = { &poll_wh, &poll_wh_on };
    auto pop_poll_wh = [&]() { if (poll_wh_on) { poll_wh_on = false; tt_wait_q_pop(&poll_wh); } };
    pipe_efd_slot_get(true);
    tt::UnwindUndo efd_u(nullptr, [](void *p) {
        int f = (int)(intptr_t)p - 1;
        if (f >= 0) close(f);
    }, /*at_end=*/true);
    efd = pipe_efd_take(false);
    if (efd < 0) efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (efd < 0) { efd_u.end(); return sio.poll(pfs, nfds, timeout_ms); }
    efd_u.held((void *)(intptr_t)(efd + 1));
    bool alert_early = false;
    {
        tt::NoSuspend ns;
        efd_u.end();
        prev = __atomic_exchange_n(&me->msg_wake_fd1, efd + 1, __ATOMIC_SEQ_CST);
        if (has_alert()) {
            disarm(false, true);
            alert_early = true;
        } else {
            hold.emplace(undo);
            poll_wh_ctx.ph = &*hold;
            tt_wait_q_push(&poll_wh, poll_wh_cancel, &poll_wh_ctx);
            poll_wh_on = true;
        }
    }
    if (alert_early) {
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
                for (size_t i = 0; i < nfds; i++) pfs[i].revents = 0;
                { tt::NoSuspend ns; pop_poll_wh(); hold.reset(); disarm(false, true); }
                return 0;
            }
            uint64_t diff_ms = (deadline_ns - now_ns + 999999ull) / 1000000ull;
            rem = diff_ms > 0x7FFFFFFFull ? 0x7FFFFFFF : (int)diff_ms;
        }
        struct pollfd apfs[4];
        for (size_t i = 0; i < nfds; i++) apfs[i] = pfs[i];
        apfs[nfds] = { efd, POLLIN, 0 };
        int r = sio.poll(apfs, nfds + 1, rem);
        int saved_err = errno;
        bool any_user = false;
        for (size_t i = 0; i < nfds; i++) {
            pfs[i].revents = apfs[i].revents;
            if (apfs[i].revents) any_user = true;
        }
        if (r > 0 && !any_user && (apfs[nfds].revents & POLLIN)) {
            pipe_efd_drain(efd);
            if (has_alert()) {
                { tt::NoSuspend ns; pop_poll_wh(); hold.reset(); disarm(false, true); }
                consume_alert();
                errno = ECANCELED;
                return -1;
            }
            /* Non-APC wake (e.g. PostMessage): forward to outer wake fd and keep waiting. */
            if (prev > 0) pipe_efd_signal(prev - 1);
            continue;
        }
        { tt::NoSuspend ns; pop_poll_wh(); hold.reset(); disarm(r >= 0 && (apfs[nfds].revents & POLLIN), true); }
        if ((r >= 0 ? !any_user : (saved_err == EINTR && !sio.cancelled())) && consume_alert()) {
            errno = ECANCELED;
            return -1;
        }
        errno = saved_err;
        return r;
    }
}
int pipe_sio_poll(tt::SyncIo &sio, bool alertable, struct pollfd *pf, int timeout_ms)
{
    return pipe_sio_poll_n(sio, alertable, pf, 1, timeout_ms);
}

}
static bool xpw_try_read(tt_pipe *p, void *buf, DWORD n, DWORD *got, NTSTATUS *st_out);
static bool xpw_write_busy(tt_pipe *p);
static inline void atomic_dec_sat(uint32_t *v)
{
    uint32_t cur = __atomic_load_n(v, __ATOMIC_ACQUIRE);
    while (cur > 0 && !__atomic_compare_exchange_n(v, &cur, cur - 1u, false, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) {}
}
static inline void atomic_sub_sat64(uint64_t *v, uint64_t d)
{
    if (!d) return;
    uint64_t cur = __atomic_load_n(v, __ATOMIC_ACQUIRE);
    while (cur > 0 && !__atomic_compare_exchange_n(v, &cur, cur > d ? cur - d : 0ull, false, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) {}
}
/* A read of p's end sleeps, or pends: until it is over no write of the other end takes a sidecar, whose data the read's socket does not
 * tell of (xpw_try_start_write looks at the count after it has published one, the read at the sidecar after it has counted itself),
 * and the writer may send up to the waiting reader's buffer size beyond the pipe quota Q.
 * What has to go back when it is over: the connection, 0 for none. A killed process leaves its count until the next client: no sidecar. */
static uint64_t rd_pend_add(tt_pipe *p, DWORD n)
{
    ns_slot *sl = slot_of(p);
    const uint64_t g = sl ? __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) : 0;
    if (!g || (!p->server && g != p->gen)) return 0;
    if (n) __atomic_add_fetch(slot_rd_pend_bytes(p, p->server ? 0 : 1), (uint64_t)n, __ATOMIC_SEQ_CST);
    __atomic_add_fetch(p->server ? &sl->s_rd_pend : &sl->c_rd_pend, 1u, __ATOMIC_SEQ_CST);
    return g;
}
static void rd_pend_drop(tt_pipe *p, uint64_t gen, DWORD n)
{
    ns_slot *sl = gen ? slot_of(p) : nullptr;
    if (sl && __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == gen) {
        if (n) atomic_sub_sat64(slot_rd_pend_bytes(p, p->server ? 0 : 1), (uint64_t)n);
        atomic_dec_sat(p->server ? &sl->s_rd_pend : &sl->c_rd_pend);
    }
}
namespace {
/* What waits for the end of a sidecar, or for the reads of another process, watches the pipe's namespace file, which whoever clears the
 * sidecar or reads the last byte touches. All share the process' one inotify instance
 * (a user has as few as 128): whoever finds it readable empties it and wakes all of them, each through its own eventfd,
 * because a poll that looks again after that finds the instance empty and sleeps on. */
struct side_wait { const tt_pipe *p; int fd; uint64_t thread; };
pthread_mutex_t side_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<side_wait> side_waits;   /* side_lock */
uint32_t side_count;                 /* atomic: their number */
int side_ino = -1;
uint32_t xpw_side_waiters = 0;       /* atomic: active xpw reactor ops watching side_ino */
void xpw_reactor_wake_side();
/* p: the waits of this pipe, NULL: all, when the instance has something to tell (under the lock: a thread that is
 * suspended or ended between the two would keep it from the others) */
void side_wake_impl(const tt_pipe *p, bool wake_reactor)
{
    char ev[1024]; ssize_t r; bool any = p;
    {
        tt::SysvScopedLock l(side_lock);
        while (!p && ((r = ::read(side_ino, ev, sizeof ev)) > 0 || (r < 0 && errno == EINTR))) any = true;
        for (const side_wait &s : side_waits) if (any && (!p || s.p == p)) pipe_efd_signal(s.fd);
    }
    if (wake_reactor && any && __atomic_load_n(&xpw_side_waiters, __ATOMIC_ACQUIRE))
        xpw_reactor_wake_side();
}
void side_wake(const tt_pipe *p) { side_wake_impl(p, true); }
bool xpw_side_watch_add(const tt_pipe *p)
{
    if (!p || !p->n || p->n->fd < 0) return false;
    char path[32]; snprintf(path, sizeof path, "/proc/self/fd/%d", p->n->fd);
    tt::SysvScopedLock l(side_lock);
    if (side_ino < 0) __atomic_store_n(&side_ino, inotify_init1(IN_NONBLOCK | IN_CLOEXEC), __ATOMIC_RELEASE);
    return side_ino >= 0 && inotify_add_watch(side_ino, path, IN_ATTRIB) >= 0;
}
/* those of a descriptor, or of a thread that TerminateThread ended */
void side_drop(int fd, uint64_t thread)
{
    tt::SysvScopedLock l(side_lock);
    for (size_t i = side_waits.size(); i--; ) if (side_waits[i].fd == fd || (thread && side_waits[i].thread == thread)) {
        close(side_waits[i].fd);
        side_waits[i] = side_waits.back();
        side_waits.pop_back();
        __atomic_sub_fetch(&side_count, 1, __ATOMIC_RELEASE);
    }
}
struct SidecarWatch {
    int fd = -1;
    bool open(const tt_pipe *p)
    {
        char path[32]; snprintf(path, sizeof path, "/proc/self/fd/%d", p->n->fd);
        tt::SysvScopedLock l(side_lock);
        if (side_ino < 0) __atomic_store_n(&side_ino, inotify_init1(IN_NONBLOCK | IN_CLOEXEC), __ATOMIC_RELEASE);
        if (side_ino < 0 || inotify_add_watch(side_ino, path, IN_ATTRIB) < 0 ||
            !tt::try_vec_grow(side_waits, side_waits.size() + 1) ||
            (fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)) < 0) return false;
        side_waits.push_back({ p, fd, tt_issuer() });
        __atomic_add_fetch(&side_count, 1, __ATOMIC_SEQ_CST);
        return true;
    }
    void woke(bool ino)
    {
        uint64_t v; ssize_t r;
        if (ino) side_wake(nullptr);
        do r = ::read(fd, &v, sizeof v); while (r < 0 && errno == EINTR);
    }
    ~SidecarWatch() { if (fd >= 0) side_drop(fd, 0); }
};
/* A write that waits until the pipe's sidecar is over (queue: and this process' writes behind it): the time for its next poll,
 * 0 when it has to look again first. Whoever clears a sidecar with bit 3 set touches the namespace
 * file (xpw_clear), the end of the queue calls side_wake. (Bug: 200 looks a second for as long as the other end read nothing.)
 * Another process that is killed tells nobody that its sidecar is over: a look once a second. */
int side_ms(tt_pipe *p, SidecarWatch &side, int &looks, bool queue)
{
    if (side.fd < 0) {
        if (++looks <= 20) return 5;
        looks = 0;
        return side.open(p) ? 0 : 5;
    }
    ns_slot *sl = slot_of(p);
    uint32_t f = __atomic_load_n(&sl->pw_flags, __ATOMIC_SEQ_CST);
    while ((f & 10u) == 2u && !__atomic_compare_exchange_n(&sl->pw_flags, &f, f | 8u, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {}
    if (!(f & 2u)) return queue && __atomic_load_n(&p->xpw_busy, __ATOMIC_SEQ_CST) ? 1000 : 0;
    return __atomic_load_n(&sl->pw_pid, __ATOMIC_ACQUIRE) == (uint32_t)tt_self_pid() ? -1 : 1000;
}
NTSTATUS pipe_recv(tt_pipe *p, int fd, void *buf, DWORD n, bool block, DWORD *got, bool sio_on = false, tt_object *owner = nullptr)
{
    tt_sio_on on(sio_on && block ? owner : nullptr);   /* CancelIoEx(h, NULL) reaches the wait */
    tt::SyncIo sio(sio_on);
    bool marked_busy = false;
    struct Asleep {   /* counted as a read that sleeps */
        tt_pipe *p;
        DWORD n;
        bool on = false;
        uint64_t gen = 0;
        void end() { if (on) { on = false; __atomic_sub_fetch(&p->sleepers, 1u, __ATOMIC_RELEASE); rd_pend_drop(p, gen, n); } }
        ~Asleep() { end(); }
    } asleep = { p, n };
    struct SyncBusyGuard {
        tt_object *o;
        bool *on;
        ~SyncBusyGuard() { if (*on && o) tt_pipe_transfer_done(o); }
    } busy_guard = { owner, &marked_busy };
    auto undo = [&]() { asleep.end(); if (marked_busy) tt_pipe_transfer_done(owner); pipe_fd_unref(p); };   /* (the caller's pin) */
    std::optional<PipeHold<decltype(undo)>> hold;
    for (;;) {
        if (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd) return ST_PIPE_DISCONNECTED;
        /* Drain p->left and AF_UNIX before checking cross-process xpw sidecar so FIFO is never inverted. */
        NTSTATUS st;
        {
            tt::SysvScopedLock l(p->rl);
            st = recv_locked(p, fd, (char *)buf, n, got);
            if (st == ST_PENDING && block && !asleep.on) {
                asleep.on = true;
                __atomic_add_fetch(&p->sleepers, 1u, __ATOMIC_RELAXED);
                if (p->rest_fd < 0) p->rest_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
            }
            /* a rest stays here, where the poll of another read that sleeps does not see it: wake it (bug: it slept on) */
            const bool rest = p->left_size() && __atomic_load_n(&p->sleepers, __ATOMIC_ACQUIRE) > asleep.on;
            if (p->rest_fd >= 0 && rest != p->rest_told && (rest || !p->left_size())) {   /* (for all that sleep, until it is gone: the first may be suspended) */
                if (rest ? pipe_efd_signal(p->rest_fd) : pipe_efd_drain(p->rest_fd))
                    p->rest_told = rest;
            }
        }
        if (st != ST_PENDING) {
            if (st == ST_PIPE_BROKEN && owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd) return ST_PIPE_DISCONNECTED;
            return st;
        }
        if (block && !hold) hold.emplace(undo);
        if (asleep.on && !asleep.gen) asleep.gen = rd_pend_add(p, n);
        {
            NTSTATUS xst = 0;
            if (::xpw_try_read(p, buf, n, got, &xst)) return xst;
        }
        if (!block) return st;
        if (client_dropped(p) || (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd)) return ST_PIPE_DISCONNECTED;   /* dropped with nothing for us */
        if (sio_on && owner && !marked_busy) { tt_pipe_transfer_pends(owner); marked_busy = true; }
        struct pollfd pfs[2] = { { fd, POLLIN | POLLRDHUP, 0 }, { p->rest_fd, POLLIN, 0 } }, &pf = pfs[0];
        if (pipe_sio_poll_n(sio, sio_on && p->alertable, pfs, 2, p->rest_fd < 0 ? 5 : -1) < 0) { if (errno == ECANCELED) return ST_CANCELLED; if (errno != EINTR) return ST_IO_DEVICE_ERROR; }
        if ((pf.revents & POLLNVAL) || (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd)) return ST_PIPE_DISCONNECTED;   /* DisconnectNamedPipe from another thread */
    }
}
/* the free part of the buffer a PIPE_NOWAIT write goes to: the quota of what the other end has not read (the
 * server's out size for what the server writes, its in size for the client's); none while the other end is gone,
 * so that the send reports it. shortcut: a quota of 0 (Windows: the system default) and the socket buffer limit
 * nothing here, and a read the other end waits in does not take the write beyond the quota as on Windows. */
static DWORD nowait_room(tt_pipe *p, int fd)
{
    if (::xpw_write_busy(p)) return 0;
    ns_slot *sl = slot_of(p);
    uint32_t quota = sl ? (p->server ? sl->out_size : sl->in_size) : 0;
    struct pollfd pf = { fd, 0, 0 };
    if (!quota || writes_on(p) || (poll(&pf, 1, 0) == 1 && (pf.revents & (POLLHUP | POLLERR | POLLNVAL)))) return UINT32_MAX;
    uint64_t wr = __atomic_load_n(p->server ? &sl->s_wr : &sl->c_wr, __ATOMIC_ACQUIRE);
    uint64_t rd = __atomic_load_n(p->server ? &sl->c_rd : &sl->s_rd, __ATOMIC_ACQUIRE);
    uint64_t vd = p->message ? 0 : ds_void_after(p, sl, p->server ? 0 : 1, rd);
    uint64_t used = wr > rd + vd ? wr - rd - vd : 0;
    return used >= quota ? 0 : (DWORD)(quota - used);
}
/* a blocking send waits for room in poll (sio as in pipe_recv; cancelled: ST_CANCELLED, of a byte pipe the part that is sent stays
 * written). drain_msg (not blocking): a long message that waits to be taken is there, ST_PENDING. PIPE_NOWAIT, as on Windows (npfs
 * NpCommonWrite): a write that does not fit in the buffer is not written at all, in byte and message mode alike, and succeeds with 0
 * bytes (bug: a write larger than the buffer was written, so a program never saw a write without progress) */
}
static uint64_t peer_pending_read_bytes(tt_pipe *p);
static bool long_fits(tt_pipe *p, size_t n);
namespace {
NTSTATUS pipe_send(tt_pipe *p, int fd, const void *buf, DWORD n, bool block, DWORD *done, bool sio_on = false, tt_object *owner = nullptr, bool xpw_drain = false, long_msg *drain_msg = nullptr)
{
    if (client_dropped(p) || (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd)) return ST_PIPE_DISCONNECTED;
    if (!xpw_drain && !block && ::xpw_write_busy(p)) {
        if (p->nowait) return 0;
        return ST_PENDING;
    }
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
    if (!block && p->nowait && p->message && n > PIPE_MSG_CHUNK && !::long_fits(p, n)) return 0;
    const char *b = (const char *)buf;
    if (!p->server && p->n && p->slot >= 0) {
        if (ns_slot *sl = slot_of(p)) {
            if (__atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == p->gen) {
                uint32_t q = __atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE);
                if (!(q & SQOS_STATIC)) {
                    bool xproc = __atomic_load_n(&sl->server_pid, __ATOMIC_ACQUIRE) != (uint32_t)tt_self_pid() || (q & (3u * SHARED_END)) != 0;
                    publish_client_token(p->n, p->slot, p->gen, q, xproc, &p->cap_tok_serial, &p->cap_tok_gen);
                }
            }
        }
    }
    tt_sio_on on(sio_on && block ? owner : nullptr);
    tt::SyncIo sio(sio_on);
    /* the other end goes away: ERROR_NO_DATA for a write that finds it gone, ERROR_BROKEN_PIPE for one that waited or has
     * written a part (Win11 26100: q1440.broken.write.*.sync.other_end_closed; bug: always the first) */
    bool waited = false;
    long_msg own, &m = drain_msg ? *drain_msg : own;
    ns_slot *ds_sl = nullptr;
    int ds_dir = p->server ? 0 : 1;
    bool ds_locked = false, ds_active = false, ds_completed = false, ds_ns_held = false;
    uint64_t ds_base = 0;
    auto ds_abort = [&]() {
        if (ds_locked) {
            dir_stream *ds = slot_ds(p, ds_dir);
            if (ds_active || (block && !ds_completed && *done > 0)) {
                uint64_t sent_to = ds_base + *done;
                if (block && !ds_completed && *done > 0) {
                    ds_add_void(p, ds_sl, ds_dir, fd, ds_base, sent_to);
                    *done = 0;
                }
                if (ds_active) {
                    __atomic_and_fetch(&ds_sl->c_sqos, ~end_bit(STREAM_ACTIVE, p->server), __ATOMIC_SEQ_CST);
                    __atomic_store_n(&ds->wr_pid, 0u, __ATOMIC_RELEASE);
                    ds_active = false;
                }
            }
            ds_locked = false;
            ds_wr_unlock(ds);
        }
        if (ds_ns_held) {
            ds_ns_held = false;
            tt_nosuspend_leave();
        }
    };
    struct DsGuard {
        decltype(ds_abort) &abort_fn;
        ~DsGuard() { abort_fn(); }
    } ds_guard{ ds_abort };
    uint32_t msg_qw = 0;
    uint64_t msg_qw_gen = 0;
    tt_pipe::msg_w_waiter mqw;
    bool in_mqw = false;
    tt_wait_q_hook mqw_wh;
    auto msg_qw_clear = [&]() {
        if (msg_qw) {
            if (ns_slot *sl = slot_of(p); sl && __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == msg_qw_gen) {
                uint32_t *cell = slot_qw_bytes(p, p->server ? 0 : 1);
                uint32_t cur = __atomic_load_n(cell, __ATOMIC_ACQUIRE);
                while (cur > 0 && !__atomic_compare_exchange_n(cell, &cur, cur > msg_qw ? cur - msg_qw : 0u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
            }
            msg_qw = 0;
        }
    };
    auto msg_wq_unlink_locked = [&]() {
        if (!mqw.linked) return;
        bool was_front = (p->msg_wq_head == &mqw);
        if (mqw.prev) mqw.prev->next = mqw.next; else p->msg_wq_head = mqw.next;
        if (mqw.next) mqw.next->prev = mqw.prev; else p->msg_wq_tail = mqw.prev;
        mqw.prev = mqw.next = nullptr;
        mqw.linked = false;
        __atomic_sub_fetch(&p->msg_wq_n, 1u, __ATOMIC_RELEASE);
        if (was_front && p->msg_wq_head && p->msg_wq_head->efd >= 0)
            pipe_efd_signal(p->msg_wq_head->efd);
    };
    auto msg_wq_leave = [&](bool recycle) {
        if (!in_mqw) return;
        in_mqw = false;
        {
            tt::SysvScopedLock l(p->fd_lock);
            msg_wq_unlink_locked();
        }
        if (mqw.efd >= 0) {
            int f = mqw.efd;
            mqw.efd = -1;
            if (recycle) pipe_efd_put(true, f);
            else close(f);
        }
    };
    auto undo = [&]() { msg_qw_clear(); msg_wq_leave(false); ds_abort(); m.take_back(p); m.drop(); pipe_fd_unref(p); };   /* the caller's pin */
    struct MsgQwGuard { decltype(msg_qw_clear) &qw; decltype(msg_wq_leave) &wq; ~MsgQwGuard() { qw(); wq(true); } } msg_qw_guard{ msg_qw_clear, msg_wq_leave };
    std::optional<PipeHold<decltype(undo)>> hold;
    bool mqw_wh_on = false;
    tt_thread *self_th = tt_thread_has_teb() ? tt_current() : nullptr;
    /* Async-signal-safe wait_q cancel for SetThreadContext / SEH / longjmp / TerminateThread in pipe_write (SIB-H16W-7). */
    auto mqw_unwind = [&]() {
        msg_qw_clear();
        if (in_mqw) {
            in_mqw = false;
            {
                tt::SysvScopedLock l(p->fd_lock);
                msg_wq_unlink_locked();
            }
            if (mqw.efd >= 0) { close(mqw.efd); mqw.efd = -1; }
        }
        ds_abort();
        m.take_back(p);
        m.drop();
        bool dropped_hold = hold && hold_unlink(&*hold);
        tt_sio_on_unlink(&on);
        if (sio_on && self_th) tt_sio_drop(self_th);
        if (dropped_hold) pipe_fd_unref_async(p);
    };
    struct MqwWhCtx { void (*fn)(void *); void *env; } mqw_wh_ctx = {
        [](void *e) { (*static_cast<decltype(mqw_unwind) *>(e))(); }, &mqw_unwind
    };
    auto mqw_wh_cancel = [](void *cp) { auto *c = (MqwWhCtx *)cp; c->fn(c->env); };
    struct MqwWhPop { tt_wait_q_hook *h; bool *on; ~MqwWhPop() { if (*on) { *on = false; tt_wait_q_pop(h); } } } mqw_wh_pop = { &mqw_wh, &mqw_wh_on };
    auto hold_on = [&]() {
        if (!hold) {
            tt::NoSuspend ns;
            hold.emplace(undo);
            tt_wait_q_push(&mqw_wh, mqw_wh_cancel, &mqw_wh_ctx);
            mqw_wh_on = true;
        }
    };
    auto gone = [&]() { return client_dropped(p) ? ST_PIPE_DISCONNECTED : (waited || (block && *done)) ? ST_PIPE_BROKEN : ST_PIPE_CLOSING; };
    auto msg_wq_enter = [&]() -> NTSTATUS {
        if (in_mqw) return 0;
        hold_on();
        pipe_efd_slot_get(true);
        bool is_front = false;
        int efd = -1;
        tt::UnwindUndo efd_u(nullptr, [](void *p) {
            int f = (int)(intptr_t)p - 1;
            if (f >= 0) close(f);
        }, /*at_end=*/true);
        for (;;) {
            {
                tt::NoSuspend ns;
                tt::SysvScopedLock l(p->fd_lock);
                if (!p->msg_wq_tail) {
                    /* Uncontended front writer: no eventfd needed since nobody will ever signal us. */
                    mqw.efd = -1;
                    mqw.prev = mqw.next = nullptr;
                    mqw.linked = true;
                    p->msg_wq_head = p->msg_wq_tail = &mqw;
                    __atomic_add_fetch(&p->msg_wq_n, 1u, __ATOMIC_RELEASE);
                    in_mqw = true;
                    is_front = true;
                    break;
                }
                if (efd < 0) efd = pipe_efd_take(true);
                if (efd >= 0) {
                    mqw.efd = efd;
                    efd = -1;
                    efd_u.held(nullptr);
                    mqw.prev = p->msg_wq_tail;
                    mqw.next = nullptr;
                    mqw.linked = true;
                    p->msg_wq_tail->next = &mqw;
                    p->msg_wq_tail = &mqw;
                    __atomic_add_fetch(&p->msg_wq_n, 1u, __ATOMIC_RELEASE);
                    in_mqw = true;
                    is_front = false;
                    break;
                }
            }
            efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
            if (efd < 0) return (NTSTATUS)0xC000009A;
            efd_u.held((void *)(intptr_t)(efd + 1));
        }
        if (efd >= 0) {
            tt::NoSuspend ns;
            efd_u.end();
            pipe_efd_put(true, efd);
        } else {
            efd_u.end();
        }
        while (!is_front) {
            struct pollfd pfs[2] = { { mqw.efd, POLLIN, 0 }, { fd, own_close(p, POLLRDHUP), 0 } };
            if (pipe_sio_poll_n(sio, sio_on && p->alertable, pfs, 2, -1) < 0) {
                if (errno == ECANCELED) return ST_CANCELLED;
                if (errno != EINTR) return ST_IO_DEVICE_ERROR;
            }
            if (pfs[0].revents & POLLIN) pipe_efd_drain(mqw.efd);
            if ((pfs[1].revents & POLLNVAL) || (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd)) return ST_PIPE_DISCONNECTED;
            if ((own_close(p, pfs[1].revents) & (POLLHUP | POLLRDHUP | POLLERR)) || writes_on(p)) return gone();
            waited = true;
            tt::SysvScopedLock l(p->fd_lock);
            is_front = (p->msg_wq_head == &mqw);
        }
        return 0;
    };
    if (!xpw_drain && block) {
        /* Keep FIFO: wait for any active same-direction xpw sidecar or queued deferred writes to drain first. */
        SidecarWatch side;
        int looks = 0;
        while (::xpw_write_busy(p)) {
            if (__atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) ||
                (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd) ||
                client_dropped(p)) return ST_PIPE_DISCONNECTED;
            int ms = side_ms(p, side, looks, true);
            struct pollfd pfs[3] = { { fd, POLLRDHUP, 0 }, { side.fd, POLLIN, 0 }, { side_ino, POLLIN, 0 } }, &pf = pfs[0];
            hold_on();
            int pr = pipe_sio_poll_n(sio, sio_on && p->alertable, pfs, side.fd >= 0 ? 3 : 1, ms);
            if (pr < 0) { if (errno == ECANCELED) return ST_CANCELLED; if (errno != EINTR) return ST_IO_DEVICE_ERROR; continue; }
            if (pfs[1].revents || pfs[2].revents) side.woke(pfs[2].revents);
            if ((pf.revents & POLLNVAL) || (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd)) return ST_PIPE_DISCONNECTED;
            waited = true;
            if (pf.revents & (POLLHUP | POLLRDHUP | POLLERR)) return gone();
        }
    }
    if (p->message) {
        m.waits = block || drain_msg;
        if (block && __atomic_load_n(&p->msg_wq_n, __ATOMIC_ACQUIRE)) {
            if (NTSTATUS qst = msg_wq_enter()) return qst;
        }
        SidecarWatch qside;
        for (int e;;) {
            if (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd) return ST_PIPE_DISCONNECTED;
            if (!(e = msg_put(p, fd, b, n, m))) { msg_qw_clear(); msg_wq_leave(true); break; }
            if (e == EAGAIN && !block) return ST_PENDING;
            if (e == EAGAIN) {
                hold_on();
                if (!in_mqw) {
                    if (NTSTATUS qst = msg_wq_enter()) return qst;
                    if (!quota_needs_wait(p, n)) { waited = true; continue; }
                }
                if (quota_needs_wait(p, n)) {
                    ns_slot *sl = slot_of(p);
                    if (sl && !msg_qw && n) {
                        msg_qw_gen = p->server ? __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) : p->gen;
                        if (msg_qw_gen && __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == msg_qw_gen) {
                            __atomic_add_fetch(slot_qw_bytes(p, p->server ? 0 : 1), n, __ATOMIC_SEQ_CST);
                            msg_qw = n;
                        }
                    }
                    if (qside.fd < 0) qside.open(p);
                    if (sl) __atomic_or_fetch(&sl->c_sqos, end_bit(QUOTA_WAIT, p->server), __ATOMIC_SEQ_CST);
                    if (!quota_needs_wait(p, n)) { waited = true; continue; }
                    struct pollfd pfs[3] = { { fd, own_close(p, POLLRDHUP), 0 }, { qside.fd, POLLIN, 0 }, { qside.fd >= 0 ? side_ino : -1, POLLIN, 0 } };
                    if (pipe_sio_poll_n(sio, sio_on && p->alertable, pfs, qside.fd >= 0 ? 3 : 1, qside.fd >= 0 ? -1 : 5) < 0) {
                        if (errno == ECANCELED) return ST_CANCELLED;
                        if (errno != EINTR) return ST_IO_DEVICE_ERROR;
                    }
                    if (pfs[1].revents || pfs[2].revents) qside.woke(pfs[2].revents != 0);
                    if ((pfs[0].revents & POLLNVAL) || (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd)) return ST_PIPE_DISCONNECTED;
                    if ((own_close(p, pfs[0].revents) & (POLLHUP | POLLRDHUP | POLLERR)) || writes_on(p)) return gone();
                    waited = true;
                    continue;
                }
                struct pollfd pf = { fd, POLLOUT, 0 };
                if (pipe_sio_poll(sio, sio_on && p->alertable, &pf, -1) < 0) { if (errno == ECANCELED) return ST_CANCELLED; if (errno != EINTR) return ST_IO_DEVICE_ERROR; }
                if ((pf.revents & POLLNVAL) || (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd)) return ST_PIPE_DISCONNECTED;
                waited = true;
                continue;
            }
            if (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd) return ST_PIPE_DISCONNECTED;
            if (e == EMFILE || e == ENFILE || e == ENOMEM || e == ENOSPC || e == ETOOMANYREFS) return (NTSTATUS)0xC000009A;
            return e == EFAULT ? (NTSTATUS)0xC0000005 : (e == EPIPE || e == ECONNRESET ? gone() : ST_IO_DEVICE_ERROR);
        }
        if (m.told >= 0 && !block) return ST_PENDING;
        while (m.told >= 0) {   /* a long one, and much is unread: until it is taken */
            struct pollfd pfs[2] = { { m.told, POLLIN, 0 }, { fd, POLLRDHUP, 0 } };
            hold_on();
            const int e = pipe_sio_poll_n(sio, sio_on && p->alertable, pfs, 2, -1) < 0 ? errno : 0;
            const NTSTATUS st = m.state();
            if (!st) break;
            if (e == ECANCELED) { if (m.take_back(p)) return ST_CANCELLED; break; }
            if (e && e != EINTR) return ST_IO_DEVICE_ERROR;
            waited = true;
            if ((pfs[1].revents & POLLNVAL) || (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd)) return ST_PIPE_DISCONNECTED;
            if (st != ST_PENDING || (!e && pfs[1].revents)) return gone();
        }
        *done = n;
        return 0;
    }
    /* Byte pipe: hold per-direction shared wr_lock so blocking writes never interleave with other writers,
     * keeping nosuspend across uncontended non-blocking sends until PipeHold is armed on EAGAIN. */
    if (ns_slot *sl = slot_of(p); sl && (p->server || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == p->gen)) {
        ds_sl = sl;
        dir_stream *ds = slot_ds(p, ds_dir);
        const uint32_t my_tid = pipe_self_tid();
        if (!hold) { tt_nosuspend_enter(); ds_ns_held = true; }
        if (__builtin_expect(!ds_wr_try_lock(ds, my_tid), 0)) {
            if (ds_ns_held) { ds_ns_held = false; tt_nosuspend_leave(); }
            if (!block) return (p->nowait && *done) ? 0 : (p->nowait ? 0 : ST_PENDING);
            hold_on();
            uint32_t last_otid = 0;
            uint64_t dead_since = 0;
            uint32_t want_tid = my_tid;
            auto relay_wake = [&]() {
                if (waited && __atomic_load_n(&ds->wr_lock, __ATOMIC_ACQUIRE) == 0)
                    syscall(SYS_futex, &ds->wr_lock, FUTEX_WAKE, 1, nullptr, nullptr, 0);
            };
            for (;;) {
                if (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd) { relay_wake(); return ST_PIPE_DISCONNECTED; }
                if (client_dropped(p)) { relay_wake(); return ST_PIPE_DISCONNECTED; }
                if (sio_on && sio.begin() && sio.cancelled()) { relay_wake(); return ST_CANCELLED; }
                if (other_closed(p, fd)) { relay_wake(); return gone(); }
                uint32_t cur = __atomic_load_n(&ds->wr_lock, __ATOMIC_ACQUIRE);
                if (cur == 0) {
                    tt_nosuspend_enter();
                    bool got = __atomic_compare_exchange_n(&ds->wr_lock, &cur, want_tid, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
                    if (got) ds_locked = true;
                    tt_nosuspend_leave();
                    if (got) break;
                    continue;
                }
                uint32_t otid = cur & ~WR_LOCK_CONT;
                if (otid != 0) {
                    uint64_t now = tt_monotonic_100ns();
                    if (otid != last_otid) { last_otid = otid; dead_since = now; }
                    else if (now - dead_since >= 500000u /* 50 ms */) {
                        dead_since = now;
                        if (tid_is_dead((pid_t)otid)) {
                            tt_nosuspend_enter();
                            bool stole = __atomic_compare_exchange_n(&ds->wr_lock, &cur, want_tid | (cur & WR_LOCK_CONT), false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
                            if (stole) ds_locked = true;
                            tt_nosuspend_leave();
                            if (stole) {
                                for (int tries = 0; tries < 2000; tries++) {
                                    uint32_t wpid = __atomic_load_n(&ds->wr_pid, __ATOMIC_ACQUIRE);
                                    if (!wpid) break;
                                    if (wpid & WR_LOCK_CONT) { usleep(100); continue; }
                                    if (__atomic_compare_exchange_n(&ds->wr_pid, &wpid, wpid | WR_LOCK_CONT, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                                        uint64_t b0 = __atomic_load_n(&ds->wr_base, __ATOMIC_ACQUIRE);
                                        uint64_t s0 = __atomic_load_n(&ds->wr_sent, __ATOMIC_ACQUIRE);
                                        if (s0 > b0) ds_add_void(p, sl, ds_dir, fd, b0, s0);
                                        __atomic_and_fetch(&sl->c_sqos, ~end_bit(STREAM_ACTIVE, p->server), __ATOMIC_SEQ_CST);
                                        __atomic_store_n(&ds->wr_pid, 0u, __ATOMIC_RELEASE);
                                        break;
                                    }
                                }
                                break;
                            }
                            continue;
                        }
                    }
                }
                if (!(cur & WR_LOCK_CONT)) {
                    if (!__atomic_compare_exchange_n(&ds->wr_lock, &cur, cur | WR_LOCK_CONT, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) continue;
                    cur |= WR_LOCK_CONT;
                }
                want_tid = my_tid | WR_LOCK_CONT;
                struct timespec ts = { 0, 50000000L };   /* 50 ms bounded wait (matches dead-TID liveness interval; disconnect wakes directly) */
                waited = true;
                syscall(SYS_futex, &ds->wr_lock, FUTEX_WAIT, cur, &ts, nullptr, 0);
            }
        } else {
            ds_locked = true;
        }
        ds_base = __atomic_load_n(p->server ? &sl->s_wr : &sl->c_wr, __ATOMIC_ACQUIRE);
    }
    auto ds_mark_active = [&]() {
        if (!ds_locked || ds_active) return;
        dir_stream *ds = slot_ds(p, ds_dir);
        __atomic_store_n(&ds->wr_base, ds_base, __ATOMIC_RELAXED);
        __atomic_store_n(&ds->wr_sent, ds_base + *done, __ATOMIC_RELAXED);
        __atomic_store_n(&ds->wr_total, (uint64_t)n, __ATOMIC_RELAXED);
        __atomic_store_n(&ds->wr_pid, (uint32_t)getpid(), __ATOMIC_RELEASE);
        __atomic_or_fetch(&ds_sl->c_sqos, end_bit(STREAM_ACTIVE, p->server), __ATOMIC_SEQ_CST);
        ds_active = true;
    };
    SidecarWatch qside;
    for (;;) {
        if (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd) return ST_PIPE_DISCONNECTED;
        size_t rem = (size_t)(n - *done);
        uint64_t room = rem ? quota_room(p) : UINT64_MAX;
        size_t take = rem < room ? rem : (size_t)room;
        ssize_t r;
        if (rem && take == 0) {
            if (other_closed(p, fd)) { r = -1; errno = EPIPE; }
            else { r = -1; errno = EAGAIN; }
        } else {
            r = quota_send(p, fd, b + *done, take, [&] { return send(fd, b + *done, take, MSG_NOSIGNAL | MSG_DONTWAIT); });
        }
        if (r < 0 && errno == EAGAIN && block) {
            ds_mark_active();
            hold_on();
            if (ds_ns_held) { ds_ns_held = false; tt_nosuspend_leave(); }
            if (quota_needs_wait(p, rem)) {
                if (qside.fd < 0) qside.open(p);
                if (ns_slot *sl = slot_of(p)) __atomic_or_fetch(&sl->c_sqos, end_bit(QUOTA_WAIT, p->server), __ATOMIC_SEQ_CST);
                if (!quota_needs_wait(p, rem)) { waited = true; continue; }
                struct pollfd pfs[3] = { { fd, own_close(p, POLLRDHUP), 0 }, { qside.fd, POLLIN, 0 }, { qside.fd >= 0 ? side_ino : -1, POLLIN, 0 } };
                if (pipe_sio_poll_n(sio, sio_on && p->alertable, pfs, qside.fd >= 0 ? 3 : 1, qside.fd >= 0 ? -1 : 5) < 0) {
                    if (errno == ECANCELED) return ST_CANCELLED;
                    if (errno != EINTR) return ST_IO_DEVICE_ERROR;
                }
                if (pfs[1].revents || pfs[2].revents) qside.woke(pfs[2].revents != 0);
                if ((pfs[0].revents & POLLNVAL) || (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd)) return ST_PIPE_DISCONNECTED;
                if ((own_close(p, pfs[0].revents) & (POLLHUP | POLLRDHUP | POLLERR)) || writes_on(p)) return gone();
                waited = true;
                continue;
            }
            struct pollfd pf = { fd, POLLOUT, 0 };
            if (pipe_sio_poll(sio, sio_on && p->alertable, &pf, -1) < 0) { if (errno == ECANCELED) return ST_CANCELLED; if (errno != EINTR) return ST_IO_DEVICE_ERROR; }
            if ((pf.revents & POLLNVAL) || (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd)) return ST_PIPE_DISCONNECTED;
            waited = true;
            continue;
        }
        if (r < 0 && errno == EAGAIN) return (p->nowait && *done) ? 0 : ST_PENDING;
        if (r < 0) {
            if (owner && __atomic_load_n(&owner->u.file.fd, __ATOMIC_ACQUIRE) != fd) return ST_PIPE_DISCONNECTED;
            return errno == EFAULT ? (NTSTATUS)0xC0000005 : (errno == EPIPE || errno == ECONNRESET ? gone() : ST_IO_DEVICE_ERROR);
        }
        *done += (DWORD)r;
        count_sent(p, (uint64_t)r);
        if (*done >= n || (!block && p->nowait)) {
            ds_completed = true;
            if (ds_active) {
                __atomic_and_fetch(&ds_sl->c_sqos, ~end_bit(STREAM_ACTIVE, p->server), __ATOMIC_SEQ_CST);
                __atomic_store_n(&slot_ds(p, ds_dir)->wr_pid, 0u, __ATOMIC_RELEASE);
                ds_active = false;
            }
            return 0;
        }
        if (block) {
            if (!ds_active) ds_mark_active();
            else __atomic_store_n(&slot_ds(p, ds_dir)->wr_sent, ds_base + *done, __ATOMIC_RELEASE);
        }
    }
}
}
/* iocp.cpp: cross-process quota-wait helpers (PAN-2) */
bool tt_pipe_quota_blocked(tt_object *o, DWORD rem)
{
    tt_pipe *p = o && o->type == TT_OBJ_FILE ? o->u.file.pipe : nullptr;
    return p && quota_needs_wait(p, rem);
}
uint64_t tt_pipe_qw_add(tt_object *o, DWORD bytes)
{
    tt_pipe *p = o && o->type == TT_OBJ_FILE ? o->u.file.pipe : nullptr;
    ns_slot *sl = p ? slot_of(p) : nullptr;
    if (!sl || !bytes) return 0;
    uint64_t gen = p->server ? __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) : p->gen;
    if (!gen || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) != gen) return 0;
    __atomic_add_fetch(slot_qw_bytes(p, p->server ? 0 : 1), bytes, __ATOMIC_SEQ_CST);
    return gen;
}
void tt_pipe_qw_sub(tt_object *o, DWORD bytes, uint64_t gen)
{
    tt_pipe *p = o && o->type == TT_OBJ_FILE ? o->u.file.pipe : nullptr;
    ns_slot *sl = p && gen ? slot_of(p) : nullptr;
    if (!sl || !bytes || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) != gen) return;
    uint32_t *cell = slot_qw_bytes(p, p->server ? 0 : 1);
    uint32_t cur = __atomic_load_n(cell, __ATOMIC_ACQUIRE);
    while (cur > 0 && !__atomic_compare_exchange_n(cell, &cur, cur > bytes ? cur - bytes : 0u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
}
bool tt_pipe_quota_wait(tt_object *o, int fd, DWORD rem, int cancel_fd, bool allow_retry)
{
    tt_pipe *p = o && o->type == TT_OBJ_FILE ? o->u.file.pipe : nullptr;
    if (!p) return false;
    if (!quota_needs_wait(p, rem))
        return allow_retry && rem != 0 && (!p->message || rem <= PIPE_MSG_CHUNK) && quota_fits(p, rem);
    SidecarWatch side;
    side.open(p);
    while (quota_needs_wait(p, rem)) {
        if (client_dropped(p) || writes_on(p)) return true;
        if (ns_slot *sl = slot_of(p)) __atomic_or_fetch(&sl->c_sqos, end_bit(QUOTA_WAIT, p->server), __ATOMIC_SEQ_CST);
        if (!quota_needs_wait(p, rem)) return true;
        struct pollfd pfs[4] = { { cancel_fd, POLLIN, 0 }, { fd, own_close(p, POLLRDHUP), 0 }, { side.fd, POLLIN, 0 }, { side.fd >= 0 ? side_ino : -1, POLLIN, 0 } };
        int pr = tt_poll_eintr(pfs, side.fd >= 0 ? 4 : 2, side.fd >= 0 ? -1 : 5);
        if (pr < 0) return true;
        if (pfs[2].revents || pfs[3].revents) side.woke(pfs[3].revents != 0);
        if (pfs[0].revents & POLLIN) return true;
        if (own_close(p, pfs[1].revents) & (POLLHUP | POLLRDHUP | POLLERR | POLLNVAL)) return true;
    }
    return true;
}

/* sync.cpp: a wait on a pipe end. Windows clears a file object's signal when an operation on it starts and sets it
 * when it completes; programs poll the handle to see that another thread's ConnectNamedPipe has begun, or wait on
 * it for an overlapped transfer without an event. A client end that the server disconnected is not signaled.
 * shortcut: a read or write another thread waits in on a synchronous handle does not make the end busy; it would
 * cost every such transfer. */
WINAPI bool tt_pipe_busy(tt_object *o)   /* WINAPI: called from the wait functions, which make no SysV calls */
{
    tt_pipe *p = o->u.file.pipe;
    return (__atomic_load_n(&p->accepts, __ATOMIC_ACQUIRE) & ~ACCEPT_WAIT) || __atomic_load_n(&p->sync_connects, __ATOMIC_ACQUIRE) ||
           __atomic_load_n(&p->transfer_busy, __ATOMIC_ACQUIRE) || client_dropped(p);
}
/* Cross-process IOCP relay for duplicated/inherited pipe handles bound to an IOCP in the sender:
 * child sends ARM/DONE/CANCEL_ARM over AF_UNIX SOCK_SEQPACKET; if the child exits with I/O pending,
 * kernel EOF on the socket posts STATUS_CANCELLED (ERROR_OPERATION_ABORTED) to the parent's IOCP. */
struct rioc_msg {
    uint32_t op;       /* 1 = ARM, 2 = DONE, 3 = CANCEL_ARM */
    uint32_t status;
    uint64_t ov;
    uint32_t bytes;
    uint32_t pad;
};
struct rioc_ep {
    int fd;
    tt_object *port;
    ULONG_PTR key;
    std::unordered_map<uint64_t, uint32_t> armed;
};
static pthread_mutex_t g_rioc_mu = PTHREAD_MUTEX_INITIALIZER;
static std::vector<rioc_ep> g_rioc_eps;
static std::unordered_map<int, size_t> g_rioc_idx;
static int g_rioc_epfd = -1;
static int g_rioc_state = 0; /* 0 = off, 1 = starting, 2 = running */
static pthread_cond_t g_rioc_cv = PTHREAD_COND_INITIALIZER;

static void pipe_rioc_send(int fd, uint32_t op, uint64_t ov, uint32_t status, uint32_t bytes)
{
    if (fd < 0) return;
    rioc_msg m = { op, status, ov, bytes, 0 };
    ssize_t r;
    do { r = send(fd, &m, sizeof m, MSG_NOSIGNAL); } while (r < 0 && errno == EINTR);
}
static void *rioc_watcher_thread(void *arg)
{
    int epfd = (int)(intptr_t)arg;
    {
        tt::SysvScopedLock l(g_rioc_mu);
        while (g_rioc_state == 1) pthread_cond_wait(&g_rioc_cv, &g_rioc_mu);
        if (g_rioc_state != 2 || g_rioc_epfd != epfd) {
            l.unlock();
            close(epfd);
            return nullptr;
        }
    }
    struct PostItem { tt_object *port; ULONG_PTR key; uint64_t ov; DWORD status; ULONG_PTR bytes; };
    std::vector<PostItem> posts;
    struct epoll_event evs[64];
    for (;;) {
        int n;
        do { n = epoll_wait(epfd, evs, 64, -1); } while (n < 0 && errno == EINTR);
        if (n <= 0) continue;
        posts.clear();
        int closes[64];
        size_t ncloses = 0;
        tt_object *drops[64];
        size_t ndrops = 0;
        {
            tt::SysvScopedLock l(g_rioc_mu);
            for (int i = 0; i < n; i++) {
                uint32_t rev = evs[i].events;
                if (!rev) continue;
                int fd = evs[i].data.fd;
                auto iit = g_rioc_idx.find(fd);
                if (iit == g_rioc_idx.end()) continue;
                size_t idx = iit->second;
                rioc_ep &ep = g_rioc_eps[idx];
                bool eof = false;
                if (rev & EPOLLIN) {
                    for (;;) {
                        rioc_msg m = {};
                        ssize_t r;
                        do { r = recv(fd, &m, sizeof m, MSG_DONTWAIT); } while (r < 0 && errno == EINTR);
                        if (r == (ssize_t)sizeof m) {
                            if (m.op == 1u) {
                                auto ait = ep.armed.find(m.ov);
                                if (ait != ep.armed.end()) ait->second++;
                                else if (tt::try_hash_insert_probe(ep.armed)) ep.armed.emplace(m.ov, 1u);
                            } else if (m.op == 3u) {
                                auto ait = ep.armed.find(m.ov);
                                if (ait != ep.armed.end() && --ait->second == 0) ep.armed.erase(ait);
                            } else if (m.op == 2u) {
                                auto ait = ep.armed.find(m.ov);
                                if (ait != ep.armed.end() && --ait->second == 0) ep.armed.erase(ait);
                                if (tt::try_vec_grow(posts, posts.size() + 1u)) {
                                    __atomic_add_fetch(&ep.port->refs, 1, __ATOMIC_ACQ_REL);
                                    posts.push_back({ ep.port, ep.key, m.ov, m.status, m.bytes });
                                }
                            }
                        } else if (r == 0) {
                            eof = true;
                            break;
                        } else {
                            if (errno != EAGAIN && errno != EWOULDBLOCK) eof = true;
                            break;
                        }
                    }
                }
                if (!eof && (rev & (EPOLLHUP | EPOLLERR | EPOLLRDHUP))) eof = true;
                if (eof) {
                    for (const auto &kv : ep.armed) {
                        for (uint32_t c = 0; c < kv.second; c++) {
                            if (tt::try_vec_grow(posts, posts.size() + 1u)) {
                                __atomic_add_fetch(&ep.port->refs, 1, __ATOMIC_ACQ_REL);
                                posts.push_back({ ep.port, ep.key, kv.first, (DWORD)ST_CANCELLED, 0 });
                            }
                        }
                    }
                    epoll_ctl(epfd, EPOLL_CTL_DEL, ep.fd, nullptr);
                    closes[ncloses++] = ep.fd;
                    drops[ndrops++] = ep.port;
                    size_t last = g_rioc_eps.size() - 1;
                    if (idx != last) {
                        g_rioc_eps[idx] = std::move(g_rioc_eps[last]);
                        g_rioc_idx.find(g_rioc_eps[idx].fd)->second = idx;
                    }
                    g_rioc_eps.pop_back();
                    g_rioc_idx.erase(iit);
                }
            }
        }
        for (const auto &p : posts) {
            tt_iocp_post(p.port, p.key, (void *)(uintptr_t)p.ov, p.status, p.bytes);
            tt_object_release(p.port);
        }
        for (size_t i = 0; i < ncloses; i++) close(closes[i]);
        for (size_t i = 0; i < ndrops; i++) tt_object_release(drops[i]);
    }
    return nullptr;
}
static void rioc_spawn_undo(void *p)
{
    if (!p) return;
    tt::PlainLock l(g_rioc_mu);
    if (g_rioc_state == 1) {
        g_rioc_state = 0;
        pthread_cond_broadcast(&g_rioc_cv);
    }
}
static void rioc_fd_undo(void *p)
{
    int fd = (int)((intptr_t)p - 1);
    if (fd >= 0) close(fd);
}
static int pipe_rioc_create_relay(tt_object *port, ULONG_PTR key)
{
    tt::KeepErrno keep;
    int sv[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) return -1;
    tt::UnwindUndo sv0_u((void *)(intptr_t)(sv[0] + 1), rioc_fd_undo, true);
    tt::UnwindUndo sv1_u((void *)(intptr_t)(sv[1] + 1), rioc_fd_undo, true);
    tt::UnwindUndo spawn_u(nullptr, rioc_spawn_undo, true);
    int epfd = -1;
    bool need_spawn = false;
    bool exiting = false;
    {
        tt::SysvScopedLock l(g_rioc_mu);
        while (g_rioc_state == 1 && !tt_process_only_exiter()) tt_cond_wait_look(&g_rioc_cv, &g_rioc_mu);
        if (g_rioc_state == 1) {
            exiting = true;
        } else if (g_rioc_state == 0) {
            g_rioc_state = 1;
            spawn_u.held((void *)(uintptr_t)1);
            tt_nosuspend_enter();
            need_spawn = true;
        } else {
            epfd = g_rioc_epfd;
        }
    }
    if (exiting) {
        tt::NoStop ns;
        sv1_u.end(); sv0_u.end();
        close(sv[0]); close(sv[1]);
        return -1;
    }
    if (need_spawn) {
        int ne = epoll_create1(EPOLL_CLOEXEC);
        int rc = -1;
        if (ne >= 0) {
            pthread_attr_t attr;
            pthread_attr_init(&attr);
            pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
            pthread_t th;
            rc = pthread_create(&th, &attr, rioc_watcher_thread, (void *)(intptr_t)ne);
            if (rc == 0) {
                tt::PlainLock l(g_rioc_mu);
                g_rioc_epfd = ne;
                g_rioc_state = 2;
                epfd = ne;
                spawn_u.end();
                pthread_cond_broadcast(&g_rioc_cv);
            } else {
                close(ne);
            }
            pthread_attr_destroy(&attr);
        }
        if (epfd < 0) {
            {
                tt::PlainLock l(g_rioc_mu);
                g_rioc_state = 0;
                spawn_u.end();
                pthread_cond_broadcast(&g_rioc_cv);
            }
            tt_nosuspend_leave();
            tt::NoStop ns;
            sv1_u.end(); sv0_u.end();
            close(sv[0]); close(sv[1]);
            return -1;
        }
        tt_nosuspend_leave();
    }
    bool added = false, ref_added = false;
    {
        tt::SysvScopedLock l(g_rioc_mu);
        if (tt::try_vec_grow(g_rioc_eps, g_rioc_eps.size() + 1u) &&
            (g_rioc_idx.find(sv[0]) != g_rioc_idx.end() || tt::try_hash_insert_probe(g_rioc_idx))) {
            __atomic_add_fetch(&port->refs, 1, __ATOMIC_ACQ_REL);
            ref_added = true;
            g_rioc_idx[sv[0]] = g_rioc_eps.size();
            g_rioc_eps.push_back(rioc_ep{ sv[0], port, key, {} });
            struct epoll_event ev = {};
            ev.events = EPOLLIN;
            ev.data.fd = sv[0];
            if (epoll_ctl(epfd, EPOLL_CTL_ADD, sv[0], &ev) == 0) {
                added = true;
                sv0_u.end();
            } else {
                g_rioc_eps.pop_back();
                g_rioc_idx.erase(sv[0]);
            }
        }
    }
    if (!added) {
        if (ref_added) tt_object_release(port);
        tt::NoStop ns;
        sv1_u.end(); sv0_u.end();
        close(sv[0]);
        close(sv[1]);
        return -1;
    }
    sv1_u.end();
    return sv[1];
}
/* iocp.cpp: relay completed overlapped pipe I/O to owning process's IOCP over remote_iocp_fd */
void tt_pipe_rioc_complete(tt_object *o, void *ov, DWORD status, ULONG_PTR bytes)
{
    tt_pipe *p = o && o->type == TT_OBJ_FILE ? o->u.file.pipe : nullptr;
    if (!p || p->remote_iocp_fd < 0 || !ov) return;
    pipe_rioc_send(p->remote_iocp_fd, 2u, (uint64_t)(uintptr_t)ov, (uint32_t)status, (uint32_t)bytes);
}

/* iocp.cpp: an overlapped transfer on a pipe end is about to pend; one has completed (at once or later) */
void tt_pipe_transfer_pends(tt_object *o)
{
    __atomic_and_fetch(&o->port_flags, (uint8_t)~0x20u, __ATOMIC_RELEASE);
    __atomic_store_n(&o->u.file.pipe->transfer_busy, 1u, __ATOMIC_RELEASE);
}
void tt_pipe_transfer_done(tt_object *o)
{
    if (__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & 2u /* FILE_SKIP_SET_EVENT_ON_HANDLE */) return;
    tt_pipe *p = o->u.file.pipe;
    bool wake = false;
    if (__atomic_load_n(&p->transfer_busy, __ATOMIC_ACQUIRE) || __atomic_load_n(&o->nt_busy, __ATOMIC_ACQUIRE)) {
        tt_obj_lock(o);
        if (__atomic_load_n(&p->transfer_busy, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(&p->transfer_busy, 0u, __ATOMIC_RELEASE);
            wake = true;
        }
        if (__atomic_load_n(&o->nt_busy, __ATOMIC_ACQUIRE)) {
            __atomic_or_fetch(&o->port_flags, (uint8_t)0x20u, __ATOMIC_RELEASE);
            wake = true;
        }
        if (wake) tt_obj_wake_locked(o);
        tt_obj_unlock(o);
    }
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
static void end_disconnect(tt_object *o, tt_pipe *p, bool writes_wait = false);
/* iocp.cpp: an overlapped ConnectNamedPipe has completed (OVERLAPPED, event and port written), with
 * the client's socket fd or -1 */
void tt_pipe_accept_done(tt_object *o, int fd)
{
    tt_pipe *p = o->u.file.pipe;
    if (fd >= 0) {
        if (p) {
            ns_slot *sl = slot_of(p);
            pipe_apply_bufsize(fd, p->message, sl ? sl->out_size : 0);
            pipe_install_conn_fd(o, p, fd);
        } else {
            close(fd);
        }
    }
    if (!p) return;
    if (fd >= 0 && __atomic_load_n(&p->closed, __ATOMIC_SEQ_CST)) end_disconnect(o, p);   /* a connect that completed after the last CloseHandle */
    tt_obj_lock(o);
    uint32_t rem = __atomic_sub_fetch(&p->accepts, 1u, __ATOMIC_SEQ_CST);
    tt_obj_wake_locked(o);
    tt_obj_unlock(o);
    if (rem & ACCEPT_WAIT) {
        __atomic_and_fetch(&p->accepts, ~ACCEPT_WAIT, __ATOMIC_SEQ_CST);
        syscall(SYS_futex, &p->accepts, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL, NULL, 0);
    }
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
    ns_slot *s = ns_slot_at(n, slot, false);
    if (!s) return;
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
        uint32_t *sw = ns_seq_waiters(n);
        __atomic_add_fetch(sw, 1u, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&n->pg->seq, __ATOMIC_SEQ_CST) == seq)
            syscall(SYS_futex, &n->pg->seq, FUTEX_WAIT, seq, &ts, NULL, 0);
        __atomic_sub_fetch(sw, 1u, __ATOMIC_RELEASE);
    }
}
/* iocp.cpp: pin a pipe end's connected socket via refcounted PipeConnFd (zero fcntl/close per async op) */
PipeConnFd *tt_pipe_conn_fd_acquire(tt_object *o, int *fd_out, DWORD *err_out = nullptr)
{
    tt_pipe *p = o && o->type == TT_OBJ_FILE ? o->u.file.pipe : nullptr;
    if (!p) return nullptr;
    auto fail = [&](NTSTATUS st) -> PipeConnFd * {
        DWORD e = status_error(st ? st : ST_PIPE_DISCONNECTED);
        if (err_out) *err_out = e;
        else if (tt_thread_has_teb()) tt_set_last_error(e);
        return nullptr;
    };
    __atomic_add_fetch(&p->fd_inflight, 1u, __ATOMIC_SEQ_CST);
    PipeConnFd *cf = __atomic_load_n(&p->conn_fd, __ATOMIC_SEQ_CST);
    if (__builtin_expect(cf != nullptr, 1)) {
        if (!p->server && client_dropped(p)) {
            pipe_fd_unref(p);
            return fail(ST_PIPE_DISCONNECTED);
        }
        __atomic_add_fetch(&cf->refs, 1u, __ATOMIC_ACQ_REL);
        int fd = cf->fd;
        pipe_fd_unref(p);
        if (fd_out) *fd_out = fd;
        return cf;
    }
    int fd = -1;   /* a server end takes its connected client here, as ReadFile does (ReadFileEx came first) */
    NTSTATUS st = end_fd(o, p, &fd);
    if (!st && fd >= 0) {
        int cfd = -1;
        {
            tt::SysvScopedLock l(p->fd_lock);
            cf = p->conn_fd;
            if (cf && (p->server || !client_dropped(p))) {
                __atomic_add_fetch(&cf->refs, 1u, __ATOMIC_ACQ_REL);
                cfd = cf->fd;
            } else {
                cf = nullptr;
            }
        }
        pipe_fd_unref(p);
        if (cf) {
            if (fd_out) *fd_out = cfd;
            return cf;
        }
        return fail(ST_PIPE_DISCONNECTED);
    }
    pipe_fd_unref(p);
    return fail(st);
}
/* internal short-query pin/unpin for pipe_nt_state / tt_pipe_std_info / tt_pipe_query_info */
static int tt_pipe_fd_acquire(tt_object *o, DWORD *err_out = nullptr)
{
    tt_pipe *p = o && o->type == TT_OBJ_FILE ? o->u.file.pipe : nullptr;
    if (!p) return -1;
    __atomic_add_fetch(&p->fd_inflight, 1u, __ATOMIC_SEQ_CST);
    int fd = -1;   /* a server end takes its connected client here, as ReadFile does (ReadFileEx came first) */
    NTSTATUS st = end_fd(o, p, &fd);
    if (st || fd < 0) {
        pipe_fd_unref(p);
        DWORD e = status_error(st ? st : ST_PIPE_DISCONNECTED);
        if (err_out) *err_out = e;
        else if (tt_thread_has_teb()) tt_set_last_error(e);
        return -1;
    }
    return fd;
}
static void tt_pipe_fd_release(tt_object *o)
{
    tt_pipe *p = o && o->type == TT_OBJ_FILE ? o->u.file.pipe : nullptr;
    if (p) pipe_fd_unref(p);
}
/* In-process pending overlapped pipe read sync: Windows NPFS satisfies a peer's pending ReadFile
 * synchronously inside WriteFile before WriteFile returns (CPython test_pipe_overlapped). Track
 * pipe ends with active pending overlapped reads so a same-process write waits for the already-woken
 * io_uring/worker completion to finish setting OVERLAPPED::Internal before returning. Zero overhead
 * when g_pend_rd_count == 0 (one atomic load). */
struct PendRdKey {
    ns *n;
    int slot;
    bool operator==(const PendRdKey &o) const { return n == o.n && slot == o.slot; }
};
struct PendRdKeyHash {
    size_t operator()(const PendRdKey &k) const {
        return std::hash<uintptr_t>{}((uintptr_t)k.n) ^ ((size_t)(unsigned)k.slot * 0x9e3779b9u);
    }
};
static pthread_mutex_t g_pend_rd_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<PendRdKey, std::vector<tt_object *>, PendRdKeyHash> g_pend_rd_objs;
static uint32_t g_pend_rd_count = 0;

static bool xpw_active_dir(tt_pipe *p, bool same_dir, uint32_t *unread_out = nullptr)
{
    if (!p || !p->n) return false;
    ns_slot *sl = slot_of(p);
    if (!sl) return false;
    uint32_t fl = __atomic_load_n(&sl->pw_flags, __ATOMIC_SEQ_CST);
    if (!(fl & 2u)) return false;
    uint64_t g = __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE);
    if (!p->server && g != p->gen) return false;
    bool from_client = (fl & 4u) != 0;
    bool want_from_client = same_dir ? !p->server : p->server;
    if (from_client != want_from_client) return false;
    if (unread_out) {
        uint32_t tot = __atomic_load_n(&sl->pw_total, __ATOMIC_ACQUIRE);
        uint32_t off = __atomic_load_n(&sl->pw_off, __ATOMIC_ACQUIRE);
        *unread_out = tot > off ? tot - off : 0u;
    }
    return true;
}
static bool xpw_write_busy(tt_pipe *p)
{
    if (!p) return false;
    return __atomic_load_n(&p->xpw_busy, __ATOMIC_ACQUIRE) != 0 || xpw_active_dir(p, true);
}
bool tt_pipe_has_xpw(tt_object *o)
{
    if (!o || o->type != TT_OBJ_FILE || !o->u.file.pipe) return false;
    return xpw_active_dir(o->u.file.pipe, false);
}
/* the sidecar is over (the guard held): what waits for that looks again (side_ms) */
static void xpw_clear(tt_pipe *p, ns_slot *sl)
{
    uint32_t f = __atomic_exchange_n(&sl->pw_flags, 0u, __ATOMIC_SEQ_CST);
    __atomic_store_n(&sl->pw_total, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&sl->pw_off, 0u, __ATOMIC_RELEASE);
    if (f & 8u) fchmod(p->n->fd, 0600);
}
/* so is this process' queue behind it (fd_lock held) */
static void xpw_idle(tt_pipe *p)
{
    __atomic_store_n(&p->xpw_busy, 0u, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&side_count, __ATOMIC_SEQ_CST)) side_wake(p);
}
/* iocp.cpp's worker: until tt_pipe_xpw_write_busy ends; true: cancel_fd became readable first */
bool tt_pipe_xpw_wait(tt_object *o, int cancel_fd)
{
    tt_pipe *p = o->u.file.pipe;
    SidecarWatch side;
    int looks = 0;
    while (xpw_write_busy(p)) {
        int ms = side_ms(p, side, looks, true);
        struct pollfd pfs[3] = { { cancel_fd, POLLIN, 0 }, { side.fd, POLLIN, 0 }, { side.fd >= 0 ? side_ino : -1, POLLIN, 0 } };
        if (tt_poll_eintr(pfs, 3, ms) <= 0) continue;
        if (pfs[0].revents) return true;
        side.woke(pfs[2].revents);
    }
    return false;
}
bool tt_pipe_xpw_write_busy(tt_object *o)
{
    if (!o || o->type != TT_OBJ_FILE || !o->u.file.pipe) return false;
    return xpw_write_busy(o->u.file.pipe);
}
uint64_t tt_pipe_read_pend_begin(tt_object *o, DWORD n)
{
    if (!o || o->type != TT_OBJ_FILE || !o->u.file.pipe) return 0;
    tt_pipe *p = o->u.file.pipe;
    const uint64_t rd_gen = rd_pend_add(p, n);
    tt::SysvScopedLock lk(g_pend_rd_lock);
    __atomic_add_fetch(&p->pend_read_bytes, (uint64_t)n, __ATOMIC_RELEASE);
    if (__atomic_add_fetch(&p->pend_reads, 1u, __ATOMIC_ACQ_REL) == 1u && p->n && p->slot >= 0) {
        PendRdKey key{ p->n, p->slot };
        auto it = g_pend_rd_objs.find(key);
        if (it == g_pend_rd_objs.end() && tt::try_hash_insert_probe(g_pend_rd_objs))
            it = g_pend_rd_objs.emplace(key, std::vector<tt_object *>{}).first;
        if (it != g_pend_rd_objs.end()) {
            if (tt::try_vec_grow(it->second, it->second.size() + 1u))
                it->second.push_back(o);
            else if (it->second.empty())
                g_pend_rd_objs.erase(it);
        }
    }
    __atomic_add_fetch(&g_pend_rd_count, 1u, __ATOMIC_RELEASE);
    return rd_gen;
}
void tt_pipe_read_pend_end(tt_object *o, DWORD n, uint64_t rd_gen)
{
    if (!o || o->type != TT_OBJ_FILE || !o->u.file.pipe) return;
    tt_pipe *p = o->u.file.pipe;
    rd_pend_drop(p, rd_gen, n);
    {
        tt::SysvScopedLock lk(g_pend_rd_lock);
        __atomic_sub_fetch(&p->pend_read_bytes, (uint64_t)n, __ATOMIC_RELEASE);
        if (__atomic_sub_fetch(&p->pend_reads, 1u, __ATOMIC_ACQ_REL) == 0u && p->n && p->slot >= 0) {
            auto bit = g_pend_rd_objs.find({ p->n, p->slot });
            if (bit != g_pend_rd_objs.end()) {
                auto &v = bit->second;
                for (size_t i = 0; i < v.size(); i++) {
                    if (v[i] == o) { v[i] = v.back(); v.pop_back(); break; }
                }
                if (v.empty()) g_pend_rd_objs.erase(bit);
            }
        }
        __atomic_sub_fetch(&g_pend_rd_count, 1u, __ATOMIC_RELEASE);
    }
    __atomic_add_fetch(&p->read_seq, 1u, __ATOMIC_SEQ_CST);
    if (tt_sleep_flag_take(&p->read_waiters))
        tt_futex_wake(&p->read_seq, INT32_MAX);
}
static uint64_t peer_pending_read_bytes(tt_pipe *p)
{
    if (!__atomic_load_n(&g_pend_rd_count, __ATOMIC_ACQUIRE)) return 0;
    if (!p || !p->n || p->slot < 0) return 0;
    ns_slot *sl = slot_of(p);
    uint64_t cur_gen = sl ? __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) : 0;
    tt::SysvScopedLock lk(g_pend_rd_lock);
    auto bit = g_pend_rd_objs.find({ p->n, p->slot });
    if (bit == g_pend_rd_objs.end()) return 0;
    for (tt_object *cand : bit->second) {
        tt_pipe *cp = cand->u.file.pipe;
        if (!cp || cp == p || cp->server == p->server) continue;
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
    tt::SysvScopedLock lk(g_pend_rd_lock);
    auto bit = g_pend_rd_objs.find({ p->n, p->slot });
    if (bit == g_pend_rd_objs.end()) return { nullptr, 0 };
    for (tt_object *cand : bit->second) {
        tt_pipe *cp = cand->u.file.pipe;
        if (!cp || cp == p || cp->server == p->server) continue;
        if (!cp->server && cp->gen != cur_gen) continue;
        if (!p->server && p->gen != cur_gen) continue;
        __atomic_add_fetch(&cand->refs, 1, __ATOMIC_ACQ_REL);
        return { cand, __atomic_load_n(&cp->read_seq, __ATOMIC_ACQUIRE) };
    }
    return { nullptr, 0 };
}
static void pipe_peer_sync_wait(tt_object *peer, uint32_t seq)
{
    tt_pipe *cp = peer->u.file.pipe;
    if (!cp) return;
    struct timespec ts = { 0, 50 * 1000000 };   /* 50 ms safety cap; normally wakes in ~10 us */
    if (__atomic_load_n(&cp->read_seq, __ATOMIC_ACQUIRE) == seq &&
        __atomic_load_n(&cp->pend_reads, __ATOMIC_ACQUIRE) > 0) {
        tt_sleep_flag_set(&cp->read_waiters);
        if (__atomic_load_n(&cp->read_seq, __ATOMIC_SEQ_CST) == seq &&
            __atomic_load_n(&cp->pend_reads, __ATOMIC_ACQUIRE) > 0) {
            tt_futex_wait(&cp->read_seq, seq, &ts);
        }
    }
}
void tt_pipe_peer_sync_end(PipePeerSync &s, bool wrote_any)
{
    tt_object *peer = s.peer;
    if (!peer) return;
    s.peer = nullptr;
    if (!wrote_any) {
        tt_object_release(peer);
        return;
    }
    tt::RetireObjPin pin(peer);
    pipe_peer_sync_wait(peer, s.seq);
}
struct PipePeerSyncGuard {
    PipePeerSync s = { nullptr, 0 };
    tt::RetireObjPin pin;
    [[gnu::always_inline]] PipePeerSyncGuard(tt_object *o, bool enable = true)
    {
        if (enable) {
            tt::NoStop ns;
            s = tt_pipe_peer_sync_begin(o);
            pin.take_locked(s.peer);
        }
    }
    [[gnu::always_inline]] void end(bool wrote_any)
    {
        if (!s.peer) return;
        tt_object *peer = s.peer;
        s.peer = nullptr;
        if (wrote_any) pipe_peer_sync_wait(peer, s.seq);
        pin.reset();
    }
    [[gnu::always_inline]] ~PipePeerSyncGuard() { end(false); }
    PipePeerSyncGuard(const PipePeerSyncGuard &) = delete;
    PipePeerSyncGuard &operator=(const PipePeerSyncGuard &) = delete;
};

/* In-process NPFS pending-write quota & FIFO pending-read coordinator (for same-process pipe pairs)
 * plus cross-process pending-write sidecar (F_OFD_SETLK auto-releases on writer process termination). */
static uint64_t conn_sock_used(ns_slot *sl, int d)
{
    if (!sl) return 0;
    uint64_t wr = __atomic_load_n(d == 0 ? &sl->s_wr : &sl->c_wr, __ATOMIC_ACQUIRE);
    uint64_t rd = __atomic_load_n(d == 0 ? &sl->c_rd : &sl->s_rd, __ATOMIC_ACQUIRE);
    return wr > rd ? wr - rd : 0;
}
/* a long message goes into the socket for somebody who does not wait until it is taken */
static bool long_fits(tt_pipe *p, size_t n)
{
    return conn_sock_used(slot_of(p), p->server ? 0 : 1) + n + (n + PIPE_MSG_CHUNK - 1) / PIPE_MSG_CHUNK * 8192u + 4u <= long_room(p, p->server);
}
static void conn_wake_flush(pipe_dir_q &q)
{
    __atomic_add_fetch(&q.flush_seq, 1u, __ATOMIC_SEQ_CST);
    if (tt_sleep_flag_take(&q.flush_waiters))
        tt_futex_wake(&q.flush_seq, INT32_MAX);
    for (sync_rd_efd_ent &e : q.sync_rd_efds) {
        if (e.fd >= 0) {
            e.signaled = true;
            uint64_t one = 1;
            ssize_t wr;
            do { wr = write(e.fd, &one, sizeof one); } while (wr < 0 && errno == EINTR);
        }
    }
}
/* an eventfd that conn_wake_flush writes to, for a thread that sleeps until the direction moves (c->mu held); -1: out of descriptors */
static int conn_efd_add_locked(pipe_dir_q &dq)
{
    if (!tt::try_vec_grow(dq.sync_rd_efds, dq.sync_rd_efds.size() + 1)) return -1;
    int fd;
    if (!dq.sync_rd_efd_pool.empty()) { fd = dq.sync_rd_efd_pool.back(); dq.sync_rd_efd_pool.pop_back(); }
    else fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (fd >= 0) dq.sync_rd_efds.push_back({ fd, false });
    return fd;
}
static bool conn_efd_unlist_locked(pipe_dir_q &dq, int fd)   /* whether it was written to */
{
    for (auto it = dq.sync_rd_efds.begin(); it != dq.sync_rd_efds.end(); ++it) {
        if (it->fd != fd) continue;
        bool signaled = it->signaled;
        dq.sync_rd_efds.erase(it);
        return signaled;
    }
    return false;
}
/* the thread is done with it; signaled: what conn_efd_unlist_locked said, when that came first */
static void conn_efd_back(pipe_conn *c, int d, int fd, bool signaled = false)
{
    {
        tt::SysvScopedLock l(c->mu);
        pipe_dir_q &dq = c->dir[d];
        if (conn_efd_unlist_locked(dq, fd)) signaled = true;
        if (dq.sync_rd_efd_pool.size() < 4 && tt::try_vec_grow(dq.sync_rd_efd_pool, dq.sync_rd_efd_pool.size() + 1)) {
            if (signaled) {
                uint64_t sink = 0;
                ssize_t rr;
                do { rr = read(fd, &sink, sizeof sink); } while (rr < 0 && errno == EINTR);
            }
            dq.sync_rd_efd_pool.push_back(fd);
            return;
        }
    }
    close(fd);
}
static void conn_efd_back_async(pipe_conn *c, int d, int fd)
{
    {
        tt::SysvScopedLock l(c->mu);
        conn_efd_unlist_locked(c->dir[d], fd);   /* in-place vector::erase: zero alloc/free */
    }
    close(fd);
}
static pipe_conn *conn_acquire(tt_object *o, tt_pipe *p, bool allow_shared = false)
{
    if (!p || p->dir || !p->n || p->slot < 0) return nullptr;
    if (!allow_shared && __atomic_load_n(&p->shared, __ATOMIC_ACQUIRE)) return nullptr;
    ns_slot *sl = slot_of(p);
    uint64_t cur_gen = p->server ? (sl ? __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) : 0) : p->gen;
    const bool closed = __atomic_load_n(&p->closed, __ATOMIC_ACQUIRE);   /* the slot may be another instance's, without a client too */
    if (!cur_gen && !closed) return nullptr;
    {
        tt::SysvScopedLock l(p->fd_lock);
        if (p->conn && (p->conn->gen == cur_gen || closed)) {
            if (!allow_shared && __atomic_load_n(&p->conn->shared, __ATOMIC_ACQUIRE)) return nullptr;
            conn_ref(p->conn);
            return p->conn;
        }
    }
    if (!allow_shared && sl) {
        uint32_t me = (uint32_t)tt_self_pid();
        if (__atomic_load_n(&sl->server_pid, __ATOMIC_ACQUIRE) != me ||
            __atomic_load_n(&sl->client_pid, __ATOMIC_ACQUIRE) != me) return nullptr;
    }
    pipe_conn *c = nullptr;
    {
        tt::SysvScopedLock l(p->n->lock);
        auto it = p->n->conns.find(p->slot);
        if (it != p->n->conns.end() && it->second && it->second->gen == cur_gen) {
            c = it->second;
            conn_ref(c);
        }
    }
    if (!c) return nullptr;
    if (!allow_shared && __atomic_load_n(&c->shared, __ATOMIC_ACQUIRE)) { conn_unref(c); return nullptr; }
    {
        tt::SysvScopedLock cl(c->mu);
        if (!__atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) &&
            !(__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & TT_PORT_IO_CLOSED))
            c->ends[p->server ? 0 : 1] = o;
    }
    pipe_conn *old = nullptr;
    {
        tt::SysvScopedLock l(p->fd_lock);
        if (!p->conn || p->conn->gen != cur_gen) {
            old = p->conn;
            p->conn = c;
            conn_ref(c);
        }
    }
    if (old) conn_unref(old);
    return c;
}
/* Non-blocking push into AF_UNIX. Returns 0 on full send, else errno (EAGAIN, EFAULT, EPIPE, ...). */
static int conn_sock_push(tt_pipe *wp, int wfd, const char *buf, size_t n, bool is_msg, size_t *sent_out)
{
    *sent_out = 0;
    if (is_msg) {
        if (n > PIPE_MSG_CHUNK && !long_fits(wp, n)) return EAGAIN;
        long_msg m;
        const int e = msg_put(wp, wfd, buf, (uint32_t)n, m);
        if (!e) *sent_out = n;
        return e == EMFILE || e == ENFILE || e == ENOMEM || e == ENOSPC || e == ETOOMANYREFS ? EAGAIN : e;   /* (it is queued) */
    }
    size_t sent = 0;
    while (sent < n) {
        ssize_t r = quota_send(wp, wfd, buf + sent, n - sent, [&] { return send(wfd, buf + sent, n - sent, MSG_NOSIGNAL | MSG_DONTWAIT); });
        if (r < 0) { *sent_out = sent; return errno ? errno : EIO; }
        if (r == 0) { *sent_out = sent; return EPIPE; }
        sent += (size_t)r;
        count_sent(wp, (uint64_t)r);
    }
    *sent_out = sent;
    return 0;
}
/* Under conn->mu: push front pending writes into AF_UNIX as soon as their remaining bytes fit in Q. */
static void conn_drain_writes_locked(pipe_conn *c, int d, ns_slot *sl, PipeDoneList &done)
{
    pipe_dir_q &dq = c->dir[d];
    if (dq.writes.empty()) return;
    uint32_t Q = sl ? (d == 0 ? sl->out_size : sl->in_size) : 0;
    tt_object *wo = c->ends[d];
    tt_pipe *wp = wo ? wo->u.file.pipe : nullptr;
    if (!wo || !wp) return;
    __atomic_add_fetch(&wp->fd_inflight, 1u, __ATOMIC_SEQ_CST);
    int wfd = __atomic_load_n(&wo->u.file.fd, __ATOMIC_SEQ_CST);
    while (!dq.writes.empty() && wfd >= 0) {
        pipe_pw *w = dq.writes.front();
        size_t rem = w->len - w->off;
        uint64_t used = conn_sock_used(sl, d);
        if (Q && rem > 0 && used + rem > Q) break;
        if (rem > 0 || w->is_msg) {
            size_t pushed = 0;
            int rc = conn_sock_push(wp, wfd, w->data + w->off, rem, w->is_msg, &pushed);
            if (rc != 0) {
                if (!w->is_msg && pushed > 0) {
                    w->off += pushed;
                    pipe_pw_dec_bytes(dq, pushed);
                }
                break;
            }
        }
        pipe_pw_dec_bytes(dq, rem);
        dq_pop_pw(dq);
        pipe_pw_finish_locked(w, 0, done);
    }
    pipe_fd_unref(wp);
    if (dq.writes.empty()) conn_wake_flush(dq);
}
static void conn_fail_dir_locked(pipe_conn *c, int d, bool writes, bool reads, NTSTATUS st, PipeDoneList &done)
{
    pipe_dir_q &dq = c->dir[d];
    if (writes && !dq.writes.empty()) {
        if (st == ST_PIPE_BROKEN) __atomic_store_n(&dq.broken, 1u, __ATOMIC_RELEASE);
        else if (st == ST_PIPE_DISCONNECTED) __atomic_store_n(&dq.broken, 2u, __ATOMIC_RELEASE);
        while (!dq.writes.empty()) {
            pipe_pw *w = dq_pop_pw(dq);
            pipe_pw_finish_locked(w, st, done);
        }
        dq.write_bytes = 0;
        dq.waiting_writes = 0;
        conn_wake_flush(dq);
    }
    if (reads && !dq.reads.empty()) {
        while (!dq.reads.empty()) {
            pipe_pr *r = dq.reads.front();
            dq.reads.pop_front();
            done.push_pr(r, st, 0);
        }
    }
    if (!dq.sync_rd_efds.empty()) conn_wake_flush(dq);
}
/* Under conn->mu: satisfy a read directly from non-empty dq.writes when AF_UNIX is empty. */
static void conn_read_from_writes_locked(pipe_conn *c, int d, tt_pipe *p, ns_slot *sl, void *buf, DWORD n,
                                         bool msg_mode, DWORD *got_out, NTSTATUS *st_out, PipeDoneList &done)
{
    pipe_dir_q &dq = c->dir[d];
    DWORD got = 0;
    if (n == 0) {
        pipe_pw *w = dq.writes.front();
        if (w->len == 0) {
            dq_pop_pw(dq);
            pipe_pw_finish_locked(w, 0, done);
            conn_drain_writes_locked(c, d, sl, done);
            conn_wake_flush(dq);
            *got_out = 0;
            *st_out = 0;
        } else {
            *got_out = 0;
            *st_out = msg_mode ? ST_BUFFER_OVERFLOW : 0;
        }
        return;
    }
    NTSTATUS rst = 0;
    while (!dq.writes.empty() && got < n) {
        pipe_pw *w = dq.writes.front();
        size_t rem = w->len - w->off;
        if (rem == 0) {
            dq_pop_pw(dq);
            pipe_pw_finish_locked(w, 0, done);
            if (msg_mode) break;
            continue;
        }
        DWORD want = (DWORD)std::min<size_t>((size_t)(n - got), rem);
        if (!tt_poke_copy((char *)buf + got, w->data + w->off, want)) {
            rst = (msg_mode || !got) ? (NTSTATUS)0xC0000005 : 0;
            break;
        }
        w->off += want;
        pipe_pw_dec_bytes(dq, want);
        got += want;
        if (w->off >= w->len) {
            dq_pop_pw(dq);
            pipe_pw_finish_locked(w, 0, done);
            if (msg_mode) break;
        } else {
            if (msg_mode) rst = ST_BUFFER_OVERFLOW;
            break;
        }
    }
    if (p->server && sl && (rst == 0 || rst == ST_BUFFER_OVERFLOW))
        __atomic_store_n(&p->read_gen, __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
    conn_drain_writes_locked(c, d, sl, done);
    conn_wake_flush(dq);
    *got_out = got;
    *st_out = rst;
}
static uint64_t conn_pending_write_bytes(tt_object *o, tt_pipe *p)
{
    pipe_conn *c = conn_acquire(o, p);
    if (!c) {
        uint32_t xrem = 0;
        uint64_t sum = xpw_active_dir(p, false, &xrem) ? (uint64_t)xrem : 0u;
        if (ns_slot *sl = slot_of(p); sl && (p->server || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == p->gen))
            sum += __atomic_load_n(slot_qw_bytes(p, p->server ? 1 : 0), __ATOMIC_ACQUIRE);
        return sum;
    }
    int rd_dir = p->server ? 1 : 0;
    uint64_t sum = 0;
    {
        tt::SysvScopedLock l(c->mu);
        sum = c->dir[rd_dir].write_bytes;
    }
    conn_unref(c);
    return sum;
}
static bool conn_write_quota_info(tt_object *o, tt_pipe *p, uint64_t *buffered_out)
{
    bool waiting = false;
    uint64_t buffered = 0;
    pipe_conn *c = conn_acquire(o, p, true);
    if (c) {
        int wr_dir = p->server ? 0 : 1;
        {
            tt::SysvScopedLock l(c->mu);
            waiting = c->dir[wr_dir].waiting_writes > 0;
            buffered = c->dir[wr_dir].write_bytes;
        }
        conn_unref(c);
    }
    if (!waiting && xpw_write_busy(p)) waiting = true;
    if (!waiting) {
        if (ns_slot *sl = slot_of(p); sl && (p->server || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == p->gen))
            if (__atomic_load_n(slot_qw_bytes(p, p->server ? 0 : 1), __ATOMIC_ACQUIRE) > 0) waiting = true;
    }
    if (buffered_out) *buffered_out = buffered;
    return waiting;
}
static bool conn_has_pending_writes(tt_object *o, tt_pipe *p, uint32_t *broken_out = nullptr)
{
    bool has = false;
    pipe_conn *c = conn_acquire(o, p, true);
    if (c) {
        int wr_dir = p->server ? 0 : 1;
        {
            tt::SysvScopedLock l(c->mu);
            has = !c->dir[wr_dir].writes.empty();
            if (broken_out) *broken_out = __atomic_load_n(&c->dir[wr_dir].broken, __ATOMIC_ACQUIRE);
        }
        conn_unref(c);
    }
    if (!has && xpw_write_busy(p)) has = true;
    return has;
}
extern "C" { extern volatile int tt_process_exiting; }
namespace {
enum xpw_phase : uint8_t { XPW_PH_INIT, XPW_PH_SIDECAR, XPW_PH_WAIT_PEER, XPW_PH_DRAIN, XPW_PH_DONE };
struct xpw_op {
    tt_object *o = nullptr;
    OVERLAPPED_ *ov = nullptr;
    uint64_t issuer = 0;
    uint64_t gen = 0;
    DWORD orig_n = 0;
    bool skip_done = false;
    int fd = -1;
    uint32_t cancel_status = 0;      /* atomic: 0 = not cancelled */
    uint32_t woken = 0;              /* atomic: set by xpw_signal_cancel before waking reactor */
    uint64_t seq = 0;                /* monotonic per-pipe op id (guarded by fd_lock) */
    uint64_t cur_d_seq = 0;          /* monotonic per-pipe cur_d id (guarded by fd_lock) */
    xpw_deferred *cur_d = nullptr;   /* currently draining deferred write (guarded by fd_lock) */
    std::string path;
    PipeIssuerTrack issuer_track;
    /* Reactor-owned state (touched only on the shared xpw reactor thread once submitted). */
    xpw_phase phase = XPW_PH_INIT;
    bool dirty = false;
    bool side_watching = false;
    bool peer_gone = false;
    bool drain_inited = false;
    int side_looks = 0;
    int ep_pin_fd = -1;
    uint32_t ep_pin_ev = 0;
    int ep_told_fd = -1;
    uint32_t pending_pin_ev = 0;
    uint32_t pending_told_ev = 0;
    DWORD drain_sent = 0;
    uint64_t next_check_100ns = UINT64_MAX;
    PipeFdPin pin;
    long_msg drain_m;
    xpw_op *pend_next = nullptr;
    xpw_op *rx_prev = nullptr;
    xpw_op *rx_next = nullptr;
    ~xpw_op() { if (fd >= 0) close(fd); }
};

pthread_mutex_t g_xpw_mu = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t g_xpw_cv = PTHREAD_COND_INITIALIZER;
pthread_once_t g_xpw_atfork_once = PTHREAD_ONCE_INIT;
int g_xpw_state = 0;                 /* 0 = stopped, 1 = starting, 2 = running (atomic) */
int g_xpw_epfd = -1;
int g_xpw_wake_fd = -1;              /* atomic: persistent eventfd waking shared epoll reactor */
uint32_t g_xpw_kicked = 0;           /* atomic: coalescing gate for wake_fd writes */
uint32_t g_xpw_side_dirty = 0;       /* atomic: side_wake signalled while xpw_side_waiters > 0 */
xpw_op *g_xpw_pend_head = nullptr;   /* intrusive FIFO queue guarded by g_xpw_mu */
xpw_op *g_xpw_pend_tail = nullptr;

static inline void xpw_reactor_wake()
{
    int wfd = __atomic_load_n(&g_xpw_wake_fd, __ATOMIC_ACQUIRE);
    if (wfd >= 0 && !__atomic_exchange_n(&g_xpw_kicked, 1u, __ATOMIC_SEQ_CST))
        pipe_efd_signal(wfd);
}
void xpw_reactor_wake_side()
{
    __atomic_store_n(&g_xpw_side_dirty, 1u, __ATOMIC_RELEASE);
    xpw_reactor_wake();
}
void xpw_atfork_prepare() { pthread_mutex_lock(&g_xpw_mu); }
void xpw_atfork_parent() { pthread_mutex_unlock(&g_xpw_mu); }
void xpw_atfork_child()
{
    pthread_mutex_init(&g_xpw_mu, nullptr);
    pthread_cond_init(&g_xpw_cv, nullptr);
    if (g_xpw_epfd >= 0) { close(g_xpw_epfd); g_xpw_epfd = -1; }
    if (g_xpw_wake_fd >= 0) { close(g_xpw_wake_fd); g_xpw_wake_fd = -1; }
    __atomic_store_n(&g_xpw_state, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_xpw_kicked, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&xpw_side_waiters, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_xpw_side_dirty, 0u, __ATOMIC_RELEASE);
    g_xpw_pend_head = g_xpw_pend_tail = nullptr;
}
void xpw_atfork_reg() { pthread_atfork(xpw_atfork_prepare, xpw_atfork_parent, xpw_atfork_child); }

struct xpw_reactor_ctx {
    int epfd = -1;
    int wake_fd = -1;
    bool side_ino_added = false;
};
bool xpw_ep_set_pin(xpw_reactor_ctx &ctx, xpw_op *op, int fd, uint32_t events)
{
    if (fd < 0) {
        if (op->ep_pin_fd >= 0) {
            epoll_ctl(ctx.epfd, EPOLL_CTL_DEL, op->ep_pin_fd, nullptr);
            op->ep_pin_fd = -1;
            op->ep_pin_ev = 0;
        }
        return true;
    }
    if (op->ep_pin_fd == fd && op->ep_pin_ev == events) return true;
    if (op->ep_pin_fd >= 0 && op->ep_pin_fd != fd) {
        epoll_ctl(ctx.epfd, EPOLL_CTL_DEL, op->ep_pin_fd, nullptr);
        op->ep_pin_fd = -1;
        op->ep_pin_ev = 0;
    }
    struct epoll_event ev = {};
    ev.events = events;
    ev.data.u64 = (uint64_t)(uintptr_t)op;
    if (op->ep_pin_fd == fd) {
        if (epoll_ctl(ctx.epfd, EPOLL_CTL_MOD, fd, &ev) == 0) {
            op->ep_pin_ev = events;
            return true;
        }
    } else if (epoll_ctl(ctx.epfd, EPOLL_CTL_ADD, fd, &ev) == 0) {
        op->ep_pin_fd = fd;
        op->ep_pin_ev = events;
        return true;
    }
    return false;
}
bool xpw_ep_set_told(xpw_reactor_ctx &ctx, xpw_op *op, int fd)
{
    if (fd < 0) {
        if (op->ep_told_fd >= 0) {
            epoll_ctl(ctx.epfd, EPOLL_CTL_DEL, op->ep_told_fd, nullptr);
            op->ep_told_fd = -1;
        }
        return true;
    }
    if (op->ep_told_fd == fd) return true;
    if (op->ep_told_fd >= 0 && op->ep_told_fd != fd) {
        epoll_ctl(ctx.epfd, EPOLL_CTL_DEL, op->ep_told_fd, nullptr);
        op->ep_told_fd = -1;
    }
    struct epoll_event ev = {};
    ev.events = EPOLLIN;
    ev.data.u64 = (uint64_t)(uintptr_t)op | 3u;
    if (epoll_ctl(ctx.epfd, EPOLL_CTL_ADD, fd, &ev) == 0) {
        op->ep_told_fd = fd;
        return true;
    }
    return false;
}
void xpw_leave_side_watch(xpw_op *op)
{
    if (op->side_watching) {
        op->side_watching = false;
        __atomic_sub_fetch(&xpw_side_waiters, 1u, __ATOMIC_RELEASE);
    }
    op->side_looks = 0;
}
bool xpw_ensure_side_watch(xpw_reactor_ctx &ctx, xpw_op *op, const tt_pipe *p)
{
    if (op->side_watching) return true;
    if (!xpw_side_watch_add(p)) return false;
    if (!ctx.side_ino_added) {
        int ino = __atomic_load_n(&side_ino, __ATOMIC_ACQUIRE);
        if (ino < 0) return false;
        struct epoll_event ev = {};
        ev.events = EPOLLIN;
        ev.data.u64 = 2u;
        if (epoll_ctl(ctx.epfd, EPOLL_CTL_ADD, ino, &ev) != 0 && errno != EEXIST)
            return false;
        ctx.side_ino_added = true;
    }
    op->side_watching = true;
    __atomic_add_fetch(&xpw_side_waiters, 1u, __ATOMIC_SEQ_CST);
    return true;
}
int xpw_side_ms(xpw_reactor_ctx &ctx, xpw_op *op, tt_pipe *p, ns_slot *sl)
{
    if (!op->side_watching) {
        if (++op->side_looks <= 20) return 5;
        op->side_looks = 0;
        return xpw_ensure_side_watch(ctx, op, p) ? 0 : 5;
    }
    uint32_t f = __atomic_load_n(&sl->pw_flags, __ATOMIC_SEQ_CST);
    while ((f & 10u) == 2u && !__atomic_compare_exchange_n(&sl->pw_flags, &f, f | 8u, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {}
    if (!(f & 2u)) return 0;
    return __atomic_load_n(&sl->pw_pid, __ATOMIC_ACQUIRE) == (uint32_t)tt_self_pid() ? -1 : 1000;
}
static inline uint64_t xpw_deadline_ms(uint64_t now_100ns, int ms)
{
    return ms < 0 ? UINT64_MAX : now_100ns + (uint64_t)ms * 10000ull;
}
void xpw_step_op(xpw_reactor_ctx &ctx, xpw_op *op, uint64_t now_100ns)
{
    tt_object *o = op->o;
    tt_pipe *p = o->u.file.pipe;
    ns_slot *sl = p ? slot_of(p) : nullptr;
    uint32_t my_dir = (p && !p->server) ? 4u : 0u;
    for (;;) {
        if (op->phase == XPW_PH_INIT) {
            if (op->fd >= 0) {
                if (p) end_fd_pin(o, p, op->pin);
                op->phase = XPW_PH_SIDECAR;
            } else if (p && sl && xpw_active_dir(p, true)) {
                op->phase = XPW_PH_WAIT_PEER;
            } else {
                op->phase = XPW_PH_DRAIN;
            }
            continue;
        }
        if (op->phase == XPW_PH_SIDECAR) {
            uint32_t pev = op->pending_pin_ev;
            op->pending_pin_ev = 0;
            if (pev && p) {
                uint32_t eff = __atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) ? (pev & ~(uint32_t)EPOLLRDHUP) : pev;
                if (eff & (EPOLLHUP | EPOLLRDHUP | EPOLLERR)) op->peer_gone = true;
            }
            bool done = false;
            NTSTATUS comp_st = 0;
            DWORD comp_bytes = op->orig_n;
            uint32_t cst = __atomic_load_n(&op->cancel_status, __ATOMIC_ACQUIRE);
            if (cst) {
                comp_st = (NTSTATUS)cst; comp_bytes = 0; done = true;
            } else if (!p || !sl) {
                comp_st = ST_PIPE_BROKEN; comp_bytes = 0; done = true;
            } else {
                uint64_t cur_gen = __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE);
                if (cur_gen != op->gen || (__atomic_load_n(&sl->state, __ATOMIC_ACQUIRE) != S_CONNECTED && !__atomic_load_n(&p->released, __ATOMIC_ACQUIRE))) {
                    comp_st = (!p->server && client_dropped(p)) ? ST_PIPE_DISCONNECTED : ST_PIPE_BROKEN;
                    comp_bytes = 0;
                    done = true;
                } else {
                    uint32_t fl = __atomic_load_n(&sl->pw_flags, __ATOMIC_ACQUIRE);
                    if (!(fl & 2u) || (fl & 4u) != my_dir) {
                        comp_st = 0; comp_bytes = op->orig_n; done = true;
                    } else if (op->peer_gone || writes_on(p)) {
                        comp_st = ST_PIPE_BROKEN; comp_bytes = 0; done = true;
                    }
                }
            }
            if (!done) {
                int ms = xpw_side_ms(ctx, op, p, sl);
                if (ms == 0) continue;
                uint32_t want_ev = __atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) ? 0u : (uint32_t)EPOLLRDHUP;
                bool ok = xpw_ep_set_pin(ctx, op, op->pin.fd, want_ev);
                if (!ok && (ms < 0 || ms > 5)) ms = 5;
                op->next_check_100ns = xpw_deadline_ms(now_100ns, ms);
                return;
            }
            xpw_leave_side_watch(op);
            xpw_ep_set_pin(ctx, op, -1, 0);
            op->pin.release();
            close(op->fd);
            op->fd = -1;
            if (p && p->n && sl && comp_st != 0) {
                guard(p->n);
                uint32_t fl = __atomic_load_n(&sl->pw_flags, __ATOMIC_ACQUIRE);
                if (__atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == op->gen && (fl & 2u) && (fl & 4u) == my_dir) {
                    unlink(op->path.c_str());
                    xpw_clear(p, sl);
                }
                unguard(p->n);
            }
            OVERLAPPED_ *pov = op->ov;
            if (pov) tt_overlapped_complete(o, pov, (DWORD)comp_st, comp_bytes, false);
            if (!op->skip_done) tt_pipe_transfer_done(o);
            if (p) { tt::SysvScopedLock l(p->fd_lock); op->ov = nullptr; if (p->xpw_cv_waiters > 0) pthread_cond_broadcast(&p->xpw_cv); }
            else { op->ov = nullptr; }
            op->phase = XPW_PH_DRAIN;
            continue;
        }
        if (op->phase == XPW_PH_WAIT_PEER) {
            if (!p || !sl || !xpw_active_dir(p, true) ||
                __atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) ||
                __atomic_load_n(&sl->state, __ATOMIC_ACQUIRE) != S_CONNECTED ||
                (!p->server && __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) != p->gen)) {
                xpw_leave_side_watch(op);
                op->phase = XPW_PH_DRAIN;
                continue;
            }
            int ms = xpw_side_ms(ctx, op, p, sl);
            if (ms == 0) continue;
            op->next_check_100ns = xpw_deadline_ms(now_100ns, ms);
            return;
        }
        if (op->phase == XPW_PH_DRAIN) {
            if (!op->cur_d) {
                if (!p) {
                    op->phase = XPW_PH_DONE;
                    return;
                }
                tt::SysvScopedLock l(p->fd_lock);
                if (p->xpw_q.empty()) {
                    if (p->xpw == op) p->xpw = nullptr;
                    if (p->xpw_cv_waiters > 0) pthread_cond_broadcast(&p->xpw_cv);
                    xpw_idle(p);
                    op->phase = XPW_PH_DONE;
                    return;
                }
                xpw_deferred *d = p->xpw_q.front();
                p->xpw_q.pop_front();
                op->cur_d = d;
                op->cur_d_seq = ++p->xpw_seq;
                op->drain_sent = 0;
                op->drain_inited = false;
                op->pending_pin_ev = 0;
                op->pending_told_ev = 0;
            }
            xpw_deferred *d = op->cur_d;
            auto ends = [&]() { return __atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) && (!d->ov || __atomic_load_n(&p->shared, __ATOMIC_ACQUIRE)); };
            auto finish_d = [&](NTSTATUS dst) {
                xpw_leave_side_watch(op);
                xpw_ep_set_told(ctx, op, -1);
                xpw_ep_set_pin(ctx, op, -1, 0);
                op->drain_m.drop();
                op->pin.release();
                if (dst == ST_PIPE_CLOSING) dst = ST_PIPE_BROKEN;   /* it pended (q1440.broken.write.*.overlapped.other_end_closed: C000014B) */
                if (d->apc && d->ov) pipe_complete_apc(d->ov, dst, dst ? 0 : d->orig_n, d->apc, d->apc_thread, true);
                else if (d->ov) tt_overlapped_complete(d->o, d->ov, (DWORD)dst, dst ? 0 : d->orig_n, false);
                if (!d->skip_done && d->ov) tt_pipe_transfer_done(d->o);
                { tt::SysvScopedLock l(p->fd_lock); if (op->cur_d == d) op->cur_d = nullptr; if (p->xpw_cv_waiters > 0) pthread_cond_broadcast(&p->xpw_cv); }
                tt_object *do_rel = d->o;
                delete d;
                if (do_rel) tt_object_release(do_rel);
            };
            if (!op->drain_inited) {
                op->drain_inited = true;
                NTSTATUS dst = (NTSTATUS)__atomic_load_n(&d->cancel_status, __ATOMIC_ACQUIRE);
                if (!dst && ends())
                    dst = __atomic_load_n(&p->shared, __ATOMIC_ACQUIRE) ? ST_CANCELLED : ST_PIPE_BROKEN;
                if (!dst) dst = end_fd_pin(d->o, p, op->pin);
                if (dst) { finish_d(dst); continue; }
            }
            uint32_t pev = op->pending_pin_ev;
            op->pending_pin_ev = 0;
            op->pending_told_ev = 0;
            if (op->drain_m.sent && !op->drain_m.state()) { finish_d(0); continue; }
            if (pev) {
                uint32_t eff = __atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) ? (pev & ~(uint32_t)EPOLLRDHUP) : pev;
                if (eff & (EPOLLHUP | EPOLLRDHUP | EPOLLERR)) {
                    finish_d(client_dropped(p) ? ST_PIPE_DISCONNECTED : ST_PIPE_CLOSING);
                    continue;
                }
            }
            DWORD rem = (DWORD)(d->len - d->off);
            if (!(op->drain_sent < rem || (d->is_msg && rem == 0))) { finish_d(0); continue; }
            uint32_t cst = __atomic_load_n(&d->cancel_status, __ATOMIC_ACQUIRE);
            if (cst) { finish_d(op->drain_m.take_back(p) ? (NTSTATUS)cst : 0); continue; }
            if (ends() || __atomic_load_n(&d->o->u.file.fd, __ATOMIC_ACQUIRE) != op->pin.fd) {
                finish_d(client_dropped(p) ? ST_PIPE_DISCONNECTED : ST_PIPE_BROKEN);
                continue;
            }
            DWORD prev_sent = op->drain_sent;
            NTSTATUS sst = op->drain_m.sent ? op->drain_m.state()
                         : pipe_send(p, op->pin.fd, d->data + d->off, rem, false, &op->drain_sent, false, d->o, /*xpw_drain=*/true, &op->drain_m);
            if (sst == 0) { finish_d(0); continue; }
            if (sst != ST_PENDING) { finish_d(sst); continue; }
            uint32_t close_ev = __atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) ? 0u : (uint32_t)EPOLLRDHUP;
            if (op->drain_m.sent) {
                bool ok = xpw_ep_set_told(ctx, op, op->drain_m.told);
                ok = xpw_ep_set_pin(ctx, op, op->pin.fd, close_ev) && ok;
                int ms = d->ov ? -1 : 50;
                if (!ok && (ms < 0 || ms > 5)) ms = 5;
                op->next_check_100ns = xpw_deadline_ms(now_100ns, ms);
                return;
            }
            xpw_ep_set_told(ctx, op, -1);
            DWORD left_rem = rem > op->drain_sent ? rem - op->drain_sent : 0u;
            bool qwait = left_rem > 0 && quota_needs_wait(p, left_rem);
            if (qwait) {
                if (sl) __atomic_or_fetch(&sl->c_sqos, end_bit(QUOTA_WAIT, p->server), __ATOMIC_SEQ_CST);
                bool watched = xpw_ensure_side_watch(ctx, op, p);
                if (!quota_needs_wait(p, left_rem)) continue;
                bool ok = xpw_ep_set_pin(ctx, op, op->pin.fd, close_ev);
                op->next_check_100ns = xpw_deadline_ms(now_100ns, (watched && ok) ? 50 : 5);
                return;
            }
            /* Avoid busy-spinning on level-triggered EPOLLOUT when blocked on wr_lock rather than socket space. */
            if ((pev & EPOLLOUT) && op->drain_sent == prev_sent) {
                xpw_ep_set_pin(ctx, op, op->pin.fd, close_ev);
                op->next_check_100ns = xpw_deadline_ms(now_100ns, 2);
                return;
            }
            bool ok = xpw_ep_set_pin(ctx, op, op->pin.fd, (uint32_t)EPOLLOUT | close_ev);
            op->next_check_100ns = xpw_deadline_ms(now_100ns, ok ? 50 : 5);
            return;
        }
        return;
    }
}

struct xpw_reactor_start { int epfd, wake_fd; };
void *xpw_reactor_thread(void *arg)
{
    xpw_reactor_start *st = (xpw_reactor_start *)arg;
    xpw_reactor_ctx ctx;
    ctx.epfd = st->epfd;
    ctx.wake_fd = st->wake_fd;
    delete st;
    xpw_op *active_head = nullptr, *active_tail = nullptr;
    struct epoll_event evs[64];
    for (;;) {
        if (__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE)) break;
        uint64_t now_100ns = tt_monotonic_100ns();
        uint64_t min_100ns = UINT64_MAX;
        for (xpw_op *op = active_head; op; op = op->rx_next) {
            if (op->next_check_100ns < min_100ns) min_100ns = op->next_check_100ns;
        }
        int timeout_ms = -1;
        if (min_100ns != UINT64_MAX) {
            if (min_100ns <= now_100ns) timeout_ms = 0;
            else {
                uint64_t diff = min_100ns - now_100ns;
                timeout_ms = diff >= (uint64_t)INT_MAX * 10000ull ? INT_MAX : (int)((diff + 9999ull) / 10000ull);
                if (timeout_ms < 1) timeout_ms = 1;
            }
        }
        int n;
        do { n = epoll_wait(ctx.epfd, evs, 64, timeout_ms); } while (n < 0 && errno == EINTR);
        if (__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE)) break;
        if (n < 0) {
            if (errno == EBADF) break;
            continue;
        }
        /* Pass 1: record fd events on live ops without mutating or deleting anything (UAF-proof). */
        bool got_wake = false, got_side_ino = false;
        for (int i = 0; i < n; i++) {
            uint64_t tag = evs[i].data.u64;
            if (tag == 1u) {
                pipe_efd_drain(ctx.wake_fd);
                __atomic_store_n(&g_xpw_kicked, 0u, __ATOMIC_SEQ_CST);
                got_wake = true;
            } else if (tag == 2u) {
                got_side_ino = true;
            } else if ((tag & 3u) == 3u) {
                xpw_op *op = (xpw_op *)(uintptr_t)(tag & ~(uint64_t)3u);
                op->pending_told_ev |= evs[i].events;
                op->dirty = true;
            } else {
                xpw_op *op = (xpw_op *)(uintptr_t)tag;
                op->pending_pin_ev |= evs[i].events;
                op->dirty = true;
            }
        }
        if (got_side_ino) side_wake_impl(nullptr, false);
        bool side_dirty = got_side_ino || (__atomic_exchange_n(&g_xpw_side_dirty, 0u, __ATOMIC_ACQ_REL) != 0);
        if (got_wake) {
            xpw_op *batch = nullptr;
            {
                tt::SysvScopedLock l(g_xpw_mu);
                batch = g_xpw_pend_head;
                g_xpw_pend_head = g_xpw_pend_tail = nullptr;
            }
            while (batch) {
                xpw_op *op = batch;
                batch = op->pend_next;
                op->pend_next = nullptr;
                op->rx_prev = active_tail;
                op->rx_next = nullptr;
                if (active_tail) active_tail->rx_next = op;
                else active_head = op;
                active_tail = op;
                op->dirty = true;
            }
        }
        now_100ns = tt_monotonic_100ns();
        for (xpw_op *op = active_head; op; ) {
            xpw_op *next = op->rx_next;
            bool woken = __atomic_exchange_n(&op->woken, 0u, __ATOMIC_ACQ_REL) != 0;
            bool due = op->next_check_100ns <= now_100ns;
            bool side_hit = side_dirty && op->side_watching;
            if (op->dirty || woken || due || side_hit) {
                op->dirty = false;
                xpw_step_op(ctx, op, now_100ns);
                if (op->phase == XPW_PH_DONE) {
                    if (op->rx_prev) op->rx_prev->rx_next = op->rx_next;
                    else active_head = op->rx_next;
                    if (op->rx_next) op->rx_next->rx_prev = op->rx_prev;
                    else active_tail = op->rx_prev;
                    tt_object *rel_o = op->o;
                    delete op;
                    tt_object_release(rel_o);
                }
            }
            op = next;
        }
    }
    return nullptr;
}

static void xpw_spawn_undo(void *p)
{
    if (!p) return;
    tt::PlainLock l(g_xpw_mu);
    if (__atomic_load_n(&g_xpw_state, __ATOMIC_ACQUIRE) == 1) {
        __atomic_store_n(&g_xpw_state, 0, __ATOMIC_RELEASE);
        pthread_cond_broadcast(&g_xpw_cv);
    }
}

bool xpw_reactor_submit(xpw_op *op)
{
    if (__builtin_expect(__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) != 0, 0))
        return false;
    if (__builtin_expect(__atomic_load_n(&g_xpw_state, __ATOMIC_ACQUIRE) != 2, 0)) {
        pthread_once(&g_xpw_atfork_once, xpw_atfork_reg);
        tt::UnwindUndo spawn_u(nullptr, xpw_spawn_undo, true);
        bool need_spawn = false;
        {
            tt::SysvScopedLock l(g_xpw_mu);
            while (g_xpw_state == 1 && !tt_process_only_exiter()) tt_cond_wait_look(&g_xpw_cv, &g_xpw_mu);
            if (g_xpw_state == 0) {
                __atomic_store_n(&g_xpw_state, 1, __ATOMIC_RELEASE);
                spawn_u.held((void *)(uintptr_t)1);
                tt_nosuspend_enter();
                need_spawn = true;
            }
        }
        if (need_spawn) {
            int epfd = epoll_create1(EPOLL_CLOEXEC);
            int wfd = epfd >= 0 ? eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) : -1;
            int rc = -1;
            if (epfd >= 0 && wfd >= 0) {
                struct epoll_event ev = {};
                ev.events = EPOLLIN;
                ev.data.u64 = 1u;
                xpw_reactor_start *st = new (std::nothrow) xpw_reactor_start{ epfd, wfd };
                if (st && epoll_ctl(epfd, EPOLL_CTL_ADD, wfd, &ev) == 0) {
                    pthread_t th;
                    pthread_attr_t attr;
                    pthread_attr_init(&attr);
                    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
                    pthread_attr_setstacksize(&attr, 128 << 10);
                    sigset_t all, prev;
                    sigfillset(&all);
                    sigdelset(&all, SIGSEGV);
                    sigdelset(&all, SIGBUS);
                    sigdelset(&all, SIGFPE);
                    sigdelset(&all, SIGILL);
                    sigdelset(&all, SIGABRT);
                    sigdelset(&all, SIGSYS);
                    sigdelset(&all, SIGTRAP);
                    pthread_sigmask(SIG_SETMASK, &all, &prev);
                    rc = pthread_create(&th, &attr, xpw_reactor_thread, st);
                    pthread_sigmask(SIG_SETMASK, &prev, nullptr);
                    pthread_attr_destroy(&attr);
                }
                if (rc != 0) delete st;
            }
            {
                tt::PlainLock l(g_xpw_mu);
                if (rc == 0) {
                    g_xpw_epfd = epfd;
                    __atomic_store_n(&g_xpw_wake_fd, wfd, __ATOMIC_RELEASE);
                    __atomic_store_n(&g_xpw_state, 2, __ATOMIC_RELEASE);
                } else {
                    if (wfd >= 0) close(wfd);
                    if (epfd >= 0) close(epfd);
                    __atomic_store_n(&g_xpw_state, 0, __ATOMIC_RELEASE);
                }
                spawn_u.end();
                pthread_cond_broadcast(&g_xpw_cv);
            }
            tt_nosuspend_leave();
            if (rc != 0) return false;
        }
    }
    {
        tt::SysvScopedLock l(g_xpw_mu);
        if (g_xpw_state != 2) return false;
        op->pend_next = nullptr;
        if (g_xpw_pend_tail) g_xpw_pend_tail->pend_next = op;
        else g_xpw_pend_head = op;
        g_xpw_pend_tail = op;
    }
    xpw_reactor_wake();
    return true;
}
} // namespace
static void xpw_signal_cancel(tt_pipe *p, void *ovp, tt_thread *only, DWORD status,
                              bool *did_any = nullptr)
{
    uint64_t only_serial = only ? only->serial : 0;
    uint32_t cst = status ? status : (uint32_t)ST_CANCELLED;
    uint64_t wait_op_seq = 0;
    OVERLAPPED_ *wait_ov = nullptr;
    uint64_t wait_cur_d_seq = 0;
    bool completing = false;
    tt::UnwindUndo cv_wait_undo(nullptr, [](void *arg) {
        if (!arg) return;
        tt_pipe *pp = (tt_pipe *)arg;
        tt::PlainLock l(pp->fd_lock);
        if (pp->xpw_cv_waiters) pp->xpw_cv_waiters--;
    }, /*at_end=*/true);
    tt::UnwindUndo wait_undo(nullptr, [](void *arg) {
        if (!arg) return;
        tt_pipe *pp = (tt_pipe *)arg;
        tt::PlainLock l(pp->fd_lock);
        if (pp->xpw_completing.waiters) pp->xpw_completing.waiters--;
    }, /*at_end=*/true);
    auto wait_barriers_locked = [&]() {
        if (!tt_process_only_exiter() && wait_op_seq && p->xpw && p->xpw->seq == wait_op_seq &&
            ((wait_ov && p->xpw->ov == wait_ov) || (wait_cur_d_seq && p->xpw->cur_d && p->xpw->cur_d_seq == wait_cur_d_seq))) {
            p->xpw_cv_waiters++;
            cv_wait_undo.held(p);
            while (!tt_process_only_exiter() && wait_op_seq && p->xpw && p->xpw->seq == wait_op_seq &&
                   ((wait_ov && p->xpw->ov == wait_ov) || (wait_cur_d_seq && p->xpw->cur_d && p->xpw->cur_d_seq == wait_cur_d_seq)))
                tt_cond_wait_look(&p->xpw_cv, &p->fd_lock);
            p->xpw_cv_waiters--;
            cv_wait_undo.end();
        }
        if (!tt_process_only_exiter() && p->xpw_completing.under_way) {
            p->xpw_completing.waiters++;
            wait_undo.held(p);
            while (p->xpw_completing.under_way && !tt_process_only_exiter())
                tt_cond_wait_look(&p->xpw_cv, &p->fd_lock);
            p->xpw_completing.waiters--;
            wait_undo.end();
        }
    };
    for (;;) {
        PipeDone batch[16];
        xpw_deferred *del[16];
        size_t bn = 0;
        {
            tt::SysvScopedLock l(p->fd_lock);
            xpw_op *op = p->xpw;
            bool wake = false;
            if (op) {
                if (op->ov && (!ovp || op->ov == (OVERLAPPED_ *)ovp) && (!only_serial || op->issuer == only_serial)) {
                    uint32_t z = 0;
                    if (__atomic_compare_exchange_n(&op->cancel_status, &z, cst, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                        wake = true;
                        if (did_any) *did_any = true;
                    }
                    wait_op_seq = op->seq;
                    wait_ov = op->ov;
                }
                if (op->cur_d && op->cur_d->ov && (!ovp || op->cur_d->ov == (OVERLAPPED_ *)ovp) && (!only_serial || op->cur_d->issuer == only_serial)) {
                    uint32_t z = 0;
                    if (__atomic_compare_exchange_n(&op->cur_d->cancel_status, &z, cst, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                        wake = true;
                        if (did_any) *did_any = true;
                    }
                    wait_op_seq = op->seq;
                    wait_cur_d_seq = op->cur_d_seq;
                }
            }
            if (wake && op) {
                __atomic_store_n(&op->woken, 1u, __ATOMIC_RELEASE);
                xpw_reactor_wake();
            }
            for (auto it = p->xpw_q.begin(); it != p->xpw_q.end() && bn < 16; ) {
                xpw_deferred *qd = *it;
                if (qd->ov && (!ovp || qd->ov == (OVERLAPPED_ *)ovp) && (!only_serial || qd->issuer == only_serial)) {
                    it = p->xpw_q.erase(it);
                    batch[bn] = { qd->o, qd->ov, (NTSTATUS)cst, 0, qd->apc, qd->apc_thread, true };
                    del[bn++] = qd;
                    if (did_any) *did_any = true;
                } else {
                    ++it;
                }
            }
            if (!p->xpw && p->xpw_q.empty()) xpw_idle(p);
            if (bn) {
                if (!completing) {
                    p->xpw_completing.begin();
                    completing = true;
                }
            } else {
                if (completing) p->xpw_completing.end(&p->xpw_cv);
                wait_barriers_locked();
                return;
            }
        }
        for (size_t i = 0; i < bn; i++) {
            delete del[i];
            flush_pipe_done_one(batch[i]);
        }
    }
}
static bool xpw_enqueue_deferred(tt_object *o, tt_pipe *p, xpw_deferred *d)
{
    xpw_op *spawn_op = nullptr;
    struct NsHold {
        bool on = false;
        void enter() { if (!on) { tt_nosuspend_enter(); on = true; } }
        void leave() { if (on) { on = false; tt_nosuspend_leave(); } }
        ~NsHold() { leave(); }
    } ns;
    {
        tt::SysvScopedLock l(p->fd_lock);
        if (__atomic_load_n(&p->closed, __ATOMIC_ACQUIRE)) return false;
        if (!tt::try_deque_push_ok(p->xpw_q)) return false;
        p->xpw_q.push_back(d);
        __atomic_store_n(&p->xpw_busy, 1u, __ATOMIC_RELEASE);
        if (!p->xpw) {
            spawn_op = new (std::nothrow) xpw_op();
            if (!spawn_op) {
                p->xpw_q.pop_back();
                if (p->xpw_q.empty()) xpw_idle(p);
                return false;
            }
            spawn_op->o = o;
            spawn_op->seq = ++p->xpw_seq;
            __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
            p->xpw = spawn_op;
            ns.enter();   /* stay non-stoppable across unlock -> xpw_reactor_submit -> rollback */
        }
    }
    if (spawn_op) {
        if (!xpw_reactor_submit(spawn_op)) {
            bool found_d = false;
            bool orphan_comp = false;
            xpw_deferred *orphans = nullptr, **otail = &orphans;
            {
                tt::SysvScopedLock l(p->fd_lock);
                while (!p->xpw_q.empty()) {
                    xpw_deferred *qd = p->xpw_q.front();
                    p->xpw_q.pop_front();
                    qd->orphan_next = nullptr;
                    *otail = qd;
                    otail = &qd->orphan_next;
                    if (qd != d && qd->ov) orphan_comp = true;
                }
                if (orphan_comp) p->xpw_completing.begin();
                if (p->xpw == spawn_op) { p->xpw = nullptr; if (p->xpw_cv_waiters > 0) pthread_cond_broadcast(&p->xpw_cv); }
                if (!p->xpw && p->xpw_q.empty()) xpw_idle(p);
            }
            delete spawn_op;
            for (xpw_deferred *qd = orphans, *qn; qd; qd = qn) {
                qn = qd->orphan_next;
                qd->orphan_next = nullptr;
                if (qd == d) { found_d = true; continue; }
                tt_object *qo = qd->o;
                if (qd->ov) {
                    bool skip = qd->skip_done;
                    if (qd->apc) pipe_complete_apc(qd->ov, (NTSTATUS)0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */, 0, qd->apc, qd->apc_thread, true);
                    else tt_overlapped_complete(qo, qd->ov, (DWORD)0xC000009A, 0, false);
                    if (!skip) tt_pipe_transfer_done(qo);
                }
                delete qd;
                if (qo) tt_object_release(qo);
            }
            if (orphan_comp) {
                tt::SysvScopedLock l(p->fd_lock);
                p->xpw_completing.end(&p->xpw_cv);
            }
            tt_object_release(o);
            ns.leave();
            return !found_d;
        }
        ns.leave();
    }
    return true;
}
/* Cross-process pending-write sidecar: reader checks if peer published an oversized write (> Q)
 * and whether the writer process still holds byte-0 F_OFD_SETLK (auto-released on TerminateProcess). */
static bool xpw_try_read(tt_pipe *p, void *buf, DWORD n, DWORD *got, NTSTATUS *st_out)
{
    ns_slot *sl = slot_of(p);
    if (!sl || !p->n) return false;
    if (!(__atomic_load_n(&sl->pw_flags, __ATOMIC_SEQ_CST) & 2u)) return false;
    tt::SysvScopedLock rl(p->rl);
    if (p->left_size() != 0) return false;
    for (;;) {
        guard(p->n);
        uint32_t fl = __atomic_load_n(&sl->pw_flags, __ATOMIC_ACQUIRE);
        if (!(fl & 2u)) { unguard(p->n); return false; }
        bool from_client = (fl & 4u) != 0;
        if (from_client != p->server) { unguard(p->n); return false; }
        uint64_t g = __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE);
        if (!p->server && g != p->gen) { unguard(p->n); return false; }
        std::string sp = pw_sidecar_path(p->n, p->slot, g);
        int fd;
        do { fd = open(sp.c_str(), O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
        if (fd < 0) {
            const bool gone = errno == ENOENT;
            if (gone) xpw_clear(p, sl);
            unguard(p->n);
            *got = 0; *st_out = (NTSTATUS)0xC000009A;   /* no descriptor is free: it stays (bug: thrown away, and the writer was told it is read) */
            return !gone;
        }
        struct flock fk = {};
        fk.l_type = F_WRLCK; fk.l_whence = SEEK_SET; fk.l_start = 0; fk.l_len = 1;
        bool alive = !fcntl(fd, F_OFD_GETLK, &fk) && fk.l_type != F_UNLCK;
        if (!alive) {
            close(fd);
            xpw_clear(p, sl);
            unlink(sp.c_str());
            unguard(p->n);
            return false;
        }
        uint32_t total = __atomic_load_n(&sl->pw_total, __ATOMIC_ACQUIRE);
        uint32_t off = __atomic_load_n(&sl->pw_off, __ATOMIC_ACQUIRE);
        if (off >= total) { close(fd); unguard(p->n); return false; }
        uint32_t rem = total - off;
        DWORD want = n < rem ? n : rem;
        bool msg_mode = p->message && p->read_mode;
        if (want == 0) {
            close(fd);
            *got = 0;
            *st_out = msg_mode ? ST_BUFFER_OVERFLOW : 0;
            unguard(p->n);
            return true;
        }
        /* Drop namespace lock across malloc, pread, and guest poke_copy; open fd pins the sidecar inode. */
        unguard(p->n);
        char *tmp = (char *)malloc(want);
        if (!tmp) { close(fd); *st_out = (NTSTATUS)0xC000009A; *got = 0; return true; }
        bool rd_ok = tt_pread_all(fd, tmp, want, off);
        if (!rd_ok) { free(tmp); close(fd); return false; }
        bool ok = tt_poke_copy(buf, tmp, want);
        free(tmp);
        if (!ok) { close(fd); *st_out = (NTSTATUS)0xC0000005; *got = 0; return true; }
        static int8_t xpw_pause_ready = 0;
        static int xpw_pause_val = 0;
        int xpw_pause_ms;
        if (__builtin_expect(__atomic_load_n(&xpw_pause_ready, __ATOMIC_ACQUIRE) != 0, 1)) {
            xpw_pause_ms = __atomic_load_n(&xpw_pause_val, __ATOMIC_RELAXED);
        } else {
            const char *h = getenv("TITANIA_TEST_HOOKS"), *d = getenv("TITANIA_TEST_XPW_READ_PAUSE_MS");
            xpw_pause_ms = h && !strcmp(h, "1") && d ? atoi(d) : 0;
            __atomic_store_n(&xpw_pause_val, xpw_pause_ms, __ATOMIC_RELAXED);
            __atomic_store_n(&xpw_pause_ready, 1, __ATOMIC_RELEASE);
        }
        static uint32_t xpw_pause_used = 0;
        if (__builtin_expect(xpw_pause_ms > 0, 0) && !__atomic_exchange_n(&xpw_pause_used, 1u, __ATOMIC_ACQ_REL)) {
            struct timespec pts = { xpw_pause_ms / 1000, (long)(xpw_pause_ms % 1000) * 1000000L };
            nanosleep(&pts, nullptr);
        }

        guard(p->n);
        struct stat st_fd = {}, st_cur = {};
        bool same_inode = !fstat(fd, &st_fd) && !stat(sp.c_str(), &st_cur) &&
                          st_fd.st_dev == st_cur.st_dev && st_fd.st_ino == st_cur.st_ino;
        struct flock fk2 = {};
        fk2.l_type = F_WRLCK; fk2.l_whence = SEEK_SET; fk2.l_start = 0; fk2.l_len = 1;
        bool alive2 = same_inode && !fcntl(fd, F_OFD_GETLK, &fk2) && fk2.l_type != F_UNLCK;
        close(fd);
        uint32_t fl2 = __atomic_load_n(&sl->pw_flags, __ATOMIC_ACQUIRE);
        uint64_t g2 = __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE);
        if (g2 != g || !(fl2 & 2u) || (((fl2 & 4u) != 0) != p->server)) {
            unguard(p->n);
            return false;
        }
        if (!same_inode) {
            unguard(p->n);
            continue;
        }
        if (!alive2) {
            xpw_clear(p, sl);
            unlink(sp.c_str());
            unguard(p->n);
            return false;
        }
        if (__atomic_load_n(&sl->pw_total, __ATOMIC_ACQUIRE) != total ||
            __atomic_load_n(&sl->pw_off, __ATOMIC_ACQUIRE) != off) {
            unguard(p->n);
            continue;
        }
        off += want;
        __atomic_store_n(&sl->pw_off, off, __ATOMIC_RELEASE);
        if (p->server) __atomic_store_n(&p->read_gen, g, __ATOMIC_RELEASE);   /* (as recv_locked) */
        *got = want;
        if (off >= total) {
            unlink(sp.c_str());
            xpw_clear(p, sl);
            *st_out = 0;
        } else {
            *st_out = msg_mode ? ST_BUFFER_OVERFLOW : 0;
        }
        unguard(p->n);
        return true;
    }
}
static void xpw_peek(tt_pipe *p, void *buf, DWORD n, DWORD &got, DWORD &total, DWORD &msg, bool &bad, bool &full)
{
    ns_slot *sl = slot_of(p);
    if (!sl || !p->n || !(__atomic_load_n(&sl->pw_flags, __ATOMIC_ACQUIRE) & 2u)) return;
    guard(p->n);
    uint32_t fl = __atomic_load_n(&sl->pw_flags, __ATOMIC_ACQUIRE);
    if (!(fl & 2u) || ((fl & 4u) != 0) != p->server) { unguard(p->n); return; }
    uint64_t g = __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE);
    if (!p->server && g != p->gen) { unguard(p->n); return; }
    std::string sp = pw_sidecar_path(p->n, p->slot, g);
    int fd;
    do { fd = open(sp.c_str(), O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) { if (errno == ENOENT) xpw_clear(p, sl); else full = true; unguard(p->n); return; }
    struct flock fk = {};
    fk.l_type = F_WRLCK; fk.l_whence = SEEK_SET; fk.l_start = 0; fk.l_len = 1;
    bool alive = !fcntl(fd, F_OFD_GETLK, &fk) && fk.l_type != F_UNLCK;
    if (!alive) {
        close(fd);
        xpw_clear(p, sl);
        unlink(sp.c_str());
        unguard(p->n);
        return;
    }
    uint32_t tot = __atomic_load_n(&sl->pw_total, __ATOMIC_ACQUIRE);
    uint32_t off = __atomic_load_n(&sl->pw_off, __ATOMIC_ACQUIRE);
    unguard(p->n);
    if (tot > off) {
        uint32_t rem = tot - off;
        if (p->message) {
            if (total == 0 && msg == 0) {
                msg = rem;
                if (buf && n) {
                    DWORD k = n < rem ? n : rem;
                    char *tmp = (char *)malloc(k);
                    if (tmp) {
                        if (tt_pread_all(fd, tmp, k, off)) { if (tt_poke_copy(buf, tmp, k)) got = k; else bad = true; }
                        free(tmp);
                    }
                }
            }
            total += rem;
        } else {
            if (buf && got < n) {
                DWORD k = (n - got) < rem ? (n - got) : rem;
                char *tmp = (char *)malloc(k);
                if (tmp) {
                    if (tt_pread_all(fd, tmp, k, off)) { if (tt_poke_copy((char *)buf + got, tmp, k)) got += k; else bad = true; }
                    free(tmp);
                }
            }
            total += rem;
        }
    }
    close(fd);
}
static int xpw_defer_write_impl(tt_object *o, tt_pipe *p, const void *buf, DWORD n, OVERLAPPED_ *ov, DWORD *err_out = nullptr, pipe_apc_fn apc = nullptr)
{
    auto set_err = [&](DWORD e) {
        if (err_out) *err_out = e;
        else if (tt_thread_has_teb()) tt_set_last_error(e);
    };
    char *copy = nullptr;
    if (n > 0) {
        copy = (char *)malloc(n);
        if (!copy) { set_err(ERROR_NOT_ENOUGH_MEMORY); return -1; }
        if (!tt_peek_copy(copy, buf, n)) { free(copy); set_err(ERROR_NOACCESS); return -1; }
    }
    xpw_deferred *d = new (std::nothrow) xpw_deferred();
    if (!d) { free(copy); set_err(ERROR_NOT_ENOUGH_MEMORY); return -1; }
    d->o = o; d->ov = ov; d->issuer = tt_issuer();
    if (d->ov && d->issuer) d->issuer_track.set(d->issuer);
    d->data = copy; d->len = n; d->off = 0; d->orig_n = n; d->is_msg = p->message;
    d->skip_done = !apc && ov_skip_pipe_done(ov);
    if (!tt_poke<true>(&ov->Internal, (ULONG_PTR)ST_PENDING)) {
        delete d;
        set_err(ERROR_NOACCESS);
        return -1;
    }
    if (apc) { d->apc = apc; d->apc_thread = tt_current(); tt_thread_pin(d->apc_thread); }
    bool queued = false;
    {
        tt::NoStop ns;
        __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
        tt_pipe_transfer_pends(o);
        queued = xpw_enqueue_deferred(o, p, d);
        if (!queued) {
            bool skip_done = d->skip_done;
            delete d;
            if (tt_poke<true>(&ov->Internal, (ULONG_PTR)ST_PIPE_BROKEN))
                tt_ov_wake_if_needed(ov);
            if (!skip_done) tt_pipe_transfer_done(o);
            tt_object_release(o);
        }
    }
    if (!queued) {
        set_err(ERROR_BROKEN_PIPE_);
        return -1;
    }
    set_err(ERROR_IO_PENDING);
    return 1;
}
int tt_pipe_xpw_defer_write(tt_object *o, void *ovp, const void *buf, DWORD n, DWORD *err_out = nullptr)
{
    tt_pipe *p = o && o->type == TT_OBJ_FILE ? o->u.file.pipe : nullptr;
    OVERLAPPED_ *ov = (OVERLAPPED_ *)ovp;
    if (!p || !ov || !o->u.file.overlapped || p->nowait || !xpw_write_busy(p)) return 0;
    return xpw_defer_write_impl(o, p, buf, n, ov, err_out);
}
/* Returns: 1 = pended (ERROR_IO_PENDING), -1 = failed (LastError set), 0 = not applicable. */
static int xpw_try_start_write(tt_object *o, tt_pipe *p, const void *buf, DWORD n, OVERLAPPED_ *ov)
{
    if (!ov || !o->u.file.overlapped || p->nowait || !p->n || p->slot < 0) return 0;
    ns_slot *sl = slot_of(p);
    if (!sl) return 0;
    /* If a same-direction xpw or deferred write queue is already active, enqueue behind it to preserve FIFO. */
    if (xpw_write_busy(p)) return xpw_defer_write_impl(o, p, buf, n, ov);
    if (!n) return 0;
    int my_d = p->server ? 0 : 1;
    uint32_t Q = p->server ? sl->out_size : sl->in_size;
    if (!Q || n <= Q) return 0;
    uint64_t g = p->server ? __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) : p->gen;
    if (!g) return 0;
    uint32_t *peer_rd_pend = p->server ? &sl->c_rd_pend : &sl->s_rd_pend;
    /* Never divert to sidecar if AF_UNIX already has unread bytes (FIFO) or peer already has an armed reader. */
    if (conn_sock_used(sl, my_d) != 0 || __atomic_load_n(peer_rd_pend, __ATOMIC_SEQ_CST) != 0) return 0;
    if (__atomic_load_n(&sl->pw_flags, __ATOMIC_ACQUIRE) & 2u)   /* that of a closed end, which waits on: this write pends and ends, as with a sidecar of its own */
        return __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == g && writes_on(p) ? xpw_defer_write_impl(o, p, buf, n, ov) : 0;
    std::string sp = pw_sidecar_path(p->n, p->slot, g);
    guard(p->n);
    if (__atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) != g ||
        (__atomic_load_n(&sl->pw_flags, __ATOMIC_ACQUIRE) & 2u) ||
        conn_sock_used(sl, my_d) != 0 ||
        __atomic_load_n(peer_rd_pend, __ATOMIC_SEQ_CST) != 0) {
        unguard(p->n);
        return 0;
    }
    int fd = tt_open_eintr(sp.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0 && errno == EEXIST) {
        int probe = tt_open_eintr(sp.c_str(), O_RDONLY | O_CLOEXEC);
        bool stale = probe >= 0 || errno == ENOENT;   /* (not when no descriptor is free) */
        if (probe >= 0) {
            struct flock fk = {};
            fk.l_type = F_WRLCK; fk.l_whence = SEEK_SET; fk.l_start = 0; fk.l_len = 1;
            if (!fcntl(probe, F_OFD_GETLK, &fk) && fk.l_type != F_UNLCK) stale = false;
            close(probe);
        }
        if (stale) {
            unlink(sp.c_str());
            fd = tt_open_eintr(sp.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        }
    }
    if (fd < 0) { unguard(p->n); return 0; }
    if (!lk(fd, F_OFD_SETLK, F_WRLCK, 0)) { close(fd); unlink(sp.c_str()); unguard(p->n); return 0; }
    unguard(p->n);
    const char *src = (const char *)buf;
    char chunk[2048];
    size_t wtot = 0;
    tt_fd_fill(fd, n);   /* (writes alone may take a huge page; no room: they say so) */
    while (wtot < n) {
        size_t take = n - wtot > sizeof chunk ? sizeof chunk : (size_t)(n - wtot);
        if (!tt_peek_copy(chunk, src + wtot, take)) {
            close(fd); unlink(sp.c_str());
            tt_set_last_error(ERROR_NOACCESS);
            return -1;
        }
        if (!tt_pwrite_all(fd, chunk, take, wtot)) { close(fd); unlink(sp.c_str()); return 0; }
        wtot += take;
    }
    xpw_op *op = new (std::nothrow) xpw_op();
    if (!op) { close(fd); unlink(sp.c_str()); return 0; }
    op->o = o; op->ov = ov; op->issuer = tt_current() ? tt_current()->serial : 0;
    if (op->ov && op->issuer) op->issuer_track.set(op->issuer);
    op->gen = g; op->orig_n = n; op->skip_done = ov_skip_pipe_done(ov);
    op->fd = fd; op->path = sp;
    if (!tt_poke<true>(&ov->Internal, (ULONG_PTR)ST_PENDING)) {
        op->fd = -1; close(fd); unlink(sp.c_str()); delete op;
        tt_set_last_error(ERROR_NOACCESS);
        return -1;
    }
    /* Lock order: guard(p->n) -> p->fd_lock. Publish pw_flags with SEQ_CST and re-check peer_rd_pend
     * while holding guard(p->n) so xpw_try_read cannot observe a torn-down sidecar. */
    guard(p->n);
    if (__atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) != g ||
        (__atomic_load_n(&sl->pw_flags, __ATOMIC_ACQUIRE) & 2u) ||
        conn_sock_used(sl, my_d) != 0 ||
        __atomic_load_n(peer_rd_pend, __ATOMIC_SEQ_CST) != 0) {
        unguard(p->n);
        op->fd = -1; close(fd); unlink(sp.c_str()); delete op;
        return 0;
    }
    __atomic_store_n(&sl->pw_pid, (uint32_t)tt_self_pid(), __ATOMIC_RELEASE);
    __atomic_store_n(&sl->pw_total, n, __ATOMIC_RELEASE);
    __atomic_store_n(&sl->pw_off, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&sl->pw_flags, (uint32_t)((p->message ? 1u : 0u) | 2u | (p->server ? 0u : 4u)), __ATOMIC_SEQ_CST);
    if (__atomic_load_n(peer_rd_pend, __ATOMIC_SEQ_CST) != 0) {
        xpw_clear(p, sl);
        unguard(p->n);
        op->fd = -1; close(fd); unlink(sp.c_str()); delete op;
        return 0;
    }
    {
        tt::SysvScopedLock l(p->fd_lock);
        if (p->xpw || __atomic_load_n(&p->closed, __ATOMIC_ACQUIRE)) {
            xpw_clear(p, sl);
            unguard(p->n);
            op->fd = -1; close(fd); unlink(sp.c_str()); delete op;
            return 0;
        }
        __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
        op->seq = ++p->xpw_seq;
        p->xpw = op;
        __atomic_store_n(&p->xpw_busy, 1u, __ATOMIC_RELEASE);
    }
    fchmod(p->n->fd, 0600);   /* a read in a program that an older Titania still runs hears of it only so (it watches the file and does not count itself) */
    /* Keep tt_nosuspend across unguard -> tt_pipe_transfer_pends -> xpw_reactor_submit -> rollback so TerminateThread
     * cannot wedge sl->pw_flags, p->xpw, or tt_pipe_transfer_pends without a running xpw watcher. */
    struct NsHold {
        bool on = true;
        NsHold() { tt_nosuspend_enter(); }
        void leave() { if (on) { on = false; tt_nosuspend_leave(); } }
        ~NsHold() { leave(); }
    } ns;
    unguard(p->n);
    tt_pipe_transfer_pends(o);
    if (!xpw_reactor_submit(op)) {
        bool already_read = false;
        bool orphan_comp = false;
        xpw_deferred *orphans = nullptr, **otail = &orphans;
        guard(p->n);
        if (__atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == g) {
            if (__atomic_load_n(&sl->pw_off, __ATOMIC_ACQUIRE) == 0) {
                xpw_clear(p, sl);
                unlink(sp.c_str());
            } else {
                already_read = true;
            }
        }
        {
            tt::SysvScopedLock l(p->fd_lock);
            while (!p->xpw_q.empty()) {
                xpw_deferred *qd = p->xpw_q.front();
                p->xpw_q.pop_front();
                qd->orphan_next = nullptr;
                *otail = qd;
                otail = &qd->orphan_next;
                if (qd->ov) orphan_comp = true;
            }
            if (orphan_comp) p->xpw_completing.begin();
            if (p->xpw == op) { p->xpw = nullptr; if (p->xpw_cv_waiters > 0) pthread_cond_broadcast(&p->xpw_cv); }
            if (!p->xpw && p->xpw_q.empty()) xpw_idle(p);
        }
        unguard(p->n);
        bool skip_done = op->skip_done;
        op->fd = -1; close(fd); delete op;
        if (!skip_done) tt_pipe_transfer_done(o);
        for (xpw_deferred *qd = orphans, *qn; qd; qd = qn) {
            qn = qd->orphan_next;
            qd->orphan_next = nullptr;
            tt_object *qo = qd->o;
            if (qd->ov) {
                bool skip = qd->skip_done;
                if (qd->apc) pipe_complete_apc(qd->ov, (NTSTATUS)0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */, 0, qd->apc, qd->apc_thread, true);
                else tt_overlapped_complete(qo, qd->ov, (DWORD)0xC000009A, 0, false);
                if (!skip) tt_pipe_transfer_done(qo);
            }
            delete qd;
            if (qo) tt_object_release(qo);
        }
        if (orphan_comp) {
            tt::SysvScopedLock l(p->fd_lock);
            p->xpw_completing.end(&p->xpw_cv);
        }
        tt_object_release(o);
        if (already_read) {
            if (tt_poke<true>(&ov->Internal, (ULONG_PTR)0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */))
                tt_ov_wake_if_needed(ov);
            ns.leave();
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return -1;
        }
        ns.leave();
        return 0;
    }
    ns.leave();
    tt_set_last_error(ERROR_IO_PENDING);
    return 1;
}
/* a write that nobody waits in and that has to pend here: a sidecar, or a long message that does not fit. As xpw_try_start_write */
static int xpw_start_write(tt_object *o, tt_pipe *p, const void *buf, DWORD n, OVERLAPPED_ *ov, pipe_apc_fn apc)
{
    if (tt_async_behind(o, true) || tt_async_write_thread(o)) return 0;   /* tt_async_io lists it behind the older write; what starts here would overtake that */
    const int r = apc ? 0 : xpw_try_start_write(o, p, buf, n, ov);
    if (r || !p->message || n <= PIPE_MSG_CHUNK || !ov || !o->u.file.overlapped || p->nowait || !slot_of(p) || long_fits(p, n)) return r;
    return xpw_defer_write_impl(o, p, buf, n, ov, nullptr, apc);
}
/* iocp.cpp: cancel pending in-process reads/writes and cross-process sidecar on a pipe end */
bool tt_pipe_cancel_conn(tt_object *o, void *ovp, tt_thread *only, DWORD status)
{
    tt_pipe *p = o && o->type == TT_OBJ_FILE ? o->u.file.pipe : nullptr;
    if (!p) return false;
    bool any = false;
    xpw_signal_cancel(p, ovp, only, status, &any);
    pipe_conn *c = conn_acquire(o, p, true);
    if (!c) return any;
    int wr_dir = p->server ? 0 : 1;
    int rd_dir = p->server ? 1 : 0;
    uint64_t only_serial = only ? only->serial : 0;
    {
        ConnDone done(c);
        {
            tt::SysvScopedLock l(c->mu);
            auto &rqs = c->dir[rd_dir].reads;
            for (auto it = rqs.begin(); it != rqs.end(); ) {
                pipe_pr *r = *it;
                if (r->reader_obj == o && (!ovp || r->ov == (OVERLAPPED_ *)ovp) && (!only_serial || r->issuer == only_serial)) {
                    it = rqs.erase(it);
                    done.items.push_pr(r, (NTSTATUS)status, 0);
                    any = true;
                } else ++it;
            }
            auto &wqs = c->dir[wr_dir].writes;
            bool removed_w = false;
            for (auto it = wqs.begin(); it != wqs.end(); ) {
                pipe_pw *w = *it;
                if (w->ov && w->writer_obj == o && (!ovp || w->ov == (OVERLAPPED_ *)ovp) && (!only_serial || w->issuer == only_serial)) {
                    pipe_pw_dec_bytes(c->dir[wr_dir], w->len - w->off);
                    it = dq_erase_pw(c->dir[wr_dir], it);
                    done.items.push_pw(w, (NTSTATUS)status);
                    any = true;
                    removed_w = true;
                } else ++it;
            }
            if (removed_w) {
                conn_drain_writes_locked(c, wr_dir, slot_of(p), done.items);
                if (wqs.empty()) conn_wake_flush(c->dir[wr_dir]);
            }
            done.mark_locked();
        }
        done.flush();
    }
    pipe_conn_finishing(c);
    conn_unref(c);
    return any;
}
/* In-process pipe_conn read/write transfer. Returns: 1 (completed TRUE), 0 (completed FALSE, LastError set), -1 (not handled, fall through). */
/* Caller has pre-probed src readable via tt_mem_readable(src, n); pre-probe dst and copy overlap-safely. */
static inline bool pipe_copy_guest_dst(void *dst, const void *src, size_t n)
{
    if (!n) return true;
    if (!dst || !tt_mem_writable(dst, n)) return false;
    if (dst == src) return true;
    return (uintptr_t)dst - (uintptr_t)src < n ? tt_copy_guest_backwards(dst, src, n) : tt_poke_copy_raw(dst, src, n);
}

static int conn_try_io(tt_object *o, tt_pipe *p, int fd, void *buf, DWORD n, DWORD *done_out, OVERLAPPED_ *ov, bool write,
                       bool transact_write = false, DWORD *sync_woff_out = nullptr, HANDLE h = nullptr, pipe_apc_fn apc = nullptr,
                       NTSTATUS *st_out = nullptr)
{
    if (sync_woff_out) *sync_woff_out = 0;
    if (st_out) *st_out = 0;
    pipe_conn *c = conn_acquire(o, p);
    if (!c) {
        /* Cross-process oversized write or write queued behind an active xpw sidecar; reads always fall
         * through to pipe_recv so p->left / AF_UNIX are drained before any sidecar (strict FIFO). */
        if (write && !transact_write) {
            int xr = xpw_start_write(o, p, buf, n, ov, apc);
            if (xr != 0) {
                if (done_out) (void)tt_poke(done_out, (DWORD)0);
                return 0;
            }
        }
        return -1;
    }
    ns_slot *sl = slot_of(p);
    ConnDone done(c);
    auto finish_self = [&](NTSTATUS st, DWORD bytes) -> int {
        done.flush();
        conn_unref(c);
        if (st && st != ST_BUFFER_OVERFLOW) {
            if (st_out) *st_out = st;
            if (ov && !apc) {
                (void)tt_poke(&ov->InternalHigh, (ULONG_PTR)0);
                if (tt_poke<true>(&ov->Internal, (ULONG_PTR)(DWORD)st))
                    tt_ov_wake_if_needed(ov);
            }
            tt_set_last_nt_error(st);
            if (write && st == ST_PIPE_CLOSING) tt_set_last_error(ERROR_NO_DATA_);
            return 0;
        }
        if (apc && ov) {
            pipe_complete_apc(ov, st, bytes, apc, tt_current(), write);
            tt_pipe_transfer_done(o);
            if (done_out && !tt_poke_copy(done_out, &bytes, sizeof bytes)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
            return 1;
        }
        bool skip_done = ov_skip_pipe_done(ov);
        if (ov) tt_overlapped_complete(o, ov, (DWORD)st, bytes, !st);
        if (!skip_done) tt_pipe_transfer_done(o);
        if (done_out) {
            DWORD val = ov && st ? 0 : bytes;
            if (!tt_poke_copy(done_out, &val, sizeof val)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        }
        if (st) { tt_set_last_error(ov && o->u.file.overlapped && __atomic_load_n(&o->port, __ATOMIC_ACQUIRE) ? ERROR_IO_PENDING : ERROR_MORE_DATA); return 0; }
        return 1;
    };
    if (write) {
        /* Dynamic impersonation token capture on client write */
        if (!p->server && sl && __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == p->gen) {
            uint32_t q = __atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE);
            if (!(q & SQOS_STATIC)) {
                bool xproc = __atomic_load_n(&sl->server_pid, __ATOMIC_ACQUIRE) != (uint32_t)tt_self_pid() || (q & (3u * SHARED_END)) != 0;
                publish_client_token(p->n, p->slot, p->gen, q, xproc, &p->cap_tok_serial, &p->cap_tok_gen);
            }
        }
        int d = p->server ? 0 : 1;
        uint32_t Q = sl ? (d == 0 ? sl->out_size : sl->in_size) : 0;
        const char *src = (const char *)buf;
        DWORD woff = 0;
        bool consumed_all = false;
        int action = -1;   /* 1: finish_self, 2: pended, 3: sync byte loop, 4: sync queued pipe_pw, -1: fall through */
        NTSTATUS out_st = 0;
        DWORD out_bytes = 0;
        bool pushed_to_sock = false;
        pipe_pw *sync_pw = nullptr;
        PipePeerSyncGuard psync(o);
        {
            tt::SysvScopedLock l(c->mu);
            if (__atomic_load_n(&c->shared, __ATOMIC_ACQUIRE)) {
                action = -2;
            } else if (__atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) ||
                (__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & TT_PORT_IO_CLOSED)) {
                action = 1; out_st = ST_PIPE_BROKEN; out_bytes = 0;
            } else if (client_dropped(p) || __atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE) != fd) {
                action = 1; out_st = ST_PIPE_DISCONNECTED; out_bytes = 0;
            } else if (c->closed) {   /* before its socket is shut down (bug: a write queued then never completed) */
                action = 1; out_st = ST_PIPE_CLOSING; out_bytes = 0;
            } else {
                struct pollfd pf = { fd, POLLRDHUP, 0 };
                if (poll(&pf, 1, 0) == 1 && (pf.revents & (POLLHUP | POLLRDHUP | POLLERR | POLLNVAL))) {
                    action = 1; out_st = client_dropped(p) ? ST_PIPE_DISCONNECTED : ST_PIPE_CLOSING; out_bytes = 0;
                }
            }
            if (action == -1) {
                pipe_dir_q &dq = c->dir[d];
                uint64_t used = conn_sock_used(sl, d);
                DWORD eff_n = n;
                if (p->nowait && !transact_write && eff_n > 0) {
                    if (dq.waiting_writes > 0) {
                        action = 1; out_st = 0; out_bytes = 0;
                    } else if (Q) {
                        uint64_t used_all = used + dq.write_bytes;
                        uint64_t q_room = used_all < Q ? (uint64_t)(Q - used_all) : 0;
                        uint64_t prd_room = 0;
                        if (used_all == 0) {
                            for (const pipe_pr *pr : dq.reads) prd_room += pr->n;
                        }
                        if (eff_n > q_room + prd_room) {
                            if (!p->message && prd_room > 0) eff_n = (DWORD)(prd_room < eff_n ? prd_room : eff_n);
                            else { action = 1; out_st = 0; out_bytes = 0; }
                        }
                    }
                }
                if (action < 0) {
                /* 1. Satisfy pending reads directly in strict FIFO order when buffer & pending writes are empty */
                if (!dq.reads.empty() && used == 0 && dq.writes.empty()) {
                    while (!dq.reads.empty()) {
                        pipe_pr *pr = dq.reads.front();
                        tt_pipe *rp = pr->reader_obj->u.file.pipe;
                        bool rmsg = rp && rp->message && rp->read_mode;
                        if (eff_n == 0) {
                            if (!p->message) break;
                            dq.reads.pop_front();
                            if (rp && rp->server && sl) __atomic_store_n(&rp->read_gen, __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
                            done.items.push_pr(pr, 0, 0);
                            consumed_all = true;
                            break;
                        }
                        if (pr->n == 0) {
                            dq.reads.pop_front();
                            if (rp && rp->server && sl) __atomic_store_n(&rp->read_gen, __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
                            done.items.push_pr(pr, rmsg ? ST_BUFFER_OVERFLOW : 0, 0);
                            continue;   /* 0-byte read leaves the data for the next queued read */
                        }
                        DWORD rem = eff_n - woff;
                        DWORD k = pr->n < rem ? pr->n : rem;
                        if (!tt_mem_readable(src + woff, k)) {
                            action = 1; out_st = (NTSTATUS)0xC0000005; out_bytes = 0;
                            break;
                        }
                        if (!pipe_copy_guest_dst(pr->buf, src + woff, k)) {
                            if (!tt_mem_readable(src + woff, k)) {
                                action = 1; out_st = (NTSTATUS)0xC0000005; out_bytes = 0;
                                break;
                            }
                            dq.reads.pop_front();
                            done.items.push_pr(pr, (NTSTATUS)0xC0000005, 0);
                            continue;
                        }
                        woff += k;
                        dq.reads.pop_front();
                        if (rp && rp->server && sl) __atomic_store_n(&rp->read_gen, __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
                        done.items.push_pr(pr, (rmsg && woff < eff_n) ? ST_BUFFER_OVERFLOW : 0, k);
                        if (woff >= eff_n) { consumed_all = true; break; }
                    }
                }
                if (action < 0) {
                DWORD rem = eff_n - woff;
                auto enqueue_sync_pw = [&](const char *ptr, size_t rlen, DWORD orig, bool msg) -> bool {
                    int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
                    if (efd < 0) return false;
                    NTSTATUS ast = 0;
                    pipe_pw *pw = pipe_pw_alloc(dq, nullptr, nullptr, tt_current() ? tt_current()->serial : 0,
                                                ptr, rlen, orig, msg, &ast);
                    if (!pw) { close(efd); action = 1; out_st = ast; out_bytes = 0; return true; }
                    pw->sync_efd = efd;
                    pw->owners = 2;
                    dq_push_pw(dq, pw);
                    conn_wake_flush(dq);
                    sync_pw = pw;
                    action = 4;
                    return true;
                };
                if (consumed_all) {
                    action = 1; out_st = 0; out_bytes = eff_n;
                } else if (eff_n == 0) {
                    if (!p->message) { action = 1; out_st = 0; out_bytes = 0; }
                    else if (dq.writes.empty()) {
                        size_t pushed = 0;
                        int rc = conn_sock_push(p, fd, "", 0, true, &pushed);
                        if (rc == 0) { action = 1; out_st = 0; out_bytes = 0; pushed_to_sock = true; }
                    else if (rc == EAGAIN && (transact_write || (ov && o->u.file.overlapped))) {
                        NTSTATUS ast = 0;
                        pipe_pw *pw = pipe_pw_alloc(dq, nullptr, nullptr, 0, "", 0, 0, true, &ast);
                        if (!pw) { action = 1; out_st = ast; out_bytes = 0; }
                        else { dq.writes.push_back(pw); conn_wake_flush(dq); action = 1; out_st = 0; out_bytes = 0; }
                    } else if (rc == EAGAIN && !p->nowait) {
                            if (!enqueue_sync_pw("", 0, 0, true)) { action = 1; out_st = (NTSTATUS)0xC000009A; out_bytes = 0; }
                        } else if (rc == EAGAIN && p->nowait) {
                            action = 1; out_st = 0; out_bytes = 0;
                        } else {
                            action = 1;
                            out_st = rc == EFAULT ? (NTSTATUS)0xC0000005 : (client_dropped(p) ? ST_PIPE_DISCONNECTED : ST_PIPE_CLOSING);
                            out_bytes = 0;
                        }
                    } else if (ov && o->u.file.overlapped && !transact_write) {
                        /* Win11 NPFS: a 0-byte message write needs 0 buffer quota and completes synchronously while keeping FIFO order. */
                        NTSTATUS ast = 0;
                        pipe_pw *pw = pipe_pw_alloc(dq, nullptr, nullptr, 0, "", 0, 0, true, &ast);
                        if (!pw) { action = 1; out_st = ast; out_bytes = 0; }
                        else { dq.writes.push_back(pw); conn_wake_flush(dq); action = 1; out_st = 0; out_bytes = 0; }
                    } else if (!p->nowait && !transact_write) {
                        if (!enqueue_sync_pw("", 0, 0, true)) { action = 1; out_st = (NTSTATUS)0xC000009A; out_bytes = 0; }
                    } else {
                        NTSTATUS ast = 0;
                        pipe_pw *pw = pipe_pw_alloc(dq, nullptr, nullptr, 0, "", 0, 0, true, &ast);
                        if (!pw) { action = 1; out_st = ast; out_bytes = 0; }
                        else { dq.writes.push_back(pw); conn_wake_flush(dq); action = 1; out_st = 0; out_bytes = 0; }
                    }
                } else {
                    bool need_queue = true;
                    auto buffer_in_quota = [&]() -> bool {
                        if (!Q || dq.waiting_writes > 0 || used + dq.write_bytes + rem > Q) return false;
                        if (!p->message && !dq.writes.empty() && !dq.writes.back()->is_msg && !pw_is_waiting(dq.writes.back())) {
                            NTSTATUS ast = pipe_pw_append_bytes(dq, dq.writes.back(), src + woff, rem);
                            if (ast) { action = 1; out_st = ast; out_bytes = 0; return true; }
                            conn_wake_flush(dq);
                            action = 1; out_st = 0; out_bytes = eff_n;
                            return true;
                        }
                        NTSTATUS ast = 0;
                        pipe_pw *pw = pipe_pw_alloc(dq, nullptr, nullptr, 0, src + woff, rem, eff_n, p->message, &ast);
                        if (!pw) { action = 1; out_st = ast; out_bytes = 0; return true; }
                        dq_push_pw(dq, pw);
                        conn_wake_flush(dq);
                        action = 1; out_st = 0; out_bytes = eff_n;
                        return true;
                    };
                    if (dq.writes.empty() && (!Q || used + rem <= Q)) {
                        size_t pushed = 0;
                        int rc = conn_sock_push(p, fd, src + woff, rem, p->message, &pushed);
                        if (rc == 0) {
                            action = 1; out_st = 0; out_bytes = eff_n; pushed_to_sock = true;
                            need_queue = false;
                        } else if (rc == EFAULT) {
                            action = 1; out_st = (NTSTATUS)0xC0000005; out_bytes = 0;
                            need_queue = false;
                        } else if (rc == EAGAIN) {
                            if (!p->message && pushed > 0) { woff += (DWORD)pushed; rem = eff_n - woff; }
                            if (buffer_in_quota()) need_queue = false;
                            /* Fall through to queue/pend/fallback remainder */
                        } else {
                            action = 1;
                            out_st = client_dropped(p) ? ST_PIPE_DISCONNECTED : ST_PIPE_CLOSING;
                            out_bytes = 0;
                            need_queue = false;
                        }
                    } else if (buffer_in_quota()) {
                        need_queue = false;
                    }
                    if (need_queue) {
                        if (p->nowait && !transact_write) {
                            action = 1; out_st = 0; out_bytes = woff;
                        } else if (transact_write) {
                            NTSTATUS ast = 0;
                            pipe_pw *pw = pipe_pw_alloc(dq, nullptr, nullptr, 0, src + woff, rem, eff_n, p->message, &ast);
                            if (!pw) { action = 1; out_st = ast; out_bytes = 0; }
                            else { dq_push_pw(dq, pw); conn_wake_flush(dq); action = 1; out_st = 0; out_bytes = eff_n; }
                        } else if (ov && o->u.file.overlapped) {
                            NTSTATUS ast = 0;
                            tt_thread *ath = apc ? tt_current() : nullptr;
                            pipe_pw *pw = pipe_pw_alloc(dq, o, ov, tt_current() ? tt_current()->serial : 0,
                                                        src + woff, rem, eff_n, p->message, &ast, apc, ath);
                            if (!pw) { action = 1; out_st = ast; out_bytes = 0; }
                            else if (!tt_poke<true>(&ov->Internal, (ULONG_PTR)ST_PENDING)) {
                                dq.write_bytes = dq.write_bytes > rem ? dq.write_bytes - rem : 0;
                                pipe_pw_drop(pw);
                                action = 1; out_st = (NTSTATUS)0xC0000005; out_bytes = 0;
                            } else {
                                if (ath) tt_thread_pin(ath);
                                __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
                                tt_pipe_transfer_pends(o);
                                dq_push_pw(dq, pw);
                                conn_wake_flush(dq);
                                action = 2;
                            }
                        } else if (p->message && woff > 0) {
                            /* Sync message write already partially delivered to dq.reads: queue remainder so
                             * message framing stays intact instead of emitting a second message header. */
                            NTSTATUS ast = 0;
                            pipe_pw *pw = pipe_pw_alloc(dq, nullptr, nullptr, 0, src + woff, rem, eff_n, true, &ast);
                            if (!pw) { action = 1; out_st = ast; out_bytes = 0; }
                            else { dq_push_pw(dq, pw); conn_wake_flush(dq); action = 1; out_st = 0; out_bytes = eff_n; }
                        } else if (p->message || !dq.writes.empty()) {
                            /* Sync message write (or sync byte write behind queued dq.writes): enqueue at tail of
                             * dq.writes to guarantee strict FIFO and prevent deadlock when kernel buffer is full
                             * or message exceeds pipe quota Q. */
                            if (!enqueue_sync_pw(src + woff, rem, eff_n, p->message)) {
                                if (!p->message) action = 3;
                                else { action = 1; out_st = (NTSTATUS)0xC000009A; out_bytes = 0; }
                            }
                        } else {
                            /* Sync byte-mode write: stay coordinated under c->mu so concurrent overlapped
                             * readers in dq.reads never miss bytes pushed directly to AF_UNIX. */
                            action = 3;
                        }
                    }
                }
                }
                }
            }
            done.mark_locked();
        }
        if (action == 4) {
            psync.end(false);
            done.flush();
            tt_sio_on sio_on_g(o);
            tt::SyncIo sio(!o->u.file.overlapped);
            bool marked_busy = false;
            struct SyncBusyGuard {
                tt_object *obj; bool *on;
                ~SyncBusyGuard() { if (*on && obj) tt_pipe_transfer_done(obj); }
            } busy_guard = { o, &marked_busy };
            if (!o->u.file.overlapped) { tt_pipe_transfer_pends(o); marked_busy = true; }
            uint32_t shares = 1;   /* + 1: the queue's, once this thread has taken the write out of it */
            auto wait_shared_sync_done = [&]() {
                while (!__atomic_load_n(&sync_pw->sync_done, __ATOMIC_ACQUIRE)) {
                    short rev = 0;
                    int r = tt_poll_fd_eintr(sync_pw->sync_efd, POLLIN, 10, &rev);
                    if (r > 0 && (rev & POLLIN)) {
                        uint64_t sink = 0;
                        ssize_t rr;
                        do { rr = read(sync_pw->sync_efd, &sink, sizeof sink); } while (rr < 0 && errno == EINTR);
                        (void)rr;
                    }
                }
            };
            auto take_back = [&](NTSTATUS st) {   /* out of the queue, or what it has become */
                bool already_done;
                {
                    tt::SysvScopedLock l(c->mu);
                    already_done = __atomic_load_n(&sync_pw->sync_done, __ATOMIC_ACQUIRE) != 0;
                    auto &wqs = c->dir[d].writes;
                    auto it = already_done ? wqs.end() : std::find(wqs.begin(), wqs.end(), sync_pw);
                    if (it != wqs.end()) {
                        pipe_pw_dec_bytes(c->dir[d], sync_pw->len - sync_pw->off);
                        dq_erase_pw(c->dir[d], it);
                        shares = 2;
                        if (st == ST_CANCELLED) conn_drain_writes_locked(c, d, sl, done.items);
                        conn_wake_flush(c->dir[d]);
                        sync_pw->sync_st = st;
                        __atomic_store_n(&sync_pw->sync_done, 1u, __ATOMIC_RELEASE);   /* undo takes it back again when the thread is ended now */
                        already_done = true;
                    }
                    done.mark_locked();
                }
                if (!already_done) wait_shared_sync_done();
            };
            auto undo = [&]() {
                take_back(ST_CANCELLED);
                pipe_pw_drop(sync_pw, shares);
                done.flush();
                if (marked_busy) tt_pipe_transfer_done(o);
                conn_unref(c);
                pipe_fd_unref(p);   /* (the caller's pin) */
            };
            std::optional<PipeHold<decltype(undo)>> hold(std::in_place, undo);
            if (__atomic_load_n(&g_pipe_pw_retire, __ATOMIC_ACQUIRE)) pipe_pw_reap();
            if (__atomic_load_n(&g_pipe_conn_retire, __ATOMIC_ACQUIRE)) pipe_conn_reap();
            if (__atomic_load_n(&g_pipe_cf_retire, __ATOMIC_ACQUIRE)) pipe_cf_reap();
            tt_thread *self_th4 = tt_thread_has_teb() ? tt_current() : nullptr;
            auto unwind4 = [&]() {
                bool dropped = hold && hold_unlink(&*hold);
                uint32_t drop_shares = 1u;
                if (dropped) {
                    tt::SysvScopedLock l(c->mu);
                    if (!__atomic_load_n(&sync_pw->sync_done, __ATOMIC_ACQUIRE)) {
                        auto &wqs = c->dir[d].writes;
                        auto it = std::find(wqs.begin(), wqs.end(), sync_pw);
                        if (it != wqs.end()) {
                            pipe_pw_dec_bytes(c->dir[d], sync_pw->len - sync_pw->off);
                            dq_erase_pw(c->dir[d], it);
                            conn_wake_flush(c->dir[d]);
                            sync_pw->sync_st = ST_CANCELLED;
                            __atomic_store_n(&sync_pw->sync_done, 1u, __ATOMIC_RELEASE);
                            drop_shares = 2u;
                        }
                    }
                }
                tt_sio_on_unlink(&sio_on_g);
                if (!o->u.file.overlapped && self_th4) tt_sio_drop(self_th4);
                if (marked_busy) { marked_busy = false; tt_pipe_transfer_done(o); }
                if (dropped) {
                    pipe_pw_drop_async(sync_pw, drop_shares);
                    conn_unref_async(c);
                    pipe_fd_unref_async(p);
                }
            };
            tt_wait_q_hook wh4;
            struct Wh4Ctx { void (*fn)(void *); void *env; } wh4_ctx = {
                [](void *e) { (*static_cast<decltype(unwind4) *>(e))(); }, &unwind4
            };
            tt_wait_q_push(&wh4, [](void *cp) { auto *c = (Wh4Ctx *)cp; c->fn(c->env); }, &wh4_ctx);
            struct Wh4Pop { tt_wait_q_hook *h; bool on = true; ~Wh4Pop() { if (on) tt_wait_q_pop(h); } } wh4_pop = { &wh4 };
            tt_test_io_pause(4);
            for (;;) {
                if (__atomic_load_n(&sync_pw->sync_done, __ATOMIC_ACQUIRE)) break;
                struct pollfd pfs[2] = { { sync_pw->sync_efd, POLLIN, 0 }, { fd, POLLRDHUP, 0 } };
                int pr = pipe_sio_poll_n(sio, !o->u.file.overlapped && p->alertable, pfs, 2, -1);
                if (pr < 0 && errno == ECANCELED) { take_back(ST_CANCELLED); break; }
                if (pfs[0].revents & POLLIN) {
                    pipe_efd_drain(sync_pw->sync_efd);
                    if (__atomic_load_n(&sync_pw->sync_done, __ATOMIC_ACQUIRE)) break;
                }
                if (pfs[1].revents & (POLLHUP | POLLRDHUP | POLLERR | POLLNVAL)) {
                    take_back(client_dropped(p) || __atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE) != fd ? ST_PIPE_DISCONNECTED : ST_PIPE_BROKEN);
                    break;
                }
            }
            tt_test_io_pause(9);
            NTSTATUS wst = 0;
            bool fell_shared = false;
            DWORD consumed = 0;
            {
                tt::NoSuspend ns;
                wh4_pop.on = false;
                tt_wait_q_pop(&wh4);
                hold.reset();
                wst = sync_pw->sync_st;
                fell_shared = sync_pw->sync_shared;
                consumed = woff + (DWORD)sync_pw->off;
                pipe_pw_drop(sync_pw, shares);
            }
            if (fell_shared) {
                done.flush();
                conn_unref(c);
                if (sync_woff_out) *sync_woff_out = consumed;
                return -1;
            }
            return finish_self(wst, wst ? 0 : n);
        }
        if (action == 3) {
            psync.end(false);
            done.flush();
            tt_sio_on sio_on_g(o);
            tt::SyncIo sio(true);
            sio.begin();
            bool marked_busy = false;
            struct SyncBusyGuard {
                tt_object *obj; bool *on;
                ~SyncBusyGuard() { if (*on && obj) { *on = false; tt_pipe_transfer_done(obj); } }
            } busy_guard = { o, &marked_busy };
            bool alertable = !o->u.file.overlapped && p->alertable;
            NTSTATUS wst = 0;
            bool fell_shared = false, settled = false;
            int efd = -1;
            auto undo = [&]() {
                if (efd >= 0) { int f = efd; efd = -1; conn_efd_back(c, d, f); }
                done.flush();
                if (marked_busy) { marked_busy = false; tt_pipe_transfer_done(o); }
                conn_unref(c);
                pipe_fd_unref(p);   /* (the caller's pin) */
            };
            std::optional<PipeHold<decltype(undo)>> hold(std::in_place, undo);
            tt_thread *self_th3w = tt_thread_has_teb() ? tt_current() : nullptr;
            auto unwind3w = [&]() {
                if (efd >= 0) { int f = efd; efd = -1; conn_efd_back_async(c, d, f); }
                bool dropped = hold && hold_unlink(&*hold);
                tt_sio_on_unlink(&sio_on_g);
                if (self_th3w) tt_sio_drop(self_th3w);
                if (marked_busy) { marked_busy = false; tt_pipe_transfer_done(o); }
                if (dropped) {
                    conn_unref_async(c);
                    pipe_fd_unref_async(p);
                }
            };
            tt_wait_q_hook wh3w;
            struct Wh3wCtx { void (*fn)(void *); void *env; } wh3w_ctx = {
                [](void *e) { (*static_cast<decltype(unwind3w) *>(e))(); }, &unwind3w
            };
            tt_wait_q_push(&wh3w, [](void *cp) { auto *c = (Wh3wCtx *)cp; c->fn(c->env); }, &wh3w_ctx);
            struct Wh3wPop { tt_wait_q_hook *h; bool on = true; ~Wh3wPop() { if (on) tt_wait_q_pop(h); } } wh3w_pop = { &wh3w };
            if (!o->u.file.overlapped) { tt::NoSuspend ns; tt_pipe_transfer_pends(o); marked_busy = true; }
            while (woff < n) {
                uint32_t fseq = 0;
                bool progressed = false;
                {
                    tt::SysvScopedLock l(c->mu);
                    struct DoneMark { ConnDone &d; ~DoneMark() { d.mark_locked(); } } mark{ done };
                    if (__atomic_load_n(&c->shared, __ATOMIC_ACQUIRE)) { fell_shared = true; break; }
                    pipe_dir_q &dq = c->dir[d];
                    if (__atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) ||
                        (__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & TT_PORT_IO_CLOSED)) {
                        wst = ST_PIPE_BROKEN; break;
                    }
                    if (client_dropped(p) || __atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE) != fd) {
                        wst = ST_PIPE_DISCONNECTED; break;
                    }
                    struct pollfd pf = { fd, POLLRDHUP, 0 };
                    if (poll(&pf, 1, 0) == 1 && (pf.revents & (POLLHUP | POLLRDHUP | POLLERR | POLLNVAL))) {
                        wst = client_dropped(p) ? ST_PIPE_DISCONNECTED : ST_PIPE_BROKEN; break;
                    }
                    uint64_t used = conn_sock_used(sl, d);
                    if (!dq.reads.empty() && used == 0 && dq.writes.empty()) {
                        while (!dq.reads.empty() && woff < n) {
                            pipe_pr *pr = dq.reads.front();
                            tt_pipe *rp = pr->reader_obj->u.file.pipe;
                            if (pr->n == 0) {
                                dq.reads.pop_front();
                                if (rp && rp->server && sl) __atomic_store_n(&rp->read_gen, __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
                                done.items.push_pr(pr, 0, 0);
                                continue;
                            }
                            DWORD k = pr->n < (n - woff) ? pr->n : (n - woff);
                            if (!tt_mem_readable(src + woff, k)) { wst = (NTSTATUS)0xC0000005; break; }
                            if (!pipe_copy_guest_dst(pr->buf, src + woff, k)) {
                                if (!tt_mem_readable(src + woff, k)) { wst = (NTSTATUS)0xC0000005; break; }
                                dq.reads.pop_front();
                                done.items.push_pr(pr, (NTSTATUS)0xC0000005, 0);
                                continue;
                            }
                            woff += k;
                            progressed = true;
                            dq.reads.pop_front();
                            if (rp && rp->server && sl) __atomic_store_n(&rp->read_gen, __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
                            done.items.push_pr(pr, 0, k);
                        }
                        if (wst) break;
                    }
                    if (woff < n && dq.writes.empty()) {
                        size_t rem = (size_t)(n - woff);
                        size_t can = Q ? (used < Q ? (size_t)(Q - used) : 0u) : rem;
                        size_t take = rem < can ? rem : can;
                        if (take > 0) {
                            size_t pushed = 0;
                            int rc = conn_sock_push(p, fd, src + woff, take, false, &pushed);
                            if (pushed > 0) { woff += (DWORD)pushed; progressed = true; }
                            if (rc == EFAULT) { wst = (NTSTATUS)0xC0000005; break; }
                            if (rc != 0 && rc != EAGAIN) {
                                wst = client_dropped(p) ? ST_PIPE_DISCONNECTED : ST_PIPE_BROKEN; break;
                            }
                        }
                    }
                    fseq = __atomic_load_n(&dq.flush_seq, __ATOMIC_ACQUIRE);
                    if ((settled || alertable) && !progressed && efd < 0) efd = conn_efd_add_locked(dq);
                }
                done.flush();
                if (woff >= n) break;
                if (progressed) continue;
                if (sio.cancelled()) { wst = ST_CANCELLED; break; }
                if (efd >= 0) {   /* the reader takes its time: a sleep that every event ends (bug: a look every 5 ms) */
                    struct pollfd pfs[2] = { { efd, POLLIN, 0 }, { fd, POLLRDHUP, 0 } };
                    if (pipe_sio_poll_n(sio, alertable, pfs, 2, -1) < 0 && errno != EINTR) { wst = errno == ECANCELED ? ST_CANCELLED : ST_IO_DEVICE_ERROR; break; }
                    if (pfs[0].revents & POLLIN) pipe_efd_drain(efd);
                    continue;
                }
                if (alertable) {
                    struct pollfd pf = { fd, POLLRDHUP, 0 };
                    if (pipe_sio_poll_n(sio, true, &pf, 1, 5) < 0 && errno != EINTR) { wst = errno == ECANCELED ? ST_CANCELLED : ST_IO_DEVICE_ERROR; break; }
                    continue;
                }
                struct timespec ts = { 0, 5000000 };
                tt_sleep_flag_set(&c->dir[d].flush_waiters);
                if (__atomic_load_n(&c->dir[d].flush_seq, __ATOMIC_SEQ_CST) == fseq)
                    tt_futex_wait(&c->dir[d].flush_seq, fseq, &ts);
                settled = __atomic_load_n(&c->dir[d].flush_seq, __ATOMIC_SEQ_CST) == fseq;
            }
            {
                tt::NoSuspend ns;
                wh3w_pop.on = false;
                tt_wait_q_pop(&wh3w);
                hold.reset();
                if (efd >= 0) { int f = efd; efd = -1; conn_efd_back(c, d, f); }
                if (marked_busy) { marked_busy = false; tt_pipe_transfer_done(o); }
            }
            if (fell_shared) {
                done.flush();
                conn_unref(c);
                if (sync_woff_out) *sync_woff_out = woff;
                return -1;
            }
            return finish_self(wst, wst ? 0 : woff);
        }
        if (action == 1) {
            int r = finish_self(out_st, out_bytes);
            psync.end(pushed_to_sock);
            return r;
        }
        psync.end(false);
        done.flush();
        conn_unref(c);
        if (action == 2) {
            if (done_out) (void)tt_poke(done_out, (DWORD)0);
            tt_set_last_error(ERROR_IO_PENDING);
            return 0;
        }
        if (action == -2 && !transact_write) {
            int xr = xpw_start_write(o, p, buf, n, ov, apc);
            if (xr != 0) { if (done_out) (void)tt_poke(done_out, (DWORD)0); return 0; }
        }
        return -1;   /* shared/cross-process write falls through to pipe_send */
    }
    /* Read path */
    int d = p->server ? 1 : 0;
    bool msg_mode = p->message && p->read_mode;
    int action = -1;
    NTSTATUS out_st = 0;
    DWORD out_bytes = 0;
    int rd_efd = -1;
    {
        tt::SysvScopedLock l(c->mu);
        pipe_dir_q &dq = c->dir[d];
        if (__atomic_load_n(&c->shared, __ATOMIC_ACQUIRE)) {
            action = -2;
        } else if (__atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) ||
            (__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & TT_PORT_IO_CLOSED)) {
            action = 1; out_st = ST_PIPE_BROKEN; out_bytes = 0;
        } else if (!p->nowait && ov && o->u.file.overlapped && !dq.reads.empty()) {
            tt_thread *cur = tt_current();
            tt_thread *ath = apc ? cur : nullptr;
            pipe_pr *pr = new (std::nothrow) pipe_pr{ o, ov, h, cur ? cur->serial : 0, buf, n, apc, ath, nullptr };
            if (!pr) { action = 1; out_st = (NTSTATUS)0xC000009A; out_bytes = 0; }
            else if (!tt::try_deque_push_ok(dq.reads)) {
                delete pr;
                action = 1; out_st = (NTSTATUS)0xC000009A; out_bytes = 0;
            } else if (!tt_poke<true>(&ov->Internal, (ULONG_PTR)ST_PENDING)) {
                delete pr;
                action = 1; out_st = (NTSTATUS)0xC0000005; out_bytes = 0;
            } else {
                if (cur) { tt_thread_ref(cur); pr->issuer_thread = cur; }
                if (pr->issuer) pr->issuer_track.set(pr->issuer);
                if (ath) tt_thread_pin(ath);
                __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
                tt_pipe_transfer_pends(o);
                dq.reads.push_back(pr);
                conn_wake_flush(dq);
                action = 2;
            }
        } else {
            /* 1. Try reading from AF_UNIX / p->left first */
            DWORD got = 0;
            NTSTATUS st;
            { tt::SysvScopedLock rl(p->rl); st = recv_locked(p, fd, (char *)buf, n, &got); }
            if (st != ST_PENDING && !(st == ST_PIPE_BROKEN && !dq.writes.empty())) {   /* (a closed end's writes wait there) */
                if (st == 0 || st == ST_BUFFER_OVERFLOW) { conn_drain_writes_locked(c, d, sl, done.items); conn_wake_flush(dq); }
                action = 1; out_st = st; out_bytes = got;
            } else if (!dq.writes.empty()) {
                /* 2. AF_UNIX is empty: read directly from pending writes queue! */
                conn_read_from_writes_locked(c, d, p, sl, buf, n, msg_mode, &got, &out_st, done.items);
                action = 1; out_bytes = got;
            } else if (p->nowait) {
                action = 1; out_st = ST_PIPE_EMPTY; out_bytes = 0;
            } else if (ov && o->u.file.overlapped) {
                /* 3. Nothing available: pend overlapped read in FIFO queue (bug: also after the peer's close had failed
                 * the queued reads, before it shut the socket down: nothing completed that read any more) */
                if (client_dropped(p) || __atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE) != fd) {
                    action = 1; out_st = ST_PIPE_DISCONNECTED; out_bytes = 0;
                } else if (c->closed) {
                    action = 1; out_st = ST_PIPE_BROKEN; out_bytes = 0;
                } else {
                    tt_thread *cur = tt_current();
                    tt_thread *ath = apc ? cur : nullptr;
                    pipe_pr *pr = new (std::nothrow) pipe_pr{ o, ov, h, cur ? cur->serial : 0, buf, n, apc, ath, nullptr };
                    if (!pr) { action = 1; out_st = (NTSTATUS)0xC000009A; out_bytes = 0; }
                    else if (!tt::try_deque_push_ok(dq.reads)) {
                        delete pr;
                        action = 1; out_st = (NTSTATUS)0xC000009A; out_bytes = 0;
                    } else if (!tt_poke<true>(&ov->Internal, (ULONG_PTR)ST_PENDING)) {
                        delete pr;
                        action = 1; out_st = (NTSTATUS)0xC0000005; out_bytes = 0;
                    } else {
                        if (cur) { tt_thread_ref(cur); pr->issuer_thread = cur; }
                        if (pr->issuer) pr->issuer_track.set(pr->issuer);
                        if (ath) tt_thread_pin(ath);
                        __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
                        tt_pipe_transfer_pends(o);
                        dq.reads.push_back(pr);
                        conn_wake_flush(dq);
                        action = 2;
                    }
                }
            } else {
                /* 4. Synchronous blocking read on in-process pipe_conn: register wake eventfd under c->mu
                 * so any write pushed into dq.writes (including oversized writes that bypass AF_UNIX) wakes us. */
                if (client_dropped(p) || __atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE) != fd) {
                    action = 1; out_st = ST_PIPE_DISCONNECTED; out_bytes = 0;
                } else {
                    rd_efd = conn_efd_add_locked(dq);
                    tt_nosuspend_enter();   /* bridge c->mu unlock to PipeHold below so rd_efd/pin cannot leak */
                    action = 3;
                }
            }
        }
        done.mark_locked();
    }
    if (action == 3) {
        bool marked_busy = false;
        auto undo = [&]() {
            if (rd_efd >= 0) { int f = rd_efd; rd_efd = -1; conn_efd_back(c, d, f); }
            done.flush();
            if (marked_busy) { marked_busy = false; tt_pipe_transfer_done(o); }
            conn_unref(c);
            pipe_fd_unref(p);   /* (the caller's pin) */
        };
        std::optional<PipeHold<decltype(undo)>> hold(std::in_place, undo);
        tt_nosuspend_leave();
        done.flush();
        tt_sio_on sio_on_g(!o->u.file.overlapped ? o : nullptr);
        tt::SyncIo sio(!o->u.file.overlapped);
        tt_thread *self_th3r = tt_thread_has_teb() ? tt_current() : nullptr;
        auto unwind3r = [&]() {
            if (rd_efd >= 0) { int f = rd_efd; rd_efd = -1; conn_efd_back_async(c, d, f); }
            bool dropped = hold && hold_unlink(&*hold);
            tt_sio_on_unlink(&sio_on_g);
            if (!o->u.file.overlapped && self_th3r) tt_sio_drop(self_th3r);
            if (marked_busy) { marked_busy = false; tt_pipe_transfer_done(o); }
            if (dropped) {
                conn_unref_async(c);
                pipe_fd_unref_async(p);
            }
        };
        tt_wait_q_hook wh3r;
        struct Wh3rCtx { void (*fn)(void *); void *env; } wh3r_ctx = {
            [](void *e) { (*static_cast<decltype(unwind3r) *>(e))(); }, &unwind3r
        };
        tt_wait_q_push(&wh3r, [](void *cp) { auto *c = (Wh3rCtx *)cp; c->fn(c->env); }, &wh3r_ctx);
        struct Wh3rPop { tt_wait_q_hook *h; bool on = true; ~Wh3rPop() { if (on) tt_wait_q_pop(h); } } wh3r_pop = { &wh3r };
        struct SyncBusyGuard {
            tt_object *obj; bool *on;
            ~SyncBusyGuard() { if (*on && obj) { *on = false; tt_pipe_transfer_done(obj); } }
        } busy_guard = { o, &marked_busy };
        if (!o->u.file.overlapped) { tt::NoSuspend ns; tt_pipe_transfer_pends(o); marked_busy = true; }
        NTSTATUS rst = 0;
        DWORD got = 0;
        bool fell_shared = false;
        bool need_drain = true;
        /* c->mu held. A read that has its result leaves the list before it wakes the others (bug: it woke itself:
         * an eventfd write and the read that drained it again for every blocking read) */
        auto unregister = [&](pipe_dir_q &dq) { need_drain = conn_efd_unlist_locked(dq, rd_efd); };
        for (;;) {
            struct pollfd pfs[2] = { { fd, POLLIN | POLLRDHUP, 0 }, { rd_efd, POLLIN, 0 } };
            int pr = pipe_sio_poll_n(sio, !o->u.file.overlapped && p->alertable, pfs, rd_efd >= 0 ? 2 : 1, rd_efd >= 0 ? -1 : 5);
            if (pr < 0) {
                if (errno == ECANCELED) { rst = ST_CANCELLED; break; }
                if (errno != EINTR) { rst = ST_IO_DEVICE_ERROR; break; }
            }
            if (rd_efd >= 0 && (pfs[1].revents & POLLIN))
                pipe_efd_drain(rd_efd);
            bool got_result = false;
            {
                tt::SysvScopedLock l(c->mu);
                pipe_dir_q &dq = c->dir[d];
                if (__atomic_load_n(&c->shared, __ATOMIC_ACQUIRE)) {
                    fell_shared = true;
                    got_result = true;
                } else if (__atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) ||
                           (__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & TT_PORT_IO_CLOSED)) {
                    rst = ST_PIPE_BROKEN;
                    got_result = true;
                } else if (__atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE) != fd) {
                    rst = ST_PIPE_DISCONNECTED;
                    got_result = true;
                } else {
                    got = 0;
                    NTSTATUS st;
                    { tt::SysvScopedLock rl(p->rl); st = recv_locked(p, fd, (char *)buf, n, &got); }
                    if (st != ST_PENDING && !(st == ST_PIPE_BROKEN && !dq.writes.empty())) {
                        unregister(dq);
                        if (st == 0 || st == ST_BUFFER_OVERFLOW) { conn_drain_writes_locked(c, d, sl, done.items); conn_wake_flush(dq); }
                        if (st == ST_PIPE_BROKEN && __atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE) != fd) st = ST_PIPE_DISCONNECTED;
                        rst = st;
                        got_result = true;
                    } else if (!dq.writes.empty()) {
                        unregister(dq);
                        conn_read_from_writes_locked(c, d, p, sl, buf, n, msg_mode, &got, &rst, done.items);
                        got_result = true;
                    } else if ((pfs[0].revents & POLLNVAL) || client_dropped(p) || __atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE) != fd) {
                        rst = ST_PIPE_DISCONNECTED;
                        got_result = true;
                    }
                }
                done.mark_locked();
            }
            if (got_result) break;
        }
        {
            tt::NoSuspend ns;
            wh3r_pop.on = false;
            tt_wait_q_pop(&wh3r);
            hold.reset();
            if (rd_efd >= 0) { int f = rd_efd; rd_efd = -1; conn_efd_back(c, d, f, need_drain); }
            if (marked_busy) { marked_busy = false; tt_pipe_transfer_done(o); }
        }
        if (fell_shared) {
            done.flush();
            conn_unref(c);
            return -1;
        }
        return finish_self(rst, got);
    }
    if (action == 1) return finish_self(out_st, out_bytes);
    done.flush();
    conn_unref(c);
    if (action == 2) {
        if (done_out) (void)tt_poke(done_out, (DWORD)0);
        tt_set_last_error(ERROR_IO_PENDING);
        return 0;
    }
    return -1;   /* shared/cross-process read falls through to pipe_recv */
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

static tt_object *live_pipe_for_fd(int fd);
/* read() on the bare socket of a pipe end, which is all a program has of the input of its pseudo console, or _getch of descriptor 0: of a
 * message pipe the bytes of the messages (bug: with the 4 bytes of their length, and of a long one those alone). *rest: more is here
 * already, which no poll of the socket tells. Who passes it has polled: EAGAIN instead of a wait, as GetNumberOfConsoleInputEvents needs. */
ssize_t tt_pipe_raw_read(int fd, void *buf, size_t n, bool *rest)
{
    int type = 0; socklen_t len = sizeof type;
    if (rest) *rest = false;
    if (!n) return 0;
    { tt::KeepErrno keep; if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len)) type = 0; }   /* (bug: an input that is no socket left its error in the program's errno) */
    tt_object *live = (type == SOCK_SEQPACKET || type == SOCK_STREAM) ? live_pipe_for_fd(fd) : nullptr;
    if (!live && type != SOCK_SEQPACKET) {
        ssize_t r;
        do r = read(fd, buf, n); while (r < 0 && errno == EINTR);
        return r;
    }
    struct LiveGuard { tt_object *o; ~LiveGuard() { if (o) tt_object_release(o); } } lg{ live };
    static tt_pipe *g_raw_fallback = nullptr;
    auto get_fallback = []() -> tt_pipe * {
        tt_pipe *fp = __atomic_load_n(&g_raw_fallback, __ATOMIC_ACQUIRE);
        if (__builtin_expect(fp != nullptr, 1)) return fp;
        struct Init {
            static WINAPI __attribute__((noinline, cold)) tt_pipe *run()
            {
                static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
                alignas(tt_pipe) static unsigned char storage[sizeof(tt_pipe)];
                tt::SysvScopedLock l(mu);
                tt_pipe *s = __atomic_load_n(&g_raw_fallback, __ATOMIC_RELAXED);
                if (!s) {
                    if (!tt::try_alloc_probe(((sizeof(xpw_deferred *) > 512u ? sizeof(xpw_deferred *) : 512u) + 16u * sizeof(void *)))) return nullptr;
                    s = new (storage) tt_pipe();
                    s->message = s->shared = true;
                    __atomic_store_n(&g_raw_fallback, s, __ATOMIC_RELEASE);
                }
                return s;
            }
        };
        return Init::run();
    };
    tt_pipe *p = (live && live->u.file.pipe) ? live->u.file.pipe : get_fallback();
    if (!p) { errno = ENOMEM; return -1; }
    DWORD want = n > 0x7FFFFFFFu ? 0x7FFFFFFFu : (DWORD)n;
    struct RdPendGuard {
        tt_pipe *p;
        DWORD n;
        uint64_t gen = 0;
        ~RdPendGuard() { if (gen) rd_pend_drop(p, gen, n); }
    } rpg{ p, want, 0 };
    auto undo = [&]() {
        if (rpg.gen) { rd_pend_drop(p, rpg.gen, rpg.n); rpg.gen = 0; }
        if (lg.o) { tt_object_release(lg.o); lg.o = nullptr; }
    };
    std::optional<PipeHold<decltype(undo)>> hold;
    for (;;) {
        DWORD got = 0;
        NTSTATUS st;
        {
            tt::SysvScopedLock l(p->rl);
            st = recv_locked(p, fd, (char *)buf, want, &got);
            if (rest) {
                ns_slot *sl = slot_of(p);
                bool has_spill = sl && (__atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE) & end_bit(SPILL_DATA, !p->server)) != 0;
                *rest = got && (p->left_size() || has_spill);
            }
        }
        if (got) return (ssize_t)got;
        if (st == ST_PENDING) {
            if (!rest && !hold) hold.emplace(undo);
            if (p->n) {
                if (!rest && !rpg.gen) rpg.gen = rd_pend_add(p, want);
                NTSTATUS xst = 0;
                if (xpw_try_read(p, buf, want, &got, &xst)) {
                    if (got) {
                        if (rest) {
                            ns_slot *sl = slot_of(p);
                            *rest = sl && (__atomic_load_n(&sl->pw_flags, __ATOMIC_ACQUIRE) & 2u) != 0;
                        }
                        return (ssize_t)got;
                    }
                    st = xst;
                }
            }
        }
        if (rest && (!st || st == ST_PENDING)) { errno = EAGAIN; return -1; }   /* (an empty message, or it is gone or void by now) */
        if (st == ST_PENDING) { if (tt_poll_fd_eintr(fd, POLLIN | POLLRDHUP, -1) < 0) return -1; }
        else if (st) return 0;   /* (an empty message is no end) */
    }
}

/* write() on the bare socket of a pipe end (stdout of a detached/piped process in _cputs/_putch, PCR3-5):
 * on a message pipe (SOCK_SEQPACKET), frame each chunk with its 4-byte length prefix so the peer never
 * misreads raw text as a length and drops the connection. */
ssize_t tt_pipe_raw_write(int fd, const void *buf, size_t n)
{
    int type = 0; socklen_t len = sizeof type;
    { tt::KeepErrno keep; if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len)) type = 0; }
    if (type != SOCK_SEQPACKET) {
        ssize_t r;
        do r = write(fd, buf, n); while (r < 0 && errno == EINTR);
        return r;
    }
    const char *p = (const char *)buf;
    size_t off = 0;
    do {
        uint32_t chunk = (uint32_t)std::min<size_t>(n - off, PIPE_MSG_CHUNK);
        struct iovec iov[2] = { { &chunk, sizeof chunk }, { (void *)(p + off), chunk } };
        struct msghdr mh = {};
        mh.msg_iov = iov;
        mh.msg_iovlen = chunk ? 2 : 1;
        for (;;) {
            ssize_t r;
            do r = sendmsg(fd, &mh, MSG_NOSIGNAL); while (r < 0 && errno == EINTR);
            if (r >= 0) break;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (tt_poll_fd_eintr(fd, POLLOUT | POLLERR | POLLHUP, -1) < 0) return off ? (ssize_t)off : -1;
                continue;
            }
            return off ? (ssize_t)off : -1;
        }
        off += chunk;
    } while (off < n);
    return (ssize_t)off;
}

/* a server end gives up its instance: the slot (unless an inheriting process still holds it) and
 * the socket name, so no client can open it any more */
static void release_instance(tt_pipe *p, bool writes_wait = false)
{
    if (ns_slot *sl = p->server ? nullptr : slot_of(p); sl && (__atomic_load_n(&sl->pw_flags, __ATOMIC_ACQUIRE) & 6u) == 2u) {   /* so of a killed server: its client closes */
        guard(p->n);
        if ((sl->pw_flags & 6u) == 2u && sl->gen == p->gen && !slot_alive(p->n, p->slot)) { unlink(pw_sidecar_path(p->n, p->slot, p->gen).c_str()); xpw_clear(p, sl); }
        unguard(p->n);
    }
    if (!p->server || !p->n || __atomic_load_n(&p->released, __ATOMIC_ACQUIRE)) return;
    guard(p->n);
    if (__atomic_exchange_n(&p->released, true, __ATOMIC_ACQ_REL)) { unguard(p->n); return; }
    if (p->slot >= 0) slot_accept_drop_locked(p, UINT32_MAX);   /* its pending connects no longer count (they complete or are cancelled later) */
    /* drops this process' hold on the slot. (writes_wait: the instance is gone, but its place, with their sidecar and counters, is kept
     * until they are over: tt_pipe_release) */
    if (p->inst_fd >= 0 && !writes_wait) { close(p->inst_fd); p->inst_fd = -1; ns_local_slot_dec(p->n, p->slot); }
    if (p->slot >= 0 && (writes_wait || !slot_alive(p->n, p->slot))) {   /* (an inheriting process may hold it too) */
        if (p->listen_fd >= 0) unlink(sock_path(p->n, p->slot, p->sock_id).c_str());
        ns_slot *s = slot_of(p);
        if (s) {
            if (!writes_wait) {
                unlink(pw_sidecar_path(p->n, p->slot, s->gen).c_str());   /* what a killed client still had to write (bug: in memory until logout) */
                unlink(tok_sidecar_path(p->n, p->slot, s->gen).c_str());
                spill_unlink_all(p->n, p->slot, s->gen);
            }
            __atomic_store_n(&s->state, (uint32_t)S_FREE, __ATOMIC_RELEASE);   /* disc_gen stays: a client DisconnectNamedPipe dropped is still told so (connection numbers are not reused) */
        }
        if (!live_count(p->n)) ns_unlink_files(p->n);
        bump(p->n);
    }
    unguard(p->n);
}
/* The last handle of an end: NPFS disconnects the pipe at once, so the other end's writes fail with ERROR_NO_DATA and its
 * reads end with ERROR_BROKEN_PIPE after the data already sent. An operation that is completing still holds the object
 * and its own copy of the socket (bug: the connection lasted until then, and the server's write right after the
 * client's CloseHandle succeeded: mio's write_disconnected, tokio's test_named_pipe_client_drop). The data the end
 * wrote is in the peer's queue already (AF_UNIX); an end another process holds too stays connected.
 * writes_wait: this end takes nothing any more, which WRITES_ON tells where Linux does not, but overlapped writes of its own go on. Each
 * has a reference: the last one closes the socket. */
static void end_disconnect(tt_object *o, tt_pipe *p, bool writes_wait)
{
    if (__atomic_load_n(&p->shared, __ATOMIC_ACQUIRE)) return;
    __atomic_add_fetch(&p->fd_inflight, 1u, __ATOMIC_SEQ_CST);   /* a retired fd stays open (its number not reused) meanwhile */
    int fd = __atomic_load_n(&o->u.file.fd, __ATOMIC_SEQ_CST);
    if (fd >= 0) shutdown(fd, writes_wait ? SHUT_RD : SHUT_RDWR);
    if (p->n && p->slot >= 0) {
        for (int d = 0; d < 2; d++) {
            if (dir_stream *ds = slot_ds(p, d); ds && (__atomic_load_n(&ds->wr_lock, __ATOMIC_ACQUIRE) & 0x80000000u))
                syscall(SYS_futex, &ds->wr_lock, FUTEX_WAKE, 0x7FFFFFFF, nullptr, nullptr, 0);
        }
    }
    if (ns_slot *sl = writes_wait ? slot_of(p) : nullptr) {
        guard(p->n);
        if (p->server || sl->gen == p->gen) __atomic_or_fetch(&sl->c_sqos, end_bit(WRITES_ON, p->server), __ATOMIC_SEQ_CST);
        unguard(p->n);
        {   /* what nobody reads any more: whoever waits for room in the socket, or until a long message is taken, finds this end closed. In
             * one go: a read of another thread could take such a message in between, and its rest would stay here */
            char gone[1024];
            tt::SysvScopedLock l(p->rl);
            while (fd >= 0) {
                ssize_t dr = recv(fd, gone, sizeof gone, MSG_DONTWAIT);
                if (dr > 0 || (dr < 0 && errno == EINTR)) continue;
                break;
            }
            p->left_drop();
        }
        fchmod(p->n->fd, 0600);   /* a sidecar of the other end, a flush */
    }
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
        bool sh = __atomic_load_n(&p->shared, __ATOMIC_ACQUIRE);
        if (ns_slot *sl = sh ? slot_of(p) : nullptr) {   /* the rest of a message goes with this handle: no flush waits for it while another process has the end */
            tt::SysvScopedLock l(p->rl);
            if (p->left_size() && !left_void(p) && (p->server || __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE) == p->gen)) {
                __atomic_add_fetch(p->server ? &sl->s_rd : &sl->c_rd, (uint64_t)p->left_size(), __ATOMIC_SEQ_CST);
                p->left_drop();
                wake_flush(p, sl);
            }
        }
        if (pipe_conn *c = conn_acquire(o, p, true)) {
            {
                ConnDone done(c);
                int wr_dir = p->server ? 0 : 1;
                int rd_dir = p->server ? 1 : 0;
                {
                    tt::SysvScopedLock l(c->mu);
                    if (c->ends[wr_dir] == o) c->ends[wr_dir] = nullptr;
                    NTSTATUS self_st = sh ? ST_CANCELLED : ST_PIPE_BROKEN;
                    /* This end's own pending reads and synchronous queued writes (writer_obj == nullptr) end; an overlapped
                     * write stays until the other end reads it or closes (q1440.broken.write.*.overlapped.own_handle_closed:
                     * ends=0 Internal 103; bug: it ended with C000014B and its data was lost) */
                    auto &wqs = c->dir[wr_dir].writes;
                    for (auto it = wqs.begin(); it != wqs.end(); ) {
                        pipe_pw *w = *it;
                        if ((sh && w->writer_obj == o) || w->sync_efd >= 0) {
                            pipe_pw_dec_bytes(c->dir[wr_dir], w->len - w->off);
                            it = dq_erase_pw(c->dir[wr_dir], it);
                            pipe_pw_finish_locked(w, self_st, done.items);
                        } else ++it;
                    }
                    auto &rqs = c->dir[rd_dir].reads;
                    for (auto it = rqs.begin(); it != rqs.end(); ) {
                        pipe_pr *r = *it;
                        if (r->reader_obj == o) {
                            it = rqs.erase(it);
                            done.items.push_pr(r, self_st, 0);
                        } else ++it;
                    }
                    if (!sh) {
                        c->closed = true;
                        /* Peer's pending writes fail with BROKEN_PIPE; peer's pending reads fail with BROKEN_PIPE */
                        conn_fail_dir_locked(c, rd_dir, true, false, ST_PIPE_BROKEN, done.items);
                        conn_fail_dir_locked(c, wr_dir, false, true, ST_PIPE_BROKEN, done.items);
                    }
                    conn_wake_flush(c->dir[0]);
                    conn_wake_flush(c->dir[1]);
                    done.mark_locked();
                }
                done.flush();
            }
            pipe_conn_finishing(c);
            conn_unref(c);
        }
        if (sh) xpw_signal_cancel(p, nullptr, nullptr, (DWORD)ST_CANCELLED);
        else { tt::SysvScopedLock l(p->fd_lock); p->xpw_completing.wait(&p->xpw_cv, &p->fd_lock); }
        /* overlapped writes to another process wait on, as those in this one above */
        const bool writes_wait = !sh && (__atomic_load_n(&p->xpw_busy, __ATOMIC_ACQUIRE) || tt_async_behind(o, true) || tt_async_write_thread(o));
        release_instance(p, writes_wait);
        end_disconnect(o, p, writes_wait);
    }
}
static pthread_mutex_t g_live_pipes_lock = PTHREAD_MUTEX_INITIALIZER;
static tt_object *g_live_pipes_head = nullptr, *g_live_pipes_tail = nullptr;
static uint64_t g_live_pipes_next_id = 0;
static uint32_t g_live_pipes_n;
static void live_pipe_add(tt_object *o)
{
    tt_pipe *p = o->u.file.pipe;
    if (!p) return;
    tt::SysvScopedLock l(g_live_pipes_lock);
    if (p->live_linked) return;
    p->live_id = ++g_live_pipes_next_id;
    p->live_prev = g_live_pipes_tail;
    p->live_next = nullptr;
    if (g_live_pipes_tail) g_live_pipes_tail->u.file.pipe->live_next = o;
    else g_live_pipes_head = o;
    g_live_pipes_tail = o;
    p->live_linked = true;
    __atomic_add_fetch(&g_live_pipes_n, 1u, __ATOMIC_RELEASE);
}
static void live_pipe_remove(tt_object *o)
{
    tt_pipe *p = o->u.file.pipe;
    if (!p) return;
    tt::SysvScopedLock l(g_live_pipes_lock);
    if (!p->live_linked) return;
    if (p->live_prev) p->live_prev->u.file.pipe->live_next = p->live_next;
    else g_live_pipes_head = p->live_next;
    if (p->live_next) p->live_next->u.file.pipe->live_prev = p->live_prev;
    else g_live_pipes_tail = p->live_prev;
    p->live_prev = p->live_next = nullptr;
    p->live_linked = false;
    __atomic_sub_fetch(&g_live_pipes_n, 1u, __ATOMIC_RELEASE);
}
static tt_object *live_pipe_for_fd(int fd)
{
    if (fd < 0 || !__atomic_load_n(&g_live_pipes_n, __ATOMIC_ACQUIRE)) return nullptr;
    std::vector<tt_object *> snap;
    {
        tt::SysvScopedLock l(g_live_pipes_lock);
        for (tt_object *o = g_live_pipes_head; o; o = o->u.file.pipe->live_next) {
            if (__atomic_load_n(&o->u.file.fd, __ATOMIC_SEQ_CST) == fd && tt_object_try_ref(o))
                return o;
        }
        size_t n = __atomic_load_n(&g_live_pipes_n, __ATOMIC_RELAXED);
        if (tt::try_vec_grow(snap, n)) {
            for (tt_object *o = g_live_pipes_head; o; o = o->u.file.pipe->live_next) {
                if (o->u.file.pipe && tt_object_try_ref(o)) snap.push_back(o);
            }
        }
    }
    if (snap.empty()) return nullptr;
    struct stat st = {};
    tt_object *found = nullptr;
    if (fstat(fd, &st) == 0) {
        for (size_t i = 0; i < snap.size(); i++) {
            tt_object *o = snap[i];
            tt_pipe *p = o->u.file.pipe;
            if (!p) continue;
            __atomic_add_fetch(&p->fd_inflight, 1u, __ATOMIC_SEQ_CST);
            int ofd = __atomic_load_n(&o->u.file.fd, __ATOMIC_SEQ_CST);
            bool match = false;
            if (ofd >= 0) {
                struct stat ost = {};
                match = (fstat(ofd, &ost) == 0 && ost.st_dev == st.st_dev && ost.st_ino == st.st_ino);
            }
            pipe_fd_unref(p);
            if (match) {
                found = o;
                snap[i] = nullptr;
                break;
            }
        }
    }
    for (tt_object *o : snap) if (o) tt_object_release(o);
    return found;
}
void tt_pipe_thread_gone(tt_thread *t)
{
    if (__atomic_load_n(&g_pipe_pw_retire, __ATOMIC_ACQUIRE)) pipe_pw_reap();
    if (__atomic_load_n(&g_pipe_conn_retire, __ATOMIC_ACQUIRE)) pipe_conn_reap();
    if (__atomic_load_n(&g_pipe_cf_retire, __ATOMIC_ACQUIRE)) pipe_cf_reap();
    if (t && t->serial) hold_thread_gone(t->serial);
    if (t && t->serial) pipe_efd_thread_gone(t->serial);
    if (t && t->serial && __atomic_load_n(&side_count, __ATOMIC_ACQUIRE)) side_drop(-1, t->serial);
    if (!t || !t->serial || !__atomic_load_n(&g_live_pipes_n, __ATOMIC_ACQUIRE) || !pipe_issuer_has(t->serial)) return;
    std::vector<tt_object *> snap;
    bool snapped = false;
    {
        tt::SysvScopedLock l(g_live_pipes_lock);
        uint32_t n = __atomic_load_n(&g_live_pipes_n, __ATOMIC_RELAXED);
        if (tt::try_vec_grow(snap, n)) {
            for (tt_object *o = g_live_pipes_head; o; o = o->u.file.pipe->live_next)
                if (tt_object_try_ref(o)) snap.push_back(o);
            snapped = true;
        }
    }
    if (snapped) {
        for (tt_object *o : snap) {
            if (o->u.file.pipe) tt_pipe_cancel_conn(o, nullptr, t, ST_CANCELLED);
            tt_object_release(o);
        }
        return;
    }
    uint64_t after_id = 0;
    for (;;) {
        tt_object *batch[64];
        size_t bn = 0;
        {
            tt::SysvScopedLock l(g_live_pipes_lock);
            for (tt_object *o = g_live_pipes_head; o && bn < 64; o = o->u.file.pipe->live_next) {
                if (o->u.file.pipe->live_id <= after_id) continue;
                after_id = o->u.file.pipe->live_id;
                if (tt_object_try_ref(o)) batch[bn++] = o;
            }
        }
        if (!bn) break;
        for (size_t i = 0; i < bn; i++) {
            if (batch[i]->u.file.pipe) tt_pipe_cancel_conn(batch[i], nullptr, t, ST_CANCELLED);
            tt_object_release(batch[i]);
        }
    }
}
void tt_pipe_release(tt_object *o)
{
    live_pipe_remove(o);
    tt_pipe *p = o->u.file.pipe;
    if (!p) return;
    if (p->conn) {
        { tt::SysvScopedLock l(p->conn->mu); if (p->conn->ends[p->server ? 0 : 1] == o) p->conn->ends[p->server ? 0 : 1] = nullptr; }
        conn_unref(p->conn);
        p->conn = nullptr;
    }
    for (xpw_deferred *d : p->xpw_q) { if (d->o) tt_object_release(d->o); delete d; }
    p->xpw_q.clear();
    o->u.file.pipe = NULL;
    release_instance(p);
    PipeConnFd *cf = __atomic_exchange_n(&p->conn_fd, (PipeConnFd *)nullptr, __ATOMIC_SEQ_CST);
    __atomic_store_n(&o->u.file.fd, -1, __ATOMIC_SEQ_CST);
    tt_pipe_conn_fd_release(cf);
    PipeConnFd *rcf = p->fd_retired;
    p->fd_retired = nullptr;
    while (rcf) {
        PipeConnFd *nx = rcf->next_retired;
        rcf->next_retired = nullptr;
        tt_pipe_conn_fd_release(rcf);
        rcf = nx;
    }
    if (p->inst_fd >= 0) {
        if (p->n && p->slot >= 0) {
            guard(p->n);
            if (ns_slot *s = slot_of(p)) {
                uint64_t g = __atomic_load_n(&s->gen, __ATOMIC_ACQUIRE);
                unlink(pw_sidecar_path(p->n, p->slot, g).c_str());
                unlink(tok_sidecar_path(p->n, p->slot, g).c_str());
                spill_unlink_all(p->n, p->slot, g);
            }
            close(p->inst_fd); p->inst_fd = -1; ns_local_slot_dec(p->n, p->slot);
            unguard(p->n);
        } else {
            close(p->inst_fd); p->inst_fd = -1;
        }
    }
    if (p->listen_fd >= 0) close(p->listen_fd);
    if (p->remote_iocp_fd >= 0) { close(p->remote_iocp_fd); p->remote_iocp_fd = -1; }
    if (p->n) ns_release(p->n);
    delete p;
}

bool tt_pipe_set_attr(tt_object *o, DWORD attr_type, const std::string &name,
                      const uint8_t *val, size_t val_len)
{
    if (!o || o->type != TT_OBJ_FILE || !o->u.file.pipe) return false;
    tt_pipe *p = o->u.file.pipe;
    auto key = std::make_pair(attr_type, name);
    tt::TryBuf buf;
    if (val_len > 0 && !buf.append(val, val_len)) return false;
    tt::SysvScopedLock lk(p->rl);
    if (val_len == 0) {
        p->attrs.erase(key);
        return true;
    }
    auto it = p->attrs.find(key);
    if (it != p->attrs.end()) {
        it->second = std::move(buf);
        return true;
    }
    if (!tt::try_alloc_probe(sizeof(decltype(p->attrs)::value_type) + 64u)) return false;
    p->attrs.emplace(std::move(key), std::move(buf));
    return true;
}

bool tt_pipe_get_attr(tt_object *o, DWORD attr_type, const std::string &name,
                      std::vector<uint8_t> &out)
{
    if (!o || o->type != TT_OBJ_FILE || !o->u.file.pipe) return false;
    tt_pipe *p = o->u.file.pipe;
    auto key = std::make_pair(attr_type, name);
    tt::SysvScopedLock lk(p->rl);
    auto it = p->attrs.find(key);
    if (it == p->attrs.end()) return false;
    const uint8_t *d = (const uint8_t *)it->second.data();
    size_t n = it->second.size();
    if (!tt::try_vec_grow(out, n)) return false;
    out.assign(d, d + n);
    return true;
}

/* ================================================================== server */

static unsigned pipe_dbg_trace_n[64];   /* by error */
static inline bool pipe_dbg_budget(DWORD err = 0)
{
    if (!__builtin_expect(tt_debug >= 2, 0)) return false;
    extern bool tt_trace_budget(unsigned *n, const char *what);
    int se = errno;
    bool ok = tt_trace_budget(&pipe_dbg_trace_n[err % 64], "named pipe");
    errno = se;
    return ok;
}
static constexpr off_t PIPE_SD_OFF_ = (sizeof(ns_page_ext) + 4095) & ~(size_t)4095;   /* behind the namespace's pages */
static_assert(sizeof(ns_page_ext) <= PIPE_SD_OFF_);
extern bool tt_sa_build_sd_for_type(int obj_type, int custom_kind, const void *sa, std::vector<BYTE> *out);
extern DWORD tt_sd_buf_access_check(const std::vector<BYTE> &st, int obj_type, int custom_kind, DWORD desired, DWORD *granted_out);
/* The pipes of ended processes that nobody made again, once in a process that makes pipes itself (bug: a namespace file and a socket
 * for each stayed in memory until the logout): a file whose instances are all dead goes as release_instance removes it, under the
 * guard, its sockets first, since a new server of the name makes a new file and may bind some at once. In doubt it stays. */
static void pipes_sweep(void)
{
    const std::string dir = pipe_dir() + "/";
    std::vector<std::string> all;
    if (DIR *d = opendir(dir.c_str())) {
        while (struct dirent *e = readdir(d)) if (e->d_name[0] != '.') all.push_back(e->d_name);
        closedir(d);
    }
    std::sort(all.begin(), all.end());
    for (const std::string &ns_file : all) {
        if (ns_file.size() != 19 || ns_file.compare(16, 3, ".ns")) continue;
        const std::string path = dir + ns_file, own = ns_file.substr(0, 17);   /* "<hash>." */
        const int fd = tt_open_eintr(path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) continue;
        tt_nosuspend_enter();
        if (lk(fd, F_OFD_SETLK, F_WRLCK, 0)) {
            struct stat a, b;
            struct flock f = {};
            f.l_type = F_WRLCK; f.l_whence = SEEK_SET; f.l_start = 1; f.l_len = 0;   /* any slot alive (0..EOF+) */
            std::vector<const std::string *> socks;
            bool dead = !fstat(fd, &a) && !lstat(path.c_str(), &b) && a.st_ino == b.st_ino && a.st_dev == b.st_dev &&
                        !fcntl(fd, F_OFD_GETLK, &f) && f.l_type == F_UNLCK;
            for (auto i = std::lower_bound(all.begin(), all.end(), own); dead && i != all.end() && !i->compare(0, own.size(), own); ++i) {
                if (!i->compare(own.size(), 3, "pw.")) dead = false;   /* a message somebody may still read */
                else if (*i != ns_file) socks.push_back(&*i);
            }
            if (dead) {
                for (const std::string *k : socks) unlink((dir + *k).c_str());
                unlink(path.c_str());
            }
            lk(fd, F_OFD_SETLK, F_UNLCK, 0);
        }
        tt_nosuspend_leave();
        close(fd);
    }
}
static HANDLE create_named_pipe_impl(const WCHAR *wname, DWORD open_mode, DWORD pipe_mode, DWORD max_inst, DWORD out_size, DWORD in_size, DWORD timeout, void *sa, bool must_exist, DWORD nt_access = 0)
{
    DWORD access = open_mode & 3;
    if (!access || (open_mode & ~0xC10C0003u) || !max_inst || (pipe_mode & ~0xFu) || ((pipe_mode & 2 /* READMODE_MESSAGE */) && !(pipe_mode & 4 /* TYPE_MESSAGE */))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE;
    }
    if (!wname) {
        if (pipe_dbg_budget(ERROR_PATH_NOT_FOUND)) { int se = errno; TT_TRACE("CreateNamedPipeW(empty/NULL) -> err=%u\n", (unsigned)ERROR_PATH_NOT_FOUND); errno = se; }
        tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE;
    }
    std::u16string wname_copy;
    bool wname_oom = false;
    if (!tt_peek_guest_wstr(wname, wname_copy, false, &wname_oom)) {
        DWORD ne = wname_oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */;
        if (pipe_dbg_budget(ne)) { int se = errno; TT_TRACE("CreateNamedPipeW(bad wname) -> err=%u\n", (unsigned)ne); errno = se; }
        tt_set_last_error(ne); return INVALID_HANDLE_VALUE;
    }
    if (wname_copy.empty()) {
        if (pipe_dbg_budget(ERROR_PATH_NOT_FOUND)) { int se = errno; TT_TRACE("CreateNamedPipeW(empty/NULL) -> err=%u\n", (unsigned)ERROR_PATH_NOT_FOUND); errno = se; }
        tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE;
    }
    tt_sa_copy own;
    const void *sa_p = sa;
    const DWORD refused = own.check(sa_p);
    if (DWORD e = tt_sa_refuses_new(refused, sa_p) ? 0 : refused) {
        if (pipe_dbg_budget((DWORD)e)) { int se = errno; TT_TRACE("CreateNamedPipeW bad sa -> err=%u\n", (unsigned)e); errno = se; }
        tt_set_last_error(e); return INVALID_HANDLE_VALUE;
    }
    const bool sa_inherit = sa != nullptr && own.own.inherit != 0;
    if (((open_mode | nt_access) & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */)) {
        tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */); return INVALID_HANDLE_VALUE;
    }
    tt::U8 u((const WCHAR *)wname_copy.c_str());
    if (!u.c_str()) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE;
    }
    const char *name = strip_prefix(u);
    if (!name || !*name) {
        DWORD ne = (!name && dev_prefix(u) && u.c_str()[4])
                 ? ERROR_FILE_NOT_FOUND : ERROR_INVALID_NAME_;
        if (pipe_dbg_budget((DWORD)ne)) { int se = errno; TT_TRACE("CreateNamedPipeW('%s') bad name -> err=%u\n", u.c_str(), (unsigned)ne); errno = se; }
        tt_set_last_error(ne); return INVALID_HANDLE_VALUE;
    }
    static bool swept;
    if (!__atomic_load_n(&swept, __ATOMIC_RELAXED) && !__atomic_exchange_n(&swept, true, __ATOMIC_RELAXED)) pipes_sweep();
    ns *n = ns_open_guarded(pipe_base(name), true);
    if (!n) {
        if (pipe_dbg_budget(1450))
            TT_TRACE("CreateNamedPipeW('%s') ns_open failed errno=%d -> err=1450\n", name, errno);
        tt_set_last_error(1450 /* ERROR_NO_SYSTEM_RESOURCES */);
        return INVALID_HANDLE_VALUE;
    }
    bool message = pipe_mode & 4;
    ns_page *pg = n->pg;
    int live = live_count(n);
    DWORD err = 0;
    std::vector<BYTE> init_sd;
    if (!live) {   /* the first instance (or what a dead process left): the pipe's parameters */
        if (must_exist) err = ERROR_FILE_NOT_FOUND;
        else if (refused) err = refused;   /* (another instance of a pipe takes no descriptor) */
        else {
            uint64_t g = pg->magic == NS_MAGIC ? pg->next_gen : tt_monotonic_100ns();   /* (no number again that a sidecar of the name still has) */
            uint32_t old_nslots = pg->magic == NS_MAGIC ? pg->nslots : 0;
            for (uint32_t i = (uint32_t)NSLOTS; i < old_nslots; i++) {
                if (!slot_alive(n, (int)i)) {
                    if (ns_slot *os = ns_slot_at(n, (int)i, false))
                        __atomic_store_n(&os->state, (uint32_t)S_FREE, __ATOMIC_RELEASE);
                }
            }
            memset(pg, 0, sizeof(ns_page_ext));
            pg->magic = NS_MAGIC; pg->next_gen = g; pg->max_inst = max_inst; pg->pipe_mode = pipe_mode & 12 /* TYPE_MESSAGE, REJECT_REMOTE_CLIENTS */;
            pg->timeout = timeout ? timeout : 50;
            snprintf(pg->name, sizeof pg->name, "%s", name);
            if (sa_p) tt_sa_build_sd_for_type(TT_OBJ_FILE, 0, sa_p, &init_sd);
            if (!tt_sd_tail_put(n->fd, PIPE_SD_OFF_, init_sd)) err = 1450;   /* (under the guard: no client sees the pipe without it) */
        }
    } else if (pg->max_inst != 255 && (DWORD)live >= pg->max_inst) err = ERROR_PIPE_BUSY_;
    else if (open_mode & 0x00080000 /* FILE_FLAG_FIRST_PIPE_INSTANCE */) err = ERROR_ACCESS_DENIED;
    else {
        for (int i = 0, e = slot_end(n); i < e; i++) {
            ns_slot *es = ns_slot_at(n, i, false);
            if (es && es->state != S_FREE && slot_alive(n, i) && es->open_mode != access) { err = ERROR_ACCESS_DENIED; break; }
        }
        if (!err) {
            std::vector<BYTE> cur_sd;
            if (!tt_sd_tail_get(n->fd, PIPE_SD_OFF_, &cur_sd)) cur_sd.clear();
            DWORD req = 0x00000004u /* FILE_CREATE_PIPE_INSTANCE */;
            if (nt_access) {
                req |= (tt_file_access(nt_access & ~0x02000000u) & ~0x00100000u)
                     | (nt_access & (0x00040000u | 0x00080000u | 0x01000000u));
            } else {
                req |= (access & 3u) | (open_mode & (0x00040000u | 0x00080000u | 0x01000000u));
            }
            if (DWORD se = tt_sd_buf_access_check(cur_sd, TT_OBJ_FILE, 0, req, nullptr)) err = se;
        }
    }
    int slot = -1;
    ns_slab *slot_slab = nullptr;
    if (!err) {
        const int end_slot = slot_end(n);
        for (int i = 0; i < INT_MAX - 1; i++) {
            if (i >= end_slot || !slot_alive(n, i)) { slot = i; break; }   /* (S_FREE and alive: writes of a closed instance go on) */
        }
        if (slot < 0) err = ERROR_PIPE_BUSY_;
        else if (slot >= NSLOTS) {
            slot_slab = ns_slab_get(n, slot / NSLOTS, true);
            if (!slot_slab) err = 1450;
        }
    }
    int inst = -1, ls = -1;
    tt_object *o = nullptr;
    tt_pipe *p = nullptr;
    int saved_errno = 0;
    std::string bound_sp;
    if (!err) {
        inst = tt_open_eintr((n->base + ".ns").c_str(), O_RDWR | O_CLOEXEC);
        std::string sp = sock_path(n, slot, (uint32_t)tt_self_pid() | SERVER_KNOWS_LONG);
        unlink(sp.c_str());
        ls = socket(AF_UNIX, (pg->pipe_mode & 4 ? SOCK_SEQPACKET : SOCK_STREAM) | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        sockaddr_un a;
        if (inst < 0 || !lk(inst, F_OFD_SETLK, F_RDLCK, 1 + slot) || ls < 0 || !fill_addr(a, sp) || bind(ls, (sockaddr *)&a, sizeof a)) {
            saved_errno = errno;
            err = 1450;
        } else {
            bound_sp = std::move(sp);
            if (listen(ls, SOMAXCONN)) {
                saved_errno = errno;
                err = 1450;
            } else {
                o = tt_object_new(TT_OBJ_FILE);
                constexpr size_t pipe_probe = sizeof(tt_pipe) + ((sizeof(xpw_deferred *) > 512u ? sizeof(xpw_deferred *) : 512u) + 16u * sizeof(void *));
                p = (o && tt::try_alloc_probe(pipe_probe)) ? new (std::nothrow) tt_pipe() : nullptr;
                if (!p) err = ERROR_NOT_ENOUGH_MEMORY;
            }
        }
    }
    if (err) {
        if (pipe_dbg_budget((DWORD)err))
            TT_TRACE("CreateNamedPipeW('%s') failed err=%u errno=%d inst=%d ls=%d live=%d slot=%d\n",
                     name, (unsigned)err, saved_errno, inst, ls, live, slot);
        if (inst >= 0) close(inst);
        if (ls >= 0) close(ls);
        if (!bound_sp.empty()) unlink(bound_sp.c_str());
        if (!live_count(n)) ns_unlink_files(n);
        unguard(n); ns_release(n);
        if (o) tt_object_release(o);
        tt_set_last_error(err);
        return INVALID_HANDLE_VALUE;
    }
    message = pg->pipe_mode & 4;
    ns_slot *s = slot < NSLOTS ? &pg->slots[slot] : &slot_slab->slots[slot % NSLOTS];
    if ((uint32_t)slot >= pg->nslots) __atomic_store_n(&pg->nslots, (uint32_t)slot + 1, __ATOMIC_RELEASE);
    __atomic_store_n(&s->server_pid, (uint32_t)tt_self_pid(), __ATOMIC_RELEASE);
    __atomic_store_n(&s->client_pid, (uint32_t)0, __ATOMIC_RELEASE);
    s->open_mode = access;
    s->c_sqos = 0;
    s->listen_seq = __atomic_add_fetch(&pg->seq, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&s->gen, (uint64_t)0, __ATOMIC_RELEASE);
    s->out_size = out_size; s->in_size = in_size; s->sock_id = (uint32_t)tt_self_pid() | SERVER_KNOWS_LONG; s->accepting = 0;
    __atomic_store_n(&s->s_wr, (uint64_t)0, __ATOMIC_RELEASE);
    __atomic_store_n(&s->c_rd, (uint64_t)0, __ATOMIC_RELEASE);
    __atomic_store_n(&s->c_wr, (uint64_t)0, __ATOMIC_RELEASE);
    __atomic_store_n(&s->s_rd, (uint64_t)0, __ATOMIC_RELEASE);
    __atomic_store_n(&s->pw_pid, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&s->pw_total, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&s->pw_off, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&s->pw_flags, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&s->s_rd_pend, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&s->c_rd_pend, 0u, __ATOMIC_RELEASE);
    slot_ext_reset(n, slot);
    __atomic_store_n(&s->state, (uint32_t)S_LISTENING, __ATOMIC_RELEASE);
    ns_local_slot_inc(n, slot);
    bump(n);
    unguard(n);
    o->u.file.fd = -1;
    o->u.file.overlapped = (open_mode & 0x40000000) != 0;
    if (o->u.file.overlapped) p->transfer_busy = 1u;   /* Win11 26100 (ntdll:pipe:1117,1754; kernel32:pipe:3206): overlapped server pipe starts non-signaled */
    p->n = n; p->slab = slot_slab; p->slot = slot; p->inst_fd = inst; p->listen_fd = ls; p->sock_id = s->sock_id; p->server = true; p->message = message;
    p->nowait = pipe_mode & 1; p->read_mode = message ? (pipe_mode & 2) : 0; p->name = name;
    o->u.file.pipe = p;
    live_pipe_add(o);
    DWORD granted = (access & 1 ? 0x120089u : 0) | (access & 2 ? 0x120116u : 0)
                  | (open_mode & (0x00040000u /* WRITE_DAC */ | 0x00080000u /* WRITE_OWNER */));
    o->u.file.access = granted;
    HANDLE h = tt_handle_alloc_counted(o, granted | (open_mode & 0x01000000u) | 0x00800000u, sa_inherit, /*counted=*/false);
    if (!h) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    if (pipe_dbg_budget()) {
        int se = errno;
        TT_TRACE("CreateNamedPipeW('%s' om=%#x pm=%#x max=%u) -> %p (slot=%d)\n", name, (unsigned)open_mode, (unsigned)pipe_mode, (unsigned)max_inst, h, slot);
        errno = se;
    }
    tt_set_last_error(live ? ERROR_ALREADY_EXISTS : 0);
    return h;
}
static WINAPI HANDLE tt_CreateNamedPipeW(const WCHAR *wname, DWORD open_mode, DWORD pipe_mode, DWORD max_inst, DWORD out_size, DWORD in_size, DWORD timeout, void *sa)
{
    if (max_inst > 255) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    return create_named_pipe_impl(wname, open_mode, pipe_mode, max_inst == 255 /* PIPE_UNLIMITED_INSTANCES */ ? 0xFFFFFFFFu : max_inst, out_size, in_size, timeout, sa, false);
}
static WINAPI HANDLE tt_CreateNamedPipeA(const char *name, DWORD om, DWORD pm, DWORD mi, DWORD os, DWORD is, DWORD to, void *sa)
{
    if (!name) return tt_CreateNamedPipeW(nullptr, om, pm, mi, os, is, to, sa);
    std::string aname;
    bool aoom = false;
    if (!tt_peek_guest_astr(name, aname, false, &aoom)) {
        tt_set_last_error(aoom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
        return INVALID_HANDLE_VALUE;
    }
    tt::A16 w(aname.c_str());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    return tt_CreateNamedPipeW(w, om, pm, mi, os, is, to, sa);
}
/* a client came first: ERROR_PIPE_CONNECTED, or ERROR_NO_DATA when it has gone again (the server
 * must DisconnectNamedPipe; what it wrote can still be read) */
static BOOL came_first(tt_pipe *p, int fd)
{
    tt_set_last_error(other_closed(p, fd) ? ERROR_NO_DATA_ : ERROR_PIPE_CONNECTED_);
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
        int res = pipe_install_conn_fd(o, p, c);
        unguard(p->n);
        return res;
    }
    return pipe_install_conn_fd(o, p, c);
}
static bool server_bind_listen_locked(tt_pipe *p)
{
    if (!p || !p->n || p->slot < 0) return false;
    if (p->listen_fd >= 0) return true;
    const uint32_t me = (uint32_t)tt_self_pid(), id = me | SERVER_KNOWS_LONG;
    std::string sp = sock_path(p->n, p->slot, id);
    unlink(sp.c_str());
    int ls = socket(AF_UNIX, (p->message ? SOCK_SEQPACKET : SOCK_STREAM) | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    sockaddr_un a;
    bool bound = ls >= 0 && fill_addr(a, sp) && !bind(ls, (sockaddr *)&a, sizeof a);
    if (bound && !listen(ls, SOMAXCONN)) {
        p->listen_fd = ls; p->sock_id = id;
        if (ns_slot *sl = slot_of(p)) {
            sl->sock_id = id;
            __atomic_store_n(&sl->server_pid, me, __ATOMIC_RELEASE);
        }
        bump(p->n);
        return true;
    }
    if (bound) unlink(sp.c_str());
    if (ls >= 0) close(ls);
    return false;
}
static WINAPI BOOL tt_ConnectNamedPipe(HANDLE h, void *ov)
{
    tt_retire_obj_drain();
    tt::RetireObjPin ref;
    tt_pipe *p = nullptr;
    {
        tt::NoStop ns;
        tt::Ref r;
        p = pipe_of(h, r);
        ref.adopt_under_nostop(r);
    }
    auto trace_ret = [&](BOOL r) -> BOOL {
        if (__builtin_expect(tt_debug >= 2, 0)) {
            DWORD se_err = tt_get_last_error();
            int se = errno;
            if ((!r && se_err != ERROR_IO_PENDING) || r) {
                if (pipe_dbg_budget(r ? 0 : se_err)) {
                    if (!r) TT_TRACE("ConnectNamedPipe(%p '%s' ov=%p) -> FALSE err=%u\n", h, p ? p->name.c_str() : "?", ov, (unsigned)se_err);
                    else TT_TRACE("ConnectNamedPipe(%p '%s' ov=%p) -> TRUE\n", h, p ? p->name.c_str() : "?", ov);
                }
            }
            errno = se;
            tt_set_last_error(se_err);
        }
        return r;
    };
    if (!p) { tt_set_last_error(ref && !anon_pipe(ref.get()) ? 1 /* ERROR_INVALID_FUNCTION */ : ERROR_INVALID_HANDLE); return trace_ret(FALSE); }
    if (!p->server || !p->n) { tt_set_last_error(ERROR_INVALID_FUNCTION_); return trace_ret(FALSE); }
    guard(p->n);
    if (__atomic_load_n(&p->released, __ATOMIC_ACQUIRE)) { unguard(p->n); tt_set_last_error(ERROR_INVALID_HANDLE); return trace_ret(FALSE); }
    ns_slot *s = slot_of(p);
    const bool rearmed = s->state == S_DISCONNECTED;
    if (rearmed) {   /* takes a client again, after the instances listening already */
        if (p->listen_fd < 0 && !server_bind_listen_locked(p)) { unguard(p->n); tt_set_last_error(ERROR_INVALID_FUNCTION_); return trace_ret(FALSE); }
        slot_ext_reset(p->n, p->slot);
        s->listen_seq = __atomic_add_fetch(&p->n->pg->seq, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&s->state, (uint32_t)S_LISTENING, __ATOMIC_RELEASE);
        bump(p->n);
    } else if (s->state == S_LISTENING && p->listen_fd < 0) {
        server_bind_listen_locked(p);
    }
    uint32_t st = s->state;
    if (st != S_CONNECTED && __atomic_load_n(&ref->u.file.fd, __ATOMIC_ACQUIRE) < 0 && p->listen_fd < 0) {
        unguard(p->n);
        tt_set_last_error(ERROR_INVALID_FUNCTION_);
        return trace_ret(FALSE);
    }
    /* counted before the guard is released, so a client that connects from now on waits for this call's completion
     * (wait_accepted); taken back on every return that does not leave it pending */
    struct Counted { tt_pipe *p; bool on; ~Counted() { if (on) slot_accept_drop(p); } } counted = { p, ref->u.file.overlapped && ov && !p->nowait && !__atomic_load_n(&p->released, __ATOMIC_ACQUIRE) };
    if (counted.on) slot_accept_add(p, s);
    unguard(p->n);
    tt_test_io_pause(6);
    auto mark_ov_pending = [&]() {
        if (ov && ref->u.file.overlapped && tt_mem_writable(ov, sizeof(ULONG_PTR)))
            __atomic_store_n((ULONG_PTR *)ov, (ULONG_PTR)ST_PENDING, __ATOMIC_RELEASE);
    };
    if (!rearmed && (__atomic_load_n(&ref->u.file.fd, __ATOMIC_ACQUIRE) >= 0 || st == S_CONNECTED)) {
        PipeFdPin pin;
        if (!end_fd_pin(ref.get(), p, pin) && pin.fd >= 0) {
            mark_ov_pending();
            return trace_ret(came_first(p, pin.fd));
        }
    }
    /* A client that is there now came before this call, unless the call itself let clients in again: that one ends the
     * wait below with success (bug: ERROR_PIPE_CONNECTED, or ERROR_NO_DATA when it had closed already) */
    int c = -1;
    if (!(rearmed && !p->nowait)) {
        do { c = accept4(p->listen_fd, NULL, NULL, SOCK_CLOEXEC); } while (c < 0 && errno == EINTR);
    }
    if (c >= 0) {
        PipeFdPin pin;
        {
            tt::NoSuspend ns;
            __atomic_add_fetch(&p->fd_inflight, 1u, __ATOMIC_SEQ_CST);
            pin.p = p;
        }
        int fd = install_accepted_fd(ref.get(), p, c);
        if (fd < 0) { tt_set_last_error(ERROR_PIPE_NOT_CONNECTED_); return trace_ret(FALSE); }
        pin.fd = fd;
        mark_ov_pending();
        return trace_ret(came_first(p, fd));
    }
    if (ov) tt_overlapped_start(ov);
    if (p->nowait) { tt_set_last_error(ERROR_PIPE_LISTENING_); return trace_ret(FALSE); }
    if (ref->u.file.overlapped && ov) {
        __atomic_and_fetch(&ref->port_flags, (uint8_t)~0x20u, __ATOMIC_RELEASE);
        __atomic_add_fetch(&p->accepts, 1, __ATOMIC_ACQ_REL);
        counted.on = false;   /* tt_pipe_accept_done takes it back */
        if (!tt_async_accept(h, ref.get(), ov, p->listen_fd)) { DWORD err = tt_get_last_error(); tt_pipe_accept_done(ref.get(), -1); tt_set_last_error(err ? err : ERROR_NOT_ENOUGH_MEMORY); return trace_ret(FALSE); }
        tt_set_last_error(ERROR_IO_PENDING);
        return FALSE;
    }
    tt_sio_on on(ref->u.file.overlapped ? nullptr : ref.get());   /* and CancelIoEx(h, NULL) */
    tt::SyncIo sio(!ref->u.file.overlapped);   /* a synchronous handle's wait: CancelSynchronousIo ends it */
    tt_object *ref_o = ref.get();
    auto undo = [&]() { pipe_idle_wake(ref_o, &p->sync_connects); };
    struct Busy {   /* the handle is not signaled while this thread waits here (tt_pipe_busy) */
        tt_object *o; tt_pipe *p;
        PipeHold<decltype(undo)> hold;
        Busy(tt_object *o_, tt_pipe *p_, decltype(undo) &u) : o(o_), p(p_), hold(u, /*defer=*/true) {
            tt::NoStop ns;
            __atomic_and_fetch(&o->port_flags, (uint8_t)~0x20u, __ATOMIC_RELEASE);
            __atomic_add_fetch(&p->sync_connects, 1, __ATOMIC_ACQ_REL);
            hold.arm();
        }
        ~Busy() {
            tt::NoStop ns;
            hold.disarm();
            pipe_idle_wake(o, &p->sync_connects);
        }
    } busy(ref_o, p, undo);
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
    /* a synchronous handle does one thing at a time: a ReadFile or WriteFile goes on to its end first (Win11 26100:
     * q1440.broken.*.DisconnectNamedPipe close_waits=1; ConnectNamedPipe is not recorded: it ends, as before) */
    if (!ref->u.file.overlapped && !__atomic_load_n(&p->sync_connects, __ATOMIC_ACQUIRE)) tt_sio_wait_out(ref.get());
    tt_async_cancel_all(h, ref.get(), (DWORD)ST_PIPE_DISCONNECTED);   /* Windows: ERROR_PIPE_NOT_CONNECTED, not 995 */
    if (__atomic_load_n(&p->accepts, __ATOMIC_ACQUIRE) & ~ACCEPT_WAIT) wait_accepts(p, NULL);
    guard(p->n);
    if (__atomic_load_n(&p->released, __ATOMIC_ACQUIRE) || s->state == S_DISCONNECTED) { unguard(p->n); tt_set_last_error(ERROR_PIPE_NOT_CONNECTED_); return FALSE; }   /* another thread's DisconnectNamedPipe */
    PipeConnFd *disc_cf = nullptr;
    {
        tt::SysvScopedLock fl(p->fd_lock);
        disc_cf = __atomic_exchange_n(&p->conn_fd, (PipeConnFd *)nullptr, __ATOMIC_SEQ_CST);
        __atomic_store_n(&ref->u.file.fd, -1, __ATOMIC_SEQ_CST);
    }
    int queued_fd = -1;
    if (!disc_cf && s->state == S_CONNECTED && p->listen_fd >= 0) do { queued_fd = accept4(p->listen_fd, NULL, NULL, SOCK_CLOEXEC); } while (queued_fd < 0 && errno == EINTR);   /* queued, never accepted */
    /* the client is marked dropped before its connection closes: a read it has waiting wakes to
     * ERROR_PIPE_NOT_CONNECTED, as on Windows (bug: it could see the closed socket first, ERROR_BROKEN_PIPE) */
    __atomic_store_n(&s->disc_gen, s->gen, __ATOMIC_RELEASE);
    __atomic_store_n(&s->state, (uint32_t)S_DISCONNECTED, __ATOMIC_RELEASE);
    __atomic_store_n(&s->client_pid, (uint32_t)0, __ATOMIC_RELEASE);
    __atomic_store_n(&s->pw_flags, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&s->pw_total, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&s->pw_off, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&s->s_rd_pend, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&s->c_rd_pend, 0u, __ATOMIC_RELEASE);
    slot_ext_reset(p->n, p->slot);
    std::string stale_sp = pw_sidecar_path(p->n, p->slot, s->gen);
    unlink(stale_sp.c_str());
    unlink(tok_sidecar_path(p->n, p->slot, s->gen).c_str());
    spill_unlink_all(p->n, p->slot, s->gen);
    pipe_conn *disc_conn = nullptr;
    {
        auto it = p->n->conns.find(p->slot);
        if (it != p->n->conns.end() && it->second->gen == s->gen) { disc_conn = it->second; p->n->conns.erase(it); }   /* (not that of a closed instance which had the slot: its write goes on) */
    }
    __atomic_and_fetch(&ref->port_flags, (uint8_t)~0x20u, __ATOMIC_RELEASE);
    bump(p->n);
    unguard(p->n);
    if (disc_conn) {
        {
            ConnDone done(disc_conn);
            {
                tt::SysvScopedLock l(disc_conn->mu);
                disc_conn->ends[0] = nullptr;
                conn_fail_dir_locked(disc_conn, 0, true, true, ST_PIPE_DISCONNECTED, done.items);
                conn_fail_dir_locked(disc_conn, 1, true, true, ST_PIPE_DISCONNECTED, done.items);
                done.mark_locked();
            }
            done.flush();
        }
        pipe_conn_finishing(disc_conn);
        conn_unref(disc_conn);
    }
    {
        tt::SysvScopedLock l(p->fd_lock);
        if (p->conn) { conn_unref(p->conn); p->conn = nullptr; }
    }
    if (disc_cf) pipe_retire_conn_fd(p, disc_cf);
    if (queued_fd >= 0) { shutdown(queued_fd, SHUT_RDWR); close(queued_fd); }
    { tt::SysvScopedLock l(p->rl); p->left_drop(); }
    return TRUE;
}

/* ================================================================== client */

void tt_pipe_set_alertable(tt_pipe *p, bool on)
{
    if (p) p->alertable = on;
}

static HANDLE pipe_open_dir(DWORD access, bool overlapped, bool inherit, bool dev_only = false)
{
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */)) {
        tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */);
        return INVALID_HANDLE_VALUE;
    }
    DWORD granted = tt_file_access(access | 0x00100080u);
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    constexpr size_t pipe_probe = sizeof(tt_pipe) + ((sizeof(xpw_deferred *) > 512u ? sizeof(xpw_deferred *) : 512u) + 16u * sizeof(void *));
    tt_pipe *p = tt::try_alloc_probe(pipe_probe) ? new (std::nothrow) tt_pipe() : nullptr;
    if (!p) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    p->dir = true;
    p->dir_dev = dev_only;
    o->u.file.fd = -1;
    o->u.file.is_dir = true;
    o->u.file.overlapped = overlapped;
    o->u.file.access = granted;
    o->u.file.pipe = p;
    HANDLE h = tt_handle_alloc_counted(o, granted | (access & 0x01000000u) | 0x00800000u, inherit, /*counted=*/false);
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    tt_set_last_error(0);
    return h;
}

HANDLE tt_pipe_open_client(const char *name, DWORD access, DWORD flags)
{
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */)) {
        tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */);
        return INVALID_HANDLE_VALUE;
    }
    if (!name || !*name) return pipe_open_dir(access, (flags & 0x40000000) != 0, false);
    std::string base = pipe_base(name);
    bool max_allowed = (access & 0x02000000u /* MAXIMUM_ALLOWED */) != 0;
    DWORD granted = tt_file_access(access | 0x00100080u);
    DWORD req_rights = tt_file_access(access & ~0x02000000u) & ~0x100000u;
    bool rd = (req_rights & 1u) != 0 /* FILE_READ_DATA */, wr = (req_rights & 2u) != 0 /* FILE_WRITE_DATA */;
    tt_object *o = tt_object_new(TT_OBJ_FILE);   /* before a slot is taken: nothing to undo on the server's side */
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    o->u.file.fd = -1;
    ns *n = nullptr;
    pipe_conn *stashed_conn = nullptr;
    int slot = -1, live = 0, s = -1;
    DWORD err = 0;
    uint64_t gen = 0;
    uint32_t pending = 0, in_size = 0;
    bool message = false;
    for (int attempt = 0; attempt < 50; attempt++) {
        n = ns_open_guarded(base, false);
        if (!n) {
            if (pipe_dbg_budget(ERROR_FILE_NOT_FOUND)) { int se = errno; TT_TRACE("pipe_open_client('%s' acc=%#x) ns_open missing -> err=%u\n", name, (unsigned)access, (unsigned)ERROR_FILE_NOT_FOUND); errno = se; }
            err = ERROR_FILE_NOT_FOUND;
            break;
        }
        ns_page *pg = n->pg;
        slot = -1; live = 0; err = 0;
        ns_slot *best_sl = nullptr;
        for (int i = 0, e = slot_end(n); i < e; i++) {
            ns_slot *cand = ns_slot_at(n, i, false);
            if (!cand || cand->state == S_FREE || !slot_alive(n, i)) continue;
            live++;
            /* the instance listening longest (Windows: FIFO, not the lowest one; seq wraps) */
            if (cand->state == S_LISTENING && (!best_sl || (int32_t)(cand->listen_seq - best_sl->listen_seq) < 0)) {
                slot = i;
                best_sl = cand;
            }
        }
        if (slot < 0) {
            err = live ? ERROR_PIPE_BUSY_ : ERROR_FILE_NOT_FOUND;
            unguard(n);
            break;
        }
        uint32_t om = best_sl->open_mode;
        if ((rd && !(om & 2u)) || (wr && !(om & 1u))) {
            err = ERROR_ACCESS_DENIED;   /* PIPE_ACCESS_INBOUND/OUTBOUND */
            unguard(n);
            break;
        }
        {
            std::vector<BYTE> cur_sd;
            if (!tt_sd_tail_get(n->fd, PIPE_SD_OFF_, &cur_sd)) cur_sd.clear();
            DWORD granted_sd = 0;
            /* the right 4 of a client is not asked, and a client that wants nothing else gets nothing (26100, run 20 DM 3; bug: GENERIC_WRITE
             * has it, and a descriptor with 12019Bh, as Microsoft tells servers to use, kept everybody out) */
            const DWORD check_acc = (tt_file_access(access & ~0x02000000u) & ~4u /* FILE_CREATE_PIPE_INSTANCE */) | (access & ~0xF01F01FFu);
            if (!check_acc) {
                err = ERROR_ACCESS_DENIED;
                unguard(n);
                break;
            }
            if (DWORD se = tt_sd_buf_access_check(cur_sd, TT_OBJ_FILE, 0, check_acc, &granted_sd)) {
                err = se;
                unguard(n);
                break;
            }
            if (max_allowed && granted_sd) granted = granted_sd & 0x001F01FFu;
        }
        if (max_allowed && (om & 3u) != 3u) {
            /* One-way pipe with MAXIMUM_ALLOWED: grant only the supported client direction rights. */
            DWORD base_acc = tt_file_access(access & ~0x02000000u) | 0x00100080u;
            DWORD dir_cap = (om & 2u) ? ((base_acc | 0x00120089u | 0x00000100u) & ~0x00000006u)
                          : (om & 1u) ? ((base_acc | 0x00120116u) & ~0x00000001u)
                          : (base_acc & ~0x00000007u);
            granted &= dir_cap;
            if (!granted) {
                err = ERROR_ACCESS_DENIED;
                unguard(n);
                break;
            }
        }
        ns_slot *sl = best_sl;
        message = (pg->pipe_mode & 4) != 0;
        in_size = sl->in_size;
        pending = __atomic_load_n(&sl->accepting, __ATOMIC_ACQUIRE);
        uint64_t prev_gen = sl->gen;
        uint32_t prev_sqos = sl->c_sqos;
        gen = pg->next_gen + 1;
        /* Publish client metadata before non-blocking connect() so the server's accept4()
         * (including on the tt-io_uring reaper thread) observes client_pid/gen/S_CONNECTED
         * without ever acquiring guard(n). */
        bool has_sqos = (flags & 0x00100000u /* SECURITY_SQOS_PRESENT */) != 0;
        uint32_t new_sqos = has_sqos
            ? ((flags >> 16 & 3u) | (flags & 0x00040000u /* SECURITY_CONTEXT_TRACKING */ ? 0u : SQOS_STATIC)
               | (flags & 0x00080000u /* SECURITY_EFFECTIVE_ONLY */ ? SQOS_EFFECTIVE_ONLY : 0u))
            : (2u /* SecurityImpersonation */ | SQOS_EFFECTIVE_ONLY);
        const uint32_t given = prev_sqos & SHARED_END;   /* of the server's end */
        sl->c_sqos = new_sqos | given | CLIENT_KNOWS_LONG;
        __atomic_store_n(&sl->client_pid, (uint32_t)tt_self_pid(), __ATOMIC_RELEASE);
        __atomic_store_n(&sl->gen, gen, __ATOMIC_RELEASE);
        __atomic_store_n(&sl->s_wr, (uint64_t)0, __ATOMIC_RELEASE);
        __atomic_store_n(&sl->c_rd, (uint64_t)0, __ATOMIC_RELEASE);
        __atomic_store_n(&sl->c_wr, (uint64_t)0, __ATOMIC_RELEASE);
        __atomic_store_n(&sl->s_rd, (uint64_t)0, __ATOMIC_RELEASE);
        __atomic_store_n(&sl->pw_pid, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&sl->pw_total, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&sl->pw_off, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&sl->pw_flags, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&sl->s_rd_pend, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&sl->c_rd_pend, 0u, __ATOMIC_RELEASE);
        slot_ext_reset(n, slot);
        /* PCP-6: publish client token sidecar before S_CONNECTED/connect() so an immediate
         * static-SQOS ImpersonateNamedPipeClient after accept4() always finds it. */
        const bool tok_xproc = given != 0 || __atomic_load_n(&sl->server_pid, __ATOMIC_ACQUIRE) != (uint32_t)tt_self_pid();
        publish_client_token(n, slot, gen, new_sqos, tok_xproc, nullptr, nullptr, true);
        __atomic_store_n(&sl->state, (uint32_t)S_CONNECTED, __ATOMIC_RELEASE);
        sockaddr_un a;
        s = socket(AF_UNIX, (message ? SOCK_SEQPACKET : SOCK_STREAM) | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        int crc = -1;
        if (s >= 0 && fill_addr(a, sock_path(n, slot, sl->sock_id))) {
            do { crc = connect(s, (sockaddr *)&a, sizeof a); } while (crc < 0 && errno == EINTR);
        }
        if (crc != 0) {
            int cerr = errno;
            if (s >= 0) { close(s); s = -1; }
            if (tok_xproc) unlink(tok_sidecar_path(n, slot, gen).c_str());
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
        /* both ends are here, unless the server's was given to another process while it listened (bug: a write above the quota waited for a
         * reader in this process, for ever) */
        if (!given && __atomic_load_n(&sl->server_pid, __ATOMIC_ACQUIRE) == (uint32_t)tt_self_pid()) {
            constexpr size_t conn_probe = sizeof(pipe_conn) +
                2u * (((sizeof(pipe_pw *) > 512u ? sizeof(pipe_pw *) : 512u) + 16u * sizeof(void *)) + ((sizeof(pipe_pr *) > 512u ? sizeof(pipe_pr *) : 512u) + 16u * sizeof(void *)));
            pipe_conn *new_conn = tt::try_alloc_probe(conn_probe) ? new (std::nothrow) pipe_conn() : nullptr;
            if (new_conn) {
                new_conn->gen = gen;
                auto it = n->conns.find(slot);
                if (it != n->conns.end()) { conn_unref(it->second); it->second = new_conn; }
                else n->conns.emplace(slot, new_conn);
                conn_ref(new_conn);   /* caller's p->conn ref */
                stashed_conn = new_conn;
            }
        }
        bump(n);
        unguard(n);
        break;
    }
    if (err || !n) {
        if (stashed_conn) conn_unref(stashed_conn);
        if (!err) err = ERROR_PIPE_BUSY_;
        if (pipe_dbg_budget((DWORD)err)) { int se = errno; TT_TRACE("pipe_open_client('%s' acc=%#x) failed err=%u live=%d slot=%d\n", name, (unsigned)access, (unsigned)err, live, slot); errno = se; }
        tt_object_release(o); if (n) ns_release(n); tt_set_last_error(err); return INVALID_HANDLE_VALUE;
    }
    int fl = fcntl(s, F_GETFL);
    if (fl >= 0 && (fl & O_NONBLOCK)) fcntl(s, F_SETFL, fl & ~O_NONBLOCK);
    pipe_apply_bufsize(s, message, in_size);
    wait_accepted(n, slot, gen, pending);
    o->u.file.fd = -1;
    o->u.file.overlapped = (flags & 0x40000000) != 0;
    o->u.file.access = granted;
    constexpr size_t pipe_probe = sizeof(tt_pipe) + ((sizeof(xpw_deferred *) > 512u ? sizeof(xpw_deferred *) : 512u) + 16u * sizeof(void *));
    tt_pipe *p = tt::try_alloc_probe(pipe_probe) ? new (std::nothrow) tt_pipe() : nullptr;
    if (!p) {
        close(s);
        if (stashed_conn) conn_unref(stashed_conn);
        ns_release(n);
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    p->n = n; p->slab = slot >= NSLOTS ? ns_slab_get(n, slot / NSLOTS, false) : nullptr; p->slot = slot; p->gen = gen; p->message = message; p->name = name;   /* byte read mode until SetNamedPipeHandleState */
    p->conn = stashed_conn;
    o->u.file.pipe = p;
    if (pipe_install_conn_fd(o, p, s) < 0) {
        tt_object_release(o);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    live_pipe_add(o);
    if (stashed_conn) { tt::SysvScopedLock cl(stashed_conn->mu); stashed_conn->ends[1] = o; }
    HANDLE h = tt_handle_alloc_access(o, granted | (access & 0x01000000u) | 0x00800000u);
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
static BOOL wait_named_pipe_impl(const WCHAR *wname, DWORD timeout, bool use_default)
{
    tt::U8 u(wname);
    if (wname && !u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    const char *name = u.c_str() ? strip_prefix(u) : NULL;
    if (!name) {
        if (pipe_dbg_budget(161)) { int se = errno; TT_TRACE("WaitNamedPipeW('%s' to=%u) bad name -> err=161\n", u.c_str() ? u.c_str() : "", (unsigned)timeout); errno = se; }
        tt_set_last_error(161 /* ERROR_BAD_PATHNAME */); return FALSE;
    }
    ns *n = ns_open_guarded(pipe_base(name), false);
    if (!n) {
        if (pipe_dbg_budget(ERROR_FILE_NOT_FOUND)) { int se = errno; TT_TRACE("WaitNamedPipeW('%s' to=%u) missing -> err=%u\n", name, (unsigned)timeout, (unsigned)ERROR_FILE_NOT_FOUND); errno = se; }
        tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE;
    }
    uint64_t start = tt_monotonic_100ns();
    BOOL ok = FALSE;
    for (bool first = true;; first = false) {
        if (!first) guard(n);   /* (ns_open_guarded took it the first time) */
        uint32_t seq = __atomic_load_n(&n->pg->seq, __ATOMIC_ACQUIRE);
        int live = 0; bool listening = false;
        for (int i = 0, e = slot_end(n); i < e; i++) {
            ns_slot *sl = ns_slot_at(n, i, false);
            if (sl && sl->state != S_FREE && slot_alive(n, i)) {
                live++;
                if (sl->state == S_LISTENING) { listening = true; break; }
            }
        }
        if (first && use_default) timeout = n->pg->timeout ? n->pg->timeout : 50;
        unguard(n);
        if (listening) { ok = TRUE; break; }
        if (!live) { tt_set_last_error(ERROR_FILE_NOT_FOUND); break; }
        uint64_t waited = (tt_monotonic_100ns() - start) / 10000;
        if (timeout != INFINITE && waited >= timeout) { tt_set_last_error(ERROR_SEM_TIMEOUT_); break; }
        uint64_t left = timeout == INFINITE ? 100 : timeout - waited;
        if (left > 100) left = 100;   /* a server that died does not wake anyone: look again */
        struct timespec ts = { (time_t)(left / 1000), (long)(left % 1000) * 1000000 };
        uint32_t *sw = ns_seq_waiters(n);
        __atomic_add_fetch(sw, 1u, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&n->pg->seq, __ATOMIC_SEQ_CST) == seq)
            tt_wait_syscall(SYS_futex, &n->pg->seq, FUTEX_WAIT, seq, &ts, NULL, 0);
        __atomic_sub_fetch(sw, 1u, __ATOMIC_RELEASE);
    }
    ns_release(n);
    if (pipe_dbg_budget(ok ? 0 : tt_get_last_error())) {
        DWORD se_err = tt_get_last_error();
        int se = errno;
        if (ok) TT_TRACE("WaitNamedPipeW('%s' to=%u) -> TRUE\n", name, (unsigned)timeout);
        else TT_TRACE("WaitNamedPipeW('%s' to=%u) -> FALSE err=%u\n", name, (unsigned)timeout, (unsigned)se_err);
        errno = se;
        tt_set_last_error(se_err);
    }
    return ok;
}
static WINAPI BOOL tt_WaitNamedPipeW(const WCHAR *wname, DWORD timeout) { return wait_named_pipe_impl(wname, timeout, timeout == 0); }
static WINAPI BOOL tt_WaitNamedPipeA(const char *name, DWORD timeout)
{
    tt::A16 w(name);
    if (name && !w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return tt_WaitNamedPipeW(w, timeout);
}

/* ================================================================== I/O (file.cpp's ReadFile/WriteFile) */

typedef struct { DWORD nLength; void *lpSecurityDescriptor; BOOL bInheritHandle; } SECURITY_ATTRIBUTES_;
/* ReadFile/WriteFile on a pipe end. An overlapped handle pends through iocp.cpp; a synchronous one
 * waits (PIPE_NOWAIT: ERROR_NO_DATA at once). A failure before the transfer leaves the OVERLAPPED
 * pending and signals nothing, as Windows does. */
static BOOL pipe_io_on(HANDLE h, tt_object *o, int fd, void *buf, DWORD n, DWORD *done, OVERLAPPED_ *ov, bool write);
BOOL tt_pipe_io(HANDLE h, tt_object *o, void *buf, DWORD n, DWORD *done, void *ovp, bool write, DWORD hacc)
{
    tt_pipe *p = o->u.file.pipe;
    OVERLAPPED_ *ov = (OVERLAPPED_ *)ovp;
    if (done && !tt_poke(done, (DWORD)0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    auto fail_trace = [&]() -> BOOL {
        if (__builtin_expect(tt_debug >= 2, 0)) {
            DWORD se_err = tt_get_last_error();
            int se = errno;
            if (se_err != ERROR_IO_PENDING && se_err != ERROR_MORE_DATA && pipe_dbg_budget(se_err))
                TT_TRACE("pipe_io(%p '%s' %s n=%u ov=%p) failed err=%u\n", h, p ? p->name.c_str() : "?", write ? "W" : "R", (unsigned)n, ovp, (unsigned)se_err);
            errno = se;
            tt_set_last_error(se_err);
        }
        return FALSE;
    };
    if (p->dir) { tt_set_last_error(ERROR_INVALID_PARAMETER); return fail_trace(); }
    if ((o->u.file.access && !(o->u.file.access & (write ? 6u : 1u))) ||
        (hacc && !(hacc & (write ? 6u : 1u)))) { tt_set_last_error(ERROR_ACCESS_DENIED); return fail_trace(); }
    if (ov) {
        tt_overlapped_start(ov);
        if (!tt_poke<true>(&ov->Internal, (ULONG_PTR)ST_PENDING)) { tt_set_last_error(ERROR_NOACCESS); return fail_trace(); }
    }
    PipeFdPin pin;
    NTSTATUS st = end_fd_pin(o, p, pin);
    if (st) {
        if (ov) {
            (void)tt_poke(&ov->InternalHigh, (ULONG_PTR)0);
            if (tt_poke<true>(&ov->Internal, (ULONG_PTR)(DWORD)st))
                tt_ov_wake_if_needed(ov);
        }
        tt_set_last_nt_error(st);
        return fail_trace();
    }
    BOOL r = pipe_io_on(h, o, pin.fd, buf, n, done, ov, write);
    return r ? TRUE : fail_trace();
}
/* ReadFileEx/WriteFileEx on a pipe end: participates in pipe_conn dq.reads/dq.writes with APC completion,
 * without touching ov->hEvent (opaque user field in *Ex calls). */
BOOL tt_pipe_io_ex(HANDLE h, tt_object *o, void *buf, DWORD n, void *ovp, void (WINAPI *cb)(DWORD, DWORD, void *), bool write, DWORD hacc)
{
    tt_pipe *p = o->u.file.pipe;
    OVERLAPPED_ *ov = (OVERLAPPED_ *)ovp;
    DWORD saved_last = tt_get_last_error();
    if (p->dir) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((o->u.file.access && !(o->u.file.access & (write ? 6u : 1u))) ||
        (hacc && !(hacc & (write ? 6u : 1u)))) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    PipeFdPin pin;
    NTSTATUS st = end_fd_pin(o, p, pin);
    if (st) { tt_set_last_nt_error(st); return FALSE; }
    DWORD sync_woff = 0;
    int cr = conn_try_io(o, p, pin.fd, buf, n, nullptr, ov, write, false, &sync_woff, h, cb);
    if (cr == 1) { tt_set_last_error(saved_last); return TRUE; }
    if (cr == 0) {
        if (tt_get_last_error() == ERROR_IO_PENDING) { tt_set_last_error(saved_last); return TRUE; }
        return FALSE;
    }
    if (o->u.file.overlapped && !p->nowait) {
        bool leftover = false;
        if (!write) { tt::SysvScopedLock l(p->rl); leftover = p->left_size() != 0 && (n == 0 || n <= p->left_size()); }
        if (!leftover || tt_async_behind(o, false)) {   /* (the rest of a message is for the oldest read) */
            int u = tt_async_io(h, o, ov, buf, n, write, nullptr, cb);
            if (u == 0) return FALSE;
            tt_set_last_error(saved_last);
            return TRUE;
        }
    }
    DWORD got = 0;
    bool sio = !o->u.file.overlapped;
    PipePeerSyncGuard psync(o, write);
    st = write ? pipe_send(p, pin.fd, (const char *)buf + sync_woff, n - sync_woff, !p->nowait, &got, sio, o)
               : pipe_recv(p, pin.fd, buf, n, !p->nowait, &got, sio, o);
    if (write && sync_woff > 0) got += sync_woff;
    if (st == ST_PENDING) st = write ? 0 : ST_PIPE_EMPTY;
    if (st && st != ST_BUFFER_OVERFLOW) {
        psync.end(false);
        tt_set_last_nt_error(st);
        if (write && st == ST_PIPE_CLOSING) tt_set_last_error(ERROR_NO_DATA_);
        return FALSE;
    }
    pipe_complete_apc(ov, st, got, cb, tt_current(), write);
    tt_pipe_transfer_done(o);
    if (write) psync.end(!st && got > 0);
    tt_set_last_error(saved_last);
    return TRUE;
}
/* the transfer on an end whose state was checked (fd: its socket) */
static BOOL pipe_io_on(HANDLE h, tt_object *o, int fd, void *buf, DWORD n, DWORD *done, OVERLAPPED_ *ov, bool write)
{
    tt_pipe *p = o->u.file.pipe;
    DWORD sync_woff = 0;
    int cr = conn_try_io(o, p, fd, buf, n, done, ov, write, false, &sync_woff, h);
    if (cr >= 0) return cr != 0;
    NTSTATUS st;
    DWORD got = 0;
    if (ov && o->u.file.overlapped && !p->nowait) {
        bool leftover = false;
        if (!write) { tt::SysvScopedLock l(p->rl); leftover = p->left_size() != 0 && (n == 0 || n <= p->left_size()); }
        if (!leftover || tt_async_behind(o, false)) {   /* (the rest of a message is for the oldest read) */
            if (leftover) tt_test_io_pause(14);
            if (!write && buf && n) tt_vm_cow_materialize(buf, n);
            void *hv = nullptr;
            bool track_rioc = (p->remote_iocp_fd >= 0 && tt_peek_ptr(&ov->hEvent, &hv) && !((uintptr_t)hv & 1u));
            if (track_rioc) pipe_rioc_send(p->remote_iocp_fd, 1u, (uint64_t)(uintptr_t)ov, 0, 0);
            int r = tt_async_io(h, o, ov, buf, n, write, done, nullptr);
            if (track_rioc) {
                DWORD le = r == 1 ? 0 : tt_get_last_error();
                if ((r == 0 && le != ERROR_IO_PENDING) ||
                    (r == 1 && (__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & 1u))) {
                    pipe_rioc_send(p->remote_iocp_fd, 3u, (uint64_t)(uintptr_t)ov, 0, 0);
                    if (r != 1) tt_set_last_error(le);
                }
            }
            return r == 1;
        }
    }
    bool sio = !o->u.file.overlapped;   /* CancelSynchronousIo reaches a synchronous handle's wait */
    PipePeerSyncGuard psync(o, write);
    st = write ? pipe_send(p, fd, (const char *)buf + sync_woff, n - sync_woff, !p->nowait, &got, sio, o)
               : pipe_recv(p, fd, buf, n, !p->nowait, &got, sio, o);
    if (write && sync_woff > 0) got += sync_woff;
    if (st == ST_PENDING) st = write ? 0 : ST_PIPE_EMPTY;   /* PIPE_NOWAIT: nothing to read is ERROR_NO_DATA */
    if (st && st != ST_BUFFER_OVERFLOW) {
        psync.end(false);
        if (ov) {
            (void)tt_poke(&ov->InternalHigh, (ULONG_PTR)0);
            if (tt_poke<true>(&ov->Internal, (ULONG_PTR)(DWORD)st))
                tt_ov_wake_if_needed(ov);
        }
        tt_set_last_nt_error(st);
        if (write && st == ST_PIPE_CLOSING) tt_set_last_error(ERROR_NO_DATA_);
        return FALSE;
    }
    bool skip_done = ov_skip_pipe_done(ov);
    if (ov) tt_overlapped_complete(o, ov, (DWORD)st, got, !st);
    if (!skip_done) tt_pipe_transfer_done(o);
    if (write) psync.end(!st && got > 0);
    if (done) {
        DWORD val = ov && st ? 0 : got;
        if (!tt_poke_copy(done, &val, sizeof val)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    /* as iocp.cpp's tt_async_io: a partial message on an overlapped handle bound to a port is ERROR_IO_PENDING */
    if (st) { tt_set_last_error(ov && o->u.file.overlapped && __atomic_load_n(&o->port, __ATOMIC_ACQUIRE) ? ERROR_IO_PENDING : ERROR_MORE_DATA); return FALSE; }
    return TRUE;
}

/* FlushFileBuffers on a pipe end: until the other end has read everything written (what it has not
 * read stays charged to this socket), or has gone */
BOOL tt_pipe_flush(tt_object *o)
{
    tt_pipe *p = o->u.file.pipe;
    if (p->dir) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (p->server) {
        uint32_t sst = slot_state(p);
        if (sst == S_LISTENING || sst == S_DISCONNECTED) return TRUE;
    }
    PipeFdPin pin;
    SidecarWatch side;
    bool marked_busy = false;
    auto undo = [&]() {
        if (side.fd >= 0) { int sf = side.fd; side.fd = -1; side_drop(sf, 0); }
        if (marked_busy) { marked_busy = false; tt_pipe_transfer_done(o); }
        pin.release();
    };
    std::optional<PipeHold<decltype(undo)>> hold(std::in_place, undo);
    struct FlushExit {
        std::optional<PipeHold<decltype(undo)>> *h;
        SidecarWatch *sw;
        tt_object *obj;
        bool *on;
        PipeFdPin *pn;
        ~FlushExit() {
            tt::NoSuspend ns;
            h->reset();
            if (sw->fd >= 0) { int sf = sw->fd; sw->fd = -1; side_drop(sf, 0); }
            if (*on && obj) { *on = false; tt_pipe_transfer_done(obj); }
            pn->release();
        }
    } flush_exit = { &hold, &side, o, &marked_busy, &pin };
    NTSTATUS st = end_fd_pin(o, p, pin);
    if (st) {
        if (p->server && (st == ST_PIPE_LISTENING || st == ST_PIPE_DISCONNECTED)) return TRUE;
        tt_set_last_nt_error(st);
        return FALSE;
    }
    int fd = pin.fd;
    auto peer_read_all = [&]() -> bool {
        ns_slot *sl = slot_of(p);
        if (!sl) return false;
        uint64_t wr = __atomic_load_n(p->server ? &sl->s_wr : &sl->c_wr, __ATOMIC_ACQUIRE);
        uint64_t rd = __atomic_load_n(p->server ? &sl->c_rd : &sl->s_rd, __ATOMIC_ACQUIRE);
        uint64_t vd = p->message ? 0 : ds_void_after(p, sl, p->server ? 0 : 1, rd);
        return rd + vd >= wr;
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
        uint32_t conn_broken = 0;
        const bool queued = conn_has_pending_writes(o, p, &conn_broken);
        ns_slot *const sl = slot_of(p);
        const uint32_t bits = sl ? __atomic_load_n(&sl->c_sqos, __ATOMIC_SEQ_CST) : 0;
        const bool void_only = !queued && (bits & (end_bit(TOOK_BACK, p->server) | end_bit(STREAM_VOID, p->server))) && peer_read_all();   /* (the other end finds that out when it reads) */
        if (void_only && q > 0) q = 0;
        /* The rest of a message that the other end has read a part of is in that process, no longer in the socket: it says so (bugs: the
         * flush came back, and the DisconnectNamedPipe after it threw the rest away; then the counters were asked, which a pseudo console
         * and _getch, plain reads of the socket, do not count: it never came back). */
        bool rest = false;
        if (q <= 0 && !queued && !void_only && (bits & end_bit(HOLDS_REST, !p->server))) rest = !other_closed(p, fd);
        if (q <= 0 && !queued && !rest) {
            if (had_unread && conn_broken) {
                tt_set_last_error(conn_broken == 2u ? ERROR_PIPE_NOT_CONNECTED_ : ERROR_BROKEN_PIPE_);
                return FALSE;
            }
            if (had_unread && !peer_read_all()) {
                if (other_closed(p, fd)) {
                    tt_set_last_error((__atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) ||
                                       __atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE) != fd ||
                                       client_dropped(p))
                                      ? ERROR_PIPE_NOT_CONNECTED_ : ERROR_BROKEN_PIPE_);
                    return FALSE;
                }
            }
            return TRUE;
        }
        if (!marked_busy) { tt::NoSuspend ns; tt_pipe_transfer_pends(o); marked_busy = true; }
        had_unread = true;
        /* The reader of the last byte tells us (wake_flush; bug: only looks here, up to 16 ms apart). Watch, flag, then another look: a
         * read that did not see the flag is in that look. */
        if (sl) {
            const uint32_t flag = end_bit(FLUSH_OF, p->server);
            const bool watched = side.fd >= 0 || !side.open(p);
            if (!(__atomic_fetch_or(&sl->c_sqos, flag, __ATOMIC_SEQ_CST) & flag) || !watched) continue;
        }
        /* Nobody tells of a write that leaves this process' queue, nor of the last CloseHandle of an end that another process has too, nor of
         * the plain reads of a process that was given the other end: looks as before. Else they are for a program of an older Titania at the other end, and become rare. */
        const bool told = side.fd >= 0 && !queued && !(bits & 3 * SHARED_END) && !__atomic_load_n(&p->shared, __ATOMIC_ACQUIRE);
        struct pollfd pfs[3] = { { fd, POLLRDHUP, 0 }, { side.fd, POLLIN, 0 }, { side.fd >= 0 ? side_ino : -1, POLLIN, 0 } }, &pf = pfs[0];
        int pr = pipe_sio_poll_n(sio, !o->u.file.overlapped && p->alertable, pfs, 3, told ? 16 * wait_ms : std::min(wait_ms, 16));
        if (pr < 0) {
            if (errno == ECANCELED) { tt_set_last_error(995 /* ERROR_OPERATION_ABORTED */); return FALSE; }
            if (errno == EINTR) continue;
        }
        if (pr > 0 && (pfs[1].revents || pfs[2].revents)) side.woke(pfs[2].revents);
        if (pr > 0 && (pf.revents & (POLLHUP | POLLRDHUP | POLLERR | POLLNVAL))) {
            bool local_gone = __atomic_load_n(&p->closed, __ATOMIC_ACQUIRE) ||
                              __atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE) != fd ||
                              client_dropped(p);
            uint32_t cb = 0;
            bool has_pw = conn_has_pending_writes(o, p, &cb);
            if (!local_gone && !has_pw && !cb && peer_read_all()) return TRUE;
            tt_set_last_error((local_gone || cb == 2u) ? ERROR_PIPE_NOT_CONNECTED_ : ERROR_BROKEN_PIPE_);
            return FALSE;
        }
        if (wait_ms < 64) wait_ms *= 2;
    }
}

/* ================================================================== state and queries */

/* PIPE_NOWAIT on an anonymous pipe is kind 3 of the object's u.file.waits (file.cpp sync_waits): a transfer in the usual mode asks
 * nothing more for it. shortcut: another process gets the mode when it gets the handle, not a later change, until one needs that. */
static bool anon_nowait(tt_object *o) { return (__atomic_load_n(&o->u.file.waits, __ATOMIC_RELAXED) & 3) == 3; }
static void anon_set_nowait(tt_object *o, bool on)
{
    if (on) __atomic_or_fetch(&o->u.file.waits, (uint8_t)3, __ATOMIC_RELAXED);
    else __atomic_and_fetch(&o->u.file.waits, (uint8_t)~2u, __ATOMIC_RELAXED);   /* (a pipe is 0, 1 or 3) */
}
int tt_pipe_anon_mode(tt_object *o) { return anon_pipe(o) ? anon_nowait(o) : -1; }   /* -1: no anonymous pipe */
/* a client that was opened without FILE_WRITE_ATTRIBUTES sets no mode (26100, run 25 HM 4) */
static bool may_set_mode(tt_object *o, tt_pipe *p) { return !p || p->server || !o->u.file.access || (o->u.file.access & 0x100u); }
static WINAPI BOOL tt_SetNamedPipeHandleState(HANDLE h, DWORD *mode, DWORD *max_coll, DWORD *timeout)
{
    DWORD mv = 0, dummy = 0;
    if (mode && !tt_peek_copy(&mv, mode, sizeof mv)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if ((max_coll && !tt_peek_copy(&dummy, max_coll, sizeof dummy)) ||
        (timeout && !tt_peek_copy(&dummy, timeout, sizeof dummy))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    /* Windows validates the mode before it looks at the handle, and with nothing to set it does no call at all */
    if (mode && (mv & ~3u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!mode && !max_coll && !timeout) return TRUE;
    tt::Ref ref = tt::handle(h, TT_OBJ_FILE);
    if (!ref) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_pipe *p = ref->u.file.pipe;
    if (p && p->dir) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (max_coll || timeout) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* client ends of remote pipes only */
    if (!may_set_mode(ref.get(), p)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (mode) {
        /* anonymous pipes accept the call; a file or another device fails it as a query for pipe information (bug:
         * TRUE for a disk file, so libuv took a file for a pipe: pipe_connect_to_file) */
        if (!p) { if (!anon_pipe(ref.get()) || (mv & 2)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; } anon_set_nowait(ref.get(), mv & 1); return TRUE; }
        if ((mv & 2) && !p->message) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* message reads need a message pipe */
        p->read_mode = mv & 2;
        p->nowait = mv & 1;
    }
    return TRUE;
}
struct alignas(64) AnonSzShard {
    tt::CountingBloom<256> bloom;
    pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
    std::unordered_map<tt_object *, DWORD> map;
};
static constexpr size_t ANON_SZ_SHARDS = 16;
static AnonSzShard g_anon_sz_shards[ANON_SZ_SHARDS];
static inline __attribute__((always_inline)) uint64_t anon_sz_hash(const tt_object *o)
{
    return tt::CountingBloom<256>::hash_key((uintptr_t)o);
}
static inline __attribute__((always_inline)) size_t anon_sz_shard_idx(uint64_t h)
{
    return (size_t)((h >> 24) & (ANON_SZ_SHARDS - 1));
}
static inline bool anon_sz_skip(const tt_object *o)
{
    /* Anonymous pipes never set pipe, sock, is_dir, or waits==2 (regular file). */
    return !o || o->u.file.pipe || o->u.file.sock || o->u.file.is_dir ||
           (__atomic_load_n(&o->u.file.waits, __ATOMIC_RELAXED) & 3u) == 2u;
}
void tt_pipe_set_anon_size(tt_object *o, DWORD sz)
{
    if (!o) return;
    uint64_t h = anon_sz_hash(o);
    AnonSzShard &sh = g_anon_sz_shards[anon_sz_shard_idx(h)];
    tt::SysvScopedWrLock lk(sh.lock);
    auto it = sh.map.find(o);
    if (it != sh.map.end()) {
        it->second = sz;
        return;
    }
    if (!tt::try_hash_insert_probe(sh.map)) return;
    if (sh.map.emplace(o, sz).second)
        sh.bloom.add_hash_locked(h);
}
void tt_pipe_anon_object_destroyed(tt_object *o)
{
    if (anon_sz_skip(o)) return;
    uint64_t h = anon_sz_hash(o);
    AnonSzShard &sh = g_anon_sz_shards[anon_sz_shard_idx(h)];
    if (!sh.bloom.may_match_hash(h)) return;
    tt::SysvScopedWrLock lk(sh.lock);
    if (sh.map.erase(o))
        sh.bloom.remove_hash_locked(h);
}
static DWORD anon_pipe_size(tt_object *o)
{
    if (anon_sz_skip(o)) return 4096;
    uint64_t h = anon_sz_hash(o);
    AnonSzShard &sh = g_anon_sz_shards[anon_sz_shard_idx(h)];
    if (!sh.bloom.may_match_hash(h)) return 4096;
    tt::SysvScopedRdLock lk(sh.lock);
    auto it = sh.map.find(o);
    return it != sh.map.end() ? it->second : 4096;
}
/* a transfer on an anonymous pipe in PIPE_NOWAIT mode (bug: it waited, for ever in a program with one thread). Nothing there: EAGAIN.
 * A write that does not fit in the pipe's size is not written at all and succeeds with 0 bytes, as for named pipes (pipe_send).
 * shortcut: a read that waits at the other end does not make more room, and a pipe above Linux' 64 KiB takes what fits. */
extern ssize_t tt_pipe_try_io(int fd, void *buf, size_t n, bool write);   /* iocp.cpp */
int64_t tt_pipe_anon_io(tt_object *o, void *buf, DWORD n, bool write)
{
    const int fd = o->u.file.fd;
    if (write) {
        int used = 0;
        if (ioctl(fd, FIONREAD, &used) < 0) used = 0;
        if ((uint64_t)used + n > std::max<DWORD>(anon_pipe_size(o), 4096)) {   /* (less than a page is a page) */
            struct pollfd pf = { fd, 0, 0 };
            if (poll(&pf, 1, 0) == 1 && (pf.revents & POLLERR)) { errno = EPIPE; return -1; }   /* nobody can read it */
            return 0;
        }
    }
    const ssize_t r = tt_pipe_try_io(fd, buf, n, write);
    return r < 0 && write && errno == EAGAIN ? 0 : r;
}
/* what another process that gets the handle has to know (spawn.cpp): bit 0 PIPE_NOWAIT, the size in the upper half (0: 4096) */
uint64_t tt_pipe_anon_export(tt_object *o)
{
    const DWORD sz = anon_pipe_size(o);
    return (uint64_t)(sz == 4096 ? 0 : sz) << 32 | anon_nowait(o);
}
void tt_pipe_anon_import(tt_object *o, uint64_t state)
{
    if (state & 1) anon_set_nowait(o, true);
    if (state >> 32) tt_pipe_set_anon_size(o, (DWORD)(state >> 32));
}
static WINAPI BOOL tt_GetNamedPipeInfo(HANDLE h, DWORD *flags, DWORD *out_size, DWORD *in_size, DWORD *max_inst)
{
    if ((flags && !tt_mem_writable(flags, sizeof *flags)) ||
        (out_size && !tt_mem_writable(out_size, sizeof *out_size)) ||
        (in_size && !tt_mem_writable(in_size, sizeof *in_size)) ||
        (max_inst && !tt_mem_writable(max_inst, sizeof *max_inst))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    DWORD f_v = 0, o_v = 0, i_v = 0, m_v = 0;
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
        f_v = ((p && p->server) || anon_read ? 1 /* PIPE_SERVER_END */ : 0) | (p && p->message ? 4 /* PIPE_TYPE_MESSAGE */ : 0) | (p && p->n ? p->n->pg->pipe_mode & 8 /* PIPE_REJECT_REMOTE_CLIENTS */ : 0);
        o_v = s ? s->out_size : def_sz;
        i_v = s ? s->in_size : def_sz;
        m_v = p && p->n ? std::min<DWORD>(p->n->pg->max_inst, 255) : 1;
    }
    if ((flags && !tt_probe_poke_copy(flags, &f_v, sizeof f_v)) ||
        (out_size && !tt_probe_poke_copy(out_size, &o_v, sizeof o_v)) ||
        (in_size && !tt_probe_poke_copy(in_size, &i_v, sizeof i_v)) ||
        (max_inst && !tt_probe_poke_copy(max_inst, &m_v, sizeof m_v))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}
int tt_pipe_client_imp_level(tt_object *o, void **tok_out);
struct PipeStateQuery {
    DWORD st_v = 0;
    DWORD live = 0;
    DWORD user_err = 0;
    bool ok = false;
};
static PipeStateQuery handle_state_query(HANDLE h, bool want_state, bool want_cur, bool has_remote, bool want_user, std::string *user)
{
    PipeStateQuery res = {};
    tt::Ref ref = tt::handle(h, TT_OBJ_FILE);
    if (!ref) { tt_set_last_error(ERROR_INVALID_HANDLE); return res; }
    tt_pipe *p = ref->u.file.pipe;
    if (p && p->dir) { tt_set_last_error(ERROR_INVALID_PARAMETER); return res; }
    if (!p && !anon_pipe(ref.get())) { tt_set_last_error(ERROR_INVALID_PARAMETER); return res; }
    if (want_state) res.st_v = p ? (p->read_mode | (p->nowait ? 1 : 0)) : anon_nowait(ref.get());
    if (want_cur) {
        DWORD live = 1;
        if (p && p->n) { guard(p->n); live = (DWORD)live_count(p->n); unguard(p->n); }
        res.live = live;
    }
    if (!has_remote && want_user) {
        /* Win11 queries state/cur before FSCTL_PIPE_IMPERSONATE: client -> ERROR_INVALID_FUNCTION (1),
         * server without client read/static SQOS -> ERROR_CANNOT_IMPERSONATE (1368). */
        if (!(p && p->server)) res.user_err = ERROR_INVALID_FUNCTION_;
        else if (tt_pipe_client_imp_level(ref.get(), nullptr) < 0) res.user_err = 1368 /* ERROR_CANNOT_IMPERSONATE */;
        else *user = tt_user_name();   /* the client is this user */
    }
    res.ok = true;
    return res;
}
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
static void pipe_raise_write_av(void *addr)
{
    ULONG_PTR info[2] = { 1 /* write */, (ULONG_PTR)addr };
    tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
}
static WINAPI BOOL tt_GetNamedPipeHandleStateW(HANDLE h, DWORD *state, DWORD *cur, DWORD *max_coll, DWORD *timeout, WCHAR *user, DWORD user_len)
{
    if (!state && !cur && !max_coll && !timeout && !user) return TRUE;   /* Win11: all-NULL outputs perform no query */
    void *fault_addr = nullptr;
    BOOL ret = FALSE;
    {
        std::string u;
        PipeStateQuery q = handle_state_query(h, state != nullptr, cur != nullptr, max_coll || timeout, user != nullptr, &u);
        if (!q.ok) return FALSE;
        if (state && !tt_probe_poke_copy(state, &q.st_v, sizeof q.st_v)) { fault_addr = state; goto out; }
        if (cur && !tt_probe_poke_copy(cur, &q.live, sizeof q.live)) { fault_addr = cur; goto out; }
        /* the collection count and timeout exist only for the client end of a remote pipe */
        if (max_coll || timeout) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (user) {
            if (q.user_err) { tt_set_last_error(q.user_err); return FALSE; }
            tt::U16 w(u.c_str());
            if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            size_t l = tt_wcslen(w);
            if (l >= user_len) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
            if (!tt_probe_poke_copy(user, w.c_str(), (l + 1) * 2)) { fault_addr = user; goto out; }
        }
        ret = TRUE;
    out:;
    }   /* all C++ RAII (tt::Ref already gone; u/w destroyed here) before raising Win11 AV */
    if (fault_addr) { pipe_raise_write_av(fault_addr); return FALSE; }
    return ret;
}
static WINAPI BOOL tt_GetNamedPipeHandleStateA(HANDLE h, DWORD *state, DWORD *cur, DWORD *max_coll, DWORD *timeout, char *user, DWORD user_len)
{
    if (!state && !cur && !max_coll && !timeout && !user) return TRUE;   /* Win11: all-NULL outputs perform no query */
    void *fault_addr = nullptr;
    BOOL ret = FALSE;
    {
        std::string u;
        PipeStateQuery q = handle_state_query(h, state != nullptr, cur != nullptr, max_coll || timeout, user != nullptr, &u);
        if (!q.ok) return FALSE;
        if (state && !tt_probe_poke_copy(state, &q.st_v, sizeof q.st_v)) { fault_addr = state; goto out; }
        if (cur && !tt_probe_poke_copy(cur, &q.live, sizeof q.live)) { fault_addr = cur; goto out; }
        /* the collection count and timeout exist only for the client end of a remote pipe */
        if (max_coll || timeout) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (user) {   /* the ANSI code page (bug: the UTF-8 name) */
            if (q.user_err) { tt_set_last_error(q.user_err); return FALSE; }
            tt::UA a(u.c_str());
            if (!a.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            size_t n = strlen(a.c_str());
            if (n >= user_len) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
            if (!tt_probe_poke_copy(user, a.c_str(), n + 1)) { fault_addr = user; goto out; }
        }
        ret = TRUE;
    out:;
    }   /* all C++ RAII (tt::Ref already gone; u/a destroyed here) before raising Win11 AV */
    if (fault_addr) { pipe_raise_write_av(fault_addr); return FALSE; }
    return ret;
}
/* the process ids: the server end knows its client while connected (ERROR_NOT_FOUND otherwise),
 * a dropped client end knows nothing (ERROR_PIPE_NOT_CONNECTED) */
static BOOL pipe_pid(HANDLE h, ULONG *pid, bool want_client)
{
    tt::Ref ref; tt_pipe *p = pipe_of(h, ref);
    /* no buffer: ERROR_INSUFFICIENT_BUFFER (the attribute query's STATUS_BUFFER_TOO_SMALL, Win11) */
    if (!p || !pid) { tt_set_last_error(!p ? not_pipe_error(ref) : ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    ns_slot *s = slot_of(p);
    ULONG val = 0;
    if (p->server) {
        if (!want_client) { val = s ? __atomic_load_n(&s->server_pid, __ATOMIC_ACQUIRE) : (ULONG)tt_self_pid(); }
        else {
            if (!s || __atomic_load_n(&s->state, __ATOMIC_ACQUIRE) != S_CONNECTED) { tt_set_last_error(ERROR_NOT_FOUND_); return FALSE; }
            val = __atomic_load_n(&s->client_pid, __ATOMIC_ACQUIRE);
        }
    } else {
        if (client_dropped(p) || ref->u.file.fd < 0) { tt_set_last_error(ERROR_PIPE_NOT_CONNECTED_); return FALSE; }
        if (want_client) { val = (ULONG)tt_self_pid(); }
        else {
            val = s ? __atomic_load_n(&s->server_pid, __ATOMIC_ACQUIRE) : 0;
            if (!val) {   /* an inherited end without the namespace: the peer of the socket */
                struct ucred cr = {}; socklen_t l = sizeof cr;
                if (!getsockopt(ref->u.file.fd, SOL_SOCKET, SO_PEERCRED, &cr, &l)) val = (ULONG)cr.pid;
            }
        }
    }
    if (!tt_probe_poke_copy(pid, &val, sizeof val)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static BOOL client_server_pid(HANDLE h, ULONG *pid, bool client)
{
    ULONG raw = 0;
    if (!pid) return pipe_pid(h, nullptr, client);
    if (!tt_mem_writable(pid, sizeof *pid)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!pipe_pid(h, &raw, client)) return FALSE;
    ULONG win = tt_win_id(raw);
    if (!tt_probe_poke_copy(pid, &win, sizeof win)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetNamedPipeClientProcessId(HANDLE h, ULONG *pid) { return client_server_pid(h, pid, true); }
static WINAPI BOOL tt_GetNamedPipeServerProcessId(HANDLE h, ULONG *pid) { return client_server_pid(h, pid, false); }
static WINAPI BOOL tt_GetNamedPipeClientSessionId(HANDLE h, ULONG *id)
{
    if (id && !tt_mem_writable(id, sizeof *id)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    ULONG pid;
    if (!pipe_pid(h, &pid, true)) return FALSE;
    if (!id) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ULONG sess = tt_process_session(pid);
    if (!tt_probe_poke_copy(id, &sess, sizeof sess)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
/* no buffer: the server function fails with ERROR_INSUFFICIENT_BUFFER, the client function faults (both as Windows) */
static WINAPI BOOL tt_GetNamedPipeServerSessionId(HANDLE h, ULONG *id)
{
    if (id && !tt_mem_writable(id, sizeof *id)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    ULONG pid;
    if (!pipe_pid(h, &pid, false)) return FALSE;
    if (!id) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    ULONG sess = tt_process_session(pid);
    if (!tt_probe_poke_copy(id, &sess, sizeof sess)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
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
static WINAPI __attribute__((noinline)) BOOL peek_pipe(tt_object *o, tt_pipe *p, void *buf, DWORD n, DWORD *read, DWORD *avail, DWORD *left, ULONG *messages = nullptr)
{
    if (p->server && slot_state(p) != S_CONNECTED && __atomic_load_n(&o->u.file.fd, __ATOMIC_ACQUIRE) < 0) { tt_set_last_nt_error((NTSTATUS)0xC00000AD /* STATUS_INVALID_PIPE_STATE */); return FALSE; }
    if (p->server && slot_state(p) == S_DISCONNECTED) { tt_set_last_nt_error((NTSTATUS)0xC00000AD /* STATUS_INVALID_PIPE_STATE */); return FALSE; }
    PipeFdPin pin;
    NTSTATUS st = end_fd_pin(o, p, pin);
    if (st) { tt_set_last_nt_error(p->server ? (NTSTATUS)0xC00000AD /* STATUS_INVALID_PIPE_STATE */ : st); return FALSE; }
    int fd = pin.fd;
    DWORD total = 0, msg = 0, got = 0;
    ULONG count = 0;   /* messages */
    bool bad = false, eof = false, full = false;
    {
        tt::SysvScopedLock l(p->rl);
        ns_slot *sl = slot_of(p);
        DWORD peek_cap = n;
        if (!p->message && sl) stream_drain_voids_locked(p, fd, sl, n ? &peek_cap : nullptr);
        int q = unread_bytes(p, fd);
        DWORD lft = (DWORD)p->left_size();
        uint64_t adj_total = (uint64_t)lft + (uint64_t)q;
        if (!p->message && sl) {
            int rd_dir = p->server ? 1 : 0;
            uint64_t rd = __atomic_load_n(p->server ? &sl->s_rd : &sl->c_rd, __ATOMIC_SEQ_CST);
            uint64_t vd = ds_void_after(p, sl, rd_dir, rd);
            adj_total = adj_total > vd ? adj_total - vd : 0;
            adj_total += ds_active_pending(p, sl, rd_dir);
        }
        total = adj_total > UINT32_MAX ? UINT32_MAX : (DWORD)adj_total;
        if (!total) {
            struct pollfd pf = { fd, POLLIN | POLLRDHUP, 0 };
            eof = poll(&pf, 1, 0) == 1 && (pf.revents & (POLLHUP | POLLRDHUP)) && (ioctl(fd, FIONREAD, &q) < 0 || !(total = (DWORD)q));   /* eof_recheck */
        }
        if (p->message) {
            int mem = -1, told = -1;
            if (lft) msg = lft;
            else if (q) {
                uint32_t hdr = 0;
                ssize_t sz;
                do sz = recv(fd, &hdr, sizeof hdr, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT); while (sz < 0 && errno == EINTR);
                if (sz < 0 && errno == ECONNRESET) {
                    do sz = recv(fd, &hdr, sizeof hdr, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT); while (sz < 0 && errno == EINTR);
                }
                if (sz >= (ssize_t)sizeof hdr) {
                    msg = (DWORD)((size_t)sz - sizeof hdr);
                    if (hdr > msg) { msg = hdr; if (buf && n) full = long_recv(p, fd, true, &mem, &told) < 0 && errno == EMFILE; }
                }
            }
            total = msg_avail_bytes(p, q, msg);
            /* each has 4 bytes more in the socket. shortcut: beside a long one (4 bytes and nothing else) those that can be told, 1 at least */
            const int64_t heads = (int64_t)q - (int64_t)(total - lft);
            count = (lft != 0) + (heads >= 4 ? (ULONG)(heads / 4) : q ? 1u : 0u);
            DWORD want = buf ? (n < msg ? n : msg) : 0;
            if (want && lft) {
                if (p->left_get(buf, want)) got = want; else bad = true;
            } else if (mem >= 0) {
                tt_vm_cow_materialize(buf, want);
                if (tt_pread_all(mem, buf, want, 0)) got = want; else bad = true;
                close(mem); if (told >= 0) close(told);
            } else if (want) {
                tt_vm_cow_materialize(buf, want);
                uint32_t dhdr = 0;
                struct iovec iov[2] = { { &dhdr, sizeof dhdr }, { buf, want } };
                struct msghdr mh = {};
                mh.msg_iov = iov;
                mh.msg_iovlen = 2;
                ssize_t r;
                do { r = recvmsg(fd, &mh, MSG_PEEK | MSG_DONTWAIT); } while (r < 0 && errno == EINTR);
                if (r < 0 && errno == ECONNRESET) {
                    do { r = recvmsg(fd, &mh, MSG_PEEK | MSG_DONTWAIT); } while (r < 0 && errno == EINTR);
                }
                got = r > (ssize_t)sizeof dhdr ? (DWORD)((size_t)r - sizeof dhdr) : 0u;
                if (r < 0 && errno == EFAULT) bad = true;
            }
        } else if (buf && n && q) {
            DWORD want = peek_cap && peek_cap < n ? peek_cap : n;
            tt_vm_cow_materialize(buf, want);
            ssize_t r;
            do { r = recv(fd, buf, want, MSG_PEEK | MSG_DONTWAIT); } while (r < 0 && errno == EINTR);
            if (r < 0 && errno == ECONNRESET) {
                do { r = recv(fd, buf, want, MSG_PEEK | MSG_DONTWAIT); } while (r < 0 && errno == EINTR);
            }
            got = r > 0 ? (DWORD)r : 0;
            if (r < 0 && errno == EFAULT) bad = true;
        }
        spill_peek(p, buf, n, got, total, msg, bad, eof, count);
    }
    if (pipe_conn *c = conn_acquire(o, p)) {
        int rd_dir = p->server ? 1 : 0;
        {
            tt::SysvScopedLock cl(c->mu);
            const auto &wqs = c->dir[rd_dir].writes;
            if (!wqs.empty()) {
                eof = false;   /* (what a closed end still had to write) */
                uint64_t pw_sum = c->dir[rd_dir].write_bytes;
                if (p->message) {
                    count += (ULONG)wqs.size();
                    if (total == 0 && msg == 0) {
                        const pipe_pw *w0 = wqs.front();
                        size_t rem0 = w0->len - w0->off;
                        msg = (DWORD)rem0;
                        if (buf && n && rem0) {
                            DWORD k = (DWORD)std::min<size_t>(n, rem0);
                            if (tt_poke_copy(buf, w0->data + w0->off, k)) got = k; else bad = true;
                        }
                    }
                    total += (DWORD)pw_sum;
                } else {
                    if (buf && got < n) {
                        for (const pipe_pw *w : wqs) {
                            size_t rem = w->len - w->off;
                            DWORD k = (DWORD)std::min<size_t>(n - got, rem);
                            if (k) {
                                if (tt_poke_copy((char *)buf + got, w->data + w->off, k)) got += k;
                                else { bad = true; break; }
                            }
                            if (got >= n) break;
                        }
                    }
                    total += (DWORD)pw_sum;
                }
            }
        }
        conn_unref(c);
    } else if (!eof) {
        const DWORD before = total;
        xpw_peek(p, buf, n, got, total, msg, bad, full);
        count += p->message && total > before;
    }
    if (eof) { tt_set_last_nt_error(eof_status(p)); return FALSE; }
    if (full) { tt_set_last_nt_error((NTSTATUS)0xC000009A); return FALSE; }
    if (messages) *messages = count;
    return peek_out(bad, read, got, avail, total, left, msg - got);
}
/* an anonymous pipe or another fd: bytes available, peeked without consuming (tee) */
static WINAPI __attribute__((noinline)) BOOL peek_fd(tt_object *o, void *buf, DWORD n, DWORD *read, DWORD *avail, DWORD *left)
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
            ssize_t c;
            do c = tee(fd, t[1], want, SPLICE_F_NONBLOCK); while (c < 0 && errno == EINTR);
            if (c > 0) {
                tt_vm_cow_materialize(buf, (size_t)c);
                ssize_t k;
                do k = ::read(t[0], buf, (size_t)c); while (k < 0 && errno == EINTR);
                got = k > 0 ? (DWORD)k : 0;
                if (k < 0 && errno == EFAULT) bad = true;
            }
            close(t[0]); close(t[1]);
        }
    }
    return peek_out(bad, read, got, avail, (DWORD)a, left, 0u - got);
}
static WINAPI TT_NOSP BOOL tt_PeekNamedPipe(HANDLE h, void *buf, DWORD n, DWORD *read, DWORD *avail, DWORD *left)
{
    DWORD hacc = 0;
    tt_object *o = tt_handle_get_ms(h, TT_OBJ_FILE, &hacc);
    if (__builtin_expect(!o, 0)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (__builtin_expect((o->u.file.access && !(o->u.file.access & 0x0001u /* FILE_READ_DATA */)) ||
                         (hacc && !(hacc & 0x0001u /* FILE_READ_DATA */)), 0)) {
        pipe_oref_drop(o);
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    BOOL ok = o->u.file.pipe ? peek_pipe(o, o->u.file.pipe, buf, n, read, avail, left)
                             : peek_fd(o, buf, n, read, avail, left);
    pipe_oref_drop(o);
    return ok;
}
/* TransactNamedPipe: write a message and read the answer, on an end in message read mode
 * (ERROR_BAD_PIPE otherwise); unread data in the pipe is ERROR_PIPE_BUSY. An overlapped handle
 * pends on the read. */
typedef BOOL (WINAPI *rw_t)(HANDLE, void *, DWORD, DWORD *, void *);
static WINAPI BOOL tt_TransactNamedPipe(HANDLE h, void *in, DWORD in_len, void *out, DWORD out_len, DWORD *read, void *ov)
{
    tt_retire_obj_drain();
    DWORD hacc = 0;
    tt::RetireObjPin ref;
    tt_pipe *p = nullptr;
    {
        tt::NoStop ns;
        tt::Ref r;
        p = pipe_of(h, r, &hacc);
        ref.adopt_under_nostop(r);
    }
    auto fail_trace = [&]() -> BOOL {
        if (__builtin_expect(tt_debug >= 2, 0)) {
            DWORD se_err = tt_get_last_error();
            int se = errno;
            if (se_err != ERROR_IO_PENDING && se_err != ERROR_MORE_DATA && pipe_dbg_budget(se_err))
                TT_TRACE("TransactNamedPipe(%p '%s' in=%u out=%u ov=%p) failed err=%u\n", h, p ? p->name.c_str() : "?", (unsigned)in_len, (unsigned)out_len, ov, (unsigned)se_err);
            errno = se;
            tt_set_last_error(se_err);
        }
        return FALSE;
    };
    if (!p) { tt_set_last_error(ref && !anon_pipe(ref.get()) ? 1 /* ERROR_INVALID_FUNCTION */ : ERROR_INVALID_HANDLE); return fail_trace(); }
    if (ref->u.file.overlapped && !ov) { tt_set_last_error(ERROR_INVALID_PARAMETER); return fail_trace(); }
    /* FSCTL_PIPE_TRANSCEIVE wants FILE_READ_DATA and FILE_WRITE_DATA, before anything is written (bug: a handle without
     * the read right sent the question, then failed); the I/O manager checks that before the pipe looks at its read mode
     * (bug: ERROR_BAD_PIPE for a write-only end in byte read mode) */
    DWORD eff_acc = hacc ? (hacc & ~0x00800000u) : ref->u.file.access;
    if ((hacc || eff_acc) && (eff_acc & 3u) != 3u) { tt_set_last_error(ERROR_ACCESS_DENIED); return fail_trace(); }
    /* What the pipe refuses (not connected, then byte read mode, then unread data) an overlapped call learns from its
     * completion: Win11 returns FALSE/ERROR_IO_PENDING and completes the OVERLAPPED with the error (event, port packet) */
    OVERLAPPED_ *o = (OVERLAPPED_ *)ov;
    if ((o && !tt_mem_writable(o, sizeof *o)) || (read && !tt_mem_writable(read, sizeof *read))) {
        tt_set_last_error(ERROR_NOACCESS);
        return fail_trace();
    }
    auto refuse = [&](NTSTATUS rst) -> BOOL {
        if (!o || !ref->u.file.overlapped) { tt_set_last_nt_error(rst); return fail_trace(); }
        tt_overlapped_start(o);
        tt_overlapped_complete(ref.get(), o, (DWORD)rst, 0, false);
        tt_set_last_error(ERROR_IO_PENDING);
        return FALSE;
    };
    PipeFdPin pin;
    NTSTATUS st = end_fd_pin(ref.get(), p, pin);
    if (st) {
        if (p->server && (st == ST_PIPE_LISTENING || st == ST_PIPE_DISCONNECTED))
            st = (NTSTATUS)0xC00000AD /* STATUS_INVALID_PIPE_STATE */;
        return refuse(st);
    }
    if (!p->message || !p->read_mode) return refuse((NTSTATUS)0xC00000AD /* STATUS_INVALID_PIPE_STATE */);
    int fd = pin.fd;
    /* the other end has closed: 230, also with data left; a bad buffer comes before data that waits (26100, run 26 IO, run 27 JB) */
    if (other_closed(p, fd)) return refuse((NTSTATUS)0xC00000AD);
    if (out_len && !tt_mem_writable(out, out_len)) return refuse((NTSTATUS)0xC0000005);
    bool busy = false;
    {
        tt::SysvScopedLock l(p->rl);
        int q = unread_bytes(p, fd);
        busy = p->left_size() || q > 0;
    }
    if (!busy && conn_pending_write_bytes(ref.get(), p) > 0) busy = true;
    if (busy) return refuse((NTSTATUS)0xC00000AE /* STATUS_PIPE_BUSY */);   /* completes outside the read lock */
    DWORD w = 0;
    NTSTATUS tst = 0;
    int tcr = conn_try_io(ref.get(), p, fd, in, in_len, &w, nullptr, true, true, nullptr, nullptr, nullptr, &tst);
    if (tcr == 0) return refuse(tst == ST_PIPE_CLOSING ? (NTSTATUS)0xC00000AD : (tst ? tst : ST_PIPE_CLOSING));
    if (tcr < 0) {
        PipePeerSyncGuard psync(ref.get());
        st = pipe_send(p, fd, in, in_len, true, &w, !ref->u.file.overlapped, ref.get());
        psync.end(!st);
        if (st) return refuse(st == ST_PIPE_CLOSING ? (NTSTATUS)0xC00000AD : st);
    }
    /* the read is part of the transaction, pending from the write on (Windows' FSCTL_PIPE_TRANSCEIVE): the answer is
     * ours even when the server has already disconnected again (bug: the read checked the end anew and failed with
     * ERROR_PIPE_NOT_CONNECTED, so crashpad's registration failed) */
    if (o) {
        tt_overlapped_start(o);
        if (!tt_poke<true>(&o->Internal, (ULONG_PTR)ST_PENDING)) { tt_set_last_error(ERROR_NOACCESS); return fail_trace(); }
    }
    DWORD got = 0;
    BOOL r = pipe_io_on(h, ref.get(), fd, out, out_len, &got, o, false);
    if (read && (r || tt_get_last_error() == ERROR_MORE_DATA)) {
        if (!tt_poke_copy(read, &got, sizeof got)) { tt_set_last_error(ERROR_NOACCESS); return fail_trace(); }
    }   /* else it stays as it was (26100, run 26: q1440.sync, q1440.over.TransactNamedPipe) */
    return r ? TRUE : fail_trace();
}
static WINAPI BOOL tt_CallNamedPipeW(const WCHAR *name, void *in, DWORD in_len, void *out, DWORD out_len, DWORD *read, DWORD timeout)
{
    typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static void *cf_slot, *ch_slot;
    auto cf = (cf_t)tt_cached_builtin(&cf_slot, "kernel32", "CreateFileW");
    auto ch = (ch_t)tt_cached_builtin(&ch_slot, "kernel32", "CloseHandle");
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
    tt_retire_obj_drain();
    tt::RetireObjPin h_pin;
    {
        tt::NoStop ns;
        tt::Ref r = tt::handle(h, TT_OBJ_FILE);
        h_pin.adopt_under_nostop(r, h);
    }
    DWORD mode = 0x2;
    BOOL ok = tt_SetNamedPipeHandleState(h, &mode, NULL, NULL) && tt_TransactNamedPipe(h, in, in_len, out, out_len, read, NULL);
    DWORD e = tt_get_last_error();
    if (h_pin) h_pin.reset();
    else ch(h);
    tt_set_last_error(e);
    return ok;
}
static WINAPI BOOL tt_CallNamedPipeA(const char *name, void *in, DWORD in_len, void *out, DWORD out_len, DWORD *read, DWORD timeout)
{
    tt::A16 w(name);
    if (name && !w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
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
int tt_pipe_client_imp_level(tt_object *o, void **tok_out)
{
    if (tok_out) *tok_out = nullptr;
    tt_pipe *p = o && o->type == TT_OBJ_FILE ? o->u.file.pipe : nullptr;
    if (!p || !p->server) return -1;
    ns_slot *sl = slot_of(p);
    if (!sl || __atomic_load_n(&sl->state, __ATOMIC_ACQUIRE) != S_CONNECTED) return -1;
    uint64_t g = __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE);
    uint32_t q = __atomic_load_n(&sl->c_sqos, __ATOMIC_ACQUIRE);
    if (g == 0) return -1;
    if (!(q & SQOS_STATIC) && __atomic_load_n(&p->read_gen, __ATOMIC_ACQUIRE) != g &&
        __atomic_load_n(&sl->s_rd, __ATOMIC_ACQUIRE) == 0) return -1;
    if (tok_out && p->n && p->slot >= 0) {
        bool prefer_sidecar = (q & (3u * SHARED_END)) != 0 ||
            __atomic_load_n(&sl->client_pid, __ATOMIC_ACQUIRE) != (uint32_t)tt_self_pid();
        if (prefer_sidecar) {
            std::vector<uint8_t> blob;
            if (tt_read_regular_file(tok_sidecar_path(p->n, p->slot, g).c_str(), blob, SIZE_MAX))
                *tok_out = tt_sec_pipe_token_from_blob(blob.data(), blob.size(), (int)(q & 3u));
        }
        if (!*tok_out) {
            tt::SysvScopedLock l(p->n->lock);
            auto it = p->n->client_toks.find(p->slot);
            if (it != p->n->client_toks.end() && it->second.first == g && it->second.second) {
                tt_sec_ref_pipe_token(it->second.second);
                *tok_out = it->second.second;
            }
        }
        if (!*tok_out && !prefer_sidecar) {
            std::vector<uint8_t> blob;
            if (tt_read_regular_file(tok_sidecar_path(p->n, p->slot, g).c_str(), blob, SIZE_MAX))
                *tok_out = tt_sec_pipe_token_from_blob(blob.data(), blob.size(), (int)(q & 3u));
        }
    }
    return (int)(q & 3);
}

/* spawn.cpp: the end goes to another process (inherited, duplicated, a child's standard handle): its last handle here
 * leaves the connection to the other holders. Any in-process overlapped reads/writes already armed in pipe_conn
 * must be migrated onto AF_UNIX / tt_async_io so cross-process traffic wakes them (Battle.net / Chrome IPC). */
void tt_pipe_shared(tt_object *o)
{
    tt_pipe *p = o ? o->u.file.pipe : nullptr;
    if (!p) return;
    { tt::SysvScopedLock l(p->rl); __atomic_store_n(&p->shared, true, __ATOMIC_RELEASE); }   /* (a read looks at a message and takes it under rl; nobody sleeps with it) */
    if (ns_slot *sl = slot_of(p)) {   /* (under the guard: a client that opens now sees it, or its connection is found below) */
        guard(p->n);
        if (p->server || sl->gen == p->gen) __atomic_or_fetch(&sl->c_sqos, end_bit(SHARED_END, p->server), __ATOMIC_SEQ_CST);
        unguard(p->n);
        /* PCP-6: if a client token was captured in-process before the handle became shared, publish its sidecar too */
        if (p->n && p->slot >= 0) {
            void *tok = nullptr;
            uint64_t g = __atomic_load_n(&sl->gen, __ATOMIC_ACQUIRE);
            {
                tt::SysvScopedLock l(p->n->lock);
                auto it = p->n->client_toks.find(p->slot);
                if (it != p->n->client_toks.end() && it->second.first == g && it->second.second) {
                    tok = it->second.second;
                    tt_sec_ref_pipe_token(tok);
                }
            }
            if (tok) { write_tok_sidecar(p->n, p->slot, g, tok); tt_sec_release_pipe_token(tok); }
        }
    }
    pipe_conn *c = conn_acquire(o, p, true);
    if (!c) return;
    pipe_pw *pws_head[2] = { nullptr, nullptr }, *pws_tail[2] = { nullptr, nullptr };
    pipe_pr *prs_head[2] = { nullptr, nullptr }, *prs_tail[2] = { nullptr, nullptr };
    tt_object *end_ref[2] = { nullptr, nullptr };
    {
        tt::SysvScopedLock l(c->mu);
        __atomic_store_n(&c->shared, 1u, __ATOMIC_RELEASE);
        for (int d = 0; d < 2; d++) {
            if (c->ends[d]) {
                __atomic_add_fetch(&c->ends[d]->refs, 1, __ATOMIC_ACQ_REL);
                end_ref[d] = c->ends[d];
            }
            while (!c->dir[d].writes.empty()) {
                pipe_pw *w = c->dir[d].writes.front();
                c->dir[d].writes.pop_front();
                w->next_free = nullptr;
                if (pws_tail[d]) pws_tail[d]->next_free = w; else pws_head[d] = w;
                pws_tail[d] = w;
            }
            c->dir[d].write_bytes = 0;
            c->dir[d].waiting_writes = 0;
            while (!c->dir[d].reads.empty()) {
                pipe_pr *r = c->dir[d].reads.front();
                c->dir[d].reads.pop_front();
                r->next_free = nullptr;
                if (prs_tail[d]) prs_tail[d]->next_free = r; else prs_head[d] = r;
                prs_tail[d] = r;
            }
            conn_wake_flush(c->dir[d]);
        }
        if (pws_head[0] || pws_head[1] || prs_head[0] || prs_head[1])
            pipe_conn_completing_add(c);
    }
    bool armed_shared = pws_head[0] || pws_head[1] || prs_head[0] || prs_head[1];
    /* tt_pipe_shared can be invoked on hbroker's host listener thread (no guest TEB):
     * never touch tt_get_last_error/tt_set_last_error unless tt_thread_has_teb(). */
    bool has_teb = tt_thread_has_teb();
    DWORD saved_err = has_teb ? tt_get_last_error() : 0;
    PipeDoneList done;
    /* 1. Flush or defer every pending write onto AF_UNIX first so migrated reads see them in FIFO order. */
    for (int d = 0; d < 2; d++) {
        bool deferred = false;
        for (pipe_pw *pw = pws_head[d], *pw_nx = nullptr; pw; pw = pw_nx) {
            pw_nx = pw->next_free;
            pw->next_free = nullptr;
            tt_object *wo = pw->writer_obj ? pw->writer_obj : end_ref[d];
            tt_pipe *wp = wo && wo->type == TT_OBJ_FILE ? wo->u.file.pipe : nullptr;
            size_t rem = pw->len > pw->off ? pw->len - pw->off : 0;
            if (pw->sync_efd >= 0) {
                if (pw->is_msg && pw->off > 0 && wo && wp) {
                    PipeFdPin pin;
                    NTSTATUS pst = end_fd_pin(wo, wp, pin);
                    size_t pushed = 0;
                    int rc = pst ? EPIPE : (deferred || xpw_write_busy(wp) ? EAGAIN : conn_sock_push(wp, pin.fd, pw->data ? pw->data + pw->off : "", rem, true, &pushed));
                    NTSTATUS mst = 0;
                    if (pst) {
                        mst = pst;
                    } else if (rc == EAGAIN) {
                        deferred = true;
                        xpw_deferred *qd = new (std::nothrow) xpw_deferred();
                        if (qd) {
                            __atomic_add_fetch(&wo->refs, 1, __ATOMIC_ACQ_REL);
                            qd->o = wo; qd->data = pw->data; pw->data = nullptr;
                            qd->len = pw->len; qd->off = pw->off; qd->orig_n = pw->orig_n; qd->is_msg = true;
                            if (!xpw_enqueue_deferred(wo, wp, qd)) { tt_object_release(qd->o); delete qd; mst = ST_PIPE_BROKEN; }
                        } else {
                            mst = (NTSTATUS)0xC000009A;
                        }
                    } else if (rc != 0) {
                        mst = rc == EFAULT ? (NTSTATUS)0xC0000005 : (client_dropped(wp) ? ST_PIPE_DISCONNECTED : ST_PIPE_BROKEN);
                    }
                    pipe_pw_finish_locked(pw, mst, done);
                } else {
                    pw->sync_shared = true;
                    pipe_pw_finish_locked(pw, 0, done);
                }
                continue;
            }
            if (!wo || !wp) {
                if (pw->ov && pw->writer_obj) { done.push_pw(pw, ST_PIPE_BROKEN); continue; }
                if (pw->writer_obj) tt_object_release(pw->writer_obj);
                delete pw;
                continue;
            }
            PipeFdPin pin;
            NTSTATUS pst = end_fd_pin(wo, wp, pin);
            if (pst) {
                if (pw->ov && pw->writer_obj) { done.push_pw(pw, pst); continue; }
                if (pw->writer_obj) tt_object_release(pw->writer_obj);
                delete pw;
                continue;
            }
            bool defer_now = deferred || xpw_write_busy(wp);
            size_t pushed = 0;
            int rc = defer_now ? EAGAIN : conn_sock_push(wp, pin.fd, pw->data ? pw->data + pw->off : "", rem, pw->is_msg, &pushed);
            if (rc == 0) {
                if (pw->ov && pw->writer_obj) { done.push_pw(pw, 0); continue; }
                if (pw->writer_obj) tt_object_release(pw->writer_obj);
                delete pw;
            } else if (rc == EAGAIN) {
                deferred = true;
                if (!defer_now && !pw->is_msg && pushed > 0) pw->off += pushed;
                xpw_deferred *qd = new (std::nothrow) xpw_deferred();
                if (qd) {
                    if (pw->writer_obj) qd->o = pw->writer_obj;   /* transfer pw's ref */
                    else { __atomic_add_fetch(&wo->refs, 1, __ATOMIC_ACQ_REL); qd->o = wo; }
                    qd->ov = pw->ov; qd->issuer = pw->issuer;
                    if (qd->ov && qd->issuer) qd->issuer_track.set(qd->issuer);
                    qd->data = pw->data; pw->data = nullptr;
                    qd->len = pw->len; qd->off = pw->off; qd->orig_n = pw->orig_n;
                    qd->is_msg = pw->is_msg; qd->skip_done = !pw->apc && ov_skip_pipe_done(pw->ov);
                    qd->apc = pw->apc; qd->apc_thread = pw->apc_thread;
                    if (!xpw_enqueue_deferred(wo, wp, qd)) {
                        if (qd->ov && qd->o) {
                            if (tt::try_vec_grow(done.v, done.v.size() + 1u))
                                done.v.push_back({ qd->o, qd->ov, ST_PIPE_BROKEN, 0, qd->apc, qd->apc_thread, true });
                            else
                                flush_pipe_done_one({ qd->o, qd->ov, ST_PIPE_BROKEN, 0, qd->apc, qd->apc_thread, true });
                        } else if (qd->o) tt_object_release(qd->o);
                        delete qd;
                    }
                    delete pw;
                } else {
                    if (pw->ov && pw->writer_obj) { done.push_pw(pw, (NTSTATUS)0xC000009A); continue; }
                    if (pw->writer_obj) tt_object_release(pw->writer_obj);
                    delete pw;
                }
            } else {
                NTSTATUS est = rc == EFAULT ? (NTSTATUS)0xC0000005 : (client_dropped(wp) ? ST_PIPE_DISCONNECTED : ST_PIPE_BROKEN);
                if (pw->ov && pw->writer_obj) { done.push_pw(pw, est); continue; }
                if (pw->writer_obj) tt_object_release(pw->writer_obj);
                delete pw;
            }
        }
    }
    flush_pipe_done(done);
    /* 2. Migrate every armed overlapped read onto tt_async_io (AF_UNIX POLLIN + xpw Dekker guard). */
    for (int d = 0; d < 2; d++) {
        for (pipe_pr *pr = prs_head[d], *pr_nx = nullptr; pr; pr = pr_nx) {
            pr_nx = pr->next_free;
            pr->next_free = nullptr;
            if (pr->apc && (!has_teb || pr->apc_thread != tt_current())) {
                pipe_complete_apc(pr->ov, ST_CANCELLED, 0, pr->apc, pr->apc_thread, false);
                tt_pipe_transfer_done(pr->reader_obj);
                tt_object_release(pr->reader_obj);
                delete pr;
                continue;
            }
            DWORD mig_err = 0;
            int r = tt_async_io(pr->h, pr->reader_obj, pr->ov, pr->buf, pr->n, false, nullptr, pr->apc, /*already_pending=*/true, pr->issuer, &mig_err, pr->issuer_thread);
            if (r == 0) {
                if (mig_err != ERROR_MORE_DATA && mig_err != ERROR_IO_PENDING) {
                    NTSTATUS est = mig_err == ERROR_PIPE_NOT_CONNECTED_ ? ST_PIPE_DISCONNECTED : ST_PIPE_BROKEN;
                    bool skip_done = !pr->apc && ov_skip_pipe_done(pr->ov);
                    if (pr->apc && pr->ov) pipe_complete_apc(pr->ov, est, 0, pr->apc, pr->apc_thread, false);
                    else if (pr->ov) tt_overlapped_complete(pr->reader_obj, pr->ov, (DWORD)est, 0, false);
                    if (!skip_done) tt_pipe_transfer_done(pr->reader_obj);
                }
            }
            tt_object_release(pr->reader_obj);
            delete pr;
        }
    }
    for (int d = 0; d < 2; d++) if (end_ref[d]) tt_object_release(end_ref[d]);
    if (armed_shared) pipe_conn_completing_done(c);
    conn_unref(c);
    if (has_teb) tt_set_last_error(saved_err);
}
bool tt_pipe_is_shared(const tt_object *o)
{
    return o && o->type == TT_OBJ_FILE && o->u.file.pipe && __atomic_load_n(&o->u.file.pipe->shared, __ATOMIC_ACQUIRE);
}
bool tt_pipe_client_disconnected(const tt_object *o)
{
    tt_pipe *p = o && o->type == TT_OBJ_FILE ? o->u.file.pipe : nullptr;
    return p && !p->dir && !p->server && client_dropped(p);
}
bool tt_pipe_get_sd(const tt_object *o, std::vector<BYTE> *out)
{
    tt_pipe *p = o && o->type == TT_OBJ_FILE ? o->u.file.pipe : nullptr;
    if (!p || p->dir || !p->n || !out) return false;
    tt_sd_tail_get(p->n->fd, PIPE_SD_OFF_, out);
    return true;
}
bool tt_pipe_set_sd(tt_object *o, const std::vector<BYTE> &sd)
{
    tt_pipe *p = o && o->type == TT_OBJ_FILE ? o->u.file.pipe : nullptr;
    return !p || p->dir || !p->n || tt_sd_tail_put(p->n->fd, PIPE_SD_OFF_, sd);
}
void tt_pipe_mark_dir_dev(tt_object *o)
{
    if (o && o->type == TT_OBJ_FILE && o->u.file.pipe && o->u.file.pipe->dir)
        o->u.file.pipe->dir_dev = true;
}
bool tt_pipe_is_dir_dev(const tt_object *o)
{
    return o && o->type == TT_OBJ_FILE && o->u.file.pipe && o->u.file.pipe->dir && o->u.file.pipe->dir_dev;
}
/* Bundle {conn_fd, optional fresh inst_fd holding F_OFD_SETLK F_RDLCK on slot, optional remote_iocp_fd}
 * into a DGRAM socketpair so the kernel automatically releases locks/FDs on spawn failure, close, or child crash. */
static int pipe_inh_bundle(int conn_fd, const std::string *ns_path, int slot, int rioc_fd)
{
    int h = -1;
    if (ns_path) {
        h = tt_open_eintr(ns_path->c_str(), O_RDWR | O_CLOEXEC);
        if (h < 0) return -1;
        if (!lk(h, F_OFD_SETLK, F_RDLCK, 1 + slot)) { close(h); return -1; }
    }
    int sv[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sv)) { if (h >= 0) close(h); return -1; }
    int fds[3];
    int nfds = 0;
    fds[nfds++] = conn_fd;
    if (h >= 0) fds[nfds++] = h;
    if (rioc_fd >= 0) fds[nfds++] = rioc_fd;
    char b = 'P';
    struct iovec iov = { &b, 1 };
    const ssize_t r = tt_send_fds(sv[0], &iov, 1, fds, nfds, MSG_NOSIGNAL);
    close(sv[0]);
    if (h >= 0) close(h);
    if (r != 1) { close(sv[1]); return -1; }
    return sv[1];
}
/* Unbundle {conn_fd, optional inst_fd, optional rioc_fd} from sock; closes sock ONLY on success. */
static bool pipe_inh_unbundle(int sock, int *conn_fd, int *inst_fd, int *rioc_fd, bool want_inst, bool want_rioc)
{
    int want = 1 + (want_inst ? 1 : 0) + (want_rioc ? 1 : 0);
    int fds[3] = { -1, -1, -1 };
    char b = 0;
    struct iovec iov = { &b, 1 };
    int got;
    if (tt_recv_fds(sock, &iov, 1, fds, 3, &got, MSG_DONTWAIT) != 1 || got != want) {
        for (int i = 0; i < 3; i++) if (fds[i] >= 0) close(fds[i]);
        return false;
    }
    close(sock);
    int idx = 0;
    *conn_fd = fds[idx++];
    *inst_fd = want_inst ? fds[idx++] : -1;
    *rioc_fd = want_rioc ? fds[idx++] : -1;
    return true;
}
bool tt_pipe_inherit_info(tt_object *o, int *fd, std::string *path, uint32_t *flags)
{
    tt_pipe *p = o->u.file.pipe;
    if (!p || p->dir) return false;
    *flags = 16 | (p->message ? 8 : 0) | (p->server ? 32 : 0) | (p->nowait ? 128 : 0) | (p->alertable ? 256 : 0);
    tt_pipe_shared(o);
    /* Pin p->fd_inflight before capturing/bundling o->u.file.fd so concurrent DisconnectNamedPipe
     * cannot retire and close the connected fd while we pass it over SCM_RIGHTS (H16F-4). */
    PipeFdPin pin;
    {
        tt::NoSuspend ns;
        __atomic_add_fetch(&p->fd_inflight, 1u, __ATOMIC_SEQ_CST);
        pin.p = p;
    }
    int conn_fd = __atomic_load_n(&o->u.file.fd, __ATOMIC_SEQ_CST);
    if (p->server && conn_fd < 0) conn_fd = server_fd(o, p);   /* accept an already-connected client before passing to child (Go TestStdinOverlappedPipe) */
    int rioc_fd = -1;
    bool close_rioc_fd = false;
    if (p->remote_iocp_fd >= 0) {
        rioc_fd = p->remote_iocp_fd;
    } else {
        tt_object *port = nullptr;
        ULONG_PTR pkey = 0;
        if (tt_iocp_load_binding(o, &port, &pkey))
            __atomic_add_fetch(&port->refs, 1, __ATOMIC_ACQ_REL);
        if (port) {
            rioc_fd = pipe_rioc_create_relay(port, pkey);
            close_rioc_fd = (rioc_fd >= 0);
            tt_object_release(port);
        }
    }
    int base_fd = -1;
    bool need_inst = false;
    std::string ns_path;
    if (p->server && conn_fd < 0) {
        *flags |= 4;
        if (p->listen_fd >= 0 && p->n && p->slot >= 0) {
            base_fd = p->listen_fd;
            need_inst = true;
            ns_path = p->n->base + ".ns";
        } else {
            base_fd = p->inst_fd;
        }
    } else {
        base_fd = conn_fd;
        if (p->server && base_fd >= 0 && p->n && p->slot >= 0) {
            need_inst = true;
            ns_path = p->n->base + ".ns";
        }
    }
    if (base_fd >= 0 && (need_inst || rioc_fd >= 0 || (p->server && conn_fd >= 0))) {
        int b = pipe_inh_bundle(base_fd, need_inst ? &ns_path : nullptr, p->slot, rioc_fd);
        if (b >= 0) {
            *fd = b;
            *flags |= 64u | (need_inst ? 512u : (rioc_fd < 0 ? 2048u : 0u)) | (rioc_fd >= 0 ? 1024u : 0u);
        } else if (p->server && conn_fd >= 0) {
            *fd = -1;   /* never return an unpinned server conn_fd after pin releases */
        } else {
            *fd = (p->server && conn_fd < 0) ? p->inst_fd : base_fd;
        }
    } else {
        *fd = base_fd;
    }
    if (close_rioc_fd && rioc_fd >= 0) close(rioc_fd);
    uint64_t rgen = __atomic_load_n(&p->read_gen, __ATOMIC_ACQUIRE);
    *path = (p->n ? p->n->base : std::string()) + "\n" + std::to_string(p->slot) + "\n" + std::to_string(p->gen) + "\n" +
            std::to_string(p->read_mode) + "\n" + p->name + "\n" + std::to_string(p->sock_id) + "\n" + std::to_string(rgen);
    return *fd >= 0;
}
tt_object *tt_pipe_inherited(int fd, const char *packed, uint32_t flags, bool overlapped)
{
    if (fd < 0) return NULL;
    std::string s = packed ? packed : "", f[7];
    for (int i = 0; i < 6; i++) {
        size_t nl = s.find('\n');
        if (nl == std::string::npos) { f[i] = s; s.clear(); break; }
        f[i] = s.substr(0, nl);
        s = s.substr(nl + 1);
    }
    f[6] = s;
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    if (!o) return NULL;   /* (tt_object_import closes fd) */
    constexpr size_t pipe_probe = sizeof(tt_pipe) + ((sizeof(xpw_deferred *) > 512u ? sizeof(xpw_deferred *) : 512u) + 16u * sizeof(void *));
    tt_pipe *p = tt::try_alloc_probe(pipe_probe) ? new (std::nothrow) tt_pipe() : nullptr;
    if (!p) { tt_object_release(o); return NULL; }   /* (tt_object_import closes fd) */
    int conn_fd = fd, bundled_inst_fd = -1, bundled_rioc_fd = -1;
    if (flags & 64) {
        bool want_inst = (flags & 512) != 0 || (!(flags & 1024) && !(flags & 2048));
        bool want_rioc = (flags & 1024) != 0;
        if (!pipe_inh_unbundle(fd, &conn_fd, &bundled_inst_fd, &bundled_rioc_fd, want_inst, want_rioc)) { delete p; tt_object_release(o); return NULL; }
    }
    o->u.file.overlapped = overlapped;
    p->remote_iocp_fd = bundled_rioc_fd;
    p->message = (flags & 8) != 0; p->server = (flags & 32) != 0; p->name = f[4];
    p->nowait = (flags & 128) != 0; p->alertable = (flags & 256) != 0;
    p->shared = true;   /* (the sender holds it too) */
    p->slot = f[1].empty() ? -1 : atoi(f[1].c_str());
    p->gen = strtoull(f[2].c_str(), NULL, 10);
    p->read_mode = (DWORD)atoi(f[3].c_str()) & (p->message ? 2 : 0);
    if (!f[5].empty()) p->sock_id = (uint32_t)strtoul(f[5].c_str(), NULL, 10);
    if (!f[6].empty()) __atomic_store_n(&p->read_gen, strtoull(f[6].c_str(), NULL, 10), __ATOMIC_RELEASE);
    if (!f[0].empty() && p->slot >= 0 && ns_base_valid(f[0])) p->n = ns_open(f[0], false);
    if (p->n && p->slot >= NSLOTS) {
        p->slab = ns_slab_get(p->n, p->slot / NSLOTS, false);
        if (!p->slab) p->slot = -1;
    }
    if (!p->n) p->slot = -1;
    if (ns_slot *isl = slot_of(p)) {
        uint32_t om = isl->open_mode;
        bool can_rd = p->server ? ((om & 1u) != 0) : ((om & 2u) != 0);
        bool can_wr = p->server ? ((om & 2u) != 0) : ((om & 1u) != 0);
        o->u.file.access = 0x00100080u | (can_rd ? 0x00120089u : 0u) | (can_wr ? 0x00120116u : 0u);
    }
    if (flags & 4) {   /* a waiting instance: share the parent's listen_fd/sock_id instead of clobbering slots[slot].sock_id */
        o->u.file.fd = -1;
        if (bundled_inst_fd >= 0) {
            p->listen_fd = conn_fd;
            p->inst_fd = bundled_inst_fd;
            if (!p->sock_id) { if (ns_slot *isl = slot_of(p)) p->sock_id = isl->sock_id; }
        } else {
            p->inst_fd = conn_fd;
            if (p->n) {
                guard(p->n);
                server_bind_listen_locked(p);
                unguard(p->n);
            }
        }
    } else {
        o->u.file.fd = -1;
        if (conn_fd >= 0) pipe_install_conn_fd(o, p, conn_fd);
        if (bundled_inst_fd >= 0) {
            p->inst_fd = bundled_inst_fd;
        } else if (p->server && p->n && p->slot >= 0) {
            p->inst_fd = tt_open_eintr((p->n->base + ".ns").c_str(), O_RDWR | O_CLOEXEC);
            if (p->inst_fd >= 0) lk(p->inst_fd, F_OFD_SETLK, F_RDLCK, 1 + p->slot);
        }
    }
    if (p->inst_fd >= 0 && p->n && p->slot >= 0) {
        tt::SysvScopedLock nl(p->n->lock);
        ns_local_slot_inc(p->n, p->slot);
    }
    o->u.file.pipe = p;
    live_pipe_add(o);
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
    if (cls == 0 && size >= 40) {
        uint8_t tmp[40] = {};
        tt_wr32_le(tmp + 32, p->dir ? 0x10u /* FILE_ATTRIBUTE_DIRECTORY */ : 0x80u /* FILE_ATTRIBUTE_NORMAL */);
        if (!tt_poke_copy(b, tmp, sizeof tmp)) { *ok = FALSE; tt_set_last_error(998 /* ERROR_NOACCESS */); }
    } else if (cls == 1 && size >= 24) {
        uint8_t tmp[24] = {};
        tt_wr64_le(tmp, p->dir ? 0ull : (uint64_t)(s ? s->in_size : 4096));
        tt_wr32_le(tmp + 16, 1u);
        tmp[21] = p->dir ? 1 : 0;
        if (!tt_poke_copy(b, tmp, sizeof tmp)) { *ok = FALSE; tt_set_last_error(998 /* ERROR_NOACCESS */); }
    } else if (cls == 2 && size >= 4) {
        std::string n;
        size_t need = 0;
        if (__builtin_add_overflow(p->name.size(), (size_t)1, &need) || !tt::try_str_reserve(n, need)) {
            *ok = FALSE; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return true;
        }
        n.push_back('\\');
        n.append(p->name);
        WCHAR *w = tt_u2w(n.c_str(), -1);
        if (!w) { *ok = FALSE; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return true; }
        DWORD l = (DWORD)tt_wcslen(w) * 2;
        uint8_t hdr[4];
        tt_wr32_le(hdr, l);
        if (!tt_poke_copy(b, hdr, 4)) { free(w); *ok = FALSE; tt_set_last_error(998 /* ERROR_NOACCESS */); return true; }
        if (size < 4 + l) { *ok = FALSE; tt_set_last_error(ERROR_MORE_DATA); }
        else if (l && !tt_poke_copy(b + 4, w, l)) { *ok = FALSE; tt_set_last_error(998 /* ERROR_NOACCESS */); }
        free(w);
    } else if (cls == 16) { *ok = FALSE; tt_set_last_error(ERROR_NOT_SUPPORTED); }
    else if (cls == 17 && size >= 4) {
        uint8_t hdr[4] = {};
        if (!tt_poke_copy(b, hdr, 4)) { *ok = FALSE; tt_set_last_error(998 /* ERROR_NOACCESS */); }
    } else { *ok = FALSE; tt_set_last_error(ERROR_INVALID_PARAMETER); }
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
        int fd = tt_open_eintr(p.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) continue;
        char nm[sizeof(((ns_page *)0)->name)] = {};
        uint32_t live = 0, max_inst = 0;
        tt_nosuspend_enter();
        if (lk(fd, F_OFD_SETLKW, F_RDLCK, 0)) {   /* do NOT hold ns_lock: avoids lock inversion with guard(n) */
            struct stat st;
            uint32_t magic = 0;   /* read, not mapped: a file of a killed maker may have no pages */
            if (!fstat(fd, &st) && st.st_size >= 0 && (uint64_t)st.st_size >= (uint64_t)sizeof(ns_page) && tt_pread_all(fd, &magic, sizeof magic, 0) && magic == NS_MAGIC) {
                void *m = tt::mmap_unflocked(fd, sizeof(ns_page), PROT_READ);
                if (m != MAP_FAILED) {
                    const ns_page *pg = (const ns_page *)m;
                    if (pg->name[0] != '\0' && strncmp(pg->name, "<unnamed>\\", 10) != 0) {
                        memcpy(nm, pg->name, sizeof nm);
                        nm[sizeof nm - 1] = '\0';
                        max_inst = pg->max_inst;
                        uint32_t total = pg->nslots;
                        uint32_t base_end = total < (uint32_t)NSLOTS ? total : (uint32_t)NSLOTS;
                        for (uint32_t i = 0; i < base_end; i++) {
                            if (pg->slots[i].state == S_FREE) continue;
                            struct flock f = {};
                            f.l_type = F_WRLCK; f.l_whence = SEEK_SET; f.l_start = 1 + (off_t)i; f.l_len = 1;
                            if (!fcntl(fd, F_OFD_GETLK, &f) && f.l_type != F_UNLCK) live++;
                        }
                        for (uint32_t chunk = 1; (uint64_t)chunk * (uint64_t)NSLOTS < (uint64_t)total; chunk++) {
                            std::string sp = p + "." + std::to_string(chunk);
                            int sfd = tt_open_eintr(sp.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
                            if (sfd < 0) continue;
                            struct stat sst{};
                            if (!fstat(sfd, &sst) && sst.st_size >= 0 && (uint64_t)sst.st_size >= (uint64_t)sizeof(ns_slab)) {
                                void *sm = mmap(NULL, sizeof(ns_slab), PROT_READ, MAP_SHARED, sfd, 0);
                                if (sm != MAP_FAILED) {
                                    const ns_slab *sb = (const ns_slab *)sm;
                                    uint64_t base_idx = (uint64_t)chunk * (uint64_t)NSLOTS;
                                    uint64_t rem = (uint64_t)total - base_idx;
                                    uint32_t lim = rem > (uint64_t)NSLOTS ? (uint32_t)NSLOTS : (uint32_t)rem;
                                    for (uint32_t j = 0; j < lim; j++) {
                                        if (sb->slots[j].state == S_FREE) continue;
                                        struct flock f = {};
                                        f.l_type = F_WRLCK; f.l_whence = SEEK_SET;
                                        f.l_start = 1 + (off_t)(base_idx + (uint64_t)j);
                                        f.l_len = 1;
                                        if (!fcntl(fd, F_OFD_GETLK, &f) && f.l_type != F_UNLCK) live++;
                                    }
                                    munmap(sm, sizeof(ns_slab));
                                }
                            }
                            close(sfd);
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
HANDLE tt_pipe_nt_dir(DWORD access, bool overlapped, bool inherit, bool dev_only)
{
    return pipe_open_dir(access, overlapped, inherit, dev_only);
}
/* the pipe name a relative NT name stands for: under the pipe directory, or "" under a server end
 * (its own instance: how unnamed pipes get their client); false: not a pipe root */
bool tt_pipe_nt_root(HANDLE root, const char *rel, std::string *name, bool *is_dir)
{
    tt::Ref ref; tt_pipe *p = pipe_of(root, ref);
    if (!p) return false;
    *is_dir = p->dir;
    if (p->dir) {
        if (p->dir_dev && *rel) return false;
        *name = rel;
        return true;
    }
    if (*rel) return false;
    *name = p->name;
    return true;
}
/* NtCreateNamedPipeFile: an instance of "name" ("" makes an unnamed pipe); share and options give
 * the direction and overlapped mode, the disposition FILE_CREATE is FILE_FLAG_FIRST_PIPE_INSTANCE */
NTSTATUS tt_pipe_nt_create(HANDLE *out, DWORD access, ULONG share, const char *name, ULONG disp, ULONG opts, ULONG type, ULONG rmode,
                           ULONG cmode, ULONG max_inst, ULONG in_quota, ULONG out_quota, const LONGLONG *timeout, bool inherit, bool *existed_out, void *sd);
NTSTATUS tt_pipe_nt_create(HANDLE *out, DWORD access, ULONG share, const char *name, ULONG disp, ULONG opts, ULONG type, ULONG rmode,
                           ULONG cmode, ULONG max_inst, ULONG in_quota, ULONG out_quota, const LONGLONG *timeout, bool inherit, bool *existed_out)
{
    return tt_pipe_nt_create(out, access, share, name, disp, opts, type, rmode, cmode, max_inst, in_quota, out_quota, timeout, inherit, existed_out, nullptr);
}
NTSTATUS tt_pipe_nt_create(HANDLE *out, DWORD access, ULONG share, const char *name, ULONG disp, ULONG opts, ULONG type, ULONG rmode,
                           ULONG cmode, ULONG max_inst, ULONG in_quota, ULONG out_quota, const LONGLONG *timeout, bool inherit, bool *existed_out, void *sd)
{
    if (existed_out) *existed_out = false;
    static uint32_t unnamed;
    std::string n = name;
    if (n.empty()) {   /* an unnamed pipe: a name nobody else can guess */
        char b[96]; uint64_t r = tt_monotonic_100ns();
        snprintf(b, sizeof b, "<unnamed>\\%u.%u.%llx", (unsigned)tt_self_pid(), __atomic_add_fetch(&unnamed, 1, __ATOMIC_RELAXED), (unsigned long long)r);
        n = b;
    }
    /* what the client may do with it says which way it goes: FILE_SHARE_WRITE inbound, FILE_SHARE_READ outbound */
    DWORD open_mode = ((share & 2) ? 1u : 0u) | ((share & 1) ? 2u : 0u);
    if (!open_mode) return ST_INVALID_PARAMETER;
    open_mode |= (access & (0x00040000u /* WRITE_DAC */ | 0x01000000u /* ACCESS_SYSTEM_SECURITY */));
    if (!(opts & 0x30 /* FILE_SYNCHRONOUS_IO_* */)) open_mode |= 0x40000000;   /* FILE_FLAG_OVERLAPPED */
    if (disp == 2 /* FILE_CREATE */) open_mode |= 0x00080000;
    else if (disp != 1 /* FILE_OPEN */ && disp != 3 /* FILE_OPEN_IF */) return ST_INVALID_PARAMETER;
    if (type > 3 || rmode > 1 || cmode > 1) return ST_INVALID_PARAMETER;
    /* bit 1 of the type keeps remote clients out, any number of instances is taken (26100, run 25 HO 1; bug: C000000D for both) */
    DWORD mode = type << 2 | rmode << 1 | cmode;
    DWORD ms = 0;
    if (timeout && *timeout < 0) {
        uint64_t m = (0ull - (uint64_t)*timeout) / 10000ull;
        ms = m >= 0xFFFFFFFFull ? 0xFFFFFFFEu : (DWORD)m;
    }
    std::string full = "\\\\.\\pipe\\" + n;
    tt::U16 w(full.c_str());
    SECURITY_ATTRIBUTES_ sa = { sizeof sa, sd, inherit };
    DWORD saved_err = tt_get_last_error();
    HANDLE h = create_named_pipe_impl(w, open_mode, mode, max_inst, out_quota, in_quota, ms, &sa, disp == 1 /* FILE_OPEN */, access);
    DWORD ce = tt_get_last_error();
    tt_set_last_error(saved_err);
    if (h == INVALID_HANDLE_VALUE) {
        switch (ce) {
        case ERROR_FILE_NOT_FOUND: return (NTSTATUS)0xC0000034;   /* STATUS_OBJECT_NAME_NOT_FOUND */
        case ERROR_ACCESS_DENIED: return (NTSTATUS)0xC0000022;
        case ERROR_PIPE_BUSY_: return (NTSTATUS)0xC00000AB;   /* STATUS_INSTANCE_NOT_AVAILABLE */
        case ERROR_INVALID_PARAMETER: return ST_INVALID_PARAMETER;
        case ERROR_INVALID_NAME_: return (NTSTATUS)0xC0000033;
        default: return tt_sa_status(ce, (NTSTATUS)0xC000009A);   /* INSUFFICIENT_RESOURCES */
        }
    }
    if (existed_out) *existed_out = (ce == ERROR_ALREADY_EXISTS);
    tt::Ref ref;
    if (pipe_of(h, ref)) {
        DWORD eff = tt_file_access(access);
        ref->u.file.access = eff;
        tt_handle_set_access(h, eff | (access & 0x01000000u) | 0x00800000u);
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
static ULONG pipe_nt_state(tt_object *o, tt_pipe *p)
{
    if (p->server) {
        uint32_t st = slot_state(p);
        if (st == S_LISTENING) return 2;
        if (st != S_CONNECTED) return 1;
    } else {
        if (client_dropped(p)) return 1;
        if (p->n && p->slot >= 0 && !slot_used(p->n, p->slot)) return 4;
    }
    DWORD le = tt_get_last_error();
    int pfd = tt_pipe_fd_acquire(o);
    if (pfd < 0) { tt_set_last_error(le); return 3; }
    bool closing = other_closed(p, pfd);
    tt_pipe_fd_release(o);
    return closing ? 4 : 3;
}
void tt_pipe_std_info(tt_object *o, uint64_t *alloc_out, uint64_t *eof_out)
{
    tt_pipe *p = o->u.file.pipe;
    if (!p || p->dir) { *alloc_out = 0; *eof_out = 0; return; }
    ns_slot *s = slot_of(p);
    *alloc_out = s ? ((uint64_t)s->in_size + (uint64_t)s->out_size) : 8192ull;
    int q = 0;
    size_t lft = 0;
    DWORD msg_avail = 0;
    DWORD le = tt_get_last_error();
    int pfd = tt_pipe_fd_acquire(o);
    if (pfd < 0) tt_set_last_error(le);
    {
        tt::SysvScopedLock l(p->rl);
        if (pfd >= 0) q = unread_bytes(p, pfd);
        lft = p->left_size();
        if (p->message) msg_avail = msg_avail_bytes(p, q, (DWORD)lft);
    }
    if (pfd >= 0) tt_pipe_fd_release(o);
    uint64_t pw_av = conn_pending_write_bytes(o, p);
    uint64_t stream_av = (uint64_t)(ULONG)q + (uint64_t)lft;
    if (!p->message && s && (p->server || __atomic_load_n(&s->gen, __ATOMIC_ACQUIRE) == p->gen) &&
        (__atomic_load_n(&s->c_sqos, __ATOMIC_ACQUIRE) & end_bit(SPILL_DATA, !p->server))) {
        uint64_t wr = __atomic_load_n(p->server ? &s->c_wr : &s->s_wr, __ATOMIC_ACQUIRE);
        uint64_t rd = __atomic_load_n(p->server ? &s->s_rd : &s->c_rd, __ATOMIC_ACQUIRE);
        if (wr > rd && wr - rd > stream_av) stream_av = wr - rd;
    }
    *eof_out = (p->message ? (uint64_t)msg_avail : stream_av) + pw_av;
}
/* FSCTL_PIPE_*: synchronous here (an overlapped handle's LISTEN waits too) */
/* ov: the request of an NT call on an overlapped handle (nt_io.h); the codes that may wait then pend (STATUS_PENDING) */
NTSTATUS tt_pipe_fsctl(HANDLE h, ULONG code, void *in, ULONG inl, void *out, ULONG outl, ULONG_PTR *info, void *ov)
{
    DWORD hacc = 0;
    tt::Ref ref; tt_pipe *p = pipe_of(h, ref, &hacc);
    *info = 0;
    const bool anon = !p && code == 0x11400C && ref && anon_pipe(ref.get());   /* a peek: as a byte pipe */
    if (!p && !anon) return (NTSTATUS)0xC0000010;   /* STATUS_INVALID_DEVICE_REQUEST */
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
        case ERROR_NOACCESS: return (NTSTATUS)0xC0000005;
        case ERROR_NOT_ENOUGH_MEMORY: return (NTSTATUS)0xC000009A;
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
        if (p && p->dir) return ST_INVALID_PARAMETER;
        if ((ref->u.file.access && !(ref->u.file.access & 0x0001u /* FILE_READ_DATA */)) ||
            (hacc && !(hacc & 0x0001u /* FILE_READ_DATA */)))
            return (NTSTATUS)0xC0000022;
        if (outl < 16) return (NTSTATUS)0xC0000023;
        DWORD got = 0, avail = 0, left = 0;
        ULONG messages = 0;
        if (!(anon ? peek_fd(ref.get(), (char *)out + 16, outl - 16, &got, &avail, &left)
                   : peek_pipe(ref.get(), p, (char *)out + 16, outl - 16, &got, &avail, &left, &messages))) return fail();
        const bool msgs = p && p->message;
        ULONG *b = (ULONG *)out;
        b[0] = anon ? 3 : pipe_nt_state(ref.get(), p);
        b[1] = avail; b[2] = messages; b[3] = msgs ? got + left : 0;
        *info = 16 + got;
        return (msgs ? left != 0 : outl == 16 && avail) ? ST_BUFFER_OVERFLOW : 0;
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
        if (p->dir_dev) return (NTSTATUS)0xC00000AF;   /* STATUS_ILLEGAL_FUNCTION: \Device\NamedPipe without trailing '\' */
        if (inl < 14) return ST_INVALID_PARAMETER;
        if (!in || !tt_mem_readable(in, inl)) return (NTSTATUS)0xC0000005;
        uint8_t hdr[14];
        if (!tt_peek_copy(hdr, in, sizeof hdr)) return (NTSTATUS)0xC0000005;
        LONGLONG t = 0; ULONG nl = 0;
        memcpy(&t, hdr, 8);
        memcpy(&nl, hdr + 8, 4);
        bool specified = hdr[12] != 0;
        if (nl > inl - 14 || (nl & 1)) return ST_INVALID_PARAMETER;
        tt::guest_array<char16_t, 128> nmbuf(nl / 2);
        if (nl && !nmbuf.p) return (NTSTATUS)0xC0000017 /* STATUS_NO_MEMORY */;
        if (nl && !tt_peek_copy(nmbuf.p, (const uint8_t *)in + 14, nl)) return (NTSTATUS)0xC0000005;
        std::u16string full = u"\\\\.\\pipe\\";
        if (nl) full.append(nmbuf.p, nl / 2);
        DWORD ms = specified ? tt_nt_timeout_val_ms(t) : 0;
        return wait_named_pipe_impl((const WCHAR *)full.c_str(), ms, !specified) ? 0 : fail();
    }
    case 0x110024:   /* FSCTL_PIPE_QUERY_CLIENT_PROCESS */
    case 0x11C028: { /* legacy alias */
        if (p->dir) return ST_INVALID_PARAMETER;
        if (outl < sizeof(ULONG_PTR)) return (NTSTATUS)0xC0000023;
        ULONG pid = 0;
        if (!pipe_pid(h, &pid, true)) return fail();
        *(ULONG_PTR *)out = tt_win_id(pid); *info = sizeof(ULONG_PTR);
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
    if (!p->server && client_dropped(p)) return ST_PIPE_DISCONNECTED;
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
        b[0] = (p->message ? 1 : 0) | (p->n && p->n->pg->pipe_mode & 8 ? 2 : 0);   /* NamedPipeType */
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
            tt::SysvScopedLock l(p->rl);
            if (pfd >= 0) {
                if (!p->message && s) stream_drain_voids_locked(p, pfd, s, nullptr);
                q = unread_bytes(p, pfd);
                if (ioctl(pfd, SIOCOUTQ, &oq) < 0) oq = 0;
            }
            lft = p->left_size();
            if (p->message) msg_avail = msg_avail_bytes(p, q, (DWORD)lft);
        }
        if (pfd >= 0) tt_pipe_fd_release(o);
        uint64_t pw_av = conn_pending_write_bytes(o, p);
        uint64_t stream_av = (uint64_t)q + (uint64_t)lft;
        if (!p->message && s) {
            int rd_dir = p->server ? 1 : 0;
            uint64_t rd = __atomic_load_n(p->server ? &s->s_rd : &s->c_rd, __ATOMIC_SEQ_CST);
            uint64_t vd = ds_void_after(p, s, rd_dir, rd);
            if ((p->server || __atomic_load_n(&s->gen, __ATOMIC_ACQUIRE) == p->gen) &&
                (__atomic_load_n(&s->c_sqos, __ATOMIC_ACQUIRE) & end_bit(SPILL_DATA, !p->server))) {
                uint64_t wr = __atomic_load_n(p->server ? &s->c_wr : &s->s_wr, __ATOMIC_ACQUIRE);
                if (wr > rd && wr - rd > stream_av) stream_av = wr - rd;
            }
            stream_av = stream_av > vd ? stream_av - vd : 0;
            stream_av += ds_active_pending(p, s, rd_dir);
        }
        b[5] = (p->message ? msg_avail : (ULONG)stream_av) + (ULONG)pw_av;     /* ReadDataAvailable */
        b[6] = s ? s->out_size : 4096;                                /* OutboundQuota */
        ULONG wq = p->server ? b[6] : b[4];
        uint64_t buf_w = 0;
        if (conn_write_quota_info(o, p, &buf_w)) {
            b[7] = 0;
        } else {
            uint64_t used_w = (s ? conn_sock_used(s, p->server ? 0 : 1) : 0) + buf_w;
            uint64_t eff_oq = (uint64_t)(oq > 0 ? oq : 0) + buf_w;
            if (used_w > eff_oq) eff_oq = used_w;
            b[7] = eff_oq < wq ? (ULONG)(wq - eff_oq) : 0u;           /* WriteQuotaAvailable */
        }
        b[8] = pipe_nt_state(o, p);                                   /* NamedPipeState: 1 disc, 2 listen, 3 conn, 4 closing */
        b[9] = p->server ? 1 : 0;                                     /* NamedPipeEnd: client 0, server 1 */
        *info = 40;
        return 0;
    }
    return (NTSTATUS)0xC0000003;
}
NTSTATUS tt_pipe_set_info(tt_object *o, int cls, void *buf, ULONG len)
{
    tt_pipe *p = o->u.file.pipe;
    if ((!p && !anon_pipe(o)) || (p && p->dir)) return ST_INVALID_PARAMETER;
    if (p && !p->server && client_dropped(p)) return ST_PIPE_DISCONNECTED;
    if (cls != 23) return (NTSTATUS)0xC0000003;
    if (len < 8) return (NTSTATUS)0xC0000004;
    if (!may_set_mode(o, p)) return (NTSTATUS)0xC0000022;
    ULONG *b = (ULONG *)buf;
    if (b[0] > 1 || b[1] > 1) return ST_INVALID_PARAMETER;
    if (b[0] && !(p && p->message)) return ST_INVALID_PARAMETER;
    if (!p) { anon_set_nowait(o, b[1]); return 0; }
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
