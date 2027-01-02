/*
 * Out-of-process COM: Titania's object RPC between the processes of one prefix and Linux user
 * (LocalServer32 activation, cross-process marshalling, remote calls). Both ends are always Titania, so
 * the protocol is Titania's own, compact and the same for 32- and 64-bit processes:
 *
 *  - Transport: every process that exports objects listens on <runtime dir>/titania-<prefix hash>/com/
 *    c<pid> (a 0700 directory; peers are checked with SO_PEERCRED). A calling thread keeps one stream
 *    connection per server process and the server one dispatcher thread per connection, so a call is a
 *    write and a blocking read on a private socket: two thread wake-ups per round trip, no demultiplexer.
 *  - Objects: an exported object (an OID) keeps its interfaces (with their descriptions, orpc_types.cpp)
 *    and a reference count per client process. Each importing process holds one reference per object in
 *    its proxy manager (the proxy's identity); a reference that arrives while one is held is returned.
 *    Marshal data always carries a reference, also a proxy's data going back to the object's process.
 *    A client that dies loses its references (the listener watches it with a pidfd).
 *  - Apartments: objects exported from a single-threaded apartment are called on its thread: the call is
 *    queued, the apartment's message-only window ("OleMainThreadWndClass") gets a message per call (which
 *    runs that call, in order with the thread's other posted messages), and a thread
 *    of that apartment that waits for its own outgoing call runs incoming ones meanwhile (callbacks,
 *    reentrancy). Multithreaded-apartment objects run on the dispatcher thread.
 *  - Activation: CoRegisterClassObject(CLSCTX_LOCAL_SERVER) publishes the class as com/class-{CLSID}
 *    (holding the pid). CoGetClassObject(CLSCTX_LOCAL_SERVER) asks that process for the class object, or
 *    starts LocalServer32 with "-Embedding" and waits for the publication (or the server's exit:
 *    CO_E_SERVER_EXEC_FAILURE). REGCLS_SINGLEUSE classes are unpublished after their first activation.
 *  - Calls never time out (Windows' default); a dead server fails them with RPC_S_SERVER_UNAVAILABLE.
 */
#include "titania.h"
#include "orpc.h"
#include "ndr.h"
#include "util/call_refs.h"
#include "util/fiber_tls.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/fd_io.h"
#include "util/flock_ns.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/unwind_undo.h"
#include "util/retire_drain.h"
#include "util/io_threads.h"
#include "util/memory_fault.h"
#include "util/nosuspend.h"
#include "util/oleaut_decl.h"
#include "util/open_eintr.h"
#include "util/pe_view.h"
#include "util/plain_lock.h"
#include "util/random.h"
#include "util/run_dir.h"
#include "util/rwlock.h"
#include "util/sent_messages.h"
#include <memory>
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <pthread.h>
#include <new>
#include <string>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>
#include <unordered_map>

extern HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err);
#include <unordered_set>
#include <deque>
#include <vector>
#include "util/fnv1a.h"
#include "util/guid.h"
#include "util/host_clock.h"
#include "util/known_wait.h"

extern "C" volatile int tt_process_exiting;
extern bool tt_com_thread_dirty(void);
extern void tt_com_set_dispatcher_mta(bool on);
extern bool tt_com_mta_alive(void);
extern bool tt_com_seh_filter(const EXCEPTION_RECORD *rec, void *);
extern HRESULT tt_com_seh_hresult(DWORD code);
extern bool tt_com_in_input_sync_call(void);
extern tt::IUnknown *tt_com_ei_take(void);
extern void tt_com_ei_set(tt::IUnknown *ei);
extern bool tt_com_class_value_view(const GUID &clsid, const char *sub, DWORD rrf_view, WCHAR *out, DWORD bytes);

namespace tt_orpc_ei {
struct IErrorInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI GetGUID(GUID *pguid) = 0;
    virtual HRESULT WINAPI GetSource(WCHAR **out) = 0;
    virtual HRESULT WINAPI GetDescription(WCHAR **out) = 0;
    virtual HRESULT WINAPI GetHelpFile(WCHAR **out) = 0;
    virtual HRESULT WINAPI GetHelpContext(DWORD *out) = 0;
};
struct ICreateErrorInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI SetGUID(const GUID *rguid) = 0;
    virtual HRESULT WINAPI SetSource(const WCHAR *s) = 0;
    virtual HRESULT WINAPI SetDescription(const WCHAR *s) = 0;
    virtual HRESULT WINAPI SetHelpFile(const WCHAR *s) = 0;
    virtual HRESULT WINAPI SetHelpContext(DWORD ctx) = 0;
};
}
#include "util/win_id.h"
#include "util/sysv_lock.h"

using namespace orpc;
extern "C" void tt_extconn_acquire(tt::IUnknown *identity, const GUID &iid);
extern "C" void tt_extconn_release(tt::IUnknown *identity, const GUID &iid);

WINAPI long tt_com_apartment(void);   /* misc.cpp */
bool tt_process_is_shutting_down(void);   /* process_thread.cpp */
void tt_orpc_put_byref_args(Wr &w, const void *dp, const Ctx &c);   /* orpc_types.cpp */
void tt_orpc_get_byref_args(Rd &r, void *dp, const Ctx &c);
tt::IUnknown *tt_com_remote_class(const GUID &clsid, const GUID &iid, long *apt, HRESULT *hr);   /* com_runtime.cpp */
bool tt_com_class_value(const GUID &clsid, const char *sub, WCHAR *out, DWORD bytes);

#define CO_E_SERVER_EXEC_FAILURE_ ((HRESULT)0x80080005)
#define CO_E_OBJNOTCONNECTED_     ((HRESULT)0x800401FD)
#define RPC_E_DISCONNECTED_       ((HRESULT)0x80010108)
#define RPC_S_SERVER_UNAVAILABLE_ ((HRESULT)0x800706BA)
#define RPC_X_NULL_REF_POINTER_   ((HRESULT)0x800706F4)
#define RPC_S_PROCNUM_OUT_OF_RANGE_ ((HRESULT)0x800706D1)
#define CO_E_CLASSNOTREG_         ((HRESULT)0x80040154)

/* ------------------------------------------------------------------ the prefix's runtime directory
 * Shared by out-of-process COM (com/) and the process list (procs/, proclist.cpp). */

static uid_t my_uid(void) { static const uid_t uid = getuid(); return uid; }
/* a directory that only we can change: no symlink, ours, 0700 (made so when missing). All of that is looked at every time;
 * only what lstat does not tell (a read-only file system) is remembered for a directory that was found usable: the callers
 * ask for each named object */
bool tt_private_dir(const char *d)
{
    static uint64_t usable[8];
    static unsigned next;
    struct stat st;
    if (lstat(d, &st) && ((mkdir(d, 0700) && errno != EEXIST) || lstat(d, &st))) return false;
    if (!S_ISDIR(st.st_mode) || st.st_uid != my_uid() || (st.st_mode & 0777) != 0700) return false;
    const uint64_t id = ((uint64_t)st.st_dev << 40) ^ (uint64_t)st.st_ino;
    for (uint64_t &u : usable) if (__atomic_load_n(&u, __ATOMIC_RELAXED) == id) return true;
    if (access(d, W_OK | X_OK)) return false;
    __atomic_store_n(&usable[__atomic_fetch_add(&next, 1, __ATOMIC_RELAXED) % 8], id, __ATOMIC_RELAXED);
    return true;
}
/* a directory others may not rename our entries out of: ours or root's, and sticky when others may write to it
 * (review 103 R5) */
bool tt_safe_parent_dir(const char *d)
{
    struct stat st;
    return !stat(d, &st) && S_ISDIR(st.st_mode) && (st.st_uid == my_uid() || st.st_uid == 0) &&
           (!(st.st_mode & 022) || (st.st_mode & S_ISVTX));
}
/* The fallback without XDG_RUNTIME_DIR: /tmp/<name>-<uid>, when it is a private directory of ours. Always /tmp, as the
 * handle broker's: these are rendezvous points, processes with a different TMPDIR must still meet there (bug: TMPDIR
 * was followed, they missed each other's pipes, share-mode locks and named objects). TITANIA_TEST_TMP replaces /tmp
 * with the test hooks on (TITANIA_TEST_HOOKS=1). In a
 * shared /tmp another user may have made that name first, as a symlink or a directory open to others: then the first
 * private one of <name>-<uid>.1 ... .15, the same for every process of the user, so names still work across
 * processes (bug: a plain mkdir used whatever was there; another user read and replaced our sockets and files). */
static bool existing_private_dir(const char *p)
{
    int fd = tt_open_eintr(p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    bool ok = !fstat(fd, &st) && S_ISDIR(st.st_mode) && st.st_uid == getuid() && !(st.st_mode & 077);
    close(fd);
    return ok;
}
static bool tmp_dir(const char *name, char *out, size_t n, bool create)
{
    const char *tmp = "/tmp", *h = getenv("TITANIA_TEST_HOOKS"), *tt = getenv("TITANIA_TEST_TMP");
    if (h && !strcmp(h, "1") && tt && *tt == '/') tmp = tt;
    if (n && out) out[0] = 0;
    if (!tt_safe_parent_dir(tmp)) { tt_log("titania: %s is writable by others without the sticky bit: no %s directory\n", tmp, name); return false; }
    for (int i = 0; i < 16; i++) {
        int k = i ? snprintf(out, n, "%s/%s-%u.%d", tmp, name, (unsigned)getuid(), i) : snprintf(out, n, "%s/%s-%u", tmp, name, (unsigned)getuid());
        if (k < 0 || (size_t)k >= n) break;
        if (create ? tt_private_dir(out) : existing_private_dir(out)) return true;
    }
    if (create) tt_log("titania: no private %s directory in %s\n", name, tmp);
    if (n) out[0] = 0;
    return false;
}
bool tt_tmp_private_dir(const char *name, char *out, size_t n) { return tmp_dir(name, out, n, true); }
static const char *xdg_runtime_dir(void)
{
    static const std::string dir = [] {
        const char *rt = getenv("XDG_RUNTIME_DIR");
        return (rt && *rt) ? std::string(rt) : std::string();
    }();
    return dir.empty() ? nullptr : dir.c_str();
}
/* (containers may point XDG_RUNTIME_DIR at a shared directory: the same parent check as for /tmp, review 110 R6) */
static bool xdg_dir(const char *name, char *out, size_t n, bool create)
{
    const char *rt = xdg_runtime_dir();
    return rt && tt_safe_parent_dir(rt) && (size_t)snprintf(out, n, "%s/%s", rt, name) < n &&
           (create ? tt_private_dir(out) : existing_private_dir(out));
}
bool tt_shared_run_dir(const char *name, char *out, size_t n) { return xdg_dir(name, out, n, true) || tmp_dir(name, out, n, true); }
static char run_buf[400];
static int run_state;   /* 0 not looked at, 1 usable, 2 refused */
static pthread_mutex_t run_lock = PTHREAD_MUTEX_INITIALIZER;
uint64_t tt_prefix_hash(void)
{
    const char *p = tt_prefix ? tt_prefix : "";
    return tt_fnv1a_64(p, strlen(p));
}
/* <XDG_RUNTIME_DIR>/titania-<hash> or /tmp/titania-<uid>/<hash> for an arbitrary prefix, by the rule of util/run_dir.h.
 * When create==false, verifies existing private directory without creating anything (used by --kill-prefix). */
bool tt_prefix_run_dir_for(const char *prefix, char *out, size_t cap, bool create)
{
    if (!out || !cap) return false;
    out[0] = 0;
    const char *p = prefix ? prefix : "", *rt = xdg_runtime_dir();
    char b[400] = "", name[40], hash[20];
    snprintf(hash, sizeof hash, "%016llx", (unsigned long long)tt_fnv1a_64(p, strlen(p)));
    snprintf(name, sizeof name, "titania-%s", hash);
    bool ok = xdg_dir(name, b, sizeof b, create);
    if (!ok) {
        if (create && rt && *rt) tt_log("titania: XDG_RUNTIME_DIR %s cannot be used (missing, not writable, or others may change it): /tmp instead\n", rt);
        ok = tmp_dir("titania", b, sizeof b, create);
        const size_t n = strlen(b);
        ok = ok && (size_t)snprintf(b + n, sizeof b - n, "/%s", hash) < sizeof b - n && (create ? tt_private_dir(b) : existing_private_dir(b));
    }
    if (!ok) {
        if (create && *b) tt_log("titania: %s is not a private directory of this user: no out-of-process COM or process list\n", b);
        return false;
    }
    size_t bl = strlen(b);
    if (bl >= cap) return false;
    memcpy(out, b, bl + 1);
    return true;
}
/* <XDG_RUNTIME_DIR>/titania-<prefix hash>; without a usable XDG_RUNTIME_DIR /tmp/titania-<uid>/<prefix hash>.
 * Every level we make must be a private directory: in a shared /tmp another user could have made the
 * predictable name first or planted symlinks in it (review 103 F6). "": none is safe. */
const char *tt_prefix_run_dir(void)
{
    if (__builtin_expect(__atomic_load_n(&run_state, __ATOMIC_ACQUIRE) == 1, 1)) return run_buf;
    tt::SysvScopedLock l(run_lock);
    if (run_state) return run_state == 1 ? run_buf : "";
    char b[400] = "";
    bool ok = tt_prefix_run_dir_for(tt_prefix, b, sizeof b, true);
    if (ok) memcpy(run_buf, b, strlen(b) + 1);
    __atomic_store_n(&run_state, ok ? 1 : 2, __ATOMIC_RELEASE);
    return ok ? run_buf : "";
}

namespace {
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#define ORPC_FN(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })

/* ------------------------------------------------------------------ paths */

char dir_buf[400];
int dir_state;   /* 0 not looked at, 1 usable, 2 refused */
pthread_mutex_t dir_lock = PTHREAD_MUTEX_INITIALIZER;
/* <prefix runtime dir>/com (see tt_prefix_run_dir); "": refused */
const char *com_dir(void)
{
    if (__builtin_expect(__atomic_load_n(&dir_state, __ATOMIC_ACQUIRE) == 1, 1)) return dir_buf;
    tt::SysvScopedLock l(dir_lock);
    if (dir_state) return dir_state == 1 ? dir_buf : "";
    const char *base = tt_prefix_run_dir();
    char b[400];
    bool ok = *base && (size_t)snprintf(b, sizeof b, "%s/com", base) < sizeof b - 1 && tt_private_dir(b);
    if (!ok && *base) tt_log("COM: %s/com is not a private directory of this user: out-of-process COM is off\n", base);
    if (ok) memcpy(dir_buf, b, strlen(b) + 1);
    __atomic_store_n(&dir_state, ok ? 1 : 2, __ATOMIC_RELEASE);
    return ok ? dir_buf : "";
}
bool com_ok(void) { return *com_dir() != 0; }
std::string sock_path(DWORD pid) { return std::string(com_dir()) + "/c" + std::to_string(pid); }
int dir_fd = -1;   /* the COM directory (O_PATH): sockets in a directory whose path is too long for sun_path */
/* the address of pid's socket; a path longer than sun_path goes through /proc/self/fd/<dir_fd> */
bool sock_addr(DWORD pid, sockaddr_un *sa)
{
    memset(sa, 0, sizeof *sa);
    sa->sun_family = AF_UNIX;
    std::string path = sock_path(pid);
    if (path.size() < sizeof sa->sun_path) { memcpy(sa->sun_path, path.c_str(), path.size() + 1); return true; }
    int fd = __atomic_load_n(&dir_fd, __ATOMIC_ACQUIRE);
    if (fd < 0) {
        int nfd = tt_open_eintr(com_dir(), O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (nfd < 0) return false;
        int expect = -1;
        if (!__atomic_compare_exchange_n(&dir_fd, &expect, nfd, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { close(nfd); nfd = expect; }
        fd = nfd;
    }
    snprintf(sa->sun_path, sizeof sa->sun_path, "/proc/self/fd/%d/c%u", fd, (unsigned)pid);
    return true;
}
void guid_str(const GUID &g, char *b)
{
    tt_guid_format_a(g, b, 40, true, true);
}
std::string class_path(const GUID &clsid) { char g[40]; guid_str(clsid, g); return std::string(com_dir()) + "/class-" + g; }

/* ------------------------------------------------------------------ messages */

enum : uint32_t { M_CALL = 1, M_REPLY, M_RELEASE, M_ADDREF, M_QI, M_GETCLASS, M_CLAIM, M_RELEASE_SYNC };
struct Hdr { uint32_t len, type; uint64_t oid; GUID iid; uint32_t method, aux; int32_t status; uint32_t pad; };
static_assert(sizeof(Hdr) == 48, "wire header");

struct Conn {
    int fd = -1;
    tt::TryBuf buf;
    size_t used = 0;   /* bytes of the last message handed out */
};
bool send_all(int fd, const uint8_t *p, size_t n)
{
    while (n) {
        ssize_t k = send(fd, p, n, MSG_NOSIGNAL);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        p += k; n -= (size_t)k;
    }
    return true;
}
bool send_msg(int fd, Wr &w, uint32_t type, uint64_t oid, const GUID &iid, uint32_t method, uint32_t aux, int32_t status)
{
    if (w.err < 0 || w.b.size() < sizeof(Hdr) || w.b.size() > 0x7FFFFFFFu) return false;
    Hdr h{ (uint32_t)w.b.size(), type, oid, iid, method, aux, status, 0 };
    memcpy(const_cast<char *>(w.b.data()), &h, sizeof h);
    return send_all(fd, (const uint8_t *)w.b.data(), w.b.size());
}
void msg_start(Wr &w)
{
    if (w.b.size() > (1u << 20)) w.b = tt::TryBuf();
    else w.b.drop_front(w.b.size());
    w.err = S_OK;
    w.exported = nullptr;
    Hdr z = {};
    if (!w.b.append(&z, sizeof z)) w.err = E_OUTOFMEMORY;
}
/* the next message: its header and payload (valid until the next read) */
bool read_msg(Conn &c, Hdr *h, Rd *r)
{
    if (c.used) {
        bool big = c.used > (1u << 20);
        c.buf.drop_front(c.used);
        c.used = 0;
        if (big && c.buf.size() <= 65536) {   /* after one large message */
            tt::TryBuf small;
            if (small.append(c.buf.data(), c.buf.size())) c.buf = std::move(small);
        }
    }
    uint8_t tmp[2048];
    for (;;) {
        if (c.buf.size() >= sizeof(Hdr)) {
            memcpy(h, c.buf.data(), sizeof *h);
            if (h->len < sizeof(Hdr) || h->len > 0x7FFFFFFFu) return false;
            if (c.buf.size() >= h->len) break;
        }
        ssize_t k = recv(c.fd, tmp, sizeof tmp, 0);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        if (!c.buf.append(tmp, (size_t)k)) return false;
    }
    c.used = h->len;
    const uint8_t *base = (const uint8_t *)c.buf.data();
    r->p = base + sizeof(Hdr); r->e = base + h->len; r->err = S_OK;
    return true;
}

/* ------------------------------------------------------------------ apartments (STA call queues) */

struct Job {
    void (*fn)(void *);
    void *arg;
    void (*fail)(void *);   /* run instead of fn when the apartment ends first (answers a queued call) */
    WPARAM seq;
    LONG refs;              /* 1 for async (worker), 2 for sync (caller + worker) */
    uint32_t state;         /* 0: pending, 1: done (S_OK), 2: disconnected */
    bool async;             /* async: nobody waits, drain/apartment_ended holds the sole ref */
    Job *next_retired = nullptr;
    void complete(uint32_t st)
    {
        __atomic_store_n(&state, st, __ATOMIC_RELEASE);
        tt_futex_wake(&state, 1);
    }
    void unref()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) delete this;
    }
};
struct Apt { long id; HWND hwnd; int efd; pthread_mutex_t lock; pthread_cond_t cond; std::deque<Job *> q; bool dead; int users;
             int waits;            /* rpc() waits of the apartment's thread polling efd (nested calls) */
             bool free_pending;     /* ended inside such a wait: the outermost one frees it */
             WPARAM seq;            /* the last queued job's number (its WM_ORPC's wParam) */
             tt_thread *owner = nullptr;
             Apt *next_retired = nullptr;
             bool efd_pending = false; };
static inline bool apt_owner_finished(const Apt *a)
{
    return a && a->owner && __atomic_load_n(&a->owner->finished, __ATOMIC_ACQUIRE) != 0;
}
struct TConn;
Job *g_retired_jobs = nullptr;
Apt *g_retired_apts = nullptr;
TConn *g_retired_tconns = nullptr;
void orpc_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_orpc_retire_drain_hook, orpc_drain_retired)
void retire_job_at_end(Job *jb)
{
    Job *h = __atomic_load_n(&g_retired_jobs, __ATOMIC_RELAXED);
    do { jb->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_jobs, &h, jb, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_orpc_retire_drain_hook);
}
void retire_apt_at_end(Apt *a)
{
    Apt *h = __atomic_load_n(&g_retired_apts, __ATOMIC_RELAXED);
    do { a->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_apts, &h, a, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_orpc_retire_drain_hook);
}
void apt_wait_leave_end(void *p)
{
    if (!tt_unwind_ending || !p) return;
    Apt *ap = (Apt *)p;
    bool retire = false;
    bool clear_wake = false;
    int efd = -1;
    bool owner_gone = apt_owner_finished(ap);
    {
        tt::PlainLock lk(ap->lock);
        if (owner_gone) {
            ap->dead = true;
            for (Job *qj : ap->q) if (qj && !qj->async) qj->complete(2);
        }
        if (!--ap->waits) {
            retire = ap->free_pending;
            clear_wake = !ap->free_pending;
            efd = ap->efd;
        }
    }
    if (clear_wake && efd >= 0 && tt_thread_has_teb()) {
        if (tt_thread *cur = tt_current()) {
            int expected = efd + 1;
            __atomic_compare_exchange_n(&cur->msg_wake_fd1, &expected, 0, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED);
        }
    }
    if (retire) retire_apt_at_end(ap);
}
pthread_rwlock_t apts_lock = PTHREAD_RWLOCK_INITIALIZER;
std::unordered_map<long, Apt *> apts;
__thread Apt *my_apt;
}
extern bool tt_thread_tid_stopped(pid_t tid, bool suspended_too);
namespace {
struct ComCallNode {
    uint64_t owner_serial = 0;
    uint64_t thr_seq = 0;
    DWORD client = 0;
    uint8_t imp = 0;       /* atomic 0/1 */
    uint8_t active = 1;    /* atomic 1=live, 0=popped/unwound */
    int refs = 0;          /* atomic refcount: call(1) + thr_stack(1) + fib_stack(0..1) */
    ComCallNode *thr_prev = nullptr;
    ComCallNode *fib_prev = nullptr;
    ComCallNode *next_retired = nullptr;
};
ComCallNode *g_retired_call_nodes = nullptr;
void drain_retired_call_nodes(void);
TT_RETIRE_DRAIN_HOOK(g_orpc_call_ctx_drain_hook, drain_retired_call_nodes)
inline void com_call_node_retire(ComCallNode *n)
{
    ComCallNode *h = __atomic_load_n(&g_retired_call_nodes, __ATOMIC_RELAXED);
    do { n->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_call_nodes, &h, n, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_orpc_call_ctx_drain_hook);
}
void drain_retired_call_nodes(void)
{
    if (__builtin_expect(__atomic_load_n(&g_retired_call_nodes, __ATOMIC_RELAXED) == nullptr, 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_orpc_call_ctx_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, [](void *p) {
        auto *l = static_cast<ComCallNode *>(p);
        if (!l) return;
        while (l) { auto *nx = l->next_retired; com_call_node_retire(l); l = nx; }
    }, /*at_end=*/true);
    ComCallNode *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_call_nodes, (ComCallNode *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        tt::NoStop ns;
        ComCallNode *nx = list->next_retired;
        repush.held(nx);
        delete list;
        list = nx;
    }
    repush.end();
}
__thread ComCallNode *t_com_call_thr_top = nullptr;
__thread ComCallNode *t_com_call_free = nullptr;
__thread uint32_t t_com_call_free_cnt = 0;
__thread uint64_t t_com_call_seq = 0;
__thread bool t_com_call_dtor_armed = false;
inline void com_call_node_unref(ComCallNode *n, bool defer)
{
    if (!n) return;
    if (__atomic_sub_fetch(&n->refs, 1, __ATOMIC_ACQ_REL) != 0) return;
    if (!defer && !tt_unwind_ending && t_com_call_dtor_armed && t_com_call_free_cnt < 4) {
        n->next_retired = t_com_call_free;
        t_com_call_free = n;
        t_com_call_free_cnt++;
        return;
    }
    if (defer || tt_unwind_ending) {
        com_call_node_retire(n);
        return;
    }
    delete n;
}
struct ComCallFibState {
    ComCallNode *top = nullptr;
    ~ComCallFibState()
    {
        while (top) {
            ComCallNode *n = top;
            top = n->fib_prev;
            n->fib_prev = nullptr;
            com_call_node_unref(n, /*defer=*/true);
        }
    }
};
tt::FiberObj<ComCallFibState> f_com_call_fib;
void com_call_arm_thr_dtor(void)
{
    if (__builtin_expect(t_com_call_dtor_armed, 1)) return;
    static thread_local struct ThrDtor {
        ~ThrDtor()
        {
            while (ComCallNode *n = t_com_call_thr_top) {
                t_com_call_thr_top = n->thr_prev;
                n->thr_prev = nullptr;
                com_call_node_unref(n, /*defer=*/true);
            }
            while (ComCallNode *n = t_com_call_free) {
                t_com_call_free = n->next_retired;
                n->next_retired = nullptr;
                if (tt_nosuspend || tt_unwind_ending) com_call_node_retire(n);
                else delete n;
            }
            t_com_call_free_cnt = 0;
            t_com_call_dtor_armed = false;
        }
    } dtor;
    (void)&dtor;
    t_com_call_dtor_armed = true;
}
inline ComCallNode *com_call_prune_thr(void)
{
    ComCallNode *n = t_com_call_thr_top;
    if (__builtin_expect(!n || __atomic_load_n(&n->active, __ATOMIC_ACQUIRE), 1)) return n;
    tt::NoStop ns;
    n = t_com_call_thr_top;
    while (n && !__atomic_load_n(&n->active, __ATOMIC_ACQUIRE)) {
        t_com_call_thr_top = n->thr_prev;
        n->thr_prev = nullptr;
        com_call_node_unref(n, false);
        n = t_com_call_thr_top;
    }
    return n;
}
inline ComCallNode *com_call_prune_fib(void)
{
    ComCallFibState *fs = f_com_call_fib.peek();
    if (!fs) return nullptr;
    ComCallNode *n = fs->top;
    if (__builtin_expect(!n || __atomic_load_n(&n->active, __ATOMIC_ACQUIRE), 1)) return n;
    tt::NoStop ns;
    n = fs->top;
    while (n && !__atomic_load_n(&n->active, __ATOMIC_ACQUIRE)) {
        fs->top = n->fib_prev;
        n->fib_prev = nullptr;
        com_call_node_unref(n, false);
        n = fs->top;
    }
    return n;
}
inline ComCallNode *com_call_current(void)
{
    ComCallNode *tn = com_call_prune_thr();
    ComCallNode *fn = com_call_prune_fib();
    if (!tn) return fn;
    if (!fn || tn == fn) return tn;
    if (fn->owner_serial == tn->owner_serial) return (tn->thr_seq >= fn->thr_seq) ? tn : fn;
    return fn;
}
tt::FiberVal<uintptr_t> exp_fiber_id;
uintptr_t exp_fiber_seq = 0;
inline uintptr_t exp_owner_id()
{
    uintptr_t id = exp_fiber_id.get();
    if (!id) {
        id = __atomic_add_fetch(&exp_fiber_seq, 1u, __ATOMIC_RELAXED);
        if (!id) id = __atomic_add_fetch(&exp_fiber_seq, 1u, __ATOMIC_RELAXED);
        if (!exp_fiber_id.set(id)) return 0;
    }
    return id;
}
ComCallNode *com_call_ctx_push(DWORD client, tt::UnwindUndo *u)
{
    drain_retired_call_nodes();
    com_call_arm_thr_dtor();
    com_call_prune_thr();
    com_call_prune_fib();
    ComCallFibState *fs = f_com_call_fib.get();
    uint64_t ser = tt_current()->serial;
    tt::NoStop ns;
    ComCallNode *n = nullptr;
    if (t_com_call_free) {
        n = t_com_call_free;
        t_com_call_free = n->next_retired;
        t_com_call_free_cnt--;
    } else {
        n = new (std::nothrow) ComCallNode{};
        if (!n) return nullptr;
    }
    n->owner_serial = ser;
    n->thr_seq = ++t_com_call_seq;
    n->client = client;
    n->imp = 0;
    n->active = 1;
    n->refs = fs ? 3 : 2;
    n->next_retired = nullptr;
    n->thr_prev = t_com_call_thr_top;
    t_com_call_thr_top = n;
    if (fs) {
        n->fib_prev = fs->top;
        fs->top = n;
    } else {
        n->fib_prev = nullptr;
    }
    u->held(n);
    return n;
}
void com_call_ctx_pop(ComCallNode *n, tt::UnwindUndo *u = nullptr)
{
    if (!n) return;
    tt::NoStop ns;
    if (u) u->held(nullptr);
    __atomic_store_n(&n->active, (uint8_t)0, __ATOMIC_RELEASE);
    com_call_prune_thr();
    com_call_prune_fib();
    com_call_node_unref(n, false);
}
void com_call_ctx_pop_unwind(void *p)
{
    auto *n = static_cast<ComCallNode *>(p);
    if (!n) return;
    if (!tt_unwind_ending) {
        tt::NoStop ns;
        __atomic_store_n(&n->active, (uint8_t)0, __ATOMIC_RELEASE);
        com_call_prune_thr();
        com_call_prune_fib();
        com_call_node_unref(n, false);
        return;
    }
    __atomic_store_n(&n->active, (uint8_t)0, __ATOMIC_RELEASE);
    com_call_node_unref(n, true);
}
}
void tt_orpc_call_thread_terminated(tt_thread *t)
{
    if (!t) return;
    const bool self = pthread_equal(t->pthread, pthread_self());
    if (!self && __atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE) != 1) return;
    const intptr_t there = self ? 0 : (intptr_t)t->pthread - (intptr_t)pthread_self();
    auto &thr_top = *(ComCallNode **)((intptr_t)&t_com_call_thr_top + there);
    auto &free_head = *(ComCallNode **)((intptr_t)&t_com_call_free + there);
    auto &free_cnt = *(uint32_t *)((intptr_t)&t_com_call_free_cnt + there);
    auto &dtor_armed = *(bool *)((intptr_t)&t_com_call_dtor_armed + there);
    while (ComCallNode *n = thr_top) {
        thr_top = n->thr_prev;
        n->thr_prev = nullptr;
        com_call_node_unref(n, /*defer=*/true);
    }
    while (ComCallNode *n = free_head) {
        free_head = n->next_retired;
        n->next_retired = nullptr;
        com_call_node_retire(n);
    }
    free_cnt = 0;
    dtor_armed = false;
}
DWORD tt_com_call_client_get(void)
{
    ComCallNode *n = com_call_current();
    return n ? n->client : 0;
}
bool tt_com_call_impersonating_get(void)
{
    ComCallNode *n = com_call_current();
    return n && __atomic_load_n(&n->imp, __ATOMIC_ACQUIRE) != 0;
}
bool tt_com_call_impersonating_set(bool v, DWORD expected_pid)
{
    ComCallNode *n = com_call_current();
    if (!n) return false;
    if (expected_pid ? n->client != expected_pid : n->client == 0) return false;
    __atomic_store_n(&n->imp, (uint8_t)(v ? 1 : 0), __ATOMIC_RELEASE);
    return true;
}
extern __thread bool tt_scm_system;   /* services.cpp: the SCM acts for RPCSS (service_class_object) */
namespace {
void apt_free(Apt *a);
void efd_signal(int fd) { if (fd < 0) return; uint64_t one = 1; ssize_t r; do { r = write(fd, &one, sizeof one); } while (r < 0 && errno == EINTR); (void)r; }
void efd_drain(int fd) { if (fd < 0) return; uint64_t v; ssize_t r; do { r = read(fd, &v, sizeof v); } while (r < 0 && errno == EINTR); (void)r; }

/* runs the queued jobs: all of them (an rpc() wait: Windows' modal loop) or, for a WM_ORPC, those queued
 * up to and including its own. Each call is a posted message as on Windows, in order with the thread's
 * other posted messages (bug: a WM_ORPC ran every job queued meanwhile, so a call that came after a message
 * the callee had posted ran before that message) */
WINAPI void drain(Apt *a, bool all, WPARAM upto = 0)
{
    if (all) efd_drain(a->efd);
    tt::UnwindUndo waits_undo(nullptr, [](void *p) {
        if (!p) return;
        Apt *ap = (Apt *)p;
        bool do_free = false;
        {
            tt::SysvScopedLock lk(ap->lock);
            if (!--ap->waits && ap->free_pending) do_free = true;
        }
        if (do_free) apt_free(ap);
    });
    tt::UnwindUndo waits_end(nullptr, apt_wait_leave_end, /*at_end=*/true);
    {
        tt::SysvScopedLock lk(a->lock);
        if (all) a->efd_pending = false;
        a->waits++;   /* a job may end this apartment (its last window goes, CoUninitialize): it is freed below, not under us */
        waits_undo.held(a);
        waits_end.held(a);
    }
    for (;;) {
        Job *j = nullptr;
        tt::UnwindUndo job_undo(nullptr, [](void *p) { Job *jb = (Job *)p; if (!jb->async) jb->complete(1); jb->unref(); });
        tt::UnwindUndo job_end(nullptr, [](void *p) {
            if (!tt_unwind_ending || !p) return;
            Job *jb = (Job *)p;
            if (!jb->async) jb->complete(2);
            if (__atomic_sub_fetch(&jb->refs, 1, __ATOMIC_ACQ_REL) == 0)
                retire_job_at_end(jb);
        }, /*at_end=*/true);
        {
            tt::SysvScopedLock lk(a->lock);
            if (a->q.empty() || (!all && (LONG_PTR)(a->q.front()->seq - upto) > 0)) break;
            j = a->q.front(); a->q.pop_front();
            job_undo.held(j);
            job_end.held(j);
        }
        j->fn(j->arg);
        bool last = false;
        {
            tt::NoStop ns;
            if (!j->async) j->complete(1);
            last = (__atomic_sub_fetch(&j->refs, 1, __ATOMIC_ACQ_REL) == 0);
            job_end.end();
            job_undo.end();
        }
        if (last) delete j;
    }
    bool do_free = false;
    {
        tt::SysvScopedLock lk(a->lock);
        waits_end.end();
        waits_undo.end();
        if (!--a->waits && a->free_pending) do_free = true;
    }
    if (do_free) apt_free(a);
}
LRESULT WINAPI TT_NOSP apt_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_ORPC) { if (my_apt) drain(my_apt, false, wp); return 0; }
    static void *dwp_slot = nullptr;
    auto dwp = (LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))tt_cached_builtin(&dwp_slot, "user32", "DefWindowProcW");
    return dwp(h, msg, wp, lp);
}
/* this helper window's procedure as a program reads it (GetWindowLongPtr): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("ole32", wndproc_apt, (void *)apt_wndproc)
TT_IMAGE_PROCS("combase", wndproc_apt_cb, (void *)apt_wndproc)
/* the calling thread's STA record (made when the apartment first exports an object or waits for a call) */
Apt *sta_here(void)
{
    if (my_apt) return my_apt;
    long id = tt_com_apartment();
    if (id <= 0 || tt_process_is_shutting_down()) return nullptr;   /* (a window's locks may belong to a thread that was ended) */
    static tt::FiberVal<bool> making;   /* a WH_CBT hook sees the window below made: its own COM call must not make another (CWR-3) */
    if (making.get()) return nullptr;
    static bool ole32_loaded;
    if (!__atomic_load_n(&ole32_loaded, __ATOMIC_ACQUIRE)) {
        if (tt_load_library("ole32.dll", nullptr))
            __atomic_store_n(&ole32_loaded, true, __ATOMIC_RELEASE);
    }
    int efd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    constexpr size_t apt_probe = sizeof(Apt) + 512u + 32u * sizeof(void *);
    Apt *a = tt::try_alloc_probe(apt_probe) ? new (std::nothrow) Apt{ id, nullptr, efd, PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, {}, false, 0, 0, false, 0 } : nullptr;
    if (!a) { if (efd >= 0) close(efd); return nullptr; }
    if (tt_thread *me = tt_current()) { tt_thread_ref(me); a->owner = me; }
    tt::UnwindUndo a_undo(a, [](void *p) {
        auto *x = static_cast<Apt *>(p);
        if (x->owner) tt_thread_unref(x->owner);
        if (x->efd >= 0) close(x->efd);
        delete x;
    });
    static const WCHAR cls[] = { 'O','l','e','M','a','i','n','T','h','r','e','a','d','W','n','d','C','l','a','s','s',0 };
    static const WCHAR name[] = { 'O','l','e','M','a','i','n','T','h','r','e','a','d','W','n','d','N','a','m','e',0 };
    struct WNDCLASSW_ { UINT style; void *proc; int cbc, cbw; HINSTANCE inst; HICON icon; HCURSOR cur; HBRUSH bg; const WCHAR *menu, *name; } wc = {};
    wc.proc = (void *)apt_wndproc; wc.name = cls;
    ORPC_FN("user32", "RegisterClassW", WORD (WINAPI *)(const WNDCLASSW_ *))(&wc);   /* fails harmlessly when registered */
    {
        tt::UnwindUndo on_unwind(nullptr, [](void *m) { if (m) making.set(false); });   /* the hook may longjmp */
        if (making.set(true)) on_unwind.held((void *)1);
        a->hwnd = ORPC_FN("user32", "CreateWindowExW", HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *))(
            0, cls, name, 0, 0, 0, 0, 0, (HWND)(LONG_PTR)-3 /* HWND_MESSAGE */, nullptr, nullptr, nullptr);
        making.set(false);
    }
    {
        tt::SysvScopedWrLock l(apts_lock);
        if (!tt::try_hash_insert_probe(apts)) {
            l.unlock();
            if (a->hwnd) ORPC_FN("user32", "DestroyWindow", BOOL (WINAPI *)(HWND))(a->hwnd);
            a_undo.end();
            if (a->owner) tt_thread_unref(a->owner);
            if (a->efd >= 0) close(a->efd);
            delete a;
            return nullptr;
        }
        apts[id] = a;
        my_apt = a;
        a_undo.end();
    }
    return a;
}
typedef BOOL (WINAPI *post_t)(HWND, UINT, WPARAM, LPARAM);
/* an ended apartment's record and eventfd, once no dispatcher uses them (bug, review 103 F11: every STA
 * that exported something leaked both); on the apartment's thread */
void apt_free(Apt *a)
{
    bool abandoned = false;
    {
        tt::SysvScopedLock lk(a->lock);
        while (__atomic_load_n(&a->users, __ATOMIC_ACQUIRE) && !tt_process_only_exiter())
            tt_cond_wait_look(&a->cond, &a->lock);
        abandoned = __atomic_load_n(&a->users, __ATOMIC_ACQUIRE) != 0;
    }
    if (abandoned) return;
    tt_thread *me = tt_current();
    for (unsigned spin = 0; me && __atomic_load_n(&me->msg_wake_busy, __ATOMIC_SEQ_CST); spin++) {
        if (spin < 64) __builtin_ia32_pause();
        else if (spin < 128) sched_yield();
        else { struct timespec ts = { 0, 50000 }; nanosleep(&ts, nullptr); }
    }
    if (a->owner) tt_thread_unref(a->owner);
    close(a->efd);
    pthread_mutex_destroy(&a->lock);
    pthread_cond_destroy(&a->cond);
    delete a;
}
/* keeps a alive while a job is queued and posted; the thread cannot be stopped in between (bug: the apartment's end waited
 * for good for one that was terminated there) */
void apt_enter(Apt *a)
{
    tt_nosuspend_enter();
    __atomic_add_fetch(&a->users, 1, __ATOMIC_ACQ_REL);
}
void apt_leave(Apt *a)
{
    {
        tt::SysvScopedLock l(a->lock);
        if (!__atomic_sub_fetch(&a->users, 1, __ATOMIC_ACQ_REL) && a->dead) pthread_cond_broadcast(&a->cond);
    }
    tt_nosuspend_leave();
}
Apt *apt_find_enter(long apt)
{
    tt::SysvScopedRdLock l(apts_lock);
    auto it = apts.find(apt);
    if (it == apts.end() || it->second->dead || apt_owner_finished(it->second)) return nullptr;
    apt_enter(it->second);
    return it->second;
}
/* runs fn on apartment apt's thread without waiting for it (now when that is us or the MTA); false: the
 * apartment is gone */
bool run_async(long apt, void (*f)(void *), void *arg, void (*fail)(void *) = nullptr)
{
    if (apt <= 0 || apt == tt_com_apartment()) { f(arg); return true; }
    Apt *a = apt_find_enter(apt);
    if (!a) return false;
    post_t post = ORPC_FN("user32", "PostMessageW", post_t);
    Job *j = new (std::nothrow) Job{ f, arg, fail, 0, 1, 0, true };
    if (!j) { apt_leave(a); return false; }
    bool dead, oom = false, sig_efd = false;
    WPARAM seq = 0;
    {
        tt::SysvScopedLock lk(a->lock);
        dead = a->dead || apt_owner_finished(a);
        if (!dead) {
            if (!tt::try_deque_push_ok(a->q)) oom = true;
            else {
                j->seq = ++a->seq;
                a->q.push_back(j);
                seq = j->seq;
                if (a->efd >= 0 && !a->efd_pending) { a->efd_pending = true; sig_efd = true; }
            }
        }
    }
    if (!dead && !oom) { if (sig_efd) efd_signal(a->efd); post(a->hwnd, WM_ORPC, seq, 0); }
    else j->unref();
    apt_leave(a);
    return !dead && !oom;
}
/* runs fn on apartment apt's thread (now when that is us or the MTA), waiting for it */
HRESULT run_in(long apt, void (*f)(void *), void *arg, void (*fail)(void *) = nullptr)
{
    if (apt <= 0 || apt == tt_com_apartment()) { f(arg); return S_OK; }
    Apt *a = apt_find_enter(apt);
    if (!a) return RPC_E_DISCONNECTED_;
    post_t post = ORPC_FN("user32", "PostMessageW", post_t);
    /* Heap-allocated refcounted Job: survives TerminateThread on the caller without stack UAF or a->users deadlock. */
    Job *j = new (std::nothrow) Job{ f, arg, fail, 0, 2, 0, false };
    if (!j) { apt_leave(a); return E_OUTOFMEMORY; }
    bool dead, oom = false, sig_efd = false;
    WPARAM seq = 0;
    {
        tt::SysvScopedLock lk(a->lock);
        dead = a->dead || apt_owner_finished(a);
        if (!dead) {
            if (!tt::try_deque_push_ok(a->q)) oom = true;
            else {
                j->seq = ++a->seq;
                a->q.push_back(j);
                seq = j->seq;
                if (a->efd >= 0 && !a->efd_pending) { a->efd_pending = true; sig_efd = true; }
            }
        }
    }
    if (!dead && !oom) {
        if (sig_efd) efd_signal(a->efd);
        post(a->hwnd, WM_ORPC, seq, 0);
    }
    apt_leave(a);
    if (oom) { delete j; return E_OUTOFMEMORY; }
    if (dead) { delete j; return RPC_E_DISCONNECTED_; }
    uint32_t st;
    while ((st = __atomic_load_n(&j->state, __ATOMIC_ACQUIRE)) == 0)
        tt_futex_wait(&j->state, 0, nullptr);
    j->unref();
    return st == 1 ? S_OK : RPC_E_DISCONNECTED_;
}

/* ------------------------------------------------------------------ exported objects */

struct ExportItf { GUID iid; tt::IUnknown *itf; const Iface *desc; tt::IUnknown *stub = nullptr; bool owns_itf = true; bool extconn = false; };
struct Export {
    uint64_t oid; tt::IUnknown *identity; long apt;
    std::vector<ExportItf *> itfs;   /* stable: a running call holds one while QueryInterface adds others */
    std::vector<std::pair<DWORD, int32_t>> refs;   /* per client process (0: references in marshal data) */
    int32_t total;                   /* the references plus the holds */
    int32_t holds;                   /* calls and QueryInterfaces in flight (each also counts in total) */
    bool disconnected, released;     /* its apartment ended: out of the maps; its interfaces were released */
    Export *teardown_next = nullptr;
};
struct ExpPinner { Export *e; uintptr_t fiber_id; pid_t tid; };
pthread_mutex_t exp_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t exp_cv = PTHREAD_COND_INITIALIZER;
std::vector<ExpPinner> exp_pinners;
std::unordered_map<uint64_t, Export *> *exports;
std::unordered_map<tt::IUnknown *, uint64_t> *by_identity;
std::unordered_set<uint64_t> disc_oids;
uint64_t next_oid;   /* starts at a random value: a stale reference (pid reuse) does not find another process's object */
void record_disc_oid_locked(uint64_t oid)
{
    if (disc_oids.count(oid)) return;
    if (tt::try_hash_insert_probe(disc_oids)) disc_oids.insert(oid);
}
template <class C>
static bool orpc_hash_insert_bytes(const C &c, size_t *out) noexcept
{
    return tt::hash_insert_probe_bytes(c, out);
}
template <class C>
static bool orpc_hash_insert_oom_ok(const C &c) noexcept
{
    return tt::try_hash_insert_probe(c);
}
struct ExpPinTok { Export *e; uintptr_t fiber_id; bool pinned = false; ExpPinTok *next_retired = nullptr; };
static constexpr unsigned EXP_PIN_POOL_CAP = 64;
static ExpPinTok *g_exp_pin_pool[EXP_PIN_POOL_CAP];
static int32_t g_exp_pin_pool_n = 0;
static uint32_t g_exp_pin_pool_hint = 0;
static ExpPinTok *exp_pin_pool_try_pop(void)
{
    if (__atomic_load_n(&g_exp_pin_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_exp_pin_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < EXP_PIN_POOL_CAP; i++) {
        unsigned idx = (start + i) & (EXP_PIN_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_exp_pin_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (ExpPinTok *t = __atomic_exchange_n(&g_exp_pin_pool[idx], (ExpPinTok *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_exp_pin_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_exp_pin_pool_hint, idx, __ATOMIC_RELAXED);
            return t;
        }
    }
    return nullptr;
}
static bool exp_pin_pool_try_push(ExpPinTok *t)
{
    if (!t || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_exp_pin_pool_n, __ATOMIC_RELAXED) >= (int32_t)EXP_PIN_POOL_CAP) return false;
    t->e = nullptr;
    t->fiber_id = 0;
    t->pinned = false;
    t->next_retired = nullptr;
    unsigned start = __atomic_load_n(&g_exp_pin_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < EXP_PIN_POOL_CAP; i++) {
        unsigned idx = (start + i) & (EXP_PIN_POOL_CAP - 1u);
        if (__atomic_load_n(&g_exp_pin_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        ExpPinTok *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_exp_pin_pool[idx], &exp, t, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_exp_pin_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_exp_pin_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}
static ExpPinTok *exp_pin_acquire(Export *e, uintptr_t fiber_id, tt::UnwindUndo &undo)
{
    tt::NoStop ns;
    ExpPinTok *t = exp_pin_pool_try_pop();
    if (!t) t = new (std::nothrow) ExpPinTok{ e, fiber_id, false, nullptr };
    if (t) {
        t->e = e;
        t->fiber_id = fiber_id;
        t->pinned = false;
        t->next_retired = nullptr;
        undo.held(t);
    }
    return t;
}
static void exp_pin_release(ExpPinTok *t, tt::UnwindUndo &undo)
{
    if (!t) return;
    bool pushed = false;
    {
        tt::NoStop ns;
        undo.end();
        pushed = exp_pin_pool_try_push(t);
    }
    if (!pushed) delete t;
}
static ExpPinTok *g_exp_pin_retired = nullptr;
static void drain_retired_exp_pins(void);
TT_RETIRE_DRAIN_HOOK(g_orpc_exp_pin_drain_hook, drain_retired_exp_pins)
static void repush_retired_exp_pins(void *p)
{
    auto *list = static_cast<ExpPinTok *>(p);
    if (!list) return;
    ExpPinTok *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    ExpPinTok *h = __atomic_load_n(&g_exp_pin_retired, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_exp_pin_retired, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_orpc_exp_pin_drain_hook);
}
static void drain_retired_exp_pins(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_exp_pin_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_orpc_exp_pin_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_exp_pins, /*at_end=*/true);
    ExpPinTok *list = nullptr;
    {
        tt::NoSuspend ns;
        list = __atomic_exchange_n(&g_exp_pin_retired, (ExpPinTok *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        ExpPinTok *cur = list;
        {
            tt::NoSuspend ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        if (!exp_pin_pool_try_push(cur)) delete cur;
    }
    repush.end();
}
static void retire_exp_pin(ExpPinTok *tok)
{
    ExpPinTok *h = __atomic_load_n(&g_exp_pin_retired, __ATOMIC_RELAXED);
    do { tok->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_exp_pin_retired, &h, tok, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_orpc_exp_pin_drain_hook);
}
void free_export(Export *e) { for (ExportItf *x : e->itfs) delete x; delete e; }
bool pin_export_locked(Export *e, uintptr_t fiber_id)
{
    if (!tt::try_vec_grow(exp_pinners, exp_pinners.size() + 1)) return false;
    exp_pinners.push_back({ e, fiber_id, tt_current()->tid });
    return true;
}
void unpin_export_locked(Export *e, uintptr_t fiber_id)
{
    for (size_t i = 0; i < exp_pinners.size(); i++) {
        if (exp_pinners[i].e == e && exp_pinners[i].fiber_id == fiber_id) {
            exp_pinners[i] = exp_pinners.back();
            exp_pinners.pop_back();
            break;
        }
    }
    if (e->disconnected) pthread_cond_broadcast(&exp_cv);
}
static void unpin_export_unwind(void *p)
{
    auto *tok = static_cast<ExpPinTok *>(p);
    if (!tok) return;
    if (tok->pinned) {
        tt::PlainLock l(exp_lock);
        for (size_t i = 0; i < exp_pinners.size(); i++) {
            if (exp_pinners[i].e == tok->e && exp_pinners[i].fiber_id == tok->fiber_id) {
                exp_pinners[i] = exp_pinners.back();
                exp_pinners.pop_back();
                pthread_cond_broadcast(&exp_cv);
                break;
            }
        }
    }
    retire_exp_pin(tok);
}

int32_t *find_refs_of(Export *e, DWORD pid)
{
    for (auto &r : e->refs) if (r.first == pid) return &r.second;
    return nullptr;
}
int32_t *refs_of_try(Export *e, DWORD pid)
{
    if (int32_t *p = find_refs_of(e, pid)) return p;
    if (!tt::try_vec_grow(e->refs, e->refs.size() + 1)) return nullptr;
    e->refs.push_back({ pid, 0 });
    return &e->refs.back().second;
}
void release_thunk(void *arg) { tt::AppCall app; static_cast<tt::IUnknown *>(arg)->Release(); }
void disconnect_thunk(void *arg)
{
    auto *s = static_cast<tt::IUnknown *>(arg);
    void *fn = nullptr;
    if (!tt_peek_com_slot(s, 4, &fn, false)) return;
    tt::AppCall app;
    ((void (WINAPI *)(tt::IUnknown *))fn)(s); /* IRpcStubBuffer/IRpcProxyBuffer::Disconnect */
}
/* Windows XP+ catches STATUS_ACCESS_VIOLATION from broken object destructors during stub teardown (marshal.c:2007, moniker.c) */
void safe_release(tt::IUnknown *u)
{
    if (!u) return;
    DWORD code = 0;
    tt_seh_guard(release_thunk, u, tt::memory_fault, nullptr, &code);
}
void safe_disconnect(tt::IUnknown *s)
{
    if (!s) return;
    DWORD code = 0;
    tt_seh_guard(disconnect_thunk, s, tt::memory_fault, nullptr, &code);
}

struct Drop { Export *e; };
void drop_export_now(void *arg)
{
    Export *e = (Export *)arg;
    if (!e) return;
    if (!tt_unwind_ending && (!e->itfs.empty() || e->identity)) {
        tt::UnwindUndo retry(e, drop_export_now, false, true);
        while (!e->itfs.empty()) {
            ExportItf *x = e->itfs.back();
            if (x->extconn && e->identity) {
                GUID iid = x->iid;
                x->extconn = false;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_extconn_release(e->identity, iid);
                continue;
            }
            if (x->stub) {
                tt::IUnknown *st = x->stub;
                x->stub = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::UnwindUndo st_u(st, [](void *p) { if (!tt_unwind_ending) safe_release(static_cast<tt::IUnknown *>(p)); }, false, true);
                safe_disconnect(st);
                st_u.end();
                safe_release(st);
                continue;
            }
            tt::IUnknown *itf = x->owns_itf ? x->itf : nullptr;
            e->itfs.pop_back();
            delete x;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (itf) safe_release(itf);
        }
        if (tt::IUnknown *id = e->identity) {
            e->identity = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            safe_release(id);
        }
        retry.end();
    }
    free_export(e);
}
/* the last reference went: forget the object and release it in its apartment; exp_lock held, dropped */
void unexport_locked(Export *e, tt::SysvScopedLock &lk, bool sync_drop = false)
{
    exports->erase(e->oid);
    by_identity->erase(e->identity);
    lk.unlock();
    /* posted unless sync_drop (M_RELEASE_SYNC): a dispatcher waiting for an unpumped STA on async M_RELEASE
     * held up later messages (review 103 R4 follow-up) */
    if (sync_drop) {
        if (run_in(e->apt, drop_export_now, e) < 0) TT_TRACE("orpc: object %llu: its apartment is gone\n", (unsigned long long)e->oid);
    } else if (!run_async(e->apt, drop_export_now, e)) TT_TRACE("orpc: object %llu: its apartment is gone\n", (unsigned long long)e->oid);
}
/* a call or QueryInterface keeps the object while it runs; exp_lock held */
void hold_locked(Export *e) { e->holds++; e->total++; }
/* its end; exp_lock held, dropped. An object whose apartment ended meanwhile was disconnected by
 * apartment_ended: the last holder frees the record (bug, review 103 F3: apartment_ended freed it under
 * the holder, which then wrote to freed memory) */
void unhold_locked(Export *e, tt::SysvScopedLock &lk)
{
    e->holds--;
    if (e->disconnected) {
        bool last = e->released && !e->holds;
        lk.unlock();
        if (last) free_export(e);
        return;
    }
    if (--e->total <= 0) unexport_locked(e, lk); else lk.unlock();
}
static constexpr DWORD TABLE_BUCKET = 0xFFFFFFFFu;   /* REF_TABLE marshal refs (isolated from bucket 0 M_CLAIM) */
void watch_client(DWORD pid);
/* count n references of pid (negative: release); exp_lock held, dropped */
bool adjust_locked(Export *e, tt::SysvScopedLock &lk, DWORD pid, int32_t n, bool sync_drop = false)
{
    int32_t *rp = n > 0 ? refs_of_try(e, pid) : find_refs_of(e, pid);
    if (!rp) {
        lk.unlock();
        return n <= 0;
    }
    int32_t &r = *rp;
    if (n < 0 && r < -n) n = -r;   /* a client never releases more than it held */
    r += n; e->total += n;
    if (e->total <= 0) { unexport_locked(e, lk, sync_drop); return true; }
    lk.unlock();
    if (n > 0 && pid) watch_client(pid);
    return true;
}
Export *find_export_locked(uint64_t oid)
{
    if (!exports) return nullptr;
    auto it = exports->find(oid);
    return it == exports->end() ? nullptr : it->second;
}
/* the interface iid of an exported object, added on first use. The caller holds e (hold_locked) and not
 * exp_lock: QueryInterface is the program's code, it may marshal or release objects itself (bug, review
 * 103 F7: it ran under exp_lock and such an object deadlocked the process) */
bool export_itf_add(Export *e, const GUID &iid, HRESULT *hr, bool extconn = true)
{
    tt::IUnknown *id = nullptr;
    bool upgrade_ec = false, already_ok = false, oom = false;
    uintptr_t self = exp_owner_id();
    if (!self) { *hr = E_OUTOFMEMORY; return false; }
    tt::UnwindUndo pin_undo((void *)nullptr, unpin_export_unwind, /*at_end=*/true);
    ExpPinTok *pin_tok = exp_pin_acquire(e, self, pin_undo);
    if (!pin_tok) { *hr = E_OUTOFMEMORY; return false; }
    {
        tt::SysvScopedLock l(exp_lock);
        for (ExportItf *x : e->itfs) {
            if (x->iid == iid) {
                if (!extconn || x->extconn) { already_ok = true; break; }
                if (e->disconnected || !e->identity) break;
                if (!pin_export_locked(e, self)) { oom = true; break; }
                id = e->identity;
                pin_tok->pinned = true;
                upgrade_ec = true;
                break;
            }
        }
        if (!already_ok && !upgrade_ec && !oom && !e->disconnected && e->identity) {
            if (pin_export_locked(e, self)) {
                id = e->identity;   /* pinned against apartment_ended releasing it while AddRef runs unlocked */
                pin_tok->pinned = true;
            } else {
                oom = true;
            }
        }
    }
    if (!id) {
        exp_pin_release(pin_tok, pin_undo);
        if (already_ok) return true;
        *hr = oom ? E_OUTOFMEMORY : RPC_E_DISCONNECTED_;
        return false;
    }
    { tt::AppCall app; id->AddRef(); }
    {
        tt::SysvScopedLock l(exp_lock);
        unpin_export_locked(e, self);
        pin_tok->pinned = false;
    }
    exp_pin_release(pin_tok, pin_undo);
    drain_retired_exp_pins();
    tt::UnwindUndo id_undo(id, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
    if (upgrade_ec) {
        tt_extconn_acquire(id, iid);
        bool upgraded = false, disc = false;
        {
            tt::SysvScopedLock l(exp_lock);
            disc = e->disconnected;
            if (!disc) {
                for (ExportItf *x : e->itfs) {
                    if (x->iid == iid && !x->extconn) { x->extconn = true; upgraded = true; break; }
                }
            }
        }
        if (!upgraded) tt_extconn_release(id, iid);
        id_undo.end();
        { tt::AppCall app; id->Release(); }
        if (disc) { *hr = RPC_E_DISCONNECTED_; return false; }
        return true;
    }
    const Iface *d = lookup(iid);
    if (!d) { id_undo.end(); { tt::AppCall app; id->Release(); } *hr = E_NOINTERFACE; return false; }
    tt::IUnknown *itf = nullptr;
    GUID giid = iid;
    { tt::AppCall app; *hr = id->QueryInterface(giid, (void **)&itf); }
    if (*hr < 0 || !itf) { id_undo.end(); { tt::AppCall app; id->Release(); } if (*hr >= 0) *hr = E_NOINTERFACE; return false; }
    tt::IUnknown *dup = itf;
    tt::UnwindUndo dup_undo(dup, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
    bool added = false;
    if (extconn) tt_extconn_acquire(id, iid);
    {
        tt::SysvScopedLock l(exp_lock);
        bool have = false;
        for (ExportItf *x : e->itfs) if (x->iid == iid) {
            have = true;
            if (extconn && !x->extconn && !e->disconnected) { x->extconn = true; added = true; }
            break;
        }
        if (!have && !e->disconnected) {
            bool reuse_id = (iid == IID_IUnknown && itf == e->identity);
            ExportItf *ei = new (std::nothrow) ExportItf{ iid, reuse_id ? e->identity : itf, d, nullptr, !reuse_id, extconn };
            if (!ei || !tt::try_vec_grow(e->itfs, e->itfs.size() + 1)) { delete ei; *hr = E_OUTOFMEMORY; }
            else {
                e->itfs.push_back(ei);
                if (!reuse_id) { dup = nullptr; dup_undo.end(); }
                added = true;
            }
        }
    }
    if (extconn && !added) tt_extconn_release(id, iid);
    if (dup) { dup_undo.end(); { tt::AppCall app; dup->Release(); } }
    id_undo.end();
    { tt::AppCall app; id->Release(); }
    return *hr >= 0;
}

/* ------------------------------------------------------------------ the server side: listener and dispatchers */

int listen_fd = -1;
int wake_fd = -1;
bool server_started;
bool server_starting;
pthread_mutex_t server_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t server_cv = PTHREAD_COND_INITIALIZER;
struct Watch { DWORD pid; int fd; };
std::vector<Watch> watches;   /* under server_lock */

void client_died(DWORD pid)
{
    TT_TRACE("orpc: client %u is gone: dropping its references\n", pid);
    std::vector<uint64_t> oids;
    bool complete = true;
    {
        tt::SysvScopedLock lk(exp_lock);
        if (exports) {
            for (auto &kv : *exports) {
                for (auto &r : kv.second->refs) {
                    if (r.first == pid && r.second > 0) {
                        if (!tt::try_vec_grow(oids, oids.size() + 1u)) { complete = false; break; }
                        oids.push_back(kv.first);
                        break;
                    }
                }
                if (!complete) break;
            }
        }
    }
    for (uint64_t oid : oids) {
        tt::SysvScopedLock lk(exp_lock);
        Export *hit = find_export_locked(oid);
        if (!hit) continue;
        if (int32_t *rp = find_refs_of(hit, pid); rp && *rp > 0) adjust_locked(hit, lk, pid, -*rp);
    }
    if (complete) return;
    for (;;) {
        tt::SysvScopedLock lk(exp_lock);
        Export *hit = nullptr;
        if (exports) {
            for (auto &kv : *exports) {
                for (auto &r : kv.second->refs) {
                    if (r.first == pid && r.second > 0) { hit = kv.second; break; }
                }
                if (hit) break;
            }
        }
        if (!hit) return;
        if (int32_t *rp = find_refs_of(hit, pid)) adjust_locked(hit, lk, pid, -*rp);
    }
}
void serve(Conn &c, DWORD client);
struct DispJob { int fd; DWORD pid; bool is_died; DispJob *next; };
constexpr unsigned ORPC_DISP_IDLE_CAP = 8;
constexpr int64_t ORPC_DISP_IDLE_SEC = 30;
pthread_mutex_t disp_mu = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t disp_cv = PTHREAD_COND_INITIALIZER;
DispJob *disp_head = nullptr;
DispJob *disp_tail = nullptr;
DispJob *disp_retired = nullptr;
unsigned disp_started = 0;
unsigned disp_spawning = 0;
unsigned disp_idle = 0;
unsigned disp_claimed = 0;
bool disp_need_respawn = false;

void orpc_server_atfork_child(void)
{
    if (listen_fd >= 0) { close(listen_fd); listen_fd = -1; }
    if (wake_fd >= 0) { close(wake_fd); wake_fd = -1; }
    __atomic_store_n(&server_started, false, __ATOMIC_RELAXED);
    server_starting = false;
    server_lock = PTHREAD_MUTEX_INITIALIZER;
    server_cv = PTHREAD_COND_INITIALIZER;
    disp_mu = PTHREAD_MUTEX_INITIALIZER;
    disp_cv = PTHREAD_COND_INITIALIZER;
    disp_head = disp_tail = disp_retired = nullptr;
    disp_started = 0;
    disp_spawning = 0;
    disp_idle = 0;
    disp_claimed = 0;
    __atomic_store_n(&disp_need_respawn, false, __ATOMIC_RELAXED);
}
void orpc_server_register_atfork(void)
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, [] { pthread_atfork(nullptr, nullptr, orpc_server_atfork_child); });
}
void disp_drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&disp_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
    tt::UnwindUndo repush(nullptr, [](void *p) {
        auto *rem = static_cast<DispJob *>(p);
        if (!rem) return;
        DispJob *tail = rem;
        while (tail->next) tail = tail->next;
        DispJob *h = __atomic_load_n(&disp_retired, __ATOMIC_RELAXED);
        do { tail->next = h; }
        while (!__atomic_compare_exchange_n(&disp_retired, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }, /*at_end=*/true);
    DispJob *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&disp_retired, (DispJob *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        DispJob *cur = list;
        {
            tt::NoStop ns;
            list = cur->next;
            cur->next = nullptr;
            repush.held(list);
        }
        delete cur;
    }
    repush.end();
}
bool disp_unlink_locked(DispJob *target)
{
    DispJob *prev = nullptr;
    for (DispJob *cur = disp_head; cur; prev = cur, cur = cur->next) {
        if (cur == target) {
            if (prev) prev->next = cur->next; else disp_head = cur->next;
            if (disp_tail == cur) disp_tail = prev;
            cur->next = nullptr;
            return true;
        }
    }
    return false;
}
void disp_worker_unwind(void *p)
{
    uintptr_t mode = (uintptr_t)p;
    if (!mode) return;
    tt::PlainLock lk(disp_mu);
    if (mode == 4) {
        if (disp_spawning > 0) disp_spawning--;
    } else {
        if (mode == 2) {
            if (disp_claimed > 0) disp_claimed--; else if (disp_idle > 0) disp_idle--;
        }
        if (disp_started > 0) disp_started--;
    }
    if (disp_head && disp_idle == 0 && disp_claimed == 0 && disp_spawning == 0 &&
        !__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) && !tt_process_is_terminating()) {
        __atomic_store_n(&disp_need_respawn, true, __ATOMIC_RELEASE);
        tt_retire_drain_mark(&g_orpc_retire_drain_hook);
    }
    pthread_cond_broadcast(&disp_cv);
}
void disp_job_unwind(void *p)
{
    auto *j = static_cast<DispJob *>(p);
    if (!j) return;
    if (j->fd >= 0) { close(j->fd); j->fd = -1; }
    if (!tt_unwind_ending) tt_com_set_dispatcher_mta(false);
    DispJob *h = __atomic_load_n(&disp_retired, __ATOMIC_RELAXED);
    do { j->next = h; }
    while (!__atomic_compare_exchange_n(&disp_retired, &h, j, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_orpc_retire_drain_hook);
}
DWORD WINAPI dispatcher_worker(void *)
{
    tt_own_thread own;
    tt::UnwindUndo worker_undo((void *)4, disp_worker_unwind, /*at_end=*/true);
    tt::UnwindUndo job_undo((void *)nullptr, disp_job_unwind, /*at_end=*/true);
    {
        tt::SysvScopedLock lk(disp_mu);
        if (disp_spawning > 0) disp_spawning--;
        disp_started++;
        worker_undo.held((void *)1);
    }
    for (;;) {
        DispJob *cur = nullptr;
        {
            tt::SysvScopedLock lk(disp_mu);
            int64_t idle_deadline_ns = -1;
            while (!disp_head) {
                if (disp_idle >= ORPC_DISP_IDLE_CAP ||
                    __atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) ||
                    tt_process_is_terminating()) {
                    disp_started--;
                    job_undo.end();
                    worker_undo.end();
                    return 0;
                }
                if (idle_deadline_ns < 0) {
                    tt_host_time t = tt_host_clock(CLOCK_MONOTONIC);
                    idle_deadline_ns = (t.sec + ORPC_DISP_IDLE_SEC) * 1000000000LL + t.nsec;
                }
                disp_idle++;
                worker_undo.held((void *)2);
                bool woke = tt_cond_wait_look(&disp_cv, &disp_mu, idle_deadline_ns);
                if (disp_claimed > 0) disp_claimed--; else if (disp_idle > 0) disp_idle--;
                worker_undo.held((void *)1);
                if (!disp_head && (!woke ||
                                   __atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) ||
                                   tt_process_is_terminating())) {
                    disp_started--;
                    job_undo.end();
                    worker_undo.end();
                    return 0;
                }
            }
            cur = disp_head;
            disp_head = cur->next;
            if (!disp_head) disp_tail = nullptr;
            cur->next = nullptr;
            job_undo.held(cur);
        }
        {
            tt_program_call pc;
            if (cur->is_died) {
                client_died(cur->pid);
            } else {
                tt_com_set_dispatcher_mta(true);
                Conn c; c.fd = cur->fd;
                serve(c, cur->pid);
                tt::NoStop ns;
                int fd = cur->fd;
                cur->fd = -1;
                if (fd >= 0) close(fd);
                tt_com_set_dispatcher_mta(false);
                job_undo.held(nullptr);
            }
        }
        if (cur->is_died) {
            tt::NoStop ns;
            job_undo.held(nullptr);
        }
        delete cur;
        if (tt_com_thread_dirty()) {
            /* Guest COM code left per-thread COM/OLE/spy state behind: retire so tt_com_thread_exit() cleans it. */
            bool mark_respawn = false;
            {
                tt::SysvScopedLock lk(disp_mu);
                disp_started--;
                if (disp_head && disp_idle == 0 && disp_claimed == 0 && disp_spawning == 0 &&
                    !__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) && !tt_process_is_terminating()) {
                    __atomic_store_n(&disp_need_respawn, true, __ATOMIC_RELEASE);
                    mark_respawn = true;
                }
                job_undo.end();
                worker_undo.end();
            }
            if (mark_respawn) tt_retire_drain_mark(&g_orpc_retire_drain_hook);
            return 0;
        }
    }
}
void orpc_disp_respawn_if_needed()
{
    bool do_spawn = false;
    {
        tt::SysvScopedLock lk(disp_mu);
        if (disp_head && disp_idle == 0 && disp_claimed == 0 && disp_spawning == 0 &&
            !__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) && !tt_process_is_terminating()) {
            disp_spawning++;
            do_spawn = true;
        }
    }
    if (!do_spawn) return;
    tt::NoStop ns;
    DWORD err = 0;
    HANDLE th = tt_thread_create_internal(256 << 10, dispatcher_worker, nullptr, 0, nullptr, &err);
    if (th) {
        if (tt_object *tobj = tt_handle_get(th, TT_OBJ_THREAD)) {
            tt_handle_close_if(th, tobj);
            tt_object_release(tobj);
        }
        return;
    }
    tt::SysvScopedLock lk(disp_mu);
    if (disp_spawning > 0) disp_spawning--;
}
bool orpc_disp_submit(DispJob *j)
{
    orpc_server_register_atfork();
    disp_drain_retired();
    j->next = nullptr;
    bool need_spawn = false;
    {
        tt::SysvScopedLock lk(disp_mu);
        if (__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) || tt_process_is_terminating())
            return false;
        if (disp_tail) disp_tail->next = j; else disp_head = j;
        disp_tail = j;
        if (disp_idle > 0) {
            disp_idle--;
            disp_claimed++;
            pthread_cond_signal(&disp_cv);
            return true;
        }
        disp_spawning++;
        need_spawn = true;
    }
    if (!need_spawn) return true;
    tt::NoStop ns;
    DWORD err = 0;
    HANDLE th = tt_thread_create_internal(256 << 10, dispatcher_worker, nullptr, 0, nullptr, &err);
    if (th) {
        if (tt_object *tobj = tt_handle_get(th, TT_OBJ_THREAD)) {
            tt_handle_close_if(th, tobj);
            tt_object_release(tobj);
        }
        return true;
    }
    tt::SysvScopedLock lk(disp_mu);
    if (disp_spawning > 0) disp_spawning--;
    return !disp_unlink_locked(j);
}
/* a dead client's references go on a pooled worker: releasing them may wait for an STA that does not
 * pump right now, and the listener must go on accepting connections meanwhile (review 103 F10) */
void client_died_async(DWORD pid)
{
    DispJob *j = new (std::nothrow) DispJob{ -1, pid, true, nullptr };
    if (!j || !orpc_disp_submit(j)) {
        delete j;
        client_died(pid);
    }
}
void watch_client(DWORD pid)
{
    if (!pid || pid == TABLE_BUCKET || pid == (DWORD)getpid()) return;
    {
        tt::SysvScopedLock l(server_lock);
        for (Watch &w : watches) if (w.pid == pid) return;
        int fd = (int)syscall(434 /* pidfd_open */, (pid_t)pid, 0);
        if (fd >= 0) {
            fcntl(fd, F_SETFD, FD_CLOEXEC);
            if (!tt::try_vec_grow(watches, watches.size() + 1)) { close(fd); return; }
            watches.push_back({ pid, fd });
            efd_signal(wake_fd);
            return;
        }
        if (errno != ESRCH) return;
    }
    client_died_async(pid);   /* gone already: its references would never expire (review 103 F11) */
}

DWORD WINAPI listener_thread(void *)
{
    std::vector<pollfd> pf;
    std::vector<DWORD> pids;
    for (;;) {
        if (__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) || tt_process_is_terminating()) return 0;
        pf.clear();
        pids.clear();
        if (!tt::try_vec_grow(pf, 2u)) { usleep(100000); continue; }
        pf.push_back({ listen_fd, POLLIN, 0 });
        pf.push_back({ wake_fd, POLLIN, 0 });
        {
            tt::SysvScopedLock l(server_lock);
            size_t need = 0;
            if (!__builtin_add_overflow(watches.size(), (size_t)2u, &need) &&
                tt::try_vec_grow(pf, need) && tt::try_vec_grow(pids, watches.size())) {
                for (Watch &w : watches) { pf.push_back({ w.fd, POLLIN, 0 }); pids.push_back(w.pid); }
            } else {
                for (Watch &w : watches) {
                    if (!tt::try_vec_grow(pf, pf.size() + 1u) || !tt::try_vec_grow(pids, pids.size() + 1u)) break;
                    pf.push_back({ w.fd, POLLIN, 0 });
                    pids.push_back(w.pid);
                }
            }
        }
        int r;
        { tt_known_wait known; r = poll(pf.data(), pf.size(), -1); }
        if (r < 0) { if (errno == EINTR) continue; return 0; }
        if (pf[1].revents) efd_drain(wake_fd);
        for (size_t i = 2; i < pf.size(); i++) {
            if (!pf[i].revents) continue;
            DWORD pid = pids[i - 2];
            {
                tt::SysvScopedLock l(server_lock);
                for (size_t k = 0; k < watches.size(); k++) if (watches[k].pid == pid) { close(watches[k].fd); watches[k] = watches.back(); watches.pop_back(); break; }
            }
            client_died_async(pid);
        }
        if (!(pf[0].revents & POLLIN)) continue;
        int fd = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (fd < 0) { if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) usleep(100000); continue; }   /* out of fds: the socket stays readable, no spin */
        struct ucred cr; socklen_t cl = sizeof cr;
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &cl) || cr.uid != getuid()) { close(fd); continue; }   /* the same user only */
        DispJob *j = new (std::nothrow) DispJob{ fd, (DWORD)cr.pid, false, nullptr };
        if (!j || !orpc_disp_submit(j)) { close(fd); delete j; continue; }
    }
}
static void server_start_undo(void *p)
{
    if (!p) return;
    tt::PlainLock l(server_lock);
    if (wake_fd >= 0) { close(wake_fd); wake_fd = -1; }
    if (listen_fd >= 0) { close(listen_fd); listen_fd = -1; }
    server_starting = false;
    pthread_cond_broadcast(&server_cv);
}
bool ensure_server(void)
{
    if (__atomic_load_n(&server_started, __ATOMIC_ACQUIRE)) return true;
    if (!com_ok()) return false;
    orpc_server_register_atfork();
    std::string path;
    int fd = -1;
    tt::UnwindUndo start_u(nullptr, server_start_undo, /*at_end=*/true);
    bool started = false;
    {
        tt::SysvScopedLock l(server_lock);
        while (server_starting && !server_started) tt_cond_wait_look(&server_cv, &server_lock);
        if (server_started) return true;
        path = sock_path((DWORD)getpid());
        struct sockaddr_un sa;
        if (!sock_addr((DWORD)getpid(), &sa)) { tt_log("COM: cannot reach %s\n", path.c_str()); return false; }
        fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        unlink(path.c_str());   /* a dead process's socket with our (reused) pid */
        bool bound = fd >= 0 && !bind(fd, (sockaddr *)&sa, sizeof sa);
        if (!bound || listen(fd, 64)) {
            int e = errno;
            if (fd >= 0) close(fd);
            if (bound) unlink(path.c_str());
            tt_log("COM: cannot listen on %s: %s\n", path.c_str(), strerror(e));
            return false;
        }
        listen_fd = fd;
        wake_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        server_starting = true;
        start_u.held((void *)1);
        {
            tt::NoStop ns;
            l.unlock();
            DWORD err;   /* unlocked: never spawn thread or close handles under server_lock */
            HANDLE t = tt_thread_create_internal(256 << 10, listener_thread, nullptr, 0, nullptr, &err);
            if (!t) {
                tt::SysvScopedLock l2(server_lock);
                start_u.end();
                if (wake_fd >= 0) { close(wake_fd); wake_fd = -1; }
                if (listen_fd >= 0) { close(listen_fd); listen_fd = -1; }
                server_starting = false;
                pthread_cond_broadcast(&server_cv);
            } else {
                {
                    tt::SysvScopedLock l2(server_lock);
                    start_u.end();
                    server_starting = false;
                    __atomic_store_n(&server_started, true, __ATOMIC_RELEASE);
                    pthread_cond_broadcast(&server_cv);
                }
                if (tt_object *tobj = tt_handle_get(t, TT_OBJ_THREAD)) {
                    tt_handle_close_if(t, tobj);
                    tt_object_release(tobj);
                }
                started = true;
            }
        }
    }
    if (!started) {
        unlink(path.c_str());
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------ the client side: connections */

struct TConn { DWORD pid; Conn c; bool busy = false; bool dead = false; LONG refs = 1; TConn *next_retired = nullptr; };
void tconn_unref(TConn *c);
struct TConns {
    std::vector<TConn *> v;
    tt::TryBuf buf;
    bool buf_busy = false;
    ~TConns() { for (TConn *c : v) tconn_unref(c); }
};
void retire_tconn_at_end(TConn *c)
{
    TConn *h = __atomic_load_n(&g_retired_tconns, __ATOMIC_RELAXED);
    do { c->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_tconns, &h, c, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_orpc_retire_drain_hook);
}
void tconn_unref(TConn *c)
{
    if (!c) return;
    if (__atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        if (c->c.fd >= 0) close(c->c.fd);
        delete c;
    }
}
void orpc_drain_retired(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_jobs, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&g_retired_apts, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&g_retired_tconns, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&disp_retired, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&disp_need_respawn, __ATOMIC_ACQUIRE), 1))
        return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_orpc_retire_drain_hook);
        return;
    }
    disp_drain_retired();
    if (__atomic_exchange_n(&disp_need_respawn, false, __ATOMIC_ACQ_REL))
        orpc_disp_respawn_if_needed();
    tt::UnwindUndo repush_jobs(nullptr, [](void *p) {
        auto *rem = static_cast<Job *>(p);
        if (!rem) return;
        Job *tail = rem;
        while (tail->next_retired) tail = tail->next_retired;
        Job *h = __atomic_load_n(&g_retired_jobs, __ATOMIC_RELAXED);
        do { tail->next_retired = h; }
        while (!__atomic_compare_exchange_n(&g_retired_jobs, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_orpc_retire_drain_hook);
    }, /*at_end=*/true);
    tt::UnwindUndo repush_apts(nullptr, [](void *p) {
        auto *rem = static_cast<Apt *>(p);
        if (!rem) return;
        Apt *tail = rem;
        while (tail->next_retired) tail = tail->next_retired;
        Apt *h = __atomic_load_n(&g_retired_apts, __ATOMIC_RELAXED);
        do { tail->next_retired = h; }
        while (!__atomic_compare_exchange_n(&g_retired_apts, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_orpc_retire_drain_hook);
    }, /*at_end=*/true);
    tt::UnwindUndo repush_conns(nullptr, [](void *p) {
        auto *rem = static_cast<TConn *>(p);
        if (!rem) return;
        TConn *tail = rem;
        while (tail->next_retired) tail = tail->next_retired;
        TConn *h = __atomic_load_n(&g_retired_tconns, __ATOMIC_RELAXED);
        do { tail->next_retired = h; }
        while (!__atomic_compare_exchange_n(&g_retired_tconns, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_orpc_retire_drain_hook);
    }, /*at_end=*/true);
    Job *jlist = nullptr;
    Apt *alist = nullptr;
    TConn *clist = nullptr;
    {
        tt::NoStop ns;
        jlist = __atomic_exchange_n(&g_retired_jobs, (Job *)nullptr, __ATOMIC_ACQ_REL);
        repush_jobs.held(jlist);
        alist = __atomic_exchange_n(&g_retired_apts, (Apt *)nullptr, __ATOMIC_ACQ_REL);
        repush_apts.held(alist);
        clist = __atomic_exchange_n(&g_retired_tconns, (TConn *)nullptr, __ATOMIC_ACQ_REL);
        repush_conns.held(clist);
    }
    while (jlist) {
        Job *cur = jlist;
        {
            tt::NoStop ns;
            jlist = cur->next_retired;
            repush_jobs.held(jlist);
            cur->next_retired = nullptr;
        }
        delete cur;
    }
    repush_jobs.end();
    while (clist) {
        TConn *cur = clist;
        {
            tt::NoStop ns;
            clist = cur->next_retired;
            repush_conns.held(clist);
            cur->next_retired = nullptr;
        }
        if (cur->c.fd >= 0) close(cur->c.fd);
        delete cur;
    }
    repush_conns.end();
    while (alist) {
        Apt *cur = alist;
        {
            tt::NoStop ns;
            alist = cur->next_retired;
            repush_apts.held(alist);
            cur->next_retired = nullptr;
        }
        apt_free(cur);
    }
    repush_apts.end();
}
tt::FiberObj<TConns> tconns_tls;
TConns *tconns_here(void) { return tconns_tls.get(); }
TConn *conn_to(DWORD pid)
{
    if (!com_ok()) return nullptr;
    TConns *t = tconns_here();
    if (!t) return nullptr;
    for (size_t i = 0; i < t->v.size(); ) {
        if (__atomic_load_n(&t->v[i]->dead, __ATOMIC_ACQUIRE)) {
            TConn *dc = t->v[i];
            t->v[i] = t->v.back(); t->v.pop_back();
            tconn_unref(dc);
        } else ++i;
    }
    for (TConn *c : t->v) if (c->pid == pid && !c->busy) return c;
    struct sockaddr_un sa;
    if (!sock_addr(pid, &sa)) return nullptr;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return nullptr;
    int cr_conn;
    do { cr_conn = connect(fd, (sockaddr *)&sa, sizeof sa); } while (cr_conn < 0 && errno == EINTR);
    if (cr_conn < 0) { close(fd); return nullptr; }
    struct ucred cr; socklen_t cl = sizeof cr;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &cl) || cr.uid != getuid()) { close(fd); return nullptr; }
    TConn *c = new (std::nothrow) TConn{ pid, {} };
    if (!c) { close(fd); return nullptr; }
    c->c.fd = fd;
    if (!tt::try_vec_grow(t->v, t->v.size() + 1)) { close(fd); delete c; return nullptr; }
    t->v.push_back(c);
    return c;
}
void conn_drop(TConn *c)
{
    if (!c) return;
    __atomic_store_n(&c->dead, true, __ATOMIC_RELEASE);
    TConns *t = tconns_tls.peek();
    if (!t) return;
    for (size_t i = 0; i < t->v.size(); i++) if (t->v[i] == c) { t->v[i] = t->v.back(); t->v.pop_back(); tconn_unref(c); return; }
}
void conn_release(TConn *c)
{
    if (!c) return;
    c->busy = false;
    TConns *t = tconns_tls.peek();
    if (t) {
        for (TConn *o : t->v) if (o != c && o->pid == c->pid && !o->busy && !__atomic_load_n(&o->dead, __ATOMIC_ACQUIRE)) { conn_drop(c); break; }
    }
    tconn_unref(c);
}
struct ConnGuard {
    TConn *c = nullptr;
    ~ConnGuard() { conn_release(c); }
    void release() { conn_release(c); c = nullptr; }
};
TT_GUID(IID_IErrorInfo_orpc, 0x1CF2B120, 0x547D, 0x101B, 0x8E, 0x65, 0x08, 0x00, 0x2B, 0x2B, 0xD1, 0x19);
void ei_put_bstr(Wr &w, WCHAR *b)
{
    if (!b) { w.v<int32_t>(-1); return; }
    uint32_t n = tt_SysStringLen(b);
    if (n > (uint32_t)(INT32_MAX / sizeof(WCHAR))) n = (uint32_t)(INT32_MAX / sizeof(WCHAR));
    w.v<int32_t>((int32_t)n);
    if (n) w.put(b, (size_t)n * sizeof(WCHAR));
}
bool ei_get_wstr(Rd &r, std::u16string &out, bool &present)
{
    int32_t n = r.v<int32_t>();
    if (r.err < 0) return false;
    if (n < 0) { present = false; out.clear(); return true; }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes) || (size_t)(r.e - r.p) < bytes) {
        r.err = (HRESULT)0x800706F7;
        return false;
    }
    present = true;
    if (bytes) {
        void *probe = malloc(bytes + sizeof(WCHAR));
        if (!probe) { r.err = E_OUTOFMEMORY; return false; }
        free(probe);
    }
    out.resize((size_t)n);
    if (n) r.get(out.data(), bytes);
    return r.err >= 0;
}
void ei_write_wire(Wr &w, tt::IUnknown *u)
{
    if (!u || !tt_probe_com_slots(u, { 0 }, false)) { w.v<uint8_t>(0); return; }
    tt_orpc_ei::IErrorInfo_ *ei = nullptr;
    HRESULT qhr;
    GUID giid = IID_IErrorInfo_orpc;
    { tt::AppCall app; qhr = u->QueryInterface(giid, (void **)&ei); }
    if (qhr < 0 || !ei) { w.v<uint8_t>(0); return; }
    if (!tt_probe_com_slots(ei, { 2, 3, 4, 5, 6, 7 }, false)) {
        safe_release(ei);
        w.v<uint8_t>(0);
        return;
    }
    GUID g{};
    WCHAR *src = nullptr, *desc = nullptr, *help = nullptr;
    DWORD ctx = 0;
    auto free_bstr = [](void *p) { tt_SysFreeString(static_cast<WCHAR *>(p)); };
    {
        tt::CallRefs refs;
        refs.hold(ei, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
        { tt::AppCall app; if (ei->GetGUID(&g) < 0) g = {}; }
        { tt::AppCall app; if (ei->GetSource(&src) < 0) src = nullptr; }
        if (src) refs.hold(src, free_bstr);
        { tt::AppCall app; if (ei->GetDescription(&desc) < 0) desc = nullptr; }
        if (desc) refs.hold(desc, free_bstr);
        { tt::AppCall app; if (ei->GetHelpFile(&help) < 0) help = nullptr; }
        if (help) refs.hold(help, free_bstr);
        { tt::AppCall app; if (ei->GetHelpContext(&ctx) < 0) ctx = 0; }
        refs.undo(ei);
        w.v<uint8_t>(1);
        w.v(g);
        w.v(ctx);
        ei_put_bstr(w, src);
        ei_put_bstr(w, desc);
        ei_put_bstr(w, help);
    }
}
void ei_read_and_set(Rd &r)
{
    if (r.e - r.p < 1) { tt_com_ei_set(nullptr); return; }
    uint8_t has = r.v<uint8_t>();
    if (!has || r.err < 0) { tt_com_ei_set(nullptr); return; }
    GUID g = r.v<GUID>();
    DWORD ctx = r.v<DWORD>();
    std::u16string src, desc, help;
    bool has_src = false, has_desc = false, has_help = false;
    if (r.err < 0 || !ei_get_wstr(r, src, has_src) || !ei_get_wstr(r, desc, has_desc) || !ei_get_wstr(r, help, has_help)) {
        tt_com_ei_set(nullptr);
        return;
    }
    typedef HRESULT (WINAPI *cei_t)(void **);
    cei_t fn_p = ORPC_FN("oleaut32", "CreateErrorInfo", cei_t);
    tt_orpc_ei::ICreateErrorInfo_ *cei = nullptr;
    if (!fn_p || fn_p((void **)&cei) < 0 || !cei) { tt_com_ei_set(nullptr); return; }
    cei->SetGUID(&g);
    if (has_src) cei->SetSource((const WCHAR *)src.c_str());
    if (has_desc) cei->SetDescription((const WCHAR *)desc.c_str());
    if (has_help) cei->SetHelpFile((const WCHAR *)help.c_str());
    cei->SetHelpContext(ctx);
    tt::IUnknown *ei = nullptr;
    GUID giid = IID_IErrorInfo_orpc;
    if (cei->QueryInterface(giid, (void **)&ei) >= 0 && ei) {
        tt_com_ei_set(ei);
        safe_release(ei);
    } else {
        tt_com_ei_set(nullptr);
    }
    safe_release(cei);
}
/* the messages other threads sent to this one (PeekMessage with PM_QS_SENDMESSAGE handles only those) */
void pump_sent(void)
{
    typedef BOOL (WINAPI *peek_t)(void *, HWND, UINT, UINT, UINT);
    peek_t peek = ORPC_FN("user32", "PeekMessageW", peek_t);
    struct { HWND h; UINT m; WPARAM w; LPARAM l; DWORD t; LONG x, y; DWORD priv; } msg;
    peek(&msg, nullptr, 0, 0, 0 /* PM_NOREMOVE */ | 0x00400000 /* PM_QS_SENDMESSAGE */);
}
/* the record a wait of this thread needs: none is made while no other thread can call into it or send to it (no message
 * queue), nor with a region lock held (the launch lock: what is handled meanwhile runs the program's code) */
Apt *sta_for_wait(void) { return my_apt || tt_nosuspend || !tt::can_get_sent_messages() ? my_apt : sta_here(); }
/* a request and its reply; an STA thread runs calls into its apartment while it waits */
HRESULT rpc(DWORD pid, Wr &w, uint32_t type, uint64_t oid, const GUID &iid, uint32_t method, uint32_t aux, Hdr *rh, Rd *rr, TConn **used)
{
    if (w.err < 0) return w.err;
    if ((type == M_CALL || type == M_GETCLASS || type == M_QI) && tt_com_in_input_sync_call())
        return (HRESULT)0x8001010Du; /* RPC_E_CANTCALLOUT_ININPUTSYNCCALL */
    TConn *c = conn_to(pid);
    if (!c) return RPC_S_SERVER_UNAVAILABLE_;
    tt::UnwindUndo conn_undo(nullptr, [](void *p) { if (p) { conn_drop((TConn *)p); tconn_unref((TConn *)p); } });
    tt::UnwindUndo conn_end(nullptr, [](void *p) {
        if (!tt_unwind_ending || !p) return;
        TConn *tc = (TConn *)p;
        __atomic_store_n(&tc->dead, true, __ATOMIC_RELEASE);
        int fd = __atomic_load_n(&tc->c.fd, __ATOMIC_ACQUIRE);
        if (fd >= 0) shutdown(fd, SHUT_RDWR);
        if (__atomic_sub_fetch(&tc->refs, 1, __ATOMIC_ACQ_REL) == 0)
            retire_tconn_at_end(tc);
    }, /*at_end=*/true);
    {
        tt::NoStop ns;
        __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL);
        c->busy = true;
        conn_undo.held(c);
        conn_end.held(c);
    }
    if (!send_msg(c->c.fd, w, type, oid, iid, method, aux, 0)) {
        { tt::NoStop ns; conn_end.end(); conn_undo.end(); }
        conn_drop(c); tconn_unref(c);
        return RPC_S_SERVER_UNAVAILABLE_;
    }
    Apt *a = sta_for_wait();   /* bug (SCM-1): one that had exported nothing handled no sent messages */
    if (a && c->c.buf.size() == c->c.used) {
        /* Windows' modal loop: incoming COM calls and messages other threads send to this thread's windows
         * run while it waits (bug, review 103 F10: a SendMessage to the waiting STA deadlocked). A sent
         * message wakes the apartment's eventfd too (tt_thread_wake). */
        tt_thread *me = tt_current();
        tt::UnwindUndo wait_undo(nullptr, [](void *p) {
            if (!p) return;
            Apt *ap = (Apt *)p;
            tt_thread *cur = tt_current();
            bool do_free = false, clear_wake = false;
            {
                tt::SysvScopedLock lk(ap->lock);
                if (!--ap->waits) {
                    clear_wake = !ap->free_pending;
                    do_free = ap->free_pending;
                }
            }
            if (clear_wake && cur) __atomic_store_n(&cur->msg_wake_fd1, 0, __ATOMIC_SEQ_CST);
            if (do_free) apt_free(ap);
        });
        tt::UnwindUndo wait_end(nullptr, apt_wait_leave_end, /*at_end=*/true);
        bool has_q = false;
        {
            tt::SysvScopedLock lk(a->lock);
            if (me) __atomic_store_n(&me->msg_wake_fd1, a->efd + 1, __ATOMIC_SEQ_CST);
            a->waits++;
            has_q = !a->free_pending && !a->q.empty();
            wait_undo.held(a);
            wait_end.held(a);
        }
        if (has_q) drain(a, true);
        pump_sent();   /* those sent before the eventfd was set woke nobody */
        for (;;) {
            /* an incoming call may end the apartment (CoUninitialize): its eventfd is not polled then, and
             * the record stays until this wait is over (review 103 R4) */
            bool live = !__atomic_load_n(&a->free_pending, __ATOMIC_ACQUIRE);
            pollfd pf[2] = { { c->c.fd, POLLIN, 0 }, { live ? a->efd : -1, POLLIN, 0 } };
            if (poll(pf, 2, -1) < 0) { if (errno == EINTR) continue; break; }
            if (live && pf[1].revents) { drain(a, true); pump_sent(); }
            if (pf[0].revents) break;
        }
        bool do_free = false, clear_wake = false;
        {
            tt::SysvScopedLock lk(a->lock);
            wait_end.end();
            wait_undo.end();
            if (!--a->waits) {
                clear_wake = !a->free_pending;
                do_free = a->free_pending;
            }
        }
        if (clear_wake && me) __atomic_store_n(&me->msg_wake_fd1, 0, __ATOMIC_SEQ_CST);
        if (do_free) apt_free(a);
    }
    if (!read_msg(c->c, rh, rr)) {
        { tt::NoStop ns; conn_end.end(); conn_undo.end(); }
        conn_drop(c); tconn_unref(c);
        return RPC_S_SERVER_UNAVAILABLE_;
    }
    { tt::NoStop ns; conn_end.end(); conn_undo.end(); }
    if (used && rh->status >= 0) *used = c;
    else {
        conn_release(c);
        if (rr) rr->p = rr->e = nullptr;
    }
    return rh->status;
}
void oneway(DWORD pid, uint32_t type, uint64_t oid, uint32_t method, uint32_t aux)
{
    TConn *c = conn_to(pid);
    if (!c) return;
    Wr w; msg_start(w);
    if (!send_msg(c->c.fd, w, type, oid, IID_IUnknown, method, aux, 0)) conn_drop(c);
}

/* ------------------------------------------------------------------ proxies */

struct ProxyMgr;
struct ClientChannel;
/* an interface of a proxy/stub DLL: ndr_itf is the DLL's proxy (aggregated by the manager), ndr_buf its IRpcProxyBuffer */
struct ProxyItf { void **vtbl; ProxyMgr *mgr; const Iface *desc; GUID iid; void *ndr_itf = nullptr; tt::IUnknown *ndr_buf = nullptr; ClientChannel *chan = nullptr; };
struct ProxyMgr { void **vtbl; LONG refs; DWORD pid; uint64_t oid; long apt; pthread_mutex_t lock; std::vector<ProxyItf *> itfs; bool disconnected = false; bool remote_released = false; ProxyMgr *disc_next = nullptr; };
struct ProxyKey {
    DWORD pid;
    uint64_t oid;
    intptr_t apt;
    bool operator==(const ProxyKey &o) const { return pid == o.pid && oid == o.oid && apt == o.apt; }
};
struct ProxyKeyHash {
    size_t operator()(const ProxyKey &k) const noexcept
    {
        uint64_t h = k.oid ^ ((uint64_t)k.pid * 0x9E3779B97F4A7C15ull) ^ ((uint64_t)k.apt * 0xBF58476D1CE4E5B9ull);
        h ^= h >> 30; h *= 0xBF58476D1CE4E5B9ull; h ^= h >> 27;
        return (size_t)h;
    }
};
pthread_mutex_t prox_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<ProxyKey, ProxyMgr *, ProxyKeyHash> proxies;   /* under prox_lock */
pthread_mutex_t proxy_ptr_lock = PTHREAD_MUTEX_INITIALIZER;       /* leaf lock: maps live ProxyMgr/ProxyItf pointers -> ProxyMgr */
std::unordered_map<const void *, ProxyMgr *> live_proxy_ptrs;

bool mgr_try_addref(ProxyMgr *m)
{
    LONG cur = __atomic_load_n(&m->refs, __ATOMIC_ACQUIRE);
    while (cur > 0) {
        if (__atomic_compare_exchange_n(&m->refs, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return true;
    }
    return false;
}
ProxyMgr *acquire_live_proxy(const void *ptr)
{
    if (!ptr) return nullptr;
    tt::SysvScopedLock l(proxy_ptr_lock);
    auto it = live_proxy_ptrs.find(ptr);
    if (it == live_proxy_ptrs.end()) return nullptr;
    return mgr_try_addref(it->second) ? it->second : nullptr;
}
ULONG mgr_addref(ProxyMgr *m) { return (ULONG)__atomic_add_fetch(&m->refs, 1, __ATOMIC_ACQ_REL); }
WINAPI __attribute__((noinline, cold, noipa)) ULONG mgr_release_slow(ProxyMgr *m)
{
    {
        tt::SysvScopedLock l(prox_lock);   /* the last reference: no import may find it meanwhile */
        if (__atomic_sub_fetch(&m->refs, 1, __ATOMIC_ACQ_REL)) return (ULONG)m->refs;
        auto it = proxies.find(ProxyKey{ m->pid, m->oid, m->apt });
        if (it != proxies.end() && it->second == m) proxies.erase(it);
    }
    {
        tt::SysvScopedLock pl(proxy_ptr_lock);
        live_proxy_ptrs.erase(m);
        for (ProxyItf *p : m->itfs) {
            live_proxy_ptrs.erase(p);
            if (p->ndr_itf) live_proxy_ptrs.erase(p->ndr_itf);
        }
    }
    if (!__atomic_exchange_n(&m->remote_released, true, __ATOMIC_ACQ_REL)) {
        Wr w; msg_start(w); Hdr rh; Rd rr;
        rpc(m->pid, w, M_RELEASE_SYNC, m->oid, IID_IUnknown, (DWORD)getpid(), 1, &rh, &rr, nullptr);
    }
    for (ProxyItf *p : m->itfs) {
        if (p->ndr_buf) { safe_disconnect(p->ndr_buf); safe_release(p->ndr_buf); }   /* Disconnect */
        if (p->chan) safe_release(reinterpret_cast<tt::IUnknown *>(p->chan));
        delete p;
    }
    pthread_mutex_destroy(&m->lock);
    delete m;
    return 0;
}
inline __attribute__((always_inline)) ULONG mgr_release(ProxyMgr *m)
{
    LONG n = __atomic_load_n(&m->refs, __ATOMIC_ACQUIRE);
    while (n > 1) if (__atomic_compare_exchange_n(&m->refs, &n, n - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return (ULONG)(n - 1);
    return mgr_release_slow(m);
}
HRESULT WINAPI mgr_qi(ProxyMgr *m, const GUID &iid, void **out);
HRESULT ndr_proxy(ProxyMgr *m, const Iface *d, const GUID &iid, void **out);
}
tt::IUnknown *tt_ndr_proxy_outer(void *itf);   /* src/rpcproxy.cpp */
namespace {

HRESULT WINAPI TT_NOSP pitf_qi(ProxyItf *p, const GUID &iid, void **out) { return mgr_qi(p->mgr, iid, out); }
ULONG WINAPI pitf_addref(ProxyItf *p) { return mgr_addref(p->mgr); }
ULONG WINAPI TT_NOSP pitf_release(ProxyItf *p) { return mgr_release(p->mgr); }
HRESULT WINAPI TT_NOSP ident_qi(ProxyMgr *m, const GUID &iid, void **out) { return mgr_qi(m, iid, out); }
ULONG WINAPI ident_addref(ProxyMgr *m) { return mgr_addref(m); }
ULONG WINAPI TT_NOSP ident_release(ProxyMgr *m) { return mgr_release(m); }
void *ident_vtbl[3] = { (void *)ident_qi, (void *)ident_addref, (void *)ident_release };
}

extern "C" char tt_orpc_thunks[];
#if TT_64
asm(".text\n.p2align 4\n.globl tt_orpc_thunks\ntt_orpc_thunks:\n"
    ".set i, 0\n.rept 1024\n.p2align 4\nmovl $i, %eax\njmp tt_orpc_proxy_entry\n.set i, i+1\n.endr\n"
    ".p2align 4\ntt_orpc_proxy_entry:\n"
    "movq %rcx, 8(%rsp)\nmovq %rdx, 16(%rsp)\nmovq %r8, 24(%rsp)\nmovq %r9, 32(%rsp)\n"
    "pushq %rbp\nmovq %rsp, %rbp\nsubq $64, %rsp\nandq $-16, %rsp\n"
    "movq %xmm0, -32(%rbp)\nmovq %xmm1, -24(%rbp)\nmovq %xmm2, -16(%rbp)\nmovq %xmm3, -8(%rbp)\n"
    "movl %eax, %ecx\nleaq 16(%rbp), %rdx\nleaq -32(%rbp), %r8\n"
    "call tt_orpc_proxy_call\nleave\nret\n"
    ".p2align 4\n.globl tt_orpc_invoke\ntt_orpc_invoke:\n"
    "pushq %rbp\nmovq %rsp, %rbp\npushq %rsi\npushq %rdi\n"
    "movq %rcx, %r10\nmovq %rdx, %rsi\nmovq %r8, %rcx\nmovq %rcx, %rax\ncmpq $4, %rax\njae 1f\nmovq $4, %rax\n"
    "1:\nshlq $3, %rax\naddq $15, %rax\nandq $-16, %rax\nsubq %rax, %rsp\nandq $-16, %rsp\n"
    "movq %rsp, %rdi\ncld\nrep movsq\n"
    "movq (%rsp), %rcx\nmovq 8(%rsp), %rdx\nmovq 16(%rsp), %r8\nmovq 24(%rsp), %r9\n"
    "movq %rcx, %xmm0\nmovq %rdx, %xmm1\nmovq %r8, %xmm2\nmovq %r9, %xmm3\n"
    "call *%r10\n"
    "leaq -16(%rbp), %rsp\npopq %rdi\npopq %rsi\npopq %rbp\nret\n");
#else
asm(".text\n.p2align 4\n.globl tt_orpc_thunks\ntt_orpc_thunks:\n"
    ".set i, 0\n.rept 1024\n.p2align 4\nmovl $i, %eax\njmp tt_orpc_proxy_entry\n.set i, i+1\n.endr\n"
    ".p2align 4\ntt_orpc_proxy_entry:\n"
    "pushl %ebp\nmovl %esp, %ebp\nsubl $8, %esp\nandl $-16, %esp\nsubl $4, %esp\n"
    "leal -4(%ebp), %ecx\npushl %ecx\nleal 8(%ebp), %ecx\npushl %ecx\npushl %eax\n"
    "call tt_orpc_proxy_call32\naddl $12, %esp\n"
    "movl -4(%ebp), %ecx\nleave\npopl %edx\naddl %ecx, %esp\njmp *%edx\n"
    ".p2align 4\n.globl tt_orpc_invoke\ntt_orpc_invoke:\n"
    "pushl %ebp\nmovl %esp, %ebp\npushl %esi\npushl %edi\n"
    "movl 16(%ebp), %ecx\nmovl 12(%ebp), %esi\nleal (,%ecx,4), %eax\nsubl %eax, %esp\nandl $-16, %esp\n"
    "movl %esp, %edi\ncld\nrep movsl\n"
    "call *8(%ebp)\n"
    "leal -8(%ebp), %esp\npopl %edi\npopl %esi\npopl %ebp\nret $12\n");
#endif
/* calls fn with the argument frame (x64: n 8-byte slots, the first four also in xmm0-3; i386: n dwords) */
extern "C" uintptr_t WINAPI tt_orpc_invoke(void *fn, const void *slots, size_t n);

namespace {
pthread_mutex_t vtbl_lock = PTHREAD_MUTEX_INITIALIZER;
void **vtbl_for(const Iface *d)
{
    tt::SysvScopedLock l(vtbl_lock);
    if (d->vtbl) return d->vtbl;
    uint32_t n = d->nmethods < 1024 ? d->nmethods : 1024;
    void **v = new (std::nothrow) void *[n < 3 ? 3 : n];
    if (!v) return nullptr;
    v[0] = (void *)pitf_qi; v[1] = (void *)pitf_addref; v[2] = (void *)pitf_release;
    for (uint32_t i = 3; i < n; i++) v[i] = tt_orpc_thunks + 16 * i;
    const_cast<Iface *>(d)->vtbl = v;
    return v;
}
HRESULT WINAPI mgr_qi(ProxyMgr *m, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_POINTER;
    if (g == IID_IUnknown) {
        mgr_addref(m);
        if (!tt::com_poke_ptr_ms(out, m)) { mgr_release(m); return E_POINTER; }
        return S_OK;
    }
    if (__atomic_load_n(&m->disconnected, __ATOMIC_ACQUIRE)) return CO_E_OBJNOTCONNECTED_;
    void *hit = nullptr;
    {
        tt::SysvScopedLock l(m->lock);
        for (ProxyItf *p : m->itfs) if (p->iid == g) { hit = p->ndr_itf ? p->ndr_itf : (void *)p; break; }
    }
    if (hit) {
        mgr_addref(m);
        if (!tt::com_poke_ptr_ms(out, hit)) { mgr_release(m); return E_POINTER; }
        return S_OK;
    }
    const Iface *d = lookup(g);
    if (d && d->ps) return ndr_proxy(m, d, g, out);
    if (!d || !d->proxyable) return E_NOINTERFACE;   /* i386: a method's argument size is unknown */
    mgr_addref(m);
    tt::UnwindUndo mgr_u(m, [](void *p) { mgr_release(static_cast<ProxyMgr *>(p)); });
    Wr w; msg_start(w);
    Hdr h; Rd r;
    HRESULT hr = rpc(m->pid, w, M_QI, m->oid, g, 0, 0, &h, &r, nullptr);
    if (hr < 0) { mgr_u.end(); mgr_release(m); return hr; }
    ProxyItf *p = nullptr;
    {
        tt::SysvScopedLock l(m->lock);
        for (ProxyItf *x : m->itfs) if (x->iid == g) p = x;
        if (!p) {
            if (void **vt = vtbl_for(d)) p = new (std::nothrow) ProxyItf{ vt, m, d, g };
            if (p) {
                bool ok = tt::try_vec_grow(m->itfs, m->itfs.size() + 1);
                if (ok) {
                    tt::SysvScopedLock pl(proxy_ptr_lock);
                    if (live_proxy_ptrs.count(p) || orpc_hash_insert_oom_ok(live_proxy_ptrs)) {
                        m->itfs.push_back(p);
                        live_proxy_ptrs[p] = m;
                    } else {
                        ok = false;
                    }
                }
                if (!ok) { delete p; p = nullptr; }
            }
        }
    }
    if (!p) { mgr_u.end(); mgr_release(m); return E_OUTOFMEMORY; }
    if (!tt::com_poke_ptr_ms(out, p)) {
        mgr_u.end();
        mgr_release(m);
        return E_POINTER;
    }
    mgr_u.end();   /* pin ref becomes the caller's returned reference */
    return S_OK;
}
}

bool orpc::is_proxy(tt::IUnknown *u, DWORD *pid, uint64_t *oid)
{
    if (!u) return false;
    ProxyMgr *m = acquire_live_proxy(u);
    if (!m) {
        if (tt::IUnknown *o = tt_ndr_proxy_outer(u))   /* a proxy/stub DLL's proxy (bug: it was exported as a new object) */
            m = acquire_live_proxy(o);
    }
    if (!m) return false;
    *pid = m->pid; *oid = m->oid;
    mgr_release(m);
    return true;
}

/* ------------------------------------------------------------------ calls: the client half */

namespace {
TT_GUID(IID_ITypeInfo_orpc, 0x00020401, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
bool ptr_to_array(const Type *t) { return t->kind == K_PTR && t->sub->kind == K_CARRAY; }
uintptr_t proxy_call(uint32_t idx, uint8_t *args, const uint64_t *fregs, uint32_t *pop)
{
    ProxyItf *self = *(ProxyItf **)args;
    const Iface *d = self->desc;
    *pop = 0;
    if (idx >= d->nmethods) return (uintptr_t)RPC_S_PROCNUM_OUT_OF_RANGE_;
    const Method &m = d->m[idx];
    *pop = m.stack;   /* described or not (review 103 F2); the vtable has no slot whose size is unknown */
    if (__atomic_load_n(&self->mgr->disconnected, __ATOMIC_ACQUIRE)) return (uintptr_t)(intptr_t)CO_E_OBJNOTCONNECTED_;
    /* ITypeInfo::ReleaseTypeAttr (slot 19) is [local]: free the client proxy's CoTaskMemAlloc'd TYPEATTR locally */
    if (self->iid == IID_ITypeInfo_orpc && idx == 19) {
        void *p = *(void **)(args + sizeof(void *));
        if (p) tt_CoTaskMemFree(p);
        return 0;
    }
    if (!m.ok) return (uintptr_t)E_NOTIMPL;
    ProxyMgr *mgr = self->mgr;
    mgr_addref(mgr);
    tt::UnwindUndo mgr_undo(mgr, [](void *p) { mgr_release(static_cast<ProxyMgr *>(p)); });
    if (TT_64 && fregs) for (uint16_t i = 0; i < m.n; i++) if (m.p[i].fp && m.p[i].off <= 24) memcpy(args + m.p[i].off, &fregs[m.p[i].off / 8], 8);
    Ctx c; c.frame = args; c.m = &m; c.client = true;
    Wr w;
    tt::UnwindUndo buf_undo(nullptr, [](void *p) { if (p) static_cast<TConns *>(p)->buf_busy = false; });
    TConns *tc = tconns_here();
    bool own_buf = false;   /* the fiber's buffer, not a fresh one per call (a nested call makes its own) */
    if (tc && !tc->buf_busy) {
        tt::NoStop ns;
        own_buf = true;
        tc->buf_busy = true;
        buf_undo.held(tc);
    }
    if (own_buf) w.b.swap(tc->buf);
    msg_start(w);
    w.peer = mgr->pid;
    std::vector<ObjRef> exported;
    w.exported = &exported;
    HRESULT err = w.err;
    for (uint16_t i = 0; i < m.n && err >= 0; i++) {
        const Param &p = m.p[i];
        uint8_t *slot = args + p.off;
        bool pointer = p.t->kind == K_PTR || p.t->kind == K_CARRAY;
        bool ref = pointer || (p.in && (p.t->kind == K_WSTR || p.t->kind == K_CSTR));
        if (ref && !*(void **)slot && !p.t->unique) { err = RPC_X_NULL_REF_POINTER_; break; }
        if (p.in) put(w, p.t, p.indirect ? *(void **)slot : slot, c);
        else if (pointer || p.t->kind == K_DISPPARAMS) w.v<uint8_t>(*(void **)slot != nullptr);
        err = w.err;
    }
    Hdr h; Rd r; r.peer = mgr->pid;
    ConnGuard used_conn;
    HRESULT st = err;
    if (err < 0)   /* never sent: the references of our objects exported for it go again (review 103 F11) */
        for (const ObjRef &ref : exported) unexport_ref(ref, mgr->pid);
    else st = rpc(mgr->pid, w, M_CALL, mgr->oid, self->iid, idx, 0, &h, &r, &used_conn.c);
    if (own_buf) {
        if (w.err >= 0 && w.b.size() <= (1u << 20)) w.b.swap(tc->buf);
        tt::NoStop ns;
        buf_undo.end();
        tc->buf_busy = false;
    } else {
        buf_undo.end();
    }
    if (st < 0) {
        tt_com_ei_set(nullptr);
        for (uint16_t i = 0; i < m.n; i++) {   /* out-only pointers come back cleared */
            const Param &p = m.p[i];
            if (!p.in && p.out && p.t->kind == K_PTR && p.t->sub && *(void **)(args + p.off) &&
                tt_mem_writable(*(void **)(args + p.off), p.t->sub->mem))
                memset(*(void **)(args + p.off), 0, p.t->sub->mem);
        }
        mgr_undo.end();
        mgr_release(mgr);
        return (uintptr_t)(intptr_t)st;
    }
    HRESULT ret = r.v<int32_t>();
    std::vector<std::pair<uint16_t, uint32_t>> arrays;   /* [out] T ** arrays: (parameter, count on the wire) */
    for (uint16_t i = 0; i < m.n && r.err >= 0; i++) {
        const Param &p = m.p[i];
        if (!p.out && p.t->kind != K_DISPPARAMS) continue;
        uint8_t *slot = args + p.off;
        void *ptr = *(void **)slot;
        if (p.t->kind == K_DISPPARAMS) { if (ptr) tt_orpc_get_byref_args(r, ptr, c); continue; }
        if (!ptr) continue;
        if (p.t->kind == K_PTR) {
            if (p.in && p.out && p.t->sub->kind == K_PTR && *(void **)ptr && r.e - r.p >= 1) {
                /* [in, out] T ** with caller-supplied non-NULL *ptr: update in-place when wire is non-NULL */
                if (r.v<uint8_t>()) {
                    release(p.t->sub->sub, *(void **)ptr);
                    get(r, p.t->sub->sub, *(void **)ptr, c);
                } else {
                    release(p.t->sub->sub, *(void **)ptr);
                    *(void **)ptr = nullptr;
                }
            } else {
                if (p.in) release(p.t->sub, ptr); else memset(ptr, 0, p.t->sub->mem);
                if (ptr_to_array(p.t) && r.e - r.p >= 5 && r.p[0]) { uint32_t n; memcpy(&n, r.p + 1, 4); arrays.push_back({ i, n }); }
                get(r, p.t->sub, ptr, c);
            }
        } else if (p.t->kind == K_CARRAY) {
            uint32_t n = r.v<uint32_t>(), cap = eval(p.t->size_is, c);
            const Type *e = p.t->sub;
            if (n > cap) { r.err = (HRESULT)0x800706F7; break; }
            for (uint32_t k = 0; k < n && r.err >= 0; k++) {
                uint8_t *el = (uint8_t *)ptr + (size_t)k * e->mem;
                if (p.in) release(e, el); else memset(el, 0, e->mem);
                get(r, e, el, c);
            }
        }
    }
    /* bug (review 103 R1): a server could hand back fewer elements than the count it returned, and the
     * program read past them; now that every count is in, each such array must match its size_is */
    for (auto &k : arrays) {
        const Param &p = m.p[k.first];
        void *ptr = *(void **)(args + p.off);
        if (r.err >= 0 && ptr && *(void **)ptr && eval(p.t->sub->size_is, c) != k.second) r.err = (HRESULT)0x800706F7;
        if (r.err < 0 && ptr) release(p.t->sub, ptr);   /* the program never sees a short array */
    }
    if (r.err >= 0) ei_read_and_set(r);
    else tt_com_ei_set(nullptr);
    used_conn.release();
    HRESULT out_hr = (r.err < 0) ? r.err : ret;
    mgr_undo.end();
    mgr_release(mgr);
    return (uintptr_t)(intptr_t)out_hr;
}
}
extern "C" {
#if TT_64
WINAPI uint64_t tt_orpc_proxy_call(uint32_t idx, uint8_t *args, uint64_t *fregs) { uint32_t pop; return proxy_call(idx, args, fregs, &pop); }
#else
__attribute__((cdecl, used)) uint32_t tt_orpc_proxy_call32(uint32_t idx, uint8_t *args, uint32_t *pop)
{
    uint32_t n = 4;
    uint32_t r = (uint32_t)proxy_call(idx, args, nullptr, &n);
    *pop = n ? n : 4;   /* 0 does not occur: an interface with such a slot gets no proxy (lookup) */
    return r;
}
#endif
}

/* ------------------------------------------------------------------ calls: the server half */

namespace {
struct CallJob { Export *e; const ExportItf *x; uint32_t idx; Rd *in; Wr *out; DWORD client; HRESULT st; int fd; uint64_t oid; GUID iid; bool replied; uint32_t reply_aux; bool send_ok; };
void exec_ndr(CallJob &j);
struct ExecCallState {
    const Method *m = nullptr;
    GUID iid{};
    uint32_t idx = 0;
    DWORD client = 0;
    tt::IUnknown *call_itf = nullptr;
    uint8_t *frame = nullptr;
    std::vector<uint32_t> cnt;
    std::vector<uint8_t> out_present;
    std::vector<void *> indirect;
    std::vector<ObjRef> exported;
    tt::IUnknown *saved_ei = nullptr;
    tt::IUnknown *call_ei = nullptr;
    bool has_saved_ei = false;
    bool release_exported = true;
    bool frame_populated = false;
    uint16_t release_idx = 0;
};
struct CArrayReleaseState {
    const Type *sub;
    uint8_t *ptr;
    uint32_t k, n;
    static void run(void *x)
    {
        auto *a = (CArrayReleaseState *)x;
        tt::UnwindUndo re(a, run);
        while (a->k < a->n) {
            uint32_t idx = a->k++;
            release(a->sub, a->ptr + (size_t)idx * a->sub->mem);
        }
        re.end();
        tt_heap_free(a->ptr);
        delete a;
    }
};
void exec_call_cleanup(void *arg)
{
    auto *st = (ExecCallState *)arg;
    tt::UnwindUndo self_undo(st, exec_call_cleanup);
    if (st->has_saved_ei) {
        st->has_saved_ei = false;
        tt_com_ei_set(st->saved_ei);
    }
    if (st->saved_ei) {
        tt::IUnknown *s = st->saved_ei;
        st->saved_ei = nullptr;
        safe_release(s);
    }
    if (st->call_ei) {
        tt::IUnknown *ce = st->call_ei;
        st->call_ei = nullptr;
        safe_release(ce);
    }
    if (st->release_exported) {
        while (!st->exported.empty()) {
            ObjRef ref = st->exported.back();
            st->exported.pop_back();
            unexport_ref(ref, st->client);
        }
    }
    if (st->frame_populated && st->frame && st->m) {
        const Method &m = *st->m;
        while (st->release_idx < m.n) {
            uint16_t i = st->release_idx++;
            const Param &p = m.p[i];
            uint8_t *slot = st->frame + p.off;
            if (p.indirect) {
                void *sp = *(void **)slot;
                *(void **)slot = nullptr;
                if (sp) release(p.t, sp);
                continue;
            }
            if (p.t->kind == K_PTR && !p.in) {
                void *ptr = *(void **)slot;
                *(void **)slot = nullptr;
                if (st->iid == IID_ITypeInfo_orpc && st->idx == 3 && i == 0) {
                    /* ITypeInfo::GetTypeAttr: release server's TYPEATTR via its own ReleaseTypeAttr (slot 19) */
                    if (ptr) {
                        void *ta_ptr = *(void **)ptr;
                        tt_heap_free(ptr);
                        void *rel_raw = nullptr;
                        if (ta_ptr && st->call_itf && tt_peek_com_slot(st->call_itf, 19, &rel_raw, false)) {
                            auto rel_ta = (void (WINAPI *)(tt::IUnknown *, void *))rel_raw;
                            tt::AppCall app;
                            rel_ta(st->call_itf, ta_ptr);
                        }
                    }
                    continue;
                }
                if (ptr) {
                    tt::UnwindUndo ptr_undo(ptr, [](void *x) { tt_heap_free(x); });
                    release(p.t->sub, ptr);
                    ptr_undo.end();
                    tt_heap_free(ptr);
                }
                continue;
            }
            if (p.t->kind == K_CARRAY && !p.in) {
                void *ptr = *(void **)slot;
                *(void **)slot = nullptr;
                if (ptr) {
                    auto *au = new (std::nothrow) CArrayReleaseState{ p.t->sub, (uint8_t *)ptr, 0, st->cnt[i] };
                    if (au) {
                        CArrayReleaseState::run(au);
                    } else {
                        tt::UnwindUndo ptr_undo(ptr, [](void *x) { tt_heap_free(x); });
                        for (uint32_t k = 0; k < st->cnt[i]; k++) release(p.t->sub, (uint8_t *)ptr + (size_t)k * p.t->sub->mem);
                        ptr_undo.end();
                        tt_heap_free(ptr);
                    }
                }
                continue;
            }
            release(p.t, slot);
        }
    }
    while (!st->indirect.empty()) {
        void *s = st->indirect.back();
        st->indirect.pop_back();
        tt_heap_free(s);
    }
    if (st->frame) { tt_heap_free(st->frame); st->frame = nullptr; }
    if (st->call_itf) {
        tt::IUnknown *ci = st->call_itf;
        st->call_itf = nullptr;
        safe_release(ci);
    }
    self_undo.end();
    delete st;
}
void exec_call(void *arg)
{
    CallJob &j = *(CallJob *)arg;
    const Iface *d = j.x->desc;
    if (d->ps) { exec_ndr(j); return; }
    if (j.idx >= d->nmethods || j.idx < 3 || !d->m[j.idx].ok) { j.st = RPC_S_PROCNUM_OUT_OF_RANGE_; return; }
    tt::IUnknown *call_itf = nullptr;
    uintptr_t self_thr = exp_owner_id();
    if (!self_thr) { j.st = E_OUTOFMEMORY; return; }
    tt::UnwindUndo pin_undo((void *)nullptr, unpin_export_unwind, /*at_end=*/true);
    ExpPinTok *pin_tok = exp_pin_acquire(j.e, self_thr, pin_undo);
    if (!pin_tok) { j.st = E_OUTOFMEMORY; return; }
    bool pin_oom = false;
    {
        tt::SysvScopedLock l(exp_lock);
        if (!j.e->disconnected && j.x->itf) {
            if (pin_export_locked(j.e, self_thr)) {
                call_itf = j.x->itf;
                pin_tok->pinned = true;
            } else {
                pin_oom = true;
            }
        }
    }
    if (!call_itf) { exp_pin_release(pin_tok, pin_undo); j.st = pin_oom ? E_OUTOFMEMORY : RPC_E_DISCONNECTED_; return; }
    if (!tt_probe_com_slots(call_itf, { 1, 2, j.idx }, false)) {
        {
            tt::SysvScopedLock l(exp_lock);
            unpin_export_locked(j.e, self_thr);
            pin_tok->pinned = false;
        }
        exp_pin_release(pin_tok, pin_undo);
        j.st = RPC_E_DISCONNECTED_;
        return;
    }
    { tt::AppCall app; call_itf->AddRef(); }
    {
        tt::SysvScopedLock l(exp_lock);
        unpin_export_locked(j.e, self_thr);
        pin_tok->pinned = false;
    }
    exp_pin_release(pin_tok, pin_undo);
    drain_retired_exp_pins();
    const Method &m = d->m[j.idx];
    size_t fsize = ((size_t)m.stack + 15) & ~(size_t)7;
    auto *st = new (std::nothrow) ExecCallState();
    if (!st) { safe_release(call_itf); j.st = E_OUTOFMEMORY; return; }
    st->m = &m;
    st->iid = j.iid;
    st->idx = j.idx;
    st->client = j.client;
    st->call_itf = call_itf;
    tt::UnwindUndo st_undo(st, exec_call_cleanup);
    st->frame = (uint8_t *)tt_heap_alloc(fsize, true);
    if (!st->frame || !tt::try_vec_grow(st->cnt, m.n) || !tt::try_vec_grow(st->out_present, m.n)) {
        st_undo.end();
        exec_call_cleanup(st);
        j.st = E_OUTOFMEMORY;
        return;
    }
    st->cnt.assign(m.n, 0);
    st->out_present.assign(m.n, 0);
    uint8_t *frame = st->frame;
    uint32_t *cnt = st->cnt.data();
    memset(frame, 0, fsize);
    *(tt::IUnknown **)frame = call_itf;
    Ctx c; c.frame = frame; c.m = &m;
    Rd &r = *j.in;
    r.peer = j.client;
    st->frame_populated = true;
    for (uint16_t i = 0; i < m.n && r.err >= 0; i++) {
        const Param &p = m.p[i];
        uint8_t *slot = frame + p.off;
        if (p.in) {
            if (p.t->kind == K_CARRAY && r.e - r.p >= 5 && r.p[0]) memcpy(&cnt[i], r.p + 1, 4);   /* present, count */
            if (ptr_to_array(p.t) && r.e - r.p >= 6 && r.p[0] && r.p[1]) memcpy(&cnt[i], r.p + 2, 4);   /* T ** with size_is(, n) */
            if (p.indirect) {
                if (!tt::try_vec_grow(st->indirect, st->indirect.size() + 1)) { r.err = E_OUTOFMEMORY; break; }
                void *s = tt_heap_alloc(p.t->mem, true);
                if (!s) { r.err = E_OUTOFMEMORY; break; }
                *(void **)slot = s; st->indirect.push_back(s); get(r, p.t, s, c);
            }
            else get(r, p.t, slot, c);
        } else if (p.t->kind == K_PTR) {
            if (r.v<uint8_t>() && !(*(void **)slot = tt_heap_alloc(p.t->sub->mem ? p.t->sub->mem : 1, true))) r.err = E_OUTOFMEMORY;
        } else if (p.t->kind == K_CARRAY) {
            st->out_present[i] = r.v<uint8_t>();   /* present: allocated below, once every count is known */
        }
    }
    /* every [in] array holds exactly as many elements as its size_is says, now that all counts are known */
    for (uint16_t i = 0; i < m.n && r.err >= 0; i++) {
        const Param &p = m.p[i];
        if (p.in && p.t->kind == K_CARRAY && *(void **)(frame + p.off) && cnt[i] != eval(p.t->size_is, c)) r.err = (HRESULT)0x800706F7;
        /* bug (review 103 R1): an array behind a top-level pointer was not checked */
        void *pp = *(void **)(frame + p.off);
        if (p.in && ptr_to_array(p.t) && pp && *(void **)pp && cnt[i] != eval(p.t->sub->size_is, c)) r.err = (HRESULT)0x800706F7;
    }
    for (uint16_t i = 0; i < m.n; i++) {
        const Param &p = m.p[i];
        if (p.in || p.t->kind != K_CARRAY) continue;
        uint8_t *slot = frame + p.off;
        *(void **)slot = nullptr;
        if (!st->out_present[i] || r.err < 0) continue;
        uint32_t n = eval(p.t->size_is, c);
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, (size_t)p.t->sub->mem, &bytes) || !tt::checked_add(bytes, (size_t)1, &bytes)) { r.err = E_OUTOFMEMORY; continue; }
        if (!(*(void **)slot = tt_heap_alloc(bytes, true))) { r.err = E_OUTOFMEMORY; continue; }
        cnt[i] = n;
    }
    /* reference pointers and strings are never null (the client's proxy refuses them): a message that says
     * otherwise must not hand the callee a null it will write through */
    for (uint16_t i = 0; i < m.n && r.err >= 0; i++) {
        const Param &p = m.p[i];
        uint8_t k = p.t->kind;
        if (!p.indirect && !p.t->unique && (k == K_PTR || k == K_CARRAY || k == K_WSTR || k == K_CSTR) && !*(void **)(frame + p.off)) r.err = (HRESULT)0x800706F7;
    }
    Wr &w = *j.out;
    w.peer = j.client;
    w.exported = &st->exported;
    if (r.err >= 0) {
        void *f = nullptr;
        if (!tt_peek_com_slot(call_itf, j.idx, &f, false)) {
            j.st = RPC_E_DISCONNECTED_;
        } else {
            tt::UnwindUndo call_ctx_u(nullptr, com_call_ctx_pop_unwind, /*at_end=*/true);
            ComCallNode *call_ctx = com_call_ctx_push(j.client, &call_ctx_u);   /* CoGetCallContext in the callee (src/misc.cpp): the caller's process */
            st->saved_ei = tt_com_ei_take();
            st->has_saved_ei = true;
            struct OrpcInvokeArg { void *fn; uint8_t *frame; size_t nslots; HRESULT ret; };
            OrpcInvokeArg oia = { f, frame, TT_64 ? fsize / 8 : m.stack / 4, S_OK };
            DWORD code = 0;
            bool ok = tt_seh_guard([](void *arg) { OrpcInvokeArg *a = (OrpcInvokeArg *)arg; tt::AppCall app; a->ret = (HRESULT)tt_orpc_invoke(a->fn, a->frame, a->nslots); }, &oia, tt_com_seh_filter, nullptr, &code);
            st->call_ei = tt_com_ei_take();
            st->has_saved_ei = false;
            tt_com_ei_set(st->saved_ei);
            if (st->saved_ei) {
                tt::IUnknown *sei = st->saved_ei;
                st->saved_ei = nullptr;
                safe_release(sei);
            }
            com_call_ctx_pop(call_ctx, &call_ctx_u);   /* a callee that did not revert: reverted with the call's end, as on Windows */
            call_ctx_u.end();
            if (!ok) {
                if (st->call_ei) { tt::IUnknown *ce = st->call_ei; st->call_ei = nullptr; safe_release(ce); }
                j.st = tt_com_seh_hresult(code);
            } else {
                HRESULT ret = oia.ret;
                w.v<int32_t>(ret);
                for (uint16_t i = 0; i < m.n; i++) {
                    const Param &p = m.p[i];
                    uint8_t *slot = frame + p.off;
                    void *ptr = *(void **)slot;
                    if (p.t->kind == K_DISPPARAMS) { if (ptr) tt_orpc_put_byref_args(w, ptr, c); continue; }
                    if (!p.out || !ptr) continue;
                    if (p.t->kind == K_PTR) put(w, p.t->sub, ptr, c);
                    else if (p.t->kind == K_CARRAY) {
                        uint32_t n = eval(p.t->size_is, c);   /* the callee may have changed the count: never past the allocation */
                        if (n > cnt[i]) n = cnt[i];
                        w.v(n);
                        for (uint32_t k = 0; k < n; k++) put(w, p.t->sub, (uint8_t *)ptr + (size_t)k * p.t->sub->mem, c);
                    }
                }
                if (w.err >= 0) ei_write_wire(w, st->call_ei);
                if (st->call_ei) { tt::IUnknown *ce = st->call_ei; st->call_ei = nullptr; safe_release(ce); }
                j.st = w.err;
                /* a reply that succeeded owns exported refs; on failure cleanup unexports them (review 149) */
                if (j.st >= 0) st->release_exported = false;
            }
        }
    } else j.st = r.err;
    w.exported = nullptr;
    st_undo.end();
    exec_call_cleanup(st);
}
}

/* ------------------------------------------------------------------ proxy/stub DLL interfaces (NDR) */

/* Interfaces a MIDL proxy/stub DLL describes go through its own proxies and stubs, as with Windows' standard
 * marshaller: the proxy (IPSFactoryBuffer::CreateProxy, aggregated by the proxy manager) marshals NDR into an
 * IRpcChannelBuffer whose SendReceive is an M_CALL (aux 1); the server hands the bytes to the interface's
 * stub (CreateStub, kept with the exported interface) through Invoke. Reply: { int32 fault; int32 pad; NDR }. */
namespace {
TT_GUID(IID_IRpcChannelBuffer_, 0xD5F56B60, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
constexpr HRESULT RPC_E_FAULT_ = (HRESULT)0x80010104, RPC_E_INVALID_DATA_ = (HRESULT)0x8001000F;
constexpr uint32_t AUX_NDR = 1;
inline void *ndr_buffer(size_t n) { if (n > 0x7FFFFFF0u || n > SIZE_MAX - 8) return nullptr; return tt_heap_alloc(n + 8, true); }

/* Copy guest bytes into w via tt_peek_copy (no TOCTOU host SIGSEGV and no artificial size cap). */
bool put_guest_bytes(Wr &w, const void *src, size_t len)
{
    if (!len || w.err < 0) return true;
    if (w.b.size() > 0x7FFFFFFFu || len > 0x7FFFFFFFu - w.b.size() || !w.b.reserve(w.b.size() + len)) {
        w.err = E_OUTOFMEMORY;
        return true;
    }
    const uint8_t *p = (const uint8_t *)src;
    uint8_t chunk[4096];
    while (len) {
        size_t take = len < sizeof chunk ? len : sizeof chunk;
        if (!tt_peek_copy(chunk, p, take)) {
            w.err = E_POINTER;
            return false;
        }
        w.put(chunk, take);
        p += take;
        len -= take;
    }
    return true;
}

/* Pre-check full RPCOLEMESSAGE writability and write Buffer last so a partial RW->RO fault never leaves a freed pointer. */
WINAPI TT_NOSP bool poke_msg_out(RPCOLEMESSAGE_ *msg, void *b, const ULONG *blen, ULONG drep)
{
    if (!tt_mem_writable(msg, sizeof(*msg))) return false;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&msg->DataRepresentation), static_cast<uint32_t>(drep))) return false;
    if (blen && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&msg->BufferLength), static_cast<uint32_t>(*blen))) return false;
    if (!tt::com_poke_ptr_ms(&msg->Buffer, b)) {
        (void)tt::com_clear(&msg->Buffer);
        return false;
    }
    return true;
}

struct ChannelBase : IRpcChannelBuffer_ {
    LONG refs = 1;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IRpcChannelBuffer_)
            return tt::com_publish(out, static_cast<IRpcChannelBuffer_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    HRESULT WINAPI TT_NOSP GetBuffer(RPCOLEMESSAGE_ *msg, const GUID &) override
    {
        ULONG blen = 0;
        if (!msg || !tt_mem_writable(msg, sizeof(*msg)) || !tt_peek_copy(&blen, &msg->BufferLength, sizeof blen))
            return E_INVALIDARG;
        void *b = ndr_buffer(blen);
        if (!b) return E_OUTOFMEMORY;
        if (!poke_msg_out(msg, b, nullptr, 0x10)) {
            tt_heap_free(b);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP FreeBuffer(RPCOLEMESSAGE_ *msg) override
    {
        void *b = nullptr;
        if (!msg || !tt_mem_writable(msg, sizeof(*msg)) || !tt_peek_copy(&b, &msg->Buffer, sizeof b))
            return E_INVALIDARG;
        if (!tt::com_clear(&msg->Buffer)) return E_POINTER;
        if (b) tt_heap_free(b);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetDestCtx(DWORD *ctx, void **pv) override
    {
        if ((pv && !tt_mem_writable(pv, sizeof(*pv))) || (ctx && !tt_mem_writable(ctx, sizeof(*ctx))))
            return E_POINTER;
        if (pv && !tt::com_clear(pv))
            return E_POINTER;
        if (ctx && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ctx), 0u /* MSHCTX_LOCAL: another process */))
            return E_POINTER;
        return S_OK;
    }
};
/* the client's channel: one per proxy interface */
struct ClientChannel final : ChannelBase {
    DWORD pid; uint64_t oid; GUID iid;
    bool disconnected = false;
    WINAPI __attribute__((noinline, cold)) static void destroy_cold(ClientChannel *p) { delete p; }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_cold(this);
        return (ULONG)r;
    }
    HRESULT WINAPI SendReceive(RPCOLEMESSAGE_ *msg, ULONG *status) override
    {
        if (status && !tt_mem_writable(status, sizeof(*status))) return E_POINTER;
        RPCOLEMESSAGE_ snap = {};
        if (!msg || !tt_mem_writable(msg, sizeof(*msg)) || !tt_peek_copy(&snap, msg, sizeof snap))
            return E_INVALIDARG;
        if (snap.BufferLength > 0 && (!snap.Buffer || !tt_mem_readable(snap.Buffer, snap.BufferLength)))
            return E_INVALIDARG;
        if (status && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(status), 0u)) return E_POINTER;
        if (__atomic_load_n(&disconnected, __ATOMIC_ACQUIRE)) return CO_E_OBJNOTCONNECTED_;
        Wr w;
        msg_start(w);
        if (snap.BufferLength > 0 && !put_guest_bytes(w, snap.Buffer, snap.BufferLength))
            return E_POINTER;
        void *old_buf = snap.Buffer;
        if (!tt_mem_writable(msg, sizeof(*msg)) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&msg->BufferLength), 0u) ||
            !tt::com_clear(&msg->Buffer))
            return E_POINTER;
        if (old_buf) tt_heap_free(old_buf);
        if (w.err < 0) { tt_com_ei_set(nullptr); return w.err; }
        Hdr h; Rd r;
        ConnGuard used_conn;
        HRESULT hr = rpc(pid, w, M_CALL, oid, iid, snap.ProcNum & ~0x8000u /* RPC_FLAGS_VALID_BIT of /Os proxies */, AUX_NDR, &h, &r, &used_conn.c);
        if (hr < 0) { tt_com_ei_set(nullptr); return hr; }
        int32_t fault = r.v<int32_t>();
        uint32_t ndr_len = r.v<uint32_t>();
        if (r.err < 0) { tt_com_ei_set(nullptr); return RPC_E_INVALID_DATA_; }
        if (h.aux & 1u) {
            if ((size_t)(r.e - r.p) < ndr_len) { tt_com_ei_set(nullptr); return RPC_E_INVALID_DATA_; }
            if (!fault) {
                void *b = ndr_buffer(ndr_len);
                if (!b) { tt_com_ei_set(nullptr); return E_OUTOFMEMORY; }
                if (ndr_len) memcpy(b, r.p, ndr_len);
                ULONG blen = (ULONG)ndr_len;
                if (!poke_msg_out(msg, b, &blen, 0x10)) {
                    tt_heap_free(b);
                    tt_com_ei_set(nullptr);
                    return E_POINTER;
                }
            }
            r.p += ndr_len;
            ei_read_and_set(r);
            if (fault) {
                if (status) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(status), static_cast<uint32_t>(fault));
                return RPC_E_FAULT_;
            }
            return S_OK;
        }
        tt_com_ei_set(nullptr);
        if (fault) {
            if (status) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(status), static_cast<uint32_t>(fault));
            return RPC_E_FAULT_;
        }
        size_t n = (size_t)(r.e - r.p);
        void *b = ndr_buffer(n);
        if (!b) return E_OUTOFMEMORY;
        if (n) memcpy(b, r.p, n);
        ULONG blen = (ULONG)n;
        if (!poke_msg_out(msg, b, &blen, 0x10)) {
            tt_heap_free(b);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI IsConnected() override { return __atomic_load_n(&disconnected, __ATOMIC_ACQUIRE) ? S_FALSE : S_OK; }
};
/* the server's channel of one call (on the stack) */
struct ServerChannel final : ChannelBase {
    ULONG WINAPI Release() override { return (ULONG)__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    HRESULT WINAPI SendReceive(RPCOLEMESSAGE_ *, ULONG *) override { return E_NOTIMPL; }
    HRESULT WINAPI IsConnected() override { return S_OK; }
};

HRESULT ndr_proxy(ProxyMgr *m, const Iface *d, const GUID &iid, void **out)
{
    mgr_addref(m);
    tt::UnwindUndo mgr_u(m, [](void *p) { mgr_release(static_cast<ProxyMgr *>(p)); });
    Wr w; msg_start(w);
    Hdr h; Rd r;
    HRESULT hr = rpc(m->pid, w, M_QI, m->oid, iid, 0, 0, &h, &r, nullptr);
    if (hr < 0) { mgr_u.end(); mgr_release(m); return hr; }
    void *cp_raw = nullptr;
    if (!tt_peek_com_slot(d->ps, 3, &cp_raw, false)) { mgr_u.end(); mgr_release(m); return E_NOINTERFACE; }
    typedef HRESULT (WINAPI *create_proxy_t)(tt::IUnknown *, tt::IUnknown *, const GUID &, tt::IUnknown **, void **);
    tt::IUnknown *buf = nullptr;
    void *itf = nullptr;
    { tt::AppCall app; hr = ((create_proxy_t)cp_raw)(d->ps, (tt::IUnknown *)m, iid, &buf, &itf); }
    void *conn_raw = nullptr;
    if (hr < 0 || !buf || !itf || !tt_probe_com_iface(buf, 5, true) || !tt_peek_com_slot(buf, 3, &conn_raw, false)) {
        if (hr >= 0 && buf) tt::com_release_safe(buf);
        mgr_u.end(); mgr_release(m);
        return hr < 0 ? hr : E_NOINTERFACE;
    }
    mgr_release(m);   /* the proxy's reference on its outer unknown: the manager owns the proxy (no cycle) */
    ClientChannel *ch = new (std::nothrow) ClientChannel;
    if (!ch) { safe_release(buf); mgr_u.end(); mgr_release(m); return E_OUTOFMEMORY; }
    ch->pid = m->pid; ch->oid = m->oid; ch->iid = iid;
    if (__atomic_load_n(&m->disconnected, __ATOMIC_ACQUIRE)) ch->disconnected = true;
    tt::UnwindUndo ch_undo(ch, [](void *p) { static_cast<ClientChannel *>(p)->Release(); });
    tt::UnwindUndo buf_undo(buf, [](void *p) {
        auto *u = static_cast<tt::IUnknown *>(p);
        safe_disconnect(u);
        safe_release(u);
    });
    { tt::AppCall app; hr = ((HRESULT (WINAPI *)(tt::IUnknown *, tt::IUnknown *))conn_raw)(buf, ch); }   /* IRpcProxyBuffer::Connect */
    if (hr < 0) {
        buf_undo.end();
        safe_release(buf);
        ch_undo.end();
        ch->Release();
        mgr_u.end();
        mgr_release(m);
        return hr;
    }
    void *existing_itf = nullptr;
    bool oom = false;
    {
        tt::SysvScopedLock l(m->lock);
        for (ProxyItf *x : m->itfs)
            if (x->iid == iid) {   /* another thread made it meanwhile */
                existing_itf = x->ndr_itf ? x->ndr_itf : (void *)x;
                break;
            }
        if (!existing_itf) {
            ProxyItf *p = new (std::nothrow) ProxyItf{ nullptr, m, d, iid, itf, buf, ch };
            if (!p) {
                oom = true;
            } else {
                bool ok = tt::try_vec_grow(m->itfs, m->itfs.size() + 1);
                if (ok) {
                    tt::SysvScopedLock pl(proxy_ptr_lock);
                    if (live_proxy_ptrs.count(itf) || orpc_hash_insert_oom_ok(live_proxy_ptrs)) {
                        if (__atomic_load_n(&m->disconnected, __ATOMIC_ACQUIRE))
                            __atomic_store_n(&ch->disconnected, true, __ATOMIC_RELEASE);
                        m->itfs.push_back(p);
                        live_proxy_ptrs[itf] = m;
                    } else {
                        ok = false;
                    }
                }
                if (!ok) {
                    delete p;
                    oom = true;
                } else {
                    buf_undo.end();
                    ch_undo.end();
                }
            }
        }
    }
    if (!existing_itf && !oom) {
        if (!tt::com_poke_ptr_ms(out, itf)) {
            mgr_u.end();
            mgr_release(m);
            return E_POINTER;
        }
        mgr_u.end();   /* pin ref becomes the caller's returned reference */
        return S_OK;
    }
    buf_undo.end();
    {
        tt::UnwindUndo rel_undo(buf, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
        safe_disconnect(buf);
        rel_undo.end();
        safe_release(buf);
    }
    ch_undo.end();
    ch->Release();
    if (oom) { mgr_u.end(); mgr_release(m); return E_OUTOFMEMORY; }
    if (!tt::com_poke_ptr_ms(out, existing_itf)) {
        mgr_u.end();
        mgr_release(m);
        return E_POINTER;
    }
    mgr_u.end();   /* pin ref becomes the caller's returned reference */
    return S_OK;
}

void exec_ndr(CallJob &j)
{
    ExportItf *x = const_cast<ExportItf *>(j.x);
    Rd &r = *j.in;
    Wr &w = *j.out;
    if (j.idx < 3) { j.st = RPC_S_PROCNUM_OUT_OF_RANGE_; return; }
    /* references of the call's own: pinned under exp_lock, AddRef'd unlocked (apartment_ended waits for pins) */
    tt::IUnknown *stub = nullptr, *itf = nullptr;
    bool disconnect_stub = false;
    uintptr_t self = exp_owner_id();
    if (!self) { j.st = E_OUTOFMEMORY; return; }
    {
        tt::UnwindUndo pin_undo((void *)nullptr, unpin_export_unwind, /*at_end=*/true);
        ExpPinTok *pin_tok = exp_pin_acquire(j.e, self, pin_undo);
        if (!pin_tok) { j.st = E_OUTOFMEMORY; return; }
        bool pin_oom = false;
        {
            tt::SysvScopedLock l(exp_lock);
            stub = x->stub;
            itf = stub ? nullptr : x->itf;
            if (stub || itf) {
                if (pin_export_locked(j.e, self)) {
                    pin_tok->pinned = true;
                } else {
                    stub = nullptr;
                    itf = nullptr;
                    pin_oom = true;
                }
            }
        }
        if (pin_oom) { exp_pin_release(pin_tok, pin_undo); j.st = E_OUTOFMEMORY; return; }
        if (stub) {
            if (!tt_probe_com_slots(stub, { 1, 2, 5 }, false)) {
                { tt::SysvScopedLock l(exp_lock); unpin_export_locked(j.e, self); pin_tok->pinned = false; }
                exp_pin_release(pin_tok, pin_undo);
                j.st = (HRESULT)0x80010108;
                return;
            }
            { tt::AppCall app; stub->AddRef(); }
            { tt::SysvScopedLock l(exp_lock); unpin_export_locked(j.e, self); pin_tok->pinned = false; }
        } else if (itf) {
            if (!tt_probe_com_slots(itf, { 1, 2 }, false)) {
                { tt::SysvScopedLock l(exp_lock); unpin_export_locked(j.e, self); pin_tok->pinned = false; }
                exp_pin_release(pin_tok, pin_undo);
                j.st = (HRESULT)0x80010108;
                return;
            }
            { tt::AppCall app; itf->AddRef(); }
            { tt::SysvScopedLock l(exp_lock); unpin_export_locked(j.e, self); pin_tok->pinned = false; }
        }
        exp_pin_release(pin_tok, pin_undo);
    }
    if (!stub) {
        if (!itf) { j.st = (HRESULT)0x80010108; return; }   /* RPC_E_DISCONNECTED */
        void *cs_raw = nullptr;
        if (!x->desc->ps || !tt_peek_com_slot(x->desc->ps, 4, &cs_raw, false)) {
            safe_release(itf);
            j.st = E_NOINTERFACE;
            return;
        }
        typedef HRESULT (WINAPI *create_stub_t)(tt::IUnknown *, const GUID &, tt::IUnknown *, tt::IUnknown **);
        tt::IUnknown *s = nullptr;
        HRESULT hr;
        {
            tt::UnwindUndo itf_undo(itf, [](void *p) { safe_release((tt::IUnknown *)p); });
            { tt::AppCall app; hr = ((create_stub_t)cs_raw)(x->desc->ps, x->iid, itf, &s); }
            itf_undo.end();
        }
        safe_release(itf);
        if (hr < 0 || !s) { j.st = hr < 0 ? hr : E_NOINTERFACE; return; }
        if (!tt_probe_com_slots(s, { 1, 2, 5 }, false)) {
            if (tt_probe_com_slots(s, { 2 }, false)) safe_release(s);
            j.st = E_NOINTERFACE;
            return;
        }
        /* take an extra ref unlocked so installing x->stub needs no AddRef under exp_lock */
        {
            tt::UnwindUndo s_undo(s, [](void *p) { safe_release((tt::IUnknown *)p); });
            { tt::AppCall app; s->AddRef(); }
            s_undo.end();
        }
        tt::IUnknown *existing = nullptr;
        bool release_extra = false;
        tt::UnwindUndo ex_pin_undo((void *)nullptr, unpin_export_unwind, /*at_end=*/true);
        ExpPinTok *ex_tok = exp_pin_acquire(j.e, self, ex_pin_undo);
        if (!ex_tok) { safe_release(s); safe_disconnect(s); safe_release(s); j.st = E_OUTOFMEMORY; return; }
        bool ex_oom = false;
        {
            tt::SysvScopedLock l(exp_lock);
            if (!x->stub && x->itf && !j.e->disconnected) {
                x->stub = s;   /* export takes one ref, we keep the other */
            } else if (x->stub) {
                if (pin_export_locked(j.e, self)) {
                    existing = x->stub;
                    ex_tok->pinned = true;
                } else {
                    ex_oom = true;
                }
            } else {
                release_extra = true;
            }
        }
        if (ex_oom) {
            exp_pin_release(ex_tok, ex_pin_undo);
            safe_release(s); safe_disconnect(s); safe_release(s);
            j.st = E_OUTOFMEMORY;
            return;
        }
        if (existing) {
            tt::CallRefs crefs;
            crefs.hold(s, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
            crefs.hold(s, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
            crefs.hold(s, [](void *p) { safe_disconnect(static_cast<tt::IUnknown *>(p)); });
            if (tt_probe_com_slots(existing, { 1, 2, 5 }, false)) {
                { tt::AppCall app; existing->AddRef(); }
                crefs.hold(existing, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
            } else {
                existing = nullptr;
            }
            { tt::SysvScopedLock l(exp_lock); unpin_export_locked(j.e, self); ex_tok->pinned = false; }
            exp_pin_release(ex_tok, ex_pin_undo);
            drain_retired_exp_pins();
            crefs.undo(s);
            crefs.undo(s);
            crefs.undo(s);
            if (!existing) { j.st = (HRESULT)0x80010108; return; }
            crefs.give(existing);
            stub = existing;
        } else {
            exp_pin_release(ex_tok, ex_pin_undo);
            if (release_extra) { safe_release(s); disconnect_stub = true; }
            stub = s;
        }
    }
    /* the request: NDR is aligned to 8 in memory (the message buffer's payload starts at a multiple of 8) */
    size_t n = (size_t)(r.e - r.p);
    void *req = ndr_buffer(n);
    if (!req) {
        if (disconnect_stub) safe_disconnect(stub);
        safe_release(stub);
        j.st = E_OUTOFMEMORY;
        return;
    }
    memcpy(req, r.p, n);
    r.p = r.e;
    RPCOLEMESSAGE_ msg = {};
    msg.Buffer = req;
    msg.BufferLength = (unsigned)n;
    msg.ProcNum = j.idx;
    msg.DataRepresentation = 0x10;
    ServerChannel chan;
    tt::UnwindUndo call_ctx_u(nullptr, com_call_ctx_pop_unwind, /*at_end=*/true);
    ComCallNode *call_ctx = com_call_ctx_push(j.client, &call_ctx_u);   /* CoGetCallContext in the callee: the caller's process */
    tt::IUnknown *saved_ei = tt_com_ei_take();
    typedef HRESULT (WINAPI *invoke_t)(tt::IUnknown *, RPCOLEMESSAGE_ *, IRpcChannelBuffer_ *);
    struct NdrInvokeArg { invoke_t fn; tt::IUnknown *stub; RPCOLEMESSAGE_ *msg; IRpcChannelBuffer_ *chan; HRESULT hr; };
    HRESULT hr = E_FAIL;
    void *inv_raw = nullptr;
    if (tt_peek_com_slot(stub, 5, &inv_raw, false)) {
        NdrInvokeArg nia = { (invoke_t)inv_raw, stub, &msg, &chan, S_OK };
        DWORD code = 0;
        if (!tt_seh_guard([](void *arg) { NdrInvokeArg *a = (NdrInvokeArg *)arg; tt::AppCall app; a->hr = a->fn(a->stub, a->msg, a->chan); }, &nia, tt_com_seh_filter, nullptr, &code))
            nia.hr = tt_com_seh_hresult(code);
        hr = nia.hr;
    }
    tt::IUnknown *call_ei = tt_com_ei_take();
    tt_com_ei_set(saved_ei);
    if (saved_ei) safe_release(saved_ei);
    com_call_ctx_pop(call_ctx, &call_ctx_u);
    call_ctx_u.end();
    if (disconnect_stub) safe_disconnect(stub);
    safe_release(stub);
    w.peer = j.client;
    if (hr >= 0) {
        uint32_t out_len = (msg.Buffer != req && msg.BufferLength) ? (uint32_t)msg.BufferLength : 0u;
        w.v<int32_t>(0); w.v<uint32_t>(out_len);
        if (out_len) (void)put_guest_bytes(w, msg.Buffer, out_len);
    } else {
        w.v<int32_t>(hr == RPC_E_FAULT_ ? (int32_t)0x800706F7 : (int32_t)hr); w.v<uint32_t>(0);
    }
    if (w.err >= 0) ei_write_wire(w, call_ei);
    if (call_ei) safe_release(call_ei);
    if (msg.Buffer && msg.Buffer != req) tt_heap_free(msg.Buffer);
    tt_heap_free(req);
    if (w.err < 0) {
        j.reply_aux = 0;
        j.st = w.err;
    } else {
        j.reply_aux = 1;
        j.st = S_OK;
    }
}
}

/* ------------------------------------------------------------------ the dispatcher loop */

namespace {
/* the thread that ran the call answers it: the caller wakes without waiting for the dispatcher */
void call_and_reply(void *arg)
{
    CallJob &j = *(CallJob *)arg;
    exec_call(arg);
    if (j.st < 0) { msg_start(*j.out); j.reply_aux = 0; }
    j.send_ok = send_msg(j.fd, *j.out, M_REPLY, j.oid, j.iid, j.idx, j.reply_aux, j.st);
    j.replied = true;
}
/* a queued call whose apartment ended: never run, answered by the apartment's thread */
void disconnect_and_reply(void *arg)
{
    CallJob &j = *(CallJob *)arg;
    j.st = RPC_E_DISCONNECTED_;
    msg_start(*j.out);
    j.send_ok = send_msg(j.fd, *j.out, M_REPLY, j.oid, j.iid, j.idx, 0, j.st);
    j.replied = true;
}
}

HRESULT tt_orpc_export_class(tt::IUnknown *obj, const GUID &iid, DWORD dest, long apt, ObjRef *out, bool extconn = true, bool table = false);
namespace {
struct QiJob { Export *e; GUID iid; HRESULT hr; };
void qi_job(void *a)
{
    QiJob &q = *(QiJob *)a;
    export_itf_add(q.e, q.iid, &q.hr);
}

void export_unhold_cb(void *p)
{
    tt::SysvScopedLock lk(exp_lock);
    unhold_locked((Export *)p, lk);
}

void serve(Conn &c, DWORD client)
{
    Hdr h; Rd r;
    Wr w;
    while (read_msg(c, &h, &r)) {
        msg_start(w);
        int32_t st = S_OK;
        switch (h.type) {
        case M_GETCLASS: {   /* iid: the class; payload: the interface */
            GUID iid = r.v<GUID>();
            long apt = 0;
            HRESULT hr = S_OK;
            tt::IUnknown *obj = tt_com_remote_class(h.iid, iid, &apt, &hr);
            if (obj) {
                tt::UnwindUndo obj_undo(obj, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
                ObjRef ref;
                hr = tt_orpc_export_class(obj, iid, client, apt, &ref);
                obj_undo.end();
                { tt::AppCall app; obj->Release(); }
                if (hr >= 0) {
                    w.v(ref);
                    if (w.err < 0) { unexport_ref(ref, client); hr = w.err; }
                }
            }
            st = hr;
            if (st < 0) msg_start(w);
            if (!send_msg(c.fd, w, M_REPLY, 0, h.iid, 0, 0, st)) return;
            break;
        }
        case M_CALL: {
            Export *e = nullptr;
            const ExportItf *x = nullptr;
            long apt = 0;
            bool was_disc = false;
            {
                tt::SysvScopedLock lk(exp_lock);
                e = find_export_locked(h.oid);
                if (e) for (ExportItf *i : e->itfs) if (i->iid == h.iid) x = i;
                apt = e ? e->apt : 0;
                was_disc = !e && disc_oids.count(h.oid) != 0;
                if (e) hold_locked(e);   /* kept for the call */
            }
            tt::UnwindUndo hold_undo(e, export_unhold_cb);
            bool replied = false;
            bool send_ok = true;
            if (x && (x->desc->ps != nullptr) != (h.aux == 1 /* AUX_NDR */)) st = (HRESULT)0x8001000F;   /* RPC_E_INVALID_DATA: the peer marshals otherwise */
            else if (x) {
                CallJob j{ e, x, h.method, &r, &w, client, S_OK, c.fd, h.oid, h.iid, false, 0, true };
                HRESULT hr = run_in(apt, call_and_reply, &j, disconnect_and_reply);
                st = hr < 0 ? hr : j.st;
                replied = j.replied;
                send_ok = j.send_ok;
            } else st = was_disc ? RPC_E_DISCONNECTED_ : CO_E_OBJNOTCONNECTED_;
            if (!replied) {
                if (st < 0) msg_start(w);
                send_ok = send_msg(c.fd, w, M_REPLY, h.oid, h.iid, h.method, 0, st);
            }
            if (e) { tt::SysvScopedLock lk(exp_lock); hold_undo.end(); unhold_locked(e, lk); }
            if (!send_ok) return;
            break;
        }
        case M_RELEASE: case M_RELEASE_SYNC: {   /* method: the process whose references go (0: normal marshal data, 0xFFFFFFFF: table marshal data), aux: how many */
            /* bug (review 103 F11): the count was unchecked (INT_MIN, negative releases) and any peer could
             * drop another client's references: only its own or those of marshal data */
            if (h.aux && h.aux <= 65535 && (!h.method || h.method == TABLE_BUCKET || h.method == client)) {
                tt::SysvScopedLock lk(exp_lock);
                Export *e = find_export_locked(h.oid);
                if (e) adjust_locked(e, lk, h.method, -(int32_t)h.aux, h.type == M_RELEASE_SYNC);
            }
            if (h.type == M_RELEASE_SYNC && !send_msg(c.fd, w, M_REPLY, h.oid, h.iid, 0, 0, S_OK)) return;
            break;
        }
        case M_ADDREF: case M_CLAIM: {
            {
                tt::SysvScopedLock lk(exp_lock);
                Export *e = find_export_locked(h.oid);
                if (!e) { st = CO_E_OBJNOTCONNECTED_; }
                else if (h.type == M_CLAIM) {
                    int32_t *up = find_refs_of(e, 0);
                    if (!up || *up <= 0) { st = CO_E_OBJNOTCONNECTED_; }
                    else if (int32_t *cp = refs_of_try(e, client)) {
                        (*cp)++;
                        (*find_refs_of(e, 0))--;
                        lk.unlock();
                        watch_client(client);
                    } else { st = E_OUTOFMEMORY; }
                } else if (!h.aux || h.aux > 65535 || e->total > INT32_MAX - 65536) { st = E_INVALIDARG; }
                else if (!adjust_locked(e, lk, h.method, (int32_t)h.aux)) st = E_OUTOFMEMORY;
            }
            if (!send_msg(c.fd, w, M_REPLY, h.oid, h.iid, 0, 0, st)) return;
            break;
        }
        case M_QI: {
            Export *e = nullptr;
            long apt = 0;
            bool need_qi = false;
            {
                tt::SysvScopedLock lk(exp_lock);
                e = find_export_locked(h.oid);
                if (!e) {
                    bool was_disc = disc_oids.count(h.oid) != 0;
                    st = was_disc ? RPC_E_DISCONNECTED_ : CO_E_OBJNOTCONNECTED_;
                } else {
                    bool already = false;
                    for (ExportItf *x : e->itfs) if (x->iid == h.iid && x->extconn) { already = true; break; }
                    if (already) {
                        st = S_OK;
                    } else {
                        hold_locked(e);
                        apt = e->apt;
                        need_qi = true;
                    }
                }
            }
            if (need_qi) {
                tt::UnwindUndo hold_undo(e, export_unhold_cb);
                QiJob q{ e, h.iid, S_OK };
                HRESULT hr = run_in(apt, qi_job, &q);   /* QueryInterface in the object's apartment */
                st = hr < 0 ? hr : q.hr;
                tt::SysvScopedLock lk(exp_lock);
                hold_undo.end();
                unhold_locked(e, lk);
            }
            if (!send_msg(c.fd, w, M_REPLY, h.oid, h.iid, 0, 0, st < 0 ? st : S_OK)) return;
            break;
        }
        default: return;
        }
    }
}
}

/* ------------------------------------------------------------------ object references */

namespace {
tt::FiberVal<long> export_apt_override_slot;   /* biased +2 so 0 == -2 (unset) */
static inline long get_export_apt_override() { long v = export_apt_override_slot.get(); return v ? v - 2 : -2; }
static inline void set_export_apt_override(long a) { export_apt_override_slot.set(a == -2 ? 0 : a + 2); }
ProxyMgr *find_proxy_locked(DWORD pid, uint64_t oid, long apt)
{
    auto it = proxies.find(ProxyKey{ pid, oid, apt });
    return it != proxies.end() ? it->second : nullptr;
}
}

HRESULT orpc::export_itf(tt::IUnknown *itf, const GUID &iid, DWORD dest, ObjRef *out, bool extconn, bool table)
{
    memset(out, 0, sizeof *out);
    out->iid = iid;
    DWORD pid; uint64_t oid;
    if (is_proxy(itf, &pid, &oid)) {   /* a proxy goes on as a reference to its object's own process */
        out->pid = pid; out->oid = oid;
        /* the data carries a reference of its own, also when it goes back to the object's process (bug:
         * none then; this proxy's release, sent on another connection, could reach the owner before the
         * reply with the data did and disconnect the object: CO_E_OBJNOTCONNECTED on unmarshalling). That
         * one counts for us (REF_SENDER): the owner reclaims it when we die, we release it when the data
         * is not sent (review 149 F1: in the owner's own bucket nothing ever reclaimed it) */
        bool back = pid == dest;
        DWORD bucket = back ? (DWORD)getpid() : (!dest && table) ? TABLE_BUCKET : dest;
        Wr w; msg_start(w); Hdr h; Rd r;
        HRESULT hr = rpc(pid, w, M_ADDREF, oid, iid, bucket, 1, &h, &r, nullptr);
        if (hr < 0) return hr;
        if (back) out->flags = REF_SENDER;
        else if (!dest) out->flags = table ? REF_TABLE : REF_UNCLAIMED;
        return S_OK;
    }
    if (!ensure_server()) return E_OUTOFMEMORY;
    if (!itf || !tt_probe_com_slots(itf, { 0 }, false)) return E_NOINTERFACE;
    tt::IUnknown *id = nullptr;
    HRESULT qhr;
    GUID giid = IID_IUnknown;
    { tt::AppCall app; qhr = itf->QueryInterface(giid, (void **)&id); }
    if (qhr < 0 || !id) return E_NOINTERFACE;
    tt::UnwindUndo id_undo(id, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
    long ov = get_export_apt_override();
    long apt = ov != -2 ? ov : tt_com_apartment();
    if (apt < 0) apt = 0;
    if (apt > 0 && apt == tt_com_apartment()) sta_here();
    Export *e = nullptr;
    tt::IUnknown *drop_id = nullptr;
    {
        tt::SysvScopedLock lk(exp_lock);
        if (!exports) {
            auto *ex = new (std::nothrow) std::unordered_map<uint64_t, Export *>;
            auto *bi = new (std::nothrow) std::unordered_map<tt::IUnknown *, uint64_t>;
            if (!ex || !bi) { delete ex; delete bi; lk.unlock(); id_undo.end(); safe_release(id); return E_OUTOFMEMORY; }
            exports = ex; by_identity = bi;
            uint64_t r = 0;
            if (!tt_getrandom_full(&r, sizeof r))
                r = ((uint64_t)getpid() << 32) ^ (uint64_t)tt_monotonic_100ns();
            next_oid = (r & ~(1ull << 63)) | 1;   /* bug (review 103 F11): 1 in every process */
        }
        auto it = by_identity->find(id);
        if (it != by_identity->end()) { e = (*exports)[it->second]; drop_id = id; }
        else {
            e = new (std::nothrow) Export{ next_oid, id, apt, {}, {}, 0, 0, false, false };   /* keeps the identity's reference */
            if (!e) { lk.unlock(); id_undo.end(); safe_release(id); return E_OUTOFMEMORY; }
            size_t ex_need = 0, bi_need = 0, tot = 0;
            if (!orpc_hash_insert_bytes(*exports, &ex_need) ||
                !orpc_hash_insert_bytes(*by_identity, &bi_need) ||
                !tt::checked_add(ex_need, bi_need, &tot) ||
                !tt::try_alloc_probe(tot)) {
                delete e;
                lk.unlock(); id_undo.end(); safe_release(id); return E_OUTOFMEMORY;
            }
            next_oid++;
            if (!next_oid) next_oid = 1;
            (*exports)[e->oid] = e; (*by_identity)[id] = e->oid;
        }
        hold_locked(e);
    }
    id_undo.end();
    tt::UnwindUndo hold_undo(e, export_unhold_cb);
    if (drop_id) safe_release(drop_id);
    HRESULT hr = S_OK;
    bool ok = export_itf_add(e, iid, &hr, extconn);
    {
        tt::SysvScopedLock lk(exp_lock);
        if (ok && !e->disconnected) {
            out->pid = (DWORD)getpid(); out->oid = e->oid;
            DWORD bucket = dest;
            if (!dest) {
                out->flags = table ? REF_TABLE : REF_UNCLAIMED;
                if (table) bucket = TABLE_BUCKET;
            }
            if (int32_t *rp = refs_of_try(e, bucket)) { (*rp)++; e->total++; }
            else { hr = E_OUTOFMEMORY; ok = false; }
        } else if (ok) hr = RPC_E_DISCONNECTED_;
        hold_undo.end();
        unhold_locked(e, lk);
    }
    if (ok && hr >= 0) watch_client(dest);
    return hr;
}

void orpc::unexport_ref(const ObjRef &ref, DWORD dest)
{
    if (ref.flags & REF_SENDER) { if (ref.pid != (DWORD)getpid()) oneway(ref.pid, M_RELEASE, ref.oid, (DWORD)getpid(), 1); return; }
    if (ref.pid != (DWORD)getpid() || (ref.flags & REF_NOREF)) return;
    tt::SysvScopedLock lk(exp_lock);
    Export *e = find_export_locked(ref.oid);
    DWORD bucket = (ref.flags & REF_TABLE) ? TABLE_BUCKET : (ref.flags & REF_UNCLAIMED) ? 0 : dest;
    if (e) adjust_locked(e, lk, bucket, -1);
}

namespace {
struct OwnQi { tt::IUnknown *u; GUID iid; void **out; HRESULT hr; };
void own_qi(void *a) { OwnQi &q = *(OwnQi *)a; tt::AppCall app; q.hr = q.u->QueryInterface(q.iid, q.out); }
}
HRESULT orpc::import_itf(const ObjRef &ref, const GUID &iid, void **out, DWORD from)
{
    if (!tt::com_clear(out)) return E_POINTER;
    auto release_sender_ref = [&]() {
        if (ref.pid == (DWORD)getpid() && (ref.flags & REF_SENDER) && from) {
            tt::SysvScopedLock lk(exp_lock);
            Export *ex = find_export_locked(ref.oid);
            if (ex) adjust_locked(ex, lk, from, -1);
        }
    };
    long cur_apt = tt_com_apartment();
    if (ref.pid == (DWORD)getpid()) {   /* our own object came back */
        Export *e = nullptr;
        bool unclaimed = false;
        OwnQi q{};
        bool same_apt = false;
        {
            tt::SysvScopedLock lk(exp_lock);
            e = find_export_locked(ref.oid);
            if (!e) return CO_E_OBJNOTCONNECTED_;
            if (e->apt == cur_apt) {
                unclaimed = (ref.flags & REF_UNCLAIMED) && !(ref.flags & (REF_NOREF | REF_TABLE | REF_SENDER));
                if (unclaimed) {
                    int32_t *up = find_refs_of(e, 0);
                    if (!up || *up <= 0) return CO_E_OBJNOTCONNECTED_;
                    (*up)--; e->total--;
                }
                hold_locked(e);
                q = OwnQi{ e->identity, iid, out, E_NOINTERFACE };
                same_apt = true;
            }
        }
        if (same_apt) {
            tt::UnwindUndo hold_undo(e, export_unhold_cb);
            /* bug (review 103 F7): QueryInterface ran under exp_lock, on this thread whatever the object's
             * apartment: now outside the lock, in its apartment */
            HRESULT hr = run_in(e->apt, own_qi, &q);
            if (hr >= 0) hr = q.hr;
            tt::SysvScopedLock lk(exp_lock);
            if (!unclaimed && !(ref.flags & (REF_NOREF | REF_TABLE)) && !e->disconnected) {
                DWORD bucket = (ref.flags & REF_SENDER) ? from : (DWORD)getpid();
                int32_t *rp = find_refs_of(e, bucket);
                if (rp && *rp > 0) { (*rp)--; e->total--; }   /* the reference the data carried; the hold keeps total above 0 */
            }
            hold_undo.end();
            unhold_locked(e, lk);
            return hr;
        }
    }
    ProxyMgr *m = nullptr;
    if (!(ref.flags & REF_UNCLAIMED)) {
        tt::SysvScopedLock l(prox_lock);
        m = find_proxy_locked(ref.pid, ref.oid, cur_apt);
        if (m) mgr_addref(m);
    }
    if (m) {
        if (!(ref.flags & (REF_NOREF | REF_TABLE | REF_SENDER)))   /* we hold one already: give the new one back */
            oneway(ref.pid, M_RELEASE, ref.oid, (DWORD)getpid(), 1);
        release_sender_ref();
    } else {
        if (ref.flags & REF_NOREF) { release_sender_ref(); return CO_E_OBJNOTCONNECTED_; }
        ProxyMgr *cand = new (std::nothrow) ProxyMgr{ ident_vtbl, 1, ref.pid, ref.oid, cur_apt, PTHREAD_MUTEX_INITIALIZER, {} };
        if (!cand) { release_sender_ref(); return E_OUTOFMEMORY; }
        bool claimed = false;
        if (ref.flags & (REF_UNCLAIMED | REF_TABLE | REF_SENDER)) {   /* claim/addref before publishing into proxies */
            Wr w; msg_start(w); Hdr h; Rd r;
            HRESULT chr = (ref.flags & (REF_TABLE | REF_SENDER))
                ? rpc(ref.pid, w, M_ADDREF, ref.oid, iid, (DWORD)getpid(), 1, &h, &r, nullptr)
                : rpc(ref.pid, w, M_CLAIM, ref.oid, iid, 0, 0, &h, &r, nullptr);
            if (chr < 0) {
                pthread_mutex_destroy(&cand->lock);
                delete cand;
                release_sender_ref();
                if ((ref.flags & REF_UNCLAIMED) && !(ref.flags & (REF_TABLE | REF_SENDER)) &&
                    ref.pid == (DWORD)getpid() && chr != CO_E_OBJNOTCONNECTED_)
                    drop_ref(ref);
                return chr;
            }
            claimed = true;
        }
        bool won = false, oom = false;
        {
            tt::SysvScopedLock l(prox_lock);
            ProxyMgr *existing = find_proxy_locked(ref.pid, ref.oid, cur_apt);
            if (existing) {
                mgr_addref(existing);
                m = existing;
            } else {
                tt::SysvScopedLock pl(proxy_ptr_lock);
                size_t p_need = 0, lp_need = 0, tot = 0;
                if (!orpc_hash_insert_bytes(proxies, &p_need) ||
                    !orpc_hash_insert_bytes(live_proxy_ptrs, &lp_need) ||
                    !tt::checked_add(p_need, lp_need, &tot) ||
                    !tt::try_alloc_probe(tot)) {
                    oom = true;
                } else {
                    proxies[ProxyKey{ ref.pid, ref.oid, cur_apt }] = cand;
                    live_proxy_ptrs[cand] = cand;
                    m = cand;
                    won = true;
                }
            }
        }
        if (!won) {
            pthread_mutex_destroy(&cand->lock);
            delete cand;
            if (claimed || !(ref.flags & (REF_NOREF | REF_TABLE | REF_SENDER)))
                oneway(ref.pid, M_RELEASE, ref.oid, (DWORD)getpid(), 1);
        }
        release_sender_ref();
        if (oom) return E_OUTOFMEMORY;
    }
    tt::UnwindUndo m_undo(m, [](void *p) { mgr_release(static_cast<ProxyMgr *>(p)); });
    HRESULT hr = mgr_qi(m, iid, out);
    m_undo.end();
    mgr_release(m);
    return hr;
}

void orpc::drop_ref(const ObjRef &ref)
{
    if (ref.flags & REF_NOREF) return;
    DWORD bucket = (ref.flags & REF_TABLE) ? TABLE_BUCKET : (ref.flags & REF_UNCLAIMED) ? 0 : (DWORD)getpid();
    if (ref.pid == (DWORD)getpid()) {
        tt::SysvScopedLock lk(exp_lock);
        Export *e = find_export_locked(ref.oid);
        if (e) adjust_locked(e, lk, bucket, -1);
        return;
    }
    oneway(ref.pid, M_RELEASE, ref.oid, bucket, 1);
}

/* ------------------------------------------------------------------ activation */

namespace {
/* the processes that published clsid (com/class-{CLSID}.<pid>), the latest registration first; dead
 * servers' publications are removed */
std::vector<DWORD> publishers(const GUID &clsid, int req_bits = 0)
{
    char g[40]; guid_str(clsid, g);
    std::string pre = std::string("class-") + g + ".";
    std::vector<std::pair<int64_t, DWORD>> v;
    DIR *d = opendir(com_dir());
    if (!d) return {};
    while (struct dirent *de = readdir(d)) {
        if (strncmp(de->d_name, pre.c_str(), pre.size())) continue;
        const char *n = de->d_name + pre.size();
        if (!*n || strspn(n, "0123456789") != strlen(n)) continue;
        DWORD pid = (DWORD)strtoul(n, nullptr, 10);
        std::string f = std::string(com_dir()) + "/" + de->d_name;
        if (kill((pid_t)pid, 0) && errno == ESRCH) { unlink(f.c_str()); continue; }
        struct stat st;
        if (stat(f.c_str(), &st)) continue;
        if (req_bits) {
            int fd = tt_open_eintr(f.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (fd >= 0) {
                char tag = 0;
                ssize_t r = tt_read_some_fd(fd, &tag, 1);
                close(fd);
                if (r == 1 && ((req_bits == 32 && tag != '4') || (req_bits == 64 && tag != '8')))
                    continue;
            }
        }
        v.push_back({ (int64_t)st.st_mtim.tv_sec * 1000000000 + st.st_mtim.tv_nsec, pid });
    }
    closedir(d);
    std::vector<DWORD> r;
    for (size_t i = 0; i < v.size(); i++) {   /* newest first (a handful of entries) */
        size_t best = i;
        for (size_t k = i + 1; k < v.size(); k++) if (v[k].first > v[best].first) best = k;
        std::swap(v[i], v[best]);
        r.push_back(v[i].second);
    }
    return r;
}
HRESULT ask_class(DWORD pid, const GUID &clsid, const GUID &iid, void **out)
{
    Wr w; msg_start(w); w.v(iid);
    Hdr h; Rd r;
    ConnGuard used_conn;
    HRESULT hr = rpc(pid, w, M_GETCLASS, 0, clsid, 0, 0, &h, &r, &used_conn.c);
    if (hr < 0) return hr;
    ObjRef ref = r.v<ObjRef>();
    HRESULT rerr = r.err;
    used_conn.release();
    if (rerr < 0) return rerr;
    return import_itf(ref, iid, out);
}
/* a running server's class object; *hr is the last answer when none served */
bool ask_running(const GUID &clsid, DWORD ctx, const GUID &iid, void **out, HRESULT *hr)
{
    bool want32 = (ctx & 0x40000u /* CLSCTX_ACTIVATE_32_BIT_SERVER */) != 0;
    bool want64 = (ctx & 0x80000u /* CLSCTX_ACTIVATE_64_BIT_SERVER */) != 0;
    int req_bits = (want32 && !want64) ? 32 : (want64 && !want32) ? 64 : 0;
    for (DWORD pid : publishers(clsid, req_bits)) {
        if (pid == (DWORD)getpid()) continue;
        *hr = ask_class(pid, clsid, iid, out);
        if (*hr != RPC_S_SERVER_UNAVAILABLE_ && *hr != CO_E_CLASSNOTREG_) return true;
    }
    return false;
}
TT_GUID(CLSID_ShellWindows_, 0x9BA05972, 0xF6A8, 0x11CF, 0xA4, 0x42, 0x00, 0xA0, 0xC9, 0x0A, 0x8F, 0x39);
}

void orpc::publish_class(const GUID &clsid, bool on)
{
    if (!com_ok()) return;
    std::string p = class_path(clsid) + "." + std::to_string(getpid());
    if (!on) { unlink(p.c_str()); return; }
    if (!ensure_server()) return;
    char tag = TT_64 ? '8' : '4';
    tt_write_file_atomic(p.c_str(), &tag, 1, 0600, false);
}

namespace {
/* the class's AppID names a service that serves it (AppID\{appid} LocalService): its name. Both from HKLM only, as
 * Windows reads LocalService registrations (review 162 M2: an unelevated program's HKCU class could name any
 * installed service, which activation then starts as the SCM, without SERVICE_START) */
bool local_service(const GUID &clsid, WCHAR *out, DWORD bytes)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    typedef LONG (WINAPI *rgv_t)(void *, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    auto get = [](const std::string &k, const char *v, WCHAR *buf, DWORD size) {
        WCHAR key[160], name[32];
        tt_utf8_to_utf16(k.c_str(), -1, key, 160);
        tt_utf8_to_utf16(v, -1, name, 32);
        DWORD n = size;
        rgv_t rgv = ORPC_FN("advapi32", "RegGetValueW", rgv_t);
        void *hklm = (void *)(intptr_t)(LONG)0x80000002 /* HKLM */;
        if (!rgv(hklm, key, name, 2 /* RRF_RT_REG_SZ */, nullptr, buf, &n) && buf[0]) return true;
        n = size;
        DWORD alt = TT_64 ? 0x00020000u /* RRF_SUBKEY_WOW6432KEY */ : 0x00010000u /* RRF_SUBKEY_WOW6464KEY */;
        return !rgv(hklm, key, name, 2u | alt, nullptr, buf, &n) && buf[0];
    };
    char g[40]; guid_str(clsid, g);
    WCHAR appid[64];
    if (!get(std::string("Software\\Classes\\CLSID\\") + g, "AppID", appid, sizeof appid) || appid[0] != '{') return false;
    char a8[64];
    size_t i = 0;
    for (; appid[i] && i < 63; i++) a8[i] = (char)appid[i];
    a8[i] = 0;
    return get(std::string("Software\\Classes\\AppID\\") + a8, "LocalService", out, bytes);
}
bool appid_interactive_user(const GUID &clsid)
{
    typedef LONG (WINAPI *rgv_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    rgv_t rgv = ORPC_FN("advapi32", "RegGetValueW", rgv_t);
    if (!rgv) return false;
    HANDLE hklm = (HANDLE)(LONG_PTR)(int)0x80000002;
    auto get = [&](const std::string &sub, const char *val, WCHAR *buf, DWORD bytes) -> bool {
        WCHAR key[256], name[32];
        tt_utf8_to_utf16(sub.c_str(), -1, key, 256);
        tt_utf8_to_utf16(val, -1, name, 32);
        DWORD n = bytes;
        if (!rgv(hklm, key, name, 2u /* RRF_RT_REG_SZ */, nullptr, buf, &n) && buf[0]) return true;
        DWORD alt = sizeof(void *) == 8 ? 0x00020000u : 0x00010000u;
        n = bytes;
        return !rgv(hklm, key, name, 2u | alt, nullptr, buf, &n) && buf[0];
    };
    char g[40]; guid_str(clsid, g);
    WCHAR appid[64], runas[64];
    if (!get(std::string("Software\\Classes\\CLSID\\") + g, "AppID", appid, sizeof appid) || appid[0] != '{') return false;
    char a8[64]; size_t i = 0;
    for (; appid[i] && i < 63; i++) a8[i] = (char)appid[i];
    a8[i] = 0;
    if (!get(std::string("Software\\Classes\\AppID\\") + a8, "RunAs", runas, sizeof runas)) return false;
    tt::U8 ra(runas);
    return ra.c_str() && !strcasecmp(ra.c_str(), "Interactive User");
}
/* Checks whether the PE executable named in a LocalServer32 command line matches the requested 32/64-bit server flag.
 * Returns 0 if unreadable/unknown, 32 for i386 (0x014C), 64 for x86-64 (0x8664). */
int local_server_pe_bits(const WCHAR *cmd)
{
    if (!cmd || !*cmd) return 0;
    while (*cmd == ' ' || *cmd == '\t') cmd++;
    const WCHAR *start = cmd;
    if (*cmd == '"') {
        start = ++cmd;
        while (*cmd && *cmd != '"') cmd++;
    } else {
        while (*cmd && *cmd != ' ' && *cmd != '\t') cmd++;
    }
    size_t n = (size_t)(cmd - start);
    if (!n || n > (size_t)INT32_MAX) return 0;
    int need = tt_utf16_to_utf8(start, (int)n, nullptr, 0);
    if (need <= 0) return 0;
    std::string exe8((size_t)need, '\0');
    if (tt_utf16_to_utf8(start, (int)n, exe8.data(), need) <= 0) return 0;
    char *unix_path = tt_win_to_unix(exe8.c_str());
    if (!unix_path) return 0;
    int fd = tt_open_regular_ro(unix_path, nullptr);
    free(unix_path);
    if (fd < 0) return 0;
    std::unique_ptr<uint8_t[]> hdr(new (std::nothrow) uint8_t[4096]);
    if (!hdr) { close(fd); return 0; }
    ssize_t r = tt_read_some_fd(fd, hdr.get(), 4096);
    close(fd);
    if (r < 64) return 0;
    tt_pe_view pv{};
    if (!tt_pe_parse(hdr.get(), (size_t)r, &pv, false)) return 0;
    return pv.is_pe64 ? 64 : 32;
}
bool pick_local_server_cmd(const GUID &clsid, DWORD ctx, WCHAR *cmd, DWORD bytes)
{
    bool want32 = (ctx & 0x40000u /* CLSCTX_ACTIVATE_32_BIT_SERVER */) != 0;
    bool want64 = (ctx & 0x80000u /* CLSCTX_ACTIVATE_64_BIT_SERVER */) != 0;
    int req_bits = (want32 && !want64) ? 32 : (want64 && !want32) ? 64 : 0;
    DWORD v1 = (req_bits == 32) ? 0x00020000u : (req_bits == 64) ? 0x00010000u : (TT_64 ? 0x00010000u : 0x00020000u);
    DWORD v2 = (v1 == 0x00010000u) ? 0x00020000u : 0x00010000u;
    DWORD views[2] = { v1, v2 };
    for (DWORD v : views) {
        if (!tt_com_class_value_view(clsid, "\\LocalServer32", v, cmd, bytes)) continue;
        if (!req_bits) return true;
        int bits = local_server_pe_bits(cmd);
        if (bits == req_bits || bits == 0) return true;
    }
    return false;
}
/* a class served by a Windows service (LocalService): start the service through the SCM unless it runs,
 * then wait for it to publish the class (CoRegisterClassObject), as long as it does not stop; two minutes
 * at most, as for a LocalServer32 */
HRESULT service_class_object(const GUID &clsid, DWORD ctx, const WCHAR *svc_name, const GUID &iid, void **out)
{
    typedef HANDLE (WINAPI *open_scm_t)(const WCHAR *, const WCHAR *, DWORD);
    typedef HANDLE (WINAPI *open_svc_t)(HANDLE, const WCHAR *, DWORD);
    typedef BOOL (WINAPI *close_t)(HANDLE);
    struct Status { DWORD type, state, accepted, exit, svc_exit, checkpoint, wait_hint; };
    HANDLE scm = ORPC_FN("advapi32", "OpenSCManagerW", open_scm_t)(nullptr, nullptr, 1 /* SC_MANAGER_CONNECT */);
    tt_scm_system = true;
    HANDLE svc = scm ? ORPC_FN("advapi32", "OpenServiceW", open_svc_t)(scm, svc_name, 0x14 /* SERVICE_QUERY_STATUS | SERVICE_START */) : nullptr;
    tt_scm_system = false;
    if (scm) ORPC_FN("advapi32", "CloseServiceHandle", close_t)(scm);
    if (!svc) {
        TT_TRACE("COM: the service of {%08x-...} is not installed\n", clsid.d1);
        return CO_E_SERVER_EXEC_FAILURE_;
    }
    HRESULT hr;
    if (ask_running(clsid, ctx, iid, out, &hr)) { ORPC_FN("advapi32", "CloseServiceHandle", close_t)(svc); return hr; }
    if (!ORPC_FN("advapi32", "StartServiceW", BOOL (WINAPI *)(HANDLE, DWORD, const WCHAR **))(svc, 0, nullptr)) {
        DWORD e = ORPC_FN("kernel32", "GetLastError", DWORD (WINAPI *)(void))();
        if (e != 1056 /* ERROR_SERVICE_ALREADY_RUNNING */) {
            TT_TRACE("COM: the service of {%08x-...} does not start (error %u)\n", clsid.d1, (unsigned)e);
            ORPC_FN("advapi32", "CloseServiceHandle", close_t)(svc);
            return CO_E_SERVER_EXEC_FAILURE_;
        }
    }
    hr = CO_E_SERVER_EXEC_FAILURE_;
    for (int ms = 0; ms < 120000; ms += 10) {
        if (ask_running(clsid, ctx, iid, out, &hr)) break;
        hr = CO_E_SERVER_EXEC_FAILURE_;
        Status st = {};
        if (!ORPC_FN("advapi32", "QueryServiceStatus", BOOL (WINAPI *)(HANDLE, Status *))(svc, &st) || st.state == 1 /* SERVICE_STOPPED */) {
            if (ms > 500) { TT_TRACE("COM: the service of {%08x-...} stopped before registering\n", clsid.d1); break; }
        }
        ORPC_FN("kernel32", "Sleep", void (WINAPI *)(DWORD))(10);
    }
    ORPC_FN("advapi32", "CloseServiceHandle", close_t)(svc);
    return hr;
}
}

extern __thread bool tt_spawn_deelevate, tt_spawn_no_job, tt_spawn_session1;
HRESULT tt_orpc_local_class_object_ctx(const GUID &clsid, DWORD ctx, const GUID &iid, void **out)
{
    if (tt_com_in_input_sync_call()) return (HRESULT)0x8001010Du; /* RPC_E_CANTCALLOUT_ININPUTSYNCCALL */
    if (!com_ok()) return CO_E_SERVER_EXEC_FAILURE_;   /* no private directory to meet servers in */
    std::string cp = class_path(clsid);
    HRESULT hr;
    if (ask_running(clsid, ctx, iid, out, &hr)) return hr;
    /* a service named by the class's AppID (LocalService) serves it before any LocalServer32, as on Windows */
    WCHAR svc[256];
    if (local_service(clsid, svc, sizeof svc)) return service_class_object(clsid, ctx, svc, iid, out);
    /* the server's command line: LocalServer32 (checking both 64/32 views & ACTIVATE_32/64_BIT_SERVER), else Explorer */
    std::unique_ptr<WCHAR[]> cmd(new (std::nothrow) WCHAR[2048]);
    if (!cmd) return E_OUTOFMEMORY;
    bool explorer = false;
    if (!pick_local_server_cmd(clsid, ctx, cmd.get(), 2048 * sizeof(WCHAR) - 40)) {
        if (!(clsid == CLSID_ShellWindows_)) return REGDB_E_CLASSNOTREG;
        const char *e = "C:\\windows\\explorer.exe";
        tt_utf8_to_utf16(e, -1, cmd.get(), 64);
        explorer = true;
    }
    /* Windows waits two minutes for CoRegisterClassObject: here for another client's launch, and then as long for a server of
     * our own (bug: that one had only what the wait for the lock had left).
     * Test hook (TITANIA_TEST_HOOKS=1, TT_TEST_COM_LAUNCH_MS=ms) */
    static const unsigned COM_LAUNCH_MS = 120000;
    static const unsigned limit_ms = [] { const char *h = getenv("TITANIA_TEST_HOOKS"), *n = getenv("TT_TEST_COM_LAUNCH_MS"); return h && h[0] == '1' && n ? (unsigned)atoi(n) : COM_LAUNCH_MS; }();
    /* one launch at a time per class (two clients must not start two servers) */
    std::string lp = cp + ".lock";
    tt::ScopedFlockFd lfk(tt_open_eintr(lp.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600));
    const bool busy = lfk.fd() >= 0 && lfk.lock_for(LOCK_EX, limit_ms) && errno == EWOULDBLOCK;
    if (ask_running(clsid, ctx, iid, out, &hr)) return hr;   /* another client started it meanwhile */
    if (busy) { TT_TRACE("COM: another client still starts the server of {%08x-...}\n", clsid.d1); return CO_E_SERVER_EXEC_FAILURE_; }
    const uint64_t end = tt_monotonic_100ns() + (uint64_t)limit_ms * 10000u;
    size_t n = tt_wcslen(cmd.get());
    const char *arg = " -Embedding";
    for (int i = 0; arg[i]; i++) cmd[n++] = (WCHAR)arg[i];
    cmd[n] = 0;
    typedef BOOL (WINAPI *cp_t)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *);
    typedef DWORD (WINAPI *wait_t)(HANDLE, DWORD);
    cp_t create_proc = ORPC_FN("kernel32", "CreateProcessW", cp_t);
    wait_t wait = ORPC_FN("kernel32", "WaitForSingleObject", wait_t);
    auto close_h = ORPC_FN("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE));
    const bool interactive = explorer || (clsid == CLSID_ShellWindows_) || appid_interactive_user(clsid);
    hr = CO_E_SERVER_EXEC_FAILURE_;
    for (int attempt = 0; attempt < 2; attempt++) {
        if (attempt == 1) {
            if (!explorer || TT_64) break;
            /* 32-bit process without a runnable 64-bit companion: fall back to the 32-bit SysWOW64 explorer stub */
            const char *e32 = "C:\\windows\\SysWOW64\\explorer.exe -Embedding";
            tt_utf8_to_utf16(e32, -1, cmd.get(), 2048);
        }
        struct STARTUPINFOW_ { DWORD cb; void *r, *desk, *title; DWORD x, y, w, h, cx, cy, fill, flags; WORD show, cb2; void *r2; HANDLE in, out, err; } si = {};
        si.cb = sizeof si;
        struct { HANDLE process, thread; DWORD pid, tid; } pi = {};
        tt::UnwindUndo spawn_undo(
            []() -> void * { return (void *)(uintptr_t)((tt_spawn_deelevate ? 1u : 0u) | (tt_spawn_session1 ? 2u : 0u) | (tt_spawn_no_job ? 4u : 0u)); },
            [](void *v) {
                uintptr_t f = (uintptr_t)v;
                tt_spawn_deelevate = (f & 1u) != 0;
                tt_spawn_session1 = (f & 2u) != 0;
                tt_spawn_no_job = (f & 4u) != 0;
            });
        const bool prev_de = tt_spawn_deelevate, prev_s1 = tt_spawn_session1, prev_nj = tt_spawn_no_job;
        tt_spawn_deelevate = interactive;   /* Explorer / Interactive User runs with the user's filtered token */
        tt_spawn_session1 = interactive;    /* Explorer / Interactive User runs in Session 1, not Session 0 */
        tt_spawn_no_job = true;      /* RPCSS starts it on Windows */
        BOOL ok = create_proc(nullptr, cmd.get(), nullptr, nullptr, FALSE, 0, nullptr,
                              (const WCHAR *)u"C:\\windows\\system32" /* as RPCSS, not the client's directory */, &si, &pi);
        spawn_undo.back();
        tt_spawn_deelevate = prev_de;
        tt_spawn_session1 = prev_s1;
        tt_spawn_no_job = prev_nj;
        spawn_undo.end();
        if (!ok) {
            TT_TRACE("COM: cannot start the server of {%08x-...}\n", clsid.d1);
            continue;
        }
        std::string mine = cp + "." + std::to_string(tt_linux_id(pi.pid));
        bool exited = false;
        for (int ms = 0; tt_monotonic_100ns() < end;) {
            if (!access(mine.c_str(), F_OK)) { hr = ask_class(tt_linux_id(pi.pid), clsid, iid, out); break; }
            if (!wait(pi.process, ms < 100 ? 1 : 10)) { TT_TRACE("COM: the server of {%08x-...} exited before registering\n", clsid.d1); exited = true; break; }
            ms += ms < 100 ? 1 : 10;
        }
        close_h(pi.process);
        close_h(pi.thread);
        if (!exited) break;
    }
    return hr;
}
HRESULT orpc::local_class_object(const GUID &clsid, const GUID &iid, void **out)
{
    return tt_orpc_local_class_object_ctx(clsid, 0, iid, out);
}

bool orpc::sta_ready(void) { return sta_here() != nullptr; }
HWND orpc::sta_window(void) { return my_apt ? my_apt->hwnd : nullptr; }
bool orpc::run_sta_calls(void)
{
    Apt *a = my_apt;
    if (!a) return false;
    { tt::SysvScopedLock l(a->lock); if (a->q.empty()) return false; }
    drain(a, true);   /* each call leaves the queue before it runs, without the lock; its WM_ORPC finds nothing then */
    return true;
}
namespace {
struct StaCall {
    void (*f)(void *);
    void *arg;
    HANDLE done;
    tt_object *done_obj;
    HRESULT hr;
    LONG refs;
    StaCall *retired_next;
    void close_done()
    {
        HANDLE h = __atomic_exchange_n(&done, nullptr, __ATOMIC_ACQ_REL);
        tt_object *o = __atomic_exchange_n(&done_obj, nullptr, __ATOMIC_ACQ_REL);
        if (h && o) tt_handle_close_if(h, o);
        if (o) tt_object_release(o);
    }
    void unref()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            close_done();
            delete this;
        }
    }
};
struct MtaCall {
    void (*f)(void *);
    void *arg;
    HANDLE t;
    tt_object *t_obj;
    bool finished;
    bool waited;
    LONG refs;
    MtaCall *retired_next;
    void close_thread()
    {
        HANDLE h = __atomic_exchange_n(&t, nullptr, __ATOMIC_ACQ_REL);
        tt_object *o = __atomic_exchange_n(&t_obj, nullptr, __ATOMIC_ACQ_REL);
        if (h && o) tt_handle_close_if(h, o);
        if (o) tt_object_release(o);
    }
    void unref()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            close_thread();
            delete this;
        }
    }
};
pthread_mutex_t retired_call_lock = PTHREAD_MUTEX_INITIALIZER;
StaCall *retired_sta_head = nullptr;
MtaCall *retired_mta_head = nullptr;
void drain_retired_calls();
TT_RETIRE_DRAIN_HOOK(g_orpc_call_drain_hook, drain_retired_calls)
static void repush_retired_sta(void *p)
{
    auto *list = static_cast<StaCall *>(p);
    if (!list) return;
    StaCall *tail = list;
    while (tail->retired_next) tail = tail->retired_next;
    {
        tt::PlainLock l(retired_call_lock);
        tail->retired_next = retired_sta_head;
        __atomic_store_n(&retired_sta_head, list, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_orpc_call_drain_hook);
}
static void repush_retired_mta(void *p)
{
    auto *list = static_cast<MtaCall *>(p);
    if (!list) return;
    MtaCall *tail = list;
    while (tail->retired_next) tail = tail->retired_next;
    {
        tt::PlainLock l(retired_call_lock);
        tail->retired_next = retired_mta_head;
        __atomic_store_n(&retired_mta_head, list, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_orpc_call_drain_hook);
}
void drain_retired_calls()
{
    if (!__atomic_load_n(&retired_sta_head, __ATOMIC_ACQUIRE) &&
        !__atomic_load_n(&retired_mta_head, __ATOMIC_ACQUIRE))
        return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_orpc_call_drain_hook);
        return;
    }
    tt::UnwindUndo sta_u(nullptr, repush_retired_sta, /*at_end=*/true);
    tt::UnwindUndo mta_u(nullptr, repush_retired_mta, /*at_end=*/true);
    StaCall *sl = nullptr;
    MtaCall *ml = nullptr;
    {
        tt::SysvScopedLock l(retired_call_lock);
        sl = retired_sta_head; __atomic_store_n(&retired_sta_head, (StaCall *)nullptr, __ATOMIC_RELEASE);
        ml = retired_mta_head; __atomic_store_n(&retired_mta_head, (MtaCall *)nullptr, __ATOMIC_RELEASE);
        sta_u.held(sl);
        mta_u.held(ml);
    }
    while (sl) {
        StaCall *cur = sl;
        {
            tt::NoSuspend ns;
            sl = cur->retired_next;
            sta_u.held(sl);
            cur->retired_next = nullptr;
        }
        cur->close_done();
        delete cur;
    }
    while (ml) {
        MtaCall *cur = ml;
        {
            tt::NoSuspend ns;
            ml = cur->retired_next;
            mta_u.held(ml);
            cur->retired_next = nullptr;
        }
        cur->close_thread();
        delete cur;
    }
    mta_u.end();
    sta_u.end();
}
void sta_call_run(void *p)
{
    StaCall *c = (StaCall *)p;
    c->f(c->arg);
    ORPC_FN("kernel32", "SetEvent", BOOL (WINAPI *)(HANDLE))(c->done);
    c->unref();
}
void sta_call_fail(void *p)
{
    StaCall *c = (StaCall *)p;
    c->hr = RPC_E_DISCONNECTED_;
    ORPC_FN("kernel32", "SetEvent", BOOL (WINAPI *)(HANDLE))(c->done);
    c->unref();
}
void sta_call_wait_unwind(void *p)
{
    if (!p) return;
    StaCall *c = (StaCall *)p;
    if (c->done) ORPC_FN("kernel32", "WaitForSingleObject", DWORD (WINAPI *)(HANDLE, DWORD))(c->done, INFINITE);
}
void sta_call_clean_unwind(void *p) { if (p) ((StaCall *)p)->unref(); }
void sta_call_end_unwind(void *p)
{
    if (!tt_unwind_ending || !p) return;
    StaCall *c = (StaCall *)p;
    if (__atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        {
            tt::PlainLock l(retired_call_lock);
            c->retired_next = retired_sta_head;
            __atomic_store_n(&retired_sta_head, c, __ATOMIC_RELEASE);
        }
        tt_retire_drain_mark(&g_orpc_call_drain_hook);
    }
}

void mta_call_wait_unwind(void *p)
{
    if (!p) return;
    MtaCall *c = (MtaCall *)p;
    if (c->t && ORPC_FN("kernel32", "WaitForSingleObject", DWORD (WINAPI *)(HANDLE, DWORD))(c->t, INFINITE) == 0)
        c->waited = true;
}
void mta_call_clean_unwind(void *p)
{
    if (!p) return;
    MtaCall *c = (MtaCall *)p;
    if (c->waited) { c->close_thread(); delete c; }
    else c->unref();
}
void mta_call_end_unwind(void *p)
{
    if (!tt_unwind_ending || !p) return;
    MtaCall *c = (MtaCall *)p;
    if (__atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        {
            tt::PlainLock l(retired_call_lock);
            c->retired_next = retired_mta_head;
            __atomic_store_n(&retired_mta_head, c, __ATOMIC_RELEASE);
        }
        tt_retire_drain_mark(&g_orpc_call_drain_hook);
    }
}
DWORD WINAPI mta_call_thread(void *p)
{
    MtaCall *c = (MtaCall *)p;
    tt_com_set_dispatcher_mta(true);
    c->f(c->arg);
    __atomic_store_n(&c->finished, true, __ATOMIC_RELEASE);
    tt_com_set_dispatcher_mta(false);
    c->unref();
    return 0;
}
void restore_export_apt_override(void *p) { set_export_apt_override((long)(intptr_t)p); }
}
HRESULT orpc::call_sta(long apt, void (*f)(void *), void *arg)
{
    drain_retired_calls();
    long here = tt_com_apartment();
    if (apt == 0 && here > 0) {
        /* COMW-2: STA calling an MTA object in the same process runs on an MTA thread while the STA pumps via
         * CoWaitForMultipleHandles directly on the thread handle (survives ExitThread/TerminateThread/uncaught SEH). */
        if (!tt_com_mta_alive() || tt_process_only_exiter()) return RPC_E_DISCONNECTED_;
        tt::UnwindUndo clean_undo(nullptr, mta_call_clean_unwind, false);
        tt::UnwindUndo end_undo(nullptr, mta_call_end_unwind, true);
        tt::UnwindUndo wait_undo(nullptr, mta_call_wait_unwind, false);
        MtaCall *c = nullptr;
        HANDLE t = nullptr;
        {
            tt::NoStop ns;
            c = new (std::nothrow) MtaCall{ f, arg, nullptr, nullptr, false, false, 2, nullptr };
            if (!c) return E_OUTOFMEMORY;
            DWORD err = 0;
            t = tt_thread_create_native((void *)mta_call_thread, c, &err);
            if (!t) { delete c; return E_OUTOFMEMORY; }
            tt_object *t_obj = tt_handle_get(t, TT_OBJ_THREAD);
            c->t_obj = t_obj;
            __atomic_store_n(&c->t, t, __ATOMIC_RELEASE);
            clean_undo.held(c);
            end_undo.held(c);
            wait_undo.held(c);
        }
        DWORD index;
        if (ORPC_FN("ole32", "CoWaitForMultipleHandles", HRESULT (WINAPI *)(DWORD, DWORD, ULONG, const HANDLE *, DWORD *))(0, INFINITE, 1, &t, &index) >= 0)
            c->waited = true;
        else
            c->waited = (ORPC_FN("kernel32", "WaitForSingleObject", DWORD (WINAPI *)(HANDLE, DWORD))(t, INFINITE) == 0);
        bool ok = false;
        bool waited = false;
        {
            tt::NoSuspend ns;
            wait_undo.end();
            end_undo.end();
            clean_undo.end();
            ok = __atomic_load_n(&c->finished, __ATOMIC_ACQUIRE);
            waited = c->waited;
        }
        /* Once thread t has exited, deleting c directly also reclaims it if ExitThread/TerminateThread skipped unref. */
        if (waited) { c->close_thread(); delete c; } else c->unref();
        return ok ? S_OK : (HRESULT)0x800706BEu /* RPC_S_CALL_FAILED */;
    }
    if (here <= 0 || here == apt) return run_in(apt, f, arg);
    tt::UnwindUndo clean_undo(nullptr, sta_call_clean_unwind, false);
    tt::UnwindUndo end_undo(nullptr, sta_call_end_unwind, true);
    tt::UnwindUndo wait_undo(nullptr, sta_call_wait_unwind, false);
    HANDLE done = ORPC_FN("kernel32", "CreateEventW", HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *))(nullptr, TRUE, FALSE, nullptr);
    if (!done) return E_OUTOFMEMORY;
    tt_object *done_obj = tt_handle_get(done, TT_OBJ_EVENT);
    StaCall *c = new (std::nothrow) StaCall{ f, arg, done, done_obj, S_OK, 2, nullptr };
    if (!c) {
        if (done_obj) { tt_handle_close_if(done, done_obj); tt_object_release(done_obj); }
        return E_OUTOFMEMORY;
    }
    if (!run_async(apt, sta_call_run, c, sta_call_fail)) {
        c->close_done();
        delete c;
        return RPC_E_DISCONNECTED_;
    }
    {
        tt::NoSuspend ns;
        clean_undo.held(c);
        end_undo.held(c);
        wait_undo.held(c);
    }
    DWORD index;
    if (ORPC_FN("ole32", "CoWaitForMultipleHandles", HRESULT (WINAPI *)(DWORD, DWORD, ULONG, const HANDLE *, DWORD *))(0, INFINITE, 1, &c->done, &index) < 0)
        ORPC_FN("kernel32", "WaitForSingleObject", DWORD (WINAPI *)(HANDLE, DWORD))(c->done, INFINITE);
    HRESULT hr;
    {
        tt::NoSuspend ns;
        wait_undo.end();
        end_undo.end();
        clean_undo.end();
        hr = c->hr;
    }
    c->unref();
    return hr;
}

namespace {
void teardown_exports(Export *gone, bool release_extconn)
{
    if (!gone) return;
    struct TeardownState {
        Export *gone;
        Export *done = nullptr;
        bool release_extconn;
        bool waited = false;
        uintptr_t self;
        pid_t self_tid;
        tt::IUnknown *ec_sbo_u[4];
        GUID ec_sbo_iid[4];
        tt::IUnknown *stub_sbo[8];
        tt::IUnknown *unk_sbo[8];
        size_t n_ec = 0, n_stub = 0, n_unk = 0;
        std::vector<std::pair<tt::IUnknown *, GUID>> ec;
        std::vector<tt::IUnknown *> stubs;
        std::vector<tt::IUnknown *> unks;
        tt::IUnknown *identity = nullptr;

        static void finish_exports(Export *list)
        {
            if (!list) return;
            Export *unheld = nullptr;
            {
                tt::SysvScopedLock lk(exp_lock);
                for (Export *e = list; e; ) {
                    Export *next = e->teardown_next;
                    e->teardown_next = nullptr;
                    e->released = true;
                    if (!e->holds) { e->teardown_next = unheld; unheld = e; }
                    e = next;
                }
            }
            for (Export *e = unheld; e; ) {
                Export *next = e->teardown_next;
                e->teardown_next = nullptr;
                free_export(e);
                e = next;
            }
        }

        static void wait_pinners_locked(Export *e, uintptr_t self, pid_t self_tid, bool rel_ec)
        {
            for (;;) {
                bool wait_pin = false;
                for (size_t i = 0; i < exp_pinners.size(); i++) {
                    const ExpPinner &p = exp_pinners[i];
                    bool same_tid_skip = (p.tid == self_tid && (e->apt > 0 || rel_ec));
                    if (p.e == e && p.fiber_id != self && !same_tid_skip &&
                        !(p.tid && tt_thread_tid_stopped(p.tid, false))) {
                        wait_pin = true;
                        break;
                    }
                }
                if (!wait_pin) break;
                tt_cond_wait_look(&exp_cv, &exp_lock);
            }
        }

        bool push_ec(tt::IUnknown *u, const GUID &iid)
        {
            if (n_ec < 4u) { ec_sbo_u[n_ec] = u; ec_sbo_iid[n_ec] = iid; n_ec++; return true; }
            if (!tt::try_vec_grow(ec, ec.size() + 1u)) return false;
            ec.push_back({ u, iid });
            return true;
        }
        bool push_stub(tt::IUnknown *u)
        {
            if (n_stub < 8u) { stub_sbo[n_stub++] = u; return true; }
            if (!tt::try_vec_grow(stubs, stubs.size() + 1u)) return false;
            stubs.push_back(u);
            return true;
        }
        bool push_unk(tt::IUnknown *u)
        {
            if (n_unk < 8u) { unk_sbo[n_unk++] = u; return true; }
            if (!tt::try_vec_grow(unks, unks.size() + 1u)) return false;
            unks.push_back(u);
            return true;
        }

        static void drain(void *p)
        {
            auto *st = static_cast<TeardownState *>(p);
            if (!st) return;
            if (!tt_unwind_ending) {
                tt::UnwindUndo retry(st, drain, false, true);
                for (;;) {
                    while (!st->ec.empty()) {
                        auto ecp = st->ec.back();
                        st->ec.pop_back();
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        tt_extconn_release(ecp.first, ecp.second);
                    }
                    while (st->n_ec > 0) {
                        size_t idx = --st->n_ec;
                        tt::IUnknown *u = st->ec_sbo_u[idx];
                        GUID iid = st->ec_sbo_iid[idx];
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        tt_extconn_release(u, iid);
                    }
                    while (!st->stubs.empty()) {
                        tt::IUnknown *s = st->stubs.back();
                        st->stubs.pop_back();
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        tt::UnwindUndo su(s, [](void *sp) { if (!tt_unwind_ending) safe_release(static_cast<tt::IUnknown *>(sp)); }, false, true);
                        safe_disconnect(s);
                        su.end();
                        safe_release(s);
                    }
                    while (st->n_stub > 0) {
                        tt::IUnknown *s = st->stub_sbo[--st->n_stub];
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        tt::UnwindUndo su(s, [](void *sp) { if (!tt_unwind_ending) safe_release(static_cast<tt::IUnknown *>(sp)); }, false, true);
                        safe_disconnect(s);
                        su.end();
                        safe_release(s);
                    }
                    while (!st->unks.empty()) {
                        tt::IUnknown *u = st->unks.back();
                        st->unks.pop_back();
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        safe_release(u);
                    }
                    while (st->n_unk > 0) {
                        tt::IUnknown *u = st->unk_sbo[--st->n_unk];
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        safe_release(u);
                    }
                    if (tt::IUnknown *id = st->identity) {
                        st->identity = nullptr;
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        safe_release(id);
                    }
                    Export *e = st->gone;
                    if (!e) break;
                    bool more = false;
                    {
                        tt::SysvScopedLock l(exp_lock);
                        if (!st->waited) {
                            wait_pinners_locked(e, st->self, st->self_tid, st->release_extconn);
                            st->waited = true;
                        }
                        for (ExportItf *x : e->itfs) {
                            if (x->extconn && e->identity) {
                                if (st->release_extconn && !st->push_ec(e->identity, x->iid)) { more = true; break; }
                                x->extconn = false;
                            }
                            if (x->stub) {
                                if (!st->push_stub(x->stub)) { more = true; break; }
                                x->stub = nullptr;
                            }
                            if (x->itf && x->owns_itf) {
                                if (!st->push_unk(x->itf)) { more = true; break; }
                                x->itf = nullptr;
                            } else {
                                x->itf = nullptr;
                            }
                        }
                        if (!more && e->identity) {
                            st->identity = e->identity;
                            e->identity = nullptr;
                        }
                    }
                    if (!more) {
                        st->gone = e->teardown_next;
                        e->teardown_next = st->done;
                        st->done = e;
                        st->waited = false;
                    }
                }
                Export *done_list = st->done;
                st->done = nullptr;
                finish_exports(done_list);
                retry.end();
            } else {
                Export *d = st->done; st->done = nullptr;
                Export *g = st->gone; st->gone = nullptr;
                finish_exports(d);
                finish_exports(g);
            }
            delete st;
        }
    };

    uintptr_t self = exp_fiber_id.get();
    pid_t self_tid = tt_current()->tid;
    auto *st = new (std::nothrow) TeardownState;
    if (st) {
        st->gone = gone;
        st->release_extconn = release_extconn;
        st->self = self;
        st->self_tid = self_tid;
        TeardownState::drain(st);
        return;
    }

    /* OOM fallback: drain one COM ref at a time without heap-boxing, always freeing Export nodes. */
    tt::UnwindUndo oom_u(gone, [](void *p) { TeardownState::finish_exports(static_cast<Export *>(p)); }, false, true);
    while (gone) {
        Export *e = gone;
        bool waited = false;
        for (;;) {
            tt::IUnknown *ec_u = nullptr, *stub_u = nullptr, *itf_u = nullptr, *id_u = nullptr;
            GUID ec_iid{};
            bool any = false;
            {
                tt::SysvScopedLock l(exp_lock);
                if (!waited) {
                    TeardownState::wait_pinners_locked(e, self, self_tid, release_extconn);
                    waited = true;
                }
                for (ExportItf *x : e->itfs) {
                    if (x->extconn && e->identity) {
                        x->extconn = false;
                        if (release_extconn) { ec_u = e->identity; ec_iid = x->iid; any = true; break; }
                    }
                    if (x->stub) { stub_u = x->stub; x->stub = nullptr; any = true; break; }
                    if (x->itf && x->owns_itf) { itf_u = x->itf; x->itf = nullptr; any = true; break; }
                    x->itf = nullptr;
                }
                if (!any && e->identity) { id_u = e->identity; e->identity = nullptr; any = true; }
            }
            if (ec_u) tt_extconn_release(ec_u, ec_iid);
            else if (stub_u) {
                tt::UnwindUndo su(stub_u, [](void *sp) { if (!tt_unwind_ending) safe_release(static_cast<tt::IUnknown *>(sp)); }, false, true);
                safe_disconnect(stub_u);
                su.end();
                safe_release(stub_u);
            } else if (itf_u) safe_release(itf_u);
            else if (id_u) safe_release(id_u);
            else break;
        }
        gone = e->teardown_next;
        e->teardown_next = nullptr;
        oom_u.held(gone);
        TeardownState::finish_exports(e);
    }
    oom_u.end();
}
}

void tt_orpc_disconnect_object(tt::IUnknown *identity, long apt)
{
    if (!identity) return;
    Export *gone = nullptr;
    {
        tt::SysvScopedLock l(exp_lock);
        if (exports && by_identity) {
            auto bit = by_identity->find(identity);
            if (bit != by_identity->end()) {
                auto eit = exports->find(bit->second);
                if (eit != exports->end() && eit->second->apt == apt) {
                    Export *e = eit->second;
                    by_identity->erase(bit);
                    exports->erase(eit);
                    e->disconnected = true;
                    record_disc_oid_locked(e->oid);
                    e->teardown_next = gone;
                    gone = e;
                }
            }
        }
    }
    if (gone) teardown_exports(gone, false);
}

void orpc::apartment_ended(long apt)
{
    if (apt < 0) return;
    /* RCM-5: disconnect all client proxies belonging to this apartment (both STA and MTA) and return server refs */
    ProxyMgr *disc_proxies = nullptr;
    {
        tt::SysvScopedLock l(prox_lock);
        for (auto it = proxies.begin(); it != proxies.end();) {
            ProxyMgr *m = it->second;
            if (m->apt == apt) {
                if (mgr_try_addref(m)) {
                    __atomic_store_n(&m->disconnected, true, __ATOMIC_RELEASE);
                    m->disc_next = disc_proxies;
                    disc_proxies = m;
                }
                it = proxies.erase(it);
            } else ++it;
        }
    }
    for (ProxyMgr *m = disc_proxies; m; ) {
        ProxyMgr *next = m->disc_next;
        m->disc_next = nullptr;
        {
            tt::SysvScopedLock l(m->lock);
            for (ProxyItf *p : m->itfs)
                if (p->chan) __atomic_store_n(&p->chan->disconnected, true, __ATOMIC_RELEASE);
        }
        if (!__atomic_exchange_n(&m->remote_released, true, __ATOMIC_ACQ_REL)) {
            Wr w; msg_start(w); Hdr rh; Rd rr;
            rpc(m->pid, w, M_RELEASE_SYNC, m->oid, IID_IUnknown, (DWORD)getpid(), 1, &rh, &rr, nullptr);
        }
        mgr_release(m);
        m = next;
    }

    Apt *a = nullptr;
    if (apt > 0) {
        {
            tt::SysvScopedWrLock l(apts_lock);
            auto it = apts.find(apt);
            if (it != apts.end() && it->second == my_apt) { a = it->second; apts.erase(it); }
        }
        if (a) {
            /* posted releases of this apartment's objects run now, on its thread; the queued calls fail with
             * RPC_E_DISCONNECTED: they never run. Those calls are answered here, before CoUninitialize returns (a
             * server that exits right after it cut off the answer its dispatcher was still to send) */
            for (;;) {
                Job *j = nullptr;
                {
                    tt::SysvScopedLock lk(a->lock);
                    if (!a->q.empty()) { j = a->q.front(); a->q.pop_front(); }
                    else { a->dead = true; pthread_cond_broadcast(&a->cond); }   /* with the lock: nothing is posted after the last check */
                }
                if (!j) break;
                if (j->async) { (j->fail ? j->fail : j->fn)(j->arg); j->unref(); continue; }
                if (j->fail) { j->fail(j->arg); j->complete(1); }
                else j->complete(2);
                j->unref();
            }
        }
    }
    /* Windows disconnects the apartment's objects: their stubs go, clients see RPC_E_DISCONNECTED. A
     * dispatcher that holds one for a call (queued here, failing now) frees the record when it is done. */
    Export *gone = nullptr;
    {
        tt::SysvScopedLock lk(exp_lock);
        if (exports)
            for (auto it = exports->begin(); it != exports->end();) {
                Export *e = it->second;
                if (e->apt != apt) { ++it; continue; }
                by_identity->erase(e->identity);
                record_disc_oid_locked(e->oid);
                it = exports->erase(it);
                e->disconnected = true;
                e->teardown_next = gone;
                gone = e;
            }
    }
    if (gone) teardown_exports(gone, true);
    if (a) {
        ORPC_FN("user32", "DestroyWindow", BOOL (WINAPI *)(HWND))(a->hwnd);
        my_apt = nullptr;
        tt_thread *me = tt_current();
        if (me) __atomic_store_n(&me->msg_wake_fd1, 0, __ATOMIC_SEQ_CST);
        bool defer_free = false;
        {
            tt::SysvScopedLock lk(a->lock);
            if (a->waits) { __atomic_store_n(&a->free_pending, true, __ATOMIC_RELEASE); defer_free = true; }
        }
        if (defer_free) return;   /* inside an incoming call: the outer rpc() wait frees it */
        apt_free(a);
    }
}

void orpc::prepare_apartment(void) { sta_here(); }
bool orpc::apartment_run_async(long apt, void (*f)(void *), void *arg, void (*fail)(void *)) { return run_async(apt, f, arg, fail); }
const char *orpc::com_directory(void) { return com_ok() ? com_dir() : nullptr; }

/* the class object exported for the apartment that registered it */
HRESULT tt_orpc_export_class(tt::IUnknown *obj, const GUID &iid, DWORD dest, long apt, ObjRef *out, bool extconn, bool table)
{
    long prev = -2;
    tt::UnwindUndo undo([&]() -> void * { return (void *)(intptr_t)(prev = get_export_apt_override()); }, restore_export_apt_override);
    set_export_apt_override(apt);
    HRESULT hr = export_itf(obj, iid, dest, out, extconn, table);
    undo.back();
    set_export_apt_override(prev);
    return hr;
}

/* Cross-apartment in-process typelib/PSOAInterface proxy via ORPC loopback */
HRESULT tt_orpc_wrap_inproc(tt::IUnknown *itf, long src_apt, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    const orpc::Iface *d = orpc::lookup(iid);
    if (!d || !d->proxyable) return E_NOINTERFACE;
    orpc::ObjRef ref;
    HRESULT hr = tt_orpc_export_class(itf, iid, 0, src_apt, &ref);
    if (hr < 0) return hr;
    return orpc::import_itf(ref, iid, out);
}

/* process exit: our publications and socket go */
void tt_orpc_exit(void)
{
    if (!__atomic_load_n(&server_started, __ATOMIC_ACQUIRE) || !com_ok()) return;
    unlink(sock_path((DWORD)getpid()).c_str());
}
