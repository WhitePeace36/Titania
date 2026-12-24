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
#include "util/com_alloc.h"
#include "util/flock_ns.h"
#include "util/io_threads.h"
#include "util/random.h"
#include "util/sent_messages.h"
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
#include <deque>
#include <vector>
#include "util/fnv1a.h"
#include "util/known_wait.h"

using namespace orpc;
extern "C" void tt_extconn_acquire(tt::IUnknown *identity, const GUID &iid);
extern "C" void tt_extconn_release(tt::IUnknown *identity, const GUID &iid);

long tt_com_apartment(void);   /* misc.cpp */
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
bool tt_tmp_private_dir(const char *name, char *out, size_t n)
{
    const char *tmp = "/tmp", *h = getenv("TITANIA_TEST_HOOKS"), *tt = getenv("TITANIA_TEST_TMP");
    if (h && !strcmp(h, "1") && tt && *tt == '/') tmp = tt;
    if (n && out) out[0] = 0;
    if (!tt_safe_parent_dir(tmp)) { tt_log("titania: %s is writable by others without the sticky bit: no %s directory\n", tmp, name); return false; }
    for (int i = 0; i < 16; i++) {
        int k = i ? snprintf(out, n, "%s/%s-%u.%d", tmp, name, (unsigned)getuid(), i) : snprintf(out, n, "%s/%s-%u", tmp, name, (unsigned)getuid());
        if (k < 0 || (size_t)k >= n) break;
        if (tt_private_dir(out)) return true;
    }
    tt_log("titania: no private %s directory in %s\n", name, tmp);
    if (n) out[0] = 0;
    return false;
}
static char run_buf[400];
static int run_state;   /* 0 not looked at, 1 usable, 2 refused */
static pthread_mutex_t run_lock = PTHREAD_MUTEX_INITIALIZER;
uint64_t tt_prefix_hash(void)
{
    const char *p = tt_prefix ? tt_prefix : "";
    return tt_fnv1a_64(p, strlen(p));
}
/* Compute <XDG_RUNTIME_DIR>/titania-<hash> or <TMPDIR or /tmp>/titania-<uid>/<hash> for an arbitrary prefix.
 * When create==false, verifies existing private directory without creating anything (used by --kill-prefix). */
static bool existing_private_dir(const char *p)
{
    int fd = open(p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    bool ok = !fstat(fd, &st) && S_ISDIR(st.st_mode) && st.st_uid == getuid() && !(st.st_mode & 077);
    close(fd);
    return ok;
}
bool tt_prefix_run_dir_for(const char *prefix, char *out, size_t cap, bool create)
{
    if (!out || !cap) return false;
    out[0] = 0;
    const char *p = prefix ? prefix : "";
    uint64_t h = tt_fnv1a_64(p, strlen(p));
    const char *rt = getenv("XDG_RUNTIME_DIR");
    char b[400] = "";
    bool ok = false;
    bool use_tmp = !(rt && *rt);
    auto check_dir = [create](const char *d) { return create ? tt_private_dir(d) : existing_private_dir(d); };
    if (!use_tmp) {
        /* containers may point XDG_RUNTIME_DIR at a shared directory: the same parent check as for TMPDIR (review 110 R6) */
        ok = tt_safe_parent_dir(rt);
        if (!ok && create) tt_log("titania: %s is writable by others without the sticky bit: no shared runtime directory\n", rt);
        if (ok && (size_t)snprintf(b, sizeof b, "%s/titania-%016llx", rt, (unsigned long long)h) < sizeof b - 8) {
            errno = 0;
            ok = check_dir(b);
            if (!ok && (errno == EROFS || (!create && errno == ENOENT))) { b[0] = 0; use_tmp = true; }
        } else {
            ok = false;
        }
    }
    if (use_tmp) {
        const char *tmp = getenv("TMPDIR");
        if (!tmp || *tmp != '/') tmp = "/tmp";
        ok = tt_safe_parent_dir(tmp);
        if (!ok && create) tt_log("titania: %s is writable by others without the sticky bit: no shared runtime directory\n", tmp);
        ok = ok && (size_t)snprintf(b, sizeof b, "%s/titania-%u", tmp, (unsigned)getuid()) < sizeof b - 40 && check_dir(b);
        size_t n = strlen(b);
        snprintf(b + n, sizeof b - n, "/%016llx", (unsigned long long)h);
        ok = ok && check_dir(b);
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
/* <XDG_RUNTIME_DIR>/titania-<prefix hash>; without XDG_RUNTIME_DIR <TMPDIR or /tmp>/titania-<uid>/<prefix hash>.
 * Every level we make must be a private directory: in a shared /tmp another user could have made the
 * predictable name first or planted symlinks in it (review 103 F6). "": none is safe. */
const char *tt_prefix_run_dir(void)
{
    if (__builtin_expect(__atomic_load_n(&run_state, __ATOMIC_ACQUIRE) == 1, 1)) return run_buf;
    tt::ScopedLock l(run_lock);
    if (run_state) return run_state == 1 ? run_buf : "";
    char b[400] = "";
    bool ok = tt_prefix_run_dir_for(tt_prefix, b, sizeof b, true);
    if (ok) memcpy(run_buf, b, strlen(b) + 1);
    __atomic_store_n(&run_state, ok ? 1 : 2, __ATOMIC_RELEASE);
    return ok ? run_buf : "";
}

namespace {
template <class F> F fn(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

/* ------------------------------------------------------------------ paths */

char dir_buf[400];
int dir_state;   /* 0 not looked at, 1 usable, 2 refused */
pthread_mutex_t dir_lock = PTHREAD_MUTEX_INITIALIZER;
/* <prefix runtime dir>/com (see tt_prefix_run_dir); "": refused */
const char *com_dir(void)
{
    if (__builtin_expect(__atomic_load_n(&dir_state, __ATOMIC_ACQUIRE) == 1, 1)) return dir_buf;
    tt::ScopedLock l(dir_lock);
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
/* a file of the COM directory we create or replace: never through a symlink */
int create_file(const char *path)
{
    unlink(path);
    return open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
}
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
        int nfd = open(com_dir(), O_PATH | O_DIRECTORY | O_CLOEXEC);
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
    snprintf(b, 40, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", g.d1, g.d2, g.d3, g.d4[0], g.d4[1], g.d4[2], g.d4[3], g.d4[4], g.d4[5], g.d4[6], g.d4[7]);
}
std::string class_path(const GUID &clsid) { char g[40]; guid_str(clsid, g); return std::string(com_dir()) + "/class-" + g; }

/* ------------------------------------------------------------------ messages */

enum : uint32_t { M_CALL = 1, M_REPLY, M_RELEASE, M_ADDREF, M_QI, M_GETCLASS, M_CLAIM, M_RELEASE_SYNC };
struct Hdr { uint32_t len, type; uint64_t oid; GUID iid; uint32_t method, aux; int32_t status; uint32_t pad; };
static_assert(sizeof(Hdr) == 48, "wire header");

struct Conn {
    int fd = -1;
    std::vector<uint8_t> buf;
    size_t have = 0, used = 0;   /* bytes in buf, bytes of the last message handed out */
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
    Hdr *h = (Hdr *)w.b.data();
    *h = Hdr{ (uint32_t)w.b.size(), type, oid, iid, method, aux, status, 0 };
    return send_all(fd, w.b.data(), w.b.size());
}
void msg_start(Wr &w) { w.b.clear(); w.b.resize(sizeof(Hdr)); }
/* the next message: its header and payload (valid until the next read) */
bool read_msg(Conn &c, Hdr *h, Rd *r)
{
    if (c.used) { memmove(c.buf.data(), c.buf.data() + c.used, c.have - c.used); c.have -= c.used; c.used = 0; }
    if (c.buf.size() > (1u << 20) && c.have <= 65536) { c.buf.resize(65536); c.buf.shrink_to_fit(); }   /* after one large message */
    if (c.buf.size() < 65536) c.buf.resize(65536);
    for (;;) {
        if (c.have >= sizeof(Hdr)) {
            memcpy(h, c.buf.data(), sizeof *h);
            if (h->len < sizeof(Hdr) || h->len > (512u << 20)) return false;
            if (c.have >= h->len) break;
            if (c.buf.size() < h->len) c.buf.resize(h->len);
        }
        ssize_t k = recv(c.fd, c.buf.data() + c.have, c.buf.size() - c.have, 0);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        c.have += (size_t)k;
    }
    c.used = h->len;
    r->p = c.buf.data() + sizeof(Hdr); r->e = c.buf.data() + h->len; r->err = S_OK;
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
             WPARAM seq; };         /* the last queued job's number (its WM_ORPC's wParam) */
pthread_mutex_t apts_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<Apt *> apts;
__thread Apt *my_apt;
}
__thread DWORD tt_com_call_client;   /* the client process of the incoming call this thread runs, 0 outside one */
__thread bool tt_com_call_impersonating;   /* CoImpersonateClient in that call (src/misc.cpp) */
extern __thread bool tt_scm_system;   /* services.cpp: the SCM acts for RPCSS (service_class_object) */
namespace {
void apt_free(Apt *a);

/* runs the queued jobs: all of them (an rpc() wait: Windows' modal loop) or, for a WM_ORPC, those queued
 * up to and including its own. Each call is a posted message as on Windows, in order with the thread's
 * other posted messages (bug: a WM_ORPC ran every job queued meanwhile, so a call that came after a message
 * the callee had posted ran before that message) */
void drain(Apt *a, bool all, WPARAM upto = 0)
{
    if (all) { uint64_t v; (void)!read(a->efd, &v, sizeof v); }
    a->waits++;   /* a job may end this apartment (its last window goes, CoUninitialize): it is freed below, not under us */
    for (;;) {
        pthread_mutex_lock(&a->lock);
        if (a->q.empty() || (!all && (LONG_PTR)(a->q.front()->seq - upto) > 0)) { pthread_mutex_unlock(&a->lock); break; }
        Job *j = a->q.front(); a->q.pop_front();
        pthread_mutex_unlock(&a->lock);
        { tt::AppCall app; j->fn(j->arg); }   /* the launch lock can be held */
        if (!j->async) j->complete(1);
        j->unref();
    }
    if (!--a->waits && a->free_pending) apt_free(a);
}
LRESULT WINAPI apt_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_ORPC) { if (my_apt) drain(my_apt, false, wp); return 0; }
    return fn<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM)>("user32", "DefWindowProcW")(h, msg, wp, lp);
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
    static bool ole32_loaded;
    if (!__atomic_load_n(&ole32_loaded, __ATOMIC_ACQUIRE)) {
        if (tt_load_library("ole32.dll", nullptr))
            __atomic_store_n(&ole32_loaded, true, __ATOMIC_RELEASE);
    }
    Apt *a = new Apt{ id, nullptr, eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK), PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, {}, false, 0, 0, false, 0 };
    static const WCHAR cls[] = { 'O','l','e','M','a','i','n','T','h','r','e','a','d','W','n','d','C','l','a','s','s',0 };
    static const WCHAR name[] = { 'O','l','e','M','a','i','n','T','h','r','e','a','d','W','n','d','N','a','m','e',0 };
    struct WNDCLASSW_ { UINT style; void *proc; int cbc, cbw; HINSTANCE inst; HICON icon; HCURSOR cur; HBRUSH bg; const WCHAR *menu, *name; } wc = {};
    wc.proc = (void *)apt_wndproc; wc.name = cls;
    fn<WORD (WINAPI *)(const WNDCLASSW_ *)>("user32", "RegisterClassW")(&wc);   /* fails harmlessly when registered */
    a->hwnd = fn<HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *)>("user32", "CreateWindowExW")(
        0, cls, name, 0, 0, 0, 0, 0, (HWND)(LONG_PTR)-3 /* HWND_MESSAGE */, nullptr, nullptr, nullptr);
    tt::ScopedLock l(apts_lock);
    apts.push_back(a);
    my_apt = a;
    return a;
}
typedef BOOL (WINAPI *post_t)(HWND, UINT, WPARAM, LPARAM);
post_t post_message;   /* looked up once (hot path, review 103 F13) */
/* an ended apartment's record and eventfd, once no dispatcher uses them (bug, review 103 F11: every STA
 * that exported something leaked both); on the apartment's thread */
void apt_free(Apt *a)
{
    pthread_mutex_lock(&a->lock);
    while (__atomic_load_n(&a->users, __ATOMIC_ACQUIRE)) pthread_cond_wait(&a->cond, &a->lock);
    pthread_mutex_unlock(&a->lock);
    tt_thread *me = tt_current();
    for (unsigned spin = 0; me && __atomic_load_n(&me->msg_wake_busy, __ATOMIC_SEQ_CST); spin++) {
        if (spin < 64) __builtin_ia32_pause();
        else if (spin < 128) sched_yield();
        else { struct timespec ts = { 0, 50000 }; nanosleep(&ts, nullptr); }
    }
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
        tt::ScopedLock l(a->lock);
        if (!__atomic_sub_fetch(&a->users, 1, __ATOMIC_ACQ_REL) && a->dead) pthread_cond_broadcast(&a->cond);
    }
    tt_nosuspend_leave();
}
/* runs fn on apartment apt's thread without waiting for it (now when that is us or the MTA); false: the
 * apartment is gone */
bool run_async(long apt, void (*f)(void *), void *arg, void (*fail)(void *) = nullptr)
{
    if (apt <= 0 || apt == tt_com_apartment()) { f(arg); return true; }
    Apt *a = nullptr;
    {
        tt::ScopedLock l(apts_lock);
        for (Apt *x : apts) if (x->id == apt && !x->dead) a = x;
        if (a) apt_enter(a);
    }
    if (!a) return false;
    post_t post = __atomic_load_n(&post_message, __ATOMIC_ACQUIRE);
    if (!post) { post = fn<post_t>("user32", "PostMessageW"); __atomic_store_n(&post_message, post, __ATOMIC_RELEASE); }
    Job *j = new Job{ f, arg, fail, 0, 1, 0, true };
    pthread_mutex_lock(&a->lock);
    bool dead = a->dead;
    if (!dead) { j->seq = ++a->seq; a->q.push_back(j); }
    WPARAM seq = j->seq;
    pthread_mutex_unlock(&a->lock);
    if (!dead) { uint64_t one = 1; (void)!write(a->efd, &one, sizeof one); post(a->hwnd, WM_ORPC, seq, 0); }
    else j->unref();
    apt_leave(a);
    return !dead;
}
/* runs fn on apartment apt's thread (now when that is us or the MTA), waiting for it */
HRESULT run_in(long apt, void (*f)(void *), void *arg, void (*fail)(void *) = nullptr)
{
    if (apt <= 0 || apt == tt_com_apartment()) { f(arg); return S_OK; }
    Apt *a = nullptr;
    {
        tt::ScopedLock l(apts_lock);
        for (Apt *x : apts) if (x->id == apt && !x->dead) a = x;
        if (a) apt_enter(a);
    }
    if (!a) return RPC_E_DISCONNECTED_;
    post_t post = __atomic_load_n(&post_message, __ATOMIC_ACQUIRE);
    if (!post) { post = fn<post_t>("user32", "PostMessageW"); __atomic_store_n(&post_message, post, __ATOMIC_RELEASE); }
    /* Heap-allocated refcounted Job: survives TerminateThread on the caller without stack UAF or a->users deadlock. */
    Job *j = new Job{ f, arg, fail, 0, 2, 0, false };
    pthread_mutex_lock(&a->lock);
    bool dead = a->dead;
    if (!dead) { j->seq = ++a->seq; a->q.push_back(j); }
    WPARAM seq = j->seq;
    pthread_mutex_unlock(&a->lock);
    if (!dead) {
        uint64_t one = 1; (void)!write(a->efd, &one, sizeof one);
        post(a->hwnd, WM_ORPC, seq, 0);
    }
    apt_leave(a);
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
};
struct ExpPinner { Export *e; pthread_t thread; pid_t tid; };   /* tid 0: a host thread, which nobody terminates */
pthread_mutex_t exp_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t exp_cv = PTHREAD_COND_INITIALIZER;
std::vector<ExpPinner> exp_pinners;
std::unordered_map<uint64_t, Export *> *exports;
std::unordered_map<tt::IUnknown *, uint64_t> *by_identity;
uint64_t next_oid;   /* starts at a random value: a stale reference (pid reuse) does not find another process's object */
void free_export(Export *e) { for (ExportItf *x : e->itfs) delete x; delete e; }
void pin_export_locked(Export *e, pthread_t self) { exp_pinners.push_back({ e, self, tt_thread_has_teb() ? tt_current()->tid : 0 }); }
void unpin_export(Export *e, pthread_t self)
{
    tt::ScopedLock l(exp_lock);
    for (size_t i = 0; i < exp_pinners.size(); i++) {
        if (exp_pinners[i].e == e && pthread_equal(exp_pinners[i].thread, self)) {
            exp_pinners[i] = exp_pinners.back();
            exp_pinners.pop_back();
            break;
        }
    }
    if (e->disconnected) pthread_cond_broadcast(&exp_cv);
}

int32_t &refs_of(Export *e, DWORD pid)
{
    for (auto &r : e->refs) if (r.first == pid) return r.second;
    e->refs.push_back({ pid, 0 });
    return e->refs.back().second;
}
bool av_filter(const EXCEPTION_RECORD *rec, void *) { return rec && rec->ExceptionCode == 0xC0000005u; }
void release_thunk(void *arg) { tt::AppCall app; static_cast<tt::IUnknown *>(arg)->Release(); }
void disconnect_thunk(void *arg)
{
    auto *s = static_cast<tt::IUnknown *>(arg);
    tt::AppCall app;
    ((void (WINAPI *)(tt::IUnknown *))(*(void ***)s)[4])(s); /* IRpcStubBuffer/IRpcProxyBuffer::Disconnect */
}
/* Windows XP+ catches STATUS_ACCESS_VIOLATION from broken object destructors during stub teardown (marshal.c:2007, moniker.c) */
void safe_release(tt::IUnknown *u)
{
    if (!u) return;
    DWORD code = 0;
    tt_seh_guard(release_thunk, u, av_filter, nullptr, &code);
}
void safe_disconnect(tt::IUnknown *s)
{
    if (!s) return;
    DWORD code = 0;
    tt_seh_guard(disconnect_thunk, s, av_filter, nullptr, &code);
}

struct Drop { Export *e; };
void drop_export_now(void *arg)
{
    Export *e = (Export *)arg;
    for (ExportItf *x : e->itfs) {
        if (x->extconn && e->identity) tt_extconn_release(e->identity, x->iid);
        if (x->stub) {
            safe_disconnect(x->stub);
            safe_release(x->stub);
        }
        if (x->owns_itf) safe_release(x->itf);
        delete x;
    }
    safe_release(e->identity);
    delete e;
}
/* the last reference went: forget the object and release it in its apartment; exp_lock held, dropped */
void unexport_locked(Export *e, bool sync_drop = false)
{
    exports->erase(e->oid);
    by_identity->erase(e->identity);
    pthread_mutex_unlock(&exp_lock);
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
void unhold_locked(Export *e)
{
    e->holds--;
    if (e->disconnected) {
        bool last = e->released && !e->holds;
        pthread_mutex_unlock(&exp_lock);
        if (last) free_export(e);
        return;
    }
    if (--e->total <= 0) unexport_locked(e); else pthread_mutex_unlock(&exp_lock);
}
void watch_client(DWORD pid);
/* count n references of pid (negative: release); exp_lock held, dropped */
void adjust_locked(Export *e, DWORD pid, int32_t n, bool sync_drop = false)
{
    int32_t &r = refs_of(e, pid);
    if (n < 0 && r < -n) n = -r;   /* a client never releases more than it held */
    r += n; e->total += n;
    if (e->total <= 0) { unexport_locked(e, sync_drop); return; }
    pthread_mutex_unlock(&exp_lock);
    if (n > 0 && pid) watch_client(pid);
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
    bool upgrade_ec = false;
    pthread_t self = pthread_self();
    {
        tt::ScopedLock l(exp_lock);
        for (ExportItf *x : e->itfs) {
            if (x->iid == iid) {
                if (!extconn || x->extconn) return true;
                if (e->disconnected || !e->identity) { *hr = RPC_E_DISCONNECTED_; return false; }
                id = e->identity;
                pin_export_locked(e, self);
                upgrade_ec = true;
                break;
            }
        }
        if (!upgrade_ec) {
            if (e->disconnected || !e->identity) { *hr = RPC_E_DISCONNECTED_; return false; }
            id = e->identity;   /* pinned against apartment_ended releasing it while AddRef runs unlocked */
            pin_export_locked(e, self);
        }
    }
    { tt::AppCall app; id->AddRef(); }
    unpin_export(e, self);
    if (upgrade_ec) {
        tt_extconn_acquire(id, iid);
        bool upgraded = false, disc = false;
        {
            tt::ScopedLock l(exp_lock);
            disc = e->disconnected;
            if (!disc) {
                for (ExportItf *x : e->itfs) {
                    if (x->iid == iid && !x->extconn) { x->extconn = true; upgraded = true; break; }
                }
            }
        }
        if (!upgraded) tt_extconn_release(id, iid);
        { tt::AppCall app; id->Release(); }
        if (disc) { *hr = RPC_E_DISCONNECTED_; return false; }
        return true;
    }
    const Iface *d = lookup(iid);
    if (!d) { { tt::AppCall app; id->Release(); } *hr = E_NOINTERFACE; return false; }
    tt::IUnknown *itf = nullptr;
    { tt::AppCall app; *hr = id->QueryInterface(iid, (void **)&itf); }
    if (*hr < 0 || !itf) { { tt::AppCall app; id->Release(); } if (*hr >= 0) *hr = E_NOINTERFACE; return false; }
    tt::IUnknown *dup = itf;
    bool added = false;
    if (extconn) tt_extconn_acquire(id, iid);
    {
        tt::ScopedLock l(exp_lock);
        bool have = false;
        for (ExportItf *x : e->itfs) if (x->iid == iid) {
            have = true;
            if (extconn && !x->extconn && !e->disconnected) { x->extconn = true; added = true; }
            break;
        }
        if (!have && !e->disconnected) {
            bool reuse_id = (iid == IID_IUnknown && itf == e->identity);
            e->itfs.push_back(new ExportItf{ iid, reuse_id ? e->identity : itf, d, nullptr, !reuse_id, extconn });
            if (!reuse_id) dup = nullptr;
            added = true;
        }
    }
    if (extconn && !added) tt_extconn_release(id, iid);
    if (dup) { tt::AppCall app; dup->Release(); }
    { tt::AppCall app; id->Release(); }
    return true;
}

/* ------------------------------------------------------------------ the server side: listener and dispatchers */

int listen_fd = -1;
int wake_fd = -1;
bool server_started;
pthread_mutex_t server_lock = PTHREAD_MUTEX_INITIALIZER;
struct Watch { DWORD pid; int fd; };
std::vector<Watch> watches;   /* under server_lock */

void client_died(DWORD pid)
{
    TT_TRACE("orpc: client %u is gone: dropping its references\n", pid);
    for (;;) {
        pthread_mutex_lock(&exp_lock);
        Export *hit = nullptr;
        if (exports) for (auto &kv : *exports) for (auto &r : kv.second->refs) if (r.first == pid && r.second > 0) hit = kv.second;
        if (!hit) { pthread_mutex_unlock(&exp_lock); return; }
        adjust_locked(hit, pid, -refs_of(hit, pid));
    }
}
typedef HANDLE (WINAPI *ct_t)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
DWORD WINAPI client_died_thread(void *pid_arg) { client_died((DWORD)((uintptr_t)pid_arg & 0xFFFFFFFFu)); return 0; }
/* a dead client's references go on a thread of their own: releasing them may wait for an STA that does not
 * pump right now, and the listener must go on accepting connections meanwhile (review 103 F10) */
void client_died_async(DWORD pid)
{
    HANDLE t = fn<ct_t>("kernel32", "CreateThread")(nullptr, 256 << 10, client_died_thread, (void *)(uintptr_t)pid, 0, nullptr);
    if (t) fn<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")(t);
    else client_died(pid);
}
void watch_client(DWORD pid)
{
    if (!pid || pid == (DWORD)getpid()) return;
    {
        tt::ScopedLock l(server_lock);
        for (Watch &w : watches) if (w.pid == pid) return;
        int fd = (int)syscall(434 /* pidfd_open */, (pid_t)pid, 0);
        if (fd >= 0) {
            fcntl(fd, F_SETFD, FD_CLOEXEC);
            watches.push_back({ pid, fd });
            uint64_t one = 1; (void)!write(wake_fd, &one, sizeof one);
            return;
        }
        if (errno != ESRCH) return;
    }
    client_died_async(pid);   /* gone already: its references would never expire (review 103 F11) */
}

void serve(Conn &c, DWORD client);
struct ConnArg { int fd; DWORD pid; };
DWORD WINAPI dispatcher_thread(void *p)
{
    ConnArg a = *(ConnArg *)p;
    delete (ConnArg *)p;
    HRESULT hr = fn<HRESULT (WINAPI *)(void *, DWORD)>("ole32", "CoInitializeEx")(nullptr, 0 /* COINIT_MULTITHREADED */);
    Conn c; c.fd = a.fd;
    serve(c, a.pid);
    close(a.fd);
    if (hr >= 0) fn<void (WINAPI *)(void)>("ole32", "CoUninitialize")();
    return 0;
}
DWORD WINAPI listener_thread(void *)
{
    for (;;) {
        std::vector<pollfd> pf = { { listen_fd, POLLIN, 0 }, { wake_fd, POLLIN, 0 } };
        std::vector<DWORD> pids;
        {
            tt::ScopedLock l(server_lock);
            for (Watch &w : watches) { pf.push_back({ w.fd, POLLIN, 0 }); pids.push_back(w.pid); }
        }
        int r;
        { tt_known_wait known; r = poll(pf.data(), pf.size(), -1); }
        if (r < 0) { if (errno == EINTR) continue; return 0; }
        if (pf[1].revents) { uint64_t v; (void)!read(wake_fd, &v, sizeof v); }
        for (size_t i = 2; i < pf.size(); i++) {
            if (!pf[i].revents) continue;
            DWORD pid = pids[i - 2];
            {
                tt::ScopedLock l(server_lock);
                for (size_t k = 0; k < watches.size(); k++) if (watches[k].pid == pid) { close(watches[k].fd); watches[k] = watches.back(); watches.pop_back(); break; }
            }
            client_died_async(pid);
        }
        if (!(pf[0].revents & POLLIN)) continue;
        int fd = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (fd < 0) { if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) usleep(100000); continue; }   /* out of fds: the socket stays readable, no spin */
        struct ucred cr; socklen_t cl = sizeof cr;
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &cl) || cr.uid != getuid()) { close(fd); continue; }   /* the same user only */
        ConnArg *a = new (std::nothrow) ConnArg{ fd, (DWORD)cr.pid };
        if (!a) { close(fd); continue; }
        HANDLE t = fn<ct_t>("kernel32", "CreateThread")(nullptr, 256 << 10, dispatcher_thread, a, 0, nullptr);
        if (!t) { close(fd); delete a; continue; }
        fn<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")(t);
    }
}
bool ensure_server(void)
{
    if (__atomic_load_n(&server_started, __ATOMIC_ACQUIRE)) return true;
    if (!com_ok()) return false;
    tt::ScopedLock l(server_lock);
    if (server_started) return true;
    std::string path = sock_path((DWORD)getpid());
    struct sockaddr_un sa;
    if (!sock_addr((DWORD)getpid(), &sa)) { tt_log("COM: cannot reach %s\n", path.c_str()); return false; }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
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
    DWORD err;   /* (not CreateThread: no hook of the program on ntdll!NtCreateThreadEx may run under the lock) */
    HANDLE t = tt_thread_create_internal(256 << 10, listener_thread, nullptr, 0, nullptr, &err);
    if (!t) {
        if (wake_fd >= 0) { close(wake_fd); wake_fd = -1; }
        close(fd);
        listen_fd = -1;
        unlink(path.c_str());
        return false;
    }
    tt_handle_close(t);
    __atomic_store_n(&server_started, true, __ATOMIC_RELEASE);
    return true;
}

/* ------------------------------------------------------------------ the client side: connections */

struct TConn { DWORD pid; Conn c; bool busy = false; };
struct TConns { std::vector<TConn *> v; std::vector<uint8_t> buf; bool buf_busy = false; };
pthread_key_t tconn_key;
pthread_once_t tconn_once = PTHREAD_ONCE_INIT;
void tconns_free(void *p)
{
    TConns *t = (TConns *)p;
    for (TConn *c : t->v) { close(c->c.fd); delete c; }
    delete t;
}
void tconn_init(void) { pthread_key_create(&tconn_key, tconns_free); }
TConns *tconns_here(void)
{
    pthread_once(&tconn_once, tconn_init);
    TConns *t = (TConns *)pthread_getspecific(tconn_key);
    if (!t) { t = new TConns; pthread_setspecific(tconn_key, t); }
    return t;
}
TConn *conn_to(DWORD pid)
{
    if (!com_ok()) return nullptr;
    TConns *t = tconns_here();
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
    TConn *c = new TConn{ pid, {} };
    c->c.fd = fd;
    t->v.push_back(c);
    return c;
}
void conn_drop(TConn *c)
{
    TConns *t = (TConns *)pthread_getspecific(tconn_key);
    if (!t) return;
    for (size_t i = 0; i < t->v.size(); i++) if (t->v[i] == c) { close(c->c.fd); delete c; t->v[i] = t->v.back(); t->v.pop_back(); return; }
}
void conn_release(TConn *c)
{
    if (!c) return;
    c->busy = false;
    TConns *t = (TConns *)pthread_getspecific(tconn_key);
    if (!t) return;
    for (TConn *o : t->v) if (o != c && o->pid == c->pid && !o->busy) { conn_drop(c); return; }
}
/* the messages other threads sent to this one (PeekMessage with PM_QS_SENDMESSAGE handles only those) */
void pump_sent(void)
{
    typedef BOOL (WINAPI *peek_t)(void *, HWND, UINT, UINT, UINT);
    static peek_t peek;
    if (!peek) peek = fn<peek_t>("user32", "PeekMessageW");
    struct { HWND h; UINT m; WPARAM w; LPARAM l; DWORD t; LONG x, y; DWORD priv; } msg;
    tt::AppCall app;   /* the launch lock can be held */
    peek(&msg, nullptr, 0, 0, 0 /* PM_NOREMOVE */ | 0x00400000 /* PM_QS_SENDMESSAGE */);
}
/* the record a wait of this thread needs: none while no other thread can call into it or send to it (no message queue) */
Apt *sta_for_wait(void) { return my_apt || !tt::can_get_sent_messages() ? my_apt : sta_here(); }
/* one turn of a wait for a server that starts: an STA goes on with incoming calls and sent messages meanwhile, as in a call */
void start_turn(void)
{
    if (!tt::can_get_sent_messages() || tt_com_apartment() <= 0) return;
    orpc::run_sta_calls();
    pump_sent();
}
/* a request and its reply; an STA thread runs calls into its apartment while it waits */
HRESULT rpc(DWORD pid, Wr &w, uint32_t type, uint64_t oid, const GUID &iid, uint32_t method, uint32_t aux, Hdr *rh, Rd *rr, TConn **used)
{
    TConn *c = conn_to(pid);
    if (!c) return RPC_S_SERVER_UNAVAILABLE_;
    c->busy = true;
    if (!send_msg(c->c.fd, w, type, oid, iid, method, aux, 0)) { conn_drop(c); return RPC_S_SERVER_UNAVAILABLE_; }
    Apt *a = sta_for_wait();   /* bug (SCM-1): one that had exported nothing handled no sent messages */
    if (a && c->c.have == c->c.used) {
        /* Windows' modal loop: incoming COM calls and messages other threads send to this thread's windows
         * run while it waits (bug, review 103 F10: a SendMessage to the waiting STA deadlocked). A sent
         * message wakes the apartment's eventfd too (tt_thread_wake). */
        tt_thread *me = tt_current();
        if (me) __atomic_store_n(&me->msg_wake_fd1, a->efd + 1, __ATOMIC_SEQ_CST);
        a->waits++;
        pump_sent();   /* those sent before the eventfd was set woke nobody */
        for (;;) {
            /* an incoming call may end the apartment (CoUninitialize): its eventfd is not polled then, and
             * the record stays until this wait is over (review 103 R4) */
            bool live = !a->free_pending;
            pollfd pf[2] = { { c->c.fd, POLLIN, 0 }, { live ? a->efd : -1, POLLIN, 0 } };
            if (poll(pf, 2, -1) < 0) { if (errno == EINTR) continue; break; }
            if (live && pf[1].revents) { drain(a, true); pump_sent(); }
            if (pf[0].revents) break;
        }
        if (!--a->waits) {
            if (me && !a->free_pending) __atomic_store_n(&me->msg_wake_fd1, 0, __ATOMIC_SEQ_CST);
            if (a->free_pending) apt_free(a);
        }
    }
    if (!read_msg(c->c, rh, rr)) { conn_drop(c); return RPC_S_SERVER_UNAVAILABLE_; }
    if (used && rh->status >= 0) *used = c;
    else conn_release(c);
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
/* an interface of a proxy/stub DLL: ndr_itf is the DLL's proxy (aggregated by the manager), ndr_buf its IRpcProxyBuffer */
struct ProxyItf { void **vtbl; ProxyMgr *mgr; const Iface *desc; GUID iid; void *ndr_itf = nullptr; tt::IUnknown *ndr_buf = nullptr; };
struct ProxyMgr { void **vtbl; LONG refs; DWORD pid; uint64_t oid; long apt; pthread_mutex_t lock; std::vector<ProxyItf *> itfs; };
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
    tt::ScopedLock l(proxy_ptr_lock);
    auto it = live_proxy_ptrs.find(ptr);
    if (it == live_proxy_ptrs.end()) return nullptr;
    return mgr_try_addref(it->second) ? it->second : nullptr;
}
ULONG mgr_addref(ProxyMgr *m) { return (ULONG)__atomic_add_fetch(&m->refs, 1, __ATOMIC_ACQ_REL); }
ULONG mgr_release(ProxyMgr *m)
{
    LONG n = __atomic_load_n(&m->refs, __ATOMIC_ACQUIRE);
    while (n > 1) if (__atomic_compare_exchange_n(&m->refs, &n, n - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return (ULONG)(n - 1);
    {
        tt::ScopedLock l(prox_lock);   /* the last reference: no import may find it meanwhile */
        if (__atomic_sub_fetch(&m->refs, 1, __ATOMIC_ACQ_REL)) return (ULONG)m->refs;
        auto it = proxies.find(ProxyKey{ m->pid, m->oid, m->apt });
        if (it != proxies.end() && it->second == m) proxies.erase(it);
    }
    {
        tt::ScopedLock pl(proxy_ptr_lock);
        live_proxy_ptrs.erase(m);
        for (ProxyItf *p : m->itfs) {
            live_proxy_ptrs.erase(p);
            if (p->ndr_itf) live_proxy_ptrs.erase(p->ndr_itf);
        }
    }
    {
        Wr w; msg_start(w); Hdr rh; Rd rr;
        rpc(m->pid, w, M_RELEASE_SYNC, m->oid, IID_IUnknown, (DWORD)getpid(), 1, &rh, &rr, nullptr);
    }
    for (ProxyItf *p : m->itfs) {
        if (p->ndr_buf) { safe_disconnect(p->ndr_buf); safe_release(p->ndr_buf); }   /* Disconnect */
        delete p;
    }
    pthread_mutex_destroy(&m->lock);
    delete m;
    return 0;
}
HRESULT mgr_qi(ProxyMgr *m, const GUID &iid, void **out);
HRESULT ndr_proxy(ProxyMgr *m, const Iface *d, const GUID &iid, void **out);
}
tt::IUnknown *tt_ndr_proxy_outer(void *itf);   /* src/rpcproxy.cpp */
namespace {

HRESULT WINAPI pitf_qi(ProxyItf *p, const GUID &iid, void **out) { return mgr_qi(p->mgr, iid, out); }
ULONG WINAPI pitf_addref(ProxyItf *p) { return mgr_addref(p->mgr); }
ULONG WINAPI pitf_release(ProxyItf *p) { return mgr_release(p->mgr); }
HRESULT WINAPI ident_qi(ProxyMgr *m, const GUID &iid, void **out) { return mgr_qi(m, iid, out); }
ULONG WINAPI ident_addref(ProxyMgr *m) { return mgr_addref(m); }
ULONG WINAPI ident_release(ProxyMgr *m) { return mgr_release(m); }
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
    tt::ScopedLock l(vtbl_lock);
    if (d->vtbl) return d->vtbl;
    uint32_t n = d->nmethods < 1024 ? d->nmethods : 1024;
    void **v = new void *[n < 3 ? 3 : n];
    v[0] = (void *)pitf_qi; v[1] = (void *)pitf_addref; v[2] = (void *)pitf_release;
    for (uint32_t i = 3; i < n; i++) v[i] = tt_orpc_thunks + 16 * i;
    const_cast<Iface *>(d)->vtbl = v;
    return v;
}
HRESULT mgr_qi(ProxyMgr *m, const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
    const GUID g = *piid;
    if (g == IID_IUnknown) { mgr_addref(m); *out = m; return S_OK; }
    {
        tt::ScopedLock l(m->lock);
        for (ProxyItf *p : m->itfs) if (p->iid == g) { mgr_addref(m); *out = p->ndr_itf ? p->ndr_itf : (void *)p; return S_OK; }
    }
    const Iface *d = lookup(g);
    if (d && d->ps) return ndr_proxy(m, d, g, out);
    if (!d || !d->proxyable) return E_NOINTERFACE;   /* i386: a method's argument size is unknown */
    Wr w; msg_start(w);
    Hdr h; Rd r;
    HRESULT hr = rpc(m->pid, w, M_QI, m->oid, g, 0, 0, &h, &r, nullptr);
    if (hr < 0) return hr == RPC_S_SERVER_UNAVAILABLE_ ? hr : hr;
    tt::ScopedLock l(m->lock);
    ProxyItf *p = nullptr;
    for (ProxyItf *x : m->itfs) if (x->iid == g) p = x;
    if (!p) {
        p = new ProxyItf{ vtbl_for(d), m, d, g };
        m->itfs.push_back(p);
        tt::ScopedLock pl(proxy_ptr_lock);
        live_proxy_ptrs[p] = m;
    }
    mgr_addref(m);
    *out = p;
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
    /* ITypeInfo::ReleaseTypeAttr (slot 19) is [local]: free the client proxy's CoTaskMemAlloc'd TYPEATTR locally */
    if (self->iid == IID_ITypeInfo_orpc && idx == 19) {
        void *p = *(void **)(args + sizeof(void *));
        if (p) tt_CoTaskMemFree(p);
        return 0;
    }
    if (!m.ok) return (uintptr_t)E_NOTIMPL;
    if (TT_64 && fregs) for (uint16_t i = 0; i < m.n; i++) if (m.p[i].fp && m.p[i].off <= 24) memcpy(args + m.p[i].off, &fregs[m.p[i].off / 8], 8);
    Ctx c; c.frame = args; c.m = &m; c.client = true;
    Wr w;
    TConns *tc = tconns_here();
    bool own_buf = !tc->buf_busy;   /* the thread's buffer, not a fresh one per call (a nested call makes its own) */
    if (own_buf) { tc->buf_busy = true; w.b.swap(tc->buf); }
    msg_start(w);
    w.peer = self->mgr->pid;
    std::vector<ObjRef> exported;
    w.exported = &exported;
    HRESULT err = S_OK;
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
    Hdr h; Rd r; r.peer = self->mgr->pid;
    TConn *used_conn = nullptr;
    HRESULT st = err;
    if (err < 0)   /* never sent: the references of our objects exported for it go again (review 103 F11) */
        for (const ObjRef &ref : exported) unexport_ref(ref, self->mgr->pid);
    else st = rpc(self->mgr->pid, w, M_CALL, self->mgr->oid, self->iid, idx, 0, &h, &r, &used_conn);
    if (own_buf) { if (w.b.capacity() <= (1u << 20)) w.b.swap(tc->buf); tc->buf_busy = false; }
    if (st < 0) {
        for (uint16_t i = 0; i < m.n; i++) {   /* out-only pointers come back cleared */
            const Param &p = m.p[i];
            if (!p.in && p.out && p.t->kind == K_PTR && p.t->sub && *(void **)(args + p.off) &&
                tt_mem_writable(*(void **)(args + p.off), p.t->sub->mem))
                memset(*(void **)(args + p.off), 0, p.t->sub->mem);
        }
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
    conn_release(used_conn);
    if (r.err < 0) return (uintptr_t)(intptr_t)r.err;
    return (uintptr_t)(intptr_t)ret;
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
struct CallJob { Export *e; const ExportItf *x; uint32_t idx; Rd *in; Wr *out; DWORD client; HRESULT st; int fd; uint64_t oid; GUID iid; bool replied; };
void exec_ndr(CallJob &j);
void exec_call(void *arg)
{
    CallJob &j = *(CallJob *)arg;
    const Iface *d = j.x->desc;
    if (d->ps) { exec_ndr(j); return; }
    if (j.idx >= d->nmethods || j.idx < 3 || !d->m[j.idx].ok) { j.st = RPC_S_PROCNUM_OUT_OF_RANGE_; return; }
    const Method &m = d->m[j.idx];
    size_t fsize = ((size_t)m.stack + 15) & ~(size_t)7;
    uint8_t stackbuf[512];
    uint8_t *frame = fsize <= sizeof stackbuf ? stackbuf : (uint8_t *)tt_heap_alloc(fsize, true);
    if (!frame) { j.st = E_OUTOFMEMORY; return; }
    memset(frame, 0, fsize);
    *(tt::IUnknown **)frame = j.x->itf;
    Ctx c; c.frame = frame; c.m = &m;
    Rd &r = *j.in;
    r.peer = j.client;
    std::vector<void *> indirect;
    /* the element count each conformant array was allocated with (bug, review 103 F4: the callee and the
     * reply used size_is while the allocation had the count the message claimed) */
    uint32_t cbuf[32];
    std::vector<uint32_t> cvec;
    uint32_t *cnt = m.n <= 32 ? cbuf : (cvec.resize(m.n), cvec.data());
    memset(cnt, 0, sizeof *cnt * m.n);
    for (uint16_t i = 0; i < m.n && r.err >= 0; i++) {
        const Param &p = m.p[i];
        uint8_t *slot = frame + p.off;
        if (p.in) {
            if (p.t->kind == K_CARRAY && r.e - r.p >= 5 && r.p[0]) memcpy(&cnt[i], r.p + 1, 4);   /* present, count */
            if (ptr_to_array(p.t) && r.e - r.p >= 6 && r.p[0] && r.p[1]) memcpy(&cnt[i], r.p + 2, 4);   /* T ** with size_is(, n) */
            if (p.indirect) {
                void *s = tt_heap_alloc(p.t->mem, true);
                if (!s) { r.err = E_OUTOFMEMORY; break; }
                *(void **)slot = s; indirect.push_back(s); get(r, p.t, s, c);
            }
            else get(r, p.t, slot, c);
        } else if (p.t->kind == K_PTR) {
            if (r.v<uint8_t>() && !(*(void **)slot = tt_heap_alloc(p.t->sub->mem ? p.t->sub->mem : 1, true))) r.err = E_OUTOFMEMORY;
        } else if (p.t->kind == K_CARRAY) {
            *(uint8_t *)slot = r.v<uint8_t>();   /* present: allocated below, once every count is known */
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
    for (uint16_t i = 0; i < m.n; i++) {   /* all of them: the presence byte must not stay in the slot on an error */
        const Param &p = m.p[i];
        if (p.in || p.t->kind != K_CARRAY) continue;
        uint8_t *slot = frame + p.off;
        bool present = *(uint8_t *)slot;
        *(void **)slot = nullptr;
        if (!present || r.err < 0) continue;
        uint32_t n = eval(p.t->size_is, c);
        if ((uint64_t)n * p.t->sub->mem > (256u << 20)) { r.err = (HRESULT)0x800706F7; continue; }
        if (!(*(void **)slot = tt_heap_alloc((size_t)n * p.t->sub->mem + 1, true))) { r.err = E_OUTOFMEMORY; continue; }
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
    std::vector<ObjRef> exported;
    w.exported = &exported;
    if (r.err >= 0) {
        void *f = (*(void ***)j.x->itf)[j.idx];
        DWORD outer = tt_com_call_client;
        bool outer_imp = tt_com_call_impersonating;
        tt_com_call_client = j.client;   /* CoGetCallContext in the callee (src/misc.cpp): the caller's process */
        tt_com_call_impersonating = false;
        struct OrpcInvokeArg { void *fn; uint8_t *frame; size_t nslots; HRESULT ret; };
        OrpcInvokeArg oia = { f, frame, TT_64 ? fsize / 8 : m.stack / 4, S_OK };
        DWORD code = 0;
        bool ok = tt_seh_guard([](void *arg) { OrpcInvokeArg *a = (OrpcInvokeArg *)arg; a->ret = (HRESULT)tt_orpc_invoke(a->fn, a->frame, a->nslots); }, &oia, nullptr, nullptr, &code);
        tt_com_call_client = outer;
        tt_com_call_impersonating = outer_imp;   /* a callee that did not revert: reverted with the call's end, as on Windows */
        if (!ok) {
            j.st = code ? ((LONG)code < 0 ? (HRESULT)code : (HRESULT)(0x80070000u | (code & 0xFFFF))) : (HRESULT)0x80010105 /* RPC_E_SERVERFAULT */;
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
            j.st = w.err;
            /* a reply that failed part way is not sent: the references it took go again (review 149) */
            if (j.st < 0) for (const ObjRef &ref : exported) unexport_ref(ref, j.client);
        }
    } else j.st = r.err;
    w.exported = nullptr;
    /* what the call received and what the callee returned belongs to the stub now */
    for (uint16_t i = 0; i < m.n; i++) {
        const Param &p = m.p[i];
        uint8_t *slot = frame + p.off;
        if (p.indirect) { if (*(void **)slot) release(p.t, *(void **)slot); continue; }   /* NULL: the read stopped first */
        if (p.t->kind == K_PTR && !p.in) {
            void *ptr = *(void **)slot;
            if (j.iid == IID_ITypeInfo_orpc && j.idx == 3 && i == 0) {
                /* ITypeInfo::GetTypeAttr: release server's TYPEATTR via its own ReleaseTypeAttr (slot 19) */
                if (ptr) {
                    void *ta_ptr = *(void **)ptr;
                    if (ta_ptr) {
                        auto rel_ta = (void (WINAPI *)(tt::IUnknown *, void *))(*(void ***)j.x->itf)[19];
                        if (rel_ta) rel_ta(j.x->itf, ta_ptr);
                    }
                    tt_heap_free(ptr);
                }
                continue;
            }
            if (ptr) { release(p.t->sub, ptr); tt_heap_free(ptr); }
            continue;
        }
        if (p.t->kind == K_CARRAY && !p.in) {
            void *ptr = *(void **)slot;
            if (ptr) {
                for (uint32_t k = 0; k < cnt[i]; k++) release(p.t->sub, (uint8_t *)ptr + (size_t)k * p.t->sub->mem);
                tt_heap_free(ptr);
            }
            continue;
        }
        release(p.t, slot);
    }
    for (void *s : indirect) tt_heap_free(s);
    if (frame != stackbuf) tt_heap_free(frame);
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
void *ndr_buffer(size_t n) { if (n > 0x7FFFFFF0u || n > SIZE_MAX - 8) return nullptr; return tt_heap_alloc(n + 8, true); }

struct ChannelBase : IRpcChannelBuffer_ {
    LONG refs = 1;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IRpcChannelBuffer_) { AddRef(); *out = this; return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    HRESULT WINAPI GetBuffer(RPCOLEMESSAGE_ *msg, const GUID &) override
    {
        if (!msg) return E_INVALIDARG;
        msg->Buffer = ndr_buffer(msg->BufferLength);
        msg->DataRepresentation = 0x10;
        return msg->Buffer ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI FreeBuffer(RPCOLEMESSAGE_ *msg) override
    {
        if (!msg) return E_INVALIDARG;
        if (msg->Buffer) tt_heap_free(msg->Buffer);
        msg->Buffer = nullptr;
        return S_OK;
    }
    HRESULT WINAPI GetDestCtx(DWORD *ctx, void **pv) override
    {
        if (ctx) *ctx = 0;   /* MSHCTX_LOCAL: another process */
        if (pv) *pv = nullptr;
        return S_OK;
    }
};
/* the client's channel: one per proxy interface */
struct ClientChannel final : ChannelBase {
    DWORD pid; uint64_t oid; GUID iid;
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI SendReceive(RPCOLEMESSAGE_ *msg, ULONG *status) override
    {
        if (status) *status = 0;
        if (!msg) return E_INVALIDARG;
        Wr w;
        msg_start(w);
        w.put(msg->Buffer, msg->BufferLength);
        tt_heap_free(msg->Buffer);
        msg->Buffer = nullptr;
        msg->BufferLength = 0;
        Hdr h; Rd r;
        HRESULT hr = rpc(pid, w, M_CALL, oid, iid, msg->ProcNum & ~0x8000u /* RPC_FLAGS_VALID_BIT of /Os proxies */, AUX_NDR, &h, &r, nullptr);
        if (hr < 0) return hr;
        int32_t fault = r.v<int32_t>();
        r.v<int32_t>();
        if (r.err < 0) return RPC_E_INVALID_DATA_;
        if (fault) { if (status) *status = (ULONG)fault; return RPC_E_FAULT_; }
        size_t n = (size_t)(r.e - r.p);
        void *b = ndr_buffer(n);
        if (!b) return E_OUTOFMEMORY;
        memcpy(b, r.p, n);
        msg->Buffer = b;
        msg->BufferLength = (ULONG)n;
        msg->DataRepresentation = 0x10;
        return S_OK;
    }
    HRESULT WINAPI IsConnected() override { return S_OK; }
};
/* the server's channel of one call (on the stack) */
struct ServerChannel final : ChannelBase {
    ULONG WINAPI Release() override { return (ULONG)__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    HRESULT WINAPI SendReceive(RPCOLEMESSAGE_ *, ULONG *) override { return E_NOTIMPL; }
    HRESULT WINAPI IsConnected() override { return S_OK; }
};

HRESULT ndr_proxy(ProxyMgr *m, const Iface *d, const GUID &iid, void **out)
{
    Wr w; msg_start(w);
    Hdr h; Rd r;
    HRESULT hr = rpc(m->pid, w, M_QI, m->oid, iid, 0, 0, &h, &r, nullptr);
    if (hr < 0) return hr;
    typedef HRESULT (WINAPI *create_proxy_t)(tt::IUnknown *, tt::IUnknown *, const GUID &, tt::IUnknown **, void **);
    tt::IUnknown *buf = nullptr;
    void *itf = nullptr;
    { tt::AppCall app; hr = ((create_proxy_t)(*(void ***)d->ps)[3])(d->ps, (tt::IUnknown *)m, iid, &buf, &itf); }
    if (hr < 0 || !buf || !itf) { if (buf) { tt::AppCall app; buf->Release(); } return hr < 0 ? hr : E_NOINTERFACE; }
    mgr_release(m);   /* the proxy's reference on its outer unknown: the manager owns the proxy (no cycle) */
    ClientChannel *ch = new ClientChannel;
    ch->pid = m->pid; ch->oid = m->oid; ch->iid = iid;
    { tt::AppCall app; hr = ((HRESULT (WINAPI *)(tt::IUnknown *, tt::IUnknown *))(*(void ***)buf)[3])(buf, ch); }   /* IRpcProxyBuffer::Connect */
    ch->Release();
    if (hr < 0) { { tt::AppCall app; buf->Release(); } return hr; }
    void *existing_itf = nullptr;
    {
        tt::ScopedLock l(m->lock);
        for (ProxyItf *x : m->itfs)
            if (x->iid == iid) {   /* another thread made it meanwhile */
                mgr_addref(m);
                existing_itf = x->ndr_itf;
                break;
            }
        if (!existing_itf) {
            ProxyItf *p = new ProxyItf{ nullptr, m, d, iid, itf, buf };
            m->itfs.push_back(p);
            {
                tt::ScopedLock pl(proxy_ptr_lock);
                live_proxy_ptrs[itf] = m;
            }
            mgr_addref(m);
            *out = itf;
            return S_OK;
        }
    }
    { tt::AppCall app; ((void (WINAPI *)(tt::IUnknown *))(*(void ***)buf)[4])(buf); buf->Release(); }
    *out = existing_itf;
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
    pthread_t self = pthread_self();
    {
        tt::ScopedLock l(exp_lock);
        stub = x->stub;
        itf = stub ? nullptr : x->itf;
        if (stub || itf) pin_export_locked(j.e, self);
    }
    if (stub) { { tt::AppCall app; stub->AddRef(); } unpin_export(j.e, self); }
    else if (itf) { { tt::AppCall app; itf->AddRef(); } unpin_export(j.e, self); }
    if (!stub) {
        if (!itf) { j.st = (HRESULT)0x80010108; return; }   /* RPC_E_DISCONNECTED */
        typedef HRESULT (WINAPI *create_stub_t)(tt::IUnknown *, const GUID &, tt::IUnknown *, tt::IUnknown **);
        tt::IUnknown *s = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = ((create_stub_t)(*(void ***)x->desc->ps)[4])(x->desc->ps, x->iid, itf, &s); }
        { tt::AppCall app; itf->Release(); }
        if (hr < 0 || !s) { j.st = hr < 0 ? hr : E_NOINTERFACE; return; }
        /* take an extra ref unlocked so installing x->stub needs no AddRef under exp_lock */
        { tt::AppCall app; s->AddRef(); }
        tt::IUnknown *existing = nullptr;
        bool release_extra = false;
        {
            tt::ScopedLock l(exp_lock);
            if (!x->stub && x->itf && !j.e->disconnected) {
                x->stub = s;   /* export takes one ref, we keep the other */
            } else if (x->stub) {
                existing = x->stub;
                pin_export_locked(j.e, self);
            } else {
                release_extra = true;
            }
        }
        if (existing) {
            { tt::AppCall app; existing->AddRef(); }
            unpin_export(j.e, self);
            safe_disconnect(s);
            safe_release(s);
            safe_release(s);
            stub = existing;
        } else {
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
    DWORD outer = tt_com_call_client;
    bool outer_imp = tt_com_call_impersonating;
    tt_com_call_client = j.client;   /* CoGetCallContext in the callee: the caller's process */
    tt_com_call_impersonating = false;
    typedef HRESULT (WINAPI *invoke_t)(tt::IUnknown *, RPCOLEMESSAGE_ *, IRpcChannelBuffer_ *);
    struct NdrInvokeArg { invoke_t fn; tt::IUnknown *stub; RPCOLEMESSAGE_ *msg; IRpcChannelBuffer_ *chan; HRESULT hr; };
    NdrInvokeArg nia = { (invoke_t)(*(void ***)stub)[5], stub, &msg, &chan, S_OK };
    DWORD code = 0;
    if (!tt_seh_guard([](void *arg) { NdrInvokeArg *a = (NdrInvokeArg *)arg; tt::AppCall app; a->hr = a->fn(a->stub, a->msg, a->chan); }, &nia, nullptr, nullptr, &code))
        nia.hr = code ? ((LONG)code < 0 ? (HRESULT)code : (HRESULT)(0x80070000u | (code & 0xFFFF))) : (HRESULT)0x80010105 /* RPC_E_SERVERFAULT */;
    HRESULT hr = nia.hr;
    tt_com_call_client = outer;
    tt_com_call_impersonating = outer_imp;
    if (disconnect_stub) safe_disconnect(stub);
    safe_release(stub);
    w.peer = j.client;
    if (hr >= 0) {
        w.v<int32_t>(0); w.v<int32_t>(0);
        if (msg.Buffer != req && msg.BufferLength) w.put(msg.Buffer, msg.BufferLength);
    } else {
        w.v<int32_t>(hr == RPC_E_FAULT_ ? (int32_t)0x800706F7 : (int32_t)hr); w.v<int32_t>(0);
    }
    if (msg.Buffer && msg.Buffer != req) tt_heap_free(msg.Buffer);
    tt_heap_free(req);
    j.st = S_OK;
}
}

/* ------------------------------------------------------------------ the dispatcher loop */

namespace {
/* the thread that ran the call answers it: the caller wakes without waiting for the dispatcher */
void call_and_reply(void *arg)
{
    CallJob &j = *(CallJob *)arg;
    exec_call(arg);
    if (j.st < 0) msg_start(*j.out);
    send_msg(j.fd, *j.out, M_REPLY, j.oid, j.iid, j.idx, 0, j.st);
    j.replied = true;
}
/* a queued call whose apartment ended: never run, answered by the apartment's thread */
void disconnect_and_reply(void *arg)
{
    CallJob &j = *(CallJob *)arg;
    j.st = RPC_E_DISCONNECTED_;
    msg_start(*j.out);
    send_msg(j.fd, *j.out, M_REPLY, j.oid, j.iid, j.idx, 0, j.st);
    j.replied = true;
}
}

HRESULT tt_orpc_export_class(tt::IUnknown *obj, const GUID &iid, DWORD dest, long apt, ObjRef *out);
namespace {
struct QiJob { Export *e; GUID iid; HRESULT hr; };
void qi_job(void *a)
{
    QiJob &q = *(QiJob *)a;
    export_itf_add(q.e, q.iid, &q.hr);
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
                ObjRef ref;
                hr = tt_orpc_export_class(obj, iid, client, apt, &ref);
                { tt::AppCall app; obj->Release(); }
                if (hr >= 0) w.v(ref);
            }
            st = hr;
            if (st < 0) msg_start(w);
            send_msg(c.fd, w, M_REPLY, 0, h.iid, 0, 0, st);
            break;
        }
        case M_CALL: {
            pthread_mutex_lock(&exp_lock);
            Export *e = find_export_locked(h.oid);
            const ExportItf *x = nullptr;
            if (e) for (ExportItf *i : e->itfs) if (i->iid == h.iid) x = i;
            long apt = e ? e->apt : 0;
            if (e) hold_locked(e);   /* kept for the call */
            pthread_mutex_unlock(&exp_lock);
            bool replied = false;
            if (x && (x->desc->ps != nullptr) != (h.aux == 1 /* AUX_NDR */)) st = (HRESULT)0x8001000F;   /* RPC_E_INVALID_DATA: the peer marshals otherwise */
            else if (x) {
                CallJob j{ e, x, h.method, &r, &w, client, S_OK, c.fd, h.oid, h.iid, false };
                HRESULT hr = run_in(apt, call_and_reply, &j, disconnect_and_reply);
                st = hr < 0 ? hr : j.st;
                replied = j.replied;
            } else st = CO_E_OBJNOTCONNECTED_;
            if (!replied) {
                if (st < 0) msg_start(w);
                send_msg(c.fd, w, M_REPLY, h.oid, h.iid, h.method, 0, st);
            }
            if (e) { pthread_mutex_lock(&exp_lock); unhold_locked(e); }
            break;
        }
        case M_RELEASE: case M_RELEASE_SYNC: {   /* method: the process whose references go (0: marshal data), aux: how many */
            /* bug (review 103 F11): the count was unchecked (INT_MIN, negative releases) and any peer could
             * drop another client's references: only its own or those of marshal data */
            if (h.aux && h.aux <= 65535 && (!h.method || h.method == client)) {
                pthread_mutex_lock(&exp_lock);
                Export *e = find_export_locked(h.oid);
                if (e) adjust_locked(e, h.method, -(int32_t)h.aux, h.type == M_RELEASE_SYNC); else pthread_mutex_unlock(&exp_lock);
            }
            if (h.type == M_RELEASE_SYNC) send_msg(c.fd, w, M_REPLY, h.oid, h.iid, 0, 0, S_OK);
            break;
        }
        case M_ADDREF: case M_CLAIM: {
            pthread_mutex_lock(&exp_lock);
            Export *e = find_export_locked(h.oid);
            if (!e) { pthread_mutex_unlock(&exp_lock); st = CO_E_OBJNOTCONNECTED_; }
            else if (h.type == M_CLAIM) {
                int32_t &u = refs_of(e, 0);
                if (u <= 0) { pthread_mutex_unlock(&exp_lock); st = CO_E_OBJNOTCONNECTED_; }
                else { u--; refs_of(e, client)++; pthread_mutex_unlock(&exp_lock); watch_client(client); }
            } else if (!h.aux || h.aux > 65535 || e->total > INT32_MAX - 65536) { pthread_mutex_unlock(&exp_lock); st = E_INVALIDARG; }
            else adjust_locked(e, h.method, (int32_t)h.aux);
            send_msg(c.fd, w, M_REPLY, h.oid, h.iid, 0, 0, st);
            break;
        }
        case M_QI: {
            pthread_mutex_lock(&exp_lock);
            Export *e = find_export_locked(h.oid);
            if (!e) { pthread_mutex_unlock(&exp_lock); st = CO_E_OBJNOTCONNECTED_; }
            else {
                hold_locked(e);
                long apt = e->apt;
                pthread_mutex_unlock(&exp_lock);
                QiJob q{ e, h.iid, S_OK };
                HRESULT hr = run_in(apt, qi_job, &q);   /* QueryInterface in the object's apartment */
                st = hr < 0 ? hr : q.hr;
                pthread_mutex_lock(&exp_lock);
                unhold_locked(e);
            }
            send_msg(c.fd, w, M_REPLY, h.oid, h.iid, 0, 0, st < 0 ? st : S_OK);
            break;
        }
        default: return;
        }
    }
}
}

/* ------------------------------------------------------------------ object references */

namespace {
__thread long export_apt_override = -2;   /* set while a class object is exported for its registering apartment */
ProxyMgr *find_proxy_locked(DWORD pid, uint64_t oid, long apt)
{
    auto it = proxies.find(ProxyKey{ pid, oid, apt });
    return it != proxies.end() ? it->second : nullptr;
}
}

HRESULT orpc::export_itf(tt::IUnknown *itf, const GUID &iid, DWORD dest, ObjRef *out, bool extconn)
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
        Wr w; msg_start(w); Hdr h; Rd r;
        HRESULT hr = rpc(pid, w, M_ADDREF, oid, iid, back ? (DWORD)getpid() : dest, 1, &h, &r, nullptr);
        if (hr < 0) return hr;
        if (back) out->flags = REF_SENDER;
        else if (!dest) out->flags = REF_UNCLAIMED;
        return S_OK;
    }
    if (!ensure_server()) return E_OUTOFMEMORY;
    tt::IUnknown *id = nullptr;
    HRESULT qhr;
    { tt::AppCall app; qhr = itf->QueryInterface(IID_IUnknown, (void **)&id); }
    if (qhr < 0 || !id) return E_NOINTERFACE;
    long apt = export_apt_override != -2 ? export_apt_override : tt_com_apartment();
    if (apt < 0) apt = 0;
    if (apt > 0 && apt == tt_com_apartment()) sta_here();
    pthread_mutex_lock(&exp_lock);
    if (!exports) {
        exports = new std::unordered_map<uint64_t, Export *>; by_identity = new std::unordered_map<tt::IUnknown *, uint64_t>;
        uint64_t r = 0;
        if (!tt_getrandom_full(&r, sizeof r))
            r = ((uint64_t)getpid() << 32) ^ (uint64_t)tt_monotonic_100ns();
        next_oid = (r & ~(1ull << 63)) | 1;   /* bug (review 103 F11): 1 in every process */
    }
    Export *e = nullptr;
    tt::IUnknown *drop_id = nullptr;
    auto it = by_identity->find(id);
    if (it != by_identity->end()) { e = (*exports)[it->second]; drop_id = id; }
    else {
        e = new Export{ next_oid++, id, apt, {}, {}, 0, 0, false, false };   /* keeps the identity's reference */
        if (!next_oid) next_oid = 1;
        (*exports)[e->oid] = e; (*by_identity)[id] = e->oid;
    }
    hold_locked(e);
    pthread_mutex_unlock(&exp_lock);
    if (drop_id) { tt::AppCall app; drop_id->Release(); }
    HRESULT hr = S_OK;
    bool ok = export_itf_add(e, iid, &hr, extconn);
    pthread_mutex_lock(&exp_lock);
    if (ok && !e->disconnected) {
        out->pid = (DWORD)getpid(); out->oid = e->oid;
        if (!dest) out->flags = REF_UNCLAIMED;
        refs_of(e, dest)++; e->total++;
    } else if (ok) hr = RPC_E_DISCONNECTED_;
    unhold_locked(e);
    if (ok && hr >= 0) watch_client(dest);
    return hr;
}

void orpc::unexport_ref(const ObjRef &ref, DWORD dest)
{
    if (ref.flags & REF_SENDER) { if (ref.pid != (DWORD)getpid()) oneway(ref.pid, M_RELEASE, ref.oid, (DWORD)getpid(), 1); return; }
    if (ref.pid != (DWORD)getpid() || (ref.flags & REF_NOREF)) return;
    pthread_mutex_lock(&exp_lock);
    Export *e = find_export_locked(ref.oid);
    if (e) adjust_locked(e, (ref.flags & REF_UNCLAIMED) ? 0 : dest, -1); else pthread_mutex_unlock(&exp_lock);
}

namespace {
struct OwnQi { tt::IUnknown *u; GUID iid; void **out; HRESULT hr; };
void own_qi(void *a) { OwnQi &q = *(OwnQi *)a; tt::AppCall app; q.hr = q.u->QueryInterface(q.iid, q.out); }
}
HRESULT orpc::import_itf(const ObjRef &ref, const GUID &iid, void **out, DWORD from)
{
    *out = nullptr;
    long cur_apt = tt_com_apartment();
    if (ref.pid == (DWORD)getpid()) {   /* our own object came back */
        pthread_mutex_lock(&exp_lock);
        Export *e = find_export_locked(ref.oid);
        if (!e) { pthread_mutex_unlock(&exp_lock); return CO_E_OBJNOTCONNECTED_; }
        if (e->apt == cur_apt) {
            hold_locked(e);
            OwnQi q{ e->identity, iid, out, E_NOINTERFACE };
            pthread_mutex_unlock(&exp_lock);
            /* bug (review 103 F7): QueryInterface ran under exp_lock, on this thread whatever the object's
             * apartment: now outside the lock, in its apartment */
            HRESULT hr = run_in(e->apt, own_qi, &q);
            if (hr >= 0) hr = q.hr;
            pthread_mutex_lock(&exp_lock);
            if (!(ref.flags & (REF_NOREF | REF_TABLE)) && !e->disconnected) {
                DWORD bucket = (ref.flags & REF_UNCLAIMED) ? 0 : (ref.flags & REF_SENDER) ? from : (DWORD)getpid();
                int32_t &r = refs_of(e, bucket);
                if (r > 0) { r--; e->total--; }   /* the reference the data carried; the hold keeps total above 0 */
            }
            unhold_locked(e);
            return hr;
        }
        pthread_mutex_unlock(&exp_lock);
    }
    ProxyMgr *m;
    bool fresh = false;
    {
        tt::ScopedLock l(prox_lock);
        m = find_proxy_locked(ref.pid, ref.oid, cur_apt);
        if (m) mgr_addref(m);
        else if (!(ref.flags & REF_NOREF)) {
            m = new ProxyMgr{ ident_vtbl, 1, ref.pid, ref.oid, cur_apt, PTHREAD_MUTEX_INITIALIZER, {} };
            proxies[ProxyKey{ ref.pid, ref.oid, cur_apt }] = m;
            {
                tt::ScopedLock pl(proxy_ptr_lock);
                live_proxy_ptrs[m] = m;
            }
            fresh = true;
        }
    }
    if (!m) return CO_E_OBJNOTCONNECTED_;
    if (fresh && (ref.flags & (REF_UNCLAIMED | REF_TABLE | REF_SENDER))) {   /* marshal data's reference becomes ours (table data, another process's: a new one) */
        Wr w; msg_start(w); Hdr h; Rd r;
        HRESULT hr = (ref.flags & (REF_TABLE | REF_SENDER)) ? rpc(ref.pid, w, M_ADDREF, ref.oid, iid, (DWORD)getpid(), 1, &h, &r, nullptr)
                                             : rpc(ref.pid, w, M_CLAIM, ref.oid, iid, 0, 0, &h, &r, nullptr);
        if (hr < 0) {
            /* bug (review 103 F11): deleted even when another thread had found and AddRef'd it meanwhile */
            bool last = false;
            {
                tt::ScopedLock l(prox_lock);
                LONG expected = 1;
                if (__atomic_compare_exchange_n(&m->refs, &expected, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                    last = true;
                    auto it = proxies.find(ProxyKey{ m->pid, m->oid, m->apt });
                    if (it != proxies.end() && it->second == m) proxies.erase(it);
                }
            }
            if (last) {
                {
                    tt::ScopedLock pl(proxy_ptr_lock);
                    live_proxy_ptrs.erase(m);
                }
                pthread_mutex_destroy(&m->lock);
                delete m;
            }
            else mgr_release(m);
            return hr;
        }
    } else if (!fresh && !(ref.flags & (REF_NOREF | REF_TABLE | REF_SENDER)))   /* we hold one already: give the new one back */
        oneway(ref.pid, M_RELEASE, ref.oid, (ref.flags & REF_UNCLAIMED) ? 0 : (DWORD)getpid(), 1);
    HRESULT hr = mgr_qi(m, iid, out);
    mgr_release(m);
    return hr;
}

void orpc::drop_ref(const ObjRef &ref)
{
    if (ref.flags & REF_NOREF) return;
    DWORD bucket = (ref.flags & (REF_UNCLAIMED | REF_TABLE)) ? 0 : (DWORD)getpid();
    if (ref.pid == (DWORD)getpid()) {
        pthread_mutex_lock(&exp_lock);
        Export *e = find_export_locked(ref.oid);
        if (e) adjust_locked(e, bucket, -1); else pthread_mutex_unlock(&exp_lock);
        return;
    }
    oneway(ref.pid, M_RELEASE, ref.oid, bucket, 1);
}

/* ------------------------------------------------------------------ activation */

namespace {
/* the processes that published clsid (com/class-{CLSID}.<pid>), the latest registration first; dead
 * servers' publications are removed */
std::vector<DWORD> publishers(const GUID &clsid)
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
    HRESULT hr = rpc(pid, w, M_GETCLASS, 0, clsid, 0, 0, &h, &r, nullptr);
    if (hr < 0) return hr;
    ObjRef ref = r.v<ObjRef>();
    if (r.err < 0) return r.err;
    return import_itf(ref, iid, out);
}
/* a running server's class object; *hr is the last answer when none served */
bool ask_running(const GUID &clsid, const GUID &iid, void **out, HRESULT *hr)
{
    for (DWORD pid : publishers(clsid)) {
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
    int fd = create_file(p.c_str());   /* new: its time orders the registrations */
    if (fd >= 0) close(fd);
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
        return !fn<rgv_t>("advapi32", "RegGetValueW")((void *)(intptr_t)(LONG)0x80000002 /* HKLM */, key, name, 2 /* RRF_RT_REG_SZ */, nullptr, buf, &n) && buf[0];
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
/* a class served by a Windows service (LocalService): start the service through the SCM unless it runs,
 * then wait for it to publish the class (CoRegisterClassObject), as long as it does not stop; two minutes
 * at most, as for a LocalServer32 */
HRESULT service_class_object(const GUID &clsid, const WCHAR *svc_name, const GUID &iid, void **out)
{
    typedef HANDLE (WINAPI *open_scm_t)(const WCHAR *, const WCHAR *, DWORD);
    typedef HANDLE (WINAPI *open_svc_t)(HANDLE, const WCHAR *, DWORD);
    typedef BOOL (WINAPI *close_t)(HANDLE);
    struct Status { DWORD type, state, accepted, exit, svc_exit, checkpoint, wait_hint; };
    HANDLE scm = fn<open_scm_t>("advapi32", "OpenSCManagerW")(nullptr, nullptr, 1 /* SC_MANAGER_CONNECT */);
    tt_scm_system = true;
    HANDLE svc = scm ? fn<open_svc_t>("advapi32", "OpenServiceW")(scm, svc_name, 0x14 /* SERVICE_QUERY_STATUS | SERVICE_START */) : nullptr;
    tt_scm_system = false;
    if (scm) fn<close_t>("advapi32", "CloseServiceHandle")(scm);
    if (!svc) {
        TT_TRACE("COM: the service of {%08x-...} is not installed\n", clsid.d1);
        return CO_E_SERVER_EXEC_FAILURE_;
    }
    HRESULT hr;
    if (ask_running(clsid, iid, out, &hr)) { fn<close_t>("advapi32", "CloseServiceHandle")(svc); return hr; }
    if (!fn<BOOL (WINAPI *)(HANDLE, DWORD, const WCHAR **)>("advapi32", "StartServiceW")(svc, 0, nullptr)) {
        DWORD e = fn<DWORD (WINAPI *)(void)>("kernel32", "GetLastError")();
        if (e != 1056 /* ERROR_SERVICE_ALREADY_RUNNING */) {
            TT_TRACE("COM: the service of {%08x-...} does not start (error %u)\n", clsid.d1, (unsigned)e);
            fn<close_t>("advapi32", "CloseServiceHandle")(svc);
            return CO_E_SERVER_EXEC_FAILURE_;
        }
    }
    hr = CO_E_SERVER_EXEC_FAILURE_;
    for (int ms = 0; ms < 120000; ms += 10) {
        if (ask_running(clsid, iid, out, &hr)) break;
        hr = CO_E_SERVER_EXEC_FAILURE_;
        Status st = {};
        if (!fn<BOOL (WINAPI *)(HANDLE, Status *)>("advapi32", "QueryServiceStatus")(svc, &st) || st.state == 1 /* SERVICE_STOPPED */) {
            if (ms > 500) { TT_TRACE("COM: the service of {%08x-...} stopped before registering\n", clsid.d1); break; }
        }
        start_turn();
        fn<void (WINAPI *)(DWORD)>("kernel32", "Sleep")(10);
    }
    fn<close_t>("advapi32", "CloseServiceHandle")(svc);
    return hr;
}
}

extern __thread bool tt_spawn_deelevate;
HRESULT orpc::local_class_object(const GUID &clsid, const GUID &iid, void **out)
{
    if (!com_ok()) return CO_E_SERVER_EXEC_FAILURE_;   /* no private directory to meet servers in */
    std::string cp = class_path(clsid);
    HRESULT hr;
    if (ask_running(clsid, iid, out, &hr)) return hr;
    /* a service named by the class's AppID (LocalService) serves it before any LocalServer32, as on Windows */
    WCHAR svc[256];
    if (local_service(clsid, svc, sizeof svc)) return service_class_object(clsid, svc, iid, out);
    /* the server's command line: LocalServer32, else Titania's builtin Explorer for its shell classes */
    WCHAR cmd[2048];
    bool explorer = false;
    if (!tt_com_class_value(clsid, "\\LocalServer32", cmd, sizeof cmd - 40)) {
        if (!(clsid == CLSID_ShellWindows_)) return REGDB_E_CLASSNOTREG;
        const char *e = "C:\\windows\\explorer.exe";
        tt_utf8_to_utf16(e, -1, cmd, 64);
        explorer = true;
    }
    /* Windows waits two minutes for CoRegisterClassObject: here for another client's launch, and then as long for a server of
     * our own (bug: that one had only what the wait for the lock had left).
     * Test hook (TITANIA_TEST_HOOKS=1, TT_TEST_COM_LAUNCH_MS=ms) */
    static const unsigned COM_LAUNCH_MS = 120000;
    static const unsigned limit_ms = [] { const char *h = getenv("TITANIA_TEST_HOOKS"), *n = getenv("TT_TEST_COM_LAUNCH_MS"); return h && h[0] == '1' && n ? (unsigned)atoi(n) : COM_LAUNCH_MS; }();
    sta_for_wait();   /* its window is made before the lock */
    /* one launch at a time per class (two clients must not start two servers) */
    std::string lp = cp + ".lock";
    tt::ScopedFlockFd lfk(open(lp.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600));
    const uint64_t lock_end = tt_monotonic_100ns() + (uint64_t)limit_ms * 10000u;
    bool busy;
    while ((busy = lfk.fd() >= 0 && lfk.lock_for(LOCK_EX, 10) && errno == EWOULDBLOCK) && tt_monotonic_100ns() < lock_end) {
        start_turn();
        if (ask_running(clsid, iid, out, &hr)) return hr;   /* asked before the lock is free: a message handled during our own launch can want the class, too */
    }
    if (ask_running(clsid, iid, out, &hr)) return hr;   /* another client started it meanwhile */
    if (busy) { TT_TRACE("COM: another client still starts the server of {%08x-...}\n", clsid.d1); return CO_E_SERVER_EXEC_FAILURE_; }
    const uint64_t end = tt_monotonic_100ns() + (uint64_t)limit_ms * 10000u;
    size_t n = tt_wcslen(cmd);
    const char *arg = " -Embedding";
    for (int i = 0; arg[i]; i++) cmd[n++] = (WCHAR)arg[i];
    cmd[n] = 0;
    typedef BOOL (WINAPI *cp_t)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *);
    typedef DWORD (WINAPI *wait_t)(HANDLE, DWORD);
    cp_t create_proc = fn<cp_t>("kernel32", "CreateProcessW");
    wait_t wait = fn<wait_t>("kernel32", "WaitForSingleObject");
    auto close_h = fn<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    hr = CO_E_SERVER_EXEC_FAILURE_;
    for (int attempt = 0; attempt < 2; attempt++) {
        if (attempt == 1) {
            if (!explorer || TT_64) break;
            /* 32-bit process without a runnable 64-bit companion: fall back to the 32-bit SysWOW64 explorer stub */
            const char *e32 = "C:\\windows\\SysWOW64\\explorer.exe -Embedding";
            tt_utf8_to_utf16(e32, -1, cmd, sizeof cmd / sizeof *cmd);
        }
        struct STARTUPINFOW_ { DWORD cb; void *r, *desk, *title; DWORD x, y, w, h, cx, cy, fill, flags; WORD show, cb2; void *r2; HANDLE in, out, err; } si = {};
        si.cb = sizeof si;
        struct { HANDLE process, thread; DWORD pid, tid; } pi = {};
        tt_spawn_deelevate = explorer;   /* Explorer runs with the user's filtered token, whoever starts it */
        BOOL ok = create_proc(nullptr, cmd, nullptr, nullptr, FALSE, 0, nullptr,
                              (const WCHAR *)u"C:\\windows\\system32" /* as RPCSS, not the client's directory */, &si, &pi);
        tt_spawn_deelevate = false;
        if (!ok) {
            TT_TRACE("COM: cannot start the server of {%08x-...}\n", clsid.d1);
            continue;
        }
        std::string mine = cp + "." + std::to_string(pi.pid);
        bool exited = false;
        for (int ms = 0; tt_monotonic_100ns() < end;) {
            if (!access(mine.c_str(), F_OK)) { hr = ask_class(pi.pid, clsid, iid, out); break; }
            if (!wait(pi.process, ms < 100 ? 1 : 10)) { TT_TRACE("COM: the server of {%08x-...} exited before registering\n", clsid.d1); exited = true; break; }
            ms += ms < 100 ? 1 : 10;
            start_turn();
        }
        close_h(pi.process);
        close_h(pi.thread);
        if (!exited) break;
    }
    return hr;
}

bool orpc::sta_ready(void) { return sta_here() != nullptr; }
HWND orpc::sta_window(void) { return my_apt ? my_apt->hwnd : nullptr; }
bool orpc::run_sta_calls(void)
{
    Apt *a = my_apt;
    if (!a) return false;
    { tt::ScopedLock l(a->lock); if (a->q.empty()) return false; }
    drain(a, true);   /* each call leaves the queue before it runs, without the lock; its WM_ORPC finds nothing then */
    return true;
}
namespace {
struct StaCall { void (*f)(void *); void *arg; HANDLE done; HRESULT hr; };
void sta_call_run(void *p) { StaCall *c = (StaCall *)p; c->f(c->arg); fn<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(c->done); }
void sta_call_fail(void *p) { StaCall *c = (StaCall *)p; c->hr = RPC_E_DISCONNECTED_; fn<BOOL (WINAPI *)(HANDLE)>("kernel32", "SetEvent")(c->done); }
}
HRESULT orpc::call_sta(long apt, void (*f)(void *), void *arg)
{
    long here = tt_com_apartment();
    if (here <= 0 || here == apt) return run_in(apt, f, arg);
    StaCall c = { f, arg, fn<HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *)>("kernel32", "CreateEventW")(nullptr, TRUE, FALSE, nullptr), S_OK };
    if (!c.done) return E_OUTOFMEMORY;
    if (run_async(apt, sta_call_run, &c, sta_call_fail)) {
        DWORD index;
        if (fn<HRESULT (WINAPI *)(DWORD, DWORD, ULONG, const HANDLE *, DWORD *)>("ole32", "CoWaitForMultipleHandles")(0, INFINITE, 1, &c.done, &index) < 0)
            fn<DWORD (WINAPI *)(HANDLE, DWORD)>("kernel32", "WaitForSingleObject")(c.done, INFINITE);   /* c must outlive the call */
    } else c.hr = RPC_E_DISCONNECTED_;
    fn<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")(c.done);
    return c.hr;
}

void orpc::apartment_ended(long apt)
{
    if (apt <= 0) return;
    Apt *a = nullptr;
    {
        tt::ScopedLock l(apts_lock);
        for (size_t i = 0; i < apts.size(); i++) if (apts[i]->id == apt && apts[i] == my_apt) { a = apts[i]; apts[i] = apts.back(); apts.pop_back(); break; }
    }
    if (!a) return;
    /* posted releases of this apartment's objects run now, on its thread; the queued calls fail with
     * RPC_E_DISCONNECTED: they never run. Those calls are answered here, before CoUninitialize returns (a
     * server that exits right after it cut off the answer its dispatcher was still to send) */
    for (;;) {
        Job *j = nullptr;
        pthread_mutex_lock(&a->lock);
        if (!a->q.empty()) { j = a->q.front(); a->q.pop_front(); }
        else { a->dead = true; pthread_cond_broadcast(&a->cond); }   /* with the lock: nothing is posted after the last check */
        pthread_mutex_unlock(&a->lock);
        if (!j) break;
        if (j->async) { (j->fail ? j->fail : j->fn)(j->arg); j->unref(); continue; }
        if (j->fail) { j->fail(j->arg); j->complete(1); }
        else j->complete(2);
        j->unref();
    }
    /* Windows disconnects the apartment's objects: their stubs go, clients see RPC_E_DISCONNECTED. A
     * dispatcher that holds one for a call (queued here, failing now) frees the record when it is done. */
    std::vector<Export *> gone;
    pthread_mutex_lock(&exp_lock);
    if (exports)
        for (auto it = exports->begin(); it != exports->end();) {
            Export *e = it->second;
            if (e->apt != apt) { ++it; continue; }
            by_identity->erase(e->identity);
            it = exports->erase(it);
            e->disconnected = true;
            gone.push_back(e);
        }
    pthread_mutex_unlock(&exp_lock);
    pthread_t self = pthread_self();
    for (Export *e : gone) {   /* released here, on the apartment's thread, as Windows does */
        std::vector<tt::IUnknown *> drop, drop_stubs;
        std::vector<std::pair<tt::IUnknown *, GUID>> drop_ec;
        {
            tt::ScopedLock l(exp_lock);
            for (;;) {
                bool wait_pin = false;
                for (size_t i = 0; i < exp_pinners.size();) {
                    const ExpPinner &p = exp_pinners[i];
                    const bool other = p.e == e && !pthread_equal(p.thread, self);
                    if (other && tt_thread_tid_stopped(p.tid, false)) { exp_pinners.erase(exp_pinners.begin() + (ptrdiff_t)i); continue; }   /* terminated in AddRef */
                    wait_pin |= other;
                    i++;
                }
                if (!wait_pin) break;
                tt_cond_wait_look(&exp_cv, &exp_lock);
            }
            for (ExportItf *x : e->itfs) {
                if (x->extconn && e->identity) { drop_ec.push_back({ e->identity, x->iid }); x->extconn = false; }
                if (x->stub) drop_stubs.push_back(x->stub);
                x->stub = nullptr;
                if (x->itf && x->owns_itf) drop.push_back(x->itf);
                x->itf = nullptr;
            }
            if (e->identity) drop.push_back(e->identity);
            e->identity = nullptr;
        }
        for (auto &ecp : drop_ec) tt_extconn_release(ecp.first, ecp.second);
        for (tt::IUnknown *s : drop_stubs) {
            safe_disconnect(s);
            safe_release(s);
        }
        for (tt::IUnknown *u : drop) safe_release(u);
    }
    pthread_mutex_lock(&exp_lock);
    std::vector<Export *> unheld;
    for (Export *e : gone) { e->released = true; if (!e->holds) unheld.push_back(e); }
    pthread_mutex_unlock(&exp_lock);
    for (Export *e : unheld) free_export(e);
    fn<BOOL (WINAPI *)(HWND)>("user32", "DestroyWindow")(a->hwnd);
    my_apt = nullptr;
    tt_thread *me = tt_current();
    if (me) __atomic_store_n(&me->msg_wake_fd1, 0, __ATOMIC_SEQ_CST);
    if (a->waits) { a->free_pending = true; return; }   /* inside an incoming call: the outer rpc() wait frees it */
    apt_free(a);
}

void orpc::prepare_apartment(void) { sta_here(); }
bool orpc::apartment_run_async(long apt, void (*f)(void *), void *arg) { return run_async(apt, f, arg); }
const char *orpc::com_directory(void) { return com_ok() ? com_dir() : nullptr; }

/* the class object exported for the apartment that registered it */
HRESULT tt_orpc_export_class(tt::IUnknown *obj, const GUID &iid, DWORD dest, long apt, ObjRef *out)
{
    export_apt_override = apt;
    HRESULT hr = export_itf(obj, iid, dest, out);
    export_apt_override = -2;
    return hr;
}

/* Cross-apartment in-process typelib/PSOAInterface proxy via ORPC loopback */
HRESULT tt_orpc_wrap_inproc(tt::IUnknown *itf, long src_apt, const GUID &iid, void **out)
{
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
