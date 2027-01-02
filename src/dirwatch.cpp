/*
 * Directory change notifications: ReadDirectoryChangesW and FindFirstChangeNotification on inotify.
 *
 *  - Every watched directory handle owns a tt_dirwatch. The first few have an inotify instance of their own, all further
 *    ones share these (dw_ino: a user may have few instances, often 128 for all programs). One native thread epolls all.
 *  - Events between requests are buffered, as the kernel buffer of a Windows directory handle
 *    does (of the size of the first request's); a later request gets all of them. Too many of them, or
 *    a request buffer too small for all, completes with 0 bytes ("enumerate the directory again") and
 *    they are lost, as on Windows. A request that waits completes with the first change; both names of
 *    a rename are one.
 *  - A pending request completes through the OVERLAPPED (event, completion port) or as an APC
 *    to the thread that issued it (completion routine). CancelIo ends it with STATUS_CANCELLED,
 *    closing the last handle with STATUS_NOTIFY_CLEANUP (success, 0 bytes): see end_status.
 *  - bWatchSubtree watches every subdirectory, also ones created or moved in later. Those the kernel gives no watch for
 *    are looked at from time to time by a thread of their own: a change there completes with 0 bytes (scanner).
 *  - Renames inside one directory pair IN_MOVED_FROM/IN_MOVED_TO into RENAMED_OLD/RENAMED_NEW; a move
 *    to another directory is a REMOVED and an ADDED, of which only those in the tree are seen. The two
 *    events are neither queued atomically nor always adjacent (inotify(7)): see rename_barrier.
 *  - The watcher thread is native (no TEB): it only signals objects (tt_event_set), ports and APC queues.
 */
#include "titania.h"
#include "nt_io.h"
#include "iocp_post.h"
#include "nls.h"
#include "util/completing.h"
#include "util/handle_rights.h"
#include "util/io_closed.h"
#include "util/apc_hold.h"
#include "util/code_ptr.h"
#include "util/fnv1a.h"
#include "util/readlink_str.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/open_eintr.h"
#include "util/retire_drain.h"
#include "util/retire_obj.h"
#include "util/try_shared.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include <optional>
#include "frame_trace.h"
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <linux/futex.h>
#include <linux/magic.h>
#include <unistd.h>
#include <algorithm>
#include <deque>
#include <map>
#include <memory>
#include <new>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

typedef struct { ULONG_PTR Internal, InternalHigh; union { struct { DWORD Offset, OffsetHigh; }; void *Pointer; }; HANDLE hEvent; } OVERLAPPED_;
typedef void (WINAPI *dw_cb)(DWORD err, DWORD bytes, OVERLAPPED_ *ov);

enum : DWORD {
    NF_FILE_NAME = 1, NF_DIR_NAME = 2, NF_ATTRIBUTES = 4, NF_SIZE = 8, NF_LAST_WRITE = 0x10,
    NF_LAST_ACCESS = 0x20, NF_CREATION = 0x40, NF_SECURITY = 0x100,
    ACT_ADDED = 1, ACT_REMOVED = 2, ACT_MODIFIED = 3, ACT_RENAMED_OLD = 4, ACT_RENAMED_NEW = 5,
};
static const NTSTATUS ST_CANCELLED = (NTSTATUS)0xC0000120, ST_NOTIFY_CLEANUP = 0x0000010B, ST_PENDING_ = 0x103, ST_NOTIFY_ENUM_DIR_ = 0x0000010C,
                      ST_DELETE_PENDING = (NTSTATUS)0xC0000056;
static const size_t MAX_GONE = 512;            /* watches kept for directories that left the tree */
static const size_t LATER = 8192;              /* bytes of events that may wait until many new directories are listed */
static const size_t LIST_AT_ONCE = 64;         /* new directories listed before others may have the drain lock (add_missed) */
static const size_t NAMES_AT_ONCE = 1000;      /* the same: no further directory after so many names */
static const size_t EVENTS_AT_ONCE = 4096;     /* events handled before others may have the locks (handle_events) */
struct alignas(8) tt_wait_q_hook { void *tag; void *outer; void (*cancel)(void *); void *ctx; };
extern void tt_wait_q_push(tt_wait_q_hook *h, void (*cancel)(void *), void *ctx);   /* iocp.cpp */
extern void tt_wait_q_pop(tt_wait_q_hook *h);
extern void tt_sio_on_unlink(tt_sio_on *s);

/* Heap-allocated refcounted sync wait state (SIB-H16W-2): watcher never writes into a redirected thread's stack. */
struct dw_sync {
    uint32_t done = 0;
    uint32_t state = 1u;   /* bit 0 (1): watcher done (or not yet queued); bit 1 (2): caller gone; bit 2 (4): abandoned */
    DWORD bytes = 0;
    NTSTATUS status = 0;
    dw_sync *next_free = nullptr;
};
static dw_sync *g_dw_sync_retire = nullptr;
static void dw_sync_reap();
TT_RETIRE_DRAIN_HOOK(g_dw_sync_drain_hook, dw_sync_reap)
static void dw_sync_repush(void *p)
{
    auto *list = static_cast<dw_sync *>(p);
    if (!list) return;
    dw_sync *tail = list;
    while (tail->next_free) tail = tail->next_free;
    dw_sync *head = __atomic_load_n(&g_dw_sync_retire, __ATOMIC_RELAXED);
    do { tail->next_free = head; }
    while (!__atomic_compare_exchange_n(&g_dw_sync_retire, &head, list, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_dw_sync_drain_hook);
}
static void dw_sync_reap()
{
    if (__builtin_expect(!__atomic_load_n(&g_dw_sync_retire, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_dw_sync_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, dw_sync_repush, /*at_end=*/true);
    dw_sync *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_dw_sync_retire, (dw_sync *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        dw_sync *cur = list;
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
static void dw_sync_drop(dw_sync *sw, uint32_t bit)
{
    if (!sw) return;
    uint32_t prev = __atomic_fetch_or(&sw->state, bit, __ATOMIC_ACQ_REL);
    if ((prev & bit) == 0 && ((prev | bit) & 3u) == 3u) delete sw;
}
static void dw_sync_abandon_async(dw_sync *sw)
{
    if (!sw) return;
    uint32_t prev = __atomic_fetch_or(&sw->state, 2u | 4u, __ATOMIC_ACQ_REL);
    if ((prev & 2u) == 0 && (prev & 1u) != 0) {
        dw_sync *head = __atomic_load_n(&g_dw_sync_retire, __ATOMIC_RELAXED);
        do { sw->next_free = head; }
        while (!__atomic_compare_exchange_n(&g_dw_sync_retire, &head, sw, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_dw_sync_drain_hook);
    }
}
static void dw_sync_at_end(void *p) { dw_sync_abandon_async((dw_sync *)p); }
struct dw_sync_cancel_ctx { dw_sync *sw; std::optional<tt_sio_on> *sio_on; };
static void dw_sync_wait_cancel(void *cp)
{
    auto *c = (dw_sync_cancel_ctx *)cp;
    if (c->sio_on && c->sio_on->has_value()) tt_sio_on_unlink(&(**c->sio_on));
    if (c->sw) __atomic_fetch_or(&c->sw->state, 4u, __ATOMIC_RELEASE);
}
struct dw_req {
    void *buf = nullptr;
    DWORD len = 0;
    bool zero_buf = false;
    OVERLAPPED_ *ov = nullptr;
    dw_cb cb = nullptr;
    tt_object *thread = nullptr;   /* completion routine / NT APC target (reference) */
    uint64_t issuer = 0;           /* tt_issuer(): CancelIo cancels only the calling thread's requests */
    dw_sync *sync = nullptr;
    /* NtNotifyChangeDirectoryFile direct async completion (zero temporary OVERLAPPED) */
    void *nt_iosb = nullptr;
    tt_object *nt_event = nullptr;
    void *nt_apc = nullptr;
    void *nt_apc_ctx = nullptr;
    uint32_t nt_gen = 0;
};

/* In turn: who waits for the lock holds the gate. Bug: the watcher took the lock again for its next round before a program's
 * thread that waited for it was awake. */
struct dw_drain {
    pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER, turn = PTHREAD_MUTEX_INITIALIZER;
    void lock()
    {
        pthread_mutex_lock(&gate);
        pthread_mutex_lock(&turn);
        pthread_mutex_unlock(&gate);
    }
    void unlock() { pthread_mutex_unlock(&turn); }
};
struct tt_dirwatch;
/* An inotify instance and who watches what with it (dw_lock). The kernel has one descriptor and one mask for a directory: the masks
 * are joined, each watch gets the events of its own. */
struct dw_ino {
    struct sub { tt_dirwatch *w; uint32_t mask; };
    uint64_t id = 0;
    int fd = -1;
    bool polled = false;
    std::vector<tt_dirwatch *> users;
    std::unordered_map<int, std::vector<sub>> subs;   /* by watch descriptor */
};
/* So many have one for themselves: what floods the kernel's queue of an instance (fs.inotify.max_queued_events) is "enumerate again"
 * for all its users */
static const size_t OWN_INSTANCES = 4;
typedef std::pair<int, std::string> dw_name;   /* watch descriptor of a directory, a name in it */
struct tt_dirwatch {
    uint64_t id = 0;               /* 0: not in live yet */
    dw_ino *ino = nullptr;
    bool blind = false;            /* below root are directories without a watch: the scanner looks at them */
    bool known = false;            /* blind: state is what they were like. Not at the first look, which says "enumerate again": what changed since the call is not known */
    uint64_t state = 0;
    /* one thread at a time reads and handles the events (lock order: drain -> dw_lock); outlives the watch for the others */
    std::shared_ptr<dw_drain> drain;
    std::string root;
    std::string at;                /* the same directory for the kernel, also when one above it gets another name */
    int at_fd = -1;                /* what at goes through; only with subtree */
    ~tt_dirwatch() { if (at_fd >= 0) close(at_fd); }
    dev_t root_dev = 0; ino_t root_ino = 0;   /* the watched directory's identity (tt_dirwatch_root_removed) */
    bool subtree = false;
    DWORD filter = 0;
    std::unordered_map<int, std::string> wds;   /* watch descriptor -> path relative to root ("" = root) */
    std::unordered_map<int, std::string> gone;   /* watches of directories that left the tree and may come back: "descriptor of the
                                                  * one that left" + "/path below it", nothing is reported for them */
    std::unordered_set<int> touched;   /* of gone: something changed in it while it was outside */
    /* What was in a new directory before its watch is news, too (add_missed). Work put off waits for an event that changes
     * the path, never for a path: bug: a directory renamed meanwhile was not found, or taken for one known all along. */
    std::map<dw_name, bool> unwatched;   /* directories that still need a watch; true: what is in it is news */
    std::vector<dw_name> to_watch;       /* of unwatched (or no longer), oldest first: not tried under their present path */
    std::unordered_map<int, std::unordered_set<std::string>> fresh;   /* of wds: new, not listed yet; the names reported so far */
    std::set<int> to_list;               /* of fresh, oldest first: not tried under their present path */
    bool behind = false;                 /* they were many: the watcher still lists them */
    size_t found = 0;                    /* so much of held, at its start, comes from there */
    std::unordered_set<int> unlisted;   /* of wds: subdirectories may still be unwatched, a scan that passes goes in */
    std::vector<char> held;        /* events read but not handled: from an IN_MOVED_FROM on that may still get its IN_MOVED_TO */
    uint64_t held_pos = 0;         /* where held starts in the stream of all events read */
    uint64_t settled = 0;          /* renames whose IN_MOVED_FROM lies before this position have ended */
    std::deque<std::pair<DWORD, std::u16string>> queue;
    size_t queued_bytes = 0;
    size_t cap = 0;                /* bytes of records kept between requests: the first request's buffer size */
    std::vector<std::string> replacing;   /* names (relative to root) that renames of this process are about to replace */
    std::vector<std::string> quiet_attrib; /* names whose internal DOSATTRIB creation-time write should not emit NF_ATTRIBUTES */
    bool overflow = false;
    bool deleted = false;           /* the watched directory itself was removed: requests fail STATUS_DELETE_PENDING */
    bool zero_buf = false;          /* latched when watch is created with a 0-length buffer */
    /* outstanding ReadDirectoryChangesW / NtNotifyChangeDirectoryFile requests (FIFO) */
    std::deque<dw_req> reqs;
    tt_object *owner = nullptr;    /* the directory (no reference: destroy unregisters first) */
    uint32_t nt_gen = 0;           /* generation token stored in owner->nt_busy for async NT notify */
    /* FindFirstChangeNotification */
    tt_object *event = nullptr;
    bool signaled = false, again = false;
};

static pthread_mutex_t dw_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t dw_cond = PTHREAD_COND_INITIALIZER;
static tt_completing dw_completing;   /* requests of any directory (dw_lock) */
static __thread bool on_dw_watcher = false;
static std::map<uint64_t, tt_dirwatch *> live;
static uint32_t live_count = 0;
static std::map<tt_object *, tt_dirwatch *> notify_handles;   /* FindFirstChangeNotification event objects */
static uint32_t notify_count = 0;
static uint64_t next_id = 1;
static int ep = -1, wake_fd = -1;   /* wake_fd: there is something in pending (epoll data 0) */
static bool wake_pending = false;   /* dw_lock: wake_fd already signaled and not yet drained */
static void wake_signal()           /* dw_lock held */
{
    if (wake_fd < 0 || wake_pending) return;
    uint64_t one = 1;
    ssize_t r;
    do { r = write(wake_fd, &one, sizeof one); } while (r < 0 && errno == EINTR);
    if (r == (ssize_t)sizeof one || (r < 0 && errno == EAGAIN)) wake_pending = true;
}
static void wake_drain()            /* dw_lock held */
{
    if (wake_fd < 0) return;
    uint64_t v;
    ssize_t r;
    do { r = read(wake_fd, &v, sizeof v); } while (r < 0 && errno == EINTR);
    (void)r;
    wake_pending = false;
}
static std::map<uint64_t, dw_ino *> inos;   /* by id, out of next_id like the watches' */
static std::set<uint64_t> pending;          /* watches with events that another thread has read, or left to the watcher */
static void scanner_start_locked();
static pthread_mutex_t start_lock = PTHREAD_MUTEX_INITIALIZER;
static bool started;   /* atomic: the watcher runs */

struct dw_dir { std::string rel; int depth; int wd; };   /* a watched directory to scan */

static DWORD rec_size(const std::u16string &n) { return (DWORD)((12 + n.size() * 2 + 3) & ~(size_t)3); }

static std::string join(const std::string &dir, const std::string &name) { return dir.empty() ? name : dir + "/" + name; }
static void want_watch(tt_dirwatch *w, const dw_name &d, bool news)
{
    w->unwatched[d] = news;
    w->to_watch.push_back(d);
}
static void path_changed(tt_dirwatch *w, int wd)   /* try again what waited for it */
{
    if (w->fresh.count(wd)) w->to_list.insert(wd);
    for (auto u = w->unwatched.lower_bound({ wd, "" }); u != w->unwatched.end() && u->first.first == wd; ++u) w->to_watch.push_back(u->first);
}
static void forget(tt_dirwatch *w, int wd)   /* no longer in wds */
{
    w->unlisted.erase(wd);
    w->fresh.erase(wd);
    w->to_list.erase(wd);
    w->unwatched.erase(w->unwatched.lower_bound({ wd, "" }), w->unwatched.lower_bound({ wd + 1, "" }));
}
/* wd is the directory rel now (dw_lock held); new, or known elsewhere: what is below it must be looked for */
static void set_path(tt_dirwatch *w, int wd, const std::string &rel)
{
    w->gone.erase(wd);
    if (std::exchange(w->wds[wd], rel) == rel) return;
    w->unlisted.insert(wd);
    path_changed(w, wd);
}
/* The directories that events not handled yet move, delete or replace. Whoever finds another directory under such a path finds
 * the event here, too: the kernel queues it before it unlocks the parent directory. */
static std::unordered_set<std::string> moving(const tt_dirwatch *w)
{
    std::unordered_set<std::string> paths;
    for (size_t o = w->found; o < w->held.size();) {   /* (what add_missed found moves nothing) */
        auto *e = (const inotify_event *)(w->held.data() + o);
        o += sizeof *e + e->len;
        if (!e->len || !(e->mask & IN_ISDIR) || !(e->mask & (IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO))) continue;
        if (auto d = w->wds.find(e->wd); d != w->wds.end()) paths.insert(join(d->second, e->name));
    }
    return paths;
}
static bool moves(const std::unordered_set<std::string> &paths, std::string rel)   /* rel, or a directory that it is in */
{
    while (!paths.empty() && !rel.empty()) {
        if (paths.count(rel)) return true;
        const size_t slash = rel.rfind('/');
        rel.resize(slash == std::string::npos ? 0 : slash);
    }
    return false;
}
static void read_instance_locked(dw_ino *n, const tt_dirwatch *reader, char *buf, size_t bufsz)
{
    bool others = false;
    auto give = [&](tt_dirwatch *w, const inotify_event *e) {
        w->held.insert(w->held.end(), (const char *)e, (const char *)(e + 1) + e->len);
        if (w != reader && w->id) others |= pending.insert(w->id).second;
    };
    for (;;) {
        ssize_t r = read(n->fd, buf, bufsz);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        for (ssize_t o = 0; o < r;) {
            auto *e = (const inotify_event *)(buf + o);
            o += (ssize_t)(sizeof *e + e->len);
            if (e->wd < 0) { for (tt_dirwatch *w : n->users) give(w, e); continue; }   /* IN_Q_OVERFLOW */
            auto s = n->subs.find(e->wd);
            if (s == n->subs.end()) continue;
            for (const dw_ino::sub &x : s->second) if (e->mask & (x.mask | IN_IGNORED | IN_UNMOUNT)) give(x.w, e);
            if (e->mask & IN_IGNORED) n->subs.erase(s);
        }
    }
    if (others && reader) wake_signal();   /* (no reader: the watcher, who takes pending next) */
}
static void read_events_locked(tt_dirwatch *w, char *buf, size_t bufsz) { read_instance_locked(w->ino, w, buf, bufsz); }
static void blind_locked(tt_dirwatch *w)
{
    if (w->blind) return;
    w->blind = true;
    static bool said;   /* dw_lock */
    if (!std::exchange(said, true)) tt_log("folder watch: more folders below %s than inotify can watch (fs.inotify.max_user_watches): "
           "the rest is looked at from time to time\n", w->root.c_str());
    if (w->id) scanner_start_locked();
}
static uint32_t watch_mask(DWORD filter);
/* a watch for w (dw_lock held): the descriptor, -1: none. handling: inside handle_events, which walks through held: nothing is read */
static int watch_add_locked(tt_dirwatch *w, const char *path, bool handling = false)
{
    if (w->ino->users.size() > 1 && !handling) {   /* what the others' watch of the directory has seen so far is no news for w */
        alignas(inotify_event) char buf[2048];
        read_events_locked(w, buf, sizeof buf);
    }
    const uint32_t mask = watch_mask(w->filter);
    /* test hook (TITANIA_TEST_HOOKS=1, TT_TEST_INOTIFY_WATCHES=n): the kernel gives n */
    static int left = [] { const char *h = getenv("TITANIA_TEST_HOOKS"), *n = getenv("TT_TEST_INOTIFY_WATCHES"); return h && h[0] == '1' && n ? atoi(n) : INT_MAX; }();
    const int wd = left > 0 ? inotify_add_watch(w->ino->fd, path, mask | IN_MASK_ADD) : (errno = ENOSPC, -1);
    if (left != INT_MAX) left--;
    if (wd < 0) { if (errno == ENOSPC || errno == ENOMEM) blind_locked(w); return wd; }
    auto &s = w->ino->subs[wd];
    if (std::none_of(s.begin(), s.end(), [w](const dw_ino::sub &x) { return x.w == w; })) s.push_back({ w, mask });
    return wd;
}
static void watch_drop_locked(tt_dirwatch *w, int wd)
{
    auto s = w->ino->subs.find(wd);
    if (s == w->ino->subs.end()) return;
    std::erase_if(s->second, [w](const dw_ino::sub &x) { return x.w == w; });
    if (!s->second.empty()) return;
    w->ino->subs.erase(s);
    inotify_rm_watch(w->ino->fd, wd);
}
static bool instance_join_locked(tt_dirwatch *w)
{
    dw_ino *n = nullptr;
    if (inos.size() < OWN_INSTANCES || wake_fd < 0) {
        const int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        if (fd >= 0) {
            n = new (std::nothrow) dw_ino;
            if (!n) close(fd);
            else {
                n->fd = fd; n->id = next_id++;
                inos[n->id] = n;
            }
        }
    }
    if (!n && wake_fd >= 0)
        for (const auto &kv : inos) if (!n || kv.second->users.size() < n->users.size()) n = kv.second;
    if (!n) return false;
    n->users.push_back(w);
    w->ino = n;
    return true;
}
/* The descriptor that the caller closes after dw_lock, or -1: the kernel takes up to milliseconds to end an instance (bug: all calls for
 * other folders waited) */
[[nodiscard]] static int instance_leave_locked(tt_dirwatch *w)
{
    dw_ino *n = w->ino;
    w->ino = nullptr;
    std::erase(n->users, w);
    if (!n->users.empty()) {
        for (auto s = n->subs.begin(); s != n->subs.end();) {
            std::erase_if(s->second, [w](const dw_ino::sub &x) { return x.w == w; });
            if (!s->second.empty()) { ++s; continue; }
            inotify_rm_watch(n->fd, s->first);
            s = n->subs.erase(s);
        }
        return -1;
    }
    inos.erase(n->id);
    if (n->polled) epoll_ctl(ep, EPOLL_CTL_DEL, n->fd, nullptr);
    const int fd = n->fd;
    delete n;
    return fd;
}
static bool under(const std::string &p, const std::string &dir)   /* dir itself or below it */
{
    return !p.compare(0, dir.size(), dir) && (p.size() == dir.size() || p[dir.size()] == '/');
}
static void drop_gone(tt_dirwatch *w, const std::string &dir)   /* by value of gone; "": all */
{
    for (auto k = w->gone.begin(); k != w->gone.end();) {
        if (!dir.empty() && !under(k->second, dir)) { ++k; continue; }
        watch_drop_locked(w, k->first);
        k = w->gone.erase(k);
    }
}
/* IN_MODIFY only for a filter that handle_events reports it to (bug: a watch for names was woken for each write in the folder).
 * shortcut: IN_ATTRIB always, attributes change seldom; leave it out as well when a program shows up that a watch costs time */
static uint32_t watch_mask(DWORD filter)
{
    return IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO | IN_ATTRIB | IN_DELETE_SELF | IN_ONLYDIR |
           IN_EXCL_UNLINK | IN_DONT_FOLLOW | (filter & (NF_SIZE | NF_LAST_WRITE) ? IN_MODIFY : 0u) | (filter & NF_LAST_ACCESS ? IN_ACCESS : 0u);
}
/* An IN_MOVED_TO into the tree: one of the directories that left? Its watches never stopped, so what happened in it since
 * its return is among the events that follow. */
static void come_back(tt_dirwatch *w, const std::string &rel)
{
    if (w->gone.empty()) return;
    int wd = watch_add_locked(w, (w->at + "/" + rel).c_str(), true);
    if (wd < 0) return;   /* already elsewhere again: a later event says where */
    auto g = w->gone.find(wd);
    if (g == w->gone.end()) { if (w->wds.emplace(wd, rel).second) w->unlisted.insert(wd); return; }
    const std::string was = g->second;
    for (auto k = w->gone.begin(); k != w->gone.end();) {
        if (!under(k->second, was)) { ++k; continue; }
        w->wds[k->first] = rel + k->second.substr(was.size());
        w->unlisted.insert(k->first);
        k = w->gone.erase(k);
    }
}

template <typename C>
static inline bool dw_rb_insert_probe(const C &, size_t extra_bytes = 0) noexcept
{
    size_t need = 0;
    return !__builtin_add_overflow(sizeof(typename C::value_type), (size_t)64u, &need) &&
           !__builtin_add_overflow(need, extra_bytes, &need) &&
           tt::try_alloc_probe(need);
}

static int add_watches(tt_dirwatch *w, const std::string &rel, int depth)   /* its descriptor, -1: none (errno) */
{
    (void)depth;
    std::string root_path = rel.empty() ? w->at : w->at + "/" + rel;
    int root_wd;
    {
        tt::SysvScopedLock l(dw_lock);
        root_wd = watch_add_locked(w, root_path.c_str());
    }
    if (root_wd < 0) return -1;
    if (w->wds.find(root_wd) == w->wds.end() && !tt::try_hash_insert_probe(w->wds, rel.size() + 1u)) return -1;
    w->wds[root_wd] = rel;
    if (!w->subtree) return root_wd;
    std::vector<std::pair<std::string, int>> stack;
    if (!tt::try_vec_grow(stack, stack.size() + 1u) || !tt::try_alloc_probe(rel.size() + 1u)) { w->blind = true; return root_wd; }
    stack.push_back({ rel, root_wd });
    while (!stack.empty()) {
        auto [cur_rel, cur_wd] = std::move(stack.back());
        stack.pop_back();
        std::string path = cur_rel.empty() ? w->at : w->at + "/" + cur_rel;
        DIR *d = opendir(path.c_str());
        if (!d) {
            if (w->unlisted.count(cur_wd) || tt::try_hash_insert_probe(w->unlisted)) w->unlisted.insert(cur_wd);
            continue;
        }
        std::vector<std::string> children;
        while (dirent *e = readdir(d)) {
            if (e->d_name[0] == '.' && (!e->d_name[1] || (e->d_name[1] == '.' && !e->d_name[2]))) continue;
            bool dir = e->d_type == DT_DIR;
            if (e->d_type == DT_UNKNOWN) { struct stat st; dir = !fstatat(dirfd(d), e->d_name, &st, AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode); }
            if (dir) {
                if (!tt::try_vec_grow(children, children.size() + 1u) || !tt::try_alloc_probe(strlen(e->d_name) + 1u)) { w->blind = true; break; }
                children.push_back(e->d_name);
            }
        }
        closedir(d);
        for (const std::string &name : children) {
            std::string crel = join(cur_rel, name);
            std::string cpath = w->at + "/" + crel;
            int wd;
            {
                tt::SysvScopedLock l(dw_lock);
                wd = watch_add_locked(w, cpath.c_str());
            }
            if (wd < 0) {
                if (errno == ENOSPC || errno == ENOMEM) return root_wd;
                if (errno == EACCES && dw_rb_insert_probe(w->unwatched, name.size() + 1u)) {
                    dw_name key{ cur_wd, name };
                    auto [uit, ins] = w->unwatched.emplace(std::move(key), false);
                    if (!ins) uit->second = false;
                }
                continue;
            }
            if (w->wds.find(wd) == w->wds.end() && !tt::try_hash_insert_probe(w->wds, crel.size() + 1u)) { w->blind = true; return root_wd; }
            w->wds[wd] = crel;
            if (!tt::try_vec_grow(stack, stack.size() + 1u)) { w->blind = true; return root_wd; }
            stack.push_back({ std::move(crel), wd });
        }
    }
    return root_wd;
}
/* Watches the directories in to_watch (drain lock held, dw_lock not); the known ones among them are to be scanned. */
static std::vector<dw_dir> watch_new_dirs_unlocked(uint64_t id, char *buf, size_t bufsz)
{
    struct found { dw_name name; std::string rel; int wd; };
    std::vector<found> got;
    std::vector<dw_dir> scan;
    std::vector<dw_name> names;
    pthread_mutex_lock(&dw_lock);
    if (auto it = live.find(id); it != live.end()) names.swap(it->second->to_watch);
    pthread_mutex_unlock(&dw_lock);
    for (const dw_name &name : names) {
        pthread_mutex_lock(&dw_lock);
        auto it = live.find(id);
        tt_dirwatch *w = it == live.end() ? nullptr : it->second;
        if (!w) { pthread_mutex_unlock(&dw_lock); break; }
        if (auto dir = w->wds.find(name.first); dir != w->wds.end() && w->unwatched.count(name)) {
            const size_t rel_len = dir->second.empty() ? name.second.size() : dir->second.size() + 1u + name.second.size();
            size_t probe_bytes = 0;
            if (tt::try_vec_grow(got, got.size() + 1u) &&
                !__builtin_add_overflow(name.second.size(), rel_len, &probe_bytes) &&
                !__builtin_add_overflow(probe_bytes, rel_len, &probe_bytes) &&
                !__builtin_add_overflow(probe_bytes, w->at.size(), &probe_bytes) &&
                !__builtin_add_overflow(probe_bytes, (size_t)64u, &probe_bytes) &&
                tt::try_alloc_probe(probe_bytes)) {
                const std::string rel = join(dir->second, name.second);
                const int wd = watch_add_locked(w, (w->at + "/" + rel).c_str());
                if (wd >= 0) got.push_back({ name, rel, wd });   /* (else an event will say where it is) */
            }
        }
        pthread_mutex_unlock(&dw_lock);
    }
    if (got.empty()) return scan;
    pthread_mutex_lock(&dw_lock);
    if (auto it = live.find(id); it != live.end()) {
        tt_dirwatch *w = it->second;
        read_events_locked(w, buf, bufsz);
        const auto paths = moving(w);
        for (const auto &g : got) {
            const bool known = w->wds.count(g.wd) || w->gone.count(g.wd);
            if (moves(paths, g.rel)) {   /* maybe another one: again when that event is handled */
                if (!known) watch_drop_locked(w, g.wd);
                continue;
            }
            auto u = w->unwatched.find(g.name);
            if (u == w->unwatched.end()) continue;   /* (it was there twice) */
            const bool news = u->second;
            w->unwatched.erase(u);
            set_path(w, g.wd, g.rel);
            if (news) {
                w->unlisted.erase(g.wd);
                if (w->fresh.count(g.wd) || tt::try_hash_insert_probe(w->fresh)) w->fresh[g.wd];
                if (w->to_list.count(g.wd) || dw_rb_insert_probe(w->to_list)) w->to_list.insert(g.wd);
            } else if (!w->fresh.count(g.wd)) {
                if (tt::try_vec_grow(scan, scan.size() + 1u) && tt::try_alloc_probe(g.rel.size() + 1u))
                    scan.push_back({ g.rel, 1, g.wd });
            }
        }
    }
    pthread_mutex_unlock(&dw_lock);
    return scan;
}
/* scan subdirectories outside dw_lock; pair each inotify_add_watch + w->wds.emplace briefly under dw_lock
 * (re-verifying watch liveness via id) so watcher never stalls global dw_lock on recursive directory scans. */
static void add_subdirs_unlocked(uint64_t id, const std::string &root, std::vector<dw_dir> stack, char *buf, size_t bufsz)
{
    std::set<dw_name> arrived;   /* directories whose arrival is still to be handled: that will watch them */
    size_t walked = 0;           /* so far in held, which only grows here (drain lock) */
    while (!stack.empty()) {
        auto [rel, depth, dir_wd] = std::move(stack.back());
        stack.pop_back();
        (void)depth;
        std::string path = rel.empty() ? root : root + "/" + rel;
        std::vector<std::string> subdirs;
        bool whole = true;   /* false: a subdirectory was not where it was listed, or this one was renamed meanwhile */
        DIR *d = opendir(path.c_str());
        if (!d) continue;   /* renamed meanwhile: stays unlisted until the rename is handled */
        while (dirent *e = readdir(d)) {
            if (e->d_name[0] == '.' && (!e->d_name[1] || (e->d_name[1] == '.' && !e->d_name[2]))) continue;
            bool dir = e->d_type == DT_DIR;
            if (e->d_type == DT_UNKNOWN) {
                struct stat st;
                dir = !fstatat(dirfd(d), e->d_name, &st, AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode);
            }
            if (dir) subdirs.push_back(e->d_name);
        }
        closedir(d);
        pthread_mutex_lock(&dw_lock);
        if (auto it = live.find(id); it != live.end()) {
            tt_dirwatch *w = it->second;
            read_events_locked(w, buf, bufsz);
            while (walked < w->held.size()) {
                auto *e = (const inotify_event *)(w->held.data() + walked);
                walked += sizeof *e + e->len;
                if (e->len && (e->mask & IN_ISDIR) && (e->mask & (IN_CREATE | IN_MOVED_TO))) {
                    size_t nlen = strnlen(e->name, e->len);
                    if (dw_rb_insert_probe(arrived, nlen + 1u)) arrived.insert({ e->wd, std::string(e->name, nlen) });
                }
            }
            std::erase_if(subdirs, [&](const std::string &n) { return arrived.count({ dir_wd, n }) || w->unwatched.count({ dir_wd, n }); });
        }
        pthread_mutex_unlock(&dw_lock);
        for (const std::string &name : subdirs) {
            const std::string crel = join(rel, name);
            std::string cpath = root + "/" + crel;
            pthread_mutex_lock(&dw_lock);
            auto it = live.find(id);
            if (it == live.end() || !it->second->subtree) {
                pthread_mutex_unlock(&dw_lock);
                return;
            }
            tt_dirwatch *w = it->second;
            int wd = watch_add_locked(w, cpath.c_str());
            /* a known descriptor under another path: the directory was moved here before its parent was watched */
            if (wd >= 0) set_path(w, wd, crel);
            else {
                whole = false;
                int err = errno;
                if (err == ENOSPC || err == ENOMEM) { pthread_mutex_unlock(&dw_lock); return; }
                if (err == EACCES && dw_rb_insert_probe(w->unwatched, name.size() + 1u)) {
                    dw_name key{ dir_wd, name };
                    auto [uit, ins] = w->unwatched.emplace(std::move(key), false);
                    if (!ins) uit->second = false;
                }
            }
            bool enter = wd >= 0 && w->unlisted.count(wd) && !w->fresh.count(wd);
            pthread_mutex_unlock(&dw_lock);
            if (enter) stack.push_back({ crel, depth + 1, wd });
        }
        pthread_mutex_lock(&dw_lock);
        if (auto it = live.find(id); whole && it != live.end()) it->second->unlisted.erase(dir_wd);
        pthread_mutex_unlock(&dw_lock);
    }
}

struct dw_completion {
    bool has = false;
    bool owner_ref = false;
    bool signal_owner = false;
    bool sync_success = false;
    tt_object *owner = nullptr;
    OVERLAPPED_ *ov = nullptr;
    dw_cb cb = nullptr;
    tt_object *thread = nullptr;
    NTSTATUS status = 0;
    DWORD bytes = 0;
    void *buf = nullptr;
    std::vector<uint8_t> data;
    dw_sync *sync = nullptr;
    void *nt_iosb = nullptr;
    tt_object *nt_event = nullptr;
    void *nt_apc = nullptr;
    void *nt_apc_ctx = nullptr;
    uint32_t nt_gen = 0;
};
static dw_completion finish_req_locked(tt_object *owner, dw_req &r, NTSTATUS status, DWORD bytes,
                                       bool owner_pinned, bool signal_owner, bool sync_success = false,
                                       std::vector<uint8_t> data = {});

/* the queued records into pending request buffer(s) (dw_lock held) */
static void deliver_locked(tt_dirwatch *w, std::vector<dw_completion> *comps, bool take_owner_ref)
{
    while (!w->reqs.empty() && (!w->queue.empty() || w->overflow || w->deleted)) {
        dw_req &r = w->reqs.front();
        if (r.sync && (__atomic_load_n(&r.sync->state, __ATOMIC_ACQUIRE) & 4u)) {
            dw_sync *dead = r.sync;
            r.sync = nullptr;
            w->reqs.pop_front();
            dw_sync_drop(dead, 1u);
            continue;
        }
        if (!tt::try_vec_grow(*comps, comps->size() + 1u)) break;
        /* If completing an overlapped or event-less NT request on the watcher thread, pin owner before
         * dropping dw_lock. If owner's refcount already reached 0, tt_dirwatch_destroy is about to cancel. */
        bool want_sig = (((r.nt_iosb && !r.nt_event) || (r.nt_gen && !r.nt_iosb)) && w->owner != nullptr);
        bool want_port = (r.nt_iosb && !r.nt_apc && r.nt_apc_ctx && w->owner != nullptr);
        bool pinned = false;
        if (take_owner_ref && !r.sync && w->owner && ((!(r.cb && r.thread) && r.ov) || want_sig || want_port)) {
            if (!tt_object_try_ref(w->owner)) return;
            pinned = true;
        }
        if (w->deleted) {   /* Windows: the pending notify completes STATUS_DELETE_PENDING, no records */
            w->queue.clear(); w->queued_bytes = 0; w->overflow = false;
            dw_req done_req = r;
            w->reqs.pop_front();
            dw_completion c = finish_req_locked(w->owner, done_req, ST_DELETE_PENDING, 0, pinned, want_sig, false);
            if (c.has) comps->push_back(std::move(c));
            continue;
        }
        DWORD used = 0;
        std::vector<uint8_t> staged;
        bool enum_dir = w->overflow || w->zero_buf || r.zero_buf;
        if (!enum_dir) {
            if (!r.buf || !r.len) {
                enum_dir = true;
                w->queue.clear();
                w->queued_bytes = 0;
            } else {
                const std::u16string &last = w->queue.back().second;
                used = (DWORD)(w->queued_bytes - rec_size(last) + 12 + last.size() * 2);
                if (used > r.len || !tt::try_vec_grow(staged, used)) {   /* Windows 10.0.26100: everything that is kept or nothing */
                    used = 0;
                    enum_dir = true;
                    w->queue.clear();
                    w->queued_bytes = 0;
                } else {
                    staged.assign(used, 0);
                    BYTE *b = staged.data();
                    DWORD *prev_next = nullptr;
                    DWORD cur = 0;
                    for (const auto &[act, name] : w->queue) {
                        DWORD off = (cur + 3u) & ~3u;
                        DWORD raw_sz = (DWORD)(12 + name.size() * 2);
                        DWORD *rec = (DWORD *)(b + off);
                        if (prev_next) *prev_next = (DWORD)((BYTE *)rec - (BYTE *)prev_next);
                        rec[0] = 0; rec[1] = act; rec[2] = (DWORD)(name.size() * 2);
                        memcpy(rec + 3, name.data(), name.size() * 2);
                        prev_next = rec;
                        cur = off + raw_sz;
                    }
                    w->queue.clear();
                    w->queued_bytes = 0;
                }
            }
        } else {
            w->queue.clear();
            w->queued_bytes = 0;
        }
        w->overflow = false;
        dw_req done_req = r;
        w->reqs.pop_front();
        dw_completion c = finish_req_locked(w->owner, done_req, enum_dir ? ST_NOTIFY_ENUM_DIR_ : 0, used, pinned, want_sig, !take_owner_ref, std::move(staged));
        if (c.has) comps->push_back(std::move(c));
    }
}

struct apc_args { dw_cb cb; DWORD err, bytes; OVERLAPPED_ *ov; };
static WINAPI void apc_tramp(ULONG_PTR p)
{
    apc_args a = *(apc_args *)p;
    free((void *)p);
    if (a.cb && tt_code_callable((const void *)a.cb)) a.cb(a.err, a.bytes, a.ov);
}

struct nt_io_apc_args { void (WINAPI *apc)(void *, void *, ULONG); void *ctx; void *iosb; };
static WINAPI void nt_io_apc_tramp(ULONG_PTR p)
{
    nt_io_apc_args a = *(nt_io_apc_args *)p;
    free((void *)p);
    if (a.apc && tt_code_callable((const void *)a.apc)) a.apc(a.ctx, a.iosb, 0);
}

/* detach one request under dw_lock; guest buffer copies & completions run outside dw_lock via complete_unlocked */
static dw_completion finish_req_locked(tt_object *owner, dw_req &r, NTSTATUS status, DWORD bytes,
                                       bool owner_pinned, bool signal_owner, bool sync_success,
                                       std::vector<uint8_t> data)
{
    dw_completion comp;
    if (r.sync) {
        comp.has = true;
        comp.owner = owner;
        comp.owner_ref = owner_pinned && owner != nullptr;
        comp.thread = r.thread;
        comp.status = status;
        comp.bytes = bytes;
        comp.buf = r.buf;
        comp.data = std::move(data);
        comp.sync = r.sync;
        r.sync = nullptr;
    } else if (r.nt_iosb) {
        comp.has = true;
        comp.owner = owner;
        comp.owner_ref = owner_pinned;
        comp.signal_owner = signal_owner;
        comp.sync_success = sync_success;
        comp.nt_iosb = r.nt_iosb;
        comp.nt_event = r.nt_event;
        comp.nt_apc = r.nt_apc;
        comp.nt_apc_ctx = r.nt_apc_ctx;
        comp.nt_gen = r.nt_gen;
        comp.thread = r.thread;
        comp.status = status;
        comp.bytes = bytes;
        comp.buf = r.buf;
        comp.data = std::move(data);
    } else if ((r.cb && r.thread) || r.ov) {
        comp.has = true;
        comp.owner = owner;
        comp.owner_ref = owner_pinned;
        comp.signal_owner = signal_owner;
        comp.nt_gen = r.nt_gen;
        comp.ov = r.ov;
        comp.cb = r.cb;
        comp.thread = r.thread;
        comp.status = status;
        comp.bytes = bytes;
        comp.buf = r.buf;
        comp.data = std::move(data);
    } else {
        if (r.thread) { comp.has = true; comp.thread = r.thread; }
        if (owner_pinned && owner) { comp.has = true; comp.owner = owner; comp.owner_ref = true; }
    }
    return comp;
}
static void complete_unlocked(dw_completion &c)
{
    if (!c.has) return;
    if (c.sync && (__atomic_load_n(&c.sync->state, __ATOMIC_ACQUIRE) & 4u)) {
        dw_sync_drop(c.sync, 1u);
        c.sync = nullptr;
        return;
    }
    if (!c.data.empty()) {
        if (!c.buf || !tt_poke_copy(c.buf, c.data.data(), c.data.size())) {
            c.status = ST_NOTIFY_ENUM_DIR_;
            c.bytes = 0;
        }
    }
    if (c.sync) {
        if (!(__atomic_load_n(&c.sync->state, __ATOMIC_ACQUIRE) & 4u)) {
            c.sync->bytes = c.bytes;
            c.sync->status = c.status;
            __atomic_store_n(&c.sync->done, 1, __ATOMIC_RELEASE);
            syscall(SYS_futex, &c.sync->done, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
        }
        dw_sync_drop(c.sync, 1u);
        c.sync = nullptr;
        return;
    }
    if (c.nt_iosb) {
        struct NT_IOSB_ { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; };
        tt_object *port = nullptr;
        ULONG_PTR port_key = 0;
        if (!c.nt_apc && c.nt_apc_ctx && c.owner && !(c.sync_success && (__atomic_load_n(&c.owner->port_flags, __ATOMIC_ACQUIRE) & 1)))
            tt_iocp_load_binding(c.owner, &port, &port_key);
        tt_thread *t = c.nt_apc && c.thread ? c.thread->u.thread.t : nullptr;
        struct tt_apc *a = tt_apc_hold(t, nt_io_apc_tramp, nt_io_apc_args{ (void (WINAPI *)(void *, void *, ULONG))c.nt_apc, c.nt_apc_ctx, c.nt_iosb });
        tt_iocp_announce(port);
        if (tt_mem_writable(c.nt_iosb, sizeof(NT_IOSB_))) {
            tt_ov_store(c.nt_iosb, (DWORD)c.status, c.bytes);
            tt_ov_wake_if_needed(c.nt_iosb);
        }
        if (c.nt_event) {
            tt_event_set(c.nt_event);
            tt_object_release(c.nt_event);
        } else if (c.signal_owner && c.owner) {
            tt_obj_lock(c.owner);
            if (__atomic_load_n(&c.owner->nt_busy, __ATOMIC_RELAXED) == c.nt_gen) {
                __atomic_store_n(&c.owner->nt_busy, 0u, __ATOMIC_RELEASE);
                tt_obj_wake_locked(c.owner);
            }
            tt_obj_unlock(c.owner);
        }
        if (port) tt_iocp_post_announced(port, port_key, c.nt_apc_ctx, (DWORD)c.status, c.bytes);
        tt_apc_let_go(t, a);
    } else if (c.cb && c.thread) {
        tt_thread *t = c.thread->u.thread.t;
        struct tt_apc *a = tt_apc_hold(t, apc_tramp, apc_args{ c.cb, (LONG)c.status < 0 ? tt_ntstatus_to_dos_error(c.status) : 0u, c.bytes, c.ov });
        if (c.ov && tt_mem_writable(c.ov, sizeof(OVERLAPPED_))) {
            tt_ov_store(c.ov, (DWORD)c.status, c.bytes);
            tt_ov_wake_if_needed(c.ov);
        }
        tt_apc_let_go(t, a);
    } else if (c.ov) {
        if (tt_mem_writable(c.ov, sizeof(OVERLAPPED_)))
            tt_overlapped_complete(c.owner, c.ov, (DWORD)c.status, c.bytes, false);
        if (c.nt_gen && c.signal_owner && c.owner) {
            tt_obj_lock(c.owner);
            if (__atomic_load_n(&c.owner->nt_busy, __ATOMIC_RELAXED) == c.nt_gen) {
                __atomic_store_n(&c.owner->nt_busy, 0u, __ATOMIC_RELEASE);
                tt_obj_wake_locked(c.owner);
            }
            tt_obj_unlock(c.owner);
        }
    }
}
static void complete_all_unlocked(dw_completion *comps, size_t n)
{
    if (!n) return;
    for (size_t i = 0; i < n; i++) complete_unlocked(comps[i]);
    pthread_mutex_lock(&dw_lock);
    dw_completing.end(&dw_cond);
    pthread_mutex_unlock(&dw_lock);
    /* release refs after clearing dw_completing so dropping c.owner cannot re-enter destroy while counted */
    for (size_t i = 0; i < n; i++) {
        if (comps[i].thread) tt_object_release(comps[i].thread);
        if (comps[i].owner_ref && comps[i].owner) tt_object_release(comps[i].owner);
    }
}
static void complete_all_unlocked(std::vector<dw_completion> &comps)
{
    complete_all_unlocked(comps.data(), comps.size());
}
static void wait_completing_unlocked()
{
    if (on_dw_watcher) return;
    static BOOLEAN (WINAPI *shutdown_in_progress)(void) =
        (BOOLEAN (WINAPI *)(void))tt_builtin_lookup("ntdll", "RtlDllShutdownInProgress");
    if (shutdown_in_progress && shutdown_in_progress()) return;
    pthread_mutex_lock(&dw_lock);
    dw_completing.wait(&dw_cond, &dw_lock);
    pthread_mutex_unlock(&dw_lock);
}

static void signal_locked(tt_dirwatch *w)
{
    if (w->signaled) { w->again = true; return; }
    w->signaled = true;
    tt_event_set(w->event);
}

static void push_locked(tt_dirwatch *w, std::vector<dw_completion> *comps, DWORD act, DWORD need, const std::string &rel, const char *name)
{
    if (!(w->filter & need)) return;
    if (w->event) { signal_locked(w); return; }
    std::string p;
    size_t nlen = strlen(name);
    size_t plen = rel.empty() ? nlen : rel.size() + 1u + nlen;
    if (!tt::try_str_reserve(p, plen)) {
        w->overflow = true; w->queue.clear(); w->queued_bytes = 0;
    } else {
        if (rel.empty()) p.assign(name, nlen);
        else { p.assign(rel); p.push_back('/'); p.append(name, nlen); }
        tt::U16 u(p.c_str());
        const char16_t *uc = (const char16_t *)u.c_str();
        size_t ulen = uc ? std::char_traits<char16_t>::length(uc) : 0u;
        std::u16string s;
        if (!uc || !tt::try_str_reserve(s, ulen)) {
            w->overflow = true; w->queue.clear(); w->queued_bytes = 0;
        } else {
            s.assign(uc, ulen);
            for (auto &c : s) if (c == u'/') c = u'\\';
            /* a file written in many small pieces: one MODIFIED is enough */
            if (act == ACT_MODIFIED && !w->queue.empty() && w->queue.back().first == ACT_MODIFIED && w->queue.back().second == s) return;
            const size_t cap = w->reqs.empty() ? w->cap : std::max(w->cap, (size_t)w->reqs.front().len);
            if (w->overflow) {}
            else if (w->queued_bytes + 12 + s.size() * 2 > cap || !tt::try_deque_push_ok(w->queue)) { w->overflow = true; w->queue.clear(); w->queued_bytes = 0; }
            else { w->queued_bytes += rec_size(s); w->queue.emplace_back(act, std::move(s)); }
        }
    }
    /* a request that waits gets each change by itself; both names of a rename are one (recorded on 10.0.26100) */
    if (act != ACT_RENAMED_OLD) deliver_locked(w, comps, true);
}

static void changes_lost_locked(tt_dirwatch *w, std::vector<dw_completion> *comps)   /* "enumerate the directory again" */
{
    if (w->event) signal_locked(w); else { w->overflow = true; w->queue.clear(); w->queued_bytes = 0; }
    deliver_locked(w, comps, true);
}

/* The kernel queues both events of a rename while it holds the parent directory's lock, which getdents takes too:
 * once this returns, the IN_MOVED_TO is in the queue, or the target is not watched. Called without our locks.
 * If the directory is gone (renamed itself), the caller reports REMOVED and ADDED. */
static void rename_barrier(const std::string &dir)
{
    int fd;
    do { fd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return;
    alignas(8) char ent[512];
    while (syscall(SYS_getdents64, fd, ent, sizeof ent) < 0 && errno == EINTR) {}
    close(fd);
}

/* Handles w->held up to an IN_MOVED_FROM that may still get its IN_MOVED_TO, or EVENTS_AT_ONCE, and keeps the rest, so the order stays;
 * *dirs: the directories of all such events, each needs a rename_barrier. True: the kernel's queue overflowed here; the
 * caller scans, says so, and comes back for the rest. */
static bool handle_events(tt_dirwatch *w, std::vector<dw_completion> *comps, std::unordered_map<int, std::string> *dirs)
{
    char *buf = w->held.data();
    const size_t n = w->held.size();
    size_t off = 0;
    bool lost = false;
    std::unordered_map<uint32_t, inotify_event *> moved_to;   /* by cookie: other threads' events may lie between a pair */
    for (size_t o = w->found; o < n;) {   /* (no moves before it) */
        auto *e = (inotify_event *)(buf + o);
        o += sizeof *e + e->len;
        if (e->mask & IN_MOVED_TO) moved_to[e->cookie] = e;
    }
    /* A name arrives in directory d: Windows reports d itself before and after, and first what the name replaced (recorded
     * on 10.0.26100); leave: reports the old name. shortcut: inotify does not say that a rename replaced a file, so that is
     * known for renames of this process only; another process would have to tell when an app needs it. */
    auto arrive = [&](const std::string &d, const char *name, DWORD act, DWORD bit, const char *case_of, auto leave) {
        if (!d.empty()) push_locked(w, comps, ACT_MODIFIED, NF_LAST_WRITE, "", d.c_str());
        const std::string p = d.empty() ? std::string(name) : d + "/" + name;
        if (case_of || std::find(w->replacing.begin(), w->replacing.end(), p) != w->replacing.end())
            push_locked(w, comps, ACT_REMOVED, NF_FILE_NAME, d, case_of ? case_of : name);
        leave();
        push_locked(w, comps, act, bit, d, name);
        if (!d.empty()) push_locked(w, comps, ACT_MODIFIED, NF_LAST_WRITE, "", d.c_str());
    };
    for (size_t left = EVENTS_AT_ONCE; off < n && left; left--) {
        deliver_locked(w, comps, true);   /* a request that waits gets the first change */
        const size_t start = off;
        auto *e = (inotify_event *)(buf + off);
        off += sizeof *e + e->len;
        auto it = w->wds.find(e->wd);
        if (e->mask & IN_IGNORED) { if (it != w->wds.end()) w->wds.erase(it); w->gone.erase(e->wd); forget(w, e->wd); continue; }
        if (e->mask & IN_Q_OVERFLOW) {
            if (w->subtree) {   /* directories may have come or moved unseen: scan the whole tree again
                                 * shortcut: one moved out unseen is still reported; drop what the scan did not reach when that matters */
                w->unwatched.clear(); w->to_watch.clear(); w->fresh.clear(); w->to_list.clear();
                for (const auto &kv : w->wds) w->unlisted.insert(kv.first);
            }
            lost = true;
            break;
        }
        if ((e->mask & IN_DELETE_SELF) && it != w->wds.end()) {
            if (w->event) signal_locked(w);
            else if (it->second.empty()) w->deleted = true;   /* the root, not a subdirectory */
            continue;
        }
        if (it == w->wds.end() || !e->len) {
            if (auto g = w->gone.find(e->wd); g != w->gone.end()) {
                w->touched.insert(e->wd);   /* (its return may be among the next events) */
                if (e->len && (e->mask & IN_ISDIR) && (e->mask & IN_MOVED_FROM)) {   /* that one may return alone */
                    const std::string was = g->second + "/" + e->name;
                    auto top = std::find_if(w->gone.begin(), w->gone.end(), [&](const auto &kv) { return kv.second == was; });
                    if (top == w->gone.end()) continue;
                    w->touched.insert(top->first);
                    const std::string now = std::to_string(top->first);
                    for (auto &kv : w->gone) if (under(kv.second, was)) kv.second = now + kv.second.substr(was.size());
                }
            }
            continue;
        }
        const std::string rel = it->second;
        bool dir = e->mask & IN_ISDIR;
        DWORD name_bit = dir ? NF_DIR_NAME : NF_FILE_NAME;
        if (auto f = w->fresh.find(e->wd); f != w->fresh.end() && e->mask && f->second.insert(e->name).second &&
                                           !(e->mask & (IN_CREATE | IN_MOVED_TO))) {   /* it is older than the watch */
            push_locked(w, comps, ACT_ADDED, name_bit, rel, e->name);
            if (dir) want_watch(w, { e->wd, e->name }, true);
        }
        if (e->mask & IN_CREATE) {
            push_locked(w, comps, ACT_ADDED, name_bit, rel, e->name);
            if (dir && w->subtree) want_watch(w, { e->wd, e->name }, true);
        } else if (e->mask & IN_DELETE) {
            push_locked(w, comps, ACT_REMOVED, name_bit, rel, e->name);
            if (dir) w->unwatched.erase({ e->wd, e->name });
        } else if (e->mask & IN_MOVED_FROM) {
            /* paired with its IN_MOVED_TO when the target is in the tree */
            auto to_it = moved_to.find(e->cookie);
            inotify_event *nx = to_it == moved_to.end() ? nullptr : to_it->second;
            if (!nx && w->held_pos + start >= w->settled) {
                for (size_t o = start; o < n;) {
                    auto *c = (inotify_event *)(buf + o);
                    o += sizeof *c + c->len;
                    if (!(c->mask & IN_MOVED_FROM) || moved_to.count(c->cookie) || dirs->count(c->wd)) continue;
                    if (auto d = w->wds.find(c->wd); d != w->wds.end()) (*dirs)[c->wd] = d->second.empty() ? w->at : w->at + "/" + d->second;
                }
                off = start;
                break;
            }
            const std::string from = join(rel, e->name);
            bool news = false;
            if (dir)
                if (auto u = w->unwatched.find({ e->wd, e->name }); u != w->unwatched.end()) { news = u->second; w->unwatched.erase(u); }
            if (nx && w->wds.count(nx->wd) && nx->len) {
                if (auto f = w->fresh.find(nx->wd); f != w->fresh.end()) f->second.insert(nx->name);
                const bool here = nx->wd == e->wd;
                /* a case change replaces the file itself */
                const bool recased = here && !dir && strcmp(e->name, nx->name) && tt_name_eq(e->name, strlen(e->name), nx->name, strlen(nx->name));
                arrive(w->wds[nx->wd], nx->name, here ? ACT_RENAMED_NEW : ACT_ADDED, name_bit, recased ? e->name : nullptr,
                       [&] { push_locked(w, comps, here ? ACT_RENAMED_OLD : ACT_REMOVED, name_bit, rel, e->name); });
                if (dir && w->subtree) {   /* the watches stay, under the new path */
                    const std::string to = join(w->wds[nx->wd], nx->name);
                    for (auto &kv : w->wds) {
                        if (!under(kv.second, from)) continue;
                        kv.second = to + kv.second.substr(from.size());
                        path_changed(w, kv.first);
                    }
                    want_watch(w, { nx->wd, nx->name }, news);   /* it has none if it was renamed right after its creation */
                }
                nx->mask = 0;   /* reported */
            } else {
                push_locked(w, comps, ACT_REMOVED, name_bit, rel, e->name);
                if (dir) {   /* no longer in the tree: its changes are not either */
                    std::string top;
                    for (const auto &kv : w->wds) if (kv.second == from) top = std::to_string(kv.first);
                    for (auto k = w->wds.begin(); k != w->wds.end();) {
                        if (!under(k->second, from)) { ++k; continue; }
                        w->gone[k->first] = top + k->second.substr(from.size());
                        forget(w, k->first);
                        k = w->wds.erase(k);
                    }
                    if (w->gone.size() > MAX_GONE) drop_gone(w, "");
                }
            }
        } else if (e->mask & IN_MOVED_TO) {
            arrive(rel, e->name, ACT_ADDED, name_bit, nullptr, [] {});
            if (dir && w->subtree) {
                want_watch(w, { e->wd, e->name }, false);
                come_back(w, join(rel, e->name));
            }
        } else if (e->mask & IN_MODIFY) push_locked(w, comps, ACT_MODIFIED, NF_SIZE | NF_LAST_WRITE, rel, e->name);
        else if (e->mask & IN_ATTRIB) {
            const bool quiet = !w->quiet_attrib.empty() &&
                std::find(w->quiet_attrib.begin(), w->quiet_attrib.end(), join(rel, e->name)) != w->quiet_attrib.end();
            push_locked(w, comps, ACT_MODIFIED, quiet ? NF_CREATION : (NF_ATTRIBUTES | NF_SECURITY | NF_LAST_WRITE), rel, e->name);
            if (dir && w->unwatched.count({ e->wd, e->name })) w->to_watch.push_back({ e->wd, e->name });   /* it may be read now */
        }
        else if ((e->mask & IN_ACCESS) && !dir) push_locked(w, comps, ACT_MODIFIED, NF_LAST_ACCESS, rel, e->name);
    }
    w->held.erase(w->held.begin(), w->held.begin() + (ptrdiff_t)off);
    w->found -= std::min(w->found, off);
    if (w->held.empty() && w->held.capacity() > 256 << 10) std::vector<char>().swap(w->held);   /* after a burst */
    w->held_pos += off;
    if (w->held.empty()) {   /* still outside and in use there: no reason to wake up for all that; if it comes back, it is a new directory */
        for (int wd : w->touched) if (auto g = w->gone.find(wd); g != w->gone.end()) drop_gone(w, std::string(g->second));
        w->touched.clear();
    }
    deliver_locked(w, comps, true);
    return lost;
}

/* What another process made in new directories before they were watched: listed, some directories at a time, and handled as
 * if the kernel had said so. A name whose first event does not make it is older than the watch. Called with the drain lock.
 * shortcut: what left a directory, or was deleted in it, before its watch stays unknown, and so does what is in a new
 * directory that leaves the tree before it is listed; needs a source with paths (fanotify) if a program relies on it. */
static size_t add_missed(uint64_t id, char *buf, size_t bufsz)   /* so many directories are done */
{
    struct listed { int wd; std::string rel, path; bool ok; std::vector<std::pair<std::string, bool>> names; };   /* name, a directory */
    std::vector<listed> dirs;
    pthread_mutex_lock(&dw_lock);
    if (auto it = live.find(id); it != live.end()) {
        tt_dirwatch *w = it->second;
        while (!w->to_list.empty() && dirs.size() < LIST_AT_ONCE) {
            const int wd = *w->to_list.begin();
            auto wdit = w->wds.find(wd);
            if (wdit == w->wds.end()) { w->to_list.erase(w->to_list.begin()); continue; }
            const std::string &rel = wdit->second;
            if (!tt::try_vec_grow(dirs, dirs.size() + 1u) || !tt::try_alloc_probe(rel.size() * 2u + w->at.size() + 64u)) break;
            w->to_list.erase(w->to_list.begin());
            dirs.push_back({ wd, rel, w->at + "/" + rel, false, {} });
        }
    }
    pthread_mutex_unlock(&dw_lock);
    size_t done_dirs = 0, names = 0;
    for (auto &l : dirs) {
        if (names >= NAMES_AT_ONCE) break;
        done_dirs++;
        const int fd = tt_open_eintr(l.path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);   /* (a link in its place is not in the tree) */
        DIR *d = fd < 0 ? nullptr : fdopendir(fd);
        if (!d) { if (fd >= 0) close(fd); continue; }
        l.ok = true;
        while (dirent *e = readdir(d)) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            struct stat st;
            l.names.push_back({ e->d_name, e->d_type == DT_DIR ||
                (e->d_type == DT_UNKNOWN && !fstatat(dirfd(d), e->d_name, &st, AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode)) });
        }
        closedir(d);
        names += l.names.size();
    }
    if (!done_dirs) return 0;
    std::vector<dw_completion> comps;
    pthread_mutex_lock(&dw_lock);
    if (auto it = live.find(id); it != live.end()) {
        tt_dirwatch *w = it->second;
        for (; dirs.size() > done_dirs; dirs.pop_back()) {
            if (w->to_list.count(dirs.back().wd) || dw_rb_insert_probe(w->to_list)) w->to_list.insert(dirs.back().wd);
            w->behind = true;
        }
        read_events_locked(w, buf, bufsz);
        const auto paths = moving(w);
        std::unordered_map<int, listed *> done;
        for (auto &l : dirs) {
            if (l.ok && !moves(paths, l.rel) && (done.count(l.wd) || tt::try_hash_insert_probe(done)))
                done[l.wd] = &l;   /* (else maybe another one: stays fresh, path_changed) */
        }
        std::unordered_map<int, std::vector<std::pair<std::string, bool>>> older;   /* and no longer there, or changed since */
        for (size_t o = w->found; o < w->held.size();) {
            auto *e = (const inotify_event *)(w->held.data() + o);
            o += sizeof *e + e->len;
            if (e->len && e->mask && done.count(e->wd)) {
                auto fit = w->fresh.find(e->wd);
                if (fit == w->fresh.end() && tt::try_hash_insert_probe(w->fresh))
                    fit = w->fresh.emplace(e->wd, std::unordered_set<std::string>{}).first;
                if (fit != w->fresh.end()) {
                    size_t nlen = strnlen(e->name, e->len);
                    std::string ename;
                    if (tt::try_str_reserve(ename, nlen)) {
                        ename.assign(e->name, nlen);
                        bool ins = false;
                        if (!fit->second.count(ename) && tt::try_hash_insert_probe(fit->second, nlen + 1u))
                            ins = fit->second.insert(ename).second;
                        if (ins && !(e->mask & (IN_CREATE | IN_MOVED_TO))) {
                            auto oit = older.find(e->wd);
                            if (oit == older.end() && tt::try_hash_insert_probe(older))
                                oit = older.emplace(e->wd, std::vector<std::pair<std::string, bool>>{}).first;
                            if (oit != older.end() && tt::try_vec_grow(oit->second, oit->second.size() + 1u))
                                oit->second.push_back({ std::move(ename), (e->mask & IN_ISDIR) != 0 });
                        }
                    }
                }
            }
        }
        std::vector<char> add;
        for (const auto &l : dirs) {
            if (!done.count(l.wd)) continue;
            auto put = [&](const std::string &name, bool dir) {
                const size_t len = (name.size() + 16) & ~(size_t)15;
                size_t need = 0;
                if (__builtin_add_overflow(add.size(), sizeof(inotify_event) + len, &need) || !tt::try_vec_grow(add, need)) return;
                const inotify_event e = { l.wd, IN_CREATE | (dir ? (uint32_t)IN_ISDIR : 0u), 0, (uint32_t)len };
                add.insert(add.end(), (const char *)&e, (const char *)(&e + 1));
                add.insert(add.end(), name.begin(), name.end());
                add.resize(add.size() + len - name.size());
            };
            if (auto oit = older.find(l.wd); oit != older.end())
                for (const auto &[name, dir] : oit->second) put(name, dir);
            auto fit = w->fresh.find(l.wd);
            for (const auto &[name, dir] : l.names) if (fit == w->fresh.end() || !fit->second.count(name)) put(name, dir);
            w->fresh.erase(l.wd);
            w->unlisted.erase(l.wd);   /* the directories in it come as changes */
        }
        size_t need_held = 0;
        if (!add.empty() && !__builtin_add_overflow(w->held.size(), add.size(), &need_held) && tt::try_vec_grow(w->held, need_held)) {
            w->held.insert(w->held.begin() + (ptrdiff_t)w->found, add.begin(), add.end());
            w->found += add.size();
            w->held_pos -= add.size();   /* the others keep their place in the stream (wraps around at its start: only compared after adding) */
        } else if (!add.empty()) {
            changes_lost_locked(w, &comps);
        }
    }
    if (!comps.empty()) dw_completing.begin();
    pthread_mutex_unlock(&dw_lock);
    complete_all_unlocked(comps);
    return done_dirs;
}

/* Reads and handles one watch's events. A flush ends once those queued when it started are handled: under a stream of
 * renames there is always a last one that may not have ended, so waiting for all would not end before the stream. It
 * watches new directories, too, but lists them only when they are few: more is the watcher's work, or a stream of those would
 * hold it up. What changed later then comes after them, from the watcher, unless the caller needs it now or it is so much
 * that handling all of it at once would overflow the program's buffer.
 * shortcut: so what comes and goes in a directory that this process makes meanwhile may stay unknown. */
static void drain_watch_by_id(uint64_t id, char *buf, size_t bufsz, bool flush, bool now = false)
{
    uint64_t end = 0, goal = 0;
    const bool lister = !flush || wake_fd < 0;
    pthread_mutex_lock(&dw_lock);
    auto l = live.find(id);
    auto wait = [&](const tt_dirwatch *w) {
        if (lister || now || !w->behind) return false;
        int unread = 0;   /* (of all that share the instance) */
        ioctl(w->ino->fd, FIONREAD, &unread);
        return w->held.size() - w->found + (size_t)unread < LATER;
    };
    const std::shared_ptr<dw_drain> drain = l == live.end() || wait(l->second) ? nullptr : l->second->drain;
    pthread_mutex_unlock(&dw_lock);
    if (!drain) return;
    for (bool first = true, more = true; more; first = false) {
        std::vector<dw_completion> comps;
        std::vector<dw_dir> scan;
        std::unordered_map<int, std::string> dirs;
        std::string wroot;
        bool lost = false, idle = true;
        more = false;
        drain->lock();
        pthread_mutex_lock(&dw_lock);
        auto it = live.find(id);
        if (it != live.end() && !(first && wait(it->second))) {
            tt_dirwatch *w = it->second;
            w->settled = std::max(w->settled, end);   /* the barriers of the last round came after reading up to there */
            read_events_locked(w, buf, bufsz);
            end = w->held_pos + w->held.size();
            if (first) goal = end;
            if (!w->held.empty()) lost = handle_events(w, &comps, &dirs);
            if (dirs.empty()) end = 0;   /* no barriers this time: a rename in the rest has not ended by the next round */
            more = !w->held.empty();
            if (!lister && (int64_t)(w->held_pos - goal) >= 0) more = false;   /* later events: the watcher's (held_pos: wrapped while some of found is left) */
            idle = !lost && w->held.empty() && w->to_watch.empty() && w->to_list.empty();
            if (idle) w->behind = false;
            else if (tt::try_str_reserve(wroot, w->at.size())) wroot = w->at;
            else { w->behind = true; idle = true; lost = false; more = false; }
            if (lost && w->subtree) {
                size_t n_scan = 0;
                for (const auto &kv : w->wds) if (kv.second.empty()) n_scan++;
                if (tt::try_vec_grow(scan, n_scan)) {
                    for (const auto &kv : w->wds) if (kv.second.empty()) scan.push_back({ "", 0, kv.first });
                } else {
                    w->behind = true;
                }
            }
        }
        if (!comps.empty()) dw_completing.begin();
        pthread_mutex_unlock(&dw_lock);
        /* Watch the immediate new dir(s) first (O(1), non-recursive) so a caller woken by comp can
         * immediately create files inside the new dir without racing inotify_add_watch, then complete
         * comp promptly BEFORE performing any recursive opendir/readdir subtree traversal. */
        if (!idle && !lost) scan = watch_new_dirs_unlocked(id, buf, bufsz);
        complete_all_unlocked(comps);
        if (idle) { drain->unlock(); return; }
        if (lost) {   /* "enumerate again": what changes after that enumeration must be seen, so scan before saying it.
                       * bug: the request was taken before the scan, and every CancelIo waited for its completion */
            add_subdirs_unlocked(id, wroot, std::move(scan), buf, bufsz);
            scan.clear();
            comps.clear();
            pthread_mutex_lock(&dw_lock);
            if (auto l2 = live.find(id); l2 != live.end()) {
                tt_dirwatch *w = l2->second;
                changes_lost_locked(w, &comps);
            }
            if (!comps.empty()) dw_completing.begin();
            pthread_mutex_unlock(&dw_lock);
            complete_all_unlocked(comps);
            end = 0;   /* no barriers yet for the rest */
        }
        /* (still with the drain lock: who sees a later change reported may rely on these directories being watched) */
        if (!scan.empty()) add_subdirs_unlocked(id, wroot, std::move(scan), buf, bufsz);
        /* The watcher: all that are new now, before any later event, so that no earlier change is reported after many later
         * ones. A flush for the same reason does it when they are few. */
        size_t left = 0;
        pthread_mutex_lock(&dw_lock);
        if (auto l2 = live.find(id); l2 != live.end()) {
            left = l2->second->to_list.size();
            l2->second->behind = left > LIST_AT_ONCE;
        }
        pthread_mutex_unlock(&dw_lock);
        while (left && (lister || left <= LIST_AT_ONCE)) {
            const size_t did = add_missed(id, buf, bufsz);
            if (!did || did >= left || !lister) break;
            left -= did;
            drain->unlock();
            drain->lock();
        }
        pthread_mutex_lock(&dw_lock);
        if (auto l3 = live.find(id); l3 != live.end()) {
            tt_dirwatch *w = l3->second;
            if (lister) w->behind = w->found > LATER;
            if (!w->to_list.empty() || !w->to_watch.empty() || !w->held.empty()) {
                if (lister) more = true;
                else if (!more) {
                    if (pending.count(id) || dw_rb_insert_probe(pending)) pending.insert(id);
                    wake_signal();
                }
            }
        }
        pthread_mutex_unlock(&dw_lock);
        drain->unlock();
        if (more) for (const auto &d : dirs) rename_barrier(d.second);
    }
}
static void drain_all(char *buf, size_t bufsz, bool flush, bool now = false)
{
    std::vector<uint64_t> ids;
    pthread_mutex_lock(&dw_lock);
    if (tt::try_vec_grow(ids, live.size())) {
        for (const auto &kv : live) ids.push_back(kv.first);
    } else {
        for (const auto &kv : live) {
            if (!tt::try_vec_grow(ids, ids.size() + 1u)) break;
            ids.push_back(kv.first);
        }
    }
    pthread_mutex_unlock(&dw_lock);
    for (uint64_t id : ids) drain_watch_by_id(id, buf, bufsz, flush, now);
}

/* file_path.cpp: RemoveDirectory removed (dev, ino). inotify reports nothing for it while the watching handle keeps the
 * directory open (IN_DELETE_SELF comes at the last close), so the remover completes the pending notifies itself.
 * shortcut: a removal by another process or by a POSIX disposition is not seen; route those here when an app needs it. */
void tt_dirwatch_root_removed(dev_t dev, ino_t ino)
{
    if (!__atomic_load_n(&live_count, __ATOMIC_RELAXED)) return;
    std::vector<dw_completion> comps;
    {
        tt::SysvScopedLock lk(dw_lock);
        for (auto &kv : live) {
            tt_dirwatch *w = kv.second;
            if (w->event || w->root_dev != dev || w->root_ino != ino) continue;
            w->deleted = true;
            deliver_locked(w, &comps, true);
        }
        if (!comps.empty()) dw_completing.begin();
    }
    complete_all_unlocked(comps);
}

static std::string_view below_root_sv(const tt_dirwatch *w, const std::string &p)   /* relative to root; "": not below it */
{
    const size_t n = w->root == "/" ? 0 : w->root.size();
    return p.size() > n + 1 && p[n] == '/' && !p.compare(0, n, w->root, 0, n)
        ? std::string_view(p.data() + n + 1, p.size() - (n + 1)) : std::string_view();
}
static std::string canonicalize_dirwatch_path(const char *path)
{
    if (!path || !*path) return {};
    size_t len = strlen(path);
    while (len > 1 && path[len - 1] == '/') len--;
    if (len == 1 && path[0] == '/') return "/";
    std::string trimmed(path, len);
    size_t sl = trimmed.rfind('/');
    tt::Malloc<char> dir(realpath(sl == std::string::npos ? "." : sl == 0 ? "/" : trimmed.substr(0, sl).c_str(), nullptr));
    if (!dir) return {};
    return std::string(strcmp(dir.get(), "/") ? dir.get() : "") + "/" + (sl == std::string::npos ? trimmed : trimmed.substr(sl + 1));
}
static void drain_for_canon_path(const std::string &p, char *buf, size_t bufsz, bool flush, bool now)
{
    std::vector<uint64_t> ids;
    pthread_mutex_lock(&dw_lock);
    for (const auto &kv : live) {
        const tt_dirwatch *w = kv.second;
        if ((p == w->root || !below_root_sv(w, p).empty()) && tt::try_vec_grow(ids, ids.size() + 1u))
            ids.push_back(kv.first);
    }
    pthread_mutex_unlock(&dw_lock);
    for (uint64_t id : ids) drain_watch_by_id(id, buf, bufsz, flush, now);
}
extern "C" void tt_dirwatch_flush(bool now)
{
    if (!__atomic_load_n(&live_count, __ATOMIC_RELAXED)) return;
    alignas(inotify_event) char buf[2048];
    drain_all(buf, sizeof buf, true, now);
}
extern "C" void tt_dirwatch_flush_path(const char *unix_path, bool now)
{
    if (!__atomic_load_n(&live_count, __ATOMIC_RELAXED)) return;
    const std::string p = canonicalize_dirwatch_path(unix_path);
    alignas(inotify_event) char buf[2048];
    if (p.empty()) { drain_all(buf, sizeof buf, true, now); return; }
    drain_for_canon_path(p, buf, sizeof buf, true, now);
}
static std::string dirwatch_mark_begin(const char *path, std::vector<std::string> tt_dirwatch::*field)
{
    if (!__atomic_load_n(&live_count, __ATOMIC_RELAXED) || !path) return {};
    const std::string p = canonicalize_dirwatch_path(path);
    if (p.empty()) return {};
    std::vector<uint64_t> ids;
    pthread_mutex_lock(&dw_lock);
    for (const auto &kv : live)
        if (!below_root_sv(kv.second, p).empty() && tt::try_vec_grow(ids, ids.size() + 1u))
            ids.push_back(kv.first);
    pthread_mutex_unlock(&dw_lock);
    if (ids.empty()) return {};
    alignas(inotify_event) char buf[2048];
    for (uint64_t id : ids) drain_watch_by_id(id, buf, sizeof buf, true, true);
    pthread_mutex_lock(&dw_lock);
    for (auto &kv : live) {
        std::string_view rel = below_root_sv(kv.second, p);
        if (!rel.empty()) {
            auto &v = kv.second->*field;
            std::string s;
            if (tt::try_str_reserve(s, rel.size()) && tt::try_vec_grow(v, v.size() + 1u)) {
                s.assign(rel.data(), rel.size());
                v.push_back(std::move(s));
            }
        }
    }
    pthread_mutex_unlock(&dw_lock);
    return p;
}
static void dirwatch_mark_end(const std::string &p, std::vector<std::string> tt_dirwatch::*field)
{
    if (p.empty()) return;
    alignas(inotify_event) char buf[2048];
    drain_for_canon_path(p, buf, sizeof buf, true, true);
    pthread_mutex_lock(&dw_lock);
    for (auto &kv : live) {
        auto &r = kv.second->*field;
        std::string_view rel = below_root_sv(kv.second, p);
        if (!rel.empty()) {
            if (auto it = std::find(r.begin(), r.end(), rel); it != r.end()) r.erase(it);
        }
    }
    pthread_mutex_unlock(&dw_lock);
}
/* share.cpp, around a rename that replaces dst: the watches that see it report dst as REMOVED first. Both flush, so that
 * neither an earlier nor a later rename to dst is taken for this one. The result goes to tt_dirwatch_replaced. */
std::string tt_dirwatch_replacing(const char *dst) { return dirwatch_mark_begin(dst, &tt_dirwatch::replacing); }
void tt_dirwatch_replaced(const std::string &p) { dirwatch_mark_end(p, &tt_dirwatch::replacing); }
/* file_path.cpp, around ReplaceFile's creation-time-only DOSATTRIB copy on the replacement file before rename. */
std::string tt_dirwatch_quiet_attrib(const char *path) { return dirwatch_mark_begin(path, &tt_dirwatch::quiet_attrib); }
void tt_dirwatch_quiet_attrib_end(const std::string &p) { dirwatch_mark_end(p, &tt_dirwatch::quiet_attrib); }
/* a new request: what has changed so far is reported before what changes later, or was too much for the buffer */
static void catch_up(tt_object *o)
{
    pthread_mutex_lock(&dw_lock);
    const uint64_t id = o->u.file.watch ? o->u.file.watch->id : 0;
    pthread_mutex_unlock(&dw_lock);
    alignas(inotify_event) char buf[2048];
    if (id) drain_watch_by_id(id, buf, sizeof buf, true);
}

static void *watcher(void *)
{
    on_dw_watcher = true;
    tt::Malloc<char> hbuf((char *)malloc(16384));
    alignas(inotify_event) char sbuf[2048];
    char *buf = hbuf ? hbuf.get() : sbuf;
    const size_t bufsz = hbuf ? 16384 : sizeof sbuf;
    for (;;) {
        epoll_event evs[16];
        int n;
        do { n = epoll_wait(ep, evs, 16, -1); } while (n < 0 && errno == EINTR);
        std::set<uint64_t> ids;
        pthread_mutex_lock(&dw_lock);
        for (int i = 0; i < n; i++) {
            if (!evs[i].data.u64) { wake_drain(); continue; }
            auto it = inos.find(evs[i].data.u64);
            if (it == inos.end()) continue;
            const auto &users = it->second->users;
            if (users.size() == 1 && users[0]->id) {
                if (pending.count(users[0]->id) || dw_rb_insert_probe(pending)) pending.insert(users[0]->id);   /* (it reads them itself) */
            }
            else read_instance_locked(it->second, nullptr, buf, bufsz);
        }
        ids.swap(pending);
        pthread_mutex_unlock(&dw_lock);
        for (uint64_t id : ids) drain_watch_by_id(id, buf, bufsz, false);
    }
    return nullptr;
}
/* false: no thread can be made now (bug: it was taken for started, and no folder watch signalled any more) */
static bool start()
{
    if (__atomic_load_n(&started, __ATOMIC_ACQUIRE)) return true;
    tt::SysvScopedLock l(start_lock);
    if (started) return true;
    if (ep < 0) {
        int new_ep = epoll_create1(EPOLL_CLOEXEC);
        if (new_ep < 0) return false;
        int new_wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if (new_wake < 0) { close(new_ep); return false; }
        epoll_event e = {}; e.events = EPOLLIN;
        if (epoll_ctl(new_ep, EPOLL_CTL_ADD, new_wake, &e) != 0) {
            close(new_wake);
            close(new_ep);
            return false;
        }
        ep = new_ep;
        wake_fd = new_wake;
    }
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&a, 256 << 10);
    __atomic_store_n(&started, !pthread_create(&t, &a, watcher, nullptr), __ATOMIC_RELEASE);
    pthread_attr_destroy(&a);
    return started;
}

/* What the directories below root without a watch are like: one number over their entries, with sizes, times and modes when the filter
 * asks for more than names. False: not all could be read for want of descriptors or memory.
 * shortcut: the last access counts for nothing here, inotify alone tells it */
static bool unwatched_state(const std::string &root, DWORD filter, const std::unordered_set<std::string> &watched, uint64_t *state)
{
    uint64_t sum = 0;
    std::vector<std::string> stack{ "" };
    while (!stack.empty()) {
        const std::string rel = std::move(stack.back());
        stack.pop_back();
        const bool look = !watched.count(rel);
        const int fd = tt_open_eintr((rel.empty() ? root : root + "/" + rel).c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        DIR *d = fd < 0 ? nullptr : fdopendir(fd);
        struct statfs f;
        if (d && !fstatfs(fd, &f) && ((uint32_t)f.f_type == PROC_SUPER_MAGIC || (uint32_t)f.f_type == SYSFS_MAGIC)) { closedir(d); continue; }   /* the kernel's: another one at each look */
        if (!d) {
            const int e = errno;
            if (fd >= 0) close(fd);
            if (e == EMFILE || e == ENFILE || e == ENOMEM) return false;
            continue;   /* gone meanwhile, or not ours to read */
        }
        while (dirent *e = readdir(d)) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            const std::string name = join(rel, e->d_name);
            const bool more = look && (filter & ~(DWORD)(NF_FILE_NAME | NF_DIR_NAME));
            struct stat st = {};
            const bool known = (more || e->d_type == DT_UNKNOWN) && !fstatat(fd, e->d_name, &st, AT_SYMLINK_NOFOLLOW);
            const bool dir = e->d_type == DT_DIR || (e->d_type == DT_UNKNOWN && known && S_ISDIR(st.st_mode));
            if (look) {
                const uint64_t v[] = { e->d_ino, dir, more ? (uint64_t)st.st_size : 0, more ? st.st_mode : 0u,
                                       more ? (uint64_t)st.st_mtim.tv_sec * 1000000000u + (uint64_t)st.st_mtim.tv_nsec : 0,
                                       more ? (uint64_t)st.st_ctim.tv_sec * 1000000000u + (uint64_t)st.st_ctim.tv_nsec : 0 };
                sum += tt_fnv1a_64_update(tt_fnv1a_64(name.data(), name.size()), v, sizeof v);   /* in any order */
            }
            if (dir) stack.push_back(name);
        }
        closedir(d);
    }
    *state = sum;
    return true;
}
static std::unordered_set<std::string> watched_paths(const tt_dirwatch *w)
{
    std::unordered_set<std::string> r;
    for (const auto &kv : w->wds) r.insert(kv.second);
    return r;
}
/* Looks at the directories that have no watch, for as long as there is such a tree, and says "enumerate again" when something changed
 * there, only then: a program lists the tree at each. Bug: ReadDirectoryChangesW succeeded and never told of changes there. */
static bool scanning;   /* dw_lock */
static void *scanner(void *)
{
    on_dw_watcher = true;   /* it completes requests, too */
    static const int test_ms = [] { const char *h = getenv("TITANIA_TEST_HOOKS"), *m = getenv("TT_TEST_DIRSCAN_MS"); return h && h[0] == '1' && m ? atoi(m) : 0; }();
    uint64_t took = 0;   /* 100 ns; at most a fiftieth of the time goes into looking */
    for (;;) {
        const uint64_t nap = test_ms ? (uint64_t)test_ms * 10000 : std::max((uint64_t)10000000, took * 50);
        timespec ts = { (time_t)(nap / 10000000), (long)(nap % 10000000) * 100 };
        while (nanosleep(&ts, &ts) && errno == EINTR) {}
        std::vector<uint64_t> ids;
        bool any_blind = false;
        pthread_mutex_lock(&dw_lock);
        for (const auto &kv : live) {
            if (kv.second->blind) {
                any_blind = true;
                if (!tt::try_vec_grow(ids, ids.size() + 1u)) break;
                ids.push_back(kv.first);
            }
        }
        if (!any_blind) scanning = false;
        pthread_mutex_unlock(&dw_lock);
        if (!any_blind) return nullptr;
        const uint64_t start = tt_monotonic_100ns();
        for (uint64_t id : ids) {
            std::string root;
            DWORD filter = 0;
            std::unordered_set<std::string> watched;
            pthread_mutex_lock(&dw_lock);
            if (auto it = live.find(id); it != live.end()) { root = it->second->at; filter = it->second->filter; watched = watched_paths(it->second); }
            pthread_mutex_unlock(&dw_lock);
            uint64_t state;
            if (root.empty() || !unwatched_state(root, filter, watched, &state)) continue;
            std::vector<dw_completion> comps;
            pthread_mutex_lock(&dw_lock);
            if (auto it = live.find(id); it != live.end()) {
                tt_dirwatch *w = it->second;
                const bool same = w->known && w->state == state;
                w->known = true; w->state = state;
                if (!same) changes_lost_locked(w, &comps);
            }
            if (!comps.empty()) dw_completing.begin();
            pthread_mutex_unlock(&dw_lock);
            complete_all_unlocked(comps);
        }
        took = tt_monotonic_100ns() - start;
    }
}
static void scanner_start_locked()   /* (no thread now: tried again with the next request) */
{
    if (scanning) return;
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&a, 256 << 10);
    scanning = !pthread_create(&t, &a, scanner, nullptr);
    pthread_attr_destroy(&a);
}

/* a watch that is not in live, or no longer */
static void watch_discard(tt_dirwatch *w)
{
    pthread_mutex_lock(&dw_lock);
    const int fd = instance_leave_locked(w);
    pthread_mutex_unlock(&dw_lock);
    if (fd >= 0) close(fd);
    delete w;
}
/* build a watch tree outside dw_lock (iterates subdirectories until inotify reaches ENOSPC). fd: of the directory, which its handle keeps open; -1: none does, and none may be kept (its IN_DELETE_SELF comes with the last) */
static tt_dirwatch *watch_build(const char *root, int fd, bool subtree, DWORD filter)
{
    if (!start()) return nullptr;
    constexpr size_t dw_probe = sizeof(tt_dirwatch) +
        (sizeof(std::pair<DWORD, std::u16string>) > 512u ? sizeof(std::pair<DWORD, std::u16string>) : 512u) +
        (sizeof(dw_req) > 512u ? sizeof(dw_req) : 512u) + 2u * 32u * sizeof(void *);
    tt_dirwatch *w = tt::try_alloc_probe(dw_probe) ? new (std::nothrow) tt_dirwatch() : nullptr;
    if (!w) return nullptr;
    w->drain = tt::try_make_shared<dw_drain>();
    if (!w->drain) { delete w; return nullptr; }
    pthread_mutex_lock(&dw_lock);
    const bool joined = instance_join_locked(w);
    pthread_mutex_unlock(&dw_lock);
    if (!joined) { delete w; return nullptr; }
    w->root = w->at = root; w->subtree = subtree; w->filter = filter;
    if (subtree && fd >= 0 && (w->at_fd = tt_open_eintr(("/proc/self/fd/" + std::to_string(fd)).c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC)) >= 0) {
        const std::string at = "/proc/self/fd/" + std::to_string(w->at_fd) + "/.";
        struct stat a, b;
        if (!fstat(fd, &a) && !stat(at.c_str(), &b) && a.st_dev == b.st_dev && a.st_ino == b.st_ino) w->at = at;   /* (a sandbox may have no /proc of its own) */
    }
    struct stat st;
    if (!stat(root, &st)) { w->root_dev = st.st_dev; w->root_ino = st.st_ino; }
    add_watches(w, "", 0);
    if (w->wds.empty()) { watch_discard(w); return nullptr; }
    return w;
}
/* attach a built watch to epoll and live map (dw_lock held) */
static void watch_register_locked(tt_dirwatch *w)
{
    w->id = next_id++;
    live[w->id] = w;
    __atomic_add_fetch(&live_count, 1u, __ATOMIC_RELEASE);
    if (!w->ino->polled) {
        epoll_event e = {}; e.events = EPOLLIN; e.data.u64 = w->ino->id;
        w->ino->polled = !epoll_ctl(ep, EPOLL_CTL_ADD, w->ino->fd, &e);
    }
    if (!w->held.empty()) {
        if (pending.count(w->id) || dw_rb_insert_probe(pending)) pending.insert(w->id);
        wake_signal();
    }   /* read by others meanwhile */
    if (w->blind) scanner_start_locked();
}
/* How a request ends that no change ended: with 995, but after the last CloseHandle (o->handles is 0 by then) with success
 * and 0 bytes (recorded on 10.0.26100). A synchronous one keeps 995: CloseHandle would wait for it there. */
static NTSTATUS end_status(const tt_dirwatch *w, const dw_req &r)
{
    return !r.sync && w->owner && __atomic_load_n(&w->owner->handles, __ATOMIC_ACQUIRE) <= 0 ? ST_NOTIFY_CLEANUP : ST_CANCELLED;
}
[[nodiscard]] static int watch_detach_locked(tt_dirwatch *w, tt_object **ev_out = nullptr)
{
    if (live.erase(w->id)) __atomic_sub_fetch(&live_count, 1u, __ATOMIC_RELEASE);
    const int fd = instance_leave_locked(w);
    if (ev_out) *ev_out = w->event;
    else if (w->event) tt_object_release(w->event);
    w->event = nullptr;
    return fd;
}

/* file.cpp: the directory handle's object goes away */
void tt_dirwatch_destroy(tt_object *o)
{
    dw_completion batch[16];
    tt_object *ev = nullptr;
    bool had_watch = false;
    int fd = -1;
    tt_dirwatch *w = nullptr;
    for (;;) {
        size_t bn = 0;
        bool more = false;
        pthread_mutex_lock(&dw_lock);
        if (!w) {
            w = o->u.file.watch;
            o->u.file.watch = nullptr;
            if (w) {
                had_watch = true;
                fd = watch_detach_locked(w, &ev);
            }
        }
        if (w) {
            while (!w->reqs.empty()) {
                if (bn >= std::size(batch)) { more = true; break; }
                dw_req r = w->reqs.front();
                w->reqs.pop_front();
                dw_completion c = finish_req_locked(w->owner, r, end_status(w, r), 0, false, false);
                if (c.has) batch[bn++] = c;
            }
        }
        if (bn) dw_completing.begin();
        pthread_mutex_unlock(&dw_lock);
        if (bn) complete_all_unlocked(batch, bn);
        if (!more) break;
    }
    delete w;
    if (fd >= 0) close(fd);
    if (ev) tt_object_release(ev);
    if (had_watch) wait_completing_unlocked();
}
/* cancel w's requests that match into a fixed stack batch (dw_lock held; OOM-infallible) */
template <class F> static bool cancel_reqs_batch_locked(tt_dirwatch *w, dw_completion *batch, size_t cap, size_t &bn, F match, bool pin_owner = false, bool *more = nullptr)
{
    bool hit = false;
    for (auto it = w->reqs.begin(); it != w->reqs.end(); ) {
        if (!match(*it)) { ++it; continue; }
        if (bn >= cap) { if (more) *more = true; return hit; }
        bool pinned = false;
        if (pin_owner && w->owner) {
            if (!tt_object_try_ref(w->owner)) return hit; /* owner refs == 0: tt_dirwatch_destroy is about to cancel */
            pinned = true;
        }
        hit = true;
        bool sig = (((it->nt_iosb && !it->nt_event) || (it->nt_gen && !it->nt_iosb)) && w->owner != nullptr);
        dw_completion c = finish_req_locked(w->owner, *it, end_status(w, *it), 0, pinned, sig);
        if (c.has) batch[bn++] = c;
        it = w->reqs.erase(it);
    }
    return hit;
}
/* The last CloseHandle may have come before this request was queued, or before o had a watch for it to cancel (it looks at
 * u.file.watch without the lock, hence the fence): the request ends as if it had been queued just before.
 * Called and returns with dw_lock held; returns false if o->u.file.watch changed while draining a batch unlocked. */
static bool cancel_if_closed_relock(tt_object *o, tt_dirwatch *w, void *check_iosb = nullptr, NTSTATUS *iosb_st = nullptr)
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (__atomic_load_n(&o->handles, __ATOMIC_ACQUIRE) > 0) return true;
    const bool io_closed = tt_io_closed(o);
    const bool sync_handle = !o->u.file.overlapped;
    dw_completion batch[16];
    for (;;) {
        size_t bn = 0;
        bool more = false;
        cancel_reqs_batch_locked(w, batch, std::size(batch), bn,
            [&](const dw_req &r) { return !(r.sync && sync_handle) || io_closed; }, false, &more);
        if (!bn) return true;
        dw_completing.begin();
        pthread_mutex_unlock(&dw_lock);
        complete_all_unlocked(batch, bn);
        if (check_iosb && iosb_st) {
            for (size_t i = 0; i < bn; i++)
                if (batch[i].nt_iosb == check_iosb && batch[i].status != ST_NOTIFY_CLEANUP)
                    *iosb_st = batch[i].status;
        }
        pthread_mutex_lock(&dw_lock);
        if (o->u.file.watch != w) return false;
        if (!more) return true;
    }
}
/* iocp.cpp: CancelIo/CancelIoEx (ov NULL: all) and the last CloseHandle. A synchronous request too (bug: never
 * reached, its thread slept until the tree changed). shortcut: Windows' CloseHandle would block until a
 * synchronous request completes; ending it (995) is the choice that cannot hang. */
bool tt_dirwatch_cancel(tt_object *o, void *ov, tt_thread *only)
{
    dw_completion batch[16];
    bool hit = false;
    bool had_watch = false;
    for (;;) {
        size_t bn = 0;
        bool more = false;
        pthread_mutex_lock(&dw_lock);
        if (tt_dirwatch *w = o->u.file.watch) {
            had_watch = true;
            hit |= cancel_reqs_batch_locked(w, batch, std::size(batch), bn, [&](const dw_req &r) {
                return (!ov || ov == (void *)r.ov || ov == r.nt_iosb) && (!only || r.issuer == only->serial);
            }, false, &more);
        }
        if (bn) dw_completing.begin();
        pthread_mutex_unlock(&dw_lock);
        if (bn) complete_all_unlocked(batch, bn);
        if (!more) break;
    }
    if (had_watch) wait_completing_unlocked();
    return hit;
}
/* iocp.cpp: CancelSynchronousIo / NtCancelSynchronousIoFile: the synchronous requests a thread (serial) waits in */
bool tt_dirwatch_cancel_sync(uint64_t serial)
{
    if (!serial || !__atomic_load_n(&live_count, __ATOMIC_ACQUIRE)) return false;
    dw_completion batch[16];
    bool hit = false;
    for (;;) {
        size_t bn = 0;
        bool more = false;
        pthread_mutex_lock(&dw_lock);
        for (auto &e : live) {
            hit |= cancel_reqs_batch_locked(e.second, batch, std::size(batch), bn, [&](const dw_req &r) {
                return r.sync && !(__atomic_load_n(&r.sync->state, __ATOMIC_ACQUIRE) & 4u) && r.issuer == serial;
            }, true, &more);
            if (more) break;
        }
        if (bn) dw_completing.begin();
        pthread_mutex_unlock(&dw_lock);
        if (bn) complete_all_unlocked(batch, bn);
        if (!more) break;
    }
    return hit;
}
void tt_dirwatch_thread_gone(tt_thread *t)
{
    if (__atomic_load_n(&g_dw_sync_retire, __ATOMIC_ACQUIRE)) dw_sync_reap();
    tt_retire_obj_drain();
    if (!t || !t->serial || !__atomic_load_n(&live_count, __ATOMIC_ACQUIRE)) return;
    uint64_t serial = t->serial;
    dw_completion batch[16];
    for (;;) {
        size_t bn = 0;
        bool more = false;
        pthread_mutex_lock(&dw_lock);
        for (auto &e : live) {
            cancel_reqs_batch_locked(e.second, batch, std::size(batch), bn,
                [&](const dw_req &r) { return r.issuer == serial; }, true, &more);
            if (more) break;
        }
        if (bn) dw_completing.begin();
        pthread_mutex_unlock(&dw_lock);
        if (bn) complete_all_unlocked(batch, bn);
        if (!more) break;
    }
    wait_completing_unlocked();
    tt_retire_obj_drain();
}

static std::string dir_path(tt_object *o)
{
    char link[64];
    snprintf(link, sizeof link, "/proc/self/fd/%d", o->u.file.fd);
    std::string p;
    if (tt_readlink_str(link, p)) return p;
    tt::Malloc<char> fp(tt_file_path_dup(o));
    return fp ? std::string(fp.get()) : "";
}

static WINAPI BOOL tt_ReadDirectoryChangesW(HANDLE h, void *buf, DWORD len, BOOL subtree, DWORD filter, DWORD *ret,
                                            OVERLAPPED_ *ov, dw_cb cb)
{
    if (!filter || (filter & ~0x17Fu)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (ov && !tt_mem_writable(ov, sizeof(OVERLAPPED_))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    /* STATUS_DATATYPE_MISALIGNMENT from the buffer probe (Win11 26100) is a warning: an overlapped call succeeds, though
     * nothing was started and it never completes */
    if (len && ((uintptr_t)buf & 3)) {
        if (ov) {
            if (!tt_poke<true>(&ov->Internal, (ULONG_PTR)ST_PENDING_)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
            return TRUE;
        }
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (len && (!buf || !tt_mem_writable(buf, len))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!ov && ret && !tt_mem_writable(ret, sizeof(DWORD))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (__atomic_load_n(&g_dw_sync_retire, __ATOMIC_ACQUIRE)) dw_sync_reap();
    tt_retire_obj_drain();
    DWORD acc = 0;
    tt::RetireObjPin o;
    {
        tt::NoStop ns;
        tt::Ref r = tt_ref_rights(h, TT_OBJ_FILE, &acc);
        o.adopt_under_nostop(r);
    }
    if (!o || o->u.file.fd < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!o->u.file.is_dir) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* a file: STATUS_INVALID_PARAMETER (Win11 26100) */
    if (acc && !(acc & 1 /* FILE_LIST_DIRECTORY */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (ov && cb && !tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::UnwindUndo sw_undo((void *)nullptr, dw_sync_at_end, /*at_end=*/true);
    dw_sync *sw = nullptr;
    std::optional<tt_sio_on> sio_on;
    tt_wait_q_hook wait_hook;
    dw_sync_cancel_ctx wait_ctx = { nullptr, nullptr };
    if (!ov) {
        sw = new (std::nothrow) dw_sync();
        if (!sw) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        {
            tt::NoStop ns;
            sw_undo.held(sw);
            if (!o->u.file.overlapped) sio_on.emplace(o.get());
            wait_ctx = { sw, !o->u.file.overlapped ? &sio_on : nullptr };
            tt_wait_q_push(&wait_hook, dw_sync_wait_cancel, &wait_ctx);
        }
    }
    std::vector<dw_completion> comps;
    tt_dirwatch *discard = nullptr;
    catch_up(o.get());
    if (!__atomic_load_n(&o->u.file.watch, __ATOMIC_ACQUIRE)) {
        std::string root = dir_path(o.get());
        tt_dirwatch *nw = watch_build(root.c_str(), o->u.file.fd, subtree, filter);
        if (!nw) {
            if (sw) {
                {
                    tt::NoStop ns;
                    tt_wait_q_pop(&wait_hook);
                    sio_on.reset();
                    sw_undo.end();
                }
                delete sw;
                sw = nullptr;
            }
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        pthread_mutex_lock(&dw_lock);
        if (!o->u.file.watch) {
            nw->owner = o.get();
            nw->zero_buf = (len == 0);
            nw->cap = len;
            watch_register_locked(nw);
            __atomic_store_n(&o->u.file.watch, nw, __ATOMIC_RELEASE);
        } else {
            discard = nw;
        }
        pthread_mutex_unlock(&dw_lock);
    }
    void *ov_ev = nullptr;
    if (ov) {
        if (!tt_peek_ptr(&ov->hEvent, &ov_ev) || !tt_poke<true>(&ov->Internal, (ULONG_PTR)ST_PENDING_)) {
            if (discard) watch_discard(discard);
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        if (!cb) {
            HANDLE ev = (HANDLE)((uintptr_t)ov_ev & ~(uintptr_t)1);
            if (ev) {
                tt::Ref e = tt::handle(ev, TT_OBJ_EVENT);
                if (e) tt_event_reset(e.get());
            }
        }
    }
    pthread_mutex_lock(&dw_lock);
    tt_dirwatch *w = o->u.file.watch;
    if (!tt::try_deque_push_ok(w->reqs)) {
        pthread_mutex_unlock(&dw_lock);
        if (ov) {
            (void)tt_poke<true>(&ov->Internal, (ULONG_PTR)0xC0000017u /* STATUS_NO_MEMORY */);
            tt_ov_wake_if_needed(ov);
        }
        if (discard) watch_discard(discard);
        if (sw) {
            {
                tt::NoStop ns;
                tt_wait_q_pop(&wait_hook);
                sio_on.reset();
                sw_undo.end();
            }
            delete sw;
            sw = nullptr;
        }
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    dw_req r;
    r.buf = buf; r.len = len; r.zero_buf = (len == 0); r.ov = ov; r.issuer = tt_issuer();
    if (!ov) {
        __atomic_and_fetch(&sw->state, ~1u, __ATOMIC_RELEASE);
        r.sync = sw;
    } else {
        if (!cb && !ov_ev) {
            if (++w->nt_gen == 0) w->nt_gen = 1;
            r.nt_gen = w->nt_gen;
            tt_obj_lock(o.get());
            __atomic_store_n(&o->nt_busy, r.nt_gen, __ATOMIC_RELEASE);
            tt_obj_unlock(o.get());
        }
        tt_object *th = tt_current()->handle_obj;
        if (cb && th) { r.cb = cb; r.thread = th; __atomic_add_fetch(&th->refs, 1, __ATOMIC_ACQ_REL); }
    }
    w->reqs.push_back(r);
    if (w->blind) scanner_start_locked();
    if (cancel_if_closed_relock(o.get(), w))
        deliver_locked(w, &comps, false);
    if (!comps.empty()) dw_completing.begin();
    pthread_mutex_unlock(&dw_lock);
    if (discard) watch_discard(discard);
    complete_all_unlocked(comps);
    if (ov) return TRUE;   /* pending or already completed: the result arrives through the OVERLAPPED */
    while (!__atomic_load_n(&sw->done, __ATOMIC_ACQUIRE))
        tt_wait_syscall(SYS_futex, &sw->done, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
    DWORD sbytes;
    NTSTATUS sstatus;
    {
        tt::NoStop ns;
        tt_wait_q_pop(&wait_hook);
        sio_on.reset();
        sbytes = sw->bytes;
        sstatus = sw->status;
        sw_undo.end();
    }
    dw_sync_drop(sw, 2u);
    sw = nullptr;
    if ((LONG)sstatus < 0) { tt_set_last_nt_error(sstatus); return FALSE; }   /* 995, 5 (deleted) */
    if (ret) tt_poke(ret, sbytes);
    return TRUE;
}
/* ReadDirectoryChangesExW: only ReadDirectoryNotifyInformation (class 1) */
/* Direct NT entry point for NtNotifyChangeDirectoryFile: completes directly into guest IO_STATUS_BLOCK
 * without temporary heap OVERLAPPED allocation. */
NTSTATUS tt_dirwatch_notify_nt(HANDLE h, HANDLE event, void *apc, void *apc_ctx, void *iosb,
                               void *buf, ULONG len, ULONG filter, BOOLEAN subtree)
{
    struct NT_IOSB_ { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; };
    NTSTATUS pst = 0;
    if (!tt_probe_write_iosb(iosb, &pst)) return pst;
    if (len && !tt_probe_write_range(buf, len, &pst)) return pst;
    if (len && ((uintptr_t)buf & 3)) return (NTSTATUS)0x80000002;   /* STATUS_DATATYPE_MISALIGNMENT: the probe's (ReadDirectoryChangesW: 998) */
    LONG_PTR hv = (LONG_PTR)h;
    if (hv == -1 || hv == -2 || hv == -4 || hv == -5 || hv == -6) return (NTSTATUS)0xC0000024;
    if (__atomic_load_n(&g_dw_sync_retire, __ATOMIC_ACQUIRE)) dw_sync_reap();
    tt_retire_obj_drain();
    DWORD acc = 0;
    tt::RetireObjPin o;
    {
        tt::NoStop ns;
        tt::Ref r = tt_ref_rights(h, 0, &acc);
        o.adopt_under_nostop(r);
    }
    if (!o) return (NTSTATUS)0xC0000008;
    if (o->type != TT_OBJ_FILE || o->u.file.fd < 0) return (NTSTATUS)0xC0000024;
    if (!o->u.file.is_dir) return (NTSTATUS)0xC000000D;
    if (acc && !(acc & 1 /* FILE_LIST_DIRECTORY */)) return (NTSTATUS)0xC0000022;
    if (!filter || (filter & ~0x17Fu)) return (NTSTATUS)0xC000000D;
    tt::RetireObjPin ev_ref;
    if (event) {
        LONG_PTR evv = (LONG_PTR)event;
        if (evv == -1 || evv == -2 || evv == -4 || evv == -5 || evv == -6) return (NTSTATUS)0xC0000024;
        DWORD ea = 0;
        {
            tt::NoStop ns;
            tt::Ref er = tt_ref_rights(event, 0, &ea);
            ev_ref.adopt_under_nostop(er);
        }
        if (!ev_ref) return (NTSTATUS)0xC0000008;
        if (ev_ref->type != TT_OBJ_EVENT) return (NTSTATUS)0xC0000024;
        if (ea && !(ea & 0x2 /* EVENT_MODIFY_STATE */)) return (NTSTATUS)0xC0000022;
    }

    if (apc && (!tt_code_callable(apc) || __atomic_load_n(&o->port, __ATOMIC_ACQUIRE))) return (NTSTATUS)0xC000000D;
    bool async = o->u.file.overlapped;
    tt::UnwindUndo sw_undo((void *)nullptr, dw_sync_at_end, /*at_end=*/true);
    dw_sync *sw = nullptr;
    std::optional<tt_sio_on> sio_on;
    tt_wait_q_hook wait_hook;
    dw_sync_cancel_ctx wait_ctx = { nullptr, nullptr };
    if (!async) {
        sw = new (std::nothrow) dw_sync();
        if (!sw) return (NTSTATUS)0xC000009A;
        {
            tt::NoStop ns;
            sw_undo.held(sw);
            sio_on.emplace(o.get());
            wait_ctx = { sw, &sio_on };
            tt_wait_q_push(&wait_hook, dw_sync_wait_cancel, &wait_ctx);
        }
    }
    std::vector<dw_completion> comps;
    tt_dirwatch *discard = nullptr;
    catch_up(o.get());
    pthread_mutex_lock(&dw_lock);
    tt_dirwatch *w = o->u.file.watch;
    if (!w) {
        pthread_mutex_unlock(&dw_lock);
        std::string root = dir_path(o.get());
        tt_dirwatch *nw = watch_build(root.c_str(), o->u.file.fd, subtree != 0, filter);
        if (!nw) {
            if (sw) {
                {
                    tt::NoStop ns;
                    tt_wait_q_pop(&wait_hook);
                    sio_on.reset();
                    sw_undo.end();
                }
                delete sw;
                sw = nullptr;
            }
            return (NTSTATUS)0xC0000017;
        }
        pthread_mutex_lock(&dw_lock);
        w = o->u.file.watch;
        if (!w) {
            nw->owner = o.get();
            nw->zero_buf = (len == 0);
            nw->cap = len;
            watch_register_locked(nw);
            __atomic_store_n(&o->u.file.watch, nw, __ATOMIC_RELEASE);
            w = nw;
        } else {
            discard = nw;
        }
    }
    if (!tt::try_deque_push_ok(w->reqs)) {
        pthread_mutex_unlock(&dw_lock);
        if (discard) watch_discard(discard);
        if (sw) {
            {
                tt::NoStop ns;
                tt_wait_q_pop(&wait_hook);
                sio_on.reset();
                sw_undo.end();
            }
            delete sw;
            sw = nullptr;
        }
        return (NTSTATUS)0xC0000017;
    }
    dw_req r;
    r.buf = buf; r.len = len; r.zero_buf = (len == 0); r.issuer = tt_issuer();
    if (!async) {
        if (ev_ref) tt_event_reset(ev_ref.get());
        __atomic_and_fetch(&sw->state, ~1u, __ATOMIC_RELEASE);
        r.sync = sw;
    } else {
        /* Windows resets FileObject->Event on every async NT I/O start; it is only re-signaled on
         * completion when no caller Event was supplied and no newer async notify superseded it. */
        if (++w->nt_gen == 0) w->nt_gen = 1;
        r.nt_gen = w->nt_gen;
        tt_obj_lock(o.get());
        __atomic_store_n(&o->nt_busy, r.nt_gen, __ATOMIC_RELEASE);
        tt_obj_unlock(o.get());
        if (ev_ref) tt_event_reset(ev_ref.get());
        r.nt_iosb = iosb;   /* written when the request completes: a pending one leaves the IO_STATUS_BLOCK alone */
        r.nt_apc_ctx = apc_ctx;   /* IOCP completion key when !apc && o->port */
        if (ev_ref) {
            __atomic_add_fetch(&ev_ref->refs, 1, __ATOMIC_ACQ_REL);
            r.nt_event = ev_ref.get();
        }
        tt_object *th = tt_current()->handle_obj;
        if (apc && th) {
            r.nt_apc = apc;
            r.thread = th;
            __atomic_add_fetch(&th->refs, 1, __ATOMIC_ACQ_REL);
        }
    }
    w->reqs.push_back(r);
    if (w->blind) scanner_start_locked();
    NTSTATUS closed_st = ST_PENDING_;
    if (cancel_if_closed_relock(o.get(), w, iosb, &closed_st))
        deliver_locked(w, &comps, false);
    if (!comps.empty()) dw_completing.begin();
    pthread_mutex_unlock(&dw_lock);
    if (discard) watch_discard(discard);
    complete_all_unlocked(comps);
    if (async) {
        if (closed_st != ST_PENDING_) return closed_st;
        for (const auto &c : comps) if (c.nt_iosb == iosb && c.status != ST_NOTIFY_CLEANUP) return c.status;
        return ST_PENDING_;
    }
    while (!__atomic_load_n(&sw->done, __ATOMIC_ACQUIRE))
        tt_wait_syscall(SYS_futex, &sw->done, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
    DWORD sbytes;
    NTSTATUS sstatus;
    {
        tt::NoStop ns;
        tt_wait_q_pop(&wait_hook);
        sio_on.reset();
        sbytes = sw->bytes;
        sstatus = sw->status;
        sw_undo.end();
    }
    dw_sync_drop(sw, 2u);
    sw = nullptr;
    if (tt_mem_writable(iosb, sizeof(NT_IOSB_))) {
        tt_ov_store(iosb, (DWORD)sstatus, sbytes);
        tt_ov_wake_if_needed(iosb);
    }
    if (ev_ref && ((ULONG)sstatus >> 30) != 3) tt_event_set(ev_ref.get());
    if (apc && tt_code_callable(apc) && !__atomic_load_n(&o->port, __ATOMIC_ACQUIRE) && ((ULONG)sstatus >> 30) != 3) {
        nt_io_apc_args *a = (nt_io_apc_args *)malloc(sizeof *a);
        if (a) {
            *a = { (void (WINAPI *)(void *, void *, ULONG))apc, apc_ctx, iosb };
            tt_queue_apc(tt_current(), nt_io_apc_tramp, (ULONG_PTR)a, tt_apc_drop_free);
        }
    }
    return sstatus;
}

static WINAPI BOOL tt_ReadDirectoryChangesExW(HANDLE h, void *buf, DWORD len, BOOL subtree, DWORD filter, DWORD *ret,
                                              OVERLAPPED_ *ov, dw_cb cb, int cls)
{
    if (cls != 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return tt_ReadDirectoryChangesW(h, buf, len, subtree, filter, ret, ov, cb);
}

extern DWORD tt_path_error(const char *unix_path, int e);   /* file.cpp */

static WINAPI HANDLE tt_FindFirstChangeNotificationW(const WCHAR *path, BOOL subtree, DWORD filter)
{
    HANDLE bad = (HANDLE)(LONG_PTR)-1;
    if (!path) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return bad; }
    if (!filter) { tt_set_last_error(ERROR_INVALID_PARAMETER); return bad; }
    std::u16string wcopy;
    bool oom = false;
    if (!tt_peek_guest_wstr(path, wcopy, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return bad;
    }
    tt::U8 p(reinterpret_cast<const WCHAR *>(wcopy.c_str()));
    if (!p.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return bad; }
    char *up = tt_win_to_unix(p.c_str());
    struct stat st;
    if (!up || stat(up, &st)) {
        DWORD err = up ? tt_path_error(up, errno) : ERROR_PATH_NOT_FOUND;
        free(up);
        tt_set_last_error(err);
        return bad;
    }
    if (!S_ISDIR(st.st_mode)) { free(up); tt_set_last_error(267 /* ERROR_DIRECTORY */); return bad; }
    tt_dirwatch *w = watch_build(up, -1, subtree, filter);
    free(up);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return bad; }
    tt_object *ev = tt_object_new(TT_OBJ_EVENT);
    if (!ev) { watch_discard(w); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return bad; }   /* not registered yet */
    ev->u.event.manual = true;
    __atomic_add_fetch(&ev->refs, 1, __ATOMIC_ACQ_REL);
    w->event = ev;
    tt_object *ev_rel = nullptr;
    int fd = -1;
    tt_dirwatch *dead_w = nullptr;
    pthread_mutex_lock(&dw_lock);
    watch_register_locked(w);
    __atomic_add_fetch(&notify_count, 1u, __ATOMIC_RELEASE);
    HANDLE h = nullptr;
    if (tt::try_alloc_probe(sizeof(decltype(notify_handles)::value_type) + sizeof(void *) * 4u + 64u))
        h = tt_handle_alloc(ev);
    if (h) notify_handles.emplace(ev, w);
    else {
        __atomic_sub_fetch(&notify_count, 1u, __ATOMIC_RELEASE);
        fd = watch_detach_locked(w, &ev_rel);
        dead_w = w;
    }
    pthread_mutex_unlock(&dw_lock);
    delete dead_w;
    if (fd >= 0) close(fd);
    if (ev_rel) tt_object_release(ev_rel);
    if (!h) { tt_object_release(ev); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return bad; }
    return h;
}
static WINAPI HANDLE tt_FindFirstChangeNotificationA(const char *path, BOOL subtree, DWORD filter)
{
    if (!path) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return (HANDLE)(LONG_PTR)-1; }
    std::string acopy;
    bool oom = false;
    if (!tt_peek_guest_astr(path, acopy, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return (HANDLE)(LONG_PTR)-1;
    }
    tt::A16 w(acopy.c_str());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return (HANDLE)(LONG_PTR)-1; }
    return tt_FindFirstChangeNotificationW(w.c_str(), subtree, filter);
}
static WINAPI BOOL tt_FindNextChangeNotification(HANDLE h)
{
    tt::Ref ev = tt::handle(h, TT_OBJ_EVENT);
    if (!ev) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    pthread_mutex_lock(&dw_lock);
    auto it = notify_handles.find(ev.get());
    if (it == notify_handles.end()) { pthread_mutex_unlock(&dw_lock); tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_dirwatch *w = it->second;
    if (w->again) w->again = false;   /* changed again since the last wait: stays signaled */
    else {
        w->signaled = false;
        tt_event_reset(w->event);
    }
    pthread_mutex_unlock(&dw_lock);
    return TRUE;
}
/* sync.cpp: last handle to a FindFirstChangeNotification event closed via CloseHandle */
void tt_dirwatch_event_last_close(tt_object *o)
{
    if (!o || !__atomic_load_n(&notify_count, __ATOMIC_ACQUIRE)) return;
    tt_object *ev = nullptr;
    int fd = -1;
    tt_dirwatch *dead_w = nullptr;
    pthread_mutex_lock(&dw_lock);
    auto it = notify_handles.find(o);
    if (it != notify_handles.end()) {
        dead_w = it->second;
        fd = watch_detach_locked(dead_w, &ev);
        notify_handles.erase(it);
        __atomic_sub_fetch(&notify_count, 1u, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&dw_lock);
    delete dead_w;
    if (fd >= 0) close(fd);
    if (ev) tt_object_release(ev);
}
static WINAPI BOOL tt_FindCloseChangeNotification(HANDLE h)
{
    tt::Ref ev_ref = tt::handle(h, TT_OBJ_EVENT);
    if (!ev_ref) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    pthread_mutex_lock(&dw_lock);
    bool is_notify = notify_handles.find(ev_ref.get()) != notify_handles.end();
    pthread_mutex_unlock(&dw_lock);
    if (!is_notify) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }

    if (!tt_handle_close_if(h, ev_ref.get())) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }

    if (__atomic_load_n(&ev_ref->handles, __ATOMIC_ACQUIRE) == 0)
        tt_dirwatch_event_last_close(ev_ref.get());
    return TRUE;
}

TT_EXPORTS("kernel32", dirwatch,
    TT_X(ReadDirectoryChangesW), TT_X(ReadDirectoryChangesExW), TT_X(FindFirstChangeNotificationW),
    TT_X(FindFirstChangeNotificationA), TT_X(FindNextChangeNotification), TT_X(FindCloseChangeNotification))
