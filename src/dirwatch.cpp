/*
 * Directory change notifications: ReadDirectoryChangesW and FindFirstChangeNotification on inotify.
 *
 *  - Every watched directory handle owns a tt_dirwatch with its own inotify fd (inotify hands
 *    the same watch descriptor to two watches of one directory, and the mask of the second would
 *    replace the first). One native thread epolls all of them.
 *  - Events between requests are buffered, as the kernel buffer of a Windows directory handle
 *    does; too many of them, or a request buffer too small for even one, completes with 0 bytes
 *    ("enumerate the directory again"), as on Windows.
 *  - A pending request completes through the OVERLAPPED (event, completion port) or as an APC
 *    to the thread that issued it (completion routine). CancelIo ends it with STATUS_CANCELLED,
 *    closing the handle with STATUS_CANCELLED as well.
 *  - bWatchSubtree watches every subdirectory, also ones created or moved in later.
 *  - Renames inside the tree pair IN_MOVED_FROM/IN_MOVED_TO into RENAMED_OLD/RENAMED_NEW; a move
 *    out of or into the tree is a REMOVED or an ADDED. The two events are neither queued atomically nor
 *    always adjacent (inotify(7)): see rename_barrier.
 *  - The watcher thread is native (no TEB): it only signals objects (tt_event_set), ports and APC queues.
 */
#include "titania.h"
#include "nt_io.h"
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <unistd.h>
#include <deque>
#include <map>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

typedef struct { ULONG_PTR Internal, InternalHigh; union { struct { DWORD Offset, OffsetHigh; }; void *Pointer; }; HANDLE hEvent; } OVERLAPPED_;
typedef void (WINAPI *dw_cb)(DWORD err, DWORD bytes, OVERLAPPED_ *ov);

enum : DWORD {
    NF_FILE_NAME = 1, NF_DIR_NAME = 2, NF_ATTRIBUTES = 4, NF_SIZE = 8, NF_LAST_WRITE = 0x10,
    NF_LAST_ACCESS = 0x20, NF_CREATION = 0x40, NF_SECURITY = 0x100,
    ACT_ADDED = 1, ACT_REMOVED = 2, ACT_MODIFIED = 3, ACT_RENAMED_OLD = 4, ACT_RENAMED_NEW = 5,
};
static const NTSTATUS ST_CANCELLED = (NTSTATUS)0xC0000120, ST_PENDING_ = 0x103, ST_NOTIFY_ENUM_DIR_ = 0x0000010C,
                      ST_DELETE_PENDING = (NTSTATUS)0xC0000056;
static const size_t MAX_BUFFERED = 64 << 10;   /* bytes of records kept between requests */
static const size_t MAX_SUBDIRS = 8192;
DWORD tt_ntstatus_to_dos_error(NTSTATUS s);   /* kernel32.cpp */

struct dw_req {
    void *buf = nullptr;
    DWORD len = 0;
    bool zero_buf = false;
    OVERLAPPED_ *ov = nullptr;
    dw_cb cb = nullptr;
    tt_object *thread = nullptr;   /* completion routine / NT APC target (reference) */
    uint64_t issuer = 0;           /* tt_issuer(): CancelIo cancels only the calling thread's requests */
    uint32_t *sync_done = nullptr;
    DWORD *sync_bytes = nullptr;
    NTSTATUS *sync_status = nullptr;
    /* NtNotifyChangeDirectoryFile direct async completion (zero temporary OVERLAPPED) */
    void *nt_iosb = nullptr;
    tt_object *nt_event = nullptr;
    void *nt_apc = nullptr;
    void *nt_apc_ctx = nullptr;
    uint32_t nt_gen = 0;
};

struct tt_dirwatch {
    uint64_t id;
    int ino = -1;
    std::string root;
    dev_t root_dev = 0; ino_t root_ino = 0;   /* the watched directory's identity (tt_dirwatch_root_removed) */
    bool subtree = false;
    DWORD filter = 0;
    std::unordered_map<int, std::string> wds;   /* watch descriptor -> path relative to root ("" = root) */
    std::deque<std::pair<DWORD, std::u16string>> queue;
    size_t queued_bytes = 0;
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
static int dw_completing = 0;   /* in-flight completions popped under dw_lock */
static __thread bool on_dw_watcher = false;
static pthread_mutex_t dw_drain_lock = PTHREAD_MUTEX_INITIALIZER; /* lock order: dw_drain_lock -> dw_lock */
static std::map<uint64_t, tt_dirwatch *> live;
static uint32_t live_count = 0;
static std::map<tt_object *, tt_dirwatch *> notify_handles;   /* FindFirstChangeNotification event objects */
static uint32_t notify_count = 0;
static uint64_t next_id = 1;
static int ep = -1;
static pthread_once_t once = PTHREAD_ONCE_INIT;

static DWORD rec_size(const std::u16string &n) { return (DWORD)((12 + n.size() * 2 + 3) & ~(size_t)3); }

static void add_watches(tt_dirwatch *w, const std::string &rel, int depth)
{
    std::string path = rel.empty() ? w->root : w->root + "/" + rel;
    uint32_t mask = IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO | IN_MODIFY | IN_ATTRIB |
                    IN_DELETE_SELF | IN_ONLYDIR | IN_EXCL_UNLINK | IN_DONT_FOLLOW;
    if (w->filter & NF_LAST_ACCESS) mask |= IN_ACCESS;
    int wd = inotify_add_watch(w->ino, path.c_str(), mask);
    if (wd < 0) return;
    w->wds[wd] = rel;
    if (!w->subtree || depth > 64 || w->wds.size() >= MAX_SUBDIRS) return;
    DIR *d = opendir(path.c_str());
    if (!d) return;
    while (dirent *e = readdir(d)) {
        if (e->d_name[0] == '.' && (!e->d_name[1] || (e->d_name[1] == '.' && !e->d_name[2]))) continue;
        bool dir = e->d_type == DT_DIR;
        if (e->d_type == DT_UNKNOWN) { struct stat st; dir = !fstatat(dirfd(d), e->d_name, &st, AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode); }
        if (dir) add_watches(w, rel.empty() ? std::string(e->d_name) : rel + "/" + e->d_name, depth + 1);
    }
    closedir(d);
}
static std::vector<std::pair<std::string, int>> watch_seed_dirs_unlocked(uint64_t id, const std::string &root, DWORD filter,
                                                                         std::vector<std::pair<std::string, int>> seeds)
{
    uint32_t mask = IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO | IN_MODIFY | IN_ATTRIB |
                    IN_DELETE_SELF | IN_ONLYDIR | IN_EXCL_UNLINK | IN_DONT_FOLLOW;
    if (filter & NF_LAST_ACCESS) mask |= IN_ACCESS;
    std::vector<std::pair<std::string, int>> next;
    for (auto &sd : seeds) {
        std::string cpath = sd.first.empty() ? root : root + "/" + sd.first;
        pthread_mutex_lock(&dw_lock);
        auto it = live.find(id);
        if (it == live.end() || !it->second->subtree || it->second->wds.size() >= MAX_SUBDIRS) {
            pthread_mutex_unlock(&dw_lock);
            return {};
        }
        tt_dirwatch *w = it->second;
        int wd = inotify_add_watch(w->ino, cpath.c_str(), mask);
        if (wd >= 0) w->wds[wd] = sd.first;
        pthread_mutex_unlock(&dw_lock);
        if (wd >= 0 && sd.second <= 64) next.push_back(std::move(sd));
    }
    return next;
}
/* scan subdirectories outside dw_lock; pair each inotify_add_watch + w->wds.emplace briefly under dw_lock
 * (re-verifying watch liveness via id) so watcher never stalls global dw_lock on recursive directory scans. */
static void add_subdirs_unlocked(uint64_t id, const std::string &root, DWORD filter,
                                 std::vector<std::pair<std::string, int>> stack, bool watch_seeds)
{
    uint32_t mask = IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO | IN_MODIFY | IN_ATTRIB |
                    IN_DELETE_SELF | IN_ONLYDIR | IN_EXCL_UNLINK | IN_DONT_FOLLOW;
    if (filter & NF_LAST_ACCESS) mask |= IN_ACCESS;
    if (watch_seeds) stack = watch_seed_dirs_unlocked(id, root, filter, std::move(stack));
    while (!stack.empty()) {
        auto [rel, depth] = std::move(stack.back());
        stack.pop_back();
        if (depth > 64) continue;
        std::string path = rel.empty() ? root : root + "/" + rel;
        std::vector<std::string> subdirs;
        if (DIR *d = opendir(path.c_str())) {
            while (dirent *e = readdir(d)) {
                if (e->d_name[0] == '.' && (!e->d_name[1] || (e->d_name[1] == '.' && !e->d_name[2]))) continue;
                bool dir = e->d_type == DT_DIR;
                if (e->d_type == DT_UNKNOWN) {
                    struct stat st;
                    dir = !fstatat(dirfd(d), e->d_name, &st, AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode);
                }
                if (dir) subdirs.push_back(rel.empty() ? std::string(e->d_name) : rel + "/" + e->d_name);
            }
            closedir(d);
        }
        for (const std::string &crel : subdirs) {
            std::string cpath = root + "/" + crel;
            pthread_mutex_lock(&dw_lock);
            auto it = live.find(id);
            if (it == live.end() || !it->second->subtree || it->second->wds.size() >= MAX_SUBDIRS) {
                pthread_mutex_unlock(&dw_lock);
                return;
            }
            tt_dirwatch *w = it->second;
            int wd = inotify_add_watch(w->ino, cpath.c_str(), mask);
            /* a known descriptor under another path: the directory was moved here before its parent was watched */
            bool changed = wd >= 0 && std::exchange(w->wds[wd], crel) != crel;
            pthread_mutex_unlock(&dw_lock);
            if (changed && depth + 1 <= 64) stack.emplace_back(crel, depth + 1);
        }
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
    uint32_t *sync_done = nullptr;
    DWORD *sync_bytes = nullptr;
    NTSTATUS *sync_status = nullptr;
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
        /* If completing an overlapped or event-less NT request on the watcher thread, pin owner before
         * dropping dw_lock. If owner's refcount already reached 0, tt_dirwatch_destroy is about to cancel. */
        bool want_sig = (((r.nt_iosb && !r.nt_event) || (r.nt_gen && !r.nt_iosb)) && w->owner != nullptr);
        bool want_port = (r.nt_iosb && !r.nt_apc && r.nt_apc_ctx && w->owner != nullptr);
        bool pinned = false;
        if (take_owner_ref && !r.sync_done && w->owner && ((!(r.cb && r.thread) && r.ov) || want_sig || want_port)) {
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
                size_t i = 0;
                for (; i < w->queue.size(); i++) {
                    const auto &[act, name] = w->queue[i];
                    (void)act;
                    DWORD off = (used + 3u) & ~3u;
                    DWORD raw_sz = (DWORD)(12 + name.size() * 2);
                    if (off + raw_sz > r.len) break;
                    used = off + raw_sz;
                }
                if (i == 0) {
                    used = 0;
                    enum_dir = true;
                    w->queue.clear();
                    w->queued_bytes = 0;
                } else {
                    staged.assign(used, 0);
                    BYTE *b = staged.data();
                    DWORD *prev_next = nullptr;
                    DWORD cur = 0;
                    for (size_t k = 0; k < i; k++) {
                        const auto &[act, name] = w->queue.front();
                        DWORD off = (cur + 3u) & ~3u;
                        DWORD raw_sz = (DWORD)(12 + name.size() * 2);
                        DWORD *rec = (DWORD *)(b + off);
                        if (prev_next) *prev_next = (DWORD)((BYTE *)rec - (BYTE *)prev_next);
                        rec[0] = 0; rec[1] = act; rec[2] = (DWORD)(name.size() * 2);
                        memcpy(rec + 3, name.data(), name.size() * 2);
                        prev_next = rec;
                        cur = off + raw_sz;
                        DWORD rsz = rec_size(name);
                        w->queued_bytes = w->queued_bytes > rsz ? w->queued_bytes - rsz : 0;
                        w->queue.pop_front();
                    }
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
static WINAPI void apc_tramp(ULONG_PTR p) { apc_args *a = (apc_args *)p; a->cb(a->err, a->bytes, a->ov); free(a); }

struct nt_io_apc_args { void (WINAPI *apc)(void *, void *, ULONG); void *ctx; void *iosb; };
static WINAPI void nt_io_apc_tramp(ULONG_PTR p)
{
    nt_io_apc_args *a = (nt_io_apc_args *)p;
    a->apc(a->ctx, a->iosb, 0);
    free(a);
}

/* detach one request under dw_lock; guest buffer copies & completions run outside dw_lock via complete_unlocked */
static dw_completion finish_req_locked(tt_object *owner, dw_req &r, NTSTATUS status, DWORD bytes,
                                       bool owner_pinned, bool signal_owner, bool sync_success,
                                       std::vector<uint8_t> data)
{
    dw_completion comp;
    if (r.sync_done) {
        comp.has = true;
        comp.owner = owner;
        comp.owner_ref = owner_pinned && owner != nullptr;
        comp.thread = r.thread;
        comp.status = status;
        comp.bytes = bytes;
        comp.buf = r.buf;
        comp.data = std::move(data);
        comp.sync_done = r.sync_done;
        comp.sync_bytes = r.sync_bytes;
        comp.sync_status = r.sync_status;
        r.sync_done = nullptr;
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
    if (!c.data.empty()) {
        if (!c.buf || !tt_poke_copy(c.buf, c.data.data(), c.data.size())) {
            c.status = ST_NOTIFY_ENUM_DIR_;
            c.bytes = 0;
        }
    }
    if (c.sync_done) {
        *c.sync_bytes = c.bytes;
        *c.sync_status = c.status;
        __atomic_store_n(c.sync_done, 1, __ATOMIC_RELEASE);
        syscall(SYS_futex, c.sync_done, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
        return;
    }
    if (c.nt_iosb) {
        struct NT_IOSB_ { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; };
        tt_object *port = !c.nt_apc && c.nt_apc_ctx && c.owner && !(c.sync_success && (c.owner->port_flags & 1)) ? c.owner->port : nullptr;
        ULONG_PTR port_key = port ? c.owner->port_key : 0;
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
        if (c.nt_apc && c.thread && !__atomic_load_n(&c.thread->u.thread.t->finished, __ATOMIC_ACQUIRE)) {
            nt_io_apc_args *a = (nt_io_apc_args *)malloc(sizeof *a);
            if (a) {
                *a = { (void (WINAPI *)(void *, void *, ULONG))c.nt_apc, c.nt_apc_ctx, c.nt_iosb };
                tt_queue_apc(c.thread->u.thread.t, nt_io_apc_tramp, (ULONG_PTR)a, tt_apc_drop_free);
            }
        } else if (port) {
            tt_iocp_post(port, port_key, c.nt_apc_ctx, (DWORD)c.status, c.bytes);
        }
    } else if (c.cb && c.thread) {
        if (c.ov && tt_mem_writable(c.ov, sizeof(OVERLAPPED_))) {
            c.ov->InternalHigh = c.bytes;
            __atomic_store_n(&c.ov->Internal, (ULONG_PTR)c.status, __ATOMIC_SEQ_CST);
            tt_ov_wake_if_needed(c.ov);
        }
        if (!__atomic_load_n(&c.thread->u.thread.t->finished, __ATOMIC_ACQUIRE)) {
            apc_args *a = (apc_args *)malloc(sizeof *a);
            if (a) {
                *a = { c.cb, (LONG)c.status < 0 ? tt_ntstatus_to_dos_error(c.status) : 0u, c.bytes, c.ov };
                tt_queue_apc(c.thread->u.thread.t, apc_tramp, (ULONG_PTR)a, tt_apc_drop_free);
            }
        }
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
static void complete_all_unlocked(std::vector<dw_completion> &comps)
{
    if (comps.empty()) return;
    for (auto &c : comps) complete_unlocked(c);
    pthread_mutex_lock(&dw_lock);
    dw_completing--;
    pthread_cond_broadcast(&dw_cond);
    pthread_mutex_unlock(&dw_lock);
    /* release refs after clearing dw_completing so dropping c.owner cannot re-enter destroy while counted */
    for (const auto &c : comps) {
        if (c.thread) tt_object_release(c.thread);
        if (c.owner_ref && c.owner) tt_object_release(c.owner);
    }
}
static void wait_completing_unlocked()
{
    if (on_dw_watcher) return;
    static BOOLEAN (WINAPI *shutdown_in_progress)(void) =
        (BOOLEAN (WINAPI *)(void))tt_builtin_lookup("ntdll", "RtlDllShutdownInProgress");
    if (shutdown_in_progress && shutdown_in_progress()) return;
    pthread_mutex_lock(&dw_lock);
    while (dw_completing > 0) pthread_cond_wait(&dw_cond, &dw_lock);
    pthread_mutex_unlock(&dw_lock);
}

static void signal_locked(tt_dirwatch *w)
{
    if (w->signaled) { w->again = true; return; }
    w->signaled = true;
    tt_event_set(w->event);
}

static void push_locked(tt_dirwatch *w, DWORD act, DWORD need, const std::string &rel, const char *name)
{
    if (!(w->filter & need)) return;
    if (w->event) { signal_locked(w); return; }
    std::string p = rel.empty() ? std::string(name) : rel + "/" + name;
    tt::U16 u(p.c_str());
    std::u16string s((const char16_t *)u.c_str());
    for (auto &c : s) if (c == u'/') c = u'\\';
    if (w->overflow) return;
    DWORD sz = rec_size(s);
    if (w->queued_bytes + sz > MAX_BUFFERED) { w->overflow = true; w->queue.clear(); w->queued_bytes = 0; return; }
    /* a file written in many small pieces: one MODIFIED is enough */
    if (act == ACT_MODIFIED && !w->queue.empty() && w->queue.back().first == ACT_MODIFIED && w->queue.back().second == s) return;
    w->queue.emplace_back(act, std::move(s));
    w->queued_bytes += sz;
}

/* events read from an inotify fd but not handled yet: from an IN_MOVED_FROM whose IN_MOVED_TO is not there on */
struct dw_held {
    std::vector<char> ev;
    size_t settled = 0;   /* events before this offset in directory settled_wd: their rename has ended */
    int settled_wd = -1;
    std::string dir;      /* directory of the IN_MOVED_FROM at the front */
};

/* The kernel queues both events of a rename while it holds the parent directory's lock, which getdents takes too:
 * once this returns, the IN_MOVED_TO is in the queue, or the target is not watched. No lock of ours that a
 * request needs is held. If the directory is gone (renamed itself), the caller reports REMOVED and ADDED. */
static void rename_barrier(const std::string &dir)
{
    int fd;
    do { fd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return;
    alignas(8) char ent[512];
    while (syscall(SYS_getdents64, fd, ent, sizeof ent) < 0 && errno == EINTR) {}
    close(fd);
}

/* handles h->ev up to an IN_MOVED_FROM that may still get its IN_MOVED_TO, and keeps the rest (order is kept) */
static void handle_events(tt_dirwatch *w, dw_held *h, std::vector<dw_completion> *comps,
                          std::vector<std::pair<std::string, int>> *new_dirs)
{
    char *buf = h->ev.data();
    const size_t n = h->ev.size();
    size_t off = 0;
    std::unordered_map<uint32_t, inotify_event *> moved_to;   /* by cookie: other threads' events may lie between a pair */
    for (size_t o = 0; o < n;) {
        auto *e = (inotify_event *)(buf + o);
        o += sizeof *e + e->len;
        if (e->mask & IN_MOVED_TO) moved_to[e->cookie] = e;
    }
    while (off < n) {
        const size_t start = off;
        auto *e = (inotify_event *)(buf + off);
        off += sizeof *e + e->len;
        auto it = w->wds.find(e->wd);
        if (e->mask & IN_IGNORED) { if (it != w->wds.end()) w->wds.erase(it); continue; }
        if (e->mask & IN_Q_OVERFLOW) { if (w->event) signal_locked(w); else { w->overflow = true; w->queue.clear(); w->queued_bytes = 0; } continue; }
        if ((e->mask & IN_DELETE_SELF) && it != w->wds.end()) {
            if (w->event) signal_locked(w);
            else if (it->second.empty()) w->deleted = true;   /* the root, not a subdirectory */
            continue;
        }
        if (it == w->wds.end() || !e->len) continue;
        const std::string rel = it->second;
        bool dir = e->mask & IN_ISDIR;
        DWORD name_bit = dir ? NF_DIR_NAME : NF_FILE_NAME;
        if (e->mask & IN_CREATE) {
            push_locked(w, ACT_ADDED, name_bit, rel, e->name);
            if (dir && w->subtree) new_dirs->emplace_back(rel.empty() ? std::string(e->name) : rel + "/" + e->name, 1);
        } else if (e->mask & IN_DELETE) push_locked(w, ACT_REMOVED, name_bit, rel, e->name);
        else if (e->mask & IN_MOVED_FROM) {
            /* paired with its IN_MOVED_TO when the target is in the tree */
            auto to_it = moved_to.find(e->cookie);
            inotify_event *nx = to_it == moved_to.end() ? nullptr : to_it->second;
            if (!nx && !(start < h->settled && e->wd == h->settled_wd)) {
                h->dir = rel.empty() ? w->root : w->root + "/" + rel;
                h->settled_wd = e->wd;
                off = start;
                break;
            }
            std::string from = rel.empty() ? std::string(e->name) : rel + "/" + e->name;
            if (nx && w->wds.count(nx->wd) && nx->len) {
                push_locked(w, ACT_RENAMED_OLD, name_bit, rel, e->name);
                push_locked(w, ACT_RENAMED_NEW, name_bit, w->wds[nx->wd], nx->name);
                if (dir && w->subtree) {   /* the old watches keep their (stale) relative paths: rewatch */
                    std::string to = w->wds[nx->wd].empty() ? std::string(nx->name) : w->wds[nx->wd] + "/" + nx->name;
                    for (auto &kv : w->wds)
                        if (kv.second == from || !kv.second.compare(0, from.size() + 1, from + "/")) kv.second = to + kv.second.substr(from.size());
                }
                nx->mask = 0;   /* reported */
            } else {
                push_locked(w, ACT_REMOVED, name_bit, rel, e->name);
                if (dir) {   /* no longer in the tree: its changes are not either */
                    for (auto k = w->wds.begin(); k != w->wds.end();) {
                        if (k->second != from && k->second.compare(0, from.size() + 1, from + "/")) { ++k; continue; }
                        inotify_rm_watch(w->ino, k->first);
                        k = w->wds.erase(k);
                    }
                }
            }
        } else if (e->mask & IN_MOVED_TO) {
            push_locked(w, ACT_ADDED, name_bit, rel, e->name);
            if (dir && w->subtree) new_dirs->emplace_back(rel.empty() ? std::string(e->name) : rel + "/" + e->name, 1);
        } else if (e->mask & IN_MODIFY) push_locked(w, ACT_MODIFIED, NF_SIZE | NF_LAST_WRITE, rel, e->name);
        else if (e->mask & IN_ATTRIB) push_locked(w, ACT_MODIFIED, NF_ATTRIBUTES | NF_SECURITY | NF_LAST_WRITE, rel, e->name);
        else if ((e->mask & IN_ACCESS) && !dir) push_locked(w, ACT_MODIFIED, NF_LAST_ACCESS, rel, e->name);
    }
    h->ev.erase(h->ev.begin(), h->ev.begin() + (ptrdiff_t)off);
    h->settled = h->ev.size();
    deliver_locked(w, comps, true);
}

static void drain_watch_by_id(uint64_t id, char *buf, size_t bufsz)
{
    dw_held held;
    std::vector<std::pair<std::string, int>> scan_dirs;
    std::string wroot;
    DWORD wfilter = 0;
    pthread_mutex_lock(&dw_drain_lock);
    for (;;) {
        std::vector<dw_completion> comps;
        std::vector<std::pair<std::string, int>> new_dirs;
        pthread_mutex_lock(&dw_lock);
        auto it = live.find(id);
        if (it != live.end()) {
            tt_dirwatch *w = it->second;
            for (;;) {
                ssize_t r = read(w->ino, buf, bufsz);
                if (r < 0 && errno == EINTR) continue;
                if (r <= 0) break;
                held.ev.insert(held.ev.end(), buf, buf + r);
            }
            if (!held.ev.empty()) handle_events(w, &held, &comps, &new_dirs);
            if (!new_dirs.empty()) { wroot = w->root; wfilter = w->filter; }
        } else held.ev.clear();   /* closed meanwhile */
        if (!comps.empty()) dw_completing++;
        pthread_mutex_unlock(&dw_lock);
        /* Watch the immediate new dir(s) first (O(1), non-recursive) so a caller woken by comp can
         * immediately create files inside the new dir without racing inotify_add_watch, then complete
         * comp promptly BEFORE performing any recursive opendir/readdir subtree traversal. */
        if (!new_dirs.empty()) {
            new_dirs = watch_seed_dirs_unlocked(id, wroot, wfilter, std::move(new_dirs));
            scan_dirs.insert(scan_dirs.end(), new_dirs.begin(), new_dirs.end());
        }
        complete_all_unlocked(comps);
        if (held.ev.empty()) break;
        rename_barrier(held.dir);
    }
    pthread_mutex_unlock(&dw_drain_lock);
    if (!scan_dirs.empty()) add_subdirs_unlocked(id, wroot, wfilter, std::move(scan_dirs), false);
}

/* file_path.cpp: RemoveDirectory removed (dev, ino). inotify reports nothing for it while the watching handle keeps the
 * directory open (IN_DELETE_SELF comes at the last close), so the remover completes the pending notifies itself.
 * shortcut: a removal by another process or by a POSIX disposition is not seen; route those here when an app needs it. */
void tt_dirwatch_root_removed(dev_t dev, ino_t ino)
{
    if (!__atomic_load_n(&live_count, __ATOMIC_RELAXED)) return;
    std::vector<dw_completion> comps;
    pthread_mutex_lock(&dw_lock);
    for (auto &kv : live) {
        tt_dirwatch *w = kv.second;
        if (w->event || w->root_dev != dev || w->root_ino != ino) continue;
        w->deleted = true;
        deliver_locked(w, &comps, true);
    }
    if (!comps.empty()) dw_completing++;
    pthread_mutex_unlock(&dw_lock);
    complete_all_unlocked(comps);
}

extern "C" void tt_dirwatch_flush(void)
{
    if (!__atomic_load_n(&live_count, __ATOMIC_RELAXED)) return;
    std::vector<uint64_t> ids;
    pthread_mutex_lock(&dw_lock);
    ids.reserve(live.size());
    for (const auto &kv : live) ids.push_back(kv.first);
    pthread_mutex_unlock(&dw_lock);
    if (ids.empty()) return;
    alignas(inotify_event) char buf[4096];
    for (uint64_t id : ids) drain_watch_by_id(id, buf, sizeof buf);
}

static void *watcher(void *)
{
    on_dw_watcher = true;
    alignas(inotify_event) char buf[16384];
    for (;;) {
        epoll_event evs[16];
        int n;
        do { n = epoll_wait(ep, evs, 16, -1); } while (n < 0 && errno == EINTR);
        for (int i = 0; i < n; i++) drain_watch_by_id(evs[i].data.u64, buf, sizeof buf);
    }
    return nullptr;
}
static void start()
{
    ep = epoll_create1(EPOLL_CLOEXEC);
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&a, 256 << 10);
    pthread_create(&t, &a, watcher, nullptr);
    pthread_attr_destroy(&a);
}

/* build a watch tree outside dw_lock (may recurse up to MAX_SUBDIRS dirs) */
static tt_dirwatch *watch_build(const char *root, bool subtree, DWORD filter)
{
    pthread_once(&once, start);
    int ino = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ino < 0) return nullptr;
    tt_dirwatch *w = new (std::nothrow) tt_dirwatch();
    if (!w) { close(ino); return nullptr; }
    w->ino = ino; w->root = root; w->subtree = subtree; w->filter = filter;
    struct stat st;
    if (!stat(root, &st)) { w->root_dev = st.st_dev; w->root_ino = st.st_ino; }
    add_watches(w, "", 0);
    if (w->wds.empty()) { close(ino); delete w; return nullptr; }
    return w;
}
/* attach a built watch to epoll and live map (dw_lock held) */
static void watch_register_locked(tt_dirwatch *w)
{
    w->id = next_id++;
    live[w->id] = w;
    __atomic_add_fetch(&live_count, 1u, __ATOMIC_RELEASE);
    epoll_event e = {}; e.events = EPOLLIN; e.data.u64 = w->id;
    epoll_ctl(ep, EPOLL_CTL_ADD, w->ino, &e);
}
static void watch_free_locked(tt_dirwatch *w, std::vector<dw_completion> *comps, tt_object **ev_out = nullptr)
{
    for (auto &r : w->reqs) {
        dw_completion c = finish_req_locked(w->owner, r, ST_CANCELLED, 0, false, false);
        if (c.has) comps->push_back(c);
    }
    w->reqs.clear();
    if (live.erase(w->id)) __atomic_sub_fetch(&live_count, 1u, __ATOMIC_RELEASE);
    epoll_ctl(ep, EPOLL_CTL_DEL, w->ino, nullptr);
    close(w->ino);
    if (ev_out) *ev_out = w->event;
    else if (w->event) tt_object_release(w->event);
    delete w;
}

/* file.cpp: the directory handle's object goes away */
void tt_dirwatch_destroy(tt_object *o)
{
    std::vector<dw_completion> comps;
    tt_object *ev = nullptr;
    bool had_watch = false;
    pthread_mutex_lock(&dw_lock);
    if (o->u.file.watch) { had_watch = true; watch_free_locked(o->u.file.watch, &comps, &ev); }
    o->u.file.watch = nullptr;
    if (!comps.empty()) dw_completing++;
    pthread_mutex_unlock(&dw_lock);
    complete_all_unlocked(comps);
    if (ev) tt_object_release(ev);
    if (had_watch) wait_completing_unlocked();
}
/* cancel w's requests that match (dw_lock held) */
template <class F> static bool cancel_reqs_locked(tt_dirwatch *w, std::vector<dw_completion> *comps, F match, bool pin_owner = false)
{
    bool hit = false;
    for (auto it = w->reqs.begin(); it != w->reqs.end(); ) {
        if (!match(*it)) { ++it; continue; }
        bool pinned = false;
        if (pin_owner && w->owner) {
            if (!tt_object_try_ref(w->owner)) return hit; /* owner refs == 0: tt_dirwatch_destroy is about to cancel */
            pinned = true;
        }
        hit = true;
        bool sig = (((it->nt_iosb && !it->nt_event) || (it->nt_gen && !it->nt_iosb)) && w->owner != nullptr);
        dw_completion c = finish_req_locked(w->owner, *it, ST_CANCELLED, 0, pinned, sig);
        if (c.has) comps->push_back(c);
        it = w->reqs.erase(it);
    }
    return hit;
}
/* iocp.cpp: CancelIo/CancelIoEx (ov NULL: all) and the last CloseHandle. A synchronous request too (bug: never
 * reached, its thread slept until the tree changed). shortcut: Windows' CloseHandle would block until a
 * synchronous request completes; ending it (995) is the choice that cannot hang. */
bool tt_dirwatch_cancel(tt_object *o, void *ov, tt_thread *only)
{
    std::vector<dw_completion> comps;
    bool hit = false;
    bool had_watch = false;
    pthread_mutex_lock(&dw_lock);
    if (tt_dirwatch *w = o->u.file.watch) {
        had_watch = true;
        hit = cancel_reqs_locked(w, &comps, [&](const dw_req &r) {
            return (!ov || ov == (void *)r.ov || ov == r.nt_iosb) && (!only || r.issuer == only->serial);
        });
    }
    if (!comps.empty()) dw_completing++;
    pthread_mutex_unlock(&dw_lock);
    complete_all_unlocked(comps);
    if (had_watch) wait_completing_unlocked();
    return hit;
}
/* iocp.cpp: CancelSynchronousIo / NtCancelSynchronousIoFile: the synchronous requests a thread (serial) waits in */
bool tt_dirwatch_cancel_sync(uint64_t serial)
{
    if (!serial || !__atomic_load_n(&live_count, __ATOMIC_ACQUIRE)) return false;
    std::vector<dw_completion> comps;
    bool hit = false;
    pthread_mutex_lock(&dw_lock);
    for (auto &e : live)
        hit |= cancel_reqs_locked(e.second, &comps, [&](const dw_req &r) { return r.sync_done && r.issuer == serial; }, true);
    if (!comps.empty()) dw_completing++;
    pthread_mutex_unlock(&dw_lock);
    complete_all_unlocked(comps);
    return hit;
}
void tt_dirwatch_thread_gone(tt_thread *t)
{
    if (!t || !t->serial || !__atomic_load_n(&live_count, __ATOMIC_ACQUIRE)) return;
    uint64_t serial = t->serial;
    std::vector<dw_completion> comps;
    pthread_mutex_lock(&dw_lock);
    for (auto &e : live)
        cancel_reqs_locked(e.second, &comps, [&](const dw_req &r) { return r.issuer == serial; }, true);
    if (!comps.empty()) dw_completing++;
    pthread_mutex_unlock(&dw_lock);
    complete_all_unlocked(comps);
    wait_completing_unlocked();
}

static std::string dir_path(tt_object *o)
{
    char link[64], p[PATH_MAX];
    snprintf(link, sizeof link, "/proc/self/fd/%d", o->u.file.fd);
    ssize_t n = readlink(link, p, sizeof p - 1);
    if (n > 0) { p[n] = 0; return p; }
    tt::Malloc<char> fp(tt_file_path_dup(o));
    return fp ? std::string(fp.get()) : "";
}

static WINAPI BOOL tt_ReadDirectoryChangesW(HANDLE h, void *buf, DWORD len, BOOL subtree, DWORD filter, DWORD *ret,
                                            OVERLAPPED_ *ov, dw_cb cb)
{
    if (!filter || (filter & ~0x17Fu)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* STATUS_DATATYPE_MISALIGNMENT from the buffer probe (Win11 26100) */
    if (len && ((uintptr_t)buf & 3)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (len && (!buf || !tt_mem_writable(buf, len))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (ov && !tt_mem_writable(ov, sizeof(OVERLAPPED_))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!ov && ret && !tt_mem_writable(ret, sizeof(DWORD))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    if (!o || o->u.file.fd < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!o->u.file.is_dir) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* a file: STATUS_INVALID_PARAMETER (Win11 26100) */
    {
        DWORD acc = tt_handle_access(h);
        if (acc && !(acc & 1 /* FILE_LIST_DIRECTORY */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    }
    uint32_t done = 0; DWORD sbytes = 0; NTSTATUS sstatus = 0;
    std::vector<dw_completion> comps;
    tt_dirwatch *discard = nullptr;
    pthread_mutex_lock(&dw_lock);
    tt_dirwatch *w = o->u.file.watch;
    if (!w) {
        pthread_mutex_unlock(&dw_lock);
        std::string root = dir_path(o.get());
        tt_dirwatch *nw = watch_build(root.c_str(), subtree, filter);
        if (!nw) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        pthread_mutex_lock(&dw_lock);
        w = o->u.file.watch;
        if (!w) {
            nw->owner = o.get();
            nw->zero_buf = (len == 0);
            watch_register_locked(nw);
            o->u.file.watch = nw;
            w = nw;
        } else {
            discard = nw;
        }
    }
    dw_req r;
    r.buf = buf; r.len = len; r.zero_buf = (len == 0); r.ov = ov; r.issuer = tt_issuer();
    if (!ov) { r.sync_done = &done; r.sync_bytes = &sbytes; r.sync_status = &sstatus; }
    else {
        if (!cb) {
            tt_overlapped_start(ov);
            if (!ov->hEvent) {
                if (++w->nt_gen == 0) w->nt_gen = 1;
                r.nt_gen = w->nt_gen;
                tt_obj_lock(o.get());
                __atomic_store_n(&o->nt_busy, r.nt_gen, __ATOMIC_RELEASE);
                tt_obj_unlock(o.get());
            }
        }
        __atomic_store_n(&ov->Internal, (ULONG_PTR)ST_PENDING_, __ATOMIC_RELEASE);
        tt_object *th = tt_current()->handle_obj;
        if (cb && th) { r.cb = cb; r.thread = th; __atomic_add_fetch(&th->refs, 1, __ATOMIC_ACQ_REL); }
    }
    w->reqs.push_back(r);
    deliver_locked(w, &comps, false);
    if (!comps.empty()) dw_completing++;
    pthread_mutex_unlock(&dw_lock);
    if (discard) { close(discard->ino); delete discard; }
    complete_all_unlocked(comps);
    if (ov) return TRUE;   /* pending or already completed: the result arrives through the OVERLAPPED */
    while (!__atomic_load_n(&done, __ATOMIC_ACQUIRE)) syscall(SYS_futex, &done, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
    if ((LONG)sstatus < 0) { tt_set_last_nt_error(sstatus); return FALSE; }   /* 995, 5 (deleted) */
    if (ret && tt_mem_writable(ret, sizeof *ret)) *ret = sbytes;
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
    tt::Ref o = tt::handle(h, 0);
    if (!o) return (NTSTATUS)0xC0000008;
    if (o->type != TT_OBJ_FILE || o->u.file.fd < 0) return (NTSTATUS)0xC0000024;
    if (!o->u.file.is_dir) return (NTSTATUS)0xC000000D;
    {
        DWORD acc = tt_handle_access(h);
        if (acc && !(acc & 1 /* FILE_LIST_DIRECTORY */)) return (NTSTATUS)0xC0000022;
    }
    if (!filter || (filter & ~0x17Fu)) return (NTSTATUS)0xC000000D;
    tt::Ref ev_ref;
    if (event) {
        LONG_PTR evv = (LONG_PTR)event;
        if (evv == -1 || evv == -2 || evv == -4 || evv == -5 || evv == -6) return (NTSTATUS)0xC0000024;
        ev_ref = tt::handle(event, 0);
        if (!ev_ref) return (NTSTATUS)0xC0000008;
        if (ev_ref->type != TT_OBJ_EVENT) return (NTSTATUS)0xC0000024;
        DWORD ea = tt_handle_access(event);
        if (ea && !(ea & 0x2 /* EVENT_MODIFY_STATE */)) return (NTSTATUS)0xC0000022;
    }

    if (apc && o->port) return (NTSTATUS)0xC000000D;
    bool async = o->u.file.overlapped;
    uint32_t done = 0; DWORD sbytes = 0; NTSTATUS sstatus = 0;
    std::vector<dw_completion> comps;
    tt_dirwatch *discard = nullptr;
    pthread_mutex_lock(&dw_lock);
    tt_dirwatch *w = o->u.file.watch;
    if (!w) {
        pthread_mutex_unlock(&dw_lock);
        std::string root = dir_path(o.get());
        tt_dirwatch *nw = watch_build(root.c_str(), subtree != 0, filter);
        if (!nw) return (NTSTATUS)0xC0000017;
        pthread_mutex_lock(&dw_lock);
        w = o->u.file.watch;
        if (!w) {
            nw->owner = o.get();
            nw->zero_buf = (len == 0);
            watch_register_locked(nw);
            o->u.file.watch = nw;
            w = nw;
        } else {
            discard = nw;
        }
    }
    dw_req r;
    r.buf = buf; r.len = len; r.zero_buf = (len == 0); r.issuer = tt_issuer();
    if (!async) {
        if (ev_ref) tt_event_reset(ev_ref.get());
        r.sync_done = &done; r.sync_bytes = &sbytes; r.sync_status = &sstatus;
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
    deliver_locked(w, &comps, false);
    if (!comps.empty()) dw_completing++;
    pthread_mutex_unlock(&dw_lock);
    if (discard) { close(discard->ino); delete discard; }
    complete_all_unlocked(comps);
    if (async) {
        for (const auto &c : comps) if (c.nt_iosb == iosb) return c.status;
        return ST_PENDING_;
    }
    while (!__atomic_load_n(&done, __ATOMIC_ACQUIRE))
        syscall(SYS_futex, &done, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
    if (tt_mem_writable(iosb, sizeof(NT_IOSB_))) {
        tt_ov_store(iosb, (DWORD)sstatus, sbytes);
        tt_ov_wake_if_needed(iosb);
    }
    if (ev_ref && ((ULONG)sstatus >> 30) != 3) tt_event_set(ev_ref.get());
    if (apc && !o->port && ((ULONG)sstatus >> 30) != 3) {
        extern void tt_nt_queue_apc(tt_thread *t, void *fn, void *ctx, void *iosb);
        tt_nt_queue_apc(tt_current(), apc, apc_ctx, iosb);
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
    tt::U8 p(path);
    char *up = tt_win_to_unix(p.c_str());
    struct stat st;
    if (!up || stat(up, &st)) {
        DWORD err = up ? tt_path_error(up, errno) : ERROR_PATH_NOT_FOUND;
        free(up);
        tt_set_last_error(err);
        return bad;
    }
    if (!S_ISDIR(st.st_mode)) { free(up); tt_set_last_error(267 /* ERROR_DIRECTORY */); return bad; }
    tt_dirwatch *w = watch_build(up, subtree, filter);
    free(up);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return bad; }
    tt_object *ev = tt_object_new(TT_OBJ_EVENT);
    if (!ev) { close(w->ino); delete w; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return bad; }   /* not registered yet */
    ev->u.event.manual = true;
    __atomic_add_fetch(&ev->refs, 1, __ATOMIC_ACQ_REL);
    w->event = ev;
    std::vector<dw_completion> comps;
    tt_object *ev_rel = nullptr;
    pthread_mutex_lock(&dw_lock);
    watch_register_locked(w);
    __atomic_add_fetch(&notify_count, 1u, __ATOMIC_RELEASE);
    HANDLE h = tt_handle_alloc(ev);
    if (h) notify_handles[ev] = w;
    else {
        __atomic_sub_fetch(&notify_count, 1u, __ATOMIC_RELEASE);
        watch_free_locked(w, &comps, &ev_rel);
    }
    if (!comps.empty()) dw_completing++;
    pthread_mutex_unlock(&dw_lock);
    complete_all_unlocked(comps);
    if (ev_rel) tt_object_release(ev_rel);
    if (!h) { tt_object_release(ev); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return bad; }
    return h;
}
static WINAPI HANDLE tt_FindFirstChangeNotificationA(const char *path, BOOL subtree, DWORD filter)
{
    if (!path) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return (HANDLE)(LONG_PTR)-1; }
    tt::A16 w(path);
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
    std::vector<dw_completion> comps;
    tt_object *ev = nullptr;
    pthread_mutex_lock(&dw_lock);
    auto it = notify_handles.find(o);
    if (it != notify_handles.end()) {
        watch_free_locked(it->second, &comps, &ev);
        notify_handles.erase(it);
        __atomic_sub_fetch(&notify_count, 1u, __ATOMIC_RELEASE);
    }
    if (!comps.empty()) dw_completing++;
    pthread_mutex_unlock(&dw_lock);
    complete_all_unlocked(comps);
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
