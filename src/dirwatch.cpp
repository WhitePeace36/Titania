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
 *    out of or into the tree is a REMOVED or an ADDED.
 *  - The watcher thread is native (no TEB): it only signals objects (tt_event_set), ports and APC queues.
 */
#include "titania.h"
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <unistd.h>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

typedef struct { ULONG_PTR Internal, InternalHigh; union { struct { DWORD Offset, OffsetHigh; }; void *Pointer; }; HANDLE hEvent; } OVERLAPPED_;
typedef void (WINAPI *dw_cb)(DWORD err, DWORD bytes, OVERLAPPED_ *ov);

enum : DWORD {
    NF_FILE_NAME = 1, NF_DIR_NAME = 2, NF_ATTRIBUTES = 4, NF_SIZE = 8, NF_LAST_WRITE = 0x10,
    NF_LAST_ACCESS = 0x20, NF_CREATION = 0x40, NF_SECURITY = 0x100,
    ACT_ADDED = 1, ACT_REMOVED = 2, ACT_MODIFIED = 3, ACT_RENAMED_OLD = 4, ACT_RENAMED_NEW = 5,
};
static const NTSTATUS ST_CANCELLED = (NTSTATUS)0xC0000120, ST_PENDING_ = 0x103;
static const size_t MAX_BUFFERED = 64 << 10;   /* bytes of records kept between requests */
static const size_t MAX_SUBDIRS = 8192;

struct tt_dirwatch {
    uint64_t id;
    int ino = -1;
    std::string root;
    bool subtree = false;
    DWORD filter = 0;
    std::unordered_map<int, std::string> wds;   /* watch descriptor -> path relative to root ("" = root) */
    std::vector<std::pair<DWORD, std::u16string>> queue;
    size_t queued_bytes = 0;
    bool overflow = false;
    /* the outstanding ReadDirectoryChangesW */
    bool req = false;
    void *buf = nullptr; DWORD len = 0;
    OVERLAPPED_ *ov = nullptr; dw_cb cb = nullptr;
    tt_object *thread = nullptr;   /* completion routine target (reference) */
    tt_object *owner = nullptr;    /* the directory (no reference: destroy unregisters first) */
    uint64_t issuer = 0;   /* tt_issuer(): CancelIo cancels only the calling thread's request */
    uint32_t *sync_done = nullptr; DWORD *sync_bytes = nullptr; NTSTATUS *sync_status = nullptr;
    /* FindFirstChangeNotification */
    tt_object *event = nullptr;
    bool signaled = false, again = false;
};

static pthread_mutex_t dw_lock = PTHREAD_MUTEX_INITIALIZER;
static std::map<uint64_t, tt_dirwatch *> live;
static std::map<HANDLE, tt_dirwatch *> notify_handles;   /* FindFirstChangeNotification handles */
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

static void finish_locked(tt_dirwatch *w, NTSTATUS status, DWORD bytes);

/* the queued records into the request buffer (dw_lock held) */
static void deliver_locked(tt_dirwatch *w)
{
    if (!w->req || (w->queue.empty() && !w->overflow)) return;
    DWORD used = 0;
    if (!w->overflow) {
        BYTE *b = (BYTE *)w->buf; DWORD *prev_next = nullptr;
        size_t i = 0;
        for (; i < w->queue.size(); i++) {
            const auto &[act, name] = w->queue[i];
            DWORD sz = rec_size(name);
            if (used + sz > w->len) break;
            DWORD *r = (DWORD *)(b + used);
            if (prev_next) *prev_next = (DWORD)((BYTE *)r - (BYTE *)prev_next);
            r[0] = 0; r[1] = act; r[2] = (DWORD)(name.size() * 2);
            memcpy(r + 3, name.data(), name.size() * 2);
            memset((BYTE *)(r + 3) + name.size() * 2, 0, sz - 12 - name.size() * 2);
            prev_next = r;
            used += sz;
        }
        if (i == 0) used = 0;   /* not even one fits: the caller has to rescan */
        w->queue.erase(w->queue.begin(), i ? w->queue.begin() + i : w->queue.end());
    } else w->queue.clear();
    w->queued_bytes = 0;
    for (auto &q : w->queue) w->queued_bytes += rec_size(q.second);
    w->overflow = false;
    finish_locked(w, 0, used);
}

struct apc_args { dw_cb cb; DWORD err, bytes; OVERLAPPED_ *ov; };
static WINAPI void apc_tramp(ULONG_PTR p) { apc_args *a = (apc_args *)p; a->cb(a->err, a->bytes, a->ov); free(a); }

/* complete the outstanding request (dw_lock held; any thread, no TEB access) */
static void finish_locked(tt_dirwatch *w, NTSTATUS status, DWORD bytes)
{
    if (!w->req) return;
    w->req = false;
    if (w->sync_done) {
        *w->sync_bytes = bytes; *w->sync_status = status;
        __atomic_store_n(w->sync_done, 1, __ATOMIC_RELEASE);
        syscall(SYS_futex, w->sync_done, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
        w->sync_done = nullptr;
    } else if (w->cb && w->thread) {
        w->ov->InternalHigh = bytes;
        __atomic_store_n(&w->ov->Internal, (ULONG_PTR)status, __ATOMIC_RELEASE);
        apc_args *a = (apc_args *)malloc(sizeof *a);
        *a = { w->cb, status == ST_CANCELLED ? 995u /* ERROR_OPERATION_ABORTED */ : 0u, bytes, w->ov };
        tt_queue_apc(w->thread->u.thread.t, apc_tramp, (ULONG_PTR)a);
    } else if (w->ov) tt_overlapped_complete(w->owner, w->ov, (DWORD)status, bytes, false);
    if (w->thread) tt_object_release(w->thread);
    w->thread = nullptr; w->ov = nullptr; w->cb = nullptr; w->buf = nullptr;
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

static void handle_events(tt_dirwatch *w, char *buf, ssize_t n)
{
    for (ssize_t off = 0; off < n;) {
        auto *e = (inotify_event *)(buf + off);
        off += sizeof *e + e->len;
        auto it = w->wds.find(e->wd);
        if (e->mask & IN_IGNORED) { if (it != w->wds.end()) w->wds.erase(it); continue; }
        if (e->mask & IN_Q_OVERFLOW) { if (w->event) signal_locked(w); else { w->overflow = true; w->queue.clear(); w->queued_bytes = 0; } continue; }
        if (it == w->wds.end() || !e->len) continue;
        const std::string rel = it->second;
        bool dir = e->mask & IN_ISDIR;
        DWORD name_bit = dir ? NF_DIR_NAME : NF_FILE_NAME;
        if (e->mask & IN_CREATE) {
            push_locked(w, ACT_ADDED, name_bit, rel, e->name);
            if (dir && w->subtree) add_watches(w, rel.empty() ? std::string(e->name) : rel + "/" + e->name, 1);
        } else if (e->mask & IN_DELETE) push_locked(w, ACT_REMOVED, name_bit, rel, e->name);
        else if (e->mask & IN_MOVED_FROM) {
            /* paired with the IN_MOVED_TO right after it when the target is in the tree */
            auto *nx = off < n ? (inotify_event *)(buf + off) : nullptr;
            if (nx && (nx->mask & IN_MOVED_TO) && nx->cookie == e->cookie && w->wds.count(nx->wd) && nx->len) {
                push_locked(w, ACT_RENAMED_OLD, name_bit, rel, e->name);
                push_locked(w, ACT_RENAMED_NEW, name_bit, w->wds[nx->wd], nx->name);
                if (dir && w->subtree) {   /* the old watches keep their (stale) relative paths: rewatch */
                    std::string from = rel.empty() ? std::string(e->name) : rel + "/" + e->name;
                    std::string to = w->wds[nx->wd].empty() ? std::string(nx->name) : w->wds[nx->wd] + "/" + nx->name;
                    for (auto &kv : w->wds)
                        if (kv.second == from || !kv.second.compare(0, from.size() + 1, from + "/")) kv.second = to + kv.second.substr(from.size());
                }
                off += sizeof *nx + nx->len;
            } else push_locked(w, ACT_REMOVED, name_bit, rel, e->name);
        } else if (e->mask & IN_MOVED_TO) {
            push_locked(w, ACT_ADDED, name_bit, rel, e->name);
            if (dir && w->subtree) add_watches(w, rel.empty() ? std::string(e->name) : rel + "/" + e->name, 1);
        } else if (e->mask & IN_MODIFY) push_locked(w, ACT_MODIFIED, NF_SIZE | NF_LAST_WRITE, rel, e->name);
        else if (e->mask & IN_ATTRIB) push_locked(w, ACT_MODIFIED, NF_ATTRIBUTES | NF_SECURITY | NF_LAST_WRITE, rel, e->name);
        else if (e->mask & IN_ACCESS) push_locked(w, ACT_MODIFIED, NF_LAST_ACCESS, rel, e->name);
    }
    deliver_locked(w);
}

static void *watcher(void *)
{
    alignas(inotify_event) char buf[16384];
    for (;;) {
        epoll_event evs[16];
        int n = epoll_wait(ep, evs, 16, -1);
        for (int i = 0; i < n; i++) {
            pthread_mutex_lock(&dw_lock);
            auto it = live.find(evs[i].data.u64);
            if (it != live.end()) {
                tt_dirwatch *w = it->second;
                ssize_t r;
                while ((r = read(w->ino, buf, sizeof buf)) > 0) handle_events(w, buf, r);
            }
            pthread_mutex_unlock(&dw_lock);
        }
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

/* a new watch of `root` (dw_lock held) */
static tt_dirwatch *watch_new(const char *root, bool subtree, DWORD filter)
{
    pthread_once(&once, start);
    int ino = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ino < 0) return nullptr;
    tt_dirwatch *w = new tt_dirwatch();
    w->id = next_id++; w->ino = ino; w->root = root; w->subtree = subtree; w->filter = filter;
    add_watches(w, "", 0);
    if (w->wds.empty()) { close(ino); delete w; return nullptr; }
    epoll_event e = {}; e.events = EPOLLIN; e.data.u64 = w->id;
    epoll_ctl(ep, EPOLL_CTL_ADD, ino, &e);
    live[w->id] = w;
    return w;
}
static void watch_free_locked(tt_dirwatch *w)
{
    finish_locked(w, ST_CANCELLED, 0);
    live.erase(w->id);
    epoll_ctl(ep, EPOLL_CTL_DEL, w->ino, nullptr);
    close(w->ino);
    if (w->event) tt_object_release(w->event);
    delete w;
}

/* file.cpp: the directory handle's object goes away */
void tt_dirwatch_destroy(tt_object *o)
{
    pthread_mutex_lock(&dw_lock);
    if (o->u.file.watch) watch_free_locked(o->u.file.watch);
    o->u.file.watch = nullptr;
    pthread_mutex_unlock(&dw_lock);
}
/* iocp.cpp: CancelIo/CancelIoEx (ov NULL: all) */
bool tt_dirwatch_cancel(tt_object *o, void *ov, tt_thread *only)
{
    pthread_mutex_lock(&dw_lock);
    tt_dirwatch *w = o->u.file.watch;
    bool hit = w && w->req && !w->sync_done && (!ov || ov == (void *)w->ov) && (!only || w->issuer == only->serial);
    if (hit) finish_locked(w, ST_CANCELLED, 0);
    pthread_mutex_unlock(&dw_lock);
    return hit;
}

static std::string dir_path(tt_object *o)
{
    char link[64], p[PATH_MAX];
    snprintf(link, sizeof link, "/proc/self/fd/%d", o->u.file.fd);
    ssize_t n = readlink(link, p, sizeof p - 1);
    if (n > 0) { p[n] = 0; return p; }
    return o->u.file.path ? o->u.file.path : "";
}

static WINAPI BOOL tt_ReadDirectoryChangesW(HANDLE h, void *buf, DWORD len, BOOL subtree, DWORD filter, DWORD *ret,
                                            OVERLAPPED_ *ov, dw_cb cb)
{
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    if (!o || o->u.file.fd < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!o->u.file.is_dir) { tt_set_last_error(ERROR_INVALID_FUNCTION); return FALSE; }
    if (!filter || (filter & ~0x17Fu) || ((uintptr_t)buf & 3)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    uint32_t done = 0; DWORD sbytes = 0; NTSTATUS sstatus = 0;
    pthread_mutex_lock(&dw_lock);
    tt_dirwatch *w = o->u.file.watch;
    if (!w) {
        w = watch_new(dir_path(o.get()).c_str(), subtree, filter);
        if (!w) { pthread_mutex_unlock(&dw_lock); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        w->owner = o.get();
        o->u.file.watch = w;
    } else if (w->filter != filter || w->subtree != !!subtree) {   /* Windows keeps the first call's settings; follow the newest */
        w->filter = filter;
        if (!w->subtree && subtree) { w->subtree = true; add_watches(w, "", 0); }
    }
    if (w->req) { pthread_mutex_unlock(&dw_lock); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    w->req = true; w->buf = buf; w->len = len; w->ov = ov; w->cb = nullptr; w->thread = nullptr; w->issuer = tt_issuer();
    if (!ov) { w->sync_done = &done; w->sync_bytes = &sbytes; w->sync_status = &sstatus; }
    else {
        ov->Internal = ST_PENDING_; ov->InternalHigh = 0;
        tt_object *th = tt_current()->handle_obj;
        if (cb && th) { w->cb = cb; w->thread = th; __atomic_add_fetch(&th->refs, 1, __ATOMIC_ACQ_REL); }
    }
    deliver_locked(w);
    pthread_mutex_unlock(&dw_lock);
    if (ov) return TRUE;   /* pending or already completed: the result arrives through the OVERLAPPED */
    while (!__atomic_load_n(&done, __ATOMIC_ACQUIRE)) syscall(SYS_futex, &done, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
    if (sstatus) { tt_set_last_error(995); return FALSE; }
    if (ret) *ret = sbytes;
    return TRUE;
}
/* ReadDirectoryChangesExW: only ReadDirectoryNotifyInformation (class 1) */
static WINAPI BOOL tt_ReadDirectoryChangesExW(HANDLE h, void *buf, DWORD len, BOOL subtree, DWORD filter, DWORD *ret,
                                              OVERLAPPED_ *ov, dw_cb cb, int cls)
{
    if (cls != 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return tt_ReadDirectoryChangesW(h, buf, len, subtree, filter, ret, ov, cb);
}

static WINAPI HANDLE tt_FindFirstChangeNotificationW(const WCHAR *path, BOOL subtree, DWORD filter)
{
    HANDLE bad = (HANDLE)(LONG_PTR)-1;
    if (!path || !filter) { tt_set_last_error(ERROR_INVALID_PARAMETER); return bad; }
    tt::U8 p(path);
    char *up = tt_win_to_unix(p.c_str());
    struct stat st;
    if (!up || stat(up, &st) || !S_ISDIR(st.st_mode)) { free(up); tt_set_last_error(ERROR_PATH_NOT_FOUND); return bad; }
    tt_object *ev = tt_object_new(TT_OBJ_EVENT);
    ev->u.event.manual = true;
    pthread_mutex_lock(&dw_lock);
    tt_dirwatch *w = watch_new(up, subtree, filter);
    free(up);
    if (!w) { pthread_mutex_unlock(&dw_lock); tt_object_release(ev); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return bad; }
    __atomic_add_fetch(&ev->refs, 1, __ATOMIC_ACQ_REL);
    w->event = ev;
    HANDLE h = tt_handle_alloc(ev);
    if (h) notify_handles[h] = w; else watch_free_locked(w);
    pthread_mutex_unlock(&dw_lock);
    if (!h) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return bad; }
    return h;
}
static WINAPI HANDLE tt_FindFirstChangeNotificationA(const char *path, BOOL subtree, DWORD filter)
{
    if (!path) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (HANDLE)(LONG_PTR)-1; }
    tt::A16 w(path);
    return tt_FindFirstChangeNotificationW(w.c_str(), subtree, filter);
}
static WINAPI BOOL tt_FindNextChangeNotification(HANDLE h)
{
    pthread_mutex_lock(&dw_lock);
    auto it = notify_handles.find(tt_handle_untag(h));   /* (bug: a tagged handle, h|1, was ERROR_INVALID_HANDLE) */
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
static WINAPI BOOL tt_FindCloseChangeNotification(HANDLE h)
{
    pthread_mutex_lock(&dw_lock);
    auto it = notify_handles.find(tt_handle_untag(h));
    if (it == notify_handles.end()) { pthread_mutex_unlock(&dw_lock); tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    watch_free_locked(it->second);
    notify_handles.erase(it);
    pthread_mutex_unlock(&dw_lock);
    tt_handle_close(h);
    return TRUE;
}

TT_EXPORTS("kernel32", dirwatch,
    TT_X(ReadDirectoryChangesW), TT_X(ReadDirectoryChangesExW), TT_X(FindFirstChangeNotificationW),
    TT_X(FindFirstChangeNotificationA), TT_X(FindNextChangeNotification), TT_X(FindCloseChangeNotification))
