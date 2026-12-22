/*
 * CreateFile share modes and delete dispositions, across handles and processes.
 *
 * Windows checks every open of a file against the opens that exist (IoCheckShareAccess): an open
 * that reads, writes or deletes needs every other open to share that, and its own share mode must
 * allow what the others do; an open with none of these rights is not checked and blocks nothing.
 * The state belongs to the file (not to a name) and to the whole system, so it lives in a lock file
 * per inode, $XDG_RUNTIME_DIR/titania-share/<dev>-<ino>, that every Titania process of the user opens
 * next to the file:
 *   byte 0     the guard: an exclusive OFD lock makes check-and-register atomic across processes
 *   bytes 1-3  held (shared OFD lock) by a process with an open that reads / writes / deletes
 *   bytes 4-6  held by a process with an open that does not share read / write / delete
 *   byte 7     held by a process with any open of the file (also opens without data access)
 *   byte 8     held by a process that runs the file as an image (its EXE, a DLL it loaded): no open
 *              may write it (ERROR_SHARING_VIOLATION), it cannot be deleted (ERROR_ACCESS_DENIED,
 *              STATUS_CANNOT_DELETE) or replaced, but it can be renamed, as with Windows' image sections
 *   content    the delete-pending flag (FileDispositionInformation, a closed DELETE_ON_CLOSE handle)
 * OFD locks belong to the lock file's open file description and vanish with a crashed process, so
 * stale state never blocks anyone; a delete-pending flag nobody holds byte 7 for is stale and
 * cleared. A process keeps one descriptor per file and counts its own opens per byte; F_OFD_GETLK
 * reports what the other processes hold. Byte-range locks (LockFile) use the data file, never this.
 *
 * Deleting: the last open of a delete-pending file (no byte-7 holder left anywhere) removes it, by
 * the name the descriptor has now (/proc/self/fd), and removes the lock file, both under the guard;
 * an opener re-checks after taking the guard that its lock file is still the one at the path.
 * DeleteFile and RemoveDirectory use POSIX semantics as Windows 10 1809+ does on NTFS: the name goes
 * at once, open handles keep working and report DeletePending.
 */
#include "titania.h"
#include "util/rwlock.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string>
#include <unordered_map>
#include <vector>
/* the marks of Windows-made links (file_path.cpp) */
ULONG tt_link_mark_get(const char *path, const struct stat *ls, bool *dir);
void tt_link_mark_drop(const char *path, const struct stat *ls);
void tt_link_mark_copy(const char *from, const struct stat *ls, const char *to, bool move);
extern void tt_ci_cache_invalidate_dir(const char *unix_path, bool is_dir_itself);

namespace {
enum { B_GUARD = 0, B_ACC = 1, B_DENY = 4, B_OPEN = 7, B_IMAGE = 8, NB = 9 };
constexpr DWORD FILE_READ_DATA_ = 1, FILE_WRITE_DATA_ = 2, FILE_APPEND_DATA_ = 4, FILE_EXECUTE_ = 0x20, DELETE_ = 0x10000;
constexpr NTSTATUS ST_ACCESS_DENIED = (NTSTATUS)0xC0000022, ST_CANNOT_DELETE = (NTSTATUS)0xC0000121,
                   ST_DIRECTORY_NOT_EMPTY = (NTSTATUS)0xC0000101, ST_NAME_COLLISION = (NTSTATUS)0xC0000035,
                   ST_SHARING_VIOLATION = (NTSTATUS)0xC0000043, ST_DELETE_PENDING = (NTSTATUS)0xC0000056,
                   ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D;
constexpr DWORD ERROR_SHARING_VIOLATION_ = 32, ERROR_DIRECTORY_ = 267;

struct entry {
    dev_t dev;
    ino_t ino;
    int fd;
    int cnt[NB];
    int refs;
    bool idle;
    bool removed;
    pthread_mutex_t mu;
};
struct dev_ino {
    dev_t dev; ino_t ino;
    bool operator==(const dev_ino &o) const { return dev == o.dev && ino == o.ino; }
};
struct dev_ino_hash {
    size_t operator()(const dev_ino &k) const {
        uint64_t h = (uint64_t)k.ino * 0x9e3779b97f4a7c15ULL ^ ((uint64_t)k.dev * 0xbf58476d1ce4e5b9ULL);
        return (size_t)(h ^ (h >> 32));
    }
};
constexpr size_t IDLE_MAX = 32;   /* entries kept after their last open: reopening a file stays cheap */
struct content { uint32_t magic; uint8_t delete_pending; uint8_t pad[3]; };
constexpr uint32_t MAGIC = 0x54534831;   /* "TSH1" */
/* Lock order: per-entry e->mu (canonical (dev, ino) order for pairs) -> share_rwlock.
 * Blocking open/F_OFD_SETLKW/pread/pwrite/unlink/rename/linkat never hold share_rwlock. */
pthread_rwlock_t share_rwlock = PTHREAD_RWLOCK_INITIALIZER;
std::unordered_map<dev_ino, entry *, dev_ino_hash> entries;
std::vector<entry *> idle;   /* oldest first */
char lock_dir[PATH_MAX];
pthread_once_t lock_dir_once = PTHREAD_ONCE_INIT;

void entry_ref(entry *e) { __atomic_add_fetch(&e->refs, 1, __ATOMIC_ACQ_REL); }
void entry_unref(entry *e)
{
    if (__atomic_sub_fetch(&e->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        if (e->fd >= 0) close(e->fd);
        pthread_mutex_destroy(&e->mu);
        delete e;
    }
}
void entry_lock(entry *e)
{
    tt_nosuspend_enter();
    if (__builtin_expect(pthread_mutex_trylock(&e->mu) != 0, 0)) {
        tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
        pthread_mutex_lock(&e->mu);
        __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
    }
}
void entry_unlock(entry *e)
{
    pthread_mutex_unlock(&e->mu);
    tt_nosuspend_leave();
}

void init_lock_dir(void)
{
    const char *rt = getenv("XDG_RUNTIME_DIR");
    if (rt && *rt && tt_safe_parent_dir(rt)) {
        snprintf(lock_dir, sizeof lock_dir, "%s/titania-share", rt);
        if (!tt_private_dir(lock_dir)) lock_dir[0] = 0;
    }
    if (!lock_dir[0] && !tt_tmp_private_dir("titania-share", lock_dir, sizeof lock_dir))
        snprintf(lock_dir, sizeof lock_dir, "/nonexistent/titania-share");
}
const char *dir_path(void) { pthread_once(&lock_dir_once, init_lock_dir); return lock_dir; }
using lock_name = char[PATH_MAX + 64];
const char *lock_path_in(lock_name &b, dev_t dev, ino_t ino)
{
    snprintf(b, sizeof b, "%s/%llx-%llx", dir_path(), (unsigned long long)dev, (unsigned long long)ino);
    return b;
}
bool lk(int fd, int cmd, short type, int byte)
{
    struct flock f = {};
    f.l_type = type; f.l_whence = SEEK_SET; f.l_start = byte; f.l_len = 1;
    int r;
    do r = fcntl(fd, cmd, &f); while (r < 0 && errno == EINTR);
    return r == 0;
}
/* another open file description (another process) holds a lock on the byte */
bool others(int fd, int byte)
{
    struct flock f = {};
    f.l_type = F_WRLCK; f.l_whence = SEEK_SET; f.l_start = byte; f.l_len = 1;
    if (fcntl(fd, F_OFD_GETLK, &f)) return false;
    return f.l_type != F_UNLCK;
}
bool held(entry *e, int byte) { return e->cnt[byte] > 0 || others(e->fd, byte); }
void guard(int fd)
{
    tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
    lk(fd, F_OFD_SETLKW, F_WRLCK, B_GUARD);
    __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
}
void unguard(int fd) { lk(fd, F_OFD_SETLK, F_UNLCK, B_GUARD); }
void count(entry *e, int byte, int d)
{
    int before = e->cnt[byte];
    e->cnt[byte] += d;
    if (!before && e->cnt[byte]) lk(e->fd, F_OFD_SETLK, F_RDLCK, byte);
    else if (before && !e->cnt[byte]) lk(e->fd, F_OFD_SETLK, F_UNLCK, byte);
}
bool pending(entry *e)
{
    content c = {};
    ssize_t r;
    do { r = pread(e->fd, &c, sizeof c, 0); } while (r < 0 && errno == EINTR);
    return r == (ssize_t)sizeof c && c.magic == MAGIC && c.delete_pending;
}
void set_pending(entry *e, bool on)
{
    content c = { MAGIC, (uint8_t)on, {} };
    ssize_t w;
    do { w = pwrite(e->fd, &c, sizeof c, 0); } while (w < 0 && errno == EINTR);
}

entry *lookup_entry(dev_t dev, ino_t ino)
{
    tt::ScopedRdLock rl(share_rwlock);
    auto it = entries.find({ dev, ino });
    if (it == entries.end()) return nullptr;
    entry *e = it->second;
    entry_ref(e);
    return e;
}
entry *get_or_create_entry(dev_t dev, ino_t ino)
{
    if (entry *e = lookup_entry(dev, ino)) return e;
    tt::ScopedWrLock wl(share_rwlock);
    entry *&slot = entries[{ dev, ino }];
    if (!slot)
        slot = new entry{ dev, ino, -1, {}, 1, false, false, PTHREAD_MUTEX_INITIALIZER };
    entry_ref(slot);
    return slot;
}
/* remove e from entries/idle (e->mu held); returns true if the table's ref must be dropped after unlock */
bool remove_entry_locked(entry *e)
{
    tt::ScopedWrLock wl(share_rwlock);
    if (e->idle) {
        for (size_t k = 0; k < idle.size(); k++)
            if (idle[k] == e) { idle.erase(idle.begin() + (long)k); break; }
        e->idle = false;
    }
    e->removed = true;
    auto it = entries.find({ e->dev, e->ino });
    if (it != entries.end() && it->second == e) {
        entries.erase(it);
        return true;
    }
    return false;
}
/* open/verify lock file and acquire OFD guard (e->mu held, share_rwlock NOT held) */
bool ensure_guarded_locked(entry *e)
{
    lock_name pbuf;
    const char *p = lock_path_in(pbuf, e->dev, e->ino);
    if (e->fd >= 0) {
        guard(e->fd);
        {
            tt::ScopedWrLock wl(share_rwlock);
            if (e->idle) {
                for (size_t k = 0; k < idle.size(); k++)
                    if (idle[k] == e) { idle.erase(idle.begin() + (long)k); break; }
                e->idle = false;
            }
        }
        /* Return early only if this process already has an active open holding B_OPEN;
         * otherwise (including when trim_idle/tt_share_exit cleared e->idle before we took e->mu)
         * re-verify the lock file inode and clear any stale delete_pending flag. */
        if (e->cnt[B_OPEN] > 0) return true;
        struct stat a, b;   /* nobody held it: another process may have removed the lock file */
        if (!fstat(e->fd, &a) && !stat(p, &b) && a.st_ino == b.st_ino && a.st_dev == b.st_dev) {
            if (!others(e->fd, B_OPEN) && pending(e)) set_pending(e, false);
            return true;
        }
        close(e->fd);
        e->fd = -1;
    }
    int fd;
    for (int tries = 0;; tries++) {
        fd = open(p, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0) return false;
        guard(fd);
        struct stat a, b;
        if (!fstat(fd, &a) && !stat(p, &b) && a.st_ino == b.st_ino && a.st_dev == b.st_dev) break;
        close(fd);   /* the last user removed it meanwhile: take the new one */
        if (tries > 100) return false;
    }
    e->fd = fd;
    if (!others(fd, B_OPEN) && pending(e)) set_pending(e, false);   /* left by a process that died */
    return true;
}
/* the process' entry for a file, its mutex & OFD guard taken; NULL when no lock file can be
 * made (no runtime directory): then nothing is enforced, as before */
entry *attach(dev_t dev, ino_t ino)
{
    for (;;) {
        entry *e = get_or_create_entry(dev, ino);
        entry_lock(e);
        if (e->removed) {
            entry_unlock(e);
            entry_unref(e);
            continue;
        }
        if (!ensure_guarded_locked(e)) {
            bool drop_tbl = remove_entry_locked(e);
            entry_unlock(e);
            if (drop_tbl) entry_unref(e);
            entry_unref(e);
            return NULL;
        }
        return e;
    }
}
/* attach two distinct entries in canonical (dev, ino) order for both per-entry mutexes and OFD guards */
void attach_pair(dev_t d1, ino_t i1, dev_t d2, ino_t i2, entry **e1_out, entry **e2_out)
{
    bool first_is_1 = d1 < d2 || (d1 == d2 && i1 < i2);
    dev_t da = first_is_1 ? d1 : d2, db = first_is_1 ? d2 : d1;
    ino_t ia = first_is_1 ? i1 : i2, ib = first_is_1 ? i2 : i1;
    for (;;) {
        entry *a = get_or_create_entry(da, ia);
        entry *b = get_or_create_entry(db, ib);
        entry_lock(a);
        entry_lock(b);
        if (a->removed || b->removed) {
            entry_unlock(b);
            entry_unlock(a);
            entry_unref(b);
            entry_unref(a);
            continue;
        }
        bool ok_a = ensure_guarded_locked(a);
        bool ok_b = ensure_guarded_locked(b);
        if (!ok_a) {
            bool dt = remove_entry_locked(a);
            entry_unlock(a);
            if (dt) entry_unref(a);
            entry_unref(a);
            a = NULL;
        }
        if (!ok_b) {
            bool dt = remove_entry_locked(b);
            entry_unlock(b);
            if (dt) entry_unref(b);
            entry_unref(b);
            b = NULL;
        }
        *e1_out = first_is_1 ? a : b;
        *e2_out = first_is_1 ? b : a;
        return;
    }
}
/* remove the lock file only if nobody else holds B_OPEN and the path still names this exact inode */
void unlink_if_same(entry *e)   /* guard held */
{
    if (others(e->fd, B_OPEN)) return;
    lock_name pbuf;
    const char *p = lock_path_in(pbuf, e->dev, e->ino);
    struct stat a, b;
    if (!fstat(e->fd, &a) && !lstat(p, &b) && a.st_ino == b.st_ino && a.st_dev == b.st_dev)
        unlink(p);
}
void release_no_evict(entry *e)
{
    if (e->cnt[B_OPEN] == 0 && e->fd >= 0) {
        tt::ScopedWrLock wl(share_rwlock);
        if (!e->removed && !e->idle) {
            e->idle = true;
            idle.push_back(e);
        }
    }
    unguard(e->fd);
    entry_unlock(e);
    entry_unref(e);
}
/* evict excess idle entries one by one with no other mutex/OFD guard held (prevents ABBA deadlock) */
void trim_idle()
{
    for (;;) {
        entry *old = nullptr;
        {
            tt::ScopedWrLock wl(share_rwlock);
            if (idle.size() <= IDLE_MAX) break;
            old = idle.front();
            idle.erase(idle.begin());
            old->idle = false;
            entry_ref(old);
        }
        entry_lock(old);
        bool drop_tbl = false;
        if (!old->removed && old->cnt[B_OPEN] == 0 && old->fd >= 0) {
            guard(old->fd);
            unlink_if_same(old);
            close(old->fd);
            old->fd = -1;
            drop_tbl = remove_entry_locked(old);
        }
        entry_unlock(old);
        if (drop_tbl) entry_unref(old);
        entry_unref(old);
    }
}
void release(entry *e)
{
    release_no_evict(e);
    trim_idle();
}
/* the access an open counts with: read (FILE_READ_DATA, FILE_EXECUTE), write (FILE_WRITE_DATA,
 * FILE_APPEND_DATA), delete; the share mode bits have the same order */
uint8_t acc_bits(DWORD a)
{
    return (uint8_t)(((a & (FILE_READ_DATA_ | FILE_EXECUTE_)) ? 1 : 0) | ((a & (FILE_WRITE_DATA_ | FILE_APPEND_DATA_)) ? 2 : 0) | ((a & DELETE_) ? 4 : 0));
}
bool conflict(entry *e, uint8_t acc, uint8_t deny)
{
    for (int b = 0; b < 3; b++) {
        if ((acc >> b & 1) && held(e, B_DENY + b)) return true;
        if ((deny >> b & 1) && held(e, B_ACC + b)) return true;
    }
    return false;
}
/* remove the name if it still names this file (dev/ino) */
int remove_name(const char *path, dev_t dev, ino_t ino)
{
    struct stat st;
    if (lstat(path, &st)) return errno;
    if (st.st_dev != dev || st.st_ino != ino) return ENOENT;
    int r = S_ISDIR(st.st_mode) ? rmdir(path) : unlink(path);
    if (r) return errno;
    tt_ci_cache_invalidate_dir(path, false);
    tt_link_mark_drop(path, &st);
    tt_shortcuts_changed_unix(path);
    return 0;
}
}
/* the name an open file has now (renames by other handles or processes included) */
bool tt_fd_path(int fd, std::string *out)
{
    char l[64], b[PATH_MAX];
    snprintf(l, sizeof l, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(l, b, sizeof b - 1);
    if (n <= 0) return false;
    b[n] = 0;
    static const char del[] = " (deleted)";
    if ((size_t)n > sizeof del - 1 && !strcmp(b + n - (sizeof del - 1), del)) return false;
    *out = b;
    return true;
}
/* a handle opened through a symlink or on the link itself (u.file.link): the link's name, when it is still the link the
 * handle came through (TT_FILE_LINK: the same link inode; TT_FILE_VIA_LINK: a link to the handle's file). Delete and
 * rename act on that name, never on the target (Z: is the host's /). */
static bool link_name(tt_object *o, std::string *out)
{
    struct stat ls, fs, ts;
    std::string p;   /* a link opened as itself: its fd names it, also after a rename by path */
    if (o->u.file.fd < 0) return false;
    if (o->u.file.link != TT_FILE_LINK || !tt_fd_path(o->u.file.fd, &p)) {
        tt::Malloc<char> d(tt_file_path_dup(o));
        if (!d) return false;
        p = d.get();
    }
    if (lstat(p.c_str(), &ls) || !S_ISLNK(ls.st_mode) || fstat(o->u.file.fd, &fs)) return false;
    if (o->u.file.link == TT_FILE_LINK ? (ls.st_dev != fs.st_dev || ls.st_ino != fs.st_ino)
                                       : (stat(p.c_str(), &ts) || ts.st_dev != fs.st_dev || ts.st_ino != fs.st_ino)) return false;
    *out = std::move(p);
    return true;
}
bool tt_dir_is_empty(const char *path);   /* file_path.cpp */
bool tt_drive_root_path(const char *u);   /* file_path.cpp */
static int remove_link(tt_object *o)
{
    std::string n;
    if (!link_name(o, &n)) return ENOENT;
    if (tt_drive_root_path(n.c_str())) return EACCES;   /* a drive's dosdevices link stays, as for a delete by path */
    if (o->u.file.link == TT_FILE_VIA_PLAIN && !tt_dir_is_empty(n.c_str())) return ENOTEMPTY;   /* a plain folder to Windows */
    struct stat ls;
    if (lstat(n.c_str(), &ls)) return errno;
    if (unlink(n.c_str())) return errno;
    tt_ci_cache_invalidate_dir(n.c_str(), false);
    tt_link_mark_drop(n.c_str(), &ls);
    tt_shortcuts_changed_unix(n.c_str());
    return 0;
}
/* the name a rename by handle moves: the link for a handle that came through one (false: that link is gone) */
bool tt_handle_name(tt_object *o, std::string *out)
{
    if (o->u.file.link) return link_name(o, out);
    if (tt_fd_path(o->u.file.fd, out)) return true;
    tt::Malloc<char> p(tt_file_path_dup(o));
    if (!p) return false;
    *out = p.get();
    return true;
}
struct tt_share { entry *e; uint8_t acc, deny; };

DWORD tt_share_access_bits(DWORD access) { return acc_bits(access); }

/* a new open of o->u.file.fd with these FILE_* rights and FILE_SHARE_* mode: 0, or the error
 * (ERROR_SHARING_VIOLATION; ERROR_ACCESS_DENIED when the file is delete-pending) */
DWORD tt_share_open(tt_object *o, DWORD access, DWORD share, bool delete_on_close)
{
    struct stat st;
    if (o->u.file.fd < 0 || fstat(o->u.file.fd, &st) || !(S_ISREG(st.st_mode) || S_ISDIR(st.st_mode))) return 0;
    uint8_t acc = acc_bits(access), deny = acc ? (uint8_t)(~share & 7) : 0;
    entry *e = attach(st.st_dev, st.st_ino);
    if (!e) return 0;
    DWORD err = 0;
    if (pending(e)) err = ERROR_ACCESS_DENIED;
    else if (acc && conflict(e, acc, deny)) err = ERROR_SHARING_VIOLATION_;
    else if (delete_on_close && held(e, B_IMAGE)) err = ERROR_ACCESS_DENIED;   /* a running image cannot be deleted */
    else {
        count(e, B_OPEN, 1);
        for (int b = 0; b < 3; b++) { if (acc >> b & 1) count(e, B_ACC + b, 1); if (deny >> b & 1) count(e, B_DENY + b, 1); }
        entry_ref(e);
        __atomic_store_n(&o->u.file.share, new tt_share{ e, acc, deny }, __ATOMIC_RELEASE);
    }
    release(e);
    return err;
}
/* would an open of the file (dev/ino) with these rights and share mode succeed now? 0 or the error
 * tt_share_open would give, without opening anything: for readers that would open and close at once
 * (GetPrivateProfileString). A file no Titania process has open has no lock file: one stat. */
DWORD tt_share_check(dev_t dev, ino_t ino, DWORD access, DWORD share)
{
    uint8_t acc = acc_bits(access), deny = acc ? (uint8_t)(~share & 7) : 0;
    if (entry *known = lookup_entry(dev, ino)) {
        entry_lock(known);
        if (!known->removed && known->fd >= 0) {
            /* the process' own entry, still the lock file at the path: the state without the guard (a
             * check races with opens anyway) */
            lock_name lp;
            struct stat a, st;
            if (known->cnt[B_OPEN] || (!fstat(known->fd, &a) && !stat(lock_path_in(lp, dev, ino), &st) && a.st_ino == st.st_ino && a.st_dev == st.st_dev)) {
                DWORD r = (!known->cnt[B_OPEN] && !others(known->fd, B_OPEN)) ? 0
                        : pending(known) ? ERROR_ACCESS_DENIED
                        : (acc && conflict(known, acc, deny)) ? ERROR_SHARING_VIOLATION_ : 0;
                entry_unlock(known);
                entry_unref(known);
                return r;
            }
        }
        entry_unlock(known);
        entry_unref(known);
    } else {
        lock_name lp;
        struct stat st;
        if (stat(lock_path_in(lp, dev, ino), &st)) return 0;
    }
    entry *e = attach(dev, ino);
    if (!e) return 0;
    DWORD err = pending(e) ? ERROR_ACCESS_DENIED : acc && conflict(e, acc, deny) ? ERROR_SHARING_VIOLATION_ : 0;
    release(e);
    return err;
}
/* a handle that came from another process (inheritance, DuplicateHandle): registered unchecked,
 * the other process checked it */
void tt_share_adopt(tt_object *o, uint8_t acc, uint8_t deny)
{
    struct stat st;
    if (o->u.file.fd < 0 || fstat(o->u.file.fd, &st) || !(S_ISREG(st.st_mode) || S_ISDIR(st.st_mode))) return;
    if (__atomic_load_n(&o->u.file.share, __ATOMIC_ACQUIRE)) return;
    entry *e = attach(st.st_dev, st.st_ino);
    if (!e) return;
    if (__atomic_load_n(&o->u.file.share, __ATOMIC_ACQUIRE)) { release(e); return; }
    count(e, B_OPEN, 1);
    for (int b = 0; b < 3; b++) { if (acc >> b & 1) count(e, B_ACC + b, 1); if (deny >> b & 1) count(e, B_DENY + b, 1); }
    entry_ref(e);
    __atomic_store_n(&o->u.file.share, new tt_share{ e, acc, deny }, __ATOMIC_RELEASE);
    release(e);
}
bool tt_share_info(tt_object *o, uint8_t *acc, uint8_t *deny)
{
    tt_share *s = __atomic_load_n(&o->u.file.share, __ATOMIC_ACQUIRE);
    if (!s) return false;
    *acc = s->acc; *deny = s->deny;
    return true;
}

/* the last handle of a file object goes (before its fd closes): a DELETE_ON_CLOSE handle makes the
 * file delete-pending, a POSIX disposition removes the name now, and the last open anywhere deletes
 * a delete-pending file. Objects without share state (no lock file possible) delete as before. */
void tt_share_close(tt_object *o)
{
    int fd = o->u.file.fd;
    if (o->u.file.link && (o->u.file.delete_on_close || o->u.file.posix_delete)) {   /* the link goes, never its target */
        remove_link(o);
        o->u.file.delete_on_close = o->u.file.posix_delete = false;
    }
    if (tt_share *s = __atomic_exchange_n(&o->u.file.share, (tt_share *)NULL, __ATOMIC_ACQ_REL)) {
        entry *e = s->e;   /* transfers s's ref on e to release(e) */
        entry_lock(e);
        guard(e->fd);
        std::string name;
        if (o->u.file.posix_delete) {
            if (tt_fd_path(fd, &name)) remove_name(name.c_str(), e->dev, e->ino);
            set_pending(e, false);   /* done: the name is gone, the other handles keep the file */
        } else if (o->u.file.delete_on_close) set_pending(e, true);
        count(e, B_OPEN, -1);
        for (int b = 0; b < 3; b++) { if (s->acc >> b & 1) count(e, B_ACC + b, -1); if (s->deny >> b & 1) count(e, B_DENY + b, -1); }
        if (!e->cnt[B_OPEN] && !others(e->fd, B_OPEN) && pending(e)) {
            if (tt_fd_path(fd, &name)) remove_name(name.c_str(), e->dev, e->ino);   /* a non-empty directory stays */
            set_pending(e, false);
        }
        delete s;
        release(e);
        return;
    }
    if (o->u.file.delete_on_close) {
        tt::Malloc<char> p(tt_file_path_dup(o));
        if (p) {
            if (o->u.file.is_dir) rmdir(p); else unlink(p);
            tt_ci_cache_invalidate_dir(p, false);
            tt_shortcuts_changed_unix(p);
        }
    }
}
/* FileStandardInformation.DeletePending; nlink: the caller's stat of the handle (st_nlink 0: POSIX-deleted, the
 * name is gone). Reads the flag without the guard: one byte, and a query races with a setter anyway. */
bool tt_share_delete_pending(tt_object *o, nlink_t nlink)
{
    if (o->u.file.link) return o->u.file.delete_on_close;   /* the link's delete, this handle's alone */
    if (nlink == 0) return true;
    tt_share *s = __atomic_load_n(&o->u.file.share, __ATOMIC_ACQUIRE);
    if (!s) return false;
    entry *e = s->e;
    entry_lock(e);
    bool r = o->u.file.posix_delete || (e->fd >= 0 && pending(e));
    entry_unlock(e);
    return r;
}

/* a file by its identity, without an open of it (NtQueryAttributesFile: STATUS_DELETE_PENDING): its delete-pending flag,
 * valid while some open of it is left in any process. Makes no lock file. */
bool tt_share_path_delete_pending(dev_t dev, ino_t ino)
{
    if (entry *e = lookup_entry(dev, ino)) {
        entry_lock(e);
        if (!e->removed && e->fd >= 0) {
            bool r = pending(e) && (e->cnt[B_OPEN] > 0 || others(e->fd, B_OPEN));
            entry_unlock(e);
            entry_unref(e);
            return r;
        }
        entry_unlock(e);
        entry_unref(e);
    }
    lock_name p;   /* no std::string: GetFileAttributes of every existing file comes here */
    int fd = open(lock_path_in(p, dev, ino), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    content c = {};
    ssize_t n;
    do { n = pread(fd, &c, sizeof c, 0); } while (n < 0 && errno == EINTR);
    bool r = n == (ssize_t)sizeof c && c.magic == MAGIC && c.delete_pending && others(fd, B_OPEN);
    close(fd);
    return r;
}

static bool dir_empty(const char *path)
{
    extern bool tt_dir_is_empty(const char *path);
    return tt_dir_is_empty(path);
}
static bool readonly_file(const struct stat &st, const char *path)
{
    extern DWORD tt_file_attributes(const struct stat *st, const char *path);
    return !S_ISDIR(st.st_mode) && (tt_file_attributes(&st, path) & 1 /* READONLY */);
}

/* FileDispositionInformation(Ex) on a handle: flags are the Ex flags (DELETE 1, POSIX_SEMANTICS 2,
 * FORCE_IMAGE_SECTION_CHECK 4, ON_CLOSE 8, IGNORE_READONLY_ATTRIBUTE 0x10) */
NTSTATUS tt_share_set_disposition(tt_object *o, ULONG flags)
{
    if (o->u.file.pipe || o->u.file.sock || o->u.file.hid || o->u.file.fd < 0) return ST_INVALID_PARAMETER;
    if (o->u.file.access && !(o->u.file.access & DELETE_)) return ST_ACCESS_DENIED;
    if (flags & 8) {   /* FILE_DISPOSITION_ON_CLOSE: the handle's DELETE_ON_CLOSE flag */
        o->u.file.delete_on_close = flags & 1;
        return 0;
    }
    if (o->u.file.link) {   /* through a link: the link goes (POSIX semantics: now), never the target nor its contents */
        std::string n;
        if ((flags & 1) && o->u.file.link == TT_FILE_VIA_PLAIN && link_name(o, &n) && !tt_dir_is_empty(n.c_str())) return ST_DIRECTORY_NOT_EMPTY;
        if ((flags & 3) == 3) {
            int r = remove_link(o);
            if (r) return r == EACCES || r == EPERM ? ST_ACCESS_DENIED : r == ENOTEMPTY ? ST_DIRECTORY_NOT_EMPTY : (NTSTATUS)0xC0000034 /* OBJECT_NAME_NOT_FOUND */;
            o->u.file.delete_on_close = false;
            return 0;
        }
        o->u.file.delete_on_close = flags & 1;
        return 0;
    }
    struct stat st;
    if (fstat(o->u.file.fd, &st)) return ST_INVALID_PARAMETER;
    /* the name is already gone (a POSIX delete through another open): it cannot be kept any more. Win32 sees
     * ERROR_ACCESS_DENIED (Sweep 54 xproc_share.026); shortcut: the exact NTSTATUS is unprobed, probe it if a caller checks it */
    if (!(flags & 1) && !st.st_nlink) return ST_ACCESS_DENIED;
    std::string name;
    bool named = tt_fd_path(o->u.file.fd, &name);
    if (flags & 1) {
        if (!(flags & 0x10) && named && readonly_file(st, name.c_str())) return ST_CANNOT_DELETE;
        if (S_ISDIR(st.st_mode) && named && !dir_empty(name.c_str())) return ST_DIRECTORY_NOT_EMPTY;
    }
    tt_share *s = __atomic_load_n(&o->u.file.share, __ATOMIC_ACQUIRE);
    if (!s) {   /* no shared state: this handle alone decides */
        o->u.file.delete_on_close = flags & 1;
        return 0;
    }
    entry *e = s->e;
    entry_lock(e);
    guard(e->fd);
    if ((flags & 1) && held(e, B_IMAGE)) {   /* a running image */
        unguard(e->fd);
        entry_unlock(e);
        return ST_CANNOT_DELETE;
    }
    if (flags & 1) {
        if (flags & 2) o->u.file.posix_delete = true;   /* the name goes when this handle closes */
        set_pending(e, true);
    } else { o->u.file.posix_delete = false; set_pending(e, false); }
    unguard(e->fd);
    entry_unlock(e);
    return 0;
}

/* DeleteFile / RemoveDirectory (dir): what Windows does with an open for DELETE (sharing everything)
 * and a POSIX disposition: ERROR_SHARING_VIOLATION when an open does not share delete,
 * ERROR_ACCESS_DENIED when the file is delete-pending; the name goes at once */
DWORD tt_share_delete_path(const char *path, bool dir)
{
    struct stat st;
    extern DWORD tt_path_error(const char *unix_path, int e);
    if (!path || lstat(path, &st)) return path ? tt_path_error(path, errno) : ERROR_FILE_NOT_FOUND;
    bool is_dir = S_ISDIR(st.st_mode);
    if (S_ISLNK(st.st_mode)) {   /* a directory symlink: RemoveDirectory removes the link (never the target's contents), DeleteFile refuses it, as Windows */
        struct stat t;
        int k = tt_link_kind(path, &t, nullptr);
        is_dir = k != TT_LINK_NONE && S_ISDIR(t.st_mode);
        if (k != TT_LINK_PLAIN) tt_link_mark_get(path, &st, &is_dir);   /* a Windows-made link: the kind it was made as */
    }
    if (dir != is_dir) return dir ? ERROR_DIRECTORY_ : ERROR_ACCESS_DENIED;
    if (!S_ISLNK(st.st_mode) && readonly_file(st, path)) return ERROR_ACCESS_DENIED;   /* a link has no read-only attribute of its own (its target's is the target's) */
    entry *e = attach(st.st_dev, st.st_ino);
    DWORD err = 0;
    if (e && (pending(e) || held(e, B_IMAGE))) err = ERROR_ACCESS_DENIED;
    else if (e && held(e, B_DENY + 2)) err = ERROR_SHARING_VIOLATION_;
    else {
        int r = remove_name(path, st.st_dev, st.st_ino);
        err = r == ENOTEMPTY || r == EEXIST ? ERROR_DIR_NOT_EMPTY : r ? tt_errno_to_win(r) : 0;
    }
    if (e) release(e);
    return err;
}

/* the status of opening "path" for DELETE the way MoveFile does (sharing everything) */
static NTSTATUS delete_open_status(entry *e)
{
    if (pending(e)) return ST_DELETE_PENDING;
    if (held(e, B_DENY + 2)) return ST_SHARING_VIOLATION;
    return 0;
}
/* rename src (a path; o: the handle it is renamed through, or NULL) to dst. flags: REPLACE_IF_EXISTS 1,
 * POSIX_SEMANTICS 2, IGNORE_READONLY_ATTRIBUTE 0x40 (FileRenameInformationEx). The replaced target
 * must not be open (STATUS_ACCESS_DENIED) unless POSIX semantics and every open shares delete; a
 * directory or (without IGNORE_READONLY) read-only target is never replaced. */
/* src and dst name one directory entry: the same file (dev, ino), the same directory (by its dev/ino, whatever path
 * leads there) and the same leaf but for case. Another hard link of the file is another name (review 221 L4: it
 * counted as the same, rename(2) then did nothing and reported success). */
static bool same_entry(const char *src, const char *dst)
{
    const char *a = strrchr(src, '/'), *b = strrchr(dst, '/');
    if (strcasecmp(a ? a + 1 : src, b ? b + 1 : dst)) return false;
    std::string da = a ? std::string(src, a == src ? 1 : (size_t)(a - src)) : ".", db = b ? std::string(dst, b == dst ? 1 : (size_t)(b - dst)) : ".";
    if (da == db) return true;
    struct stat x, y;
    return !stat(da.c_str(), &x) && !stat(db.c_str(), &y) && x.st_dev == y.st_dev && x.st_ino == y.st_ino;
}
extern "C" bool tt_any_open_file_under(const char *dir_unix);
NTSTATUS tt_share_rename(const char *src, tt_object *o, const char *dst, ULONG flags)
{
    struct stat ss, ds;
    if (lstat(src, &ss)) return errno == ENOENT ? (NTSTATUS)0xC0000034 /* OBJECT_NAME_NOT_FOUND */ : (NTSTATUS)0xC000003A /* OBJECT_PATH_NOT_FOUND */;
    if (o && o->u.file.access && !(o->u.file.access & DELETE_)) return ST_ACCESS_DENIED;
    if (S_ISDIR(ss.st_mode) && tt_any_open_file_under(src)) return ST_ACCESS_DENIED;
    bool target = !lstat(dst, &ds);
    bool one_file = target && ds.st_dev == ss.st_dev && ds.st_ino == ss.st_ino;
    bool same = one_file && same_entry(src, dst);   /* a case change of one name */
    if (target && !same) {
        if (!(flags & 1)) return ST_NAME_COLLISION;
        if (S_ISDIR(ds.st_mode) || (readonly_file(ds, dst) && !(flags & 0x40))) return ST_ACCESS_DENIED;
    }
    /* two entries: always locked & guarded in canonical (dev, ino) order, so concurrent renames cannot deadlock */
    entry *es = NULL, *ed = NULL;
    if (target && !one_file) attach_pair(ss.st_dev, ss.st_ino, ds.st_dev, ds.st_ino, &es, &ed);
    else es = attach(ss.st_dev, ss.st_ino);
    NTSTATUS st = 0;
    if (!o && es) st = delete_open_status(es);   /* MoveFile opens the source for DELETE */
    if (!st && ed) {
        if (held(ed, B_IMAGE)) st = ST_ACCESS_DENIED;
        else {
            bool open_now = held(ed, B_OPEN) || pending(ed);
            if (open_now && (!(flags & 2) || held(ed, B_DENY + 2))) st = ST_ACCESS_DENIED;
        }
    }
    if (!st) {
        /* replacing another hard link of the file: rename(2) does nothing there, the source name goes */
        if (one_file && !same) { if (unlink(src)) st = errno == EACCES || errno == EPERM ? ST_ACCESS_DENIED : (NTSTATUS)0xC000003A; }
        else if (target && !same && S_ISDIR(ss.st_mode) && !S_ISDIR(ds.st_mode)) {
            /* Windows allows replacing a non-open, non-readonly file with a directory; POSIX rename(2) rejects it with ENOTDIR.
             * Exchange atomically first so dst is never lost if src->dst fails (e.g. moving a dir into itself: EINVAL). */
            auto map_err = [](int e) -> NTSTATUS {
                return e == EXDEV ? (NTSTATUS)0xC00000D4 /* NOT_SAME_DEVICE */ : e == ENOTEMPTY || e == EEXIST ? ST_ACCESS_DENIED
                     : e == EACCES || e == EPERM ? ST_ACCESS_DENIED : e == EINVAL ? (NTSTATUS)0xC000000D /* INVALID_PARAMETER */
                     : (NTSTATUS)0xC000003A;
            };
            if (!renameat2(AT_FDCWD, src, AT_FDCWD, dst, RENAME_EXCHANGE)) {
                unlink(src);
                tt_ci_cache_invalidate_dir(src, false); tt_ci_cache_invalidate_dir(dst, false);
                tt_link_mark_drop(dst, &ds);   /* a replaced link's mark goes with it */
                tt_shortcuts_changed_unix(src); tt_shortcuts_changed_unix(dst);
            } else if (errno == ENOSYS || errno == EOPNOTSUPP) {
                static unsigned seq;
                const char *sl = strrchr(dst, '/');
                std::string tmp(dst, sl ? (size_t)(sl - dst) + 1 : 0);
                char leaf[64];
                snprintf(leaf, sizeof leaf, "~tt-ren-%x-%x.tmp", (unsigned)getpid(), __atomic_fetch_add(&seq, 1, __ATOMIC_RELAXED));
                tmp += leaf;
                if (renameat2(AT_FDCWD, dst, AT_FDCWD, tmp.c_str(), RENAME_NOREPLACE)) {
                    st = map_err(errno);
                } else if (rename(src, dst)) {
                    int e = errno;
                    if (renameat2(AT_FDCWD, tmp.c_str(), AT_FDCWD, dst, RENAME_NOREPLACE))
                        tt_log("rename rollback: %s left as %s (%s)\n", dst, tmp.c_str(), strerror(errno));
                    st = map_err(e);
                } else {
                    unlink(tmp.c_str());
                    tt_ci_cache_invalidate_dir(src, false); tt_ci_cache_invalidate_dir(dst, false);
                    tt_link_mark_drop(dst, &ds);   /* keyed by dst's directory and the old link's inode */
                    tt_shortcuts_changed_unix(src); tt_shortcuts_changed_unix(dst);
                }
            } else {
                st = map_err(errno);
            }
        } else {
            int rr;
            bool noreplace = !(flags & 1) && !same;
            if (noreplace) {
                rr = renameat2(AT_FDCWD, src, AT_FDCWD, dst, RENAME_NOREPLACE);
                if (rr != 0 && (errno == EINVAL || errno == ENOSYS || errno == EOPNOTSUPP))
                    rr = !lstat(dst, &ds) ? (errno = EEXIST, -1) : rename(src, dst);
            } else {
                rr = rename(src, dst);
            }
            if (rr != 0) {
                st = (noreplace && errno == EEXIST) ? ST_NAME_COLLISION
                   : errno == EXDEV ? (NTSTATUS)0xC00000D4 /* NOT_SAME_DEVICE */
                   : errno == ENOTEMPTY || errno == EEXIST ? ST_ACCESS_DENIED
                   : errno == EACCES || errno == EPERM ? ST_ACCESS_DENIED : (NTSTATUS)0xC000003A;
            } else {
                tt_ci_cache_invalidate_dir(src, false); tt_ci_cache_invalidate_dir(dst, false);
                if (target && !one_file) tt_link_mark_drop(dst, &ds);   /* a replaced link's mark goes with it */
                if (S_ISLNK(ss.st_mode)) tt_link_mark_copy(src, &ss, dst, true);   /* a Windows-made link stays one in another directory */
                tt_shortcuts_changed_unix(src); tt_shortcuts_changed_unix(dst);
            }
        }
    }
    if (ed) release_no_evict(ed);
    if (es) release_no_evict(es);
    trim_idle();
    return st;
}
/* FileLinkInformation(Ex): dst becomes another name of o's file, or of the link o is (opened as itself). flags: 1
 * replace an existing name, 2 POSIX semantics (an open target goes too), 0x40 replace a read-only one. As Windows: no
 * directories; a replaced name is neither a directory nor open (bug: the classes failed with INVALID_INFO_CLASS, so
 * Go's os.Root.Link failed with ERROR_INVALID_PARAMETER) */
NTSTATUS tt_share_link(tt_object *o, const char *dst, ULONG flags, const char *cased_dst = nullptr)
{
    struct stat ss, ds;
    if (fstat(o->u.file.fd, &ss)) return (NTSTATUS)0xC000000D;   /* INVALID_PARAMETER */
    if (S_ISDIR(ss.st_mode) || o->u.file.is_dir) return (NTSTATUS)0xC00000BA;   /* FILE_IS_A_DIRECTORY (also a directory link itself) */
    const char *final_dst = (cased_dst && *cased_dst) ? cased_dst : dst;
    bool target = !lstat(dst, &ds);
    if (target) {
        if (!(flags & 1)) return ST_NAME_COLLISION;
        if (S_ISDIR(ds.st_mode) || (readonly_file(ds, dst) && !(flags & 0x40))) return ST_ACCESS_DENIED;
        if (ds.st_dev == ss.st_dev && ds.st_ino == ss.st_ino) {
            if (strcmp(dst, final_dst) != 0) (void)rename(dst, final_dst);
            return 0;   /* already a name of the file (casing updated if requested) */
        }
    }
    char from[32];
    snprintf(from, sizeof from, "/proc/self/fd/%d", o->u.file.fd);   /* (an O_PATH link's: the link itself) */
    entry *ed = target ? attach(ds.st_dev, ds.st_ino) : NULL;
    NTSTATUS st = 0;
    if (ed && (held(ed, B_IMAGE) || ((held(ed, B_OPEN) || pending(ed)) && (!(flags & 2) || held(ed, B_DENY + 2))))) st = ST_ACCESS_DENIED;
    auto map_err = [](int e) -> NTSTATUS {
        return e == EXDEV ? (NTSTATUS)0xC00000D4 /* NOT_SAME_DEVICE */ : e == EEXIST ? ST_NAME_COLLISION
             : e == EACCES || e == EPERM || e == EROFS ? ST_ACCESS_DENIED : e == EMLINK ? (NTSTATUS)0xC0000265 /* TOO_MANY_LINKS */
             : e == ENOSPC || e == EDQUOT ? (NTSTATUS)0xC000007F /* DISK_FULL */ : (NTSTATUS)0xC000003A /* OBJECT_PATH_NOT_FOUND */;
    };
    if (!st) {
        std::string tmp;   /* replacing: link beside it, then rename over it (the old name never goes missing) */
        if (target) {
            static unsigned seq;
            const char *sl = strrchr(dst, '/');
            char leaf[64];
            snprintf(leaf, sizeof leaf, "~tt-lnk-%x-%x.tmp", (unsigned)getpid(), __atomic_fetch_add(&seq, 1, __ATOMIC_RELAXED));
            tmp.assign(dst, sl ? (size_t)(sl - dst) + 1 : 0);
            tmp += leaf;
        }
        const char *to = target ? tmp.c_str() : dst;
        if (linkat(AT_FDCWD, from, AT_FDCWD, to, AT_SYMLINK_FOLLOW)) st = map_err(errno);
        else if (target && rename(to, dst)) { st = map_err(errno); unlink(to); }
        else {
            if (target && strcmp(dst, final_dst) != 0) (void)rename(dst, final_dst);
            tt_ci_cache_invalidate_dir(final_dst, false);
            if (target) tt_link_mark_drop(dst, &ds);   /* a replaced link's mark goes with it */
            tt_shortcuts_changed_unix(final_dst);
        }
    }
    if (ed) release_no_evict(ed);
    trim_idle();
    return st;
}

/* images the loader mapped (the process' EXE and its DLLs): held until FreeLibrary unloads them */
namespace { struct image_hold { const void *key; entry *e; }; std::vector<image_hold> images; }
bool tt_share_image_can_map(const char *path)
{
    struct stat st;
    if (!path || stat(path, &st) || !S_ISREG(st.st_mode)) return true;
    entry *e = attach(st.st_dev, st.st_ino);
    if (!e) return true;
    bool ok = !conflict(e, 1 /* read/exec */, 2 /* deny write */);
    release(e);
    return ok;
}
const void *tt_share_image_by_inode(const char *path)
{
    struct stat st;
    if (!path || stat(path, &st) || !S_ISREG(st.st_mode)) return nullptr;
    tt::ScopedRdLock rl(share_rwlock);
    for (const auto &h : images) {
        if (h.e && h.e->dev == st.st_dev && h.e->ino == st.st_ino) return h.key;
    }
    return nullptr;
}
void tt_share_image_add(const void *key, const char *path)
{
    struct stat st;
    if (!path || stat(path, &st) || !S_ISREG(st.st_mode)) return;
    entry *e = attach(st.st_dev, st.st_ino);
    if (!e) return;
    count(e, B_OPEN, 1); count(e, B_DENY + 1, 1); count(e, B_IMAGE, 1);
    entry_ref(e);
    {
        tt::ScopedWrLock wl(share_rwlock);
        images.push_back({ key, e });
    }
    release(e);
}
void tt_share_image_remove(const void *key)
{
    entry *e = nullptr;
    {
        tt::ScopedWrLock wl(share_rwlock);
        for (size_t i = 0; i < images.size(); i++) {
            if (images[i].key != key) continue;
            e = images[i].e;
            images[i] = images.back(); images.pop_back();
            break;
        }
    }
    if (!e) return;
    entry_lock(e);
    guard(e->fd);
    count(e, B_OPEN, -1); count(e, B_DENY + 1, -1); count(e, B_IMAGE, -1);
    release(e);
}
static std::vector<image_hold> df_excl;
bool tt_share_datafile_add_fd(const void *key, int fd)
{
    struct stat st;
    if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode)) return true;
    entry *e = attach(st.st_dev, st.st_ino);
    if (!e) return true;
    if (conflict(e, 1 /* read */, 2 /* deny write */)) {
        release(e);
        return false;
    }
    count(e, B_OPEN, 1); count(e, B_DENY + 1, 1);
    entry_ref(e);
    {
        tt::ScopedWrLock wl(share_rwlock);
        df_excl.push_back({ key, e });
    }
    release(e);
    return true;
}
void tt_share_datafile_remove(const void *key)
{
    entry *e = nullptr;
    {
        tt::ScopedWrLock wl(share_rwlock);
        for (size_t i = 0; i < df_excl.size(); i++) {
            if (df_excl[i].key != key) continue;
            e = df_excl[i].e;
            df_excl[i] = df_excl.back(); df_excl.pop_back();
            break;
        }
    }
    if (!e) return;
    entry_lock(e);
    guard(e->fd);
    count(e, B_OPEN, -1); count(e, B_DENY + 1, -1);
    release(e);
}

/* process exit: the cached lock files nobody else uses go (never waits: a stopped thread may hold
 * the lock, another process the guard) */
void tt_share_exit(void)
{
    if (pthread_rwlock_trywrlock(&share_rwlock)) return;
    std::vector<entry *> to_drop;
    to_drop.swap(idle);
    for (entry *e : to_drop) { e->idle = false; entry_ref(e); }
    pthread_rwlock_unlock(&share_rwlock);
    for (entry *e : to_drop) {
        if (pthread_mutex_trylock(&e->mu) == 0) {
            bool drop_tbl = false;
            if (!e->removed && e->cnt[B_OPEN] == 0 && e->fd >= 0) {
                if (lk(e->fd, F_OFD_SETLK, F_WRLCK, B_GUARD)) unlink_if_same(e);
                close(e->fd);
                e->fd = -1;
                if (pthread_rwlock_trywrlock(&share_rwlock) == 0) {
                    e->removed = true;
                    auto it = entries.find({ e->dev, e->ino });
                    if (it != entries.end() && it->second == e) { entries.erase(it); drop_tbl = true; }
                    pthread_rwlock_unlock(&share_rwlock);
                }
            }
            pthread_mutex_unlock(&e->mu);
            if (drop_tbl) entry_unref(e);
        }
        entry_unref(e);
    }
}
