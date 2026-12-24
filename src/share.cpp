/*
 * CreateFile share modes and delete dispositions, across handles and processes.
 *
 * Windows checks every open of a file against the opens that exist (IoCheckShareAccess): an open
 * that reads, writes or deletes needs every other open to share that, and its own share mode must
 * allow what the others do; an open with none of these rights is not checked and blocks nothing.
 * The state belongs to the file (not to a name) and to the whole system, so it lives in lock files in
 * $XDG_RUNTIME_DIR/titania-share that every Titania process of the user locks bytes of:
 *   locks-<device>-<n>   16 bytes for each inode of the device, at a place its whole number gives: no two files
 *                        share one. A few files instead of one, as the kernel walks a list of all locks of a file
 *     byte 0     the guard: an exclusive OFD lock makes check-and-register atomic across processes
 *     bytes 1-3  held (shared OFD lock) by a process with an open that deletes / writes / reads
 *     byte 4     held by a process with any open of the file (also opens without data access)
 *     bytes 5-7  held by a process with an open that does not share delete / write / read
 *     byte 8     held by a process that runs the file as an image (its EXE, a DLL it loaded): no open
 *                may write it (ERROR_SHARING_VIOLATION), it cannot be deleted (ERROR_ACCESS_DENIED,
 *                STATUS_CANNOT_DELETE) or replaced, but it can be renamed, as with Windows' image sections
 *     byte 10    held by a process with a section or a view of the file (not SEC_IMAGE): it cannot be made shorter
 *                (ERROR_USER_MAPPED_FILE). Who cuts it has bytes 10 and 11 alone for that time (tt_share_cut)
 *     (in this order an open that reads locks one run of bytes, or two when it shares delete and not the rest)
 *   gone-<device>-<inode>   there while the file is delete-pending (FileDispositionInformation, a closed
 *                        DELETE_ON_CLOSE handle); executable: with POSIX semantics. The deletion is the file's, not the
 *                        handle's: any handle takes it back (sweep309 q1440.undo.*)
 *   .hint                how many files are delete-pending: with none nobody has to look for a "gone" file; how many names
 *                        transactions hold (tt_name_hold): their locks are in "locks-ffffffffffffffff-00"
 * OFD locks belong to the lock file's open file description and vanish with a crashed process, so
 * stale state never blocks anyone; a delete-pending mark nobody holds byte 4 for is stale and
 * cleared. A process opens a lock file when it first needs it and keeps it: closing any other descriptor of it loses
 * nothing (they are no POSIX locks), and none is ever passed on; what a new process will hold goes to it in open file
 * descriptions of their own (tt_share_hand_over). It counts its own opens per byte; F_OFD_GETLK
 * reports what the other processes hold. Byte-range locks (LockFile) use the data file, never these.
 *
 * Deleting: the last open of a delete-pending file (no byte-4 holder left anywhere) removes it, by
 * the name the descriptor has now (/proc/self/fd), under the guard.
 * DeleteFile and RemoveDirectory use POSIX semantics as Windows 10 1809+ does on NTFS: the name goes
 * at once, open handles keep working and report DeletePending.
 */
#include "titania.h"
#include "nls.h"
#include "loader_internal.h"
#include "util/rwlock.h"
#include "util/host_move.h"
#include "util/readdir.h"
#include "util/share_hold.h"
#include "util/share_map.h"
#include "util/keep_errno.h"
#include "util/run_dir.h"
#include "util/fnv1a.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <string>
#include <unordered_map>
#include <vector>
/* the marks of Windows-made links (file_path.cpp) */
ULONG tt_link_mark_get(const char *path, const struct stat *ls, bool *dir);
void tt_link_mark_drop(const char *path, const struct stat *ls);
void tt_link_mark_copy(const char *from, const struct stat *ls, const char *to, bool move);
extern void tt_ci_cache_invalidate_dir(const char *unix_path);
bool tt_tx_name_taken(const char *unix_path);   /* kernel32_p3_ext.cpp */

namespace {
enum { B_GUARD = 0, B_OPEN = 4, B_IMAGE = 8, NB = 9, B_MAPPED = 10, B_CUT = 11, SLOT = 16 };
constexpr int B_ACC(int right) { return 3 - right; }    /* right: 0 read, 1 write, 2 delete, as in acc_bits */
constexpr int B_DENY(int right) { return 7 - right; }
constexpr uint16_t bit(int byte) { return (uint16_t)(1u << byte); }
constexpr uint16_t IMAGE_BYTES = bit(B_OPEN) | bit(B_DENY(1)) | bit(B_IMAGE), DATAFILE_BYTES = bit(B_OPEN) | bit(B_DENY(1));
constexpr DWORD FILE_READ_DATA_ = 1, FILE_WRITE_DATA_ = 2, FILE_APPEND_DATA_ = 4, FILE_EXECUTE_ = 0x20, DELETE_ = 0x10000;
constexpr NTSTATUS ST_ACCESS_DENIED = (NTSTATUS)0xC0000022, ST_CANNOT_DELETE = (NTSTATUS)0xC0000121,
                   ST_DIRECTORY_NOT_EMPTY = (NTSTATUS)0xC0000101, ST_NAME_COLLISION = (NTSTATUS)0xC0000035,
                   ST_SHARING_VIOLATION = (NTSTATUS)0xC0000043, ST_DELETE_PENDING = (NTSTATUS)0xC0000056,
                   ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D;
constexpr DWORD ERROR_SHARING_VIOLATION_ = 32, ERROR_DIRECTORY_ = 267;

struct entry {
    dev_t dev;
    ino_t ino;
    int fd;          /* the lock file (never closed) and the file's bytes in it */
    off_t at;
    int cnt[NB];
    int refs;
    bool removed;
    pthread_mutex_t mu;
    int maps = 0;    /* sections and views here (B_MAPPED) */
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
constexpr uint32_t HINT_MAGIC = 0x54534848;   /* "TSHH" */
struct share_hint {
    uint32_t magic;
    uint32_t multi;         /* 1 for processes of an older Titania, which took a way of their own while it was 0 */
    uint32_t del_pending;   /* count of delete-pending files */
    uint32_t names;         /* count of names that transactions hold; not less than there are */
};
/* Lock order: per-entry e->mu, then its guard (canonical (dev, ino) order for pairs) -> shard.mu.
 * No system call for a file is made under shard.mu. */
constexpr size_t SHARD_COUNT = 32;
struct shard {
    pthread_rwlock_t mu = PTHREAD_RWLOCK_INITIALIZER;
    std::unordered_map<dev_ino, entry *, dev_ino_hash> entries;
};
shard shards[SHARD_COUNT];
inline shard &shard_for(dev_t dev, ino_t ino) { return shards[dev_ino_hash{}(dev_ino{ dev, ino }) & (SHARD_COUNT - 1)]; }
pthread_mutex_t images_mu = PTHREAD_MUTEX_INITIALIZER;
char lock_dir[PATH_MAX];
pthread_once_t lock_dir_once = PTHREAD_ONCE_INIT;
share_hint *hint_ptr = nullptr;
int hint_fd = -1;
constexpr int LOCK_FILES = 64;
struct dev_locks { dev_t dev; dev_locks *next; int fd1[LOCK_FILES]; };   /* descriptor + 1, 0: not opened yet */
dev_locks *locks_head = nullptr;

void entry_ref(entry *e) { __atomic_add_fetch(&e->refs, 1, __ATOMIC_ACQ_REL); }
void entry_unref(entry *e)
{
    if (__atomic_sub_fetch(&e->refs, 1, __ATOMIC_ACQ_REL) == 0) {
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

bool lk(int fd, int cmd, short type, off_t start, off_t len = 1)
{
    struct flock f = {};
    f.l_type = type; f.l_whence = SEEK_SET; f.l_start = start; f.l_len = len;
    int r;
    do r = fcntl(fd, cmd, &f); while (r < 0 && errno == EINTR);
    return r == 0;
}
/* another open file description (another process) holds a lock on any byte in [start, start+len) */
bool others_range(int fd, off_t start, int len)
{
    struct flock f = {};
    f.l_type = F_WRLCK; f.l_whence = SEEK_SET; f.l_start = start; f.l_len = len;
    if (fcntl(fd, F_OFD_GETLK, &f)) return false;
    return f.l_type != F_UNLCK;
}
/* fn(first byte, how many) for each run of bytes in the mask, until one is true */
template <class F> bool runs(uint16_t mask, F fn)
{
    for (int b = 0; mask >> b; b++) {
        if (!(mask >> b & 1)) continue;
        const int first = b;
        while (mask >> b & 1) b++;
        if (fn(first, b - first)) return true;
    }
    return false;
}
void lock_bytes(int fd, off_t at, uint16_t mask, short type)
{
    runs(mask, [&](int first, int n) { lk(fd, F_OFD_SETLK, type, at + first, n); return false; });
}
bool others(entry *e, uint16_t mask) { return runs(mask, [&](int first, int n) { return others_range(e->fd, e->at + first, n); }); }

/* nobody else is there: the marks of killed processes go, and what a Titania that made a lock file for each file left */
void clear_old_files(void)
{
    DIR *d = opendir(lock_dir);
    if (!d) return;
    while (struct dirent *e = readdir(d))
        if (e->d_name[0] != '.' && strncmp(e->d_name, "locks-", 6)) unlinkat(dirfd(d), e->d_name, 0);
    closedir(d);
}
void init_lock_dir(void)
{
    if (!tt_shared_run_dir("titania-share", lock_dir, sizeof lock_dir))
        snprintf(lock_dir, sizeof lock_dir, "/nonexistent/titania-share");
    char hp[PATH_MAX + 32];
    if (lock_dir[0] && strncmp(lock_dir, "/nonexistent/", 13) != 0 &&
        (size_t)snprintf(hp, sizeof hp, "%s/.hint", lock_dir) < sizeof hp) {
        int fd = open(hp, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd >= 0) {
            struct stat hst;
            if (tt_fd_fill(fd, 4096) && !fstat(fd, &hst) && S_ISREG(hst.st_mode) &&
                hst.st_uid == geteuid() && !(hst.st_mode & 077) && hst.st_size >= 4096) {
                void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
                if (m != MAP_FAILED) {
                    auto *h = (share_hint *)m;
                    tt_nosuspend_enter();
                    lk(fd, F_OFD_SETLKW, F_WRLCK, 0);
                    if (!others_range(fd, 1, 1)) {
                        clear_old_files();
                        __atomic_store_n(&h->magic, HINT_MAGIC, __ATOMIC_RELAXED);
                        __atomic_store_n(&h->del_pending, 0u, __ATOMIC_RELEASE);
                        __atomic_store_n(&h->names, 0u, __ATOMIC_RELEASE);
                    }
                    __atomic_store_n(&h->multi, 1u, __ATOMIC_SEQ_CST);
                    lk(fd, F_OFD_SETLK, F_RDLCK, 1);
                    lk(fd, F_OFD_SETLK, F_UNLCK, 0);
                    tt_nosuspend_leave();
                    hint_fd = fd;
                    __atomic_store_n(&hint_ptr, h, __ATOMIC_RELEASE);
                } else close(fd);
            } else close(fd);
        }
    }
}
const char *dir_path(void) { pthread_once(&lock_dir_once, init_lock_dir); return lock_dir; }
inline share_hint *get_hint(void)
{
    share_hint *h = __atomic_load_n(&hint_ptr, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!h, 0)) { dir_path(); h = __atomic_load_n(&hint_ptr, __ATOMIC_ACQUIRE); }
    return h;
}
using lock_name = char[PATH_MAX + 64];
/* the lock file of an inode and the place of its bytes there: the same for 32- and 64-bit processes */
int open_lock_file(dev_t dev, ino_t ino)
{
    lock_name p;
    snprintf(p, sizeof p, "%s/locks-%llx-%02x", dir_path(), (unsigned long long)dev, (unsigned)((uint64_t)ino % LOCK_FILES));
    return open(p, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 01600);   /* (sticky: kept by those who tidy up runtime directories) */
}
off_t lock_place(ino_t ino) { return (off_t)((uint64_t)ino / LOCK_FILES * SLOT); }
static_assert(sizeof(off_t) == 8 && 2 * SLOT <= LOCK_FILES, "every inode number has a place below 2^63");
/* this process' descriptor of it, opened by the first who needs it; -1: none can be made */
int lock_file(dev_t dev, ino_t ino)
{
    dev_locks *d, *head = __atomic_load_n(&locks_head, __ATOMIC_ACQUIRE);
    for (;;) {
        for (d = head; d && d->dev != dev; d = d->next) {}
        if (d) break;
        d = new dev_locks{ dev, head, {} };
        if (__atomic_compare_exchange_n(&locks_head, &head, d, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) break;
        delete d;
    }
    int *slot = &d->fd1[(uint64_t)ino % LOCK_FILES], have = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (__builtin_expect(have, 1)) return have - 1;
    const int fd = open_lock_file(dev, ino);
    if (fd < 0) return -1;
    if (__atomic_compare_exchange_n(slot, &have, fd + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return fd;
    close(fd);
    return have - 1;
}
bool held(entry *e, int byte) { return e->cnt[byte] > 0 || others(e, bit(byte)); }
void lock_wait(entry *e, int byte, short type)
{
    tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
    lk(e->fd, F_OFD_SETLKW, type, e->at + byte);
    __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
}
void guard(entry *e) { lock_wait(e, B_GUARD, F_WRLCK); }
void unguard(entry *e) { lk(e->fd, F_OFD_SETLK, F_UNLCK, e->at + B_GUARD); }
/* one more, one less holder of these bytes here: the kernel hears of the first and of the last */
void count_in(entry *e, uint16_t mask)
{
    uint16_t first = 0;
    for (int b = 0; b < NB; b++) if ((mask >> b & 1) && !e->cnt[b]++) first |= bit(b);
    lock_bytes(e->fd, e->at, first, F_RDLCK);
}
void count_out(entry *e, uint16_t mask)
{
    uint16_t last = 0;
    for (int b = 0; b < NB; b++) if ((mask >> b & 1) && !--e->cnt[b]) last |= bit(b);
    lock_bytes(e->fd, e->at, last, F_UNLCK);
}
/* the delete-pending mark of a file */
const char *mark_path(lock_name &b, dev_t dev, ino_t ino)
{
    snprintf(b, sizeof b, "%s/gone-%llx-%llx", dir_path(), (unsigned long long)dev, (unsigned long long)ino);
    return b;
}
bool any_pending(void)
{
    share_hint *h = get_hint();
    return !h || __atomic_load_n(&h->del_pending, __ATOMIC_ACQUIRE);
}
bool pending(entry *e)
{
    lock_name p;
    return any_pending() && !access(mark_path(p, e->dev, e->ino), F_OK);
}
/* the name goes when a handle that asked for POSIX semantics closes, unless a handle took that back */
bool pending_posix(entry *e)
{
    lock_name p;
    struct stat st;
    return any_pending() && !stat(mark_path(p, e->dev, e->ino), &st) && (st.st_mode & S_IXUSR);
}
bool set_pending(entry *e, bool on, bool posix = false)   /* guard held; false: the mark cannot be made */
{
    lock_name p;
    share_hint *h = get_hint();
    bool ok = !on;
    mark_path(p, e->dev, e->ino);
    if (on) {
        /* counted before it is there: a count of 0 says that there is no mark */
        if (h) __atomic_add_fetch(&h->del_pending, 1u, __ATOMIC_SEQ_CST);
        const bool made = !mknod(p, S_IFREG | 0600, 0);   /* (needs no descriptor: works with none left) */
        ok = made || errno == EEXIST;
        if (ok && posix) (void)chmod(p, 0700);
        if (made) return true;
    } else if (!any_pending() || unlink(p)) return true;
    uint32_t cur = h ? __atomic_load_n(&h->del_pending, __ATOMIC_RELAXED) : 0;
    while (cur > 0 && !__atomic_compare_exchange_n(&h->del_pending, &cur, cur - 1u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {}
    return ok;
}

entry *lookup_entry(dev_t dev, ino_t ino)
{
    shard &sh = shard_for(dev, ino);
    tt::ScopedRdLock rl(sh.mu);
    auto it = sh.entries.find({ dev, ino });
    if (it == sh.entries.end()) return nullptr;
    entry *e = it->second;
    entry_ref(e);
    return e;
}
/* the process' entry for a file with its mutex taken; NULL when no lock file can be
 * made (no runtime directory): then nothing is enforced, as before */
entry *enter(dev_t dev, ino_t ino)
{
    for (;;) {
        entry *e = lookup_entry(dev, ino);
        if (!e) {
            const int fd = lock_file(dev, ino);
            if (fd < 0) return NULL;
            shard &sh = shard_for(dev, ino);
            tt::ScopedWrLock wl(sh.mu);
            entry *&slot = sh.entries[{ dev, ino }];
            if (!slot) slot = new entry{ dev, ino, fd, lock_place(ino), {}, 1, false, PTHREAD_MUTEX_INITIALIZER };
            entry_ref(slot);
            e = slot;
        }
        entry_lock(e);
        if (!e->removed) return e;
        entry_unlock(e);
        entry_unref(e);
    }
}
/* gives back what enter() took; an entry without an open, a section or a view goes */
void leave(entry *e)
{
    const bool unused = !e->cnt[B_OPEN] && !e->maps;
    if (unused) {
        shard &sh = shard_for(e->dev, e->ino);
        tt::ScopedWrLock wl(sh.mu);
        e->removed = true;
        sh.entries.erase({ e->dev, e->ino });
    }
    entry_unlock(e);
    if (unused) entry_unref(e);   /* the table's */
    entry_unref(e);
}
/* the guard for a file somebody opens or asks about: a mark that a killed process left is no mark */
void claim(entry *e)
{
    guard(e);
    if (!e->cnt[B_OPEN] && pending(e) && !others(e, bit(B_OPEN))) set_pending(e, false);
}
entry *attach(dev_t dev, ino_t ino)
{
    entry *e = enter(dev, ino);
    if (e) claim(e);
    return e;
}
/* attach two distinct entries, always in (dev, ino) order: two at once cannot wait for each other */
void attach_pair(dev_t d1, ino_t i1, dev_t d2, ino_t i2, entry **e1_out, entry **e2_out)
{
    if (d1 < d2 || (d1 == d2 && i1 < i2)) { *e1_out = attach(d1, i1); *e2_out = attach(d2, i2); }
    else { *e2_out = attach(d2, i2); *e1_out = attach(d1, i1); }
}
void release(entry *e)
{
    unguard(e);
    leave(e);
}
/* the access an open counts with: read (FILE_READ_DATA, FILE_EXECUTE), write (FILE_WRITE_DATA,
 * FILE_APPEND_DATA), delete; the share mode bits have the same order */
uint8_t acc_bits(DWORD a)
{
    return (uint8_t)(((a & (FILE_READ_DATA_ | FILE_EXECUTE_)) ? 1 : 0) | ((a & (FILE_WRITE_DATA_ | FILE_APPEND_DATA_)) ? 2 : 0) | ((a & DELETE_) ? 4 : 0));
}
/* the bytes an open holds, and those of others that refuse it */
uint16_t open_bytes(uint8_t acc, uint8_t deny)
{
    uint16_t m = bit(B_OPEN);
    for (int b = 0; b < 3; b++) m |= (uint16_t)((acc >> b & 1 ? bit(B_ACC(b)) : 0) | (deny >> b & 1 ? bit(B_DENY(b)) : 0));
    return m;
}
uint16_t refusing_bytes(uint8_t acc, uint8_t deny) { return open_bytes(deny, acc) & (uint16_t)~bit(B_OPEN); }
bool held_here(entry *e, uint16_t mask)   /* any of them */
{
    for (int b = 0; b < NB; b++) if ((mask >> b & 1) && e->cnt[b] > 0) return true;
    return false;
}
bool conflict(entry *e, uint8_t acc, uint8_t deny)
{
    const uint16_t m = refusing_bytes(acc, deny);
    return held_here(e, m) || others(e, m);
}
void register_open(entry *e, tt_object *o, uint8_t acc, uint8_t deny)
{
    count_in(e, open_bytes(acc, deny));
    o->u.file.share_bits = (uint8_t)((acc & 7u) | ((deny & 7u) << 3));
    entry_ref(e);
    __atomic_store_n(&o->u.file.share, (tt_share *)e, __ATOMIC_RELEASE);
}
/* remove the name if it still names this file (dev/ino) */
int remove_name(const char *path, dev_t dev, ino_t ino)
{
    struct stat st;
    if (lstat(path, &st)) return errno;
    if (st.st_dev != dev || st.st_ino != ino) return ENOENT;
    const bool streams = S_ISREG(st.st_mode) && st.st_nlink == 1 && tt_has_streams(path);   /* shortcut: another link keeps the file, and they stay under this name (RH-44) */
    int r = S_ISDIR(st.st_mode) ? rmdir(path) : unlink(path);
    if (r) return errno;
    if (streams) tt_streams_unlink(path);
    tt_ci_cache_invalidate_dir(path);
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
    tt_ci_cache_invalidate_dir(n.c_str());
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
/* o->u.file.share stores entry* directly; acc/deny live in o->u.file.share_bits (0 heap allocs per open/close). */
extern bool tt_test_hooks;   /* loader_builtin.cpp: TITANIA_TEST_HOOKS=1 */
DWORD tt_share_access_bits(DWORD access) { return acc_bits(access); }

/* a new open of o->u.file.fd with these FILE_* rights and FILE_SHARE_* mode: 0, or the error
 * (ERROR_SHARING_VIOLATION; ERROR_ACCESS_DENIED when the file is delete-pending) */
DWORD tt_share_open_st(tt_object *o, DWORD access, DWORD share, bool delete_on_close, const struct stat *st_hint)
{
    struct stat st_buf;
    const struct stat *st = st_hint;
    if (!st) {
        if (o->u.file.fd < 0 || fstat(o->u.file.fd, &st_buf)) return 0;
        st = &st_buf;
    }
    if (!(S_ISREG(st->st_mode) || S_ISDIR(st->st_mode))) return 0;
    uint8_t acc = acc_bits(access), deny = acc ? (uint8_t)(~share & 7) : 0;
    const uint16_t mask = open_bytes(acc, deny);
    entry *e = enter(st->st_dev, st->st_ino);
    if (!e) return 0;
    /* Every byte of it is held here already: the others were asked for that open, and whoever came later has met these locks */
    bool known = !delete_on_close && !any_pending();
    for (int b = 0; b < NB; b++) if ((mask >> b & 1) && !e->cnt[b]) known = false;
    if (!known) claim(e);
    const bool other = !known && others(e, bit(B_OPEN));   /* (the usual answer is no: one question) */
    DWORD err = 0;
    if (!known && pending(e)) err = ERROR_ACCESS_DENIED;
    else if (acc && (other ? conflict(e, acc, deny) : held_here(e, refusing_bytes(acc, deny)))) err = ERROR_SHARING_VIOLATION_;
    else if (delete_on_close && (other ? held(e, B_IMAGE) : e->cnt[B_IMAGE] > 0)) err = ERROR_ACCESS_DENIED;   /* a running image cannot be deleted */
    else register_open(e, o, acc, deny);
    if (!known) unguard(e);
    leave(e);
    return err;
}
DWORD tt_share_open(tt_object *o, DWORD access, DWORD share, bool delete_on_close)
{
    return tt_share_open_st(o, access, share, delete_on_close, nullptr);
}
/* test hook: waits (at most 2 s) until a handle of the file is in this process and in no other one */
[[gnu::noinline, gnu::cold]] static void test_look(dev_t dev, ino_t ino, int fd)
{
    static const bool on = getenv("TITANIA_TEST_SHARE_LOOK") != nullptr;
    for (int i = 0; on && i < 2000; i++, usleep(1000))
        if (entry *e = lookup_entry(dev, ino)) { entry_unref(e); if (!others_range(fd, lock_place(ino) + B_OPEN, 1)) return; }
}
/* would an open of the file (dev/ino) with these rights and share mode succeed now? 0 or the error
 * tt_share_open would give, without opening anything: for readers that would open and close at once
 * (GetPrivateProfileString). A file no Titania process has open: one question, and no entry that others would wait for. */
DWORD tt_share_check(dev_t dev, ino_t ino, DWORD access, DWORD share)
{
    uint8_t acc = acc_bits(access), deny = acc ? (uint8_t)(~share & 7) : 0;
    entry *e = lookup_entry(dev, ino);
    if (e) entry_unref(e);
    else {
        const int fd = lock_file(dev, ino);
        if (fd < 0) return 0;
        if (__builtin_expect(tt_test_hooks, 0)) test_look(dev, ino, fd);
        if (!others_range(fd, lock_place(ino) + B_OPEN, 1)) {   /* a handle may have come from there to here meanwhile: look here again */
            e = lookup_entry(dev, ino);
            if (!e) return 0;
            entry_unref(e);
        }
    }
    e = enter(dev, ino);
    if (!e) return 0;
    DWORD err = !e->cnt[B_OPEN] && !others(e, bit(B_OPEN)) ? 0
              : pending(e) ? ERROR_ACCESS_DENIED : acc && conflict(e, acc, deny) ? ERROR_SHARING_VIOLATION_ : 0;
    leave(e);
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
    if (!__atomic_load_n(&o->u.file.share, __ATOMIC_ACQUIRE)) register_open(e, o, acc, deny);
    release(e);
}
bool tt_share_info(tt_object *o, uint8_t *acc, uint8_t *deny)
{
    tt_share *s = __atomic_load_n(&o->u.file.share, __ATOMIC_ACQUIRE);
    if (!s) return false;
    uint8_t bits = o->u.file.share_bits;
    *acc = bits & 7u; *deny = (bits >> 3) & 7u;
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
        entry *e = (entry *)s;   /* transfers o->u.file.share's ref on e to release */
        uint8_t bits = o->u.file.share_bits;
        uint8_t acc = bits & 7u, deny = (bits >> 3) & 7u;
        const uint16_t mask = open_bytes(acc, deny);
        entry_lock(e);
        if (e->cnt[B_OPEN] > 1 && !o->u.file.posix_delete && !o->u.file.delete_on_close) {   /* not the last one here, nothing is deleted */
            count_out(e, mask);
            leave(e);
            return;
        }
        guard(e);
        std::string name;
        const bool gone = o->u.file.posix_delete && pending_posix(e), here = e->cnt[B_OPEN] > 1;
        const bool goes = !gone && (o->u.file.delete_on_close || pending(e)), last = goes && !here && !others(e, bit(B_OPEN));
        if (gone || last) {
            if (tt_fd_path(fd, &name)) remove_name(name.c_str(), e->dev, e->ino);   /* a non-empty directory stays */
            set_pending(e, false);   /* done: the name is gone, the other handles keep the file */
        } else if (goes) set_pending(e, true);
        if (here) {
            count_out(e, mask);
            release(e);
            return;
        }
        memset(e->cnt, 0, sizeof e->cnt);
        lk(e->fd, F_OFD_SETLK, F_UNLCK, e->at, NB);   /* the guard and all it held, in one call */
        leave(e);
        return;
    }
    if (o->u.file.delete_on_close) {
        tt::Malloc<char> p(tt_file_path_dup(o));
        if (p) {
            if (o->u.file.is_dir) rmdir(p); else unlink(p);
            tt_ci_cache_invalidate_dir(p);
            tt_shortcuts_changed_unix(p);
        }
    }
}
/* sections and views (util/share_map.h): each has a reference to the entry. The first of this process takes the byte, the last gives it back, with
 * an unlock: a child between fork and exec has the same open file description and would keep the lock after a close (MPR-1) */
tt_share *tt_share_map(dev_t dev, ino_t ino)
{
    tt::KeepErrno keep_errno;
    entry *e = enter(dev, ino);
    if (!e) return nullptr;
    if (!e->maps++) lock_wait(e, B_MAPPED, F_RDLCK);
    entry_ref(e);
    leave(e);
    return (tt_share *)e;
}
tt_share *tt_share_map(tt_share *s)   /* (the caller's keeps the entry and the byte) */
{
    entry *e = (entry *)s;
    entry_lock(e);
    e->maps++;
    entry_ref(e);
    entry_unlock(e);
    return s;
}
void tt_share_unmap(tt_share *s)
{
    entry *e = (entry *)s;
    entry_lock(e);
    if (!--e->maps) lk(e->fd, F_OFD_SETLK, F_UNLCK, e->at + B_MAPPED);
    leave(e);
}
DWORD tt_share_cut(int fd, const struct stat &st, off_t size)
{
    tt::KeepErrno keep_errno;
    entry *e = S_ISREG(st.st_mode) ? enter(st.st_dev, st.st_ino) : nullptr;
    const bool ask = e && !e->maps;
    /* (an error that is no refusal, as a file system without locks gives it, refuses nothing) */
    auto refused = [&](int first, int n) { return !lk(e->fd, F_OFD_SETLK, F_WRLCK, e->at + first, n) && (errno == EAGAIN || errno == EACCES); };
    bool mapped = e && !ask;
    if (ask && refused(B_MAPPED, 2)) {   /* mapped, or another process cuts it at this moment: that one is waited for, then only a reader can be there */
        lock_wait(e, B_CUT, F_WRLCK);
        mapped = refused(B_MAPPED, 1);
    }
    const DWORD err = mapped ? 1224 /* ERROR_USER_MAPPED_FILE */ : size >= 0 && ftruncate(fd, size) ? tt_errno_to_win(errno) : 0;
    if (ask) lk(e->fd, F_OFD_SETLK, F_UNLCK, e->at + B_MAPPED, 2);
    if (e) leave(e);
    return err;
}
/* FileStandardInformation.DeletePending; nlink: the caller's stat of the handle (st_nlink 0: POSIX-deleted, the
 * name is gone). Looks for the mark without the guard: a query races with a setter anyway. */
bool tt_share_delete_pending(tt_object *o, nlink_t nlink)
{
    if (o->u.file.link) return o->u.file.delete_on_close;   /* the link's delete, this handle's alone */
    if (nlink == 0) return true;
    tt_share *s = __atomic_load_n(&o->u.file.share, __ATOMIC_ACQUIRE);
    if (!s) return false;
    entry *e = (entry *)s;
    entry_lock(e);
    bool r = pending(e);
    entry_unlock(e);
    return r;
}

/* a file by its identity, without an open of it (NtQueryAttributesFile: STATUS_DELETE_PENDING): its delete-pending flag,
 * valid while some open of it is left in any process. Looks at no file while nothing is delete-pending. */
bool tt_share_path_delete_pending(dev_t dev, ino_t ino)
{
    share_hint *h = get_hint();
    if (h && __builtin_expect(!__atomic_load_n(&h->del_pending, __ATOMIC_ACQUIRE), 1))
        return false;
    entry *e = enter(dev, ino);
    if (!e) return false;
    const bool r = pending(e) && held(e, B_OPEN);
    leave(e);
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
static bool image_runs(const char *path)
{
    struct stat st;
    entry *e = lstat(path, &st) ? nullptr : attach(st.st_dev, st.st_ino);
    const bool r = e && held(e, B_IMAGE);
    if (e) release(e);
    return r;
}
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
        /* a running program that renamed its main stream: only POSIX semantics delete the file (sweep215 selfdel.a_running_program.*) */
        if (!(flags & 2) && named && tt_has_streams(name.c_str()) && tt_any_stream(name.c_str(), image_runs)) return ST_CANNOT_DELETE;
    }
    tt_share *s = __atomic_load_n(&o->u.file.share, __ATOMIC_ACQUIRE);
    if (!s) {   /* no shared state: this handle alone decides */
        o->u.file.delete_on_close = flags & 1;
        return 0;
    }
    entry *e = (entry *)s;
    entry_lock(e);
    guard(e);
    if ((flags & 1) && held(e, B_IMAGE)) {   /* a running image */
        unguard(e);
        entry_unlock(e);
        return ST_CANNOT_DELETE;
    }
    NTSTATUS st_mark = 0;
    if (flags & 1) {
        if (!set_pending(e, true, flags & 2)) st_mark = (NTSTATUS)0xC000007F;   /* DISK_FULL: the runtime directory is */
        else if (flags & 2) o->u.file.posix_delete = true;   /* the name goes when this handle closes */
    } else { o->u.file.posix_delete = false; set_pending(e, false); }
    unguard(e);
    entry_unlock(e);
    return st_mark;
}
/* the file stays: a transaction puts it in its place, what its handles asked for ended with that */
void tt_share_keep(dev_t dev, ino_t ino)
{
    if (!any_pending()) return;
    if (entry *e = attach(dev, ino)) { set_pending(e, false); release(e); }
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
    if (!dir && tt_tx_name_taken(path)) return 6800 /* ERROR_TRANSACTIONAL_CONFLICT */;
    if (!S_ISLNK(st.st_mode) && readonly_file(st, path)) return ERROR_ACCESS_DENIED;   /* a link has no read-only attribute of its own (its target's is the target's) */
    entry *e = attach(st.st_dev, st.st_ino);
    DWORD err = 0;
    if (e && (pending(e) || held(e, B_IMAGE))) err = ERROR_ACCESS_DENIED;
    else if (e && held(e, B_DENY(2))) err = ERROR_SHARING_VIOLATION_;
    else {
        int r = remove_name(path, st.st_dev, st.st_ino);
        err = r == ENOTEMPTY || r == EEXIST ? ERROR_DIR_NOT_EMPTY : r ? tt_errno_to_win(r) : 0;
    }
    if (e) release(e);
    return err;
}

/* The names that transactions hold, in every process (kernel32_p3_ext.cpp tt_tx_name_taken). key: tt_name_fold of the absolute path */
namespace {
constexpr dev_t NAMES_DEV = (dev_t)~0ull;
uint32_t names_here;   /* instead of the count in .hint, when there is none */
uint32_t *names_count(void) { share_hint *h = get_hint(); return h ? &h->names : &names_here; }
off_t name_place(uint64_t id) { return lock_place((ino_t)(id / LOCK_FILES * LOCK_FILES)); }
pthread_mutex_t names_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uint64_t, int> names_held;   /* by the transactions of this process */
}
bool tt_any_name_held(void) { return __atomic_load_n(names_count(), __ATOMIC_ACQUIRE) != 0; }
void tt_name_hold(const std::string &key, bool on)
{
    const uint64_t id = tt_fnv1a_64(key.data(), key.size());
    tt::ScopedLock lock(names_mu);
    int &n = names_held[id];
    if (on ? n++ : --n) return;
    if (!on) names_held.erase(id);
    const int fd = lock_file(NAMES_DEV, 0);
    uint32_t *count = names_count(), cur = __atomic_load_n(count, __ATOMIC_RELAXED);
    if (on) {   /* the lock first: tt_name_held sets the count to 0 when there is none */
        if (fd >= 0) lk(fd, F_OFD_SETLK, F_RDLCK, name_place(id));
        __atomic_add_fetch(count, 1u, __ATOMIC_SEQ_CST);
        return;
    }
    while (cur && !__atomic_compare_exchange_n(count, &cur, cur - 1u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {}
    if (fd >= 0) lk(fd, F_OFD_SETLK, F_UNLCK, name_place(id));
}
bool tt_name_held(const std::string &key)
{
    const uint64_t id = tt_fnv1a_64(key.data(), key.size());
    tt::ScopedLock lock(names_mu);
    if (names_held.count(id)) return true;
    const int fd = lock_file(NAMES_DEV, 0);
    if (fd < 0) return false;
    uint32_t *count = names_count(), n = __atomic_load_n(count, __ATOMIC_SEQ_CST);
    if (others_range(fd, 0, 0 /* all of it */)) return others_range(fd, name_place(id), 1);
    if (names_held.empty()) __atomic_compare_exchange_n(count, &n, 0u, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED);   /* what killed processes left */
    return false;
}

/* the status of opening "path" for DELETE the way MoveFile does (sharing everything) */
static NTSTATUS delete_open_status(entry *e)
{
    if (pending(e)) return ST_DELETE_PENDING;
    if (held(e, B_DENY(2))) return ST_SHARING_VIOLATION;
    return 0;
}
static bool one_inode(const struct stat &a, const struct stat &b) { return a.st_dev == b.st_dev && a.st_ino == b.st_ino; }
/* src and dst name one directory entry: the same file (dev, ino), the same directory (by its dev/ino, whatever path
 * leads there) and the same leaf but for case. Another hard link of the file is another name (review 221 L4: it
 * counted as the same, rename(2) then did nothing and reported success). */
static bool same_entry(const char *src, const char *dst)
{
    const char *a = strrchr(src, '/'), *b = strrchr(dst, '/'), *la = a ? a + 1 : src, *lb = b ? b + 1 : dst;
    /* bug: strcasecmp folds ASCII only, on a case-insensitive host a replacing rename of any other name to its other case unlinked the file */
    if (!tt_name_eq(la, strlen(la), lb, strlen(lb))) return false;
    std::string da = a ? std::string(src, a == src ? 1 : (size_t)(a - src)) : ".", db = b ? std::string(dst, b == dst ? 1 : (size_t)(b - dst)) : ".";
    if (da == db) return true;
    struct stat x, y;
    return !stat(da.c_str(), &x) && !stat(db.c_str(), &y) && one_inode(x, y);
}
/* src and dst (ss, ds: their lstat) are one entry of a folder. A file with one link has one entry, whatever names lead to it: a host folder that
 * ignores case takes more names for one than Windows (a sharp s and ss, composed and decomposed letters; bug, DATA LOSS: the "other link" that went
 * was the only one) */
static bool one_entry(const char *src, const struct stat &ss, const char *dst, const struct stat &ds)
{
    return one_inode(ss, ds) && (S_ISDIR(ss.st_mode) || ss.st_nlink == 1 || same_entry(src, dst));
}
/* two host paths, both there, are one name of one file (ReplaceFile) */
bool tt_same_entry(const char *a, const char *b)
{
    struct stat x, y;
    return !lstat(a, &x) && !lstat(b, &y) && one_entry(a, x, b, y);
}
/* the folder of p ignores case and has the entry in another spelling: a rename or link onto a file keeps the name of that file there.
 * shortcut: not for a name without an ASCII letter, the whole folder would have to be read each time. */
static bool spelled_otherwise(const std::string &p)
{
    struct stat a, b;
    const size_t leaf = p.rfind('/') + 1;
    std::string other = p;
    for (size_t i = leaf; i < p.size() && other == p; i++) if (isalpha((unsigned char)p[i])) other[i] ^= 0x20;
    if (other == p || lstat(other.c_str(), &a) || lstat(p.c_str(), &b) || !one_inode(a, b)) return false;
    DIR *d = opendir(leaf ? p.substr(0, leaf).c_str() : ".");
    if (!d) return false;
    bool there = false;
    while (struct dirent *e = tt_readdir(d)) if (!strcmp(e->d_name, p.c_str() + leaf)) { there = true; break; }
    if (errno) there = true;   /* not known: no rename */
    closedir(d);
    return !there;
}
/* src gets the name want, which can lead to the same file already. Where the host knows case and for a free name that is one step. Else rename(2)
 * would do nothing, so the entry goes through a name of its own: if want is still there then, it is another link of the file, and with replace the
 * entry goes; else the entry becomes want. A failure takes the first step back (a crash in between leaves the file as "~tt-case-*.tmp"). */
static int respell(const char *src, const char *want, bool replace)
{
    if (!tt_move_noreplace(AT_FDCWD, src, AT_FDCWD, want)) return 0;
    struct stat a, b;
    if (errno != EEXIST || lstat(src, &a) || lstat(want, &b) || !one_inode(a, b)) return -1;
    static unsigned seq;
    const char *sl = strrchr(src, '/');
    char leaf[64];
    snprintf(leaf, sizeof leaf, "~tt-case-%x-%x.tmp", (unsigned)getpid(), __atomic_fetch_add(&seq, 1, __ATOMIC_RELAXED));
    const std::string t = std::string(src, sl ? (size_t)(sl - src) + 1 : 0) + leaf;
    if (tt_move_noreplace(AT_FDCWD, src, AT_FDCWD, t.c_str())) return -1;
    int r, e;
    if (lstat(want, &b) || !one_inode(a, b)) r = tt_move_noreplace(AT_FDCWD, t.c_str(), AT_FDCWD, want);
    else if (replace) r = unlink(t.c_str());
    else { r = -1; errno = EEXIST; }
    if (!r) return 0;
    e = errno;
    if (tt_move_noreplace(AT_FDCWD, t.c_str(), AT_FDCWD, src)) tt_log("rename: %s left as %s (%s)\n", src, t.c_str(), strerror(errno));
    errno = e;
    return -1;
}
/* the file dst was replaced and its entry kept its name: it gets the new one, or *name is what it stays */
static void name_as_written(const char *dst, std::string *name)
{
    if ((*name != dst || spelled_otherwise(dst)) && respell(dst, name->c_str(), false)) *name = dst;
}
/* ss, ds: the lstat of src and of dst, or NULL when dst is not there */
static int host_move(const char *src, const struct stat &ss, const char *dst, const struct stat *ds, bool replace, std::string *name)
{
    if (ds && one_inode(ss, *ds)) {
        if (one_entry(src, ss, dst, *ds)) {
            const char *want = name ? name->c_str() : dst, *a = strrchr(src, '/'), *b = strrchr(want, '/');
            if (same_entry(src, want) && !strcmp(a ? a + 1 : src, b ? b + 1 : want) && !spelled_otherwise(want)) return 0;
            return respell(src, want, false);
        }
        if (!replace) { errno = EEXIST; return -1; }
        if (respell(src, dst, true)) return -1;   /* another link of the file: rename(2) does nothing there, the source name goes */
    } else if (replace ? rename(src, dst) : tt_move_noreplace(AT_FDCWD, src, AT_FDCWD, dst)) {
        /* rename(2) puts no folder over a file, Windows does. Only ENOTDIR says so; EINVAL is a file inside the folder (bug: it was moved out and back) */
        std::string kept;
        if (!replace || errno != ENOTDIR || !ds || !S_ISDIR(ss.st_mode) || tt_exchange(AT_FDCWD, src, AT_FDCWD, dst, kept)) return -1;
        unlink(kept.c_str());
    }
    if (name) {
        if (ds) name_as_written(dst, name);
        else *name = dst;
    }
    return 0;
}
int tt_host_move(const char *src, const char *dst, bool replace, std::string *name)
{
    struct stat ss, ds;
    if (lstat(src, &ss)) return -1;
    return host_move(src, ss, dst, lstat(dst, &ds) ? nullptr : &ds, replace, name);
}
/* why the host did not give a file a new name, when the file itself was there (bug: a full disk was "path not found") */
static NTSTATUS new_name_status(int e)
{
    if (e == ENOENT || e == EINVAL) return (NTSTATUS)0xC000003A;   /* OBJECT_PATH_NOT_FOUND: the folder of the new name; a folder into itself */
    switch (tt_errno_to_win(e)) {
    case ERROR_PATH_NOT_FOUND: return (NTSTATUS)0xC000003A;
    case 4: return (NTSTATUS)0xC000011F;      /* TOO_MANY_OPENED_FILES */
    case ERROR_ACCESS_DENIED: case ERROR_DIR_NOT_EMPTY: return ST_ACCESS_DENIED;
    case ERROR_NOT_ENOUGH_MEMORY: return (NTSTATUS)0xC0000017;   /* NO_MEMORY */
    case 17: return (NTSTATUS)0xC00000D4;     /* NOT_SAME_DEVICE */
    case ERROR_SHARING_VIOLATION_: return ST_SHARING_VIOLATION;
    case 112: return (NTSTATUS)0xC000007F;    /* DISK_FULL */
    case ERROR_ALREADY_EXISTS: return ST_NAME_COLLISION;
    case 206: return (NTSTATUS)0xC0000106;    /* NAME_TOO_LONG */
    case 1117: return (NTSTATUS)0xC0000185;   /* IO_DEVICE_ERROR */
    case 1142: return (NTSTATUS)0xC0000265;   /* TOO_MANY_LINKS */
    case 1921: return (NTSTATUS)0xC0000280;   /* REPARSE_POINT_NOT_RESOLVED */
    default: return (NTSTATUS)0xC0000001;     /* UNSUCCESSFUL */
    }
}
/* rename src (a path; o: the handle it is renamed through, or NULL) to dst. flags: REPLACE_IF_EXISTS 1,
 * POSIX_SEMANTICS 2, IGNORE_READONLY_ATTRIBUTE 0x40 (FileRenameInformationEx). The replaced target
 * must not be open (STATUS_ACCESS_DENIED) unless POSIX semantics and every open shares delete; a
 * directory or (without IGNORE_READONLY) read-only target is never replaced. name: as for tt_host_move */
extern "C" bool tt_any_open_file_under(const char *dir_unix);
extern "C" void tt_dirwatch_flush(bool now);
std::string tt_dirwatch_replacing(const char *dst);
void tt_dirwatch_replaced(const std::string &p);
NTSTATUS tt_share_rename(const char *src, tt_object *o, const char *dst, ULONG flags, std::string *name)
{
    struct stat ss, ds;
    if (lstat(src, &ss)) return errno == ENOENT ? (NTSTATUS)0xC0000034 /* OBJECT_NAME_NOT_FOUND */ : new_name_status(errno);
    if (o && o->u.file.access && !(o->u.file.access & DELETE_)) return ST_ACCESS_DENIED;
    if (S_ISDIR(ss.st_mode) && tt_any_open_file_under(src)) return ST_ACCESS_DENIED;
    if (tt_tx_name_taken(src)) return (NTSTATUS)0xC0190001 /* TRANSACTIONAL_CONFLICT */;
    bool target = !lstat(dst, &ds);
    bool one_file = target && one_inode(ss, ds);
    bool same = target && one_entry(src, ss, dst, ds);   /* a case change of one name */
    if (target && !same) {
        if (!(flags & 1)) return ST_NAME_COLLISION;
        if (S_ISDIR(ds.st_mode) || (readonly_file(ds, dst) && !(flags & 0x40))) return ST_ACCESS_DENIED;
    }
    if (tt_tx_name_taken(dst)) return (NTSTATUS)0xC0190001;
    const std::string replaced = target && !one_file ? tt_dirwatch_replacing(dst) : std::string();   /* (takes no lock of ours) */
    const bool old_streams = target && !one_file && S_ISREG(ds.st_mode) && ds.st_nlink == 1 && tt_has_streams(dst);   /* (as remove_name) */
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
            if (open_now && (!(flags & 2) || held(ed, B_DENY(2)))) st = ST_ACCESS_DENIED;
        }
    }
    if (!st) {
        if (host_move(src, ss, dst, target ? &ds : nullptr, flags & 1, name)) {
            st = errno == EEXIST && !same && (flags & 1) ? ST_ACCESS_DENIED
               : errno == EINVAL && target && S_ISDIR(ss.st_mode) && !S_ISDIR(ds.st_mode) ? ST_INVALID_PARAMETER   /* over a file inside it */
               : new_name_status(errno);
        } else {
            /* sweep237 after.old_to_new.* (bug: they stayed as files "old:s", and dst had those of the replaced file) */
            if (old_streams) tt_streams_unlink(dst);
            tt_streams_move(src, name ? name->c_str() : dst, !one_file);
            tt_ci_cache_invalidate_dir(src); tt_ci_cache_invalidate_dir(dst);
            if (target && !one_file) tt_link_mark_drop(dst, &ds);   /* a replaced link's mark goes with it */
            if (S_ISLNK(ss.st_mode)) tt_link_mark_copy(src, &ss, dst, true);   /* a Windows-made link stays one in another directory */
            tt_shortcuts_changed_unix(src); tt_shortcuts_changed_unix(dst);
        }
    }
    if (ed) release(ed);
    if (es) release(es);
    tt_dirwatch_replaced(replaced);
    if (!st && S_ISDIR(ss.st_mode)) tt_dirwatch_flush(true);   /* new in a watched tree: watched before the caller goes on */
    return st;
}
/* FileLinkInformation(Ex): dst becomes another name of o's file, or of the link o is (opened as itself). flags: 1
 * replace an existing name, 2 POSIX semantics (an open target goes too), 0x40 replace a read-only one. As Windows: no
 * directories; a replaced name is neither a directory nor open (bug: the classes failed with INVALID_INFO_CLASS, so
 * Go's os.Root.Link failed with ERROR_INVALID_PARAMETER) */
NTSTATUS tt_share_link(tt_object *o, const char *dst, ULONG flags, std::string *name)   /* name: as for tt_host_move */
{
    struct stat ss, ds;
    if (fstat(o->u.file.fd, &ss)) return (NTSTATUS)0xC000000D;   /* INVALID_PARAMETER */
    if (S_ISDIR(ss.st_mode) || o->u.file.is_dir) return (NTSTATUS)0xC00000BA;   /* FILE_IS_A_DIRECTORY (also a directory link itself) */
    bool target = !lstat(dst, &ds);
    if (target) {
        if (!(flags & 1)) return ST_NAME_COLLISION;
        if (S_ISDIR(ds.st_mode) || (readonly_file(ds, dst) && !(flags & 0x40))) return ST_ACCESS_DENIED;
        if (one_inode(ss, ds)) {   /* already a name of the file */
            name_as_written(dst, name);
            tt_ci_cache_invalidate_dir(dst);
            return 0;
        }
    }
    char from[32];
    snprintf(from, sizeof from, "/proc/self/fd/%d", o->u.file.fd);   /* (an O_PATH link's: the link itself) */
    entry *ed = target ? attach(ds.st_dev, ds.st_ino) : NULL;
    NTSTATUS st = 0;
    if (ed && (held(ed, B_IMAGE) || ((held(ed, B_OPEN) || pending(ed)) && (!(flags & 2) || held(ed, B_DENY(2)))))) st = ST_ACCESS_DENIED;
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
        if (linkat(AT_FDCWD, from, AT_FDCWD, to, AT_SYMLINK_FOLLOW)) st = new_name_status(errno);
        else if (target && rename(to, dst)) { st = new_name_status(errno); unlink(to); }
        else {
            if (target) name_as_written(dst, name);
            tt_ci_cache_invalidate_dir(dst);
            if (target) tt_link_mark_drop(dst, &ds);   /* a replaced link's mark goes with it */
            tt_shortcuts_changed_unix(dst);
        }
    }
    if (ed) release(ed);
    return st;
}

/* A new process holds its inherited files and its program file from CreateProcess on, not from when it has registered them (bug: until
 * then they could be deleted or opened by one alone): the parent takes the locks the child will have, each lock file in an open file
 * description of its own, which goes to the child. The locks last until both have closed it, or have ended. */
void tt_share_hand_over(std::vector<tt_share_hold> &v, const struct stat &st, uint8_t acc, uint8_t deny, bool image, bool mapped)
{
    if (!(S_ISREG(st.st_mode) || S_ISDIR(st.st_mode))) return;
    size_t i = 0;
    while (i < v.size() && (v[i].dev != st.st_dev || v[i].ino % LOCK_FILES != st.st_ino % LOCK_FILES)) i++;
    if (i == v.size()) {
        const int fd = open_lock_file(st.st_dev, st.st_ino);
        if (fd < 0) return;
        v.push_back({ st.st_dev, st.st_ino, fd, 0 });
    }
    v[i].what |= image ? TT_HOLD_IMAGE : TT_HOLD_FILES;
    if (image) v[i].ino = st.st_ino;
    lock_bytes(v[i].fd, lock_place(st.st_ino), image ? IMAGE_BYTES : mapped ? bit(B_MAPPED) : open_bytes(acc, deny), F_RDLCK);
}
/* the child, once the handles are registered: only the program file stays held, until it is mapped (tt_share_image_add) */
static tt_share_hold program = { 0, 0, -1, 0 };
void tt_share_hold_take(const tt_share_hold &h)
{
    if (!(h.what & TT_HOLD_IMAGE)) {
        lk(h.fd, F_OFD_SETLK, F_UNLCK, 0, 0 /* all */);   /* (a child of another thread of the parent can have the descriptor until its exec) */
        close(h.fd);
        return;
    }
    if (h.what & TT_HOLD_FILES) {
        const off_t at = lock_place(h.ino);
        if (at) lk(h.fd, F_OFD_SETLK, F_UNLCK, 0, at);
        lk(h.fd, F_OFD_SETLK, F_UNLCK, at + SLOT, 0 /* to the end */);
    }
    program = h;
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
/* the module of this file, one that is being unloaded only if there is no other; an image that a load has mapped and not
 * listed yet is nobody's (loader.cpp map_pe_unlocked) */
const void *tt_share_image_by_stat(const struct stat &st)
{
    if (!S_ISREG(st.st_mode)) return nullptr;
    const void *dying = nullptr;
    tt::ScopedLock il(images_mu);
    for (const auto &h : images) {
        if (!h.e || h.e->dev != st.st_dev || h.e->ino != st.st_ino) continue;
        const int is = tt::with_module_by_addr(h.key, [&](tt_module *m) { return !m || m->base != h.key ? 0 : module_dying(m) ? 1 : 2; });
        if (is == 2) return h.key;
        if (is) dying = h.key;
    }
    return dying;
}
const void *tt_share_image_by_inode(const char *path)
{
    struct stat st;
    return path && !stat(path, &st) ? tt_share_image_by_stat(st) : nullptr;
}
void tt_share_image_add(const void *key, const char *path)
{
    struct stat st;
    if (!path || stat(path, &st) || !S_ISREG(st.st_mode)) return;
    entry *e = attach(st.st_dev, st.st_ino);
    if (!e) return;
    count_in(e, IMAGE_BYTES);
    entry_ref(e);
    {
        tt::ScopedLock il(images_mu);
        images.push_back({ key, e });
        if (program.fd >= 0 && program.dev == e->dev && program.ino == e->ino) { close(program.fd); program.fd = -1; }
    }
    release(e);
}
void tt_share_image_remove(const void *key)
{
    entry *e = nullptr;
    {
        tt::ScopedLock il(images_mu);
        for (size_t i = 0; i < images.size(); i++) {
            if (images[i].key != key) continue;
            e = images[i].e;
            images[i] = images.back(); images.pop_back();
            break;
        }
    }
    if (!e) return;
    entry_lock(e);
    guard(e);
    count_out(e, IMAGE_BYTES);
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
    count_in(e, DATAFILE_BYTES);
    entry_ref(e);
    {
        tt::ScopedLock il(images_mu);
        df_excl.push_back({ key, e });
    }
    release(e);
    return true;
}
void tt_share_datafile_remove(const void *key)
{
    entry *e = nullptr;
    {
        tt::ScopedLock il(images_mu);
        for (size_t i = 0; i < df_excl.size(); i++) {
            if (df_excl[i].key != key) continue;
            e = df_excl[i].e;
            df_excl[i] = df_excl.back(); df_excl.pop_back();
            break;
        }
    }
    if (!e) return;
    entry_lock(e);
    guard(e);
    count_out(e, DATAFILE_BYTES);
    release(e);
}
