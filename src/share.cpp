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
 *     byte 5     held by a process with a plain 1-link open (without a per-name LNK_DEV lock)
 *     bytes 6-8  held by a process with an open that does not share delete / write / read
 *     byte 9     held by a process that runs the file as an image (its EXE, a DLL it loaded): no open
 *                may write it (ERROR_SHARING_VIOLATION), it cannot be deleted (ERROR_ACCESS_DENIED,
 *                STATUS_CANNOT_DELETE) or replaced, but it can be renamed, as with Windows' image sections
 *     byte 10    held by a process with a section or a view of the file (not SEC_IMAGE): it cannot be made shorter
 *                (ERROR_USER_MAPPED_FILE). Who cuts it has bytes 10 and 11 alone for that time (tt_share_cut)
 *     (in this order a plain 1-link open that reads locks one run of bytes, or two when it shares delete and not the rest)
 *   lnk/lnk-<dev>-<ino>-<hash>   per-name link record (delete-pending / prelink state belongs to the opened name, KU)
 *   doc/doc-<dev>-<ino>-<oid>    per-FILE_OBJECT DELETE_ON_CLOSE record (for PC-1 process exit/kill settle)
 *   .hint                shared counts (del_pending, names, docs, prelinks, monotonic next_id, per-inode doc slots);
 *                        locked bytes: 0 setup guard, 1 any running process, 16 + SHARE_SCHEME running scheme version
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
#include "util/open_eintr.h"
#include "util/readdir.h"
#include "util/share_hold.h"
#include <sys/syscall.h>
extern bool tt_anticheat_eos_game(void);
#include "util/share_map.h"
#include "util/try_alloc.h"
#include <memory>
#include <new>
#include <stdarg.h>
#include "util/keep_errno.h"
#include "util/run_dir.h"
#include "util/fnv1a.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/xattr.h>
extern void tt_dir_unmark_dosattrib(dev_t dev, ino_t ino);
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
bool tt_fd_path(int fd, std::string *out);
uint64_t tt_proc_start(pid_t pid);   /* hbroker.cpp */

namespace {
enum { B_GUARD = 0, B_OPEN = 4, B_PLAIN1 = 5, B_IMAGE = 9, NB = 10, B_MAPPED = 10, B_CUT = 11, SLOT = 16 };
constexpr int B_ACC(int right) { return 3 - right; }    /* right: 0 read, 1 write, 2 delete, as in acc_bits */
constexpr int B_DENY(int right) { return 8 - right; }
constexpr uint8_t PLAIN1_BIT = 0x40;
constexpr uint16_t bit(int byte) { return (uint16_t)(1u << byte); }
constexpr uint16_t IMAGE_BYTES = bit(B_OPEN) | bit(B_DENY(1)) | bit(B_IMAGE), DATAFILE_BYTES = bit(B_OPEN) | bit(B_DENY(1));
constexpr DWORD FILE_READ_DATA_ = 1, FILE_WRITE_DATA_ = 2, FILE_APPEND_DATA_ = 4, FILE_EXECUTE_ = 0x20, DELETE_ = 0x10000;
constexpr NTSTATUS ST_ACCESS_DENIED = (NTSTATUS)0xC0000022, ST_CANNOT_DELETE = (NTSTATUS)0xC0000121,
                   ST_DIRECTORY_NOT_EMPTY = (NTSTATUS)0xC0000101, ST_NAME_COLLISION = (NTSTATUS)0xC0000035,
                   ST_SHARING_VIOLATION = (NTSTATUS)0xC0000043, ST_DELETE_PENDING = (NTSTATUS)0xC0000056,
                   ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D;
constexpr DWORD ERROR_SHARING_VIOLATION_ = 32, ERROR_DIRECTORY_ = 267;

struct handle_tag {
    const tt_object *o;
    uint64_t obj_id;    /* 0 unless DELETE_ON_CLOSE or shared across processes */
    uint64_t link_id;   /* 0 on 1-link fast path without link record */
    bool shared;        /* exported or adopted across processes */
};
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
    std::vector<handle_tag> tags;   /* empty on 1-link non-DOC hot path (0 heap allocs) */
    std::unique_ptr<std::unordered_map<const tt_object *, size_t>> tag_idx;   /* lazy O(1) index when tags >= 16 */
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
constexpr unsigned DOC_SLOTS = 512;
struct share_hint {
    uint32_t magic;
    uint32_t multi;         /* 1 for processes of an older Titania, which took a way of their own while it was 0 */
    uint32_t del_pending;   /* count of delete-pending link records */
    uint32_t names;         /* count of names that transactions hold; not less than there are */
    uint32_t docs;          /* count of doc-* records */
    uint32_t prelinks;      /* count of lnk-* records with LNK_PRELINK */
    uint64_t next_id;       /* monotonic non-zero id for obj_id / link_id */
    uint16_t doc[DOC_SLOTS];/* per-inode count of doc-* records: 0 => no syscalls */
};
static_assert(sizeof(share_hint) <= 4096);
static_assert(offsetof(share_hint, next_id) == 24 && offsetof(share_hint, doc) == 32, "32/64 shared layout");
inline uint16_t &doc_slot(share_hint *h, dev_t dev, ino_t ino)
{
    return h->doc[((uint64_t)ino * 0x9e3779b97f4a7c15ULL ^ (uint64_t)dev * 0xbf58476d1ce4e5b9ULL) >> 55];
}
/* Lock-scheme version: bump whenever share_hint, lock byte slots, or lock-file naming changes.
 * 1: <dev>-<ino> per inode (pre-5c139047b); 2: locks-<dev>-<nn> + doc/lnk.
 * Every running process holds a shared OFD lock on byte 16 + SHARE_SCHEME of .hint (bytes 16..63). */
constexpr int SHARE_SCHEME = 2;
constexpr dev_t OBJ_DEV = (dev_t)~2ull, LNK_DEV = (dev_t)~3ull;
enum { PEND_NORMAL = 1, PEND_POSIX = 2, PEND_FROM_DEAD = 4, PEND_MASK = 7, LNK_PRELINK = 8 };
/* Lock order: per-entry e->mu, then its guard (canonical (dev, ino) order for pairs) -> shard.mu.
 * No system call for a file is made under shard.mu. */
constexpr size_t SHARD_COUNT = 32;
struct alignas(64) shard {
    pthread_rwlock_t mu = PTHREAD_RWLOCK_INITIALIZER;
    std::unordered_map<dev_ino, entry *, dev_ino_hash> entries;
};
static_assert(alignof(shard) >= 64 && (sizeof(shard) % 64) == 0);
shard shards[SHARD_COUNT];
inline shard &shard_for(dev_t dev, ino_t ino) { return shards[dev_ino_hash{}(dev_ino{ dev, ino }) & (SHARD_COUNT - 1)]; }
pthread_mutex_t images_mu = PTHREAD_MUTEX_INITIALIZER;
char lock_dir[PATH_MAX];
int lock_dir_fd = -1;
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
void entry_lock(entry *e) { pthread_mutex_lock(&e->mu); }
void entry_unlock(entry *e) { pthread_mutex_unlock(&e->mu); }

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
    int r;
    do r = fcntl(fd, F_OFD_GETLK, &f); while (r < 0 && errno == EINTR);
    return r == 0 && f.l_type != F_UNLCK;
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

void doc_count(share_hint *h, dev_t dev, ino_t ino, bool on)
{
    if (!h) return;
    if (on) {
        __atomic_add_fetch(&doc_slot(h, dev, ino), (uint16_t)1, __ATOMIC_SEQ_CST);
        __atomic_add_fetch(&h->docs, 1u, __ATOMIC_SEQ_CST);
    } else {
        uint16_t s = __atomic_load_n(&doc_slot(h, dev, ino), __ATOMIC_RELAXED);
        while (s > 0 && !__atomic_compare_exchange_n(&doc_slot(h, dev, ino), &s, (uint16_t)(s - 1), false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {}
        uint32_t d = __atomic_load_n(&h->docs, __ATOMIC_RELAXED);
        while (d > 0 && !__atomic_compare_exchange_n(&h->docs, &d, d - 1u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {}
    }
}
bool parse_doc_name(const char *name, dev_t *dev, ino_t *ino, uint64_t *obj_id)
{
    unsigned long long d, i, oid;
    if (sscanf(name, "doc-%llx-%llx-%llx", &d, &i, &oid) != 3 || !oid) return false;
    *dev = (dev_t)d; *ino = (ino_t)i; *obj_id = (uint64_t)oid;
    return true;
}
bool parse_lnk_name(const char *name, dev_t *dev, ino_t *ino, uint64_t *phash)
{
    unsigned long long d, i, ph;
    if (sscanf(name, "lnk-%llx-%llx-%llx", &d, &i, &ph) != 3) return false;
    *dev = (dev_t)d; *ino = (ino_t)i; *phash = (uint64_t)ph;
    return true;
}
/* Small-stack path/readlink buffer (512 B inline, fallible malloc fallback for long paths). */
struct SharePathBuf {
    char s[512];
    char *h = nullptr;
    size_t cap = sizeof s;
    char *data() { return h ? h : s; }
    const char *c_str() const { return h ? h : s; }
    bool fmt(const char *f, ...) __attribute__((format(printf, 2, 3))) {
        va_list a, b;
        va_start(a, f);
        va_copy(b, a);
        int n = vsnprintf(data(), cap, f, a);
        va_end(a);
        if (n < 0) { va_end(b); return false; }
        if ((size_t)n < cap) { va_end(b); return true; }
        char *p = (char *)malloc((size_t)n + 1);
        if (!p) { va_end(b); return false; }
        free(h); h = p; cap = (size_t)n + 1;
        vsnprintf(h, cap, f, b);
        va_end(b);
        return true;
    }
    ssize_t readlink_at(int dfd, const char *path) {
        for (;;) {
            ssize_t n = dfd == AT_FDCWD ? ::readlink(path, data(), cap - 1)
                                        : ::readlinkat(dfd, path, data(), cap - 1);
            if (n <= 0) return n;
            if ((size_t)n < cap - 1) { data()[n] = 0; return n; }
            if (cap > SIZE_MAX / 2) return -1;
            char *p = (char *)malloc(cap * 2);
            if (!p) return -1;
            free(h); h = p; cap *= 2;
        }
    }
    ~SharePathBuf() { free(h); }
};
/* nobody else is there: the marks of killed processes go, except surviving doc-* (and pending lnk-*) for tt_share_settle */
void clear_old_files(share_hint *h)
{
    h->docs = 0;
    h->del_pending = 0;
    h->prelinks = 0;
    memset(h->doc, 0, sizeof h->doc);
    uint64_t max_id = __atomic_load_n(&h->next_id, __ATOMIC_RELAXED);
    DIR *d = opendir(lock_dir);
    if (d) {
        while (struct dirent *e = tt_readdir(d))
            if (e->d_name[0] != '.' && strncmp(e->d_name, "locks-", 6) && strcmp(e->d_name, "doc") && strcmp(e->d_name, "lnk"))
                unlinkat(dirfd(d), e->d_name, 0);
        closedir(d);
    }
    SharePathBuf sub, b;
    if (sub.fmt("%s/doc", lock_dir)) {
        if (DIR *dd = opendir(sub.c_str())) {
            dev_t dev; ino_t ino; uint64_t oid;
            while (struct dirent *e = tt_readdir(dd)) {
                if (e->d_name[0] == '.') continue;
                if (parse_doc_name(e->d_name, &dev, &ino, &oid)) {
                    doc_count(h, dev, ino, true);
                    if (oid > max_id) max_id = oid;
                    if (b.readlink_at(dirfd(dd), e->d_name) > 0) {
                        unsigned long long lid = 0;
                        if (sscanf(b.c_str(), "%llu ", &lid) == 1 && lid > max_id) max_id = lid;
                    }
                } else unlinkat(dirfd(dd), e->d_name, 0);
            }
            closedir(dd);
        }
    }
    if (sub.fmt("%s/lnk", lock_dir)) {
        if (DIR *ld = opendir(sub.c_str())) {
            dev_t dev; ino_t ino; uint64_t ph;
            while (struct dirent *e = tt_readdir(ld)) {
                if (e->d_name[0] == '.') continue;
                ssize_t n = parse_lnk_name(e->d_name, &dev, &ino, &ph) ? b.readlink_at(dirfd(ld), e->d_name) : -1;
                unsigned long long lid = 0; unsigned pend = 0;
                if (n > 0 && sscanf(b.c_str(), "%llu %u ", &lid, &pend) == 2 && (pend & PEND_MASK)) {
                    __atomic_add_fetch(&h->del_pending, 1u, __ATOMIC_RELAXED);
                    if (pend & LNK_PRELINK) __atomic_add_fetch(&h->prelinks, 1u, __ATOMIC_RELAXED);
                    if (lid > max_id) max_id = lid;
                } else unlinkat(dirfd(ld), e->d_name, 0);
            }
            closedir(ld);
        }
    }
    if (max_id < 1) max_id = 1;
    __atomic_store_n(&h->next_id, max_id, __ATOMIC_RELEASE);
}
/* Do processes started by another Titania lock scheme still run alongside us? */
bool other_schemes(int hint)
{
    static_assert(SHARE_SCHEME >= 1 && SHARE_SCHEME < 47, "SHARE_SCHEME fits in .hint lock bytes 16..62 with non-empty upper range");
    if (others_range(hint, 16, SHARE_SCHEME) ||
        others_range(hint, 16 + SHARE_SCHEME + 1, 64 - 16 - SHARE_SCHEME - 1))
        return true;
    /* Scheme 1 (pre-5c139047b) held no byte in 16..63; check for actively locked <dev>-<ino> files. */
    DIR *d = opendir(lock_dir);
    bool r = false;
    while (struct dirent *e = d && !r ? tt_readdir(d) : nullptr) {
        unsigned long long a, b;
        int end = 0;
        if (sscanf(e->d_name, "%llx-%llx%n", &a, &b, &end) != 2 || e->d_name[end]) continue;
        const int fd = tt_openat_eintr(dirfd(d), e->d_name, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        struct stat st;
        r = fd >= 0 && !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() && others_range(fd, 0, 0 /* whole file */);
        if (fd >= 0) close(fd);
    }
    if (d) closedir(d);
    return r;
}
void init_lock_dir(void)
{
    tt::KeepErrno keep_errno;
    if (!tt_shared_run_dir("titania-share", lock_dir, sizeof lock_dir))
        snprintf(lock_dir, sizeof lock_dir, "/nonexistent/titania-share");
    SharePathBuf hp;
    if (lock_dir[0] && strncmp(lock_dir, "/nonexistent/", 13) != 0 &&
        hp.fmt("%s/.hint", lock_dir)) {
        SharePathBuf sub;
        if (sub.fmt("%s/doc", lock_dir)) (void)mkdir(sub.c_str(), 0700);
        if (sub.fmt("%s/lnk", lock_dir)) (void)mkdir(sub.c_str(), 0700);
        lock_dir_fd = tt_open_eintr(lock_dir, O_PATH | O_DIRECTORY | O_CLOEXEC);
        int fd = tt_open_eintr(hp.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
        if (fd >= 0) {
            struct stat hst;
            if (!fstat(fd, &hst) && S_ISREG(hst.st_mode) &&
                hst.st_uid == geteuid() && !(hst.st_mode & 077) &&
                tt_fd_fill(fd, 4096) && !fstat(fd, &hst) && hst.st_size >= 4096) {
#ifdef __x86_64__
                void *m = ::tt_anticheat_eos_game()
                    ? (void *)syscall(SYS_mmap, (void *)nullptr, (size_t)4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)0)
                    : mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
#else
                void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
#endif
                if (m != MAP_FAILED) {
                    auto *h = (share_hint *)m;
                    tt_nosuspend_enter();
                    tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    lk(fd, F_OFD_SETLKW, F_WRLCK, 0);
                    __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    bool mismatch = false;
                    if (!others_range(fd, 1, 1) && !others_range(fd, 16, 48)) {
                        clear_old_files(h);
                        __atomic_store_n(&h->magic, HINT_MAGIC, __ATOMIC_RELAXED);
                        __atomic_store_n(&h->names, 0u, __ATOMIC_RELEASE);
                    } else {
                        if (!__atomic_load_n(&h->next_id, __ATOMIC_ACQUIRE))
                            __atomic_store_n(&h->next_id, 1ull, __ATOMIC_RELEASE);
                        /* Emit once when the first process of our scheme joins another running scheme. */
                        mismatch = !others_range(fd, 16 + SHARE_SCHEME, 1) && other_schemes(fd);
                    }
                    __atomic_store_n(&h->multi, 1u, __ATOMIC_SEQ_CST);
                    lk(fd, F_OFD_SETLK, F_RDLCK, 1);
                    lk(fd, F_OFD_SETLK, F_RDLCK, 16 + SHARE_SCHEME);
                    lk(fd, F_OFD_SETLK, F_UNLCK, 0);
                    tt_nosuspend_leave();
                    if (mismatch)
                        tt_log("programs started by another version of Titania are still running (share scheme != %d): "
                               "they and new programs do not see which files the other has open; close them before continuing\n",
                               SHARE_SCHEME);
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
/* the lock file of an inode and the place of its bytes there: the same for 32- and 64-bit processes */
int open_lock_file(dev_t dev, ino_t ino)
{
    const char *d = dir_path();
    const size_t need = strlen(d) + 64;
    tt::Malloc<char> p((char *)malloc(need));
    if (!p) { errno = ENOMEM; return -1; }
    snprintf(p.get(), need, "%s/locks-%llx-%02x", d, (unsigned long long)dev, (unsigned)((uint64_t)ino % LOCK_FILES));
    return open(p.get(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 01600);   /* (sticky: kept by those who tidy up runtime directories) */
}
int open_lock_file_eintr(dev_t dev, ino_t ino)
{
    int fd;
    do { fd = open_lock_file(dev, ino); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0) { int e = errno; close(fd); errno = e; return -1; }
    if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077)) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    return fd;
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
        d = new (std::nothrow) dev_locks{ dev, head, {} };
        if (!d) return -1;
        if (__atomic_compare_exchange_n(&locks_head, &head, d, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) break;
        delete d;
    }
    int *slot = &d->fd1[(uint64_t)ino % LOCK_FILES], have = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (__builtin_expect(have, 1)) return have - 1;
    const int fd = open_lock_file_eintr(dev, ino);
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
/* ---- per-id OFD locks (OBJ_DEV for FILE_OBJECT, LNK_DEV for hard-link name) */
constexpr size_t ID_SHARDS = 32;
struct alignas(64) id_shard {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<dev_ino, int, dev_ino_hash> counts;
};
static_assert(alignof(id_shard) >= 64 && (sizeof(id_shard) % 64) == 0);
id_shard id_shards[ID_SHARDS];
inline id_shard &id_shard_for(dev_t vdev, uint64_t id)
{
    return id_shards[dev_ino_hash{}(dev_ino{ vdev, (ino_t)id }) & (ID_SHARDS - 1)];
}
uint64_t local_next_id = 1;
uint64_t alloc_id(void)
{
    share_hint *h = get_hint();
    return h ? __atomic_add_fetch(&h->next_id, 1ull, __ATOMIC_RELAXED)
             : __atomic_add_fetch(&local_next_id, 1ull, __ATOMIC_RELAXED);
}
void id_in(dev_t vdev, uint64_t id)
{
    if (!id) return;
    const int fd = lock_file(vdev, (ino_t)id);
    id_shard &s = id_shard_for(vdev, id);
    tt::ScopedLock l(s.mu);
    auto it = s.counts.find({ vdev, (ino_t)id });
    if (it != s.counts.end()) { it->second++; return; }
    if (!tt::try_hash_insert_probe(s.counts)) return;
    s.counts.emplace(dev_ino{ vdev, (ino_t)id }, 1);
    if (fd >= 0) lk(fd, F_OFD_SETLK, F_RDLCK, lock_place((ino_t)id));
}
void id_out(dev_t vdev, uint64_t id)
{
    if (!id) return;
    const int fd = lock_file(vdev, (ino_t)id);
    id_shard &s = id_shard_for(vdev, id);
    tt::ScopedLock l(s.mu);
    auto it = s.counts.find({ vdev, (ino_t)id });
    if (it == s.counts.end()) return;
    if (!--it->second) {
        s.counts.erase(it);
        if (fd >= 0) lk(fd, F_OFD_SETLK, F_UNLCK, lock_place((ino_t)id));
    }
}
bool id_held_here(dev_t vdev, uint64_t id)
{
    if (!id) return false;
    id_shard &s = id_shard_for(vdev, id);
    tt::ScopedLock l(s.mu);
    auto it = s.counts.find({ vdev, (ino_t)id });
    return it != s.counts.end() && it->second > 0;
}
bool id_held_other(dev_t vdev, uint64_t id)
{
    if (!id) return false;
    const int fd = lock_file(vdev, (ino_t)id);
    return fd >= 0 && others_range(fd, lock_place((ino_t)id), 1);
}
bool id_held(dev_t vdev, uint64_t id) { return id_held_here(vdev, id) || id_held_other(vdev, id); }

/* ---- per-name (lnk-*) and per-object (doc-*) records, all accessed under guard(e) */
uint64_t my_proc_start(void) { static const uint64_t s = tt_proc_start(getpid()); return s; }
bool file_statx(int dirfd, const char *path, int flags, struct statx *x, uint64_t *birth, uint64_t *changed)
{
    if (statx(dirfd, path, flags | AT_SYMLINK_NOFOLLOW, STATX_INO | STATX_BTIME | STATX_CTIME | STATX_NLINK | STATX_TYPE, x)) return false;
    *birth = (x->stx_mask & STATX_BTIME) ? (uint64_t)x->stx_btime.tv_sec * 1000000000ull + (uint64_t)x->stx_btime.tv_nsec : 0;
    *changed = (uint64_t)x->stx_ctime.tv_sec * 1000000000ull + (uint64_t)x->stx_ctime.tv_nsec;
    return true;
}
bool canon_path_of(const char *p, std::string *out)
{
    const int f = tt_open_eintr(p, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (f < 0) return false;
    const bool ok = tt_fd_path(f, out);
    close(f);
    return ok;
}
bool canon_path_matching(const char *p, dev_t dev, ino_t ino, std::string *out)
{
    if (!p || !*p) return false;
    struct stat st;
    int f = tt_open_eintr(p, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (f >= 0 && !fstat(f, &st) && st.st_dev == dev && st.st_ino == ino) {
        const bool ok = tt_fd_path(f, out);
        close(f);
        return ok;
    }
    if (f >= 0) close(f);
    f = tt_open_eintr(p, O_PATH | O_CLOEXEC);
    if (f < 0) return false;
    const bool ok = !fstat(f, &st) && st.st_dev == dev && st.st_ino == ino && tt_fd_path(f, out);
    close(f);
    return ok;
}
/* Zero-data-loss identity check: non-symlink parent dir, exact (dev, ino), matching birth, and matching ctime when check_ctime.
 * When folder_out is non-null and doc_same returns true, *folder_out receives the verified O_PATH directory fd (caller closes). */
bool doc_same(dev_t dev, ino_t ino, const std::string &path, uint64_t birth, uint64_t changed,
              bool check_ctime, bool allow_no_birth, uint64_t *ctime_out = nullptr, int *folder_out = nullptr)
{
    const size_t leaf = path.rfind('/');
    if (leaf == std::string::npos || (!birth && !allow_no_birth)) return false;
    if (check_ctime && !changed) return false;
    const std::string in = leaf ? path.substr(0, leaf) : "/";
    const int folder = tt_open_eintr(in.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (folder < 0) return false;
    std::string dir;
    struct statx x;
    uint64_t nb = 0, nc = 0;
    const bool ok = tt_fd_path(folder, &dir) && dir == in &&
                    file_statx(folder, path.c_str() + leaf + 1, AT_STATX_FORCE_SYNC, &x, &nb, &nc) &&
                    makedev(x.stx_dev_major, x.stx_dev_minor) == dev && x.stx_ino == ino &&
                    (!birth || nb == birth) && (!check_ctime || nc == changed);
    if (ok && folder_out) *folder_out = folder;
    else close(folder);
    if (ok && ctime_out) *ctime_out = nc;
    return ok;
}
void hint_adj(uint32_t *field, bool on)
{
    if (!field) return;
    if (on) __atomic_add_fetch(field, 1u, __ATOMIC_SEQ_CST);
    else {
        uint32_t cur = __atomic_load_n(field, __ATOMIC_RELAXED);
        while (cur > 0 && !__atomic_compare_exchange_n(field, &cur, cur - 1u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {}
    }
}
bool any_pending(void)
{
    share_hint *h = get_hint();
    return !h || __atomic_load_n(&h->del_pending, __ATOMIC_ACQUIRE);
}
void pending_adj(bool on) { share_hint *h = get_hint(); hint_adj(h ? &h->del_pending : nullptr, on); }
bool any_prelink(void)
{
    share_hint *h = get_hint();
    return h && __builtin_expect(__atomic_load_n(&h->prelinks, __ATOMIC_ACQUIRE) != 0, 0);
}
void prelink_adj(bool on) { share_hint *h = get_hint(); hint_adj(h ? &h->prelinks : nullptr, on); }
bool doc_maybe(dev_t dev, ino_t ino)
{
    share_hint *h = get_hint();
    return h && __builtin_expect(__atomic_load_n(&h->docs, __ATOMIC_ACQUIRE) != 0, 0) &&
           __atomic_load_n(&doc_slot(h, dev, ino), __ATOMIC_ACQUIRE) != 0;
}
struct lnk_rec {
    uint64_t link_id = 0, posix_obj = 0, birth = 0, changed = 0, start = 0;
    int pid = 0;
    unsigned pend = 0;
    std::string path;
};
const char *lnk_file_path(SharePathBuf &b, dev_t dev, ino_t ino, const std::string &path)
{
    const uint64_t ph = tt_fnv1a_64(path.data(), path.size());
    return b.fmt("%s/lnk/lnk-%llx-%llx-%016llx", dir_path(), (unsigned long long)dev, (unsigned long long)ino, (unsigned long long)ph)
           ? b.c_str() : nullptr;
}
bool lnk_parse(const char *s, lnk_rec *out)
{
    unsigned long long lid = 0, po = 0, b = 0, c = 0, st = 0;
    unsigned pend = 0; int pid = 0, off = 0;
    if (sscanf(s, "%llu %u %llu %llu %llu %d %llu %n", &lid, &pend, &po, &b, &c, &pid, &st, &off) != 7 || s[off] != '/') return false;
    out->link_id = lid; out->pend = pend; out->posix_obj = po; out->birth = b; out->changed = c; out->pid = pid; out->start = st;
    out->path = s + off;
    return true;
}
bool lnk_read_at_fd(int dfd, const char *fp, lnk_rec *out)
{
    if (!fp) return false;
    SharePathBuf b;
    if (b.readlink_at(dfd, fp) <= 0) return false;
    return lnk_parse(b.c_str(), out);
}
bool lnk_read_at(const char *fp, lnk_rec *out) { return lnk_read_at_fd(AT_FDCWD, fp, out); }
bool lnk_read(dev_t dev, ino_t ino, const std::string &path, lnk_rec *out)
{
    if (path.empty()) return false;
    SharePathBuf fp;
    return lnk_read_at(lnk_file_path(fp, dev, ino, path), out) && out->path == path;
}
bool lnk_write(dev_t dev, ino_t ino, const lnk_rec &r)
{
    if (r.path.empty() || !r.link_id) return false;
    SharePathBuf fp;
    const char *fp_s = lnk_file_path(fp, dev, ino, r.path);
    if (!fp_s) return false;
    lnk_rec old;
    const bool had = lnk_read_at(fp_s, &old);
    const bool was_p = had && (old.pend & PEND_MASK) != 0, now_p = (r.pend & PEND_MASK) != 0;
    const bool was_pl = had && (old.pend & LNK_PRELINK) != 0, now_pl = (r.pend & LNK_PRELINK) != 0;
    if (now_p && !was_p) pending_adj(true);
    if (now_pl && !was_pl) prelink_adj(true);
    char head[160];
    snprintf(head, sizeof head, "%llu %u %llu %llu %llu %d %llu ",
             (unsigned long long)r.link_id, r.pend, (unsigned long long)r.posix_obj,
             (unsigned long long)r.birth, (unsigned long long)r.changed, r.pid, (unsigned long long)r.start);
    if (had) unlink(fp_s);
    if (symlink((head + r.path).c_str(), fp_s)) {
        if (now_p) pending_adj(false);
        if (now_pl) prelink_adj(false);
        return false;
    }
    if (!now_p && was_p) pending_adj(false);
    if (!now_pl && was_pl) prelink_adj(false);
    return true;
}
void lnk_drop(dev_t dev, ino_t ino, const std::string &path)
{
    if (path.empty()) return;
    SharePathBuf fp;
    const char *fp_s = lnk_file_path(fp, dev, ino, path);
    if (!fp_s) return;
    lnk_rec old;
    const bool had = lnk_read_at(fp_s, &old) && old.path == path;
    if (had && !unlink(fp_s)) {
        if (old.pend & PEND_MASK) pending_adj(false);
        if (old.pend & LNK_PRELINK) prelink_adj(false);
    }
}
bool lnk_ensure(dev_t dev, ino_t ino, const std::string &path, lnk_rec *out)
{
    if (lnk_read(dev, ino, path, out)) return true;
    *out = {};
    out->link_id = alloc_id();
    out->path = path;
    return lnk_write(dev, ino, *out);
}
bool lnk_is_pending(dev_t dev, ino_t ino, const std::string &path)
{
    lnk_rec r;
    return any_pending() && lnk_read(dev, ino, path, &r) && (r.pend & PEND_MASK) != 0;
}

struct doc_rec {
    uint64_t obj_id = 0, link_id = 0, birth = 0, changed = 0, start1 = 0, start2 = 0;
    int pid1 = 0, pid2 = 0;
    std::string path;
};
const char *doc_file_path(SharePathBuf &b, dev_t dev, ino_t ino, uint64_t obj_id)
{
    return b.fmt("%s/doc/doc-%llx-%llx-%llx", dir_path(), (unsigned long long)dev, (unsigned long long)ino, (unsigned long long)obj_id)
           ? b.c_str() : nullptr;
}
bool doc_read(dev_t dev, ino_t ino, uint64_t obj_id, doc_rec *out)
{
    if (!obj_id || !doc_maybe(dev, ino)) return false;
    SharePathBuf fp;
    const char *fp_s = doc_file_path(fp, dev, ino, obj_id);
    if (!fp_s) return false;
    SharePathBuf b;
    if (b.readlink_at(AT_FDCWD, fp_s) <= 0) return false;
    unsigned long long lid = 0, br = 0, ch = 0, s1 = 0, s2 = 0;
    int p1 = 0, p2 = 0, off = 0;
    const char *bs = b.c_str();
    if (sscanf(bs, "%llu %llu %llu %d %llu %d %llu %n", &lid, &br, &ch, &p1, &s1, &p2, &s2, &off) != 7 || bs[off] != '/') return false;
    out->obj_id = obj_id; out->link_id = lid; out->birth = br; out->changed = ch;
    out->pid1 = p1; out->start1 = s1; out->pid2 = p2; out->start2 = s2; out->path = bs + off;
    return true;
}
bool doc_write(dev_t dev, ino_t ino, const doc_rec &d, bool update_existing = false)
{
    share_hint *h = get_hint();
    if (!h || !d.obj_id || !d.link_id || d.path.empty()) return false;
    SharePathBuf fp;
    const char *fp_s = doc_file_path(fp, dev, ino, d.obj_id);
    if (!fp_s) return false;
    char head[192];
    snprintf(head, sizeof head, "%llu %llu %llu %d %llu %d %llu ",
             (unsigned long long)d.link_id, (unsigned long long)d.birth, (unsigned long long)d.changed,
             d.pid1, (unsigned long long)d.start1, d.pid2, (unsigned long long)d.start2);
    if (update_existing) {
        if (unlink(fp_s)) return false;
        if (symlink((head + d.path).c_str(), fp_s)) { doc_count(h, dev, ino, false); return false; }
        return true;
    }
    doc_count(h, dev, ino, true);
    if (symlink((head + d.path).c_str(), fp_s)) { doc_count(h, dev, ino, false); return false; }
    return true;
}
void doc_drop(dev_t dev, ino_t ino, uint64_t obj_id)
{
    if (!obj_id || !doc_maybe(dev, ino)) return;
    SharePathBuf fp;
    const char *fp_s = doc_file_path(fp, dev, ino, obj_id);
    if (fp_s && !unlink(fp_s)) doc_count(get_hint(), dev, ino, false);
}
void doc_clear_owner(dev_t dev, ino_t ino, uint64_t obj_id, int pid, uint64_t start)
{
    doc_rec dr;
    if (!doc_read(dev, ino, obj_id, &dr) || dr.pid1 < 0) return;
    bool ch = false;
    if (dr.pid2 == pid && dr.start2 == start) { dr.pid2 = 0; dr.start2 = 0; ch = true; }
    if (dr.pid1 == pid && dr.start1 == start) { dr.pid1 = dr.pid2; dr.start1 = dr.start2; dr.pid2 = 0; dr.start2 = 0; ch = true; }
    if (ch) doc_write(dev, ino, dr, true);
}
DIR *open_sub_dir(const char *sub_name)
{
    const char *base = dir_path();
    if (lock_dir_fd >= 0) {
        int dfd = tt_openat_eintr(lock_dir_fd, sub_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd >= 0) {
            DIR *dp = fdopendir(dfd);
            if (dp) return dp;
            close(dfd);
        }
    }
    SharePathBuf sub;
    return sub.fmt("%s/%s", base, sub_name) ? opendir(sub.c_str()) : nullptr;
}
std::vector<uint64_t> doc_ids_of(dev_t dev, ino_t ino)
{
    std::vector<uint64_t> out;
    if (!doc_maybe(dev, ino)) return out;
    DIR *dd = open_sub_dir("doc");
    if (!dd) return out;
    char pfx[64];
    const int pfx_n = snprintf(pfx, sizeof pfx, "doc-%llx-%llx-", (unsigned long long)dev, (unsigned long long)ino);
    const size_t pfx_len = pfx_n > 0 ? (size_t)pfx_n : 0;
    while (struct dirent *e = tt_readdir(dd)) {
        if (!pfx_len || strncmp(e->d_name, pfx, pfx_len) != 0) continue;
        char *end = nullptr;
        unsigned long long oid = strtoull(e->d_name + pfx_len, &end, 16);
        if (!oid || end == e->d_name + pfx_len || *end != '\0') continue;
        if (!tt::try_vec_grow(out, out.size() + 1)) break;
        out.push_back((uint64_t)oid);
    }
    closedir(dd);
    return out;
}
template <class F> void for_each_lnk(bool filter, dev_t fdev, ino_t fino, F fn)
{
    DIR *ld = open_sub_dir("lnk");
    if (!ld) return;
    char pfx[64];
    size_t pfx_len = 0;
    if (filter) {
        int n = snprintf(pfx, sizeof pfx, "lnk-%llx-%llx-", (unsigned long long)fdev, (unsigned long long)fino);
        if (n > 0) pfx_len = (size_t)n;
    }
    dev_t d; ino_t i; uint64_t ph;
    while (struct dirent *de = tt_readdir(ld)) {
        if (filter) {
            if (!pfx_len || strncmp(de->d_name, pfx, pfx_len) != 0) continue;
            d = fdev; i = fino;
        } else {
            if (strncmp(de->d_name, "lnk-", 4) != 0 || !parse_lnk_name(de->d_name, &d, &i, &ph)) continue;
        }
        lnk_rec lr;
        if (lnk_read_at_fd(dirfd(ld), de->d_name, &lr)) {
            if (!fn(d, i, lr)) break;
        }
    }
    closedir(ld);
}
template <class F> void for_each_doc(F fn)
{
    DIR *dd = open_sub_dir("doc");
    if (!dd) return;
    dev_t d; ino_t i; uint64_t oid;
    while (struct dirent *de = tt_readdir(dd))
        if (!strncmp(de->d_name, "doc-", 4) && parse_doc_name(de->d_name, &d, &i, &oid)) fn(d, i, oid);
    closedir(dd);
}
bool plain1_held(entry *e, int excl_here = 0) { return e->cnt[B_PLAIN1] > excl_here || others(e, bit(B_PLAIN1)); }
bool any_prelink_other(entry *e, const std::string &path)
{
    if (!any_prelink()) return false;
    bool found = false;
    for_each_lnk(true, e->dev, e->ino, [&](dev_t, ino_t, const lnk_rec &lr) -> bool {
        if ((lr.pend & LNK_PRELINK) && lr.path != path) { found = true; return false; }
        return true;
    });
    return found;
}
/* whether any open handle (in this or another process) still holds this specific name */
bool name_held(entry *e, uint64_t link_id, unsigned lr_pend, const std::string &path, int excl_plain1_here = 0)
{
    if (link_id && id_held(LNK_DEV, link_id)) return true;
    if (!plain1_held(e, excl_plain1_here)) return false;
    if (lr_pend & LNK_PRELINK) return true;
    return !any_prelink_other(e, path);
}
bool name_held_other(entry *e, uint64_t link_id, unsigned lr_pend, const std::string &path)
{
    if (link_id && id_held_other(LNK_DEV, link_id)) return true;
    if (!others(e, bit(B_PLAIN1))) return false;
    if (lr_pend & LNK_PRELINK) return true;
    return !any_prelink_other(e, path);
}
void lnk_tombstone_prelink(entry *e)
{
    lnk_rec tb;
    if (lnk_ensure(e->dev, e->ino, "//", &tb) && !(tb.pend & LNK_PRELINK)) {
        tb.pend |= LNK_PRELINK;
        lnk_write(e->dev, e->ino, tb);
    }
}
/* drop an unlinked name's lnk and doc records; write "//" tombstone BEFORE dropping if it carried LNK_PRELINK
 * while B_PLAIN1 is still held so h->prelinks never dips 1->0->1 across concurrent opens. */
void lnk_unlink_drop(entry *e, const std::string &path, int excl_plain1_here = 0)
{
    lnk_rec old;
    if (lnk_read(e->dev, e->ino, path, &old) && (old.pend & LNK_PRELINK) && plain1_held(e, excl_plain1_here))
        lnk_tombstone_prelink(e);
    lnk_drop(e->dev, e->ino, path);
    for (uint64_t oid : doc_ids_of(e->dev, e->ino)) {
        doc_rec dr;
        if (doc_read(e->dev, e->ino, oid, &dr) && dr.path == path) doc_drop(e->dev, e->ino, oid);
    }
}
bool has_any_pending_lnk(entry *e)
{
    if (!any_pending()) return false;
    bool found = false;
    for_each_lnk(true, e->dev, e->ino, [&](dev_t, ino_t, const lnk_rec &lr) -> bool {
        if (lr.pend & PEND_MASK) { found = true; return false; }
        return true;
    });
    return found;
}
void tag_idx_build(entry *e)
{
    auto m = std::unique_ptr<std::unordered_map<const tt_object *, size_t>>(
        new (std::nothrow) std::unordered_map<const tt_object *, size_t>());
    if (!m) return;
    for (size_t i = 0; i < e->tags.size(); i++) {
        if (!tt::try_hash_insert_probe(*m)) return;
        m->emplace(e->tags[i].o, i);
    }
    e->tag_idx = std::move(m);
}
handle_tag *tag_find(entry *e, const tt_object *o)
{
    if (e->tag_idx) {
        auto it = e->tag_idx->find(o);
        return it != e->tag_idx->end() ? &e->tags[it->second] : nullptr;
    }
    for (auto &t : e->tags) if (t.o == o) return &t;
    return nullptr;
}
handle_tag *tag_get(entry *e, const tt_object *o)
{
    if (handle_tag *t = tag_find(e, o)) return t;
    if (!tt::try_vec_grow(e->tags, e->tags.size() + 1)) return nullptr;
    const size_t pos = e->tags.size();
    e->tags.push_back({ o, 0, 0, false });
    if (e->tag_idx) {
        if (tt::try_hash_insert_probe(*e->tag_idx)) e->tag_idx->emplace(o, pos);
        else e->tag_idx.reset();
    } else if (e->tags.size() >= 16u) {
        tag_idx_build(e);
    }
    return &e->tags[pos];
}
handle_tag tag_pop(entry *e, const tt_object *o)
{
    size_t i = e->tags.size();
    if (e->tag_idx) {
        auto it = e->tag_idx->find(o);
        if (it == e->tag_idx->end()) return { o, 0, 0, false };
        i = it->second;
        e->tag_idx->erase(it);
    } else {
        for (size_t k = 0; k < e->tags.size(); k++) if (e->tags[k].o == o) { i = k; break; }
        if (i == e->tags.size()) return { o, 0, 0, false };
    }
    handle_tag t = e->tags[i];
    if (i + 1 < e->tags.size()) {
        e->tags[i] = e->tags.back();
        if (e->tag_idx) {
            auto mv = e->tag_idx->find(e->tags[i].o);
            if (mv != e->tag_idx->end()) mv->second = i;
        }
    }
    e->tags.pop_back();
    if (e->tag_idx && e->tags.empty()) e->tag_idx.reset();
    return t;
}
void promote_to_lnk(entry *e, tt_object *o, uint64_t link_id)
{
    handle_tag *t = tag_get(e, o);
    if (!t) return;
    if (!t->link_id) {
        t->link_id = link_id;
        id_in(LNK_DEV, link_id);
    }
    if (__atomic_load_n(&o->u.file.share_bits, __ATOMIC_RELAXED) & PLAIN1_BIT) {
        __atomic_fetch_and(&o->u.file.share_bits, (uint8_t)~PLAIN1_BIT, __ATOMIC_RELAXED);
        count_out(e, bit(B_PLAIN1));
    }
}
void clear_stale_inode_lnks(entry *e)
{
    if (!any_pending() && !any_prelink()) return;
    std::vector<std::string> rm;
    for_each_lnk(true, e->dev, e->ino, [&](dev_t, ino_t, const lnk_rec &lr) -> bool {
        if (!id_held(LNK_DEV, lr.link_id)) {
            if (!tt::try_vec_grow(rm, rm.size() + 1) || !tt::try_alloc_probe(lr.path.size() + 1)) return false;
            rm.push_back(lr.path);
        }
        return true;
    });
    for (const auto &p : rm) lnk_drop(e->dev, e->ino, p);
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
            auto it = sh.entries.find({ dev, ino });
            if (it == sh.entries.end()) {
                entry *ne = new (std::nothrow) entry{ dev, ino, fd, lock_place(ino), {}, 1, false, PTHREAD_MUTEX_INITIALIZER };
                if (!ne) return NULL;
                if (!tt::try_hash_insert_probe(sh.entries)) { delete ne; return NULL; }
                it = sh.entries.emplace(dev_ino{ dev, ino }, ne).first;
            }
            entry_ref(it->second);
            e = it->second;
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
/* remove the name if it still names this file (dev/ino) */
int remove_name(const char *path, dev_t dev, ino_t ino, bool no_mark_streams = false)
{
    struct stat st;
    if (lstat(path, &st)) return errno;
    if (st.st_dev != dev || st.st_ino != ino) return ENOENT;
    const bool streams = ((S_ISREG(st.st_mode) && st.st_nlink == 1 && (tt_has_streams(path) || no_mark_streams)) ||
                          (no_mark_streams && S_ISLNK(st.st_mode)));   /* shortcut: another link keeps the file, and they stay under this name (RH-44) */
    int r = S_ISDIR(st.st_mode) ? rmdir(path) : unlink(path);
    if (r) return errno;
    if (streams) tt_streams_unlink(path);
    if (S_ISDIR(st.st_mode)) ::tt_dir_unmark_dosattrib(st.st_dev, st.st_ino);
    tt_ci_cache_invalidate_dir(path);
    tt_link_mark_drop(path, &st);
    tt_shortcuts_changed_unix(path);
    return 0;
}
/* unlink via the verified O_PATH parent directory fd from doc_same: immune to parent-dir symlink swap */
int remove_at_verified(int folder, const std::string &path, dev_t dev, ino_t ino)
{
    const size_t sl = path.rfind('/');
    if (folder < 0 || sl == std::string::npos) return ENOENT;
    const char *leaf = path.c_str() + sl + 1;
    struct stat st;
    if (fstatat(folder, leaf, &st, AT_SYMLINK_NOFOLLOW)) return errno;
    if (st.st_dev != dev || st.st_ino != ino) return ENOENT;
    const bool streams = S_ISREG(st.st_mode) && st.st_nlink == 1 && tt_has_streams(path.c_str());
    int r = unlinkat(folder, leaf, S_ISDIR(st.st_mode) ? AT_REMOVEDIR : 0);
    if (r) return errno;
    if (streams) tt_streams_unlink(path.c_str());
    if (S_ISDIR(st.st_mode)) ::tt_dir_unmark_dosattrib(st.st_dev, st.st_ino);
    tt_ci_cache_invalidate_dir(path.c_str());
    tt_link_mark_drop(path.c_str(), &st);
    tt_shortcuts_changed_unix(path.c_str());
    return 0;
}
void promote_dead_docs(entry *e, bool unlink_unheld)
{
    if (!doc_maybe(e->dev, e->ino)) return;
    for (uint64_t oid : doc_ids_of(e->dev, e->ino)) {
        if (id_held(OBJ_DEV, oid)) continue;
        doc_rec dr;
        if (!doc_read(e->dev, e->ino, oid, &dr)) continue;
        int folder = -1;
        if (doc_same(e->dev, e->ino, dr.path, dr.birth, dr.changed, true, false, nullptr, &folder)) {
            lnk_rec existing;
            const unsigned ep = lnk_read(e->dev, e->ino, dr.path, &existing) ? existing.pend : 0;
            if (name_held(e, dr.link_id, ep, dr.path, 0)) {
                lnk_rec lr;
                if (lnk_ensure(e->dev, e->ino, dr.path, &lr) && !(lr.pend & PEND_MASK)) {
                    lr.birth = dr.birth; lr.changed = dr.changed;
                    lr.pend = (lr.pend & LNK_PRELINK) | PEND_NORMAL | PEND_FROM_DEAD;
                    lr.pid = -1; lr.start = 0;
                    lnk_write(e->dev, e->ino, lr);
                }
            } else if (unlink_unheld) {
                remove_at_verified(folder, dr.path, e->dev, e->ino);
                lnk_drop(e->dev, e->ino, dr.path);
            }
            close(folder);
        }
        doc_drop(e->dev, e->ino, oid);
    }
}
/* the guard for a file somebody opens or asks about: settle dead doc records & drop stale marks */
void claim(entry *e)
{
    guard(e);
    promote_dead_docs(e, false);
    if (!e->cnt[B_OPEN] && (any_pending() || any_prelink()) && !others(e, bit(B_OPEN)))
        clear_stale_inode_lnks(e);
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
uint16_t open_bytes(uint8_t acc, uint8_t deny, bool plain1 = false)
{
    uint16_t m = bit(B_OPEN) | (plain1 ? bit(B_PLAIN1) : (uint16_t)0);
    for (int b = 0; b < 3; b++) m |= (uint16_t)((acc >> b & 1 ? bit(B_ACC(b)) : 0) | (deny >> b & 1 ? bit(B_DENY(b)) : 0));
    return m;
}
uint16_t refusing_bytes(uint8_t acc, uint8_t deny) { return open_bytes(deny, acc, false) & (uint16_t)~bit(B_OPEN); }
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
void register_open(entry *e, tt_object *o, uint8_t acc, uint8_t deny, bool plain1)
{
    count_in(e, open_bytes(acc, deny, plain1));
    __atomic_store_n(&o->u.file.share_bits, (uint8_t)((acc & 7u) | ((deny & 7u) << 3) | (plain1 ? PLAIN1_BIT : 0u)), __ATOMIC_RELAXED);
    entry_ref(e);
    __atomic_store_n(&o->u.file.share, (tt_share *)e, __ATOMIC_RELEASE);
}
}
/* the name an open file has now (renames by other handles or processes included) */
bool tt_fd_path(int fd, std::string *out)
{
    tt::KeepErrno keep_errno;
    char l[64];
    SharePathBuf b;
    snprintf(l, sizeof l, "/proc/self/fd/%d", fd);
    ssize_t n = b.readlink_at(AT_FDCWD, l);
    if (n <= 0) return false;
    const char *bs = b.c_str();
    static const char del[] = " (deleted)";
    if ((size_t)n > sizeof del - 1 && !strcmp(bs + n - (sizeof del - 1), del)) return false;
    *out = bs;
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
    tt::KeepErrno keep_errno;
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
 * (ERROR_SHARING_VIOLATION; ERROR_ACCESS_DENIED when the opened name is delete-pending) */
DWORD tt_share_open_st(tt_object *o, DWORD access, DWORD share, bool delete_on_close, const struct stat *st_hint)
{
    tt::KeepErrno keep_errno;
    struct stat st_buf;
    const struct stat *st = st_hint;
    if (!st) {
        if (o->u.file.fd < 0 || fstat(o->u.file.fd, &st_buf)) return 0;
        st = &st_buf;
    }
    if (!(S_ISREG(st->st_mode) || S_ISDIR(st->st_mode))) return 0;
    const bool multi_link = S_ISREG(st->st_mode) && st->st_nlink > 1;
    const bool check_pl = !o->u.file.link && S_ISREG(st->st_mode) && !multi_link && !delete_on_close && any_prelink();
    uint8_t acc = acc_bits(access), deny = acc ? (uint8_t)(~share & 7) : 0;
    const uint16_t mask = open_bytes(acc, deny, !o->u.file.link && !multi_link && !delete_on_close);
    entry *e = enter(st->st_dev, st->st_ino);
    if (!e) return 0;
    /* Every byte of it is held here already: the others were asked for that open, and whoever came later has met these locks */
    bool known = !delete_on_close && !multi_link && !any_pending() && !check_pl && !doc_maybe(st->st_dev, st->st_ino);
    for (int b = 0; b < NB; b++) if ((mask >> b & 1) && !e->cnt[b]) known = false;
    if (!known) claim(e);
    const bool want_lnk = !o->u.file.link && (multi_link || delete_on_close || (check_pl && any_prelink_other(e, "")));
    const bool plain1 = !o->u.file.link && !want_lnk;
    const bool other = !known && others(e, bit(B_OPEN));   /* (the usual answer is no: one question) */
    std::string name;
    bool named = false;
    bool is_pend = false;
    if (!known && any_pending()) {
        named = tt_fd_path(o->u.file.fd, &name);
        is_pend = named && lnk_is_pending(e->dev, e->ino, name);
    }
    DWORD err = 0;
    if (is_pend) err = ERROR_ACCESS_DENIED;
    else if (acc && (other ? conflict(e, acc, deny) : held_here(e, refusing_bytes(acc, deny)))) err = ERROR_SHARING_VIOLATION_;
    else if (delete_on_close && (other ? held(e, B_IMAGE) : e->cnt[B_IMAGE] > 0)) err = ERROR_ACCESS_DENIED;   /* a running image cannot be deleted */
    else {
        register_open(e, o, acc, deny, plain1);
        if (want_lnk) {
            if (!named) named = tt_fd_path(o->u.file.fd, &name);
            lnk_rec lr;
            if (named && lnk_ensure(e->dev, e->ino, name, &lr)) {
                if (handle_tag *t = tag_get(e, o)) {
                    t->link_id = lr.link_id;
                    id_in(LNK_DEV, lr.link_id);
                    if (delete_on_close) {
                        struct statx x; uint64_t br = 0, ch = 0;
                        if (file_statx(o->u.file.fd, "", AT_EMPTY_PATH, &x, &br, &ch)) {
                            t->obj_id = alloc_id();
                            id_in(OBJ_DEV, t->obj_id);
                            doc_rec dr;
                            dr.obj_id = t->obj_id; dr.link_id = lr.link_id; dr.birth = br; dr.changed = ch;
                            dr.pid1 = (int)getpid(); dr.start1 = my_proc_start(); dr.path = name;
                            doc_write(e->dev, e->ino, dr, false);
                        }
                    }
                }
            }
        }
    }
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
    tt::KeepErrno keep_errno;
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
              : has_any_pending_lnk(e) ? ERROR_ACCESS_DENIED : acc && conflict(e, acc, deny) ? ERROR_SHARING_VIOLATION_ : 0;
    leave(e);
    return err;
}
/* called when exporting a file handle via CreateProcess inheritance or DuplicateHandle: ensures a shared FILE_OBJECT id */
uint64_t tt_share_export(tt_object *o)
{
    tt::KeepErrno keep_errno;
    entry *e = o->u.file.link ? nullptr : (entry *)__atomic_load_n(&o->u.file.share, __ATOMIC_ACQUIRE);
    if (!e) return 0;
    entry_lock(e);
    guard(e);
    handle_tag *t = tag_get(e, o);
    if (!t) { unguard(e); entry_unlock(e); return 0; }
    t->shared = true;
    if (!t->obj_id) {
        t->obj_id = alloc_id();
        id_in(OBJ_DEV, t->obj_id);
    }
    const uint64_t oid = t->obj_id;
    std::string name;
    if (tt_fd_path(o->u.file.fd, &name)) {
        lnk_rec lr;
        if (lnk_ensure(e->dev, e->ino, name, &lr)) {
            promote_to_lnk(e, o, lr.link_id);
            bool wr_lr = false;
            if (o->u.file.posix_delete && (lr.pend & PEND_POSIX) && !lr.posix_obj) { lr.posix_obj = oid; wr_lr = true; }
            if ((lr.pend & PEND_MASK) && lr.pid >= 0) { lr.pid = -1; lr.start = 0; wr_lr = true; }
            if (wr_lr) lnk_write(e->dev, e->ino, lr);
        }
        t = tag_find(e, o);
        if (o->u.file.delete_on_close && t && t->link_id) {
            doc_rec dr;
            const bool other_obj = id_held_other(OBJ_DEV, oid);
            if (!doc_read(e->dev, e->ino, oid, &dr)) {
                struct statx x; uint64_t br = 0, ch = 0;
                if (file_statx(o->u.file.fd, "", AT_EMPTY_PATH, &x, &br, &ch)) {
                    dr.obj_id = oid; dr.link_id = t->link_id; dr.birth = br; dr.changed = ch;
                    dr.pid1 = other_obj ? -1 : (int)getpid();
                    dr.start1 = other_obj ? 0 : my_proc_start();
                    dr.path = name;
                    doc_write(e->dev, e->ino, dr, false);
                }
            } else if (other_obj && dr.pid1 >= 0) {
                /* already exported to another process: 3+ holders possible, mark ambiguous */
                dr.pid1 = -1; dr.start1 = 0; dr.pid2 = 0; dr.start2 = 0;
                doc_write(e->dev, e->ino, dr, true);
            }
        }
    }
    unguard(e);
    entry_unlock(e);
    return oid;
}
/* a handle that came from another process (inheritance, DuplicateHandle): registered unchecked,
 * the other process checked it */
void tt_share_adopt_ex(tt_object *o, uint8_t acc, uint8_t deny, uint64_t obj_id)
{
    tt::KeepErrno keep_errno;
    struct stat st;
    if (o->u.file.fd < 0 || fstat(o->u.file.fd, &st) || !(S_ISREG(st.st_mode) || S_ISDIR(st.st_mode))) return;
    if (__atomic_load_n(&o->u.file.share, __ATOMIC_ACQUIRE)) return;
    entry *e = attach(st.st_dev, st.st_ino);
    if (!e) return;
    if (!__atomic_load_n(&o->u.file.share, __ATOMIC_ACQUIRE)) {
        const bool multi_link = S_ISREG(st.st_mode) && st.st_nlink > 1;
        const bool want_lnk = !o->u.file.link && (obj_id || multi_link || o->u.file.delete_on_close || o->u.file.posix_delete ||
                                                  (S_ISREG(st.st_mode) && any_prelink_other(e, "")));
        const bool plain1 = !o->u.file.link && !want_lnk;
        register_open(e, o, acc, deny, plain1);
        if (want_lnk) {
            if (handle_tag *t = tag_get(e, o)) {
                t->shared = true;
                if (obj_id) { t->obj_id = obj_id; id_in(OBJ_DEV, obj_id); }
                std::string name;
                if (tt_fd_path(o->u.file.fd, &name)) {
                    lnk_rec lr;
                    if (lnk_ensure(e->dev, e->ino, name, &lr)) {
                        t->link_id = lr.link_id;
                        id_in(LNK_DEV, lr.link_id);
                        if ((lr.pend & PEND_MASK) && lr.pid >= 0) { lr.pid = -1; lr.start = 0; lnk_write(e->dev, e->ino, lr); }
                    }
                }
            }
            /* record adopter pid/start in existing doc WITHOUT changing birth, changed or path (MPY-3 safe) */
            doc_rec dr;
            const int me = (int)getpid();
            const uint64_t ms = my_proc_start();
            if (obj_id && doc_read(e->dev, e->ino, obj_id, &dr) && dr.pid1 >= 0) {
                const bool is1 = dr.pid1 == me && dr.start1 == ms;
                const bool is2 = dr.pid2 == me && dr.start2 == ms;
                if (!is1 && !is2) {
                    if (!dr.pid1) { dr.pid1 = me; dr.start1 = ms; }
                    else if (!dr.pid2) { dr.pid2 = me; dr.start2 = ms; }
                    else { dr.pid1 = -1; dr.start1 = 0; dr.pid2 = 0; dr.start2 = 0; }
                    doc_write(e->dev, e->ino, dr, true);
                }
            }
        }
    }
    release(e);
}
void tt_share_adopt(tt_object *o, uint8_t acc, uint8_t deny)
{
    tt_share_adopt_ex(o, acc, deny, 0);
}
bool tt_share_info(tt_object *o, uint8_t *acc, uint8_t *deny)
{
    tt_share *s = __atomic_load_n(&o->u.file.share, __ATOMIC_ACQUIRE);
    if (!s) return false;
    uint8_t bits = __atomic_load_n(&o->u.file.share_bits, __ATOMIC_RELAXED);
    *acc = bits & 7u; *deny = (bits >> 3) & 7u;
    return true;
}

/* the last handle of a file object goes (before its fd closes): a DELETE_ON_CLOSE handle makes its
 * opened name delete-pending (or deletes it if last on that name), a POSIX disposition removes the
 * name now, and the last open on a delete-pending name deletes it. */
void tt_share_close(tt_object *o)
{
    tt::KeepErrno keep_errno;
    int fd = o->u.file.fd;
    if (o->u.file.link && (o->u.file.delete_on_close || o->u.file.posix_delete)) {   /* the link goes, never its target */
        remove_link(o);
        o->u.file.delete_on_close = o->u.file.posix_delete = false;
    }
    if (tt_share *s = __atomic_exchange_n(&o->u.file.share, (tt_share *)NULL, __ATOMIC_ACQ_REL)) {
        entry *e = (entry *)s;   /* transfers o->u.file.share's ref on e to release */
        uint8_t bits = __atomic_load_n(&o->u.file.share_bits, __ATOMIC_RELAXED);
        uint8_t acc = bits & 7u, deny = (bits >> 3) & 7u;
        const bool had_plain1 = (bits & PLAIN1_BIT) != 0;
        const uint16_t mask = open_bytes(acc, deny, had_plain1);
        entry_lock(e);
        if (e->tags.empty() && e->cnt[B_OPEN] > 1 && (!had_plain1 || e->cnt[B_PLAIN1] > 1) &&
            !o->u.file.posix_delete && !o->u.file.delete_on_close && !any_pending() && !doc_maybe(e->dev, e->ino)) {
            count_out(e, mask);
            leave(e);
            return;
        }
        guard(e);
        const bool had_doc = doc_maybe(e->dev, e->ino);
        promote_dead_docs(e, true);
        const handle_tag tag = tag_pop(e, o);
        if (tag.obj_id) id_out(OBJ_DEV, tag.obj_id);
        if (tag.link_id) id_out(LNK_DEV, tag.link_id);
        const bool here = e->cnt[B_OPEN] > 1;
        const int excl_p1 = had_plain1 ? 1 : 0;
        const bool need_check = tag.obj_id || tag.link_id || o->u.file.delete_on_close || o->u.file.posix_delete ||
                                any_pending() || had_doc ||
                                (had_plain1 && e->cnt[B_PLAIN1] == 1 && any_prelink());
        if (need_check) {
            const bool obj_more = tag.obj_id && id_held(OBJ_DEV, tag.obj_id);
            std::string name;
            const bool named = fd >= 0 && tt_fd_path(fd, &name);
            lnk_rec lr;
            const bool have_lnk = named && lnk_read(e->dev, e->ino, name, &lr);
            bool asks_doc = false;
            doc_rec dr;
            if (tag.obj_id) {
                if (!obj_more) {
                    if (doc_read(e->dev, e->ino, tag.obj_id, &dr)) {
                        asks_doc = tag.shared || o->u.file.delete_on_close;
                        doc_drop(e->dev, e->ino, tag.obj_id);
                    }
                } else if (!id_held_here(OBJ_DEV, tag.obj_id)) {
                    doc_clear_owner(e->dev, e->ino, tag.obj_id, (int)getpid(), my_proc_start());
                }
            } else {
                asks_doc = o->u.file.delete_on_close;
            }
            const bool is_posix = !obj_more && have_lnk && (lr.pend & PEND_POSIX) &&
                                  (o->u.file.posix_delete || (tag.obj_id && lr.posix_obj == tag.obj_id));
            const uint64_t lid = tag.link_id ? tag.link_id : (have_lnk ? lr.link_id : 0);
            const bool name_open = name_held(e, lid, have_lnk ? lr.pend : 0, name, excl_p1);
            if (is_posix) {
                const int r = named ? remove_name(name.c_str(), e->dev, e->ino) : ENOENT;
                if (!r || r == ENOENT) {
                    lnk_unlink_drop(e, name, excl_p1);
                } else if (name_open) {
                    lr.pend &= LNK_PRELINK; lr.posix_obj = 0; lr.pid = 0; lr.start = 0; lr.birth = 0; lr.changed = 0;
                    lnk_write(e->dev, e->ino, lr);
                } else {
                    lnk_drop(e->dev, e->ino, name);
                }
            } else if (asks_doc || (have_lnk && (lr.pend & PEND_MASK))) {
                if (!name_open) {
                    if (!asks_doc && have_lnk && (lr.pend & PEND_FROM_DEAD)) {
                        int folder = -1;
                        if (doc_same(e->dev, e->ino, lr.path, lr.birth, lr.changed, true, false, nullptr, &folder)) {
                            remove_at_verified(folder, lr.path, e->dev, e->ino);
                            close(folder);
                        }
                    } else if (named) {
                        remove_name(name.c_str(), e->dev, e->ino);
                    }
                    if (have_lnk) lnk_drop(e->dev, e->ino, name);
                } else if (asks_doc && named) {
                    if (!have_lnk) lnk_ensure(e->dev, e->ino, name, &lr);
                    if (lr.link_id) {
                        if (!(lr.pend & PEND_MASK) || !lr.birth || !lr.changed) {
                            struct statx x; uint64_t br = 0, ch = 0;
                            if (fd >= 0 && file_statx(fd, "", AT_EMPTY_PATH, &x, &br, &ch)) { lr.birth = br; lr.changed = ch; }
                            else { if (!lr.birth) lr.birth = dr.birth; if (!lr.changed) lr.changed = dr.changed; }
                        }
                        lr.pend = (lr.pend & (PEND_POSIX | LNK_PRELINK)) | PEND_NORMAL;
                        if (name_held_other(e, lr.link_id, lr.pend, name)) { lr.pid = -1; lr.start = 0; }
                        else { lr.pid = (int)getpid(); lr.start = my_proc_start(); }
                        lnk_write(e->dev, e->ino, lr);
                    }
                } else if (have_lnk && (lr.pend & PEND_MASK) && lr.pid == (int)getpid() && lr.start == my_proc_start()) {
                    const bool held_here_n = (lid && id_held_here(LNK_DEV, lid)) || (e->cnt[B_PLAIN1] > excl_p1);
                    if (!held_here_n) { lr.pid = 0; lr.start = 0; lnk_write(e->dev, e->ino, lr); }
                }
            } else if (have_lnk && !(lr.pend & PEND_MASK) &&
                       (!name_open || (!(lr.pend & LNK_PRELINK) && !id_held(LNK_DEV, lr.link_id)))) {
                lnk_drop(e->dev, e->ino, name);
            }
            if (had_plain1 && !plain1_held(e, 1) && (any_pending() || any_prelink())) {
                std::vector<lnk_rec> rem;
                for_each_lnk(true, e->dev, e->ino, [&](dev_t, ino_t, const lnk_rec &r) -> bool {
                    if ((r.pend & PEND_MASK) || (r.pend & LNK_PRELINK)) {
                        if (!tt::try_vec_grow(rem, rem.size() + 1) || !tt::try_alloc_probe(r.path.size() + 1)) return false;
                        rem.push_back(r);
                    }
                    return true;
                });
                for (auto &r : rem) {
                    const bool held_l = id_held(LNK_DEV, r.link_id);
                    if ((r.pend & PEND_MASK) && !held_l) {
                        const bool from_dead = (r.pend & PEND_FROM_DEAD) != 0;
                        int folder = -1;
                        if (doc_same(e->dev, e->ino, r.path, r.birth, r.changed, from_dead, !from_dead, nullptr, &folder)) {
                            remove_at_verified(folder, r.path, e->dev, e->ino);
                            close(folder);
                        }
                        lnk_drop(e->dev, e->ino, r.path);
                    } else if (r.pend & LNK_PRELINK) {
                        r.pend &= (unsigned)~LNK_PRELINK;
                        if (r.pend || held_l) lnk_write(e->dev, e->ino, r);
                        else lnk_drop(e->dev, e->ino, r.path);
                    }
                }
            }
        }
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
        struct stat st;
        if (p && fd >= 0 && !fstat(fd, &st)) remove_name(p, st.st_dev, st.st_ino);   /* MPW-5: check identity */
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
    tt::KeepErrno keep_errno;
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
    const DWORD err = mapped ? 1224 /* ERROR_USER_MAPPED_FILE */ : size >= 0 && tt_ftruncate_eintr(fd, size) ? tt_errno_to_win(errno) : 0;
    if (ask) lk(e->fd, F_OFD_SETLK, F_UNLCK, e->at + B_MAPPED, 2);
    if (e) leave(e);
    return err;
}
/* FileStandardInformation.DeletePending; nlink: the caller's stat of the handle (st_nlink 0: POSIX-deleted, the
 * name is gone). Per-name on hard-linked files (Windows 11 KU). */
bool tt_share_delete_pending(tt_object *o, nlink_t nlink)
{
    tt::KeepErrno keep_errno;
    if (o->u.file.link) return o->u.file.delete_on_close;   /* the link's delete, this handle's alone */
    if (nlink == 0) return true;
    std::string name;
    if (o->u.file.fd >= 0 && !tt_fd_path(o->u.file.fd, &name)) return true;   /* this link was already unlinked */
    if (!any_pending()) return false;
    tt_share *s = __atomic_load_n(&o->u.file.share, __ATOMIC_ACQUIRE);
    if (!s) return false;
    entry *e = (entry *)s;
    entry_lock(e);
    const bool r = !name.empty() && lnk_is_pending(e->dev, e->ino, name);
    entry_unlock(e);
    return r;
}

/* per-name delete-pending check (GetFileAttributesW, NtQueryAttributesFile, NtDeleteFile, CreateFileW, CreateDirectoryW) */
bool tt_share_path_delete_pending(dev_t dev, ino_t ino, const char *path)
{
    tt::KeepErrno keep_errno;
    share_hint *h = get_hint();
    if (h && __builtin_expect(!__atomic_load_n(&h->del_pending, __ATOMIC_ACQUIRE), 1))
        return false;
    std::string cp;
    if (!canon_path_matching(path, dev, ino, &cp)) return false;
    lnk_rec lr;
    if (!lnk_read(dev, ino, cp, &lr) || !(lr.pend & PEND_MASK)) return false;
    entry *e = enter(dev, ino);
    if (!e) return false;
    const bool r = lnk_read(dev, ino, cp, &lr) && (lr.pend & PEND_MASK) && name_held(e, lr.link_id, lr.pend, cp, 0);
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
    tt::KeepErrno keep_errno;
    if (o->u.file.pipe || o->u.file.sock || o->u.file.hid || o->u.file.fd < 0) return ST_INVALID_PARAMETER;
    if (o->u.file.access && !(o->u.file.access & DELETE_)) return ST_ACCESS_DENIED;
    if (flags & 8) {   /* FILE_DISPOSITION_ON_CLOSE: the handle's DELETE_ON_CLOSE flag (KU Rule 5) */
        o->u.file.delete_on_close = (flags & 1) != 0;
        entry *e = o->u.file.link ? nullptr : (entry *)__atomic_load_n(&o->u.file.share, __ATOMIC_ACQUIRE);
        if (!e) return 0;
        entry_lock(e);
        guard(e);
        if (flags & 1) {
            std::string name;
            struct statx x; uint64_t br = 0, ch = 0;
            if (tt_fd_path(o->u.file.fd, &name) && file_statx(o->u.file.fd, "", AT_EMPTY_PATH, &x, &br, &ch)) {
                lnk_rec lr;
                if (lnk_ensure(e->dev, e->ino, name, &lr)) promote_to_lnk(e, o, lr.link_id);
                if (handle_tag *t = tag_get(e, o)) {
                    if (!t->obj_id) {
                        t->obj_id = alloc_id();
                        id_in(OBJ_DEV, t->obj_id);
                    }
                    if (t->link_id) {
                        doc_rec dr;
                        if (!doc_read(e->dev, e->ino, t->obj_id, &dr)) {
                            const bool other_obj = id_held_other(OBJ_DEV, t->obj_id);
                            dr.obj_id = t->obj_id; dr.link_id = t->link_id; dr.birth = br; dr.changed = ch;
                            dr.pid1 = other_obj ? -1 : (int)getpid();
                            dr.start1 = other_obj ? 0 : my_proc_start();
                            dr.path = name;
                            doc_write(e->dev, e->ino, dr, false);
                        }
                    }
                }
            }
        } else if (handle_tag *t = tag_find(e, o); t && t->obj_id) {
            doc_drop(e->dev, e->ino, t->obj_id);
        }
        unguard(e);
        entry_unlock(e);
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
        if (!named) st_mark = (NTSTATUS)0xC000007F;
        else {
            lnk_rec lr;
            if (!lnk_ensure(e->dev, e->ino, name, &lr)) st_mark = (NTSTATUS)0xC000007F;
            else {
                promote_to_lnk(e, o, lr.link_id);
                handle_tag *t = tag_get(e, o);
                if (!t) { st_mark = (NTSTATUS)0xC0000017; }
                else {
                    struct statx x; uint64_t br = 0, ch = 0;
                    if (file_statx(o->u.file.fd, "", AT_EMPTY_PATH, &x, &br, &ch)) { lr.birth = br; lr.changed = ch; }
                    lr.pend = (lr.pend & LNK_PRELINK) | ((flags & 2) ? (PEND_NORMAL | PEND_POSIX) : PEND_NORMAL);
                    lr.posix_obj = (flags & 2) ? t->obj_id : 0;
                    if (name_held_other(e, lr.link_id, lr.pend, name)) { lr.pid = -1; lr.start = 0; }
                    else { lr.pid = (int)getpid(); lr.start = my_proc_start(); }
                    if (!lnk_write(e->dev, e->ino, lr)) st_mark = (NTSTATUS)0xC000007F;
                    else if (flags & 2) o->u.file.posix_delete = true;
                }
            }
        }
    } else {
        o->u.file.posix_delete = false;
        lnk_rec lr;
        if (named && lnk_read(e->dev, e->ino, name, &lr) && (lr.pend & PEND_MASK)) {
            lr.pend &= LNK_PRELINK; lr.posix_obj = 0; lr.pid = 0; lr.start = 0; lr.birth = 0; lr.changed = 0;
            lnk_write(e->dev, e->ino, lr);
        }
    }
    unguard(e);
    entry_unlock(e);
    return st_mark;
}
/* the file stays: a transaction puts it in its place, what its handles asked for ended with that */
void tt_share_keep(dev_t dev, ino_t ino)
{
    tt::KeepErrno keep_errno;
    if (!any_pending() && !doc_maybe(dev, ino)) return;
    if (entry *e = attach(dev, ino)) {
        for (uint64_t oid : doc_ids_of(dev, ino)) doc_drop(dev, ino, oid);
        std::vector<lnk_rec> upd;
        for_each_lnk(true, dev, ino, [&](dev_t, ino_t, const lnk_rec &lr) -> bool {
            if (lr.pend & PEND_MASK) {
                if (!tt::try_vec_grow(upd, upd.size() + 1) || !tt::try_alloc_probe(lr.path.size() + 1)) return false;
                lnk_rec c = lr; c.pend &= LNK_PRELINK; c.posix_obj = 0; c.pid = 0; c.start = 0; upd.push_back(std::move(c));
            }
            return true;
        });
        for (const auto &lr : upd) lnk_write(dev, ino, lr);
        release(e);
    }
}
/* a file got a second name (CreateHardLinkW / FileLinkInfo): bind any existing plain 1-link handles to the original name */
void tt_share_two_names(const struct stat &st, const char *existing_path)
{
    tt::KeepErrno keep_errno;
    if (!existing_path || !*existing_path || !S_ISREG(st.st_mode)) return;
    entry *e = attach(st.st_dev, st.st_ino);
    if (!e) return;
    if (held(e, B_PLAIN1)) {
        std::string cp;
        if (canon_path_of(existing_path, &cp) && !any_prelink_other(e, cp)) {
            lnk_rec lr;
            if (lnk_ensure(e->dev, e->ino, cp, &lr) && !(lr.pend & LNK_PRELINK)) {
                lr.pend |= LNK_PRELINK;
                lnk_write(e->dev, e->ino, lr);
            }
        }
    }
    release(e);
}
/* called by end_process right before TerminateProcess sends SIGKILL: snapshot ctime ONLY when (pid, start) is the sole live holder */
void tt_share_before_kill(pid_t pid, uint64_t start)
{
    tt::KeepErrno keep_errno;
    share_hint *h = get_hint();
    if (!pid || !start || !h ||
        (!__atomic_load_n(&h->docs, __ATOMIC_ACQUIRE) && !__atomic_load_n(&h->del_pending, __ATOMIC_ACQUIRE)))
        return;
    tt_nosuspend_enter();
    auto alive_other = [](int opid, uint64_t ostart) {
        if (opid <= 0) return false;
        if (!ostart) return true;
        return tt_proc_start((pid_t)opid) == ostart;
    };
    if (__atomic_load_n(&h->docs, __ATOMIC_ACQUIRE)) {
        std::vector<std::pair<dev_ino, uint64_t>> list;
        for_each_doc([&](dev_t d, ino_t i, uint64_t oid) {
            if (tt::try_vec_grow(list, list.size() + 1)) list.push_back({ { d, i }, oid });
        });
        for (const auto &[di, oid] : list) {
            if (id_held_here(OBJ_DEV, oid) || !id_held_other(OBJ_DEV, oid)) continue;
            entry *e = enter(di.dev, di.ino);
            if (!e) continue;
            guard(e);
            doc_rec dr;
            if (!id_held_here(OBJ_DEV, oid) && id_held_other(OBJ_DEV, oid) &&
                doc_read(di.dev, di.ino, oid, &dr) && dr.changed != 0 && dr.pid1 > 0) {
                const bool m1 = dr.pid1 == (int)pid && dr.start1 == start && !alive_other(dr.pid2, dr.start2);
                const bool m2 = dr.pid2 == (int)pid && dr.start2 == start && !alive_other(dr.pid1, dr.start1);
                uint64_t nc = 0;
                if ((m1 || m2) && doc_same(di.dev, di.ino, dr.path, dr.birth, dr.changed, false, false, &nc)) {
                    dr.changed = nc;
                    doc_write(di.dev, di.ino, dr, true);
                }
            }
            release(e);
        }
    }
    if (__atomic_load_n(&h->del_pending, __ATOMIC_ACQUIRE)) {
        std::vector<std::pair<dev_ino, std::string>> list;
        for_each_lnk(false, 0, 0, [&](dev_t d, ino_t i, const lnk_rec &lr) -> bool {
            if ((lr.pend & PEND_MASK) && !(lr.pend & PEND_FROM_DEAD) &&
                lr.changed != 0 && lr.pid == (int)pid && lr.start == start) {
                if (!tt::try_vec_grow(list, list.size() + 1) || !tt::try_alloc_probe(lr.path.size() + 1)) return false;
                list.push_back({ { d, i }, lr.path });
            }
            return true;
        });
        for (const auto &[di, path] : list) {
            entry *e = enter(di.dev, di.ino);
            if (!e) continue;
            guard(e);
            lnk_rec lr;
            uint64_t nc = 0;
            if (lnk_read(di.dev, di.ino, path, &lr) && (lr.pend & PEND_MASK) && !(lr.pend & PEND_FROM_DEAD) &&
                lr.changed != 0 && lr.pid == (int)pid && lr.start == start &&
                doc_same(di.dev, di.ino, lr.path, lr.birth, lr.changed, false, false, &nc)) {
                const bool p1_match = (lr.pend & LNK_PRELINK) || !any_prelink_other(e, lr.path);
                const bool held_here_n = (lr.link_id && id_held_here(LNK_DEV, lr.link_id)) || (e->cnt[B_PLAIN1] > 0 && p1_match);
                const bool held_other_n = (lr.link_id && id_held_other(LNK_DEV, lr.link_id)) || (others(e, bit(B_PLAIN1)) && p1_match);
                if (!held_here_n && held_other_n) {
                    lr.changed = nc;
                    lnk_write(di.dev, di.ino, lr);
                }
            }
            release(e);
        }
    }
    tt_nosuspend_leave();
}
/* PC-1: settle DELETE_ON_CLOSE / delete-pending files whose process ended without closing them.
 * own=true: called in exit_teardown while this process still holds its handles (return/ExitProcess/TerminateProcess(self)/crash).
 * own=false: called in process_finish and at process start; strictly checks birth + ctime (zero data loss, MPY-1..5). */
void tt_share_settle(bool own)
{
    tt::KeepErrno keep_errno;
    share_hint *h = get_hint();
    if (!h || (!__atomic_load_n(&h->docs, __ATOMIC_ACQUIRE) &&
               !__atomic_load_n(&h->del_pending, __ATOMIC_ACQUIRE) &&
               !__atomic_load_n(&h->prelinks, __ATOMIC_ACQUIRE)))
        return;
    tt_nosuspend_enter();
    if (own) {
        std::vector<entry *> mine;
        for (size_t i = 0; i < SHARD_COUNT; i++) {
            tt::ScopedRdLock rl(shards[i].mu);
            for (const auto &kv : shards[i].entries) {
                if (kv.second->cnt[B_OPEN] > 0) {
                    if (!tt::try_vec_grow(mine, mine.size() + 1)) break;
                    entry_ref(kv.second);
                    mine.push_back(kv.second);
                }
            }
        }
        const int me = (int)getpid();
        const uint64_t ms = my_proc_start();
        for (entry *e : mine) {
            entry_lock(e);
            if (e->removed) { entry_unlock(e); entry_unref(e); continue; }
            guard(e);
            promote_dead_docs(e, true);
            std::vector<handle_tag> tags;
            tags.swap(e->tags);
            e->tag_idx.reset();
            for (const auto &t : tags) {
                if (t.obj_id) id_out(OBJ_DEV, t.obj_id);
                if (t.link_id) id_out(LNK_DEV, t.link_id);
            }
            memset(e->cnt, 0, sizeof e->cnt);
            lk(e->fd, F_OFD_SETLK, F_UNLCK, e->at + 1, NB - 1);
            for (const auto &t : tags) {
                if (!t.obj_id) continue;
                if (id_held(OBJ_DEV, t.obj_id)) {
                    doc_clear_owner(e->dev, e->ino, t.obj_id, me, ms);
                    continue;
                }
                if (!t.shared && !t.o->u.file.delete_on_close) {
                    doc_drop(e->dev, e->ino, t.obj_id);
                    continue;
                }
                doc_rec dr;
                if (!doc_read(e->dev, e->ino, t.obj_id, &dr)) continue;
                uint64_t nc = 0; int folder = -1;
                if (doc_same(e->dev, e->ino, dr.path, dr.birth, dr.changed, false, true, &nc, &folder)) {
                    lnk_rec existing;
                    const unsigned ep = lnk_read(e->dev, e->ino, dr.path, &existing) ? existing.pend : 0;
                    if (name_held(e, dr.link_id, ep, dr.path, 0)) {
                        lnk_rec lr;
                        if (lnk_ensure(e->dev, e->ino, dr.path, &lr)) {
                            const bool was_p = (lr.pend & PEND_MASK) != 0;
                            lr.pend = (lr.pend & (PEND_POSIX | LNK_PRELINK)) | PEND_NORMAL;
                            if (!was_p || !lr.birth) lr.birth = dr.birth;
                            if (!was_p || !lr.changed) lr.changed = nc ? nc : dr.changed;
                            lr.pid = -1; lr.start = 0;
                            lnk_write(e->dev, e->ino, lr);
                        }
                    } else {
                        remove_at_verified(folder, dr.path, e->dev, e->ino);
                        lnk_drop(e->dev, e->ino, dr.path);
                    }
                    close(folder);
                }
                doc_drop(e->dev, e->ino, t.obj_id);
            }
            if (any_pending() || any_prelink()) {
                std::vector<lnk_rec> pends;
                for_each_lnk(true, e->dev, e->ino, [&](dev_t, ino_t, const lnk_rec &lr) -> bool {
                    if ((lr.pend & PEND_MASK) || (lr.pend & LNK_PRELINK)) {
                        if (!tt::try_vec_grow(pends, pends.size() + 1) || !tt::try_alloc_probe(lr.path.size() + 1)) return false;
                        pends.push_back(lr);
                    }
                    return true;
                });
                const bool p1_live = plain1_held(e, 0);
                for (auto &lr : pends) {
                    if (lr.pend & PEND_MASK) {
                        const bool from_dead = (lr.pend & PEND_FROM_DEAD) != 0;
                        int folder = -1;
                        const bool ok = doc_same(e->dev, e->ino, lr.path, lr.birth, lr.changed, from_dead, !from_dead, nullptr, &folder);
                        if (!name_held(e, lr.link_id, lr.pend, lr.path, 0)) {
                            if (ok) remove_at_verified(folder, lr.path, e->dev, e->ino);
                            lnk_drop(e->dev, e->ino, lr.path);
                        } else {
                            bool upd = false;
                            if (lr.pid == me && lr.start == ms) { lr.pid = 0; lr.start = 0; upd = true; }
                            if ((lr.pend & LNK_PRELINK) && !p1_live) { lr.pend &= (unsigned)~LNK_PRELINK; upd = true; }
                            if (upd) lnk_write(e->dev, e->ino, lr);
                        }
                        if (folder >= 0) close(folder);
                    } else if ((lr.pend & LNK_PRELINK) && !p1_live) {
                        lr.pend &= (unsigned)~LNK_PRELINK;
                        if (id_held(LNK_DEV, lr.link_id)) lnk_write(e->dev, e->ino, lr);
                        else lnk_drop(e->dev, e->ino, lr.path);
                    }
                }
            }
            unguard(e);
            entry_unlock(e);
            entry_unref(e);
        }
        tt_nosuspend_leave();
        return;
    }
    /* own == false: settle dead doc-* and dead pending lnk-* strictly (birth + ctime required) */
    if (__atomic_load_n(&h->docs, __ATOMIC_ACQUIRE)) {
        std::vector<std::pair<dev_ino, uint64_t>> list;
        for_each_doc([&](dev_t d, ino_t i, uint64_t oid) {
            if (tt::try_vec_grow(list, list.size() + 1)) list.push_back({ { d, i }, oid });
        });
        for (const auto &[di, oid] : list) {
            if (id_held(OBJ_DEV, oid)) continue;
            entry *e = enter(di.dev, di.ino);
            if (!e) continue;
            guard(e);
            if (!id_held(OBJ_DEV, oid)) {
                doc_rec dr;
                if (doc_read(di.dev, di.ino, oid, &dr)) {
                    int folder = -1;
                    if (doc_same(di.dev, di.ino, dr.path, dr.birth, dr.changed, true, false, nullptr, &folder)) {
                        lnk_rec existing;
                        const unsigned ep = lnk_read(di.dev, di.ino, dr.path, &existing) ? existing.pend : 0;
                        if (name_held(e, dr.link_id, ep, dr.path, 0)) {
                            lnk_rec lr;
                            if (lnk_ensure(di.dev, di.ino, dr.path, &lr) && !(lr.pend & PEND_MASK)) {
                                lr.birth = dr.birth; lr.changed = dr.changed;
                                lr.pend = (lr.pend & LNK_PRELINK) | PEND_NORMAL | PEND_FROM_DEAD;
                                lr.pid = -1; lr.start = 0;
                                lnk_write(di.dev, di.ino, lr);
                            }
                        } else {
                            remove_at_verified(folder, dr.path, di.dev, di.ino);
                            lnk_drop(di.dev, di.ino, dr.path);
                        }
                        close(folder);
                    }
                    doc_drop(di.dev, di.ino, oid);
                }
            }
            release(e);
        }
    }
    if (__atomic_load_n(&h->del_pending, __ATOMIC_ACQUIRE) || __atomic_load_n(&h->prelinks, __ATOMIC_ACQUIRE)) {
        std::vector<std::pair<dev_ino, std::string>> list;
        for_each_lnk(false, 0, 0, [&](dev_t d, ino_t i, const lnk_rec &lr) -> bool {
            if ((lr.pend & PEND_MASK) || (lr.pend & LNK_PRELINK)) {
                if (!tt::try_vec_grow(list, list.size() + 1) || !tt::try_alloc_probe(lr.path.size() + 1)) return false;
                list.push_back({ { d, i }, lr.path });
            }
            return true;
        });
        for (const auto &[di, path] : list) {
            entry *e = enter(di.dev, di.ino);
            if (!e) continue;
            guard(e);
            lnk_rec lr;
            if (lnk_read(di.dev, di.ino, path, &lr)) {
                if (lr.pend & PEND_MASK) {
                    int folder = -1;
                    const bool ok = doc_same(di.dev, di.ino, lr.path, lr.birth, lr.changed, true, false, nullptr, &folder);
                    if (!name_held(e, lr.link_id, lr.pend, lr.path, 0)) {
                        if (ok) remove_at_verified(folder, lr.path, di.dev, di.ino);
                        lnk_drop(di.dev, di.ino, lr.path);
                    } else if ((lr.pend & LNK_PRELINK) && !plain1_held(e, 0)) {
                        lr.pend &= (unsigned)~LNK_PRELINK;
                        lnk_write(di.dev, di.ino, lr);
                    }
                    if (folder >= 0) close(folder);
                } else if ((lr.pend & LNK_PRELINK) && !plain1_held(e, 0)) {
                    lr.pend &= (unsigned)~LNK_PRELINK;
                    if (id_held(LNK_DEV, lr.link_id)) lnk_write(di.dev, di.ino, lr);
                    else lnk_drop(di.dev, di.ino, lr.path);
                }
            }
            release(e);
        }
    }
    tt_nosuspend_leave();
}

/* DeleteFile / RemoveDirectory (dir): what Windows does with an open for DELETE (sharing everything)
 * and a POSIX disposition: ERROR_SHARING_VIOLATION when an open does not share delete,
 * ERROR_ACCESS_DENIED when the file is delete-pending; the name goes at once */
DWORD tt_share_delete_path_ex(const char *path, bool dir, bool no_mark_streams)
{
    tt::KeepErrno keep_errno;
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
    std::string canon_p;
    const bool have_canon = !S_ISLNK(st.st_mode) && canon_path_of(path, &canon_p);
    entry *e = attach(st.st_dev, st.st_ino);
    DWORD err = 0;
    const bool is_pend = e && have_canon && lnk_is_pending(e->dev, e->ino, canon_p);
    if (e && (is_pend || held(e, B_IMAGE))) err = ERROR_ACCESS_DENIED;
    else if (e && held(e, B_DENY(2))) err = ERROR_SHARING_VIOLATION_;
    else {
        int r = remove_name(path, st.st_dev, st.st_ino, no_mark_streams);
        err = r == ENOTEMPTY || r == EEXIST ? ERROR_DIR_NOT_EMPTY : r ? tt_errno_to_win(r) : 0;
        if (!err && e && have_canon) lnk_unlink_drop(e, canon_p);
    }
    if (e) release(e);
    return err;
}
DWORD tt_share_delete_path(const char *path, bool dir)
{
    return tt_share_delete_path_ex(path, dir, false);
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
    tt::KeepErrno keep_errno;
    const uint64_t id = tt_fnv1a_64(key.data(), key.size());
    tt::ScopedLock lock(names_mu);
    auto it = names_held.find(id);
    if (on) {
        if (it != names_held.end()) { it->second++; return; }
        if (!tt::try_hash_insert_probe(names_held)) return;
        names_held.emplace(id, 1);
    } else {
        if (it == names_held.end()) return;
        if (--it->second > 0) return;
        names_held.erase(it);
    }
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
    tt::KeepErrno keep_errno;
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
static NTSTATUS delete_open_status(entry *e, const std::string &canon_src)
{
    if (!canon_src.empty() && lnk_is_pending(e->dev, e->ino, canon_src)) return ST_DELETE_PENDING;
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
    tt::KeepErrno keep_errno;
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
    tt::KeepErrno keep_errno;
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
    std::string canon_src, canon_dst_old;
    const bool have_csrc = !S_ISLNK(ss.st_mode) && canon_path_of(src, &canon_src);
    const bool have_cdst_old = target && !one_file && !S_ISLNK(ds.st_mode) && canon_path_of(dst, &canon_dst_old);
    /* two entries: always locked & guarded in canonical (dev, ino) order, so concurrent renames cannot deadlock */
    entry *es = NULL, *ed = NULL;
    if (target && !one_file) attach_pair(ss.st_dev, ss.st_ino, ds.st_dev, ds.st_ino, &es, &ed);
    else es = attach(ss.st_dev, ss.st_ino);
    NTSTATUS st = 0;
    if (!o && es) st = delete_open_status(es, canon_src);   /* MoveFile opens the source for DELETE */
    if (!st && ed) {
        if (held(ed, B_IMAGE)) st = ST_ACCESS_DENIED;
        else {
            const bool dst_pend = have_cdst_old && lnk_is_pending(ed->dev, ed->ino, canon_dst_old);
            bool open_now = held(ed, B_OPEN) || dst_pend;
            if (open_now && (!(flags & 2) || held(ed, B_DENY(2)))) st = ST_ACCESS_DENIED;
        }
    }
    if (!st) {
        uint64_t pre_birth = 0, pre_ctime = 0;
        struct statx px;
        const bool have_pre = es && have_csrc && file_statx(AT_FDCWD, canon_src.c_str(), 0, &px, &pre_birth, &pre_ctime);
        if (host_move(src, ss, dst, target ? &ds : nullptr, flags & 1, name)) {
            st = errno == EEXIST && !same && (flags & 1) ? ST_ACCESS_DENIED
               : errno == EINVAL && target && S_ISDIR(ss.st_mode) && !S_ISDIR(ds.st_mode) ? ST_INVALID_PARAMETER   /* over a file inside it */
               : new_name_status(errno);
        } else {
            /* sweep237 after.old_to_new.* (bug: they stayed as files "old:s", and dst had those of the replaced file) */
            if (old_streams) tt_streams_unlink(dst);
            tt_streams_move(src, name ? name->c_str() : dst, !one_file);
            if (S_ISREG(ss.st_mode) || S_ISDIR(ss.st_mode)) {
                extern void tt_dir_mark_dosattrib_if_has(const char *path);
                tt_dir_mark_dosattrib_if_has(name ? name->c_str() : dst);
            }
            tt_ci_cache_invalidate_dir(src); tt_ci_cache_invalidate_dir(dst);
            if (target && !one_file) tt_link_mark_drop(dst, &ds);   /* a replaced link's mark goes with it */
            if (S_ISLNK(ss.st_mode)) tt_link_mark_copy(src, &ss, dst, true);   /* a Windows-made link stays one in another directory */
            tt_shortcuts_changed_unix(src); tt_shortcuts_changed_unix(dst);
            /* update per-name lnk/doc records ONLY when their path matches canon_src (MPV-1 & MPY-1 safe).
             * For two hard links of the same inode with REPLACE (one_file && !same), host_move unlinked src and left dst untouched. */
            std::string canon_dst;
            const char *newp = name ? name->c_str() : dst;
            if (es && have_csrc) {
                if (one_file && !same) {
                    lnk_unlink_drop(es, canon_src);
                } else {
                    lnk_rec lr;
                    const bool have_lnk = lnk_read(es->dev, es->ino, canon_src, &lr);
                    std::vector<uint64_t> doc_ids = doc_ids_of(es->dev, es->ino);
                    if ((have_lnk || !doc_ids.empty()) && canon_path_of(newp, &canon_dst) && canon_dst != canon_src) {
                        struct statx ax; uint64_t ab = 0, post_ctime = 0;
                        const bool have_post = file_statx(AT_FDCWD, canon_dst.c_str(), 0, &ax, &ab, &post_ctime);
                        if (have_lnk) {
                            const bool unt = have_pre && have_post && lr.changed && pre_ctime == lr.changed;
                            lr.path = canon_dst;
                            lr.changed = unt ? post_ctime : 0;
                            lnk_write(es->dev, es->ino, lr);   /* write dst before dropping src so hint counts never dip */
                            lnk_drop(es->dev, es->ino, canon_src);
                        }
                        for (uint64_t oid : doc_ids) {
                            doc_rec dr;
                            if (!doc_read(es->dev, es->ino, oid, &dr) || dr.path != canon_src) continue;
                            const bool unt = have_pre && have_post && dr.changed && pre_ctime == dr.changed;
                            dr.path = canon_dst;
                            dr.changed = unt ? post_ctime : 0;   /* MPY-1: never stamp an externally edited file as untouched */
                            doc_write(es->dev, es->ino, dr, true);
                        }
                    }
                }
            }
            if (ed && have_cdst_old) lnk_unlink_drop(ed, canon_dst_old);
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
    tt::KeepErrno keep_errno;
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
    std::string canon_dst_old;
    const bool have_cdst_old = target && !S_ISLNK(ds.st_mode) && canon_path_of(dst, &canon_dst_old);
    entry *ed = target ? attach(ds.st_dev, ds.st_ino) : NULL;
    NTSTATUS st = 0;
    const bool dst_pend = ed && have_cdst_old && lnk_is_pending(ed->dev, ed->ino, canon_dst_old);
    if (ed && (held(ed, B_IMAGE) || ((held(ed, B_OPEN) || dst_pend) && (!(flags & 2) || held(ed, B_DENY(2)))))) st = ST_ACCESS_DENIED;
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
            {
                extern void tt_dir_mark_dosattrib_if_has(const char *path);
                tt_dir_mark_dosattrib_if_has(name ? name->c_str() : dst);
            }
            tt_ci_cache_invalidate_dir(dst);
            if (target) tt_link_mark_drop(dst, &ds);   /* a replaced link's mark goes with it */
            if (S_ISLNK(ss.st_mode)) {
                std::string sp;
                bool have_sp = tt_fd_path(o->u.file.fd, &sp);
                tt::Malloc<char> fp(have_sp ? nullptr : tt_file_path_dup(o));
                const char *src_p = have_sp ? sp.c_str() : fp.get();
                if (src_p) tt_link_mark_copy(src_p, &ss, name ? name->c_str() : dst, false);
            }
            tt_shortcuts_changed_unix(dst);
            if (ed && have_cdst_old) lnk_unlink_drop(ed, canon_dst_old);
        }
    }
    if (ed) release(ed);
    if (!st) {
        std::string src_path;
        tt_share_two_names(ss, tt_fd_path(o->u.file.fd, &src_path) ? src_path.c_str() : nullptr);
    }
    return st;
}

/* A new process holds its inherited files and its program file from CreateProcess on, not from when it has registered them (bug: until
 * then they could be deleted or opened by one alone): the parent takes the locks the child will have, each lock file in an open file
 * description of its own, which goes to the child. The locks last until both have closed it, or have ended. */
void tt_share_hand_over(std::vector<tt_share_hold> &v, const struct stat &st, uint8_t acc, uint8_t deny, bool image, bool mapped)
{
    tt::KeepErrno keep_errno;
    if (!(S_ISREG(st.st_mode) || S_ISDIR(st.st_mode))) return;
    size_t i = 0;
    while (i < v.size() && (v[i].dev != st.st_dev || v[i].ino % LOCK_FILES != st.st_ino % LOCK_FILES)) i++;
    if (i == v.size()) {
        if (!tt::try_vec_grow(v, v.size() + 1)) return;
        const int fd = open_lock_file_eintr(st.st_dev, st.st_ino);
        if (fd < 0) return;
        v.push_back({ st.st_dev, st.st_ino, fd, 0 });
    }
    v[i].what |= image ? TT_HOLD_IMAGE : TT_HOLD_FILES;
    if (image) v[i].ino = st.st_ino;
    lock_bytes(v[i].fd, lock_place(st.st_ino), image ? IMAGE_BYTES : mapped ? bit(B_MAPPED) : open_bytes(acc, deny), F_RDLCK);
}
static void hold_lock_virtual(std::vector<tt_share_hold> &v, dev_t vdev, uint64_t id)
{
    if (!id) return;
    size_t i = 0;
    while (i < v.size() && (v[i].dev != vdev || v[i].ino % LOCK_FILES != (ino_t)id % LOCK_FILES)) i++;
    if (i == v.size()) {
        if (!tt::try_vec_grow(v, v.size() + 1)) return;
        const int fd = open_lock_file_eintr(vdev, (ino_t)id);
        if (fd < 0) return;
        v.push_back({ vdev, (ino_t)id, fd, 0 });
    }
    v[i].what |= TT_HOLD_FILES;
    lk(v[i].fd, F_OFD_SETLK, F_RDLCK, lock_place((ino_t)id));
}
void tt_share_hand_over_obj(std::vector<tt_share_hold> &v, int fd, const struct stat &st, uint64_t obj_id)
{
    tt::KeepErrno keep_errno;
    if (!(S_ISREG(st.st_mode) || S_ISDIR(st.st_mode)) || !obj_id) return;
    hold_lock_virtual(v, OBJ_DEV, obj_id);
    std::string name;
    if (fd >= 0 && tt_fd_path(fd, &name)) {
        lnk_rec lr;
        if (lnk_read(st.st_dev, st.st_ino, name, &lr) && lr.link_id)
            hold_lock_virtual(v, LNK_DEV, lr.link_id);
    }
}
/* the child, once the handles are registered: only the program file stays held, until it is mapped (tt_share_image_add) */
static tt_share_hold program = { 0, 0, -1, 0 };
void tt_share_hold_take(const tt_share_hold &h)
{
    tt::KeepErrno keep_errno;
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
    tt::KeepErrno keep_errno;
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
    tt::KeepErrno keep_errno;
    struct stat st;
    return path && !stat(path, &st) ? tt_share_image_by_stat(st) : nullptr;
}
void tt_share_image_add(const void *key, const char *path)
{
    tt::KeepErrno keep_errno;
    struct stat st;
    if (!path || stat(path, &st) || !S_ISREG(st.st_mode)) return;
    entry *e = attach(st.st_dev, st.st_ino);
    if (!e) return;
    {
        tt::ScopedLock il(images_mu);
        if (tt::try_vec_grow(images, images.size() + 1)) {
            count_in(e, IMAGE_BYTES);
            entry_ref(e);
            images.push_back({ key, e });
            if (program.fd >= 0 && program.dev == e->dev && program.ino == e->ino) { close(program.fd); program.fd = -1; }
        }
    }
    release(e);
}
void tt_share_image_remove(const void *key)
{
    tt::KeepErrno keep_errno;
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
    tt::KeepErrno keep_errno;
    struct stat st;
    if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode)) return true;
    entry *e = attach(st.st_dev, st.st_ino);
    if (!e) return true;
    if (conflict(e, 1 /* read */, 2 /* deny write */)) {
        release(e);
        return false;
    }
    bool ok = false;
    {
        tt::ScopedLock il(images_mu);
        if (tt::try_vec_grow(df_excl, df_excl.size() + 1)) {
            count_in(e, DATAFILE_BYTES);
            entry_ref(e);
            df_excl.push_back({ key, e });
            ok = true;
        }
    }
    release(e);
    return ok;
}
void tt_share_datafile_remove(const void *key)
{
    tt::KeepErrno keep_errno;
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
/* SEC_IMAGE sections/views and LOAD_LIBRARY_AS_IMAGE_RESOURCE holds (VWC-1): hold IMAGE_BYTES (deny write,
 * block delete) and B_MAPPED (block truncate) cross-process without polluting loaded-module `images`. */
tt_share *tt_share_image_hold(dev_t dev, ino_t ino)
{
    tt::KeepErrno keep_errno;
    entry *e = attach(dev, ino);
    if (!e) return nullptr;
    count_in(e, IMAGE_BYTES);
    entry_ref(e);
    unguard(e);
    if (!e->maps++) lock_wait(e, B_MAPPED, F_RDLCK);
    leave(e);
    return (tt_share *)e;
}
void tt_share_image_drop(tt_share *s)
{
    if (!s) return;
    tt::KeepErrno keep_errno;
    entry *e = (entry *)s;
    entry_lock(e);
    guard(e);
    count_out(e, IMAGE_BYTES);
    unguard(e);
    if (!--e->maps) lk(e->fd, F_OFD_SETLK, F_UNLCK, e->at + B_MAPPED);
    leave(e);
}
