/* process_env.cpp: Windows<->Unix path mapping, the prefix, the environment and its APIs, the command line (split from process.cpp) */
#include "process_internal.h"
#include "util/sysv_lock.h"
#define TT_BUILTIN_CACHED(dll, name) __extension__ ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#include "prefix_tools.h"
#include "nls.h"
#include "nt_io.h"   /* tt_poke */
#include "util/arg_quote.h"
#include "util/ascii.h"
#include "util/crc32.h"
#include "util/drive_links.h"
#include "util/flock_ns.h"
#include "util/guest_array.h"
#include "util/guest_probe.h"
#include "util/wow64_mirror.h"
#include "util/rwlock.h"
#include "util/host_move.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/file_times.h"
#include "util/xattr_copy.h"
#include "util/home_dir.h"
#include "util/keep_errno.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include <cstddef>
#include <cstdlib>
#include <list>
#include <memory>
#include <new>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <optional>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
int tt_stat_birth(int dirfd, const char *path, int flags, struct stat *st, tt_btime *birth);   /* file.cpp */

/* ------------------------------------------------------------------ paths */

WINAPI DWORD tt_errno_to_win(int e)
{
    switch (e) {
    case 0: return 0;
    case ENOENT: return ERROR_FILE_NOT_FOUND;
    case ENOTDIR: return ERROR_PATH_NOT_FOUND;
    case EACCES: case EPERM: case EROFS: return ERROR_ACCESS_DENIED;
    case EEXIST: return ERROR_ALREADY_EXISTS;
    case EBADF: return ERROR_INVALID_HANDLE;
    case ENOMEM: return ERROR_NOT_ENOUGH_MEMORY;
    case ENOTEMPTY: return ERROR_DIR_NOT_EMPTY;
    case ENAMETOOLONG: return 206;   /* ERROR_FILENAME_EXCED_RANGE (bug: ERROR_GEN_FAILURE, which the CRT reports as EACCES) */
    /* EDQUOT: the user's quota; EFBIG: the file system's or the process' file size limit, a full disk to Microsoft's FAT
     * driver too (fastfat: STATUS_DISK_FULL past 4 GiB). Bug: both were ERROR_GEN_FAILURE */
    case ENOSPC: case EDQUOT: case EFBIG: return 112;  /* ERROR_DISK_FULL */
    case EIO: return 1117;    /* ERROR_IO_DEVICE (STATUS_IO_DEVICE_ERROR) */
    case EISDIR: return ERROR_ACCESS_DENIED;
    case EINVAL: return ERROR_INVALID_PARAMETER;
    case EBUSY: return 32;    /* ERROR_SHARING_VIOLATION */
    case EFAULT: return 998;  /* ERROR_NOACCESS: a bad buffer (STATUS_ACCESS_VIOLATION) */
    case ECANCELED: return 995;   /* ERROR_OPERATION_ABORTED: CancelSynchronousIo (tt::SyncIo) */
    case ELOOP: return 1921;  /* ERROR_CANT_RESOLVE_FILENAME: a link loop (STATUS_REPARSE_POINT_NOT_RESOLVED; bug: ERROR_GEN_FAILURE) */
    /* (bug: ERROR_GEN_FAILURE for all of these. A program closes files, copies instead of moving, or tries again only when it is told) */
    case EMFILE: case ENFILE: return 4;   /* ERROR_TOO_MANY_OPEN_FILES */
    case EXDEV: return 17;    /* ERROR_NOT_SAME_DEVICE */
    case ETXTBSY: return 32;  /* ERROR_SHARING_VIOLATION: writing to a program that runs */
    case EMLINK: return 1142; /* ERROR_TOO_MANY_LINKS */
    case ENOSYS: case EOPNOTSUPP: return 50;   /* ERROR_NOT_SUPPORTED */
    case ETIMEDOUT: return 121;   /* ERROR_SEM_TIMEOUT (STATUS_IO_TIMEOUT) */
    case ENODEV: return 1167; /* ERROR_DEVICE_NOT_CONNECTED: a device that was unplugged */
    default: return 31;       /* ERROR_GEN_FAILURE */
    }
}

/* Bounded per-directory case-folding LRU cache for resolve_ci(), keyed by (st_dev, st_ino)
 * and validated by (st_mtim, st_ctim, st_nlink, st_size). In-process mutations invalidate the
 * parent directory immediately via tt_ci_cache_invalidate_dir(). Unsettled snapshots (ctime
 * within the coarse kernel clock / 1-second FS granularity) are still cached so freshly
 * populated 10k–100k+ file directories resolve in O(1), with O(1) lstat verification on
 * positive hits and refresh on negative misses until ctime settles. */
namespace {
struct CiDirKey {
    dev_t dev;
    ino_t ino;
    bool operator==(const CiDirKey &o) const { return dev == o.dev && ino == o.ino; }
};
struct CiDirKeyHash {
    size_t operator()(const CiDirKey &k) const
    {
        uint64_t h = (uint64_t)k.ino ^ ((uint64_t)k.dev * 0x9E3779B97F4A7C15ULL);
        h ^= h >> 30; h *= 0xBF58476D1CE4E5B9ULL;
        h ^= h >> 27; h *= 0x94D049BB133111EBULL;
        return (size_t)(h ^ (h >> 31));
    }
};
struct CiNameHash {
    using is_transparent = void;
    size_t operator()(std::string_view sv) const noexcept { return std::hash<std::string_view>{}(sv); }
    size_t operator()(const std::string &s) const noexcept { return std::hash<std::string_view>{}(s); }
};
struct CiNameEq {
    using is_transparent = void;
    bool operator()(std::string_view a, std::string_view b) const noexcept { return a == b; }
};
typedef std::unordered_map<std::string, std::string, CiNameHash, CiNameEq> CiNames;   /* case-folded -> on-disk d_name; the first one that is read stays */
struct CiShortNames {   /* the 8.3 names of a folder, all worked out at once */
    std::unordered_map<std::string, std::string, CiNameHash, CiNameEq> to_long;   /* "simila~1.txt" -> on-disk d_name */
    std::unordered_map<std::string, std::string, CiNameHash, CiNameEq> to_short;  /* case-folded -> "SIMILA~1.TXT" */
};
struct CiDirEntry {
    CiDirKey key;
    struct timespec mtim, ctim;
    nlink_t nlink;
    off_t size;
    std::shared_ptr<CiNames> names;
    uint8_t referenced = 0;                               /* atomic CLOCK bit set under ScopedRdLock */
    bool settled = false;                                 /* true once ctime predates coarse clock tick */
    std::shared_ptr<const CiShortNames> shorts;           /* made when first asked for */
    int wd = -1;                                          /* watched: ci_events adds the names that come */
    uint64_t watch_tok = 0;                               /* unique watch generation preventing wd ABA */
    uint64_t event_gen = 0;                               /* bumped on every IN_CREATE/IN_MOVED_TO event for this wd */
    bool more = false;                                    /* watched, changed since it was read: names that are gone may be in it */
    bool twin = false;                                    /* two names differ only in case and names has one of them: not to be watched */
};
struct alignas(64) CiDirShard {
    tt::FastRwLock mu;
    std::list<CiDirEntry> lru;
    std::unordered_map<CiDirKey, std::list<CiDirEntry>::iterator, CiDirKeyHash> map;
    size_t total_entries = 0;
};
struct CiDirCache {
    static constexpr size_t SHARDS = 64;
    static constexpr size_t MAX_SHARD_DIRS = 16;
    static constexpr size_t MAX_DIR_ENTRIES = 131072;
    static constexpr size_t MAX_SHARD_ENTRIES = MAX_DIR_ENTRIES;
    static constexpr size_t MIN_WATCH = 128;              /* a smaller folder is read again faster than it is watched */
    static constexpr size_t MAX_WATCHES = 512;
    CiDirShard shards[SHARDS];
    std::atomic<size_t> cached_dirs{ 0 };
    /* Lock order: always ino_mu -> shard.mu (never reverse, never two shards at once). */
    pthread_mutex_t ino_mu = PTHREAD_MUTEX_INITIALIZER;
    int ino = -1;                                         /* inotify, one for the process, from the first watched folder on */
    std::list<int> watch_lru;                             /* MRU at front, LRU at back; guarded by ino_mu */
    std::atomic<int> watch_mru_wd{ -1 };                  /* fast-path skip for repeated hits on current MRU watch */
    struct WatchedWd {
        CiDirKey key;
        uint64_t token = 0;
        std::list<int>::iterator lru_it;
    };
    std::unordered_map<int, WatchedWd> watched;
    struct LoadingWatch {
        CiDirKey key;
        uint64_t token = 0;
        bool dirty = false;
        bool unsettled = false;
        std::vector<std::string> added;
    };
    std::unordered_map<int, LoadingWatch> loading_wds;
    uint64_t watch_seq = 0;
    std::atomic<size_t> loading_count{ 0 };
    alignas(struct inotify_event) char events[32768];

    CiDirShard &shard_for(const CiDirKey &k) { return shards[CiDirKeyHash{}(k) & (SHARDS - 1)]; }
};
static CiDirCache *g_ci_cache_ptr = nullptr;
static pthread_once_t g_ci_cache_once = PTHREAD_ONCE_INIT;
static void ci_cache_init_once()
{
    alignas(CiDirCache) static unsigned char storage[sizeof(CiDirCache)];
    __atomic_store_n(&g_ci_cache_ptr, new (storage) CiDirCache, __ATOMIC_RELEASE);   /* intentional leak: safe during process teardown */
}
[[gnu::noinline, gnu::cold]] static CiDirCache *ci_cache_slow()
{
    pthread_once(&g_ci_cache_once, ci_cache_init_once);
    return __atomic_load_n(&g_ci_cache_ptr, __ATOMIC_ACQUIRE);
}
static inline CiDirCache &ci_cache()
{
    CiDirCache *c = __atomic_load_n(&g_ci_cache_ptr, __ATOMIC_ACQUIRE);
    return __builtin_expect(c != nullptr, 1) ? *c : *ci_cache_slow();
}
static bool is_valid_8dot3_char(unsigned char c)
{
    if (c <= 0x20u || c >= 0x7Fu) return false;
    switch (c) {
    case '"': case '*': case '+': case ',': case '/': case ':': case ';':
    case '<': case '=': case '>': case '?': case '[': case '\\': case ']': case '|':
        return false;
    default: return true;
    }
}
static bool dos_short_parts(const char *name, char base6[7], char ext3[4])
{
    if (!name || !*name || !strcmp(name, ".") || !strcmp(name, "..")) return false;
    size_t nlen = strlen(name);
    int dots = 0;
    const char *ldot = nullptr;
    bool valid83 = (name[0] != '.' && name[nlen - 1] != '.');
    for (const char *p = name; *p; p++) {
        if (*p == '.') { dots++; ldot = p; }
        else if (!is_valid_8dot3_char((unsigned char)*p)) valid83 = false;
    }
    if (valid83) {
        if (dots == 0 && nlen <= 8) return false;
        if (dots == 1) {
            size_t bl = (size_t)(ldot - name), el = nlen - bl - 1;
            if (bl >= 1 && bl <= 8 && el >= 1 && el <= 3) return false;
        }
    }
    const char *s = name;
    while (*s == '.') s++;
    const char *edot = strrchr(s, '.');
    const char *bend = (edot && edot[1]) ? edot : name + nlen;
    size_t bi = 0, ei = 0;
    for (const char *p = s; p < bend && bi < 6; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '.' || c == ' ') continue;
        if (is_valid_8dot3_char(c)) base6[bi++] = (char)tt_ascii_toupper(c);
    }
    if (edot && edot[1]) {
        for (const char *p = edot + 1; *p && ei < 3; p++) {
            unsigned char c = (unsigned char)*p;
            if (c == '.' || c == ' ') continue;
            if (is_valid_8dot3_char(c)) ext3[ei++] = (char)tt_ascii_toupper(c);
        }
    }
    if (bi == 0 || (bi < 6 && (name[0] == '.' || name[0] == ' '))) {
        unsigned h = 0;
        for (const unsigned char *p = (const unsigned char *)name; *p; p++) h = ((h * 37u) + *p) & 0xFFFFu;
        char hbuf[16];
        snprintf(hbuf, sizeof hbuf, "%.*s%04X", (int)bi, base6, h);
        bi = strlen(hbuf);
        if (bi > 6) bi = 6;
        memcpy(base6, hbuf, bi);
    }
    base6[bi] = '\0';
    ext3[ei] = '\0';
    return true;
}
static void format_dos_short(const char *base6, const char *ext3, unsigned idx, char out[16])
{
    char num[16];
    int nl = snprintf(num, sizeof num, "~%u", idx);
    size_t bl = strlen(base6);
    size_t maxb = (nl > 0 && nl < 8) ? (size_t)(8 - nl) : 0;
    if (bl > maxb) bl = maxb;
    if (ext3[0]) snprintf(out, 16, "%.*s%s.%s", (int)bl, base6, num, ext3);
    else snprintf(out, 16, "%.*s%s", (int)bl, base6, num);
}
static bool looks_like_short_comp(const char *comp, size_t cl)
{
    if (cl < 3 || cl > 12) return false;
    const char *tilde = (const char *)memchr(comp, '~', cl);
    if (!tilde || tilde == comp || tilde + 1 >= comp + cl) return false;
    return isdigit((unsigned char)tilde[1]) != 0;
}
template <class Map>
static bool ci_map_can_insert(const Map &m, size_t node_bytes) noexcept
{
    return tt::try_hash_insert_probe(m, node_bytes);
}
/* The numbers go by the sorted names, so they are the same in every process; a number is left out where a file has that name. */
static std::shared_ptr<const CiShortNames> ci_short_names(const CiNames &names)
{
    struct cand { const std::string *fold, *name; char b6[7], e3[4]; };
    std::vector<cand> cands;
    if (!tt::try_vec_grow(cands, names.size())) return {};
    std::unordered_set<std::string> taken;
    auto lower = [](const char *n) { std::string r(n); for (char &c : r) c = (char)tt_ascii_tolower((unsigned char)c); return r; };
    for (const auto &[fold, name] : names) {
        if (name.size() <= 12 && name.find('~') != name.npos) {
            if (!ci_map_can_insert(taken, 64u + name.size())) return {};
            taken.insert(lower(name.c_str()));
        }
        cand c;
        c.fold = &fold; c.name = &name;
        if (dos_short_parts(name.c_str(), c.b6, c.e3)) cands.push_back(c);
    }
    std::sort(cands.begin(), cands.end(), [](const cand &a, const cand &b) { return *a.fold != *b.fold ? *a.fold < *b.fold : *a.name < *b.name; });
    auto r = tt::try_make_shared<CiShortNames>();
    if (!r) return {};
    std::unordered_map<std::string, unsigned> last;
    for (const cand &c : cands) {
        if (!ci_map_can_insert(last, 64u + 16u)) return {};
        unsigned &idx = last[std::string(c.b6) + '.' + c.e3];
        char sh[16];
        for (;;) {
            format_dos_short(c.b6, c.e3, ++idx, sh);
            if (!ci_map_can_insert(taken, 64u + 16u)) return {};
            if (taken.insert(lower(sh)).second) break;
        }
        if (!ci_map_can_insert(r->to_long, 96u + 16u + c.name->size())) return {};
        r->to_long.emplace(lower(sh), *c.name);
        if (!ci_map_can_insert(r->to_short, 96u + c.fold->size() + 16u)) return {};
        r->to_short.emplace(*c.fold, sh);
    }
    return r;
}
static bool fold_ascii_fast(const char *s, size_t n, char *buf)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 0x80u) return false;
        buf[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : (char)c;
    }
    buf[n] = '\0';
    return true;
}
static std::string ci_fold(const char *n, size_t l)
{
    char b[NAME_MAX + 1];
    return l <= NAME_MAX && fold_ascii_fast(n, l, b) ? std::string(b, l) : tt_name_fold(n, l);
}
struct DroppedWatch { int wd = -1; uint64_t token = 0; };
/* shard.mu held for writing; caller releases any returned watch under ino_mu after unlocking shard.mu. */
static DroppedWatch ci_drop_shard(CiDirCache &c, CiDirShard &s, std::list<CiDirEntry>::iterator e)
{
    DroppedWatch dw{ e->wd, e->watch_tok };
    s.total_entries -= e->names ? e->names->size() : 0;
    s.map.erase(e->key);
    s.lru.erase(e);
    c.cached_dirs.fetch_sub(1, std::memory_order_release);
    return dw;
}
/* ino_mu held (never called with shard.mu held). */
static void ci_watch_lru_erase_locked(CiDirCache &c, std::unordered_map<int, CiDirCache::WatchedWd>::iterator it)
{
    int wd = it->first;
    c.watch_lru.erase(it->second.lru_it);
    c.watched.erase(it);
    if (c.watch_mru_wd.load(std::memory_order_relaxed) == wd)
        c.watch_mru_wd.store(c.watch_lru.empty() ? -1 : c.watch_lru.front(), std::memory_order_relaxed);
}
static void ci_watch_lru_touch_locked(CiDirCache &c, int wd, uint64_t tok)
{
    auto it = c.watched.find(wd);
    if (it != c.watched.end() && it->second.token == tok) {
        if (it->second.lru_it != c.watch_lru.begin())
            c.watch_lru.splice(c.watch_lru.begin(), c.watch_lru, it->second.lru_it);
        c.watch_mru_wd.store(wd, std::memory_order_relaxed);
    }
}
static void ci_touch_watch(CiDirCache &c, int wd, uint64_t tok)
{
    if (wd < 0 || c.watch_mru_wd.load(std::memory_order_relaxed) == wd) return;
    if (tt_mutex_trylock_ns(&c.ino_mu) == 0) {
        ci_watch_lru_touch_locked(c, wd, tok);
        tt_mutex_unlock_ns(&c.ino_mu);
    }
}
static void ci_rm_watch_locked(CiDirCache &c, int wd, uint64_t tok)
{
    if (wd < 0) return;
    auto it = c.watched.find(wd);
    if (it != c.watched.end() && it->second.token == tok) {
        if (c.ino >= 0) inotify_rm_watch(c.ino, wd);
        ci_watch_lru_erase_locked(c, it);
    }
}
static void ci_rm_watch(CiDirCache &c, DroppedWatch dw)
{
    if (dw.wd < 0) return;
    tt::SysvScopedLock il(c.ino_mu);
    ci_rm_watch_locked(c, dw.wd, dw.token);
}
/* Drop a specific watched entry by (key, token); ino_mu held, briefly acquires shard.mu wrlock. */
static void ci_drop_watched_key_locked(CiDirCache &c, const CiDirKey &key, uint64_t tok)
{
    CiDirShard &s = c.shard_for(key);
    tt::ScopedFastWrLock l(s.mu);
    auto it = s.map.find(key);
    if (it != s.map.end() && it->second->watch_tok == tok)
        (void)ci_drop_shard(c, s, it->second);
}
/* Detach an evicted watch without dropping the cached CiDirEntry; clearing settled keeps misses/reloads sound. */
static void ci_unwatch_key_locked(CiDirCache &c, const CiDirKey &key, uint64_t tok)
{
    CiDirShard &s = c.shard_for(key);
    tt::ScopedFastWrLock l(s.mu);
    auto it = s.map.find(key);
    if (it != s.map.end() && it->second->watch_tok == tok) {
        it->second->wd = -1;
        it->second->watch_tok = 0;
        it->second->settled = false;
    }
}
/* the list says what is in the folder now (dst: its stat) */
static bool ci_current(const CiDirEntry &e, const struct stat &dst)
{
    return e.mtim.tv_sec == dst.st_mtim.tv_sec && e.mtim.tv_nsec == dst.st_mtim.tv_nsec &&
           e.ctim.tv_sec == dst.st_ctim.tv_sec && e.ctim.tv_nsec == dst.st_ctim.tv_nsec &&
           e.nlink == dst.st_nlink && e.size == dst.st_size;
}
/* A change of the folder from now on gives it another time stamp than st (its stat, made before this call): the stamp is older than the tick of the
 * kernel's clock, 50 ms where it has whole milliseconds (exFAT, FUSE, SMB), 3 s where it has whole seconds (FAT).
 * Not a stamp ahead of that clock, as Linux 6.13 makes them for a file whose stamp somebody has seen (bug: it counted. tmpfs gives the folder the
 * time of a file that is deleted in it, the same one within a tick, and the next changes leave it as it is: a new file was not found). */
static bool ci_settled(const struct stat &st)
{
    struct timespec now;
    clock_gettime(CLOCK_REALTIME_COARSE, &now);
    const int64_t age = (int64_t)(now.tv_sec - st.st_ctim.tv_sec) * 1000000000 + (now.tv_nsec - st.st_ctim.tv_nsec);
    return age >= (!st.st_ctim.tv_nsec ? 3000000000LL : st.st_ctim.tv_nsec % 1000000 ? 1 : 50000000);
}
/* A large folder that changes (B-1: 3,000 new files read it 3,000 times). To say "not there" a list has to have AT LEAST every name that is there:
 * what it has too many is harmless, a name is looked at (lstat) before it is used. So events of the kernel only ever add names, whatever happened:
 *  - the watch begins, then the whole folder is read: a name is either in what is read or came later and has an event;
 *  - before a list answers, ci_wait waits until every change under way is done, and ci_events takes all events.
 * Everything else (lost events, the folder moved or gone, a name that comes in other letters than the listed one) drops the list. */

/* The watch of the folder that was opened as fd begins, -1: none. ino_mu held (never shard.mu). Only where every change is one of this kernel (not on a
 * network, not below an overlay or a FUSE program without a disk of its own). */
static int ci_watch_locked(CiDirCache &c, int fd)
{
    if (c.ino < 0) {
        auto old = std::move(c.watched);
        c.watched.clear();
        c.watch_lru.clear();
        c.watch_mru_wd.store(-1, std::memory_order_relaxed);
        for (const auto &[owd, w] : old) ci_drop_watched_key_locked(c, w.key, w.token);
        c.loading_wds.clear();
        c.loading_count.store(0, std::memory_order_release);
        c.ino = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        if (c.ino < 0) return -1;
        static const int once = pthread_atfork(nullptr, nullptr, [] { ci_cache().ino = -1; });   /* the events are the parent's */
        (void)once;
    }
    if (c.watched.size() + c.loading_wds.size() >= CiDirCache::MAX_WATCHES) {
        while (!c.watch_lru.empty() && c.watched.size() + c.loading_wds.size() >= CiDirCache::MAX_WATCHES) {
            int vwd = c.watch_lru.back();
            auto victim = c.watched.find(vwd);
            if (victim == c.watched.end()) { c.watch_lru.pop_back(); continue; }
            CiDirCache::WatchedWd vw = victim->second;
            inotify_rm_watch(c.ino, vwd);
            ci_watch_lru_erase_locked(c, victim);
            ci_unwatch_key_locked(c, vw.key, vw.token);
        }
        if (c.watched.size() + c.loading_wds.size() >= CiDirCache::MAX_WATCHES) return -1;
    }
    char self[32];
    snprintf(self, sizeof self, "/proc/self/fd/%d", fd);
    return inotify_add_watch(c.ino, self, IN_CREATE | IN_MOVED_TO | IN_MOVE_SELF | IN_DELETE_SELF | IN_ONLYDIR);
}
static bool ci_all_events(int fd)
{
    struct statfs fs;
    struct stat st;
    if (fstatfs(fd, &fs)) return false;
    switch ((uint32_t)fs.f_type) {
    /* a disk of this computer: nobody else can change it, whatever stamps its folders have (bug: each new file read the whole folder) */
    case 0x7366746E /* ntfs3 */: case 0x5346544E /* ntfs */: case EXFAT_SUPER_MAGIC: case MSDOS_SUPER_MAGIC: return true;
    case FUSE_SUPER_MAGIC: return !fstat(fd, &st) && major(st.st_dev);   /* fuseblk (ntfs-3g) lies on a device; sshfs, rclone and others: 0 */
    case BTRFS_SUPER_MAGIC: case EXT4_SUPER_MAGIC: case XFS_SUPER_MAGIC: case F2FS_SUPER_MAGIC: case TMPFS_MAGIC: case 0xCA451A4E /* bcachefs */: case 0x2FC12FC1u /* ZFS_SUPER_MAGIC */: return true;
    default: return false;
    }
}
/* Every change of the folder key that somebody can have seen has its event now. The kernel makes a name visible and queues its event while it holds
 * the folder's lock (Linux 5.15 to 6.18, fs/namei.c: open_last_lookups for a new file, vfs_mknod, vfs_mkdir, vfs_symlink, vfs_link and vfs_rename, all
 * called with the parent locked, before end_creating_path or unlock_rename), and reading a folder takes that lock (fs/readdir.c, iterate_dir), for
 * every file system. False: the path leads to another folder now. */
static bool ci_wait(const char *dir_path, const CiDirKey &key)
{
    const int fd = (int)TEMP_FAILURE_RETRY(open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (fd < 0) return false;
    struct stat st;
    alignas(8) char one[NAME_MAX + 32];
    const bool ok = !fstat(fd, &st) && CiDirKey{ st.st_dev, st.st_ino } == key && TEMP_FAILURE_RETRY(syscall(SYS_getdents64, fd, one, sizeof one)) > 0;
    close(fd);
    return ok;
}
/* Takes all events there are. ino_mu held (never shard.mu); briefly locks affected shards to apply updates. */
static void ci_events_locked(CiDirCache &c)
{
    if (c.ino < 0) return;
    auto all_gone = [&] {
        auto old = std::move(c.watched);
        c.watched.clear();
        c.watch_lru.clear();
        c.watch_mru_wd.store(-1, std::memory_order_relaxed);
        for (const auto &[owd, w] : old) {
            if (c.ino >= 0) inotify_rm_watch(c.ino, owd);
            ci_drop_watched_key_locked(c, w.key, w.token);
        }
        for (auto &[lwd, lw] : c.loading_wds) lw.dirty = true;
    };
    for (;;) {
        const ssize_t n = tt_read_some_fd(c.ino, c.events, sizeof c.events);
        if (n < 0 && errno == EAGAIN) return;
        if (n <= 0) { all_gone(); return; }
        for (const char *p = c.events; p < c.events + n; p += sizeof(struct inotify_event) + ((const struct inotify_event *)p)->len) {
            const struct inotify_event *ev = (const struct inotify_event *)p;
            if (ev->mask & IN_Q_OVERFLOW) all_gone();
            auto w = c.watched.find(ev->wd);
            if (w == c.watched.end()) {
                auto lw = c.loading_wds.find(ev->wd);
                if (lw == c.loading_wds.end()) continue;   /* (the last ones of a watch that was ended) */
                if (ev->mask & IN_IGNORED) {
                    c.loading_wds.erase(lw);
                    c.loading_count.store(c.loading_wds.size(), std::memory_order_release);
                    continue;
                }
                if (!(ev->mask & (IN_CREATE | IN_MOVED_TO))) { lw->second.dirty = true; continue; }
                size_t nlen = strlen(ev->name);
                if ((nlen && (ev->name[nlen - 1] == '.' || ev->name[nlen - 1] == ' ')) ||
                    !tt::try_vec_grow(lw->second.added, lw->second.added.size() + 1)) {
                    lw->second.dirty = true;
                    continue;
                }
                std::string name;
                if (!tt::try_str_reserve(name, nlen)) {
                    lw->second.dirty = true;
                    continue;
                }
                name.assign(ev->name, nlen);
                lw->second.added.push_back(std::move(name));
                continue;
            }
            const int ev_wd = ev->wd;
            const CiDirCache::WatchedWd ww = w->second;
            if (!(ev->mask & (IN_CREATE | IN_MOVED_TO))) {
                if (!(ev->mask & IN_IGNORED) && c.ino >= 0) inotify_rm_watch(c.ino, ev_wd);
                ci_watch_lru_erase_locked(c, w);
                ci_drop_watched_key_locked(c, ww.key, ww.token);
                continue;
            }
            std::string name(ev->name), folded = ci_fold(ev->name, name.size());
            if (name.ends_with('.') || name.ends_with(' ')) {
                if (c.ino >= 0) inotify_rm_watch(c.ino, ev_wd);
                ci_watch_lru_erase_locked(c, w);
                ci_drop_watched_key_locked(c, ww.key, ww.token);
                continue;
            }
            DroppedWatch to_rm[CiDirCache::MAX_SHARD_DIRS + 1];
            size_t to_rm_n = 0;
            bool drop_self = false;
            {
                CiDirShard &s = c.shard_for(ww.key);
                tt::ScopedFastWrLock sl(s.mu);
                auto it = s.map.find(ww.key);
                if (it == s.map.end() || it->second->wd != ev_wd || it->second->watch_tok != ww.token) {
                    drop_self = true;
                } else {
                    CiDirEntry &e = *it->second;
                    e.event_gen++;
                    if (!e.names || e.names.use_count() > 1 || !ci_map_can_insert(*e.names, 96u + folded.size() + name.size())) {
                        ci_drop_shard(c, s, it->second);
                        drop_self = true;
                    } else {
                        auto [at, added] = e.names->try_emplace(std::move(folded), name);
                        s.total_entries += added;
                        if (added ? e.names->size() > CiDirCache::MAX_DIR_ENTRIES : at->second != name) {
                            ci_drop_shard(c, s, it->second);
                            drop_self = true;
                        } else {
                            while (s.total_entries > CiDirCache::MAX_SHARD_ENTRIES && s.lru.size() > 1) {
                                auto back = std::prev(s.lru.end());
                                if (back == it->second) break;
                                DroppedWatch dw = ci_drop_shard(c, s, back);
                                if (dw.wd >= 0 && to_rm_n < CiDirCache::MAX_SHARD_DIRS + 1) to_rm[to_rm_n++] = dw;
                            }
                        }
                    }
                }
            }
            if (drop_self) ci_rm_watch_locked(c, ev_wd, ww.token);
            for (size_t i = 0; i < to_rm_n; i++) ci_rm_watch_locked(c, to_rm[i].wd, to_rm[i].token);
        }
        if ((size_t)n < sizeof c.events - sizeof(struct inotify_event) - NAME_MAX - 1) return;   /* there were no more */
    }
}
/* shorts_out: all short names of the folder instead of the name comp. twins_out: the spelling counts, which lstat does not tell on every file
 * system; true: other names of the folder may differ only in case */
static thread_local bool g_ci_last_dir_missing = false;

bool ci_lookup_dir(const char *dir_path, const char *comp, size_t cl, char out_comp[NAME_MAX + 1],
                   const struct stat *pre_st, bool *settled_miss_out = nullptr, std::shared_ptr<const CiShortNames> *shorts_out = nullptr, bool *twins_out = nullptr)
{
    g_ci_last_dir_missing = false;
    if (settled_miss_out) *settled_miss_out = false;
    struct stat dst;
    if (pre_st) dst = *pre_st;
    else if (stat(dir_path, &dst) != 0) { g_ci_last_dir_missing = true; return false; }
    if (!S_ISDIR(dst.st_mode)) { g_ci_last_dir_missing = true; return false; }

    char low_stack[NAME_MAX + 1];
    std::string low_heap;
    std::string_view low;
    if (cl <= NAME_MAX && fold_ascii_fast(comp, cl, low_stack)) {
        low = std::string_view(low_stack, cl);
    } else {
        low_heap = tt_name_fold(comp, cl);
        low = low_heap;
    }
    bool try_short = shorts_out || looks_like_short_comp(comp, cl);
    CiDirKey key{ dst.st_dev, dst.st_ino };
    CiDirCache &c = ci_cache();
    CiDirShard &shard = c.shard_for(key);
    enum { READ, HIT, CHECK, MISS, NEED_SHORTS } r = READ;
    auto found = [&](const std::string &name) {
        size_t rl = std::min<size_t>(name.size(), NAME_MAX);
        memcpy(out_comp, name.data(), rl);
        out_comp[rl] = '\0';
    };
    auto find_short = [&](const std::shared_ptr<const CiShortNames> &all) {
        if (!all) return false;
        if (shorts_out) { *shorts_out = all; return true; }
        auto it = all->to_long.find(low);
        if (it != all->to_long.end()) found(it->second);
        return it != all->to_long.end();
    };
    std::shared_ptr<CiNames> names_for_shorts;
    auto look = [&](CiDirEntry &e) {
        if (!__atomic_load_n(&e.referenced, __ATOMIC_RELAXED)) __atomic_store_n(&e.referenced, 1, __ATOMIC_RELAXED);
        if (!shorts_out && e.names) {
            auto ni = e.names->find(low);
            if (ni != e.names->end()) {
                found(ni->second);
                if (twins_out) *twins_out = e.twin;
                return e.settled && !e.more ? HIT : twins_out ? READ : CHECK;
            }
        }
        if (!e.settled) return READ;
        if (!try_short) return MISS;
        if (e.more) return READ;   /* the numbers go by the names that are there */
        if (!e.shorts) {
            if (!e.names) return READ;
            names_for_shorts = e.names;
            return NEED_SHORTS;
        }
        return find_short(e.shorts) ? HIT : MISS;
    };
    bool known = false, watched = false, watch = false;
    int watched_wd = -1;
    uint64_t watched_tok = 0;
    {
        tt::ScopedFastRdLock l(shard.mu);
        auto it = shard.map.find(key);
        known = it != shard.map.end();
        if (known && it->second->wd >= 0) {
            watch = watched = true;
            watched_wd = it->second->wd;
            watched_tok = it->second->watch_tok;
        }
        if (known && ci_current(*it->second, dst)) r = look(*it->second);
    }
    if (watched && r != READ) ci_touch_watch(c, watched_wd, watched_tok);
    if (r == NEED_SHORTS) {
        auto sh = ci_short_names(*names_for_shorts);
        if (sh) {
            tt::ScopedFastWrLock l(shard.mu);
            auto it = shard.map.find(key);
            if (it != shard.map.end() && it->second->names == names_for_shorts && !it->second->shorts)
                it->second->shorts = sh;
        }
        bool hit = find_short(sh);
        if (settled_miss_out) *settled_miss_out = sh && !hit;
        return hit;
    }
    auto there = [&] {
        std::string full(dir_path);
        if (!full.empty() && full.back() != '/') full.push_back('/');
        full += out_comp;
        struct stat cst;
        return TEMP_FAILURE_RETRY(lstat(full.c_str(), &cst)) == 0;
    };
    if (r == CHECK) {
        if (there()) return true;
        r = READ;
    }
    if (watched && r == READ && !try_short) {
        const bool settled = ci_settled(dst);   /* (before ci_wait: a change after this has another stamp) */
        const bool waited = ci_wait(dir_path, key);
        bool need_check_gone = false;
        int chk_wd = -1;
        uint64_t chk_tok = 0, chk_gen = 0;
        if (waited) {
            tt::SysvScopedLock il(c.ino_mu);
            if (c.ino >= 0) {
                ci_events_locked(c);
                bool touched = false;
                {
                    tt::ScopedFastWrLock l(shard.mu);
                    auto it = shard.map.find(key);
                    if (it != shard.map.end() && it->second->wd == watched_wd &&
                        it->second->watch_tok == watched_tok && it->second->names) {
                        CiDirEntry &e = *it->second;
                        e.mtim = dst.st_mtim; e.ctim = dst.st_ctim; e.nlink = dst.st_nlink; e.size = dst.st_size;
                        e.settled = settled;
                        e.more = true;
                        touched = true;
                        auto ni = e.names->find(low);
                        if (ni == e.names->end()) r = MISS;
                        else {
                            found(ni->second);
                            chk_wd = e.wd;
                            chk_tok = e.watch_tok;
                            chk_gen = e.event_gen;
                            need_check_gone = true;
                        }
                    }
                }
                if (touched) ci_watch_lru_touch_locked(c, watched_wd, watched_tok);
            }
        }
        if (need_check_gone) {
            /* Off-lock lstat + ci_wait so blocking VFS syscalls never stall CiDirCache. */
            if (there()) return true;
            if (ci_wait(dir_path, key)) {
                tt::SysvScopedLock il(c.ino_mu);
                ci_events_locked(c);
                DroppedWatch drop_w;
                {
                    tt::ScopedFastWrLock l(shard.mu);
                    auto it = shard.map.find(key);
                    if (it != shard.map.end() && it->second->wd == chk_wd &&
                        it->second->watch_tok == chk_tok && it->second->event_gen == chk_gen) {
                        if (!it->second->names || it->second->names.use_count() > 1) {
                            drop_w = ci_drop_shard(c, shard, it->second);
                        } else {
                            shard.total_entries -= it->second->names->erase(std::string(low));
                        }
                        r = MISS;
                    }
                }
                ci_rm_watch_locked(c, drop_w.wd, drop_w.token);
            }
        }
    }
    auto again = [&] { return ci_lookup_dir(dir_path, comp, cl, out_comp, nullptr, settled_miss_out, shorts_out, twins_out); };   /* another thread has the folder watched now */
    if (known && r == READ) {
        DroppedWatch drop_w;
        {
            tt::ScopedFastWrLock l(shard.mu);
            auto it = shard.map.find(key);
            if (it != shard.map.end()) {
                CiDirEntry &e = *it->second;
                if (e.wd >= 0 && !watched && !try_short) { l.unlock(); return again(); }
                if (e.settled && ci_current(e, dst)) r = look(e);
                if (r == READ || r == CHECK) {
                    watch = e.names && e.names->size() >= CiDirCache::MIN_WATCH && !e.twin;
                    drop_w = ci_drop_shard(c, shard, it->second);
                    r = READ;
                }
            }
        }
        ci_rm_watch(c, drop_w);
        if (r == NEED_SHORTS) {
            auto sh = ci_short_names(*names_for_shorts);
            if (sh) {
                tt::ScopedFastWrLock l(shard.mu);
                auto it = shard.map.find(key);
                if (it != shard.map.end() && it->second->names == names_for_shorts && !it->second->shorts)
                    it->second->shorts = sh;
            }
            bool hit = find_short(sh);
            if (settled_miss_out) *settled_miss_out = sh && !hit;
            return hit;
        }
    }
    if (r != READ) {
        if (settled_miss_out) *settled_miss_out = r == MISS;
        return r == HIT;
    }

    auto names_sp = tt::try_make_shared<CiNames>();
    if (!names_sp) return false;
    DIR *d = opendir(dir_path);
    if (!d) { if (errno == ENOENT || errno == ENOTDIR) g_ci_last_dir_missing = true; return false; }
    struct stat fdst;
    bool have_fstat = (fstat(dirfd(d), &fdst) == 0 && S_ISDIR(fdst.st_mode));
    const CiDirKey fkey{ fdst.st_dev, fdst.st_ino };
    /* Start the watch under ino_mu, record wd in loading_wds, then run readdir/ci_fold/CiNames off-lock
     * so large-directory scans never stall concurrent path lookups across the process (H8LP-3, H33-CONT-05). */
    int wd = -1;
    uint64_t loading_tok = 0;
    if (watch && !try_short && have_fstat && ci_all_events(dirfd(d))) {
        bool already_watched = false;
        {
            tt::SysvScopedLock il(c.ino_mu);
            for (const auto &[wwd, ww] : c.watched)
                if (ww.key == fkey) { already_watched = true; break; }
            if (!already_watched) {
                bool peer_loading = false;
                for (const auto &[lwd, lw] : c.loading_wds)
                    if (lw.key == fkey) { peer_loading = true; break; }
                if (!peer_loading) {
                    int nwd = ci_watch_locked(c, dirfd(d));
                    if (nwd >= 0 && !c.watched.count(nwd) && !c.loading_wds.count(nwd)) {
                        if (ci_map_can_insert(c.loading_wds, sizeof(CiDirCache::LoadingWatch) + 64u)) {
                            wd = nwd;
                            loading_tok = ++c.watch_seq;
                            c.loading_wds.emplace(wd, CiDirCache::LoadingWatch{ fkey, loading_tok, false, false, {} });
                            c.loading_count.store(c.loading_wds.size(), std::memory_order_release);
                        } else if (c.ino >= 0) {
                            inotify_rm_watch(c.ino, nwd);
                        }
                    }
                }
            }
        }
        if (already_watched) {
            closedir(d);
            return again();
        }
        if (wd >= 0 && fstat(dirfd(d), &fdst)) have_fstat = false;
    }
    rewinddir(d);   /* btrfs fixes the end of a folder at opendir: a file made between that and the stat was missing in a list that looked current */
    bool settled = have_fstat && ci_settled(fdst);
    bool cacheable = have_fstat;

    bool matched = false, whole = true, twin = false;
    CiNames &names = *names_sp;
    std::shared_ptr<const CiShortNames> shorts;
    while (errno = 0, true) {
        struct dirent *de = readdir(d);
        if (!de && errno) cacheable = whole = false;   /* broke off (a network share): not the whole folder (bug: kept as that) */
        if (!de) break;
        const char *dn = de->d_name;
        if (dn[0] == '.' && (dn[1] == '\0' || (dn[1] == '.' && dn[2] == '\0'))) continue;
        std::string name(dn), folded = ci_fold(dn, name.size());
        if (!matched && !shorts_out && std::string_view(folded) == low) { found(name); matched = true; }
        if (names.size() >= CiDirCache::MAX_DIR_ENTRIES) cacheable = false;
        if (cacheable || (try_short && !matched)) {
            if (!ci_map_can_insert(names, 96u + folded.size() + name.size())) {
                cacheable = false;
                if (try_short && !matched) { try_short = false; whole = false; }
                if (matched) break;
            } else {
                twin |= !names.emplace(std::move(folded), std::move(name)).second;
            }
        } else if (matched) break;
    }
    closedir(d);
    if (twins_out) *twins_out = twin || !cacheable;
    if (!matched && try_short) {
        shorts = ci_short_names(names);
        matched = find_short(shorts);
    }

    if (wd >= 0 || cacheable) {
        CiDirShard &fshard = c.shard_for(fkey);
        auto insert_into_shard = [&](bool more_flag, int pub_wd, uint64_t pub_tok, DroppedWatch *evicted, size_t &evicted_n) -> bool {
            size_t add = names.size();
            auto it = fshard.map.find(fkey);
            if (it != fshard.map.end()) {
                if (pub_wd < 0 && it->second->wd >= 0) return false;
                DroppedWatch dw = ci_drop_shard(c, fshard, it->second);
                if (dw.wd >= 0 && evicted_n < CiDirCache::MAX_SHARD_DIRS + 1) evicted[evicted_n++] = dw;
            }
            while (!fshard.lru.empty() && (fshard.lru.size() >= CiDirCache::MAX_SHARD_DIRS || fshard.total_entries + add > CiDirCache::MAX_SHARD_ENTRIES)) {
                size_t tries = fshard.lru.size();
                while (tries-- > 0 && __atomic_load_n(&fshard.lru.back().referenced, __ATOMIC_RELAXED)) {
                    __atomic_store_n(&fshard.lru.back().referenced, 0, __ATOMIC_RELAXED);
                    fshard.lru.splice(fshard.lru.begin(), fshard.lru, std::prev(fshard.lru.end()));
                }
                DroppedWatch dw = ci_drop_shard(c, fshard, std::prev(fshard.lru.end()));
                if (dw.wd >= 0 && evicted_n < CiDirCache::MAX_SHARD_DIRS + 1) evicted[evicted_n++] = dw;
            }
            if (!ci_map_can_insert(fshard.map, sizeof(CiDirEntry) + 96u)) return false;
            fshard.lru.push_front({ fkey, fdst.st_mtim, fdst.st_ctim, fdst.st_nlink, fdst.st_size, std::move(names_sp), 0, settled, std::move(shorts), pub_wd, pub_tok, 0, more_flag, twin });
            fshard.map[fkey] = fshard.lru.begin();
            fshard.total_entries += add;
            c.cached_dirs.fetch_add(1, std::memory_order_release);
            return true;
        };
        if (wd >= 0) {
            tt::SysvScopedLock il(c.ino_mu);
            bool more = false;
            auto lw_it = c.loading_wds.find(wd);
            if (lw_it == c.loading_wds.end() || lw_it->second.token != loading_tok) {
                wd = -1;
                cacheable = false;
                whole = false;
            } else {
                CiDirCache::LoadingWatch lw = std::move(lw_it->second);
                c.loading_wds.erase(lw_it);
                c.loading_count.store(c.loading_wds.size(), std::memory_order_release);
                if (!lw.dirty && cacheable && !twin) {
                    for (const std::string &an : lw.added) {
                        std::string folded = ci_fold(an.c_str(), an.size());
                        if (!matched && !shorts_out && std::string_view(folded) == low) { found(an); matched = true; }
                        if (!ci_map_can_insert(names, 96u + folded.size() + an.size())) {
                            lw.dirty = true;
                            break;
                        }
                        auto [at, added] = names.try_emplace(std::move(folded), an);
                        if (added ? names.size() > CiDirCache::MAX_DIR_ENTRIES : at->second != an) {
                            lw.dirty = true;
                            break;
                        }
                        more = true;
                    }
                }
                if (lw.unsettled || more) settled = false;
                if (lw.dirty || !cacheable || twin) {
                    if (c.ino >= 0) inotify_rm_watch(c.ino, wd);
                    wd = -1;
                    if (lw.dirty) { cacheable = false; whole = false; }
                }
            }
            if (twins_out && (!whole || !cacheable)) *twins_out = true;
            if (cacheable && wd < 0) {
                for (const auto &[wwd, ww] : c.watched)
                    if (ww.key == fkey) { cacheable = false; break; }
                for (const auto &[lwd, lw] : c.loading_wds)
                    if (lw.key == fkey) { cacheable = false; break; }
            }
            if (cacheable) {
                if (wd >= 0 && !ci_map_can_insert(c.watched, sizeof(CiDirCache::WatchedWd) + 96u)) {
                    if (c.ino >= 0) inotify_rm_watch(c.ino, wd);
                    wd = -1;
                    settled = false;
                }
                uint64_t pub_tok = (wd >= 0) ? loading_tok : 0;
                if (wd >= 0) {
                    c.watch_lru.push_front(wd);
                    auto [wit, ok] = c.watched.emplace(wd, CiDirCache::WatchedWd{ fkey, pub_tok, c.watch_lru.begin() });
                    if (!ok) {
                        c.watch_lru.erase(wit->second.lru_it);
                        wit->second = { fkey, pub_tok, c.watch_lru.begin() };
                    }
                    c.watch_mru_wd.store(wd, std::memory_order_relaxed);
                }
                DroppedWatch evicted[CiDirCache::MAX_SHARD_DIRS + 1];
                size_t evicted_n = 0;
                bool inserted = false;
                {
                    tt::ScopedFastWrLock sl(fshard.mu);
                    inserted = insert_into_shard(more, wd, pub_tok, evicted, evicted_n);
                }
                if (!inserted && wd >= 0) ci_rm_watch_locked(c, wd, pub_tok);
                for (size_t i = 0; i < evicted_n; i++) ci_rm_watch_locked(c, evicted[i].wd, evicted[i].token);
            }
        } else {
            bool skip = false;
            if (c.loading_count.load(std::memory_order_acquire) > 0) {
                tt::SysvScopedLock il(c.ino_mu);
                for (const auto &[lwd, lw] : c.loading_wds)
                    if (lw.key == fkey) { skip = true; break; }
                if (!skip) {
                    DroppedWatch evicted[CiDirCache::MAX_SHARD_DIRS + 1];
                    size_t evicted_n = 0;
                    {
                        tt::ScopedFastWrLock sl(fshard.mu);
                        (void)insert_into_shard(false, -1, 0, evicted, evicted_n);
                    }
                    for (size_t i = 0; i < evicted_n; i++) ci_rm_watch_locked(c, evicted[i].wd, evicted[i].token);
                }
            } else {
                DroppedWatch evicted[CiDirCache::MAX_SHARD_DIRS + 1];
                size_t evicted_n = 0;
                {
                    tt::ScopedFastWrLock sl(fshard.mu);
                    (void)insert_into_shard(false, -1, 0, evicted, evicted_n);
                }
                if (evicted_n) {
                    tt::SysvScopedLock il(c.ino_mu);
                    for (size_t i = 0; i < evicted_n; i++) ci_rm_watch_locked(c, evicted[i].wd, evicted[i].token);
                }
            }
        }
    }
    if (!matched && whole && have_fstat && settled_miss_out) *settled_miss_out = true;
    return matched;
}
} // namespace

static uint64_t g_dosdevices_dir_gen = 1;
extern "C" uint64_t tt_dosdevices_dir_gen(void) { return __atomic_load_n(&g_dosdevices_dir_gen, __ATOMIC_ACQUIRE); }
extern "C" void tt_dosdevices_dir_bump(void) { __atomic_add_fetch(&g_dosdevices_dir_gen, 1u, __ATOMIC_ACQ_REL); }
bool tt_ci_last_dir_missing(void) { return g_ci_last_dir_missing; }

/* Invalidate the parent directory of unix_path in CiDirCache.
 * Zero syscalls / zero locks when no directories are cached. */
void tt_ci_cache_invalidate_dir(const char *unix_path)
{
    if (!unix_path || !*unix_path) return;
    if (strstr(unix_path, "dosdevices")) tt_dosdevices_dir_bump();
    CiDirCache &c = ci_cache();
    if (c.cached_dirs.load(std::memory_order_acquire) == 0 && c.loading_count.load(std::memory_order_acquire) == 0) return;
    size_t len = strlen(unix_path);
    while (len > 1 && unix_path[len - 1] == '/') len--;
    const char *sl = nullptr;
    for (size_t i = len; i > 0; i--) {
        if (unix_path[i - 1] == '/') { sl = unix_path + (i - 1); break; }
    }
    std::string dir = sl ? (sl == unix_path ? std::string("/") : std::string(unix_path, (size_t)(sl - unix_path))) : std::string(".");
    struct stat st;
    if (stat(dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) return;
    CiDirKey key{ st.st_dev, st.st_ino };
    if (c.loading_count.load(std::memory_order_acquire) > 0) {
        tt::SysvScopedLock il(c.ino_mu);
        for (auto &[lwd, lw] : c.loading_wds)
            if (lw.key == key) lw.unsettled = true;
    }
    CiDirShard &shard = c.shard_for(key);
    tt::ScopedFastWrLock l(shard.mu);
    auto it = shard.map.find(key);
    if (it == shard.map.end()) return;
    if (it->second->wd >= 0 || (it->second->names && it->second->names->size() >= CiDirCache::MIN_WATCH))
        it->second->settled = false;   /* the change has its event; or a watch begins */
    else
        (void)ci_drop_shard(c, shard, it->second);
}

/* Pure-string 8.3 short-name (~1, zero syscalls) for FindFirstFile fast-path matching. */
bool tt_dos_short_approx(const char *name, char out[16])
{
    char b6[7], e3[4];
    if (!dos_short_parts(name, b6, e3)) return false;
    format_dos_short(b6, e3, 1, out);
    return true;
}

/* Deterministic per-directory 8.3 short name (shared by resolve_ci, GetShortPathName, FindFirstFile). */
bool tt_dir_short_name(const char *dir_path, const char *name, char out[16])
{
    char b6[7], e3[4];
    if (!dos_short_parts(name, b6, e3)) return false;
    if (!dir_path || !*dir_path) { format_dos_short(b6, e3, 1, out); return true; }
    std::shared_ptr<const CiShortNames> all;
    ci_lookup_dir(dir_path, "", 0, nullptr, nullptr, nullptr, &all);
    if (all) {
        auto it = all->to_short.find(tt_name_fold(name, strlen(name)));
        if (it != all->to_short.end()) { strcpy(out, it->second.c_str()); return true; }
    }
    format_dos_short(b6, e3, 1, out);
    return true;
}

bool tt_resolve_comp_in_dir(const char *dir_path, const char *comp, size_t cl, char out[NAME_MAX + 1])
{
    if (!comp || !cl || cl > NAME_MAX) return false;
    return ci_lookup_dir(dir_path && *dir_path ? dir_path : ".", comp, cl, out, nullptr);
}
/* The one name of the folder dir_path (open as fd) that differs from comp at most in case, as it is on the disk: 1; there is none: 0; -1: only
 * reading the folder tells. The kept list answers, where ci_all_events says why it misses nothing. */
int tt_dir_spelling(const char *dir_path, int fd, const std::string &comp, char out[NAME_MAX + 1])
{
    struct stat st;
    if (comp.empty() || comp.size() > NAME_MAX || strpbrk(comp.c_str(), ":~") || strchr(". ", comp.back()) || !ci_all_events(fd) || fstat(fd, &st) ||
        !st.st_ctim.tv_sec /* the root of a FAT disk has no time stamps */) return -1;
    bool none = false, twins = false;
    const bool found = ci_lookup_dir(dir_path, comp.c_str(), comp.size(), out, &st, &none, nullptr, &twins);
    return found ? (twins ? -1 : 1) : none ? 0 : -1;
}

static char *copy_path_sbo(const char *src, size_t len, char *sbo_buf, size_t sbo_cap)
{
    if (sbo_buf && len < sbo_cap) {
        memcpy(sbo_buf, src, len);
        sbo_buf[len] = '\0';
        return sbo_buf;
    }
    char *out = (char *)malloc(len + 1);
    if (!out) return NULL;
    memcpy(out, src, len);
    out[len] = '\0';
    return out;
}

/* Resolve a unix path case-insensitively, component by component. Only does directory
 * scans when the exact-case lookup fails (fast path = one lstat). Casefolded file systems
 * (ext4/f2fs +F) make the slow path unnecessary. */
static char *resolve_ci_ex(const char *path, size_t keep, char *sbo_buf, size_t sbo_cap,
                           struct stat *out_st, int *out_state)
{
    if (out_state) *out_state = 0;
    struct stat st;
    if (lstat(path, &st) == 0) {
        if (out_st) *out_st = st;
        if (out_state) *out_state = 1;
        return copy_path_sbo(path, strlen(path), sbo_buf, sbo_cap);
    }
    int lerr = errno;
    size_t plen = strlen(path);
    /* Fast path: if only the final component is mismatched or missing, stat() the parent
     * directory once and resolve the leaf via the LRU cache instead of lstat()ing every ancestor. */
    const char *last_slash = strrchr(path, '/');
    if (last_slash && last_slash[1] != '\0') {
        size_t dir_len = (size_t)(last_slash - path);
        const char *leaf = last_slash + 1;
        size_t leaf_len = plen - dir_len - 1;
        bool clean_prefix = (dir_len >= keep) && (leaf_len <= NAME_MAX);
        if (clean_prefix) {
            for (size_t i = keep ? keep - 1 : 0; i < dir_len; i++) {
                if (path[i] == '/' && path[i + 1] == '/') { clean_prefix = false; break; }
            }
        }
        if (clean_prefix) {
            char dir_stack[512];
            size_t dpath_len = dir_len ? dir_len : 1;
            char *dir_buf = dpath_len < sizeof dir_stack ? dir_stack : (char *)malloc(dpath_len + 1);
            if (dir_buf) {
                if (dir_len) { memcpy(dir_buf, path, dir_len); dir_buf[dir_len] = '\0'; }
                else { dir_buf[0] = '/'; dir_buf[1] = '\0'; }
                struct stat dst;
                if (stat(dir_buf, &dst) == 0 && S_ISDIR(dst.st_mode)) {
                    char matched[NAME_MAX + 1];
                    bool settled_miss = false;
                    bool hit = ci_lookup_dir(dir_buf, leaf, leaf_len, matched, &dst, &settled_miss);
                    if (dir_buf != dir_stack) free(dir_buf);
                    if (!hit) {
                        if (out_state && settled_miss && lerr == ENOENT) *out_state = -1;
                        return copy_path_sbo(path, plen, sbo_buf, sbo_cap);
                    }
                    size_t mlen = strlen(matched);
                    size_t tot = dir_len + 1 + mlen;
                    char *out = (sbo_buf && tot < sbo_cap) ? sbo_buf : (char *)malloc(tot + 1);
                    if (!out) return NULL;
                    if (dir_len) memcpy(out, path, dir_len);
                    out[dir_len] = '/';
                    memcpy(out + dir_len + 1, matched, mlen + 1);
                    return out;
                }
                if (dir_buf != dir_stack) free(dir_buf);
            }
        }
    }

    std::string out;
    out.reserve(plen + 16);
    const char *p = path;
    if (keep) {   /* the first keep bytes (a base such as the prefix) as they are, only what follows is matched */
        out.append(path, keep); p += keep;
        if (*p == '/' && !out.empty() && out.back() != '/') out.push_back('/');
        while (*p == '/') p++;
    } else if (*p == '/') { out.push_back('/'); p++; }
    bool parent_exists = true;
    while (*p) {
        const char *e = strchr(p, '/');
        size_t orig_cl = e ? (size_t)(e - p) : strlen(p);
        if (orig_cl > NAME_MAX) {
            /* Never clamp/split a >255B component into two lookups; pass through so lstat fails cleanly. */
            parent_exists = false;
            out.append(p, orig_cl);
        } else {
            char comp[NAME_MAX + 1];
            memcpy(comp, p, orig_cl); comp[orig_cl] = 0;
            size_t rlen = orig_cl;
            if (parent_exists) {
                std::string cand;
                cand.reserve(out.size() + orig_cl);
                cand.append(out);
                cand.append(comp, orig_cl);
                if (lstat(cand.c_str(), &st) != 0) {
                    char matched[NAME_MAX + 1];
                    if (ci_lookup_dir(out.empty() ? "." : out.c_str(), comp, orig_cl, matched, nullptr)) {
                        rlen = strlen(matched);
                        memcpy(comp, matched, rlen + 1);
                    } else {
                        parent_exists = false;
                    }
                }
            }
            out.append(comp, rlen);
        }
        p += orig_cl;
        if (*p == '/') { out.push_back('/'); while (*p == '/') p++; }
    }
    return copy_path_sbo(out.c_str(), out.size(), sbo_buf, sbo_cap);
}
static char *resolve_ci(const char *path, size_t keep = 0)
{
    return resolve_ci_ex(path, keep, nullptr, 0, nullptr, nullptr);
}

/* <prefix>/<rel> (prefix NULL: tt_prefix), every component that exists in some case spelt as it is on disk. Windows
 * has one case-insensitive directory where a Wine-made prefix (Wine, Proton, Lutris, winetricks) has windows/syswow64
 * or system32/tasks and a Titania-made one SysWOW64 or Tasks: builders of host paths into the prefix's system
 * directories use this so that they neither miss the directory that is there nor create a second one beside it (audit
 * 6.6, 11.1). Missing components keep rel's case; the prefix is taken as given. Returns buf, "" when the path does not fit
 * in n bytes: callers then do nothing (never a path from the host's root). */
const char *tt_prefix_path(char *buf, size_t n, const char *prefix, const char *rel)
{
    if (!n) return buf;
    buf[0] = 0;
    if (!prefix) prefix = tt_prefix;
    if (!prefix || !rel) return buf;
    while (*rel == '/') rel++;
    std::string tmp = std::string(prefix) + "/" + rel;
    while (tmp.size() > 1 && tmp.back() == '/') tmp.pop_back();
    /* only rel's components: the prefix is the directory named, never a case variant of it beside it (review 220 L2) */
    size_t pl = strlen(prefix);
    while (pl > 1 && prefix[pl - 1] == '/') pl--;
    char *r = resolve_ci(tmp.c_str(), pl <= tmp.size() ? pl : 0);
    if (r && strlen(r) < n) strcpy(buf, r);
    free(r);
    return buf;
}

/* Win32 path normalisation (RtlGetFullPathName_U), in place on a '/'-separated path: "." and ".."
 * elements go lexically (".." never above the root of a rooted path; "C:\no\..\x" is "C:\x" even
 * when "no" does not exist), the last element loses its trailing dots and spaces ("file." is
 * "file"), and an inner element ending in a dot loses that one dot ("dir.\x" is "dir\x", "dir..\x"
 * is "dir.\x"). \\?\ paths are taken as they are. */
static void normalize_win_path(char *p, bool rooted)
{
    if (!*p) { p[0] = rooted ? '/' : '.'; p[1] = 0; return; }
    bool fast = (!rooted || p[0] == '/') && p[0] != '.';
    if (fast) {
        char prev = 0;
        for (const char *q = p; *q; q++) {
            char ch = *q;
            if ((ch == '/' && (prev == '/' || prev == '.')) || (ch == '.' && prev == '/')) { fast = false; break; }
            prev = ch;
        }
        if (fast && prev != '.' && prev != ' ') return;
    }
    uint16_t stack_off[128];
    std::vector<size_t> heap_off;
    size_t ncomp = 0, lead = 0;   /* leading ".." of a relative path stay */
    bool has_root = rooted || p[0] == '/';
    bool trailing_sep = false;
    char *w = p, *c = p;
    if (has_root) { while (*c == '/') c++; *w++ = '/'; }   /* callers with rooted=true always pass p[0] == '/' */
    auto push_off = [&](size_t off) {
        if (!heap_off.empty()) {
            heap_off.push_back(off);
        } else if (ncomp < 128 && off <= 0xFFFFu) {
            stack_off[ncomp] = (uint16_t)off;
        } else {
            heap_off.reserve(ncomp + 16);
            for (size_t i = 0; i < ncomp; i++) heap_off.push_back(stack_off[i]);
            heap_off.push_back(off);
        }
        ncomp++;
    };
    auto pop_off = [&]() -> size_t {
        ncomp--;
        if (!heap_off.empty()) {
            size_t off = heap_off.back();
            heap_off.pop_back();
            return off;
        }
        return stack_off[ncomp];
    };
    while (*c) {
        while (*c == '/') c++;
        if (!*c) break;
        char *e = strchr(c, '/');
        size_t len = e ? (size_t)(e - c) : strlen(c);
        bool last = !e;
        char *next = e ? e : c + len;
        if (e) {
            char *n = e;
            while (*n == '/') n++;
            if (!*n) { last = true; trailing_sep = true; }
            next = n;
        }
        if (len == 1 && c[0] == '.') { c = next; continue; }
        if (len == 2 && c[0] == '.' && c[1] == '.') {
            if (ncomp > lead) {
                w = p + pop_off();
            } else if (!rooted) {
                push_off((size_t)(w - p));
                if (ncomp > 1) *w++ = '/';
                *w++ = '.'; *w++ = '.';
                lead++;
            }
            c = next;
            continue;
        }
        if (last && !trailing_sep) {
            while (len && (c[len - 1] == '.' || c[len - 1] == ' ')) len--;
        } else if (len && c[len - 1] == '.') {
            bool dots = true;
            for (size_t i = 0; i < len; i++) if (c[i] != '.') { dots = false; break; }
            if (!dots) len--;
        }
        if (len) {
            push_off((size_t)(w - p));
            if (ncomp > 1) *w++ = '/';
            if (w != c) memmove(w, c, len);
            w += len;
        }
        c = next;
    }
    if (w == p) *w++ = '.';
    if (trailing_sep && ncomp > 0) *w++ = '/';
    *w = '\0';   /* never longer than the input */
}
/* WOW64 file-system redirection: in a 32-bit process, C:\windows\system32 is SysWOW64 (except the
 * directories Windows exempts: catroot, catroot2, driverstore, drivers\etc, logfiles, spool) and
 * C:\windows\Sysnative is the real system32; Wow64DisableWow64FsRedirection turns it off per thread,
 * but not Sysnative (Wine's ntdll directory test: the same file with redirection on and off).
 * It applies to every form that names C:\windows\system32: drive-absolute, \\?\ and \\.\ (and NT
 * \??\ paths, which arrive here as drive paths), root-relative (\windows\system32 on drive C:) and
 * relative paths that the current directory completes into it. As on Windows, another route to the
 * same directory (Z:\<prefix>\drive_c\...) is not redirected.
 * rest: the path after "C:\", normalised, '/'-separated, in a writable buffer: rewritten in place (never longer, so
 * no allocation that could fail). */
__thread DWORD tt_wow64_fsredir_off;   /* the value itself is kept: RtlWow64EnableFsRedirectionEx returns it */
static bool wow64_redirect(char *rest)
{
    if (TT_64 || strncasecmp(rest, "windows/", 8)) return false;
    char *r = rest + 8;
    if (!strncasecmp(r, "sysnative", 9) && (!r[9] || r[9] == '/')) {
        memcpy(r, "system32", 8);
        memmove(r + 8, r + 9, strlen(r + 9) + 1);
        return false;
    }
    if (tt_wow64_fsredir_off) return false;
    /* W32-1 (Win11 26100 RUN21 EG 1): 32-bit C:\windows\regedit.exe redirects to SysWOW64\regedit.exe (+9 chars). */
    if (!strncasecmp(r, "regedit.exe", 11) && (!r[11] || r[11] == ':')) return true;
    if (strncasecmp(r, "system32", 8) || (r[8] && r[8] != '/')) return false;
    const char *sub = r[8] ? r + 9 : "";
    static const char *const exempt[] = { "catroot", "catroot2", "driverstore", "drivers/etc", "logfiles", "spool", "tasks" };
    for (const char *e : exempt) {
        size_t l = strlen(e);
        if (!strncasecmp(sub, e, l) && (!sub[l] || sub[l] == '/')) return false;
    }
    memcpy(r, "SysWOW64", 8);
    return false;
}

/* The current directory of a 32-bit process as SetCurrentDirectory set it (Windows keeps the string:
 * C:\windows\system32 stays that, while the host directory is SysWOW64 under redirection) and the
 * host directory it led to. Valid while the host cwd is still that directory (a plain chdir() by
 * other code makes it stale: the host cwd converted is used then). */
static tt::FastRwLock cwd_lock;
static char *cwd_win, *cwd_host;
static std::u16string cwd_published_w;   /* last CurrentDirectory.DosPath published by cwd_publish_impl (under cwd_lock) */
static constexpr size_t CWD_PUB_FAST_CAP = 260;
static size_t cwd_pub_fast_len;          /* mirrors cwd_published_w.size(); fenced by cwd_peb_seq */
static WCHAR cwd_pub_fast_buf[CWD_PUB_FAST_CAP];
void tt_cwd_set(const char *win, const char *host)
{
    char *w = strdup(win), *h = strdup(host);
    if (!w || !h) { free(w); free(h); w = h = NULL; }   /* out of memory: tt_cwd_get converts the host cwd */
    char *ow, *oh;
    {
        tt::ScopedFastWrLock l(cwd_lock);
        ow = cwd_win; oh = cwd_host;
        cwd_win = w; cwd_host = h;
    }
    free(ow); free(oh);
}
/* Folders whose name ends in a dot or a space by their short name: every path built from "Z:\\R.E.M." names "Z:\\R.E.M" (bug: a
 * program started in such a folder read and wrote there, or got error 3). win: malloc'd, what host is to Windows.
 * shortcut: a parent folder that may not be listed has no short names, there the name stays as it is. */
static char *cwd_short_parts(char *win, const char *host)
{
    size_t wl = win ? strlen(win) : 0, hl = strlen(host);
    std::string out;
    for (size_t s = 3, e; s < wl; s = e + 1) {
        const char *n = strchr(win + s, '\\');
        e = n ? (size_t)(n - win) : wl;
        if (e == s || (win[e - 1] != '.' && win[e - 1] != ' ')) continue;
        const size_t back = wl - s, cl = e - s;   /* the end of both paths is the same */
        char sh[16], found[NAME_MAX + 1];
        if (back >= hl || host[hl - back - 1] != '/' || memcmp(host + hl - back, win + s, cl)) continue;
        const std::string dir(host, hl - back), name(win + s, cl);
        if (!tt_dir_short_name(dir.c_str(), name.c_str(), sh) || !tt_resolve_comp_in_dir(dir.c_str(), sh, strlen(sh), found) || name != found) continue;
        if (out.empty()) out = win;
        out.replace(out.size() - back, cl, sh);
    }
    if (out.empty()) return win;
    free(win);
    return strdup(out.c_str());
}
static char *cwd_get_host(void)
{
    char *cwd = getcwd(nullptr, 0);
    if (!cwd) return NULL;
    char *r = NULL;
    {
        tt::ScopedFastRdLock l(cwd_lock);
        if (cwd_host && !strcmp(cwd, cwd_host)) r = strdup(cwd_win);
    }
    char *w = cwd_short_parts(r ? r : tt_unix_to_win(cwd), cwd);
    free(cwd);
    if (w && tt_no_z_drive() && (w[0] == 'Z' || w[0] == 'z') && w[1] == ':') {
        free(w);
        return strdup("C:\\");
    }
    return w;
}
static bool peb_cwd_read(WCHAR *sbuf, size_t scap, WCHAR **out_buf, size_t *out_len)
{
    void *peb_p = tt_peb;
    if (tt_thread_has_teb()) {
        void *tp = NULL;
        if (tt_peek_ptr(tt_teb() + TEB_Peb, &tp) && tp) peb_p = tp;
    }
    void *pp_p = NULL;
    if (!peb_p || !tt_peek_ptr((uint8_t *)peb_p + PEB_ProcessParameters, &pp_p) || !pp_p) return false;
    auto *pp = (RTL_USER_PROCESS_PARAMETERS *)pp_p;
    void *p_raw = NULL;
    uint16_t bytes = 0;
    if (!tt_peek_ptr(&pp->CurrentDirectoryPath.Buffer, &p_raw) || !p_raw) return false;
    if (!tt_peek_u16(&pp->CurrentDirectoryPath.Length, &bytes)) return false;
    size_t len = bytes / sizeof(WCHAR);
    if (!len) return false;
    WCHAR *buf = len <= scap ? sbuf : (WCHAR *)malloc(len * sizeof(WCHAR));
    if (!buf) return false;
    const WCHAR *src = (const WCHAR *)p_raw;
    if (!tt_peek_copy(buf, src, len * sizeof(WCHAR))) {
        if (buf != sbuf) free(buf);
        return false;
    }
    *out_buf = buf;
    *out_len = len;
    return true;
}
/* the current directory in the PEB, whole (bug: half of the old and half of the new name while another thread set it):
 * without the lock when nobody wrote meanwhile */
static uint32_t cwd_peb_seq;   /* odd while cwd_publish_impl writes the PEB, under cwd_lock */
bool tt_peb_cwd_snapshot(WCHAR *sbuf, size_t scap, WCHAR **out_buf, size_t *out_len)
{
    uint32_t s = __atomic_load_n(&cwd_peb_seq, __ATOMIC_ACQUIRE);
    if (!(s & 1)) {
        bool ok = peb_cwd_read(sbuf, scap, out_buf, out_len);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__builtin_expect(__atomic_load_n(&cwd_peb_seq, __ATOMIC_RELAXED) == s, 1)) return ok;
        if (ok && *out_buf != sbuf) free(*out_buf);
    }
    tt::ScopedFastRdLock l(cwd_lock);
    return peb_cwd_read(sbuf, scap, out_buf, out_len);
}
static char *cwd_snap_to_utf8(WCHAR *buf, size_t len)
{
    while (len && buf[len - 1] == 0) len--;
    if (len > 3 && buf[len - 1] == '\\') len--;
    return len ? tt_w2u(buf, (int)len) : NULL;
}
/* Live PEB->ProcessParameters->CurrentDirectory.DosPath is the single source of truth once PEB is initialized,
 * so direct guest edits to CurrentDirectory.DosPath are observed by relative path resolution and CRT getcwd. */
char *tt_cwd_get(void)
{
    WCHAR sbuf[512], *buf = NULL;
    size_t len = 0;
    if (tt_peb_cwd_snapshot(sbuf, 512, &buf, &len)) {
        char *u = cwd_snap_to_utf8(buf, len);
        if (buf != sbuf) free(buf);
        if (u) return u;
    }
    return cwd_get_host();
}

/* PEB->ProcessParameters->CurrentDirectory: DosPath is the Win32 current directory with its trailing backslash in a
 * fixed MAX_PATH buffer, Handle an open handle of it (native code opens names relative to it). Runtimes that read
 * the PEB instead of calling GetCurrentDirectory find it there (bug: the string was empty with a NULL Buffer).
 * Called after each change of the current directory. The buffer is a process-heap block of MAX_PATH characters
 * whose address stays the same, as on Windows; it is program-visible memory, not the host binary's .bss. A longer
 * current directory (long paths) gets a larger block; the smaller one stays allocated, a reader may still hold it
 * (at most seven doublings up to 32768 characters). */
static pthread_mutex_t cwd_publish_lock = PTHREAD_MUTEX_INITIALIZER;   /* the whole publish: concurrent changes publish the state of the last one (tt_cwd_get takes cwd_lock itself) */
static WCHAR *cwd_peb_buf;
static size_t cwd_peb_chars;
static tt_object *cwd_peb_obj;   /* guards stale CurrentDirectoryHandle against handle-slot ABA */
/* whether the parameters name the directory w (n characters, `slash`: plus a backslash) in our buffer; false when unreadable */
static bool cwd_peb_names(RTL_USER_PROCESS_PARAMETERS *pp, const WCHAR *buf, const WCHAR *w, size_t n, bool slash)
{
    void *b = NULL; uint16_t len = 0, c = 0;
    if (!tt_peek_ptr(&pp->CurrentDirectoryPath.Buffer, &b) || b != buf || !tt_peek_u16(&pp->CurrentDirectoryPath.Length, &len) ||
        len != (n + slash) * sizeof(WCHAR)) return false;
    for (size_t i = 0; i < n; i++) if (!tt_peek_u16(buf + i, &c) || c != w[i]) return false;
    return true;
}
static void cwd_publish_impl(bool force_reopen)
{
    RTL_USER_PROCESS_PARAMETERS *pp = tt_peb ? *(RTL_USER_PROCESS_PARAMETERS **)(tt_peb + PEB_ProcessParameters) : NULL;
    if (!pp) return;
    HANDLE stale = NULL;
    tt_object *stale_obj = NULL;
    WCHAR *w = NULL;
    for (int tries = 0; tries < 8; tries++) {
        pthread_mutex_lock(&cwd_publish_lock);
        char *cur = cwd_get_host();
        free(w);
        w = cur ? tt_u2w(cur, -1) : NULL;
        free(cur);
        size_t n = w ? tt_wcslen(w) : 0;
        bool slash = n && w[n - 1] != '\\';
        if (n + slash >= cwd_peb_chars && n + slash < 32767) {
            size_t chars = cwd_peb_chars ? cwd_peb_chars : 260;
            while (n + slash >= chars) chars *= 2;
            pthread_mutex_unlock(&cwd_publish_lock);
            WCHAR *b = (WCHAR *)tt_heap_alloc(chars * sizeof(WCHAR), true);
            if (b) {
                WCHAR *drop = NULL;
                pthread_mutex_lock(&cwd_publish_lock);
                if (chars > cwd_peb_chars) { cwd_peb_buf = b; cwd_peb_chars = chars; }
                else drop = b;
                pthread_mutex_unlock(&cwd_publish_lock);
                if (drop) tt_heap_free(drop);
                continue;
            }
            pthread_mutex_lock(&cwd_publish_lock);
        }
        WCHAR *buf = cwd_peb_buf;
        if (!w || !buf) {}
        else if (n + slash >= cwd_peb_chars)   /* no memory for it: the PEB keeps naming the previous directory */
            TT_TRACE("current directory of %zu characters: no PEB buffer for it\n", n);
        else if (force_reopen || !cwd_peb_names(pp, buf, w, n, slash)) {
            typedef WINAPI HANDLE (*create_fn)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
            create_fn create = (create_fn)TT_BUILTIN_CACHED("kernel32", "CreateFileW");
            DWORD keep = tt_get_last_error();
            /* FILE_TRAVERSE | SYNCHRONIZE, shared for reading and writing but not for deletion, as Windows holds it */
            HANDLE h = create ? create(w, 0x00100020, 3, NULL, 3 /* OPEN_EXISTING */, 0x02000000 /* FILE_FLAG_BACKUP_SEMANTICS */, NULL) : NULL;
            tt_set_last_error(keep);
            if (h == (HANDLE)(LONG_PTR)-1) h = NULL;
            tt::Ref hobj = h ? tt::handle(h, TT_OBJ_FILE) : tt::Ref();
            if (h) tt_handle_set_access(h, 0x00100020u | 0x00800000u /* TT_ACCESS_TRACKED */);
            std::u16string name;
            if (!tt::try_str_reserve(name, n + (slash ? 1u : 0u))) {
                stale = h;
                stale_obj = hobj.release();
            } else {
                name.assign((const char16_t *)w, n);
                if (slash) name += u'\\';
                size_t max = std::min<size_t>(cwd_peb_chars * sizeof(WCHAR), 0xFFFE);
                void *old = NULL;
                /* The parameters and the buffer are the program's: a write they refuse leaves the PEB as it is, no fault under
                 * the lock (bug: that ended the process). The handle written back tells first whether they can be written (bug: the
                 * new text with the old length). Buffer before the lengths (one store), for the program's own readers. */
                tt::ScopedFastWrLock wl(cwd_lock);
                __atomic_add_fetch(&cwd_peb_seq, 1, __ATOMIC_SEQ_CST);
                if (tt_peek_ptr(&pp->CurrentDirectoryHandle, &old) && tt_poke(&pp->CurrentDirectoryHandle, (HANDLE)old) &&
                    tt_poke_copy(buf, name.c_str(), (name.size() + 1) * sizeof(WCHAR)) && tt_poke(&pp->CurrentDirectoryPath.Buffer, buf) &&
                    tt_poke((uint32_t *)&pp->CurrentDirectoryPath.Length, (uint32_t)(max << 16 | name.size() * sizeof(WCHAR))) &&
                    tt_poke(&pp->CurrentDirectoryHandle, h)) {
                    stale = old;
                    stale_obj = cwd_peb_obj;
                    cwd_peb_obj = hobj ? hobj.get() : NULL;
                    if (cwd_peb_obj) __atomic_add_fetch(&cwd_peb_obj->refs, 1, __ATOMIC_ACQ_REL);
                    cwd_published_w = std::move(name);
                    size_t pub_n = cwd_published_w.size();
                    if (pub_n <= CWD_PUB_FAST_CAP) {
                        for (size_t i = 0; i < pub_n; i++)
                            __atomic_store_n(&cwd_pub_fast_buf[i], (WCHAR)cwd_published_w[i], __ATOMIC_RELAXED);
                    }
                    __atomic_store_n(&cwd_pub_fast_len, pub_n, __ATOMIC_RELAXED);
                } else {
                    stale = h;   /* nobody took it */
                    stale_obj = hobj.release();
                }
                __atomic_add_fetch(&cwd_peb_seq, 1, __ATOMIC_SEQ_CST);
                wl.unlock();
#if !TT_64
                tt_process::peb64_params_sync_cwd();
#endif
            }
        }
        pthread_mutex_unlock(&cwd_publish_lock);
        break;
    }
    if (stale && stale_obj) tt_handle_close_if(stale, stale_obj);
    if (stale_obj) tt_object_release(stale_obj);
    free(w);
}
void tt_cwd_publish(void) { cwd_publish_impl(false); }
void tt_cwd_publish_reopen(void) { cwd_publish_impl(true); }

extern "C" bool tt_dos_device_lookup_drive(char drive_lower, char *out, size_t cap);
static __thread char *dos_tls_cached = nullptr;
static pthread_key_t dos_tls_key;
static pthread_once_t dos_tls_once = PTHREAD_ONCE_INIT;
static bool dos_tls_key_ok = false;
static void dos_tls_dtor(void *p) { dos_tls_cached = nullptr; free(p); }
static void dos_tls_init(void) { dos_tls_key_ok = (pthread_key_create(&dos_tls_key, dos_tls_dtor) == 0); }
static char *dos_tls_scratch(void)
{
    if (__builtin_expect(dos_tls_cached != nullptr, 1)) return dos_tls_cached;
    pthread_once(&dos_tls_once, dos_tls_init);
    if (!dos_tls_key_ok) return nullptr;
    char *p = (char *)malloc(PATH_MAX);
    if (!p) return nullptr;
    if (pthread_setspecific(dos_tls_key, p) != 0) { free(p); return nullptr; }
    dos_tls_cached = p;
    return p;
}
char *tt_win_to_unix_ex(const char *win, char *sbo_buf, size_t sbo_cap, struct stat *out_st, int *out_state)
{
    if (out_state) *out_state = 0;
    if (!win || !*win) return NULL;
    size_t wlen = strlen(win);
    bool all_space = true;
    for (size_t i = 0; i < wlen; i++) if (win[i] != ' ') { all_space = false; break; }
    if (all_space) return NULL;
    /* Detect verbatim prefix and raw backslash root BEFORE converting '\\' -> '/'. */
    bool verbatim = (!strncmp(win, "\\\\?\\", 4) || !strncmp(win, "\\??\\", 4));
    bool raw_backslash_root = (win[0] == '\\' && win[1] != '\\' && !verbatim);
    char tmp_stack[512];
    char *tmp = wlen < sizeof tmp_stack ? tmp_stack : (char *)malloc(wlen + 1);
    if (!tmp) return NULL;
    auto free_tmp = [&]() { if (tmp != tmp_stack) free(tmp); };
    /* Verbatim \\?\ / \??\ paths (other than Wine's \??\unix) never treat '/' as a separator. */
    bool is_unix_verbatim = verbatim && !strncasecmp(win + 4, "unix", 4) &&
                            (win[8] == '\0' || win[8] == '\\' || win[8] == '/');
    if (verbatim && !is_unix_verbatim && strchr(win + 4, '/')) { free_tmp(); return NULL; }
    for (size_t i = 0; i <= wlen; i++) tmp[i] = win[i] == '\\' ? '/' : win[i];
    char *s = tmp;
    if (!strncmp(s, "//?/", 4) || !strncmp(s, "//./", 4) || !strncmp(s, "/?\?/", 4)) s += 4;
    bool in_dos_ns = (s != tmp);
    /* "\\?\GLOBALROOT\..." / "\??\GLOBALROOT\..." (NT object namespace root): strip GLOBALROOT and
     * optional "\??\" / "\GLOBAL??\" / "\DosDevices\" prefix so drive letters, Volume{G}, SystemRoot, and Device\HarddiskVolumeN resolve */
    for (int depth = 0; depth < 32 && s != tmp && !strncasecmp(s, "GLOBALROOT/", 11); depth++) {
        s += 11;
        if (!strncasecmp(s, "?\?/", 3)) s += 3;
        else if (!strncasecmp(s, "GLOBAL?\?/", 9)) s += 9;
        else if (!strncasecmp(s, "DosDevices/", 11)) s += 11;
        else { in_dos_ns = false; break; }
    }
    /* "\SystemRoot" / "\SystemRoot\..." (bare or under \\?\GLOBALROOT\): C:\windows\... */
    if ((s != tmp && !strncasecmp(s, "SystemRoot", 10) && (s[10] == '/' || s[10] == '\0')) ||
        (!strncasecmp(s, "/SystemRoot", 11) && (s[11] == '/' || s[11] == '\0'))) {
        const char *rest = (*s == '/') ? s + 11 : s + 10;
        const char *pfx = verbatim ? "\\\\?\\C:\\windows" : "C:\\windows";
        size_t plen = strlen(pfx), rlen = strlen(rest), need = 0;
        std::string d;
        if (!tt::checked_add(plen, rlen, &need) || !tt::try_str_reserve(d, need)) { free_tmp(); return NULL; }
        d.assign(pfx, plen);
        if (rlen) d.append(rest, rlen);
        if (verbatim) for (char &ch : d) if (ch == '/') ch = '\\';
        free_tmp();
        return tt_win_to_unix_ex(d.c_str(), sbo_buf, sbo_cap, out_st, out_state);
    }
    /* "\Device\HarddiskVolumeN\..." (bare or under \\?\GLOBALROOT\): reverse-map via tt_fp::nt_volume() */
    {
        const char *dev = nullptr;
        if (s != tmp && !strncasecmp(s, "Device/HarddiskVolume", 21)) dev = s + 21;
        else if (!strncasecmp(s, "/Device/HarddiskVolume", 22)) dev = s + 22;
        if (dev && dev[0] >= '1' && dev[0] <= '9') {
            char *end = nullptr;
            unsigned long vol = strtoul(dev, &end, 10);
            if (end && (*end == '/' || *end == '\0')) {
                char want_buf[64];
                snprintf(want_buf, sizeof want_buf, "\\Device\\HarddiskVolume%lu", vol);
                char letter = 0;
                for (char l = 'A'; l <= 'Z'; l++) {
                    if (tt_fp::nt_volume(l) == want_buf) { letter = l; break; }
                }
                if (letter) {
                    size_t plen = verbatim ? 4u : 0u;
                    const char *tail = *end ? end : "/";
                    size_t tlen = strlen(tail), need = 0;
                    std::string d;
                    if (!tt::checked_add(plen + 2u, tlen, &need) || !tt::try_str_reserve(d, need)) { free_tmp(); return NULL; }
                    if (plen) d.append("\\\\?\\", 4u);
                    d.push_back(letter);
                    d.push_back(':');
                    d.append(tail, tlen);
                    if (verbatim) for (char &ch : d) if (ch == '/') ch = '\\';
                    free_tmp();
                    return tt_win_to_unix_ex(d.c_str(), sbo_buf, sbo_cap, out_st, out_state);
                }
            }
        }
    }
    /* "\\?\Volume{G}\path" (GetVolumeNameForVolumeMountPoint's names): the drive with that GUID (src/fingerprint.cpp) */
    if (s != tmp && !strncasecmp(s, "Volume{", 7) && strlen(s) >= 45 && s[43] == '}' && s[44] == '/') {
        std::string vol_id;
        if (!tt::try_str_reserve(vol_id, 38u)) { free_tmp(); return NULL; }
        vol_id.assign(s + 6, 38u);
        if (char l = tt_fp::volume_letter(vol_id)) {
            size_t plen = verbatim ? 4u : 0u;
            const char *tail = s + 44;
            size_t tlen = strlen(tail), need = 0;
            std::string d;
            if (!tt::checked_add(plen + 2u, tlen, &need) || !tt::try_str_reserve(d, need)) { free_tmp(); return NULL; }
            if (plen) d.append("\\\\?\\", 4u);
            d.push_back(l);
            d.push_back(':');
            d.append(tail, tlen);
            if (verbatim) for (char &ch : d) if (ch == '/') ch = '\\';
            free_tmp();
            return tt_win_to_unix_ex(d.c_str(), sbo_buf, sbo_cap, out_st, out_state);
        }
    }
    /* Wine's "\??\unix\..." / "\\?\unix\..." NT symlink -> direct Linux root path (case-preserving). */
    if (in_dos_ns && !strncasecmp(s, "unix", 4) && (s[4] == '/' || s[4] == '\0')) {
        if (tt_no_z_drive()) { free_tmp(); return NULL; }
        char *rest = s + 4;
        while (rest[0] == '/' && rest[1] == '/') rest++;
        size_t rlen = strlen(rest);
        while (rlen > 1 && rest[rlen - 1] == '/') rest[--rlen] = '\0';
        char *out = copy_path_sbo(rlen ? rest : "/", rlen ? rlen : 1, sbo_buf, sbo_cap);
        free_tmp();
        return out;
    }
    /* UNC paths ("\\server\share\...", "\\?\UNC\server\share\...", "//server/share/..."): unreachable network paths,
     * never mapped into drive_c//server/share or ./UNC/server/share. */
    if ((in_dos_ns && !strncasecmp(s, "UNC/", 4)) || (s == tmp && s[0] == '/' && s[1] == '/')) {
        free_tmp();
        return NULL;
    }
    /* "C:foo" and "C:": relative to drive C:'s current directory (the process's, or the "=C:" variable's, else the
       root), as RtlGetFullPathName_U resolves it (bug: taken as "C:\foo"; "C:" as the root, Go's os.Open of a
       volume name listed C:\ instead of the current directory) */
    if (s == tmp && isalpha((unsigned char)s[0]) && s[1] == ':' && s[2] != '/') {
        extern WCHAR *tt_rtl_full_alloc(const WCHAR *name, size_t *file_off, size_t *raw);   /* rtl_path.cpp */
        WCHAR *w = tt_u2w(win, -1);
        size_t fo;
        WCHAR *f = w ? tt_rtl_full_alloc(w, &fo, nullptr) : nullptr;
        free(w);
        char *full = f && f[0] && f[1] == ':' && f[2] == '\\' ? tt_w2u(f, -1) : nullptr;
        free(f);
        if (full) { free_tmp(); char *r = tt_win_to_unix_ex(full, sbo_buf, sbo_cap, out_st, out_state); free(full); return r; }
    }
    char res_stack[512];
    char *res = res_stack;
    auto alloc_res = [&](size_t need) -> char * { return need <= sizeof res_stack ? res_stack : (char *)malloc(need); };
    size_t l = 0, keep = 0;
    auto map_drive = [&](char drive, char *rest, bool allow_redir = true) -> bool {
        if (!verbatim && *rest) { rest--; *rest = '/'; normalize_win_path(rest, true); rest++; }
        std::string reg_redir;
        if (drive == 'c' && allow_redir && wow64_redirect(rest)) {
            size_t rlen0 = strlen(rest), need = 0;
            if (!tt::checked_add(rlen0, (size_t)9u, &need) || !tt::try_str_reserve(reg_redir, need))
                return false;
            reg_redir.append(rest, 8);
            reg_redir.append("SysWOW64/", 9);
            reg_redir.append(rest + 8, rlen0 - 8);
            rest = reg_redir.data();
        }
        size_t rlen = strlen(rest);
        if (drive == 'z') {
            if (tt_no_z_drive()) return false;
            res = alloc_res(rlen + 2);
            if (!res) return false;
            res[0] = '/'; memcpy(res + 1, rest, rlen + 1);
            l = rlen + 1;
            return true;
        }
        if (const char *vroot = tt_no_z_exe_drive_root(drive)) {
            size_t vlen = strlen(vroot);
            res = alloc_res(vlen + 1 + rlen + 1);
            if (!res) return false;
            memcpy(res, vroot, vlen);
            res[vlen] = '/';
            memcpy(res + vlen + 1, rest, rlen + 1);
            l = vlen + 1 + rlen;
            keep = vlen;
            return true;
        }
        if (!tt_prefix || !*tt_prefix) return false;
        size_t plen = strlen(tt_prefix);
        if (drive == 'c') {
            res = alloc_res(plen + 9 + rlen + 1);
            if (!res) return false;
            memcpy(res, tt_prefix, plen);
            memcpy(res + plen, "/drive_c/", 9);
            memcpy(res + plen + 9, rest, rlen + 1);
            l = plen + 9 + rlen;
        } else {
            res = alloc_res(plen + 15 + rlen + 1);
            if (!res) return false;
            memcpy(res, tt_prefix, plen);
            memcpy(res + plen, "/dosdevices/", 12);
            res[plen + 12] = drive; res[plen + 13] = ':'; res[plen + 14] = '/';
            memcpy(res + plen + 15, rest, rlen + 1);
            l = plen + 15 + rlen;
        }
        keep = plen;
        while (keep > 1 && tt_prefix[keep - 1] == '/') keep--;
        return true;
    };
    bool win_rooted = raw_backslash_root || (s[0] == '/' && tt_no_z_drive()) ||
        (s[0] == '/' && tt_prefix && *tt_prefix && strncmp(s, tt_prefix, strlen(tt_prefix)) && access(s, F_OK) != 0 &&
         s[1] != 0 && strncmp(s, "/tmp", 4) && strncmp(s, "/home", 5) && strncmp(s, "/usr", 4));
    if (s[0] && s[1] == ':') {
        char drive = (char)tolower((unsigned char)s[0]);
        bool double_root_slash = verbatim && s[2] == '/' && s[3] == '/';
        char *rest = s + 2;
        while (*rest == '/') rest++;
        static __thread int dosdev_depth = 0;
        if (dosdev_depth < 32) {
            char *dos_tgt = dos_tls_scratch();
            if (dos_tgt && tt_dos_device_lookup_drive(drive, dos_tgt, PATH_MAX)) {
                size_t dlen = strlen(dos_tgt), rlen = strlen(rest), need = 0;
                bool sep = dlen && dos_tgt[dlen - 1] != '\\' && dos_tgt[dlen - 1] != '/' && *rest;
                std::string mapped;
                if (!tt::checked_add(dlen, (size_t)(sep ? 1u : 0u), &need) ||
                    !tt::checked_add(need, rlen, &need) ||
                    !tt::try_str_reserve(mapped, need)) { free_tmp(); return NULL; }
                mapped.assign(dos_tgt, dlen);
                if (sep) mapped.push_back('\\');
                for (size_t i = 0; i < rlen; i++) mapped.push_back(rest[i] == '/' ? '\\' : rest[i]);
                free_tmp();
                dosdev_depth++;
                char *r = tt_win_to_unix_ex(mapped.c_str(), sbo_buf, sbo_cap, out_st, out_state);
                dosdev_depth--;
                return r;
            }
        }
        if (!map_drive(drive, rest, !double_root_slash)) { free_tmp(); return NULL; }
    } else if (win_rooted) {
        /* "\foo" / "\": root of the current drive from tt_cwd_get() (never hardcoded drive_c or host Linux /) */
        char drive = 'c';
        if (char *cw = tt_cwd_get()) {
            if (isalpha((unsigned char)cw[0]) && cw[1] == ':') drive = (char)tolower((unsigned char)cw[0]);
            free(cw);
        }
        char *rest = s + 1;
        while (*rest == '/') rest++;
        if (!map_drive(drive, rest)) { free_tmp(); return NULL; }
    } else {
        /* Unmapped \\?\, \\.\, \??\, or GLOBALROOT\ device paths must never fall through to CWD. */
        if (s != tmp) { free_tmp(); return NULL; }
        /* If guest directly edited PEB->ProcessParameters->CurrentDirectory.DosPath away from what we
         * published, resolve relative paths against that single fault-safe snapshot instead of Linux's host cwd. */
        static __thread int peb_rel_depth = 0;
        WCHAR peb_sbuf[128], *peb_buf = NULL;
        size_t peb_nch = 0;
        bool have_peb_cwd = false;
        auto free_peb_cwd = [&]() { if (peb_buf && peb_buf != peb_sbuf) free(peb_buf); peb_buf = NULL; };
        if (!verbatim && s[0] != '/' && *s && peb_rel_depth == 0) {
            have_peb_cwd = tt_peb_cwd_snapshot(peb_sbuf, 128, &peb_buf, &peb_nch);
            if (have_peb_cwd) {
                bool diverged = false, checked = false;
                uint32_t seq1 = __atomic_load_n(&cwd_peb_seq, __ATOMIC_ACQUIRE);
                if (__builtin_expect(!(seq1 & 1u), 1)) {
                    size_t plen = __atomic_load_n(&cwd_pub_fast_len, __ATOMIC_RELAXED);
                    if (plen == 0) {
                        __atomic_thread_fence(__ATOMIC_ACQUIRE);
                        if (__builtin_expect(__atomic_load_n(&cwd_peb_seq, __ATOMIC_RELAXED) == seq1, 1))
                            checked = true;
                    } else if (plen == peb_nch && plen <= CWD_PUB_FAST_CAP) {
                        bool eq = true;
                        for (size_t i = 0; i < plen; i++) {
                            if (peb_buf[i] != __atomic_load_n(&cwd_pub_fast_buf[i], __ATOMIC_RELAXED)) { eq = false; break; }
                        }
                        __atomic_thread_fence(__ATOMIC_ACQUIRE);
                        if (__builtin_expect(__atomic_load_n(&cwd_peb_seq, __ATOMIC_RELAXED) == seq1 && eq, 1))
                            checked = true;
                    }
                }
                if (__builtin_expect(!checked, 0)) {
                    tt::ScopedFastRdLock rl(cwd_lock);
                    if (!cwd_published_w.empty() &&
                        (peb_nch != cwd_published_w.size() || memcmp(peb_buf, cwd_published_w.data(), peb_nch * sizeof(WCHAR)) != 0))
                        diverged = true;
                }
                if (__builtin_expect(diverged, 0)) {
                    char *cw = cwd_snap_to_utf8(peb_buf, peb_nch);
                    if (cw) {
                        if (isalpha((unsigned char)cw[0]) && cw[1] == ':') {
                            size_t cwlen = strlen(cw), slen = strlen(s), need = 0;
                            bool sep = cwlen && cw[cwlen - 1] != '\\';
                            std::string full;
                            if (!tt::checked_add(cwlen, (size_t)(sep ? 1u : 0u), &need) ||
                                !tt::checked_add(need, slen, &need) ||
                                !tt::try_str_reserve(full, need)) { free(cw); free_peb_cwd(); free_tmp(); return NULL; }
                            full.assign(cw, cwlen);
                            if (sep) full.push_back('\\');
                            full.append(s, slen);
                            for (char &c : full) if (c == '/') c = '\\';
                            free(cw); free_peb_cwd(); free_tmp();
                            peb_rel_depth++;
                            char *r = tt_win_to_unix_ex(full.c_str(), sbo_buf, sbo_cap, out_st, out_state);
                            peb_rel_depth--;
                            return r;
                        }
                        free(cw);
                    }
                }
            }
        }
        /* Under --no-z-drive, ALWAYS resolve relative paths against the Windows CWD so map_drive clamps '..'
         * at the Windows drive root and never falls through to an outside Linux host CWD. */
        if (tt_no_z_drive() && !verbatim && s[0] != '/' && *s && peb_rel_depth == 0) {
            char *cw = have_peb_cwd ? cwd_snap_to_utf8(peb_buf, peb_nch) : NULL;
            if (!cw) cw = tt_cwd_get();
            const char *base_cw = (cw && isalpha((unsigned char)cw[0]) && cw[1] == ':') ? cw : "C:\\";
            size_t blen = strlen(base_cw), slen = strlen(s), need = 0;
            bool sep = blen && base_cw[blen - 1] != '\\';
            std::string full;
            if (!tt::checked_add(blen, (size_t)(sep ? 1u : 0u), &need) ||
                !tt::checked_add(need, slen, &need) ||
                !tt::try_str_reserve(full, need)) { free(cw); free_peb_cwd(); free_tmp(); return NULL; }
            full.assign(base_cw, blen);
            free(cw); free_peb_cwd();
            if (sep) full.push_back('\\');
            full.append(s, slen);
            for (char &c : full) if (c == '/') c = '\\';
            free_tmp();
            peb_rel_depth++;
            char *r = tt_win_to_unix_ex(full.c_str(), sbo_buf, sbo_cap, out_st, out_state);
            peb_rel_depth--;
            return r;
        }
        /* relative to the current directory. A 32-bit process: one the current directory's Windows
         * string completes into C:\windows\... is resolved as that full path (redirection applies,
         * with the thread's state now, as on Windows) */
        if (!TT_64 && !verbatim && s[0] != '/' && *s) {
            bool maybe_win = false;
            if (have_peb_cwd) {
                size_t clen = peb_nch;
                while (clen && peb_buf[clen - 1] == 0) clen--;
                if (clen > 3 && peb_buf[clen - 1] == '\\') clen--;
                if (clen == 0) {
                    maybe_win = true;   /* all-NUL PEB DosPath: fall back to tt_cwd_get() -> cwd_get_host() */
                } else if (clen >= 3 && (peb_buf[0] == 'C' || peb_buf[0] == 'c') && peb_buf[1] == ':' && peb_buf[2] == '\\') {
                    if (clen == 3) {
                        maybe_win = !strncasecmp(s, "windows", 7) && (s[7] == '\\' || s[7] == '/' || !s[7]);
                    } else if (clen >= 10 && (clen == 10 || peb_buf[10] == '\\')) {
                        static const char kWin[7] = { 'w', 'i', 'n', 'd', 'o', 'w', 's' };
                        maybe_win = true;
                        for (int i = 0; i < 7; i++) {
                            WCHAR c = peb_buf[3 + i];
                            if (c >= 'A' && c <= 'Z') c += 32;
                            if (c != (WCHAR)(unsigned char)kWin[i]) { maybe_win = false; break; }
                        }
                    }
                }
            } else {
                maybe_win = true;
            }
            if (__builtin_expect(maybe_win, 0)) {
                char *cw = have_peb_cwd ? cwd_snap_to_utf8(peb_buf, peb_nch) : NULL;
                if (!cw) cw = tt_cwd_get();
                if (cw && (cw[0] == 'C' || cw[0] == 'c') && cw[1] == ':' && cw[2] == '\\') {
                    size_t cwlen = strlen(cw), slen = strlen(s), need = 0;
                    bool sep = cwlen && cw[cwlen - 1] != '\\';
                    std::string full;
                    if (!tt::checked_add(cwlen, (size_t)(sep ? 1u : 0u), &need) ||
                        !tt::checked_add(need, slen, &need) ||
                        !tt::try_str_reserve(full, need)) {
                        free(cw); free_peb_cwd(); free_tmp();
                        return NULL;
                    }
                    full.assign(cw, cwlen);
                    if (sep) full.push_back('\\');
                    full.append(s, slen);
                    for (char &c : full) if (c == '/') c = '\\';
                    if (full.size() >= 10 && !strncasecmp(full.c_str() + 3, "windows", 7) && (full[10] == '\\' || !full[10])) {
                        free(cw); free_peb_cwd(); free_tmp();
                        return tt_win_to_unix_ex(full.c_str(), sbo_buf, sbo_cap, out_st, out_state);
                    }
                }
                free(cw);
            }
        }
        free_peb_cwd();
        if (!verbatim && s[0] != '/' && *s) normalize_win_path(s, false);   /* relative to the current directory */
        if (!verbatim && s[0] == '.' && s[1] == '\0') {
            /* Preserve symlink CWD (e.g. SetCurrentDirectoryW to a directory symlink): "." resolves through the
             * logical Windows CWD so lstat(".") sees the symlink rather than Linux's resolved chdir target. */
            char *cw = tt_cwd_get();
            if (cw && isalpha((unsigned char)cw[0]) && cw[1] == ':') {
                char *r = tt_win_to_unix_ex(cw, sbo_buf, sbo_cap, out_st, out_state);
                free(cw);
                if (r) { free_tmp(); return r; }
            } else free(cw);
        }
        l = strlen(s);
        res = alloc_res(l + 1);
        if (!res) { free_tmp(); return NULL; }
        memcpy(res, s, l + 1);
    }
    free_tmp();
    while (l > 1 && res[l - 1] == '/') res[--l] = 0;
    char *r = resolve_ci_ex(res, keep <= l ? keep : 0, sbo_buf, sbo_cap, out_st, out_state);
    if (res != res_stack) free(res);
    return r;
}

char *tt_win_to_unix(const char *win)
{
    return tt_win_to_unix_ex(win, nullptr, 0, nullptr, nullptr);
}

char *tt_unix_to_win(const char *up)
{
    if (!up) return NULL;
    std::string abs;
    if (up[0] != '/') {
        if (char *cwd = getcwd(nullptr, 0)) { abs = cwd; abs += '/'; free(cwd); }
        abs += up;
    } else {
        abs = up;
    }
    if (tt_prefix && *tt_prefix) {
        size_t plen = strlen(tt_prefix);
        if (abs.size() >= plen + 8 && !abs.compare(0, plen, tt_prefix) &&
            !abs.compare(plen, 8, "/drive_c") &&
            (abs.size() == plen + 8 || abs[plen + 8] == '/')) {
            std::string out = "C:" + (abs.size() > plen + 8 ? abs.substr(plen + 8) : std::string("/"));
            for (char &c : out) if (c == '/') c = '\\';
            return strdup(out.c_str());
        }
        /* Match dosdevices/<d>: (direct symlink path in O(1) + cached resolved targets refreshed when
         * <prefix>/dosdevices changes, avoiding 24 lstat+realpath syscalls per non-drive_c path). */
        char best_drv = 0;
        size_t best_len = 0;
        if (abs.size() >= plen + 14 && !abs.compare(0, plen, tt_prefix) &&
            !abs.compare(plen, 12, "/dosdevices/")) {
            char d = abs[plen + 12];
            if (d >= 'a' && d <= 'y' && d != 'c' && abs[plen + 13] == ':' &&
                (abs.size() == plen + 14 || abs[plen + 14] == '/')) {
                best_drv = (char)(d - 'a' + 'A');
                best_len = plen + 14;
            }
        }
        struct dosdev_target { char drv; std::string target; };
        struct dosdev_cache {
            tt::FastRwLock mu;
            std::string prefix;
            struct timespec mtim = { -1, -1 };
            struct timespec ctim = { -1, -1 };
            dev_t dev = 0;
            ino_t ino = 0;
            off_t size = -1;
            uint64_t dir_gen = 0;
            uint64_t stamp_ns = 0;
            bool valid = false;
            bool settled = false;
            bool have_dir = false;
            std::vector<dosdev_target> targets;
        };
        alignas(dosdev_cache) static unsigned char storage[sizeof(dosdev_cache)];
        static dosdev_cache &cache = *new (storage) dosdev_cache;
        auto mono_coarse_ns = []() -> uint64_t {
            struct timespec ts{};
            clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
            return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
        };
        {
            auto match_targets = [&](const std::vector<dosdev_target> &tgts) {
                for (const auto &e : tgts) {
                    size_t tl = e.target.size();
                    if (tl > best_len && abs.size() >= tl && !abs.compare(0, tl, e.target) &&
                        (abs.size() == tl || abs[tl] == '/')) {
                        best_len = tl;
                        best_drv = e.drv;
                    }
                }
            };
            uint64_t cur_gen = tt_dosdevices_dir_gen();
            uint64_t now_ns = mono_coarse_ns();
            bool fresh = false;
            {
                tt::ScopedFastRdLock lk(cache.mu);
                uint64_t st_ns = __atomic_load_n(&cache.stamp_ns, __ATOMIC_ACQUIRE);
                fresh = cache.valid && cache.dir_gen == cur_gen &&
                        cache.prefix.size() == plen && !memcmp(cache.prefix.data(), tt_prefix, plen) &&
                        now_ns >= st_ns && (now_ns - st_ns) < 100000000ULL;
                if (fresh) match_targets(cache.targets);
            }
            if (!fresh) {
                char dd_sbuf[512];
                std::string dd_heap;
                const char *dd_dir = dd_sbuf;
                if (plen + 12 <= sizeof dd_sbuf) {
                    memcpy(dd_sbuf, tt_prefix, plen);
                    memcpy(dd_sbuf + plen, "/dosdevices", 12);
                } else {
                    dd_heap = std::string(tt_prefix, plen) + "/dosdevices";
                    dd_dir = dd_heap.c_str();
                }
                struct stat dst = {};
                bool have_dir = (stat(dd_dir, &dst) == 0 && S_ISDIR(dst.st_mode));
                {
                    tt::ScopedFastRdLock lk(cache.mu);
                    fresh = cache.valid && cache.settled && cache.dir_gen == cur_gen &&
                            cache.prefix.size() == plen && !memcmp(cache.prefix.data(), tt_prefix, plen) &&
                            cache.have_dir == have_dir &&
                            (!have_dir || (dst.st_mtim.tv_sec == cache.mtim.tv_sec &&
                                           dst.st_mtim.tv_nsec == cache.mtim.tv_nsec &&
                                           dst.st_ctim.tv_sec == cache.ctim.tv_sec &&
                                           dst.st_ctim.tv_nsec == cache.ctim.tv_nsec &&
                                           dst.st_dev == cache.dev && dst.st_ino == cache.ino && dst.st_size == cache.size));
                    if (fresh) {
                        __atomic_store_n(&cache.stamp_ns, now_ns, __ATOMIC_RELEASE);
                        match_targets(cache.targets);
                    }
                }
                if (!fresh) {
                    std::vector<dosdev_target> scanned;
                    bool settled = !have_dir;
                    if (have_dir) {
                        struct timespec now_ts;
                        clock_gettime(CLOCK_REALTIME, &now_ts);
                        time_t dsec = now_ts.tv_sec - dst.st_ctim.tv_sec;
                        long dnsec = now_ts.tv_nsec - dst.st_ctim.tv_nsec;
                        if (dst.st_ctim.tv_nsec == 0) {
                            settled = (now_ts.tv_sec > dst.st_ctim.tv_sec) &&
                                      (dsec > 3 || (dsec == 3 && dnsec >= 0));
                        } else {
                            settled = (now_ts.tv_sec >= dst.st_ctim.tv_sec) &&
                                      (dsec > 1 || (dsec == 1 && dnsec >= -950000000L) || (dsec == 0 && dnsec >= 50000000L));
                        }
                        const uint32_t links = tt_drive_links();
                        for (char d = 'a'; d <= 'y'; d++) {
                            if (d == 'c' || !(links >> (d - 'a') & 1)) continue;
                            std::string link = std::string(dd_dir) + "/" + d + ":";
                            struct stat lst;
                            if (lstat(link.c_str(), &lst) != 0) continue;
                            char *tgt = realpath(link.c_str(), nullptr);
                            if (!tgt) continue;
                            size_t tl = strlen(tgt);
                            while (tl > 1 && tgt[tl - 1] == '/') tgt[--tl] = '\0';
                            if (tl > 1) scanned.push_back({ (char)(d - 'a' + 'A'), std::string(tgt, tl) });
                            free(tgt);
                        }
                    }
                    match_targets(scanned);
                    std::string pfx;
                    if (tt::try_str_reserve(pfx, plen)) {
                        pfx.assign(tt_prefix, plen);
                        tt::ScopedFastWrLock lk(cache.mu);
                        cache.targets = std::move(scanned);
                        cache.prefix = std::move(pfx);
                        cache.have_dir = have_dir;
                        if (have_dir) {
                            cache.mtim = dst.st_mtim;
                            cache.ctim = dst.st_ctim;
                            cache.dev = dst.st_dev;
                            cache.ino = dst.st_ino;
                            cache.size = dst.st_size;
                        }
                        cache.dir_gen = cur_gen;
                        __atomic_store_n(&cache.stamp_ns, mono_coarse_ns(), __ATOMIC_RELEASE);
                        cache.settled = settled;
                        cache.valid = true;
                    }
                }
            }
        }
        if (best_drv) {
            std::string out = std::string(1, best_drv) + ":" + (abs.size() > best_len ? abs.substr(best_len) : std::string("/"));
            for (char &c : out) if (c == '/') c = '\\';
            return strdup(out.c_str());
        }
    }
    if (char *vwin = tt_no_z_exe_drive_to_win(abs.c_str())) return vwin;
    std::string out = "Z:" + abs;
    for (char &c : out) if (c == '/') c = '\\';
    return strdup(out.c_str());
}

/* false: not there and cannot be made, errno says why (of the first folder on the way that could not) */
bool tt_process::mkdirs(const char *path)
{
    if (!path) { errno = EINVAL; return false; }
    auto is_existing_dir = [](const char *p) -> bool {
        struct stat st;
        if (!stat(p, &st) && S_ISDIR(st.st_mode)) return true;
        errno = ENOTDIR;
        return false;
    };
    std::string tmp(path);
    if (!mkdir(tmp.c_str(), 0755)) return true;   /* (each start asks for a dozen that are there) */
    if (errno == EEXIST) return is_existing_dir(tmp.c_str());
    if (errno != ENOENT) return false;
    int first = 0;
    for (size_t i = 1; i < tmp.size(); i++) if (tmp[i] == '/') { tmp[i] = 0; if (mkdir(tmp.c_str(), 0755) && errno != EEXIST && !first) first = errno; tmp[i] = '/'; }
    if (!mkdir(tmp.c_str(), 0755)) return true;
    if (errno == EEXIST) return is_existing_dir(tmp.c_str());
    if (first) errno = first;
    return false;
}

/* TITANIA_USERNAME: the Steam tool sets it to steamuser, the name Proton prefixes have and Steam
 * Cloud's paths (compatdata/<id>/pfx/drive_c/users/steamuser/...) expect */
bool tt_user_name_valid(const char *n)
{
    size_t l = n ? strlen(n) : 0;
    if (!l || l > 20 || n[0] == '.' || n[l - 1] == '.') return false;
    for (size_t i = 0; i < l; i++) if (!isalnum((unsigned char)n[i]) && !strchr("._-", n[i])) return false;
    return true;
}
/* Direct /etc/passwd UID lookup: avoids glibc NSS dlopen on the pre-TEB EOS EAC original thread and getpwuid() races */
static bool passwd_name_for_uid(uid_t uid, char *out, size_t out_sz)
{
    int fd;
    do { fd = open("/etc/passwd", O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    constexpr size_t buf_sz = 4096;
    std::unique_ptr<char[]> buf(new (std::nothrow) char[buf_sz]);
    if (!buf) { close(fd); return false; }
    size_t carry = 0;
    bool skip_long = false, found = false;
    auto check_line = [&](const char *line, size_t len) -> bool {
        const char *end = line + len;
        const char *c1 = (const char *)memchr(line, ':', len);
        if (!c1 || c1 == line || c1 + 1 >= end) return false;
        const char *c2 = (const char *)memchr(c1 + 1, ':', (size_t)(end - (c1 + 1)));
        if (!c2 || c2 + 1 >= end) return false;
        const char *c3 = (const char *)memchr(c2 + 1, ':', (size_t)(end - (c2 + 1)));
        if (!c3 || c3 == c2 + 1) return false;
        uint64_t val = 0;
        for (const char *p = c2 + 1; p < c3; p++) {
            if (*p < '0' || *p > '9') return false;
            val = val * 10u + (uint64_t)(*p - '0');
            if (val > UINT32_MAX) return false;
        }
        if (val != (uint64_t)uid) return false;
        size_t nlen = (size_t)(c1 - line);
        if (nlen >= out_sz) return false;
        memcpy(out, line, nlen);
        out[nlen] = 0;
        return true;
    };
    for (;;) {
        ssize_t r;
        do { r = read(fd, buf.get() + carry, buf_sz - carry); } while (r < 0 && errno == EINTR);
        if (r <= 0) {
            if (r == 0 && carry > 0 && !skip_long && check_line(buf.get(), carry)) found = true;
            break;
        }
        size_t avail = carry + (size_t)r, pos = 0;
        while (pos < avail) {
            const char *nl = (const char *)memchr(buf.get() + pos, '\n', avail - pos);
            if (!nl) break;
            size_t llen = (size_t)(nl - (buf.get() + pos));
            if (!skip_long && check_line(buf.get() + pos, llen)) { found = true; break; }
            skip_long = false;
            pos = (size_t)(nl - buf.get()) + 1;
        }
        if (found) break;
        carry = avail - pos;
        if (carry == buf_sz) { carry = 0; skip_long = true; }
        else if (carry && pos) memmove(buf.get(), buf.get() + pos, carry);
    }
    close(fd);
    return found;
}
const char *tt_user_name(void)
{
    static std::atomic<const char *> cached;   /* constant-initialised: no guard needed */
    const char *c = cached.load(std::memory_order_acquire);
    if (c) return c;
    const char *u = getenv("TITANIA_USERNAME");
    if (u && !tt_user_name_valid(u)) {
        fprintf(stderr, "titania: TITANIA_USERNAME '%s' ignored (letters, digits, . _ -, at most 20 characters)\n", u);
        u = NULL;
    }
    /* the host's name: anything a folder name can hold (a '/' or "..": C:\users\<name> would lie elsewhere) */
    auto usable = [](const char *n) { return n && n[strspn(n, ". ")] && !strpbrk(n, "/\\:") && strlen(n) < 128; };
    if (!usable(u)) u = getenv("USER");
    if (!usable(u)) u = getenv("LOGNAME");
    char pw_name[128] = "";
    if (!usable(u) && passwd_name_for_uid(getuid(), pw_name, sizeof pw_name)) u = pw_name;
    char gr_buf[1024];
    struct passwd gr_pwd, *gr_res = nullptr;
    if (!usable(u) && !getenv("EAC_LAUNCHERDIR") &&
        getpwuid_r(getuid(), &gr_pwd, gr_buf, sizeof gr_buf, &gr_res) == 0 && gr_res)
        u = gr_res->pw_name;
    if (!usable(u)) u = "user";
    char *d = strdup(u);
    if (!d) return "user";   /* out of memory: not cached, the next call tries again */
    for (size_t l = strlen(d); l > 1 && strchr(". ", d[l - 1]); ) d[--l] = 0;   /* Windows drops them from a path: C:\users\max. was not found */
    const char *expect = NULL;
    if (!cached.compare_exchange_strong(expect, d, std::memory_order_acq_rel)) { free(d); return expect; }
    return d;
}
static const char *user_name(void) { return tt_user_name(); }

/* WOW64 migration, once per prefix. Before WOW64 file-system redirection, a 32-bit program writing
 * C:\windows\system32\x wrote the real system32; now it finds SysWOW64 there. Files of system32 that
 * have no counterpart in SysWOW64 and are not 64-bit images (DLLs of non-MSI 32-bit installers, ini
 * files, licence data) are copied to SysWOW64, with their subdirectories (not the exempt ones, which
 * redirection leaves alone). Copied, never moved or deleted: 64-bit programs keep seeing them in
 * system32. A copy lands under a temporary name and is renamed without replacing anything. Symbolic
 * links and special files are left alone. The marker file wow64-migrated in the
 * prefix records it (with the count); a new prefix only gets the marker. */
static bool is_64bit_image(int dfd, const char *name)
{
    int fd;
    do { fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return false; }
    uint8_t h[512];
    size_t n = 0;
    bool ok = tt_read_all_fd(fd, h, sizeof h, &n);
    close(fd);
    if (!ok || n < 0x40 || h[0] != 'M' || h[1] != 'Z') return false;
    uint32_t pe; memcpy(&pe, h + 0x3C, 4);
    if (pe > (uint32_t)n - 6 || memcmp(h + pe, "PE\0\0", 4)) return false;
    uint16_t m; memcpy(&m, h + pe + 4, 2);
    return m == 0x8664 || m == 0xAA64;
}
static bool migrate_copy(int from, const char *name, int to, mode_t mode)
{
    int in;
    do { in = openat(from, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC); } while (in < 0 && errno == EINTR);
    if (in < 0) return false;
    struct stat st;
    if (fstat(in, &st) != 0 || !S_ISREG(st.st_mode)) { close(in); return false; }
    static uint64_t seq;
    char tmp[NAME_MAX + 32];
    snprintf(tmp, sizeof tmp, ".tt-wow64-%d-%llu.tmp", (int)getpid(), (unsigned long long)__atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED));
    int out;
    do { out = openat(to, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode & 0777); } while (out < 0 && errno == EINTR);
    if (out < 0) { close(in); return false; }
    bool ok = true;
    std::vector<char> b(65536);
    ssize_t r;
    for (;;) {
        r = read(in, b.data(), b.size());
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        for (ssize_t o = 0; o < r; ) {
            ssize_t w = write(out, b.data() + o, (size_t)(r - o));
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) { ok = false; break; }
            o += w;
        }
        if (!ok) break;
    }
    if (r < 0) ok = false;
    close(in);
    if (close(out)) ok = false;
    if (ok && syscall(SYS_renameat2, to, tmp, to, name, 1 /* RENAME_NOREPLACE */) == 0) return true;
    unlinkat(to, tmp, 0);   /* our own temporary file */
    return false;
}
static DIR *dup_opendir(int fd)
{
    int d = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (d < 0) return nullptr;
    DIR *r = fdopendir(d);
    if (!r) close(d);
    return r;
}
static int open_dir_rel(int root_fd, const std::string &rel)
{
    int cur = fcntl(root_fd, F_DUPFD_CLOEXEC, 0);
    if (cur < 0 || rel.empty()) return cur;
    size_t pos = 0;
    while (pos < rel.size()) {
        size_t slash = rel.find('/', pos);
        std::string comp = (slash == std::string::npos) ? rel.substr(pos) : rel.substr(pos, slash - pos);
        int next;
        do { next = openat(cur, comp.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (next < 0 && errno == EINTR);
        close(cur);
        if (next < 0) return -1;
        cur = next;
        if (slash == std::string::npos) break;
        pos = slash + 1;
    }
    return cur;
}
struct MigrateDevIno {
    dev_t dev;
    ino_t ino;
    bool operator==(const MigrateDevIno &o) const { return dev == o.dev && ino == o.ino; }
};
struct MigrateDevInoHash {
    size_t operator()(const MigrateDevIno &k) const {
        return std::hash<uint64_t>{}((uint64_t)k.dev) ^ (std::hash<uint64_t>{}((uint64_t)k.ino) * 0x9e3779b97f4a7c15ull);
    }
};
static int migrate_dir(int from_root, int to_root)
{
    static const char *const exempt[] = { "catroot", "catroot2", "driverstore", "drivers/etc", "logfiles", "spool", "tasks" };
    struct DirWork { std::string from_rel, to_rel; };
    std::unordered_set<MigrateDevIno, MigrateDevInoHash> seen;
    struct stat root_st;
    if (!fstat(from_root, &root_st) && tt::try_hash_insert_probe(seen))
        seen.insert({ root_st.st_dev, root_st.st_ino });
    std::vector<DirWork> work;
    if (!tt::try_vec_grow(work, 1u)) return 0;
    work.push_back({ "", "" });
    int copied = 0;
    while (!work.empty()) {
        DirWork item = std::move(work.back());
        work.pop_back();
        int from = open_dir_rel(from_root, item.from_rel);
        int to = (from >= 0) ? open_dir_rel(to_root, item.to_rel) : -1;
        if (from < 0 || to < 0) {
            if (from >= 0) close(from);
            if (to >= 0) close(to);
            continue;
        }
        /* what the target has, case-folded (a counterpart under another case counts: resolve_ci finds it) */
        std::vector<std::pair<std::string, std::string>> have;   /* folded, as it is */
        if (DIR *td = dup_opendir(to)) {
            while (struct dirent *te = readdir(td)) {
                std::string x = te->d_name;
                for (char &c : x) c = (char)tolower((unsigned char)c);
                if (!tt::try_vec_grow(have, have.size() + 1u)) break;
                have.push_back({ std::move(x), te->d_name });
            }
            closedir(td);
        }
        std::sort(have.begin(), have.end());
        auto find = [&](const char *n) -> const std::string * {
            std::string low = n;
            for (char &c : low) c = (char)tolower((unsigned char)c);
            auto it = std::lower_bound(have.begin(), have.end(), std::make_pair(low, std::string()));
            return it != have.end() && it->first == low ? &it->second : nullptr;
        };
        if (DIR *d = dup_opendir(from)) {
            while (struct dirent *de = readdir(d)) {
                const char *n = de->d_name;
                if (!strcmp(n, ".") || !strcmp(n, "..") || !strncmp(n, ".tt-wow64-", 10)) continue;
                struct stat st;
                if (fstatat(from, n, &st, AT_SYMLINK_NOFOLLOW)) continue;
                std::string r = item.from_rel.empty() ? std::string(n) : item.from_rel + "/" + n;
                if (S_ISDIR(st.st_mode)) {
                    bool ex = false;
                    for (const char *e : exempt) ex |= !strcasecmp(r.c_str(), e);
                    if (ex) continue;
                    MigrateDevIno di = { st.st_dev, st.st_ino };
                    if (seen.count(di)) continue;
                    if (!tt::try_hash_insert_probe(seen)) continue;
                    seen.insert(di);
                    const std::string *tn = find(n);
                    if (!tn && mkdirat(to, n, 0755)) continue;
                    const char *tcomp = tn ? tn->c_str() : n;
                    std::string tr = item.to_rel.empty() ? std::string(tcomp) : item.to_rel + "/" + tcomp;
                    if (tt::try_vec_grow(work, work.size() + 1u))
                        work.push_back({ std::move(r), std::move(tr) });
                } else if (S_ISREG(st.st_mode)) {
                    if (find(n) || is_64bit_image(from, n)) continue;
                    if (migrate_copy(from, n, to, st.st_mode)) copied++;
                }
            }
            closedir(d);
        }
        close(from);
        close(to);
    }
    return copied;
}
static void wow64_migrate(const char *prefix, bool fresh)
{
    char buf[PATH_MAX];
    if ((size_t)snprintf(buf, sizeof buf, "%s/wow64-migrated", prefix) >= sizeof buf) return;   /* never a cut name */
    if (!access(buf, F_OK)) return;
    int mfd;
    do { mfd = open(buf, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644); } while (mfd < 0 && errno == EINTR);
    if (mfd < 0) return;   /* another process has it */
    int copied = 0;
    /* a Wine-made prefix (windows/syswow64, Wine's 32-bit files in it) never had Titania's 32-bit writes in system32 */
    tt_prefix_path(buf, sizeof buf, prefix, "drive_c/windows/SysWOW64");
    const char *base = strrchr(buf, '/');
    if (!fresh && base && !strcmp(base, "/SysWOW64")) {
        int to, from;
        do { to = open(buf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (to < 0 && errno == EINTR);
        tt_prefix_path(buf, sizeof buf, prefix, "drive_c/windows/system32");
        do { from = open(buf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (from < 0 && errno == EINTR);
        if (from >= 0 && to >= 0) copied = migrate_dir(from, to);
        if (from >= 0) close(from);
        if (to >= 0) close(to);
    }
    char line[64];
    int l = snprintf(line, sizeof line, "copied=%d\n", copied);
    for (size_t o = 0; o < (size_t)l; ) {
        ssize_t w = write(mfd, line + o, (size_t)l - o);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) break;
        o += (size_t)w;
    }
    close(mfd);
}

static bool wine_marked_fd(int fd)
{
    static const char sig[][21] = { "Wine builtin DLL", "Wine placeholder DLL" };
    char h[0x40 + sizeof sig[0]];
    ssize_t n;
    do { n = pread(fd, h, sizeof h, 0); } while (n < 0 && errno == EINTR);
    if (n < 0x40 || h[0] != 'M' || h[1] != 'Z') return false;
    for (const char *s : sig) {
        size_t l = strlen(s) + 1;   /* with its NUL, as Wine compares it */
        if ((size_t)n >= 0x40 + l && !memcmp(h + 0x40, s, l)) return true;
    }
    return false;
}
bool tt_wine_builtin_file(const char *path)
{
    int fd = -1;
    if (path) do { fd = open(path, O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    struct stat st;
    bool r = !fstat(fd, &st) && S_ISREG(st.st_mode) && wine_marked_fd(fd);
    close(fd);
    return r;
}

bool tt_builtin_own_file(const char *unix_path);                     /* src/builtin_programs.cpp */
std::string tt_pe_file_version(const std::string &path);              /* src/redist.cpp */

/* a.b.c.d of two FileVersions: <0, 0, >0 ("" is lowest) */
static int file_version_cmp(const std::string &a, const std::string &b)
{
    unsigned x[4] = {}, y[4] = {};
    sscanf(a.c_str(), "%u.%u.%u.%u", &x[0], &x[1], &x[2], &x[3]);
    sscanf(b.c_str(), "%u.%u.%u.%u", &y[0], &y[1], &y[2], &y[3]);
    for (int i = 0; i < 4; i++) if (x[i] != y[i]) return x[i] < y[i] ? -1 : 1;
    return 0;
}
namespace {
struct twin_merge {
    int moved = 0, swapped = 0, own = 0;   /* own: Titania's stubs and images left in the twin (it writes them again) */
    std::vector<std::string> left;          /* other entries left in the twin, by their path in it */
};
}
static bool fd_wine_marked_at(int dfd, const char *n)
{
    int fd;
    do { fd = openat(dfd, n, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    bool r = fd >= 0 && wine_marked_fd(fd);
    if (fd >= 0) close(fd);
    return r;
}

/* file systems without renameat2's flags (FUSE servers without RENAME2: ntfs-3g, libfuse2 ones: EINVAL for every
 * flag; kernel ntfs3: RENAME_NOREPLACE only) still merge (review 220 R-M1). Test hook (TITANIA_TEST_HOOKS=1):
 * TITANIA_TEST_RENAME_FAULTS, a list of norename2 (renameat2 with flags: EINVAL), noexchange (RENAME_EXCHANGE:
 * EINVAL), noxattr (tt_set_mark: ENOSPC), exdev (the twin's move out of drive_c: EXDEV), noout (every move of the twin
 * itself: EACCES, a merge that cannot finish), nocopy (tt_set_mark works, but main_to_stream's new file takes no other
 * attribute: EACCES), pfrkill (the start is killed right after the second pending rename; with fewer, when their list is deleted). */
enum { RF_NORENAME2 = 1, RF_NOEXCHANGE = 2, RF_NOXATTR = 4, RF_EXDEV = 8, RF_NOOUT = 16, RF_NOCOPY = 32, RF_PFRKILL = 64 };
static unsigned rename_faults(void)
{
    static int f = -1;
    if (f < 0) {
        f = 0;
        const char *h = getenv("TITANIA_TEST_HOOKS"), *e = getenv("TITANIA_TEST_RENAME_FAULTS");
        if (h && !strcmp(h, "1") && e) {
            if (strstr(e, "norename2")) f |= RF_NORENAME2;
            if (strstr(e, "noexchange")) f |= RF_NOEXCHANGE;
            if (strstr(e, "noxattr")) f |= RF_NOXATTR;
            if (strstr(e, "exdev")) f |= RF_EXDEV;
            if (strstr(e, "noout")) f |= RF_NOOUT;
            if (strstr(e, "nocopy")) f |= RF_NOCOPY;
            if (strstr(e, "pfrkill")) f |= RF_PFRKILL;
        }
    }
    return (unsigned)f;
}
static int rename2(int fd, const char *n, int fd2, const char *n2, unsigned flags)
{
    if ((rename_faults() & RF_NORENAME2) || ((flags & 2) && (rename_faults() & RF_NOEXCHANGE))) { errno = EINVAL; return -1; }
    int r = renameat2(fd, n, fd2, n2, flags);
    if (r && (errno == ENOSYS || errno == EOPNOTSUPP)) errno = EINVAL;   /* one answer for "does not know the flag" */
    return r;
}
int tt_set_mark(int fd, const char *name)
{
    if (rename_faults() & RF_NOXATTR) { errno = ENOSPC; return -1; }
    const bool nocopy = rename_faults() & RF_NOCOPY;
    if (nocopy) fchmod(fd, 0600);
    const int r = fsetxattr(fd, name, "1", 1, 0) && errno != ENOTSUP ? -1 : 0;
    if (nocopy && !strcmp(name, "user.titania.left")) fchmod(fd, 0400);
    return r;
}
/* moves fd/n to fd2/n2 unless n2 exists (EEXIST then; both stay). renameat2(RENAME_NOREPLACE); without it a plain rename
 * after n2 was found absent (as place_new). shortcut: what another makes there between the two calls is replaced. The atomic
 * ways are worse where every program renames through here: a link and an unlink leave open handles with a deleted name, a file
 * of ours that holds the name is a change nobody made to the watchers of the folder. 0, or -1 and errno. */
int tt_move_noreplace(int fd, const char *n, int fd2, const char *n2)
{
    if (!rename2(fd, n, fd2, n2, 1 /* RENAME_NOREPLACE */)) return 0;
    if (errno != EINVAL) return -1;
    struct stat st;
    if (!fstatat(fd2, n2, &st, AT_SYMLINK_NOFOLLOW)) { errno = EEXIST; return -1; }
    return errno == ENOENT ? renameat(fd, n, fd2, n2) : -1;
}
/* fd/n and fd2/n2 exchange places: RENAME_EXCHANGE, atomic; without it fd2/n2 moves to fd/"<n>.wine" first and then
 * fd/n to fd2/n2, both with tt_move_noreplace (a crash between the two: Wine's file is in the twin, the next merge moves
 * the twin's in as missing). kept: the name the other file has in fd afterwards. */
int tt_exchange(int fd, const std::string &n, int fd2, const char *n2, std::string &kept)
{
    kept = n;
    if (!rename2(fd, n.c_str(), fd2, n2, 2 /* RENAME_EXCHANGE */)) return 0;
    if (errno != EINVAL) return -1;
    struct stat st;
    for (int i = 0; ; i++) {
        kept = n + ".wine" + (i ? "." + std::to_string(i) : "");
        if (fstatat(fd, kept.c_str(), &st, AT_SYMLINK_NOFOLLOW) && errno == ENOENT) break;
        if (i == 100) return -1;
    }
    if (tt_move_noreplace(fd2, n2, fd, kept.c_str())) return -1;
    if (!tt_move_noreplace(fd, n.c_str(), fd2, n2)) return 0;
    int e = errno;
    if (tt_move_noreplace(fd, kept.c_str(), fd2, n2))   /* back where it was (when nothing took the name meanwhile) */
        tt_log("rename: %s left as %s (%s)\n", n2, kept.c_str(), strerror(errno));
    errno = e;
    return -1;
}
/* a name tt_exchange() gave Wine's file in the twin: never moved into Wine's directory */
static bool wine_kept_name(const std::string &n)
{
    size_t p = n.rfind(".wine");
    if (p == std::string::npos || !p) return false;
    const char *r = n.c_str() + p + 5;
    if (!*r) return true;
    if (*r++ != '.' || !*r) return false;
    for (; *r; r++) if (!isdigit((unsigned char)*r)) return false;
    return true;
}

/* merges the twin directory tfd (tpath) into Wine's kfd (kpath); rel: the path below SysWOW64 ("" or "sub/") */
static void twin_merge_dir(int tfd, int kfd, const std::string &tpath, const std::string &kpath, const std::string &rel, int depth, twin_merge &m)
{
    DIR *td = dup_opendir(tfd);
    if (!td) return;
    std::vector<std::string> names;
    while (struct dirent *te = readdir(td)) if (strcmp(te->d_name, ".") && strcmp(te->d_name, "..")) names.push_back(te->d_name);
    closedir(td);
    /* Wine's entries by their lowercase name; of two case variants (a case-sensitive file system) the first read:
     * the twin's file meets that one, the other is never touched */
    std::unordered_map<std::string, std::string> have;
    if (DIR *kd = dup_opendir(kfd)) {
        while (struct dirent *ke = readdir(kd)) {
            std::string l = ke->d_name;
            for (char &c : l) c = (char)tolower((unsigned char)c);
            have.emplace(l, ke->d_name);
        }
        closedir(kd);
    }
    for (const std::string &n : names) {
        std::string l = n;
        for (char &c : l) c = (char)tolower((unsigned char)c);
        auto it = have.find(l);
        if (it == have.end()) {   /* Wine's directory lacks it: it moves there under its name */
            if (wine_kept_name(n)) m.left.push_back(rel + n);
            else if (!tt_move_noreplace(tfd, n.c_str(), kfd, n.c_str())) m.moved++;
            else if (errno != ENOENT) m.left.push_back(rel + n);   /* ENOENT: gone meanwhile */
            continue;
        }
        const std::string &other = it->second;
        struct stat a, b;
        if (fstatat(tfd, n.c_str(), &a, AT_SYMLINK_NOFOLLOW)) continue;   /* gone meanwhile */
        if (fstatat(kfd, other.c_str(), &b, AT_SYMLINK_NOFOLLOW)) { m.left.push_back(rel + n); continue; }
        if (S_ISDIR(a.st_mode) && S_ISDIR(b.st_mode)) {   /* both have the directory (drivers, wbem, en-US): its entries */
            int t2 = -1, k2 = -1;
            if (depth < 8) do { t2 = openat(tfd, n.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (t2 < 0 && errno == EINTR);
            if (t2 >= 0) do { k2 = openat(kfd, other.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (k2 < 0 && errno == EINTR);
            size_t before = m.left.size();
            int own = m.own;
            if (t2 >= 0 && k2 >= 0) twin_merge_dir(t2, k2, tpath + "/" + n, kpath + "/" + other, rel + n + "/", depth + 1, m);
            if (t2 >= 0) close(t2);
            if (k2 >= 0) close(k2);
            if (unlinkat(tfd, n.c_str(), AT_REMOVEDIR) && m.left.size() == before && m.own == own) m.left.push_back(rel + n + "/");
            continue;
        }
        if (!S_ISREG(a.st_mode) || !S_ISREG(b.st_mode)) { m.left.push_back(rel + n); continue; }
        std::string tp = tpath + "/" + n, kp = kpath + "/" + other;
        /* Titania's own stub or builtin image: Titania serves that name anyway and never writes over Wine's file
         * (write_file, write_image); it stays in the twin (review 220 H1) */
        if (tt_builtin_own_file(tp.c_str())) { m.own++; continue; }
        /* a real file over Wine's builtin (a Microsoft runtime replaces it, as on install), or the newer of two
         * native PE files: exchanged, so the other one (whatever is there at that moment) is in the twin afterwards;
         * never Wine's builtin from the twin into Wine's directory, so a merge after a crash does not undo it (two
         * merges at once: wow64_twin_merge's lock) */
        const char *why = NULL;
        if (!fd_wine_marked_at(tfd, n.c_str())) {
            if (fd_wine_marked_at(kfd, other.c_str())) why = "Wine's builtin file";
            else {
                std::string tv = tt_pe_file_version(tp), kv = tt_pe_file_version(kp);
                if (!tv.empty() && file_version_cmp(tv, kv) > 0) why = "the older version";
            }
        }
        std::string kept;
        if (why && !tt_exchange(tfd, n, kfd, other.c_str(), kept)) {
            m.swapped++;
            m.left.push_back(rel + kept + " (" + why + ", exchanged for the twin's " + n + ")");
        } else {
            m.left.push_back(rel + n);
            struct stat c;   /* an exchange in two moves whose second failed and could not be undone: Wine's file */
            if (why && kept != n && !fstatat(tfd, kept.c_str(), &c, AT_SYMLINK_NOFOLLOW)) m.left.push_back(rel + kept + " (Wine's)");
        }
    }
}

/* A prefix made by Wine and then started by a Titania that did not know its windows/syswow64 has a second, real
 * windows/SysWOW64 beside it (Titania's stubs and builtin images, x86 runtimes its redistributable setup installed
 * there): Windows has one directory, and every lookup must find the one Wine's 32-bit DLLs are in (audit 6.6).
 * Moves what the twin has into Wine's directory, directories both have entry by entry: what Wine's lacks moves there;
 * a real file exchanges places with Wine's builtin file of that name (tt_wine_builtin_file: a Microsoft runtime
 * replaces it, as on install), and the newer of two native PE files (FileVersion) goes to Wine's directory, again by
 * an exchange. Titania's own stubs and images stay (it serves those names itself), as does every other file whose
 * name Wine's directory has. What is left, the files exchanged out included, moves out of drive_c to
 * <prefix>/SysWOW64.titania-twin (.1, .2 ... when that exists; windows/SysWOW64.titania-twin when drive_c is on
 * another file system), each entry logged; so no file is deleted or overwritten, and only one system directory
 * remains. One merge at a time (flock on <prefix>/.titania-twin-merge); a merge that cannot finish (the twin cannot
 * move) writes the two directories' identities there and is not tried again, nor logged, for them. The twin is told by exactly the
 * spellings SysWOW64 and syswow64 (what Titania and Wine make). */
static void wow64_twin_merge(const char *prefix)
{
    char win[PATH_MAX];
    if (!*tt_prefix_path(win, sizeof win, prefix, "drive_c/windows")) return;   /* review 220 L1: never the host's root */
    std::string tdir = std::string(win) + "/SysWOW64", kdir = std::string(win) + "/syswow64";
    struct stat t0, k0;   /* the cheap test at each start: a real SysWOW64 and a different real syswow64 */
    auto twin = [&] {
        return !lstat(tdir.c_str(), &t0) && S_ISDIR(t0.st_mode) && !lstat(kdir.c_str(), &k0) && S_ISDIR(k0.st_mode) &&
               !(k0.st_ino == t0.st_ino && k0.st_dev == t0.st_dev);
    };
    if (!twin()) return;   /* (Wine names it syswow64; a Titania-made prefix has the alias symlink there; a casefolded file system one entry) */
    std::string lock = std::string(prefix) + "/.titania-twin-merge";
    int lock_fd;
    do { lock_fd = open(lock.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644); } while (lock_fd < 0 && errno == EINTR);
    tt::ScopedFlockFd lfk(lock_fd);
    if (lfk.fd() < 0 || lfk.lock(LOCK_EX) != 0) return;
    int lfd = lfk.fd();
    char id[96], had[96] = "";
    ssize_t hl;
    do { hl = pread(lfd, had, sizeof had - 1, 0); } while (hl < 0 && errno == EINTR);
    if (hl > 0) had[hl] = 0;
    if (!twin()) return;   /* another process merged it meanwhile (review 220 R-L1) */
    /* the two directories' identities (not their times: what this start writes into the twin after a failed merge,
     * Titania's stubs, would make every start try again) */
    snprintf(id, sizeof id, "%llu:%llu %llu:%llu\n", (unsigned long long)t0.st_dev, (unsigned long long)t0.st_ino,
             (unsigned long long)k0.st_dev, (unsigned long long)k0.st_ino);
    if (!strcmp(had, id)) return;   /* could not finish before */
    int tfd, kfd;
    do { tfd = open(tdir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (tfd < 0 && errno == EINTR);
    do { kfd = open(kdir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (kfd < 0 && errno == EINTR);
    twin_merge m;
    if (tfd >= 0 && kfd >= 0) twin_merge_dir(tfd, kfd, tdir, kdir, "", 0, m);
    if (tfd >= 0) close(tfd);
    if (kfd >= 0) close(kfd);
    std::string out;
    int err = 0;
    if (rmdir(tdir.c_str())) {   /* review 220 M3: a name not taken yet, so that SysWOW64 never stays */
        for (const std::string &base : { std::string(prefix), std::string(win) }) {
            for (int i = 0; i < 1000; i++) {
                out = base + "/SysWOW64.titania-twin" + (i ? "." + std::to_string(i) : "");
                int r = (rename_faults() & RF_NOOUT) ? (errno = EACCES, -1)
                      : (rename_faults() & RF_EXDEV) && base == prefix ? (errno = EXDEV, -1)
                      : tt_move_noreplace(AT_FDCWD, tdir.c_str(), AT_FDCWD, out.c_str());
                err = r ? errno : 0;
                if (err != EEXIST) break;
            }
            if (err != EXDEV) break;   /* across file systems: beside it in windows/ */
        }
        if (err) out.clear();
    }
    tt_log("prefix: merged windows/SysWOW64 into Wine's windows/syswow64 (%d entries moved, %d exchanged with Wine's)\n", m.moved, m.swapped);
    const char *where = out.empty() ? tdir.c_str() : out.c_str();
    tt_log("prefix: what Wine's directory has as well is kept in %s (%d of Titania's own stubs and images)\n", where, m.own);
    for (const std::string &e : m.left) tt_log("prefix:   kept in %s: %s\n", where, e.c_str());
    if (err) {
        tt_log("prefix: %s and %s are both there (%s); not tried again (remove %s to retry)\n", tdir.c_str(), kdir.c_str(), strerror(err), lock.c_str());
        if (TEMP_FAILURE_RETRY(ftruncate(lfd, 0)) == 0) {
            ssize_t pw;
            do { pw = pwrite(lfd, id, strlen(id), 0); } while (pw < 0 && errno == EINTR);
            (void)pw;
        }
    } else if (hl > 0 && TEMP_FAILURE_RETRY(ftruncate(lfd, 0))) {}
}

/* the prefix's path as given: TITANIA_PREFIX, unset or empty the default (review 117 L7: one lookup for prefix_init,
 * --native-path, the .msi and BattlEye paths and Wine's DOS program paths; "" meant "" in prefix_init alone) */
const char *tt_process::prefix_path(char *buf, size_t n)
{
    const char *p = getenv("TITANIA_PREFIX");
    if (p && *p) return p;
    snprintf(buf, n, "%s", tt_default_prefix().c_str());
    return buf;
}

static void ssl_ca_bundle_init(const char *prefix)
{
    /* Fast path: already populated (single stat avoids opening Program Files on every process start). */
    char fast[PATH_MAX];
    struct stat st;
    int fn = snprintf(fast, sizeof fast, "%s/drive_c/Program Files/Common Files/SSL/cert.pem", prefix);
    if (fn <= 0 || fn >= (int)sizeof fast || !stat(fast, &st))
        return;   /* present, or a prefix too long for the path: nothing made in it */
    const char *ca_paths[] = {
        getenv("SSL_CERT_FILE"),
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
        "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
    };
    const char *host_ca = NULL;
    struct stat hst;
    for (const char *p : ca_paths) {
        if (p && p[0] == '/' && !stat(p, &hst) && S_ISREG(hst.st_mode) && !access(p, R_OK)) { host_ca = p; break; }
    }
    if (!host_ca) return;
    /* Open each component with O_NOFOLLOW so we never create files outside the prefix through a symlink. */
    int dfd;
    do { dfd = open(prefix, O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (dfd < 0 && errno == EINTR);
    for (const char *c : { "drive_c", "Program Files", "Common Files", "SSL" }) {
        if (dfd < 0) break;
        mkdirat(dfd, c, 0755);
        int n;
        do { n = openat(dfd, c, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (n < 0 && errno == EINTR);
        close(dfd);
        dfd = n;
    }
    if (dfd < 0) return;
    if (!fstatat(dfd, "cert.pem", &st, 0)) { close(dfd); return; }   /* present and target exists */
    if (!fstatat(dfd, "cert.pem", &st, AT_SYMLINK_NOFOLLOW) && S_ISLNK(st.st_mode))
        unlinkat(dfd, "cert.pem", 0);   /* replace dangling symlink */
    if (symlinkat(host_ca, dfd, "cert.pem") && errno != EEXIST) {
        /* Fallback for filesystems without symlink support: atomic copy */
        int in;
        do { in = open(host_ca, O_RDONLY | O_CLOEXEC); } while (in < 0 && errno == EINTR);
        if (in >= 0) {
            static uint64_t cert_seq;
            char tmp[64];
            snprintf(tmp, sizeof tmp, ".tt-cert-%d-%llu.tmp", (int)getpid(), (unsigned long long)__atomic_add_fetch(&cert_seq, 1, __ATOMIC_RELAXED));
            unlinkat(dfd, tmp, 0);
            int out;
            do { out = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644); } while (out < 0 && errno == EINTR);
            if (out >= 0) {
                char io[8192];
                bool ok = true;
                for (;;) {
                    ssize_t r = read(in, io, sizeof io);
                    if (r < 0) { if (errno == EINTR) continue; ok = false; break; }
                    if (r == 0) break;
                    if (!tt_write_all_fd(out, io, (size_t)r)) { ok = false; break; }
                }
                if (ok && tt_fd_sync(out, false)) ok = false;
                if (close(out)) ok = false;
                bool linked = false;
                if (ok) {
                    if (!linkat(dfd, tmp, dfd, "cert.pem", 0)) linked = true;
                    else if (errno != EEXIST && !renameat2(dfd, tmp, dfd, "cert.pem", RENAME_NOREPLACE)) linked = true;
                }
                unlinkat(dfd, tmp, 0);
                if (linked) (void)tt_fd_sync(dfd, false);
            }
            close(in);
        }
    }
    close(dfd);
}

static void prefix_init(bool sync_fonts = true)
{
    char buf[PATH_MAX];
    if (!tt_prefix) {   /* normally finalized in main() before tt_hbroker_start() */
        const char *p = prefix_path(buf, sizeof buf);
        mkdirs(p);
        char *rp = realpath(p, NULL);
        tt_prefix = rp ? rp : strdup(p);
    }
    /* Internal service hosts (services.exe, svchost.exe) are spawned by a process that already ran
     * prefix_init() on this prefix; skip redundant 7x parallel prefix population and cross-arch stub writes. */
    if (getenv("TITANIA_SERVICE_LOCKFD")) return;
    bool fresh = true;   /* a new prefix: no registry and no VC++ runtime state yet (src/redist.cpp) */
    for (const char *f : { "system.reg", "user.reg", "registry.gen", "vcredist.state" }) {
        snprintf(buf, sizeof buf, "%s/%s", tt_prefix, f);
        if (!access(buf, F_OK)) fresh = false;
    }
    if (!fresh) wow64_twin_merge(tt_prefix);
    /* Not handled (review 220 L5): a 32-bit Wine prefix (WINEARCH=win32, system.reg "#arch=win32") has its 32-bit DLLs
     * in system32 and no syswow64; Titania's i386 processes get a SysWOW64 there and do not see winetricks' natives in
     * system32. Titania prefixes are 64-bit (WOW64); such a prefix would need SysWOW64 mapped to system32. */
    /* each in the case it has in the prefix: a Wine-made one has windows/syswow64, which must not get a SysWOW64
     * twin (audit 6.6) */
    const char *dirs[] = { "drive_c/windows/system32", "drive_c/windows/SysWOW64", "drive_c/windows/temp", "drive_c/ProgramData",
                           "drive_c/Program Files", "drive_c/Program Files (x86)", "dosdevices", NULL };
    for (int i = 0; dirs[i]; i++) {
        if (!*tt_prefix_path(buf, sizeof buf, tt_prefix, dirs[i]) || mkdirs(buf) || i) continue;
        const int err = errno;
        snprintf(buf, sizeof buf, "%s/drive_c", tt_prefix);
        if (!access(buf, F_OK)) continue;
        fprintf(stderr, "titania: cannot make the prefix %s: %s\n", tt_prefix, strerror(err));
        _exit(2);   /* no drive C: */
    }
    /* windows/syswow64 -> SysWOW64: Wine's name, by which winetricks tells a 64-bit prefix (and copies 32-bit DLLs
     * there); hidden from directory listings (tt_dir_case_alias). Only beside Titania's own SysWOW64. */
    tt_prefix_path(buf, sizeof buf, tt_prefix, "drive_c/windows/SysWOW64");
    size_t bl = strlen(buf);
    if (bl > 9 && !strcmp(buf + bl - 9, "/SysWOW64")) {
        memcpy(buf + bl - 8, "syswow64", 8);
        if (symlink("SysWOW64", buf) && errno != EEXIST && errno != EPERM) tt_log("prefix: cannot create %s\n", buf);
    }
    wow64_migrate(tt_prefix, fresh);
    /* win.ini and system.ini as a fresh Windows 10 has them (programs read them through the profile API);
     * created once, never overwritten */
    static const char *const inis[][2] = {
        { "win.ini", "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n" },
        { "system.ini", "; for 16-bit app support\r\n[386Enh]\r\nwoafont=dosapp.fon\r\nEGA80WOA.FON=EGA80WOA.FON\r\nEGA40WOA.FON=EGA40WOA.FON\r\n"
                        "CGA80WOA.FON=CGA80WOA.FON\r\nCGA40WOA.FON=CGA40WOA.FON\r\n\r\n[drivers]\r\nwave=mmdrv.dll\r\ntimer=timer.drv\r\n\r\n[mci]\r\n" },
    };
    for (auto &ini : inis) {
        char rel[64]; snprintf(rel, sizeof rel, "drive_c/windows/%s", ini[0]);
        tt_prefix_path(buf, sizeof buf, tt_prefix, rel);
        extern bool tt_write_missing(const char *path, const uint8_t *b, size_t n);   /* src/builtin_programs.cpp */
        tt_write_missing(buf, (const uint8_t *)ini[1], strlen(ini[1]));
    }
    const char *ud[] = { "AppData/Roaming", "AppData/Local/Temp", "Documents", "Saved Games", NULL };
    for (int i = 0; ud[i]; i++) {
        char rel[PATH_MAX]; snprintf(rel, sizeof rel, "drive_c/users/%s/%s", user_name(), ud[i]);
        if (*tt_prefix_path(buf, sizeof buf, tt_prefix, rel)) mkdirs(buf);
    }
    extern void tt_sxs_prefix_init(const char *prefix);   /* C:\windows\WinSxS and the OS assemblies (src/actctx.cpp) */
    tt_sxs_prefix_init(tt_prefix);
    extern void tt_skeleton_prefix_init(const char *prefix);   /* the rest of a fresh Windows' folders and files (src/skeleton.cpp) */
    tt_skeleton_prefix_init(tt_prefix);
    extern void tt_mscms_ensure_srgb_profile(void);   /* C:\windows\system32\spool\drivers\color\sRGB Color Space Profile.icm (src/mscms.cpp) */
    tt_mscms_ensure_srgb_profile();
    ssl_ca_bundle_init(tt_prefix);
    if (sync_fonts) {
        extern void tt_fonts_dir_sync(void);
        tt_fonts_dir_sync();
    }
    extern void tt_builtin_programs_install(const char *prefix);
    tt_builtin_programs_install(tt_prefix);
    extern void tt_vcredist_prefix_hook(const char *prefix, bool fresh);   /* src/redist.cpp */
    tt_vcredist_prefix_hook(tt_prefix, fresh);
}

void tt_prefix_init_for(const char *canon_prefix)
{
    if (!canon_prefix || !*canon_prefix) return;
    char *saved = tt_prefix;
    tt_prefix = strdup(canon_prefix);
    prefix_init(true);
    free(tt_prefix);
    tt_prefix = saved;
}

/* ------------------------------------------------------------------ environment */

pthread_mutex_t tt_env_lock = PTHREAD_MUTEX_INITIALIZER;   /* external callers (msvcrt_str, process, spawn); lock order: tt_env_lock -> env_rwlock */
static tt::FastRwLock env_rwlock;
char **tt_env;      /* UTF-8 "NAME=value" */
int tt_env_n;
static bool peb_env_active;
static uint64_t env_gen_counter;
uint64_t tt_env_generation(void) { return __atomic_load_n(&env_gen_counter, __ATOMIC_ACQUIRE); }
static inline void env_gen_bump(void) { __atomic_fetch_add(&env_gen_counter, 1, __ATOMIC_RELEASE); }
static WCHAR *peb_env_written;        /* what peb_env_sync_locked last wrote to the PEB block (env_import_peb_wrlocked) */
static size_t peb_env_written_n;
/* Version-tagged open-addressed hash index for the current PEB environment block (protected by env_rwlock).
 * Lookup always verifies the live guest key bytes and reads the live guest value bytes via tt_peek_*. */
struct PebEnvIdxEnt {
    uint32_t hash;   /* 0 = empty slot */
    size_t key_off;  /* WCHAR offset from PEB->Environment */
    size_t key_len;  /* WCHAR length of key before '=' */
};
static PebEnvIdxEnt *peb_env_idx = nullptr;
static size_t peb_env_idx_cap = 0;   /* power of 2 */
static const WCHAR *peb_env_idx_base = nullptr;
static ULONG_PTR peb_env_idx_ver = 0;
static bool peb_env_idx_valid = false;
static inline WCHAR env_fold(WCHAR c) { return tt_downcase16_hot(tt_upcase16_hot(c)); }   /* as tt_name_eq, which env_find sets by */
static inline uint32_t env_key_hash_w(const WCHAR *s, size_t n)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) {
        WCHAR c = env_fold(s[i]);
        h ^= (uint32_t)(c & 0xFFu); h *= 16777619u;
        h ^= (uint32_t)(c >> 8);    h *= 16777619u;
    }
    return h ? h : 1u;
}
static void peb_env_idx_rebuild_locked(const WCHAR *target, RTL_USER_PROCESS_PARAMETERS *pp, const WCHAR *buf, size_t chars)
{
    peb_env_idx_valid = false;
    void *ver = nullptr;
    if (!target || !pp || !buf || chars < 2 || !tt_peek_ptr(&pp->EnvironmentVersion, &ver)) return;
    size_t count = 0;
    for (size_t pos = 0; pos < chars && buf[pos]; ) {
        size_t len = 0;
        while (pos + len < chars && buf[pos + len]) len++;
        count++;
        pos += len + 1;
    }
    size_t cap = 16;
    while (cap < count * 2 + 1) cap <<= 1;
    if (cap > peb_env_idx_cap) {
        PebEnvIdxEnt *nt = (PebEnvIdxEnt *)malloc(cap * sizeof *nt);
        if (!nt) return;
        free(peb_env_idx);
        peb_env_idx = nt;
        peb_env_idx_cap = cap;
    }
    memset(peb_env_idx, 0, peb_env_idx_cap * sizeof *peb_env_idx);
    const size_t mask = peb_env_idx_cap - 1;
    for (size_t pos = 0; pos < chars && buf[pos]; ) {
        size_t len = 0;
        while (pos + len < chars && buf[pos + len]) len++;
        size_t eq = 1;
        while (eq < len && buf[pos + eq] != '=') eq++;
        if (eq < len) {
            uint32_t h = env_key_hash_w(buf + pos, eq);
            for (size_t slot = h & mask; ; slot = (slot + 1) & mask) {
                PebEnvIdxEnt &e = peb_env_idx[slot];
                if (!e.hash) {
                    e = { h, pos, eq };
                    break;
                }
                if (e.hash == h && e.key_len == eq) {
                    bool same = true;
                    for (size_t k = 0; k < eq; k++) {
                        if (env_fold(buf[e.key_off + k]) != env_fold(buf[pos + k])) { same = false; break; }
                    }
                    if (same) break;   /* first occurrence wins */
                }
            }
        }
        pos += len + 1;
    }
    peb_env_idx_base = target;
    peb_env_idx_ver = (ULONG_PTR)ver;
    peb_env_idx_valid = true;
}
static constexpr unsigned PEB_ENV_RETIRED_N = 16;
static void *peb_env_retired[PEB_ENV_RETIRED_N];
static unsigned peb_env_retired_idx;

extern int tt_wtf8_to_utf16(const char *s, int slen, WCHAR *out, int outlen);   /* process.cpp: as tt_u2w */
/* tt_env[] as a double-NUL-terminated UTF-16 block of *chars characters in buf, which is reallocated; NULL: out of memory,
 * buf stays (caller holds tt_env_lock). Converted once: no text has more UTF-16 characters than UTF-8 bytes. */
static WCHAR *env_block_w_fill_locked(WCHAR *buf, size_t *chars)
{
    size_t cap = 2;
    for (int i = 0; i < tt_env_n; i++) {
        size_t slen = strlen(tt_env[i]), need = 0;
        if (slen >= (size_t)INT_MAX || !tt::checked_add(slen, (size_t)1u, &need) || !tt::checked_add(cap, need, &cap))
            return NULL;
    }
    size_t bytes = 0;
    if (!tt::checked_mul(cap, sizeof(WCHAR), &bytes)) return NULL;
    WCHAR *w = (WCHAR *)realloc(buf, bytes), *p = w;
    if (!w) return NULL;
    for (int i = 0; i < tt_env_n; i++) {
        size_t rem = cap - (size_t)(p - w);
        int out_cap = rem > (size_t)INT_MAX ? INT_MAX : (int)rem;
        int l = tt_wtf8_to_utf16(tt_env[i], (int)strlen(tt_env[i]) + 1, p, out_cap);
        if (l > 0) p += l;
    }
    *p++ = 0;
    if (!tt_env_n) *p++ = 0;
    *chars = (size_t)(p - w);
    return w;
}

/* The same as a new block on the process heap */
static WCHAR *env_block_w_locked(void)
{
    size_t chars = 0, bytes = 0;
    WCHAR *b = env_block_w_fill_locked(NULL, &chars);
    WCHAR *w = (b && tt::checked_mul(chars, sizeof(WCHAR), &bytes)) ? (WCHAR *)tt_heap_alloc(bytes, false) : NULL;
    if (w) memcpy(w, b, bytes);
    free(b);
    return w;
}

/* The program may have replaced or protected the parameters: read and written with tt_peek_* and tt_poke, since a fault under
 * env_rwlock ends the process */
static RTL_USER_PROCESS_PARAMETERS *peb_params_locked(void)
{
    void *pp;
    return tt_peb && tt_peek_ptr(tt_peb + PEB_ProcessParameters, &pp) ? (RTL_USER_PROCESS_PARAMETERS *)pp : NULL;
}
static void peb_env_changed_locked(RTL_USER_PROCESS_PARAMETERS *pp)
{
    void *v;
    if (tt_peek_ptr(&pp->EnvironmentVersion, &v)) tt_poke<true>(&pp->EnvironmentVersion, (ULONG_PTR)v + 1);
#if !TT_64
    tt_process::peb64_params_sync_env();
#endif
}

/* Refresh PEB->ProcessParameters->Environment and EnvironmentSize (caller holds tt_env_lock).
 * When the current process-heap block already fits the updated environment (e.g. removing or
 * shortening a variable), update it in place without shrinking (Win11 26100, ntdll:env:639-643).
 * Otherwise allocate an exact-sized process-heap block and retire the previous one through a bounded ring;
 * returns any evicted retired block for env_free_evict() AFTER releasing tt_env_lock.
 * *fault: the update fits, but the program made the block unwritable: it stays as it is (Win11 26100, run6
 * sweep119 envprot.readonly.Set: C0000005 in the program, for the caller to raise off the locks). */
static void *peb_env_sync_locked(bool *fault = nullptr)
{
    if (!peb_env_active) return NULL;
    RTL_USER_PROCESS_PARAMETERS *pp = peb_params_locked();
    void *old, *osz;
    if (!pp || !tt_peek_ptr(&pp->Environment, &old) || !tt_peek_ptr(&pp->EnvironmentSize, &osz)) return NULL;
    size_t chars;
    WCHAR *b = env_block_w_fill_locked(peb_env_written, &chars);
    peb_env_written_n = b ? chars : 0;
    if (!b) return NULL;
    peb_env_written = b;
    SIZE_T old_sz = (SIZE_T)osz, bytes = chars * sizeof(WCHAR);
    if (fault && old && old_sz >= bytes && !tt_mem_writable(old, bytes)) {
        *fault = true;
        peb_env_written_n = 0;   /* (the next set reads the block again) */
        peb_env_idx_valid = false;
        return NULL;
    }
    if (old && old_sz >= bytes && tt_heap_size(old) == old_sz && tt_poke_copy(old, b, bytes)) {
        peb_env_changed_locked(pp);
        peb_env_idx_rebuild_locked((const WCHAR *)old, pp, b, chars);
        return NULL;
    }
    WCHAR *w = (WCHAR *)tt_heap_alloc(bytes, false);
    if (!w || !tt_poke_copy(w, b, bytes)) return NULL;
    if (bytes <= old_sz) tt_poke<true>(&pp->EnvironmentSize, (ULONG_PTR)bytes);
    if (!tt_poke<true>(&pp->Environment, (void *)w)) return w;
    if (bytes > old_sz) tt_poke<true>(&pp->EnvironmentSize, (ULONG_PTR)bytes);
    peb_env_changed_locked(pp);
    peb_env_idx_rebuild_locked(w, pp, b, chars);
    void *evict = NULL;
    if (old) {
        evict = peb_env_retired[peb_env_retired_idx];
        peb_env_retired[peb_env_retired_idx] = old;
        peb_env_retired_idx = (peb_env_retired_idx + 1u) & (PEB_ENV_RETIRED_N - 1u);
    }
    return evict;
}

void tt_process::env_free_evict(void *evict)
{
    const size_t n = evict ? tt_heap_size(evict) : (size_t)-1, head = 2 * sizeof(size_t);
    /* (a block the program protected stays allocated: freeing writes to it, under the heap's lock) */
    if (n != (size_t)-1 && tt_mem_writable((uint8_t *)evict - head, head + n)) tt_heap_free(evict);
}

void tt_process::peb_env_sync(void)
{
    void *evict;
    {
        tt::SysvScopedLock ml(tt_env_lock);
        tt::ScopedFastWrLock wl(env_rwlock);
        peb_env_active = true;
        evict = peb_env_sync_locked();
    }
    env_free_evict(evict);
}

/* The strings of the program's block ("NAME=value\0...\0\0") in UTF-8, of equal names the last; *end is the closing 0. Another
 * thread may change the block meanwhile, so there is one pass, and only our copies of the strings are looked into. A string
 * without a '=' after its first character is left out, with strict ERROR_INVALID_PARAMETER. */
static DWORD env_block_read(const WCHAR *env, bool strict, char ***out, int *out_n, const WCHAR **end)
{
    int n = 0, room = 64;
    char **arr = (char **)malloc((size_t)room * sizeof(char *));
    DWORD err = arr ? 0 : ERROR_NOT_ENOUGH_MEMORY;
    while (!err) {
        const size_t len = tt_wcslen(env);
        char *e = tt_w2u(env, (int)len);
        if (!e) { err = ERROR_NOT_ENOUGH_MEMORY; break; }
        if (!*e) { free(e); break; }
        env += len + 1;
        char *eq = strchr(e + 1, '=');
        if (!eq) {
            free(e);
            if (strict) err = ERROR_INVALID_PARAMETER;
            continue;
        }
        size_t nl = (size_t)(eq - e);
        int i = 0;
        while (i < n && (strncasecmp(arr[i], e, nl) || arr[i][nl] != '=')) i++;
        if (i < n) { free(arr[i]); arr[i] = e; continue; }
        if (n + 1 == room) {
            char **more = (char **)realloc(arr, (size_t)(room *= 2) * sizeof(char *));
            if (!more) { free(e); err = ERROR_NOT_ENOUGH_MEMORY; break; }
            arr = more;
        }
        arr[n++] = e;
    }
    if (err) {
        for (int i = 0; i < n; i++) free(arr[i]);
        free(arr);
        return err;
    }
    arr[n] = NULL;
    *out = arr; *out_n = n; *end = env;
    return 0;
}

/* Adopt caller-provided environment block directly as PEB->ProcessParameters->Environment (RtlSetCurrentEnvironment). */
bool tt_env_adopt_peb_block(WCHAR *env, WCHAR **old_out)
{
    char **next = NULL;
    int next_n = 0;
    const WCHAR *end = NULL;
    if (env_block_read(env, false, &next, &next_n, &end)) return false;
    const size_t env_chars = std::max<size_t>((size_t)(end - env) + 1, 2);

    size_t hsz = tt_heap_size(env);
    SIZE_T env_sz = hsz != (size_t)-1 ? (SIZE_T)hsz : (SIZE_T)(env_chars * sizeof(WCHAR));
    void *to_free = NULL;
    char **old_arr = NULL;
    int old_n = 0;
    WCHAR *prev_peb = NULL;
    bool done;
    {
        tt::SysvScopedLock ml(tt_env_lock);
        tt::ScopedFastWrLock wl(env_rwlock);
        RTL_USER_PROCESS_PARAMETERS *pp = peb_params_locked();
        void *prev = NULL;
        done = !pp || (tt_peek_ptr(&pp->Environment, &prev) && tt_poke<true>(&pp->Environment, (void *)env));
        if (done && pp) {
            prev_peb = (WCHAR *)prev;
            tt_poke<true>(&pp->EnvironmentSize, (ULONG_PTR)env_sz);
            peb_env_changed_locked(pp);
        }
        old_arr = done ? tt_env : next;
        old_n = done ? tt_env_n : next_n;
        if (done) {
            tt_env = next;
            tt_env_n = next_n;
            peb_env_written_n = 0;
            peb_env_idx_valid = false;
            env_gen_bump();
        }
        for (unsigned i = 0; done && i < PEB_ENV_RETIRED_N; i++)
            if (peb_env_retired[i] == (void *)env) peb_env_retired[i] = NULL;
        if (!old_out && prev_peb && prev_peb != env) {
            for (unsigned i = 0; i < PEB_ENV_RETIRED_N; i++)
                if (peb_env_retired[i] == (void *)prev_peb) peb_env_retired[i] = NULL;
            to_free = prev_peb;
        }
    }
    if (old_out && done) *old_out = prev_peb;
    tt_process::env_free_evict(to_free);
    for (int i = 0; i < old_n; i++) free(old_arr[i]);
    free(old_arr);
    return done;
}

int tt_process::env_find(const char *name, size_t nl)
{
    for (int i = 0; i < tt_env_n; i++)
        if (!strncasecmp(tt_env[i], name, nl) && tt_env[i][nl] == '=') return i;
    /* a name with other letters than ASCII: Windows' case mapping */
    for (size_t k = 0; k < nl; k++) {
        if ((signed char)name[k] >= 0) continue;
        for (int i = 0; i < tt_env_n; i++)
            if (tt_env[i][0])
                if (const char *eq = strchr(tt_env[i] + 1, '='); eq && tt_name_eq(tt_env[i], (size_t)(eq - tt_env[i]), name, nl)) return i;
        break;
    }
    return -1;
}

static bool peb_env_snapshot_locked(tt::TryBuf &out);
static const WCHAR *peb_env_ptr_locked(void);

/* Fault-safe in-place compare of live guest WCHARs p[0..n) against host reference ref[0..n). */
static WINAPI TT_NOSP __attribute__((noinline)) bool peb_env_range_eq_locked(const WCHAR *p, const WCHAR *ref, size_t n)
{
    if (!n) return true;
    if (!p || !ref) return false;
    size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        int64_t a;
        uint64_t b;
        if (!tt_peek_i64(p + i, &a)) return false;
        memcpy(&b, ref + i, 8);
        if ((uint64_t)a != b) return false;
    }
    for (; i < n; i++) {
        uint16_t a;
        if (!tt_peek_u16(p + i, &a) || a != ref[i]) return false;
    }
    return true;
}
/* the PEB block still is what tt_env was written to it as */
static bool peb_env_untouched_locked(void)
{
    const WCHAR *p = peb_env_ptr_locked();
    return p && peb_env_written_n != 0 && peb_env_range_eq_locked(p, peb_env_written, peb_env_written_n);
}
/* tt_env from the live PEB block, before a change: what the program wrote there itself stays (bug: SetEnvironmentVariable
 * rebuilt the block from tt_env and undid it). false: the block is unreadable, tt_env stays as it is. */
static bool env_import_peb_wrlocked(void)
{
    tt::TryBuf snap;
    if (!peb_env_active || peb_env_untouched_locked()) return true;
    if (!peb_env_snapshot_locked(snap)) return !peb_env_ptr_locked();
    const WCHAR *base = (const WCHAR *)snap.data();
    int n = 0, k = 0;
    for (const WCHAR *p = base; *p; p += tt_wcslen(p) + 1) n++;
    char **next = (char **)calloc((size_t)n + 1, sizeof *next);
    if (!next) return true;
    for (const WCHAR *p = base; *p; p += tt_wcslen(p) + 1) {
        char *e = tt_w2u(p, -1);
        if (!e) {   /* (out of memory) */
            while (k) free(next[--k]);
            free(next);
            return true;
        }
        if (strchr(e + 1, '=')) next[k++] = e;
        else free(e);   /* (no variable) */
    }
    for (int i = 0; i < tt_env_n; i++) free(tt_env[i]);
    free(tt_env);
    tt_env = next;
    tt_env_n = k;
    env_gen_bump();
    return true;
}
/* *fault: the program cannot write or read its block; nothing changed */
static void *env_set_wrlocked(const char *name, size_t nl, const char *value, bool *fault)
{
    if (!env_import_peb_wrlocked()) { *fault = true; return NULL; }
    int i = tt_process::env_find(name, nl);
    if (!value) {
        if (i < 0) return NULL;
        /* the first one only, the order stays: a block the program made may have the name twice (Win11 26100, run6 sweep119 envdup) */
        free(tt_env[i]);
        memmove(tt_env + i, tt_env + i + 1, (size_t)(--tt_env_n - i) * sizeof *tt_env);
    } else {
        char *e = (char *)malloc(nl + strlen(value) + 2);
        if (!e) return NULL;
        sprintf(e, "%.*s=%s", (int)nl, name, value);
        if (i >= 0) { free(tt_env[i]); tt_env[i] = e; }
        else {
            char **tmp = (char **)realloc(tt_env, sizeof(char *) * (tt_env_n + 2));
            if (!tmp) { free(e); return NULL; }
            tt_env = tmp;
            tt_env[tt_env_n++] = e;
            tt_env[tt_env_n] = NULL;
        }
    }
    env_gen_bump();
    void *evict = peb_env_sync_locked(fault);
    if (*fault) env_import_peb_wrlocked();   /* tt_env back to what the block has */
    return evict;
}
static bool env_set(const char *name, const char *value)
{
    if (!name) return true;
    void *evict;
    bool fault = false;
    {
        tt::SysvScopedLock ml(tt_env_lock);
        tt::ScopedFastWrLock wl(env_rwlock);
        evict = env_set_wrlocked(name, strlen(name), value, &fault);
    }
    tt_process::env_free_evict(evict);
    return !fault;
}
void tt_env_set(const char *name, const char *value) { env_set(name, value); }
void *tt_process::env_set_locked(const char *name, size_t nl, const char *value)
{
    tt::ScopedFastWrLock wl(env_rwlock);
    bool fault = false;
    return env_set_wrlocked(name, nl, value, &fault);
}

static WINAPI bool peb_env_get_w_sbo_locked(const WCHAR *name, size_t nl, WCHAR **val_out, WCHAR *sbuf, size_t scap, size_t *len_out);

/* returns malloc'd copy or NULL; reads live PEB->ProcessParameters->Environment first */
char *tt_env_get(const char *name)
{
    if (!name) return NULL;
    WCHAR kstack[128], vstack[256];
    WCHAR *nw_heap = NULL, *nw = NULL, *vw = NULL;
    size_t nlen = 0, vlen = 0;
    bool ascii = true;
    for (; name[nlen]; nlen++) {
        unsigned char c = (unsigned char)name[nlen];
        if (c >= 0x80 || nlen >= 128) { ascii = false; break; }
        kstack[nlen] = (WCHAR)c;
    }
    if (ascii) {
        nw = kstack;
    } else {
        nw_heap = tt_u2w(name, -1);
        nw = nw_heap;
        if (nw) nlen = tt_wcslen(nw);
    }
    bool from_peb = false;
    {
        tt::ScopedFastRdLock rl(env_rwlock);
        if (nw) from_peb = peb_env_get_w_sbo_locked(nw, nlen, &vw, vstack, 256, &vlen);
        if (!from_peb) {
            size_t slen = ascii ? nlen : strlen(name);
            int i = env_find(name, slen);
            char *r = i >= 0 ? strdup(tt_env[i] + slen + 1) : NULL;
            free(nw_heap);
            return r;
        }
    }
    free(nw_heap);
    if (!vw) return NULL;
    char *u = tt_w2u(vw, (int)vlen);
    if (vw != vstack) free(vw);
    return u;
}

/* one argument onto the command line so that the C runtime and CommandLineToArgvW give it back: quoted when empty
 * or with a blank or a quote; backslashes doubled before a quote and before the closing quote (bug: only the quote
 * was escaped, so "C:\my dir\" ended in a literal quote and swallowed the next argument, and a\"b lost its
 * backslash) */
void tt_append_arg(char **cl, size_t *len, const char *a)
{
    bool quote = !*a || strpbrk(a, " \t\"");
    size_t need = *len + strlen(a) * 2 + 4;
    char *tmp = (char *)realloc(*cl, need);
    if (!tmp) return;
    *cl = tmp;
    char *o = *cl + *len;
    if (*len) *o++ = ' ';
    if (quote) *o++ = '"';
    for (const char *p = a;; p++) {
        size_t bs = 0;
        while (*p == '\\') { bs++; p++; }
        if (!*p) { for (size_t i = 0; i < (quote ? bs * 2 : bs); i++) *o++ = '\\'; break; }
        if (*p == '"') bs = bs * 2 + 1;
        for (size_t i = 0; i < bs; i++) *o++ = '\\';
        *o++ = *p;
    }
    if (quote) *o++ = '"';
    *o = 0;
    *len = o - *cl;
}

/* process start without memory for the command line or the environment: the program cannot run (on Windows its
 * creation fails), so say why and stop instead of crashing on a NULL argv or command line later */
template <class T> static T *start_need(T *p)
{
    if (!p) { tt_log("out of memory at process start\n"); abort(); }
    return p;
}
/* argv by the MSVC CRT's rules: 2n backslashes + quote -> n backslashes and a quote toggle,
 * 2n+1 backslashes + quote -> n backslashes and a literal quote, "" inside quotes -> a quote */
static void split_command_line(const char *cl)
{
    std::vector<char *> out;
    const char *p = cl;
    for (;;) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        std::string a; bool q = false;
        while (*p && (q || (*p != ' ' && *p != '\t'))) {
            size_t bs = 0; while (p[bs] == '\\') bs++;
            if (p[bs] == '"') {
                a.append(bs / 2, '\\');
                if (bs & 1) { a += '"'; p += bs + 1; continue; }
                p += bs;
                if (q && p[1] == '"') { a += '"'; p += 2; continue; }
                q = !q; p++;
                continue;
            }
            if (bs) { a.append(bs, '\\'); p += bs; continue; }
            a += *p++;
        }
        out.push_back(start_need(strdup(a.c_str())));
    }
    tt_argc = (int)out.size();
    tt_argv = (char **)start_need(calloc(out.size() + 1, sizeof(char *)));
    for (size_t i = 0; i < out.size(); i++) tt_argv[i] = out[i];
}
/* The variables WOW64 gives a process of its own bitness, whatever the parent passed (Windows sets them at
 * process start): a 32-bit program sees ProgramFiles and CommonProgramFiles in Program Files (x86) and
 * PROCESSOR_ARCHITECTURE x86 with PROCESSOR_ARCHITEW6432 AMD64; a 64-bit one the 64-bit folders and AMD64.
 * ProgramW6432, CommonProgramW6432 and the (x86) names are the same for both. 32-bit installers put their
 * files where these point (EdgeUpdate in Program Files (x86)\Microsoft). */
/* TITANIA_SERVICE: the SCM names the service a process runs (src/services.cpp). Taken out of the environment at
 * process start, so the service's children (a user-session program from CreateProcessAsUser) are not services:
 * StartServiceCtrlDispatcher fails there as on Windows (review 133 R1). Session 0 is apart (tt_session0): a service's
 * child keeps session 0 unless CreateProcessAsUser gives it a console-session token (spawn.cpp TT_SPAWN_SESSION0);
 * WTSQueryUserToken works in every session-0 process (LocalSystem's SeTcbPrivilege). */
const char *tt_service_name;
bool tt_session0;
/* either order with peb_init(): it writes tt_session_id() itself */
static void prefix_live_session0(void);
void tt_session0_enter(void)
{
    tt_session0 = true;
    extern void tt_token_refresh_elevation(void);
    if (!tt_spawn_info || !(tt_spawn_info->flags & TT_SPAWN_HAS_TOKEN) || !tt_spawn_info->token_size) tt_token_refresh_elevation();   /* (a token from the creator stays) */
    prefix_live_session0();
    if (tt_peb) { ULONG id = 0; memcpy(tt_peb + PEB_SessionId, &id, sizeof id); }
#if !TT_64
    tt_peb64_store_u32(PEB64_SessionId, 0u);
#endif
}
static void service_marker(void)
{
    free((void *)tt_service_name);
    char *v = tt_env_get("TITANIA_SERVICE");
    tt_service_name = v && *v ? v : nullptr;
    if (!tt_service_name) free(v);
    else tt_session0_enter();
    tt_env_set("TITANIA_SERVICE", nullptr);
    { extern void tt_unix_env_unset(const char *name); tt_unix_env_unset("TITANIA_SERVICE"); }
}
/* The variables the system itself sets, for a program of this bitness: for the first process (below) and CreateEnvironmentBlock,
 * whose caller may have been started without them. PROCESSOR_IDENTIFIER, PROCESSOR_LEVEL, PROCESSOR_REVISION: Windows' system
 * environment, the CPU as the registry's CentralProcessor Identifier and GetSystemInfo's wProcessorLevel/wProcessorRevision give it
 * ("AMD64 Family 25 Model 97 Stepping 2, AuthenticAMD", "25", "6102"; bug: absent, so programs reading them saw no CPU) */
std::vector<std::pair<const char *, std::string>> tt_system_environment(void)
{
    const bool w32 = sizeof(void *) == 4;
    unsigned a = 0, b = 0, c = 0, d = 0;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0), "c"(0));
    char vendor[13]; memcpy(vendor, &b, 4); memcpy(vendor + 4, &d, 4); memcpy(vendor + 8, &c, 4); vendor[12] = 0;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1), "c"(0));
    unsigned family = (a >> 8) & 0xF, model = (a >> 4) & 0xF;
    if (family == 0xF) family += (a >> 20) & 0xFF;
    if (family >= 6) model |= ((a >> 16) & 0xF) << 4;
    char revision[16];
    snprintf(revision, sizeof revision, "%04x", (model << 8 | (a & 0xF)) & 0xFFFF);
    std::vector<std::pair<const char *, std::string>> v = {
        { "NUMBER_OF_PROCESSORS", std::to_string(tt_ncpus()) },
        { "ProgramFiles", w32 ? "C:\\Program Files (x86)" : "C:\\Program Files" },
        { "CommonProgramFiles", w32 ? "C:\\Program Files (x86)\\Common Files" : "C:\\Program Files\\Common Files" },
        { "ProgramFiles(x86)", "C:\\Program Files (x86)" },
        { "CommonProgramFiles(x86)", "C:\\Program Files (x86)\\Common Files" },
        { "ProgramW6432", "C:\\Program Files" },
        { "CommonProgramW6432", "C:\\Program Files\\Common Files" },
        { "PROCESSOR_ARCHITECTURE", w32 ? "x86" : "AMD64" },
        { "PROCESSOR_IDENTIFIER", tt_fp::cpu_identifier() + ", " + vendor },
        { "PROCESSOR_LEVEL", std::to_string(family) },
        { "PROCESSOR_REVISION", revision },
    };
    if (w32) v.insert(v.begin() + 8, { "PROCESSOR_ARCHITEW6432", "AMD64" });
    return v;
}
static void system_environment(void)
{
    service_marker();
    tt_env_set("PROCESSOR_ARCHITEW6432", nullptr);
    for (const auto &v : tt_system_environment()) tt_env_set(v.first, v.second.c_str());
}
/* A child has its parent's block as it is (Win11 26100, win-26100-q1440 sweep380: a block of one variable stays one; bug: 11 were
 * added), but for the names that mean something else to a program of the other bitness. They come from the block too, not from the
 * system: with ProgramFiles=C:\Wrong and no ProgramFiles(x86) a 32-bit child keeps C:\Wrong (own-tests/run5, shelldefaults.c:792) */
static void wow64_child_environment(void)
{
    auto take = [](const char *to, const char *from) { char *v = tt_env_get(from); if (v) tt_env_set(to, v); free(v); };
#if TT_64
    take("ProgramFiles", "ProgramW6432"); take("CommonProgramFiles", "CommonProgramW6432");
    take("PROCESSOR_ARCHITECTURE", "PROCESSOR_ARCHITEW6432"); tt_env_set("PROCESSOR_ARCHITEW6432", nullptr);
#else
    take("ProgramFiles", "ProgramFiles(x86)"); take("CommonProgramFiles", "CommonProgramFiles(x86)");
    char *cpu = tt_env_get("PROCESSOR_ARCHITECTURE"), *native = tt_env_get("PROCESSOR_ARCHITEW6432");
    if (cpu) tt_env_set("PROCESSOR_ARCHITECTURE", "x86");
    if (cpu && !native) tt_env_set("PROCESSOR_ARCHITEW6432", "AMD64");
    free(cpu); free(native);
#endif
}
/* a process started by CreateProcess: the parent's environment block replaces the host's, and the
 * command line is exactly what the parent passed. A service the SCM starts (its block names it: TITANIA_SERVICE,
 * src/services.cpp) keeps the system environment instead, as services.exe gives it on Windows: the defaults
 * here, then HKLM's variables (tt_registry_environment), none of the caller's (review 162 M4) */
bool tt_process::spawn_service = false;
static void spawn_environment(void)
{
    const BYTE *base = (const BYTE *)tt_spawn_info;
    const WCHAR *e = (const WCHAR *)(base + tt_spawn_info->env_off), *end = e + tt_spawn_info->env_chars;
    static const char16_t svc[] = u"TITANIA_SERVICE=";
    for (const WCHAR *p = e; p < end && *p; p += tt_wcslen(p) + 1)
        if (end - p > 16 && !memcmp(p, svc, sizeof svc - 2)) {
            char *v = tt_w2u(p + 16, -1);
            tt_env_set("TITANIA_SERVICE", v);
            free(v);
            spawn_service = true;
        }
    if (spawn_service) e = end;
    else {
        tt::SysvScopedLock ml(tt_env_lock);
        tt::ScopedFastWrLock wl(env_rwlock);
        for (int i = 0; i < tt_env_n; i++) free(tt_env[i]);
        tt_env_n = 0;
        if (tt_env) tt_env[0] = NULL;
    }
    while (e < end && *e) {
        size_t n = tt_wcslen(e);
        char *kv = start_need(tt_w2u(e, (int)n)), *eq = strchr(kv + 1, '=');   /* "=C:=C:\x" entries start with '=' */
        if (eq) { *eq = 0; tt_env_set(kv, eq + 1); }
        free(kv);
        e += n + 1;
    }
    const WCHAR *c = (const WCHAR *)(base + tt_spawn_info->cmdline_off);
    tt_cmdline_w = (WCHAR *)start_need(malloc((tt_spawn_info->cmdline_chars + 1) * 2));
    memcpy(tt_cmdline_w, c, (tt_spawn_info->cmdline_chars + 1) * 2);
    tt_cmdline_a = start_need(tt_w2u(tt_cmdline_w, -1));
    split_command_line(tt_cmdline_a);
    if (spawn_service) system_environment(); else { service_marker(); wow64_child_environment(); }
}

/* Host variables that stay in the Linux environment only (the runtime and in-process host code read them with
 * getenv, children inherit them) and never reach the Windows environment block (audit 7.1). Only what is Unix-only
 * and of no use to a Windows program: Unix paths a cross-platform runtime would take for its own (HOME: Python,
 * Git, Node, CMake build "\home\user\..." on the current drive; TMPDIR: Python's tempfile, Perl and libarchive take it
 * before TEMP, and "/tmp" is no absolute Windows path (libarchive's NOABSOLUTEPATHS let it through); PWD disagrees with GetCurrentDirectory;
 * XDG_CONFIG_HOME, SSH_AUTH_SOCK), shell state, the host's login (USER/LOGNAME: Python's getpass prefers them over
 * USERNAME), the display/session plumbing, the dynamic linker's settings, and what Wine/Proton hide too (HOME, PWD,
 * QT_*: QT_QPA_PLATFORM=wayland stops a Windows Qt launcher; VK_*: the host loader's ICD/layer paths), and Wine's own
 * settings (WINE*: WINEPREFIX, WINESERVER, WINELOADER and WINEDLLPATH name Unix paths, Lutris and Bottles set WINEDEBUG,
 * WINEESYNC, WINE_LARGE_ADDRESS_AWARE: no Windows-side reader, Titania's runtime reads them with getenv, and a program
 * that looks for them finds Wine; topic 255). Kept: every
 * Windows-side consumer's settings (SteamAppId, STEAM_COMPAT_*, DXVK_*, VKD3D_*, PROTON_*, SDL_*, MANGOHUD,
 * __GL_*, RADV_*, ...) and what Windows ports use as well (LANG, LC_*, TERM, EDITOR, PYTHON*, GTK_THEME). The GTK/GIO
 * module and schema paths, XMODIFIERS and systemd's per-unit ids are host-only too. TITANIA_WINENV_<NAME>=v gives a
 * Windows program <NAME>=v all the same (tt_init_environment). */
bool tt_env_host_only(const char *e)
{
    static const char *const names[] = { "HOME", "TMPDIR", "PWD", "OLDPWD", "SHLVL", "_", "SHELL", "USER", "LOGNAME", "MAIL",
                                         "LS_COLORS", "DISPLAY", "XAUTHORITY", "SESSION_MANAGER", "DESKTOP_SESSION",
                                         "GDMSESSION", "GTK_MODULES", "GTK_PATH", "GIO_EXTRA_MODULES", "GSETTINGS_SCHEMA_DIR",
                                         "XMODIFIERS", "INVOCATION_ID", "JOURNAL_STREAM", "MANAGERPID", "SYSTEMD_EXEC_PID",
                                         "RES_OPTIONS", "allow_glsl_extension_directive_midshader" /* main()'s host defaults */ };
    static const char *const prefixes[] = { "LD_", "XDG_", "DBUS_", "WAYLAND_", "QT_", "VK_", "SSH_", "KDE_",
                                            "GNOME_", "XCURSOR_", "WINE" };
    const char *eq = strchr(e, '=');
    if (!eq) return false;
    size_t n = (size_t)(eq - e);
    for (const char *v : names) if (strlen(v) == n && !memcmp(e, v, n)) return true;
    for (const char *p : prefixes) if (!strncmp(e, p, strlen(p))) return true;
    /* driver choices made for native Linux programs (SDL_VIDEODRIVER=wayland: a Windows SDL fails SDL_Init; GDK_BACKEND=x11):
     * dropped unless the list names a driver Windows has */
    static const char *const drivers[] = { "SDL_VIDEODRIVER", "SDL_VIDEO_DRIVER", "SDL_AUDIODRIVER", "SDL_AUDIO_DRIVER", "GDK_BACKEND" };
    static const char *const win_drivers[] = { "windows", "win32", "wasapi", "directsound", "winmm", "dummy", "offscreen", "disk", "*" };
    for (const char *v : drivers) {
        if (strlen(v) != n || memcmp(e, v, n)) continue;
        for (const char *t = eq + 1; *t;) {
            size_t l = strcspn(t, ",");
            for (const char *w : win_drivers) if (strlen(w) == l && !strncasecmp(t, w, l)) return false;
            t += l; if (*t) t++;
        }
        return true;
    }
    return false;
}
static bool session_env_skip(const char *e)
{
    static const char *const skip[] = {
        "TITANIA_SPAWN_FD=", "TITANIA_SPAWN_EXE_FD=", "TITANIA_ORIG_LAUNCHER_HOST=",
        "TITANIA_LANDLOCK_INHERITED=", "XDG_ACTIVATION_TOKEN=", "TITANIA_RAW_ARGS=",
        "TITANIA_SERVICES_ENV=", "TITANIA_SERVICE=", "TITANIA_SERVICE_LOCKFD=",
        "TITANIA_BOOT_SERVICES=", "TITANIA_SESSION_START=", "TITANIA_USER_REG_ENV=",
    };
    for (const char *p : skip) if (!strncmp(e, p, strlen(p))) return true;
    return false;
}
/* Snapshot a top-level Session-1 process's host environment into <run_dir>/session-env (0600, atomic replace)
 * so Session-0 -> Session-1 spawns (e.g. EABackgroundService -> explorer.exe -Embedding -> EADesktop.exe)
 * can restore Steam/Proton/DXVK/VKD3D/user vars stripped by services.exe. */
static void session_env_snapshot(void)
{
    if (tt_session0 || tt_service_name || getenv("TITANIA_SERVICES_ENV") || getenv("TITANIA_SERVICE_LOCKFD")) return;
    const char *rdir = tt_prefix_run_dir();
    if (!rdir || !*rdir) return;
    extern char **environ;
    std::string data;
    for (char **e = environ; e && *e; e++) {
        if (!**e || !strchr(*e, '=') || session_env_skip(*e)) continue;
        data.append(*e, strlen(*e) + 1);
    }
    std::string dst = std::string(rdir) + "/session-env";
    tt_write_file_atomic(dst.c_str(), data.data(), data.size(), 0600, false);
}
std::vector<std::string> tt_session_env_load(void)
{
    std::vector<std::string> out;
    const char *rdir = tt_prefix_run_dir();
    if (!rdir || !*rdir) return out;
    std::string path = std::string(rdir) + "/session-env";
    int fd;
    do { fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return out;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) { close(fd); return out; }
    std::string raw;
    char buf[4096];
    for (;;) {
        ssize_t r = read(fd, buf, sizeof buf);
        if (r < 0) { if (errno == EINTR) continue; raw.clear(); break; }
        if (r == 0) break;
        raw.append(buf, (size_t)r);
    }
    close(fd);
    for (size_t i = 0; i < raw.size(); ) {
        size_t end = raw.find('\0', i);
        if (end == std::string::npos) end = raw.size();
        if (end > i) {
            const char *s = raw.c_str() + i;
            if (strchr(s, '=') && !session_env_skip(s)) out.emplace_back(s, end - i);
        }
        i = end + 1;
    }
    return out;
}
void tt_init_environment(int argc, char **argv, const char *exe_unix)
{
    prefix_init(false);   /* tt_fonts_dir_sync deferred to win_main_thread after TEB/PEB/EAC dlopen (avoids pre-TEB libfontconfig dlopen) */
    { extern void tt_wl_take_startup_token(void); tt_wl_take_startup_token(); }   /* the launcher's focus permission, used once */
    tt_dll_path = getenv("TITANIA_DLL_PATH");
    extern char **environ;
    const char *te = getenv("TITANIA_TEST_ENV");
    const bool test_env = te && !strcmp(te, "1");
    std::vector<const char *> winenv;
    for (char **e = environ; *e; e++) {
        /* TZ names the host's zone in POSIX/tzdata form ("Europe/Berlin"); Windows programs see that zone
         * through GetTimeZoneInformation, and the CRT would misread the host form as "Eur" at UTC+0 */
        if (!strncmp(*e, "PATH=", 5) || !strncmp(*e, "TEMP=", 5) || !strncmp(*e, "TMP=", 4) || !strncmp(*e, "TZ=", 3)) continue;
        /* TITANIA_WINENV_<NAME>=v: <NAME>=v for the Windows program, also for a filtered name (QT_SCALE_FACTOR, HOME,
         * VK_LOADER_DEBUG); set after the defaults below, so it wins over them and over the host's <NAME> */
        if (!strncmp(*e, "TITANIA_WINENV_", 15) && (*e)[15] && (*e)[15] != '=') winenv.push_back(*e + 15);
        /* Titania's own settings stay in the Linux environment (children inherit that; the runtime reads them with
         * getenv): a Windows program never sees them (bug: GetEnvironmentStrings listed TITANIA_PREFIX, TITANIA_DLL_PATH, ...).
         * TITANIA_SERVICE is the exception: service_marker takes it out of the block right away. The test runner's
         * TITANIA_TEST_ENV=1 keeps them (the tests read their settings with GetEnvironmentVariable). */
        if (!strncmp(*e, "TITANIA_", 8) && strncmp(*e, "TITANIA_SERVICE=", 16) && !test_env) continue;
        /* the test runner's TITANIA_TEST_ENV=1 keeps these too (tests look for WAYLAND_DISPLAY, XDG_RUNTIME_DIR) */
        if (!test_env && tt_env_host_only(*e)) continue;
        char *eq = strchr(*e, '=');
        if (!eq) continue;
        char name[256]; snprintf(name, sizeof name, "%.*s", (int)(eq - *e), *e);
        tt_env_set(name, eq + 1);
    }
    char buf[PATH_MAX];
    const char *u = user_name();
    tt_env_set("SystemRoot", "C:\\windows"); tt_env_set("windir", "C:\\windows"); tt_env_set("SystemDrive", "C:");
    tt_env_set("PATH", "C:\\windows\\system32;C:\\windows");
    tt_env_set("PATHEXT", ".COM;.EXE;.BAT;.CMD");
    tt_env_set("ComSpec", "C:\\windows\\system32\\cmd.exe");
    tt_env_set("OS", "Windows_NT");
    system_environment();
    tt_env_set("ProgramData", "C:\\ProgramData"); tt_env_set("ALLUSERSPROFILE", "C:\\ProgramData");
    tt_env_set("PUBLIC", "C:\\users\\Public");
    tt_env_set("USERNAME", u);   /* COMPUTERNAME and USERDOMAIN: win_main_thread, once the registry can be read */
    snprintf(buf, sizeof buf, "C:\\users\\%s", u); tt_env_set("USERPROFILE", buf);
    snprintf(buf, sizeof buf, "C:\\users\\%s\\AppData\\Roaming", u); tt_env_set("APPDATA", buf);
    snprintf(buf, sizeof buf, "C:\\users\\%s\\AppData\\Local", u); tt_env_set("LOCALAPPDATA", buf);
    snprintf(buf, sizeof buf, "C:\\users\\%s\\AppData\\Local\\Temp", u); tt_env_set("TEMP", buf); tt_env_set("TMP", buf);
    /* HOMEDRIVE + HOMEPATH: Windows always sets them; Git for Windows, Ruby, MSYS take them when HOME is not set */
    tt_env_set("HOMEDRIVE", "C:");
    snprintf(buf, sizeof buf, "\\users\\%s", u); tt_env_set("HOMEPATH", buf);
    for (const char *w : winenv) {   /* a CreateProcess child gets its parent's block instead (spawn_environment) */
        const char *eq = strchr(w, '=');
        if (!eq) continue;
        std::string name(w, (size_t)(eq - w));
        tt_env_set(name.c_str(), eq + 1);
    }

    if (tt_spawn_info) { spawn_environment(); return; }
    session_env_snapshot();

    /* titania --open of a .lnk: the shortcut's arguments verbatim, as Windows passes them */
    if (const char *raw = getenv("TITANIA_RAW_ARGS")) {
        char *w = start_need(tt_unix_to_win(exe_unix));
        size_t len = 0;
        tt_append_arg(&tt_cmdline_a, &len, w);
        free(w);
        if (char *tmp = (char *)realloc(tt_cmdline_a, len + strlen(raw) + 2)) {
            tt_cmdline_a = tmp;
            if (*raw) { tt_cmdline_a[len] = ' '; strcpy(tt_cmdline_a + len + 1, raw); }
            else if (!len) tt_cmdline_a[0] = 0;
        }
        if (!tt_cmdline_a) tt_cmdline_a = start_need(strdup(""));
        split_command_line(tt_cmdline_a);
        tt_cmdline_w = start_need(tt_u2w(tt_cmdline_a, -1));
        tt_env_set("TITANIA_RAW_ARGS", NULL);   /* not for child processes */
        { extern void tt_unix_env_unset(const char *name); tt_unix_env_unset("TITANIA_RAW_ARGS"); }
        return;
    }
    tt_argc = argc;
    tt_argv = (char **)start_need(calloc(argc + 1, sizeof(char *)));
    tt_argv[0] = start_need(tt_unix_to_win(exe_unix));
    for (int i = 1; i < argc; i++) tt_argv[i] = start_need(strdup(argv[i]));
    size_t len = 0;
    for (int i = 0; i < argc; i++) tt_append_arg(&tt_cmdline_a, &len, tt_argv[i]);
    if (!tt_cmdline_a) tt_cmdline_a = start_need(strdup(""));
    tt_cmdline_w = start_need(tt_u2w(tt_cmdline_a, -1));
}

/* ------------------------------------------------------------------ environment APIs */

/* TITANIA_DEBUG=1: the variables a program asks for (getenv, _wgetenv, getenv_s, _dupenv_s, GetEnvironmentVariableA/W),
 * with the caller and whether it is set; the first 300 lookups, Titania's own ones left out. A program that tests for
 * an environment (Wine's WINE*, a debugger's, a launcher's token) shows here what it looked at. */
void tt_trace_env(const char *api, const char *name, const void *caller, bool found)
{
    static int n;
    if (!tt_debug || !name || tt_code_is_titania(caller) || __atomic_fetch_add(&n, 1, __ATOMIC_RELAXED) >= 300) return;
    void tt_code_name(const void *pc, char *out, size_t n);   /* loader.cpp */
    char c[96];
    tt_code_name(caller, c, sizeof c);
    tt_log("%s(%s) from %s: %s\n", api, name, c, found ? "set" : "not set");
}
extern "C" WINAPI bool tt_thread_has_teb_ms(void);
static const WCHAR *peb_env_ptr_locked(void)
{
    uint8_t *peb = tt_thread_has_teb_ms() ? *(uint8_t *volatile *)(tt_teb() + TEB_Peb) : tt_peb;
    void *pp, *env;
    if (!peb || !tt_peek_ptr(peb + PEB_ProcessParameters, &pp) || !pp || !tt_peek_ptr(&((RTL_USER_PROCESS_PARAMETERS *)pp)->Environment, &env)) return NULL;
    return (const WCHAR *)env;
}
/* Fault-safe snapshot of double-NUL-terminated guest PEB->ProcessParameters->Environment via tt_peek_u16. */
static bool peb_env_snapshot_locked(tt::TryBuf &out)
{
    const WCHAR *env = peb_env_ptr_locked();
    if (!env) return false;
    uint16_t ch = 0;
    if (!tt_peek_u16(env, &ch)) return false;
    out = tt::TryBuf();
    if (!ch) {
        const WCHAR empty[2] = { 0, 0 };
        return out.append(empty, sizeof empty);
    }
    const uintptr_t base_addr = (uintptr_t)env;
    size_t i = 0;
    bool prev_nul = false;
    WCHAR chunk[256];
    size_t cn = 0;
    for (;;) {
        if (i > (UINTPTR_MAX - base_addr) / sizeof(WCHAR)) return false;
        if (!tt_peek_u16(env + i, &ch)) return false;
        chunk[cn++] = (WCHAR)ch;
        i++;
        if (cn == 256 || (ch == 0 && prev_nul)) {
            if (!out.append(chunk, cn * sizeof(WCHAR))) return false;
            cn = 0;
            if (ch == 0 && prev_nul) break;
        }
        prev_nul = (ch == 0);
    }
    return true;
}
/* The NUL that ends the string at p, or NULL (unreadable, or none before end). Eight bytes at a time: an aligned load
 * never crosses into a page the string does not reach. */
static WINAPI TT_NOSP __attribute__((noinline)) const WCHAR *peb_env_nul(const WCHAR *p, const WCHAR *end)
{
    uint16_t ch;
    for (; (uintptr_t)p & 7u; p++) {
        if (p >= end || !tt_peek_u16(p, &ch)) return NULL;
        if (!ch) return p;
    }
    for (int64_t v; p < end; p += 4) {
        if (!tt_peek_i64(p, &v)) return NULL;
        uint64_t z = ((uint64_t)v - 0x0001000100010001ull) & ~(uint64_t)v & 0x8000800080008000ull;
        if (z) return p + (__builtin_ctzll(z) >> 4);   /* (the lowest flag is exact) */
    }
    return NULL;
}
static WINAPI __attribute__((noinline, cold)) WCHAR *env_alloc_w_cold(size_t n)
{
    return (WCHAR *)malloc(n * sizeof(WCHAR));
}
static WINAPI __attribute__((noinline, cold)) void env_free_w_cold(WCHAR *p)
{
    free(p);
}
static WINAPI __attribute__((noinline)) bool env_peek_copy_ms(void *dst, const void *src, size_t n)
{
    return tt_peek_copy(dst, src, n);
}
/* Look up name in live PEB->ProcessParameters->Environment, in place: uses the version-tagged hash index when
 * PEB->Environment and EnvironmentVersion match, verifying live guest key bytes and reading live guest value bytes
 * via tt_peek_*, and falling back to full linear scan on any in-place guest edit or version mismatch. */
static WINAPI bool peb_env_get_w_sbo_locked(const WCHAR *name, size_t nl, WCHAR **val_out, WCHAR *sbuf, size_t scap, size_t *len_out)
{
    RTL_USER_PROCESS_PARAMETERS *pp = peb_params_locked();
    void *envp = nullptr;
    if (!pp || !tt_peek_ptr(&pp->Environment, &envp) || !envp) return false;
    const WCHAR *p = (const WCHAR *)envp;
    const WCHAR *end = (const WCHAR *)(UINTPTR_MAX & ~(uintptr_t)7u);
    *val_out = NULL;
    if (len_out) *len_out = 0;
    if (!nl) return true;
    for (size_t i = 1; i < nl; i++) if (name[i] == '=') return true;   /* (a name ends at the first '=' after its first character) */

    void *ver = nullptr;
    if (__builtin_expect(peb_env_idx_valid && p == peb_env_idx_base &&
                         tt_peek_ptr(&pp->EnvironmentVersion, &ver) && (ULONG_PTR)ver == peb_env_idx_ver, 1)) {
        const uint32_t h = env_key_hash_w(name, nl);
        const size_t mask = peb_env_idx_cap - 1;
        bool fallback = false;
        for (size_t slot = h & mask; ; slot = (slot + 1) & mask) {
            const PebEnvIdxEnt &e = peb_env_idx[slot];
            if (!e.hash) {
                /* Confirmed absent only if live PEB block still matches peb_env_written; otherwise fall back to linear scan. */
                if (peb_env_untouched_locked()) return true;
                fallback = true;
                break;
            }
            if (e.hash == h && e.key_len == nl) {
                uint16_t ch = 0;
                bool ok = (e.key_off == 0) || (tt_peek_u16(p + e.key_off - 1, &ch) && ch == 0);
                for (size_t i = 0; ok && i < nl; i++)
                    ok = tt_peek_u16(p + e.key_off + i, &ch) && env_fold(ch) == env_fold(name[i]);
                if (ok && tt_peek_u16(p + e.key_off + nl, &ch) && ch == '=') {
                    /* Verify prefix p[0..e.key_off) still matches peb_env_written so in-place guest truncation
                     * (peb_env[0]=0 / embedded NUL-NUL) or earlier-key shadowing falls back to live linear scan. */
                    if (e.key_off > peb_env_written_n ||
                        (e.key_off > 0 && !peb_env_range_eq_locked(p, peb_env_written, e.key_off))) {
                        fallback = true;
                        break;
                    }
                    const WCHAR *v = p + e.key_off + nl + 1;
                    const WCHAR *ve = peb_env_nul(v, end);
                    if (!ve) { fallback = true; break; }
                    size_t vl = (size_t)(ve - v);
                    WCHAR *out = (sbuf && vl + 1 <= scap) ? sbuf : env_alloc_w_cold(vl + 1);
                    if (out && vl && !env_peek_copy_ms(out, v, vl * sizeof(WCHAR))) {
                        if (out != sbuf) env_free_w_cold(out);
                        return true;
                    }
                    if (out) out[vl] = 0;
                    *val_out = out;
                    if (len_out) *len_out = vl;
                    return true;
                }
                /* If key at e.key_off didn't match name, could be a hash collision or an in-place guest edit: keep probing,
                 * and note mismatch only if it was an actual edit (which peb_env_untouched_locked catches if miss). */
            }
        }
        if (!fallback) return true;
    }

    for (;;) {
        uint16_t ch;
        if (!tt_peek_u16(p, &ch) || !ch) return true;
        size_t i = 0;
        while (i < nl && ch && env_fold(ch) == env_fold(name[i]))
            if (!tt_peek_u16(p + ++i, &ch)) return true;
        const bool hit = i == nl && ch == '=';
        const WCHAR *e = peb_env_nul(p + i + hit, end);   /* from the value on: the '=' may be gone by now */
        if (!e) return true;
        if (hit) {
            const WCHAR *v = p + nl + 1;
            size_t vl = (size_t)(e - v);
            WCHAR *out = (sbuf && vl + 1 <= scap) ? sbuf : env_alloc_w_cold(vl + 1);
            if (out && vl && !env_peek_copy_ms(out, v, vl * sizeof(WCHAR))) {
                if (out != sbuf) env_free_w_cold(out);
                return true;
            }
            if (out) out[vl] = 0;
            *val_out = out;
            if (len_out) *len_out = vl;
            return true;
        }
        p = e + 1;
    }
}
static bool peb_env_get_w_locked(const WCHAR *name, size_t nl, WCHAR **val_out)
{
    return peb_env_get_w_sbo_locked(name, nl, val_out, NULL, 0, NULL);
}
/* ntdll's RtlQueryEnvironmentVariable(_U) on the process environment; false: no block in the PEB */
WINAPI TT_NOSP bool tt_env_peb_get_w_sbo(const WCHAR *name, size_t nl, WCHAR *sbuf, size_t scap, WCHAR **val_out, size_t *len_out)
{
    tt::ScopedFastRdLock rl(env_rwlock);
    return peb_env_get_w_sbo_locked(name, nl, val_out, sbuf, scap, len_out);
}
bool tt_env_peb_get_w(const WCHAR *name, size_t nl, WCHAR **val_out)
{
    return tt_env_peb_get_w_sbo(name, nl, NULL, 0, val_out, NULL);
}
static inline WINAPI __attribute__((always_inline)) bool env_peb_get_w_sbo(const WCHAR *name, size_t nl, WCHAR *sbuf, size_t scap, WCHAR **val_out, size_t *len_out)
{
    tt::ScopedFastRdLock rl(env_rwlock);
    return peb_env_get_w_sbo_locked(name, nl, val_out, sbuf, scap, len_out);
}
static WINAPI __attribute__((noinline, cold)) void trace_env_a_cold(LPCSTR name, const void *caller, bool found)
{
    tt_trace_env("GetEnvironmentVariableA", tt::AU(name), caller, found);
}
static WINAPI __attribute__((noinline, cold)) void trace_env_w_cold(LPCWSTR name, const void *caller, bool found)
{
    char *n8 = tt_w2u(name, -1);
    tt_trace_env("GetEnvironmentVariableW", n8, caller, found);
    free(n8);
}
static WINAPI __attribute__((noinline, cold)) WCHAR *env_get_fallback_w_cold(LPCWSTR name, const void *caller, size_t *len_out)
{
    char *n8 = tt_w2u(name, -1), *v = tt_env_get(n8);
    if (__builtin_expect(tt_debug, 0)) tt_trace_env("GetEnvironmentVariableW", n8, caller, v != NULL);
    free(n8);
    if (!v) { *len_out = 0; return NULL; }
    WCHAR *w = tt_u2w(v, -1);
    free(v);
    *len_out = w ? tt_wcslen(w) : 0;
    return w;
}
static WINAPI __attribute__((noinline, cold)) char *env_get_fallback_a_cold(LPCSTR name, const void *caller)
{
    char *v = tt_env_get(tt::AU(name));
    if (__builtin_expect(tt_debug, 0)) tt_trace_env("GetEnvironmentVariableA", tt::AU(name), caller, v != NULL);
    if (v && !tt_au_same(v, tt_acp)) { char *a = tt_u2a(v, -1, tt_acp); free(v); v = a; }   /* ASCII needs no copy */
    return v;
}
static WINAPI __attribute__((noinline, cold)) WCHAR *peb_env_copy_w_slow_cold(void)
{
    tt::TryBuf snap;
    if (!peb_env_snapshot_locked(snap)) return env_block_w_locked();
    size_t bytes = snap.size();
    size_t chars = bytes / sizeof(WCHAR);
    if (chars < 2) return env_block_w_locked();
    WCHAR *w = (WCHAR *)tt_heap_alloc(bytes, false);
    if (!w) return NULL;
    memcpy(w, snap.data(), bytes);
    w[chars - 1] = 0;
    if (w[chars - 2] != 0) w[chars - 2] = 0;
    return w;
}
static WINAPI TT_NOSP __attribute__((noinline)) WCHAR *peb_env_copy_w_locked(void)
{
    const WCHAR *env = peb_env_ptr_locked();
    if (__builtin_expect(!env, 0)) return peb_env_copy_w_slow_cold();
    uint16_t ch = 0;
    if (__builtin_expect(!tt_peek_u16(env, &ch), 0)) return peb_env_copy_w_slow_cold();
    if (!ch) {
        WCHAR *w = (WCHAR *)tt_heap_alloc(2 * sizeof(WCHAR), false);
        if (w) { w[0] = 0; w[1] = 0; }
        return w;
    }
    const WCHAR *end = (const WCHAR *)(UINTPTR_MAX & ~(uintptr_t)7u);
    const WCHAR *p = env;
    for (;;) {
        const WCHAR *e = peb_env_nul(p, end);
        if (__builtin_expect(!e, 0)) return peb_env_copy_w_slow_cold();
        p = e + 1;
        if (__builtin_expect(p >= end || !tt_peek_u16(p, &ch), 0)) return peb_env_copy_w_slow_cold();
        if (!ch) { p++; break; }
    }
    const size_t chars = (size_t)(p - env);
    if (__builtin_expect(chars < 2 || chars > SIZE_MAX / sizeof(WCHAR), 0))
        return peb_env_copy_w_slow_cold();
    const size_t bytes = chars * sizeof(WCHAR);
    WCHAR *w = (WCHAR *)tt_heap_alloc(bytes, false);
    if (__builtin_expect(!w, 0)) return NULL;
    if (__builtin_expect(!tt_peek_copy(w, env, bytes), 0)) {
        tt_heap_free(w);
        return peb_env_copy_w_slow_cold();
    }
    w[chars - 1] = 0;
    if (w[chars - 2] != 0) w[chars - 2] = 0;
    return w;
}
/* the A functions: names and values in the ANSI code page (the environment itself is UTF-8) */
static WINAPI __attribute__((noinline, cold)) DWORD get_env_a_finish_a_cold(char *v, LPSTR buf, DWORD size)
{
    if (!v) { tt_set_last_error(ERROR_ENVVAR_NOT_FOUND); return 0; }
    DWORD n = (DWORD)strlen(v);
    if (n + 1 > size) { free(v); return n + 1; }
    if (!buf) { free(v); tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    memcpy(buf, v, n + 1);
    free(v);
    return n;
}
static WINAPI __attribute__((noinline, cold)) DWORD get_env_a_finish_w_cold(LPCSTR name, WCHAR *vw, bool heap_vw, LPSTR buf, DWORD size, const void *caller)
{
    char *v = tt_w2a(vw, -1, tt_acp);
    if (heap_vw) free(vw);
    if (__builtin_expect(tt_debug, 0)) trace_env_a_cold(name, caller, v != NULL);
    return get_env_a_finish_a_cold(v, buf, size);
}
static WINAPI __attribute__((noinline, cold)) DWORD get_env_a_slow_cold(LPCSTR name, LPSTR buf, DWORD size, const void *caller, bool try_peb)
{
    char *v = NULL;
    if (try_peb) {
        WCHAR *nw = tt_acp2w(name, -1);
        WCHAR vstack[256], *vw = NULL;
        size_t vlen = 0;
        bool from_peb = false;
        if (nw) {
            from_peb = env_peb_get_w_sbo(nw, tt_wcslen(nw), vstack, 256, &vw, &vlen);
            free(nw);
        }
        if (from_peb) {
            if (vw) {
                v = tt_w2a(vw, -1, tt_acp);
                if (vw != vstack) free(vw);
            }
            if (__builtin_expect(tt_debug, 0)) trace_env_a_cold(name, caller, v != NULL);
            return get_env_a_finish_a_cold(v, buf, size);
        }
    }
    v = env_get_fallback_a_cold(name, caller);
    return get_env_a_finish_a_cold(v, buf, size);
}
static WINAPI TT_NOSP __attribute__((noipa)) DWORD tt_GetEnvironmentVariableA(LPCSTR name, LPSTR buf, DWORD size)
{
    if (!name || !*name) { tt_set_last_error(ERROR_ENVVAR_NOT_FOUND); return 0; }   /* not the "=C:" entries either */
    if (__builtin_expect(!tt_acp_ascii, 0))
        return get_env_a_slow_cold(name, buf, size, __builtin_return_address(0), true);
    WCHAR kstack[128], vstack[256];
    size_t nlen = 0, vlen = 0;
    for (;;) {
        unsigned char c = (unsigned char)name[nlen];
        if (!c) break;
        if (__builtin_expect(c >= 0x80 || nlen == 128, 0))
            return get_env_a_slow_cold(name, buf, size, __builtin_return_address(0), true);
        kstack[nlen++] = (WCHAR)c;
    }
    WCHAR *vw = NULL;
    if (__builtin_expect(!env_peb_get_w_sbo(kstack, nlen, vstack, 256, &vw, &vlen), 0))
        return get_env_a_slow_cold(name, buf, size, __builtin_return_address(0), false);
    if (!vw) {
        if (__builtin_expect(tt_debug, 0)) trace_env_a_cold(name, __builtin_return_address(0), false);
        tt_set_last_error(ERROR_ENVVAR_NOT_FOUND);
        return 0;
    }
    if (__builtin_expect(vlen >= 256, 0))
        return get_env_a_finish_w_cold(name, vw, vw != vstack, buf, size, __builtin_return_address(0));
    for (size_t i = 0; i < vlen; i++) {
        if (__builtin_expect(vw[i] >= 0x80, 0))
            return get_env_a_finish_w_cold(name, vw, vw != vstack, buf, size, __builtin_return_address(0));
    }
    if (__builtin_expect(tt_debug, 0)) trace_env_a_cold(name, __builtin_return_address(0), true);
    DWORD n = (DWORD)vlen;
    if (n + 1 > size) return n + 1;
    if (!buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    for (size_t i = 0; i < (size_t)n; i++)
        buf[i] = (char)vw[i];
    buf[n] = '\0';
    return n;
}
static WINAPI __attribute__((noinline, cold)) DWORD get_env_w_long_cold(LPCWSTR name, LPWSTR buf, DWORD size, const void *caller)
{
    size_t nlen = tt_wcslen(name);
    if (nlen > SIZE_MAX / sizeof(WCHAR)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    WCHAR *kheap = (WCHAR *)malloc(nlen * sizeof(WCHAR));
    if (!kheap) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    memcpy(kheap, name, nlen * sizeof(WCHAR));
    WCHAR vstack[256];
    WCHAR *w = NULL;
    size_t vlen = 0;
    const bool from_peb = env_peb_get_w_sbo(kheap, nlen, vstack, 256, &w, &vlen);
    free(kheap);
    if (__builtin_expect(from_peb, 1)) {
        if (__builtin_expect(tt_debug, 0)) trace_env_w_cold(name, caller, w != NULL);
    } else {
        w = env_get_fallback_w_cold(name, caller, &vlen);
    }
    if (!w) { tt_set_last_error(ERROR_ENVVAR_NOT_FOUND); return 0; }
    DWORD n = (DWORD)vlen;
    if (n + 1 > size) { if (w != vstack) free(w); if (buf && size) buf[0] = 0; return n + 1; }
    if (!buf) { if (w != vstack) free(w); tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    memcpy(buf, w, (n + 1) * sizeof(WCHAR));
    if (w != vstack) free(w);
    return n;
}
static WINAPI TT_NOSP __attribute__((noipa)) DWORD tt_GetEnvironmentVariableW(LPCWSTR name, LPWSTR buf, DWORD size)
{
    if (!name || !*name) { tt_set_last_error(ERROR_ENVVAR_NOT_FOUND); return 0; }
    WCHAR kstack[128], vstack[256];
    /* Snapshot key before env_rwlock (guest memory may fault): single-pass SBO avoids tt_wcslen + SysV memcpy. */
    size_t nlen = 0;
    for (;;) {
        WCHAR c = name[nlen];
        if (!c) break;
        if (__builtin_expect(nlen == 128, 0))
            return get_env_w_long_cold(name, buf, size, __builtin_return_address(0));
        kstack[nlen++] = c;
    }
    WCHAR *w = NULL;
    size_t vlen = 0;
    const bool from_peb = env_peb_get_w_sbo(kstack, nlen, vstack, 256, &w, &vlen);
    if (__builtin_expect(from_peb, 1)) {
        if (__builtin_expect(tt_debug, 0)) trace_env_w_cold(name, __builtin_return_address(0), w != NULL);
    } else {
        w = env_get_fallback_w_cold(name, __builtin_return_address(0), &vlen);
    }
    if (!w) { tt_set_last_error(ERROR_ENVVAR_NOT_FOUND); return 0; }
    DWORD n = (DWORD)vlen;
    if (n + 1 > size) { if (__builtin_expect(w != vstack, 0)) env_free_w_cold(w); if (buf && size) buf[0] = 0; return n + 1; }   /* too small: an empty string (Vista on) */
    if (!buf) { if (__builtin_expect(w != vstack, 0)) env_free_w_cold(w); tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    for (size_t i = 0; i <= (size_t)n; i++) {
        WCHAR c = w[i];
        buf[i] = c;
        if (!c) break;
    }
    if (__builtin_expect(w != vstack, 0)) env_free_w_cold(w);
    return n;
}
static WINAPI BOOL tt_SetEnvironmentVariableA(LPCSTR n, LPCSTR v)
{
    if (!n) { tt_set_last_error(ERROR_ENVVAR_NOT_FOUND); return FALSE; }
    if (!*n || strchr(n + 1, '=')) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::AU un(n);
    if (!un.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::AU uv(v);
    if (v && !uv.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!env_set(un.c_str(), v ? uv.c_str() : nullptr)) tt_raise_av(true);
    return TRUE;
}
static WINAPI BOOL tt_SetEnvironmentVariableW(LPCWSTR n, LPCWSTR v)
{
    if (!n) { tt_set_last_error(ERROR_ENVVAR_NOT_FOUND); return FALSE; }
    if (!*n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    for (const WCHAR *p = n + 1; *p; p++) if (*p == '=') { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    char *a = tt_w2u(n, -1);
    if (!a) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    char *b = v ? tt_w2u(v, -1) : nullptr;
    if (v && !b) { free(a); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    const bool ok = env_set(a, b);
    free(a); free(b);
    if (!ok) tt_raise_av(true);
    return TRUE;
}
static WINAPI LPSTR tt_GetEnvironmentStringsA(void)
{
    WCHAR *w;
    {
        tt::ScopedFastRdLock rl(env_rwlock);
        w = peb_env_copy_w_locked();
    }
    if (!w) return NULL;
    size_t wlen = 0;
    if (!w[0]) wlen = 2;
    else {
        while (w[wlen] || w[wlen + 1]) wlen++;
        wlen += 2;
    }
    int alen = tt_utf16_to_mb(tt_acp, w, (int)wlen, NULL, 0);
    if (alen <= 0) { tt_heap_free(w); return NULL; }
    size_t alloc_sz = ((size_t)alen + 0xFFFu) & ~(size_t)0xFFFu;
    if (!alloc_sz) alloc_sz = 0x1000;
    DWORD err = 0;
    char *a = (char *)tt_virtual_alloc(NULL, alloc_sz, 0x3000 /* MEM_RESERVE | MEM_COMMIT */, 0x04 /* PAGE_READWRITE */, &err);
    if (a) tt_utf16_to_mb(tt_acp, w, (int)wlen, a, alen);
    tt_heap_free(w);
    return a;
}
static WINAPI TT_NOSP LPWSTR tt_GetEnvironmentStringsW(void)
{
    tt::ScopedFastRdLock rl(env_rwlock);
    return peb_env_copy_w_locked();
}
/* SetEnvironmentStringsW: the process environment becomes the block ("NAME=value\0...\0\0"). Every entry needs a '='
 * after its first character ("=C:=C:\\dir" is one): otherwise nothing changes, ERROR_INVALID_PARAMETER, as on Windows.
 * (Windows stores the block verbatim with duplicates kept; collapsing duplicates — last one wins — simplifies lookup.) */
static WINAPI BOOL tt_SetEnvironmentStringsW(LPWSTR env)
{
    if (!env) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    char **next = NULL;
    int next_n = 0;
    const WCHAR *end = NULL;
    if (DWORD err = env_block_read(env, true, &next, &next_n, &end)) { tt_set_last_error(err); return FALSE; }
    char **old = NULL;
    int old_n = 0;
    void *evict = NULL;
    {
        tt::SysvScopedLock ml(tt_env_lock);
        tt::ScopedFastWrLock wl(env_rwlock);
        old = tt_env;
        old_n = tt_env_n;
        tt_env = next;
        tt_env_n = next_n;
        env_gen_bump();
        evict = peb_env_sync_locked();
    }
    tt_process::env_free_evict(evict);
    for (int i = 0; i < old_n; i++) free(old[i]);
    free(old);
    return TRUE;
}
static WINAPI BOOL tt_SetEnvironmentStringsA(LPSTR env)
{
    if (!env) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::vector<WCHAR> wblock;
    const char *p = env;
    for (;;) {
        std::string e;
        bool oom = false;
        if (!tt_peek_guest_astr(p, e, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
            return FALSE;
        }
        if (e.empty()) break;
        p += e.size() + 1;
        WCHAR *w = tt_acp2w(e.c_str(), -1);
        if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        size_t n = tt_wcslen(w), want = 0;
        if (!tt::checked_add(wblock.size(), n + 1, &want) || !tt::try_vec_grow(wblock, want)) {
            free(w);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        wblock.insert(wblock.end(), w, w + n + 1);
        free(w);
    }
    if (wblock.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t want = 0;
    if (!tt::checked_add(wblock.size(), (size_t)1, &want) || !tt::try_vec_grow(wblock, want)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    wblock.push_back(0);
    return tt_SetEnvironmentStringsW(wblock.data());
}
static WINAPI BOOL tt_FreeEnvironmentStringsA(LPSTR p)
{
    if (p) tt_virtual_free(p, 0, 0x8000 /* MEM_RELEASE */);
    return TRUE;
}
static WINAPI BOOL tt_FreeEnvironmentStringsW(LPWSTR p)
{
    if (!p) return TRUE;
    bool owned_by_peb = false;
    {
        tt::ScopedFastRdLock rl(env_rwlock);
        void *env;
        RTL_USER_PROCESS_PARAMETERS *pp = peb_params_locked();
        owned_by_peb = pp && tt_peek_ptr(&pp->Environment, &env) && env == p;
        for (unsigned i = 0; !owned_by_peb && i < PEB_ENV_RETIRED_N; i++) {
            if (peb_env_retired[i] == (void *)p) owned_by_peb = true;
        }
    }
    if (owned_by_peb) return TRUE;
    if (tt_heap_size(p) != (size_t)-1) tt_heap_free(p);
    else tt_virtual_free(p, 0, 0x8000 /* MEM_RELEASE */);
    return TRUE;
}
/* RtlExpandEnvironmentStrings: the size needed (with the NUL). What fits of the result is copied: text
 * up to count - 1 characters, a variable's value whole or not at all, with a NUL right after it (or
 * where it would start); an unknown %NAME% is copied verbatim, an unfinished one as text (Windows,
 * Wine's kernel32 environ tests) */
static WINAPI DWORD expand_env(const WCHAR *src, WCHAR *dst, DWORD count)
{
    size_t total = 1, src_len = src ? tt_wcslen(src) : 0;
    bool overflow = false;
    while (src_len) {
        const WCHAR *var; size_t len, copy; WCHAR *val = NULL;
        if (*src != '%') {
            for (len = 0; len < src_len && src[len] != '%'; len++) {}
            var = src; src += len; src_len -= len; copy = len;
        } else {
            for (len = 1; len < src_len && src[len] != '%'; len++) {}
            if (len > 1 && len < src_len) {
                std::vector<WCHAR> wname(len);
                memcpy(wname.data(), src + 1, (len - 1) * sizeof(WCHAR));
                wname[len - 1] = 0;
                bool from_peb = false;
                {
                    tt::ScopedFastRdLock rl(env_rwlock);
                    from_peb = peb_env_get_w_locked(wname.data(), tt_wcslen(wname.data()), &val);
                }
                if (!from_peb) {
                    char *name = tt_w2u(src + 1, (int)(len - 1));
                    char *v = name && *name ? tt_env_get(name) : NULL;
                    free(name);
                    if (v) { val = tt_u2w(v, -1); free(v); }
                }
            }
            if (val) {
                var = val; src += len + 1; src_len -= len + 1;
                len = copy = tt_wcslen(val);
                if (count <= copy) copy = 0;
                if (count && dst) dst[copy] = 0;
            } else if (len < src_len) { var = src; src += len; src_len -= len; copy = len; }   /* unknown / "%%": closing % may open next name (Win11 26100) */
            else { var = src; src += len; src_len = 0; copy = len; }                                /* unfinished */
        }
        total += len;
        if (count && dst) {
            if (val) {
                if (count < len) len = count;
                if (count <= copy) copy = count - 1;
                memcpy(dst, var, copy * sizeof(WCHAR));
                count -= (DWORD)len; dst += copy;
            } else {
                if (count <= copy) { copy = count - 1; overflow = true; }
                memcpy(dst, var, copy * sizeof(WCHAR));
                count -= (DWORD)copy; dst += copy;
            }
        }
        free(val);
    }
    if (count && dst && !overflow) *dst = 0;
    return (DWORD)total;
}
static WINAPI DWORD tt_ExpandEnvironmentStringsW(LPCWSTR src, LPWSTR dst, DWORD size)
{
    return expand_env(src, dst, size < 0x7FFF ? size : 0x7FFF);   /* UNICODE_STRING_MAX_CHARS */
}
/* the A function needs one byte more than the result: with less it writes only a NUL and returns the
 * size + 1 (Windows) */
static WINAPI DWORD tt_ExpandEnvironmentStringsA(LPCSTR src, LPSTR dst, DWORD size)
{
    WCHAR *ws = src ? tt_a2w(src, -1, tt_acp) : NULL;
    if (src && !ws) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    WCHAR *wd = NULL;
    for (DWORD nw = expand_env(ws, NULL, 0), got; ; nw = got) {   /* again when a variable got longer in between */
        free(wd);
        wd = (WCHAR *)calloc(nw, sizeof(WCHAR));
        if (!wd || (got = expand_env(ws, wd, nw)) <= nw) break;
    }
    free(ws);
    if (!wd) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    char *a = tt_w2a(wd, -1, tt_acp);
    free(wd);
    if (!a) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    DWORD need = (DWORD)strlen(a) + 1;
    if (size > need && dst) memcpy(dst, a, need);
    else if (dst && size) *dst = 0;
    free(a);
    return need >= size ? need + 1 : need;
}
/* the command line and argv in the ANSI code page: made once (the program may keep the pointers) */
static std::atomic<char *> g_cmdline_acp_cache;
static WINAPI __attribute__((noinline, cold)) LPSTR cmdline_acp_slow(void)
{
    char *host = tt_cp_is_utf8(tt_acp) ? tt_cmdline_a : tt_u2a(tt_cmdline_a, -1, tt_acp);
    if (!host) return NULL;
    size_t n = strlen(host) + 1;
    char *r = (char *)tt_heap_alloc(n, false);
    if (r) memcpy(r, host, n);   /* the program sees this address: from its heap */
    if (host != tt_cmdline_a) free(host);
    if (!r) return nullptr;
    char *expected = nullptr;
    if (!g_cmdline_acp_cache.compare_exchange_strong(expected, r, std::memory_order_acq_rel)) { tt_heap_free(r); r = expected; }
    return r;
}
char *tt_cmdline_acp(void)
{
    char *r = g_cmdline_acp_cache.load(std::memory_order_acquire);
    return r ? r : cmdline_acp_slow();
}
static WINAPI __attribute__((no_stack_protector)) LPSTR tt_GetCommandLineA(void)
{
    char *r = g_cmdline_acp_cache.load(std::memory_order_acquire);
    return __builtin_expect(r != nullptr, 1) ? r : cmdline_acp_slow();
}
static WINAPI __attribute__((no_stack_protector)) LPWSTR tt_GetCommandLineW(void)
{
    uint8_t *peb = tt_process::bound_thread ? *(uint8_t *volatile *)(tt_teb() + TEB_Peb) : tt_peb;
    void *pp_raw = nullptr;
    if (peb && tt_peek_ptr(peb + PEB_ProcessParameters, &pp_raw) && pp_raw) {
        auto *pp = (RTL_USER_PROCESS_PARAMETERS *)pp_raw;
        void *buf = nullptr;
        if (tt_peek_ptr(&pp->CommandLine.Buffer, &buf) && buf)
            return (LPWSTR)buf;
    }
    return tt_cmdline_w;
}

typedef struct { DWORD cb; LPSTR lpReserved, lpDesktop, lpTitle; DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags; WORD wShowWindow, cbReserved2; BYTE *lpReserved2; HANDLE hStdInput, hStdOutput, hStdError; } STARTUPINFOA;
static char *startup_ansi_dup(const UNICODE_STRING *us, std::atomic<char *> &cache)
{
    if (!us || !us->Buffer) return NULL;
    const size_t n = us->Length / 2;
    if (!n) {
        static std::atomic<char *> empty_guest;   /* a string the parent gave empty stays "" (Windows), in guest heap */
        char *e = empty_guest.load(std::memory_order_acquire);
        if (e) return e;
        e = (char *)tt_heap_alloc(1, true);
        if (!e) return NULL;
        char *exp = nullptr;
        if (!empty_guest.compare_exchange_strong(exp, e, std::memory_order_acq_rel)) { tt_heap_free(e); return exp; }
        return e;
    }
    char *r = cache.load(std::memory_order_acquire);
    if (r) return r;
    tt::guest_array<WCHAR, 256> tmp(n);
    if (!tmp.p || !tmp.read(us->Buffer, n)) return NULL;
    char *host = tt_w2a(tmp.p, (int)n, tt_acp);
    if (!host) return NULL;
    const size_t len = strlen(host) + 1;
    r = (char *)tt_heap_alloc(len, false);
    if (r) memcpy(r, host, len);
    free(host);
    if (!r) return NULL;
    char *exp = nullptr;
    if (!cache.compare_exchange_strong(exp, r, std::memory_order_acq_rel)) { tt_heap_free(r); return exp; }
    return r;
}
static void fill_startup_info(STARTUPINFOA *si, bool wide)
{
    if (!si || !tt_mem_writable(si, sizeof *si)) return;
    STARTUPINFOA orig = {};
    if (wide && !tt_peek_copy(&orig, si, sizeof orig)) return;
    STARTUPINFOA local = {};
    local.cb = sizeof local;
    local.wShowWindow = 1;
    uint8_t *peb = tt_thread_has_teb() ? *(uint8_t *volatile *)(tt_teb() + TEB_Peb) : tt_peb;
    void *pp_raw = NULL;
    RTL_USER_PROCESS_PARAMETERS pp_snap;
    const RTL_USER_PROCESS_PARAMETERS *pp = (peb && tt_peek_ptr(peb + PEB_ProcessParameters, &pp_raw) && pp_raw &&
                                             tt_peek_copy(&pp_snap, pp_raw, sizeof pp_snap)) ? &pp_snap : NULL;
    if (pp) {
        local.dwX = pp->StartingX; local.dwY = pp->StartingY;
        local.dwXSize = pp->CountX; local.dwYSize = pp->CountY;
        local.dwXCountChars = pp->CountCharsX; local.dwYCountChars = pp->CountCharsY;
        local.dwFillAttribute = pp->FillAttribute;
        local.dwFlags = pp->WindowFlags;
        local.wShowWindow = (WORD)pp->ShowWindowFlags;
        if (wide) {
            local.lpDesktop = (LPSTR)pp->DesktopInfo.Buffer;
            local.lpTitle = (LPSTR)pp->WindowTitle.Buffer;
            local.lpReserved = (LPSTR)pp->ShellInfo.Buffer;
        } else {
            static std::atomic<char *> desk_a, title_a, res_a;
            local.lpDesktop = startup_ansi_dup(&pp->DesktopInfo, desk_a);
            local.lpTitle = startup_ansi_dup(&pp->WindowTitle, title_a);
            local.lpReserved = startup_ansi_dup(&pp->ShellInfo, res_a);
        }
    }
    if (pp && (pp->WindowFlags & 0x100 /* STARTF_USESTDHANDLES */)) {
        local.hStdInput = pp->StdInput;
        local.hStdOutput = pp->StdOutput;
        local.hStdError = pp->StdError;
    } else if (wide) {
        /* Windows GetStartupInfoW leaves hStd* untouched when STARTF_USESTDHANDLES is clear */
        local.hStdInput = orig.hStdInput;
        local.hStdOutput = orig.hStdOutput;
        local.hStdError = orig.hStdError;
    } else {
        local.hStdInput = INVALID_HANDLE_VALUE;
        local.hStdOutput = INVALID_HANDLE_VALUE;
        local.hStdError = INVALID_HANDLE_VALUE;
    }
    if (pp && pp->RuntimeData.Length) {
        local.cbReserved2 = pp->RuntimeData.Length;
        local.lpReserved2 = (BYTE *)pp->RuntimeData.Buffer;
    }
    (void)tt_poke_copy(si, &local, sizeof local);
}
static STARTUPINFOA g_startup_info_a_storage;
static const STARTUPINFOA *g_startup_info_a_ptr = nullptr;
static pthread_once_t g_startup_info_a_once = PTHREAD_ONCE_INIT;
static void startup_info_a_init_once(void)
{
    memset(&g_startup_info_a_storage, 0, sizeof g_startup_info_a_storage);
    fill_startup_info(&g_startup_info_a_storage, false);
    __atomic_store_n(&g_startup_info_a_ptr, &g_startup_info_a_storage, __ATOMIC_RELEASE);
}
static WINAPI __attribute__((noinline, cold)) const STARTUPINFOA *startup_info_a_cached_slow(void)
{
    pthread_once(&g_startup_info_a_once, startup_info_a_init_once);
    return __atomic_load_n(&g_startup_info_a_ptr, __ATOMIC_ACQUIRE);
}
static inline const STARTUPINFOA *startup_info_a_cached(void)
{
    const STARTUPINFOA *p = __atomic_load_n(&g_startup_info_a_ptr, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? p : startup_info_a_cached_slow();
}
/* the ANSI copy is made once (Windows): later changes to the process parameters show in GetStartupInfoW only */
static WINAPI void tt_GetStartupInfoA(STARTUPINFOA *si)
{
    if (si) tt_poke_copy(si, startup_info_a_cached(), sizeof(STARTUPINFOA));
}
static WINAPI void tt_GetStartupInfoW(STARTUPINFOA *si) { fill_startup_info(si, true); }

extern bool tt_drive_root_path(const char *u);

/* the names in the folder of path are on the disk (SNR-5) */
int tt_sync_folder(const char *path)   /* 0 or errno */
{
    const char *sl = strrchr(path, '/');
    const int fd = (int)TEMP_FAILURE_RETRY(open(sl ? std::string(path, (size_t)(sl - path) + 1).c_str() : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (fd < 0) return 0;   /* (a folder that may not be read) */
    const int e = tt_fd_sync(fd, false);
    if (e) tt_log("rename: %s is not on the disk (%s)\n", path, strerror(e));
    close(fd);
    return e;
}

namespace {

static pthread_mutex_t pfr_reg_mu = PTHREAD_MUTEX_INITIALIZER;
static int prefix_live_fd = -1;

/* Parse REG_MULTI_SZ PendingFileRenameOperations into (src, dst) pairs.
 * An empty dst (src\0\0...) means DELETE src (and does NOT terminate the list);
 * a truncated/odd-count entry with no dst NUL at all is ignored rather than treated as delete. */
static std::vector<std::pair<std::u16string, std::u16string>> pfr_parse_pairs(const WCHAR *w, size_t nchars)
{
    std::vector<std::pair<std::u16string, std::u16string>> pairs;
    size_t pos = 0;
    while (pos < nchars && w[pos] != 0) {
        size_t s0 = pos;
        while (pos < nchars && w[pos] != 0) pos++;
        std::u16string src((const char16_t *)(w + s0), pos - s0);
        if (pos >= nchars) break;   /* truncated before src NUL */
        pos++;                      /* skip NUL after src */
        if (pos >= nchars) break;   /* odd-count: no dst string present -> ignore */
        size_t d0 = pos;
        while (pos < nchars && w[pos] != 0) pos++;
        std::u16string dst((const char16_t *)(w + d0), pos - d0);
        if (pos < nchars) pos++;
        pairs.emplace_back(std::move(src), std::move(dst));
    }
    return pairs;
}

static std::vector<WCHAR> pfr_serialize_pairs(const std::vector<std::pair<std::u16string, std::u16string>> &pairs)
{
    std::vector<WCHAR> out;
    for (const auto &pr : pairs) {
        out.insert(out.end(), pr.first.begin(), pr.first.end());
        out.push_back(0);
        out.insert(out.end(), pr.second.begin(), pr.second.end());
        out.push_back(0);
    }
    out.push_back(0);
    return out;
}

static char *pfr_nt_path_to_unix(const std::u16string &s_in, std::string *new_name = nullptr, const char *from = nullptr)   /* new_name: it is the new name of the file from */
{
    std::u16string s = s_in;
    if (s.size() >= 2 && s[0] == u'*' && s[1] == u'1') s.erase(0, 2);   /* Win11 prefix */
    if (s.size() >= 4 && ((s[0] == u'\\' && s[1] == u'?' && s[2] == u'?' && s[3] == u'\\') ||
                          (s[0] == u'\\' && s[1] == u'\\' && s[2] == u'?' && s[3] == u'\\'))) {
        s.erase(0, 4);
    }
    if (s.empty()) return nullptr;
    char *u8 = tt_w2u((const WCHAR *)s.c_str(), (int)s.size());
    if (!u8) return nullptr;
    char *u = nullptr;
    if (!new_name) u = tt_win_to_unix(u8);
    else tt_new_name_resolve_unix(u8, &u, new_name, from);   /* (bug, DATA LOSS: "there:x" made the file a stream) */
    free(u8);
    if (!u || !*u || !strcmp(u, "/")) { free(u); return nullptr; }
    if (tt_drive_root_path(u)) { free(u); return nullptr; }
    return u;
}

/* usrc to another file system, on the disk with all it has but its streams. usrc stays. False: errno */
static bool pfr_copy_replace(const char *usrc, const char *udst, bool replace)
{
    tt::KeepErrno ke;
    int sfd;
    do sfd = open(usrc, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW); while (sfd < 0 && errno == EINTR);
    if (sfd < 0) { ke.e = errno; return false; }
    struct stat st;
    tt_btime birth;   /* (i386: times after January 2038) */
    if (tt_stat_birth(sfd, "", AT_EMPTY_PATH, &st, &birth)) { ke.e = errno; close(sfd); return false; }
    if (!S_ISREG(st.st_mode)) { close(sfd); ke.e = S_ISDIR(st.st_mode) ? EISDIR : EINVAL; return false; }
    const char *sl = strrchr(udst, '/');
    std::string tmp(udst, sl ? (size_t)(sl - udst) + 1 : 0);
    static unsigned pfr_seq;
    char leaf[64];
    snprintf(leaf, sizeof leaf, ".tt-pfr-%x-%x.tmp", (unsigned)getpid(),
             __atomic_fetch_add(&pfr_seq, 1, __ATOMIC_RELAXED));
    tmp += leaf;
    int dfd;
    do dfd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    while (dfd < 0 && errno == EINTR);
    if (dfd < 0) { ke.e = errno; close(sfd); return false; }
    char sbuf[1024];
    char *hbuf = (char *)malloc(65536);
    char *buf = hbuf ? hbuf : sbuf;
    size_t bsz = hbuf ? 65536u : sizeof(sbuf);
    int err = 0;
    for (;;) {
        ssize_t r;
        do r = read(sfd, buf, bsz); while (r < 0 && errno == EINTR);
        if (r < 0) { err = errno; break; }
        if (r == 0) break;
        ssize_t off = 0;
        while (off < r) {
            ssize_t w;
            do w = write(dfd, buf + off, (size_t)(r - off)); while (w < 0 && errno == EINTR);
            if (w <= 0) { err = w ? errno : ENOSPC; break; }
            off += w;
        }
        if (err) break;
    }
    free(hbuf);
    if (!err) {   /* (what the other file system does not know, FAT, stays behind; what a full disk does not take is an error) */
        const tt_ftime times[2] = { tt_atime(st, birth), tt_mtime(st, birth) };
        errno = 0;
        if (!tt_copy_xattrs(sfd, dfd) && (errno == ENOSPC || errno == EDQUOT)) err = errno;
        (void)fchmod(dfd, st.st_mode & 0777);
        (void)tt_set_ftimes(dfd, nullptr, times);
        if (!err) err = tt_fd_sync(dfd, false);
    }
    close(sfd);
    if (close(dfd) && !err) err = errno;
    if (!err && (replace ? rename(tmp.c_str(), udst) : tt_move_noreplace(AT_FDCWD, tmp.c_str(), AT_FDCWD, udst))) err = errno;
    if (err) unlink(tmp.c_str());
    else err = tt_sync_folder(udst);
    if (err) ke.e = err;
    return !err;
}

/* true: it changed something, which is on the disk, but for a deletion: its folder is added to unsynced */
static bool pfr_execute(const std::pair<std::u16string, std::u16string> &pr, std::unordered_set<std::string> &unsynced)
{
    char *usrc = pfr_nt_path_to_unix(pr.first);
    if (!usrc) return false;
    struct stat ss, ds;
    if (lstat(usrc, &ss) != 0) { free(usrc); return false; }
    if (pr.second.empty()) {
        int r = S_ISDIR(ss.st_mode) ? rmdir(usrc) : unlink(usrc);
        if (r == 0) {
            tt_ci_cache_invalidate_dir(usrc);
            tt_shortcuts_changed_unix(usrc);
            unsynced.emplace(usrc, (size_t)(strrchr(usrc, '/') - usrc) + 1);
        }
        free(usrc);
        return r == 0;
    }
    std::u16string dst_str = pr.second;
    bool replace = (!dst_str.empty() && dst_str[0] == u'!');
    if (replace) dst_str.erase(0, 1);
    std::string name;
    char *udst = pfr_nt_path_to_unix(dst_str, &name, usrc);
    if (!udst) { free(usrc); return false; }
    /* (as tt_share_rename) */
    const bool old_streams = replace && !lstat(udst, &ds) && S_ISREG(ds.st_mode) && ds.st_nlink == 1 &&
                             !(ds.st_dev == ss.st_dev && ds.st_ino == ss.st_ino) && tt_has_streams(udst);
    /* (no share checks: at a restart nobody has the files open) */
    bool copied = false;
    const bool moved = !tt_host_move(usrc, udst, replace, &name) || (errno == EXDEV && S_ISREG(ss.st_mode) && (copied = pfr_copy_replace(usrc, udst, replace)));
    if (moved) {
        if (old_streams) tt_streams_unlink(udst);   /* (bug: the new file had them) */
        if (copied) {   /* the source goes when everything is there. A start that is killed before that does it again, or leaves both (no replace) */
            static std::vector<std::string> streams;   /* (pfr_reg_mu is held) */
            streams.clear();
            tt_any_stream(usrc, [](const char *path) { streams.push_back(path); return false; });   /* (whatever its mark says: older streams have none) */
            bool keep = false;   /* the disk is full or broken */
            for (std::string &s : streams)
                if (!pfr_copy_replace(s.c_str(), (udst + s.substr(strlen(usrc))).c_str(), true)) {
                    keep |= errno == ENOSPC || errno == EDQUOT || errno == EIO;
                    tt_log("rename at the start: %s left (%s)\n", s.c_str(), strerror(errno));
                    s.clear();
                }
            if (!keep) {
                unlink(usrc);
                for (const std::string &s : streams) if (!s.empty()) unlink(s.c_str());
            }
        } else {
            if (S_ISREG(ss.st_mode)) tt_streams_move(usrc, name.c_str(), true);
            tt_sync_folder(udst);
        }
        tt_ci_cache_invalidate_dir(usrc);
        tt_ci_cache_invalidate_dir(udst);
        tt_shortcuts_changed_unix(usrc);
        tt_shortcuts_changed_unix(udst);
    }
    free(udst);
    free(usrc);
    return moved;
}

static void pfr_execute_all_locked(void)
{
    tt::KeepErrno ke;
    tt_reg_system reg_sys_;
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *setv_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *delv_t)(HANDLE, const WCHAR *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    auto reg_open = (open_t)TT_BUILTIN_CACHED("advapi32", "RegOpenKeyExW");
    auto reg_query = (query_t)TT_BUILTIN_CACHED("advapi32", "RegQueryValueExW");
    auto reg_setv = (setv_t)TT_BUILTIN_CACHED("advapi32", "RegSetValueExW");
    auto reg_delv = (delv_t)TT_BUILTIN_CACHED("advapi32", "RegDeleteValueW");
    auto reg_close = (close_t)TT_BUILTIN_CACHED("advapi32", "RegCloseKey");
    auto reg_flush = (close_t)TT_BUILTIN_CACHED("advapi32", "RegFlushKey");
    if (!reg_open || !reg_query || !reg_setv || !reg_delv || !reg_close || !reg_flush) return;

    DWORD saved_gle = tt_get_last_error();
    static const char16_t sm_key[] = u"SYSTEM\\CurrentControlSet\\Control\\Session Manager";
    static const char16_t val_names[2][32] = { u"PendingFileRenameOperations", u"PendingFileRenameOperations2" };
    /* How far a list is done: the number of its first entries and their checksum (another list does not match). A start that is
     * killed goes on from there. An entry that was done but not counted is done twice, which changes nothing; a whole list is not
     * (a -> b, c -> a: the new a would go to b). */
    static const char16_t done_name[] = u"TitaniaPendingRenamesDone";

    /* Held until the values are gone, so that nothing a concurrent writer (e.g. an internal service host) queues is
     * deleted with them (bug: they were deleted first, a start killed during the renames lost the rest) */
    tt::SysvScopedLock sl(pfr_reg_mu);
    tt::ScopedFlockFd fl;
    const char *rdir = tt_prefix_run_dir();
    if (rdir && *rdir) {
        char lp[PATH_MAX];
        if ((size_t)snprintf(lp, sizeof lp, "%s/pfr-reg.lock", rdir) < sizeof lp) {
            int lfd;
            do { lfd = open(lp, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600); } while (lfd < 0 && errno == EINTR);
            if (lfd >= 0) { fl.reset(lfd); fl.lock(LOCK_EX); }
        }
    }
    HANDLE hk = nullptr;
    if (reg_open((HANDLE)(LONG_PTR)(LONG)0x80000002 /* HKLM */, (const WCHAR *)sm_key, 0,
                 0x20019 /* KEY_READ */ | 0x20006 /* KEY_WRITE */ | 0x0100 /* KEY_WOW64_64KEY */, &hk) == 0 && hk) {
        bool unread = false;
        for (int vi = 0; vi < 2; vi++) {
            DWORD type = 0, cb = 0;
            const LONG e = reg_query(hk, (const WCHAR *)val_names[vi], nullptr, &type, nullptr, &cb);
            if (e || type != 7 /* REG_MULTI_SZ */ || cb < sizeof(WCHAR)) {
                if (e && e != ERROR_FILE_NOT_FOUND) unread = true;
                continue;
            }
            std::vector<BYTE> raw((size_t)cb + sizeof(WCHAR), 0);
            DWORD got = cb;
            if (reg_query(hk, (const WCHAR *)val_names[vi], nullptr, &type, raw.data(), &got) != 0 || type != 7) {
                unread = true;   /* it stays for the next start */
                continue;
            }
            const auto pairs = pfr_parse_pairs((const WCHAR *)raw.data(), got / sizeof(WCHAR));
            struct { uint32_t n, crc; } done = {}, now = {};
            got = sizeof done;
            if (reg_query(hk, (const WCHAR *)done_name, nullptr, &type, (BYTE *)&done, &got) != 0 || got != sizeof done) done.n = 0;
            auto count = [&](const std::pair<std::u16string, std::u16string> &pr) {
                for (const std::u16string *t : { &pr.first, &pr.second }) now.crc = tt_crc32_update(now.crc, t->c_str(), (t->size() + 1) * sizeof(char16_t));
                now.n++;
            };
            while (now.n < done.n && now.n < pairs.size()) count(pairs[now.n]);
            if (now.n != done.n || now.crc != done.crc) now = {};
            std::unordered_set<std::string> unsynced;   /* folders of deleted files */
            while (now.n < pairs.size()) {
                const bool changed = pfr_execute(pairs[now.n], unsynced);
                if (now.n == 1 && (rename_faults() & RF_PFRKILL)) kill(getpid(), SIGKILL);
                count(pairs[now.n]);
                /* a run of deletions can be done twice: counted once, at its end */
                if (now.n < pairs.size() && pairs[now.n].second.empty() && pairs[now.n - 1].second.empty()) continue;
                const bool flush = changed || !unsynced.empty();
                for (const std::string &f : unsynced) tt_sync_folder(f.c_str());
                unsynced.clear();
                reg_setv(hk, (const WCHAR *)done_name, 0, 3 /* REG_BINARY */, (const BYTE *)&now, sizeof now);
                if (flush) reg_flush(hk);   /* a power loss: what is counted is done, and only the last one can be done twice (SNR-5) */
            }
            reg_delv(hk, (const WCHAR *)val_names[vi]);
            if (rename_faults() & RF_PFRKILL) kill(getpid(), SIGKILL);
        }
        /* also without a list: a start that was killed right here left it (bug: the same list, queued again, counted as done) */
        if (!unread) reg_delv(hk, (const WCHAR *)done_name);
        reg_close(hk);
    }
    tt_set_last_error(saved_gle);
}

} // namespace

/* Record a (src, dst) pair in HKLM\...\Session Manager\PendingFileRenameOperations (REG_MULTI_SZ).
 * dst_nt == nullptr or "" records a delete pair (src, ""). Thread- and cross-process-safe. */
bool tt_pfr_record_rename(const char *src_nt_u8, const char *dst_nt_u8)
{
    if (!src_nt_u8 || !*src_nt_u8) return false;
    WCHAR *ws = tt_u2w(src_nt_u8, -1);
    if (!ws) return false;
    std::u16string src_u16((const char16_t *)ws);
    free(ws);
    std::u16string dst_u16;
    if (dst_nt_u8 && *dst_nt_u8) {
        WCHAR *wd = tt_u2w(dst_nt_u8, -1);
        if (!wd) return false;
        dst_u16.assign((const char16_t *)wd);
        free(wd);
    }

    tt_reg_system reg_sys_;
    typedef LONG (WINAPI *create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    typedef LONG (WINAPI *query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *setv_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *close_t)(HANDLE);
    auto reg_create = (create_t)TT_BUILTIN_CACHED("advapi32", "RegCreateKeyExW");
    auto reg_query = (query_t)TT_BUILTIN_CACHED("advapi32", "RegQueryValueExW");
    auto reg_setv = (setv_t)TT_BUILTIN_CACHED("advapi32", "RegSetValueExW");
    auto reg_close = (close_t)TT_BUILTIN_CACHED("advapi32", "RegCloseKey");
    if (!reg_create || !reg_query || !reg_setv || !reg_close) return false;

    tt::SysvScopedLock sl(pfr_reg_mu);
    tt::ScopedFlockFd fl;
    const char *rdir = tt_prefix_run_dir();
    if (rdir && *rdir) {
        std::string lp = std::string(rdir) + "/pfr-reg.lock";
        int fd;
        do { fd = open(lp.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600); } while (fd < 0 && errno == EINTR);
        if (fd >= 0) { fl.reset(fd); fl.lock(LOCK_EX); }
    }

    static const char16_t sm_key[] = u"SYSTEM\\CurrentControlSet\\Control\\Session Manager";
    static const char16_t val_name[] = u"PendingFileRenameOperations";
    HANDLE hk = nullptr;
    DWORD disp = 0;
    if (reg_create((HANDLE)(LONG_PTR)(LONG)0x80000002 /* HKLM */, (const WCHAR *)sm_key, 0, nullptr, 0,
                   0x20019 /* KEY_READ */ | 0x20006 /* KEY_WRITE */ | 0x0100 /* KEY_WOW64_64KEY */,
                   nullptr, &hk, &disp) != 0 || !hk)
        return false;

    std::vector<std::pair<std::u16string, std::u16string>> pairs;
    DWORD type = 0, cb = 0;
    LONG q = reg_query(hk, (const WCHAR *)val_name, nullptr, &type, nullptr, &cb);
    bool readable = !q || q == ERROR_FILE_NOT_FOUND;
    if (!q && type == 7 /* REG_MULTI_SZ */ && cb >= sizeof(WCHAR)) {
        std::vector<BYTE> raw;
        if (!tt::try_vec_grow(raw, (size_t)cb + sizeof(WCHAR))) {
            reg_close(hk);
            return false;
        }
        raw.resize((size_t)cb + sizeof(WCHAR), 0);   /* (bug: with more than 16 MB every later call failed) */
        DWORD got = (DWORD)(raw.size() - sizeof(WCHAR));
        readable = !reg_query(hk, (const WCHAR *)val_name, nullptr, &type, raw.data(), &got) && type == 7;
        if (readable) pairs = pfr_parse_pairs((const WCHAR *)raw.data(), got / sizeof(WCHAR));
    }
    if (!readable || !tt::try_vec_grow(pairs, pairs.size() + 1u)) {   /* not taken for empty: what other programs recorded would be lost */
        reg_close(hk);
        return false;
    }
    pairs.emplace_back(std::move(src_u16), std::move(dst_u16));
    std::vector<WCHAR> out = pfr_serialize_pairs(pairs);
    LONG r = reg_setv(hk, (const WCHAR *)val_name, 0, 7 /* REG_MULTI_SZ */,
                      (const BYTE *)out.data(), (DWORD)(out.size() * sizeof(WCHAR)));
    reg_close(hk);
    return r == 0;
}

/* prefix-live.lock. A process of the user's session holds it shared for life (flock). A service's or a system task's program
 * (session 0) read-locks its first byte instead, which flock does not see: it keeps the prefix from being booted or swept
 * again, but not the session open. Who asks takes the lock exclusively for a moment and read-locks byte 1 meanwhile, so
 * that two who ask at once do not take each other for a program. (The kernel's list /proc/locks is never read: each look at
 * it stops every file lock of the computer until it is done.) */
static bool live_byte(int fd, int cmd, short type, off_t at)   /* F_OFD_GETLK: another one holds it */
{
    struct flock l = {};
    l.l_type = type; l.l_whence = SEEK_SET; l.l_start = at; l.l_len = 1;
    int r;
    do { r = fcntl(fd, cmd, &l); } while (r < 0 && errno == EINTR);
    return !r && (cmd != F_OFD_GETLK || l.l_type != F_UNLCK);
}
bool tt_prefix_live_session0(int fd) { return live_byte(fd, F_OFD_GETLK, F_WRLCK, 0); }
/* true: no program of the user's session; fd has the lock exclusively (tt_flock_close_ns, or downgrade it) */
bool tt_prefix_live_try(int fd)
{
    live_byte(fd, F_OFD_SETLK, F_RDLCK, 1);
    bool got;
    for (int i = 0; !(got = !tt_flock_lock_ns(fd, LOCK_EX | LOCK_NB)) && i < 100; i++) {
        if (live_byte(fd, F_OFD_GETLK, F_WRLCK, 1)) usleep(50);
        else if (i) break;   /* (refused twice, and nobody else asks) */
    }
    if (!got) live_byte(fd, F_OFD_SETLK, F_UNLCK, 1);
    return got;
}
/* a process of session 0 took the lock as a program at first: so it waits for a boot or a sweep of the prefix, too */
static void prefix_live_session0(void)
{
    if (prefix_live_fd >= 0 && live_byte(prefix_live_fd, F_OFD_SETLK, F_RDLCK, 0))
        while (flock(prefix_live_fd, LOCK_UN) < 0 && errno == EINTR) {}
}
void tt_prefix_live_passive(void) { prefix_live_session0(); }
/* Acquired by CreateProcess children in main() before tt_spawn_publish_tid_early() wakes the parent,
 * guaranteeing overlap on prefix-live.lock even if the parent calls ExitProcess immediately. */
void tt_prefix_live_hold_shared(void)
{
    if (tt_service_name || getenv("TITANIA_SERVICE_LOCKFD") || prefix_live_fd >= 0) return;
    const char *rdir = tt_prefix_run_dir();
    if (!rdir || !*rdir) return;
    std::unique_ptr<char[]> lp(new (std::nothrow) char[PATH_MAX]);
    if (!lp || (size_t)snprintf(lp.get(), PATH_MAX, "%s/prefix-live.lock", rdir) >= PATH_MAX) return;
    int fd;
    do { fd = open(lp.get(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return;
    tt_flock_eintr_blocked(fd, LOCK_SH);
    prefix_live_fd = fd;
}

/* Prefix cold-boot gate: every user-session process holds a shared flock on <run_dir>/prefix-live.lock
 * for its lifetime (auto-released by kernel on exit/crash). The first process booting a cold prefix wins
 * LOCK_EX|LOCK_NB, executes PendingFileRenameOperations(2) before loading the EXE, and downgrades to LOCK_SH.
 * Concurrent cold-boot processes block on LOCK_SH until PFR finishes; internal service hosts skip this lock. */
void tt_prefix_boot_pending_renames(void)
{
    if (tt_service_name || getenv("TITANIA_SERVICE_LOCKFD")) return;
    if (prefix_live_fd >= 0) return;
    const char *rdir = tt_prefix_run_dir();
    if (!rdir || !*rdir) return;
    char lp[PATH_MAX];
    if ((size_t)snprintf(lp, sizeof lp, "%s/prefix-live.lock", rdir) >= sizeof lp) return;
    int fd;
    do { fd = open(lp, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return;
    prefix_live_fd = fd;
    if (!tt_spawn_info && tt_prefix_live_try(fd)) {
        if (!tt_prefix_live_session0(fd)) pfr_execute_all_locked();
        live_byte(fd, F_OFD_SETLK, F_UNLCK, 1);
        tt_flock_eintr_blocked(fd, LOCK_SH);
        tt_nosuspend_leave();
    } else {
        tt_flock_eintr_blocked(fd, LOCK_SH);
    }
}

/* Clone live PEB->ProcessParameters->Environment under env_rwlock (ntdll RtlCreateEnvironment(TRUE)).
 * Returns: 1 = cloned into *out_block (process heap), 0 = no PEB env (fallback), -1 = unreadable, -2 = OOM. */
int tt_env_clone_peb_block(WCHAR **out_block)
{
    *out_block = NULL;
    tt::TryBuf snap;
    {
        tt::ScopedFastRdLock rl(env_rwlock);
        const WCHAR *env = peb_env_ptr_locked();
        if (!env) return 0;
        uint16_t ch = 0;
        if (!tt_peek_u16(env, &ch)) return -1;
        if (!ch) {
            const WCHAR empty[2] = { 0, 0 };
            if (!snap.append(empty, sizeof empty)) return -2;
        } else {
            const uintptr_t base_addr = (uintptr_t)env;
            size_t i = 0;
            bool prev_nul = false;
            WCHAR chunk[256];
            size_t cn = 0;
            for (;;) {
                if (i > (UINTPTR_MAX - base_addr) / sizeof(WCHAR)) return -1;
                if (!tt_peek_u16(env + i, &ch)) return -1;
                chunk[cn++] = (WCHAR)ch;
                i++;
                if (cn == 256 || (ch == 0 && prev_nul)) {
                    if (!snap.append(chunk, cn * sizeof(WCHAR))) return -2;
                    cn = 0;
                    if (ch == 0 && prev_nul) break;
                }
                prev_nul = (ch == 0);
            }
        }
    }
    size_t bytes = snap.size();
    if (bytes < 2 * sizeof(WCHAR)) return 0;
    WCHAR *w = (WCHAR *)tt_heap_alloc(bytes, false);
    if (!w) return -2;
    memcpy(w, snap.data(), bytes);
    *out_block = w;
    return 1;
}

TT_EXPORTS("kernel32", process_env, TT_X(GetEnvironmentVariableA), TT_X(GetEnvironmentVariableW), TT_X(SetEnvironmentVariableA),
    TT_X(SetEnvironmentVariableW), TT_X(GetEnvironmentStringsA), TT_X(GetEnvironmentStringsW),
    { "GetEnvironmentStrings", (void *)tt_GetEnvironmentStringsA }, TT_X(FreeEnvironmentStringsA), TT_X(FreeEnvironmentStringsW),
    TT_X(SetEnvironmentStringsA), TT_X(SetEnvironmentStringsW),
    TT_X(ExpandEnvironmentStringsA), TT_X(ExpandEnvironmentStringsW), TT_X(GetCommandLineA), TT_X(GetCommandLineW), TT_X(GetStartupInfoA),
    TT_X(GetStartupInfoW))
