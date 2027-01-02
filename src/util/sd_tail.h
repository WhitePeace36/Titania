/*
 * The security descriptor of an object that other processes can open by its name, kept in the shared file the object
 * lives in: behind the object's own pages, so any length fits, no object without one grows, and it comes and goes with
 * the file. A put that fails (disk full) leaves what was there: the caller fails too, never an object without its
 * descriptor. (Bug: longer ones than the store had room for were left out, and everybody could open the object.)
 */
#ifndef TT_SD_TAIL_H
#define TT_SD_TAIL_H

#include "titania.h"
#include "nested_suspend.h"
#include "fd_io.h"
#include "rwlock.h"
#include "sysv_lock.h"
#include <sys/xattr.h>
#include <vector>

/* security_objects.cpp: the descriptor (NULL: none) that a program gives a new object, checked and copied before anything
 * is made: the status that creation then fails with, or 0 and `out` for tt_object_sd_set_raw (empty: the defaults) */
NTSTATUS tt_sd_for_new(const void *sd, int obj_type, int custom_kind, std::vector<BYTE> *out);
void tt_object_sd_set_raw(tt_object *o, const BYTE *data, size_t len);
/* A new file (its handle) or a new file or directory (its fd or -1, its path or NULL) gets what the SECURITY_ATTRIBUTES say.
 * An error: it did not, and the caller takes the new file away. A file system without attributes keeps none, as FAT: 0. */
DWORD tt_sd_file_created(HANDLE h, const void *sa);
DWORD tt_sd_path_created(int fd, const char *upath, bool dir, const void *sa);
/* `to` gets the descriptor that `from` has stored, or none: 0 or the errno */
int tt_sd_file_copy(int from, int to);
DWORD tt_object_access_check(tt_object *o, DWORD desired, bool thread_only, DWORD *granted_out);
DWORD tt_sd_buf_access_check(const std::vector<BYTE> &st, int obj_type, int custom_kind, DWORD desired, DWORD *granted_out);

constexpr size_t TT_SD_MAX = 0x20100;   /* the longest one: a SACL and a DACL of 64 KiB each, two SIDs, the header */
/* refuses everybody (an empty DACL): in place of a descriptor that is there and cannot be read or kept. Its length and
 * its bytes, as tt_object::sd has them */
inline constexpr struct { DWORD n; BYTE sd[28]; } TT_SD_NOBODY = { 28, { 1, 0, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 2, 0, 8, 0, 0, 0, 0, 0 } };

/* 64 cacheline-padded stripes keyed by (fd, at): unrelated objects never stall on another object's
 * F_OFD_SETLKW or 128 KiB I/O, and concurrent intra-process readers on the same (fd, at) share a single
 * OFD F_RDLCK via refcount so one reader's F_UNLCK never drops the kernel lock under another reader. */
struct alignas(64) tt_sd_tail_stripe {
    pthread_rwlock_t rw = PTHREAD_RWLOCK_INITIALIZER;
    pthread_mutex_t rd_mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    uint64_t next_gen = 0;
    struct rd_entry {
        int fd;
        off_t at;
        uint64_t gen;
        uint32_t refs;
        uint32_t waiters;
        bool acquiring;
        bool ok;
    };
    std::vector<rd_entry> readers;
};
static_assert(alignof(tt_sd_tail_stripe) >= 64 && (sizeof(tt_sd_tail_stripe) % 64) == 0);
inline tt_sd_tail_stripe tt_sd_tail_stripes[64];

static inline tt_sd_tail_stripe &tt_sd_tail_stripe_for(int fd, off_t at)
{
    uint64_t h = ((uint64_t)(uint32_t)fd * 0x9e3779b97f4a7c15ULL) ^ ((uint64_t)at * 0xbf58476d1ce4e5b9ULL);
    return tt_sd_tail_stripes[(size_t)((h ^ (h >> 32)) & 63u)];
}
static inline void tt_sd_tail_rdlock_ns(pthread_rwlock_t *l)
{
    tt_nosuspend_enter();
    if (__builtin_expect(pthread_rwlock_tryrdlock(l) != 0, 0)) {
        tt_nosuspend_enter();
        tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_promote_nested_suspend();
        pthread_rwlock_rdlock(l);
        __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
        tt_nosuspend_leave();
    }
}

struct tt_sd_tail_lock {
    tt_sd_tail_stripe *st;
    int fd; off_t at;
    uint64_t rd_gen;
    bool is_wr;
    bool ok;
    bool set(int cmd, short type)
    {
        struct flock fl = {};
        fl.l_type = type; fl.l_whence = SEEK_SET; fl.l_start = at; fl.l_len = 1;
        int r;
        do r = fcntl(fd, cmd, &fl); while (r < 0 && errno == EINTR);
        return r == 0;
    }
    bool set_blocking(short type)
    {
        tt_nosuspend_enter();
        tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_promote_nested_suspend();
        bool r = set(F_OFD_SETLKW, type);
        __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
        tt_nosuspend_leave();
        return r;
    }
    static size_t find_gen(const std::vector<tt_sd_tail_stripe::rd_entry> &v, uint64_t g)
    {
        for (size_t i = 0; i < v.size(); i++) if (v[i].gen == g) return i;
        return ~(size_t)0;
    }
    tt_sd_tail_lock(int f, off_t a, short type)
        : st(&tt_sd_tail_stripe_for(f, a)), fd(f), at(a), rd_gen(0), is_wr(type == F_WRLCK), ok(false)
    {
        if (is_wr) {
            tt::tt_rwlock_wrlock_ns(&st->rw);
            ok = set_blocking(F_WRLCK);
            return;
        }
        tt_sd_tail_rdlock_ns(&st->rw);
        bool acquire = false;
        {
            tt::SysvScopedLock l(st->rd_mu);
            size_t idx = ~(size_t)0;
            for (size_t i = 0; i < st->readers.size(); i++) {
                const auto &e = st->readers[i];
                if (e.fd == fd && e.at == at && (e.acquiring || e.ok)) { idx = i; break; }
            }
            if (idx != ~(size_t)0) {
                auto &e = st->readers[idx];
                e.refs++;
                rd_gen = e.gen;
                while (idx < st->readers.size() && st->readers[idx].acquiring) {
                    st->readers[idx].waiters++;
                    tt_nosuspend_enter();
                    tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    tt_promote_nested_suspend();
                    pthread_cond_wait(&st->cv, &st->rd_mu);
                    __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
                    tt_nosuspend_leave();
                    idx = find_gen(st->readers, rd_gen);
                    if (idx == ~(size_t)0) break;
                    st->readers[idx].waiters--;
                }
                if (idx != ~(size_t)0) {
                    ok = st->readers[idx].ok;
                    if (!ok) {
                        if (--st->readers[idx].refs == 0) st->readers.erase(st->readers.begin() + (ptrdiff_t)idx);
                        rd_gen = 0;
                    }
                }
            } else {
                if (!tt::try_vec_grow(st->readers, st->readers.size() + 1)) {
                    ok = false;
                } else {
                    if (!++st->next_gen) ++st->next_gen;
                    rd_gen = st->next_gen;
                    st->readers.push_back({ fd, at, rd_gen, 1u, 0u, true, false });
                    acquire = true;
                }
            }
        }
        if (acquire) {
            bool got = set_blocking(F_RDLCK);
            tt::SysvScopedLock l(st->rd_mu);
            size_t idx = find_gen(st->readers, rd_gen);
            if (idx != ~(size_t)0) {
                st->readers[idx].acquiring = false;
                st->readers[idx].ok = got;
                if (st->readers[idx].waiters) pthread_cond_broadcast(&st->cv);
                if (!got) {
                    if (--st->readers[idx].refs == 0) st->readers.erase(st->readers.begin() + (ptrdiff_t)idx);
                    rd_gen = 0;
                }
            }
            ok = got;
        }
    }
    ~tt_sd_tail_lock()
    {
        if (is_wr) {
            if (ok) set(F_OFD_SETLK, F_UNLCK);
        } else if (ok && rd_gen) {
            tt::SysvScopedLock l(st->rd_mu);
            size_t idx = find_gen(st->readers, rd_gen);
            if (idx != ~(size_t)0 && --st->readers[idx].refs == 0) {
                st->readers.erase(st->readers.begin() + (ptrdiff_t)idx);
                set(F_OFD_SETLK, F_UNLCK);
            }
        }
        tt::tt_rwlock_unlock_ns(&st->rw);
    }
    tt_sd_tail_lock(const tt_sd_tail_lock &) = delete;
    tt_sd_tail_lock &operator=(const tt_sd_tail_lock &) = delete;
};
/* at the tail's offset: which of the two places behind it has the descriptor, and its length (0: none). A put fills the
 * place that is not in use, then writes this at once (bug: written over the old one, a process killed on the way left a
 * mixture of both) */
struct tt_sd_tail_at {
    uint32_t n, place;
    uint64_t where(off_t at) const { return (uint64_t)at + sizeof *this + place * TT_SD_MAX; }
};
static_assert(sizeof(tt_sd_tail_at) == 8);
static inline ssize_t tt_sd_pread_some_ns(int fd, void *buf, size_t n, uint64_t off)
{
    tt_nosuspend_enter();
    tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_promote_nested_suspend();
    ssize_t r = tt_pread_some(fd, buf, n, off);
    __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
    tt_nosuspend_leave();
    return r;
}
static inline bool tt_sd_pread_all_ns(int fd, void *buf, size_t n, uint64_t off)
{
    ssize_t r = tt_sd_pread_some_ns(fd, buf, n, off);
    return r >= 0 && (size_t)r == n;
}
static inline bool tt_sd_pwrite_all_ns(int fd, const void *buf, size_t n, uint64_t off)
{
    tt_nosuspend_enter();
    tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_promote_nested_suspend();
    bool r = tt_pwrite_all(fd, buf, n, off);
    __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
    tt_nosuspend_leave();
    return r;
}
/* at: the same page-aligned offset behind the object's pages for every user of the file. sd empty: none from now on */
static inline bool tt_sd_tail_put(int fd, off_t at, const std::vector<BYTE> &sd)
{
    struct stat st;
    if (sd.empty() && !fstat(fd, &st) && st.st_size <= at) return true;
    tt_sd_tail_lock l(fd, at, F_WRLCK);
    tt_sd_tail_at w = {};
    if (!l.ok || tt_sd_pread_some_ns(fd, &w, sizeof w, (uint64_t)at) < 0) return false;
    /* place != 1 keeps legacy v1 bytes at at+4 intact until the header flips if upgrading from v1 */
    w = { (uint32_t)sd.size(), (uint32_t)(!sd.empty() && w.n && w.place != 1) };
    return tt_sd_pwrite_all_ns(fd, sd.data(), sd.size(), w.where(at)) && tt_sd_pwrite_all_ns(fd, &w, sizeof w, (uint64_t)at);
}
/* false: there is none */
static inline bool tt_sd_tail_get(int fd, off_t at, std::vector<BYTE> *out)
{
    tt_sd_tail_at w = {};
    ssize_t r = tt_pread_some(fd, &w, sizeof w, (uint64_t)at);
    if (!r || (r >= 4 && !w.n)) return false;
    size_t hint = (r >= 4 && w.n >= 20 && w.n <= TT_SD_MAX) ? (size_t)w.n : (size_t)TT_SD_NOBODY.n;
    for (;;) {
        if (!tt::try_vec_grow(*out, hint)) break;
        size_t need_more = 0;
        {
            tt_sd_tail_lock l(fd, at, F_RDLCK);
            if (l.ok) {
                ssize_t rn = tt_sd_pread_some_ns(fd, &w.n, sizeof w.n, (uint64_t)at);
                if (!rn) return false;
                if (rn == (ssize_t)sizeof w.n) {
                    if (!w.n) return false;
                    if (w.n >= 20 && w.n <= TT_SD_MAX && tt_sd_pread_all_ns(fd, &w.place, sizeof w.place, (uint64_t)at + sizeof w.n)) {
                        uint64_t off = 0;
                        if (w.place <= 1) off = w.where(at);
                        else if ((w.place & 0x8000FFFFu) == 0x80000001u) off = (uint64_t)at + 4;   /* legacy v1 (pre-3219da38b): no place word */
                        if (off) {
                            if (w.n > out->capacity()) {
                                need_more = w.n;
                            } else {
                                out->resize(w.n);
                                if (tt_sd_pread_all_ns(fd, out->data(), w.n, off)) return true;
                            }
                        }
                    }
                }
            }
        }
        if (!need_more) break;
        hint = need_more;
    }
    if (tt::try_vec_grow(*out, TT_SD_NOBODY.n))
        out->assign(TT_SD_NOBODY.sd, TT_SD_NOBODY.sd + TT_SD_NOBODY.n);
    else
        out->clear();
    return true;
}

/* A shared event, mutex, semaphore or timer (tt_shared_page, one layout for 32- and 64-bit processes): the second half
 * of its page is a length and up to 2044 bytes; a longer descriptor goes into the tail, and one that replaces another. Under
 * tt_shobj_lock, or before another process has the page. */
constexpr size_t TT_SHOBJ_SD_OFF = 2048, TT_SHOBJ_SD_MAX = 2044;
constexpr uint32_t TT_SHOBJ_SD_IN_TAIL = 0xFFFFFFFFu;
constexpr off_t TT_SD_TAIL_OFF = 4096;   /* behind the one page of a shared object, a section's record, a job, a private namespace */
static inline bool tt_shobj_sd_put(int fd, void *page, const std::vector<BYTE> &sd)
{
    BYTE *slot = (BYTE *)page + TT_SHOBJ_SD_OFF;
    uint32_t n = (uint32_t)sd.size();
    if (!n || (n <= TT_SHOBJ_SD_MAX && !__atomic_load_n((uint32_t *)slot, __ATOMIC_RELAXED))) memcpy(slot + 4, sd.data(), n);
    else if (tt_sd_tail_put(fd, TT_SD_TAIL_OFF, sd)) n = TT_SHOBJ_SD_IN_TAIL;
    else return false;
    __atomic_store_n((uint32_t *)slot, n, __ATOMIC_RELEASE);
    return true;
}
static inline bool tt_shobj_sd_get(int fd, const void *page, std::vector<BYTE> *out)
{
    const BYTE *slot = (const BYTE *)page + TT_SHOBJ_SD_OFF;
    uint32_t n = __atomic_load_n((const uint32_t *)slot, __ATOMIC_ACQUIRE);
    if (n == TT_SHOBJ_SD_IN_TAIL) return tt_sd_tail_get(fd, TT_SD_TAIL_OFF, out);
    if (n < 20 || n > TT_SHOBJ_SD_MAX) return false;
    out->assign(slot + 4, slot + 4 + n);
    return true;
}

/* A pagefile section's file is its data, with no page of ours: an extended attribute, up to 64 KiB where the file system
 * has them (tmpfs: Linux 6.6). Where this fails a named section becomes a record with a tail (tt_named_section_open). */
constexpr const char *TT_SD_XATTR = "user.titania.sd";
static inline bool tt_sd_xattr_put(int fd, const std::vector<BYTE> &sd) { return !fsetxattr(fd, TT_SD_XATTR, sd.data(), sd.size(), 0); }
static inline bool tt_sd_xattr_get(int fd, std::vector<BYTE> *out)
{
    BYTE small[1024];
    ssize_t r = fgetxattr(fd, TT_SD_XATTR, small, sizeof small);
    if (r >= 20) { out->assign(small, small + r); return true; }
    if (r >= 0 || errno != ERANGE) return false;
    out->resize(65536 /* XATTR_SIZE_MAX */);
    r = fgetxattr(fd, TT_SD_XATTR, out->data(), out->size());
    out->resize(r >= 20 ? (size_t)r : 0);
    return !out->empty();
}

#endif
