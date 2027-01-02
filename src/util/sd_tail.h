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

/* 64 cacheline-padded stripes keyed by (fd, at) live out-of-line in security_objects.cpp so all
 * includers share one non-COMDAT tt_sd_tail_lock ctor/dtor definition. */
struct tt_sd_tail_stripe;

struct tt_sd_tail_lock {
    tt_sd_tail_stripe *st;
    int fd; off_t at;
    uint64_t rd_gen;
    bool is_wr;
    bool ok;
    bool set(int cmd, short type);
    bool set_blocking(short type);
    tt_sd_tail_lock(int f, off_t a, short type);
    ~tt_sd_tail_lock();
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
