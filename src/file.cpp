/*
 * Files: standard handles, CreateFile, ReadFile/WriteFile, NtReadFile/NtWriteFile, file pointers and sizes,
 * information by handle, anonymous pipes.
 * The rest of the group (shared declarations in file_internal.h): file_lock.cpp (byte-range locks, the session
 * hint page), file_path.cpp (path-based APIs, directories, drives, FindFirstFile, the A functions), file_map.cpp
 * (file mappings, SEC_IMAGE sections).
 * Paths are translated by tt_win_to_unix (drive mapping + case-insensitive resolution).
 */
#include "nt_io.h"
#include "console_session.h"
#include "frame_trace.h"
#include "util/apc_hold.h"
#include "util/code_ptr.h"
#include "util/endian.h"
#include "util/handle_rights.h"
#include "util/fd_sync.h"
#include "util/file_stamp.h"
#include "util/filetime.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/host_clock.h"
#include "util/host_move.h"
#include "util/host_stat.h"
#include "util/keep_errno.h"
#include "util/mb_tail.h"
#include "util/overlapped.h"
#include "util/read_once.h"
#include "util/readlink_str.h"
#include "util/retire_drain.h"
#include "util/retire_obj.h"
#include "util/host_io.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/sa_copy.h"
#include "util/share_map.h"
#include "util/sd_tail.h"
#include "util/open_eintr.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/vm_known.h"
#include "util/wow64_mirror.h"
#include "file_internal.h"
#include "util/dos_attrib.h"
#include "util/utf16.h"
#include "util/volume.h"
#include "nt_internal.h"
#include "nt_hook_call.h"
#include <sys/uio.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <linux/fs.h>
#ifndef PROC_SUPER_MAGIC
#define PROC_SUPER_MAGIC 0x9fa0
#endif
#include <new>

#define TT_NOSP __attribute__((no_stack_protector))
extern "C" bool tt_lazy_export_dir(const void *addr, size_t len); /* src/loader.cpp */
extern bool tt_vm_cow_materialize(void *addr, size_t len);        /* src/kernel32_vm.cpp */
extern bool tt_vm_ws_materialize(const void *addr, size_t len);   /* src/kernel32_vm.cpp */
extern size_t tt_write_watch_count;                               /* src/writewatch.cpp */
extern uintptr_t tt_write_watch_min;                              /* src/writewatch.cpp */
extern uintptr_t tt_write_watch_max;                              /* src/writewatch.cpp */
extern bool tt_write_watch_overlaps_iov(const struct iovec *iov, size_t n);

struct file_mbi_t {
    void *base;
    void *alloc_base;
    DWORD alloc_prot;
    SIZE_T region_size;
    DWORD state;
    DWORD protect;
    DWORD type;
};
static_assert(sizeof(file_mbi_t) == (sizeof(void *) == 8 ? 48 : 28), "MEMORY_BASIC_INFORMATION layout");

static bool file_ww_overlaps(const void *p, size_t n)
{
    if (__builtin_expect(__atomic_load_n(&tt_write_watch_count, __ATOMIC_ACQUIRE) == 0, 1)) return false;
    uintptr_t a = (uintptr_t)p, end = a + n;
    uintptr_t wmin = __atomic_load_n(&tt_write_watch_min, __ATOMIC_ACQUIRE);
    uintptr_t wmax = __atomic_load_n(&tt_write_watch_max, __ATOMIC_ACQUIRE);
    if (end <= wmin || a >= wmax) return false;
    struct iovec iov = { const_cast<void *>(p), n };
    return tt_write_watch_overlaps_iov(&iov, 1);
}

static bool file_vq_walk(uintptr_t a, uintptr_t end, bool write, NTSTATUS *pst)
{
    const DWORD mask = write ? 0xCCu /* RW | WC | ERW | EWC */ : 0xFEu /* R..EWC */;
    bool need_cow = false;
    uintptr_t cur = a;
    while (cur < end) {
        file_mbi_t mbi = {};
        DWORD err = 0;
        if (!tt_virtual_query((const void *)cur, &mbi, sizeof(mbi), &err) || mbi.state != 0x1000u /* MEM_COMMIT */) {
            if (pst) *pst = STATUS_ACCESS_VIOLATION;
            return false;
        }
        if (mbi.protect & 0x100u /* PAGE_GUARD */) {
            tt_peek_fault_vm = 0;
            bool ok;
            if (write) ok = tt_touch_write_byte((void *)cur);
            else { uint8_t b; ok = tt_peek_u8((const void *)cur, &b); }
            if (!ok) {
                if (pst) *pst = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */ : STATUS_ACCESS_VIOLATION;
                return false;
            }
            uintptr_t next_pg = (cur | 4095u) + 1;
            if (next_pg <= cur || next_pg >= end) break;
            cur = next_pg;
            continue;
        }
        if (!(mbi.protect & mask)) {
            if (pst) *pst = STATUS_ACCESS_VIOLATION;
            return false;
        }
        if (write && (mbi.protect & 0x88u /* WRITECOPY | EXECUTE_WRITECOPY */))
            need_cow = true;
        uintptr_t next = 0;
        if (!mbi.region_size || __builtin_add_overflow((uintptr_t)mbi.base, (uintptr_t)mbi.region_size, &next) || next <= cur) {
            if (pst) *pst = STATUS_ACCESS_VIOLATION;
            return false;
        }
        cur = next < end ? next : end;
    }
    (void)tt_lazy_export_dir((const void *)a, end - a);
    if (write && need_cow) tt_vm_cow_materialize((void *)a, end - a);
    (void)tt_vm_ws_materialize((const void *)a, end - a);
    return true;
}

static WINAPI __attribute__((noinline)) bool file_buf_writable_slow_ms(void *p, size_t n, bool user_only, NTSTATUS *pst)
{
    if (!n) return true;
    if (!p) { if (pst) *pst = STATUS_ACCESS_VIOLATION; return false; }
    uintptr_t a = (uintptr_t)p, end = 0;
    if (__builtin_add_overflow(a, n, &end)) { if (pst) *pst = STATUS_ACCESS_VIOLATION; return false; }
    if (user_only) {
        uintptr_t max = tt_probe_user_max();
        if (a > max || end - 1 > max) { if (pst) *pst = STATUS_ACCESS_VIOLATION; return false; }
    }
    /* Preserve Win11 ProbeForWrite WriteWatch semantics when buffer overlaps a MEM_WRITE_WATCH range. */
    if (file_ww_overlaps(p, n)) {
        if (user_only) {
            NTSTATUS st = 0;
            bool ok = tt_probe_write_range(p, n, &st);
            if (!ok && pst) *pst = st;
            return ok;
        }
        tt_peek_fault_vm = 0;
        bool ok = tt_mem_writable(p, n);
        if (!ok && pst) *pst = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : STATUS_ACCESS_VIOLATION;
        return ok;
    }
    int w = tt_vm_range_writable(p, n);
    if (w > 0) {
        if (tt_vm_known_as(p, n, TT_MEM_READY)) return true;
        (void)tt_lazy_export_dir(p, n);
        tt_vm_cow_materialize(p, n);
        if (tt_vm_ws_materialize(p, n)) w = tt_vm_range_writable(p, n);
        if (w > 0) return true;
        if (pst) *pst = STATUS_ACCESS_VIOLATION;
        return false;
    }
    if (w < 0) {
        if (user_only) {
            NTSTATUS st = 0;
            bool ok = tt_probe_write_range(p, n, &st);
            if (!ok && pst) *pst = st;
            return ok;
        }
        tt_peek_fault_vm = 0;
        bool ok = tt_mem_writable(p, n);
        if (!ok && pst) *pst = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : STATUS_ACCESS_VIOLATION;
        return ok;
    }
    return file_vq_walk(a, end, true, pst);
}

static WINAPI __attribute__((noinline)) bool file_buf_readable_slow_ms(const void *p, size_t n, bool user_only, NTSTATUS *pst)
{
    if (!n) return true;
    if (!p) { if (pst) *pst = STATUS_ACCESS_VIOLATION; return false; }
    uintptr_t a = (uintptr_t)p, end = 0;
    if (__builtin_add_overflow(a, n, &end)) { if (pst) *pst = STATUS_ACCESS_VIOLATION; return false; }
    if (user_only) {
        uintptr_t max = tt_probe_user_max();
        if (a > max || end - 1 > max) { if (pst) *pst = STATUS_ACCESS_VIOLATION; return false; }
    }
    int w = tt_vm_range_writable(p, n);
    if (w > 0) {
        if (tt_vm_known_as(p, n, TT_MEM_READY)) return true;
        (void)tt_lazy_export_dir(p, n);
        (void)tt_vm_ws_materialize(p, n);
        return true;
    }
    if (w < 0) {
        if (user_only) {
            NTSTATUS st = 0;
            bool ok = tt_probe_read_range(p, n, &st);
            if (!ok && pst) *pst = st;
            return ok;
        }
        tt_peek_fault_vm = 0;
        bool ok = tt_mem_readable(p, n);
        if (!ok && pst) *pst = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : STATUS_ACCESS_VIOLATION;
        return ok;
    }
    return file_vq_walk(a, end, false, pst);
}

static inline __attribute__((always_inline)) bool file_buf_writable_fast(void *p, size_t n, bool user_only, NTSTATUS *pst)
{
    if (!n) return true;
    if (!p) { if (pst) *pst = STATUS_ACCESS_VIOLATION; return false; }
    if (__builtin_expect(__atomic_load_n(&tt_write_watch_count, __ATOMIC_ACQUIRE) == 0, 1) &&
        tt_vm_known_as(p, n, TT_MEM_READY)) {
        if (!user_only) return true;
        uintptr_t a = (uintptr_t)p, max = tt_probe_user_max();
        if (__builtin_expect(a <= max && n - 1 <= max - a, 1)) return true;
    }
    return file_buf_writable_slow_ms(p, n, user_only, pst);
}

static inline __attribute__((always_inline)) bool file_buf_readable_fast(const void *p, size_t n, bool user_only, NTSTATUS *pst)
{
    if (!n) return true;
    if (!p) { if (pst) *pst = STATUS_ACCESS_VIOLATION; return false; }
    if (tt_vm_known_as(p, n, TT_MEM_READY)) {
        if (!user_only) return true;
        uintptr_t a = (uintptr_t)p, max = tt_probe_user_max();
        if (__builtin_expect(a <= max && n - 1 <= max - a, 1)) return true;
    }
    return file_buf_readable_slow_ms(p, n, user_only, pst);
}
#ifdef __x86_64__
extern "C" WINAPI __attribute__((visibility("hidden"))) long tt_host_syscall3_ms(long nr, long a1, long a2, long a3);
#endif
static inline __attribute__((always_inline)) long file_host_read_ms(int fd, void *buf, size_t n)
{
#ifdef __x86_64__
    long r;
    do r = tt_host_syscall3_ms(SYS_read, (long)fd, (long)(uintptr_t)buf, (long)n);
    while (__builtin_expect(r == -(long)EINTR, 0));
    return r;
#else
    ssize_t r;
    do r = read(fd, buf, n); while (r < 0 && errno == EINTR);
    return r < 0 ? -(long)errno : (long)r;
#endif
}
static inline __attribute__((always_inline)) long file_host_write_ms(int fd, const void *buf, size_t n)
{
#ifdef __x86_64__
    long r;
    do r = tt_host_syscall3_ms(SYS_write, (long)fd, (long)(uintptr_t)buf, (long)n);
    while (__builtin_expect(r == -(long)EINTR, 0));
    return r;
#else
    ssize_t r;
    do r = write(fd, buf, n); while (r < 0 && errno == EINTR);
    return r < 0 ? -(long)errno : (long)r;
#endif
}
static inline __attribute__((always_inline)) int64_t file_host_lseek_ms(int fd, int64_t off, int whence)
{
#ifdef __x86_64__
    return (int64_t)tt_host_syscall3_ms(SYS_lseek, (long)fd, (long)off, (long)whence);
#else
    off_t r = lseek(fd, (off_t)off, whence);
    return r < 0 ? -(int64_t)errno : (int64_t)r;
#endif
}
static inline __attribute__((always_inline)) long file_host_fstat_ms(int fd, struct stat *st)
{
#ifdef __x86_64__
    return tt_host_syscall3_ms(SYS_fstat, (long)fd, (long)(uintptr_t)st, 0);
#else
    return fstat(fd, st) < 0 ? -(long)errno : 0;
#endif
}
static inline __attribute__((always_inline)) bool file_poke_i64(LONGLONG *p, LONGLONG v)
{
#ifdef __x86_64__
    return tt_poke(p, v);
#else
    uint32_t lo = (uint32_t)(uint64_t)v, hi = (uint32_t)((uint64_t)v >> 32);
    return tt_poke((uint32_t *)p, lo) && tt_poke((uint32_t *)p + 1, hi);
#endif
}
extern WINAPI void tt_object_destroy_ms(tt_object *o);
static inline __attribute__((always_inline)) void file_oref_drop(tt_object *o)
{
    if (o && __atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) == 0) tt_object_destroy_ms(o);
}
bool tt_dev_is_no_xattr(dev_t dev);
void tt_dev_mark_no_xattr(dev_t dev);
#include <unordered_map>
#include <unordered_set>
#include <vector>
static HANDLE std_handles[3];
static bool std_handles_set[3];
static pthread_mutex_t std_handles_lock = PTHREAD_MUTEX_INITIALIZER;
/* a child's inherited std pipe (spawn.cpp) whose copy is also the host's fd 0-2: closing the handle drops that
 * copy too, or the other end never sees the pipe close (Go's os tests: the parent read stdout to EOF forever) */
static tt_object *std_host_twin[3];
static pthread_mutex_t mode_extra_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<tt_object *, DWORD> *mode_extra_map;
static uint32_t mode_extra_count = 0;
static std::unordered_set<tt_object *> *dyn_wt_set;
static uint32_t dyn_wt_count = 0;
struct FileTimeFreeze {
    uint8_t mask;   /* bit 0: access, bit 1: write */
    tt_ftime atime, mtime;
};
static std::unordered_map<tt_object *, FileTimeFreeze> *time_freeze_map;
static uint32_t time_freeze_count = 0;
static bool regular_fd(int fd);

static bool file_needs_dyn_wt(tt_object *o)
{
    if (!o || o->u.file.fd <= 2 || o->u.file.is_dir || o->u.file.pipe || o->u.file.sock ||
        o->u.file.comm || o->u.file.hid || o->u.file.disk || !regular_fd(o->u.file.fd))
        return false;
    int fl = fcntl(o->u.file.fd, F_GETFL);
    return fl >= 0 && !(fl & (O_DSYNC | O_PATH));
}
static void file_set_mode_extra(tt_object *o, DWORD extra)
{
    if (!o || !extra) return;
    tt::SysvScopedLock l(mode_extra_lock);
    if (!mode_extra_map) mode_extra_map = new (std::nothrow) std::unordered_map<tt_object *, DWORD>();
    if (!mode_extra_map) return;
    auto it = mode_extra_map->find(o);
    if (it != mode_extra_map->end()) {
        it->second |= extra;
    } else if (tt::try_hash_insert_probe(*mode_extra_map)) {
        mode_extra_map->emplace(o, extra);
        __atomic_add_fetch(&mode_extra_count, 1, __ATOMIC_RELEASE);
    }
}
static void file_clear_mode_extra(tt_object *o)
{
    if (!o || (!__atomic_load_n(&mode_extra_count, __ATOMIC_ACQUIRE) &&
               !__atomic_load_n(&dyn_wt_count, __ATOMIC_ACQUIRE) &&
               !__atomic_load_n(&time_freeze_count, __ATOMIC_ACQUIRE))) return;
    tt::SysvScopedLock l(mode_extra_lock);
    if (mode_extra_map && mode_extra_map->erase(o)) __atomic_sub_fetch(&mode_extra_count, 1, __ATOMIC_RELEASE);
    if (dyn_wt_set && dyn_wt_set->erase(o)) __atomic_sub_fetch(&dyn_wt_count, 1, __ATOMIC_RELEASE);
    if (time_freeze_map && time_freeze_map->erase(o)) __atomic_sub_fetch(&time_freeze_count, 1, __ATOMIC_RELEASE);
}
extern "C" void tt_file_set_mode_extra(tt_object *o, DWORD extra)
{
    file_set_mode_extra(o, extra);
    if ((extra & 0x02u /* FILE_WRITE_THROUGH */) && file_needs_dyn_wt(o)) {
        tt::SysvScopedLock l(mode_extra_lock);
        if (!dyn_wt_set) dyn_wt_set = new (std::nothrow) std::unordered_set<tt_object *>();
        if (dyn_wt_set && !dyn_wt_set->count(o) && tt::try_hash_insert_probe(*dyn_wt_set) && dyn_wt_set->insert(o).second)
            __atomic_add_fetch(&dyn_wt_count, 1, __ATOMIC_RELEASE);
    }
}
void tt_file_update_mode_flags(tt_object *o, DWORD mode)
{
    if (!o) return;
    DWORD want = mode & 0x16u;   /* WRITE_THROUGH (0x02), SEQUENTIAL_ONLY (0x04), SYNCHRONOUS_IO_ALERT (0x10) */
    bool need_dyn = (want & 0x02u) && file_needs_dyn_wt(o);
    {
        tt::SysvScopedLock l(mode_extra_lock);
        if (mode_extra_map) {
            auto it = mode_extra_map->find(o);
            DWORD keep = it != mode_extra_map->end() ? (it->second & 0x08u) : 0u;   /* preserve FILE_NO_INTERMEDIATE_BUFFERING */
            DWORD nv = keep | want;
            if (nv) {
                if (it != mode_extra_map->end()) it->second = nv;
                else if (tt::try_hash_insert_probe(*mode_extra_map)) { mode_extra_map->emplace(o, nv); __atomic_add_fetch(&mode_extra_count, 1, __ATOMIC_RELEASE); }
            } else if (it != mode_extra_map->end()) {
                mode_extra_map->erase(it);
                __atomic_sub_fetch(&mode_extra_count, 1, __ATOMIC_RELEASE);
            }
        } else if (want) {
            mode_extra_map = new (std::nothrow) std::unordered_map<tt_object *, DWORD>();
            if (mode_extra_map && tt::try_hash_insert_probe(*mode_extra_map)) {
                mode_extra_map->emplace(o, want);
                __atomic_add_fetch(&mode_extra_count, 1, __ATOMIC_RELEASE);
            }
        }
        if (need_dyn) {
            if (!dyn_wt_set) dyn_wt_set = new (std::nothrow) std::unordered_set<tt_object *>();
            if (dyn_wt_set && !dyn_wt_set->count(o) && tt::try_hash_insert_probe(*dyn_wt_set) && dyn_wt_set->insert(o).second)
                __atomic_add_fetch(&dyn_wt_count, 1, __ATOMIC_RELEASE);
        } else if (dyn_wt_set && dyn_wt_set->erase(o)) {
            __atomic_sub_fetch(&dyn_wt_count, 1, __ATOMIC_RELEASE);
        }
    }
    if (o->u.file.pipe) {
        extern void tt_pipe_set_alertable(tt_pipe *p, bool on);
        tt_pipe_set_alertable(o->u.file.pipe, (want & 0x10u) != 0);
    }
}
static __attribute__((noinline)) bool file_is_dyn_wt_slow(tt_object *o)
{
    tt::SysvScopedLock l(mode_extra_lock);
    return dyn_wt_set && dyn_wt_set->count(o) != 0;
}
static inline bool file_is_dyn_wt(tt_object *o)
{
    if (__builtin_expect(!__atomic_load_n(&dyn_wt_count, __ATOMIC_ACQUIRE), 1)) return false;
    return file_is_dyn_wt_slow(o);
}
static __attribute__((noinline)) int file_dyn_wt_sync(tt_object *o, int fd)
{
    return file_is_dyn_wt_slow(o) ? tt_fd_sync(fd, true) : 0;
}
static __attribute__((noinline)) bool file_has_time_freeze_slow(tt_object *o)
{
    tt::SysvScopedLock l(mode_extra_lock);
    return time_freeze_map && time_freeze_map->count(o) != 0;
}
static inline bool file_has_time_freeze(tt_object *o)
{
    if (__builtin_expect(!__atomic_load_n(&time_freeze_count, __ATOMIC_ACQUIRE), 1)) return false;
    return file_has_time_freeze_slow(o);
}
void tt_file_update_time_freeze(tt_object *o, int64_t a, int64_t w)
{
    if (!o || o->u.file.fd < 0 || o->u.file.pipe || o->u.file.sock) return;
    bool need_freeze = (a == -1 || w == -1);
    bool need_unfreeze = (a == -2 || w == -2);
    if (!need_freeze && !need_unfreeze && !file_has_time_freeze(o)) return;
    struct stat st; tt_btime birth;
    bool have_st = need_freeze && !tt_stat_birth(o->u.file.fd, "", AT_EMPTY_PATH, &st, &birth);
    tt::SysvScopedLock l(mode_extra_lock);
    if (!time_freeze_map) {
        if (!need_freeze) return;
        time_freeze_map = new (std::nothrow) std::unordered_map<tt_object *, FileTimeFreeze>();
        if (!time_freeze_map) return;
    }
    auto it = time_freeze_map->find(o);
    if (it == time_freeze_map->end()) {
        if (!need_freeze || !have_st) return;
        FileTimeFreeze f = {};
        if (a == -1) { f.mask |= 1u; f.atime = tt_atime(st, birth); }
        if (w == -1) { f.mask |= 2u; f.mtime = tt_mtime(st, birth); }
        if (f.mask && tt::try_hash_insert_probe(*time_freeze_map)) {
            time_freeze_map->emplace(o, f);
            __atomic_add_fetch(&time_freeze_count, 1, __ATOMIC_RELEASE);
        }
        return;
    }
    FileTimeFreeze &f = it->second;
    if (a == -1 && have_st) { f.mask |= 1u; f.atime = tt_atime(st, birth); }
    else if (a == -2) f.mask &= ~1u;
    else if (a > 0 && (f.mask & 1u)) f.atime = tt_ft100_to_ftime((uint64_t)a);
    if (w == -1 && have_st) { f.mask |= 2u; f.mtime = tt_mtime(st, birth); }
    else if (w == -2) f.mask &= ~2u;
    else if (w > 0 && (f.mask & 2u)) f.mtime = tt_ft100_to_ftime((uint64_t)w);
    if (!f.mask) {
        time_freeze_map->erase(it);
        __atomic_sub_fetch(&time_freeze_count, 1, __ATOMIC_RELEASE);
    }
}
static __attribute__((noinline)) void file_restore_frozen_times_slow(tt_object *o, bool is_write)
{
    if (!o || o->u.file.fd < 0 || o->u.file.pipe || o->u.file.sock) return;
    FileTimeFreeze f = {};
    {
        tt::SysvScopedLock l(mode_extra_lock);
        if (!time_freeze_map) return;
        auto it = time_freeze_map->find(o);
        if (it == time_freeze_map->end()) return;
        f = it->second;
    }
    tt_ftime ts[2] = { { 0, UTIME_OMIT }, { 0, UTIME_OMIT } };
    bool any = false;
    if (f.mask & 1u) { ts[0] = f.atime; any = true; }
    if (is_write && (f.mask & 2u)) { ts[1] = f.mtime; any = true; }
    if (!any) return;
    int saved_errno = errno;
    if (tt_set_ftimes(o->u.file.fd, nullptr, ts) && errno == EBADF) {
        std::string cur;
        if (tt_handle_name(o, &cur))
            (void)tt_set_ftimes(AT_FDCWD, cur.c_str(), ts, o->u.file.link == TT_FILE_LINK ? AT_SYMLINK_NOFOLLOW : 0);
    }
    errno = saved_errno;
}
static inline void file_restore_frozen_times(tt_object *o, bool is_write)
{
    if (__builtin_expect(__atomic_load_n(&time_freeze_count, __ATOMIC_ACQUIRE) != 0, 0))
        file_restore_frozen_times_slow(o, is_write);
}
void tt_file_restore_frozen_times(tt_object *o, bool is_write)
{
    file_restore_frozen_times(o, is_write);
}
static int open_maybe_dsync(const char *path, int of, mode_t mode)
{
    int fd = tt_open_eintr(path, of | O_CLOEXEC, mode);
    if (__builtin_expect(fd < 0 && errno == EINVAL && (of & O_DSYNC), 0))
        fd = tt_open_eintr(path, (of & ~O_DSYNC) | O_CLOEXEC, mode);
    return fd;
}
/* what FileModeInformation shows of the FILE_FLAG_* an object was opened with, whatever it is (a directory, a link, a
 * device, by name or by file id), besides u.file.overlapped */
void tt_file_note_open_flags(tt_object *o, DWORD flags)
{
    if (o->u.file.unbuffered) flags &= ~0x20000000u;   /* tt_file_get_mode_flags has it from there */
    if (__builtin_expect(!(flags & 0xA8000000u), 1)) return;
    file_set_mode_extra(o, ((flags & 0x80000000u /* FILE_FLAG_WRITE_THROUGH */) ? 0x02u : 0u) | ((flags & 0x20000000u /* FILE_FLAG_NO_BUFFERING */) ? 0x08u : 0u) |
                           ((flags & 0x08000000u /* FILE_FLAG_SEQUENTIAL_SCAN */) ? 0x04u /* FILE_SEQUENTIAL_ONLY */ : 0u));
}
static WINAPI __attribute__((noinline, cold)) DWORD file_mode_extra_ms(tt_object *o)
{
    if (!__atomic_load_n(&mode_extra_count, __ATOMIC_ACQUIRE)) return 0;
    tt::ScopedLock l(mode_extra_lock);
    auto it = mode_extra_map ? mode_extra_map->find(o) : decltype(mode_extra_map->end()){};
    return mode_extra_map && it != mode_extra_map->end() ? it->second : 0;
}
DWORD tt_file_mode_extra(tt_object *o)   /* for another process that gets the handle (spawn.cpp) */
{
    return file_mode_extra_ms(o);
}
extern "C" WINAPI TT_NOSP DWORD tt_file_get_mode_flags_ms(tt_object *o)
{
    if (!o) return 0x20u;
    DWORD m = (o->u.file.overlapped ? 0u : 0x20u /* FILE_SYNCHRONOUS_IO_NONALERT */) |
              (o->u.file.unbuffered ? 0x08u /* FILE_NO_INTERMEDIATE_BUFFERING */ : 0u);
    if (__builtin_expect(__atomic_load_n(&mode_extra_count, __ATOMIC_ACQUIRE) != 0, 0)) {
        DWORD x = file_mode_extra_ms(o);
        if (x & 0x10u /* FILE_SYNCHRONOUS_IO_ALERT */) m &= ~0x20u;
        m |= x;
    }
    return m;
}
extern "C" DWORD tt_file_get_mode_flags(tt_object *o)
{
    return tt_file_get_mode_flags_ms(o);
}
extern "C" bool tt_dos_device_lookup_drive(char drive_lower, char *out, size_t cap);
extern bool tt_mailslot_any(void);
extern void tt_mailslot_destroy_obj(tt_object *o);
extern HANDLE tt_mailslot_open_client(const char *subname, DWORD acc, DWORD share, DWORD disp, DWORD flags);
extern bool tt_mailslot_read_win32(tt_object *o, void *buf, DWORD n, DWORD *nread, void *ov, BOOL *ok_out,
                                   void (WINAPI *apc)(DWORD, DWORD, void *) = nullptr, tt_thread *apc_th = nullptr);
extern bool tt_mailslot_write_win32(tt_object *o, const void *buf, DWORD n, DWORD *written, void *ov, BOOL *ok_out,
                                    void (WINAPI *apc)(DWORD, DWORD, void *) = nullptr, tt_thread *apc_th = nullptr);
extern bool tt_mailslot_write_nt(tt_object *o, tt_object *ev, void *apc, void *apc_ctx, void *iosb, const void *buf, ULONG len, NTSTATUS *st_out);
extern bool tt_mailslot_read_nt(tt_object *o, tt_object *ev, void *apc, void *apc_ctx, void *iosb, void *buf, ULONG len, NTSTATUS *st_out);

static pthread_mutex_t pipe_noslash_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<const tt_object *> *pipe_noslash_set = nullptr;
static std::atomic<uint32_t> pipe_noslash_cnt{ 0 };
static void pipe_noslash_add(const tt_object *o)
{
    if (!o) return;
    tt::SysvScopedLock l(pipe_noslash_lock);
    if (!pipe_noslash_set) pipe_noslash_set = new (std::nothrow) std::unordered_set<const tt_object *>();
    if (!pipe_noslash_set || pipe_noslash_set->count(o) || !tt::try_hash_insert_probe(*pipe_noslash_set)) return;
    if (pipe_noslash_set->insert(o).second) pipe_noslash_cnt.fetch_add(1, std::memory_order_release);
}
static void pipe_noslash_del(const tt_object *o)
{
    if (!o || !pipe_noslash_cnt.load(std::memory_order_acquire)) return;
    tt::SysvScopedLock l(pipe_noslash_lock);
    if (pipe_noslash_set && pipe_noslash_set->erase(o)) pipe_noslash_cnt.fetch_sub(1, std::memory_order_release);
}
void tt_pipe_dir_no_slash_add(const tt_object *o) { pipe_noslash_add(o); }
bool tt_pipe_dir_no_slash_has(const tt_object *o)
{
    if (!o || !pipe_noslash_cnt.load(std::memory_order_acquire)) return false;
    tt::SysvScopedLock l(pipe_noslash_lock);
    return pipe_noslash_set && pipe_noslash_set->count(o) != 0;
}

extern void tt_share_close(tt_object *o);
extern void tt_flocks_release(tt_object *o);
extern bool tt_share_delete_pending(tt_object *o, nlink_t nlink);
extern NTSTATUS tt_share_set_disposition(tt_object *o, ULONG flags);
/* releases the share mode and deletes the file of a delete-on-close handle (needs the fd); a second call finds nothing */
static void file_cleanup(tt_object *o)
{
    if (o->u.file.pipe || o->u.file.sock || o->u.file.hid || o->u.file.comm) return;
    extern void tt_reparse_raw_del(dev_t dev, ino_t ino);
    struct stat del_st{};
    bool check_reparse_del = (o->u.file.delete_on_close || o->u.file.posix_delete) && o->u.file.fd >= 0 && !fstat(o->u.file.fd, &del_st);
    std::string del_path;
    if (check_reparse_del) {
        tt::Malloc<char> dp(tt_file_path_dup(o));
        if (dp) del_path = dp.get();
        extern bool tt_tx_stage_gone(tt_object *o, const char *path, uint8_t how, bool gone), tt_tx_stage_placed(int fd, const char *opened);
        if (dp && tt_tx_stage_placed(o->u.file.fd, dp)) o->u.file.delete_on_close = o->u.file.posix_delete = false;
        /* however this handle was opened; from here on it is a disposition of the file, which another handle can take back */
        tt_tx_stage_gone(o, nullptr, 2, true);
        tt_tx_stage_gone(o, nullptr, 1, false);
    }
    tt_share_close(o);
    o->u.file.delete_on_close = o->u.file.posix_delete = false;   /* the name may be a new file's from now on */
    if (check_reparse_del) {
        struct stat chk{};
        if (del_path.empty() || lstat(del_path.c_str(), &chk) != 0 || chk.st_dev != del_st.st_dev || chk.st_ino != del_st.st_ino)
            tt_reparse_raw_del(del_st.st_dev, del_st.st_ino);
    }
}
/* The share state goes with the last handle, while another thread may still be in a call on the object: such a call holds
 * this lock for reading, as share.cpp uses the state without a reference of its own. */
struct alignas(64) share_use_lock { pthread_rwlock_t l = PTHREAD_RWLOCK_INITIALIZER; };
static share_use_lock share_use[16];
static pthread_rwlock_t &share_use_of(const tt_object *o) { return share_use[((uintptr_t)o >> 6) & 15].l; }
/* The last handle was closed (iocp.cpp's tt_io_last_close), whatever references are left: requests that complete, calls of
 * other threads. As Windows' IRP_MJ_CLEANUP (bug: only the last reference did it, so after CloseHandle opening the file
 * again could fail with ERROR_SHARING_VIOLATION, and a delete-on-close file still existed). */
extern __thread bool tt_unwind_ending;
alignas(64) static tt_retire_obj_node *g_retire_obj_head = nullptr;
static uint32_t g_retire_obj_defer = 0;
static tt_retire_drain_hook *g_retire_drain_head = nullptr;
static uint32_t g_retire_drain_pending = 0;
alignas(64) static pthread_mutex_t g_retire_obj_free_lock = PTHREAD_MUTEX_INITIALIZER;
static tt_retire_obj_node *g_retire_obj_free_head = nullptr;
static uint32_t g_retire_obj_free_cnt = 0;
static constexpr uint32_t TLS_RETIRE_OBJ_CAP = 8;
static __thread tt_retire_obj_node *tls_retire_head = nullptr;
static __thread uint32_t tls_retire_cnt = 0;
static __thread int8_t tls_retire_state = 0; /* 0 = unarmed, 1 = armed, -1 = exited/disabled */
static pthread_key_t tls_retire_key;
static bool tls_retire_key_ready = false;

static void tls_retire_obj_dtor(void *)
{
    tt_retire_obj_node *head = nullptr;
    {
        tt::NoStop ns;
        tls_retire_state = -1;
        head = tls_retire_head;
        tls_retire_head = nullptr;
        tls_retire_cnt = 0;
    }
    if (!head) return;
    tt_retire_obj_node *excess = nullptr;
    {
        tt::SysvScopedLock l(g_retire_obj_free_lock);
        while (head && g_retire_obj_free_cnt < 64) {
            tt_retire_obj_node *n = head;
            head = n->next;
            n->next = g_retire_obj_free_head;
            g_retire_obj_free_head = n;
            g_retire_obj_free_cnt++;
        }
        excess = head;
    }
    while (excess) {
        tt_retire_obj_node *n = excess;
        excess = n->next;
        delete n;
    }
}
__attribute__((constructor)) static void tls_retire_obj_key_init(void)
{
    if (pthread_key_create(&tls_retire_key, tls_retire_obj_dtor) == 0)
        tls_retire_key_ready = true;
}

void tt_retire_obj_defer_enter(void) { __atomic_add_fetch(&g_retire_obj_defer, 1u, __ATOMIC_SEQ_CST); }
void tt_retire_obj_defer_leave(void) { __atomic_sub_fetch(&g_retire_obj_defer, 1u, __ATOMIC_SEQ_CST); }

WINAPI void tt_retire_drain_register(tt_retire_drain_hook *h)
{
    if (!h || !h->fn) return;
    if (__atomic_load_n(&h->registered, __ATOMIC_ACQUIRE) == 2u) return;
    const bool ending = tt_unwind_ending;
    if (!ending) tt_nosuspend_enter();
    uint32_t z = 0;
    const bool won = __atomic_compare_exchange_n(&h->registered, &z, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    if (won) {
        tt_retire_drain_hook *head = __atomic_load_n(&g_retire_drain_head, __ATOMIC_RELAXED);
        do { h->next = head; }
        while (!__atomic_compare_exchange_n(&g_retire_drain_head, &head, h, true, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED));
        __atomic_store_n(&h->registered, 2u, __ATOMIC_RELEASE);
    }
    if (!ending) tt_nosuspend_leave();
    if (!won) {
        for (unsigned spins = 0; __atomic_load_n(&h->registered, __ATOMIC_ACQUIRE) != 2u; spins++) {
            if (spins < 32u) __builtin_ia32_pause();
            else sched_yield();
        }
    }
}

WINAPI __attribute__((no_stack_protector)) void tt_retire_drain_mark(tt_retire_drain_hook *h)
{
    if (!h || !h->fn) return;
    if (__builtin_expect(__atomic_load_n(&h->registered, __ATOMIC_ACQUIRE) != 2u, 0))
        tt_retire_drain_register(h);
    __atomic_store_n(&h->pending, 1u, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_retire_drain_pending, 1u, __ATOMIC_SEQ_CST);
}

static void retire_drain_rearm_global(void *p)
{
    if (p) __atomic_store_n(&g_retire_drain_pending, 1u, __ATOMIC_SEQ_CST);
}
static void retire_drain_rearm_hook(void *p)
{
    if (p) tt_retire_drain_mark((tt_retire_drain_hook *)p);
}

static __attribute__((noinline, cold)) void retire_drain_hooks_slow(void)
{
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb() || __atomic_load_n(&g_retire_obj_defer, __ATOMIC_ACQUIRE) != 0, 0))
        return;
    tt::UnwindUndo global_rearm(nullptr, retire_drain_rearm_global, /*at_end=*/true);
    tt::UnwindUndo hook_rearm(nullptr, retire_drain_rearm_hook, /*at_end=*/true);
    for (;;) {
        if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb() || __atomic_load_n(&g_retire_obj_defer, __ATOMIC_ACQUIRE) != 0, 0))
            return;
        {
            tt::NoStop ns;
            if (!__atomic_exchange_n(&g_retire_drain_pending, 0u, __ATOMIC_SEQ_CST))
                return;
            global_rearm.held((void *)1);
        }
        if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || __atomic_load_n(&g_retire_obj_defer, __ATOMIC_SEQ_CST) != 0, 0)) {
            __atomic_store_n(&g_retire_drain_pending, 1u, __ATOMIC_SEQ_CST);
            global_rearm.held(nullptr);
            if (tt_nosuspend == 0 && !tt_unwind_ending && __atomic_load_n(&g_retire_obj_defer, __ATOMIC_SEQ_CST) == 0) continue;
            return;
        }
        bool retry = false;
        for (tt_retire_drain_hook *h = __atomic_load_n(&g_retire_drain_head, __ATOMIC_SEQ_CST); h; h = h->next) {
            if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || __atomic_load_n(&g_retire_obj_defer, __ATOMIC_SEQ_CST) != 0, 0)) {
                __atomic_store_n(&g_retire_drain_pending, 1u, __ATOMIC_SEQ_CST);
                global_rearm.held(nullptr);
                if (tt_nosuspend == 0 && !tt_unwind_ending && __atomic_load_n(&g_retire_obj_defer, __ATOMIC_SEQ_CST) == 0) { retry = true; break; }
                return;
            }
            {
                tt::NoStop ns;
                if (!__atomic_exchange_n(&h->pending, 0u, __ATOMIC_SEQ_CST))
                    continue;
                hook_rearm.held(h);
            }
            if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || __atomic_load_n(&g_retire_obj_defer, __ATOMIC_SEQ_CST) != 0, 0)) {
                {
                    tt::NoStop ns;
                    hook_rearm.held(nullptr);
                    __atomic_store_n(&h->pending, 1u, __ATOMIC_SEQ_CST);
                    __atomic_store_n(&g_retire_drain_pending, 1u, __ATOMIC_SEQ_CST);
                    global_rearm.held(nullptr);
                }
                if (tt_nosuspend == 0 && !tt_unwind_ending && __atomic_load_n(&g_retire_obj_defer, __ATOMIC_SEQ_CST) == 0) { retry = true; break; }
                return;
            }
            h->fn();
            hook_rearm.held(nullptr);
        }
        global_rearm.held(nullptr);
        if (!retry) return;
    }
}

static void retire_obj_push_list(tt_retire_obj_node *list)
{
    tt_retire_obj_node *tail = list;
    while (tail->next) tail = tail->next;
    tt_retire_obj_node *head = __atomic_load_n(&g_retire_obj_head, __ATOMIC_RELAXED);
    do { tail->next = head; }
    while (!__atomic_compare_exchange_n(&g_retire_obj_head, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

static WINAPI __attribute__((noinline, cold)) tt_retire_obj_node *retire_obj_alloc_slow(void)
{
    tt_retire_obj_node *n = nullptr;
    {
        tt::SysvScopedLock l(g_retire_obj_free_lock);
        if (g_retire_obj_free_head) {
            n = g_retire_obj_free_head;
            g_retire_obj_free_head = n->next;
            g_retire_obj_free_cnt--;
        }
    }
    if (!n) n = new (std::nothrow) tt_retire_obj_node();
    return n;
}
WINAPI TT_NOSP tt_retire_obj_node *tt_retire_obj_alloc(tt_object *o, HANDLE h)
{
    tt_retire_obj_node *n = nullptr;
    if (__builtin_expect(tls_retire_head != nullptr && !tt_unwind_ending, 1)) {
        tt::NoStop ns;
        n = tls_retire_head;
        if (n) {
            tls_retire_head = n->next;
            tls_retire_cnt--;
        }
    }
    if (__builtin_expect(!n, 0)) n = retire_obj_alloc_slow();
    if (n) { n->obj = o; n->h = h; n->next = nullptr; }
    return n;
}
static WINAPI __attribute__((noinline, cold)) void retire_obj_tls_init_slow(void)
{
    if (tls_retire_key_ready && pthread_setspecific(tls_retire_key, (void *)1) == 0)
        tls_retire_state = 1;
    else
        tls_retire_state = -1;
}
static WINAPI __attribute__((noinline, cold)) void retire_obj_free_slow(tt_retire_obj_node *n)
{
    {
        tt::SysvScopedLock l(g_retire_obj_free_lock);
        if (g_retire_obj_free_cnt < 64) {
            n->obj = nullptr;
            n->h = nullptr;
            n->next = g_retire_obj_free_head;
            g_retire_obj_free_head = n;
            g_retire_obj_free_cnt++;
            return;
        }
    }
    delete n;
}
WINAPI TT_NOSP void tt_retire_obj_free(tt_retire_obj_node *n)
{
    if (!n) return;
    if (__builtin_expect(tls_retire_cnt < TLS_RETIRE_OBJ_CAP && tls_retire_state >= 0 && !tt_unwind_ending, 1)) {
        tt::NoStop ns;
        if (__builtin_expect(tls_retire_state == 0, 0)) retire_obj_tls_init_slow();
        if (__builtin_expect(tls_retire_state > 0 && tls_retire_cnt < TLS_RETIRE_OBJ_CAP, 1)) {
            n->obj = nullptr;
            n->h = nullptr;
            n->next = tls_retire_head;
            tls_retire_head = n;
            tls_retire_cnt++;
            return;
        }
    }
    retire_obj_free_slow(n);
}
WINAPI TT_NOSP void tt_retire_obj_push(tt_retire_obj_node *n)
{
    if (!n) return;
    tt_retire_obj_node *head = __atomic_load_n(&g_retire_obj_head, __ATOMIC_RELAXED);
    do { n->next = head; }
    while (!__atomic_compare_exchange_n(&g_retire_obj_head, &head, n, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
void tt_retire_obj_at_end(void *p) { tt_retire_obj_push((tt_retire_obj_node *)p); }
static WINAPI __attribute__((noinline, cold)) void retire_obj_drain_slow(void)
{
    bool has_teb = false;
    DWORD saved_err = 0;
    bool saved = false;
    auto save_le = [&]() {
        if (!saved) {
            has_teb = tt_thread_has_teb();
            if (has_teb) saved_err = tt_get_last_error();
            saved = true;
        }
    };
    for (;;) {
        if (__builtin_expect(!__atomic_load_n(&g_retire_obj_head, __ATOMIC_ACQUIRE), 1)) break;
        if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb() || __atomic_load_n(&g_retire_obj_defer, __ATOMIC_ACQUIRE) != 0, 0)) return;
        tt::UnwindUndo repush((void *)nullptr, [](void *p) { if (p) retire_obj_push_list((tt_retire_obj_node *)p); }, /*at_end=*/true);
        tt_retire_obj_node *list = nullptr;
        {
            tt::NoStop ns;
            list = __atomic_exchange_n(&g_retire_obj_head, (tt_retire_obj_node *)nullptr, __ATOMIC_SEQ_CST);
            repush.held(list);
        }
        if (!list) { repush.end(); break; }
        if (__builtin_expect(__atomic_load_n(&g_retire_obj_defer, __ATOMIC_SEQ_CST) != 0, 0)) {
            {
                tt::NoStop ns;
                repush.end();
                retire_obj_push_list(list);
            }
            if (__atomic_load_n(&g_retire_obj_defer, __ATOMIC_SEQ_CST) == 0) continue;
            return;
        }
        save_le();
        while (list) {
            tt_retire_obj_node *n = list;
            tt_retire_obj_node *nxt = n->next;
            {
                tt::NoStop ns;
                repush.held(nxt);
                n->next = nullptr;
            }
            list = nxt;
            HANDLE h = __atomic_load_n(&n->h, __ATOMIC_ACQUIRE);
            tt_object *o = n->obj;
            tt_retire_obj_free(n);
            if (h) tt_handle_close_if(h, o);
            if (o) tt_object_release(o);
        }
        repush.end();
        break;
    }
    if (__builtin_expect(__atomic_load_n(&g_retire_drain_pending, __ATOMIC_ACQUIRE) != 0, 0)) {
        save_le();
        retire_drain_hooks_slow();
    }
    if (saved && has_teb) tt_set_last_error(saved_err);
}
WINAPI TT_NOSP void tt_retire_obj_drain(void)
{
    if (__builtin_expect(__atomic_load_n(&g_retire_obj_head, __ATOMIC_ACQUIRE) != nullptr ||
                         __atomic_load_n(&g_retire_drain_pending, __ATOMIC_ACQUIRE) != 0, 0))
        retire_obj_drain_slow();
}

void tt_file_last_close(tt_object *o)
{
    tt_retire_obj_drain();
    if (o->u.file.locks) tt_flocks_release(o);   /* its byte-range locks too (bug: the file opened again was still locked) */
    if (__atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) == 1) { file_cleanup(o); return; }   /* the closing handle's: no other call */
    tt::SysvScopedWrLock l(share_use_of(o));
    file_cleanup(o);
}
bool tt_file_delete_pending(tt_object *o, nlink_t nlink)
{
    tt::SysvScopedRdLock l(share_use_of(o));
    return tt_share_delete_pending(o, nlink);
}
NTSTATUS tt_file_set_disposition(tt_object *o, ULONG flags)
{
    tt::SysvScopedRdLock l(share_use_of(o));
    if (__atomic_load_n(&o->handles, __ATOMIC_ACQUIRE) <= 0) return (NTSTATUS)0xC0000008;   /* STATUS_INVALID_HANDLE: closed meanwhile */
    return tt_share_set_disposition(o, flags);
}

/* TITANIA_DEBUG=2: how long the file is and how far it was read or written through its own position (a read at a given offset does
 * not move that) */
static __attribute__((noinline, cold)) void trace_file_end(const tt_object *o)
{
    struct stat st;
    if (o->u.file.fd <= 2 || !o->u.file.path || fstat(o->u.file.fd, &st) || !S_ISREG(st.st_mode)) return;
    thread_local uint32_t said;
    if (said >= 2000) return;
    const char *n = strrchr(o->u.file.path, '/');   /* (the name only: the path tells the account's name) */
    tt_log("file closed: %s size %lld position %lld%s\n", n ? n + 1 : o->u.file.path, (long long)st.st_size, (long long)lseek(o->u.file.fd, 0, SEEK_CUR),
           ++said == 2000 ? " (the last one logged on this thread)" : "");
}
void tt_file_object_destroy(tt_object *o)
{
    if (o->type == TT_OBJ_FILE) {
        for (int i = 0; i < 3; i++)   /* (while its fd is open: fd i is checked to still be that pipe) */
            if (__builtin_expect(__atomic_load_n(&std_host_twin[i], __ATOMIC_RELAXED) == o, 0)) {
                __atomic_store_n(&std_host_twin[i], (tt_object *)nullptr, __ATOMIC_RELAXED);
                struct stat a, b;
                int n = !fstat(o->u.file.fd, &a) && !fstat(i, &b) && a.st_dev == b.st_dev && a.st_ino == b.st_ino
                        ? tt_open_eintr("/dev/null", O_RDWR | O_CLOEXEC) : -1;
                if (n >= 0) { dup2(n, i); close(n); }
            }
        extern void tt_pipe_release(tt_object *o);
        if (o->u.file.fd < 0 && tt_mailslot_any()) tt_mailslot_destroy_obj(o);
        if (o->u.file.watch) tt_dirwatch_destroy(o);
        if (o->u.file.hid) tt_hid_release(o);   /* stops the reader before the fd closes */   /* completes a pending ReadDirectoryChangesW */
        if (o->u.file.xusb) tt_xusb_release(o);   /* unlists the handle, ends its waits */
        if (o->u.file.comm) { extern void tt_comm_release(tt_object *o); tt_comm_release(o); }   /* stops the engine before the fd closes */
        { extern uint32_t tt_winusb_dev_count; extern void tt_winusb_release(tt_object *o); if (__builtin_expect(__atomic_load_n(&tt_winusb_dev_count, __ATOMIC_ACQUIRE), 0)) tt_winusb_release(o); }
        if (o->u.file.pipe) { pipe_noslash_del(o); tt_pipe_release(o); }
        if (o->u.file.sock) tt_sock_destroy(o);   /* closes the fd */
        extern void tt_reparse_handle_close(tt_object *o);
        if (o->u.file.link == TT_FILE_LINK) tt_reparse_handle_close(o);
        file_cleanup(o);   /* an object that never had a handle */
        if (__builtin_expect(tt_debug >= 2, 0)) trace_file_end(o);
        if (o->u.file.fd > 2) {
            extern bool tt_vdl_any(void);
            extern void tt_vdl_forget(dev_t dev, ino_t ino);
            if (__builtin_expect(tt_vdl_any(), 0) && !o->u.file.pipe && !o->u.file.sock && !o->u.file.is_dir) {
                struct stat vst;
                if (!fstat(o->u.file.fd, &vst) && vst.st_nlink == 0) tt_vdl_forget(vst.st_dev, vst.st_ino);
            }
            close(o->u.file.fd);   /* releases its byte-range locks too */
        }
        if (o->u.file.locks) tt_flocks_release(o);
        extern void tt_nt_dir_object_destroyed(tt_object *o);
        tt_nt_dir_object_destroyed(o);
        file_clear_mode_extra(o);
        extern void tt_pipe_anon_object_destroyed(tt_object *o);
        if (!o->u.file.pipe) tt_pipe_anon_object_destroyed(o);
        free(o->u.file.path);
    } else if (o->type == TT_OBJ_FIND) {
        extern void tt_find_stream_destroy(tt_object *o);
        tt_find_stream_destroy(o);   /* u.find.dir too */
        free(o->u.find.dirpath); free(o->u.find.pattern); free(o->u.find.first);
    } else if (o->type == TT_OBJ_MAPPING) {
        extern void tt_file_map_untrack(tt_object *o);
        tt_file_map_untrack(o);
        extern void tt_known_sec_forget(tt_object *o);
        tt_known_sec_forget(o);
        extern void tt_named_section_release(int fd, const char *name);
        if (o->u.mapping.held) {   /* a file-backed named section: its hold */
            if (!o->name_released) tt_named_section_unhold(o->u.mapping.hold, o->u.mapping.slot, o->name);
            close(o->u.mapping.hold);
        }
        else if (o->u.mapping.fd >= 0 && o->name && !o->name_released) tt_named_section_release(o->u.mapping.fd, o->name);   /* named sections only carry a name */
        if (o->u.mapping.fd >= 0) close(o->u.mapping.fd);
        tt_memory_section_put(o->u.mapping.rsec);   /* a SEC_RESERVE section's commit state: the views keep theirs */
    }
}

extern "C" uint32_t tt_dos_device_drive_mask(void);
static __attribute__((noinline)) bool has_dos_drive(char drive_lower)
{
    if (drive_lower < 'a' || drive_lower > 'z') return false;
    return (tt_dos_device_drive_mask() & (1u << (drive_lower - 'a'))) != 0;
}

/* Cached realpath(tt_prefix) so canonical_prefix_path avoids repeated realpath() walks. */
static pthread_mutex_t prefix_real_lock = PTHREAD_MUTEX_INITIALIZER;
static std::string prefix_real_src, prefix_real_val, prefix_trimmed;
static bool get_prefix_real(std::string &pp_out, std::string &trim_out)
{
    if (!tt_prefix || !*tt_prefix) return false;
    std::string src;
    {
        tt::SysvScopedLock l(prefix_real_lock);
        if (!tt_prefix || !*tt_prefix) return false;
        if (prefix_real_src == tt_prefix && !prefix_real_val.empty()) {
            if (!tt::try_str_reserve(pp_out, prefix_real_val.size()) ||
                !tt::try_str_reserve(trim_out, prefix_trimmed.size()))
                return false;
            pp_out.assign(prefix_real_val);
            trim_out.assign(prefix_trimmed);
            return true;
        }
        size_t srclen = strlen(tt_prefix);
        if (!tt::try_str_reserve(src, srclen)) return false;
        src.assign(tt_prefix, srclen);
    }
    /* Resolve realpath() off prefix_real_lock so VFS walks never hold tt_nosuspend == 1. */
    tt::Malloc<char> pp(realpath(src.c_str(), nullptr));
    if (!pp) return false;
    size_t pplen = strlen(pp.get());
    while (pplen > 1 && pp.get()[pplen - 1] == '/') pplen--;
    size_t trimlen = src.size();
    while (trimlen > 1 && src[trimlen - 1] == '/') trimlen--;
    if (!tt::try_str_reserve(pp_out, pplen) ||
        !tt::try_str_reserve(trim_out, trimlen))
        return false;
    pp_out.assign(pp.get(), pplen);
    trim_out.assign(src.data(), trimlen);
    {
        tt::SysvScopedLock l(prefix_real_lock);
        if (tt_prefix && src == tt_prefix && (prefix_real_src != src || prefix_real_val.empty()) &&
            tt::try_str_reserve(prefix_real_src, src.size()) &&
            tt::try_str_reserve(prefix_real_val, pplen) &&
            tt::try_str_reserve(prefix_trimmed, trimlen)) {
            prefix_real_src.assign(src);
            prefix_real_val.assign(pp_out);
            prefix_trimmed.assign(trim_out);
        }
    }
    return true;
}

/* the folder dir lies in the prefix or in its drive_c, which may be a link to another disk (Lutris), not behind a link to another place of the host (file_path.cpp) */
bool tt_really_in_prefix(const char *dir)
{
    std::string pp, trim;
    tt::Malloc<char> rp(realpath(dir, nullptr));
    if (!rp || !get_prefix_real(pp, trim)) return false;
    auto below = [&](const char *top) { const size_t n = strlen(top); return !strncmp(rp.get(), top, n) && (!rp.get()[n] || rp.get()[n] == '/'); };
    if (below(pp.c_str())) return true;
    tt::Malloc<char> drive(realpath((pp + "/drive_c").c_str(), nullptr));
    return drive && below(drive.get());
}

static std::string canonical_prefix_path_fd(int fd)
{
    if (fd < 0 || !tt_prefix || !*tt_prefix) return {};
    char lnk[48];
    snprintf(lnk, sizeof lnk, "/proc/self/fd/%d", fd);
    std::string rp;
    if (!tt_readlink_str(lnk, rp) || rp.empty() || rp[0] != '/') return {};
    static constexpr char del[] = " (deleted)";
    constexpr size_t dlen = sizeof del - 1;
    struct stat st;
    if (rp.size() > dlen && !memcmp(rp.data() + rp.size() - dlen, del, dlen) && !fstat(fd, &st) && st.st_nlink == 0)
        rp.resize(rp.size() - dlen);
    std::string pp, trim;
    if (!get_prefix_real(pp, trim)) return {};
    size_t pplen = pp.size();
    if (rp.size() < pplen || memcmp(rp.data(), pp.data(), pplen) != 0 || (rp.size() > pplen && rp[pplen] != '/')) return {};
    std::string out(trim);
    out.append(rp.data() + pplen, rp.size() - pplen);
    return out;
}

void tt_file_canonicalize_path(tt_object *o)
{
    if (!o || !__atomic_load_n(&o->u.file.path_raw, __ATOMIC_ACQUIRE)) return;
    int fd = o->u.file.fd;
    std::string resolved = canonical_prefix_path_fd(fd);
    char *dup = !resolved.empty() ? strdup(resolved.c_str()) : nullptr;
    tt_obj_lock(o);
    char *old = nullptr;
    if (__atomic_load_n(&o->u.file.path_raw, __ATOMIC_RELAXED)) {
        __atomic_store_n(&o->u.file.path_raw, 0, __ATOMIC_RELEASE);
        if (dup) {
            if (o->u.file.path && !strcmp(o->u.file.path, dup)) { free(dup); dup = nullptr; }
            else { old = o->u.file.path; o->u.file.path = dup; dup = nullptr; }
        }
    }
    tt_obj_unlock(o);
    free(dup);
    free(old);
}

static tt_object *file_obj(int fd, const char *path)
{
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    if (!o) { if (fd > 2) close(fd); return NULL; }
    o->u.file.fd = fd;
    if (path && !(o->u.file.path = strdup(path))) { tt_object_release(o); return NULL; }
    return o;
}
/* Transfer ownership of a malloc'd path directly into the file object (saves strdup+free on hot CreateFile). */
static tt_object *file_obj_own(int fd, char *owned_path)
{
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    if (!o) { if (fd > 2) close(fd); free(owned_path); return NULL; }
    o->u.file.fd = fd;
    o->u.file.path = owned_path;
    return o;
}

static RTL_USER_PROCESS_PARAMETERS *std_peb_pp;
/* for tt_peek_ptr and tt_poke: another thread can change the protection after the check (bug: a raw store under std_handles_lock) */
static inline HANDLE *peb_std_slot(int i)
{
    uint8_t *peb = tt_thread_has_teb() ? *(uint8_t *volatile *)(tt_teb() + TEB_Peb) : tt_peb;
    if (!peb || !tt_mem_readable(peb + PEB_ProcessParameters, sizeof(void *))) return nullptr;
    RTL_USER_PROCESS_PARAMETERS *pp = *(RTL_USER_PROCESS_PARAMETERS *volatile *)(peb + PEB_ProcessParameters);
    if (!pp) return nullptr;
    HANDLE *slot = i == 0 ? &pp->StdInput : i == 1 ? &pp->StdOutput : &pp->StdError;
    if (!tt_mem_readable(slot, sizeof(HANDLE))) return nullptr;
    if (peb == tt_peb && __atomic_load_n(&std_peb_pp, __ATOMIC_RELAXED) != pp &&
        tt_mem_readable(&pp->StdInput, 3 * sizeof(HANDLE)))
        __atomic_store_n(&std_peb_pp, pp, __ATOMIC_RELEASE);
    return slot;
}

WINAPI HANDLE tt_std_handle(int fd)
{
    if (fd < 0 || fd > 2) return INVALID_HANDLE_VALUE;
    HANDLE h_new = nullptr;
    bool need_sync = false;
    {
        tt::SysvScopedLock l(std_handles_lock);
        if (!std_handles_set[fd]) {
            if (HANDLE *rslot = peb_std_slot(fd)) {
                HANDLE existing = nullptr;
                if (tt_peek_ptr(rslot, &existing) && existing) {
                    __atomic_store_n(&std_handles[fd], existing, __ATOMIC_RELAXED);
                    __atomic_store_n(&std_handles_set[fd], true, __ATOMIC_RELEASE);
                    return existing;
                }
            }
            tt_object *o = file_obj(fd, NULL);
            if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
            extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
            /* inheritable, as the std handles a Windows process starts with (console ones, a redirecting parent's): a
             * child given GetStdHandle(STD_ERROR_HANDLE) with bInheritHandles gets it (bug: ninja's cmd "1>&2" wrote to stdout) */
            HANDLE h = tt_handle_alloc_flags_access(o, 1 /* HANDLE_FLAG_INHERIT */, 0);
            if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
            __atomic_store_n(&std_handles[fd], h, __ATOMIC_RELAXED);
            if (HANDLE *wslot = peb_std_slot(fd)) need_sync = tt_poke(wslot, h);
            __atomic_store_n(&std_handles_set[fd], true, __ATOMIC_RELEASE);
            h_new = h;
        } else {
            HANDLE *rslot = peb_std_slot(fd), now = nullptr;
            return rslot && tt_peek_ptr(rslot, &now) ? now : __atomic_load_n(&std_handles[fd], __ATOMIC_RELAXED);
        }
    }
#if !TT_64
    if (need_sync) tt_peb64_params_sync_std_console();
#else
    (void)need_sync;
#endif
    return h_new;
}

/* a child's std handle is the handle it inherited at the parent's value (spawn.cpp), as on Windows */
void tt_std_handle_adopt(int i, HANDLE h)
{
    if (i < 0 || i > 2) return;
    bool need_sync = false;
    {
        tt::SysvScopedLock l(std_handles_lock);
        __atomic_store_n(&std_handles[i], h, __ATOMIC_RELAXED);
        if (HANDLE *slot = peb_std_slot(i)) need_sync = tt_poke(slot, h);
        __atomic_store_n(&std_handles_set[i], true, __ATOMIC_RELEASE);
    }
#if !TT_64
    if (need_sync) tt_peb64_params_sync_std_console();
#else
    (void)need_sync;
#endif
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    struct stat a, b;
    if (o && o->u.file.fd > 2 && !fstat(o->u.file.fd, &a) && (S_ISFIFO(a.st_mode) || S_ISSOCK(a.st_mode)) && !fstat(i, &b)
        && a.st_dev == b.st_dev && a.st_ino == b.st_ino
        && (fcntl(o->u.file.fd, F_GETFL) & O_ACCMODE) == (fcntl(i, F_GETFL) & O_ACCMODE))   /* the same end of that pipe */
        __atomic_store_n(&std_host_twin[i], o.get(), __ATOMIC_RELAXED);
}

static WINAPI __attribute__((noinline, cold)) HANDLE get_std_handle_slow_ms(DWORD n)
{
    switch (n) {
    case (DWORD)-10: return tt_std_handle(0);
    case (DWORD)-11: return tt_std_handle(1);
    case (DWORD)-12: return tt_std_handle(2);
    }
    tt_set_last_error(ERROR_INVALID_HANDLE);   /* no such std handle (Windows) */
    return INVALID_HANDLE_VALUE;
}
static WINAPI __attribute__((noinline, cold)) HANDLE get_std_handle_peb_slow_ms(unsigned idx)
{
    if (HANDLE *slot = peb_std_slot((int)idx))
        return __atomic_load_n(slot, __ATOMIC_RELAXED);
    return __atomic_load_n(&std_handles[idx], __ATOMIC_RELAXED);
}
static WINAPI __attribute__((no_stack_protector)) HANDLE tt_GetStdHandle(DWORD n)
{
    unsigned idx = (unsigned)((DWORD)-10 - n);
    if (__builtin_expect(idx < 3u && __atomic_load_n(&std_handles_set[idx], __ATOMIC_ACQUIRE), 1)) {
        uint8_t *teb = tt_teb();
        uint8_t *peb = teb ? *(uint8_t *volatile *)(teb + TEB_Peb) : tt_peb;
        if (__builtin_expect(peb == tt_peb && peb != nullptr, 1)) {
            RTL_USER_PROCESS_PARAMETERS *pp = *(RTL_USER_PROCESS_PARAMETERS *volatile *)(peb + PEB_ProcessParameters);
            if (__builtin_expect(pp != nullptr && pp == __atomic_load_n(&std_peb_pp, __ATOMIC_ACQUIRE), 1)) {
                HANDLE *slot = idx == 0 ? &pp->StdInput : idx == 1 ? &pp->StdOutput : &pp->StdError;
                return __atomic_load_n(slot, __ATOMIC_RELAXED);
            }
        }
        return get_std_handle_peb_slow_ms(idx);
    }
    return get_std_handle_slow_ms(n);
}
static WINAPI BOOL tt_SetStdHandle(DWORD n, HANDLE h)
{
    int i = n == (DWORD)-10 ? 0 : n == (DWORD)-11 ? 1 : n == (DWORD)-12 ? 2 : -1;
    if (i < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    bool need_sync = false;
    {
        tt::ScopedLock l(std_handles_lock);
        __atomic_store_n(&std_handles[i], h, __ATOMIC_RELAXED);
        if (HANDLE *slot = peb_std_slot(i)) need_sync = tt_poke(slot, h);
        __atomic_store_n(&std_handles_set[i], true, __ATOMIC_RELEASE);
    }
#if !TT_64
    if (need_sync) tt_peb64_params_sync_std_console();
#else
    (void)need_sync;
#endif
    return TRUE;
}

/* the error for a path that could not be used: a missing (or non-directory) parent is
 * ERROR_PATH_NOT_FOUND, a missing last element ERROR_FILE_NOT_FOUND, as Windows tells them apart */
DWORD tt_path_error(const char *unix_path, int e)
{
    if ((e != ENOENT && e != ENOTDIR) || !unix_path) return tt_errno_to_win(e);
    std::string parent(unix_path);
    size_t sl = parent.rfind('/');
    if (sl == std::string::npos) return ERROR_FILE_NOT_FOUND;
    parent.resize(sl ? sl : 1);
    struct stat st;
    return !stat(parent.c_str(), &st) && S_ISDIR(st.st_mode) ? ERROR_FILE_NOT_FOUND : ERROR_PATH_NOT_FOUND;
}

/* ------------------------------------------------------------------ CreateFile */

/* FILE_FLAG_OPEN_REPARSE_POINT on a directory or dangling symlink: a handle to the link (an O_PATH|O_NOFOLLOW fd, no
 * data). It answers attribute queries as the link (REPARSE_POINT, size 0), FSCTL_GET_REPARSE_POINT, and deletes or
 * renames the link. A directory link is a directory (FILE_FLAG_BACKUP_SEMANTICS, CREATE_NEW: ERROR_FILE_EXISTS); it
 * cannot be overwritten (ERROR_ACCESS_DENIED). */
static constexpr DWORD TT_FILE_ACCESS_TRACKED = 0x00800000u;   /* matches TT_ACCESS_TRACKED_ in sync.cpp */
static inline DWORD win32_file_granted(DWORD acc, DWORD flags)
{
    /* Windows kernelbase!CreateFileW always adds SYNCHRONIZE | FILE_READ_ATTRIBUTES (and DELETE for DELETE_ON_CLOSE). */
    return tt_file_access(acc | 0x00100080u | ((flags & FILE_FLAG_DELETE_ON_CLOSE) ? 0x00010000u : 0)) | (acc & 0x01000000u) | TT_FILE_ACCESS_TRACKED;
}
static HANDLE open_link(const char *up, DWORD rights, DWORD granted, DWORD share, DWORD disp, DWORD flags, bool dir, bool inherit = false)
{
    (void)share;   /* a link has no share state of its own (tt_share_open keys regular files and directories) */
    DWORD e = 0;
    if (disp == CREATE_NEW) e = ERROR_FILE_EXISTS;
    else if (disp != OPEN_EXISTING && disp != OPEN_ALWAYS) e = disp > TRUNCATE_EXISTING || disp == 0 ? ERROR_INVALID_PARAMETER : ERROR_ACCESS_DENIED;
    else if (dir && !(flags & FILE_FLAG_BACKUP_SEMANTICS)) e = ERROR_ACCESS_DENIED;
    if (e) { tt_set_last_error(e); return INVALID_HANDLE_VALUE; }
    int fd = tt_open_eintr(up, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) { tt_set_last_error(tt_path_error(up, errno)); return INVALID_HANDLE_VALUE; }
    struct stat ls;
    if (fstat(fd, &ls) || !S_ISLNK(ls.st_mode)) { close(fd); tt_set_last_error(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }   /* replaced meanwhile */
    tt_object *o = file_obj(fd, up);
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    o->u.file.access = rights;
    o->u.file.link = TT_FILE_LINK;
    o->u.file.overlapped = (flags & 0x40000000 /* FILE_FLAG_OVERLAPPED */) != 0;   /* (bug: no completion port took it) */
    o->u.file.is_dir = dir;
    o->u.file.delete_on_close = (flags & FILE_FLAG_DELETE_ON_CLOSE) != 0;
    extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
    HANDLE h = tt_handle_alloc_flags_access(o, inherit ? 1u : 0u, granted);
    if (!h) { o->u.file.delete_on_close = false; tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    tt_set_last_error(disp == OPEN_ALWAYS ? ERROR_ALREADY_EXISTS : 0);
    return h;
}
/* a TT_FILE_LINK handle's stat (st: its fstat, NULL to ask only) as Windows sees the link: a directory or a file of
 * size 0, by what the link names now; returns REPARSE_POINT (| DIRECTORY), 0 for any other handle */
DWORD tt_file_link_stat(tt_object *o, struct stat *st)
{
    if (o->type != TT_OBJ_FILE || o->u.file.link != TT_FILE_LINK) return 0;
    bool dir = o->u.file.is_dir;
    std::string n;   /* the link's name now: a rename by path moves the link, the handle stays on it */
    struct stat ls, t;   /* the link's own stat: st (the handle's fstat), else the fd's */
    if (st) ls = *st;
    else if (fstat(o->u.file.fd, &ls)) ls.st_mode = 0;
    if (tt_handle_name(o, &n) && !tt_link_mark_get(n.c_str(), &ls, &dir) && !dir && !stat(n.c_str(), &t) && S_ISDIR(t.st_mode)) dir = true;   /* a Windows-made link: its own kind */
    if (st) { st->st_mode = (dir ? S_IFDIR : S_IFREG) | (st->st_mode & 07777); st->st_size = 0; st->st_blocks = 0; }
    return 0x400 | (dir ? 0x10 : 0);
}
/* a TT_FILE_LINK handle's reparse tag, by the link's name now: the tag it was made with, else IO_REPARSE_TAG_SYMLINK */
ULONG tt_file_link_tag(tt_object *o)
{
    std::string n; struct stat ls;
    ULONG t = o->type == TT_OBJ_FILE && o->u.file.link == TT_FILE_LINK && tt_handle_name(o, &n) && !fstat(o->u.file.fd, &ls)
            ? tt_link_mark_get(n.c_str(), &ls, nullptr) : 0;
    return t ? t : TT_REPARSE_TAG_SYMLINK;
}

/* CONIN$/CONOUT$ without a screen buffer: a handle of its own on the terminal's fd (never closed, fd <= 2), so
 * closing it leaves the std handles alone and SetStdHandle does not redirect it (Windows; bug: it was the std handle) */
static HANDLE console_open(int fd, bool inherit = false)
{
    tt_object *o = file_obj(fd, NULL);
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
    HANDLE h = tt_handle_alloc_flags_access(o, inherit ? 1u : 0u, 0);
    if (h) return h;
    tt_object_release(o);
    tt_set_last_error(ERROR_TOO_MANY_OPEN_FILES);
    return INVALID_HANDLE_VALUE;
}
static inline void set_file_err(DWORD err, NTSTATUS st)
{
    if (tt_thread_has_teb()) TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) = st;
    tt_set_last_error(err);
}
static NTSTATUS win32_to_file_ntstatus(DWORD err)
{
    switch (err) {
    case ERROR_FILE_NOT_FOUND: return (NTSTATUS)0xC0000034;      /* STATUS_OBJECT_NAME_NOT_FOUND */
    case ERROR_PATH_NOT_FOUND: return (NTSTATUS)0xC000003A;      /* STATUS_OBJECT_PATH_NOT_FOUND */
    case ERROR_ACCESS_DENIED: return (NTSTATUS)0xC0000022;       /* STATUS_ACCESS_DENIED */
    case ERROR_INVALID_HANDLE: return (NTSTATUS)0xC0000008;      /* STATUS_INVALID_HANDLE */
    case 32 /* ERROR_SHARING_VIOLATION */: return (NTSTATUS)0xC0000043;   /* STATUS_SHARING_VIOLATION */
    case ERROR_LOCK_VIOLATION: return (NTSTATUS)0xC0000054;      /* STATUS_FILE_LOCK_CONFLICT */
    case 53 /* ERROR_BAD_NETPATH */: return (NTSTATUS)0xC00000BE; /* STATUS_BAD_NETWORK_PATH */
    case ERROR_FILE_EXISTS: return (NTSTATUS)0xC0000035;         /* STATUS_OBJECT_NAME_COLLISION */
    case ERROR_INVALID_PARAMETER: return (NTSTATUS)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    case 109 /* ERROR_BROKEN_PIPE */: return (NTSTATUS)0xC000014B; /* STATUS_PIPE_BROKEN */
    case 112 /* ERROR_DISK_FULL */: return (NTSTATUS)0xC000007F; /* STATUS_DISK_FULL */
    case 123 /* ERROR_INVALID_NAME */: return (NTSTATUS)0xC0000033; /* STATUS_OBJECT_NAME_INVALID */
    case 232 /* ERROR_NO_DATA */: return (NTSTATUS)0xC00000B1;   /* STATUS_PIPE_CLOSING */
    case 267 /* ERROR_DIRECTORY */: return (NTSTATUS)0xC0000103; /* STATUS_NOT_A_DIRECTORY */
    case 998 /* ERROR_NOACCESS */: return (NTSTATUS)0xC0000005;  /* STATUS_ACCESS_VIOLATION */
    case 1224 /* ERROR_USER_MAPPED_FILE */: return (NTSTATUS)0xC0000243; /* STATUS_USER_MAPPED_SECTION */
    case 1784 /* ERROR_INVALID_USER_BUFFER */: return (NTSTATUS)0xC00000E8; /* STATUS_INVALID_USER_BUFFER */
    case 1920 /* ERROR_CANT_ACCESS_FILE */: return (NTSTATUS)0xC0000279; /* STATUS_IO_REPARSE_TAG_NOT_HANDLED */
    case 1921 /* ERROR_CANT_RESOLVE_FILENAME */: return (NTSTATUS)0xC0000280; /* STATUS_REPARSE_POINT_NOT_RESOLVED */
    default: return (NTSTATUS)(0xC0070000u | (err & 0xFFFFu));
    }
}
static inline void set_file_win_err(DWORD err) { set_file_err(err, win32_to_file_ntstatus(err)); }

/* The attributes to store for a file that CREATE_ALWAYS or TRUNCATE_EXISTING empties, 0: they stay. As recorded (sweep208
 * attr.CreateFileW.*): HIDDEN and SYSTEM of the file have to be named by CREATE_ALWAYS (bug: hidden settings were overwritten),
 * which then sets the ones it names; ARCHIVE is set by both */
static constexpr DWORD NEW_CONTENTS_REFUSED = ~0u;
static const DWORD DOSATTRIB_READ = tt_file::DOSATTRIB_STORED | 0x1 /* READONLY: folders, and files where the mode cannot say it */ | 0x200 /* SPARSE_FILE: FSCTL_SET_SPARSE */;
static DWORD attrs_of_new_contents(int fd, bool create, DWORD flags, uint64_t *created)
{
    tt_dos_attrib d{ FILE_ATTRIBUTE_ARCHIVE };
    if (tt_dos_attrib_get(fd, &d)) d.attrs &= DOSATTRIB_READ;
    const DWORD old = d.attrs;
    *created = d.created;
    if (create && (old & 6 /* HIDDEN | SYSTEM */ & ~flags)) return NEW_CONTENTS_REFUSED;
    const DWORD now = old | FILE_ATTRIBUTE_ARCHIVE | (create ? flags & 0x106 /* HIDDEN | SYSTEM | TEMPORARY */ : 0);
    return now != old ? now : 0;
}
/* what CREATE_ALWAYS with FILE_ATTRIBUTE_NORMAL does to a file besides emptying it, for savers that empty nothing first (tt_save_file). h is the open
 * file; *attrs 0: may it get new contents (0 or the Win32 error), and the attributes to store afterwards; else: they are stored */
static void dir_mark_dosattrib_fd_dev(int fd, bool has_dev, dev_t dev);
static void dir_mark_dosattrib_path_dev(const char *path, bool has_dev, dev_t dev);
DWORD tt_file_anew(HANDLE h, DWORD *attrs)
{
    extern bool tt_vm_file_is_mapped(dev_t dev, ino_t ino);
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    struct stat st;
    if (!o || fstat(o->u.file.fd, &st) || !S_ISREG(st.st_mode)) return 0;
    if (*attrs) {
        tt_dos_attrib d;
        tt_dos_attrib_get(o->u.file.fd, &d);   /* the creation date a program has set stays */
        d.attrs = *attrs;
        tt_dos_attrib_set(o->u.file.fd, d);
        dir_mark_dosattrib_fd_dev(o->u.file.fd, true, st.st_dev);
        return 0;
    }
    uint64_t created;
    const DWORD a = attrs_of_new_contents(o->u.file.fd, true, FILE_ATTRIBUTE_NORMAL, &created);
    if (a == NEW_CONTENTS_REFUSED) return ERROR_ACCESS_DENIED;
    *attrs = a;
    return !st.st_size ? 0 : tt_vm_file_is_mapped(st.st_dev, st.st_ino) ? 1224 /* ERROR_USER_MAPPED_FILE */ : tt_share_cut(o->u.file.fd, st, -1);
}
/* refused (ERROR_PRIVILEGE_NOT_HELD for the creator's SACL, or ERROR_INVALID_OWNER for a foreign owner):
 * 1: empty SACL (existing opens, new fails 1314); 2: real/NULL SACL (existing refused too); 3: foreign owner (existing opens, new fails 1307).
 * made: a directory this call has just made (NtCreateFile): its descriptor is not asked, a creator gets the access it wants
 * attrs: CreateFile itself, whose attributes count for a file that is there too (attrs_of_new_contents)
 * again: how often this call has already seen the name come or go between its look and the open */
static HANDLE create_file_impl(const char *wpath, DWORD acc, DWORD share, DWORD disp, DWORD flags, bool strict_trunc, bool nofollow = false, int refused = 0, const struct stat *made = nullptr, bool attrs = false, int again = 0, bool inherit = false);
HANDLE tt_file::create_file(const char *wpath, DWORD acc, DWORD share, DWORD disp, DWORD flags)
{
    return create_file_impl(wpath, acc, share, disp, flags, true);
}
/* dn, after "\\\\.\\" or "\\\\?\\", names something in a file system, no device */
static bool local_name_is_file(const char *dn)
{
    return (isalpha((unsigned char)dn[0]) && dn[1] == ':' && (dn[2] == '\\' || dn[2] == '/')) ||
           (!strncasecmp(dn, "Volume{", 7) && strlen(dn) >= 45 && dn[43] == '}' && (dn[44] == '\\' || dn[44] == '/')) ||
           !strncasecmp(dn, "GLOBALROOT\\", 11) || !strncasecmp(dn, "GLOBALROOT/", 11) ||
           !strncasecmp(dn, "UNC\\", 4) || !strncasecmp(dn, "UNC/", 4) ||
           (!strncasecmp(dn, "unix", 4) && (!dn[4] || dn[4] == '\\' || dn[4] == '/'));
}
/* nofollow (OBJ_DONT_REPARSE): the last component is opened with O_NOFOLLOW, so a link swapped in after NtCreateFile's
 * check fails the open (STATUS_REPARSE_POINT_ENCOUNTERED) instead of being followed; Titania's own aliases still open */
static HANDLE create_file_impl(const char *wpath, DWORD acc, DWORD share, DWORD disp, DWORD flags, bool strict_trunc, bool nofollow, int refused, const struct stat *made, bool attrs, int again, bool inherit)
{
    const bool no_new = refused && disp != OPEN_EXISTING && disp != TRUNCATE_EXISTING;
    auto not_made = [&](const char *path) {
        DWORD e = tt_path_error(path, ENOENT);
        if (no_new && e == ERROR_FILE_NOT_FOUND) {
            const DWORD re = refused == 3 ? 1307 /* ERROR_INVALID_OWNER */ : 1314 /* ERROR_PRIVILEGE_NOT_HELD */;
            set_file_err(re, tt_sa_status(re, (NTSTATUS)0xC0000061));
        } else set_file_win_err(e);
        return INVALID_HANDLE_VALUE;
    };
    if (share & ~7u) { set_file_err(ERROR_INVALID_PARAMETER, (NTSTATUS)0xC000000D); return INVALID_HANDLE_VALUE; }
    /* a successful open reports 0 (ERROR_ALREADY_EXISTS where the path below says so), device opens (NUL, console,
     * pipes, mailslots, HID, COM, disks) included: Windows sets it after every NtCreateFile success */
    tt_set_last_error(0);
    /* "//./nul", "\/.\pipe\x", "//?/C:": a local device path whose prefix has a '/' is normalised to '\' as Windows'
     * RtlDosPathNameToNtPathName does (only "\\?\" exactly is taken verbatim). Bug: only "\\.\" was a device prefix,
     * Go's os.DevNull test opened "//./nul" as a file. shortcut: "." and ".." are not collapsed, and a "\\.\" name
     * keeps its '/' (CreateNamedPipe does not normalise either, so both ends of a pipe name it alike). */
    std::string devpath;
    auto sep = [](char c) { return c == '\\' || c == '/'; };
    if (wpath && sep(wpath[0]) && sep(wpath[1]) && (wpath[2] == '.' || wpath[2] == '?') && sep(wpath[3]) && memchr(wpath, '/', 4)) {
        devpath = wpath;
        for (char &c : devpath) if (c == '/') c = '\\';
        /* Only exact "\\?\" is verbatim; "//?/" and mixed-slash variants normalize as "\\.\" (Win11 26100). */
        devpath[2] = '.';
        wpath = devpath.c_str();
    }
    if (!strncmp(wpath, "\\??\\", 4) && (!strcasecmp(wpath + 4, "CONIN$") || !strcasecmp(wpath + 4, "CONOUT$") || !strcasecmp(wpath + 4, "CON"))) {
        devpath = std::string("\\\\.\\") + (wpath + 4);
        wpath = devpath.c_str();
    }
    /* a DOS device name ("NUL", "C:\\dir\\nul", "CON", "COM1:", "CONIN$"; Windows 11 rules, rtl_path.cpp), the same
     * name GetFullPathName gives. (Bug: only bare "NUL" was known, so CreateFile("C:\\dir\\nul"), "CON" or "nul:"
     * made host files while GetFullPathName named the device.) */
    char dev[16] = "\\\\.\\";
    if (int kind = tt_path_device(wpath, dev + 4)) {
        const char *d = dev + 4;
        if (kind == TT_PATH_DEVICE_NODIR) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE; }
        if (refused == 2) { set_file_win_err(ERROR_ACCESS_DENIED); return INVALID_HANDLE_VALUE; }
        if (!strcasecmp(d, "CON") || !strcasecmp(d, "CONIN$") || !strcasecmp(d, "CONOUT$")) {
            if (!tt_console_attached()) { set_file_err(ERROR_INVALID_HANDLE, (NTSTATUS)0xC0000008); return INVALID_HANDLE_VALUE; }
        }
        if (!strcasecmp(d, "CON") && (disp == TRUNCATE_EXISTING || ((acc & (GENERIC_READ | 1 /* FILE_READ_DATA */)) && (acc & (GENERIC_WRITE | 2 /* FILE_WRITE_DATA */ | FILE_APPEND_DATA))))) {
            /* Win7+/Win11: CON rejects TRUNCATE_EXISTING and simultaneous read+write access */
            set_file_err(ERROR_INVALID_PARAMETER, (NTSTATUS)0xC000000D);
            return INVALID_HANDLE_VALUE;
        }
        if (!strcasecmp(d, "CONOUT$") || (!strcasecmp(d, "CON") && (acc & (GENERIC_WRITE | 2 /* FILE_WRITE_DATA */ | FILE_APPEND_DATA)) && !(acc & (GENERIC_READ | 1 /* FILE_READ_DATA */)))) {
            extern HANDLE tt_console_open_conout(void);
            if (HANDLE h = tt_console_open_conout()) return h;
            return console_open(1, inherit);
        }
        if (!strcasecmp(d, "CONIN$") || !strcasecmp(d, "CON")) {
            extern HANDLE tt_console_open_conin(void);   /* console_input.cpp: a console without a terminal */
            if (HANDLE h = tt_console_open_conin()) return h;
            return console_open(0, inherit);
        }
        if (!strcasecmp(d, "NUL")) wpath = "\\\\.\\NUL";
        else if (strncasecmp(d, "COM", 3)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }   /* AUX, PRN, LPTn: no such port */
        else wpath = dev;   /* "\\\\.\\COMn" (comm.cpp) */
    }
    if (refused == 2 && (!strncmp(wpath, "\\\\.\\", 4) || !strncmp(wpath, "\\\\?\\", 4)) && !local_name_is_file(wpath + 4)) {
        if (tt_path_device(wpath + 4, dev + 4) == TT_PATH_DEVICE) set_file_win_err(ERROR_ACCESS_DENIED);
        else set_file_err(1314 /* ERROR_PRIVILEGE_NOT_HELD */, (NTSTATUS)0xC0000061);
        return INVALID_HANDLE_VALUE;
    }
    if (!strcasecmp(wpath, "\\\\.\\NUL") || !strcasecmp(wpath, "\\\\?\\NUL")) {
        int fd = tt_open_eintr("/dev/null", O_RDWR | O_CLOEXEC);
        if (fd < 0) { set_file_win_err(tt_errno_to_win(errno)); return INVALID_HANDLE_VALUE; }
        tt_object *o = file_obj(fd, NULL);
        if (!o) { set_file_err(ERROR_NOT_ENOUGH_MEMORY, (NTSTATUS)0xC0000017); return INVALID_HANDLE_VALUE; }
        o->u.file.access = tt_file_access(acc);
        o->u.file.overlapped = (flags & 0x40000000 /* FILE_FLAG_OVERLAPPED */) != 0;
        o->u.file.waits |= (3u << 3);   /* FILE_SEEK_NULL: /dev/null cached without fstat per read */
        o->u.file.ftype = 2u;           /* FILE_TYPE_CHAR */
        extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
        HANDLE h = tt_handle_alloc_flags_access(o, inherit ? 1u : 0u, o->u.file.access | TT_FILE_ACCESS_TRACKED);
        if (!h) { tt_object_release(o); set_file_err(ERROR_NOT_ENOUGH_MEMORY, (NTSTATUS)0xC0000017); return INVALID_HANDLE_VALUE; }
        return h;
    }
    if ((!strncmp(wpath, "\\\\.\\", 4) || !strncmp(wpath, "\\\\?\\", 4)) &&
        (!strncasecmp(wpath + 4, "pipe\\", 5) || !strcasecmp(wpath + 4, "pipe"))) {
        bool no_slash = !wpath[8];
        const char *pname = wpath[8] ? wpath + 9 : "";
        HANDLE h = tt_pipe_open_client(pname, attrs ? acc | 0x00100080u /* CreateFile asks for SYNCHRONIZE and FILE_READ_ATTRIBUTES too */ : acc, flags);
        if (h != INVALID_HANDLE_VALUE && no_slash) {
            extern void tt_pipe_mark_dir_dev(tt_object *o);
            if (tt::Ref po = tt::handle(h, TT_OBJ_FILE)) {
                pipe_noslash_add(po.get());
                tt_pipe_mark_dir_dev(po.get());
            }
        }
        if (__builtin_expect(h == INVALID_HANDLE_VALUE && tt_debug >= 2, 0)) {
            DWORD e = tt_get_last_error();
            TT_TRACE("CreateFile pipe client '%s' failed err=%u\n", pname, (unsigned)e);
            tt_set_last_error(e);
        }
        return h;
    }
    if ((!strncmp(wpath, "\\\\.\\", 4) || !strncmp(wpath, "\\\\?\\", 4)) &&
        (!strncasecmp(wpath + 4, "mailslot\\", 9) || !strcasecmp(wpath + 4, "mailslot"))) {
        return ::tt_mailslot_open_client(wpath[12] ? wpath + 13 : "", acc, share, disp, flags);
    }
    /* "\\?\...#{ec87f1e3-...}" (xusb.cpp) first: the XUSB side of a HID pad is "\\?\hid#...&ig_00#...#{ec87f1e3-...}" */
    if (HANDLE xusb = tt_xusb_open(wpath, acc, flags)) return xusb;
    if (HANDLE hid = tt_hid_open(wpath, acc, flags)) return hid;   /* "\\?\hid#..." (hid.cpp) */
    { extern HANDLE tt_winusb_open(const char *, DWORD, DWORD); if (HANDLE wusb = tt_winusb_open(wpath, acc, flags)) return wusb; }   /* "\\?\usb#...#{a5dcbf10-...}" (winusb.cpp) */
    { if (HANDLE com = tt_comm_open(wpath, acc, flags)) return com; }   /* "COMn" (comm.cpp) */
    {
        extern HANDLE tt_disk_open_flags(const char *path, DWORD access, bool inherit);
        if (HANDLE dk = tt_disk_open_flags(wpath, acc, inherit)) {
            if (dk != INVALID_HANDLE_VALUE && (flags & 0x40000000 /* FILE_FLAG_OVERLAPPED */)) {
                if (tt::Ref dko = tt::handle(dk, TT_OBJ_FILE)) dko->u.file.overlapped = true;
            }
            return dk;
        }   /* \\.\PhysicalDriveN, \\.\C: (diskdev.cpp) */
    }
    if ((!strncmp(wpath, "\\\\.\\", 4) || !strncmp(wpath, "\\\\?\\", 4)) &&
        (!strcasecmp(wpath + 4, "Nsi") || !strcasecmp(wpath + 4, "KsecDD"))) {
        bool is_nsi = !strcasecmp(wpath + 4, "Nsi");
        tt_object *o = file_obj(-1, NULL);
        if (!o) { set_file_err(ERROR_NOT_ENOUGH_MEMORY, (NTSTATUS)0xC0000017); return INVALID_HANDLE_VALUE; }
        o->u.file.access = tt_file_access(acc);
        o->u.file.overlapped = (flags & 0x40000000 /* FILE_FLAG_OVERLAPPED */) != 0;
        o->u.file.nsi = is_nsi;
        o->u.file.ksecdd = !is_nsi;
        extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
        HANDLE h = tt_handle_alloc_flags_access(o, inherit ? 1u : 0u, o->u.file.access);
        if (!h) { tt_object_release(o); set_file_err(ERROR_NOT_ENOUGH_MEMORY, (NTSTATUS)0xC0000017); return INVALID_HANDLE_VALUE; }
        return h;
    }
    if (!strncmp(wpath, "\\\\.\\", 4) || !strncmp(wpath, "\\\\?\\", 4)) {
        const char *dn = wpath + 4;
        if (!strcasecmp(dn, "CON") || !strcasecmp(dn, "CONIN$") || !strcasecmp(dn, "CONOUT$")) {
            if (!tt_console_attached()) { set_file_err(ERROR_INVALID_HANDLE, (NTSTATUS)0xC0000008); return INVALID_HANDLE_VALUE; }
        }
        if (!strcasecmp(dn, "CON") && (disp == TRUNCATE_EXISTING || ((acc & (GENERIC_READ | 1 /* FILE_READ_DATA */)) && (acc & (GENERIC_WRITE | 2 /* FILE_WRITE_DATA */ | FILE_APPEND_DATA))))) {
            set_file_err(ERROR_INVALID_PARAMETER, (NTSTATUS)0xC000000D);
            return INVALID_HANDLE_VALUE;
        }
        if (!strcasecmp(dn, "CONOUT$") || (!strcasecmp(dn, "CON") && (acc & (GENERIC_WRITE | 2 /* FILE_WRITE_DATA */ | FILE_APPEND_DATA)) && !(acc & (GENERIC_READ | 1 /* FILE_READ_DATA */)))) {
            extern HANDLE tt_console_open_conout(void);
            if (HANDLE h = tt_console_open_conout()) return h;
            return console_open(1, inherit);
        }
        if (!strcasecmp(dn, "CONIN$") || !strcasecmp(dn, "CON")) {
            extern HANDLE tt_console_open_conin(void);
            if (HANDLE h = tt_console_open_conin()) return h;
            return console_open(0, inherit);
        }
    }
    if (!strncmp(wpath, "\\\\.\\", 4) || !strncmp(wpath, "\\\\?\\", 4)) {   /* devices (PhysicalDrive, ...) — let filesystem local-device paths route normally */
        const char *dn = wpath + 4;
        if (!local_name_is_file(dn)) {
            TT_TRACE("CreateFile on device %s not supported\n", wpath);
            tt_set_last_error(strpbrk(dn, "\\/") ? ERROR_PATH_NOT_FOUND : ERROR_FILE_NOT_FOUND);
            return INVALID_HANDLE_VALUE;
        }
    }
    if (disp < 1 || disp > 5 || (strict_trunc && disp == TRUNCATE_EXISTING && !(acc & GENERIC_WRITE))) {
        set_file_err(ERROR_INVALID_PARAMETER, (NTSTATUS)0xC000000D);
        return INVALID_HANDLE_VALUE;
    }
    const char *dp = (!strncmp(wpath, "\\\\?\\", 4) || !strncmp(wpath, "\\\\.\\", 4)) ? wpath + 4 : wpath;
    if (((dp[0] | 0x20) >= 'a' && (dp[0] | 0x20) <= 'z') && dp[1] == ':' && !drive_present((dp[0] | 0x20) - 'a')) {
        if (!has_dos_drive((char)(dp[0] | 0x20))) {
            tt_set_last_error(ERROR_PATH_NOT_FOUND);
            return INVALID_HANDLE_VALUE;
        }
    }
    if (acc & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) {
        if (!tt_privilege_enabled(8 /* SeSecurityPrivilege */)) {
            set_file_err(1314 /* ERROR_PRIVILEGE_NOT_HELD */, (NTSTATUS)0xC0000061);
            return INVALID_HANDLE_VALUE;
        }
    }
    /* the rights the open is granted: generic rights mapped, DELETE_ON_CLOSE asks for DELETE */
    DWORD rights = tt_file_access(acc) & ~0x100000u;
    if (acc & 0x02000000 /* MAXIMUM_ALLOWED */) rights |= 0x1F01FF;
    if (flags & FILE_FLAG_DELETE_ON_CLOSE) rights |= 0x10000 /* DELETE */;
    DWORD granted = win32_file_granted(acc, flags);
    char *up = nullptr, *base_up = nullptr;
    bool is_ads = false;
    struct stat st;
    int res_state = 0;
    if (DWORD aerr = tt_ads_resolve_unix_ex(wpath, nullptr, 0, &up, &base_up, &is_ads, &st, &res_state)) {
        set_file_win_err(aerr);
        return INVALID_HANDLE_VALUE;
    }
    tt::Malloc<char> base_guard(base_up);
    if (is_ads && base_up) {
        struct stat bst;
        if (lstat(base_up, &bst) != 0) {
            if (disp == OPEN_EXISTING || disp == TRUNCATE_EXISTING) {
                DWORD e = tt_path_error(base_up, errno);
                free(up);
                set_file_win_err(e);
                return INVALID_HANDLE_VALUE;
            }
            if (no_new && errno == ENOENT) { free(up); return not_made(base_up); }
            if (errno == ENOENT) {
                int bfd = tt_open_eintr(base_up, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0644);
                if (bfd >= 0) {
                    close(bfd);
                    extern void tt_ci_cache_invalidate_dir(const char *unix_path);
                    tt_ci_cache_invalidate_dir(base_up);
                }
            }
        }
    }
    int of = O_CLOEXEC;
    bool max_allow = (acc & 0x02000000u /* MAXIMUM_ALLOWED */) != 0;
    bool rd = acc & (GENERIC_READ | GENERIC_ALL | 1), wr = acc & (GENERIC_WRITE | GENERIC_ALL | 2 | FILE_APPEND_DATA);
    bool append = (rights & 6) == 4;   /* FILE_APPEND_DATA only: every write at the end, atomic across writers (O_APPEND) */
    of |= (max_allow && !append ? O_RDWR : (rd && wr) ? O_RDWR : wr ? O_WRONLY : O_RDONLY) | (append ? O_APPEND : 0);
    size_t wl = strlen(wpath);
    bool trailing = wl && (wpath[wl - 1] == '\\' || wpath[wl - 1] == '/');
    /* the last component a symlink (one lstat for anything else): FILE_FLAG_OPEN_REPARSE_POINT on a reparse point (a
     * directory, dangling or Windows-made link) opens the link itself; any other open of a link reaches its target but
     * remembers the link, which a delete or rename through the handle acts on (never the target: Z: is the host's /) */
    extern bool tt_reparse_custom_any(void);
    extern bool tt_reparse_custom_get(dev_t dev, ino_t ino, ULONG *tag_out);
    extern bool tt_reparse_bad_target_status(const char *unix_path, NTSTATUS *st_out);
    extern bool tt_reparse_dev_target(const char *unix_path, std::string &dev_out);
    if (tt_reparse_custom_any()) {
        /* Any parent directory with a non-directory-traversable custom reparse point blocks traversal even with FILE_OPEN_REPARSE_POINT. */
        std::string cur(up);
        while (cur.size() > 1 && cur.back() == '/') cur.pop_back();
        size_t p = cur.rfind('/');
        while (p != std::string::npos && p > 0) {
            std::string par = cur.substr(0, p);
            struct stat pst{};
            ULONG ctag = 0;
            if (!lstat(par.c_str(), &pst) && tt_reparse_custom_get(pst.st_dev, pst.st_ino, &ctag) &&
                !(ctag & 0x10000000u /* IO_REPARSE_TAG_DIRECTORY */)) {
                free(up);
                set_file_err(1920 /* ERROR_CANT_ACCESS_FILE */, (NTSTATUS)0xC0000279 /* STATUS_IO_REPARSE_TAG_NOT_HANDLED */);
                return INVALID_HANDLE_VALUE;
            }
            p = par.rfind('/');
        }
    }
    bool existed = (res_state == 1) ? true : (res_state == -1 ? false : (lstat(up, &st) == 0));
    if (refused == 2 && existed && disp != CREATE_NEW) { free(up); set_file_err(1314 /* ERROR_PRIVILEGE_NOT_HELD */, (NTSTATUS)0xC0000061); return INVALID_HANDLE_VALUE; }
    {
        ULONG ctag = 0;
        if (existed && !S_ISLNK(st.st_mode) && !(flags & FILE_FLAG_OPEN_REPARSE_POINT) &&
            tt_reparse_custom_get(st.st_dev, st.st_ino, &ctag) && !(ctag & 0x10000000u /* IO_REPARSE_TAG_DIRECTORY */)) {
            free(up);
            set_file_err(1920 /* ERROR_CANT_ACCESS_FILE */, (NTSTATUS)0xC0000279 /* STATUS_IO_REPARSE_TAG_NOT_HANDLED */);
            return INVALID_HANDLE_VALUE;
        }
    }
    int link = TT_LINK_NONE;
    bool created_dir = false;
    if (existed && S_ISLNK(st.st_mode)) {
        struct stat ls = st;
        bool as_dir = false;
        ULONG mtag = tt_link_mark_get(up, &ls, &as_dir);
        bool marked = (flags & FILE_FLAG_OPEN_REPARSE_POINT) && mtag != 0;
        /* "link\\" (sweep130 reparse.*, sweep157 slash.*): the link of a file is no directory, there or not; the link of a
         * directory opens only with FILE_FLAG_BACKUP_SEMANTICS, as a directory does */
        if (trailing && mtag && (!as_dir || !(flags & FILE_FLAG_BACKUP_SEMANTICS))) {
            free(up);
            if (as_dir) set_file_err(ERROR_PATH_NOT_FOUND, (NTSTATUS)0xC00000BA /* STATUS_FILE_IS_A_DIRECTORY */);
            else set_file_win_err(267 /* ERROR_DIRECTORY */);
            return INVALID_HANDLE_VALUE;
        }
        if (marked) {
            HANDLE h = open_link(up, rights, granted, share, disp, flags, as_dir, inherit);
            free(up);
            return h;
        }
        NTSTATUS bad_st = 0;
        if (!(flags & FILE_FLAG_OPEN_REPARSE_POINT) && tt_reparse_bad_target_status(up, &bad_st)) {
            free(up);
            set_file_err(bad_st == (NTSTATUS)0xC000003A ? ERROR_PATH_NOT_FOUND :
                         bad_st == (NTSTATUS)0xC0000278 ? 4392 /* ERROR_INVALID_REPARSE_DATA */ : 123 /* ERROR_INVALID_NAME */, bad_st);
            return INVALID_HANDLE_VALUE;
        }
        std::string dev_tgt;
        if (!(flags & FILE_FLAG_OPEN_REPARSE_POINT) && tt_reparse_dev_target(up, dev_tgt)) {
            if (!strncasecmp(dev_tgt.c_str(), "\\Device\\NamedPipe", 17)) {
                extern HANDLE tt_pipe_nt_dir(DWORD access, bool overlapped, bool inherit, bool dev_only = false);
                free(up);
                HANDLE h = tt_pipe_nt_dir(granted, (flags & 0x40000000u) != 0, false);
                if (!h || h == INVALID_HANDLE_VALUE) { set_file_err(ERROR_NOT_ENOUGH_MEMORY, (NTSTATUS)0xC000009A); return INVALID_HANDLE_VALUE; }
                return h;
            }
        }
        struct stat tst{};
        bool loop_err = (stat(up, &tst) != 0 && errno == ELOOP);
        link = tt_link_kind(up, &st, nullptr);
        existed = link != TT_LINK_NONE && link != TT_LINK_DANGLING;
        if (link == TT_LINK_NONE) link = TT_LINK_DANGLING;   /* removed meanwhile: as dangling, the open below decides */
        if (!mtag) as_dir = link == TT_LINK_DIR;
        const bool dir_symlink = mtag == TT_REPARSE_TAG_SYMLINK && as_dir;
        const bool makes_target = dir_symlink && !existed && !loop_err && (disp == CREATE_NEW || disp == OPEN_ALWAYS);   /* below */
        if (trailing && !makes_target && (!existed || !S_ISDIR(st.st_mode)) && !((flags & FILE_FLAG_OPEN_REPARSE_POINT) && as_dir)) {
            free(up);
            if (loop_err) set_file_err(1921 /* ERROR_CANT_RESOLVE_FILENAME */, (NTSTATUS)0xC0000280 /* STATUS_REPARSE_POINT_NOT_RESOLVED */);
            else set_file_win_err(existed ? 267 /* ERROR_DIRECTORY */ : mtag && (disp == OPEN_EXISTING || disp == TRUNCATE_EXISTING) ? ERROR_FILE_NOT_FOUND :
                                  dir_symlink && disp == CREATE_ALWAYS ? 123 /* ERROR_INVALID_NAME */ : ERROR_PATH_NOT_FOUND);
            return INVALID_HANDLE_VALUE;
        }
        if ((flags & FILE_FLAG_OPEN_REPARSE_POINT) && (link == TT_LINK_DIR || link == TT_LINK_DANGLING || (nofollow && link == TT_LINK_FILE))) {
            HANDLE h = open_link(up, rights, granted, share, disp, flags, as_dir, inherit);
            free(up);
            return h;
        }
        if (loop_err) {
            free(up);
            set_file_err(1921 /* ERROR_CANT_RESOLVE_FILENAME */, (NTSTATUS)0xC0000280 /* STATUS_REPARSE_POINT_NOT_RESOLVED */);
            return INVALID_HANDLE_VALUE;
        }
        /* the link of a directory whose target is a file (bug: emptied it) */
        if (as_dir && existed && !S_ISDIR(st.st_mode) && (disp == CREATE_ALWAYS || disp == TRUNCATE_EXISTING)) {
            free(up); set_file_win_err(267 /* ERROR_DIRECTORY */); return INVALID_HANDLE_VALUE;
        }
        if (mtag == 0xA0000003u /* IO_REPARSE_TAG_MOUNT_POINT */) {
            /* Windows junctions are directory mount points: opening a junction to a file or creating through a dangling one fails. */
            if (!existed) {
                free(up);
                set_file_win_err(disp == OPEN_EXISTING ? ERROR_FILE_NOT_FOUND : ERROR_PATH_NOT_FOUND);
                return INVALID_HANDLE_VALUE;
            }
            if (!S_ISDIR(st.st_mode)) { free(up); set_file_win_err(267 /* ERROR_DIRECTORY */); return INVALID_HANDLE_VALUE; }
        } else if (mtag == TT_REPARSE_TAG_SYMLINK) {
            if (!as_dir && existed && S_ISDIR(st.st_mode)) {
                free(up);
                set_file_err(ERROR_ACCESS_DENIED, (NTSTATUS)0xC00000BA /* STATUS_FILE_IS_A_DIRECTORY */);
                return INVALID_HANDLE_VALUE;
            }
            /* no open: a file that appears at the target meanwhile would be emptied */
            if (as_dir && !existed && disp == TRUNCATE_EXISTING) { DWORD e = tt_path_error(up, stat(up, &st) ? errno : ENOENT); free(up); set_file_win_err(e); return INVALID_HANDLE_VALUE; }
            if (as_dir && !existed && !no_new && (disp == CREATE_NEW || disp == CREATE_ALWAYS || disp == OPEN_ALWAYS)) {
                if (!(flags & FILE_FLAG_BACKUP_SEMANTICS)) {
                    free(up); set_file_win_err(ERROR_ACCESS_DENIED); return INVALID_HANDLE_VALUE;
                }
                if (disp == CREATE_ALWAYS) { free(up); set_file_win_err(123 /* ERROR_INVALID_NAME (sweep183 open.dangling.*) */); return INVALID_HANDLE_VALUE; }
                /* Opening a dangling directory symlink with FILE_OPEN_IF | FILE_DIRECTORY_FILE creates the target directory. */
                std::string rt;
                if (tt_readlink_str(up, rt) && !rt.empty()) {
                    std::string tgt = rt[0] == '/' ? rt : std::string(up).substr(0, std::string(up).rfind('/') + 1) + rt;
                    if (!mkdir(tgt.c_str(), 0755) && !stat(tgt.c_str(), &st)) {
                        extern void tt_reparse_raw_del(dev_t dev, ino_t ino);
                        extern void tt_ci_cache_invalidate_dir(const char *unix_path);
                        tt_reparse_raw_del(st.st_dev, st.st_ino);
                        tt_ci_cache_invalidate_dir(tgt.c_str());
                        char *nup = strdup(tgt.c_str());
                        if (!nup) {
                            free(up);
                            set_file_err(ERROR_NOT_ENOUGH_MEMORY, (NTSTATUS)0xC0000017);
                            return INVALID_HANDLE_VALUE;
                        }
                        free(up);
                        up = nup;
                        existed = true;
                        created_dir = true;
                        link = TT_LINK_NONE;
                    }
                }
            }
        }
    }
    if (nofollow && link != TT_LINK_PLAIN) {
        if (link != TT_LINK_NONE) { free(up); set_file_err(4395 /* ERROR_REPARSE_POINT_ENCOUNTERED */, (NTSTATUS)0xC000050B); return INVALID_HANDLE_VALUE; }
        of |= O_NOFOLLOW;
    }
    extern bool tt_share_path_delete_pending(dev_t dev, ino_t ino, const char *path);
    if (existed && tt_share_path_delete_pending(st.st_dev, st.st_ino, up)) {
        free(up);
        set_file_err(ERROR_ACCESS_DENIED, (NTSTATUS)0xC0000056 /* STATUS_DELETE_PENDING */);
        return INVALID_HANDLE_VALUE;
    }
    extern bool tt_tx_name_taken(const char *unix_path);   /* kernel32_p3_ext.cpp */
    if ((existed ? disp != CREATE_NEW && ((max_allow ? tt_file_access(acc ^ 0x02000000u) /* asked for besides */ : rights) & 0x10006u /* DELETE, write, append */) != 0 : disp != OPEN_EXISTING && disp != TRUNCATE_EXISTING) && tt_tx_name_taken(up)) {
        free(up);
        set_file_err(6800 /* ERROR_TRANSACTIONAL_CONFLICT */, (NTSTATUS)0xC0190001);
        return INVALID_HANDLE_VALUE;
    }
    if (!existed && disp != OPEN_EXISTING && disp != TRUNCATE_EXISTING) {
        size_t ulen = strlen(up);
        while (ulen > 1 && up[ulen - 1] == '/') ulen--;
        std::string trimmed(up, ulen);
        size_t sl = trimmed.rfind('/');
        if (sl != std::string::npos) {
            std::string par(trimmed, 0, sl == 0 ? 1 : sl);
            struct stat pst{};
            if (!stat(par.c_str(), &pst) && tt_share_path_delete_pending(pst.st_dev, pst.st_ino, par.c_str())) {
                free(up);
                set_file_err(ERROR_ACCESS_DENIED, (NTSTATUS)0xC0000056 /* STATUS_DELETE_PENDING */);
                return INVALID_HANDLE_VALUE;
            }
        }
    }
    /* SIB-SD-11 / H32-PERF-02: enforce user.wine.sd xattr DACL on existing opens.
     * Skip FS_KIND_NO_XATTR devices completely, and defer common regular-file / directory opens to fgetxattr(fd)
     * on the already-open fd (eliminating the second VFS path walk while preserving exact error precedence). */
    const dev_t sd_dev = (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode)) ? st.st_dev : 0;
    const bool need_xattr_sd = existed && !created_dir && acc &&
        !(made && made->st_ino == st.st_ino && made->st_dev == st.st_dev) &&
        !(!tt_access_limited() && !(acc & 0x01000000u) && sd_dev && tt_dev_is_no_xattr(sd_dev));
    const bool defer_dir_sd = need_xattr_sd && S_ISDIR(st.st_mode) && !max_allow &&
        (flags & FILE_FLAG_BACKUP_SEMANTICS) && (disp == OPEN_EXISTING || disp == OPEN_ALWAYS) &&
        link == TT_LINK_NONE;
    const bool defer_reg_sd = need_xattr_sd && S_ISREG(st.st_mode) && !max_allow &&
        !trailing && disp != CREATE_NEW && again < 8 && link == TT_LINK_NONE &&
        !(flags & FILE_FLAG_DELETE_ON_CLOSE);
    if (need_xattr_sd && !defer_dir_sd && !defer_reg_sd) {
        extern DWORD tt_file_dev_xattr_access_check(int fd, const char *upath, dev_t dev, bool is_dir, DWORD desired, DWORD *granted_out);
        DWORD sd_g = 0;
        if (DWORD se = tt_file_dev_xattr_access_check(-1, up, sd_dev, S_ISDIR(st.st_mode), acc, &sd_g)) {
            free(up);
            set_file_err(se, se == 1314 ? (NTSTATUS)0xC0000061 /* STATUS_PRIVILEGE_NOT_HELD */ : (NTSTATUS)0xC0000022 /* STATUS_ACCESS_DENIED */);
            return INVALID_HANDLE_VALUE;
        }
        if (max_allow && sd_g) {
            rights = sd_g;
            granted = sd_g | (acc & 0x01000000u) | 0x00800000u;
            if (!(sd_g & (2u | FILE_APPEND_DATA)) && !wr) {
                of = (of & ~O_ACCMODE) | O_RDONLY;
            }
        }
    }
    if (existed && S_ISREG(st.st_mode) && !defer_reg_sd) {
        extern DWORD tt_file_map_check_open(dev_t dev, ino_t ino, DWORD rights, DWORD share, DWORD disp, DWORD flags);
        if (DWORD me = tt_file_map_check_open(st.st_dev, st.st_ino, rights, share, disp, flags)) {
            free(up);
            set_file_win_err(me);
            return INVALID_HANDLE_VALUE;
        }
    }
    /* a trailing backslash names a directory: an existing one opens only as a directory
     * (ERROR_PATH_NOT_FOUND without FILE_FLAG_BACKUP_SEMANTICS), a file is no directory */
    if (trailing && existed && (!S_ISDIR(st.st_mode) || !(flags & FILE_FLAG_BACKUP_SEMANTICS))) {
        free(up);
        if (S_ISDIR(st.st_mode)) set_file_err(ERROR_PATH_NOT_FOUND, (NTSTATUS)0xC00000BA /* STATUS_FILE_IS_A_DIRECTORY */);
        else set_file_win_err(267 /* ERROR_DIRECTORY */);
        return INVALID_HANDLE_VALUE;
    }
    /* CREATE_NEW with BACKUP_SEMANTICS | POSIX_SEMANTICS | FILE_ATTRIBUTE_DIRECTORY creates a directory (Win11). */
    if (!existed && !no_new && disp == CREATE_NEW &&
        (flags & (FILE_FLAG_BACKUP_SEMANTICS | 0x01000000u /* FILE_FLAG_POSIX_SEMANTICS */ | FILE_ATTRIBUTE_DIRECTORY)) ==
            (FILE_FLAG_BACKUP_SEMANTICS | 0x01000000u | FILE_ATTRIBUTE_DIRECTORY)) {
        if (!mkdir(up, 0755) && !stat(up, &st)) {
            extern void tt_ci_cache_invalidate_dir(const char *unix_path);
            tt_ci_cache_invalidate_dir(up);
            existed = true;
            created_dir = true;
        }
    }
    if (existed && S_ISDIR(st.st_mode)) {
        /* without FILE_FLAG_BACKUP_SEMANTICS CreateFile opens non-directories only (STATUS_FILE_IS_A_DIRECTORY) */
        if (!(flags & FILE_FLAG_BACKUP_SEMANTICS)) { free(up); set_file_err(ERROR_ACCESS_DENIED, (NTSTATUS)0xC00000BA); return INVALID_HANDLE_VALUE; }
        if (!created_dir && (disp == CREATE_NEW || disp == CREATE_ALWAYS)) { free(up); set_file_err(ERROR_FILE_EXISTS, (NTSTATUS)0xC0000035); return INVALID_HANDLE_VALUE; }
        if (disp == TRUNCATE_EXISTING) { free(up); set_file_err(ERROR_INVALID_PARAMETER, (NTSTATUS)0xC000000D); return INVALID_HANDLE_VALUE; }
        int fd = tt_open_eintr(up, O_RDONLY | O_DIRECTORY | O_CLOEXEC | (of & O_NOFOLLOW));
        if (fd < 0 && (of & O_NOFOLLOW) && (errno == ELOOP || errno == ENOTDIR)) { free(up); set_file_err(4395 /* ERROR_REPARSE_POINT_ENCOUNTERED */, (NTSTATUS)0xC000050B); return INVALID_HANDLE_VALUE; }
        if (fd < 0) { set_file_win_err(tt_errno_to_win(errno)); free(up); return INVALID_HANDLE_VALUE; }
        struct stat dfst{};
        bool have_dfst = (fstat(fd, &dfst) == 0);
        if (defer_dir_sd) {
            extern DWORD tt_file_dev_xattr_access_check(int fd, const char *upath, dev_t dev, bool is_dir, DWORD desired, DWORD *granted_out);
            if (DWORD se = tt_file_dev_xattr_access_check(fd, up, have_dfst ? dfst.st_dev : st.st_dev, true, acc, nullptr)) {
                close(fd);
                free(up);
                set_file_err(se, se == 1314 ? (NTSTATUS)0xC0000061 : (NTSTATUS)0xC0000022);
                return INVALID_HANDLE_VALUE;
            }
        }
        if (have_dfst) tt_file_stamp_seen(dfst);
        bool defer_canon = !(flags & FILE_FLAG_OPEN_REPARSE_POINT) && link == TT_LINK_NONE && tt_prefix && *tt_prefix;
        tt_object *o = file_obj_own(fd, up);
        if (!o) { set_file_err(ERROR_NOT_ENOUGH_MEMORY, (NTSTATUS)0xC0000017); return INVALID_HANDLE_VALUE; }
        if (defer_canon) o->u.file.path_raw = 1;
        o->u.file.is_dir = true;
        o->u.file.access = rights;
        /* (bug: not kept for a directory, so NtNotifyChangeDirectoryFile without an event waited for the change
         * on a handle opened for overlapped I/O instead of returning STATUS_PENDING) */
        o->u.file.overlapped = (flags & 0x40000000 /* FILE_FLAG_OVERLAPPED */) != 0;
        /* (a prefix folder's handle names the prefix link too: never the host folder behind it, e.g. $HOME/Videos) */
        if (link != TT_LINK_NONE) o->u.file.link = link == TT_LINK_PLAIN ? TT_FILE_VIA_PLAIN : TT_FILE_VIA_LINK;
        if (DWORD e = tt_share_open_st(o, rights, share, flags & FILE_FLAG_DELETE_ON_CLOSE, have_dfst ? &dfst : nullptr)) { tt_object_release(o); set_file_win_err(e); return INVALID_HANDLE_VALUE; }
        o->u.file.delete_on_close = (flags & FILE_FLAG_DELETE_ON_CLOSE) != 0;
        extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
        HANDLE h = tt_handle_alloc_flags_access(o, inherit ? 1u : 0u, granted);
        if (!h) { o->u.file.delete_on_close = false; tt_object_release(o); set_file_err(ERROR_NOT_ENOUGH_MEMORY, (NTSTATUS)0xC0000017); return INVALID_HANDLE_VALUE; }
        tt_set_last_error((!created_dir && disp == OPEN_ALWAYS) ? ERROR_ALREADY_EXISTS : 0);
        return h;
    }
    if (trailing && disp != OPEN_EXISTING && disp != TRUNCATE_EXISTING) {
        /* without the parent 3 (sweep193 slash.CreateFileW.*) */
        DWORD e = tt_path_error(up, ENOENT) == ERROR_FILE_NOT_FOUND ? 267 /* ERROR_DIRECTORY */ : ERROR_PATH_NOT_FOUND;
        free(up); set_file_win_err(e); return INVALID_HANDLE_VALUE;
    }
    if (no_new && !existed) { HANDLE bad = not_made(up); free(up); return bad; }
    /* the file is truncated only after the share check passed (CREATE_ALWAYS on a file another
     * handle denies writing to must leave it as it is) */
    bool truncate = false;
    switch (disp) {
    case CREATE_NEW: of |= O_CREAT | O_EXCL; break;
    case CREATE_ALWAYS: of |= O_CREAT; truncate = true; break;
    case OPEN_EXISTING: break;
    case OPEN_ALWAYS: of |= O_CREAT; break;
    case TRUNCATE_EXISTING: truncate = true; break;
    default: free(up); set_file_err(ERROR_INVALID_PARAMETER, (NTSTATUS)0xC000000D); return INVALID_HANDLE_VALUE;
    }
    if (no_new && disp != CREATE_NEW) of &= ~O_CREAT;   /* gone since: not made */
    /* The host decides who makes the file (bug: two programs were both told they had made it, and the second one's attributes
     * and descriptor replaced the first one's): a name that has come or gone since the look above is looked at again.
     * shortcut: not for what a dangling link leads to, O_EXCL opens no link; when a program is found that needs it */
    const bool decided = (of & O_CREAT) && disp != CREATE_NEW && again < 8 && (existed || link == TT_LINK_NONE);   /* (8: a name that changes for ever) */
    if (decided) of ^= existed ? O_CREAT : O_EXCL;
    if (truncate && (of & O_ACCMODE) == O_RDONLY) of = (of & ~O_ACCMODE) | O_RDWR;
    /* DELETE_ON_CLOSE on a read-only file: STATUS_ACCESS_DENIED if write/truncate also requested, else STATUS_CANNOT_DELETE */
    if ((flags & FILE_FLAG_DELETE_ON_CLOSE) && existed && link == TT_LINK_NONE && !(st.st_mode & S_IWUSR)) {
        free(up);
        set_file_err(ERROR_ACCESS_DENIED, (wr || truncate) ? (NTSTATUS)0xC0000022 : (NTSTATUS)0xC0000121);
        return INVALID_HANDLE_VALUE;
    }
    /* a FIFO opened without data access (attributes, DELETE) or an AF_UNIX socket file (IO_REPARSE_TAG_AF_UNIX):
       open via O_PATH so metadata/delete/rename/link work without blocking or ENXIO; data opens of an AF_UNIX socket
       without FILE_FLAG_OPEN_REPARSE_POINT fail with ERROR_CANT_ACCESS_FILE / STATUS_IO_REPARSE_TAG_NOT_HANDLED (Win11) */
    if (existed && S_ISSOCK(st.st_mode) && !(flags & FILE_FLAG_OPEN_REPARSE_POINT) && (rd || wr || truncate)) {
        free(up);
        set_file_err(1920 /* ERROR_CANT_ACCESS_FILE */, (NTSTATUS)0xC0000279 /* STATUS_IO_REPARSE_TAG_NOT_HANDLED */);
        return INVALID_HANDLE_VALUE;
    }
    bool fifo_meta = existed && ((S_ISFIFO(st.st_mode) && !rd && !wr && !max_allow && !truncate) || S_ISSOCK(st.st_mode));
    if ((flags & 0x80000000u /* FILE_FLAG_WRITE_THROUGH */) && (!existed || S_ISREG(st.st_mode)))
        of |= O_DSYNC;
    int fd = existed && disp == CREATE_NEW ? (errno = EEXIST, -1) : open_maybe_dsync(up, fifo_meta ? (of & ~(O_ACCMODE | O_CREAT | O_DSYNC)) | O_PATH : of, 0644);
    if (fd < 0 && decided && errno == (existed ? ENOENT : EEXIST)) {
        extern void tt_ci_cache_invalidate_dir(const char *unix_path);
        tt_ci_cache_invalidate_dir(up);
        free(up);
        return create_file_impl(wpath, acc, share, disp, flags, strict_trunc, nofollow, refused, made, attrs, again + 1, inherit);
    }
    if (fd < 0 && (errno == EACCES || errno == EROFS || errno == ETXTBSY) && max_allow && !wr && !truncate && (!(of & O_CREAT) || existed) && !fifo_meta) {
        /* MAXIMUM_ALLOWED on a read-only file or ROFS: fall back from O_RDWR to O_RDONLY and drop write rights */
        fd = open_maybe_dsync(up, (of & ~(O_ACCMODE | O_CREAT)) | O_RDONLY, 0644);
        if (fd >= 0) {
            rights &= ~0x00000116u;   /* strip FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_EA|FILE_WRITE_ATTRIBUTES */
            granted &= ~0x00000116u;
            if (!rights || !(granted & ~TT_FILE_ACCESS_TRACKED)) {
                close(fd); free(up);
                set_file_err(ERROR_ACCESS_DENIED, (NTSTATUS)0xC0000022 /* STATUS_ACCESS_DENIED */);
                return INVALID_HANDLE_VALUE;
            }
        }
    }
    if (fd < 0 && errno == EACCES && !rd && !wr && !truncate && !(of & O_CREAT)) {
        fd = tt_open_eintr(up, (of & ~(O_ACCMODE | O_DSYNC)) | O_PATH | O_CLOEXEC, 0644);   /* attributes-only access to an unreadable file */
        if (fd >= 0 && max_allow) {
            rights &= ~0x00000117u;
            granted &= ~0x00000117u;
            if (!rights || !(granted & ~TT_FILE_ACCESS_TRACKED)) {
                close(fd); free(up);
                set_file_err(ERROR_ACCESS_DENIED, (NTSTATUS)0xC0000022 /* STATUS_ACCESS_DENIED */);
                return INVALID_HANDLE_VALUE;
            }
        }
    }
    struct stat fst{};
    bool have_fst = false, did_fst = false;
    if (fd >= 0 && (of & O_NOFOLLOW)) {
        /* (O_PATH | O_NOFOLLOW opens a link swapped in as the link: refused like the ELOOP of any other open) */
        did_fst = true;
        have_fst = (fstat(fd, &fst) == 0);
        if (have_fst && S_ISLNK(fst.st_mode)) { close(fd); fd = -1; errno = ELOOP; }
    }
    if (fd < 0 && (of & O_NOFOLLOW) && errno == ELOOP) { free(up); set_file_err(4395 /* ERROR_REPARSE_POINT_ENCOUNTERED */, (NTSTATUS)0xC000050B); return INVALID_HANDLE_VALUE; }
    if (fd < 0) {
        DWORD e = errno == EEXIST ? ERROR_FILE_EXISTS : tt_path_error(up, errno);
        if (__builtin_expect(tt_debug, 0)) {
            static unsigned cf_fail_n[64];
            extern bool tt_trace_budget(unsigned *n, const char *what);
            if (tt_trace_budget(&cf_fail_n[e % 64u], "CreateFile failures"))
                TT_TRACE("CreateFile(%s -> %s) failed: %u\n", wpath, up, e);
        }
        free(up);
        set_file_win_err(e);
        return INVALID_HANDLE_VALUE;
    }
    if (!did_fst) have_fst = (fstat(fd, &fst) == 0);
    if (defer_reg_sd) {
        extern DWORD tt_file_dev_xattr_access_check(int fd, const char *upath, dev_t dev, bool is_dir, DWORD desired, DWORD *granted_out);
        const dev_t reg_dev = (!have_fst || S_ISREG(fst.st_mode)) ? (have_fst ? fst.st_dev : st.st_dev) : 0;
        if (DWORD se = tt_file_dev_xattr_access_check(fd, up, reg_dev, false, acc, nullptr)) {
            close(fd);
            free(up);
            set_file_err(se, se == 1314 ? (NTSTATUS)0xC0000061 : (NTSTATUS)0xC0000022);
            return INVALID_HANDLE_VALUE;
        }
        extern DWORD tt_file_map_check_open(dev_t dev, ino_t ino, DWORD rights, DWORD share, DWORD disp, DWORD flags);
        const struct stat &mst = have_fst ? fst : st;
        if (S_ISREG(mst.st_mode)) {
            if (DWORD me = tt_file_map_check_open(mst.st_dev, mst.st_ino, rights, share, disp, flags)) {
                close(fd);
                free(up);
                set_file_win_err(me);
                return INVALID_HANDLE_VALUE;
            }
        }
    }
    if (have_fst) tt_file_stamp_seen(fst);
    if (!existed) {
        DWORD dos = flags & tt_file::DOSATTRIB_STORED;
        const char *bn = strrchr(up, '/');
        bn = bn ? bn + 1 : up;
        bool is_dotfile = bn[0] == '.' && strcmp(bn, ".") != 0 && strcmp(bn, "..") != 0;
        if (dos || (is_dotfile && (flags & 0x80u /* FILE_ATTRIBUTE_NORMAL */))) {
            tt_dos_attrib_set(fd, { dos });
            dir_mark_dosattrib_path_dev(up, have_fst, have_fst ? fst.st_dev : 0);
        }
        if (is_ads) {   /* ours (tt_ads_sidecar_ours); a rename or delete of the file takes it along */
            tt_set_mark(fd, "user.titania.ads");
            if (base_up) tt_mark_streams(base_up);
        }
        if (flags & FILE_ATTRIBUTE_READONLY) { fchmod(fd, 0444); tt_readonly_attr(fd, true); }
        extern void tt_reparse_raw_del(dev_t dev, ino_t ino);
        extern void tt_ci_cache_invalidate_dir(const char *unix_path);
        if (have_fst) tt_reparse_raw_del(fst.st_dev, fst.st_ino);
        tt_ci_cache_invalidate_dir(up);
    }
    bool defer_canon = !(flags & FILE_FLAG_OPEN_REPARSE_POINT) && link == TT_LINK_NONE && tt_prefix && *tt_prefix;
    if (wr || truncate) tt_shortcuts_changed_unix(up);
    tt_object *o = file_obj_own(fd, up);
    if (!o) { set_file_err(ERROR_NOT_ENOUGH_MEMORY, (NTSTATUS)0xC0000017); return INVALID_HANDLE_VALUE; }
    if (defer_canon) o->u.file.path_raw = 1;
    o->u.file.access = rights;
    if (have_fst && S_ISREG(fst.st_mode)) o->u.file.waits = 2u;   /* regular file: sync_waits never needs fstat on first ReadFile */
    if (have_fst && (S_ISREG(fst.st_mode) || S_ISDIR(fst.st_mode))) o->u.file.ftype = 1u;   /* FILE_TYPE_DISK */
    if (link == TT_LINK_FILE || link == TT_LINK_DIR) o->u.file.link = TT_FILE_VIA_LINK;   /* (a dangling link the open followed made a new file there) */
    if (DWORD e = tt_share_open_st(o, rights, share, flags & FILE_FLAG_DELETE_ON_CLOSE, have_fst ? &fst : nullptr)) {
        if (__builtin_expect(tt_debug, 0)) {
            static unsigned cf_share_n[64];
            extern bool tt_trace_budget(unsigned *n, const char *what);
            if (tt_trace_budget(&cf_share_n[e % 64u], "CreateFile failures"))
                TT_TRACE("CreateFile(%s): share conflict %u\n", wpath, e);
        }
        tt_object_release(o); set_file_win_err(e); return INVALID_HANDLE_VALUE;
    }
    uint64_t created = 0;
    const DWORD dos = attrs && existed && truncate && !is_ads && have_fst && S_ISREG(fst.st_mode) ? attrs_of_new_contents(fd, disp == CREATE_ALWAYS, flags, &created) : 0;
    if (dos == NEW_CONTENTS_REFUSED) { tt_object_release(o); set_file_win_err(ERROR_ACCESS_DENIED); return INVALID_HANDLE_VALUE; }
    /* a file this call created is empty already: no change event for it */
    const bool want_truncate = truncate;
    truncate = truncate && have_fst && fst.st_size;
    if (truncate) {
        extern bool tt_vm_file_is_mapped(dev_t dev, ino_t ino);
        if (tt_vm_file_is_mapped(fst.st_dev, fst.st_ino)) {   /* (or has a section) */
            tt_object_release(o); set_file_win_err(1224 /* ERROR_USER_MAPPED_FILE */); return INVALID_HANDLE_VALUE;
        }
    }
    /* NTFS CREATE_ALWAYS / FILE_OVERWRITE_IF / FILE_SUPERSEDE / TRUNCATE_EXISTING on the base file purges named ADSes. */
    bool purge_ads = false;
    std::string purge_path;
    if (existed && want_truncate && !is_ads && have_fst && S_ISREG(fst.st_mode)) {
        if (link != TT_LINK_NONE) {
            char lnk[48];
            snprintf(lnk, sizeof lnk, "/proc/self/fd/%d", fd);
            std::string resolved;
            struct stat rst{};
            if (tt_readlink_str(lnk, resolved) && !resolved.empty() && resolved[0] == '/' &&
                lstat(resolved.c_str(), &rst) == 0 && rst.st_dev == fst.st_dev && rst.st_ino == fst.st_ino &&
                tt_file_may_have_streams(resolved.c_str())) {
                purge_ads = true;
                purge_path = std::move(resolved);
            }
        } else if (tt_file_may_have_streams(o->u.file.path)) {
            purge_ads = true;
            purge_path = o->u.file.path;
        }
    }
    const bool keep_ref = truncate || purge_ads || dos != 0 || (existed && disp == CREATE_ALWAYS && (flags & FILE_ATTRIBUTE_READONLY));
    if (keep_ref) __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);   /* fd stays this file's until post-publish cut/attrs finish */
    tt::Ref held(keep_ref ? o : nullptr);
    o->u.file.delete_on_close = (flags & FILE_FLAG_DELETE_ON_CLOSE) != 0;
    o->u.file.overlapped = (flags & 0x40000000 /* FILE_FLAG_OVERLAPPED */) != 0;
    /* the sector rules apply to regular files (unbuffered_misaligned) */
    o->u.file.unbuffered = (flags & 0x20000000 /* FILE_FLAG_NO_BUFFERING */) && have_fst && S_ISREG(fst.st_mode);
    o->u.file.append = append;
    extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
    HANDLE h = tt_handle_alloc_flags_access(o, inherit ? 1u : 0u, granted);
    if (!h) { o->u.file.delete_on_close = false; tt_object_release(o); set_file_err(ERROR_NOT_ENOUGH_MEMORY, (NTSTATUS)0xC0000017); return INVALID_HANDLE_VALUE; }
    /* last, when nothing else can fail: an open that is refused leaves the contents */
    if (DWORD e = truncate ? tt_share_cut(fd, fst, 0) : 0) {   /* (1224: another process has it mapped) */
        o->u.file.delete_on_close = false;
        tt_handle_close_if(h, o); set_file_win_err(e); return INVALID_HANDLE_VALUE;
    }
    if (purge_ads) {
        fremovexattr(fd, TT_STREAMS_XATTR);
        tt_streams_unlink(purge_path.c_str());
    }
    if (dos) {
        tt_dos_attrib_set(fd, { dos, created });   /* (before the mode: user.* attributes need write permission) */
        dir_mark_dosattrib_fd_dev(fd, have_fst, have_fst ? fst.st_dev : 0);
    }
    if (existed && disp == CREATE_ALWAYS && (flags & FILE_ATTRIBUTE_READONLY)) { fchmod(fd, 0444); tt_readonly_attr(fd, true); }
    tt_set_last_error(existed && (disp == CREATE_ALWAYS || disp == OPEN_ALWAYS) ? ERROR_ALREADY_EXISTS : 0);
    return h;
}

/* CreateFile with SECURITY_ATTRIBUTES: the inherit flag, and a new file keeps the descriptor (an
 * existing one ignores it, as on Windows); an invalid descriptor fails before anything is made */
static HANDLE create_file_sa(const char *n, DWORD a, DWORD s, const void *sa, DWORD d, DWORD f, bool strict_trunc = true, bool nofollow = false, const struct stat *made = nullptr);
HANDLE tt_file_create_sa(const char *n, DWORD a, DWORD s, const void *sa, DWORD d, DWORD f, bool strict_trunc, bool nofollow, const struct stat *made)
{
    return create_file_sa(n, a, s, sa, d, f, strict_trunc, nofollow, made);
}
static bool is_console_handle_for_nt_fwd(HANDLE h)
{
    extern int tt_console_buffer_kind(HANDLE h);
    if (tt_console_buffer_kind(h)) return true;
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    return o && o->u.file.fd >= 0 && o->u.file.fd <= 2 && !o->u.file.pipe && !o->u.file.sock;
}
static bool is_dos_device_wpath(const WCHAR *w)
{
    if (!w || !*w) return false;
    char *u = tt_w2u(w, -1);
    if (!u) return false;
    char dev[8];
    bool is_dev = tt_path_device(u, dev) != 0;
    free(u);
    return is_dev;
}
static __attribute__((noinline)) WINAPI HANDLE create_file_via_nt(void *fn, const WCHAR *wpath, DWORD acc, DWORD share, void *sa, DWORD disp, DWORD flags)
{
    if (is_dos_device_wpath(wpath)) {
        char *p = tt_w2u(wpath, -1);
        if (!p) { set_file_err(ERROR_NOT_ENOUGH_MEMORY, (NTSTATUS)0xC0000017 /* STATUS_NO_MEMORY */); return INVALID_HANDLE_VALUE; }
        HANDLE h = create_file_sa(p, acc, share, sa, disp, flags);
        free(p);
        return h;
    }
    if (disp == TRUNCATE_EXISTING && !(acc & GENERIC_WRITE)) {   /* as in create_file_impl */
        set_file_err(ERROR_INVALID_PARAMETER, (NTSTATUS)0xC000000D);
        return INVALID_HANDLE_VALUE;
    }
    struct oa_t { ULONG Length; HANDLE RootDirectory; UNICODE_STRING *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; };
    struct sc_t { HANDLE h; IO_STATUS_BLOCK_ io; oa_t oa; UNICODE_STRING nt_name; struct { DWORD len, level; BYTE track, eff, pad[2]; } sqos; };
    tt::GuestScratch<sc_t> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    typedef NTSTATUS (WINAPI *d2n_t)(const WCHAR *, UNICODE_STRING *, WCHAR **, void *);
    typedef void (WINAPI *fus_t)(UNICODE_STRING *);
    static void *s_d2n, *s_fus;
    auto d2n = (d2n_t)tt_cached_builtin(&s_d2n, "ntdll", "RtlDosPathNameToNtPathName_U_WithStatus");
    auto fus = (fus_t)tt_cached_builtin(&s_fus, "ntdll", "RtlFreeUnicodeString");
    if (!d2n || !fus) {
        char *p = tt_w2u(wpath, -1);
        if (!p) { set_file_err(ERROR_NOT_ENOUGH_MEMORY, (NTSTATUS)0xC0000017 /* STATUS_NO_MEMORY */); return INVALID_HANDLE_VALUE; }
        HANDLE h = create_file_sa(p, acc, share, sa, disp, flags);
        free(p);
        return h;
    }
    NTSTATUS dst = d2n(wpath, &sc->nt_name, NULL, NULL);
    if (dst < 0) { tt_set_last_nt_error(dst); return INVALID_HANDLE_VALUE; }
    static const ULONG nt_disps[6] = { 0, 2 /* CREATE_NEW->FILE_CREATE */, 5 /* CREATE_ALWAYS->FILE_OVERWRITE_IF */,
                                       1 /* OPEN_EXISTING->FILE_OPEN */, 3 /* OPEN_ALWAYS->FILE_OPEN_IF */, 4 /* TRUNCATE->FILE_OVERWRITE */ };
    DWORD nt_acc = acc | 0x00100080u /* SYNCHRONIZE | FILE_READ_ATTRIBUTES */;
    ULONG opts = 0;
    if (!(flags & 0x40000000u /* FILE_FLAG_OVERLAPPED */)) opts |= 0x20u /* FILE_SYNCHRONOUS_IO_NONALERT */;
    if (flags & FILE_FLAG_BACKUP_SEMANTICS) opts |= 0x4000u /* FILE_OPEN_FOR_BACKUP_INTENT */;
    else opts |= 0x40u /* FILE_NON_DIRECTORY_FILE */;
    if (flags & 0x80000000u /* WRITE_THROUGH */) opts |= 0x2u;
    if (flags & 0x08000000u /* SEQUENTIAL_SCAN */) opts |= 0x4u;
    if (flags & 0x20000000u /* NO_BUFFERING */) opts |= 0x8u;
    if (flags & 0x10000000u /* RANDOM_ACCESS */) opts |= 0x800u;
    if (flags & FILE_FLAG_DELETE_ON_CLOSE) { opts |= 0x1000u; nt_acc |= 0x00010000u /* DELETE */; }
    if (flags & FILE_FLAG_OPEN_REPARSE_POINT) opts |= 0x200000u;
    if (flags & 0x00100000u /* FILE_FLAG_OPEN_NO_RECALL */) opts |= 0x00400000u /* FILE_OPEN_NO_RECALL */;
    struct sa_t { DWORD n; void *sd; BOOL inherit; };
    sc->oa.Length = sizeof(oa_t);
    sc->oa.ObjectName = &sc->nt_name;
    bool sa_ok = sa && tt_mem_readable(sa, sizeof(sa_t));
    sc->oa.Attributes = ((flags & 0x01000000u /* FILE_FLAG_POSIX_SEMANTICS */) ? 0u : 0x40u /* OBJ_CASE_INSENSITIVE */) |
                        ((sa_ok && tt_sa_inherit(sa)) ? 2u /* OBJ_INHERIT */ : 0u);
    if (sa_ok) sc->oa.SecurityDescriptor = ((const sa_t *)sa)->sd;
    if (flags & 0x00100000u /* SECURITY_SQOS_PRESENT: the pipe client's impersonation level (pipe.cpp) */) {
        sc->sqos = { 12, flags >> 16 & 3, (BYTE)(flags & 0x00040000u ? 1 : 0), (BYTE)(flags & 0x00080000u ? 1 : 0), {} };
        sc->oa.SecurityQualityOfService = &sc->sqos;
    }
    NTSTATUS st = tt_hooked_nt(fn, &sc->h, nt_acc, &sc->oa, &sc->io, NULL, flags & 0x7FFFu, share, nt_disps[disp], opts, NULL, 0);
    fus(&sc->nt_name);
    if (st < 0) { tt_set_last_nt_error(st); return INVALID_HANDLE_VALUE; }
    if ((disp == CREATE_ALWAYS && (sc->io.Information == 3 /* FILE_OVERWRITTEN */ || sc->io.Information == 1 /* FILE_OPENED */)) ||
        (disp == OPEN_ALWAYS && sc->io.Information == 1 /* FILE_OPENED */))
        tt_set_last_error(ERROR_ALREADY_EXISTS);
    else
        tt_set_last_error(0);
    return sc->h;
}
static HANDLE create_file_sa(const char *n, DWORD a, DWORD s, const void *sa, DWORD d, DWORD f, bool strict_trunc, bool nofollow, const struct stat *made)
{
    int refused = 0;
    const int err = errno;   /* the program's too: an open that succeeds leaves it (bug: ENODATA of the attributes a file does not have) */
    tt_sa_copy own;
    if (sa) {
        if (DWORD e = own.check(sa)) {
            if (e != 1314 /* ERROR_PRIVILEGE_NOT_HELD */ && e != 1307 /* ERROR_INVALID_OWNER */) { tt_set_last_error(e); return INVALID_HANDLE_VALUE; }
            bool only_new = (e == 1307) ? (!own.sacl || tt_privilege_enabled(8 /* SeSecurityPrivilege */)) : tt_sa_refuses_new(e, sa);
            refused = only_new ? (e == 1307 ? 3 : 1) : 2;
            sa = &own.own;   /* own.own.sd == nullptr, own.own.inherit == snap.inherit */
        }
    }
    /* (NtCreateFile comes with strict_trunc false: nothing of it is recorded) */
    const bool inherit = sa && tt_sa_inherit(sa);
    HANDLE h = create_file_impl(n, a, s, d, f, strict_trunc, nofollow, refused, made, strict_trunc, 0, inherit);
    if (__builtin_expect(tt_frame_trace, 0)) tt_frame_count(h == INVALID_HANDLE_VALUE ? TT_CALL_OPEN_FAILED : TT_CALL_OPEN);
    if (h != INVALID_HANDLE_VALUE && (f & 0xA8000000u))   /* every kind of open (bug: regular files only) */
        if (tt::Ref o = tt::handle(h, TT_OBJ_FILE)) tt_file_note_open_flags(o.get(), f);
    if (h != INVALID_HANDLE_VALUE) errno = err;
    if (h == INVALID_HANDLE_VALUE || !sa) return h;
    DWORD e = tt_get_last_error();
    if (inherit && !(tt_handle_flags(h) & 1)) tt_handle_set_flags(h, 1, 1);
    if (d == CREATE_NEW || ((d == CREATE_ALWAYS || d == OPEN_ALWAYS) && e != ERROR_ALREADY_EXISTS))
        if (DWORD se = tt_sd_file_created(h, sa)) {   /* no file without the protection it was to have */
            if (tt::Ref o = tt::handle(h, TT_OBJ_FILE)) { o->u.file.delete_on_close = true; tt_handle_close_if(h, o.get()); }
            set_file_win_err(se);
            return INVALID_HANDLE_VALUE;
        }
    errno = err;
    tt_set_last_error(e);
    return h;
}
/* Open an existing host Unix path directly for OpenFileById after verifying its (dev, ino) on the
 * opened fd — avoiding tt_unix_to_win/CreateFileW round-trips (which trigger i386 WOW64 redirection
 * and trailing-backslash root mismatches) and preventing FILE_FLAG_DELETE_ON_CLOSE from unlinking an
 * unrelated replacement file on TOCTOU. */
HANDLE tt_file_open_unix_id(const char *up, dev_t dev, ino_t ino, DWORD acc, DWORD share, const void *sa, DWORD flags)
{
    if (!up || !*up) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    tt_sa_copy own;
    bool sa_inh = false;
    if (sa) {
        DWORD e = own.check(sa);
        if (e && !(e == 1307 ? (!own.sacl || tt_privilege_enabled(8 /* SeSecurityPrivilege */)) : tt_sa_refuses_new(e, sa))) {
            tt_set_last_error(e);
            return INVALID_HANDLE_VALUE;
        }
        sa_inh = own.own.inherit != 0;
    }
    if (acc & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) {
        if (!tt_privilege_enabled(8 /* SeSecurityPrivilege */)) {
            set_file_err(1314 /* ERROR_PRIVILEGE_NOT_HELD */, (NTSTATUS)0xC0000061);
            return INVALID_HANDLE_VALUE;
        }
    }
    DWORD rights = tt_file_access(acc) & ~0x100000u;
    if (acc & 0x02000000 /* MAXIMUM_ALLOWED */) rights |= 0x1F01FF;
    if (flags & FILE_FLAG_DELETE_ON_CLOSE) rights |= 0x10000 /* DELETE */;
    DWORD granted = win32_file_granted(acc, flags);
    struct stat st;
    if (lstat(up, &st)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    bool follow_root = false;
    if (S_ISLNK(st.st_mode) && (st.st_dev != dev || st.st_ino != ino)) {
        if (stat(up, &st) || st.st_dev != dev || st.st_ino != ino) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE;
        }
        follow_root = true;   /* symlinked drive root (e.g. dosdevices/d:) */
    } else if (st.st_dev != dev || st.st_ino != ino) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE;
    }
    bool max_allow = (acc & 0x02000000u /* MAXIMUM_ALLOWED */) != 0;
    {
        DWORD check_acc = acc | ((flags & FILE_FLAG_DELETE_ON_CLOSE) ? 0x00010000u : 0u);
        const dev_t id_sd_dev = (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode)) ? st.st_dev : 0;
        if (check_acc && !(!tt_access_limited() && !(check_acc & 0x01000000u) && id_sd_dev && tt_dev_is_no_xattr(id_sd_dev))) {
            extern DWORD tt_file_dev_xattr_access_check(int fd, const char *upath, dev_t dev, bool is_dir, DWORD desired, DWORD *granted_out);
            DWORD sd_g = 0;
            if (DWORD se = tt_file_dev_xattr_access_check(-1, up, id_sd_dev, S_ISDIR(st.st_mode), check_acc, &sd_g)) {
                set_file_err(se, se == 1314 ? (NTSTATUS)0xC0000061 : (NTSTATUS)0xC0000022);
                return INVALID_HANDLE_VALUE;
            }
            if (max_allow && sd_g) {
                rights = sd_g;
                granted = sd_g | (acc & 0x01000000u) | TT_FILE_ACCESS_TRACKED;
            }
        }
    }
    if (S_ISLNK(st.st_mode)) {
        struct stat ls = st;
        int link = tt_link_kind(up, &st, nullptr);
        bool as_dir = link == TT_LINK_DIR;
        bool marked = (flags & FILE_FLAG_OPEN_REPARSE_POINT) && link != TT_LINK_PLAIN && tt_link_mark_get(up, &ls, &as_dir);
        if ((flags & FILE_FLAG_OPEN_REPARSE_POINT) && (marked || link == TT_LINK_DIR || link == TT_LINK_DANGLING)) {
            if (as_dir && !(flags & FILE_FLAG_BACKUP_SEMANTICS)) {
                tt_set_last_error(ERROR_ACCESS_DENIED); return INVALID_HANDLE_VALUE;
            }
            int fd = tt_open_eintr(up, O_PATH | O_NOFOLLOW | O_CLOEXEC);
            if (fd < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
            struct stat ns;
            if (fstat(fd, &ns) || ns.st_dev != dev || ns.st_ino != ino || !S_ISLNK(ns.st_mode)) {
                close(fd); tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE;
            }
            tt_object *o = file_obj(fd, up);
            if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
            o->u.file.access = rights;
            o->u.file.link = TT_FILE_LINK;
            o->u.file.is_dir = as_dir;
            o->u.file.overlapped = (flags & 0x40000000 /* FILE_FLAG_OVERLAPPED */) != 0;
            tt_file_note_open_flags(o, flags);
            o->u.file.delete_on_close = (flags & FILE_FLAG_DELETE_ON_CLOSE) != 0;
            tt_set_last_error(0);
            extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
            HANDLE h = tt_handle_alloc_flags_access(o, sa_inh ? 1u : 0u, granted);
            if (!h) { o->u.file.delete_on_close = false; tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
            return h;
        }
    }
    if (S_ISDIR(st.st_mode)) {
        int fd = tt_open_eintr(up, O_RDONLY | O_DIRECTORY | O_CLOEXEC | (follow_root ? 0 : O_NOFOLLOW));
        if (fd < 0) {
            tt_set_last_error(errno == ENOENT || errno == ELOOP || errno == ENOTDIR ? ERROR_INVALID_PARAMETER : tt_errno_to_win(errno));
            return INVALID_HANDLE_VALUE;
        }
        struct stat ns;
        if (fstat(fd, &ns) || ns.st_dev != dev || ns.st_ino != ino) {
            close(fd); tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE;
        }
        tt_object *o = file_obj(fd, up);
        if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
        o->u.file.is_dir = true;
        o->u.file.access = rights;
        o->u.file.overlapped = (flags & 0x40000000 /* FILE_FLAG_OVERLAPPED */) != 0;   /* (bug: a directory opened by its id could not be watched asynchronously) */
        tt_file_note_open_flags(o, flags);
        if (DWORD e = tt_share_open(o, rights, share, flags & FILE_FLAG_DELETE_ON_CLOSE)) {
            tt_object_release(o); tt_set_last_error(e); return INVALID_HANDLE_VALUE;
        }
        o->u.file.delete_on_close = (flags & FILE_FLAG_DELETE_ON_CLOSE) != 0;
        tt_set_last_error(0);
        extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
        HANDLE h = tt_handle_alloc_flags_access(o, sa_inh ? 1u : 0u, granted);
        if (!h) { o->u.file.delete_on_close = false; tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
        return h;
    }
    bool rd = acc & (GENERIC_READ | GENERIC_ALL | 1), wr = acc & (GENERIC_WRITE | GENERIC_ALL | 2 | FILE_APPEND_DATA);
    bool append = (rights & 6) == 4;   /* FILE_APPEND_DATA only: O_APPEND, as CreateFile */
    bool eff_rd = (rights & 0x21u /* FILE_READ_DATA | FILE_EXECUTE */) != 0, eff_wr = (rights & (2u | FILE_APPEND_DATA)) != 0;
    int acc_mode = max_allow ? ((eff_rd && eff_wr) ? O_RDWR : eff_wr ? O_WRONLY : O_RDONLY)
                             : ((rd && wr) ? O_RDWR : wr ? O_WRONLY : O_RDONLY);
    int of = O_CLOEXEC | (follow_root ? 0 : O_NOFOLLOW) | acc_mode | (append ? O_APPEND : 0);
    if ((flags & 0x80000000u /* FILE_FLAG_WRITE_THROUGH */) && S_ISREG(st.st_mode))
        of |= O_DSYNC;
    if ((flags & FILE_FLAG_DELETE_ON_CLOSE) && !(st.st_mode & S_IWUSR)) { tt_set_last_error(ERROR_ACCESS_DENIED); return INVALID_HANDLE_VALUE; }
    int fd = open_maybe_dsync(up, S_ISFIFO(st.st_mode) && !rd && !wr && !max_allow ? (of & ~(O_ACCMODE | O_DSYNC)) | O_PATH : of, 0644);   /* (a FIFO: as above) */
    if (fd < 0 && (errno == EACCES || errno == EROFS || errno == ETXTBSY) && max_allow && !wr) {
        fd = open_maybe_dsync(up, (of & ~(O_ACCMODE | O_CREAT)) | O_RDONLY, 0644);
        if (fd >= 0) { rights &= ~0x00000116u; granted &= ~0x00000116u; }
    }
    if (fd < 0 && errno == EACCES && !rd && !wr) {
        fd = tt_open_eintr(up, (of & ~(O_ACCMODE | O_DSYNC)) | O_PATH | O_CLOEXEC, 0644);
        if (fd >= 0 && max_allow) { rights &= ~0x00000117u; granted &= ~0x00000117u; }
    }
    if (fd < 0) {
        tt_set_last_error(errno == ENOENT || errno == ELOOP ? ERROR_INVALID_PARAMETER : tt_errno_to_win(errno));
        return INVALID_HANDLE_VALUE;
    }
    struct stat ns;
    if (fstat(fd, &ns) || ns.st_dev != dev || ns.st_ino != ino) {
        close(fd); tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE;
    }
    tt_object *o = file_obj(fd, up);
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    o->u.file.access = rights;
    if (DWORD e = tt_share_open(o, rights, share, flags & FILE_FLAG_DELETE_ON_CLOSE)) {
        tt_object_release(o); tt_set_last_error(e); return INVALID_HANDLE_VALUE;
    }
    if (wr) tt_shortcuts_changed_unix(up);
    o->u.file.delete_on_close = (flags & FILE_FLAG_DELETE_ON_CLOSE) != 0;
    o->u.file.overlapped = (flags & 0x40000000 /* FILE_FLAG_OVERLAPPED */) != 0;
    o->u.file.unbuffered = (flags & 0x20000000 /* FILE_FLAG_NO_BUFFERING */) && S_ISREG(ns.st_mode);
    tt_file_note_open_flags(o, flags);
    o->u.file.append = append;
    tt_set_last_error(0);
    extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
    HANDLE h = tt_handle_alloc_flags_access(o, sa_inh ? 1u : 0u, granted);
    if (!h) { o->u.file.delete_on_close = false; tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    return h;
}
static WINAPI HANDLE tt_CreateFileA(LPCSTR n, DWORD a, DWORD s, void *sa, DWORD d, DWORD f, HANDLE t)
{
    (void)t;
    if (d < 1 || d > 5) { set_file_err(ERROR_INVALID_PARAMETER, (NTSTATUS)0xC000000D); return INVALID_HANDLE_VALUE; }
    if (!n || !*n) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    static void *s_ntcf;
    if (void *fn = tt_ntdll_hooked(&s_ntcf, "NtCreateFile")) {
        WCHAR *w = tt_a2w(n, -1, tt_file_cp());
        if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
        HANDLE h = create_file_via_nt(fn, w, a, s, sa, d, f);
        free(w);
        return h;
    }
    tt::AU u(n, tt_file_cp());
    if (!u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    return create_file_sa(u, a, s, sa, d, f);
}
/* TITANIA_DEBUG >= 1: per-thread lock-free ring of the last 128 CreateFileW / NtCreateFile / NtOpenFile /
 * FindFirstFileW / MapViewOfFile / NtMapViewOfSection operations (success & failure), dumped (current thread +
 * up to 8 active threads) on MessageBox and non-zero/forged-RA tt_trace_exit. Static 128-slot .bss table (0 RSS when !tt_debug). */
static constexpr uint32_t DIAG_OPEN_SLOTS = 128, DIAG_OPEN_RING = 128;
struct diag_open_rec { uint32_t seq, access, disp, status; char kind[12]; char path[192]; };
struct diag_open_buf { uint32_t tid; volatile sig_atomic_t writing; uint32_t seq; diag_open_rec ent[DIAG_OPEN_RING]; };
static diag_open_buf diag_open_slots[DIAG_OPEN_SLOTS];
static uint32_t diag_open_next;
static __thread int diag_open_slot = -1;
WINAPI __attribute__((noinline, cold)) void tt_diag_note_activity(const char *kind, const char *path, DWORD access, DWORD disp, uint32_t status)
{
    if (!tt_debug || !path || !*path) return;
    int slot = diag_open_slot;
    if (slot == -1) {
        uint32_t idx = __atomic_load_n(&diag_open_next, __ATOMIC_RELAXED);
        if (idx < DIAG_OPEN_SLOTS) idx = __atomic_fetch_add(&diag_open_next, 1u, __ATOMIC_RELAXED);
        slot = idx < DIAG_OPEN_SLOTS ? (int)idx : -2;
        if (slot >= 0) __atomic_store_n(&diag_open_slots[slot].tid, (uint32_t)syscall(SYS_gettid), __ATOMIC_RELEASE);
        diag_open_slot = slot;
    }
    if (slot < 0) return;
    diag_open_buf &b = diag_open_slots[slot];
    uint32_t seq = b.seq;
    diag_open_rec &e = b.ent[seq & (DIAG_OPEN_RING - 1u)];
    __atomic_store_n(&b.writing, 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    e.seq = seq;
    e.access = access;
    e.disp = disp;
    e.status = status;
    snprintf(e.kind, sizeof e.kind, "%s", kind && *kind ? kind : "open");
    size_t len = strlen(path);
    if (len < sizeof e.path) {
        memcpy(e.path, path, len + 1);
    } else {
        memcpy(e.path, "...", 3);
        memcpy(e.path + 3, path + (len - (sizeof e.path - 4)), sizeof e.path - 3);
    }
    __atomic_store_n(&b.seq, seq + 1, __ATOMIC_RELEASE);
    __atomic_store_n(&b.writing, 0, __ATOMIC_RELEASE);
}
WINAPI __attribute__((noinline, cold)) void tt_diag_note_open_file(const char *path, DWORD access, DWORD disp)
{
    tt_diag_note_activity("open", path, access, disp, 0);
}
static void diag_log_open_rec(const char *indent, const diag_open_rec &e)
{
    if (!strcmp(e.kind, "open"))
        tt_log("%sopen #%u: %s (acc=0x%x disp=%u)\n", indent, (unsigned)e.seq, e.path, (unsigned)e.access, (unsigned)e.disp);
    else if (!strcmp(e.kind, "map"))
        tt_log("%smap #%u: %s\n", indent, (unsigned)e.seq, e.path);
    else if (!strcmp(e.kind, "find") || !strcmp(e.kind, "find-err"))
        tt_log("%s%s #%u: %s (err=%u)\n", indent, e.kind, (unsigned)e.seq, e.path, (unsigned)e.status);
    else
        tt_log("%s%s #%u: %s (acc=0x%x disp=%u st=0x%x)\n", indent, e.kind, (unsigned)e.seq, e.path,
               (unsigned)e.access, (unsigned)e.disp, (unsigned)e.status);
}
void tt_diag_dump_open_files(const char *reason)
{
    if (!tt_debug) return;
    uint32_t cur_tid = (uint32_t)syscall(SYS_gettid);
    uint32_t cur_total = 0;
    if (diag_open_slot >= 0) cur_total = diag_open_slots[diag_open_slot].seq;
    /* Collect up to 8 most-active other threads with non-empty open/map rings. */
    struct other_open { uint32_t idx, tid, total; };
    other_open others[8] = {};
    uint32_t n_other = 0;
    uint32_t n_slots = __atomic_load_n(&diag_open_next, __ATOMIC_ACQUIRE);
    if (n_slots > DIAG_OPEN_SLOTS) n_slots = DIAG_OPEN_SLOTS;
    for (uint32_t i = 0; i < n_slots; i++) {
        if ((int)i == diag_open_slot) continue;
        const diag_open_buf &ob = diag_open_slots[i];
        uint32_t otid = __atomic_load_n(&ob.tid, __ATOMIC_ACQUIRE);
        if (!otid || otid == cur_tid || __atomic_load_n(&ob.writing, __ATOMIC_ACQUIRE)) continue;
        uint32_t total = __atomic_load_n(&ob.seq, __ATOMIC_ACQUIRE);
        if (!total) continue;
        if (n_other < 8) {
            others[n_other++] = { i, otid, total };
        } else {
            uint32_t min_j = 0;
            for (uint32_t j = 1; j < 8; j++) if (others[j].total < others[min_j].total) min_j = j;
            if (total > others[min_j].total) others[min_j] = { i, otid, total };
        }
    }
    if (!cur_total && !n_other) return;
    if (cur_total) {
        const diag_open_buf &b = diag_open_slots[diag_open_slot];
        uint32_t n = cur_total < DIAG_OPEN_RING ? cur_total : DIAG_OPEN_RING;
        uint32_t start = cur_total - n;
        tt_log("recent-CreateFileW (%s, tid=%u, count=%u):\n", reason ? reason : "?", (unsigned)cur_tid, (unsigned)n);
        for (uint32_t i = 0; i < n; i++)
            diag_log_open_rec("  ", b.ent[(start + i) & (DIAG_OPEN_RING - 1u)]);
    } else {
        tt_log("recent-CreateFileW (%s, tid=%u, count=0, other_threads=%u):\n",
               reason ? reason : "?", (unsigned)cur_tid, (unsigned)n_other);
    }
    uint32_t other_cap = cur_total ? 32u : DIAG_OPEN_RING;
    for (uint32_t k = 0; k < n_other; k++) {
        const diag_open_buf &ob = diag_open_slots[others[k].idx];
        uint32_t total = others[k].total;
        uint32_t n = total < other_cap ? total : other_cap;
        uint32_t start = total - n;
        tt_log("  recent-CreateFileW (other tid=%u, count=%u):\n", (unsigned)others[k].tid, (unsigned)n);
        for (uint32_t i = 0; i < n; i++) {
            diag_open_rec copy;
            memcpy(&copy, &ob.ent[(start + i) & (DIAG_OPEN_RING - 1u)], sizeof copy);
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            if (__atomic_load_n(&ob.writing, __ATOMIC_ACQUIRE) ||
                __atomic_load_n(&ob.seq, __ATOMIC_ACQUIRE) != total)
                break;
            copy.kind[sizeof(copy.kind) - 1] = '\0';
            copy.path[sizeof(copy.path) - 1] = '\0';
            diag_log_open_rec("    ", copy);
        }
    }
}
static WINAPI __attribute__((noipa)) HANDLE tt_CreateFileW(LPCWSTR n, DWORD a, DWORD s, void *sa, DWORD d, DWORD f, HANDLE t)   /* noipa: split in two by GCC every call runs both prologues */
{
    (void)t;
    if (d < 1 || d > 5) { set_file_err(ERROR_INVALID_PARAMETER, (NTSTATUS)0xC000000D); return INVALID_HANDLE_VALUE; }
    if (!n || !*n) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    static void *s_ntcf;
    if (void *fn = tt_ntdll_hooked(&s_ntcf, "NtCreateFile")) {
        HANDLE h = create_file_via_nt(fn, n, a, s, sa, d, f);
        if (__builtin_expect(tt_debug, 0)) {
            DWORD saved = tt_get_last_error();
            char *p = tt_w2u(n, -1);
            if (p) {
                tt_diag_note_activity(h != INVALID_HANDLE_VALUE ? "open" : "open-err", p, a, d, h != INVALID_HANDLE_VALUE ? 0u : (uint32_t)saved);
                free(p);
            }
            tt_set_last_error(saved);
        }
        return h;
    }
    char ubuf[512];
    char *heap = nullptr;
    const char *p = (tt_utf16_to_utf8(n, -1, ubuf, (int)sizeof ubuf) > 0) ? ubuf : (heap = tt_w2u(n, -1));
    if (!p) { set_file_err(ERROR_NOT_ENOUGH_MEMORY, (NTSTATUS)0xC0000017 /* STATUS_NO_MEMORY */); return INVALID_HANDLE_VALUE; }
    HANDLE h = create_file_sa(p, a, s, sa, d, f);
    if (__builtin_expect(tt_debug && p, 0)) {
        DWORD saved = tt_get_last_error();
        tt_diag_note_activity(h != INVALID_HANDLE_VALUE ? "open" : "open-err", p, a, d, h != INVALID_HANDLE_VALUE ? 0u : (uint32_t)saved);
        tt_set_last_error(saved);
    }
    free(heap);
    return h;
}
typedef struct { DWORD dwSize, dwFileAttributes, dwFileFlags, dwSecurityQosFlags; void *lpSecurityAttributes; HANDLE hTemplateFile; } CREATEFILE2_EXTENDED_PARAMETERS;
static WINAPI HANDLE tt_CreateFile2(LPCWSTR n, DWORD a, DWORD s, DWORD d, CREATEFILE2_EXTENDED_PARAMETERS *ep)
{
    if (d < 1 || d > 5) { set_file_err(ERROR_INVALID_PARAMETER, (NTSTATUS)0xC000000D); return INVALID_HANDLE_VALUE; }
    if (!n || !*n) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    CREATEFILE2_EXTENDED_PARAMETERS ep_snap = {};
    if (ep && (!tt_peek_copy(&ep_snap, ep, sizeof ep_snap) || ep_snap.dwSize != sizeof ep_snap)) {
        set_file_err(ERROR_INVALID_PARAMETER, (NTSTATUS)0xC000000D);
        return INVALID_HANDLE_VALUE;
    }
    DWORD eff_flags = ep ? ((ep_snap.dwFileFlags & 0xFFF00000u) | (ep_snap.dwFileAttributes & 0x00007FFFu) | (ep_snap.dwSecurityQosFlags & 0x000F0000u)) : 0;
    void *sa = ep ? ep_snap.lpSecurityAttributes : NULL;
    static void *s_ntcf;
    if (void *fn = tt_ntdll_hooked(&s_ntcf, "NtCreateFile"))
        return create_file_via_nt(fn, n, a, s, sa, d, eff_flags);
    char *p = tt_w2u(n, -1);
    if (!p) { set_file_err(ERROR_NOT_ENOUGH_MEMORY, (NTSTATUS)0xC0000017 /* STATUS_NO_MEMORY */); return INVALID_HANDLE_VALUE; }
    HANDLE h = create_file_sa(p, a, s, sa, d, eff_flags);
    free(p);
    return h;
}


static __attribute__((noinline, cold)) void file_handle_set_err(HANDLE h)
{
    tt::Ref any = tt::handle(h, 0);
    set_file_err(ERROR_INVALID_HANDLE, any ? (NTSTATUS)0xC0000024 /* STATUS_OBJECT_TYPE_MISMATCH */
                                           : (NTSTATUS)0xC0000008 /* STATUS_INVALID_HANDLE */);
}
static __attribute__((noinline)) tt::Ref file_handle_rights(HANDLE h, DWORD *rights)
{
    tt::Ref any = tt_ref_rights(h, 0, rights);
    if (!any || any->type != TT_OBJ_FILE) {
        set_file_err(ERROR_INVALID_HANDLE, any ? (NTSTATUS)0xC0000024 /* STATUS_OBJECT_TYPE_MISMATCH */
                                               : (NTSTATUS)0xC0000008 /* STATUS_INVALID_HANDLE */);
        *rights = 0;
        return tt::Ref();
    }
    return any;
}
/* file object for a handle; sets ERROR_INVALID_HANDLE + exact LastStatusValue when there is none */
tt::Ref tt_file::file_handle(HANDLE h, DWORD *rights)
{
    /* Keep !rights on the lock-free SysV fast path (no ms_abi/stack-canary overhead on GetFileSizeEx). */
    if (__builtin_expect(rights != nullptr, 0)) return file_handle_rights(h, rights);
    tt_object *o = tt_handle_get(h, TT_OBJ_FILE);
    if (__builtin_expect(!o, 0)) file_handle_set_err(h);
    return tt::Ref(o);
}

/* Overlapped I/O (iocp.cpp has the details): seekable files transfer at once at the requested
 * offset and still complete through the OVERLAPPED (event, completion port); pipes, sockets and
 * devices of handles opened with FILE_FLAG_OVERLAPPED go through tt_async_io and may pend. Without
 * FILE_FLAG_OVERLAPPED an OVERLAPPED only carries the offset and event: the call is synchronous. */
/* uring.cpp: seekable files of overlapped handles; -2 when io_uring is unavailable */
typedef void (WINAPI *io_completion_t)(DWORD, DWORD, void *);
extern int tt_async_io(HANDLE h, tt_object *o, void *ov, void *buf, DWORD n, bool write, DWORD *done, io_completion_t apc = nullptr, bool already_pending = false, uint64_t issuer_override = 0, DWORD *err_out = nullptr, tt_thread *issuer_th_override = nullptr);
extern int tt_uring_file_io(HANDLE h, tt_object *o, void *ov, void *buf, DWORD n, bool write, DWORD *done, io_completion_t apc);
extern void tt_ov_wait_sync(void *ovp);
/* Cached seekability in o->u.file.waits bits 3..4 (bits 0..1: sync_waits, bit 2: NO_NOWAIT, bits 5..6: iocp fd_kind). */
enum { FILE_SEEK_SHIFT = 3, FILE_SEEK_MASK = 3u << FILE_SEEK_SHIFT,
       FILE_SEEK_NO = 1u << FILE_SEEK_SHIFT, FILE_SEEK_YES = 2u << FILE_SEEK_SHIFT,
       FILE_SEEK_NULL = 3u << FILE_SEEK_SHIFT };
static inline bool seekable(tt_object *o, int fd)
{
    uint8_t s = __atomic_load_n(&o->u.file.waits, __ATOMIC_RELAXED) & FILE_SEEK_MASK;
    if (__builtin_expect(!s, 0)) {
        struct statfs sf;
        bool proc_fs = fstatfs(fd, &sf) == 0 && (uint32_t)sf.f_type == PROC_SUPER_MAGIC;
        s = (!proc_fs && lseek(fd, 0, SEEK_CUR) >= 0) ? FILE_SEEK_YES : FILE_SEEK_NO;
        __atomic_or_fetch(&o->u.file.waits, s, __ATOMIC_RELAXED);
    }
    return s == FILE_SEEK_YES || s == FILE_SEEK_NULL;
}
/* The terminal speaks UTF-8, a console program its console code pages (the OEM code page unless it
 * calls SetConsole(Output)CP): bytes written to a terminal std handle are converted from the output
 * code page, bytes read from the terminal to the input one (console_input.cpp), as conhost shows and delivers them.
 * WriteConsoleW writes UTF-8 itself (tt_console_raw). Redirected handles are left alone. */
__thread bool tt_console_raw;
static bool console_conv(int fd)
{
    if (fd < 1 || fd > 2 || tt_console_raw) return false;
    if (tt_console_cp(true) == 65001) return false;
    static int tty[3] = { -1, -1, -1 };   /* the std descriptors' terminals do not change (as tt_console_written) */
    if (tty[fd] < 0) tty[fd] = isatty(fd) ? 1 : 0;
    return tty[fd] == 1;
}
/* Writes keep a DBCS lead byte that ends one WriteFile for the next one, per handle, as conhost does, and
 * convert with the length (bugs: an embedded NUL cut the rest of the buffer off while n was reported
 * written; a lead byte and its trail byte in two writes became two default characters) */
static pthread_mutex_t console_wlock = PTHREAD_MUTEX_INITIALIZER;
static unsigned char console_lead[3];
static inline bool bytes_all_ascii(const char *p, size_t n)
{
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        uint64_t v;
        memcpy(&v, p + i, 8);
        if (v & 0x8080808080808080ull) return false;
    }
    for (; i < n; i++)
        if ((unsigned char)p[i] & 0x80u) return false;
    return true;
}
static ssize_t console_write(int fd, const void *buf, DWORD n)
{
    if (!n) return 0;
    if (!buf || !file_buf_readable_fast(buf, n, /*user_only=*/false, nullptr)) { errno = EFAULT; return -1; }
    constexpr size_t CHUNK = 1u << 20;
    char sbuf[4096];
    std::string staged;
    for (size_t done = 0; done < n;) {
        size_t chunk = std::min<size_t>(n - done, CHUNK);
        char *stage_ptr;
        if (chunk <= sizeof(sbuf)) {
            stage_ptr = sbuf;
        } else {
            if (!tt::try_str_reset_resize(staged, chunk)) { errno = ENOMEM; return -1; }
            stage_ptr = &staged[0];
        }
        if (!tt_peek_copy(stage_ptr, (const char *)buf + done, chunk)) { errno = EFAULT; return -1; }   /* copy guest memory outside console_wlock */
        tt::SysvScopedLock l(console_wlock);   /* the pending byte, and the order of the writes */
        unsigned cp = tt_console_cp(true);
        unsigned char lead = console_lead[fd];
        const char *out_ptr;
        size_t out_len;
        std::string u;
        if (!lead && tt_cp_ascii(cp) && bytes_all_ascii(stage_ptr, chunk)) {
            out_ptr = stage_ptr;
            out_len = chunk;
        } else {
            size_t in_len = (lead ? 1u : 0u) + chunk;
            std::string in;
            if (!tt::try_str_reset_resize(in, in_len)) { errno = ENOMEM; return -1; }
            if (lead) { in[0] = (char)lead; memcpy(&in[1], stage_ptr, chunk); }
            else memcpy(&in[0], stage_ptr, chunk);
            unsigned char next_lead = 0;
            if (tt_mb_tail(cp, in.data(), in.size())) { next_lead = (unsigned char)in.back(); in.pop_back(); }   /* a lead byte at the very end waits */
            if (!in.empty()) {
                int wn = tt_mb_to_utf16(cp, in.data(), (int)in.size(), nullptr, 0);
                size_t wlen = (size_t)(wn > 0 ? wn : 0) + 1u;
                std::vector<WCHAR> w;
                if (!tt::try_vec_grow(w, wlen)) { errno = ENOMEM; return -1; }
                w.resize(wlen);
                if (wn > 0) tt_mb_to_utf16(cp, in.data(), (int)in.size(), w.data(), wn);
                int un = wn > 0 ? tt_utf16_to_utf8(w.data(), wn, nullptr, 0) : 0;
                if (un > 0) {
                    if (!tt::try_str_reset_resize(u, (size_t)un)) { errno = ENOMEM; return -1; }
                    tt_utf16_to_utf8(w.data(), wn, &u[0], un);
                }
            }
            console_lead[fd] = next_lead;
            out_ptr = u.data();
            out_len = u.size();
        }
        for (size_t off = 0; off < out_len;) {
            ssize_t r = write(fd, out_ptr + off, out_len - off);
            if (r < 0) { if (errno == EINTR) continue; return -1; }
            if (r == 0) { errno = EIO; return -1; }
            off += (size_t)r;
        }
        done += chunk;
    }
    return (ssize_t)n;
}
/* Byte-range locks are mandatory for transfers (rules at the lock code below). Testing costs two loads while no
 * process holds a lock: the number of files this process has locks on, and the session's total from the shared
 * hint page (flocks_any reads 1 until the page is mapped, so the first transfer maps it). */
int tt_file::flocks_locked_files;
const uint32_t tt_file::flocks_one = 1, tt_file::flocks_zero = 0;
const volatile uint32_t *tt_file::flocks_any = &flocks_one;
static inline bool io_locked(tt_object *o, int fd, const OVERLAPPED *ov, bool seek, DWORD n, bool write, ULONG key)
{
    if (__builtin_expect(!n || !(__atomic_load_n(&flocks_locked_files, __ATOMIC_RELAXED) | *__atomic_load_n(&flocks_any, __ATOMIC_ACQUIRE)), 1)) return false;
    return io_lock_conflict(o, fd, ov, seek, n, write, key);
}
/* FILE_FLAG_NO_BUFFERING: transfers on a regular file start at and cover whole sectors (512 bytes, the logical sector
 * size Titania reports) or fail with ERROR_INVALID_PARAMETER, as on Windows; the position is the OVERLAPPED's offset,
 * else the file pointer. (The buffer's own alignment, which Windows checks against the device, is not checked.)
 * u.file.unbuffered is set for regular files only. */
static __attribute__((noinline)) bool unbuffered_misaligned(int fd, const OVERLAPPED *ov, DWORD n, bool write, bool append = false)
{
    uint64_t at = ov ? ((uint64_t)ov->OffsetHigh << 32 | ov->Offset) : (uint64_t)lseek(fd, 0, SEEK_CUR);
    struct stat st;   /* FILE_WRITE_TO_END_OF_FILE / FILE_APPEND_DATA: the real end must be aligned (a read at ~0 stays rejected) */
    if (write && (append || (ov && (ov->Offset & ov->OffsetHigh) == ~0u))) at = fstat(fd, &st) ? 1 : (uint64_t)st.st_size;
    return (at | n) & 511;
}
/* A synchronous handle's transfer that can wait (a pipe, FIFO, terminal or device: CreatePipe's ends, a FIFO or /dev
 * path opened with CreateFile) waits in tt::SyncIo, so CancelSynchronousIo ends it with ERROR_OPERATION_ABORTED. Known
 * per object after one fstat. Regular files never wait (and RWF_NOWAIT would cut their reads short).
 * 1: it can wait, 2: never, 3: a pipe that SetNamedPipeHandleState made PIPE_NOWAIT (pipe.cpp anon_set_nowait), 0: overlapped */
static uint8_t sync_waits(tt_object *o, int fd)
{
    if (o->u.file.overlapped) return 0;   /* (an overlapped handle's wait is not synchronous I/O) */
    uint8_t w = __atomic_load_n(&o->u.file.waits, __ATOMIC_RELAXED) & 3;
    if (__builtin_expect(!w, 0)) {
        struct stat st;
        w = !fstat(fd, &st) && (S_ISFIFO(st.st_mode) || S_ISCHR(st.st_mode) || S_ISSOCK(st.st_mode)) ? 1 : 2;
        __atomic_or_fetch(&o->u.file.waits, w, __ATOMIC_RELAXED);
    }
    return w;
}
extern int64_t tt_pipe_anon_io(tt_object *o, void *buf, DWORD n, bool write);   /* pipe.cpp */
extern int tt_pipe_anon_mode(tt_object *o);   /* pipe.cpp */
/* the last CloseHandle came between the look-up of the handle and the tt_sio_on it waits for: the call ends as with a broken
 * pipe, since nobody could end it any more (bug: a read of a pipe whose writer lives hung for ever) */
static bool closed_before(tt_object *o) { return o->u.file.fd > 2 && __atomic_load_n(&o->handles, __ATOMIC_SEQ_CST) <= 0; }
static bool regular_fd(int fd) { struct stat st; return !fstat(fd, &st) && S_ISREG(st.st_mode); }
/* TITANIA_TEST_SHORT_READ=1 + TITANIA_TEST_HOOKS=1: a regular file's synchronous read comes back half first, as the
 * 0x7ffff000 cap or a signal cuts one (its own variable: uring.cpp's TITANIA_IO_URING=short changes the ring path).
 * =fail (2): and the rest fails with EIO */
static int g_sync_rshort_hook = -1;
static WINAPI __attribute__((noinline, cold)) int sync_rshort_hook_init(void)
{
    const char *e = getenv("TITANIA_TEST_SHORT_READ"), *k = getenv("TITANIA_TEST_HOOKS");
    int v = !e || !k || strcmp(k, "1") ? 0 : !strcmp(e, "1") ? 1 : !strcmp(e, "fail") ? 2 : 0;
    __atomic_store_n(&g_sync_rshort_hook, v, __ATOMIC_RELEASE);
    return v;
}
[[gnu::always_inline]] static inline int sync_rshort_hook(void)
{
    int h = __atomic_load_n(&g_sync_rshort_hook, __ATOMIC_ACQUIRE);
    return __builtin_expect(h >= 0, 1) ? h : sync_rshort_hook_init();
}
/* A regular file's read that came back short: the rest up to the end of the file, as one NTFS request returns it
 * (Linux caps a transfer at 0x7ffff000 bytes, FUSE/NFS and signals cut it; bug: a whole-file NtReadFile got part of
 * it). Pipes, sockets and devices keep their partial reads. An error after some data: the read fails and the file pointer
 * stays (bug: a disk or network error was a short read, which a program takes for the end of the file).
 * at < 0: at the file pointer. int64_t: an i386 total past 2 GiB (LAA) overflows ssize_t. */
static int64_t read_rest(int fd, void *buf, DWORD n, int64_t r, off_t at)
{
    if (r <= 0 || (DWORD)r >= n || !regular_fd(fd)) return r;
    while ((DWORD)r < n) {
        ssize_t k;
        if (sync_rshort_hook() == 2) { k = -1; errno = EIO; }
        else do k = at >= 0 ? pread(fd, (char *)buf + r, n - (DWORD)r, at + r) : read(fd, (char *)buf + r, n - (DWORD)r);
             while (k < 0 && errno == EINTR);
        if (k < 0) {
            const int e = errno;
            if (at < 0) lseek(fd, -(off_t)r, SEEK_CUR);
            errno = e;
            return -1;
        }
        if (!k) break;   /* the end of the file */
        r += k;
    }
    return r;
}
/* tt_ov_submit in ReadFile and WriteFile (from the Nt calls ov is a request of our own). Not for HID devices, serial ports, mailslots
 * and synchronous pipes, FIFOs and devices: Windows is not asked, they leave the OVERLAPPED as it was (OVA-1). A good call on an
 * overlapped handle does it itself behind the kinds */
static bool ov_kept(tt_object *o)
{
    if (o->u.file.sock || o->u.file.disk) return false;
    if (o->u.file.hid || o->u.file.comm || (o->u.file.pipe && !o->u.file.overlapped)) return true;
    return !o->u.file.pipe && (o->u.file.fd < 0 /* a mailslot */ || (sync_waits(o, o->u.file.fd) & 1) /* 1 or 3 */);
}
static void file_ov_submit(tt_object *o, void *ov)
{
    if (ov && !ov_kept(o)) tt_ov_submit(ov);
}
/* A read that the file system refuses (10.0.26100). pends, a folder or a locked range: on an overlapped handle it is pending and
 * completes with st, event and packet too (sweep371 q1440.ovl.folder.ReadFile, .locked.ReadFile). The others fail at once; st stands
 * in Internal, only after a negative offset STATUS_PENDING stays (sweep362 q1440.offset.*). NtReadFile fails at once: not asked */
[[gnu::noinline, gnu::cold]] static BOOL read_refused(tt_object *o, DWORD *nread, OVERLAPPED *ov, DWORD err, NTSTATUS st, bool pends)
{
    if (nread) *nread = 0;
    if (ov && !tt_is_nt_req(ov)) {
        if (pends && o->u.file.overlapped) {
            tt_overlapped_complete(o, ov, (DWORD)st, 0, false);
            tt_set_last_error(997 /* ERROR_IO_PENDING */);
            return FALSE;
        }
        if (!ov_kept(o)) {
            uint32_t off_hi = 0;
            if (err != ERROR_INVALID_PARAMETER || (tt_peek_u32(&ov->OffsetHigh, &off_hi) && (LONG)off_hi >= 0)) {
                tt_ov_store(ov, (DWORD)st, 0);
                tt_ov_wake_if_needed(ov);
            }
        }
    }
    set_file_err(err, st);
    return FALSE;
}
/* key: NtReadFile's Key (0 for ReadFile): the transfer may enter exclusive locks its handle took with that key */
bool tt_console_is_input_fd(int fd);                                  /* console_input.cpp */
ssize_t tt_console_read_bytes(tt_object *o, void *buf, DWORD n, bool file);
static BOOL file_read_obj(HANDLE h, tt_object *o, DWORD ha, void *buf, DWORD n, DWORD *nread, OVERLAPPED *ov, ULONG key, bool host_buf = false)
{
    int fd = o ? o->u.file.fd : -1;
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    /* bad or partially unwritable buffer: ERROR_NOACCESS before touching the file (Win11 probes full range) */
    if (__builtin_expect(o && n && (!buf || (!host_buf && !file_buf_writable_fast(buf, n, /*user_only=*/false, nullptr))), 0)) { file_ov_submit(o, ov); if (nread) *nread = 0; set_file_win_err(998 /* ERROR_NOACCESS */); return FALSE; }
    if (o && o->u.file.hid) { tt_retire_obj_drain(); return tt_hid_read(o, buf, n, nread, ov); }
    if (o && o->u.file.disk) { tt_ov_submit(ov); if (nread) *nread = 0; set_file_win_err(ERROR_ACCESS_DENIED); return FALSE; }   /* no data access (diskdev.cpp) */
    extern BOOL tt_comm_read(tt_object *o, void *buf, DWORD n, DWORD *done, void *ov,
                             void (WINAPI *apc)(DWORD, DWORD, void *) = nullptr, tt_thread *apc_th = nullptr);
    if (o && o->u.file.comm) { tt_retire_obj_drain(); return tt_comm_read(o, buf, n, nread, ov); }   /* serial ports: COMMTIMEOUTS (comm.cpp) */
    extern BOOL tt_pipe_io(HANDLE h, tt_object *o, void *buf, DWORD n, DWORD *done, void *ov, bool write, DWORD hacc);
    if (o && o->u.file.pipe) {   /* named pipe ends (pipe.cpp) */
        if (o->u.file.overlapped) tt_ov_submit(ov);
        tt_retire_obj_drain();
        return tt_pipe_io(h, o, buf, n, nread, ov, false, ha);
    }
    if (o && o->u.file.fd < 0) {
        BOOL mres = FALSE;
        if (::tt_mailslot_any()) {
            tt_retire_obj_drain();
            if (::tt_mailslot_read_win32(o, buf, n, nread, ov, &mres)) return mres;
        }
    }
    if (o->u.file.overlapped) tt_ov_submit(ov); else file_ov_submit(o, ov);
    if (fd < 0) { if (o) { if (nread) *nread = 0; set_file_err(ERROR_INVALID_FUNCTION, (NTSTATUS)0xC0000010); } return FALSE; }
    if (o->u.file.sock) { tt_retire_obj_drain(); return tt_sock_file_io(o, buf, n, nread, ov, false) == 1; }
    if (fd > 2 && !o->u.file.pipe) {
        if (ha && !(ha & 1 /* FILE_READ_DATA */)) {
            if (__builtin_expect(tt_debug, 0)) {
                static unsigned rf_deny_n;
                extern bool tt_trace_budget(unsigned *n, const char *what);
                if (tt_trace_budget(&rf_deny_n, "ReadFile access denied"))
                    TT_TRACE("ReadFile(%p): handle without read access (%#x)\n", h, ha);
            }
            if (nread) *nread = 0; set_file_win_err(ERROR_ACCESS_DENIED); return FALSE;
        }
    }
    /* a directory has no data: NTFS fails the read with STATUS_INVALID_DEVICE_REQUEST (bug: Linux EISDIR became
     * ERROR_ACCESS_DENIED; libuv fs_read_dir, fs_open_flags want ERROR_INVALID_FUNCTION, UV_EISDIR) */
    if (o->u.file.is_dir) return read_refused(o, nread, ov, ERROR_INVALID_FUNCTION, (NTSTATUS)0xC0000010, true);
    if (!o->u.file.is_dir && o->u.file.link == TT_FILE_LINK) {
        if (__builtin_expect(!ov && o->u.file.overlapped, 0)) { set_file_win_err(ERROR_INVALID_PARAMETER); return FALSE; }
        extern bool tt_reparse_link_read(tt_object *o, void *buf, DWORD n, int64_t off, bool has_off, DWORD *done);
        DWORD got = 0;
        int64_t at = ov ? (int64_t)(((uint64_t)ov->OffsetHigh << 32) | ov->Offset) : 0;
        if (ov) tt_overlapped_start(ov);
        if (!tt_reparse_link_read(o, buf, n, at, ov != nullptr, &got)) return read_refused(o, nread, ov, ERROR_ACCESS_DENIED, (NTSTATUS)0xC0000022, false);
        if (nread) *nread = got;
        bool eof = got == 0 && n;
        if (ov) tt_overlapped_complete(o, ov, eof ? 0xC0000011 : 0, got, !eof);
        if (ov && eof) { set_file_err(38 /* ERROR_HANDLE_EOF */, (NTSTATUS)0xC0000011); return FALSE; }
        return TRUE;
    }
    if (__builtin_expect(!ov && o->u.file.overlapped, 0) && fd > 2 && seekable(o, fd)) { set_file_win_err(ERROR_INVALID_PARAMETER); return FALSE; }   /* (no file pointer) */
    bool seek = ov && seekable(o, fd);
    if (o->u.file.unbuffered && unbuffered_misaligned(fd, ov, n, false)) { if (nread) *nread = 0; set_file_win_err(ERROR_INVALID_PARAMETER); return FALSE; }
    if (ov) tt_overlapped_start(ov);
    if (io_locked(o, fd, ov, seek, n, false, key)) return read_refused(o, nread, ov, ERROR_LOCK_VIOLATION, (NTSTATUS)0xC0000054, true);
    if (ov && o->u.file.overlapped && (__atomic_load_n(&o->u.file.waits, __ATOMIC_RELAXED) & FILE_SEEK_MASK) == FILE_SEEK_NULL) {
        if (nread) *nread = 0;
        tt_overlapped_complete(o, ov, 0xC0000011 /* STATUS_END_OF_FILE */, 0, false);
        set_file_err(38 /* ERROR_HANDLE_EOF */, (NTSTATUS)0xC0000011);
        return FALSE;
    }
    if (ov && !seek && o->u.file.overlapped) {
        return tt_async_io(h, o, ov, buf, n, false, nread) == 1;
    }
    if (ov && seek && o->u.file.overlapped && !file_has_time_freeze(o)) {
        int u = tt_uring_file_io(h, o, ov, buf, n, false, nread, NULL);
        if (u == 0) {
            DWORD e = tt_get_last_error();   /* (8: no request to be had, uring.cpp has stored the status in the same words) */
            return read_refused(o, nread, ov, e, e == ERROR_NOT_ENOUGH_MEMORY ? (NTSTATUS)0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */ : win32_to_file_ntstatus(e), false);
        }
        if (u != -2) return u == 1;
    }
    int64_t r;
    bool pipe_eof_0 = false;
    off_t at = seek ? ((off_t)ov->OffsetHigh << 32) | ov->Offset : 0;
    DWORD first = n > 1 && fd > 2 && sync_rshort_hook() && regular_fd(fd) ? n / 2 : n;
    if (seek) { do r = pread(fd, buf, first, at); while (r < 0 && errno == EINTR); r = read_rest(fd, buf, n, r, at); }
    else if (__builtin_expect(!ov && !fd, 0) && tt_console_is_input_fd(fd)) { tt_retire_obj_drain(); r = tt_console_read_bytes(o, buf, n, true); }
    else if (const uint8_t w = sync_waits(o, fd); w == 1) {
        tt_retire_obj_drain();
        tt_sio_on on(o); tt::SyncIo sio;
        /* 0 bytes of an anonymous pipe wait for data, and take none (26100, run 25 HM 2, HW 2);
         * if writer closed with no data buffered (POLLHUP without POLLIN), report ERROR_BROKEN_PIPE (S123-NFP-36). */
        struct pollfd pf = { fd, POLLIN, 0 };
        if (!n && tt_pipe_anon_mode(o) >= 0) {
            do r = closed_before(o) ? 0 : std::min(sio.poll(&pf, 1, -1), 0); while (r < 0 && errno == EINTR);
            if (r == 0 && !(pf.revents & POLLIN) && (pf.revents & (POLLHUP | POLLERR))) pipe_eof_0 = true;
        }
        else r = closed_before(o) ? 0 : sio.read(fd, buf, n, &o->u.file.waits);
    }
    else if (__builtin_expect(w == 3, 0)) {
        if (!n) {
            struct pollfd pf = { fd, POLLIN, 0 };
            int pr;
            do pr = poll(&pf, 1, 0); while (pr < 0 && errno == EINTR);
            if (pr > 0 && !(pf.revents & POLLIN) && (pf.revents & (POLLHUP | POLLERR))) { r = 0; pipe_eof_0 = true; }
            else r = tt_pipe_anon_io(o, buf, n, false);
        } else r = tt_pipe_anon_io(o, buf, n, false);
        if (r < 0 && errno == EAGAIN) {
            if (nread) *nread = 0;
            if (ov) tt_overlapped_complete(o, ov, 0xC00000D9 /* STATUS_PIPE_EMPTY */, 0, false);
            set_file_err(232 /* ERROR_NO_DATA */, (NTSTATUS)0xC00000D9);
            return FALSE;
        }
    }
    else { do r = read(fd, buf, first); while (r < 0 && errno == EINTR); r = read_rest(fd, buf, n, r, -1); }
    if (r < 0) { DWORD e = errno == EBADF ? ERROR_ACCESS_DENIED /* no read access (bug: ERROR_INVALID_HANDLE) */ : tt_errno_to_win(errno); return read_refused(o, nread, ov, e, win32_to_file_ntstatus(e), false); }
    if (seek && !o->u.file.overlapped) lseek(fd, at + r, SEEK_SET);   /* a synchronous handle: the file pointer follows the transfer */
    file_restore_frozen_times(o, false);
    if (nread) *nread = (DWORD)r;
    bool eof = r == 0 && (n || pipe_eof_0);
    if (!seek && eof && !isatty(fd)) {   /* a pipe whose writer closed */
        struct stat st;
        if (!fstat(fd, &st) && (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode))) {
            if (ov) tt_overlapped_complete(o, ov, 0xC000014B /* STATUS_PIPE_BROKEN */, 0, false);
            set_file_err(109 /* ERROR_BROKEN_PIPE */, (NTSTATUS)0xC000014B);
            return FALSE;
        }
    }
    /* an unbuffered overlapped read, or zero-length / short-EOF overlapped read: done, reported pending.
     * shortcut: !o->port for Win32 ReadFile keeps existing tests/iocp.c:448,459 passing until updated for Win11 pending ReadFile on IOCP files */
    bool pend = ov && seek && o->u.file.overlapped && (o->u.file.unbuffered || ((tt_is_nt_req(ov) || !o->port) && (n == 0 || (r > 0 && (DWORD)r < n))));
    if (ov) tt_overlapped_complete(o, ov, eof ? 0xC0000011 /* STATUS_END_OF_FILE */ : 0, (DWORD)r, !eof && !pend);
    if (pend && !eof) { if (nread) *nread = 0; tt_set_last_error(997 /* ERROR_IO_PENDING */); return FALSE; }
    if (ov && eof) { tt_set_last_error((o->u.file.overlapped && seek) ? 997 /* ERROR_IO_PENDING: completes with EOF (Windows 8+) */ : 38 /* ERROR_HANDLE_EOF */); return FALSE; }
    return TRUE;
}
static __attribute__((noinline, cold)) void trace_rw_nt_ov(bool write, HANDLE h, const OVERLAPPED *ov, HANDLE hEv, uint64_t off, DWORD len, NTSTATUS st)
{
    static __thread uint32_t s_cnt;
    if (st == 0 || st == (NTSTATUS)0x103) {
        if (s_cnt >= 256u) return;
        s_cnt++;
    }
    void *in = nullptr, *hi = nullptr;
    if (ov) { tt_peek_ptr(&ov->Internal, &in); tt_peek_ptr(&ov->InternalHigh, &hi); }
    tt_log("rw_nt_ov: %s h=%p ov=%p hEvent=%p off=0x%llx len=%u -> st=0x%x int=0x%lx high=%lu\n",
           write ? "W" : "R", h, (const void *)ov, hEv, (unsigned long long)off, (unsigned)len,
           (unsigned)st, (unsigned long)(uintptr_t)in, (unsigned long)(uintptr_t)hi);
}
static __attribute__((noinline)) WINAPI BOOL rw_file_via_nt(void *fn, HANDLE h, void *buf, DWORD len, DWORD *got, OVERLAPPED *ov, bool write)
{
    struct sc_t { IO_STATUS_BLOCK_ io; LONGLONG off; };
    tt::GuestScratch<sc_t> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (ov) {
        ov->Internal = 0x103 /* STATUS_PENDING: a plain store, read-only memory raises here (OVR-5: Windows is not asked) */;
        HANDLE hEv = ov->hEvent;
        HANDLE ev = (HANDLE)((uintptr_t)hEv & ~(uintptr_t)1);
        void *apc_ctx = ((uintptr_t)hEv & 1) ? NULL : ov;
        uint64_t off = ((uint64_t)ov->OffsetHigh << 32) | ov->Offset;
        sc->off = (LONGLONG)off;
        NTSTATUS st = tt_hooked_nt(fn, h, ev, NULL, apc_ctx, (IO_STATUS_BLOCK_ *)ov, buf, len, &sc->off, NULL);
        if (__builtin_expect(tt_debug >= 1, 0)) trace_rw_nt_ov(write, h, ov, hEv, off, len, st);
        if (st == (NTSTATUS)0x103) { tt_set_last_error(ERROR_IO_PENDING); return FALSE; }
        if (st < 0) {
            if (got && ((ULONG)st >> 30) == 2 /* warning, e.g. STATUS_BUFFER_OVERFLOW */) *got = (DWORD)ov->InternalHigh;
            tt_set_last_nt_error(st);
            return FALSE;
        }
        if (got) *got = (DWORD)ov->InternalHigh;
        return TRUE;
    }
    NTSTATUS st = tt_hooked_nt(fn, h, NULL, NULL, NULL, &sc->io, buf, len, NULL, NULL);
    if (st == (NTSTATUS)0x103) {
        static void *s_wfso;
        if (void *wfso = tt_ntdll_export_in_image(&s_wfso, "NtWaitForSingleObject")) tt_hooked_nt(wfso, h, FALSE, NULL);
        st = sc->io.Status;
    }
    if (!write && st == (NTSTATUS)0xC0000011 /* STATUS_END_OF_FILE */) {
        if (got) *got = 0;
        return TRUE;
    }
    if (st < 0) {
        if (got && ((ULONG)st >> 30) == 2 /* warning, e.g. STATUS_BUFFER_OVERFLOW */) *got = (DWORD)sc->io.Information;
        tt_set_last_nt_error(st);
        return FALSE;
    }
    if (got) *got = (DWORD)sc->io.Information;
    return TRUE;
}
static BOOL file_read(HANDLE h, void *buf, DWORD n, DWORD *nread, OVERLAPPED *ov, ULONG key, bool host_buf = false)
{
    DWORD ha = 0;
    tt::RetireObjPin hold;
    tt_object *o = nullptr;
    {
        tt::NoStop ns;
        o = tt_handle_get_ms(h, TT_OBJ_FILE, &ha);
        if (__builtin_expect(o != nullptr, 1)) hold.take_locked(o);
    }
    if (!o) {   /* the input buffer of a console without a terminal (console_input.cpp) */
        extern bool tt_console_input_read(HANDLE h, void *buf, DWORD n, DWORD *nread, BOOL *ok);
        BOOL ok; if (tt_console_input_read(h, buf, n, nread, &ok)) return ok;
        tt_ov_submit(ov);
        file_handle(h);   /* the error */
        return FALSE;
    }
    return file_read_obj(h, o, ha, buf, n, nread, ov, key, host_buf);
}
BOOL tt_file_read_host(HANDLE h, void *buf, DWORD n, DWORD *out_n, void *ov)
{
    if (out_n) *out_n = 0;
    return file_read(h, buf, n, out_n, (OVERLAPPED *)ov, 0, true);
}
BOOL tt_file_read_obj(tt_object *raw, DWORD ha, void *buf, DWORD n, DWORD *nread, void *ov)
{
    if (nread) *nread = 0;
    if (!raw || raw->type != TT_OBJ_FILE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::RetireObjPin hold;
    {
        tt::NoStop ns;
        __atomic_add_fetch(&raw->refs, 1, __ATOMIC_RELAXED);
        hold.take_locked(raw);
    }
    return file_read_obj(NULL, raw, ha, buf, n, nread, (OVERLAPPED *)ov, 0);
}
static WINAPI __attribute__((noinline, cold)) void set_file_win_err_ms(DWORD e) { set_file_win_err(e); }
static WINAPI __attribute__((noinline, cold)) BOOL read_file_hooked_ms(HANDLE h, void *buf, DWORD n, DWORD *nread, OVERLAPPED *ov)
{
    static void *s_ntrf;
    if (void *fn = tt_ntdll_hooked(&s_ntrf, "NtReadFile")) {
        if (!is_console_handle_for_nt_fwd(h)) return rw_file_via_nt(fn, h, buf, n, nread, ov, false);
    }
    return file_read(h, buf, n, nread, ov, 0);
}
static WINAPI __attribute__((noinline, cold)) BOOL file_read_reg_err_ms(int err, DWORD *nread)
{
    DWORD e = err == EBADF ? ERROR_ACCESS_DENIED : tt_errno_to_win(err);
    set_file_err(e, win32_to_file_ntstatus(e));
    if (nread) *nread = 0;
    return FALSE;
}
static WINAPI __attribute__((noinline, cold)) BOOL file_read_reg_short_ms(int fd, void *buf, DWORD n, int64_t r, DWORD *nread)
{
    r = read_rest(fd, buf, n, r, -1);
    if (r < 0) return file_read_reg_err_ms(errno, nread);
    if (nread) *nread = (DWORD)r;
    return TRUE;
}
static WINAPI __attribute__((noinline)) TT_NOSP BOOL file_read_reg_ms(tt_object *o, void *buf, DWORD n, DWORD *nread)
{
    int fd = o->u.file.fd;
    DWORD first = (n > 1 && sync_rshort_hook()) ? n / 2 : n;
    long r = file_host_read_ms(fd, buf, first);
    if (__builtin_expect(r < 0, 0)) return file_read_reg_err_ms((int)-r, nread);
    if (__builtin_expect(r > 0 && (DWORD)r < n, 0)) return file_read_reg_short_ms(fd, buf, n, r, nread);
    if (nread) *nread = (DWORD)r;
    return TRUE;
}
static WINAPI __attribute__((noinline)) BOOL file_read_obj_ms(HANDLE h, tt_object *o, DWORD ha, void *buf, DWORD n, DWORD *nread, OVERLAPPED *ov)
{
    return file_read_obj(h, o, ha, buf, n, nread, ov, 0);
}
static WINAPI __attribute__((noinline, cold)) BOOL file_read_miss_ms(HANDLE h, void *buf, DWORD n, DWORD *nread, OVERLAPPED *ov)
{
    extern bool tt_console_input_read(HANDLE h, void *buf, DWORD n, DWORD *nread, BOOL *ok);
    BOOL ok;
    if (tt_console_input_read(h, buf, n, nread, &ok)) return ok;
    tt_ov_submit(ov);
    file_handle(h);
    return FALSE;
}
static WINAPI TT_NOSP BOOL tt_ReadFile(HANDLE h, void *buf, DWORD n, DWORD *nread, OVERLAPPED *ov)
{
    if (nread) *nread = 0;   /* also when it fails, as on Windows */
    if (__builtin_expect(__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE) != 0, 0))
        return read_file_hooked_ms(h, buf, n, nread, ov);
    DWORD ha = 0;
    tt::RetireObjPin hold;
    tt_object *o = nullptr;
    {
        tt::NoStop ns;
        o = tt_handle_get_ms(h, TT_OBJ_FILE, &ha);
        if (__builtin_expect(o != nullptr, 1)) hold.take_locked(o);
    }
    if (__builtin_expect(!o, 0)) return file_read_miss_ms(h, buf, n, nread, ov);
    if (__builtin_expect(!ov && o->u.file.fd > 2 && !o->u.file.pipe && !o->u.file.sock &&
                         !o->u.file.hid && !o->u.file.comm && !o->u.file.disk && !o->u.file.is_dir &&
                         o->u.file.link != TT_FILE_LINK && !o->u.file.overlapped && !o->u.file.unbuffered &&
                         !__atomic_load_n(&flocks_locked_files, __ATOMIC_RELAXED) &&
                         !*__atomic_load_n(&flocks_any, __ATOMIC_ACQUIRE) &&
                         (__atomic_load_n(&o->u.file.waits, __ATOMIC_RELAXED) & 3u) == 2u &&
                         (!ha || (ha & 1u)) && !__atomic_load_n(&time_freeze_count, __ATOMIC_ACQUIRE), 1)) {
        if (__builtin_expect(n == 0, 0)) return TRUE;
        if (__builtin_expect(!buf || !file_buf_writable_fast(buf, n, /*user_only=*/true, nullptr), 0)) {
            set_file_win_err_ms(998 /* ERROR_NOACCESS */);
            return FALSE;
        }
        return file_read_reg_ms(o, buf, n, nread);
    }
    return file_read_obj_ms(h, o, ha, buf, n, nread, ov);
}
/* TITANIA_IO_URING=wfail + TITANIA_TEST_HOOKS=1 (as uring.cpp's): a regular file's write stops halfway, its rest fails
 * with ENOSPC */
static int g_sync_wfail_hook = -1;
static WINAPI __attribute__((noinline, cold)) int sync_wfail_hook_init(void)
{
    const char *e = getenv("TITANIA_IO_URING"), *k = getenv("TITANIA_TEST_HOOKS");
    int v = (e && !strcmp(e, "wfail") && k && !strcmp(k, "1")) ? 1 : 0;
    __atomic_store_n(&g_sync_wfail_hook, v, __ATOMIC_RELEASE);
    return v;
}
[[gnu::always_inline]] static inline bool sync_wfail_hook(void)
{
    int h = __atomic_load_n(&g_sync_wfail_hook, __ATOMIC_ACQUIRE);
    return (__builtin_expect(h >= 0, 1) ? h : sync_wfail_hook_init()) != 0;
}
/* A regular file's write that came back short (a full disk): the rest, or the write fails as the ring path's does
 * (uring.cpp; NTFS reserves the space first, so Windows fails it with ERROR_DISK_FULL; bug: it succeeded with the
 * short count, which a program takes for the whole write). What went in stays. at < 0: at the file pointer. */
static int64_t write_rest(int fd, const void *buf, DWORD n, int64_t r, off_t at)   /* (int64_t: as read_rest) */
{
    if (r <= 0 || (DWORD)r >= n || !regular_fd(fd)) return r;
    while ((DWORD)r < n) {
        ssize_t k;
        if (sync_wfail_hook()) { k = -1; errno = ENOSPC; }
        else do k = at >= 0 ? pwrite(fd, (const char *)buf + r, n - (DWORD)r, at + r) : write(fd, (const char *)buf + r, n - (DWORD)r);
             while (k < 0 && errno == EINTR);
        if (k <= 0) { if (k == 0 || errno == EAGAIN) errno = ENOSPC; return -1; }
        r += k;
    }
    return r;
}
/* FILE_WRITE_TO_END_OF_FILE: the kernel takes the end under the inode lock, so concurrent appenders (threads, handles,
 * processes) never overwrite each other, as Windows writes under the file lock (bug: lseek/fstat + write lost records).
 * move_pos: the fd position ends after the data (a synchronous handle's file pointer); else it is left alone.
 * Kernels before 4.16 (no RWF_APPEND): the end from fstat, not atomic. Loops on short writes / >2 GiB (i386). */
static int64_t write_at_end(int fd, const void *buf, size_t n, bool move_pos)
{
    bool wfail = n > 1 && fd > 2 && sync_wfail_hook() && regular_fd(fd);
    bool use_pwrite = false;
    off_t at = 0;
    int64_t total = 0;
    for (;;) {
        if (total && wfail) { errno = ENOSPC; return -1; }
        size_t left = n - (size_t)total;
        size_t want = (!total && wfail) ? n / 2 : left;
        ssize_t k;
        if (!use_pwrite) {
            struct iovec iov = { (char *)buf + total, want };
            do k = pwritev2(fd, &iov, 1, move_pos ? -1 : 0, RWF_APPEND); while (k < 0 && errno == EINTR);
            if (k < 0 && !total && (errno == EOPNOTSUPP || errno == EINVAL || errno == ENOSYS)) {
                struct stat st;
                if (fstat(fd, &st)) return -1;
                at = st.st_size;
                use_pwrite = true;
                continue;
            }
        } else {
            do k = pwrite(fd, (const char *)buf + total, want, at + total); while (k < 0 && errno == EINTR);
        }
        if (k < 0) { if (total && errno == EAGAIN) errno = ENOSPC; return -1; }
        if (k == 0) {
            if (!left) break;
            errno = ENOSPC;
            return -1;
        }
        total += k;
        if ((uint64_t)total >= n) break;
    }
    if (use_pwrite && move_pos) lseek(fd, at + total, SEEK_SET);
    return total;
}
static WINAPI BOOL file_write_obj(HANDLE h, tt_object *o, DWORD ha, const void *buf, DWORD n, DWORD *written, OVERLAPPED *ov, ULONG key, bool host_buf = false)
{
    int fd = o ? o->u.file.fd : -1;
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (o->u.file.hid) { tt_retire_obj_drain(); return tt_hid_write(o, buf, n, written, ov); }
    /* bad or partially unreadable buffer: ERROR_INVALID_USER_BUFFER at once (as NtWriteFile's STATUS_INVALID_USER_BUFFER); a named
     * pipe ERROR_NOACCESS (sweep411 q1440.sync.WriteFile.output_buffer_unreadable, q1440.over.*) */
    if (__builtin_expect(n && (!buf || (!host_buf && !file_buf_readable_fast(buf, n, /*user_only=*/false, nullptr))), 0)) { file_ov_submit(o, ov); if (written) *written = 0; set_file_win_err(o->u.file.pipe ? 998 /* ERROR_NOACCESS */ : 1784 /* ERROR_INVALID_USER_BUFFER */); return FALSE; }
    if (o->u.file.disk) { tt_ov_submit(ov); if (written) *written = 0; set_file_win_err(ERROR_ACCESS_DENIED); return FALSE; }
    extern BOOL tt_comm_write(tt_object *o, const void *buf, DWORD n, DWORD *done, void *ov,
                              void (WINAPI *apc)(DWORD, DWORD, void *) = nullptr, tt_thread *apc_th = nullptr);
    if (o->u.file.comm) { tt_retire_obj_drain(); return tt_comm_write(o, buf, n, written, ov); }
    extern BOOL tt_pipe_io(HANDLE h, tt_object *o, void *buf, DWORD n, DWORD *done, void *ov, bool write, DWORD hacc);
    if (o->u.file.pipe) {   /* named pipe ends (pipe.cpp) */
        if (o->u.file.overlapped) tt_ov_submit(ov);
        tt_retire_obj_drain();
        return tt_pipe_io(h, o, (void *)buf, n, written, ov, true, ha);
    }
    if (o->u.file.fd < 0) {
        BOOL mres = FALSE;
        if (::tt_mailslot_any()) {
            tt_retire_obj_drain();
            if (::tt_mailslot_write_win32(o, buf, n, written, ov, &mres)) return mres;
        }
    }
    if (o->u.file.overlapped) tt_ov_submit(ov); else file_ov_submit(o, ov);
    if (fd < 0) { if (written) *written = 0; set_file_err(ERROR_INVALID_FUNCTION, (NTSTATUS)0xC0000010); return FALSE; }
    if (o->u.file.sock) { tt_retire_obj_drain(); return tt_sock_file_io(o, (void *)buf, n, written, ov, true) == 1; }
    if (fd > 2 && !o->u.file.pipe) {   /* handle without write rights (metadata-only open or restricted duplicate) */
        if (ha && !(ha & 6 /* FILE_WRITE_DATA | FILE_APPEND_DATA */)) {
            if (__builtin_expect(tt_debug, 0)) {
                static unsigned wf_deny_n;
                extern bool tt_trace_budget(unsigned *n, const char *what);
                if (tt_trace_budget(&wf_deny_n, "WriteFile access denied"))
                    TT_TRACE("WriteFile(%p): handle without write access (%#x)\n", h, ha);
            }
            if (written) *written = 0; set_file_win_err(ERROR_ACCESS_DENIED); return FALSE;
        }
    }
    /* OVA-4 (Win11 26100 sweep379:2): WriteFile on a directory fails ERROR_INVALID_FUNCTION, resets hEvent, and leaves ov->Internal=STATUS_PENDING. */
    if (o->u.file.is_dir) { if (ov) tt_overlapped_start(ov); if (written) *written = 0; set_file_err(ERROR_INVALID_FUNCTION, (NTSTATUS)0xC0000010); return FALSE; }
    if (!o->u.file.is_dir && o->u.file.link == TT_FILE_LINK) {
        if (__builtin_expect(!ov && o->u.file.overlapped, 0)) { set_file_win_err(ERROR_INVALID_PARAMETER); return FALSE; }
        extern bool tt_reparse_link_write(tt_object *o, const void *buf, DWORD n, int64_t off, bool has_off, DWORD *done);
        DWORD got = 0;
        int64_t at = ov ? (int64_t)(((uint64_t)ov->OffsetHigh << 32) | ov->Offset) : 0;
        if (ov) tt_overlapped_start(ov);
        if (!tt_reparse_link_write(o, buf, n, at, ov != nullptr, &got)) return read_refused(o, written, ov, ERROR_ACCESS_DENIED, (NTSTATUS)0xC0000022, false);
        if (written) *written = got;
        if (ov) tt_overlapped_complete(o, ov, 0, got, true);
        return TRUE;
    }
    if (__builtin_expect(!ov && o->u.file.overlapped, 0) && fd > 2 && seekable(o, fd)) { set_file_win_err(ERROR_INVALID_PARAMETER); return FALSE; }   /* (no file pointer) */
    bool seek = ov && fd > 2 && seekable(o, fd);
    bool to_end = seek && (ov->Offset & ov->OffsetHigh) == ~0u;   /* FILE_WRITE_TO_END_OF_FILE (bug: pwrite(-1) EINVAL, or offset 0 via io_uring) */
    if (o->u.file.unbuffered && unbuffered_misaligned(fd, ov, n, true, o->u.file.append)) { if (written) *written = 0; set_file_win_err(ERROR_INVALID_PARAMETER); return FALSE; }
    if (ov) tt_overlapped_start(ov);
    if (io_locked(o, fd, ov, seek, n, true, key)) { if (written) *written = 0; set_file_win_err(ERROR_LOCK_VIOLATION); return FALSE; }
    if (ov && !seek && o->u.file.overlapped) return tt_async_io(h, o, ov, (void *)buf, n, true, written) == 1;
    if (ov && seek && o->u.file.overlapped && !o->u.file.append && !to_end && !file_is_dyn_wt(o) && !file_has_time_freeze(o)) {
        int u = tt_uring_file_io(h, o, ov, (void *)buf, n, true, written, NULL);
        if (u == 0) {
            DWORD e = tt_get_last_error();
            return read_refused(o, written, ov, e, e == ERROR_NOT_ENOUGH_MEMORY ? (NTSTATUS)0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */ : win32_to_file_ntstatus(e), false);
        }
        if (u != -2) return u == 1;
    }
    int64_t r;
    DWORD first = n > 1 && fd > 2 && sync_wfail_hook() && regular_fd(fd) ? n / 2 : n;
    if (seek && !o->u.file.append && !to_end) {
        off_t at = ((off_t)ov->OffsetHigh << 32) | ov->Offset;
        do r = pwrite(fd, buf, first, at); while (r < 0 && errno == EINTR);
        r = write_rest(fd, buf, n, r, at);
        if (r >= 0 && !o->u.file.overlapped) lseek(fd, at + r, SEEK_SET);   /* a synchronous handle: the file pointer follows the transfer */
    }
    else if (!ov && console_conv(fd)) r = console_write(fd, buf, n);
    else if (const uint8_t w = o->u.file.append ? 0 : sync_waits(o, fd); w == 1) {
        tt_retire_obj_drain();
        tt_sio_on on(o); tt::SyncIo sio;
        if (closed_before(o)) { r = -1; errno = ECONNRESET; }
        else if (!n && tt_pipe_anon_mode(o) >= 0) {
            /* 0-byte write on anonymous pipe still detects closed reader via POLLERR -> ERROR_NO_DATA (S123-NFP-36). */
            struct pollfd pf = { fd, POLLOUT, 0 };
            int pr;
            do pr = poll(&pf, 1, 0); while (pr < 0 && errno == EINTR);
            if (pr > 0 && (pf.revents & (POLLERR | POLLHUP))) { r = -1; errno = EPIPE; }
            else r = 0;
        }
        else r = sio.write(fd, buf, n, &o->u.file.waits);
    }   /* (never a regular file: first == n) */
    else if (__builtin_expect(w == 3, 0)) {
        if (!n) {
            struct pollfd pf = { fd, POLLOUT, 0 };
            int pr;
            do pr = poll(&pf, 1, 0); while (pr < 0 && errno == EINTR);
            if (pr > 0 && (pf.revents & (POLLERR | POLLHUP))) { r = -1; errno = EPIPE; }
            else r = 0;
        } else r = tt_pipe_anon_io(o, (void *)buf, n, true);
    }
    else if (to_end) r = write_at_end(fd, buf, n, !o->u.file.overlapped);   /* (FILE_APPEND_DATA-only handles: the fd is O_APPEND) */
    else {
        do r = write(fd, buf, first); while (r < 0 && errno == EINTR);
        r = write_rest(fd, buf, n, r, -1);
    }
    if (r < 0) {
        DWORD e = errno == EPIPE ? 232 /* ERROR_NO_DATA */ : errno == ECONNRESET ? 109 /* ERROR_BROKEN_PIPE: it has gone during the write */ : errno == EBADF ? ERROR_ACCESS_DENIED /* no write access */ : tt_errno_to_win(errno);
        if (__builtin_expect(tt_debug, 0)) {
            static unsigned wf_fail_n[64];
            extern bool tt_trace_budget(unsigned *n, const char *what);
            if (tt_trace_budget(&wf_fail_n[e % 64u], "WriteFile failures"))
                TT_TRACE("WriteFile(%p, %u) failed: %s\n", h, n, strerror(errno));
        }
        return read_refused(o, written, ov, e, win32_to_file_ntstatus(e), false);
    }
    file_restore_frozen_times(o, true);
    if (__builtin_expect(__atomic_load_n(&dyn_wt_count, __ATOMIC_ACQUIRE) != 0, 0) && r > 0) {
        if (int se = file_dyn_wt_sync(o, fd)) {
            DWORD e = tt_errno_to_win(se);
            return read_refused(o, written, ov, e, win32_to_file_ntstatus(e), false);
        }
    }
    if (written) *written = (DWORD)r;
    if (fd >= 1 && fd <= 2) { extern void tt_console_written(int, const void *, size_t); tt_console_written(fd, buf, (size_t)r); }   /* the screen buffer model */
    bool pend = ov && seek && o->u.file.overlapped && o->u.file.unbuffered;   /* as in file_read */
    if (ov) tt_overlapped_complete(o, ov, 0, (DWORD)r, !pend);
    if (pend) { if (written) *written = 0; tt_set_last_error(997 /* ERROR_IO_PENDING */); return FALSE; }
    return TRUE;
}
static BOOL file_write(HANDLE h, const void *buf, DWORD n, DWORD *written, OVERLAPPED *ov, ULONG key, bool host_buf = false)
{
    DWORD ha = 0;
    tt::RetireObjPin hold;
    tt_object *o = nullptr;
    {
        tt::NoStop ns;
        o = tt_handle_get_ms(h, TT_OBJ_FILE, &ha);
        if (__builtin_expect(o != nullptr, 1)) hold.take_locked(o);
    }
    if (!o) {   /* an off-screen console screen buffer (console_output.cpp) */
        extern bool tt_console_buffer_write(HANDLE h, const void *buf, DWORD n, DWORD *written, BOOL *ok);
        BOOL ok; if (tt_console_buffer_write(h, buf, n, written, &ok)) return ok;
        tt_ov_submit(ov);
        file_handle(h);   /* the error */
        return FALSE;
    }
    return file_write_obj(h, o, ha, buf, n, written, ov, key, host_buf);
}
BOOL tt_file_write_host(HANDLE h, const void *buf, DWORD n, DWORD *out_n, void *ov)
{
    if (out_n) *out_n = 0;
    return file_write(h, buf, n, out_n, (OVERLAPPED *)ov, 0, true);
}
BOOL tt_file_write_obj(tt_object *raw, DWORD ha, const void *buf, DWORD n, DWORD *written, void *ov)
{
    if (written) *written = 0;
    if (!raw || raw->type != TT_OBJ_FILE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::RetireObjPin hold;
    {
        tt::NoStop ns;
        __atomic_add_fetch(&raw->refs, 1, __ATOMIC_RELAXED);
        hold.take_locked(raw);
    }
    return file_write_obj(NULL, raw, ha, buf, n, written, (OVERLAPPED *)ov, 0);
}
static WINAPI __attribute__((noinline, cold)) BOOL write_file_hooked_ms(HANDLE h, const void *buf, DWORD n, DWORD *written, OVERLAPPED *ov)
{
    static void *s_ntwf;
    if (void *fn = tt_ntdll_hooked(&s_ntwf, "NtWriteFile")) {
        if (!is_console_handle_for_nt_fwd(h)) return rw_file_via_nt(fn, h, (void *)buf, n, written, ov, true);
    }
    return file_write(h, buf, n, written, ov, 0);
}
static WINAPI __attribute__((noinline, cold)) BOOL file_write_reg_err_ms(int err, DWORD *written)
{
    DWORD e = err == EPIPE ? 232 : err == ECONNRESET ? 109 : err == EBADF ? ERROR_ACCESS_DENIED : tt_errno_to_win(err);
    set_file_win_err(e);
    if (written) *written = 0;
    return FALSE;
}
static WINAPI __attribute__((noinline, cold)) BOOL file_write_reg_short_ms(int fd, const void *buf, DWORD n, int64_t r, DWORD *written)
{
    r = write_rest(fd, buf, n, r, -1);
    if (r < 0) return file_write_reg_err_ms(errno, written);
    if (written) *written = (DWORD)r;
    return TRUE;
}
static WINAPI __attribute__((noinline)) TT_NOSP BOOL file_write_reg_ms(tt_object *o, const void *buf, DWORD n, DWORD *written)
{
    int fd = o->u.file.fd;
    DWORD first = (n > 1 && sync_wfail_hook()) ? n / 2 : n;
    long r = file_host_write_ms(fd, buf, first);
    if (__builtin_expect(r < 0, 0)) return file_write_reg_err_ms((int)-r, written);
    if (__builtin_expect(r > 0 && (DWORD)r < n, 0)) return file_write_reg_short_ms(fd, buf, n, r, written);
    if (written) *written = (DWORD)r;
    return TRUE;
}
static WINAPI __attribute__((noinline)) BOOL file_write_obj_ms(HANDLE h, tt_object *o, DWORD ha, const void *buf, DWORD n, DWORD *written, OVERLAPPED *ov)
{
    return file_write_obj(h, o, ha, buf, n, written, ov, 0);
}
static WINAPI __attribute__((noinline, cold)) BOOL file_write_miss_ms(HANDLE h, const void *buf, DWORD n, DWORD *written, OVERLAPPED *ov)
{
    extern bool tt_console_buffer_write(HANDLE h, const void *buf, DWORD n, DWORD *written, BOOL *ok);
    BOOL ok;
    if (tt_console_buffer_write(h, buf, n, written, &ok)) return ok;
    tt_ov_submit(ov);
    file_handle(h);
    return FALSE;
}
static WINAPI TT_NOSP BOOL tt_WriteFile(HANDLE h, const void *buf, DWORD n, DWORD *written, OVERLAPPED *ov)
{
    if (written) *written = 0;
    if (__builtin_expect(__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE) != 0, 0))
        return write_file_hooked_ms(h, buf, n, written, ov);
    DWORD ha = 0;
    tt::RetireObjPin hold;
    tt_object *o = nullptr;
    {
        tt::NoStop ns;
        o = tt_handle_get_ms(h, TT_OBJ_FILE, &ha);
        if (__builtin_expect(o != nullptr, 1)) hold.take_locked(o);
    }
    if (__builtin_expect(!o, 0)) return file_write_miss_ms(h, buf, n, written, ov);
    if (__builtin_expect(!ov && o->u.file.fd > 2 && !o->u.file.pipe && !o->u.file.sock &&
                         !o->u.file.hid && !o->u.file.comm && !o->u.file.disk && !o->u.file.is_dir &&
                         o->u.file.link != TT_FILE_LINK && !o->u.file.overlapped && !o->u.file.unbuffered &&
                         !o->u.file.append && !__atomic_load_n(&flocks_locked_files, __ATOMIC_RELAXED) && !*__atomic_load_n(&flocks_any, __ATOMIC_ACQUIRE) &&
                         (__atomic_load_n(&o->u.file.waits, __ATOMIC_RELAXED) & 3u) == 2u &&
                         (!ha || (ha & 6u)) && !__atomic_load_n(&time_freeze_count, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&dyn_wt_count, __ATOMIC_ACQUIRE), 1)) {
        if (__builtin_expect(n == 0, 0)) return TRUE;
        if (__builtin_expect(!buf || !file_buf_readable_fast(buf, n, /*user_only=*/true, nullptr), 0)) {
            set_file_win_err_ms(1784 /* ERROR_INVALID_USER_BUFFER */);
            return FALSE;
        }
        return file_write_reg_ms(o, buf, n, written);
    }
    return file_write_obj_ms(h, o, ha, buf, n, written, ov);
}
/* ReadFileEx/WriteFileEx: the completion routine runs as an APC in the calling thread's next
 * alertable wait (it used to be called before ReadFileEx returned); hEvent is the program's.
 * Files: io_uring when available (uring.cpp), else a positioned transfer now and the APC. A
 * failure at once (a bad handle, a bad parameter) returns FALSE and queues nothing; past the end of
 * the file the routine gets ERROR_HANDLE_EOF. */
struct ex_apc { io_completion_t fn; DWORD err, bytes; void *ov; };
static WINAPI void ex_apc_thunk(ULONG_PTR p)
{
    ex_apc *a = (ex_apc *)p;
    ex_apc c = *a;
    free(a);
    if (c.fn && tt_code_callable((const void *)c.fn)) c.fn(c.err, c.bytes, c.ov);
}
/* the transfer of an Ex call has ended: hold the APC before publishing the result */
static BOOL ex_ends(OVERLAPPED *ov, io_completion_t cb, NTSTATUS st, DWORD err, DWORD n)
{
    tt_thread *th = tt_current();
    struct tt_apc *a = cb ? tt_apc_hold(th, ex_apc_thunk, ex_apc{ cb, err, n, ov }) : nullptr;
    if (cb && !a) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    tt_ov_store(ov, (DWORD)st, n);
    tt_ov_wake_if_needed(ov);
    tt_apc_let_go(th, a);
    return TRUE;
}
static WINAPI BOOL file_io_ex(HANDLE h, void *b, DWORD n, OVERLAPPED *ov, io_completion_t cb, bool write)
{
    if (!ov || !cb) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD ha = 0;
    tt::Ref o = file_handle(h, &ha);
    if (!o) return FALSE;
    if (n && (!b || !(write ? file_buf_readable_fast(b, n, /*user_only=*/false, nullptr) : file_buf_writable_fast(b, n, /*user_only=*/false, nullptr)))) { tt_set_last_error(write && !o->u.file.pipe && !o->u.file.hid ? 1784 /* ERROR_INVALID_USER_BUFFER */ : 998 /* ERROR_NOACCESS */); return FALSE; }   /* as ReadFile / WriteFile */
    if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    int fd = o->u.file.fd;
    if (o->u.file.pipe) {
        extern BOOL tt_pipe_io_ex(HANDLE h, tt_object *o, void *buf, DWORD n, void *ov, io_completion_t cb, bool write, DWORD hacc);
        tt_retire_obj_drain();
        tt::ObjRetireGuard og(o.get());
        return tt_pipe_io_ex(h, o.get(), b, n, ov, cb, write, ha);
    }
    if (fd > 2 && !o->u.file.sock && !o->u.file.hid && !o->u.file.comm) {   /* the right, as ReadFile and WriteFile (sweep362 q1440.rights.*) */
        if (ha && !(ha & (write ? 6u /* FILE_WRITE_DATA | FILE_APPEND_DATA */ : 1u /* FILE_READ_DATA */))) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    }
    /* what the file system refuses to read is told to the routine (sweep371 q1440.ovl.folder.ReadFileEx, .locked.ReadFileEx; with a
     * port Windows takes no routine at all: ASY-9) */
    const bool told = !write && o->u.file.overlapped && !o->port;
    if (told && o->u.file.is_dir) return ex_ends(ov, cb, (NTSTATUS)0xC0000010 /* STATUS_INVALID_DEVICE_REQUEST */, ERROR_INVALID_FUNCTION, 0);
    bool file = fd > 2 && !o->u.file.sock && !o->u.file.hid && !o->u.file.comm && seekable(o.get(), fd);
    DWORD last = tt_get_last_error();
    if (!file && !o->u.file.sock && !o->u.file.hid && !o->u.file.comm && fd >= 0) {
        if (o->u.file.overlapped && fd > 2) {   /* pipes, devices: pend without a thread, the routine as an APC */
            int u = tt_async_io(h, o.get(), ov, b, n, write, NULL, cb);
            if (u == 0) return FALSE;
            tt_set_last_error(last);
            return TRUE;
        }
        DWORD r = 0;   /* a synchronous handle: the transfer now, the routine as an APC */
        tt_retire_obj_drain();
        tt::ObjRetireGuard og(o.get());
        BOOL ok = write ? tt_WriteFile(h, b, n, &r, NULL) : tt_ReadFile(h, b, n, &r, NULL);
        if (!ok) return FALSE;
        return ex_ends(ov, cb, 0, 0, r);
    }
    if (o->u.file.sock) {
        tt_retire_obj_drain();
        tt::ObjRetireGuard og(o.get());
        int u = tt_sock_file_io(o.get(), b, n, NULL, ov, write, (void *)cb);
        if (u == 0) return FALSE;
        tt_set_last_error(last);
        return TRUE;
    }
    if (o->u.file.hid) {
        extern BOOL tt_hid_read_ex(tt_object *o, void *buf, DWORD n, DWORD *nread, void *ov, io_completion_t apc, tt_thread *apc_th);
        extern BOOL tt_hid_write_ex(tt_object *o, const void *buf, DWORD n, DWORD *written, void *ov, io_completion_t apc, tt_thread *apc_th);
        tt_retire_obj_drain();
        tt::ObjRetireGuard og(o.get());
        BOOL ok = write ? tt_hid_write_ex(o.get(), b, n, nullptr, ov, cb, tt_current())
                        : tt_hid_read_ex(o.get(), b, n, nullptr, ov, cb, tt_current());
        if (ok) tt_set_last_error(last);
        return ok;
    }
    if (o->u.file.comm) {
        extern BOOL tt_comm_read(tt_object *o, void *buf, DWORD n, DWORD *done, void *ov, io_completion_t apc, tt_thread *apc_th);
        extern BOOL tt_comm_write(tt_object *o, const void *buf, DWORD n, DWORD *done, void *ov, io_completion_t apc, tt_thread *apc_th);
        tt_retire_obj_drain();
        tt::ObjRetireGuard og(o.get());
        BOOL ok = write ? tt_comm_write(o.get(), b, n, nullptr, ov, cb, tt_current())
                        : tt_comm_read(o.get(), b, n, nullptr, ov, cb, tt_current());
        if (ok) tt_set_last_error(last);
        return ok;
    }
    if (fd < 0 && ::tt_mailslot_any()) {
        BOOL mok = FALSE;
        tt_retire_obj_drain();
        tt::ObjRetireGuard og(o.get());
        bool hit = write ? ::tt_mailslot_write_win32(o.get(), b, n, nullptr, ov, &mok, cb, tt_current())
                         : ::tt_mailslot_read_win32(o.get(), b, n, nullptr, ov, &mok, cb, tt_current());
        if (hit) {
            if (mok) tt_set_last_error(last);
            return mok;
        }
    }
    if (!file) {   /* other non-file devices */
        DWORD r = 0;
        tt_retire_obj_drain();
        tt::ObjRetireGuard og(o.get());
        BOOL ok = write ? tt_WriteFile(h, b, n, &r, NULL)
                        : tt_ReadFile(h, b, n, &r, NULL);
        if (ok) {
            ok = ex_ends(ov, cb, 0, 0, r);
            if (ok) tt_set_last_error(last);
        }
        return ok;
    }
    OVERLAPPED ov_snap = {};
    if (!tt_peek_copy(&ov_snap, ov, sizeof ov_snap)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    /* sector-aligned as for ReadFile (bug: unchecked, a misaligned ReadFileEx succeeded) */
    if (o->u.file.unbuffered && unbuffered_misaligned(fd, &ov_snap, n, write, o->u.file.append)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (io_locked(o.get(), fd, &ov_snap, true, n, write, 0)) {
        if (told) return ex_ends(ov, cb, (NTSTATUS)0xC0000054 /* STATUS_FILE_LOCK_CONFLICT */, ERROR_LOCK_VIOLATION, 0);
        tt_set_last_error(ERROR_LOCK_VIOLATION); return FALSE;   /* no routine */
    }
    if (o->u.file.overlapped && !(write && o->u.file.append) && !(write && file_is_dyn_wt(o.get())) && !file_has_time_freeze(o.get())) {
        int u = tt_uring_file_io(h, o.get(), ov, b, n, write, NULL, (io_completion_t)cb);
        if (u == 1 || u == -1) { tt_set_last_error(last); return TRUE; }
        if (u == 0) return FALSE;
    }
    off_t off = (off_t)((uint64_t)ov_snap.OffsetHigh << 32 | ov_snap.Offset);
    int64_t r;
    if (write && (o->u.file.append || off == -1)) r = write_at_end(fd, b, n, false);   /* FILE_WRITE_TO_END_OF_FILE / FILE_APPEND_DATA */
    else {
        do r = write ? pwrite(fd, b, n, off) : pread(fd, b, n, off); while (r < 0 && errno == EINTR);
        r = write ? write_rest(fd, b, n, r, off) : read_rest(fd, b, n, r, off);   /* (as file_read/file_write) */
    }
    if (r < 0) { tt_set_last_error(tt_errno_to_win(errno)); return FALSE; }
    file_restore_frozen_times(o.get(), write);
    if (write && __builtin_expect(__atomic_load_n(&dyn_wt_count, __ATOMIC_ACQUIRE) != 0, 0) && r > 0) {
        if (int se = file_dyn_wt_sync(o.get(), fd)) { tt_set_last_error(tt_errno_to_win(se)); return FALSE; }
    }
    if (!r && n && !write) return ex_ends(ov, cb, (NTSTATUS)0xC0000011 /* STATUS_END_OF_FILE */, 38 /* ERROR_HANDLE_EOF */, 0);   /* past the end: the routine reports it */
    return ex_ends(ov, cb, 0, 0, (DWORD)r);
}
static WINAPI BOOL tt_ReadFileEx(HANDLE h, void *b, DWORD n, OVERLAPPED *ov, void (WINAPI *cb)(DWORD, DWORD, OVERLAPPED *))
{ return file_io_ex(h, b, n, ov, (io_completion_t)cb, false); }
static WINAPI BOOL tt_WriteFileEx(HANDLE h, const void *b, DWORD n, OVERLAPPED *ov, void (WINAPI *cb)(DWORD, DWORD, OVERLAPPED *))
{ return file_io_ex(h, (void *)b, n, ov, (io_completion_t)cb, true); }

/* ReadFileScatter / WriteFileGather: one transfer between a file position and page-sized buffers (FILE_SEGMENT_ELEMENT:
 * a 64-bit pointer each; on i386 its low half). As on Windows the handle must be FILE_FLAG_NO_BUFFERING (the length and
 * offset whole sectors) and FILE_FLAG_OVERLAPPED, the call needs an OVERLAPPED (the offset; lpReserved NULL) and every
 * segment a page-aligned buffer, else ERROR_INVALID_PARAMETER (review 251 L6: a misaligned buffer and a synchronous
 * handle were taken; a synchronous handle's read at the end failed at once and still queued a packet to its port).
 * Only the ceil(length / page) segments the transfer uses are read: the terminating NULL element MS docs ask for is
 * neither read nor required. The transfer is done at once (preadv/pwritev); its completion goes out as file_read's
 * unbuffered path reports it: pending with a packet. A read that starts at or after the end completes with
 * ERROR_HANDLE_EOF; one that reaches it returns the bytes up to it. */
typedef union { uint64_t Buffer; uint64_t Alignment; } FILE_SEGMENT_ELEMENT_;
static WINAPI BOOL scatter_gather(HANDLE h, FILE_SEGMENT_ELEMENT_ *seg, DWORD n, DWORD *reserved, OVERLAPPED *ov, bool write)
{
    DWORD a = 0;
    tt::Ref o = file_handle(h, &a); int fd = o ? o->u.file.fd : -1;
    if (fd < 0) { if (o) tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!seg || !ov || reserved || !o->u.file.unbuffered || !o->u.file.overlapped || o->u.file.pipe || o->u.file.sock || !seekable(o.get(), fd)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(ov, sizeof *ov, &pst)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    OVERLAPPED ov_snap = {};
    if (!tt_peek_copy(&ov_snap, ov, sizeof ov_snap)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (unbuffered_misaligned(fd, &ov_snap, n, false)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* (false: pwritev takes no write-to-end offset, so ~0 stays rejected) */
    if (a && !(a & (write ? 2u /* FILE_WRITE_DATA */ : 1u /* FILE_READ_DATA */))) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (io_locked(o.get(), fd, &ov_snap, true, n, write, 0)) { tt_set_last_error(ERROR_LOCK_VIOLATION); return FALSE; }
    const size_t page = 4096;
    size_t pages = (size_t)(((uint64_t)n + page - 1) / page);
    size_t seg_bytes = 0;
    if (pages && (__builtin_mul_overflow(pages, sizeof *seg, &seg_bytes) || !file_buf_readable_fast(seg, seg_bytes, /*user_only=*/true, &pst))) {
        tt_set_last_error(ERROR_NOACCESS); return FALSE;
    }
    struct iovec sbuf[64];
    tt::Malloc<struct iovec> hbuf(pages > 64 ? (struct iovec *)malloc(pages * sizeof *sbuf) : nullptr);
    struct iovec *iov = sbuf;
    if (pages > 64) {
        if (!hbuf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        iov = hbuf.get();
    }
    for (size_t i = 0; i < pages; i++) {
        uint64_t sb = 0;
        if (!tt_peek_copy(&sb, &seg[i].Buffer, sizeof sb)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        iov[i].iov_base = (void *)(uintptr_t)sb;
        iov[i].iov_len = i + 1 < pages || !(n % page) ? page : n % page;
        if (!iov[i].iov_base || ((uintptr_t)iov[i].iov_base & (page - 1))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        /* Validate/materialize each segment (triggers CoW on untouched .bss/.data pages before preadv/pwritev). */
        if (write ? !file_buf_readable_fast(iov[i].iov_base, iov[i].iov_len, /*user_only=*/true, &pst)
                  : !file_buf_writable_fast(iov[i].iov_base, iov[i].iov_len, /*user_only=*/true, &pst)) {
            tt_set_last_error(ERROR_NOACCESS); return FALSE;
        }
    }
    tt_overlapped_start(ov);
    off_t at = (off_t)((uint64_t)ov_snap.OffsetHigh << 32 | ov_snap.Offset);
    int64_t r = 0; ssize_t k;   /* (r: i386 totals past 2 GiB) */
    /* (whole: a short transfer before the end goes on, as one Windows request would) */
    size_t done_iov = 0, skip = 0;
    while (done_iov < pages) {
        struct iovec part[64]; int c = 0;
        for (size_t i = done_iov; i < pages && c < 64; i++, c++) part[c] = iov[i];
        part[0].iov_base = (char *)part[0].iov_base + skip; part[0].iov_len -= skip;
        if (r && !write && sync_rshort_hook() == 2) { k = -1; errno = EIO; }
        else do k = write ? pwritev(fd, part, c, at + r) : preadv(fd, part, c, at + r); while (k < 0 && errno == EINTR);
        if (k < 0) {
            DWORD e = errno == EBADF ? ERROR_ACCESS_DENIED : tt_errno_to_win(errno);
            return read_refused(o.get(), nullptr, ov, e, win32_to_file_ntstatus(e), false);
        }
        if (!k) break;   /* the end of the file (a write: no space) */
        r += k;
        size_t left = (size_t)k + skip;
        while (done_iov < pages && left >= iov[done_iov].iov_len) { left -= iov[done_iov].iov_len; done_iov++; }
        skip = left;
    }
    if (write && (DWORD)r < n)
        return read_refused(o.get(), nullptr, ov, 112 /* ERROR_DISK_FULL */, (NTSTATUS)0xC000007F /* STATUS_DISK_FULL */, false);
    file_restore_frozen_times(o.get(), write);
    if (write && __builtin_expect(__atomic_load_n(&dyn_wt_count, __ATOMIC_ACQUIRE) != 0, 0) && r > 0) {
        if (int se = file_dyn_wt_sync(o.get(), fd)) {
            DWORD e = tt_errno_to_win(se);
            return read_refused(o.get(), nullptr, ov, e, win32_to_file_ntstatus(e), false);
        }
    }
    bool eof = !write && !r && n;
    tt_overlapped_complete(o.get(), ov, eof ? 0xC0000011 /* STATUS_END_OF_FILE */ : 0, (DWORD)r, false);   /* (an overlapped handle: pending) */
    tt_set_last_error(997 /* ERROR_IO_PENDING */);
    return FALSE;
}
static __attribute__((noinline)) WINAPI TT_NOSP BOOL scatter_gather_via_nt(void *fn, HANDLE h, FILE_SEGMENT_ELEMENT_ *seg, DWORD n, DWORD *reserved, OVERLAPPED *ov)
{
    if (!ov || reserved) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::GuestScratch<long long> off;
    if (!off) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    *off.get() = (LONGLONG)(((uint64_t)ov->OffsetHigh << 32) | ov->Offset);
    ov->Internal = 0x103 /* STATUS_PENDING (plain, as in rw_file_via_nt) */;
    HANDLE ev = (HANDLE)((uintptr_t)ov->hEvent & ~(uintptr_t)1);
    void *apc_ctx = ((uintptr_t)ov->hEvent & 1) ? NULL : ov;
    NTSTATUS st = tt_hooked_nt(fn, h, ev, NULL, apc_ctx, (IO_STATUS_BLOCK_ *)ov, seg, n, off.get(), NULL);
    if (st == (NTSTATUS)0x103) { tt_set_last_error(ERROR_IO_PENDING); return FALSE; }
    if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_ReadFileScatter(HANDLE h, FILE_SEGMENT_ELEMENT_ *seg, DWORD n, DWORD *reserved, OVERLAPPED *ov)
{
    tt_ov_submit(ov);
    static void *s_ntrs;
    if (void *fn = tt_ntdll_hooked(&s_ntrs, "NtReadFileScatter")) return scatter_gather_via_nt(fn, h, seg, n, reserved, ov);
    return scatter_gather(h, seg, n, reserved, ov, false);
}
static WINAPI BOOL tt_WriteFileGather(HANDLE h, FILE_SEGMENT_ELEMENT_ *seg, DWORD n, DWORD *reserved, OVERLAPPED *ov)
{
    tt_ov_submit(ov);
    static void *s_ntwg;
    if (void *fn = tt_ntdll_hooked(&s_ntwg, "NtWriteFileGather")) return scatter_gather_via_nt(fn, h, seg, n, reserved, ov);
    return scatter_gather(h, seg, n, reserved, ov, true);
}
/* the volume the handle's file is on: the values GetVolumeInformationW gives for its drive, the serial the file's
 * GetFileInformationByHandle reports */
static WINAPI BOOL tt_GetVolumeInformationByHandleW(HANDLE h, WCHAR *name, DWORD nl, DWORD *serial, DWORD *maxc, DWORD *flags, WCHAR *fs, DWORD fl)
{
    if (!name && !serial && !maxc && !flags && !fs) return TRUE;   /* Win11 26100 (S132-WO-18): fast-return preserving LastError */
    tt::Ref o = file_handle(h); int fd = o ? o->u.file.fd : -1;
    if (fd < 0) { if (o) tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    struct stat st;
    if (fstat(fd, &st)) { tt_set_last_error(tt_errno_to_win(errno)); return FALSE; }
    tt::Malloc<char> fp(tt_file_path_dup(o.get()));
    std::u16string lbl;
    if (fp) {
        char *wp = tt_unix_to_win(fp);
        if (wp) {
            if (((wp[0] >= 'A' && wp[0] <= 'Z') || (wp[0] >= 'a' && wp[0] <= 'z')) && wp[1] == ':') {
                extern bool tt_lookup_custom_vol_label(const char *root_path, std::u16string &label_out);
                char root_key[4] = { (char)tolower((unsigned char)wp[0]), ':', '\\', 0 };
                tt_lookup_custom_vol_label(root_key, lbl);
            }
            free(wp);
        }
    }
    const char16_t *fat = tt_fat_name(fd), *kind = fat ? fat : u"NTFS";
    const DWORD kl = fat ? 6 : 5;
    if (fs && fl < kl) { tt_set_last_error(fl == 0 ? 234 /* ERROR_MORE_DATA */ : 24 /* ERROR_BAD_LENGTH */); return FALSE; }   /* "NTFS" does not fit: nothing filled (Win11) */
    if (name && (size_t)nl < lbl.size() + 1) { tt_set_last_error(nl == 0 ? 234 /* ERROR_MORE_DATA */ : 24 /* ERROR_BAD_LENGTH */); return FALSE; }
    if (name && !tt_mem_writable(name, (lbl.size() + 1) * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (fs && !tt_mem_writable(fs, kl * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (serial && !tt_mem_writable(serial, sizeof *serial)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (maxc && !tt_mem_writable(maxc, sizeof *maxc)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (flags && !tt_mem_writable(flags, sizeof *flags)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (name) {
        WCHAR nul = 0;
        if ((!lbl.empty() && !tt_poke_copy(name, lbl.c_str(), lbl.size() * sizeof(WCHAR))) ||
            !tt_poke_copy(name + lbl.size(), &nul, sizeof nul)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    if (serial) {
        DWORD sv = tt_fp::volume_serial(st.st_dev, fd, fp);
        if (!tt_poke_copy(serial, &sv, sizeof sv)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    if (maxc) {
        DWORD mc = 255;
        if (!tt_poke_copy(maxc, &mc, sizeof mc)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    if (flags) {
        DWORD fv = fat ? TT_FAT_FLAGS : TT_NTFS_FLAGS;
        if (!tt_poke_copy(flags, &fv, sizeof fv)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    if (fs && !tt_poke_copy(fs, kind, kl * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
/* NtReadFile/NtWriteFile: Rust's std does all handle I/O through them (stdout, stderr, files,
 * pipes). Synchronous, like ReadFile/WriteFile here; a ByteOffset other than "current position"
 * (-2) or "end of file" (-1) is a positioned transfer. */
static NTSTATUS win_error_to_status(DWORD e)
{
    switch (e) {
    case 1: return (NTSTATUS)0xC0000010;      /* ERROR_INVALID_FUNCTION -> STATUS_INVALID_DEVICE_REQUEST */
    case 5: return (NTSTATUS)0xC0000022;      /* ERROR_ACCESS_DENIED -> STATUS_ACCESS_DENIED */
    case 33: return (NTSTATUS)0xC0000054;     /* ERROR_LOCK_VIOLATION -> STATUS_FILE_LOCK_CONFLICT */
    case 6: return (NTSTATUS)0xC0000008;      /* ERROR_INVALID_HANDLE -> STATUS_INVALID_HANDLE */
    case 38: return (NTSTATUS)0xC0000011;     /* ERROR_HANDLE_EOF -> STATUS_END_OF_FILE */
    case 109: return (NTSTATUS)0xC000014B;    /* ERROR_BROKEN_PIPE -> STATUS_PIPE_BROKEN */
    case 112: return (NTSTATUS)0xC000007F;    /* ERROR_DISK_FULL -> STATUS_DISK_FULL */
    case 87: return (NTSTATUS)0xC000000D;     /* ERROR_INVALID_PARAMETER -> STATUS_INVALID_PARAMETER */
    case 231: return (NTSTATUS)0xC00000AE;    /* ERROR_PIPE_BUSY -> STATUS_PIPE_BUSY */
    case 232: return (NTSTATUS)0xC00000B1;    /* ERROR_NO_DATA -> STATUS_PIPE_CLOSING */
    case 233: return (NTSTATUS)0xC00000B0;    /* ERROR_PIPE_NOT_CONNECTED -> STATUS_PIPE_DISCONNECTED */
    case 234: return (NTSTATUS)0x80000005;    /* ERROR_MORE_DATA -> STATUS_BUFFER_OVERFLOW (the data came) */
    case 536: return (NTSTATUS)0xC00000B3;    /* ERROR_PIPE_LISTENING -> STATUS_PIPE_LISTENING */
    case 995: return (NTSTATUS)0xC0000120;    /* ERROR_OPERATION_ABORTED -> STATUS_CANCELLED (CancelSynchronousIo) */
    default: return (NTSTATUS)0xC0000001;     /* STATUS_UNSUCCESSFUL */
    }
}
static inline bool file_pseudo_handle(HANDLE h)
{
    LONG_PTR v = (LONG_PTR)h;
    return v == -1 || v == -2 || v == -4 || v == -5 || v == -6;
}
extern bool tt_process_is_shutting_down(void);
struct file_nt_req_retire { tt_nt_req *q; file_nt_req_retire *next; };
static constexpr unsigned FILE_NT_REQ_POOL_CAP = 64;
static file_nt_req_retire *g_file_nt_req_pool[FILE_NT_REQ_POOL_CAP];
static int32_t g_file_nt_req_pool_n = 0;
static uint32_t g_file_nt_req_pool_hint = 0;
static file_nt_req_retire *file_nt_req_pool_try_pop(void)
{
    if (__atomic_load_n(&g_file_nt_req_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_file_nt_req_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < FILE_NT_REQ_POOL_CAP; i++) {
        unsigned idx = (start + i) & (FILE_NT_REQ_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_file_nt_req_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (file_nt_req_retire *n = __atomic_exchange_n(&g_file_nt_req_pool[idx], (file_nt_req_retire *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_file_nt_req_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_file_nt_req_pool_hint, idx, __ATOMIC_RELAXED);
            return n;
        }
    }
    return nullptr;
}
static bool file_nt_req_pool_try_push(file_nt_req_retire *n)
{
    if (!n || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_file_nt_req_pool_n, __ATOMIC_RELAXED) >= (int32_t)FILE_NT_REQ_POOL_CAP) return false;
    n->q = nullptr;
    n->next = nullptr;
    unsigned start = __atomic_load_n(&g_file_nt_req_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < FILE_NT_REQ_POOL_CAP; i++) {
        unsigned idx = (start + i) & (FILE_NT_REQ_POOL_CAP - 1u);
        if (__atomic_load_n(&g_file_nt_req_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        file_nt_req_retire *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_file_nt_req_pool[idx], &exp, n, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_file_nt_req_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_file_nt_req_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}
static file_nt_req_retire *g_file_nt_req_retired = nullptr;
static void file_nt_req_drain(void);
TT_RETIRE_DRAIN_HOOK(g_file_nt_req_drain_hook, file_nt_req_drain)
static void file_nt_req_repush(void *p)
{
    auto *list = static_cast<file_nt_req_retire *>(p);
    if (!list) return;
    file_nt_req_retire *tail = list;
    while (tail->next) tail = tail->next;
    file_nt_req_retire *h = __atomic_load_n(&g_file_nt_req_retired, __ATOMIC_RELAXED);
    do { tail->next = h; }
    while (!__atomic_compare_exchange_n(&g_file_nt_req_retired, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_file_nt_req_drain_hook);
}
static void file_nt_req_drain(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_file_nt_req_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_file_nt_req_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, file_nt_req_repush, /*at_end=*/true);
    file_nt_req_retire *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_file_nt_req_retired, (file_nt_req_retire *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        file_nt_req_retire *cur = list;
        {
            tt::NoStop ns;
            list = cur->next;
            repush.held(list);
            cur->next = nullptr;
        }
        tt_nt_req_unpin(cur->q);
        if (!file_nt_req_pool_try_push(cur)) delete cur;
    }
    repush.end();
}
static void file_nt_req_at_end(void *p)
{
    auto *n = (file_nt_req_retire *)p;
    if (!n) return;
    file_nt_req_retire *h = __atomic_load_n(&g_file_nt_req_retired, __ATOMIC_RELAXED);
    do { n->next = h; }
    while (!__atomic_compare_exchange_n(&g_file_nt_req_retired, &h, n, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_file_nt_req_drain_hook);
}
static NTSTATUS nt_file_validate_event(HANDLE ev, tt::RetireObjPin &eobj)
{
    if (!ev) return STATUS_SUCCESS;
    if (file_pseudo_handle(ev)) return (NTSTATUS)0xC0000024;
    DWORD ea = 0;
    {
        tt::NoStop ns;
        tt::Ref er = tt_ref_rights(ev, 0, &ea);
        eobj.adopt_under_nostop(er);
    }
    if (!eobj) return (NTSTATUS)0xC0000008;
    if (eobj->type != TT_OBJ_EVENT) return (NTSTATUS)0xC0000024;
    if (ea && !(ea & 0x2 /* EVENT_MODIFY_STATE */)) return (NTSTATUS)0xC0000022;
    return STATUS_SUCCESS;
}
/* the transfer's OVERLAPPED lives in NtReadFile/NtWriteFile's frame: its hEvent's low bit keeps it off the handle's
 * completion port, and a transfer that went pending (an overlapped handle: io_uring, FILE_FLAG_NO_BUFFERING) is
 * waited for before the frame goes (bug: returned STATUS_UNSUCCESSFUL while io_uring still had the stack
 * OVERLAPPED, and wrote its result into a dead frame later: a crash in host code) */
static OVERLAPPED *nt_offset(bool has_off, int64_t off_val, OVERLAPPED *ov)
{
    if (!has_off || off_val == -2 /* FILE_USE_FILE_POINTER_POSITION */ || off_val == -1 /* FILE_WRITE_TO_END_OF_FILE */) return NULL;
    memset(ov, 0, sizeof *ov);
    ov->Offset = (DWORD)off_val; ov->OffsetHigh = (DWORD)((uint64_t)off_val >> 32);
    ov->hEvent = (HANDLE)1;   /* no packet */
    ov->Internal = 0x103;     /* STATUS_PENDING until a completion says otherwise */
    return ov;
}
/* a file_read/file_write that returned FALSE: its status, after waiting for a pending transfer */
static NTSTATUS nt_failed(OVERLAPPED *ov, DWORD *done)
{
    DWORD e = tt_get_last_error();
    if (!ov || e != 997 /* ERROR_IO_PENDING */) return win_error_to_status(e);
    tt_ov_wait_sync(ov);
    *done = (DWORD)ov->InternalHigh;
    return (NTSTATUS)ov->Internal;
}
/* a zero-byte transfer on a serial port: succeeds with a byte offset (>= 0, or -1 FILE_WRITE_TO_END_OF_FILE for a
 * write), else STATUS_INVALID_PARAMETER with the IO_STATUS_BLOCK untouched (serial.sys; Wine's comm.c tests) */
static bool nt_comm_zero(tt_object *o, IO_STATUS_BLOCK_ *io, tt_object *eobj, bool has_off, int64_t off_val, bool write, NTSTATUS *st)
{
    if (!o || o->type != TT_OBJ_FILE || !o->u.file.comm) return false;
    if (!has_off || (off_val < 0 && !(write && off_val == -1))) { *st = (NTSTATUS)0xC000000D /* STATUS_INVALID_PARAMETER */; return true; }
    IO_STATUS_BLOCK_ out = { STATUS_SUCCESS, 0 };
    memcpy(io, &out, sizeof out);
    if (eobj) tt_event_set(eobj);
    *st = STATUS_SUCCESS;
    return true;
}
/* a synchronous transfer that is done, also with a warning or at the end of the file: the event (its APC does not run
 * on Windows, which answers it without an I/O request) */
static void nt_sync_done(NTSTATUS st, tt_object *ev)
{
    if (ev && (((ULONG)st >> 30) != 3 || st == (NTSTATUS)0xC0000011 /* STATUS_END_OF_FILE */)) tt_event_set(ev);
}
extern bool tt_sock_synchronous(tt_object *o);   /* ws2_32.cpp */
static bool nt_asynchronous(tt_object *f)
{ return f->type == TT_OBJ_FILE && f->u.file.overlapped && !(f->u.file.sock && tt_sock_synchronous(f)); }
/* NtReadFile/NtWriteFile on a handle opened for asynchronous I/O */
static NTSTATUS nt_file_async(HANDLE h, tt_object *o, tt_object *ev, void *apc, void *ctx, void *io, void *buf, ULONG len,
                              bool has_off, int64_t off, ULONG key, bool write)
{
    if (apc && o->port) return (NTSTATUS)0xC000000D;   /* STATUS_INVALID_PARAMETER: a completion port's handle takes no APC */
    int fd = o->u.file.fd;
    bool reg = !o->u.file.pipe && !o->u.file.sock && !o->u.file.comm && fd > 2 && seekable(o, fd);
    if (reg || o->u.file.sock || o->u.file.comm) {   /* overlapped files, sockets, and serial ports have no file pointer: require valid ByteOffset (Win11) */
        /* FILE_WRITE_TO_END_OF_FILE stays -1: file_write appends atomically (bug: lseek(SEEK_END) raced other appenders) */
        if (!has_off || (off < 0 && !(write && off == -1))) return (NTSTATUS)0xC000000D;
        if (o->u.file.sock || o->u.file.comm) off = 0;
    } else off = 0;
    file_nt_req_drain();
    tt_nt_req *q = tt_nt_req_begin(o, io, ev, apc, ctx, off);
    if (!q) return (NTSTATUS)0xC000009A;   /* STATUS_INSUFFICIENT_RESOURCES */
    DWORD saved = tt_get_last_error(), done = 0;
    BOOL ok = write ? file_write(h, buf, len, &done, (OVERLAPPED *)&q->ov, key) : file_read(h, buf, len, &done, (OVERLAPPED *)&q->ov, key);
    DWORD e = ok ? 0 : tt_get_last_error();
    NTSTATUS st = ok ? 0 : win_error_to_status(e);
    /* Win11 (ARC Raiders): buffered regular-file NtReadFile/NtWriteFile with no Event, no APC, and no
     * IOCP completion key (port && ctx) completes synchronously for full-length success, while zero-length
     * reads, short EOF reads, and error completions (STATUS_END_OF_FILE) report STATUS_PENDING (ntdll:file). */
    tt::UnwindUndo q_undo((void *)nullptr, file_nt_req_at_end, /*at_end=*/true);
    file_nt_req_retire *qn = nullptr;
    if (!ok && e == 997 && reg && !o->u.file.unbuffered && !ev && !apc && !(o->port && ctx)) {
        {
            tt::NoStop ns;
            qn = file_nt_req_pool_try_pop();
            if (!qn) qn = new (std::nothrow) file_nt_req_retire{ q, nullptr };
            if (qn) {
                qn->q = q;
                qn->next = nullptr;
                q_undo.held(qn);
            }
        }
        tt_ov_wait_sync(&q->ov);
        NTSTATUS cst = (NTSTATUS)__atomic_load_n(&q->ov.Internal, __ATOMIC_ACQUIRE);
        if (cst == 0 && (write || (len > 0 && (ULONG)q->ov.InternalHigh == len))) { st = 0; ok = TRUE; e = 0; }
    }
    if (!ok && o->u.file.sock) {
        NTSTATUS os = (NTSTATUS)__atomic_load_n(&q->ov.Internal, __ATOMIC_ACQUIRE);
        if (os && os != (NTSTATUS)0x103) st = os;
    }
    /* the few devices that do not know OVERLAPPED (/dev/null): done */
    if (ok && !__atomic_load_n(&q->completed, __ATOMIC_ACQUIRE)) tt_nt_req_complete(o, q, 0, done, true);
    bool free_qn = false;
    {
        tt::NoStop ns;
        q_undo.end();
        st = tt_nt_req_end(q, ok, e, st);
        if (qn) free_qn = !file_nt_req_pool_try_push(qn);
    }
    if (free_qn) delete qn;
    tt_set_last_error(saved);
    return st;
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS nt_write_reg_err_ms(int err, IO_STATUS_BLOCK_ *io)
{
    DWORD e = err == EPIPE ? 232 : err == ECONNRESET ? 109 : err == EBADF ? ERROR_ACCESS_DENIED : tt_errno_to_win(err);
    NTSTATUS st = win_error_to_status(e);
    if (st != (NTSTATUS)0xC000007F /* STATUS_DISK_FULL */) {
        ULONG_PTR info = 0;
        if (!tt_poke(&io->Status, st) || !tt_poke(&io->Information, info))
            st = (NTSTATUS)0xC0000005;
    }
    return st;
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS nt_write_reg_short_ms(int fd, IO_STATUS_BLOCK_ *io, const void *buf, ULONG len, int64_t r)
{
    r = write_rest(fd, buf, len, r, -1);
    if (r < 0) return nt_write_reg_err_ms(errno, io);
    NTSTATUS st = STATUS_SUCCESS;
    ULONG_PTR info = (ULONG_PTR)r;
    if (!tt_poke(&io->Status, st) || !tt_poke(&io->Information, info))
        st = (NTSTATUS)0xC0000005;
    return st;
}
static WINAPI __attribute__((noinline)) TT_NOSP NTSTATUS nt_write_reg(tt_object *o, IO_STATUS_BLOCK_ *io, const void *buf, ULONG len)
{
    int fd = o->u.file.fd;
    DWORD first = (len > 1 && sync_wfail_hook()) ? len / 2 : len;
    long r = file_host_write_ms(fd, buf, first);
    if (__builtin_expect(r < 0, 0)) return nt_write_reg_err_ms((int)-r, io);
    if (__builtin_expect(r > 0 && (DWORD)r < len, 0)) return nt_write_reg_short_ms(fd, io, buf, len, r);
    NTSTATUS st = STATUS_SUCCESS;
    ULONG_PTR info = (ULONG_PTR)r;
    if (__builtin_expect(!tt_poke(&io->Status, st) || !tt_poke(&io->Information, info), 0))
        return (NTSTATUS)0xC0000005;
    return STATUS_SUCCESS;
}
static WINAPI __attribute__((noinline)) NTSTATUS nt_write_slow(tt_object *fobj, HANDLE h, HANDLE ev, void *apc, void *apc_ctx,
                                                                  IO_STATUS_BLOCK_ *io, const void *buf, ULONG len, LONGLONG *off, ULONG *key)
{
    tt::RetireObjPin eobj;
    bool ok_type = fobj->type == TT_OBJ_FILE || fobj->type == TT_OBJ_SOCKET ||
                   (fobj->type == TT_OBJ_CUSTOM && fobj->u.custom.kind == 0x43534231 /* CSB_KIND */);
    if (!ok_type) return (NTSTATUS)0xC0000024;
    NTSTATUS pst = 0;
    if (!tt_probe_write_iosb(io, &pst)) return pst;
    int64_t off_val = 0;
    bool has_off = off != nullptr;
    if (has_off && !tt_probe_read_i64(off, &off_val, &pst)) return pst;
    ULONG key_val = 0;
    if (key) {
        if (!tt_probe_read_range(key, sizeof *key, &pst)) return pst;
        if (!tt_peek_copy(&key_val, key, sizeof key_val)) return (NTSTATUS)0xC0000005;
    }
    if (NTSTATUS est = nt_file_validate_event(ev, eobj)) return est;
    if (eobj) tt_event_reset(eobj.get());
    if (len && !file_buf_readable_fast(buf, len, /*user_only=*/true, &pst)) {   /* (a file's driver finds user-range faults out; ProbeForRead rejects above user range) */
        uintptr_t a = (uintptr_t)buf, end;
        bool bad_range = __builtin_add_overflow(a, (uintptr_t)(len - 1), &end) || end > tt_probe_user_max();
        return !bad_range && fobj->type == TT_OBJ_FILE && !fobj->u.file.pipe && !fobj->u.file.sock
            ? (NTSTATUS)0xC00000E8 /* STATUS_INVALID_USER_BUFFER */ : pst;
    }
    if (fobj->type == TT_OBJ_FILE && fobj->u.file.fd < 0) {
        NTSTATUS mst = 0;
        if (::tt_mailslot_any() && ::tt_mailslot_write_nt(fobj, eobj.get(), apc, apc_ctx, io, buf, len, &mst)) {
            if (apc && !fobj->port && ((ULONG)mst >> 30) != 3) {
                extern void tt_nt_queue_apc(tt_thread *t, void *fn, void *ctx, void *iosb);
                tt_nt_queue_apc(tt_current(), apc, apc_ctx, io);
            }
            return mst;
        }
    }
    if (has_off && off_val < -2 && fobj->type == TT_OBJ_FILE && !fobj->u.file.comm && !fobj->u.file.pipe && !fobj->u.file.sock) return (NTSTATUS)0xC000000D;
    OVERLAPPED ov; DWORD done = 0;
    NTSTATUS zs;
    if (!len && nt_comm_zero(fobj, io, eobj.get(), has_off, off_val, true, &zs)) return zs;
    if (nt_asynchronous(fobj)) return nt_file_async(h, fobj, eobj.get(), apc, apc_ctx, io, (void *)buf, len, has_off, off_val, key_val, true);
    /* FILE_WRITE_TO_END_OF_FILE: file_write's atomic append (bug: lseek(SEEK_END) + write raced other appenders) */
    bool to_end = has_off && off_val == -1 && fobj->type == TT_OBJ_FILE && fobj->u.file.fd > 2;
    OVERLAPPED *pov = nt_offset(has_off, to_end ? 0 : off_val, &ov);
    if (to_end) ov.Offset = ov.OffsetHigh = ~0u;
    tt::SyncIoBlock sb(io);
    DWORD saved_err = tt_get_last_error();
    NTSTATUS st = file_write(h, buf, len, &done, pov, key_val) ? STATUS_SUCCESS : nt_failed(pov, &done);
    tt_set_last_error(saved_err);
    ULONG_PTR info = done;
    if (st != (NTSTATUS)0xC000007F /* STATUS_DISK_FULL */) {   /* (untouched: RUN2-ANSWERS.md, a full disk; for the other errors OVL-6) */
        if (!tt_poke(&io->Status, st) || !tt_poke(&io->Information, info))
            st = (NTSTATUS)0xC0000005; /* STATUS_ACCESS_VIOLATION */
    }
    nt_sync_done(st, eobj.get());
    if (apc && !fobj->port && ((ULONG)st >> 30) != 3) {
        extern void tt_nt_queue_apc(tt_thread *t, void *fn, void *ctx, void *iosb);
        tt_nt_queue_apc(tt_current(), apc, apc_ctx, io);
    }
    return st;
}
static WINAPI __attribute__((noinline)) TT_NOSP NTSTATUS nt_write_file_ms(HANDLE h, HANDLE ev, void *apc, void *apc_ctx, IO_STATUS_BLOCK_ *io, const void *buf,
                                                                  ULONG len, LONGLONG *off, ULONG *key)
{
    DWORD ha = 0;
    tt::RetireObjPin hold;
    tt_object *o = nullptr;
    {
        tt::NoStop ns;
        o = tt_handle_get_ms(h, 0, &ha);
        if (__builtin_expect(o != nullptr, 1)) hold.take_locked(o);
    }
    if (__builtin_expect(!o, 0)) return (NTSTATUS)0xC0000008;
    if (__builtin_expect(!ev && !apc && !off && !key && o->type == TT_OBJ_FILE &&
                         o->u.file.fd > 2 && !o->u.file.pipe && !o->u.file.sock &&
                         !o->u.file.hid && !o->u.file.comm && !o->u.file.disk && !o->u.file.is_dir &&
                         o->u.file.link != TT_FILE_LINK && !o->u.file.overlapped && !o->u.file.unbuffered &&
                         !o->u.file.append && !__atomic_load_n(&flocks_locked_files, __ATOMIC_RELAXED) && !*__atomic_load_n(&flocks_any, __ATOMIC_ACQUIRE) &&
                         (__atomic_load_n(&o->u.file.waits, __ATOMIC_RELAXED) & 3u) == 2u &&
                         (!ha || (ha & 6u)) && !__atomic_load_n(&time_freeze_count, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&dyn_wt_count, __ATOMIC_ACQUIRE), 1)) {
        NTSTATUS pst = 0;
        if (__builtin_expect(!tt_probe_write_iosb(io, &pst), 0)) return pst;
        if (__builtin_expect(len && !file_buf_readable_fast(buf, len, /*user_only=*/true, &pst), 0)) {
            uintptr_t a = (uintptr_t)buf, end;
            bool bad_range = __builtin_add_overflow(a, (uintptr_t)(len - 1), &end) || end > tt_probe_user_max();
            return !bad_range ? (NTSTATUS)0xC00000E8 /* STATUS_INVALID_USER_BUFFER */ : pst;
        }
        if (__builtin_expect(len == 0, 0)) {
            hold.reset();
            NTSTATUS z = 0;
            ULONG_PTR zi = 0;
            return (tt_poke(&io->Status, z) && tt_poke(&io->Information, zi)) ? STATUS_SUCCESS : (NTSTATUS)0xC0000005;
        }
        return nt_write_reg(o, io, buf, len);
    }
    return nt_write_slow(o, h, ev, apc, apc_ctx, io, buf, len, off, key);
}
static WINAPI TT_NOSP NTSTATUS tt_NtWriteFile(HANDLE h, HANDLE ev, void *apc, void *apc_ctx, IO_STATUS_BLOCK_ *io, const void *buf,
                                              ULONG len, LONGLONG *off, ULONG *key)
{
    if (__builtin_expect(file_pseudo_handle(h), 0)) return (NTSTATUS)0xC0000024;
    return nt_write_file_ms(h, ev, apc, apc_ctx, io, buf, len, off, key);
}
static WINAPI __attribute__((noinline, cold)) void trace_large_nt_read(const tt_object *o, ULONG len, const IO_STATUS_BLOCK_ *io, ULONG_PTR info, NTSTATUS st, const void *ra)
{
    extern bool tt_trace_budget(unsigned *n, const char *what);
    static unsigned cnt[64];
    if (!tt_trace_budget(&cnt[(unsigned)st % 64], "NtReadFile")) return;
    if (io && st != (NTSTATUS)0x103) (void)tt_peek_copy(&info, &io->Information, sizeof info);
    int fd = o->type == TT_OBJ_FILE ? o->u.file.fd : -1;
    extern void tt_code_name(const void *pc, char *out, size_t n);
    char c[96], fallback[32];
    std::string fname;
    tt_code_name(tt_sud_unwrap_caller(ra), c, sizeof c);
    const char *fstr = "(no-fd)";
    if (fd >= 0) {
        char linkp[64];
        snprintf(linkp, sizeof linkp, "/proc/self/fd/%d", fd);
        if (tt_readlink_str(linkp, fname)) {
            fstr = fname.c_str();
        } else {
            snprintf(fallback, sizeof fallback, "(fd=%d)", fd);
            fstr = fallback;
        }
    }
    tt_log("NtReadFile(len=%#lx, info=%#zx, st=0x%08x, file=%s) from %s\n",
           (unsigned long)len, (size_t)info, (unsigned)st, fstr, c);
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS nt_read_reg_err_ms(int err, IO_STATUS_BLOCK_ *io)
{
    DWORD e = err == EBADF ? ERROR_ACCESS_DENIED : tt_errno_to_win(err);
    NTSTATUS st = win_error_to_status(e);
    ULONG_PTR info = 0;
    if (!tt_poke(&io->Status, st) || !tt_poke(&io->Information, info))
        st = (NTSTATUS)0xC0000005;
    return st;
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS nt_read_reg_short_ms(int fd, IO_STATUS_BLOCK_ *io, void *buf, ULONG len, int64_t r)
{
    r = read_rest(fd, buf, len, r, -1);
    if (r < 0) return nt_read_reg_err_ms(errno, io);
    NTSTATUS st = STATUS_SUCCESS;
    ULONG_PTR info = (ULONG_PTR)r;
    if (!tt_poke(&io->Status, st) || !tt_poke(&io->Information, info))
        st = (NTSTATUS)0xC0000005;
    return st;
}
static WINAPI __attribute__((noinline)) TT_NOSP NTSTATUS nt_read_reg(tt_object *o, IO_STATUS_BLOCK_ *io, void *buf, ULONG len)
{
    int fd = o->u.file.fd;
    DWORD first = (len > 1 && sync_rshort_hook()) ? len / 2 : len;
    long r = file_host_read_ms(fd, buf, first);
    if (__builtin_expect(r < 0, 0)) return nt_read_reg_err_ms((int)-r, io);
    if (__builtin_expect(r > 0 && (DWORD)r < len, 0)) return nt_read_reg_short_ms(fd, io, buf, len, r);
    NTSTATUS st = __builtin_expect(r == 0, 0) ? (NTSTATUS)0xC0000011 /* STATUS_END_OF_FILE */ : STATUS_SUCCESS;
    ULONG_PTR info = (ULONG_PTR)r;
    if (__builtin_expect(!tt_poke(&io->Status, st) || !tt_poke(&io->Information, info), 0))
        return (NTSTATUS)0xC0000005;
    return st;
}
static WINAPI __attribute__((noinline)) NTSTATUS nt_read_slow(tt_object *fobj, HANDLE h, HANDLE ev, void *apc, void *apc_ctx,
                                                                 IO_STATUS_BLOCK_ *io, void *buf, ULONG len, LONGLONG *off, ULONG *key, const void *ra)
{
    tt::RetireObjPin eobj;
    bool ok_type = fobj->type == TT_OBJ_FILE || fobj->type == TT_OBJ_SOCKET;
    if (!ok_type) return (NTSTATUS)0xC0000024;
    NTSTATUS pst = 0;
    if (!tt_probe_write_iosb(io, &pst)) return pst;
    int64_t off_val = 0;
    bool has_off = off != nullptr;
    if (has_off && !tt_probe_read_i64(off, &off_val, &pst)) return pst;
    ULONG key_val = 0;
    if (key) {
        if (!tt_probe_read_range(key, sizeof *key, &pst)) return pst;
        if (!tt_peek_copy(&key_val, key, sizeof key_val)) return (NTSTATUS)0xC0000005;
    }
    if (len && !file_buf_writable_fast(buf, len, /*user_only=*/true, &pst)) return pst;
    if (NTSTATUS est = nt_file_validate_event(ev, eobj)) return est;
    if (fobj->type == TT_OBJ_FILE && fobj->u.file.fd < 0) {
        NTSTATUS mst = 0;
        if (::tt_mailslot_any()) {
            if (::tt_mailslot_read_nt(fobj, eobj.get(), apc, apc_ctx, io, buf, len, &mst)) {
                if (apc && !fobj->port && mst != (NTSTATUS)0x103 && ((ULONG)mst >> 30) != 3) {
                    extern void tt_nt_queue_apc(tt_thread *t, void *fn, void *ctx, void *iosb);
                    tt_nt_queue_apc(tt_current(), apc, apc_ctx, io);
                }
                return mst;
            }
        }
    }
    if (has_off && off_val < 0 && off_val != -2 && fobj->type == TT_OBJ_FILE && !fobj->u.file.comm && !fobj->u.file.pipe && !fobj->u.file.sock) return (NTSTATUS)0xC000000D;
    OVERLAPPED ov; DWORD done = 0;
    NTSTATUS zs;
    if (!len && nt_comm_zero(fobj, io, eobj.get(), has_off, off_val, false, &zs)) return zs;
    if (nt_asynchronous(fobj)) {
        NTSTATUS ast = nt_file_async(h, fobj, eobj.get(), apc, apc_ctx, io, buf, len, has_off, off_val, key_val, false);
        if (__builtin_expect(tt_debug >= 2 && (len >= 0x10000u || (ast != 0 && ast != (NTSTATUS)0x103)), 0))
            trace_large_nt_read(fobj, len, io, 0, ast, ra);
        return ast;
    }
    if (eobj) tt_event_reset(eobj.get());
    OVERLAPPED *pov = nt_offset(has_off, off_val, &ov);
    tt::SyncIoBlock sb(io);
    DWORD saved_err = tt_get_last_error();
    NTSTATUS st = file_read(h, buf, len, &done, pov, key_val) ? STATUS_SUCCESS : nt_failed(pov, &done);
    tt_set_last_error(saved_err);
    if (st == STATUS_SUCCESS && !done && len && !fobj->u.file.sock) st = (NTSTATUS)0xC0000011;   /* STATUS_END_OF_FILE */
    if (st == (NTSTATUS)0xC00000B1 && !fobj->u.file.pipe) st = (NTSTATUS)0xC00000D9;   /* 232 of a read: STATUS_PIPE_EMPTY (PIPE_NOWAIT) */
    ULONG_PTR info = done;
    if (!tt_poke(&io->Status, st) || !tt_poke(&io->Information, info))
        st = (NTSTATUS)0xC0000005; /* STATUS_ACCESS_VIOLATION */
    nt_sync_done(st, eobj.get());
    if (apc && !fobj->port && ((ULONG)st >> 30) != 3 &&
        (fobj->u.file.pipe || fobj->u.file.sock || fobj->u.file.comm)) {
        extern void tt_nt_queue_apc(tt_thread *t, void *fn, void *ctx, void *iosb);
        tt_nt_queue_apc(tt_current(), apc, apc_ctx, io);
    }
    if (__builtin_expect(tt_debug >= 2 && (len >= 0x10000u || st != 0), 0))
        trace_large_nt_read(fobj, len, nullptr, (ULONG_PTR)done, st, ra);
    return st;
}
static WINAPI __attribute__((noinline)) TT_NOSP NTSTATUS nt_read_file_ms(HANDLE h, HANDLE ev, void *apc, void *apc_ctx, IO_STATUS_BLOCK_ *io, void *buf,
                                                                 ULONG len, LONGLONG *off, ULONG *key, const void *ra)
{
    DWORD ha = 0;
    tt::RetireObjPin hold;
    tt_object *o = nullptr;
    {
        tt::NoStop ns;
        o = tt_handle_get_ms(h, 0, &ha);
        if (__builtin_expect(o != nullptr, 1)) hold.take_locked(o);
    }
    if (__builtin_expect(!o, 0)) return (NTSTATUS)0xC0000008;
    if (__builtin_expect(!ev && !apc && !off && !key && o->type == TT_OBJ_FILE &&
                         o->u.file.fd > 2 && !o->u.file.pipe && !o->u.file.sock &&
                         !o->u.file.hid && !o->u.file.comm && !o->u.file.disk && !o->u.file.is_dir &&
                         o->u.file.link != TT_FILE_LINK && !o->u.file.overlapped && !o->u.file.unbuffered &&
                         !__atomic_load_n(&flocks_locked_files, __ATOMIC_RELAXED) &&
                         !*__atomic_load_n(&flocks_any, __ATOMIC_ACQUIRE) &&
                         (__atomic_load_n(&o->u.file.waits, __ATOMIC_RELAXED) & 3u) == 2u &&
                         (!ha || (ha & 1u)) && !__atomic_load_n(&time_freeze_count, __ATOMIC_ACQUIRE) &&
                         tt_debug < 2, 1)) {
        NTSTATUS pst = 0;
        if (__builtin_expect(!tt_probe_write_iosb(io, &pst), 0)) return pst;
        if (__builtin_expect(len && !file_buf_writable_fast(buf, len, /*user_only=*/true, &pst), 0)) return pst;
        if (__builtin_expect(len == 0, 0)) {
            hold.reset();
            NTSTATUS z = 0;
            ULONG_PTR zi = 0;
            return (tt_poke(&io->Status, z) && tt_poke(&io->Information, zi)) ? STATUS_SUCCESS : (NTSTATUS)0xC0000005;
        }
        return nt_read_reg(o, io, buf, len);
    }
    return nt_read_slow(o, h, ev, apc, apc_ctx, io, buf, len, off, key, ra);
}
static WINAPI TT_NOSP NTSTATUS tt_NtReadFile(HANDLE h, HANDLE ev, void *apc, void *apc_ctx, IO_STATUS_BLOCK_ *io, void *buf,
                                             ULONG len, LONGLONG *off, ULONG *key)
{
    if (__builtin_expect(file_pseudo_handle(h), 0)) return (NTSTATUS)0xC0000024;
    return nt_read_file_ms(h, ev, apc, apc_ctx, io, buf, len, off, key, __builtin_return_address(0));
}
TT_EXPORTS("ntdll", file_nt, TT_X(NtWriteFile), TT_X(NtReadFile))


static __attribute__((noinline)) WINAPI BOOL set_fp_via_nt(HANDLE h, LONGLONG dist, LONGLONG *newpos, DWORD method, bool limit32 = false)
{
    if (method > 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (newpos && !tt_mem_writable(newpos, sizeof *newpos)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    static void *s_qif, *s_sif;
    void *qif = tt_ntdll_export_in_image(&s_qif, "NtQueryInformationFile");
    void *sif = tt_ntdll_export_in_image(&s_sif, "NtSetInformationFile");
    if (!qif || !sif) { tt_set_last_error(ERROR_INVALID_FUNCTION); return FALSE; }
    struct stdi_t { LONGLONG Alloc, EndOfFile; ULONG Links; BYTE DelPend, IsDir, Pad[2]; };
    struct sc_t { IO_STATUS_BLOCK_ io; LONGLONG pos; stdi_t stdi; };
    tt::GuestScratch<sc_t> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    LONGLONG target = dist;
    if (method == 1 /* FILE_CURRENT */) {
        NTSTATUS st = tt_hooked_nt(qif, h, &sc->io, &sc->pos, sizeof(LONGLONG), 14 /* FilePositionInformation */);
        if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
        target = sc->pos + dist;
    } else if (method == 2 /* FILE_END */) {
        NTSTATUS st = tt_hooked_nt(qif, h, &sc->io, &sc->stdi, sizeof(stdi_t), 5 /* FileStandardInformation */);
        if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
        target = sc->stdi.EndOfFile + dist;
    }
    if (target < 0) { tt_set_last_error(131 /* ERROR_NEGATIVE_SEEK */); return FALSE; }
    if (limit32 && (ULONGLONG)target > 0xFFFFFFFFULL) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!(method == 1 && dist == 0)) {
        sc->pos = target;
        NTSTATUS st = tt_hooked_nt(sif, h, &sc->io, &sc->pos, sizeof(LONGLONG), 14 /* FilePositionInformation */);
        if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
    }
    if (newpos && !file_poke_i64(newpos, target)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static BOOL file_set_pointer_ex(HANDLE h, LONGLONG dist, LONGLONG *newpos, DWORD method, bool limit32 = false)
{
    static void *s_qif, *s_sif;
    if (tt_ntdll_hooked(&s_sif, "NtSetInformationFile") || tt_ntdll_hooked(&s_qif, "NtQueryInformationFile"))
        return set_fp_via_nt(h, dist, newpos, method, limit32);
    tt::Ref o = file_handle(h); int fd = o ? o->u.file.fd : -1;
    if (!o || (fd < 0 && !o->u.file.pipe)) { if (o) tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (method > 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (newpos && !tt_mem_writable(newpos, sizeof *newpos)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    auto put_pos = [&](LONGLONG v) -> BOOL {
        if (newpos && !file_poke_i64(newpos, v)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    };
    if (o->u.file.pipe) {
        if (method == 1 && dist == 0) return put_pos(0);
        tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE;
    }
    if (o->u.file.link == TT_FILE_LINK && !o->u.file.is_dir) {
        extern bool tt_reparse_link_seek(tt_object *o, LONGLONG dist, DWORD method, LONGLONG *newpos);
        LONGLONG old_p = 0, np = 0;
        if (limit32) tt_reparse_link_seek(o.get(), 0, 1, &old_p);
        if (!tt_reparse_link_seek(o.get(), dist, method, &np)) { tt_set_last_error(131 /* ERROR_NEGATIVE_SEEK */); return FALSE; }
        if (limit32 && (ULONGLONG)np > 0xFFFFFFFFULL) {
            tt_reparse_link_seek(o.get(), old_p, 0, nullptr);
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        return put_pos(np);
    }
    /* W19-187 (RUN25 HQ.1): SetFilePointer without high-part refuses resulting positions >= 4 GB with 87, leaving pos unchanged. */
    if (limit32 && method != 0) {
        if (method == 1) {
            off_t cur = lseek(fd, 0, SEEK_CUR);
            if (cur < 0) {
                if (dist == 0 && errno == ESPIPE) {
                    struct stat pst;
                    if (!fstat(fd, &pst) && S_ISFIFO(pst.st_mode)) return put_pos(0);
                }
                tt_set_last_error(tt_errno_to_win(errno)); return FALSE;
            }
            int64_t tgt;
            if (__builtin_add_overflow((int64_t)cur, (int64_t)dist, &tgt) || tgt < 0) { tt_set_last_error(131 /* ERROR_NEGATIVE_SEEK */); return FALSE; }
            if ((uint64_t)tgt > 0xFFFFFFFFULL) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            if (dist == 0) return put_pos((LONGLONG)cur);
            off_t r = lseek(fd, (off_t)tgt, SEEK_SET);
            if (r < 0) { tt_set_last_error(errno == EINVAL ? 131 /* ERROR_NEGATIVE_SEEK */ : tt_errno_to_win(errno)); return FALSE; }
            return put_pos((LONGLONG)r);
        }
        struct stat st;
        if (!fstat(fd, &st) && S_ISREG(st.st_mode)) {
            int64_t tgt;
            if (__builtin_add_overflow((int64_t)st.st_size, (int64_t)dist, &tgt) || tgt < 0) { tt_set_last_error(131 /* ERROR_NEGATIVE_SEEK */); return FALSE; }
            if ((uint64_t)tgt > 0xFFFFFFFFULL) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            off_t r = lseek(fd, (off_t)tgt, SEEK_SET);
            if (r < 0) { tt_set_last_error(errno == EINVAL ? 131 /* ERROR_NEGATIVE_SEEK */ : tt_errno_to_win(errno)); return FALSE; }
            return put_pos((LONGLONG)r);
        }
        off_t old = lseek(fd, 0, SEEK_CUR);
        off_t r = lseek(fd, dist, SEEK_END);
        if (r < 0) { tt_set_last_error(errno == EINVAL ? 131 /* ERROR_NEGATIVE_SEEK */ : tt_errno_to_win(errno)); return FALSE; }
        if ((uint64_t)r > 0xFFFFFFFFULL) { if (old >= 0) lseek(fd, old, SEEK_SET); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return put_pos((LONGLONG)r);
    }
    off_t r = lseek(fd, dist, method == 0 ? SEEK_SET : method == 1 ? SEEK_CUR : SEEK_END);
    if (r < 0) {
        if (method == 1 && dist == 0 && errno == ESPIPE) {
            struct stat pst;
            if (!fstat(fd, &pst) && S_ISFIFO(pst.st_mode)) return put_pos(0);
        }
        tt_set_last_error(errno == EINVAL ? 131 /* ERROR_NEGATIVE_SEEK */ : tt_errno_to_win(errno)); return FALSE;
    }
    return put_pos((LONGLONG)r);
}
static WINAPI __attribute__((noinline, cold)) BOOL file_set_pointer_ex_slow_ms(HANDLE h, LONGLONG dist, LONGLONG *newpos, DWORD method, bool limit32)
{
    return file_set_pointer_ex(h, dist, newpos, method, limit32);
}
static WINAPI __attribute__((noinline, cold)) BOOL file_lseek_err_ms(int fd, LONGLONG dist, LONGLONG *newpos, DWORD method, int err, bool einval_neg)
{
    if (method == 1 && dist == 0 && err == ESPIPE) {
        struct stat pst;
        if (!fstat(fd, &pst) && S_ISFIFO(pst.st_mode)) {
            if (newpos && !file_poke_i64(newpos, 0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
            return TRUE;
        }
    }
    tt_set_last_error((einval_neg && err == EINVAL) ? 131 /* ERROR_NEGATIVE_SEEK */ : tt_errno_to_win(err));
    return FALSE;
}
static WINAPI __attribute__((noinline)) TT_NOSP BOOL file_set_pointer_ex_ms(HANDLE h, LONGLONG dist, LONGLONG *newpos, DWORD method, bool limit32, bool trusted_newpos)
{
    if (__builtin_expect(__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE) != 0, 0))
        return file_set_pointer_ex_slow_ms(h, dist, newpos, method, limit32);
    tt::RetireObjPin hold;
    tt_object *o = nullptr;
    {
        tt::NoStop ns;
        o = tt_handle_get_ms(h, TT_OBJ_FILE, nullptr);
        if (__builtin_expect(o != nullptr, 1)) hold.take_locked(o);
    }
    if (__builtin_expect(!o, 0)) return file_set_pointer_ex_slow_ms(h, dist, newpos, method, limit32);
    int fd = o->u.file.fd;
    if (__builtin_expect(fd < 0 || o->u.file.pipe || (o->u.file.link == TT_FILE_LINK && !o->u.file.is_dir), 0))
        return file_set_pointer_ex_slow_ms(h, dist, newpos, method, limit32);
    if (__builtin_expect(method > 2, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!trusted_newpos && newpos) {
        NTSTATUS pst = 0;
        if (__builtin_expect(!tt_probe_write_range(newpos, sizeof *newpos, &pst), 0)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    }
    if (!limit32 || method == 0) {
        int whence = method == 0 ? SEEK_SET : method == 1 ? SEEK_CUR : SEEK_END;
        int64_t r = file_host_lseek_ms(fd, dist, whence);
        if (__builtin_expect(r < 0, 0))
            return file_lseek_err_ms(fd, dist, newpos, method, (int)-r, true);
        if (newpos && __builtin_expect(!file_poke_i64(newpos, (LONGLONG)r), 0)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        return TRUE;
    }
    if (method == 1) {
        int64_t cur = file_host_lseek_ms(fd, 0, SEEK_CUR);
        if (__builtin_expect(cur < 0, 0))
            return file_lseek_err_ms(fd, dist, newpos, 1, (int)-cur, false);
        int64_t tgt;
        if (__builtin_expect(__builtin_add_overflow(cur, (int64_t)dist, &tgt) || tgt < 0, 0)) {
            tt_set_last_error(131 /* ERROR_NEGATIVE_SEEK */);
            return FALSE;
        }
        if (__builtin_expect((uint64_t)tgt > 0xFFFFFFFFULL, 0)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (dist == 0) {
            if (newpos && __builtin_expect(!file_poke_i64(newpos, (LONGLONG)cur), 0)) {
                tt_set_last_error(ERROR_NOACCESS);
                return FALSE;
            }
            return TRUE;
        }
        int64_t r = file_host_lseek_ms(fd, tgt, SEEK_SET);
        if (__builtin_expect(r < 0, 0))
            return file_lseek_err_ms(fd, dist, newpos, 0, (int)-r, true);
        if (newpos && __builtin_expect(!file_poke_i64(newpos, (LONGLONG)r), 0)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        return TRUE;
    }
    struct stat st;
    if (__builtin_expect(file_host_fstat_ms(fd, &st) == 0 && S_ISREG(st.st_mode), 1)) {
        int64_t tgt;
        if (__builtin_expect(__builtin_add_overflow((int64_t)st.st_size, (int64_t)dist, &tgt) || tgt < 0, 0)) {
            tt_set_last_error(131 /* ERROR_NEGATIVE_SEEK */);
            return FALSE;
        }
        if (__builtin_expect((uint64_t)tgt > 0xFFFFFFFFULL, 0)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        int64_t r = file_host_lseek_ms(fd, tgt, SEEK_SET);
        if (__builtin_expect(r < 0, 0))
            return file_lseek_err_ms(fd, dist, newpos, 2, (int)-r, true);
        if (newpos && __builtin_expect(!file_poke_i64(newpos, (LONGLONG)r), 0)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        return TRUE;
    }
    return file_set_pointer_ex_slow_ms(h, dist, newpos, method, limit32);
}
static WINAPI TT_NOSP BOOL tt_SetFilePointerEx(HANDLE h, LONGLONG dist, LONGLONG *newpos, DWORD method)
{
    return file_set_pointer_ex_ms(h, dist, newpos, method, false, false);
}
static WINAPI TT_NOSP DWORD tt_SetFilePointer(HANDLE h, LONG lo, LONG *hi, DWORD method)
{
    LONGLONG d = lo;
    if (hi) {
        NTSTATUS pst = 0;
        uint32_t hi_u = 0;
        if (__builtin_expect(!tt_probe_read_range(hi, sizeof *hi, &pst) ||
                             !tt_probe_write_range(hi, sizeof *hi, &pst) ||
                             !tt_peek_u32(hi, &hi_u), 0)) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0xFFFFFFFF;
        }
        d = ((LONGLONG)(LONG)hi_u << 32) | (DWORD)lo;
    }
    LONGLONG np = 0;
    if (!file_set_pointer_ex_ms(h, d, &np, method, !hi, true)) return 0xFFFFFFFF;
    if (hi && __builtin_expect(!tt_poke(hi, (LONG)(np >> 32)), 0)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0xFFFFFFFF;
    }
    if ((DWORD)np == 0xFFFFFFFF) tt_set_last_error(0);   /* tells a valid INVALID_SET_FILE_POINTER apart; else GLE stays */
    return (DWORD)np;
}
static __attribute__((noinline)) WINAPI BOOL get_fsize_via_nt(void *fn, HANDLE h, LONGLONG *sz)
{
    if (!sz || !tt_mem_writable(sz, sizeof(*sz))) { tt_set_last_error(sz ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER); return FALSE; }
    struct stdi_t { LONGLONG Alloc, EndOfFile; ULONG Links; BYTE DelPend, IsDir, Pad[2]; };
    struct sc_t { IO_STATUS_BLOCK_ io; stdi_t stdi; };
    tt::GuestScratch<sc_t> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    NTSTATUS st = tt_hooked_nt(fn, h, &sc->io, &sc->stdi, sizeof(stdi_t), 5 /* FileStandardInformation */);
    if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
    if (!file_poke_i64(sz, sc->stdi.EndOfFile)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static BOOL file_get_size_ex(HANDLE h, LONGLONG *sz)
{
    static void *s_qif;
    if (void *fn = tt_ntdll_hooked(&s_qif, "NtQueryInformationFile")) return get_fsize_via_nt(fn, h, sz);
    extern int tt_console_raw_kind(HANDLE h);
    if (tt_console_raw_kind(h)) { tt_set_last_error(ERROR_INVALID_FUNCTION); return FALSE; }
    tt::Ref o = file_handle(h); int fd = o ? o->u.file.fd : -1;
    if (fd < 0) { if (o) tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    struct stat st; int r = fstat(fd, &st);
    if (r) { tt_set_last_error(tt_errno_to_win(errno)); return FALSE; }
    if (!sz) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    LONGLONG val = (o->u.file.link == TT_FILE_LINK && !o->u.file.is_dir)
        ? (({ extern LONGLONG tt_reparse_link_size(tt_object *o); tt_reparse_link_size(o.get()); }))
        : (o->u.file.link == TT_FILE_LINK ? 0 : (LONGLONG)st.st_size);   /* a directory link opened as itself: no data */
    if (!file_poke_i64(sz, val)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI __attribute__((noinline, cold)) BOOL file_get_size_ex_slow_ms(HANDLE h, LONGLONG *sz)
{
    return file_get_size_ex(h, sz);
}
static WINAPI __attribute__((noinline, cold)) BOOL file_set_errno_ms(int err)
{
    tt_set_last_error(tt_errno_to_win(err));
    return FALSE;
}
static WINAPI __attribute__((noinline)) TT_NOSP BOOL file_get_size_ex_ms(HANDLE h, LONGLONG *sz)
{
    if (__builtin_expect(__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE) != 0, 0))
        return file_get_size_ex_slow_ms(h, sz);
    tt::RetireObjPin hold;
    tt_object *o = nullptr;
    {
        tt::NoStop ns;
        o = tt_handle_get_ms(h, TT_OBJ_FILE, nullptr);
        if (__builtin_expect(o != nullptr, 1)) hold.take_locked(o);
    }
    if (__builtin_expect(!o, 0)) return file_get_size_ex_slow_ms(h, sz);
    int fd = o->u.file.fd;
    if (__builtin_expect(fd < 0 || o->u.file.link == TT_FILE_LINK, 0))
        return file_get_size_ex_slow_ms(h, sz);
    struct stat st;
    long r = file_host_fstat_ms(fd, &st);
    if (__builtin_expect(r < 0, 0)) return file_set_errno_ms((int)-r);
    if (__builtin_expect(!sz || !file_poke_i64(sz, (LONGLONG)st.st_size), 0)) {
        tt_set_last_error(sz ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetFileSizeEx(HANDLE h, LONGLONG *sz)
{
    return file_get_size_ex_ms(h, sz);
}
/* the bytes on disk: a sparse file's allocated 64 KB units, a directory's 0, else the size (Win11) */
static DWORD compressed_size(const char *path, DWORD *hi)
{
    extern int64_t tt_sparse_allocated(int fd);
    char *u = path ? tt_win_to_unix(path) : nullptr;
    struct stat st;
    int saved_errno = ENOENT;
    bool ok = u && !stat(u, &st);
    if (!ok && u) saved_errno = errno;
    int64_t n = ok && !S_ISDIR(st.st_mode) ? st.st_size : 0;
    if (ok && S_ISREG(st.st_mode)) {
        int fd = tt_open_eintr(u, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        int64_t a = fd >= 0 ? tt_sparse_allocated(fd) : -1;
        if (fd >= 0) close(fd);
        if (a >= 0) n = a;
    }
    if (!ok) {
        DWORD err = u ? tt_path_error(u, saved_errno) : ERROR_PATH_NOT_FOUND;
        free(u);
        tt_set_last_error(err);
        return 0xFFFFFFFF;
    }
    free(u);
    if (hi && !tt_mem_writable(hi, sizeof *hi)) { tt_set_last_error(ERROR_NOACCESS); return 0xFFFFFFFF; }
    if (hi) *hi = (DWORD)((uint64_t)n >> 32);
    if ((DWORD)n == 0xFFFFFFFF) tt_set_last_error(0);
    return (DWORD)n;
}
static WINAPI DWORD tt_GetCompressedFileSizeW(const WCHAR *f, DWORD *hi)
{
    char *p = f ? tt_w2u(f, -1) : nullptr;
    if (f && !p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0xFFFFFFFF; }
    DWORD r = compressed_size(p, hi);
    free(p);
    return r;
}
static WINAPI DWORD tt_GetCompressedFileSizeA(const char *f, DWORD *hi)
{
    tt::AU u(f, tt_file_cp());
    if (f && !u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0xFFFFFFFF; }
    return compressed_size(u, hi);
}
/* GetVolumePathName: Win11 drive root ("C:\\"), extended-length ("\\\\?\\C:\\"), or UNC share. */
extern bool tt_lookup_custom_vol_mount(const char *mount_path, std::string &vol_out);
std::string tt_resolve_mount_path(const WCHAR *mount);
static bool full_path_name_w(const WCHAR *p, std::u16string &out);
template <class C> static BOOL volume_path(const C *p, C *out, DWORD n)
{
    if (!p || !out || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!*p) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return FALSE; }
    std::basic_string<C> r;
    bool is_ext = (p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/') &&
                  (p[2] == '?' || p[2] == '.') && (p[3] == '\\' || p[3] == '/');
    if (is_ext) {
        if (p[4] && p[5] == ':' && (!p[6] || p[6] == '\\' || p[6] == '/')) {
            int d = (p[4] | 0x20) - 'a';
            if (d < 0 || d >= 26 || !drive_present(d)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
            r = { (C)'\\', (C)'\\', p[2], (C)'\\', p[4], (C)':', (C)'\\' };
        } else {
            tt_set_last_error(123 /* ERROR_INVALID_NAME */);
            return FALSE;
        }
    } else if ((p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/')) {
        /* UNC path: reject obviously invalid share syntax without a share component */
        size_t i = 2;
        while (p[i] && p[i] != '\\' && p[i] != '/') i++;
        if (i == 2 || !p[i] || !p[i + 1] || p[i + 1] == '\\' || p[i + 1] == '/') {
            tt_set_last_error(123 /* ERROR_INVALID_NAME */);
            return FALSE;
        }
        size_t j = i + 1;
        while (p[j] && p[j] != '\\' && p[j] != '/') j++;
        /* Reject bogus share names containing ':' (e.g. \\ReallyBogus\InvalidDrive:\...) */
        for (size_t k = i + 1; k < j; k++) {
            if (p[k] == ':') { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return FALSE; }
        }
        r.push_back((C)'\\'); r.push_back((C)'\\');
        for (size_t k = 2; k < i; k++) r.push_back(p[k]);
        r.push_back((C)'\\');
        for (size_t k = i + 1; k < j; k++) r.push_back(p[k]);
        r.push_back((C)'\\');
    } else if (p[0] && p[1] == ':') {
        int d = (p[0] | 0x20) - 'a';
        if (d < 0 || d >= 26 || !drive_present(d)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
        r = { p[0], (C)':', (C)'\\' };
    } else {
        char *cwd = tt_cwd_get();
        char drv = (cwd && cwd[0] && cwd[1] == ':') ? cwd[0] : 'C';
        free(cwd);
        if (drv >= 'a' && drv <= 'z') drv = (char)(drv - 32);
        r = { (C)(unsigned char)drv, (C)':', (C)'\\' };
    }
    /* Check if any prefix of the normalized path is a mounted folder (SetVolumeMountPoint). */
    if (!is_ext && !((p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/'))) {
        std::u16string wp;
        if constexpr (sizeof(C) == 2) wp.assign((const char16_t *)p);
        else { WCHAR *w = tt_a2w((const char *)p, -1, tt_file_cp()); if (w) { wp.assign((const char16_t *)w); free(w); } }
        std::u16string norm;
        if (!wp.empty() && full_path_name_w((const WCHAR *)wp.c_str(), norm) && norm.size() > 3 && norm[1] == u':' && norm[2] == u'\\') {
            while (norm.size() > 3 && norm.back() == u'\\') norm.pop_back();
            for (size_t cut = norm.size(); cut > 3; ) {
                std::u16string cand = norm.substr(0, cut) + u"\\";
                std::string res = tt_resolve_mount_path((const WCHAR *)cand.c_str());
                std::string vol;
                if (!res.empty() && tt_lookup_custom_vol_mount(res.c_str(), vol)) {
                    r.clear();
                    if constexpr (sizeof(C) == 2) r.assign((const C *)cand.c_str(), cand.size());
                    else {
                        char *a = tt_w2acp((const WCHAR *)cand.c_str(), (int)cand.size());
                        if (a) { r.assign((const C *)a); free(a); }
                    }
                    break;
                }
                size_t sl = norm.rfind(u'\\', cut - 1);
                if (sl == std::u16string::npos || sl <= 2) break;
                cut = sl;
            }
        }
    }
    size_t copy_len = r.size();
    if (n == copy_len && copy_len > 0 && r[copy_len - 1] == (C)'\\') copy_len--;   /* Win11: drops trailing '\' when 1 char short */
    if (copy_len + 1 > n) {
        if constexpr (sizeof(C) == 2) { if (n >= 1 && tt_mem_writable(out, sizeof(C))) out[0] = 0; }
        tt_set_last_error(206 /* ERROR_FILENAME_EXCED_RANGE */);
        return FALSE;
    }
    for (size_t i = 0; i < copy_len; i++) out[i] = r[i];
    out[copy_len] = 0;
    tt_set_last_error(234 /* ERROR_MORE_DATA */);
    return TRUE;
}
/* GetVolumeNameForVolumeMountPoint: "\\\\?\\Volume{GUID}\\", the drive's GUID in HKLM\\SYSTEM\\MountedDevices, random per prefix
 * (src/fingerprint.cpp; bug: Volume{7174616e-6961-40xx-...}, the same on every machine). No such drive: ERROR_FILE_NOT_FOUND. */
/* the path a mount point query means (Windows): "." and ".." resolved, then the volume mount points
 * (SetVolumeMountPoint) and symbolic links among its parent directories followed; "" when it cannot be resolved */
static bool full_path_name_w(const WCHAR *p, std::u16string &out)
{
    typedef DWORD (WINAPI *gfp_t)(const WCHAR *, DWORD, WCHAR *, WCHAR **);
    static void *s_gfp;
    gfp_t gfp = (gfp_t)tt_cached_builtin(&s_gfp, "kernel32", "GetFullPathNameW");
    if (!gfp || !p) return false;
    WCHAR stk[MAX_PATH];
    DWORD n = gfp(p, MAX_PATH, stk, NULL);
    if (!n) return false;
    if (n < MAX_PATH) { out.assign((const char16_t *)stk, n); return true; }
    for (int tries = 0; tries < 4; tries++) {
        out.resize(n);
        DWORD n2 = gfp(p, n, (WCHAR *)out.data(), NULL);
        if (!n2) return false;
        if (n2 < n) { out.resize(n2); return true; }
        n = n2;
    }
    return false;
}
std::string tt_resolve_mount_path(const WCHAR *mount)
{
    std::u16string full;
    if (!full_path_name_w(mount, full)) return {};
    tt::U8 fu((const WCHAR *)full.c_str());
    std::string p = fu.c_str() ? fu.c_str() : "";
    std::vector<std::string> seen;
    /* Win11 NTFS caps reparse traversal at 63 hops (63 redirects + final check); visited-set stops cycles immediately. */
    for (int hops = 0; hops <= 63; hops++) {
        std::string key = p;
        for (char &ch : key) if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + ('a' - 'A'));
        for (const auto &prev : seen) {
            if (prev == key) return {};
        }
        if (!tt::try_vec_grow(seen, seen.size() + 1)) return {};
        seen.push_back(std::move(key));
        bool moved = false;
        for (size_t i = 3; i + 1 < p.size() && !moved; i++) {
            if (p[i] != '\\') continue;
            std::string pre = p.substr(0, i + 1), rest = p.substr(i + 1), vol;
            if (tt_lookup_custom_vol_mount(pre.c_str(), vol)) {   /* a mounted volume: continue in its drive's root */
                size_t b = vol.find('{'), e = vol.find('}');
                char d = b != std::string::npos && e != std::string::npos && e > b ? tt_fp::volume_letter(vol.substr(b, e - b + 1)) : 0;
                if (d) { p = std::string(1, d) + ":\\" + rest; moved = true; }
                continue;
            }
            char *u = tt_win_to_unix(p.substr(0, i).c_str());
            std::string t;
            if (u && tt_readlink_str(u, t) && !t.empty()) {   /* a symbolic link: its target */
                std::string abs = t[0] == '/' ? t : std::string(u).substr(0, std::string(u).rfind('/') + 1) + t;
                char *w = tt_unix_to_win(abs.c_str());
                if (w) {
                    p = w;
                    if (p.empty() || p.back() != '\\') p += '\\';
                    p += rest;
                    moved = true;
                }
                free(w);
            }
            free(u);
        }
        if (!moved) return p;
    }
    return {};
}
static BOOL get_volume_name_for_mount_impl(const WCHAR *mount, size_t ml, std::string &b)
{
    /* a mount point ends in a backslash (else ERROR_INVALID_NAME) */
    if (!ml || (mount[ml - 1] != '\\' && mount[ml - 1] != '/')) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return FALSE; }
    std::string p = tt_resolve_mount_path(mount);
    if (p.empty()) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    if (!tt_lookup_custom_vol_mount(p.c_str(), b)) {
        WCHAR d = p[0] >= 'a' && p[0] <= 'z' ? (WCHAR)(p[0] - 32) : (WCHAR)p[0];
        if (d < 'A' || d > 'Z' || p[1] != ':' || p.size() != 3) {
            /* a directory that is no mount point: ERROR_NOT_A_REPARSE_POINT; a link itself: ERROR_INVALID_PARAMETER;
             * nothing there: ERROR_FILE_NOT_FOUND (a UNC share no server has, also as \\?\UNC\..: ERROR_BAD_NETPATH, the open's
             * STATUS_BAD_NETWORK_PATH, as GetFileAttributes) */
            char *u = tt_win_to_unix(p.substr(0, p.size() - 1).c_str());
            struct stat st;
            bool unc = p[0] == '\\' && p[1] == '\\' && ((p[2] != '?' && p[2] != '.') || !strncasecmp(p.c_str() + 3, "\\UNC\\", 5));
            DWORD e = !u || stat(u, &st) ? (unc ? 53 /* ERROR_BAD_NETPATH */ : ERROR_FILE_NOT_FOUND) : !lstat(u, &st) && S_ISLNK(st.st_mode) ? ERROR_INVALID_PARAMETER : 4390 /* ERROR_NOT_A_REPARSE_POINT */;
            free(u);
            tt_set_last_error(e);
            return FALSE;
        }
        if (!drive_present(d - 'A')) {
            if (has_dos_drive((char)(d + 32))) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
        std::string g = tt_fp::volume_guid((char)d);
        if (g.empty()) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
        b = "\\\\?\\Volume" + g + "\\";
    }
    return TRUE;
}
static __attribute__((noinline)) WINAPI BOOL get_volume_name_for_mount_w_slow(const WCHAR *mount, WCHAR *out, DWORD n)
{
    std::u16string msnap;
    bool oom = false;
    if (!tt_peek_guest_wstr(mount, msnap, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return FALSE;
    }
    std::string b;
    if (!get_volume_name_for_mount_impl((const WCHAR *)msnap.c_str(), msnap.size(), b)) return FALSE;
    size_t l = b.size();
    if (n < l + 1) { tt_set_last_error(206 /* ERROR_FILENAME_EXCED_RANGE */); return FALSE; }
    std::vector<WCHAR> wout;
    if (!tt::try_vec_grow(wout, l + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    wout.resize(l + 1u);
    for (size_t i = 0; i <= l; i++) wout[i] = (WCHAR)(unsigned char)b.c_str()[i];
    if (!tt_poke_copy(out, wout.data(), (l + 1u) * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    tt_set_last_error(234 /* ERROR_MORE_DATA */);
    return TRUE;
}
static WINAPI BOOL tt_GetVolumeNameForVolumeMountPointW(const WCHAR *mount, WCHAR *out, DWORD n)
{
    if (!mount || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return get_volume_name_for_mount_w_slow(mount, out, n);
}
static WINAPI BOOL tt_GetVolumeNameForVolumeMountPointA(const char *mount, char *out, DWORD n)
{
    if (!mount || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string msnap;
    bool oom = false;
    if (!tt_peek_guest_astr(mount, msnap, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return FALSE;
    }
    UINT cp = tt_file_cp();
    WCHAR *wm = tt_a2w(msnap.c_str(), -1, cp);
    if (!wm) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    std::string b;
    BOOL ok = get_volume_name_for_mount_impl(wm, tt_wcslen(wm), b);
    free(wm);
    if (!ok) return FALSE;
    size_t l = b.size();
    std::vector<WCHAR> wout;
    if (!tt::try_vec_grow(wout, l + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    wout.resize(l + 1u);
    for (size_t i = 0; i <= l; i++) wout[i] = (WCHAR)(unsigned char)b.c_str()[i];
    int need = tt_utf16_to_mb(cp, wout.data(), -1, NULL, 0);
    if (need <= 0 || n < (DWORD)need) { tt_set_last_error(206 /* ERROR_FILENAME_EXCED_RANGE */); return FALSE; }
    std::vector<char> aout;
    if (!tt::try_vec_grow(aout, (size_t)need)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    aout.resize((size_t)need);
    if (tt_utf16_to_mb(cp, wout.data(), -1, aout.data(), need) <= 0) { tt_set_last_error(206 /* ERROR_FILENAME_EXCED_RANGE */); return FALSE; }
    if (!tt_poke_copy(out, aout.data(), (size_t)need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    tt_set_last_error(234 /* ERROR_MORE_DATA */);
    return TRUE;
}
static WINAPI BOOL tt_GetVolumePathNameW(const WCHAR *p, WCHAR *out, DWORD n) { return volume_path(p, out, n); }
static WINAPI BOOL tt_GetVolumePathNameA(const char *p, char *out, DWORD n) { return volume_path(p, out, n); }
static WINAPI TT_NOSP DWORD tt_GetFileSize(HANDLE h, DWORD *hi)
{
    LONGLONG s = 0;
    if (!file_get_size_ex_ms(h, &s)) return 0xFFFFFFFF;
    if (hi) {
        if (__builtin_expect(!tt_poke(hi, (DWORD)(s >> 32)), 0)) { tt_set_last_error(ERROR_NOACCESS); return 0xFFFFFFFF; }
    }
    return (DWORD)s;
}
static __attribute__((noinline)) WINAPI DWORD get_ftype_via_nt(void *fn, HANDLE h)
{
    struct sc_t { IO_STATUS_BLOCK_ io; ULONG dev_type, chars; };
    tt::GuestScratch<sc_t> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    NTSTATUS st = tt_hooked_nt(fn, h, &sc->io, &sc->dev_type, 8, 4 /* FileFsDeviceInformation */);
    if (st < 0) { tt_set_last_nt_error(st); return 0; }
    switch (sc->dev_type) {
    case 2: case 7: case 8: case 0x24: return 1;                    /* CD_ROM / DISK / DISK_FILE_SYSTEM / FILE_SYSTEM -> FILE_TYPE_DISK */
    case 0x0C: case 0x11: case 0x12: return 3;                      /* MAILSLOT / NAMED_PIPE / NETWORK -> FILE_TYPE_PIPE */
    case 0x15: case 0x16: case 0x18: case 0x1B: case 0x1C: case 0x2B: case 0x50: return 2; /* NULL / PARALLEL / PRINTER / SERIAL / SOUND / MODEM / CONSOLE -> FILE_TYPE_CHAR */
    default: return 1;
    }
}
static WINAPI __attribute__((noinline, cold)) DWORD get_file_type_miss_ms(HANDLE h)
{
    file_handle_set_err(h);
    return 0;
}
static WINAPI __attribute__((noinline, cold)) DWORD get_file_type_fstat_ms(tt_object *o)
{
    tt::Ref hold(o);
    int fd = o->u.file.fd;
    struct stat st = {};
    if (fstat(fd, &st) != 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    DWORD ft = S_ISCHR(st.st_mode) ? 2u
             : (S_ISFIFO(st.st_mode) || (S_ISSOCK(st.st_mode) && !o->u.file.path)) ? 3u
             : 1u;
    if (fd > 2) __atomic_store_n(&o->u.file.ftype, (uint8_t)ft, __ATOMIC_RELAXED);
    return ft;
}
static WINAPI __attribute__((noinline, cold)) DWORD get_file_type_slow_ms(HANDLE h)
{
    uintptr_t hv = (uintptr_t)h;
    if (hv == (uintptr_t)(LONG_PTR)-10 || hv == (uintptr_t)(DWORD)-10) h = tt_std_handle(0);
    else if (hv == (uintptr_t)(LONG_PTR)-11 || hv == (uintptr_t)(DWORD)-11) h = tt_std_handle(1);
    else if (hv == (uintptr_t)(LONG_PTR)-12 || hv == (uintptr_t)(DWORD)-12) h = tt_std_handle(2);
    static void *s_qvi;
    if (void *fn = tt_ntdll_hooked(&s_qvi, "NtQueryVolumeInformationFile")) {
        if (!is_console_handle_for_nt_fwd(h)) return get_ftype_via_nt(fn, h);
    }
    extern int tt_console_raw_kind(HANDLE h);
    if (tt_console_raw_kind(h)) { tt_set_last_error(0); return 2; }   /* console input/screen buffer: FILE_TYPE_CHAR */
    tt::Ref o = file_handle(h); int fd = o ? o->u.file.fd : -1;
    if (o && o->u.file.pipe) return 3;   /* FILE_TYPE_PIPE, also a server instance without a client */
    if (o && o->u.file.disk) return 1;   /* FILE_TYPE_DISK */
    if (fd < 0) { if (o) tt_set_last_error(0); return 0; }
    struct stat st = {};
    if (fstat(fd, &st) != 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    DWORD ft = S_ISCHR(st.st_mode) ? 2u
             : (S_ISFIFO(st.st_mode) || (S_ISSOCK(st.st_mode) && !o->u.file.path)) ? 3u
             : 1u;
    if (fd > 2) __atomic_store_n(&o->u.file.ftype, (uint8_t)ft, __ATOMIC_RELAXED);
    return ft;
}
static WINAPI TT_NOSP DWORD tt_GetFileType(HANDLE h)
{
    if (__builtin_expect(__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE) != 0, 0))
        return get_file_type_slow_ms(h);
    uintptr_t hv = (uintptr_t)h;
    if (__builtin_expect(hv == (uintptr_t)(LONG_PTR)-10 || hv == (uintptr_t)(DWORD)-10 ||
                         hv == (uintptr_t)(LONG_PTR)-11 || hv == (uintptr_t)(DWORD)-11 ||
                         hv == (uintptr_t)(LONG_PTR)-12 || hv == (uintptr_t)(DWORD)-12, 0))
        return get_file_type_slow_ms(h);
    tt_object *o = tt_handle_get_ms(h, 0, nullptr);
    if (__builtin_expect(!o, 0)) return get_file_type_miss_ms(h);
    if (__builtin_expect(o->type == TT_OBJ_FILE, 1)) {
        if (__builtin_expect(o->u.file.pipe != nullptr, 0)) { file_oref_drop(o); return 3; }
        if (__builtin_expect(o->u.file.disk != 0, 0)) { file_oref_drop(o); return 1; }
        if (__builtin_expect(o->u.file.fd < 0, 0)) { file_oref_drop(o); tt_set_last_error(0); return 0; }
        uint8_t ft = __atomic_load_n(&o->u.file.ftype, __ATOMIC_RELAXED);
        if (__builtin_expect(ft != 0, 1)) { file_oref_drop(o); return ft; }
        return get_file_type_fstat_ms(o);
    }
    if (o->type == TT_OBJ_CUSTOM) {
        int k = o->u.custom.kind;
        if (k == TT_CSB_KIND || k == TT_CONDRV_OUT_KIND || k == TT_CIB_KIND || k == TT_CONDRV_IN_KIND) {
            file_oref_drop(o);
            tt_set_last_error(0);
            return 2;
        }
    }
    file_oref_drop(o);
    return get_file_type_miss_ms(h);
}
static __attribute__((noinline)) WINAPI TT_NOSP BOOL flush_via_nt(void *fn, HANDLE h)
{
    tt::GuestScratch<IO_STATUS_BLOCK_> io;
    if (!io) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    NTSTATUS st = tt_hooked_nt(fn, h, io.get());
    if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}
BOOL tt_file_flush_obj(tt_object *raw, DWORD acc)
{
    if (!raw || raw->type != TT_OBJ_FILE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    int fd = raw->u.file.fd;
    extern BOOL tt_pipe_flush(tt_object *o);
    if (raw->u.file.pipe) return tt_pipe_flush(raw);
    extern BOOL tt_comm_flush(tt_object *o);
    if (raw->u.file.comm) return tt_comm_flush(raw);
    if (fd < 0) { tt_set_last_error(ERROR_INVALID_FUNCTION); return FALSE; }
    if (fd > 2 || regular_fd(fd)) {
        if (acc && !(acc & 6 /* FILE_WRITE_DATA | FILE_APPEND_DATA */)) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return FALSE;
        }
        if (!acc) {
            int fl = fcntl(fd, F_GETFL);
            if (fl >= 0 && (fl & O_ACCMODE) == O_RDONLY) {
                tt_set_last_error(ERROR_ACCESS_DENIED);
                return FALSE;
            }
        }
    }
    if (int e = tt_fd_sync(fd, true)) { tt_set_last_error(tt_errno_to_win(e)); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_FlushFileBuffers(HANDLE h)
{
    static void *s_ntfb;
    if (void *fn = tt_ntdll_hooked(&s_ntfb, "NtFlushBuffersFile")) {
        if (!is_console_handle_for_nt_fwd(h)) return flush_via_nt(fn, h);
    }
    int ck = tt_console_kind(h);
    if (ck == 'i') { extern BOOL tt_console_flush_input(HANDLE h); return tt_console_flush_input(h); }
    if (ck == 'o') { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    DWORD acc = 0;
    tt::Ref o = file_handle(h, &acc);
    if (!o) return FALSE;
    tt_retire_obj_drain();
    tt::ObjRetireGuard og(o.get());
    return tt_file_flush_obj(o.get(), acc);
}
static __attribute__((noinline)) WINAPI TT_NOSP BOOL set_eof_via_nt(HANDLE h)
{
    static void *s_qif, *s_sif;
    void *qif = tt_ntdll_export_in_image(&s_qif, "NtQueryInformationFile");
    void *sif = tt_ntdll_export_in_image(&s_sif, "NtSetInformationFile");
    if (!qif || !sif) { tt_set_last_error(ERROR_INVALID_FUNCTION); return FALSE; }
    struct sc_t { IO_STATUS_BLOCK_ io; LONGLONG pos; };
    tt::GuestScratch<sc_t> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    NTSTATUS st = tt_hooked_nt(qif, h, &sc->io, &sc->pos, sizeof(LONGLONG), 14 /* FilePositionInformation */);
    if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
    st = tt_hooked_nt(sif, h, &sc->io, &sc->pos, sizeof(LONGLONG), 20 /* FileEndOfFileInformation */);
    if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetEndOfFile(HANDLE h)
{
    static void *s_qif, *s_sif;
    if (tt_ntdll_hooked(&s_sif, "NtSetInformationFile") || tt_ntdll_hooked(&s_qif, "NtQueryInformationFile"))
        return set_eof_via_nt(h);
    DWORD acc = 0;
    tt::Ref o = file_handle(h, &acc); int fd = o ? o->u.file.fd : -1;
    if (fd < 0) { if (o) tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (acc && !(acc & 2 /* FILE_WRITE_DATA */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (!acc) {
        int fl = fcntl(fd, F_GETFL);
        if (fl >= 0 && (fl & O_ACCMODE) == O_RDONLY) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    }
    if (o->u.file.link == TT_FILE_LINK && !o->u.file.is_dir) {
        extern bool tt_reparse_link_truncate(tt_object *o);
        if (!tt_reparse_link_truncate(o.get())) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
        return TRUE;
    }
    off_t pos = lseek(fd, 0, SEEK_CUR);
    if (pos < 0) { tt_set_last_error(errno == ESPIPE ? ERROR_INVALID_PARAMETER : tt_errno_to_win(errno)); return FALSE; }
    if (pos >= 0x0010000000000000LL) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* NTFS max / avoids cluster-round overflow */
    struct stat st;
    bool have_st = !fstat(fd, &st) && S_ISREG(st.st_mode);
    const bool shorter = have_st && pos < st.st_size;
    if (shorter) {
        extern bool tt_vm_file_is_mapped(dev_t dev, ino_t ino);
        if (tt_vm_file_is_mapped(st.st_dev, st.st_ino)) {
            tt_set_last_error(1224 /* ERROR_USER_MAPPED_FILE */);
            return FALSE;
        }
    }
    if (DWORD e = shorter ? tt_share_cut(fd, st, pos) : tt_ftruncate_eintr(fd, pos) ? tt_errno_to_win(errno) : 0) { tt_set_last_error(e); return FALSE; }
    file_restore_frozen_times(o.get(), true);
    if (have_st) {
        extern void tt_vdl_note_eof(dev_t dev, ino_t ino, LONGLONG prev_size, LONGLONG new_size);
        tt_vdl_note_eof(st.st_dev, st.st_ino, (LONGLONG)st.st_size, (LONGLONG)pos);
    }
    return TRUE;
}
/* a Unix time as a FILETIME: before 1601 (a file stamped with a huge negative mtime) is 0, after 30828 (tmpfs and
 * ext4 store 64-bit seconds) 0x7FFFFFFFFFFFFFFF, never a negative FILETIME (GW2 asserted on one) */
int64_t tt_unix_ft64(const tt_ftime *ts)
{
    return (int64_t)tt_file_stamp_ft100(*ts);
}
void tt_file::unix_to_ft(const tt_ftime *ts, FILETIME *ft)
{
    tt_ft100_store(tt_file_stamp_ft100(*ts), ft);
}
/* fstatat (AT_EMPTY_PATH: of the fd) plus the creation time, in one statx call. Windows' creation time is
 * fixed at create and the same through every API; the inode change time (ctime: moves on chmod, rename,
 * xattr writes such as user.DOSATTRIB) is not it (bug: GetFileTime gave ctime, NtQueryInformationFile mtime).
 * File systems without a birth time (some FUSE, NFS, older exFAT drivers) fall back to min(mtime, ctime). birth may be NULL. */
/* a statx (or FILETIME) time in time_t: i386 has a 32-bit one, so 1901..2038 (saturated, not wrapped: no time is ever on the
 * wrong side of another) */
time_t tt_time_sat(int64_t s) { return tt_time_fit(s); }
/* H32-PERF-03: lock-free direct-mapped seqlock cache mapping (dev, ino, ctim, mtim, size) -> stx_btime.
 * Populated by tt_stat_birth for non-symlinks so GetFileAttributesEx / NtQueryAttributesFile / NtQueryInformationByName
 * can reuse the struct stat already fetched by resolve_ci_ex without issuing a redundant second statx path-walk. */
struct btime_cache_slot {
    uint32_t seq;
    uint64_t dev, ino;
    int64_t csec, msec, size, bsec;
    int32_t cnsec, mnsec, bnsec;
};
static btime_cache_slot g_btime_cache[1024];
static inline unsigned btime_slot(dev_t dev, ino_t ino)
{
    return (unsigned)((((uint64_t)dev * 0x9e3779b97f4a7c15ULL) ^ ((uint64_t)ino * 0xbf58476d1ce4e5b9ULL)) & 1023u);
}
static inline bool btime_stat_exact(const struct stat *st)
{
#if !TT_64
    if (st->st_atim.tv_sec >= INT32_MAX - 1 || st->st_atim.tv_sec <= INT32_MIN + 1 ||
        st->st_mtim.tv_sec >= INT32_MAX - 1 || st->st_mtim.tv_sec <= INT32_MIN + 1 ||
        st->st_ctim.tv_sec >= INT32_MAX - 1 || st->st_ctim.tv_sec <= INT32_MIN + 1)
        return false;
#else
    (void)st;
#endif
    return true;
}
static void btime_cache_store(const struct stat *st, const tt_btime *birth)
{
    if (!st || !birth || S_ISLNK(st->st_mode) || !btime_stat_exact(st)) return;
    btime_cache_slot *e = &g_btime_cache[btime_slot(st->st_dev, st->st_ino)];
    uint32_t s = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
    if ((s & 1u) || !__atomic_compare_exchange_n(&e->seq, &s, s + 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return;
    e->dev = (uint64_t)st->st_dev;
    e->ino = (uint64_t)st->st_ino;
    e->csec = (int64_t)st->st_ctim.tv_sec;
    e->cnsec = (int32_t)st->st_ctim.tv_nsec;
    e->msec = (int64_t)st->st_mtim.tv_sec;
    e->mnsec = (int32_t)st->st_mtim.tv_nsec;
    e->size = (int64_t)st->st_size;
    e->bsec = (int64_t)birth->tv_sec;
    e->bnsec = (int32_t)birth->tv_nsec;
    __atomic_store_n(&e->seq, s + 2u, __ATOMIC_RELEASE);
}
bool tt_btime_cache_lookup(const struct stat *st, tt_btime *birth)
{
    if (!st || !birth || S_ISLNK(st->st_mode) || !btime_stat_exact(st)) return false;
    const btime_cache_slot *e = &g_btime_cache[btime_slot(st->st_dev, st->st_ino)];
    uint32_t s1 = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
    if (!s1 || (s1 & 1u)) return false;
    uint64_t dev = e->dev, ino = e->ino;
    int64_t csec = e->csec, msec = e->msec, size = e->size, bsec = e->bsec;
    int32_t cnsec = e->cnsec, mnsec = e->mnsec, bnsec = e->bnsec;
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (__atomic_load_n(&e->seq, __ATOMIC_RELAXED) != s1) return false;
    if (dev != (uint64_t)st->st_dev || ino != (uint64_t)st->st_ino ||
        csec != (int64_t)st->st_ctim.tv_sec || cnsec != (int32_t)st->st_ctim.tv_nsec ||
        msec != (int64_t)st->st_mtim.tv_sec || mnsec != (int32_t)st->st_mtim.tv_nsec ||
        size != (int64_t)st->st_size)
        return false;
    birth->tv_sec = bsec;
    birth->tv_nsec = bnsec;
#if !TT_64
    birth->a = { st->st_atim.tv_sec, st->st_atim.tv_nsec };
    birth->m = { st->st_mtim.tv_sec, st->st_mtim.tv_nsec };
    birth->c = { st->st_ctim.tv_sec, st->st_ctim.tv_nsec };
#endif
    return true;
}
int tt_stat_birth(int dirfd, const char *path, int flags, struct stat *st, tt_btime *birth)
{
    struct statx x;
    auto oldest = [&] {   /* no birth time: the older of the two */
        const tt_ftime &m = tt_mtime(*st, *birth), &c = tt_ctime(*st, *birth);
        static_cast<tt_ftime &>(*birth) = m.tv_sec < c.tv_sec || (m.tv_sec == c.tv_sec && m.tv_nsec < c.tv_nsec) ? m : c;
    };
    /* STATX_BTIME only when wanted: on FUSE a requested but uncached btime forces a round trip to the server */
    if (statx(dirfd, path, flags, birth ? STATX_BASIC_STATS | STATX_BTIME : STATX_BASIC_STATS, &x)) {
        if (errno != ENOSYS && errno != EPERM) return -1;   /* EPERM: old seccomp profiles (Docker < 18.04) deny statx */
        if (fstatat(dirfd, path, st, flags)) return -1;
        if (!birth) return 0;
#if !TT_64
        birth->a = st->st_atim; birth->m = st->st_mtim; birth->c = st->st_ctim;
#endif
        oldest();
        btime_cache_store(st, birth);
        return 0;
    }
    tt_stat_from_statx(x, st);
    if (!birth) return 0;
#if !TT_64
    birth->a = { x.stx_atime.tv_sec, x.stx_atime.tv_nsec }; birth->m = { x.stx_mtime.tv_sec, x.stx_mtime.tv_nsec }; birth->c = { x.stx_ctime.tv_sec, x.stx_ctime.tv_nsec };
#endif
    if ((x.stx_mask & STATX_BTIME) && (x.stx_btime.tv_sec || x.stx_btime.tv_nsec)) { birth->tv_sec = x.stx_btime.tv_sec; birth->tv_nsec = x.stx_btime.tv_nsec; }
    else oldest();
    btime_cache_store(st, birth);
    return 0;
}
/* DOS attributes beyond what the mode bits say live in the "user.DOSATTRIB" extended attribute as
 * "0x%x", where Wine and Samba keep them, so prefixes stay interchangeable (util/dos_attrib.h) */
const DWORD tt_file::DOSATTRIB_STORED = 0x2 /* HIDDEN */ | 0x4 /* SYSTEM */ | 0x20 /* ARCHIVE */ | 0x100 /* TEMPORARY */ |
                                      0x1000 /* OFFLINE */ | 0x2000 /* NOT_CONTENT_INDEXED */;
/* FSR-5: on SMB/NFS a per-entry getxattr(user.DOSATTRIB) during directory listings triggers one server round-trip
 * per file. Mark the parent folder with user.titania.dosattrs whenever Titania stores user.DOSATTRIB on a network FS,
 * and check that mark once per listing (and skip on FAT32/exFAT or after ENOTSUP). Local FS with xattrs stay unchanged.
 * shortcut: pre-existing server-side user.DOSATTRIB written by Wine/Samba/older Titania without user.titania.dosattrs
 * is skipped in SMB/NFS listings (single-file GetFileAttributes still reads it), and cross-process marks on SMB/NFS
 * take up to 50 ms in NtQueryDirectoryFile; upgrade if a real SMB/NFS share requires reading unmarked legacy attrs. */
static constexpr const char *TT_DIR_DOSATTRS_XATTR = "user.titania.dosattrs";
static uint64_t g_dosattrs_mark_gen = 1;
static pthread_mutex_t g_dosattrs_mark_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<uint64_t> *g_dosattrs_marked_dirs;
static inline bool is_net_fs_type(unsigned long t)
{
    return t == 0xFE534D42u /* SMB2 */ || t == 0xFF534D42u /* CIFS */ || t == 0x517Bu /* SMB */ || t == 0x6969u /* NFS */;
}
static inline bool is_no_xattr_fs_type(unsigned long t)
{
    return t == 0x4d44u /* MSDOS/FAT32 */ || t == 0x2011BAB0u /* EXFAT */;
}
static void mark_parent_net_dir(const char *path)
{
    if (!path || !*path) return;
    size_t len = strlen(path);
    while (len > 1 && path[len - 1] == '/') len--;
    const char *sl = (const char *)memrchr(path, '/', len);
    if (!sl) return;
    std::string par(path, sl == path ? 1u : (size_t)(sl - path));
    struct stat pst;
    uint64_t h = 0;
    const bool have_st = !stat(par.c_str(), &pst);
    if (have_st) {
        const uint64_t k[2] = { (uint64_t)pst.st_dev, (uint64_t)pst.st_ino };
        h = tt_fnv1a_64(k, sizeof k);
        tt::SysvScopedLock lk(g_dosattrs_mark_lock);
        if (g_dosattrs_marked_dirs && g_dosattrs_marked_dirs->count(h)) return;
    }
    if (setxattr(par.c_str(), TT_DIR_DOSATTRS_XATTR, "1", 1, 0) != 0) return;
    __atomic_add_fetch(&g_dosattrs_mark_gen, 1, __ATOMIC_RELEASE);
    if (have_st) {
        tt::SysvScopedLock lk(g_dosattrs_mark_lock);
        if (!g_dosattrs_marked_dirs) g_dosattrs_marked_dirs = new (std::nothrow) std::unordered_set<uint64_t>();
        if (g_dosattrs_marked_dirs) {
            if (g_dosattrs_marked_dirs->size() >= 4096) g_dosattrs_marked_dirs->clear();
            if (!g_dosattrs_marked_dirs->count(h) && tt::try_hash_insert_probe(*g_dosattrs_marked_dirs))
                g_dosattrs_marked_dirs->insert(h);
        }
    }
}
void tt_dir_unmark_dosattrib(dev_t dev, ino_t ino)
{
    const uint64_t k[2] = { (uint64_t)dev, (uint64_t)ino };
    const uint64_t h = tt_fnv1a_64(k, sizeof k);
    bool erased = false;
    {
        tt::SysvScopedLock lk(g_dosattrs_mark_lock);
        if (g_dosattrs_marked_dirs) erased = g_dosattrs_marked_dirs->erase(h) != 0;
    }
    if (erased) __atomic_add_fetch(&g_dosattrs_mark_gen, 1, __ATOMIC_RELEASE);
}
/* Lock-free st_dev -> fs_kind cache: eliminates per-call statfs/fstatfs thrashing across local/no-xattr
 * filesystems and lets attrs_from_stat / attrs_from_stat_fd / dosattrib helpers skip redundant syscalls. */
static constexpr uint8_t FS_KIND_UNKNOWN = 0, FS_KIND_LOCAL = 1, FS_KIND_NO_XATTR = 2, FS_KIND_NET = 3;
alignas(8) static uint64_t g_dev_fs_cache[32];
static_assert(alignof(g_dev_fs_cache) >= 8, "g_dev_fs_cache must be 8-byte aligned");
static inline unsigned dev_fs_slot(dev_t dev)
{
    uint64_t d = (uint64_t)dev;
    return (unsigned)(((d ^ (d >> 12)) * 0x9e3779b97f4a7c15ULL) >> 59);
}
static inline uint8_t dev_fs_get(dev_t dev)
{
    uint64_t d = (uint64_t)dev;
    if (d >= (1ULL << 62)) return FS_KIND_UNKNOWN;
    uint64_t v = __atomic_load_n(&g_dev_fs_cache[dev_fs_slot(dev)], __ATOMIC_RELAXED);
    return (v && (v >> 2) == d) ? (uint8_t)(v & 3u) : FS_KIND_UNKNOWN;
}
static inline void dev_fs_put(dev_t dev, uint8_t kind)
{
    uint64_t d = (uint64_t)dev;
    if (d >= (1ULL << 62) || !kind) return;
    __atomic_store_n(&g_dev_fs_cache[dev_fs_slot(dev)], (d << 2) | (kind & 3u), __ATOMIC_RELAXED);
}
static inline void dev_fs_note_no_xattr(const struct stat *st)
{
    if (st && (S_ISREG(st->st_mode) || S_ISDIR(st->st_mode))) dev_fs_put(st->st_dev, FS_KIND_NO_XATTR);
}
static inline uint8_t fs_type_to_kind(unsigned long t)
{
    return is_no_xattr_fs_type(t) ? FS_KIND_NO_XATTR : (is_net_fs_type(t) ? FS_KIND_NET : FS_KIND_LOCAL);
}
static uint8_t dev_fs_kind_fd(int fd, bool has_dev, dev_t dev)
{
    if (fd < 0) return FS_KIND_UNKNOWN;
    tt::KeepErrno ke;
    if (!has_dev) {
        struct stat st;
        if (fstat(fd, &st) == 0) { dev = st.st_dev; has_dev = true; }
        else if (errno != EOVERFLOW) return FS_KIND_UNKNOWN;
    }
    if (has_dev) {
        uint8_t k = dev_fs_get(dev);
        if (k != FS_KIND_UNKNOWN) return k;
    }
    struct statfs fs;
    if (fstatfs(fd, &fs)) return FS_KIND_UNKNOWN;
    uint8_t k = fs_type_to_kind((unsigned long)fs.f_type);
    if (has_dev) dev_fs_put(dev, k);
    return k;
}
static uint8_t dev_fs_kind_path(const char *path, bool has_dev, dev_t dev)
{
    if (!path || !*path) return FS_KIND_UNKNOWN;
    tt::KeepErrno ke;
    if (!has_dev) {
        struct stat st;
        if (stat(path, &st) == 0) { dev = st.st_dev; has_dev = true; }
        else if (errno != EOVERFLOW) return FS_KIND_UNKNOWN;
    }
    if (has_dev) {
        uint8_t k = dev_fs_get(dev);
        if (k != FS_KIND_UNKNOWN) return k;
    }
    struct statfs fs;
    if (statfs(path, &fs)) return FS_KIND_UNKNOWN;
    uint8_t k = fs_type_to_kind((unsigned long)fs.f_type);
    if (has_dev) dev_fs_put(dev, k);
    return k;
}
bool tt_dev_is_no_xattr(dev_t dev) { return dev_fs_get(dev) == FS_KIND_NO_XATTR; }
void tt_dev_mark_no_xattr(dev_t dev) { dev_fs_put(dev, FS_KIND_NO_XATTR); }
static void dir_mark_dosattrib_fd_dev(int fd, bool has_dev, dev_t dev)
{
    if (dev_fs_kind_fd(fd, has_dev, dev) != FS_KIND_NET) return;
    extern bool tt_fd_path(int fd, std::string *out);
    std::string p;
    if (tt_fd_path(fd, &p)) mark_parent_net_dir(p.c_str());
}
void tt_dir_mark_dosattrib_fd(int fd) { dir_mark_dosattrib_fd_dev(fd, false, 0); }
static void dir_mark_dosattrib_path_dev(const char *path, bool has_dev, dev_t dev)
{
    if (!path || !*path) return;
    if (!strncmp(path, "/proc/self/fd/", 14)) { dir_mark_dosattrib_fd_dev(atoi(path + 14), has_dev, dev); return; }
    if (dev_fs_kind_path(path, has_dev, dev) != FS_KIND_NET) return;
    mark_parent_net_dir(path);
}
void tt_dir_mark_dosattrib(const char *path) { dir_mark_dosattrib_path_dev(path, false, 0); }
void tt_dir_mark_dosattrib_if_has(const char *path)
{
    tt::KeepErrno ke;
    if (dev_fs_kind_path(path, false, 0) != FS_KIND_NET) return;
    if (getxattr(path, TT_DOSATTRIB, nullptr, 0) >= 0) mark_parent_net_dir(path);
}
uint8_t tt_dir_dosattrib_mode(int dirfd)
{
    tt::KeepErrno ke;
    const uint8_t k = dev_fs_kind_fd(dirfd, false, 0);
    if (k == FS_KIND_NO_XATTR) return 1;
    if (k == FS_KIND_NET) return fgetxattr(dirfd, TT_DIR_DOSATTRS_XATTR, nullptr, 0) >= 0 ? 2 : 1;
    return 0;
}
static bool read_dosattrib(const char *path, const struct stat *st, DWORD *out, tt_btime *birth, bool skip_dos_xattr = false, int *no_xattr_out = nullptr)
{
    if (!path) return false;
    tt::KeepErrno ke;
    if (st) {
        if (S_ISLNK(st->st_mode))
            return tt_link_attrs_get(path, st, out);
        /* tt_link_reparse / tt_file_link_stat rewrite symlink st_mode to S_IFREG|S_IFDIR with size=0, blocks=0, mode 0777 */
        if ((st->st_mode & 0777) == 0777 && st->st_size == 0 && st->st_blocks == 0) {
            struct stat ls;
            if (!lstat(path, &ls) && S_ISLNK(ls.st_mode) && ls.st_dev == st->st_dev && ls.st_ino == st->st_ino)
                return tt_link_attrs_get(path, &ls, out);
        }
    } else {
        struct stat ls;
        if (!lstat(path, &ls) && S_ISLNK(ls.st_mode))
            return tt_link_attrs_get(path, &ls, out);
    }
    if (skip_dos_xattr) return false;
    tt_dos_attrib d;
    errno = 0;
    if (!tt_dos_attrib_get(path, &d)) {
        if (no_xattr_out && (errno == ENOTSUP || errno == EOPNOTSUPP || errno == ENOSYS)) *no_xattr_out = 1;
        return false;
    }
    *out = d.attrs & DOSATTRIB_READ;
    tt_dos_created(d, birth);
    return true;
}
/* birth: takes the creation time a program set */
static DWORD attrs_from_stat_fd(int fd, tt_object *o, const struct stat *st, const char *fp_hint, tt_btime *birth = nullptr)
{
    tt::KeepErrno ke;
    bool dir = S_ISDIR(st->st_mode);
    DWORD a = dir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE, stored = 0;
    bool has_dos = false;
    bool skip = !S_ISLNK(st->st_mode) && dev_fs_get(st->st_dev) == FS_KIND_NO_XATTR;
    int no_xattr = 0;
    if (fd >= 0 && (!o || o->u.file.link != TT_FILE_LINK) && !S_ISLNK(st->st_mode)) {
        if (!skip) {
            tt_dos_attrib d;
            errno = 0;
            if (tt_dos_attrib_get(fd, &d)) { has_dos = true; stored = d.attrs & DOSATTRIB_READ; tt_dos_created(d, birth); }
            else if (errno == ENOTSUP || errno == EOPNOTSUPP || errno == ENOSYS) no_xattr = 1;
            else if (errno == EBADF) {
                /* O_PATH fd: fgetxattr returns EBADF, fall back to path lookup */
                tt::Malloc<char> fp(fp_hint ? nullptr : tt_file_path_dup(o));
                has_dos = read_dosattrib(fp_hint ? fp_hint : fp.get(), st, &stored, birth, skip, &no_xattr);
            }
        }
    } else {
        tt::Malloc<char> fp(fp_hint ? nullptr : tt_file_path_dup(o));
        has_dos = read_dosattrib(fp_hint ? fp_hint : fp.get(), st, &stored, birth, skip, &no_xattr);
    }
    if (no_xattr) dev_fs_note_no_xattr(st);
    if (has_dos) a = (dir ? FILE_ATTRIBUTE_DIRECTORY : 0) | stored;
    if (!dir && !(st->st_mode & S_IWUSR)) a |= FILE_ATTRIBUTE_READONLY;
    if (S_ISSOCK(st->st_mode)) a |= 0x400u /* FILE_ATTRIBUTE_REPARSE_POINT */;
    return a ? a : 0x80 /* FILE_ATTRIBUTE_NORMAL */;
}
DWORD tt_file_attrs_from_stat_ex(const struct stat *st, const char *name, const char *full, tt_btime *birth, bool skip_dos_xattr, int *no_xattr_out)
{
    bool dir = S_ISDIR(st->st_mode);
    DWORD a = dir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE, stored;
    bool has_dos = read_dosattrib(full ? full : name, st, &stored, birth, skip_dos_xattr, no_xattr_out);
    if (has_dos) a = (dir ? FILE_ATTRIBUTE_DIRECTORY : 0) | stored;
    if (!dir && !(st->st_mode & S_IWUSR)) a |= FILE_ATTRIBUTE_READONLY;
    if (S_ISSOCK(st->st_mode)) a |= 0x400u /* FILE_ATTRIBUTE_REPARSE_POINT */;
    return a ? a : 0x80 /* FILE_ATTRIBUTE_NORMAL */;
}
__attribute__((no_stack_protector)) DWORD tt_file::attrs_from_stat(const struct stat *st, const char *name, const char *full, tt_btime *birth)   /* (no buffer here; every listed name comes through) */
{
    bool skip = st && !S_ISLNK(st->st_mode) && dev_fs_get(st->st_dev) == FS_KIND_NO_XATTR;
    int no_xattr = 0;
    DWORD r = tt_file_attrs_from_stat_ex(st, name, full, birth, skip, &no_xattr);
    if (no_xattr) dev_fs_note_no_xattr(st);
    return r;
}
static __attribute__((noinline)) uint8_t probe_net_dir_dosattrs(const char *path, size_t dlen)
{
    tt::KeepErrno ke;
    char sbuf[512];
    if (dlen < sizeof sbuf) {
        memcpy(sbuf, path, dlen);
        sbuf[dlen] = 0;
        return getxattr(sbuf, TT_DIR_DOSATTRS_XATTR, nullptr, 0) >= 0 ? 0 : 1;
    }
    tt::Malloc<char> dir((char *)malloc(dlen + 1));
    if (!dir) return 0;   /* fail-open on OOM so xattr check still runs */
    memcpy(dir.get(), path, dlen);
    dir.get()[dlen] = 0;
    return getxattr(dir.get(), TT_DIR_DOSATTRS_XATTR, nullptr, 0) >= 0 ? 0 : 1;
}

extern "C" DWORD tt_file_attrs_from_stat(const struct stat *st, const char *path, tt_btime *birth)
{
    bool skip = false;
    int no_xattr = 0;
    constexpr unsigned DIR_DOS_TLS_SLOTS = 8;
    struct dir_dos_tls { uint64_t hash; size_t len; uint64_t gen; int64_t until; uint8_t skip; };
    static __thread dir_dos_tls tls[DIR_DOS_TLS_SLOTS];
    static __thread uint8_t tls_rr;
    dir_dos_tls *tls_hit = nullptr;
    if (path && st && !S_ISLNK(st->st_mode)) {
        bool rewritten_lnk = false;
        if ((st->st_mode & 0777) == 0777 && st->st_size == 0 && st->st_blocks == 0) {
            struct stat ls;
            rewritten_lnk = lstat(path, &ls) != 0 || S_ISLNK(ls.st_mode);
        }
        if (!rewritten_lnk) {
            uint8_t kind = dev_fs_kind_path(path, true, st->st_dev);
            if (kind == FS_KIND_NO_XATTR) {
                skip = true;
            } else if (kind == FS_KIND_NET) {
                const char *sl = strrchr(path, '/');
                if (sl) {
                    const size_t dlen = sl == path ? 1u : (size_t)(sl - path);
                    const uint64_t dh = tt_fnv1a_64(path, dlen) ^ ((uint64_t)st->st_dev * 0x9e3779b97f4a7c15ULL);
                    const uint64_t gen = __atomic_load_n(&g_dosattrs_mark_gen, __ATOMIC_ACQUIRE);
                    const int64_t now = (int64_t)tt_host_monotonic_100ns();
                    dir_dos_tls *reuse = nullptr;
                    for (unsigned i = 0; i < DIR_DOS_TLS_SLOTS; i++) {
                        if (tls[i].hash == dh && tls[i].len == dlen) {
                            if (tls[i].gen == gen && now <= tls[i].until) {
                                skip = tls[i].skip != 0;
                                tls_hit = &tls[i];
                            } else {
                                reuse = &tls[i];
                            }
                            break;
                        }
                        if (!reuse && (!tls[i].len || tls[i].gen != gen || now > tls[i].until))
                            reuse = &tls[i];
                    }
                    if (!tls_hit) {
                        uint8_t s = probe_net_dir_dosattrs(path, dlen);
                        dir_dos_tls *slot = reuse ? reuse : &tls[tls_rr++ & (DIR_DOS_TLS_SLOTS - 1)];
                        *slot = { dh, dlen, gen, now + 500000 /* 50 ms */, s };
                        skip = s != 0;
                        tls_hit = slot;
                    }
                }
            }
        }
    }
    DWORD r = tt_file_attrs_from_stat_ex(st, path, path, birth, skip, &no_xattr);
    if (no_xattr) {
        dev_fs_note_no_xattr(st);
        if (tls_hit) tls_hit->skip = 1;
    }
    return r;
}

typedef struct { DWORD dwFileAttributes; FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime; DWORD dwVolumeSerialNumber, nFileSizeHigh, nFileSizeLow, nNumberOfLinks, nFileIndexHigh, nFileIndexLow; } BY_HANDLE_FILE_INFORMATION;
static __attribute__((noinline)) WINAPI BOOL get_finfo_via_nt(void *fn, HANDLE h, BY_HANDLE_FILE_INFORMATION *fi)
{
    if (!fi || !tt_mem_writable(fi, sizeof(*fi))) { tt_set_last_error(fi ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER); return FALSE; }
    struct sc_t { IO_STATUS_BLOCK_ io; uint8_t all[128]; uint8_t vol[64]; };
    tt::GuestScratch<sc_t> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    NTSTATUS st = tt_hooked_nt(fn, h, &sc->io, sc->all, sizeof(sc->all), 18 /* FileAllInformation */);
    if (st < 0 && st != (NTSTATUS)0x80000005 /* STATUS_BUFFER_OVERFLOW */) { tt_set_last_nt_error(st); return FALSE; }
    /* FileAllInformation: Basic(0..39: Creation,LastAccess,LastWrite,Change,Attrs), Standard(40..63: Alloc,Eof,Links,Del,Dir), Internal(64..71: Index) */
    uint64_t cr, la, lw, eof, ino; DWORD attrs, links; BYTE is_dir;
    memcpy(&cr, sc->all + 0, 8); memcpy(&la, sc->all + 8, 8); memcpy(&lw, sc->all + 16, 8);
    memcpy(&attrs, sc->all + 32, 4); memcpy(&eof, sc->all + 48, 8); memcpy(&links, sc->all + 56, 4);
    is_dir = sc->all[61]; memcpy(&ino, sc->all + 64, 8);
    if (is_dir) eof = 0;
    DWORD serial = 0;
    static void *s_qvi;
    if (void *qvi = tt_ntdll_export_in_image(&s_qvi, "NtQueryVolumeInformationFile")) {
        NTSTATUS vst = tt_hooked_nt(qvi, h, &sc->io, sc->vol, sizeof(sc->vol), 1 /* FileFsVolumeInformation */);
        if (vst >= 0 || vst == (NTSTATUS)0x80000005) memcpy(&serial, sc->vol + 8, 4);
    }
    BY_HANDLE_FILE_INFORMATION out = {};
    out.dwFileAttributes = attrs;
    out.ftCreationTime = { (DWORD)cr, (DWORD)(cr >> 32) };
    out.ftLastAccessTime = { (DWORD)la, (DWORD)(la >> 32) };
    out.ftLastWriteTime = { (DWORD)lw, (DWORD)(lw >> 32) };
    out.dwVolumeSerialNumber = serial;
    out.nFileSizeHigh = (DWORD)(eof >> 32); out.nFileSizeLow = (DWORD)eof;
    out.nNumberOfLinks = links;
    out.nFileIndexHigh = (DWORD)(ino >> 32); out.nFileIndexLow = (DWORD)ino;
    if (!tt_poke_copy(fi, &out, sizeof out)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetFileInformationByHandle(HANDLE h, BY_HANDLE_FILE_INFORMATION *fi)
{
    static void *s_qif;
    if (void *fn = tt_ntdll_hooked(&s_qif, "NtQueryInformationFile")) return get_finfo_via_nt(fn, h, fi);
    tt::Ref o = file_handle(h); int fd = o ? o->u.file.fd : -1;
    extern bool tt_pipe_is_dir(const tt_object *o);
    if (o && tt_pipe_is_dir(o.get())) {   /* sweep130 pipedir.*: the device itself ("\\\\.\\pipe") fails, a bad buffer raises */
        if (tt_pipe_dir_no_slash_has(o.get())) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        BY_HANDLE_FILE_INFORMATION out{};
        out.dwFileAttributes = FILE_ATTRIBUTE_DIRECTORY;
        out.nNumberOfLinks = 1;
        if (!tt_poke_copy(fi, &out, sizeof out)) { o = tt::Ref(); tt_raise_guest_fault(true); return FALSE; }
        return TRUE;
    }
    if (fd < 0) {
        if (o) {
            extern bool tt_cmapi_has(tt_object *o);
            bool dev = o->u.file.disk || o->u.file.nsi || o->u.file.ksecdd || o->u.file.comm || o->u.file.hid || o->u.file.xusb || tt_cmapi_has(o.get());
            tt_set_last_error(dev ? ERROR_INVALID_FUNCTION : ERROR_INVALID_HANDLE);
        }
        return FALSE;
    }
    struct stat st; tt_btime birth;
    tt::Malloc<char> fp(tt_file_path_dup(o.get()));
    if (tt_stat_birth(fd, "", AT_EMPTY_PATH, &st, &birth)) { tt_set_last_error(tt_path_error(fp, errno)); return FALSE; }
    if (!fi || !tt_mem_writable(fi, sizeof(*fi))) { tt_set_last_error(fi ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD rp = o->u.file.link == TT_FILE_LINK ? tt_file_link_stat(o.get(), &st) : 0;   /* the link itself */
    fi->dwFileAttributes = attrs_from_stat_fd(fd, o.get(), &st, fp, &birth) | rp;
    unix_to_ft(&birth, &fi->ftCreationTime); unix_to_ft(&tt_atime(st, birth), &fi->ftLastAccessTime); unix_to_ft(&tt_mtime(st, birth), &fi->ftLastWriteTime);
    uint64_t sz = S_ISDIR(st.st_mode) ? 0 : (uint64_t)st.st_size;
    fi->dwVolumeSerialNumber = tt_fp::volume_serial(st.st_dev, fd, fp); fi->nFileSizeHigh = (DWORD)(sz >> 32); fi->nFileSizeLow = (DWORD)sz;
    nlink_t nlink = S_ISDIR(st.st_mode) ? (st.st_nlink != 0) : st.st_nlink;   /* NTFS: a directory has one name; 0 once removed */
    fi->nNumberOfLinks = (DWORD)nlink - (nlink && tt_file_delete_pending(o.get(), nlink) ? 1u : 0u);   /* a delete-pending name no longer counts */
    fi->nFileIndexHigh = (DWORD)(st.st_ino >> 32); fi->nFileIndexLow = (DWORD)st.st_ino;
    return TRUE;
}
#if TT_64
static WINAPI __attribute__((noinline, cold)) void file_stamp_ahead_ms(uint64_t t) { tt_kuser_stamp_ahead(t); }
static inline __attribute__((always_inline)) uint64_t file_stamp_ft100_ms(const struct timespec &ts)
{
    uint64_t t = tt_unix_timespec_to_ft100(ts);
    if (__builtin_expect(t > tt_kuser_system_time(), 0)) file_stamp_ahead_ms(t);
    return t;
}
#endif
static WINAPI __attribute__((noinline, cold)) BOOL get_file_time_slow_ms(HANDLE h, FILETIME *c, FILETIME *a, FILETIME *w)
{
    static void *s_qif;
    if (void *fn = tt_ntdll_hooked(&s_qif, "NtQueryInformationFile")) {
        BY_HANDLE_FILE_INFORMATION fi;
        if (!get_finfo_via_nt(fn, h, &fi)) return FALSE;
        if ((c && !tt_mem_writable(c, sizeof(*c))) || (a && !tt_mem_writable(a, sizeof(*a))) || (w && !tt_mem_writable(w, sizeof(*w)))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        if (c) *c = fi.ftCreationTime; if (a) *a = fi.ftLastAccessTime; if (w) *w = fi.ftLastWriteTime;
        return TRUE;
    }
    tt::Ref o = file_handle(h); int fd = o ? o->u.file.fd : -1;
    extern bool tt_pipe_is_dir(const tt_object *o);
    if (o && tt_pipe_is_dir(o.get())) {
        if ((c && !tt_mem_writable(c, sizeof(*c))) || (a && !tt_mem_writable(a, sizeof(*a))) || (w && !tt_mem_writable(w, sizeof(*w)))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        if (c) *c = { 0, 0 }; if (a) *a = { 0, 0 }; if (w) *w = { 0, 0 };
        return TRUE;
    }
    if (fd < 0) {
        if (o) {
            extern bool tt_cmapi_has(tt_object *o);
            bool dev = o->u.file.disk || o->u.file.nsi || o->u.file.ksecdd || o->u.file.comm || o->u.file.hid || o->u.file.xusb || tt_cmapi_has(o.get());
            tt_set_last_error(dev ? ERROR_INVALID_FUNCTION : ERROR_INVALID_HANDLE);
        }
        return FALSE;
    }
    struct stat st; tt_btime birth;
    if (tt_stat_birth(fd, "", AT_EMPTY_PATH, &st, TT_64 && !c ? nullptr : &birth)) {
        tt::Malloc<char> fp(tt_file_path_dup(o.get()));
        tt_set_last_error(tt_path_error(fp, errno));
        return FALSE;
    }
    if ((c && !tt_mem_writable(c, sizeof(*c))) || (a && !tt_mem_writable(a, sizeof(*a))) || (w && !tt_mem_writable(w, sizeof(*w)))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (c) { attrs_from_stat_fd(fd, o.get(), &st, nullptr, &birth); unix_to_ft(&birth, c); }
    if (a) unix_to_ft(&tt_atime(st, birth), a);
    if (w) unix_to_ft(&tt_mtime(st, birth), w);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetFileTime(HANDLE h, FILETIME *c, FILETIME *a, FILETIME *w)
{
#if TT_64
    if (__builtin_expect(__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE) == 0 && !c, 1)) {
        tt::RetireObjPin hold;
        tt_object *o = nullptr;
        {
            tt::NoStop ns;
            o = tt_handle_get_ms(h, TT_OBJ_FILE, nullptr);
            if (__builtin_expect(o != nullptr, 1)) hold.take_locked(o);
        }
        if (__builtin_expect(o != nullptr && o->u.file.fd >= 0 && !o->u.file.pipe, 1)) {
            struct stat st;
            if (__builtin_expect(file_host_fstat_ms(o->u.file.fd, &st) == 0, 1)) {
                if (__builtin_expect((a && !file_buf_writable_fast(a, sizeof(*a), false, nullptr)) ||
                                     (w && !file_buf_writable_fast(w, sizeof(*w), false, nullptr)), 0)) {
                    tt_set_last_error(ERROR_NOACCESS);
                    return FALSE;
                }
                if (a && __builtin_expect(!file_poke_i64((LONGLONG *)a, (LONGLONG)file_stamp_ft100_ms(st.st_atim)), 0)) {
                    tt_set_last_error(ERROR_NOACCESS);
                    return FALSE;
                }
                if (w && __builtin_expect(!file_poke_i64((LONGLONG *)w, (LONGLONG)file_stamp_ft100_ms(st.st_mtim)), 0)) {
                    tt_set_last_error(ERROR_NOACCESS);
                    return FALSE;
                }
                return TRUE;
            }
        }
    }
#endif
    return get_file_time_slow_ms(h, c, a, w);
}
/* NULL, 0, -1 (freeze) and -2 (unfreeze) leave the on-disk time unchanged; < -2 is invalid */
static bool ft_to_ftime_val(int64_t v, tt_ftime *t)
{
    if (v <= 0) { t->tv_sec = 0; t->tv_nsec = UTIME_OMIT; return false; }
    *t = tt_ft100_to_ftime((uint64_t)v);
    return true;
}
static __attribute__((noinline)) WINAPI TT_NOSP NTSTATUS set_ftime_call_nt(void *fn, HANDLE h, void *io, void *fb, ULONG fbsz)
{
    return tt_hooked_nt(fn, h, io, fb, fbsz, 4 /* FileBasicInformation */);
}
static __attribute__((noinline)) WINAPI TT_NOSP BOOL set_ftime_via_nt(void *fn, HANDLE h, const FILETIME *c, const FILETIME *a, const FILETIME *w)
{
    struct fbasic_t { int64_t Creation, LastAccess, LastWrite, Change; DWORD Attributes, Pad; };
    struct sc_t { IO_STATUS_BLOCK_ io; fbasic_t fb; };
    tt::GuestScratch<sc_t> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto put = [](const FILETIME *f) -> int64_t { return f ? (int64_t)(((uint64_t)f->dwHighDateTime << 32) | f->dwLowDateTime) : 0; };
    sc->fb.Creation = put(c); sc->fb.LastAccess = put(a); sc->fb.LastWrite = put(w);
    NTSTATUS st = set_ftime_call_nt(fn, h, &sc->io, &sc->fb, (ULONG)sizeof(fbasic_t));
    if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetFileTime(HANDLE h, const FILETIME *c, const FILETIME *a, const FILETIME *w)
{
    static void *s_sif;
    if (void *fn = tt_ntdll_hooked(&s_sif, "NtSetInformationFile")) return set_ftime_via_nt(fn, h, c, a, w);
    DWORD ha = 0;
    tt::Ref o = file_handle(h, &ha);
    if (!o || o->u.file.fd < 0 || o->u.file.pipe || o->u.file.sock) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    DWORD eff_acc = ha ? ha : o->u.file.access;
    if (!(eff_acc & 0x0100u /* FILE_WRITE_ATTRIBUTES */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    FILETIME fc = {}, fa = {}, fw = {};
    NTSTATUS pst = 0;
    if ((c && !tt_probe_read_val(c, &fc, &pst)) || (a && !tt_probe_read_val(a, &fa, &pst)) || (w && !tt_probe_read_val(w, &fw, &pst))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    int64_t cv = c ? (int64_t)tt_filetime_to_ft100(fc) : 0;
    int64_t av = a ? (int64_t)tt_filetime_to_ft100(fa) : 0;
    int64_t wv = w ? (int64_t)tt_filetime_to_ft100(fw) : 0;
    if (cv < -2 || av < -2 || wv < -2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_ftime ts[2];
    bool any = ft_to_ftime_val(av, &ts[0]) | ft_to_ftime_val(wv, &ts[1]);
    if (any && tt_set_ftimes(o->u.file.fd, nullptr, ts)) {
        int e = errno;
        if (e == EBADF) {
            std::string cur;
            struct stat old_ls;
            bool is_lnk = o->u.file.link == TT_FILE_LINK && !fstat(o->u.file.fd, &old_ls);
            if (tt_handle_name(o.get(), &cur)) {
                if (!tt_set_ftimes(AT_FDCWD, cur.c_str(), ts, o->u.file.link == TT_FILE_LINK ? AT_SYMLINK_NOFOLLOW : 0)) {
                    if (is_lnk) tt_link_mark_refresh_mtime(cur.c_str(), &old_ls);
                    if (cv > 0) tt_fd_created_set(o->u.file.fd, (uint64_t)cv);
                    tt_file_update_time_freeze(o.get(), av, wv);
                    return TRUE;
                }
                e = errno;
            }
        }
        tt_set_last_error(tt_errno_to_win(e));
        return FALSE;
    }
    if (cv > 0) tt_fd_created_set(o->u.file.fd, (uint64_t)cv);
    tt_file_update_time_freeze(o.get(), av, wv);
    return TRUE;
}
static __attribute__((noinline)) WINAPI TT_NOSP BOOL get_finfo_ex_via_nt(void *fn, HANDLE h, int cls, void *buf, DWORD size)
{
    int nt_cls = -1;
    switch (cls) {
    case 0: nt_cls = 4; break;   /* FileBasicInfo */
    case 1: nt_cls = 5; break;   /* FileStandardInfo */
    case 2: nt_cls = 9; break;   /* FileNameInfo */
    case 7: nt_cls = 22; break;  /* FileStreamInfo */
    case 8: nt_cls = 28; break;  /* FileCompressionInfo */
    case 9: nt_cls = 35; break;  /* FileAttributeTagInfo */
    case 18: nt_cls = 59; break; /* FileIdInfo */
    case 24: nt_cls = 48; break; /* FileNormalizedNameInfo */
    default: return -1;
    }
    if (!buf || !tt_mem_writable(buf, size)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    tt::GuestScratch<IO_STATUS_BLOCK_> io;
    if (!io) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    NTSTATUS st = tt_hooked_nt(fn, h, io.get(), buf, size, nt_cls);
    if (st == (NTSTATUS)0x80000005 /* STATUS_BUFFER_OVERFLOW */) { tt_set_last_error(ERROR_MORE_DATA); return FALSE; }
    if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
    if (cls == 7 /* FileStreamInfo */ && io->Information == 0) { tt_set_last_error(38 /* ERROR_HANDLE_EOF */); return FALSE; }
    return TRUE;
}
static __attribute__((noinline)) WINAPI BOOL get_dir_info_via_nt(void *fn, HANDLE h, int cls, void *buf, DWORD size)
{
    if (!buf || !tt_mem_writable(buf, size)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    tt::GuestScratch<IO_STATUS_BLOCK_> io;
    if (!io) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    int nt_cls = (cls == 10 || cls == 11) ? 37 : cls >= 19 ? 60 : 2;
    BOOLEAN restart = (cls == 11 || cls == 15 || cls == 20) ? TRUE : FALSE;
    NTSTATUS st = tt_hooked_nt(fn, h, NULL, NULL, NULL, io.get(), buf, size, nt_cls, FALSE, NULL, restart);
    if (st) { set_file_err(nt_error(st), st); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetFileInformationByHandleEx(HANDLE h, int cls, void *buf, DWORD size)
{
    /* unknown classes and the ones only SetFileInformationByHandle takes: before the handle (Windows) */
    static const bool set_only[25] = { false, false, false, true, true, true, true, false, false, false, false, false, true,
                                       false, false, false, false, false, false, false, false, true, true };
    static const DWORD min_size[25] = { 40, 24, 8, 0, 0, 0, 0, 32 /* Stream */, 16 /* Compression */, 8 /* AttributeTag */,
                                        104 /* IdBothDir */, 104 /* IdBothDirRestart */, 0, 116 /* RemoteProtocol */,
                                        68 /* FullDir */, 68 /* FullDirRestart */, 28 /* Storage */, 4 /* Alignment */, 24 /* IdInfo */,
                                        96 /* IdExtdDir */, 96 /* IdExtdDirRestart */, 0, 0, 4 /* CaseSensitive */, 8 /* NormalizedName */ };
    if (cls < 0 || cls >= 25 || set_only[cls]) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (min_size[cls] && size < min_size[cls]) { tt_set_last_error(ERROR_BAD_LENGTH); return FALSE; }
    static void *s_qif, *s_qdf_nt;
    if (void *fn = tt_ntdll_hooked(&s_qif, "NtQueryInformationFile")) {
        BOOL r = get_finfo_ex_via_nt(fn, h, cls, buf, size);
        if (r != -1) return r;
    }
    if (cls == 10 || cls == 11 || cls == 14 || cls == 15 || cls == 19 || cls == 20) {
        if (void *fn = tt_ntdll_hooked(&s_qdf_nt, "NtQueryDirectoryFile"))
            return get_dir_info_via_nt(fn, h, cls, buf, size);
    }
    tt::Ref o = file_handle(h); int fd = o ? o->u.file.fd : -1;
    if (o && (cls == 10 || cls == 11 || cls == 14 || cls == 15 || cls == 19 || cls == 20)) { /* FileFull/IdBoth/IdExtdDirectory(Restart)Info */
        extern bool tt_pipe_is_dir(const tt_object *o);
        if (o->u.file.pipe && !tt_pipe_is_dir(o.get())) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (fd < 0 && !tt_pipe_is_dir(o.get())) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (!buf || !tt_mem_writable(buf, size)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        if (fd >= 0) {   /* a regular file goes on: NtQueryDirectoryFile looks at the handle's rights first (5), then refuses it (87) */
            struct stat dst;
            if (fstat(fd, &dst) || !(S_ISDIR(dst.st_mode) || (S_ISREG(dst.st_mode) && o->u.file.link != TT_FILE_LINK))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        }
        static void *s_qdf;
        void *qdf = tt_cached_builtin(&s_qdf, "ntdll", "NtQueryDirectoryFile");
        if (!qdf) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
        return get_dir_info_via_nt(qdf, h, cls, buf, size);
    }
    extern bool tt_pipe_file_info(tt_object *o, int cls, void *buf, DWORD size, BOOL *ok);
    BOOL ok = TRUE;
    if (o && o->u.file.pipe) {
        if (min_size[cls] && (!buf || !tt_mem_writable(buf, size))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        if (tt_pipe_file_info(o.get(), cls, buf, size, &ok)) return ok;
    }
    if (fd < 0) {
        if (o) {
            extern bool tt_cmapi_has(tt_object *o);
            bool dev = o->u.file.disk || o->u.file.nsi || o->u.file.ksecdd || o->u.file.comm || o->u.file.hid || o->u.file.xusb || tt_cmapi_has(o.get());
            tt_set_last_error(dev ? ERROR_INVALID_FUNCTION : ERROR_INVALID_HANDLE);
        }
        return FALSE;
    }
    /* a known class with a buffer that is not there: ERROR_NOACCESS */
    if (min_size[cls] && (!buf || !tt_mem_writable(buf, size))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    struct stat st; tt_btime birth;
    DWORD rp = 0;
    if (cls == 0 || cls == 1 || cls == 7 || cls == 8 || cls == 9 || cls == 18) {
        if (tt_stat_birth(fd, "", AT_EMPTY_PATH, &st, cls == 0 ? &birth : nullptr)) {
            tt::Malloc<char> fp(tt_file_path_dup(o.get()));
            tt_set_last_error(tt_path_error(fp, errno));
            return FALSE;
        }
        if (o->u.file.link == TT_FILE_LINK)
            rp = tt_file_link_stat(o.get(), &st);   /* the link itself: REPARSE_POINT + normalized link mode/size */
    }
    if (cls == 0 && size >= 40) {          /* FileBasicInfo */
        uint8_t *b = ((uint8_t*)buf); FILETIME ft;
        tt_wr32_le(b + 32, attrs_from_stat_fd(fd, o.get(), &st, nullptr, &birth) | rp);
        unix_to_ft(&birth, &ft); memcpy(b, &ft, 8); unix_to_ft(&tt_atime(st, birth), &ft); memcpy(b + 8, &ft, 8);
        unix_to_ft(&tt_mtime(st, birth), &ft); memcpy(b + 16, &ft, 8);
        unix_to_ft(&tt_ctime(st, birth), &ft); memcpy(b + 24, &ft, 8);   /* ChangeTime: the inode change time (bug: the write time) */
    } else if (cls == 1 && size >= 24) {   /* FileStandardInfo */
        uint8_t *b = ((uint8_t*)buf);
        nlink_t nlink = S_ISDIR(st.st_mode) ? (st.st_nlink != 0) : st.st_nlink;   /* a removed directory: DeletePending (libuv fs-event) */
        bool dp = tt_file_delete_pending(o.get(), nlink);
        extern int64_t tt_file_allocated(int fd, const struct stat *st); tt_wr64_le(b, (uint64_t)tt_file_allocated(fd, &st));
        tt_wr64_le(b + 8, (uint64_t)(S_ISDIR(st.st_mode) ? 0 : (LONGLONG)st.st_size));   /* a directory has no end of file (NTFS, as fill_standard) */
        tt_wr32_le(b + 16, (DWORD)nlink - (dp && nlink ? 1u : 0u));
        b[20] = dp; b[21] = S_ISDIR(st.st_mode);
    } else if ((cls == 2 || cls == 24) && size >= 8) { /* FileNameInfo / FileNormalizedNameInfo */
        std::string cur;
        const char *use_p = nullptr;
        if (!o->u.file.link) {
            char lpath[64];
            snprintf(lpath, sizeof lpath, "/proc/self/fd/%d", fd);
            if (tt_readlink_str(lpath, cur)) {
                static const char del[] = " (deleted)";
                if (!(cur.size() > sizeof del - 1 &&
                      !memcmp(cur.data() + cur.size() - (sizeof del - 1), del, sizeof del - 1)))
                    use_p = cur.c_str();
            }
        }
        tt::Malloc<char> fp(use_p ? nullptr : tt_file_path_dup(o.get()));
        if (!use_p) use_p = fp.get();
        tt::Malloc<char> wp(use_p ? tt_unix_to_win(use_p) : nullptr);
        if (use_p && !wp) { ok = FALSE; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); }
        else {
            const char *src = wp ? (wp[0] && wp[1] == ':' ? wp.get() + 2 : wp.get()) : "\\";
            size_t slen = strlen(src);
            WCHAR w_sbo[512];
            WCHAR *w = w_sbo;
            WCHAR *w_heap = nullptr;
            int n = -1;
            if (slen <= 512) {
                n = tt_u8_to_u16(src, slen, w_sbo, 512, true);
            } else {
                n = tt_u8_to_u16(src, slen, nullptr, 0, true);
                if (n >= 0 && (size_t)n <= SIZE_MAX / 2) {
                    w_heap = (WCHAR *)malloc((size_t)n * sizeof(WCHAR));
                    w = w_heap;
                    if (!w) n = -1;
                    else if (n) tt_u8_to_u16(src, slen, w, n, true);
                } else {
                    n = -1;
                }
            }
            if (n < 0) { ok = FALSE; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); }
            else {
                size_t l = (size_t)n * 2;
                tt_wr32_le(buf, (DWORD)l);
                if (size < 4 + l) { ok = FALSE; tt_set_last_error(ERROR_MORE_DATA); }
                else if (l) memcpy((uint8_t *)buf + 4, w, l);
            }
            free(w_heap);
        }
    } else if (cls == 9) {                 /* FileAttributeTagInfo: the reparse tag of a link opened as itself or AF_UNIX socket, else 0 */
        tt_wr32_le(buf, attrs_from_stat_fd(fd, o.get(), &st, nullptr) | rp);
        tt_wr32_le((uint8_t *)buf + 4, rp ? tt_file_link_tag(o.get()) : S_ISSOCK(st.st_mode) ? 0x80000023u : 0);
    } else if (cls == 16) {                /* FileStorageInfo */
        static const DWORD si[7] = { 512, 4096, 4096, 4096, 3 /* ALIGNED_DEVICE | PARTITION_ALIGNED_ON_DEVICE */, 0, 0 };
        memcpy(buf, si, sizeof si);
    } else if (cls == 18 && size >= 24) {  /* FileIdInfo */
        tt::Malloc<char> fp(tt_file_path_dup(o.get()));
        memset(buf, 0, 24);
        tt_wr64_le(buf, (uint64_t)tt_fp::volume_serial(st.st_dev, o->u.file.fd, fp));
        tt_wr64_le((uint8_t *)buf + 8, (uint64_t)st.st_ino);
    } else if (cls == 23) {                /* FileCaseSensitiveInfo */
        tt_wr32_le(buf, 0);
    } else if (cls == 7) {                 /* FileStreamInfo: unnamed "::$DATA" (files) + named ADS sidecars (files & dirs) */
        extern bool tt_fd_path(int fd, std::string *out);
        extern bool tt_serialize_file_streams(const char *unix_path, const struct stat *st, void *buf, uint32_t len, uint32_t *written, bool *overflow);
        std::string cur;
        bool have_fd = !o->u.file.link && tt_fd_path(fd, &cur);
        tt::Malloc<char> fp(have_fd ? nullptr : tt_file_path_dup(o.get()));
        const char *use_p = have_fd ? cur.c_str() : fp.get();
        uint32_t written = 0;
        bool overflow = false;
        tt_serialize_file_streams(use_p, &st, buf, size, &written, &overflow);
        if (written == 0 && !overflow) { ok = FALSE; tt_set_last_error(38 /* ERROR_HANDLE_EOF */); }
        else if (overflow) { ok = FALSE; tt_set_last_error(ERROR_MORE_DATA); }
    } else if (cls == 8) {                 /* FileCompressionInfo: LZNT1 where FSCTL_SET_COMPRESSION set the host's flag */
        int fl = 0;
        bool lznt1 = !ioctl(fd, FS_IOC_GETFLAGS, &fl) && (fl & FS_COMPR_FL);
        uint8_t *b = (uint8_t *)buf;
        LONGLONG sz = st.st_size;
        memset(b, 0, 16); memcpy(b, &sz, 8);
        if (lznt1) { b[8] = 2; b[10] = 16; b[11] = 12; b[12] = 12; }   /* format; compression unit, chunk, cluster shifts (NTFS, 4 KiB clusters) */
    } else if (cls == 13) {                /* FileRemoteProtocolInfo: a local file has none */
        ok = FALSE; tt_set_last_error(ERROR_INVALID_PARAMETER);
    } else if (cls == 17) {                /* FileAlignmentInfo: byte alignment */
        tt_wr32_le(buf, 0);
    } else { ok = FALSE; tt_set_last_error(ERROR_NOT_SUPPORTED); }
    return ok;
}
DWORD tt_file::nt_error(NTSTATUS st)
{
    return tt_ntstatus_to_dos_error(st);
}
/* SetFileInformationByHandle: NtSetInformationFile with the matching class (ntdll.cpp). The rename
 * classes take a DOS path, made absolute here: a relative one starts at the current directory. */
static WINAPI BOOL tt_SetFileInformationByHandle(HANDLE h, int cls, void *buf, DWORD size)
{
    struct IOSB { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } io = {};
    int nt;
    switch (cls) {
    case 0: nt = 4; break;    /* FileBasicInfo -> FileBasicInformation */
    case 3: nt = 10; break;   /* FileRenameInfo */
    case 4: nt = 13; break;   /* FileDispositionInfo */
    case 5: nt = 19; break;   /* FileAllocationInfo */
    case 6: nt = 20; break;   /* FileEndOfFileInfo */
    case 12: nt = 43; break;  /* FileIoPriorityHintInfo */
    case 21: nt = 64; break;  /* FileDispositionInfoEx */
    case 22: nt = 65; break;  /* FileRenameInfoEx */
    default: tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (!buf) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    {
        NTSTATUS pst = 0;
        if (size && !tt_probe_read_range(buf, size, &pst)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    NTSTATUS st;
    static void *s_sif;
    void *nt_sif = tt_ntdll_hooked(&s_sif, "NtSetInformationFile");
    if (nt == 10 || nt == 65) {
        /* FILE_RENAME_INFO: flags, RootDirectory at P, FileNameLength at 2P, FileName at 2P+4. The name is an ordinary DOS path up to
         * its NUL, FileNameLength and size do not count (sweep205 rename.*; bug: a length in characters moved the file to half of its
         * path). Every value is read once: another thread may write there, and the memory may end behind the NUL. */
        const size_t P = sizeof(void *), at = 2 * P + 4, min_sz = 2 * P + 8;
        if (size < min_sz) { tt_set_last_error(ERROR_BAD_LENGTH); return FALSE; }   /* sizeof(FILE_RENAME_INFO): 24 x64, 16 i386 (Win11 26100 S131-WO-04) */
        const uint8_t *b = (const uint8_t *)buf;
        uint32_t flags = 0;
        void *root = nullptr;
        uint16_t c = 0;
        std::u16string name;
        bool ok = tt_peek_u32(b, &flags) && tt_peek_ptr(b + P, &root);
        while (ok && name.size() < 0x7FFF && (ok = tt_peek_u16(b + at + name.size() * 2, &c)) && c) name += (char16_t)c;
        if (!ok) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        static void *s_d2n;
        auto d2n = (NTSTATUS (WINAPI *)(const WCHAR *, UNICODE_STRING *, WCHAR **, void *))tt_cached_builtin(&s_d2n, "ntdll", "RtlDosPathNameToNtPathName_U_WithStatus");
        UNICODE_STRING un = {};
        const bool stream = !name.empty() && name[0] == u':';   /* ":x": the new name of the handle's stream, no path (sweep215 setname.-x) */
        if (stream) { un.Buffer = (WCHAR *)name.data(); un.Length = (USHORT)(name.size() * 2); }
        st = name.size() == 0x7FFF ? (NTSTATUS)0xC0000106 /* NAME_TOO_LONG */ : stream ? 0 : d2n((const WCHAR *)name.c_str(), &un, nullptr, nullptr);
        if (st) { set_file_err(nt_error(st), st); return FALSE; }
        /* the counted form. The name is absolute now, so NtSetInformationFile refuses a RootDirectory (87), as on Windows */
        const size_t rsz = at + un.Length + 2;
        tt::GuestScratch<IO_STATUS_BLOCK_> gio;
        uint8_t *ri = (uint8_t *)tt_heap_alloc(rsz, true);
        if (ri) {
            memcpy(ri, &flags, sizeof flags);
            memcpy(ri + P, &root, sizeof root);
            *(DWORD *)(ri + 2 * P) = un.Length;
            memcpy(ri + at, un.Buffer, un.Length);
        }
        if (!stream) tt_heap_free(un.Buffer);
        if (!gio || !ri) { if (ri) tt_heap_free(ri); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        st = nt_sif ? tt_hooked_nt(nt_sif, h, gio.get(), ri, (ULONG)rsz, nt) : tt_nt_set_info_file_internal(h, gio.get(), ri, (ULONG)rsz, nt);
        tt_heap_free(ri);
    } else if (nt_sif) {
        tt::GuestScratch<IO_STATUS_BLOCK_> gio;
        if (!gio) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        st = tt_hooked_nt(nt_sif, h, gio.get(), buf, size, nt);
    } else st = tt_nt_set_info_file_internal(h, &io, buf, size, nt);
    if (st) { set_file_err(nt_error(st), st); return FALSE; }
    return TRUE;
}

/* ------------------------------------------------------------------ pipes (anonymous) */

static WINAPI BOOL tt_CreatePipe(HANDLE *r, HANDLE *w, const void *sa, DWORD sz)
{
    if (!r || !w) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(r, sizeof *r) || !tt_mem_writable(w, sizeof *w)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt_sa_copy own;   /* both ends get the same descriptor */
    if (DWORD e = own.check(sa)) { tt_set_last_error(e); return FALSE; }
    int fds[2];
    if (pipe2(fds, O_CLOEXEC)) { tt_set_last_error(tt_errno_to_win(errno)); return FALSE; }
    tt_object *ro = file_obj(fds[0], NULL), *wo = file_obj(fds[1], NULL);   /* (a NULL one closed its fd) */
    if (!ro || !wo) {
        if (ro) tt_object_release(ro);
        if (wo) tt_object_release(wo);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    extern void tt_pipe_set_anon_size(tt_object *o, DWORD sz);
    if (sz && sz != 4096) { tt_pipe_set_anon_size(ro, sz); tt_pipe_set_anon_size(wo, sz); }
    if (sa && own.own.sd) {   /* attach SD and run write-end DACL check before publishing handles (sweep164: CreatePipe.DACL_empty -> 5) */
        tt_object_created(ro, sa);
        tt_object_created(wo, sa);
        extern DWORD tt_object_access_check(tt_object *o, DWORD desired, bool thread_only, DWORD *granted_out);
        if (DWORD e = tt_object_access_check(wo, 0x00120196u, false, nullptr)) {
            tt_object_release(ro);
            tt_object_release(wo);
            tt_set_last_error(e);
            return FALSE;
        }
    }
    extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
    const uint8_t inh = (sa && own.own.inherit) ? 1u : 0u;
    __atomic_add_fetch(&ro->refs, 1, __ATOMIC_ACQ_REL);
    tt::Ref ro_pin(ro);
    HANDLE rh = tt_handle_alloc_flags_access(ro, inh, 0x00120189u);
    if (!rh) {
        tt_object_release(ro);
        tt_object_release(wo);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    __atomic_add_fetch(&wo->refs, 1, __ATOMIC_ACQ_REL);
    tt::Ref wo_pin(wo);
    HANDLE wh = tt_handle_alloc_flags_access(wo, inh, 0x00120196u);
    if (!wh) {
        tt_handle_close_if(rh, ro);
        tt_object_release(wo);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!tt_poke(r, rh) || !tt_poke(w, wh)) {
        tt_handle_close_if(rh, ro);
        tt_handle_close_if(wh, wo);
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

/* x86-64: through tt_ntb_bridge while ntdll is patched (they may call a program hook on an ntdll export) */
TT_NT_BRIDGE(CreateFileA)
TT_NT_BRIDGE(CreateFileW)
TT_NT_BRIDGE(CreateFile2)
TT_NT_BRIDGE(ReadFile)
TT_NT_BRIDGE(WriteFile)
TT_NT_BRIDGE(ReadFileEx)
TT_NT_BRIDGE(WriteFileEx)
TT_NT_BRIDGE(ReadFileScatter)
TT_NT_BRIDGE(WriteFileGather)
TT_NT_BRIDGE(SetFilePointer)
TT_NT_BRIDGE(SetFilePointerEx)
TT_NT_BRIDGE(GetFileSize)
TT_NT_BRIDGE(GetFileSizeEx)
TT_NT_BRIDGE(GetFileType)
TT_NT_BRIDGE(FlushFileBuffers)
TT_NT_BRIDGE(SetEndOfFile)
TT_NT_BRIDGE(GetFileInformationByHandle)
TT_NT_BRIDGE(GetFileTime)
TT_NT_BRIDGE(SetFileTime)
TT_NT_BRIDGE(GetFileInformationByHandleEx)
TT_NT_BRIDGE(SetFileInformationByHandle)
TT_EXPORTS("kernel32", file, TT_X(GetCompressedFileSizeW), TT_X(GetCompressedFileSizeA), TT_X(GetVolumePathNameW), TT_X(GetVolumePathNameA),
    TT_X(GetVolumeNameForVolumeMountPointA), TT_X(GetVolumeNameForVolumeMountPointW), TT_X(GetStdHandle), TT_X(SetStdHandle),
    TT_XNT(CreateFileA), TT_XNT(CreateFileW), TT_XNT(CreateFile2), TT_XNT(ReadFile), TT_XNT(WriteFile), TT_XNT(ReadFileEx), TT_XNT(WriteFileEx), TT_XNT(ReadFileScatter), TT_XNT(WriteFileGather), TT_X(GetVolumeInformationByHandleW),
    TT_XNT(SetFilePointer), TT_XNT(SetFilePointerEx), TT_XNT(GetFileSize), TT_XNT(GetFileSizeEx), TT_XNT(GetFileType), TT_XNT(FlushFileBuffers),
    TT_XNT(SetEndOfFile), TT_XNT(GetFileInformationByHandle), TT_XNT(GetFileTime), TT_XNT(SetFileTime), TT_XNT(GetFileInformationByHandleEx),
    TT_XNT(SetFileInformationByHandle), TT_X(CreatePipe))
TT_EXPORTS("crypt32", crypt32_file, { "CreateFileU", (void *)tt_CreateFileW })
