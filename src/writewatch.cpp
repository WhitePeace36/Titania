/*
 * Write watching: VirtualAlloc(MEM_WRITE_WATCH), GetWriteWatch, ResetWriteWatch. The .NET runtime's
 * garbage collector finds the pages a program wrote during a concurrent collection this way.
 *
 * The kernel tracks the writes: the range is registered with an asynchronous write-protecting
 * userfaultfd (UFFD_FEATURE_WP_ASYNC: a write to a protected page is resolved by the kernel, which
 * marks the page written; no fault reaches us, writes by the kernel itself included), and the
 * PAGEMAP_SCAN ioctl of /proc/self/pagemap reports the written pages and, atomically, protects
 * them again (WRITE_WATCH_FLAG_RESET). Without that support (Linux before 6.7, userfaultfd
 * disabled) MEM_WRITE_WATCH allocations fail with ERROR_NOT_SUPPORTED: callers such as the .NET
 * runtime then work without write watching, never with wrong results.
 *
 * The allocation itself is kernel32.cpp's; it calls tt_write_watch_add/remove/rearm.
 */
#include "titania.h"
#include <fcntl.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/fs.h>
#include <linux/userfaultfd.h>
#include <vector>

namespace {
pthread_mutex_t ww_lock = PTHREAD_MUTEX_INITIALIZER;
int uffd = -2, pagemap = -1;   /* -2: not tried yet; -1: not supported */
struct watch { uintptr_t base; size_t size; };
/* pages, not the heap: tt_write_watch_add runs under kernel32_vm.cpp's mem_lock, which no malloc may happen under
 * (its fault handlers take it; a guarded heap page or glibc's arena lock would end the process or deadlock) */
watch *watches; size_t nwatches, capwatches;

bool ww_init_locked()
{
    if (uffd != -2) return uffd >= 0;
    uffd = -1;
    int fd = (int)syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK | UFFD_USER_MODE_ONLY);
    if (fd < 0) return false;
    struct uffdio_api api = {};
    api.api = UFFD_API;
    api.features = UFFD_FEATURE_WP_ASYNC | UFFD_FEATURE_WP_UNPOPULATED;
    int pm = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
    if (ioctl(fd, UFFDIO_API, &api) || pm < 0) { close(fd); if (pm >= 0) close(pm); return false; }
    /* PAGEMAP_SCAN itself (Linux 6.7): a scan of nothing */
    struct pm_scan_arg a = {};
    a.size = sizeof a;
    if (ioctl(pm, PAGEMAP_SCAN, &a) < 0) { close(fd); close(pm); return false; }
    uffd = fd; pagemap = pm;
    return true;
}
bool protect(uintptr_t base, size_t size)
{
    struct uffdio_writeprotect wp = {};
    wp.range.start = base; wp.range.len = size; wp.mode = UFFDIO_WRITEPROTECT_MODE_WP;
    return !ioctl(uffd, UFFDIO_WRITEPROTECT, &wp);
}
bool register_range(uintptr_t base, size_t size)
{
    struct uffdio_register r = {};
    r.range.start = base; r.range.len = size; r.mode = UFFDIO_REGISTER_MODE_WP;
    return !ioctl(uffd, UFFDIO_REGISTER, &r) && protect(base, size);
}
/* the watch holding [a, a+n), or null */
const watch *find_locked(uintptr_t a, size_t n)
{
    for (size_t i = 0; i < nwatches; i++)
        if (const watch &w = watches[i]; a >= w.base && a - w.base < w.size && n <= w.size - (a - w.base)) return &w;
    return nullptr;
}
} // namespace

/* a new MEM_WRITE_WATCH reservation: false when write watching is not available */
bool tt_write_watch_add(void *base, size_t size)
{
    tt::ScopedLock l(ww_lock);
    if (!ww_init_locked()) return false;
    if (nwatches == capwatches) {
        size_t cap = capwatches ? capwatches * 2 : 4096 / sizeof(watch);
        void *p = mmap(nullptr, cap * sizeof(watch), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return false;
        tt_vm_hide_range(p, cap * sizeof(watch));
        if (watches) {
            memcpy(p, watches, nwatches * sizeof(watch));
            tt_vm_unhide_range(watches, capwatches * sizeof(watch));
            munmap(watches, capwatches * sizeof(watch));
        }
        watches = (watch *)p; capwatches = cap;
    }
    if (!register_range((uintptr_t)base, size)) return false;
    watches[nwatches++] = { (uintptr_t)base, size };
    return true;
}
void tt_write_watch_remove(void *base)
{
    tt::ScopedLock l(ww_lock);
    for (size_t i = 0; i < nwatches; i++)
        if (watches[i].base == (uintptr_t)base) { memmove(&watches[i], &watches[i + 1], (--nwatches - i) * sizeof(watch)); return; }
}
/* pages of a watched range were replaced (decommitted): watch the new mapping, its pages not written */
void tt_write_watch_rearm(void *addr, size_t size)
{
    tt::ScopedLock l(ww_lock);
    if (uffd >= 0 && find_locked((uintptr_t)addr, size)) register_range((uintptr_t)addr, size);
}

static NTSTATUS ww_check_process(HANDLE process)
{
    if (process == (HANDLE)(LONG_PTR)-1) return 0;
    LONG_PTR pv = (LONG_PTR)process;
    if (pv == -2 || pv == -4 || pv == -5 || pv == -6) return (NTSTATUS)0xC0000024; /* STATUS_OBJECT_TYPE_MISMATCH */
    tt::Ref r = tt::handle(process, 0);
    if (!r) return (NTSTATUS)0xC0000008;                               /* STATUS_INVALID_HANDLE */
    if (r->type != TT_OBJ_PROCESS) return (NTSTATUS)0xC0000024;       /* STATUS_OBJECT_TYPE_MISMATCH */
    if (!tt_process_access_ok(process, 0x0008 /* PROCESS_VM_OPERATION */)) return (NTSTATUS)0xC0000022; /* STATUS_ACCESS_DENIED */
    if (!tt_process_is_self(r.get())) return (NTSTATUS)0xC00000BB;    /* STATUS_NOT_SUPPORTED */
    return 0;
}

static bool ww_page_bounds(void *base, SIZE_T size, uintptr_t *lo, uintptr_t *hi)
{
    if (!size) return false;
    uintptr_t raw = (uintptr_t)base;
    if (size > ~(uintptr_t)0 - raw) return false;
    uintptr_t end_raw = raw + size;
    if (end_raw > ~(uintptr_t)0 - 0xFFF) return false;
    uintptr_t a = raw & ~(uintptr_t)0xFFF;
    uintptr_t e = (end_raw + 0xFFF) & ~(uintptr_t)0xFFF;
    if (e <= a) return false;
    *lo = a; *hi = e;
    return true;
}

static WINAPI NTSTATUS tt_NtGetWriteWatch(HANDLE process, ULONG flags, void *base, SIZE_T size,
                                          void **addrs, ULONG_PTR *count, ULONG *gran)
{
    constexpr NTSTATUS ST_ACC_VIOL = (NTSTATUS)0xC0000005, ST_BAD_PARAM = (NTSTATUS)0xC000000D;
    NTSTATUS pst = ST_ACC_VIOL;
    if (!tt_probe_write_range(count, sizeof(ULONG_PTR), &pst)) return pst;
    if (!tt_probe_write_range(gran, sizeof(ULONG), &pst)) return pst;
    if (NTSTATUS st = ww_check_process(process)) return st;
    ULONG_PTR want = 0;
    memcpy(&want, count, sizeof want);
    if ((flags & ~1u /* WRITE_WATCH_FLAG_RESET */) || !size || !want) return ST_BAD_PARAM;
    if (want > SIZE_MAX / sizeof(void *)) return ST_ACC_VIOL;
    if (!tt_probe_write_range(addrs, want * sizeof(void *), &pst)) return pst;
    uintptr_t a = 0, e = 0;
    if (!ww_page_bounds(base, size, &a, &e)) return ST_BAD_PARAM;
    std::vector<struct page_region> out(64);   /* (before ww_lock: mem_lock's holders take it, see watches) */
    tt::ScopedLock l(ww_lock);
    if (uffd < 0 || !find_locked(a, e - a)) return ST_BAD_PARAM;
    ULONG_PTR got = 0;
    uintptr_t at = a;
    while (got < want && at < e) {
        struct pm_scan_arg s = {};
        s.size = sizeof s;
        s.flags = (flags & 1) ? PM_SCAN_WP_MATCHING | PM_SCAN_CHECK_WPASYNC : 0;
        s.start = at; s.end = e;
        s.vec = (uintptr_t)out.data(); s.vec_len = out.size();
        s.max_pages = want - got;
        s.category_mask = PAGE_IS_WRITTEN; s.return_mask = PAGE_IS_WRITTEN;
        long n = ioctl(pagemap, PAGEMAP_SCAN, &s);
        if (n < 0) return ST_BAD_PARAM;
        for (long i = 0; i < n && got < want; i++)
            for (uintptr_t p = out[i].start; p < out[i].end && got < want; p += 0x1000) {
                void *vp = (void *)p;
                memcpy((char *)addrs + got * sizeof(void *), &vp, sizeof vp);
                got++;
            }
        if (s.walk_end <= at) break;
        at = s.walk_end;
    }
    ULONG g = 0x1000;
    memcpy(count, &got, sizeof got);
    memcpy(gran, &g, sizeof g);
    return 0;
}

static WINAPI NTSTATUS tt_NtResetWriteWatch(HANDLE process, void *base, SIZE_T size)
{
    constexpr NTSTATUS ST_BAD_PARAM = (NTSTATUS)0xC000000D;
    if (NTSTATUS st = ww_check_process(process)) return st;
    uintptr_t a = 0, e = 0;
    if (!ww_page_bounds(base, size, &a, &e)) return ST_BAD_PARAM;
    tt::ScopedLock l(ww_lock);
    if (uffd < 0 || !find_locked(a, e - a) || !protect(a, e - a)) return ST_BAD_PARAM;
    return 0;
}

static WINAPI UINT tt_GetWriteWatch(DWORD flags, void *base, SIZE_T size, void **addrs, ULONG_PTR *count, ULONG *gran)
{
    NTSTATUS st = tt_NtGetWriteWatch((HANDLE)(LONG_PTR)-1, flags, base, size, addrs, count, gran);
    if (!st) return 0;
    tt_set_last_error((st == (NTSTATUS)0xC0000005 || st == (NTSTATUS)0x80000001) ? 998 /* ERROR_NOACCESS */ : ERROR_INVALID_PARAMETER);
    return ~0u;
}
static WINAPI UINT tt_ResetWriteWatch(void *base, SIZE_T size)
{
    NTSTATUS st = tt_NtResetWriteWatch((HANDLE)(LONG_PTR)-1, base, size);
    if (!st) return 0;
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return ~0u;
}

TT_EXPORTS("kernel32", writewatch, TT_X(GetWriteWatch), TT_X(ResetWriteWatch))
TT_EXPORTS("ntdll", writewatch_nt,
    TT_X(NtGetWriteWatch), TT_X(NtResetWriteWatch),
    { "ZwGetWriteWatch", (void *)tt_NtGetWriteWatch }, { "ZwResetWriteWatch", (void *)tt_NtResetWriteWatch })
