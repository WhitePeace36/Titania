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
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/fs.h>
#include <linux/userfaultfd.h>
#include <vector>

namespace {
pthread_mutex_t ww_lock = PTHREAD_MUTEX_INITIALIZER;
int uffd = -2, pagemap = -1;   /* -2: not tried yet; -1: not supported */
struct watch { uintptr_t base; size_t size; };
std::vector<watch> watches;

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
    for (const watch &w : watches)
        if (a >= w.base && a - w.base < w.size && n <= w.size - (a - w.base)) return &w;
    return nullptr;
}
} // namespace

/* a new MEM_WRITE_WATCH reservation: false when write watching is not available */
bool tt_write_watch_add(void *base, size_t size)
{
    tt::ScopedLock l(ww_lock);
    if (!ww_init_locked() || !register_range((uintptr_t)base, size)) return false;
    watches.push_back({ (uintptr_t)base, size });
    return true;
}
void tt_write_watch_remove(void *base)
{
    tt::ScopedLock l(ww_lock);
    for (size_t i = 0; i < watches.size(); i++)
        if (watches[i].base == (uintptr_t)base) { watches.erase(watches.begin() + i); return; }
}
/* pages of a watched range were replaced (decommitted): watch the new mapping, its pages not written */
void tt_write_watch_rearm(void *addr, size_t size)
{
    tt::ScopedLock l(ww_lock);
    if (uffd >= 0 && find_locked((uintptr_t)addr, size)) register_range((uintptr_t)addr, size);
}

static WINAPI UINT tt_GetWriteWatch(DWORD flags, void *base, SIZE_T size, void **addrs, ULONG_PTR *count, ULONG *gran)
{
    if (!count || !gran || !addrs) { tt_set_last_error(998 /* ERROR_NOACCESS */); return ~0u; }
    if ((flags & ~1u /* WRITE_WATCH_FLAG_RESET */) || !size || !*count) { tt_set_last_error(ERROR_INVALID_PARAMETER); return ~0u; }
    uintptr_t a = (uintptr_t)base & ~(uintptr_t)0xFFF, e = ((uintptr_t)base + size + 0xFFF) & ~(uintptr_t)0xFFF;
    tt::ScopedLock l(ww_lock);
    if (uffd < 0 || e <= a || !find_locked(a, e - a)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return ~0u; }
    ULONG_PTR want = *count, got = 0;
    std::vector<struct page_region> out(64);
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
        if (n < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return ~0u; }
        for (long i = 0; i < n && got < want; i++)
            for (uintptr_t p = out[i].start; p < out[i].end && got < want; p += 0x1000) addrs[got++] = (void *)p;
        if (s.walk_end <= at) break;
        at = s.walk_end;
    }
    *count = got;
    *gran = 0x1000;
    return 0;
}
static WINAPI UINT tt_ResetWriteWatch(void *base, SIZE_T size)
{
    if (!size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return ~0u; }
    uintptr_t a = (uintptr_t)base & ~(uintptr_t)0xFFF, e = ((uintptr_t)base + size + 0xFFF) & ~(uintptr_t)0xFFF;
    tt::ScopedLock l(ww_lock);
    if (uffd < 0 || e <= a || !find_locked(a, e - a) || !protect(a, e - a)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return ~0u; }
    return 0;
}

TT_EXPORTS("kernel32", writewatch, TT_X(GetWriteWatch), TT_X(ResetWriteWatch))
