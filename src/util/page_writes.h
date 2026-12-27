/* Which pages were written, told by the kernel without a fault that reaches us: a range is registered with an asynchronous
 * write-protecting userfaultfd (UFFD_FEATURE_WP_ASYNC, Linux 6.7), PAGEMAP_SCAN lists the pages written since. System calls only
 * (usable in a fault handler). Used by src/writewatch.cpp and for copy-on-write pages in src/kernel32_vm.cpp. */
#pragma once
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/fs.h>
#include <linux/userfaultfd.h>

namespace tt {
struct page_writes {
    int uffd = -2, pagemap = -1;   /* uffd -2: not tried yet; -1: not supported */

    static int ioctl_eintr(int fd, unsigned long req, void *arg)
    {
        int r;
        do r = ioctl(fd, req, arg); while (r < 0 && errno == EINTR);
        return r;
    }
    /* the caller's lock held */
    bool open_once()
    {
        if (uffd != -2) return uffd >= 0;
        uffd = -1;
        int fd = (int)syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK | UFFD_USER_MODE_ONLY);
        if (fd < 0) return false;
        struct uffdio_api api = {};
        api.api = UFFD_API;
        api.features = UFFD_FEATURE_WP_ASYNC | UFFD_FEATURE_WP_UNPOPULATED;
        int pm;
        do { pm = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC); } while (pm < 0 && errno == EINTR);
        if (ioctl_eintr(fd, UFFDIO_API, &api) || pm < 0) { close(fd); if (pm >= 0) close(pm); return false; }
        /* PAGEMAP_SCAN itself (Linux 6.7): a scan of nothing */
        struct pm_scan_arg a = {};
        a.size = sizeof a;
        if (ioctl_eintr(pm, PAGEMAP_SCAN, &a) < 0) { close(fd); close(pm); return false; }
        uffd = fd; pagemap = pm;
        return true;
    }
    /* from here on the pages of [base, base + size) count as not written */
    bool arm(uintptr_t base, size_t size) const
    {
        struct uffdio_register r = {};
        r.range.start = base; r.range.len = size; r.mode = UFFDIO_REGISTER_MODE_WP;
        return !ioctl_eintr(uffd, UFFDIO_REGISTER, &r) && protect(base, size);
    }
    /* the same for a range that is armed */
    bool protect(uintptr_t base, size_t size) const
    {
        struct uffdio_writeprotect wp = {};
        wp.range.start = base; wp.range.len = size; wp.mode = UFFDIO_WRITEPROTECT_MODE_WP;
        return !ioctl_eintr(uffd, UFFDIO_WRITEPROTECT, &wp);
    }
    void disarm(uintptr_t base, size_t size) const
    {
        struct uffdio_range r = { base, size };
        ioctl_eintr(uffd, UFFDIO_UNREGISTER, &r);
    }
    /* f(lo, hi) for each run of written pages in [lo, hi), in order, until it returns false; false: the kernel did not answer */
    template <class F> bool each_written(uintptr_t lo, uintptr_t hi, F &&f) const
    {
        struct page_region out[64];
        while (lo < hi) {
            struct pm_scan_arg s = {};
            s.size = sizeof s;
            s.start = lo; s.end = hi;
            s.vec = (uintptr_t)out; s.vec_len = 64;
            s.category_mask = s.return_mask = PAGE_IS_WRITTEN;
            long n = ioctl_eintr(pagemap, PAGEMAP_SCAN, &s);
            if (n < 0) return false;
            for (long i = 0; i < n; i++) if (!f((uintptr_t)out[i].start, (uintptr_t)out[i].end)) return true;
            if (s.walk_end <= lo) return false;
            lo = (uintptr_t)s.walk_end;
        }
        return true;
    }
};
} // namespace tt
