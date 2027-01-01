/* H82-DLK-06: map an OFD/flock-locked fd via a freshly reopened /proc/self/fd/<fd> OFD
 * so vma->vm_file never pins the locked open file description past exit_files(). */
#pragma once
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace tt {

static inline void *mmap_unflocked(int fd, size_t len, int prot, off_t off = 0, bool eos_raw = false)
{
    char p[40];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    int oflags = ((prot & PROT_WRITE) ? O_RDWR : O_RDONLY) | O_CLOEXEC;
    int mfd;
    do { mfd = open(p, oflags); } while (mfd < 0 && errno == EINTR);
    int use_fd = mfd >= 0 ? mfd : fd;
#ifdef __x86_64__
    void *m = eos_raw
        ? (void *)syscall(SYS_mmap, (void *)nullptr, len, prot, MAP_SHARED, use_fd, off)
        : mmap(nullptr, len, prot, MAP_SHARED, use_fd, off);
#else
    (void)eos_raw;
    void *m = mmap(nullptr, len, prot, MAP_SHARED, use_fd, off);
#endif
    int e = m == MAP_FAILED ? errno : 0;
    if (mfd >= 0) close(mfd);
    if (m == MAP_FAILED) errno = e;
    return m;
}

} // namespace tt
