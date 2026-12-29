#pragma once
/* EINTR-retrying POSIX open() / openat() / ftruncate() wrappers. */
#include <errno.h>
#include <fcntl.h>
#include <sys/types.h>
#include <unistd.h>

static inline int tt_open_eintr(const char *path, int flags, mode_t mode = 0)
{
    int fd;
    do { fd = ::open(path, flags, mode); } while (fd < 0 && errno == EINTR);
    return fd;
}

static inline int tt_openat_eintr(int dirfd, const char *path, int flags, mode_t mode = 0)
{
    int fd;
    do { fd = ::openat(dirfd, path, flags, mode); } while (fd < 0 && errno == EINTR);
    return fd;
}

static inline int tt_ftruncate_eintr(int fd, off_t len)
{
    int r;
    do { r = ::ftruncate(fd, len); } while (r < 0 && errno == EINTR);
    return r;
}
