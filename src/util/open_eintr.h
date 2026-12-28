#pragma once
/* EINTR-retrying POSIX open() / openat() wrappers. */
#include <errno.h>
#include <fcntl.h>
#include <sys/types.h>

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
