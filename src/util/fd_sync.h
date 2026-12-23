#pragma once
/* A file's changes on the disk. */
#include <errno.h>
#include <unistd.h>

/* 0, or the errno of a write the disk refused (EIO, ENOSPC, EDQUOT, EROFS). What cannot be synced has nothing to refuse. */
static inline int tt_fd_sync(int fd, bool data_only)
{
    int r;
    while ((r = data_only ? fdatasync(fd) : fsync(fd)) && errno == EINTR) {}
    return !r || errno == EINVAL || errno == ENOTSUP ? 0 : errno;
}
