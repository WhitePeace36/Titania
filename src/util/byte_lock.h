#pragma once
/* One byte of a file as a lock that the kernel drops with the process (F_OFD_SETLK: it belongs to the open file, so a second
 * open() of the same process conflicts with the first). Never waits. */
#include <errno.h>
#include <fcntl.h>

/* type: F_RDLCK (shared), F_WRLCK, F_UNLCK. False with errno EAGAIN or EACCES: somebody else holds it */
static inline bool tt_byte_lock(int fd, off_t at, short type)
{
    struct flock f = {};
    f.l_type = type; f.l_whence = SEEK_SET; f.l_start = at; f.l_len = 1;
    int r;
    do r = fcntl(fd, F_OFD_SETLK, &f); while (r < 0 && errno == EINTR);
    return r == 0;
}
/* does another open file hold it, shared or not? */
static inline bool tt_byte_held(int fd, off_t at)
{
    struct flock f = {};
    f.l_type = F_WRLCK; f.l_whence = SEEK_SET; f.l_start = at; f.l_len = 1;
    int r;
    do r = fcntl(fd, F_OFD_GETLK, &f); while (r < 0 && errno == EINTR);
    return r == 0 && f.l_type != F_UNLCK;
}
