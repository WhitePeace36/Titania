/* LD_PRELOAD for "files.exe syncfail": the disk refuses the changes of a file named tt_syncfail_full (no space left) or
 * tt_syncfail_io (a broken disk) only when they are flushed, as btrfs, a network share or a quota does. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int sync_fd(int fd, const char *name)
{
    char link[64], path[4096] = "";
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    if (readlink(link, path, sizeof path - 1) > 0 && strstr(path, "tt_syncfail_")) {
        errno = strstr(path, "tt_syncfail_full") ? ENOSPC : EIO;
        return -1;
    }
    int (*next)(int) = dlsym(RTLD_NEXT, name);
    return next(fd);
}
int fsync(int fd) { return sync_fd(fd, "fsync"); }
int fdatasync(int fd) { return sync_fd(fd, "fdatasync"); }

/* titania --clone-prefix: a file named tt_copyzero gives its first 5 bytes and then nothing, as files of /proc and some
 * network file systems answer copy_file_range */
ssize_t copy_file_range(int in, off64_t *ioff, int out, off64_t *ooff, size_t n, unsigned flags)
{
    char link[64], path[4096] = "";
    ssize_t (*next)(int, off64_t *, int, off64_t *, size_t, unsigned) = dlsym(RTLD_NEXT, "copy_file_range");
    snprintf(link, sizeof link, "/proc/self/fd/%d", in);
    if (readlink(link, path, sizeof path - 1) > 0 && strstr(path, "tt_copyzero")) {
        if (lseek(in, 0, SEEK_CUR) >= 5) return 0;
        if (n > 5) n = 5;
    }
    return next(in, ioff, out, ooff, n, flags);
}
