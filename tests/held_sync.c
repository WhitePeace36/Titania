/* LD_PRELOAD for "test_held_files_1440 stages": prints which staged file of a transaction (.tt_ktm_*) is synced and which gets
 * another name; in a folder "nosync" the disk fails */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
int fsync(int fd)
{
    char l[40], p[4096];
    snprintf(l, sizeof l, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(l, p, sizeof p - 1);
    p[n > 0 ? n : 0] = 0;
    if (strstr(p, "/.tt_ktm_")) {
        dprintf(2, "STAGE synced %s\n", p);
        if (strstr(p, "/nosync/")) { errno = EIO; return -1; }
    }
    return (int)syscall(SYS_fsync, fd);
}
int renameat2(int d, const char *from, int e, const char *to, unsigned flags)
{
    if (strstr(from, "/.tt_ktm_")) dprintf(2, "STAGE renamed %s\n", from);
    return (int)syscall(SYS_renameat2, d, from, e, to, flags);
}
