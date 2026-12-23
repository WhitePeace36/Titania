/* LD_PRELOAD for tests/disk_full.sh: a file system without RENAME_NOREPLACE (9p, NFS, FUSE); with TT_NOLINK=1 without hard links too */
#define _GNU_SOURCE
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
int renameat2(int d, const char *from, int e, const char *to, unsigned flags)
{
    if (flags && strstr(from, ".edb.tt-tmp.")) { errno = EINVAL; return -1; }
    return (int)syscall(SYS_renameat2, d, from, e, to, flags);
}
int link(const char *from, const char *to)
{
    if (getenv("TT_NOLINK") && strstr(from, ".edb.tt-tmp.")) { errno = EPERM; return -1; }
    return (int)syscall(SYS_linkat, -100, from, -100, to, 0);
}
