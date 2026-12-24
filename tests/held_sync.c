/* LD_PRELOAD for "test_held_files_1440 stages" and "names": prints which staged file of a transaction (.tt_ktm_*) is synced, which gets
 * another name and when the folder "order" is synced; in a folder "nosync" the disk fails, the folder "badfolder" itself cannot be
 * synced, in "slow" the disk waits (the file "syncing" says so) for a file "go", and in "taken" another program takes a new name */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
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
        char *d = strstr(p, "/slow/");
        if (d) {
            strcpy(d, "/slow/syncing");
            close(open(p, O_CREAT | O_WRONLY | O_CLOEXEC, 0600));
            strcpy(d, "/slow/go");
            for (int ms = 0; ms < 20000 && access(p, F_OK); ms++) usleep(1000);
        }
    }
    size_t len = strlen(p);
    if (len > 6 && !strcmp(p + len - 6, "/order")) dprintf(2, "STAGE folder synced %s\n", p);
    if (len > 10 && !strcmp(p + len - 10, "/badfolder")) { errno = EIO; return -1; }
    return (int)syscall(SYS_fsync, fd);
}
int renameat2(int d, const char *from, int e, const char *to, unsigned flags)
{
    if (strstr(from, "/.tt_ktm_")) dprintf(2, "STAGE renamed %s\n", from);
    const char *d2 = strstr(from, "/taken/.tt_ktm_");
    char p[4096];
    if (d2) {   /* another program is quicker, or its file goes */
        int n = (int)(d2 - from) + 7;
        snprintf(p, sizeof p, "%.*sarm", n, from);
        if (!unlink(p)) {
            int fd = open(to, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
            if (fd >= 0 && write(fd, "other", 5) == 5) dprintf(2, "STAGE taken %s\n", to);
            close(fd);
        }
        snprintf(p, sizeof p, "%.*sfree", n, from);
        if (!unlink(p)) unlink(to);
    }
    return (int)syscall(SYS_renameat2, d, from, e, to, flags);
}
