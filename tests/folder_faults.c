/* LD_PRELOAD for test_folders_1440.exe. */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/xattr.h>
#include <unistd.h>

/* a file system without attributes of the user: every file below a folder "ttfo-..." of the prefix */
static int without(const char *path)
{
    const char *p = strstr(path, "/drive_c/ttfo-");
    if (p) errno = ENOTSUP;
    return !!p;
}
static int fd_without(int fd)
{
    char link[40], path[4096]; ssize_t n;
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    if ((n = readlink(link, path, sizeof path - 1)) < 0) return 0;
    path[n] = 0;
    return without(path);
}
#define NEXT(name) __typeof__(name) *next = dlsym(RTLD_NEXT, #name)
ssize_t getxattr(const char *p, const char *n, void *v, size_t l) { NEXT(getxattr); return without(p) ? -1 : next(p, n, v, l); }
ssize_t lgetxattr(const char *p, const char *n, void *v, size_t l) { NEXT(lgetxattr); return without(p) ? -1 : next(p, n, v, l); }
ssize_t fgetxattr(int fd, const char *n, void *v, size_t l) { NEXT(fgetxattr); return fd_without(fd) ? -1 : next(fd, n, v, l); }
int setxattr(const char *p, const char *n, const void *v, size_t l, int f) { NEXT(setxattr); return without(p) ? -1 : next(p, n, v, l, f); }
int fsetxattr(int fd, const char *n, const void *v, size_t l, int f) { NEXT(fsetxattr); return fd_without(fd) ? -1 : next(fd, n, v, l, f); }

/* a disk that is full or broken only when a file with "nosync" in its name is synced (NFS, FUSE, quotas) */
int fsync(int fd)
{
    NEXT(fsync); char link[40], path[4096]; ssize_t n;
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    if ((n = readlink(link, path, sizeof path - 1)) < 0) n = 0;
    path[n] = 0;
    if (!strstr(path, "nosync")) return next(fd);
    errno = EIO;
    return -1;
}

/* no free descriptor for the folder of folders.sh unread */
DIR *opendir(const char *path)
{
    NEXT(opendir);
    if (!strstr(path, "/tt_reads_unread")) return next(path);
    errno = EMFILE;
    return NULL;
}
