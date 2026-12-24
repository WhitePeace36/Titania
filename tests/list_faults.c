/* LD_PRELOAD for test_lists_1440.exe: folders and attribute lists that cannot be read to their end, as on a network or FUSE file system.
 * A folder with a file "tt_breaks": reading it fails with EIO at that file. "tt_first" in its path: at the first name. "tt_emfile" and
 * "tt_eacces" in its path: it cannot be opened for a listing. "tt_grows" in the path of a file: its list of attributes has grown each time between the
 * question for its size and the one for its names; "tt_endless": each time. "tt_eintr" in the path of a folder: a signal at every second name. */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/xattr.h>
#include <unistd.h>

#define NEXT(name) __typeof__(name) *next = dlsym(RTLD_NEXT, #name)
static const char *path_of(int fd, char *b, size_t n)
{
    char link[40]; ssize_t r;
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    r = readlink(link, b, n - 1);
    b[r > 0 ? r : 0] = 0;
    return b;
}
DIR *opendir(const char *path)
{
    NEXT(opendir);
    if (strstr(path, "tt_emfile")) { errno = EMFILE; return NULL; }
    if (strstr(path, "tt_eacces")) { errno = EACCES; return NULL; }
    return next(path);
}
#define BREAKS(type, name) \
struct type *name(DIR *d) \
{ \
    NEXT(name); char p[4096]; static int calls; \
    if (strstr(path_of(dirfd(d), p, sizeof p), "tt_eintr") && calls++ & 1) { errno = EINTR; return NULL; } \
    struct type *e = next(d); \
    if (!e || (strcmp(e->d_name, "tt_breaks") && !strstr(path_of(dirfd(d), p, sizeof p), "tt_first"))) return e; \
    errno = EIO; \
    return NULL; \
}
BREAKS(dirent, readdir)
BREAKS(dirent64, readdir64)

static int grown(const char *path, size_t size)
{
    static int calls;
    if (!size || (!strstr(path, "tt_endless") && (!strstr(path, "tt_grows") || calls++ & 1))) return 0;
    errno = ERANGE;
    return 1;
}
ssize_t listxattr(const char *path, char *l, size_t n) { NEXT(listxattr); return grown(path, n) ? -1 : next(path, l, n); }
ssize_t llistxattr(const char *path, char *l, size_t n) { NEXT(llistxattr); return grown(path, n) ? -1 : next(path, l, n); }
ssize_t flistxattr(int fd, char *l, size_t n) { NEXT(flistxattr); char p[4096]; return grown(path_of(fd, p, sizeof p), n) ? -1 : next(fd, l, n); }

/* the second mark of a link in a folder "tt_first" finds no room */
int setxattr(const char *path, const char *name, const void *v, size_t n, int flags)
{
    NEXT(setxattr); static int marks;
    if (!strstr(path, "tt_first") || strncmp(name, "user.titania.reparse.", 21) || ++marks != 2) return next(path, name, v, n, flags);
    errno = ENOSPC;
    return -1;
}
