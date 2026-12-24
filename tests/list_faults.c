/* LD_PRELOAD for test_lists_1440.exe: folders and attribute lists that cannot be read to their end, as on a network or FUSE file system.
 * A folder with a file "tt_breaks": reading it fails with EIO at that file. "tt_first" in its path: at the first name. "tt_emfile" and
 * "tt_eacces" in its path: it cannot be opened for a listing. "tt_grows" in the path of a file: its list of attributes has grown each time between the
 * question for its size and the one for its names; "tt_endless": each time. "tt_eintr" (or $TT_EINTR_IN) in the path of a folder: a signal at every
 * second name. "tt_full" in the path of a file: no write finds room; "tt_unreadable": no read succeeds.
 * $TT_DIE_IN in the path of a file, beside a file "tt_dies": the write ends the process, once. */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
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
/* a server that takes the last data at the close and has no room for it: closing a descriptor that wrote a file with "tt_quota" (or $TT_QUOTA_IN) in its path says
 * EDQUOT (test_file_close_1440, and the same row of test_bits_1440 and test_wininet_1440). With $TT_QUOTA_CUT the data is gone, as it is there */
int close(int fd)
{
    char p[4096]; const int e = errno, mode = fcntl(fd, F_GETFL);
    const char *in = getenv("TT_QUOTA_IN");
    const int full = mode >= 0 && (mode & O_ACCMODE) != O_RDONLY && strstr(path_of(fd, p, sizeof p), in ? in : "tt_quota");
    if (full && getenv("TT_QUOTA_CUT") && ftruncate(fd, 0)) abort();
    errno = e;
    const int r = (int)syscall(SYS_close, fd);
    if (r || !full) return r;
    errno = EDQUOT;
    return -1;
}
/* FUSE with direct_io: a file with "tt_direct" in its path has no shared pages */
void *mmap64(void *at, size_t n, int prot, int flags, int fd, off64_t off)
{
    char p[4096]; const int e = errno;
    if (fd >= 0 && (flags & MAP_TYPE) == MAP_SHARED && strstr(path_of(fd, p, sizeof p), "tt_direct")) { errno = ENODEV; return MAP_FAILED; }
    errno = e;
#ifdef SYS_mmap2
    return (void *)syscall(SYS_mmap2, at, n, prot, flags, fd, (long)(off >> 12));
#else
    return (void *)syscall(SYS_mmap, at, n, prot, flags, fd, off);
#endif
}
void *mmap(void *at, size_t n, int prot, int flags, int fd, off_t off) { return mmap64(at, n, prot, flags, fd, off); }

/* a folder with "tt_far" in its path is on another file system */
int rename(const char *from, const char *to)
{
    NEXT(rename);
    if (!strstr(from, "tt_far") != !strstr(to, "tt_far")) { errno = EXDEV; return -1; }
    return next(from, to);
}

DIR *opendir(const char *path)
{
    NEXT(opendir);
    if (strstr(path, "tt_emfile")) { errno = EMFILE; return NULL; }
    if (strstr(path, "tt_eacces")) { errno = EACCES; return NULL; }
    return next(path);
}
static int signals(const char *path)
{
    const char *in = getenv("TT_EINTR_IN");
    return strstr(path, "tt_eintr") || (in && strstr(path, in));
}
#define BREAKS(type, name) \
struct type *name(DIR *d) \
{ \
    NEXT(name); char p[4096]; static int calls; \
    if (signals(path_of(dirfd(d), p, sizeof p)) && calls++ & 1) { errno = EINTR; return NULL; } \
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

/* a FAT drive whose files are root's: nobody changes the mode of a file in a folder "tt_nochmod" */
int fchmod(int fd, mode_t mode)
{
    NEXT(fchmod); char p[4096];
    if (!strstr(path_of(fd, p, sizeof p), "tt_nochmod")) return next(fd, mode);
    errno = EPERM;
    return -1;
}
/* the second mark of a link in a folder "tt_first" finds no room */
int setxattr(const char *path, const char *name, const void *v, size_t n, int flags)
{
    NEXT(setxattr); static int marks;
    if (!strstr(path, "tt_first") || strncmp(name, "user.titania.reparse.", 21) || ++marks != 2) return next(path, name, v, n, flags);
    errno = ENOSPC;
    return -1;
}

static int fails(int fd, const char *mark, int e) { char p[4096]; if (!strstr(path_of(fd, p, sizeof p), mark)) return 0; errno = e; return 1; }
static void dies(int fd)
{
    char p[4096 + 8]; const char *in = getenv("TT_DIE_IN");
    if (!in || !strstr(path_of(fd, p, 4096), in) || !strrchr(p, '/')) return;
    strcpy(strrchr(p, '/'), "/tt_dies");
    if (!unlink(p)) kill(getpid(), SIGKILL);
}
ssize_t write(int fd, const void *b, size_t n) { NEXT(write); dies(fd); return fails(fd, "tt_full", ENOSPC) ? -1 : next(fd, b, n); }
ssize_t pwrite(int fd, const void *b, size_t n, off_t at) { NEXT(pwrite); return fails(fd, "tt_full", ENOSPC) ? -1 : next(fd, b, n, at); }
ssize_t pwrite64(int fd, const void *b, size_t n, off64_t at) { NEXT(pwrite64); return fails(fd, "tt_full", ENOSPC) ? -1 : next(fd, b, n, at); }
ssize_t read(int fd, void *b, size_t n) { NEXT(read); return fails(fd, "tt_unreadable", EIO) ? -1 : next(fd, b, n); }
ssize_t pread(int fd, void *b, size_t n, off_t at) { NEXT(pread); return fails(fd, "tt_unreadable", EIO) ? -1 : next(fd, b, n, at); }
ssize_t pread64(int fd, void *b, size_t n, off64_t at) { NEXT(pread64); return fails(fd, "tt_unreadable", EIO) ? -1 : next(fd, b, n, at); }
