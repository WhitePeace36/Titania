/* LD_PRELOAD for tests/registry_save.sh: one failing host file operation in one process. REGFAULT=<op>:<end of the path>[:<errno>],
 * in force while the file $REGFAULT_ON exists:
 *   o  open/fopen fails with errno        r  pread fails with errno
 *   k  the process is killed right after a write to the file
 *   s  fsync and fdatasync of the file fail with errno
 *   i  as s, and (also without $REGFAULT_ON) every change log has the same inode number: ext4 and XFS give a new file the number of
 *      one that is gone
 *   f  flock of the file fails with errno
 *   n  as on NFS: no exclusive flock of the file through a descriptor open for reading only (EBADF)
 *   x  from the first flock of the file on, the process has no free descriptor
 *   p  a rename of the file waits until $REGFAULT_ON is gone ($REGFAULT_ON.hit appears when it starts to) */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

static char op, path[256], on[4096];
static int err;
__attribute__((constructor)) static void init(void)
{
    const char *f = getenv("REGFAULT"), *o = getenv("REGFAULT_ON");
    if (!f || !o || sscanf(f, "%c:%255[^:]:%d", &op, path, &err) < 2 || (strchr("orfsi", op) && err <= 0)) abort();   /* a fault that cannot happen would pass */
    snprintf(on, sizeof on, "%s", o);
    unsetenv("LD_PRELOAD");   /* this process only, not the services it starts */
}
static int hit(char o, const char *p)
{
    size_t n = p ? strlen(p) : 0, l = strlen(path);
    int e = errno, r = o == op && n >= l && !strcmp(p + n - l, path) && !access(on, F_OK);
    errno = e;
    return r;
}
static int hit_fd(char o, int fd)
{
    char l[32], p[4096];
    if (o != op) return 0;
    snprintf(l, sizeof l, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(l, p, sizeof p - 1);
    if (n < 0) return 0;
    p[n] = 0;
    return hit(o, p);
}
#define NEXT(name) __extension__ ({ static __typeof__(name) *f; if (!f) *(void **)&f = dlsym(RTLD_NEXT, #name); f; })
#define OPEN(name) \
int name(const char *p, int flags, ...) \
{ \
    va_list a; va_start(a, flags); \
    mode_t m = flags & (O_CREAT | __O_TMPFILE) ? va_arg(a, mode_t) : 0; \
    va_end(a); \
    if (hit('o', p)) { errno = err; return -1; } \
    return NEXT(name)(p, flags, m); \
}
OPEN(open)
OPEN(open64)
FILE *fopen(const char *p, const char *m) { if (hit('o', p)) { errno = err; return NULL; } return NEXT(fopen)(p, m); }
FILE *fopen64(const char *p, const char *m) { if (hit('o', p)) { errno = err; return NULL; } return NEXT(fopen64)(p, m); }
ssize_t pread(int fd, void *b, size_t n, off_t o) { if (hit_fd('r', fd)) { errno = err; return -1; } return NEXT(pread)(fd, b, n, o); }
ssize_t pread64(int fd, void *b, size_t n, off64_t o) { if (hit_fd('r', fd)) { errno = err; return -1; } return NEXT(pread64)(fd, b, n, o); }
ssize_t write(int fd, const void *b, size_t n)
{
    ssize_t r = NEXT(write)(fd, b, n);
    if (hit_fd('k', fd)) kill(getpid(), SIGKILL);
    return r;
}
static int no_sync(int fd) { return hit_fd('s', fd) || hit_fd('i', fd); }
int fsync(int fd) { if (no_sync(fd)) { errno = err; return -1; } return NEXT(fsync)(fd); }
int fdatasync(int fd) { if (no_sync(fd)) { errno = err; return -1; } return NEXT(fdatasync)(fd); }
static int one_number(const char *p) { size_t n = strlen(p); return op == 'i' && n > 8 && !strcmp(p + n - 8, ".reg.log"); }
static int one_number_fd(int fd)
{
    char l[32], p[4096];
    if (op != 'i') return 0;
    snprintf(l, sizeof l, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(l, p, sizeof p - 1);
    if (n < 0) return 0;
    p[n] = 0;
    return one_number(p);
}
#define STAT(name, type) \
int name(const char *p, struct type *s) { int r = NEXT(name)(p, s); if (!r && one_number(p)) s->st_ino = 1440; return r; } \
int f##name(int fd, struct type *s) { int r = NEXT(f##name)(fd, s); if (!r && one_number_fd(fd)) s->st_ino = 1440; return r; }
STAT(stat, stat)
STAT(stat64, stat64)
int flock(int fd, int how)
{
    if (hit_fd('f', fd)) { errno = err; return -1; }
    if (hit_fd('n', fd) && (how & LOCK_EX) && (fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY) { errno = EBADF; return -1; }
    if (hit_fd('x', fd)) {
        struct rlimit l;
        getrlimit(RLIMIT_NOFILE, &l);
        if (l.rlim_max > 1024) l.rlim_max = 1024;   /* (fewer to use up) */
        l.rlim_cur = l.rlim_max;
        setrlimit(RLIMIT_NOFILE, &l);
        while (dup(fd) >= 0) {}
        if (errno != EMFILE) abort();
    }
    return NEXT(flock)(fd, how);
}
int rename(const char *a, const char *b)
{
    if (hit('p', a)) {
        char h[4200];
        snprintf(h, sizeof h, "%s.hit", on);
        close(NEXT(open)(h, O_CREAT | O_WRONLY | O_CLOEXEC, 0600));
        while (!access(on, F_OK)) usleep(5000);
    }
    return NEXT(rename)(a, b);
}
