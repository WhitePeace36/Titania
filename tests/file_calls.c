/* LD_PRELOAD for test_file_sharing_1440.exe: counts the host calls a process makes for files, in the shared file
 * "$TT_FILE_CALLS.<pid>" that the program maps. A rename to a name with "hosterr<N>." in it fails with errno N. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static unsigned own, *calls = &own;
__attribute__((constructor)) static void start(void)
{
    const char *to = getenv("TT_FILE_CALLS");
    char p[4096];
    if (!to) return;
    snprintf(p, sizeof p, "%s.%d", to, (int)getpid());
    int fd = (int)syscall(SYS_openat, AT_FDCWD, p, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0 || ftruncate(fd, 4096)) abort();
    void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) abort();
    calls = m;
    syscall(SYS_close, fd);
}
#define NEXT(name, types) static int (*next) types; if (!next) next = (int (*) types)dlsym(RTLD_NEXT, #name); __atomic_add_fetch(calls, 1, __ATOMIC_RELAXED)
#define OPEN(name) int name(const char *p, int fl, ...) { \
    va_list v; va_start(v, fl); int m = va_arg(v, int); va_end(v); NEXT(name, (const char *, int, int)); return next(p, fl, m); }
#define FCNTL(name) int name(int fd, int cmd, ...) { \
    va_list v; va_start(v, cmd); void *a = va_arg(v, void *); va_end(v); NEXT(name, (int, int, void *)); return next(fd, cmd, a); }
struct stat;
#define STAT(name) int name(const char *p, struct stat *st) { NEXT(name, (const char *, struct stat *)); return next(p, st); }
#define FSTAT(name) int name(int fd, struct stat *st) { NEXT(name, (int, struct stat *)); return next(fd, st); }
OPEN(open) OPEN(open64) FCNTL(fcntl) FCNTL(fcntl64) STAT(stat) STAT(lstat) FSTAT(fstat)
int close(int fd) { NEXT(close, (int)); return next(fd); }
int unlink(const char *p) { NEXT(unlink, (const char *)); return next(p); }
int access(const char *p, int m) { NEXT(access, (const char *, int)); return next(p, m); }

static int planned(const char *to)
{
    const char *e = strstr(to, "hosterr");
    return e ? atoi(e + 7) : 0;
}
int rename(const char *from, const char *to)
{
    if (planned(to)) { errno = planned(to); return -1; }
    NEXT(rename, (const char *, const char *));
    return next(from, to);
}
int renameat2(int d, const char *from, int e, const char *to, unsigned flags)
{
    if (planned(to)) { errno = planned(to); return -1; }
    NEXT(renameat2, (int, const char *, int, const char *, unsigned));
    return next(d, from, e, to, flags);
}
