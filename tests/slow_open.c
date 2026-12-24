/* LD_PRELOAD (tests/test_actctx_1440.c lock): the file Slow.A.manifest lies on a slow disk. Whoever opens it first to read makes <path>.open
 * and goes on when <path>.go is there; after 3 s without it makes <path>.late first. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static void wait_for_go(const char *path, int flags)
{
    static int once;
    static const char name[] = "/Slow.A.manifest";
    const size_t n = path ? strlen(path) : 0;
    char p[4200];
    struct stat st;
    if ((flags & O_ACCMODE) != O_RDONLY || n < sizeof name || n > 4096 || strcmp(path + n + 1 - sizeof name, name) || __atomic_exchange_n(&once, 1, __ATOMIC_ACQ_REL)) return;
    snprintf(p, sizeof p, "%s.open", path);
    close((int)syscall(SYS_openat, AT_FDCWD, p, O_WRONLY | O_CREAT | O_CLOEXEC, 0600));
    snprintf(p, sizeof p, "%s.go", path);
    for (int i = 0; i < 3000; i++) {
        if (!stat(p, &st)) return;
        nanosleep(&(struct timespec){ 0, 1000000 }, 0);
    }
    snprintf(p, sizeof p, "%s.late", path);
    close((int)syscall(SYS_openat, AT_FDCWD, p, O_WRONLY | O_CREAT | O_CLOEXEC, 0600));
}
#define OPEN(f) int f(const char *path, int flags, ...) { \
    static int (*next)(const char *, int, ...); \
    va_list a; va_start(a, flags); const int mode = va_arg(a, int); va_end(a); \
    if (!next) next = (int (*)(const char *, int, ...))dlsym(RTLD_NEXT, #f); \
    wait_for_go(path, flags); \
    return next(path, flags, mode); }
OPEN(open) OPEN(open64)
