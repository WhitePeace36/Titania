/* LD_PRELOAD for tests/env_start_1440.sh: a start that ends in the middle, a disk that is full for one file.
 * TT_KILL_AT=TEXT TT_KILL_N=N: SIGKILL just before the Nth time a file with TEXT in its name gets its final name; with
 * TT_KILL_AFTER just after it. TT_FULL: win.ini and system.ini cannot be written (ENOSPC). */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int hit(const char *from)
{
    static int seen;
    const char *at = getenv("TT_KILL_AT"), *n = getenv("TT_KILL_N");
    if (!at || !n || !strstr(from, at) || __atomic_add_fetch(&seen, 1, __ATOMIC_RELAXED) != atoi(n)) return 0;
    if (!getenv("TT_KILL_AFTER")) kill(getpid(), SIGKILL);
    return 1;
}
#define MOVE(name, types, params, args) int name params { \
    int (*next) types = (int (*) types)dlsym(RTLD_NEXT, #name); \
    int k = hit(from), r = next args; \
    if (k) kill(getpid(), SIGKILL); \
    return r; }
MOVE(link, (const char *, const char *), (const char *from, const char *to), (from, to))
MOVE(rename, (const char *, const char *), (const char *from, const char *to), (from, to))
MOVE(linkat, (int, const char *, int, const char *, int), (int a, const char *from, int b, const char *to, int f), (a, from, b, to, f))
MOVE(renameat, (int, const char *, int, const char *), (int a, const char *from, int b, const char *to), (a, from, b, to))

ssize_t write(int fd, const void *b, size_t n)
{
    static const char ini[] = "; for 16-bit app support";
    if (n >= sizeof ini && !memcmp(b, ini, sizeof ini - 1) && getenv("TT_FULL")) { errno = ENOSPC; return -1; }
    ssize_t (*next)(int, const void *, size_t) = (ssize_t (*)(int, const void *, size_t))dlsym(RTLD_NEXT, "write");
    return next(fd, b, n);
}
