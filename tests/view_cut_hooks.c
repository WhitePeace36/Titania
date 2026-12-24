/* LD_PRELOAD for test_view_cut_1440.exe: something else happens in the middle of a host call. The test makes "$TT_DURING/<what>.hold"; the next
 * such call, in whatever process, makes it "<what>.in" and stays there:
 *   spawn   a child that has all our descriptors is there for 200 ms, as one before its exec, then the real start follows
 *   start   a program that is being started has not run a line yet: until "start.go" is there, at most 3 s
 *   trunc   a file named "between" is about to be made shorter: until "trunc.go" is there, at most 3 s */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define NEXT(name) ((__typeof__(&name))dlsym(RTLD_NEXT, #name))
static const char *at(char *b, const char *what, const char *state) { snprintf(b, 4096, "%s/%s.%s", getenv("TT_DURING") ?: "/nonexistent", what, state); return b; }
static void stay(const char *what)
{
    char a[4096], b[4096];
    const int e = errno;
    if (!rename(at(a, what, "hold"), at(b, what, "in")))
        for (int ms = 0; ms < 3000 && access(at(b, what, "go"), F_OK); ms++) usleep(1000);
    errno = e;
}
__attribute__((constructor)) static void start(void) { stay("start"); }
static void cuts(int fd)
{
    char l[64], p[4096];
    snprintf(l, sizeof l, "/proc/self/fd/%d", fd);
    const ssize_t n = readlink(l, p, sizeof p - 1);
    if (n > 8 && !strcmp((p[n] = 0, p + n - 8), "/between")) stay("trunc");
}
int ftruncate(int fd, off_t n) { cuts(fd); return NEXT(ftruncate)(fd, n); }
int ftruncate64(int fd, off64_t n) { cuts(fd); return NEXT(ftruncate64)(fd, n); }
int posix_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *fa, const posix_spawnattr_t *sa, char *const argv[], char *const env[])
{
    char a[4096], b[4096];
    if (!access(at(a, "spawn", "hold"), F_OK)) {
        const pid_t c = NEXT(fork)();
        if (!c) { usleep(200000); _exit(0); }
        if (c < 0 || rename(a, at(b, "spawn", "in"))) abort();
        while (waitpid(c, NULL, 0) < 0 && errno == EINTR) { }
    }
    return NEXT(posix_spawn)(pid, path, fa, sa, argv, env);
}
