/* LD_PRELOAD for test_curdir_1440.exe race: a thread that has made a folder named "held_1440" the current one of the process stays right behind
 * that system call (the file "in" in the folder tells it) until the file "go" is there. A folder named "full_1440" cannot be opened: no descriptor
 * is left. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>

static int hold(int r)
{
    static const char name[] = "/held_1440";
    const int e = errno;
    char d[PATH_MAX + 4];
    if (!r && getcwd(d, PATH_MAX)) {
        const size_t l = strlen(d);
        if (l >= sizeof name && !strcmp(d + l + 1 - sizeof name, name)) {
            strcpy(d + l, "/in");
            close(open(d, O_WRONLY | O_CREAT | O_CLOEXEC, 0644));
            strcpy(d + l, "/go");
            for (int ms = 0; ms < 10000 && access(d, F_OK); ms++) usleep(1000);
        }
    }
    errno = e;
    return r;
}
int chdir(const char *path) { return hold(((int (*)(const char *))dlsym(RTLD_NEXT, "chdir"))(path)); }
int fchdir(int fd) { return hold(((int (*)(int))dlsym(RTLD_NEXT, "fchdir"))(fd)); }
#define OPEN(name) \
int name(const char *path, int flags, ...) \
{ \
    va_list a; va_start(a, flags); \
    const int mode = flags & (O_CREAT | __O_TMPFILE) ? va_arg(a, int) : 0; \
    va_end(a); \
    const char *leaf = strrchr(path, '/'); \
    if (leaf && !strcmp(leaf, "/full_1440")) { errno = EMFILE; return -1; } \
    return ((int (*)(const char *, int, ...))dlsym(RTLD_NEXT, #name))(path, flags, mode); \
}
OPEN(open)
OPEN(open64)
