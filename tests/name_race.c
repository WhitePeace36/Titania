/* LD_PRELOAD for test_file_dates_1440.exe race: another program is always between the look at a name and the open that follows. It makes a file named
 * "comes_..." (with "other" in it) just before the first open that would make it, and deletes one named "goes_..." just before its first open. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static void other_program(const char *path, int flags)
{
    static char seen[16][64]; static int n;
    const char *leaf = strrchr(path, '/');
    leaf = leaf ? leaf + 1 : path;
    const int comes = !strncmp(leaf, "comes_", 6) && (flags & O_CREAT), goes = !strncmp(leaf, "goes_", 5);
    if ((!comes && !goes) || n == 16) return;
    for (int i = 0; i < n; i++) if (!strcmp(seen[i], leaf)) return;
    strncpy(seen[n++], leaf, 63);
    if (goes) { unlink(path); return; }
    int fd = (int)syscall(SYS_openat, AT_FDCWD, path, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0 || write(fd, "other", 5) != 5) _exit(99);
    close(fd);
}
#define OPEN(name) \
int name(const char *path, int flags, ...) \
{ \
    va_list a; va_start(a, flags); \
    const int mode = flags & (O_CREAT | __O_TMPFILE) ? va_arg(a, int) : 0; \
    va_end(a); \
    other_program(path, flags); \
    return ((int (*)(const char *, int, ...))dlsym(RTLD_NEXT, #name))(path, flags, mode); \
}
OPEN(open)
OPEN(open64)
