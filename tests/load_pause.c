/* LD_PRELOAD for test_loader_lock_1440.exe. $LLK_DIR is the folder of the test.
 * fstatvfs of a file with "llk_slow" in its name (the loader asks it for the image it is mapping) stops there once when the file "arm" is in
 * $LLK_DIR: "arm" goes, "reached" comes, and it goes on when "go" is there (4 s at most).
 * A pread of a file "llk_scan/version.dll" behind its headers adds a byte to $LLK_DIR/imports_read. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/statvfs.h>
#include <unistd.h>

static int names(int fd, const char *part)
{
    char link[64], to[4096];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, to, sizeof to - 1);
    if (n <= 0) return 0;
    to[n] = 0;
    return strstr(to, part) != NULL;
}
static const char *in_dir(const char *name, char (*p)[4096])
{
    const char *d = getenv("LLK_DIR");
    snprintf(*p, sizeof *p, "%s/%s", d ? d : "/nonexistent", name);
    return *p;
}
static void make(const char *name, int flags)
{
    char p[4096];
    int fd = open(in_dir(name, &p), O_WRONLY | O_CREAT | O_CLOEXEC | flags, 0600);
    if (fd < 0 || (flags && write(fd, "r", 1) != 1)) abort();
    close(fd);
}
static void pause_here(int fd)
{
    char p[4096];
    const int e = errno;
    if (names(fd, "llk_slow") && !unlink(in_dir("arm", &p))) {
        make("reached", 0);
        for (int i = 0; i < 4000 && access(in_dir("go", &p), F_OK); i++) usleep(1000);
        unlink(p);
    }
    errno = e;
}
static void note_read(int fd, int64_t at)
{
    const int e = errno;
    if (at && names(fd, "llk_scan/version.dll")) make("imports_read", O_APPEND);
    errno = e;
}
int fstatvfs(int fd, struct statvfs *b) { pause_here(fd); return ((int (*)(int, struct statvfs *))dlsym(RTLD_NEXT, "fstatvfs"))(fd, b); }
int fstatvfs64(int fd, struct statvfs64 *b) { pause_here(fd); return ((int (*)(int, struct statvfs64 *))dlsym(RTLD_NEXT, "fstatvfs64"))(fd, b); }
ssize_t pread(int fd, void *b, size_t n, off_t at) { note_read(fd, at); return ((ssize_t (*)(int, void *, size_t, off_t))dlsym(RTLD_NEXT, "pread"))(fd, b, n, at); }
ssize_t pread64(int fd, void *b, size_t n, off64_t at) { note_read(fd, at); return ((ssize_t (*)(int, void *, size_t, off64_t))dlsym(RTLD_NEXT, "pread64"))(fd, b, n, at); }
