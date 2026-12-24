/* LD_PRELOAD helper for test_file_ops_1440.exe (FSR-5): fakes SMB/NFS/FAT32 statfs on tt_fs_* folders
 * and appends 1 byte to $TT_XATTR_COUNT on each getxattr/lgetxattr/fgetxattr of user.DOSATTRIB inside them. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <unistd.h>

#define REAL(f) ((__typeof__(&f))dlsym(RTLD_NEXT, #f))
static const struct { const char *in; unsigned long type; } KINDS[] = {
    { "tt_fs_smb", 0xFE534D42u }, { "tt_fs_nfs", 0x6969u }, { "tt_fs_fat32", 0x4d44u }
};

static const char *real_of(int fd, const char *path, char *b)
{
    const int e = errno;
    char f[PATH_MAX + 32];
    b[0] = 0;
    if (path && *path && (*path == '/' || fd == AT_FDCWD)) snprintf(f, sizeof f, "%s", path);
    else if (path && *path) snprintf(f, sizeof f, "/proc/self/fd/%d/%s", fd, path);
    else snprintf(f, sizeof f, "/proc/self/fd/%d", fd);
    if (!realpath(f, b)) {
        const char *l = strrchr(f, '/');
        char dir[PATH_MAX];
        b[0] = 0;
        snprintf(dir, sizeof dir, "%.*s", l ? (int)(l - f) : 1, l ? f : ".");
        if (l != f && realpath(dir, b)) snprintf(b + strlen(b), PATH_MAX - strlen(b), "%s%s", l ? "" : "/", l ? l : f);
        else b[0] = 0;
    }
    errno = e;
    return strstr(b, "tt_fs_") ? b : "";
}
static void face(const char *r, void *type, size_t n)
{
    for (size_t i = 0; i < sizeof KINDS / sizeof *KINDS; i++)
        if (strstr(r, KINDS[i].in)) { unsigned long t = KINDS[i].type; memcpy(type, &t, n); }
}
#define STATFS(name, st) \
    int name(const char *p, struct st *s) { char b[PATH_MAX]; int r = REAL(name)(p, s); if (!r) face(real_of(AT_FDCWD, p, b), &s->f_type, sizeof s->f_type); return r; } \
    int f##name(int fd, struct st *s) { char b[PATH_MAX]; int r = REAL(f##name)(fd, s); if (!r) face(real_of(fd, NULL, b), &s->f_type, sizeof s->f_type); return r; }
STATFS(statfs, statfs)
STATFS(statfs64, statfs64)

static void note_dosattrib(const char *r, const char *name)
{
    if (!*r || !name || strcmp(name, "user.DOSATTRIB") != 0) return;
    const char *to = getenv("TT_XATTR_COUNT");
    if (!to || !*to) return;
    const int e = errno;
    int fd = open(to, O_WRONLY | O_APPEND | O_CLOEXEC);
    if (fd >= 0) { if (write(fd, "x", 1) < 0) {} close(fd); }
    errno = e;
}
ssize_t getxattr(const char *p, const char *n, void *v, size_t l)
{
    char b[PATH_MAX]; const char *r = real_of(AT_FDCWD, p, b);
    note_dosattrib(r, n);
    if (strstr(r, "tt_fs_fat32")) { errno = ENOTSUP; return -1; }
    return REAL(getxattr)(p, n, v, l);
}
ssize_t lgetxattr(const char *p, const char *n, void *v, size_t l)
{
    char b[PATH_MAX]; const char *r = real_of(AT_FDCWD, p, b);
    note_dosattrib(r, n);
    if (strstr(r, "tt_fs_fat32")) { errno = ENOTSUP; return -1; }
    return REAL(lgetxattr)(p, n, v, l);
}
ssize_t fgetxattr(int fd, const char *n, void *v, size_t l)
{
    char b[PATH_MAX]; const char *r = real_of(fd, NULL, b);
    note_dosattrib(r, n);
    if (strstr(r, "tt_fs_fat32")) { errno = ENOTSUP; return -1; }
    return REAL(fgetxattr)(fd, n, v, l);
}
int setxattr(const char *p, const char *n, const void *v, size_t l, int f)
{
    char b[PATH_MAX]; if (strstr(real_of(AT_FDCWD, p, b), "tt_fs_fat32")) { errno = ENOTSUP; return -1; }
    return REAL(setxattr)(p, n, v, l, f);
}
int fsetxattr(int fd, const char *n, const void *v, size_t l, int f)
{
    char b[PATH_MAX]; if (strstr(real_of(fd, NULL, b), "tt_fs_fat32")) { errno = ENOTSUP; return -1; }
    return REAL(fsetxattr)(fd, n, v, l, f);
}
