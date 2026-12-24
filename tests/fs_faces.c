/* LD_PRELOAD for test_file_attrs_1440.exe (tests/file_attrs.sh): folders whose real path has one of these in it answer as another file system does.
 *   tt_fs_ntfs3, tt_fs_exfat, tt_fs_fat32, tt_fs_smb, tt_fs_nfs, tt_fs_fuse: statfs says so. exfat and fat32: a name is found in any case, no links, no
 *                    colons, no extended attributes. fat32: the folder itself has no time stamps, as the root of a FAT disk
 *   tt_fs_nosize:    statvfs knows no size                      tt_fs_big:     statvfs says blocks of 128 KiB
 *   tt_fs_nochmod:   chmod says yes and does nothing (ntfs-3g)
 * Every reading of a folder with "tt_fs_" in its path adds one byte to the file $TT_DIR_READS.
 * statvfs of X does first what the file X.cmd says, one line each, as another program would: "+name" (made), "-name" (deleted), "old>new" (renamed). */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <unistd.h>

#define REAL(f) ((__typeof__(&f))dlsym(RTLD_NEXT, #f))
static const struct { const char *in; unsigned long type; } KINDS[] = { { "tt_fs_ntfs3", 0x7366746e }, { "tt_fs_exfat", 0x2011BAB0 }, { "tt_fs_fat32", 0x4d44 },
    { "tt_fs_smb", 0xFE534D42 }, { "tt_fs_nfs", 0x6969 }, { "tt_fs_fuse", 0x65735546 } };
/* the real path of the entry (its last component may be missing), "" where it is none of ours. errno stays */
static const char *real_of(int fd, const char *path, char *b)
{
    const int e = errno;
    char f[PATH_MAX + 32], dir[PATH_MAX];
    b[0] = 0;
    if (path && *path && (*path == '/' || fd == AT_FDCWD)) snprintf(f, sizeof f, "%s", path);
    else if (path && *path) snprintf(f, sizeof f, "/proc/self/fd/%d/%s", fd, path);
    else snprintf(f, sizeof f, "/proc/self/fd/%d", fd);
    if (!realpath(f, b)) {
        const char *l = strrchr(f, '/');
        b[0] = 0;
        snprintf(dir, sizeof dir, "%.*s", l ? (int)(l - f) : 1, l ? f : ".");   /* (a name alone is in the current folder) */
        if (l != f && realpath(dir, b)) snprintf(b + strlen(b), PATH_MAX - strlen(b), "%s%s", l ? "" : "/", l ? l : f);
        else b[0] = 0;
    }
    errno = e;
    return strstr(b, "tt_fs_") ? b : "";
}
static int is_fat(const char *r) { return strstr(r, "tt_fs_exfat") || strstr(r, "tt_fs_fat32"); }
static int fat_at(int fd, const char *path) { char b[PATH_MAX]; return is_fat(real_of(fd, path, b)); }

static void face(const char *r, void *type, size_t n)
{
    for (size_t i = 0; i < sizeof KINDS / sizeof *KINDS; i++) if (strstr(r, KINDS[i].in)) { unsigned long t = KINDS[i].type; memcpy(type, &t, n); }
}
#define STATFS(name, st) int name(const char *p, struct st *s) { char b[PATH_MAX]; int r = REAL(name)(p, s); if (!r) face(real_of(AT_FDCWD, p, b), &s->f_type, sizeof s->f_type); return r; } \
    int f##name(int fd, struct st *s) { char b[PATH_MAX]; int r = REAL(f##name)(fd, s); if (!r) face(real_of(fd, NULL, b), &s->f_type, sizeof s->f_type); return r; }
STATFS(statfs, statfs)
STATFS(statfs64, statfs64)

static void other_program(const char *dir)
{
    char p[PATH_MAX + 8], line[600], a[PATH_MAX + 600], c[PATH_MAX + 600];
    snprintf(p, sizeof p, "%s.cmd", dir);
    FILE *f = fopen(p, "r");
    if (!f) return;
    unlink(p);
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        char *to = strchr(line, '>');
        if (to) *to++ = 0;
        snprintf(a, sizeof a, "%s/%s", dir, line + !to); snprintf(c, sizeof c, "%s/%s", dir, to ? to : "");
        const int fd = !to && *line == '+' ? open(a, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0644) : -1;
        if (to ? rename(a, c) : *line == '+' ? fd < 0 : unlink(a)) abort();
        if (fd >= 0) close(fd);
    }
    fclose(f);
}
#define STATVFS(name, st) int name(const char *p, struct st *s) { \
        char b[PATH_MAX]; const char *f = real_of(AT_FDCWD, p, b); const int e = errno; \
        if (*f) other_program(f); \
        errno = e; \
        int r = REAL(name)(p, s); \
        if (!r && strstr(f, "tt_fs_nosize")) s->f_blocks = s->f_bfree = s->f_bavail = 0; \
        if (!r && strstr(f, "tt_fs_big")) s->f_bsize = s->f_frsize = 131072; \
        return r; }
STATVFS(statvfs, statvfs)
STATVFS(statvfs64, statvfs64)

/* the name on the disk for a name in another case. 0: there is none */
static int respell(int dirfd, const char *path, char *out)
{
    char b[PATH_MAX];
    if (errno != ENOENT || !is_fat(real_of(dirfd, path, b))) return 0;
    char *leaf = strrchr(b, '/');
    *leaf++ = 0;
    DIR *d = REAL(opendir)(b);
    int found = 0;
    for (struct dirent64 *e; d && !found && (e = REAL(readdir64)(d));) if (!strcasecmp(e->d_name, leaf)) { snprintf(out, PATH_MAX + 300, "%s/%s", b, e->d_name); found = 1; }
    if (d) closedir(d);
    errno = ENOENT;
    return found;
}
static int no_stamps(int fd, const char *path) { char b[PATH_MAX]; const char *f = real_of(fd, path, b); const size_t n = strlen(f); return n > 11 && !strcmp(f + n - 11, "tt_fs_fat32"); }
int statx(int fd, const char *restrict path, int flags, unsigned mask, struct statx *restrict x)
{
    char o[PATH_MAX + 300];
    int r = REAL(statx)(fd, path, flags, mask, x);
    if (r && path && *path && respell(fd, path, o)) r = REAL(statx)(AT_FDCWD, o, flags, mask, x);
    if (!r && S_ISDIR(x->stx_mode) && no_stamps(fd, path)) { memset(&x->stx_mtime, 0, sizeof x->stx_mtime); x->stx_ctime = x->stx_mtime; }
    return r;
}
#ifdef __x86_64__   /* (the i386 runtime asks statx) */
#define STAT(name, st) int name(const char *restrict p, struct st *restrict s) { \
        char o[PATH_MAX + 300]; \
        int r = REAL(name)(p, s); \
        if (r && respell(AT_FDCWD, p, o)) r = REAL(name)(o, s); \
        if (!r && S_ISDIR(s->st_mode) && no_stamps(AT_FDCWD, p)) s->st_mtim.tv_sec = s->st_mtim.tv_nsec = s->st_ctim.tv_sec = s->st_ctim.tv_nsec = 0; \
        return r; }
STAT(stat, stat)
STAT(lstat, stat)
int fstat(int fd, struct stat *s)
{
    int r = REAL(fstat)(fd, s);
    if (!r && S_ISDIR(s->st_mode) && no_stamps(fd, NULL)) s->st_mtim.tv_sec = s->st_mtim.tv_nsec = s->st_ctim.tv_sec = s->st_ctim.tv_nsec = 0;
    return r;
}
#endif

int chmod(const char *p, mode_t m) { char b[PATH_MAX]; return strstr(real_of(AT_FDCWD, p, b), "tt_fs_nochmod") ? 0 : REAL(chmod)(p, m); }
int fchmod(int fd, mode_t m) { char b[PATH_MAX]; return strstr(real_of(fd, NULL, b), "tt_fs_nochmod") ? 0 : REAL(fchmod)(fd, m); }
int link(const char *a, const char *b) { if (fat_at(AT_FDCWD, b)) { errno = EPERM; return -1; } return REAL(link)(a, b); }
int symlink(const char *a, const char *b) { if (fat_at(AT_FDCWD, b)) { errno = EPERM; return -1; } return REAL(symlink)(a, b); }
static int no_name(const char *p) { const char *l = strrchr(p, '/'); if (!strchr(l ? l : p, ':') || !fat_at(AT_FDCWD, p)) return 0; errno = EINVAL; return 1; }
int open(const char *p, int how, ...) { __builtin_va_list v; __builtin_va_start(v, how); const int m = how & (O_CREAT | __O_TMPFILE) ? __builtin_va_arg(v, int) : 0; __builtin_va_end(v); return no_name(p) ? -1 : REAL(open)(p, how, m); }
int open64(const char *p, int how, ...) { __builtin_va_list v; __builtin_va_start(v, how); const int m = how & (O_CREAT | __O_TMPFILE) ? __builtin_va_arg(v, int) : 0; __builtin_va_end(v); return no_name(p) ? -1 : REAL(open64)(p, how, m); }
#define NONE(fd, p) if (fat_at(fd, p)) { errno = ENOTSUP; return -1; }
ssize_t getxattr(const char *p, const char *n, void *v, size_t l) { NONE(AT_FDCWD, p) return REAL(getxattr)(p, n, v, l); }
ssize_t lgetxattr(const char *p, const char *n, void *v, size_t l) { NONE(AT_FDCWD, p) return REAL(lgetxattr)(p, n, v, l); }
ssize_t fgetxattr(int fd, const char *n, void *v, size_t l) { NONE(fd, NULL) return REAL(fgetxattr)(fd, n, v, l); }
int setxattr(const char *p, const char *n, const void *v, size_t l, int f) { NONE(AT_FDCWD, p) return REAL(setxattr)(p, n, v, l, f); }
int fsetxattr(int fd, const char *n, const void *v, size_t l, int f) { NONE(fd, NULL) return REAL(fsetxattr)(fd, n, v, l, f); }

static _Thread_local DIR *fresh;   /* opened, and nothing read of it */
DIR *opendir(const char *p)
{
    char b[PATH_MAX];
    DIR *d = REAL(opendir)(p);
    fresh = d && *real_of(AT_FDCWD, p, b) ? d : NULL;
    return d;
}
static void read_now(DIR *d)
{
    const char *to = getenv("TT_DIR_READS");
    if (d != fresh) return;
    fresh = NULL;
    const int e = errno, fd = to ? REAL(open)(to, O_WRONLY | O_APPEND | O_CLOEXEC) : -1;
    if (fd >= 0) { if (write(fd, "r", 1) < 0) abort(); close(fd); }
    errno = e;
}
struct dirent *readdir(DIR *d) { read_now(d); return REAL(readdir)(d); }
struct dirent64 *readdir64(DIR *d) { read_now(d); return REAL(readdir64)(d); }
