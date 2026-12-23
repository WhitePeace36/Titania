/* LD_PRELOAD for tests/disk_full.sh, for *.edb files only: a file system without RENAME_NOREPLACE (9p, NFS, FUSE), and with
 *   TT_NOLINK=1  without hard links too
 *   TT_SMB=1     an SMB share: a file with a lock cannot be opened a second time, an open one cannot be renamed or replaced
 *   TT_SLOW=1    the thread that locks a database waits there, and after each of its next two unlocked mutexes */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>
#define REAL(f) ((__typeof__(&f))real(#f))
static void *real(const char *name) { return dlsym(RTLD_NEXT, name); }
static int smb, slow, locked = -1;
static __thread int waits;
static int (*unlock)(pthread_mutex_t *);
__attribute__((constructor)) static void init(void) { smb = getenv("TT_SMB") != NULL; slow = getenv("TT_SLOW") != NULL; unlock = REAL(pthread_mutex_unlock); }
static int is_open(int fd, const char *path)   /* path NULL: any database */
{
    char l[40], p[4096]; ssize_t n;
    snprintf(l, sizeof l, "/proc/self/fd/%d", fd);
    if ((n = readlink(l, p, sizeof p - 1)) < 0) return 0;
    p[n] = 0;
    return path ? !strcmp(p, path) : strstr(p, ".edb") != NULL;
}
static int busy(const char *path)
{
    for (int fd = 0; fd < 1024; fd++) if (is_open(fd, path)) return 1;
    return 0;
}
int renameat2(int d, const char *from, int e, const char *to, unsigned flags)
{
    if (flags && strstr(from, ".edb.tt-tmp.")) { errno = EINVAL; return -1; }
    return (int)syscall(SYS_renameat2, d, from, e, to, flags);
}
int rename(const char *from, const char *to)
{
    if (smb && strstr(from, ".edb.tt-tmp.") && (busy(from) || busy(to))) { errno = EACCES; return -1; }
    return (int)syscall(SYS_renameat2, -100, from, -100, to, 0);
}
int link(const char *from, const char *to)
{
    if (getenv("TT_NOLINK") && strstr(from, ".edb.tt-tmp.")) { errno = EPERM; return -1; }
    return (int)syscall(SYS_linkat, -100, from, -100, to, 0);
}
int flock(int fd, int op)
{
    int r = (int)syscall(SYS_flock, fd, op);
    if ((smb || slow) && !r && is_open(fd, NULL)) {
        if (smb) locked = op & LOCK_UN ? -1 : fd;
        else if (!(op & LOCK_UN)) { usleep(60000); waits = 2; }
    }
    return r;
}
int pthread_mutex_unlock(pthread_mutex_t *m)
{
    int r = (unlock ? unlock : REAL(pthread_mutex_unlock))(m);
    if (waits) { waits--; usleep(60000); }
    return r;
}
#define OPEN(name) int name(const char *path, int flags, ...) \
{ \
    va_list a; int mode; va_start(a, flags); mode = va_arg(a, int); va_end(a); \
    if (smb && locked >= 0 && is_open(locked, path)) { errno = EACCES; return -1; } \
    return REAL(name)(path, flags, mode); \
}
OPEN(open)
OPEN(open64)
int fstatfs(int fd, struct statfs *s) { int r = REAL(fstatfs)(fd, s); if (smb && !r && is_open(fd, NULL)) s->f_type = 0xFF534D42; return r; }
int fstatfs64(int fd, struct statfs64 *s) { int r = REAL(fstatfs64)(fd, s); if (smb && !r && is_open(fd, NULL)) s->f_type = 0xFF534D42; return r; }
