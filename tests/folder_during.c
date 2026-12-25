/* LD_PRELOAD for test_big_folders_1440.exe (tests/big_folders.sh).
 * Every reading of a folder with "tt_big" in its path adds one byte to the file $TT_DIR_READS. When the tenth name of such a folder X is read and there is a
 *   file X.arm:   that file goes, File_00100.txt and File_00200.txt change places, File_00150.txt becomes Moved_150.txt, Mid.txt is made
 *   file X.break: that file goes, and the reading ends with EIO
 *   file X.next:  its text is a number N. Fresh_N is made when X is opened: X has a new time stamp, ahead of the last tick of the clock. When X has been
 *                 read to its end, X.next goes, Name_N goes and Name_N+1 is made, as another program can do it in that moment. tmpfs gives X the time
 *                 of the deleted file then: the stamp that X had when it was read, if that is of the same tick
 * When a folder X_twin is read, LATE.txt is made in X, where the test has made Late.txt.
 * A folder with "tt_badsync" in its path cannot be synced (EIO), a file with "tt_full" in its path gets no attributes (ENOSPC).
 * When a folder X_flood is read, File_00000.txt in X is renamed there and back more often than the kernel keeps for a watcher; then After_all.txt is made.
 * Syncs, moves and deletions of files go to the file $TT_SYNC_LOG, one line each. */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

static void add(const char *env, const char *text)
{
    const char *to = getenv(env);
    const int e = errno, fd = to ? open(to, O_WRONLY | O_APPEND | O_CLOEXEC) : -1;
    if (fd >= 0) { if (write(fd, text, strlen(text)) < 0) abort(); close(fd); }
    errno = e;
}
static void make(const char *path)
{
    const int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) abort();
    close(fd);
}

static _Thread_local DIR *at;   /* the "tt_big" folder that this thread reads */
static _Thread_local int names;
static _Thread_local char folder[4096];
static const char *in(const char *n) { static _Thread_local char b[2][4400]; static _Thread_local int i; i ^= 1; snprintf(b[i], sizeof b[i], "%s/%s", folder, n); return b[i]; }
static void flood(void)
{
    char most[32] = "";
    const int fd = open("/proc/sys/fs/inotify/max_queued_events", O_RDONLY | O_CLOEXEC);
    if (fd < 0 || read(fd, most, sizeof most - 1) <= 0) abort();
    close(fd);
    const int dfd = open(folder, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) abort();
    int (*real_renameat2)(int, const char *, int, const char *, unsigned) = dlsym(RTLD_NEXT, "renameat2");
    const int m = atoi(most);
    int n = (m < 65536 ? m : 65536) / 2 + 100;
    n += n & 1;   /* even so File_00000.txt and File_00001.txt end in their original places */
    /* Queue File_x.txt once and remove it, then overflow inotify (RENAME_EXCHANGE emits 2 IN_MOVED_TO per call). */
    if (renameat(dfd, "File_00000.txt", dfd, "File_x.txt") || renameat(dfd, "File_x.txt", dfd, "File_00000.txt")) abort();
    if (real_renameat2 && !real_renameat2(dfd, "File_00000.txt", dfd, "File_00001.txt", RENAME_EXCHANGE)) {
        for (int i = 1; i < n; i++)
            if (real_renameat2(dfd, "File_00000.txt", dfd, "File_00001.txt", RENAME_EXCHANGE)) abort();
    } else {
        for (int i = 0; i < n; i++)
            if (renameat(dfd, "File_00000.txt", dfd, "File_x.txt") || renameat(dfd, "File_x.txt", dfd, "File_00000.txt")) abort();
    }
    close(dfd);
    make(in("After_all.txt"));
}
static void step(int opened)
{
    struct stat st;
    char next[4400], n[32] = "", a[64], b[64];
    snprintf(next, sizeof next, "%s.next", folder);
    const int fd = open(next, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    if (read(fd, n, sizeof n - 1) <= 0) abort();
    close(fd);
    if (opened) {   /* (a stamp that somebody has seen is followed by an exact one) */
        snprintf(a, sizeof a, "Fresh_%d", atoi(n));
        if (stat(folder, &st)) abort();
        make(in(a));
        return;
    }
    unlink(next);
    snprintf(a, sizeof a, "Name_%d", atoi(n)); snprintf(b, sizeof b, "Name_%d", atoi(n) + 1);
    if (unlink(in(a))) abort();
    make(in(b));
}
DIR *opendir(const char *name)
{
    DIR *(*next)(const char *) = dlsym(RTLD_NEXT, "opendir");
    DIR *d = next(name);
    const size_t n = strlen(name);
    if (d == at) at = NULL;
    if (!d || !strstr(name, "tt_big")) return d;
    snprintf(folder, sizeof folder, "%s", name);
    if (n > 6 && !strcmp(name + n - 6, "_flood")) { folder[n - 6] = 0; flood(); return d; }
    if (n > 5 && !strcmp(name + n - 5, "_twin")) { folder[n - 5] = 0; make(in("LATE.txt")); return d; }
    add("TT_DIR_READS", "r");
    at = d; names = 0;
    step(1);
    return d;
}
static int ends_here(DIR *d)
{
    if (d != at || ++names != 10) return 0;
    char arm[4400]; snprintf(arm, sizeof arm, "%s.arm", folder);
    if (!unlink(arm)) {
        if (renameat2(AT_FDCWD, in("File_00100.txt"), AT_FDCWD, in("File_00200.txt"), RENAME_EXCHANGE) || rename(in("File_00150.txt"), in("Moved_150.txt"))) abort();
        make(in("Mid.txt"));
    }
    snprintf(arm, sizeof arm, "%s.break", folder);
    if (unlink(arm)) return 0;
    errno = EIO;
    return 1;
}
static void *read_one(DIR *d, const char *name)
{
    void *(*next)(DIR *) = dlsym(RTLD_NEXT, name);
    void *r = ends_here(d) ? NULL : next(d);
    if (!r && d == at) { const int e = errno; step(0); errno = e; }
    return r;
}
struct dirent *readdir(DIR *d) { return read_one(d, "readdir"); }
struct dirent64 *readdir64(DIR *d) { return read_one(d, "readdir64"); }

static int sync_fd(int fd, const char *name)
{
    char link[64], path[4096] = "", line[4200];
    int (*next)(int) = dlsym(RTLD_NEXT, name);
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    if (readlink(link, path, sizeof path - 1) > 0) { snprintf(line, sizeof line, "sync %s\n", path); add("TT_SYNC_LOG", line); }
    const char *end = strrchr(path, '/');
    if (end && !strcmp(end, "/tt_badsync")) { errno = EIO; return -1; }
    return next(fd);
}
int fsetxattr(int fd, const char *name, const void *v, size_t n, int flags)
{
    char link[64], path[4096] = "";
    int (*next)(int, const char *, const void *, size_t, int) = dlsym(RTLD_NEXT, "fsetxattr");
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    if (readlink(link, path, sizeof path - 1) > 0 && strstr(path, "/tt_full/")) { errno = ENOSPC; return -1; }
    return next(fd, name, v, n, flags);
}
int fsync(int fd) { return sync_fd(fd, "fsync"); }
int fdatasync(int fd) { return sync_fd(fd, "fdatasync"); }
static int done(int r, const char *what, const char *path)
{
    char line[4200];
    if (!r && getenv("TT_SYNC_LOG")) { snprintf(line, sizeof line, "%s %s\n", what, path); add("TT_SYNC_LOG", line); }
    return r;
}
int unlink(const char *p) { int (*next)(const char *) = dlsym(RTLD_NEXT, "unlink"); return done(next(p), "unlink", p); }
int rename(const char *a, const char *b) { int (*next)(const char *, const char *) = dlsym(RTLD_NEXT, "rename"); return done(next(a, b), "move", b); }
int renameat2(int f, const char *a, int g, const char *b, unsigned flags)
{
    int (*next)(int, const char *, int, const char *, unsigned) = dlsym(RTLD_NEXT, "renameat2");
    return done(next(f, a, g, b, flags), "move", b);
}
