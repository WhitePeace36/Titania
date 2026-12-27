/*
 * Temporary files "<name><tag><pid>-<n>[.tmp]" that a process left when it was killed between writing one and giving it its final
 * name. Removing one that is being written after all (its process is in another container) does no harm: the writer's rename or link
 * fails, and it tries again at the next start.
 */
#ifndef TT_STALE_TEMP_H
#define TT_STALE_TEMP_H

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

/* in dirfd: those whose process is gone, or had this process's id. Not while this process writes files with this tag there */
static inline void tt_stale_temps_remove(int dirfd, const char *tag)
{
    int fd;
    do { fd = openat(dirfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    DIR *d = fd >= 0 ? fdopendir(fd) : nullptr;
    if (!d) { if (fd >= 0) close(fd); return; }
    while (struct dirent *e = readdir(d)) {
        const char *t = nullptr;
        for (const char *p = e->d_name; (p = strstr(p, tag)); p++) t = p;   /* the last one */
        int pid, end = 0;
        unsigned long long n;
        if (!t || sscanf(t + strlen(tag), "%d-%llu%n", &pid, &n, &end) != 2 || pid <= 0) continue;
        const char *rest = t + strlen(tag) + end;
        if (*rest && strcmp(rest, ".tmp")) continue;
        if (pid == getpid() || (kill(pid, 0) && errno == ESRCH)) unlinkat(dirfd, e->d_name, 0);
    }
    closedir(d);
}

#endif
