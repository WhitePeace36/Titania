#pragma once
/* readdir() for a listing that has to be complete: null is the end only while errno is 0. A signal (EINTR, a FUSE file system) does not break it off */
#include <dirent.h>
#include <errno.h>
static inline struct dirent *tt_readdir(DIR *d)
{
    struct dirent *e;
    do { errno = 0; e = readdir(d); } while (!e && errno == EINTR);
    return e;
}

#ifdef __cplusplus
#include <fcntl.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <string>

/* Case-insensitive entry lookup in an already-opened directory FD (no symlink traversal, EINTR-safe). */
static inline std::string tt_find_ci_entry_fd(int dir_fd, const std::string &want)
{
    if (dir_fd < 0 || want.empty()) return {};
    int dup_fd = fcntl(dir_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) return {};
    DIR *d = fdopendir(dup_fd);
    if (!d) { close(dup_fd); return {}; }
    rewinddir(d);
    std::string match;
    while (struct dirent *e = tt_readdir(d)) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (!strcasecmp(e->d_name, want.c_str())) {
            match = e->d_name;
            if (match == want) break;
        }
    }
    closedir(d);
    return match;
}
#endif
