/*
 * Hardened FD-based recursive POSIX directory removal and tree-size walkers.
 * Uses open(O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC) + fdopendir +
 * fstatat(AT_SYMLINK_NOFOLLOW) + openat(O_NOFOLLOW|O_DIRECTORY|O_CLOEXEC) +
 * unlinkat with a strict depth cap to eliminate lstat->opendir symlink-swap
 * TOCTOU races and unbounded recursion.
 */
#ifndef TT_DIR_RM_H
#define TT_DIR_RM_H

#include "readdir.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static inline void tt_dir_remove_contents_fd(int dirfd, int depth = 0, int max_depth = 32)
{
    if (dirfd < 0 || depth > max_depth) {
        if (dirfd >= 0) close(dirfd);
        return;
    }
    DIR *d = fdopendir(dirfd);
    if (!d) { close(dirfd); return; }
    struct dirent *de;
    while ((de = tt_readdir(d)) != nullptr) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        struct stat st;
        if (fstatat(dirfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            int sub;
            do {
                sub = openat(dirfd, de->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            } while (sub < 0 && errno == EINTR);
            if (sub >= 0) {
                tt_dir_remove_contents_fd(sub, depth + 1, max_depth);
                unlinkat(dirfd, de->d_name, AT_REMOVEDIR);
            }
        } else {
            unlinkat(dirfd, de->d_name, 0);
        }
    }
    closedir(d); /* also closes dirfd */
}

static inline void tt_dir_remove_contents(const char *path, int max_depth = 32)
{
    if (!path || !*path) return;
    int fd;
    do {
        fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd >= 0) tt_dir_remove_contents_fd(fd, 0, max_depth);
}

static inline void tt_dir_remove_tree(const char *path, int max_depth = 32)
{
    if (!path || !*path) return;
    int fd;
    do {
        fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd >= 0) {
        tt_dir_remove_contents_fd(fd, 0, max_depth);
        rmdir(path);
    } else if (errno == ENOTDIR || errno == ELOOP) {
        unlink(path);
    }
}

static inline int64_t tt_dir_tree_size_fd(int dirfd, int depth = 0, int max_depth = 32)
{
    if (dirfd < 0 || depth > max_depth) {
        if (dirfd >= 0) close(dirfd);
        return 0;
    }
    DIR *d = fdopendir(dirfd);
    if (!d) { close(dirfd); return 0; }
    int64_t total = 0;
    struct dirent *de;
    while ((de = tt_readdir(d)) != nullptr) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        struct stat st;
        if (fstatat(dirfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            int sub;
            do {
                sub = openat(dirfd, de->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            } while (sub < 0 && errno == EINTR);
            if (sub >= 0) total += tt_dir_tree_size_fd(sub, depth + 1, max_depth);
        } else {
            total += (int64_t)st.st_size;
        }
    }
    closedir(d); /* also closes dirfd */
    return total;
}

static inline int64_t tt_dir_tree_size(const char *path, int max_depth = 32)
{
    if (!path || !*path) return 0;
    int fd;
    do {
        fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd >= 0) return tt_dir_tree_size_fd(fd, 0, max_depth);
    if (errno == ENOTDIR || errno == ELOOP) {
        struct stat st = {};
        if (lstat(path, &st) == 0 && !S_ISDIR(st.st_mode)) return (int64_t)st.st_size;
    }
    return 0;
}

#endif
