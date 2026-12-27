#pragma once
/* New content that comes bit by bit and may break off (a download), for a file that is there: written to a file next to it, which the
 * caller renames over it once it is whole, and unlinks otherwise. A whole content in memory: file_save.h */
#include "random.h"
#include "xattr_copy.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

/* may another file take the place of the one with st; the one of fd gets the group, mode and attributes (descriptor, DOS attributes) of old */
static inline bool tt_save_beside_may(const struct stat &st) { return S_ISREG(st.st_mode) && st.st_nlink == 1 && st.st_uid == geteuid(); }
static inline bool tt_save_beside_like(int fd, int old, const struct stat &st)
{
    return tt_copy_xattrs(old, fd) && !fchown(fd, (uid_t)-1, st.st_gid) && !fchmod(fd, st.st_mode & 07777);
}
/* a descriptor for writing the new file (its name in tmp), with the old one's mode and attributes (descriptor, DOS attributes).
 * -1, tmp empty: write in place, as there is nothing to lose or no such file can take its place (a link, a file with several names, of
 * another user or not writable, a folder that takes no new file) */
static inline int tt_save_beside(const std::string &path, std::string &tmp)
{
    tmp.clear();
    int old;
    do { old = open(path.c_str(), O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC); } while (old < 0 && errno == EINTR);
    if (old < 0) return -1;
    struct stat st;
    uint64_t n;
    char tag[40];
    int fd = -1;
    if (!fstat(old, &st) && st.st_size && tt_save_beside_may(st) && tt_getrandom_full(&n, sizeof n)) {
        snprintf(tag, sizeof tag, ".tt-tmp.%016llx", (unsigned long long)n);
        tmp = path + tag;
        do { fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600); } while (fd < 0 && errno == EINTR);
        if (fd < 0) tmp.clear();
        else if (!tt_save_beside_like(fd, old, st)) {
            close(fd); unlink(tmp.c_str());
            fd = -1; tmp.clear();
        }
    }
    close(old);
    return fd;
}
