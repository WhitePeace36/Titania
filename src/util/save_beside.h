#pragma once
/* New content that comes bit by bit and may break off (a download), for a file that is there: written to a file next to it, which the
 * caller renames over it once it is whole, and unlinks otherwise. A whole content in memory: file_save.h */
#include "random.h"
#include "xattr_copy.h"
#include <fcntl.h>
#include <stdio.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

/* a descriptor for writing the new file (its name in tmp), with the old one's mode and attributes (descriptor, DOS attributes).
 * -1, tmp empty: write in place, as there is nothing to lose or no such file can take its place (a link, a file with several names, of
 * another user or not writable, a folder that takes no new file) */
static inline int tt_save_beside(const std::string &path, std::string &tmp)
{
    tmp.clear();
    const int old = open(path.c_str(), O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (old < 0) return -1;
    struct stat st;
    uint64_t n;
    char tag[40];
    int fd = -1;
    if (!fstat(old, &st) && S_ISREG(st.st_mode) && st.st_size && st.st_nlink == 1 && st.st_uid == geteuid() && tt_getrandom_full(&n, sizeof n)) {
        snprintf(tag, sizeof tag, ".tt-tmp.%016llx", (unsigned long long)n);
        tmp = path + tag;
        fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) tmp.clear();
        else if (!tt_copy_xattrs(old, fd) || fchown(fd, (uid_t)-1, st.st_gid) || fchmod(fd, st.st_mode & 07777)) {
            close(fd); unlink(tmp.c_str());
            fd = -1; tmp.clear();
        }
    }
    close(old);
    return fd;
}
