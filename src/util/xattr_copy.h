#pragma once
/* What a file has besides its bytes (DOS attributes, security descriptor, ...), for the copy that takes its place */
#include <errno.h>
#include <string.h>
#include <sys/xattr.h>
#include <vector>

/* The names of all attributes, each ending in a NUL, by listxattr, llistxattr or flistxattr (list: buffer, size). Their length; -1 with errno.
 * The list may have grown between the question for its size and the one for the names: at most 8 tries (bug: a file system that always says so held the caller for ever) */
template <class F> static inline ssize_t tt_xattr_names(std::vector<char> &names, F list)
{
    ssize_t n;
    int tries = 8;
    do {
        if ((n = list(nullptr, (size_t)0)) <= 0) return n;
        names.resize((size_t)n);
    } while ((n = list(names.data(), names.size())) < 0 && errno == ERANGE && --tries);
    return n;
}

/* before a chmod that takes the right to write. False: one is not there (security labels are the host's and do not count) */
static inline bool tt_copy_xattrs(int from, int to)
{
    bool all = true;
    int err = 0;
    std::vector<char> names, v(65536 /* XATTR_SIZE_MAX */);
    const ssize_t len = tt_xattr_names(names, [&](char *l, size_t n) { return flistxattr(from, l, n); });
    if (len < 0 && errno != ENOTSUP) return false;
    for (ssize_t i = 0; i < len; i += (ssize_t)strlen(names.data() + i) + 1) {
        const char *nm = names.data() + i;
        ssize_t n = fgetxattr(from, nm, v.data(), v.size());
        if (n < 0 || fsetxattr(to, nm, v.data(), (size_t)n, 0)) {
            int e = errno;
            if (strncmp(nm, "security.", 9)) {
                all = false;
                if (!err || ((err == ENOTSUP || err == EOPNOTSUPP) && e != ENOTSUP && e != EOPNOTSUPP)) err = e;
            }
        }
    }
    if (err) errno = err;
    return all;
}
