#pragma once
/* What a file has besides its bytes (DOS attributes, security descriptor, ...), for the copy that takes its place */
#include <string.h>
#include <sys/xattr.h>
#include <vector>

/* before a chmod that takes the right to write. False: one is not there (security labels are the host's and do not count) */
static inline bool tt_copy_xattrs(int from, int to)
{
    bool all = true;
    ssize_t len = flistxattr(from, nullptr, 0);
    std::vector<char> names(len > 0 ? (size_t)len : 1), v(65536 /* XATTR_SIZE_MAX */);
    if (len > 0 && (len = flistxattr(from, names.data(), names.size())) < 0) return false;
    for (ssize_t i = 0; i < len; i += (ssize_t)strlen(names.data() + i) + 1) {
        ssize_t n = fgetxattr(from, names.data() + i, v.data(), v.size());
        if (n < 0 || fsetxattr(to, names.data() + i, v.data(), (size_t)n, 0)) all = all && !strncmp(names.data() + i, "security.", 9);
    }
    return all;
}
