#pragma once
/* What a file has besides its bytes (DOS attributes, security descriptor, ...), for the copy that takes its place */
#include <string.h>
#include <sys/xattr.h>
#include <vector>

/* best effort: a file system without them, or one that is not allowed, leaves the rest. Before a chmod that takes the right to write */
static inline void tt_copy_xattrs(int from, int to)
{
    ssize_t len = flistxattr(from, nullptr, 0);
    std::vector<char> names(len > 0 ? (size_t)len : 1), v(65536 /* XATTR_SIZE_MAX */);
    if (len > 0) len = flistxattr(from, names.data(), names.size());
    for (ssize_t i = 0; i < len; i += (ssize_t)strlen(names.data() + i) + 1) {
        ssize_t n = fgetxattr(from, names.data() + i, v.data(), v.size());
        if (n >= 0) fsetxattr(to, names.data() + i, v.data(), (size_t)n, 0);
    }
}
