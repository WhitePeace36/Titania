/* Puts errno back at the end of a scope: the program's C runtime reads the thread's errno, which every host call may change. */
#pragma once
#include <errno.h>

namespace tt {
struct KeepErrno {
    int e = errno;   /* a scope may put another value here for its end */
    ~KeepErrno() { errno = e; }
};
}
