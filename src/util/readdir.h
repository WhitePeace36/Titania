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
