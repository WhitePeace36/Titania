/* Dynamic readlink/readlinkat/realpath/getcwd/getline helpers without fixed PATH_MAX/stack truncation. */
#pragma once
#include "try_alloc.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <unistd.h>

static inline bool tt_readlinkat_str(int dirfd, const char *path, std::string &out)
{
    out.clear();
    if (!path) { errno = EINVAL; return false; }
    char sbo[512];
    ssize_t n;
    do { n = ::readlinkat(dirfd, path, sbo, sizeof sbo); } while (n < 0 && errno == EINTR);
    if (n <= 0) { if (n == 0) errno = EINVAL; return false; }
    if ((size_t)n < sizeof sbo) {
        if (!tt::try_str_reset_resize(out, (size_t)n)) { errno = ENOMEM; return false; }
        memcpy(&out[0], sbo, (size_t)n);
        return true;
    }
    size_t cap = sizeof sbo * 2;
    for (;;) {
        if (!tt::try_str_reset_resize(out, cap)) { out.clear(); errno = ENOMEM; return false; }
        do { n = ::readlinkat(dirfd, path, &out[0], cap); } while (n < 0 && errno == EINTR);
        if (n <= 0) { int e = (n == 0) ? EINVAL : errno; out.clear(); errno = e; return false; }
        if ((size_t)n < cap) { out.resize((size_t)n); return true; }
        if (cap > SIZE_MAX / 2) { out.clear(); errno = ENOMEM; return false; }
        cap *= 2;
    }
}

static inline bool tt_readlink_str(const char *path, std::string &out)
{
    return tt_readlinkat_str(AT_FDCWD, path, out);
}

static inline bool tt_realpath_str(const char *path, std::string &out)
{
    out.clear();
    if (!path) { errno = EINVAL; return false; }
    char *rp = ::realpath(path, nullptr);
    if (!rp) return false;
    size_t n = strlen(rp);
    if (!tt::try_str_reset_resize(out, n)) { free(rp); errno = ENOMEM; return false; }
    if (n) memcpy(&out[0], rp, n);
    free(rp);
    return true;
}

static inline bool tt_getcwd_str(std::string &out)
{
    out.clear();
    char *cwd = ::getcwd(nullptr, 0);
    if (!cwd) return false;
    size_t n = strlen(cwd);
    if (!tt::try_str_reset_resize(out, n)) { free(cwd); errno = ENOMEM; return false; }
    if (n) memcpy(&out[0], cwd, n);
    free(cwd);
    return true;
}

static inline bool tt_getline_str(FILE *f, std::string &out)
{
    out.clear();
    if (!f) { errno = EINVAL; return false; }
    char *buf = nullptr;
    size_t cap = 0;
    ssize_t n;
    for (;;) {
        errno = 0;
        n = ::getline(&buf, &cap, f);
        if (n >= 0) break;
        if (errno == EINTR && !feof(f)) { clearerr(f); continue; }
        int e = errno;
        free(buf);
        errno = e;
        return false;
    }
    if (!tt::try_str_reset_resize(out, (size_t)n)) {
        free(buf);
        errno = ENOMEM;
        return false;
    }
    if (n) memcpy(&out[0], buf, (size_t)n);
    free(buf);
    return true;
}
