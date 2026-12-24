/*
 * The times of a file in 64 bits on both architectures. i386's struct stat and struct timespec end in January 2038 (bug: a file of
 * 2040 was shown as 2038-01-19, and SetFileTime wrote that date to the disk), so there tt_btime, which tt_stat_birth fills and every
 * caller that shows times passes on beside the struct stat, carries all four. On x64 it is the creation time alone.
 */
#pragma once
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "file_stamp.h"
#if TT_64
using tt_ftime = struct timespec;
using tt_btime = struct timespec;
static inline const tt_ftime &tt_atime(const struct stat &st, const tt_btime &) { return st.st_atim; }
static inline const tt_ftime &tt_mtime(const struct stat &st, const tt_btime &) { return st.st_mtim; }
static inline const tt_ftime &tt_ctime(const struct stat &st, const tt_btime &) { return st.st_ctim; }
static inline tt_ftime tt_ft100_to_ftime(uint64_t t) { return tt_ft100_to_unix_timespec(t); }
/* utimensat; path nullptr: the file of the descriptor */
static inline int tt_set_ftimes(int dirfd, const char *path, const tt_ftime ts[2], int flags = 0)
{
    return path ? utimensat(dirfd, path, ts, flags) : futimens(dirfd, ts);
}
/* titania.h's, with all times the program may see */
static inline int tt_link_kind(const char *path, struct stat *st, tt_btime &birth) { return tt_link_kind(path, st, &birth); }
static inline int tt_stat_win(const char *path, struct stat *st, DWORD *reparse, tt_btime &birth) { return tt_stat_win(path, st, reparse, &birth); }
#else
struct tt_ftime {   /* the kernel's __kernel_timespec */
    int64_t tv_sec, tv_nsec;
    tt_ftime(int64_t s = 0, int64_t n = 0) : tv_sec(s), tv_nsec(n) {}
    tt_ftime(const struct timespec &t) : tv_sec(t.tv_sec), tv_nsec(t.tv_nsec) {}
};
struct tt_btime : tt_ftime {   /* the creation time, then the others */
    tt_ftime a, m, c;
    tt_btime() = default;
    tt_btime(const struct timespec &t) : tt_ftime(t), a(t), m(t), c(t) {}
};
static inline const tt_ftime &tt_atime(const struct stat &, const tt_btime &b) { return b.a; }
static inline const tt_ftime &tt_mtime(const struct stat &, const tt_btime &b) { return b.m; }
static inline const tt_ftime &tt_ctime(const struct stat &, const tt_btime &b) { return b.c; }
static inline tt_ftime tt_ft100_to_ftime(uint64_t t) { return { tt_ft100_to_unix_sec(t), (int64_t)(t % (uint64_t)TT_FT_TICKS_PER_SEC) * 100 }; }
static inline uint64_t tt_file_stamp_ft100(const tt_ftime &t)
{
    /* what a timespec holds goes the way of every file time; the rest is far from now */
    if (t.tv_sec == (time_t)t.tv_sec) return tt_file_stamp_ft100(timespec{ (time_t)t.tv_sec, (long)t.tv_nsec });
    if (t.tv_sec < -TT_FT_EPOCH_SEC) return 0;
    if (t.tv_sec >= TT_FT_MAX_UNIX_SEC) return (uint64_t)INT64_MAX;
    return (uint64_t)(t.tv_sec + TT_FT_EPOCH_SEC) * (uint64_t)TT_FT_TICKS_PER_SEC + (uint64_t)t.tv_nsec / 100;
}
static inline int tt_set_ftimes(int dirfd, const char *path, const tt_ftime ts[2], int flags = 0)
{
    /* shortcut: a link's own time stays below 2038: what is known of a link is kept under that time (mtime_ns in file_path.cpp,
     * a struct stat), and x64 has to find it too; until the marks are kept in 64 bits */
    if (!ts || !(flags & AT_SYMLINK_NOFOLLOW)) {
        const int r = (int)syscall(SYS_utimensat_time64, dirfd, path, ts, flags);
        if (!r || errno != ENOSYS) return r;
    }
    time_t tt_time_sat(int64_t s);   /* file.cpp */
    struct timespec old[2];
    for (int i = 0; ts && i < 2; i++) old[i] = { tt_time_sat(ts[i].tv_sec), (long)ts[i].tv_nsec };
    return path ? utimensat(dirfd, path, ts ? old : nullptr, flags) : futimens(dirfd, ts ? old : nullptr);
}
int tt_link_kind(const char *path, struct stat *st, tt_btime &birth);   /* titania.h's, with 64-bit times (file_path.cpp) */
int tt_stat_win(const char *path, struct stat *st, DWORD *reparse, tt_btime &birth);
#endif
