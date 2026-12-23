/*
 * What statx says as a struct stat, with times that fit (i386's time_t ends in January 2038: tt_time_sat, never EOVERFLOW).
 */
#ifndef TT_HOST_STAT_H
#define TT_HOST_STAT_H

#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

time_t tt_time_sat(int64_t s);   /* file.cpp */

static inline void tt_stat_from_statx(const struct statx &x, struct stat *st)
{
    memset(st, 0, sizeof *st);
    st->st_dev = makedev(x.stx_dev_major, x.stx_dev_minor); st->st_rdev = makedev(x.stx_rdev_major, x.stx_rdev_minor);
    st->st_ino = x.stx_ino; st->st_mode = x.stx_mode; st->st_nlink = x.stx_nlink; st->st_uid = x.stx_uid; st->st_gid = x.stx_gid;
    st->st_size = (off_t)x.stx_size; st->st_blksize = x.stx_blksize; st->st_blocks = (blkcnt_t)x.stx_blocks;
    st->st_atim.tv_sec = tt_time_sat(x.stx_atime.tv_sec); st->st_atim.tv_nsec = x.stx_atime.tv_nsec;
    st->st_mtim.tv_sec = tt_time_sat(x.stx_mtime.tv_sec); st->st_mtim.tv_nsec = x.stx_mtime.tv_nsec;
    st->st_ctim.tv_sec = tt_time_sat(x.stx_ctime.tv_sec); st->st_ctim.tv_nsec = x.stx_ctime.tv_nsec;
}

#endif
