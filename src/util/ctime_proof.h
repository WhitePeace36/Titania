#pragma once
/* May "same device, inode, size and change time" stand for "same content" in something that is remembered about a file? */
#include <linux/magic.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <time.h>

/* fd: the file; st: its fstat from before it was read. Only where every change gives a new ctime (a program can set mtime back,
 * never ctime; FAT has none, a network's or FUSE's may be the mtime or late), and not for a file changed in this tick of the
 * kernel's clock (10 ms at most; a second where ctime has only full ones, as an ext4 with small inodes): it could change again
 * with the same ctime. Asked once, before the answer is kept: whoever finds the same ctime later has the same content. */
static inline bool tt_ctime_proof(int fd, const struct stat &st)
{
    struct statfs fs;
    struct timespec now;
    if (fstatfs(fd, &fs) || clock_gettime(CLOCK_REALTIME, &now)) return false;
    switch ((uint32_t)fs.f_type) {
    case BTRFS_SUPER_MAGIC: case EXT4_SUPER_MAGIC: case XFS_SUPER_MAGIC: case F2FS_SUPER_MAGIC: case TMPFS_MAGIC:
    case OVERLAYFS_SUPER_MAGIC: case 0xCA451A4E /* bcachefs */: case 0x2FC12FC1 /* ZFS */: case 0x7366746E /* ntfs3 */: break;
    default: return false;
    }
    int64_t age = ((int64_t)now.tv_sec - st.st_ctim.tv_sec) * 1000000000 + (now.tv_nsec - st.st_ctim.tv_nsec);
    return age >= (st.st_ctim.tv_nsec ? 100000000 : 2000000000);
}
