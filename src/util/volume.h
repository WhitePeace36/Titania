#pragma once
/* What a volume tells programs of itself: Titania shows every file system as NTFS, but FAT as what it is (nothing of NTFS works there) */
#include <sys/statvfs.h>
#include <sys/vfs.h>
#include "../../include/titania.h"

/* u"exFAT" or u"FAT32", null: another file system. shortcut: FAT12 and FAT16 are "FAT32" too, until a program minds */
static inline const char16_t *tt_fat_name(int r, const struct statfs &s)
{
    const uint32_t t = r ? 0 : (uint32_t)s.f_type;
    return t == 0x2011BAB0 ? u"exFAT" : t == 0x4d44 ? u"FAT32" : nullptr;
}
static inline const char16_t *tt_fat_name(int fd) { struct statfs s; return tt_fat_name(fstatfs(fd, &s), s); }
static inline const char16_t *tt_fat_name(const char *path) { struct statfs s; return tt_fat_name(statfs(path, &s), s); }
/* FileSystemFlags. Win11 26100, run24 p51_sweep375 q1440.info.* */
static constexpr DWORD TT_NTFS_FLAGS = 0x014500CF,   /* case-preserved/sensitive, unicode, ACLs, sparse, reparse, object IDs, named streams, hard links, open-by-FileId */
                       TT_FAT_FLAGS = 0x20206;

/* statvfs. A file system that does not know its size (many FUSE programs: 0 blocks) has plenty of room: 1 TiB, all free (bug: 0 bytes, installers refuse) */
static inline int tt_statvfs(const char *path, struct statvfs *s)
{
    const int r = statvfs(path, s);
    if (!r && !s->f_blocks) { s->f_bsize = s->f_frsize = 4096; s->f_blocks = s->f_bfree = s->f_bavail = 1u << 28; }
    return r;
}
