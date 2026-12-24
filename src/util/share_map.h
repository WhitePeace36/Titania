#pragma once
/* Sections and views of a data file, counted for all processes (src/share.cpp, B_MAPPED): a file that has one is not made shorter */
#include "titania.h"
#include <sys/stat.h>
typedef struct tt_share tt_share;
tt_share *tt_share_map(dev_t dev, ino_t ino);   /* one more; waits for a cut that runs, so read the size after it. NULL: no lock file, not counted */
tt_share *tt_share_map(tt_share *s);            /* one more of the same file, while the caller has s */
void tt_share_unmap(tt_share *s);
/* the regular file of fd (st: its stat, any size) becomes shorter: 0 or the Win32 error, 1224 when a section or view is there. size < 0: only asks */
DWORD tt_share_cut(int fd, const struct stat &st, off_t size);
/* Holds one until somebody has taken it over (s = nullptr) or the block ends. The thread is not stopped meanwhile: declare it before a lock is taken */
struct tt_map_hold {
    tt_share *s;
    explicit tt_map_hold(tt_share *s_ = nullptr) : s(s_) { tt_nosuspend_enter(); }
    ~tt_map_hold() { if (s) tt_share_unmap(s); tt_nosuspend_leave(); }
    tt_map_hold(const tt_map_hold &) = delete;
    tt_map_hold &operator=(const tt_map_hold &) = delete;
};
