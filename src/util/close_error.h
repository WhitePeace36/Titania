#pragma once
/* What the last close of a written file would say. NFS, SMB, FUSE and quotas take the last data only then and refuse it there (man 2 close);
 * CloseHandle tells nobody (as on Windows). Whoever writes a file and then says success asks this first; not after tt_fd_sync alone, which
 * a FUSE server need not have. Two short system calls where the file system has nothing to do at a close (ext4, btrfs, xfs, tmpfs). */
#include "titania.h"
#include "fd_sync.h"
#include <fcntl.h>

/* 0 or the errno; fd stays open */
static inline int tt_fd_close_error(int fd)
{
    for (;;) {
        const int d = fcntl(fd, F_DUPFD_CLOEXEC, 0);
        if (d < 0) return tt_fd_sync(fd, true);   /* no free descriptor */
        if (!close(d)) return 0;
        if (errno != EINTR) return errno;
    }
}
/* the same for a file handle: 0 or the Win32 error */
static inline DWORD tt_handle_close_error(HANDLE h)
{
    tt::Ref f = tt::handle(h, TT_OBJ_FILE);
    const int e = f && f->u.file.fd >= 0 ? tt_fd_close_error(f->u.file.fd) : 0;
    return e ? tt_errno_to_win(e) : 0;
}
