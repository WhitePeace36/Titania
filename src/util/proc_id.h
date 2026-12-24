#pragma once
/* Which process an id means: the id and its "start" (tt_proc_start, src/hbroker.cpp). With a /proc of this pid namespace that is the
 * start time in it (+ 2, so never 0 or 1). Without one (a sandbox that shows the computer's /proc) it is the process's number in
 * pidfs, what fstat says of its pidfd (Linux 6.9): no two processes of a boot share it. The boot's id is mixed in, as entries and
 * service files can lie on a disk, and the top bit tells it from a start time. It has no order: it does not say who is older.
 * Where neither works (older kernels, a filter that forbids pidfd_open) it is 1: a process has the id, nobody knows which. Its
 * entries stay, but it is never signalled and never opened: ask tt_proc_proven first. */
#include "boot_id.h"
#include "fnv1a.h"
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

constexpr uint64_t TT_PROC_UNPROVEN = 1;
constexpr bool tt_proc_proven(uint64_t start) { return start > TT_PROC_UNPROVEN; }

/* a failed look that says nothing about the process: we are short of descriptors or memory */
static inline bool tt_proc_shortage(int err) { return err == EMFILE || err == ENFILE || err == ENOMEM || err == EINTR; }

/* the start by the pidfd; 0: no such process, or it has ended. *unknown: 0 or 1 says nothing about it */
static inline uint64_t tt_pidfs_start(pid_t pid, bool *unknown = nullptr)
{
    static const uint64_t boot = [] { char id[37]; return tt_boot_id(id) ? tt_fnv1a_64(id, 36) : 0; }();
    const int fd = (int)syscall(SYS_pidfd_open, pid, 0);
    const bool shortage = fd < 0 && tt_proc_shortage(errno);
    uint64_t start = fd < 0 && (shortage || errno == ESRCH || errno == EINVAL || errno == ENOENT || kill(pid, 0)) ? 0 : TT_PROC_UNPROVEN;
    if (fd >= 0) {
        struct statfs fs;
        struct stat st;
        pollfd ended = { fd, POLLIN, 0 };
        if (poll(&ended, 1, 0) > 0) start = 0;
        else if (boot && !fstatfs(fd, &fs) && fs.f_type == 0x50494446 /* PIDFS_MAGIC */ && !fstat(fd, &st))
            start = (boot ^ (uint64_t)st.st_ino) | 1ull << 63;
        close(fd);
    }
    if (unknown) *unknown = shortage || start == TT_PROC_UNPROVEN;
    return start;
}
