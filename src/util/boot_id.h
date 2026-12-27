#pragma once
/* The kernel's id of this boot (36 characters and a 0): what a file remembers "until the next boot". False: not known. */
#include "fd_io.h"

static inline bool tt_boot_id(char (&id)[37])
{
    int fd;
    do { fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    bool ok = fd >= 0 && tt_read_all_fd(fd, id, 36);
    if (fd >= 0) close(fd);
    id[ok ? 36 : 0] = 0;
    return ok;
}
