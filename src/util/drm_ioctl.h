#pragma once
#include <errno.h>
#include <sys/ioctl.h>

static inline int tt_drm_ioctl(int fd, unsigned long req, void *arg)
{
    int r;
    do r = ioctl(fd, req, arg); while (r < 0 && (errno == EINTR || errno == EAGAIN));
    return r;
}
