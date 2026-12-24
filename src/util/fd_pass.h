#pragma once
/* Descriptors along with the data of an AF_UNIX socket (SCM_RIGHTS). */
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

/* sendmsg() of iov with n descriptors (at most 3), which stay the caller's */
static inline ssize_t tt_send_fds(int sock, struct iovec *iov, size_t iovn, const int *fds, int n, int flags)
{
    alignas(struct cmsghdr) char ctl[CMSG_SPACE(3 * sizeof(int))] = {};
    struct msghdr m = {};
    m.msg_iov = iov; m.msg_iovlen = iovn; m.msg_control = ctl; m.msg_controllen = CMSG_SPACE((size_t)n * sizeof(int));
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN((size_t)n * sizeof(int));
    memcpy(CMSG_DATA(c), fds, (size_t)n * sizeof(int));
    ssize_t r;
    do { r = sendmsg(sock, &m, flags); } while (r < 0 && errno == EINTR);
    return r;
}
/* recvmsg() of iov with up to `max` (at most 3) descriptors, close-on-exec; *n: how many came. Some were cut off (this process has
 * no room for them) or too many came: -1, EMFILE, and none is kept */
static inline ssize_t tt_recv_fds(int sock, struct iovec *iov, size_t iovn, int *fds, int max, int *n, int flags)
{
    alignas(struct cmsghdr) char ctl[CMSG_SPACE(3 * sizeof(int))] = {};
    struct msghdr m = {};
    m.msg_iov = iov; m.msg_iovlen = iovn; m.msg_control = ctl; m.msg_controllen = sizeof ctl;
    *n = 0;
    ssize_t r;
    do { r = recvmsg(sock, &m, flags | MSG_CMSG_CLOEXEC); } while (r < 0 && errno == EINTR);
    if (r < 0) return r;
    bool bad = (m.msg_flags & MSG_CTRUNC) != 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS || c->cmsg_len < CMSG_LEN(0)) continue;
        for (size_t i = 0; i < (c->cmsg_len - CMSG_LEN(0)) / sizeof(int); i++) {
            int x; memcpy(&x, CMSG_DATA(c) + i * sizeof x, sizeof x);
            if (*n < max) fds[(*n)++] = x; else { bad = true; close(x); }
        }
    }
    if (!bad) return r;
    while (*n) { close(fds[--*n]); fds[*n] = -1; }
    errno = EMFILE;
    return -1;
}
