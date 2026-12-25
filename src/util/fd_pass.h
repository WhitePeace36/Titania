#pragma once
/* Descriptors along with the data of an AF_UNIX socket (SCM_RIGHTS). */
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

enum { TT_FD_PASS_MAX = 8 };

struct tt_fd_cred {
    pid_t pid;
    uid_t uid;
    int pidfd;
};

#ifdef SCM_PIDFD
static_assert(SCM_PIDFD == 0x04, "SCM_PIDFD");
#endif

/* sendmsg() of iov with n descriptors (0..TT_FD_PASS_MAX), which stay the caller's */
static inline ssize_t tt_send_fds(int sock, struct iovec *iov, size_t iovn, const int *fds, int n, int flags)
{
    if (n < 0 || n > TT_FD_PASS_MAX) { errno = EINVAL; return -1; }
    alignas(struct cmsghdr) char ctl[CMSG_SPACE(TT_FD_PASS_MAX * sizeof(int))] = {};
    struct msghdr m = {};
    m.msg_iov = iov; m.msg_iovlen = iovn;
    if (n > 0) {
        m.msg_control = ctl; m.msg_controllen = CMSG_SPACE((size_t)n * sizeof(int));
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN((size_t)n * sizeof(int));
        memcpy(CMSG_DATA(c), fds, (size_t)n * sizeof(int));
    }
    ssize_t r;
    do { r = sendmsg(sock, &m, flags); } while (r < 0 && errno == EINTR);
    return r;
}

/* recvmsg() of iov with up to `max` (0..TT_FD_PASS_MAX) descriptors, close-on-exec; *n: how many came.
 * If cred != nullptr, also captures SCM_CREDENTIALS (pid, uid) and SCM_PIDFD (pidfd, close-on-exec).
 * Some were cut off (this process has no room for them) or too many came: -1, EMFILE, and none is kept. */
static inline ssize_t tt_recv_fds(int sock, struct iovec *iov, size_t iovn, int *fds, int max, int *n, int flags,
                                  struct tt_fd_cred *cred = nullptr)
{
    if (max < 0 || max > TT_FD_PASS_MAX) { errno = EINVAL; return -1; }
    if (cred) { cred->pid = 0; cred->uid = (uid_t)-1; cred->pidfd = -1; }
    *n = 0;
    alignas(struct cmsghdr) char ctl[CMSG_SPACE(TT_FD_PASS_MAX * sizeof(int)) + CMSG_SPACE(sizeof(struct ucred)) + CMSG_SPACE(sizeof(int))] = {};
    struct msghdr m = {};
    m.msg_iov = iov; m.msg_iovlen = iovn; m.msg_control = ctl; m.msg_controllen = sizeof ctl;
    ssize_t r;
    do { r = recvmsg(sock, &m, flags | MSG_CMSG_CLOEXEC); } while (r < 0 && errno == EINTR);
    if (r < 0) return r;
    bool bad = (m.msg_flags & MSG_CTRUNC) != 0;
    int pfd = -1;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        if (c->cmsg_level != SOL_SOCKET) continue;
        if (c->cmsg_type == SCM_RIGHTS && c->cmsg_len >= CMSG_LEN(0)) {
            for (size_t i = 0; i < (c->cmsg_len - CMSG_LEN(0)) / sizeof(int); i++) {
                int x = -1; memcpy(&x, CMSG_DATA(c) + i * sizeof x, sizeof x);
                if (*n < max) fds[(*n)++] = x; else { bad = true; if (x >= 0) close(x); }
            }
        } else if (c->cmsg_type == SCM_CREDENTIALS && c->cmsg_len >= CMSG_LEN(sizeof(struct ucred))) {
            if (cred) {
                struct ucred u; memcpy(&u, CMSG_DATA(c), sizeof u);
                cred->pid = u.pid; cred->uid = u.uid;
            }
        } else if (c->cmsg_type == 0x04 /* SCM_PIDFD */ && c->cmsg_len >= CMSG_LEN(sizeof(int))) {
            int f = -1; memcpy(&f, CMSG_DATA(c), sizeof f);
            if (pfd >= 0) close(pfd);
            pfd = f;
        }
    }
    if (bad) {
        while (*n) { int f = fds[--*n]; fds[*n] = -1; if (f >= 0) close(f); }
        if (pfd >= 0) close(pfd);
        errno = EMFILE;
        return -1;
    }
    if (cred) cred->pidfd = pfd;
    else if (pfd >= 0) close(pfd);
    return r;
}
