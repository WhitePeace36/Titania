/* The kernel's device events (netlink): one socket per listening thread, for its poll(). */
#pragma once
#include <errno.h>
#include <initializer_list>
#include <linux/netlink.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* -1: none to be had (a sandbox) */
static inline int tt_uevent_open()
{
    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    struct sockaddr_nl nl = {};
    nl.nl_family = AF_NETLINK;
    nl.nl_groups = 1;
    if (fd >= 0 && bind(fd, (struct sockaddr *)&nl, sizeof nl) < 0) { close(fd); fd = -1; }
    return fd;
}
/* takes the events that are there. Bit i: one was of name i of the list ("SUBSYSTEM=usb"); every bit when some were lost. After an
 * error the socket is closed and *fd is -1 */
static inline unsigned tt_uevent_read(int *fd, std::initializer_list<const char *> subsystems)
{
    unsigned hit = 0;
    char sbuf[1024];
    char *hbuf = (char *)malloc(4096);
    char *buf = hbuf ? hbuf : sbuf;
    const size_t cap = hbuf ? 4096u : sizeof sbuf;
    for (;;) {
        ssize_t n = recv(*fd, buf, cap - 1, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == ENOBUFS) { hit = ~0u; continue; }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        if (n <= 0) { close(*fd); *fd = -1; break; }
        buf[n] = 0;
        for (const char *kv = buf; kv < buf + n; kv += strlen(kv) + 1)
            for (size_t i = 0; i < subsystems.size(); i++) if (!strcmp(kv, subsystems.begin()[i])) hit |= 1u << i;
    }
    free(hbuf);
    return hit;
}
