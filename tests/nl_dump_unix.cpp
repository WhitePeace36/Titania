/* src/util/nl_dump.h on the kernel's own route tables, in a host program with a network namespace of its own: routes that stay
 * are in the list, although after the first message of every reading others in front of them go. Bug: the kernel then leaves out
 * as many behind the cut and says nothing, every reading had its cuts at the same rows, and two that agreed were believed. */
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

static int change = -1, readings;
static void (*before)(), (*after)();
/* after(): the first message is made by then, the second one when the first is received */
static ssize_t send_request(int fd, const void *b, size_t n, int flags, const sockaddr *to, socklen_t tolen)
{
    const bool dump = ((const nlmsghdr *)b)->nlmsg_type == RTM_GETROUTE;
    if (dump) { readings++; before(); }
    ssize_t r = sendto(fd, b, n, flags, to, tolen);
    if (dump) after();
    return r;
}
#define sendto send_request
#include "util/nl_dump.h"
#undef sendto

static void route(bool add, int family, const char *net, unsigned host, int len)
{
    struct { nlmsghdr h; rtmsg r; char a[64]; } q = {};
    const int alen = family == AF_INET ? 4 : 16; const unsigned lo = 1;
    q.h.nlmsg_type = add ? RTM_NEWROUTE : RTM_DELROUTE; q.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (add ? NLM_F_CREATE | NLM_F_EXCL : 0);
    q.r = { (unsigned char)family, (unsigned char)len, 0, 0, RT_TABLE_MAIN, RTPROT_BOOT, (unsigned char)(family == AF_INET ? RT_SCOPE_LINK : RT_SCOPE_UNIVERSE), RTN_UNICAST, 0 };
    rtattr *a = (rtattr *)q.a;
    a->rta_type = RTA_DST; a->rta_len = (unsigned short)RTA_LENGTH(alen);
    uint8_t *d = (uint8_t *)RTA_DATA(a);
    inet_pton(family, net, d); d[alen - 1] = (uint8_t)(d[alen - 1] + host); d[alen - 2] = (uint8_t)(d[alen - 2] + (host >> 8));
    rtattr *o = (rtattr *)(q.a + RTA_ALIGN(a->rta_len));
    o->rta_type = RTA_OIF; o->rta_len = RTA_LENGTH(4); memcpy(RTA_DATA(o), &lo, 4);
    q.h.nlmsg_len = (unsigned)(NLMSG_LENGTH(sizeof q.r) + RTA_ALIGN(a->rta_len) + o->rta_len);
    struct { nlmsghdr h; nlmsgerr e; char more[256]; } r;
    if (send(change, &q, q.h.nlmsg_len, 0) < 0 || recv(change, &r, sizeof r, 0) < (ssize_t)NLMSG_LENGTH(sizeof(int)) || r.h.nlmsg_type != NLMSG_ERROR || r.e.error) {
        printf("FAIL route %s %s+%u/%d: %s\n", add ? "add" : "del", net, host, len, strerror(-r.e.error)); _exit(1);
    }
}
struct row { uint8_t dst[16], len, table; };
/* how many of net/16 the list has, without the /30 that comes and goes */
static int listed(int family, const uint8_t (&net)[2], int *twice)
{
    std::vector<row> rows; int n = 0; size_t alen = family == AF_INET ? 4 : 16;
    readings = 0; *twice = 0;
    auto key = [](const row &r) { return std::string((const char *)&r, sizeof r); };
    tt_nl_dump(RTM_GETROUTE, family, rows, key, [&](nlmsghdr *h, std::vector<row> &out) {
        rtmsg *r = (rtmsg *)NLMSG_DATA(h); int len = (int)RTM_PAYLOAD(h);
        row w = {}; w.len = r->rtm_dst_len; w.table = r->rtm_table;
        for (rtattr *a = RTM_RTA(r); RTA_OK(a, len); a = RTA_NEXT(a, len)) if (a->rta_type == RTA_DST) memcpy(w.dst, RTA_DATA(a), alen);
        out.push_back(w);
    });
    for (size_t i = 0; i < rows.size(); i++) {
        if (rows[i].table != RT_TABLE_MAIN || rows[i].len == 30 || memcmp(rows[i].dst, net, 2)) continue;
        n++;
        for (size_t k = 0; k < i; k++) *twice += !memcmp(&rows[k], &rows[i], sizeof(row));
    }
    return n;
}
static int bad;
static void check(const char *what, int stay, int have, int twice)
{
    const bool ok = have == stay && !twice && readings <= 6;
    if (!ok) bad++;
    if (!ok || readings > 1) printf("%s%s: %d routes, %d readings: %d missing, %d more than once\n", ok ? "" : "FAIL ", what, stay, readings, stay - have, twice);
}
static void nothing() {}
static bool front = false, longest = false;
static void v6_all() { for (int i = front ? 2 : 1; i <= 8; i++) route(true, AF_INET6, "fd00::", (unsigned)i, 128); front = true; }
static void v6_go() { for (int i = 1; i <= 8; i++) route(false, AF_INET6, "fd00::", (unsigned)i, 128); route(true, AF_INET6, "fd00::", 1, 128); }
static void v4_all() { if (!longest) route(true, AF_INET, "10.2.0.0", 0, 30); longest = true; }
static void v4_go() { route(false, AF_INET, "10.2.0.0", 0, 30); longest = false; }

int main()
{
    ifreq up = {}; strcpy(up.ifr_name, "lo"); up.ifr_flags = IFF_UP | IFF_LOOPBACK;
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) || (change = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE)) < 0 || ioctl(change, SIOCSIFFLAGS, &up)) {
        printf("SKIP: no network namespace: %s\n", strerror(errno)); return 0;
    }
    int twice, have, n = 0;
    const uint8_t fd01[2] = { 0xFD, 1 }, v101[2] = { 10, 1 }, v102[2] = { 10, 2 };
    /* IPv6: 7 in front of the cut go; with few routes behind it the kernel leaves out all of them, the list just ends */
    before = v6_all; after = v6_go;
    auto grow6 = [&](int to) { while (n < to) route(true, AF_INET6, "fd01::", (unsigned)++n, 128); };
    for (int to = 262; to <= 280; to += 2) { grow6(to); have = listed(AF_INET6, fd01, &twice); check("IPv6, the last ones", to, have, twice); }
    grow6(1000); have = listed(AF_INET6, fd01, &twice); check("IPv6", 1000, have, twice);
    before = after = nothing; have = listed(AF_INET6, fd01, &twice); check("IPv6, quiet", 1000, have, twice);
    if (readings != 2) { puts("FAIL: a quiet table takes two readings"); bad++; }
    /* IPv4: the kernel remembers the address and counts among the routes of one address (10.2.0.0/17 to /30); the cut is among
     * them for some of these lengths */
    before = v4_all; after = v4_go; n = 0;
    for (int l = 17; l < 30; l++) route(true, AF_INET, "10.2.0.0", 0, l);
    for (int to : { 45, 50, 55, 60, 65, 70, 520, 525, 530, 535, 540 }) {
        while (n < to) route(true, AF_INET, "10.1.0.0", (unsigned)++n, 32);
        have = listed(AF_INET, v102, &twice);
        check("IPv4, one address", 13, have, twice);
        have = listed(AF_INET, v101, &twice); check("IPv4", to, have, twice);
        if (to <= 70 && readings != 1) { printf("FAIL: %d routes take %d readings\n", to, readings); bad++; }
    }
    puts(bad ? "FAIL" : "NL_DUMP OK");
    return bad != 0;
}
