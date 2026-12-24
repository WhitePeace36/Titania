/* A kernel list by rtnetlink dump (routes, neighbours). The kernel makes one message at a time under its lock and finds its
 * place again by counting rows: when rows in front of a cut go, as many behind it are left out, and NLM_F_DUMP_INTR is not
 * set for it (routes and neighbours, Linux 7.3). So no reading can be trusted at its own cuts. Inside a message nothing is missing:
 * a cut is bridged when one message of another reading has rows from both sides of it. */
#pragma once
#include "poll_eintr.h"
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <stdint.h>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

struct tt_nl_reading {
    std::vector<std::vector<int>> parts;   /* the rows of each message, as places in the united list */
    std::vector<int> part_of;              /* row -> its message */
    std::vector<char> open;                /* by message: rows may be missing behind it */
    bool end = false;                      /* nothing can be missing behind the last message */
    void bridge(const tt_nl_reading &o)
    {
        for (size_t k = 0; k < parts.size(); k++) {
            if (!open[k]) continue;
            std::vector<char> both(o.parts.size());
            for (int r : parts[k]) if ((size_t)r < o.part_of.size() && o.part_of[r] >= 0) both[o.part_of[r]] = 1;
            if (k + 1 == parts.size()) { open[k] = !(o.end && both.back()); continue; }
            for (int r : parts[k + 1]) if ((size_t)r < o.part_of.size() && o.part_of[r] >= 0 && both[o.part_of[r]]) { open[k] = 0; break; }
        }
    }
    bool whole() const { for (char c : open) if (c) return false; return true; }
};
/* one dump, every message to fn; first: room for the rows of the first message, it moves the cuts; ends: rows.size() after each message */
template <class T, class F> static bool tt_nl_dump_once(int type, int family, size_t first, std::vector<T> &rows, F fn, std::vector<size_t> &ends, bool *end)
{
    enum { ROOM = 32768 };   /* the kernel makes no larger ones */
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return false;
    sockaddr_nl sa = {}; sa.nl_family = AF_NETLINK;
    std::vector<uint64_t> mem(ROOM / 8); char *buf = (char *)mem.data();   /* aligned for nlmsghdr */
    /* a message is as large as the largest buffer this socket has received with: the answer to a request that does nothing */
    nlmsghdr noop = { NLMSG_LENGTH(0), NLMSG_NOOP, NLM_F_REQUEST | NLM_F_ACK, 0, 0 };
    ssize_t sr;
    do { sr = sendto(fd, &noop, noop.nlmsg_len, 0, (sockaddr *)&sa, sizeof sa); } while (sr < 0 && errno == EINTR);
    if (sr >= 0) {
        ssize_t dr;
        do { dr = recv(fd, buf, first, MSG_DONTWAIT); } while (dr < 0 && errno == EINTR);
        (void)dr;
    }
    struct { nlmsghdr h; rtmsg r; } req = {};
    req.h.nlmsg_len = NLMSG_LENGTH(sizeof(rtmsg)); req.h.nlmsg_type = (unsigned short)type;
    req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP; req.h.nlmsg_seq = 1;
    req.r.rtm_family = (unsigned char)family;
    do { sr = sendto(fd, &req, req.h.nlmsg_len, 0, (sockaddr *)&sa, sizeof sa); } while (sr < 0 && errno == EINTR);
    bool ok = sr >= 0, done = false, full = false;
    while (ok && !done) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t dl = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec + 2000000000ull;
        ssize_t n = -1;
        for (;;) {
            n = recv(fd, buf, ROOM, MSG_DONTWAIT);
            if (n >= 0) break;
            if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) break;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            uint64_t now = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
            if (now >= dl) { n = -1; break; }
            uint64_t left = (dl - now + 999999ull) / 1000000ull;
            int rem = left > (uint64_t)INT_MAX ? INT_MAX : (int)left;
            if (tt_poll_fd_eintr(fd, POLLIN, rem) <= 0) { n = -1; break; }
        }
        if (n <= 0) { ok = false; break; }
        const size_t had = rows.size(), got = (size_t)n;
        for (nlmsghdr *h = (nlmsghdr *)buf; NLMSG_OK(h, (unsigned)n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_seq != 1) continue;
            if (h->nlmsg_type == NLMSG_DONE) { done = true; break; }
            if (h->nlmsg_type == NLMSG_ERROR) { ok = false; break; }
            fn(h, rows);
        }
        if (rows.size() == had) continue;
        ends.push_back(rows.size());
        /* The end in a message of its own (IPv4 always, IPv6 before Linux 6.10): rows may have been left out in front of it
         * if the one before was full. shortcut: a row above 1 KB (more than 20 next hops) that did not fit, or a kernel
         * without memory for more than a page, is not seen there; look at the change notifications if that ever matters */
        full = !done && (ends.size() == 1 ? first : (size_t)ROOM) - got < 1024;
    }
    close(fd);
    *end = !full;
    return ok;
}
/* The whole list, rows put into its vector by fn, all of them (choose afterwards). In one message: as it is. Otherwise the rows
 * of several readings with their cuts elsewhere, united by key, until two of them have all their cuts bridged (two: a
 * neighbour table that grows gets a new order, which spoils one). After 6 what there is */
template <class T, class K, class F> static void tt_nl_dump(int type, int family, std::vector<T> &out, K key, F fn)
{
    static const unsigned short first[6] = { 32768, 16384, 24576, 8192, 28672, 12288 };
    std::unordered_map<std::string, int> ids;
    std::vector<tt_nl_reading> all;
    std::vector<T> rows;
    std::vector<size_t> ends;
    for (int i = 0; i < 6; i++) {
        rows.clear(); ends.clear();
        tt_nl_reading now;
        bool ok = tt_nl_dump_once(type, family, first[i], rows, fn, ends, &now.end);
        if (ok ? ends.size() <= 1 && now.end : !i) { out.swap(rows); return; }
        size_t r = 0;
        for (size_t e : ends) {
            now.parts.emplace_back();
            for (; r < e; r++) {
                int id = ids.emplace(key(rows[r]), (int)out.size()).first->second;
                if ((size_t)id == out.size()) out.push_back(rows[r]);
                if (now.part_of.size() < out.size()) now.part_of.resize(out.size(), -1);
                now.part_of[id] = (int)now.parts.size() - 1;
                now.parts.back().push_back(id);
            }
        }
        if (!ok) return;
        now.open.assign(now.parts.size(), 1);
        if (now.end && !now.open.empty()) now.open.back() = 0;
        now.bridge(now);   /* (a row that came twice: nothing is missing between the two) */
        for (tt_nl_reading &o : all) { o.bridge(now); now.bridge(o); }
        all.push_back(std::move(now));
        int whole = 0;
        for (const tt_nl_reading &o : all) whole += o.whole();
        if (whole >= 2) return;
    }
}
