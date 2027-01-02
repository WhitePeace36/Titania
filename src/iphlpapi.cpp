/*
 * IP Helper (iphlpapi): network adapters, interfaces and change notifications.
 *
 * Interfaces come from getifaddrs and /sys/class/net, gateways from /proc/net/route and
 * /proc/net/ipv6_route, DNS servers from /etc/resolv.conf. An adapter's interface index is the
 * Linux ifindex and its LUID is built from that index and the interface type, as on Windows.
 * Adapter names are GUIDs derived from the Linux name (stable across runs); friendly names and
 * the names if_indextoname returns are the Linux names.
 *
 * Change notifications (NotifyAddrChange, NotifyIpInterfaceChange, ...) come from a netlink
 * monitor that runs on a Windows thread, so it can call the applications' callbacks.
 */
#include "titania.h"
#include "util/unwind_undo.h"
#include "util/unwind_lock.h"
#include "util/retire_drain.h"
#include "util/plain_lock.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/popcount.h"
#include "util/keep_errno.h"
#include "util/read_once.h"
#include "nt_io.h"
#include "util/guid.h"
#include "util/completing.h"
#include "util/io_threads.h"
#include "util/known_wait.h"
#include "util/clock_sync.h"
#include "util/k32_alloc.h"
#include "util/proc_numbers.h"
#include "util/try_alloc.h"
#include "util/readlink_str.h"
#include <climits>
#include <fcntl.h>
#include <linux/ethtool.h>
#include <linux/ptp_clock.h>
#include <linux/sockios.h>
#include <memory>
#include <sys/ioctl.h>
#include <linux/futex.h>
#include <sys/syscall.h>

#include "proclist.h"
#include "fingerprint.h"
#include "display.h"
#include "netlist.h"
#include "iphlpapi_shared.h"
#include "util/proc_table.h"
#include "util/dump_union.h"
#include "util/nl_dump.h"
#include "util/win_id.h"
#include "util/sysv_lock.h"
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <linux/neighbour.h>
#include <linux/errqueue.h>
#include <poll.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>

extern "C" volatile int tt_process_exiting;
#include <time.h>
#include <ctype.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dirent.h>
#include <algorithm>
#include <unordered_set>
#include <map>
#include <new>
#include <set>
#include <string>
#include <vector>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

extern bool tt_sha256(const void *data, size_t n, uint8_t out[32]);

#define NO_ERROR_ 0
#define ERR_FILE_NOT_FOUND 2
#define ERR_NOT_ENOUGH_MEMORY 8
#define ERR_NOT_SUPPORTED 50
#define ERR_NOT_FOUND 1168
#define ERR_INVALID_PARAMETER 87
#define ERR_BUFFER_OVERFLOW 111
#define ERR_INSUFFICIENT_BUFFER 122
#define ERR_NO_DATA 232
#define ERR_IO_PENDING 997
#define WS_AF_INET6 23

using namespace tt_net;

typedef struct { void *lpSockaddr; INT iSockaddrLength; } SOCKADDR_REF;

/* ------------------------------------------------------------------ the host's interfaces */

namespace {
std::string sysfs(const std::string &ifname, const char *attr)
{
    tt::KeepErrno keep_errno;
    std::string p = "/sys/class/net/" + ifname + "/" + attr;
    FILE *f = fopen(p.c_str(), "re");
    if (!f) return "";
    char buf[256]; size_t n = fread(buf, 1, sizeof buf - 1, f); fclose(f);
    buf[n] = 0;
    while (n && (buf[n - 1] == '\n' || buf[n - 1] == ' ')) buf[--n] = 0;
    return buf;
}
int prefix_len(const sockaddr *mask)
{
    if (!mask) return 0;
    const uint8_t *b; int n;
    if (mask->sa_family == AF_INET) { b = (const uint8_t *)&((const sockaddr_in *)mask)->sin_addr; n = 4; }
    else if (mask->sa_family == AF_INET6) { b = (const uint8_t *)&((const sockaddr_in6 *)mask)->sin6_addr; n = 16; }
    else return 0;
    int bits = 0;
    for (int i = 0; i < n; i++) bits += __builtin_popcount(b[i]);
    return bits;
}
void gateways(std::vector<ifc> &list)
{
    tt::KeepErrno keep_errno;
    if (FILE *f = tt_proc_table_open("/proc/net/route", 0xC7)) {   /* Iface Destination Gateway Flags ... (hex, network order) */
        std::string line;
        if (tt_getline_str(f, line))
            while (tt_getline_str(f, line)) {
                char name[64]; unsigned dest, gw, flags;
                if (sscanf(line.c_str(), "%63s %x %x %x", name, &dest, &gw, &flags) != 4 || dest || !gw) continue;
                for (ifc &i : list) if (i.name == name) { sockaddr_storage s = {}; sockaddr_in *a = (sockaddr_in *)&s; a->sin_family = AF_INET; a->sin_addr.s_addr = gw; i.gw4.push_back(s); }
            }
        fclose(f);
    }
    if (FILE *f = tt_proc_table_open("/proc/net/ipv6_route", 0x23F)) {   /* dest plen src plen nexthop metric refcnt use flags iface */
        char d[33], dp[3], s[33], sp[3], nh[33], name[64]; unsigned metric, ref, use, flags;
        while (fscanf(f, "%32s %2s %32s %2s %32s %x %x %x %x %63s", d, dp, s, sp, nh, &metric, &ref, &use, &flags, name) == 10) {
            if (strcmp(dp, "00") || strspn(d, "0") != 32 || strspn(nh, "0") == 32) continue;
            sockaddr_storage st = {}; sockaddr_in6 *a = (sockaddr_in6 *)&st; a->sin6_family = AF_INET6;
            for (int k = 0; k < 16; k++) { unsigned v; sscanf(nh + 2 * k, "%2x", &v); a->sin6_addr.s6_addr[k] = (uint8_t)v; }
            for (ifc &i : list) if (i.name == name) { a->sin6_scope_id = i.index; i.gw6.push_back(st); }
        }
        fclose(f);
    }
}
uint64_t ifc_now_ms() { timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000; }
pthread_mutex_t ifc_cache_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t ifc_cache_cv = PTHREAD_COND_INITIALIZER;
std::shared_ptr<const std::vector<ifc>> ifc_cache_list;
uint64_t ifc_cache_ms = 0;
uint32_t ifc_dirty_gen = 1, ifc_clean_gen = 0;
bool ifc_refreshing = false;
void ifc_cache_invalidate() { __atomic_add_fetch(&ifc_dirty_gen, 1, __ATOMIC_RELEASE); tt_dns_cache_flush(nullptr); }   /* addresses or routes changed: names may resolve differently */
/* A netlink socket bound to the link, address and route groups that only this reads, no thread: any message (or
 * ENOBUFS, some lost) since the last call is a change, which bumps ifc_dirty_gen. While it works the snapshot and the
 * route lookups stay valid until a change, without the TTL (bug: rebuilt every 250 ms, 0.15-3 ms each); adapter
 * queries start no thread a program could see (review 818: they started the notification monitor). */
static int g_ifc_watch_fd = -2;
static pthread_mutex_t g_ifc_watch_init_mu = PTHREAD_MUTEX_INITIALIZER;
static WINAPI __attribute__((noinline, cold)) int ifc_watch_open_slow()
{
    tt::SysvScopedLock l(g_ifc_watch_init_mu);
    int cur = __atomic_load_n(&g_ifc_watch_fd, __ATOMIC_ACQUIRE);
    if (cur != -2) return cur;
    int f = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
    sockaddr_nl sa = {}; sa.nl_family = AF_NETLINK;
    sa.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE;
    if (f >= 0 && bind(f, (sockaddr *)&sa, sizeof sa)) { close(f); f = -1; }
    __atomic_store_n(&g_ifc_watch_fd, f, __ATOMIC_RELEASE);
    return f;
}
bool ifc_watch()
{
    tt::KeepErrno keep_errno;
    int fd = __atomic_load_n(&g_ifc_watch_fd, __ATOMIC_ACQUIRE);
    if (__builtin_expect(fd == -2, 0)) fd = ifc_watch_open_slow();
    if (fd < 0) return false;
    bool changed = false;
    char buf[256];   /* (only the arrival counts: a longer message is dropped whole) */
    int i = 0;
    for (; i < 1024; i++) {   /* bounded: a netlink storm must not hold the caller; the rest is read next time */
        if (recv(fd, buf, sizeof buf, MSG_DONTWAIT) >= 0 || errno == ENOBUFS) changed = true;
        else if (errno != EINTR) break;
    }
    if (i == 1024) changed = true;
    if (changed) ifc_cache_invalidate();
    return true;
}
}
static const std::vector<ifc> g_empty_ifc_list;
static std::shared_ptr<const std::vector<ifc>> interfaces_shared()
{
    tt::KeepErrno keep_errno;
    constexpr uint64_t IFC_TTL_MS = 250;   /* without the netlink watch */
    bool live = ifc_watch();
    uint32_t target = 0;
    tt::UnwindUndo ifc_undo(nullptr, [](void *p) {
        if (!p) return;
        tt::PlainLock pl(ifc_cache_lock);
        ifc_refreshing = false;
        pthread_cond_broadcast(&ifc_cache_cv);
    }, /*at_end=*/true);
    {
        tt::SysvScopedLock l(ifc_cache_lock);
        for (;;) {
            uint32_t dg = __atomic_load_n(&ifc_dirty_gen, __ATOMIC_ACQUIRE);
            if (ifc_cache_list && ifc_cache_ms && ifc_clean_gen == dg && (live || ifc_now_ms() - ifc_cache_ms < IFC_TTL_MS))
                return ifc_cache_list;
            if (!ifc_refreshing) {
                ifc_refreshing = true;
                target = dg;
                ifc_undo.held((void *)1);
                tt_nosuspend_enter();
                break;
            }
            if (tt_process_only_exiter())
                return ifc_cache_list ? ifc_cache_list : std::shared_ptr<const std::vector<ifc>>(std::shared_ptr<void>{}, &g_empty_ifc_list);
            tt_cond_wait_look(&ifc_cache_cv, &ifc_cache_lock);
        }
    }
    auto fresh = std::shared_ptr<std::vector<ifc>>(new (std::nothrow) std::vector<ifc>());
    if (!fresh) {
        std::shared_ptr<const std::vector<ifc>> fallback;
        {
            tt::SysvScopedLock l(ifc_cache_lock);
            ifc_refreshing = false;
            ifc_undo.end();
            pthread_cond_broadcast(&ifc_cache_cv);
            fallback = ifc_cache_list;
        }
        tt_nosuspend_leave();
        return fallback ? fallback : std::shared_ptr<const std::vector<ifc>>(std::shared_ptr<void>{}, &g_empty_ifc_list);
    }
    std::vector<ifc> &list = *fresh;
    struct if_nameindex *ni = if_nameindex();
    struct if_key { size_t idx; std::string key; bool physical; };
    std::vector<if_key> order;
    for (struct if_nameindex *p = ni; p && p->if_index; p++) {
        ifc i; i.name = p->if_name; i.index = p->if_index;
        std::string t = sysfs(i.name, "type"), m = sysfs(i.name, "mtu"), sp = sysfs(i.name, "speed"), mac = sysfs(i.name, "address");
        int type = t.empty() ? 1 : atoi(t.c_str());
        char *rp = (type != 772 && i.name != "lo")
            ? realpath(("/sys/class/net/" + i.name + "/device").c_str(), nullptr) : nullptr;
        i.physical = rp != nullptr;
        if (type != 772 && i.name != "lo" && !i.physical && is_container_if(i.name)) { free(rp); continue; }
        std::string sort_key = rp ? std::string(rp) : i.name;
        free(rp);
        if (!m.empty()) i.mtu = atoi(m.c_str());
        struct stat st;
        i.wireless = !stat(("/sys/class/net/" + i.name + "/wireless").c_str(), &st) || !i.name.compare(0, 2, "wl");
        i.iftype = type == 772 ? 24 /* SOFTWARE_LOOPBACK */ : i.wireless ? 71 /* IEEE80211 */ : type == 1 ? 6 /* ETHERNET_CSMACD */ : type == 512 ? 23 /* PPP */ : 131 /* TUNNEL */;
        i.speed = speed_bps_of(sp);
        if (i.iftype != 24) {
            unsigned b[8]; int n = sscanf(mac.c_str(), "%x:%x:%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7]);
            if (n >= 6 && n <= 8) { i.maclen = n; for (int k = 0; k < n; k++) i.mac[k] = (uint8_t)b[k]; }
            tt_devenum_nic_info hw;
            bool hw_ok = i.physical && tt_devenum_nic(i.name, hw);
            if (!hw_ok) i.physical = false;
            i.desc = hw_ok ? hw.desc : i.wireless ? "Wireless Network Adapter" : "Ethernet Adapter";
        } else {
            i.alias = "Loopback Pseudo-Interface 1";
            i.desc = "Software Loopback Interface 1";
        }
        order.push_back({ list.size(), std::move(sort_key), i.physical });
        list.push_back(std::move(i));
    }
    if (ni) if_freenameindex(ni);
    /* Assign Windows friendly aliases ("Ethernet", "Wi-Fi", ...) in the exact same physical-first
     * order WMI's Win32_NetworkAdapter uses so NetConnectionID == FriendlyName == Alias. */
    std::sort(order.begin(), order.end(), [&](const if_key &a, const if_key &b) {
        if (a.physical != b.physical) return a.physical;
        if (a.key != b.key) return a.key < b.key;
        return list[a.idx].name < list[b.idx].name;
    });
    int eth_idx = 0, wifi_idx = 0;
    for (int pass = 0; pass < 2; pass++) {
        for (const if_key &k : order) {
            ifc &i = list[k.idx];
            if (i.iftype == 24 || (i.maclen > 0) != (pass == 0)) continue;
            i.alias = i.wireless
                ? (++wifi_idx == 1 ? std::string("Wi-Fi") : "Wi-Fi " + std::to_string(wifi_idx))
                : (++eth_idx == 1 ? std::string("Ethernet") : "Ethernet " + std::to_string(eth_idx));
        }
    }
    ifaddrs *ifs = nullptr;
    if (!getifaddrs(&ifs)) {
        for (ifaddrs *a = ifs; a; a = a->ifa_next)
            for (ifc &i : list) {
                if (i.name != a->ifa_name) continue;
                i.flags |= a->ifa_flags;
                if (!a->ifa_addr) continue;
                uaddr u = {}; u.prefix = prefix_len(a->ifa_netmask);
                if (a->ifa_addr->sa_family == AF_INET) { memcpy(&u.a, a->ifa_addr, sizeof(sockaddr_in)); i.v4.push_back(u); }
                if (a->ifa_addr->sa_family == AF_INET6) { memcpy(&u.a, a->ifa_addr, sizeof(sockaddr_in6)); i.v6.push_back(u); }
            }
        freeifaddrs(ifs);
    }
    gateways(list);
    std::shared_ptr<const std::vector<ifc>> out = fresh;
    {
        tt::SysvScopedLock l(ifc_cache_lock);
        /* a scan that began before the cached one (older target) does not replace it */
        if (!ifc_cache_ms || (int32_t)(target - ifc_clean_gen) >= 0) {
            ifc_cache_list = out;
            uint64_t now = ifc_now_ms();
            ifc_cache_ms = now ? now : 1;
            ifc_clean_gen = target;
        }
        ifc_refreshing = false;
        ifc_undo.end();
        pthread_cond_broadcast(&ifc_cache_cv);
    }
    tt_nosuspend_leave();
    return out;
}
std::vector<ifc> tt_net::interfaces()
{
    auto p = interfaces_shared();
    return p ? *p : std::vector<ifc>{};
}
namespace {
struct ResolvDnsCache {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    uint64_t checked_ms = 0;
    bool has_file = false;
    struct timespec mtim = {};
    off_t size = 0;
    ino_t ino = 0;
    std::vector<sockaddr_storage> servers;
};
ResolvDnsCache g_resolv_dns_cache;
}
std::vector<sockaddr_storage> tt_net::dns_servers()
{
    tt::KeepErrno keep_errno;
    std::vector<sockaddr_storage> out;
    uint64_t now = ifc_now_ms();
    if (!now) now = 1;
    bool have_cache = false, prev_has = false;
    struct timespec prev_mtim = {};
    off_t prev_size = 0;
    ino_t prev_ino = 0;
    {
        tt::SysvScopedLock l(g_resolv_dns_cache.lock);
        if (g_resolv_dns_cache.checked_ms && (now <= g_resolv_dns_cache.checked_ms || now - g_resolv_dns_cache.checked_ms < 1000u)) {
            if (tt::try_vec_grow(out, g_resolv_dns_cache.servers.size()))
                out.assign(g_resolv_dns_cache.servers.begin(), g_resolv_dns_cache.servers.end());
            return out;
        }
        have_cache = g_resolv_dns_cache.checked_ms != 0;
        prev_has = g_resolv_dns_cache.has_file;
        prev_mtim = g_resolv_dns_cache.mtim;
        prev_size = g_resolv_dns_cache.size;
        prev_ino = g_resolv_dns_cache.ino;
    }
    struct stat st = {};
    bool has_file = (stat("/etc/resolv.conf", &st) == 0);
    if (have_cache && has_file == prev_has &&
        (!has_file || (st.st_mtim.tv_sec == prev_mtim.tv_sec && st.st_mtim.tv_nsec == prev_mtim.tv_nsec &&
                       st.st_size == prev_size && st.st_ino == prev_ino))) {
        tt::SysvScopedLock l(g_resolv_dns_cache.lock);
        if (now > g_resolv_dns_cache.checked_ms) g_resolv_dns_cache.checked_ms = now;
        if (tt::try_vec_grow(out, g_resolv_dns_cache.servers.size()))
            out.assign(g_resolv_dns_cache.servers.begin(), g_resolv_dns_cache.servers.end());
        return out;
    }
    has_file = false;
    memset(&st, 0, sizeof st);
    if (FILE *f = fopen("/etc/resolv.conf", "re")) {
        has_file = (fstat(fileno(f), &st) == 0);
        std::string line;
        while (tt_getline_str(f, line)) {
            size_t c = line.find_first_of("#;");
            if (c != std::string::npos) line.resize(c);
            char addr[64];
            if (sscanf(line.c_str(), " nameserver %63s", addr) != 1) continue;
            sockaddr_storage s = {};
            if (inet_pton(AF_INET, addr, &((sockaddr_in *)&s)->sin_addr) == 1) s.ss_family = AF_INET;
            else {
                uint32_t scope = 0;
                if (char *pct = strchr(addr, '%')) {
                    *pct++ = 0;
                    if (*pct) {
                        scope = if_nametoindex(pct);
                        if (!scope) {
                            char *end = nullptr;
                            unsigned long v = strtoul(pct, &end, 10);
                            if (end && *end == 0 && v <= 0xFFFFFFFFul) scope = (uint32_t)v;
                        }
                    }
                }
                sockaddr_in6 *s6 = (sockaddr_in6 *)&s;
                if (inet_pton(AF_INET6, addr, &s6->sin6_addr) == 1) {
                    s.ss_family = AF_INET6;
                    s6->sin6_scope_id = scope;
                } else continue;
            }
            if (!tt::try_vec_grow(out, out.size() + 1)) break;
            out.push_back(s);
        }
        fclose(f);
    }
    std::vector<sockaddr_storage> cache_copy, old_servers;
    if (tt::try_vec_grow(cache_copy, out.size())) {
        cache_copy.assign(out.begin(), out.end());
        tt::SysvScopedLock l(g_resolv_dns_cache.lock);
        old_servers.swap(g_resolv_dns_cache.servers);
        g_resolv_dns_cache.servers.swap(cache_copy);
        g_resolv_dns_cache.has_file = has_file;
        g_resolv_dns_cache.mtim = st.st_mtim;
        g_resolv_dns_cache.size = st.st_size;
        g_resolv_dns_cache.ino = st.st_ino;
        if (now > g_resolv_dns_cache.checked_ms) g_resolv_dns_cache.checked_ms = now;
    }
    return out;
}
/* NetLuidIndex: the interface index, 0 for the loopback pseudo-interface (Windows: "loopback_0", LUID 0x18000000000000) */
uint64_t tt_net::luid_of(const ifc &i) { return ((uint64_t)i.iftype << 48) | ((uint64_t)(i.iftype == 24 ? 0 : i.index & 0xFFFFFF) << 24); }
IP_GUID tt_net::guid_of(const std::string &name)   /* stable per interface name */
{
    IP_GUID g; tt_fp::adapter_guid(name, &g);   /* the same in WMI (Win32_NetworkAdapter GUID) */
    return g;
}
std::string tt_net::guid_str(const IP_GUID &g)
{
    return tt_guid_format_a(g, true, true);
}
bool tt_net::is_foreign_if(const std::string &n) { tt::KeepErrno keep_errno; return !if_nametoindex(n.c_str()) && tt_fp::host_path("").empty(); }   /* (a fake host has only files) */
bool tt_net::up(const ifc &i) { return (i.flags & IFF_UP) && ((i.flags & IFF_RUNNING) || i.iftype == 24); }
namespace {
int win_addr_len(const sockaddr_storage &a) { return a.ss_family == AF_INET6 ? 28 : 16; }
void win_addr(const sockaddr_storage &a, void *out)
{
    memcpy(out, &a, (size_t)win_addr_len(a));
    if (a.ss_family == AF_INET6) ((uint16_t *)out)[0] = WS_AF_INET6;
}
bool family_ok(ULONG family, int host) { return !family || (family == AF_INET && host == AF_INET) || (family == WS_AF_INET6 && host == AF_INET6); }
unsigned internet_oif(int fam);
/* NLM_CONNECTIVITY of one adapter (netlist.h); oif4/oif6: internet_oif's */
unsigned connectivity_of(const ifc &i, unsigned oif4, unsigned oif6)
{
    if (i.iftype == 24 || !up(i)) return 0;
    bool g6 = false;
    for (const uaddr &u : i.v6) {
        const uint8_t *b = ((const sockaddr_in6 *)&u.a)->sin6_addr.s6_addr;
        if (!(b[0] == 0xfe && (b[1] & 0xc0) == 0x80) && !IN6_IS_ADDR_LOOPBACK((const in6_addr *)b)) g6 = true;
    }
    unsigned c = i.v4.empty() ? TT_NLM_IPV4_NOTRAFFIC : oif4 != i.index ? TT_NLM_IPV4_SUBNET : TT_NLM_IPV4_INTERNET;
    return c | (!g6 ? TT_NLM_IPV6_NOTRAFFIC : oif6 != i.index ? TT_NLM_IPV6_SUBNET : TT_NLM_IPV6_INTERNET);
}

/* lays a result out twice: once to measure (base == NULL), once to write */
struct bump {
    char *base; size_t off = 0;
    template <class T> T *get(size_t n = sizeof(T)) { off = (off + 7) & ~(size_t)7; T *p = base ? (T *)(base + off) : nullptr; if (p) memset((void *)p, 0, n); off += n; return p; }
};
}

/* ------------------------------------------------------------------ GetAdaptersAddresses */

struct ADDR_NODE {
    union {
        ULONGLONG Alignment;
        struct { ULONG Length; DWORD Flags; };
    };
    ADDR_NODE *Next; SOCKADDR_REF Address;
};   /* anycast/multicast/DNS/gateway/WINS */
struct UNICAST_NODE {
    union {
        ULONGLONG Alignment;
        struct { ULONG Length; DWORD Flags; };
    };
    UNICAST_NODE *Next; SOCKADDR_REF Address;
    int PrefixOrigin, SuffixOrigin, DadState; ULONG ValidLifetime, PreferredLifetime, LeaseLifetime; uint8_t OnLinkPrefixLength;
};
struct PREFIX_NODE {
    union {
        ULONGLONG Alignment;
        struct { ULONG Length; DWORD Flags; };
    };
    PREFIX_NODE *Next; SOCKADDR_REF Address; ULONG PrefixLength;
};
struct DNS_SUFFIX_NODE { DNS_SUFFIX_NODE *Next; WCHAR String[256]; };
struct ADAPTER {
    union {
        ULONGLONG Alignment;
        struct { ULONG Length; DWORD IfIndex; };
    };
    ADAPTER *Next;
    char *AdapterName;
    UNICAST_NODE *FirstUnicastAddress;
    ADDR_NODE *FirstAnycastAddress, *FirstMulticastAddress, *FirstDnsServerAddress;
    WCHAR *DnsSuffix, *Description, *FriendlyName;
    BYTE PhysicalAddress[8]; ULONG PhysicalAddressLength;
    ULONG Flags, Mtu, IfType; int OperStatus; DWORD Ipv6IfIndex;
    ULONG ZoneIndices[16];
    PREFIX_NODE *FirstPrefix;
    ULONG64 TransmitLinkSpeed, ReceiveLinkSpeed;
    ADDR_NODE *FirstWinsServerAddress, *FirstGatewayAddress;
    ULONG Ipv4Metric, Ipv6Metric;
    ULONG64 Luid;
    SOCKADDR_REF Dhcpv4Server;
    ULONG CompartmentId;
    IP_GUID NetworkGuid;
    int ConnectionType, TunnelType;
    SOCKADDR_REF Dhcpv6Server;
    BYTE Dhcpv6ClientDuid[130]; ULONG Dhcpv6ClientDuidLength, Dhcpv6Iaid;
    DNS_SUFFIX_NODE *FirstDnsSuffix;
};
static_assert(sizeof(ADAPTER) == (TT_64 ? 448 : 376) && alignof(ADAPTER) == 8 && offsetof(ADAPTER, Luid) == (TT_64 ? 224 : 176) && offsetof(ADAPTER, FirstDnsSuffix) == (TT_64 ? 440 : 368), "IP_ADAPTER_ADDRESSES_LH layout");
static_assert(sizeof(UNICAST_NODE) == (TT_64 ? 64 : 48) && alignof(UNICAST_NODE) == 8 && sizeof(ADDR_NODE) == (TT_64 ? 32 : 24) && alignof(ADDR_NODE) == 8 && sizeof(PREFIX_NODE) == (TT_64 ? 40 : 24) && alignof(PREFIX_NODE) == 8, "address node layouts");

static WCHAR *put_wstr(bump &b, const std::string &s)
{
    WCHAR *w = b.get<WCHAR>((s.size() + 1) * 2);
    if (w) tt_utf8_to_utf16(s.c_str(), -1, w, (int)s.size() + 1);
    return w;
}
static SOCKADDR_REF put_addr(bump &b, const sockaddr_storage &a)
{
    SOCKADDR_REF r = { b.get<char>((size_t)win_addr_len(a)), win_addr_len(a) };
    if (r.lpSockaddr) win_addr(a, r.lpSockaddr);
    return r;
}
static size_t layout_adapters(char *base, ULONG family, ULONG flags, const std::vector<const ifc *> &list, const std::vector<sockaddr_storage> &dns)
{
    bump b{ base };
    ADAPTER *prev = nullptr;
    for (const ifc *ip : list) {
        const ifc &i = *ip;
        ADAPTER *ad = b.get<ADAPTER>();
        if (ad) {
            if (prev) prev->Next = ad;
            ad->Length = sizeof *ad; ad->IfIndex = i.index; ad->Ipv6IfIndex = i.index;
            ad->PhysicalAddressLength = (ULONG)i.maclen; memcpy(ad->PhysicalAddress, i.mac, 8);
            ad->Flags = 0x01 | 0x02 | (!i.v4.empty() ? 0x80 : 0) | (!i.v6.empty() ? 0x100 : 0);   /* DDNS, register suffix, IPv4/IPv6 enabled */
            if (!(i.flags & IFF_MULTICAST)) ad->Flags |= 0x10;
            ad->Mtu = (ULONG)i.mtu; ad->IfType = (ULONG)i.iftype;
            ad->OperStatus = up(i) ? 1 : 2;
            ad->ZoneIndices[1] = ad->ZoneIndices[2] = i.index;
            ad->TransmitLinkSpeed = ad->ReceiveLinkSpeed = i.speed;
            ad->Ipv4Metric = ad->Ipv6Metric = i.iftype == 24 ? 75 : 25;
            ad->Luid = luid_of(i);
            ad->CompartmentId = 1;
            ad->NetworkGuid = guid_of(i.name + "/network");
            ad->ConnectionType = 1;   /* NET_IF_CONNECTION_DEDICATED */
            prev = ad;
        }
        std::string gs = guid_str(guid_of(i.name));
        char *name = b.get<char>(gs.size() + 1);
        if (name) { memcpy(name, gs.c_str(), gs.size() + 1); ad->AdapterName = name; }
        WCHAR *suffix = put_wstr(b, "");
        WCHAR *fname = put_wstr(b, i.alias.empty() ? i.name : i.alias), *desc = put_wstr(b, i.desc.empty() ? i.name : i.desc);
        if (ad) { ad->DnsSuffix = suffix; ad->Description = desc; ad->FriendlyName = (flags & 0x20) ? suffix : fname; }
        if (!(flags & 0x01)) {   /* unicast addresses */
            UNICAST_NODE **tail = ad ? &ad->FirstUnicastAddress : nullptr;
            for (const std::vector<uaddr> *v : { &i.v4, &i.v6 })
                for (const uaddr &u : *v) {
                    if (!family_ok(family, u.a.ss_family)) continue;
                    UNICAST_NODE *n = b.get<UNICAST_NODE>();
                    SOCKADDR_REF r = put_addr(b, u.a);
                    if (!n) continue;
                    bool ll = u.a.ss_family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&((const sockaddr_in6 *)&u.a)->sin6_addr);
                    n->Length = sizeof *n; n->Flags = i.iftype == 24 ? 0 : 1;   /* IP_ADAPTER_ADDRESS_DNS_ELIGIBLE */
                    n->Address = r;
                    const bool lo = i.iftype == 24;
                    n->PrefixOrigin = ll || lo ? 2 /* WellKnown */ : 1 /* Manual */; n->SuffixOrigin = ll ? 4 /* LinkLayerAddress */ : lo ? 2 /* WellKnown */ : 1;
                    n->DadState = 4;   /* IpDadStatePreferred */
                    n->ValidLifetime = n->PreferredLifetime = n->LeaseLifetime = 0xFFFFFFFF;
                    n->OnLinkPrefixLength = (uint8_t)u.prefix;
                    *tail = n; tail = &n->Next;
                }
        }
        if (!(flags & 0x08) && up(i) && i.iftype != 24) {   /* DNS servers */
            ADDR_NODE **tail = ad ? &ad->FirstDnsServerAddress : nullptr;
            for (const sockaddr_storage &d : dns) {
                if (!family_ok(family, d.ss_family)) continue;
                ADDR_NODE *n = b.get<ADDR_NODE>();
                SOCKADDR_REF r = put_addr(b, d);
                if (n) { n->Length = sizeof *n; n->Address = r; *tail = n; tail = &n->Next; }
            }
        }
        if (flags & 0x10) {   /* GAA_FLAG_INCLUDE_PREFIX: the on-link networks */
            PREFIX_NODE **tail = ad ? &ad->FirstPrefix : nullptr;
            for (const std::vector<uaddr> *v : { &i.v4, &i.v6 })
                for (const uaddr &u : *v) {
                    if (!family_ok(family, u.a.ss_family)) continue;
                    sockaddr_storage net = u.a;
                    uint8_t *p = net.ss_family == AF_INET ? (uint8_t *)&((sockaddr_in *)&net)->sin_addr : (uint8_t *)&((sockaddr_in6 *)&net)->sin6_addr;
                    int bytes = net.ss_family == AF_INET ? 4 : 16;
                    for (int k = 0; k < bytes; k++) { int keep = u.prefix - k * 8; p[k] &= keep >= 8 ? 0xFF : keep <= 0 ? 0 : (uint8_t)(0xFF << (8 - keep)); }
                    PREFIX_NODE *n = b.get<PREFIX_NODE>();
                    SOCKADDR_REF r = put_addr(b, net);
                    if (n) { n->Length = sizeof *n; n->Address = r; n->PrefixLength = (ULONG)u.prefix; *tail = n; tail = &n->Next; }
                }
        }
        if (flags & 0x80) {   /* GAA_FLAG_INCLUDE_GATEWAYS */
            ADDR_NODE **tail = ad ? &ad->FirstGatewayAddress : nullptr;
            for (const std::vector<sockaddr_storage> *v : { &i.gw4, &i.gw6 })
                for (const sockaddr_storage &g : *v) {
                    if (!family_ok(family, g.ss_family)) continue;
                    ADDR_NODE *n = b.get<ADDR_NODE>();
                    SOCKADDR_REF r = put_addr(b, g);
                    if (n) { n->Length = sizeof *n; n->Address = r; *tail = n; tail = &n->Next; }
                }
        }
    }
    return b.off;
}
static WINAPI ULONG tt_GetAdaptersAddresses(ULONG family, ULONG flags, void *reserved, void *buf, ULONG *size)
{
    (void)reserved;
    if (!size || !tt_mem_writable(size, sizeof *size) || (family && family != AF_INET && family != WS_AF_INET6)) return ERR_INVALID_PARAMETER;
    ULONG avail = 0;
    if (!tt_peek_copy(&avail, size, sizeof avail)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    auto all_sp = interfaces_shared();
    const std::vector<ifc> &all = *all_sp;
    std::vector<const ifc *> list;
    list.reserve(all.size());
    for (const ifc &i : all) {
        if (!family || (family == AF_INET && !i.v4.empty()) || (family == WS_AF_INET6 && !i.v6.empty()) || (flags & 0x100))
            list.push_back(&i);
    }
    if (list.empty()) return ERR_NO_DATA;
    /* Windows lists the loopback pseudo-interface last */
    std::stable_partition(list.begin(), list.end(), [](const ifc *i) { return i->iftype != 24; });
    std::vector<sockaddr_storage> dns = dns_servers();
    size_t need = layout_adapters(nullptr, family, flags, list, dns);
    if (!buf || avail < need) {
        ULONG uneed = (ULONG)need;
        return tt_poke_copy(size, &uneed, sizeof uneed) ? ERR_BUFFER_OVERFLOW : ERR_INVALID_PARAMETER;
    }
    if (!tt_mem_writable(buf, need)) return ERR_INVALID_PARAMETER;
    layout_adapters((char *)buf, family, flags, list, dns);
    return NO_ERROR_;
}

/* ------------------------------------------------------------------ GetAdaptersInfo (IPv4, no loopback) */

struct IP_ADDR_STR { IP_ADDR_STR *Next; char IpAddress[16]; char IpMask[16]; DWORD Context; };
struct ADAPTER_INFO {
    ADAPTER_INFO *Next; DWORD ComboIndex;
    char AdapterName[260]; char Description[132];
    UINT AddressLength; BYTE Address[8]; DWORD Index; UINT Type; UINT DhcpEnabled;
    IP_ADDR_STR *CurrentIpAddress;
    IP_ADDR_STR IpAddressList, GatewayList, DhcpServer;
    BOOL HaveWins;
    IP_ADDR_STR PrimaryWinsServer, SecondaryWinsServer;
    LONG_PTR LeaseObtained, LeaseExpires;
};
static_assert(sizeof(ADAPTER_INFO) == (TT_64 ? 704 : 640) && sizeof(IP_ADDR_STR) == (TT_64 ? 48 : 40), "IP_ADAPTER_INFO layout");

static void ipstr(char out[16], const sockaddr_storage *a) { inet_ntop(AF_INET, &((const sockaddr_in *)a)->sin_addr, out, 16); }
static void maskstr(char out[16], int prefix) { in_addr m; m.s_addr = prefix ? htonl(0xFFFFFFFFu << (32 - prefix)) : 0; inet_ntop(AF_INET, &m, out, 16); }
static WINAPI DWORD tt_GetAdaptersInfo(ADAPTER_INFO *buf, ULONG *size)
{
    if (!size || !tt_mem_writable(size, sizeof *size)) return ERR_INVALID_PARAMETER;
    ULONG avail = 0;
    if (!tt_peek_copy(&avail, size, sizeof avail)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    auto all_p = interfaces_shared();
    const std::vector<ifc> &all = all_p ? *all_p : g_empty_ifc_list;
    std::vector<const ifc *> list;
    list.reserve(all.size());
    for (const ifc &i : all) if (i.iftype != 24) list.push_back(&i);
    if (list.empty()) return ERR_NO_DATA;
    size_t need = 0;
    for (const ifc *ip : list) need += sizeof(ADAPTER_INFO) + (ip->v4.size() > 1 ? (ip->v4.size() - 1) * sizeof(IP_ADDR_STR) : 0);
    if (!buf || avail < need) {
        ULONG uneed = (ULONG)need;
        return tt_poke_copy(size, &uneed, sizeof uneed) ? ERR_BUFFER_OVERFLOW : ERR_INVALID_PARAMETER;
    }
    if (!tt_mem_writable(buf, need)) return ERR_INVALID_PARAMETER;
    tt::TryBuf staged;
    if (!staged.resize(need)) return ERR_NOT_ENOUGH_MEMORY;
    ADAPTER_INFO *a = (ADAPTER_INFO *)staged.data();
    IP_ADDR_STR *extra = (IP_ADDR_STR *)(a + list.size());
    auto gptr = [&](const void *hp) -> void * { return (char *)buf + ((const char *)hp - staged.data()); };
    for (size_t k = 0; k < list.size(); k++, a++) {
        const ifc &i = *list[k];
        a->Next = k + 1 < list.size() ? (ADAPTER_INFO *)gptr(a + 1) : nullptr;
        a->ComboIndex = a->Index = i.index;
        snprintf(a->AdapterName, sizeof a->AdapterName, "%s", guid_str(guid_of(i.name)).c_str());
        snprintf(a->Description, sizeof a->Description, "%s", (i.desc.empty() ? i.name : i.desc).c_str());
        a->AddressLength = (UINT)i.maclen; memcpy(a->Address, i.mac, 8);
        a->Type = i.iftype == 71 ? 71 : i.iftype == 6 ? 6 : 1;   /* MIB_IF_TYPE_ETHERNET, IEEE80211, OTHER */
        a->CurrentIpAddress = (IP_ADDR_STR *)gptr(&a->IpAddressList);
        strcpy(a->IpAddressList.IpAddress, "0.0.0.0"); strcpy(a->IpAddressList.IpMask, "0.0.0.0");
        IP_ADDR_STR *s = &a->IpAddressList;
        for (size_t n = 0; n < i.v4.size(); n++) {
            if (n) { s->Next = (IP_ADDR_STR *)gptr(extra); s = extra++; }
            ipstr(s->IpAddress, &i.v4[n].a); maskstr(s->IpMask, i.v4[n].prefix);
        }
        strcpy(a->GatewayList.IpAddress, "0.0.0.0"); strcpy(a->GatewayList.IpMask, "255.255.255.255");
        if (!i.gw4.empty()) ipstr(a->GatewayList.IpAddress, &i.gw4[0]);
        strcpy(a->DhcpServer.IpAddress, "0.0.0.0");
    }
    return tt_poke_copy(buf, staged.data(), need) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}

/* ------------------------------------------------------------------ interface tables */

struct IF_ROW2 {
    ULONG64 InterfaceLuid; DWORD InterfaceIndex; IP_GUID InterfaceGuid;
    WCHAR Alias[257], Description[257];
    ULONG PhysicalAddressLength; BYTE PhysicalAddress[32], PermanentPhysicalAddress[32];
    ULONG Mtu, Type; int TunnelType, MediaType, PhysicalMediumType, AccessType, DirectionType;
    BYTE InterfaceAndOperStatusFlags;
    int OperStatus, AdminStatus, MediaConnectState;
    IP_GUID NetworkGuid;
    int ConnectionType;
    ULONG64 TransmitLinkSpeed, ReceiveLinkSpeed;
    ULONG64 InOctets, InUcastPkts, InNUcastPkts, InDiscards, InErrors, InUnknownProtos, InUcastOctets, InMulticastOctets, InBroadcastOctets;
    ULONG64 OutOctets, OutUcastPkts, OutNUcastPkts, OutDiscards, OutErrors, OutUcastOctets, OutMulticastOctets, OutBroadcastOctets, OutQLen;
};
static_assert(sizeof(IF_ROW2) == 1352 && offsetof(IF_ROW2, TransmitLinkSpeed) == 1192, "MIB_IF_ROW2 layout");

uint64_t tt_net::stat_of(const ifc &i, const char *name) { tt::KeepErrno keep_errno; std::string v = sysfs(i.name, (std::string("statistics/") + name).c_str()); return v.empty() ? 0 : strtoull(v.c_str(), nullptr, 10); }
static void fill_row(IF_ROW2 *r, const ifc &i)
{
    memset(r, 0, sizeof *r);
    r->InterfaceLuid = luid_of(i); r->InterfaceIndex = i.index; r->InterfaceGuid = guid_of(i.name);
    tt_utf8_to_utf16((i.alias.empty() ? i.name : i.alias).c_str(), -1, r->Alias, 257);
    tt_utf8_to_utf16((i.desc.empty() ? i.name : i.desc).c_str(), -1, r->Description, 257);
    r->PhysicalAddressLength = (ULONG)i.maclen; memcpy(r->PhysicalAddress, i.mac, 8); memcpy(r->PermanentPhysicalAddress, i.mac, 8);
    {   /* the burned-in address where the driver has one (bug: always the current one, which NetworkManager may randomise) */
        unsigned char perm[8]; unsigned plen = 0;
        if ((ULONG)i.maclen && tt_fp::permanent_mac(i.name, perm, &plen) && plen == (unsigned)i.maclen) memcpy(r->PermanentPhysicalAddress, perm, plen);
    }
    r->Mtu = (ULONG)i.mtu; r->Type = (ULONG)i.iftype;
    r->TunnelType = i.iftype == 131 ? 1 /* TUNNEL_TYPE_OTHER */ : 0;
    r->MediaType = i.wireless ? 16 /* NdisMediumNative802_11 */ : 0 /* NdisMedium802_3 */;
    r->PhysicalMediumType = i.wireless ? 9 : i.iftype == 6 ? 14 : 0;
    r->AccessType = i.iftype == 24 ? 1 /* LOOPBACK */ : 2 /* BROADCAST */;
    bool hw = i.iftype == 6 || i.iftype == 71;
    r->InterfaceAndOperStatusFlags = (BYTE)((hw ? 0x01 | 0x04 : 0) | (up(i) ? 0 : 0x10));   /* HardwareInterface, ConnectorPresent, NotMediaConnected */
    r->OperStatus = up(i) ? 1 : 2;
    r->AdminStatus = (i.flags & IFF_UP) ? 1 : 2;
    r->MediaConnectState = up(i) ? 1 : 2;
    r->NetworkGuid = guid_of(i.name + "/network");
    r->ConnectionType = 1;
    r->TransmitLinkSpeed = r->ReceiveLinkSpeed = i.speed;
    r->InOctets = stat_of(i, "rx_bytes"); r->InUcastPkts = stat_of(i, "rx_packets"); r->InNUcastPkts = stat_of(i, "multicast");
    r->InDiscards = stat_of(i, "rx_dropped"); r->InErrors = stat_of(i, "rx_errors"); r->InUcastOctets = r->InOctets;
    r->OutOctets = stat_of(i, "tx_bytes"); r->OutUcastPkts = stat_of(i, "tx_packets");
    r->OutDiscards = stat_of(i, "tx_dropped"); r->OutErrors = stat_of(i, "tx_errors"); r->OutUcastOctets = r->OutOctets;
}
static pthread_mutex_t g_mib_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<void *> g_mib_tables;
static bool mib_track(void *p)
{
    if (!p) return false;
    tt::SysvScopedLock l(g_mib_lock);
    if (!tt::try_hash_insert_probe(g_mib_tables)) return false;
    g_mib_tables.insert(p);
    return true;
}
static WINAPI void tt_FreeMibTable(void *p);
static WINAPI DWORD tt_GetIfTable2(void **table)
{
    if (!table) {
        static void *re;
        ULONG_PTR info[2] = { 1 /* write */, 0 };
        ((void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *))tt_cached_builtin(&re, "kernel32", "RaiseException"))(0xC0000005u, 0, 2, info);
        return ERR_INVALID_PARAMETER;
    }
    if (!tt_mem_writable(table, sizeof *table)) return ERR_INVALID_PARAMETER;
    auto list_p = interfaces_shared();
    const std::vector<ifc> &list = list_p ? *list_p : g_empty_ifc_list;
    size_t rows_bytes = 0, need = 0;
    if (!tt::checked_mul(list.size(), sizeof(IF_ROW2), &rows_bytes) ||
        !tt::checked_add((size_t)8, rows_bytes, &need))
        return ERR_NOT_ENOUGH_MEMORY;
    char *t = (char *)tt_heap_alloc(need, true);
    if (!t) return ERR_NOT_ENOUGH_MEMORY;
    *(ULONG *)t = (ULONG)list.size();
    for (size_t k = 0; k < list.size(); k++) fill_row((IF_ROW2 *)(t + 8) + k, list[k]);
    if (!mib_track(t)) { tt_heap_free(t); return ERR_NOT_ENOUGH_MEMORY; }
    if (!tt_poke(table, (void *)t)) { tt_FreeMibTable(t); return ERR_INVALID_PARAMETER; }
    tt_set_last_error(0);
    return NO_ERROR_;
}
static WINAPI DWORD tt_GetIfTable2Ex(int level, void **table)
{
    if ((unsigned)level > 2) return ERR_INVALID_PARAMETER;
    return tt_GetIfTable2(table);
}
[[gnu::noinline]] static void free_mib_table_sysv(void *p)
{
    { tt::SysvScopedLock l(g_mib_lock); if (!g_mib_tables.erase(p)) return; }
    tt_heap_free(p);
}
static WINAPI void tt_FreeMibTable(void *p)
{
    if (!p) return;
    free_mib_table_sysv(p);
}
bool tt_net::find_if(const std::vector<ifc> &list, uint64_t luid, DWORD index, const ifc **out)
{
    for (const ifc &i : list) if ((luid && luid_of(i) == luid) || (!luid && index && i.index == index)) { *out = &i; return true; }
    return false;
}
static WINAPI DWORD tt_GetIfEntry2(IF_ROW2 *row)
{
    if (!row || !tt_mem_readable(row, sizeof *row) || !tt_mem_writable(row, sizeof *row)) return ERR_INVALID_PARAMETER;
    ULONG64 luid = 0; DWORD index = 0;
    if (!tt_peek_copy(&luid, &row->InterfaceLuid, sizeof luid) || !tt_peek_copy(&index, &row->InterfaceIndex, sizeof index))
        return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    if (!luid && !index) return ERR_INVALID_PARAMETER;
    auto list_p = interfaces_shared();
    const std::vector<ifc> &list = list_p ? *list_p : g_empty_ifc_list;
    const ifc *i;
    if (!find_if(list, luid, index, &i)) return ERR_FILE_NOT_FOUND;
    IF_ROW2 out;
    fill_row(&out, *i);
    return tt_poke_copy(row, &out, sizeof out) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_GetIfEntry2Ex(int level, IF_ROW2 *row)
{
    if ((unsigned)level > 2) return ERR_INVALID_PARAMETER;
    return tt_GetIfEntry2(row);
}
static WINAPI DWORD tt_GetNumberOfInterfaces(DWORD *n)
{
    if (!n || !tt_mem_writable(n, sizeof *n)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    auto list_p = interfaces_shared();
    DWORD cnt = (DWORD)(list_p ? list_p->size() : 0u);
    return tt_poke_copy(n, &cnt, sizeof cnt) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}

struct INDEX_MAP { ULONG Index; WCHAR Name[128]; };
static WINAPI DWORD tt_GetInterfaceInfo(void *buf, ULONG *size)
{
    if (!size || !tt_mem_writable(size, sizeof *size)) return ERR_INVALID_PARAMETER;
    ULONG avail = 0;
    if (!tt_peek_copy(&avail, size, sizeof avail)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    auto all_p = interfaces_shared();
    const std::vector<ifc> &all = all_p ? *all_p : g_empty_ifc_list;
    std::vector<const ifc *> list;
    list.reserve(all.size());
    for (const ifc &i : all) if (i.iftype != 24) list.push_back(&i);
    ULONG need = (ULONG)(4 + list.size() * sizeof(INDEX_MAP));
    if (!buf || avail < need) {
        return tt_poke_copy(size, &need, sizeof need) ? ERR_INSUFFICIENT_BUFFER : ERR_INVALID_PARAMETER;
    }
    if (!tt_mem_writable(buf, need)) return ERR_INVALID_PARAMETER;
    tt::TryBuf staged;
    if (!staged.resize(need)) return ERR_NOT_ENOUGH_MEMORY;
    LONG cnt = (LONG)list.size();
    memcpy(staged.data(), &cnt, 4);
    INDEX_MAP *m = (INDEX_MAP *)(staged.data() + 4);
    for (size_t k = 0; k < list.size(); k++) {
        m[k].Index = list[k]->index;
        std::string n = "\\DEVICE\\TCPIP_" + guid_str(guid_of(list[k]->name));
        tt_utf8_to_utf16(n.c_str(), -1, m[k].Name, 128);
    }
    return tt_poke_copy(buf, staged.data(), need) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
struct IPADDR_ROW { DWORD dwAddr, dwIndex, dwMask, dwBCastAddr, dwReasmSize; unsigned short unused1, wType; };
static WINAPI DWORD tt_GetIpAddrTable(void *buf, ULONG *size, BOOL order)
{
    if (!size || !tt_mem_writable(size, sizeof *size)) return ERR_INVALID_PARAMETER;
    ULONG avail = 0;
    if (!tt_peek_copy(&avail, size, sizeof avail)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    auto list_p = interfaces_shared();
    const std::vector<ifc> &list = list_p ? *list_p : g_empty_ifc_list;
    std::vector<IPADDR_ROW> rows;
    for (const ifc &i : list)
        for (const uaddr &u : i.v4) {
            IPADDR_ROW r = {};
            r.dwAddr = ((sockaddr_in *)&u.a)->sin_addr.s_addr; r.dwIndex = i.index;
            r.dwMask = u.prefix ? htonl(0xFFFFFFFFu << (32 - u.prefix)) : 0;
            r.dwBCastAddr = 1; r.dwReasmSize = 65535; r.wType = 1;   /* MIB_IPADDR_PRIMARY */
            rows.push_back(r);
        }
    /* bOrder: ascending by address (audit2 3.6: ignored) */
    if (order) std::stable_sort(rows.begin(), rows.end(), [](const IPADDR_ROW &a, const IPADDR_ROW &b) { return ntohl(a.dwAddr) < ntohl(b.dwAddr); });
    ULONG need = (ULONG)(4 + rows.size() * sizeof(IPADDR_ROW));
    if (!buf || avail < need) {
        return tt_poke_copy(size, &need, sizeof need) ? ERR_INSUFFICIENT_BUFFER : ERR_INVALID_PARAMETER;
    }
    if (!tt_mem_writable(buf, need)) return ERR_INVALID_PARAMETER;
    tt::TryBuf staged;
    if (!staged.resize(need)) return ERR_NOT_ENOUGH_MEMORY;
    DWORD cnt = (DWORD)rows.size();
    memcpy(staged.data(), &cnt, 4);
    if (!rows.empty()) memcpy(staged.data() + 4, rows.data(), rows.size() * sizeof(IPADDR_ROW));
    return tt_poke_copy(buf, staged.data(), need) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}

/* FIXED_INFO: host name, domain, DNS servers */
struct FIXED_INFO_ { char HostName[132], DomainName[132]; IP_ADDR_STR *CurrentDnsServer; IP_ADDR_STR DnsServerList; UINT NodeType; char ScopeId[260]; UINT EnableRouting, EnableProxy, EnableDns; };
static_assert(sizeof(FIXED_INFO_) == (TT_64 ? 600 : 584), "FIXED_INFO layout");
static WINAPI DWORD tt_GetNetworkParams(FIXED_INFO_ *fi, ULONG *size)
{
    if (!size || !tt_mem_writable(size, sizeof *size)) return ERR_INVALID_PARAMETER;
    ULONG avail = 0;
    if (!tt_peek_copy(&avail, size, sizeof avail)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    std::vector<sockaddr_storage> dns, all = dns_servers();
    for (auto &d : all) if (d.ss_family == AF_INET) dns.push_back(d);
    ULONG need = (ULONG)(sizeof(FIXED_INFO_) + (dns.size() > 1 ? (dns.size() - 1) * sizeof(IP_ADDR_STR) : 0));
    if (!fi || avail < need) {
        return tt_poke_copy(size, &need, sizeof need) ? ERR_BUFFER_OVERFLOW : ERR_INVALID_PARAMETER;
    }
    if (!tt_mem_writable(fi, need)) return ERR_INVALID_PARAMETER;
    tt::TryBuf staged;
    if (!staged.resize(need)) return ERR_NOT_ENOUGH_MEMORY;
    FIXED_INFO_ *sf = (FIXED_INFO_ *)staged.data();
    auto gptr = [&](const void *hp) -> IP_ADDR_STR * { return (IP_ADDR_STR *)((char *)fi + ((const char *)hp - staged.data())); };
    snprintf(sf->DomainName, sizeof sf->DomainName, "%s", tt_fp::dns_domain().c_str());   /* Tcpip\\Parameters Domain (was the live host's suffix) */
    snprintf(sf->HostName, sizeof sf->HostName, "%s", tt_fp::dns_host_name().c_str());   /* gethostname's (was the live host name) */
    IP_ADDR_STR *s = &sf->DnsServerList, *extra = (IP_ADDR_STR *)(sf + 1);
    for (size_t k = 0; k < dns.size(); k++) { if (k) { s->Next = gptr(extra); s = extra++; } ipstr(s->IpAddress, &dns[k]); }
    sf->CurrentDnsServer = dns.empty() ? nullptr : gptr(&sf->DnsServerList);
    sf->NodeType = 8;   /* HYBRID_NODETYPE */
    sf->EnableDns = 1;
    return tt_poke_copy(fi, staged.data(), need) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}

/* ------------------------------------------------------------------ names, indexes, LUIDs */

/* Windows NDIS interface name from NET_LUID: "<prefix>_<NetLuidIndex>" */
static std::string luid_name(uint64_t luid)
{
    unsigned type = (unsigned)((luid >> 48) & 0xFFFFu);
    unsigned idx = (unsigned)((luid >> 24) & 0xFFFFFFu);
    const char *p = nullptr;
    switch (type) {
    case 1: p = "other"; break;
    case 6: p = "ethernet"; break;
    case 9: p = "tokenring"; break;
    case 23: p = "ppp"; break;
    case 24: p = "loopback"; break;
    case 37: p = "atm"; break;
    case 71: p = "wireless"; break;
    case 131: p = "tunnel"; break;
    case 144: p = "ieee1394"; break;
    }
    char buf[64];
    if (p) snprintf(buf, sizeof buf, "%s_%u", p, idx);
    else snprintf(buf, sizeof buf, "iftype%u_%u", type, idx);
    return buf;
}
static WINAPI DWORD tt_if_nametoindex(const char *name)
{
    tt::KeepErrno keep_errno;
    std::string local;
    if (!name || !tt_peek_guest_astr(name, local) || local.empty()) return 0;
    for (auto list_sp = interfaces_shared(); const ifc &i : *list_sp)
        if (luid_name(luid_of(i)) == local) return i.index;
    return if_nametoindex(local.c_str());
}
static WINAPI char *tt_if_indextoname(DWORD idx, char *buf)
{
    tt_set_last_error(0);
    if (!idx || !buf || !tt_mem_writable(buf, 1)) return nullptr;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *i = nullptr;
    if (!find_if(list, 0, idx, &i)) return nullptr;
    std::string nm = luid_name(luid_of(*i));
    if (!tt_mem_writable(buf, nm.size() + 1) || !tt_poke_copy(buf, nm.c_str(), nm.size() + 1)) return nullptr;
    return buf;
}
static WINAPI DWORD tt_ConvertInterfaceIndexToLuid(DWORD idx, ULONG64 *luid)
{
    if (!luid || !tt_mem_writable(luid, sizeof *luid)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *i;
    if (!idx || !find_if(list, 0, idx, &i)) {
        ULONG64 zero = 0;
        if (!tt_poke_copy(luid, &zero, sizeof zero)) return ERR_INVALID_PARAMETER;
        return ERR_FILE_NOT_FOUND;
    }
    ULONG64 lv = luid_of(*i);
    if (!tt_poke_copy(luid, &lv, sizeof lv)) return ERR_INVALID_PARAMETER;
    return NO_ERROR_;
}
static WINAPI DWORD tt_ConvertInterfaceLuidToIndex(const ULONG64 *luid, DWORD *idx)
{
    if (!luid || !idx || !tt_mem_readable(luid, sizeof *luid) || !tt_mem_writable(idx, sizeof *idx)) return ERR_INVALID_PARAMETER;
    ULONG64 lv = 0;
    if (!tt_peek_copy(&lv, luid, sizeof lv)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *i;
    if (!lv || !find_if(list, lv, 0, &i)) {
        DWORD zero = 0;
        if (!tt_poke_copy(idx, &zero, sizeof zero)) return ERR_INVALID_PARAMETER;
        return ERR_FILE_NOT_FOUND;
    }
    DWORD out_idx = i->index;
    if (!tt_poke_copy(idx, &out_idx, sizeof out_idx)) return ERR_INVALID_PARAMETER;
    return NO_ERROR_;
}
static WINAPI DWORD tt_ConvertInterfaceLuidToNameA(const ULONG64 *luid, char *name, SIZE_T len)
{
    if (!luid || !tt_mem_readable(luid, sizeof *luid)) return ERR_INVALID_PARAMETER;
    ULONG64 lval = 0; memcpy(&lval, luid, sizeof lval);
    std::string nm = luid_name(lval);
    if (!name && len) return ERR_INVALID_PARAMETER;
    size_t n = std::min(nm.size(), len ? (size_t)len - 1 : 0);   /* Windows: a short buffer gets what fits */
    if (len && !tt_mem_writable(name, n + 1)) return ERR_INVALID_PARAMETER;
    if (len) { memcpy(name, nm.c_str(), n); name[n] = 0; }
    return n < nm.size() ? ERR_NOT_ENOUGH_MEMORY : NO_ERROR_;
}
static WINAPI DWORD tt_ConvertInterfaceLuidToNameW(const ULONG64 *luid, WCHAR *name, SIZE_T len)
{
    if (!luid || !name || !tt_mem_readable(luid, sizeof *luid)) return ERR_INVALID_PARAMETER;
    ULONG64 lval = 0; memcpy(&lval, luid, sizeof lval);
    std::string nm = luid_name(lval);
    /* the name is ASCII; Windows: a short buffer gets what fits (NUL-terminated) */
    size_t n = std::min(nm.size(), len ? (size_t)len - 1 : 0);
    if (len) {
        if (!tt_mem_writable(name, (n + 1) * sizeof(WCHAR))) return ERR_INVALID_PARAMETER;
        for (size_t k = 0; k < n; k++) name[k] = (WCHAR)(unsigned char)nm[k];
        name[n] = 0;
    }
    return n < nm.size() ? ERR_NOT_ENOUGH_MEMORY : NO_ERROR_;
}
static DWORD match_if_name(const char *name, ULONG64 *luid)
{
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
    for (const ifc &i : list) {
        uint64_t lv = luid_of(i);
        if (luid_name(lv) == name || i.name == name) {
            if (!tt_poke_copy(luid, &lv, sizeof lv)) return ERR_INVALID_PARAMETER;
            return NO_ERROR_;
        }
    }
    return 123 /* ERROR_INVALID_NAME */;
}
static WINAPI DWORD tt_ConvertInterfaceNameToLuidA(const char *name, ULONG64 *luid)
{
    if (!name) return 123 /* ERROR_INVALID_NAME */;
    if (!luid || !tt_mem_writable(luid, sizeof *luid)) return ERR_INVALID_PARAMETER;
    std::string local;
    bool oom = false;
    if (!tt_peek_guest_astr(name, local, false, &oom)) return oom ? ERROR_NOT_ENOUGH_MEMORY : ERR_INVALID_PARAMETER;
    return match_if_name(local.c_str(), luid);
}
static WINAPI DWORD tt_ConvertInterfaceNameToLuidW(const WCHAR *name, ULONG64 *luid)
{
    if (!luid || !tt_mem_writable(luid, sizeof *luid)) return ERR_INVALID_PARAMETER;
    if (!name) {
        ULONG64 zero = 0;
        if (!tt_poke_copy(luid, &zero, sizeof zero)) return ERR_INVALID_PARAMETER;
        return 123 /* ERROR_INVALID_NAME */;
    }
    std::u16string wbuf;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, wbuf, false, &oom)) return oom ? ERROR_NOT_ENOUGH_MEMORY : ERR_INVALID_PARAMETER;
    tt::U8 n((const WCHAR *)wbuf.c_str());
    if (!n.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
    return match_if_name(n.c_str(), luid);
}
static WINAPI DWORD tt_ConvertInterfaceLuidToGuid(const ULONG64 *luid, IP_GUID *g)
{
    if (!luid || !g || !tt_mem_readable(luid, sizeof *luid) || !tt_mem_writable(g, sizeof *g)) return ERR_INVALID_PARAMETER;
    ULONG64 lv = 0;
    if (!tt_peek_copy(&lv, luid, sizeof lv)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *i;
    if (!find_if(list, lv, 0, &i)) {
        IP_GUID zero{};
        if (!tt_poke_copy(g, &zero, sizeof zero)) return ERR_INVALID_PARAMETER;
        return ERR_FILE_NOT_FOUND;
    }
    IP_GUID out = guid_of(i->name);
    if (!tt_poke_copy(g, &out, sizeof out)) return ERR_INVALID_PARAMETER;
    return NO_ERROR_;
}
static WINAPI DWORD tt_ConvertInterfaceGuidToLuid(const IP_GUID *g, ULONG64 *luid)
{
    if (!g || !luid || !tt_mem_readable(g, sizeof *g) || !tt_mem_writable(luid, sizeof *luid)) return ERR_INVALID_PARAMETER;
    IP_GUID gv{};
    if (!tt_peek_copy(&gv, g, sizeof gv)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
    for (const ifc &i : list) {
        IP_GUID x = guid_of(i.name);
        if (!memcmp(&x, &gv, sizeof x)) {
            ULONG64 lv = luid_of(i);
            if (!tt_poke_copy(luid, &lv, sizeof lv)) return ERR_INVALID_PARAMETER;
            return NO_ERROR_;
        }
    }
    return ERR_INVALID_PARAMETER;
}

/* the interface a packet to dst would leave by (a connected UDP socket tells the source address) */
static DWORD best_interface(const sockaddr_storage &dst, socklen_t dl, DWORD *idx)
{
    tt::KeepErrno keep_errno;
    tt_set_last_error(0);
    int u = socket(dst.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0), on = 1;
    if (u >= 0) setsockopt(u, SOL_SOCKET, SO_BROADCAST, &on, sizeof on);   /* Linux refuses a broadcast dst without it (EACCES) */
    sockaddr_storage loc; socklen_t ll = sizeof loc;
    bool ok = u >= 0 && !connect(u, (const sockaddr *)&dst, dl) && !getsockname(u, (sockaddr *)&loc, &ll);
    if (u >= 0) close(u);
    if (!ok) return 1231;   /* ERROR_NETWORK_UNREACHABLE */
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
    for (const ifc &i : list)
        for (const uaddr &a : loc.ss_family == AF_INET ? i.v4 : i.v6) {
            bool same = loc.ss_family == AF_INET
                ? ((sockaddr_in *)&a.a)->sin_addr.s_addr == ((sockaddr_in *)&loc)->sin_addr.s_addr
                : !memcmp(&((sockaddr_in6 *)&a.a)->sin6_addr, &((sockaddr_in6 *)&loc)->sin6_addr, 16) &&
                  (!((sockaddr_in6 *)&loc)->sin6_scope_id || ((sockaddr_in6 *)&loc)->sin6_scope_id == i.index);
            if (same) return tt_poke(idx, i.index) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
        }
    return ERR_FILE_NOT_FOUND;
}
uint64_t tt_netlist_route_speed(const sockaddr *dst, unsigned dstlen)
{
    sockaddr_storage s = {}; DWORD idx = 0;
    if (dstlen > sizeof s) return 0;
    memcpy(&s, dst, dstlen);
    if (best_interface(s, dstlen, &idx) != NO_ERROR_) return 0;
    for (auto list_sp = interfaces_shared(); const ifc &i : *list_sp) if (i.index == idx) return i.speed ? i.speed : 1;
    return 0;
}
static WINAPI DWORD tt_GetBestInterface(DWORD dst, DWORD *idx)
{
    if (!idx) return ERR_INVALID_PARAMETER;
    if (!tt_mem_writable(idx, sizeof *idx)) return 998 /* ERROR_NOACCESS */;
    tt_set_last_error(0);
    if ((dst & 0xFFu) == 0 && dst != 0) return 1231 /* ERROR_NETWORK_UNREACHABLE */;
    sockaddr_storage s = {}; sockaddr_in *a = (sockaddr_in *)&s; a->sin_family = AF_INET; a->sin_port = htons(9); a->sin_addr.s_addr = dst;
    return best_interface(s, sizeof *a, idx);
}
static WINAPI DWORD tt_GetBestInterfaceEx(const void *dst, DWORD *idx)
{
    if (!dst || !idx) return ERR_INVALID_PARAMETER;
    if (!tt_mem_readable(dst, 2) || !tt_mem_writable(idx, sizeof *idx)) return ERR_INVALID_PARAMETER;
    sockaddr_storage s = {};
    uint16_t f = 0; memcpy(&f, dst, 2);
    if (f == WS_AF_INET6) {
        if (!tt_mem_readable(dst, sizeof(sockaddr_in6))) return ERR_INVALID_PARAMETER;
        memcpy(&s, dst, sizeof(sockaddr_in6)); s.ss_family = AF_INET6;
        auto *a6 = (sockaddr_in6 *)&s;
        bool ll = a6->sin6_addr.s6_addr[0] == 0xFE && (a6->sin6_addr.s6_addr[1] & 0xC0) == 0x80;
        bool mc = a6->sin6_addr.s6_addr[0] == 0xFF;
        if (a6->sin6_scope_id && !ll && !mc) return ERR_INVALID_PARAMETER;
        if (ll && !a6->sin6_scope_id)   /* no link named: Windows takes any link-local route; the host cannot connect() without one */
            for (auto list_sp = interfaces_shared(); const ifc &i : *list_sp) {
                if ((i.flags & IFF_LOOPBACK) || !(i.flags & IFF_UP)) continue;
                for (const uaddr &u : i.v6) {
                    const uint8_t *b = ((const sockaddr_in6 *)&u.a)->sin6_addr.s6_addr;
                    if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) { a6->sin6_scope_id = i.index; break; }
                }
                if (a6->sin6_scope_id) break;
            }
        if (!a6->sin6_port) a6->sin6_port = htons(9);
        return best_interface(s, sizeof(sockaddr_in6), idx);
    }
    if (f != AF_INET) return ERR_INVALID_PARAMETER;
    if (!tt_mem_readable(dst, sizeof(sockaddr_in))) return ERR_INVALID_PARAMETER;
    memcpy(&s, dst, sizeof(sockaddr_in)); s.ss_family = AF_INET;
    DWORD d4 = ((sockaddr_in *)&s)->sin_addr.s_addr;
    if ((d4 & 0xFFu) == 0 && d4 != 0) return 1231 /* ERROR_NETWORK_UNREACHABLE */;
    if (!((sockaddr_in *)&s)->sin_port) ((sockaddr_in *)&s)->sin_port = htons(9);
    return best_interface(s, sizeof(sockaddr_in), idx);
}
/* GetBestRoute2: the kernel's own route lookup (RTM_GETROUTE, what "ip route get" asks). A plain
 * lookup gives the interface, gateway and preferred source; RTM_F_FIB_MATCH gives the routing table
 * entry that matched (its prefix, metric and origin), which is what Windows reports as the route. */
namespace {
struct route_info { bool ok; int err; unsigned char dst_len, type, protocol; unsigned oif; uint32_t prio;
                    uint8_t dst[16], gw[16], src[16]; bool has_dst, has_gw, has_src; };
route_info route_get(int fam, const uint8_t *dst, const uint8_t *src, unsigned oif, bool fib_match)
{
    tt::KeepErrno keep_errno;
    route_info ri = {};
    int alen = fam == AF_INET ? 4 : 16;
    struct { nlmsghdr h; rtmsg r; char attrs[128]; } req = {};
    req.h.nlmsg_len = NLMSG_LENGTH(sizeof(rtmsg));
    req.h.nlmsg_type = RTM_GETROUTE;
    req.h.nlmsg_flags = NLM_F_REQUEST;
    req.r.rtm_family = (unsigned char)fam;
    req.r.rtm_dst_len = (unsigned char)(alen * 8);
    if (fib_match) req.r.rtm_flags = RTM_F_FIB_MATCH;
    auto add = [&](unsigned short type, const void *data, int n) {
        rtattr *a = (rtattr *)((char *)&req + NLMSG_ALIGN(req.h.nlmsg_len));
        a->rta_type = type; a->rta_len = (unsigned short)RTA_LENGTH(n);
        memcpy(RTA_DATA(a), data, (size_t)n);
        req.h.nlmsg_len = NLMSG_ALIGN(req.h.nlmsg_len) + RTA_ALIGN(a->rta_len);
    };
    add(RTA_DST, dst, alen);
    if (src) { add(RTA_SRC, src, alen); req.r.rtm_src_len = (unsigned char)(alen * 8); }
    if (oif) add(RTA_OIF, &oif, 4);
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) { ri.err = errno; return ri; }
    sockaddr_nl sa = {}; sa.nl_family = AF_NETLINK;
    constexpr size_t kRouteBuf = 4096;
    std::unique_ptr<char[]> buf(new (std::nothrow) char[kRouteBuf]);
    if (!buf) { ri.err = ENOMEM; close(fd); return ri; }
    ssize_t sr;
    do { sr = sendto(fd, &req, req.h.nlmsg_len, 0, (sockaddr *)&sa, sizeof sa); } while (sr < 0 && errno == EINTR);
    ssize_t n = -1;
    if (sr >= 0) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t dl = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec + 2000000000ull;
        for (;;) {
            n = recv(fd, buf.get(), kRouteBuf, MSG_DONTWAIT);
            if (n >= 0) break;
            if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) break;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            uint64_t now = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
            if (now >= dl) { errno = EAGAIN; n = -1; break; }
            uint64_t left = (dl - now + 999999ull) / 1000000ull;
            int rem = left > (uint64_t)INT_MAX ? INT_MAX : (int)left;
            int pr = tt_poll_fd_eintr(fd, POLLIN, rem);
            if (pr <= 0) { if (pr == 0) errno = EAGAIN; n = -1; break; }
        }
    }
    if (n < 0) ri.err = errno;
    close(fd);
    for (nlmsghdr *h = (nlmsghdr *)buf.get(); n > 0 && NLMSG_OK(h, (unsigned)n); h = NLMSG_NEXT(h, n)) {
        if (h->nlmsg_type == NLMSG_ERROR) { ri.err = -((nlmsgerr *)NLMSG_DATA(h))->error; break; }
        if (h->nlmsg_type != RTM_NEWROUTE) continue;
        rtmsg *r = (rtmsg *)NLMSG_DATA(h);
        ri.ok = true; ri.dst_len = r->rtm_dst_len; ri.type = r->rtm_type; ri.protocol = r->rtm_protocol;
        int len = (int)RTM_PAYLOAD(h);
        for (rtattr *a = RTM_RTA(r); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
            int dl = (int)RTA_PAYLOAD(a);
            if (a->rta_type == RTA_OIF && dl == 4) memcpy(&ri.oif, RTA_DATA(a), 4);
            else if (a->rta_type == RTA_PRIORITY && dl == 4) memcpy(&ri.prio, RTA_DATA(a), 4);
            else if (a->rta_type == RTA_DST && dl == alen) { memcpy(ri.dst, RTA_DATA(a), (size_t)alen); ri.has_dst = true; }
            else if (a->rta_type == RTA_GATEWAY && dl == alen) { memcpy(ri.gw, RTA_DATA(a), (size_t)alen); ri.has_gw = true; }
            else if (a->rta_type == RTA_PREFSRC && dl == alen) { memcpy(ri.src, RTA_DATA(a), (size_t)alen); ri.has_src = true; }
        }
        break;
    }
    return ri;
}
/* the adapter a packet to the Internet leaves by (0: none): the kernel's lookup of a public address (no packet
 * is sent), so policy rules and default routes without a gateway (PPP, raw-ip WWAN, VPNs) count (bug: only
 * main-table default routes with a gateway did, and NLM and NLA reported no Internet) */
unsigned internet_oif(int fam)
{
    static const uint8_t v4[4] = { 1, 1, 1, 1 }, v6[16] = { 0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11 };
    /* (ifc_dirty_gen << 32) | oif, kept while the netlink watch works (ifc_watch). shortcut: a policy-rule change without a route,
     * address or link change (ip rule) is not seen until one of those; subscribe RTNLGRP_IPV4/6_RULE if VPNs need it */
    static uint64_t cached[2];   /* atomic */
    uint64_t &c = cached[fam == AF_INET6];
    bool live = ifc_watch();
    uint32_t gen = __atomic_load_n(&ifc_dirty_gen, __ATOMIC_ACQUIRE);
    if (live) {
        uint64_t v = __atomic_load_n(&c, __ATOMIC_RELAXED);
        if (v && (uint32_t)(v >> 32) == gen) return (unsigned)v;
    }
    route_info r = route_get(fam, fam == AF_INET ? v4 : v6, nullptr, 0, false);
    unsigned oif = r.ok && r.type == RTN_UNICAST ? r.oif : 0;
    __atomic_store_n(&c, (uint64_t)gen << 32 | oif, __ATOMIC_RELAXED);
    return oif;
}
struct IPFORWARD_ROW2 {
    ULONG64 InterfaceLuid; DWORD InterfaceIndex;
    SOCKADDR_INET_ DestinationPrefix; uint8_t PrefixLength;   /* IP_ADDRESS_PREFIX */
    SOCKADDR_INET_ NextHop; uint8_t SitePrefixLength;
    DWORD ValidLifetime, PreferredLifetime, Metric; int Protocol;
    uint8_t Loopback, AutoconfigureAddress, Publish, Immortal;
    DWORD Age; int Origin;
};
static_assert(sizeof(IPFORWARD_ROW2) == 104 && alignof(IPFORWARD_ROW2) == 8 &&
              offsetof(IPFORWARD_ROW2, DestinationPrefix) == 12 && offsetof(IPFORWARD_ROW2, NextHop) == 44 &&
              offsetof(IPFORWARD_ROW2, ValidLifetime) == 76 && offsetof(IPFORWARD_ROW2, Origin) == 100, "MIB_IPFORWARD_ROW2 layout");
}
void tt_net::put_inet(SOCKADDR_INET_ *s, int fam, const uint8_t *a, uint32_t scope)
{
    memset(s, 0, sizeof *s);
    if (fam == AF_INET) { s->family = AF_INET; if (a) memcpy(s->u.v4.a4, a, 4); }
    else { s->family = WS_AF_INET6; if (a) memcpy(s->u.v6.a6, a, 16); s->u.v6.scope = scope; }
}
static WINAPI DWORD tt_GetBestRoute2(const ULONG64 *luid, DWORD index, const SOCKADDR_INET_ *source, const SOCKADDR_INET_ *dest,
                                     ULONG sort, IPFORWARD_ROW2 *route, SOCKADDR_INET_ *best_src)
{
    (void)sort;
    if (!dest || !route || !best_src) return ERR_INVALID_PARAMETER;
    if ((luid && !tt_mem_readable(luid, sizeof *luid)) ||
        (source && !tt_mem_readable(source, sizeof *source)) ||
        !tt_mem_readable(dest, sizeof *dest) ||
        !tt_mem_writable(route, sizeof *route) ||
        !tt_mem_writable(best_src, sizeof *best_src))
        return ERR_INVALID_PARAMETER;
    SOCKADDR_INET_ dest_snap = {}, src_snap = {};
    memcpy(&dest_snap, dest, sizeof dest_snap);
    if (source) memcpy(&src_snap, source, sizeof src_snap);
    ULONG64 luid_snap = 0;
    if (luid) memcpy(&luid_snap, luid, sizeof luid_snap);
    dest = &dest_snap;
    if (source) source = &src_snap;
    if (luid) luid = &luid_snap;
    int fam = dest->family == AF_INET ? AF_INET : dest->family == WS_AF_INET6 ? AF_INET6 : 0;
    if (!fam) return ERR_INVALID_PARAMETER;
    IPFORWARD_ROW2 route_out = {};
    SOCKADDR_INET_ best_out = {};
    memset(route, 0, sizeof *route);
    memset(best_src, 0, sizeof *best_src);
    IPFORWARD_ROW2 *route_dst = route;
    SOCKADDR_INET_ *best_dst = best_src;
    route = &route_out;
    best_src = &best_out;
    const uint8_t *d = fam == AF_INET ? dest->u.v4.a4 : dest->u.v6.a6;
    auto is_v6_ll = [](const uint8_t *a) { return a[0] == 0xFE && (a[1] & 0xC0) == 0x80; };
    auto is_v6_lo = [](const uint8_t *a) { static const uint8_t lo[16] = { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1 }; return !memcmp(a, lo, 16); };
    if (fam == AF_INET6 && dest->u.v6.scope && !is_v6_ll(d) && d[0] != 0xFF) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
    /* Win11 converts InterfaceIndex -> LUID first when InterfaceLuid is NULL, failing with
     * ERROR_FILE_NOT_FOUND before validating SourceAddress (iphlpapi.c:3916). */
    const ifc *want = nullptr;
    if (!luid && index) {
        if (!find_if(list, 0, index, &want)) return ERR_FILE_NOT_FOUND;
    }
    const uint8_t *s = nullptr;
    const ifc *src_if = nullptr;
    static const uint8_t zero[16] = {};
    if (source && source->family == dest->family) {
        const uint8_t *cand = fam == AF_INET ? source->u.v4.a4 : source->u.v6.a6;
        if (memcmp(cand, zero, fam == AF_INET ? 4 : 16)) {
            if (fam == AF_INET6 && source->u.v6.scope && !is_v6_ll(cand)) return ERR_INVALID_PARAMETER;
            for (const ifc &i : list) {
                for (const uaddr &u : fam == AF_INET ? i.v4 : i.v6) {
                    bool same = fam == AF_INET ? !memcmp(&((const sockaddr_in *)&u.a)->sin_addr, cand, 4)
                                               : !memcmp(&((const sockaddr_in6 *)&u.a)->sin6_addr, cand, 16);
                    if (same && (fam == AF_INET || !source->u.v6.scope || source->u.v6.scope == i.index)) {
                        src_if = &i; break;
                    }
                }
                if (src_if) break;
            }
            if (!src_if) return ERR_NOT_FOUND;
            s = cand;
        }
    }
    if (luid && *luid && !src_if) {
        if (!find_if(list, *luid, 0, &want)) return ERR_NOT_FOUND;
    }
    if (want && !src_if) {
        if (fam == AF_INET6 && dest->u.v6.scope && dest->u.v6.scope != want->index) return ERR_INVALID_PARAMETER;
        bool dst_lo = fam == AF_INET ? (d[0] == 127) : is_v6_lo(d);
        if (dst_lo && !(want->flags & IFF_LOOPBACK)) return ERR_INVALID_PARAMETER;
    }
    unsigned oif = src_if ? src_if->index : want ? want->index : fam == AF_INET6 ? dest->u.v6.scope : 0;   /* a link-local destination names its link */
    if (!oif && fam == AF_INET6 && is_v6_ll(d)) {
        /* Win11: link-local destination with unspecified scope and interface selects an active link-local interface */
        for (const ifc &i : list) {
            if ((i.flags & IFF_LOOPBACK) || !(i.flags & IFF_UP)) continue;
            for (const uaddr &u : i.v6) {
                const uint8_t *b = ((const sockaddr_in6 *)&u.a)->sin6_addr.s6_addr;
                if (is_v6_ll(b)) { oif = i.index; break; }
            }
            if (oif) break;
        }
    }
    /* the loopback interface (named, or the source's) reaches only this host: Win11 ERROR_NETWORK_UNREACHABLE (Linux
     * would route out of another interface). Exception: Win11 returns NO_ERROR with zeroed route and best_src = *source
     * when a non-loopback LUID is given with a loopback IPv6 source and link-local destination (iphlpapi.c:3869). */
    const ifc *pin = src_if ? src_if : want;
    if (pin && (pin->flags & IFF_LOOPBACK) && !(fam == AF_INET ? d[0] == 127 : is_v6_lo(d))) {
        if (src_if && luid && *luid && fam == AF_INET6 && is_v6_ll(d)) {
            const ifc *lif = nullptr;
            if (find_if(list, *luid, 0, &lif) && !(lif->flags & IFF_LOOPBACK)) {
                put_inet(best_src, fam, s, 0);
                return (tt_mem_writable(best_dst, sizeof *best_dst) &&
                        tt_poke_copy(best_dst, best_src, sizeof *best_dst)) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
            }
        }
        bool local = false;
        for (const ifc &i : list)
            for (const uaddr &u : fam == AF_INET ? i.v4 : i.v6)
                local = local || (fam == AF_INET ? !memcmp(&((const sockaddr_in *)&u.a)->sin_addr, d, 4)
                                                 : !memcmp(&((const sockaddr_in6 *)&u.a)->sin6_addr, d, 16));
        if (!local) return 1231 /* ERROR_NETWORK_UNREACHABLE */;
    }
    tt_set_last_error(0);
    route_info r = route_get(fam, d, s, oif, false);
    if (!r.ok) return r.err == ENETUNREACH || r.err == EHOSTUNREACH ? 1231 /* ERROR_NETWORK_UNREACHABLE */ : r.err == EINVAL ? ERR_INVALID_PARAMETER : 1168 /* ERROR_NOT_FOUND */;
    if (r.type == RTN_UNREACHABLE || r.type == RTN_BLACKHOLE || r.type == RTN_PROHIBIT) return 1231;
    route_info m = route_get(fam, d, s, oif, true);   /* the table entry (falls back to the host route on old kernels) */
    if (!m.ok) m = r;
    const ifc *out = nullptr;
    for (const ifc &i : list) if (i.index == r.oif) out = &i;
    if (!out) return 1168;
    /* Linux RTM_GETROUTE reports lo (oif 1) for RTN_LOCAL routes to addresses owned by non-loopback
     * interfaces; Win11 attributes the route and link-local scope to the owning interface. */
    if (r.type == RTN_LOCAL && (out->flags & IFF_LOOPBACK)) {
        const ifc *owner = nullptr;
        for (const ifc &i : list) {
            for (const uaddr &u : fam == AF_INET ? i.v4 : i.v6) {
                bool same = fam == AF_INET ? !memcmp(&((const sockaddr_in *)&u.a)->sin_addr, d, 4)
                                           : !memcmp(&((const sockaddr_in6 *)&u.a)->sin6_addr, d, 16);
                if (same) {
                    if (!owner || (oif && i.index == oif)) owner = &i;
                    if (oif && i.index == oif) break;
                }
            }
            if (owner && oif && owner->index == oif) break;
        }
        if (owner) out = owner;
    }
    route->InterfaceLuid = luid_of(*out); route->InterfaceIndex = out->index;
    put_inet(&route->DestinationPrefix, fam, m.has_dst ? m.dst : nullptr, 0);
    route->PrefixLength = m.dst_len;
    put_inet(&route->NextHop, fam, r.has_gw ? r.gw : nullptr, 0);   /* on-link: the unspecified address */
    route->ValidLifetime = route->PreferredLifetime = 0xFFFFFFFF;
    route->Metric = m.prio;
    bool kernel = m.protocol == RTPROT_KERNEL || m.type == RTN_LOCAL;
    route->Protocol = kernel ? 2 /* MIB_IPPROTO_LOCAL */ : 3 /* MIB_IPPROTO_NETMGMT */;
    route->Loopback = m.type == RTN_LOCAL || (out->flags & IFF_LOOPBACK);
    route->AutoconfigureAddress = m.protocol == RTPROT_RA;
    route->Immortal = kernel;
    route->Origin = m.protocol == RTPROT_DHCP ? 2 /* NlroDHCP */ : m.protocol == RTPROT_RA ? 3 /* NlroRouterAdvertisement */ : kernel ? 1 /* NlroWellKnown */ : 0 /* NlroManual */;
    uint8_t src[16] = {};
    if (s) memcpy(src, s, fam == AF_INET ? 4 : 16);
    else if (r.has_src) memcpy(src, r.src, sizeof src);
    else {   /* no preferred source in the route: the address a connected socket would use */
        tt::KeepErrno keep_errno;
        int u = socket(fam, SOCK_DGRAM | SOCK_CLOEXEC, 0), on = 1;
        if (u >= 0) setsockopt(u, SOL_SOCKET, SO_BROADCAST, &on, sizeof on);   /* a broadcast route's dst (EACCES without it) */
        sockaddr_storage to = {}, loc = {}; socklen_t tl, ll = sizeof loc;
        if (fam == AF_INET) { sockaddr_in *a = (sockaddr_in *)&to; a->sin_family = AF_INET; a->sin_port = htons(9); memcpy(&a->sin_addr, d, 4); tl = sizeof *a; }
        else { sockaddr_in6 *a = (sockaddr_in6 *)&to; a->sin6_family = AF_INET6; a->sin6_port = htons(9); memcpy(&a->sin6_addr, d, 16); a->sin6_scope_id = out->index; tl = sizeof *a; }
        if (u >= 0 && !connect(u, (sockaddr *)&to, tl) && !getsockname(u, (sockaddr *)&loc, &ll))
            memcpy(src, fam == AF_INET ? (void *)&((sockaddr_in *)&loc)->sin_addr : (void *)&((sockaddr_in6 *)&loc)->sin6_addr, fam == AF_INET ? 4 : 16);
        if (u >= 0) close(u);
    }
    if (fam == AF_INET6 && !s && !memcmp(d, zero, 16) && is_v6_ll(src)) {
        /* Win11 treats :: as matching ::/0 (global scope) and selects a global source on out, whereas
         * Linux treats :: as UNSPEC scope in ipv6_dev_get_saddr and returns a link-local RTA_PREFSRC. */
        static const uint8_t v6_global[16] = { 0x20, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        route_info gr = route_get(AF_INET6, v6_global, nullptr, out->index, false);
        if (gr.ok && gr.has_src && !is_v6_ll(gr.src)) memcpy(src, gr.src, 16);
        else {
            for (const uaddr &u : out->v6) {
                const uint8_t *b = ((const sockaddr_in6 *)&u.a)->sin6_addr.s6_addr;
                if (!is_v6_ll(b) && !is_v6_lo(b)) { memcpy(src, b, 16); break; }
            }
        }
    }
    put_inet(best_src, fam, src, fam == AF_INET6 && is_v6_ll(src) ? out->index : 0);
    if (!tt_mem_writable(route_dst, sizeof *route_dst) || !tt_mem_writable(best_dst, sizeof *best_dst) ||
        !tt_poke_copy(route_dst, route, sizeof *route_dst) || !tt_poke_copy(best_dst, best_src, sizeof *best_dst))
        return ERR_INVALID_PARAMETER;
    return NO_ERROR_;
}
/* the host's DHCP client owns the lease; a Windows program cannot drive it */
static WINAPI DWORD tt_IpReleaseAddress(void *a) { return a ? ERR_NOT_SUPPORTED : ERR_INVALID_PARAMETER; }
static WINAPI DWORD tt_IpRenewAddress(void *a) { return a ? ERR_NOT_SUPPORTED : ERR_INVALID_PARAMETER; }

/* ------------------------------------------------------------------ change notifications */

namespace {
typedef struct { ULONG_PTR Internal, InternalHigh; DWORD Offset, OffsetHigh; HANDLE hEvent; } OV_;
typedef void (WINAPI *mib_cb)(void *ctx, void *row, int type);
typedef void (WINAPI *teredo_cb)(void *ctx, USHORT port, int type);
struct ConnectivityHint_ { DWORD level, cost; BYTE lower_cost, roaming, approaching_limit, over_limit; };
typedef void (WINAPI *hint_cb)(void *ctx, ConnectivityHint_ hint);
/* NL_NETWORK_CONNECTIVITY_LEVEL_HINT of all adapters (index 0) or of one */
DWORD hint_level(DWORD index)
{
    if (!index && (internet_oif(AF_INET) || internet_oif(AF_INET6))) return 3;   /* also through one that is not in the list (is_container_if: br-lan) */
    unsigned c = 0;
    for (const tt_netlist_if &i : tt_netlist_connected()) if (!index || i.index == index) c |= i.connectivity;
    return !c ? 1 /* None */ : c & TT_NLM_INTERNET ? 3 /* InternetAccess */ : 2 /* LocalAccess */;
}
/* kind 0 interface, 1 unicast address, 2 route, 3 teredo port, 4 connectivity hint (level: the last one the monitor saw). refs: the list's and each caller's about to call it; running: its
 * callbacks in progress (CancelMibChangeNotify2 waits for them, except its own when called from one) (note_lock) */
struct mib_sub { int kind; void *cb; void *ctx; ULONG family; bool initial; int refs = 1, running = 0; bool cancelled = false; DWORD level = 0; mib_sub *next_retired = nullptr; };
pthread_mutex_t note_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t note_cond = PTHREAD_COND_INITIALIZER;
struct ip_waiter { OV_ *ov; uint64_t issuer; };
std::vector<ip_waiter> addr_waiters, route_waiters;   /* NotifyAddrChange / NotifyRouteChange, one-shot */
struct nsi_waiter { uint32_t mod_tag; uint32_t table; OV_ *ov; uint64_t issuer; };
std::vector<nsi_waiter> nsi_waiters;
uint32_t ip_waiters_active;   /* atomic: pending or completing NotifyAddr/Route/NSI requests (fast path for tt_iphlp_thread_gone) */
tt_completing nsi_completing;   /* popped NSI waiters (note_lock) */
tt_completing ip_completing;    /* popped NotifyAddr/RouteChange waiters (note_lock) */
std::vector<mib_sub *> subs;
uint32_t note_gen_word = 0;   /* atomic futex word for off-lock sync NotifyAddrChange/NotifyRouteChange/NSI waits */
int monitor_state = 0;   /* 0 = stopped, 1 = starting, 2 = running */
std::vector<std::pair<void (*)(void *), void *>> addr_hooks;   /* ws2_32's SIO_ADDRESS_LIST_CHANGE: called once at the next change */
std::vector<std::pair<void (*)(void *), void *>> listeners;    /* netprofm: called at every change */
HANDLE note_handle;
struct monitor_start;
mib_sub *retired_subs = nullptr;
monitor_start *retired_monitors = nullptr;
void drain_retired_note();
TT_RETIRE_DRAIN_HOOK(g_iphlp_note_drain_hook, drain_retired_note)
void sub_unref_locked(mib_sub *s)
{
    if (!--s->refs) {
        if (tt_unwind_ending || tt_nosuspend) {
            s->next_retired = retired_subs;
            __atomic_store_n(&retired_subs, s, __ATOMIC_RELEASE);
            tt_retire_drain_mark(&g_iphlp_note_drain_hook);
        } else {
            delete s;
        }
    }
}
/* calls one subscription's callback unless it is cancelled; CancelMibChangeNotify2 waits for it (bug: the callback
 * still ran after CancelMibChangeNotify2 returned, with a context the program had freed) */
void sub_call(mib_sub *s, void *row, int type)
{
    static constexpr auto done = [](mib_sub *p) { if (!tt_unwind_ending) tt_pin_drop(p); p->running--; pthread_cond_broadcast(&note_cond); };   /* under note_lock */
    /* an exception out of the initial notification (on the program's thread): CancelMibChangeNotify2 waited for good */
    tt::UnwindUndo running_unwind(nullptr, [](void *p) { if (p) { tt_mutex_lock_plain(&note_lock); done((mib_sub *)p); tt_mutex_unlock_plain(&note_lock); } }, true);
    {
        tt::SysvScopedLock l(note_lock);
        if (s->cancelled || !tt_pin_add(s)) return;
        s->running++;
        running_unwind.held(s);
    }
    if (tt_code_callable(s->cb)) {
        tt::AppCall app;
        if (s->kind == 3) ((teredo_cb)s->cb)(s->ctx, 0 /* MIB_INVALID_TEREDO_PORT_NUMBER */, type);
        else if (s->kind == 4) ((hint_cb)s->cb)(s->ctx, ConnectivityHint_{ s->level, 1 /* NetworkConnectivityCostHintUnrestricted */, 0, 0, 0, 0 });
        else ((mib_cb)s->cb)(s->ctx, row, type);
    }
    tt::SysvScopedLock l(note_lock);
    done(s);
    running_unwind.end();
}
/* one subscription kind's callbacks: the changed interface (and address) in the row's identifying fields */
void call_subs(int kind, int type, const ifc *i, const sockaddr_storage *addr = nullptr)
{
    std::vector<mib_sub *> now;
    {
        tt::SysvScopedLock l(note_lock);
        size_t want = 0;
        for (mib_sub *s : subs) if (s->kind == kind) want++;
        if (want && tt::try_vec_grow(now, want)) {
            for (mib_sub *s : subs) if (s->kind == kind) { s->refs++; now.push_back(s); }
        }
    }
    const DWORD level = kind == 4 && !now.empty() ? hint_level(0) : 0;
    alignas(8) uint8_t row[256];   /* MIB_IPINTERFACE_ROW / MIB_UNICASTIPADDRESS_ROW / MIB_IPFORWARD_ROW2: the identifying fields */
    for (mib_sub *sp : now) {
        const mib_sub &s = *sp;   /* kind, family: fixed at subscription */
        if (kind == 4) { if (s.level == level) continue; sp->level = level; }   /* (only this thread changes it) */
        if (addr && !family_ok(s.family, addr->ss_family)) continue;   /* an AF_INET subscriber hears no IPv6 address */
        memset(row, 0, sizeof row);
        if (i) {
            if (kind == 0) { *(ULONG *)row = s.family ? s.family : AF_INET; *(ULONG64 *)(row + 8) = luid_of(*i); *(DWORD *)(row + 16) = i->index; }
            else if (kind == 1) {
                if (addr) win_addr(*addr, row); else ((uint16_t *)row)[0] = (uint16_t)(s.family ? s.family : AF_INET);
                *(ULONG64 *)(row + 32) = luid_of(*i); *(DWORD *)(row + 40) = i->index;
            }
            else { *(ULONG64 *)row = luid_of(*i); *(DWORD *)(row + 8) = i->index; }
        }
        sub_call(sp, i ? row : nullptr, type);
    }
    tt::SysvScopedLock l(note_lock);
    for (mib_sub *sp : now) sub_unref_locked(sp);
}
const ifc *find_index(const std::vector<ifc> &l, unsigned index)
{
    for (const ifc &i : l) if (i.index == index) return &i;
    return nullptr;
}
std::string addr_key(unsigned index, const sockaddr_storage &a)   /* the interface index, then the address */
{
    std::string k((const char *)&index, 4);
    if (a.ss_family == AF_INET) k.append((const char *)&((const sockaddr_in *)&a)->sin_addr, 4);
    else k.append((const char *)&((const sockaddr_in6 *)&a)->sin6_addr, 16);
    return k;
}
void known_addrs(const std::vector<ifc> &l, std::set<std::string> &known)
{
    known.clear();
    for (const ifc &i : l)
        for (const std::vector<uaddr> *v : { &i.v4, &i.v6 })
            for (const uaddr &u : *v) known.insert(addr_key(i.index, u.a));
}
/* a Windows thread: callbacks are PE code. A link message counts only when an interface appears, goes or
 * changes its connected state (up, carrier): the kernel also sends RTM_NEWLINK for statistics, wireless
 * events and renames, which change nothing Windows reports (bug: every one completed NotifyAddrChange and
 * SIO_ADDRESS_LIST_CHANGE, and NotifyIpInterfaceChange named the last interface instead of the changed one).
 * An address message counts only when an address appears or goes: the kernel repeats RTM_NEWADDR for every
 * IPv6 lifetime refresh (each router advertisement) and DAD flag change (bug: each one completed
 * NotifyAddrChange and SIO_ADDRESS_LIST_CHANGE, and Chromium flushed its host cache and idle sockets). */
struct monitor_start {   /* start_monitor hands it to the thread, and one that the program ended to its successor */
    int fd; std::vector<ifc> list;
    std::map<unsigned, unsigned> state;     /* ifindex -> IFF_UP | IFF_RUNNING */
    std::set<std::string> known;            /* addr_key of every address */
    alignas(nlmsghdr) char recv_buf[16384]; /* kept off the 64 KiB monitor thread stack */
    monitor_start *ho_next = nullptr;
    monitor_start *next_retired = nullptr;
};
void repush_retired_subs(void *p)
{
    auto *rem = static_cast<mib_sub *>(p);
    if (!rem) return;
    mib_sub *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock l(note_lock);
        tail->next_retired = retired_subs;
        __atomic_store_n(&retired_subs, rem, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_iphlp_note_drain_hook);
}
void repush_retired_monitors(void *p)
{
    auto *rem = static_cast<monitor_start *>(p);
    if (!rem) return;
    monitor_start *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock l(note_lock);
        tail->next_retired = retired_monitors;
        __atomic_store_n(&retired_monitors, rem, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_iphlp_note_drain_hook);
}
void drain_retired_note()
{
    if (__builtin_expect(!__atomic_load_n(&retired_subs, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&retired_monitors, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_iphlp_note_drain_hook);
        return;
    }
    tt::UnwindUndo repush_s(nullptr, repush_retired_subs, /*at_end=*/true);
    tt::UnwindUndo repush_m(nullptr, repush_retired_monitors, /*at_end=*/true);
    mib_sub *slist = nullptr;
    monitor_start *mlist = nullptr;
    {
        tt::SysvScopedLock l(note_lock);
        slist = retired_subs;
        __atomic_store_n(&retired_subs, (mib_sub *)nullptr, __ATOMIC_RELEASE);
        repush_s.held(slist);
        mlist = retired_monitors;
        __atomic_store_n(&retired_monitors, (monitor_start *)nullptr, __ATOMIC_RELEASE);
        repush_m.held(mlist);
    }
    while (slist) {
        mib_sub *n = nullptr;
        {
            tt::NoStop ns;
            n = slist->next_retired;
            repush_s.held(n);
            slist->next_retired = nullptr;
        }
        delete slist;
        slist = n;
    }
    repush_s.end();
    while (mlist) {
        monitor_start *n = nullptr;
        {
            tt::NoStop ns;
            n = mlist->next_retired;
            repush_m.held(n);
            mlist->next_retired = nullptr;
        }
        delete mlist;
        mlist = n;
    }
    repush_m.end();
}
WINAPI DWORD monitor(void *arg);
pthread_mutex_t monitor_ho_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t monitor_ho_cv = PTHREAD_COND_INITIALIZER;
monitor_start *monitor_ho_head = nullptr, *monitor_ho_tail = nullptr;
bool monitor_ho_started = false;

/* Dedicated detached host handover helper: started lazily when the first monitor starts so monitor_ended
 * (at_end=true) never allocates/frees or spawns threads inside tt_unwind_ending / tt_nosuspend while keeping
 * ms->fd open and bound across handover so no netlink change is lost. */
void *monitor_ho_thread(void *)
{
    for (;;) {
        monitor_start *ms = nullptr;
        {
            tt::SysvScopedLock l(monitor_ho_lock);
            while (!monitor_ho_head) pthread_cond_wait(&monitor_ho_cv, &monitor_ho_lock);
            ms = monitor_ho_head;
            monitor_ho_head = ms->ho_next;
            if (!monitor_ho_head) monitor_ho_tail = nullptr;
            ms->ho_next = nullptr;
        }
        bool ok = false;
        if (!tt_process_is_terminating()) {
            DWORD err;
            HANDLE th = tt_thread_create_internal(64 << 10, monitor, ms, 0, nullptr, &err);
            if (th) {
                if (tt::Ref ho = tt::handle(th, TT_OBJ_THREAD)) tt_handle_close_if(th, ho.get());
                ok = true;
            }
        }
        if (!ok) {
            if (ms->fd >= 0) close(ms->fd);
            delete ms;
            if (tt_process_is_terminating()) break;
            tt::SysvScopedLock l(note_lock);
            while (monitor_state == 1 && !tt_process_is_terminating() && !tt_process_only_exiter())
                pthread_cond_wait(&note_cond, &note_lock);
            monitor_state = 0;   /* the next caller tries again */
            pthread_cond_broadcast(&note_cond);
        }
    }
    return nullptr;
}

void ensure_monitor_handover()
{
    if (__atomic_load_n(&monitor_ho_started, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock l(monitor_ho_lock);
    if (monitor_ho_started || tt_process_is_terminating() || tt_process_only_exiter()) return;
    pthread_t t;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 256 << 10);
    int rc = pthread_create(&t, &a, monitor_ho_thread, nullptr);
    pthread_attr_destroy(&a);
    if (rc == 0) __atomic_store_n(&monitor_ho_started, true, __ATOMIC_RELEASE);
}

bool enqueue_monitor_handover_plain(monitor_start *ms)
{
    tt::PlainLock l(monitor_ho_lock);
    if (!monitor_ho_started) return false;
    ms->ho_next = nullptr;
    if (monitor_ho_tail) monitor_ho_tail->ho_next = ms;
    else monitor_ho_head = ms;
    monitor_ho_tail = ms;
    pthread_cond_signal(&monitor_ho_cv);
    return true;
}

/* the program ended the monitor, by ExitThread in a callback or TerminateThread (bug: no notification came
 * any more): hand ms off to the detached host helper without allocating or spawning inside tt_unwind_ending */
void monitor_ended(void *p)
{
    auto *ms = (monitor_start *)p;
    if (!ms || tt_process_is_terminating()) return;
    if (enqueue_monitor_handover_plain(ms)) return;
    if (ms->fd >= 0) { close(ms->fd); ms->fd = -1; }
    {
        tt::PlainLock l(note_lock);
        monitor_state = 0;   /* the next caller tries again */
        ms->next_retired = retired_monitors;
        __atomic_store_n(&retired_monitors, ms, __ATOMIC_RELEASE);
        tt_retire_drain_mark(&g_iphlp_note_drain_hook);
        pthread_cond_broadcast(&note_cond);
    }
}
WINAPI DWORD monitor(void *arg)
{
    tt::UnwindUndo replaced(arg, monitor_ended, true);
    monitor_start *ms = (monitor_start *)arg;
    const int fd = ms->fd;
    std::vector<ifc> &prev = ms->list;
    std::map<unsigned, unsigned> &state = ms->state;
    std::set<std::string> &known = ms->known;
    const unsigned mask = IFF_UP | IFF_RUNNING;
    char *buf = ms->recv_buf;
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof ms->recv_buf, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno != ENOBUFS) break;
            n = 0;   /* messages lost: treat as a change of everything */
        }
        tt_nosuspend_enter();   /* a successor takes state and known over: whole ones */
        bool lost = n == 0, addr = lost, route = lost, addr4 = lost, addr6 = lost, route4 = lost, route6 = lost;
        if (lost) ifc_cache_invalidate();
        struct link_change { unsigned index; int type; };
        struct addr_change { unsigned index; int type; sockaddr_storage a; };
        std::vector<link_change> links; std::vector<addr_change> addrs, refreshed;
        for (nlmsghdr *h = (nlmsghdr *)buf; NLMSG_OK(h, (unsigned)n); h = NLMSG_NEXT(h, n)) {
            if ((h->nlmsg_type == RTM_NEWLINK || h->nlmsg_type == RTM_DELLINK) && h->nlmsg_len >= NLMSG_LENGTH(sizeof(ifinfomsg))) {
                ifc_cache_invalidate();
                const ifinfomsg *ifi = (const ifinfomsg *)NLMSG_DATA(h);
                unsigned idx = (unsigned)ifi->ifi_index, f = ifi->ifi_flags & mask;
                auto it = state.find(idx);
                if (h->nlmsg_type == RTM_DELLINK) {
                    if (it != state.end()) { state.erase(it); links.push_back({ idx, 2 /* MibDeleteInstance */ }); }
                    for (auto k = known.lower_bound(std::string((const char *)&idx, 4)); k != known.end() && !k->compare(0, 4, (const char *)&idx, 4); ) {
                        if (k->size() == 8) addr4 = true; else addr6 = true;
                        addr = true;
                        k = known.erase(k);
                    }
                }
                else if (it == state.end()) { state[idx] = f; links.push_back({ idx, 1 /* MibAddInstance */ }); }
                else if (it->second != f) { it->second = f; links.push_back({ idx, 0 /* MibParameterNotification */ }); }
            }
            if ((h->nlmsg_type == RTM_NEWADDR || h->nlmsg_type == RTM_DELADDR) && h->nlmsg_len >= NLMSG_LENGTH(sizeof(ifaddrmsg))) {
                ifc_cache_invalidate();
                const ifaddrmsg *ia = (const ifaddrmsg *)NLMSG_DATA(h);
                addr_change c = { ia->ifa_index, h->nlmsg_type == RTM_NEWADDR ? 1 : 2, {} };
                int len = (int)IFA_PAYLOAD(h);
                for (rtattr *rt = IFA_RTA(ia); RTA_OK(rt, len); rt = RTA_NEXT(rt, len)) {
                    if (rt->rta_type != IFA_LOCAL && rt->rta_type != IFA_ADDRESS) continue;
                    if (rt->rta_type == IFA_ADDRESS && c.a.ss_family) continue;   /* IFA_LOCAL wins (point-to-point) */
                    if (ia->ifa_family == AF_INET && RTA_PAYLOAD(rt) >= 4) { sockaddr_in *s4 = (sockaddr_in *)&c.a; s4->sin_family = AF_INET; memcpy(&s4->sin_addr, RTA_DATA(rt), 4); }
                    if (ia->ifa_family == AF_INET6 && RTA_PAYLOAD(rt) >= 16) { sockaddr_in6 *s6 = (sockaddr_in6 *)&c.a; s6->sin6_family = AF_INET6; memcpy(&s6->sin6_addr, RTA_DATA(rt), 16); s6->sin6_scope_id = (IN6_IS_ADDR_LINKLOCAL(&s6->sin6_addr)) ? ia->ifa_index : 0; }
                }
                if (!c.a.ss_family) continue;
                std::string k = addr_key(c.index, c.a);
                if (c.type == 1 ? known.insert(k).second : known.erase(k) != 0) {
                    addr = true;
                    if (c.a.ss_family == AF_INET) addr4 = true; else addr6 = true;
                    addrs.push_back(c);
                }
                else if (c.type == 1) { c.type = 0; refreshed.push_back(c); }   /* MibParameterNotification only */
            }
            if ((h->nlmsg_type == RTM_NEWROUTE || h->nlmsg_type == RTM_DELROUTE) && h->nlmsg_len >= NLMSG_LENGTH(sizeof(rtmsg))) {
                ifc_cache_invalidate();   /* the adapters' default gateways (gateways()) */
                route = true;
                const rtmsg *rm = (const rtmsg *)NLMSG_DATA(h);
                if (rm->rtm_family == AF_INET) route4 = true;
                else if (rm->rtm_family == AF_INET6) route6 = true;
                else { route4 = route6 = true; }
            }
        }
        tt_nosuspend_leave();
        bool change = addr || !links.empty();
        if (!change && !route) {
            if (!refreshed.empty())
                for (const addr_change &c : refreshed) if (const ifc *i = find_index(prev, c.index)) call_subs(1, 0, i, &c.a);
            continue;
        }
        std::vector<std::pair<void (*)(void *), void *>> hooks;
        std::vector<OV_ *> ip_done;
        std::vector<OV_ *> nsi_done;
        auto nsi_matches = [&](const nsi_waiter &w) {
            if (lost) return true;
            if (w.mod_tag == tt_net::NSI_MOD_NDIS) return !links.empty();
            if (w.mod_tag == tt_net::NSI_MOD_IPV4) {
                if (w.table == 16 /* FORWARD */) return route4;
                if (w.table == 10 /* UNICAST */) return addr4;
                return addr4 || !links.empty();
            }
            if (w.mod_tag == tt_net::NSI_MOD_IPV6) {
                if (w.table == 16 /* FORWARD */) return route6;
                if (w.table == 10 /* UNICAST */) return addr6;
                return addr6 || !links.empty();
            }
            return change || route;
        };
        {
            tt::SysvScopedLock l(note_lock);
            if (change) {
                for (auto it = addr_waiters.begin(); it != addr_waiters.end(); ) {
                    if (!tt::try_vec_grow(ip_done, ip_done.size() + 1)) break;
                    ip_done.push_back(it->ov);
                    it = addr_waiters.erase(it);
                }
                hooks.swap(addr_hooks);
            }
            /* netprofm also on routes: the Internet comes with the default route, which DHCP and SLAAC add after the
             * address (bug: a launcher started before the network stayed offline) */
            if ((change || route) && !listeners.empty() && tt::try_vec_grow(hooks, hooks.size() + listeners.size()))
                hooks.insert(hooks.end(), listeners.begin(), listeners.end());
            if (route) {
                for (auto it = route_waiters.begin(); it != route_waiters.end(); ) {
                    if (!tt::try_vec_grow(ip_done, ip_done.size() + 1)) break;
                    ip_done.push_back(it->ov);
                    it = route_waiters.erase(it);
                }
            }
            for (auto it = nsi_waiters.begin(); it != nsi_waiters.end(); ) {
                if (nsi_matches(*it)) {
                    if (!tt::try_vec_grow(nsi_done, nsi_done.size() + 1)) break;
                    nsi_done.push_back(it->ov);
                    it = nsi_waiters.erase(it);
                }
                else ++it;
            }
            if (!ip_done.empty()) ip_completing.begin();
            if (!nsi_done.empty()) nsi_completing.begin();
            __atomic_add_fetch(&note_gen_word, 1u, __ATOMIC_RELEASE);
            pthread_cond_broadcast(&note_cond);
            { tt::KeepErrno keep_errno; syscall(SYS_futex, &note_gen_word, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0); }
        }
        if (!ip_done.empty() || !nsi_done.empty()) {
            for (OV_ *ov : ip_done) tt_overlapped_complete(nullptr, ov, 0, 0, false);
            for (OV_ *ov : nsi_done) tt_overlapped_complete(nullptr, ov, 0, 0, false);
            tt::SysvScopedLock l(note_lock);
            if (!ip_done.empty()) ip_completing.end(&note_cond);
            if (!nsi_done.empty()) nsi_completing.end(&note_cond);
            __atomic_sub_fetch(&ip_waiters_active, (uint32_t)(ip_done.size() + nsi_done.size()), __ATOMIC_RELEASE);
        }
        for (auto &hk : hooks) hk.first(hk.second);
        auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
        const ifc *any = list.empty() ? nullptr : &list.back();
        for (const link_change &c : links)
            if (const ifc *i = find_index(c.type == 2 ? prev : list, c.index)) call_subs(0, c.type, i);
        for (const addr_change &c : addrs) {
            const ifc *i = find_index(list, c.index);
            if (!i) i = find_index(prev, c.index);
            if (!i) continue;
            if (links.empty()) call_subs(0, 0, i);   /* the interface's addresses changed */
            call_subs(1, c.type, i, &c.a);
        }
        for (const addr_change &c : refreshed) if (const ifc *i = find_index(list, c.index)) call_subs(1, 0, i, &c.a);
        if (lost) {
            tt_nosuspend_enter();
            state.clear(); for (const ifc &i : list) state[i.index] = i.flags & mask; known_addrs(list, known);
            tt_nosuspend_leave();
            call_subs(0, 0, any); call_subs(1, 0, any);
        }
        if (route) call_subs(2, 0, any);
        call_subs(4, 0, nullptr);
        std::vector<ifc> next_prev = list;
        tt_nosuspend_enter();
        prev.swap(next_prev);
        tt_nosuspend_leave();
    }
    replaced.end();
    close(fd);
    delete ms;
    tt::SysvScopedLock l(note_lock);
    while (monitor_state == 1 && !tt_process_only_exiter()) tt_cond_wait_look(&note_cond, &note_lock);
    monitor_state = 0;   /* the next caller starts another (bug: notifications stopped for good) */
    pthread_cond_broadcast(&note_cond);
    return 0;
}
void start_monitor()
{
    tt::KeepErrno keep_errno;
    drain_retired_note();
    ensure_monitor_handover();
    HANDLE th = nullptr;
    tt::Ref ho;
    {
        struct unstoppable { bool on = false; ~unstoppable() { if (on) tt_nosuspend_leave(); } } starting;
        {
            tt::SysvScopedLock l(note_lock);
            while (monitor_state == 1 && !tt_process_only_exiter()) tt_cond_wait_look(&note_cond, &note_lock);
            if (monitor_state == 2 || tt_process_only_exiter()) return;
            monitor_state = 1;
            starting.on = true;   /* (bug: a caller terminated before it started the monitor left all later ones waiting for it) */
            tt_nosuspend_enter();
        }
        /* On the caller's thread: a change after the caller returns is in the socket's queue, whenever the thread gets to run
         * (bug: the thread did this, so a change before it was never reported). Nothing waits for the thread: the caller may
         * hold the loader lock, which a new thread needs. */
        monitor_start *ms = new (std::nothrow) monitor_start{ socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE), {}, {}, {} };
        if (!ms) {
            tt::SysvScopedLock l(note_lock);
            monitor_state = 0;
            pthread_cond_broadcast(&note_cond);
            return;
        }
        sockaddr_nl sa = {}; sa.nl_family = AF_NETLINK;
        sa.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE;
        bool bound = ms->fd >= 0 && !bind(ms->fd, (sockaddr *)&sa, sizeof sa);
        if (bound) {
            ifc_cache_invalidate();      /* not a snapshot from before the bind */
            ms->list = interfaces();     /* after bind: no change is lost between the two */
            for (const ifc &i : ms->list) ms->state[i.index] = i.flags & (IFF_UP | IFF_RUNNING);
            known_addrs(ms->list, ms->known);
        }
        DWORD err;   /* (not CreateThread: it calls a program's hook on ntdll!NtCreateThreadEx, which must not run in here) */
        th = bound ? tt_thread_create_internal(64 << 10, monitor, ms, 0, nullptr, &err) : NULL;
        if (th) {
            ho = tt::handle(th, TT_OBJ_THREAD);
            tt::SysvScopedLock l(note_lock);
            if (monitor_state == 1) monitor_state = 2;   /* (0: ended already, no successor) */
            pthread_cond_broadcast(&note_cond);
        } else {
            if (ms->fd >= 0) close(ms->fd);
            delete ms;
            tt::SysvScopedLock l(note_lock);
            monitor_state = 0;   /* (no socket, or the handle table full: no thread started) the next call tries again */
            pthread_cond_broadcast(&note_cond);
        }
    }
    if (th && ho) tt_handle_close_if(th, ho.get());
}
HANDLE notify_handle()   /* the handle NotifyAddrChange hands out: a manual-reset event nobody signals */
{
    tt::SysvScopedLock l(note_lock);
    if (!note_handle) {
        tt_object *o = tt_object_new(TT_OBJ_EVENT);
        if (!o) return NULL;   /* out of memory: the next call tries again */
        o->u.event.manual = true;
        if (!(note_handle = tt_handle_alloc(o))) tt_object_release(o);   /* handle table full: the next call tries again */
    }
    return note_handle;
}
DWORD notify(std::vector<ip_waiter> &w, HANDLE *h, OV_ *ov)
{
    start_monitor();
    if (!ov) {   /* synchronous: wait off-lock for the next change so Suspend/TerminateThread/ExitProcess never hang */
        uint32_t g = __atomic_load_n(&note_gen_word, __ATOMIC_ACQUIRE);
        while (__atomic_load_n(&note_gen_word, __ATOMIC_ACQUIRE) == g && !tt_process_only_exiter()) {
            tt_known_wait kw;
            tt::KeepErrno keep_errno;
            syscall(SYS_futex, &note_gen_word, FUTEX_WAIT_PRIVATE, g, nullptr, nullptr, 0);
        }
        return NO_ERROR_;
    }
    if (!tt_mem_writable(ov, sizeof *ov) || (h && !tt_mem_writable(h, sizeof *h))) return ERR_INVALID_PARAMETER;
    HANDLE ev = nullptr;
    if (!tt_peek_ptr(&ov->hEvent, &ev)) return ERR_INVALID_PARAMETER;
    OV_ start = {}; start.hEvent = ev;
    if (h) {
        HANDLE nh = notify_handle();
        if (!nh) return ERR_NOT_ENOUGH_MEMORY;
        if (!tt_poke(h, nh)) return ERR_INVALID_PARAMETER;
    }
    {
        tt::SysvScopedLock l(note_lock);
        if (!tt::try_vec_grow(w, w.size() + 1)) return ERR_NOT_ENOUGH_MEMORY;
        tt_overlapped_start(&start);   /* the event is cleared as the request starts (bug: a set one stayed set) */
        tt_ov_store(ov, 0x103, 0);
        __atomic_add_fetch(&ip_waiters_active, 1u, __ATOMIC_SEQ_CST);
        w.push_back({ ov, tt_issuer() });
    }
    tt_set_last_error(ERR_IO_PENDING);
    return ERR_IO_PENDING;
}
}
static WINAPI DWORD tt_NotifyAddrChange(HANDLE *h, OV_ *ov) { return notify(addr_waiters, h, ov); }
void tt_iphlp_on_addr_change(void (*fn)(void *), void *ctx)
{
    start_monitor();
    tt::SysvScopedLock l(note_lock);
    if (tt::try_vec_grow(addr_hooks, addr_hooks.size() + 1))
        addr_hooks.push_back({ fn, ctx });
}
bool tt_iphlp_off_addr_change(void (*fn)(void *), void *ctx)
{
    tt::SysvScopedLock l(note_lock);
    auto it = std::find(addr_hooks.begin(), addr_hooks.end(), std::make_pair(fn, ctx));
    if (it == addr_hooks.end()) return false;
    addr_hooks.erase(it);
    return true;
}
void tt_iphlp_listen(void (*fn)(void *), void *ctx)
{
    start_monitor();
    tt::SysvScopedLock l(note_lock);
    if (tt::try_vec_grow(listeners, listeners.size() + 1))
        listeners.push_back({ fn, ctx });
}
std::vector<tt_netlist_if> tt_netlist_connected()
{
    std::vector<tt_netlist_if> out;
    unsigned oif4 = internet_oif(AF_INET), oif6 = internet_oif(AF_INET6);
    for (auto list_sp = interfaces_shared(); const ifc &i : *list_sp) {
        unsigned c = connectivity_of(i, oif4, oif6);
        if (!c) continue;
        tt_netlist_if n; n.index = i.index; n.name = i.name; n.connectivity = c; n.iftype = i.iftype;
        n.has_addr = !i.v4.empty() || !i.v6.empty();
        IP_GUID g = guid_of(i.name); memcpy(n.guid, &g, 16);
        out.push_back(n);
    }
    return out;
}
static WINAPI DWORD tt_NotifyRouteChange(HANDLE *h, OV_ *ov) { return notify(route_waiters, h, ov); }
static inline bool iphlp_shutting_down()
{
    static void *s = nullptr;
    auto fn = (BOOLEAN (WINAPI *)(void))tt_cached_builtin(&s, "ntdll", "RtlDllShutdownInProgress");
    return fn && fn();
}
[[gnu::noinline]] static BOOL cancel_ip_change_notify_sysv(OV_ *ov)
{
    {
        tt::SysvScopedLock l(note_lock);
        bool found = false;
        for (std::vector<ip_waiter> *w : { &addr_waiters, &route_waiters }) {
            for (size_t k = 0; k < w->size(); k++) {
                if ((*w)[k].ov == ov) {
                    w->erase(w->begin() + (long)k);
                    found = true;
                    break;
                }
            }
            if (found) break;
        }
        if (!found) {
            if (!iphlp_shutting_down())
                ip_completing.wait(&note_cond, &note_lock);
            return FALSE;
        }
        ip_completing.begin();
    }
    /* the request completes cancelled, as CancelIoEx's would: the event set, GetOverlappedResult woken with
     * ERROR_OPERATION_ABORTED (bug: neither; a program waiting for its notification thread hung) */
    tt_overlapped_complete(nullptr, ov, 0xC0000120 /* STATUS_CANCELLED */, 0, false);
    {
        tt::SysvScopedLock l(note_lock);
        ip_completing.end(&note_cond);
        __atomic_sub_fetch(&ip_waiters_active, 1u, __ATOMIC_RELEASE);
    }
    return TRUE;
}
static WINAPI BOOL tt_CancelIPChangeNotify(OV_ *ov)
{
    tt_set_last_error(0);
    if (!ov) return FALSE;
    return cancel_ip_change_notify_sysv(ov);
}
/* LIFE-3: cancel and drain pending NotifyAddrChange / NotifyRouteChange / NSI requests of a dying thread
 * before its stack/OVERLAPPED can be freed (called from iocp.cpp tt_io_thread_exit). */
void tt_iphlp_thread_gone(uint64_t serial)
{
    if (!serial || __builtin_expect(__atomic_load_n(&ip_waiters_active, __ATOMIC_ACQUIRE) == 0, 1)) return;
    for (;;) {
        OV_ *ip_batch[64], *nsi_batch[64];
        size_t n_ip = 0, n_nsi = 0;
        {
            tt::SysvScopedLock l(note_lock);
            /* Drain any in-flight completions FIRST before removing waiters so no concurrent CancelIPChangeNotify /
             * nsi_cancel_change can observe both "missing from list" and "under_way == 0" while our cancel is pending. */
            if (!iphlp_shutting_down()) {
                while (ip_completing.under_way || nsi_completing.under_way) {
                    if (ip_completing.under_way) ip_completing.wait(&note_cond, &note_lock);
                    if (nsi_completing.under_way) nsi_completing.wait(&note_cond, &note_lock);
                }
            }
            for (std::vector<ip_waiter> *w : { &addr_waiters, &route_waiters }) {
                for (auto it = w->begin(); it != w->end() && n_ip < 64; ) {
                    if (it->issuer == serial) { ip_batch[n_ip++] = it->ov; it = w->erase(it); }
                    else ++it;
                }
            }
            for (auto it = nsi_waiters.begin(); it != nsi_waiters.end() && n_nsi < 64; ) {
                if (it->issuer == serial) { nsi_batch[n_nsi++] = it->ov; it = nsi_waiters.erase(it); }
                else ++it;
            }
            if (n_ip) ip_completing.begin();
            if (n_nsi) nsi_completing.begin();
        }
        if (!n_ip && !n_nsi) return;
        for (size_t k = 0; k < n_ip; k++) tt_overlapped_complete(nullptr, ip_batch[k], 0xC0000120 /* STATUS_CANCELLED */, 0, false);
        for (size_t k = 0; k < n_nsi; k++) tt_overlapped_complete(nullptr, nsi_batch[k], 0xC0000120 /* STATUS_CANCELLED */, 0, false);
        {
            tt::SysvScopedLock l(note_lock);
            if (n_ip) ip_completing.end(&note_cond);
            if (n_nsi) nsi_completing.end(&note_cond);
            __atomic_sub_fetch(&ip_waiters_active, (uint32_t)(n_ip + n_nsi), __ATOMIC_RELEASE);
        }
        if (n_ip < 64 && n_nsi < 64) return;
    }
}
static DWORD subscribe(int kind, ULONG family, void *cb, void *ctx, BOOLEAN initial, HANDLE *out)
{
    drain_retired_note();
    if (!cb || !tt_code_callable(cb) || !out || !tt_mem_writable(out, sizeof *out)) return ERR_INVALID_PARAMETER;
    if (family != AF_UNSPEC && family != AF_INET && family != WS_AF_INET6) return ERR_INVALID_PARAMETER;   /* bug: any was taken */
    mib_sub *s = new (std::nothrow) mib_sub{ kind, cb, ctx, family, initial != 0 };
    if (!s) return ERR_NOT_ENOUGH_MEMORY;
    if (kind == 4) s->level = hint_level(0);   /* before the monitor knows it: no change is lost */
    /* Populate *out before publishing s into subs so an unwritable out cannot leak a live subscription
     * and callbacks (monitor or synchronous initial) always observe *out already set. */
    if (!tt_poke(out, (HANDLE)s)) { delete s; return ERR_INVALID_PARAMETER; }
    tt::UnwindUndo on_unwind(nullptr, [](void *p) { if (p) { tt_mutex_lock_plain(&note_lock); sub_unref_locked((mib_sub *)p); tt_mutex_unlock_plain(&note_lock); } }, true);
    {
        tt::SysvScopedLock l(note_lock);
        if (!tt::try_vec_grow(subs, subs.size() + 1)) {
            l.unlock();
            (void)tt_poke(out, (HANDLE)nullptr);
            delete s;
            return ERR_NOT_ENOUGH_MEMORY;
        }
        subs.push_back(s);
        if (initial) { s->refs++; on_unwind.held(s); }   /* the initial notification's */
    }
    start_monitor();
    if (initial) {
        /* Windows delivers MibInitialNotification synchronously on the calling thread before returning. */
        sub_call(s, nullptr, 3 /* MibInitialNotification */);
        tt::SysvScopedLock l(note_lock);
        sub_unref_locked(s);
        on_unwind.end();
    }
    tt_set_last_error(0);
    return NO_ERROR_;
}
static WINAPI DWORD tt_NotifyIpInterfaceChange(USHORT family, mib_cb cb, void *ctx, BOOLEAN initial, HANDLE *h) { return subscribe(0, family, (void *)cb, ctx, initial, h); }
static WINAPI DWORD tt_NotifyUnicastIpAddressChange(USHORT family, mib_cb cb, void *ctx, BOOLEAN initial, HANDLE *h) { return subscribe(1, family, (void *)cb, ctx, initial, h); }
static WINAPI DWORD tt_NotifyRouteChange2(USHORT family, mib_cb cb, void *ctx, BOOLEAN initial, HANDLE *h) { return subscribe(2, family, (void *)cb, ctx, initial, h); }
/* no callback of the subscription runs once this returns: it waits for those in progress, except the one it is
 * called from (no deadlock from inside a callback) */
static bool iph26_cancel_notify(HANDLE h);

static WINAPI DWORD tt_CancelMibChangeNotify2(HANDLE h)
{
    if (!h) return 6 /* ERROR_INVALID_HANDLE */;
    if (iph26_cancel_notify(h)) { tt_set_last_error(0); return NO_ERROR_; }
    tt_undo_left();
    drain_retired_note();
    tt::SysvScopedLock l(note_lock);
    for (size_t k = 0; k < subs.size(); k++)
        if ((HANDLE)subs[k] == h) {
            mib_sub *s = subs[k];
            subs.erase(subs.begin() + (long)k);
            s->cancelled = true;
            int own = (int)tt_pin_count(s);   /* (bug: only the innermost callback's: a cancel in one inside another waited for itself) */
            /* at exit the other threads are frozen (tt_process_shutdown), possibly inside a callback: a cancel from
             * a static destructor or DllMain must not wait for them (Windows doesn't hang); the reference keeps s alive */
            if (!iphlp_shutting_down())
                while (s->running > own && !tt_process_only_exiter() && !iphlp_shutting_down())
                    tt_cond_wait_look(&note_cond, &note_lock);
            sub_unref_locked(s);
            tt_set_last_error(0);
            return NO_ERROR_;
        }
    return 6 /* ERROR_INVALID_HANDLE */;
}

/* SendARP(dest, src, mac, len): from /proc/net/arp (no packet is sent; the kernel table is current
 * for gateways and recently contacted hosts) */
static WINAPI DWORD tt_SendARP(DWORD dest, DWORD src, void *mac, ULONG *len)
{
    tt::KeepErrno keep_errno;
    (void)src;
    if (!mac || !len || !tt_mem_writable(len, sizeof *len)) return ERROR_INVALID_PARAMETER;
    ULONG in_len = 0;
    if (!tt_peek_copy(&in_len, len, sizeof in_len)) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(mac, in_len >= 6 ? 6 : (in_len ? in_len : 1))) return ERROR_INVALID_PARAMETER;
    tt_set_last_error(0);
    if ((dest & 0xFFu) == 0 && dest != 0) return 1231 /* ERROR_NETWORK_UNREACHABLE */;
    FILE *f = tt_proc_table_open("/proc/net/arp", 0x21 /* address, device */);
    if (!f) return 31;   /* ERROR_GEN_FAILURE */
    std::string line; DWORD r = ERR_NOT_FOUND;
    unsigned char ip[4]; memcpy(ip, &dest, 4);
    char want[20]; snprintf(want, sizeof want, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    while (tt_getline_str(f, line)) {
        char addr[64], hw[64]; unsigned type, flags;
        if (sscanf(line.c_str(), "%63s 0x%x 0x%x %63s", addr, &type, &flags, hw) != 4 || strcmp(addr, want) || !(flags & 2)) continue;
        unsigned m[6];
        if (sscanf(hw, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6) continue;
        ULONG out_len = 6;
        if (in_len < 6) {
            r = tt_poke_copy(len, &out_len, sizeof out_len) ? ERR_INSUFFICIENT_BUFFER : ERROR_INVALID_PARAMETER;
            break;
        }
        BYTE out_mac[6];
        for (int k = 0; k < 6; k++) out_mac[k] = (BYTE)m[k];
        if (!tt_mem_writable(mac, 6) || !tt_mem_writable(len, sizeof out_len) ||
            !tt_poke_copy(mac, out_mac, 6) || !tt_poke_copy(len, &out_len, sizeof out_len)) {
            r = ERROR_INVALID_PARAMETER;
            break;
        }
        r = 0;
        break;
    }
    fclose(f);
    return r;
}

/* ---- connection tables: sock_diag, else /proc/net/{tcp,tcp6,udp,udp6}; owners from /proc/<pid>/fd ---- */
/* GetExtendedTcpTable / GetExtendedUdpTable / GetTcpTable / GetUdpTable. Programs find their own
 * helper processes' ports this way (Battle.net's setup looks for its Update Agent's listener).
 * Addresses and ports in network byte order, states as MIB_TCP_STATE; process IDs are host PIDs,
 * like Titania's GetCurrentProcessId. Owners are Titania processes only (find_owners). */
namespace {
DWORD mib_state(unsigned st)
{
    static const DWORD map[] = { 0, 5, 3, 4, 6, 7, 11, 1, 8, 10, 2, 9 };   /* Linux TCP_* -> MIB_TCP_STATE */
    return st < sizeof map / sizeof map[0] ? map[st] : 1;
}
void hex_addr(const char *h, bool v6, uint8_t *out)
{
    tt::KeepErrno keep_errno;
    memset(out, 0, 16);
    int words = v6 ? 4 : 1;
    for (int w = 0; w < words; w++) {   /* each 32-bit word printed in host (little-endian) order */
        char b[9]; memcpy(b, h + w * 8, 8); b[8] = 0;
        uint32_t v = (uint32_t)strtoul(b, nullptr, 16);
        memcpy(out + w * 4, &v, 4);
    }
}
static inline bool v6_scoped_addr(const uint8_t *a)
{
    return (a[0] == 0xFE && (a[1] & 0xC0) == 0x80) || (a[0] == 0xFF && (a[1] & 0x0F) <= 2);
}
const uint32_t TCP_ALL = ~(1u << 13);   /* TCPF_*: every state but TCP_BOUND_INACTIVE, a socket /proc/net/tcp does not list either */
const uint32_t TCP_LISTENERS = 1u << 10;
struct diag_row { conn c; uint64_t cookie; };   /* cookie: the kernel's number of the socket, never used again */
/* One dump of the kernel's sockets, appended to out. The kernel fills one message at a time; inside a message it cannot
 * miss a socket, at the start of the next one it finds its place in a hash bucket by counting: a socket that shares the
 * bucket (one port used by several) is then missing or double when another one went or came. big: the messages have 32 KB
 * from the first one on (about 330 sockets), else it has 8 KB: a second dump has its cuts elsewhere.
 * TT_DUMP_WHOLE: one message, nothing can be missing; TT_DUMP_PARTS: several; TT_DUMP_FAILED (*never: it always will) */
tt_dump diag_dump(bool tcp, bool v6, uint32_t states, bool big, std::vector<diag_row> &out, bool *never)
{
    tt::KeepErrno keep_errno;
    const size_t BUF = 32768;
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    if (fd < 0) return TT_DUMP_FAILED;
    char *buf = (char *)malloc(BUF);   /* (aligned for nlmsghdr) */
    struct { nlmsghdr h; inet_diag_req_v2 r; } req = {};
    bool ok = buf;
    if (ok && big) {   /* the kernel sizes its messages after the largest receive buffer it has seen: receive an acknowledgement first */
        req.h.nlmsg_len = sizeof req.h; req.h.nlmsg_type = NLMSG_NOOP; req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
        ssize_t sr, rr;
        do { sr = send(fd, &req, sizeof req.h, 0); } while (sr < 0 && errno == EINTR);
        rr = (sr == (ssize_t)sizeof req.h) ? -1 : 0;
        if (sr == (ssize_t)sizeof req.h) {
            do { rr = recv(fd, buf, BUF, MSG_DONTWAIT); } while (rr < 0 && errno == EINTR);
        }
        ok = sr == (ssize_t)sizeof req.h && rr > 0;
    }
    req.h.nlmsg_len = sizeof req; req.h.nlmsg_type = SOCK_DIAG_BY_FAMILY; req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP; req.h.nlmsg_seq = 1;
    req.r.sdiag_family = v6 ? AF_INET6 : AF_INET; req.r.sdiag_protocol = tcp ? IPPROTO_TCP : IPPROTO_UDP; req.r.idiag_states = states;
    if (ok) {
        ssize_t sr;
        do { sr = send(fd, &req, sizeof req, 0); } while (sr < 0 && errno == EINTR);
        ok = sr == (ssize_t)sizeof req;
    }
    int msgs = 0; bool done = false, full = false;
    while (ok && !done) {
        ssize_t n;
        do { n = recv(fd, buf, BUF, MSG_DONTWAIT); } while (n < 0 && errno == EINTR);   /* (the answer is made in send and recv themselves: nothing to wait for) */
        if (n <= 0) { ok = false; break; }
        size_t before = out.size();
        full = full || (size_t)n > BUF - 1024;   /* (so full that a row may not have fitted: a cut, also when nothing follows) */
        for (nlmsghdr *h = (nlmsghdr *)buf; NLMSG_OK(h, (unsigned)n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == NLMSG_DONE) { done = true; break; }
            if (h->nlmsg_type == NLMSG_ERROR) { ok = false; *never = true; break; }   /* (ENOENT: no module for this protocol; each try would run modprobe) */
            if (h->nlmsg_type != SOCK_DIAG_BY_FAMILY || h->nlmsg_len < NLMSG_LENGTH(sizeof(inet_diag_msg))) continue;
            const inet_diag_msg *m = (const inet_diag_msg *)NLMSG_DATA(h);
            diag_row r = {};
            r.c.v6 = v6;
            memcpy(r.c.laddr, m->id.idiag_src, v6 ? 16 : 4); memcpy(r.c.raddr, m->id.idiag_dst, v6 ? 16 : 4);
            r.c.lport = m->id.idiag_sport; r.c.rport = m->id.idiag_dport;
            if (v6 && m->id.idiag_if && (v6_scoped_addr(r.c.laddr) || v6_scoped_addr(r.c.raddr)))
                r.c.scope = htonl(m->id.idiag_if);
            r.c.state = tcp ? mib_state(m->idiag_state) : 0;
            r.c.inode = m->idiag_inode;
            memcpy(&r.cookie, m->id.idiag_cookie, 8);
            out.push_back(r);
        }
        if (out.size() != before) msgs++;
    }
    free(buf);
    close(fd);
    return !ok ? TT_DUMP_FAILED : msgs > 1 || full ? TT_DUMP_PARTS : TT_DUMP_WHOLE;
}
bool read_sock_diag(bool tcp, bool v6, uint32_t states, std::vector<conn> &out)
{
    static bool never[2];   /* (atomic) */
    if (__atomic_load_n(&never[tcp], __ATOMIC_RELAXED)) return false;
    std::vector<diag_row> rows; bool no = false;
    bool ok = tt_dump_united(rows, [&](bool first, std::vector<diag_row> &to) { return diag_dump(tcp, v6, states, first, to, &no); });
    if (no) __atomic_store_n(&never[tcp], true, __ATOMIC_RELAXED);
    if (!ok) return false;
    out.reserve(rows.size());
    for (const diag_row &x : rows) out.push_back(x.c);
    return true;
}
/* Without sock_diag. (Under changes one reading in several parts misses about every tenth row.) */
void read_proc_net(const char *file, bool v6, bool tcp, uint32_t states, std::vector<conn> &out)
{
    tt::KeepErrno keep_errno;
    std::string text;
    if (!tt_proc_table_text(file, 0x206 /* both addresses, inode */, text)) return;
    size_t at = text.find('\n');   /* (the heading) */
    while (at != std::string::npos && ++at < text.size()) {
        const char *line = text.c_str() + at;
        at = text.find('\n', at);
        if (at != std::string::npos) text[at] = 0;
        char la[64], ra[64]; unsigned st; unsigned long inode;
        if (sscanf(line, "%*d: %63s %63s %x %*s %*s %*s %*d %*d %lu", la, ra, &st, &inode) != 4) continue;
        if (tcp && !(states >> (st & 31) & 1)) continue;
        conn c = {};
        c.v6 = v6;
        char *lp = strchr(la, ':'), *rp = strchr(ra, ':');
        if (!lp || !rp) continue;
        *lp++ = 0; *rp++ = 0;
        hex_addr(la, v6, c.laddr); hex_addr(ra, v6, c.raddr);
        c.lport = htons((uint16_t)strtoul(lp, nullptr, 16)); c.rport = htons((uint16_t)strtoul(rp, nullptr, 16));
        c.state = tcp ? mib_state(st) : 0;
        c.inode = inode;
        out.push_back(c);
    }
}
/* the socket inodes pid holds, appended to out as (inode, pid); returns how many descriptors were read. (The kernel lists
 * them by number: one that stays open is never missed, whatever the others do.) */
size_t socket_inodes(DWORD pid, std::vector<std::pair<unsigned long, DWORD>> &out)
{
    tt::KeepErrno keep_errno;
    char path[64]; snprintf(path, sizeof path, "/proc/%u/fd", (unsigned)pid);
    DIR *fd = opendir(path);
    if (!fd) return 0;
    size_t count = 0;
    std::string target;
    while (dirent *x = readdir(fd)) {
        count++;
        if (!tt_readlinkat_str(dirfd(fd), x->d_name, target)) continue;
        if (target.size() <= 8 || target.compare(0, 8, "socket:[") != 0) continue;
        if (!tt::try_vec_grow(out, out.size() + 1)) break;
        out.push_back({ strtoul(target.c_str() + 8, nullptr, 10), pid });
    }
    closedir(fd);
    return count;
}
/* socket inode -> owning pid. Owners are Titania processes only (tt_proclist, as EnumProcesses/toolhelp know them;
 * this one included), their /proc/<pid>/fd read at most once a second. Bug (audit2 3.6): every /proc/<pid>/fd on the
 * host was read per call (launchers and anti-cheat poll GetExtendedTcpTable every second) and host PIDs that
 * OpenProcess does not know were reported. A socket of no Titania process makes an early refresh (review 237 L3: a
 * helper's listener opened just after a refresh had owner 0 for up to a second), but never again for a socket that was
 * ownerless at a full refresh (a host program's: browsers, the native Steam client) or for TIME_WAIT rows (inode 0: no
 * process holds them, Windows reports PID 0 too). Bug: this process's fds were read on every call (6.5 ms at 1,500 fds).
 * shortcut: with more than MANY descriptors in all processes together only this process's are read when the cache is
 * younger than 100 ms (bug: always, a helper's new listener had owner 0), count sockets in tt_proc_page if that shows */
struct OwnerSnap {
    std::atomic<int> refs{ 1 };
    std::vector<std::pair<unsigned long, DWORD>> owned;   /* (inode, pid), sorted */
    std::vector<unsigned long> unowned;                   /* ownerless at a full refresh, sorted */
    int64_t owned_at = 0;
    size_t held = 0;
};
static void owner_snap_release(OwnerSnap *p)
{
    if (p && p->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete p;
}
void find_owners(std::vector<conn> &v)
{
    if (v.empty()) return;
    static pthread_mutex_t lk = PTHREAD_MUTEX_INITIALIZER;
    static OwnerSnap *cache;
    const size_t MANY = 4096;
    timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t now = (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
    DWORD self = (DWORD)getpid();

    OwnerSnap *snap = nullptr;
    {
        tt::SysvScopedLock l(lk);
        if (cache) {
            cache->refs.fetch_add(1, std::memory_order_relaxed);
            snap = cache;
        }
    }

    auto lookup_const = [&](const OwnerSnap &s) -> bool {
        bool fresh_missing = false;
        for (conn &c : v) {
            if (c.pid || !c.inode) continue;
            auto it = std::lower_bound(s.owned.begin(), s.owned.end(), std::make_pair(c.inode, (DWORD)0));
            if (it != s.owned.end() && it->first == c.inode) { c.pid = it->second; continue; }
            auto u = std::lower_bound(s.unowned.begin(), s.unowned.end(), c.inode);
            if (u != s.unowned.end() && *u == c.inode) continue;
            fresh_missing = true;
        }
        return fresh_missing;
    };

    bool full = true;
    if (snap && now >= snap->owned_at && now - snap->owned_at < 1000000000) {
        if (!lookup_const(*snap)) { owner_snap_release(snap); return; }
        full = snap->held <= MANY || now - snap->owned_at >= 100000000;
    }

    /* Build refreshed snapshot off-lock so /proc/<pid>/fd I/O and sorting never stall other callers. */
    OwnerSnap *ns = new (std::nothrow) OwnerSnap();
    if (!ns) { owner_snap_release(snap); return; }
    if (full) {
        ns->held = socket_inodes(self, ns->owned);
        for (const tt_procinfo &p : tt_proclist())
            if (p.pid != self) ns->held += socket_inodes(p.pid, ns->owned);
        ns->owned_at = now;
    } else {
        if (!tt::try_vec_grow(ns->owned, snap->owned.size()) ||
            !tt::try_vec_grow(ns->unowned, snap->unowned.size())) {
            owner_snap_release(ns);
            owner_snap_release(snap);
            return;
        }
        ns->owned.assign(snap->owned.begin(), snap->owned.end());
        ns->unowned.assign(snap->unowned.begin(), snap->unowned.end());
        ns->owned_at = snap->owned_at;
        ns->held = snap->held;
        socket_inodes(self, ns->owned);
    }
    std::sort(ns->owned.begin(), ns->owned.end());
    ns->owned.erase(std::unique(ns->owned.begin(), ns->owned.end()), ns->owned.end());

    for (conn &c : v) {
        if (c.pid || !c.inode) continue;
        auto it = std::lower_bound(ns->owned.begin(), ns->owned.end(), std::make_pair(c.inode, (DWORD)0));
        if (it != ns->owned.end() && it->first == c.inode) { c.pid = it->second; continue; }
        if (full && tt::try_vec_grow(ns->unowned, ns->unowned.size() + 1))
            ns->unowned.push_back(c.inode);
    }
    if (full && !ns->unowned.empty()) {
        std::sort(ns->unowned.begin(), ns->unowned.end());
        ns->unowned.erase(std::unique(ns->unowned.begin(), ns->unowned.end()), ns->unowned.end());
    }

    OwnerSnap *drop = ns;
    {
        tt::SysvScopedLock l(lk);
        if ((full && (!cache || ns->owned_at >= cache->owned_at)) || (!full && cache == snap)) {
            drop = cache;
            cache = ns;
        }
    }
    owner_snap_release(drop);
    owner_snap_release(snap);
}
bool by_local(const conn &a, const conn &b)
{
    int r = memcmp(a.laddr, b.laddr, 16);
    if (r) return r < 0;
    if (ntohs((uint16_t)a.lport) != ntohs((uint16_t)b.lport)) return ntohs((uint16_t)a.lport) < ntohs((uint16_t)b.lport);
    r = memcmp(a.raddr, b.raddr, 16);
    return r ? r < 0 : ntohs((uint16_t)a.rport) < ntohs((uint16_t)b.rport);
}
}
static std::vector<conn> connections_in(bool tcp, bool v6, bool owners, uint32_t states)
{
    std::vector<conn> v;
    if (!read_sock_diag(tcp, v6, states, v))
        read_proc_net(tcp ? (v6 ? "/proc/net/tcp6" : "/proc/net/tcp") : (v6 ? "/proc/net/udp6" : "/proc/net/udp"), v6, tcp, states, v);
    if (owners) find_owners(v);
    return v;
}
std::vector<conn> tt_net::connections(bool tcp, bool v6, bool owners) { return connections_in(tcp, v6, owners, TCP_ALL); }
namespace {
DWORD put_table(void *buf, DWORD *size, const std::vector<conn> &rows, size_t rowsz, size_t align, void (*row)(const conn &, BYTE *))
{
    if (!size || !tt_mem_writable(size, sizeof *size)) return ERROR_INVALID_PARAMETER;
    DWORD avail = 0;
    if (!tt_peek_copy(&avail, size, sizeof avail)) return ERROR_INVALID_PARAMETER;
    tt_set_last_error(0);
    /* Windows SIZEOF_*TABLE(N) = FIELD_OFFSET(table[0]) + N * rowsz + ALIGN_SIZE (8). */
    size_t head = align > 4 ? align : 4, body_bytes = 0, used = 0, need = 0;
    if (!tt::checked_mul(rowsz, rows.size(), &body_bytes) ||
        !tt::checked_add(head, body_bytes, &used) ||
        !tt::checked_add(used, (size_t)8, &need) || need > UINT32_MAX)
        return ERROR_NOT_ENOUGH_MEMORY;
    DWORD dneed = (DWORD)need;
    if (!buf || avail < need) {
        return tt_poke_copy(size, &dneed, sizeof dneed) ? 122u /* ERROR_INSUFFICIENT_BUFFER */ : ERROR_INVALID_PARAMETER;
    }
    if (!tt_mem_writable(buf, used)) return ERROR_INVALID_PARAMETER;
    BYTE *tmp = (BYTE *)calloc(1, used);
    if (!tmp) return ERROR_NOT_ENOUGH_MEMORY;
    DWORD cnt = (DWORD)rows.size();
    memcpy(tmp, &cnt, 4);
    for (size_t i = 0; i < rows.size(); i++) row(rows[i], tmp + head + rowsz * i);
    bool ok = tt_poke_copy(buf, tmp, used) && tt_poke_copy(size, &dneed, sizeof dneed);
    free(tmp);
    return ok ? 0u : ERROR_INVALID_PARAMETER;
}
void put32(BYTE *p, size_t off, uint32_t v) { memcpy(p + off, &v, 4); }
/* MIB_TCPROW(_OWNER_PID/_OWNER_MODULE): state, local addr, local port, remote addr, remote port, pid */
/* (the basic rows end before the pid: bug: it was written past them, 4 bytes beyond an exactly sized table) */
void tcp4_basic(const conn &c, BYTE *p) { put32(p, 0, c.state); memcpy(p + 4, c.laddr, 4); put32(p, 8, c.lport); memcpy(p + 12, c.raddr, 4); put32(p, 16, c.rport); }
void tcp4_row(const conn &c, BYTE *p) { tcp4_basic(c, p); put32(p, 20, tt_win_id(c.pid)); }
/* MIB_TCP6ROW_OWNER_PID: local addr, scope, port, remote addr, scope, port, state, pid */
void tcp6_row(const conn &c, BYTE *p) { memcpy(p, c.laddr, 16); put32(p, 16, v6_scoped_addr(c.laddr) ? c.scope : 0); put32(p, 20, c.lport); memcpy(p + 24, c.raddr, 16); put32(p, 40, v6_scoped_addr(c.raddr) ? c.scope : 0); put32(p, 44, c.rport); put32(p, 48, c.state); put32(p, 52, tt_win_id(c.pid)); }
void udp4_basic(const conn &c, BYTE *p) { memcpy(p, c.laddr, 4); put32(p, 4, c.lport); }
void udp4_row(const conn &c, BYTE *p) { udp4_basic(c, p); put32(p, 8, tt_win_id(c.pid)); }
void udp6_basic(const conn &c, BYTE *p) { memcpy(p, c.laddr, 16); put32(p, 16, v6_scoped_addr(c.laddr) ? c.scope : 0); put32(p, 20, c.lport); }
void udp6_row(const conn &c, BYTE *p) { udp6_basic(c, p); put32(p, 24, tt_win_id(c.pid)); }
} // namespace

static WINAPI DWORD tt_GetExtendedTcpTable(void *buf, DWORD *size, BOOL order, ULONG af, int cls, ULONG reserved)
{
    (void)reserved;
    if (af != AF_INET && af != 23 /* AF_INET6 */) return ERROR_INVALID_PARAMETER;
    bool v6 = af != AF_INET;
    if (cls < 0 || cls > 8 || (v6 && cls < 3)) return ERROR_INVALID_PARAMETER;   /* IPv6 has only the owner classes */
    int kind = cls % 3;   /* 0 listeners, 1 connections, 2 all */
    std::vector<conn> rows = connections_in(true, v6, cls >= 3, kind == 2 ? TCP_ALL : kind ? TCP_ALL & ~TCP_LISTENERS : TCP_LISTENERS);
    if (order) std::sort(rows.begin(), rows.end(), by_local);
    bool module = cls >= 6;   /* OWNER_MODULE rows: + creation time and 16 module words */
    if (!v6) return put_table(buf, size, rows, cls < 3 ? 20 : module ? 160 : 24, module ? 8 : 4, cls < 3 ? tcp4_basic : tcp4_row);
    return put_table(buf, size, rows, module ? 192 : 56, module ? 8 : 4, tcp6_row);
}
static WINAPI DWORD tt_GetExtendedUdpTable(void *buf, DWORD *size, BOOL order, ULONG af, int cls, ULONG reserved)
{
    (void)reserved;
    if ((af != AF_INET && af != 23) || cls < 0 || cls > 2) return ERROR_INVALID_PARAMETER;
    bool v6 = af != AF_INET;
    std::vector<conn> rows = connections(false, v6, cls >= 1);
    if (order) std::sort(rows.begin(), rows.end(), by_local);
    bool module = cls == 2;
    if (!v6) return put_table(buf, size, rows, cls == 0 ? 8 : module ? 160 : 12, module ? 8 : 4, cls == 0 ? udp4_basic : udp4_row);
    return put_table(buf, size, rows, cls == 0 ? 24 : module ? 176 : 28, module ? 8 : 4, cls == 0 ? udp6_basic : udp6_row);
}
static WINAPI DWORD tt_GetTcpTable(void *buf, DWORD *size, BOOL order) { return tt_GetExtendedTcpTable(buf, size, order, AF_INET, 2 /* TCP_TABLE_BASIC_ALL */, 0); }
static WINAPI DWORD tt_GetUdpTable(void *buf, DWORD *size, BOOL order) { return tt_GetExtendedUdpTable(buf, size, order, AF_INET, 0, 0); }

/* ------------------------------------------------------------------ MIB-I interface, address, route and neighbour tables */

#define ERR_ACCESS_DENIED 5
#define ERR_INVALID_DATA 13
static std::string tcpip_name(const ifc &i) { return "\\DEVICE\\TCPIP_" + guid_str(guid_of(i.name)); }

struct MIB_IFROW_ {
    WCHAR wszName[256];
    DWORD dwIndex, dwType, dwMtu, dwSpeed, dwPhysAddrLen; BYTE bPhysAddr[8];
    DWORD dwAdminStatus, dwOperStatus, dwLastChange, dwInOctets, dwInUcastPkts, dwInNUcastPkts, dwInDiscards, dwInErrors, dwInUnknownProtos;
    DWORD dwOutOctets, dwOutUcastPkts, dwOutNUcastPkts, dwOutDiscards, dwOutErrors, dwOutQLen, dwDescrLen; BYTE bDescr[256];
};
static_assert(sizeof(MIB_IFROW_) == 860, "MIB_IFROW layout");
static void fill_ifrow(MIB_IFROW_ *r, const ifc &i)
{
    memset(r, 0, sizeof *r);
    tt_utf8_to_utf16(tcpip_name(i).c_str(), -1, r->wszName, 256);
    r->dwIndex = i.index;
    r->dwType = i.iftype == 24 || i.iftype == 6 || i.iftype == 71 || i.iftype == 23 ? (DWORD)i.iftype : 1;
    r->dwMtu = (DWORD)i.mtu;
    r->dwSpeed = i.speed > 0xFFFFFFFFull ? 0xFFFFFFFFu : (DWORD)i.speed;
    r->dwPhysAddrLen = (DWORD)i.maclen; memcpy(r->bPhysAddr, i.mac, 8);
    r->dwAdminStatus = (i.flags & IFF_UP) ? 1 : 2;
    r->dwOperStatus = up(i) ? 5 /* IF_OPER_STATUS_OPERATIONAL */ : (i.flags & IFF_UP) ? 2 /* DISCONNECTED */ : 0 /* NON_OPERATIONAL */;
    r->dwInOctets = (DWORD)stat_of(i, "rx_bytes"); r->dwInUcastPkts = (DWORD)stat_of(i, "rx_packets"); r->dwInNUcastPkts = (DWORD)stat_of(i, "multicast");
    r->dwInDiscards = (DWORD)stat_of(i, "rx_dropped"); r->dwInErrors = (DWORD)stat_of(i, "rx_errors");
    r->dwOutOctets = (DWORD)stat_of(i, "tx_bytes"); r->dwOutUcastPkts = (DWORD)stat_of(i, "tx_packets");
    r->dwOutDiscards = (DWORD)stat_of(i, "tx_dropped"); r->dwOutErrors = (DWORD)stat_of(i, "tx_errors");
    const std::string &ds = i.desc.empty() ? i.name : i.desc;
    size_t dl = ds.size() < 255 ? ds.size() : 255;
    memcpy(r->bDescr, ds.c_str(), dl); r->dwDescrLen = (DWORD)dl + 1;
}
static WINAPI DWORD tt_GetIfTable(void *buf, ULONG *size, BOOL order)
{
    if (!size || !tt_mem_writable(size, sizeof *size)) return ERR_INVALID_PARAMETER;
    ULONG avail = 0;
    if (!tt_peek_copy(&avail, size, sizeof avail)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    auto all_sp = interfaces_shared();
    const std::vector<ifc> &all = *all_sp;
    std::vector<const ifc *> list;
    list.reserve(all.size());
    for (const ifc &i : all) list.push_back(&i);
    if (order) std::sort(list.begin(), list.end(), [](const ifc *a, const ifc *b) { return a->index < b->index; });
    ULONG need = (ULONG)(4 + list.size() * sizeof(MIB_IFROW_));
    if (!buf || avail < need) {
        return tt_poke_copy(size, &need, sizeof need) ? ERR_INSUFFICIENT_BUFFER : ERR_INVALID_PARAMETER;
    }
    if (!tt_mem_writable(buf, need)) return ERR_INVALID_PARAMETER;
    DWORD cnt = (DWORD)list.size();
    if (!tt_poke_copy(buf, &cnt, 4)) return ERR_INVALID_PARAMETER;
    for (size_t k = 0; k < list.size(); k++) {
        MIB_IFROW_ r;
        fill_ifrow(&r, *list[k]);
        if (!tt_poke_copy((MIB_IFROW_ *)((char *)buf + 4) + k, &r, sizeof r)) return ERR_INVALID_PARAMETER;
    }
    return NO_ERROR_;
}
static WINAPI DWORD tt_GetIfEntry(MIB_IFROW_ *row)
{
    if (!row || !tt_mem_readable(row, sizeof *row) || !tt_mem_writable(row, sizeof *row)) return ERR_INVALID_PARAMETER;
    DWORD idx = 0;
    if (!tt_peek_copy(&idx, &row->dwIndex, sizeof idx)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *i;
    if (!idx || !find_if(list, 0, idx, &i)) return 2 /* ERROR_FILE_NOT_FOUND */;
    MIB_IFROW_ out;
    fill_ifrow(&out, *i);
    return tt_poke_copy(row, &out, sizeof out) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_GetAdapterIndex(const WCHAR *name, ULONG *idx)
{
    std::u16string wname;
    bool oom = false;
    if (!name || !idx || !tt_mem_writable(idx, sizeof *idx) || !tt_peek_guest_wstr(name, wname, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    tt::U8 n((const WCHAR *)wname.c_str());
    if (!n.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
    for (const ifc &i : list)
        if (!strcasecmp(n.c_str(), tcpip_name(i).c_str()) || !strcasecmp(n.c_str(), guid_str(guid_of(i.name)).c_str())) {
            ULONG out = i.index;
            return tt_poke_copy(idx, &out, sizeof out) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
        }
    return ERR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_GetFriendlyIfIndex(DWORD idx) { return idx & 0x00FFFFFFu; }

/* MIB_IPFORWARDROW from netlink RTM_GETROUTE (same table as GetIpForwardTable2) */
struct FWDROW { DWORD dest, mask, policy, nexthop, ifindex, type, proto, age, nexthopas, metric1, metric2, metric3, metric4, metric5; };
static_assert(sizeof(FWDROW) == 56, "MIB_IPFORWARDROW layout");
static WINAPI DWORD tt_GetIpForwardTable(void *buf, ULONG *size, BOOL order)
{
    if (!size || !tt_mem_writable(size, sizeof *size)) return ERR_INVALID_PARAMETER;
    ULONG avail = 0;
    if (!tt_peek_copy(&avail, size, sizeof avail)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
    std::vector<FWDROW> rows;
    for (const route_row &rr : list_routes(AF_INET)) {
        const ifc *i = nullptr;
        for (const ifc &x : list) if (x.index == rr.oif) { i = &x; break; }
        if (!i) continue;
        FWDROW r = {};
        memcpy(&r.dest, rr.dst, 4);
        r.mask = rr.dst_len ? htonl(0xFFFFFFFFu << (32 - rr.dst_len)) : 0;
        if (rr.has_gw) memcpy(&r.nexthop, rr.gw, 4);
        else if (!i->v4.empty()) r.nexthop = ((const sockaddr_in *)&i->v4[0].a)->sin_addr.s_addr;
        r.ifindex = rr.oif;
        r.type = rr.has_gw ? 4 /* MIB_IPROUTE_TYPE_INDIRECT */ : 3 /* DIRECT */;
        bool kernel = rr.protocol == RTPROT_KERNEL || rr.type != RTN_UNICAST;
        r.proto = kernel ? 2 /* MIB_IPPROTO_LOCAL */ : 3 /* MIB_IPPROTO_NETMGMT */;
        r.metric1 = rr.prio;
        rows.push_back(r);
    }
    if (order) std::sort(rows.begin(), rows.end(), [](const FWDROW &a, const FWDROW &b) {
        if (a.dest != b.dest) return ntohl(a.dest) < ntohl(b.dest);
        if (a.proto != b.proto) return a.proto < b.proto;
        if (a.policy != b.policy) return a.policy < b.policy;
        return ntohl(a.nexthop) < ntohl(b.nexthop); });
    ULONG need = (ULONG)(4 + rows.size() * sizeof(FWDROW));
    if (!buf || avail < need) {
        return tt_poke_copy(size, &need, sizeof need) ? ERR_INSUFFICIENT_BUFFER : ERR_INVALID_PARAMETER;
    }
    if (!tt_mem_writable(buf, need)) return ERR_INVALID_PARAMETER;
    tt::TryBuf staged;
    if (!staged.resize(need)) return ERR_NOT_ENOUGH_MEMORY;
    DWORD cnt = (DWORD)rows.size();
    memcpy(staged.data(), &cnt, 4);
    if (!rows.empty()) memcpy(staged.data() + 4, rows.data(), rows.size() * sizeof(FWDROW));
    return tt_poke_copy(buf, staged.data(), need) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
/* GetBestRoute: the kernel's route lookup, as GetBestRoute2 */
static WINAPI DWORD tt_GetBestRoute(DWORD dst, DWORD src, FWDROW *row)
{
    if (!row || !tt_mem_writable(row, sizeof *row)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    if ((dst & 0xFFu) == 0 && dst != 0) return 1231 /* ERROR_NETWORK_UNREACHABLE */;
    route_info r = route_get(AF_INET, (const uint8_t *)&dst, src ? (const uint8_t *)&src : nullptr, 0, false);
    if (!r.ok || r.type == RTN_UNREACHABLE || r.type == RTN_BLACKHOLE || r.type == RTN_PROHIBIT) return ERR_NOT_FOUND;
    route_info m = route_get(AF_INET, (const uint8_t *)&dst, src ? (const uint8_t *)&src : nullptr, 0, true);
    if (!m.ok) m = r;
    FWDROW out = {};
    if (m.has_dst) memcpy(&out.dest, m.dst, 4);
    out.mask = m.dst_len ? htonl(0xFFFFFFFFu << (32 - m.dst_len)) : 0;
    out.dest &= out.mask;
    if (r.has_gw) memcpy(&out.nexthop, r.gw, 4); else out.nexthop = dst;   /* on-link: Windows names the destination */
    out.ifindex = r.oif;
    out.type = r.has_gw ? 4 : 3;
    out.proto = m.protocol == RTPROT_KERNEL || m.type == RTN_LOCAL ? 2 : 3;
    out.metric1 = m.prio; out.metric2 = out.metric3 = out.metric4 = out.metric5 = 0xFFFFFFFF;
    return tt_poke_copy(row, &out, sizeof out) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}

template <class T> static DWORD mib_table(const std::vector<T> &rows, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return ERR_INVALID_PARAMETER;
    size_t rows_bytes = 0, need = 0;
    if (!tt::checked_mul(rows.size(), sizeof(T), &rows_bytes) ||
        !tt::checked_add((size_t)8, rows_bytes, &need))
        return ERR_NOT_ENOUGH_MEMORY;
    char *t = (char *)tt_heap_alloc(need, true);
    if (!t) return ERR_NOT_ENOUGH_MEMORY;
    *(ULONG *)t = (ULONG)rows.size();
    if (!rows.empty()) memcpy(t + 8, rows.data(), rows_bytes);
    if (!mib_track(t)) { tt_heap_free(t); return ERR_NOT_ENOUGH_MEMORY; }
    if (!tt_poke(out, (void *)t)) { tt_FreeMibTable(t); return ERR_INVALID_PARAMETER; }
    tt_set_last_error(0);
    return NO_ERROR_;
}
static bool family_arg(ULONG f) { return f == 0 || f == AF_INET || f == WS_AF_INET6; }
std::vector<route_row> tt_net::list_routes(int fam)
{
    tt::KeepErrno keep_errno;
    struct kernel_route : route_row { uint16_t table, tos; };
    static_assert(sizeof(kernel_route) == 52, "no padding: the bytes are the key");
    std::vector<kernel_route> all;
    int alen = fam == AF_INET ? 4 : 16;
    tt_nl_dump(RTM_GETROUTE, fam, all, [](const kernel_route &r) { return std::string((const char *)&r, sizeof r); }, [&](nlmsghdr *h, std::vector<kernel_route> &rows) {
        if (h->nlmsg_type != RTM_NEWROUTE) return;
        rtmsg *r = (rtmsg *)NLMSG_DATA(h);
        kernel_route rr = {};
        rr.table = r->rtm_table; rr.tos = r->rtm_tos;
        rr.fam = fam;
        rr.dst_len = r->rtm_dst_len;
        rr.type = r->rtm_type;
        rr.protocol = r->rtm_protocol;
        int len = (int)RTM_PAYLOAD(h);
        for (rtattr *a = RTM_RTA(r); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
            int dl = (int)RTA_PAYLOAD(a);
            if (a->rta_type == RTA_DST && dl == alen) memcpy(rr.dst, RTA_DATA(a), (size_t)alen);
            else if (a->rta_type == RTA_GATEWAY && dl == alen) { memcpy(rr.gw, RTA_DATA(a), (size_t)alen); rr.has_gw = true; }
            else if (a->rta_type == RTA_OIF && dl == 4) memcpy(&rr.oif, RTA_DATA(a), 4);
            else if (a->rta_type == RTA_PRIORITY && dl == 4) memcpy(&rr.prio, RTA_DATA(a), 4);
        }
        rows.push_back(rr);
    });
    std::vector<route_row> out;
    for (const kernel_route &r : all)
        if ((r.table == RT_TABLE_MAIN || r.table == RT_TABLE_LOCAL) && (r.type == RTN_UNICAST || r.type == RTN_LOCAL || r.type == RTN_BROADCAST || r.type == RTN_MULTICAST)) out.push_back(r);
    return out;
}
static void fill_fwdrow2(IPFORWARD_ROW2 *w, const ifc &i, const route_row &rr)
{
    memset(w, 0, sizeof *w);
    w->InterfaceLuid = luid_of(i); w->InterfaceIndex = rr.oif;
    put_inet(&w->DestinationPrefix, rr.fam, rr.dst, 0); w->PrefixLength = rr.dst_len;
    put_inet(&w->NextHop, rr.fam, rr.has_gw ? rr.gw : nullptr, 0);
    w->ValidLifetime = w->PreferredLifetime = 0xFFFFFFFF;
    w->Metric = rr.prio;
    bool kernel = rr.protocol == RTPROT_KERNEL || rr.type != RTN_UNICAST;
    w->Protocol = kernel ? 2 : 3;
    w->Loopback = rr.type == RTN_LOCAL || (i.flags & IFF_LOOPBACK);
    w->AutoconfigureAddress = rr.protocol == RTPROT_RA;
    w->Immortal = kernel;
    w->Origin = rr.protocol == RTPROT_DHCP ? 2 : rr.protocol == RTPROT_RA ? 3 : kernel ? 1 : 0;
}
static WINAPI DWORD tt_GetIpForwardTable2(ULONG family, void **table)
{
    if (!table || !tt_mem_writable(table, sizeof *table) || !family_arg(family)) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
    std::vector<IPFORWARD_ROW2> rows;
    for (int fam : { AF_INET, AF_INET6 }) {
        if (!family_ok(family, fam)) continue;
        for (const route_row &rr : list_routes(fam)) {
            const ifc *i = nullptr;
            for (const ifc &x : list) if (x.index == rr.oif) i = &x;
            if (!i) continue;
            IPFORWARD_ROW2 w; fill_fwdrow2(&w, *i, rr);
            rows.push_back(w);
        }
    }
    return mib_table(rows, table);
}

/* ARP / neighbour tables */
struct NETROW { DWORD index, physlen; BYTE phys[8]; DWORD addr, type; };
static_assert(sizeof(NETROW) == 24, "MIB_IPNETROW layout");
static std::vector<neigh_row> kernel_neighbors(int fam, bool noarp);
static WINAPI DWORD tt_GetIpNetTable(void *buf, ULONG *size, BOOL order)
{
    tt::KeepErrno keep_errno;
    if (!size || !tt_mem_writable(size, sizeof *size)) return ERR_INVALID_PARAMETER;
    ULONG avail = 0;
    if (!tt_peek_copy(&avail, size, sizeof avail)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    std::vector<NETROW> rows;
    if (FILE *f = tt_proc_table_open("/proc/net/arp", 0x21 /* address, device */)) {
        std::string line;
        if (tt_getline_str(f, line))
            while (tt_getline_str(f, line)) {
                char addr[64], hw[64], mask[32], dev[64]; unsigned type, flags;
                if (sscanf(line.c_str(), "%63s 0x%x 0x%x %63s %31s %63s", addr, &type, &flags, hw, mask, dev) != 6) continue;
                NETROW r = {};
                inet_pton(AF_INET, addr, &r.addr);
                r.index = if_nametoindex(dev);
                unsigned m[6];
                if (sscanf(hw, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) == 6) { r.physlen = 6; for (int k = 0; k < 6; k++) r.phys[k] = (BYTE)m[k]; }
                r.type = (flags & 4) ? 4 /* STATIC */ : (flags & 2) ? 3 /* DYNAMIC */ : 2 /* INVALID */;
                rows.push_back(r);
            }
        fclose(f);
    }
    /* More than a page of text: /proc counts its place from the start of the table, a neighbour that is taken out and put
     * back in every reading can hide the same other one each time. Netlink counts inside one hash bucket only. */
    if (rows.size() >= 50) {
        std::set<std::pair<DWORD, DWORD>> have;
        for (const NETROW &r : rows) have.insert({ r.index, r.addr });
        for (const neigh_row &n : kernel_neighbors(AF_INET, false)) {
            NETROW r = {};
            memcpy(&r.addr, n.addr, 4); r.index = n.ifindex;
            if (!have.insert({ r.index, r.addr }).second) continue;
            if (n.phys_len == 6 || !n.phys_len) { r.physlen = 6; memcpy(r.phys, n.phys, 6); }
            r.type = n.state == 6 ? 4 : n.state >= 2 ? 3 : 2;
            rows.push_back(r);
        }
    }
    /* Windows includes permanent IGMPv3 all-routers (224.0.0.22) multicast neighbor per IPv4 interface */
    const DWORD igmp3 = htonl(0xE0000016u);
    std::set<DWORD> seen_if, has_igmp3;
    for (const NETROW &r : rows) {
        seen_if.insert(r.index);
        if (r.addr == igmp3) has_igmp3.insert(r.index);
    }
    for (DWORD idx : seen_if) {
        if (has_igmp3.count(idx)) continue;
        NETROW m = {};
        m.index = idx; m.physlen = 6;
        m.phys[0] = 0x01; m.phys[1] = 0x00; m.phys[2] = 0x5E; m.phys[3] = 0x00; m.phys[4] = 0x00; m.phys[5] = 0x16;
        m.addr = igmp3; m.type = 4 /* STATIC */;
        rows.push_back(m);
    }
    if (rows.empty()) return ERR_NO_DATA;
    if (order) std::sort(rows.begin(), rows.end(), [](const NETROW &a, const NETROW &b) { return a.index != b.index ? a.index < b.index : ntohl(a.addr) < ntohl(b.addr); });
    ULONG need = (ULONG)(4 + rows.size() * sizeof(NETROW));
    if (!buf || avail < need) {
        return tt_poke_copy(size, &need, sizeof need) ? ERR_INSUFFICIENT_BUFFER : ERR_INVALID_PARAMETER;
    }
    if (!tt_mem_writable(buf, need)) return ERR_INVALID_PARAMETER;
    tt::TryBuf staged;
    if (!staged.resize(need)) return ERR_NOT_ENOUGH_MEMORY;
    DWORD cnt = (DWORD)rows.size();
    memcpy(staged.data(), &cnt, 4);
    if (!rows.empty()) memcpy(staged.data() + 4, rows.data(), rows.size() * sizeof(NETROW));
    return tt_poke_copy(buf, staged.data(), need) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
struct NETROW2 { SOCKADDR_INET_ Address; DWORD InterfaceIndex; ULONG64 InterfaceLuid; BYTE PhysicalAddress[32]; ULONG PhysicalAddressLength; int State; BYTE Flags; ULONG ReachabilityTime; };
static_assert(sizeof(NETROW2) == 88 && alignof(NETROW2) == 8 && offsetof(NETROW2, InterfaceLuid) == 32 && offsetof(NETROW2, State) == 76 && offsetof(NETROW2, ReachabilityTime) == 84, "MIB_IPNET_ROW2 layout");
/* noarp: also those without address resolution (multicast) or state, which /proc/net/arp leaves out */
static std::vector<neigh_row> kernel_neighbors(int fam, bool noarp)
{
    tt::KeepErrno keep_errno;
    struct kernel_neigh : neigh_row { bool arp; };
    std::vector<kernel_neigh> all;
    int alen = fam == AF_INET ? 4 : 16;
    tt_nl_dump(RTM_GETNEIGH, fam, all, [](const kernel_neigh &r) { return std::string((const char *)&r.ifindex, sizeof r.ifindex).append((const char *)r.addr, 16); }, [&](nlmsghdr *h, std::vector<kernel_neigh> &rows) {
        if (h->nlmsg_type != RTM_NEWNEIGH || h->nlmsg_len < NLMSG_LENGTH(sizeof(ndmsg))) return;
        ndmsg *nd = (ndmsg *)NLMSG_DATA(h);
        if (nd->ndm_ifindex <= 0) return;
        kernel_neigh nr = {};
        nr.fam = fam;
        nr.ifindex = (unsigned)nd->ndm_ifindex;
        int len = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof *nd));
        bool have = false;
        for (rtattr *a = (rtattr *)((char *)nd + NLMSG_ALIGN(sizeof *nd)); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
            int dl = (int)RTA_PAYLOAD(a);
            if (a->rta_type == NDA_DST && dl == alen) { memcpy(nr.addr, RTA_DATA(a), (size_t)alen); have = true; }
            else if (a->rta_type == NDA_LLADDR && dl >= 0 && dl <= 32) { memcpy(nr.phys, RTA_DATA(a), (size_t)dl); nr.phys_len = (ULONG)dl; }
        }
        if (!have) return;
        unsigned st = nd->ndm_state;   /* NlnsUnreachable 0, Incomplete 1, Probe 2, Delay 3, Stale 4, Reachable 5, Permanent 6 */
        nr.state = (st & NUD_PERMANENT) || (st & NUD_NOARP) ? 6 : (st & NUD_REACHABLE) ? 5 : (st & NUD_STALE) ? 4 : (st & NUD_DELAY) ? 3 : (st & NUD_PROBE) ? 2 : (st & NUD_INCOMPLETE) ? 1 : 0;
        nr.is_router = (nd->ndm_flags & NTF_ROUTER) != 0;
        nr.arp = st & ~(unsigned)NUD_NOARP;
        rows.push_back(nr);
    });
    std::vector<neigh_row> out;
    for (const kernel_neigh &r : all) if (noarp || r.arp) out.push_back(r);
    return out;
}
std::vector<neigh_row> tt_net::list_neighbors(int fam)
{
    std::vector<neigh_row> out = kernel_neighbors(fam, true);
    if (fam == AF_INET) {
        static const uint8_t igmp3_ip[4] = { 224, 0, 0, 22 };
        static const uint8_t igmp3_mac[6] = { 0x01, 0x00, 0x5E, 0x00, 0x00, 0x16 };
        std::set<unsigned> seen_v4, has_igmp3;
        for (const neigh_row &nr : out) {
            seen_v4.insert(nr.ifindex);
            if (!memcmp(nr.addr, igmp3_ip, 4)) has_igmp3.insert(nr.ifindex);
        }
        for (unsigned idx : seen_v4) {
            if (has_igmp3.count(idx)) continue;
            neigh_row nr = {};
            nr.fam = AF_INET; nr.ifindex = idx;
            memcpy(nr.addr, igmp3_ip, 4);
            memcpy(nr.phys, igmp3_mac, 6); nr.phys_len = 6;
            nr.state = 6 /* NlnsPermanent */;
            out.push_back(nr);
        }
    }
    return out;
}
static void fill_netrow2(NETROW2 *w, const ifc &i, const neigh_row &nr)
{
    memset(w, 0, sizeof *w);
    put_inet(&w->Address, nr.fam, nr.addr, nr.fam == AF_INET6 ? i.index : 0);
    w->InterfaceIndex = i.index; w->InterfaceLuid = luid_of(i);
    if (nr.phys_len) memcpy(w->PhysicalAddress, nr.phys, nr.phys_len);
    w->PhysicalAddressLength = nr.phys_len;
    w->State = nr.state;
    w->Flags = (BYTE)((nr.is_router ? 1 : 0) | (nr.state == 0 ? 2 : 0));
}
static WINAPI DWORD tt_GetIpNetTable2(ULONG family, void **table)
{
    if (!table || !family_arg(family)) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
    std::vector<NETROW2> rows;
    for (int fam : { AF_INET, AF_INET6 }) {
        if (!family_ok(family, fam)) continue;
        for (const neigh_row &nr : list_neighbors(fam)) {
            const ifc *i = nullptr;
            for (const ifc &x : list) if (x.index == nr.ifindex) i = &x;
            if (!i) continue;
            NETROW2 w; fill_netrow2(&w, *i, nr);
            rows.push_back(w);
        }
    }
    return mib_table(rows, table);
}

/* ---- unicast/anycast addresses and IP interfaces (MIB-II) */

struct UNIROW {
    SOCKADDR_INET_ Address; uint32_t pad; ULONG64 InterfaceLuid; DWORD InterfaceIndex; int PrefixOrigin, SuffixOrigin;
    ULONG ValidLifetime, PreferredLifetime; BYTE OnLinkPrefixLength, SkipAsSource; BYTE pad2[2]; int DadState; ULONG ScopeId; LONGLONG CreationTimeStamp;
};
static_assert(sizeof(UNIROW) == 80 && alignof(UNIROW) == 8 && offsetof(UNIROW, InterfaceLuid) == 32 && offsetof(UNIROW, DadState) == 64 && offsetof(UNIROW, CreationTimeStamp) == 72, "MIB_UNICASTIPADDRESS_ROW layout");
static void fill_unirow(UNIROW *w, const ifc &i, const uaddr &u)
{
    memset(w, 0, sizeof *w);
    bool v6 = u.a.ss_family == AF_INET6;
    const sockaddr_in6 *a6 = (const sockaddr_in6 *)&u.a;
    bool ll = v6 && a6->sin6_addr.s6_addr[0] == 0xFE && (a6->sin6_addr.s6_addr[1] & 0xC0) == 0x80;
    put_inet(&w->Address, v6 ? AF_INET6 : AF_INET, v6 ? a6->sin6_addr.s6_addr : (const uint8_t *)&((const sockaddr_in *)&u.a)->sin_addr, ll ? i.index : 0);
    w->InterfaceLuid = luid_of(i); w->InterfaceIndex = i.index;
    bool lo = i.iftype == 24;
    w->PrefixOrigin = lo || ll ? 2 /* IpPrefixOriginWellKnown */ : 3 /* IpPrefixOriginDhcp */;
    w->SuffixOrigin = lo ? 2 /* IpSuffixOriginWellKnown */ : ll ? 4 /* IpSuffixOriginLinkLayerAddress */ : 3 /* IpSuffixOriginDhcp */;
    w->ValidLifetime = w->PreferredLifetime = 0xFFFFFFFF;
    w->OnLinkPrefixLength = (BYTE)u.prefix;
    w->DadState = 4;   /* IpDadStatePreferred */
    w->ScopeId = ll ? i.index : 0;
}
static WINAPI DWORD tt_GetUnicastIpAddressTable(ULONG family, void **table)
{
    if (!table || !tt_mem_writable(table, sizeof *table) || !family_arg(family)) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
    std::vector<UNIROW> rows;
    for (const ifc &i : list) {
        if (family_ok(family, AF_INET)) for (const uaddr &u : i.v4) { UNIROW w; fill_unirow(&w, i, u); rows.push_back(w); }
        if (family_ok(family, AF_INET6)) for (const uaddr &u : i.v6) { UNIROW w; fill_unirow(&w, i, u); rows.push_back(w); }
    }
    return mib_table(rows, table);
}
static WINAPI DWORD tt_GetUnicastIpAddressEntry(UNIROW *row)
{
    if (!row || !tt_mem_readable(row, sizeof *row) || !tt_mem_writable(row, sizeof *row)) return ERR_INVALID_PARAMETER;
    UNIROW snap{};
    if (!tt_peek_copy(&snap, row, sizeof snap)) return ERR_INVALID_PARAMETER;
    int fam = snap.Address.family == AF_INET ? AF_INET : snap.Address.family == WS_AF_INET6 ? AF_INET6 : 0;
    if (!fam) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *want = nullptr;
    if (!find_if(list, snap.InterfaceLuid, snap.InterfaceIndex, &want)) return ERR_FILE_NOT_FOUND;
    for (const uaddr &u : fam == AF_INET ? want->v4 : want->v6) {
        bool same = fam == AF_INET ? !memcmp(&((const sockaddr_in *)&u.a)->sin_addr, snap.Address.u.v4.a4, 4)
                                   : !memcmp(&((const sockaddr_in6 *)&u.a)->sin6_addr, snap.Address.u.v6.a6, 16);
        if (same) {
            UNIROW out;
            fill_unirow(&out, *want, u);
            return tt_poke_copy(row, &out, sizeof out) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
        }
    }
    return ERR_NOT_FOUND;
}
struct ANYROW { SOCKADDR_INET_ Address; uint32_t pad; ULONG64 InterfaceLuid; DWORD InterfaceIndex; ULONG ScopeId; };
static_assert(sizeof(ANYROW) == 48 && alignof(ANYROW) == 8 && offsetof(ANYROW, InterfaceLuid) == 32, "MIB_ANYCASTIPADDRESS_ROW layout");
static WINAPI DWORD tt_GetAnycastIpAddressTable(ULONG family, void **table)
{
    tt::KeepErrno keep_errno;
    if (!table || !tt_mem_writable(table, sizeof *table) || !family_arg(family)) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
    std::vector<ANYROW> rows;
    FILE *f = family_ok(family, AF_INET6) ? tt_proc_table_open("/proc/net/anycast6", 7) : nullptr;   /* ifindex name address refcount */
    std::string line;
    while (f && tt_getline_str(f, line)) {
        unsigned idx; char name[64], hex[40];
        if (sscanf(line.c_str(), "%u %63s %39s", &idx, name, hex) != 3 || strlen(hex) != 32) continue;
        uint8_t a[16];
        for (int k = 0; k < 16; k++) { unsigned v; sscanf(hex + 2 * k, "%2x", &v); a[k] = (uint8_t)v; }
        for (const ifc &i : list) if (i.index == idx) {
            ANYROW w; memset(&w, 0, sizeof w);
            put_inet(&w.Address, AF_INET6, a, 0);
            w.InterfaceLuid = luid_of(i); w.InterfaceIndex = idx;
            rows.push_back(w);
        }
    }
    if (f) fclose(f);
    return mib_table(rows, table);
}
struct IPIFROW {
    uint16_t Family; uint8_t pad0[6]; ULONG64 InterfaceLuid; DWORD InterfaceIndex, MaxReassemblySize; ULONG64 InterfaceIdentifier;
    ULONG MinRouterAdvertisementInterval, MaxRouterAdvertisementInterval;
    BYTE AdvertisingEnabled, ForwardingEnabled, WeakHostSend, WeakHostReceive, UseAutomaticMetric, UseNeighborUnreachabilityDetection,
         ManagedAddressConfigurationSupported, OtherStatefulConfigurationSupported, AdvertiseDefaultRoute; BYTE pad1[3];
    int RouterDiscoveryBehavior; ULONG DadTransmits, BaseReachableTime, RetransmitTime, PathMtuDiscoveryTimeout;
    int LinkLocalAddressBehavior; ULONG LinkLocalAddressTimeout, ZoneIndices[16], SitePrefixLength, Metric, NlMtu;
    BYTE Connected, SupportsWakeUpPatterns, SupportsNeighborDiscovery, SupportsRouterDiscovery;
    ULONG ReachableTime; BYTE TransmitOffload, ReceiveOffload, DisableDefaultRoutes, pad2;
};
static_assert(sizeof(IPIFROW) == 168 && alignof(IPIFROW) == 8 && offsetof(IPIFROW, RouterDiscoveryBehavior) == 52 && offsetof(IPIFROW, ZoneIndices) == 80 &&
              offsetof(IPIFROW, Metric) == 148 && offsetof(IPIFROW, ReachableTime) == 160 && offsetof(IPIFROW, DisableDefaultRoutes) == 166, "MIB_IPINTERFACE_ROW layout");
namespace {
struct ProcSysEntry {
    std::string path;
    bool present;
    unsigned val;
};
pthread_mutex_t g_proc_sys_lock = PTHREAD_MUTEX_INITIALIZER;
uint32_t g_proc_sys_gen = 0;
uint64_t g_proc_sys_ms = 0;
std::vector<ProcSysEntry> g_proc_sys_cache;
}
unsigned tt_net::proc_sys_uint(const char *fmt, const std::string &ifname, unsigned dflt)
{
    tt::KeepErrno keep_errno;
    char p[256];
    int plen = snprintf(p, sizeof p, fmt, ifname.c_str());
    if (plen <= 0 || (size_t)plen >= sizeof p) return dflt;
    uint32_t gen = __atomic_load_n(&ifc_dirty_gen, __ATOMIC_ACQUIRE);
    uint64_t now = ifc_now_ms();
    if (!now) now = 1;
    {
        tt::SysvScopedLock l(g_proc_sys_lock);
        if (g_proc_sys_ms && g_proc_sys_gen == gen && (now <= g_proc_sys_ms || now - g_proc_sys_ms < 1000u)) {
            for (const ProcSysEntry &e : g_proc_sys_cache)
                if (e.path.size() == (size_t)plen && memcmp(e.path.data(), p, (size_t)plen) == 0)
                    return e.present ? e.val : dflt;
        }
    }
    bool present = false;
    unsigned v = 0;
    if (FILE *f = fopen(p, "re")) {
        present = (fscanf(f, "%u", &v) == 1);
        fclose(f);
    }
    std::string key;
    if (tt::try_str_reserve(key, (size_t)plen)) {
        key.assign(p, (size_t)plen);
        std::vector<ProcSysEntry> drop;
        tt::SysvScopedLock l(g_proc_sys_lock);
        if (!g_proc_sys_ms || (int32_t)(gen - g_proc_sys_gen) >= 0) {
            if (!g_proc_sys_ms || (int32_t)(gen - g_proc_sys_gen) > 0 ||
                (now >= g_proc_sys_ms && now - g_proc_sys_ms >= 1000u)) {
                drop.swap(g_proc_sys_cache);
                g_proc_sys_gen = gen;
                g_proc_sys_ms = now;
            }
            bool found = false;
            for (ProcSysEntry &e : g_proc_sys_cache) {
                if (e.path == key) { e.present = present; e.val = v; found = true; break; }
            }
            if (!found && tt::try_vec_grow(g_proc_sys_cache, g_proc_sys_cache.size() + 1))
                g_proc_sys_cache.push_back({ std::move(key), present, v });
        }
    }
    return present ? v : dflt;
}
static void fill_ipif(IPIFROW *w, const ifc &i, int fam)
{
    memset(w, 0, sizeof *w);
    bool v6 = fam == AF_INET6;
    w->Family = v6 ? WS_AF_INET6 : AF_INET;
    w->InterfaceLuid = luid_of(i); w->InterfaceIndex = i.index;
    w->MaxReassemblySize = 65535;
    w->InterfaceIdentifier = 0;
    if (v6 && i.maclen == 6) {   /* EUI-64 interface identifier */
        uint8_t e[8] = { (uint8_t)(i.mac[0] ^ 2), i.mac[1], i.mac[2], 0xFF, 0xFE, i.mac[3], i.mac[4], i.mac[5] };
        memcpy(&w->InterfaceIdentifier, e, 8);
    }
    w->MinRouterAdvertisementInterval = 200; w->MaxRouterAdvertisementInterval = 600;
    w->ForwardingEnabled = (BYTE)(v6 ? proc_sys_uint("/proc/sys/net/ipv6/conf/%s/forwarding", i.name, 0) : proc_sys_uint("/proc/sys/net/ipv4/conf/%s/forwarding", i.name, 0)) != 0;
    w->UseAutomaticMetric = 1;
    w->UseNeighborUnreachabilityDetection = 1;
    w->RouterDiscoveryBehavior = v6 ? 1 /* RouterDiscoveryEnabled */ : 2 /* RouterDiscoveryDhcp */;
    w->DadTransmits = (v6 && i.iftype != 24) ? proc_sys_uint("/proc/sys/net/ipv6/conf/%s/dad_transmits", i.name, 1) : 0;
    w->BaseReachableTime = v6 ? proc_sys_uint("/proc/sys/net/ipv6/neigh/%s/base_reachable_time_ms", i.name, 30000) : proc_sys_uint("/proc/sys/net/ipv4/neigh/%s/base_reachable_time_ms", i.name, 30000);
    w->RetransmitTime = v6 ? proc_sys_uint("/proc/sys/net/ipv6/neigh/%s/retrans_time_ms", i.name, 1000) : proc_sys_uint("/proc/sys/net/ipv4/neigh/%s/retrans_time_ms", i.name, 1000);
    w->PathMtuDiscoveryTimeout = 600000;
    w->LinkLocalAddressBehavior = v6 ? 1 /* LinkLocalAlwaysOn */ : 2 /* LinkLocalDelayed */;
    w->LinkLocalAddressTimeout = v6 ? 0 : 6000;
    for (int z = 0; z < 16; z++) w->ZoneIndices[z] = z == 1 || z == 2 ? i.index : 0;   /* link and subnet scopes: the interface */
    w->ZoneIndices[0] = w->ZoneIndices[14] = w->ZoneIndices[15] = 0;
    w->SitePrefixLength = 64;
    w->Metric = i.iftype == 24 ? 75 : i.speed >= 2000000000ull ? 15 : i.speed >= 200000000ull ? 25 : 35;   /* automatic metric by link speed */
    w->NlMtu = (ULONG)(i.iftype == 24 ? 0xFFFFFFFF : i.mtu);
    w->Connected = up(i);
    w->SupportsNeighborDiscovery = i.iftype != 24;
    w->SupportsRouterDiscovery = i.iftype != 24;
    w->ReachableTime = w->BaseReachableTime;
}
bool tt_net::has_family(const ifc &i, int fam) { return fam == AF_INET ? !i.v4.empty() || i.iftype == 24 : !i.v6.empty(); }
static WINAPI DWORD tt_GetIpInterfaceTable(ULONG family, void **table)
{
    tt_set_last_error(0);
    if (!table || !tt_mem_writable(table, sizeof *table) || !family_arg(family)) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
    std::vector<IPIFROW> rows;
    for (int fam : { AF_INET, AF_INET6 })
        if (family_ok(family, fam))
            for (const ifc &i : list) if (has_family(i, fam)) { IPIFROW w; fill_ipif(&w, i, fam); rows.push_back(w); }
    return mib_table(rows, table);
}
static WINAPI DWORD tt_GetIpInterfaceEntry(IPIFROW *row)
{
    tt_set_last_error(0);
    if (!row || !tt_mem_readable(row, sizeof *row) || !tt_mem_writable(row, sizeof *row)) return ERR_INVALID_PARAMETER;
    IPIFROW snap{};
    if (!tt_peek_copy(&snap, row, sizeof snap)) return ERR_INVALID_PARAMETER;
    int fam = snap.Family == AF_INET ? AF_INET : snap.Family == WS_AF_INET6 ? AF_INET6 : 0;
    if (!fam) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *i;
    if (!find_if(list, snap.InterfaceLuid, snap.InterfaceIndex, &i) || !has_family(*i, fam)) return ERR_NOT_FOUND;
    IPIFROW out;
    fill_ipif(&out, *i, fam);
    return tt_poke_copy(row, &out, sizeof out) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}

/* ---- statistics: /proc/net/snmp and /proc/net/snmp6 */

static inline bool snmp_eq(const char *s, size_t n, const char *lit)
{
    size_t l = strlen(lit);
    return n == l && !memcmp(s, lit, l);
}

static inline bool snmp_next_tok(const char *&p, const char *end, const char *&ts, size_t &tn)
{
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r')) p++;
    if (p >= end) return false;
    ts = p;
    while (p < end && *p != ' ' && *p != '\t' && *p != '\r') p++;
    tn = (size_t)(p - ts);
    return true;
}

template <typename Fn>
static void for_each_snmp4(Fn &&fn)
{
    tt::KeepErrno keep_errno;
    alignas(8) static uint64_t snmp4_kept;
    tt::ProcReadBuf buf;
    if (!buf.read(tt_proc_kept_fd(&snmp4_kept, "/proc/net/snmp"))) return;
    const char *p = buf.data, *end = buf.data + buf.len;
    while (p < end) {
        const char *nl1 = (const char *)memchr(p, '\n', (size_t)(end - p));
        if (!nl1) break;
        const char *l1 = p, *l1e = nl1;
        p = nl1 + 1;
        if (p >= end) break;
        const char *nl2 = (const char *)memchr(p, '\n', (size_t)(end - p));
        const char *l2 = p, *l2e = nl2 ? nl2 : end;
        p = nl2 ? nl2 + 1 : end;
        const char *sec = nullptr, *vsec = nullptr;
        size_t slen = 0, vslen = 0;
        if (!snmp_next_tok(l1, l1e, sec, slen) || !snmp_next_tok(l2, l2e, vsec, vslen) || !slen) continue;
        size_t plen = slen - 1;   /* strip trailing ':' from "Ip:" */
        const char *nk = nullptr, *vk = nullptr;
        size_t nlen = 0, vlen = 0;
        while (snmp_next_tok(l1, l1e, nk, nlen) && snmp_next_tok(l2, l2e, vk, vlen)) {
            char tmp[40];
            size_t cp = vlen < sizeof(tmp) - 1 ? vlen : sizeof(tmp) - 1;
            memcpy(tmp, vk, cp);
            tmp[cp] = '\0';
            fn(sec, plen, nk, nlen, (uint64_t)strtoll(tmp, nullptr, 10));
        }
    }
}

template <typename Fn>
static void for_each_snmp6(Fn &&fn)
{
    tt::KeepErrno keep_errno;
    alignas(8) static uint64_t snmp6_kept;
    tt::ProcReadBuf buf;
    if (!buf.read(tt_proc_kept_fd(&snmp6_kept, "/proc/net/snmp6"))) return;
    const char *p = buf.data, *end = buf.data + buf.len;
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        const char *ls = p, *le = nl ? nl : end;
        p = nl ? nl + 1 : end;
        const char *ks = nullptr, *vs = nullptr;
        size_t klen = 0, vlen = 0;
        if (!snmp_next_tok(ls, le, ks, klen) || !snmp_next_tok(ls, le, vs, vlen)) continue;
        char tmp[40];
        size_t cp = vlen < sizeof(tmp) - 1 ? vlen : sizeof(tmp) - 1;
        memcpy(tmp, vs, cp);
        tmp[cp] = '\0';
        fn(ks, klen, (uint64_t)strtoull(tmp, nullptr, 10));
    }
}

snmp_vals tt_net::read_snmp()
{
    tt::KeepErrno keep_errno;
    snmp_vals out;
    out.m.reserve(256);
    for_each_snmp4([&](const char *sec, size_t slen, const char *k, size_t klen, uint64_t v) {
        std::string key;
        key.reserve(slen + 1 + klen);
        key.append(sec, slen);
        key.push_back('.');
        key.append(k, klen);
        out.m.emplace(std::move(key), v);
    });
    for_each_snmp6([&](const char *k, size_t klen, uint64_t v) {
        out.m.emplace(std::string(k, klen), v);
    });
    return out;
}
struct IPSTATS_ { DWORD Forwarding, DefaultTTL, InReceives, InHdrErrors, InAddrErrors, ForwDatagrams, InUnknownProtos, InDiscards, InDelivers, OutRequests,
                  RoutingDiscards, OutDiscards, OutNoRoutes, ReasmTimeout, ReasmReqds, ReasmOks, ReasmFails, FragOks, FragFails, FragCreates, NumIf, NumAddr, NumRoutes; };
static_assert(sizeof(IPSTATS_) == 92, "MIB_IPSTATS layout");
static WINAPI DWORD tt_GetIpStatisticsEx(IPSTATS_ *st, ULONG family)
{
    if (!st || !tt_mem_writable(st, sizeof *st)) return ERR_INVALID_PARAMETER;
    if (family != AF_INET && family != WS_AF_INET6) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    IPSTATS_ out = {};
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
    out.NumIf = (DWORD)list.size();
    for (const ifc &i : list) out.NumAddr += (DWORD)(family == AF_INET ? i.v4.size() : i.v6.size());
    if (family == AF_INET) {
        for_each_snmp4([&](const char *sec, size_t slen, const char *k, size_t klen, uint64_t v) {
            if (!snmp_eq(sec, slen, "Ip")) return;
            DWORD d = (DWORD)v;
            if      (snmp_eq(k, klen, "Forwarding"))      out.Forwarding = d;
            else if (snmp_eq(k, klen, "DefaultTTL"))      out.DefaultTTL = d;
            else if (snmp_eq(k, klen, "InReceives"))      out.InReceives = d;
            else if (snmp_eq(k, klen, "InHdrErrors"))     out.InHdrErrors = d;
            else if (snmp_eq(k, klen, "InAddrErrors"))    out.InAddrErrors = d;
            else if (snmp_eq(k, klen, "ForwDatagrams"))   out.ForwDatagrams = d;
            else if (snmp_eq(k, klen, "InUnknownProtos")) out.InUnknownProtos = d;
            else if (snmp_eq(k, klen, "InDiscards"))      out.InDiscards = d;
            else if (snmp_eq(k, klen, "InDelivers"))      out.InDelivers = d;
            else if (snmp_eq(k, klen, "OutRequests"))     out.OutRequests = d;
            else if (snmp_eq(k, klen, "OutDiscards"))     out.OutDiscards = d;
            else if (snmp_eq(k, klen, "OutNoRoutes"))     out.OutNoRoutes = d;
            else if (snmp_eq(k, klen, "ReasmTimeout"))    out.ReasmTimeout = d;
            else if (snmp_eq(k, klen, "ReasmReqds"))      out.ReasmReqds = d;
            else if (snmp_eq(k, klen, "ReasmOKs"))        out.ReasmOks = d;
            else if (snmp_eq(k, klen, "ReasmFails"))      out.ReasmFails = d;
            else if (snmp_eq(k, klen, "FragOKs"))         out.FragOks = d;
            else if (snmp_eq(k, klen, "FragFails"))       out.FragFails = d;
            else if (snmp_eq(k, klen, "FragCreates"))     out.FragCreates = d;
        });
        DWORD nroutes = 0;
        for (const route_row &rr : list_routes(AF_INET))
            for (const ifc &i : list) if (i.index == rr.oif) { nroutes++; break; }
        out.NumRoutes = nroutes;
    } else {
        out.Forwarding = proc_sys_uint("/proc/sys/net/ipv6/conf/%s/forwarding", "all", 0) ? 1 : 2;
        out.DefaultTTL = proc_sys_uint("/proc/sys/net/ipv6/conf/%s/hop_limit", "default", 64);
        for_each_snmp6([&](const char *k, size_t klen, uint64_t v) {
            if (klen <= 3 || memcmp(k, "Ip6", 3)) return;
            const char *f = k + 3;
            size_t flen = klen - 3;
            DWORD d = (DWORD)v;
            if      (snmp_eq(f, flen, "InReceives"))      out.InReceives = d;
            else if (snmp_eq(f, flen, "InHdrErrors"))     out.InHdrErrors = d;
            else if (snmp_eq(f, flen, "InAddrErrors"))    out.InAddrErrors = d;
            else if (snmp_eq(f, flen, "OutForwDatagrams")) out.ForwDatagrams = d;
            else if (snmp_eq(f, flen, "InUnknownProtos")) out.InUnknownProtos = d;
            else if (snmp_eq(f, flen, "InDiscards"))      out.InDiscards = d;
            else if (snmp_eq(f, flen, "InDelivers"))      out.InDelivers = d;
            else if (snmp_eq(f, flen, "OutRequests"))     out.OutRequests = d;
            else if (snmp_eq(f, flen, "OutDiscards"))     out.OutDiscards = d;
            else if (snmp_eq(f, flen, "OutNoRoutes"))     out.OutNoRoutes = d;
            else if (snmp_eq(f, flen, "ReasmTimeout"))    out.ReasmTimeout = d;
            else if (snmp_eq(f, flen, "ReasmReqds"))      out.ReasmReqds = d;
            else if (snmp_eq(f, flen, "ReasmOKs"))        out.ReasmOks = d;
            else if (snmp_eq(f, flen, "ReasmFails"))      out.ReasmFails = d;
            else if (snmp_eq(f, flen, "FragOKs"))         out.FragOks = d;
            else if (snmp_eq(f, flen, "FragFails"))       out.FragFails = d;
            else if (snmp_eq(f, flen, "FragCreates"))     out.FragCreates = d;
        });
        void *t = nullptr;
        if (!tt_GetIpForwardTable2(WS_AF_INET6, &t)) { out.NumRoutes = *(ULONG *)t; tt_FreeMibTable(t); }
    }
    return tt_poke_copy(st, &out, sizeof out) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_GetIpStatistics(IPSTATS_ *st) { return tt_GetIpStatisticsEx(st, AF_INET); }
struct TCPSTATS_ { DWORD RtoAlgorithm, RtoMin, RtoMax, MaxConn, ActiveOpens, PassiveOpens, AttemptFails, EstabResets, CurrEstab, InSegs, OutSegs, RetransSegs, InErrs, OutRsts, NumConns; };
static WINAPI DWORD tt_GetTcpStatisticsEx(TCPSTATS_ *st, ULONG family)
{
    if (!st || !tt_mem_writable(st, sizeof *st)) return ERR_INVALID_PARAMETER;
    if (family != AF_INET && family != WS_AF_INET6) return 50 /* ERROR_NOT_SUPPORTED */;
    tt_set_last_error(0);
    TCPSTATS_ out = {};
    for_each_snmp4([&](const char *sec, size_t slen, const char *k, size_t klen, uint64_t v) {   /* Linux counts TCP for both families together */
        if (!snmp_eq(sec, slen, "Tcp")) return;
        DWORD d = (DWORD)v;
        if      (snmp_eq(k, klen, "RtoAlgorithm")) out.RtoAlgorithm = d;
        else if (snmp_eq(k, klen, "RtoMin"))       out.RtoMin = d;
        else if (snmp_eq(k, klen, "RtoMax"))       out.RtoMax = d;
        else if (snmp_eq(k, klen, "MaxConn"))      out.MaxConn = d;
        else if (snmp_eq(k, klen, "ActiveOpens"))  out.ActiveOpens = d;
        else if (snmp_eq(k, klen, "PassiveOpens")) out.PassiveOpens = d;
        else if (snmp_eq(k, klen, "AttemptFails")) out.AttemptFails = d;
        else if (snmp_eq(k, klen, "EstabResets"))  out.EstabResets = d;
        else if (snmp_eq(k, klen, "InSegs"))       out.InSegs = d;
        else if (snmp_eq(k, klen, "OutSegs"))      out.OutSegs = d;
        else if (snmp_eq(k, klen, "RetransSegs"))  out.RetransSegs = d;
        else if (snmp_eq(k, klen, "InErrs"))       out.InErrs = d;
        else if (snmp_eq(k, klen, "OutRsts"))      out.OutRsts = d;
    });
    std::vector<conn> c = connections(true, family != AF_INET, false);
    for (const conn &x : c) if (x.state == 5 /* ESTAB */ || x.state == 8 /* CLOSE_WAIT */) out.CurrEstab++;
    out.NumConns = (DWORD)c.size();
    return tt_poke_copy(st, &out, sizeof out) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_GetTcpStatistics(TCPSTATS_ *st) { return tt_GetTcpStatisticsEx(st, AF_INET); }
struct UDPSTATS_ { DWORD InDatagrams, NoPorts, InErrors, OutDatagrams, NumAddrs; };
static WINAPI DWORD tt_GetUdpStatisticsEx(UDPSTATS_ *st, ULONG family)
{
    if (!st || !tt_mem_writable(st, sizeof *st)) return ERR_INVALID_PARAMETER;
    if (family != AF_INET && family != WS_AF_INET6) return 50 /* ERROR_NOT_SUPPORTED */;
    tt_set_last_error(0);
    bool v6 = family != AF_INET;
    UDPSTATS_ out = {};
    if (!v6) {
        for_each_snmp4([&](const char *sec, size_t slen, const char *k, size_t klen, uint64_t v) {
            if (!snmp_eq(sec, slen, "Udp")) return;
            DWORD d = (DWORD)v;
            if      (snmp_eq(k, klen, "InDatagrams"))  out.InDatagrams = d;
            else if (snmp_eq(k, klen, "NoPorts"))      out.NoPorts = d;
            else if (snmp_eq(k, klen, "InErrors"))     out.InErrors = d;
            else if (snmp_eq(k, klen, "OutDatagrams")) out.OutDatagrams = d;
        });
    } else {
        for_each_snmp6([&](const char *k, size_t klen, uint64_t v) {
            if (klen <= 4 || memcmp(k, "Udp6", 4)) return;
            const char *f = k + 4;
            size_t flen = klen - 4;
            DWORD d = (DWORD)v;
            if      (snmp_eq(f, flen, "InDatagrams"))  out.InDatagrams = d;
            else if (snmp_eq(f, flen, "NoPorts"))      out.NoPorts = d;
            else if (snmp_eq(f, flen, "InErrors"))     out.InErrors = d;
            else if (snmp_eq(f, flen, "OutDatagrams")) out.OutDatagrams = d;
        });
    }
    out.NumAddrs = (DWORD)connections(false, v6, false).size();
    return tt_poke_copy(st, &out, sizeof out) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_GetUdpStatistics(UDPSTATS_ *st) { return tt_GetUdpStatisticsEx(st, AF_INET); }
struct ICMPSTATS_ { DWORD Msgs, Errors, DestUnreachs, TimeExcds, ParmProbs, SrcQuenchs, Redirects, Echos, EchoReps, Timestamps, TimestampReps, AddrMasks, AddrMaskReps; };
static WINAPI DWORD tt_GetIcmpStatistics(ICMPSTATS_ *st)   /* MIB_ICMP: in, then out */
{
    if (!st || !tt_mem_writable(st, 2 * sizeof *st)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    ICMPSTATS_ out[2] = {};
    static const char *f[] = { "Msgs", "Errors", "DestUnreachs", "TimeExcds", "ParmProbs", "SrcQuenchs", "Redirects", "Echos", "EchoReps", "Timestamps", "TimestampReps", "AddrMasks", "AddrMaskReps" };
    for_each_snmp4([&](const char *sec, size_t slen, const char *k, size_t klen, uint64_t v) {
        if (!snmp_eq(sec, slen, "Icmp")) return;
        int dir = -1;
        const char *rem = nullptr;
        size_t rlen = 0;
        if (klen > 2 && !memcmp(k, "In", 2))       { dir = 0; rem = k + 2; rlen = klen - 2; }
        else if (klen > 3 && !memcmp(k, "Out", 3)) { dir = 1; rem = k + 3; rlen = klen - 3; }
        if (dir < 0) return;
        for (int i = 0; i < 13; i++)
            if (snmp_eq(rem, rlen, f[i])) { ((DWORD *)&out[dir])[i] = (DWORD)v; break; }
    });
    return tt_poke_copy(st, out, sizeof out) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
void tt_net::fill_icmp_stats(bool v6, icmp_stats_ex *out)
{
    memset(out, 0, sizeof *out);
    auto parse_type = [](const char *p, size_t n) -> int {
        if (!n || (unsigned char)*p < '0' || (unsigned char)*p > '9') return -1;
        unsigned long v = 0;
        for (size_t i = 0; i < n; i++) {
            unsigned char c = (unsigned char)p[i];
            if (c < '0' || c > '9') return -1;
            v = v * 10 + (unsigned long)(c - '0');
            if (v >= 256) return -1;
        }
        return (int)v;
    };
    if (!v6) {
        for_each_snmp4([&](const char *sec, size_t slen, const char *k, size_t klen, uint64_t v) {
            if (snmp_eq(sec, slen, "Icmp")) {
                if      (snmp_eq(k, klen, "InMsgs"))    out->in_msgs = (DWORD)v;
                else if (snmp_eq(k, klen, "InErrors"))  out->in_errors = (DWORD)v;
                else if (snmp_eq(k, klen, "OutMsgs"))   out->out_msgs = (DWORD)v;
                else if (snmp_eq(k, klen, "OutErrors")) out->out_errors = (DWORD)v;
            } else if (snmp_eq(sec, slen, "IcmpMsg")) {
                if (klen > 6 && !memcmp(k, "InType", 6)) {
                    int t = parse_type(k + 6, klen - 6);
                    if (t >= 0) out->in_type_counts[t] = (DWORD)v;
                } else if (klen > 7 && !memcmp(k, "OutType", 7)) {
                    int t = parse_type(k + 7, klen - 7);
                    if (t >= 0) out->out_type_counts[t] = (DWORD)v;
                }
            }
        });
    } else {
        for_each_snmp6([&](const char *k, size_t klen, uint64_t v) {
            if (klen <= 5 || memcmp(k, "Icmp6", 5)) return;
            const char *f = k + 5;
            size_t flen = klen - 5;
            if      (snmp_eq(f, flen, "InMsgs"))    out->in_msgs = (DWORD)v;
            else if (snmp_eq(f, flen, "InErrors"))  out->in_errors = (DWORD)v;
            else if (snmp_eq(f, flen, "OutMsgs"))   out->out_msgs = (DWORD)v;
            else if (snmp_eq(f, flen, "OutErrors")) out->out_errors = (DWORD)v;
            else if (flen > 6 && !memcmp(f, "InType", 6)) {
                int t = parse_type(f + 6, flen - 6);
                if (t >= 0) out->in_type_counts[t] = (DWORD)v;
            } else if (flen > 7 && !memcmp(f, "OutType", 7)) {
                int t = parse_type(f + 7, flen - 7);
                if (t >= 0) out->out_type_counts[t] = (DWORD)v;
            }
        });
    }
}
struct ICMPSTATS_EX_ { DWORD Msgs, Errors, TypeCount[256]; };
static_assert(sizeof(tt_net::icmp_stats_ex) == 2 * sizeof(ICMPSTATS_EX_), "MIB_ICMP_EX layout");
static WINAPI DWORD tt_GetIcmpStatisticsEx(ICMPSTATS_EX_ *st, ULONG family)   /* MIB_ICMP_EX: in, then out */
{
    if (!st || !tt_mem_writable(st, sizeof(tt_net::icmp_stats_ex))) return ERR_INVALID_PARAMETER;
    if (family != AF_INET && family != WS_AF_INET6) return ERR_INVALID_PARAMETER;
    tt_net::icmp_stats_ex ex;
    tt_net::fill_icmp_stats(family != AF_INET, &ex);
    return tt_poke_copy(st, &ex, sizeof ex) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}

/* ---- more connection tables */

static void tcp6_basic(const conn &c, BYTE *p) { put32(p, 0, c.state); memcpy(p + 4, c.laddr, 16); put32(p, 20, v6_scoped_addr(c.laddr) ? c.scope : 0); put32(p, 24, c.lport); memcpy(p + 28, c.raddr, 16); put32(p, 44, v6_scoped_addr(c.raddr) ? c.scope : 0); put32(p, 48, c.rport); }
static void tcp6_row2(const conn &c, BYTE *p) { memcpy(p, c.laddr, 16); put32(p, 16, v6_scoped_addr(c.laddr) ? c.scope : 0); put32(p, 20, c.lport); memcpy(p + 24, c.raddr, 16); put32(p, 40, v6_scoped_addr(c.raddr) ? c.scope : 0); put32(p, 44, c.rport); put32(p, 48, c.state); put32(p, 52, tt_win_id(c.pid)); put32(p, 56, 0 /* TcpConnectionOffloadStateInHost */); }
static void tcp4_row2(const conn &c, BYTE *p) { tcp4_row(c, p); put32(p, 24, 0); }
static WINAPI DWORD tt_GetTcp6Table(void *buf, DWORD *size, BOOL order)
{
    std::vector<conn> rows = connections(true, true, false);
    if (order) std::sort(rows.begin(), rows.end(), by_local);
    return put_table(buf, size, rows, 52, 4, tcp6_basic);
}
static WINAPI DWORD tt_GetTcp6Table2(void *buf, DWORD *size, BOOL order)
{
    std::vector<conn> rows = connections(true, true, true);
    if (order) std::sort(rows.begin(), rows.end(), by_local);
    return put_table(buf, size, rows, 60, 4, tcp6_row2);
}
static WINAPI DWORD tt_GetTcpTable2(void *buf, DWORD *size, BOOL order)
{
    std::vector<conn> rows = connections(true, false, true);
    if (order) std::sort(rows.begin(), rows.end(), by_local);
    return put_table(buf, size, rows, 28, 4, tcp4_row2);
}
static WINAPI DWORD tt_GetUdp6Table(void *buf, DWORD *size, BOOL order)
{
    std::vector<conn> rows = connections(false, true, false);
    if (order) std::sort(rows.begin(), rows.end(), by_local);
    return put_table(buf, size, rows, 24, 4, udp6_basic);
}
/* TCPIP_OWNER_MODULE_BASIC_INFO { WCHAR *pModuleName, *pModulePath } + strings: the owner's executable */
static DWORD owner_module(DWORD pid, int cls, void *buf, DWORD *size)
{
    pid = tt_linux_id(pid);
    if (!buf && !size) return ERR_INVALID_PARAMETER;
    if (!size || cls != 0 /* TCPIP_OWNER_MODULE_INFO_BASIC */) return ERR_INVALID_PARAMETER;
    std::string path;
    if (pid == (DWORD)getpid()) {
        static void *s_gmfn = nullptr;
        auto gmfn = (DWORD (WINAPI *)(void *, WCHAR *, DWORD))tt_cached_builtin(&s_gmfn, "kernel32", "GetModuleFileNameW");
        if (gmfn) {
            WCHAR w[1024];
            DWORD n = gmfn(nullptr, w, 1024);
            if (n > 0 && n < 1024) {
                tt::U8 u(w);
                if (!u.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
                path = u.c_str();
            } else if (n >= 1024) {
                std::vector<WCHAR> big;
                for (size_t cap = 2048; cap <= (size_t)UINT32_MAX; ) {
                    if (!tt::try_vec_grow(big, cap)) break;
                    big.resize(cap);
                    DWORD n2 = gmfn(nullptr, big.data(), (DWORD)cap);
                    if (!n2) break;
                    if (n2 < cap) { big[n2] = 0; tt::U8 u(big.data()); if (!u.c_str()) return ERROR_NOT_ENOUGH_MEMORY; path = u.c_str(); break; }
                    if (cap > (size_t)UINT32_MAX / 2u) break;
                    cap *= 2u;
                }
            }
        }
    } else {   /* (bug, topic 581: /proc/<pid>/exe of any host pid, as a Linux path) */
        if (WCHAR *w = tt_process_image_path(pid)) { tt::U8 u(w); free(w); if (!u.c_str()) return ERROR_NOT_ENOUGH_MEMORY; path = u.c_str(); }
    }
    /* Win11: pid 0 (Idle) or a process without an image: ERROR_NOT_FOUND; no such process: ERROR_INVALID_PARAMETER */
    if (path.empty()) return pid && tt_process_scope(pid) == TT_SCOPE_NONE ? ERR_INVALID_PARAMETER : ERR_NOT_FOUND;
    size_t slash = path.find_last_of("\\/");
    std::string name = slash == std::string::npos ? path : path.substr(slash + 1);
    DWORD need = (DWORD)(2 * sizeof(void *) + (name.size() + 1 + path.size() + 1) * 2);
    if (!buf || *size < need) { *size = need; return ERR_INSUFFICIENT_BUFFER; }
    WCHAR *wn = (WCHAR *)((char *)buf + 2 * sizeof(void *)), *wp = wn + name.size() + 1;
    tt_utf8_to_utf16(name.c_str(), -1, wn, (int)name.size() + 1);
    tt_utf8_to_utf16(path.c_str(), -1, wp, (int)path.size() + 1);
    ((WCHAR **)buf)[0] = wn; ((WCHAR **)buf)[1] = wp;
    return NO_ERROR_;
}
static WINAPI DWORD tt_GetOwnerModuleFromTcpEntry(const BYTE *row, int cls, void *buf, DWORD *size) { if (!row) return ERR_INVALID_PARAMETER; DWORD pid; memcpy(&pid, row + 20, 4); return owner_module(pid, cls, buf, size); }
static WINAPI DWORD tt_GetOwnerModuleFromTcp6Entry(const BYTE *row, int cls, void *buf, DWORD *size) { if (!row) return ERR_INVALID_PARAMETER; DWORD pid; memcpy(&pid, row + 52, 4); return owner_module(pid, cls, buf, size); }
static WINAPI DWORD tt_GetOwnerModuleFromUdpEntry(const BYTE *row, int cls, void *buf, DWORD *size) { if (!row) return ERR_INVALID_PARAMETER; DWORD pid; memcpy(&pid, row + 8, 4); return owner_module(pid, cls, buf, size); }
static WINAPI DWORD tt_GetOwnerModuleFromUdp6Entry(const BYTE *row, int cls, void *buf, DWORD *size) { if (!row) return ERR_INVALID_PARAMETER; DWORD pid; memcpy(&pid, row + 24, 4); return owner_module(pid, cls, buf, size); }

static void *g_k32_halloc = nullptr, *g_k32_hfree = nullptr;
/* AllocateAndGet*FromStack: the table in a buffer from the given heap */
template <class G> static DWORD alloc_from_heap(void **out, HANDLE heap, DWORD flags, G get)
{
    if (!out) return ERR_INVALID_PARAMETER;
    auto halloc = (void *(WINAPI *)(HANDLE, DWORD, SIZE_T))tt_cached_builtin(&g_k32_halloc, "kernel32", "HeapAlloc");
    auto hfree = (BOOL (WINAPI *)(HANDLE, DWORD, void *))tt_cached_builtin(&g_k32_hfree, "kernel32", "HeapFree");
    *out = nullptr;
    DWORD size = 0, r = get(nullptr, &size);
    for (int tries = 0; r == ERR_INSUFFICIENT_BUFFER && tries < 8; tries++) {
        DWORD slack = size / 4u > 1024u ? size / 4u : 1024u;
        DWORD alloc_sz = (size <= ~(DWORD)0 - slack) ? size + slack : size;
        void *b = halloc(heap, flags, alloc_sz);
        if (!b) return ERR_NOT_ENOUGH_MEMORY;
        DWORD cap = alloc_sz;
        r = get(b, &cap);
        if (!r) { *out = b; return NO_ERROR_; }
        size = cap > alloc_sz ? cap : alloc_sz;
        hfree(heap, 0, b);
    }
    return r;
}
static WINAPI DWORD tt_AllocateAndGetIfTableFromStack(void **t, BOOL order, HANDLE heap, DWORD flags)
{ return alloc_from_heap(t, heap, flags, [&](void *b, DWORD *s) { ULONG u = *s; DWORD r = tt_GetIfTable(b, &u, order); *s = u; return r; }); }
static WINAPI DWORD tt_AllocateAndGetIpAddrTableFromStack(void **t, BOOL order, HANDLE heap, DWORD flags)
{ return alloc_from_heap(t, heap, flags, [&](void *b, DWORD *s) { ULONG u = *s; DWORD r = tt_GetIpAddrTable(b, &u, order); *s = u; return r; }); }
static WINAPI DWORD tt_AllocateAndGetIpForwardTableFromStack(void **t, BOOL order, HANDLE heap, DWORD flags)
{ return alloc_from_heap(t, heap, flags, [&](void *b, DWORD *s) { ULONG u = *s; DWORD r = tt_GetIpForwardTable(b, &u, order); *s = u; return r; }); }
static WINAPI DWORD tt_AllocateAndGetIpNetTableFromStack(void **t, BOOL order, HANDLE heap, DWORD flags)
{ return alloc_from_heap(t, heap, flags, [&](void *b, DWORD *s) { ULONG u = *s; DWORD r = tt_GetIpNetTable(b, &u, order); *s = u; return r == ERR_NO_DATA && !b ? (*s = 4, ERR_INSUFFICIENT_BUFFER) : r == ERR_NO_DATA ? (*(DWORD *)b = 0, NO_ERROR_) : r; }); }
static WINAPI DWORD tt_AllocateAndGetTcpTableFromStack(void **t, BOOL order, HANDLE heap, DWORD flags)
{ return alloc_from_heap(t, heap, flags, [&](void *b, DWORD *s) { return tt_GetTcpTable(b, s, order); }); }
static WINAPI DWORD tt_AllocateAndGetUdpTableFromStack(void **t, BOOL order, HANDLE heap, DWORD flags)
{ return alloc_from_heap(t, heap, flags, [&](void *b, DWORD *s) { return tt_GetUdpTable(b, s, order); }); }
static WINAPI DWORD tt_AllocateAndGetTcpExTableFromStack(void **t, BOOL order, HANDLE heap, DWORD flags, DWORD family)
{
    if (!t || !tt_mem_writable(t, sizeof *t)) return ERR_INVALID_PARAMETER;
    if (family != AF_INET && family != WS_AF_INET6) return ERR_INVALID_PARAMETER;
    return alloc_from_heap(t, heap, flags, [&](void *b, DWORD *s) { return tt_GetExtendedTcpTable(b, s, order, family, 5 /* TCP_TABLE_OWNER_PID_ALL */, 0); });
}

/* ---- conversions */

static WINAPI TT_NOSP DWORD tt_ConvertLengthToIpv4Mask(ULONG len, ULONG *mask)
{
    if (!mask) return ERR_INVALID_PARAMETER;
    ULONG v = len > 32 ? 0xFFFFFFFFu : (len ? htonl(0xFFFFFFFFu << (32 - len)) : 0u);
    if (!tt_probe_poke_copy(mask, &v, sizeof v)) return ERR_INVALID_PARAMETER;
    return len > 32 ? ERR_INVALID_PARAMETER : NO_ERROR_;
}
static DWORD convert_interface_alias_to_luid_u16(const std::u16string &aw, ULONG64 *luid)
{
    tt_set_last_error(0);
    tt::U8 a((const WCHAR *)aw.c_str());
    if (!a.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
    for (const ifc &i : list) {
        if (!strcasecmp((i.alias.empty() ? i.name : i.alias).c_str(), a.c_str()) || i.name == a.c_str()) {
            ULONG64 lv = luid_of(i);
            return tt_probe_poke_copy(luid, &lv, sizeof lv) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
        }
    }
    ULONG64 zero = 0;
    (void)tt_probe_poke_copy(luid, &zero, sizeof zero);
    return ERR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_ConvertInterfaceAliasToLuid(const WCHAR *alias, ULONG64 *luid)
{
    if (!alias || !luid) return ERR_INVALID_PARAMETER;
    std::u16string aw;
    tt_probe_str_status st = tt_peek_cstr_u16(alias, aw, SIZE_MAX, false);
    if (st != TT_PROBE_STR_OK) return st == TT_PROBE_STR_OOM ? ERROR_NOT_ENOUGH_MEMORY : ERR_INVALID_PARAMETER;
    return convert_interface_alias_to_luid_u16(aw, luid);
}
static WINAPI DWORD tt_ConvertInterfaceLuidToAlias(const ULONG64 *luid, WCHAR *alias, SIZE_T len)
{
    if (!luid || !alias || !tt_mem_readable(luid, sizeof *luid)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    ULONG64 lval = 0; memcpy(&lval, luid, sizeof lval);
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *i = nullptr;
    if (!find_if(list, lval, 0, &i)) return ERR_FILE_NOT_FOUND;
    const std::string &al = i->alias.empty() ? i->name : i->alias;
    int need = tt_utf8_to_utf16(al.c_str(), -1, nullptr, 0);
    if (need < 1 || len < (SIZE_T)need) return ERR_NOT_ENOUGH_MEMORY;
    if (!tt_mem_writable(alias, (size_t)need * sizeof(WCHAR))) return ERR_INVALID_PARAMETER;
    tt_utf8_to_utf16(al.c_str(), -1, alias, need);
    return NO_ERROR_;
}
static bool parse_guid_ascii(const char *s, size_t len, IP_GUID *g)
{
    return tt_guid_parse_a(s, len, g, TT_GUID_BRACED_ONLY);
}
static WINAPI DWORD tt_ConvertGuidToStringA(const IP_GUID *g, char *s, DWORD len)
{
    if (!g || !s || !tt_mem_readable(g, sizeof *g)) return ERR_INVALID_PARAMETER;
    IP_GUID tmp; memcpy(&tmp, g, sizeof tmp);
    std::string t = guid_str(tmp);
    if (len < t.size() + 1) return ERR_INSUFFICIENT_BUFFER;
    if (!tt_mem_writable(s, t.size() + 1)) return ERR_INVALID_PARAMETER;
    memcpy(s, t.c_str(), t.size() + 1);
    return NO_ERROR_;
}
static WINAPI DWORD tt_ConvertGuidToStringW(const IP_GUID *g, WCHAR *s, DWORD len)
{
    if (!g || !s || !tt_mem_readable(g, sizeof *g)) return ERR_INVALID_PARAMETER;
    IP_GUID tmp; memcpy(&tmp, g, sizeof tmp);
    std::string t = guid_str(tmp);
    if (len < t.size() + 1) return ERR_INSUFFICIENT_BUFFER;
    if (!tt_mem_writable(s, (t.size() + 1) * sizeof(WCHAR))) return ERR_INVALID_PARAMETER;
    tt_utf8_to_utf16(t.c_str(), -1, s, (int)(t.size() + 1));
    return NO_ERROR_;
}
static WINAPI DWORD tt_ConvertStringToGuidA(const char *s, IP_GUID *g)
{
    if (!s || !g || !tt_mem_writable(g, sizeof *g)) return ERR_INVALID_PARAMETER;
    std::string snap;
    if (tt_peek_cstr_u8(s, snap, 64, false) != TT_PROBE_STR_OK) return ERR_INVALID_PARAMETER;
    IP_GUID tmp;
    if (!parse_guid_ascii(snap.c_str(), snap.size(), &tmp)) return ERR_INVALID_PARAMETER;
    if (!tt_poke_copy(g, &tmp, sizeof tmp)) return ERR_INVALID_PARAMETER;
    return NO_ERROR_;
}
static WINAPI DWORD tt_ConvertStringToGuidW(const WCHAR *s, IP_GUID *g)
{
    if (!s || !g || !tt_mem_writable(g, sizeof *g)) return ERR_INVALID_PARAMETER;
    std::u16string snap;
    if (tt_peek_cstr_u16(s, snap, 64, false) != TT_PROBE_STR_OK || snap.size() != 38) return ERR_INVALID_PARAMETER;
    char asc[39];
    for (size_t i = 0; i < 38; i++) {
        if (snap[i] > 0x7F) return ERR_INVALID_PARAMETER;
        asc[i] = (char)snap[i];
    }
    asc[38] = '\0';
    IP_GUID tmp;
    if (!parse_guid_ascii(asc, 38, &tmp)) return ERR_INVALID_PARAMETER;
    if (!tt_poke_copy(g, &tmp, sizeof tmp)) return ERR_INVALID_PARAMETER;
    return NO_ERROR_;
}
/* ParseNetworkString: an IPv4/IPv6 address, service (with port), network (with prefix) or DNS name */
#define NS_IPV4_ADDRESS 0x01
#define NS_IPV4_SERVICE 0x02
#define NS_IPV4_NETWORK 0x04
#define NS_IPV6_ADDRESS 0x08
#define NS_IPV6_ADDRESS_NO_SCOPE 0x10
#define NS_IPV6_SERVICE 0x20
#define NS_IPV6_SERVICE_NO_SCOPE 0x40
#define NS_IPV6_NETWORK 0x80
#define NS_NAMED_ADDRESS 0x100
#define NS_NAMED_SERVICE 0x200
struct NET_ADDRESS_INFO_W { int Format; union { struct { WCHAR Address[256]; WCHAR Port[6]; } Named; sockaddr_in v4; sockaddr_in6 v6; BYTE raw[524]; }; };
static_assert(sizeof(NET_ADDRESS_INFO_W) == 528, "NET_ADDRESS_INFO layout");
static bool parse_port(const char *p, unsigned *port) { tt::KeepErrno keep_errno; char *e; if (!*p || strlen(p) > 5) return false; unsigned long v = strtoul(p, &e, 10); if (*e || v > 65535) return false; *port = (unsigned)v; return true; }
static bool dns_name(const std::string &s)
{
    if (s.empty() || s.size() > 255) return false;
    for (char c : s) if (!(isalnum((unsigned char)c) || c == '-' || c == '.' || c == '_')) return false;
    return true;
}
static bool parse_ipv4_cidr_host(const std::string &h, in_addr *out)
{
    if (h.empty()) return false;
    uint8_t b[4] = { 0, 0, 0, 0 };
    size_t pos = 0;
    int idx = 0;
    while (pos <= h.size()) {
        if (idx >= 4) return false;
        size_t dot = h.find('.', pos);
        size_t end = (dot == std::string::npos) ? h.size() : dot;
        size_t len = end - pos;
        if (len == 0 || len > 3 || (len > 1 && h[pos] == '0')) return false;
        unsigned val = 0;
        for (size_t i = pos; i < end; i++) {
            unsigned char c = (unsigned char)h[i];
            if (c < '0' || c > '9') return false;
            val = val * 10u + (unsigned)(c - '0');
        }
        if (val > 255u) return false;
        b[idx++] = (uint8_t)val;
        if (dot == std::string::npos) break;
        pos = dot + 1;
    }
    memcpy(out, b, 4);
    return true;
}
static WINAPI DWORD tt_ParseNetworkString(const WCHAR *str, DWORD types, NET_ADDRESS_INFO_W *info, USHORT *port_out, BYTE *prefix_out)
{
    std::u16string wstr;
    bool oom = false;
    if (!str || !tt_peek_guest_wstr(str, wstr, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERR_INVALID_PARAMETER;
    if ((info && !tt_mem_writable(info, sizeof *info)) ||
        (port_out && !tt_mem_writable(port_out, sizeof *port_out)) ||
        (prefix_out && !tt_mem_writable(prefix_out, sizeof *prefix_out)))
        return ERR_INVALID_PARAMETER;
    tt::U8 u((const WCHAR *)wstr.c_str());
    if (!u.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
    size_t ulen = strlen(u.c_str());
    std::string s;
    if (!tt::try_str_reserve(s, ulen)) return ERROR_NOT_ENOUGH_MEMORY;
    s.assign(u.c_str(), ulen);
    NET_ADDRESS_INFO_W r; memset(&r, 0, sizeof r);
    unsigned port = 0, prefix = 0xFF;
    bool ok = false;
    in_addr a4; in6_addr a6;
    /* IPv4 (CIDR networks also accept shorthand 1-3 dotted decimal octets, e.g. "10.0.0/24") */
    size_t colon = s.find(':'), slash = s.find('/');
    size_t hlen = std::min(colon, slash);
    if (hlen == std::string::npos) hlen = s.size();
    std::string host;
    if (!tt::try_str_reserve(host, hlen)) return ERROR_NOT_ENOUGH_MEMORY;
    host.assign(s, 0, hlen);
    bool v4 = inet_pton(AF_INET, host.c_str(), &a4) == 1 && std::count(host.begin(), host.end(), '.') == 3;
    if (!v4 && colon == std::string::npos && slash != std::string::npos)
        v4 = parse_ipv4_cidr_host(host, &a4);
    if (v4) {
        if (colon == std::string::npos && slash == std::string::npos) ok = types & NS_IPV4_ADDRESS;
        else if (slash == std::string::npos) ok = (types & NS_IPV4_SERVICE) && parse_port(s.c_str() + colon + 1, &port) && port > 0;
        else if (colon == std::string::npos) { unsigned p = 0xFF; ok = (types & NS_IPV4_NETWORK) && parse_port(s.c_str() + slash + 1, &p) && p <= 32; if (ok) prefix = p; }
        if (ok) { r.Format = 2; r.v4.sin_family = AF_INET; r.v4.sin_addr = a4; r.v4.sin_port = htons((uint16_t)port); }
    }
    /* IPv6: addr, addr%scope, [addr%scope]:port, addr/len */
    if (!ok && !v4) {
        std::string h;
        if (!tt::try_str_reserve(h, s.size())) return ERROR_NOT_ENOUGH_MEMORY;
        h = s;
        unsigned scope = 0, v6_port = 0, v6_prefix = 0xFF; bool svc = false, net = false, has_scope = false;
        if (!h.empty() && h[0] == '[') {
            size_t e = h.find(']');
            if (e != std::string::npos && e + 2 < h.size() && h[e + 1] == ':' && parse_port(h.c_str() + e + 2, &v6_port)) { svc = true; h.erase(e); h.erase(0, 1); }
            else if (e != std::string::npos && e + 1 == h.size()) { h.erase(e); h.erase(0, 1); }   /* "[::1]": an address (Win11 26100) */
            else h.clear();
        } else if (slash != std::string::npos) { unsigned p = 0xFF; if (parse_port(s.c_str() + slash + 1, &p) && p <= 128) { net = true; v6_prefix = p; h.resize(slash); } else h.clear(); }
        size_t pc = h.find('%');
        if (pc != std::string::npos) { tt::KeepErrno keep_errno; unsigned sc = 0; if (!parse_port(h.c_str() + pc + 1, &sc) && !(sc = if_nametoindex(h.c_str() + pc + 1))) h.clear(); else { scope = sc; has_scope = true; h.resize(pc); } }
        if (!h.empty() && inet_pton(AF_INET6, h.c_str(), &a6) == 1) {
            if (net) ok = (types & NS_IPV6_NETWORK) && !has_scope;
            else if (svc) ok = (types & NS_IPV6_SERVICE) || ((types & NS_IPV6_SERVICE_NO_SCOPE) && !has_scope);
            else ok = (types & NS_IPV6_ADDRESS) || ((types & NS_IPV6_ADDRESS_NO_SCOPE) && !has_scope);
            if (ok) { if (svc) port = v6_port; if (net) prefix = v6_prefix; r.Format = 3; r.v6.sin6_family = WS_AF_INET6; r.v6.sin6_addr = a6; r.v6.sin6_port = htons((uint16_t)port); r.v6.sin6_scope_id = scope; }
        }
    }
    /* a DNS name, optionally with a port; "192.168.1.1" is one too when only names are asked for (Win11 26100) */
    if (!ok && (!v4 || !(types & (NS_IPV4_ADDRESS | NS_IPV4_SERVICE | NS_IPV4_NETWORK)))) {
        std::string h; bool svc = false;
        if (colon != std::string::npos && s.find(':', colon + 1) == std::string::npos) {
            svc = parse_port(s.c_str() + colon + 1, &port);
            if (svc) {
                if (!tt::try_str_reserve(h, colon)) return ERROR_NOT_ENOUGH_MEMORY;
                h.assign(s, 0, colon);
            }
        } else {
            if (!tt::try_str_reserve(h, s.size())) return ERROR_NOT_ENOUGH_MEMORY;
            h = s;
        }
        if (dns_name(h) && inet_pton(AF_INET6, h.c_str(), &a6) != 1) {
            ok = (svc ? (types & NS_NAMED_SERVICE) : (types & NS_NAMED_ADDRESS)) != 0;
            if (ok) {
                r.Format = 1;
                tt_utf8_to_utf16(h.c_str(), -1, r.Named.Address, 256);
                if (svc) { char p[8]; snprintf(p, sizeof p, "%u", port); tt_utf8_to_utf16(p, -1, r.Named.Port, 6); }
            }
        }
    }
    if (!ok) {
        if (info) { DWORD zero_fmt = 0; tt_poke_copy(&info->Format, &zero_fmt, sizeof zero_fmt); }
        if (s.empty() && (types & (NS_NAMED_ADDRESS | NS_NAMED_SERVICE))) tt_set_last_error(ERR_INVALID_PARAMETER);
        return ERR_INVALID_PARAMETER;
    }
    if ((info && !tt_mem_writable(info, sizeof r)) ||
        (port_out && !tt_mem_writable(port_out, sizeof *port_out)) ||
        (prefix_out && !tt_mem_writable(prefix_out, sizeof *prefix_out)))
        return ERR_INVALID_PARAMETER;
    if (info && !tt_poke_copy(info, &r, sizeof r)) return ERR_INVALID_PARAMETER;
    if (port_out) { USHORT p16 = (USHORT)port; if (!tt_poke_copy(port_out, &p16, sizeof p16)) return ERR_INVALID_PARAMETER; }
    if (prefix_out) { BYTE p8 = (BYTE)prefix; if (!tt_poke_copy(prefix_out, &p8, sizeof p8)) return ERR_INVALID_PARAMETER; }
    return NO_ERROR_;
}
/* CreateSortedAddressPairs: each destination with the source a connection would use, reachable
 * ones first (stable, so the caller's preference order stays otherwise) */
typedef struct { sockaddr_in6 *src, *dst; } IN6_PAIR;
static WINAPI DWORD tt_CreateSortedAddressPairs(const void *srcs, ULONG nsrc, const sockaddr_in6 *dsts, ULONG ndst, ULONG opts, IN6_PAIR **pairs, ULONG *count)
{
    tt::KeepErrno keep_errno;
    if (!dsts || !ndst || !pairs || !count || srcs || nsrc || opts) return ERR_INVALID_PARAMETER;
    if (!tt_mem_writable(pairs, sizeof *pairs) || !tt_mem_writable(count, sizeof *count)) return ERR_INVALID_PARAMETER;
    size_t in_bytes = 0, need = 0, ord_bytes = 0;
    if (!tt::checked_mul((size_t)ndst, sizeof(sockaddr_in6), &in_bytes) || !tt_mem_readable(dsts, in_bytes))
        return ERR_INVALID_PARAMETER;
    if (!tt::checked_mul((size_t)ndst, sizeof(IN6_PAIR) + 2 * sizeof(sockaddr_in6), &need) ||
        !tt::checked_mul((size_t)ndst, sizeof(std::pair<int, ULONG>), &ord_bytes))
        return ERR_NOT_ENOUGH_MEMORY;
    char *mem = (char *)tt_heap_alloc(need, true);
    if (!mem) return ERR_NOT_ENOUGH_MEMORY;
    auto *order = (std::pair<int, ULONG> *)malloc(ord_bytes);
    if (!order) { tt_heap_free(mem); return ERR_NOT_ENOUGH_MEMORY; }
    IN6_PAIR *p = (IN6_PAIR *)mem;
    sockaddr_in6 *addrs = (sockaddr_in6 *)(p + ndst);
    for (ULONG k = 0; k < ndst; k++) {
        sockaddr_in6 *t = &addrs[2 * k + 1];
        if (!tt_peek_copy(t, &dsts[k], sizeof *t) || t->sin6_family != WS_AF_INET6) {
            free(order);
            tt_heap_free(mem);
            return ERR_INVALID_PARAMETER;
        }
    }
    for (ULONG k = 0; k < ndst; k++) {
        sockaddr_in6 *s = &addrs[2 * k], *t = &addrs[2 * k + 1];
        sockaddr_in6 d = *t; d.sin6_family = AF_INET6; if (!d.sin6_port) d.sin6_port = htons(9);
        sockaddr_in6 loc = {}; socklen_t ll = sizeof loc;
        int u = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        bool ok = u >= 0 && !connect(u, (sockaddr *)&d, sizeof d) && !getsockname(u, (sockaddr *)&loc, &ll);
        if (u >= 0) close(u);
        if (ok) { *s = loc; s->sin6_family = WS_AF_INET6; s->sin6_port = 0; }
        else s->sin6_family = WS_AF_INET6;
        order[k] = { ok ? 0 : 1, k };
    }
    std::stable_sort(order, order + ndst, [](const std::pair<int, ULONG> &a, const std::pair<int, ULONG> &b) { return a.first < b.first; });
    for (ULONG k = 0; k < ndst; k++) { p[k].src = &addrs[2 * order[k].second]; p[k].dst = &addrs[2 * order[k].second + 1]; }
    free(order);
    if (!mib_track(mem)) { tt_heap_free(mem); return ERR_NOT_ENOUGH_MEMORY; }
    if (!tt_mem_writable(pairs, sizeof *pairs) || !tt_mem_writable(count, sizeof *count) ||
        !tt_poke(count, ndst) || !tt_poke(pairs, p)) {
        (void)tt_poke(count, (ULONG)0);
        tt_FreeMibTable(mem);
        return ERR_INVALID_PARAMETER;
    }
    return NO_ERROR_;
}

/* ---- adapters */

struct PER_ADAPTER_INFO_ { UINT AutoconfigEnabled, AutoconfigActive; IP_ADDR_STR *CurrentDnsServer; IP_ADDR_STR DnsServerList; };
static WINAPI DWORD tt_GetPerAdapterInfo(ULONG index, PER_ADAPTER_INFO_ *info, ULONG *size)
{
    if (!size || !tt_mem_writable(size, sizeof *size)) return ERR_INVALID_PARAMETER;
    ULONG avail = 0;
    if (!tt_peek_copy(&avail, size, sizeof avail)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *i;
    if (!index || !find_if(list, 0, index, &i)) return ERR_INVALID_PARAMETER;
    if (i->iftype == 24) return ERR_NO_DATA;   /* loopback */
    std::vector<sockaddr_storage> dns, all = dns_servers();
    for (auto &d : all) if (d.ss_family == AF_INET) dns.push_back(d);
    ULONG need = (ULONG)(sizeof(PER_ADAPTER_INFO_) + (dns.size() > 1 ? (dns.size() - 1) * sizeof(IP_ADDR_STR) : 0));
    if (!info || avail < need) {
        return tt_poke_copy(size, &need, sizeof need) ? ERR_BUFFER_OVERFLOW : ERR_INVALID_PARAMETER;
    }
    if (!tt_mem_writable(info, need)) return ERR_INVALID_PARAMETER;
    tt::TryBuf staged;
    if (!staged.resize(need)) return ERR_NOT_ENOUGH_MEMORY;
    PER_ADAPTER_INFO_ *sp = (PER_ADAPTER_INFO_ *)staged.data();
    auto gptr = [&](const void *hp) -> IP_ADDR_STR * { return (IP_ADDR_STR *)((char *)info + ((const char *)hp - staged.data())); };
    bool autoconf = false;
    for (const uaddr &u : i->v4) if ((ntohl(((const sockaddr_in *)&u.a)->sin_addr.s_addr) >> 16) == 0xA9FE) autoconf = true;   /* 169.254/16 */
    sp->AutoconfigEnabled = 1; sp->AutoconfigActive = autoconf;
    IP_ADDR_STR *s = &sp->DnsServerList, *extra = (IP_ADDR_STR *)(sp + 1);
    for (size_t k = 0; k < dns.size(); k++) { if (k) { s->Next = gptr(extra); s = extra++; } ipstr(s->IpAddress, &dns[k]); }
    sp->CurrentDnsServer = dns.empty() ? nullptr : gptr(&sp->DnsServerList);
    return tt_poke_copy(info, staged.data(), need) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
static WINAPI TT_NOSP DWORD tt_GetUniDirectionalAdapterInfo(ULONG *info, ULONG *size)   /* IP_UNIDIRECTIONAL_ADAPTER_ADDRESS: none here */
{
    if (!size || !tt_mem_writable(size, sizeof *size)) return ERR_INVALID_PARAMETER;
    ULONG avail = 0;
    if (!tt_peek_copy(&avail, size, sizeof avail)) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    if (!info || avail < 8) {
        ULONG need = 8;
        return tt_poke_copy(size, &need, sizeof need) ? 234 /* ERROR_MORE_DATA */ : ERR_INVALID_PARAMETER;
    }
    ULONG zeros[2] = { 0, 0 };
    return tt_poke_copy(info, zeros, sizeof zeros) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_GetCurrentThreadCompartmentId(void) { tt_set_last_error(0); return 1; }   /* DEFAULT_COMPARTMENT_ID */
static WINAPI DWORD tt_SetCurrentThreadCompartmentId(DWORD id) { tt_set_last_error(0); return (id == 0 || id == 1) ? NO_ERROR_ : ERR_INVALID_PARAMETER; }

/* changes to the host's network configuration need privileges a Windows program does not get
 * here (CAP_NET_ADMIN): validate all arguments and host interfaces like Windows before returning
 * ERROR_ACCESS_DENIED (never mutating host Linux kernel routing/ARP/interface tables). */
static bool valid_ipv4_mask(DWORD mask)
{
    uint32_t h = ntohl(mask);
    if (!h) return true;
    uint32_t inv = ~h;
    return (inv & (inv + 1u)) == 0;
}
static WINAPI DWORD tt_AddIPAddress(DWORD a, DWORD m, DWORD idx, ULONG *ctx, ULONG *inst)
{
    if (!ctx || !inst || !tt_mem_writable(ctx, sizeof *ctx) || !tt_mem_writable(inst, sizeof *inst))
        return ERR_INVALID_PARAMETER;
    if (!a || !idx || !valid_ipv4_mask(m)) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *want = nullptr;
    if (!find_if(list, 0, idx, &want)) return ERR_INVALID_PARAMETER;
    *ctx = 0; *inst = 0;
    return ERR_ACCESS_DENIED;
}
static WINAPI DWORD tt_DeleteIPAddress(ULONG ctx)
{
    if (!ctx) return ERR_INVALID_PARAMETER;
    return ERR_ACCESS_DENIED;
}
static WINAPI DWORD tt_CreateIpForwardEntry(void *row) { return (row && tt_mem_readable(row, sizeof(FWDROW))) ? ERR_ACCESS_DENIED : ERR_INVALID_PARAMETER; }
static WINAPI DWORD tt_DeleteIpForwardEntry(void *row) { return (row && tt_mem_readable(row, sizeof(FWDROW))) ? ERR_ACCESS_DENIED : ERR_INVALID_PARAMETER; }
static WINAPI DWORD tt_SetIpForwardEntry(void *row) { return (row && tt_mem_readable(row, sizeof(FWDROW))) ? ERR_ACCESS_DENIED : ERR_INVALID_PARAMETER; }
static WINAPI DWORD tt_CreateIpNetEntry(void *row) { return (row && tt_mem_readable(row, sizeof(NETROW))) ? ERR_ACCESS_DENIED : ERR_INVALID_PARAMETER; }
static WINAPI DWORD tt_DeleteIpNetEntry(void *row) { return (row && tt_mem_readable(row, sizeof(NETROW))) ? ERR_ACCESS_DENIED : ERR_INVALID_PARAMETER; }
static WINAPI DWORD tt_SetIpNetEntry(void *row) { return (row && tt_mem_readable(row, sizeof(NETROW))) ? ERR_ACCESS_DENIED : ERR_INVALID_PARAMETER; }
static WINAPI DWORD tt_FlushIpNetTable(DWORD idx)
{
    if (!idx) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *want = nullptr;
    if (!find_if(list, 0, idx, &want)) return ERR_INVALID_PARAMETER;
    return ERR_ACCESS_DENIED;
}
static WINAPI DWORD tt_CreateProxyArpEntry(DWORD a, DWORD m, DWORD idx)
{
    tt_set_last_error(0);
    if (!valid_ipv4_mask(m)) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *want = nullptr;
    if (!idx || !find_if(list, 0, idx, &want)) return ERR_FILE_NOT_FOUND;
    if (!a) return ERR_INVALID_PARAMETER;
    return ERR_ACCESS_DENIED;
}
static WINAPI DWORD tt_DeleteProxyArpEntry(DWORD a, DWORD m, DWORD idx)
{
    tt_set_last_error(0);
    if (!valid_ipv4_mask(m)) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *want = nullptr;
    if (!idx || !find_if(list, 0, idx, &want)) return ERR_FILE_NOT_FOUND;
    if (!a) return ERR_INVALID_PARAMETER;
    return ERR_ACCESS_DENIED;
}
static WINAPI DWORD tt_SetIfEntry(void *row) { return (row && tt_mem_readable(row, sizeof(MIB_IFROW_))) ? ERR_ACCESS_DENIED : ERR_INVALID_PARAMETER; }
static WINAPI DWORD tt_SetIpStatistics(IPSTATS_ *st) { return (st && tt_mem_readable(st, sizeof *st)) ? ERR_ACCESS_DENIED : ERR_INVALID_PARAMETER; }
static WINAPI DWORD tt_SetIpTTL(UINT ttl)
{
    if (ttl == 0 || ttl > 255) return ERR_INVALID_PARAMETER;
    return ERR_ACCESS_DENIED;
}
static WINAPI DWORD tt_SetTcpEntry(void *row)
{
    if (!row || !tt_mem_readable(row, 20)) return ERR_INVALID_PARAMETER;
    DWORD state = 0; memcpy(&state, row, 4);
    if (state != 12 /* MIB_TCP_STATE_DELETE_TCB */) return ERR_INVALID_PARAMETER;
    return 317 /* ERROR_MR_MID_NOT_FOUND */;
}
static WINAPI DWORD tt_EnableRouter(HANDLE *h, OV_ *ov)
{
    if (!h || !ov || !tt_mem_writable(h, sizeof *h) || !tt_mem_readable(ov, sizeof *ov))
        return ERR_INVALID_PARAMETER;
    *h = nullptr;
    return ERR_ACCESS_DENIED;
}
static WINAPI DWORD tt_UnenableRouter(OV_ *ov, ULONG *count)
{
    if (!ov || !tt_mem_readable(ov, sizeof *ov)) return ERR_INVALID_PARAMETER;
    if (count) {
        if (!tt_mem_writable(count, sizeof *count)) return ERR_INVALID_PARAMETER;
        *count = 0;
    }
    return ERR_ACCESS_DENIED;
}

/* ---- ICMP echo (ping) on unprivileged ICMP sockets (net.ipv4.ping_group_range) */

namespace {
struct icmp_h {
    uint32_t magic;
    int family;
    int refs = 1;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    bool closing = false;
};
const uint32_t ICMP_MAGIC = 0x50696e67;
#pragma pack(push, 1)
struct IPV6_ADDRESS_EX_ { uint16_t port; uint32_t flowinfo; uint16_t addr[8]; uint32_t scope; };
#pragma pack(pop)
struct ICMPV6_REPLY_ { IPV6_ADDRESS_EX_ Address; ULONG Status; unsigned RoundTripTime; };
struct IP_OPTION_INFO_ { BYTE Ttl, Tos, Flags, OptionsSize; BYTE *OptionsData; };
struct ICMP_REPLY_ { DWORD Address; ULONG Status, RoundTripTime; USHORT DataSize, Reserved; void *Data; IP_OPTION_INFO_ Options; };
#define IP_SUCCESS_ 0
#define IP_BUF_TOO_SMALL_ 11001
#define IP_DEST_NET_UNREACHABLE_ 11002
#define IP_DEST_HOST_UNREACHABLE_ 11003
#define IP_TTL_EXPIRED_TRANSIT_ 11013
#define IP_PACKET_TOO_BIG_ 11009
#define IP_REQ_TIMED_OUT_ 11010
#define IP_GENERAL_FAILURE_ 11050
#ifndef IPV6_DONTFRAG
#define IPV6_DONTFRAG 62
#endif
int64_t now_ns() { timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (int64_t)t.tv_sec * 1000000000LL + (int64_t)t.tv_nsec; }
/* Icmp6SendEcho2 with options whose Ttl is 0 (Win11 26100: IP_GENERAL_FAILURE; the async IO_STATUS_BLOCK gets
 * STATUS_INVALID_PARAMETER). IPv4 keeps the default TTL instead. */
bool v6_ttl_zero(int fam, const IP_OPTION_INFO_ *opt) { return fam == AF_INET6 && opt && !opt->Ttl; }
/* one echo: the status (IP_*) and what came back */
struct echo_result { ULONG status; ULONG rtt; int ttl, tos; sockaddr_storage from; std::vector<uint8_t> data; };
static int8_t g_icmp_test_hooks = -1;
static WINAPI __attribute__((noinline, cold)) bool icmp_test_hooks_slow()
{
    const char *h = getenv("TITANIA_TEST_HOOKS");
    int8_t v = (h && h[0] == '1') ? 1 : 0;
    __atomic_store_n(&g_icmp_test_hooks, v, __ATOMIC_RELEASE);
    return v != 0;
}
bool echo_open_and_send(int fam, const sockaddr_storage *src, const sockaddr_storage &dst, const void *req, size_t reqlen,
                        const IP_OPTION_INFO_ *opt, DWORD timeout, int *fd_out, int *raw_out, uint16_t *id_out, uint16_t *seq_out,
                        int64_t *t0_out, int64_t *deadline_out, echo_result *r_out, int *open_errno_out = nullptr)
{
    *fd_out = -1;
    if (open_errno_out) *open_errno_out = 0;
    *r_out = {};
    r_out->status = IP_GENERAL_FAILURE_;
    if (v6_ttl_zero(fam, opt)) return false;   /* Win11: an ICMPv6 hop limit of 0 is refused, nothing is sent */
    int s = socket(fam, SOCK_DGRAM | SOCK_CLOEXEC, fam == AF_INET ? (int)IPPROTO_ICMP : (int)IPPROTO_ICMPV6);
    if (s < 0) s = socket(fam, SOCK_RAW | SOCK_CLOEXEC, fam == AF_INET ? (int)IPPROTO_ICMP : (int)IPPROTO_ICMPV6);   /* CAP_NET_RAW instead of ping_group_range */
    if (s < 0) {   /* the host allows no ICMP socket (ping_group_range, no CAP_NET_RAW): say so, not a network failure */
        int e = errno;
        if (open_errno_out) *open_errno_out = e;
        if (e == EACCES || e == EPERM) r_out->status = ERR_ACCESS_DENIED;
        return false;
    }
    int raw = 0; socklen_t tl = sizeof raw; getsockopt(s, SOL_SOCKET, SO_TYPE, &raw, &tl); raw = raw == SOCK_RAW;
    int on = 1;
    if (fam == AF_INET) { setsockopt(s, IPPROTO_IP, IP_RECVTTL, &on, sizeof on); setsockopt(s, IPPROTO_IP, IP_RECVERR, &on, sizeof on); }
    else { setsockopt(s, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof on); setsockopt(s, IPPROTO_IPV6, IPV6_RECVERR, &on, sizeof on); }
    if (opt && opt->Ttl) { int t = opt->Ttl; setsockopt(s, fam == AF_INET ? IPPROTO_IP : IPPROTO_IPV6, fam == AF_INET ? IP_TTL : IPV6_UNICAST_HOPS, &t, sizeof t); }
    if (opt && opt->Tos && fam == AF_INET) { int t = opt->Tos; setsockopt(s, IPPROTO_IP, IP_TOS, &t, sizeof t); }
    bool df = opt && (opt->Flags & 2 /* IP_FLAG_DF */);
    if (fam == AF_INET) { int p = df ? IP_PMTUDISC_DO : IP_PMTUDISC_DONT; setsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &p, sizeof p); }
    else { int p = df ? 1 : 0; setsockopt(s, IPPROTO_IPV6, IPV6_DONTFRAG, &p, sizeof p); }
    if (src && src->ss_family) bind(s, (const sockaddr *)src, fam == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6));
    static uint16_t seq_counter;
    uint16_t seq = (uint16_t)__atomic_add_fetch(&seq_counter, 1, __ATOMIC_RELAXED), id = (uint16_t)getpid();
    size_t pkt_len = 8 + reqlen;
    uint8_t pkt_stack[128];
    std::vector<uint8_t> pkt_heap;
    uint8_t *pkt = pkt_stack;
    if (pkt_len > sizeof pkt_stack) {
        if (!tt::try_vec_grow(pkt_heap, pkt_len)) { close(s); return false; }
        pkt_heap.resize(pkt_len);
        pkt = pkt_heap.data();
    }
    memset(pkt, 0, 8);
    pkt[0] = fam == AF_INET ? 8 : 128;   /* echo request */
    memcpy(pkt + 4, &id, 2); uint16_t ns = htons(seq); memcpy(pkt + 6, &ns, 2);
    if (reqlen) memcpy(pkt + 8, req, reqlen);
    if (fam == AF_INET && raw) {   /* the kernel computes it only for ping sockets (and ICMPv6) */
        uint32_t sum = 0;
        for (size_t k = 0; k + 1 < pkt_len; k += 2) sum += (uint32_t)(pkt[k] << 8 | pkt[k + 1]);
        if (pkt_len & 1) sum += (uint32_t)pkt[pkt_len - 1] << 8;
        while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
        uint16_t c = htons((uint16_t)~sum); memcpy(pkt + 2, &c, 2);
    }
    int64_t t0_ns = now_ns();
    /* Win11 Vista+: timeout 0 waits at least one kernel timer tick (~15 ms), so a loopback echo reply
     * never races a 0 ns poll and fails with IP_REQ_TIMED_OUT. */
    int64_t timeout_ns = (timeout ? (int64_t)timeout : 15LL) * 1000000LL;
    int64_t deadline_ns = (timeout_ns > INT64_MAX - t0_ns) ? INT64_MAX : t0_ns + timeout_ns;
    ssize_t sr;
    do { sr = sendto(s, pkt, pkt_len, 0, (const sockaddr *)&dst, fam == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6)); } while (sr < 0 && errno == EINTR);
    if (sr < 0) {
        r_out->status = errno == ENETUNREACH ? IP_DEST_NET_UNREACHABLE_ : errno == EHOSTUNREACH ? IP_DEST_HOST_UNREACHABLE_ : errno == EMSGSIZE ? IP_PACKET_TOO_BIG_ : IP_GENERAL_FAILURE_;
        close(s); return false;
    }
    r_out->status = IP_REQ_TIMED_OUT_;
    *fd_out = s; *raw_out = raw; *id_out = id; *seq_out = seq; *t0_out = t0_ns; *deadline_out = deadline_ns;
    return true;
}
bool echo_handle_ready(int s, int fam, int raw, uint16_t id, uint16_t seq, int64_t t0_ns, short revents,
                       uint8_t *buf, size_t buflen, echo_result *r_out)
{
    int8_t th = __atomic_load_n(&g_icmp_test_hooks, __ATOMIC_RELAXED);
    bool icmp_test_hooks = __builtin_expect(th >= 0, 1) ? (th != 0) : icmp_test_hooks_slow();
    if (__builtin_expect(icmp_test_hooks, 0)) {
        char *hv = tt_env_get("TITANIA_TEST_ICMP_FORCE_POLLERR");
        if (hv) {
            if (hv[0] == '1' && hv[1] == '\0') revents = POLLERR;
            free(hv);
        }
    }
    const size_t addr_sz = fam == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
    alignas(16) char ctl[512]; sockaddr_storage from;
    iovec v = { buf, buflen };
    msghdr m = {}; m.msg_iov = &v; m.msg_iovlen = 1; m.msg_name = &from; m.msg_namelen = sizeof from; m.msg_control = ctl; m.msg_controllen = sizeof ctl;
    if (revents & POLLERR) {   /* an ICMP error for our request (unreachable, TTL exceeded) */
        ssize_t er;
        do { er = recvmsg(s, &m, MSG_ERRQUEUE | MSG_DONTWAIT); } while (er < 0 && errno == EINTR);
        if (er >= 0)
            for (cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
                if (!((c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_RECVERR) || (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_RECVERR))) continue;
                if (c->cmsg_len < CMSG_LEN(sizeof(sock_extended_err))) continue;
                sock_extended_err ee; memcpy(&ee, CMSG_DATA(c), sizeof ee);
                if (ee.ee_origin != SO_EE_ORIGIN_LOCAL) {
                    const char *off = (const char *)SO_EE_OFFENDER((sock_extended_err *)CMSG_DATA(c));
                    const char *cmsg_end = (const char *)c + c->cmsg_len;
                    if (off >= (const char *)CMSG_DATA(c) && off <= cmsg_end && (size_t)(cmsg_end - off) >= addr_sz)
                        memcpy(&r_out->from, off, addr_sz);
                }
                if (ee.ee_errno == EMSGSIZE) r_out->status = IP_PACKET_TOO_BIG_;
                else {
                    bool exceeded = fam == AF_INET ? ee.ee_type == 11 : ee.ee_type == 3;
                    r_out->status = exceeded ? IP_TTL_EXPIRED_TRANSIT_ : IP_DEST_HOST_UNREACHABLE_;
                }
                r_out->rtt = (ULONG)((now_ns() - t0_ns) / 1000000LL);
                return true;
            }
        int so_err = 0; socklen_t sl = sizeof so_err;
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &sl) == 0 && so_err != 0) {
            r_out->status = so_err == ENETUNREACH ? IP_DEST_NET_UNREACHABLE_ :
                            so_err == EHOSTUNREACH ? IP_DEST_HOST_UNREACHABLE_ :
                            so_err == EMSGSIZE ? IP_PACKET_TOO_BIG_ : IP_GENERAL_FAILURE_;
            r_out->rtt = (ULONG)((now_ns() - t0_ns) / 1000000LL);
            return true;
        }
        if (er < 0 && !(revents & POLLIN)) {
            r_out->status = IP_GENERAL_FAILURE_;
            r_out->rtt = (ULONG)((now_ns() - t0_ns) / 1000000LL);
            return true;
        }
        if (!(revents & POLLIN)) return false;
        m.msg_namelen = sizeof from; m.msg_controllen = sizeof ctl; m.msg_flags = 0;
    }
    if (!(revents & POLLIN)) return true;
    ssize_t n;
    do { n = recvmsg(s, &m, MSG_DONTWAIT); } while (n < 0 && errno == EINTR);
    if (n < 0) return false;
    uint8_t *icmp = buf; ssize_t ilen = n;
    if (raw && fam == AF_INET) { int hl = (buf[0] & 15) * 4; icmp = buf + hl; ilen = n - hl; if (n >= 9) r_out->ttl = buf[8]; }
    if (ilen < 8 || icmp[0] != (fam == AF_INET ? 0 : 129)) return false;   /* echo reply */
    uint16_t rseq; memcpy(&rseq, icmp + 6, 2);
    uint16_t rid; memcpy(&rid, icmp + 4, 2);
    if (ntohs(rseq) != seq || (raw && rid != id)) return false;
    for (cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        if (c->cmsg_len < CMSG_LEN(sizeof(int))) continue;
        if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TTL) memcpy(&r_out->ttl, CMSG_DATA(c), sizeof(int));
        if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_HOPLIMIT) memcpy(&r_out->ttl, CMSG_DATA(c), sizeof(int));
    }
    r_out->status = IP_SUCCESS_; r_out->rtt = (ULONG)((now_ns() - t0_ns) / 1000000LL); r_out->from = from;
    size_t dlen = (size_t)(ilen - 8);
    if (dlen && tt::try_vec_grow(r_out->data, dlen))
        r_out->data.assign(icmp + 8, icmp + ilen);
    return true;
}
echo_result do_echo(int fam, const sockaddr_storage *src, const sockaddr_storage &dst, const void *req, size_t reqlen, const IP_OPTION_INFO_ *opt, DWORD timeout)
{
    tt::KeepErrno keep_errno;
    echo_result r = {};
    int s = -1, raw = 0; uint16_t id = 0, seq = 0; int64_t t0_ns = 0, deadline_ns = 0;
    if (!echo_open_and_send(fam, src, dst, req, reqlen, opt, timeout, &s, &raw, &id, &seq, &t0_ns, &deadline_ns, &r))
        return r;
    size_t cap = 70000;
    uint8_t *buf = (uint8_t *)malloc(cap);   /* heap-allocated: avoid 70 KiB on guest thread stack */
    if (!buf) { cap = 4096; buf = (uint8_t *)malloc(cap); }
    if (!buf) { close(s); r.status = IP_GENERAL_FAILURE_; return r; }
    for (bool first = true;; first = false) {
        int64_t cur_ns = now_ns();
        if (cur_ns >= deadline_ns && !first) break;   /* a 0 ms timeout still takes a reply that is already there (loopback) */
        int64_t rem_ns = deadline_ns > cur_ns ? deadline_ns - cur_ns : 0;
        int64_t sec = rem_ns / 1000000000LL;
        if (sec > INT32_MAX) sec = INT32_MAX;
        timespec ts = { (time_t)sec, (long)(rem_ns % 1000000000LL) };
        pollfd p = { s, POLLIN | POLLERR, 0 };
        int pr = ppoll(&p, 1, &ts, nullptr);
        if (pr < 0) { if (errno == EINTR) continue; break; }
        if (pr == 0) continue;
        if (echo_handle_ready(s, fam, raw, id, seq, t0_ns, p.revents, buf, cap, &r)) break;
    }
    free(buf);
    close(s);
    return r;
}
/* writes ICMP_ECHO_REPLY + data via local bounce buffer + tt_poke_copy; returns the number of replies */
DWORD put_reply4(const echo_result &e, const sockaddr_storage &dst, void *reply, DWORD size, bool *poke_ok = nullptr)
{
    size_t room = size > sizeof(ICMP_REPLY_) ? size - sizeof(ICMP_REPLY_) : 0;
    size_t n = e.data.size() < room ? e.data.size() : room;
    size_t written = sizeof(ICMP_REPLY_) + n;
    uint8_t sbuf[256];
    std::vector<uint8_t> hbuf;
    uint8_t *tmp = sbuf;
    if (written > sizeof sbuf) {
        if (!tt::try_vec_grow(hbuf, written)) { if (poke_ok) *poke_ok = false; return 0; }
        hbuf.resize(written);
        tmp = hbuf.data();
    }
    memset(tmp, 0, sizeof(ICMP_REPLY_));
    ICMP_REPLY_ *r = (ICMP_REPLY_ *)tmp;
    r->Address = e.status == IP_SUCCESS_ || e.from.ss_family == AF_INET ? ((const sockaddr_in *)(e.from.ss_family ? &e.from : &dst))->sin_addr.s_addr : ((const sockaddr_in *)&dst)->sin_addr.s_addr;
    r->Status = e.status; r->RoundTripTime = e.rtt;
    DWORD cnt = (e.status == IP_SUCCESS_ || e.status == IP_TTL_EXPIRED_TRANSIT_ || e.status == IP_DEST_HOST_UNREACHABLE_) ? 1 : 0;
    r->Reserved = (USHORT)cnt;   /* IcmpParseReplies reads the count here */
    r->Data = (char *)reply + sizeof(ICMP_REPLY_);
    if (n) memcpy(tmp + sizeof(ICMP_REPLY_), e.data.data(), n);
    r->DataSize = (USHORT)n;
    r->Options.Ttl = (BYTE)e.ttl;
    bool ok = size >= sizeof(ICMP_REPLY_) && tt_poke_copy(reply, tmp, written);
    if (poke_ok) *poke_ok = ok;
    return ok ? cnt : 0;
}
DWORD put_reply6(const echo_result &e, void *reply, DWORD size, bool *poke_ok = nullptr)
{
    size_t room = size > sizeof(ICMPV6_REPLY_) ? size - sizeof(ICMPV6_REPLY_) : 0;
    size_t n = e.data.size() < room ? e.data.size() : room;
    size_t written = sizeof(ICMPV6_REPLY_) + n;
    uint8_t sbuf[256];
    std::vector<uint8_t> hbuf;
    uint8_t *tmp = sbuf;
    if (written > sizeof sbuf) {
        if (!tt::try_vec_grow(hbuf, written)) { if (poke_ok) *poke_ok = false; return 0; }
        hbuf.resize(written);
        tmp = hbuf.data();
    }
    memset(tmp, 0, sizeof(ICMPV6_REPLY_));
    ICMPV6_REPLY_ *r = (ICMPV6_REPLY_ *)tmp;
    if (e.from.ss_family == AF_INET6) { const sockaddr_in6 *f = (const sockaddr_in6 *)&e.from; memcpy(r->Address.addr, &f->sin6_addr, 16); r->Address.scope = f->sin6_scope_id; }
    r->Status = e.status; r->RoundTripTime = e.rtt;
    if (n) memcpy(tmp + sizeof(ICMPV6_REPLY_), e.data.data(), n);
    bool ok = size >= sizeof(ICMPV6_REPLY_) && tt_poke_copy(reply, tmp, written);
    if (poke_ok) *poke_ok = ok;
    return ok && (e.status == IP_SUCCESS_ || e.status == IP_TTL_EXPIRED_TRANSIT_ || e.status == IP_DEST_HOST_UNREACHABLE_) ? 1 : 0;
}
struct echo_job {
    int fam; sockaddr_storage src, dst; std::vector<uint8_t> req; IP_OPTION_INFO_ opt; bool has_opt;
    void *reply; DWORD size, timeout; tt_object *event; void *apc; void *apc_ctx; tt_thread *thread; tt_object *thread_obj;
    icmp_h *icmp = nullptr;
    struct { ULONG_PTR status; ULONG_PTR info; } iosb;
    int fd = -1; int raw = 0; uint16_t id = 0, seq = 0;
    int64_t t0_ns = 0, deadline_ns = 0;
    bool polled_once = false;
    echo_job *next = nullptr; echo_job *prev = nullptr;
};
WINAPI void echo_apc(ULONG_PTR p)
{
    echo_job *j = (echo_job *)p;
    auto apc = (void (WINAPI *)(void *, void *, ULONG))j->apc;
    void *ctx = j->apc_ctx;
    auto iosb = j->iosb;
    delete j;
    if (!tt_code_callable((const void *)apc)) return;
    tt::AppCall app;
    apc(ctx, &iosb, 0);
}
void echo_apc_drop(ULONG_PTR p) { delete (echo_job *)p; }
void icmp_release(icmp_h *i)
{
    if (!i) return;
    if (__atomic_sub_fetch(&i->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        pthread_mutex_destroy(&i->mu);
        tt::kill_magic(i->magic);
        delete i;
    }
}
void echo_complete_job(echo_job *j, const echo_result &e)
{
    /* Win11: IcmpCloseHandle does not cancel already-submitted async IcmpSendEcho2 requests */
    bool poke_ok = false;
    if (tt_mem_writable(j->reply, j->size)) {
        DWORD n = j->fam == AF_INET ? put_reply4(e, j->dst, j->reply, j->size, &poke_ok) : put_reply6(e, j->reply, j->size, &poke_ok);
        (void)n;
    }
    if (poke_ok) {
        j->iosb.status = v6_ttl_zero(j->fam, j->has_opt ? &j->opt : nullptr) ? 0xC000000Du /* STATUS_INVALID_PARAMETER */ : 0;
        size_t hdr = j->fam == AF_INET ? sizeof(ICMP_REPLY_) : sizeof(ICMPV6_REPLY_);
        size_t dcap = j->size > hdr ? j->size - hdr : 0;
        j->iosb.info = hdr + (e.data.size() < dcap ? e.data.size() : dcap);
    } else {
        j->iosb.status = 0xC0000005u /* STATUS_ACCESS_VIOLATION */;
        j->iosb.info = 0;
    }
    tt_object *ev = j->event;
    tt_object *tobj = j->thread_obj;
    icmp_h *ih = j->icmp;
    j->event = nullptr;
    j->thread_obj = nullptr;
    j->icmp = nullptr;
    bool apc_owns_job = false;
    if (ev) {
        tt_event_set(ev);
        tt_object_release(ev);
    } else if (j->apc && j->thread && !__atomic_load_n(&j->thread->finished, __ATOMIC_ACQUIRE)) {
        tt_queue_apc(j->thread, echo_apc, (ULONG_PTR)j, echo_apc_drop);
        apc_owns_job = true; /* freed by echo_apc on delivery or echo_apc_drop on failure/teardown */
    }
    if (!apc_owns_job) delete j;
    if (tobj) tt_object_release(tobj);
    if (ih) icmp_release(ih);
}

/* Single-thread epoll reactor for async IcmpSendEcho2/Icmp6SendEcho2: multiplexes all concurrent pings
 * on one 128 KiB native thread with a single shared recv buffer instead of spawning a thread per ping. */
pthread_mutex_t icmp_rx_start_mu = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t icmp_rx_mu = PTHREAD_MUTEX_INITIALIZER;
int icmp_rx_started = 0;
int icmp_rx_epfd = -1;
int icmp_rx_wake_fd = -1;
bool icmp_rx_wake_pending = false;
echo_job *icmp_rx_q_head = nullptr;
echo_job *icmp_rx_q_tail = nullptr;

void icmp_rx_atfork_child(void)
{
    if (icmp_rx_epfd >= 0) { close(icmp_rx_epfd); icmp_rx_epfd = -1; }
    if (icmp_rx_wake_fd >= 0) { close(icmp_rx_wake_fd); icmp_rx_wake_fd = -1; }
    icmp_rx_wake_pending = false;
    __atomic_store_n(&icmp_rx_started, 0, __ATOMIC_RELAXED);
    icmp_rx_q_head = icmp_rx_q_tail = nullptr;
    icmp_rx_mu = PTHREAD_MUTEX_INITIALIZER;
    icmp_rx_start_mu = PTHREAD_MUTEX_INITIALIZER;
}
void *icmp_reactor_main(void *)   /* native thread: no TEB access */
{
    int epfd = -1, wfd = -1;
    {
        pthread_mutex_lock(&icmp_rx_mu);
        epfd = icmp_rx_epfd;
        wfd = icmp_rx_wake_fd;
        pthread_mutex_unlock(&icmp_rx_mu);
    }
    size_t recv_cap = 70000;
    uint8_t *recv_buf = (uint8_t *)malloc(recv_cap);
    if (!recv_buf) { recv_cap = 4096; recv_buf = (uint8_t *)malloc(recv_cap); }
    echo_job *active_head = nullptr;
    size_t active_count = 0;
    echo_job *def_head = nullptr, *def_tail = nullptr;
    auto link_active = [&](echo_job *j) {
        j->prev = nullptr;
        j->next = active_head;
        if (active_head) active_head->prev = j;
        active_head = j;
        active_count++;
    };
    auto unlink_active = [&](echo_job *j) {
        if (j->prev) j->prev->next = j->next; else active_head = j->next;
        if (j->next) j->next->prev = j->prev;
        j->prev = j->next = nullptr;
        active_count--;
    };
    auto push_deferred = [&](echo_job *j) {
        j->prev = j->next = nullptr;
        if (def_tail) def_tail->next = j; else def_head = j;
        def_tail = j;
    };
    auto start_job = [&](echo_job *j) -> bool {
        if (!recv_buf) {
            echo_result r = {}; r.status = IP_GENERAL_FAILURE_;
            echo_complete_job(j, r);
            return true;
        }
        echo_result r = {};
        int open_err = 0;
        if (!echo_open_and_send(j->fam, &j->src, j->dst, j->req.data(), j->req.size(),
                                j->has_opt ? &j->opt : nullptr, j->timeout,
                                &j->fd, &j->raw, &j->id, &j->seq, &j->t0_ns, &j->deadline_ns, &r, &open_err)) {
            if ((open_err == EMFILE || open_err == ENFILE) && active_count > 0) {
                push_deferred(j);
                return false;
            }
            echo_complete_job(j, r);
            return true;
        }
        epoll_event ev = {};
        ev.events = EPOLLIN | EPOLLERR;
        ev.data.ptr = j;
        if (epoll_ctl(epfd, EPOLL_CTL_ADD, j->fd, &ev) != 0) {
            close(j->fd); j->fd = -1;
            r = {}; r.status = IP_GENERAL_FAILURE_;
            echo_complete_job(j, r);
            return true;
        }
        j->polled_once = false;
        link_active(j);
        return true;
    };
    epoll_event evs[64];
    for (;;) {
        echo_job *incoming = nullptr;
        {
            pthread_mutex_lock(&icmp_rx_mu);
            incoming = icmp_rx_q_head;
            icmp_rx_q_head = icmp_rx_q_tail = nullptr;
            icmp_rx_wake_pending = false;
            pthread_mutex_unlock(&icmp_rx_mu);
        }
        while (incoming) {
            echo_job *nx = incoming->next;
            incoming->next = incoming->prev = nullptr;
            start_job(incoming);
            incoming = nx;
        }
        int timeout_ms = -1;
        if (!active_head) {
            if (__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) || tt_process_is_terminating()) {
                pthread_mutex_lock(&icmp_rx_mu);
                if (!icmp_rx_q_head) {
                    __atomic_store_n(&icmp_rx_started, 2, __ATOMIC_RELEASE);
                    icmp_rx_epfd = -1;
                    icmp_rx_wake_fd = -1;
                    pthread_mutex_unlock(&icmp_rx_mu);
                    break;
                }
                pthread_mutex_unlock(&icmp_rx_mu);
                continue;
            }
        } else {
            int64_t cur_ns = now_ns();
            int64_t min_dl = INT64_MAX;
            for (echo_job *j = active_head; j; j = j->next) {
                if (j->deadline_ns < min_dl) min_dl = j->deadline_ns;
            }
            int64_t rem_ns = min_dl > cur_ns ? min_dl - cur_ns : 0;
            if (rem_ns == 0) timeout_ms = 0;
            else {
                int64_t ms = (rem_ns + 999999LL) / 1000000LL;
                timeout_ms = ms > INT_MAX ? INT_MAX : (int)ms;
            }
        }
        int n = epoll_wait(epfd, evs, 64, timeout_ms);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        bool freed_slot = false;
        size_t max_batches = (active_count / 64u) + 2u;
        for (size_t batch = 0;; batch++) {
            for (int i = 0; i < n; i++) {
                if (!evs[i].data.ptr) {
                    uint64_t v;
                    ssize_t rr;
                    do { rr = read(wfd, &v, sizeof v); } while (rr < 0 && errno == EINTR);
                    continue;
                }
                echo_job *j = (echo_job *)evs[i].data.ptr;
                short rev = (short)((evs[i].events & EPOLLIN ? POLLIN : 0) |
                                    (evs[i].events & (EPOLLERR | EPOLLHUP) ? POLLERR : 0));
                echo_result r = {};
                r.status = IP_REQ_TIMED_OUT_;
                if (echo_handle_ready(j->fd, j->fam, j->raw, j->id, j->seq, j->t0_ns, rev, recv_buf, recv_cap, &r)) {
                    epoll_ctl(epfd, EPOLL_CTL_DEL, j->fd, nullptr);
                    close(j->fd); j->fd = -1;
                    unlink_active(j);
                    echo_complete_job(j, r);
                    freed_slot = true;
                }
            }
            if (n < 64 || batch + 1u >= max_batches) break;
            do { n = epoll_wait(epfd, evs, 64, 0); } while (n < 0 && errno == EINTR);
            if (n <= 0) break;
        }
        if (active_head) {
            int64_t cur_ns = now_ns();
            for (echo_job *j = active_head; j;) {
                echo_job *nx = j->next;
                if (j->polled_once && cur_ns >= j->deadline_ns) {
                    /* Non-blocking final probe so a reply queued beyond earlier epoll batches is never lost. */
                    echo_result r = {};
                    r.status = IP_REQ_TIMED_OUT_;
                    if (!recv_buf || !echo_handle_ready(j->fd, j->fam, j->raw, j->id, j->seq, j->t0_ns, POLLIN | POLLERR, recv_buf, recv_cap, &r))
                        r.status = IP_REQ_TIMED_OUT_;
                    epoll_ctl(epfd, EPOLL_CTL_DEL, j->fd, nullptr);
                    close(j->fd); j->fd = -1;
                    unlink_active(j);
                    echo_complete_job(j, r);
                    freed_slot = true;
                } else {
                    j->polled_once = true;
                }
                j = nx;
            }
        }
        if (def_head && (freed_slot || !active_head)) {
            echo_job *retry = def_head;
            def_head = def_tail = nullptr;
            while (retry) {
                echo_job *nx = retry->next;
                retry->next = retry->prev = nullptr;
                if (!start_job(retry)) {
                    if (nx) {
                        def_tail->next = nx;
                        while (def_tail->next) def_tail = def_tail->next;
                    }
                    break;
                }
                retry = nx;
            }
        }
    }
    echo_job *stranded = nullptr;
    {
        pthread_mutex_lock(&icmp_rx_mu);
        __atomic_store_n(&icmp_rx_started, 2, __ATOMIC_RELEASE);
        stranded = icmp_rx_q_head;
        icmp_rx_q_head = icmp_rx_q_tail = nullptr;
        icmp_rx_epfd = -1;
        icmp_rx_wake_fd = -1;
        pthread_mutex_unlock(&icmp_rx_mu);
    }
    bool exiting = __atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) || tt_process_is_terminating();
    auto drop_list = [&](echo_job *head) {
        while (head) {
            echo_job *j = head;
            head = j->next;
            if (j->fd >= 0) { close(j->fd); j->fd = -1; }
            if (!exiting) {
                echo_result r = {}; r.status = IP_GENERAL_FAILURE_;
                echo_complete_job(j, r);
            } else {
                if (j->event) tt_object_release(j->event);
                if (j->thread_obj) tt_object_release(j->thread_obj);
                if (j->icmp) icmp_release(j->icmp);
                delete j;
            }
        }
    };
    drop_list(active_head);
    drop_list(def_head);
    drop_list(stranded);
    if (wfd >= 0) close(wfd);
    if (epfd >= 0) close(epfd);
    free(recv_buf);
    return nullptr;
}
bool icmp_rx_ensure_started()
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, [] { pthread_atfork(nullptr, nullptr, icmp_rx_atfork_child); });
    if (__atomic_load_n(&icmp_rx_started, __ATOMIC_ACQUIRE) == 1) return true;
    tt::SysvScopedLock sl(icmp_rx_start_mu);
    int st = __atomic_load_n(&icmp_rx_started, __ATOMIC_ACQUIRE);
    if (st == 1) return true;
    if (st == 2 || __atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) || tt_process_is_terminating()) return false;
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) return false;
    int wf = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (wf < 0) { close(ep); return false; }
    epoll_event ev = {};
    ev.events = EPOLLIN;
    ev.data.ptr = nullptr;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, wf, &ev) != 0) { close(wf); close(ep); return false; }
    {
        tt::SysvScopedLock lk(icmp_rx_mu);
        icmp_rx_epfd = ep;
        icmp_rx_wake_fd = wf;
        icmp_rx_wake_pending = false;
    }
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    long min_stk = sysconf(_SC_THREAD_STACK_MIN);
    size_t stk_sz = (min_stk > 0 && (size_t)min_stk > (128u << 10)) ? (size_t)min_stk : (128u << 10);
    pthread_attr_setstacksize(&a, stk_sz);
    sigset_t all, prev;
    sigfillset(&all);
    sigdelset(&all, SIGSEGV);
    sigdelset(&all, SIGBUS);
    sigdelset(&all, SIGFPE);
    sigdelset(&all, SIGILL);
    sigdelset(&all, SIGABRT);
    pthread_sigmask(SIG_SETMASK, &all, &prev);
    pthread_t th;
    int rc = pthread_create(&th, &a, icmp_reactor_main, nullptr);
    pthread_sigmask(SIG_SETMASK, &prev, nullptr);
    pthread_attr_destroy(&a);
    if (rc != 0) {
        {
            tt::SysvScopedLock lk(icmp_rx_mu);
            icmp_rx_epfd = -1;
            icmp_rx_wake_fd = -1;
        }
        close(wf); close(ep);
        return false;
    }
    tt::SysvScopedLock lk(icmp_rx_mu);
    if (__atomic_load_n(&icmp_rx_started, __ATOMIC_ACQUIRE) == 0)
        __atomic_store_n(&icmp_rx_started, 1, __ATOMIC_RELEASE);
    return __atomic_load_n(&icmp_rx_started, __ATOMIC_ACQUIRE) == 1;
}
bool icmp_rx_submit(echo_job *j)
{
    if (!icmp_rx_ensure_started()) return false;
    tt::SysvScopedLock lk(icmp_rx_mu);
    if (__atomic_load_n(&icmp_rx_started, __ATOMIC_ACQUIRE) != 1) return false;
    j->next = j->prev = nullptr;
    if (icmp_rx_q_tail) icmp_rx_q_tail->next = j; else icmp_rx_q_head = j;
    icmp_rx_q_tail = j;
    if (!icmp_rx_wake_pending && icmp_rx_wake_fd >= 0) {
        icmp_rx_wake_pending = true;
        uint64_t one = 1;
        ssize_t wr;
        do { wr = write(icmp_rx_wake_fd, &one, sizeof one); } while (wr < 0 && errno == EINTR);
    }
    return true;
}
}
static pthread_mutex_t g_icmp_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<icmp_h *> g_icmp_handles;
static icmp_h *icmp_acquire(HANDLE h, int fam)
{
    icmp_h *i = (icmp_h *)h;
    if (!h || h == (HANDLE)(LONG_PTR)-1) return nullptr;
    tt::SysvScopedLock gl(g_icmp_lock);
    if (!g_icmp_handles.count(i) || i->magic != ICMP_MAGIC || i->family != fam) return nullptr;
    __atomic_add_fetch(&i->refs, 1, __ATOMIC_RELAXED);
    return i;
}
static WINAPI HANDLE icmp_create(int fam)
{
    icmp_h *h = new (std::nothrow) icmp_h{ ICMP_MAGIC, fam };
    if (!h) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    bool inserted = false;
    {
        tt::SysvScopedLock gl(g_icmp_lock);
        if (tt::try_hash_insert_probe(g_icmp_handles)) {
            g_icmp_handles.insert(h);
            inserted = true;
        }
    }
    if (!inserted) {
        pthread_mutex_destroy(&h->mu);
        delete h;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    tt_set_last_error(0);
    return (HANDLE)h;
}
static WINAPI HANDLE tt_IcmpCreateFile(void) { return icmp_create(AF_INET); }
static WINAPI HANDLE tt_Icmp6CreateFile(void) { return icmp_create(AF_INET6); }
static WINAPI BOOL tt_IcmpCloseHandle(HANDLE h)
{
    icmp_h *i = (icmp_h *)h;
    {
        tt::SysvScopedLock gl(g_icmp_lock);
        if (!h || h == (HANDLE)(LONG_PTR)-1 || !g_icmp_handles.erase(i)) { tt_set_last_error(ERR_INVALID_PARAMETER); return FALSE; }
        tt::SysvScopedLock l(i->mu);
        i->closing = true;
    }
    /* Win11: IcmpCloseHandle returns immediately; in-flight async IcmpSendEcho2 completes and frees via refs */
    icmp_release(i);
    return TRUE;
}
static DWORD send_echo(int fam, HANDLE h, HANDLE event, void *apc, void *apc_ctx, const sockaddr_storage *src, const sockaddr_storage &dst,
                       const void *req, WORD reqlen, const IP_OPTION_INFO_ *opt, void *reply, DWORD size, DWORD timeout, bool is_v2)
{
    auto trace_echo = [&](DWORD ret, DWORD err) {
        if (__builtin_expect(tt_debug >= 2, 0)) {
            char ip[INET6_ADDRSTRLEN] = "?";
            if (fam == AF_INET) inet_ntop(AF_INET, &((const sockaddr_in *)&dst)->sin_addr, ip, sizeof ip);
            else inet_ntop(AF_INET6, &((const sockaddr_in6 *)&dst)->sin6_addr, ip, sizeof ip);
            TT_TRACE("IcmpSendEcho%s(dst=%s, req=%u, reply=%u, timeout=%u, async=%d) -> %u (err=%u)\n",
                     is_v2 ? "2" : "", ip, (unsigned)reqlen, (unsigned)size, (unsigned)timeout, (event || apc) ? 1 : 0, (unsigned)ret, (unsigned)err);
        }
    };
    icmp_h *ih = icmp_acquire(h, fam);
    if (!ih) { tt_set_last_error(ERR_INVALID_PARAMETER); trace_echo(0, ERR_INVALID_PARAMETER); return 0; }
    struct IcmpGuard {
        icmp_h *h;
        ~IcmpGuard() { icmp_release(h); }
    } ih_guard{ ih };
    if (!reply || !size || (reqlen && !req)) { tt_set_last_error(ERR_INVALID_PARAMETER); trace_echo(0, ERR_INVALID_PARAMETER); return 0; }
    if ((reqlen && !tt_mem_readable(req, reqlen)) ||
        (opt && !tt_mem_readable(opt, sizeof *opt)) ||
        !tt_mem_writable(reply, size)) {
        tt_set_last_error(ERR_INVALID_PARAMETER); trace_echo(0, ERR_INVALID_PARAMETER); return 0;
    }
    IP_OPTION_INFO_ opt_snap{};
    if (opt && !tt_peek_copy(&opt_snap, opt, sizeof opt_snap)) {
        tt_set_last_error(ERR_INVALID_PARAMETER); trace_echo(0, ERR_INVALID_PARAMETER); return 0;
    }
    const IP_OPTION_INFO_ *opt_use = opt ? &opt_snap : nullptr;
    std::vector<uint8_t> req_snap;
    if (reqlen) {
        if (!tt::try_vec_grow(req_snap, reqlen)) {
            tt_set_last_error(ERR_NOT_ENOUGH_MEMORY); trace_echo(0, ERR_NOT_ENOUGH_MEMORY); return 0;
        }
        req_snap.resize(reqlen);
        if (!tt_peek_copy(req_snap.data(), req, reqlen)) {
            tt_set_last_error(ERR_INVALID_PARAMETER); trace_echo(0, ERR_INVALID_PARAMETER); return 0;
        }
    }
    /* an unspecified destination, or a source that is no address of this host: ERROR_INVALID_NETNAME (both families) */
    static const uint8_t zero16[16] = {};
    bool dst_zero = fam == AF_INET ? !((const sockaddr_in *)&dst)->sin_addr.s_addr : !memcmp(&((const sockaddr_in6 *)&dst)->sin6_addr, zero16, 16);
    if (dst_zero) { tt_set_last_error(1214 /* ERROR_INVALID_NETNAME */); trace_echo(0, 1214); return 0; }
    if (src && src->ss_family) {
        size_t alen = fam == AF_INET ? 4 : 16;
        const void *sa = fam == AF_INET ? (const void *)&((const sockaddr_in *)src)->sin_addr : (const void *)&((const sockaddr_in6 *)src)->sin6_addr;
        bool has_src = false;
        for (auto list_sp = interfaces_shared(); const ifc &i : *list_sp)
            for (const uaddr &u : fam == AF_INET ? i.v4 : i.v6) {
                const void *ua = fam == AF_INET ? (const void *)&((const sockaddr_in *)&u.a)->sin_addr : (const void *)&((const sockaddr_in6 *)&u.a)->sin6_addr;
                if (!memcmp(ua, sa, alen)) { has_src = true; break; }
            }
        if (!has_src) { tt_set_last_error(1214 /* ERROR_INVALID_NETNAME */); trace_echo(0, 1214); return 0; }
    }
    DWORD hdr = fam == AF_INET ? (DWORD)sizeof(ICMP_REPLY_) : (DWORD)sizeof(ICMPV6_REPLY_);
    if (size < hdr) {
        tt_set_last_error(ERR_INVALID_PARAMETER); trace_echo(0, ERR_INVALID_PARAMETER); return 0;
    }
    uint64_t min_sz = (uint64_t)hdr + (uint64_t)reqlen + ((is_v2 && fam == AF_INET) ? 8ull : 0ull);
    if ((uint64_t)size < min_sz) {   /* Win10+: IP_GENERAL_FAILURE (IP_BUF_TOO_SMALL was 2003's answer) */
        tt_set_last_error(IP_GENERAL_FAILURE_); trace_echo(0, IP_GENERAL_FAILURE_); return 0;
    }
    if (event || apc) {
        tt_object *ev_obj = nullptr;
        if (event) {
            ev_obj = tt_handle_get(event, TT_OBJ_EVENT);
            if (!ev_obj) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); trace_echo(0, 6); return 0; }
        } else if (!tt_code_callable(apc)) {
            tt_set_last_error(ERR_INVALID_PARAMETER);
            trace_echo(0, ERR_INVALID_PARAMETER);
            return 0;
        }
        echo_job *j = new (std::nothrow) echo_job();
        if (!j) { if (ev_obj) tt_object_release(ev_obj); tt_set_last_error(ERR_NOT_ENOUGH_MEMORY); trace_echo(0, ERR_NOT_ENOUGH_MEMORY); return 0; }
        {
            tt::SysvScopedLock l(ih->mu);
            if (ih->closing) {
                if (ev_obj) tt_object_release(ev_obj);
                delete j;
                tt_set_last_error(ERR_INVALID_PARAMETER);
                trace_echo(0, ERR_INVALID_PARAMETER);
                return 0;
            }
        }
        j->fam = fam; j->src = src ? *src : sockaddr_storage(); j->dst = dst; j->req = std::move(req_snap);
        j->has_opt = opt_use != nullptr; if (opt_use) j->opt = *opt_use;
        j->reply = reply; j->size = size; j->timeout = timeout;
        j->event = ev_obj;
        j->apc = event ? nullptr : apc; j->apc_ctx = apc_ctx;
        j->icmp = ih;
        if (j->apc) { j->thread = tt_current(); j->thread_obj = j->thread->handle_obj; if (j->thread_obj) __atomic_add_fetch(&j->thread_obj->refs, 1, __ATOMIC_ACQ_REL); }
        if (!icmp_rx_submit(j)) {
            if (j->event) tt_object_release(j->event);
            if (j->thread_obj) tt_object_release(j->thread_obj);
            delete j;
            tt_set_last_error(ERR_NOT_ENOUGH_MEMORY); trace_echo(0, ERR_NOT_ENOUGH_MEMORY); return 0;
        }
        ih_guard.h = nullptr;   /* handed off to icmp_reactor_main */
        tt_set_last_error(ERR_IO_PENDING);
        trace_echo(0, ERR_IO_PENDING);
        return 0;
    }
    {
        tt::SysvScopedLock l(ih->mu);
        if (ih->closing) { tt_set_last_error(ERR_INVALID_PARAMETER); trace_echo(0, ERR_INVALID_PARAMETER); return 0; }
    }
    echo_result e = do_echo(fam, src, dst, req_snap.data(), reqlen, opt_use, timeout);
    DWORD n = fam == AF_INET ? put_reply4(e, dst, reply, size) : put_reply6(e, reply, size);
    icmp_release(ih);
    ih_guard.h = nullptr;
    tt_set_last_error(n ? 0 : e.status);
    trace_echo(n, n ? 0 : e.status);
    return n;
}
static sockaddr_storage v4addr(DWORD a) { sockaddr_storage s = {}; sockaddr_in *i = (sockaddr_in *)&s; i->sin_family = AF_INET; i->sin_addr.s_addr = a; return s; }
static WINAPI DWORD tt_IcmpSendEcho(HANDLE h, DWORD dst, void *req, WORD reqlen, IP_OPTION_INFO_ *opt, void *reply, DWORD size, DWORD timeout)
{ return send_echo(AF_INET, h, nullptr, nullptr, nullptr, nullptr, v4addr(dst), req, reqlen, opt, reply, size, timeout, false); }
static WINAPI DWORD tt_IcmpSendEcho2(HANDLE h, HANDLE ev, void *apc, void *ctx, DWORD dst, void *req, WORD reqlen, IP_OPTION_INFO_ *opt, void *reply, DWORD size, DWORD timeout)
{ return send_echo(AF_INET, h, ev, apc, ctx, nullptr, v4addr(dst), req, reqlen, opt, reply, size, timeout, true); }
static WINAPI DWORD tt_IcmpSendEcho2Ex(HANDLE h, HANDLE ev, void *apc, void *ctx, DWORD src, DWORD dst, void *req, WORD reqlen, IP_OPTION_INFO_ *opt, void *reply, DWORD size, DWORD timeout)
{ sockaddr_storage s = v4addr(src); return send_echo(AF_INET, h, ev, apc, ctx, src ? &s : nullptr, v4addr(dst), req, reqlen, opt, reply, size, timeout, true); }
static WINAPI DWORD tt_Icmp6SendEcho2(HANDLE h, HANDLE ev, void *apc, void *ctx, const void *src, const void *dst, void *req, WORD reqlen, IP_OPTION_INFO_ *opt, void *reply, DWORD size, DWORD timeout)
{
    sockaddr_storage s = {}, d = {};
    if (!dst || !tt_mem_readable(dst, sizeof(sockaddr_in6)) || !tt_peek_copy(&d, dst, sizeof(sockaddr_in6)) ||
        (src && (!tt_mem_readable(src, sizeof(sockaddr_in6)) || !tt_peek_copy(&s, src, sizeof(sockaddr_in6))))) {
        tt_set_last_error(ERR_INVALID_PARAMETER); return 0;
    }
    s.ss_family = AF_INET6;
    d.ss_family = AF_INET6;
    static const uint8_t zero[16] = {};
    bool has_src = src && memcmp(&((sockaddr_in6 *)&s)->sin6_addr, zero, 16);
    return send_echo(AF_INET6, h, ev, apc, ctx, has_src ? &s : nullptr, d, req, reqlen, opt, reply, size, timeout, true);
}
static WINAPI TT_NOSP DWORD tt_IcmpParseReplies(void *reply, DWORD size)
{
    if (!reply || !size) { tt_set_last_error(31 /* ERROR_GEN_FAILURE */); return 0; }
    if (size < sizeof(ICMP_REPLY_)) { tt_set_last_error(0); return 0; }
    ICMP_REPLY_ snap{};
    USHORT zero = 0;
    if (!tt_mem_writable(reply, sizeof snap) || !tt_peek_copy(&snap, reply, sizeof snap) ||
        !tt_poke_copy(&((ICMP_REPLY_ *)reply)->Reserved, &zero, sizeof zero)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return 0;
    }
    DWORD n = snap.Reserved;
    if (!n) tt_set_last_error(snap.Status);
    return n;
}
static WINAPI TT_NOSP DWORD tt_Icmp6ParseReplies(void *reply, DWORD size)
{
    if (!reply || !size) { tt_set_last_error(31 /* ERROR_GEN_FAILURE */); return 0; }
    if (size < sizeof(ICMPV6_REPLY_)) return 0;
    ICMPV6_REPLY_ snap{};
    if (!tt_mem_readable(reply, sizeof snap) || !tt_peek_copy(&snap, reply, sizeof snap)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return 0;
    }
    if (snap.Status != IP_SUCCESS_ && snap.Status != IP_TTL_EXPIRED_TRANSIT_ && snap.Status != IP_DEST_HOST_UNREACHABLE_) { tt_set_last_error(snap.Status); return 0; }
    return 1;
}
/* GetRTTAndHopCount: an echo; hops from the reply's TTL against the usual initial values */
static WINAPI BOOL tt_GetRTTAndHopCount(DWORD dst, ULONG *hops, ULONG max_hops, ULONG *rtt)
{
    if (!hops || !rtt) { tt_set_last_error(ERR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(hops, sizeof *hops) || !tt_mem_writable(rtt, sizeof *rtt)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (!max_hops) { tt_set_last_error(0); return FALSE; }
    echo_result e = do_echo(AF_INET, nullptr, v4addr(dst), "ping", 4, nullptr, 4000);
    if (e.status != IP_SUCCESS_) return FALSE;
    int start = e.ttl <= 64 ? 64 : e.ttl <= 128 ? 128 : 255;
    ULONG h = (ULONG)(start - e.ttl + 1);
    if (h > max_hops) return FALSE;
    uint32_t old_hops = 0;
    if (!tt_mem_writable(hops, sizeof *hops) || !tt_mem_writable(rtt, sizeof *rtt) ||
        !tt_peek_u32((const uint32_t *)hops, &old_hops) || !tt_poke(hops, h)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (!tt_poke(rtt, (ULONG)e.rtt)) {
        (void)tt_poke(hops, (ULONG)old_hops);
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}


/* TCP extended statistics: collection is off and cannot be switched on (that needs administrator
 * rights): a connection that exists reports zeroed read/write state, as on Windows before
 * SetPerTcpConnectionEStats */
static bool tcp_conn_exists(const BYTE *row, bool v6)
{
    const size_t row_sz = v6 ? 52u : 20u;
    BYTE snap[52];
    if (!row || !tt_peek_copy(snap, row, row_sz)) return false;
    std::vector<conn> all = connections(true, v6, false);
    for (const conn &c : all) {
        uint32_t lp, rp;
        if (v6) { memcpy(&lp, snap + 24, 4); memcpy(&rp, snap + 48, 4); }   /* MIB_TCP6ROW: state, local addr, scope, port, remote addr, scope, port */
        else { memcpy(&lp, snap + 8, 4); memcpy(&rp, snap + 16, 4); }
        bool same = v6 ? !memcmp(c.laddr, snap + 4, 16) && c.lport == lp && !memcmp(c.raddr, snap + 28, 16) && c.rport == rp
                       : !memcmp(c.laddr, snap + 4, 4) && c.lport == lp && !memcmp(c.raddr, snap + 12, 4) && c.rport == rp;
        if (same) return true;
    }
    return false;
}
static WINAPI DWORD estats_get(const BYTE *row, bool v6, int type, BYTE *rw, ULONG rwv, ULONG rws, BYTE *ros, ULONG rosv, ULONG ross, BYTE *rod, ULONG rodv, ULONG rods)
{
    const size_t row_sz = v6 ? 52u : 20u;
    if (!row || !tt_mem_readable(row, row_sz) || type < 0 || type > 8) return ERR_INVALID_PARAMETER;
    tt_set_last_error(0);
    if ((rw && rwv) || (ros && rosv) || (rod && rodv)) return ERR_INVALID_PARAMETER;   /* the version must be 0 */
    if ((rw && rws && !tt_mem_writable(rw, rws)) ||
        (ros && ross && !tt_mem_writable(ros, ross)) ||
        (rod && rods && !tt_mem_writable(rod, rods)))
        return ERR_INVALID_PARAMETER;
    if (!tcp_conn_exists(row, v6)) return ERR_NOT_FOUND;
    if ((rw && rws && !tt_poke_zero(rw, rws)) ||
        (ros && ross && !tt_poke_zero(ros, ross)) ||
        (rod && rods && !tt_poke_zero(rod, rods)))
        return ERR_INVALID_PARAMETER;
    return NO_ERROR_;
}
static WINAPI DWORD tt_GetPerTcpConnectionEStats(const BYTE *row, int type, BYTE *rw, ULONG rwv, ULONG rws, BYTE *ros, ULONG rosv, ULONG ross, BYTE *rod, ULONG rodv, ULONG rods)
{ return estats_get(row, false, type, rw, rwv, rws, ros, rosv, ross, rod, rodv, rods); }
static WINAPI DWORD tt_GetPerTcp6ConnectionEStats(const BYTE *row, int type, BYTE *rw, ULONG rwv, ULONG rws, BYTE *ros, ULONG rosv, ULONG ross, BYTE *rod, ULONG rodv, ULONG rods)
{ return estats_get(row, true, type, rw, rwv, rws, ros, rosv, ross, rod, rodv, rods); }
static WINAPI DWORD tt_SetPerTcpConnectionEStats(const BYTE *row, int type, BYTE *rw, ULONG v, ULONG size, ULONG off) { (void)type; (void)v; (void)size; (void)off; return row && rw ? ERR_ACCESS_DENIED : ERR_INVALID_PARAMETER; }
static WINAPI DWORD tt_SetPerTcp6ConnectionEStats(const BYTE *row, int type, BYTE *rw, ULONG v, ULONG size, ULONG off) { (void)type; (void)v; (void)size; (void)off; return row && rw ? ERR_ACCESS_DENIED : ERR_INVALID_PARAMETER; }
/* the Windows 2000 packet filter API: stateful handle table; creating a filter interface needs admin rights */
namespace {
struct pf_iface {
    DWORD name;
    int in_action;
    int out_action;
    int bound_type;
    BYTE bound_addr[16];
    bool bound;
};
pthread_mutex_t pf_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<HANDLE, pf_iface> pf_ifaces;
} // namespace
static WINAPI DWORD tt_PfCreateInterface(DWORD name, int in, int out, BOOL tmp, BOOL lan, HANDLE *h)
{
    (void)name; (void)tmp; (void)lan;
    if (!h || !tt_mem_writable(h, sizeof *h)) return ERR_INVALID_PARAMETER;
    if ((in != 0 && in != 1) || (out != 0 && out != 1)) return ERR_INVALID_PARAMETER;
    *h = nullptr;
    return ERR_ACCESS_DENIED;
}
static WINAPI DWORD tt_PfDeleteInterface(HANDLE h)
{
    if (!h) return 6 /* ERROR_INVALID_HANDLE */;
    tt::SysvScopedLock l(pf_lock);
    auto it = pf_ifaces.find(h);
    if (it == pf_ifaces.end()) return 6 /* ERROR_INVALID_HANDLE */;
    pf_ifaces.erase(it);
    return NO_ERROR_;
}
static WINAPI TT_NOSP DWORD tt_PfBindInterfaceToIPAddress(HANDLE h, int type, BYTE *addr)
{
    if (!h) return 6 /* ERROR_INVALID_HANDLE */;
    if ((type != 0 && type != 1) || !addr) return ERR_INVALID_PARAMETER;
    size_t alen = (type == 0) ? 4 : 16;
    if (!tt_mem_readable(addr, alen)) return ERR_INVALID_PARAMETER;
    uint64_t b0 = 0, b1 = 0;
    if (type == 0) {
        memcpy(&b0, addr, 4);
    } else {
        memcpy(&b0, addr, 8);
        memcpy(&b1, addr + 8, 8);
    }
    tt::ScopedLock l(pf_lock);
    auto it = pf_ifaces.find(h);
    if (it == pf_ifaces.end()) return 6 /* ERROR_INVALID_HANDLE */;
    it->second.bound_type = type;
    memcpy(it->second.bound_addr, &b0, 8);
    memcpy(it->second.bound_addr + 8, &b1, 8);
    it->second.bound = true;
    return NO_ERROR_;
}
static WINAPI DWORD tt_PfUnBindInterface(HANDLE h)
{
    if (!h) return 6 /* ERROR_INVALID_HANDLE */;
    tt::ScopedLock l(pf_lock);
    auto it = pf_ifaces.find(h);
    if (it == pf_ifaces.end()) return 6 /* ERROR_INVALID_HANDLE */;
    it->second.bound = false;
    memset(it->second.bound_addr, 0, sizeof it->second.bound_addr);
    return NO_ERROR_;
}

/* ------------------------------------------------------------------ additional NetIO / *2 APIs */

static WINAPI TT_NOSP DWORD tt_ConvertIpv4MaskToLength(ULONG mask, BYTE *len)
{
    if (!len) return ERR_INVALID_PARAMETER;
    uint32_t h = ntohl(mask);
    if (!h) {
        BYTE z = 0;
        return tt_probe_poke_copy(len, &z, sizeof z) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
    }
    uint32_t inv = ~h;
    if (inv & (inv + 1u)) return ERR_INVALID_PARAMETER;   /* *len untouched (Win11 26100; bug: 0xFF) */
    BYTE out = (BYTE)tt_popcount32(h);
    return tt_probe_poke_copy(len, &out, sizeof out) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}

static WINAPI TT_NOSP void tt_InitializeIpForwardEntry(IPFORWARD_ROW2 *row)
{
    if (!row) return;
    IPFORWARD_ROW2 tmp = {};
    tmp.SitePrefixLength = 0xFF;
    tmp.ValidLifetime = 0xFFFFFFFF;
    tmp.PreferredLifetime = 0xFFFFFFFF;
    tmp.Metric = 0xFFFFFFFF;
    tmp.Protocol = -1;            /* illegal sentinel; caller sets before CreateIpForwardEntry2 */
    tmp.Loopback = 1;             /* TRUE */
    tmp.AutoconfigureAddress = 1; /* TRUE */
    tmp.Publish = 1;              /* TRUE */
    tmp.Immortal = 1;             /* TRUE */
    tmp.Age = 0;
    tmp.Origin = 0;               /* NlroManual */
    (void)tt_probe_poke_copy(row, &tmp, sizeof tmp);
}

static WINAPI TT_NOSP void tt_InitializeIpInterfaceEntry(IPIFROW *row)
{
    if (!row) return;
    IPIFROW tmp = {};
    tmp.MaxReassemblySize = 0xFFFFFFFF;
    tmp.InterfaceIdentifier = 0xFFFFFFFFFFFFFFFFULL;
    tmp.MinRouterAdvertisementInterval = 0xFFFFFFFF;
    tmp.MaxRouterAdvertisementInterval = 0xFFFFFFFF;
    tmp.AdvertisingEnabled = 0xFF;
    tmp.ForwardingEnabled = 0xFF;
    tmp.WeakHostSend = 0xFF;
    tmp.WeakHostReceive = 0xFF;
    tmp.UseAutomaticMetric = 0xFF;
    tmp.UseNeighborUnreachabilityDetection = 0xFF;
    tmp.ManagedAddressConfigurationSupported = 0xFF;
    tmp.OtherStatefulConfigurationSupported = 0xFF;
    tmp.AdvertiseDefaultRoute = 0xFF;
    tmp.RouterDiscoveryBehavior = -1;     /* RouterDiscoveryUnchanged */
    tmp.DadTransmits = 0xFFFFFFFF;
    tmp.BaseReachableTime = 0xFFFFFFFF;
    tmp.RetransmitTime = 0xFFFFFFFF;
    tmp.PathMtuDiscoveryTimeout = 0xFFFFFFFF;
    tmp.LinkLocalAddressBehavior = -1;    /* LinkLocalUnchanged */
    tmp.LinkLocalAddressTimeout = 0xFFFFFFFF;
    for (int z = 0; z < 16; z++) tmp.ZoneIndices[z] = 0xFFFFFFFF;
    tmp.SitePrefixLength = 0xFFFFFFFF;
    tmp.Metric = 0xFFFFFFFF;
    tmp.NlMtu = 0xFFFFFFFF;
    tmp.DisableDefaultRoutes = 0xFF;
    (void)tt_probe_poke_copy(row, &tmp, sizeof tmp);
}

static WINAPI TT_NOSP void tt_InitializeUnicastIpAddressEntry(UNIROW *row)
{
    if (!row) return;
    UNIROW tmp = {};
    tmp.PrefixOrigin = 16;        /* IpPrefixOriginUnchanged */
    tmp.SuffixOrigin = 16;        /* IpSuffixOriginUnchanged */
    tmp.ValidLifetime = 0xFFFFFFFF;
    tmp.PreferredLifetime = 0xFFFFFFFF;
    tmp.OnLinkPrefixLength = 0xFF;
    tmp.SkipAsSource = 0;
    tmp.DadState = 0;             /* IpDadStateInvalid */
    (void)tt_probe_poke_copy(row, &tmp, sizeof tmp);
}

static WINAPI DWORD tt_GetIpForwardEntry2(IPFORWARD_ROW2 *row)
{
    if (!row) return ERR_INVALID_PARAMETER;
    IPFORWARD_ROW2 in;
    if (!tt_probe_peek_copy(&in, row, sizeof in) || !tt_mem_writable(row, sizeof *row)) return ERR_INVALID_PARAMETER;
    int fam = in.DestinationPrefix.family == AF_INET ? AF_INET : in.DestinationPrefix.family == WS_AF_INET6 ? AF_INET6 : 0;
    if (!fam) return ERR_INVALID_PARAMETER;
    if (in.NextHop.family && in.NextHop.family != in.DestinationPrefix.family) return ERR_INVALID_PARAMETER;
    if (in.PrefixLength > (fam == AF_INET ? 32 : 128)) return ERR_INVALID_PARAMETER;
    if (!in.InterfaceLuid && !in.InterfaceIndex) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *want = nullptr;
    if (!find_if(list, in.InterfaceLuid, in.InterfaceIndex, &want)) return ERR_NOT_FOUND;
    size_t alen = fam == AF_INET ? 4 : 16;
    const uint8_t *want_dst = fam == AF_INET ? in.DestinationPrefix.u.v4.a4 : in.DestinationPrefix.u.v6.a6;
    uint8_t want_nh[16] = {};
    if (in.NextHop.family) memcpy(want_nh, fam == AF_INET ? in.NextHop.u.v4.a4 : in.NextHop.u.v6.a6, alen);
    for (const route_row &rr : list_routes(fam)) {
        if (rr.oif != want->index || rr.dst_len != in.PrefixLength) continue;
        if (memcmp(rr.dst, want_dst, alen)) continue;
        uint8_t rgw[16] = {};
        if (rr.has_gw) memcpy(rgw, rr.gw, alen);
        if (memcmp(rgw, want_nh, alen)) continue;
        IPFORWARD_ROW2 out;
        fill_fwdrow2(&out, *want, rr);
        return tt_probe_poke_copy(row, &out, sizeof out) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
    }
    return ERR_NOT_FOUND;
}

static WINAPI DWORD tt_GetIpNetEntry2(NETROW2 *row)
{
    if (!row) return ERR_INVALID_PARAMETER;
    NETROW2 in;
    if (!tt_probe_peek_copy(&in, row, sizeof in) || !tt_mem_writable(row, sizeof *row)) return ERR_INVALID_PARAMETER;
    int fam = in.Address.family == AF_INET ? AF_INET : in.Address.family == WS_AF_INET6 ? AF_INET6 : 0;
    if (!fam) return ERR_INVALID_PARAMETER;
    if (!in.InterfaceLuid && !in.InterfaceIndex) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *want = nullptr;
    if (!find_if(list, in.InterfaceLuid, in.InterfaceIndex, &want)) return ERR_FILE_NOT_FOUND;
    size_t alen = fam == AF_INET ? 4 : 16;
    const uint8_t *want_addr = fam == AF_INET ? in.Address.u.v4.a4 : in.Address.u.v6.a6;
    for (const neigh_row &nr : list_neighbors(fam)) {
        if (nr.ifindex == want->index && !memcmp(nr.addr, want_addr, alen)) {
            NETROW2 out;
            fill_netrow2(&out, *want, nr);
            return tt_probe_poke_copy(row, &out, sizeof out) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
        }
    }
    return ERR_NOT_FOUND;
}

static WINAPI DWORD tt_GetAnycastIpAddressEntry(ANYROW *row)
{
    tt::KeepErrno keep_errno;
    if (!row || !tt_mem_readable(row, sizeof *row) || !tt_mem_writable(row, sizeof *row)) return ERR_INVALID_PARAMETER;
    ANYROW in;
    if (!tt_peek_copy(&in, row, sizeof in)) return ERR_INVALID_PARAMETER;
    int fam = in.Address.family == AF_INET ? AF_INET : in.Address.family == WS_AF_INET6 ? AF_INET6 : 0;
    if (!fam) return ERR_INVALID_PARAMETER;
    if (!in.InterfaceLuid && !in.InterfaceIndex) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *want = nullptr;
    if (!find_if(list, in.InterfaceLuid, in.InterfaceIndex, &want)) return ERR_FILE_NOT_FOUND;
    if (fam == AF_INET6) {
        if (FILE *f = tt_proc_table_open("/proc/net/anycast6", 7)) {
            std::string line;
            while (tt_getline_str(f, line)) {
                unsigned idx; char name[64], hex[40];
                if (sscanf(line.c_str(), "%u %63s %39s", &idx, name, hex) != 3 || strlen(hex) != 32 || idx != want->index) continue;
                uint8_t a[16];
                for (int k = 0; k < 16; k++) { unsigned v; sscanf(hex + 2 * k, "%2x", &v); a[k] = (uint8_t)v; }
                if (!memcmp(a, in.Address.u.v6.a6, 16)) {
                    fclose(f);
                    ANYROW out = {};
                    put_inet(&out.Address, AF_INET6, a, 0);
                    out.InterfaceLuid = luid_of(*want);
                    out.InterfaceIndex = want->index;
                    return tt_poke_copy(row, &out, sizeof out) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
                }
            }
            fclose(f);
        }
    }
    return ERR_NOT_FOUND;
}

struct IPPATH_ROW_ {
    SOCKADDR_INET_ Source;
    SOCKADDR_INET_ Destination;
    ULONG64 InterfaceLuid;
    DWORD InterfaceIndex;
    SOCKADDR_INET_ CurrentNextHop;
    ULONG PathMtu;
    ULONG RttMean;
    ULONG RttDeviation;
    ULONG LastReachable;
    BYTE IsReachable;
    ULONG64 LinkTransmitSpeed;
    ULONG64 LinkReceiveSpeed;
};
static_assert(sizeof(IPPATH_ROW_) == 136 && alignof(IPPATH_ROW_) == 8 &&
              offsetof(IPPATH_ROW_, Destination) == 28 && offsetof(IPPATH_ROW_, InterfaceLuid) == 56 &&
              offsetof(IPPATH_ROW_, InterfaceIndex) == 64 && offsetof(IPPATH_ROW_, CurrentNextHop) == 68 &&
              offsetof(IPPATH_ROW_, PathMtu) == 96 && offsetof(IPPATH_ROW_, IsReachable) == 112 &&
              offsetof(IPPATH_ROW_, LinkTransmitSpeed) == 120, "MIB_IPPATH_ROW layout");

static void fill_ippath_src(SOCKADDR_INET_ *src, const ifc &i, int fam)
{
    const auto &v = fam == AF_INET ? i.v4 : i.v6;
    if (!v.empty()) {
        if (fam == AF_INET) put_inet(src, AF_INET, (const uint8_t *)&((const sockaddr_in *)&v[0].a)->sin_addr, 0);
        else {
            const sockaddr_in6 *a6 = (const sockaddr_in6 *)&v[0].a;
            bool ll = a6->sin6_addr.s6_addr[0] == 0xFE && (a6->sin6_addr.s6_addr[1] & 0xC0) == 0x80;
            put_inet(src, AF_INET6, a6->sin6_addr.s6_addr, ll ? i.index : 0);
        }
    } else put_inet(src, fam, nullptr, 0);
}

static WINAPI DWORD tt_GetIpPathTable(ULONG family, void **table)
{
    if (!table || !family_arg(family)) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
    std::vector<IPPATH_ROW_> rows;
    std::set<std::string> seen;
    auto push_path = [&](const ifc &i, int fam, const uint8_t *dst, const uint8_t *nh, bool reachable) {
        size_t alen = fam == AF_INET ? 4 : 16;
        std::string key((const char *)&fam, 4);
        key.append((const char *)&i.index, 4);
        key.append((const char *)dst, alen);
        if (!seen.insert(key).second) return;
        IPPATH_ROW_ r = {};
        fill_ippath_src(&r.Source, i, fam);
        bool ll = fam == AF_INET6 && dst[0] == 0xFE && (dst[1] & 0xC0) == 0x80;
        put_inet(&r.Destination, fam, dst, ll ? i.index : 0);
        r.InterfaceLuid = luid_of(i);
        r.InterfaceIndex = i.index;
        put_inet(&r.CurrentNextHop, fam, nh ? nh : dst, ll ? i.index : 0);
        r.PathMtu = (ULONG)i.mtu;
        r.IsReachable = reachable ? 1 : 0;
        r.LinkTransmitSpeed = r.LinkReceiveSpeed = i.speed;
        rows.push_back(r);
    };
    for (int fam : { AF_INET, AF_INET6 }) {
        if (!family_ok(family, fam)) continue;
        for (const neigh_row &nr : list_neighbors(fam)) {
            const ifc *i = nullptr;
            for (const ifc &x : list) if (x.index == nr.ifindex) { i = &x; break; }
            if (i) push_path(*i, fam, nr.addr, nr.addr, nr.state != 0 && up(*i));
        }
        for (const ifc &i : list) {
            for (const uaddr &u : fam == AF_INET ? i.v4 : i.v6) {
                const uint8_t *a = fam == AF_INET ? (const uint8_t *)&((const sockaddr_in *)&u.a)->sin_addr
                                                  : ((const sockaddr_in6 *)&u.a)->sin6_addr.s6_addr;
                push_path(i, fam, a, a, up(i));
            }
        }
    }
    return mib_table(rows, table);
}

static WINAPI DWORD tt_GetIpPathEntry(IPPATH_ROW_ *row)
{
    if (!row || !tt_mem_readable(row, sizeof *row) || !tt_mem_writable(row, sizeof *row)) return ERR_INVALID_PARAMETER;
    IPPATH_ROW_ in;
    if (!tt_peek_copy(&in, row, sizeof in)) return ERR_INVALID_PARAMETER;
    int fam = in.Destination.family == AF_INET ? AF_INET : in.Destination.family == WS_AF_INET6 ? AF_INET6 : 0;
    if (!fam || (in.Source.family && in.Source.family != in.Destination.family)) return ERR_INVALID_PARAMETER;
    size_t alen = fam == AF_INET ? 4 : 16;
    const uint8_t *d = fam == AF_INET ? in.Destination.u.v4.a4 : in.Destination.u.v6.a6;
    static const uint8_t zero[16] = {};
    const uint8_t *s = nullptr;
    if (in.Source.family && memcmp(fam == AF_INET ? in.Source.u.v4.a4 : in.Source.u.v6.a6, zero, alen))
        s = fam == AF_INET ? in.Source.u.v4.a4 : in.Source.u.v6.a6;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *want = nullptr;
    if ((in.InterfaceLuid || in.InterfaceIndex) && !find_if(list, in.InterfaceLuid, in.InterfaceIndex, &want))
        return ERR_NOT_FOUND;
    unsigned oif = want ? want->index : (fam == AF_INET6 ? in.Destination.u.v6.scope : 0);
    route_info r = route_get(fam, d, s, oif, false);
    if (!r.ok) return r.err == ENETUNREACH || r.err == EHOSTUNREACH ? 1231 : r.err == EINVAL ? ERR_INVALID_PARAMETER : ERR_NOT_FOUND;
    if (r.type == RTN_UNREACHABLE || r.type == RTN_BLACKHOLE || r.type == RTN_PROHIBIT) return 1231;
    const ifc *out = nullptr;
    for (const ifc &i : list) if (i.index == r.oif) { out = &i; break; }
    if (!out) return ERR_NOT_FOUND;
    uint8_t src[16] = {};
    if (s) memcpy(src, s, alen);
    else if (r.has_src) memcpy(src, r.src, alen);
    else {
        SOCKADDR_INET_ tmp_src; fill_ippath_src(&tmp_src, *out, fam);
        memcpy(src, fam == AF_INET ? tmp_src.u.v4.a4 : tmp_src.u.v6.a6, alen);
    }
    IPPATH_ROW_ res = {};
    bool s_ll = fam == AF_INET6 && src[0] == 0xFE && (src[1] & 0xC0) == 0x80;
    put_inet(&res.Source, fam, src, s_ll ? out->index : 0);
    res.Destination = in.Destination;
    res.InterfaceLuid = luid_of(*out);
    res.InterfaceIndex = out->index;
    uint32_t nh_scope = 0;
    if (fam == AF_INET6) {
        if (r.has_gw) {
            bool gw_ll = r.gw[0] == 0xFE && (r.gw[1] & 0xC0) == 0x80;
            nh_scope = gw_ll ? out->index : 0;
        } else {
            nh_scope = in.Destination.u.v6.scope;
        }
    }
    put_inet(&res.CurrentNextHop, fam, r.has_gw ? r.gw : d, nh_scope);
    res.PathMtu = (ULONG)out->mtu;
    res.IsReachable = up(*out) ? 1 : 0;
    res.LinkTransmitSpeed = res.LinkReceiveSpeed = out->speed;
    memcpy(row, &res, sizeof res);
    return NO_ERROR_;
}

/* 4-byte-aligned MIB tables (MIB_IFSTACK_TABLE / MIB_INVERTEDIFSTACK_TABLE) */
struct IFSTACK_ROW_ { DWORD First, Second; };
static_assert(sizeof(IFSTACK_ROW_) == 8 && alignof(IFSTACK_ROW_) == 4, "MIB_IFSTACK_ROW layout");
static DWORD mib_table4(const std::vector<IFSTACK_ROW_> &rows, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return ERR_INVALID_PARAMETER;
    size_t rows_bytes = 0, need = 0;
    if (!tt::checked_mul(rows.size(), sizeof(IFSTACK_ROW_), &rows_bytes) ||
        !tt::checked_add((size_t)4, rows_bytes, &need))
        return ERR_NOT_ENOUGH_MEMORY;
    char *t = (char *)tt_heap_alloc(need, true);
    if (!t) return ERR_NOT_ENOUGH_MEMORY;
    ULONG n = (ULONG)rows.size();
    memcpy(t, &n, 4);
    if (!rows.empty()) memcpy(t + 4, rows.data(), rows_bytes);
    if (!mib_track(t)) { tt_heap_free(t); return ERR_NOT_ENOUGH_MEMORY; }
    if (!tt_poke(out, (void *)t)) { tt_FreeMibTable(t); return ERR_INVALID_PARAMETER; }
    tt_set_last_error(0);
    return NO_ERROR_;
}

static std::vector<IFSTACK_ROW_> build_ifstack()
{
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
    std::set<unsigned> local_idx, has_higher;
    for (const ifc &i : list) local_idx.insert(i.index);
    std::vector<IFSTACK_ROW_> rows;
    for (const ifc &i : list) {
        tt::KeepErrno keep_errno;
        std::string lk = sysfs(i.name, "iflink");
        unsigned lower = lk.empty() ? 0 : (unsigned)strtoul(lk.c_str(), nullptr, 10);
        if (lower && lower != i.index && local_idx.count(lower)) {
            rows.push_back({ i.index, lower });
            has_higher.insert(lower);
        } else {
            rows.push_back({ i.index, 0 });
        }
    }
    for (const ifc &i : list)
        if (!has_higher.count(i.index)) rows.push_back({ 0, i.index });
    return rows;
}

static WINAPI DWORD tt_GetIfStackTable(void **table)
{
    if (!table || !tt_mem_writable(table, sizeof *table)) return ERR_INVALID_PARAMETER;
    std::vector<IFSTACK_ROW_> rows = build_ifstack();
    std::sort(rows.begin(), rows.end(), [](const IFSTACK_ROW_ &a, const IFSTACK_ROW_ &b) {
        return a.First != b.First ? a.First < b.First : a.Second < b.Second;
    });
    return mib_table4(rows, table);
}

static WINAPI DWORD tt_GetInvertedIfStackTable(void **table)
{
    if (!table || !tt_mem_writable(table, sizeof *table)) return ERR_INVALID_PARAMETER;
    std::vector<IFSTACK_ROW_> rows = build_ifstack();
    for (IFSTACK_ROW_ &r : rows) std::swap(r.First, r.Second);
    std::sort(rows.begin(), rows.end(), [](const IFSTACK_ROW_ &a, const IFSTACK_ROW_ &b) {
        return a.First != b.First ? a.First < b.First : a.Second < b.Second;
    });
    return mib_table4(rows, table);
}

struct MCASTROW {
    SOCKADDR_INET_ Address;
    DWORD InterfaceIndex;
    ULONG64 InterfaceLuid;
    ULONG ScopeId;
};
static_assert(sizeof(MCASTROW) == 48 && alignof(MCASTROW) == 8 &&
              offsetof(MCASTROW, InterfaceIndex) == 28 && offsetof(MCASTROW, InterfaceLuid) == 32 &&
              offsetof(MCASTROW, ScopeId) == 40, "MIB_MULTICASTIPADDRESS_ROW layout");

static std::vector<MCASTROW> list_multicast(ULONG family, const std::vector<ifc> &list)
{
    tt::KeepErrno keep_errno;
    std::vector<MCASTROW> rows;
    if (family_ok(family, AF_INET)) {
        if (FILE *f = tt_proc_table_open("/proc/net/igmp", 0)) {
            std::string line;
            unsigned cur_idx = 0;
            if (tt_getline_str(f, line)) {
                while (tt_getline_str(f, line)) {
                    if (!line.empty() && !isspace((unsigned char)line[0])) {
                        unsigned idx = 0;
                        if (sscanf(line.c_str(), "%u", &idx) == 1) cur_idx = idx;
                    } else if (cur_idx) {
                        char hex[32];
                        if (sscanf(line.c_str(), " %31s", hex) == 1 && strlen(hex) == 8) {
                            char *e = nullptr;
                            uint32_t addr = (uint32_t)strtoul(hex, &e, 16);
                            if (e && *e == 0) {
                                const ifc *i = nullptr;
                                for (const ifc &x : list) if (x.index == cur_idx) { i = &x; break; }
                                if (i) {
                                    MCASTROW w = {};
                                    put_inet(&w.Address, AF_INET, (const uint8_t *)&addr, 0);
                                    w.InterfaceIndex = i->index;
                                    w.InterfaceLuid = luid_of(*i);
                                    rows.push_back(w);
                                }
                            }
                        }
                    }
                }
            }
            fclose(f);
        }
    }
    if (family_ok(family, AF_INET6)) {
        if (FILE *f = tt_proc_table_open("/proc/net/igmp6", 7)) {
            std::string line;
            while (tt_getline_str(f, line)) {
                unsigned idx; char name[64], hex[40];
                if (sscanf(line.c_str(), "%u %63s %39s", &idx, name, hex) != 3 || strlen(hex) != 32) continue;
                uint8_t a[16];
                for (int k = 0; k < 16; k++) { unsigned v = 0; sscanf(hex + 2 * k, "%2x", &v); a[k] = (uint8_t)v; }
                const ifc *i = nullptr;
                for (const ifc &x : list) if (x.index == idx) { i = &x; break; }
                if (i) {
                    MCASTROW w = {};
                    uint8_t scope = a[1] & 0x0F;
                    uint32_t sid = (scope == 1 || scope == 2) ? i->index : 0;
                    put_inet(&w.Address, AF_INET6, a, sid);
                    w.InterfaceIndex = i->index;
                    w.InterfaceLuid = luid_of(*i);
                    w.ScopeId = sid;
                    rows.push_back(w);
                }
            }
            fclose(f);
        }
    }
    return rows;
}

static WINAPI DWORD tt_GetMulticastIpAddressTable(ULONG family, void **table)
{
    if (!table || !tt_mem_writable(table, sizeof *table) || !family_arg(family)) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
    std::vector<MCASTROW> rows = list_multicast(family, list);
    return mib_table(rows, table);
}

static WINAPI DWORD tt_GetMulticastIpAddressEntry(MCASTROW *row)
{
    if (!row || !tt_mem_readable(row, sizeof *row) || !tt_mem_writable(row, sizeof *row)) return ERR_INVALID_PARAMETER;
    MCASTROW in;
    if (!tt_peek_copy(&in, row, sizeof in)) return ERR_INVALID_PARAMETER;
    int fam = in.Address.family == AF_INET ? AF_INET : in.Address.family == WS_AF_INET6 ? AF_INET6 : 0;
    if (!fam) return ERR_INVALID_PARAMETER;
    if (!in.InterfaceLuid && !in.InterfaceIndex) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *want = nullptr;
    if (!find_if(list, in.InterfaceLuid, in.InterfaceIndex, &want)) return ERR_FILE_NOT_FOUND;
    size_t alen = fam == AF_INET ? 4 : 16;
    const uint8_t *want_addr = fam == AF_INET ? in.Address.u.v4.a4 : in.Address.u.v6.a6;
    for (const MCASTROW &m : list_multicast(fam == AF_INET ? AF_INET : WS_AF_INET6, list)) {
        if (m.InterfaceIndex != want->index) continue;
        const uint8_t *ma = fam == AF_INET ? m.Address.u.v4.a4 : m.Address.u.v6.a6;
        if (!memcmp(ma, want_addr, alen)) return tt_poke_copy(row, &m, sizeof m) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
    }
    return ERR_NOT_FOUND;
}

/* GetAdapterOrderMap: allocated via LocalAlloc per MSDN (freed with LocalFree) */
static WINAPI void *tt_GetAdapterOrderMap(void)
{
    auto all_sp = interfaces_shared();
    const std::vector<ifc> &all = *all_sp;
    std::vector<const ifc *> list;
    list.reserve(all.size());
    for (const ifc &i : all) if (i.iftype != 24) list.push_back(&i);
    size_t slots = list.empty() ? 1 : list.size();
    ULONG *map = (ULONG *)tt_LocalAlloc(0x0040 /* LMEM_FIXED | LMEM_ZEROINIT */, (1 + slots) * sizeof(ULONG));
    if (!map) return nullptr;
    map[0] = (ULONG)list.size();
    for (size_t k = 0; k < list.size(); k++) map[1 + k] = list[k]->index;
    return map;
}

static const char *ip_error_text(DWORD code)
{
    switch (code) {
    case 0:     return "No error";
    case 11001: return "The reply buffer was too small.";
    case 11002: return "The destination network was unreachable.";
    case 11003: return "The destination host was unreachable.";
    case 11004: return "The destination protocol was unreachable.";
    case 11005: return "The destination port was unreachable.";
    case 11006: return "Insufficient IP resources were available.";
    case 11007: return "A bad IP option was specified.";
    case 11008: return "A hardware error occurred.";
    case 11009: return "The packet was too big.";
    case 11010: return "The request timed out.";
    case 11011: return "A bad request.";
    case 11012: return "A bad route.";
    case 11013: return "The time to live (TTL) expired in transit.";
    case 11014: return "The time to live expired during fragment reassembly.";
    case 11015: return "A parameter problem.";
    case 11016: return "Datagrams are arriving too fast to be processed and datagrams may have been discarded.";
    case 11017: return "An IP option was too big.";
    case 11018: return "A bad destination.";
    case 11019: return "The IP address was deleted.";
    case 11020: return "A spec MTU change.";
    case 11021: return "An MTU change.";
    case 11022: return "The IP stack was unloaded.";
    case 11023: return "An IP address was added.";
    case 11024: return "Media connected.";
    case 11025: return "Media disconnected.";
    case 11026: return "Adapter bound.";
    case 11027: return "Adapter unbound.";
    case 11028: return "The device does not exist.";
    case 11029: return "A duplicate IP address was detected.";
    case 11030: return "The interface metric changed.";
    case 11031: return "Security filter reconfigured.";
    case 11032: return "Negotiating IPsec.";
    case 11033: return "Interface wake-on-LAN capability changed.";
    case 11034: return "Duplicate IP address.";
    case 11035: return "No further sends.";
    case 11040: return "Destination unreachable.";
    case 11041: return "Time exceeded.";
    case 11042: return "Bad IPv6 header.";
    case 11043: return "Unrecognized IPv6 next header.";
    case 11044: return "ICMP error.";
    case 11045: return "Destination scope mismatch.";
    case 11050: return "General failure.";
    case 11255: return "Operation pending.";
    default:    return nullptr;
    }
}

/* MSDN: _Out_writes_opt_(*Size + 1) PWSTR Buffer — *Size is the length in WCHARs excluding the NUL on both input and output */
static WINAPI DWORD tt_GetIpErrorString(DWORD code, WCHAR *buf, DWORD *size)
{
    DWORD cap = 0;
    if (!size || !tt_probe_peek_copy(&cap, size, sizeof cap)) return ERR_INVALID_PARAMETER;
    const char *msg = ip_error_text(code);
    if (!msg) return ERR_NOT_FOUND;
    DWORD len = (DWORD)strlen(msg);
    if (!buf || cap < len) {
        if (!tt_probe_poke_copy(size, &len, sizeof len)) return ERR_INVALID_PARAMETER;
        return ERR_INSUFFICIENT_BUFFER;
    }
    std::vector<WCHAR> wtmp;
    if (!tt::try_vec_grow(wtmp, (size_t)len + 1u)) return ERR_NOT_ENOUGH_MEMORY;
    wtmp.resize((size_t)len + 1u);
    tt_utf8_to_utf16(msg, -1, wtmp.data(), (int)(len + 1u));
    if (!tt_probe_poke_copy(buf, wtmp.data(), ((size_t)len + 1u) * sizeof(WCHAR)) ||
        !tt_probe_poke_copy(size, &len, sizeof len))
        return ERR_INVALID_PARAMETER;
    return NO_ERROR_;
}

static WINAPI DWORD tt_NotifyStableUnicastIpAddressTable(ULONG family, void **table, void *cb, void *ctx, HANDLE *handle)
{
    (void)ctx;
    if (!table || !family_arg(family)) return ERR_INVALID_PARAMETER;
    if (cb && !handle) return ERR_INVALID_PARAMETER;
    HANDLE zero_h = nullptr;
    if (handle && !tt_probe_poke_copy(handle, &zero_h, sizeof zero_h)) return ERR_INVALID_PARAMETER;
    return tt_GetUnicastIpAddressTable(family, table);
}

namespace {
pthread_mutex_t session_comp_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<ULONG, DWORD> session_compartments;
} // namespace

static WINAPI DWORD tt_GetSessionCompartmentId(ULONG session_id)
{
    tt::ScopedLock l(session_comp_lock);
    auto it = session_compartments.find(session_id);
    return it != session_compartments.end() ? it->second : 1u /* NET_IF_COMPARTMENT_ID_PRIMARY */;
}

static WINAPI DWORD tt_SetSessionCompartmentId(ULONG session_id, DWORD compartment_id)
{
    if (compartment_id == 0) return ERR_INVALID_PARAMETER;
    if (compartment_id != 1) return ERR_NOT_FOUND;
    tt::SysvScopedLock l(session_comp_lock);
    session_compartments.erase(session_id);
    return NO_ERROR_;
}

static pthread_mutex_t g_iphlp_extra_lock = PTHREAD_MUTEX_INITIALIZER;
static USHORT g_teredo_port = 0;
static std::vector<FWDROW> g_block_routes;
static bool g_pf_log_active = false;
static HANDLE g_pf_log_event = nullptr;
static BYTE *g_pf_log_buf = nullptr;
static DWORD g_pf_log_sz = 0;
static DWORD g_pf_log_thresh = 0;
static DWORD g_pf_log_entries = 0;

static WINAPI DWORD tt_GetTeredoPort(USHORT *port)
{
    if (!port || !tt_mem_writable(port, sizeof(USHORT))) return ERR_INVALID_PARAMETER;
    const USHORT p = __atomic_load_n(&g_teredo_port, __ATOMIC_RELAXED);
    *port = p;   /* 0: MIB_INVALID_TEREDO_PORT_NUMBER */
    if (p) return NO_ERROR_;
    return 21;   /* ERROR_NOT_READY: Teredo client is not active */
}

static WINAPI DWORD tt_GetNetworkInformation(const IP_GUID *net_guid, DWORD *compartment_id, ULONG *site_id, WCHAR *name, ULONG len)
{
    IP_GUID req = {};
    if (!net_guid || !compartment_id || !site_id || !tt_probe_peek_copy(&req, net_guid, sizeof req))
        return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
    for (const ifc &i : list) {
        IP_GUID ng = guid_of(i.name + "/network");
        if (!memcmp(&ng, &req, 16)) {
            DWORD comp = 1;
            ULONG site = 0;
            if (!tt_probe_poke_copy(compartment_id, &comp, sizeof comp) ||
                !tt_probe_poke_copy(site_id, &site, sizeof site))
                return ERR_INVALID_PARAMETER;
            if (name) {
                int need = tt_utf8_to_utf16(i.name.c_str(), -1, nullptr, 0);
                if (need < 1 || len < (ULONG)need) return ERR_INSUFFICIENT_BUFFER;
                std::vector<WCHAR> wtmp;
                if (!tt::try_vec_grow(wtmp, (size_t)need)) return ERR_NOT_ENOUGH_MEMORY;
                wtmp.resize((size_t)need);
                tt_utf8_to_utf16(i.name.c_str(), -1, wtmp.data(), need);
                if (!tt_probe_poke_copy(name, wtmp.data(), (size_t)need * sizeof(WCHAR)))
                    return ERR_INVALID_PARAMETER;
            }
            return NO_ERROR_;
        }
    }
    return ERR_NOT_FOUND;
}

namespace tt_net {
DWORD nsi_request_change(uint32_t mod_tag, uint32_t table, void *ovr_p, HANDLE *handle)
{
    start_monitor();
    if (!ovr_p) {
        uint32_t g = __atomic_load_n(&note_gen_word, __ATOMIC_ACQUIRE);
        while (__atomic_load_n(&note_gen_word, __ATOMIC_ACQUIRE) == g && !tt_process_only_exiter()) {
            tt_known_wait kw;
            tt::KeepErrno keep_errno;
            syscall(SYS_futex, &note_gen_word, FUTEX_WAIT_PRIVATE, g, nullptr, nullptr, 0);
        }
        return NO_ERROR_;
    }
    OV_ *ov = (OV_ *)ovr_p;
    HANDLE ev = *(HANDLE volatile *)&ov->hEvent;   /* a bad pointer faults here, not under the lock (fatal) */
    OV_ start = {}; start.hEvent = ev;
    {
        tt::SysvScopedLock l(note_lock);
        for (const nsi_waiter &w : nsi_waiters)
            if (w.ov == ov) return ERR_INVALID_PARAMETER;
        if (!tt::try_vec_grow(nsi_waiters, nsi_waiters.size() + 1)) return ERR_NOT_ENOUGH_MEMORY;
        tt_overlapped_start(&start);
        tt_ov_store(ov, 0x103, 0);
        __atomic_add_fetch(&ip_waiters_active, 1u, __ATOMIC_SEQ_CST);
        nsi_waiters.push_back({ mod_tag, table, ov, tt_issuer() });
    }
    if (handle) (void)tt_poke(handle, notify_handle());
    return ERR_IO_PENDING;
}

DWORD nsi_cancel_change(void *ovr_p)
{
    if (!ovr_p) return ERR_NOT_FOUND;
    OV_ *ov = (OV_ *)ovr_p;
    {
        tt::SysvScopedLock l(note_lock);
        bool found = false;
        for (size_t k = 0; k < nsi_waiters.size(); k++) {
            if (nsi_waiters[k].ov == ov) {
                nsi_waiters.erase(nsi_waiters.begin() + (long)k);
                found = true;
                break;
            }
        }
        if (!found) {
            if (!iphlp_shutting_down())
                nsi_completing.wait(&note_cond, &note_lock);
            return ERR_NOT_FOUND;
        }
        nsi_completing.begin();
    }
    tt_overlapped_complete(nullptr, ov, 0xC0000120 /* STATUS_CANCELLED */, 0, false);
    {
        tt::SysvScopedLock l(note_lock);
        nsi_completing.end(&note_cond);
        __atomic_sub_fetch(&ip_waiters_active, 1u, __ATOMIC_RELEASE);
    }
    return NO_ERROR_;
}
} // namespace tt_net

/* ------------------------------------------------------------------ Topic 427: Port Reservations & IP Helper v2 APIs */

namespace {
struct port_reservation {
    uint64_t token;
    uint16_t start_host;
    uint16_t count;
    uint32_t pad;
};
pthread_mutex_t port_res_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<port_reservation> tcp_port_res;
std::vector<port_reservation> udp_port_res;
uint64_t next_port_res_token = 0x5052455300000001ULL;

DWORD create_port_res(std::vector<port_reservation> &tbl, USHORT start_net, USHORT count, ULONG64 *token_out)
{
    if (!token_out || !tt_mem_writable(token_out, sizeof *token_out)) return ERR_INVALID_PARAMETER;
    uint32_t start = ntohs(start_net);
    if (start == 0 || count == 0 || start + (uint32_t)count > 65536u) return ERR_INVALID_PARAMETER;
    uint32_t end = start + (uint32_t)count;
    tt::SysvScopedLock l(port_res_lock);
    for (const port_reservation &r : tbl) {
        uint32_t re = (uint32_t)r.start_host + (uint32_t)r.count;
        if (start < re && (uint32_t)r.start_host < end) return 183 /* ERROR_ALREADY_EXISTS */;
    }
    if (!tt::try_vec_grow(tbl, tbl.size() + 1)) return ERR_NOT_ENOUGH_MEMORY;
    uint64_t tok = next_port_res_token++;
    tbl.push_back({ tok, (uint16_t)start, count, 0 });
    l.unlock();
    memcpy(token_out, &tok, sizeof tok);
    return NO_ERROR_;
}

DWORD lookup_port_res(const std::vector<port_reservation> &tbl, USHORT start_net, USHORT count, ULONG64 *token_out)
{
    if (!token_out || !tt_mem_writable(token_out, sizeof *token_out)) return ERR_INVALID_PARAMETER;
    uint32_t start = ntohs(start_net);
    if (start == 0 || count == 0 || start + (uint32_t)count > 65536u) return ERR_INVALID_PARAMETER;
    uint64_t tok = 0;
    {
        tt::ScopedLock l(port_res_lock);
        for (const port_reservation &r : tbl)
            if (r.start_host == (uint16_t)start && r.count == count) { tok = r.token; break; }
    }
    memcpy(token_out, &tok, sizeof tok);
    return tok ? NO_ERROR_ : ERR_NOT_FOUND;
}

WINAPI DWORD delete_port_res(std::vector<port_reservation> &tbl, USHORT start_net, USHORT count)
{
    uint32_t start = ntohs(start_net);
    if (start == 0 || count == 0 || start + (uint32_t)count > 65536u) return ERR_INVALID_PARAMETER;
    tt::SysvScopedLock l(port_res_lock);
    for (size_t i = 0; i < tbl.size(); i++) {
        if (tbl[i].start_host == (uint16_t)start && tbl[i].count == count) {
            tbl.erase(tbl.begin() + (long)i);
            return NO_ERROR_;
        }
    }
    return ERR_NOT_FOUND;
}

DWORD validate_anycast_row(const ANYROW *row)
{
    if (!row || !tt_mem_readable(row, sizeof *row)) return ERR_INVALID_PARAMETER;
    ANYROW in; memcpy(&in, row, sizeof in);
    int fam = in.Address.family == AF_INET ? AF_INET : in.Address.family == WS_AF_INET6 ? AF_INET6 : 0;
    if (!fam || (!in.InterfaceLuid && !in.InterfaceIndex)) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *want = nullptr;
    if (!find_if(list, in.InterfaceLuid, in.InterfaceIndex, &want)) return ERR_FILE_NOT_FOUND;
    return ERR_ACCESS_DENIED;
}

DWORD validate_unicast_row(const UNIROW *row)
{
    if (!row || !tt_mem_readable(row, sizeof *row)) return ERR_INVALID_PARAMETER;
    UNIROW in; memcpy(&in, row, sizeof in);
    int fam = in.Address.family == AF_INET ? AF_INET : in.Address.family == WS_AF_INET6 ? AF_INET6 : 0;
    if (!fam || (!in.InterfaceLuid && !in.InterfaceIndex)) return ERR_INVALID_PARAMETER;
    if (in.OnLinkPrefixLength != 0xFF && in.OnLinkPrefixLength > (fam == AF_INET ? 32 : 128)) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *want = nullptr;
    if (!find_if(list, in.InterfaceLuid, in.InterfaceIndex, &want)) return ERR_FILE_NOT_FOUND;
    return ERR_ACCESS_DENIED;
}

DWORD validate_fwd2_row(const IPFORWARD_ROW2 *row)
{
    if (!row || !tt_mem_readable(row, sizeof *row)) return ERR_INVALID_PARAMETER;
    IPFORWARD_ROW2 in; memcpy(&in, row, sizeof in);
    int fam = in.DestinationPrefix.family == AF_INET ? AF_INET : in.DestinationPrefix.family == WS_AF_INET6 ? AF_INET6 : 0;
    if (!fam) return ERR_INVALID_PARAMETER;
    if (in.NextHop.family && in.NextHop.family != in.DestinationPrefix.family) return ERR_INVALID_PARAMETER;
    if (in.PrefixLength > (fam == AF_INET ? 32 : 128)) return ERR_INVALID_PARAMETER;
    if (!in.InterfaceLuid && !in.InterfaceIndex) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *want = nullptr;
    if (!find_if(list, in.InterfaceLuid, in.InterfaceIndex, &want)) return ERR_NOT_FOUND;
    return ERR_ACCESS_DENIED;
}

DWORD validate_net2_row(const NETROW2 *row)
{
    if (!row || !tt_mem_readable(row, sizeof *row)) return ERR_INVALID_PARAMETER;
    NETROW2 in; memcpy(&in, row, sizeof in);
    int fam = in.Address.family == AF_INET ? AF_INET : in.Address.family == WS_AF_INET6 ? AF_INET6 : 0;
    if (!fam || in.PhysicalAddressLength > 32 || (!in.InterfaceLuid && !in.InterfaceIndex)) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *want = nullptr;
    if (!find_if(list, in.InterfaceLuid, in.InterfaceIndex, &want)) return ERR_FILE_NOT_FOUND;
    return ERR_ACCESS_DENIED;
}

bool local_addr_matches_if(const ifc &i, int fam, const uint8_t *addr)
{
    if (fam == AF_INET) {
        if (i.iftype == 24 && addr[0] == 127) return true;
        for (const uaddr &u : i.v4)
            if (u.a.ss_family == AF_INET && !memcmp(&((const sockaddr_in *)&u.a)->sin_addr, addr, 4)) return true;
    } else {
        static const uint8_t lo6[16] = { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1 };
        if (i.iftype == 24 && !memcmp(addr, lo6, 16)) return true;
        for (const uaddr &u : i.v6)
            if (u.a.ss_family == AF_INET6 && !memcmp(&((const sockaddr_in6 *)&u.a)->sin6_addr, addr, 16)) return true;
    }
    return false;
}

/* Validate optional remote server name: NULL, empty, ".", "localhost", "127.0.0.1", or local hostname -> local. */
WINAPI DWORD check_remote_server(const WCHAR *server)
{
    if (!server) return NO_ERROR_;
    std::u16string u16;
    bool oom = false;
    if (!tt_peek_guest_wstr(server, u16, false, &oom)) return oom ? ERROR_NOT_ENOUGH_MEMORY : ERR_INVALID_PARAMETER;
    if (u16.empty()) return NO_ERROR_;
    tt::U8 u8((const WCHAR *)u16.c_str());
    if (!u8.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
    const char *s = u8.c_str();
    while (*s == '\\') s++;
    if (!*s || !strcmp(s, ".") || !strcasecmp(s, "localhost") || !strcmp(s, "127.0.0.1") || !strcmp(s, "::1"))
        return NO_ERROR_;
    std::string host = tt_fp::dns_host_name();
    if (!host.empty() && !strcasecmp(s, host.c_str())) return NO_ERROR_;
    return 1722 /* RPC_S_SERVER_UNAVAILABLE */;
}

struct IP_INTERFACE_NAME_INFO_ {
    ULONG Index;
    ULONG MediaType;
    UCHAR ConnectionType;
    UCHAR AccessType;
    IP_GUID DeviceGuid;
    IP_GUID InterfaceGuid;
};
static_assert(sizeof(IP_INTERFACE_NAME_INFO_) == 44 &&
              offsetof(IP_INTERFACE_NAME_INFO_, DeviceGuid) == 12 &&
              offsetof(IP_INTERFACE_NAME_INFO_, InterfaceGuid) == 28,
              "IP_INTERFACE_NAME_INFO layout");
} // namespace

static WINAPI ULONG tt_CreatePersistentTcpPortReservation(USHORT start, USHORT count, ULONG64 *token)
{ return create_port_res(tcp_port_res, start, count, token); }
static WINAPI ULONG tt_DeletePersistentTcpPortReservation(USHORT start, USHORT count)
{ return delete_port_res(tcp_port_res, start, count); }
static WINAPI ULONG tt_LookupPersistentTcpPortReservation(USHORT start, USHORT count, ULONG64 *token)
{ return lookup_port_res(tcp_port_res, start, count, token); }
static WINAPI ULONG tt_CreatePersistentUdpPortReservation(USHORT start, USHORT count, ULONG64 *token)
{ return create_port_res(udp_port_res, start, count, token); }
static WINAPI ULONG tt_DeletePersistentUdpPortReservation(USHORT start, USHORT count)
{ return delete_port_res(udp_port_res, start, count); }
static WINAPI ULONG tt_LookupPersistentUdpPortReservation(USHORT start, USHORT count, ULONG64 *token)
{ return lookup_port_res(udp_port_res, start, count, token); }

static WINAPI DWORD tt_CreateAnycastIpAddressEntry(const ANYROW *row) { return validate_anycast_row(row); }
static WINAPI DWORD tt_DeleteAnycastIpAddressEntry(const ANYROW *row) { return validate_anycast_row(row); }
static WINAPI DWORD tt_CreateUnicastIpAddressEntry(const UNIROW *row) { return validate_unicast_row(row); }
static WINAPI DWORD tt_DeleteUnicastIpAddressEntry(const UNIROW *row) { return validate_unicast_row(row); }
static WINAPI DWORD tt_SetUnicastIpAddressEntry(const UNIROW *row) { return validate_unicast_row(row); }
static WINAPI DWORD tt_CreateIpForwardEntry2(const IPFORWARD_ROW2 *row) { return validate_fwd2_row(row); }
static WINAPI DWORD tt_DeleteIpForwardEntry2(const IPFORWARD_ROW2 *row) { return validate_fwd2_row(row); }
static WINAPI DWORD tt_SetIpForwardEntry2(const IPFORWARD_ROW2 *row) { return validate_fwd2_row(row); }
static WINAPI DWORD tt_CreateIpNetEntry2(const NETROW2 *row) { return validate_net2_row(row); }
static WINAPI DWORD tt_DeleteIpNetEntry2(const NETROW2 *row) { return validate_net2_row(row); }
static WINAPI DWORD tt_SetIpNetEntry2(NETROW2 *row) { return validate_net2_row(row); }

static WINAPI DWORD tt_FlushIpNetTable2(USHORT family, DWORD if_index)
{
    if (!family_arg(family)) return ERR_INVALID_PARAMETER;
    if (if_index != 0) {
        auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *want = nullptr;
        if (!find_if(list, 0, if_index, &want)) return ERR_FILE_NOT_FOUND;
    }
    return ERR_ACCESS_DENIED;
}

static WINAPI DWORD tt_FlushIpPathTable(USHORT family)
{
    if (!family_arg(family)) return ERR_INVALID_PARAMETER;
    return ERR_ACCESS_DENIED;
}

static WINAPI DWORD tt_ResolveIpNetEntry2(NETROW2 *row, const SOCKADDR_INET_ *src)
{
    if (!row || !tt_mem_readable(row, sizeof *row) || !tt_mem_writable(row, sizeof *row)) return ERR_INVALID_PARAMETER;
    if (src && !tt_mem_readable(src, sizeof *src)) return ERR_INVALID_PARAMETER;
    NETROW2 in; memcpy(&in, row, sizeof in);
    int fam = in.Address.family == AF_INET ? AF_INET : in.Address.family == WS_AF_INET6 ? AF_INET6 : 0;
    if (!fam) return ERR_INVALID_PARAMETER;
    size_t alen = (fam == AF_INET) ? 4 : 16;
    SOCKADDR_INET_ src_in = {};
    const uint8_t *src_bytes = nullptr;
    if (src) {
        memcpy(&src_in, src, sizeof src_in);
        if (src_in.family && src_in.family != in.Address.family) return ERR_INVALID_PARAMETER;
        if (src_in.family) {
            static const uint8_t zero[16] = {};
            const uint8_t *sb = (fam == AF_INET) ? src_in.u.v4.a4 : src_in.u.v6.a6;
            if (memcmp(sb, zero, alen)) src_bytes = sb;
        }
    }
    const uint8_t *want_addr = (fam == AF_INET) ? in.Address.u.v4.a4 : in.Address.u.v6.a6;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *want = nullptr;
    if (in.InterfaceLuid || in.InterfaceIndex) {
        if (!find_if(list, in.InterfaceLuid, in.InterfaceIndex, &want)) return ERR_FILE_NOT_FOUND;
    } else {
        unsigned scope = (fam == AF_INET6) ? in.Address.u.v6.scope : 0;
        route_info ri = route_get(fam, want_addr, src_bytes, scope, false);
        if (!ri.ok || !find_if(list, 0, ri.oif, &want)) return ERR_NOT_FOUND;
    }
    if (local_addr_matches_if(*want, fam, want_addr)) {
        NETROW2 out = {};
        out.Address = in.Address;
        out.InterfaceIndex = want->index;
        out.InterfaceLuid = luid_of(*want);
        out.PhysicalAddressLength = (ULONG)want->maclen;
        if (want->maclen > 0) memcpy(out.PhysicalAddress, want->mac, (size_t)want->maclen);
        out.State = 5 /* NlnsReachable */;
        memcpy(row, &out, sizeof out);
        return NO_ERROR_;
    }
    for (const neigh_row &nr : list_neighbors(fam)) {
        if (nr.ifindex == want->index && !memcmp(nr.addr, want_addr, alen)) {
            NETROW2 out;
            fill_netrow2(&out, *want, nr);
            memcpy(row, &out, sizeof out);
            return NO_ERROR_;
        }
    }
    return ERR_NOT_FOUND;
}

static WINAPI ULONG tt_ResolveNeighbor(const sockaddr *net_addr, void *phys_addr, ULONG *phys_len)
{
    if (!net_addr || !phys_len || !tt_mem_readable(net_addr, 2) || !tt_mem_writable(phys_len, sizeof *phys_len))
        return ERR_INVALID_PARAMETER;
    uint16_t af = 0; memcpy(&af, net_addr, 2);
    int fam = (af == AF_INET) ? AF_INET : (af == WS_AF_INET6) ? AF_INET6 : 0;
    if (!fam) return ERR_INVALID_PARAMETER;
    size_t sa_sz = (fam == AF_INET) ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
    if (!tt_mem_readable(net_addr, sa_sz)) return ERR_INVALID_PARAMETER;
    uint8_t want_addr[16] = {};
    size_t alen = (fam == AF_INET) ? 4 : 16;
    if (fam == AF_INET) {
        sockaddr_in sa4; memcpy(&sa4, net_addr, sizeof sa4);
        memcpy(want_addr, &sa4.sin_addr, 4);
    } else {
        sockaddr_in6 sa6; memcpy(&sa6, net_addr, sizeof sa6);
        memcpy(want_addr, &sa6.sin6_addr, 16);
    }
    auto deliver_mac = [&](const uint8_t *mac, ULONG len) -> ULONG {
        ULONG have = *phys_len;
        *phys_len = len;
        if (len > 0 && (!phys_addr || have < len)) return ERR_INSUFFICIENT_BUFFER;
        if (len > 0) {
            if (!tt_mem_writable(phys_addr, len)) return ERR_INVALID_PARAMETER;
            memcpy(phys_addr, mac, len);
        }
        return NO_ERROR_;
    };
    for (const neigh_row &nr : list_neighbors(fam)) {
        if (!memcmp(nr.addr, want_addr, alen)) {
            ULONG mlen = nr.phys_len > 32 ? 32 : nr.phys_len;
            return deliver_mac(nr.phys, mlen);
        }
    }
    for (auto list_sp = interfaces_shared(); const ifc &i : *list_sp) {
        if (local_addr_matches_if(i, fam, want_addr))
            return deliver_mac(i.mac, (ULONG)i.maclen);
    }
    return ERR_NOT_FOUND;
}

static WINAPI DWORD tt_SetIpInterfaceEntry(IPIFROW *row)
{
    if (!row || !tt_mem_readable(row, sizeof *row)) return ERR_INVALID_PARAMETER;
    IPIFROW in; memcpy(&in, row, sizeof in);
    int fam = in.Family == AF_INET ? AF_INET : in.Family == WS_AF_INET6 ? AF_INET6 : 0;
    if (!fam || (!in.InterfaceLuid && !in.InterfaceIndex)) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp; const ifc *want = nullptr;
    if (!find_if(list, in.InterfaceLuid, in.InterfaceIndex, &want)) return ERR_NOT_FOUND;
    return ERR_ACCESS_DENIED;
}

static WINAPI TT_NOSP ULONG tt_SetIpStatisticsEx(IPSTATS_ *st, ULONG family)
{
    if (!st || !tt_mem_readable(st, sizeof *st)) return ERR_INVALID_PARAMETER;
    if (family != AF_INET && family != WS_AF_INET6) return ERR_INVALID_PARAMETER;
    IPSTATS_ in; memcpy(&in, st, sizeof in);
    if (in.DefaultTTL != 0xFFFFFFFFu && (in.DefaultTTL == 0 || in.DefaultTTL > 255)) return ERR_INVALID_PARAMETER;
    return ERR_ACCESS_DENIED;
}

static WINAPI DWORD tt_SetNetworkInformation(const IP_GUID *net_guid, DWORD compartment_id, const WCHAR *name)
{
    if (!net_guid || !tt_mem_readable(net_guid, sizeof *net_guid)) return ERR_INVALID_PARAMETER;
    if (compartment_id == 0) return ERR_INVALID_PARAMETER;
    if (name && !tt_peek_len(name, nullptr)) return ERR_INVALID_PARAMETER;
    if (compartment_id != 1) return ERR_NOT_FOUND;
    IP_GUID want; memcpy(&want, net_guid, sizeof want);
    for (auto list_sp = interfaces_shared(); const ifc &i : *list_sp) {
        IP_GUID ng = guid_of(i.name + "/network");
        if (!memcmp(&ng, &want, 16)) return ERR_ACCESS_DENIED;
    }
    return ERR_NOT_FOUND;
}

static WINAPI DWORD tt_DisableMediaSense(HANDLE *pHandle, OV_ *pOverlapped)
{
    if (!pHandle || !pOverlapped || !tt_mem_writable(pHandle, sizeof *pHandle) || !tt_mem_readable(pOverlapped, sizeof *pOverlapped))
        return ERR_INVALID_PARAMETER;
    *pHandle = nullptr;
    return ERR_ACCESS_DENIED;
}

static WINAPI DWORD tt_RestoreMediaSense(OV_ *pOverlapped, ULONG *lpdwEnableCount)
{
    if (!pOverlapped || !tt_mem_readable(pOverlapped, sizeof *pOverlapped)) return ERR_INVALID_PARAMETER;
    if (lpdwEnableCount) {
        if (!tt_mem_writable(lpdwEnableCount, sizeof *lpdwEnableCount)) return ERR_INVALID_PARAMETER;
        *lpdwEnableCount = 0;
    }
    return ERR_ACCESS_DENIED;
}

static WINAPI DWORD tt_NotifyTeredoPortChange(void *cb, void *ctx, BOOLEAN initial, HANDLE *handle)
{
    if (!cb || !handle || !tt_mem_writable(handle, sizeof *handle)) return ERR_INVALID_PARAMETER;
    return subscribe(3, AF_UNSPEC, cb, ctx, initial, handle);
}

static WINAPI DWORD tt_NhpAllocateAndGetInterfaceInfoFromStack(void **ppTable, DWORD *pdwCount, BOOL bOrder, HANDLE hHeap, DWORD dwFlags)
{
    if (!ppTable || !pdwCount || !hHeap || !tt_mem_writable(ppTable, sizeof *ppTable) || !tt_mem_writable(pdwCount, sizeof *pdwCount))
        return ERR_INVALID_PARAMETER;
    auto halloc = (void *(WINAPI *)(HANDLE, DWORD, SIZE_T))tt_cached_builtin(&g_k32_halloc, "kernel32", "HeapAlloc");
    auto hfree = (BOOL (WINAPI *)(HANDLE, DWORD, void *))tt_cached_builtin(&g_k32_hfree, "kernel32", "HeapFree");
    if (!halloc) return ERR_NOT_ENOUGH_MEMORY;
    if (!tt_poke(ppTable, (void *)nullptr) || !tt_poke(pdwCount, (DWORD)0)) return ERR_INVALID_PARAMETER;
    auto all_sp = interfaces_shared();
    const std::vector<ifc> &all = *all_sp;
    std::vector<const ifc *> list;
    list.reserve(all.size());
    for (const ifc &i : all) list.push_back(&i);
    if (bOrder) {
        std::sort(list.begin(), list.end(), [](const ifc *a, const ifc *b) { return a->index < b->index; });
    }
    size_t bytes = 0;
    if (!tt::checked_mul(list.size(), sizeof(IP_INTERFACE_NAME_INFO_), &bytes)) return ERR_NOT_ENOUGH_MEMORY;
    IP_INTERFACE_NAME_INFO_ *buf = (IP_INTERFACE_NAME_INFO_ *)halloc(hHeap, dwFlags, bytes ? bytes : sizeof(IP_INTERFACE_NAME_INFO_));
    if (!buf) return ERR_NOT_ENOUGH_MEMORY;
    if (bytes) memset(buf, 0, bytes);
    for (size_t k = 0; k < list.size(); k++) {
        const ifc &i = *list[k];
        buf[k].Index = i.index;
        buf[k].MediaType = (ULONG)i.iftype;
        buf[k].ConnectionType = 1 /* IF_CONNECTION_DEDICATED */;
        buf[k].AccessType = (UCHAR)(i.iftype == 24 ? 1 /* IF_ACCESS_LOOPBACK */ : 2 /* IF_ACCESS_BROADCAST */);
        IP_GUID g = guid_of(i.name);
        buf[k].DeviceGuid = g;
        buf[k].InterfaceGuid = g;
    }
    DWORD cnt = (DWORD)list.size();
    if (!tt_mem_writable(ppTable, sizeof *ppTable) || !tt_mem_writable(pdwCount, sizeof *pdwCount) ||
        !tt_poke(ppTable, (void *)buf) || !tt_poke(pdwCount, cnt)) {
        (void)tt_poke(ppTable, (void *)nullptr);
        if (hfree) hfree(hHeap, 0, buf);
        return ERR_INVALID_PARAMETER;
    }
    return NO_ERROR_;
}

static WINAPI DWORD tt_AllocateAndGetInterfaceInfoFromStack(void **ppTable, DWORD *pdwCount, BOOL bOrder, HANDLE hHeap, DWORD dwFlags)
{
    return tt_NhpAllocateAndGetInterfaceInfoFromStack(ppTable, pdwCount, bOrder, hHeap, dwFlags);
}

static WINAPI DWORD tt_AllocateAndGetArpEntTableFromStack(void **ppTable, BOOL bOrder, HANDLE hHeap, DWORD dwFlags)
{
    if (!ppTable || !hHeap || !tt_mem_writable(ppTable, sizeof *ppTable)) return ERR_INVALID_PARAMETER;
    return tt_AllocateAndGetIpNetTableFromStack(ppTable, bOrder, hHeap, dwFlags);
}

static WINAPI DWORD tt_ConvertInterfacePhysicalAddressToLuid(const BYTE *phys, DWORD len, ULONG64 *luid)
{
    if (!luid || !tt_mem_writable(luid, sizeof *luid)) return ERR_INVALID_PARAMETER;
    if (len > 32 || !phys) return ERR_INVALID_PARAMETER;
    BYTE phys_snap[32] = {};
    if (len > 0 && !tt_peek_copy(phys_snap, phys, len)) return ERR_INVALID_PARAMETER;
    for (auto list_sp = interfaces_shared(); const ifc &i : *list_sp) {
        if ((DWORD)i.maclen == len && (len == 0 || !memcmp(i.mac, phys_snap, len))) {
            ULONG64 lv = luid_of(i);
            return tt_poke_copy(luid, &lv, sizeof lv) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
        }
    }
    ULONG64 zero = 0;
    if (!tt_poke_copy(luid, &zero, sizeof zero)) return ERR_INVALID_PARAMETER;
    return ERR_NOT_FOUND;
}

static WINAPI DWORD tt_ConvertRemoteInterfaceAliasToLuid(const WCHAR *server, const WCHAR *alias, ULONG64 *luid)
{
    DWORD r = check_remote_server(server);
    if (r) return r;
    std::u16string u16;
    bool oom = false;
    if (!alias || !luid || !tt_peek_guest_wstr(alias, u16, false, &oom) || !tt_mem_writable(luid, sizeof *luid))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERR_INVALID_PARAMETER;
    return convert_interface_alias_to_luid_u16(u16, luid);
}

static WINAPI DWORD tt_ConvertRemoteInterfaceGuidToLuid(const WCHAR *server, const IP_GUID *guid, ULONG64 *luid)
{
    DWORD r = check_remote_server(server);
    if (r) return r;
    if (!guid || !luid || !tt_mem_readable(guid, sizeof *guid) || !tt_mem_writable(luid, sizeof *luid))
        return ERR_INVALID_PARAMETER;
    return tt_ConvertInterfaceGuidToLuid(guid, luid);
}

static WINAPI DWORD tt_ConvertRemoteInterfaceIndexToLuid(const WCHAR *server, DWORD idx, ULONG64 *luid)
{
    DWORD r = check_remote_server(server);
    if (r) return r;
    if (!luid || !tt_mem_writable(luid, sizeof *luid)) return ERR_INVALID_PARAMETER;
    return tt_ConvertInterfaceIndexToLuid(idx, luid);
}

static WINAPI DWORD tt_ConvertRemoteInterfaceLuidToAlias(const WCHAR *server, const ULONG64 *luid, WCHAR *alias, SIZE_T len)
{
    DWORD r = check_remote_server(server);
    if (r) return r;
    return tt_ConvertInterfaceLuidToAlias(luid, alias, len);
}

static WINAPI DWORD tt_ConvertRemoteInterfaceLuidToGuid(const WCHAR *server, const ULONG64 *luid, IP_GUID *guid)
{
    DWORD r = check_remote_server(server);
    if (r) return r;
    if (!luid || !guid || !tt_mem_readable(luid, sizeof *luid) || !tt_mem_writable(guid, sizeof *guid))
        return ERR_INVALID_PARAMETER;
    return tt_ConvertInterfaceLuidToGuid(luid, guid);
}

static WINAPI DWORD tt_ConvertRemoteInterfaceLuidToIndex(const WCHAR *server, const ULONG64 *luid, DWORD *idx)
{
    DWORD r = check_remote_server(server);
    if (r) return r;
    if (!luid || !idx || !tt_mem_readable(luid, sizeof *luid) || !tt_mem_writable(idx, sizeof *idx))
        return ERR_INVALID_PARAMETER;
    return tt_ConvertInterfaceLuidToIndex(luid, idx);
}

/* ================================================================== Remaining iphlpapi exports (+118 -> 298/298) */

static WINAPI DWORD tt_ConvertStringToInterfacePhysicalAddress(const char *str, BYTE *addr)
{
    if (!str || !addr || !tt_mem_writable(addr, 6)) return ERR_INVALID_PARAMETER;
    std::string snap;
    if (tt_peek_cstr_u8(str, snap, 64, false) != TT_PROBE_STR_OK || snap.empty()) return ERR_INVALID_PARAMETER;
    size_t slen = snap.size();
    auto hval = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    BYTE out[6] = {};
    int bi = 0;
    size_t i = 0;
    while (i < slen && bi < 6) {
        if (i + 1 >= slen) return ERR_INVALID_PARAMETER;
        int hi = hval(snap[i]), lo = hval(snap[i + 1]);
        if (hi < 0 || lo < 0) return ERR_INVALID_PARAMETER;
        out[bi++] = (BYTE)((hi << 4) | lo);
        i += 2;
        if (bi < 6 && i < slen && (snap[i] == '-' || snap[i] == ':')) i++;
    }
    if (bi != 6 || i != slen) return ERR_INVALID_PARAMETER;
    if (!tt_poke_copy(addr, out, 6)) return ERR_INVALID_PARAMETER;
    return NO_ERROR_;
}

static WINAPI BOOL tt_NTPTimeToNTFileTime(const ULONG *ntp, uint64_t *ft, DWORD flags)
{
    (void)flags;
    if (!ntp || !ft || !tt_mem_readable(ntp, 8) || !tt_mem_writable(ft, 8)) return FALSE;
    uint32_t secs = ntohl(ntp[0]), frac = ntohl(ntp[1]);
    /* NTP epoch 1900-01-01 -> FILETIME epoch 1601-01-01 = 9435484800 seconds */
    uint64_t t = (9435484800ULL + (uint64_t)secs) * 10000000ULL + (((uint64_t)frac * 10000000ULL) >> 32);
    *ft = t;
    return TRUE;
}

static WINAPI BOOL tt_NTTimeToNTPTime(const uint64_t *ft, ULONG *ntp)
{
    if (!ft || !ntp || !tt_mem_readable(ft, 8) || !tt_mem_writable(ntp, 8)) return FALSE;
    constexpr uint64_t EPOCH_DIFF = 9435484800ULL * 10000000ULL;
    uint64_t t = *ft;
    if (t < EPOCH_DIFF) { ntp[0] = 0; ntp[1] = 0; return TRUE; }
    uint64_t d = t - EPOCH_DIFF;
    ntp[0] = htonl((ULONG)(d / 10000000ULL));
    ntp[1] = htonl((ULONG)(((d % 10000000ULL) << 32) / 10000000ULL));
    return TRUE;
}

static WINAPI DWORD tt_GetOwnerModuleFromPidAndInfo(ULONG pid, uint64_t *info, int cls, void *buf, DWORD *size)
{
    (void)info;
    return owner_module((DWORD)pid, cls, buf, size);
}

static WINAPI DWORD tt_GetPerTcpConnectionStats(const BYTE *row, ULONG ver, BYTE *rw, ULONG rwv, ULONG rws, BYTE *ros, ULONG rosv, ULONG ross)
{
    return tt_GetPerTcpConnectionEStats(row, (int)ver, rw, rwv, rws, ros, rosv, ross, nullptr, 0, 0);
}
static WINAPI DWORD tt_GetPerTcp6ConnectionStats(const BYTE *row, ULONG ver, BYTE *rw, ULONG rwv, ULONG rws, BYTE *ros, ULONG rosv, ULONG ross)
{
    return tt_GetPerTcp6ConnectionEStats(row, (int)ver, rw, rwv, rws, ros, rosv, ross, nullptr, 0, 0);
}
static WINAPI DWORD tt_SetPerTcpConnectionStats(const BYTE *row, ULONG ver, BYTE *rw, ULONG rwv, ULONG rws)
{
    return tt_SetPerTcpConnectionEStats(row, (int)ver, rw, rwv, rws, 0);
}
static WINAPI DWORD tt_SetPerTcp6ConnectionStats(const BYTE *row, ULONG ver, BYTE *rw, ULONG rwv, ULONG rws)
{
    return tt_SetPerTcp6ConnectionEStats(row, (int)ver, rw, rwv, rws, 0);
}

static WINAPI DWORD tt_NhGetGuidFromInterfaceName(const WCHAR *name, IP_GUID *guid, DWORD b_cache, DWORD b_refresh)
{
    (void)b_cache; (void)b_refresh;
    std::u16string wname;
    bool oom = false;
    if (!name || !guid || !tt_peek_guest_wstr(name, wname, false, &oom) || wname.empty() || !tt_mem_writable(guid, sizeof(IP_GUID)))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERR_INVALID_PARAMETER;
    std::string a;
    if (!tt::try_str_reserve(a, wname.size())) return ERROR_NOT_ENOUGH_MEMORY;
    for (char16_t ch : wname) a.push_back((char)(ch & 0x7Fu));
    for (auto list_sp = interfaces_shared(); const ifc &i : *list_sp) {
        if (strcasecmp(i.name.c_str(), a.c_str()) == 0) {
            *guid = guid_of(i.name);
            return NO_ERROR_;
        }
    }
    return ERR_NOT_FOUND;
}

static WINAPI DWORD tt_NhGetInterfaceNameFromGuid(const IP_GUID *guid, WCHAR *buf, DWORD *pcb, DWORD b_cache, DWORD b_refresh)
{
    (void)b_cache; (void)b_refresh;
    if (!guid || !pcb || !tt_mem_readable(guid, sizeof(IP_GUID)) || !tt_mem_writable(pcb, sizeof(DWORD)))
        return ERR_INVALID_PARAMETER;
    for (auto list_sp = interfaces_shared(); const ifc &i : *list_sp) {
        IP_GUID g = guid_of(i.name);
        if (memcmp(&g, guid, sizeof(IP_GUID)) == 0) {
            DWORD need = (DWORD)((i.name.size() + 1) * sizeof(WCHAR));
            DWORD cap = *pcb;
            *pcb = need;
            if (!buf || cap < need) return ERR_INSUFFICIENT_BUFFER;
            if (!tt_mem_writable(buf, need)) return ERR_INVALID_PARAMETER;
            for (size_t k = 0; k < i.name.size(); k++) buf[k] = (WCHAR)(unsigned char)i.name[k];
            buf[i.name.size()] = 0;
            return NO_ERROR_;
        }
    }
    return ERR_NOT_FOUND;
}
static WINAPI DWORD tt_NhGetInterfaceNameFromDeviceGuid(const IP_GUID *guid, WCHAR *buf, DWORD *pcb, DWORD b_cache, DWORD b_refresh)
{
    return tt_NhGetInterfaceNameFromGuid(guid, buf, pcb, b_cache, b_refresh);
}
static WINAPI DWORD tt_NhGetInterfaceDescriptionFromGuid(const IP_GUID *guid, WCHAR *buf, DWORD *pcb, DWORD b_cache, DWORD b_refresh)
{
    return tt_NhGetInterfaceNameFromGuid(guid, buf, pcb, b_cache, b_refresh);
}

static WINAPI BOOL tt_IsLocalAddress(DWORD addr)
{
    if ((addr & 0xFFu) == 127u) return TRUE;
    for (auto list_sp = interfaces_shared(); const ifc &i : *list_sp) {
        for (const uaddr &u : i.v4) {
            if (u.a.ss_family == AF_INET) {
                const sockaddr_in *sin = (const sockaddr_in *)&u.a;
                if (sin->sin_addr.s_addr == addr) return TRUE;
            }
        }
    }
    return FALSE;
}

static WINAPI DWORD tt_NhpGetInterfaceIndexFromStack(const WCHAR *name, DWORD *idx)
{
    return tt_GetAdapterIndex(name, idx);
}

/* ---- *FromStack / *ToStack legacy kernel-stack wrappers ---- */
static WINAPI DWORD tt_FlushIpNetTableFromStack(DWORD idx) { return tt_FlushIpNetTable(idx); }
static WINAPI DWORD tt_GetBestInterfaceFromStack(DWORD dest, DWORD *idx) { return tt_GetBestInterface(dest, idx); }
static WINAPI DWORD tt_GetBestRouteFromStack(DWORD dest, DWORD src, void *route) { return tt_GetBestRoute(dest, src, (FWDROW *)route); }
static WINAPI DWORD tt_GetIcmpStatsFromStack(void *st) { return tt_GetIcmpStatistics((ICMPSTATS_ *)st); }
static WINAPI DWORD tt_GetIfEntryFromStack(void *row, DWORD idx, BOOL init)
{
    (void)init;
    if (!row || !tt_mem_writable(row, sizeof(MIB_IFROW_))) return ERR_INVALID_PARAMETER;
    ((MIB_IFROW_ *)row)->dwIndex = idx;
    return tt_GetIfEntry((MIB_IFROW_ *)row);
}
static WINAPI DWORD tt_GetIfTableFromStack(void *tbl, DWORD *sz, BOOL order, BOOL force) { (void)force; return tt_GetIfTable(tbl, sz, order); }
static WINAPI DWORD tt_GetIpAddrTableFromStack(void *tbl, DWORD *sz, BOOL order) { return tt_GetIpAddrTable(tbl, sz, order); }
static WINAPI DWORD tt_GetIpForwardTableFromStack(void *tbl, DWORD *sz, BOOL order) { return tt_GetIpForwardTable(tbl, sz, order); }
static WINAPI DWORD tt_GetIpNetTableFromStack(void *tbl, DWORD *sz, BOOL order, BOOL force) { (void)force; return tt_GetIpNetTable(tbl, sz, order); }
static WINAPI DWORD tt_GetIpStatsFromStack(void *st) { return tt_GetIpStatistics((IPSTATS_ *)st); }
static WINAPI DWORD tt_GetTcpStatsFromStack(void *st) { return tt_GetTcpStatistics((TCPSTATS_ *)st); }
static WINAPI DWORD tt_GetTcpTableFromStack(void *tbl, DWORD *sz, BOOL order) { return tt_GetTcpTable(tbl, sz, order); }
static WINAPI DWORD tt_GetUdpStatsFromStack(void *st) { return tt_GetUdpStatistics((UDPSTATS_ *)st); }
static WINAPI DWORD tt_GetUdpTableFromStack(void *tbl, DWORD *sz, BOOL order) { return tt_GetUdpTable(tbl, sz, order); }
static WINAPI DWORD tt_GetIgmpList(DWORD addr, DWORD *list, DWORD *count)
{
    (void)addr; (void)list;
    if (!count || !tt_mem_writable(count, sizeof(DWORD))) return ERR_INVALID_PARAMETER;
    *count = 0;
    return NO_ERROR_;
}
static WINAPI DWORD tt_NotifyRouteChangeEx(HANDLE *h, void *ov, BOOL ex) { (void)ex; return tt_NotifyRouteChange(h, (OV_ *)ov); }
static WINAPI DWORD tt_SetAdapterIpAddress(char *guid, DWORD dhcp, DWORD ip, DWORD mask, DWORD gw)
{
    (void)gw;
    std::string needle;
    bool oom = false;
    if (!guid || !tt_peek_guest_astr(guid, needle, false, &oom) || needle.empty())
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERR_INVALID_PARAMETER;
    if (!dhcp && (ip == 0 || mask == 0))
        return ERR_INVALID_PARAMETER;
    for (auto list_sp = interfaces_shared(); const ifc &i : *list_sp) {
        std::string gs = guid_str(guid_of(i.name));
        if (!strcasecmp(needle.c_str(), gs.c_str()) || !strcasecmp(needle.c_str(), i.name.c_str()))
            return ERR_NOT_SUPPORTED;
    }
    return ERR_NOT_FOUND;
}
static WINAPI DWORD tt_SetBlockRoutes(void *routes, DWORD count, DWORD flags)
{
    (void)flags;
    std::vector<FWDROW> next;
    if (count > 0) {
        size_t bytes = 0;
        if (!routes || !tt::checked_mul((size_t)count, sizeof(FWDROW), &bytes) || !tt_mem_readable(routes, bytes))
            return ERR_INVALID_PARAMETER;
        if (!tt::try_vec_grow(next, count)) return ERR_NOT_ENOUGH_MEMORY;
        next.resize(count);
        memcpy(next.data(), routes, bytes);
    }
    tt::SysvScopedLock l(g_iphlp_extra_lock);
    g_block_routes = std::move(next);
    return NO_ERROR_;
}
static WINAPI DWORD tt_SetIfEntryToStack(void *row, BOOL init) { (void)init; return tt_SetIfEntry(row); }
static WINAPI DWORD tt_SetIpForwardEntryToStack(void *row) { return tt_SetIpForwardEntry(row); }
static WINAPI DWORD tt_SetIpMultihopRouteEntryToStack(void *row) { return row ? ERR_NOT_SUPPORTED : ERR_INVALID_PARAMETER; }
static WINAPI DWORD tt_SetIpNetEntryToStack(void *row, BOOL init) { (void)init; return tt_SetIpNetEntry(row); }
static WINAPI DWORD tt_SetIpRouteEntryToStack(void *row) { return tt_SetIpForwardEntry(row); }
static WINAPI DWORD tt_SetIpStatsToStack(void *st) { return tt_SetIpStatistics((IPSTATS_ *)st); }
static WINAPI DWORD tt_SetProxyArpEntryToStack(DWORD addr, DWORD mask, DWORD idx, BOOL add, BOOL init)
{
    (void)init;
    return add ? tt_CreateProxyArpEntry(addr, mask, idx) : tt_DeleteProxyArpEntry(addr, mask, idx);
}
static WINAPI DWORD tt_SetRouteWithRef(void *row) { return tt_SetIpForwardEntry(row); }
static WINAPI DWORD tt_SetTcpEntryToStack(void *row) { return tt_SetTcpEntry(row); }

/* ---- CPNatfwt* / ICMP internal helpers ---- */
static WINAPI DWORD tt_CPNatfwtCreateProviderInstance(void *a, void *b, void *c, void *d, void **out)
{
    (void)a; (void)b; (void)c; (void)d;
    if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr;
    return ERR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_CPNatfwtDeregisterProviderInstance(HANDLE h) { return h ? NO_ERROR_ : ERR_INVALID_PARAMETER; }
static WINAPI DWORD tt_CPNatfwtDestroyProviderInstance(HANDLE h) { return h ? NO_ERROR_ : ERR_INVALID_PARAMETER; }
static WINAPI DWORD tt_CPNatfwtIndicateReceivedBuffers(HANDLE h, DWORD a, void *b, DWORD c, void *d, void *e)
{
    (void)a; (void)b; (void)c; (void)d; (void)e;
    return h ? ERR_NOT_SUPPORTED : ERR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_CPNatfwtRegisterProviderInstance(void *a, void *b, void *c, void *d, void **out)
{
    (void)a; (void)b; (void)c; (void)d;
    if (out && tt_mem_writable(out, sizeof(void *))) *out = nullptr;
    return ERR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_do_echo_rep(DWORD a1, DWORD a2, DWORD a3, DWORD a4, DWORD a5, DWORD a6, DWORD a7, DWORD a8, DWORD a9, DWORD a10)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9; (void)a10;
    return ERR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_do_echo_req(DWORD a1, DWORD a2, DWORD a3, DWORD a4, DWORD a5, DWORD a6, DWORD a7, DWORD a8, DWORD a9, DWORD a10)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9; (void)a10;
    return ERR_NOT_SUPPORTED;
}
static WINAPI DWORD tt_register_icmp(void) { return NO_ERROR_; }

/* ---- Internal* NSI/IP Helper wrappers (exact libiphlpapi.a @N) ---- */
static WINAPI DWORD tt_InternalCreateIpForwardEntry(void *row) { return tt_CreateIpForwardEntry(row); }
static WINAPI DWORD tt_InternalCreateIpNetEntry(void *row) { return tt_CreateIpNetEntry(row); }
static WINAPI DWORD tt_InternalDeleteIpForwardEntry(void *row) { return tt_DeleteIpForwardEntry(row); }
static WINAPI DWORD tt_InternalDeleteIpNetEntry(void *row) { return tt_DeleteIpNetEntry(row); }
static WINAPI DWORD tt_InternalSetIfEntry(void *row) { return tt_SetIfEntry(row); }
static WINAPI DWORD tt_InternalSetIpForwardEntry(void *row) { return tt_SetIpForwardEntry(row); }
static WINAPI DWORD tt_InternalSetIpNetEntry(void *row) { return tt_SetIpNetEntry(row); }
static WINAPI DWORD tt_InternalSetIpStats(void *st) { return tt_SetIpStatistics((IPSTATS_ *)st); }
static WINAPI DWORD tt_InternalSetTcpEntry(void *row) { return tt_SetTcpEntry(row); }
static WINAPI DWORD tt_InternalSetTeredoPort(USHORT port)
{
    tt::ScopedLock l(g_iphlp_extra_lock);
    g_teredo_port = port;
    return NO_ERROR_;
}

static WINAPI DWORD tt_InternalCleanupPersistentStore(DWORD family, void *reserved)
{
    if (reserved != nullptr) return ERR_INVALID_PARAMETER;
    if (family != 0 /* AF_UNSPEC */ && family != AF_INET && family != WS_AF_INET6)
        return ERR_INVALID_PARAMETER;
    tt::ScopedLock l(g_iphlp_extra_lock);
    if (family == 0 || family == AF_INET) g_block_routes.clear();
    if (family == 0 || family == WS_AF_INET6) g_teredo_port = 0;
    return NO_ERROR_;
}
static WINAPI DWORD tt_InternalCreateAnycastIpAddressEntry(DWORD store, void *row) { (void)store; return tt_CreateAnycastIpAddressEntry((const ANYROW *)row); }
static WINAPI DWORD tt_InternalCreateIpForwardEntry2(DWORD store, void *row) { (void)store; return tt_CreateIpForwardEntry2((const IPFORWARD_ROW2 *)row); }
static WINAPI DWORD tt_InternalCreateIpNetEntry2(DWORD store, void *row) { (void)store; return tt_CreateIpNetEntry2((const NETROW2 *)row); }
static WINAPI DWORD tt_InternalCreateUnicastIpAddressEntry(DWORD store, void *row) { (void)store; return tt_CreateUnicastIpAddressEntry((const UNIROW *)row); }
static WINAPI DWORD tt_InternalDeleteAnycastIpAddressEntry(DWORD store, void *row) { (void)store; return tt_DeleteAnycastIpAddressEntry((const ANYROW *)row); }
static WINAPI DWORD tt_InternalDeleteIpForwardEntry2(DWORD store, void *row) { (void)store; return tt_DeleteIpForwardEntry2((const IPFORWARD_ROW2 *)row); }
static WINAPI DWORD tt_InternalDeleteIpNetEntry2(DWORD store, void *row) { (void)store; return tt_DeleteIpNetEntry2((const NETROW2 *)row); }
static WINAPI DWORD tt_InternalDeleteUnicastIpAddressEntry(DWORD store, void *row) { (void)store; return tt_DeleteUnicastIpAddressEntry((const UNIROW *)row); }
static WINAPI DWORD tt_InternalFindInterfaceByAddress(void *addr, DWORD *idx)
{
    if (!addr || !idx || !tt_mem_writable(idx, sizeof(DWORD))) return ERR_INVALID_PARAMETER;
    return tt_GetBestInterfaceEx(addr, idx);
}
static WINAPI DWORD tt_InternalGetAnycastIpAddressEntry(DWORD store, void *row) { (void)store; return tt_GetAnycastIpAddressEntry((ANYROW *)row); }
static WINAPI DWORD tt_InternalGetIfEntry2(DWORD store, void *row) { (void)store; return tt_GetIfEntry2((IF_ROW2 *)row); }
static WINAPI DWORD tt_InternalGetIfTable2(DWORD store, void **tbl) { (void)store; return tt_GetIfTable2(tbl); }
static WINAPI DWORD tt_InternalGetIpForwardEntry2(DWORD store, void *row) { (void)store; return tt_GetIpForwardEntry2((IPFORWARD_ROW2 *)row); }
static WINAPI DWORD tt_InternalGetIpInterfaceEntry(DWORD store, void *row) { (void)store; return tt_GetIpInterfaceEntry((IPIFROW *)row); }
static WINAPI DWORD tt_InternalGetIpNetEntry2(DWORD store, void *row) { (void)store; return tt_GetIpNetEntry2((NETROW2 *)row); }
static WINAPI DWORD tt_InternalGetIpNetTable2(DWORD store, DWORD family, void **tbl) { (void)store; return tt_GetIpNetTable2((USHORT)family, tbl); }
static WINAPI DWORD tt_InternalGetMulticastIpAddressEntry(DWORD store, void *row) { (void)store; return tt_GetMulticastIpAddressEntry((MCASTROW *)row); }
static WINAPI DWORD tt_InternalGetTunnelPhysicalAdapter(const ULONG64 *luid, ULONG64 *phys)
{
    if (!luid || !phys || !tt_mem_readable(luid, 8) || !tt_mem_writable(phys, 8)) return ERR_INVALID_PARAMETER;
    *phys = 0;
    return ERR_NOT_FOUND;
}
static WINAPI DWORD tt_InternalGetUnicastIpAddressEntry(DWORD store, void *row) { (void)store; return tt_GetUnicastIpAddressEntry((UNIROW *)row); }
static WINAPI DWORD tt_InternalSetIpForwardEntry2(DWORD store, void *row) { (void)store; return tt_SetIpForwardEntry2((const IPFORWARD_ROW2 *)row); }
static WINAPI DWORD tt_InternalSetIpInterfaceEntry(DWORD store, void *row) { (void)store; return tt_SetIpInterfaceEntry((IPIFROW *)row); }
static WINAPI DWORD tt_InternalSetIpNetEntry2(DWORD store, void *row) { (void)store; return tt_SetIpNetEntry2((NETROW2 *)row); }
static WINAPI DWORD tt_InternalSetUnicastIpAddressEntry(DWORD store, void *row) { (void)store; return tt_SetUnicastIpAddressEntry((const UNIROW *)row); }

static WINAPI DWORD tt_InternalGetAnycastIpAddressTable(DWORD store, DWORD family, void **tbl) { (void)store; return tt_GetAnycastIpAddressTable((USHORT)family, tbl); }
static WINAPI DWORD tt_InternalGetForwardIpTable2(DWORD store, DWORD family, void **tbl) { (void)store; return tt_GetIpForwardTable2((USHORT)family, tbl); }
static WINAPI DWORD tt_InternalGetIfTable(void **tbl, HANDLE heap, DWORD flags) { return tt_AllocateAndGetIfTableFromStack(tbl, FALSE, heap, flags); }
static WINAPI DWORD tt_InternalGetIpAddrTable(void **tbl, HANDLE heap, DWORD flags) { return tt_AllocateAndGetIpAddrTableFromStack(tbl, FALSE, heap, flags); }
static WINAPI DWORD tt_InternalGetIpForwardTable(void **tbl, HANDLE heap, DWORD flags) { return tt_AllocateAndGetIpForwardTableFromStack(tbl, FALSE, heap, flags); }
static WINAPI DWORD tt_InternalGetIpInterfaceTable(DWORD store, DWORD family, void **tbl) { (void)store; return tt_GetIpInterfaceTable((USHORT)family, tbl); }
static WINAPI DWORD tt_InternalGetIpNetTable(void **tbl, HANDLE heap, DWORD flags) { return tt_AllocateAndGetIpNetTableFromStack(tbl, FALSE, heap, flags); }
static WINAPI DWORD tt_InternalGetMulticastIpAddressTable(DWORD store, DWORD family, void **tbl) { (void)store; return tt_GetMulticastIpAddressTable((USHORT)family, tbl); }
static WINAPI DWORD tt_InternalGetUnicastIpAddressTable(DWORD store, DWORD family, void **tbl) { (void)store; return tt_GetUnicastIpAddressTable((USHORT)family, tbl); }
static WINAPI DWORD tt_InternalGetTcpTable(void **tbl, HANDLE heap, DWORD flags) { return tt_AllocateAndGetTcpTableFromStack(tbl, FALSE, heap, flags); }
static WINAPI DWORD tt_InternalGetTcpTable2(void **tbl, HANDLE heap, DWORD flags)
{ return alloc_from_heap(tbl, heap, flags, [&](void *b, DWORD *s) { return tt_GetTcpTable2(b, s, FALSE); }); }
static WINAPI DWORD tt_InternalGetTcpTableEx(void **tbl, HANDLE heap, DWORD flags)
{ return alloc_from_heap(tbl, heap, flags, [&](void *b, DWORD *s) { return tt_GetExtendedTcpTable(b, s, FALSE, AF_INET, 5 /* TCP_TABLE_OWNER_PID_ALL */, 0); }); }
static WINAPI DWORD tt_InternalGetTcpTableWithOwnerModule(void **tbl, HANDLE heap, DWORD flags)
{ return alloc_from_heap(tbl, heap, flags, [&](void *b, DWORD *s) { return tt_GetExtendedTcpTable(b, s, FALSE, AF_INET, 8 /* TCP_TABLE_OWNER_MODULE_ALL */, 0); }); }
static WINAPI DWORD tt_InternalGetTcpTableWithOwnerPid(void **tbl, HANDLE heap, DWORD flags)
{ return alloc_from_heap(tbl, heap, flags, [&](void *b, DWORD *s) { return tt_GetExtendedTcpTable(b, s, FALSE, AF_INET, 5 /* TCP_TABLE_OWNER_PID_ALL */, 0); }); }
static WINAPI DWORD tt_InternalGetTcp6Table2(void **tbl, HANDLE heap, DWORD flags)
{ return alloc_from_heap(tbl, heap, flags, [&](void *b, DWORD *s) { return tt_GetTcp6Table2(b, s, FALSE); }); }
static WINAPI DWORD tt_InternalGetTcp6TableWithOwnerModule(void **tbl, HANDLE heap, DWORD flags)
{ return alloc_from_heap(tbl, heap, flags, [&](void *b, DWORD *s) { return tt_GetExtendedTcpTable(b, s, FALSE, WS_AF_INET6, 8 /* TCP_TABLE_OWNER_MODULE_ALL */, 0); }); }
static WINAPI DWORD tt_InternalGetTcp6TableWithOwnerPid(void **tbl, HANDLE heap, DWORD flags)
{ return alloc_from_heap(tbl, heap, flags, [&](void *b, DWORD *s) { return tt_GetExtendedTcpTable(b, s, FALSE, WS_AF_INET6, 5 /* TCP_TABLE_OWNER_PID_ALL */, 0); }); }
static WINAPI DWORD tt_InternalGetUdpTable(void **tbl, HANDLE heap, DWORD flags) { return tt_AllocateAndGetUdpTableFromStack(tbl, FALSE, heap, flags); }
static WINAPI DWORD tt_InternalGetUdpTableEx(void **tbl, HANDLE heap, DWORD flags)
{ return alloc_from_heap(tbl, heap, flags, [&](void *b, DWORD *s) { return tt_GetExtendedUdpTable(b, s, FALSE, AF_INET, 1 /* UDP_TABLE_OWNER_PID */, 0); }); }
static WINAPI DWORD tt_InternalGetUdpTableWithOwnerModule(void **tbl, HANDLE heap, DWORD flags)
{ return alloc_from_heap(tbl, heap, flags, [&](void *b, DWORD *s) { return tt_GetExtendedUdpTable(b, s, FALSE, AF_INET, 2 /* UDP_TABLE_OWNER_MODULE */, 0); }); }
static WINAPI DWORD tt_InternalGetUdpTableWithOwnerPid(void **tbl, HANDLE heap, DWORD flags)
{ return alloc_from_heap(tbl, heap, flags, [&](void *b, DWORD *s) { return tt_GetExtendedUdpTable(b, s, FALSE, AF_INET, 1 /* UDP_TABLE_OWNER_PID */, 0); }); }
static WINAPI DWORD tt_InternalGetUdp6TableWithOwnerModule(void **tbl, HANDLE heap, DWORD flags)
{ return alloc_from_heap(tbl, heap, flags, [&](void *b, DWORD *s) { return tt_GetExtendedUdpTable(b, s, FALSE, WS_AF_INET6, 2 /* UDP_TABLE_OWNER_MODULE */, 0); }); }
static WINAPI DWORD tt_InternalGetUdp6TableWithOwnerPid(void **tbl, HANDLE heap, DWORD flags)
{ return alloc_from_heap(tbl, heap, flags, [&](void *b, DWORD *s) { return tt_GetExtendedUdpTable(b, s, FALSE, WS_AF_INET6, 1 /* UDP_TABLE_OWNER_PID */, 0); }); }

/* ---- Packet Filter (_Pf*@N) remaining 12 exports ---- */
static WINAPI DWORD tt_PfAddFiltersToInterface(HANDLE h, DWORD cin, void *pin, DWORD cout, void *pout, void *handles)
{
    (void)cin; (void)pin; (void)cout; (void)pout; (void)handles;
    return h ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_PfAddGlobalFilterToInterface(HANDLE h, DWORD filter)
{
    (void)filter;
    return h ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_PfBindInterfaceToIndex(HANDLE h, DWORD idx, DWORD type, BYTE *link)
{
    (void)idx; (void)type; (void)link;
    return h ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_PfDeleteLog(void)
{
    tt::ScopedLock l(g_iphlp_extra_lock);
    g_pf_log_active = false;
    g_pf_log_event = nullptr;
    g_pf_log_buf = nullptr;
    g_pf_log_sz = 0;
    g_pf_log_thresh = 0;
    g_pf_log_entries = 0;
    return NO_ERROR_;
}
static WINAPI DWORD tt_PfGetInterfaceStatistics(HANDLE h, void *stats, DWORD *bufsz, BOOL reset)
{
    (void)reset;
    if (!h || !bufsz || !tt_mem_writable(bufsz, sizeof(DWORD))) return ERR_INVALID_PARAMETER;
    DWORD sz = 0;
    if (!tt_peek_u32(bufsz, &sz)) return ERR_INVALID_PARAMETER;
    if (stats && sz) {
        if (!tt_poke_zero(stats, sz)) return ERR_INVALID_PARAMETER;
    }
    return NO_ERROR_;
}
static WINAPI DWORD tt_PfMakeLog(HANDLE hevent)
{
    if (hevent == (HANDLE)(intptr_t)-1) return ERR_INVALID_PARAMETER;
    tt::ScopedLock l(g_iphlp_extra_lock);
    if (g_pf_log_active) return 183 /* ERROR_ALREADY_EXISTS */;
    g_pf_log_active = true;
    g_pf_log_event = hevent;
    return NO_ERROR_;
}
static WINAPI DWORD tt_PfRebindFilters(HANDLE h, void *late) { (void)late; return h ? NO_ERROR_ : ERR_INVALID_PARAMETER; }
static WINAPI DWORD tt_PfRemoveFilterHandles(HANDLE h, DWORD cnt, void *handles)
{
    (void)cnt; (void)handles;
    return h ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_PfRemoveFiltersFromInterface(HANDLE h, DWORD cin, void *pin, DWORD cout, void *pout)
{
    (void)cin; (void)pin; (void)cout; (void)pout;
    return h ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_PfRemoveGlobalFilterFromInterface(HANDLE h, DWORD filter)
{
    (void)filter;
    return h ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_PfSetLogBuffer(BYTE *buf, DWORD sz, DWORD thresh, DWORD entries, DWORD *logged, DWORD *lost, DWORD *used)
{
    if (sz > 0 && (!buf || !tt_mem_writable(buf, sz))) return ERR_INVALID_PARAMETER;
    if (logged && !tt_mem_writable(logged, sizeof(DWORD))) return ERR_INVALID_PARAMETER;
    if (lost && !tt_mem_writable(lost, sizeof(DWORD))) return ERR_INVALID_PARAMETER;
    if (used && !tt_mem_writable(used, sizeof(DWORD))) return ERR_INVALID_PARAMETER;
    if (logged) *logged = 0;
    if (lost) *lost = 0;
    if (used) *used = 0;
    tt::ScopedLock l(g_iphlp_extra_lock);
    g_pf_log_buf = buf;
    g_pf_log_sz = sz;
    g_pf_log_thresh = thresh;
    g_pf_log_entries = entries;
    return NO_ERROR_;
}
static WINAPI DWORD tt_PfTestPacket(HANDLE hin, HANDLE hout, DWORD cb, BYTE *pkt, DWORD *action)
{
    (void)hin; (void)hout; (void)cb; (void)pkt;
    if (!action || !tt_mem_writable(action, sizeof(DWORD))) return ERR_INVALID_PARAMETER;
    *action = 0 /* PF_ACTION_FORWARD */;
    return NO_ERROR_;
}

/* ---- Win26100 iphlpapi completeness (+71 -> 100%, incl. 16 x64 Pf* names) ---- */
namespace {
struct IpCompartmentObj {
    DWORD id;
    IP_GUID guid;
    std::u16string desc;
};
struct FlVirtIfEntry {
    uint64_t luid;
    std::vector<BYTE> raw;
};
struct alignas(8) DnsSettings_ {
    DWORD version;
    DWORD _pad0;
    alignas(8) uint64_t flags;
    WCHAR *hostname;
    WCHAR *domain;
    WCHAR *searchlist;
};
static_assert(offsetof(DnsSettings_, flags) == 8, "DNS_SETTINGS.Flags offset");
struct alignas(8) DnsInterfaceSettings_ {
    DWORD version;
    DWORD _pad0;
    alignas(8) uint64_t flags;
    WCHAR *domain;
    WCHAR *nameserver;
    WCHAR *searchlist;
    DWORD reg_enabled;
    DWORD reg_adapter_name;
    DWORD enable_llmnr;
    DWORD query_adapter_name;
    WCHAR *profile_nameserver;
};
static_assert(offsetof(DnsInterfaceSettings_, flags) == 8, "DNS_INTERFACE_SETTINGS.Flags offset");
struct alignas(8) TcpStats2_ {
    DWORD rto_algo, rto_min, rto_max, max_conn;
    DWORD active_opens, passive_opens, attempt_fails, estab_resets, curr_estab;
    DWORD _pad0;
    alignas(8) uint64_t in_segs;
    alignas(8) uint64_t out_segs;
    DWORD retrans_segs, in_errs, out_rsts, num_conns;
};
static_assert(offsetof(TcpStats2_, in_segs) == 40, "MIB_TCPSTATS2.dw64InSegs offset");
struct alignas(8) UdpStats2_ {
    alignas(8) uint64_t in_datagrams;
    DWORD no_ports, in_errors;
    alignas(8) uint64_t out_datagrams;
    DWORD num_addrs;
    DWORD _pad0;
};
static_assert(sizeof(UdpStats2_) == 32, "MIB_UDPSTATS2 size");
struct alignas(8) NlBandwidthInfo_ {
    alignas(8) uint64_t bps;
    alignas(8) uint64_t instability;
    BYTE peaked;
    BYTE _pad[7];
};
struct alignas(8) BandwidthEst_ {
    NlBandwidthInfo_ inbound;
    NlBandwidthInfo_ outbound;
};
static_assert(sizeof(BandwidthEst_) == 48, "MIB_IP_NETWORK_CONNECTION_BANDWIDTH_ESTIMATES size");

std::map<DWORD, IpCompartmentObj> *g_compartments;
std::set<uintptr_t> *g_comp_handles;
std::set<uintptr_t> *g_comp_notify_handles;
std::set<uintptr_t> *g_ts_notify_handles;
std::set<uintptr_t> *g_phys_if_handles;
std::map<uint64_t, FlVirtIfEntry> *g_fl_vifs;
uintptr_t g_iph26_next = 0x82000;
DWORD g_comp_next_id = 2;
std::atomic<DWORD> g_thr_comp_scope{ 0 };
std::atomic<uint32_t> g_tcp_dyn_range{ (49152u << 16) | 16384u };
std::atomic<uint32_t> g_udp_dyn_range{ (49152u << 16) | 16384u };
std::string g_dns_cfg_host, g_dns_cfg_domain, g_dns_cfg_search;
uint64_t g_dns_cfg_flags = 0;

constexpr IP_GUID k_primary_comp_guid = { 0x11111111u, 0x2222u, 0x3333u, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB } };

WCHAR *iph_wdup_heap(const std::string &s)
{
    size_t n = s.size();
    WCHAR *p = (WCHAR *)tt_heap_alloc((n + 1) * sizeof(WCHAR), false);
    if (!p) return nullptr;
    for (size_t i = 0; i < n; i++) p[i] = (WCHAR)(unsigned char)s[i];
    p[n] = 0;
    return p;
}
void iph_heap_free(void *p)
{
    if (!p) return;
    typedef BOOL (WINAPI *hf_t)(HANDLE, DWORD, void *);
    typedef HANDLE (WINAPI *gph_t)(void);
    static void *hf_s, *gp_s;
    auto hf = (hf_t)tt_cached_builtin(&hf_s, "kernel32", "HeapFree");
    auto gp = (gph_t)tt_cached_builtin(&gp_s, "kernel32", "GetProcessHeap");
    if (hf && gp) hf(gp(), 0, p);
}
bool iph_read_wstr(const WCHAR *w, std::string &out)
{
    out.clear();
    if (!w) return true;
    std::u16string tmp;
    if (!tt_peek_guest_wstr(w, tmp) || !tt::try_str_reserve(out, tmp.size())) return false;
    for (char16_t c : tmp) out.push_back((char)(c < 128 ? c : '?'));
    return true;
}
} // namespace

/* Compartment APIs (13) */
static WINAPI DWORD tt_GetDefaultCompartmentId(void) { return 1; }
static WINAPI DWORD tt_GetInterfaceCompartmentId(const uint64_t *luid)
{
    if (!luid || !tt_mem_readable(luid, sizeof *luid)) return 0;
    return 1;
}
static WINAPI DWORD tt_GetJobCompartmentId(HANDLE job) { (void)job; return 1; }
static WINAPI DWORD tt_SetJobCompartmentId(HANDLE job, DWORD id)
{
    if (!job || id == 0) return ERR_INVALID_PARAMETER;
    return NO_ERROR_;
}
static WINAPI DWORD tt_GetCurrentThreadCompartmentScope(DWORD *scope, DWORD *id)
{
    if ((scope && !tt_mem_writable(scope, sizeof *scope)) || (id && !tt_mem_writable(id, sizeof *id)))
        return ERR_INVALID_PARAMETER;
    if (scope && !tt_poke(scope, g_thr_comp_scope.load(std::memory_order_acquire))) return ERR_INVALID_PARAMETER;
    if (id && !tt_poke(id, tt_GetCurrentThreadCompartmentId())) return ERR_INVALID_PARAMETER;
    return NO_ERROR_;
}
static WINAPI DWORD tt_SetCurrentThreadCompartmentScope(DWORD scope)
{
    if (scope > 1u) return ERR_INVALID_PARAMETER;
    g_thr_comp_scope.store(scope, std::memory_order_release);
    return NO_ERROR_;
}
static WINAPI DWORD tt_ConvertCompartmentGuidToId(const IP_GUID *guid, DWORD *id)
{
    if (!guid || !id || !tt_mem_writable(id, sizeof *id))
        return ERR_INVALID_PARAMETER;
    IP_GUID g;
    if (!tt_peek_copy(&g, guid, sizeof g)) return ERR_INVALID_PARAMETER;
    DWORD found = 1;   /* (k_primary_comp_guid, and any that is not known) */
    if (memcmp(&g, &k_primary_comp_guid, sizeof g) != 0) {
        tt::SysvScopedLock l(g_iphlp_extra_lock);
        if (g_compartments)
            for (const auto &kv : *g_compartments) if (memcmp(&kv.second.guid, &g, sizeof g) == 0) { found = kv.first; break; }
    }
    return tt_poke(id, found) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
static WINAPI TT_NOSP DWORD tt_ConvertCompartmentIdToGuid(DWORD id, IP_GUID *guid)
{
    if (!id || !guid || !tt_mem_writable(guid, sizeof *guid)) return ERR_INVALID_PARAMETER;
    if (id == 1) return tt_poke_copy(guid, &k_primary_comp_guid, sizeof *guid) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
    tt::ScopedLock l(g_iphlp_extra_lock);
    if (g_compartments) {
        auto it = g_compartments->find(id);
        if (it != g_compartments->end()) {
            const IP_GUID g = it->second.guid;
            l.unlock();
            return tt_poke_copy(guid, &g, sizeof g) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
        }
    }
    return 1168u /* ERROR_NOT_FOUND */;
}
static WINAPI void tt_InitializeCompartmentEntry(void *row)
{
    if (!row) return;
    (void)tt_poke_zero(row, 40);
}
static WINAPI DWORD tt_CreateCompartment(const void *row)
{
    if (!row || !tt_mem_readable(row, 20)) return ERR_INVALID_PARAMETER;
    IP_GUID g = {};
    if (!tt_peek_copy(&g, row, sizeof g)) return ERR_INVALID_PARAMETER;
    tt::SysvScopedLock l(g_iphlp_extra_lock);
    if (!g_compartments) g_compartments = new (std::nothrow) std::map<DWORD, IpCompartmentObj>;
    if (!g_compartments || !tt::try_alloc_probe(sizeof(std::pair<const DWORD, IpCompartmentObj>) + 64u))
        return ERROR_NOT_ENOUGH_MEMORY;
    DWORD id = g_comp_next_id++;
    (*g_compartments)[id] = IpCompartmentObj{ id, g, {} };
    return NO_ERROR_;
}
static WINAPI DWORD tt_DeleteCompartment(const void *row)
{
    if (!row || !tt_mem_readable(row, 20)) return ERR_INVALID_PARAMETER;
    IP_GUID g = {};
    if (!tt_peek_copy(&g, row, sizeof g)) return ERR_INVALID_PARAMETER;
    tt::SysvScopedLock l(g_iphlp_extra_lock);
    if (g_compartments) {
        for (auto it = g_compartments->begin(); it != g_compartments->end(); ++it) {
            if (memcmp(&it->second.guid, &g, sizeof g) == 0) { g_compartments->erase(it); return NO_ERROR_; }
        }
    }
    return 1168u /* ERROR_NOT_FOUND */;
}
static DWORD publish_iph_handle(std::set<uintptr_t> *&set, void **out)
{
    uintptr_t h = 0;
    {
        tt::SysvScopedLock l(g_iphlp_extra_lock);
        if (!set) set = new (std::nothrow) std::set<uintptr_t>;
        if (!set || !tt::try_alloc_probe(64)) return ERROR_NOT_ENOUGH_MEMORY;
        h = g_iph26_next++;
        set->insert(h);
    }
    if (!tt_poke(out, (void *)h)) {
        tt::SysvScopedLock l(g_iphlp_extra_lock);
        if (set) set->erase(h);
        return ERR_INVALID_PARAMETER;
    }
    return NO_ERROR_;
}
static WINAPI DWORD tt_OpenCompartment(const IP_GUID *guid, HANDLE *out)
{
    if (!guid || !tt_mem_readable(guid, sizeof *guid) || !out || !tt_mem_writable(out, sizeof *out))
        return ERR_INVALID_PARAMETER;
    if (!tt_poke(out, (HANDLE)nullptr)) return ERR_INVALID_PARAMETER;
    return publish_iph_handle(g_comp_handles, out);
}
static WINAPI DWORD tt_CloseCompartment(HANDLE h)
{
    tt::SysvScopedLock l(g_iphlp_extra_lock);
    if (!g_comp_handles || !g_comp_handles->erase((uintptr_t)h)) return 6u /* ERROR_INVALID_HANDLE */;
    return NO_ERROR_;
}
static bool iph26_cancel_notify(HANDLE h)
{
    tt::SysvScopedLock l(g_iphlp_extra_lock);
    if (g_comp_notify_handles && g_comp_notify_handles->erase((uintptr_t)h) > 0) return true;
    return false;
}

static WINAPI DWORD tt_NotifyCompartmentChange(void (WINAPI *cb)(void *, void *, DWORD), void *ctx, BOOL init, HANDLE *nh)
{
    (void)ctx; (void)init;
    if (!cb || !tt_code_callable((const void *)cb) || !nh || !tt_mem_writable(nh, sizeof *nh)) return ERR_INVALID_PARAMETER;
    if (!tt_poke(nh, (HANDLE)nullptr)) return ERR_INVALID_PARAMETER;
    return publish_iph_handle(g_comp_notify_handles, nh);
}

/* Timestamp Capabilities & Notifications (9) */
static DWORD fill_ts_caps(const uint64_t *luid, void *caps)
{
    if (!luid || !tt_mem_readable(luid, sizeof *luid) || !caps || !tt_mem_writable(caps, 24))
        return ERR_INVALID_PARAMETER;
    memset(caps, 0, 24);
    return NO_ERROR_;
}
static WINAPI DWORD tt_GetInterfaceActiveTimestampCapabilities(const uint64_t *luid, void *caps) { return fill_ts_caps(luid, caps); }
static WINAPI DWORD tt_GetInterfaceCurrentTimestampCapabilities(const uint64_t *luid, void *caps) { return fill_ts_caps(luid, caps); }
static WINAPI DWORD tt_GetInterfaceHardwareTimestampCapabilities(const uint64_t *luid, void *caps) { return fill_ts_caps(luid, caps); }
static WINAPI DWORD tt_GetInterfaceSupportedTimestampCapabilities(const uint64_t *luid, void *caps) { return fill_ts_caps(luid, caps); }
struct InterfaceHwCrossTimestamp_ {
    alignas(8) uint64_t SystemTimestamp1;
    alignas(8) uint64_t HardwareClockTimestamp;
    alignas(8) uint64_t SystemTimestamp2;
};
static_assert(sizeof(InterfaceHwCrossTimestamp_) == 24, "INTERFACE_HARDWARE_CROSSTIMESTAMP layout");

static WINAPI DWORD tt_CaptureInterfaceHardwareCrossTimestamp(const uint64_t *luid, void *xts)
{
    tt::KeepErrno keep_errno;
    if (!luid || !xts || !tt_mem_writable(xts, sizeof(InterfaceHwCrossTimestamp_)))
        return ERR_INVALID_PARAMETER;
    uint64_t lv = 0;
    if (!tt_peek_copy(&lv, luid, sizeof lv)) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared(); const std::vector<ifc> &list = *list_sp;
    const ifc *nic = nullptr;
    if (!find_if(list, lv, 0, &nic) || !nic) return ERR_FILE_NOT_FOUND;
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0) return ERR_NOT_SUPPORTED;
    struct ethtool_ts_info tsi = {};
    tsi.cmd = ETHTOOL_GET_TS_INFO;
    struct ifreq ifr = {};
    snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", nic->name.c_str());
    ifr.ifr_data = (char *)&tsi;
    int rc;
    do rc = ioctl(s, SIOCETHTOOL, &ifr); while (rc < 0 && errno == EINTR);
    close(s);
    if (rc < 0 || tsi.phc_index < 0) return ERR_NOT_SUPPORTED;
    char dev[64];
    snprintf(dev, sizeof dev, "/dev/ptp%d", tsi.phc_index);
    int pfd;
    do pfd = open(dev, O_RDONLY | O_CLOEXEC); while (pfd < 0 && errno == EINTR);
    if (pfd < 0) return ERR_NOT_SUPPORTED;
    InterfaceHwCrossTimestamp_ out = {};
    bool ok = false;
#ifdef PTP_SYS_OFFSET_PRECISE
    {
        struct ptp_sys_offset_precise po = {};
        int pr;
        do pr = ioctl(pfd, PTP_SYS_OFFSET_PRECISE, &po); while (pr < 0 && errno == EINTR);
        if (pr == 0) {
            uint64_t sys_mono_100ns = (uint64_t)po.sys_monoraw.sec * 10000000ull + (uint64_t)po.sys_monoraw.nsec / 100ull;
            uint64_t dev_ns = (uint64_t)po.device.sec * 1000000000ull + (uint64_t)po.device.nsec;
            out.SystemTimestamp1 = sys_mono_100ns;
            out.HardwareClockTimestamp = dev_ns;
            out.SystemTimestamp2 = sys_mono_100ns;
            ok = true;
        }
    }
#endif
    if (!ok) {
        /* Fallback: bracket PHC clock_gettime with QPC reads */
        clockid_t clkid = (clockid_t)((~(unsigned int)pfd << 3) | 3u);
        struct timespec pts = {};
        uint64_t q1 = tt_qpc_fast_100ns();
        int gr = clock_gettime(clkid, &pts);
        uint64_t q2 = tt_qpc_fast_100ns();
        if (gr == 0) {
            out.SystemTimestamp1 = q1;
            out.HardwareClockTimestamp = (uint64_t)pts.tv_sec * 1000000000ull + (uint64_t)pts.tv_nsec;
            out.SystemTimestamp2 = q2 >= q1 ? q2 : q1;
            ok = true;
        }
    }
    close(pfd);
    if (!ok) return ERR_NOT_SUPPORTED;
    if (!tt_poke_copy(xts, &out, sizeof out)) return ERR_INVALID_PARAMETER;
    return NO_ERROR_;
}
static WINAPI DWORD tt_RegisterInterfaceTimestampConfigChange(void (WINAPI *cb)(void *), void *ctx, HANDLE *nh)
{
    (void)ctx;
    if (!cb || !tt_code_callable((const void *)cb) || !nh || !tt_mem_writable(nh, sizeof *nh)) return ERR_INVALID_PARAMETER;
    if (!tt_poke(nh, (HANDLE)nullptr)) return ERR_INVALID_PARAMETER;
    return publish_iph_handle(g_ts_notify_handles, nh);
}
static WINAPI void tt_UnregisterInterfaceTimestampConfigChange(HANDLE nh)
{
    tt::SysvScopedLock l(g_iphlp_extra_lock);
    if (g_ts_notify_handles) g_ts_notify_handles->erase((uintptr_t)nh);
}
static WINAPI DWORD tt_NotifyIfTimestampConfigChange(void *ctx, void (WINAPI *cb)(void *), HANDLE *nh)
{
    return tt_RegisterInterfaceTimestampConfigChange(cb, ctx, nh);
}
static WINAPI void tt_CancelIfTimestampConfigChange(HANDLE nh) { tt_UnregisterInterfaceTimestampConfigChange(nh); }

/* DNS Settings (6) */
static WINAPI DWORD tt_GetDnsSettings(DnsSettings_ *s)
{
    if (!s || !tt_mem_writable(s, sizeof *s)) return ERR_INVALID_PARAMETER;
    std::string host, dom, srch;
    uint64_t fl = 0;
    {
        tt::SysvScopedLock l(g_iphlp_extra_lock);
        host = g_dns_cfg_host; dom = g_dns_cfg_domain; srch = g_dns_cfg_search; fl = g_dns_cfg_flags;
    }
    if (host.empty()) host = tt_fp::dns_host_name();
    s->version = 1; s->flags = fl;
    s->hostname = host.empty() ? nullptr : iph_wdup_heap(host);
    s->domain = dom.empty() ? nullptr : iph_wdup_heap(dom);
    s->searchlist = srch.empty() ? nullptr : iph_wdup_heap(srch);
    return NO_ERROR_;
}
static WINAPI DWORD tt_SetDnsSettings(const DnsSettings_ *s)
{
    if (!s || !tt_mem_readable(s, sizeof *s)) return ERR_INVALID_PARAMETER;
    std::string host, dom, srch;
    if (!iph_read_wstr(s->hostname, host) || !iph_read_wstr(s->domain, dom) || !iph_read_wstr(s->searchlist, srch))
        return ERR_INVALID_PARAMETER;
    const uint64_t flags = s->flags;   /* (not under the lock) */
    tt::SysvScopedLock l(g_iphlp_extra_lock);
    g_dns_cfg_host = std::move(host);
    g_dns_cfg_domain = std::move(dom);
    g_dns_cfg_search = std::move(srch);
    g_dns_cfg_flags = flags;
    return NO_ERROR_;
}
static WINAPI void tt_FreeDnsSettings(DnsSettings_ *s)
{
    if (!s || !tt_mem_writable(s, sizeof *s)) return;
    iph_heap_free(s->hostname); iph_heap_free(s->domain); iph_heap_free(s->searchlist);
    s->hostname = nullptr; s->domain = nullptr; s->searchlist = nullptr;
}
static WINAPI DWORD tt_GetInterfaceDnsSettings(IP_GUID guid, DnsInterfaceSettings_ *s)
{
    (void)guid;
    if (!s || !tt_mem_writable(s, sizeof *s)) return ERR_INVALID_PARAMETER;
    DWORD ver = s->version ? s->version : 1u;
    memset(s, 0, sizeof *s);
    s->version = ver;
    s->nameserver = iph_wdup_heap("1.1.1.1");
    return NO_ERROR_;
}
static WINAPI DWORD tt_SetInterfaceDnsSettings(IP_GUID guid, const DnsInterfaceSettings_ *s)
{
    (void)guid;
    if (!s || !tt_mem_readable(s, sizeof *s)) return ERR_INVALID_PARAMETER;
    /* the host's resolver settings are not Titania's to change; a program that wants DNS over HTTPS only must not hear "done" */
    return 5 /* ERROR_ACCESS_DENIED, as for a user without administrator rights */;
}
static WINAPI void tt_FreeInterfaceDnsSettings(DnsInterfaceSettings_ *s)
{
    if (!s || !tt_mem_writable(s, sizeof *s)) return;
    iph_heap_free(s->domain); iph_heap_free(s->nameserver);
    iph_heap_free(s->searchlist); iph_heap_free(s->profile_nameserver);
    s->domain = nullptr; s->nameserver = nullptr; s->searchlist = nullptr; s->profile_nameserver = nullptr;
}

/* Connectivity Hint, Bandwidth, WPAOAC, StatsEx2 (7) */
static WINAPI DWORD tt_GetNetworkConnectivityHint(ConnectivityHint_ *hint)
{
    if (!hint || !tt_mem_writable(hint, sizeof *hint)) return ERR_INVALID_PARAMETER;
    *hint = { hint_level(0), 1 /* NetworkConnectivityCostHintUnrestricted */, 0, 0, 0, 0 };
    return NO_ERROR_;
}
static WINAPI DWORD tt_GetNetworkConnectivityHintForInterface(DWORD idx, ConnectivityHint_ *hint)
{
    if (!hint || !tt_mem_writable(hint, sizeof *hint)) return ERR_INVALID_PARAMETER;
    auto list_sp = interfaces_shared();
    *hint = { hint_level(find_index(*list_sp, idx) ? idx : 0), 1 /* NetworkConnectivityCostHintUnrestricted */, 0, 0, 0, 0 };
    return NO_ERROR_;
}
static WINAPI DWORD tt_NotifyNetworkConnectivityHintChange(hint_cb cb, void *ctx, BOOLEAN init, HANDLE *nh)
{
    if (!nh || !tt_mem_writable(nh, sizeof *nh)) return ERR_INVALID_PARAMETER;
    return subscribe(4, AF_UNSPEC, (void *)cb, ctx, init, nh);
}
static WINAPI DWORD tt_GetIpNetworkConnectionBandwidthEstimates(DWORD idx, DWORD af, BandwidthEst_ *est)
{
    (void)idx;
    if ((af != AF_INET && af != WS_AF_INET6) || !est || !tt_mem_writable(est, sizeof *est))
        return ERR_INVALID_PARAMETER;
    memset(est, 0, sizeof *est);
    est->inbound.bps = 1000000000ull;
    est->outbound.bps = 1000000000ull;
    return NO_ERROR_;
}
static WINAPI DWORD tt_GetWPAOACSupportLevel(void) { return 0; }
static WINAPI TT_NOSP DWORD tt_GetTcpStatisticsEx2(TcpStats2_ *st2, ULONG family)
{
    if (!st2 || !tt_mem_writable(st2, sizeof *st2)) return ERR_INVALID_PARAMETER;
    TCPSTATS_ s1 = {};
    DWORD err = tt_GetTcpStatisticsEx(&s1, family);
    if (err) return err;
    TcpStats2_ out = {};
    out.rto_algo = s1.RtoAlgorithm; out.rto_min = s1.RtoMin; out.rto_max = s1.RtoMax;
    out.max_conn = s1.MaxConn; out.active_opens = s1.ActiveOpens; out.passive_opens = s1.PassiveOpens;
    out.attempt_fails = s1.AttemptFails; out.estab_resets = s1.EstabResets; out.curr_estab = s1.CurrEstab;
    out.in_segs = s1.InSegs; out.out_segs = s1.OutSegs; out.retrans_segs = s1.RetransSegs;
    out.in_errs = s1.InErrs; out.out_rsts = s1.OutRsts; out.num_conns = s1.NumConns;
    return tt_poke_copy(st2, &out, sizeof out) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
static WINAPI TT_NOSP DWORD tt_GetUdpStatisticsEx2(UdpStats2_ *st2, ULONG family)
{
    if (!st2 || !tt_mem_writable(st2, sizeof *st2)) return ERR_INVALID_PARAMETER;
    UDPSTATS_ s1 = {};
    DWORD err = tt_GetUdpStatisticsEx(&s1, family);
    if (err) return err;
    UdpStats2_ out = {};
    out.in_datagrams = s1.InDatagrams; out.no_ports = s1.NoPorts;
    out.in_errors = s1.InErrors; out.out_datagrams = s1.OutDatagrams; out.num_addrs = s1.NumAddrs;
    return tt_poke_copy(st2, &out, sizeof out) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}

/* FL Virtual Interface (6) */
static WINAPI void tt_InitializeFlVirtualInterfaceEntry(void *row)
{
    if (row) (void)tt_poke_zero(row, 64);
}
static WINAPI DWORD tt_CreateFlVirtualInterface(const void *row)
{
    BYTE snap[64];
    if (!row || !tt_peek_copy(snap, row, sizeof snap)) return ERR_INVALID_PARAMETER;
    std::vector<BYTE> raw;
    if (!tt::try_vec_grow(raw, sizeof snap)) return ERROR_NOT_ENOUGH_MEMORY;
    raw.assign(snap, snap + sizeof snap);
    uint64_t luid = 0; memcpy(&luid, snap, 8);
    tt::SysvScopedLock l(g_iphlp_extra_lock);
    if (!g_fl_vifs) g_fl_vifs = new (std::nothrow) std::map<uint64_t, FlVirtIfEntry>;
    if (!g_fl_vifs) return ERROR_NOT_ENOUGH_MEMORY;
    auto it = g_fl_vifs->find(luid);
    if (it != g_fl_vifs->end()) {
        it->second.raw = std::move(raw);
        return NO_ERROR_;
    }
    if (!tt::try_alloc_probe(sizeof(std::pair<const uint64_t, FlVirtIfEntry>) + 64u))
        return ERROR_NOT_ENOUGH_MEMORY;
    g_fl_vifs->emplace(luid, FlVirtIfEntry{ luid, std::move(raw) });
    return NO_ERROR_;
}
static WINAPI DWORD tt_DeleteFlVirtualInterface(const void *row)
{
    uint64_t luid = 0;
    if (!row || !tt_peek_copy(&luid, row, 8)) return ERR_INVALID_PARAMETER;
    tt::SysvScopedLock l(g_iphlp_extra_lock);
    return (g_fl_vifs && g_fl_vifs->erase(luid) > 0) ? NO_ERROR_ : 1168u /* ERROR_NOT_FOUND */;
}
static WINAPI DWORD tt_SetFlVirtualInterface(const void *row) { return tt_CreateFlVirtualInterface(row); }
static WINAPI DWORD tt_GetFlVirtualInterface(void *row)
{
    uint64_t luid = 0;
    if (!row || !tt_mem_writable(row, 64) || !tt_peek_copy(&luid, row, 8)) return ERR_INVALID_PARAMETER;
    BYTE out[64] = {};
    size_t n = 0;
    {
        tt::SysvScopedLock l(g_iphlp_extra_lock);
        if (!g_fl_vifs) return 1168u;
        auto it = g_fl_vifs->find(luid);
        if (it == g_fl_vifs->end()) return 1168u;
        n = std::min<size_t>(sizeof out, it->second.raw.size());
        if (n) memcpy(out, it->second.raw.data(), n);
    }
    return (!n || tt_poke_copy(row, out, n)) ? NO_ERROR_ : ERR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_GetFlVirtualInterfaceTable(USHORT family, void **tbl)
{
    if (!family_arg(family) || !tbl || !tt_mem_writable(tbl, sizeof *tbl)) return ERR_INVALID_PARAMETER;
    if (!tt_poke(tbl, (void *)nullptr)) return ERR_INVALID_PARAMETER;
    DWORD *out = (DWORD *)tt_heap_alloc(16, true);
    if (!out) return ERROR_NOT_ENOUGH_MEMORY;
    if (!mib_track(out)) { tt_heap_free(out); return ERROR_NOT_ENOUGH_MEMORY; }
    if (!tt_poke(tbl, (void *)out)) { tt_FreeMibTable(out); return ERR_INVALID_PARAMETER; }
    return NO_ERROR_;
}

/* Internal* helpers (13) */
static WINAPI DWORD tt_InternalCreateOrRefIpForwardEntry2(DWORD store, void *row)
{
    return tt_InternalCreateIpForwardEntry2(store, row);
}
static WINAPI DWORD tt_InternalGetBoundTcpEndpointTable(void **tbl, HANDLE heap, DWORD flags)
{ return alloc_from_heap(tbl, heap, flags, [&](void *b, DWORD *s) { return tt_GetTcpTable2(b, s, TRUE); }); }
static WINAPI DWORD tt_InternalGetBoundTcp6EndpointTable(void **tbl, HANDLE heap, DWORD flags)
{ return alloc_from_heap(tbl, heap, flags, [&](void *b, DWORD *s) { return tt_GetTcp6Table2(b, s, TRUE); }); }
static WINAPI DWORD tt_InternalGetUdpTable2(void **tbl, HANDLE heap, DWORD flags)
{ return alloc_from_heap(tbl, heap, flags, [&](void *b, DWORD *s) { return tt_GetUdpTable(b, s, TRUE); }); }
static WINAPI DWORD tt_InternalGetUdp6Table2(void **tbl, HANDLE heap, DWORD flags)
{ return alloc_from_heap(tbl, heap, flags, [&](void *b, DWORD *s) { return tt_GetUdp6Table(b, s, TRUE); }); }
static WINAPI DWORD tt_InternalGetTcpDynamicPortRange(USHORT *start, USHORT *count)
{
    if (!start || !tt_mem_writable(start, sizeof *start) || !count || !tt_mem_writable(count, sizeof *count))
        return ERR_INVALID_PARAMETER;
    uint32_t v = g_tcp_dyn_range.load(std::memory_order_acquire);
    *start = (USHORT)(v >> 16); *count = (USHORT)(v & 0xFFFFu);
    return NO_ERROR_;
}
static WINAPI DWORD tt_InternalSetTcpDynamicPortRange(USHORT start, USHORT count)
{
    if (!start || !count || (uint32_t)start + (uint32_t)count > 65536u) return ERR_INVALID_PARAMETER;
    g_tcp_dyn_range.store(((uint32_t)start << 16) | count, std::memory_order_release);
    return NO_ERROR_;
}
static WINAPI DWORD tt_InternalGetUdpDynamicPortRange(USHORT *start, USHORT *count)
{
    if (!start || !tt_mem_writable(start, sizeof *start) || !count || !tt_mem_writable(count, sizeof *count))
        return ERR_INVALID_PARAMETER;
    uint32_t v = g_udp_dyn_range.load(std::memory_order_acquire);
    *start = (USHORT)(v >> 16); *count = (USHORT)(v & 0xFFFFu);
    return NO_ERROR_;
}
static WINAPI DWORD tt_InternalSetUdpDynamicPortRange(USHORT start, USHORT count)
{
    if (!start || !count || (uint32_t)start + (uint32_t)count > 65536u) return ERR_INVALID_PARAMETER;
    g_udp_dyn_range.store(((uint32_t)start << 16) | count, std::memory_order_release);
    return NO_ERROR_;
}
static WINAPI DWORD tt_InternalGetIPPhysicalInterfaceForDestination(const void *dst, DWORD *if_idx, void **handle,
                                                                     void *a4, void *a5, void *a6, void *a7)
{
    (void)a4; (void)a5; (void)a6; (void)a7;
    if (handle) { if (!tt_mem_writable(handle, sizeof *handle) || !tt_poke(handle, (void *)nullptr)) return ERR_INVALID_PARAMETER; }
    DWORD err = tt_GetBestInterfaceEx(dst, if_idx);
    if (err) return err;
    if (handle) return publish_iph_handle(g_phys_if_handles, handle);
    return NO_ERROR_;
}
static WINAPI void tt_CloseGetIPPhysicalInterfaceForDestination(void *handle)
{
    tt::SysvScopedLock l(g_iphlp_extra_lock);
    if (g_phys_if_handles) g_phys_if_handles->erase((uintptr_t)handle);
}
static WINAPI DWORD tt_InternalGetRtcSlotInformation(void *a, void *b, void *c)
{
    (void)a; (void)b; (void)c;
    return ERR_NOT_SUPPORTED;
}
static WINAPI HANDLE tt_InternalIcmpCreateFileEx(DWORD af)
{
    return af == WS_AF_INET6 ? tt_Icmp6CreateFile() : tt_IcmpCreateFile();
}

TT_EXPORTS("iphlpapi", iphlpapi,
    TT_X(SendARP), TT_X(GetExtendedTcpTable), TT_X(GetExtendedUdpTable), TT_X(GetTcpTable), TT_X(GetUdpTable),
    TT_X(GetAdaptersAddresses), TT_X(GetAdaptersInfo), TT_X(GetIfTable2), TT_X(GetIfTable2Ex), TT_X(FreeMibTable), TT_X(GetIfEntry2),
    TT_X(GetIfEntry2Ex), TT_X(GetNumberOfInterfaces), TT_X(GetInterfaceInfo), TT_X(GetIpAddrTable), TT_X(GetNetworkParams),
    TT_X(if_nametoindex), TT_X(if_indextoname), TT_X(ConvertInterfaceIndexToLuid), TT_X(ConvertInterfaceLuidToIndex),
    TT_X(ConvertInterfaceLuidToNameA), TT_X(ConvertInterfaceLuidToNameW), TT_X(ConvertInterfaceNameToLuidA), TT_X(ConvertInterfaceNameToLuidW),
    TT_X(ConvertInterfaceLuidToGuid), TT_X(ConvertInterfaceGuidToLuid), TT_X(GetBestInterface), TT_X(GetBestInterfaceEx), TT_X(GetBestRoute2),
    TT_X(IpReleaseAddress), TT_X(IpRenewAddress), TT_X(NotifyAddrChange), TT_X(NotifyRouteChange), TT_X(CancelIPChangeNotify),
    TT_X(NotifyIpInterfaceChange), TT_X(NotifyUnicastIpAddressChange), TT_X(NotifyRouteChange2), TT_X(CancelMibChangeNotify2),
    TT_X(GetIfTable), TT_X(GetIfEntry), TT_X(GetAdapterIndex), TT_X(GetFriendlyIfIndex), TT_X(GetIpForwardTable), TT_X(GetBestRoute), TT_X(GetIpForwardTable2), TT_X(GetIpNetTable), TT_X(GetIpNetTable2), TT_X(GetUnicastIpAddressTable), TT_X(GetUnicastIpAddressEntry), TT_X(GetAnycastIpAddressTable), TT_X(GetIpInterfaceTable), TT_X(GetIpInterfaceEntry), TT_X(GetIpStatistics), TT_X(GetIpStatisticsEx), TT_X(GetTcpStatistics), TT_X(GetTcpStatisticsEx), TT_X(GetUdpStatistics), TT_X(GetUdpStatisticsEx), TT_X(GetIcmpStatistics), TT_X(GetIcmpStatisticsEx), TT_X(GetTcp6Table), TT_X(GetTcp6Table2), TT_X(GetTcpTable2), TT_X(GetUdp6Table), TT_X(GetOwnerModuleFromTcpEntry), TT_X(GetOwnerModuleFromTcp6Entry), TT_X(GetOwnerModuleFromUdpEntry), TT_X(GetOwnerModuleFromUdp6Entry), TT_X(AllocateAndGetIfTableFromStack), TT_X(AllocateAndGetIpAddrTableFromStack), TT_X(AllocateAndGetIpForwardTableFromStack), TT_X(AllocateAndGetIpNetTableFromStack), TT_X(AllocateAndGetTcpTableFromStack), TT_X(AllocateAndGetUdpTableFromStack), TT_X(AllocateAndGetTcpExTableFromStack), TT_X(ConvertLengthToIpv4Mask), TT_X(ConvertInterfaceAliasToLuid), TT_X(ConvertInterfaceLuidToAlias), TT_X(ConvertGuidToStringA), TT_X(ConvertGuidToStringW), TT_X(ConvertStringToGuidA), TT_X(ConvertStringToGuidW), TT_X(ParseNetworkString), TT_X(CreateSortedAddressPairs), TT_X(GetPerAdapterInfo), TT_X(GetUniDirectionalAdapterInfo), TT_X(GetCurrentThreadCompartmentId), TT_X(SetCurrentThreadCompartmentId), TT_X(AddIPAddress), TT_X(DeleteIPAddress), TT_X(CreateIpForwardEntry), TT_X(DeleteIpForwardEntry), TT_X(SetIpForwardEntry), TT_X(CreateIpNetEntry), TT_X(DeleteIpNetEntry), TT_X(SetIpNetEntry), TT_X(FlushIpNetTable), TT_X(CreateProxyArpEntry), TT_X(DeleteProxyArpEntry), TT_X(SetIfEntry), TT_X(SetIpStatistics), TT_X(SetIpTTL), TT_X(SetTcpEntry), TT_X(EnableRouter), TT_X(UnenableRouter), TT_X(IcmpCreateFile), TT_X(Icmp6CreateFile), TT_X(IcmpCloseHandle), TT_X(IcmpSendEcho), TT_X(IcmpSendEcho2), TT_X(IcmpSendEcho2Ex), TT_X(Icmp6SendEcho2), TT_X(IcmpParseReplies), TT_X(Icmp6ParseReplies), TT_X(GetRTTAndHopCount),
    TT_X(GetPerTcpConnectionEStats), TT_X(GetPerTcp6ConnectionEStats), TT_X(SetPerTcpConnectionEStats), TT_X(SetPerTcp6ConnectionEStats),
    TT_X(ConvertIpv4MaskToLength), TT_X(InitializeIpForwardEntry), TT_X(InitializeIpInterfaceEntry), TT_X(InitializeUnicastIpAddressEntry),
    TT_X(GetIpForwardEntry2), TT_X(GetIpNetEntry2), TT_X(GetAnycastIpAddressEntry), TT_X(GetIpPathTable), TT_X(GetIpPathEntry),
    TT_X(GetIfStackTable), TT_X(GetInvertedIfStackTable), TT_X(GetMulticastIpAddressTable), TT_X(GetMulticastIpAddressEntry),
    TT_X(GetAdapterOrderMap), TT_X(GetIpErrorString), TT_X(NotifyStableUnicastIpAddressTable), TT_X(GetSessionCompartmentId), TT_X(SetSessionCompartmentId),
    TT_X(GetTeredoPort), TT_X(GetNetworkInformation),
    TT_X(CreatePersistentTcpPortReservation), TT_X(DeletePersistentTcpPortReservation), TT_X(LookupPersistentTcpPortReservation),
    TT_X(CreatePersistentUdpPortReservation), TT_X(DeletePersistentUdpPortReservation), TT_X(LookupPersistentUdpPortReservation),
    TT_X(CreateAnycastIpAddressEntry), TT_X(DeleteAnycastIpAddressEntry),
    TT_X(CreateUnicastIpAddressEntry), TT_X(DeleteUnicastIpAddressEntry), TT_X(SetUnicastIpAddressEntry),
    TT_X(CreateIpForwardEntry2), TT_X(DeleteIpForwardEntry2), TT_X(SetIpForwardEntry2),
    TT_X(CreateIpNetEntry2), TT_X(DeleteIpNetEntry2), TT_X(SetIpNetEntry2),
    TT_X(FlushIpNetTable2), TT_X(FlushIpPathTable), TT_X(ResolveIpNetEntry2), TT_X(ResolveNeighbor),
    TT_X(SetIpInterfaceEntry), TT_X(SetIpStatisticsEx), TT_X(SetNetworkInformation),
    TT_X(DisableMediaSense), TT_X(RestoreMediaSense), TT_X(NotifyTeredoPortChange),
    TT_X(NhpAllocateAndGetInterfaceInfoFromStack), TT_X(AllocateAndGetInterfaceInfoFromStack), TT_X(AllocateAndGetArpEntTableFromStack),
    TT_X(ConvertInterfacePhysicalAddressToLuid),
    TT_X(ConvertRemoteInterfaceAliasToLuid), TT_X(ConvertRemoteInterfaceGuidToLuid), TT_X(ConvertRemoteInterfaceIndexToLuid),
    TT_X(ConvertRemoteInterfaceLuidToAlias), TT_X(ConvertRemoteInterfaceLuidToGuid), TT_X(ConvertRemoteInterfaceLuidToIndex),
    { "_PfCreateInterface@24", (void *)tt_PfCreateInterface }, { "_PfDeleteInterface@4", (void *)tt_PfDeleteInterface },
    { "_PfBindInterfaceToIPAddress@12", (void *)tt_PfBindInterfaceToIPAddress }, { "_PfUnBindInterface@4", (void *)tt_PfUnBindInterface },
    { "_PfAddFiltersToInterface@24", (void *)tt_PfAddFiltersToInterface },
    { "_PfAddGlobalFilterToInterface@8", (void *)tt_PfAddGlobalFilterToInterface },
    { "_PfBindInterfaceToIndex@16", (void *)tt_PfBindInterfaceToIndex },
    { "_PfDeleteLog@0", (void *)tt_PfDeleteLog },
    { "_PfGetInterfaceStatistics@16", (void *)tt_PfGetInterfaceStatistics },
    { "_PfMakeLog@4", (void *)tt_PfMakeLog },
    { "_PfRebindFilters@8", (void *)tt_PfRebindFilters },
    { "_PfRemoveFilterHandles@12", (void *)tt_PfRemoveFilterHandles },
    { "_PfRemoveFiltersFromInterface@20", (void *)tt_PfRemoveFiltersFromInterface },
    { "_PfRemoveGlobalFilterFromInterface@8", (void *)tt_PfRemoveGlobalFilterFromInterface },
    { "_PfSetLogBuffer@28", (void *)tt_PfSetLogBuffer },
    { "_PfTestPacket@20", (void *)tt_PfTestPacket },
    TT_X(ConvertStringToInterfacePhysicalAddress),
    TT_X(CPNatfwtCreateProviderInstance), TT_X(CPNatfwtDeregisterProviderInstance),
    TT_X(CPNatfwtDestroyProviderInstance), TT_X(CPNatfwtIndicateReceivedBuffers),
    TT_X(CPNatfwtRegisterProviderInstance),
    TT_X(do_echo_rep), TT_X(do_echo_req), TT_X(register_icmp),
    TT_X(FlushIpNetTableFromStack), TT_X(GetBestInterfaceFromStack), TT_X(GetBestRouteFromStack),
    TT_X(GetIcmpStatsFromStack), TT_X(GetIfEntryFromStack), TT_X(GetIfTableFromStack),
    TT_X(GetIgmpList), TT_X(GetIpAddrTableFromStack), TT_X(GetIpForwardTableFromStack),
    TT_X(GetIpNetTableFromStack), TT_X(GetIpStatsFromStack),
    TT_X(GetOwnerModuleFromPidAndInfo),
    TT_X(GetPerTcp6ConnectionStats), TT_X(GetPerTcpConnectionStats),
    TT_X(SetPerTcp6ConnectionStats), TT_X(SetPerTcpConnectionStats),
    TT_X(GetTcpStatsFromStack), TT_X(GetTcpTableFromStack),
    TT_X(GetUdpStatsFromStack), TT_X(GetUdpTableFromStack),
    TT_X(InternalCleanupPersistentStore),
    TT_X(InternalCreateAnycastIpAddressEntry), TT_X(InternalCreateIpForwardEntry), TT_X(InternalCreateIpForwardEntry2),
    TT_X(InternalCreateIpNetEntry), TT_X(InternalCreateIpNetEntry2), TT_X(InternalCreateUnicastIpAddressEntry),
    TT_X(InternalDeleteAnycastIpAddressEntry), TT_X(InternalDeleteIpForwardEntry), TT_X(InternalDeleteIpForwardEntry2),
    TT_X(InternalDeleteIpNetEntry), TT_X(InternalDeleteIpNetEntry2), TT_X(InternalDeleteUnicastIpAddressEntry),
    TT_X(InternalFindInterfaceByAddress),
    TT_X(InternalGetAnycastIpAddressEntry), TT_X(InternalGetAnycastIpAddressTable),
    TT_X(InternalGetForwardIpTable2), TT_X(InternalGetIfEntry2), TT_X(InternalGetIfTable), TT_X(InternalGetIfTable2),
    TT_X(InternalGetIpAddrTable), TT_X(InternalGetIpForwardEntry2), TT_X(InternalGetIpForwardTable),
    TT_X(InternalGetIpInterfaceEntry), TT_X(InternalGetIpInterfaceTable),
    TT_X(InternalGetIpNetEntry2), TT_X(InternalGetIpNetTable), TT_X(InternalGetIpNetTable2),
    TT_X(InternalGetMulticastIpAddressEntry), TT_X(InternalGetMulticastIpAddressTable),
    TT_X(InternalGetTcp6Table2), TT_X(InternalGetTcp6TableWithOwnerModule), TT_X(InternalGetTcp6TableWithOwnerPid),
    TT_X(InternalGetTcpTable), TT_X(InternalGetTcpTable2), TT_X(InternalGetTcpTableEx),
    TT_X(InternalGetTcpTableWithOwnerModule), TT_X(InternalGetTcpTableWithOwnerPid),
    TT_X(InternalGetTunnelPhysicalAdapter),
    TT_X(InternalGetUdp6TableWithOwnerModule), TT_X(InternalGetUdp6TableWithOwnerPid),
    TT_X(InternalGetUdpTable), TT_X(InternalGetUdpTableEx),
    TT_X(InternalGetUdpTableWithOwnerModule), TT_X(InternalGetUdpTableWithOwnerPid),
    TT_X(InternalGetUnicastIpAddressEntry), TT_X(InternalGetUnicastIpAddressTable),
    TT_X(InternalSetIfEntry), TT_X(InternalSetIpForwardEntry), TT_X(InternalSetIpForwardEntry2),
    TT_X(InternalSetIpInterfaceEntry), TT_X(InternalSetIpNetEntry), TT_X(InternalSetIpNetEntry2),
    TT_X(InternalSetIpStats), TT_X(InternalSetTcpEntry), TT_X(InternalSetTeredoPort),
    TT_X(InternalSetUnicastIpAddressEntry),
    TT_X(IsLocalAddress),
    TT_X(NhGetGuidFromInterfaceName), TT_X(NhGetInterfaceDescriptionFromGuid),
    TT_X(NhGetInterfaceNameFromDeviceGuid), TT_X(NhGetInterfaceNameFromGuid),
    TT_X(NhpGetInterfaceIndexFromStack), TT_X(NotifyRouteChangeEx),
    TT_X(NTPTimeToNTFileTime), TT_X(NTTimeToNTPTime),
    TT_X(SetAdapterIpAddress), TT_X(SetBlockRoutes),
    TT_X(SetIfEntryToStack), TT_X(SetIpForwardEntryToStack), TT_X(SetIpMultihopRouteEntryToStack),
    TT_X(SetIpNetEntryToStack), TT_X(SetIpRouteEntryToStack), TT_X(SetIpStatsToStack),
    TT_X(SetProxyArpEntryToStack), TT_X(SetRouteWithRef), TT_X(SetTcpEntryToStack),
    TT_X(CancelIfTimestampConfigChange), TT_X(CaptureInterfaceHardwareCrossTimestamp), TT_X(CloseCompartment),
    TT_X(CloseGetIPPhysicalInterfaceForDestination), TT_X(ConvertCompartmentGuidToId), TT_X(ConvertCompartmentIdToGuid),
    TT_X(CreateCompartment), TT_X(CreateFlVirtualInterface), TT_X(DeleteCompartment), TT_X(DeleteFlVirtualInterface),
    TT_X(FreeDnsSettings), TT_X(FreeInterfaceDnsSettings), TT_X(GetCurrentThreadCompartmentScope),
    TT_X(GetDefaultCompartmentId), TT_X(GetDnsSettings), TT_X(GetFlVirtualInterface), TT_X(GetFlVirtualInterfaceTable),
    TT_X(GetInterfaceActiveTimestampCapabilities), TT_X(GetInterfaceCompartmentId),
    TT_X(GetInterfaceCurrentTimestampCapabilities), TT_X(GetInterfaceDnsSettings),
    TT_X(GetInterfaceHardwareTimestampCapabilities), TT_X(GetInterfaceSupportedTimestampCapabilities),
    TT_X(GetIpNetworkConnectionBandwidthEstimates), TT_X(GetJobCompartmentId), TT_X(GetNetworkConnectivityHint),
    TT_X(GetNetworkConnectivityHintForInterface), TT_X(GetTcpStatisticsEx2), TT_X(GetUdpStatisticsEx2),
    TT_X(GetWPAOACSupportLevel), TT_X(InitializeCompartmentEntry), TT_X(InitializeFlVirtualInterfaceEntry),
    TT_X(InternalCreateOrRefIpForwardEntry2), TT_X(InternalGetBoundTcp6EndpointTable),
    TT_X(InternalGetBoundTcpEndpointTable), TT_X(InternalGetIPPhysicalInterfaceForDestination),
    TT_X(InternalGetRtcSlotInformation), TT_X(InternalGetTcpDynamicPortRange), TT_X(InternalGetUdp6Table2),
    TT_X(InternalGetUdpDynamicPortRange), TT_X(InternalGetUdpTable2), TT_X(InternalIcmpCreateFileEx),
    TT_X(InternalSetTcpDynamicPortRange), TT_X(InternalSetUdpDynamicPortRange), TT_X(NotifyCompartmentChange),
    TT_X(NotifyIfTimestampConfigChange), TT_X(NotifyNetworkConnectivityHintChange), TT_X(OpenCompartment),
    TT_X(RegisterInterfaceTimestampConfigChange), TT_X(SetCurrentThreadCompartmentScope), TT_X(SetDnsSettings),
    TT_X(SetFlVirtualInterface), TT_X(SetInterfaceDnsSettings), TT_X(SetJobCompartmentId),
    TT_X(UnregisterInterfaceTimestampConfigChange))
#if TT_64
TT_EXPORTS("iphlpapi", iphlpapi_pf64,
    TT_X(PfAddFiltersToInterface), TT_X(PfAddGlobalFilterToInterface), TT_X(PfBindInterfaceToIPAddress),
    TT_X(PfBindInterfaceToIndex), TT_X(PfCreateInterface), TT_X(PfDeleteInterface), TT_X(PfDeleteLog),
    TT_X(PfGetInterfaceStatistics), TT_X(PfMakeLog), TT_X(PfRebindFilters), TT_X(PfRemoveFilterHandles),
    TT_X(PfRemoveFiltersFromInterface), TT_X(PfRemoveGlobalFilterFromInterface), TT_X(PfSetLogBuffer),
    TT_X(PfTestPacket), TT_X(PfUnBindInterface))
#endif
