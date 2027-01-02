/* ws2_32_dns.cpp: name resolution, protocols, WSAAsyncGetXByY, GetAddrInfoExW, address strings (split from ws2_32.cpp) */
#include "ws2_32_internal.h"
#include "util/code_ptr.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "iphlpapi_shared.h"
#include "rpc_server_flag.h"
#include "util/host_clock.h"
#include "util/idn.h"
#include "util/known_wait.h"
#include "util/rwlock.h"
#include "util/io_threads.h"
#include "util/nosuspend.h"
#include "util/plain_lock.h"
#include "util/readlink_str.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include <array>
#include <limits>
#include <new>
#include <signal.h>
#include <unistd.h>
#include <unordered_map>

extern "C" volatile int tt_process_exiting;

extern bool tt_mdns_resolve_local(const char *name, bool want_v4, bool want_v6,
                                  std::vector<uint32_t> &v4_out, std::vector<std::array<uint8_t, 16>> &v6_out);

/* ------------------------------------------------------------------ name resolution */

typedef struct ws_addrinfo {
    int ai_flags, ai_family, ai_socktype, ai_protocol;
    size_t ai_addrlen;
    char *ai_canonname;
    void *ai_addr;
    struct ws_addrinfo *ai_next;
} ws_addrinfo;
typedef struct ws_addrinfow {
    int ai_flags, ai_family, ai_socktype, ai_protocol;
    size_t ai_addrlen;
    WCHAR *ai_canonname;
    void *ai_addr;
    struct ws_addrinfow *ai_next;
} ws_addrinfow;

static int ai_flags_from_win(int f)
{
    int r = f & (AI_PASSIVE | AI_CANONNAME | AI_NUMERICHOST);
    if (f & 0x00020000) r |= AI_CANONNAME;   /* AI_FQDN */
    if (f & 0x0008) r |= AI_NUMERICSERV;
    if (f & 0x0100) r |= AI_ALL;
    if (f & 0x0400) r |= AI_ADDRCONFIG;
    if (f & 0x0800) r |= AI_V4MAPPED;
    return r;
}
static bool has_connected_non_loopback()
{
    struct ifaddrs *ifs = nullptr;
    if (getifaddrs(&ifs)) return true;
    bool found = false;
    for (struct ifaddrs *i = ifs; i; i = i->ifa_next) {
        if (i->ifa_addr && (i->ifa_addr->sa_family == AF_INET || i->ifa_addr->sa_family == AF_INET6) &&
            (i->ifa_flags & IFF_UP) && (i->ifa_flags & IFF_RUNNING) && !(i->ifa_flags & IFF_LOOPBACK)) {
            found = true;
            break;
        }
    }
    freeifaddrs(ifs);
    return found;
}
int tt_ws2::eai_to_wsa(int e)
{
    switch (e) {
    /* Win11 returns WSAHOST_NOT_FOUND (not WSATRY_AGAIN) when offline with no connected non-loopback adapter. */
    case EAI_AGAIN: return has_connected_non_loopback() ? WSATRY_AGAIN : WSAHOST_NOT_FOUND;
    case EAI_BADFLAGS: return WSAEINVAL;
    case EAI_FAIL: return WSANO_RECOVERY;
    case EAI_FAMILY: return WSAEAFNOSUPPORT;
    case EAI_MEMORY: return 8;
    case EAI_NONAME: return WSAHOST_NOT_FOUND;
    case EAI_OVERFLOW: return WSAEFAULT;   /* a name or service buffer too small */
    case EAI_SERVICE: return WSATYPE_NOT_FOUND;
    case EAI_SOCKTYPE: return WSAESOCKTNOSUPPORT;
#ifdef EAI_NODATA
    case EAI_NODATA: return WSAHOST_NOT_FOUND;
#endif
#ifdef EAI_ADDRFAMILY
    case EAI_ADDRFAMILY: return WSAHOST_NOT_FOUND;   /* a literal of another family than the hints': no such host on Windows */
#endif
    default: return WSANO_RECOVERY;
    }
}

/* each result node is one malloc block: node + sockaddr + canonical name */
static bool default_route_if(bool v6, char name[IF_NAMESIZE]);
static bool global_ipv6(const sockaddr *sa)
{
    if (!sa || sa->sa_family != AF_INET6) return false;
    const in6_addr *a = &((const sockaddr_in6 *)sa)->sin6_addr;
    return !IN6_IS_ADDR_LINKLOCAL(a) && !IN6_IS_ADDR_LOOPBACK(a) && !IN6_IS_ADDR_UNSPECIFIED(a) &&
           !IN6_IS_ADDR_V4MAPPED(a) && (a->s6_addr[0] & 0xFE) != 0xFC;   /* exclude ULA fc00::/7 */
}
/* A name looked up without a family or for IPv6: Windows returns no IPv6 addresses while the machine has only
 * loopback, link-local, ULA, or disconnected interfaces, or no IPv6 default route, and WSANO_DATA when nothing
 * else is left (observed: Wine's protocol.c test_getaddrinfo; a client would try an address it cannot reach first). */
static bool ipv6_out_of_reach(const addrinfo *res)
{
    bool v6 = false;
    for (const addrinfo *a = res; a && !v6; a = a->ai_next) v6 = global_ipv6(a->ai_addr);
    if (!v6) return false;
    char dflt[IF_NAMESIZE];
    if (default_route_if(true, dflt) && !dflt[0]) return true;
    struct ifaddrs *ifs = nullptr;
    if (getifaddrs(&ifs)) return false;
    bool have = false;
    for (struct ifaddrs *i = ifs; i && !have; i = i->ifa_next) {
        if (!i->ifa_addr || (i->ifa_flags & (IFF_UP | IFF_RUNNING)) != (IFF_UP | IFF_RUNNING) || (i->ifa_flags & IFF_LOOPBACK)) continue;
        have = global_ipv6(i->ifa_addr);
    }
    freeifaddrs(ifs);
    return !have;
}
enum AiNodeKind : uint8_t { AI_KIND_A = 1, AI_KIND_W = 2, AI_KIND_EXW = 3 };
static pthread_mutex_t g_ai_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<void *, AiNodeKind> g_ai_nodes;
static void *ai_alloc(size_t sz, AiNodeKind kind)
{
    void *p = calloc(1, sz);
    if (!p) return nullptr;
    {
        tt::SysvScopedLock l(g_ai_lock);
        if (!g_ai_nodes.count(p) && !tt::try_hash_insert_probe(g_ai_nodes)) {
            l.unlock();
            free(p);
            return nullptr;
        }
        g_ai_nodes[p] = kind;
    }
    return p;
}
static WINAPI void ai_free_list(void *a, size_t next_off, AiNodeKind kind)
{
    while (a) {
        {
            tt::ScopedLock l(g_ai_lock);
            auto it = g_ai_nodes.find(a);
            if (it == g_ai_nodes.end() || it->second != kind) break;
            g_ai_nodes.erase(it);
        }
        void *n = nullptr;
        memcpy(&n, (const char *)a + next_off, sizeof n);
        free(a);
        a = n;
    }
}
static WINAPI void tt_freeaddrinfo(ws_addrinfo *a);
/* drop_ipv6: without the global IPv6 addresses (the canonical name stays with the first entry); 0 or
 * WSA_NOT_ENOUGH_MEMORY (*out NULL) */
static int convert_ai(const addrinfo *res, bool drop_ipv6, ws_addrinfo **out)
{
    ws_addrinfo *head = nullptr, **tail = &head;
    *out = nullptr;
    const char *canon = res ? res->ai_canonname : nullptr;
    for (const addrinfo *a = res; a; a = a->ai_next) {
        if (drop_ipv6 && global_ipv6(a->ai_addr)) continue;
        const char *name = a->ai_canonname ? a->ai_canonname : head ? nullptr : canon;
        size_t cn = name ? strlen(name) + 1 : 0;
        uint8_t *blk = (uint8_t *)ai_alloc(sizeof(ws_addrinfo) + a->ai_addrlen + cn + 8, AI_KIND_A);
        if (!blk) { tt_freeaddrinfo(head); return 8 /* WSA_NOT_ENOUGH_MEMORY */; }
        ws_addrinfo *w = (ws_addrinfo *)blk;
        w->ai_flags = 0; w->ai_family = family_to_win(a->ai_family); w->ai_socktype = a->ai_socktype; w->ai_protocol = a->ai_protocol;
        w->ai_addrlen = a->ai_addrlen;
        w->ai_addr = blk + sizeof(ws_addrinfo);
        memcpy(w->ai_addr, a->ai_addr, a->ai_addrlen);
        ((uint16_t *)w->ai_addr)[0] = (uint16_t)family_to_win(a->ai_family);
        if (cn) { w->ai_canonname = (char *)blk + sizeof(ws_addrinfo) + a->ai_addrlen; memcpy(w->ai_canonname, name, cn); }
        *tail = w; tail = &w->ai_next;
    }
    *out = head;
    return 0;
}

/* The computer's own names (the prefix's persisted DNS host name and NetBIOS name, src/fingerprint.cpp) resolve
 * as the host itself, as Windows resolves its own name locally: they need not be the Linux host's current name.
 * The adapters' addresses, as Windows answers for its own name: the connected (up and running), non-loopback ones (link-local IPv6 with its scope), loopback only on
 * a machine without any (bug: "localhost", so a LAN game host advertised 127.0.0.1 to its peers). */
/* the interface of the default route with the lowest metric ("" if none): /proc/net/route (IPv4) or
 * /proc/net/ipv6_route (IPv6; lo's unreachable default skipped) */
static bool default_route_if(bool v6, char name[IF_NAMESIZE])
{
    name[0] = 0;
    FILE *f = fopen(v6 ? "/proc/net/ipv6_route" : "/proc/net/route", "re");
    if (!f) return false;
    std::string line;
    unsigned long best = ~0ul;
    while (tt_getline_str(f, line)) {
        char dev[IF_NAMESIZE + 1] = "";
        unsigned long metric = 0, flags = 0;
        bool dflt;
        if (v6) {
            char dst[33], src[33], hop[33]; unsigned plen, slen, ref, use;
            if (sscanf(line.c_str(), "%32s %x %32s %x %32s %lx %x %x %lx %16s", dst, &plen, src, &slen, hop, &metric, &ref, &use, &flags, dev) != 10) continue;
            dflt = !plen && !strcmp(dst, "00000000000000000000000000000000") && strcmp(dev, "lo");
        } else {
            unsigned long dst, gw, mask; unsigned ref, use;
            if (sscanf(line.c_str(), "%16s %lx %lx %lx %u %u %lu %lx", dev, &dst, &gw, &flags, &ref, &use, &metric, &mask) != 8) continue;   /* the header line fails */
            dflt = !dst && !mask;
        }
        if (dflt && (flags & 1 /* RTF_UP */) && !(flags & 0x200 /* RTF_REJECT */) && metric < best) { best = metric; memcpy(name, dev, IF_NAMESIZE); name[IF_NAMESIZE - 1] = 0; }
    }
    fclose(f);
    return true;
}
static int own_addresses(const char *service, const addrinfo *hints, addrinfo **res)
{
    int fam = hints ? hints->ai_family : AF_UNSPEC;
    struct ifaddrs *ifs = nullptr;
    addrinfo *head = nullptr, **tail = &head;
    int last = EAI_NONAME;
    if (!getifaddrs(&ifs)) {
        for (int pass6 = 1; pass6 >= 0; pass6--) {   /* IPv6 first, as Windows orders its own addresses */
            int want_fam = pass6 ? AF_INET6 : AF_INET;
            if (fam != AF_UNSPEC && fam != want_fam) continue;
            bool has_fam = false;
            for (struct ifaddrs *i = ifs; i; i = i->ifa_next) {
                if (i->ifa_addr && (i->ifa_flags & IFF_UP) && (i->ifa_flags & IFF_RUNNING) &&
                    !(i->ifa_flags & IFF_LOOPBACK) && i->ifa_addr->sa_family == want_fam) {
                    has_fam = true;
                    break;
                }
            }
            if (!has_fam) continue;
            /* the default route's adapter first, then the others in interface order: Windows orders by interface
             * metric, which puts the adapter with the default route first (bug: a docker0/virbr0/wg0 with a lower
             * index came first, gethostbyname(own name)[0] was its address) */
            char dflt[IF_NAMESIZE];
            default_route_if(pass6, dflt);
            for (int rank = 0; rank < 2; rank++) {
                if (!rank && !dflt[0]) continue;
                for (struct ifaddrs *i = ifs; i; i = i->ifa_next) {
                    if ((!rank) != (i->ifa_name && !strcmp(i->ifa_name, dflt))) continue;
                    /* connected only: up with a carrier (bug: a no-carrier docker0/virbr0 that is up was listed; Windows
                     * skips disconnected adapters, iphlpapi.cpp up()) */
                    if (!i->ifa_addr || !(i->ifa_flags & IFF_UP) || !(i->ifa_flags & IFF_RUNNING) || (i->ifa_flags & IFF_LOOPBACK)) continue;
                    int f = i->ifa_addr->sa_family;
                    if ((f != AF_INET && f != AF_INET6) || (f == AF_INET6) != (bool)pass6 || (fam != AF_UNSPEC && fam != f)) continue;
                    char a[INET6_ADDRSTRLEN + IF_NAMESIZE + 2] = "";
                    if (f == AF_INET) inet_ntop(AF_INET, &((sockaddr_in *)i->ifa_addr)->sin_addr, a, sizeof a);
                    else {
                        const sockaddr_in6 *s6 = (const sockaddr_in6 *)i->ifa_addr;
                        inet_ntop(AF_INET6, &s6->sin6_addr, a, sizeof a);
                        if (s6->sin6_scope_id && i->ifa_name) { strncat(a, "%", sizeof a - strlen(a) - 1); strncat(a, i->ifa_name, sizeof a - strlen(a) - 1); }
                    }
                    addrinfo h = hints ? *hints : addrinfo{};
                    h.ai_flags = (h.ai_flags | AI_NUMERICHOST) & ~(AI_CANONNAME | AI_ADDRCONFIG);
                    h.ai_family = f; h.ai_addrlen = 0; h.ai_addr = nullptr; h.ai_canonname = nullptr; h.ai_next = nullptr;
                    addrinfo *r = nullptr;
                    last = getaddrinfo(a, service, &h, &r);
                    if (last || !r) continue;
                    *tail = r;   /* one chain: glibc's freeaddrinfo frees node by node */
                    while (*tail) tail = &(*tail)->ai_next;
                }
            }
        }
        freeifaddrs(ifs);
    }
    if (head) { *res = head; return 0; }
    return getaddrinfo("localhost", service, hints, res);   /* no adapter with an address */
}
static bool own_name(const char *node)   /* "" is the own machine too */
{
    return node && (!*node || !strcasecmp(node, tt_fp::dns_host_name().c_str()) || !strcasecmp(node, tt_fp::computer_name().c_str()));
}
int tt_ws2::host_getaddrinfo(const char *node, const char *service, const addrinfo *hints, addrinfo **res)
{
    /* the own names: the adapters' addresses, as Windows answers them (bug: the Linux host's name was resolved first,
     * and /etc/hosts' "127.0.1.1 <hostname>" of Debian/Arch-style hosts made gethostbyname(own name) 127.0.1.1:
     * Guild Wars 2 logged "IpAddr: 127.0.1.1", a LAN host advertised loopback to its peers) */
    if (own_name(node))
        return own_addresses(service, hints, res);
    return getaddrinfo(node, service, hints, res);
}
/* TITANIA_DEBUG: what a name resolved to (a login sequence cannot be read from a log without it); TEB-free */
static __attribute__((noinline, cold)) void trace_gai(const char *node, const char *service, int r, const addrinfo *res)
{
    char list[400] = ""; size_t o = 0; int n = 0;
    for (const addrinfo *a = res; a && o + 64 < sizeof list; a = a->ai_next, n++) {
        char ip[INET6_ADDRSTRLEN] = "?";
        if (a->ai_family == AF_INET && a->ai_addr) inet_ntop(AF_INET, &((const sockaddr_in *)a->ai_addr)->sin_addr, ip, sizeof ip);
        else if (a->ai_family == AF_INET6 && a->ai_addr) inet_ntop(AF_INET6, &((const sockaddr_in6 *)a->ai_addr)->sin6_addr, ip, sizeof ip);
        o += (size_t)snprintf(list + o, sizeof list - o, "%s%s", n ? ", " : "", ip);
    }
    if (r) tt_log("getaddrinfo(%s, %s) failed: %s (WSA %d)\n", node ? node : "(null)", service ? service : "(null)", gai_strerror(r), eai_to_wsa(r));
    else tt_log("getaddrinfo(%s, %s) -> %s\n", node ? node : "(null)", service ? service : "(null)", list);
}
/* an IPv6 literal, also with a numeric scope id ("fe80::1%4") */
static bool ipv6_literal(const char *s)
{
    char addr[INET6_ADDRSTRLEN]; in6_addr a;
    const char *pct = strchr(s, '%');
    size_t n = pct ? (size_t)(pct - s) : strlen(s);
    if (n >= sizeof addr) return false;
    memcpy(addr, s, n); addr[n] = 0;
    if (inet_pton(AF_INET6, addr, &a) != 1) return false;
    if (pct) { if (!pct[1]) return false; for (const char *d = pct + 1; *d; d++) if (*d < '0' || *d > '9') return false; }
    return true;
}
/* Windows takes an IPv6 literal in brackets, also with a scope id and with a port after it (which it ignores):
 * "[::1]", "[::1]:80", "[fe80::1%4]" */
static const char *unbracket(const char *node, char *buf, size_t cap)
{
    const char *end = node && node[0] == '[' ? strchr(node, ']') : nullptr;
    size_t n = end ? (size_t)(end - node - 1) : 0;
    if (!end || !n || n >= cap || (end[1] && end[1] != ':')) return node;
    memcpy(buf, node + 1, n); buf[n] = 0;
    return ipv6_literal(buf) ? buf : node;
}
/* The resolver cache, as Windows' DNS client keeps one: a game resolving its servers every few seconds (or a
 * retry loop on a dead name) waited for the host resolver each time. getaddrinfo_core's finished results, keyed by
 * the lower-case name and everything else that shapes them; names only (no literals, numeric-only lookups or own
 * names). FIFO of 256; flushed by DnsFlushResolverCache* and by adapter, address or route changes (iphlpapi.cpp).
 * shortcut: fixed lifetimes (the host resolver does not report record TTLs), use the records' TTL if one ever does */
namespace {
constexpr uint64_t DNS_POSITIVE_MS = 30000, DNS_NEGATIVE_MS = 2000, DNS_RESOLV_CHECK_MS = 100;
struct dns_entry { std::string key; uint64_t expires; int err; std::shared_ptr<const ws_addrinfo> res; };
struct resolv_stamp {
    bool valid, exists;
    dev_t dev; ino_t ino; off_t size;
    int64_t mtime_sec, ctime_sec; long mtime_nsec, ctime_nsec;
    bool eq(const resolv_stamp &o) const {
        return exists == o.exists && dev == o.dev && ino == o.ino && size == o.size &&
               mtime_sec == o.mtime_sec && mtime_nsec == o.mtime_nsec &&
               ctime_sec == o.ctime_sec && ctime_nsec == o.ctime_nsec;
    }
};
pthread_rwlock_t dns_lock = PTHREAD_RWLOCK_INITIALIZER;
dns_entry dns_cache[256];
std::unordered_map<std::string, uint16_t> dns_index;
unsigned dns_next, dns_gen;   /* dns_gen: bumped by every flush, so a lookup that raced one is not stored */
resolv_stamp dns_resolv_stamp;
uint64_t dns_resolv_checked_ms;
struct dns_inflight {
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    bool done = false;
    bool valid = false;
    int err = 0;
    std::shared_ptr<const ws_addrinfo> res;
    uint32_t waiters = 1;
    pid_t lead_tid = 0;
    bool in_map = true;
    dns_inflight *next_retired = nullptr;
};
pthread_mutex_t dns_sf_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<std::string, dns_inflight *> dns_sf_map;
dns_inflight *dns_sf_retired = nullptr;
uint32_t dns_sf_abandoned = 0;
static void dns_sf_drain_retired();
TT_RETIRE_DRAIN_HOOK(g_dns_sf_retire_hook, dns_sf_drain_retired);
static void dns_sf_retire_locked(dns_inflight *inf)
{
    inf->next_retired = __atomic_load_n(&dns_sf_retired, __ATOMIC_RELAXED);
    __atomic_store_n(&dns_sf_retired, inf, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_dns_sf_retire_hook);
}
static void dns_sf_repush(void *p)
{
    auto *list = static_cast<dns_inflight *>(p);
    if (!list) return;
    dns_inflight *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    tt::PlainLock lk(dns_sf_lock);
    tail->next_retired = __atomic_load_n(&dns_sf_retired, __ATOMIC_RELAXED);
    __atomic_store_n(&dns_sf_retired, list, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_dns_sf_retire_hook);
}
static void dns_sf_drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&dns_sf_retired, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&dns_sf_abandoned, __ATOMIC_ACQUIRE), 1))
        return;
    if (tt_nosuspend != 0 || tt_unwind_ending) {
        tt_retire_drain_mark(&g_dns_sf_retire_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, dns_sf_repush, /*at_end=*/true);
    dns_inflight *list = nullptr;
    {
        tt::SysvScopedLock lk(dns_sf_lock);
        if (__atomic_load_n(&dns_sf_abandoned, __ATOMIC_ACQUIRE) != 0) {
            for (auto it = dns_sf_map.begin(); it != dns_sf_map.end(); ) {
                if (it->second->done) {
                    dns_inflight *inf = it->second;
                    inf->in_map = false;
                    it = dns_sf_map.erase(it);
                    if (inf->waiters == 0) dns_sf_retire_locked(inf);
                } else ++it;
            }
            __atomic_store_n(&dns_sf_abandoned, 0u, __ATOMIC_RELEASE);
        }
        list = __atomic_load_n(&dns_sf_retired, __ATOMIC_RELAXED);
        __atomic_store_n(&dns_sf_retired, (dns_inflight *)nullptr, __ATOMIC_RELEASE);
        repush.held(list);
    }
    while (list) {
        dns_inflight *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            cur->next_retired = nullptr;
            repush.held(list);
        }
        pthread_cond_destroy(&cur->cv);
        delete cur;
    }
    repush.end();
}
static void dns_sf_lead_undo(void *p)
{
    auto *inf = static_cast<dns_inflight *>(p);
    if (!inf) return;
    tt::PlainLock lk(dns_sf_lock);
    inf->done = true;
    if (inf->in_map) {
        __atomic_fetch_add(&dns_sf_abandoned, 1u, __ATOMIC_RELEASE);
        tt_retire_drain_mark(&g_dns_sf_retire_hook);
    }
    pthread_cond_broadcast(&inf->cv);
    if (--inf->waiters == 0 && !inf->in_map) dns_sf_retire_locked(inf);
}
static void dns_sf_wait_undo(void *p)
{
    auto *inf = static_cast<dns_inflight *>(p);
    if (!inf) return;
    tt::PlainLock lk(dns_sf_lock);
    if (--inf->waiters == 0 && !inf->in_map) dns_sf_retire_locked(inf);
}
}
static inline uint64_t dns_now_ms() { return tt_host_boottime_100ns() / 10000; }
/* a copy of a result list in convert_ai's layout (node + sockaddr + canonical name in one block): tt_freeaddrinfo
 * frees it; false: out of memory */
static bool clone_ai(const ws_addrinfo *src, ws_addrinfo **out)
{
    ws_addrinfo *head = nullptr, **tail = &head;
    for (const ws_addrinfo *a = src; a; a = a->ai_next) {
        size_t cn = a->ai_canonname ? strlen(a->ai_canonname) + 1 : 0;
        uint8_t *blk = (uint8_t *)ai_alloc(sizeof(ws_addrinfo) + a->ai_addrlen + cn + 8, AI_KIND_A);
        if (!blk) { tt_freeaddrinfo(head); return false; }
        ws_addrinfo *w = (ws_addrinfo *)blk;
        *w = *a; w->ai_next = nullptr; w->ai_canonname = nullptr;
        w->ai_addr = blk + sizeof(ws_addrinfo);
        memcpy(w->ai_addr, a->ai_addr, a->ai_addrlen);
        if (cn) { w->ai_canonname = (char *)blk + sizeof(ws_addrinfo) + a->ai_addrlen; memcpy(w->ai_canonname, a->ai_canonname, cn); }
        *tail = w; tail = &w->ai_next;
    }
    *out = head;
    return true;
}
static std::shared_ptr<const ws_addrinfo> make_shared_ai(ws_addrinfo *p)
{
    if (!p) return {};
    return std::shared_ptr<const ws_addrinfo>(p, [](const ws_addrinfo *q) { tt_freeaddrinfo(const_cast<ws_addrinfo *>(q)); });
}
static void dns_drop(dns_entry &e)
{
    if (!e.key.empty()) {
        dns_index.erase(e.key);
        e.key.clear();
    }
    e.res.reset();
    e.expires = 0;
}
static resolv_stamp stat_resolv()
{
    struct stat st;
    resolv_stamp cur = {};
    cur.valid = true;
    if (stat("/etc/resolv.conf", &st) == 0) {
        cur.exists = true; cur.dev = st.st_dev; cur.ino = st.st_ino; cur.size = st.st_size;
        cur.mtime_sec = (int64_t)st.st_mtim.tv_sec; cur.mtime_nsec = st.st_mtim.tv_nsec;
        cur.ctime_sec = (int64_t)st.st_ctim.tv_sec; cur.ctime_nsec = st.st_ctim.tv_nsec;
    }
    return cur;
}
static void dns_check_resolv(uint64_t now)
{
    uint64_t last = __atomic_load_n(&dns_resolv_checked_ms, __ATOMIC_ACQUIRE);
    if (last && (int64_t)(now - last) >= 0 && now - last < DNS_RESOLV_CHECK_MS) return;
    resolv_stamp cur = stat_resolv();
    uint64_t stamp_ms = now ? now : 1;
    {
        tt::SysvScopedRdLock l(dns_lock);
        if (dns_resolv_stamp.valid && dns_resolv_stamp.eq(cur)) {
            uint64_t expected = last;
            __atomic_compare_exchange_n(&dns_resolv_checked_ms, &expected, stamp_ms, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
            return;
        }
    }
    tt::SysvScopedWrLock l(dns_lock);
    cur = stat_resolv();   /* re-stat under WrLock so concurrent RdLock CAS cannot drop a live edit */
    if (dns_resolv_stamp.valid && !dns_resolv_stamp.eq(cur)) {
        dns_gen++;
        for (dns_entry &e : dns_cache) if (!e.key.empty()) dns_drop(e);
    }
    dns_resolv_stamp = cur;
    __atomic_store_n(&dns_resolv_checked_ms, stamp_ms, __ATOMIC_RELEASE);
}
/* -1: not cached (or out of memory), else the cached result (0 with *out a copy, or the error) */
static int dns_lookup(const std::string &key, ws_addrinfo **out, unsigned *gen)
{
    uint64_t now = dns_now_ms();
    dns_check_resolv(now);
    std::shared_ptr<const ws_addrinfo> ref;
    {
        tt::SysvScopedRdLock l(dns_lock);
        *gen = dns_gen;
        auto it = dns_index.find(key);
        if (it == dns_index.end()) return -1;
        const dns_entry &e = dns_cache[it->second];
        if (now >= e.expires) return -1;
        if (e.err) return e.err;
        ref = e.res;
    }
    return clone_ai(ref.get(), out) ? 0 : -1;
}
static std::shared_ptr<const ws_addrinfo> dns_store(const std::string &key, int err, const ws_addrinfo *res, unsigned gen)
{
    ws_addrinfo *copy = nullptr;
    if (!err && !clone_ai(res, &copy)) return {};
    std::shared_ptr<const ws_addrinfo> sp = make_shared_ai(copy);
    uint64_t now = dns_now_ms();
    dns_check_resolv(now);
    tt::SysvScopedWrLock l(dns_lock);
    if (gen != dns_gen) return sp;   /* flushed while it was looked up */
    uint16_t slot_idx = 0;
    auto it = dns_index.find(key);
    if (it != dns_index.end()) {
        slot_idx = it->second;
    } else {
        if (!tt::try_hash_insert_probe(dns_index)) return sp;
        slot_idx = (uint16_t)(dns_next++ % 256);
    }
    dns_entry &slot = dns_cache[slot_idx];
    dns_drop(slot);
    slot.key = key; slot.err = err; slot.res = sp;
    slot.expires = now + (err ? DNS_NEGATIVE_MS : DNS_POSITIVE_MS);
    dns_index.emplace(slot.key, slot_idx);
    return sp;
}
void tt_dns_cache_flush(const char *host)
{
    std::string h;
    for (const char *c = host; c && *c; c++) h += (char)tolower((unsigned char)*c);
    if (!h.empty() && h.back() == '.') h.pop_back();
    tt::SysvScopedWrLock l(dns_lock);
    dns_gen++;
    for (dns_entry &e : dns_cache) {
        if (e.key.empty()) continue;
        size_t n = e.key.find('\0');   /* the name, without a trailing dot */
        if (n && e.key[n - 1] == '.') n--;
        if (!host || (n == h.size() && !e.key.compare(0, n, h))) dns_drop(e);
    }
}

static int serv_name_port(const char *name, const char *proto);   /* below */
/* TEB-free core: safe on gai_lookup's native pthread (never calls set_wsa / tt_teb). */
static WINAPI int getaddrinfo_core(const char *node, const char *service, const ws_addrinfo *hints, ws_addrinfo **out)
{
    if (!out) return WSAEFAULT;
    *out = nullptr;
    if (!__atomic_load_n(&wsa_started, __ATOMIC_RELAXED)) return WSANOTINITIALISED;
    tt_rpc_server_start();   /* recorded for GetAddrInfoW */
    /* Windows does not check the hints' socket type against the protocol and expands nothing: one entry per
     * address carrying the type and protocol asked for (0 when not given). The host resolver would reject odd
     * pairs and answer once per socket type, so it gets one plain type and the result gets the caller's values. */
    int type = hints ? hints->ai_socktype : 0, proto = hints ? hints->ai_protocol : 0;
    if (type < 0 || type > 5 /* SOCK_SEQPACKET */) return WSAESOCKTNOSUPPORT;
    addrinfo h = {}, *res = nullptr;
    if (hints) { h.ai_flags = ai_flags_from_win(hints->ai_flags); h.ai_family = family_from_win(hints->ai_family); }
    h.ai_socktype = type == SOCK_DGRAM || (!type && proto == IPPROTO_UDP) ? SOCK_DGRAM : SOCK_STREAM;
    char literal[INET6_ADDRSTRLEN + 12];   /* with "%scope" */
    node = unbracket(node, literal, sizeof literal);
    if (service && !*service) service = "0";   /* "" is port 0 on Windows, also without a node (the loopback addresses) */
    char port[8], *end = nullptr;
    if (service && !(h.ai_flags & AI_NUMERICSERV) && (strtoul(service, &end, 10), *end)) {   /* a name (the host's own test): Windows' database, as getservbyname */
        int p = serv_name_port(service, !type && !proto ? nullptr : h.ai_socktype == SOCK_DGRAM ? "udp" : "tcp");
        if (p < 0) return WSATYPE_NOT_FOUND;
        snprintf(port, sizeof port, "%d", p);
        service = port;
    }
    in_addr v4;
    bool cache = node && !(h.ai_flags & AI_NUMERICHOST) && !ipv6_literal(node) && !inet_aton(node, &v4) && !own_name(node);
    std::string key;
    unsigned gen = 0;
    dns_inflight *sf_lead = nullptr;
    tt::UnwindUndo lead_undo(nullptr, dns_sf_lead_undo, /*at_end=*/true);
    if (cache) {
        dns_sf_drain_retired();
        for (const char *c = node; *c; c++) key += (char)tolower((unsigned char)*c);
        key += '\0';
        key += std::to_string(h.ai_flags) + ' ' + std::to_string(h.ai_family) + ' ' + std::to_string(type) + ' ' + std::to_string(proto);
        if (service) { key += '\0'; key += service; }
        int c = dns_lookup(key, out, &gen);
        if (c >= 0) return c;
        /* Single-flight: coalesce concurrent misses for the same key into one host_getaddrinfo call. */
        for (;;) {
            bool got_valid = false;
            int got_err = 0;
            std::shared_ptr<const ws_addrinfo> got_res;
            dns_inflight *stale_del = nullptr;
            dns_inflight *wait_del = nullptr;
            bool became_lead = false;
            bool lead_stopped = false;
            bool exiting = false;
            {
                tt::UnwindUndo wait_undo(nullptr, dns_sf_wait_undo, /*at_end=*/true);
                tt::SysvScopedLock lk(dns_sf_lock);
                auto it = dns_sf_map.find(key);
                if (it != dns_sf_map.end() && it->second->done) {
                    dns_inflight *stale = it->second;
                    stale->in_map = false;
                    dns_sf_map.erase(it);
                    if (stale->waiters == 0) stale_del = stale;
                    it = dns_sf_map.end();
                }
                if (it != dns_sf_map.end()) {
                    dns_inflight *wait_inf = it->second;
                    wait_inf->waiters++;
                    wait_undo.held(wait_inf);
                    while (!wait_inf->done && !tt_process_only_exiter()) {
                        if (wait_inf->lead_tid && tt_thread_tid_stopped(wait_inf->lead_tid, true)) {
                            lead_stopped = true;
                            break;
                        }
                        tt_cond_wait_look(&wait_inf->cv, &dns_sf_lock);
                    }
                    if (wait_inf->done) {
                        got_valid = wait_inf->valid;
                        got_err = wait_inf->err;
                        got_res = wait_inf->res;
                    } else if (!lead_stopped) {
                        exiting = true;
                    }
                    wait_undo.end();
                    if (--wait_inf->waiters == 0 && !wait_inf->in_map) wait_del = wait_inf;
                } else {
                    std::string map_key;
                    if (tt::try_str_reserve(map_key, key.size())) {
                        map_key.assign(key);
                        sf_lead = new (std::nothrow) dns_inflight();
                        if (sf_lead) {
                            tt_thread *cur = tt_current();
                            sf_lead->lead_tid = cur ? cur->tid : 0;
                            if (tt::try_hash_insert_probe(dns_sf_map)) {
                                dns_sf_map.emplace(std::move(map_key), sf_lead);
                                lead_undo.held(sf_lead);
                            } else {
                                pthread_cond_destroy(&sf_lead->cv);
                                delete sf_lead;
                                sf_lead = nullptr;
                            }
                        }
                    }
                    became_lead = true;
                }
            }
            if (stale_del) { pthread_cond_destroy(&stale_del->cv); delete stale_del; }
            if (wait_del) { pthread_cond_destroy(&wait_del->cv); delete wait_del; }
            if (became_lead || lead_stopped) break;
            if (exiting) return 11002 /* WSATRY_AGAIN */;
            if (got_valid) {
                if (got_err) return got_err;
                if (got_res && clone_ai(got_res.get(), out)) return 0;
                if (got_res) return 8 /* WSA_NOT_ENOUGH_MEMORY */;
            }
            c = dns_lookup(key, out, &gen);
            if (c >= 0) return c;
        }
    }
    struct SfGuard {
        const std::string &key;
        dns_inflight *inf;
        tt::UnwindUndo &undo;
        void finish(bool set_valid, int err, std::shared_ptr<const ws_addrinfo> sp) {
            if (!inf) return;
            dns_inflight *to_del = nullptr;
            {
                tt::SysvScopedLock lk(dns_sf_lock);
                if (set_valid) {
                    inf->err = err;
                    inf->res = std::move(sp);
                    inf->valid = true;
                }
                inf->done = true;
                auto it = dns_sf_map.find(key);
                if (it != dns_sf_map.end() && it->second == inf) dns_sf_map.erase(it);
                inf->in_map = false;
                pthread_cond_broadcast(&inf->cv);
                undo.end();
                if (--inf->waiters == 0) to_del = inf;
                inf = nullptr;
            }
            if (to_del) { pthread_cond_destroy(&to_del->cv); delete to_del; }
        }
        void publish(int err, std::shared_ptr<const ws_addrinfo> sp) { finish(true, err, std::move(sp)); }
        ~SfGuard() { finish(false, 0, {}); }
    } sf_guard{ key, sf_lead, lead_undo };
    int r = host_getaddrinfo(node, service, &h, &res);
    if (__builtin_expect(tt_debug, 0) && !((h.ai_flags & AI_NUMERICHOST) && r == EAI_NONAME))
        trace_gai(node, service, r, res);
    if (r) {
        if ((r == EAI_NONAME || r == EAI_NODATA || r == EAI_AGAIN) &&
            node && !(h.ai_flags & AI_NUMERICHOST) &&
            (h.ai_family == AF_UNSPEC || h.ai_family == AF_INET || h.ai_family == AF_INET6)) {
            uint16_t port_num = 0;
            bool serv_ok = true;
            if (service) {
                if (service[0] < '0' || service[0] > '9') {
                    serv_ok = false;
                } else {
                    char *ep = nullptr;
                    unsigned long pv = strtoul(service, &ep, 10);
                    if (!ep || *ep != '\0' || pv > 65535ul) serv_ok = false;
                    else port_num = (uint16_t)pv;
                }
            }
            if (!serv_ok) return WSATYPE_NOT_FOUND;
            std::vector<uint32_t> v4s;
            std::vector<std::array<uint8_t, 16>> v6s;
            bool w4 = (h.ai_family == AF_UNSPEC || h.ai_family == AF_INET);
            bool w6 = (h.ai_family == AF_UNSPEC || h.ai_family == AF_INET6);
            if (tt_mdns_resolve_local(node, w4, w6, v4s, v6s)) {
                ws_addrinfo *head = nullptr, **tail = &head;
                size_t cn = (h.ai_flags & AI_CANONNAME) ? strlen(node) + 1 : 0;
                auto append_sa = [&](int fam, const void *sa, size_t salen) -> bool {
                    size_t use_cn = head ? 0 : cn;
                    uint8_t *blk = (uint8_t *)ai_alloc(sizeof(ws_addrinfo) + salen + use_cn + 8, AI_KIND_A);
                    if (!blk) { tt_freeaddrinfo(head); return false; }
                    ws_addrinfo *w = (ws_addrinfo *)blk;
                    w->ai_flags = 0; w->ai_family = family_to_win(fam); w->ai_socktype = type; w->ai_protocol = proto;
                    w->ai_addrlen = salen; w->ai_addr = blk + sizeof(ws_addrinfo);
                    memcpy(w->ai_addr, sa, salen);
                    ((uint16_t *)w->ai_addr)[0] = (uint16_t)family_to_win(fam);
                    if (use_cn) { w->ai_canonname = (char *)blk + sizeof(ws_addrinfo) + salen; memcpy(w->ai_canonname, node, use_cn); }
                    *tail = w; tail = &w->ai_next;
                    return true;
                };
                for (uint32_t ip4 : v4s) {
                    sockaddr_in sa4 = {}; sa4.sin_family = AF_INET; sa4.sin_port = htons(port_num); sa4.sin_addr.s_addr = ip4;
                    if (!append_sa(AF_INET, &sa4, sizeof sa4)) return 8 /* WSA_NOT_ENOUGH_MEMORY */;
                }
                for (const auto &ip6 : v6s) {
                    sockaddr_in6 sa6 = {}; sa6.sin6_family = AF_INET6; sa6.sin6_port = htons(port_num); memcpy(&sa6.sin6_addr, ip6.data(), 16);
                    if (!append_sa(AF_INET6, &sa6, sizeof sa6)) return 8 /* WSA_NOT_ENOUGH_MEMORY */;
                }
                if (head) {
                    *out = head;
                    if (cache) sf_guard.publish(0, dns_store(key, 0, *out, gen));
                    return 0;
                }
            }
        }
        int wsa = eai_to_wsa(r);
        if (cache && (r == EAI_NONAME || r == EAI_NODATA)) {
            dns_store(key, wsa, nullptr, gen);   /* the name has no address */
            sf_guard.publish(wsa, {});
        } else if (cache) {
            sf_guard.publish(wsa, {});
        }
        return wsa;
    }
    bool by_name = node && *node && !ipv6_literal(node) && !(h.ai_flags & AI_NUMERICHOST);
    int cr = convert_ai(res, by_name && h.ai_family != AF_INET && ipv6_out_of_reach(res), out);
    if (cr || !*out) {
        freeaddrinfo(res);
        int wsa = cr ? cr : WSANO_DATA;
        if (cache) sf_guard.publish(wsa, {});
        return wsa;
    }   /* !*out: only IPv6 addresses out of reach */
    for (ws_addrinfo *a = *out; a; a = a->ai_next) { a->ai_socktype = type; a->ai_protocol = proto; }
    freeaddrinfo(res);
    if (cache) sf_guard.publish(0, dns_store(key, 0, *out, gen));
    return 0;
}
static WINAPI int tt_getaddrinfo(const char *node, const char *service, const ws_addrinfo *hints, ws_addrinfo **out)
{
    if (not_started()) return WSANOTINITIALISED;
    int r = getaddrinfo_core(node, service, hints, out);
    set_wsa(r);   /* 0 on success, as Windows */
    return r;
}
static WINAPI void tt_freeaddrinfo(ws_addrinfo *a) { if (a) ai_free_list(a, offsetof(ws_addrinfo, ai_next), AI_KIND_A); }

static WINAPI void tt_FreeAddrInfoW(ws_addrinfow *a);
static WINAPI int getaddrinfow_core(LPCWSTR node, LPCWSTR service, const ws_addrinfow *hints, ws_addrinfow **out)
{
    if (!out) return WSAEFAULT;
    *out = nullptr;
    if (!__atomic_load_n(&wsa_started, __ATOMIC_RELAXED)) return WSANOTINITIALISED;
    WCHAR idn_buf[512];
    if (node) {
        bool non_ascii = false;
        for (const WCHAR *p = node; *p; p++) if (*p > 0x7F) { non_ascii = true; break; }
        if (non_ascii) {
            if (hints && (hints->ai_flags & 0x00080000 /* AI_DISABLE_IDN_ENCODING */)) return WSAHOST_NOT_FOUND;
            if (!tt_idn_to_ascii_w(node, idn_buf, 512)) return WSAHOST_NOT_FOUND;
            node = idn_buf;
        }
    }
    tt::U8 n(node), s(service);
    if ((node && !n.c_str()) || (service && !s.c_str())) return 8 /* WSA_NOT_ENOUGH_MEMORY */;
    ws_addrinfo h = {}, *res = nullptr;
    if (hints) { h.ai_flags = hints->ai_flags; h.ai_family = hints->ai_family; h.ai_socktype = hints->ai_socktype; h.ai_protocol = hints->ai_protocol; }
    int r = getaddrinfo_core(n.c_str(), s.c_str(), hints ? &h : nullptr, &res);
    if (r) return r;
    ws_addrinfow *head = nullptr, **tail = &head;
    for (ws_addrinfo *a = res; a; a = a->ai_next) {
        tt::U16 cn(a->ai_canonname);
        size_t cl = cn.c_str() ? (tt_wcslen(cn.c_str()) + 1) * 2 : 0;
        uint8_t *blk = (uint8_t *)ai_alloc(sizeof(ws_addrinfow) + a->ai_addrlen + cl + 8, AI_KIND_W);
        if (!blk) { tt_FreeAddrInfoW(head); tt_freeaddrinfo(res); return 8 /* WSA_NOT_ENOUGH_MEMORY */; }
        ws_addrinfow *w = (ws_addrinfow *)blk;
        w->ai_flags = a->ai_flags; w->ai_family = a->ai_family; w->ai_socktype = a->ai_socktype; w->ai_protocol = a->ai_protocol;
        w->ai_addrlen = a->ai_addrlen; w->ai_addr = blk + sizeof(ws_addrinfow);
        memcpy(w->ai_addr, a->ai_addr, a->ai_addrlen);
        if (cl) { w->ai_canonname = (WCHAR *)(blk + sizeof(ws_addrinfow) + a->ai_addrlen); memcpy(w->ai_canonname, cn.c_str(), cl); }
        *tail = w; tail = &w->ai_next;
    }
    tt_freeaddrinfo(res);
    *out = head;
    return 0;
}
static WINAPI int tt_GetAddrInfoW(LPCWSTR node, LPCWSTR service, const ws_addrinfow *hints, ws_addrinfow **out)
{
    if (not_started()) return WSANOTINITIALISED;
    int r = getaddrinfow_core(node, service, hints, out);
    set_wsa(r);   /* 0 on success, as Windows */
    return r;
}
static WINAPI void tt_FreeAddrInfoW(ws_addrinfow *a) { if (a) ai_free_list(a, offsetof(ws_addrinfow, ai_next), AI_KIND_W); }

static int serv_port_name(int port, bool udp, char *out, DWORD len);   /* below */
WINAPI int tt_ws2::tt_getnameinfo(const void *sa, int salen, char *host, DWORD hl, char *serv, DWORD sl, int flags)
{
    if (not_started()) return WSANOTINITIALISED;
    if (!sa || !user_readable(sa, sizeof(uint16_t))) {
        set_wsa(WSAEFAULT); return WSAEFAULT;
    }
    uint16_t af = 0;
    if (!tt_peek_copy(&af, sa, sizeof af)) {
        set_wsa(WSAEFAULT); return WSAEFAULT;
    }
    if (af != AF_INET && af != 23 /* AF_INET6 */) {
        set_wsa(WSAEAFNOSUPPORT); return WSAEAFNOSUPPORT;
    }
    if (salen < (int)sizeof(uint16_t) || !user_readable(sa, (size_t)salen)) {
        set_wsa(WSAEFAULT); return WSAEFAULT;
    }
    if ((af == AF_INET && salen < (int)sizeof(sockaddr_in)) ||
        (af == 23 /* AF_INET6 */ && salen < (int)sizeof(sockaddr_in6))) {
        set_wsa(WSAEFAULT); return WSAEFAULT;
    }
    if ((host && hl && !user_writable(host, hl)) || (serv && sl && !user_writable(serv, sl))) {
        set_wsa(WSAEFAULT); return WSAEFAULT;
    }
    sockaddr_storage sa_snap = {};
    size_t copy_n = std::min<size_t>((size_t)salen, sizeof sa_snap);
    if (!tt_peek_copy(&sa_snap, sa, copy_n)) {
        set_wsa(WSAEFAULT); return WSAEFAULT;
    }
    memcpy(&af, &sa_snap, sizeof af);
    if (af != AF_INET && af != 23 /* AF_INET6 */) {
        set_wsa(WSAEAFNOSUPPORT); return WSAEAFNOSUPPORT;
    }
    if ((af == AF_INET && salen < (int)sizeof(sockaddr_in)) ||
        (af == 23 /* AF_INET6 */ && salen < (int)sizeof(sockaddr_in6))) {
        set_wsa(WSAEFAULT); return WSAEFAULT;
    }
    sockaddr_storage ss; socklen_t n = addr_in(&sa_snap, (int)copy_n, &ss);
    if (!n) { set_wsa(WSAEAFNOSUPPORT); return WSAEAFNOSUPPORT; }
    bool want_h = host && hl, want_s = serv && sl;
    if (!want_h && !want_s) { set_wsa(0); return 0; }
    int f = 0;
    if (flags & 0x01) f |= NI_NOFQDN; if (flags & 0x02) f |= NI_NUMERICHOST; if (flags & 0x04) f |= NI_NAMEREQD;
    if (flags & 0x10) f |= NI_DGRAM;
    f |= NI_NUMERICSERV;
    bool db_serv = want_s && !(flags & 0x08);   /* a service name comes from Windows' services database below, not the host's */
    char h[NI_MAXHOST], sv[NI_MAXSERV];
    if (want_h || !db_serv)
        if (int r = getnameinfo((sockaddr *)&ss, n, want_h ? h : nullptr, want_h ? sizeof h : 0, db_serv || !want_s ? nullptr : sv, db_serv || !want_s ? 0 : sizeof sv, f)) { int e = eai_to_wsa(r); set_wsa(e); return e; }
    if (db_serv)
        if (int e = serv_port_name(((sockaddr_in *)&ss)->sin_port, flags & 0x10, sv, sizeof sv)) { set_wsa(e); return e; }   /* (sin6_port: same offset) */
    /* a text that does not fit: ERROR_INSUFFICIENT_BUFFER, and the buffer holds its first characters without a NUL (Win11 26100) */
    bool faulted = false;
    auto put = [&](char *out, DWORD cap, const char *s) {
        size_t len = strlen(s) + 1;
        if (!tt_poke_copy(out, s, std::min<size_t>(len, cap))) { faulted = true; return false; }
        return len <= cap;
    };
    bool ok_h = !want_h || put(host, hl, h);
    bool ok_s = !faulted && (!want_s || put(serv, sl, sv));
    if (faulted) { set_wsa(WSAEFAULT); return WSAEFAULT; }
    if (!ok_h || !ok_s) { set_wsa(ERROR_INSUFFICIENT_BUFFER); return ERROR_INSUFFICIENT_BUFFER; }
    set_wsa(0);   /* Windows clears it on success (bug: an earlier call's error stayed) */
    return 0;
}

typedef struct { char *p_name; char **p_aliases; short p_proto; } ws_protoent;
/* Lazy per-thread guest-accessible (< 2 GiB on non-LAA i386) buffers for gethostby* / getservby* / inet_ntoa / getprotoby* */
struct ws2_dns_tls {
    alignas(void *) uint8_t host_buf[1024];
    alignas(void *) char serv_buf[512];
    char ntoa_buf[16];
    struct {
        ws_protoent pe;
        char name[16];
        char alias[16];
        char *aliases[2];
    } proto_buf;
};
static pthread_key_t g_ws2_dns_tls_key;
static pthread_once_t g_ws2_dns_tls_once = PTHREAD_ONCE_INIT;
static bool g_ws2_dns_tls_ready = false;
static __thread ws2_dns_tls *g_ws2_dns_tls_cache;
static void ws2_dns_tls_dtor(void *p)
{
    g_ws2_dns_tls_cache = nullptr;
    tt_heap_free(p);
}
static void ws2_dns_tls_init()
{
    if (pthread_key_create(&g_ws2_dns_tls_key, ws2_dns_tls_dtor) == 0) g_ws2_dns_tls_ready = true;
}
static ws2_dns_tls *ws2_dns_tls_get()
{
    pthread_once(&g_ws2_dns_tls_once, ws2_dns_tls_init);
    if (!g_ws2_dns_tls_ready) return nullptr;
    auto *p = static_cast<ws2_dns_tls *>(pthread_getspecific(g_ws2_dns_tls_key));
    if (!p) {
        p = static_cast<ws2_dns_tls *>(tt_heap_alloc(sizeof(ws2_dns_tls), true));
        if (!p) return nullptr;
        if (pthread_setspecific(g_ws2_dns_tls_key, p) != 0) { tt_heap_free(p); return nullptr; }
    }
    g_ws2_dns_tls_cache = p;
    return p;
}
static WINAPI __attribute__((noinline, cold)) ws2_dns_tls *ws2_dns_tls_get_ms()
{
    return ws2_dns_tls_get();
}
static inline ws2_dns_tls *ws2_dns_tls_fast()
{
    ws2_dns_tls *p = g_ws2_dns_tls_cache;
    return __builtin_expect(p != nullptr, 1) ? p : ws2_dns_tls_get_ms();
}

/* gethostbyname and WSAAsyncGetHostByName: nothing and "localhost" answer with the own machine's name, nothing also with its
 * addresses (run 24 q1440.host.*; bug: localhost, 127.0.0.1) */
static std::string answers_own_name(const char *name)
{
    return name && *name && strcasecmp(name, "localhost") ? "" : tt_fp::dns_host_name();
}
static WINAPI ws_hostent *tt_gethostbyname(const char *name)
{
    if (not_started()) return nullptr;
    std::string name_snap;
    if (name) {
        bool oom = false;
        if (!tt_peek_guest_astr(name, name_snap, false, &oom)) {
            set_wsa(oom ? 8 /* WSA_NOT_ENOUGH_MEMORY */ : WSAEFAULT);
            return nullptr;
        }
    }
    const char *ns = name ? name_snap.c_str() : nullptr;
    const std::string own = answers_own_name(ns);
    const char *q = ns && *ns ? ns : own.c_str();
    addrinfo h = {}, *res = nullptr;
    h.ai_family = AF_INET; h.ai_socktype = SOCK_STREAM; h.ai_flags = AI_CANONNAME;
    int r = host_getaddrinfo(q, nullptr, &h, &res);
    if (r) { set_wsa(eai_to_wsa(r)); return nullptr; }
    ws2_dns_tls *dtls = ws2_dns_tls_get();
    if (!dtls) { freeaddrinfo(res); set_wsa(8 /* WSA_NOT_ENOUGH_MEMORY */); return nullptr; }
    uint8_t ip_tmp[16 * 4];
    int k = 0;
    for (addrinfo *a = res; a && k < 16; a = a->ai_next) {
        memcpy(ip_tmp + k * 4, &((sockaddr_in *)a->ai_addr)->sin_addr, 4);
        bool dup = false;
        for (int j = 0; j < k; j++) if (!memcmp(ip_tmp + j * 4, ip_tmp + k * 4, 4)) dup = true;
        if (!dup) k++;
    }
    const char *cname = !own.empty() ? own.c_str() : res->ai_canonname ? res->ai_canonname : q;
    memset(dtls->host_buf, 0, sizeof dtls->host_buf);
    ws_hostent *he = (ws_hostent *)dtls->host_buf;
    char **aliases = (char **)(he + 1);
    aliases[0] = nullptr;
    char **addrs = aliases + 1;
    uint8_t *data = (uint8_t *)(addrs + k + 1);
    for (int i = 0; i < k; i++) {
        memcpy(data + i * 4, ip_tmp + i * 4, 4);
        addrs[i] = (char *)(data + i * 4);
    }
    addrs[k] = nullptr;
    char *name_dst = (char *)(data + k * 4);
    size_t name_cap = (size_t)((dtls->host_buf + sizeof dtls->host_buf) - (uint8_t *)name_dst);
    snprintf(name_dst, name_cap, "%s", cname);
    freeaddrinfo(res);
    he->h_name = name_dst; he->h_aliases = aliases; he->h_addrtype = AF_INET; he->h_length = 4; he->h_addr_list = addrs;
    set_wsa(0);
    return he;
}
static WINAPI ws_hostent *tt_gethostbyaddr(const char *addr, int len, int type)
{
    if (not_started()) return nullptr;
    if (!addr && !len && !type) { set_wsa(WSAEINVAL); return nullptr; }
    if (!addr || len < 0 || (len > 0 && !user_readable(addr, (size_t)len))) { set_wsa(WSAEFAULT); return nullptr; }
    if (type != AF_INET || len != 4) { set_wsa(WSAEAFNOSUPPORT); return nullptr; }
    char host[256]; sockaddr_in sin = {}; sin.sin_family = AF_INET;
    if (!tt_peek_copy(&sin.sin_addr, addr, 4)) { set_wsa(WSAEFAULT); return nullptr; }
    if (getnameinfo((sockaddr *)&sin, sizeof sin, host, sizeof host, nullptr, 0, NI_NAMEREQD)) { set_wsa(WSAHOST_NOT_FOUND); return nullptr; }
    return tt_gethostbyname(host);
}
/* the whole name and its NUL, or WSAEFAULT with the buffer untouched (bug: NULL crashed, a short
   buffer got a truncated name or ENAMETOOLONG -> WSAEINVAL) */
/* the computer's DNS host name (GetComputerNameEx's; was the live Linux host name) */
static WINAPI int tt_gethostname(char *n, int len)
{
    if (not_started()) return SOCKET_ERROR;
    char b[256];
    snprintf(b, sizeof b, "%s", tt_fp::dns_host_name().c_str());
    size_t l = strlen(b) + 1;
    if (!n || len < 0 || (size_t)len < l || !user_writable(n, l) || !tt_poke_copy(n, b, l)) return fault();
    set_wsa(0);
    return 0;
}
static WINAPI int tt_GetHostNameW(LPWSTR n, int len)
{
    if (not_started()) return SOCKET_ERROR;
    char b[256];
    snprintf(b, sizeof b, "%s", tt_fp::dns_host_name().c_str());
    WCHAR wb[256];
    int l = tt_utf8_to_utf16(b, -1, wb, (int)(sizeof wb / sizeof wb[0]));
    if (l <= 0 || !n || len < l || !user_writable(n, (size_t)l * sizeof(WCHAR)) || !tt_poke_copy(n, wb, (size_t)l * sizeof(WCHAR))) return fault();
    set_wsa(0);
    return 0;
}

#if TT_64
typedef struct { char *s_name; char **s_aliases; char *s_proto; short s_port; } ws_servent;   /* x64 layout: s_proto before s_port */
#else
typedef struct { char *s_name; char **s_aliases; short s_port; char *s_proto; } ws_servent;
#endif
/* RtlIpv4StringToAddressA (not strict) up to a NUL or white space: "1.2.3 .4" is 1.2.0.3, " 1.2.3.4" and
   "1.2.3.4x" are INADDR_NONE (bug: inet_aton allowed leading blanks and NULL crashed) */
WINAPI NTSTATUS tt_ipv4_parse_a(const char *s, bool strict, const char **term, uint32_t *addr);   /* rtl.cpp */
WINAPI NTSTATUS tt_ipv6_parse_a(const char *s, const char **term, void *addr);   /* rtl.cpp */
NTSTATUS tt_ipv4_parse_ex_a(const char *s, void *addr, USHORT *port);
NTSTATUS tt_ipv6_parse_ex_a(const char *s, void *addr, ULONG *scope, USHORT *port);
WINAPI int tt_ipv6_format(const void *addr, ULONG scope, USHORT port, char *out);

enum sbo_peek_res { SBO_OK = 0, SBO_FAULT = 1, SBO_SLOW = 2 };
static inline __attribute__((always_inline)) sbo_peek_res peek_astr_sbo(const char *s, char out[64], size_t *len_out)
{
    uintptr_t a = (uintptr_t)s;
    for (size_t i = 0; i < 64; i++) {
        uint8_t c = 0;
        if (__builtin_expect(!tt_peek_u8((const void *)a, &c), 0)) return SBO_FAULT;
        out[i] = (char)c;
        if (!c) { *len_out = i; return SBO_OK; }
        if (__builtin_expect(a == UINTPTR_MAX, 0)) return SBO_FAULT;
        a++;
    }
    return SBO_SLOW;
}
static inline __attribute__((always_inline)) sbo_peek_res peek_wstr_ascii_sbo(LPCWSTR s, char out[64], size_t *len_out)
{
    uintptr_t a = (uintptr_t)s;
    for (size_t i = 0; i < 64; i++) {
        if (__builtin_expect(a > UINTPTR_MAX - 1u, 0)) return SBO_FAULT;
        uint16_t w = 0;
        if (__builtin_expect(!tt_peek_u16((const void *)a, &w), 0)) return SBO_FAULT;
        if (__builtin_expect(w >= 0x80u, 0)) return SBO_SLOW;
        out[i] = (char)w;
        if (!w) { *len_out = i; return SBO_OK; }
        if (__builtin_expect(a > UINTPTR_MAX - 2u, 0)) return SBO_FAULT;
        a += 2u;
    }
    return SBO_SLOW;
}
static inline __attribute__((always_inline)) char *fmt_u8_dec(char *p, uint8_t v)
{
    if (v >= 100u) {
        uint8_t h = v / 100u;
        v = (uint8_t)(v - h * 100u);
        *p++ = (char)('0' + h);
        *p++ = (char)('0' + v / 10u);
        *p++ = (char)('0' + v % 10u);
        return p;
    }
    if (v >= 10u) {
        *p++ = (char)('0' + v / 10u);
        *p++ = (char)('0' + v % 10u);
        return p;
    }
    *p++ = (char)('0' + v);
    return p;
}
static inline __attribute__((always_inline)) int fmt_ipv4(const uint8_t a[4], char *out)
{
    char *p = fmt_u8_dec(out, a[0]);
    *p++ = '.';
    p = fmt_u8_dec(p, a[1]);
    *p++ = '.';
    p = fmt_u8_dec(p, a[2]);
    *p++ = '.';
    p = fmt_u8_dec(p, a[3]);
    *p = '\0';
    return (int)(p - out);
}
static inline __attribute__((always_inline)) ULONG inet_addr_parsed(const char *s, size_t len)
{
    if (len == 1 && s[0] == ' ') return 0;   /* Windows: a lone space is 0.0.0.0 */
    const char *t; uint32_t a;
    if (tt_ipv4_parse_a(s, false, &t, &a) || (*t && !(*t == ' ' || (*t >= '\t' && *t <= '\r')))) return 0xFFFFFFFFu;
    return a;
}
static WINAPI __attribute__((noinline, cold)) ULONG inet_addr_slow(const char *s)
{
    std::string snap;
    bool oom = false;
    if (!tt_peek_guest_astr(s, snap, false, &oom)) {
        set_wsa(oom ? 8 /* WSA_NOT_ENOUGH_MEMORY */ : WSAEFAULT);
        return 0xFFFFFFFFu;
    }
    return inet_addr_parsed(snap.c_str(), snap.size());
}
WINAPI TT_NOSP ULONG tt_ws2::tt_inet_addr(const char *s)
{
    if (!s) { set_wsa(WSAEFAULT); return 0xFFFFFFFFu; }
    char sbuf[64];
    size_t len = 0;
    sbo_peek_res pr = peek_astr_sbo(s, sbuf, &len);
    if (__builtin_expect(pr != SBO_OK, 0)) {
        if (pr == SBO_SLOW) return inet_addr_slow(s);
        set_wsa(WSAEFAULT);
        return 0xFFFFFFFFu;
    }
    return inet_addr_parsed(sbuf, len);
}
static WINAPI TT_NOSP char *tt_inet_ntoa(struct in_addr a)
{
    ws2_dns_tls *dtls = ws2_dns_tls_fast();
    if (__builtin_expect(!dtls, 0)) { set_wsa(8 /* WSA_NOT_ENOUGH_MEMORY */); return nullptr; }
    uint32_t raw = a.s_addr;
    uint8_t b[4] = { (uint8_t)raw, (uint8_t)(raw >> 8), (uint8_t)(raw >> 16), (uint8_t)(raw >> 24) };
    fmt_ipv4(b, dtls->ntoa_buf);
    set_wsa(0);
    return dtls->ntoa_buf;
}
static inline __attribute__((always_inline)) int inet_pton_parsed(int af, const char *s, void *dst)
{
    const size_t dlen = af == AF_INET ? 4 : 16;
    if (!user_writable(dst, dlen)) { set_wsa(WSAEFAULT); return -1; }
    uint8_t tmp[16] = {};
    (void)tt_peek_copy(tmp, dst, dlen);
    const char *t = nullptr;
    NTSTATUS st = af == AF_INET ? tt_ipv4_parse_a(s, true, &t, (uint32_t *)tmp) : tt_ipv6_parse_a(s, &t, tmp);
    if (!tt_probe_poke_copy(dst, tmp, dlen)) { set_wsa(WSAEFAULT); return -1; }
    return !st && t && !*t;
}
static WINAPI __attribute__((noinline, cold)) int inet_pton_slow(int af, const char *src, void *dst)
{
    std::string snap;
    bool oom = false;
    if (!tt_peek_guest_astr(src, snap, false, &oom)) {
        set_wsa(oom ? 8 /* WSA_NOT_ENOUGH_MEMORY */ : WSAEFAULT);
        return -1;
    }
    return inet_pton_parsed(af, snap.c_str(), dst);
}
/* RtlIpv4StringToAddressA (strict) or RtlIpv6StringToAddressA up to the end of the string, as on
 * Windows: the address is written as far as it parses, also when the call returns 0 ("1.1.1.0a"
 * writes 1.1.1.0). NULL strings fail with WSAEFAULT, unknown families with WSAEAFNOSUPPORT
 * (bugs: glibc's inet_pton wrote nothing and differed on many IPv6 forms; NULL crashed) */
static WINAPI TT_NOSP int tt_inet_pton(int af, const char *src, void *dst)
{
    if (!src || !dst) { set_wsa(WSAEFAULT); return -1; }
    if (af != AF_INET && af != WS_AF_INET6) { set_wsa(WSAEAFNOSUPPORT); return -1; }
    char sbuf[64];
    size_t len = 0;
    sbo_peek_res pr = peek_astr_sbo(src, sbuf, &len);
    if (__builtin_expect(pr != SBO_OK, 0)) {
        if (pr == SBO_SLOW) return inet_pton_slow(af, src, dst);
        set_wsa(WSAEFAULT);
        return -1;
    }
    return inet_pton_parsed(af, sbuf, dst);
}
/* Windows' text (RtlIpv4/6AddressToStringEx): IPv6 with ISATAP and IPv4-compatible/mapped tails as
 * Windows writes them (bug: glibc's forms, e.g. ::5efe:102:304 for ISATAP). NULL or too small output:
 * NULL with WSAEINVAL (Win11 26100; Windows 8 left STATUS_INVALID_PARAMETER) and nothing written. */
static inline __attribute__((always_inline)) int ntop_text(int af, const void *src, char *b /* 64 */)
{
    if (af != AF_INET && af != WS_AF_INET6) { set_wsa(WSAEAFNOSUPPORT); return -1; }
    size_t slen = af == AF_INET ? 4 : 16;
    BYTE a[16];
    if (!src || !user_readable(src, slen) || !tt_peek_copy(a, src, slen)) { set_wsa(WSAEINVAL); return -1; }
    if (af == AF_INET) return fmt_ipv4(a, b);
    return tt_ipv6_format(a, 0, 0, b);
}
static WINAPI TT_NOSP const char *tt_inet_ntop(int af, const void *src, char *dst, size_t n)
{
    char b[64];
    int l = ntop_text(af, src, b);
    if (l < 0) return nullptr;
    if (!dst || n < (size_t)l + 1 || !user_writable(dst, (size_t)l + 1) || !tt_poke_copy(dst, b, (size_t)l + 1)) { set_wsa(WSAEINVAL); return nullptr; }
    return dst;
}
static WINAPI __attribute__((noinline, cold)) int inet_pton_w_slow(int af, LPCWSTR src, void *dst)
{
    std::u16string sw;
    bool oom = false;
    if (!tt_peek_guest_wstr(src, sw, false, &oom)) { set_wsa(oom ? 8 /* WSA_NOT_ENOUGH_MEMORY */ : WSAEFAULT); return -1; }
    if (!user_writable(dst, af == AF_INET ? 4 : 16)) { set_wsa(WSAEFAULT); return -1; }
    tt::U8 s((const WCHAR *)sw.c_str());
    if (!s.c_str()) { set_wsa(8 /* WSA_NOT_ENOUGH_MEMORY */); return -1; }
    int r = inet_pton_parsed(af, s.c_str(), dst);
    if (!r) set_wsa(WSAEINVAL);   /* the W form says why, inet_pton does not */
    return r;
}
static WINAPI TT_NOSP int tt_InetPtonW(int af, LPCWSTR src, void *dst)
{
    if (!src || !dst) { set_wsa(WSAEFAULT); return -1; }
    if (af != AF_INET && af != WS_AF_INET6) { set_wsa(WSAEAFNOSUPPORT); return -1; }
    char sbuf[64];
    size_t len = 0;
    sbo_peek_res pr = peek_wstr_ascii_sbo(src, sbuf, &len);
    if (__builtin_expect(pr != SBO_OK, 0)) {
        if (pr == SBO_SLOW) return inet_pton_w_slow(af, src, dst);
        set_wsa(WSAEFAULT);
        return -1;
    }
    int r = inet_pton_parsed(af, sbuf, dst);
    if (!r) set_wsa(WSAEINVAL);   /* the W form says why, inet_pton does not */
    return r;
}
static WINAPI TT_NOSP LPCWSTR tt_InetNtopW(int af, const void *src, LPWSTR dst, size_t n)
{
    char b[64];
    int l = ntop_text(af, src, b);
    if (l < 0) return nullptr;
    WCHAR wb[64];
    for (int i = 0; i <= l; i++) wb[i] = (WCHAR)(unsigned char)b[i];
    if (!dst || n < (size_t)l + 1 || !user_writable(dst, ((size_t)l + 1) * sizeof(WCHAR)) || !tt_poke_copy(dst, wb, ((size_t)l + 1) * sizeof(WCHAR))) { set_wsa(WSAEINVAL); return nullptr; }
    return dst;
}
static WINAPI UINT tt_htons(USHORT v) { return (UINT)__builtin_bswap16(v); }
static WINAPI ULONG tt_htonl(ULONG v) { return __builtin_bswap32(v); }
static WINAPI TT_NOSP int tt_WSAHtons(SOCKET s, USHORT v, USHORT *o)
{
    if (wsa_swap_check(s, o)) return SOCKET_ERROR;
    USHORT swapped = __builtin_bswap16(v);
    if (!tt_poke_copy(o, &swapped, sizeof swapped)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    return 0;
}
static WINAPI TT_NOSP int tt_WSANtohs(SOCKET s, USHORT v, USHORT *o)
{
    if (wsa_swap_check(s, o)) return SOCKET_ERROR;
    USHORT swapped = __builtin_bswap16(v);
    if (!tt_poke_copy(o, &swapped, sizeof swapped)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    return 0;
}


/* ------------------------------------------------------------------ protocols, WSAAsyncGetXByY */

/* Windows' %SystemRoot%\system32\drivers\etc\protocol (getprotobyname does not read the host's) */
static const struct { const char *name; int num; const char *alias; } win_protocols[] = {
    { "ip", 0, "IP" }, { "icmp", 1, "ICMP" }, { "ggp", 3, "GGP" }, { "tcp", 6, "TCP" }, { "egp", 8, "EGP" },
    { "pup", 12, "PUP" }, { "udp", 17, "UDP" }, { "hmp", 20, "HMP" }, { "xns-idp", 22, "XNS-IDP" }, { "rdp", 27, "RDP" },
    { "ipv6", 41, "IPv6" }, { "ipv6-route", 43, "IPv6-Route" }, { "ipv6-frag", 44, "IPv6-Frag" }, { "esp", 50, "ESP" },
    { "ah", 51, "AH" }, { "ipv6-icmp", 58, "IPv6-ICMP" }, { "ipv6-nonxt", 59, "IPv6-NoNxt" }, { "ipv6-opts", 60, "IPv6-Opts" },
    { "rvd", 66, "RVD" },
};
static int proto_find(const char *name, int num)
{
    for (size_t i = 0; i < sizeof win_protocols / sizeof *win_protocols; i++)
        if (name ? !strcasecmp(name, win_protocols[i].name) || !strcasecmp(name, win_protocols[i].alias) : num == win_protocols[i].num) return (int)i;
    return -1;
}
static ws_protoent *proto_result(int i)
{
    if (i < 0) { set_wsa(WSANO_DATA); return nullptr; }
    ws2_dns_tls *dtls = ws2_dns_tls_get();
    if (!dtls) { set_wsa(8 /* WSA_NOT_ENOUGH_MEMORY */); return nullptr; }
    auto &b = dtls->proto_buf;
    snprintf(b.name, sizeof b.name, "%s", win_protocols[i].name); snprintf(b.alias, sizeof b.alias, "%s", win_protocols[i].alias);
    b.aliases[0] = b.alias; b.aliases[1] = nullptr;
    b.pe.p_name = b.name; b.pe.p_aliases = b.aliases; b.pe.p_proto = (short)win_protocols[i].num;
    set_wsa(0);
    return &b.pe;
}
static WINAPI ws_protoent *tt_getprotobyname(const char *name)
{
    if (not_started()) return nullptr;
    if (!name) { set_wsa(WSAEINVAL); return nullptr; }
    std::string ns;
    bool oom = false;
    if (!tt_peek_guest_astr(name, ns, false, &oom)) { set_wsa(oom ? 8 /* WSA_NOT_ENOUGH_MEMORY */ : WSAEFAULT); return nullptr; }
    return proto_result(proto_find(ns.c_str(), 0));
}
static WINAPI ws_protoent *tt_getprotobynumber(int num) { if (not_started()) return nullptr; return proto_result(proto_find(nullptr, num)); }

/* A database entry in neutral form; laid out in the caller's buffer as Windows' hostent/servent/
 * protoent (pointers into the same buffer): the structure, the pointer arrays, the addresses, the
 * strings. Runs on native threads: no TEB access. */
namespace {
struct db_entry {
    int err = 0;
    std::string name, proto;          /* proto: servent's s_proto */
    std::vector<std::string> aliases;
    int addrtype = 0, addrlen = 0; std::vector<std::string> addrs;   /* hostent */
    int number = 0;                   /* servent port (network order), protoent number */
};
enum db_kind { DB_HOST, DB_SERV, DB_PROTO };
}
static int host_by_name(const char *name, db_entry *e)
{
    addrinfo h = {}, *res = nullptr;
    h.ai_family = AF_INET; h.ai_socktype = SOCK_STREAM; h.ai_flags = AI_CANONNAME;
    const std::string own = answers_own_name(name);
    const char *q = name && *name ? name : own.c_str();
    int r = host_getaddrinfo(q, nullptr, &h, &res);
    if (r) return eai_to_wsa(r);
    e->name = !own.empty() ? own.c_str() : res->ai_canonname ? res->ai_canonname : q;
    e->addrtype = AF_INET; e->addrlen = 4;
    for (addrinfo *a = res; a; a = a->ai_next) {
        std::string ad((const char *)&((sockaddr_in *)a->ai_addr)->sin_addr, 4);
        bool dup = false;
        for (auto &x : e->addrs) if (x == ad) dup = true;
        if (!dup && e->addrs.size() < 35) e->addrs.push_back(ad);
    }
    freeaddrinfo(res);
    return 0;
}
static int host_by_addr(const char *addr, int len, int type, db_entry *e)
{
    sockaddr_storage ss = {}; socklen_t sl;
    if (type == AF_INET && len == 4) { sockaddr_in *s = (sockaddr_in *)&ss; s->sin_family = AF_INET; memcpy(&s->sin_addr, addr, 4); sl = sizeof *s; }
    else if (type == WS_AF_INET6 && len == 16) { sockaddr_in6 *s = (sockaddr_in6 *)&ss; s->sin6_family = AF_INET6; memcpy(&s->sin6_addr, addr, 16); sl = sizeof *s; }
    else return type == AF_INET || type == WS_AF_INET6 ? WSAEFAULT : WSAEAFNOSUPPORT;
    char host[NI_MAXHOST];
    if (getnameinfo((sockaddr *)&ss, sl, host, sizeof host, nullptr, 0, NI_NAMEREQD)) return WSANO_DATA;
    e->name = host; e->addrtype = type; e->addrlen = len;
    e->addrs.push_back(std::string(addr, (size_t)len));   /* the address asked about, as on Windows */
    return 0;
}
/* Windows' services database (%SystemRoot%\system32\drivers\etc\services as Windows ships it, in its order: tcp before
 * udp). getservbyname/getservbyport answer from it, not from the host's /etc/services (IANA names: http/udp exists,
 * no www or mail alias, 514/tcp is shell, not cmd). shortcut: edits to the prefix's services file are not seen. */
enum { SV_T = 1, SV_U = 2, SV_B = 3 };
static const struct { const char *name; unsigned short port; unsigned char protos; const char *aliases; } win_services[] = {
    { "echo", 7, SV_B, "" }, { "discard", 9, SV_B, "sink null" }, { "systat", 11, SV_B, "users" }, { "daytime", 13, SV_B, "" },
    { "qotd", 17, SV_B, "quote" }, { "chargen", 19, SV_B, "ttytst source" }, { "ftp-data", 20, SV_T, "" }, { "ftp", 21, SV_T, "" },
    { "ssh", 22, SV_T, "" }, { "telnet", 23, SV_T, "" }, { "smtp", 25, SV_T, "mail" }, { "time", 37, SV_B, "timserver" },
    { "rlp", 39, SV_U, "resource" }, { "nameserver", 42, SV_B, "name" }, { "nicname", 43, SV_T, "whois" },
    { "domain", 53, SV_B, "" }, { "bootps", 67, SV_U, "dhcps" }, { "bootpc", 68, SV_U, "dhcpc" }, { "tftp", 69, SV_U, "" },
    { "gopher", 70, SV_T, "" }, { "finger", 79, SV_T, "" }, { "http", 80, SV_T, "www www-http" }, { "hosts2-ns", 81, SV_B, "" },
    { "kerberos", 88, SV_B, "krb5 kerberos-sec" }, { "hostname", 101, SV_T, "hostnames" }, { "iso-tsap", 102, SV_T, "" },
    { "rtelnet", 107, SV_T, "" }, { "pop2", 109, SV_T, "postoffice" }, { "pop3", 110, SV_T, "" },
    { "sunrpc", 111, SV_B, "rpcbind portmap" }, { "auth", 113, SV_T, "ident tap" }, { "uucp-path", 117, SV_T, "" },
    { "sqlserv", 118, SV_T, "" }, { "nntp", 119, SV_T, "usenet" }, { "ntp", 123, SV_U, "" }, { "epmap", 135, SV_B, "loc-srv" },
    { "netbios-ns", 137, SV_B, "nbname" }, { "netbios-dgm", 138, SV_U, "nbdatagram" }, { "netbios-ssn", 139, SV_T, "nbsession" },
    { "imap", 143, SV_T, "imap4" }, { "sql-net", 150, SV_T, "" }, { "sqlsrv", 156, SV_T, "" }, { "pcmail-srv", 158, SV_T, "" },
    { "snmp", 161, SV_U, "" }, { "snmptrap", 162, SV_U, "snmp-trap" }, { "print-srv", 170, SV_T, "" }, { "bgp", 179, SV_T, "" },
    { "irc", 194, SV_T, "" }, { "ipx", 213, SV_U, "" }, { "rtsps", 322, SV_B, "" }, { "mftp", 349, SV_B, "" },
    { "ldap", 389, SV_T, "" }, { "https", 443, SV_B, "MCom" }, { "microsoft-ds", 445, SV_B, "" }, { "kpasswd", 464, SV_B, "" },
    { "isakmp", 500, SV_U, "ike" }, { "crs", 507, SV_B, "" }, { "exec", 512, SV_T, "" }, { "biff", 512, SV_U, "comsat" },
    { "login", 513, SV_T, "" }, { "who", 513, SV_U, "whod" }, { "cmd", 514, SV_T, "shell" }, { "syslog", 514, SV_U, "" },
    { "printer", 515, SV_T, "spooler" }, { "talk", 517, SV_U, "" }, { "ntalk", 518, SV_U, "" }, { "efs", 520, SV_T, "" },
    { "router", 520, SV_U, "route routed" }, { "ulp", 522, SV_B, "" }, { "timed", 525, SV_U, "timeserver" },
    { "tempo", 526, SV_T, "newdate" }, { "irc-serv", 529, SV_B, "" }, { "courier", 530, SV_T, "rpc" },
    { "conference", 531, SV_T, "chat" }, { "netnews", 532, SV_T, "readnews" }, { "netwall", 533, SV_U, "" },
    { "uucp", 540, SV_T, "uucpd" }, { "klogin", 543, SV_T, "" }, { "kshell", 544, SV_T, "krcmd" },
    { "dhcpv6-client", 546, SV_B, "" }, { "dhcpv6-server", 547, SV_B, "" }, { "afpovertcp", 548, SV_B, "" },
    { "new-rwho", 550, SV_U, "new-who" }, { "rtsp", 554, SV_B, "" }, { "remotefs", 556, SV_T, "rfs rfs_server" },
    { "rmonitor", 560, SV_U, "rmonitord" }, { "monitor", 561, SV_U, "" }, { "nntps", 563, SV_B, "snntp" },
    { "whoami", 565, SV_B, "" }, { "ms-shuttle", 568, SV_B, "" }, { "ms-rome", 569, SV_B, "" }, { "http-rpc-epmap", 593, SV_B, "" },
    { "hmmp-ind", 612, SV_B, "" }, { "hmmp-op", 613, SV_B, "" }, { "ldaps", 636, SV_T, "sldap" }, { "doom", 666, SV_B, "" },
    { "msexch-routing", 691, SV_B, "" }, { "kerberos-adm", 749, SV_B, "" }, { "kerberos-iv", 750, SV_U, "" },
    { "mdbs_daemon", 800, SV_B, "" }, { "ftps-data", 989, SV_T, "" }, { "ftps", 990, SV_T, "" }, { "telnets", 992, SV_T, "" },
    { "imaps", 993, SV_T, "" }, { "ircs", 994, SV_T, "" }, { "pop3s", 995, SV_B, "spop3" }, { "kpop", 1109, SV_T, "" },
    { "nfsd-status", 1110, SV_T, "" }, { "nfsd-keepalive", 1110, SV_U, "" }, { "nfa", 1155, SV_B, "" },
    { "activesync", 1034, SV_T, "" }, { "opsmgr", 1270, SV_B, "" }, { "ms-sql-s", 1433, SV_B, "" }, { "ms-sql-m", 1434, SV_B, "" },
    { "ms-sna-server", 1477, SV_B, "" }, { "ms-sna-base", 1478, SV_B, "" }, { "wins", 1512, SV_B, "" },
    { "ingreslock", 1524, SV_T, "ingres" }, { "stt", 1607, SV_B, "" }, { "l2tp", 1701, SV_U, "" },
    { "pptconference", 1711, SV_B, "" }, { "pptp", 1723, SV_T, "" }, { "msiccp", 1731, SV_B, "" },
    { "remote-winsock", 1745, SV_B, "" }, { "ms-streaming", 1755, SV_B, "" }, { "msmq", 1801, SV_B, "" },
    { "radius", 1812, SV_U, "" }, { "radacct", 1813, SV_U, "" }, { "msnp", 1863, SV_B, "" }, { "ssdp", 1900, SV_B, "" },
    { "close-combat", 1944, SV_B, "" }, { "nfsd", 2049, SV_U, "nfs" }, { "knetd", 2053, SV_T, "" }, { "mzap", 2106, SV_B, "" },
    { "qwave", 2177, SV_B, "" }, { "directplay", 2234, SV_B, "" }, { "ms-olap3", 2382, SV_B, "" }, { "ms-olap4", 2383, SV_B, "" },
    { "ms-olap1", 2393, SV_B, "" }, { "ms-olap2", 2394, SV_B, "" }, { "ms-theater", 2460, SV_B, "" }, { "wlbs", 2504, SV_B, "" },
    { "ms-v-worlds", 2525, SV_B, "" }, { "sms-rcinfo", 2701, SV_B, "" }, { "sms-xfer", 2702, SV_B, "" },
    { "sms-chat", 2703, SV_B, "" }, { "sms-remctrl", 2704, SV_B, "" }, { "msolap-ptp2", 2725, SV_B, "" },
    { "icslap", 2869, SV_B, "" }, { "cifs", 3020, SV_B, "" }, { "xbox", 3074, SV_B, "" }, { "ms-dotnetster", 3126, SV_B, "" },
    { "ms-rule-engine", 3132, SV_B, "" }, { "msft-gc", 3268, SV_B, "" }, { "msft-gc-ssl", 3269, SV_B, "" },
    { "ms-cluster-net", 3343, SV_B, "" }, { "ms-wbt-server", 3389, SV_B, "" }, { "ms-la", 3535, SV_B, "" },
    { "pnrp-port", 3540, SV_B, "" }, { "teredo", 3544, SV_B, "" }, { "p2pgroup", 3587, SV_B, "" },
    { "ws-discovery", 3702, SV_U, "" }, { "dvcprov-port", 3776, SV_U, "" }, { "msfw-control", 3847, SV_T, "" },
    { "msdts1", 3882, SV_T, "" }, { "sdp-portmapper", 3935, SV_T, "" }, { "net-device", 4350, SV_B, "" },
    { "ipsec-msft", 4500, SV_B, "" }, { "llmnr", 5355, SV_B, "" }, { "rrac", 5678, SV_B, "" }, { "dccm", 5679, SV_B, "" },
    { "ms-licensing", 5720, SV_B, "" }, { "directplay8", 6073, SV_B, "" }, { "man", 9535, SV_T, "" }, { "rasadv", 9753, SV_B, "" },
    { "imip-channels", 11320, SV_B, "" }, { "directplaysrvr", 47624, SV_B, "" },
};
/* the first row for a name or alias (case-insensitive) or a port (network order), and proto (NULL: either) */
static int serv_lookup(const char *name, int port, const char *proto, db_entry *e)
{
    unsigned want = !proto ? SV_B : !strcasecmp(proto, "tcp") ? SV_T : !strcasecmp(proto, "udp") ? SV_U : 0;
    for (const auto &v : win_services) {
        if (!(v.protos & want)) continue;
        if (name) {
            bool hit = !strcasecmp(name, v.name);
            size_t nl = strlen(name);
            for (const char *a = v.aliases; !hit && *a; a += strcspn(a, " "), a += *a == ' ')
                hit = strcspn(a, " ") == nl && !strncasecmp(a, name, nl);
            if (!hit) continue;
        } else if ((unsigned short)port != htons(v.port)) continue;
        e->name = v.name; e->proto = (v.protos & want & SV_T) ? "tcp" : "udp"; e->number = htons(v.port);
        for (const char *a = v.aliases; *a; a += strcspn(a, " "), a += *a == ' ') e->aliases.emplace_back(a, strcspn(a, " "));
        return 0;
    }
    return WSANO_DATA;
}
/* getaddrinfo's service name: its port (host order), -1 if the database has none */
static int serv_name_port(const char *name, const char *proto)
{
    db_entry e;
    return serv_lookup(name, 0, proto, &e) ? -1 : ntohs((uint16_t)e.number);
}
/* getnameinfo's service: the database's name for the port (network order), else its number; out untouched if too small */
static int serv_port_name(int port, bool udp, char *out, DWORD len)
{
    db_entry e;
    char num[8];
    const char *s = num;
    if (!serv_lookup(nullptr, port, udp ? "udp" : "tcp", &e)) s = e.name.c_str();
    else snprintf(num, sizeof num, "%u", ntohs((uint16_t)port));
    size_t n = strlen(s);
    if (n >= len) return WSAEFAULT;
    memcpy(out, s, n + 1);
    return 0;
}
static int proto_lookup(const char *name, int num, db_entry *e)
{
    int i = proto_find(name, num);
    if (i < 0) return WSANO_DATA;
    e->name = win_protocols[i].name; e->aliases.push_back(win_protocols[i].alias); e->number = win_protocols[i].num;
    return 0;
}
static size_t db_hdr(db_kind k) { return k == DB_HOST ? sizeof(ws_hostent) : k == DB_SERV ? sizeof(ws_servent) : sizeof(ws_protoent); }
static size_t db_size(db_kind k, const db_entry &e)
{
    size_t n = db_hdr(k) + (e.aliases.size() + 1) * sizeof(char *) + e.name.size() + 1;
    for (auto &a : e.aliases) n += a.size() + 1;
    if (k == DB_HOST) n += (e.addrs.size() + 1) * sizeof(char *) + e.addrs.size() * (size_t)e.addrlen;
    if (k == DB_SERV) n += e.proto.size() + 1;
    return n;
}
static void db_write(db_kind k, const db_entry &e, char *dst, char *base)
{
    size_t hdr = db_hdr(k);
    memset(dst, 0, hdr);
    auto rel = [&](char *x) -> char * { return base + (x - dst); };
    char **al = (char **)(dst + hdr);
    char **ad = al + e.aliases.size() + 1;
    char *p = (char *)(k == DB_HOST ? ad + e.addrs.size() + 1 : ad);
    if (k == DB_HOST) {
        for (size_t i = 0; i < e.addrs.size(); i++) { ad[i] = rel(p); memcpy(p, e.addrs[i].data(), (size_t)e.addrlen); p += e.addrlen; }
        ad[e.addrs.size()] = nullptr;
    }
    auto put = [&](const std::string &s) { char *r = rel(p); memcpy(p, s.c_str(), s.size() + 1); p += s.size() + 1; return r; };
    char *name = put(e.name);
    for (size_t i = 0; i < e.aliases.size(); i++) al[i] = put(e.aliases[i]);
    al[e.aliases.size()] = nullptr;
    if (k == DB_HOST) { ws_hostent *h = (ws_hostent *)dst; h->h_name = name; h->h_aliases = (char **)rel((char *)al); h->h_addrtype = (short)e.addrtype; h->h_length = (short)e.addrlen; h->h_addr_list = (char **)rel((char *)ad); }
    else if (k == DB_SERV) { ws_servent *s = (ws_servent *)dst; s->s_name = name; s->s_aliases = (char **)rel((char *)al); s->s_proto = put(e.proto); s->s_port = (short)e.number; }
    else { ws_protoent *pe = (ws_protoent *)dst; pe->p_name = name; pe->p_aliases = (char **)rel((char *)al); pe->p_proto = (short)e.number; }
}

/* getservbyname/getservbyport: the entry laid out in a lazy per-thread buffer */
static ws_servent *serv_result(const char *name, int port, const char *proto)
{
    db_entry e;
    ws2_dns_tls *dtls = ws2_dns_tls_get();
    if (!dtls) { set_wsa(8 /* WSA_NOT_ENOUGH_MEMORY */); return nullptr; }
    if (serv_lookup(name, port, proto, &e) || db_size(DB_SERV, e) > sizeof dtls->serv_buf) { set_wsa(WSANO_DATA); return nullptr; }
    db_write(DB_SERV, e, dtls->serv_buf, dtls->serv_buf);
    return (ws_servent *)dtls->serv_buf;
}
static WINAPI ws_servent *tt_getservbyname(const char *name, const char *proto)
{
    if (not_started()) return nullptr;
    if (!name) { set_wsa(proto ? WSANO_DATA : WSAEINVAL); return nullptr; }
    std::string ns, ps;
    bool oom = false;
    if (!tt_peek_guest_astr(name, ns, false, &oom) ||
        (proto && !tt_peek_guest_astr(proto, ps, false, &oom))) {
        set_wsa(oom ? 8 /* WSA_NOT_ENOUGH_MEMORY */ : WSAEFAULT);
        return nullptr;
    }
    return serv_result(ns.c_str(), 0, proto ? ps.c_str() : nullptr);
}
static WINAPI ws_servent *tt_getservbyport(int port, const char *proto)
{
    if (not_started()) return nullptr;
    std::string ps;
    bool oom = false;
    if (proto && !tt_peek_guest_astr(proto, ps, false, &oom)) {
        set_wsa(oom ? 8 /* WSA_NOT_ENOUGH_MEMORY */ : WSAEFAULT);
        return nullptr;
    }
    return serv_result(nullptr, port, proto ? ps.c_str() : nullptr);   /* port in network byte order */
}

/* WSAAsyncGetXByY: the lookup runs on a native thread; the result is copied into the caller's
 * buffer and wMsg posted with wParam = the task handle, lParam = WSAMAKEASYNCREPLY(size, error)
 * (WSAENOBUFS: the size needed, nothing copied). The buffer is only looked at then: a bad one still gives a task
 * handle (Win11 26100, whose worker then crashes the program; here the task ends with WSAEFAULT instead). After a successful WSACancelAsyncRequest neither
 * happens. */
namespace {
struct dns_native_task {
    void (*fn)(void *) = nullptr;
    void *arg = nullptr;
    dns_native_task *next = nullptr;
};
constexpr unsigned DNS_NATIVE_MAX = 8;
constexpr int64_t DNS_IDLE_SEC = 30;
pthread_mutex_t dns_native_mu = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t dns_native_cv = PTHREAD_COND_INITIALIZER;
dns_native_task *dns_native_head = nullptr;
dns_native_task *dns_native_tail = nullptr;
unsigned dns_native_started = 0;
unsigned dns_native_spawning = 0;
unsigned dns_native_idle = 0;
unsigned dns_native_claimed = 0;

struct async_req {
    uintptr_t handle = 0; HWND hwnd = nullptr; UINT msg = 0; char *buf = nullptr; int buflen = 0;
    db_kind kind = DB_HOST; int op = 0;   /* op: 0 by name, 1 by address/port/number */
    std::string a, b; bool has_b = false; int num = 0, alen = 0, atype = 0;
    bool cancelled = false;
    dns_native_task task;
    async_req *next_retired = nullptr;
};
pthread_mutex_t async_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<async_req *> async_pending;
async_req *async_retired_head = nullptr;
uintptr_t async_done[32]; unsigned async_done_n;   /* recently finished handles: WSAEALREADY */
uintptr_t async_next;

void dns_native_atfork_reset();
void gai_pool_atfork_reset();
void ws2_dns_atfork_child(void)
{
    dns_native_atfork_reset();
    gai_pool_atfork_reset();
    async_lock = PTHREAD_MUTEX_INITIALIZER;
}
void ws2_dns_register_atfork(void)
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, [] { pthread_atfork(nullptr, nullptr, ws2_dns_atfork_child); });
}
void dns_native_atfork_reset()
{
    dns_native_mu = PTHREAD_MUTEX_INITIALIZER;
    dns_native_cv = PTHREAD_COND_INITIALIZER;
    dns_native_head = dns_native_tail = nullptr;
    dns_native_started = 0;
    dns_native_spawning = 0;
    dns_native_idle = 0;
    dns_native_claimed = 0;
}
bool dns_native_unlink_locked(dns_native_task *target)
{
    dns_native_task *prev = nullptr;
    for (dns_native_task *cur = dns_native_head; cur; prev = cur, cur = cur->next) {
        if (cur == target) {
            if (prev) prev->next = cur->next; else dns_native_head = cur->next;
            if (dns_native_tail == cur) dns_native_tail = prev;
            cur->next = nullptr;
            return true;
        }
    }
    return false;
}
void *dns_native_worker(void *)
{
    pthread_mutex_lock(&dns_native_mu);
    if (dns_native_spawning > 0) dns_native_spawning--;
    dns_native_started++;
    pthread_cond_broadcast(&dns_native_cv);
    for (;;) {
        while (!dns_native_head) {
            if (__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) || tt_process_is_terminating()) {
                dns_native_started--;
                pthread_mutex_unlock(&dns_native_mu);
                return nullptr;
            }
            timespec ts = {};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            ts.tv_sec += DNS_IDLE_SEC;
            dns_native_idle++;
            int wr = pthread_cond_clockwait(&dns_native_cv, &dns_native_mu, CLOCK_MONOTONIC, &ts);
            if (dns_native_claimed > 0) dns_native_claimed--; else if (dns_native_idle > 0) dns_native_idle--;
            if (!dns_native_head && (wr == ETIMEDOUT || __atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) || tt_process_is_terminating())) {
                dns_native_started--;
                pthread_mutex_unlock(&dns_native_mu);
                return nullptr;
            }
        }
        dns_native_task *t = dns_native_head;
        dns_native_head = t->next;
        if (!dns_native_head) dns_native_tail = nullptr;
        t->next = nullptr;
        pthread_mutex_unlock(&dns_native_mu);
        t->fn(t->arg);
        pthread_mutex_lock(&dns_native_mu);
    }
}
bool dns_native_submit(dns_native_task *task, void (*fn)(void *), void *arg, bool keep_ns = false)
{
    ws2_dns_register_atfork();
    task->fn = fn;
    task->arg = arg;
    task->next = nullptr;
    bool need_spawn = false;
    {
        tt::SysvScopedLock lk(dns_native_mu);
        for (;;) {
            if (dns_native_idle > 0) {
                if (dns_native_tail) dns_native_tail->next = task; else dns_native_head = task;
                dns_native_tail = task;
                dns_native_idle--;
                dns_native_claimed++;
                if (keep_ns) tt_nosuspend_enter();
                pthread_cond_signal(&dns_native_cv);
                return true;
            }
            if (dns_native_started + dns_native_spawning >= DNS_NATIVE_MAX) {
                if (dns_native_started > 0) {
                    if (dns_native_tail) dns_native_tail->next = task; else dns_native_head = task;
                    dns_native_tail = task;
                    if (keep_ns) tt_nosuspend_enter();
                    return true;
                }
                if (__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) || tt_process_is_terminating())
                    return false;
                tt_cond_wait_look(&dns_native_cv, &dns_native_mu);
                continue;
            }
            if (__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) || tt_process_is_terminating()) {
                if (dns_native_started > 0) {
                    if (dns_native_tail) dns_native_tail->next = task; else dns_native_head = task;
                    dns_native_tail = task;
                    if (keep_ns) tt_nosuspend_enter();
                    return true;
                }
                return false;
            }
            if (dns_native_tail) dns_native_tail->next = task; else dns_native_head = task;
            dns_native_tail = task;
            dns_native_spawning++;
            tt_nosuspend_enter();
            need_spawn = true;
            break;
        }
    }
    if (!need_spawn) return true;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    long min_stk = sysconf(_SC_THREAD_STACK_MIN);
    size_t stk_sz = (min_stk > 0 && (size_t)min_stk > (256u << 10)) ? (size_t)min_stk : (256u << 10);
    pthread_attr_setstacksize(&at, stk_sz);
    sigset_t all, prev;
    sigfillset(&all);
    sigdelset(&all, SIGSEGV);
    sigdelset(&all, SIGBUS);
    sigdelset(&all, SIGFPE);
    sigdelset(&all, SIGILL);
    sigdelset(&all, SIGABRT);
    pthread_sigmask(SIG_SETMASK, &all, &prev);
    pthread_t th;
    int rc = pthread_create(&th, &at, dns_native_worker, nullptr);
    pthread_sigmask(SIG_SETMASK, &prev, nullptr);
    pthread_attr_destroy(&at);
    if (!rc) {
        if (!keep_ns) tt_nosuspend_leave();
        return true;
    }
    bool ok = false;
    {
        tt::SysvScopedLock lk(dns_native_mu);
        if (dns_native_spawning > 0) dns_native_spawning--;
        pthread_cond_broadcast(&dns_native_cv);
        /* Only return true if an already-started worker exists or already popped this task. */
        ok = dns_native_started > 0 || !dns_native_unlink_locked(task);
    }
    if (!ok || !keep_ns) tt_nosuspend_leave();
    return ok;
}
}
static void async_drain_retired();
TT_RETIRE_DRAIN_HOOK(g_dns_async_drain_hook, async_drain_retired)
static void async_repush_retired(void *p)
{
    auto *list = static_cast<async_req *>(p);
    if (!list) return;
    async_req *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    async_req *head = __atomic_load_n(&async_retired_head, __ATOMIC_RELAXED);
    do { tail->next_retired = head; }
    while (!__atomic_compare_exchange_n(&async_retired_head, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_dns_async_drain_hook);
}
static void async_drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&async_retired_head, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_dns_async_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, async_repush_retired, /*at_end=*/true);
    async_req *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&async_retired_head, (async_req *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        async_req *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            cur->next_retired = nullptr;
            repush.held(list);
        }
        delete cur;
    }
    repush.end();
}
static void async_retire(async_req *q)
{
    if (!q) return;
    async_req *head = __atomic_load_n(&async_retired_head, __ATOMIC_RELAXED);
    do { q->next_retired = head; }
    while (!__atomic_compare_exchange_n(&async_retired_head, &head, q, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_dns_async_drain_hook);
}
static void async_unlist(async_req *q)
{
    for (size_t i = 0; i < async_pending.size(); i++)
        if (async_pending[i] == q) { async_pending[i] = async_pending.back(); async_pending.pop_back(); break; }
}
static void async_task_run(void *p)
{
    async_req *q = (async_req *)p;
    {
        pthread_mutex_lock(&async_lock);
        if (q->cancelled) {
            async_unlist(q);
            async_done[async_done_n++ % 32] = q->handle;
            pthread_mutex_unlock(&async_lock);
            delete q;
            return;
        }
        pthread_mutex_unlock(&async_lock);
    }
    db_entry e;
    switch (q->kind) {
    case DB_HOST: e.err = q->op ? host_by_addr(q->a.data(), q->alen, q->atype, &e) : host_by_name(q->a.c_str(), &e); break;
    case DB_SERV: e.err = serv_lookup(q->op ? nullptr : q->a.c_str(), q->num, q->has_b ? q->b.c_str() : nullptr, &e); break;
    case DB_PROTO: e.err = proto_lookup(q->op ? nullptr : q->a.c_str(), q->num, &e); break;
    }
    size_t need = 0;
    char *tmp = nullptr;
    if (!e.err) {
        need = db_size(q->kind, e);
        if (q->buflen >= 0 && need <= (size_t)q->buflen) {
            tmp = (char *)malloc(need ? need : 1);
            if (tmp) db_write(q->kind, e, tmp, q->buf);
        }
    }
    bool do_post = false;
    HWND hwnd = q->hwnd; UINT msg = q->msg; uintptr_t handle = q->handle; ULONG lp = 0;
    pthread_mutex_lock(&async_lock);   /* held while copying: after a successful cancel the buffer is never touched */
    async_unlist(q);
    async_done[async_done_n++ % 32] = handle;
    if (!q->cancelled) {
        if (e.err) lp = (ULONG)e.err << 16;
        else if (!tmp) lp = (ULONG)(need & 0xFFFF) | ((ULONG)WSAENOBUFS << 16);
        else if (!tt_poke_copy(q->buf, tmp, need)) lp = (ULONG)(need & 0xFFFF) | ((ULONG)WSAEFAULT << 16);
        else lp = (ULONG)(need & 0xFFFF);
        do_post = true;
    }
    pthread_mutex_unlock(&async_lock);
    free(tmp);
    delete q;
    if (do_post) post_msg(hwnd, msg, (WPARAM)handle, (LPARAM)lp);
}
static void async_start_undo(void *p)
{
    auto *q = static_cast<async_req *>(p);
    if (!q) return;
    {
        tt::PlainLock l(async_lock);
        async_unlist(q);
    }
    async_retire(q);
}
static HANDLE async_start(async_req *q)
{
    async_drain_retired();
    tt::UnwindUndo q_undo(q, async_start_undo, true);
    /* Prime cached host/computer names on the Windows thread before submitting to the TEB-free native pool. */
    if (q->kind == DB_HOST) { (void)tt_fp::dns_host_name(); (void)tt_fp::computer_name(); }
    uintptr_t h = 0;
    {
        tt::SysvScopedLock l(async_lock);
        if (tt::try_vec_grow(async_pending, async_pending.size() + 1)) {
            do q->handle = ++async_next & 0xFFFFFFFF; while (!q->handle);
            async_pending.push_back(q);
            h = q->handle;
        }
    }
    bool ok = false;
    if (h) {
        if (dns_native_submit(&q->task, async_task_run, q, /*keep_ns=*/true)) {
            q_undo.end();
            tt_nosuspend_leave();
            ok = true;
        } else {
            tt::SysvScopedLock l(async_lock);
            async_unlist(q);
            q_undo.end();
        }
    } else {
        q_undo.end();
    }
    if (!ok) {
        delete q;
        set_wsa(WSAENOBUFS);
        return nullptr;
    }
    return (HANDLE)h;
}
static async_req *async_new(HWND hwnd, UINT msg, char *buf, int buflen, db_kind k, int op)
{
    async_req *q = new (std::nothrow) async_req();
    if (!q) { set_wsa(WSAENOBUFS); return nullptr; }
    q->hwnd = hwnd; q->msg = msg; q->buf = buf; q->buflen = buflen; q->kind = k; q->op = op;
    return q;
}
static WINAPI HANDLE tt_WSAAsyncGetHostByName(HWND hwnd, UINT msg, const char *name, char *buf, int buflen)
{
    if (not_started()) return nullptr;
    std::string name_snap;
    bool oom = false;
    if (!name || !tt_peek_guest_astr(name, name_snap, false, &oom)) {
        set_wsa(oom ? WSAENOBUFS : WSAEFAULT);
        return nullptr;
    }
    async_req *q = async_new(hwnd, msg, buf, buflen, DB_HOST, 0);
    if (!q) return nullptr;
    q->a = std::move(name_snap);
    return async_start(q);
}
static WINAPI HANDLE tt_WSAAsyncGetHostByAddr(HWND hwnd, UINT msg, const char *addr, int len, int type, char *buf, int buflen)
{
    if (not_started()) return nullptr;
    char abuf[16];
    if (!addr || len <= 0 || len > 16 || !user_readable(addr, (size_t)len) || !tt_peek_copy(abuf, addr, (size_t)len)) { set_wsa(WSAEFAULT); return nullptr; }
    async_req *q = async_new(hwnd, msg, buf, buflen, DB_HOST, 1);
    if (!q) return nullptr;
    if (!tt::try_str_reserve(q->a, (size_t)len)) { delete q; set_wsa(8 /* WSA_NOT_ENOUGH_MEMORY */); return nullptr; }
    q->a.assign(abuf, (size_t)len); q->alen = len; q->atype = type;
    return async_start(q);
}
static WINAPI HANDLE tt_WSAAsyncGetServByName(HWND hwnd, UINT msg, const char *name, const char *proto, char *buf, int buflen)
{
    if (not_started()) return nullptr;
    std::string sname, sproto;
    bool oom = false;
    if (!name || !tt_peek_guest_astr(name, sname, false, &oom) ||
        (proto && !tt_peek_guest_astr(proto, sproto, false, &oom))) {
        set_wsa(oom ? 8 /* WSA_NOT_ENOUGH_MEMORY */ : WSAEFAULT);
        return nullptr;
    }
    async_req *q = async_new(hwnd, msg, buf, buflen, DB_SERV, 0);
    if (!q) return nullptr;
    q->a = std::move(sname);
    if (proto) { q->b = std::move(sproto); q->has_b = true; }
    return async_start(q);
}
static WINAPI HANDLE tt_WSAAsyncGetServByPort(HWND hwnd, UINT msg, int port, const char *proto, char *buf, int buflen)
{
    if (not_started()) return nullptr;
    std::string sproto;
    bool oom = false;
    if (proto && !tt_peek_guest_astr(proto, sproto, false, &oom)) {
        set_wsa(oom ? 8 /* WSA_NOT_ENOUGH_MEMORY */ : WSAEFAULT);
        return nullptr;
    }
    async_req *q = async_new(hwnd, msg, buf, buflen, DB_SERV, 1);
    if (!q) return nullptr;
    q->num = port;   /* network byte order, as getservbyport */
    if (proto) { q->b = std::move(sproto); q->has_b = true; }
    return async_start(q);
}
static WINAPI HANDLE tt_WSAAsyncGetProtoByName(HWND hwnd, UINT msg, const char *name, char *buf, int buflen)
{
    if (not_started()) return nullptr;
    std::string sname;
    bool oom = false;
    if (!name || !tt_peek_guest_astr(name, sname, false, &oom)) {
        set_wsa(oom ? 8 /* WSA_NOT_ENOUGH_MEMORY */ : WSAEFAULT);
        return nullptr;
    }
    async_req *q = async_new(hwnd, msg, buf, buflen, DB_PROTO, 0);
    if (!q) return nullptr;
    q->a = std::move(sname);
    return async_start(q);
}
static WINAPI HANDLE tt_WSAAsyncGetProtoByNumber(HWND hwnd, UINT msg, int num, char *buf, int buflen)
{
    if (not_started()) return nullptr;
    async_req *q = async_new(hwnd, msg, buf, buflen, DB_PROTO, 1);
    if (!q) return nullptr;
    q->num = num;
    return async_start(q);
}
static WINAPI int tt_WSACancelAsyncRequest(HANDLE h)
{
    if (not_started()) return SOCKET_ERROR;
    tt::ScopedLock l(async_lock);
    for (async_req *q : async_pending)
        if (q->handle == (uintptr_t)h && !q->cancelled) { q->cancelled = true; return 0; }
    for (unsigned i = 0; h && i < 32 && i < async_done_n; i++)
        if (async_done[i] == (uintptr_t)h) { set_wsa(WSAEALREADY); return SOCKET_ERROR; }
    set_wsa(WSAEINVAL);
    return SOCKET_ERROR;
}

/* ------------------------------------------------------------------ GetAddrInfoExW */

typedef struct ws_addrinfoexw {
    int ai_flags, ai_family, ai_socktype, ai_protocol;
    size_t ai_addrlen;
    WCHAR *ai_canonname;
    void *ai_addr;
    void *ai_blob; size_t ai_bloblen; WS_GUID *ai_provider;
    struct ws_addrinfoexw *ai_next;
} ws_addrinfoexw;
TT_ASSERT64(sizeof(ws_addrinfoexw) == 72, "ADDRINFOEXW layout");

static WINAPI void tt_FreeAddrInfoExW(ws_addrinfoexw *a) { if (a) ai_free_list(a, offsetof(ws_addrinfoexw, ai_next), AI_KIND_EXW); }
static int gai_ex(const WCHAR *name, const WCHAR *service, const ws_addrinfoexw *hints, ws_addrinfoexw **out)
{
    ws_addrinfow h = {}, *res = nullptr;
    if (hints) { h.ai_flags = hints->ai_flags; h.ai_family = hints->ai_family; h.ai_socktype = hints->ai_socktype; h.ai_protocol = hints->ai_protocol; }
    *out = nullptr;
    int r = getaddrinfow_core(name, service, hints ? &h : nullptr, &res);
    if (r) return r;
    ws_addrinfoexw *head = nullptr, **tail = &head;
    for (ws_addrinfow *a = res; a; a = a->ai_next) {
        size_t cl = a->ai_canonname ? (tt_wcslen(a->ai_canonname) + 1) * 2 : 0;
        uint8_t *blk = (uint8_t *)ai_alloc(sizeof(ws_addrinfoexw) + a->ai_addrlen + cl + 8, AI_KIND_EXW);
        if (!blk) { tt_FreeAddrInfoExW(head); tt_FreeAddrInfoW(res); return 8 /* WSA_NOT_ENOUGH_MEMORY */; }
        ws_addrinfoexw *w = (ws_addrinfoexw *)blk;
        w->ai_flags = a->ai_flags; w->ai_family = a->ai_family; w->ai_socktype = a->ai_socktype; w->ai_protocol = a->ai_protocol;
        w->ai_addrlen = a->ai_addrlen; w->ai_addr = blk + sizeof(ws_addrinfoexw);
        memcpy(w->ai_addr, a->ai_addr, a->ai_addrlen);
        if (cl) { w->ai_canonname = (WCHAR *)(blk + sizeof(ws_addrinfoexw) + a->ai_addrlen); memcpy(w->ai_canonname, a->ai_canonname, cl); }
        *tail = w; tail = &w->ai_next;
    }
    tt_FreeAddrInfoW(res);
    *out = head;
    return 0;
}
namespace {
typedef void (WINAPI *gai_cb)(DWORD err, DWORD bytes, WSAOV *ov);
/* Asynchronous GetAddrInfoExW: blocking getaddrinfo runs on the bounded native DNS pool;
 * a bounded pool of reusable Win32 workers waits on the shared condvar for lookup completion,
 * timeout, or GetAddrInfoExCancel and delivers the overlapped result / completion routine. */
struct gai_req {
    WCHAR *name = nullptr, *service = nullptr; size_t name_len = 0; bool has_hints = false;
    ws_addrinfoexw hints; ws_addrinfoexw **result; WSAOV *ov; gai_cb cb; uintptr_t id = 0;
    int64_t deadline_ns = -1;                 /* CLOCK_MONOTONIC, -1: none */
    bool armed = false, looked_up = false, cancelled = false, abandoned = false;
    bool completing = false, cancel_claimed = false, ov_done = false;
    int err = 0; ws_addrinfoexw *res = nullptr;
    int refs = 2;                             /* native lookup task + gai_pending/completion worker */
    dns_native_task task;
    gai_req *next_retire = nullptr;
    bool retire_queued = false;
    int retired_refs = 0;
    ~gai_req() { if (res) tt_FreeAddrInfoExW(res); free(name); free(service); }
};
constexpr unsigned GAI_WIN_IDLE_CAP = 4;
pthread_mutex_t gai_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t gai_cv = PTHREAD_COND_INITIALIZER;
std::vector<gai_req *> gai_pending;
gai_req *gai_retired = nullptr;
uintptr_t gai_next = 1;
unsigned gai_win_started = 0;
unsigned gai_win_spawning = 0;
unsigned gai_win_idle = 0;
unsigned gai_win_in_cb = 0;
bool gai_need_respawn = false;

void gai_pool_atfork_reset()
{
    gai_lock = PTHREAD_MUTEX_INITIALIZER;
    gai_cv = PTHREAD_COND_INITIALIZER;
    gai_win_started = 0;
    gai_win_spawning = 0;
    gai_win_idle = 0;
    gai_win_in_cb = 0;
    __atomic_store_n(&gai_need_respawn, false, __ATOMIC_RELAXED);
}
void gai_unref(gai_req *q) { if (!__atomic_sub_fetch(&q->refs, 1, __ATOMIC_ACQ_REL)) delete q; }
void gai_unlink_locked(gai_req *q)
{
    for (size_t i = 0; i < gai_pending.size(); i++)
        if (gai_pending[i] == q) { gai_pending[i] = gai_pending.back(); gai_pending.pop_back(); break; }
}
}
static bool gai_win_ensure_worker();
namespace {
void gai_drain_retired();
TT_RETIRE_DRAIN_HOOK(g_gai_drain_hook, gai_drain_retired)
void gai_repush_doomed(void *p)
{
    auto *list = static_cast<gai_req *>(p);
    if (!list) return;
    tt::PlainLock l(gai_lock);
    while (list) {
        gai_req *cur = list;
        list = cur->next_retire;
        __atomic_store_n(&cur->refs, 1, __ATOMIC_RELAXED);
        cur->retired_refs = 1;
        cur->retire_queued = true;
        cur->next_retire = gai_retired;
        __atomic_store_n(&gai_retired, cur, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_gai_drain_hook);
}
/* Strictly host-only retire-drain hook: frees retired gai_req nodes only (never spawns threads or waits). */
void gai_drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&gai_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_gai_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, gai_repush_doomed, /*at_end=*/true);
    gai_req *doomed = nullptr;
    {
        tt::SysvScopedLock l(gai_lock);
        while (gai_req *q = gai_retired) {
            __atomic_store_n(&gai_retired, q->next_retire, __ATOMIC_RELEASE);
            q->next_retire = nullptr;
            q->retire_queued = false;
            int n = q->retired_refs;
            q->retired_refs = 0;
            if (n > 0 && !__atomic_sub_fetch(&q->refs, n, __ATOMIC_ACQ_REL)) {
                q->next_retire = doomed;
                doomed = q;
            }
        }
        repush.held(doomed);
    }
    while (doomed) {
        gai_req *cur = doomed;
        {
            tt::NoStop ns;
            doomed = cur->next_retire;
            cur->next_retire = nullptr;
            repush.held(doomed);
        }
        delete cur;
    }
    repush.end();
}
/* Local unlocked DNS entry-point drain: frees retired nodes and respawns a completion worker if needed. */
void gai_drain_and_respawn()
{
    gai_drain_retired();
    if (__builtin_expect(!__atomic_load_n(&gai_need_respawn, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
    if (__atomic_exchange_n(&gai_need_respawn, false, __ATOMIC_ACQ_REL)) {
        bool need = false;
        {
            tt::SysvScopedLock l(gai_lock);
            need = !gai_pending.empty() && gai_win_started <= gai_win_in_cb && gai_win_spawning == 0;
        }
        if (need) (void)gai_win_ensure_worker();
    }
}
void gai_retire_locked(gai_req *q, int n)
{
    if (n <= 0) return;
    q->retired_refs += n;
    if (!q->retire_queued) {
        q->retire_queued = true;
        q->next_retire = gai_retired;
        __atomic_store_n(&gai_retired, q, __ATOMIC_RELEASE);
        tt_retire_drain_mark(&g_gai_drain_hook);
    }
}
void gai_win_worker_unwind(void *p)
{
    uintptr_t mode = (uintptr_t)p;
    if (!mode) return;
    tt::PlainLock l(gai_lock);
    if (mode == 4) {
        if (gai_win_spawning > 0) gai_win_spawning--;
    } else {
        if (mode == 2 && gai_win_idle > 0) gai_win_idle--;
        if (mode == 3 && gai_win_in_cb > 0) gai_win_in_cb--;
        if (gai_win_started > 0) gai_win_started--;
    }
    if (!gai_pending.empty() && gai_win_started <= gai_win_in_cb && gai_win_spawning == 0 &&
        !__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) && !tt_process_is_terminating()) {
        __atomic_store_n(&gai_need_respawn, true, __ATOMIC_RELEASE);
    }
    pthread_cond_broadcast(&gai_cv);
}
void gai_cancel_ref_unwind(void *p)
{
    auto *q = static_cast<gai_req *>(p);
    if (!q) return;
    tt::PlainLock l(gai_lock);
    gai_retire_locked(q, 1);
}
void gai_submit_undo(void *p)
{
    auto *q = static_cast<gai_req *>(p);
    if (!q) return;
    tt::PlainLock l(gai_lock);
    gai_unlink_locked(q);
    gai_retire_locked(q, 2);
    pthread_cond_broadcast(&gai_cv);
}
}
static WINAPI DWORD gai_win_worker(void *p);
static bool gai_win_ensure_worker()
{
    ws2_dns_register_atfork();
    bool need_spawn = false;
    {
        tt::SysvScopedLock l(gai_lock);
        for (;;) {
            unsigned non_cb_started = gai_win_started > gai_win_in_cb ? gai_win_started - gai_win_in_cb : 0;
            if (gai_win_idle > 0 || non_cb_started > 0) return true;
            if (gai_win_spawning > 0) {
                if (__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) || tt_process_is_terminating()) return false;
                tt_cond_wait_look(&gai_cv, &gai_lock);
                continue;
            }
            if (__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) || tt_process_is_terminating())
                return false;
            gai_win_spawning++;
            tt_nosuspend_enter();
            need_spawn = true;
            break;
        }
    }
    if (!need_spawn) return true;
    DWORD err = 0;
    HANDLE th = tt_thread_create_internal(256 << 10, gai_win_worker, nullptr, 0, nullptr, &err);
    if (th) {
        if (tt_object *tobj = tt_handle_get(th, TT_OBJ_THREAD)) {
            tt_handle_close_if(th, tobj);
            tt_object_release(tobj);
        }
        tt_nosuspend_leave();
        return true;
    }
    bool ok = false;
    {
        tt::SysvScopedLock l(gai_lock);
        if (gai_win_spawning > 0) gai_win_spawning--;
        ok = gai_win_started > gai_win_in_cb;
        pthread_cond_broadcast(&gai_cv);
    }
    tt_nosuspend_leave();
    return ok;
}
static void gai_lookup_task(void *p)   /* native pool thread: no TEB */
{
    gai_req *q = (gai_req *)p;
    if (__atomic_load_n(&q->abandoned, __ATOMIC_ACQUIRE)) { gai_unref(q); return; }
    ws_addrinfoexw *res = nullptr;
    /* the test hook (TITANIA_TEST_HOOKS=1): "slow.titania.invalid" takes 3 s to look up, so a
     * timeout can be seen firing */
    static const char16_t slow[] = u"slow.titania.invalid";
    constexpr size_t slow_len = (sizeof slow / sizeof slow[0]) - 1;
    if (q->name && q->name_len == slow_len && memcmp(q->name, slow, slow_len * sizeof(WCHAR)) == 0) {
        const char *e = getenv("TITANIA_TEST_HOOKS");
        if (e && *e == '1') usleep(3000000);
    }
    if (__atomic_load_n(&q->abandoned, __ATOMIC_ACQUIRE)) { gai_unref(q); return; }
    int r = gai_ex(q->name, q->service, q->has_hints ? &q->hints : nullptr, &res);
    pthread_mutex_lock(&gai_lock);
    if (q->abandoned) { pthread_mutex_unlock(&gai_lock); tt_FreeAddrInfoExW(res); gai_unref(q); return; }
    q->looked_up = true; q->err = r; q->res = res;
    pthread_cond_broadcast(&gai_cv);
    pthread_mutex_unlock(&gai_lock);
    gai_unref(q);
}
/* Pooled Windows completion worker: delivers overlapped results and invokes guest PE completion routines */
static WINAPI DWORD gai_win_worker(void *)
{
    tt_own_thread own;
    tt::UnwindUndo worker_undo((void *)4, gai_win_worker_unwind, /*at_end=*/true);
    {
        tt::SysvScopedLock l(gai_lock);
        if (gai_win_spawning > 0) gai_win_spawning--;
        gai_win_started++;
        worker_undo.held((void *)1);
        pthread_cond_broadcast(&gai_cv);
    }
    int64_t idle_deadline_ns = -1;
    for (;;) {
        gai_req *q = nullptr;
        int r = 0;
        ws_addrinfoexw *res = nullptr;
        ws_addrinfoexw *drop = nullptr;
        gai_cb cb = nullptr;
        WSAOV *ov = nullptr;
        bool need_helper = false;
        {
            tt::SysvScopedLock l(gai_lock);
            int64_t now_ns = -1;
            int64_t min_deadline_ns = -1;
            bool terminating = tt_process_is_terminating();
            for (gai_req *cand : gai_pending) {
                if (!cand->armed || cand->completing) continue;
                if (cand->cancelled || terminating) {
                    q = cand;
                    r = 10111; /* WSA_E_CANCELLED */
                    __atomic_store_n(&q->abandoned, true, __ATOMIC_RELEASE);
                    if (q->looked_up) { drop = q->res; q->res = nullptr; }
                    q->completing = true;
                    break;
                }
                if (cand->looked_up) {
                    q = cand;
                    r = q->err;
                    res = q->res;
                    q->res = nullptr;
                    q->completing = true;
                    break;
                }
                if (cand->deadline_ns >= 0) {
                    if (now_ns < 0) {
                        tt_host_time t = tt_host_clock(CLOCK_MONOTONIC);
                        now_ns = t.sec * 1000000000LL + t.nsec;
                    }
                    if (now_ns >= cand->deadline_ns) {
                        q = cand;
                        r = WSAETIMEDOUT;
                        __atomic_store_n(&q->abandoned, true, __ATOMIC_RELEASE);
                        q->completing = true;
                        break;
                    }
                    if (min_deadline_ns < 0 || cand->deadline_ns < min_deadline_ns)
                        min_deadline_ns = cand->deadline_ns;
                }
            }
            if (!q) {
                if (gai_win_idle >= GAI_WIN_IDLE_CAP ||
                    (gai_pending.empty() && (__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) || terminating))) {
                    gai_win_started--;
                    worker_undo.end();
                    pthread_cond_broadcast(&gai_cv);
                    return 0;
                }
                bool can_idle_exit = gai_pending.empty() || gai_win_idle >= 1;
                if (can_idle_exit) {
                    if (idle_deadline_ns < 0) {
                        if (now_ns < 0) {
                            tt_host_time t = tt_host_clock(CLOCK_MONOTONIC);
                            now_ns = t.sec * 1000000000LL + t.nsec;
                        }
                        idle_deadline_ns = now_ns + DNS_IDLE_SEC * 1000000000LL;
                    }
                } else {
                    idle_deadline_ns = -1;
                }
                int64_t wait_deadline_ns = min_deadline_ns;
                if (idle_deadline_ns >= 0 && (wait_deadline_ns < 0 || idle_deadline_ns < wait_deadline_ns))
                    wait_deadline_ns = idle_deadline_ns;
                gai_win_idle++;
                worker_undo.held((void *)2);
                bool woke = tt_cond_wait_look(&gai_cv, &gai_lock, wait_deadline_ns);
                gai_win_idle--;
                worker_undo.held((void *)1);
                if (!woke && idle_deadline_ns >= 0) {
                    tt_host_time t = tt_host_clock(CLOCK_MONOTONIC);
                    int64_t cur_ns = t.sec * 1000000000LL + t.nsec;
                    if (cur_ns >= idle_deadline_ns && (gai_pending.empty() || gai_win_idle >= 1)) {
                        gai_win_started--;
                        worker_undo.end();
                        pthread_cond_broadcast(&gai_cv);
                        return 0;
                    }
                }
                continue;
            }
            idle_deadline_ns = -1;
            cb = q->cb;
            ov = q->ov;
            tt_nosuspend_enter();
        }
        /* Fault-safe guest writes + completion fence under tt_nosuspend (entered before dropping gai_lock):
         * keep q in gai_pending until ov_done is set so concurrent GetAddrInfoExCancel waits for completion. */
        if (!tt_poke(q->result, res) && res) drop = res;
        tt::Ref ev;
        if (!cb) {
            void *hevp = nullptr;
            if (tt_peek_ptr(&ov->hEvent, &hevp)) {
                HANDLE h = (HANDLE)((uintptr_t)hevp & ~(uintptr_t)1);
                if (h) ev = tt::handle(h, TT_OBJ_EVENT);
            }
        }
        tt_poke<true>(&ov->Internal, (ULONG_PTR)r);
        tt_ov_wake_if_needed(ov);
        if (ev) tt_event_set(ev.get());
        ev = tt::Ref();
        bool call_cb = cb && tt_code_callable((const void *)cb);
        {
            tt::SysvScopedLock l(gai_lock);
            q->ov_done = true;
            gai_unlink_locked(q);
            if (call_cb) {
                gai_win_in_cb++;
                worker_undo.held((void *)3);
                unsigned non_cb = (gai_win_started > gai_win_in_cb ? gai_win_started - gai_win_in_cb : 0) + gai_win_spawning;
                need_helper = !gai_pending.empty() && gai_win_idle == 0 && non_cb == 0;
            }
            pthread_cond_broadcast(&gai_cv);
        }
        gai_unref(q);
        if (drop) tt_FreeAddrInfoExW(drop);
        tt_nosuspend_leave();
        if (need_helper) (void)gai_win_ensure_worker();
        if (call_cb) {
            {
                tt_program_call pc;
                tt::AppCall app;
                cb((DWORD)r, 0, ov);
            }
            tt::SysvScopedLock l(gai_lock);
            if (gai_win_in_cb > 0) gai_win_in_cb--;
            worker_undo.held((void *)1);
            pthread_cond_broadcast(&gai_cv);
        }
    }
}
static int dup_u16_wstr(const std::u16string &s, WCHAR **out)
{
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1u, sizeof(WCHAR), &bytes)) return ERROR_NOT_ENOUGH_MEMORY;
    WCHAR *p = (WCHAR *)malloc(bytes);
    if (!p) return ERROR_NOT_ENOUGH_MEMORY;
    if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    *out = p;
    return 0;
}
typedef struct { LONG tv_sec, tv_usec; } WS_GAI_TIMEVAL;
static WINAPI int tt_GetAddrInfoExW(const WCHAR *name, const WCHAR *service, DWORD ns, WS_GUID *nsid, const ws_addrinfoexw *hints,
                                    ws_addrinfoexw **result, WS_GAI_TIMEVAL *timeout, WSAOV *ov, gai_cb cb, HANDLE *cancel)
{
    if (not_started()) return WSANOTINITIALISED;
    (void)nsid;
    if (!result) { set_wsa(WSAEINVAL); return WSAEINVAL; }
    if (!user_writable(result, sizeof *result)) { set_wsa(WSAEFAULT); return WSAEFAULT; }
    auto clear_res = [&]() { (void)tt_poke(result, (ws_addrinfoexw *)nullptr); };
    std::u16string name_u16, serv_u16;
    if (name) {
        bool oom = false;
        if (!tt_peek_guest_wstr(name, name_u16, false, &oom)) {
            int err = oom ? ERROR_NOT_ENOUGH_MEMORY : WSAEFAULT;
            clear_res(); set_wsa(err); return err;
        }
    }
    if (service) {
        bool oom = false;
        if (!tt_peek_guest_wstr(service, serv_u16, false, &oom)) {
            int err = oom ? ERROR_NOT_ENOUGH_MEMORY : WSAEFAULT;
            clear_res(); set_wsa(err); return err;
        }
    }
    ws_addrinfoexw hints_snap = {};
    if (hints) {
        if (!user_readable(hints, sizeof *hints) || !tt_peek_copy(&hints_snap, hints, sizeof hints_snap)) { clear_res(); set_wsa(WSAEFAULT); return WSAEFAULT; }
    }
    WS_GAI_TIMEVAL to_snap = {};
    if (timeout) {
        if (!user_readable(timeout, sizeof *timeout) || !tt_peek_copy(&to_snap, timeout, sizeof to_snap)) { clear_res(); set_wsa(WSAEFAULT); return WSAEFAULT; }
        if (to_snap.tv_sec < 0 || to_snap.tv_usec < 0) { clear_res(); set_wsa(WSAEINVAL); return WSAEINVAL; }
    }
    if (cancel && !user_writable(cancel, sizeof *cancel)) { clear_res(); set_wsa(WSAEFAULT); return WSAEFAULT; }
    if (ns != 0 /* NS_ALL */ && ns != 12 /* NS_DNS */) {
        clear_res();
        set_wsa(10108 /* WSASERVICE_NOT_FOUND */);
        return 10108;
    }
    if (!ov) {
        ws_addrinfoexw *res = nullptr;
        int r = gai_ex(name ? (const WCHAR *)name_u16.c_str() : nullptr,
                       service ? (const WCHAR *)serv_u16.c_str() : nullptr,
                       hints ? &hints_snap : nullptr, &res);
        if (!tt_poke(result, res)) {
            if (res) tt_FreeAddrInfoExW(res);
            set_wsa(WSAEFAULT);
            return WSAEFAULT;
        }
        set_wsa(r);   /* 0 on success, as Windows */
        return r;
    }
    if (!user_writable(ov, sizeof *ov)) { set_wsa(WSAEFAULT); return WSAEFAULT; }
    HANDLE ov_ev = nullptr;
    if (!tt_peek_copy(&ov_ev, &ov->hEvent, sizeof ov_ev)) { set_wsa(WSAEFAULT); return WSAEFAULT; }
    if (cb && ov_ev) { set_wsa(WSAEINVAL); return WSAEINVAL; }   /* a completion routine or an event, not both (documented) */
    if (cb && !tt_code_callable((const void *)cb)) { set_wsa(WSAEFAULT); return WSAEFAULT; }
    if (!name && !service) { clear_res(); set_wsa(WSAHOST_NOT_FOUND); return WSAHOST_NOT_FOUND; }   /* nothing to look up: fails at once, no completion */
    WCHAR *name_snap = nullptr, *serv_snap = nullptr;
    if (name) {
        if (int ce = dup_u16_wstr(name_u16, &name_snap)) { clear_res(); set_wsa(ce); return ce; }
    }
    if (service) {
        if (int ce = dup_u16_wstr(serv_u16, &serv_snap)) { free(name_snap); clear_res(); set_wsa(ce); return ce; }
    }
    gai_drain_and_respawn();
    /* Prime cached host/computer names on this Windows thread before publishing q so gai_lookup_task
     * (native pool thread, no TEB) never triggers first-time registry access / token_of(-6) -> tt_teb(). */
    (void)tt_fp::dns_host_name(); (void)tt_fp::computer_name();
    gai_req *q = new (std::nothrow) gai_req();
    if (!q) {
        free(name_snap); free(serv_snap);
        clear_res();
        set_wsa(ERROR_NOT_ENOUGH_MEMORY);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    q->name = name_snap; q->name_len = name_u16.size(); q->service = serv_snap; q->has_hints = hints;
    if (hints) q->hints = hints_snap;
    q->result = result; q->ov = ov; q->cb = cb;
    if (timeout) {
        int64_t timeout_ms = (int64_t)to_snap.tv_sec * 1000 + to_snap.tv_usec / 1000;
        tt_host_time t = tt_host_clock(CLOCK_MONOTONIC);
        int64_t now_ns = t.sec * 1000000000LL + t.nsec;
        uint64_t add_ns = (uint64_t)timeout_ms * 1000000ULL;
        if (now_ns >= 0 && add_ns <= (uint64_t)(std::numeric_limits<int64_t>::max() - now_ns))
            q->deadline_ns = now_ns + (int64_t)add_ns;
    }
    if (!tt_poke(&ov->Pointer, (void *)result) || !tt_poke(result, (ws_addrinfoexw *)nullptr)) {
        delete q;
        set_wsa(WSAEFAULT);
        return WSAEFAULT;
    }
    if (!cb) tt_overlapped_start(ov);
    if (!tt_poke<true>(&ov->Internal, (ULONG_PTR)WSAEINPROGRESS)) {
        delete q;
        set_wsa(WSAEFAULT);
        return WSAEFAULT;
    }
    bool ok = false;
    {
        tt::UnwindUndo q_undo(q, gai_submit_undo, /*at_end=*/true);
        bool queued = false;
        {
            tt::SysvScopedLock l(gai_lock);
            if (tt::try_vec_grow(gai_pending, gai_pending.size() + 1)) {
                q->id = gai_next++;
                gai_pending.push_back(q);
                queued = true;
            }
        }
        /* Push q (unarmed) first so no idle Win32 worker can idle-exit while we ensure a worker and submit. */
        if (queued) {
            if (gai_win_ensure_worker() && dns_native_submit(&q->task, gai_lookup_task, q, /*keep_ns=*/true)) {
                if (cancel) (void)tt_poke(cancel, (HANDLE)q->id);
                {
                    tt::SysvScopedLock l(gai_lock);
                    q->armed = true;
                    pthread_cond_broadcast(&gai_cv);
                }
                q_undo.end();
                tt_nosuspend_leave();
                ok = true;
            } else {
                tt::SysvScopedLock l(gai_lock);
                gai_unlink_locked(q);
                q_undo.end();
                pthread_cond_broadcast(&gai_cv);
            }
        } else {
            q_undo.end();
        }
    }
    if (!ok) {
        delete q;
        tt_poke<true>(&ov->Internal, (ULONG_PTR)WSAENOBUFS);
        tt_ov_wake_if_needed(ov);
        set_wsa(WSAENOBUFS);
        return WSAENOBUFS;
    }
    set_wsa(WSA_IO_PENDING);
    return WSA_IO_PENDING;
}
static WINAPI int tt_GetAddrInfoExCancel(HANDLE *h)
{
    gai_drain_and_respawn();
    if (!h) return 6 /* WSA_INVALID_HANDLE */;
    HANDLE hv = nullptr;
    if (!tt_peek_copy(&hv, h, sizeof hv)) { set_wsa(WSAEFAULT); return WSAEFAULT; }
    gai_req *found = nullptr;
    bool won_cancel = false;
    tt::UnwindUndo found_undo(nullptr, gai_cancel_ref_unwind, /*at_end=*/true);
    {
        tt::SysvScopedLock l(gai_lock);
        for (size_t i = 0; i < gai_pending.size(); i++) {
            if (gai_pending[i]->id == (uintptr_t)hv && gai_pending[i]->armed) {
                found = gai_pending[i];
                __atomic_add_fetch(&found->refs, 1, __ATOMIC_ACQ_REL);
                found_undo.held(found);
                break;
            }
        }
        if (found) {
            if (!found->completing && !found->looked_up && !found->cancel_claimed) {
                found->cancel_claimed = true;
                found->cancelled = true;
                won_cancel = true;
                pthread_cond_broadcast(&gai_cv);
            }
            for (;;) {
                if (found->ov_done || tt_process_is_terminating() || tt_process_only_exiter()) break;
                if (gai_win_started <= gai_win_in_cb && gai_win_spawning == 0 && !found->completing) {
                    l.unlock();
                    bool spawned = gai_win_ensure_worker();
                    tt::SysvScopedLock l2(gai_lock);
                    if (!spawned && gai_win_started <= gai_win_in_cb && gai_win_spawning == 0) {
                        found_undo.end();
                        l2.unlock();
                        gai_unref(found);
                        return won_cancel ? 0 : 6 /* WSA_INVALID_HANDLE */;
                    }
                    while (!found->ov_done && !tt_process_is_terminating() && !tt_process_only_exiter()) {
                        if (gai_win_started <= gai_win_in_cb && gai_win_spawning == 0 && !found->completing) break;
                        tt_cond_wait_look(&gai_cv, &gai_lock);
                    }
                    found_undo.end();
                    l2.unlock();
                    gai_unref(found);
                    return won_cancel ? 0 : 6 /* WSA_INVALID_HANDLE */;
                }
                tt_cond_wait_look(&gai_cv, &gai_lock);
            }
            found_undo.end();
        }
    }
    if (!found) return 6 /* WSA_INVALID_HANDLE */;   /* already finished and drained */
    gai_unref(found);
    return won_cancel ? 0 : 6 /* WSA_INVALID_HANDLE */;
}
/* GetAddrInfoExA: synchronous only, as on Windows; ADDRINFOEXA has the same layout with char names */
static WINAPI int tt_GetAddrInfoExA(const char *name, const char *service, DWORD ns, WS_GUID *nsid, const ws_addrinfoexw *hints,
                                    ws_addrinfoexw **result, WS_GAI_TIMEVAL *timeout, WSAOV *ov, void *cb, HANDLE *cancel)
{
    if (not_started()) return WSANOTINITIALISED;
    gai_drain_and_respawn();
    (void)nsid;
    if (!result) { set_wsa(WSAEINVAL); return WSAEINVAL; }
    if (!user_writable(result, sizeof *result) || !tt_poke(result, (ws_addrinfoexw *)nullptr)) { set_wsa(WSAEFAULT); return WSAEFAULT; }
    if (ov || timeout || cb || cancel) { set_wsa(WSAEINVAL); return WSAEINVAL; }
    std::string name_snap, serv_snap;
    if (name) {
        bool oom = false;
        if (!tt_peek_guest_astr(name, name_snap, false, &oom)) {
            int err = oom ? ERROR_NOT_ENOUGH_MEMORY : WSAEFAULT;
            set_wsa(err); return err;
        }
    }
    if (service) {
        bool oom = false;
        if (!tt_peek_guest_astr(service, serv_snap, false, &oom)) {
            int err = oom ? ERROR_NOT_ENOUGH_MEMORY : WSAEFAULT;
            set_wsa(err); return err;
        }
    }
    ws_addrinfoexw hints_snap = {};
    if (hints) {
        if (!user_readable(hints, sizeof *hints) || !tt_peek_copy(&hints_snap, hints, sizeof hints_snap)) { set_wsa(WSAEFAULT); return WSAEFAULT; }
    }
    if (ns != 0 /* NS_ALL */ && ns != 12 /* NS_DNS */) {
        set_wsa(10108 /* WSASERVICE_NOT_FOUND */);
        return 10108;
    }
    tt::A16 n(name ? name_snap.c_str() : nullptr), s(service ? serv_snap.c_str() : nullptr);
    if ((name && !n.c_str()) || (service && !s.c_str())) { set_wsa(ERROR_NOT_ENOUGH_MEMORY); return ERROR_NOT_ENOUGH_MEMORY; }
    ws_addrinfoexw *w = nullptr;
    int r = gai_ex(name ? n.c_str() : nullptr, service ? s.c_str() : nullptr, hints ? &hints_snap : nullptr, &w);
    if (r) { set_wsa(r); return r; }
    for (ws_addrinfoexw *a = w; a; a = a->ai_next)   /* each node owns its name: rewrite it in place as UTF-8 */
        if (a->ai_canonname) {
            tt::A8 u(a->ai_canonname);
            if (!u.c_str()) { tt_FreeAddrInfoExW(w); set_wsa(ERROR_NOT_ENOUGH_MEMORY); return ERROR_NOT_ENOUGH_MEMORY; }
            snprintf((char *)a->ai_canonname, (tt_wcslen(a->ai_canonname) + 1) * 2, "%s", u.c_str());
        }
    if (!tt_poke(result, w)) { tt_FreeAddrInfoExW(w); set_wsa(WSAEFAULT); return WSAEFAULT; }
    return 0;
}
static WINAPI int tt_GetAddrInfoExOverlappedResult(WSAOV *ov)
{
    gai_drain_and_respawn();
    if (!ov) return WSAEINVAL;
    if (!user_readable(ov, sizeof *ov)) return WSAEFAULT;
    void *st = nullptr;
    if (!tt_peek_ptr(&ov->Internal, &st)) return WSAEFAULT;
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    return (int)(ULONG_PTR)st;
}

/* ------------------------------------------------------------------ address strings */

#define WS_AF_BTH 32
/* the text of a Windows sockaddr: 0, or the Winsock error. IPv4 a.b.c.d[:port], IPv6 as RtlIpv6AddressToStringEx
 * with %scope and [..]:port, Bluetooth (AA:BB:CC:DD:EE:FF)[:port] (Windows 10 1809+) */
static int address_text(const void *sa, DWORD len, char *buf /* 64 */)
{
    size_t take = len < 32 ? len : 32;
    if (len < 2 || !user_readable(sa, take)) return WSAEFAULT;
    BYTE p[32] = {};
    if (!tt_peek_copy(p, sa, take)) return WSAEFAULT;
    USHORT fam; memcpy(&fam, p, 2);
    if (fam == AF_INET) {
        if (len < 16) return WSAEFAULT;
        USHORT port; memcpy(&port, p + 2, 2);
        int n = snprintf(buf, 64, "%u.%u.%u.%u", p[4], p[5], p[6], p[7]);
        if (port) snprintf(buf + n, 64 - (size_t)n, ":%u", __builtin_bswap16(port));
    } else if (fam == WS_AF_INET6) {
        if (len < 28) return WSAEFAULT;
        USHORT port; ULONG scope; memcpy(&port, p + 2, 2); memcpy(&scope, p + 24, 4);
        tt_ipv6_format(p + 8, scope, port, buf);
    } else if (fam == WS_AF_BTH) {
        if (len < 30) return WSAEFAULT;   /* SOCKADDR_BTH, packed: family, btAddr, serviceClassId, port */
        uint64_t bt; ULONG port; memcpy(&bt, p + 2, 8); memcpy(&port, p + 26, 4);
        int n = snprintf(buf, 64, "(%02X:%02X:%02X:%02X:%02X:%02X)", (unsigned)(bt >> 40) & 0xFF, (unsigned)(bt >> 32) & 0xFF,
                         (unsigned)(bt >> 24) & 0xFF, (unsigned)(bt >> 16) & 0xFF, (unsigned)(bt >> 8) & 0xFF, (unsigned)bt & 0xFF);
        if (port) snprintf(buf + n, 64 - (size_t)n, ":%u", (unsigned)port);
    } else return WSAEINVAL;
    return 0;
}
/* a short output buffer: WSAEFAULT with the length needed (in characters, with the NUL) */
static WINAPI int tt_WSAAddressToStringW(const void *sa, DWORD len, void *info, WCHAR *out, DWORD *outlen)
{
    if (not_started()) return SOCKET_ERROR;
    (void)info;
    if (!sa || !outlen || !user_writable(outlen, sizeof *outlen)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    char buf[64];
    if (int e = address_text(sa, len, buf)) { set_wsa(e); return SOCKET_ERROR; }
    DWORD need = (DWORD)strlen(buf) + 1;
    DWORD cap = 0;
    if (!tt_peek_copy(&cap, outlen, sizeof cap)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (!out || cap < need) { (void)tt_poke_copy(outlen, &need, sizeof need); set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (!user_writable(out, (size_t)need * sizeof(WCHAR))) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    WCHAR wbuf[64];
    for (DWORD i = 0; i < need; i++) wbuf[i] = (WCHAR)(unsigned char)buf[i];
    if (!tt_poke_copy(out, wbuf, (size_t)need * sizeof(WCHAR)) || !tt_poke_copy(outlen, &need, sizeof need)) {
        set_wsa(WSAEFAULT); return SOCKET_ERROR;
    }
    set_wsa(0);
    return 0;
}
static WINAPI int tt_WSAAddressToStringA(const void *sa, DWORD len, void *info, char *out, DWORD *outlen)
{
    if (not_started()) return SOCKET_ERROR;
    (void)info;
    if (!sa || !outlen || !user_writable(outlen, sizeof *outlen)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    char buf[64];
    if (int e = address_text(sa, len, buf)) { set_wsa(e); return SOCKET_ERROR; }
    DWORD need = (DWORD)strlen(buf) + 1;
    DWORD cap = 0;
    if (!tt_peek_copy(&cap, outlen, sizeof cap)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (!out || cap < need) { (void)tt_poke_copy(outlen, &need, sizeof need); set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (!user_writable(out, need)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (!tt_poke_copy(out, buf, need) || !tt_poke_copy(outlen, &need, sizeof need)) {
        set_wsa(WSAEFAULT); return SOCKET_ERROR;
    }
    set_wsa(0);
    return 0;
}
/* RtlIpv4StringToAddressExA (not strict) / RtlIpv6StringToAddressExA, as on Windows: the sockaddr is
 * zeroed first and keeps what was parsed when the text fails ("1.1.1.008" leaves 1.1.1.0, family 0);
 * ports are never 0 and may be hex or octal; "[v6%scope]:port" (bugs: atoi ports took 0 and 65537
 * wrapped, glibc rules, the sockaddr was left untouched on failure) */
static WINAPI int tt_WSAStringToAddressA(const char *str, int af, void *info, void *out, int *len)
{
    if (not_started()) return SOCKET_ERROR;
    (void)info;
    size_t sn = 0;
    if (!out || !len || !user_writable(len, sizeof *len)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (!str) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    if (!tt_safe_cstrnlen(str, 256, &sn)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    char sbuf[257] = {};
    if (sn && !tt_peek_copy(sbuf, str, sn)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    int in_len = 0;
    if (!tt_peek_copy(&in_len, len, sizeof in_len)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (af == AF_INET) {
        int need = 16;
        if (in_len < need) { (void)tt_poke_copy(len, &need, sizeof need); set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        if (!user_writable(out, 16)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        BYTE a[16] = {};
        USHORT port = 0;
        if (tt_ipv4_parse_ex_a(sbuf, a + 4, &port)) {
            if (!tt_poke_copy(out, a, 16)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
            set_wsa(WSAEINVAL);
            return SOCKET_ERROR;
        }
        USHORT fam = AF_INET; memcpy(a, &fam, 2); memcpy(a + 2, &port, 2);
        if (!tt_poke_copy(out, a, 16) || !tt_poke_copy(len, &need, sizeof need)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    } else if (af == WS_AF_INET6) {
        int need = 28;
        if (in_len < need) { (void)tt_poke_copy(len, &need, sizeof need); set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        if (!user_writable(out, 28)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
        BYTE a[28] = {};
        USHORT port = 0; ULONG scope = 0;
        if (tt_ipv6_parse_ex_a(sbuf, a + 8, &scope, &port)) {
            if (!tt_poke_copy(out, a, 28)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
            set_wsa(WSAEINVAL);
            return SOCKET_ERROR;
        }
        USHORT fam = WS_AF_INET6; memcpy(a, &fam, 2); memcpy(a + 2, &port, 2); memcpy(a + 24, &scope, 4);
        if (!tt_poke_copy(out, a, 28) || !tt_poke_copy(len, &need, sizeof need)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    } else { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    set_wsa(0);
    return 0;
}
static WINAPI int tt_WSAStringToAddressW(const WCHAR *str, int af, void *info, void *out, int *len)
{
    if (not_started()) return SOCKET_ERROR;
    if (!str) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    std::u16string sw;
    bool oom = false;
    if (!tt_peek_guest_wstr(str, sw, false, &oom)) {
        set_wsa(oom ? 8 /* WSA_NOT_ENOUGH_MEMORY */ : WSAEFAULT);
        return SOCKET_ERROR;
    }
    if (!out || !len || !user_writable(len, sizeof *len)) { set_wsa(WSAEFAULT); return SOCKET_ERROR; }
    if (sw.size() > (size_t)INT_MAX) { set_wsa(WSAEINVAL); return SOCKET_ERROR; }
    tt::A8 s((const WCHAR *)sw.c_str(), (int)sw.size());   /* Windows converts with the ANSI code page */
    if (!s.c_str()) { set_wsa(8 /* WSA_NOT_ENOUGH_MEMORY */); return SOCKET_ERROR; }
    return tt_WSAStringToAddressA(s.c_str(), af, info, out, len);
}

TT_EXPORTS("ws2_32", ws2_32_dns, TT_X(getaddrinfo), TT_X(freeaddrinfo), TT_X(GetAddrInfoW), TT_X(FreeAddrInfoW), TT_X(GetAddrInfoExW),
    TT_X(FreeAddrInfoExW), { "FreeAddrInfoEx", (void *)tt_FreeAddrInfoExW }, TT_X(GetAddrInfoExCancel), TT_X(GetAddrInfoExOverlappedResult),
    TT_X(GetAddrInfoExA), TT_X(getnameinfo), TT_X(gethostbyname), TT_X(gethostbyaddr), TT_X(gethostname), TT_X(GetHostNameW), TT_X(getservbyname),
    TT_X(getservbyport), TT_X(getprotobyname), TT_X(getprotobynumber), TT_X(WSAAsyncGetHostByName), TT_X(WSAAsyncGetHostByAddr),
    TT_X(WSAAsyncGetServByName), TT_X(WSAAsyncGetServByPort), TT_X(WSAAsyncGetProtoByName), TT_X(WSAAsyncGetProtoByNumber),
    TT_X(WSACancelAsyncRequest), TT_X(inet_addr), TT_X(inet_ntoa), TT_X(inet_pton), TT_X(inet_ntop), TT_X(InetPtonW), TT_X(InetNtopW), TT_X(htons),
    TT_X(htonl), { "ntohs", (void *)tt_htons }, { "ntohl", (void *)tt_htonl }, TT_X(WSAHtons), TT_X(WSANtohs), TT_X(WSAAddressToStringW),
    TT_X(WSAAddressToStringA), TT_X(WSAStringToAddressW), TT_X(WSAStringToAddressA))
