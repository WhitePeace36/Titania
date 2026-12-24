/*
 * Shared Linux network queries and netlink change-notification dispatch for iphlpapi and nsi.
 * Both DLLs expose the same interfaces, addresses, routes, neighbors, connections, statistics,
 * LUIDs, and GUIDs so callers mixing iphlpapi and nsi always observe consistent data.
 */
#pragma once
#include "titania.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace tt_net {

constexpr uint16_t WS_AF_INET6_ = 23;

struct IP_GUID {
    uint32_t Data1;
    uint16_t Data2, Data3;
    uint8_t Data4[8];
};

struct SOCKADDR_INET_ {
    uint16_t family;
    uint16_t port;
    union {
        struct { uint8_t a4[4]; uint8_t zero[8]; } v4;
        struct { uint32_t flow; uint8_t a6[16]; uint32_t scope; } v6;
    } u;
};
static_assert(sizeof(SOCKADDR_INET_) == 28, "SOCKADDR_INET layout");

struct uaddr {
    sockaddr_storage a;
    int prefix;
};

struct ifc {
    std::string name;
    std::string alias;   /* Windows friendly name / NetConnectionID ("Ethernet", "Wi-Fi", "Loopback Pseudo-Interface 1") */
    std::string desc;    /* Windows PnP hardware description (tt_devenum_nic or fallback) */
    unsigned index = 0, flags = 0;
    int mtu = 1500, iftype = 6, maclen = 0;
    uint8_t mac[8] = {};
    uint64_t speed = 1000000000;
    bool wireless = false;
    bool physical = false;
    std::vector<uaddr> v4, v6;
    std::vector<sockaddr_storage> gw4, gw6;
};

/* Shared Linux container-bridge filter, wireless probe, and speed parser for iphlpapi and WMI */
inline bool is_container_if(const std::string &n)
{
    return !n.compare(0, 6, "docker") || !n.compare(0, 4, "veth") ||
           !n.compare(0, 3, "br-") || !n.compare(0, 5, "virbr") ||
           !n.compare(0, 3, "cni") || !n.compare(0, 7, "flannel") ||
           !n.compare(0, 4, "cali") || !n.compare(0, 6, "podman");
}
/* an adapter of the host's /sys in a sandbox with a network of its own: GetAdaptersAddresses does not have it */
bool is_foreign_if(const std::string &n);
inline uint64_t speed_bps_of(const std::string &speed_mbps)
{
    long v = speed_mbps.empty() ? 0 : atol(speed_mbps.c_str());
    return v > 0 ? (uint64_t)v * 1000000ull : 1000000000ull;
}

struct conn {
    bool v6;
    uint8_t laddr[16], raddr[16];
    uint32_t lport, rport, state, scope, pid;
    unsigned long inode;
};

struct route_row {
    int fam;
    unsigned oif;
    uint8_t dst[16], gw[16];
    uint8_t dst_len, type, protocol;
    bool has_gw;
    uint32_t prio;
};

struct neigh_row {
    int fam;
    unsigned ifindex;
    uint8_t addr[16];
    uint8_t phys[32];
    ULONG phys_len;
    int state;
    bool is_router;
};

struct snmp_vals {
    std::unordered_map<std::string, uint64_t> m;
    uint64_t operator[](const char *k) const
    {
        auto it = m.find(k);
        return it != m.end() ? it->second : 0;
    }
};

/* NSI module tags for netlink change notification routing */
enum : uint32_t {
    NSI_MOD_NDIS = 1,
    NSI_MOD_IPV4 = 2,
    NSI_MOD_IPV6 = 3,
    NSI_MOD_TCP  = 4,
    NSI_MOD_UDP  = 5,
};

std::vector<ifc> interfaces();
std::vector<sockaddr_storage> dns_servers();
uint64_t luid_of(const ifc &i);
IP_GUID guid_of(const std::string &name);
std::string guid_str(const IP_GUID &g);
bool up(const ifc &i);
bool has_family(const ifc &i, int fam);
bool find_if(const std::vector<ifc> &list, uint64_t luid, DWORD index, const ifc **out);
uint64_t stat_of(const ifc &i, const char *name);
unsigned proc_sys_uint(const char *fmt, const std::string &ifname, unsigned dflt);
void put_inet(SOCKADDR_INET_ *s, int fam, const uint8_t *a, uint32_t scope);
std::vector<route_row> list_routes(int fam);
std::vector<neigh_row> list_neighbors(int fam);
std::vector<conn> connections(bool tcp, bool v6, bool owners);
struct icmp_stats_ex {
    DWORD in_msgs, in_errors, in_type_counts[256];
    DWORD out_msgs, out_errors, out_type_counts[256];
};
static_assert(sizeof(icmp_stats_ex) == 2064, "icmp_stats_ex layout");

snmp_vals read_snmp();
void fill_icmp_stats(bool v6, icmp_stats_ex *out);

/* NSI change notifications backed by iphlpapi's shared rtnetlink monitor */
DWORD nsi_request_change(uint32_t mod_tag, uint32_t table, void *ovr, HANDLE *handle);
DWORD nsi_cancel_change(void *ovr);

} // namespace tt_net

void tt_dns_cache_flush(const char *host);   /* ws2_32_dns.cpp: drop cached getaddrinfo results for host (nullptr: all) */
