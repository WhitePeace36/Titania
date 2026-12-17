/* The network state as Windows reports it, shared by iphlpapi (adapters, change notifications), ws2_32
 * (NLA, SIO_ADDRESS_LIST_*) and netprofm (Network List Manager), so every API agrees: an adapter is
 * connected when it is up with a carrier (IFF_RUNNING); one without a carrier is IfOperStatusDown and
 * none of these lists its addresses. Connectivity is NLM_CONNECTIVITY per adapter: IPv4/IPv6 Internet
 * when the kernel routes a public address through it, Subnet otherwise, NoTraffic for a family without
 * (global) addresses. Windows probes the Internet (NCSI); the route lookup stands in for that probe here. */
#pragma once
#include <stdint.h>
#include <string>
#include <vector>

#define TT_NLM_IPV4_NOTRAFFIC 0x1
#define TT_NLM_IPV6_NOTRAFFIC 0x2
#define TT_NLM_IPV4_SUBNET 0x10
#define TT_NLM_IPV4_INTERNET 0x40
#define TT_NLM_IPV6_SUBNET 0x100
#define TT_NLM_IPV6_INTERNET 0x400
#define TT_NLM_INTERNET (TT_NLM_IPV4_INTERNET | TT_NLM_IPV6_INTERNET)

struct tt_netlist_if {
    unsigned index;
    std::string name;
    uint8_t guid[16];        /* the adapter GUID (GetAdaptersAddresses AdapterName) */
    unsigned connectivity;   /* NLM_CONNECTIVITY flags */
    int iftype;              /* IFTYPE */
    bool has_addr;
};
/* the connected adapters (loopback excluded), in interface order */
std::vector<tt_netlist_if> tt_netlist_connected();
/* the link speed (bits/s) of the interface a packet to dst leaves by; 0 when no route leads there */
struct sockaddr;
uint64_t tt_netlist_route_speed(const struct sockaddr *dst, unsigned dstlen);
/* fn(ctx) once, on the IP Helper monitor thread (a Windows thread), at the next change of addresses or of
 * an adapter's connected state */
void tt_iphlp_on_addr_change(void (*fn)(void *), void *ctx);
/* takes such a hook back; false: none (it ran, or is running) */
bool tt_iphlp_off_addr_change(void (*fn)(void *), void *ctx);
/* fn(ctx) at every such change and every route change, for the rest of the process */
void tt_iphlp_listen(void (*fn)(void *), void *ctx);
