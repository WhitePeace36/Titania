/*
 * Network Store Interface (nsi.dll): NSI table enumeration, parameter queries, and change
 * notifications backed by Titania's shared Linux network layer (src/iphlpapi_shared.h).
 *
 * Supports NPI_MS_NDIS_MODULEID, NPI_MS_IPV4_MODULEID, NPI_MS_IPV6_MODULEID,
 * NPI_MS_TCP_MODULEID, and NPI_MS_UDP_MODULEID with exact Windows x64/i386 struct layouts.
 */
#include "titania.h"
#include "fingerprint.h"
#include "iphlpapi_shared.h"
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/rtnetlink.h>
#include <string.h>
#include <algorithm>
#include <string>
#include <vector>

using tt_net::IP_GUID;
using tt_net::SOCKADDR_INET_;
using tt_net::uaddr;
using tt_net::ifc;
using tt_net::conn;
using tt_net::route_row;
using tt_net::neigh_row;
using tt_net::snmp_vals;

namespace {

enum : DWORD {
    NSI_ERR_SUCCESS          = 0,
    NSI_ERR_NOT_ENOUGH_MEM   = 8,
    NSI_ERR_OUTOFMEMORY      = 14,
    NSI_ERR_NOT_SUPPORTED    = 50,
    NSI_ERR_INVALID_PARAM    = 87,
    NSI_ERR_MORE_DATA        = 234,
    NSI_ERR_NOT_FOUND        = 1168,
};

enum : DWORD {
    NSI_PARAM_RW      = 0,
    NSI_PARAM_DYNAMIC = 1,
    NSI_PARAM_STATIC  = 2,
};

/* NPI module IDs */
struct NPI_MODULEID_ {
    USHORT Length;
    ULONG Type;          /* MIT_GUID = 1, MIT_IF_LUID = 2 */
    union {
        IP_GUID Guid;
        struct { DWORD LowPart; LONG HighPart; } IfLuid;
    };
};
static_assert(sizeof(NPI_MODULEID_) == 24 && alignof(NPI_MODULEID_) == 4 &&
              offsetof(NPI_MODULEID_, Type) == 4 && offsetof(NPI_MODULEID_, Guid) == 8,
              "NPI_MODULEID layout");

constexpr IP_GUID make_ms_npi_guid(uint32_t d1)
{
    return { d1, 0x9b1a, 0x11d4, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } };
}
constexpr IP_GUID GUID_NPI_IPV4 = make_ms_npi_guid(0xeb004a00);
constexpr IP_GUID GUID_NPI_IPV6 = make_ms_npi_guid(0xeb004a01);
constexpr IP_GUID GUID_NPI_UDP  = make_ms_npi_guid(0xeb004a02);
constexpr IP_GUID GUID_NPI_TCP  = make_ms_npi_guid(0xeb004a03);
constexpr IP_GUID GUID_NPI_NDIS = make_ms_npi_guid(0xeb004a11);

uint32_t identify_module(const NPI_MODULEID_ *m)
{
    if (!m || m->Type != 1 /* MIT_GUID */) return 0;
    if (!memcmp(&m->Guid, &GUID_NPI_NDIS, 16)) return tt_net::NSI_MOD_NDIS;
    if (!memcmp(&m->Guid, &GUID_NPI_IPV4, 16)) return tt_net::NSI_MOD_IPV4;
    if (!memcmp(&m->Guid, &GUID_NPI_IPV6, 16)) return tt_net::NSI_MOD_IPV6;
    if (!memcmp(&m->Guid, &GUID_NPI_TCP,  16)) return tt_net::NSI_MOD_TCP;
    if (!memcmp(&m->Guid, &GUID_NPI_UDP,  16)) return tt_net::NSI_MOD_UDP;
    return 0;
}

/* Ex parameter structs */
struct NSI_ENUM_EX {
    void *unknown[2];
    const NPI_MODULEID_ *module;
    ULONG_PTR table;
    UINT first_arg;
    UINT second_arg;
    void *key_data;
    UINT key_size;
    void *rw_data;
    UINT rw_size;
    void *dynamic_data;
    UINT dynamic_size;
    void *static_data;
    UINT static_size;
    ULONG_PTR count;
};
static_assert(sizeof(NSI_ENUM_EX) == (TT_64 ? 112 : 60) &&
              offsetof(NSI_ENUM_EX, table) == (TT_64 ? 24 : 12) &&
              offsetof(NSI_ENUM_EX, key_data) == (TT_64 ? 40 : 24) &&
              offsetof(NSI_ENUM_EX, count) == (TT_64 ? 104 : 56), "nsi_enumerate_all_ex layout");

struct NSI_GET_ALL_EX {
    void *unknown[2];
    const NPI_MODULEID_ *module;
    ULONG_PTR table;
    UINT first_arg;
    UINT unknown2;
    const void *key;
    UINT key_size;
    void *rw_data;
    UINT rw_size;
    void *dynamic_data;
    UINT dynamic_size;
    void *static_data;
    UINT static_size;
};
static_assert(sizeof(NSI_GET_ALL_EX) == (TT_64 ? 104 : 56) &&
              offsetof(NSI_GET_ALL_EX, key) == (TT_64 ? 40 : 24) &&
              offsetof(NSI_GET_ALL_EX, static_size) == (TT_64 ? 96 : 52), "nsi_get_all_parameters_ex layout");

struct NSI_GET_PARAM_EX {
    void *unknown[2];
    const NPI_MODULEID_ *module;
    ULONG_PTR table;
    UINT first_arg;
    UINT unknown2;
    const void *key;
    UINT key_size;
    ULONG_PTR param_type;
    void *data;
    UINT data_size;
    UINT data_offset;
};
static_assert(sizeof(NSI_GET_PARAM_EX) == (TT_64 ? 80 : 48) &&
              offsetof(NSI_GET_PARAM_EX, param_type) == (TT_64 ? 56 : 32) &&
              offsetof(NSI_GET_PARAM_EX, data_offset) == (TT_64 ? 76 : 44), "nsi_get_parameter_ex layout");

struct NSI_REQ_NOTIF_EX {
    DWORD unk;
    const NPI_MODULEID_ *module;
    ULONG_PTR table;
    void *ovr;
    HANDLE *handle;
};
static_assert(sizeof(NSI_REQ_NOTIF_EX) == (TT_64 ? 40 : 20) &&
              offsetof(NSI_REQ_NOTIF_EX, module) == (TT_64 ? 8 : 4) &&
              offsetof(NSI_REQ_NOTIF_EX, ovr) == (TT_64 ? 24 : 12), "nsi_request_change_notification_ex layout");

/* ---- NDIS table layouts ---- */
enum : UINT {
    NSI_NDIS_IFINFO_TABLE     = 0,
    NSI_NDIS_INDEX_LUID_TABLE = 2,
};

struct IF_COUNTED_STR {
    USHORT Length;   /* bytes, excluding trailing NUL */
    WCHAR String[257];
};
struct IF_PHYS_ADDR {
    USHORT Length;
    BYTE Address[32];
};

struct NSI_NDIS_IFINFO_RW {
    IP_GUID network_guid;
    UINT admin_status;
    IF_COUNTED_STR alias;
    IF_PHYS_ADDR phys_addr;
    USHORT pad;
    IF_COUNTED_STR name2;
    UINT unk;
};
static_assert(sizeof(NSI_NDIS_IFINFO_RW) == 1092 &&
              offsetof(NSI_NDIS_IFINFO_RW, alias) == 20 &&
              offsetof(NSI_NDIS_IFINFO_RW, phys_addr) == 536 &&
              offsetof(NSI_NDIS_IFINFO_RW, name2) == 572 &&
              offsetof(NSI_NDIS_IFINFO_RW, unk) == 1088, "nsi_ndis_ifinfo_rw layout");

struct NSI_NDIS_IFINFO_DYN {
    UINT oper_status;
    UINT flags;            /* bit 1: not_media_conn */
    UINT media_conn_state;
    UINT unk;
    UINT mtu;
    ULONG64 xmit_speed;
    ULONG64 rcv_speed;
    ULONG64 unk2[3];
    ULONG64 in_discards;
    ULONG64 in_errors;
    ULONG64 in_octets;
    ULONG64 in_ucast_pkts;
    ULONG64 in_mcast_pkts;
    ULONG64 in_bcast_pkts;
    ULONG64 out_octets;
    ULONG64 out_ucast_pkts;
    ULONG64 out_mcast_pkts;
    ULONG64 out_bcast_pkts;
    ULONG64 out_errors;
    ULONG64 out_discards;
    ULONG64 in_ucast_octs;
    ULONG64 in_mcast_octs;
    ULONG64 in_bcast_octs;
    ULONG64 out_ucast_octs;
    ULONG64 out_mcast_octs;
    ULONG64 out_bcast_octs;
    ULONG64 unk4;
};
static_assert(sizeof(NSI_NDIS_IFINFO_DYN) == 216 &&
              offsetof(NSI_NDIS_IFINFO_DYN, xmit_speed) == 24 &&
              offsetof(NSI_NDIS_IFINFO_DYN, in_octets) == 80, "nsi_ndis_ifinfo_dynamic layout");

struct NSI_NDIS_IFINFO_STAT {
    UINT if_index;
    IF_COUNTED_STR descr;
    UINT type;
    UINT access_type;
    UINT unk;
    UINT conn_type;
    IP_GUID if_guid;
    USHORT conn_present;
    IF_PHYS_ADDR perm_phys_addr;
    UINT flags;            /* bit 0: hw, bit 1: filter */
    UINT media_type;
    UINT phys_medium_type;
};
static_assert(sizeof(NSI_NDIS_IFINFO_STAT) == 600 &&
              offsetof(NSI_NDIS_IFINFO_STAT, type) == 520 &&
              offsetof(NSI_NDIS_IFINFO_STAT, if_guid) == 536 &&
              offsetof(NSI_NDIS_IFINFO_STAT, flags) == 588, "nsi_ndis_ifinfo_static layout");

/* ---- IPv4 / IPv6 table layouts ---- */
enum : UINT {
    NSI_IP_COMPARTMENT_TABLE = 2,
    NSI_IP_ICMPSTATS_TABLE   = 3,
    NSI_IP_IPSTATS_TABLE     = 6,
    NSI_IP_INTERFACE_TABLE   = 7,
    NSI_IP_UNICAST_TABLE     = 10,
    NSI_IP_NEIGHBOUR_TABLE   = 11,
    NSI_IP_FORWARD_TABLE     = 16,
};

struct NSI_IP_CMPT_RW { UINT not_forwarding, unk, default_ttl, unk2; };
struct NSI_IP_CMPT_DYN { UINT num_ifs, num_routes, unk, num_addrs; };
static_assert(sizeof(NSI_IP_CMPT_RW) == 16 && sizeof(NSI_IP_CMPT_DYN) == 16, "nsi_ip_cmpt layout");

struct NSI_IP_ICMPSTATS_DYN {
    UINT in_msgs, in_errors, in_type_counts[256];
    UINT out_msgs, out_errors, out_type_counts[256];
};
static_assert(sizeof(NSI_IP_ICMPSTATS_DYN) == 2064, "nsi_ip_icmpstats_dynamic layout");

struct NSI_IP_IPSTATS_DYN {
    UINT unk[4];
    ULONGLONG in_recv, in_octets, fwd_dgrams, in_delivers, out_reqs, unk2, unk3, out_octets;
    ULONGLONG unk4[6];
    ULONGLONG in_hdr_errs;
    UINT in_addr_errs, in_unk_protos, unk5;
    UINT reasm_reqds, reasm_oks, reasm_fails;
    UINT in_discards, out_no_routes, out_discards, routing_discards;
    UINT frag_oks, frag_fails, frag_creates;
    UINT unk6[7];
};
struct NSI_IP_IPSTATS_STAT { UINT reasm_timeout; };
static_assert(sizeof(NSI_IP_IPSTATS_DYN) == 216 && sizeof(NSI_IP_IPSTATS_STAT) == 4, "nsi_ip_ipstats layout");

struct NSI_IPV4_UNICAST_KEY { ULONG64 luid; uint8_t addr[4]; UINT pad; };
struct NSI_IPV6_UNICAST_KEY { ULONG64 luid; uint8_t addr[16]; };
struct NSI_IP_UNICAST_RW { UINT preferred_lifetime, valid_lifetime, prefix_origin, suffix_origin, on_link_prefix, unk[2]; };
struct NSI_IP_UNICAST_DYN { UINT scope_id, dad_state; };
struct NSI_IP_UNICAST_STAT { ULONG64 creation_time; };
static_assert(sizeof(NSI_IPV4_UNICAST_KEY) == 16 && sizeof(NSI_IPV6_UNICAST_KEY) == 24 &&
              sizeof(NSI_IP_UNICAST_RW) == 28 && sizeof(NSI_IP_UNICAST_DYN) == 8 &&
              sizeof(NSI_IP_UNICAST_STAT) == 8, "nsi_ip_unicast layout");

struct NSI_IPV4_NEIGH_KEY { ULONG64 luid, luid2; uint8_t addr[4]; UINT pad; };
struct NSI_IPV6_NEIGH_KEY { ULONG64 luid, luid2; uint8_t addr[16]; };
struct NSI_IP_NEIGH_RW { BYTE phys_addr[32]; };
struct NSI_IP_NEIGH_DYN { UINT state, time; BYTE is_router, is_unreachable; USHORT phys_addr_len; UINT unk; };
static_assert(sizeof(NSI_IPV4_NEIGH_KEY) == 24 && sizeof(NSI_IPV6_NEIGH_KEY) == 32 &&
              sizeof(NSI_IP_NEIGH_RW) == 32 && sizeof(NSI_IP_NEIGH_DYN) == 16, "nsi_ip_neighbour layout");

struct NSI_IPV4_FWD_KEY {
    UINT unk; uint8_t prefix[4]; BYTE prefix_len, unk2[3]; UINT unk3[3];
    ULONG64 luid, luid2; uint8_t next_hop[4]; UINT pad;
};
struct NSI_IPV6_FWD_KEY {
    UINT unk; uint8_t prefix[16]; BYTE prefix_len, unk2[3]; UINT unk3[3]; UINT pad;
    ULONG64 luid, luid2; uint8_t next_hop[16];
};
struct NSI_IP_FWD_RW {
    UINT site_prefix_len, valid_lifetime, preferred_lifetime, metric, protocol;
    BYTE loopback, autoconf, publish, immortal, unk[4]; UINT unk2;
};
struct NSI_IPV4_FWD_DYN { UINT age, unk[3]; uint8_t addr2[4]; };
struct NSI_IPV6_FWD_DYN { UINT age, unk[3]; uint8_t addr2[16]; };
struct NSI_IP_FWD_STAT { UINT origin, if_index; };
static_assert(sizeof(NSI_IPV4_FWD_KEY) == 48 && offsetof(NSI_IPV4_FWD_KEY, luid) == 24 &&
              sizeof(NSI_IPV6_FWD_KEY) == 72 && offsetof(NSI_IPV6_FWD_KEY, luid) == 40 &&
              sizeof(NSI_IP_FWD_RW) == 32 && sizeof(NSI_IPV4_FWD_DYN) == 20 &&
              sizeof(NSI_IPV6_FWD_DYN) == 32 && sizeof(NSI_IP_FWD_STAT) == 8, "nsi_ip_forward layout");

struct NSI_IP_IF_KEY { ULONG64 luid; };
struct NSI_IP_IF_RW {
    UINT unk1[5];
    UINT router_discovery_behaviour;
    UINT unk2;
    ULONG metric, base_reachable_time, retransmit_time, path_mtu_discovery_timeout, dad_transmits;
    UINT link_local_address_behavior;
    ULONG link_local_address_timeout;
    ULONG zone_indices[16];
    ULONG mtu, site_prefix_len;
    UINT unk3[28];
};
struct NSI_IP_IF_DYN {
    UINT if_index, unk1, supports_wakeup_patterns;
    ULONG reachable_time;
    UINT connected;
    UINT unk2[3];
    BYTE transmit_offload;
    BYTE pad[3];
    UINT unk3[13];
};
struct NSI_IP_IF_STAT { UINT unk[8]; };
static_assert(sizeof(NSI_IP_IF_KEY) == 8 && sizeof(NSI_IP_IF_RW) == 240 &&
              sizeof(NSI_IP_IF_DYN) == 88 && sizeof(NSI_IP_IF_STAT) == 32, "nsi_ip_interface layout");

/* ---- TCP / UDP table layouts ---- */
enum : UINT {
    NSI_TCP_STATS_TABLE  = 0,
    NSI_TCP_ALL_TABLE    = 3,
    NSI_TCP_ESTAB_TABLE  = 4,
    NSI_TCP_LISTEN_TABLE = 5,
    NSI_UDP_STATS_TABLE    = 0,
    NSI_UDP_ENDPOINT_TABLE = 1,
};

struct NSI_TCP_STATS_DYN {
    UINT active_opens, passive_opens, attempt_fails, est_rsts, cur_est, pad;
    ULONGLONG in_segs, out_segs;
    UINT retrans_segs, out_rsts, in_errs, num_conns;
    UINT unk[12];
};
struct NSI_TCP_STATS_STAT { UINT rto_algo, rto_min, rto_max, max_conns, unk; };
struct NSI_TCP_CONN_KEY { SOCKADDR_INET_ local, remote; };
struct NSI_TCP_CONN_DYN { UINT state, unk[5]; };
struct NSI_TCP_CONN_STAT { UINT unk[3], pid; ULONGLONG create_time, mod_info; };
static_assert(sizeof(NSI_TCP_STATS_DYN) == 104 && sizeof(NSI_TCP_STATS_STAT) == 20 &&
              sizeof(NSI_TCP_CONN_KEY) == 56 && sizeof(NSI_TCP_CONN_DYN) == 24 &&
              sizeof(NSI_TCP_CONN_STAT) == 32, "nsi_tcp layout");

struct NSI_UDP_STATS_DYN {
    ULONGLONG in_dgrams;
    UINT no_ports, in_errs;
    ULONGLONG out_dgrams;
    UINT num_addrs, unk[5];
};
struct NSI_UDP_EP_KEY { SOCKADDR_INET_ local; };
struct NSI_UDP_EP_STAT { UINT pid, unk; ULONGLONG create_time; UINT flags, unk2; ULONGLONG mod_info; };
static_assert(sizeof(NSI_UDP_STATS_DYN) == 48 && sizeof(NSI_UDP_EP_KEY) == 28 &&
              sizeof(NSI_UDP_EP_STAT) == 32, "nsi_udp layout");

/* ---- helpers ---- */

void init_counted_str(IF_COUNTED_STR *out, const std::string &s)
{
    memset(out, 0, sizeof *out);
    if (s.empty()) return;
    int n = tt_utf8_to_utf16(s.c_str(), (int)s.size(), out->String, 256);
    if (n < 0) n = 0;
    out->String[n] = 0;
    out->Length = (USHORT)(n * 2);
}

void fill_ndis_ifinfo(const ifc &i, ULONG64 *key, NSI_NDIS_IFINFO_RW *rw,
                      NSI_NDIS_IFINFO_DYN *dyn, NSI_NDIS_IFINFO_STAT *stat)
{
    if (key) *key = tt_net::luid_of(i);
    if (rw) {
        memset(rw, 0, sizeof *rw);
        rw->network_guid = tt_net::guid_of(i.name + "/network");
        rw->admin_status = (i.flags & IFF_UP) ? 1 : 2;
        init_counted_str(&rw->alias, i.name);
        rw->phys_addr.Length = (USHORT)i.maclen;
        if (i.maclen) memcpy(rw->phys_addr.Address, i.mac, (size_t)i.maclen);
    }
    if (dyn) {
        memset(dyn, 0, sizeof *dyn);
        bool is_up = tt_net::up(i);
        dyn->oper_status = is_up ? 1 : 2;
        dyn->flags = is_up ? 0u : 2u;   /* not_media_conn = bit 1 */
        dyn->media_conn_state = is_up ? 1 : 2;
        dyn->mtu = (UINT)i.mtu;
        dyn->xmit_speed = dyn->rcv_speed = i.speed;
        dyn->in_octets = tt_net::stat_of(i, "rx_bytes");
        dyn->in_ucast_pkts = tt_net::stat_of(i, "rx_packets");
        dyn->in_mcast_pkts = tt_net::stat_of(i, "multicast");
        dyn->in_discards = tt_net::stat_of(i, "rx_dropped");
        dyn->in_errors = tt_net::stat_of(i, "rx_errors");
        dyn->in_ucast_octs = dyn->in_octets;
        dyn->out_octets = tt_net::stat_of(i, "tx_bytes");
        dyn->out_ucast_pkts = tt_net::stat_of(i, "tx_packets");
        dyn->out_discards = tt_net::stat_of(i, "tx_dropped");
        dyn->out_errors = tt_net::stat_of(i, "tx_errors");
        dyn->out_ucast_octs = dyn->out_octets;
    }
    if (stat) {
        memset(stat, 0, sizeof *stat);
        stat->if_index = i.index;
        init_counted_str(&stat->descr, i.name);
        stat->type = (UINT)i.iftype;
        stat->access_type = i.iftype == 24 ? 1 : 2;
        stat->conn_type = 1;
        stat->if_guid = tt_net::guid_of(i.name);
        bool hw = i.iftype == 6 || i.iftype == 71;
        stat->conn_present = hw ? 1 : 0;
        stat->perm_phys_addr.Length = (USHORT)i.maclen;
        if (i.maclen) {
            memcpy(stat->perm_phys_addr.Address, i.mac, (size_t)i.maclen);
            unsigned char perm[8]; unsigned plen = 0;
            if (tt_fp::permanent_mac(i.name, perm, &plen) && plen == (unsigned)i.maclen)
                memcpy(stat->perm_phys_addr.Address, perm, plen);
        }
        stat->flags = hw ? 1u : 0u;
        stat->media_type = i.wireless ? 16u : 0u;
        stat->phys_medium_type = i.wireless ? 9u : i.iftype == 6 ? 14u : 0u;
    }
}

void fill_ip_interface(const ifc &i, int fam, NSI_IP_IF_KEY *key, NSI_IP_IF_RW *rw,
                       NSI_IP_IF_DYN *dyn, NSI_IP_IF_STAT *stat)
{
    bool v6 = fam == AF_INET6;
    if (key) key->luid = tt_net::luid_of(i);
    if (rw) {
        memset(rw, 0, sizeof *rw);
        rw->router_discovery_behaviour = v6 ? 1 : 2;
        rw->metric = i.iftype == 24 ? 75 : i.speed >= 2000000000ull ? 15 : i.speed >= 200000000ull ? 25 : 35;
        rw->base_reachable_time = tt_net::proc_sys_uint(v6 ? "/proc/sys/net/ipv6/neigh/%s/base_reachable_time_ms" : "/proc/sys/net/ipv4/neigh/%s/base_reachable_time_ms", i.name, 30000);
        rw->retransmit_time = tt_net::proc_sys_uint(v6 ? "/proc/sys/net/ipv6/neigh/%s/retrans_time_ms" : "/proc/sys/net/ipv4/neigh/%s/retrans_time_ms", i.name, 1000);
        rw->path_mtu_discovery_timeout = 600000;
        rw->dad_transmits = v6 ? tt_net::proc_sys_uint("/proc/sys/net/ipv6/conf/%s/dad_transmits", i.name, 1) : 0;
        rw->link_local_address_behavior = v6 ? 1 : 2;
        rw->link_local_address_timeout = v6 ? 0 : 6000;
        rw->zone_indices[1] = rw->zone_indices[2] = i.index;
        rw->mtu = (ULONG)(i.iftype == 24 ? 0xFFFFFFFF : i.mtu);
        rw->site_prefix_len = v6 ? 64 : 0;
    }
    if (dyn) {
        memset(dyn, 0, sizeof *dyn);
        dyn->if_index = i.index;
        dyn->reachable_time = tt_net::proc_sys_uint(v6 ? "/proc/sys/net/ipv6/neigh/%s/base_reachable_time_ms" : "/proc/sys/net/ipv4/neigh/%s/base_reachable_time_ms", i.name, 30000);
        dyn->connected = tt_net::up(i) ? 1 : 0;
    }
    if (stat) memset(stat, 0, sizeof *stat);
}

void fill_ip_unicast(const ifc &i, const uaddr &u, int fam, void *key,
                     NSI_IP_UNICAST_RW *rw, NSI_IP_UNICAST_DYN *dyn, NSI_IP_UNICAST_STAT *stat)
{
    bool v6 = fam == AF_INET6;
    const sockaddr_in6 *a6 = (const sockaddr_in6 *)&u.a;
    bool ll = v6 && a6->sin6_addr.s6_addr[0] == 0xFE && (a6->sin6_addr.s6_addr[1] & 0xC0) == 0x80;
    if (key) {
        if (!v6) {
            NSI_IPV4_UNICAST_KEY k = {};
            k.luid = tt_net::luid_of(i);
            memcpy(k.addr, &((const sockaddr_in *)&u.a)->sin_addr, 4);
            memcpy(key, &k, sizeof k);
        } else {
            NSI_IPV6_UNICAST_KEY k = {};
            k.luid = tt_net::luid_of(i);
            memcpy(k.addr, a6->sin6_addr.s6_addr, 16);
            memcpy(key, &k, sizeof k);
        }
    }
    if (rw) {
        memset(rw, 0, sizeof *rw);
        bool lo = i.iftype == 24;
        rw->preferred_lifetime = rw->valid_lifetime = 0xFFFFFFFF;
        rw->prefix_origin = lo || ll ? 1 : 3;
        rw->suffix_origin = lo ? 1 : ll ? 4 : 3;
        rw->on_link_prefix = (UINT)u.prefix;
    }
    if (dyn) {
        dyn->scope_id = ll ? i.index : 0;
        dyn->dad_state = 4;   /* IpDadStatePreferred */
    }
    if (stat) stat->creation_time = 0;
}

void fill_ip_neighbour(const ifc &i, const neigh_row &nr, int fam, void *key,
                       NSI_IP_NEIGH_RW *rw, NSI_IP_NEIGH_DYN *dyn)
{
    if (key) {
        if (fam == AF_INET) {
            NSI_IPV4_NEIGH_KEY k = {};
            k.luid = k.luid2 = tt_net::luid_of(i);
            memcpy(k.addr, nr.addr, 4);
            memcpy(key, &k, sizeof k);
        } else {
            NSI_IPV6_NEIGH_KEY k = {};
            k.luid = k.luid2 = tt_net::luid_of(i);
            memcpy(k.addr, nr.addr, 16);
            memcpy(key, &k, sizeof k);
        }
    }
    if (rw) {
        memset(rw, 0, sizeof *rw);
        if (nr.phys_len) memcpy(rw->phys_addr, nr.phys, nr.phys_len);
    }
    if (dyn) {
        memset(dyn, 0, sizeof *dyn);
        dyn->state = (UINT)nr.state;
        dyn->is_router = nr.is_router ? 1 : 0;
        dyn->is_unreachable = nr.state == 0 ? 1 : 0;
        dyn->phys_addr_len = (USHORT)nr.phys_len;
    }
}

void fill_ip_forward(const ifc &i, const route_row &rr, int fam, void *key,
                     NSI_IP_FWD_RW *rw, void *dyn, NSI_IP_FWD_STAT *stat)
{
    bool v6 = fam == AF_INET6;
    if (key) {
        if (!v6) {
            NSI_IPV4_FWD_KEY k = {};
            memcpy(k.prefix, rr.dst, 4);
            k.prefix_len = rr.dst_len;
            k.luid = k.luid2 = tt_net::luid_of(i);
            if (rr.has_gw) memcpy(k.next_hop, rr.gw, 4);
            memcpy(key, &k, sizeof k);
        } else {
            NSI_IPV6_FWD_KEY k = {};
            memcpy(k.prefix, rr.dst, 16);
            k.prefix_len = rr.dst_len;
            k.luid = k.luid2 = tt_net::luid_of(i);
            if (rr.has_gw) memcpy(k.next_hop, rr.gw, 16);
            memcpy(key, &k, sizeof k);
        }
    }
    bool kernel = rr.protocol == RTPROT_KERNEL || rr.type != RTN_UNICAST;
    if (rw) {
        memset(rw, 0, sizeof *rw);
        rw->valid_lifetime = rw->preferred_lifetime = 0xFFFFFFFF;
        rw->metric = rr.prio;
        rw->protocol = kernel ? 2 : 3;
        rw->loopback = (rr.type == RTN_LOCAL || (i.flags & IFF_LOOPBACK)) ? 1 : 0;
        rw->autoconf = rr.protocol == RTPROT_RA ? 1 : 0;
        rw->immortal = kernel ? 1 : 0;
    }
    if (dyn) {
        if (!v6) {
            NSI_IPV4_FWD_DYN d = {};
            memcpy(d.addr2, rr.dst, 4);
            memcpy(dyn, &d, sizeof d);
        } else {
            NSI_IPV6_FWD_DYN d = {};
            memcpy(d.addr2, rr.dst, 16);
            memcpy(dyn, &d, sizeof d);
        }
    }
    if (stat) {
        stat->origin = rr.protocol == RTPROT_DHCP ? 2 : rr.protocol == RTPROT_RA ? 3 : kernel ? 1 : 0;
        stat->if_index = i.index;
    }
}

void fill_ip_cmpt(int fam, NSI_IP_CMPT_RW *rw, NSI_IP_CMPT_DYN *dyn)
{
    bool v6 = fam == AF_INET6;
    if (rw) {
        memset(rw, 0, sizeof *rw);
        if (!v6) {
            snmp_vals s = tt_net::read_snmp();
            rw->not_forwarding = s["Ip.Forwarding"] == 1 ? 0 : 1;
            rw->default_ttl = (UINT)s["Ip.DefaultTTL"];
            if (!rw->default_ttl) rw->default_ttl = 64;
        } else {
            rw->not_forwarding = tt_net::proc_sys_uint("/proc/sys/net/ipv6/conf/%s/forwarding", "all", 0) ? 0 : 1;
            rw->default_ttl = tt_net::proc_sys_uint("/proc/sys/net/ipv6/conf/%s/hop_limit", "default", 64);
        }
    }
    if (dyn) {
        memset(dyn, 0, sizeof *dyn);
        std::vector<ifc> list = tt_net::interfaces();
        dyn->num_ifs = (UINT)list.size();
        for (const ifc &i : list) dyn->num_addrs += (UINT)(v6 ? i.v6.size() : i.v4.size());
        dyn->num_routes = (UINT)tt_net::list_routes(fam).size();
    }
}

void fill_ip_icmpstats(int fam, NSI_IP_ICMPSTATS_DYN *dyn)
{
    memset(dyn, 0, sizeof *dyn);
    snmp_vals s = tt_net::read_snmp();
    bool v6 = fam == AF_INET6;
    dyn->in_msgs    = (UINT)s[v6 ? "Icmp6InMsgs"    : "Icmp.InMsgs"];
    dyn->in_errors  = (UINT)s[v6 ? "Icmp6InErrors"  : "Icmp.InErrors"];
    dyn->out_msgs   = (UINT)s[v6 ? "Icmp6OutMsgs"   : "Icmp.OutMsgs"];
    dyn->out_errors = (UINT)s[v6 ? "Icmp6OutErrors" : "Icmp.OutErrors"];
    const char *in_pfx = v6 ? "Icmp6InType" : "IcmpMsg.InType";
    const char *out_pfx = v6 ? "Icmp6OutType" : "IcmpMsg.OutType";
    size_t in_len = strlen(in_pfx), out_len = strlen(out_pfx);
    auto parse_type = [](const char *p) -> int {
        if (!p || (unsigned char)*p < '0' || (unsigned char)*p > '9') return -1;
        char *end = nullptr;
        unsigned long v = strtoul(p, &end, 10);
        return (end && *end == '\0' && v < 256) ? (int)v : -1;
    };
    for (const auto &kv : s.m) {
        const std::string &k = kv.first;
        if (k.size() > in_len && !k.compare(0, in_len, in_pfx)) {
            int t = parse_type(k.c_str() + in_len);
            if (t >= 0) dyn->in_type_counts[t] = (UINT)kv.second;
        } else if (k.size() > out_len && !k.compare(0, out_len, out_pfx)) {
            int t = parse_type(k.c_str() + out_len);
            if (t >= 0) dyn->out_type_counts[t] = (UINT)kv.second;
        }
    }
}

void fill_ip_ipstats(int fam, NSI_IP_IPSTATS_DYN *dyn, NSI_IP_IPSTATS_STAT *stat)
{
    snmp_vals s = tt_net::read_snmp();
    bool v6 = fam == AF_INET6;
    if (dyn) {
        memset(dyn, 0, sizeof *dyn);
        if (!v6) {
            dyn->in_recv       = s["Ip.InReceives"];
            dyn->fwd_dgrams    = s["Ip.ForwDatagrams"];
            dyn->in_delivers   = s["Ip.InDelivers"];
            dyn->out_reqs      = s["Ip.OutRequests"];
            dyn->in_hdr_errs   = s["Ip.InHdrErrors"];
            dyn->in_addr_errs  = (UINT)s["Ip.InAddrErrors"];
            dyn->in_unk_protos = (UINT)s["Ip.InUnknownProtos"];
            dyn->reasm_reqds   = (UINT)s["Ip.ReasmReqds"];
            dyn->reasm_oks     = (UINT)s["Ip.ReasmOKs"];
            dyn->reasm_fails   = (UINT)s["Ip.ReasmFails"];
            dyn->in_discards   = (UINT)s["Ip.InDiscards"];
            dyn->out_no_routes = (UINT)s["Ip.OutNoRoutes"];
            dyn->out_discards  = (UINT)s["Ip.OutDiscards"];
            dyn->frag_oks      = (UINT)s["Ip.FragOKs"];
            dyn->frag_fails    = (UINT)s["Ip.FragFails"];
            dyn->frag_creates  = (UINT)s["Ip.FragCreates"];
        } else {
            dyn->in_recv       = s["Ip6InReceives"];
            dyn->fwd_dgrams    = s["Ip6OutForwDatagrams"];
            dyn->in_delivers   = s["Ip6InDelivers"];
            dyn->out_reqs      = s["Ip6OutRequests"];
            dyn->in_hdr_errs   = s["Ip6InHdrErrors"];
            dyn->in_addr_errs  = (UINT)s["Ip6InAddrErrors"];
            dyn->in_unk_protos = (UINT)s["Ip6InUnknownProtos"];
            dyn->reasm_reqds   = (UINT)s["Ip6ReasmReqds"];
            dyn->reasm_oks     = (UINT)s["Ip6ReasmOKs"];
            dyn->reasm_fails   = (UINT)s["Ip6ReasmFails"];
            dyn->in_discards   = (UINT)s["Ip6InDiscards"];
            dyn->out_no_routes = (UINT)s["Ip6OutNoRoutes"];
            dyn->out_discards  = (UINT)s["Ip6OutDiscards"];
            dyn->frag_oks      = (UINT)s["Ip6FragOKs"];
            dyn->frag_fails    = (UINT)s["Ip6FragFails"];
            dyn->frag_creates  = (UINT)s["Ip6FragCreates"];
        }
    }
    if (stat) {
        stat->reasm_timeout = (UINT)s[v6 ? "Ip6ReasmTimeout" : "Ip.ReasmTimeout"];
    }
}

void fill_tcp_stats(USHORT family, NSI_TCP_STATS_DYN *dyn, NSI_TCP_STATS_STAT *stat)
{
    snmp_vals s = tt_net::read_snmp();
    if (dyn) {
        memset(dyn, 0, sizeof *dyn);
        dyn->active_opens  = (UINT)s["Tcp.ActiveOpens"];
        dyn->passive_opens = (UINT)s["Tcp.PassiveOpens"];
        dyn->attempt_fails = (UINT)s["Tcp.AttemptFails"];
        dyn->est_rsts      = (UINT)s["Tcp.EstabResets"];
        dyn->in_segs       = s["Tcp.InSegs"];
        dyn->out_segs      = s["Tcp.OutSegs"];
        dyn->retrans_segs  = (UINT)s["Tcp.RetransSegs"];
        dyn->out_rsts      = (UINT)s["Tcp.OutRsts"];
        dyn->in_errs       = (UINT)s["Tcp.InErrs"];
        std::vector<conn> cs = tt_net::connections(true, family != AF_INET, false);
        for (const conn &c : cs)
            if (c.state == 5 /* ESTAB */ || c.state == 8 /* CLOSE_WAIT */) dyn->cur_est++;
        dyn->num_conns = (UINT)cs.size();
    }
    if (stat) {
        memset(stat, 0, sizeof *stat);
        stat->rto_algo  = (UINT)s["Tcp.RtoAlgorithm"];
        stat->rto_min   = (UINT)s["Tcp.RtoMin"];
        stat->rto_max   = (UINT)s["Tcp.RtoMax"];
        stat->max_conns = (UINT)s["Tcp.MaxConn"];
    }
}

void fill_udp_stats(USHORT family, NSI_UDP_STATS_DYN *dyn)
{
    memset(dyn, 0, sizeof *dyn);
    snmp_vals s = tt_net::read_snmp();
    bool v6 = family != AF_INET;
    dyn->in_dgrams  = s[v6 ? "Udp6InDatagrams"  : "Udp.InDatagrams"];
    dyn->no_ports   = (UINT)s[v6 ? "Udp6NoPorts"      : "Udp.NoPorts"];
    dyn->in_errs    = (UINT)s[v6 ? "Udp6InErrors"     : "Udp.InErrors"];
    dyn->out_dgrams = s[v6 ? "Udp6OutDatagrams" : "Udp.OutDatagrams"];
    dyn->num_addrs  = (UINT)tt_net::connections(false, v6, false).size();
}

void fill_tcp_conn(const conn &c, NSI_TCP_CONN_KEY *key, NSI_TCP_CONN_DYN *dyn, NSI_TCP_CONN_STAT *stat)
{
    if (key) {
        memset(key, 0, sizeof *key);
        int fam = c.v6 ? AF_INET6 : AF_INET;
        tt_net::put_inet(&key->local, fam, c.laddr, c.v6 ? c.scope : 0);
        tt_net::put_inet(&key->remote, fam, c.raddr, 0);
        key->local.port  = (uint16_t)c.lport;
        key->remote.port = (uint16_t)c.rport;
    }
    if (dyn) {
        memset(dyn, 0, sizeof *dyn);
        dyn->state = c.state;
    }
    if (stat) {
        memset(stat, 0, sizeof *stat);
        stat->pid = c.pid;
    }
}

void fill_udp_ep(const conn &c, NSI_UDP_EP_KEY *key, NSI_UDP_EP_STAT *stat)
{
    if (key) {
        memset(key, 0, sizeof *key);
        tt_net::put_inet(&key->local, c.v6 ? AF_INET6 : AF_INET, c.laddr, c.v6 ? c.scope : 0);
        key->local.port = (uint16_t)c.lport;
    }
    if (stat) {
        memset(stat, 0, sizeof *stat);
        stat->pid = c.pid;
    }
}

/* ---- generic dispatch helpers ---- */

struct table_spec {
    UINT key_sz, rw_sz, dyn_sz, stat_sz;
    bool has_enum, has_get_all, has_get_param;
    /* NDIS ifinfo rw grew across Win7 (572), Win8 (1088), Win10 (1092) */
    bool ndis_rw_compat = false;
};

bool lookup_spec(uint32_t mod, UINT table, table_spec *sp)
{
    *sp = {};
    switch (mod) {
    case tt_net::NSI_MOD_NDIS:
        if (table == NSI_NDIS_IFINFO_TABLE) {
            *sp = { sizeof(ULONG64), sizeof(NSI_NDIS_IFINFO_RW), sizeof(NSI_NDIS_IFINFO_DYN), sizeof(NSI_NDIS_IFINFO_STAT), true, true, true, true };
            return true;
        }
        if (table == NSI_NDIS_INDEX_LUID_TABLE) {
            *sp = { sizeof(UINT), 0, 0, sizeof(ULONG64), false, true, true, false };
            return true;
        }
        return false;
    case tt_net::NSI_MOD_IPV4:
    case tt_net::NSI_MOD_IPV6: {
        bool v6 = mod == tt_net::NSI_MOD_IPV6;
        switch (table) {
        case NSI_IP_COMPARTMENT_TABLE: *sp = { sizeof(UINT), sizeof(NSI_IP_CMPT_RW), sizeof(NSI_IP_CMPT_DYN), 0, false, true, true }; return true;
        case NSI_IP_ICMPSTATS_TABLE:   *sp = { 0, 0, sizeof(NSI_IP_ICMPSTATS_DYN), 0, false, true, true }; return true;
        case NSI_IP_IPSTATS_TABLE:     *sp = { 0, 0, sizeof(NSI_IP_IPSTATS_DYN), sizeof(NSI_IP_IPSTATS_STAT), false, true, true }; return true;
        case NSI_IP_INTERFACE_TABLE:   *sp = { sizeof(NSI_IP_IF_KEY), sizeof(NSI_IP_IF_RW), sizeof(NSI_IP_IF_DYN), sizeof(NSI_IP_IF_STAT), true, true, true }; return true;
        case NSI_IP_UNICAST_TABLE:     *sp = { v6 ? (UINT)sizeof(NSI_IPV6_UNICAST_KEY) : (UINT)sizeof(NSI_IPV4_UNICAST_KEY), sizeof(NSI_IP_UNICAST_RW), sizeof(NSI_IP_UNICAST_DYN), sizeof(NSI_IP_UNICAST_STAT), true, true, true }; return true;
        case NSI_IP_NEIGHBOUR_TABLE:   *sp = { v6 ? (UINT)sizeof(NSI_IPV6_NEIGH_KEY) : (UINT)sizeof(NSI_IPV4_NEIGH_KEY), sizeof(NSI_IP_NEIGH_RW), sizeof(NSI_IP_NEIGH_DYN), 0, true, true, true }; return true;
        case NSI_IP_FORWARD_TABLE:     *sp = { v6 ? (UINT)sizeof(NSI_IPV6_FWD_KEY) : (UINT)sizeof(NSI_IPV4_FWD_KEY), sizeof(NSI_IP_FWD_RW), v6 ? (UINT)sizeof(NSI_IPV6_FWD_DYN) : (UINT)sizeof(NSI_IPV4_FWD_DYN), sizeof(NSI_IP_FWD_STAT), true, true, true }; return true;
        default: return false;
        }
    }
    case tt_net::NSI_MOD_TCP:
        if (table == NSI_TCP_STATS_TABLE) {
            *sp = { sizeof(USHORT), 0, sizeof(NSI_TCP_STATS_DYN), sizeof(NSI_TCP_STATS_STAT), false, true, true };
            return true;
        }
        if (table == NSI_TCP_ALL_TABLE || table == NSI_TCP_ESTAB_TABLE || table == NSI_TCP_LISTEN_TABLE) {
            *sp = { sizeof(NSI_TCP_CONN_KEY), 0, sizeof(NSI_TCP_CONN_DYN), sizeof(NSI_TCP_CONN_STAT), true, false, false };
            return true;
        }
        return false;
    case tt_net::NSI_MOD_UDP:
        if (table == NSI_UDP_STATS_TABLE) {
            *sp = { sizeof(USHORT), 0, sizeof(NSI_UDP_STATS_DYN), 0, false, true, true };
            return true;
        }
        if (table == NSI_UDP_ENDPOINT_TABLE) {
            *sp = { sizeof(NSI_UDP_EP_KEY), 0, 0, sizeof(NSI_UDP_EP_STAT), true, false, false };
            return true;
        }
        return false;
    default:
        return false;
    }
}

bool valid_param_size(UINT got, UINT expected, bool ndis_rw_compat)
{
    if (!got) return true;
    if (got == expected) return true;
    if (ndis_rw_compat && (got == offsetof(NSI_NDIS_IFINFO_RW, name2) || got == offsetof(NSI_NDIS_IFINFO_RW, unk)))
        return true;
    return false;
}

DWORD finish_enum(size_t total, bool want_data, ULONG_PTR *count)
{
    if (!want_data || total <= (size_t)*count) {
        *count = (ULONG_PTR)total;
        return NSI_ERR_SUCCESS;
    }
    return NSI_ERR_MORE_DATA;
}

DWORD do_enumerate(uint32_t mod, UINT table, const table_spec &sp,
                   void *key_p, UINT key_sz, void *rw_p, UINT rw_sz,
                   void *dyn_p, UINT dyn_sz, void *stat_p, UINT stat_sz, ULONG_PTR *count)
{
    if (!sp.has_enum) return NSI_ERR_INVALID_PARAM;
    if (!valid_param_size(key_sz, sp.key_sz, false) ||
        !valid_param_size(rw_sz, sp.rw_sz, sp.ndis_rw_compat) ||
        !valid_param_size(dyn_sz, sp.dyn_sz, false) ||
        !valid_param_size(stat_sz, sp.stat_sz, false))
        return NSI_ERR_INVALID_PARAM;
    if ((key_sz && !key_p) || (rw_sz && !rw_p) || (dyn_sz && !dyn_p) || (stat_sz && !stat_p))
        return NSI_ERR_INVALID_PARAM;

    bool want = key_sz || rw_sz || dyn_sz || stat_sz;
    size_t cap = want ? (size_t)*count : 0;
    BYTE *kp = (BYTE *)key_p, *rp = (BYTE *)rw_p, *dp = (BYTE *)dyn_p, *st = (BYTE *)stat_p;
    size_t n = 0;

    if (mod == tt_net::NSI_MOD_NDIS && table == NSI_NDIS_IFINFO_TABLE) {
        std::vector<ifc> list = tt_net::interfaces();
        for (const ifc &i : list) {
            if (n < cap) {
                ULONG64 k; NSI_NDIS_IFINFO_RW r; NSI_NDIS_IFINFO_DYN d; NSI_NDIS_IFINFO_STAT s;
                fill_ndis_ifinfo(i, key_sz ? &k : nullptr, rw_sz ? &r : nullptr, dyn_sz ? &d : nullptr, stat_sz ? &s : nullptr);
                if (key_sz)  { memcpy(kp, &k, key_sz);  kp += key_sz; }
                if (rw_sz)   { memcpy(rp, &r, rw_sz);   rp += rw_sz; }
                if (dyn_sz)  { memcpy(dp, &d, dyn_sz);  dp += dyn_sz; }
                if (stat_sz) { memcpy(st, &s, stat_sz); st += stat_sz; }
            }
            n++;
        }
        return finish_enum(n, want, count);
    }

    if (mod == tt_net::NSI_MOD_IPV4 || mod == tt_net::NSI_MOD_IPV6) {
        int fam = mod == tt_net::NSI_MOD_IPV6 ? AF_INET6 : AF_INET;
        std::vector<ifc> list = tt_net::interfaces();
        if (table == NSI_IP_INTERFACE_TABLE) {
            for (const ifc &i : list) {
                if (!tt_net::has_family(i, fam)) continue;
                if (n < cap) {
                    NSI_IP_IF_KEY k; NSI_IP_IF_RW r; NSI_IP_IF_DYN d; NSI_IP_IF_STAT s;
                    fill_ip_interface(i, fam, key_sz ? &k : nullptr, rw_sz ? &r : nullptr, dyn_sz ? &d : nullptr, stat_sz ? &s : nullptr);
                    if (key_sz)  { memcpy(kp, &k, key_sz);  kp += key_sz; }
                    if (rw_sz)   { memcpy(rp, &r, rw_sz);   rp += rw_sz; }
                    if (dyn_sz)  { memcpy(dp, &d, dyn_sz);  dp += dyn_sz; }
                    if (stat_sz) { memcpy(st, &s, stat_sz); st += stat_sz; }
                }
                n++;
            }
            return finish_enum(n, want, count);
        }
        if (table == NSI_IP_UNICAST_TABLE) {
            for (const ifc &i : list) {
                for (const uaddr &u : fam == AF_INET ? i.v4 : i.v6) {
                    if (n < cap) {
                        BYTE kbuf[24]; NSI_IP_UNICAST_RW r; NSI_IP_UNICAST_DYN d; NSI_IP_UNICAST_STAT s;
                        fill_ip_unicast(i, u, fam, key_sz ? kbuf : nullptr, rw_sz ? &r : nullptr, dyn_sz ? &d : nullptr, stat_sz ? &s : nullptr);
                        if (key_sz)  { memcpy(kp, kbuf, key_sz); kp += key_sz; }
                        if (rw_sz)   { memcpy(rp, &r, rw_sz);    rp += rw_sz; }
                        if (dyn_sz)  { memcpy(dp, &d, dyn_sz);   dp += dyn_sz; }
                        if (stat_sz) { memcpy(st, &s, stat_sz);  st += stat_sz; }
                    }
                    n++;
                }
            }
            return finish_enum(n, want, count);
        }
        if (table == NSI_IP_NEIGHBOUR_TABLE) {
            std::vector<neigh_row> nbrs = tt_net::list_neighbors(fam);
            for (const neigh_row &nr : nbrs) {
                const ifc *i = nullptr;
                for (const ifc &x : list) if (x.index == nr.ifindex) { i = &x; break; }
                if (!i) continue;
                if (n < cap) {
                    BYTE kbuf[32]; NSI_IP_NEIGH_RW r; NSI_IP_NEIGH_DYN d;
                    fill_ip_neighbour(*i, nr, fam, key_sz ? kbuf : nullptr, rw_sz ? &r : nullptr, dyn_sz ? &d : nullptr);
                    if (key_sz) { memcpy(kp, kbuf, key_sz); kp += key_sz; }
                    if (rw_sz)  { memcpy(rp, &r, rw_sz);    rp += rw_sz; }
                    if (dyn_sz) { memcpy(dp, &d, dyn_sz);   dp += dyn_sz; }
                }
                n++;
            }
            return finish_enum(n, want, count);
        }
        if (table == NSI_IP_FORWARD_TABLE) {
            std::vector<route_row> rts = tt_net::list_routes(fam);
            for (const route_row &rr : rts) {
                const ifc *i = nullptr;
                for (const ifc &x : list) if (x.index == rr.oif) { i = &x; break; }
                if (!i) continue;
                if (n < cap) {
                    BYTE kbuf[72], dbuf[32]; NSI_IP_FWD_RW r; NSI_IP_FWD_STAT s;
                    fill_ip_forward(*i, rr, fam, key_sz ? kbuf : nullptr, rw_sz ? &r : nullptr, dyn_sz ? dbuf : nullptr, stat_sz ? &s : nullptr);
                    if (key_sz)  { memcpy(kp, kbuf, key_sz); kp += key_sz; }
                    if (rw_sz)   { memcpy(rp, &r, rw_sz);    rp += rw_sz; }
                    if (dyn_sz)  { memcpy(dp, dbuf, dyn_sz); dp += dyn_sz; }
                    if (stat_sz) { memcpy(st, &s, stat_sz);  st += stat_sz; }
                }
                n++;
            }
            return finish_enum(n, want, count);
        }
    }

    if (mod == tt_net::NSI_MOD_TCP && (table == NSI_TCP_ALL_TABLE || table == NSI_TCP_ESTAB_TABLE || table == NSI_TCP_LISTEN_TABLE)) {
        bool need_owners = stat_sz != 0;
        std::vector<conn> all = tt_net::connections(true, false, need_owners);
        std::vector<conn> v6  = tt_net::connections(true, true, need_owners);
        all.insert(all.end(), v6.begin(), v6.end());
        for (const conn &c : all) {
            if (table == NSI_TCP_LISTEN_TABLE && c.state != 2 /* LISTEN */) continue;
            if (table == NSI_TCP_ESTAB_TABLE && c.state == 2 /* LISTEN */) continue;
            if (n < cap) {
                NSI_TCP_CONN_KEY k; NSI_TCP_CONN_DYN d; NSI_TCP_CONN_STAT s;
                fill_tcp_conn(c, key_sz ? &k : nullptr, dyn_sz ? &d : nullptr, stat_sz ? &s : nullptr);
                if (key_sz)  { memcpy(kp, &k, key_sz);  kp += key_sz; }
                if (dyn_sz)  { memcpy(dp, &d, dyn_sz);  dp += dyn_sz; }
                if (stat_sz) { memcpy(st, &s, stat_sz); st += stat_sz; }
            }
            n++;
        }
        return finish_enum(n, want, count);
    }

    if (mod == tt_net::NSI_MOD_UDP && table == NSI_UDP_ENDPOINT_TABLE) {
        bool need_owners = stat_sz != 0;
        std::vector<conn> all = tt_net::connections(false, false, need_owners);
        std::vector<conn> v6  = tt_net::connections(false, true, need_owners);
        all.insert(all.end(), v6.begin(), v6.end());
        for (const conn &c : all) {
            if (n < cap) {
                NSI_UDP_EP_KEY k; NSI_UDP_EP_STAT s;
                fill_udp_ep(c, key_sz ? &k : nullptr, stat_sz ? &s : nullptr);
                if (key_sz)  { memcpy(kp, &k, key_sz);  kp += key_sz; }
                if (stat_sz) { memcpy(st, &s, stat_sz); st += stat_sz; }
            }
            n++;
        }
        return finish_enum(n, want, count);
    }

    return NSI_ERR_INVALID_PARAM;
}

DWORD do_get_all(uint32_t mod, UINT table, const table_spec &sp,
                 const void *key, UINT key_sz,
                 void *rw_p, UINT rw_sz, void *dyn_p, UINT dyn_sz, void *stat_p, UINT stat_sz)
{
    if (!sp.has_get_all) return NSI_ERR_INVALID_PARAM;
    if (key_sz != sp.key_sz || (key_sz && !key)) return NSI_ERR_INVALID_PARAM;
    if (!valid_param_size(rw_sz, sp.rw_sz, sp.ndis_rw_compat) ||
        !valid_param_size(dyn_sz, sp.dyn_sz, false) ||
        !valid_param_size(stat_sz, sp.stat_sz, false))
        return NSI_ERR_INVALID_PARAM;
    if ((rw_sz && !rw_p) || (dyn_sz && !dyn_p) || (stat_sz && !stat_p))
        return NSI_ERR_INVALID_PARAM;

    if (mod == tt_net::NSI_MOD_NDIS) {
        std::vector<ifc> list = tt_net::interfaces();
        if (table == NSI_NDIS_IFINFO_TABLE) {
            ULONG64 luid = 0; memcpy(&luid, key, sizeof luid);
            const ifc *i = nullptr;
            if (!tt_net::find_if(list, luid, 0, &i)) return NSI_ERR_NOT_FOUND;
            NSI_NDIS_IFINFO_RW r; NSI_NDIS_IFINFO_DYN d; NSI_NDIS_IFINFO_STAT s;
            fill_ndis_ifinfo(*i, nullptr, rw_sz ? &r : nullptr, dyn_sz ? &d : nullptr, stat_sz ? &s : nullptr);
            if (rw_sz)   memcpy(rw_p, &r, rw_sz);
            if (dyn_sz)  memcpy(dyn_p, &d, dyn_sz);
            if (stat_sz) memcpy(stat_p, &s, stat_sz);
            return NSI_ERR_SUCCESS;
        }
        if (table == NSI_NDIS_INDEX_LUID_TABLE) {
            UINT idx = 0; memcpy(&idx, key, sizeof idx);
            const ifc *i = nullptr;
            if (!idx || !tt_net::find_if(list, 0, idx, &i)) return NSI_ERR_NOT_FOUND;
            if (stat_sz) { ULONG64 l = tt_net::luid_of(*i); memcpy(stat_p, &l, sizeof l); }
            return NSI_ERR_SUCCESS;
        }
        return NSI_ERR_INVALID_PARAM;
    }

    if (mod == tt_net::NSI_MOD_IPV4 || mod == tt_net::NSI_MOD_IPV6) {
        int fam = mod == tt_net::NSI_MOD_IPV6 ? AF_INET6 : AF_INET;
        if (table == NSI_IP_COMPARTMENT_TABLE) {
            UINT cmpt = 0; memcpy(&cmpt, key, sizeof cmpt);
            if (cmpt != 0 && cmpt != 1) return NSI_ERR_NOT_FOUND;
            NSI_IP_CMPT_RW r; NSI_IP_CMPT_DYN d;
            fill_ip_cmpt(fam, rw_sz ? &r : nullptr, dyn_sz ? &d : nullptr);
            if (rw_sz)  memcpy(rw_p, &r, rw_sz);
            if (dyn_sz) memcpy(dyn_p, &d, dyn_sz);
            return NSI_ERR_SUCCESS;
        }
        if (table == NSI_IP_ICMPSTATS_TABLE) {
            if (dyn_sz) {
                NSI_IP_ICMPSTATS_DYN d;
                fill_ip_icmpstats(fam, &d);
                memcpy(dyn_p, &d, dyn_sz);
            }
            return NSI_ERR_SUCCESS;
        }
        if (table == NSI_IP_IPSTATS_TABLE) {
            NSI_IP_IPSTATS_DYN d; NSI_IP_IPSTATS_STAT s;
            fill_ip_ipstats(fam, dyn_sz ? &d : nullptr, stat_sz ? &s : nullptr);
            if (dyn_sz)  memcpy(dyn_p, &d, dyn_sz);
            if (stat_sz) memcpy(stat_p, &s, stat_sz);
            return NSI_ERR_SUCCESS;
        }
        std::vector<ifc> list = tt_net::interfaces();
        if (table == NSI_IP_INTERFACE_TABLE) {
            ULONG64 luid = 0; memcpy(&luid, key, sizeof luid);
            const ifc *i = nullptr;
            if (!tt_net::find_if(list, luid, 0, &i) || !tt_net::has_family(*i, fam)) return NSI_ERR_NOT_FOUND;
            NSI_IP_IF_RW r; NSI_IP_IF_DYN d; NSI_IP_IF_STAT s;
            fill_ip_interface(*i, fam, nullptr, rw_sz ? &r : nullptr, dyn_sz ? &d : nullptr, stat_sz ? &s : nullptr);
            if (rw_sz)   memcpy(rw_p, &r, rw_sz);
            if (dyn_sz)  memcpy(dyn_p, &d, dyn_sz);
            if (stat_sz) memcpy(stat_p, &s, stat_sz);
            return NSI_ERR_SUCCESS;
        }
        if (table == NSI_IP_UNICAST_TABLE) {
            ULONG64 luid = 0; memcpy(&luid, key, sizeof luid);
            const ifc *i = nullptr;
            if (!tt_net::find_if(list, luid, 0, &i)) return NSI_ERR_NOT_FOUND;
            const BYTE *want_addr = (const BYTE *)key + 8;
            for (const uaddr &u : fam == AF_INET ? i->v4 : i->v6) {
                bool same = fam == AF_INET
                    ? !memcmp(&((const sockaddr_in *)&u.a)->sin_addr, want_addr, 4)
                    : !memcmp(&((const sockaddr_in6 *)&u.a)->sin6_addr, want_addr, 16);
                if (!same) continue;
                NSI_IP_UNICAST_RW r; NSI_IP_UNICAST_DYN d; NSI_IP_UNICAST_STAT s;
                fill_ip_unicast(*i, u, fam, nullptr, rw_sz ? &r : nullptr, dyn_sz ? &d : nullptr, stat_sz ? &s : nullptr);
                if (rw_sz)   memcpy(rw_p, &r, rw_sz);
                if (dyn_sz)  memcpy(dyn_p, &d, dyn_sz);
                if (stat_sz) memcpy(stat_p, &s, stat_sz);
                return NSI_ERR_SUCCESS;
            }
            return NSI_ERR_NOT_FOUND;
        }
        if (table == NSI_IP_NEIGHBOUR_TABLE) {
            ULONG64 luid = 0; memcpy(&luid, key, sizeof luid);
            const ifc *i = nullptr;
            if (!tt_net::find_if(list, luid, 0, &i)) return NSI_ERR_NOT_FOUND;
            const BYTE *want_addr = (const BYTE *)key + 16;
            size_t alen = fam == AF_INET ? 4 : 16;
            for (const neigh_row &nr : tt_net::list_neighbors(fam)) {
                if (nr.ifindex == i->index && !memcmp(nr.addr, want_addr, alen)) {
                    NSI_IP_NEIGH_RW r; NSI_IP_NEIGH_DYN d;
                    fill_ip_neighbour(*i, nr, fam, nullptr, rw_sz ? &r : nullptr, dyn_sz ? &d : nullptr);
                    if (rw_sz)  memcpy(rw_p, &r, rw_sz);
                    if (dyn_sz) memcpy(dyn_p, &d, dyn_sz);
                    return NSI_ERR_SUCCESS;
                }
            }
            return NSI_ERR_NOT_FOUND;
        }
        if (table == NSI_IP_FORWARD_TABLE) {
            ULONG64 luid = 0;
            uint8_t prefix[16] = {}, nh[16] = {};
            BYTE plen = 0;
            size_t alen = fam == AF_INET ? 4 : 16;
            if (fam == AF_INET) {
                NSI_IPV4_FWD_KEY k; memcpy(&k, key, sizeof k);
                luid = k.luid; memcpy(prefix, k.prefix, 4); plen = k.prefix_len; memcpy(nh, k.next_hop, 4);
            } else {
                NSI_IPV6_FWD_KEY k; memcpy(&k, key, sizeof k);
                luid = k.luid; memcpy(prefix, k.prefix, 16); plen = k.prefix_len; memcpy(nh, k.next_hop, 16);
            }
            const ifc *i = nullptr;
            if (!tt_net::find_if(list, luid, 0, &i)) return NSI_ERR_NOT_FOUND;
            for (const route_row &rr : tt_net::list_routes(fam)) {
                if (rr.oif != i->index || rr.dst_len != plen) continue;
                if (memcmp(rr.dst, prefix, alen)) continue;
                uint8_t rgw[16] = {};
                if (rr.has_gw) memcpy(rgw, rr.gw, alen);
                if (memcmp(rgw, nh, alen)) continue;
                NSI_IP_FWD_RW r; BYTE dbuf[32]; NSI_IP_FWD_STAT s;
                fill_ip_forward(*i, rr, fam, nullptr, rw_sz ? &r : nullptr, dyn_sz ? dbuf : nullptr, stat_sz ? &s : nullptr);
                if (rw_sz)   memcpy(rw_p, &r, rw_sz);
                if (dyn_sz)  memcpy(dyn_p, dbuf, dyn_sz);
                if (stat_sz) memcpy(stat_p, &s, stat_sz);
                return NSI_ERR_SUCCESS;
            }
            return NSI_ERR_NOT_FOUND;
        }
    }

    if (mod == tt_net::NSI_MOD_TCP && table == NSI_TCP_STATS_TABLE) {
        USHORT fam = 0; memcpy(&fam, key, sizeof fam);
        if (fam != AF_INET && fam != tt_net::WS_AF_INET6_) return NSI_ERR_NOT_SUPPORTED;
        NSI_TCP_STATS_DYN d; NSI_TCP_STATS_STAT s;
        fill_tcp_stats(fam, dyn_sz ? &d : nullptr, stat_sz ? &s : nullptr);
        if (dyn_sz)  memcpy(dyn_p, &d, dyn_sz);
        if (stat_sz) memcpy(stat_p, &s, stat_sz);
        return NSI_ERR_SUCCESS;
    }

    if (mod == tt_net::NSI_MOD_UDP && table == NSI_UDP_STATS_TABLE) {
        USHORT fam = 0; memcpy(&fam, key, sizeof fam);
        if (fam != AF_INET && fam != tt_net::WS_AF_INET6_) return NSI_ERR_NOT_SUPPORTED;
        if (dyn_sz) {
            NSI_UDP_STATS_DYN d;
            fill_udp_stats(fam, &d);
            memcpy(dyn_p, &d, dyn_sz);
        }
        return NSI_ERR_SUCCESS;
    }

    return NSI_ERR_INVALID_PARAM;
}

DWORD do_get_param(uint32_t mod, UINT table, const table_spec &sp,
                   const void *key, UINT key_sz, ULONG_PTR param_type,
                   void *data, UINT data_sz, UINT data_off)
{
    if (!sp.has_get_param || param_type > NSI_PARAM_STATIC) return NSI_ERR_INVALID_PARAM;
    if (key_sz != sp.key_sz || (key_sz && !key)) return NSI_ERR_INVALID_PARAM;
    if (data_sz && !data) return NSI_ERR_INVALID_PARAM;

    UINT full_sz = param_type == NSI_PARAM_RW ? sp.rw_sz
                 : param_type == NSI_PARAM_DYNAMIC ? sp.dyn_sz : sp.stat_sz;
    if (!full_sz || (uint64_t)data_off + data_sz > full_sz) return NSI_ERR_INVALID_PARAM;

    std::vector<BYTE> tmp(full_sz, 0);
    DWORD err = do_get_all(mod, table, sp, key, key_sz,
                           param_type == NSI_PARAM_RW      ? tmp.data() : nullptr, param_type == NSI_PARAM_RW      ? full_sz : 0,
                           param_type == NSI_PARAM_DYNAMIC ? tmp.data() : nullptr, param_type == NSI_PARAM_DYNAMIC ? full_sz : 0,
                           param_type == NSI_PARAM_STATIC  ? tmp.data() : nullptr, param_type == NSI_PARAM_STATIC  ? full_sz : 0);
    if (err == NSI_ERR_SUCCESS && data_sz) memcpy(data, tmp.data() + data_off, data_sz);
    return err;
}

HANDLE process_heap()
{
    static HANDLE (WINAPI *gph)(void) = (HANDLE (WINAPI *)(void))tt_builtin_lookup("kernel32", "GetProcessHeap");
    return gph ? gph() : nullptr;
}
void *nsi_heap_alloc(SIZE_T n)
{
    static void *(WINAPI *ha)(HANDLE, DWORD, SIZE_T) = (void *(WINAPI *)(HANDLE, DWORD, SIZE_T))tt_builtin_lookup("kernel32", "HeapAlloc");
    HANDLE h = process_heap();
    return (ha && h) ? ha(h, 8 /* HEAP_ZERO_MEMORY */, n ? n : 1) : nullptr;
}
void nsi_heap_free(void *p)
{
    if (!p) return;
    static BOOL (WINAPI *hf)(HANDLE, DWORD, void *) = (BOOL (WINAPI *)(HANDLE, DWORD, void *))tt_builtin_lookup("kernel32", "HeapFree");
    HANDLE h = process_heap();
    if (hf && h) hf(h, 0, p);
}

} // namespace

/* ------------------------------------------------------------------ exported APIs */

static WINAPI void tt_NsiFreeTable(void *key_data, void *rw_data, void *dynamic_data, void *static_data)
{
    nsi_heap_free(key_data);
    nsi_heap_free(rw_data);
    nsi_heap_free(dynamic_data);
    nsi_heap_free(static_data);
}

static WINAPI DWORD tt_NsiEnumerateObjectsAllParametersEx(NSI_ENUM_EX *params)
{
    if (!params || !params->module) return NSI_ERR_INVALID_PARAM;
    uint32_t mod = identify_module(params->module);
    table_spec sp;
    if (!mod || params->table > 0xFFFFFFFFu || !lookup_spec(mod, (UINT)params->table, &sp))
        return NSI_ERR_INVALID_PARAM;
    return do_enumerate(mod, (UINT)params->table, sp,
                        params->key_data, params->key_size,
                        params->rw_data, params->rw_size,
                        params->dynamic_data, params->dynamic_size,
                        params->static_data, params->static_size,
                        &params->count);
}

static WINAPI DWORD tt_NsiEnumerateObjectsAllParameters(
    DWORD unk, DWORD unk2, const NPI_MODULEID_ *module, DWORD table,
    void *key_data, DWORD key_size, void *rw_data, DWORD rw_size,
    void *dynamic_data, DWORD dynamic_size, void *static_data, DWORD static_size,
    DWORD *count)
{
    if (!count || !module) return NSI_ERR_INVALID_PARAM;
    NSI_ENUM_EX p = {};
    p.module = module;
    p.table = table;
    p.first_arg = unk;
    p.second_arg = unk2;
    p.key_data = key_data;         p.key_size = key_size;
    p.rw_data = rw_data;           p.rw_size = rw_size;
    p.dynamic_data = dynamic_data; p.dynamic_size = dynamic_size;
    p.static_data = static_data;   p.static_size = static_size;
    p.count = *count;
    DWORD err = tt_NsiEnumerateObjectsAllParametersEx(&p);
    *count = (DWORD)p.count;
    return err;
}

static WINAPI DWORD tt_NsiAllocateAndGetTable(
    DWORD unk, const NPI_MODULEID_ *module, DWORD table,
    void **key_data, DWORD key_size, void **rw_data, DWORD rw_size,
    void **dynamic_data, DWORD dynamic_size, void **static_data, DWORD static_size,
    DWORD *count, DWORD unk2)
{
    (void)unk2;
    if (key_data) *key_data = nullptr;
    if (rw_data) *rw_data = nullptr;
    if (dynamic_data) *dynamic_data = nullptr;
    if (static_data) *static_data = nullptr;
    if (!module || !count) return NSI_ERR_INVALID_PARAM;
    if ((key_size && !key_data) || (rw_size && !rw_data) ||
        (dynamic_size && !dynamic_data) || (static_size && !static_data))
        return NSI_ERR_INVALID_PARAM;

    uint32_t mod = identify_module(module);
    table_spec sp;
    if (!mod || !lookup_spec(mod, table, &sp) || !sp.has_enum) return NSI_ERR_INVALID_PARAM;
    if (!valid_param_size(key_size, sp.key_sz, false) ||
        !valid_param_size(rw_size, sp.rw_sz, sp.ndis_rw_compat) ||
        !valid_param_size(dynamic_size, sp.dyn_sz, false) ||
        !valid_param_size(static_size, sp.stat_sz, false))
        return NSI_ERR_INVALID_PARAM;

    DWORD num = 0;
    DWORD err = tt_NsiEnumerateObjectsAllParameters(unk, 0, module, table,
                                                    nullptr, 0, nullptr, 0, nullptr, 0, nullptr, 0, &num);
    if (err) return err;

    const DWORD sizes[4] = { key_size, rw_size, dynamic_size, static_size };
    void *data[4] = { nullptr, nullptr, nullptr, nullptr };

    for (int attempt = 0; attempt < 5; attempt++) {
        DWORD alloc_num = num ? num : 1;
        err = NSI_ERR_SUCCESS;
        for (int i = 0; i < 4; i++) {
            if (!sizes[i]) continue;
            if ((uint64_t)sizes[i] * alloc_num > (SIZE_T)-1 / 2) { err = NSI_ERR_NOT_ENOUGH_MEM; break; }
            data[i] = nsi_heap_alloc((SIZE_T)sizes[i] * alloc_num);
            if (!data[i]) { err = NSI_ERR_NOT_ENOUGH_MEM; break; }
        }
        if (err) {
            tt_NsiFreeTable(data[0], data[1], data[2], data[3]);
            return err;
        }
        DWORD got = alloc_num;
        err = tt_NsiEnumerateObjectsAllParameters(unk, 0, module, table,
                                                  data[0], sizes[0], data[1], sizes[1],
                                                  data[2], sizes[2], data[3], sizes[3], &got);
        if (err == NSI_ERR_SUCCESS) {
            if (sizes[0]) *key_data = data[0];
            if (sizes[1]) *rw_data = data[1];
            if (sizes[2]) *dynamic_data = data[2];
            if (sizes[3]) *static_data = data[3];
            *count = got;
            return NSI_ERR_SUCCESS;
        }
        tt_NsiFreeTable(data[0], data[1], data[2], data[3]);
        memset(data, 0, sizeof data);
        if (err != NSI_ERR_MORE_DATA) return err;
        err = tt_NsiEnumerateObjectsAllParameters(unk, 0, module, table,
                                                  nullptr, 0, nullptr, 0, nullptr, 0, nullptr, 0, &num);
        if (err) return err;
        num += (num >> 4) + 4;
    }
    return NSI_ERR_NOT_ENOUGH_MEM;
}

static WINAPI DWORD tt_NsiGetAllParametersEx(NSI_GET_ALL_EX *params)
{
    if (!params || !params->module) return NSI_ERR_INVALID_PARAM;
    uint32_t mod = identify_module(params->module);
    table_spec sp;
    if (!mod || params->table > 0xFFFFFFFFu || !lookup_spec(mod, (UINT)params->table, &sp))
        return NSI_ERR_INVALID_PARAM;
    return do_get_all(mod, (UINT)params->table, sp,
                      params->key, params->key_size,
                      params->rw_data, params->rw_size,
                      params->dynamic_data, params->dynamic_size,
                      params->static_data, params->static_size);
}

static WINAPI DWORD tt_NsiGetAllParameters(
    DWORD unk, const NPI_MODULEID_ *module, DWORD table,
    const void *key, DWORD key_size, void *rw_data, DWORD rw_size,
    void *dynamic_data, DWORD dynamic_size, void *static_data, DWORD static_size)
{
    if (!module) return NSI_ERR_INVALID_PARAM;
    NSI_GET_ALL_EX p = {};
    p.module = module;
    p.table = table;
    p.first_arg = unk;
    p.key = key;                   p.key_size = key_size;
    p.rw_data = rw_data;           p.rw_size = rw_size;
    p.dynamic_data = dynamic_data; p.dynamic_size = dynamic_size;
    p.static_data = static_data;   p.static_size = static_size;
    return tt_NsiGetAllParametersEx(&p);
}

static WINAPI DWORD tt_NsiGetParameterEx(NSI_GET_PARAM_EX *params)
{
    if (!params || !params->module) return NSI_ERR_INVALID_PARAM;
    uint32_t mod = identify_module(params->module);
    table_spec sp;
    if (!mod || params->table > 0xFFFFFFFFu || !lookup_spec(mod, (UINT)params->table, &sp))
        return NSI_ERR_INVALID_PARAM;
    return do_get_param(mod, (UINT)params->table, sp,
                        params->key, params->key_size, params->param_type,
                        params->data, params->data_size, params->data_offset);
}

static WINAPI DWORD tt_NsiGetParameter(
    DWORD unk, const NPI_MODULEID_ *module, DWORD table,
    const void *key, DWORD key_size, ULONG_PTR param_type,
    void *data, DWORD data_size, DWORD data_offset)
{
    if (!module) return NSI_ERR_INVALID_PARAM;
    NSI_GET_PARAM_EX p = {};
    p.module = module;
    p.table = table;
    p.first_arg = unk;
    p.key = key;
    p.key_size = key_size;
    p.param_type = param_type;
    p.data = data;
    p.data_size = data_size;
    p.data_offset = data_offset;
    return tt_NsiGetParameterEx(&p);
}

static WINAPI DWORD tt_NsiRequestChangeNotificationEx(NSI_REQ_NOTIF_EX *params)
{
    if (!params || !params->module) return NSI_ERR_INVALID_PARAM;
    uint32_t mod = identify_module(params->module);
    table_spec sp;
    if (!mod || params->table > 0xFFFFFFFFu || !lookup_spec(mod, (UINT)params->table, &sp))
        return NSI_ERR_INVALID_PARAM;
    return tt_net::nsi_request_change(mod, (uint32_t)params->table, params->ovr, params->handle);
}

static WINAPI DWORD tt_NsiRequestChangeNotification(
    DWORD unk, const NPI_MODULEID_ *module, DWORD table, void *ovr, HANDLE *handle)
{
    if (!module) return NSI_ERR_INVALID_PARAM;
    NSI_REQ_NOTIF_EX p = {};
    p.unk = unk;
    p.module = module;
    p.table = table;
    p.ovr = ovr;
    p.handle = handle;
    return tt_NsiRequestChangeNotificationEx(&p);
}

static WINAPI DWORD tt_NsiCancelChangeNotification(void *ovr)
{
    return tt_net::nsi_cancel_change(ovr);
}

TT_EXPORTS("nsi", nsi,
    TT_X(NsiAllocateAndGetTable),
    TT_X(NsiFreeTable),
    TT_X(NsiEnumerateObjectsAllParameters),
    TT_X(NsiEnumerateObjectsAllParametersEx),
    TT_X(NsiGetAllParameters),
    TT_X(NsiGetAllParametersEx),
    TT_X(NsiGetParameter),
    TT_X(NsiGetParameterEx),
    TT_X(NsiRequestChangeNotification),
    TT_X(NsiRequestChangeNotificationEx),
    TT_X(NsiCancelChangeNotification))
