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
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/read_once.h"
#include "util/sd_tail.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/win_id.h"
#include "util/sysv_lock.h"
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/rtnetlink.h>
#include <string.h>
#include <algorithm>
#include <map>
#include <string>
#include <unordered_set>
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
    NSI_ERR_FILE_NOT_FOUND   = 2,
    NSI_ERR_NOT_ENOUGH_MEM   = 8,
    NSI_ERR_OUTOFMEMORY      = 14,
    NSI_ERR_NOT_SUPPORTED    = 50,
    NSI_ERR_INVALID_PARAM    = 87,
    NSI_ERR_INSUFFICIENT_BUF = 122,
    NSI_ERR_ALREADY_EXISTS   = 183,
    NSI_ERR_MORE_DATA        = 234,
    NSI_ERR_NOACCESS         = 998,
    NSI_ERR_NOT_FOUND        = 1168,
};

enum : DWORD {
    NSI_SET_DEFAULT       = 0,
    NSI_SET_CREATE_ONLY   = 1,
    NSI_SET_CREATE_OR_SET = 2,
    NSI_SET_DELETE        = 3,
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

struct NSI_SET_PARAM_EX {
    void *unknown[2];
    const NPI_MODULEID_ *module;
    ULONG_PTR table;
    UINT store;
    UINT action;
    const void *key;
    UINT key_size;
    ULONG_PTR param_type;
    const void *data;
    UINT data_size;
    UINT data_offset;
};
static_assert(sizeof(NSI_SET_PARAM_EX) == (TT_64 ? 80 : 48) &&
              offsetof(NSI_SET_PARAM_EX, param_type) == (TT_64 ? 56 : 32) &&
              offsetof(NSI_SET_PARAM_EX, data_offset) == (TT_64 ? 76 : 44), "nsi_set_parameter_ex layout");

struct NSI_SET_ALL_EX {
    void *unknown[2];
    const NPI_MODULEID_ *module;
    ULONG_PTR table;
    UINT store;
    UINT action;
    const void *key;
    UINT key_size;
    const void *rw_data;
    UINT rw_size;
};
static_assert(sizeof(NSI_SET_ALL_EX) == (TT_64 ? 72 : 40) &&
              offsetof(NSI_SET_ALL_EX, key) == (TT_64 ? 40 : 24) &&
              offsetof(NSI_SET_ALL_EX, rw_data) == (TT_64 ? 56 : 32), "nsi_set_all_parameters_ex layout");

struct NSI_REG_NOTIF_EX {
    void *unknown[2];
    const NPI_MODULEID_ *module;
    ULONG_PTR table;
    void *callback;
    void *context;
    BOOLEAN initial_notification;
    HANDLE *handle;
};
static_assert(sizeof(NSI_REG_NOTIF_EX) == (TT_64 ? 64 : 32) &&
              offsetof(NSI_REG_NOTIF_EX, callback) == (TT_64 ? 32 : 16) &&
              offsetof(NSI_REG_NOTIF_EX, handle) == (TT_64 ? 56 : 28), "nsi_register_change_notification_ex layout");

struct NSI_DEREG_NOTIF_EX {
    void *unknown[2];
    const NPI_MODULEID_ *module;
    ULONG_PTR table;
    HANDLE handle;
};
static_assert(sizeof(NSI_DEREG_NOTIF_EX) == (TT_64 ? 40 : 20) &&
              offsetof(NSI_DEREG_NOTIF_EX, handle) == (TT_64 ? 32 : 16), "nsi_deregister_change_notification_ex layout");

struct NSI_OBJECT_SECURITY_PARAMS {
    void *unknown[2];
    const NPI_MODULEID_ *module;
    ULONG_PTR table;
    DWORD sec_info;
    DWORD sec_desc_len;
    void *sec_desc;
};
static_assert(sizeof(NSI_OBJECT_SECURITY_PARAMS) == (TT_64 ? 48 : 28) &&
              offsetof(NSI_OBJECT_SECURITY_PARAMS, sec_desc) == (TT_64 ? 40 : 24), "nsi_object_security_params layout");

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
        init_counted_str(&rw->alias, i.alias.empty() ? i.name : i.alias);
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
        init_counted_str(&stat->descr, i.desc.empty() ? i.name : i.desc);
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
        rw->dad_transmits = (v6 && i.iftype != 24) ? tt_net::proc_sys_uint("/proc/sys/net/ipv6/conf/%s/dad_transmits", i.name, 1) : 0;
        rw->link_local_address_behavior = v6 ? 1 : 2;
        rw->link_local_address_timeout = v6 ? 0 : 6000;
        rw->zone_indices[1] = rw->zone_indices[2] = i.index;
        rw->mtu = (ULONG)(i.iftype == 24 ? 0xFFFFFFFF : i.mtu);
        rw->site_prefix_len = 64;
    }
    if (dyn) {
        memset(dyn, 0, sizeof *dyn);
        dyn->if_index = i.index;
        dyn->reachable_time = rw ? rw->base_reachable_time : tt_net::proc_sys_uint(v6 ? "/proc/sys/net/ipv6/neigh/%s/base_reachable_time_ms" : "/proc/sys/net/ipv4/neigh/%s/base_reachable_time_ms", i.name, 30000);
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
        UINT nroutes = 0;
        for (const route_row &rr : tt_net::list_routes(fam))
            for (const ifc &i : list) if (i.index == rr.oif) { nroutes++; break; }
        dyn->num_routes = nroutes;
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
        stat->pid = tt_win_id(c.pid);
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
        stat->pid = tt_win_id(c.pid);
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
    if (want && cap) {
        auto out_ok = [&](void *p, UINT sz) -> bool {
            if (!sz) return true;
            size_t tot = 0;
            return tt::checked_mul(cap, (size_t)sz, &tot) && tt_mem_writable(p, tot);
        };
        if (!out_ok(key_p, key_sz) || !out_ok(rw_p, rw_sz) ||
            !out_ok(dyn_p, dyn_sz) || !out_ok(stat_p, stat_sz))
            return NSI_ERR_NOACCESS;
    }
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
            if (!tt_net::find_if(list, luid, 0, &i)) return NSI_ERR_FILE_NOT_FOUND;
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
            if (!idx || !tt_net::find_if(list, 0, idx, &i)) return NSI_ERR_FILE_NOT_FOUND;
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
                static_assert(sizeof(NSI_IP_ICMPSTATS_DYN) == sizeof(tt_net::icmp_stats_ex), "icmp_stats_ex layout");
                tt::Malloc<tt_net::icmp_stats_ex> ex((tt_net::icmp_stats_ex *)malloc(sizeof *ex.get()));
                if (!ex) return NSI_ERR_NOT_ENOUGH_MEM;
                tt_net::fill_icmp_stats(fam == AF_INET6, ex.get());
                memcpy(dyn_p, ex.get(), dyn_sz);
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

enum rw_override_res { RW_OV_NONE = 0, RW_OV_APPLIED = 1, RW_OV_BAD_BUF = 2 };
rw_override_res apply_active_rw_override(uint32_t mod, UINT table, const void *key, UINT key_sz,
                                         void *rw_p, UINT rw_sz, bool check_writable);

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
    if (param_type == NSI_PARAM_RW) {
        if (err == NSI_ERR_SUCCESS) {
            apply_active_rw_override(mod, table, key, key_sz, tmp.data(), full_sz, false);
        } else if ((err == NSI_ERR_NOT_FOUND || err == NSI_ERR_FILE_NOT_FOUND) &&
                   apply_active_rw_override(mod, table, key, key_sz, tmp.data(), full_sz, false) == RW_OV_APPLIED) {
            err = NSI_ERR_SUCCESS;
        }
    }
    if (err == NSI_ERR_SUCCESS && data_sz) memcpy(data, tmp.data() + data_off, data_sz);
    return err;
}

HANDLE process_heap()
{
    static void *slot_ = nullptr;
    auto gph = (HANDLE (WINAPI *)(void))tt_cached_builtin(&slot_, "kernel32", "GetProcessHeap");
    return gph ? gph() : nullptr;
}
void *nsi_heap_alloc(SIZE_T n)
{
    static void *slot_ = nullptr;
    auto ha = (void *(WINAPI *)(HANDLE, DWORD, SIZE_T))tt_cached_builtin(&slot_, "kernel32", "HeapAlloc");
    HANDLE h = process_heap();
    return (ha && h) ? ha(h, 8 /* HEAP_ZERO_MEMORY */, n ? n : 1) : nullptr;
}
void nsi_heap_free(void *p)
{
    if (!p) return;
    static void *slot_ = nullptr;
    auto hf = (BOOL (WINAPI *)(HANDLE, DWORD, void *))tt_cached_builtin(&slot_, "kernel32", "HeapFree");
    HANDLE h = process_heap();
    if (hf && h) hf(h, 0, p);
}

/* ---- Tracked persistent table allocations ---- */
pthread_mutex_t g_nsi_alloc_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<void *> g_nsi_persist_allocs;

template <class M>
bool nsi_map_node_oom_ok(const M &, size_t extra = 0) noexcept
{
    size_t need = sizeof(typename M::value_type) + 64u;
    if (!tt::checked_add(need, extra, &need)) return false;
    return tt::try_alloc_probe(need);
}

void *nsi_persist_alloc(SIZE_T n)
{
    void *p = nsi_heap_alloc(n);
    if (!p) return nullptr;
    {
        tt::SysvScopedLock l(g_nsi_alloc_lock);
        if (!tt::try_hash_insert_probe(g_nsi_persist_allocs)) {
            l.unlock();
            nsi_heap_free(p);
            return nullptr;
        }
        g_nsi_persist_allocs.insert(p);
    }
    return p;
}

void nsi_persist_free(void *p)
{
    if (!p) return;
    bool owned = false;
    {
        tt::SysvScopedLock l(g_nsi_alloc_lock);
        auto it = g_nsi_persist_allocs.find(p);
        if (it != g_nsi_persist_allocs.end()) {
            g_nsi_persist_allocs.erase(it);
            owned = true;
        }
    }
    if (owned) nsi_heap_free(p);
}

/* ---- Persistent store, active RW overrides, object security, and callback notifications ---- */
struct nsi_obj_key {
    uint32_t mod;
    UINT table;
    std::vector<BYTE> key;
    bool operator<(const nsi_obj_key &o) const
    {
        if (mod != o.mod) return mod < o.mod;
        if (table != o.table) return table < o.table;
        return key < o.key;
    }
};

struct nsi_persist_val {
    std::vector<BYTE> rw;
    std::vector<BYTE> mask;
};

struct nsi_cb_reg {
    HANDLE handle;
    uint32_t mod;
    UINT table;
    void *callback;
    void *context;
};

using NSI_CHANGE_CB = void (WINAPI *)(void *context, void *key_struct, void *param_struct, DWORD notification_type);

pthread_mutex_t g_nsi_store_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<nsi_obj_key, nsi_persist_val> g_persist_store;
std::map<nsi_obj_key, std::vector<BYTE>> g_active_rw_store;
std::map<std::pair<uint32_t, UINT>, std::vector<BYTE>> g_obj_security;

pthread_mutex_t g_nsi_notif_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<nsi_cb_reg> g_nsi_notifs;
uintptr_t g_nsi_next_handle = 0x7201;

nsi_obj_key make_obj_key(uint32_t mod, UINT table, const void *key, UINT key_sz)
{
    nsi_obj_key k = { mod, table, {} };
    if (key && key_sz) {
        const BYTE *b = (const BYTE *)key;
        k.key.assign(b, b + key_sz);
    }
    return k;
}

rw_override_res apply_active_rw_override(uint32_t mod, UINT table, const void *key, UINT key_sz,
                                         void *rw_p, UINT rw_sz, bool check_writable)
{
    if (!rw_p || !rw_sz) return RW_OV_NONE;
    nsi_obj_key k = make_obj_key(mod, table, key, key_sz);
    std::vector<BYTE> ov;
    {
        tt::SysvScopedLock l(g_nsi_store_lock);
        auto it = g_active_rw_store.find(k);
        if (it == g_active_rw_store.end() || it->second.empty()) return RW_OV_NONE;
        ov = it->second;
    }
    size_t copy_len = std::min<size_t>(rw_sz, ov.size());
    if (check_writable && !tt_mem_writable(rw_p, copy_len)) return RW_OV_BAD_BUF;
    memcpy(rw_p, ov.data(), copy_len);
    return RW_OV_APPLIED;
}

void notify_nsi_callbacks(uint32_t mod, UINT table, const std::vector<BYTE> &key_bytes, DWORD notif_type)
{
    struct NotifSnap {
        std::vector<std::pair<void *, void *>> cbs;
        void *gkey = nullptr;
        ~NotifSnap() { if (gkey) tt_heap_free(gkey); }
    };
    auto *snap = new (std::nothrow) NotifSnap();
    if (!snap) return;
    {
        tt::SysvScopedLock l(g_nsi_notif_lock);
        size_t n = 0;
        for (const nsi_cb_reg &r : g_nsi_notifs)
            if (r.mod == mod && r.table == table) n++;
        if (n && !tt::try_vec_grow(snap->cbs, n)) {
            l.unlock();
            delete snap;
            return;
        }
        for (const nsi_cb_reg &r : g_nsi_notifs) {
            if (r.mod == mod && r.table == table)
                snap->cbs.push_back({ r.callback, r.context });
        }
    }
    if (snap->cbs.empty()) { delete snap; return; }
    if (!key_bytes.empty()) {
        snap->gkey = tt_heap_alloc(key_bytes.size(), false);
        if (!snap->gkey) { delete snap; return; }
    }
    tt::UnwindUndo snap_undo(snap, [](void *p) { delete (NotifSnap *)p; });
    for (const auto &p : snap->cbs) {
        if (!tt_code_callable(p.first)) continue;
        if (snap->gkey) memcpy(snap->gkey, key_bytes.data(), key_bytes.size());
        NSI_CHANGE_CB fn = (NSI_CHANGE_CB)p.first;
        tt::AppCall app;
        fn(p.second, snap->gkey, nullptr, notif_type);
    }
    snap_undo.end();
    delete snap;
}

/* Minimal valid self-relative SECURITY_DESCRIPTOR (20 bytes: Rev=1, Control=SE_SELF_RELATIVE = 0x8000) */
static constexpr BYTE k_default_sd[20] = { 1, 0, 0x00, 0x80 };

DWORD do_set_all(uint32_t mod, UINT table, const table_spec &sp,
                 UINT store, UINT action, const void *key, UINT key_sz,
                 const void *rw_p, UINT rw_sz)
{
    if (store > 2 || action > NSI_SET_DELETE) return NSI_ERR_INVALID_PARAM;
    if (key_sz != sp.key_sz || (key_sz && (!key || !tt_mem_readable(key, key_sz))))
        return NSI_ERR_INVALID_PARAM;

    nsi_obj_key ok = make_obj_key(mod, table, key, key_sz);
    if (action == NSI_SET_DELETE) {
        bool erased = false;
        {
            tt::SysvScopedLock l(g_nsi_store_lock);
            if (store != 0) erased |= (g_active_rw_store.erase(ok) > 0);
            if (store != 1) erased |= (g_persist_store.erase(ok) > 0);
        }
        if (!erased) return NSI_ERR_NOT_FOUND;
        notify_nsi_callbacks(mod, table, ok.key, 1 /* Delete */);
        return NSI_ERR_SUCCESS;
    }

    if (!sp.rw_sz || !rw_sz || !valid_param_size(rw_sz, sp.rw_sz, sp.ndis_rw_compat) ||
        !rw_p || !tt_mem_readable(rw_p, rw_sz))
        return NSI_ERR_INVALID_PARAM;

    std::vector<BYTE> rw_buf, persist_rw, persist_mask;
    if (!tt::try_vec_grow(rw_buf, sp.rw_sz)) return NSI_ERR_NOT_ENOUGH_MEM;
    rw_buf.assign(sp.rw_sz, 0);
    if (!tt_peek_copy(rw_buf.data(), rw_p, rw_sz)) return NSI_ERR_INVALID_PARAM;
    if (store != 1) {
        if (!tt::try_vec_grow(persist_rw, sp.rw_sz) || !tt::try_vec_grow(persist_mask, sp.rw_sz))
            return NSI_ERR_NOT_ENOUGH_MEM;
        persist_rw = rw_buf;
        persist_mask.assign(sp.rw_sz, 0xFF);
    }

    {
        tt::SysvScopedLock l(g_nsi_store_lock);
        bool has_act = (store != 0 && g_active_rw_store.count(ok));
        bool has_per = (store != 1 && g_persist_store.count(ok));
        if (action == NSI_SET_CREATE_ONLY && (has_act || has_per))
            return NSI_ERR_ALREADY_EXISTS;
        size_t need_nodes = 0;
        if (store != 0 && !has_act) {
            if (!tt::checked_add(need_nodes, sizeof(decltype(g_active_rw_store)::value_type) + 64u, &need_nodes) ||
                !tt::checked_add(need_nodes, ok.key.size(), &need_nodes))
                return NSI_ERR_NOT_ENOUGH_MEM;
        }
        if (store != 1 && !has_per) {
            if (!tt::checked_add(need_nodes, sizeof(decltype(g_persist_store)::value_type) + 64u, &need_nodes) ||
                !tt::checked_add(need_nodes, ok.key.size(), &need_nodes))
                return NSI_ERR_NOT_ENOUGH_MEM;
        }
        if (need_nodes && !tt::try_alloc_probe(need_nodes))
            return NSI_ERR_NOT_ENOUGH_MEM;
        if (store != 0) g_active_rw_store[ok] = std::move(rw_buf);
        if (store != 1) g_persist_store[ok] = { std::move(persist_rw), std::move(persist_mask) };
    }
    notify_nsi_callbacks(mod, table, ok.key, 2 /* ParameterNotification */);
    return NSI_ERR_SUCCESS;
}

DWORD do_set_param(uint32_t mod, UINT table, const table_spec &sp,
                   UINT store, UINT action, const void *key, UINT key_sz,
                   ULONG_PTR param_type, const void *data, UINT data_sz, UINT data_off)
{
    if (store > 2 || action > NSI_SET_DELETE || param_type != NSI_PARAM_RW) return NSI_ERR_INVALID_PARAM;
    if (key_sz != sp.key_sz || (key_sz && (!key || !tt_mem_readable(key, key_sz))))
        return NSI_ERR_INVALID_PARAM;
    if (!sp.rw_sz) return NSI_ERR_INVALID_PARAM;

    nsi_obj_key ok = make_obj_key(mod, table, key, key_sz);
    if (action == NSI_SET_DELETE) {
        bool erased = false;
        {
            tt::SysvScopedLock l(g_nsi_store_lock);
            if (store != 0) erased |= (g_active_rw_store.erase(ok) > 0);
            if (store != 1) erased |= (g_persist_store.erase(ok) > 0);
        }
        if (!erased) return NSI_ERR_NOT_FOUND;
        notify_nsi_callbacks(mod, table, ok.key, 1 /* Delete */);
        return NSI_ERR_SUCCESS;
    }

    size_t end_off = 0;
    if (!data_sz || !data || !tt::checked_add((size_t)data_off, (size_t)data_sz, &end_off) ||
        end_off > sp.rw_sz || !tt_mem_readable(data, data_sz))
        return NSI_ERR_INVALID_PARAM;

    /* Copy guest data into local buffer before acquiring any locks */
    std::vector<BYTE> patch;
    if (!tt::try_vec_grow(patch, data_sz)) return NSI_ERR_NOT_ENOUGH_MEM;
    patch.resize(data_sz);
    if (!tt_peek_copy(patch.data(), data, data_sz)) return NSI_ERR_INVALID_PARAM;

    std::vector<BYTE> base_cur, init_rw, init_mask;
    if (!tt::try_vec_grow(base_cur, sp.rw_sz)) return NSI_ERR_NOT_ENOUGH_MEM;
    base_cur.assign(sp.rw_sz, 0);
    if (store != 1) {
        if (!tt::try_vec_grow(init_rw, sp.rw_sz) || !tt::try_vec_grow(init_mask, sp.rw_sz))
            return NSI_ERR_NOT_ENOUGH_MEM;
        init_rw.assign(sp.rw_sz, 0);
        init_mask.assign(sp.rw_sz, 0);
    }
    if (store != 0 && sp.has_get_all) {
        bool already_cached = false;
        {
            tt::SysvScopedLock l(g_nsi_store_lock);
            auto it = g_active_rw_store.find(ok);
            already_cached = (it != g_active_rw_store.end() && it->second.size() == sp.rw_sz);
        }
        if (!already_cached)
            do_get_all(mod, table, sp, key, key_sz, base_cur.data(), sp.rw_sz, nullptr, 0, nullptr, 0);
    }

    {
        tt::SysvScopedLock l(g_nsi_store_lock);
        auto ait = g_active_rw_store.find(ok);
        auto pit = g_persist_store.find(ok);
        if (action == NSI_SET_CREATE_ONLY) {
            if ((store != 0 && ait != g_active_rw_store.end()) ||
                (store != 1 && pit != g_persist_store.end()))
                return NSI_ERR_ALREADY_EXISTS;
        }
        size_t need_nodes = 0;
        if (store != 0 && ait == g_active_rw_store.end()) {
            if (!tt::checked_add(need_nodes, sizeof(decltype(g_active_rw_store)::value_type) + 64u, &need_nodes) ||
                !tt::checked_add(need_nodes, ok.key.size(), &need_nodes))
                return NSI_ERR_NOT_ENOUGH_MEM;
        }
        if (store != 1 && pit == g_persist_store.end()) {
            if (!tt::checked_add(need_nodes, sizeof(decltype(g_persist_store)::value_type) + 64u, &need_nodes) ||
                !tt::checked_add(need_nodes, ok.key.size(), &need_nodes))
                return NSI_ERR_NOT_ENOUGH_MEM;
        }
        if (need_nodes && !tt::try_alloc_probe(need_nodes))
            return NSI_ERR_NOT_ENOUGH_MEM;
        if (store != 0) {
            if (ait != g_active_rw_store.end() && ait->second.size() == sp.rw_sz) {
                memcpy(ait->second.data() + data_off, patch.data(), data_sz);
            } else {
                memcpy(base_cur.data() + data_off, patch.data(), data_sz);
                g_active_rw_store[ok] = std::move(base_cur);
            }
        }
        if (store != 1) {
            nsi_persist_val &pv = g_persist_store[ok];
            if (pv.rw.size() != sp.rw_sz || pv.mask.size() != sp.rw_sz) {
                pv.rw = std::move(init_rw);
                pv.mask = std::move(init_mask);
            }
            memcpy(pv.rw.data() + data_off, patch.data(), data_sz);
            memset(pv.mask.data() + data_off, 0xFF, data_sz);
        }
    }
    notify_nsi_callbacks(mod, table, ok.key, 2 /* ParameterNotification */);
    return NSI_ERR_SUCCESS;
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
    tt_set_last_error(0);
    if (!params) return NSI_ERR_INVALID_PARAM;
    if (!tt_mem_readable(params, sizeof(*params)) ||
        !tt_mem_writable(&params->count, sizeof(params->count)))
        return NSI_ERR_NOACCESS;
    NSI_ENUM_EX ps = {};
    memcpy(&ps, params, sizeof ps);
    if (!ps.module || !tt_mem_readable(ps.module, sizeof(NPI_MODULEID_))) return NSI_ERR_NOACCESS;
    NPI_MODULEID_ mod_id = {};
    memcpy(&mod_id, ps.module, sizeof mod_id);
    if (ps.first_arg > 3 || ps.second_arg > 2) return NSI_ERR_INVALID_PARAM;
    if (mod_id.Type != 1 /* MIT_GUID */) return NSI_ERR_INVALID_PARAM;
    uint32_t mod = identify_module(&mod_id);
    if (!mod) return NSI_ERR_INVALID_PARAM;
    table_spec sp;
    if (ps.table > 0xFFFFFFFFu || !lookup_spec(mod, (UINT)ps.table, &sp))
        return NSI_ERR_INVALID_PARAM;
    DWORD err = do_enumerate(mod, (UINT)ps.table, sp,
                             ps.key_data, ps.key_size,
                             ps.rw_data, ps.rw_size,
                             ps.dynamic_data, ps.dynamic_size,
                             ps.static_data, ps.static_size,
                             &ps.count);
    params->count = ps.count;
    return err;
}

static WINAPI DWORD tt_NsiEnumerateObjectsAllParameters(
    DWORD unk, DWORD unk2, const NPI_MODULEID_ *module, DWORD table,
    void *key_data, DWORD key_size, void *rw_data, DWORD rw_size,
    void *dynamic_data, DWORD dynamic_size, void *static_data, DWORD static_size,
    DWORD *count)
{
    tt_set_last_error(0);
    if (!module || !tt_mem_readable(module, sizeof(NPI_MODULEID_))) return NSI_ERR_NOACCESS;
    if (!count) return NSI_ERR_INVALID_PARAM;
    if (!tt_mem_writable(count, sizeof(*count))) return NSI_ERR_NOACCESS;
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
    tt_set_last_error(0);
    if ((key_data && !tt_mem_writable(key_data, sizeof(*key_data))) ||
        (rw_data && !tt_mem_writable(rw_data, sizeof(*rw_data))) ||
        (dynamic_data && !tt_mem_writable(dynamic_data, sizeof(*dynamic_data))) ||
        (static_data && !tt_mem_writable(static_data, sizeof(*static_data))) ||
        (count && !tt_mem_writable(count, sizeof(*count))))
        return NSI_ERR_NOACCESS;
    if (key_data) *key_data = nullptr;
    if (rw_data) *rw_data = nullptr;
    if (dynamic_data) *dynamic_data = nullptr;
    if (static_data) *static_data = nullptr;
    if (!module || !tt_mem_readable(module, sizeof(NPI_MODULEID_))) return NSI_ERR_NOACCESS;
    if (!count || unk > 3) return NSI_ERR_INVALID_PARAM;
    if ((key_size && !key_data) || (rw_size && !rw_data) ||
        (dynamic_size && !dynamic_data) || (static_size && !static_data))
        return NSI_ERR_INVALID_PARAM;

    uint32_t mod = identify_module(module);
    if (!mod) return NSI_ERR_NOT_SUPPORTED;
    table_spec sp;
    if (!lookup_spec(mod, table, &sp) || !sp.has_enum) return NSI_ERR_INVALID_PARAM;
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

static WINAPI __attribute__((noinline)) DWORD tt_NsiGetAllParametersEx(NSI_GET_ALL_EX *params)
{
    tt_set_last_error(0);
    if (!params) return NSI_ERR_INVALID_PARAM;
    if (!tt_mem_readable(params, sizeof(*params))) return NSI_ERR_NOACCESS;
    NSI_GET_ALL_EX ps = {};
    memcpy(&ps, params, sizeof ps);
    if (!ps.module || !tt_mem_readable(ps.module, sizeof(NPI_MODULEID_))) return NSI_ERR_NOACCESS;
    NPI_MODULEID_ mod_id = {};
    memcpy(&mod_id, ps.module, sizeof mod_id);
    if ((ps.key_size && ps.key && !tt_mem_readable(ps.key, ps.key_size)) ||
        (ps.rw_size && ps.rw_data && !tt_mem_writable(ps.rw_data, ps.rw_size)) ||
        (ps.dynamic_size && ps.dynamic_data && !tt_mem_writable(ps.dynamic_data, ps.dynamic_size)) ||
        (ps.static_size && ps.static_data && !tt_mem_writable(ps.static_data, ps.static_size)))
        return NSI_ERR_NOACCESS;
    if (ps.first_arg > 3) return NSI_ERR_INVALID_PARAM;
    uint32_t mod = identify_module(&mod_id);
    if (!mod) return NSI_ERR_NOT_SUPPORTED;
    table_spec sp;
    if (ps.table > 0xFFFFFFFFu || !lookup_spec(mod, (UINT)ps.table, &sp))
        return NSI_ERR_INVALID_PARAM;
    DWORD err = do_get_all(mod, (UINT)ps.table, sp,
                           ps.key, ps.key_size,
                           ps.rw_data, ps.rw_size,
                           ps.dynamic_data, ps.dynamic_size,
                           ps.static_data, ps.static_size);
    if (err == NSI_ERR_SUCCESS && ps.rw_data && ps.rw_size) {
        if (apply_active_rw_override(mod, (UINT)ps.table, ps.key, ps.key_size,
                                     ps.rw_data, ps.rw_size, true) == RW_OV_BAD_BUF)
            return NSI_ERR_INVALID_PARAM;
    } else if ((err == NSI_ERR_NOT_FOUND || err == NSI_ERR_FILE_NOT_FOUND) && ps.rw_data && ps.rw_size &&
               !ps.dynamic_size && !ps.static_size) {
        rw_override_res r = apply_active_rw_override(mod, (UINT)ps.table, ps.key, ps.key_size,
                                                     ps.rw_data, ps.rw_size, true);
        if (r == RW_OV_APPLIED) err = NSI_ERR_SUCCESS;
        else if (r == RW_OV_BAD_BUF) err = NSI_ERR_INVALID_PARAM;
    }
    return err;
}

static WINAPI DWORD tt_NsiGetAllParameters(
    DWORD unk, const NPI_MODULEID_ *module, DWORD table,
    const void *key, DWORD key_size, void *rw_data, DWORD rw_size,
    void *dynamic_data, DWORD dynamic_size, void *static_data, DWORD static_size)
{
    tt_set_last_error(0);
    if (!module || !tt_mem_readable(module, sizeof(NPI_MODULEID_))) return NSI_ERR_NOACCESS;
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
    tt_set_last_error(0);
    if (!params) return NSI_ERR_INVALID_PARAM;
    if (!tt_mem_readable(params, sizeof(*params))) return NSI_ERR_NOACCESS;
    NSI_GET_PARAM_EX ps = {};
    memcpy(&ps, params, sizeof ps);
    if (!ps.module || !tt_mem_readable(ps.module, sizeof(NPI_MODULEID_))) return NSI_ERR_NOACCESS;
    NPI_MODULEID_ mod_id = {};
    memcpy(&mod_id, ps.module, sizeof mod_id);
    if ((ps.key_size && ps.key && !tt_mem_readable(ps.key, ps.key_size)) ||
        (ps.data_size && ps.data && !tt_mem_writable(ps.data, ps.data_size)))
        return NSI_ERR_NOACCESS;
    if (ps.first_arg > 3 || ps.param_type > NSI_PARAM_STATIC) return NSI_ERR_INVALID_PARAM;
    uint32_t mod = identify_module(&mod_id);
    if (!mod) return NSI_ERR_NOT_SUPPORTED;
    table_spec sp;
    if (ps.table > 0xFFFFFFFFu || !lookup_spec(mod, (UINT)ps.table, &sp))
        return NSI_ERR_INVALID_PARAM;
    return do_get_param(mod, (UINT)ps.table, sp,
                        ps.key, ps.key_size, ps.param_type,
                        ps.data, ps.data_size, ps.data_offset);
}

static WINAPI DWORD tt_NsiGetParameter(
    DWORD unk, const NPI_MODULEID_ *module, DWORD table,
    const void *key, DWORD key_size, DWORD param_type,
    void *data, DWORD data_size, DWORD data_offset)
{
    tt_set_last_error(0);
    if (!module || !tt_mem_readable(module, sizeof(NPI_MODULEID_))) return NSI_ERR_NOACCESS;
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
    tt_set_last_error(0);
    if (!params) return NSI_ERR_INVALID_PARAM;
    if (!tt_mem_readable(params, sizeof(*params))) return NSI_ERR_NOACCESS;
    NSI_REQ_NOTIF_EX ps = {};
    memcpy(&ps, params, sizeof ps);
    if (!ps.module || !tt_mem_readable(ps.module, sizeof(NPI_MODULEID_))) return NSI_ERR_NOACCESS;
    NPI_MODULEID_ mod_id = {};
    memcpy(&mod_id, ps.module, sizeof mod_id);
    uint32_t mod = identify_module(&mod_id);
    if (!mod) return NSI_ERR_NOT_SUPPORTED;
    table_spec sp;
    if (ps.table > 0xFFFFFFFFu || !lookup_spec(mod, (UINT)ps.table, &sp))
        return NSI_ERR_INVALID_PARAM;
    if (mod == tt_net::NSI_MOD_NDIS && ps.table == NSI_NDIS_INDEX_LUID_TABLE)
        return NSI_ERR_INVALID_PARAM;
    return tt_net::nsi_request_change(mod, (uint32_t)ps.table, ps.ovr, ps.handle);
}

static WINAPI DWORD tt_NsiRequestChangeNotification(
    DWORD unk, const NPI_MODULEID_ *module, DWORD table, void *ovr, HANDLE *handle)
{
    tt_set_last_error(0);
    if (!module || !tt_mem_readable(module, sizeof(NPI_MODULEID_))) return NSI_ERR_NOACCESS;
    NSI_REQ_NOTIF_EX p = {};
    p.unk = unk;
    p.module = module;
    p.table = table;
    p.ovr = ovr;
    p.handle = handle;
    DWORD err = tt_NsiRequestChangeNotificationEx(&p);
    if (err == NSI_ERR_NOT_SUPPORTED) tt_set_last_error(NSI_ERR_NOT_SUPPORTED);
    return err;
}

static WINAPI DWORD tt_NsiCancelChangeNotification(void *ovr)
{
    tt_set_last_error(0);
    return tt_net::nsi_cancel_change(ovr);
}

/* ---- Persistent Parameters With Mask ---- */

static WINAPI void tt_NsiFreePersistentDataWithMaskTable(void *key_data, void *rw_data, void *rw_mask)
{
    nsi_persist_free(key_data);
    nsi_persist_free(rw_data);
    nsi_persist_free(rw_mask);
}

static WINAPI DWORD tt_NsiEnumerateObjectsAllPersistentParametersWithMask(
    DWORD unk, const NPI_MODULEID_ *module, DWORD table,
    void *key_data, DWORD key_size, void *rw_data, DWORD rw_size,
    void *rw_mask, DWORD *count)
{
    (void)unk;
    if (!module || !count || !tt_mem_readable(module, sizeof *module) ||
        !tt_mem_writable(count, sizeof(DWORD)))
        return NSI_ERR_INVALID_PARAM;

    uint32_t mod = identify_module(module);
    table_spec sp;
    if (!mod || !lookup_spec(mod, table, &sp)) return NSI_ERR_INVALID_PARAM;
    if (!valid_param_size(key_size, sp.key_sz, false) ||
        !valid_param_size(rw_size, sp.rw_sz, sp.ndis_rw_compat))
        return NSI_ERR_INVALID_PARAM;
    if ((key_size && !key_data) || (rw_size && !rw_data && !rw_mask))
        return NSI_ERR_INVALID_PARAM;

    std::vector<std::pair<std::vector<BYTE>, nsi_persist_val>> rows;
    {
        tt::SysvScopedLock l(g_nsi_store_lock);
        size_t cnt = 0;
        for (const auto &kv : g_persist_store)
            if (kv.first.mod == mod && kv.first.table == table) cnt++;
        if (cnt && !tt::try_vec_grow(rows, cnt)) return NSI_ERR_NOT_ENOUGH_MEM;
        for (const auto &kv : g_persist_store) {
            if (kv.first.mod != mod || kv.first.table != table) continue;
            std::vector<BYTE> kcopy, rwcopy, mcopy;
            if ((!kv.first.key.empty() && !tt::try_vec_grow(kcopy, kv.first.key.size())) ||
                (!kv.second.rw.empty() && !tt::try_vec_grow(rwcopy, kv.second.rw.size())) ||
                (!kv.second.mask.empty() && !tt::try_vec_grow(mcopy, kv.second.mask.size())))
                return NSI_ERR_NOT_ENOUGH_MEM;
            kcopy = kv.first.key;
            rwcopy = kv.second.rw;
            mcopy = kv.second.mask;
            rows.push_back({ std::move(kcopy), { std::move(rwcopy), std::move(mcopy) } });
        }
    }

    bool want = (key_size && key_data) || (rw_size && (rw_data || rw_mask));
    size_t total = rows.size();
    if (!want) {
        *count = (DWORD)total;
        return NSI_ERR_SUCCESS;
    }

    DWORD cap = *count;
    if (total > cap) return NSI_ERR_MORE_DATA;

    if (total > 0) {
        size_t kbytes = 0, rbytes = 0;
        if (key_size && key_data) {
            if (!tt::checked_mul(total, (size_t)key_size, &kbytes) || !tt_mem_writable(key_data, kbytes))
                return NSI_ERR_INVALID_PARAM;
        }
        if (rw_size) {
            if (!tt::checked_mul(total, (size_t)rw_size, &rbytes)) return NSI_ERR_INVALID_PARAM;
            if (rw_data && !tt_mem_writable(rw_data, rbytes)) return NSI_ERR_INVALID_PARAM;
            if (rw_mask && !tt_mem_writable(rw_mask, rbytes)) return NSI_ERR_INVALID_PARAM;
        }
    }

    BYTE *kp = (BYTE *)key_data;
    BYTE *rp = (BYTE *)rw_data;
    BYTE *mp = (BYTE *)rw_mask;
    for (const auto &row : rows) {
        if (key_size && kp) {
            memset(kp, 0, key_size);
            if (!row.first.empty()) memcpy(kp, row.first.data(), std::min<size_t>(key_size, row.first.size()));
            kp += key_size;
        }
        if (rw_size && rp) {
            memset(rp, 0, rw_size);
            if (!row.second.rw.empty()) memcpy(rp, row.second.rw.data(), std::min<size_t>(rw_size, row.second.rw.size()));
            rp += rw_size;
        }
        if (rw_size && mp) {
            memset(mp, 0, rw_size);
            if (!row.second.mask.empty()) memcpy(mp, row.second.mask.data(), std::min<size_t>(rw_size, row.second.mask.size()));
            mp += rw_size;
        }
    }
    *count = (DWORD)total;
    return NSI_ERR_SUCCESS;
}

static WINAPI DWORD tt_NsiAllocateAndGetPersistentDataWithMaskTable(
    DWORD unk, const NPI_MODULEID_ *module, DWORD table,
    void **key_data, DWORD key_size, void **rw_data, DWORD rw_size,
    void **rw_mask, DWORD *count)
{
    if (key_data) {
        if (!tt_mem_writable(key_data, sizeof(void *))) return NSI_ERR_INVALID_PARAM;
        *key_data = nullptr;
    }
    if (rw_data) {
        if (!tt_mem_writable(rw_data, sizeof(void *))) return NSI_ERR_INVALID_PARAM;
        *rw_data = nullptr;
    }
    if (rw_mask) {
        if (!tt_mem_writable(rw_mask, sizeof(void *))) return NSI_ERR_INVALID_PARAM;
        *rw_mask = nullptr;
    }
    if (!module || !count || !tt_mem_readable(module, sizeof *module) ||
        !tt_mem_writable(count, sizeof(DWORD)))
        return NSI_ERR_INVALID_PARAM;
    if ((key_size && !key_data) || (rw_size && !rw_data && !rw_mask))
        return NSI_ERR_INVALID_PARAM;

    uint32_t mod = identify_module(module);
    table_spec sp;
    if (!mod || !lookup_spec(mod, table, &sp)) return NSI_ERR_INVALID_PARAM;
    if (!valid_param_size(key_size, sp.key_sz, false) ||
        !valid_param_size(rw_size, sp.rw_sz, sp.ndis_rw_compat))
        return NSI_ERR_INVALID_PARAM;

    DWORD num = 0;
    DWORD err = tt_NsiEnumerateObjectsAllPersistentParametersWithMask(
        unk, module, table, nullptr, 0, nullptr, 0, nullptr, &num);
    if (err) return err;

    for (int attempt = 0; attempt < 5; attempt++) {
        DWORD alloc_num = num ? num : 1;
        void *kd = nullptr, *rd = nullptr, *md = nullptr;
        size_t kb = 0, rb = 0;
        bool ok = true;
        if (key_size && key_data) {
            if (!tt::checked_mul((size_t)key_size, (size_t)alloc_num, &kb) || kb > (SIZE_T)-1 / 2 ||
                !(kd = nsi_persist_alloc(kb)))
                ok = false;
        }
        if (ok && rw_size && rw_data) {
            if (!tt::checked_mul((size_t)rw_size, (size_t)alloc_num, &rb) || rb > (SIZE_T)-1 / 2 ||
                !(rd = nsi_persist_alloc(rb)))
                ok = false;
        }
        if (ok && rw_size && rw_mask) {
            if (!tt::checked_mul((size_t)rw_size, (size_t)alloc_num, &rb) || rb > (SIZE_T)-1 / 2 ||
                !(md = nsi_persist_alloc(rb)))
                ok = false;
        }
        if (!ok) {
            tt_NsiFreePersistentDataWithMaskTable(kd, rd, md);
            return NSI_ERR_NOT_ENOUGH_MEM;
        }
        DWORD got = alloc_num;
        err = tt_NsiEnumerateObjectsAllPersistentParametersWithMask(
            unk, module, table, kd, key_data ? key_size : 0,
            rd, (rw_data || rw_mask) ? rw_size : 0, md, &got);
        if (err == NSI_ERR_SUCCESS) {
            if (key_data && key_size) *key_data = kd; else nsi_persist_free(kd);
            if (rw_data && rw_size) *rw_data = rd; else nsi_persist_free(rd);
            if (rw_mask && rw_size) *rw_mask = md; else nsi_persist_free(md);
            *count = got;
            return NSI_ERR_SUCCESS;
        }
        tt_NsiFreePersistentDataWithMaskTable(kd, rd, md);
        if (err != NSI_ERR_MORE_DATA) return err;
        err = tt_NsiEnumerateObjectsAllPersistentParametersWithMask(
            unk, module, table, nullptr, 0, nullptr, 0, nullptr, &num);
        if (err) return err;
        num += (num >> 4) + 4;
    }
    return NSI_ERR_NOT_ENOUGH_MEM;
}

static WINAPI DWORD tt_NsiGetAllPersistentParametersWithMask(
    const NPI_MODULEID_ *module, DWORD table, const void *key, DWORD key_size,
    void *rw_data, DWORD rw_size, void *rw_mask)
{
    if (!module || !tt_mem_readable(module, sizeof *module)) return NSI_ERR_INVALID_PARAM;
    uint32_t mod = identify_module(module);
    table_spec sp;
    if (!mod || !lookup_spec(mod, table, &sp)) return NSI_ERR_INVALID_PARAM;
    if (key_size != sp.key_sz || (key_size && (!key || !tt_mem_readable(key, key_size))))
        return NSI_ERR_INVALID_PARAM;
    if (!valid_param_size(rw_size, sp.rw_sz, sp.ndis_rw_compat)) return NSI_ERR_INVALID_PARAM;
    if (rw_size) {
        if (!rw_data && !rw_mask) return NSI_ERR_INVALID_PARAM;
        if (rw_data && !tt_mem_writable(rw_data, rw_size)) return NSI_ERR_INVALID_PARAM;
        if (rw_mask && !tt_mem_writable(rw_mask, rw_size)) return NSI_ERR_INVALID_PARAM;
    }

    nsi_obj_key ok = make_obj_key(mod, table, key, key_size);
    nsi_persist_val pv;
    {
        tt::SysvScopedLock l(g_nsi_store_lock);
        auto it = g_persist_store.find(ok);
        if (it == g_persist_store.end()) return NSI_ERR_NOT_FOUND;
        pv = it->second;
    }
    if (rw_size && rw_data) {
        memset(rw_data, 0, rw_size);
        if (!pv.rw.empty()) memcpy(rw_data, pv.rw.data(), std::min<size_t>(rw_size, pv.rw.size()));
    }
    if (rw_size && rw_mask) {
        memset(rw_mask, 0, rw_size);
        if (!pv.mask.empty()) memcpy(rw_mask, pv.mask.data(), std::min<size_t>(rw_size, pv.mask.size()));
    }
    return NSI_ERR_SUCCESS;
}

static WINAPI DWORD tt_NsiSetAllPersistentParametersWithMask(
    DWORD action, const NPI_MODULEID_ *module, DWORD table,
    const void *key, DWORD key_size, const void *rw_data, DWORD rw_size, const void *rw_mask)
{
    if (!module || !tt_mem_readable(module, sizeof *module) || action > NSI_SET_DELETE)
        return NSI_ERR_INVALID_PARAM;
    uint32_t mod = identify_module(module);
    table_spec sp;
    if (!mod || !lookup_spec(mod, table, &sp)) return NSI_ERR_INVALID_PARAM;
    if (key_size != sp.key_sz || (key_size && (!key || !tt_mem_readable(key, key_size))))
        return NSI_ERR_INVALID_PARAM;

    nsi_obj_key ok = make_obj_key(mod, table, key, key_size);
    if (action == NSI_SET_DELETE) {
        bool erased = false;
        {
            tt::SysvScopedLock l(g_nsi_store_lock);
            erased = (g_persist_store.erase(ok) > 0);
        }
        if (!erased) return NSI_ERR_NOT_FOUND;
        notify_nsi_callbacks(mod, table, ok.key, 1 /* Delete */);
        return NSI_ERR_SUCCESS;
    }

    if (!sp.rw_sz || !rw_size || !valid_param_size(rw_size, sp.rw_sz, sp.ndis_rw_compat) ||
        !rw_data || !tt_mem_readable(rw_data, rw_size))
        return NSI_ERR_INVALID_PARAM;
    if (rw_mask && !tt_mem_readable(rw_mask, rw_size))
        return NSI_ERR_INVALID_PARAM;

    std::vector<BYTE> new_rw, new_mask;
    if (!tt::try_vec_grow(new_rw, sp.rw_sz) || !tt::try_vec_grow(new_mask, sp.rw_sz))
        return NSI_ERR_NOT_ENOUGH_MEM;
    new_rw.assign(sp.rw_sz, 0);
    new_mask.assign(sp.rw_sz, 0);
    if (!tt_peek_copy(new_rw.data(), rw_data, rw_size)) return NSI_ERR_INVALID_PARAM;
    if (rw_mask) {
        if (!tt_peek_copy(new_mask.data(), rw_mask, rw_size)) return NSI_ERR_INVALID_PARAM;
    } else {
        memset(new_mask.data(), 0xFF, rw_size);
    }

    {
        tt::SysvScopedLock l(g_nsi_store_lock);
        auto it = g_persist_store.find(ok);
        if (action == NSI_SET_CREATE_ONLY && it != g_persist_store.end())
            return NSI_ERR_ALREADY_EXISTS;
        if (it != g_persist_store.end() && it->second.rw.size() == sp.rw_sz && it->second.mask.size() == sp.rw_sz) {
            for (UINT b = 0; b < sp.rw_sz; b++) {
                BYTE m = new_mask[b];
                it->second.rw[b] = (BYTE)((it->second.rw[b] & ~m) | (new_rw[b] & m));
                it->second.mask[b] |= m;
            }
        } else {
            if (it == g_persist_store.end() && !nsi_map_node_oom_ok(g_persist_store, ok.key.size()))
                return NSI_ERR_NOT_ENOUGH_MEM;
            g_persist_store[ok] = { std::move(new_rw), std::move(new_mask) };
        }
    }
    notify_nsi_callbacks(mod, table, ok.key, 2 /* ParameterNotification */);
    return NSI_ERR_SUCCESS;
}

/* ---- Callback Change Notifications ---- */

static WINAPI DWORD tt_NsiRegisterChangeNotificationEx(NSI_REG_NOTIF_EX *params)
{
    NSI_REG_NOTIF_EX p{};
    if (!params || !tt_peek_copy(&p, params, sizeof(p))) return NSI_ERR_INVALID_PARAM;
    if (!p.module || !tt_mem_readable(p.module, sizeof *p.module))
        return NSI_ERR_INVALID_PARAM;
    if (!tt_code_callable(p.callback) || !p.handle || !tt_mem_writable(p.handle, sizeof(HANDLE)))
        return NSI_ERR_INVALID_PARAM;

    uint32_t mod = identify_module(p.module);
    table_spec sp;
    if (!mod || p.table > 0xFFFFFFFFu || !lookup_spec(mod, (UINT)p.table, &sp))
        return NSI_ERR_INVALID_PARAM;

    HANDLE h;
    {
        tt::SysvScopedLock l(g_nsi_notif_lock);
        if (!tt::try_vec_grow(g_nsi_notifs, g_nsi_notifs.size() + 1))
            return NSI_ERR_NOT_ENOUGH_MEM;
        h = (HANDLE)(g_nsi_next_handle += 2);
        g_nsi_notifs.push_back({ h, mod, (UINT)p.table, p.callback, p.context });
    }
    if (!tt_poke(p.handle, h)) {
        tt::SysvScopedLock l(g_nsi_notif_lock);
        for (size_t i = 0; i < g_nsi_notifs.size(); i++) {
            if (g_nsi_notifs[i].handle == h) {
                g_nsi_notifs.erase(g_nsi_notifs.begin() + (ptrdiff_t)i);
                break;
            }
        }
        return NSI_ERR_INVALID_PARAM;
    }

    /* Never invoke guest callback while holding g_nsi_notif_lock */
    if (p.initial_notification) {
        NSI_CHANGE_CB fn = (NSI_CHANGE_CB)p.callback;
        tt::AppCall app;
        fn(p.context, nullptr, nullptr, 3 /* Initial */);
    }
    return NSI_ERR_SUCCESS;
}

static WINAPI __attribute__((no_stack_protector)) DWORD tt_NsiRegisterChangeNotification(
    const NPI_MODULEID_ *module, DWORD table, void *callback, void *context,
    BOOLEAN initial_notification, HANDLE *handle)
{
    NSI_REG_NOTIF_EX p = {};
    p.module = module;
    p.table = table;
    p.callback = callback;
    p.context = context;
    p.initial_notification = initial_notification;
    p.handle = handle;
    return tt_NsiRegisterChangeNotificationEx(&p);
}

static WINAPI DWORD tt_NsiDeregisterChangeNotificationEx(NSI_DEREG_NOTIF_EX *params)
{
    if (!params || !tt_mem_readable(params, sizeof *params))
        return NSI_ERR_INVALID_PARAM;
    NSI_DEREG_NOTIF_EX own;
    tt_read_once(own, params);
    params = &own;
    if (!params->handle)
        return NSI_ERR_INVALID_PARAM;
    uint32_t mod = 0;
    if (params->module) {
        if (!tt_mem_readable(params->module, sizeof *params->module)) return NSI_ERR_INVALID_PARAM;
        mod = identify_module(params->module);
        if (!mod || params->table > 0xFFFFFFFFu) return NSI_ERR_INVALID_PARAM;
    }

    tt::SysvScopedLock l(g_nsi_notif_lock);
    for (auto it = g_nsi_notifs.begin(); it != g_nsi_notifs.end(); ++it) {
        if (it->handle != params->handle) continue;
        if (mod && (it->mod != mod || it->table != (UINT)params->table))
            return NSI_ERR_INVALID_PARAM;
        g_nsi_notifs.erase(it);
        return NSI_ERR_SUCCESS;
    }
    return NSI_ERR_NOT_FOUND;
}

static WINAPI DWORD tt_NsiDeregisterChangeNotification(
    const NPI_MODULEID_ *module, DWORD table, HANDLE handle)
{
    NSI_DEREG_NOTIF_EX p = {};
    p.module = module;
    p.table = table;
    p.handle = handle;
    return tt_NsiDeregisterChangeNotificationEx(&p);
}

/* ---- Set Parameter / Set All Parameters ---- */

static WINAPI DWORD tt_NsiSetParameterEx(NSI_SET_PARAM_EX *params)
{
    if (!params || !tt_mem_readable(params, sizeof *params)) return NSI_ERR_INVALID_PARAM;
    NSI_SET_PARAM_EX own;
    tt_read_once(own, params);
    params = &own;
    if (!params->module || !tt_mem_readable(params->module, sizeof *params->module))
        return NSI_ERR_INVALID_PARAM;
    uint32_t mod = identify_module(params->module);
    table_spec sp;
    if (!mod || params->table > 0xFFFFFFFFu || !lookup_spec(mod, (UINT)params->table, &sp))
        return NSI_ERR_INVALID_PARAM;
    return do_set_param(mod, (UINT)params->table, sp, params->store, params->action,
                        params->key, params->key_size, params->param_type,
                        params->data, params->data_size, params->data_offset);
}

static WINAPI DWORD tt_NsiSetParameter(
    DWORD store, DWORD action, const NPI_MODULEID_ *module, DWORD table,
    const void *key, DWORD key_size, DWORD param_type,
    const void *data, DWORD data_size, DWORD data_offset)
{
    NSI_SET_PARAM_EX p = {};
    p.module = module;
    p.table = table;
    p.store = store;
    p.action = action;
    p.key = key;
    p.key_size = key_size;
    p.param_type = param_type;
    p.data = data;
    p.data_size = data_size;
    p.data_offset = data_offset;
    return tt_NsiSetParameterEx(&p);
}

static WINAPI DWORD tt_NsiSetAllParametersEx(NSI_SET_ALL_EX *params)
{
    if (!params || !tt_mem_readable(params, sizeof *params)) return NSI_ERR_INVALID_PARAM;
    NSI_SET_ALL_EX own;
    tt_read_once(own, params);
    params = &own;
    if (!params->module || !tt_mem_readable(params->module, sizeof *params->module))
        return NSI_ERR_INVALID_PARAM;
    uint32_t mod = identify_module(params->module);
    table_spec sp;
    if (!mod || params->table > 0xFFFFFFFFu || !lookup_spec(mod, (UINT)params->table, &sp))
        return NSI_ERR_INVALID_PARAM;
    return do_set_all(mod, (UINT)params->table, sp, params->store, params->action,
                      params->key, params->key_size, params->rw_data, params->rw_size);
}

static WINAPI DWORD tt_NsiSetAllParameters(
    DWORD store, DWORD action, const NPI_MODULEID_ *module, DWORD table,
    const void *key, DWORD key_size, const void *rw_data, DWORD rw_size)
{
    NSI_SET_ALL_EX p = {};
    p.module = module;
    p.table = table;
    p.store = store;
    p.action = action;
    p.key = key;
    p.key_size = key_size;
    p.rw_data = rw_data;
    p.rw_size = rw_size;
    return tt_NsiSetAllParametersEx(&p);
}

/* ---- Object Security ---- */

static WINAPI DWORD tt_NsiObjectSecurity(NSI_OBJECT_SECURITY_PARAMS *params)
{
    if (!params || !tt_mem_writable(params, sizeof *params)) return NSI_ERR_INVALID_PARAM;
    NSI_OBJECT_SECURITY_PARAMS *user_params = params;
    NSI_OBJECT_SECURITY_PARAMS own;
    tt_read_once(own, user_params);
    if (!own.module || !tt_mem_readable(own.module, sizeof *own.module))
        return NSI_ERR_INVALID_PARAM;
    uint32_t mod = identify_module(own.module);
    table_spec sp;
    if (!mod || own.table > 0xFFFFFFFFu || !lookup_spec(mod, (UINT)own.table, &sp))
        return NSI_ERR_INVALID_PARAM;

    std::vector<BYTE> sd;
    const BYTE *src = k_default_sd;
    size_t src_len = sizeof(k_default_sd);
    {
        tt::SysvScopedLock l(g_nsi_store_lock);
        auto it = g_obj_security.find({ mod, (UINT)own.table });
        if (it != g_obj_security.end()) {
            if (!tt::try_vec_grow(sd, it->second.size()))
                return NSI_ERR_NOT_ENOUGH_MEM;
            sd.resize(it->second.size());
            if (!sd.empty()) memcpy(sd.data(), it->second.data(), sd.size());
            src = sd.data();
            src_len = sd.size();
        }
    }

    DWORD sd_len = (DWORD)src_len;
    if (!own.sec_desc || own.sec_desc_len < src_len) {
        if (!tt_poke(&user_params->sec_desc_len, sd_len)) return NSI_ERR_INVALID_PARAM;
        return NSI_ERR_INSUFFICIENT_BUF;
    }
    if (!tt_mem_writable(own.sec_desc, src_len)) return NSI_ERR_INVALID_PARAM;
    if (!tt_poke_copy(own.sec_desc, src, src_len) || !tt_poke(&user_params->sec_desc_len, sd_len))
        return NSI_ERR_INVALID_PARAM;
    return NSI_ERR_SUCCESS;
}

static WINAPI DWORD tt_NsiSetObjectSecurity(NSI_OBJECT_SECURITY_PARAMS *params)
{
    if (!params || !tt_mem_readable(params, sizeof *params)) return NSI_ERR_INVALID_PARAM;
    NSI_OBJECT_SECURITY_PARAMS own; tt_read_once(own, params); params = &own;   /* the length that was checked is the one used */
    if (!params->module || !tt_mem_readable(params->module, sizeof *params->module))
        return NSI_ERR_INVALID_PARAM;
    uint32_t mod = identify_module(params->module);
    table_spec sp;
    if (!mod || params->table > 0xFFFFFFFFu || !lookup_spec(mod, (UINT)params->table, &sp))
        return NSI_ERR_INVALID_PARAM;

    if (!params->sec_desc || params->sec_desc_len < 20 || params->sec_desc_len > TT_SD_MAX ||
        !tt_mem_readable(params->sec_desc, params->sec_desc_len))
        return NSI_ERR_INVALID_PARAM;

    std::vector<BYTE> copy;
    if (!tt::try_vec_grow(copy, params->sec_desc_len)) return NSI_ERR_NOT_ENOUGH_MEM;
    copy.resize(params->sec_desc_len);
    if (!tt_peek_copy(copy.data(), params->sec_desc, params->sec_desc_len)) return NSI_ERR_INVALID_PARAM;
    if (copy[0] != 1 /* SECURITY_DESCRIPTOR_REVISION */) return NSI_ERR_INVALID_PARAM;
    tt::SysvScopedLock l(g_nsi_store_lock);
    auto key = std::make_pair(mod, (UINT)params->table);
    if (g_obj_security.find(key) == g_obj_security.end() && !nsi_map_node_oom_ok(g_obj_security))
        return NSI_ERR_NOT_ENOUGH_MEM;
    g_obj_security[key] = std::move(copy);
    return NSI_ERR_SUCCESS;
}

/* ---- WinNSI RPC client wrappers (winnsi.dll) ---- */

static constexpr uintptr_t WINNSI_LOCAL_HANDLE = 0x4E534901u;

static WINAPI HANDLE tt_NsiConnectToServer(const WCHAR *server)
{
    if (server) {
        std::u16string srv;
        bool oom = false;
        if (!tt_peek_guest_wstr(server, srv, false, &oom)) {
            tt_set_last_error(oom ? NSI_ERR_NOT_ENOUGH_MEM : NSI_ERR_INVALID_PARAM);
            return nullptr;
        }
        if (!srv.empty()) { tt_set_last_error(5 /* ERROR_ACCESS_DENIED */); return nullptr; }
    }
    return (HANDLE)WINNSI_LOCAL_HANDLE;
}
static WINAPI DWORD tt_NsiDisconnectFromServer(HANDLE h)
{
    return (h == (HANDLE)WINNSI_LOCAL_HANDLE) ? (DWORD)NSI_ERR_SUCCESS : (DWORD)6 /* ERROR_INVALID_HANDLE */;
}
static bool winnsi_handle_ok(HANDLE h) { return !h || h == (HANDLE)WINNSI_LOCAL_HANDLE; }
static WINAPI DWORD tt_NsiRpcGetParameterEx(HANDLE h, NSI_GET_PARAM_EX *p)
{ return winnsi_handle_ok(h) ? tt_NsiGetParameterEx(p) : 6; }
static WINAPI DWORD tt_NsiRpcGetParameter(HANDLE h, DWORD store, const NPI_MODULEID_ *m, DWORD t,
    const void *k, DWORD ks, DWORD pt, void *d, DWORD ds, DWORD off)
{ return winnsi_handle_ok(h) ? tt_NsiGetParameter(store, m, t, k, ks, pt, d, ds, off) : 6; }
static WINAPI DWORD tt_NsiRpcGetAllParametersEx(HANDLE h, NSI_GET_ALL_EX *p)
{ return winnsi_handle_ok(h) ? tt_NsiGetAllParametersEx(p) : 6; }
static WINAPI DWORD tt_NsiRpcGetAllParameters(HANDLE h, DWORD store, const NPI_MODULEID_ *m, DWORD t,
    const void *k, DWORD ks, void *rw, DWORD rws, void *dyn, DWORD dyns, void *st, DWORD sts)
{ return winnsi_handle_ok(h) ? tt_NsiGetAllParameters(store, m, t, k, ks, rw, rws, dyn, dyns, st, sts) : 6; }
static WINAPI DWORD tt_NsiRpcEnumerateObjectsAllParameters(HANDLE h, DWORD store, DWORD act, const NPI_MODULEID_ *m,
    DWORD t, void *ks, DWORD ksz, void *rw, DWORD rws, void *dyn, DWORD dyns, void *st, DWORD sts, DWORD *cnt)
{ return winnsi_handle_ok(h) ? tt_NsiEnumerateObjectsAllParameters(store, act, m, t, ks, ksz, rw, rws, dyn, dyns, st, sts, cnt) : 6; }
static WINAPI DWORD tt_NsiRpcSetParameterEx(HANDLE h, NSI_SET_PARAM_EX *p)
{ return winnsi_handle_ok(h) ? tt_NsiSetParameterEx(p) : 6; }
static WINAPI DWORD tt_NsiRpcSetParameter(HANDLE h, DWORD store, DWORD act, const NPI_MODULEID_ *m, DWORD t,
    const void *k, DWORD ks, DWORD pt, const void *d, DWORD ds, DWORD off)
{ return winnsi_handle_ok(h) ? tt_NsiSetParameter(store, act, m, t, k, ks, pt, d, ds, off) : 6; }
static WINAPI DWORD tt_NsiRpcSetAllParametersEx(HANDLE h, NSI_SET_ALL_EX *p)
{ return winnsi_handle_ok(h) ? tt_NsiSetAllParametersEx(p) : 6; }
static WINAPI DWORD tt_NsiRpcSetAllParameters(HANDLE h, DWORD store, DWORD act, const NPI_MODULEID_ *m, DWORD t,
    const void *k, DWORD ks, const void *rw, DWORD rws)
{ return winnsi_handle_ok(h) ? tt_NsiSetAllParameters(store, act, m, t, k, ks, rw, rws) : 6; }
static WINAPI DWORD tt_NsiRpcRegisterChangeNotificationEx(HANDLE h, NSI_REG_NOTIF_EX *p)
{ return winnsi_handle_ok(h) ? tt_NsiRegisterChangeNotificationEx(p) : 6; }
static WINAPI __attribute__((no_stack_protector)) DWORD tt_NsiRpcRegisterChangeNotification(HANDLE h, const NPI_MODULEID_ *m, DWORD t,
    void *cb, void *ctx, BOOLEAN init, HANDLE *out)
{ return winnsi_handle_ok(h) ? tt_NsiRegisterChangeNotification(m, t, cb, ctx, init, out) : 6; }
static WINAPI DWORD tt_NsiRpcDeregisterChangeNotificationEx(HANDLE h, NSI_DEREG_NOTIF_EX *p)
{ return winnsi_handle_ok(h) ? tt_NsiDeregisterChangeNotificationEx(p) : 6; }
static WINAPI DWORD tt_NsiRpcDeregisterChangeNotification(HANDLE h, const NPI_MODULEID_ *m, DWORD t, HANDLE nh)
{ return winnsi_handle_ok(h) ? tt_NsiDeregisterChangeNotification(m, t, nh) : 6; }

static NTSTATUS nsi_err_to_ntstatus(DWORD err)
{
    switch (err) {
    case 0:                      return 0;
    case NSI_ERR_INVALID_PARAM:  return (NTSTATUS)0xC000000Du;   /* STATUS_INVALID_PARAMETER */
    case NSI_ERR_NOT_SUPPORTED:  return (NTSTATUS)0xC00000BBu;   /* STATUS_NOT_SUPPORTED */
    case NSI_ERR_INSUFFICIENT_BUF: return (NTSTATUS)0xC0000023u; /* STATUS_BUFFER_TOO_SMALL */
    case NSI_ERR_MORE_DATA:      return (NTSTATUS)0x80000005u;   /* STATUS_BUFFER_OVERFLOW */
    case NSI_ERR_NOT_FOUND:
    case NSI_ERR_FILE_NOT_FOUND: return (NTSTATUS)0xC0000225u;   /* STATUS_NOT_FOUND */
    case NSI_ERR_NOACCESS:       return (NTSTATUS)0xC0000005u;   /* STATUS_ACCESS_VIOLATION */
    case ERROR_ACCESS_DENIED:    return (NTSTATUS)0xC0000022u;   /* STATUS_ACCESS_DENIED */
    case NSI_ERR_ALREADY_EXISTS: return (NTSTATUS)0xC0000035u;   /* STATUS_OBJECT_NAME_COLLISION */
    case NSI_ERR_OUTOFMEMORY:
    case NSI_ERR_NOT_ENOUGH_MEM: return (NTSTATUS)0xC0000017u;   /* STATUS_NO_MEMORY */
    case ERROR_IO_PENDING:       return (NTSTATUS)0x00000103u;   /* STATUS_PENDING */
    default:                     return (NTSTATUS)0xC0000001u;   /* STATUS_UNSUCCESSFUL */
    }
}

/* Wine's private nsiproxy.sys table IOCTLs (include/wine/nsi.h, dlls/nsiproxy.sys/device.c): Wine's nsi.dll speaks
 * them to \Device\Nsi, and so do Proton-aware programs once they found Wine's exports (THE FINALS' anti-cheat sends
 * ENUMERATE_ALL itself; bug: STATUS_NOT_IMPLEMENTED, where Proton answers). METHOD_BUFFERED: the reply starts at the
 * output buffer; the request is copied first, as the I/O manager's system buffer would. */
struct wine_nsi_enum_all  { NPI_MODULEID_ module; UINT first_arg, second_arg, table, key_size, rw_size, dynamic_size, static_size, count; };
struct wine_nsi_get_all   { NPI_MODULEID_ module; UINT first_arg, table, key_size, rw_size, dynamic_size, static_size; /* key follows */ };
struct wine_nsi_get_param { NPI_MODULEID_ module; UINT first_arg, table, key_size, param_type, data_offset; /* key follows */ };
static_assert(sizeof(wine_nsi_enum_all) == 56 && sizeof(wine_nsi_get_all) == 48 && sizeof(wine_nsi_get_param) == 44,
              "nsiproxy request layouts (key[] at the end)");

/* a request header plus its trailing key_size bytes of key, copied out of the caller's buffer (no table's key is near
 * 256 bytes: a larger one is the wrong size for every table, as Wine finds) */
constexpr UINT WINE_NSI_KEY_MAX = 256;
template <class T> static DWORD wine_nsi_request(const void *in, ULONG inl, T *hdr, BYTE (&key)[WINE_NSI_KEY_MAX])
{
    if (inl < sizeof(T)) return NSI_ERR_INVALID_PARAM;
    if (!in || !tt_mem_readable(in, sizeof(T))) return NSI_ERR_NOACCESS;
    memcpy(hdr, in, sizeof(T));
    if (hdr->key_size > inl - sizeof(T) || hdr->key_size > WINE_NSI_KEY_MAX) return NSI_ERR_INVALID_PARAM;
    if (!tt_mem_readable((const BYTE *)in + sizeof(T), hdr->key_size)) return NSI_ERR_NOACCESS;
    memcpy(key, (const BYTE *)in + sizeof(T), hdr->key_size);
    return NSI_ERR_SUCCESS;
}

static DWORD wine_nsiproxy_ioctl(ULONG code, const void *in, ULONG inl, void *out, ULONG outl, ULONG *info)
{
    DWORD err;
    BYTE key[WINE_NSI_KEY_MAX];
    if (code == 0x00121000u) {   /* IOCTL_NSIPROXY_WINE_ENUMERATE_ALL: out = UINT count, then keys, rw, dynamic, static */
        wine_nsi_enum_all r;
        if (inl != sizeof r) return NSI_ERR_INVALID_PARAM;
        if (!in || !tt_mem_readable(in, sizeof r)) return NSI_ERR_NOACCESS;
        memcpy(&r, in, sizeof r);
        uint64_t row = (uint64_t)r.key_size + r.rw_size + r.dynamic_size + r.static_size, need = 0;
        if (!tt::checked_mul(row, (uint64_t)r.count, &need) || !tt::checked_add(need, (uint64_t)sizeof(UINT), &need) ||
            outl < need)
            return NSI_ERR_INVALID_PARAM;
        if (!out || !tt_mem_writable(out, (size_t)need)) return NSI_ERR_NOACCESS;
        NSI_ENUM_EX p = {};
        p.module = &r.module;
        p.table = r.table;
        p.first_arg = r.first_arg;
        p.second_arg = r.second_arg;
        p.key_data = (BYTE *)out + sizeof(UINT);                         p.key_size = r.key_size;
        p.rw_data = (BYTE *)p.key_data + (size_t)r.key_size * r.count;     p.rw_size = r.rw_size;
        p.dynamic_data = (BYTE *)p.rw_data + (size_t)r.rw_size * r.count;  p.dynamic_size = r.dynamic_size;
        p.static_data = (BYTE *)p.dynamic_data + (size_t)r.dynamic_size * r.count; p.static_size = r.static_size;
        p.count = r.count;
        err = tt_NsiEnumerateObjectsAllParametersEx(&p);
        if (!err || err == NSI_ERR_MORE_DATA) { UINT n = (UINT)p.count; memcpy(out, &n, sizeof n); *info = outl; }
    } else if (code == 0x00121004u) {   /* IOCTL_NSIPROXY_WINE_GET_ALL_PARAMETERS: out = rw, dynamic, static */
        wine_nsi_get_all r;
        if ((err = wine_nsi_request(in, inl, &r, key))) return err;
        uint64_t need = (uint64_t)r.rw_size + r.dynamic_size + r.static_size;
        if (outl < need) return NSI_ERR_INVALID_PARAM;
        if (need && (!out || !tt_mem_writable(out, (size_t)need))) return NSI_ERR_NOACCESS;
        NSI_GET_ALL_EX p = {};
        p.module = &r.module;
        p.table = r.table;
        p.first_arg = r.first_arg;
        p.key = key;                                           p.key_size = r.key_size;
        p.rw_data = out;                                       p.rw_size = r.rw_size;
        p.dynamic_data = (BYTE *)out + r.rw_size;              p.dynamic_size = r.dynamic_size;
        p.static_data = (BYTE *)out + r.rw_size + r.dynamic_size; p.static_size = r.static_size;
        err = tt_NsiGetAllParametersEx(&p);
        if (!err) *info = outl;
    } else {   /* 0x00121008 IOCTL_NSIPROXY_WINE_GET_PARAMETER: out = the parameter's bytes */
        wine_nsi_get_param r;
        if ((err = wine_nsi_request(in, inl, &r, key))) return err;
        if (outl && (!out || !tt_mem_writable(out, outl))) return NSI_ERR_NOACCESS;
        NSI_GET_PARAM_EX p = {};
        p.module = &r.module;
        p.table = r.table;
        p.first_arg = r.first_arg;
        p.key = key;
        p.key_size = r.key_size;
        p.param_type = r.param_type;
        p.data = out;
        p.data_size = outl;
        p.data_offset = r.data_offset;
        err = tt_NsiGetParameterEx(&p);
        if (!err) *info = outl;
    }
    return err == NSI_ERR_NOT_SUPPORTED ? NSI_ERR_INVALID_PARAM : err;   /* Wine: no such module table */
}

/* \Device\Nsi (\\.\Nsi) METHOD_NEITHER IOCTL dispatcher for NtDeviceIoControlFile / DeviceIoControl. */
void tt_nsi_ioctl(ULONG code, DWORD access, void *in, ULONG inl, void *out, ULONG outl, NTSTATUS *st_out, DWORD *win_err_out, ULONG *info_out)
{
    DWORD ctl_acc = (code >> 14) & 3u;
    if (((ctl_acc & 1u) && !(access & (0x0001u /* FILE_READ_DATA */ | 0x80000000u /* GENERIC_READ */))) ||
        ((ctl_acc & 2u) && !(access & (0x0002u /* FILE_WRITE_DATA */ | 0x40000000u /* GENERIC_WRITE */)))) {
        if (st_out) *st_out = (NTSTATUS)0xC0000022u;   /* STATUS_ACCESS_DENIED */
        if (win_err_out) *win_err_out = ERROR_ACCESS_DENIED;
        if (info_out) *info_out = 0;
        return;
    }
    DWORD err = NSI_ERR_INVALID_PARAM;
    ULONG info = 0;
    auto prep = [&](size_t sz, void **target) -> bool {
        if (in && inl < sz) { err = NSI_ERR_INVALID_PARAM; return false; }
        if (out && outl < sz) { err = NSI_ERR_INVALID_PARAM; return false; }
        if (out && outl >= sz) {
            if (!tt_mem_writable(out, sz)) { err = NSI_ERR_NOACCESS; return false; }
            if (in && in != out) {
                if (!tt_mem_readable(in, sz)) { err = NSI_ERR_NOACCESS; return false; }
                memmove(out, in, sz);
            }
            *target = out;
            return true;
        }
        if (in && inl >= sz) {
            if (!tt_mem_writable(in, sz)) { err = NSI_ERR_NOACCESS; return false; }
            *target = in;
            return true;
        }
        err = NSI_ERR_INVALID_PARAM;
        return false;
    };
    void *p = nullptr;
    auto set_info = [&](size_t sz) { info = (out && outl >= sz) ? (ULONG)sz : 0; };
    switch (code) {
    case 0x00120007u:   /* IOCTL_NSI_GET_PARAMETER */
        if (prep(sizeof(NSI_GET_PARAM_EX), &p)) {
            err = tt_NsiGetParameterEx((NSI_GET_PARAM_EX *)p);
            if (!err || err == NSI_ERR_MORE_DATA) set_info(sizeof(NSI_GET_PARAM_EX));
        }
        break;
    case 0x0012000Bu:   /* IOCTL_NSI_SET_PARAMETER */
        if (prep(sizeof(NSI_SET_PARAM_EX), &p)) {
            err = tt_NsiSetParameterEx((NSI_SET_PARAM_EX *)p);
            if (!err) set_info(sizeof(NSI_SET_PARAM_EX));
        }
        break;
    case 0x0012000Fu:   /* IOCTL_NSI_GET_ALL_PARAMETERS */
        if (prep(sizeof(NSI_GET_ALL_EX), &p)) {
            err = tt_NsiGetAllParametersEx((NSI_GET_ALL_EX *)p);
            if (!err || err == NSI_ERR_MORE_DATA) set_info(sizeof(NSI_GET_ALL_EX));
        }
        break;
    case 0x00120013u:   /* IOCTL_NSI_SET_ALL_PARAMETERS */
        if (prep(sizeof(NSI_SET_ALL_EX), &p)) {
            err = tt_NsiSetAllParametersEx((NSI_SET_ALL_EX *)p);
            if (!err) set_info(sizeof(NSI_SET_ALL_EX));
        }
        break;
    case 0x0012001Bu:   /* IOCTL_NSI_ENUMERATE_OBJECTS_ALL_PARAMETERS */
        if (prep(sizeof(NSI_ENUM_EX), &p)) {
            err = tt_NsiEnumerateObjectsAllParametersEx((NSI_ENUM_EX *)p);
            if (!err || err == NSI_ERR_MORE_DATA) set_info(sizeof(NSI_ENUM_EX));
        }
        break;
    case 0x0012001Fu:   /* IOCTL_NSI_REGISTER_CHANGE_NOTIFICATION */
        if (!(access & (0x0002u /* FILE_WRITE_DATA */ | 0x40000000u /* GENERIC_WRITE */))) {
            err = ERROR_ACCESS_DENIED;
            break;
        }
        if (prep(sizeof(NSI_REG_NOTIF_EX), &p)) {
            err = tt_NsiRegisterChangeNotificationEx((NSI_REG_NOTIF_EX *)p);
            if (!err) set_info(sizeof(NSI_REG_NOTIF_EX));
        }
        break;
    case 0x00120023u:   /* IOCTL_NSI_DEREGISTER_CHANGE_NOTIFICATION */
        if (!(access & (0x0002u /* FILE_WRITE_DATA */ | 0x40000000u /* GENERIC_WRITE */))) {
            err = ERROR_ACCESS_DENIED;
            break;
        }
        if (prep(sizeof(NSI_DEREG_NOTIF_EX), &p)) {
            err = tt_NsiDeregisterChangeNotificationEx((NSI_DEREG_NOTIF_EX *)p);
            if (!err) set_info(sizeof(NSI_DEREG_NOTIF_EX));
        }
        break;
    case 0x00120027u:   /* IOCTL_NSI_REQUEST_CHANGE_NOTIFICATION */
        if (prep(sizeof(NSI_REQ_NOTIF_EX), &p)) {
            err = tt_NsiRequestChangeNotificationEx((NSI_REQ_NOTIF_EX *)p);
            if (!err) set_info(sizeof(NSI_REQ_NOTIF_EX));
        } else if (err != NSI_ERR_NOACCESS) {
            if (st_out) *st_out = (NTSTATUS)0xC0000002u;   /* STATUS_NOT_IMPLEMENTED (Win11) */
            if (win_err_out) *win_err_out = ERROR_INVALID_FUNCTION;
            if (info_out) *info_out = 0;
            return;
        }
        break;
    case 0x00121000u: case 0x00121004u: case 0x00121008u:   /* Wine nsiproxy */
        err = wine_nsiproxy_ioctl(code, in, inl, out, outl, &info);
        if (err == NSI_ERR_FILE_NOT_FOUND) {   /* Wine's tables: STATUS_OBJECT_NAME_NOT_FOUND */
            if (st_out) *st_out = (NTSTATUS)0xC0000034u;
            if (win_err_out) *win_err_out = err;
            if (info_out) *info_out = 0;
            return;
        }
        break;
    default:
        if (tt_debug >= 2)
            TT_TRACE("Nsi: unsupported ioctl %#x (inl=%u outl=%u)\n", (unsigned)code, (unsigned)inl, (unsigned)outl);
        if (st_out) *st_out = (NTSTATUS)0xC0000002u;   /* STATUS_NOT_IMPLEMENTED (Win11) */
        if (win_err_out) *win_err_out = ERROR_INVALID_FUNCTION;
        if (info_out) *info_out = 0;
        return;
    }
    NTSTATUS st = nsi_err_to_ntstatus(err);
    if (tt_debug >= 2)
        TT_TRACE("Nsi: ioctl %#x (inl=%u outl=%u) -> err=%u st=%#x info=%u\n",
                 (unsigned)code, (unsigned)inl, (unsigned)outl, (unsigned)err, (unsigned)st, (unsigned)info);
    if (st_out) *st_out = st;
    if (win_err_out) *win_err_out = err;
    if (info_out) *info_out = info;
}

TT_EXPORTS("nsi", nsi,
    TT_X(NsiAllocateAndGetPersistentDataWithMaskTable),
    TT_X(NsiAllocateAndGetTable),
    TT_X(NsiCancelChangeNotification),
    TT_X(NsiDeregisterChangeNotification),
    TT_X(NsiDeregisterChangeNotificationEx),
    TT_X(NsiEnumerateObjectsAllParameters),
    TT_X(NsiEnumerateObjectsAllParametersEx),
    TT_X(NsiEnumerateObjectsAllPersistentParametersWithMask),
    TT_X(NsiFreePersistentDataWithMaskTable),
    TT_X(NsiFreeTable),
    TT_X(NsiGetAllParameters),
    TT_X(NsiGetAllParametersEx),
    TT_X(NsiGetAllPersistentParametersWithMask),
    { "NsiGetObjectSecurity", (void *)tt_NsiObjectSecurity },
    TT_X(NsiGetParameter),
    TT_X(NsiGetParameterEx),
    TT_X(NsiObjectSecurity),
    TT_X(NsiRegisterChangeNotification),
    TT_X(NsiRegisterChangeNotificationEx),
    TT_X(NsiRequestChangeNotification),
    TT_X(NsiRequestChangeNotificationEx),
    TT_X(NsiSetAllParameters),
    TT_X(NsiSetAllParametersEx),
    TT_X(NsiSetAllPersistentParametersWithMask),
    TT_X(NsiSetObjectSecurity),
    TT_X(NsiSetParameter),
    TT_X(NsiSetParameterEx))

TT_EXPORTS("winnsi", winnsi,
    TT_X(NsiConnectToServer),
    TT_X(NsiDisconnectFromServer),
    TT_X(NsiRpcDeregisterChangeNotification),
    TT_X(NsiRpcDeregisterChangeNotificationEx),
    TT_X(NsiRpcEnumerateObjectsAllParameters),
    TT_X(NsiRpcGetAllParameters),
    TT_X(NsiRpcGetAllParametersEx),
    TT_X(NsiRpcGetParameter),
    TT_X(NsiRpcGetParameterEx),
    TT_X(NsiRpcRegisterChangeNotification),
    TT_X(NsiRpcRegisterChangeNotificationEx),
    TT_X(NsiRpcSetAllParameters),
    TT_X(NsiRpcSetAllParametersEx),
    TT_X(NsiRpcSetParameter),
    TT_X(NsiRpcSetParameterEx))
