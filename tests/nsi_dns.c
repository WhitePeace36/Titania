/*
 * Tests for nsi.dll builtin, iphlpapi NetIO/*2 APIs, and dnsapi config/DNS-SD/record-set APIs.
 * Runs locally without external network calls (loopback + host config + rtnetlink only).
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <windns.h>
#include <dhcpcsdk.h>
#include <dhcpv6csdk.h>
#include <madcapcl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

static int fails;
#define CHECK(cond) do { if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); fails++; } } while (0)

/* ---- NSI definitions (matching Windows / Wine wine/nsi.h) ---- */

typedef struct {
    USHORT Length;
    ULONG Type;
    union {
        GUID Guid;
        LUID IfLuid;
    };
} MY_NPI_MODULEID;

static const MY_NPI_MODULEID MOD_IPV4 = { sizeof(MY_NPI_MODULEID), 1, { { 0xeb004a00, 0x9b1a, 0x11d4, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } } } };
static const MY_NPI_MODULEID MOD_IPV6 = { sizeof(MY_NPI_MODULEID), 1, { { 0xeb004a01, 0x9b1a, 0x11d4, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } } } };
static const MY_NPI_MODULEID MOD_UDP  = { sizeof(MY_NPI_MODULEID), 1, { { 0xeb004a02, 0x9b1a, 0x11d4, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } } } };
static const MY_NPI_MODULEID MOD_TCP  = { sizeof(MY_NPI_MODULEID), 1, { { 0xeb004a03, 0x9b1a, 0x11d4, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } } } };
static const MY_NPI_MODULEID MOD_NDIS = { sizeof(MY_NPI_MODULEID), 1, { { 0xeb004a11, 0x9b1a, 0x11d4, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } } } };
static const MY_NPI_MODULEID MOD_BAD  = { sizeof(MY_NPI_MODULEID), 1, { { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } } } };

struct my_nsi_enum_ex {
    void *unknown[2];
    const MY_NPI_MODULEID *module;
    UINT_PTR table;
    UINT first_arg, second_arg;
    void *key_data; UINT key_size;
    void *rw_data; UINT rw_size;
    void *dynamic_data; UINT dynamic_size;
    void *static_data; UINT static_size;
    UINT_PTR count;
};
struct my_nsi_get_all_ex {
    void *unknown[2];
    const MY_NPI_MODULEID *module;
    UINT_PTR table;
    UINT first_arg, unknown2;
    const void *key; UINT key_size;
    void *rw_data; UINT rw_size;
    void *dynamic_data; UINT dynamic_size;
    void *static_data; UINT static_size;
};
struct my_nsi_get_param_ex {
    void *unknown[2];
    const MY_NPI_MODULEID *module;
    UINT_PTR table;
    UINT first_arg, unknown2;
    const void *key; UINT key_size;
    UINT_PTR param_type;
    void *data; UINT data_size, data_offset;
};
struct my_nsi_req_notif_ex {
    DWORD unk;
    const MY_NPI_MODULEID *module;
    UINT_PTR table;
    OVERLAPPED *ovr;
    HANDLE *handle;
};

struct my_ndis_rw {
    GUID network_guid;
    UINT admin_status;
    IF_COUNTED_STRING alias;
    IF_PHYSICAL_ADDRESS phys_addr;
    USHORT pad;
    IF_COUNTED_STRING name2;
    UINT unk;
};
struct my_ndis_dyn {
    UINT oper_status, flags, media_conn_state, unk, mtu;
    ULONG64 xmit_speed, rcv_speed, unk2[3];
    ULONG64 in_discards, in_errors, in_octets, in_ucast_pkts, in_mcast_pkts, in_bcast_pkts;
    ULONG64 out_octets, out_ucast_pkts, out_mcast_pkts, out_bcast_pkts, out_errors, out_discards;
    ULONG64 in_ucast_octs, in_mcast_octs, in_bcast_octs, out_ucast_octs, out_mcast_octs, out_bcast_octs, unk4;
};
struct my_ndis_stat {
    UINT if_index;
    IF_COUNTED_STRING descr;
    UINT type, access_type, unk, conn_type;
    GUID if_guid;
    USHORT conn_present;
    IF_PHYSICAL_ADDRESS perm_phys_addr;
    UINT flags, media_type, phys_medium_type;
};
struct my_ipv4_uni_key { NET_LUID luid; IN_ADDR addr; UINT pad; };
struct my_ip_uni_rw { UINT pref_lt, valid_lt, prefix_origin, suffix_origin, on_link_prefix, unk[2]; };
struct my_ip_uni_dyn { UINT scope_id, dad_state; };
struct my_ip_uni_stat { ULONG64 creation_time; };
struct my_ipv4_fwd_key { UINT unk; IN_ADDR prefix; BYTE prefix_len, unk2[3]; UINT unk3[3]; NET_LUID luid, luid2; IN_ADDR next_hop; UINT pad; };
struct my_ip_fwd_rw { UINT site_plen, valid_lt, pref_lt, metric, proto; BYTE lo, autoconf, publish, immortal, unk[4]; UINT unk2; };
struct my_ipv4_fwd_dyn { UINT age, unk[3]; IN_ADDR addr2; };
struct my_ip_fwd_stat { UINT origin, if_index; };
struct my_ip_cmpt_rw { UINT not_forwarding, unk, default_ttl, unk2; };
struct my_ip_cmpt_dyn { UINT num_ifs, num_routes, unk, num_addrs; };
struct my_tcp_conn_key { SOCKADDR_INET local, remote; };
struct my_tcp_conn_dyn { UINT state, unk[5]; };
struct my_tcp_conn_stat { UINT unk[3], pid; ULONGLONG create_time, mod_info; };
struct my_tcp_stats_dyn { UINT active_opens, passive_opens, attempt_fails, est_rsts, cur_est, pad; ULONGLONG in_segs, out_segs; UINT retrans_segs, out_rsts, in_errs, num_conns, unk[12]; };
struct my_tcp_stats_stat { UINT rto_algo, rto_min, rto_max, max_conns, unk; };
struct my_udp_ep_key { SOCKADDR_INET local; };
struct my_udp_ep_stat { UINT pid, unk; ULONGLONG create_time; UINT flags, unk2; ULONGLONG mod_info; };
struct my_udp_stats_dyn { ULONGLONG in_dgrams; UINT no_ports, in_errs; ULONGLONG out_dgrams; UINT num_addrs, unk[5]; };

typedef DWORD (WINAPI *pNsiAllocateAndGetTable_t)(DWORD, const MY_NPI_MODULEID *, DWORD, void **, DWORD, void **, DWORD, void **, DWORD, void **, DWORD, DWORD *, DWORD);
typedef void  (WINAPI *pNsiFreeTable_t)(void *, void *, void *, void *);
typedef DWORD (WINAPI *pNsiEnum_t)(DWORD, DWORD, const MY_NPI_MODULEID *, DWORD, void *, DWORD, void *, DWORD, void *, DWORD, void *, DWORD, DWORD *);
typedef DWORD (WINAPI *pNsiEnumEx_t)(struct my_nsi_enum_ex *);
typedef DWORD (WINAPI *pNsiGetAll_t)(DWORD, const MY_NPI_MODULEID *, DWORD, const void *, DWORD, void *, DWORD, void *, DWORD, void *, DWORD);
typedef DWORD (WINAPI *pNsiGetAllEx_t)(struct my_nsi_get_all_ex *);
typedef DWORD (WINAPI *pNsiGetParam_t)(DWORD, const MY_NPI_MODULEID *, DWORD, const void *, DWORD, UINT_PTR, void *, DWORD, DWORD);
typedef DWORD (WINAPI *pNsiGetParamEx_t)(struct my_nsi_get_param_ex *);
typedef DWORD (WINAPI *pNsiReqNotif_t)(DWORD, const MY_NPI_MODULEID *, DWORD, OVERLAPPED *, HANDLE *);
typedef DWORD (WINAPI *pNsiReqNotifEx_t)(struct my_nsi_req_notif_ex *);
typedef DWORD (WINAPI *pNsiCancelNotif_t)(OVERLAPPED *);

struct nsi_cancel_race {
    pNsiCancelNotif_t fn;
    OVERLAPPED *ov;
    HANDLE go;
    DWORD res;
};
static DWORD WINAPI nsi_cancel_thread(LPVOID arg)
{
    struct nsi_cancel_race *r = (struct nsi_cancel_race *)arg;
    WaitForSingleObject(r->go, 5000);
    r->res = r->fn(r->ov);
    return 0;
}

static void test_nsi(NET_LUID *lo_luid_out, DWORD *lo_idx_out)
{
    CHECK(GetFileAttributesW(L"C:\\Windows\\System32\\nsi.dll") != INVALID_FILE_ATTRIBUTES);
    HMODULE hnsi = LoadLibraryA("nsi.dll");
    CHECK(hnsi != NULL);
    if (!hnsi) return;

    pNsiAllocateAndGetTable_t fnAlloc = (pNsiAllocateAndGetTable_t)GetProcAddress(hnsi, "NsiAllocateAndGetTable");
    pNsiFreeTable_t fnFree            = (pNsiFreeTable_t)GetProcAddress(hnsi, "NsiFreeTable");
    pNsiEnum_t fnEnum                 = (pNsiEnum_t)GetProcAddress(hnsi, "NsiEnumerateObjectsAllParameters");
    pNsiEnumEx_t fnEnumEx             = (pNsiEnumEx_t)GetProcAddress(hnsi, "NsiEnumerateObjectsAllParametersEx");
    pNsiGetAll_t fnGetAll             = (pNsiGetAll_t)GetProcAddress(hnsi, "NsiGetAllParameters");
    pNsiGetAllEx_t fnGetAllEx         = (pNsiGetAllEx_t)GetProcAddress(hnsi, "NsiGetAllParametersEx");
    pNsiGetParam_t fnGetParam         = (pNsiGetParam_t)GetProcAddress(hnsi, "NsiGetParameter");
    pNsiGetParamEx_t fnGetParamEx     = (pNsiGetParamEx_t)GetProcAddress(hnsi, "NsiGetParameterEx");
    pNsiReqNotif_t fnReqNotif         = (pNsiReqNotif_t)GetProcAddress(hnsi, "NsiRequestChangeNotification");
    pNsiReqNotifEx_t fnReqNotifEx     = (pNsiReqNotifEx_t)GetProcAddress(hnsi, "NsiRequestChangeNotificationEx");
    pNsiCancelNotif_t fnCancelNotif   = (pNsiCancelNotif_t)GetProcAddress(hnsi, "NsiCancelChangeNotification");
    CHECK(fnAlloc && fnFree && fnEnum && fnEnumEx && fnGetAll && fnGetAllEx && fnGetParam && fnGetParamEx && fnReqNotif && fnReqNotifEx && fnCancelNotif);
    if (!fnAlloc || !fnFree || !fnEnum || !fnEnumEx || !fnGetAll || !fnGetAllEx || !fnGetParam || !fnGetParamEx || !fnReqNotif || !fnReqNotifEx || !fnCancelNotif) return;

    /* 1. NDIS interface info table vs GetIfTable2 */
    NET_LUID *luids = NULL;
    struct my_ndis_rw *rws = NULL;
    struct my_ndis_dyn *dyns = NULL;
    struct my_ndis_stat *stats = NULL;
    DWORD count = 0;
    DWORD err = fnAlloc(1, &MOD_NDIS, 0, (void **)&luids, sizeof(*luids),
                        (void **)&rws, sizeof(*rws), (void **)&dyns, sizeof(*dyns),
                        (void **)&stats, sizeof(*stats), &count, 0);
    CHECK(err == NO_ERROR && count >= 1 && luids && rws && dyns && stats);

    MIB_IF_TABLE2 *ift = NULL;
    CHECK(GetIfTable2(&ift) == NO_ERROR && ift != NULL);
    CHECK(ift->NumEntries == count);

    NET_LUID lo_luid = { 0 };
    DWORD lo_idx = 0;
    for (DWORD i = 0; i < count && i < ift->NumEntries; i++) {
        CHECK(luids[i].Value == ift->Table[i].InterfaceLuid.Value);
        CHECK(stats[i].if_index == ift->Table[i].InterfaceIndex);
        CHECK(memcmp(&stats[i].if_guid, &ift->Table[i].InterfaceGuid, sizeof(GUID)) == 0);
        CHECK(dyns[i].mtu == ift->Table[i].Mtu);
        CHECK(dyns[i].oper_status == (UINT)ift->Table[i].OperStatus);
        CHECK(rws[i].alias.Length == wcslen(ift->Table[i].Alias) * 2);
        CHECK(memcmp(rws[i].alias.String, ift->Table[i].Alias, rws[i].alias.Length) == 0);
        if (stats[i].type == IF_TYPE_SOFTWARE_LOOPBACK) {
            lo_luid = luids[i];
            lo_idx = stats[i].if_index;
        }
    }
    CHECK(lo_luid.Value != 0 && lo_idx != 0);
    *lo_luid_out = lo_luid;
    *lo_idx_out = lo_idx;

    /* Win7-sized NDIS rw compatibility (offsetof(name2) == 572) + L1 zeroing of unused/error out-pointers */
    {
        NET_LUID *k2 = NULL; void *rw2 = NULL;
        void *unused_dyn = (void *)(ULONG_PTR)0xdeadbeef;
        void *unused_stat = (void *)(ULONG_PTR)0xdeadbeef;
        DWORD c2 = 0;
        CHECK(fnAlloc(1, &MOD_NDIS, 0, (void **)&k2, sizeof(*k2), &rw2, offsetof(struct my_ndis_rw, name2),
                      &unused_dyn, 0, &unused_stat, 0, &c2, 0) == NO_ERROR && c2 == count);
        CHECK(unused_dyn == NULL && unused_stat == NULL);
        fnFree(k2, rw2, NULL, NULL);

        void *ek = (void *)(ULONG_PTR)0xdeadbeef;
        CHECK(fnAlloc(1, &MOD_BAD, 0, &ek, sizeof(NET_LUID), NULL, 0, NULL, 0, NULL, 0, &c2, 0) == ERROR_NOT_SUPPORTED);
        CHECK(ek == NULL);
    }

    /* 2. NsiGetAllParameters & NsiGetAllParametersEx */
    struct my_ndis_rw grw; struct my_ndis_dyn gdyn; struct my_ndis_stat gstat;
    memset(&grw, 0xCC, sizeof grw); memset(&gdyn, 0xCC, sizeof gdyn); memset(&gstat, 0xCC, sizeof gstat);
    CHECK(fnGetAll(1, &MOD_NDIS, 0, &lo_luid, sizeof lo_luid, &grw, sizeof grw, &gdyn, sizeof gdyn, &gstat, sizeof gstat) == NO_ERROR);
    CHECK(gstat.if_index == lo_idx && gstat.type == IF_TYPE_SOFTWARE_LOOPBACK);

    struct my_nsi_get_all_ex gex = { 0 };
    gex.module = &MOD_NDIS; gex.table = 0; gex.first_arg = 1;
    gex.key = &lo_luid; gex.key_size = sizeof lo_luid;
    gex.static_data = &gstat; gex.static_size = sizeof gstat;
    memset(&gstat, 0, sizeof gstat);
    CHECK(fnGetAllEx(&gex) == NO_ERROR && gstat.if_index == lo_idx);

    NET_LUID bad_luid = { 0xdeadbeefULL };
    CHECK(fnGetAll(1, &MOD_NDIS, 0, &bad_luid, sizeof bad_luid, NULL, 0, NULL, 0, &gstat, sizeof gstat) == ERROR_FILE_NOT_FOUND);

    /* 3. NsiGetParameter & NsiGetParameterEx (alias, if_index, if_guid, index->LUID) */
    IF_COUNTED_STRING alias = { 0 };
    CHECK(fnGetParam(1, &MOD_NDIS, 0, &lo_luid, sizeof lo_luid, 0, &alias, sizeof alias, offsetof(struct my_ndis_rw, alias)) == NO_ERROR);
    CHECK(alias.Length > 0);

    UINT got_idx = 0;
    CHECK(fnGetParam(1, &MOD_NDIS, 0, &lo_luid, sizeof lo_luid, 2, &got_idx, sizeof got_idx, offsetof(struct my_ndis_stat, if_index)) == NO_ERROR);
    CHECK(got_idx == lo_idx);

    NET_LUID conv_luid = { 0 };
    struct my_nsi_get_param_ex pex = { 0 };
    pex.module = &MOD_NDIS; pex.table = 2 /* INDEX_LUID */; pex.first_arg = 1;
    pex.key = &lo_idx; pex.key_size = sizeof lo_idx;
    pex.param_type = 2; pex.data = &conv_luid; pex.data_size = sizeof conv_luid; pex.data_offset = 0;
    CHECK(fnGetParamEx(&pex) == NO_ERROR && conv_luid.Value == lo_luid.Value);

    NET_LUID iphlp_luid = { 0 };
    CHECK(ConvertInterfaceIndexToLuid(lo_idx, &iphlp_luid) == NO_ERROR && iphlp_luid.Value == lo_luid.Value);

    /* Bounds & overflow validation on NsiGetParameter (including x64 upper-32-bit param_type truncation check) */
    CHECK(fnGetParam(1, &MOD_NDIS, 0, &lo_luid, sizeof lo_luid, 2, &got_idx, 4, 0xFFFFFFFCu) == ERROR_INVALID_PARAMETER);
    CHECK(fnGetParam(1, &MOD_NDIS, 0, &lo_luid, sizeof lo_luid, 9, &got_idx, 4, 0) == ERROR_INVALID_PARAMETER);
    CHECK(fnGetParam(1, &MOD_BAD, 0, &lo_luid, sizeof lo_luid, 2, &got_idx, 4, 0) == ERROR_NOT_SUPPORTED);
#ifdef _WIN64
    {
        struct my_nsi_get_param_ex bad_pex = pex;
        bad_pex.param_type = (UINT_PTR)0x100000000ULL;
        CHECK(fnGetParamEx(&bad_pex) == ERROR_INVALID_PARAMETER);
    }
#endif

    /* 4. NsiEnumerateObjectsAllParameters & Ex (count-only, unconditional ERROR_MORE_DATA, full) */
    DWORD ecnt = 0;
    CHECK(fnEnum(1, 1, &MOD_NDIS, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, &ecnt) == NO_ERROR && ecnt == count);
    {
        NET_LUID *ek = (NET_LUID *)calloc(count, sizeof(*ek));
        DWORD small = count > 1 ? count - 1 : 0;
        CHECK(fnEnum(1, 1, &MOD_NDIS, 0, ek, sizeof(*ek), NULL, 0, NULL, 0, NULL, 0, &small) == ERROR_MORE_DATA);
        CHECK(small == (count > 1 ? count - 1 : 0));
        if (small > 0) CHECK(ek[0].Value == luids[0].Value);
        struct my_nsi_enum_ex eex = { 0 };
        eex.module = &MOD_NDIS; eex.table = 0; eex.first_arg = 1; eex.second_arg = 1;
        eex.key_data = ek; eex.key_size = sizeof(*ek); eex.count = count;
        CHECK(fnEnumEx(&eex) == NO_ERROR && eex.count == count && ek[count - 1].Value == luids[count - 1].Value);
        free(ek);
    }
    CHECK(fnEnum(1, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, &ecnt) == ERROR_INVALID_PARAMETER);
    CHECK(fnEnum(1, 0, &MOD_NDIS, 0, NULL, sizeof(NET_LUID), NULL, 0, NULL, 0, NULL, 0, &ecnt) == ERROR_INVALID_PARAMETER);

    fnFree(luids, rws, dyns, stats);
    fnFree(NULL, NULL, NULL, NULL);
    FreeMibTable(ift);

    /* 5. IPv4 unicast, forward, interface, compartment, stats */
    {
        struct my_ipv4_uni_key *uk = NULL; struct my_ip_uni_rw *urw = NULL;
        struct my_ip_uni_dyn *udyn = NULL; struct my_ip_uni_stat *ustat = NULL;
        DWORD ucnt = 0;
        CHECK(fnAlloc(1, &MOD_IPV4, 10, (void **)&uk, sizeof(*uk), (void **)&urw, sizeof(*urw),
                      (void **)&udyn, sizeof(*udyn), (void **)&ustat, sizeof(*ustat), &ucnt, 0) == NO_ERROR && ucnt >= 1);
        int found_lo = 0;
        for (DWORD i = 0; i < ucnt; i++) {
            if (uk[i].luid.Value == lo_luid.Value && uk[i].addr.s_addr == htonl(INADDR_LOOPBACK)) {
                found_lo = 1;
                CHECK(urw[i].on_link_prefix == 8 && udyn[i].dad_state == 4);
            }
        }
        CHECK(found_lo == 1);
        struct my_ipv4_uni_key qk = { 0 };
        qk.luid = lo_luid; qk.addr.s_addr = htonl(INADDR_LOOPBACK);
        struct my_ip_uni_rw qrw = { 0 };
        CHECK(fnGetAll(1, &MOD_IPV4, 10, &qk, sizeof qk, &qrw, sizeof qrw, NULL, 0, NULL, 0) == NO_ERROR && qrw.on_link_prefix == 8);
        fnFree(uk, urw, udyn, ustat);

        struct my_ipv4_fwd_key *fk = NULL; struct my_ip_fwd_rw *frw = NULL;
        struct my_ipv4_fwd_dyn *fdyn = NULL; struct my_ip_fwd_stat *fstat = NULL;
        DWORD fcnt = 0;
        CHECK(fnAlloc(1, &MOD_IPV4, 16, (void **)&fk, sizeof(*fk), (void **)&frw, sizeof(*frw),
                      (void **)&fdyn, sizeof(*fdyn), (void **)&fstat, sizeof(*fstat), &fcnt, 0) == NO_ERROR && fcnt >= 1);
        fnFree(fk, frw, fdyn, fstat);

        UINT cmpt = 1;
        struct my_ip_cmpt_rw crw = { 0 }; struct my_ip_cmpt_dyn cdyn = { 0 };
        CHECK(fnGetAll(1, &MOD_IPV4, 2, &cmpt, sizeof cmpt, &crw, sizeof crw, &cdyn, sizeof cdyn, NULL, 0) == NO_ERROR);
        CHECK(cdyn.num_ifs >= 1 && cdyn.num_addrs >= 1 && crw.default_ttl > 0);

        /* NSI_IP_INTERFACE_TABLE (7) & NSI_IP_IPSTATS_TABLE (6) */
        NET_LUID *ipif_k = NULL; DWORD ipif_cnt = 0;
        CHECK(fnAlloc(1, &MOD_IPV4, 7 /* INTERFACE */, (void **)&ipif_k, sizeof(*ipif_k),
                      NULL, 0, NULL, 0, NULL, 0, &ipif_cnt, 0) == NO_ERROR && ipif_cnt >= 1);
        int saw_ipif_lo = 0;
        for (DWORD i = 0; i < ipif_cnt; i++) if (ipif_k[i].Value == lo_luid.Value) saw_ipif_lo = 1;
        CHECK(saw_ipif_lo == 1);
        fnFree(ipif_k, NULL, NULL, NULL);

        BYTE ipst_dyn[216] = { 0 }; UINT ipst_stat = 0;
        CHECK(fnGetAll(1, &MOD_IPV4, 6 /* IPSTATS */, NULL, 0, NULL, 0, ipst_dyn, sizeof ipst_dyn, &ipst_stat, sizeof ipst_stat) == NO_ERROR);
    }

    /* 6. TCP listener, TCP ESTAB (all non-LISTEN), & UDP endpoint tables + stats */
    {
        SOCKET ts = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in ta = { 0 }; int tal = sizeof ta;
        ta.sin_family = AF_INET; ta.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(ts != INVALID_SOCKET && !bind(ts, (struct sockaddr *)&ta, sizeof ta) && !listen(ts, 1) && !getsockname(ts, (struct sockaddr *)&ta, &tal));

        SOCKET tc = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(tc != INVALID_SOCKET && !connect(tc, (struct sockaddr *)&ta, sizeof ta));
        SOCKET ta_s = accept(ts, NULL, NULL);
        CHECK(ta_s != INVALID_SOCKET);
        struct sockaddr_in ca = { 0 }; int cal = sizeof ca;
        CHECK(!getsockname(tc, (struct sockaddr *)&ca, &cal));

        SOCKET us = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in ua = { 0 }; int ual = sizeof ua;
        ua.sin_family = AF_INET; ua.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(us != INVALID_SOCKET && !bind(us, (struct sockaddr *)&ua, sizeof ua) && !getsockname(us, (struct sockaddr *)&ua, &ual));

        DWORD pid = GetCurrentProcessId();
        struct my_tcp_conn_key *tk = NULL; struct my_tcp_conn_dyn *td = NULL; struct my_tcp_conn_stat *tst = NULL;
        DWORD tcnt = 0;
        CHECK(fnAlloc(1, &MOD_TCP, 5 /* LISTEN */, (void **)&tk, sizeof(*tk), NULL, 0,
                      (void **)&td, sizeof(*td), (void **)&tst, sizeof(*tst), &tcnt, 0) == NO_ERROR);
        int found_t = 0;
        for (DWORD i = 0; i < tcnt; i++) {
            if (tk[i].local.si_family == AF_INET && tk[i].local.Ipv4.sin_port == ta.sin_port &&
                tk[i].local.Ipv4.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && tst[i].pid == pid && td[i].state == MIB_TCP_STATE_LISTEN)
                found_t++;
        }
        CHECK(found_t == 1);
        fnFree(tk, NULL, td, tst);

        /* NSI_TCP_ESTAB_TABLE (4): includes all non-LISTEN connections, excludes LISTEN */
        tk = NULL; td = NULL; tst = NULL; tcnt = 0;
        CHECK(fnAlloc(1, &MOD_TCP, 4 /* ESTAB */, (void **)&tk, sizeof(*tk), NULL, 0,
                      (void **)&td, sizeof(*td), (void **)&tst, sizeof(*tst), &tcnt, 0) == NO_ERROR);
        int found_estab = 0, saw_listen_in_estab = 0;
        for (DWORD i = 0; i < tcnt; i++) {
            if (td[i].state == MIB_TCP_STATE_LISTEN) saw_listen_in_estab = 1;
            if (tk[i].local.si_family == AF_INET && tk[i].local.Ipv4.sin_port == ca.sin_port &&
                tk[i].remote.Ipv4.sin_port == ta.sin_port && tst[i].pid == pid)
                found_estab++;
        }
        CHECK(found_estab == 1 && saw_listen_in_estab == 0);
        fnFree(tk, NULL, td, tst);

        struct my_udp_ep_key *uk = NULL; struct my_udp_ep_stat *ust = NULL; DWORD ucnt = 0;
        CHECK(fnAlloc(1, &MOD_UDP, 1 /* ENDPOINT */, (void **)&uk, sizeof(*uk), NULL, 0, NULL, 0,
                      (void **)&ust, sizeof(*ust), &ucnt, 0) == NO_ERROR);
        int found_u = 0;
        for (DWORD i = 0; i < ucnt; i++) {
            if (uk[i].local.si_family == AF_INET && uk[i].local.Ipv4.sin_port == ua.sin_port &&
                uk[i].local.Ipv4.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && ust[i].pid == pid)
                found_u++;
        }
        CHECK(found_u == 1);
        fnFree(uk, NULL, NULL, ust);

        USHORT af4 = AF_INET;
        struct my_tcp_stats_dyn tsd = { 0 }; struct my_tcp_stats_stat tss = { 0 };
        CHECK(fnGetAll(1, &MOD_TCP, 0, &af4, sizeof af4, NULL, 0, &tsd, sizeof tsd, &tss, sizeof tss) == NO_ERROR && tsd.num_conns >= 1);
        struct my_udp_stats_dyn usd = { 0 };
        CHECK(fnGetAll(1, &MOD_UDP, 0, &af4, sizeof af4, NULL, 0, &usd, sizeof usd, NULL, 0) == NO_ERROR && usd.num_addrs >= 1);

        closesocket(ta_s); closesocket(tc); closesocket(ts); closesocket(us);
    }

    /* 7. NsiRequestChangeNotification(Ex) + NsiCancelChangeNotification (validation, dup reject, concurrent cancel) */
    {
        OVERLAPPED ov = { 0 };
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE nh = NULL;
        CHECK(fnReqNotif(0, &MOD_IPV4, 99999, &ov, &nh) == ERROR_INVALID_PARAMETER);
        CHECK(fnReqNotif(0, &MOD_IPV4, 10, &ov, &nh) == ERROR_IO_PENDING);
        CHECK(nh != NULL && ov.Internal == 0x103);
        /* Duplicate OVERLAPPED registration must fail */
        CHECK(fnReqNotif(0, &MOD_IPV4, 10, &ov, &nh) == ERROR_INVALID_PARAMETER);
        CHECK(fnCancelNotif(&ov) == NO_ERROR);
        CHECK(WaitForSingleObject(ov.hEvent, 1000) == WAIT_OBJECT_0);
        CHECK(ov.Internal == (ULONG_PTR)0xC0000120u);
        CHECK(fnCancelNotif(&ov) == ERROR_NOT_FOUND);
        CHECK(fnCancelNotif(NULL) == ERROR_NOT_FOUND);

        ResetEvent(ov.hEvent);
        struct my_nsi_req_notif_ex nex = { 0, &MOD_IPV6, 10, &ov, &nh };
        CHECK(fnReqNotifEx(&nex) == ERROR_IO_PENDING);
        CHECK(fnCancelNotif(&ov) == NO_ERROR);
        struct my_nsi_req_notif_ex bad_nex = { 0, &MOD_IPV6, 99999, &ov, &nh };
        CHECK(fnReqNotifEx(&bad_nex) == ERROR_INVALID_PARAMETER);
        CHECK(fnReqNotifEx(NULL) == ERROR_INVALID_PARAMETER);

        /* Concurrent cancel race: two threads cancel the same OVERLAPPED; exactly one wins */
        HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL);
        for (int iter = 0; iter < 8; iter++) {
            ResetEvent(ov.hEvent);
            ResetEvent(go);
            CHECK(fnReqNotif(0, &MOD_IPV4, 10, &ov, &nh) == ERROR_IO_PENDING);
            struct nsi_cancel_race r1 = { fnCancelNotif, &ov, go, 999 };
            struct nsi_cancel_race r2 = { fnCancelNotif, &ov, go, 999 };
            HANDLE t1 = CreateThread(NULL, 0, nsi_cancel_thread, &r1, 0, NULL);
            HANDLE t2 = CreateThread(NULL, 0, nsi_cancel_thread, &r2, 0, NULL);
            SetEvent(go);
            WaitForSingleObject(t1, 5000);
            WaitForSingleObject(t2, 5000);
            CloseHandle(t1); CloseHandle(t2);
            CHECK((r1.res == NO_ERROR && r2.res == ERROR_NOT_FOUND) || (r1.res == ERROR_NOT_FOUND && r2.res == NO_ERROR));
            CHECK(ov.Internal == (ULONG_PTR)0xC0000120u);
        }
        CloseHandle(go);
        CloseHandle(ov.hEvent);
    }

    /* 8. Direct \\.\Nsi device IOCTLs (IOCTL_NSI_ENUMERATE_OBJECTS_ALL_PARAMETERS / GET_ALL_PARAMETERS / NtDeviceIoControlFile) */
    {
        HANDLE hdev = CreateFileW(L"\\\\.\\Nsi", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hdev != INVALID_HANDLE_VALUE);
        if (hdev != INVALID_HANDLE_VALUE) {
            struct my_nsi_enum_ex ex = { 0 };
            ex.module = &MOD_NDIS;
            ex.table = 0;
            ex.first_arg = 1;
            DWORD bytes = 0;
            CHECK(DeviceIoControl(hdev, 0x0012001Bu, &ex, sizeof ex, &ex, sizeof ex, &bytes, NULL));
            CHECK(bytes == sizeof ex && ex.count >= 1);
            /* 0x0012000F (IOCTL_NSI_GET_ALL_PARAMETERS) with in != out */
            struct my_nsi_get_all_ex ga_in = { 0 }, ga_out = { 0 };
            USHORT af4 = AF_INET;
            struct my_udp_stats_dyn usd = { 0 };
            ga_in.module = &MOD_UDP;
            ga_in.table = 0;
            ga_in.first_arg = 1;
            ga_in.key = &af4;
            ga_in.key_size = sizeof af4;
            ga_in.dynamic_data = &usd;
            ga_in.dynamic_size = sizeof usd;
            CHECK(DeviceIoControl(hdev, 0x0012000Fu, &ga_in, sizeof ga_in, &ga_out, sizeof ga_out, &bytes, NULL));
            CHECK(bytes == sizeof ga_out);
            /* Valid in + undersized out must fail with ERROR_INVALID_PARAMETER */
            char small_out[8] = { 0 };
            SetLastError(0);
            CHECK(!DeviceIoControl(hdev, 0x0012001Bu, &ex, sizeof ex, small_out, sizeof small_out, &bytes, NULL));
            CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
            /* Unsupported IOCTL fails with ERROR_INVALID_FUNCTION */
            SetLastError(0);
            CHECK(!DeviceIoControl(hdev, 0x001200FFu, &ex, sizeof ex, &ex, sizeof ex, &bytes, NULL));
            CHECK(GetLastError() == ERROR_INVALID_FUNCTION);
            /* Wine nsiproxy IOCTLs (Wine's nsi.dll and Proton-aware anti-cheats send them; regression: THE FINALS got
             * ERROR_INVALID_FUNCTION for 0x121000 where Proton answers) */
            {
                struct { MY_NPI_MODULEID module; UINT first_arg, second_arg, table, key_size, rw_size, dyn_size, stat_size, count; } ea;
                CHECK(sizeof ea == 56);
                memset(&ea, 0, sizeof ea);
                ea.module = MOD_NDIS; ea.first_arg = 1;
                UINT n = 0xdead;
                CHECK(DeviceIoControl(hdev, 0x00121000u, &ea, sizeof ea, &n, sizeof n, &bytes, NULL));   /* count query */
                CHECK(bytes == sizeof n && n == count);
                BYTE buf[4 + 64 * 8];
                ea.key_size = sizeof(NET_LUID); ea.count = n < 64 ? n : 64;
                CHECK(DeviceIoControl(hdev, 0x00121000u, &ea, sizeof ea, buf, 4 + ea.count * 8, &bytes, NULL));
                UINT got = 0; memcpy(&got, buf, 4);
                CHECK(bytes == 4 + ea.count * 8 && got == ea.count);
                BOOL found = FALSE;
                for (UINT i = 0; i < got; i++) found |= !memcmp(buf + 4 + i * 8, &lo_luid, 8);
                CHECK(found);
                ea.count = 0;   /* wants keys, room for none: ERROR_MORE_DATA, count left as asked */
                SetLastError(0); memset(buf, 0xcc, 4);
                CHECK(!DeviceIoControl(hdev, 0x00121000u, &ea, sizeof ea, buf, 4, &bytes, NULL));
                memcpy(&got, buf, 4);
                CHECK(GetLastError() == ERROR_MORE_DATA && bytes == 4 && got == 0);
                ea.count = 1;   /* output smaller than count rows */
                SetLastError(0);
                CHECK(!DeviceIoControl(hdev, 0x00121000u, &ea, sizeof ea, buf, 4, &bytes, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
                ea.count = ea.key_size = ea.rw_size = ea.dyn_size = ea.stat_size = 0xFFFFFFFFu;   /* rows * count overflows 64 bits */
                SetLastError(0);
                CHECK(!DeviceIoControl(hdev, 0x00121000u, &ea, sizeof ea, buf, sizeof buf, &bytes, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
                ea.count = ea.key_size = ea.rw_size = ea.dyn_size = ea.stat_size = 0;
                SetLastError(0);   /* request size must be exact */
                CHECK(!DeviceIoControl(hdev, 0x00121000u, &ea, sizeof ea - 4, &n, sizeof n, &bytes, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
                ea.module = MOD_BAD;
                SetLastError(0);
                CHECK(!DeviceIoControl(hdev, 0x00121000u, &ea, sizeof ea, &n, sizeof n, &bytes, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
                ea.module = MOD_NDIS;
                SetLastError(0);
                CHECK(!DeviceIoControl(hdev, 0x00121000u, &ea, sizeof ea, (void *)1, sizeof n, &bytes, NULL) && GetLastError() == ERROR_NOACCESS);

                /* GET_ALL_PARAMETERS: header, then key; reply rw | dynamic | static */
                struct { MY_NPI_MODULEID module; UINT first_arg, table, key_size, rw_size, dyn_size, stat_size; USHORT key; } ga;
                CHECK(offsetof(__typeof__(ga), key) == 48);
                memset(&ga, 0, sizeof ga);
                ga.module = MOD_UDP; ga.first_arg = 1; ga.key_size = sizeof(USHORT); ga.key = AF_INET;
                ga.dyn_size = sizeof(struct my_udp_stats_dyn);
                struct my_udp_stats_dyn gd;
                CHECK(DeviceIoControl(hdev, 0x00121004u, &ga, 48 + 2, &gd, sizeof gd, &bytes, NULL) && bytes == sizeof gd);
                SetLastError(0);   /* key runs past the request */
                CHECK(!DeviceIoControl(hdev, 0x00121004u, &ga, 48 + 1, &gd, sizeof gd, &bytes, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
                SetLastError(0);   /* reply buffer too small */
                CHECK(!DeviceIoControl(hdev, 0x00121004u, &ga, 48 + 2, &gd, sizeof gd - 1, &bytes, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);

                /* GET_PARAMETER: the loopback's if_index (static) by its LUID */
                struct { MY_NPI_MODULEID module; UINT first_arg, table, key_size, param_type, data_offset; NET_LUID key; } gp;
                BYTE gpb[44 + 8];
                memset(&gp, 0, sizeof gp);
                gp.module = MOD_NDIS; gp.first_arg = 1; gp.key_size = 8; gp.param_type = 2;
                gp.data_offset = offsetof(struct my_ndis_stat, if_index);
                memcpy(gpb, &gp, 44); memcpy(gpb + 44, &lo_luid, 8);   /* key right after the 44-byte header */
                UINT idx = 0;
                CHECK(DeviceIoControl(hdev, 0x00121008u, gpb, sizeof gpb, &idx, sizeof idx, &bytes, NULL) && bytes == sizeof idx && idx == lo_idx);
                SetLastError(0);
                CHECK(!DeviceIoControl(hdev, 0x00121008u, gpb, 43, &idx, sizeof idx, &bytes, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
                SetLastError(0);   /* no reply buffer */
                CHECK(!DeviceIoControl(hdev, 0x00121008u, gpb, sizeof gpb, NULL, sizeof idx, &bytes, NULL) && GetLastError() == ERROR_NOACCESS);
            }
            /* NtDeviceIoControlFile signals event and preserves Win32 LastError */
            typedef LONG (WINAPI *pNtDevIoctl_t)(HANDLE, HANDLE, void *, void *, void *, ULONG, void *, ULONG, void *, ULONG);
            pNtDevIoctl_t pNtIoctl = (pNtDevIoctl_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDeviceIoControlFile");
            CHECK(pNtIoctl != NULL);
            if (pNtIoctl) {
                HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                struct { ULONG_PTR status; ULONG_PTR info; } iosb = { 0xdead, 0 };
                struct my_nsi_enum_ex nt_ex = { 0 };
                nt_ex.module = &MOD_NDIS; nt_ex.table = 0; nt_ex.first_arg = 1;
                SetLastError(0x13579u);
                LONG nst = pNtIoctl(hdev, ev, NULL, NULL, &iosb, 0x0012001Bu, &nt_ex, sizeof nt_ex, &nt_ex, sizeof nt_ex);
                CHECK(nst == 0 && iosb.status == 0 && iosb.info == sizeof nt_ex && nt_ex.count >= 1);
                CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
                CHECK(GetLastError() == 0x13579u);
                /* Wine nsiproxy count query at the NT level: STATUS_SUCCESS, Information = output length */
                struct { MY_NPI_MODULEID module; UINT args[8]; } wea = { MOD_NDIS, { 1 } };
                UINT wn = 0;
                iosb.status = 0xdead; iosb.info = 0;
                CHECK(pNtIoctl(hdev, NULL, NULL, NULL, &iosb, 0x00121000u, &wea, sizeof wea, &wn, sizeof wn) == 0);
                CHECK(iosb.status == 0 && iosb.info == sizeof wn && wn >= 1);
                CloseHandle(ev);
            }
            CloseHandle(hdev);
        }
    }

    FreeLibrary(hnsi);
}

static void test_iphlpapi_netio(NET_LUID lo_luid, DWORD lo_idx)
{
    /* 1. ConvertIpv4MaskToLength */
    for (ULONG len = 0; len <= 32; len++) {
        ULONG mask = 0; UINT8 out = 99;
        CHECK(ConvertLengthToIpv4Mask(len, &mask) == NO_ERROR);
        CHECK(ConvertIpv4MaskToLength(mask, &out) == NO_ERROR && out == len);
    }
    UINT8 bad_len = 0;
    CHECK(ConvertIpv4MaskToLength(htonl(0xFF00FF00u), &bad_len) == ERROR_INVALID_PARAMETER);
    CHECK(ConvertIpv4MaskToLength(htonl(0x00000001u), &bad_len) == ERROR_INVALID_PARAMETER);
    CHECK(ConvertIpv4MaskToLength(htonl(0x7FFFFFFFu), &bad_len) == ERROR_INVALID_PARAMETER);
    CHECK(ConvertIpv4MaskToLength(htonl(0x80000001u), &bad_len) == ERROR_INVALID_PARAMETER);
    CHECK(ConvertIpv4MaskToLength(0xFFFFFFFFu, NULL) == ERROR_INVALID_PARAMETER);

    /* 2. InitializeIpForwardEntry / InitializeIpInterfaceEntry / InitializeUnicastIpAddressEntry (exact Windows defaults) */
    {
        MIB_IPFORWARD_ROW2 fwd; memset(&fwd, 0xAA, sizeof fwd);
        InitializeIpForwardEntry(&fwd);
        CHECK(fwd.InterfaceLuid.Value == 0 && fwd.InterfaceIndex == 0);
        CHECK(fwd.SitePrefixLength == 0xFF);
        CHECK(fwd.ValidLifetime == 0xFFFFFFFFu && fwd.PreferredLifetime == 0xFFFFFFFFu);
        CHECK(fwd.Metric == 0xFFFFFFFFu && fwd.Protocol == (NL_ROUTE_PROTOCOL)-1);
        CHECK(fwd.Loopback == TRUE && fwd.AutoconfigureAddress == TRUE && fwd.Publish == TRUE && fwd.Immortal == TRUE);
        CHECK(fwd.Age == 0 && fwd.Origin == NlroManual);
        InitializeIpForwardEntry(NULL);

        MIB_IPINTERFACE_ROW ipif; memset(&ipif, 0xAA, sizeof ipif);
        InitializeIpInterfaceEntry(&ipif);
        CHECK(ipif.Family == AF_UNSPEC && ipif.InterfaceLuid.Value == 0 && ipif.InterfaceIndex == 0);
        CHECK(ipif.MaxReassemblySize == 0xFFFFFFFFu && ipif.InterfaceIdentifier == ~0ULL);
        CHECK(ipif.RouterDiscoveryBehavior == RouterDiscoveryUnchanged);
        CHECK(ipif.LinkLocalAddressBehavior == LinkLocalUnchanged);
        CHECK(ipif.Metric == 0xFFFFFFFFu && ipif.NlMtu == 0xFFFFFFFFu && ipif.ZoneIndices[0] == 0xFFFFFFFFu);
        CHECK(ipif.Connected == FALSE);
        InitializeIpInterfaceEntry(NULL);

        MIB_UNICASTIPADDRESS_ROW uni; memset(&uni, 0xAA, sizeof uni);
        InitializeUnicastIpAddressEntry(&uni);
        CHECK(uni.PrefixOrigin == IpPrefixOriginUnchanged && uni.SuffixOrigin == IpSuffixOriginUnchanged);
        CHECK(uni.ValidLifetime == 0xFFFFFFFFu && uni.PreferredLifetime == 0xFFFFFFFFu);
        CHECK(uni.OnLinkPrefixLength == 0xFF && uni.SkipAsSource == FALSE && uni.DadState == IpDadStateInvalid);
        InitializeUnicastIpAddressEntry(NULL);
    }

    /* 3. GetAdaptersInfo & GetAdaptersAddresses ADDR_NODE i386/x64 ABI size regression checks */
    {
        CHECK(sizeof(IP_ADAPTER_DNS_SERVER_ADDRESS) == (sizeof(void *) == 8 ? 32 : 24));
        CHECK(sizeof(IP_ADAPTER_GATEWAY_ADDRESS_LH) == (sizeof(void *) == 8 ? 32 : 24));
        ULONG asz = 0;
        CHECK(GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX, NULL, NULL, &asz) == ERROR_BUFFER_OVERFLOW && asz > 0);
        IP_ADAPTER_ADDRESSES *aa = (IP_ADAPTER_ADDRESSES *)malloc(asz);
        CHECK(GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX, NULL, aa, &asz) == NO_ERROR);
        for (IP_ADAPTER_ADDRESSES *a = aa; a; a = a->Next) {
            for (IP_ADAPTER_DNS_SERVER_ADDRESS *d = a->FirstDnsServerAddress; d; d = d->Next)
                CHECK(d->Length == sizeof(IP_ADAPTER_DNS_SERVER_ADDRESS));
            for (IP_ADAPTER_GATEWAY_ADDRESS_LH *g = a->FirstGatewayAddress; g; g = g->Next)
                CHECK(g->Length == sizeof(IP_ADAPTER_GATEWAY_ADDRESS_LH));
            for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u; u = u->Next)
                CHECK(u->Length == sizeof(IP_ADAPTER_UNICAST_ADDRESS));
        }
        free(aa);

        ULONG sz = 0;
        DWORD r = GetAdaptersInfo(NULL, &sz);
        if (r == ERROR_BUFFER_OVERFLOW) {
            CHECK(sz >= sizeof(IP_ADAPTER_INFO));
            IP_ADAPTER_INFO *ai = (IP_ADAPTER_INFO *)malloc(sz);
            CHECK(GetAdaptersInfo(ai, &sz) == NO_ERROR);
            free(ai);
        } else {
            CHECK(r == ERROR_NO_DATA);
        }
    }

    /* 4. GetIpForwardEntry2 */
    {
        MIB_IPFORWARD_TABLE2 *ft = NULL;
        CHECK(GetIpForwardTable2(AF_INET, &ft) == NO_ERROR && ft && ft->NumEntries >= 1);
        MIB_IPFORWARD_ROW2 q = { 0 };
        q.InterfaceLuid = ft->Table[0].InterfaceLuid;
        q.DestinationPrefix = ft->Table[0].DestinationPrefix;
        q.NextHop = ft->Table[0].NextHop;
        CHECK(GetIpForwardEntry2(&q) == NO_ERROR);
        CHECK(q.InterfaceIndex == ft->Table[0].InterfaceIndex && q.Protocol == ft->Table[0].Protocol);
        FreeMibTable(ft);

        MIB_IPFORWARD_ROW2 bad = { 0 };
        bad.InterfaceLuid = lo_luid;
        bad.DestinationPrefix.Prefix.si_family = AF_INET;
        bad.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = htonl(0xC6336401u); /* 198.51.100.1 */
        bad.DestinationPrefix.PrefixLength = 32;
        CHECK(GetIpForwardEntry2(&bad) == ERROR_NOT_FOUND);
        bad.InterfaceLuid.Value = 0; bad.InterfaceIndex = 0;
        CHECK(GetIpForwardEntry2(&bad) == ERROR_INVALID_PARAMETER);
        CHECK(GetIpForwardEntry2(NULL) == ERROR_INVALID_PARAMETER);
    }

    /* 5. GetIpNetEntry2 & GetAnycastIpAddressEntry */
    {
        MIB_IPNET_TABLE2 *nt = NULL;
        CHECK(GetIpNetTable2(AF_UNSPEC, &nt) == NO_ERROR && nt != NULL);
        if (nt->NumEntries > 0) {
            MIB_IPNET_ROW2 q = { 0 };
            q.InterfaceLuid = nt->Table[0].InterfaceLuid;
            q.Address = nt->Table[0].Address;
            CHECK(GetIpNetEntry2(&q) == NO_ERROR && q.InterfaceIndex == nt->Table[0].InterfaceIndex);
        }
        FreeMibTable(nt);
        MIB_IPNET_ROW2 badn = { 0 };
        badn.InterfaceLuid = lo_luid; badn.Address.si_family = AF_INET;
        badn.Address.Ipv4.sin_addr.s_addr = htonl(0xC00002FEu);
        CHECK(GetIpNetEntry2(&badn) == ERROR_NOT_FOUND);
        badn.InterfaceLuid.Value = 0; badn.InterfaceIndex = 0;
        CHECK(GetIpNetEntry2(&badn) == ERROR_INVALID_PARAMETER);
        CHECK(GetIpNetEntry2(NULL) == ERROR_INVALID_PARAMETER);

        MIB_ANYCASTIPADDRESS_ROW any = { 0 };
        any.InterfaceLuid = lo_luid; any.Address.si_family = AF_INET;
        any.Address.Ipv4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(GetAnycastIpAddressEntry(&any) == ERROR_NOT_FOUND);
        any.InterfaceLuid.Value = 0; any.InterfaceIndex = 0;
        CHECK(GetAnycastIpAddressEntry(&any) == ERROR_INVALID_PARAMETER);
        CHECK(GetAnycastIpAddressEntry(NULL) == ERROR_INVALID_PARAMETER);
    }

    /* 6. GetIpPathTable & GetIpPathEntry */
    {
        MIB_IPPATH_TABLE *pt = NULL;
        CHECK(GetIpPathTable(AF_INET, &pt) == NO_ERROR && pt && pt->NumEntries >= 1);
        FreeMibTable(pt);
        CHECK(GetIpPathTable(AF_INET, NULL) == ERROR_INVALID_PARAMETER);

        MIB_IPPATH_ROW pr = { 0 };
        pr.Destination.si_family = AF_INET;
        pr.Destination.Ipv4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(GetIpPathEntry(&pr) == NO_ERROR);
        CHECK(pr.InterfaceIndex == lo_idx && pr.InterfaceLuid.Value == lo_luid.Value);
        CHECK(pr.PathMtu > 0 && pr.IsReachable == TRUE && pr.Source.Ipv4.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
        CHECK(GetIpPathEntry(NULL) == ERROR_INVALID_PARAMETER);
    }

    /* 7. GetIfStackTable & GetInvertedIfStackTable */
    {
        MIB_IFSTACK_TABLE *st = NULL; MIB_INVERTEDIFSTACK_TABLE *ist = NULL;
        CHECK(GetIfStackTable(&st) == NO_ERROR && st && st->NumEntries >= 2);
        CHECK(GetInvertedIfStackTable(&ist) == NO_ERROR && ist && ist->NumEntries == st->NumEntries);
        int saw_s = 0, saw_i = 0;
        for (ULONG i = 0; i < st->NumEntries; i++)
            if (st->Table[i].HigherLayerInterfaceIndex == lo_idx || st->Table[i].LowerLayerInterfaceIndex == lo_idx) saw_s = 1;
        for (ULONG i = 0; i < ist->NumEntries; i++)
            if (ist->Table[i].HigherLayerInterfaceIndex == lo_idx || ist->Table[i].LowerLayerInterfaceIndex == lo_idx) saw_i = 1;
        CHECK(saw_s && saw_i);
        FreeMibTable(st); FreeMibTable(ist);
        CHECK(GetIfStackTable(NULL) == ERROR_INVALID_PARAMETER);
        CHECK(GetInvertedIfStackTable(NULL) == ERROR_INVALID_PARAMETER);
    }

    /* 8. GetMulticastIpAddressTable & GetMulticastIpAddressEntry */
    {
        MIB_MULTICASTIPADDRESS_TABLE *mt = NULL;
        CHECK(GetMulticastIpAddressTable(AF_UNSPEC, &mt) == NO_ERROR && mt != NULL);
        if (mt->NumEntries > 0) {
            MIB_MULTICASTIPADDRESS_ROW q = { 0 };
            q.InterfaceLuid = mt->Table[0].InterfaceLuid;
            q.Address = mt->Table[0].Address;
            CHECK(GetMulticastIpAddressEntry(&q) == NO_ERROR && q.InterfaceIndex == mt->Table[0].InterfaceIndex);
        }
        FreeMibTable(mt);
        MIB_MULTICASTIPADDRESS_ROW badm = { 0 };
        badm.InterfaceLuid = lo_luid; badm.Address.si_family = AF_INET;
        badm.Address.Ipv4.sin_addr.s_addr = htonl(0xEF010203u); /* 239.1.2.3 */
        CHECK(GetMulticastIpAddressEntry(&badm) == ERROR_NOT_FOUND);
        badm.InterfaceLuid.Value = 0; badm.InterfaceIndex = 0;
        CHECK(GetMulticastIpAddressEntry(&badm) == ERROR_INVALID_PARAMETER);
        CHECK(GetMulticastIpAddressTable(99, &mt) == ERROR_INVALID_PARAMETER);
    }

    /* 9. GetAdapterOrderMap */
    {
        PIP_ADAPTER_ORDER_MAP map = GetAdapterOrderMap();
        CHECK(map != NULL);
        if (map) LocalFree(map);
    }

    /* 10. GetIpErrorString (MSDN: *Size excludes terminating NUL on both input and output) */
    {
        DWORD sz = 0;
        CHECK(GetIpErrorString(11010 /* IP_REQ_TIMED_OUT */, NULL, &sz) == ERROR_INSUFFICIENT_BUFFER && sz > 5);
        WCHAR small[3] = { 0 }; DWORD ssz = 3;
        CHECK(GetIpErrorString(11010, small, &ssz) == ERROR_INSUFFICIENT_BUFFER && ssz == sz);
        WCHAR buf[256] = { 0 };
        DWORD short_sz = sz - 1;
        CHECK(GetIpErrorString(11010, buf, &short_sz) == ERROR_INSUFFICIENT_BUFFER && short_sz == sz);
        /* Exact size == len (buffer has len + 1 WCHARs) must succeed */
        DWORD exact_sz = sz;
        memset(buf, 0xCC, sizeof buf);
        CHECK(GetIpErrorString(11010, buf, &exact_sz) == NO_ERROR && exact_sz == sz && wcslen(buf) == sz && buf[sz] == 0);
        DWORD bsz = 256; CHECK(GetIpErrorString(11001, buf, &bsz) == NO_ERROR && bsz == wcslen(buf) && bsz > 5);
        bsz = 256; CHECK(GetIpErrorString(11035 /* IP_NO_FURTHER_SENDS */, buf, &bsz) == NO_ERROR && bsz > 3);
        bsz = 256; CHECK(GetIpErrorString(11050, buf, &bsz) == NO_ERROR && bsz > 3);
        bsz = 256; CHECK(GetIpErrorString(11255 /* IP_PENDING */, buf, &bsz) == NO_ERROR && bsz > 3);
        bsz = 256; CHECK(GetIpErrorString(99999, buf, &bsz) == ERROR_NOT_FOUND);
        CHECK(GetIpErrorString(11010, buf, NULL) == ERROR_INVALID_PARAMETER);
    }

    /* 11. NotifyStableUnicastIpAddressTable, GetSessionCompartmentId, GetTeredoPort, GetNetworkInformation */
    {
        MIB_UNICASTIPADDRESS_TABLE *ut = NULL;
        HANDLE nh = (HANDLE)(ULONG_PTR)0x1234;
        CHECK(NotifyStableUnicastIpAddressTable(AF_INET, &ut, NULL, NULL, &nh) == NO_ERROR && ut && ut->NumEntries >= 1 && nh == NULL);
        FreeMibTable(ut);
        CHECK(NotifyStableUnicastIpAddressTable(AF_INET, NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(NotifyStableUnicastIpAddressTable(99, &ut, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(NotifyStableUnicastIpAddressTable(AF_INET, &ut, (PSTABLE_UNICAST_IPADDRESS_TABLE_CALLBACK)(void *)1, NULL, NULL) == ERROR_INVALID_PARAMETER);

        CHECK(GetSessionCompartmentId(1) == 1 /* NET_IF_COMPARTMENT_ID_PRIMARY */);

        USHORT tport = 12345;
        CHECK(GetTeredoPort(&tport) == ERROR_NOT_READY && tport == 0);
        CHECK(GetTeredoPort(NULL) == ERROR_INVALID_PARAMETER);

        MIB_IF_ROW2 lo_row = { 0 };
        lo_row.InterfaceLuid = lo_luid;
        CHECK(GetIfEntry2(&lo_row) == NO_ERROR);
        NET_IF_COMPARTMENT_ID cid = 0; ULONG site = 99; WCHAR nname[64] = { 0 };
        CHECK(GetNetworkInformation(&lo_row.NetworkGuid, &cid, &site, nname, 64) == NO_ERROR && cid == 1 && nname[0] != 0);
        CHECK(GetNetworkInformation(&lo_row.NetworkGuid, &cid, &site, nname, 1) == ERROR_INSUFFICIENT_BUFFER);
        GUID zero_g = { 0 };
        CHECK(GetNetworkInformation(&zero_g, &cid, &site, nname, 64) == ERROR_NOT_FOUND);
        CHECK(GetNetworkInformation(NULL, &cid, &site, nname, 64) == ERROR_INVALID_PARAMETER);
    }
}

static void test_dnsapi(void)
{
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    CHECK(hdns != NULL);
    if (!hdns) return;

    typedef DNS_STATUS (WINAPI *pDnsQueryConfig_t)(DNS_CONFIG_TYPE, DWORD, PCWSTR, PVOID, PVOID, PDWORD);
    typedef void       (WINAPI *pDnsFree_t)(PVOID, DNS_FREE_TYPE);
    typedef DNS_STATUS (WINAPI *pDnsAcqCtx_t)(DWORD, PVOID, PHANDLE);
    typedef void       (WINAPI *pDnsRelCtx_t)(HANDLE);
    typedef PDNS_SERVICE_INSTANCE (WINAPI *pDnsSvcCtor_t)(PCWSTR, PCWSTR, PIP4_ADDRESS, PIP6_ADDRESS, WORD, WORD, WORD, DWORD, PCWSTR *, PCWSTR *);
    typedef void       (WINAPI *pDnsSvcFree_t)(PDNS_SERVICE_INSTANCE);
    typedef DNS_STATUS (WINAPI *pDnsMod_t)(void *, void *, DWORD, HANDLE, void *, void *);
    typedef DNS_STATUS (WINAPI *pDnsRep_t)(void *, DWORD, HANDLE, void *, void *);

    pDnsQueryConfig_t fnQCfg   = (pDnsQueryConfig_t)GetProcAddress(hdns, "DnsQueryConfig");
    pDnsFree_t fnDnsFree       = (pDnsFree_t)GetProcAddress(hdns, "DnsFree");
    pDnsAcqCtx_t fnAcqUtf8     = (pDnsAcqCtx_t)GetProcAddress(hdns, "DnsAcquireContextHandle_UTF8");
    pDnsRelCtx_t fnRelCtx      = (pDnsRelCtx_t)GetProcAddress(hdns, "DnsReleaseContextHandle");
    pDnsSvcCtor_t fnSvcCtor    = (pDnsSvcCtor_t)GetProcAddress(hdns, "DnsServiceConstructInstance");
    pDnsSvcFree_t fnSvcFree    = (pDnsSvcFree_t)GetProcAddress(hdns, "DnsServiceFreeInstance");
    pDnsMod_t fnModA           = (pDnsMod_t)GetProcAddress(hdns, "DnsModifyRecordsInSet_A");
    pDnsMod_t fnModW           = (pDnsMod_t)GetProcAddress(hdns, "DnsModifyRecordsInSet_W");
    pDnsMod_t fnModU           = (pDnsMod_t)GetProcAddress(hdns, "DnsModifyRecordsInSet_UTF8");
    pDnsRep_t fnRepA           = (pDnsRep_t)GetProcAddress(hdns, "DnsReplaceRecordSetA");
    pDnsRep_t fnRepW           = (pDnsRep_t)GetProcAddress(hdns, "DnsReplaceRecordSetW");
    pDnsRep_t fnRepU           = (pDnsRep_t)GetProcAddress(hdns, "DnsReplaceRecordSetUTF8");
    CHECK(fnQCfg && fnDnsFree && fnAcqUtf8 && fnRelCtx && fnSvcCtor && fnSvcFree && fnModA && fnModW && fnModU && fnRepA && fnRepW && fnRepU);
    if (!fnQCfg || !fnDnsFree || !fnAcqUtf8 || !fnRelCtx || !fnSvcCtor || !fnSvcFree || !fnModA || !fnModW || !fnModU || !fnRepA || !fnRepW || !fnRepU) return;

    /* 1. DnsQueryConfig: hostname, full hostname, primary domain, DNS server list, search list, DnsServers*, ALLOC + DnsFreeFlat */
    {
        DWORD sz = 0;
        CHECK(fnQCfg(DnsConfigHostName_W, 0, NULL, NULL, NULL, &sz) == NO_ERROR && sz >= 4);
        WCHAR tiny[1] = { 0 }; DWORD tsz = 2;
        CHECK(fnQCfg(DnsConfigHostName_W, 0, NULL, NULL, tiny, &tsz) == ERROR_MORE_DATA && tsz == sz);
        WCHAR hostw[256] = { 0 }; DWORD hsz = sizeof hostw;
        CHECK(fnQCfg(DnsConfigHostName_W, 0, NULL, NULL, hostw, &hsz) == NO_ERROR && hsz == sz && hostw[0] != 0);
        CHECK(sz == (DWORD)((wcslen(hostw) + 1) * sizeof(WCHAR)));

        WCHAR expected[256] = { 0 }; DWORD exlen = 256;
        if (GetComputerNameExW(ComputerNameDnsHostname, expected, &exlen))
            CHECK(wcscmp(hostw, expected) == 0);

        /* ALLOC freed with LocalFree AND freed with DnsFree(p, DnsFreeFlat) (H1 regression) */
        WCHAR *alloc_host = NULL; DWORD asz = 0;
        CHECK(fnQCfg(DnsConfigHostName_W, DNS_CONFIG_FLAG_ALLOC, NULL, NULL, &alloc_host, &asz) == NO_ERROR && alloc_host != NULL);
        CHECK(wcscmp(alloc_host, hostw) == 0 && asz == sz);
        LocalFree(alloc_host);

        WCHAR *alloc_host2 = NULL; DWORD asz2 = 0;
        CHECK(fnQCfg(DnsConfigHostName_W, DNS_CONFIG_FLAG_ALLOC, NULL, NULL, &alloc_host2, &asz2) == NO_ERROR && alloc_host2 != NULL);
        CHECK(wcscmp(alloc_host2, hostw) == 0 && asz2 == sz);
        fnDnsFree(alloc_host2, DnsFreeFlat);

        char hosta[256] = { 0 }, hostu[256] = { 0 }, fulla[256] = { 0 }, doma[256] = { 0 };
        DWORD l1 = sizeof hosta, l2 = sizeof hostu, l3 = sizeof fulla, l4 = sizeof doma;
        CHECK(fnQCfg(DnsConfigHostName_A, 0, NULL, NULL, hosta, &l1) == NO_ERROR && hosta[0] != 0);
        CHECK(fnQCfg(DnsConfigHostName_UTF8, 0, NULL, NULL, hostu, &l2) == NO_ERROR && strcmp(hosta, hostu) == 0);
        CHECK(fnQCfg(DnsConfigFullHostName_A, 0, NULL, NULL, fulla, &l3) == NO_ERROR && strncmp(fulla, hosta, strlen(hosta)) == 0);
        /* Win11 26100 (sweep104 fuzz.s104_p3_net_sec.009): workgroup with empty primary DNS suffix returns ERROR_OUTOFMEMORY (14) + len 0 */
        CHECK(fnQCfg(DnsConfigPrimaryDomainName_A, 0, NULL, NULL, doma, &l4) == ERROR_OUTOFMEMORY && l4 == 0);

        DWORD dsz = 0;
        CHECK(fnQCfg(DnsConfigDnsServerList, 0, NULL, NULL, NULL, &dsz) == NO_ERROR && dsz >= sizeof(DWORD));
        BYTE sm = 0; DWORD smsz = 1;
        CHECK(fnQCfg(DnsConfigDnsServerList, 0, NULL, NULL, &sm, &smsz) == ERROR_MORE_DATA && smsz == dsz);
        IP4_ARRAY *ips = NULL; DWORD ipsz = 0;
        CHECK(fnQCfg(DnsConfigDnsServerList, DNS_CONFIG_FLAG_ALLOC, NULL, NULL, &ips, &ipsz) == NO_ERROR && ips != NULL);
        CHECK(ipsz == sizeof(DWORD) + ips->AddrCount * sizeof(DWORD));
        LocalFree(ips);
        IP4_ARRAY *ips2 = NULL; DWORD ipsz2 = 0;
        CHECK(fnQCfg(DnsConfigDnsServerList, DNS_CONFIG_FLAG_ALLOC, NULL, NULL, &ips2, &ipsz2) == NO_ERROR && ips2 != NULL);
        fnDnsFree(ips2, DnsFreeFlat);

        /* Double-NUL terminated search list (at least {0, 0} when empty) */
        DWORD slsz = 0;
        CHECK(fnQCfg(DnsConfigSearchList, 0, NULL, NULL, NULL, &slsz) == NO_ERROR && slsz >= 2 * sizeof(WCHAR));
        WCHAR *slist = NULL; DWORD slasz = 0;
        CHECK(fnQCfg(DnsConfigSearchList, DNS_CONFIG_FLAG_ALLOC, NULL, NULL, &slist, &slasz) == NO_ERROR && slist != NULL && slasz == slsz);
        CHECK(slist[slasz / sizeof(WCHAR) - 1] == 0 && slist[slasz / sizeof(WCHAR) - 2] == 0);
        fnDnsFree(slist, DnsFreeFlat);

        /* DnsConfigAdapterInfo is documented as "Not implemented" on Windows */
        DWORD adsz = 0;
        CHECK(fnQCfg(DnsConfigAdapterInfo, 0, NULL, NULL, NULL, &adsz) == ERROR_CALL_NOT_IMPLEMENTED);

        /* DnsConfigDnsServers{Unspec,Ipv4,Ipv6} (4144..4146): Win11 leaves header Family == 0; verify per-entry MaxSa family and DnsFreeFlat */
        struct my_dns_addr {
            BYTE MaxSa[32];
            DWORD DnsAddrUserDword[8];
        };
        struct my_dns_addr_array {
            DWORD MaxCount, AddrCount, Tag;
            WORD Family, WordReserved;
            DWORD Flags, MatchFlag, Reserved1, Reserved2;
            struct my_dns_addr AddrArray[1];
        };
        const struct { DNS_CONFIG_TYPE cfg; WORD fam; } dsrvs[3] = {
            { (DNS_CONFIG_TYPE)4144, AF_UNSPEC },
            { (DNS_CONFIG_TYPE)4145, AF_INET },
            { (DNS_CONFIG_TYPE)4146, AF_INET6 },
        };
        for (int i = 0; i < 3; i++) {
            struct my_dns_addr_array *arr = NULL; DWORD asz_d = 0;
            DNS_STATUS st = fnQCfg(dsrvs[i].cfg, DNS_CONFIG_FLAG_ALLOC, NULL, NULL, &arr, &asz_d);
            if (st == NO_ERROR) {
                CHECK(arr != NULL && arr->AddrCount >= 1 && arr->MaxCount == arr->AddrCount && arr->Family == 0);
                for (DWORD k = 0; k < arr->AddrCount; k++) {
                    WORD ef = *(const WORD *)arr->AddrArray[k].MaxSa;
                    if (dsrvs[i].fam == AF_UNSPEC) CHECK(ef == AF_INET || ef == AF_INET6);
                    else CHECK(ef == dsrvs[i].fam);
                }
                fnDnsFree(arr, DnsFreeFlat);
            } else {
                CHECK(st == 9852 /* DNS_ERROR_NO_DNS_SERVERS */);
            }
        }

        CHECK(fnQCfg(DnsConfigHostName_W, 0, NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fnQCfg(DnsConfigHostName_W, DNS_CONFIG_FLAG_ALLOC, NULL, NULL, NULL, &sz) == ERROR_INVALID_PARAMETER);
        CHECK(fnQCfg((DNS_CONFIG_TYPE)9999, 0, NULL, NULL, NULL, &sz) == ERROR_INVALID_PARAMETER);
    }

    /* 2. DnsAcquireContextHandle_UTF8 / DnsReleaseContextHandle (including invalid/double release) */
    {
        HANDLE ctx = NULL;
        CHECK(fnAcqUtf8(0, NULL, &ctx) == NO_ERROR && ctx != NULL);
        fnRelCtx(ctx);
        fnRelCtx(ctx); /* double release must be safe no-op */
        fnRelCtx((HANDLE)(ULONG_PTR)1);
        fnRelCtx(INVALID_HANDLE_VALUE);
        CHECK(fnAcqUtf8(0, NULL, NULL) == ERROR_INVALID_PARAMETER);
    }

    /* 3. DnsServiceConstructInstance / DnsServiceFreeInstance */
    {
        static const WCHAR sname[] = L"MyService._http._tcp.local";
        static const WCHAR shost[] = L"myhost.local";
        static const WCHAR *keys[] = { L"txtvers", L"path" };
        static const WCHAR *vals[] = { L"1", L"/status" };
        IP4_ADDRESS ip4 = htonl(INADDR_LOOPBACK);
        IP6_ADDRESS ip6; memset(&ip6, 0, sizeof ip6); ip6.IP6Dword[3] = htonl(1);

        PDNS_SERVICE_INSTANCE inst = fnSvcCtor(sname, shost, &ip4, &ip6, 8080, 10, 20, 2, keys, vals);
        CHECK(inst != NULL);
        if (inst) {
            CHECK(inst->pszInstanceName && inst->pszInstanceName != sname && wcscmp(inst->pszInstanceName, sname) == 0);
            CHECK(inst->pszHostName && inst->pszHostName != shost && wcscmp(inst->pszHostName, shost) == 0);
            CHECK(inst->ip4Address && inst->ip4Address != &ip4 && *inst->ip4Address == ip4);
            CHECK(inst->ip6Address && inst->ip6Address != &ip6 && memcmp(inst->ip6Address, &ip6, sizeof ip6) == 0);
            CHECK(inst->wPort == 8080 && inst->wPriority == 10 && inst->wWeight == 20 && inst->dwPropertyCount == 2);
            CHECK(inst->keys && inst->keys[0] != keys[0] && wcscmp(inst->keys[0], L"txtvers") == 0 && wcscmp(inst->keys[1], L"path") == 0);
            CHECK(inst->values && inst->values[1] != vals[1] && wcscmp(inst->values[0], L"1") == 0 && wcscmp(inst->values[1], L"/status") == 0);
            fnSvcFree(inst);
        }

        /* pServiceName is required (Win11 26100); remaining fields are optional */
        CHECK(fnSvcCtor(NULL, NULL, NULL, NULL, 0, 0, 0, 0, NULL, NULL) == NULL);
        CHECK(fnSvcCtor(L"", NULL, NULL, NULL, 0, 0, 0, 0, NULL, NULL) == NULL);
        PDNS_SERVICE_INSTANCE minimal = fnSvcCtor(sname, NULL, NULL, NULL, 0, 0, 0, 0, NULL, NULL);
        CHECK(minimal != NULL && minimal->pszInstanceName != NULL && wcscmp(minimal->pszInstanceName, sname) == 0 &&
              minimal->pszHostName == NULL && minimal->ip4Address == NULL && minimal->ip6Address == NULL &&
              minimal->dwPropertyCount == 0);
        fnSvcFree(minimal);
        fnSvcFree(NULL);

        /* Bad property arrays */
        CHECK(fnSvcCtor(sname, shost, NULL, NULL, 80, 0, 0, 2, NULL, NULL) == NULL);
    }

    /* 4. DnsModifyRecordsInSet_* & DnsReplaceRecordSet* */
    {
        DNS_RECORDW rec = { 0 };
        rec.pName = (PWSTR)L"test.local";
        rec.wType = DNS_TYPE_A;
        rec.wDataLength = 4;
        rec.Data.A.IpAddress = htonl(INADDR_LOOPBACK);

        CHECK(fnModA(NULL, NULL, 0, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fnModW(&rec, NULL, 0, NULL, NULL, (void *)1) == ERROR_INVALID_PARAMETER);
        CHECK(fnModW(&rec, NULL, 0, (HANDLE)(ULONG_PTR)1, NULL, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fnModW(&rec, NULL, 0, INVALID_HANDLE_VALUE, NULL, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fnModA(&rec, NULL, 0, NULL, NULL, NULL) == DNS_ERROR_RCODE_NOT_IMPLEMENTED);
        CHECK(fnModW(&rec, NULL, 0, NULL, NULL, NULL) == DNS_ERROR_RCODE_NOT_IMPLEMENTED);
        CHECK(fnModU(&rec, NULL, 0, NULL, NULL, NULL) == DNS_ERROR_RCODE_NOT_IMPLEMENTED);

        CHECK(fnRepA(NULL, 0, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fnRepW(&rec, 0, NULL, NULL, (void *)1) == ERROR_INVALID_PARAMETER);
        CHECK(fnRepW(&rec, 0, (HANDLE)(ULONG_PTR)1, NULL, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fnRepW(&rec, 0, INVALID_HANDLE_VALUE, NULL, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fnRepA(&rec, 0, NULL, NULL, NULL) == DNS_ERROR_RCODE_NOT_IMPLEMENTED);
        CHECK(fnRepW(&rec, 0, NULL, NULL, NULL) == DNS_ERROR_RCODE_NOT_IMPLEMENTED);
        CHECK(fnRepU(&rec, 0, NULL, NULL, NULL) == DNS_ERROR_RCODE_NOT_IMPLEMENTED);
    }

    /* 5. Part 4 Bug #19: RDATA boundary overrun in get_name() & WORD wDataLength overflow guard */
    {
        typedef DNS_STATUS (WINAPI *pExtractW_t)(PVOID, WORD, PDNS_RECORDW *);
        typedef void (WINAPI *pRecFree_t)(PDNS_RECORDW, DNS_FREE_TYPE);
        pExtractW_t fnExtractW = (pExtractW_t)GetProcAddress(hdns, "DnsExtractRecordsFromMessage_W");
        pRecFree_t fnFree = (pRecFree_t)GetProcAddress(hdns, "DnsRecordListFree");
        CHECK(fnExtractW != NULL && fnFree != NULL);
        if (fnExtractW && fnFree) {
            /* Packet 1: CNAME with rdlen=3 whose label byte (10) overruns rdlen into a following valid A record.
             * DNS_HEADER counts are in host byte order (DNS_BYTE_FLIP_HEADER_COUNTS done): qdcount=1, ancount=2.
             * Question (off 12): \x01a\x04test\x00 (8 bytes), QTYPE=A(1), QCLASS=IN(1) -> off 24
             * RR1 (CNAME, off 24): name=0xC0 0x0C, type=5(CNAME), class=1, ttl=60, rdlen=3, rdata="\x0a""ab" (truncated!)
             * RR2 (A, off 39): name=0xC0 0x0C, type=1(A), class=1, ttl=60, rdlen=4, rdata=1.2.3.4 */
            BYTE pkt1[] = {
                0x12, 0x34, 0x81, 0x80, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x01, 'a', 0x04, 't', 'e', 's', 't', 0x00, 0x00, 0x01, 0x00, 0x01,
                0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x03, 0x0A, 'a', 'b',
                0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 1, 2, 3, 4
            };
            PDNS_RECORDW recs = NULL;
            CHECK(fnExtractW(pkt1, (WORD)sizeof pkt1, &recs) == 0);
            /* Malformed CNAME must be rejected (skipped), valid A record preserved */
            CHECK(recs != NULL && recs->wType == DNS_TYPE_A && recs->pNext == NULL && recs->Data.A.IpAddress == 0x04030201u);
            if (recs) fnFree(recs, DnsFreeRecordList);

            /* Packet 2: MX (rdlen=3, truncated compression ptr 0xC0 at last byte), SRV (rdlen=8, missing NUL),
             * and a valid CNAME with backward compression pointer 0xC0 0x0C inside exact rdlen=2. */
            BYTE pkt2[] = {
                0x12, 0x35, 0x81, 0x80, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x01, 'b', 0x04, 't', 'e', 's', 't', 0x00, 0x00, 0x01, 0x00, 0x01,
                /* MX: pref=10, truncated ptr 0xC0 (rdlen=3) */
                0xC0, 0x0C, 0x00, 0x0F, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x03, 0x00, 0x0A, 0xC0,
                /* SRV: prio=1, wt=2, port=80, label len=5 with only 1 byte left (rdlen=8) */
                0xC0, 0x0C, 0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x08, 0x00, 0x01, 0x00, 0x02, 0x00, 0x50, 0x05, 'x',
                /* Valid CNAME pointing back to question name at offset 12 (rdlen=2) */
                0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x02, 0xC0, 0x0C
            };
            recs = NULL;
            CHECK(fnExtractW(pkt2, (WORD)sizeof pkt2, &recs) == 0);
            CHECK(recs != NULL && recs->wType == DNS_TYPE_CNAME && recs->pNext == NULL &&
                  recs->Data.CNAME.pNameHost && wcscmp(recs->Data.CNAME.pNameHost, L"b.test") == 0);
            if (recs) fnFree(recs, DnsFreeRecordList);

            /* Packet 3: TXT record with 17000 empty strings (data_len > 0xFFFF on both x64 and i386) must not truncate wDataLength */
            const unsigned ntxt = 17000;
            size_t p3len = 12 + 12 + 12 + ntxt;
            BYTE *pkt3 = (BYTE *)calloc(1, p3len);
            CHECK(pkt3 != NULL);
            if (pkt3) {
                BYTE hdr[] = {
                    0x12, 0x36, 0x81, 0x80, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x01, 't', 0x04, 't', 'e', 's', 't', 0x00, 0x00, 0x10, 0x00, 0x01,
                    0xC0, 0x0C, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, (BYTE)(ntxt >> 8), (BYTE)(ntxt & 0xFF)
                };
                memcpy(pkt3, hdr, sizeof hdr);
                /* remaining ntxt bytes are 0x00 (ntxt empty TXT strings) */
                recs = NULL;
                /* the record is dropped; a message that yields no record is still a success with an empty list, as on
                 * Windows (Wine's dnsapi record.c, msg_question_srv: 0, no record; 4aac7474) */
                DNS_STATUS e3 = fnExtractW(pkt3, (WORD)p3len, &recs);
                if (e3 || recs) printf("pkt3: status %ld, recs %p\n", (long)e3, (void *)recs);
                CHECK(e3 == 0 && recs == NULL);
                if (recs) fnFree(recs, DnsFreeRecordList);
                free(pkt3);
            }
        }
    }

    FreeLibrary(hdns);
}

typedef DNS_STATUS (WINAPI *pDnsSvcBrowse_t)(PDNS_SERVICE_BROWSE_REQUEST, PDNS_SERVICE_CANCEL);
typedef DNS_STATUS (WINAPI *pDnsSvcBrowseCancel_t)(PDNS_SERVICE_CANCEL);
typedef DWORD      (WINAPI *pDnsSvcReg_t)(PDNS_SERVICE_REGISTER_REQUEST, PDNS_SERVICE_CANCEL);
typedef DWORD      (WINAPI *pDnsSvcRegCancel_t)(PDNS_SERVICE_CANCEL);
typedef DWORD      (WINAPI *pDnsSvcDeReg_t)(PDNS_SERVICE_REGISTER_REQUEST, PDNS_SERVICE_CANCEL);
typedef DNS_STATUS (WINAPI *pDnsSvcResolve_t)(PDNS_SERVICE_RESOLVE_REQUEST, PDNS_SERVICE_CANCEL);
typedef DNS_STATUS (WINAPI *pDnsSvcResolveCancel_t)(PDNS_SERVICE_CANCEL);
typedef DNS_STATUS (WINAPI *pDnsStartMdns_t)(PMDNS_QUERY_REQUEST, PMDNS_QUERY_HANDLE);
typedef DNS_STATUS (WINAPI *pDnsStopMdns_t)(PMDNS_QUERY_HANDLE);
typedef void       (WINAPI *pDnsRecFree_t)(PDNS_RECORD, DNS_FREE_TYPE);
typedef void       (WINAPI *pDnsSvcFreeInst_t)(PDNS_SERVICE_INSTANCE);

static pDnsRecFree_t g_fnRecFree;
static pDnsSvcFreeInst_t g_fnSvcFree;
static pDnsSvcBrowseCancel_t g_fnBrowseCancel;
static pDnsStopMdns_t g_fnStopMdns;

typedef struct {
    HANDLE ev;
    DWORD status;
    DWORD cb_tid;
    DWORD teb_err;
    LONG count;
    PDNS_SERVICE_INSTANCE inst; /* caller frees via DnsServiceFreeInstance */
} reg_cb_state;

static VOID WINAPI test_reg_cb(DWORD status, PVOID ctx, PDNS_SERVICE_INSTANCE inst)
{
    reg_cb_state *st = (reg_cb_state *)ctx;
    SetLastError(0x13572468);
    st->teb_err = GetLastError();
    st->cb_tid = GetCurrentThreadId();
    st->status = status;
    if (st->inst && g_fnSvcFree) g_fnSvcFree(st->inst);
    st->inst = inst;
    InterlockedIncrement(&st->count);
    SetEvent(st->ev);
}

typedef struct {
    HANDLE ev;
    DWORD status;
    DWORD cb_tid;
    DWORD teb_err;
    LONG count;
    PDNS_SERVICE_INSTANCE inst;
} resolve_cb_state;

static VOID WINAPI test_resolve_cb(DWORD status, PVOID ctx, PDNS_SERVICE_INSTANCE inst)
{
    resolve_cb_state *st = (resolve_cb_state *)ctx;
    SetLastError(0x24681357);
    st->teb_err = GetLastError();
    st->cb_tid = GetCurrentThreadId();
    st->status = status;
    if (st->inst && g_fnSvcFree) g_fnSvcFree(st->inst);
    st->inst = inst;
    InterlockedIncrement(&st->count);
    SetEvent(st->ev);
}

typedef struct {
    CRITICAL_SECTION cs;
    HANDLE ev_hit;
    HANDLE ev_bye;
    HANDLE ev_cancel;
    const WCHAR *want_ptr;
    const WCHAR *want_ptr2;
    DWORD cb_tid;
    int saw_ptr;
    int saw_ptr2;
    int saw_srv;
    int saw_txt;
    int saw_a;
    int saw_aaaa;
    int saw_bye;
    int saw_cancel;
    int bad_ver;
    int cancel_inside;
    DNS_SERVICE_CANCEL *self_cancel;
    DNS_STATUS self_cancel_rc;
} browse_cb_state;

static void inspect_browse_records(browse_cb_state *st, DWORD status, PDNS_RECORD recs)
{
    EnterCriticalSection(&st->cs);
    st->cb_tid = GetCurrentThreadId();
    if (status == ERROR_CANCELLED) {
        if (recs == NULL) st->saw_cancel++;
        SetEvent(st->ev_cancel);
        LeaveCriticalSection(&st->cs);
        return;
    }
    int sig_hit = 0, sig_bye = 0;
    if (status == ERROR_SUCCESS) {
        for (PDNS_RECORDW r = (PDNS_RECORDW)recs; r; r = r->pNext) {
            if (r->wType == DNS_TYPE_PTR && r->Data.PTR.pNameHost) {
                if (st->want_ptr && _wcsicmp(r->Data.PTR.pNameHost, st->want_ptr) == 0) {
                    if (r->dwTtl == 0) { st->saw_bye++; sig_bye = 1; }
                    else { st->saw_ptr++; sig_hit = 1; }
                }
                if (st->want_ptr2 && _wcsicmp(r->Data.PTR.pNameHost, st->want_ptr2) == 0 && r->dwTtl > 0) {
                    st->saw_ptr2++;
                    sig_hit = 1;
                }
            } else if (r->wType == DNS_TYPE_SRV) st->saw_srv++;
            else if (r->wType == DNS_TYPE_TEXT) st->saw_txt++;
            else if (r->wType == DNS_TYPE_A) st->saw_a++;
            else if (r->wType == DNS_TYPE_AAAA) st->saw_aaaa++;
        }
    }
    int do_self = st->cancel_inside && st->self_cancel && !st->saw_cancel;
    DNS_SERVICE_CANCEL *sc = st->self_cancel;
    if (do_self) st->cancel_inside = 0;
    LeaveCriticalSection(&st->cs);

    if (sig_hit) SetEvent(st->ev_hit);
    if (sig_bye) SetEvent(st->ev_bye);
    if (recs && g_fnRecFree) g_fnRecFree(recs, DnsFreeRecordList);
    if (do_self && g_fnBrowseCancel) st->self_cancel_rc = g_fnBrowseCancel(sc);
}

static VOID WINAPI test_browse_cb_v1(DWORD status, PVOID ctx, PDNS_RECORD recs)
{
    inspect_browse_records((browse_cb_state *)ctx, status, recs);
}

static VOID WINAPI test_browse_cb_v2(PVOID ctx, PDNS_QUERY_RESULT qr)
{
    browse_cb_state *st = (browse_cb_state *)ctx;
    if (!qr || qr->Version != DNS_QUERY_RESULTS_VERSION1) {
        EnterCriticalSection(&st->cs);
        st->bad_ver++;
        LeaveCriticalSection(&st->cs);
        return;
    }
    inspect_browse_records(st, (DWORD)qr->QueryStatus, qr->pQueryRecords);
}

typedef struct {
    CRITICAL_SECTION cs;
    HANDLE ev;
    PMDNS_QUERY_HANDLE expected_handle;
    ULONG64 expected_opts;
    DWORD cb_tid;
    int handle_ok;
    int opts_ok;
    int ver_ok;
    int ptr_cnt;
    int srv_cnt;
    int txt_cnt;
    int a_cnt;
    int aaaa_cnt;
    int cname_cnt;
    int bye_ptr_cnt;
    int bye_srv_cnt;
    int bye_a_cnt;
    WCHAR cname_target[128];
    HANDLE ev_bye;
    WORD srv_port;
    WORD srv_prio;
    WORD srv_weight;
    DWORD a_ip;
    BYTE aaaa_ip[16];
    int saw_txt_ver;
    int saw_txt_path;
    int saw_txt_flag;
    int stop_inside;
    DNS_STATUS self_stop_rc;
} mdns_cb_state;

static VOID WINAPI test_mdns_cb(PVOID ctx, PMDNS_QUERY_HANDLE h, PDNS_QUERY_RESULT qr)
{
    mdns_cb_state *st = (mdns_cb_state *)ctx;
    EnterCriticalSection(&st->cs);
    st->cb_tid = GetCurrentThreadId();
    if (h == st->expected_handle) st->handle_ok = 1;
    if (qr && qr->Version == DNS_QUERY_RESULTS_VERSION1) st->ver_ok = 1;
    if (qr && qr->QueryOptions == st->expected_opts) st->opts_ok = 1;
    int sig_bye = 0;
    if (qr && qr->QueryStatus == ERROR_SUCCESS) {
        for (PDNS_RECORDW r = (PDNS_RECORDW)qr->pQueryRecords; r; r = r->pNext) {
            if (r->wType == DNS_TYPE_PTR) {
                if (r->dwTtl == 0) { st->bye_ptr_cnt++; sig_bye = 1; }
                else st->ptr_cnt++;
            } else if (r->wType == DNS_TYPE_CNAME) {
                st->cname_cnt++;
                if (r->Data.CNAME.pNameHost) {
                    wcsncpy(st->cname_target, r->Data.CNAME.pNameHost, 127);
                    st->cname_target[127] = 0;
                }
            } else if (r->wType == DNS_TYPE_SRV) {
                if (r->dwTtl == 0) { st->bye_srv_cnt++; sig_bye = 1; }
                else {
                    st->srv_cnt++;
                    st->srv_port = r->Data.SRV.wPort;
                    st->srv_prio = r->Data.SRV.wPriority;
                    st->srv_weight = r->Data.SRV.wWeight;
                }
            } else if (r->wType == DNS_TYPE_TEXT) {
                st->txt_cnt++;
                for (DWORD i = 0; i < r->Data.TXT.dwStringCount; i++) {
                    PCWSTR s = r->Data.TXT.pStringArray[i];
                    if (s && wcscmp(s, L"ver=2") == 0) st->saw_txt_ver = 1;
                    if (s && wcscmp(s, L"path=/api=1") == 0) st->saw_txt_path = 1;
                    if (s && wcscmp(s, L"flag") == 0) st->saw_txt_flag = 1;
                }
            } else if (r->wType == DNS_TYPE_A) {
                if (r->dwTtl == 0) { st->bye_a_cnt++; sig_bye = 1; }
                else { st->a_cnt++; st->a_ip = r->Data.A.IpAddress; }
            } else if (r->wType == DNS_TYPE_AAAA) {
                st->aaaa_cnt++;
                memcpy(st->aaaa_ip, &r->Data.AAAA.Ip6Address, 16);
            }
        }
    }
    int do_stop = st->stop_inside;
    st->stop_inside = 0;
    LeaveCriticalSection(&st->cs);

    if (qr && qr->pQueryRecords && g_fnRecFree) g_fnRecFree(qr->pQueryRecords, DnsFreeRecordList);
    if (do_stop && g_fnStopMdns) st->self_stop_rc = g_fnStopMdns(h);
    if (sig_bye && st->ev_bye) SetEvent(st->ev_bye);
    SetEvent(st->ev);
}

static void init_browse_state(browse_cb_state *st, const WCHAR *want1, const WCHAR *want2)
{
    memset(st, 0, sizeof *st);
    InitializeCriticalSection(&st->cs);
    st->ev_hit = CreateEventW(NULL, TRUE, FALSE, NULL);
    st->ev_bye = CreateEventW(NULL, TRUE, FALSE, NULL);
    st->ev_cancel = CreateEventW(NULL, TRUE, FALSE, NULL);
    st->want_ptr = want1;
    st->want_ptr2 = want2;
}

static void free_browse_state(browse_cb_state *st)
{
    CloseHandle(st->ev_hit);
    CloseHandle(st->ev_bye);
    CloseHandle(st->ev_cancel);
    DeleteCriticalSection(&st->cs);
}

static void test_dnsapi_mdns(void)
{
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    CHECK(hdns != NULL);
    if (!hdns) return;
    typedef PDNS_SERVICE_INSTANCE (WINAPI *pDnsSvcCtor_t)(PCWSTR, PCWSTR, PIP4_ADDRESS, PIP6_ADDRESS, WORD, WORD, WORD, DWORD, PCWSTR *, PCWSTR *);
    pDnsSvcCtor_t fnSvcCtor         = (pDnsSvcCtor_t)GetProcAddress(hdns, "DnsServiceConstructInstance");
    g_fnSvcFree                     = (pDnsSvcFreeInst_t)GetProcAddress(hdns, "DnsServiceFreeInstance");
    g_fnRecFree                     = (pDnsRecFree_t)GetProcAddress(hdns, "DnsRecordListFree");
    pDnsSvcBrowse_t fnBrowse        = (pDnsSvcBrowse_t)GetProcAddress(hdns, "DnsServiceBrowse");
    pDnsSvcBrowseCancel_t fnBrCan   = (pDnsSvcBrowseCancel_t)GetProcAddress(hdns, "DnsServiceBrowseCancel");
    pDnsSvcReg_t fnReg              = (pDnsSvcReg_t)GetProcAddress(hdns, "DnsServiceRegister");
    pDnsSvcRegCancel_t fnRegCan     = (pDnsSvcRegCancel_t)GetProcAddress(hdns, "DnsServiceRegisterCancel");
    pDnsSvcDeReg_t fnDeReg          = (pDnsSvcDeReg_t)GetProcAddress(hdns, "DnsServiceDeRegister");
    pDnsSvcResolve_t fnRes          = (pDnsSvcResolve_t)GetProcAddress(hdns, "DnsServiceResolve");
    pDnsSvcResolveCancel_t fnResCan = (pDnsSvcResolveCancel_t)GetProcAddress(hdns, "DnsServiceResolveCancel");
    pDnsStartMdns_t fnStartMdns     = (pDnsStartMdns_t)GetProcAddress(hdns, "DnsStartMulticastQuery");
    pDnsStopMdns_t fnStopMdns       = (pDnsStopMdns_t)GetProcAddress(hdns, "DnsStopMulticastQuery");
    g_fnBrowseCancel = fnBrCan;
    g_fnStopMdns = fnStopMdns;

    CHECK(fnSvcCtor && g_fnSvcFree && g_fnRecFree && fnBrowse && fnBrCan &&
          fnReg && fnRegCan && fnDeReg && fnRes && fnResCan && fnStartMdns && fnStopMdns);
    if (!fnSvcCtor || !g_fnSvcFree || !g_fnRecFree || !fnBrowse || !fnBrCan ||
        !fnReg || !fnRegCan || !fnDeReg || !fnRes || !fnResCan || !fnStartMdns || !fnStopMdns) return;

    /* ABI struct layout sanity checks on both x64 and i386 */
    CHECK(sizeof(DNS_SERVICE_CANCEL) == sizeof(void *));
    CHECK(sizeof(DNS_SERVICE_BROWSE_REQUEST) == (sizeof(void *) == 8 ? 32 : 20));
    CHECK(sizeof(DNS_SERVICE_RESOLVE_REQUEST) == (sizeof(void *) == 8 ? 32 : 20));
    CHECK(sizeof(DNS_SERVICE_REGISTER_REQUEST) == (sizeof(void *) == 8 ? 48 : 28));
    CHECK(sizeof(MDNS_QUERY_HANDLE) == (sizeof(void *) == 8 ? 544 : 532));
    CHECK(sizeof(MDNS_QUERY_REQUEST) == (sizeof(void *) == 8 ? 64 : 48));
    CHECK(offsetof(MDNS_QUERY_REQUEST, QueryOptions) == (sizeof(void *) == 8 ? 24 : 16));

    /* Unique per-PID names so real host LAN mDNS traffic cannot interfere */
    DWORD pid = GetCurrentProcessId();
    DWORD main_tid = GetCurrentThreadId();
    WCHAR svc_type_short[64], svc_type[80], inst_alpha[128], inst_beta[128], inst_gamma[128], inst_nosuch[128], host_alpha[80];
    swprintf(svc_type_short, 64, L"_tt332-%lu._tcp", (unsigned long)pid);
    swprintf(svc_type, 80, L"_tt332-%lu._tcp.local", (unsigned long)pid);
    swprintf(inst_alpha, 128, L"Alpha._tt332-%lu._tcp.local", (unsigned long)pid);
    swprintf(inst_beta, 128, L"Beta._tt332-%lu._tcp.local", (unsigned long)pid);
    swprintf(inst_gamma, 128, L"Gamma._tt332-%lu._tcp.local", (unsigned long)pid);
    swprintf(inst_nosuch, 128, L"NoSuch._tt332-%lu._tcp.local", (unsigned long)pid);
    swprintf(host_alpha, 80, L"tt332host-%lu.local", (unsigned long)pid);

    /* 5a. Parameter validation for all 9 APIs */
    {
        DNS_SERVICE_CANCEL bad_can = { NULL };
        DNS_SERVICE_CANCEL junk_can = { (PVOID)(ULONG_PTR)0x1234 };
        MDNS_QUERY_HANDLE bad_mh;
        memset(&bad_mh, 0, sizeof bad_mh);

        CHECK(fnBrowse(NULL, &bad_can) == ERROR_INVALID_PARAMETER);
        DNS_SERVICE_BROWSE_REQUEST breq = { 0 };
        CHECK(fnBrowse(&breq, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fnBrowse(&breq, &bad_can) == ERROR_INVALID_PARAMETER);
        breq.Version = 3; breq.QueryName = svc_type; breq.pBrowseCallback = test_browse_cb_v1;
        CHECK(fnBrowse(&breq, &bad_can) == ERROR_INVALID_PARAMETER);
        breq.Version = DNS_QUERY_REQUEST_VERSION1; breq.QueryName = L"";
        CHECK(fnBrowse(&breq, &bad_can) == ERROR_INVALID_PARAMETER);
        breq.QueryName = svc_type; breq.pBrowseCallback = NULL;
        CHECK(fnBrowse(&breq, &bad_can) == ERROR_INVALID_PARAMETER);
        breq.Version = DNS_QUERY_REQUEST_VERSION2; breq.pBrowseCallbackV2 = NULL;
        CHECK(fnBrowse(&breq, &bad_can) == ERROR_INVALID_PARAMETER);

        CHECK(fnBrCan(NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fnBrCan(&bad_can) == ERROR_CANCELLED);
        CHECK(fnBrCan(&junk_can) == ERROR_INVALID_PARAMETER);

        CHECK(fnReg(NULL, NULL) == ERROR_INVALID_PARAMETER);
        DNS_SERVICE_REGISTER_REQUEST rreq = { 0 };
        CHECK(fnReg(&rreq, NULL) == ERROR_INVALID_PARAMETER);
        rreq.Version = DNS_QUERY_REQUEST_VERSION1;
        CHECK(fnReg(&rreq, NULL) == ERROR_INVALID_PARAMETER);
        rreq.pRegisterCompletionCallback = test_reg_cb;
        CHECK(fnReg(&rreq, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fnRegCan(NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fnRegCan(&bad_can) == ERROR_CANCELLED);
        CHECK(fnRegCan(&junk_can) == ERROR_INVALID_PARAMETER);

        CHECK(fnDeReg(NULL, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fnDeReg(&rreq, &bad_can) == ERROR_INVALID_PARAMETER);
        DNS_SERVICE_INSTANCE dummy_inst = { 0 };
        dummy_inst.pszInstanceName = inst_nosuch;
        rreq.pServiceInstance = &dummy_inst;
        CHECK(fnDeReg(&rreq, &bad_can) == ERROR_INVALID_PARAMETER);
        CHECK(fnDeReg(&rreq, NULL) == ERROR_NOT_FOUND);

        CHECK(fnRes(NULL, &bad_can) == ERROR_INVALID_PARAMETER);
        DNS_SERVICE_RESOLVE_REQUEST resreq = { 0 };
        CHECK(fnRes(&resreq, NULL) == ERROR_INVALID_PARAMETER);
        resreq.Version = DNS_QUERY_REQUEST_VERSION1; resreq.QueryName = inst_alpha;
        CHECK(fnRes(&resreq, &bad_can) == ERROR_INVALID_PARAMETER);
        resreq.pResolveCompletionCallback = test_resolve_cb; resreq.Version = 2;
        CHECK(fnRes(&resreq, &bad_can) == ERROR_INVALID_PARAMETER);
        CHECK(fnResCan(NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fnResCan(&bad_can) == ERROR_CANCELLED);
        CHECK(fnResCan(&junk_can) == ERROR_INVALID_PARAMETER);

        CHECK(fnStartMdns(NULL, &bad_mh) == ERROR_INVALID_PARAMETER);
        MDNS_QUERY_REQUEST mreq = { 0 };
        CHECK(fnStartMdns(&mreq, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fnStartMdns(&mreq, &bad_mh) == ERROR_INVALID_PARAMETER);
        mreq.Version = DNS_QUERY_REQUEST_VERSION1; mreq.Query = svc_type; mreq.pQueryCallback = test_mdns_cb;
        CHECK(fnStartMdns(&mreq, &bad_mh) == ERROR_INVALID_PARAMETER); /* QueryType == 0 */
        mreq.QueryType = DNS_TYPE_PTR; mreq.Version = 2;
        CHECK(fnStartMdns(&mreq, &bad_mh) == ERROR_INVALID_PARAMETER);
        CHECK(fnStopMdns(NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fnStopMdns(&bad_mh) == ERROR_INVALID_PARAMETER);
    }

    /* 5b. DnsServiceRegister (Alpha with IPv4, IPv6, and 3 TXT properties including '=' and NULL value) */
    IP4_ADDRESS alpha_ip4 = htonl((127u << 24) | 42u);
    IP6_ADDRESS alpha_ip6;
    memset(&alpha_ip6, 0, sizeof alpha_ip6);
    alpha_ip6.IP6Byte[15] = 1;
    static const WCHAR *alpha_keys[] = { L"ver", L"path", L"flag" };
    static const WCHAR *alpha_vals[] = { L"2", L"/api=1", NULL };

    PDNS_SERVICE_INSTANCE alpha_inst = fnSvcCtor(inst_alpha, host_alpha, &alpha_ip4, &alpha_ip6, 41234, 5, 15, 3, alpha_keys, alpha_vals);
    CHECK(alpha_inst != NULL);
    if (!alpha_inst) return;

    reg_cb_state reg_alpha_st = { 0 };
    reg_alpha_st.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DNS_SERVICE_REGISTER_REQUEST reg_alpha_req = { 0 };
    reg_alpha_req.Version = DNS_QUERY_REQUEST_VERSION1;
    reg_alpha_req.pServiceInstance = alpha_inst;
    reg_alpha_req.pRegisterCompletionCallback = test_reg_cb;
    reg_alpha_req.pQueryContext = &reg_alpha_st;
    DNS_SERVICE_CANCEL reg_alpha_can = { NULL };

    CHECK(fnReg(&reg_alpha_req, &reg_alpha_can) == DNS_REQUEST_PENDING);
    CHECK(WaitForSingleObject(reg_alpha_st.ev, 5000) == WAIT_OBJECT_0);
    CHECK(reg_alpha_st.status == ERROR_SUCCESS);
    CHECK(reg_alpha_st.cb_tid != 0 && reg_alpha_st.cb_tid != main_tid);
    CHECK(reg_alpha_st.teb_err == 0x13572468);
    CHECK(reg_alpha_st.inst != NULL);
    if (reg_alpha_st.inst) {
        CHECK(reg_alpha_st.inst->pszInstanceName && wcscmp(reg_alpha_st.inst->pszInstanceName, inst_alpha) == 0);
        CHECK(reg_alpha_st.inst->pszHostName && wcscmp(reg_alpha_st.inst->pszHostName, host_alpha) == 0);
        CHECK(reg_alpha_st.inst->ip4Address && *reg_alpha_st.inst->ip4Address == alpha_ip4);
        CHECK(reg_alpha_st.inst->ip6Address && memcmp(reg_alpha_st.inst->ip6Address, &alpha_ip6, 16) == 0);
        CHECK(reg_alpha_st.inst->wPort == 41234 && reg_alpha_st.inst->wPriority == 5 && reg_alpha_st.inst->wWeight == 15);
        CHECK(reg_alpha_st.inst->dwPropertyCount == 3);
        CHECK(reg_alpha_st.inst->keys && reg_alpha_st.inst->values);
        if (reg_alpha_st.inst->keys && reg_alpha_st.inst->values && reg_alpha_st.inst->dwPropertyCount == 3) {
            CHECK(wcscmp(reg_alpha_st.inst->keys[0], L"ver") == 0 && wcscmp(reg_alpha_st.inst->values[0], L"2") == 0);
            CHECK(wcscmp(reg_alpha_st.inst->keys[1], L"path") == 0 && wcscmp(reg_alpha_st.inst->values[1], L"/api=1") == 0);
            CHECK(wcscmp(reg_alpha_st.inst->keys[2], L"flag") == 0 && reg_alpha_st.inst->values[2] == NULL);
        }
        g_fnSvcFree(reg_alpha_st.inst);
        reg_alpha_st.inst = NULL;
    }

    /* Duplicate registration returns ERROR_ALREADY_EXISTS */
    CHECK(fnReg(&reg_alpha_req, NULL) == ERROR_ALREADY_EXISTS);

    /* Cancelling an already-completed registration handle returns ERROR_SUCCESS once, then ERROR_CANCELLED; wrong cancel fn rejects it */
    CHECK(fnBrCan(&reg_alpha_can) == ERROR_INVALID_PARAMETER);
    CHECK(fnResCan(&reg_alpha_can) == ERROR_INVALID_PARAMETER);
    CHECK(fnRegCan(&reg_alpha_can) == ERROR_SUCCESS);
    CHECK(fnRegCan(&reg_alpha_can) == ERROR_CANCELLED);
    CHECK(reg_alpha_st.count == 1);

    /* 5c. DnsServiceBrowse V1 (implicit ".local" name) + DnsServiceBrowseCancel */
    {
        browse_cb_state bst;
        init_browse_state(&bst, inst_alpha, NULL);
        DNS_SERVICE_BROWSE_REQUEST breq = { 0 };
        breq.Version = DNS_QUERY_REQUEST_VERSION1;
        breq.QueryName = svc_type_short; /* implicit ".local" */
        breq.pBrowseCallback = test_browse_cb_v1;
        breq.pQueryContext = &bst;
        DNS_SERVICE_CANCEL bcan = { NULL };

        CHECK(fnBrowse(&breq, &bcan) == DNS_REQUEST_PENDING);
        CHECK(WaitForSingleObject(bst.ev_hit, 5000) == WAIT_OBJECT_0);
        CHECK(bst.cb_tid != 0 && bst.cb_tid != main_tid);
        CHECK(bst.saw_ptr >= 1 && bst.saw_srv >= 1 && bst.saw_txt >= 1 && bst.saw_a >= 1 && bst.saw_aaaa >= 1);

        /* Wrong-tag cancel rejected */
        CHECK(fnResCan(&bcan) == ERROR_INVALID_PARAMETER);
        CHECK(fnRegCan(&bcan) == ERROR_INVALID_PARAMETER);

        CHECK(fnBrCan(&bcan) == ERROR_SUCCESS);
        CHECK(WaitForSingleObject(bst.ev_cancel, 5000) == WAIT_OBJECT_0);
        CHECK(bst.saw_cancel == 1);
        CHECK(fnBrCan(&bcan) == ERROR_CANCELLED);
        free_browse_state(&bst);
    }

    /* 5d. DnsServiceBrowse V1 self-cancel from inside callback (must not deadlock) */
    {
        browse_cb_state bst;
        init_browse_state(&bst, inst_alpha, NULL);
        DNS_SERVICE_CANCEL bcan = { NULL };
        bst.cancel_inside = 1;
        bst.self_cancel = &bcan;
        bst.self_cancel_rc = (DNS_STATUS)-1;

        DNS_SERVICE_BROWSE_REQUEST breq = { 0 };
        breq.Version = DNS_QUERY_REQUEST_VERSION1;
        breq.QueryName = svc_type;
        breq.pBrowseCallback = test_browse_cb_v1;
        breq.pQueryContext = &bst;

        CHECK(fnBrowse(&breq, &bcan) == DNS_REQUEST_PENDING);
        CHECK(WaitForSingleObject(bst.ev_cancel, 5000) == WAIT_OBJECT_0);
        CHECK(bst.saw_ptr >= 1 && bst.self_cancel_rc == ERROR_SUCCESS && bst.saw_cancel == 1);
        free_browse_state(&bst);
    }

    /* 5e. DnsServiceBrowse V2 (existing + dynamically registered Beta + goodbye on Alpha deregister) */
    browse_cb_state bst_v2;
    init_browse_state(&bst_v2, inst_alpha, inst_beta);
    DNS_SERVICE_CANCEL bcan_v2 = { NULL };
    {
        DNS_SERVICE_BROWSE_REQUEST breq = { 0 };
        breq.Version = DNS_QUERY_REQUEST_VERSION2;
        breq.QueryName = svc_type;
        breq.pBrowseCallbackV2 = test_browse_cb_v2;
        breq.pQueryContext = &bst_v2;

        CHECK(fnBrowse(&breq, &bcan_v2) == DNS_REQUEST_PENDING);
        CHECK(WaitForSingleObject(bst_v2.ev_hit, 5000) == WAIT_OBJECT_0);
        CHECK(bst_v2.bad_ver == 0 && bst_v2.saw_ptr >= 1);
    }

    /* Register Beta with NULL host & NULL IPs (verifies defaults + dynamic delivery to active V2 browse) */
    PDNS_SERVICE_INSTANCE beta_inst = fnSvcCtor(inst_beta, NULL, NULL, NULL, 41235, 1, 2, 0, NULL, NULL);
    CHECK(beta_inst != NULL);
    reg_cb_state reg_beta_st = { 0 };
    reg_beta_st.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DNS_SERVICE_REGISTER_REQUEST reg_beta_req = { 0 };
    reg_beta_req.Version = DNS_QUERY_REQUEST_VERSION1;
    reg_beta_req.pServiceInstance = beta_inst;
    reg_beta_req.pRegisterCompletionCallback = test_reg_cb;
    reg_beta_req.pQueryContext = &reg_beta_st;

    ResetEvent(bst_v2.ev_hit);
    CHECK(fnReg(&reg_beta_req, NULL) == DNS_REQUEST_PENDING);
    CHECK(WaitForSingleObject(reg_beta_st.ev, 5000) == WAIT_OBJECT_0);
    CHECK(reg_beta_st.status == ERROR_SUCCESS && reg_beta_st.inst != NULL);
    if (reg_beta_st.inst) {
        CHECK(reg_beta_st.inst->pszHostName && reg_beta_st.inst->pszHostName[0] != 0);
        g_fnSvcFree(reg_beta_st.inst);
        reg_beta_st.inst = NULL;
    }
    CHECK(WaitForSingleObject(bst_v2.ev_hit, 5000) == WAIT_OBJECT_0);
    CHECK(bst_v2.saw_ptr2 >= 1);

    /* Meta-query browse (_services._dns-sd._udp.local) discovers our service type */
    {
        browse_cb_state meta;
        init_browse_state(&meta, svc_type, NULL);
        DNS_SERVICE_BROWSE_REQUEST mreq = { 0 };
        mreq.Version = DNS_QUERY_REQUEST_VERSION1;
        mreq.QueryName = L"_services._dns-sd._udp.local";
        mreq.pBrowseCallback = test_browse_cb_v1;
        mreq.pQueryContext = &meta;
        DNS_SERVICE_CANCEL mcan = { NULL };
        CHECK(fnBrowse(&mreq, &mcan) == DNS_REQUEST_PENDING);
        CHECK(WaitForSingleObject(meta.ev_hit, 5000) == WAIT_OBJECT_0);
        CHECK(meta.saw_ptr >= 1);
        CHECK(fnBrCan(&mcan) == ERROR_SUCCESS);
        CHECK(WaitForSingleObject(meta.ev_cancel, 5000) == WAIT_OBJECT_0);
        free_browse_state(&meta);
    }

    /* 5f. DnsServiceResolve (Alpha explicit, Beta default IP, Gamma resolve-before-register, NoSuch + cancel) */
    {
        resolve_cb_state rst = { 0 };
        rst.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        DNS_SERVICE_RESOLVE_REQUEST rq = { 0 };
        rq.Version = DNS_QUERY_REQUEST_VERSION1;
        rq.QueryName = inst_alpha;
        rq.pResolveCompletionCallback = test_resolve_cb;
        rq.pQueryContext = &rst;
        DNS_SERVICE_CANCEL rcan = { NULL };

        CHECK(fnRes(&rq, &rcan) == DNS_REQUEST_PENDING);
        CHECK(WaitForSingleObject(rst.ev, 5000) == WAIT_OBJECT_0);
        CHECK(rst.status == ERROR_SUCCESS && rst.cb_tid != 0 && rst.cb_tid != main_tid && rst.teb_err == 0x24681357);
        CHECK(rst.inst != NULL);
        if (rst.inst) {
            CHECK(rst.inst->pszInstanceName && wcscmp(rst.inst->pszInstanceName, inst_alpha) == 0);
            CHECK(rst.inst->pszHostName && wcscmp(rst.inst->pszHostName, host_alpha) == 0);
            CHECK(rst.inst->ip4Address && *rst.inst->ip4Address == alpha_ip4);
            CHECK(rst.inst->ip6Address && memcmp(rst.inst->ip6Address, &alpha_ip6, 16) == 0);
            CHECK(rst.inst->wPort == 41234 && rst.inst->wPriority == 5 && rst.inst->wWeight == 15);
            CHECK(rst.inst->dwPropertyCount == 3);
            g_fnSvcFree(rst.inst);
            rst.inst = NULL;
        }
        /* Completed resolve handle cancel returns ERROR_SUCCESS once without duplicate callback, then ERROR_CANCELLED */
        CHECK(fnResCan(&rcan) == ERROR_SUCCESS);
        CHECK(fnResCan(&rcan) == ERROR_CANCELLED);
        CHECK(rst.count == 1);

        /* Resolve Beta (registered with NULL IP -> default IPv4 populated on resolve) */
        ResetEvent(rst.ev);
        rq.QueryName = inst_beta;
        DNS_SERVICE_CANCEL rcan_b = { NULL };
        CHECK(fnRes(&rq, &rcan_b) == DNS_REQUEST_PENDING);
        CHECK(WaitForSingleObject(rst.ev, 5000) == WAIT_OBJECT_0);
        CHECK(rst.status == ERROR_SUCCESS && rst.inst != NULL);
        if (rst.inst) {
            CHECK(rst.inst->wPort == 41235 && rst.inst->ip4Address != NULL);
            g_fnSvcFree(rst.inst);
            rst.inst = NULL;
        }
        CloseHandle(rst.ev);

        /* Resolve-before-Register for Gamma */
        resolve_cb_state rst_g = { 0 };
        rst_g.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        rq.QueryName = inst_gamma;
        rq.pQueryContext = &rst_g;
        DNS_SERVICE_CANCEL rcan_g = { NULL };
        CHECK(fnRes(&rq, &rcan_g) == DNS_REQUEST_PENDING);

        PDNS_SERVICE_INSTANCE gamma_inst = fnSvcCtor(inst_gamma, NULL, NULL, NULL, 41236, 0, 0, 0, NULL, NULL);
        reg_cb_state reg_g_st = { 0 };
        reg_g_st.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        DNS_SERVICE_REGISTER_REQUEST reg_g_req = { 0 };
        reg_g_req.Version = DNS_QUERY_REQUEST_VERSION1;
        reg_g_req.pServiceInstance = gamma_inst;
        reg_g_req.pRegisterCompletionCallback = test_reg_cb;
        reg_g_req.pQueryContext = &reg_g_st;
        CHECK(fnReg(&reg_g_req, NULL) == DNS_REQUEST_PENDING);
        CHECK(WaitForSingleObject(reg_g_st.ev, 5000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(rst_g.ev, 5000) == WAIT_OBJECT_0);
        CHECK(rst_g.status == ERROR_SUCCESS && rst_g.inst != NULL && rst_g.inst->wPort == 41236 && rst_g.inst->ip4Address != NULL);
        if (rst_g.inst) g_fnSvcFree(rst_g.inst);
        if (reg_g_st.inst) g_fnSvcFree(reg_g_st.inst);
        CloseHandle(rst_g.ev);

        /* Clean up Gamma */
        ResetEvent(reg_g_st.ev);
        reg_g_st.inst = NULL;
        CHECK(fnDeReg(&reg_g_req, NULL) == DNS_REQUEST_PENDING);
        CHECK(WaitForSingleObject(reg_g_st.ev, 5000) == WAIT_OBJECT_0);
        if (reg_g_st.inst) g_fnSvcFree(reg_g_st.inst);
        CloseHandle(reg_g_st.ev);
        g_fnSvcFree(gamma_inst);

        /* Resolve non-existent service + DnsServiceResolveCancel -> ERROR_CANCELLED */
        resolve_cb_state rst_c = { 0 };
        rst_c.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        rq.QueryName = inst_nosuch;
        rq.pQueryContext = &rst_c;
        DNS_SERVICE_CANCEL rcan_c = { NULL };
        CHECK(fnRes(&rq, &rcan_c) == DNS_REQUEST_PENDING);
        CHECK(fnResCan(&rcan_c) == ERROR_SUCCESS);
        CHECK(WaitForSingleObject(rst_c.ev, 5000) == WAIT_OBJECT_0);
        CHECK(rst_c.status == ERROR_CANCELLED && rst_c.inst == NULL && rst_c.count == 1);
        CHECK(fnResCan(&rcan_c) == ERROR_CANCELLED);
        CloseHandle(rst_c.ev);
    }

    /* 5g. DnsStartMulticastQuery & DnsStopMulticastQuery (PTR, SRV, TXT, A, AAAA, ANY + stop-from-inside-callback) */
    {
        const struct { PCWSTR name; WORD type; } qcases[] = {
            { svc_type, DNS_TYPE_PTR },
            { inst_alpha, DNS_TYPE_SRV },
            { inst_alpha, DNS_TYPE_TEXT },
            { host_alpha, DNS_TYPE_A },
            { host_alpha, DNS_TYPE_AAAA },
            { host_alpha, DNS_TYPE_ANY },
        };
        for (int i = 0; i < 6; i++) {
            mdns_cb_state mst;
            memset(&mst, 0, sizeof mst);
            InitializeCriticalSection(&mst.cs);
            mst.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            MDNS_QUERY_HANDLE mh;
            memset(&mh, 0, sizeof mh);
            mst.expected_handle = &mh;
            mst.expected_opts = 0x100000001ULL;

            MDNS_QUERY_REQUEST mreq = { 0 };
            mreq.Version = DNS_QUERY_REQUEST_VERSION1;
            mreq.Query = qcases[i].name;
            mreq.QueryType = qcases[i].type;
            mreq.QueryOptions = mst.expected_opts;
            mreq.pQueryCallback = test_mdns_cb;
            mreq.pQueryContext = &mst;

            CHECK(fnStartMdns(&mreq, &mh) == ERROR_SUCCESS);
            CHECK(wcscmp(mh.nameBuf, qcases[i].name) == 0 && mh.wType == qcases[i].type);
            CHECK(WaitForSingleObject(mst.ev, 5000) == WAIT_OBJECT_0);
            CHECK(mst.cb_tid != 0 && mst.cb_tid != main_tid);
            CHECK(mst.handle_ok && mst.ver_ok && mst.opts_ok);
            if (qcases[i].type == DNS_TYPE_PTR) CHECK(mst.ptr_cnt >= 2); /* Alpha + Beta */
            if (qcases[i].type == DNS_TYPE_SRV) CHECK(mst.srv_cnt == 1 && mst.srv_port == 41234 && mst.srv_prio == 5 && mst.srv_weight == 15);
            if (qcases[i].type == DNS_TYPE_TEXT) CHECK(mst.txt_cnt == 1 && mst.saw_txt_ver && mst.saw_txt_path && mst.saw_txt_flag);
            if (qcases[i].type == DNS_TYPE_A)   CHECK(mst.a_cnt == 1 && mst.a_ip == alpha_ip4);
            if (qcases[i].type == DNS_TYPE_AAAA) CHECK(mst.aaaa_cnt == 1 && memcmp(mst.aaaa_ip, &alpha_ip6, 16) == 0);
            if (qcases[i].type == DNS_TYPE_ANY) CHECK(mst.a_cnt == 1 && mst.aaaa_cnt == 1);

            CHECK(fnStopMdns(&mh) == ERROR_SUCCESS);
            CHECK(fnStopMdns(&mh) == ERROR_CANCELLED);
            CloseHandle(mst.ev);
            DeleteCriticalSection(&mst.cs);
        }

        /* Stop from inside MDNS_QUERY_CALLBACK (must not deadlock) */
        mdns_cb_state mst;
        memset(&mst, 0, sizeof mst);
        InitializeCriticalSection(&mst.cs);
        mst.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        MDNS_QUERY_HANDLE mh;
        memset(&mh, 0, sizeof mh);
        mst.expected_handle = &mh;
        mst.stop_inside = 1;
        mst.self_stop_rc = (DNS_STATUS)-1;

        MDNS_QUERY_REQUEST mreq = { 0 };
        mreq.Version = DNS_QUERY_REQUEST_VERSION1;
        mreq.Query = host_alpha;
        mreq.QueryType = DNS_TYPE_A;
        mreq.pQueryCallback = test_mdns_cb;
        mreq.pQueryContext = &mst;
        CHECK(fnStartMdns(&mreq, &mh) == ERROR_SUCCESS);
        CHECK(WaitForSingleObject(mst.ev, 5000) == WAIT_OBJECT_0);
        CHECK(mst.a_cnt == 1 && mst.self_stop_rc == ERROR_SUCCESS);
        CHECK(fnStopMdns(&mh) == ERROR_CANCELLED);
        CloseHandle(mst.ev);
        DeleteCriticalSection(&mst.cs);
    }

    /* 5h. DnsServiceDeRegister (triggers goodbye PTR on active V2 browse + active multicast queries,
     * preserves _services meta-entry while Beta remains, avoids shared host A goodbye, double-deregister -> ERROR_NOT_FOUND) */
    {
        /* Keep a meta-browser + active PTR/SRV/A multicast queries open across Alpha & Beta deregistrations (M3 + N3) */
        browse_cb_state meta_m3;
        init_browse_state(&meta_m3, svc_type, NULL);
        DNS_SERVICE_BROWSE_REQUEST meta_req = { 0 };
        meta_req.Version = DNS_QUERY_REQUEST_VERSION1;
        meta_req.QueryName = L"_services._dns-sd._udp.local";
        meta_req.pBrowseCallback = test_browse_cb_v1;
        meta_req.pQueryContext = &meta_m3;
        DNS_SERVICE_CANCEL meta_can = { NULL };
        CHECK(fnBrowse(&meta_req, &meta_can) == DNS_REQUEST_PENDING);
        CHECK(WaitForSingleObject(meta_m3.ev_hit, 5000) == WAIT_OBJECT_0);
        CHECK(meta_m3.saw_ptr == 1 && meta_m3.saw_bye == 0);

        mdns_cb_state mq_ptr, mq_srv, mq_a;
        MDNS_QUERY_HANDLE mh_ptr, mh_srv, mh_a;
        memset(&mq_ptr, 0, sizeof mq_ptr); InitializeCriticalSection(&mq_ptr.cs);
        mq_ptr.ev = CreateEventW(NULL, TRUE, FALSE, NULL); mq_ptr.ev_bye = CreateEventW(NULL, TRUE, FALSE, NULL);
        mq_ptr.expected_handle = &mh_ptr;
        memset(&mq_srv, 0, sizeof mq_srv); InitializeCriticalSection(&mq_srv.cs);
        mq_srv.ev = CreateEventW(NULL, TRUE, FALSE, NULL); mq_srv.ev_bye = CreateEventW(NULL, TRUE, FALSE, NULL);
        mq_srv.expected_handle = &mh_srv;
        memset(&mq_a, 0, sizeof mq_a); InitializeCriticalSection(&mq_a.cs);
        mq_a.ev = CreateEventW(NULL, TRUE, FALSE, NULL); mq_a.ev_bye = CreateEventW(NULL, TRUE, FALSE, NULL);
        mq_a.expected_handle = &mh_a;

        MDNS_QUERY_REQUEST q_ptr = { 0 }, q_srv = { 0 }, q_a = { 0 };
        q_ptr.Version = DNS_QUERY_REQUEST_VERSION1; q_ptr.Query = svc_type;   q_ptr.QueryType = DNS_TYPE_PTR; q_ptr.pQueryCallback = test_mdns_cb; q_ptr.pQueryContext = &mq_ptr;
        q_srv.Version = DNS_QUERY_REQUEST_VERSION1; q_srv.Query = inst_alpha; q_srv.QueryType = DNS_TYPE_SRV; q_srv.pQueryCallback = test_mdns_cb; q_srv.pQueryContext = &mq_srv;
        q_a.Version   = DNS_QUERY_REQUEST_VERSION1; q_a.Query   = host_alpha; q_a.QueryType   = DNS_TYPE_A;   q_a.pQueryCallback   = test_mdns_cb; q_a.pQueryContext   = &mq_a;
        CHECK(fnStartMdns(&q_ptr, &mh_ptr) == ERROR_SUCCESS);
        CHECK(fnStartMdns(&q_srv, &mh_srv) == ERROR_SUCCESS);
        CHECK(fnStartMdns(&q_a,   &mh_a)   == ERROR_SUCCESS);
        CHECK(WaitForSingleObject(mq_ptr.ev, 5000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(mq_srv.ev, 5000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(mq_a.ev,   5000) == WAIT_OBJECT_0);

        ResetEvent(reg_alpha_st.ev);
        reg_alpha_st.inst = NULL;
        CHECK(fnDeReg(&reg_alpha_req, NULL) == DNS_REQUEST_PENDING);
        CHECK(WaitForSingleObject(reg_alpha_st.ev, 5000) == WAIT_OBJECT_0);
        CHECK(reg_alpha_st.status == ERROR_SUCCESS && reg_alpha_st.inst != NULL);
        if (reg_alpha_st.inst) { g_fnSvcFree(reg_alpha_st.inst); reg_alpha_st.inst = NULL; }
        CHECK(WaitForSingleObject(bst_v2.ev_bye, 5000) == WAIT_OBJECT_0);
        CHECK(bst_v2.saw_bye >= 1);
        /* M3: active multicast queries receive TTL=0 PTR and SRV goodbyes, never shared host A goodbye */
        CHECK(WaitForSingleObject(mq_ptr.ev_bye, 5000) == WAIT_OBJECT_0 && mq_ptr.bye_ptr_cnt >= 1);
        CHECK(WaitForSingleObject(mq_srv.ev_bye, 5000) == WAIT_OBJECT_0 && mq_srv.bye_srv_cnt >= 1);
        CHECK(mq_a.bye_a_cnt == 0);
        /* M3: Beta still shares svc_type, so _services meta-browser MUST NOT have received a goodbye yet */
        CHECK(WaitForSingleObject(meta_m3.ev_bye, 50) == WAIT_TIMEOUT && meta_m3.saw_bye == 0);
        CHECK(fnDeReg(&reg_alpha_req, NULL) == ERROR_NOT_FOUND);

        /* Deregistered Alpha is no longer locally resolvable */
        resolve_cb_state rst_gone = { 0 };
        rst_gone.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        DNS_SERVICE_RESOLVE_REQUEST rq = { 0 };
        rq.Version = DNS_QUERY_REQUEST_VERSION1;
        rq.QueryName = inst_alpha;
        rq.pResolveCompletionCallback = test_resolve_cb;
        rq.pQueryContext = &rst_gone;
        DNS_SERVICE_CANCEL rcan_gone = { NULL };
        CHECK(fnRes(&rq, &rcan_gone) == DNS_REQUEST_PENDING);
        CHECK(fnResCan(&rcan_gone) == ERROR_SUCCESS);
        CHECK(WaitForSingleObject(rst_gone.ev, 5000) == WAIT_OBJECT_0);
        CHECK(rst_gone.status == ERROR_CANCELLED && rst_gone.inst == NULL);
        CloseHandle(rst_gone.ev);

        /* Clean up Beta -> NOW last service of svc_type is gone, so meta-browser DOES receive TTL=0 goodbye */
        ResetEvent(reg_beta_st.ev);
        reg_beta_st.inst = NULL;
        CHECK(fnDeReg(&reg_beta_req, NULL) == DNS_REQUEST_PENDING);
        CHECK(WaitForSingleObject(reg_beta_st.ev, 5000) == WAIT_OBJECT_0);
        if (reg_beta_st.inst) g_fnSvcFree(reg_beta_st.inst);
        CHECK(WaitForSingleObject(meta_m3.ev_bye, 5000) == WAIT_OBJECT_0 && meta_m3.saw_bye >= 1);

        CHECK(fnStopMdns(&mh_ptr) == ERROR_SUCCESS);
        CHECK(fnStopMdns(&mh_srv) == ERROR_SUCCESS);
        CHECK(fnStopMdns(&mh_a)   == ERROR_SUCCESS);
        CloseHandle(mq_ptr.ev); CloseHandle(mq_ptr.ev_bye); DeleteCriticalSection(&mq_ptr.cs);
        CloseHandle(mq_srv.ev); CloseHandle(mq_srv.ev_bye); DeleteCriticalSection(&mq_srv.cs);
        CloseHandle(mq_a.ev);   CloseHandle(mq_a.ev_bye);   DeleteCriticalSection(&mq_a.cs);

        CHECK(fnBrCan(&meta_can) == ERROR_SUCCESS);
        CHECK(WaitForSingleObject(meta_m3.ev_cancel, 5000) == WAIT_OBJECT_0);
        free_browse_state(&meta_m3);

        CHECK(fnBrCan(&bcan_v2) == ERROR_SUCCESS);
        CHECK(WaitForSingleObject(bst_v2.ev_cancel, 5000) == WAIT_OBJECT_0);
        CHECK(bst_v2.saw_cancel == 1 && bst_v2.bad_ver == 0);
        free_browse_state(&bst_v2);
    }

    /* 5i. Review regression tests: H1 (bad/RO guest pointers & guard-page strings), M4 (oversized property count),
     * L3 (multiple trailing dots / bare "."), M7 (NULL-IP browse additional A + multicast A), M5/L1 (CNAME + malformed wire packets) */
    {
        /* H1: unmapped, PAGE_READONLY, and PAGE_NOACCESS guard-page probes across all 9 exports */
        BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        BYTE *guard_pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro_page != NULL && guard_pair != NULL);
        if (ro_page && guard_pair) {
            DWORD oldp = 0;
            /* Unterminated UTF-16 string right at the end of a RW page followed by PAGE_NOACCESS */
            WCHAR *unterm = (WCHAR *)(guard_pair + 4096 - 8);
            unterm[0] = L'a'; unterm[1] = L'b'; unterm[2] = L'c'; unterm[3] = L'd';
            CHECK(VirtualProtect(guard_pair + 4096, 4096, PAGE_NOACCESS, &oldp));

            void *bad_ptr = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
            CHECK(bad_ptr != NULL);
            if (bad_ptr) {
            DNS_SERVICE_CANCEL valid_can = { NULL };
            MDNS_QUERY_HANDLE valid_mh;
            memset(&valid_mh, 0, sizeof valid_mh);

            /* Browse & BrowseCancel */
            CHECK(fnBrowse((PDNS_SERVICE_BROWSE_REQUEST)bad_ptr, &valid_can) == ERROR_INVALID_PARAMETER);
            DNS_SERVICE_BROWSE_REQUEST breq = { 0 };
            breq.Version = DNS_QUERY_REQUEST_VERSION1; breq.QueryName = svc_type; breq.pBrowseCallback = test_browse_cb_v1;
            CHECK(fnBrowse(&breq, (PDNS_SERVICE_CANCEL)ro_page) == ERROR_INVALID_PARAMETER);
            CHECK(fnBrowse(&breq, (PDNS_SERVICE_CANCEL)bad_ptr) == ERROR_INVALID_PARAMETER);
            breq.QueryName = (PCWSTR)bad_ptr;
            CHECK(fnBrowse(&breq, &valid_can) == ERROR_INVALID_PARAMETER);
            breq.QueryName = unterm;
            CHECK(fnBrowse(&breq, &valid_can) == ERROR_INVALID_PARAMETER);
            CHECK(fnBrCan((PDNS_SERVICE_CANCEL)bad_ptr) == ERROR_INVALID_PARAMETER);

            /* Register, RegisterCancel, DeRegister */
            CHECK(fnReg((PDNS_SERVICE_REGISTER_REQUEST)bad_ptr, NULL) == ERROR_INVALID_PARAMETER);
            DNS_SERVICE_REGISTER_REQUEST rreq = { 0 };
            rreq.Version = DNS_QUERY_REQUEST_VERSION1;
            rreq.pServiceInstance = alpha_inst;
            rreq.pRegisterCompletionCallback = test_reg_cb;
            CHECK(fnReg(&rreq, (PDNS_SERVICE_CANCEL)ro_page) == ERROR_INVALID_PARAMETER);
            rreq.pServiceInstance = (PDNS_SERVICE_INSTANCE)bad_ptr;
            CHECK(fnReg(&rreq, NULL) == ERROR_INVALID_PARAMETER);
            CHECK(fnDeReg((PDNS_SERVICE_REGISTER_REQUEST)bad_ptr, NULL) == ERROR_INVALID_PARAMETER);
            CHECK(fnDeReg(&rreq, NULL) == ERROR_INVALID_PARAMETER);

            DNS_SERVICE_INSTANCE bad_inst = { 0 };
            rreq.pServiceInstance = &bad_inst;
            bad_inst.pszInstanceName = (PWSTR)bad_ptr;
            CHECK(fnReg(&rreq, NULL) == ERROR_INVALID_PARAMETER);
            CHECK(fnDeReg(&rreq, NULL) == ERROR_INVALID_PARAMETER);
            bad_inst.pszInstanceName = unterm;
            CHECK(fnReg(&rreq, NULL) == ERROR_INVALID_PARAMETER);
            bad_inst.pszInstanceName = inst_alpha;
            bad_inst.pszHostName = (PWSTR)bad_ptr;
            CHECK(fnReg(&rreq, NULL) == ERROR_INVALID_PARAMETER);
            bad_inst.pszHostName = NULL;
            bad_inst.ip4Address = (PIP4_ADDRESS)bad_ptr;
            CHECK(fnReg(&rreq, NULL) == ERROR_INVALID_PARAMETER);
            bad_inst.ip4Address = NULL;
            bad_inst.ip6Address = (PIP6_ADDRESS)bad_ptr;
            CHECK(fnReg(&rreq, NULL) == ERROR_INVALID_PARAMETER);
            bad_inst.ip6Address = NULL;
            bad_inst.dwPropertyCount = 1;
            bad_inst.keys = (PWSTR *)bad_ptr; bad_inst.values = (PWSTR *)bad_ptr;
            CHECK(fnReg(&rreq, NULL) == ERROR_INVALID_PARAMETER);
            PWSTR bad_k[1] = { (PWSTR)bad_ptr }, good_k[1] = { (PWSTR)L"k" }, bad_v[1] = { (PWSTR)bad_ptr };
            bad_inst.keys = bad_k; bad_inst.values = bad_v;
            CHECK(fnReg(&rreq, NULL) == ERROR_INVALID_PARAMETER);
            bad_inst.keys = good_k; bad_inst.values = bad_v;
            CHECK(fnReg(&rreq, NULL) == ERROR_INVALID_PARAMETER);
            CHECK(fnRegCan((PDNS_SERVICE_CANCEL)bad_ptr) == ERROR_INVALID_PARAMETER);

            /* Resolve & ResolveCancel */
            CHECK(fnRes((PDNS_SERVICE_RESOLVE_REQUEST)bad_ptr, &valid_can) == ERROR_INVALID_PARAMETER);
            DNS_SERVICE_RESOLVE_REQUEST resreq = { 0 };
            resreq.Version = DNS_QUERY_REQUEST_VERSION1; resreq.QueryName = inst_alpha; resreq.pResolveCompletionCallback = test_resolve_cb;
            CHECK(fnRes(&resreq, (PDNS_SERVICE_CANCEL)ro_page) == ERROR_INVALID_PARAMETER);
            resreq.QueryName = (PWSTR)bad_ptr;
            CHECK(fnRes(&resreq, &valid_can) == ERROR_INVALID_PARAMETER);
            resreq.QueryName = unterm;
            CHECK(fnRes(&resreq, &valid_can) == ERROR_INVALID_PARAMETER);
            CHECK(fnResCan((PDNS_SERVICE_CANCEL)bad_ptr) == ERROR_INVALID_PARAMETER);

            /* MulticastQuery Start & Stop */
            CHECK(fnStartMdns((PMDNS_QUERY_REQUEST)bad_ptr, &valid_mh) == ERROR_INVALID_PARAMETER);
            MDNS_QUERY_REQUEST mreq = { 0 };
            mreq.Version = DNS_QUERY_REQUEST_VERSION1; mreq.Query = svc_type; mreq.QueryType = DNS_TYPE_PTR; mreq.pQueryCallback = test_mdns_cb;
            CHECK(fnStartMdns(&mreq, (PMDNS_QUERY_HANDLE)ro_page) == ERROR_INVALID_PARAMETER);
            CHECK(fnStartMdns(&mreq, (PMDNS_QUERY_HANDLE)bad_ptr) == ERROR_INVALID_PARAMETER);
            mreq.Query = (PCWSTR)bad_ptr;
            CHECK(fnStartMdns(&mreq, &valid_mh) == ERROR_INVALID_PARAMETER);
            mreq.Query = unterm;
            CHECK(fnStartMdns(&mreq, &valid_mh) == ERROR_INVALID_PARAMETER);
            CHECK(fnStopMdns((PMDNS_QUERY_HANDLE)bad_ptr) == ERROR_INVALID_PARAMETER);
            CHECK(fnStopMdns((PMDNS_QUERY_HANDLE)ro_page) == ERROR_INVALID_PARAMETER);

            VirtualFree(bad_ptr, 0, MEM_RELEASE);
            }
            VirtualFree(ro_page, 0, MEM_RELEASE);
            VirtualFree(guard_pair, 0, MEM_RELEASE);
        }

        /* M4: oversized dwPropertyCount (> 4096) rejected to prevent 16-bit wDataLength overflow */
        {
            enum { BIG_CNT = 5000 };
            PWSTR *bkeys = (PWSTR *)calloc(BIG_CNT, sizeof(PWSTR));
            PWSTR *bvals = (PWSTR *)calloc(BIG_CNT, sizeof(PWSTR));
            CHECK(bkeys && bvals);
            if (bkeys && bvals) {
                for (int i = 0; i < BIG_CNT; i++) { bkeys[i] = (PWSTR)L"k"; bvals[i] = (PWSTR)L"v"; }
                DNS_SERVICE_INSTANCE big_inst = { 0 };
                big_inst.pszInstanceName = inst_alpha;
                big_inst.dwPropertyCount = BIG_CNT;
                big_inst.keys = bkeys;
                big_inst.values = bvals;
                DNS_SERVICE_REGISTER_REQUEST rreq = { 0 };
                rreq.Version = DNS_QUERY_REQUEST_VERSION1;
                rreq.pServiceInstance = &big_inst;
                rreq.pRegisterCompletionCallback = test_reg_cb;
                CHECK(fnReg(&rreq, NULL) == ERROR_INVALID_PARAMETER);
            }
            free(bkeys);
            free(bvals);
        }

        /* L3: bare "." and multiple trailing dots rejected across DNS-SD & mDNS APIs */
        {
            static const WCHAR *bad_names[] = { L".", L"..", L"...", L"bad..local", L"_tt._tcp.local.." };
            DNS_SERVICE_CANCEL c = { NULL };
            MDNS_QUERY_HANDLE mh;
            memset(&mh, 0, sizeof mh);
            for (int i = 0; i < 5; i++) {
                DNS_SERVICE_BROWSE_REQUEST br = { 0 };
                br.Version = DNS_QUERY_REQUEST_VERSION1; br.QueryName = bad_names[i]; br.pBrowseCallback = test_browse_cb_v1;
                CHECK(fnBrowse(&br, &c) == ERROR_INVALID_PARAMETER);

                DNS_SERVICE_RESOLVE_REQUEST rs = { 0 };
                rs.Version = DNS_QUERY_REQUEST_VERSION1; rs.QueryName = (PWSTR)bad_names[i]; rs.pResolveCompletionCallback = test_resolve_cb;
                CHECK(fnRes(&rs, &c) == ERROR_INVALID_PARAMETER);

                DNS_SERVICE_INSTANCE bi = { 0 }; bi.pszInstanceName = (PWSTR)bad_names[i];
                DNS_SERVICE_REGISTER_REQUEST rg = { 0 };
                rg.Version = DNS_QUERY_REQUEST_VERSION1; rg.pServiceInstance = &bi; rg.pRegisterCompletionCallback = test_reg_cb;
                CHECK(fnReg(&rg, NULL) == ERROR_INVALID_PARAMETER);

                MDNS_QUERY_REQUEST mq = { 0 };
                mq.Version = DNS_QUERY_REQUEST_VERSION1; mq.Query = bad_names[i]; mq.QueryType = DNS_TYPE_A; mq.pQueryCallback = test_mdns_cb;
                CHECK(fnStartMdns(&mq, &mh) == ERROR_INVALID_PARAMETER);
            }
        }

        /* M7: NULL-IP registered service advertises effective A record in browse Additional section & A query */
        {
            WCHAR ntype[80], ninst[128], nhost[80];
            swprintf(ntype, 80, L"_tt332n-%lu._tcp.local", (unsigned long)pid);
            swprintf(ninst, 128, L"NullSvc._tt332n-%lu._tcp.local", (unsigned long)pid);
            swprintf(nhost, 80, L"tt332nhost-%lu.local", (unsigned long)pid);
            PDNS_SERVICE_INSTANCE nsvc = fnSvcCtor(ninst, nhost, NULL, NULL, 41299, 0, 0, 0, NULL, NULL);
            CHECK(nsvc != NULL);
            if (nsvc) {
                reg_cb_state nrst = { 0 };
                nrst.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                DNS_SERVICE_REGISTER_REQUEST nreq = { 0 };
                nreq.Version = DNS_QUERY_REQUEST_VERSION1;
                nreq.pServiceInstance = nsvc;
                nreq.pRegisterCompletionCallback = test_reg_cb;
                nreq.pQueryContext = &nrst;
                CHECK(fnReg(&nreq, NULL) == DNS_REQUEST_PENDING);
                CHECK(WaitForSingleObject(nrst.ev, 5000) == WAIT_OBJECT_0 && nrst.status == ERROR_SUCCESS);
                if (nrst.inst) {
                    /* Register callback preserves caller's explicit NULL ip4/ip6 */
                    CHECK(nrst.inst->ip4Address == NULL && nrst.inst->ip6Address == NULL);
                    g_fnSvcFree(nrst.inst); nrst.inst = NULL;
                }

                /* Browse Additional section MUST include effective A record */
                browse_cb_state nbst;
                init_browse_state(&nbst, ninst, NULL);
                DNS_SERVICE_BROWSE_REQUEST nbr = { 0 };
                nbr.Version = DNS_QUERY_REQUEST_VERSION1; nbr.QueryName = ntype; nbr.pBrowseCallback = test_browse_cb_v1; nbr.pQueryContext = &nbst;
                DNS_SERVICE_CANCEL nbcan = { NULL };
                CHECK(fnBrowse(&nbr, &nbcan) == DNS_REQUEST_PENDING);
                CHECK(WaitForSingleObject(nbst.ev_hit, 5000) == WAIT_OBJECT_0);
                CHECK(nbst.saw_ptr >= 1 && nbst.saw_a >= 1);
                CHECK(fnBrCan(&nbcan) == ERROR_SUCCESS);
                CHECK(WaitForSingleObject(nbst.ev_cancel, 5000) == WAIT_OBJECT_0);
                free_browse_state(&nbst);

                /* Multicast A query for nhost MUST return effective A record */
                mdns_cb_state nmst;
                memset(&nmst, 0, sizeof nmst); InitializeCriticalSection(&nmst.cs);
                nmst.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                MDNS_QUERY_HANDLE nmh; memset(&nmh, 0, sizeof nmh);
                nmst.expected_handle = &nmh;
                MDNS_QUERY_REQUEST nmq = { 0 };
                nmq.Version = DNS_QUERY_REQUEST_VERSION1; nmq.Query = nhost; nmq.QueryType = DNS_TYPE_A;
                nmq.pQueryCallback = test_mdns_cb; nmq.pQueryContext = &nmst;
                CHECK(fnStartMdns(&nmq, &nmh) == ERROR_SUCCESS);
                CHECK(WaitForSingleObject(nmst.ev, 5000) == WAIT_OBJECT_0);
                CHECK(nmst.a_cnt == 1 && nmst.a_ip != 0);
                CHECK(fnStopMdns(&nmh) == ERROR_SUCCESS);
                CloseHandle(nmst.ev); DeleteCriticalSection(&nmst.cs);

                ResetEvent(nrst.ev); nrst.inst = NULL;
                CHECK(fnDeReg(&nreq, NULL) == DNS_REQUEST_PENDING);
                CHECK(WaitForSingleObject(nrst.ev, 5000) == WAIT_OBJECT_0);
                if (nrst.inst) g_fnSvcFree(nrst.inst);
                CloseHandle(nrst.ev);
                g_fnSvcFree(nsvc);
            }
        }

        /* M5 + L1: wire mDNS CNAME delivery + malformed packet rejection (when host multicast loopback is available) */
        {
            char cname_owner_a[64], cname_tgt_a[64];
            WCHAR cname_owner_w[64], cname_tgt_w[64];
            snprintf(cname_owner_a, sizeof cname_owner_a, "tt332cn-%lu", (unsigned long)pid);
            snprintf(cname_tgt_a, sizeof cname_tgt_a, "tt332tg-%lu", (unsigned long)pid);
            swprintf(cname_owner_w, 64, L"tt332cn-%lu.local", (unsigned long)pid);
            swprintf(cname_tgt_w, 64, L"tt332tg-%lu.local", (unsigned long)pid);

            mdns_cb_state cmst;
            memset(&cmst, 0, sizeof cmst); InitializeCriticalSection(&cmst.cs);
            cmst.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            MDNS_QUERY_HANDLE cmh; memset(&cmh, 0, sizeof cmh);
            cmst.expected_handle = &cmh;
            MDNS_QUERY_REQUEST cmq = { 0 };
            cmq.Version = DNS_QUERY_REQUEST_VERSION1; cmq.Query = cname_owner_w; cmq.QueryType = DNS_TYPE_CNAME;
            cmq.pQueryCallback = test_mdns_cb; cmq.pQueryContext = &cmst;
            CHECK(fnStartMdns(&cmq, &cmh) == ERROR_SUCCESS);

            SOCKET us = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (us != INVALID_SOCKET) {
                struct sockaddr_in dst;
                memset(&dst, 0, sizeof dst);
                dst.sin_family = AF_INET;
                dst.sin_port = htons(5353);
                dst.sin_addr.s_addr = inet_addr("224.0.0.251");
                DWORD loop = 1;
                setsockopt(us, IPPROTO_IP, IP_MULTICAST_LOOP, (const char *)&loop, sizeof loop);

                /* Send malformed packets (non-zero OPCODE, non-zero RCODE, compression loop, truncated RR) */
                BYTE bad1[12] = { 0,0, 0x88,0x00, 0,0, 0,1, 0,0, 0,0 }; /* OPCODE=1 */
                BYTE bad2[12] = { 0,0, 0x84,0x03, 0,0, 0,1, 0,0, 0,0 }; /* RCODE=3 */
                BYTE bad3[16] = { 0,0, 0x84,0x00, 0,0, 0,1, 0,0, 0,0, 0xC0,0x0C, 0,1 }; /* self-loop ptr */
                sendto(us, (const char *)bad1, sizeof bad1, 0, (const struct sockaddr *)&dst, sizeof dst);
                sendto(us, (const char *)bad2, sizeof bad2, 0, (const struct sockaddr *)&dst, sizeof dst);
                sendto(us, (const char *)bad3, sizeof bad3, 0, (const struct sockaddr *)&dst, sizeof dst);

                /* Build a valid RFC 6762 mDNS CNAME response packet */
                BYTE pkt[256];
                size_t pos = 0;
                memset(pkt, 0, 12);
                pkt[2] = 0x84; pkt[7] = 1; /* QR=1, AA=1, ANCOUNT=1 */
                pos = 12;
                size_t ol = strlen(cname_owner_a), tl = strlen(cname_tgt_a);
                pkt[pos++] = (BYTE)ol; memcpy(pkt + pos, cname_owner_a, ol); pos += ol;
                pkt[pos++] = 5; memcpy(pkt + pos, "local", 5); pos += 5;
                pkt[pos++] = 0;
                pkt[pos++] = 0; pkt[pos++] = DNS_TYPE_CNAME;
                pkt[pos++] = 0x80; pkt[pos++] = 1; /* IN + cache-flush */
                pkt[pos++] = 0; pkt[pos++] = 0; pkt[pos++] = 0; pkt[pos++] = 60; /* TTL=60 */
                WORD rdlen = (WORD)(1 + tl + 1 + 5 + 1);
                pkt[pos++] = (BYTE)(rdlen >> 8); pkt[pos++] = (BYTE)(rdlen & 0xFF);
                pkt[pos++] = (BYTE)tl; memcpy(pkt + pos, cname_tgt_a, tl); pos += tl;
                pkt[pos++] = 5; memcpy(pkt + pos, "local", 5); pos += 5;
                pkt[pos++] = 0;

                if (sendto(us, (const char *)pkt, (int)pos, 0, (const struct sockaddr *)&dst, sizeof dst) == (int)pos) {
                    if (WaitForSingleObject(cmst.ev, 800) == WAIT_OBJECT_0) {
                        CHECK(cmst.cname_cnt >= 1 && _wcsicmp(cmst.cname_target, cname_tgt_w) == 0);
                    }
                }
                closesocket(us);
            }
            CHECK(fnStopMdns(&cmh) == ERROR_SUCCESS);
            CloseHandle(cmst.ev); DeleteCriticalSection(&cmst.cs);
        }
    }

    CloseHandle(reg_alpha_st.ev);
    CloseHandle(reg_beta_st.ev);
    g_fnSvcFree(alpha_inst);
    g_fnSvcFree(beta_inst);
    FreeLibrary(hdns);
}

/* ---- Tests for the 15 new nsi.dll exports ---- */

struct my_nsi_set_param_ex {
    void *unknown[2];
    const MY_NPI_MODULEID *module;
    UINT_PTR table;
    UINT store;
    UINT action;
    const void *key;
    UINT key_size;
    UINT_PTR param_type;
    const void *data;
    UINT data_size;
    UINT data_offset;
};

struct my_nsi_set_all_ex {
    void *unknown[2];
    const MY_NPI_MODULEID *module;
    UINT_PTR table;
    UINT store;
    UINT action;
    const void *key;
    UINT key_size;
    const void *rw_data;
    UINT rw_size;
};

struct my_nsi_reg_notif_ex {
    void *unknown[2];
    const MY_NPI_MODULEID *module;
    UINT_PTR table;
    void *callback;
    void *context;
    BOOLEAN initial_notification;
    HANDLE *handle;
};

struct my_nsi_dereg_notif_ex {
    void *unknown[2];
    const MY_NPI_MODULEID *module;
    UINT_PTR table;
    HANDLE handle;
};

struct my_nsi_obj_sec_params {
    void *unknown[2];
    const MY_NPI_MODULEID *module;
    UINT_PTR table;
    DWORD sec_info;
    DWORD sec_desc_len;
    void *sec_desc;
};

typedef DWORD (WINAPI *pNsiDeregCb_t)(const MY_NPI_MODULEID *, DWORD, HANDLE);

struct nsi_cb_ctx {
    int calls;
    DWORD last_type;
    int dereg_on_call;
    pNsiDeregCb_t dereg_fn;
    const MY_NPI_MODULEID *mod;
    DWORD table;
    HANDLE *handle_ptr;
};

static void WINAPI test_nsi_change_cb(void *context, void *key_struct, void *param_struct, DWORD notif_type)
{
    (void)key_struct;
    (void)param_struct;
    struct nsi_cb_ctx *c = (struct nsi_cb_ctx *)context;
    if (!c) return;
    c->calls++;
    c->last_type = notif_type;
    if (c->dereg_on_call && c->dereg_fn && c->handle_ptr && *c->handle_ptr) {
        /* Re-entrant deregistration inside callback must NEVER deadlock! */
        HANDLE h = *c->handle_ptr;
        *c->handle_ptr = NULL;
        c->dereg_fn(c->mod, c->table, h);
    }
}

static void test_nsi_extended(NET_LUID lo_luid)
{
    HMODULE hnsi = LoadLibraryA("nsi.dll");
    CHECK(hnsi != NULL);
    if (!hnsi) return;

    typedef DWORD (WINAPI *pNsiAllocPersist_t)(DWORD, const MY_NPI_MODULEID *, DWORD, void **, DWORD, void **, DWORD, void **, DWORD *);
    typedef void  (WINAPI *pNsiFreePersist_t)(void *, void *, void *);
    typedef DWORD (WINAPI *pNsiEnumPersist_t)(DWORD, const MY_NPI_MODULEID *, DWORD, void *, DWORD, void *, DWORD, void *, DWORD *);
    typedef DWORD (WINAPI *pNsiGetPersist_t)(const MY_NPI_MODULEID *, DWORD, const void *, DWORD, void *, DWORD, void *);
    typedef DWORD (WINAPI *pNsiSetPersist_t)(DWORD, const MY_NPI_MODULEID *, DWORD, const void *, DWORD, const void *, DWORD, const void *);
    typedef DWORD (WINAPI *pNsiRegCb_t)(const MY_NPI_MODULEID *, DWORD, void *, void *, BOOLEAN, HANDLE *);
    typedef DWORD (WINAPI *pNsiRegCbEx_t)(struct my_nsi_reg_notif_ex *);
    typedef DWORD (WINAPI *pNsiDeregCbEx_t)(struct my_nsi_dereg_notif_ex *);
    typedef DWORD (WINAPI *pNsiSetParam_t)(DWORD, DWORD, const MY_NPI_MODULEID *, DWORD, const void *, DWORD, UINT_PTR, const void *, DWORD, DWORD);
    typedef DWORD (WINAPI *pNsiSetParamEx_t)(struct my_nsi_set_param_ex *);
    typedef DWORD (WINAPI *pNsiSetAll_t)(DWORD, DWORD, const MY_NPI_MODULEID *, DWORD, const void *, DWORD, const void *, DWORD);
    typedef DWORD (WINAPI *pNsiSetAllEx_t)(struct my_nsi_set_all_ex *);
    typedef DWORD (WINAPI *pNsiObjSec_t)(struct my_nsi_obj_sec_params *);

    pNsiAllocPersist_t fnAllocPersist = (pNsiAllocPersist_t)GetProcAddress(hnsi, "NsiAllocateAndGetPersistentDataWithMaskTable");
    pNsiFreePersist_t  fnFreePersist  = (pNsiFreePersist_t)GetProcAddress(hnsi, "NsiFreePersistentDataWithMaskTable");
    pNsiEnumPersist_t  fnEnumPersist  = (pNsiEnumPersist_t)GetProcAddress(hnsi, "NsiEnumerateObjectsAllPersistentParametersWithMask");
    pNsiGetPersist_t   fnGetPersist   = (pNsiGetPersist_t)GetProcAddress(hnsi, "NsiGetAllPersistentParametersWithMask");
    pNsiSetPersist_t   fnSetPersist   = (pNsiSetPersist_t)GetProcAddress(hnsi, "NsiSetAllPersistentParametersWithMask");
    pNsiRegCb_t        fnRegCb        = (pNsiRegCb_t)GetProcAddress(hnsi, "NsiRegisterChangeNotification");
    pNsiRegCbEx_t      fnRegCbEx      = (pNsiRegCbEx_t)GetProcAddress(hnsi, "NsiRegisterChangeNotificationEx");
    pNsiDeregCb_t      fnDeregCb      = (pNsiDeregCb_t)GetProcAddress(hnsi, "NsiDeregisterChangeNotification");
    pNsiDeregCbEx_t    fnDeregCbEx    = (pNsiDeregCbEx_t)GetProcAddress(hnsi, "NsiDeregisterChangeNotificationEx");
    pNsiSetParam_t     fnSetParam     = (pNsiSetParam_t)GetProcAddress(hnsi, "NsiSetParameter");
    pNsiSetParamEx_t   fnSetParamEx   = (pNsiSetParamEx_t)GetProcAddress(hnsi, "NsiSetParameterEx");
    pNsiSetAll_t       fnSetAll       = (pNsiSetAll_t)GetProcAddress(hnsi, "NsiSetAllParameters");
    pNsiSetAllEx_t     fnSetAllEx     = (pNsiSetAllEx_t)GetProcAddress(hnsi, "NsiSetAllParametersEx");
    pNsiObjSec_t       fnObjSec       = (pNsiObjSec_t)GetProcAddress(hnsi, "NsiObjectSecurity");
    pNsiObjSec_t       fnSetObjSec    = (pNsiObjSec_t)GetProcAddress(hnsi, "NsiSetObjectSecurity");
    pNsiGetParam_t     fnGetParam     = (pNsiGetParam_t)GetProcAddress(hnsi, "NsiGetParameter");
    pNsiGetAll_t       fnGetAll       = (pNsiGetAll_t)GetProcAddress(hnsi, "NsiGetAllParameters");

    CHECK(fnAllocPersist && fnFreePersist && fnEnumPersist && fnGetPersist && fnSetPersist);
    CHECK(fnRegCb && fnRegCbEx && fnDeregCb && fnDeregCbEx);
    CHECK(fnSetParam && fnSetParamEx && fnSetAll && fnSetAllEx && fnObjSec && fnSetObjSec);
    if (!fnAllocPersist || !fnFreePersist || !fnEnumPersist || !fnGetPersist || !fnSetPersist ||
        !fnRegCb || !fnRegCbEx || !fnDeregCb || !fnDeregCbEx ||
        !fnSetParam || !fnSetParamEx || !fnSetAll || !fnSetAllEx || !fnObjSec || !fnSetObjSec) {
        FreeLibrary(hnsi);
        return;
    }

    /* 1. Persistent parameters with mask (CreateOnly, dup reject, masked merge, Get, Enum, Alloc/Free, Delete) */
    {
        UINT cmpt = 1;
        struct my_ip_cmpt_rw rw_in = { 0, 0, 128, 0 }, rw_mask = { 0, 0, 0xFFFFFFFFu, 0 };
        CHECK(fnGetPersist(&MOD_IPV4, 2, &cmpt, sizeof cmpt, &rw_in, sizeof rw_in, NULL) == ERROR_NOT_FOUND);
        CHECK(fnSetPersist(1 /* CreateOnly */, &MOD_IPV4, 2, &cmpt, sizeof cmpt, &rw_in, sizeof rw_in, &rw_mask) == NO_ERROR);
        CHECK(fnSetPersist(1 /* CreateOnly */, &MOD_IPV4, 2, &cmpt, sizeof cmpt, &rw_in, sizeof rw_in, &rw_mask) == ERROR_ALREADY_EXISTS);

        /* Partial masked update preserves previously set fields */
        struct my_ip_cmpt_rw rw_in2 = { 1, 0, 0, 0 }, rw_mask2 = { 0xFFFFFFFFu, 0, 0, 0 };
        CHECK(fnSetPersist(2 /* CreateOrSet */, &MOD_IPV4, 2, &cmpt, sizeof cmpt, &rw_in2, sizeof rw_in2, &rw_mask2) == NO_ERROR);

        struct my_ip_cmpt_rw rw_out = { 0 }, mask_out = { 0 };
        CHECK(fnGetPersist(&MOD_IPV4, 2, &cmpt, sizeof cmpt, &rw_out, sizeof rw_out, &mask_out) == NO_ERROR);
        CHECK(rw_out.not_forwarding == 1 && rw_out.default_ttl == 128);
        CHECK(mask_out.not_forwarding == 0xFFFFFFFFu && mask_out.default_ttl == 0xFFFFFFFFu && mask_out.unk == 0);

        DWORD pcnt = 0;
        CHECK(fnEnumPersist(0, &MOD_IPV4, 2, NULL, 0, NULL, 0, NULL, &pcnt) == NO_ERROR && pcnt == 1);
        UINT ek = 0; struct my_ip_cmpt_rw er = { 0 }, em = { 0 }; DWORD zero = 0;
        CHECK(fnEnumPersist(0, &MOD_IPV4, 2, &ek, sizeof ek, &er, sizeof er, &em, &zero) == ERROR_MORE_DATA);
        CHECK(fnEnumPersist(0, &MOD_IPV4, 2, &ek, sizeof ek, &er, sizeof er, &em, &pcnt) == NO_ERROR && pcnt == 1 && ek == 1 && er.default_ttl == 128);

        UINT *ak = NULL; struct my_ip_cmpt_rw *ar = NULL, *am = NULL; DWORD acnt = 0;
        CHECK(fnAllocPersist(0, &MOD_IPV4, 2, (void **)&ak, sizeof(*ak), (void **)&ar, sizeof(*ar), (void **)&am, &acnt) == NO_ERROR);
        CHECK(acnt == 1 && ak && ar && am && ak[0] == 1 && ar[0].default_ttl == 128 && am[0].default_ttl == 0xFFFFFFFFu);
        fnFreePersist(ak, ar, am);
        /* Double-free and foreign pointer must be safely ignored */
        fnFreePersist(ak, ar, am);
        int stack_dummy = 42;
        fnFreePersist(&stack_dummy, NULL, NULL);

        CHECK(fnSetPersist(3 /* Delete */, &MOD_IPV4, 2, &cmpt, sizeof cmpt, NULL, 0, NULL) == NO_ERROR);
        CHECK(fnSetPersist(3 /* Delete */, &MOD_IPV4, 2, &cmpt, sizeof cmpt, NULL, 0, NULL) == ERROR_NOT_FOUND);
        CHECK(fnSetPersist(99, &MOD_IPV4, 2, &cmpt, sizeof cmpt, &rw_in, sizeof rw_in, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fnGetPersist(NULL, 2, &cmpt, sizeof cmpt, &rw_out, sizeof rw_out, NULL) == ERROR_INVALID_PARAMETER);
    }

    /* 2. NsiRegisterChangeNotification(Ex) + NsiDeregisterChangeNotification(Ex) + NsiSetParameter(Ex) + NsiSetAllParameters(Ex) */
    {
        HANDLE h1 = NULL, h2 = NULL;
        struct nsi_cb_ctx ctx1 = { 0 };
        CHECK(fnRegCb(&MOD_IPV4, 2, (void *)test_nsi_change_cb, &ctx1, TRUE, &h1) == NO_ERROR);
        CHECK(h1 != NULL && ctx1.calls == 1 && ctx1.last_type == 3);

        /* Re-entrant deregistration from inside initial callback (verifies callback runs unlocked) */
        struct nsi_cb_ctx ctx2 = { 0 };
        ctx2.dereg_on_call = 1; ctx2.dereg_fn = fnDeregCb; ctx2.mod = &MOD_IPV4; ctx2.table = 2; ctx2.handle_ptr = &h2;
        struct my_nsi_reg_notif_ex rex = { {0, 0}, &MOD_IPV4, 2, (void *)test_nsi_change_cb, &ctx2, TRUE, &h2 };
        CHECK(fnRegCbEx(&rex) == NO_ERROR && ctx2.calls == 1 && h2 == NULL);

        /* Mutate compartment TTL via NsiSetParameter & verify callback fired + NsiGetParameter sees new TTL */
        UINT cmpt = 1;
        UINT orig_ttl = 0;
        CHECK(fnGetParam(1, &MOD_IPV4, 2, &cmpt, sizeof cmpt, 0, &orig_ttl, sizeof orig_ttl, offsetof(struct my_ip_cmpt_rw, default_ttl)) == NO_ERROR);
        UINT new_ttl = 77;
        CHECK(fnSetParam(1 /* Active */, 2 /* CreateOrSet */, &MOD_IPV4, 2, &cmpt, sizeof cmpt, 0, &new_ttl, sizeof new_ttl, offsetof(struct my_ip_cmpt_rw, default_ttl)) == NO_ERROR);
        CHECK(ctx1.calls == 2 && ctx1.last_type == 2);
        UINT got_ttl = 0;
        CHECK(fnGetParam(1, &MOD_IPV4, 2, &cmpt, sizeof cmpt, 0, &got_ttl, sizeof got_ttl, offsetof(struct my_ip_cmpt_rw, default_ttl)) == NO_ERROR && got_ttl == 77);

        /* NsiSetParameterEx */
        UINT new_ttl2 = 99;
        struct my_nsi_set_param_ex spex = { {0, 0}, &MOD_IPV4, 2, 1, 2, &cmpt, sizeof cmpt, 0, &new_ttl2, sizeof new_ttl2, offsetof(struct my_ip_cmpt_rw, default_ttl) };
        CHECK(fnSetParamEx(&spex) == NO_ERROR && ctx1.calls == 3);
        CHECK(fnGetParam(1, &MOD_IPV4, 2, &cmpt, sizeof cmpt, 0, &got_ttl, sizeof got_ttl, offsetof(struct my_ip_cmpt_rw, default_ttl)) == NO_ERROR && got_ttl == 99);

        /* Reject non-RW param_type and overflow offset */
        CHECK(fnSetParam(1, 2, &MOD_IPV4, 2, &cmpt, sizeof cmpt, 1 /* Dynamic */, &new_ttl, 4, 0) == ERROR_INVALID_PARAMETER);
        CHECK(fnSetParam(1, 2, &MOD_IPV4, 2, &cmpt, sizeof cmpt, 0, &new_ttl, 4, 0xFFFFFFFCu) == ERROR_INVALID_PARAMETER);

        /* NsiSetAllParameters + NsiSetAllParametersEx + Delete cleanup */
        struct my_ip_cmpt_rw full_rw = { 1, 0, 111, 0 }, read_rw = { 0 };
        CHECK(fnSetAll(1, 2, &MOD_IPV4, 2, &cmpt, sizeof cmpt, &full_rw, sizeof full_rw) == NO_ERROR && ctx1.calls == 4);
        CHECK(fnGetAll(1, &MOD_IPV4, 2, &cmpt, sizeof cmpt, &read_rw, sizeof read_rw, NULL, 0, NULL, 0) == NO_ERROR && read_rw.default_ttl == 111);

        full_rw.default_ttl = 123;
        struct my_nsi_set_all_ex saex = { {0, 0}, &MOD_IPV4, 2, 1, 2, &cmpt, sizeof cmpt, &full_rw, sizeof full_rw };
        CHECK(fnSetAllEx(&saex) == NO_ERROR && ctx1.calls == 5);
        CHECK(fnGetAll(1, &MOD_IPV4, 2, &cmpt, sizeof cmpt, &read_rw, sizeof read_rw, NULL, 0, NULL, 0) == NO_ERROR && read_rw.default_ttl == 123);

        /* Persistent-only NsiSetParameter CreateOnly must return ERROR_ALREADY_EXISTS on second call */
        UINT pttl = 55;
        CHECK(fnSetParam(0 /* Persistent */, 1 /* CreateOnly */, &MOD_IPV4, 2, &cmpt, sizeof cmpt, 0, &pttl, sizeof pttl, offsetof(struct my_ip_cmpt_rw, default_ttl)) == NO_ERROR && ctx1.calls == 6);
        CHECK(fnSetParam(0 /* Persistent */, 1 /* CreateOnly */, &MOD_IPV4, 2, &cmpt, sizeof cmpt, 0, &pttl, sizeof pttl, offsetof(struct my_ip_cmpt_rw, default_ttl)) == ERROR_ALREADY_EXISTS);
        CHECK(fnSetParam(0 /* Persistent */, 3 /* Delete */, &MOD_IPV4, 2, &cmpt, sizeof cmpt, 0, NULL, 0, 0) == NO_ERROR && ctx1.calls == 7);

        /* Delete active override so original host value is restored */
        CHECK(fnSetAll(1, 3 /* Delete */, &MOD_IPV4, 2, &cmpt, sizeof cmpt, NULL, 0) == NO_ERROR && ctx1.calls == 8 && ctx1.last_type == 1);
        CHECK(fnGetParam(1, &MOD_IPV4, 2, &cmpt, sizeof cmpt, 0, &got_ttl, sizeof got_ttl, offsetof(struct my_ip_cmpt_rw, default_ttl)) == NO_ERROR && got_ttl == orig_ttl);

        struct my_nsi_dereg_notif_ex dex = { {0, 0}, &MOD_IPV4, 2, h1 };
        CHECK(fnDeregCbEx(&dex) == NO_ERROR);
        CHECK(fnDeregCb(&MOD_IPV4, 2, h1) == ERROR_NOT_FOUND);
        CHECK(fnRegCb(&MOD_BAD, 2, (void *)test_nsi_change_cb, NULL, FALSE, &h1) == ERROR_INVALID_PARAMETER);
        CHECK(fnRegCb(&MOD_IPV4, 2, NULL, NULL, FALSE, &h1) == ERROR_INVALID_PARAMETER);
    }

    /* 3. NsiObjectSecurity & NsiSetObjectSecurity */
    {
        BYTE sd[64] = { 0 };
        struct my_nsi_obj_sec_params sp = { {0, 0}, &MOD_NDIS, 0, DACL_SECURITY_INFORMATION, 0, NULL };
        CHECK(fnObjSec(&sp) == ERROR_INSUFFICIENT_BUFFER && sp.sec_desc_len >= 20);
        sp.sec_desc = sd;
        sp.sec_desc_len = sizeof sd;
        CHECK(fnObjSec(&sp) == NO_ERROR && sp.sec_desc_len == 20 && sd[0] == 1 && sd[3] == 0x80);

        BYTE custom_sd[24] = { 0 };
        custom_sd[0] = 1; custom_sd[2] = 0x04; custom_sd[3] = 0x80; custom_sd[20] = 0xAB; custom_sd[23] = 0xCD;
        struct my_nsi_obj_sec_params ssp = { {0, 0}, &MOD_NDIS, 0, DACL_SECURITY_INFORMATION, sizeof custom_sd, custom_sd };
        CHECK(fnSetObjSec(&ssp) == NO_ERROR);

        memset(sd, 0, sizeof sd);
        sp.sec_desc = sd; sp.sec_desc_len = sizeof sd;
        CHECK(fnObjSec(&sp) == NO_ERROR && sp.sec_desc_len == sizeof custom_sd && memcmp(sd, custom_sd, sizeof custom_sd) == 0);

        /* Bad revision & bad module rejected */
        custom_sd[0] = 9;
        CHECK(fnSetObjSec(&ssp) == ERROR_INVALID_PARAMETER);
        sp.module = &MOD_BAD;
        CHECK(fnObjSec(&sp) == ERROR_INVALID_PARAMETER);
        CHECK(fnObjSec(NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fnSetObjSec(NULL) == ERROR_INVALID_PARAMETER);
    }

    (void)lo_luid;
    FreeLibrary(hnsi);
}

/* ---- Tests for dhcpcsvc.dll (DHCPv4 + MADCAP) ---- */

struct my_dhcp_client_uid { BYTE *ClientUID; DWORD ClientUIDLength; };
struct my_dhcp_option_list { DWORD NumOptions; BYTE *OptionIDArray; };
struct my_dhcp_option_info { BYTE *OptionBuffer; DWORD OptionBufferSize; };
struct my_dhcp_lease_info {
    struct my_dhcp_client_uid ClientUID;
    DWORD IpAddress, SubnetMask, DhcpServerAddress, Lease, LeaseObtained, T1Time, T2Time, LeaseExpires;
};

static void test_dhcpcsvc(NET_LUID lo_luid, DWORD lo_idx)
{
    CHECK(GetFileAttributesW(L"C:\\Windows\\System32\\dhcpcsvc.dll") != INVALID_FILE_ATTRIBUTES);
    HMODULE h = LoadLibraryA("dhcpcsvc.dll");
    CHECK(h != NULL);
    if (!h) return;

    /* Verify all 45 spec exports resolve */
    static const char *const exp_names[] = {
        "DhcpAcquireParameters", "DhcpAcquireParametersByBroadcast", "DhcpCApiCleanup", "DhcpCApiInitialize",
        "DhcpDeRegisterConnectionStateNotification", "DhcpDeRegisterOptions", "DhcpDeRegisterParamChange",
        "DhcpDelPersistentRequestParams", "DhcpEnumClasses", "DhcpFallbackRefreshParams", "DhcpFreeMem",
        "DhcpGetDhcpServicedConnctions", "DhcpGetNotificationStatus", "DhcpHandlePnPEvent",
        "DhcpLeaseIpAddress", "DhcpLeaseIpAddressEx", "DhcpNotifyConfigChange", "DhcpNotifyConfigChangeEx",
        "DhcpNotifyMediaReconnected", "DhcpOpenGlobalEvent", "DhcpPersistentRequestParams", "DhcpQueryHWInfo",
        "DhcpRegisterConnectionStateNotification", "DhcpRegisterOptions", "DhcpRegisterParamChange",
        "DhcpReleaseIpAddressLease", "DhcpReleaseIpAddressLeaseEx", "DhcpReleaseParameters",
        "DhcpRemoveDNSRegistration", "DhcpRenewIpAddressLease", "DhcpRenewIpAddressLeaseEx",
        "DhcpRequestCachedParams", "DhcpRequestOptions", "DhcpRequestParams",
        "DhcpSetMSFTVendorSpecificOptions", "DhcpStaticRefreshParams", "DhcpUndoRequestParams",
        "McastApiCleanup", "McastApiStartup", "McastEnumerateScopes", "McastGenUID",
        "McastReleaseAddress", "McastRenewAddress", "McastRequestAddress", "ServiceMain"
    };
    for (size_t i = 0; i < sizeof(exp_names) / sizeof(exp_names[0]); i++) {
        CHECK(GetProcAddress(h, exp_names[i]) != NULL);
    }

    typedef DWORD  (WINAPI *pInit_t)(LPDWORD);
    typedef void   (WINAPI *pCleanup_t)(void);
    typedef DWORD  (WINAPI *pReqParams_t)(DWORD, LPVOID, LPWSTR, LPDHCPCAPI_CLASSID, DHCPCAPI_PARAMS_ARRAY, DHCPCAPI_PARAMS_ARRAY, LPBYTE, LPDWORD, LPWSTR);
    typedef DWORD  (WINAPI *pUndoReq_t)(DWORD, LPVOID, LPWSTR, LPWSTR);
    typedef DWORD  (WINAPI *pRegChange_t)(DWORD, LPVOID, LPWSTR, LPDHCPCAPI_CLASSID, DHCPCAPI_PARAMS_ARRAY, LPVOID);
    typedef DWORD  (WINAPI *pDeRegChange_t)(DWORD, LPVOID, LPVOID);
    typedef DWORD  (WINAPI *pEnumClasses_t)(DWORD, LPWSTR, LPDWORD, LPVOID);
    typedef DWORD  (WINAPI *pAdapterOp_t)(LPWSTR);
    typedef DWORD  (WINAPI *pReqCached_t)(LPWSTR, DHCPCAPI_PARAMS *, DWORD, LPBYTE, LPDWORD);
    typedef DWORD  (WINAPI *pPersistReq_t)(LPWSTR, LPDHCPCAPI_CLASSID, DHCPCAPI_PARAMS *, DWORD, DHCPCAPI_PARAMS *, DWORD, LPWSTR);
    typedef DWORD  (WINAPI *pDelPersist_t)(LPWSTR, LPWSTR);
    typedef DWORD  (WINAPI *pNotifyCfg_t)(LPWSTR, LPWSTR, BOOL, DWORD, DWORD, DWORD, DWORD);
    typedef DWORD  (WINAPI *pNotifyCfgEx_t)(LPWSTR, LPWSTR, BOOL, DWORD, DWORD, DWORD, DWORD, DWORD);
    typedef DWORD  (WINAPI *pRemoveDns_t)(void);
    typedef DWORD  (WINAPI *pPnp_t)(DWORD, DWORD, LPWSTR, void *, void *);
    typedef DWORD  (WINAPI *pQueryHw_t)(DWORD, LPDWORD, LPDWORD, LPDWORD);
    typedef DWORD  (WINAPI *pGetNotifStat_t)(LPWSTR, LPDWORD);
    typedef HANDLE (WINAPI *pOpenGlobalEv_t)(void);
    typedef void   (WINAPI *pFreeMem_t)(void *);
    typedef DWORD  (WINAPI *pRegOpts_t)(LPWSTR, LPBYTE, DWORD, HANDLE *);
    typedef DWORD  (WINAPI *pDeRegOpts_t)(HANDLE);
    typedef DWORD  (WINAPI *pReqOpts_t)(LPWSTR, LPBYTE, DWORD, LPBYTE *, LPDWORD, LPDWORD, LPDWORD);
    typedef DWORD  (WINAPI *pRegConn_t)(LPWSTR, void *, HANDLE *);
    typedef DWORD  (WINAPI *pDeRegConn_t)(LPWSTR, HANDLE);
    typedef DWORD  (WINAPI *pLeaseIp_t)(DWORD, struct my_dhcp_client_uid *, DWORD, struct my_dhcp_option_list *, struct my_dhcp_lease_info **, struct my_dhcp_option_info **);
    typedef DWORD  (WINAPI *pLeaseIpEx_t)(DWORD, struct my_dhcp_client_uid *, DWORD, struct my_dhcp_option_list *, struct my_dhcp_lease_info **, struct my_dhcp_option_info **, void *, BOOL);
    typedef DWORD  (WINAPI *pRenewIp_t)(DWORD, struct my_dhcp_lease_info *, struct my_dhcp_option_list *, struct my_dhcp_option_info **);
    typedef DWORD  (WINAPI *pRenewIpEx_t)(DWORD, struct my_dhcp_lease_info *, struct my_dhcp_option_list *, struct my_dhcp_option_info **, void *, BOOL);
    typedef DWORD  (WINAPI *pRelIp_t)(DWORD, struct my_dhcp_lease_info *);
    typedef DWORD  (WINAPI *pRelIpEx_t)(DWORD, struct my_dhcp_lease_info *, void *, BOOL);
    typedef DWORD  (WINAPI *pSetVendor_t)(LPWSTR, LPBYTE, DWORD, DWORD, LPBYTE, DWORD);
    typedef DWORD  (WINAPI *pServiced_t)(LPWSTR **, LPDWORD, LPDWORD);
    typedef DWORD  (WINAPI *pMcastStart_t)(PDWORD);
    typedef void   (WINAPI *pMcastClean_t)(void);
    typedef DWORD  (WINAPI *pMcastGenUid_t)(LPMCAST_CLIENT_UID);
    typedef DWORD  (WINAPI *pMcastEnum_t)(IP_ADDR_FAMILY, BOOL, PMCAST_SCOPE_ENTRY, PDWORD, PDWORD);
    typedef DWORD  (WINAPI *pMcastReq_t)(IP_ADDR_FAMILY, LPMCAST_CLIENT_UID, PMCAST_SCOPE_CTX, PMCAST_LEASE_REQUEST, PMCAST_LEASE_RESPONSE);
    typedef DWORD  (WINAPI *pMcastRenew_t)(IP_ADDR_FAMILY, LPMCAST_CLIENT_UID, PMCAST_LEASE_REQUEST, PMCAST_LEASE_RESPONSE);
    typedef DWORD  (WINAPI *pMcastRel_t)(IP_ADDR_FAMILY, LPMCAST_CLIENT_UID, PMCAST_LEASE_REQUEST);

    pInit_t         fnInit        = (pInit_t)GetProcAddress(h, "DhcpCApiInitialize");
    pCleanup_t      fnCleanup     = (pCleanup_t)GetProcAddress(h, "DhcpCApiCleanup");
    pReqParams_t    fnReqParams   = (pReqParams_t)GetProcAddress(h, "DhcpRequestParams");
    pUndoReq_t      fnUndoReq     = (pUndoReq_t)GetProcAddress(h, "DhcpUndoRequestParams");
    pRegChange_t    fnRegChange   = (pRegChange_t)GetProcAddress(h, "DhcpRegisterParamChange");
    pDeRegChange_t  fnDeRegChange = (pDeRegChange_t)GetProcAddress(h, "DhcpDeRegisterParamChange");
    pEnumClasses_t  fnEnumCls     = (pEnumClasses_t)GetProcAddress(h, "DhcpEnumClasses");
    pAdapterOp_t    fnAcq         = (pAdapterOp_t)GetProcAddress(h, "DhcpAcquireParameters");
    pAdapterOp_t    fnAcqBcast    = (pAdapterOp_t)GetProcAddress(h, "DhcpAcquireParametersByBroadcast");
    pAdapterOp_t    fnRel         = (pAdapterOp_t)GetProcAddress(h, "DhcpReleaseParameters");
    pAdapterOp_t    fnFallback    = (pAdapterOp_t)GetProcAddress(h, "DhcpFallbackRefreshParams");
    pAdapterOp_t    fnStaticRef   = (pAdapterOp_t)GetProcAddress(h, "DhcpStaticRefreshParams");
    pReqCached_t    fnReqCached   = (pReqCached_t)GetProcAddress(h, "DhcpRequestCachedParams");
    pPersistReq_t   fnPersistReq  = (pPersistReq_t)GetProcAddress(h, "DhcpPersistentRequestParams");
    pDelPersist_t   fnDelPersist  = (pDelPersist_t)GetProcAddress(h, "DhcpDelPersistentRequestParams");
    pNotifyCfg_t    fnNotifyCfg   = (pNotifyCfg_t)GetProcAddress(h, "DhcpNotifyConfigChange");
    pNotifyCfgEx_t  fnNotifyCfgEx = (pNotifyCfgEx_t)GetProcAddress(h, "DhcpNotifyConfigChangeEx");
    pAdapterOp_t    fnReconn      = (pAdapterOp_t)GetProcAddress(h, "DhcpNotifyMediaReconnected");
    pRemoveDns_t    fnRemDns      = (pRemoveDns_t)GetProcAddress(h, "DhcpRemoveDNSRegistration");
    pPnp_t          fnPnp         = (pPnp_t)GetProcAddress(h, "DhcpHandlePnPEvent");
    pQueryHw_t      fnQueryHw     = (pQueryHw_t)GetProcAddress(h, "DhcpQueryHWInfo");
    pGetNotifStat_t fnNotifStat   = (pGetNotifStat_t)GetProcAddress(h, "DhcpGetNotificationStatus");
    pOpenGlobalEv_t fnOpenGlobal  = (pOpenGlobalEv_t)GetProcAddress(h, "DhcpOpenGlobalEvent");
    pFreeMem_t      fnFreeMem     = (pFreeMem_t)GetProcAddress(h, "DhcpFreeMem");
    pRegOpts_t      fnRegOpts     = (pRegOpts_t)GetProcAddress(h, "DhcpRegisterOptions");
    pDeRegOpts_t    fnDeRegOpts   = (pDeRegOpts_t)GetProcAddress(h, "DhcpDeRegisterOptions");
    pReqOpts_t      fnReqOpts     = (pReqOpts_t)GetProcAddress(h, "DhcpRequestOptions");
    pRegConn_t      fnRegConn     = (pRegConn_t)GetProcAddress(h, "DhcpRegisterConnectionStateNotification");
    pDeRegConn_t    fnDeRegConn   = (pDeRegConn_t)GetProcAddress(h, "DhcpDeRegisterConnectionStateNotification");
    pLeaseIp_t      fnLeaseIp     = (pLeaseIp_t)GetProcAddress(h, "DhcpLeaseIpAddress");
    pLeaseIpEx_t    fnLeaseIpEx   = (pLeaseIpEx_t)GetProcAddress(h, "DhcpLeaseIpAddressEx");
    pRenewIp_t      fnRenewIp     = (pRenewIp_t)GetProcAddress(h, "DhcpRenewIpAddressLease");
    pRenewIpEx_t    fnRenewIpEx   = (pRenewIpEx_t)GetProcAddress(h, "DhcpRenewIpAddressLeaseEx");
    pRelIp_t        fnRelIp       = (pRelIp_t)GetProcAddress(h, "DhcpReleaseIpAddressLease");
    pRelIpEx_t      fnRelIpEx     = (pRelIpEx_t)GetProcAddress(h, "DhcpReleaseIpAddressLeaseEx");
    pSetVendor_t    fnSetVendor   = (pSetVendor_t)GetProcAddress(h, "DhcpSetMSFTVendorSpecificOptions");
    pServiced_t     fnServiced    = (pServiced_t)GetProcAddress(h, "DhcpGetDhcpServicedConnctions");
    pMcastStart_t   fnMcastStart  = (pMcastStart_t)GetProcAddress(h, "McastApiStartup");
    pMcastClean_t   fnMcastClean  = (pMcastClean_t)GetProcAddress(h, "McastApiCleanup");
    pMcastGenUid_t  fnMcastUid    = (pMcastGenUid_t)GetProcAddress(h, "McastGenUID");
    pMcastEnum_t    fnMcastEnum   = (pMcastEnum_t)GetProcAddress(h, "McastEnumerateScopes");
    pMcastReq_t     fnMcastReq    = (pMcastReq_t)GetProcAddress(h, "McastRequestAddress");
    pMcastRenew_t   fnMcastRenew  = (pMcastRenew_t)GetProcAddress(h, "McastRenewAddress");
    pMcastRel_t     fnMcastRel    = (pMcastRel_t)GetProcAddress(h, "McastReleaseAddress");

    /* Look up loopback alias + GUID for real adapter targeting */
    MIB_IF_ROW2 lo_row = { 0 };
    lo_row.InterfaceLuid = lo_luid;
    CHECK(GetIfEntry2(&lo_row) == NO_ERROR);
    WCHAR lo_alias[256] = { 0 };
    wcscpy(lo_alias, lo_row.Alias);
    WCHAR lo_guid[64] = { 0 };
    swprintf(lo_guid, 64, L"{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
             (unsigned long)lo_row.InterfaceGuid.Data1, lo_row.InterfaceGuid.Data2, lo_row.InterfaceGuid.Data3,
             lo_row.InterfaceGuid.Data4[0], lo_row.InterfaceGuid.Data4[1],
             lo_row.InterfaceGuid.Data4[2], lo_row.InterfaceGuid.Data4[3],
             lo_row.InterfaceGuid.Data4[4], lo_row.InterfaceGuid.Data4[5],
             lo_row.InterfaceGuid.Data4[6], lo_row.InterfaceGuid.Data4[7]);

    /* 1. Init / Cleanup */
    DWORD ver = 0;
    CHECK(fnInit(&ver) == ERROR_SUCCESS && ver == 2);
    CHECK(fnInit(NULL) == ERROR_SUCCESS);

    /* 2. DhcpRequestParams (size query -> ERROR_MORE_DATA -> actual data for subnet mask, hostname, MTU, lease time) */
    {
        DHCPCAPI_PARAMS reqs[4];
        memset(reqs, 0, sizeof reqs);
        reqs[0].OptionId = OPTION_SUBNET_MASK;
        reqs[1].OptionId = OPTION_HOST_NAME;
        reqs[2].OptionId = OPTION_MTU;
        reqs[3].OptionId = OPTION_LEASE_TIME;
        DHCPCAPI_PARAMS_ARRAY send_arr = { 0, NULL };
        DHCPCAPI_PARAMS_ARRAY recd_arr = { 4, reqs };
        DWORD sz = 0;
        CHECK(fnReqParams(DHCPCAPI_REQUEST_SYNCHRONOUS, NULL, lo_guid, NULL, send_arr, recd_arr, NULL, &sz, NULL) == ERROR_MORE_DATA && sz >= 10);
        BYTE buf[512] = { 0 };
        DWORD bsz = sizeof buf;
        CHECK(fnReqParams(DHCPCAPI_REQUEST_SYNCHRONOUS, NULL, lo_guid, NULL, send_arr, recd_arr, buf, &bsz, NULL) == ERROR_SUCCESS && bsz == sz);
        CHECK(reqs[0].nBytesData == 4 && reqs[0].Data != NULL && *(DWORD *)reqs[0].Data == htonl(0xFF000000u));
        CHECK(reqs[1].nBytesData > 0 && reqs[1].Data != NULL);
        CHECK(reqs[2].nBytesData == 2 && reqs[2].Data != NULL);
        CHECK(reqs[3].nBytesData == 4 && reqs[3].Data != NULL);

        /* Persistent request + Undo (and reject empty RequestIdStr) */
        bsz = sizeof buf;
        CHECK(fnReqParams(DHCPCAPI_REQUEST_SYNCHRONOUS | DHCPCAPI_REQUEST_PERSISTENT, NULL, lo_alias, NULL,
                          send_arr, recd_arr, buf, &bsz, L"") == ERROR_INVALID_PARAMETER);
        bsz = sizeof buf;
        CHECK(fnReqParams(DHCPCAPI_REQUEST_SYNCHRONOUS | DHCPCAPI_REQUEST_PERSISTENT, NULL, lo_alias, NULL,
                          send_arr, recd_arr, buf, &bsz, L"TestReq423") == ERROR_SUCCESS);
        CHECK(fnUndoReq(0, NULL, lo_alias, L"TestReq423") == ERROR_SUCCESS);
        CHECK(fnUndoReq(0, NULL, lo_alias, L"TestReq423") == ERROR_FILE_NOT_FOUND);

        /* Bad adapter / invalid params */
        bsz = sizeof buf;
        CHECK(fnReqParams(DHCPCAPI_REQUEST_SYNCHRONOUS, NULL, L"no_such_nic_xyz", NULL, send_arr, recd_arr, buf, &bsz, NULL) == ERROR_FILE_NOT_FOUND);
        CHECK(fnReqParams(DHCPCAPI_REQUEST_SYNCHRONOUS, (void *)1, lo_alias, NULL, send_arr, recd_arr, buf, &bsz, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(fnReqParams(DHCPCAPI_REQUEST_SYNCHRONOUS, NULL, NULL, NULL, send_arr, recd_arr, buf, &bsz, NULL) == ERROR_INVALID_PARAMETER);

        /* DhcpRequestCachedParams + DhcpPersistentRequestParams + DhcpDelPersistentRequestParams */
        bsz = sizeof buf;
        CHECK(fnReqCached(lo_alias, reqs, 4, buf, &bsz) == ERROR_SUCCESS && bsz == sz);
        CHECK(fnPersistReq(lo_alias, NULL, NULL, 0, reqs, 4, L"Persist423") == ERROR_SUCCESS);
        CHECK(fnDelPersist(lo_alias, L"Persist423") == ERROR_SUCCESS);
    }

    /* 3. MSFT vendor options roundtrip via DhcpSetMSFTVendorSpecificOptions + DhcpRequestParams(IsVendor=TRUE) */
    {
        BYTE vdata[6] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02 };
        CHECK(fnSetVendor(lo_alias, vdata, sizeof vdata, 0, NULL, 0) == ERROR_SUCCESS);
        DHCPCAPI_PARAMS vp = { 0 };
        vp.OptionId = 1; vp.IsVendor = TRUE;
        DHCPCAPI_PARAMS_ARRAY sa = { 0, NULL }, ra = { 1, &vp };
        BYTE vbuf[64] = { 0 }; DWORD vsz = sizeof vbuf;
        CHECK(fnReqParams(DHCPCAPI_REQUEST_SYNCHRONOUS, NULL, lo_alias, NULL, sa, ra, vbuf, &vsz, NULL) == ERROR_SUCCESS);
        CHECK(vp.nBytesData == sizeof vdata && memcmp(vp.Data, vdata, sizeof vdata) == 0);
        CHECK(fnSetVendor(lo_alias, NULL, 0, 0, NULL, 0) == ERROR_SUCCESS);
    }

    /* 4. Param change registration + NotifyConfigChange / MediaReconnected + GetNotificationStatus */
    {
        DHCPCAPI_PARAMS p = { 0 }; p.OptionId = OPTION_SUBNET_MASK;
        DHCPCAPI_PARAMS_ARRAY pa = { 1, &p };
        HANDLE ev = NULL;
        CHECK(fnRegChange(DHCPCAPI_REGISTER_HANDLE_EVENT, NULL, lo_alias, NULL, pa, &ev) == ERROR_SUCCESS && ev != NULL);
        DWORD st = 0;
        CHECK(fnNotifStat(lo_alias, &st) == ERROR_SUCCESS && st == 1);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT);
        CHECK(fnNotifyCfg(NULL, lo_alias, FALSE, 0, 0, 0, 1) == ERROR_SUCCESS);
        CHECK(WaitForSingleObject(ev, 100) == WAIT_OBJECT_0);
        ResetEvent(ev);
        CHECK(fnNotifyCfgEx(NULL, lo_alias, FALSE, 0, 0, 0, 0, 0) == ERROR_SUCCESS);
        CHECK(WaitForSingleObject(ev, 100) == WAIT_OBJECT_0);
        ResetEvent(ev);
        CHECK(fnReconn(lo_alias) == ERROR_SUCCESS);
        CHECK(WaitForSingleObject(ev, 100) == WAIT_OBJECT_0);
        ResetEvent(ev);
        CHECK(fnReconn(NULL) == ERROR_SUCCESS);
        CHECK(WaitForSingleObject(ev, 100) == WAIT_OBJECT_0);
        CHECK(fnDeRegChange(DHCPCAPI_DEREGISTER_HANDLE_EVENT, NULL, ev) == ERROR_SUCCESS);
        CHECK(fnDeRegChange(DHCPCAPI_DEREGISTER_HANDLE_EVENT, NULL, ev) == ERROR_FILE_NOT_FOUND);
    }

    /* 5. Options, connection-state notification, HW info, global event, serviced connections, misc ops */
    {
        HANDLE oev = NULL;
        BYTE opts[2] = { OPTION_SUBNET_MASK, OPTION_HOST_NAME };
        CHECK(fnRegOpts(lo_alias, opts, 2, &oev) == ERROR_SUCCESS && oev != NULL);
        CHECK(fnDeRegOpts(oev) == ERROR_SUCCESS);

        BYTE *rbuf = NULL; DWORD rsz = 0, last_upd = 0, oflags = 99;
        CHECK(fnReqOpts(lo_alias, opts, 2, &rbuf, &rsz, &last_upd, &oflags) == ERROR_SUCCESS && rbuf != NULL && rsz > 4 && last_upd > 0 && oflags == 0);
        fnFreeMem(rbuf);
        fnFreeMem(rbuf); /* double-free must be safe */
        int stack_var = 0;
        fnFreeMem(&stack_var); /* foreign pointer must be safe */
        fnFreeMem(NULL);

        HANDLE ch = NULL;
        CHECK(fnRegConn(lo_alias, (void *)(ULONG_PTR)0x1234, &ch) == ERROR_SUCCESS && ch != NULL);
        CHECK(fnDeRegConn(lo_alias, ch) == ERROR_SUCCESS);
        CHECK(fnDeRegConn(lo_alias, ch) == ERROR_NOT_FOUND);

        DWORD mtype = 0, mtu = 0, spd = 0;
        CHECK(fnQueryHw(lo_idx, &mtype, &mtu, &spd) == ERROR_SUCCESS && mtype == IF_TYPE_SOFTWARE_LOOPBACK && mtu > 0);
        CHECK(fnQueryHw(999999, &mtype, &mtu, &spd) == ERROR_FILE_NOT_FOUND);
        CHECK(fnQueryHw(lo_idx, NULL, &mtu, &spd) == ERROR_INVALID_PARAMETER);

        HANDLE gev = fnOpenGlobal();
        CHECK(gev != NULL);
        if (gev) CloseHandle(gev);

        DWORD pref_max = 99;
        CHECK(fnEnumCls(0, lo_alias, &pref_max, NULL) == ERROR_SUCCESS && pref_max == 0);
        CHECK(fnAcq(lo_alias) == ERROR_SUCCESS);
        CHECK(fnAcqBcast(lo_alias) == ERROR_SUCCESS);
        CHECK(fnRel(lo_alias) == ERROR_SUCCESS);
        CHECK(fnFallback(lo_alias) == ERROR_SUCCESS);
        CHECK(fnStaticRef(lo_alias) == ERROR_SUCCESS);
        CHECK(fnRemDns() == ERROR_SUCCESS);
        CHECK(fnPnp(0, 0, lo_alias, NULL, NULL) == ERROR_SUCCESS);

        LPWSTR *conns = NULL; DWORD ccnt = 0;
        CHECK(fnServiced(&conns, &ccnt, NULL) == ERROR_SUCCESS && ccnt >= 1 && conns != NULL && conns[0] != NULL);
        fnFreeMem(conns);
    }

    /* 6. DhcpLeaseIpAddress(Ex) / Renew(Ex) / Release(Ex) */
    {
        BYTE uid_bytes[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        struct my_dhcp_client_uid uid = { uid_bytes, sizeof uid_bytes };
        BYTE opt_ids[2] = { OPTION_SUBNET_MASK, OPTION_MTU };
        struct my_dhcp_option_list olist = { 2, opt_ids };
        struct my_dhcp_lease_info *li = NULL;
        struct my_dhcp_option_info *oi = NULL;
        CHECK(fnLeaseIp(htonl(INADDR_LOOPBACK), &uid, 0, &olist, &li, &oi) == ERROR_SUCCESS && li != NULL);
        CHECK(li->IpAddress == htonl(INADDR_LOOPBACK) && li->SubnetMask == htonl(0xFF000000u) && li->Lease == 86400);
        CHECK(oi != NULL && oi->OptionBuffer != NULL && oi->OptionBufferSize > 0);
        CHECK(fnRenewIp(htonl(INADDR_LOOPBACK), li, NULL, NULL) == ERROR_SUCCESS);
        CHECK(fnRelIp(htonl(INADDR_LOOPBACK), li) == ERROR_SUCCESS);
        CHECK(fnRelIp(htonl(INADDR_LOOPBACK), li) == ERROR_NOT_FOUND);
        fnFreeMem(li);
        fnFreeMem(oi);

        li = NULL;
        CHECK(fnLeaseIpEx(0, &uid, 0, NULL, &li, NULL, NULL, TRUE) == ERROR_SUCCESS && li != NULL);
        CHECK(fnRenewIpEx(0, li, NULL, NULL, NULL, TRUE) == ERROR_SUCCESS);
        CHECK(fnRelIpEx(0, li, NULL, TRUE) == ERROR_SUCCESS);
        fnFreeMem(li);
    }

    /* 7. MADCAP Mcast* APIs */
    {
        DWORD mver = 0;
        CHECK(fnMcastStart(&mver) == ERROR_SUCCESS && mver == MCAST_API_CURRENT_VERSION);
        DWORD bad_ver = 99;
        CHECK(fnMcastStart(&bad_ver) == ERROR_NOT_SUPPORTED && bad_ver == MCAST_API_CURRENT_VERSION);

        /* McastGenUID: short buffer -> ERROR_INSUFFICIENT_BUFFER, then 2 unique random UIDs */
        BYTE u1[32] = { 0 }, u2[32] = { 0 };
        MCAST_CLIENT_UID uid1 = { u1, 4 };
        CHECK(fnMcastUid(&uid1) == ERROR_INSUFFICIENT_BUFFER && uid1.ClientUIDLength == MCAST_CLIENT_ID_LEN);
        uid1.ClientUIDLength = sizeof u1;
        CHECK(fnMcastUid(&uid1) == ERROR_SUCCESS && uid1.ClientUIDLength == MCAST_CLIENT_ID_LEN);
        MCAST_CLIENT_UID uid2 = { u2, sizeof u2 };
        CHECK(fnMcastUid(&uid2) == ERROR_SUCCESS && uid2.ClientUIDLength == MCAST_CLIENT_ID_LEN);
        CHECK(memcmp(u1, u2, MCAST_CLIENT_ID_LEN) != 0);

        /* McastEnumerateScopes (AF_INET): ERROR_MORE_DATA then full */
        DWORD slen = 0, scnt = 0;
        CHECK(fnMcastEnum(AF_INET, TRUE, NULL, &slen, &scnt) == ERROR_MORE_DATA && scnt >= 1 && slen >= sizeof(MCAST_SCOPE_ENTRY));
        MCAST_SCOPE_ENTRY *scopes = (MCAST_SCOPE_ENTRY *)calloc(1, slen);
        CHECK(fnMcastEnum(AF_INET, FALSE, scopes, &slen, &scnt) == ERROR_SUCCESS && scnt >= 1);
        CHECK(scopes[0].TTL == 1 && scopes[0].ScopeDesc.Length > 0 && scopes[0].ScopeDesc.Buffer != NULL);

        /* McastRequestAddress -> McastRenewAddress -> McastReleaseAddress */
        DWORD addrs[2] = { 0, 0 }, renew_addrs[2] = { 0, 0 };
        MCAST_LEASE_REQUEST mreq = { 0 };
        mreq.LeaseDuration = 1200;
        mreq.MinAddrCount = 1;
        mreq.AddrCount = 2;
        MCAST_LEASE_RESPONSE mresp = { 0 };
        mresp.pAddrBuf = (PBYTE)addrs;
        CHECK(fnMcastReq(AF_INET, &uid1, &scopes[0].ScopeCtx, &mreq, &mresp) == ERROR_SUCCESS);
        CHECK(mresp.AddrCount == 2 && mresp.LeaseEndTime > mresp.LeaseStartTime);
        CHECK((ntohl(addrs[0]) & 0xF0000000u) == 0xE0000000u);
        CHECK(ntohl(addrs[1]) == ntohl(addrs[0]) + 1);

        MCAST_LEASE_REQUEST rreq = { 0 };
        rreq.LeaseDuration = 2400; rreq.AddrCount = 2; rreq.pAddrBuf = (PBYTE)addrs;
        MCAST_LEASE_RESPONSE rresp = { 0 };
        rresp.pAddrBuf = (PBYTE)renew_addrs;
        CHECK(fnMcastRenew(AF_INET, &uid1, &rreq, &rresp) == ERROR_SUCCESS && rresp.AddrCount == 2);
        CHECK(renew_addrs[0] == addrs[0] && renew_addrs[1] == addrs[1]);

        CHECK(fnMcastRel(AF_INET, &uid1, &rreq) == ERROR_SUCCESS);
        CHECK(fnMcastRel(AF_INET, &uid1, &rreq) == ERROR_NOT_FOUND);
        CHECK(fnMcastRenew(AF_INET, &uid1, &rreq, &rresp) == ERROR_NOT_FOUND);

        /* IPv4 AddrCount > 254 rejected; LeaseStartTime=INT32_MAX saturates cleanly */
        {
            MCAST_LEASE_REQUEST bad_cnt = { 0 };
            bad_cnt.AddrCount = 255;
            CHECK(fnMcastReq(AF_INET, &uid1, &scopes[0].ScopeCtx, &bad_cnt, &mresp) == ERROR_INVALID_PARAMETER);
            DWORD one_addr = 0;
            MCAST_LEASE_REQUEST max_t = { 0 };
            max_t.LeaseStartTime = 0x7FFFFFFF;
            max_t.LeaseDuration = 3600;
            max_t.AddrCount = 1;
            MCAST_LEASE_RESPONSE max_resp = { 0 };
            max_resp.pAddrBuf = (PBYTE)&one_addr;
            CHECK(fnMcastReq(AF_INET, &uid1, &scopes[0].ScopeCtx, &max_t, &max_resp) == ERROR_SUCCESS);
            CHECK(max_resp.LeaseStartTime == 0x7FFFFFFF && max_resp.LeaseEndTime == 0x7FFFFFFF);
            max_t.pAddrBuf = (PBYTE)&one_addr;
            CHECK(fnMcastRel(AF_INET, &uid1, &max_t) == ERROR_SUCCESS);
        }

        free(scopes);
        fnMcastClean();
    }

    fnCleanup();
    FreeLibrary(h);
}

/* ---- Tests for dhcpcsvc6.dll (all 22 exports) ---- */

struct my_dhcpv6_lease_info {
    WCHAR *AdapterName;
    DWORD Iaid;
    BYTE IpAddress[16];
    DWORD PrefixLength;
    int64_t LeaseObtained;
    int64_t T1;
    int64_t T2;
    int64_t LeaseExpires;
    BYTE *ServerId;
    DWORD ServerIdLen;
};

struct my_dhcpv6_trace_array {
    DWORD Count;
    void *Traces;
};

static void test_dhcpcsvc6(NET_LUID lo_luid)
{
    CHECK(GetFileAttributesW(L"C:\\Windows\\System32\\dhcpcsvc6.dll") != INVALID_FILE_ATTRIBUTES);
    HMODULE h = LoadLibraryA("dhcpcsvc6.dll");
    CHECK(h != NULL);
    if (!h) return;

    static const char *const exp_names[] = {
        "Dhcpv6AcquireParameters", "Dhcpv6CApiCleanup", "Dhcpv6CApiInitialize", "Dhcpv6CancelOperation",
        "Dhcpv6EnableDhcp", "Dhcpv6EnableTracing", "Dhcpv6FreeLeaseInfo", "Dhcpv6FreeLeaseInfoArray",
        "Dhcpv6GetTraceArray", "Dhcpv6GetUserClasses", "Dhcpv6IsEnabled", "Dhcpv6QueryLeaseInfo",
        "Dhcpv6QueryLeaseInfoArray", "Dhcpv6ReleaseParameters", "Dhcpv6ReleasePrefix",
        "Dhcpv6ReleasePrefixEx", "Dhcpv6RenewPrefix", "Dhcpv6RenewPrefixEx", "Dhcpv6RequestParams",
        "Dhcpv6RequestPrefix", "Dhcpv6RequestPrefixEx", "Dhcpv6SetUserClass"
    };
    for (size_t i = 0; i < sizeof(exp_names) / sizeof(exp_names[0]); i++) {
        CHECK(GetProcAddress(h, exp_names[i]) != NULL);
    }

    typedef void  (WINAPI *pV6Init_t)(LPDWORD);
    typedef void  (WINAPI *pV6Clean_t)(void);
    typedef DWORD (WINAPI *pV6ReqParams_t)(BOOL, LPVOID, LPWSTR, LPDHCPV6CAPI_CLASSID, DHCPV6CAPI_PARAMS_ARRAY, LPBYTE, LPDWORD);
    typedef DWORD (WINAPI *pV6ReqPfx_t)(LPWSTR, LPDHCPV6CAPI_CLASSID, LPDHCPV6PrefixLeaseInformation, DWORD *);
    typedef DWORD (WINAPI *pV6ReqPfxEx_t)(LPWSTR, LPDHCPV6CAPI_CLASSID, LPDHCPV6PrefixLeaseInformation, DWORD *, DWORD);
    typedef DWORD (WINAPI *pV6RenewPfx_t)(LPWSTR, LPDHCPV6CAPI_CLASSID, LPDHCPV6PrefixLeaseInformation, DWORD *, DWORD);
    typedef DWORD (WINAPI *pV6RenewPfxEx_t)(LPWSTR, LPDHCPV6CAPI_CLASSID, LPDHCPV6PrefixLeaseInformation, DWORD *, DWORD, DWORD);
    typedef DWORD (WINAPI *pV6RelPfx_t)(LPWSTR, LPDHCPV6CAPI_CLASSID, LPDHCPV6CAPIPrefixLeaseInformation);
    typedef DWORD (WINAPI *pV6RelPfxEx_t)(LPWSTR, LPDHCPV6CAPI_CLASSID, LPDHCPV6CAPIPrefixLeaseInformation, DWORD);
    typedef DWORD (WINAPI *pV6AdpOp_t)(LPWSTR);
    typedef DWORD (WINAPI *pV6Cancel_t)(void);
    typedef DWORD (WINAPI *pV6Enable_t)(LPWSTR, BOOL);
    typedef DWORD (WINAPI *pV6TraceEn_t)(BOOL);
    typedef DWORD (WINAPI *pV6IsEn_t)(LPWSTR, BOOL *);
    typedef DWORD (WINAPI *pV6QueryLease_t)(LPWSTR, struct my_dhcpv6_lease_info **);
    typedef DWORD (WINAPI *pV6QueryLeaseArr_t)(DWORD *, struct my_dhcpv6_lease_info **, DWORD *);
    typedef void  (WINAPI *pV6FreeLease_t)(struct my_dhcpv6_lease_info *);
    typedef void  (WINAPI *pV6FreeLeaseArr_t)(DWORD, struct my_dhcpv6_lease_info *);
    typedef DWORD (WINAPI *pV6GetTrace_t)(struct my_dhcpv6_trace_array *);
    typedef DWORD (WINAPI *pV6GetUcls_t)(DWORD, LPWSTR, DWORD *, BYTE *);
    typedef DWORD (WINAPI *pV6SetUcls_t)(LPWSTR, DWORD, BYTE *);

    pV6Init_t          fnInit       = (pV6Init_t)GetProcAddress(h, "Dhcpv6CApiInitialize");
    pV6Clean_t         fnClean      = (pV6Clean_t)GetProcAddress(h, "Dhcpv6CApiCleanup");
    pV6ReqParams_t     fnReqParams  = (pV6ReqParams_t)GetProcAddress(h, "Dhcpv6RequestParams");
    pV6ReqPfx_t        fnReqPfx     = (pV6ReqPfx_t)GetProcAddress(h, "Dhcpv6RequestPrefix");
    pV6ReqPfxEx_t      fnReqPfxEx   = (pV6ReqPfxEx_t)GetProcAddress(h, "Dhcpv6RequestPrefixEx");
    pV6RenewPfx_t      fnRenewPfx   = (pV6RenewPfx_t)GetProcAddress(h, "Dhcpv6RenewPrefix");
    pV6RenewPfxEx_t    fnRenewPfxEx = (pV6RenewPfxEx_t)GetProcAddress(h, "Dhcpv6RenewPrefixEx");
    pV6RelPfx_t        fnRelPfx     = (pV6RelPfx_t)GetProcAddress(h, "Dhcpv6ReleasePrefix");
    pV6RelPfxEx_t      fnRelPfxEx   = (pV6RelPfxEx_t)GetProcAddress(h, "Dhcpv6ReleasePrefixEx");
    pV6AdpOp_t         fnAcq        = (pV6AdpOp_t)GetProcAddress(h, "Dhcpv6AcquireParameters");
    pV6AdpOp_t         fnRel        = (pV6AdpOp_t)GetProcAddress(h, "Dhcpv6ReleaseParameters");
    pV6Cancel_t        fnCancel     = (pV6Cancel_t)GetProcAddress(h, "Dhcpv6CancelOperation");
    pV6Enable_t        fnEnable     = (pV6Enable_t)GetProcAddress(h, "Dhcpv6EnableDhcp");
    pV6TraceEn_t       fnTraceEn    = (pV6TraceEn_t)GetProcAddress(h, "Dhcpv6EnableTracing");
    pV6IsEn_t          fnIsEn       = (pV6IsEn_t)GetProcAddress(h, "Dhcpv6IsEnabled");
    pV6QueryLease_t    fnQLease     = (pV6QueryLease_t)GetProcAddress(h, "Dhcpv6QueryLeaseInfo");
    pV6QueryLeaseArr_t fnQLeaseArr  = (pV6QueryLeaseArr_t)GetProcAddress(h, "Dhcpv6QueryLeaseInfoArray");
    pV6FreeLease_t     fnFLease     = (pV6FreeLease_t)GetProcAddress(h, "Dhcpv6FreeLeaseInfo");
    pV6FreeLeaseArr_t  fnFLeaseArr  = (pV6FreeLeaseArr_t)GetProcAddress(h, "Dhcpv6FreeLeaseInfoArray");
    pV6GetTrace_t      fnGetTrace   = (pV6GetTrace_t)GetProcAddress(h, "Dhcpv6GetTraceArray");
    pV6GetUcls_t       fnGetUcls    = (pV6GetUcls_t)GetProcAddress(h, "Dhcpv6GetUserClasses");
    pV6SetUcls_t       fnSetUcls    = (pV6SetUcls_t)GetProcAddress(h, "Dhcpv6SetUserClass");

    MIB_IF_ROW2 lo_row = { 0 };
    lo_row.InterfaceLuid = lo_luid;
    CHECK(GetIfEntry2(&lo_row) == NO_ERROR);
    WCHAR lo_alias[256] = { 0 };
    wcscpy(lo_alias, lo_row.Alias);

    DWORD ver = 0;
    fnInit(&ver);
    CHECK(ver == 2);

    /* User class set/get + Dhcpv6RequestParams (DUID client/server + user class) */
    {
        BYTE ucls[5] = { 'T', 'I', 'T', 'A', 'N' };
        CHECK(fnSetUcls(lo_alias, sizeof ucls, ucls) == ERROR_SUCCESS);
        DWORD ulen = 0;
        CHECK(fnGetUcls(0, lo_alias, &ulen, NULL) == ERROR_MORE_DATA && ulen == sizeof ucls);
        BYTE ubuf[16] = { 0 }; ulen = sizeof ubuf;
        CHECK(fnGetUcls(0, lo_alias, &ulen, ubuf) == ERROR_SUCCESS && ulen == sizeof ucls && memcmp(ubuf, ucls, sizeof ucls) == 0);

        DHCPV6CAPI_PARAMS reqs[3];
        memset(reqs, 0, sizeof reqs);
        reqs[0].OptionId = DHCPV6_OPTION_CLIENTID;
        reqs[1].OptionId = DHCPV6_OPTION_SERVERID;
        reqs[2].OptionId = DHCPV6_OPTION_USER_CLASS;
        DHCPV6CAPI_PARAMS_ARRAY arr = { 3, reqs };
        DWORD sz = 0;
        CHECK(fnReqParams(FALSE, NULL, lo_alias, NULL, arr, NULL, &sz) == ERROR_MORE_DATA && sz == 10 + 10 + 5);
        BYTE pbuf[128] = { 0 }; DWORD psz = sizeof pbuf;
        CHECK(fnReqParams(FALSE, NULL, lo_alias, NULL, arr, pbuf, &psz) == ERROR_SUCCESS && psz == sz);
        CHECK(reqs[0].nBytesData == 10 && reqs[1].nBytesData == 10);
        CHECK(reqs[2].nBytesData == 5 && memcmp(reqs[2].Data, ucls, 5) == 0);
        CHECK(fnSetUcls(lo_alias, 0, NULL) == ERROR_SUCCESS);
    }

    /* Prefix delegation: Request -> Renew -> Release (and Ex variants) */
    {
        DHCPV6Prefix pfx; memset(&pfx, 0, sizeof pfx);
        DHCPV6PrefixLeaseInformation li; memset(&li, 0, sizeof li);
        li.nPrefixes = 1;
        li.prefixArray = &pfx;
        DWORD wait_s = 0;
        CHECK(fnReqPfx(lo_alias, NULL, &li, &wait_s) == ERROR_SUCCESS && wait_s > 0 && li.iaid != 0 && li.T1 > 0 && pfx.prefixLength > 0);
        CHECK(fnRenewPfx(lo_alias, NULL, &li, &wait_s, TRUE) == ERROR_SUCCESS && li.status == STATUS_NO_ERROR);
        CHECK(fnRelPfx(lo_alias, NULL, &li) == ERROR_SUCCESS);
        CHECK(fnRelPfx(lo_alias, NULL, &li) == ERROR_NOT_FOUND);

        memset(&pfx, 0, sizeof pfx);
        CHECK(fnReqPfxEx(lo_alias, NULL, &li, &wait_s, 0) == ERROR_SUCCESS);
        CHECK(fnRenewPfxEx(lo_alias, NULL, &li, &wait_s, FALSE, 0) == ERROR_SUCCESS);
        CHECK(fnRelPfxEx(lo_alias, NULL, &li, 0) == ERROR_SUCCESS);
    }

    /* Enable / IsEnabled / Tracing / TraceArray / Acquire / Release / Cancel */
    {
        CHECK(fnEnable(lo_alias, FALSE) == ERROR_SUCCESS);
        BOOL en = TRUE;
        CHECK(fnIsEn(lo_alias, &en) == ERROR_SUCCESS && en == FALSE);
        CHECK(fnEnable(lo_alias, TRUE) == ERROR_SUCCESS);
        CHECK(fnIsEn(lo_alias, &en) == ERROR_SUCCESS && en == TRUE);
        CHECK(fnTraceEn(TRUE) == ERROR_SUCCESS);
        struct my_dhcpv6_trace_array ta = { 99, (void *)(ULONG_PTR)1 };
        CHECK(fnGetTrace(&ta) == ERROR_SUCCESS && ta.Count == 0 && ta.Traces == NULL);
        CHECK(fnAcq(lo_alias) == ERROR_SUCCESS);
        CHECK(fnRel(lo_alias) == ERROR_SUCCESS);
        CHECK(fnCancel() == ERROR_SUCCESS);
    }

    /* QueryLeaseInfo(Array) + FreeLeaseInfo(Array) with double-free & foreign-ptr safety */
    {
        struct my_dhcpv6_lease_info *li = NULL;
        CHECK(fnQLease(lo_alias, &li) == ERROR_SUCCESS && li != NULL && li->AdapterName != NULL && li->ServerId != NULL && li->ServerIdLen == 10);
        fnFLease(li);
        fnFLease(li); /* safe double-free */
        struct my_dhcpv6_lease_info stack_li = { 0 };
        fnFLease(&stack_li); /* safe foreign ptr */
        fnFLease(NULL);

        DWORD cnt = 0;
        struct my_dhcpv6_lease_info *arr = NULL;
        CHECK(fnQLeaseArr(&cnt, &arr, NULL) == ERROR_SUCCESS);
        if (cnt > 0) {
            CHECK(arr != NULL && arr[0].AdapterName != NULL && arr[0].ServerId != NULL);
            fnFLeaseArr(cnt, arr);
            fnFLeaseArr(cnt, arr); /* safe double-free */
        }
        fnFLeaseArr(0, NULL);
    }

    fnClean();
    FreeLibrary(h);
}

/* Topic 566: DnsValidateUtf8Byte, DnsRecordBuild_UTF8 / _W */
static void test_dnsapi_566(void)
{
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    DNS_STATUS (WINAPI *pVal)(BYTE, DWORD *) = (void *)GetProcAddress(hdns, "DnsValidateUtf8Byte");
    PDNS_RECORDA (WINAPI *pBuild8)(PDNS_RRSET, const char *, WORD, BOOL, UCHAR, INT, char **) = (void *)GetProcAddress(hdns, "DnsRecordBuild_UTF8");
    PDNS_RECORDW (WINAPI *pBuildW)(PDNS_RRSET, const WCHAR *, WORD, BOOL, UCHAR, INT, WCHAR **) = (void *)GetProcAddress(hdns, "DnsRecordBuild_W");
    void (WINAPI *pFree)(void *, int) = (void *)GetProcAddress(hdns, "DnsRecordListFree");
    CHECK(pVal && pBuild8 && pBuildW && pFree);
    if (!pVal || !pBuild8 || !pBuildW || !pFree) return;

    /* a validator step per byte: "a", U+00E9, U+20AC, U+1F600 pass; stray and missing trail bytes fail */
    static const BYTE good[] = { 'a', 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0xF0, 0x9F, 0x98, 0x80, 'z' };
    DWORD trail = 0;
    for (unsigned i = 0; i < sizeof good; i++) CHECK(pVal(good[i], &trail) == ERROR_SUCCESS);
    CHECK(trail == 0);
    trail = 0; CHECK(pVal(0xE2, &trail) == ERROR_SUCCESS && trail == 2);
    CHECK(pVal(0x82, &trail) == ERROR_SUCCESS && trail == 1);
    CHECK(pVal('a', &trail) == ERROR_INVALID_DATA && trail == 1);      /* ASCII inside a sequence */
    CHECK(pVal(0xC3, &trail) == ERROR_INVALID_DATA && trail == 1);     /* lead inside a sequence */
    trail = 0; CHECK(pVal(0x80, &trail) == ERROR_INVALID_DATA);        /* trail byte without a lead */
    trail = 0; CHECK(pVal(0xF8, &trail) == ERROR_INVALID_DATA);        /* 5-byte lead */
    trail = 0; CHECK(pVal(0xFF, &trail) == ERROR_INVALID_DATA && trail == 0);
    CHECK(pVal('a', NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pVal('a', (DWORD *)(ULONG_PTR)16) == ERROR_INVALID_PARAMETER);

    /* A into a record set, then SRV (wide) appended; the list frees as one */
    DNS_RRSET set;
    DNS_RRSET_INIT(set);
    char *a_args[] = { (char *)"192.0.2.7" };
    PDNS_RECORDA ra = pBuild8(&set, "host.example", DNS_TYPE_A, TRUE, DnsSectionAnswer, 1, a_args);
    CHECK(ra != NULL);
    if (ra) {
        CHECK(ra->wType == DNS_TYPE_A && ra->wDataLength == sizeof(DNS_A_DATA) && ra->Data.A.IpAddress == inet_addr("192.0.2.7"));
        CHECK(!strcmp(ra->pName, "host.example") && ra->Flags.S.Section == DnsSectionAnswer && !ra->Flags.S.Delete && ra->Flags.S.CharSet == DnsCharSetUtf8);
        CHECK(set.pFirstRR == (PDNS_RECORD)ra && set.pLastRR == (PDNS_RECORD)ra && ra->pNext == NULL);
    }
    WCHAR *srv_args[] = { (WCHAR *)L"10", (WCHAR *)L"20", (WCHAR *)L"65535", (WCHAR *)L"target.example" };
    PDNS_RECORDW rs = pBuildW(&set, L"_svc._tcp.example", DNS_TYPE_SRV, FALSE, DnsSectionAuthority, 4, srv_args);
    CHECK(rs != NULL);
    if (rs && ra) {
        CHECK(rs->wType == DNS_TYPE_SRV && rs->Data.SRV.wPriority == 10 && rs->Data.SRV.wWeight == 20 && rs->Data.SRV.wPort == 65535);
        CHECK(!lstrcmpW(rs->Data.SRV.pNameTarget, L"target.example") && !lstrcmpW(rs->pName, L"_svc._tcp.example"));
        CHECK(rs->Flags.S.Delete && rs->Flags.S.Section == DnsSectionAuthority && rs->Flags.S.CharSet == DnsCharSetUnicode);
        CHECK(ra->pNext == (PDNS_RECORDA)rs && set.pLastRR == (PDNS_RECORD)rs && set.pFirstRR == (PDNS_RECORD)ra);
    }
    DNS_RRSET_TERMINATE(set);
    pFree(set.pFirstRR, DnsFreeRecordList);

    /* the other text forms */
    char *v6[] = { (char *)"2001:db8::1" };
    PDNS_RECORDA r = pBuild8(NULL, "h", DNS_TYPE_AAAA, TRUE, DnsSectionAnswer, 1, v6);
    static const BYTE want6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    CHECK(r && r->wDataLength == 16 && !memcmp(&r->Data.AAAA, want6, 16));
    pFree(r, DnsFreeRecordList);
    char *mx[] = { (char *)"5", (char *)"mail.example" };
    r = pBuild8(NULL, "example", DNS_TYPE_MX, TRUE, DnsSectionAnswer, 2, mx);
    CHECK(r && r->Data.MX.wPreference == 5 && !strcmp(r->Data.MX.pNameExchange, "mail.example"));
    pFree(r, DnsFreeRecordList);
    char *cn[] = { (char *)"real.example" };
    r = pBuild8(NULL, "alias.example", DNS_TYPE_CNAME, TRUE, DnsSectionAnswer, 1, cn);
    CHECK(r && !strcmp(r->Data.CNAME.pNameHost, "real.example"));
    pFree(r, DnsFreeRecordList);
    char *txt[] = { (char *)"one", (char *)"", (char *)"thr\xC3\xA9" "e" };
    r = pBuild8(NULL, "t.example", DNS_TYPE_TEXT, TRUE, DnsSectionAnswer, 3, txt);
    CHECK(r && r->Data.TXT.dwStringCount == 3 && !strcmp(r->Data.TXT.pStringArray[0], "one") && !r->Data.TXT.pStringArray[1][0]
          && !strcmp(r->Data.TXT.pStringArray[2], "thr\xC3\xA9" "e"));
    pFree(r, DnsFreeRecordList);
    char *soa[] = { (char *)"ns.example", (char *)"admin.example", (char *)"4294967295", (char *)"3600", (char *)"600", (char *)"86400", (char *)"60" };
    r = pBuild8(NULL, "example", DNS_TYPE_SOA, TRUE, DnsSectionAnswer, 7, soa);
    CHECK(r && r->Data.SOA.dwSerialNo == 0xFFFFFFFFu && r->Data.SOA.dwRefresh == 3600 && r->Data.SOA.dwRetry == 600 && r->Data.SOA.dwExpire == 86400
          && r->Data.SOA.dwDefaultTtl == 60 && !strcmp(r->Data.SOA.pNamePrimaryServer, "ns.example") && !strcmp(r->Data.SOA.pNameAdministrator, "admin.example"));
    pFree(r, DnsFreeRecordList);
    /* no arguments: a record without data (update prerequisites and deletes) */
    r = pBuild8(NULL, "gone.example", DNS_TYPE_A, FALSE, DnsSectionPrereq, 0, NULL);
    CHECK(r && r->wDataLength == 0 && r->wType == DNS_TYPE_A && r->Flags.S.Delete && !strcmp(r->pName, "gone.example"));
    pFree(r, DnsFreeRecordList);

    /* failures: text that does not parse, wrong counts, range edges, unknown type, bad pointers */
    char *bad_ip[] = { (char *)"192.0.2.256" };
    SetLastError(0); CHECK(!pBuild8(NULL, "h", DNS_TYPE_A, TRUE, DnsSectionAnswer, 1, bad_ip) && GetLastError() == ERROR_INVALID_DATA);
    SetLastError(0); CHECK(!pBuild8(NULL, "h", DNS_TYPE_A, TRUE, DnsSectionAnswer, 2, mx) && GetLastError() == ERROR_INVALID_DATA);
    SetLastError(0); CHECK(!pBuild8(NULL, "h", DNS_TYPE_HINFO, TRUE, DnsSectionAnswer, 1, bad_ip) && GetLastError() == ERROR_INVALID_DATA);   /* HINFO takes 2 strings */
    CHECK((r = pBuild8(NULL, "h", DNS_TYPE_HINFO, TRUE, DnsSectionAnswer, 2, mx)) && r->Data.HINFO.dwStringCount == 2); pFree(r, DnsFreeRecordList);
    char *srv_over[] = { (char *)"10", (char *)"20", (char *)"65536", (char *)"t" };
    SetLastError(0); CHECK(!pBuild8(NULL, "h", DNS_TYPE_SRV, TRUE, DnsSectionAnswer, 4, srv_over) && GetLastError() == ERROR_INVALID_DATA);
    char *soa_over[] = { (char *)"ns", (char *)"adm", (char *)"4294967296", (char *)"1", (char *)"1", (char *)"1", (char *)"1" };
    SetLastError(0); CHECK(!pBuild8(NULL, "h", DNS_TYPE_SOA, TRUE, DnsSectionAnswer, 7, soa_over) && GetLastError() == ERROR_INVALID_DATA);
    char *mx_neg[] = { (char *)"-1", (char *)"m" };
    SetLastError(0); CHECK(!pBuild8(NULL, "h", DNS_TYPE_MX, TRUE, DnsSectionAnswer, 2, mx_neg) && GetLastError() == ERROR_INVALID_DATA);
    SetLastError(0); CHECK(!pBuild8(NULL, "h", 0x7777, TRUE, DnsSectionAnswer, 1, a_args) && GetLastError() == DNS_ERROR_INVALID_TYPE);
    SetLastError(0); CHECK(!pBuild8(NULL, NULL, DNS_TYPE_A, TRUE, DnsSectionAnswer, 1, a_args) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); CHECK(!pBuild8(NULL, "h", DNS_TYPE_A, TRUE, DnsSectionAnswer, 1, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); CHECK(!pBuild8(NULL, "h", DNS_TYPE_A, TRUE, DnsSectionAnswer, -1, a_args) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); CHECK(!pBuild8(NULL, "h", DNS_TYPE_A, TRUE, 4, 1, a_args) && GetLastError() == ERROR_INVALID_PARAMETER);
    char *null_arg[] = { NULL };
    SetLastError(0); CHECK(!pBuild8(NULL, "h", DNS_TYPE_A, TRUE, DnsSectionAnswer, 1, null_arg) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); CHECK(!pBuild8((PDNS_RRSET)(ULONG_PTR)16, "h", DNS_TYPE_A, TRUE, DnsSectionAnswer, 1, a_args) && GetLastError() == ERROR_INVALID_PARAMETER);
    DNS_RRSET broken = { NULL, NULL };   /* not DNS_RRSET_INIT'ed: nowhere to link the record */
    SetLastError(0); CHECK(!pBuild8(&broken, "h", DNS_TYPE_A, TRUE, DnsSectionAnswer, 1, a_args) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0); CHECK(!pBuildW(NULL, L"h", DNS_TYPE_A, TRUE, DnsSectionAnswer, 1, (WCHAR **)(ULONG_PTR)16) && GetLastError() == ERROR_INVALID_PARAMETER);
}

/* CLR-19: "DNS over HTTPS only" for an adapter answered 0 and changed nothing, so names went on in clear text. The host's
 * settings stay as they are; the program hears what a user without administrator rights hears. */
static void test_dns_settings_1440(void)
{
    static const GUID adapter = { 0x14400019, 0, 0, { 0x14, 0x40, 0, 0, 0, 0, 0, 1 } };
    ULONG64 settings[32] = { 0 };   /* DNS_INTERFACE_SETTINGS3: Version, Flags, ... */
    *(ULONG *)settings = 3;
    settings[1] = 0x1000 /* DNS_SETTING_DOH */;
    for (int i = 0; i < 2; i++) {
        DWORD (WINAPI *set)(GUID, const void *) = (void *)GetProcAddress(LoadLibraryA(i ? "dnsapi.dll" : "iphlpapi.dll"), i ? "DnsSetInterfaceSettings" : "SetInterfaceDnsSettings");
        CHECK(set != NULL);
        if (!set) continue;
        CHECK(set(adapter, settings) == ERROR_ACCESS_DENIED);
        CHECK(set(adapter, NULL) == ERROR_INVALID_PARAMETER);
    }
}

int main(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    NET_LUID lo_luid = { 0 };
    DWORD lo_idx = 0;
    test_nsi(&lo_luid, &lo_idx);
    test_nsi_extended(lo_luid);
    test_dhcpcsvc(lo_luid, lo_idx);
    test_dhcpcsvc6(lo_luid);
    test_iphlpapi_netio(lo_luid, lo_idx);
    test_dnsapi();
    test_dnsapi_mdns();
    test_dnsapi_566();
    test_dns_settings_1440();
    WSACleanup();
    if (!fails) printf("NSI_DNS OK\n");
    return fails ? 1 : 0;
}
