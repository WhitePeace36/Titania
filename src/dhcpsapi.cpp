/*
 * dhcpsapi.dll — DHCP Server Management API (Win26100 named export parity)
 */
#include "titania.h"
#include "util/guest_copy.h"
#include <cstdint>
#include <pthread.h>

namespace {

constexpr DWORD DHCP_ERR_SUCCESS_          = 0;
constexpr DWORD DHCP_ERR_INVALID_PARAM_    = 87;
constexpr DWORD DHCP_ERR_NOT_SUPPORTED_    = 50;
constexpr DWORD DHCP_ERR_RPC_UNAVAIL_      = 1722; /* RPC_S_SERVER_UNAVAILABLE */
constexpr DWORD DHCP_ERR_EPT_NOT_REG_      = 1753; /* EPT_S_NOT_REGISTERED */
constexpr DWORD DHCP_ERR_NULL_REF_PTR_     = 1780; /* RPC_X_NULL_REF_POINTER */
constexpr DWORD DHCP_FLAGS_DONT_ACCESS_DS_ = 0x00000001;

struct dhcp_ipv6_addr_ {
    uint64_t HighOrderBits;
    uint64_t LowOrderBits;
};
static_assert(sizeof(dhcp_ipv6_addr_) == 16, "DHCP_IPV6_ADDRESS must be 16 bytes");

pthread_mutex_t g_ds_mu = PTHREAD_MUTEX_INITIALIZER;
uint32_t g_ds_init_ref = 0;
uint64_t g_ds_init_gen = 0;
thread_local uint64_t tls_dhcp_opts_gen = 0;
thread_local DWORD tls_dhcp_thread_opts = 0;

static void zero_ptr(void **p)
{
    NTSTATUS st = 0;
    if (p && tt_probe_write_range(p, sizeof(void *), &st)) *p = nullptr;
}
static void zero_u32(DWORD *p)
{
    NTSTATUS st = 0;
    if (p && tt_probe_write_range(p, sizeof(DWORD), &st)) *p = 0;
}

/* ================================================================== DS / Thread / Memory / Helper APIs */

static WINAPI DWORD tt_DhcpDsInit(void)
{
    tt::ScopedLock lk(g_ds_mu);
    if (g_ds_init_ref == 0) g_ds_init_gen++;
    g_ds_init_ref++;
    return DHCP_ERR_SUCCESS_;
}
static WINAPI void tt_DhcpDsCleanup(void)
{
    tt::ScopedLock lk(g_ds_mu);
    if (g_ds_init_ref > 0) g_ds_init_ref--;
}
static WINAPI DWORD tt_DhcpDsClearHostServerEntries(void) { return DHCP_ERR_SUCCESS_; }

/* Win11 26100: thread options use a TLS slot allocated by DhcpDsInit(); before init
 * (or on bad args) TlsGetValue/TlsSetValue fails with ERROR_INVALID_PARAMETER + GLE=87. */
static WINAPI DWORD tt_DhcpGetThreadOptions(DWORD *flags, void *reserved)
{
    NTSTATUS st = 0;
    if (!flags || reserved != nullptr || !tt_probe_write_range(flags, sizeof(DWORD), &st)) {
        tt_set_last_error(DHCP_ERR_INVALID_PARAM_);
        return DHCP_ERR_INVALID_PARAM_;
    }
    bool active = false;
    uint64_t gen = 0;
    {
        tt::ScopedLock lk(g_ds_mu);
        active = (g_ds_init_ref > 0);
        gen = g_ds_init_gen;
    }
    if (!active) {
        tt_set_last_error(DHCP_ERR_INVALID_PARAM_);
        return DHCP_ERR_INVALID_PARAM_;
    }
    *flags = (tls_dhcp_opts_gen == gen) ? tls_dhcp_thread_opts : 0;
    tt_set_last_error(0);
    return DHCP_ERR_SUCCESS_;
}
static WINAPI DWORD tt_DhcpSetThreadOptions(DWORD flags, void *reserved)
{
    if (reserved != nullptr || (flags & ~DHCP_FLAGS_DONT_ACCESS_DS_) != 0) {
        tt_set_last_error(DHCP_ERR_INVALID_PARAM_);
        return DHCP_ERR_INVALID_PARAM_;
    }
    bool active = false;
    uint64_t gen = 0;
    {
        tt::ScopedLock lk(g_ds_mu);
        active = (g_ds_init_ref > 0);
        gen = g_ds_init_gen;
    }
    if (!active) {
        tt_set_last_error(DHCP_ERR_INVALID_PARAM_);
        return DHCP_ERR_INVALID_PARAM_;
    }
    tls_dhcp_opts_gen = gen;
    tls_dhcp_thread_opts = flags;
    tt_set_last_error(0);
    return DHCP_ERR_SUCCESS_;
}

static WINAPI DWORD tt_DhcpGetVersion(LPWSTR server, DWORD *major, DWORD *minor)
{
    /* Win11 26100: i386 NdrClientCall2 checks [out, ref] pointers before binding (1780);
     * x64 NdrClientCall3 binds local RPC endpoint first (1753 EPT_S_NOT_REGISTERED, GLE=0). */
#ifndef __x86_64__
    if (!major || !minor) return DHCP_ERR_NULL_REF_PTR_;
#else
    (void)major; (void)minor;
#endif
    if (server) {
        WCHAR first = 0;
        if (!tt_peek_copy(&first, server, sizeof(first))) return DHCP_ERR_INVALID_PARAM_;
        if (first != 0) return DHCP_ERR_RPC_UNAVAIL_;
    }
    tt_set_last_error(0);
    return DHCP_ERR_EPT_NOT_REG_;
}

static WINAPI void tt_DhcpRpcFreeMemory(void *buf) { (void)buf; }
static WINAPI void tt_DhcpServerAuditlogParamsFree(void *params) { (void)params; }

static WINAPI DWORD tt_DhcpHlprAddV4PolicyCondition(void *pol, DWORD parent, DWORD type, DWORD opt_id, DWORD sub_opt, LPWSTR vendor, DWORD op, BYTE *val, DWORD val_len, DWORD *idx)
{
    (void)pol; (void)parent; (void)type; (void)opt_id; (void)sub_opt; (void)vendor; (void)op; (void)val; (void)val_len;
    zero_u32(idx);
    return pol ? DHCP_ERR_NOT_SUPPORTED_ : DHCP_ERR_INVALID_PARAM_;
}
static WINAPI DWORD tt_DhcpHlprAddV4PolicyExpr(void *pol, DWORD parent, DWORD op, DWORD *idx)
{
    (void)parent; (void)op;
    zero_u32(idx);
    return pol ? DHCP_ERR_NOT_SUPPORTED_ : DHCP_ERR_INVALID_PARAM_;
}
static WINAPI DWORD tt_DhcpHlprAddV4PolicyRange(void *pol, void *range)
{
    return (pol && range) ? DHCP_ERR_NOT_SUPPORTED_ : DHCP_ERR_INVALID_PARAM_;
}
static WINAPI DWORD tt_DhcpHlprCreateV4Policy(LPWSTR name, BOOL global, DWORD subnet, DWORD order, DWORD root_op, LPWSTR desc, BOOL enabled, void **pol)
{
    (void)name; (void)global; (void)subnet; (void)order; (void)root_op; (void)desc; (void)enabled;
    zero_ptr(pol);
    return pol ? DHCP_ERR_NOT_SUPPORTED_ : DHCP_ERR_INVALID_PARAM_;
}
static WINAPI DWORD tt_DhcpHlprCreateV4PolicyEx(LPWSTR name, BOOL global, DWORD subnet, DWORD order, DWORD root_op, LPWSTR desc, BOOL enabled, void **pol)
{
    (void)name; (void)global; (void)subnet; (void)order; (void)root_op; (void)desc; (void)enabled;
    zero_ptr(pol);
    return pol ? DHCP_ERR_NOT_SUPPORTED_ : DHCP_ERR_INVALID_PARAM_;
}
static WINAPI void *tt_DhcpHlprFindV4DhcpProperty(void *arr, DWORD id, DWORD type)
{
    (void)arr; (void)id; (void)type;
    return nullptr;
}
static WINAPI void tt_DhcpHlprFreeV4DhcpProperty(void *p) { (void)p; }
static WINAPI void tt_DhcpHlprFreeV4DhcpPropertyArray(void *p) { (void)p; }
static WINAPI void tt_DhcpHlprFreeV4Policy(void *p) { (void)p; }
static WINAPI void tt_DhcpHlprFreeV4PolicyArray(void *p) { (void)p; }
static WINAPI void tt_DhcpHlprFreeV4PolicyEx(void *p) { (void)p; }
static WINAPI void tt_DhcpHlprFreeV4PolicyExArray(void *p) { (void)p; }
static WINAPI BOOL tt_DhcpHlprIsV4PolicySingleUC(void *p) { (void)p; return FALSE; }
static WINAPI DWORD tt_DhcpHlprIsV4PolicyValid(void *p) { (void)p; return DHCP_ERR_INVALID_PARAM_; }
static WINAPI BOOL tt_DhcpHlprIsV4PolicyWellFormed(void *p) { (void)p; return FALSE; }
static WINAPI DWORD tt_DhcpHlprModifyV4PolicyExpr(void *p, DWORD op) { (void)op; return p ? DHCP_ERR_NOT_SUPPORTED_ : DHCP_ERR_INVALID_PARAM_; }
static WINAPI DWORD tt_DhcpHlprResetV4PolicyExpr(void *p) { return p ? DHCP_ERR_NOT_SUPPORTED_ : DHCP_ERR_INVALID_PARAM_; }

/* ================================================================== Generic RPC-unavailable DHCP Server Management APIs */

/* Compact arity helpers for pure 4-byte/pointer parameter RPC stubs (exact i386 @N and x64 ABI) */
#define DHCP_FN1(name)  static WINAPI DWORD tt_##name(uintptr_t a1) { (void)a1; return DHCP_ERR_RPC_UNAVAIL_; }
#define DHCP_FN2(name)  static WINAPI DWORD tt_##name(uintptr_t a1, uintptr_t a2) { (void)a1;(void)a2; return DHCP_ERR_RPC_UNAVAIL_; }
#define DHCP_FN3(name)  static WINAPI DWORD tt_##name(uintptr_t a1, uintptr_t a2, uintptr_t a3) { (void)a1;(void)a2;(void)a3; return DHCP_ERR_RPC_UNAVAIL_; }
#define DHCP_FN4(name)  static WINAPI DWORD tt_##name(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4) { (void)a1;(void)a2;(void)a3;(void)a4; return DHCP_ERR_RPC_UNAVAIL_; }
#define DHCP_FN5(name)  static WINAPI DWORD tt_##name(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5) { (void)a1;(void)a2;(void)a3;(void)a4;(void)a5; return DHCP_ERR_RPC_UNAVAIL_; }
#define DHCP_FN6(name)  static WINAPI DWORD tt_##name(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6) { (void)a1;(void)a2;(void)a3;(void)a4;(void)a5;(void)a6; return DHCP_ERR_RPC_UNAVAIL_; }
#define DHCP_FN7(name)  static WINAPI DWORD tt_##name(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6, uintptr_t a7) { (void)a1;(void)a2;(void)a3;(void)a4;(void)a5;(void)a6;(void)a7; return DHCP_ERR_RPC_UNAVAIL_; }
#define DHCP_FN8(name)  static WINAPI DWORD tt_##name(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6, uintptr_t a7, uintptr_t a8) { (void)a1;(void)a2;(void)a3;(void)a4;(void)a5;(void)a6;(void)a7;(void)a8; return DHCP_ERR_RPC_UNAVAIL_; }
#define DHCP_FN9(name)  static WINAPI DWORD tt_##name(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6, uintptr_t a7, uintptr_t a8, uintptr_t a9) { (void)a1;(void)a2;(void)a3;(void)a4;(void)a5;(void)a6;(void)a7;(void)a8;(void)a9; return DHCP_ERR_RPC_UNAVAIL_; }
#define DHCP_FN10(name) static WINAPI DWORD tt_##name(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6, uintptr_t a7, uintptr_t a8, uintptr_t a9, uintptr_t a10) { (void)a1;(void)a2;(void)a3;(void)a4;(void)a5;(void)a6;(void)a7;(void)a8;(void)a9;(void)a10; return DHCP_ERR_RPC_UNAVAIL_; }

/* Functions taking DHCP_IPV6_ADDRESS by value (16 bytes on both i386 and x64) */
static WINAPI DWORD tt_DhcpAddSubnetElementV6(LPWSTR srv, dhcp_ipv6_addr_ subnet, void *elem) { (void)srv; (void)subnet; (void)elem; return DHCP_ERR_RPC_UNAVAIL_; }
static WINAPI DWORD tt_DhcpCreateSubnetV6(LPWSTR srv, dhcp_ipv6_addr_ subnet, void *info) { (void)srv; (void)subnet; (void)info; return DHCP_ERR_RPC_UNAVAIL_; }
static WINAPI DWORD tt_DhcpDeleteSubnetV6(LPWSTR srv, dhcp_ipv6_addr_ subnet, DWORD force) { (void)srv; (void)subnet; (void)force; return DHCP_ERR_RPC_UNAVAIL_; }
static WINAPI DWORD tt_DhcpEnumSubnetClientsV6(LPWSTR srv, dhcp_ipv6_addr_ subnet, void *resume, DWORD pref_max, void **out, DWORD *read, DWORD *total)
{
    (void)srv; (void)subnet; (void)resume; (void)pref_max;
    zero_ptr(out); zero_u32(read); zero_u32(total);
    return DHCP_ERR_RPC_UNAVAIL_;
}
static WINAPI DWORD tt_DhcpEnumSubnetElementsV6(LPWSTR srv, dhcp_ipv6_addr_ subnet, DWORD elem_type, void *resume, DWORD pref_max, void **out, DWORD *read, DWORD *total)
{
    (void)srv; (void)subnet; (void)elem_type; (void)resume; (void)pref_max;
    zero_ptr(out); zero_u32(read); zero_u32(total);
    return DHCP_ERR_RPC_UNAVAIL_;
}
static WINAPI DWORD tt_DhcpGetSubnetInfoV6(LPWSTR srv, dhcp_ipv6_addr_ subnet, void **info)
{
    (void)srv; (void)subnet;
    zero_ptr(info);
    return DHCP_ERR_RPC_UNAVAIL_;
}
static WINAPI DWORD tt_DhcpRemoveSubnetElementV6(LPWSTR srv, dhcp_ipv6_addr_ subnet, void *elem, DWORD force) { (void)srv; (void)subnet; (void)elem; (void)force; return DHCP_ERR_RPC_UNAVAIL_; }
static WINAPI DWORD tt_DhcpSetSubnetInfoV6(LPWSTR srv, dhcp_ipv6_addr_ subnet, void *info) { (void)srv; (void)subnet; (void)info; return DHCP_ERR_RPC_UNAVAIL_; }
static WINAPI DWORD tt_DhcpV6GetFreeIPAddress(LPWSTR srv, dhcp_ipv6_addr_ scope_id, dhcp_ipv6_addr_ start_ip, dhcp_ipv6_addr_ end_ip, DWORD num_req, void **out_list)
{
    (void)srv; (void)scope_id; (void)start_ip; (void)end_ip; (void)num_req;
    zero_ptr(out_list);
    return DHCP_ERR_RPC_UNAVAIL_;
}
static WINAPI DWORD tt_DhcpV6GetStatelessStoreParams(LPWSTR srv, BOOL srv_lvl, dhcp_ipv6_addr_ subnet, void **params)
{
    (void)srv; (void)srv_lvl; (void)subnet;
    zero_ptr(params);
    return DHCP_ERR_RPC_UNAVAIL_;
}
static WINAPI DWORD tt_DhcpV6SetStatelessStoreParams(LPWSTR srv, BOOL srv_lvl, dhcp_ipv6_addr_ subnet, DWORD fields, void *params)
{
    (void)srv; (void)srv_lvl; (void)subnet; (void)fields; (void)params;
    return DHCP_ERR_RPC_UNAVAIL_;
}

/* 1-arg (@4) */
DHCP_FN1(DhcpAddSecurityGroup)

/* 2-arg (@8) */
DHCP_FN2(DhcpCreateClientInfo)
DHCP_FN2(DhcpCreateClientInfoV4)
DHCP_FN2(DhcpCreateClientInfoVQ)
DHCP_FN2(DhcpDeleteClientInfo)
DHCP_FN2(DhcpDeleteClientInfoV6)
DHCP_FN2(DhcpDeleteFilterV4)
DHCP_FN2(DhcpDeleteMClientInfo)
DHCP_FN2(DhcpDeleteSuperScopeV4)
DHCP_FN2(DhcpGetFilterV4)
DHCP_FN2(DhcpGetMCastMibInfo)
DHCP_FN2(DhcpGetMibInfo)
DHCP_FN2(DhcpGetMibInfoV5)
DHCP_FN2(DhcpGetMibInfoV6)
DHCP_FN2(DhcpGetMibInfoVQ)
DHCP_FN2(DhcpGetServerSpecificStrings)
DHCP_FN2(DhcpGetSuperScopeInfoV4)
DHCP_FN2(DhcpRemoveOption)
DHCP_FN2(DhcpServerBackupDatabase)
DHCP_FN2(DhcpServerGetConfig)
DHCP_FN2(DhcpServerGetConfigV4)
DHCP_FN2(DhcpServerGetConfigVQ)
DHCP_FN2(DhcpServerRedoAuthorization)
DHCP_FN2(DhcpServerRestoreDatabase)
DHCP_FN2(DhcpSetClientInfo)
DHCP_FN2(DhcpSetClientInfoV4)
DHCP_FN2(DhcpSetClientInfoV6)
DHCP_FN2(DhcpSetClientInfoVQ)
DHCP_FN2(DhcpSetFilterV4)
DHCP_FN2(DhcpV4CreateClientInfo)
DHCP_FN2(DhcpV4CreateClientInfoEx)
DHCP_FN2(DhcpV4CreatePolicy)
DHCP_FN2(DhcpV4CreatePolicyEx)
DHCP_FN2(DhcpV4FailoverAddScopeToRelationship)
DHCP_FN2(DhcpV4FailoverCreateRelationship)
DHCP_FN2(DhcpV4FailoverDeleteRelationship)
DHCP_FN2(DhcpV4FailoverDeleteScopeFromRelationship)
DHCP_FN2(DhcpV4FailoverTriggerAddrAllocation)
DHCP_FN2(DhcpV6CreateClientInfo)
DHCP_FN2(DhcpV6GetStatelessStatistics)

/* 3-arg (@12) */
DHCP_FN3(DhcpAddFilterV4)
DHCP_FN3(DhcpAddMScopeElement)
DHCP_FN3(DhcpAddSubnetElement)
DHCP_FN3(DhcpAddSubnetElementV4)
DHCP_FN3(DhcpAddSubnetElementV5)
DHCP_FN3(DhcpCreateClass)
DHCP_FN3(DhcpCreateClassV6)
DHCP_FN3(DhcpCreateOption)
DHCP_FN3(DhcpCreateSubnet)
DHCP_FN3(DhcpCreateSubnetVQ)
DHCP_FN3(DhcpDeleteClass)
DHCP_FN3(DhcpDeleteClassV6)
DHCP_FN3(DhcpDeleteMScope)
DHCP_FN3(DhcpDeleteSubnet)
DHCP_FN3(DhcpGetAllOptions)
DHCP_FN3(DhcpGetAllOptionsV6)
DHCP_FN3(DhcpGetClientInfo)
DHCP_FN3(DhcpGetClientInfoV4)
DHCP_FN3(DhcpGetClientInfoV6)
DHCP_FN3(DhcpGetClientInfoVQ)
DHCP_FN3(DhcpGetMScopeInfo)
DHCP_FN3(DhcpGetOptionInfo)
DHCP_FN3(DhcpGetServerBindingInfo)
DHCP_FN3(DhcpGetServerBindingInfoV6)
DHCP_FN3(DhcpGetSubnetDelayOffer)
DHCP_FN3(DhcpGetSubnetInfo)
DHCP_FN3(DhcpGetSubnetInfoVQ)
DHCP_FN3(DhcpModifyClass)
DHCP_FN3(DhcpModifyClassV6)
DHCP_FN3(DhcpRemoveOptionValue)
DHCP_FN3(DhcpServerGetConfigV6)
DHCP_FN3(DhcpServerSetConfig)
DHCP_FN3(DhcpServerSetConfigV4)
DHCP_FN3(DhcpServerSetConfigVQ)
DHCP_FN3(DhcpSetOptionInfo)
DHCP_FN3(DhcpSetOptionValues)
DHCP_FN3(DhcpSetServerBindingInfo)
DHCP_FN3(DhcpSetServerBindingInfoV6)
DHCP_FN3(DhcpSetSubnetDelayOffer)
DHCP_FN3(DhcpSetSubnetInfo)
DHCP_FN3(DhcpSetSubnetInfoVQ)
DHCP_FN3(DhcpV4FailoverGetAddressStatus)
DHCP_FN3(DhcpV4FailoverGetClientInfo)
DHCP_FN3(DhcpV4FailoverGetRelationship)
DHCP_FN3(DhcpV4FailoverGetScopeRelationship)
DHCP_FN3(DhcpV4FailoverGetScopeStatistics)
DHCP_FN3(DhcpV4FailoverGetSystemTime)
DHCP_FN3(DhcpV4FailoverSetRelationship)
DHCP_FN3(DhcpV4GetClientInfo)
DHCP_FN3(DhcpV4GetClientInfoEx)

/* 4-arg (@16) */
DHCP_FN4(DhcpGetAllOptionValues)
DHCP_FN4(DhcpGetAllOptionValuesV6)
DHCP_FN4(DhcpGetClassInfo)
DHCP_FN4(DhcpGetClientOptions)
DHCP_FN4(DhcpGetOptionValue)
DHCP_FN4(DhcpRemoveMScopeElement)
DHCP_FN4(DhcpRemoveSubnetElement)
DHCP_FN4(DhcpRemoveSubnetElementV4)
DHCP_FN4(DhcpRemoveSubnetElementV5)
DHCP_FN4(DhcpScanDatabase)
DHCP_FN4(DhcpScanMDatabase)
DHCP_FN4(DhcpServerQueryAttribute)
DHCP_FN4(DhcpServerSetConfigV6)
DHCP_FN4(DhcpServerSetDnsRegCredentials)
DHCP_FN4(DhcpServerSetDnsRegCredentialsV5)
DHCP_FN4(DhcpSetMScopeInfo)
DHCP_FN4(DhcpSetOptionValue)
DHCP_FN4(DhcpSetSuperScopeV4)
DHCP_FN4(DhcpV4AddPolicyRange)
DHCP_FN4(DhcpV4DeletePolicy)
DHCP_FN4(DhcpV4GetAllOptionValues)
DHCP_FN4(DhcpV4QueryPolicyEnforcement)
DHCP_FN4(DhcpV4RemovePolicyRange)
DHCP_FN4(DhcpV4SetPolicyEnforcement)

/* 5-arg (@20) */
DHCP_FN5(DhcpAddServer)
DHCP_FN5(DhcpDeleteServer)
DHCP_FN5(DhcpEnumServers)
DHCP_FN5(DhcpRemoveOptionV5)
DHCP_FN5(DhcpRemoveOptionV6)
DHCP_FN5(DhcpServerQueryAttributes)
DHCP_FN5(DhcpServerQueryDnsRegCredentials)
DHCP_FN5(DhcpV4GetPolicy)
DHCP_FN5(DhcpV4GetPolicyEx)

/* 6-arg (@24) */
DHCP_FN6(DhcpAuditLogGetParams)
DHCP_FN6(DhcpAuditLogSetParams)
DHCP_FN6(DhcpCreateOptionV5)
DHCP_FN6(DhcpCreateOptionV6)
DHCP_FN6(DhcpEnumMScopes)
DHCP_FN6(DhcpEnumOptions)
DHCP_FN6(DhcpEnumSubnets)
DHCP_FN6(DhcpEnumSubnetsV6)
DHCP_FN6(DhcpGetOptionInfoV5)
DHCP_FN6(DhcpGetOptionInfoV6)
DHCP_FN6(DhcpRemoveOptionValueV5)
DHCP_FN6(DhcpRemoveOptionValueV6)
DHCP_FN6(DhcpSetOptionInfoV5)
DHCP_FN6(DhcpSetOptionInfoV6)
DHCP_FN6(DhcpSetOptionValuesV5)
DHCP_FN6(DhcpV4FailoverEnumRelationship)
DHCP_FN6(DhcpV4GetFreeIPAddress)
DHCP_FN6(DhcpV4RemoveOptionValue)
DHCP_FN6(DhcpV4SetOptionValues)
DHCP_FN6(DhcpV4SetPolicy)
DHCP_FN6(DhcpV4SetPolicyEx)

/* 7-arg (@28) */
DHCP_FN7(DhcpEnumClasses)
DHCP_FN7(DhcpEnumClassesV6)
DHCP_FN7(DhcpEnumFilterV4)
DHCP_FN7(DhcpEnumMScopeClients)
DHCP_FN7(DhcpEnumOptionValues)
DHCP_FN7(DhcpEnumSubnetClients)
DHCP_FN7(DhcpEnumSubnetClientsFilterStatusInfo)
DHCP_FN7(DhcpEnumSubnetClientsV4)
DHCP_FN7(DhcpEnumSubnetClientsV5)
DHCP_FN7(DhcpEnumSubnetClientsVQ)
DHCP_FN7(DhcpGetOptionValueV5)
DHCP_FN7(DhcpGetOptionValueV6)
DHCP_FN7(DhcpSetOptionValueV5)
DHCP_FN7(DhcpSetOptionValueV6)
DHCP_FN7(DhcpV4EnumSubnetClients)
DHCP_FN7(DhcpV4EnumSubnetClientsEx)
DHCP_FN7(DhcpV4EnumSubnetReservations)
DHCP_FN7(DhcpV4GetOptionValue)
DHCP_FN7(DhcpV4SetOptionValue)

/* 8-arg (@32) */
DHCP_FN8(DhcpEnumMScopeElements)
DHCP_FN8(DhcpEnumSubnetElements)
DHCP_FN8(DhcpEnumSubnetElementsV4)
DHCP_FN8(DhcpEnumSubnetElementsV5)
DHCP_FN8(DhcpV4EnumPolicies)
DHCP_FN8(DhcpV4EnumPoliciesEx)

/* 9-arg (@36) */
DHCP_FN9(DhcpEnumOptionsV5)
DHCP_FN9(DhcpEnumOptionsV6)

/* 10-arg (@40) */
DHCP_FN10(DhcpEnumOptionValuesV5)
DHCP_FN10(DhcpEnumOptionValuesV6)

#undef DHCP_FN1
#undef DHCP_FN2
#undef DHCP_FN3
#undef DHCP_FN4
#undef DHCP_FN5
#undef DHCP_FN6
#undef DHCP_FN7
#undef DHCP_FN8
#undef DHCP_FN9
#undef DHCP_FN10

} /* namespace */

TT_EXPORTS("dhcpsapi", dhcpsapi_dll,
    TT_X(DhcpAddFilterV4),
    TT_X(DhcpAddMScopeElement),
    TT_X(DhcpAddSecurityGroup),
    TT_X(DhcpAddServer),
    TT_X(DhcpAddSubnetElement),
    TT_X(DhcpAddSubnetElementV4),
    TT_X(DhcpAddSubnetElementV5),
    TT_X(DhcpAddSubnetElementV6),
    TT_X(DhcpAuditLogGetParams),
    TT_X(DhcpAuditLogSetParams),
    TT_X(DhcpCreateClass),
    TT_X(DhcpCreateClassV6),
    TT_X(DhcpCreateClientInfo),
    TT_X(DhcpCreateClientInfoV4),
    TT_X(DhcpCreateClientInfoVQ),
    TT_X(DhcpCreateOption),
    TT_X(DhcpCreateOptionV5),
    TT_X(DhcpCreateOptionV6),
    TT_X(DhcpCreateSubnet),
    TT_X(DhcpCreateSubnetV6),
    TT_X(DhcpCreateSubnetVQ),
    TT_X(DhcpDeleteClass),
    TT_X(DhcpDeleteClassV6),
    TT_X(DhcpDeleteClientInfo),
    TT_X(DhcpDeleteClientInfoV6),
    TT_X(DhcpDeleteFilterV4),
    TT_X(DhcpDeleteMClientInfo),
    TT_X(DhcpDeleteMScope),
    TT_X(DhcpDeleteServer),
    TT_X(DhcpDeleteSubnet),
    TT_X(DhcpDeleteSubnetV6),
    TT_X(DhcpDeleteSuperScopeV4),
    TT_X(DhcpDsCleanup),
    TT_X(DhcpDsClearHostServerEntries),
    TT_X(DhcpDsInit),
    TT_X(DhcpEnumClasses),
    TT_X(DhcpEnumClassesV6),
    TT_X(DhcpEnumFilterV4),
    TT_X(DhcpEnumMScopeClients),
    TT_X(DhcpEnumMScopeElements),
    TT_X(DhcpEnumMScopes),
    TT_X(DhcpEnumOptionValues),
    TT_X(DhcpEnumOptionValuesV5),
    TT_X(DhcpEnumOptionValuesV6),
    TT_X(DhcpEnumOptions),
    TT_X(DhcpEnumOptionsV5),
    TT_X(DhcpEnumOptionsV6),
    TT_X(DhcpEnumServers),
    TT_X(DhcpEnumSubnetClients),
    TT_X(DhcpEnumSubnetClientsFilterStatusInfo),
    TT_X(DhcpEnumSubnetClientsV4),
    TT_X(DhcpEnumSubnetClientsV5),
    TT_X(DhcpEnumSubnetClientsV6),
    TT_X(DhcpEnumSubnetClientsVQ),
    TT_X(DhcpEnumSubnetElements),
    TT_X(DhcpEnumSubnetElementsV4),
    TT_X(DhcpEnumSubnetElementsV5),
    TT_X(DhcpEnumSubnetElementsV6),
    TT_X(DhcpEnumSubnets),
    TT_X(DhcpEnumSubnetsV6),
    TT_X(DhcpGetAllOptionValues),
    TT_X(DhcpGetAllOptionValuesV6),
    TT_X(DhcpGetAllOptions),
    TT_X(DhcpGetAllOptionsV6),
    TT_X(DhcpGetClassInfo),
    TT_X(DhcpGetClientInfo),
    TT_X(DhcpGetClientInfoV4),
    TT_X(DhcpGetClientInfoV6),
    TT_X(DhcpGetClientInfoVQ),
    TT_X(DhcpGetClientOptions),
    TT_X(DhcpGetFilterV4),
    TT_X(DhcpGetMCastMibInfo),
    TT_X(DhcpGetMScopeInfo),
    TT_X(DhcpGetMibInfo),
    TT_X(DhcpGetMibInfoV5),
    TT_X(DhcpGetMibInfoV6),
    TT_X(DhcpGetMibInfoVQ),
    TT_X(DhcpGetOptionInfo),
    TT_X(DhcpGetOptionInfoV5),
    TT_X(DhcpGetOptionInfoV6),
    TT_X(DhcpGetOptionValue),
    TT_X(DhcpGetOptionValueV5),
    TT_X(DhcpGetOptionValueV6),
    TT_X(DhcpGetServerBindingInfo),
    TT_X(DhcpGetServerBindingInfoV6),
    TT_X(DhcpGetServerSpecificStrings),
    TT_X(DhcpGetSubnetDelayOffer),
    TT_X(DhcpGetSubnetInfo),
    TT_X(DhcpGetSubnetInfoV6),
    TT_X(DhcpGetSubnetInfoVQ),
    TT_X(DhcpGetSuperScopeInfoV4),
    TT_X(DhcpGetThreadOptions),
    TT_X(DhcpGetVersion),
    TT_X(DhcpHlprAddV4PolicyCondition),
    TT_X(DhcpHlprAddV4PolicyExpr),
    TT_X(DhcpHlprAddV4PolicyRange),
    TT_X(DhcpHlprCreateV4Policy),
    TT_X(DhcpHlprCreateV4PolicyEx),
    TT_X(DhcpHlprFindV4DhcpProperty),
    TT_X(DhcpHlprFreeV4DhcpProperty),
    TT_X(DhcpHlprFreeV4DhcpPropertyArray),
    TT_X(DhcpHlprFreeV4Policy),
    TT_X(DhcpHlprFreeV4PolicyArray),
    TT_X(DhcpHlprFreeV4PolicyEx),
    TT_X(DhcpHlprFreeV4PolicyExArray),
    TT_X(DhcpHlprIsV4PolicySingleUC),
    TT_X(DhcpHlprIsV4PolicyValid),
    TT_X(DhcpHlprIsV4PolicyWellFormed),
    TT_X(DhcpHlprModifyV4PolicyExpr),
    TT_X(DhcpHlprResetV4PolicyExpr),
    TT_X(DhcpModifyClass),
    TT_X(DhcpModifyClassV6),
    TT_X(DhcpRemoveMScopeElement),
    TT_X(DhcpRemoveOption),
    TT_X(DhcpRemoveOptionV5),
    TT_X(DhcpRemoveOptionV6),
    TT_X(DhcpRemoveOptionValue),
    TT_X(DhcpRemoveOptionValueV5),
    TT_X(DhcpRemoveOptionValueV6),
    TT_X(DhcpRemoveSubnetElement),
    TT_X(DhcpRemoveSubnetElementV4),
    TT_X(DhcpRemoveSubnetElementV5),
    TT_X(DhcpRemoveSubnetElementV6),
    TT_X(DhcpRpcFreeMemory),
    TT_X(DhcpScanDatabase),
    TT_X(DhcpScanMDatabase),
    TT_X(DhcpServerAuditlogParamsFree),
    TT_X(DhcpServerBackupDatabase),
    TT_X(DhcpServerGetConfig),
    TT_X(DhcpServerGetConfigV4),
    TT_X(DhcpServerGetConfigV6),
    TT_X(DhcpServerGetConfigVQ),
    TT_X(DhcpServerQueryAttribute),
    TT_X(DhcpServerQueryAttributes),
    TT_X(DhcpServerQueryDnsRegCredentials),
    TT_X(DhcpServerRedoAuthorization),
    TT_X(DhcpServerRestoreDatabase),
    TT_X(DhcpServerSetConfig),
    TT_X(DhcpServerSetConfigV4),
    TT_X(DhcpServerSetConfigV6),
    TT_X(DhcpServerSetConfigVQ),
    TT_X(DhcpServerSetDnsRegCredentials),
    TT_X(DhcpServerSetDnsRegCredentialsV5),
    TT_X(DhcpSetClientInfo),
    TT_X(DhcpSetClientInfoV4),
    TT_X(DhcpSetClientInfoV6),
    TT_X(DhcpSetClientInfoVQ),
    TT_X(DhcpSetFilterV4),
    TT_X(DhcpSetMScopeInfo),
    TT_X(DhcpSetOptionInfo),
    TT_X(DhcpSetOptionInfoV5),
    TT_X(DhcpSetOptionInfoV6),
    TT_X(DhcpSetOptionValue),
    TT_X(DhcpSetOptionValueV5),
    TT_X(DhcpSetOptionValueV6),
    TT_X(DhcpSetOptionValues),
    TT_X(DhcpSetOptionValuesV5),
    TT_X(DhcpSetServerBindingInfo),
    TT_X(DhcpSetServerBindingInfoV6),
    TT_X(DhcpSetSubnetDelayOffer),
    TT_X(DhcpSetSubnetInfo),
    TT_X(DhcpSetSubnetInfoV6),
    TT_X(DhcpSetSubnetInfoVQ),
    TT_X(DhcpSetSuperScopeV4),
    TT_X(DhcpSetThreadOptions),
    TT_X(DhcpV4AddPolicyRange),
    TT_X(DhcpV4CreateClientInfo),
    TT_X(DhcpV4CreateClientInfoEx),
    TT_X(DhcpV4CreatePolicy),
    TT_X(DhcpV4CreatePolicyEx),
    TT_X(DhcpV4DeletePolicy),
    TT_X(DhcpV4EnumPolicies),
    TT_X(DhcpV4EnumPoliciesEx),
    TT_X(DhcpV4EnumSubnetClients),
    TT_X(DhcpV4EnumSubnetClientsEx),
    TT_X(DhcpV4EnumSubnetReservations),
    TT_X(DhcpV4FailoverAddScopeToRelationship),
    TT_X(DhcpV4FailoverCreateRelationship),
    TT_X(DhcpV4FailoverDeleteRelationship),
    TT_X(DhcpV4FailoverDeleteScopeFromRelationship),
    TT_X(DhcpV4FailoverEnumRelationship),
    TT_X(DhcpV4FailoverGetAddressStatus),
    TT_X(DhcpV4FailoverGetClientInfo),
    TT_X(DhcpV4FailoverGetRelationship),
    TT_X(DhcpV4FailoverGetScopeRelationship),
    TT_X(DhcpV4FailoverGetScopeStatistics),
    TT_X(DhcpV4FailoverGetSystemTime),
    TT_X(DhcpV4FailoverSetRelationship),
    TT_X(DhcpV4FailoverTriggerAddrAllocation),
    TT_X(DhcpV4GetAllOptionValues),
    TT_X(DhcpV4GetClientInfo),
    TT_X(DhcpV4GetClientInfoEx),
    TT_X(DhcpV4GetFreeIPAddress),
    TT_X(DhcpV4GetOptionValue),
    TT_X(DhcpV4GetPolicy),
    TT_X(DhcpV4GetPolicyEx),
    TT_X(DhcpV4QueryPolicyEnforcement),
    TT_X(DhcpV4RemoveOptionValue),
    TT_X(DhcpV4RemovePolicyRange),
    TT_X(DhcpV4SetOptionValue),
    TT_X(DhcpV4SetOptionValues),
    TT_X(DhcpV4SetPolicy),
    TT_X(DhcpV4SetPolicyEnforcement),
    TT_X(DhcpV4SetPolicyEx),
    TT_X(DhcpV6CreateClientInfo),
    TT_X(DhcpV6GetFreeIPAddress),
    TT_X(DhcpV6GetStatelessStatistics),
    TT_X(DhcpV6GetStatelessStoreParams),
    TT_X(DhcpV6SetStatelessStoreParams))
