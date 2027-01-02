/*
 * Windows Firewall & UPnP NAT COM API (hnetcfg.dll): INetFwMgr, INetFwPolicy2, INetFwRules,
 * INetFwRule/2/3, INetFwAuthorizedApplication(s), INetFwOpenPort(s), INetFwService(s),
 * INetFwIcmpSettings, INetFwRemoteAdminSettings, INetFwServiceRestriction, INetFwProduct(s),
 * and IUPnPNAT / IStaticPortMappingCollection / IStaticPortMapping / INATEventManager.
 *
 * Firewall state and rules live strictly inside the Titania prefix registry under
 * HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy (plus in-process
 * caches) and NEVER touch the Linux host firewall (iptables/nftables). IUPnPNAT cleanly reports no
 * UPnP IGD gateway (NULL port-mapping collection with S_OK, matching Windows when UPnP is absent).
 */
#include "titania.h"
#include "com.h"
#include "oleauto.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/poke_rollback.h"
#include "util/com_publish.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_slots.h"
#include "util/disp_table.h"
#include "util/oleaut_decl.h"
#include "util/random.h"
#include "util/reg_list.h"
#include "util/ssdp_upnp.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <atomic>
#include <memory>
#include <new>
#include <string>
#include <vector>

#define CLASS_E_CLASSNOTAVAILABLE ((HRESULT)0x80040111)
#define DISP_E_UNKNOWNINTERFACE   ((HRESULT)0x80020001)
#define DISPID_UNKNOWN            ((DISPID)-1)
#define HRESULT_WIN32_(e)         ((HRESULT)(0x80070000u | ((DWORD)(e) & 0xFFFFu)))
#define HR_FILE_NOT_FOUND         HRESULT_WIN32_(2)
/* Nothing here blocks traffic, so no call may say that it does: what would block is refused with this (docs/UNSUPPORTED.md).
 * Block rules that an earlier version stored can still be read, changed in other ways and removed. */
#define HR_NOT_SUPPORTED          HRESULT_WIN32_(50)

namespace hnetcfg {

using tt::IUnknown;
using tt::StackGuid;

/* ---- CLSIDs (netfw.idl / natupnp.idl) ---- */
TT_GUID(CLSID_NetFwMgr,                   0x304ce942, 0x6e39, 0x40d8, 0x94, 0x3a, 0xb9, 0x13, 0xc4, 0x0c, 0x9c, 0xd4);
TT_GUID(CLSID_NetFwPolicy2,               0xe2b3c97f, 0x6ae1, 0x41ac, 0x81, 0x7a, 0xf6, 0xf9, 0x21, 0x66, 0xd7, 0xdd);
TT_GUID(CLSID_NetFwRule,                  0x2c5bc43e, 0x3369, 0x4c33, 0xab, 0x0c, 0xbe, 0x94, 0x69, 0x67, 0x7a, 0xf4);
TT_GUID(CLSID_NetFwAuthorizedApplication, 0xec9846b3, 0x2762, 0x4a6b, 0xa2, 0x14, 0x6a, 0xcb, 0x60, 0x34, 0x62, 0xd2);
TT_GUID(CLSID_NetFwOpenPort,              0x0ca545c6, 0x37ad, 0x4a6c, 0xbf, 0x92, 0x9f, 0x76, 0x10, 0x06, 0x7e, 0xf5);
TT_GUID(CLSID_NetFwProduct,               0x9d745ed8, 0xc514, 0x4d1d, 0xbf, 0x42, 0x75, 0x1f, 0xed, 0x2d, 0x5a, 0xc7);
TT_GUID(CLSID_NetFwProducts,              0xcc19079b, 0x8272, 0x4d73, 0xbb, 0x70, 0xcd, 0xb5, 0x33, 0x52, 0x7b, 0x61);
TT_GUID(CLSID_UPnPNAT,                    0xae1e00aa, 0x3fd5, 0x403c, 0x8a, 0x27, 0x2b, 0xbd, 0xc3, 0x0c, 0xd0, 0xe1);

/* ---- IIDs ---- */
TT_GUID(IID_NULL_fw,                      0x00000000, 0x0000, 0x0000, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00);
TT_GUID(IID_IDispatch_fw,                 0x00020400, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumVARIANT_fw,              0x00020404, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

TT_GUID(IID_INetFwIcmpSettings,           0xa6207b2e, 0x7cdd, 0x426a, 0x95, 0x1e, 0x5e, 0x1c, 0xbc, 0x5a, 0xfe, 0xad);
TT_GUID(IID_INetFwOpenPort,               0xe0483ba0, 0x47ff, 0x4d9c, 0xa6, 0xd6, 0x77, 0x41, 0xd0, 0xb1, 0x95, 0xf7);
TT_GUID(IID_INetFwOpenPorts,              0xc0e9d7fa, 0xe07e, 0x430a, 0xb1, 0x9a, 0x09, 0x0c, 0xe8, 0x2d, 0x92, 0xe2);
TT_GUID(IID_INetFwService,                0x79fd57c8, 0x908e, 0x4a36, 0x98, 0x88, 0xd5, 0xb3, 0xf0, 0xa4, 0x44, 0xcf);
TT_GUID(IID_INetFwServices,               0x79649bb4, 0x903e, 0x421b, 0x94, 0xc9, 0x79, 0x84, 0x8e, 0x79, 0xf6, 0xee);
TT_GUID(IID_INetFwAuthorizedApplication,  0xb5e64ffa, 0xc2c5, 0x444e, 0xa3, 0x01, 0xfb, 0x5e, 0x00, 0x01, 0x80, 0x50);
TT_GUID(IID_INetFwRemoteAdminSettings,    0xd4becddf, 0x6f73, 0x4a83, 0xb8, 0x32, 0x9c, 0x66, 0x87, 0x4c, 0xd2, 0x0e);
TT_GUID(IID_INetFwAuthorizedApplications, 0x644efd52, 0xccf9, 0x486c, 0x97, 0xa2, 0x39, 0xf3, 0x52, 0x57, 0x0b, 0x30);
TT_GUID(IID_INetFwRule,                   0xaf230d27, 0xbaba, 0x4e42, 0xac, 0xed, 0xf5, 0x24, 0xf2, 0x2c, 0xfc, 0xe2);
TT_GUID(IID_INetFwRule2,                  0x9c27c8da, 0x189b, 0x4dde, 0x89, 0xf7, 0x8b, 0x39, 0xa3, 0x16, 0x78, 0x2c);
TT_GUID(IID_INetFwRule3,                  0xb21563ff, 0xd696, 0x4222, 0xab, 0x46, 0x4e, 0x89, 0xb7, 0x3a, 0xb3, 0x4a);
TT_GUID(IID_INetFwRules,                  0x9c4c6277, 0x5027, 0x441e, 0xaf, 0xae, 0xca, 0x1f, 0x54, 0x2d, 0xa0, 0x09);
TT_GUID(IID_INetFwServiceRestriction,     0x8267bbe3, 0xf890, 0x491c, 0xb7, 0xb6, 0x2d, 0xb1, 0xef, 0x0e, 0x5d, 0x2b);
TT_GUID(IID_INetFwProfile,                0x174a0dda, 0xe9f9, 0x449d, 0x99, 0x3b, 0x21, 0xab, 0x66, 0x7c, 0xa4, 0x56);
TT_GUID(IID_INetFwPolicy,                 0xd46d2478, 0x9ac9, 0x4008, 0x9d, 0xc7, 0x55, 0x63, 0xce, 0x55, 0x36, 0xcc);
TT_GUID(IID_INetFwPolicy2,                0x98325047, 0xc671, 0x4174, 0x8d, 0x81, 0xde, 0xfc, 0xd3, 0xf0, 0x31, 0x86);
TT_GUID(IID_INetFwMgr,                    0xf7898af5, 0xcac4, 0x4632, 0xa2, 0xec, 0xda, 0x06, 0xe5, 0x11, 0x1a, 0xf2);
TT_GUID(IID_INetFwProduct,                0x71881699, 0x18f4, 0x458b, 0xb8, 0x92, 0x3f, 0xfc, 0xe5, 0xe0, 0x7f, 0x75);
TT_GUID(IID_INetFwProducts,               0x39eb36e0, 0x2097, 0x40bd, 0x8a, 0xf2, 0x63, 0xa1, 0x3b, 0x52, 0x53, 0x62);

TT_GUID(IID_IStaticPortMapping,           0x6f10711f, 0x729b, 0x41e5, 0x93, 0xb8, 0xf2, 0x1d, 0x0f, 0x81, 0x8d, 0xf1);
TT_GUID(IID_IStaticPortMappingCollection, 0xcd1f3e77, 0x66d6, 0x4664, 0x82, 0xc7, 0x36, 0xdb, 0xb6, 0x41, 0xd0, 0xf1);
TT_GUID(IID_IDynamicPortMapping,          0x4fc80282, 0x23b6, 0x4378, 0x9a, 0x27, 0xcd, 0x8f, 0x17, 0xc9, 0x40, 0x0c);
TT_GUID(IID_IDynamicPortMappingCollection,0xb60de00f, 0x156e, 0x4e8d, 0x9e, 0xc1, 0x3a, 0x23, 0x42, 0xc1, 0x08, 0x99);
TT_GUID(IID_INATEventManager,             0x624bd588, 0x9060, 0x4109, 0xb0, 0xb0, 0x1a, 0xdb, 0xbc, 0xac, 0x32, 0xdf);
TT_GUID(IID_IUPnPNAT,                     0xb171c812, 0xcc76, 0x485a, 0x94, 0xd8, 0xb6, 0xb3, 0xa2, 0x79, 0x4e, 0x99);

/* ---- icftypes.idl enums ---- */
enum NET_FW_PROFILE_TYPE : LONG {
    NET_FW_PROFILE_DOMAIN   = 0,
    NET_FW_PROFILE_STANDARD = 1,
    NET_FW_PROFILE_CURRENT  = 2,
    NET_FW_PROFILE_TYPE_MAX = 3,
};
enum NET_FW_PROFILE_TYPE2 : LONG {
    NET_FW_PROFILE2_DOMAIN  = 0x0001,
    NET_FW_PROFILE2_PRIVATE = 0x0002,
    NET_FW_PROFILE2_PUBLIC  = 0x0004,
    NET_FW_PROFILE2_ALL     = 0x7FFFFFFF,
};
enum NET_FW_IP_VERSION : LONG {
    NET_FW_IP_VERSION_V4  = 0,
    NET_FW_IP_VERSION_V6  = 1,
    NET_FW_IP_VERSION_ANY = 2,
    NET_FW_IP_VERSION_MAX = 3,
};
enum NET_FW_SCOPE : LONG {
    NET_FW_SCOPE_ALL          = 0,
    NET_FW_SCOPE_LOCAL_SUBNET = 1,
    NET_FW_SCOPE_CUSTOM       = 2,
    NET_FW_SCOPE_MAX          = 3,
};
enum NET_FW_SERVICE_TYPE : LONG {
    NET_FW_SERVICE_FILE_AND_PRINT = 0,
    NET_FW_SERVICE_UPNP           = 1,
    NET_FW_SERVICE_REMOTE_DESKTOP = 2,
    NET_FW_SERVICE_NONE           = 3,
    NET_FW_SERVICE_TYPE_MAX       = 4,
};
enum NET_FW_IP_PROTOCOL : LONG {
    NET_FW_IP_PROTOCOL_TCP = 6,
    NET_FW_IP_PROTOCOL_UDP = 17,
    NET_FW_IP_PROTOCOL_ANY = 256,
};
enum NET_FW_RULE_DIRECTION : LONG {
    NET_FW_RULE_DIR_IN  = 1,
    NET_FW_RULE_DIR_OUT = 2,
    NET_FW_RULE_DIR_MAX = 3,
};
enum NET_FW_ACTION : LONG {
    NET_FW_ACTION_BLOCK = 0,
    NET_FW_ACTION_ALLOW = 1,
    NET_FW_ACTION_MAX   = 2,
};
enum NET_FW_MODIFY_STATE : LONG {
    NET_FW_MODIFY_STATE_OK              = 0,
    NET_FW_MODIFY_STATE_GP_OVERRIDE     = 1,
    NET_FW_MODIFY_STATE_INBOUND_BLOCKED = 2,
};

/* ---- COM interfaces (outside anonymous namespace: Titania may invoke them on app objects) ---- */
struct IEnumVARIANT : IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumVARIANT **ppEnum) = 0;
};

struct INetFwIcmpSettings : IDispatch {
    virtual HRESULT WINAPI get_AllowOutboundDestinationUnreachable(VARIANT_BOOL *allow) = 0;
    virtual HRESULT WINAPI put_AllowOutboundDestinationUnreachable(VARIANT_BOOL allow) = 0;
    virtual HRESULT WINAPI get_AllowRedirect(VARIANT_BOOL *allow) = 0;
    virtual HRESULT WINAPI put_AllowRedirect(VARIANT_BOOL allow) = 0;
    virtual HRESULT WINAPI get_AllowInboundEchoRequest(VARIANT_BOOL *allow) = 0;
    virtual HRESULT WINAPI put_AllowInboundEchoRequest(VARIANT_BOOL allow) = 0;
    virtual HRESULT WINAPI get_AllowOutboundTimeExceeded(VARIANT_BOOL *allow) = 0;
    virtual HRESULT WINAPI put_AllowOutboundTimeExceeded(VARIANT_BOOL allow) = 0;
    virtual HRESULT WINAPI get_AllowOutboundParameterProblem(VARIANT_BOOL *allow) = 0;
    virtual HRESULT WINAPI put_AllowOutboundParameterProblem(VARIANT_BOOL allow) = 0;
    virtual HRESULT WINAPI get_AllowOutboundSourceQuench(VARIANT_BOOL *allow) = 0;
    virtual HRESULT WINAPI put_AllowOutboundSourceQuench(VARIANT_BOOL allow) = 0;
    virtual HRESULT WINAPI get_AllowInboundRouterRequest(VARIANT_BOOL *allow) = 0;
    virtual HRESULT WINAPI put_AllowInboundRouterRequest(VARIANT_BOOL allow) = 0;
    virtual HRESULT WINAPI get_AllowInboundTimestampRequest(VARIANT_BOOL *allow) = 0;
    virtual HRESULT WINAPI put_AllowInboundTimestampRequest(VARIANT_BOOL allow) = 0;
    virtual HRESULT WINAPI get_AllowInboundMaskRequest(VARIANT_BOOL *allow) = 0;
    virtual HRESULT WINAPI put_AllowInboundMaskRequest(VARIANT_BOOL allow) = 0;
    virtual HRESULT WINAPI get_AllowOutboundPacketTooBig(VARIANT_BOOL *allow) = 0;
    virtual HRESULT WINAPI put_AllowOutboundPacketTooBig(VARIANT_BOOL allow) = 0;
};

struct INetFwOpenPort : IDispatch {
    virtual HRESULT WINAPI get_Name(BSTR *name) = 0;
    virtual HRESULT WINAPI put_Name(BSTR name) = 0;
    virtual HRESULT WINAPI get_IpVersion(NET_FW_IP_VERSION *ipVersion) = 0;
    virtual HRESULT WINAPI put_IpVersion(NET_FW_IP_VERSION ipVersion) = 0;
    virtual HRESULT WINAPI get_Protocol(NET_FW_IP_PROTOCOL *ipProtocol) = 0;
    virtual HRESULT WINAPI put_Protocol(NET_FW_IP_PROTOCOL ipProtocol) = 0;
    virtual HRESULT WINAPI get_Port(LONG *portNumber) = 0;
    virtual HRESULT WINAPI put_Port(LONG portNumber) = 0;
    virtual HRESULT WINAPI get_Scope(NET_FW_SCOPE *scope) = 0;
    virtual HRESULT WINAPI put_Scope(NET_FW_SCOPE scope) = 0;
    virtual HRESULT WINAPI get_RemoteAddresses(BSTR *remoteAddrs) = 0;
    virtual HRESULT WINAPI put_RemoteAddresses(BSTR remoteAddrs) = 0;
    virtual HRESULT WINAPI get_Enabled(VARIANT_BOOL *enabled) = 0;
    virtual HRESULT WINAPI put_Enabled(VARIANT_BOOL enabled) = 0;
    virtual HRESULT WINAPI get_BuiltIn(VARIANT_BOOL *builtIn) = 0;
};

struct INetFwOpenPorts : IDispatch {
    virtual HRESULT WINAPI get_Count(LONG *count) = 0;
    virtual HRESULT WINAPI Add(INetFwOpenPort *port) = 0;
    virtual HRESULT WINAPI Remove(LONG portNumber, NET_FW_IP_PROTOCOL ipProtocol) = 0;
    virtual HRESULT WINAPI Item(LONG portNumber, NET_FW_IP_PROTOCOL ipProtocol, INetFwOpenPort **openPort) = 0;
    virtual HRESULT WINAPI get__NewEnum(IUnknown **newEnum) = 0;
};

struct INetFwService : IDispatch {
    virtual HRESULT WINAPI get_Name(BSTR *name) = 0;
    virtual HRESULT WINAPI get_Type(NET_FW_SERVICE_TYPE *type) = 0;
    virtual HRESULT WINAPI get_Customized(VARIANT_BOOL *customized) = 0;
    virtual HRESULT WINAPI get_IpVersion(NET_FW_IP_VERSION *ipVersion) = 0;
    virtual HRESULT WINAPI put_IpVersion(NET_FW_IP_VERSION ipVersion) = 0;
    virtual HRESULT WINAPI get_Scope(NET_FW_SCOPE *scope) = 0;
    virtual HRESULT WINAPI put_Scope(NET_FW_SCOPE scope) = 0;
    virtual HRESULT WINAPI get_RemoteAddresses(BSTR *remoteAddrs) = 0;
    virtual HRESULT WINAPI put_RemoteAddresses(BSTR remoteAddrs) = 0;
    virtual HRESULT WINAPI get_Enabled(VARIANT_BOOL *enabled) = 0;
    virtual HRESULT WINAPI put_Enabled(VARIANT_BOOL enabled) = 0;
    virtual HRESULT WINAPI get_GloballyOpenPorts(INetFwOpenPorts **openPorts) = 0;
};

struct INetFwServices : IDispatch {
    virtual HRESULT WINAPI get_Count(LONG *count) = 0;
    virtual HRESULT WINAPI Item(NET_FW_SERVICE_TYPE svcType, INetFwService **service) = 0;
    virtual HRESULT WINAPI get__NewEnum(IUnknown **newEnum) = 0;
};

struct INetFwAuthorizedApplication : IDispatch {
    virtual HRESULT WINAPI get_Name(BSTR *name) = 0;
    virtual HRESULT WINAPI put_Name(BSTR name) = 0;
    virtual HRESULT WINAPI get_ProcessImageFileName(BSTR *imageFileName) = 0;
    virtual HRESULT WINAPI put_ProcessImageFileName(BSTR imageFileName) = 0;
    virtual HRESULT WINAPI get_IpVersion(NET_FW_IP_VERSION *ipVersion) = 0;
    virtual HRESULT WINAPI put_IpVersion(NET_FW_IP_VERSION ipVersion) = 0;
    virtual HRESULT WINAPI get_Scope(NET_FW_SCOPE *scope) = 0;
    virtual HRESULT WINAPI put_Scope(NET_FW_SCOPE scope) = 0;
    virtual HRESULT WINAPI get_RemoteAddresses(BSTR *remoteAddrs) = 0;
    virtual HRESULT WINAPI put_RemoteAddresses(BSTR remoteAddrs) = 0;
    virtual HRESULT WINAPI get_Enabled(VARIANT_BOOL *enabled) = 0;
    virtual HRESULT WINAPI put_Enabled(VARIANT_BOOL enabled) = 0;
};

struct INetFwRemoteAdminSettings : IDispatch {
    virtual HRESULT WINAPI get_IpVersion(NET_FW_IP_VERSION *ipVersion) = 0;
    virtual HRESULT WINAPI put_IpVersion(NET_FW_IP_VERSION ipVersion) = 0;
    virtual HRESULT WINAPI get_Scope(NET_FW_SCOPE *scope) = 0;
    virtual HRESULT WINAPI put_Scope(NET_FW_SCOPE scope) = 0;
    virtual HRESULT WINAPI get_RemoteAddresses(BSTR *remoteAddrs) = 0;
    virtual HRESULT WINAPI put_RemoteAddresses(BSTR remoteAddrs) = 0;
    virtual HRESULT WINAPI get_Enabled(VARIANT_BOOL *enabled) = 0;
    virtual HRESULT WINAPI put_Enabled(VARIANT_BOOL enabled) = 0;
};

struct INetFwAuthorizedApplications : IDispatch {
    virtual HRESULT WINAPI get_Count(LONG *count) = 0;
    virtual HRESULT WINAPI Add(INetFwAuthorizedApplication *app) = 0;
    virtual HRESULT WINAPI Remove(BSTR imageFileName) = 0;
    virtual HRESULT WINAPI Item(BSTR imageFileName, INetFwAuthorizedApplication **app) = 0;
    virtual HRESULT WINAPI get__NewEnum(IUnknown **newEnum) = 0;
};

struct INetFwRule : IDispatch {
    virtual HRESULT WINAPI get_Name(BSTR *name) = 0;
    virtual HRESULT WINAPI put_Name(BSTR name) = 0;
    virtual HRESULT WINAPI get_Description(BSTR *desc) = 0;
    virtual HRESULT WINAPI put_Description(BSTR desc) = 0;
    virtual HRESULT WINAPI get_ApplicationName(BSTR *imagename) = 0;
    virtual HRESULT WINAPI put_ApplicationName(BSTR imagename) = 0;
    virtual HRESULT WINAPI get_ServiceName(BSTR *service) = 0;
    virtual HRESULT WINAPI put_ServiceName(BSTR service) = 0;
    virtual HRESULT WINAPI get_Protocol(LONG *protocol) = 0;
    virtual HRESULT WINAPI put_Protocol(LONG protocol) = 0;
    virtual HRESULT WINAPI get_LocalPorts(BSTR *ports) = 0;
    virtual HRESULT WINAPI put_LocalPorts(BSTR ports) = 0;
    virtual HRESULT WINAPI get_RemotePorts(BSTR *ports) = 0;
    virtual HRESULT WINAPI put_RemotePorts(BSTR ports) = 0;
    virtual HRESULT WINAPI get_LocalAddresses(BSTR *address) = 0;
    virtual HRESULT WINAPI put_LocalAddresses(BSTR address) = 0;
    virtual HRESULT WINAPI get_RemoteAddresses(BSTR *address) = 0;
    virtual HRESULT WINAPI put_RemoteAddresses(BSTR address) = 0;
    virtual HRESULT WINAPI get_IcmpTypesAndCodes(BSTR *codes) = 0;
    virtual HRESULT WINAPI put_IcmpTypesAndCodes(BSTR codes) = 0;
    virtual HRESULT WINAPI get_Direction(NET_FW_RULE_DIRECTION *dir) = 0;
    virtual HRESULT WINAPI put_Direction(NET_FW_RULE_DIRECTION dir) = 0;
    virtual HRESULT WINAPI get_Interfaces(VARIANT *interfaces) = 0;
    virtual HRESULT WINAPI put_Interfaces(VARIANT interfaces) = 0;
    virtual HRESULT WINAPI get_InterfaceTypes(BSTR *types) = 0;
    virtual HRESULT WINAPI put_InterfaceTypes(BSTR types) = 0;
    virtual HRESULT WINAPI get_Enabled(VARIANT_BOOL *enabled) = 0;
    virtual HRESULT WINAPI put_Enabled(VARIANT_BOOL enabled) = 0;
    virtual HRESULT WINAPI get_Grouping(BSTR *context) = 0;
    virtual HRESULT WINAPI put_Grouping(BSTR context) = 0;
    virtual HRESULT WINAPI get_Profiles(LONG *profiles) = 0;
    virtual HRESULT WINAPI put_Profiles(LONG profiles) = 0;
    virtual HRESULT WINAPI get_EdgeTraversal(VARIANT_BOOL *enabled) = 0;
    virtual HRESULT WINAPI put_EdgeTraversal(VARIANT_BOOL enabled) = 0;
    virtual HRESULT WINAPI get_Action(NET_FW_ACTION *action) = 0;
    virtual HRESULT WINAPI put_Action(NET_FW_ACTION action) = 0;
};

struct INetFwRule2 : INetFwRule {
    virtual HRESULT WINAPI get_EdgeTraversalOptions(LONG *lOptions) = 0;
    virtual HRESULT WINAPI put_EdgeTraversalOptions(LONG lOptions) = 0;
};

struct INetFwRule3 : INetFwRule2 {
    virtual HRESULT WINAPI get_LocalAppPackageId(BSTR *wszPackageId) = 0;
    virtual HRESULT WINAPI put_LocalAppPackageId(BSTR wszPackageId) = 0;
    virtual HRESULT WINAPI get_LocalUserOwner(BSTR *wszUserOwner) = 0;
    virtual HRESULT WINAPI put_LocalUserOwner(BSTR wszUserOwner) = 0;
    virtual HRESULT WINAPI get_LocalUserAuthorizedList(BSTR *wszUserAuthList) = 0;
    virtual HRESULT WINAPI put_LocalUserAuthorizedList(BSTR wszUserAuthList) = 0;
    virtual HRESULT WINAPI get_RemoteUserAuthorizedList(BSTR *wszUserAuthList) = 0;
    virtual HRESULT WINAPI put_RemoteUserAuthorizedList(BSTR wszUserAuthList) = 0;
    virtual HRESULT WINAPI get_RemoteMachineAuthorizedList(BSTR *wszUserAuthList) = 0;
    virtual HRESULT WINAPI put_RemoteMachineAuthorizedList(BSTR wszUserAuthList) = 0;
    virtual HRESULT WINAPI get_SecureFlags(LONG *lOptions) = 0;
    virtual HRESULT WINAPI put_SecureFlags(LONG lOptions) = 0;
};

struct INetFwRules : IDispatch {
    virtual HRESULT WINAPI get_Count(LONG *count) = 0;
    virtual HRESULT WINAPI Add(INetFwRule *rule) = 0;
    virtual HRESULT WINAPI Remove(BSTR name) = 0;
    virtual HRESULT WINAPI Item(BSTR name, INetFwRule **rule) = 0;
    virtual HRESULT WINAPI get__NewEnum(IUnknown **newEnum) = 0;
};

struct INetFwServiceRestriction : IDispatch {
    virtual HRESULT WINAPI RestrictService(BSTR serviceName, BSTR appName, VARIANT_BOOL restrictService,
                                           VARIANT_BOOL serviceSidRestricted) = 0;
    virtual HRESULT WINAPI ServiceRestricted(BSTR serviceName, BSTR appName, VARIANT_BOOL *serviceRestricted) = 0;
    virtual HRESULT WINAPI get_Rules(INetFwRules **rules) = 0;
};

struct INetFwProfile : IDispatch {
    virtual HRESULT WINAPI get_Type(NET_FW_PROFILE_TYPE *type) = 0;
    virtual HRESULT WINAPI get_FirewallEnabled(VARIANT_BOOL *enabled) = 0;
    virtual HRESULT WINAPI put_FirewallEnabled(VARIANT_BOOL enabled) = 0;
    virtual HRESULT WINAPI get_ExceptionsNotAllowed(VARIANT_BOOL *notAllowed) = 0;
    virtual HRESULT WINAPI put_ExceptionsNotAllowed(VARIANT_BOOL notAllowed) = 0;
    virtual HRESULT WINAPI get_NotificationsDisabled(VARIANT_BOOL *disabled) = 0;
    virtual HRESULT WINAPI put_NotificationsDisabled(VARIANT_BOOL disabled) = 0;
    virtual HRESULT WINAPI get_UnicastResponsesToMulticastBroadcastDisabled(VARIANT_BOOL *disabled) = 0;
    virtual HRESULT WINAPI put_UnicastResponsesToMulticastBroadcastDisabled(VARIANT_BOOL disabled) = 0;
    virtual HRESULT WINAPI get_RemoteAdminSettings(INetFwRemoteAdminSettings **remoteAdminSettings) = 0;
    virtual HRESULT WINAPI get_IcmpSettings(INetFwIcmpSettings **icmpSettings) = 0;
    virtual HRESULT WINAPI get_GloballyOpenPorts(INetFwOpenPorts **openPorts) = 0;
    virtual HRESULT WINAPI get_Services(INetFwServices **services) = 0;
    virtual HRESULT WINAPI get_AuthorizedApplications(INetFwAuthorizedApplications **apps) = 0;
};

struct INetFwPolicy : IDispatch {
    virtual HRESULT WINAPI get_CurrentProfile(INetFwProfile **profile) = 0;
    virtual HRESULT WINAPI GetProfileByType(NET_FW_PROFILE_TYPE profileType, INetFwProfile **profile) = 0;
};

struct INetFwPolicy2 : IDispatch {
    virtual HRESULT WINAPI get_CurrentProfileTypes(LONG *profile) = 0;
    virtual HRESULT WINAPI get_FirewallEnabled(NET_FW_PROFILE_TYPE2 profileType, VARIANT_BOOL *enabled) = 0;
    virtual HRESULT WINAPI put_FirewallEnabled(NET_FW_PROFILE_TYPE2 profileType, VARIANT_BOOL enabled) = 0;
    virtual HRESULT WINAPI get_ExcludedInterfaces(NET_FW_PROFILE_TYPE2 profileType, VARIANT *interfaces) = 0;
    virtual HRESULT WINAPI put_ExcludedInterfaces(NET_FW_PROFILE_TYPE2 profileType, VARIANT interfaces) = 0;
    virtual HRESULT WINAPI get_BlockAllInboundTraffic(NET_FW_PROFILE_TYPE2 profileType, VARIANT_BOOL *block) = 0;
    virtual HRESULT WINAPI put_BlockAllInboundTraffic(NET_FW_PROFILE_TYPE2 profileType, VARIANT_BOOL block) = 0;
    virtual HRESULT WINAPI get_NotificationsDisabled(NET_FW_PROFILE_TYPE2 profileType, VARIANT_BOOL *disabled) = 0;
    virtual HRESULT WINAPI put_NotificationsDisabled(NET_FW_PROFILE_TYPE2 profileType, VARIANT_BOOL disabled) = 0;
    virtual HRESULT WINAPI get_UnicastResponsesToMulticastBroadcastDisabled(NET_FW_PROFILE_TYPE2 profileType,
                                                                            VARIANT_BOOL *disabled) = 0;
    virtual HRESULT WINAPI put_UnicastResponsesToMulticastBroadcastDisabled(NET_FW_PROFILE_TYPE2 profileType,
                                                                            VARIANT_BOOL disabled) = 0;
    virtual HRESULT WINAPI get_Rules(INetFwRules **rules) = 0;
    virtual HRESULT WINAPI get_ServiceRestriction(INetFwServiceRestriction **serviceRestriction) = 0;
    virtual HRESULT WINAPI EnableRuleGroup(LONG profileTypesBitmask, BSTR group, VARIANT_BOOL enable) = 0;
    virtual HRESULT WINAPI IsRuleGroupEnabled(LONG profileTypesBitmask, BSTR group, VARIANT_BOOL *enabled) = 0;
    virtual HRESULT WINAPI RestoreLocalFirewallDefaults() = 0;
    virtual HRESULT WINAPI get_DefaultInboundAction(NET_FW_PROFILE_TYPE2 profileType, NET_FW_ACTION *action) = 0;
    virtual HRESULT WINAPI put_DefaultInboundAction(NET_FW_PROFILE_TYPE2 profileType, NET_FW_ACTION action) = 0;
    virtual HRESULT WINAPI get_DefaultOutboundAction(NET_FW_PROFILE_TYPE2 profileType, NET_FW_ACTION *action) = 0;
    virtual HRESULT WINAPI put_DefaultOutboundAction(NET_FW_PROFILE_TYPE2 profileType, NET_FW_ACTION action) = 0;
    virtual HRESULT WINAPI get_IsRuleGroupCurrentlyEnabled(BSTR group, VARIANT_BOOL *enabled) = 0;
    virtual HRESULT WINAPI get_LocalPolicyModifyState(NET_FW_MODIFY_STATE *modifyState) = 0;
};

struct INetFwMgr : IDispatch {
    virtual HRESULT WINAPI get_LocalPolicy(INetFwPolicy **localPolicy) = 0;
    virtual HRESULT WINAPI get_CurrentProfileType(NET_FW_PROFILE_TYPE *profileType) = 0;
    virtual HRESULT WINAPI RestoreDefaults() = 0;
    virtual HRESULT WINAPI IsPortAllowed(BSTR imageFileName, NET_FW_IP_VERSION ipVersion, LONG portNumber,
                                         BSTR localAddress, NET_FW_IP_PROTOCOL ipProtocol, VARIANT *allowed,
                                         VARIANT *restricted) = 0;
    virtual HRESULT WINAPI IsIcmpTypeAllowed(NET_FW_IP_VERSION ipVersion, BSTR localAddress, BYTE type,
                                             VARIANT *allowed, VARIANT *restricted) = 0;
};

struct INetFwProduct : IDispatch {
    virtual HRESULT WINAPI get_RuleCategories(VARIANT *ruleCategories) = 0;
    virtual HRESULT WINAPI put_RuleCategories(VARIANT ruleCategories) = 0;
    virtual HRESULT WINAPI get_DisplayName(BSTR *displayName) = 0;
    virtual HRESULT WINAPI put_DisplayName(BSTR displayName) = 0;
    virtual HRESULT WINAPI get_PathToSignedProductExe(BSTR *path) = 0;
};

struct INetFwProducts : IDispatch {
    virtual HRESULT WINAPI get_Count(LONG *count) = 0;
    virtual HRESULT WINAPI Register(INetFwProduct *product, IUnknown **registration) = 0;
    virtual HRESULT WINAPI Item(LONG index, INetFwProduct **product) = 0;
    virtual HRESULT WINAPI get__NewEnum(IUnknown **newEnum) = 0;
};

/* ---- UPnP NAT interfaces (natupnp.idl) ---- */
struct IStaticPortMapping : IDispatch {
    virtual HRESULT WINAPI get_ExternalIPAddress(BSTR *value) = 0;
    virtual HRESULT WINAPI get_ExternalPort(LONG *value) = 0;
    virtual HRESULT WINAPI get_InternalPort(LONG *value) = 0;
    virtual HRESULT WINAPI get_Protocol(BSTR *value) = 0;
    virtual HRESULT WINAPI get_InternalClient(BSTR *value) = 0;
    virtual HRESULT WINAPI get_Enabled(VARIANT_BOOL *value) = 0;
    virtual HRESULT WINAPI get_Description(BSTR *value) = 0;
    virtual HRESULT WINAPI EditInternalClient(BSTR client) = 0;
    virtual HRESULT WINAPI Enable(VARIANT_BOOL enable) = 0;
    virtual HRESULT WINAPI EditDescription(BSTR description) = 0;
    virtual HRESULT WINAPI EditInternalPort(LONG port) = 0;
};

struct IStaticPortMappingCollection : IDispatch {
    virtual HRESULT WINAPI get__NewEnum(IUnknown **value) = 0;
    virtual HRESULT WINAPI get_Item(LONG port, BSTR protocol, IStaticPortMapping **mapping) = 0;
    virtual HRESULT WINAPI get_Count(LONG *value) = 0;
    virtual HRESULT WINAPI Remove(LONG port, BSTR protocol) = 0;
    virtual HRESULT WINAPI Add(LONG external, BSTR protocol, LONG internal, BSTR client,
                               VARIANT_BOOL enabled, BSTR description, IStaticPortMapping **mapping) = 0;
};

struct IDynamicPortMapping : IDispatch {
    virtual HRESULT WINAPI get_ExternalIPAddress(BSTR *value) = 0;
    virtual HRESULT WINAPI get_RemoteHost(BSTR *value) = 0;
    virtual HRESULT WINAPI get_ExternalPort(LONG *value) = 0;
    virtual HRESULT WINAPI get_Protocol(BSTR *value) = 0;
    virtual HRESULT WINAPI get_InternalPort(LONG *value) = 0;
    virtual HRESULT WINAPI get_InternalClient(BSTR *value) = 0;
    virtual HRESULT WINAPI get_Enabled(VARIANT_BOOL *value) = 0;
    virtual HRESULT WINAPI get_Description(BSTR *value) = 0;
    virtual HRESULT WINAPI get_LeaseDuration(LONG *value) = 0;
    virtual HRESULT WINAPI RenewLease(LONG desired, LONG *duration) = 0;
    virtual HRESULT WINAPI EditInternalClient(BSTR client) = 0;
    virtual HRESULT WINAPI Enable(VARIANT_BOOL enabled) = 0;
    virtual HRESULT WINAPI EditDescription(BSTR description) = 0;
    virtual HRESULT WINAPI EditInternalPort(LONG port) = 0;
};

struct IDynamicPortMappingCollection : IDispatch {
    virtual HRESULT WINAPI get__NewEnum(IUnknown **value) = 0;
    virtual HRESULT WINAPI get_Item(BSTR host, LONG port, BSTR protocol, IDynamicPortMapping **mapping) = 0;
    virtual HRESULT WINAPI get_Count(LONG *value) = 0;
    virtual HRESULT WINAPI Remove(BSTR host, LONG port, BSTR protocol) = 0;
    virtual HRESULT WINAPI Add(BSTR host, LONG port, BSTR protocol, LONG internal, BSTR client,
                               VARIANT_BOOL enabled, BSTR description, LONG duration,
                               IDynamicPortMapping **mapping) = 0;
};

struct INATEventManager : IDispatch {
    virtual HRESULT WINAPI put_ExternalIPAddressCallback(IUnknown *unk) = 0;
    virtual HRESULT WINAPI put_NumberOfEntriesCallback(IUnknown *unk) = 0;
};

struct IUPnPNAT : IDispatch {
    virtual HRESULT WINAPI get_StaticPortMappingCollection(IStaticPortMappingCollection **collection) = 0;
    virtual HRESULT WINAPI get_DynamicPortMappingCollection(IDynamicPortMappingCollection **collection) = 0;
    virtual HRESULT WINAPI get_NATEventManager(INATEventManager **manager) = 0;
};

} // namespace hnetcfg

template <> inline constexpr const GUID *tt::disp_iid<hnetcfg::INetFwRule> = &hnetcfg::IID_INetFwRule;
template <> inline constexpr const GUID *tt::disp_iid<hnetcfg::INetFwOpenPort> = &hnetcfg::IID_INetFwOpenPort;
template <> inline constexpr const GUID *tt::disp_iid<hnetcfg::INetFwAuthorizedApplication> = &hnetcfg::IID_INetFwAuthorizedApplication;
template <> inline constexpr const GUID *tt::disp_iid<hnetcfg::INetFwProduct> = &hnetcfg::IID_INetFwProduct;

using namespace hnetcfg;

namespace {

/* ---- helpers ---- */
inline VARIANT_BOOL vbool(bool b) { return b ? VARIANT_TRUE : VARIANT_FALSE; }

struct OptStr {
    bool set = false;
    std::u16string val;
    OptStr() = default;
    explicit OptStr(const char16_t *s) : set(s != nullptr), val(s ? s : u"") {}
    bool assign_bstr(BSTR b)
    {
        if (!b) { set = false; val.clear(); return true; }
        std::u16string tmp;
        if (!tt_read_guest_wstr(b, tmp)) return false;
        set = true;
        val = std::move(tmp);
        return true;
    }
    HRESULT to_bstr(BSTR *out) const
    {
        if (!tt_probe_write_obj(out)) return E_POINTER;
        *out = nullptr;
        if (!set) return S_OK;
        BSTR b = tt_alloc_bstr(val);
        if (!b) return E_OUTOFMEMORY;
        *out = b;
        return S_OK;
    }
};

/* A VARIANT owned by the firewall state. Move-only: a deep copy (VariantCopy) is always an explicit call, and
 * stored values pass capture_value_variant() first, so they hold plain values only (no interface pointers,
 * records or by-reference pointers) and copying/clearing them never runs program code. */
struct OwnedVariant {
    mutable std::atomic<uint32_t> refs{1};
    VARIANT v;
    OwnedVariant() { tt_VariantInit(&v); }
    ~OwnedVariant() { tt_VariantClear(&v); }
    OwnedVariant(const OwnedVariant &) = delete;
    OwnedVariant &operator=(const OwnedVariant &) = delete;
    OwnedVariant(OwnedVariant &&o) noexcept { v = o.v; tt_VariantInit(&o.v); }
    OwnedVariant &operator=(OwnedVariant &&o) noexcept
    {
        if (this != &o) {
            VARIANT old = v;
            v = o.v;
            tt_VariantInit(&o.v);
            tt_VariantClear(&old);
        }
        return *this;
    }
};

/* Stored firewall VARIANT properties are immutable once captured and shared between the state and its
 * snapshots: copying one under a lock is a reference count, the deep copy for the caller happens unlocked. */
struct SharedVariant {
    const OwnedVariant *p = nullptr;
    SharedVariant() = default;
    SharedVariant(std::nullptr_t) {}
    explicit SharedVariant(const OwnedVariant *raw) : p(raw) {}
    SharedVariant(const SharedVariant &o) : p(o.p) { if (p) p->refs.fetch_add(1, std::memory_order_relaxed); }
    SharedVariant(SharedVariant &&o) noexcept : p(o.p) { o.p = nullptr; }
    ~SharedVariant() { reset(); }
    SharedVariant &operator=(const SharedVariant &o)
    {
        if (p != o.p) {
            if (o.p) o.p->refs.fetch_add(1, std::memory_order_relaxed);
            reset(o.p);
        }
        return *this;
    }
    SharedVariant &operator=(SharedVariant &&o) noexcept
    {
        if (this != &o) { const OwnedVariant *n = o.p; o.p = nullptr; reset(n); }
        return *this;
    }
    void reset(const OwnedVariant *raw = nullptr)
    {
        const OwnedVariant *old = p;
        p = raw;
        if (old && old->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete old;
    }
    void swap(SharedVariant &o) noexcept { std::swap(p, o.p); }
    const OwnedVariant *operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
};

/* VARTYPEs that are plain values: copying or clearing them never calls into program code */
bool plain_scalar_vt(VARTYPE vt)
{
    switch (vt) {
    case VT_EMPTY: case VT_NULL: case VT_I2: case VT_I4: case VT_R4: case VT_R8: case VT_CY: case VT_DATE:
    case VT_BSTR: case VT_ERROR: case VT_BOOL: case VT_DECIMAL: case VT_I1: case VT_UI1: case VT_UI2: case VT_UI4:
    case VT_I8: case VT_UI8: case VT_INT: case VT_UINT:
        return true;
    default:
        return false;
    }
}

/* v (already dereferenced) holds plain values only: a scalar, or a SAFEARRAY of scalars or of VARIANTs that are
 * plain scalars themselves (Windows takes interface names / rule categories as such arrays) */
bool plain_value_variant(const VARIANT &v)
{
    if (v.vt & (VT_BYREF | VT_VECTOR)) return false;
    if (!(v.vt & VT_ARRAY)) return plain_scalar_vt(v.vt);
    VARTYPE base = v.vt & VT_TYPEMASK;
    const SAFEARRAY *sa = v.parray;
    if (!sa) return true;
    if (sa->fFeatures & (FADF_UNKNOWN | FADF_DISPATCH | FADF_RECORD | FADF_HAVEIID)) return false;
    if (base != VT_VARIANT) return base != VT_EMPTY && base != VT_NULL && plain_scalar_vt(base);
    if (sa->cbElements != sizeof(VARIANT) || !sa->cDims) return false;
    size_t n = 1;
    for (USHORT d = 0; d < sa->cDims; d++) {
        if (!tt::checked_mul(n, (size_t)sa->rgsabound[d].cElements, &n)) return false;
    }
    size_t bytes = 0;
    if (!tt::checked_mul(n, sizeof(VARIANT), &bytes)) return false;
    if (n && !sa->pvData) return false;
    const VARIANT *el = (const VARIANT *)sa->pvData;
    for (size_t i = 0; i < n; i++)
        if ((el[i].vt & (VT_BYREF | VT_ARRAY | VT_VECTOR)) || !plain_scalar_vt(el[i].vt)) return false;
    return true;
}

static void drop_owned_variant(void *p)
{
    if (!p || tt_unwind_ending) return;
    auto *o = static_cast<OwnedVariant *>(p);
    VARIANT v = o->v;
    tt_VariantInit(&o->v);
    delete o;
    tt_VariantClear(&v);
}

/* Deep-copies a VARIANT the program passed (by value or VT_BYREF, which is dereferenced so no pointer into the
 * caller's storage is kept) into an immutable stored value. Values that are not plain (interface pointers,
 * records, nested references) are refused with E_INVALIDARG. Never call with a lock held: dereferencing and
 * releasing a refused copy may run program code. */
HRESULT capture_value_variant(const VARIANT &src, SharedVariant &out)
{
    OwnedVariant *ov = new (std::nothrow) OwnedVariant();
    if (!ov) return E_OUTOFMEMORY;
    tt::UnwindUndo ov_undo(ov, drop_owned_variant);
    HRESULT hr;
    if (src.vt & VT_BYREF) {
        if (!src.byref) { ov_undo.end(); delete ov; return E_INVALIDARG; }
        hr = tt_VariantCopyInd(&ov->v, &src);
    } else {
        hr = tt_VariantCopy(&ov->v, &src);
    }
    if (hr < 0) { ov_undo.end(); drop_owned_variant(ov); return hr; }
    if (!plain_value_variant(ov->v)) { ov_undo.end(); drop_owned_variant(ov); return E_INVALIDARG; }
    if (ov->v.vt == VT_EMPTY) { ov_undo.end(); drop_owned_variant(ov); out.reset(); return S_OK; }
    ov_undo.end();
    out.reset(ov);
    return S_OK;
}

/* Writes a stored value to the program's out VARIANT (a deep copy; VT_EMPTY for none). Call unlocked. */
HRESULT variant_out(const SharedVariant &sv, VARIANT *dst)
{
    if (!tt_probe_write_obj(dst)) return E_POINTER;
    OwnedVariant *tmp = new (std::nothrow) OwnedVariant();
    if (!tmp) return E_OUTOFMEMORY;
    tt::UnwindUndo tmp_undo(tmp, drop_owned_variant);
    if (sv) {
        HRESULT hr = tt_VariantCopy(&tmp->v, &sv->v);
        if (hr < 0) {
            tmp_undo.end();
            drop_owned_variant(tmp);
            VARIANT empty;
            tt_VariantInit(&empty);
            tt_poke_copy(dst, &empty, sizeof empty);
            return hr;
        }
    }
    if (!tt_poke_copy(dst, &tmp->v, sizeof tmp->v)) {
        tmp_undo.end();
        drop_owned_variant(tmp);
        return E_POINTER;
    }
    tt_VariantInit(&tmp->v);
    tmp_undo.end();
    delete tmp;
    return S_OK;
}

bool ieq_u16(const std::u16string &a, const std::u16string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (char16_t)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (char16_t)(cb + 32);
        if (ca != cb) return false;
    }
    return true;
}

bool read_bstr_u16(BSTR b, std::u16string &out)
{
    out.clear();
    if (!b) return true;
    return tt_read_guest_wstr(b, out);
}

#define HNET_API(dll, name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "" dll, "" name); })

std::u16string normalize_image_path(const std::u16string &in)
{
    if (in.empty()) return {};
    typedef DWORD (WINAPI *gfpn_t)(const WCHAR *, DWORD, WCHAR *, WCHAR **);
    typedef DWORD (WINAPI *glpn_t)(const WCHAR *, WCHAR *, DWORD);
    auto gfpn = HNET_API("kernel32", "GetFullPathNameW", gfpn_t);
    auto glpn = HNET_API("kernel32", "GetLongPathNameW", glpn_t);
    std::u16string cur = in;
    if (gfpn) {
        DWORD need = gfpn((const WCHAR *)in.c_str(), 0, nullptr, nullptr);
        while (need > 0) {
            std::u16string tmp;
            if (!tt::try_str_reset_resize(tmp, (size_t)need)) break;
            DWORD got = gfpn((const WCHAR *)in.c_str(), need, (WCHAR *)tmp.data(), nullptr);
            if (!got) break;
            if (got < need) {
                tmp.resize(got);
                cur = std::move(tmp);
                break;
            }
            if (got == need) break;
            need = got;
        }
    }
    if (glpn && !cur.empty()) {
        DWORD need = glpn((const WCHAR *)cur.c_str(), nullptr, 0);
        while (need > 0) {
            std::u16string tmp;
            if (!tt::try_str_reset_resize(tmp, (size_t)need)) break;
            DWORD got = glpn((const WCHAR *)cur.c_str(), (WCHAR *)tmp.data(), need);
            if (!got) break;
            if (got < need) {
                tmp.resize(got);
                cur = std::move(tmp);
                break;
            }
            if (got == need) break;
            need = got;
        }
    }
    return cur;
}

std::u16string current_exe_path()
{
    typedef DWORD (WINAPI *gmfn_t)(HMODULE, WCHAR *, DWORD);
    auto gmfn = HNET_API("kernel32", "GetModuleFileNameW", gmfn_t);
    if (!gmfn) return {};
    WCHAR sbo[1024];
    DWORD n = gmfn(nullptr, sbo, (DWORD)(sizeof sbo / sizeof *sbo));
    if (!n) return {};
    if (n < sizeof sbo / sizeof *sbo) {
        std::u16string out;
        if (!tt::try_str_reset_resize(out, n)) return {};
        memcpy(&out[0], sbo, n * sizeof(WCHAR));
        return out;
    }
    size_t cap = 2048;
    for (;;) {
        std::u16string out;
        if (!tt::try_str_reset_resize(out, cap)) return {};
        DWORD got = gmfn(nullptr, (WCHAR *)out.data(), (DWORD)cap);
        if (!got) return {};
        if (got < cap) {
            out.resize(got);
            return out;
        }
        if (cap >= (size_t)UINT32_MAX / 2) return {};
        cap *= 2;
    }
}

/* names, numbers and argument names of the interfaces (netfw.h, natupnp.h) */
static constexpr tt::DispMember kINetFwRules[] = {
    TT_DISP_GET(INetFwRules, Count, 1), TT_DISP_METHOD(INetFwRules, Add, " rule", 2),
    TT_DISP_METHOD(INetFwRules, Remove, " name", 3), TT_DISP_METHOD(INetFwRules, Item, " name", 4),
    TT_DISP_GET(INetFwRules, _NewEnum, -4),
};
static constexpr tt::DispMember kINetFwServiceRestriction[] = {
    TT_DISP_METHOD(INetFwServiceRestriction, RestrictService, " serviceName appName restrictService serviceSidRestricted", 1),
    TT_DISP_METHOD(INetFwServiceRestriction, ServiceRestricted, " serviceName appName", 2),
    TT_DISP_GET(INetFwServiceRestriction, Rules, 3),
};
static constexpr tt::DispMember kINetFwPolicy2[] = {
    TT_DISP_GET(INetFwPolicy2, CurrentProfileTypes, 1),
    TT_DISP_PROP_OF(INetFwPolicy2, FirewallEnabled, " profileType", 2),
    TT_DISP_PROP_OF(INetFwPolicy2, ExcludedInterfaces, " profileType", 3),
    TT_DISP_PROP_OF(INetFwPolicy2, BlockAllInboundTraffic, " profileType", 4),
    TT_DISP_PROP_OF(INetFwPolicy2, NotificationsDisabled, " profileType", 5),
    TT_DISP_PROP_OF(INetFwPolicy2, UnicastResponsesToMulticastBroadcastDisabled, " profileType", 6),
    TT_DISP_GET(INetFwPolicy2, Rules, 7), TT_DISP_GET(INetFwPolicy2, ServiceRestriction, 8),
    TT_DISP_METHOD(INetFwPolicy2, EnableRuleGroup, " profileTypesBitmask group enable", 9),
    TT_DISP_METHOD(INetFwPolicy2, IsRuleGroupEnabled, " profileTypesBitmask group", 10),
    TT_DISP_METHOD(INetFwPolicy2, RestoreLocalFirewallDefaults, "", 11),
    TT_DISP_PROP_OF(INetFwPolicy2, DefaultInboundAction, " profileType", 12),
    TT_DISP_PROP_OF(INetFwPolicy2, DefaultOutboundAction, " profileType", 13),
    tt::disp_get<&INetFwPolicy2::get_IsRuleGroupCurrentlyEnabled>("IsRuleGroupCurrentlyEnabled group", 14),
    TT_DISP_GET(INetFwPolicy2, LocalPolicyModifyState, 15),
};
static constexpr tt::DispMember kINetFwOpenPort[] = {
    TT_DISP_PROP(INetFwOpenPort, Name, 1), TT_DISP_PROP(INetFwOpenPort, IpVersion, 2), TT_DISP_PROP(INetFwOpenPort, Protocol, 3),
    TT_DISP_PROP(INetFwOpenPort, Port, 4), TT_DISP_PROP(INetFwOpenPort, Scope, 5),
    TT_DISP_PROP(INetFwOpenPort, RemoteAddresses, 6), TT_DISP_PROP(INetFwOpenPort, Enabled, 7),
    TT_DISP_GET(INetFwOpenPort, BuiltIn, 8),
};
static constexpr tt::DispMember kINetFwOpenPorts[] = {
    TT_DISP_GET(INetFwOpenPorts, Count, 1), TT_DISP_METHOD(INetFwOpenPorts, Add, " port", 2),
    TT_DISP_METHOD(INetFwOpenPorts, Remove, " portNumber ipProtocol", 3),
    TT_DISP_METHOD(INetFwOpenPorts, Item, " portNumber ipProtocol", 4), TT_DISP_GET(INetFwOpenPorts, _NewEnum, -4),
};
static constexpr tt::DispMember kINetFwAuthorizedApplication[] = {
    TT_DISP_PROP(INetFwAuthorizedApplication, Name, 1), TT_DISP_PROP(INetFwAuthorizedApplication, ProcessImageFileName, 2),
    TT_DISP_PROP(INetFwAuthorizedApplication, IpVersion, 3), TT_DISP_PROP(INetFwAuthorizedApplication, Scope, 4),
    TT_DISP_PROP(INetFwAuthorizedApplication, RemoteAddresses, 5), TT_DISP_PROP(INetFwAuthorizedApplication, Enabled, 6),
};
static constexpr tt::DispMember kINetFwAuthorizedApplications[] = {
    TT_DISP_GET(INetFwAuthorizedApplications, Count, 1), TT_DISP_METHOD(INetFwAuthorizedApplications, Add, " app", 2),
    TT_DISP_METHOD(INetFwAuthorizedApplications, Remove, " imageFileName", 3),
    TT_DISP_METHOD(INetFwAuthorizedApplications, Item, " imageFileName", 4),
    TT_DISP_GET(INetFwAuthorizedApplications, _NewEnum, -4),
};
static constexpr tt::DispMember kINetFwIcmpSettings[] = {
    TT_DISP_PROP(INetFwIcmpSettings, AllowOutboundDestinationUnreachable, 1), TT_DISP_PROP(INetFwIcmpSettings, AllowRedirect, 2),
    TT_DISP_PROP(INetFwIcmpSettings, AllowInboundEchoRequest, 3), TT_DISP_PROP(INetFwIcmpSettings, AllowOutboundTimeExceeded, 4),
    TT_DISP_PROP(INetFwIcmpSettings, AllowOutboundParameterProblem, 5),
    TT_DISP_PROP(INetFwIcmpSettings, AllowOutboundSourceQuench, 6),
    TT_DISP_PROP(INetFwIcmpSettings, AllowInboundRouterRequest, 7),
    TT_DISP_PROP(INetFwIcmpSettings, AllowInboundTimestampRequest, 8),
    TT_DISP_PROP(INetFwIcmpSettings, AllowInboundMaskRequest, 9),
    TT_DISP_PROP(INetFwIcmpSettings, AllowOutboundPacketTooBig, 10),
};
static constexpr tt::DispMember kINetFwRemoteAdminSettings[] = {
    TT_DISP_PROP(INetFwRemoteAdminSettings, IpVersion, 1), TT_DISP_PROP(INetFwRemoteAdminSettings, Scope, 2),
    TT_DISP_PROP(INetFwRemoteAdminSettings, RemoteAddresses, 3), TT_DISP_PROP(INetFwRemoteAdminSettings, Enabled, 4),
};
static constexpr tt::DispMember kINetFwService[] = {
    TT_DISP_GET(INetFwService, Name, 1), TT_DISP_GET(INetFwService, Type, 2), TT_DISP_GET(INetFwService, Customized, 3),
    TT_DISP_PROP(INetFwService, IpVersion, 4), TT_DISP_PROP(INetFwService, Scope, 5),
    TT_DISP_PROP(INetFwService, RemoteAddresses, 6), TT_DISP_PROP(INetFwService, Enabled, 7),
    TT_DISP_GET(INetFwService, GloballyOpenPorts, 8),
};
static constexpr tt::DispMember kINetFwServices[] = {
    TT_DISP_GET(INetFwServices, Count, 1), TT_DISP_METHOD(INetFwServices, Item, " svcType", 2),
    TT_DISP_GET(INetFwServices, _NewEnum, -4),
};
static constexpr tt::DispMember kINetFwProfile[] = {
    TT_DISP_GET(INetFwProfile, Type, 1), TT_DISP_PROP(INetFwProfile, FirewallEnabled, 2),
    TT_DISP_PROP(INetFwProfile, ExceptionsNotAllowed, 3), TT_DISP_PROP(INetFwProfile, NotificationsDisabled, 4),
    TT_DISP_PROP(INetFwProfile, UnicastResponsesToMulticastBroadcastDisabled, 5),
    TT_DISP_GET(INetFwProfile, RemoteAdminSettings, 6), TT_DISP_GET(INetFwProfile, IcmpSettings, 7),
    TT_DISP_GET(INetFwProfile, GloballyOpenPorts, 8), TT_DISP_GET(INetFwProfile, Services, 9),
    TT_DISP_GET(INetFwProfile, AuthorizedApplications, 10),
};
static constexpr tt::DispMember kINetFwPolicy[] = {
    TT_DISP_GET(INetFwPolicy, CurrentProfile, 1), TT_DISP_METHOD(INetFwPolicy, GetProfileByType, " profileType", 2),
};
static constexpr tt::DispMember kINetFwMgr[] = {
    TT_DISP_GET(INetFwMgr, LocalPolicy, 1), TT_DISP_GET(INetFwMgr, CurrentProfileType, 2),
    TT_DISP_METHOD(INetFwMgr, RestoreDefaults, "", 3),
    tt::disp_method_out<&INetFwMgr::IsPortAllowed>("IsPortAllowed imageFileName ipVersion portNumber localAddress ipProtocol allowed restricted", 4),
    tt::disp_method_out<&INetFwMgr::IsIcmpTypeAllowed>("IsIcmpTypeAllowed ipVersion localAddress type allowed restricted", 5),
};
static constexpr tt::DispMember kINetFwProduct[] = {
    TT_DISP_PROP(INetFwProduct, RuleCategories, 1), TT_DISP_PROP(INetFwProduct, DisplayName, 2),
    TT_DISP_GET(INetFwProduct, PathToSignedProductExe, 3),
};
static constexpr tt::DispMember kINetFwProducts[] = {
    TT_DISP_GET(INetFwProducts, Count, 1), TT_DISP_METHOD(INetFwProducts, Register, " product", 2),
    TT_DISP_METHOD(INetFwProducts, Item, " index", 3), TT_DISP_GET(INetFwProducts, _NewEnum, -4),
};
static constexpr tt::DispMember kIStaticPortMapping[] = {
    TT_DISP_GET(IStaticPortMapping, ExternalIPAddress, 1), TT_DISP_GET(IStaticPortMapping, ExternalPort, 2),
    TT_DISP_GET(IStaticPortMapping, InternalPort, 3), TT_DISP_GET(IStaticPortMapping, Protocol, 4),
    TT_DISP_GET(IStaticPortMapping, InternalClient, 5), TT_DISP_GET(IStaticPortMapping, Enabled, 6),
    TT_DISP_GET(IStaticPortMapping, Description, 7), TT_DISP_METHOD(IStaticPortMapping, EditInternalClient, " client", 8),
    TT_DISP_METHOD(IStaticPortMapping, Enable, " enable", 9),
    TT_DISP_METHOD(IStaticPortMapping, EditDescription, " description", 10),
    TT_DISP_METHOD(IStaticPortMapping, EditInternalPort, " port", 11),
};
static constexpr tt::DispMember kIStaticPortMappingCollection[] = {
    TT_DISP_GET(IStaticPortMappingCollection, _NewEnum, -4),
    tt::disp_get<&IStaticPortMappingCollection::get_Item>("Item port protocol", 0),
    TT_DISP_GET(IStaticPortMappingCollection, Count, 1),
    TT_DISP_METHOD(IStaticPortMappingCollection, Remove, " port protocol", 2),
    TT_DISP_METHOD(IStaticPortMappingCollection, Add, " external protocol internal client enabled description", 3),
};
static constexpr tt::DispMember kINATEventManager[] = {
    tt::disp_put<&INATEventManager::put_ExternalIPAddressCallback>("ExternalIPAddressCallback", 1),
    tt::disp_put<&INATEventManager::put_NumberOfEntriesCallback>("NumberOfEntriesCallback", 2),
};
static constexpr tt::DispMember kIUPnPNAT[] = {
    TT_DISP_GET(IUPnPNAT, StaticPortMappingCollection, 1), TT_DISP_GET(IUPnPNAT, DynamicPortMappingCollection, 2),
    TT_DISP_GET(IUPnPNAT, NATEventManager, 3),
};

#define FW_DISPATCH_IMPL(I)                                                                                                 \
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!tt_probe_write_obj(n)) return E_POINTER; *n = 0; return S_OK; } \
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { if (ti && tt_probe_write_obj(ti)) *ti = nullptr; return E_NOTIMPL; } \
    HRESULT WINAPI GetIDsOfNames(const GUID &iid, WCHAR **names, UINT n, LCID, DISPID *ids) override                        \
    {                                                                                                                       \
        if (!(iid == IID_NULL_fw)) return DISP_E_UNKNOWNINTERFACE;                                                          \
        if ((n > 0 && (!names || !ids))) return E_INVALIDARG;                                                               \
        return tt::disp_get_ids({ k##I, std::size(k##I) }, names, n, ids);                                                  \
    }                                                                                                                       \
    HRESULT WINAPI Invoke(DISPID id, const GUID &iid, LCID lcid, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override \
    {                                                                                                                       \
        if (!(iid == IID_NULL_fw)) return DISP_E_UNKNOWNINTERFACE;                                                          \
        return tt::disp_invoke({ k##I, std::size(k##I) }, static_cast<I *>(this), id, lcid, flags, dp, res, ei, ae);         \
    }

template <class I, class T>
static inline HRESULT hnet_poke_new(I **out, T *obj)
{
    if (!obj) return E_OUTOFMEMORY;
    I *iface = obj;
    if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) { obj->Release(); return E_POINTER; }
    return S_OK;
}

/* ---- snapshot IEnumVARIANT over IDispatch* items ---- */
class DispatchEnum final : public tt::Com<DispatchEnum, IEnumVARIANT> {
    LONG own_refs_ = 1;
    std::vector<IDispatch *> items_;
    std::atomic<size_t> pos_{0};
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DispatchEnum *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->items_.empty()) {
            IDispatch *d = self->items_.back();
            self->items_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (d) tt::com_release_safe(d);
        }
        retry.end();
        delete self;
    }
public:
    /* takes over the caller's reference on every item (a freshly built snapshot) */
    explicit DispatchEnum(std::vector<IDispatch *> &&items) : items_(std::move(items)) {}
    /* Clone: shares the items, so takes its own references */
    DispatchEnum(const std::vector<IDispatch *> &items, size_t pos) : items_(items), pos_(pos)
    {
        for (IDispatch *d : items_) d->AddRef();
    }
    ~DispatchEnum() = default;
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumVARIANT_fw }); }
    HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *fetched) override
    {
        if (celt > 0 && !tt_probe_write_array(rgVar, celt, sizeof(*rgVar))) return E_POINTER;
        if (fetched && !tt_probe_write_obj(fetched)) return E_POINTER;
        if (celt != 1 && !fetched) return E_INVALIDARG;
        if (fetched && !tt::com_poke_u32_ms(fetched, 0u)) return E_POINTER;
        size_t start = pos_.load(std::memory_order_acquire), take = 0, end = 0;
        for (;;) {
            size_t avail = start < items_.size() ? items_.size() - start : 0;
            take = (size_t)celt < avail ? (size_t)celt : avail;
            end = start + take;
            if (!take || pos_.compare_exchange_weak(start, end, std::memory_order_acq_rel, std::memory_order_acquire))
                break;
        }
        if (!take) return celt == 0 ? S_OK : S_FALSE;
        auto rollback_pos = [&]() {
            size_t expected = end;
            pos_.compare_exchange_strong(expected, start, std::memory_order_acq_rel, std::memory_order_relaxed);
        };
        std::vector<VARIANT> staged;
        if (!tt::try_vec_grow(staged, take)) {
            rollback_pos();
            return E_OUTOFMEMORY;
        }
        for (size_t k = 0; k < take; k++) {
            VARIANT v{};
            v.vt = VT_DISPATCH;
            v.pdispVal = items_[start + k];
            items_[start + k]->AddRef();
            staged.push_back(v);
        }
        ULONG got = (ULONG)take;
        const size_t copy_bytes = take * sizeof(VARIANT);
        bool ok = !fetched || tt::com_poke_u32_ms(fetched, got);
        bool wrote_out = false;
        if (ok) {
            wrote_out = true;
            ok = tt_poke_copy(rgVar, staged.data(), copy_bytes);
        }
        if (!ok) {
            rollback_pos();
            if (wrote_out) tt_poke_zero_rollback(rgVar, copy_bytes);
            if (fetched) (void)tt::com_poke_u32_ms(fetched, 0u);
            for (const auto &v : staged) if (v.pdispVal) tt::com_release_safe(v.pdispVal);
            return E_POINTER;
        }
        return got == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        size_t cur = pos_.load(std::memory_order_acquire);
        for (;;) {
            size_t rem = cur < items_.size() ? items_.size() - cur : 0;
            bool ok = (size_t)celt <= rem;
            size_t next = ok ? cur + (size_t)celt : items_.size();
            if (pos_.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire))
                return ok ? S_OK : S_FALSE;
        }
    }
    HRESULT WINAPI Reset() override { pos_.store(0, std::memory_order_release); return S_OK; }
    HRESULT WINAPI Clone(IEnumVARIANT **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        return hnet_poke_new(out, new (std::nothrow) DispatchEnum(items_, pos_.load(std::memory_order_acquire)));
    }
};

static inline HRESULT hnet_poke_enum(IUnknown **out, std::vector<IDispatch *> &items)
{
    auto *en = new (std::nothrow) DispatchEnum(std::move(items));
    if (!en) { for (auto *p : items) p->Release(); return E_OUTOFMEMORY; }
    IUnknown *iface = en;
    if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) { en->Release(); return E_POINTER; }
    return S_OK;
}

/* ---- Data records stored in prefix state ---- */
struct RuleData {
    uint64_t id = 0;
    std::u16string reg_id;
    OptStr name;
    OptStr desc;
    OptStr app_name;
    OptStr service_name;
    LONG protocol = NET_FW_IP_PROTOCOL_ANY;
    OptStr local_ports;
    OptStr remote_ports;
    OptStr local_addrs{ u"*" };
    OptStr remote_addrs{ u"*" };
    OptStr icmp_codes;
    NET_FW_RULE_DIRECTION direction = NET_FW_RULE_DIR_IN;
    SharedVariant interfaces;
    OptStr interface_types{ u"All" };
    bool enabled = false;
    OptStr grouping;
    LONG profiles = NET_FW_PROFILE2_ALL;
    bool edge_traversal = false;
    LONG edge_options = 0;
    NET_FW_ACTION action = NET_FW_ACTION_ALLOW;
    OptStr local_app_pkg_id;
    OptStr local_user_owner;
    OptStr local_user_auth;
    OptStr remote_user_auth;
    OptStr remote_machine_auth;
    LONG secure_flags = 0;
};

struct OpenPortData {
    OptStr name;
    NET_FW_IP_VERSION ip_version = NET_FW_IP_VERSION_ANY;
    NET_FW_IP_PROTOCOL protocol = NET_FW_IP_PROTOCOL_TCP;
    LONG port = 0;
    NET_FW_SCOPE scope = NET_FW_SCOPE_ALL;
    OptStr remote_addrs{ u"*" };
    bool enabled = true;
    bool built_in = false;
};

struct AuthAppData {
    OptStr name;
    OptStr image_file;
    NET_FW_IP_VERSION ip_version = NET_FW_IP_VERSION_ANY;
    NET_FW_SCOPE scope = NET_FW_SCOPE_ALL;
    OptStr remote_addrs{ u"*" };
    bool enabled = true;
};

struct IcmpData {
    bool out_dest_unreach = false;
    bool redirect = false;
    bool in_echo_req = true;
    bool out_time_exceeded = false;
    bool out_param_problem = false;
    bool out_source_quench = false;
    bool in_router_req = false;
    bool in_timestamp_req = false;
    bool in_mask_req = false;
    bool out_pkt_too_big = false;
};

struct RemoteAdminData {
    NET_FW_IP_VERSION ip_version = NET_FW_IP_VERSION_ANY;
    NET_FW_SCOPE scope = NET_FW_SCOPE_ALL;
    OptStr remote_addrs{ u"*" };
    bool enabled = false;
};

struct ServiceData {
    NET_FW_SERVICE_TYPE type = NET_FW_SERVICE_FILE_AND_PRINT;
    std::u16string name;
    bool customized = false;
    NET_FW_IP_VERSION ip_version = NET_FW_IP_VERSION_ANY;
    NET_FW_SCOPE scope = NET_FW_SCOPE_ALL;
    OptStr remote_addrs{ u"*" };
    bool enabled = false;
    std::vector<OpenPortData> ports;
};

struct ProfileData {
    bool firewall_enabled = true;
    bool block_all_inbound = false; /* also ExceptionsNotAllowed in v1 */
    bool notifications_disabled = false;
    bool unicast_disabled = false;
    NET_FW_ACTION default_inbound = NET_FW_ACTION_BLOCK;
    NET_FW_ACTION default_outbound = NET_FW_ACTION_ALLOW;
    SharedVariant excluded_interfaces;
    IcmpData icmp;
    RemoteAdminData remote_admin;
    std::vector<OpenPortData> open_ports;
    std::vector<AuthAppData> auth_apps;
    ServiceData services[3];

    /* Callers move excluded_interfaces out first when they hold the state lock (its release is then unlocked) */
    void init_defaults()
    {
        firewall_enabled = true;
        block_all_inbound = false;
        notifications_disabled = false;
        unicast_disabled = false;
        default_inbound = NET_FW_ACTION_BLOCK;
        default_outbound = NET_FW_ACTION_ALLOW;
        excluded_interfaces.reset();
        icmp = IcmpData{};
        remote_admin = RemoteAdminData{};
        open_ports.clear();
        auth_apps.clear();
        static const struct { NET_FW_SERVICE_TYPE type; const char16_t *name; } defs[3] = {
            { NET_FW_SERVICE_FILE_AND_PRINT,  u"File and Printer Sharing" },
            { NET_FW_SERVICE_UPNP,            u"UPnP Framework" },
            { NET_FW_SERVICE_REMOTE_DESKTOP,  u"Remote Desktop" },
        };
        for (int i = 0; i < 3; i++) {
            services[i] = ServiceData{};
            services[i].type = defs[i].type;
            services[i].name = defs[i].name;
        }
    }
};

struct ProductEntry {
    uint64_t reg_id = 0;
    OptStr display_name;
    SharedVariant categories;
    OptStr exe_path;
};

struct RestrictedServiceEntry {
    std::u16string service_name;
    std::u16string app_name;
    bool restricted = false;
    bool sid_restricted = false;
};

/* ---- Prefix registry serialization (NEVER touches Linux host firewall) ---- */
constexpr const char16_t *REG_FW_ROOT  = u"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy";
constexpr const char16_t *REG_FW_RULES = u"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules";

HANDLE hklm_handle() { return (HANDLE)(intptr_t)(int32_t)0x80000002; }

typedef LONG (WINAPI *RegCreateKeyExW_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *RegOpenKeyExW_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *RegSetValueExW_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *RegDeleteValueW_t)(HANDLE, const WCHAR *);
typedef LONG (WINAPI *RegQueryValueExW_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *RegCloseKey_t)(HANDLE);

std::u16string escape_pipe(const std::u16string &s)
{
    std::u16string out;
    out.reserve(s.size());
    for (char16_t c : s) {
        if (c == '%') out += u"%25";
        else if (c == '|') out += u"%7C";
        else out.push_back(c);
    }
    return out;
}

std::u16string unescape_pipe(const std::u16string &s)
{
    std::u16string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '%' && i + 2 < s.size()) {
            if (s[i + 1] == '2' && s[i + 2] == '5') { out.push_back('%'); i += 2; continue; }
            if (s[i + 1] == '7' && (s[i + 2] == 'C' || s[i + 2] == 'c')) { out.push_back('|'); i += 2; continue; }
        }
        out.push_back(s[i]);
    }
    return out;
}

std::u16string u16_from_ascii(const char *s)
{
    std::u16string r;
    for (; *s; s++) r.push_back((char16_t)(unsigned char)*s);
    return r;
}

std::u16string i64_to_u16(long long v)
{
    char buf[32];
    snprintf(buf, sizeof buf, "%lld", v);
    return u16_from_ascii(buf);
}

long long u16_to_i64(const std::u16string &s, long long def = 0)
{
    if (s.empty()) return def;
    char buf[32];
    size_t n = std::min(s.size(), sizeof buf - 1);
    for (size_t i = 0; i < n; i++) buf[i] = (s[i] < 128) ? (char)s[i] : '?';
    buf[n] = 0;
    char *end = nullptr;
    long long v = strtoll(buf, &end, 10);
    return (end && end != buf) ? v : def;
}

int profile2_to_idx(NET_FW_PROFILE_TYPE2 pt)
{
    if (pt == NET_FW_PROFILE2_DOMAIN)  return 0;
    if (pt == NET_FW_PROFILE2_PRIVATE) return 1;
    if (pt == NET_FW_PROFILE2_PUBLIC)  return 2;
    return -1;
}

int profile1_to_idx(NET_FW_PROFILE_TYPE pt)
{
    if (pt == NET_FW_PROFILE_DOMAIN)   return 0;
    if (pt == NET_FW_PROFILE_STANDARD || pt == NET_FW_PROFILE_CURRENT) return 1;
    return -1;
}

bool valid_profile2_mask(LONG mask)
{
    if (mask == NET_FW_PROFILE2_ALL) return true;
    return mask != 0 && (mask & ~(NET_FW_PROFILE2_DOMAIN | NET_FW_PROFILE2_PRIVATE | NET_FW_PROFILE2_PUBLIC)) == 0;
}

int normalize_profile2_mask(LONG mask)
{
    if (mask == NET_FW_PROFILE2_ALL) return NET_FW_PROFILE2_DOMAIN | NET_FW_PROFILE2_PRIVATE | NET_FW_PROFILE2_PUBLIC;
    return (int)(mask & (NET_FW_PROFILE2_DOMAIN | NET_FW_PROFILE2_PRIVATE | NET_FW_PROFILE2_PUBLIC));
}

/* calls fn on each comma-separated item of a list property (items trimmed, empty ones skipped) */
template <class Fn> void each_item(const std::u16string &list, Fn &&fn)
{
    size_t a = 0;
    while (a <= list.size()) {
        size_t b = list.find(u',', a);
        if (b == std::u16string::npos) b = list.size();
        size_t s = a, e = b;
        while (s < e && list[s] == u' ') s++;
        while (e > s && list[e - 1] == u' ') e--;
        if (e > s) fn(list.substr(s, e - s));
        a = b + 1;
    }
}

/* FirewallRules values in Windows' grammar, the one netsh writes and reads (src/netsh.cpp): one token per list
 * item (LPort=, RPort=, LA4=/LA6= and RA4=/RA6= by address family, IFType=, ICMP4=/ICMP6=), Profile= per profile
 * (none: all profiles), Protocol= omitted for any protocol, Edge=TRUE / Defer=App|User for edge traversal.
 * '%' and '|' inside a value are %-escaped. SecFlags= is Titania's own token (readers skip unknown tokens). */
std::u16string serialize_rule(const RuleData &r)
{
    std::u16string s = u"v2.30|Action=";
    s += (r.action == NET_FW_ACTION_ALLOW) ? u"Allow" : u"Block";
    s += u"|Active="; s += r.enabled ? u"TRUE" : u"FALSE";
    s += u"|Dir="; s += (r.direction == NET_FW_RULE_DIR_OUT) ? u"Out" : u"In";
    s += u"|";
    auto tok = [&](const char16_t *k, const std::u16string &v) { s += k; s += u"="; s += escape_pipe(v); s += u"|"; };
    auto list = [&](const char16_t *k, const OptStr &o) {
        if (o.set) each_item(o.val, [&](const std::u16string &item) { tok(k, item); });
    };
    auto addrs = [&](const char16_t *k4, const char16_t *k6, const OptStr &o) {
        if (!o.set || o.val == u"*") return;
        each_item(o.val, [&](const std::u16string &item) {
            tok(item.find(u':') != std::u16string::npos ? k6 : k4, item);
        });
    };
    if (r.protocol != NET_FW_IP_PROTOCOL_ANY) tok(u"Protocol", i64_to_u16(r.protocol));
    int pm = normalize_profile2_mask(r.profiles);
    if (pm != (NET_FW_PROFILE2_DOMAIN | NET_FW_PROFILE2_PRIVATE | NET_FW_PROFILE2_PUBLIC)) {
        if (pm & NET_FW_PROFILE2_DOMAIN)  tok(u"Profile", u"Domain");
        if (pm & NET_FW_PROFILE2_PRIVATE) tok(u"Profile", u"Private");
        if (pm & NET_FW_PROFILE2_PUBLIC)  tok(u"Profile", u"Public");
    }
    list(u"LPort", r.local_ports);
    list(u"RPort", r.remote_ports);
    addrs(u"LA4", u"LA6", r.local_addrs);
    addrs(u"RA4", u"RA6", r.remote_addrs);
    list(r.protocol == 58 ? u"ICMP6" : u"ICMP4", r.icmp_codes);
    if (r.interface_types.set && !ieq_u16(r.interface_types.val, u"All")) list(u"IFType", r.interface_types);
    auto opt = [&](const char16_t *k, const OptStr &o) { if (o.set) tok(k, o.val); };
    opt(u"App", r.app_name);
    opt(u"Svc", r.service_name);
    opt(u"Name", r.name);
    opt(u"Desc", r.desc);
    opt(u"EmbedCtxt", r.grouping);
    if (r.edge_options == 1 || r.edge_traversal) tok(u"Edge", u"TRUE");
    else if (r.edge_options == 2) tok(u"Defer", u"App");
    else if (r.edge_options == 3) tok(u"Defer", u"User");
    opt(u"AppPkgId", r.local_app_pkg_id);
    opt(u"LUOwn", r.local_user_owner);
    opt(u"LUAuth", r.local_user_auth);
    opt(u"RUAuth", r.remote_user_auth);
    opt(u"RMAuth", r.remote_machine_auth);
    if (r.secure_flags) tok(u"SecFlags", i64_to_u16(r.secure_flags));
    return s;
}

/* Reads both Windows' grammar (above; repeated list tokens are joined with ',') and the older forms
 * (Profiles=<mask>, IfType=, EdgeOpt=, Pkg=, ICMP=). */
bool deserialize_rule(const std::u16string &reg_id, const std::u16string &raw, RuleData &out)
{
    out = RuleData{};
    out.reg_id = reg_id;
    int profile_bits = 0;
    bool saw_profile = false;
    std::u16string lports, rports, la, ra, icmp, iftypes;
    auto add = [](std::u16string &l, const std::u16string &v) { if (!l.empty()) l += u','; l += v; };
    auto set = [](OptStr &o, const std::u16string &v) { o.set = true; o.val = v; };
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t bar = raw.find(u'|', pos);
        if (bar == std::u16string::npos) bar = raw.size();
        std::u16string tok = raw.substr(pos, bar - pos);
        pos = bar + 1;
        size_t eq = tok.find(u'=');
        if (eq == std::u16string::npos) continue;
        std::u16string k = tok.substr(0, eq);
        std::u16string v = unescape_pipe(tok.substr(eq + 1));
        if (k == u"Action") out.action = ieq_u16(v, u"Block") ? NET_FW_ACTION_BLOCK : NET_FW_ACTION_ALLOW;
        else if (k == u"Active") out.enabled = ieq_u16(v, u"TRUE");
        else if (k == u"Dir") out.direction = ieq_u16(v, u"Out") ? NET_FW_RULE_DIR_OUT : NET_FW_RULE_DIR_IN;
        else if (k == u"Protocol") out.protocol = (LONG)u16_to_i64(v, NET_FW_IP_PROTOCOL_ANY);
        else if (k == u"Profile") {
            saw_profile = true;
            if (ieq_u16(v, u"Domain")) profile_bits |= NET_FW_PROFILE2_DOMAIN;
            else if (ieq_u16(v, u"Private") || ieq_u16(v, u"Standard")) profile_bits |= NET_FW_PROFILE2_PRIVATE;
            else if (ieq_u16(v, u"Public")) profile_bits |= NET_FW_PROFILE2_PUBLIC;
        }
        else if (k == u"Profiles") out.profiles = (LONG)u16_to_i64(v, NET_FW_PROFILE2_ALL);
        else if (k == u"Edge") { out.edge_traversal = ieq_u16(v, u"TRUE"); out.edge_options = out.edge_traversal ? 1 : 0; }
        else if (k == u"Defer") {
            if (ieq_u16(v, u"App")) { out.edge_options = 2; out.edge_traversal = false; }
            else if (ieq_u16(v, u"User")) { out.edge_options = 3; out.edge_traversal = false; }
        }
        else if (k == u"EdgeOpt") { out.edge_options = (LONG)u16_to_i64(v, 0); out.edge_traversal = out.edge_options == 1; }
        else if (k == u"SecFlags") out.secure_flags = (LONG)u16_to_i64(v, 0);
        else if (k == u"Name") set(out.name, v);
        else if (k == u"Desc") set(out.desc, v);
        else if (k == u"App") set(out.app_name, v);
        else if (k == u"Svc") set(out.service_name, v);
        else if (k == u"LPort") add(lports, v);
        else if (k == u"RPort") add(rports, v);
        else if (k == u"LA4" || k == u"LA6") add(la, v);
        else if (k == u"RA4" || k == u"RA6") add(ra, v);
        else if (k == u"ICMP4" || k == u"ICMP6" || k == u"ICMP") add(icmp, v);
        else if (k == u"IFType" || k == u"IfType") add(iftypes, v);
        else if (k == u"EmbedCtxt") set(out.grouping, v);
        else if (k == u"AppPkgId" || k == u"Pkg") set(out.local_app_pkg_id, v);
        else if (k == u"LUOwn") set(out.local_user_owner, v);
        else if (k == u"LUAuth") set(out.local_user_auth, v);
        else if (k == u"RUAuth") set(out.remote_user_auth, v);
        else if (k == u"RMAuth") set(out.remote_machine_auth, v);
    }
    if (saw_profile) out.profiles = profile_bits ? profile_bits : NET_FW_PROFILE2_ALL;
    if (!lports.empty()) set(out.local_ports, lports);
    if (!rports.empty()) set(out.remote_ports, rports);
    if (!la.empty()) set(out.local_addrs, la);
    if (!ra.empty()) set(out.remote_addrs, ra);
    if (!icmp.empty()) set(out.icmp_codes, icmp);
    if (!iftypes.empty()) set(out.interface_types, iftypes);
    return out.name.set && !out.name.val.empty();
}

/* ---- prefix registry I/O: only ever called without FwState::lock held (under FwState::reg_io_lock) ---- */
void reg_write_rule(const std::u16string &reg_id, const std::u16string &data)
{
    if (reg_id.empty()) return;
    tt_reg_system reg_sys_;
    auto create = HNET_API("advapi32", "RegCreateKeyExW", RegCreateKeyExW_t);
    auto setv   = HNET_API("advapi32", "RegSetValueExW", RegSetValueExW_t);
    auto close  = HNET_API("advapi32", "RegCloseKey", RegCloseKey_t);
    if (!create || !setv || !close) return;
    HANDLE k = nullptr;
    if (create(hklm_handle(), (const WCHAR *)REG_FW_RULES, 0, nullptr, 0, 0x20006 /* KEY_WRITE */, nullptr, &k, nullptr)) return;
    setv(k, (const WCHAR *)reg_id.c_str(), 0, 1 /* REG_SZ */, (const BYTE *)data.c_str(), (DWORD)((data.size() + 1) * sizeof(char16_t)));
    close(k);
}

void reg_delete_rule(const std::u16string &reg_id)
{
    if (reg_id.empty()) return;
    tt_reg_system reg_sys_;
    auto open  = HNET_API("advapi32", "RegOpenKeyExW", RegOpenKeyExW_t);
    auto delv  = HNET_API("advapi32", "RegDeleteValueW", RegDeleteValueW_t);
    auto close = HNET_API("advapi32", "RegCloseKey", RegCloseKey_t);
    if (!open || !delv || !close) return;
    HANDLE k = nullptr;
    if (open(hklm_handle(), (const WCHAR *)REG_FW_RULES, 0, 0x20006, &k)) return;
    delv(k, (const WCHAR *)reg_id.c_str());
    close(k);
}

const char16_t *profile_reg_subkey(int idx)
{
    static const char16_t *const keys[3] = {
        u"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\DomainProfile",
        u"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile",
        u"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile",
    };
    return keys[idx >= 0 && idx < 3 ? idx : 1];
}

/* the persisted DWORD values of a profile key, in this order */
constexpr int PROFILE_DWORDS = 6;
const char16_t *const profile_dword_names[PROFILE_DWORDS] = {
    u"EnableFirewall", u"DoNotAllowExceptions", u"DisableNotifications",
    u"DisableUnicastResponsesToMulticastBroadcast", u"DefaultInboundAction", u"DefaultOutboundAction",
};

void profile_to_dwords(const ProfileData &p, DWORD out[PROFILE_DWORDS])
{
    out[0] = p.firewall_enabled ? 1u : 0u;
    out[1] = p.block_all_inbound ? 1u : 0u;
    out[2] = p.notifications_disabled ? 1u : 0u;
    out[3] = p.unicast_disabled ? 1u : 0u;
    out[4] = p.default_inbound == NET_FW_ACTION_BLOCK ? 1u : 0u;
    out[5] = p.default_outbound == NET_FW_ACTION_BLOCK ? 1u : 0u;
}

void profile_apply_dword(ProfileData &p, int which, DWORD dw)
{
    switch (which) {
    case 0: p.firewall_enabled = dw != 0; break;
    case 1: p.block_all_inbound = dw != 0; break;
    case 2: p.notifications_disabled = dw != 0; break;
    case 3: p.unicast_disabled = dw != 0; break;
    case 4: p.default_inbound = dw ? NET_FW_ACTION_BLOCK : NET_FW_ACTION_ALLOW; break;
    case 5: p.default_outbound = dw ? NET_FW_ACTION_BLOCK : NET_FW_ACTION_ALLOW; break;
    }
}

void reg_write_profile(int idx, const DWORD vals[PROFILE_DWORDS])
{
    tt_reg_system reg_sys_;
    auto create = HNET_API("advapi32", "RegCreateKeyExW", RegCreateKeyExW_t);
    auto setv   = HNET_API("advapi32", "RegSetValueExW", RegSetValueExW_t);
    auto close  = HNET_API("advapi32", "RegCloseKey", RegCloseKey_t);
    if (!create || !setv || !close) return;
    HANDLE k = nullptr;
    if (create(hklm_handle(), (const WCHAR *)profile_reg_subkey(idx), 0, nullptr, 0, 0x20006, nullptr, &k, nullptr)) return;
    for (int i = 0; i < PROFILE_DWORDS; i++)
        setv(k, (const WCHAR *)profile_dword_names[i], 0, 4 /* REG_DWORD */, (const BYTE *)&vals[i], sizeof vals[i]);
    close(k);
}

/* What the prefix registry holds, read without the state lock */
struct LoadedFirewall {
    bool have[3][PROFILE_DWORDS] = {};
    DWORD val[3][PROFILE_DWORDS] = {};
    std::vector<RuleData> rules;
};

void reg_load_firewall(LoadedFirewall &out)
{
    tt_reg_system reg_sys_;
    auto open  = HNET_API("advapi32", "RegOpenKeyExW", RegOpenKeyExW_t);
    auto qv    = HNET_API("advapi32", "RegQueryValueExW", RegQueryValueExW_t);
    auto close = HNET_API("advapi32", "RegCloseKey", RegCloseKey_t);
    if (!open || !close) return;

    if (qv) {
        for (int i = 0; i < 3; i++) {
            HANDLE k = nullptr;
            if (open(hklm_handle(), (const WCHAR *)profile_reg_subkey(i), 0, 0x20019 /* KEY_READ */, &k)) continue;
            for (int j = 0; j < PROFILE_DWORDS; j++) {
                DWORD t = 0, dw = 0, sz = sizeof dw;
                if (!qv(k, (const WCHAR *)profile_dword_names[j], nullptr, &t, (BYTE *)&dw, &sz) && t == 4 && sz == sizeof dw) {
                    out.have[i][j] = true;
                    out.val[i][j] = dw;
                }
            }
            close(k);
        }
    }

    HANDLE k = nullptr;
    if (open(hklm_handle(), (const WCHAR *)REG_FW_RULES, 0, 0x20019, &k)) return;
    std::vector<tt_reg_item> values;
    tt_reg_list_values(k, values);
    close(k);
    for (const auto &v : values) {
        if (v.type != 1 /* REG_SZ */ || v.data.size() < sizeof(char16_t)) continue;
        std::u16string text(v.data.size() / sizeof(char16_t), 0);
        memcpy(text.data(), v.data.data(), text.size() * sizeof(char16_t));
        while (!text.empty() && text.back() == 0) text.pop_back();
        RuleData rd;
        if (deserialize_rule(v.name, text, rd)) out.rules.push_back(std::move(rd));
    }
}

/* ---- Global in-prefix Firewall State ----
 * Lock order: reg_io_lock before lock. `lock` guards the in-memory state only and is never held across
 * registry I/O or program (COM) code; registry writes run under reg_io_lock and re-read the state they write,
 * so the registry ends up with the latest state whatever order concurrent writers get there in. */
struct FwState {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_t reg_io_lock = PTHREAD_MUTEX_INITIALIZER;
    std::atomic<bool> loaded{ false };
    uint64_t next_id = 1;
    /* 0 = Domain, 1 = Private/Standard, 2 = Public */
    ProfileData profiles[3];
    std::vector<RuleData> main_rules;
    std::vector<RuleData> restriction_rules;
    std::vector<RestrictedServiceEntry> restricted_services;
    std::vector<ProductEntry> products;

    FwState() { for (auto &p : profiles) p.init_defaults(); }

    bool make_reg_id_locked(std::u16string &out)
    {
        if (!tt::try_str_reserve(out, 38u)) return false;
        uint8_t b[16] = {};
        if (!tt_getrandom_full(b, sizeof b, 0)) {
            uint64_t a = next_id++ * 0x9E3779B97F4A7C15ULL;
            uint64_t c = (uintptr_t)this ^ (a >> 17);
            memcpy(b, &a, 8);
            memcpy(b + 8, &c, 8);
        }
        b[6] = (uint8_t)((b[6] & 0x0Fu) | 0x40u); /* RFC 4122 v4 */
        b[8] = (uint8_t)((b[8] & 0x3Fu) | 0x80u);
        char buf[64];
        int n = snprintf(buf, sizeof buf, "{%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
                         b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
        if (n <= 0 || !tt::try_str_reserve(out, (size_t)n)) return false;
        out.clear();
        for (int i = 0; i < n; i++) out.push_back((char16_t)(unsigned char)buf[i]);
        return true;
    }

    RuleData *find_rule_locked(bool restriction, uint64_t id)
    {
        for (auto &r : restriction ? restriction_rules : main_rules) if (r.id == id) return &r;
        return nullptr;
    }

    /* Loads the persisted policy once (registry read with no state lock held, then merged under it) */
    WINAPI void ensure_loaded()
    {
        if (loaded.load(std::memory_order_acquire)) return;
        tt::SysvScopedLock io(reg_io_lock);
        if (loaded.load(std::memory_order_acquire)) return;
        LoadedFirewall lf;
        reg_load_firewall(lf);
        tt::SysvScopedLock g(lock);
        for (int i = 0; i < 3; i++)
            for (int j = 0; j < PROFILE_DWORDS; j++)
                if (lf.have[i][j]) profile_apply_dword(profiles[i], j, lf.val[i][j]);
        if (tt::try_vec_grow(main_rules, main_rules.size() + lf.rules.size())) {
            for (auto &rd : lf.rules) {
                rd.id = next_id++;
                main_rules.push_back(std::move(rd));
            }
        }
        loaded.store(true, std::memory_order_release);
    }

    /* Brings the registry values of these rules up to date: written if the rule exists, else deleted */
    void persist_rules(const std::vector<std::u16string> &reg_ids)
    {
        if (reg_ids.empty()) return;
        tt::SysvScopedLock io(reg_io_lock);
        for (const auto &id : reg_ids) {
            if (id.empty()) continue;
            std::u16string data;
            bool exists = false;
            {
                tt::SysvScopedLock g(lock);
                for (const auto &r : main_rules) {
                    if (r.reg_id == id) { data = serialize_rule(r); exists = true; break; }
                }
            }
            if (exists) reg_write_rule(id, data);
            else reg_delete_rule(id);
        }
    }

    /* Writes the persisted DWORDs of the profiles in mask (bit i = profile index i) */
    void persist_profiles(int mask)
    {
        tt::SysvScopedLock io(reg_io_lock);
        for (int i = 0; i < 3; i++) {
            if (!(mask & (1 << i))) continue;
            DWORD vals[PROFILE_DWORDS];
            {
                tt::SysvScopedLock g(lock);
                profile_to_dwords(profiles[i], vals);
            }
            reg_write_profile(i, vals);
        }
    }

    void restore_defaults()
    {
        ensure_loaded();
        /* what is dropped is released after the lock (stored VARIANTs) */
        std::vector<RuleData> old_main, old_restr;
        SharedVariant old_excluded[3];
        {
            tt::SysvScopedLock g(lock);
            old_main.swap(main_rules);
            old_restr.swap(restriction_rules);
            restricted_services.clear();
            for (int i = 0; i < 3; i++) {
                old_excluded[i] = std::move(profiles[i].excluded_interfaces);
                profiles[i].init_defaults();
            }
        }
        std::vector<std::u16string> ids;
        for (const auto &r : old_main) ids.push_back(r.reg_id);
        persist_rules(ids);
        persist_profiles(7);
    }
};

static FwState *g_fw_state = nullptr;
static WINAPI __attribute__((noinline, cold)) FwState *fw_state_init_slow()
{
    alignas(FwState) static unsigned char buf[sizeof(FwState)];
    static FwState *s = new (buf) FwState();
    __atomic_store_n(&g_fw_state, s, __ATOMIC_RELEASE);
    return s;
}
WINAPI FwState &fw_state()
{
    FwState *p = __atomic_load_n(&g_fw_state, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *fw_state_init_slow();
}

/* runs fn under m and returns its result (the lock is released before the caller stores it anywhere) */
template <bool Sysv = false, class Fn> auto locked(pthread_mutex_t &m, Fn &&fn)
{
    std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> g(m);
    return fn();
}

/* ---- FwRule (implements INetFwRule, INetFwRule2, INetFwRule3) ----
 * A rule from INetFwRules::Item / _NewEnum is bound: it reads and changes the live rule in the state (one
 * field at a time, so changes made through other objects or EnableRuleGroup are kept). A CLSID_NetFwRule
 * object, or a bound one whose rule has since been removed, works on its own copy (data_). */
class FwRule final : public tt::Com<FwRule, INetFwRule3> {
    pthread_mutex_t local_lock_ = PTHREAD_MUTEX_INITIALIZER;
    RuleData data_;
    bool bound_ = false;
    bool is_restriction_ = false;
    uint64_t bound_id_ = 0;

    template <bool Sysv = false, class Fn> auto read(Fn &&fn)
    {
        using Lock = std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock>;
        if (bound_) {
            FwState &st = fw_state();
            Lock g(st.lock);
            if (const RuleData *r = st.find_rule_locked(is_restriction_, bound_id_)) return fn(*r);
        }
        Lock g(local_lock_);
        return fn((const RuleData &)data_);
    }
    template <class Fn> HRESULT mutate(Fn &&fn, bool covers = false)
    {
        if (bound_) {
            FwState &st = fw_state();
            std::u16string reg_id;
            bool live = false;
            {
                tt::SysvScopedLock g(st.lock);
                if (RuleData *r = st.find_rule_locked(is_restriction_, bound_id_)) {
                    /* CLR-42 (docs/DECISIONS.md): refuse changing what an active stored block rule covers. */
                    if (covers && r->action == NET_FW_ACTION_BLOCK && r->enabled) return HR_NOT_SUPPORTED;
                    const NET_FW_ACTION action = r->action;
                    const bool enabled = r->enabled;
                    HRESULT hr = fn(*r);
                    if (hr < 0) return hr;
                    if (r->action == NET_FW_ACTION_BLOCK && (action != NET_FW_ACTION_BLOCK || (r->enabled && !enabled))) {
                        r->action = action;
                        r->enabled = enabled;
                        return HR_NOT_SUPPORTED;
                    }
                    live = true;
                    reg_id = r->reg_id;
                }
            }
            if (live) {
                if (!is_restriction_) st.persist_rules({ reg_id });
                return S_OK;
            }
        }
        tt::SysvScopedLock g(local_lock_);
        return fn(data_);
    }
    template <class T> HRESULT get_val(T *v, T RuleData::*m)
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = read([m](const RuleData &d) { return d.*m; });
        return S_OK;
    }
    HRESULT WINAPI get_str(BSTR *v, OptStr RuleData::*m)
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        return read<true>([m](const RuleData &d) { return d.*m; }).to_bstr(v);
    }
    HRESULT put_str(BSTR v, OptStr RuleData::*m, bool covers = false)
    {
        OptStr s;
        if (!s.assign_bstr(v)) return E_INVALIDARG;
        return mutate([&](RuleData &d) { d.*m = s; return S_OK; }, covers);
    }

public:
    FwRule() = default;
    FwRule(RuleData &&d, bool bound, bool restriction)
        : data_(std::move(d)), bound_(bound), is_restriction_(restriction), bound_id_(data_.id) {}
    ~FwRule() { pthread_mutex_destroy(&local_lock_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwRule, &IID_INetFwRule2, &IID_INetFwRule3 });
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER;
        *n = 0;
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override
    {
        if (ti) {
            if (!tt_mem_writable(ti, sizeof(*ti))) return E_POINTER;
            *ti = nullptr;
        }
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &iid, WCHAR **names, UINT n, LCID, DISPID *ids) override
    {
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (!(*piid == IID_NULL_fw)) return DISP_E_UNKNOWNINTERFACE;
        if (n > 0) {
            size_t nbytes = 0, idbytes = 0;
            if (!names || !ids ||
                !tt::checked_mul((size_t)n, sizeof(*names), &nbytes) || !tt_mem_readable(names, nbytes) ||
                !tt::checked_mul((size_t)n, sizeof(*ids), &idbytes) || !tt_mem_writable(ids, idbytes))
                return E_INVALIDARG;
        }
        static const struct { const char16_t *name; DISPID id; } kProps[] = {
            { u"Name", 1 }, { u"Description", 2 }, { u"ApplicationName", 3 }, { u"ServiceName", 4 },
            { u"Protocol", 5 }, { u"LocalPorts", 6 }, { u"RemotePorts", 7 }, { u"LocalAddresses", 8 },
            { u"RemoteAddresses", 9 }, { u"IcmpTypesAndCodes", 10 }, { u"Direction", 11 }, { u"Interfaces", 12 },
            { u"InterfaceTypes", 13 }, { u"Enabled", 14 }, { u"Grouping", 15 }, { u"Profiles", 16 },
            { u"EdgeTraversal", 17 }, { u"Action", 18 }, { u"EdgeTraversalOptions", 19 },
            { u"LocalAppPackageId", 20 }, { u"LocalUserOwner", 21 }, { u"LocalUserAuthorizedList", 22 },
            { u"RemoteUserAuthorizedList", 23 }, { u"RemoteMachineAuthorizedList", 24 }, { u"SecureFlags", 25 },
        };
        HRESULT hr = S_OK;
        for (UINT i = 0; i < n; i++) {
            ids[i] = DISPID_UNKNOWN;
            void *np = nullptr;
            std::u16string nm;
            if (!tt_peek_ptr(names + i, &np) || !np || !tt_peek_guest_wstr((const WCHAR *)np, nm)) { hr = DISP_E_UNKNOWNNAME; continue; }
            for (const auto &p : kProps) {
                if (ieq_u16(nm, p.name)) { ids[i] = p.id; break; }
            }
            if (ids[i] == DISPID_UNKNOWN) hr = DISP_E_UNKNOWNNAME;
        }
        return hr;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &iid, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (!(*piid == IID_NULL_fw)) return DISP_E_UNKNOWNINTERFACE;
        if (res && !tt_mem_writable(res, sizeof(*res))) return E_POINTER;
        bool is_get = (flags & 2 /* DISPATCH_PROPERTYGET */) != 0;
        bool is_put = (flags & (4 | 8) /* DISPATCH_PROPERTYPUT | PUTREF */) != 0;
        if (!is_get && !is_put) return DISP_E_MEMBERNOTFOUND;
        if (is_put) {
            DISPPARAMS dsnap{};
            if (!dp || !tt_peek_copy(&dsnap, dp, sizeof(dsnap)) || dsnap.cArgs != 1 || !dsnap.rgvarg)
                return (HRESULT)0x8002000E; /* DISP_E_BADPARAMCOUNT */
            VARIANT raw{};
            if (!tt_peek_copy(&raw, dsnap.rgvarg, sizeof(raw)))
                return (HRESULT)0x8002000E; /* DISP_E_BADPARAMCOUNT */
            if (id == 12) return put_Interfaces(raw);
            VARIANT v = raw;
            if (v.vt == (VT_BYREF | VT_VARIANT)) {
                if (!v.pvarVal || !tt_peek_copy(&v, v.pvarVal, sizeof(v))) return E_INVALIDARG;
                if (v.vt == (VT_BYREF | VT_VARIANT)) return E_INVALIDARG;
            }
            if (v.vt & VT_BYREF) {
                VARTYPE base = (VARTYPE)(v.vt & ~VT_BYREF);
                if (!v.byref) return E_INVALIDARG;
                VARIANT tmp{};
                tmp.vt = base;
                bool ok = false;
                switch (base) {
                case VT_BSTR: ok = tt_peek_copy(&tmp.bstrVal, v.byref, sizeof(BSTR)); break;
                case VT_I1: case VT_UI1: ok = tt_peek_copy(&tmp.bVal, v.byref, 1); break;
                case VT_I2: case VT_UI2: case VT_BOOL: ok = tt_peek_copy(&tmp.iVal, v.byref, 2); break;
                case VT_I4: case VT_INT: case VT_UI4: case VT_UINT: case VT_R4: case VT_ERROR:
                    ok = tt_peek_copy(&tmp.lVal, v.byref, 4); break;
                case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE:
                    ok = tt_peek_copy(&tmp.llVal, v.byref, 8); break;
                case VT_DISPATCH: case VT_UNKNOWN:
                    ok = tt_peek_copy(&tmp.byref, v.byref, sizeof(void *)); break;
                default: return (base & VT_ARRAY) ? (HRESULT)0x80020005 : E_INVALIDARG;
                }
                if (!ok) return E_INVALIDARG;
                v = tmp;
            }
            auto as_bstr = [&](BSTR *b) -> HRESULT {
                if (v.vt == VT_BSTR) { *b = v.bstrVal; return S_OK; }
                if (v.vt == VT_EMPTY || v.vt == VT_NULL) { *b = nullptr; return S_OK; }
                return (HRESULT)0x80020005; /* DISP_E_TYPEMISMATCH */
            };
            auto as_long = [&](LONG *lv) -> HRESULT {
                if (v.vt == VT_I4 || v.vt == VT_INT) { *lv = v.lVal; return S_OK; }
                if (v.vt == VT_I2) { *lv = v.iVal; return S_OK; }
                if (v.vt == VT_UI4 || v.vt == VT_UINT) { *lv = (LONG)v.ulVal; return S_OK; }
                return (HRESULT)0x80020005;
            };
            auto as_bool = [&](VARIANT_BOOL *bv) -> HRESULT {
                if (v.vt == VT_BOOL) { *bv = v.boolVal; return S_OK; }
                if (v.vt == VT_I4) { *bv = v.lVal ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
                return (HRESULT)0x80020005;
            };
            BSTR b = nullptr; LONG lv = 0; VARIANT_BOOL bv = VARIANT_FALSE; HRESULT hr;
            switch (id) {
            case 1:  return (hr = as_bstr(&b)) < 0 ? hr : put_Name(b);
            case 2:  return (hr = as_bstr(&b)) < 0 ? hr : put_Description(b);
            case 3:  return (hr = as_bstr(&b)) < 0 ? hr : put_ApplicationName(b);
            case 4:  return (hr = as_bstr(&b)) < 0 ? hr : put_ServiceName(b);
            case 5:  return (hr = as_long(&lv)) < 0 ? hr : put_Protocol(lv);
            case 6:  return (hr = as_bstr(&b)) < 0 ? hr : put_LocalPorts(b);
            case 7:  return (hr = as_bstr(&b)) < 0 ? hr : put_RemotePorts(b);
            case 8:  return (hr = as_bstr(&b)) < 0 ? hr : put_LocalAddresses(b);
            case 9:  return (hr = as_bstr(&b)) < 0 ? hr : put_RemoteAddresses(b);
            case 10: return (hr = as_bstr(&b)) < 0 ? hr : put_IcmpTypesAndCodes(b);
            case 11: return (hr = as_long(&lv)) < 0 ? hr : put_Direction((NET_FW_RULE_DIRECTION)lv);
            case 12: return put_Interfaces(v);
            case 13: return (hr = as_bstr(&b)) < 0 ? hr : put_InterfaceTypes(b);
            case 14: return (hr = as_bool(&bv)) < 0 ? hr : put_Enabled(bv);
            case 15: return (hr = as_bstr(&b)) < 0 ? hr : put_Grouping(b);
            case 16: return (hr = as_long(&lv)) < 0 ? hr : put_Profiles(lv);
            case 17: return (hr = as_bool(&bv)) < 0 ? hr : put_EdgeTraversal(bv);
            case 18: return (hr = as_long(&lv)) < 0 ? hr : put_Action((NET_FW_ACTION)lv);
            case 19: return (hr = as_long(&lv)) < 0 ? hr : put_EdgeTraversalOptions(lv);
            case 20: return (hr = as_bstr(&b)) < 0 ? hr : put_LocalAppPackageId(b);
            case 21: return (hr = as_bstr(&b)) < 0 ? hr : put_LocalUserOwner(b);
            case 22: return (hr = as_bstr(&b)) < 0 ? hr : put_LocalUserAuthorizedList(b);
            case 23: return (hr = as_bstr(&b)) < 0 ? hr : put_RemoteUserAuthorizedList(b);
            case 24: return (hr = as_bstr(&b)) < 0 ? hr : put_RemoteMachineAuthorizedList(b);
            case 25: return (hr = as_long(&lv)) < 0 ? hr : put_SecureFlags(lv);
            default: return DISP_E_MEMBERNOTFOUND;
            }
        }
        auto ret_bstr = [&](HRESULT hr, BSTR &b) -> HRESULT {
            if (hr < 0) return hr;
            if (!res) { tt_SysFreeString(b); return S_OK; }
            tt_VariantInit(res);
            res->vt = VT_BSTR;
            res->bstrVal = b;
            return S_OK;
        };
        auto ret_long = [&](HRESULT hr, LONG &lv) -> HRESULT {
            if (hr < 0) return hr;
            if (!res) return S_OK;
            tt_VariantInit(res);
            res->vt = VT_I4;
            res->lVal = lv;
            return S_OK;
        };
        auto ret_bool = [&](HRESULT hr, VARIANT_BOOL &bv) -> HRESULT {
            if (hr < 0) return hr;
            if (!res) return S_OK;
            tt_VariantInit(res);
            res->vt = VT_BOOL;
            res->boolVal = bv;
            return S_OK;
        };
        BSTR b = nullptr; LONG lv = 0; VARIANT_BOOL bv = VARIANT_FALSE;
        switch (id) {
        case 1:  return ret_bstr(get_Name(&b), b);
        case 2:  return ret_bstr(get_Description(&b), b);
        case 3:  return ret_bstr(get_ApplicationName(&b), b);
        case 4:  return ret_bstr(get_ServiceName(&b), b);
        case 5:  lv = read<true>([](const RuleData &d) { return d.protocol; }); return ret_long(S_OK, lv);
        case 6:  return ret_bstr(get_LocalPorts(&b), b);
        case 7:  return ret_bstr(get_RemotePorts(&b), b);
        case 8:  return ret_bstr(get_LocalAddresses(&b), b);
        case 9:  return ret_bstr(get_RemoteAddresses(&b), b);
        case 10: return ret_bstr(get_IcmpTypesAndCodes(&b), b);
        case 11: lv = (LONG)read<true>([](const RuleData &d) { return d.direction; }); return ret_long(S_OK, lv);
        case 12: if (!res) return S_OK; tt_VariantInit(res); return get_Interfaces(res);
        case 13: return ret_bstr(get_InterfaceTypes(&b), b);
        case 14: bv = vbool(read<true>([](const RuleData &d) { return d.enabled; })); return ret_bool(S_OK, bv);
        case 15: return ret_bstr(get_Grouping(&b), b);
        case 16: lv = read<true>([](const RuleData &d) { return d.profiles; }); return ret_long(S_OK, lv);
        case 17: bv = vbool(read<true>([](const RuleData &d) { return d.edge_traversal; })); return ret_bool(S_OK, bv);
        case 18: lv = (LONG)read<true>([](const RuleData &d) { return d.action; }); return ret_long(S_OK, lv);
        case 19: lv = read<true>([](const RuleData &d) { return d.edge_options; }); return ret_long(S_OK, lv);
        case 20: return ret_bstr(get_LocalAppPackageId(&b), b);
        case 21: return ret_bstr(get_LocalUserOwner(&b), b);
        case 22: return ret_bstr(get_LocalUserAuthorizedList(&b), b);
        case 23: return ret_bstr(get_RemoteUserAuthorizedList(&b), b);
        case 24: return ret_bstr(get_RemoteMachineAuthorizedList(&b), b);
        case 25: lv = read<true>([](const RuleData &d) { return d.secure_flags; }); return ret_long(S_OK, lv);
        default: return DISP_E_MEMBERNOTFOUND;
        }
    }

    HRESULT WINAPI get_Name(BSTR *v) override { return get_str(v, &RuleData::name); }
    HRESULT WINAPI put_Name(BSTR v) override
    {
        OptStr s;
        if (!s.assign_bstr(v)) return E_INVALIDARG;
        if (bound_ && (!s.set || s.val.empty())) return E_INVALIDARG;
        return mutate([&](RuleData &d) { d.name = s; return S_OK; }, false);
    }
    HRESULT WINAPI get_Description(BSTR *v) override { return get_str(v, &RuleData::desc); }
    HRESULT WINAPI put_Description(BSTR v) override { return put_str(v, &RuleData::desc); }
    HRESULT WINAPI get_ApplicationName(BSTR *v) override { return get_str(v, &RuleData::app_name); }
    HRESULT WINAPI put_ApplicationName(BSTR v) override { return put_str(v, &RuleData::app_name, true); }
    HRESULT WINAPI get_ServiceName(BSTR *v) override { return get_str(v, &RuleData::service_name); }
    HRESULT WINAPI put_ServiceName(BSTR v) override { return put_str(v, &RuleData::service_name, true); }
    HRESULT WINAPI get_Protocol(LONG *v) override { return get_val(v, &RuleData::protocol); }
    HRESULT WINAPI put_Protocol(LONG v) override
    {
        if (v < 0 || v > 256) return E_INVALIDARG;
        return mutate([&](RuleData &d) { d.protocol = v; return S_OK; }, true);
    }
    HRESULT WINAPI get_LocalPorts(BSTR *v) override { return get_str(v, &RuleData::local_ports); }
    HRESULT WINAPI put_LocalPorts(BSTR v) override { return put_str(v, &RuleData::local_ports, true); }
    HRESULT WINAPI get_RemotePorts(BSTR *v) override { return get_str(v, &RuleData::remote_ports); }
    HRESULT WINAPI put_RemotePorts(BSTR v) override { return put_str(v, &RuleData::remote_ports, true); }
    HRESULT WINAPI get_LocalAddresses(BSTR *v) override { return get_str(v, &RuleData::local_addrs); }
    HRESULT WINAPI put_LocalAddresses(BSTR v) override
    {
        OptStr s(u"*");
        if (v) {
            std::u16string tmp;
            if (!read_bstr_u16(v, tmp)) return E_INVALIDARG;
            if (!tmp.empty()) { s.set = true; s.val = std::move(tmp); }
        }
        return mutate([&](RuleData &d) { d.local_addrs = s; return S_OK; }, true);
    }
    HRESULT WINAPI get_RemoteAddresses(BSTR *v) override { return get_str(v, &RuleData::remote_addrs); }
    HRESULT WINAPI put_RemoteAddresses(BSTR v) override
    {
        OptStr s(u"*");
        if (v) {
            std::u16string tmp;
            if (!read_bstr_u16(v, tmp)) return E_INVALIDARG;
            if (!tmp.empty()) { s.set = true; s.val = std::move(tmp); }
        }
        return mutate([&](RuleData &d) { d.remote_addrs = s; return S_OK; }, true);
    }
    HRESULT WINAPI get_IcmpTypesAndCodes(BSTR *v) override { return get_str(v, &RuleData::icmp_codes); }
    HRESULT WINAPI put_IcmpTypesAndCodes(BSTR v) override { return put_str(v, &RuleData::icmp_codes, true); }
    HRESULT WINAPI get_Direction(NET_FW_RULE_DIRECTION *v) override { return get_val(v, &RuleData::direction); }
    HRESULT WINAPI put_Direction(NET_FW_RULE_DIRECTION v) override
    {
        if (v != NET_FW_RULE_DIR_IN && v != NET_FW_RULE_DIR_OUT) return E_INVALIDARG;
        return mutate([&](RuleData &d) { d.direction = v; return S_OK; }, true);
    }
    HRESULT WINAPI get_Interfaces(VARIANT *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        return variant_out(read<true>([](const RuleData &d) { return d.interfaces; }), v);
    }
    HRESULT WINAPI put_Interfaces(VARIANT v) override
    {
        SharedVariant nv;
        HRESULT hr = capture_value_variant(v, nv);
        if (hr < 0) return hr;
        /* swap: nv leaves holding the replaced value, released here after the lock */
        return mutate([&](RuleData &d) { d.interfaces.swap(nv); return S_OK; }, true);
    }
    HRESULT WINAPI get_InterfaceTypes(BSTR *v) override { return get_str(v, &RuleData::interface_types); }
    HRESULT WINAPI put_InterfaceTypes(BSTR v) override
    {
        OptStr s(u"All");
        if (v) {
            std::u16string tmp;
            if (!read_bstr_u16(v, tmp)) return E_INVALIDARG;
            if (!tmp.empty()) { s.set = true; s.val = std::move(tmp); }
        }
        return mutate([&](RuleData &d) { d.interface_types = s; return S_OK; }, true);
    }
    HRESULT WINAPI get_Enabled(VARIANT_BOOL *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = vbool(read([](const RuleData &d) { return d.enabled; }));
        return S_OK;
    }
    HRESULT WINAPI put_Enabled(VARIANT_BOOL v) override { return mutate([&](RuleData &d) { d.enabled = (v != VARIANT_FALSE); return S_OK; }); }
    HRESULT WINAPI get_Grouping(BSTR *v) override { return get_str(v, &RuleData::grouping); }
    HRESULT WINAPI put_Grouping(BSTR v) override { return put_str(v, &RuleData::grouping); }
    HRESULT WINAPI get_Profiles(LONG *v) override { return get_val(v, &RuleData::profiles); }
    HRESULT WINAPI put_Profiles(LONG v) override
    {
        if (!valid_profile2_mask(v)) return E_INVALIDARG;
        return mutate([&](RuleData &d) { d.profiles = v; return S_OK; }, true);
    }
    HRESULT WINAPI get_EdgeTraversal(VARIANT_BOOL *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = vbool(read([](const RuleData &d) { return d.edge_traversal; }));
        return S_OK;
    }
    HRESULT WINAPI put_EdgeTraversal(VARIANT_BOOL v) override
    {
        return mutate([&](RuleData &d) { d.edge_traversal = (v != VARIANT_FALSE); d.edge_options = d.edge_traversal ? 1 : 0; return S_OK; }, true);
    }
    HRESULT WINAPI get_Action(NET_FW_ACTION *v) override { return get_val(v, &RuleData::action); }
    HRESULT WINAPI put_Action(NET_FW_ACTION v) override
    {
        if (v != NET_FW_ACTION_BLOCK && v != NET_FW_ACTION_ALLOW) return E_INVALIDARG;
        return mutate([&](RuleData &d) { d.action = v; return S_OK; });
    }
    /* INetFwRule2 */
    HRESULT WINAPI get_EdgeTraversalOptions(LONG *v) override { return get_val(v, &RuleData::edge_options); }
    HRESULT WINAPI put_EdgeTraversalOptions(LONG v) override
    {
        if (v < 0 || v > 3) return E_INVALIDARG;
        return mutate([&](RuleData &d) { d.edge_options = v; d.edge_traversal = (v == 1); return S_OK; }, true);
    }
    /* INetFwRule3 */
    HRESULT WINAPI get_LocalAppPackageId(BSTR *v) override { return get_str(v, &RuleData::local_app_pkg_id); }
    HRESULT WINAPI put_LocalAppPackageId(BSTR v) override { return put_str(v, &RuleData::local_app_pkg_id, true); }
    HRESULT WINAPI get_LocalUserOwner(BSTR *v) override { return get_str(v, &RuleData::local_user_owner); }
    HRESULT WINAPI put_LocalUserOwner(BSTR v) override { return put_str(v, &RuleData::local_user_owner, true); }
    HRESULT WINAPI get_LocalUserAuthorizedList(BSTR *v) override { return get_str(v, &RuleData::local_user_auth); }
    HRESULT WINAPI put_LocalUserAuthorizedList(BSTR v) override { return put_str(v, &RuleData::local_user_auth, true); }
    HRESULT WINAPI get_RemoteUserAuthorizedList(BSTR *v) override { return get_str(v, &RuleData::remote_user_auth); }
    HRESULT WINAPI put_RemoteUserAuthorizedList(BSTR v) override { return put_str(v, &RuleData::remote_user_auth, true); }
    HRESULT WINAPI get_RemoteMachineAuthorizedList(BSTR *v) override { return get_str(v, &RuleData::remote_machine_auth); }
    HRESULT WINAPI put_RemoteMachineAuthorizedList(BSTR v) override { return put_str(v, &RuleData::remote_machine_auth, true); }
    HRESULT WINAPI get_SecureFlags(LONG *v) override { return get_val(v, &RuleData::secure_flags); }
    HRESULT WINAPI put_SecureFlags(LONG v) override { return mutate([&](RuleData &d) { d.secure_flags = v; return S_OK; }, true); }
};

/* Reads a rule from any INetFwRule implementation (also the program's own) and checks it like the setters do.
 * Calls program code: never with a lock held. */
HRESULT read_rule_from_com(INetFwRule *rule, RuleData &out)
{
    if (!tt_probe_com_slots(rule, { 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29, 31, 33, 35, 37, 39, 41 }))
        return E_INVALIDARG;
    tt::CallRefs refs;
    auto grab_bstr = [](auto getter, OptStr &dst) -> bool {
        BSTR b = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = getter(&b); }
        if (hr == S_OK) {
            bool ok = dst.assign_bstr(b);
            tt_SysFreeString(b);
            return ok;
        }
        return true;
    };
    if (!grab_bstr([&](BSTR *b) { return rule->get_Name(b); }, out.name)) return E_INVALIDARG;
    if (!out.name.set || out.name.val.empty()) return E_INVALIDARG;
    if (!grab_bstr([&](BSTR *b) { return rule->get_Description(b); }, out.desc)) return E_INVALIDARG;
    if (!grab_bstr([&](BSTR *b) { return rule->get_ApplicationName(b); }, out.app_name)) return E_INVALIDARG;
    if (!grab_bstr([&](BSTR *b) { return rule->get_ServiceName(b); }, out.service_name)) return E_INVALIDARG;
    { LONG v_prot = out.protocol; { tt::AppCall app; rule->get_Protocol(&v_prot); } out.protocol = v_prot; }
    if (!grab_bstr([&](BSTR *b) { return rule->get_LocalPorts(b); }, out.local_ports)) return E_INVALIDARG;
    if (!grab_bstr([&](BSTR *b) { return rule->get_RemotePorts(b); }, out.remote_ports)) return E_INVALIDARG;
    if (!grab_bstr([&](BSTR *b) { return rule->get_LocalAddresses(b); }, out.local_addrs)) return E_INVALIDARG;
    if (!grab_bstr([&](BSTR *b) { return rule->get_RemoteAddresses(b); }, out.remote_addrs)) return E_INVALIDARG;
    if (!grab_bstr([&](BSTR *b) { return rule->get_IcmpTypesAndCodes(b); }, out.icmp_codes)) return E_INVALIDARG;
    { NET_FW_RULE_DIRECTION v_dir = out.direction; { tt::AppCall app; rule->get_Direction(&v_dir); } out.direction = v_dir; }
    VARIANT v; tt_VariantInit(&v);
    HRESULT ihr;
    { tt::AppCall app; ihr = rule->get_Interfaces(&v); }
    if (ihr == S_OK) {
        tt::Box<OwnedVariant> v_box;
        if (!v_box) { tt_VariantClear(&v); return E_OUTOFMEMORY; }
        v_box->v = v;
        tt_VariantInit(&v);
        HRESULT hr = capture_value_variant(v_box->v, out.interfaces);
        if (hr < 0) return hr;
    }
    if (!grab_bstr([&](BSTR *b) { return rule->get_InterfaceTypes(b); }, out.interface_types)) return E_INVALIDARG;
    VARIANT_BOOL vb = VARIANT_FALSE;
    HRESULT ehr;
    { tt::AppCall app; ehr = rule->get_Enabled(&vb); }
    if (ehr == S_OK) out.enabled = (vb != VARIANT_FALSE);
    if (!grab_bstr([&](BSTR *b) { return rule->get_Grouping(b); }, out.grouping)) return E_INVALIDARG;
    { LONG v_prof = out.profiles; { tt::AppCall app; rule->get_Profiles(&v_prof); } out.profiles = v_prof; }
    vb = VARIANT_FALSE;
    { tt::AppCall app; ehr = rule->get_EdgeTraversal(&vb); }
    if (ehr == S_OK) out.edge_traversal = (vb != VARIANT_FALSE);
    out.edge_options = out.edge_traversal ? 1 : 0;
    { NET_FW_ACTION v_act = out.action; { tt::AppCall app; rule->get_Action(&v_act); } out.action = v_act; }

    INetFwRule2 *r2 = nullptr;
    HRESULT q2;
    {
        StackGuid sg(IID_INetFwRule2);
        if (!sg) return E_OUTOFMEMORY;
        tt::AppCall app;
        q2 = rule->QueryInterface(sg, (void **)&r2);
    }
    if (q2 == S_OK && r2) {
        refs.hold(r2, [](void *p) { tt::com_release_safe(static_cast<INetFwRule2 *>(p)); });
        if (tt_probe_com_slots(r2, { 43 })) {
            LONG opt = out.edge_options;
            HRESULT ohr;
            { tt::AppCall app; ohr = r2->get_EdgeTraversalOptions(&opt); }
            if (ohr == S_OK) { out.edge_options = opt; out.edge_traversal = (opt == 1); }
        }
        refs.undo(r2);
    }
    INetFwRule3 *r3 = nullptr;
    HRESULT q3;
    {
        StackGuid sg(IID_INetFwRule3);
        if (!sg) return E_OUTOFMEMORY;
        tt::AppCall app;
        q3 = rule->QueryInterface(sg, (void **)&r3);
    }
    if (q3 == S_OK && r3) {
        refs.hold(r3, [](void *p) { tt::com_release_safe(static_cast<INetFwRule3 *>(p)); });
        if (tt_probe_com_slots(r3, { 45, 47, 49, 51, 53, 55 })) {
            if (!grab_bstr([&](BSTR *b) { return r3->get_LocalAppPackageId(b); }, out.local_app_pkg_id) ||
                !grab_bstr([&](BSTR *b) { return r3->get_LocalUserOwner(b); }, out.local_user_owner) ||
                !grab_bstr([&](BSTR *b) { return r3->get_LocalUserAuthorizedList(b); }, out.local_user_auth) ||
                !grab_bstr([&](BSTR *b) { return r3->get_RemoteUserAuthorizedList(b); }, out.remote_user_auth) ||
                !grab_bstr([&](BSTR *b) { return r3->get_RemoteMachineAuthorizedList(b); }, out.remote_machine_auth))
                return E_INVALIDARG;
            LONG v_sf = out.secure_flags;
            { tt::AppCall app; r3->get_SecureFlags(&v_sf); }
            out.secure_flags = v_sf;
        }
        refs.undo(r3);
    }
    /* the same ranges FwRule's setters accept */
    if (out.protocol < 0 || out.protocol > 256) return E_INVALIDARG;
    if (out.direction != NET_FW_RULE_DIR_IN && out.direction != NET_FW_RULE_DIR_OUT) return E_INVALIDARG;
    if (out.action != NET_FW_ACTION_BLOCK && out.action != NET_FW_ACTION_ALLOW) return E_INVALIDARG;
    if (!valid_profile2_mask(out.profiles)) return E_INVALIDARG;
    if (out.edge_options < 0 || out.edge_options > 3) return E_INVALIDARG;
    return S_OK;
}

/* ---- FwRules ---- */
class FwRules final : public tt::Com<FwRules, INetFwRules> {
    bool is_restriction_ = false;
    std::vector<RuleData> &vec_locked(FwState &st) { return is_restriction_ ? st.restriction_rules : st.main_rules; }
public:
    explicit FwRules(bool restriction = false) : is_restriction_(restriction) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwRules }); }
    FW_DISPATCH_IMPL(INetFwRules)

    HRESULT WINAPI get_Count(LONG *count) override
    {
        if (!tt_probe_write_obj(count)) return E_POINTER;
        FwState &st = fw_state();
        st.ensure_loaded();
        *count = locked(st.lock, [&] { return (LONG)vec_locked(st).size(); });
        return S_OK;
    }
    HRESULT WINAPI Add(INetFwRule *rule) override
    {
        if (!rule) return E_POINTER;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        tt::Box<RuleData> rd_box;
        if (!rd_box) return E_OUTOFMEMORY;
        RuleData &rd = *rd_box;
        HRESULT hr = read_rule_from_com(rule, rd);
        if (hr < 0) return hr;
        if (rd.action == NET_FW_ACTION_BLOCK) return HR_NOT_SUPPORTED;
        FwState &st = fw_state();
        st.ensure_loaded();
        RuleData displaced;   /* a replaced rule, released after the lock */
        std::u16string reg_id;
        {
            tt::SysvScopedLock g(st.lock);
            auto &vec = vec_locked(st);
            bool replaced = false;
            for (auto &existing : vec) {
                if (ieq_u16(existing.name.val, rd.name.val)) {
                    if (!tt::try_str_reserve(rd.reg_id, existing.reg_id.size()) ||
                        !tt::try_str_reserve(reg_id, existing.reg_id.size()))
                        return E_OUTOFMEMORY;
                    rd.id = existing.id;
                    rd.reg_id = existing.reg_id;
                    reg_id = existing.reg_id;
                    displaced = std::move(existing);
                    existing = std::move(rd);
                    replaced = true;
                    break;
                }
            }
            if (!replaced) {
                std::u16string rid;
                if (!is_restriction_ && (!tt::try_str_reserve(rid, 38u) || !tt::try_str_reserve(reg_id, 38u)))
                    return E_OUTOFMEMORY;
                if (!tt::try_vec_grow(vec, vec.size() + 1u)) return E_OUTOFMEMORY;
                if (!is_restriction_) {
                    if (!st.make_reg_id_locked(rid) || !tt::try_str_reserve(reg_id, rid.size()))
                        return E_OUTOFMEMORY;
                    reg_id = rid;
                }
                rd.id = st.next_id++;
                rd.reg_id = std::move(rid);
                vec.push_back(std::move(rd));
            }
        }
        if (!is_restriction_) st.persist_rules({ reg_id });
        return S_OK;
    }
    HRESULT WINAPI Remove(BSTR name) override
    {
        std::u16string target;
        if (!name || !read_bstr_u16(name, target) || target.empty()) return E_INVALIDARG;
        FwState &st = fw_state();
        st.ensure_loaded();
        std::vector<RuleData> removed;   /* released after the lock */
        {
            tt::SysvScopedLock g(st.lock);
            auto &vec = vec_locked(st);
            size_t match_cnt = 0;
            for (const auto &r : vec) if (ieq_u16(r.name.val, target)) match_cnt++;
            if (match_cnt) {
                if (!tt::try_vec_grow(removed, match_cnt)) return E_OUTOFMEMORY;
                for (auto it = vec.begin(); it != vec.end(); ) {
                    if (ieq_u16(it->name.val, target)) {
                        removed.push_back(std::move(*it));
                        it = vec.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
        }
        if (!is_restriction_ && !removed.empty()) {
            std::vector<std::u16string> ids;
            if (!tt::try_vec_grow(ids, removed.size())) return E_OUTOFMEMORY;
            for (const auto &r : removed) {
                std::u16string rid;
                if (!tt::try_str_reserve(rid, r.reg_id.size())) return E_OUTOFMEMORY;
                rid = r.reg_id;
                ids.push_back(std::move(rid));
            }
            st.persist_rules(ids);
        }
        return S_OK;
    }
    HRESULT WINAPI Item(BSTR name, INetFwRule **rule) override
    {
        if (!tt_probe_out_ptr((void **)rule)) return E_POINTER;
        std::u16string target;
        if (!name || !read_bstr_u16(name, target) || target.empty()) return E_INVALIDARG;
        FwState &st = fw_state();
        st.ensure_loaded();
        RuleData snap;
        bool found = false;
        {
            tt::SysvScopedLock g(st.lock);
            for (const auto &r : vec_locked(st)) {
                if (ieq_u16(r.name.val, target)) { snap = r; found = true; break; }
            }
        }
        if (!found) return HR_FILE_NOT_FOUND;
        return hnet_poke_new(rule, new (std::nothrow) FwRule(std::move(snap), true, is_restriction_));
    }
    HRESULT WINAPI get__NewEnum(IUnknown **newEnum) override
    {
        if (!tt_probe_out_ptr((void **)newEnum)) return E_POINTER;
        FwState &st = fw_state();
        st.ensure_loaded();
        std::vector<RuleData> snap = locked<true>(st.lock, [&] { return vec_locked(st); });
        std::vector<IDispatch *> items;
        items.reserve(snap.size());
        for (auto &r : snap) {
            auto *o = new (std::nothrow) FwRule(std::move(r), true, is_restriction_);
            if (!o) { for (auto *p : items) p->Release(); return E_OUTOFMEMORY; }
            items.push_back(o);
        }
        return hnet_poke_enum(newEnum, items);
    }
};

/* ---- FwServiceRestriction ---- */
class FwServiceRestriction final : public tt::Com<FwServiceRestriction, INetFwServiceRestriction> {
    tt::ComPtr<FwRules> rules_;
public:
    explicit FwServiceRestriction(FwRules *r) : rules_(r) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwServiceRestriction });
    }
    FW_DISPATCH_IMPL(INetFwServiceRestriction)

    HRESULT WINAPI RestrictService(BSTR serviceName, BSTR appName, VARIANT_BOOL restrictService,
                                   VARIANT_BOOL serviceSidRestricted) override
    {
        std::u16string svc, app;
        if (!serviceName || !read_bstr_u16(serviceName, svc) || svc.empty() ||
            !appName || !read_bstr_u16(appName, app) || app.empty()) return E_INVALIDARG;
        if (restrictService != VARIANT_FALSE) return HR_NOT_SUPPORTED;
        FwState &st = fw_state();
        tt::SysvScopedLock g(st.lock);
        for (auto &e : st.restricted_services) {
            if (ieq_u16(e.service_name, svc) && ieq_u16(e.app_name, app)) {
                e.restricted = false;
                e.sid_restricted = (serviceSidRestricted != VARIANT_FALSE);
                return S_OK;
            }
        }
        if (!tt::try_vec_grow(st.restricted_services, st.restricted_services.size() + 1))
            return E_OUTOFMEMORY;
        st.restricted_services.push_back({ std::move(svc), std::move(app), false, serviceSidRestricted != VARIANT_FALSE });
        return S_OK;
    }
    HRESULT WINAPI ServiceRestricted(BSTR serviceName, BSTR appName, VARIANT_BOOL *serviceRestricted) override
    {
        if (!tt_probe_write_obj(serviceRestricted)) return E_POINTER;
        *serviceRestricted = VARIANT_FALSE;
        std::u16string svc, app;
        if (!serviceName || !read_bstr_u16(serviceName, svc) || svc.empty() ||
            !appName || !read_bstr_u16(appName, app) || app.empty()) return E_INVALIDARG;
        FwState &st = fw_state();
        bool restricted = locked<true>(st.lock, [&] {
            for (const auto &e : st.restricted_services)
                if (ieq_u16(e.service_name, svc) && ieq_u16(e.app_name, app)) return e.restricted;
            return false;
        });
        *serviceRestricted = vbool(restricted);
        return S_OK;
    }
    HRESULT WINAPI get_Rules(INetFwRules **rules) override
    {
        if (!tt_probe_out_ptr((void **)rules)) return E_POINTER;
        rules_->AddRef();
        return hnet_poke_new(rules, rules_.get());
    }
};

/* Profile getters and setters shared by INetFwPolicy2 (by NET_FW_PROFILE_TYPE2) and INetFwProfile (by index):
 * the value is read under the state lock and stored to the program's pointer after it is released; setters
 * then persist the changed profiles with no state lock held. */
template <class T, class Fn> HRESULT get_profile(int idx, T *out, Fn &&fn)
{
    if (!tt_probe_write_obj(out)) return E_POINTER;
    if (idx < 0 || idx > 2) return E_INVALIDARG;
    FwState &st = fw_state();
    st.ensure_loaded();
    *out = locked(st.lock, [&] { return fn((const ProfileData &)st.profiles[idx]); });
    return S_OK;
}
template <bool Sysv = true, class Fn, class Refuse> HRESULT set_profiles(int mask, Fn &&fn, Refuse &&refuse)
{
    FwState &st = fw_state();
    st.ensure_loaded();
    {
        std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> g(st.lock);
        for (int i = 0; i < 3; i++) if (mask & (1 << i) && refuse(st.profiles[i])) return HR_NOT_SUPPORTED;
        for (int i = 0; i < 3; i++) if (mask & (1 << i)) fn(st.profiles[i]);
    }
    st.persist_profiles(mask);
    return S_OK;
}
template <bool Sysv = true, class Fn> HRESULT set_profiles(int mask, Fn &&fn) { return set_profiles<Sysv>(mask, fn, [](const ProfileData &) { return false; }); }
/* a setting with a value that blocks traffic: that is refused for a profile that does not have it already */
template <bool Sysv = true, class T> HRESULT set_profiles_may_block(int mask, T ProfileData::*m, T v, T blocks)
{
    return set_profiles<Sysv>(mask, [=](ProfileData &p) { p.*m = v; }, [=](const ProfileData &p) { return v == blocks && p.*m != blocks; });
}

/* ---- FwPolicy2 ---- */
class FwPolicy2 final : public tt::Com<FwPolicy2, INetFwPolicy2> {
    tt::ComPtr<FwRules> rules_;
    template <class Fn> static HRESULT set2(NET_FW_PROFILE_TYPE2 pt, Fn &&fn)
    {
        if (!valid_profile2_mask(pt)) return E_INVALIDARG;
        return set_profiles(normalize_profile2_mask(pt), fn);
    }
public:
    explicit FwPolicy2(FwRules *r) : rules_(r) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwPolicy2 });
    }
    FW_DISPATCH_IMPL(INetFwPolicy2)

    HRESULT WINAPI get_CurrentProfileTypes(LONG *profile) override
    {
        if (!tt_probe_write_obj(profile)) return E_POINTER;
        *profile = NET_FW_PROFILE2_PRIVATE;
        return S_OK;
    }
    HRESULT WINAPI get_FirewallEnabled(NET_FW_PROFILE_TYPE2 pt, VARIANT_BOOL *enabled) override
    {
        return get_profile(profile2_to_idx(pt), enabled, [](const ProfileData &p) { return vbool(p.firewall_enabled); });
    }
    HRESULT WINAPI put_FirewallEnabled(NET_FW_PROFILE_TYPE2 pt, VARIANT_BOOL enabled) override
    {
        return set2(pt, [&](ProfileData &p) { p.firewall_enabled = (enabled != VARIANT_FALSE); });
    }
    HRESULT WINAPI get_ExcludedInterfaces(NET_FW_PROFILE_TYPE2 pt, VARIANT *interfaces) override
    {
        if (!tt_probe_write_obj(interfaces)) return E_POINTER;
        int idx = profile2_to_idx(pt);
        if (idx < 0) return E_INVALIDARG;
        FwState &st = fw_state();
        st.ensure_loaded();
        SharedVariant sv = locked<true>(st.lock, [&] { return st.profiles[idx].excluded_interfaces; });
        return variant_out(sv, interfaces);
    }
    HRESULT WINAPI put_ExcludedInterfaces(NET_FW_PROFILE_TYPE2 pt, VARIANT interfaces) override
    {
        if (!valid_profile2_mask(pt)) return E_INVALIDARG;
        int mask = normalize_profile2_mask(pt);
        SharedVariant nv;
        HRESULT hr = capture_value_variant(interfaces, nv);
        if (hr < 0) return hr;
        SharedVariant olds[3];   /* replaced values, released after the lock */
        FwState &st = fw_state();
        st.ensure_loaded();
        tt::SysvScopedLock g(st.lock);
        for (int i = 0; i < 3; i++) {
            if (mask & (1 << i)) {
                olds[i] = std::move(st.profiles[i].excluded_interfaces);
                st.profiles[i].excluded_interfaces = nv;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI get_BlockAllInboundTraffic(NET_FW_PROFILE_TYPE2 pt, VARIANT_BOOL *block) override
    {
        return get_profile(profile2_to_idx(pt), block, [](const ProfileData &p) { return vbool(p.block_all_inbound); });
    }
    HRESULT WINAPI put_BlockAllInboundTraffic(NET_FW_PROFILE_TYPE2 pt, VARIANT_BOOL block) override
    {
        if (!valid_profile2_mask(pt)) return E_INVALIDARG;
        return set_profiles_may_block(normalize_profile2_mask(pt), &ProfileData::block_all_inbound, block != VARIANT_FALSE, true);
    }
    HRESULT WINAPI get_NotificationsDisabled(NET_FW_PROFILE_TYPE2 pt, VARIANT_BOOL *disabled) override
    {
        return get_profile(profile2_to_idx(pt), disabled, [](const ProfileData &p) { return vbool(p.notifications_disabled); });
    }
    HRESULT WINAPI put_NotificationsDisabled(NET_FW_PROFILE_TYPE2 pt, VARIANT_BOOL disabled) override
    {
        return set2(pt, [&](ProfileData &p) { p.notifications_disabled = (disabled != VARIANT_FALSE); });
    }
    HRESULT WINAPI get_UnicastResponsesToMulticastBroadcastDisabled(NET_FW_PROFILE_TYPE2 pt, VARIANT_BOOL *disabled) override
    {
        return get_profile(profile2_to_idx(pt), disabled, [](const ProfileData &p) { return vbool(p.unicast_disabled); });
    }
    HRESULT WINAPI put_UnicastResponsesToMulticastBroadcastDisabled(NET_FW_PROFILE_TYPE2 pt, VARIANT_BOOL disabled) override
    {
        return set2(pt, [&](ProfileData &p) { p.unicast_disabled = (disabled != VARIANT_FALSE); });
    }
    HRESULT WINAPI get_Rules(INetFwRules **rules) override
    {
        if (!tt_probe_out_ptr((void **)rules)) return E_POINTER;
        rules_->AddRef();
        return hnet_poke_new(rules, rules_.get());
    }
    HRESULT WINAPI get_ServiceRestriction(INetFwServiceRestriction **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        FwRules *r = new (std::nothrow) FwRules(true);
        if (!r) return E_OUTOFMEMORY;
        auto *sr = new (std::nothrow) FwServiceRestriction(r);
        if (!sr) { r->Release(); return E_OUTOFMEMORY; }
        return hnet_poke_new(out, sr);
    }
    HRESULT WINAPI EnableRuleGroup(LONG bitmask, BSTR group, VARIANT_BOOL enable) override
    {
        std::u16string grp;
        if (!valid_profile2_mask(bitmask) || !group || !read_bstr_u16(group, grp) || grp.empty()) return E_INVALIDARG;
        int mask = normalize_profile2_mask(bitmask);
        FwState &st = fw_state();
        st.ensure_loaded();
        std::vector<std::u16string> changed;
        {
            tt::SysvScopedLock g(st.lock);
            const auto in_group = [&](const RuleData &r) { return r.grouping.set && ieq_u16(r.grouping.val, grp) && (normalize_profile2_mask(r.profiles) & mask); };
            if (enable != VARIANT_FALSE)
                for (const auto &r : st.main_rules) if (r.action == NET_FW_ACTION_BLOCK && !r.enabled && in_group(r)) return HR_NOT_SUPPORTED;
            for (auto &r : st.main_rules) {
                if (in_group(r)) {
                    if (!tt::try_vec_grow(changed, changed.size() + 1u)) return E_OUTOFMEMORY;
                    std::u16string rid;
                    if (!tt::try_str_reserve(rid, r.reg_id.size())) return E_OUTOFMEMORY;
                    rid = r.reg_id;
                    changed.push_back(std::move(rid));
                }
            }
            for (auto &r : st.main_rules)
                if (in_group(r)) r.enabled = (enable != VARIANT_FALSE);
        }
        if (changed.empty()) return HR_FILE_NOT_FOUND;
        st.persist_rules(changed);
        return S_OK;
    }
    HRESULT WINAPI IsRuleGroupEnabled(LONG bitmask, BSTR group, VARIANT_BOOL *enabled) override
    {
        if (!tt_probe_write_obj(enabled)) return E_POINTER;
        *enabled = VARIANT_FALSE;
        std::u16string grp;
        if (!valid_profile2_mask(bitmask) || !group || !read_bstr_u16(group, grp) || grp.empty()) return E_INVALIDARG;
        int mask = normalize_profile2_mask(bitmask);
        FwState &st = fw_state();
        st.ensure_loaded();
        size_t total = 0, on = 0;
        {
            tt::SysvScopedLock g(st.lock);
            for (const auto &r : st.main_rules) {
                if (r.grouping.set && ieq_u16(r.grouping.val, grp) && (normalize_profile2_mask(r.profiles) & mask)) {
                    total++;
                    if (r.enabled) on++;
                }
            }
        }
        if (total == 0 || on == 0) return S_OK;
        *enabled = VARIANT_TRUE;
        return (on == total) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI RestoreLocalFirewallDefaults() override
    {
        fw_state().restore_defaults();
        return S_OK;
    }
    HRESULT WINAPI get_DefaultInboundAction(NET_FW_PROFILE_TYPE2 pt, NET_FW_ACTION *action) override
    {
        return get_profile(profile2_to_idx(pt), action, [](const ProfileData &p) { return p.default_inbound; });
    }
    HRESULT WINAPI put_DefaultInboundAction(NET_FW_PROFILE_TYPE2 pt, NET_FW_ACTION action) override
    {
        if (action != NET_FW_ACTION_BLOCK && action != NET_FW_ACTION_ALLOW) return E_INVALIDARG;
        if (!valid_profile2_mask(pt)) return E_INVALIDARG;
        return set_profiles_may_block<false>(normalize_profile2_mask(pt), &ProfileData::default_inbound, action, NET_FW_ACTION_BLOCK);
    }
    HRESULT WINAPI get_DefaultOutboundAction(NET_FW_PROFILE_TYPE2 pt, NET_FW_ACTION *action) override
    {
        return get_profile(profile2_to_idx(pt), action, [](const ProfileData &p) { return p.default_outbound; });
    }
    HRESULT WINAPI put_DefaultOutboundAction(NET_FW_PROFILE_TYPE2 pt, NET_FW_ACTION action) override
    {
        if (action != NET_FW_ACTION_BLOCK && action != NET_FW_ACTION_ALLOW) return E_INVALIDARG;
        if (!valid_profile2_mask(pt)) return E_INVALIDARG;
        return set_profiles_may_block<false>(normalize_profile2_mask(pt), &ProfileData::default_outbound, action, NET_FW_ACTION_BLOCK);
    }
    HRESULT WINAPI get_IsRuleGroupCurrentlyEnabled(BSTR group, VARIANT_BOOL *enabled) override
    {
        return IsRuleGroupEnabled(NET_FW_PROFILE2_PRIVATE, group, enabled);
    }
    HRESULT WINAPI get_LocalPolicyModifyState(NET_FW_MODIFY_STATE *modifyState) override
    {
        return get_profile(1, modifyState, [](const ProfileData &p) {
            return p.block_all_inbound ? NET_FW_MODIFY_STATE_INBOUND_BLOCKED : NET_FW_MODIFY_STATE_OK;
        });
    }
};

/* ---- FwOpenPort & FwOpenPorts ---- */
class FwOpenPort final : public tt::Com<FwOpenPort, INetFwOpenPort> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    OpenPortData d_;
    template <class T> HRESULT get_val(T *v, T OpenPortData::*m)
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = locked(lock_, [&] { return d_.*m; });
        return S_OK;
    }
public:
    FwOpenPort() = default;
    explicit FwOpenPort(OpenPortData &&d) : d_(std::move(d)) {}
    ~FwOpenPort() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwOpenPort }); }
    FW_DISPATCH_IMPL(INetFwOpenPort)

    HRESULT WINAPI get_Name(BSTR *v) override { return locked<true>(lock_, [&] { return d_.name; }).to_bstr(v); }
    HRESULT WINAPI put_Name(BSTR v) override { OptStr s; if (!s.assign_bstr(v)) return E_INVALIDARG; tt::SysvScopedLock g(lock_); d_.name = std::move(s); return S_OK; }
    HRESULT WINAPI get_IpVersion(NET_FW_IP_VERSION *v) override { return get_val(v, &OpenPortData::ip_version); }
    HRESULT WINAPI put_IpVersion(NET_FW_IP_VERSION v) override
    {
        if (v < NET_FW_IP_VERSION_V4 || v >= NET_FW_IP_VERSION_MAX) return E_INVALIDARG;
        tt::ScopedLock g(lock_); d_.ip_version = v; return S_OK;
    }
    HRESULT WINAPI get_Protocol(NET_FW_IP_PROTOCOL *v) override { return get_val(v, &OpenPortData::protocol); }
    HRESULT WINAPI put_Protocol(NET_FW_IP_PROTOCOL v) override
    {
        if (v != NET_FW_IP_PROTOCOL_TCP && v != NET_FW_IP_PROTOCOL_UDP) return E_INVALIDARG;
        tt::ScopedLock g(lock_); d_.protocol = v; return S_OK;
    }
    HRESULT WINAPI get_Port(LONG *v) override { return get_val(v, &OpenPortData::port); }
    HRESULT WINAPI put_Port(LONG v) override
    {
        if (v <= 0 || v > 65535) return E_INVALIDARG;
        tt::ScopedLock g(lock_); d_.port = v; return S_OK;
    }
    HRESULT WINAPI get_Scope(NET_FW_SCOPE *v) override { return get_val(v, &OpenPortData::scope); }
    HRESULT WINAPI put_Scope(NET_FW_SCOPE v) override
    {
        tt::SysvScopedLock g(lock_);
        if (v == NET_FW_SCOPE_ALL) { d_.scope = v; d_.remote_addrs = OptStr(u"*"); return S_OK; }
        if (v == NET_FW_SCOPE_LOCAL_SUBNET) { d_.scope = v; d_.remote_addrs = OptStr(u"LocalSubNet"); return S_OK; }
        return E_INVALIDARG;
    }
    HRESULT WINAPI get_RemoteAddresses(BSTR *v) override { return locked<true>(lock_, [&] { return d_.remote_addrs; }).to_bstr(v); }
    HRESULT WINAPI put_RemoteAddresses(BSTR v) override
    {
        std::u16string s;
        if (!v || !read_bstr_u16(v, s) || s.empty()) return E_INVALIDARG;
        tt::SysvScopedLock g(lock_);
        d_.remote_addrs.set = true; d_.remote_addrs.val = s;
        if (s == u"*") d_.scope = NET_FW_SCOPE_ALL;
        else if (ieq_u16(s, u"LocalSubNet")) d_.scope = NET_FW_SCOPE_LOCAL_SUBNET;
        else d_.scope = NET_FW_SCOPE_CUSTOM;
        return S_OK;
    }
    HRESULT WINAPI get_Enabled(VARIANT_BOOL *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = vbool(locked(lock_, [&] { return d_.enabled; }));
        return S_OK;
    }
    HRESULT WINAPI put_Enabled(VARIANT_BOOL v) override { tt::ScopedLock g(lock_); d_.enabled = (v != VARIANT_FALSE); return S_OK; }
    HRESULT WINAPI get_BuiltIn(VARIANT_BOOL *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = vbool(locked(lock_, [&] { return d_.built_in; }));
        return S_OK;
    }
};

class FwOpenPorts final : public tt::Com<FwOpenPorts, INetFwOpenPorts> {
    int prof_idx_;
    int svc_idx_; /* -1 for profile globally open ports, 0..2 for a service's ports */

    std::vector<OpenPortData> &vec_locked(FwState &st)
    {
        if (svc_idx_ >= 0 && svc_idx_ < 3) return st.profiles[prof_idx_].services[svc_idx_].ports;
        return st.profiles[prof_idx_].open_ports;
    }
public:
    FwOpenPorts(int prof_idx, int svc_idx = -1) : prof_idx_(prof_idx), svc_idx_(svc_idx) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwOpenPorts }); }
    FW_DISPATCH_IMPL(INetFwOpenPorts)

    HRESULT WINAPI get_Count(LONG *count) override
    {
        if (!tt_probe_write_obj(count)) return E_POINTER;
        FwState &st = fw_state();
        st.ensure_loaded();
        *count = locked(st.lock, [&] { return (LONG)vec_locked(st).size(); });
        return S_OK;
    }
    HRESULT WINAPI Add(INetFwOpenPort *port) override
    {
        if (!port) return E_POINTER;
        if (!tt_probe_com_slots(port, { 7, 9, 11, 13, 15, 17, 19, 21 })) return E_INVALIDARG;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        tt::Box<OpenPortData> d_box;
        if (!d_box) return E_OUTOFMEMORY;
        OpenPortData &d = *d_box;
        BSTR b = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = port->get_Name(&b); }
        if (hr == S_OK) { bool ok = d.name.assign_bstr(b); tt_SysFreeString(b); if (!ok) return E_INVALIDARG; }
        { NET_FW_IP_VERSION v_ip = d.ip_version; { tt::AppCall app; port->get_IpVersion(&v_ip); } d.ip_version = v_ip; }
        { NET_FW_IP_PROTOCOL v_pr = d.protocol; { tt::AppCall app; port->get_Protocol(&v_pr); } d.protocol = v_pr; }
        { LONG v_pt = d.port; { tt::AppCall app; port->get_Port(&v_pt); } d.port = v_pt; }
        { NET_FW_SCOPE v_sc = d.scope; { tt::AppCall app; port->get_Scope(&v_sc); } d.scope = v_sc; }
        b = nullptr;
        { tt::AppCall app; hr = port->get_RemoteAddresses(&b); }
        if (hr == S_OK) { bool ok = d.remote_addrs.assign_bstr(b); tt_SysFreeString(b); if (!ok) return E_INVALIDARG; }
        VARIANT_BOOL vb = VARIANT_TRUE;
        { tt::AppCall app; hr = port->get_Enabled(&vb); }
        if (hr == S_OK) d.enabled = (vb != VARIANT_FALSE);
        { tt::AppCall app; hr = port->get_BuiltIn(&vb); }
        if (hr == S_OK) d.built_in = (vb != VARIANT_FALSE);
        if (d.port <= 0 || d.port > 65535) return E_INVALIDARG;
        if (d.protocol != NET_FW_IP_PROTOCOL_TCP && d.protocol != NET_FW_IP_PROTOCOL_UDP) return E_INVALIDARG;

        FwState &st = fw_state();
        st.ensure_loaded();
        tt::SysvScopedLock g(st.lock);
        auto &v = vec_locked(st);
        for (auto &e : v) {
            if (e.port == d.port && e.protocol == d.protocol) { e = std::move(d); return S_OK; }
        }
        if (!tt::try_vec_grow(v, v.size() + 1u)) return E_OUTOFMEMORY;
        v.push_back(std::move(d));
        return S_OK;
    }
    HRESULT WINAPI Remove(LONG portNumber, NET_FW_IP_PROTOCOL proto) override
    {
        if (portNumber <= 0 || portNumber > 65535) return E_INVALIDARG;
        if (proto != NET_FW_IP_PROTOCOL_TCP && proto != NET_FW_IP_PROTOCOL_UDP) return E_INVALIDARG;
        FwState &st = fw_state();
        st.ensure_loaded();
        tt::SysvScopedLock g(st.lock);
        auto &v = vec_locked(st);
        for (auto it = v.begin(); it != v.end(); ++it) {
            if (it->port == portNumber && it->protocol == proto) { v.erase(it); break; }
        }
        return S_OK;
    }
    HRESULT WINAPI Item(LONG portNumber, NET_FW_IP_PROTOCOL proto, INetFwOpenPort **openPort) override
    {
        if (!tt_probe_out_ptr((void **)openPort)) return E_POINTER;
        if (portNumber <= 0 || portNumber > 65535) return E_INVALIDARG;
        if (proto != NET_FW_IP_PROTOCOL_TCP && proto != NET_FW_IP_PROTOCOL_UDP) return E_INVALIDARG;
        FwState &st = fw_state();
        st.ensure_loaded();
        OpenPortData snap;
        bool found = locked<true>(st.lock, [&] {
            for (const auto &e : vec_locked(st))
                if (e.port == portNumber && e.protocol == proto) { snap = e; return true; }
            return false;
        });
        if (!found) return HR_FILE_NOT_FOUND;
        return hnet_poke_new(openPort, new (std::nothrow) FwOpenPort(std::move(snap)));
    }
    HRESULT WINAPI get__NewEnum(IUnknown **newEnum) override
    {
        if (!tt_probe_out_ptr((void **)newEnum)) return E_POINTER;
        FwState &st = fw_state();
        st.ensure_loaded();
        std::vector<OpenPortData> snap = locked<true>(st.lock, [&] { return vec_locked(st); });
        std::vector<IDispatch *> items;
        items.reserve(snap.size());
        for (auto &e : snap) {
            auto *o = new (std::nothrow) FwOpenPort(std::move(e));
            if (!o) { for (auto *p : items) p->Release(); return E_OUTOFMEMORY; }
            items.push_back(o);
        }
        return hnet_poke_enum(newEnum, items);
    }
};

/* ---- FwAuthorizedApplication & FwAuthorizedApplications ---- */
class FwAuthApp final : public tt::Com<FwAuthApp, INetFwAuthorizedApplication> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    AuthAppData d_;
    template <class T> HRESULT get_val(T *v, T AuthAppData::*m)
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = locked(lock_, [&] { return d_.*m; });
        return S_OK;
    }
public:
    FwAuthApp() = default;
    explicit FwAuthApp(AuthAppData &&d) : d_(std::move(d)) {}
    ~FwAuthApp() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwAuthorizedApplication });
    }
    FW_DISPATCH_IMPL(INetFwAuthorizedApplication)

    HRESULT WINAPI get_Name(BSTR *v) override { return locked<true>(lock_, [&] { return d_.name; }).to_bstr(v); }
    HRESULT WINAPI put_Name(BSTR v) override { OptStr s; if (!s.assign_bstr(v)) return E_INVALIDARG; tt::SysvScopedLock g(lock_); d_.name = std::move(s); return S_OK; }
    HRESULT WINAPI get_ProcessImageFileName(BSTR *v) override { return locked<true>(lock_, [&] { return d_.image_file; }).to_bstr(v); }
    HRESULT WINAPI put_ProcessImageFileName(BSTR v) override
    {
        std::u16string raw;
        if (!v || !read_bstr_u16(v, raw) || raw.empty()) return E_INVALIDARG;
        std::u16string norm = normalize_image_path(raw);
        tt::SysvScopedLock g(lock_);
        d_.image_file.set = true;
        d_.image_file.val = std::move(norm);
        return S_OK;
    }
    HRESULT WINAPI get_IpVersion(NET_FW_IP_VERSION *v) override { return get_val(v, &AuthAppData::ip_version); }
    HRESULT WINAPI put_IpVersion(NET_FW_IP_VERSION v) override
    {
        if (v < NET_FW_IP_VERSION_V4 || v >= NET_FW_IP_VERSION_MAX) return E_INVALIDARG;
        tt::ScopedLock g(lock_); d_.ip_version = v; return S_OK;
    }
    HRESULT WINAPI get_Scope(NET_FW_SCOPE *v) override { return get_val(v, &AuthAppData::scope); }
    HRESULT WINAPI put_Scope(NET_FW_SCOPE v) override
    {
        tt::SysvScopedLock g(lock_);
        if (v == NET_FW_SCOPE_ALL) { d_.scope = v; d_.remote_addrs = OptStr(u"*"); return S_OK; }
        if (v == NET_FW_SCOPE_LOCAL_SUBNET) { d_.scope = v; d_.remote_addrs = OptStr(u"LocalSubNet"); return S_OK; }
        return E_INVALIDARG;
    }
    HRESULT WINAPI get_RemoteAddresses(BSTR *v) override { return locked<true>(lock_, [&] { return d_.remote_addrs; }).to_bstr(v); }
    HRESULT WINAPI put_RemoteAddresses(BSTR v) override
    {
        std::u16string s;
        if (!v || !read_bstr_u16(v, s) || s.empty()) return E_INVALIDARG;
        tt::SysvScopedLock g(lock_);
        d_.remote_addrs.set = true; d_.remote_addrs.val = s;
        if (s == u"*") d_.scope = NET_FW_SCOPE_ALL;
        else if (ieq_u16(s, u"LocalSubNet")) d_.scope = NET_FW_SCOPE_LOCAL_SUBNET;
        else d_.scope = NET_FW_SCOPE_CUSTOM;
        return S_OK;
    }
    HRESULT WINAPI get_Enabled(VARIANT_BOOL *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = vbool(locked(lock_, [&] { return d_.enabled; }));
        return S_OK;
    }
    HRESULT WINAPI put_Enabled(VARIANT_BOOL v) override { tt::ScopedLock g(lock_); d_.enabled = (v != VARIANT_FALSE); return S_OK; }
};

class FwAuthApps final : public tt::Com<FwAuthApps, INetFwAuthorizedApplications> {
    int prof_idx_;
public:
    explicit FwAuthApps(int prof_idx) : prof_idx_(prof_idx) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwAuthorizedApplications });
    }
    FW_DISPATCH_IMPL(INetFwAuthorizedApplications)

    HRESULT WINAPI get_Count(LONG *count) override
    {
        if (!tt_probe_write_obj(count)) return E_POINTER;
        FwState &st = fw_state();
        st.ensure_loaded();
        *count = locked(st.lock, [&] { return (LONG)st.profiles[prof_idx_].auth_apps.size(); });
        return S_OK;
    }
    HRESULT WINAPI Add(INetFwAuthorizedApplication *app) override
    {
        if (!app) return E_POINTER;
        if (!tt_probe_com_slots(app, { 7, 9, 11, 13, 15, 17 })) return E_INVALIDARG;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        tt::Box<AuthAppData> d_box;
        if (!d_box) return E_OUTOFMEMORY;
        AuthAppData &d = *d_box;
        BSTR b = nullptr;
        HRESULT hr;
        { tt::AppCall ac; hr = app->get_Name(&b); }
        if (hr == S_OK) { bool ok = d.name.assign_bstr(b); tt_SysFreeString(b); if (!ok) return E_INVALIDARG; }
        b = nullptr;
        { tt::AppCall ac; hr = app->get_ProcessImageFileName(&b); }
        if (hr == S_OK) { bool ok = d.image_file.assign_bstr(b); tt_SysFreeString(b); if (!ok) return E_INVALIDARG; }
        if (!d.image_file.set || d.image_file.val.empty()) return E_INVALIDARG;
        d.image_file.val = normalize_image_path(d.image_file.val);
        { NET_FW_IP_VERSION v_ip = d.ip_version; { tt::AppCall ac; app->get_IpVersion(&v_ip); } d.ip_version = v_ip; }
        { NET_FW_SCOPE v_sc = d.scope; { tt::AppCall ac; app->get_Scope(&v_sc); } d.scope = v_sc; }
        b = nullptr;
        { tt::AppCall ac; hr = app->get_RemoteAddresses(&b); }
        if (hr == S_OK) { bool ok = d.remote_addrs.assign_bstr(b); tt_SysFreeString(b); if (!ok) return E_INVALIDARG; }
        VARIANT_BOOL vb = VARIANT_TRUE;
        { tt::AppCall ac; hr = app->get_Enabled(&vb); }
        if (hr == S_OK) d.enabled = (vb != VARIANT_FALSE);

        FwState &st = fw_state();
        st.ensure_loaded();
        tt::SysvScopedLock g(st.lock);
        auto &v = st.profiles[prof_idx_].auth_apps;
        for (auto &e : v) {
            if (ieq_u16(e.image_file.val, d.image_file.val)) { e = std::move(d); return S_OK; }
        }
        if (!tt::try_vec_grow(v, v.size() + 1u)) return E_OUTOFMEMORY;
        v.push_back(std::move(d));
        return S_OK;
    }
    HRESULT WINAPI Remove(BSTR imageFileName) override
    {
        std::u16string raw;
        if (!imageFileName || !read_bstr_u16(imageFileName, raw) || raw.empty()) return E_INVALIDARG;
        std::u16string norm = normalize_image_path(raw);
        FwState &st = fw_state();
        st.ensure_loaded();
        tt::SysvScopedLock g(st.lock);
        auto &v = st.profiles[prof_idx_].auth_apps;
        for (auto it = v.begin(); it != v.end(); ++it) {
            if (ieq_u16(it->image_file.val, norm) || ieq_u16(it->image_file.val, raw)) { v.erase(it); break; }
        }
        return S_OK;
    }
    HRESULT WINAPI Item(BSTR imageFileName, INetFwAuthorizedApplication **app) override
    {
        if (!tt_probe_out_ptr((void **)app)) return E_POINTER;
        std::u16string raw;
        if (!imageFileName || !read_bstr_u16(imageFileName, raw) || raw.empty()) return E_INVALIDARG;
        std::u16string norm = normalize_image_path(raw);
        FwState &st = fw_state();
        st.ensure_loaded();
        AuthAppData snap;
        bool found = locked<true>(st.lock, [&] {
            for (const auto &e : st.profiles[prof_idx_].auth_apps)
                if (ieq_u16(e.image_file.val, norm) || ieq_u16(e.image_file.val, raw)) { snap = e; return true; }
            return false;
        });
        if (!found) return HR_FILE_NOT_FOUND;
        return hnet_poke_new(app, new (std::nothrow) FwAuthApp(std::move(snap)));
    }
    HRESULT WINAPI get__NewEnum(IUnknown **newEnum) override
    {
        if (!tt_probe_out_ptr((void **)newEnum)) return E_POINTER;
        FwState &st = fw_state();
        st.ensure_loaded();
        std::vector<AuthAppData> snap = locked<true>(st.lock, [&] { return st.profiles[prof_idx_].auth_apps; });
        std::vector<IDispatch *> items;
        items.reserve(snap.size());
        for (auto &e : snap) {
            auto *o = new (std::nothrow) FwAuthApp(std::move(e));
            if (!o) { for (auto *p : items) p->Release(); return E_OUTOFMEMORY; }
            items.push_back(o);
        }
        return hnet_poke_enum(newEnum, items);
    }
};

/* ---- FwIcmpSettings ---- */
class FwIcmpSettings final : public tt::Com<FwIcmpSettings, INetFwIcmpSettings> {
    int prof_idx_;
    HRESULT get_f(bool IcmpData::*m, VARIANT_BOOL *v)
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        FwState &st = fw_state();
        *v = vbool(locked(st.lock, [&] { return st.profiles[prof_idx_].icmp.*m; }));
        return S_OK;
    }
    HRESULT put_f(bool IcmpData::*m, VARIANT_BOOL v)
    {
        FwState &st = fw_state();
        tt::ScopedLock g(st.lock);
        st.profiles[prof_idx_].icmp.*m = (v != VARIANT_FALSE);
        return S_OK;
    }
public:
    explicit FwIcmpSettings(int prof_idx) : prof_idx_(prof_idx) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwIcmpSettings }); }
    FW_DISPATCH_IMPL(INetFwIcmpSettings)

    HRESULT WINAPI get_AllowOutboundDestinationUnreachable(VARIANT_BOOL *a) override { return get_f(&IcmpData::out_dest_unreach, a); }
    HRESULT WINAPI put_AllowOutboundDestinationUnreachable(VARIANT_BOOL a) override  { return put_f(&IcmpData::out_dest_unreach, a); }
    HRESULT WINAPI get_AllowRedirect(VARIANT_BOOL *a) override                       { return get_f(&IcmpData::redirect, a); }
    HRESULT WINAPI put_AllowRedirect(VARIANT_BOOL a) override                        { return put_f(&IcmpData::redirect, a); }
    HRESULT WINAPI get_AllowInboundEchoRequest(VARIANT_BOOL *a) override             { return get_f(&IcmpData::in_echo_req, a); }
    HRESULT WINAPI put_AllowInboundEchoRequest(VARIANT_BOOL a) override              { return put_f(&IcmpData::in_echo_req, a); }
    HRESULT WINAPI get_AllowOutboundTimeExceeded(VARIANT_BOOL *a) override           { return get_f(&IcmpData::out_time_exceeded, a); }
    HRESULT WINAPI put_AllowOutboundTimeExceeded(VARIANT_BOOL a) override            { return put_f(&IcmpData::out_time_exceeded, a); }
    HRESULT WINAPI get_AllowOutboundParameterProblem(VARIANT_BOOL *a) override       { return get_f(&IcmpData::out_param_problem, a); }
    HRESULT WINAPI put_AllowOutboundParameterProblem(VARIANT_BOOL a) override        { return put_f(&IcmpData::out_param_problem, a); }
    HRESULT WINAPI get_AllowOutboundSourceQuench(VARIANT_BOOL *a) override           { return get_f(&IcmpData::out_source_quench, a); }
    HRESULT WINAPI put_AllowOutboundSourceQuench(VARIANT_BOOL a) override            { return put_f(&IcmpData::out_source_quench, a); }
    HRESULT WINAPI get_AllowInboundRouterRequest(VARIANT_BOOL *a) override           { return get_f(&IcmpData::in_router_req, a); }
    HRESULT WINAPI put_AllowInboundRouterRequest(VARIANT_BOOL a) override            { return put_f(&IcmpData::in_router_req, a); }
    HRESULT WINAPI get_AllowInboundTimestampRequest(VARIANT_BOOL *a) override        { return get_f(&IcmpData::in_timestamp_req, a); }
    HRESULT WINAPI put_AllowInboundTimestampRequest(VARIANT_BOOL a) override         { return put_f(&IcmpData::in_timestamp_req, a); }
    HRESULT WINAPI get_AllowInboundMaskRequest(VARIANT_BOOL *a) override             { return get_f(&IcmpData::in_mask_req, a); }
    HRESULT WINAPI put_AllowInboundMaskRequest(VARIANT_BOOL a) override              { return put_f(&IcmpData::in_mask_req, a); }
    HRESULT WINAPI get_AllowOutboundPacketTooBig(VARIANT_BOOL *a) override           { return get_f(&IcmpData::out_pkt_too_big, a); }
    HRESULT WINAPI put_AllowOutboundPacketTooBig(VARIANT_BOOL a) override            { return put_f(&IcmpData::out_pkt_too_big, a); }
};

/* ---- FwRemoteAdminSettings ---- */
class FwRemoteAdminSettings final : public tt::Com<FwRemoteAdminSettings, INetFwRemoteAdminSettings> {
    int prof_idx_;
    template <bool Sysv = false, class Fn> auto get(Fn &&fn)
    {
        FwState &st = fw_state();
        return locked<Sysv>(st.lock, [&] { return fn((const RemoteAdminData &)st.profiles[prof_idx_].remote_admin); });
    }
public:
    explicit FwRemoteAdminSettings(int prof_idx) : prof_idx_(prof_idx) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwRemoteAdminSettings });
    }
    FW_DISPATCH_IMPL(INetFwRemoteAdminSettings)

    HRESULT WINAPI get_IpVersion(NET_FW_IP_VERSION *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = get([](const RemoteAdminData &ra) { return ra.ip_version; });
        return S_OK;
    }
    HRESULT WINAPI put_IpVersion(NET_FW_IP_VERSION v) override
    {
        if (v < NET_FW_IP_VERSION_V4 || v >= NET_FW_IP_VERSION_MAX) return E_INVALIDARG;
        FwState &st = fw_state(); tt::ScopedLock g(st.lock);
        st.profiles[prof_idx_].remote_admin.ip_version = v; return S_OK;
    }
    HRESULT WINAPI get_Scope(NET_FW_SCOPE *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = get([](const RemoteAdminData &ra) { return ra.scope; });
        return S_OK;
    }
    HRESULT WINAPI put_Scope(NET_FW_SCOPE v) override
    {
        FwState &st = fw_state(); tt::SysvScopedLock g(st.lock);
        auto &ra = st.profiles[prof_idx_].remote_admin;
        if (v == NET_FW_SCOPE_ALL) { ra.scope = v; ra.remote_addrs = OptStr(u"*"); return S_OK; }
        if (v == NET_FW_SCOPE_LOCAL_SUBNET) { ra.scope = v; ra.remote_addrs = OptStr(u"LocalSubNet"); return S_OK; }
        return E_INVALIDARG;
    }
    HRESULT WINAPI get_RemoteAddresses(BSTR *v) override
    {
        return get<true>([](const RemoteAdminData &ra) { return ra.remote_addrs; }).to_bstr(v);
    }
    HRESULT WINAPI put_RemoteAddresses(BSTR v) override
    {
        std::u16string s;
        if (!v || !read_bstr_u16(v, s) || s.empty()) return E_INVALIDARG;
        FwState &st = fw_state(); tt::SysvScopedLock g(st.lock);
        auto &ra = st.profiles[prof_idx_].remote_admin;
        ra.remote_addrs.set = true; ra.remote_addrs.val = s;
        ra.scope = (s == u"*") ? NET_FW_SCOPE_ALL : (ieq_u16(s, u"LocalSubNet") ? NET_FW_SCOPE_LOCAL_SUBNET : NET_FW_SCOPE_CUSTOM);
        return S_OK;
    }
    HRESULT WINAPI get_Enabled(VARIANT_BOOL *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = vbool(get([](const RemoteAdminData &ra) { return ra.enabled; }));
        return S_OK;
    }
    HRESULT WINAPI put_Enabled(VARIANT_BOOL v) override
    {
        FwState &st = fw_state(); tt::ScopedLock g(st.lock);
        st.profiles[prof_idx_].remote_admin.enabled = (v != VARIANT_FALSE); return S_OK;
    }
};

/* ---- FwService & FwServices ---- */
class FwService final : public tt::Com<FwService, INetFwService> {
    int prof_idx_, svc_idx_;
    template <bool Sysv = false, class Fn> auto get(Fn &&fn)
    {
        FwState &st = fw_state();
        return locked<Sysv>(st.lock, [&] { return fn((const ServiceData &)st.profiles[prof_idx_].services[svc_idx_]); });
    }
public:
    FwService(int prof_idx, int svc_idx) : prof_idx_(prof_idx), svc_idx_(svc_idx) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwService }); }
    FW_DISPATCH_IMPL(INetFwService)

    HRESULT WINAPI get_Name(BSTR *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        std::u16string nm = get<true>([](const ServiceData &s) { return s.name; });
        BSTR b = tt_alloc_bstr(nm);
        *v = b;
        return b ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_Type(NET_FW_SERVICE_TYPE *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = (NET_FW_SERVICE_TYPE)svc_idx_;
        return S_OK;
    }
    HRESULT WINAPI get_Customized(VARIANT_BOOL *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = vbool(get([](const ServiceData &s) { return s.customized; }));
        return S_OK;
    }
    HRESULT WINAPI get_IpVersion(NET_FW_IP_VERSION *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = get([](const ServiceData &s) { return s.ip_version; });
        return S_OK;
    }
    HRESULT WINAPI put_IpVersion(NET_FW_IP_VERSION v) override
    {
        if (v < NET_FW_IP_VERSION_V4 || v >= NET_FW_IP_VERSION_MAX) return E_INVALIDARG;
        FwState &st = fw_state(); tt::ScopedLock g(st.lock);
        st.profiles[prof_idx_].services[svc_idx_].ip_version = v;
        st.profiles[prof_idx_].services[svc_idx_].customized = true;
        return S_OK;
    }
    HRESULT WINAPI get_Scope(NET_FW_SCOPE *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = get([](const ServiceData &s) { return s.scope; });
        return S_OK;
    }
    HRESULT WINAPI put_Scope(NET_FW_SCOPE v) override
    {
        FwState &st = fw_state(); tt::SysvScopedLock g(st.lock);
        auto &s = st.profiles[prof_idx_].services[svc_idx_];
        if (v == NET_FW_SCOPE_ALL) { s.scope = v; s.remote_addrs = OptStr(u"*"); s.customized = true; return S_OK; }
        if (v == NET_FW_SCOPE_LOCAL_SUBNET) { s.scope = v; s.remote_addrs = OptStr(u"LocalSubNet"); s.customized = true; return S_OK; }
        return E_INVALIDARG;
    }
    HRESULT WINAPI get_RemoteAddresses(BSTR *v) override
    {
        return get<true>([](const ServiceData &s) { return s.remote_addrs; }).to_bstr(v);
    }
    HRESULT WINAPI put_RemoteAddresses(BSTR v) override
    {
        std::u16string str;
        if (!v || !read_bstr_u16(v, str) || str.empty()) return E_INVALIDARG;
        FwState &st = fw_state(); tt::SysvScopedLock g(st.lock);
        auto &s = st.profiles[prof_idx_].services[svc_idx_];
        s.remote_addrs.set = true; s.remote_addrs.val = str;
        s.scope = (str == u"*") ? NET_FW_SCOPE_ALL : (ieq_u16(str, u"LocalSubNet") ? NET_FW_SCOPE_LOCAL_SUBNET : NET_FW_SCOPE_CUSTOM);
        s.customized = true;
        return S_OK;
    }
    HRESULT WINAPI get_Enabled(VARIANT_BOOL *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = vbool(get([](const ServiceData &s) { return s.enabled; }));
        return S_OK;
    }
    HRESULT WINAPI put_Enabled(VARIANT_BOOL v) override
    {
        FwState &st = fw_state(); tt::ScopedLock g(st.lock);
        st.profiles[prof_idx_].services[svc_idx_].enabled = (v != VARIANT_FALSE);
        return S_OK;
    }
    HRESULT WINAPI get_GloballyOpenPorts(INetFwOpenPorts **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        return hnet_poke_new(out, new (std::nothrow) FwOpenPorts(prof_idx_, svc_idx_));
    }
};

class FwServices final : public tt::Com<FwServices, INetFwServices> {
    int prof_idx_;
public:
    explicit FwServices(int prof_idx) : prof_idx_(prof_idx) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwServices }); }
    FW_DISPATCH_IMPL(INetFwServices)

    HRESULT WINAPI get_Count(LONG *count) override { if (!tt_probe_write_obj(count)) return E_POINTER; *count = 3; return S_OK; }
    HRESULT WINAPI Item(NET_FW_SERVICE_TYPE svcType, INetFwService **service) override
    {
        if (!tt_probe_out_ptr((void **)service)) return E_POINTER;
        if (svcType < NET_FW_SERVICE_FILE_AND_PRINT || svcType > NET_FW_SERVICE_REMOTE_DESKTOP) return HR_FILE_NOT_FOUND;
        return hnet_poke_new(service, new (std::nothrow) FwService(prof_idx_, (int)svcType));
    }
    HRESULT WINAPI get__NewEnum(IUnknown **newEnum) override
    {
        if (!tt_probe_out_ptr((void **)newEnum)) return E_POINTER;
        std::vector<IDispatch *> items;
        for (int i = 0; i < 3; i++) {
            auto *o = new (std::nothrow) FwService(prof_idx_, i);
            if (!o) { for (auto *p : items) p->Release(); return E_OUTOFMEMORY; }
            items.push_back(o);
        }
        return hnet_poke_enum(newEnum, items);
    }
};

/* ---- FwProfile, FwPolicy, FwMgr ---- */
class FwProfile final : public tt::Com<FwProfile, INetFwProfile> {
    int prof_idx_;
    NET_FW_PROFILE_TYPE type_;
    template <class Fn> HRESULT set(Fn &&fn) { return set_profiles(1 << prof_idx_, fn); }
public:
    FwProfile(int prof_idx, NET_FW_PROFILE_TYPE t) : prof_idx_(prof_idx), type_(t) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwProfile }); }
    FW_DISPATCH_IMPL(INetFwProfile)

    HRESULT WINAPI get_Type(NET_FW_PROFILE_TYPE *t) override { if (!tt_probe_write_obj(t)) return E_POINTER; *t = type_; return S_OK; }
    HRESULT WINAPI get_FirewallEnabled(VARIANT_BOOL *v) override
    {
        return get_profile(prof_idx_, v, [](const ProfileData &p) { return vbool(p.firewall_enabled); });
    }
    HRESULT WINAPI put_FirewallEnabled(VARIANT_BOOL v) override
    {
        return set([&](ProfileData &p) { p.firewall_enabled = (v != VARIANT_FALSE); });
    }
    HRESULT WINAPI get_ExceptionsNotAllowed(VARIANT_BOOL *v) override
    {
        return get_profile(prof_idx_, v, [](const ProfileData &p) { return vbool(p.block_all_inbound); });
    }
    HRESULT WINAPI put_ExceptionsNotAllowed(VARIANT_BOOL v) override
    {
        return set_profiles_may_block(1 << prof_idx_, &ProfileData::block_all_inbound, v != VARIANT_FALSE, true);
    }
    HRESULT WINAPI get_NotificationsDisabled(VARIANT_BOOL *v) override
    {
        return get_profile(prof_idx_, v, [](const ProfileData &p) { return vbool(p.notifications_disabled); });
    }
    HRESULT WINAPI put_NotificationsDisabled(VARIANT_BOOL v) override
    {
        return set([&](ProfileData &p) { p.notifications_disabled = (v != VARIANT_FALSE); });
    }
    HRESULT WINAPI get_UnicastResponsesToMulticastBroadcastDisabled(VARIANT_BOOL *v) override
    {
        return get_profile(prof_idx_, v, [](const ProfileData &p) { return vbool(p.unicast_disabled); });
    }
    HRESULT WINAPI put_UnicastResponsesToMulticastBroadcastDisabled(VARIANT_BOOL v) override
    {
        return set([&](ProfileData &p) { p.unicast_disabled = (v != VARIANT_FALSE); });
    }
    HRESULT WINAPI get_RemoteAdminSettings(INetFwRemoteAdminSettings **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        return hnet_poke_new(out, new (std::nothrow) FwRemoteAdminSettings(prof_idx_));
    }
    HRESULT WINAPI get_IcmpSettings(INetFwIcmpSettings **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        return hnet_poke_new(out, new (std::nothrow) FwIcmpSettings(prof_idx_));
    }
    HRESULT WINAPI get_GloballyOpenPorts(INetFwOpenPorts **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        return hnet_poke_new(out, new (std::nothrow) FwOpenPorts(prof_idx_, -1));
    }
    HRESULT WINAPI get_Services(INetFwServices **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        return hnet_poke_new(out, new (std::nothrow) FwServices(prof_idx_));
    }
    HRESULT WINAPI get_AuthorizedApplications(INetFwAuthorizedApplications **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        return hnet_poke_new(out, new (std::nothrow) FwAuthApps(prof_idx_));
    }
};

class FwPolicy final : public tt::Com<FwPolicy, INetFwPolicy> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwPolicy }); }
    FW_DISPATCH_IMPL(INetFwPolicy)

    HRESULT WINAPI get_CurrentProfile(INetFwProfile **profile) override
    {
        if (!tt_probe_out_ptr((void **)profile)) return E_POINTER;
        return hnet_poke_new(profile, new (std::nothrow) FwProfile(1, NET_FW_PROFILE_STANDARD));
    }
    HRESULT WINAPI GetProfileByType(NET_FW_PROFILE_TYPE pt, INetFwProfile **profile) override
    {
        if (!tt_probe_out_ptr((void **)profile)) return E_POINTER;
        int idx = profile1_to_idx(pt);
        if (idx < 0) return E_INVALIDARG;
        NET_FW_PROFILE_TYPE actual = (pt == NET_FW_PROFILE_CURRENT) ? NET_FW_PROFILE_STANDARD : pt;
        return hnet_poke_new(profile, new (std::nothrow) FwProfile(idx, actual));
    }
};

bool port_matches_spec(const std::u16string &spec, LONG port)
{
    if (spec.empty() || spec == u"*") return true;
    size_t pos = 0;
    while (pos < spec.size()) {
        size_t comma = spec.find(u',', pos);
        if (comma == std::u16string::npos) comma = spec.size();
        std::u16string tok = spec.substr(pos, comma - pos);
        pos = comma + 1;
        size_t dash = tok.find(u'-');
        if (dash != std::u16string::npos) {
            long long lo = u16_to_i64(tok.substr(0, dash), -1);
            long long hi = u16_to_i64(tok.substr(dash + 1), -1);
            if (lo >= 0 && hi >= lo && port >= lo && port <= hi) return true;
        } else {
            if (u16_to_i64(tok, -1) == port) return true;
        }
    }
    return false;
}

class FwMgr final : public tt::Com<FwMgr, INetFwMgr> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwMgr }); }
    FW_DISPATCH_IMPL(INetFwMgr)

    HRESULT WINAPI get_LocalPolicy(INetFwPolicy **localPolicy) override
    {
        if (!tt_probe_out_ptr((void **)localPolicy)) return E_POINTER;
        return hnet_poke_new(localPolicy, new (std::nothrow) FwPolicy());
    }
    HRESULT WINAPI get_CurrentProfileType(NET_FW_PROFILE_TYPE *profileType) override
    {
        if (!tt_probe_write_obj(profileType)) return E_POINTER;
        *profileType = NET_FW_PROFILE_STANDARD;
        return S_OK;
    }
    HRESULT WINAPI RestoreDefaults() override
    {
        fw_state().restore_defaults();
        return S_OK;
    }
    /* Inbound verdict for the current (private) profile, as Windows Firewall evaluates it: an explicit block rule
     * wins over everything that allows, then allow rules, open ports and authorized applications, then the
     * profile's default inbound action. */
    HRESULT WINAPI IsPortAllowed(BSTR imageFileName, NET_FW_IP_VERSION ipVersion, LONG portNumber, BSTR,
                                 NET_FW_IP_PROTOCOL ipProtocol, VARIANT *allowed, VARIANT *restricted) override
    {
        if (!tt_probe_write_obj(allowed) || !tt_probe_write_obj(restricted)) return E_POINTER;
        if (ipVersion < NET_FW_IP_VERSION_V4 || ipVersion >= NET_FW_IP_VERSION_MAX) return E_INVALIDARG;
        if (portNumber < 0 || portNumber > 65535) return E_INVALIDARG;
        if (ipProtocol != NET_FW_IP_PROTOCOL_TCP && ipProtocol != NET_FW_IP_PROTOCOL_UDP) return E_INVALIDARG;
        std::u16string app;
        if (imageFileName) {
            if (!read_bstr_u16(imageFileName, app)) return E_INVALIDARG;
            if (!app.empty()) app = normalize_image_path(app);
        }
        bool is_allowed = false, is_restricted = false;
        FwState &st = fw_state();
        st.ensure_loaded();
        {
            tt::SysvScopedLock g(st.lock);
            const ProfileData &p = st.profiles[1];
            if (!p.firewall_enabled) {
                is_allowed = true;
            } else if (!p.block_all_inbound) {
                bool blocked = false, allow_rule = false;
                for (const auto &r : st.main_rules) {
                    if (!r.enabled || r.direction != NET_FW_RULE_DIR_IN) continue;
                    if (!(normalize_profile2_mask(r.profiles) & NET_FW_PROFILE2_PRIVATE)) continue;
                    if (r.protocol != NET_FW_IP_PROTOCOL_ANY && r.protocol != (LONG)ipProtocol) continue;
                    bool match_port = !r.local_ports.set || port_matches_spec(r.local_ports.val, portNumber);
                    bool match_app  = !r.app_name.set || r.app_name.val.empty() || (!app.empty() && ieq_u16(r.app_name.val, app));
                    if (!match_port || !match_app) continue;
                    if (r.action == NET_FW_ACTION_BLOCK) { blocked = true; break; }
                    allow_rule = true;
                }
                if (blocked) {
                    is_allowed = false;
                } else if (allow_rule) {
                    is_allowed = true;
                } else {
                    for (const auto &op : p.open_ports) {
                        if (op.enabled && op.port == portNumber && op.protocol == ipProtocol) { is_allowed = true; break; }
                    }
                    if (!is_allowed && !app.empty()) {
                        for (const auto &aa : p.auth_apps) {
                            if (aa.enabled && ieq_u16(aa.image_file.val, app)) { is_allowed = true; break; }
                        }
                    }
                    if (!is_allowed) is_allowed = p.default_inbound == NET_FW_ACTION_ALLOW;
                }
            }
        }
        tt_VariantInit(allowed); allowed->vt = VT_BOOL; allowed->boolVal = vbool(is_allowed);
        tt_VariantInit(restricted); restricted->vt = VT_BOOL; restricted->boolVal = vbool(is_restricted);
        return S_OK;
    }
    HRESULT WINAPI IsIcmpTypeAllowed(NET_FW_IP_VERSION ipVersion, BSTR, BYTE type,
                                     VARIANT *allowed, VARIANT *restricted) override
    {
        if (!tt_probe_write_obj(allowed) || !tt_probe_write_obj(restricted)) return E_POINTER;
        if (ipVersion < NET_FW_IP_VERSION_V4 || ipVersion >= NET_FW_IP_VERSION_MAX) return E_INVALIDARG;
        bool is_allowed = false;
        FwState &st = fw_state();
        st.ensure_loaded();
        {
            tt::ScopedLock g(st.lock);
            const ProfileData &p = st.profiles[1];
            if (!p.firewall_enabled) {
                is_allowed = true;
            } else {
                switch (type) {
                case 3:  is_allowed = p.icmp.out_dest_unreach; break;
                case 4:  is_allowed = p.icmp.out_source_quench; break;
                case 5:  is_allowed = p.icmp.redirect; break;
                case 8:  is_allowed = p.icmp.in_echo_req; break;
                case 9:  is_allowed = p.icmp.in_router_req; break;
                case 11: is_allowed = p.icmp.out_time_exceeded; break;
                case 12: is_allowed = p.icmp.out_param_problem; break;
                case 13: is_allowed = p.icmp.in_timestamp_req; break;
                case 17: is_allowed = p.icmp.in_mask_req; break;
                default: is_allowed = false; break;
                }
            }
        }
        tt_VariantInit(allowed); allowed->vt = VT_BOOL; allowed->boolVal = vbool(is_allowed);
        tt_VariantInit(restricted); restricted->vt = VT_BOOL; restricted->boolVal = VARIANT_FALSE;
        return S_OK;
    }
};

/* ---- FwProduct & FwProducts ---- */
class FwProduct final : public tt::Com<FwProduct, INetFwProduct> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    OptStr display_name_;
    SharedVariant categories_;
    OptStr exe_path_;
public:
    FwProduct() = default;
    explicit FwProduct(ProductEntry &&e)
        : display_name_(std::move(e.display_name)), categories_(std::move(e.categories)), exe_path_(std::move(e.exe_path)) {}
    ~FwProduct() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwProduct }); }
    FW_DISPATCH_IMPL(INetFwProduct)

    HRESULT WINAPI get_RuleCategories(VARIANT *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        return variant_out(locked<true>(lock_, [&] { return categories_; }), v);
    }
    HRESULT WINAPI put_RuleCategories(VARIANT v) override
    {
        SharedVariant nv;
        HRESULT hr = capture_value_variant(v, nv);
        if (hr < 0) return hr;
        tt::SysvScopedLock g(lock_);
        categories_.swap(nv);   /* nv (the old value) is released after the lock */
        return S_OK;
    }
    HRESULT WINAPI get_DisplayName(BSTR *v) override { return locked<true>(lock_, [&] { return display_name_; }).to_bstr(v); }
    HRESULT WINAPI put_DisplayName(BSTR v) override { OptStr s; if (!s.assign_bstr(v)) return E_INVALIDARG; tt::SysvScopedLock g(lock_); display_name_ = std::move(s); return S_OK; }
    HRESULT WINAPI get_PathToSignedProductExe(BSTR *v) override { return locked<true>(lock_, [&] { return exe_path_; }).to_bstr(v); }
};

class ProductRegistration final : public tt::Com<ProductRegistration, IUnknown> {
    uint64_t reg_id_;
public:
    explicit ProductRegistration(uint64_t id) : reg_id_(id) {}
    ~ProductRegistration()
    {
        ProductEntry removed;   /* its stored values are released after the lock */
        FwState &st = fw_state();
        tt::SysvScopedLock g(st.lock);
        for (auto it = st.products.begin(); it != st.products.end(); ++it) {
            if (it->reg_id == reg_id_) { removed = std::move(*it); st.products.erase(it); break; }
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, {}); }
};

class FwProducts final : public tt::Com<FwProducts, INetFwProducts> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwProducts }); }
    FW_DISPATCH_IMPL(INetFwProducts)

    HRESULT WINAPI get_Count(LONG *count) override
    {
        if (!tt_probe_write_obj(count)) return E_POINTER;
        FwState &st = fw_state();
        *count = locked(st.lock, [&] { return (LONG)st.products.size(); });
        return S_OK;
    }
    HRESULT WINAPI Register(INetFwProduct *product, IUnknown **registration) override
    {
        if (!tt_probe_out_ptr((void **)registration)) return E_POINTER;
        if (!product) return E_POINTER;
        if (!tt_probe_com_slots(product, { 7, 9 })) return E_INVALIDARG;
        tt::Box<ProductEntry> entry_box;
        if (!entry_box) return E_OUTOFMEMORY;
        ProductEntry &entry = *entry_box;
        BSTR b = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = product->get_DisplayName(&b); }
        if (hr == S_OK) { bool ok = entry.display_name.assign_bstr(b); tt_SysFreeString(b); if (!ok) return E_INVALIDARG; }
        if (!entry.display_name.set || entry.display_name.val.empty()) return E_INVALIDARG;
        VARIANT v; tt_VariantInit(&v);
        { tt::AppCall app; hr = product->get_RuleCategories(&v); }
        if (hr == S_OK) {
            tt::Box<OwnedVariant> v_box;
            if (!v_box) { tt_VariantClear(&v); return E_OUTOFMEMORY; }
            v_box->v = v;
            tt_VariantInit(&v);
            HRESULT chr = capture_value_variant(v_box->v, entry.categories);
            if (chr < 0) return chr;
        }
        std::u16string exe = current_exe_path();
        if (!exe.empty()) { entry.exe_path.set = true; entry.exe_path.val = std::move(exe); }

        uint64_t id;
        {
            FwState &st = fw_state();
            tt::SysvScopedLock g(st.lock);
            id = st.next_id++;
        }
        auto *reg = new (std::nothrow) ProductRegistration(id);
        if (!reg) return E_OUTOFMEMORY;
        entry.reg_id = id;
        bool oom = false;
        {
            FwState &st = fw_state();
            tt::SysvScopedLock g(st.lock);
            if (!tt::try_vec_grow(st.products, st.products.size() + 1)) oom = true;
            else st.products.push_back(std::move(entry));
        }
        if (oom) { reg->Release(); return E_OUTOFMEMORY; }
        return hnet_poke_new(registration, reg);
    }
    HRESULT WINAPI Item(LONG index, INetFwProduct **product) override
    {
        if (!tt_probe_out_ptr((void **)product)) return E_POINTER;
        FwState &st = fw_state();
        ProductEntry snap;
        bool found = locked<true>(st.lock, [&] {
            if (index < 0 || (size_t)index >= st.products.size()) return false;
            const ProductEntry &e = st.products[(size_t)index];
            snap.reg_id = e.reg_id;
            snap.display_name = e.display_name;
            snap.categories = e.categories;
            snap.exe_path = e.exe_path;
            return true;
        });
        if (!found) return E_INVALIDARG;
        return hnet_poke_new(product, new (std::nothrow) FwProduct(std::move(snap)));
    }
    HRESULT WINAPI get__NewEnum(IUnknown **newEnum) override
    {
        if (!tt_probe_out_ptr((void **)newEnum)) return E_POINTER;
        FwState &st = fw_state();
        std::vector<ProductEntry> snap = locked<true>(st.lock, [&] { return st.products; });
        std::vector<IDispatch *> items;
        items.reserve(snap.size());
        for (auto &e : snap) {
            auto *o = new (std::nothrow) FwProduct(std::move(e));
            if (!o) { for (auto *p : items) p->Release(); return E_OUTOFMEMORY; }
            items.push_back(o);
        }
        return hnet_poke_enum(newEnum, items);
    }
};

static bool probe_bstr_opt(BSTR b, OptStr &out)
{
    if (!b) { out.set = false; out.val.clear(); return true; }
    std::u16string tmp;
    if (!tt_peek_guest_wstr((const WCHAR *)b, tmp)) return false;
    out.set = true;
    out.val = std::move(tmp);
    return true;
}

static bool probe_valid_proto(BSTR p, std::u16string &out)
{
    if (!p) return false;
    std::u16string tmp;
    if (!tt_read_guest_wstr((const WCHAR *)p, tmp, 32)) return false;
    if (tmp != u"TCP" && tmp != u"UDP") return false;
    out = std::move(tmp);
    return true;
}
struct StaticPortMappingData {
    OptStr ext_ip;
    LONG ext_port = 0;
    LONG int_port = 0;
    OptStr protocol;
    OptStr int_client;
    bool enabled = false;
    OptStr description;
};

static StaticPortMappingData spm_from_upnp(const tt_upnp_port_mapping &m, const std::string &ext_ip)
{
    StaticPortMappingData d;
    if (!ext_ip.empty()) { d.ext_ip.set = true; d.ext_ip.val = tt_utf8_to_u16(ext_ip); }
    d.ext_port = m.ext_port;
    d.int_port = m.int_port;
    d.protocol.set = true; d.protocol.val = tt_utf8_to_u16(m.protocol);
    d.int_client.set = true; d.int_client.val = tt_utf8_to_u16(m.int_client);
    d.enabled = m.enabled;
    d.description.set = true; d.description.val = tt_utf8_to_u16(m.description);
    return d;
}

class StaticPortMapping final : public tt::Com<StaticPortMapping, IStaticPortMapping> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    StaticPortMappingData d_;
    tt_upnp_igd igd_;
    HRESULT get_long(LONG *v, LONG StaticPortMappingData::*m)
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = locked(lock_, [&] { return d_.*m; });
        return S_OK;
    }
    HRESULT push_update(const StaticPortMappingData &snap)
    {
        if (!igd_.valid) return S_OK;
        std::string proto = tt_u16_to_utf8(snap.protocol.val);
        std::string client = tt_u16_to_utf8(snap.int_client.val);
        std::string desc = tt_u16_to_utf8(snap.description.val);
        return tt_upnp_igd_add_port_mapping(igd_, snap.ext_port, proto, snap.int_port, client, snap.enabled, desc)
                   ? S_OK : E_FAIL;
    }
public:
    explicit StaticPortMapping(const StaticPortMappingData &d, const tt_upnp_igd &igd = {}) : d_(d), igd_(igd) {}
    ~StaticPortMapping() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_IStaticPortMapping }); }
    FW_DISPATCH_IMPL(IStaticPortMapping)

    HRESULT WINAPI get_ExternalIPAddress(BSTR *v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        return locked<true>(lock_, [&] { return d_.ext_ip; }).to_bstr(v);
    }
    HRESULT WINAPI get_ExternalPort(LONG *v) override { return get_long(v, &StaticPortMappingData::ext_port); }
    HRESULT WINAPI get_InternalPort(LONG *v) override { return get_long(v, &StaticPortMappingData::int_port); }
    HRESULT WINAPI get_Protocol(BSTR *v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        return locked<true>(lock_, [&] { return d_.protocol; }).to_bstr(v);
    }
    HRESULT WINAPI get_InternalClient(BSTR *v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        return locked<true>(lock_, [&] { return d_.int_client; }).to_bstr(v);
    }
    HRESULT WINAPI get_Enabled(VARIANT_BOOL *v) override
    {
        if (!tt_probe_write_obj(v)) return E_POINTER;
        *v = vbool(locked(lock_, [&] { return d_.enabled; }));
        return S_OK;
    }
    HRESULT WINAPI get_Description(BSTR *v) override
    {
        if (!tt_probe_out_ptr((void **)v)) return E_POINTER;
        return locked<true>(lock_, [&] { return d_.description; }).to_bstr(v);
    }
    HRESULT WINAPI EditInternalClient(BSTR client) override
    {
        OptStr s;
        if (!client || !probe_bstr_opt(client, s) || s.val.empty()) return E_INVALIDARG;
        StaticPortMappingData snap = locked<true>(lock_, [&] { StaticPortMappingData tmp = d_; tmp.int_client = s; return tmp; });
        HRESULT hr = push_update(snap);
        if (hr >= 0) { tt::SysvScopedLock g(lock_); d_.int_client = std::move(s); }
        return hr;
    }
    HRESULT WINAPI Enable(VARIANT_BOOL enable) override
    {
        bool en = (enable != VARIANT_FALSE);
        StaticPortMappingData snap = locked<true>(lock_, [&] { StaticPortMappingData tmp = d_; tmp.enabled = en; return tmp; });
        HRESULT hr = push_update(snap);
        if (hr >= 0) { tt::SysvScopedLock g(lock_); d_.enabled = en; }
        return hr;
    }
    HRESULT WINAPI EditDescription(BSTR desc) override
    {
        OptStr s;
        if (!probe_bstr_opt(desc, s)) return E_INVALIDARG;
        StaticPortMappingData snap = locked<true>(lock_, [&] { StaticPortMappingData tmp = d_; tmp.description = s; return tmp; });
        HRESULT hr = push_update(snap);
        if (hr >= 0) { tt::SysvScopedLock g(lock_); d_.description = std::move(s); }
        return hr;
    }
    HRESULT WINAPI EditInternalPort(LONG port) override
    {
        if (port <= 0 || port > 65535) return E_INVALIDARG;
        StaticPortMappingData snap = locked<true>(lock_, [&] { StaticPortMappingData tmp = d_; tmp.int_port = port; return tmp; });
        HRESULT hr = push_update(snap);
        if (hr >= 0) { tt::SysvScopedLock g(lock_); d_.int_port = port; }
        return hr;
    }
};

class StaticPortMappingCollection final : public tt::Com<StaticPortMappingCollection, IStaticPortMappingCollection> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<StaticPortMappingData> entries_;
    tt_upnp_igd igd_;

    std::vector<StaticPortMappingData> enumerate_live()
    {
        if (!igd_.valid) return locked<true>(lock_, [&] { return entries_; });
        std::vector<StaticPortMappingData> list;
        for (uint32_t i = 0; i < 256; i++) {
            tt_upnp_port_mapping m;
            if (!tt_upnp_igd_get_generic_port_mapping(igd_, i, m)) break;
            list.push_back(spm_from_upnp(m, igd_.external_ip));
        }
        return list;
    }
public:
    explicit StaticPortMappingCollection(const tt_upnp_igd &igd = {}) : igd_(igd) {}
    ~StaticPortMappingCollection() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDispatch_fw, &IID_IStaticPortMappingCollection });
    }
    FW_DISPATCH_IMPL(IStaticPortMappingCollection)

    HRESULT WINAPI get__NewEnum(IUnknown **value) override
    {
        if (!tt_probe_out_ptr((void **)value)) return E_POINTER;
        std::vector<StaticPortMappingData> snap = enumerate_live();
        std::vector<IDispatch *> items;
        for (const auto &e : snap) {
            auto *o = new (std::nothrow) StaticPortMapping(e, igd_);
            if (!o) { for (auto *p : items) p->Release(); return E_OUTOFMEMORY; }
            items.push_back(o);
        }
        return hnet_poke_enum(value, items);
    }
    HRESULT WINAPI get_Item(LONG port, BSTR protocol, IStaticPortMapping **mapping) override
    {
        if (!tt_probe_out_ptr((void **)mapping)) return E_POINTER;
        std::u16string proto;
        if (port < 0 || port > 65535 || !probe_valid_proto(protocol, proto)) return E_INVALIDARG;
        StaticPortMappingData snap;
        if (igd_.valid) {
            tt_upnp_port_mapping m;
            if (!tt_upnp_igd_get_specific_port_mapping(igd_, port, tt_u16_to_utf8(proto), m))
                return HR_FILE_NOT_FOUND;
            snap = spm_from_upnp(m, igd_.external_ip);
        } else {
            bool found = locked<true>(lock_, [&] {
                for (const auto &e : entries_)
                    if (e.ext_port == port && e.protocol.val == proto) { snap = e; return true; }
                return false;
            });
            if (!found) return HR_FILE_NOT_FOUND;
        }
        return hnet_poke_new(mapping, new (std::nothrow) StaticPortMapping(snap, igd_));
    }
    HRESULT WINAPI get_Count(LONG *value) override
    {
        if (!tt_probe_write_obj(value)) return E_POINTER;
        *value = (LONG)enumerate_live().size();
        return S_OK;
    }
    HRESULT WINAPI Remove(LONG port, BSTR protocol) override
    {
        std::u16string proto;
        if (port < 0 || port > 65535 || !probe_valid_proto(protocol, proto)) return E_INVALIDARG;
        if (igd_.valid) {
            return tt_upnp_igd_delete_port_mapping(igd_, port, tt_u16_to_utf8(proto)) ? S_OK : HR_FILE_NOT_FOUND;
        }
        tt::SysvScopedLock g(lock_);
        for (auto it = entries_.begin(); it != entries_.end(); ++it) {
            if (it->ext_port == port && it->protocol.val == proto) { entries_.erase(it); return S_OK; }
        }
        return HR_FILE_NOT_FOUND;
    }
    HRESULT WINAPI Add(LONG external, BSTR protocol, LONG internal, BSTR client,
                       VARIANT_BOOL enabled, BSTR description, IStaticPortMapping **mapping) override
    {
        if (!tt_probe_out_ptr((void **)mapping)) return E_POINTER;
        std::u16string proto;
        OptStr cl_s, desc_s;
        if (external <= 0 || external > 65535 || internal <= 0 || internal > 65535 ||
            !probe_valid_proto(protocol, proto) || !client || !probe_bstr_opt(client, cl_s) ||
            cl_s.val.empty() || !probe_bstr_opt(description, desc_s))
            return E_INVALIDARG;
        StaticPortMappingData d;
        if (igd_.valid && !igd_.external_ip.empty()) { d.ext_ip.set = true; d.ext_ip.val = tt_utf8_to_u16(igd_.external_ip); }
        d.ext_port = external;
        d.int_port = internal;
        d.protocol.set = true; d.protocol.val = std::move(proto);
        d.int_client = std::move(cl_s);
        d.enabled = (enabled != VARIANT_FALSE);
        d.description = std::move(desc_s);
        if (igd_.valid) {
            std::string proto_u8 = tt_u16_to_utf8(d.protocol.val);
            std::string client_u8 = tt_u16_to_utf8(d.int_client.val);
            std::string desc_u8 = tt_u16_to_utf8(d.description.val);
            if (!tt_upnp_igd_add_port_mapping(igd_, external, proto_u8, internal, client_u8, d.enabled, desc_u8))
                return E_FAIL;
        }
        auto *m = new (std::nothrow) StaticPortMapping(d, igd_);
        if (!m) return E_OUTOFMEMORY;
        if (!igd_.valid) {
            bool oom = false;
            {
                tt::SysvScopedLock g(lock_);
                bool replaced = false;
                for (auto &e : entries_) {
                    if (e.ext_port == d.ext_port && e.protocol.val == d.protocol.val) { e = std::move(d); replaced = true; break; }
                }
                if (!replaced) {
                    if (!tt::try_vec_grow(entries_, entries_.size() + 1u)) oom = true;
                    else entries_.push_back(std::move(d));
                }
            }
            if (oom) { m->Release(); return E_OUTOFMEMORY; }
        }
        return hnet_poke_new(mapping, m);
    }
};

/* Holds the program's callbacks as raw references: AddRef happens before and Release after the lock, so a
 * callback whose AddRef/Release re-enters this manager cannot deadlock it. */
class NATEventManager final : public tt::Com<NATEventManager, INATEventManager> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    IUnknown *ext_ip_cb_ = nullptr;
    IUnknown *num_entries_cb_ = nullptr;

    HRESULT replace(IUnknown *NATEventManager::*slot, IUnknown *unk)
    {
        if (unk && !tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        if (unk) {
            if (!tt::com_addref_safe(unk)) return E_INVALIDARG;
            self.hold(unk, [](void *p) { tt::com_release_safe(static_cast<IUnknown *>(p)); });
        }
        IUnknown *old;
        {
            tt::SysvScopedLock g(lock_);
            old = this->*slot;
            this->*slot = unk;
        }
        if (unk) self.give(unk);
        if (old) tt::com_release_safe(old);
        return S_OK;
    }
public:
    ~NATEventManager()
    {
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<NATEventManager *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            if (IUnknown *c1 = self->ext_ip_cb_) {
                self->ext_ip_cb_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(c1);
            }
            if (IUnknown *c2 = self->num_entries_cb_) {
                self->num_entries_cb_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(c2);
            }
            retry.end();
        } else {
            self->ext_ip_cb_ = nullptr;
            self->num_entries_cb_ = nullptr;
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INATEventManager }); }
    FW_DISPATCH_IMPL(INATEventManager)

    HRESULT WINAPI put_ExternalIPAddressCallback(IUnknown *unk) override { return replace(&NATEventManager::ext_ip_cb_, unk); }
    HRESULT WINAPI put_NumberOfEntriesCallback(IUnknown *unk) override { return replace(&NATEventManager::num_entries_cb_, unk); }
};

class UPnPNAT final : public tt::Com<UPnPNAT, IUPnPNAT> {
    std::atomic<IStaticPortMappingCollection *> static_coll_{ nullptr };
    std::atomic<IDynamicPortMappingCollection *> dyn_coll_{ nullptr };
public:
    ~UPnPNAT()
    {
        if (auto *p = static_coll_.load(std::memory_order_relaxed)) p->Release();
        if (auto *p = dyn_coll_.load(std::memory_order_relaxed)) p->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_IUPnPNAT }); }
    FW_DISPATCH_IMPL(IUPnPNAT)

    /* Discovers a UPnP IGD gateway via SSDP M-SEARCH; returns S_OK with *collection == NULL when none is present. */
    HRESULT WINAPI get_StaticPortMappingCollection(IStaticPortMappingCollection **collection) override
    {
        if (!tt_probe_out_ptr((void **)collection)) return E_POINTER;
        if (IStaticPortMappingCollection *cur = static_coll_.load(std::memory_order_acquire)) {
            cur->AddRef();
            return hnet_poke_new(collection, cur);
        }
        tt_upnp_igd igd;
        if (!tt_upnp_igd_discover(igd)) return S_OK;
        IStaticPortMappingCollection *fresh = new (std::nothrow) StaticPortMappingCollection(igd);
        if (!fresh) return E_OUTOFMEMORY;
        IStaticPortMappingCollection *expected = nullptr;
        if (!static_coll_.compare_exchange_strong(expected, fresh, std::memory_order_acq_rel, std::memory_order_acquire)) {
            fresh->Release();
            expected->AddRef();
            return hnet_poke_new(collection, expected);
        }
        fresh->AddRef();
        return hnet_poke_new(collection, fresh);
    }
    HRESULT WINAPI get_DynamicPortMappingCollection(IDynamicPortMappingCollection **collection) override
    {
        if (!tt_probe_out_ptr((void **)collection)) return E_POINTER;
        IDynamicPortMappingCollection *cur = dyn_coll_.load(std::memory_order_acquire);
        if (!cur) return S_OK;
        cur->AddRef();
        return hnet_poke_new(collection, cur);
    }
    HRESULT WINAPI get_NATEventManager(INATEventManager **manager) override
    {
        if (!tt_probe_out_ptr((void **)manager)) return E_POINTER;
        return hnet_poke_new(manager, new (std::nothrow) NATEventManager());
    }
};

/* ---- COM class factories ---- */
template <class T> HRESULT create_obj(const GUID &iid, void **out)
{
    T *o = new (std::nothrow) T();
    if (!o) {
        if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
        return E_OUTOFMEMORY;
    }
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

HRESULT create_fw_policy2(const GUID &iid, void **out)
{
    FwRules *r = new (std::nothrow) FwRules(false);
    if (!r) {
        if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
        return E_OUTOFMEMORY;
    }
    FwPolicy2 *o = new (std::nothrow) FwPolicy2(r);
    if (!o) {
        r->Release();
        if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
        return E_OUTOFMEMORY;
    }
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

} // namespace

TT_COM_CLASS(NetFwMgr,                   CLSID_NetFwMgr,                   create_obj<FwMgr>)
TT_COM_CLASS(NetFwPolicy2,               CLSID_NetFwPolicy2,               create_fw_policy2)
TT_COM_CLASS(NetFwRule,                  CLSID_NetFwRule,                  create_obj<FwRule>)
TT_COM_CLASS(NetFwAuthorizedApplication, CLSID_NetFwAuthorizedApplication, create_obj<FwAuthApp>)
TT_COM_CLASS(NetFwOpenPort,              CLSID_NetFwOpenPort,              create_obj<FwOpenPort>)
TT_COM_CLASS(NetFwProduct,               CLSID_NetFwProduct,               create_obj<FwProduct>)
TT_COM_CLASS(NetFwProducts,              CLSID_NetFwProducts,              create_obj<FwProducts>)
TT_COM_CLASS(UPnPNAT,                    CLSID_UPnPNAT,                    create_obj<UPnPNAT>)

extern void tt_com_register_progid(const char *progid, const GUID *clsid);
__attribute__((constructor)) static void hnetcfg_progids(void)
{
    tt_com_register_progid("HNetCfg.FwMgr",                   &CLSID_NetFwMgr);
    tt_com_register_progid("HNetCfg.FwPolicy2",               &CLSID_NetFwPolicy2);
    tt_com_register_progid("HNetCfg.FWRule",                  &CLSID_NetFwRule);
    tt_com_register_progid("HNetCfg.FwAuthorizedApplication", &CLSID_NetFwAuthorizedApplication);
    tt_com_register_progid("HNetCfg.FwOpenPort",              &CLSID_NetFwOpenPort);
    tt_com_register_progid("HNetCfg.FwProduct",               &CLSID_NetFwProduct);
    tt_com_register_progid("HNetCfg.FwProducts",              &CLSID_NetFwProducts);
    tt_com_register_progid("HNetCfg.NATUPnP",                 &CLSID_UPnPNAT);
    tt_com_register_progid("HNetCfg.NATUPnP.1",               &CLSID_UPnPNAT);
}

WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
static WINAPI HRESULT tt_hnetcfg_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!tt_probe_write_obj(out)) return E_POINTER;
    *out = nullptr;
    if (!clsid || !iid) return E_INVALIDARG;
    /* On Win11 26100, CLSID_NetFwMgr and CLSID_NetFwPolicy2 are hosted by FirewallAPI.dll,
     * so hnetcfg!DllGetClassObject returns CLASS_E_CLASSNOTAVAILABLE for them (CoCreateInstance
     * still activates them via TT_COM_CLASS). */
    static const GUID *const known[] = {
        &CLSID_NetFwRule, &CLSID_NetFwAuthorizedApplication,
        &CLSID_NetFwOpenPort, &CLSID_NetFwProduct, &CLSID_NetFwProducts, &CLSID_UPnPNAT,
    };
    bool ok = false;
    for (const GUID *g : known) if (*clsid == *g) { ok = true; break; }
    if (!ok) return CLASS_E_CLASSNOTAVAILABLE;
    return tt_com_builtin_class_object(*clsid, *iid, out);
}
static WINAPI HRESULT tt_hnetcfg_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_hnetcfg_DllRegisterServer(void) { return S_OK; }

TT_EXPORTS("hnetcfg", hnetcfg,
    { "DllGetClassObject",   (void *)tt_hnetcfg_DllGetClassObject },
    { "DllCanUnloadNow",     (void *)tt_hnetcfg_DllCanUnloadNow },
    { "DllRegisterServer",   (void *)tt_hnetcfg_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_hnetcfg_DllRegisterServer })
