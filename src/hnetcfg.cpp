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
#include <sys/random.h>
#include <algorithm>
#include <mutex>
#include <string>
#include <vector>

#define CLASS_E_CLASSNOTAVAILABLE ((HRESULT)0x80040111)
#define DISP_E_UNKNOWNINTERFACE   ((HRESULT)0x80020001)
#define DISPID_UNKNOWN            ((DISPID)-1)
#define HRESULT_WIN32_(e)         ((HRESULT)(0x80070000u | ((DWORD)(e) & 0xFFFFu)))
#define HR_FILE_NOT_FOUND         HRESULT_WIN32_(2)

namespace hnetcfg {

using tt::IUnknown;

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

using namespace hnetcfg;

namespace {

/* ---- helpers ---- */
inline VARIANT_BOOL vbool(bool b) { return b ? VARIANT_TRUE : VARIANT_FALSE; }

struct OptStr {
    bool set = false;
    std::u16string val;
    OptStr() = default;
    explicit OptStr(const char16_t *s) : set(s != nullptr), val(s ? s : u"") {}
    void assign_bstr(BSTR b)
    {
        if (!b) { set = false; val.clear(); }
        else { set = true; val.assign((const char16_t *)b, tt_wcslen(b)); }
    }
    HRESULT to_bstr(BSTR *out) const
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (!set) return S_OK;
        BSTR b = tt_SysAllocStringLen((const WCHAR *)val.c_str(), (UINT)val.size());
        if (!b) return E_OUTOFMEMORY;
        *out = b;
        return S_OK;
    }
};

struct OwnedVariant {
    VARIANT v;
    OwnedVariant() { tt_VariantInit(&v); }
    ~OwnedVariant() { tt_VariantClear(&v); }
    OwnedVariant(const OwnedVariant &o) { tt_VariantInit(&v); tt_VariantCopy(&v, &o.v); }
    OwnedVariant &operator=(const OwnedVariant &o)
    {
        if (this != &o) tt_VariantCopy(&v, &o.v);
        return *this;
    }
    HRESULT swap_in(const VARIANT &src)
    {
        OwnedVariant tmp;
        HRESULT hr = tt_VariantCopy(&tmp.v, &src);
        if (hr < 0) return hr;
        VARIANT old = v;
        v = tmp.v;
        tt_VariantInit(&tmp.v);
        tt_VariantClear(&old);
        return S_OK;
    }
    HRESULT copy_to(VARIANT *dst) const
    {
        if (!dst) return E_POINTER;
        tt_VariantInit(dst);
        return tt_VariantCopy(dst, &v);
    }
};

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

std::u16string bstr_to_u16(BSTR b)
{
    if (!b) return {};
    return std::u16string((const char16_t *)b, tt_wcslen(b));
}

template <class F> F kapi(const char *dll, const char *name) { return (F)tt_builtin_lookup(dll, name); }

std::u16string normalize_image_path(const std::u16string &in)
{
    if (in.empty()) return {};
    typedef DWORD (WINAPI *gfpn_t)(const WCHAR *, DWORD, WCHAR *, WCHAR **);
    typedef DWORD (WINAPI *glpn_t)(const WCHAR *, WCHAR *, DWORD);
    auto gfpn = kapi<gfpn_t>("kernel32", "GetFullPathNameW");
    auto glpn = kapi<glpn_t>("kernel32", "GetLongPathNameW");
    std::u16string cur = in;
    if (gfpn) {
        DWORD need = gfpn((const WCHAR *)in.c_str(), 0, nullptr, nullptr);
        if (need > 0 && need < 32768) {
            std::vector<WCHAR> buf(need + 1);
            DWORD got = gfpn((const WCHAR *)in.c_str(), (DWORD)buf.size(), buf.data(), nullptr);
            if (got > 0 && got < buf.size()) cur.assign((const char16_t *)buf.data(), got);
        }
    }
    if (glpn && !cur.empty()) {
        DWORD need = glpn((const WCHAR *)cur.c_str(), nullptr, 0);
        if (need > 0 && need < 32768) {
            std::vector<WCHAR> buf(need + 1);
            DWORD got = glpn((const WCHAR *)cur.c_str(), buf.data(), (DWORD)buf.size());
            if (got > 0 && got < buf.size()) cur.assign((const char16_t *)buf.data(), got);
        }
    }
    return cur;
}

std::u16string current_exe_path()
{
    typedef DWORD (WINAPI *gmfn_t)(HMODULE, WCHAR *, DWORD);
    auto gmfn = kapi<gmfn_t>("kernel32", "GetModuleFileNameW");
    if (!gmfn) return {};
    WCHAR buf[1024];
    DWORD n = gmfn(nullptr, buf, (DWORD)(sizeof buf / sizeof *buf));
    if (!n || n >= sizeof buf / sizeof *buf) return {};
    return std::u16string((const char16_t *)buf, n);
}

#define FW_DISPATCH_IMPL                                                                                                    \
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n) return E_POINTER; *n = 0; return S_OK; }                    \
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { if (ti) *ti = nullptr; return E_NOTIMPL; }            \
    HRESULT WINAPI GetIDsOfNames(const GUID &iid, WCHAR **names, UINT n, LCID, DISPID *ids) override                        \
    {                                                                                                                       \
        if (!(iid == IID_NULL_fw)) return DISP_E_UNKNOWNINTERFACE;                                                          \
        if ((n > 0 && (!names || !ids))) return E_INVALIDARG;                                                               \
        for (UINT i = 0; i < n; i++) ids[i] = DISPID_UNKNOWN;                                                               \
        return DISP_E_UNKNOWNNAME;                                                                                          \
    }                                                                                                                       \
    HRESULT WINAPI Invoke(DISPID, const GUID &iid, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override       \
    {                                                                                                                       \
        return (iid == IID_NULL_fw) ? DISP_E_MEMBERNOTFOUND : DISP_E_UNKNOWNINTERFACE;                                      \
    }

/* ---- snapshot IEnumVARIANT over IDispatch* items ---- */
class DispatchEnum final : public tt::Com<DispatchEnum, IEnumVARIANT> {
    std::vector<IDispatch *> items_;
    size_t pos_ = 0;
public:
    explicit DispatchEnum(std::vector<IDispatch *> items, size_t pos = 0) : items_(std::move(items)), pos_(pos)
    {
        for (IDispatch *d : items_) d->AddRef();
    }
    ~DispatchEnum() { for (IDispatch *d : items_) d->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumVARIANT_fw }); }
    HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *fetched) override
    {
        if (celt > 0 && !rgVar) return E_POINTER;
        if (celt != 1 && !fetched) return E_INVALIDARG;
        ULONG k = 0;
        for (; k < celt && pos_ < items_.size(); k++, pos_++) {
            tt_VariantInit(&rgVar[k]);
            rgVar[k].vt = VT_DISPATCH;
            rgVar[k].pdispVal = items_[pos_];
            items_[pos_]->AddRef();
        }
        if (fetched) *fetched = k;
        return k == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        size_t rem = items_.size() - pos_;
        if ((size_t)celt <= rem) { pos_ += celt; return S_OK; }
        pos_ = items_.size();
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumVARIANT **out) override
    {
        if (!out) return E_POINTER;
        *out = new DispatchEnum(items_, pos_);
        return S_OK;
    }
};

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
    OwnedVariant interfaces;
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
    OwnedVariant excluded_interfaces;
    IcmpData icmp;
    RemoteAdminData remote_admin;
    std::vector<OpenPortData> open_ports;
    std::vector<AuthAppData> auth_apps;
    ServiceData services[3];

    void init_defaults()
    {
        firewall_enabled = true;
        block_all_inbound = false;
        notifications_disabled = false;
        unicast_disabled = false;
        default_inbound = NET_FW_ACTION_BLOCK;
        default_outbound = NET_FW_ACTION_ALLOW;
        tt_VariantClear(&excluded_interfaces.v);
        icmp = IcmpData{};
        remote_admin = RemoteAdminData{};
        open_ports.clear();
        auth_apps.clear();
        services[0] = ServiceData{ NET_FW_SERVICE_FILE_AND_PRINT, u"File and Printer Sharing" };
        services[1] = ServiceData{ NET_FW_SERVICE_UPNP,           u"UPnP Framework" };
        services[2] = ServiceData{ NET_FW_SERVICE_REMOTE_DESKTOP, u"Remote Desktop" };
    }
};

struct ProductEntry {
    uint64_t reg_id = 0;
    OptStr display_name;
    OwnedVariant categories;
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
typedef LONG (WINAPI *RegEnumValueW_t)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *);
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

std::u16string serialize_rule(const RuleData &r)
{
    std::u16string s = u"v2.30|Action=";
    s += (r.action == NET_FW_ACTION_ALLOW) ? u"Allow" : u"Block";
    s += u"|Active="; s += r.enabled ? u"TRUE" : u"FALSE";
    s += u"|Dir="; s += (r.direction == NET_FW_RULE_DIR_OUT) ? u"Out" : u"In";
    s += u"|Protocol="; s += i64_to_u16(r.protocol);
    s += u"|Profiles="; s += i64_to_u16(r.profiles);
    s += u"|Edge="; s += r.edge_traversal ? u"TRUE" : u"FALSE";
    s += u"|EdgeOpt="; s += i64_to_u16(r.edge_options);
    s += u"|SecFlags="; s += i64_to_u16(r.secure_flags);
    auto add_opt = [&](const char16_t *k, const OptStr &o) {
        if (o.set) { s += u"|"; s += k; s += u"="; s += escape_pipe(o.val); }
    };
    add_opt(u"Name", r.name);
    add_opt(u"Desc", r.desc);
    add_opt(u"App", r.app_name);
    add_opt(u"Svc", r.service_name);
    add_opt(u"LPort", r.local_ports);
    add_opt(u"RPort", r.remote_ports);
    add_opt(u"LA4", r.local_addrs);
    add_opt(u"RA4", r.remote_addrs);
    add_opt(u"ICMP", r.icmp_codes);
    add_opt(u"IfType", r.interface_types);
    add_opt(u"EmbedCtxt", r.grouping);
    add_opt(u"Pkg", r.local_app_pkg_id);
    add_opt(u"LUOwn", r.local_user_owner);
    add_opt(u"LUAuth", r.local_user_auth);
    add_opt(u"RUAuth", r.remote_user_auth);
    add_opt(u"RMAuth", r.remote_machine_auth);
    s += u"|";
    return s;
}

bool deserialize_rule(const std::u16string &reg_id, const std::u16string &raw, RuleData &out)
{
    out = RuleData{};
    out.reg_id = reg_id;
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
        else if (k == u"Profiles") out.profiles = (LONG)u16_to_i64(v, NET_FW_PROFILE2_ALL);
        else if (k == u"Edge") out.edge_traversal = ieq_u16(v, u"TRUE");
        else if (k == u"EdgeOpt") out.edge_options = (LONG)u16_to_i64(v, 0);
        else if (k == u"SecFlags") out.secure_flags = (LONG)u16_to_i64(v, 0);
        else if (k == u"Name") { out.name.set = true; out.name.val = v; }
        else if (k == u"Desc") { out.desc.set = true; out.desc.val = v; }
        else if (k == u"App") { out.app_name.set = true; out.app_name.val = v; }
        else if (k == u"Svc") { out.service_name.set = true; out.service_name.val = v; }
        else if (k == u"LPort") { out.local_ports.set = true; out.local_ports.val = v; }
        else if (k == u"RPort") { out.remote_ports.set = true; out.remote_ports.val = v; }
        else if (k == u"LA4") { out.local_addrs.set = true; out.local_addrs.val = v; }
        else if (k == u"RA4") { out.remote_addrs.set = true; out.remote_addrs.val = v; }
        else if (k == u"ICMP") { out.icmp_codes.set = true; out.icmp_codes.val = v; }
        else if (k == u"IfType") { out.interface_types.set = true; out.interface_types.val = v; }
        else if (k == u"EmbedCtxt") { out.grouping.set = true; out.grouping.val = v; }
        else if (k == u"Pkg") { out.local_app_pkg_id.set = true; out.local_app_pkg_id.val = v; }
        else if (k == u"LUOwn") { out.local_user_owner.set = true; out.local_user_owner.val = v; }
        else if (k == u"LUAuth") { out.local_user_auth.set = true; out.local_user_auth.val = v; }
        else if (k == u"RUAuth") { out.remote_user_auth.set = true; out.remote_user_auth.val = v; }
        else if (k == u"RMAuth") { out.remote_machine_auth.set = true; out.remote_machine_auth.val = v; }
    }
    return out.name.set && !out.name.val.empty();
}

void reg_save_rule(const RuleData &r)
{
    if (r.reg_id.empty()) return;
    tt_reg_system reg_sys_;
    auto create = kapi<RegCreateKeyExW_t>("advapi32", "RegCreateKeyExW");
    auto setv   = kapi<RegSetValueExW_t>("advapi32", "RegSetValueExW");
    auto close  = kapi<RegCloseKey_t>("advapi32", "RegCloseKey");
    if (!create || !setv || !close) return;
    HANDLE k = nullptr;
    if (create(hklm_handle(), (const WCHAR *)REG_FW_RULES, 0, nullptr, 0, 0x20006 /* KEY_WRITE */, nullptr, &k, nullptr)) return;
    std::u16string data = serialize_rule(r);
    setv(k, (const WCHAR *)r.reg_id.c_str(), 0, 1 /* REG_SZ */, (const BYTE *)data.c_str(), (DWORD)((data.size() + 1) * sizeof(char16_t)));
    close(k);
}

void reg_delete_rule(const std::u16string &reg_id)
{
    if (reg_id.empty()) return;
    tt_reg_system reg_sys_;
    auto open  = kapi<RegOpenKeyExW_t>("advapi32", "RegOpenKeyExW");
    auto delv  = kapi<RegDeleteValueW_t>("advapi32", "RegDeleteValueW");
    auto close = kapi<RegCloseKey_t>("advapi32", "RegCloseKey");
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

void reg_save_profile_dword(int idx, const char16_t *name, DWORD val)
{
    tt_reg_system reg_sys_;
    auto create = kapi<RegCreateKeyExW_t>("advapi32", "RegCreateKeyExW");
    auto setv   = kapi<RegSetValueExW_t>("advapi32", "RegSetValueExW");
    auto close  = kapi<RegCloseKey_t>("advapi32", "RegCloseKey");
    if (!create || !setv || !close) return;
    HANDLE k = nullptr;
    if (create(hklm_handle(), (const WCHAR *)profile_reg_subkey(idx), 0, nullptr, 0, 0x20006, nullptr, &k, nullptr)) return;
    setv(k, (const WCHAR *)name, 0, 4 /* REG_DWORD */, (const BYTE *)&val, sizeof val);
    close(k);
}

/* ---- Global in-prefix Firewall State ---- */
struct FwState {
    std::mutex lock;
    bool loaded = false;
    uint64_t next_id = 1;
    /* 0 = Domain, 1 = Private/Standard, 2 = Public */
    ProfileData profiles[3];
    std::vector<RuleData> main_rules;
    std::vector<RuleData> restriction_rules;
    std::vector<RestrictedServiceEntry> restricted_services;
    std::vector<ProductEntry> products;

    FwState() { for (auto &p : profiles) p.init_defaults(); }

    std::u16string make_reg_id_locked()
    {
        uint8_t b[16] = {};
        if (getrandom(b, sizeof b, 0) != (ssize_t)sizeof b) {
            uint64_t a = next_id++ * 0x9E3779B97F4A7C15ULL;
            uint64_t c = (uintptr_t)this ^ (a >> 17);
            memcpy(b, &a, 8);
            memcpy(b + 8, &c, 8);
        }
        b[6] = (uint8_t)((b[6] & 0x0Fu) | 0x40u); /* RFC 4122 v4 */
        b[8] = (uint8_t)((b[8] & 0x3Fu) | 0x80u);
        char buf[64];
        snprintf(buf, sizeof buf, "{%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
                 b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
        return u16_from_ascii(buf);
    }

    void restore_defaults_locked()
    {
        ensure_loaded_locked();
        for (const auto &r : main_rules) reg_delete_rule(r.reg_id);
        main_rules.clear();
        restriction_rules.clear();
        restricted_services.clear();
        for (int i = 0; i < 3; i++) {
            profiles[i].init_defaults();
            reg_save_profile_dword(i, u"EnableFirewall", 1u);
            reg_save_profile_dword(i, u"DoNotAllowExceptions", 0u);
            reg_save_profile_dword(i, u"DisableNotifications", 0u);
            reg_save_profile_dword(i, u"DisableUnicastResponsesToMulticastBroadcast", 0u);
            reg_save_profile_dword(i, u"DefaultInboundAction", 1u);
            reg_save_profile_dword(i, u"DefaultOutboundAction", 0u);
        }
    }

    void ensure_loaded_locked()
    {
        if (loaded) return;
        loaded = true;
        tt_reg_system reg_sys_;
        auto open  = kapi<RegOpenKeyExW_t>("advapi32", "RegOpenKeyExW");
        auto qv    = kapi<RegQueryValueExW_t>("advapi32", "RegQueryValueExW");
        auto ev    = kapi<RegEnumValueW_t>("advapi32", "RegEnumValueW");
        auto close = kapi<RegCloseKey_t>("advapi32", "RegCloseKey");
        if (!open || !close) return;

        /* Load profile flags from prefix registry if present */
        if (qv) {
            for (int i = 0; i < 3; i++) {
                HANDLE k = nullptr;
                if (open(hklm_handle(), (const WCHAR *)profile_reg_subkey(i), 0, 0x20019 /* KEY_READ */, &k)) continue;
                auto rd_dw = [&](const char16_t *nm, DWORD &out) -> bool {
                    DWORD t = 0, sz = sizeof out;
                    return !qv(k, (const WCHAR *)nm, nullptr, &t, (BYTE *)&out, &sz) && t == 4 && sz == sizeof out;
                };
                DWORD dw = 0;
                if (rd_dw(u"EnableFirewall", dw)) profiles[i].firewall_enabled = dw != 0;
                if (rd_dw(u"DoNotAllowExceptions", dw)) profiles[i].block_all_inbound = dw != 0;
                if (rd_dw(u"DisableNotifications", dw)) profiles[i].notifications_disabled = dw != 0;
                if (rd_dw(u"DisableUnicastResponsesToMulticastBroadcast", dw)) profiles[i].unicast_disabled = dw != 0;
                if (rd_dw(u"DefaultInboundAction", dw)) profiles[i].default_inbound = dw ? NET_FW_ACTION_BLOCK : NET_FW_ACTION_ALLOW;
                if (rd_dw(u"DefaultOutboundAction", dw)) profiles[i].default_outbound = dw ? NET_FW_ACTION_BLOCK : NET_FW_ACTION_ALLOW;
                close(k);
            }
        }

        /* Load FirewallRules */
        if (ev) {
            HANDLE k = nullptr;
            if (!open(hklm_handle(), (const WCHAR *)REG_FW_RULES, 0, 0x20019, &k)) {
                WCHAR name_buf[256];
                std::vector<BYTE> data_buf(4096);
                for (DWORD idx = 0;; idx++) {
                    DWORD nlen = (DWORD)(sizeof name_buf / sizeof *name_buf);
                    DWORD dlen = (DWORD)data_buf.size();
                    DWORD type = 0;
                    LONG r = ev(k, idx, name_buf, &nlen, nullptr, &type, data_buf.data(), &dlen);
                    if (r == 234 /* ERROR_MORE_DATA */ && dlen <= 1024 * 1024) {
                        data_buf.resize(dlen + 4);
                        nlen = (DWORD)(sizeof name_buf / sizeof *name_buf);
                        dlen = (DWORD)data_buf.size();
                        r = ev(k, idx, name_buf, &nlen, nullptr, &type, data_buf.data(), &dlen);
                    }
                    if (r) break;
                    if (type != 1 /* REG_SZ */ || dlen < sizeof(char16_t)) continue;
                    size_t wlen = dlen / sizeof(char16_t);
                    const char16_t *wptr = (const char16_t *)data_buf.data();
                    while (wlen > 0 && wptr[wlen - 1] == 0) wlen--;
                    RuleData rd;
                    if (deserialize_rule(std::u16string((const char16_t *)name_buf, nlen),
                                         std::u16string(wptr, wlen), rd)) {
                        rd.id = next_id++;
                        main_rules.push_back(std::move(rd));
                    }
                }
                close(k);
            }
        }
    }
};

FwState &fw_state()
{
    static FwState *s = new FwState();
    return *s;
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

/* ---- FwRule (implements INetFwRule, INetFwRule2, INetFwRule3) ---- */
class FwRule final : public tt::Com<FwRule, INetFwRule3> {
    std::mutex local_lock_;
    RuleData data_;
    bool bound_ = false;
    bool is_restriction_ = false;
    uint64_t bound_id_ = 0;

    void sync_back_if_bound(const RuleData &snap)
    {
        if (!bound_) return;
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        auto &vec = is_restriction_ ? st.restriction_rules : st.main_rules;
        for (auto &r : vec) {
            if (r.id == bound_id_) {
                std::u16string rid = r.reg_id;
                r = snap;
                r.id = bound_id_;
                r.reg_id = rid;
                if (!is_restriction_) reg_save_rule(r);
                break;
            }
        }
    }
    RuleData load_current()
    {
        if (bound_) {
            FwState &st = fw_state();
            std::lock_guard<std::mutex> g(st.lock);
            auto &vec = is_restriction_ ? st.restriction_rules : st.main_rules;
            for (const auto &r : vec) if (r.id == bound_id_) return r;
        }
        std::lock_guard<std::mutex> g(local_lock_);
        return data_;
    }
    template <class Fn> HRESULT mutate(Fn &&fn)
    {
        RuleData snap;
        {
            std::lock_guard<std::mutex> g(local_lock_);
            HRESULT hr = fn(data_);
            if (hr < 0) return hr;
            snap = data_;
        }
        sync_back_if_bound(snap);
        return S_OK;
    }

public:
    FwRule() = default;
    FwRule(const RuleData &d, bool bound, bool restriction)
        : data_(d), bound_(bound), is_restriction_(restriction), bound_id_(d.id) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwRule, &IID_INetFwRule2, &IID_INetFwRule3 });
    }
    FW_DISPATCH_IMPL

    HRESULT WINAPI get_Name(BSTR *v) override { return load_current().name.to_bstr(v); }
    HRESULT WINAPI put_Name(BSTR v) override
    {
        if (bound_ && (!v || !*v)) return E_INVALIDARG;
        return mutate([&](RuleData &d) { d.name.assign_bstr(v); return S_OK; });
    }
    HRESULT WINAPI get_Description(BSTR *v) override { return load_current().desc.to_bstr(v); }
    HRESULT WINAPI put_Description(BSTR v) override { return mutate([&](RuleData &d) { d.desc.assign_bstr(v); return S_OK; }); }
    HRESULT WINAPI get_ApplicationName(BSTR *v) override { return load_current().app_name.to_bstr(v); }
    HRESULT WINAPI put_ApplicationName(BSTR v) override { return mutate([&](RuleData &d) { d.app_name.assign_bstr(v); return S_OK; }); }
    HRESULT WINAPI get_ServiceName(BSTR *v) override { return load_current().service_name.to_bstr(v); }
    HRESULT WINAPI put_ServiceName(BSTR v) override { return mutate([&](RuleData &d) { d.service_name.assign_bstr(v); return S_OK; }); }
    HRESULT WINAPI get_Protocol(LONG *v) override { if (!v) return E_POINTER; *v = load_current().protocol; return S_OK; }
    HRESULT WINAPI put_Protocol(LONG v) override
    {
        if (v < 0 || v > 256) return E_INVALIDARG;
        return mutate([&](RuleData &d) { d.protocol = v; return S_OK; });
    }
    HRESULT WINAPI get_LocalPorts(BSTR *v) override { return load_current().local_ports.to_bstr(v); }
    HRESULT WINAPI put_LocalPorts(BSTR v) override { return mutate([&](RuleData &d) { d.local_ports.assign_bstr(v); return S_OK; }); }
    HRESULT WINAPI get_RemotePorts(BSTR *v) override { return load_current().remote_ports.to_bstr(v); }
    HRESULT WINAPI put_RemotePorts(BSTR v) override { return mutate([&](RuleData &d) { d.remote_ports.assign_bstr(v); return S_OK; }); }
    HRESULT WINAPI get_LocalAddresses(BSTR *v) override { return load_current().local_addrs.to_bstr(v); }
    HRESULT WINAPI put_LocalAddresses(BSTR v) override
    {
        return mutate([&](RuleData &d) { if (!v || !*v) d.local_addrs = OptStr(u"*"); else d.local_addrs.assign_bstr(v); return S_OK; });
    }
    HRESULT WINAPI get_RemoteAddresses(BSTR *v) override { return load_current().remote_addrs.to_bstr(v); }
    HRESULT WINAPI put_RemoteAddresses(BSTR v) override
    {
        return mutate([&](RuleData &d) { if (!v || !*v) d.remote_addrs = OptStr(u"*"); else d.remote_addrs.assign_bstr(v); return S_OK; });
    }
    HRESULT WINAPI get_IcmpTypesAndCodes(BSTR *v) override { return load_current().icmp_codes.to_bstr(v); }
    HRESULT WINAPI put_IcmpTypesAndCodes(BSTR v) override { return mutate([&](RuleData &d) { d.icmp_codes.assign_bstr(v); return S_OK; }); }
    HRESULT WINAPI get_Direction(NET_FW_RULE_DIRECTION *v) override { if (!v) return E_POINTER; *v = load_current().direction; return S_OK; }
    HRESULT WINAPI put_Direction(NET_FW_RULE_DIRECTION v) override
    {
        if (v != NET_FW_RULE_DIR_IN && v != NET_FW_RULE_DIR_OUT) return E_INVALIDARG;
        return mutate([&](RuleData &d) { d.direction = v; return S_OK; });
    }
    HRESULT WINAPI get_Interfaces(VARIANT *v) override { return load_current().interfaces.copy_to(v); }
    HRESULT WINAPI put_Interfaces(VARIANT v) override
    {
        OwnedVariant copied;
        HRESULT hr = tt_VariantCopy(&copied.v, &v);
        if (hr < 0) return hr;
        OwnedVariant old;
        RuleData snap;
        {
            std::lock_guard<std::mutex> g(local_lock_);
            old.v = data_.interfaces.v;
            data_.interfaces.v = copied.v;
            tt_VariantInit(&copied.v);
            snap = data_;
        }
        sync_back_if_bound(snap);
        return S_OK;
    }
    HRESULT WINAPI get_InterfaceTypes(BSTR *v) override { return load_current().interface_types.to_bstr(v); }
    HRESULT WINAPI put_InterfaceTypes(BSTR v) override
    {
        return mutate([&](RuleData &d) { if (!v || !*v) d.interface_types = OptStr(u"All"); else d.interface_types.assign_bstr(v); return S_OK; });
    }
    HRESULT WINAPI get_Enabled(VARIANT_BOOL *v) override { if (!v) return E_POINTER; *v = vbool(load_current().enabled); return S_OK; }
    HRESULT WINAPI put_Enabled(VARIANT_BOOL v) override { return mutate([&](RuleData &d) { d.enabled = (v != VARIANT_FALSE); return S_OK; }); }
    HRESULT WINAPI get_Grouping(BSTR *v) override { return load_current().grouping.to_bstr(v); }
    HRESULT WINAPI put_Grouping(BSTR v) override { return mutate([&](RuleData &d) { d.grouping.assign_bstr(v); return S_OK; }); }
    HRESULT WINAPI get_Profiles(LONG *v) override { if (!v) return E_POINTER; *v = load_current().profiles; return S_OK; }
    HRESULT WINAPI put_Profiles(LONG v) override
    {
        if (!valid_profile2_mask(v)) return E_INVALIDARG;
        return mutate([&](RuleData &d) { d.profiles = v; return S_OK; });
    }
    HRESULT WINAPI get_EdgeTraversal(VARIANT_BOOL *v) override { if (!v) return E_POINTER; *v = vbool(load_current().edge_traversal); return S_OK; }
    HRESULT WINAPI put_EdgeTraversal(VARIANT_BOOL v) override
    {
        return mutate([&](RuleData &d) { d.edge_traversal = (v != VARIANT_FALSE); d.edge_options = d.edge_traversal ? 1 : 0; return S_OK; });
    }
    HRESULT WINAPI get_Action(NET_FW_ACTION *v) override { if (!v) return E_POINTER; *v = load_current().action; return S_OK; }
    HRESULT WINAPI put_Action(NET_FW_ACTION v) override
    {
        if (v != NET_FW_ACTION_BLOCK && v != NET_FW_ACTION_ALLOW) return E_INVALIDARG;
        return mutate([&](RuleData &d) { d.action = v; return S_OK; });
    }
    /* INetFwRule2 */
    HRESULT WINAPI get_EdgeTraversalOptions(LONG *v) override { if (!v) return E_POINTER; *v = load_current().edge_options; return S_OK; }
    HRESULT WINAPI put_EdgeTraversalOptions(LONG v) override
    {
        if (v < 0 || v > 3) return E_INVALIDARG;
        return mutate([&](RuleData &d) { d.edge_options = v; d.edge_traversal = (v == 1); return S_OK; });
    }
    /* INetFwRule3 */
    HRESULT WINAPI get_LocalAppPackageId(BSTR *v) override { return load_current().local_app_pkg_id.to_bstr(v); }
    HRESULT WINAPI put_LocalAppPackageId(BSTR v) override { return mutate([&](RuleData &d) { d.local_app_pkg_id.assign_bstr(v); return S_OK; }); }
    HRESULT WINAPI get_LocalUserOwner(BSTR *v) override { return load_current().local_user_owner.to_bstr(v); }
    HRESULT WINAPI put_LocalUserOwner(BSTR v) override { return mutate([&](RuleData &d) { d.local_user_owner.assign_bstr(v); return S_OK; }); }
    HRESULT WINAPI get_LocalUserAuthorizedList(BSTR *v) override { return load_current().local_user_auth.to_bstr(v); }
    HRESULT WINAPI put_LocalUserAuthorizedList(BSTR v) override { return mutate([&](RuleData &d) { d.local_user_auth.assign_bstr(v); return S_OK; }); }
    HRESULT WINAPI get_RemoteUserAuthorizedList(BSTR *v) override { return load_current().remote_user_auth.to_bstr(v); }
    HRESULT WINAPI put_RemoteUserAuthorizedList(BSTR v) override { return mutate([&](RuleData &d) { d.remote_user_auth.assign_bstr(v); return S_OK; }); }
    HRESULT WINAPI get_RemoteMachineAuthorizedList(BSTR *v) override { return load_current().remote_machine_auth.to_bstr(v); }
    HRESULT WINAPI put_RemoteMachineAuthorizedList(BSTR v) override { return mutate([&](RuleData &d) { d.remote_machine_auth.assign_bstr(v); return S_OK; }); }
    HRESULT WINAPI get_SecureFlags(LONG *v) override { if (!v) return E_POINTER; *v = load_current().secure_flags; return S_OK; }
    HRESULT WINAPI put_SecureFlags(LONG v) override { return mutate([&](RuleData &d) { d.secure_flags = v; return S_OK; }); }
};

HRESULT read_rule_from_com(INetFwRule *rule, RuleData &out)
{
    auto grab_bstr = [](auto getter, OptStr &dst) {
        BSTR b = nullptr;
        if (getter(&b) == S_OK) { dst.assign_bstr(b); tt_SysFreeString(b); }
    };
    grab_bstr([&](BSTR *b) { return rule->get_Name(b); }, out.name);
    if (!out.name.set || out.name.val.empty()) return E_INVALIDARG;
    grab_bstr([&](BSTR *b) { return rule->get_Description(b); }, out.desc);
    grab_bstr([&](BSTR *b) { return rule->get_ApplicationName(b); }, out.app_name);
    grab_bstr([&](BSTR *b) { return rule->get_ServiceName(b); }, out.service_name);
    rule->get_Protocol(&out.protocol);
    grab_bstr([&](BSTR *b) { return rule->get_LocalPorts(b); }, out.local_ports);
    grab_bstr([&](BSTR *b) { return rule->get_RemotePorts(b); }, out.remote_ports);
    grab_bstr([&](BSTR *b) { return rule->get_LocalAddresses(b); }, out.local_addrs);
    grab_bstr([&](BSTR *b) { return rule->get_RemoteAddresses(b); }, out.remote_addrs);
    grab_bstr([&](BSTR *b) { return rule->get_IcmpTypesAndCodes(b); }, out.icmp_codes);
    rule->get_Direction(&out.direction);
    VARIANT v; tt_VariantInit(&v);
    if (rule->get_Interfaces(&v) == S_OK) { out.interfaces.swap_in(v); tt_VariantClear(&v); }
    grab_bstr([&](BSTR *b) { return rule->get_InterfaceTypes(b); }, out.interface_types);
    VARIANT_BOOL vb = VARIANT_FALSE;
    if (rule->get_Enabled(&vb) == S_OK) out.enabled = (vb != VARIANT_FALSE);
    grab_bstr([&](BSTR *b) { return rule->get_Grouping(b); }, out.grouping);
    rule->get_Profiles(&out.profiles);
    if (rule->get_EdgeTraversal(&vb) == S_OK) out.edge_traversal = (vb != VARIANT_FALSE);
    rule->get_Action(&out.action);

    INetFwRule2 *r2 = nullptr;
    if (rule->QueryInterface(IID_INetFwRule2, (void **)&r2) == S_OK && r2) {
        r2->get_EdgeTraversalOptions(&out.edge_options);
        r2->Release();
    }
    INetFwRule3 *r3 = nullptr;
    if (rule->QueryInterface(IID_INetFwRule3, (void **)&r3) == S_OK && r3) {
        grab_bstr([&](BSTR *b) { return r3->get_LocalAppPackageId(b); }, out.local_app_pkg_id);
        grab_bstr([&](BSTR *b) { return r3->get_LocalUserOwner(b); }, out.local_user_owner);
        grab_bstr([&](BSTR *b) { return r3->get_LocalUserAuthorizedList(b); }, out.local_user_auth);
        grab_bstr([&](BSTR *b) { return r3->get_RemoteUserAuthorizedList(b); }, out.remote_user_auth);
        grab_bstr([&](BSTR *b) { return r3->get_RemoteMachineAuthorizedList(b); }, out.remote_machine_auth);
        r3->get_SecureFlags(&out.secure_flags);
        r3->Release();
    }
    return S_OK;
}

/* ---- FwRules ---- */
class FwRules final : public tt::Com<FwRules, INetFwRules> {
    bool is_restriction_ = false;
public:
    explicit FwRules(bool restriction = false) : is_restriction_(restriction) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwRules }); }
    FW_DISPATCH_IMPL

    HRESULT WINAPI get_Count(LONG *count) override
    {
        if (!count) return E_POINTER;
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        const auto &vec = is_restriction_ ? st.restriction_rules : st.main_rules;
        *count = (LONG)vec.size();
        return S_OK;
    }
    HRESULT WINAPI Add(INetFwRule *rule) override
    {
        if (!rule) return E_POINTER;
        RuleData rd;
        HRESULT hr = read_rule_from_com(rule, rd);
        if (hr < 0) return hr;
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        auto &vec = is_restriction_ ? st.restriction_rules : st.main_rules;
        for (auto &existing : vec) {
            if (ieq_u16(existing.name.val, rd.name.val)) {
                rd.id = existing.id;
                rd.reg_id = existing.reg_id;
                existing = std::move(rd);
                if (!is_restriction_) reg_save_rule(existing);
                return S_OK;
            }
        }
        rd.id = st.next_id++;
        if (!is_restriction_) rd.reg_id = st.make_reg_id_locked();
        vec.push_back(std::move(rd));
        if (!is_restriction_) reg_save_rule(vec.back());
        return S_OK;
    }
    HRESULT WINAPI Remove(BSTR name) override
    {
        if (!name || !*name) return E_INVALIDARG;
        std::u16string target = bstr_to_u16(name);
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        auto &vec = is_restriction_ ? st.restriction_rules : st.main_rules;
        for (auto it = vec.begin(); it != vec.end(); ) {
            if (ieq_u16(it->name.val, target)) {
                if (!is_restriction_) reg_delete_rule(it->reg_id);
                it = vec.erase(it);
            } else {
                ++it;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI Item(BSTR name, INetFwRule **rule) override
    {
        if (!rule) return E_POINTER;
        *rule = nullptr;
        if (!name || !*name) return E_INVALIDARG;
        std::u16string target = bstr_to_u16(name);
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        const auto &vec = is_restriction_ ? st.restriction_rules : st.main_rules;
        for (const auto &r : vec) {
            if (ieq_u16(r.name.val, target)) {
                *rule = new FwRule(r, true, is_restriction_);
                return S_OK;
            }
        }
        return HR_FILE_NOT_FOUND;
    }
    HRESULT WINAPI get__NewEnum(IUnknown **newEnum) override
    {
        if (!newEnum) return E_POINTER;
        *newEnum = nullptr;
        std::vector<RuleData> snap;
        {
            FwState &st = fw_state();
            std::lock_guard<std::mutex> g(st.lock);
            st.ensure_loaded_locked();
            snap = is_restriction_ ? st.restriction_rules : st.main_rules;
        }
        std::vector<IDispatch *> items;
        items.reserve(snap.size());
        for (const auto &r : snap) items.push_back(new FwRule(r, true, is_restriction_));
        *newEnum = new DispatchEnum(items);
        for (IDispatch *d : items) d->Release();
        return S_OK;
    }
};

/* ---- FwServiceRestriction ---- */
class FwServiceRestriction final : public tt::Com<FwServiceRestriction, INetFwServiceRestriction> {
    tt::ComPtr<FwRules> rules_;
public:
    FwServiceRestriction() : rules_(new FwRules(true)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwServiceRestriction });
    }
    FW_DISPATCH_IMPL

    HRESULT WINAPI RestrictService(BSTR serviceName, BSTR appName, VARIANT_BOOL restrictService,
                                   VARIANT_BOOL serviceSidRestricted) override
    {
        if (!serviceName || !*serviceName || !appName || !*appName) return E_INVALIDARG;
        std::u16string svc = bstr_to_u16(serviceName), app = bstr_to_u16(appName);
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        for (auto &e : st.restricted_services) {
            if (ieq_u16(e.service_name, svc) && ieq_u16(e.app_name, app)) {
                e.restricted = (restrictService != VARIANT_FALSE);
                e.sid_restricted = (serviceSidRestricted != VARIANT_FALSE);
                return S_OK;
            }
        }
        st.restricted_services.push_back({ svc, app, restrictService != VARIANT_FALSE, serviceSidRestricted != VARIANT_FALSE });
        return S_OK;
    }
    HRESULT WINAPI ServiceRestricted(BSTR serviceName, BSTR appName, VARIANT_BOOL *serviceRestricted) override
    {
        if (!serviceRestricted) return E_POINTER;
        *serviceRestricted = VARIANT_FALSE;
        if (!serviceName || !*serviceName || !appName || !*appName) return E_INVALIDARG;
        std::u16string svc = bstr_to_u16(serviceName), app = bstr_to_u16(appName);
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        for (const auto &e : st.restricted_services) {
            if (ieq_u16(e.service_name, svc) && ieq_u16(e.app_name, app)) {
                *serviceRestricted = vbool(e.restricted);
                return S_OK;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI get_Rules(INetFwRules **rules) override
    {
        if (!rules) return E_POINTER;
        *rules = rules_.get();
        (*rules)->AddRef();
        return S_OK;
    }
};

/* ---- FwPolicy2 ---- */
class FwPolicy2 final : public tt::Com<FwPolicy2, INetFwPolicy2> {
    tt::ComPtr<FwRules> rules_;
public:
    FwPolicy2() : rules_(new FwRules(false)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwPolicy2 });
    }
    FW_DISPATCH_IMPL

    HRESULT WINAPI get_CurrentProfileTypes(LONG *profile) override
    {
        if (!profile) return E_POINTER;
        *profile = NET_FW_PROFILE2_PRIVATE;
        return S_OK;
    }
    HRESULT WINAPI get_FirewallEnabled(NET_FW_PROFILE_TYPE2 pt, VARIANT_BOOL *enabled) override
    {
        if (!enabled) return E_POINTER;
        int idx = profile2_to_idx(pt);
        if (idx < 0) return E_INVALIDARG;
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        *enabled = vbool(st.profiles[idx].firewall_enabled);
        return S_OK;
    }
    HRESULT WINAPI put_FirewallEnabled(NET_FW_PROFILE_TYPE2 pt, VARIANT_BOOL enabled) override
    {
        if (!valid_profile2_mask(pt)) return E_INVALIDARG;
        int mask = normalize_profile2_mask(pt);
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        for (int i = 0; i < 3; i++) {
            if (mask & (1 << i)) {
                st.profiles[i].firewall_enabled = (enabled != VARIANT_FALSE);
                reg_save_profile_dword(i, u"EnableFirewall", st.profiles[i].firewall_enabled ? 1u : 0u);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI get_ExcludedInterfaces(NET_FW_PROFILE_TYPE2 pt, VARIANT *interfaces) override
    {
        if (!interfaces) return E_POINTER;
        int idx = profile2_to_idx(pt);
        if (idx < 0) return E_INVALIDARG;
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        return st.profiles[idx].excluded_interfaces.copy_to(interfaces);
    }
    HRESULT WINAPI put_ExcludedInterfaces(NET_FW_PROFILE_TYPE2 pt, VARIANT interfaces) override
    {
        if (!valid_profile2_mask(pt)) return E_INVALIDARG;
        int mask = normalize_profile2_mask(pt);
        OwnedVariant copies[3], olds[3];
        for (int i = 0; i < 3; i++) {
            if (mask & (1 << i)) {
                HRESULT hr = tt_VariantCopy(&copies[i].v, &interfaces);
                if (hr < 0) return hr;
            }
        }
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        for (int i = 0; i < 3; i++) {
            if (mask & (1 << i)) {
                olds[i].v = st.profiles[i].excluded_interfaces.v;
                st.profiles[i].excluded_interfaces.v = copies[i].v;
                tt_VariantInit(&copies[i].v);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI get_BlockAllInboundTraffic(NET_FW_PROFILE_TYPE2 pt, VARIANT_BOOL *block) override
    {
        if (!block) return E_POINTER;
        int idx = profile2_to_idx(pt);
        if (idx < 0) return E_INVALIDARG;
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        *block = vbool(st.profiles[idx].block_all_inbound);
        return S_OK;
    }
    HRESULT WINAPI put_BlockAllInboundTraffic(NET_FW_PROFILE_TYPE2 pt, VARIANT_BOOL block) override
    {
        if (!valid_profile2_mask(pt)) return E_INVALIDARG;
        int mask = normalize_profile2_mask(pt);
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        for (int i = 0; i < 3; i++) {
            if (mask & (1 << i)) {
                st.profiles[i].block_all_inbound = (block != VARIANT_FALSE);
                reg_save_profile_dword(i, u"DoNotAllowExceptions", st.profiles[i].block_all_inbound ? 1u : 0u);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI get_NotificationsDisabled(NET_FW_PROFILE_TYPE2 pt, VARIANT_BOOL *disabled) override
    {
        if (!disabled) return E_POINTER;
        int idx = profile2_to_idx(pt);
        if (idx < 0) return E_INVALIDARG;
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        *disabled = vbool(st.profiles[idx].notifications_disabled);
        return S_OK;
    }
    HRESULT WINAPI put_NotificationsDisabled(NET_FW_PROFILE_TYPE2 pt, VARIANT_BOOL disabled) override
    {
        if (!valid_profile2_mask(pt)) return E_INVALIDARG;
        int mask = normalize_profile2_mask(pt);
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        for (int i = 0; i < 3; i++) {
            if (mask & (1 << i)) {
                st.profiles[i].notifications_disabled = (disabled != VARIANT_FALSE);
                reg_save_profile_dword(i, u"DisableNotifications", st.profiles[i].notifications_disabled ? 1u : 0u);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI get_UnicastResponsesToMulticastBroadcastDisabled(NET_FW_PROFILE_TYPE2 pt, VARIANT_BOOL *disabled) override
    {
        if (!disabled) return E_POINTER;
        int idx = profile2_to_idx(pt);
        if (idx < 0) return E_INVALIDARG;
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        *disabled = vbool(st.profiles[idx].unicast_disabled);
        return S_OK;
    }
    HRESULT WINAPI put_UnicastResponsesToMulticastBroadcastDisabled(NET_FW_PROFILE_TYPE2 pt, VARIANT_BOOL disabled) override
    {
        if (!valid_profile2_mask(pt)) return E_INVALIDARG;
        int mask = normalize_profile2_mask(pt);
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        for (int i = 0; i < 3; i++) {
            if (mask & (1 << i)) {
                st.profiles[i].unicast_disabled = (disabled != VARIANT_FALSE);
                reg_save_profile_dword(i, u"DisableUnicastResponsesToMulticastBroadcast", st.profiles[i].unicast_disabled ? 1u : 0u);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI get_Rules(INetFwRules **rules) override
    {
        if (!rules) return E_POINTER;
        *rules = rules_.get();
        (*rules)->AddRef();
        return S_OK;
    }
    HRESULT WINAPI get_ServiceRestriction(INetFwServiceRestriction **out) override
    {
        if (!out) return E_POINTER;
        *out = new FwServiceRestriction();
        return S_OK;
    }
    HRESULT WINAPI EnableRuleGroup(LONG bitmask, BSTR group, VARIANT_BOOL enable) override
    {
        if (!valid_profile2_mask(bitmask) || !group || !*group) return E_INVALIDARG;
        int mask = normalize_profile2_mask(bitmask);
        std::u16string grp = bstr_to_u16(group);
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        bool found = false;
        for (auto &r : st.main_rules) {
            if (r.grouping.set && ieq_u16(r.grouping.val, grp) && (normalize_profile2_mask(r.profiles) & mask)) {
                r.enabled = (enable != VARIANT_FALSE);
                reg_save_rule(r);
                found = true;
            }
        }
        return found ? S_OK : HR_FILE_NOT_FOUND;
    }
    HRESULT WINAPI IsRuleGroupEnabled(LONG bitmask, BSTR group, VARIANT_BOOL *enabled) override
    {
        if (!enabled) return E_POINTER;
        *enabled = VARIANT_FALSE;
        if (!valid_profile2_mask(bitmask) || !group || !*group) return E_INVALIDARG;
        int mask = normalize_profile2_mask(bitmask);
        std::u16string grp = bstr_to_u16(group);
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        size_t total = 0, on = 0;
        for (const auto &r : st.main_rules) {
            if (r.grouping.set && ieq_u16(r.grouping.val, grp) && (normalize_profile2_mask(r.profiles) & mask)) {
                total++;
                if (r.enabled) on++;
            }
        }
        if (total == 0 || on == 0) { *enabled = VARIANT_FALSE; return S_OK; }
        *enabled = VARIANT_TRUE;
        return (on == total) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI RestoreLocalFirewallDefaults() override
    {
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.restore_defaults_locked();
        return S_OK;
    }
    HRESULT WINAPI get_DefaultInboundAction(NET_FW_PROFILE_TYPE2 pt, NET_FW_ACTION *action) override
    {
        if (!action) return E_POINTER;
        int idx = profile2_to_idx(pt);
        if (idx < 0) return E_INVALIDARG;
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        *action = st.profiles[idx].default_inbound;
        return S_OK;
    }
    HRESULT WINAPI put_DefaultInboundAction(NET_FW_PROFILE_TYPE2 pt, NET_FW_ACTION action) override
    {
        if (!valid_profile2_mask(pt) || (action != NET_FW_ACTION_BLOCK && action != NET_FW_ACTION_ALLOW)) return E_INVALIDARG;
        int mask = normalize_profile2_mask(pt);
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        for (int i = 0; i < 3; i++) {
            if (mask & (1 << i)) {
                st.profiles[i].default_inbound = action;
                reg_save_profile_dword(i, u"DefaultInboundAction", action == NET_FW_ACTION_BLOCK ? 1u : 0u);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI get_DefaultOutboundAction(NET_FW_PROFILE_TYPE2 pt, NET_FW_ACTION *action) override
    {
        if (!action) return E_POINTER;
        int idx = profile2_to_idx(pt);
        if (idx < 0) return E_INVALIDARG;
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        *action = st.profiles[idx].default_outbound;
        return S_OK;
    }
    HRESULT WINAPI put_DefaultOutboundAction(NET_FW_PROFILE_TYPE2 pt, NET_FW_ACTION action) override
    {
        if (!valid_profile2_mask(pt) || (action != NET_FW_ACTION_BLOCK && action != NET_FW_ACTION_ALLOW)) return E_INVALIDARG;
        int mask = normalize_profile2_mask(pt);
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        for (int i = 0; i < 3; i++) {
            if (mask & (1 << i)) {
                st.profiles[i].default_outbound = action;
                reg_save_profile_dword(i, u"DefaultOutboundAction", action == NET_FW_ACTION_BLOCK ? 1u : 0u);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI get_IsRuleGroupCurrentlyEnabled(BSTR group, VARIANT_BOOL *enabled) override
    {
        return IsRuleGroupEnabled(NET_FW_PROFILE2_PRIVATE, group, enabled);
    }
    HRESULT WINAPI get_LocalPolicyModifyState(NET_FW_MODIFY_STATE *modifyState) override
    {
        if (!modifyState) return E_POINTER;
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        *modifyState = st.profiles[1].block_all_inbound ? NET_FW_MODIFY_STATE_INBOUND_BLOCKED : NET_FW_MODIFY_STATE_OK;
        return S_OK;
    }
};

/* ---- FwOpenPort & FwOpenPorts ---- */
class FwOpenPort final : public tt::Com<FwOpenPort, INetFwOpenPort> {
    std::mutex lock_;
    OpenPortData d_;
public:
    FwOpenPort() = default;
    explicit FwOpenPort(const OpenPortData &d) : d_(d) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwOpenPort }); }
    FW_DISPATCH_IMPL

    HRESULT WINAPI get_Name(BSTR *v) override { std::lock_guard<std::mutex> g(lock_); return d_.name.to_bstr(v); }
    HRESULT WINAPI put_Name(BSTR v) override { std::lock_guard<std::mutex> g(lock_); d_.name.assign_bstr(v); return S_OK; }
    HRESULT WINAPI get_IpVersion(NET_FW_IP_VERSION *v) override { if (!v) return E_POINTER; std::lock_guard<std::mutex> g(lock_); *v = d_.ip_version; return S_OK; }
    HRESULT WINAPI put_IpVersion(NET_FW_IP_VERSION v) override
    {
        if (v < NET_FW_IP_VERSION_V4 || v >= NET_FW_IP_VERSION_MAX) return E_INVALIDARG;
        std::lock_guard<std::mutex> g(lock_); d_.ip_version = v; return S_OK;
    }
    HRESULT WINAPI get_Protocol(NET_FW_IP_PROTOCOL *v) override { if (!v) return E_POINTER; std::lock_guard<std::mutex> g(lock_); *v = d_.protocol; return S_OK; }
    HRESULT WINAPI put_Protocol(NET_FW_IP_PROTOCOL v) override
    {
        if (v != NET_FW_IP_PROTOCOL_TCP && v != NET_FW_IP_PROTOCOL_UDP) return E_INVALIDARG;
        std::lock_guard<std::mutex> g(lock_); d_.protocol = v; return S_OK;
    }
    HRESULT WINAPI get_Port(LONG *v) override { if (!v) return E_POINTER; std::lock_guard<std::mutex> g(lock_); *v = d_.port; return S_OK; }
    HRESULT WINAPI put_Port(LONG v) override
    {
        if (v <= 0 || v > 65535) return E_INVALIDARG;
        std::lock_guard<std::mutex> g(lock_); d_.port = v; return S_OK;
    }
    HRESULT WINAPI get_Scope(NET_FW_SCOPE *v) override { if (!v) return E_POINTER; std::lock_guard<std::mutex> g(lock_); *v = d_.scope; return S_OK; }
    HRESULT WINAPI put_Scope(NET_FW_SCOPE v) override
    {
        std::lock_guard<std::mutex> g(lock_);
        if (v == NET_FW_SCOPE_ALL) { d_.scope = v; d_.remote_addrs = OptStr(u"*"); return S_OK; }
        if (v == NET_FW_SCOPE_LOCAL_SUBNET) { d_.scope = v; d_.remote_addrs = OptStr(u"LocalSubNet"); return S_OK; }
        return E_INVALIDARG;
    }
    HRESULT WINAPI get_RemoteAddresses(BSTR *v) override { std::lock_guard<std::mutex> g(lock_); return d_.remote_addrs.to_bstr(v); }
    HRESULT WINAPI put_RemoteAddresses(BSTR v) override
    {
        if (!v || !*v) return E_INVALIDARG;
        std::u16string s = bstr_to_u16(v);
        std::lock_guard<std::mutex> g(lock_);
        d_.remote_addrs.set = true; d_.remote_addrs.val = s;
        if (s == u"*") d_.scope = NET_FW_SCOPE_ALL;
        else if (ieq_u16(s, u"LocalSubNet")) d_.scope = NET_FW_SCOPE_LOCAL_SUBNET;
        else d_.scope = NET_FW_SCOPE_CUSTOM;
        return S_OK;
    }
    HRESULT WINAPI get_Enabled(VARIANT_BOOL *v) override { if (!v) return E_POINTER; std::lock_guard<std::mutex> g(lock_); *v = vbool(d_.enabled); return S_OK; }
    HRESULT WINAPI put_Enabled(VARIANT_BOOL v) override { std::lock_guard<std::mutex> g(lock_); d_.enabled = (v != VARIANT_FALSE); return S_OK; }
    HRESULT WINAPI get_BuiltIn(VARIANT_BOOL *v) override { if (!v) return E_POINTER; std::lock_guard<std::mutex> g(lock_); *v = vbool(d_.built_in); return S_OK; }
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
    FW_DISPATCH_IMPL

    HRESULT WINAPI get_Count(LONG *count) override
    {
        if (!count) return E_POINTER;
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        *count = (LONG)vec_locked(st).size();
        return S_OK;
    }
    HRESULT WINAPI Add(INetFwOpenPort *port) override
    {
        if (!port) return E_POINTER;
        OpenPortData d;
        BSTR b = nullptr;
        if (port->get_Name(&b) == S_OK) { d.name.assign_bstr(b); tt_SysFreeString(b); }
        port->get_IpVersion(&d.ip_version);
        port->get_Protocol(&d.protocol);
        port->get_Port(&d.port);
        port->get_Scope(&d.scope);
        b = nullptr;
        if (port->get_RemoteAddresses(&b) == S_OK) { d.remote_addrs.assign_bstr(b); tt_SysFreeString(b); }
        VARIANT_BOOL vb = VARIANT_TRUE;
        if (port->get_Enabled(&vb) == S_OK) d.enabled = (vb != VARIANT_FALSE);
        if (port->get_BuiltIn(&vb) == S_OK) d.built_in = (vb != VARIANT_FALSE);
        if (d.port <= 0 || d.port > 65535) return E_INVALIDARG;
        if (d.protocol != NET_FW_IP_PROTOCOL_TCP && d.protocol != NET_FW_IP_PROTOCOL_UDP) return E_INVALIDARG;

        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        auto &v = vec_locked(st);
        for (auto &e : v) {
            if (e.port == d.port && e.protocol == d.protocol) { e = std::move(d); return S_OK; }
        }
        v.push_back(std::move(d));
        return S_OK;
    }
    HRESULT WINAPI Remove(LONG portNumber, NET_FW_IP_PROTOCOL proto) override
    {
        if (portNumber <= 0 || portNumber > 65535) return E_INVALIDARG;
        if (proto != NET_FW_IP_PROTOCOL_TCP && proto != NET_FW_IP_PROTOCOL_UDP) return E_INVALIDARG;
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        auto &v = vec_locked(st);
        for (auto it = v.begin(); it != v.end(); ++it) {
            if (it->port == portNumber && it->protocol == proto) { v.erase(it); break; }
        }
        return S_OK;
    }
    HRESULT WINAPI Item(LONG portNumber, NET_FW_IP_PROTOCOL proto, INetFwOpenPort **openPort) override
    {
        if (!openPort) return E_POINTER;
        *openPort = nullptr;
        if (portNumber <= 0 || portNumber > 65535) return E_INVALIDARG;
        if (proto != NET_FW_IP_PROTOCOL_TCP && proto != NET_FW_IP_PROTOCOL_UDP) return E_INVALIDARG;
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        for (const auto &e : vec_locked(st)) {
            if (e.port == portNumber && e.protocol == proto) { *openPort = new FwOpenPort(e); return S_OK; }
        }
        return HR_FILE_NOT_FOUND;
    }
    HRESULT WINAPI get__NewEnum(IUnknown **newEnum) override
    {
        if (!newEnum) return E_POINTER;
        *newEnum = nullptr;
        std::vector<OpenPortData> snap;
        {
            FwState &st = fw_state();
            std::lock_guard<std::mutex> g(st.lock);
            st.ensure_loaded_locked();
            snap = vec_locked(st);
        }
        std::vector<IDispatch *> items;
        items.reserve(snap.size());
        for (const auto &e : snap) items.push_back(new FwOpenPort(e));
        *newEnum = new DispatchEnum(items);
        for (IDispatch *d : items) d->Release();
        return S_OK;
    }
};

/* ---- FwAuthorizedApplication & FwAuthorizedApplications ---- */
class FwAuthApp final : public tt::Com<FwAuthApp, INetFwAuthorizedApplication> {
    std::mutex lock_;
    AuthAppData d_;
public:
    FwAuthApp() = default;
    explicit FwAuthApp(const AuthAppData &d) : d_(d) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwAuthorizedApplication });
    }
    FW_DISPATCH_IMPL

    HRESULT WINAPI get_Name(BSTR *v) override { std::lock_guard<std::mutex> g(lock_); return d_.name.to_bstr(v); }
    HRESULT WINAPI put_Name(BSTR v) override { std::lock_guard<std::mutex> g(lock_); d_.name.assign_bstr(v); return S_OK; }
    HRESULT WINAPI get_ProcessImageFileName(BSTR *v) override { std::lock_guard<std::mutex> g(lock_); return d_.image_file.to_bstr(v); }
    HRESULT WINAPI put_ProcessImageFileName(BSTR v) override
    {
        if (!v || !*v) return E_INVALIDARG;
        std::u16string norm = normalize_image_path(bstr_to_u16(v));
        std::lock_guard<std::mutex> g(lock_);
        d_.image_file.set = true;
        d_.image_file.val = std::move(norm);
        return S_OK;
    }
    HRESULT WINAPI get_IpVersion(NET_FW_IP_VERSION *v) override { if (!v) return E_POINTER; std::lock_guard<std::mutex> g(lock_); *v = d_.ip_version; return S_OK; }
    HRESULT WINAPI put_IpVersion(NET_FW_IP_VERSION v) override
    {
        if (v < NET_FW_IP_VERSION_V4 || v >= NET_FW_IP_VERSION_MAX) return E_INVALIDARG;
        std::lock_guard<std::mutex> g(lock_); d_.ip_version = v; return S_OK;
    }
    HRESULT WINAPI get_Scope(NET_FW_SCOPE *v) override { if (!v) return E_POINTER; std::lock_guard<std::mutex> g(lock_); *v = d_.scope; return S_OK; }
    HRESULT WINAPI put_Scope(NET_FW_SCOPE v) override
    {
        std::lock_guard<std::mutex> g(lock_);
        if (v == NET_FW_SCOPE_ALL) { d_.scope = v; d_.remote_addrs = OptStr(u"*"); return S_OK; }
        if (v == NET_FW_SCOPE_LOCAL_SUBNET) { d_.scope = v; d_.remote_addrs = OptStr(u"LocalSubNet"); return S_OK; }
        return E_INVALIDARG;
    }
    HRESULT WINAPI get_RemoteAddresses(BSTR *v) override { std::lock_guard<std::mutex> g(lock_); return d_.remote_addrs.to_bstr(v); }
    HRESULT WINAPI put_RemoteAddresses(BSTR v) override
    {
        if (!v || !*v) return E_INVALIDARG;
        std::u16string s = bstr_to_u16(v);
        std::lock_guard<std::mutex> g(lock_);
        d_.remote_addrs.set = true; d_.remote_addrs.val = s;
        if (s == u"*") d_.scope = NET_FW_SCOPE_ALL;
        else if (ieq_u16(s, u"LocalSubNet")) d_.scope = NET_FW_SCOPE_LOCAL_SUBNET;
        else d_.scope = NET_FW_SCOPE_CUSTOM;
        return S_OK;
    }
    HRESULT WINAPI get_Enabled(VARIANT_BOOL *v) override { if (!v) return E_POINTER; std::lock_guard<std::mutex> g(lock_); *v = vbool(d_.enabled); return S_OK; }
    HRESULT WINAPI put_Enabled(VARIANT_BOOL v) override { std::lock_guard<std::mutex> g(lock_); d_.enabled = (v != VARIANT_FALSE); return S_OK; }
};

class FwAuthApps final : public tt::Com<FwAuthApps, INetFwAuthorizedApplications> {
    int prof_idx_;
public:
    explicit FwAuthApps(int prof_idx) : prof_idx_(prof_idx) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwAuthorizedApplications });
    }
    FW_DISPATCH_IMPL

    HRESULT WINAPI get_Count(LONG *count) override
    {
        if (!count) return E_POINTER;
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        *count = (LONG)st.profiles[prof_idx_].auth_apps.size();
        return S_OK;
    }
    HRESULT WINAPI Add(INetFwAuthorizedApplication *app) override
    {
        if (!app) return E_POINTER;
        AuthAppData d;
        BSTR b = nullptr;
        if (app->get_Name(&b) == S_OK) { d.name.assign_bstr(b); tt_SysFreeString(b); }
        b = nullptr;
        if (app->get_ProcessImageFileName(&b) == S_OK) { d.image_file.assign_bstr(b); tt_SysFreeString(b); }
        if (!d.image_file.set || d.image_file.val.empty()) return E_INVALIDARG;
        d.image_file.val = normalize_image_path(d.image_file.val);
        app->get_IpVersion(&d.ip_version);
        app->get_Scope(&d.scope);
        b = nullptr;
        if (app->get_RemoteAddresses(&b) == S_OK) { d.remote_addrs.assign_bstr(b); tt_SysFreeString(b); }
        VARIANT_BOOL vb = VARIANT_TRUE;
        if (app->get_Enabled(&vb) == S_OK) d.enabled = (vb != VARIANT_FALSE);

        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        auto &v = st.profiles[prof_idx_].auth_apps;
        for (auto &e : v) {
            if (ieq_u16(e.image_file.val, d.image_file.val)) { e = std::move(d); return S_OK; }
        }
        v.push_back(std::move(d));
        return S_OK;
    }
    HRESULT WINAPI Remove(BSTR imageFileName) override
    {
        if (!imageFileName || !*imageFileName) return E_INVALIDARG;
        std::u16string raw = bstr_to_u16(imageFileName);
        std::u16string norm = normalize_image_path(raw);
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        auto &v = st.profiles[prof_idx_].auth_apps;
        for (auto it = v.begin(); it != v.end(); ++it) {
            if (ieq_u16(it->image_file.val, norm) || ieq_u16(it->image_file.val, raw)) { v.erase(it); break; }
        }
        return S_OK;
    }
    HRESULT WINAPI Item(BSTR imageFileName, INetFwAuthorizedApplication **app) override
    {
        if (!app) return E_POINTER;
        *app = nullptr;
        if (!imageFileName || !*imageFileName) return E_INVALIDARG;
        std::u16string raw = bstr_to_u16(imageFileName);
        std::u16string norm = normalize_image_path(raw);
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.ensure_loaded_locked();
        for (const auto &e : st.profiles[prof_idx_].auth_apps) {
            if (ieq_u16(e.image_file.val, norm) || ieq_u16(e.image_file.val, raw)) {
                *app = new FwAuthApp(e);
                return S_OK;
            }
        }
        return HR_FILE_NOT_FOUND;
    }
    HRESULT WINAPI get__NewEnum(IUnknown **newEnum) override
    {
        if (!newEnum) return E_POINTER;
        *newEnum = nullptr;
        std::vector<AuthAppData> snap;
        {
            FwState &st = fw_state();
            std::lock_guard<std::mutex> g(st.lock);
            st.ensure_loaded_locked();
            snap = st.profiles[prof_idx_].auth_apps;
        }
        std::vector<IDispatch *> items;
        items.reserve(snap.size());
        for (const auto &e : snap) items.push_back(new FwAuthApp(e));
        *newEnum = new DispatchEnum(items);
        for (IDispatch *d : items) d->Release();
        return S_OK;
    }
};

/* ---- FwIcmpSettings ---- */
class FwIcmpSettings final : public tt::Com<FwIcmpSettings, INetFwIcmpSettings> {
    int prof_idx_;
    HRESULT get_f(bool IcmpData::*m, VARIANT_BOOL *v)
    {
        if (!v) return E_POINTER;
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        *v = vbool(st.profiles[prof_idx_].icmp.*m);
        return S_OK;
    }
    HRESULT put_f(bool IcmpData::*m, VARIANT_BOOL v)
    {
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.profiles[prof_idx_].icmp.*m = (v != VARIANT_FALSE);
        return S_OK;
    }
public:
    explicit FwIcmpSettings(int prof_idx) : prof_idx_(prof_idx) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwIcmpSettings }); }
    FW_DISPATCH_IMPL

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
public:
    explicit FwRemoteAdminSettings(int prof_idx) : prof_idx_(prof_idx) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwRemoteAdminSettings });
    }
    FW_DISPATCH_IMPL

    HRESULT WINAPI get_IpVersion(NET_FW_IP_VERSION *v) override
    {
        if (!v) return E_POINTER;
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock);
        *v = st.profiles[prof_idx_].remote_admin.ip_version; return S_OK;
    }
    HRESULT WINAPI put_IpVersion(NET_FW_IP_VERSION v) override
    {
        if (v < NET_FW_IP_VERSION_V4 || v >= NET_FW_IP_VERSION_MAX) return E_INVALIDARG;
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock);
        st.profiles[prof_idx_].remote_admin.ip_version = v; return S_OK;
    }
    HRESULT WINAPI get_Scope(NET_FW_SCOPE *v) override
    {
        if (!v) return E_POINTER;
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock);
        *v = st.profiles[prof_idx_].remote_admin.scope; return S_OK;
    }
    HRESULT WINAPI put_Scope(NET_FW_SCOPE v) override
    {
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock);
        auto &ra = st.profiles[prof_idx_].remote_admin;
        if (v == NET_FW_SCOPE_ALL) { ra.scope = v; ra.remote_addrs = OptStr(u"*"); return S_OK; }
        if (v == NET_FW_SCOPE_LOCAL_SUBNET) { ra.scope = v; ra.remote_addrs = OptStr(u"LocalSubNet"); return S_OK; }
        return E_INVALIDARG;
    }
    HRESULT WINAPI get_RemoteAddresses(BSTR *v) override
    {
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock);
        return st.profiles[prof_idx_].remote_admin.remote_addrs.to_bstr(v);
    }
    HRESULT WINAPI put_RemoteAddresses(BSTR v) override
    {
        if (!v || !*v) return E_INVALIDARG;
        std::u16string s = bstr_to_u16(v);
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock);
        auto &ra = st.profiles[prof_idx_].remote_admin;
        ra.remote_addrs.set = true; ra.remote_addrs.val = s;
        ra.scope = (s == u"*") ? NET_FW_SCOPE_ALL : (ieq_u16(s, u"LocalSubNet") ? NET_FW_SCOPE_LOCAL_SUBNET : NET_FW_SCOPE_CUSTOM);
        return S_OK;
    }
    HRESULT WINAPI get_Enabled(VARIANT_BOOL *v) override
    {
        if (!v) return E_POINTER;
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock);
        *v = vbool(st.profiles[prof_idx_].remote_admin.enabled); return S_OK;
    }
    HRESULT WINAPI put_Enabled(VARIANT_BOOL v) override
    {
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock);
        st.profiles[prof_idx_].remote_admin.enabled = (v != VARIANT_FALSE); return S_OK;
    }
};

/* ---- FwService & FwServices ---- */
class FwService final : public tt::Com<FwService, INetFwService> {
    int prof_idx_, svc_idx_;
public:
    FwService(int prof_idx, int svc_idx) : prof_idx_(prof_idx), svc_idx_(svc_idx) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwService }); }
    FW_DISPATCH_IMPL

    HRESULT WINAPI get_Name(BSTR *v) override
    {
        if (!v) return E_POINTER;
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock);
        const auto &nm = st.profiles[prof_idx_].services[svc_idx_].name;
        *v = tt_SysAllocStringLen((const WCHAR *)nm.c_str(), (UINT)nm.size());
        return *v ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_Type(NET_FW_SERVICE_TYPE *v) override
    {
        if (!v) return E_POINTER;
        *v = (NET_FW_SERVICE_TYPE)svc_idx_;
        return S_OK;
    }
    HRESULT WINAPI get_Customized(VARIANT_BOOL *v) override
    {
        if (!v) return E_POINTER;
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock);
        *v = vbool(st.profiles[prof_idx_].services[svc_idx_].customized);
        return S_OK;
    }
    HRESULT WINAPI get_IpVersion(NET_FW_IP_VERSION *v) override
    {
        if (!v) return E_POINTER;
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock);
        *v = st.profiles[prof_idx_].services[svc_idx_].ip_version;
        return S_OK;
    }
    HRESULT WINAPI put_IpVersion(NET_FW_IP_VERSION v) override
    {
        if (v < NET_FW_IP_VERSION_V4 || v >= NET_FW_IP_VERSION_MAX) return E_INVALIDARG;
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock);
        st.profiles[prof_idx_].services[svc_idx_].ip_version = v;
        st.profiles[prof_idx_].services[svc_idx_].customized = true;
        return S_OK;
    }
    HRESULT WINAPI get_Scope(NET_FW_SCOPE *v) override
    {
        if (!v) return E_POINTER;
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock);
        *v = st.profiles[prof_idx_].services[svc_idx_].scope;
        return S_OK;
    }
    HRESULT WINAPI put_Scope(NET_FW_SCOPE v) override
    {
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock);
        auto &s = st.profiles[prof_idx_].services[svc_idx_];
        if (v == NET_FW_SCOPE_ALL) { s.scope = v; s.remote_addrs = OptStr(u"*"); s.customized = true; return S_OK; }
        if (v == NET_FW_SCOPE_LOCAL_SUBNET) { s.scope = v; s.remote_addrs = OptStr(u"LocalSubNet"); s.customized = true; return S_OK; }
        return E_INVALIDARG;
    }
    HRESULT WINAPI get_RemoteAddresses(BSTR *v) override
    {
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock);
        return st.profiles[prof_idx_].services[svc_idx_].remote_addrs.to_bstr(v);
    }
    HRESULT WINAPI put_RemoteAddresses(BSTR v) override
    {
        if (!v || !*v) return E_INVALIDARG;
        std::u16string str = bstr_to_u16(v);
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock);
        auto &s = st.profiles[prof_idx_].services[svc_idx_];
        s.remote_addrs.set = true; s.remote_addrs.val = str;
        s.scope = (str == u"*") ? NET_FW_SCOPE_ALL : (ieq_u16(str, u"LocalSubNet") ? NET_FW_SCOPE_LOCAL_SUBNET : NET_FW_SCOPE_CUSTOM);
        s.customized = true;
        return S_OK;
    }
    HRESULT WINAPI get_Enabled(VARIANT_BOOL *v) override
    {
        if (!v) return E_POINTER;
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock);
        *v = vbool(st.profiles[prof_idx_].services[svc_idx_].enabled);
        return S_OK;
    }
    HRESULT WINAPI put_Enabled(VARIANT_BOOL v) override
    {
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock);
        st.profiles[prof_idx_].services[svc_idx_].enabled = (v != VARIANT_FALSE);
        return S_OK;
    }
    HRESULT WINAPI get_GloballyOpenPorts(INetFwOpenPorts **out) override
    {
        if (!out) return E_POINTER;
        *out = new FwOpenPorts(prof_idx_, svc_idx_);
        return S_OK;
    }
};

class FwServices final : public tt::Com<FwServices, INetFwServices> {
    int prof_idx_;
public:
    explicit FwServices(int prof_idx) : prof_idx_(prof_idx) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwServices }); }
    FW_DISPATCH_IMPL

    HRESULT WINAPI get_Count(LONG *count) override { if (!count) return E_POINTER; *count = 3; return S_OK; }
    HRESULT WINAPI Item(NET_FW_SERVICE_TYPE svcType, INetFwService **service) override
    {
        if (!service) return E_POINTER;
        *service = nullptr;
        if (svcType < NET_FW_SERVICE_FILE_AND_PRINT || svcType > NET_FW_SERVICE_REMOTE_DESKTOP) return HR_FILE_NOT_FOUND;
        *service = new FwService(prof_idx_, (int)svcType);
        return S_OK;
    }
    HRESULT WINAPI get__NewEnum(IUnknown **newEnum) override
    {
        if (!newEnum) return E_POINTER;
        std::vector<IDispatch *> items;
        for (int i = 0; i < 3; i++) items.push_back(new FwService(prof_idx_, i));
        *newEnum = new DispatchEnum(items);
        for (IDispatch *d : items) d->Release();
        return S_OK;
    }
};

/* ---- FwProfile, FwPolicy, FwMgr ---- */
class FwProfile final : public tt::Com<FwProfile, INetFwProfile> {
    int prof_idx_;
    NET_FW_PROFILE_TYPE type_;
public:
    FwProfile(int prof_idx, NET_FW_PROFILE_TYPE t) : prof_idx_(prof_idx), type_(t) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwProfile }); }
    FW_DISPATCH_IMPL

    HRESULT WINAPI get_Type(NET_FW_PROFILE_TYPE *t) override { if (!t) return E_POINTER; *t = type_; return S_OK; }
    HRESULT WINAPI get_FirewallEnabled(VARIANT_BOOL *v) override
    {
        if (!v) return E_POINTER;
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock); st.ensure_loaded_locked();
        *v = vbool(st.profiles[prof_idx_].firewall_enabled); return S_OK;
    }
    HRESULT WINAPI put_FirewallEnabled(VARIANT_BOOL v) override
    {
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock); st.ensure_loaded_locked();
        st.profiles[prof_idx_].firewall_enabled = (v != VARIANT_FALSE);
        reg_save_profile_dword(prof_idx_, u"EnableFirewall", st.profiles[prof_idx_].firewall_enabled ? 1u : 0u);
        return S_OK;
    }
    HRESULT WINAPI get_ExceptionsNotAllowed(VARIANT_BOOL *v) override
    {
        if (!v) return E_POINTER;
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock); st.ensure_loaded_locked();
        *v = vbool(st.profiles[prof_idx_].block_all_inbound); return S_OK;
    }
    HRESULT WINAPI put_ExceptionsNotAllowed(VARIANT_BOOL v) override
    {
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock); st.ensure_loaded_locked();
        st.profiles[prof_idx_].block_all_inbound = (v != VARIANT_FALSE);
        reg_save_profile_dword(prof_idx_, u"DoNotAllowExceptions", st.profiles[prof_idx_].block_all_inbound ? 1u : 0u);
        return S_OK;
    }
    HRESULT WINAPI get_NotificationsDisabled(VARIANT_BOOL *v) override
    {
        if (!v) return E_POINTER;
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock); st.ensure_loaded_locked();
        *v = vbool(st.profiles[prof_idx_].notifications_disabled); return S_OK;
    }
    HRESULT WINAPI put_NotificationsDisabled(VARIANT_BOOL v) override
    {
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock); st.ensure_loaded_locked();
        st.profiles[prof_idx_].notifications_disabled = (v != VARIANT_FALSE);
        reg_save_profile_dword(prof_idx_, u"DisableNotifications", st.profiles[prof_idx_].notifications_disabled ? 1u : 0u);
        return S_OK;
    }
    HRESULT WINAPI get_UnicastResponsesToMulticastBroadcastDisabled(VARIANT_BOOL *v) override
    {
        if (!v) return E_POINTER;
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock); st.ensure_loaded_locked();
        *v = vbool(st.profiles[prof_idx_].unicast_disabled); return S_OK;
    }
    HRESULT WINAPI put_UnicastResponsesToMulticastBroadcastDisabled(VARIANT_BOOL v) override
    {
        FwState &st = fw_state(); std::lock_guard<std::mutex> g(st.lock); st.ensure_loaded_locked();
        st.profiles[prof_idx_].unicast_disabled = (v != VARIANT_FALSE);
        reg_save_profile_dword(prof_idx_, u"DisableUnicastResponsesToMulticastBroadcast", st.profiles[prof_idx_].unicast_disabled ? 1u : 0u);
        return S_OK;
    }
    HRESULT WINAPI get_RemoteAdminSettings(INetFwRemoteAdminSettings **out) override
    {
        if (!out) return E_POINTER;
        *out = new FwRemoteAdminSettings(prof_idx_);
        return S_OK;
    }
    HRESULT WINAPI get_IcmpSettings(INetFwIcmpSettings **out) override
    {
        if (!out) return E_POINTER;
        *out = new FwIcmpSettings(prof_idx_);
        return S_OK;
    }
    HRESULT WINAPI get_GloballyOpenPorts(INetFwOpenPorts **out) override
    {
        if (!out) return E_POINTER;
        *out = new FwOpenPorts(prof_idx_, -1);
        return S_OK;
    }
    HRESULT WINAPI get_Services(INetFwServices **out) override
    {
        if (!out) return E_POINTER;
        *out = new FwServices(prof_idx_);
        return S_OK;
    }
    HRESULT WINAPI get_AuthorizedApplications(INetFwAuthorizedApplications **out) override
    {
        if (!out) return E_POINTER;
        *out = new FwAuthApps(prof_idx_);
        return S_OK;
    }
};

class FwPolicy final : public tt::Com<FwPolicy, INetFwPolicy> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwPolicy }); }
    FW_DISPATCH_IMPL

    HRESULT WINAPI get_CurrentProfile(INetFwProfile **profile) override
    {
        if (!profile) return E_POINTER;
        *profile = new FwProfile(1, NET_FW_PROFILE_STANDARD);
        return S_OK;
    }
    HRESULT WINAPI GetProfileByType(NET_FW_PROFILE_TYPE pt, INetFwProfile **profile) override
    {
        if (!profile) return E_POINTER;
        *profile = nullptr;
        int idx = profile1_to_idx(pt);
        if (idx < 0) return E_INVALIDARG;
        NET_FW_PROFILE_TYPE actual = (pt == NET_FW_PROFILE_CURRENT) ? NET_FW_PROFILE_STANDARD : pt;
        *profile = new FwProfile(idx, actual);
        return S_OK;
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
    FW_DISPATCH_IMPL

    HRESULT WINAPI get_LocalPolicy(INetFwPolicy **localPolicy) override
    {
        if (!localPolicy) return E_POINTER;
        *localPolicy = new FwPolicy();
        return S_OK;
    }
    HRESULT WINAPI get_CurrentProfileType(NET_FW_PROFILE_TYPE *profileType) override
    {
        if (!profileType) return E_POINTER;
        *profileType = NET_FW_PROFILE_STANDARD;
        return S_OK;
    }
    HRESULT WINAPI RestoreDefaults() override
    {
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        st.restore_defaults_locked();
        return S_OK;
    }
    HRESULT WINAPI IsPortAllowed(BSTR imageFileName, NET_FW_IP_VERSION ipVersion, LONG portNumber, BSTR,
                                 NET_FW_IP_PROTOCOL ipProtocol, VARIANT *allowed, VARIANT *restricted) override
    {
        if (!allowed || !restricted) return E_POINTER;
        if (ipVersion < NET_FW_IP_VERSION_V4 || ipVersion >= NET_FW_IP_VERSION_MAX) return E_INVALIDARG;
        if (portNumber < 0 || portNumber > 65535) return E_INVALIDARG;
        if (ipProtocol != NET_FW_IP_PROTOCOL_TCP && ipProtocol != NET_FW_IP_PROTOCOL_UDP) return E_INVALIDARG;
        std::u16string app = imageFileName && *imageFileName ? normalize_image_path(bstr_to_u16(imageFileName)) : std::u16string{};
        bool is_allowed = false, is_restricted = false;
        {
            FwState &st = fw_state();
            std::lock_guard<std::mutex> g(st.lock);
            st.ensure_loaded_locked();
            const ProfileData &p = st.profiles[1];
            if (!p.firewall_enabled) {
                is_allowed = true;
            } else if (!p.block_all_inbound) {
                for (const auto &op : p.open_ports) {
                    if (op.enabled && op.port == portNumber && op.protocol == ipProtocol) { is_allowed = true; break; }
                }
                if (!is_allowed && !app.empty()) {
                    for (const auto &aa : p.auth_apps) {
                        if (aa.enabled && ieq_u16(aa.image_file.val, app)) { is_allowed = true; break; }
                    }
                }
                if (!is_allowed) {
                    for (const auto &r : st.main_rules) {
                        if (!r.enabled || r.direction != NET_FW_RULE_DIR_IN || r.action != NET_FW_ACTION_ALLOW) continue;
                        if (!(normalize_profile2_mask(r.profiles) & NET_FW_PROFILE2_PRIVATE)) continue;
                        if (r.protocol != NET_FW_IP_PROTOCOL_ANY && r.protocol != (LONG)ipProtocol) continue;
                        bool match_port = !r.local_ports.set || port_matches_spec(r.local_ports.val, portNumber);
                        bool match_app  = !r.app_name.set || r.app_name.val.empty() || (!app.empty() && ieq_u16(r.app_name.val, app));
                        if (match_port && match_app) { is_allowed = true; break; }
                    }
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
        if (!allowed || !restricted) return E_POINTER;
        if (ipVersion < NET_FW_IP_VERSION_V4 || ipVersion >= NET_FW_IP_VERSION_MAX) return E_INVALIDARG;
        bool is_allowed = false;
        {
            FwState &st = fw_state();
            std::lock_guard<std::mutex> g(st.lock);
            st.ensure_loaded_locked();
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
    std::mutex lock_;
    OptStr display_name_;
    OwnedVariant categories_;
    OptStr exe_path_;
public:
    FwProduct() = default;
    explicit FwProduct(const ProductEntry &e) : display_name_(e.display_name), categories_(e.categories), exe_path_(e.exe_path) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwProduct }); }
    FW_DISPATCH_IMPL

    HRESULT WINAPI get_RuleCategories(VARIANT *v) override { std::lock_guard<std::mutex> g(lock_); return categories_.copy_to(v); }
    HRESULT WINAPI put_RuleCategories(VARIANT v) override
    {
        OwnedVariant copied, old;
        HRESULT hr = tt_VariantCopy(&copied.v, &v);
        if (hr < 0) return hr;
        std::lock_guard<std::mutex> g(lock_);
        old.v = categories_.v;
        categories_.v = copied.v;
        tt_VariantInit(&copied.v);
        return S_OK;
    }
    HRESULT WINAPI get_DisplayName(BSTR *v) override { std::lock_guard<std::mutex> g(lock_); return display_name_.to_bstr(v); }
    HRESULT WINAPI put_DisplayName(BSTR v) override { std::lock_guard<std::mutex> g(lock_); display_name_.assign_bstr(v); return S_OK; }
    HRESULT WINAPI get_PathToSignedProductExe(BSTR *v) override { std::lock_guard<std::mutex> g(lock_); return exe_path_.to_bstr(v); }
};

class ProductRegistration final : public tt::Com<ProductRegistration, IUnknown> {
    uint64_t reg_id_;
public:
    explicit ProductRegistration(uint64_t id) : reg_id_(id) {}
    ~ProductRegistration()
    {
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        for (auto it = st.products.begin(); it != st.products.end(); ++it) {
            if (it->reg_id == reg_id_) { st.products.erase(it); break; }
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, {}); }
};

class FwProducts final : public tt::Com<FwProducts, INetFwProducts> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INetFwProducts }); }
    FW_DISPATCH_IMPL

    HRESULT WINAPI get_Count(LONG *count) override
    {
        if (!count) return E_POINTER;
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        *count = (LONG)st.products.size();
        return S_OK;
    }
    HRESULT WINAPI Register(INetFwProduct *product, IUnknown **registration) override
    {
        if (registration) *registration = nullptr;
        if (!product || !registration) return E_POINTER;
        ProductEntry entry;
        BSTR b = nullptr;
        if (product->get_DisplayName(&b) == S_OK) { entry.display_name.assign_bstr(b); tt_SysFreeString(b); }
        if (!entry.display_name.set || entry.display_name.val.empty()) return E_INVALIDARG;
        VARIANT v; tt_VariantInit(&v);
        if (product->get_RuleCategories(&v) == S_OK) { entry.categories.swap_in(v); tt_VariantClear(&v); }
        std::u16string exe = current_exe_path();
        if (!exe.empty()) { entry.exe_path.set = true; entry.exe_path.val = std::move(exe); }

        uint64_t id;
        {
            FwState &st = fw_state();
            std::lock_guard<std::mutex> g(st.lock);
            id = st.next_id++;
            entry.reg_id = id;
            st.products.push_back(std::move(entry));
        }
        *registration = new ProductRegistration(id);
        return S_OK;
    }
    HRESULT WINAPI Item(LONG index, INetFwProduct **product) override
    {
        if (!product) return E_POINTER;
        *product = nullptr;
        FwState &st = fw_state();
        std::lock_guard<std::mutex> g(st.lock);
        if (index < 0 || (size_t)index >= st.products.size()) return E_INVALIDARG;
        *product = new FwProduct(st.products[(size_t)index]);
        return S_OK;
    }
    HRESULT WINAPI get__NewEnum(IUnknown **newEnum) override
    {
        if (!newEnum) return E_POINTER;
        *newEnum = nullptr;
        std::vector<ProductEntry> snap;
        {
            FwState &st = fw_state();
            std::lock_guard<std::mutex> g(st.lock);
            snap = st.products;
        }
        std::vector<IDispatch *> items;
        items.reserve(snap.size());
        for (const auto &e : snap) items.push_back(new FwProduct(e));
        *newEnum = new DispatchEnum(items);
        for (IDispatch *d : items) d->Release();
        return S_OK;
    }
};

/* ---- UPnP NAT (IUPnPNAT, INATEventManager, IStaticPortMapping(Collection)) ---- */
struct StaticPortMappingData {
    OptStr ext_ip;
    LONG ext_port = 0;
    LONG int_port = 0;
    OptStr protocol;
    OptStr int_client;
    bool enabled = false;
    OptStr description;
};

class StaticPortMapping final : public tt::Com<StaticPortMapping, IStaticPortMapping> {
    std::mutex lock_;
    StaticPortMappingData d_;
public:
    explicit StaticPortMapping(const StaticPortMappingData &d) : d_(d) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_IStaticPortMapping }); }
    FW_DISPATCH_IMPL

    HRESULT WINAPI get_ExternalIPAddress(BSTR *v) override { std::lock_guard<std::mutex> g(lock_); return d_.ext_ip.to_bstr(v); }
    HRESULT WINAPI get_ExternalPort(LONG *v) override { if (!v) return E_POINTER; std::lock_guard<std::mutex> g(lock_); *v = d_.ext_port; return S_OK; }
    HRESULT WINAPI get_InternalPort(LONG *v) override { if (!v) return E_POINTER; std::lock_guard<std::mutex> g(lock_); *v = d_.int_port; return S_OK; }
    HRESULT WINAPI get_Protocol(BSTR *v) override { std::lock_guard<std::mutex> g(lock_); return d_.protocol.to_bstr(v); }
    HRESULT WINAPI get_InternalClient(BSTR *v) override { std::lock_guard<std::mutex> g(lock_); return d_.int_client.to_bstr(v); }
    HRESULT WINAPI get_Enabled(VARIANT_BOOL *v) override { if (!v) return E_POINTER; std::lock_guard<std::mutex> g(lock_); *v = vbool(d_.enabled); return S_OK; }
    HRESULT WINAPI get_Description(BSTR *v) override { std::lock_guard<std::mutex> g(lock_); return d_.description.to_bstr(v); }
    HRESULT WINAPI EditInternalClient(BSTR client) override
    {
        if (!client || !*client) return E_INVALIDARG;
        std::lock_guard<std::mutex> g(lock_); d_.int_client.assign_bstr(client); return S_OK;
    }
    HRESULT WINAPI Enable(VARIANT_BOOL enable) override { std::lock_guard<std::mutex> g(lock_); d_.enabled = (enable != VARIANT_FALSE); return S_OK; }
    HRESULT WINAPI EditDescription(BSTR desc) override { std::lock_guard<std::mutex> g(lock_); d_.description.assign_bstr(desc); return S_OK; }
    HRESULT WINAPI EditInternalPort(LONG port) override
    {
        if (port <= 0 || port > 65535) return E_INVALIDARG;
        std::lock_guard<std::mutex> g(lock_); d_.int_port = port; return S_OK;
    }
};

class StaticPortMappingCollection final : public tt::Com<StaticPortMappingCollection, IStaticPortMappingCollection> {
    std::mutex lock_;
    std::vector<StaticPortMappingData> entries_;

    static bool valid_proto(BSTR p)
    {
        if (!p) return false;
        std::u16string s = bstr_to_u16(p);
        return s == u"TCP" || s == u"UDP";
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IDispatch_fw, &IID_IStaticPortMappingCollection });
    }
    FW_DISPATCH_IMPL

    HRESULT WINAPI get__NewEnum(IUnknown **value) override
    {
        if (!value) return E_POINTER;
        std::vector<StaticPortMappingData> snap;
        { std::lock_guard<std::mutex> g(lock_); snap = entries_; }
        std::vector<IDispatch *> items;
        for (const auto &e : snap) items.push_back(new StaticPortMapping(e));
        *value = new DispatchEnum(items);
        for (IDispatch *d : items) d->Release();
        return S_OK;
    }
    HRESULT WINAPI get_Item(LONG port, BSTR protocol, IStaticPortMapping **mapping) override
    {
        if (!mapping) return E_POINTER;
        *mapping = nullptr;
        if (port < 0 || port > 65535 || !valid_proto(protocol)) return E_INVALIDARG;
        std::u16string proto = bstr_to_u16(protocol);
        std::lock_guard<std::mutex> g(lock_);
        for (const auto &e : entries_) {
            if (e.ext_port == port && e.protocol.val == proto) { *mapping = new StaticPortMapping(e); return S_OK; }
        }
        return HR_FILE_NOT_FOUND;
    }
    HRESULT WINAPI get_Count(LONG *value) override
    {
        if (!value) return E_POINTER;
        std::lock_guard<std::mutex> g(lock_);
        *value = (LONG)entries_.size();
        return S_OK;
    }
    HRESULT WINAPI Remove(LONG port, BSTR protocol) override
    {
        if (port < 0 || port > 65535 || !valid_proto(protocol)) return E_INVALIDARG;
        std::u16string proto = bstr_to_u16(protocol);
        std::lock_guard<std::mutex> g(lock_);
        for (auto it = entries_.begin(); it != entries_.end(); ++it) {
            if (it->ext_port == port && it->protocol.val == proto) { entries_.erase(it); return S_OK; }
        }
        return HR_FILE_NOT_FOUND;
    }
    HRESULT WINAPI Add(LONG external, BSTR protocol, LONG internal, BSTR client,
                       VARIANT_BOOL enabled, BSTR description, IStaticPortMapping **mapping) override
    {
        if (mapping) *mapping = nullptr;
        if (!mapping) return E_POINTER;
        if (external <= 0 || external > 65535 || internal <= 0 || internal > 65535 || !valid_proto(protocol) || !client || !*client)
            return E_INVALIDARG;
        StaticPortMappingData d;
        d.ext_port = external;
        d.int_port = internal;
        d.protocol.assign_bstr(protocol);
        d.int_client.assign_bstr(client);
        d.enabled = (enabled != VARIANT_FALSE);
        d.description.assign_bstr(description);
        {
            std::lock_guard<std::mutex> g(lock_);
            bool replaced = false;
            for (auto &e : entries_) {
                if (e.ext_port == d.ext_port && e.protocol.val == d.protocol.val) { e = d; replaced = true; break; }
            }
            if (!replaced) entries_.push_back(d);
        }
        *mapping = new StaticPortMapping(d);
        return S_OK;
    }
};

class NATEventManager final : public tt::Com<NATEventManager, INATEventManager> {
    std::mutex lock_;
    tt::ComPtr<IUnknown> ext_ip_cb_;
    tt::ComPtr<IUnknown> num_entries_cb_;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_INATEventManager }); }
    FW_DISPATCH_IMPL

    HRESULT WINAPI put_ExternalIPAddressCallback(IUnknown *unk) override
    {
        if (unk) unk->AddRef();
        tt::ComPtr<IUnknown> old;
        {
            std::lock_guard<std::mutex> g(lock_);
            old = ext_ip_cb_;
            ext_ip_cb_ = tt::ComPtr<IUnknown>(unk);
        }
        return S_OK;
    }
    HRESULT WINAPI put_NumberOfEntriesCallback(IUnknown *unk) override
    {
        if (unk) unk->AddRef();
        tt::ComPtr<IUnknown> old;
        {
            std::lock_guard<std::mutex> g(lock_);
            old = num_entries_cb_;
            num_entries_cb_ = tt::ComPtr<IUnknown>(unk);
        }
        return S_OK;
    }
};

class UPnPNAT final : public tt::Com<UPnPNAT, IUPnPNAT> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_fw, &IID_IUPnPNAT }); }
    FW_DISPATCH_IMPL

    /* Windows returns S_OK with *collection == NULL when no UPnP IGD router is present on the network */
    HRESULT WINAPI get_StaticPortMappingCollection(IStaticPortMappingCollection **collection) override
    {
        if (!collection) return E_POINTER;
        *collection = nullptr;
        return S_OK;
    }
    HRESULT WINAPI get_DynamicPortMappingCollection(IDynamicPortMappingCollection **collection) override
    {
        if (!collection) return E_POINTER;
        *collection = nullptr;
        return S_OK;
    }
    HRESULT WINAPI get_NATEventManager(INATEventManager **manager) override
    {
        if (!manager) return E_POINTER;
        *manager = new NATEventManager();
        return S_OK;
    }
};

/* ---- COM class factories ---- */
template <class T> HRESULT create_obj(const GUID &iid, void **out)
{
    T *o = new T();
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

} // namespace

TT_COM_CLASS(NetFwMgr,                   CLSID_NetFwMgr,                   create_obj<FwMgr>)
TT_COM_CLASS(NetFwPolicy2,               CLSID_NetFwPolicy2,               create_obj<FwPolicy2>)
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

HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
static WINAPI HRESULT tt_hnetcfg_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!clsid || !iid) return E_INVALIDARG;
    static const GUID *const known[] = {
        &CLSID_NetFwMgr, &CLSID_NetFwPolicy2, &CLSID_NetFwRule, &CLSID_NetFwAuthorizedApplication,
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
