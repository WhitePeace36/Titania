/*
 * Windows Runtime Networking & Connectivity:
 *  - windows.networking.dll: SetSocketMediaStreamingMode, DllGetActivationFactory, DllCanUnloadNow
 *  - windows.networking.hostname.dll: Windows.Networking.HostName, Windows.Networking.EndpointPair
 *  - windows.networking.connectivity.dll: Windows.Networking.Connectivity.NetworkInformation,
 *    ConnectionProfile (+ IConnectionProfile2), ConnectionCost, DataPlanStatus, DataUsage,
 *    IPInformation, NetworkAdapter, NetworkItem, NetworkSecuritySettings, ProxyConfiguration,
 *    WlanConnectionProfileDetails
 *
 * Backed by Titania's live network state (src/netlist.h, src/iphlpapi_shared.h, src/fingerprint.h,
 * src/wlanapi.cpp) so iphlpapi, netprofm, sensapi, wlanapi and WinRT Connectivity all agree, and
 * NetworkStatusChanged fires from the shared rtnetlink monitor (STA-dispatched via orpc when needed).
 */
#include "winrt.h"
#include "util/sysv_lock.h"
#include "netlist.h"
#include "iphlpapi_shared.h"
#include "fingerprint.h"
#include "orpc.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/poke_rollback.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <new>
#include <string>
#include <vector>
#define TT_NOSP __attribute__((no_stack_protector))

WINAPI long tt_com_apartment(void); /* src/misc.cpp */
bool tt_wlan_is_wireless(const char *ifname); /* src/wlanapi.cpp */
bool tt_wlan_query_link(const char *ifname, std::string *ssid_out, int *rssi_out, uint32_t *quality_out, bool *secured_out); /* src/wlanapi.cpp */

/* COM/WinRT interfaces Titania invokes on caller-supplied objects must have external linkage */
namespace tt_winrt_net {

using tt::IInspectable;
using tt::IUnknown;

struct DateTime_ { alignas(8) int64_t UniversalTime; };
struct TimeSpan_ { alignas(8) int64_t Duration; };
struct NetworkUsageStates_ { int32_t Roaming; int32_t Shared; };
static_assert(sizeof(DateTime_) == 8);
static_assert(sizeof(TimeSpan_) == 8);
static_assert(sizeof(NetworkUsageStates_) == 8);

struct INetworkStatusChangedEventHandler : IUnknown {
    virtual HRESULT WINAPI Invoke(IInspectable *sender) = 0;
};

struct IAsyncOpHandler : IUnknown {
    virtual HRESULT WINAPI Invoke(IInspectable *op, int32_t status) = 0;
};

struct IStringable : IInspectable {
    virtual HRESULT WINAPI ToString(HSTRING *value) = 0;
};

struct IIterator_Obj : IInspectable {
    virtual HRESULT WINAPI get_Current(IInspectable **value) = 0;
    virtual HRESULT WINAPI get_HasCurrent(BYTE *value) = 0;
    virtual HRESULT WINAPI MoveNext(BYTE *value) = 0;
    virtual HRESULT WINAPI GetMany(UINT32 cap, IInspectable **items, UINT32 *actual) = 0;
};

struct IIterable_Obj : IInspectable {
    virtual HRESULT WINAPI First(IIterator_Obj **first) = 0;
};

struct IVectorView_Obj : IInspectable {
    virtual HRESULT WINAPI GetAt(UINT32 index, IInspectable **value) = 0;
    virtual HRESULT WINAPI get_Size(UINT32 *size) = 0;
    virtual HRESULT WINAPI IndexOf(IInspectable *item, UINT32 *index, BYTE *found) = 0;
    virtual HRESULT WINAPI GetMany(UINT32 start, UINT32 cap, IInspectable **items, UINT32 *actual) = 0;
};

struct IIterator_Str : IInspectable {
    virtual HRESULT WINAPI get_Current(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_HasCurrent(BYTE *value) = 0;
    virtual HRESULT WINAPI MoveNext(BYTE *value) = 0;
    virtual HRESULT WINAPI GetMany(UINT32 cap, HSTRING *items, UINT32 *actual) = 0;
};

struct IIterable_Str : IInspectable {
    virtual HRESULT WINAPI First(IIterator_Str **first) = 0;
};

struct IVectorView_Str : IInspectable {
    virtual HRESULT WINAPI GetAt(UINT32 index, HSTRING *value) = 0;
    virtual HRESULT WINAPI get_Size(UINT32 *size) = 0;
    virtual HRESULT WINAPI IndexOf(HSTRING item, UINT32 *index, BYTE *found) = 0;
    virtual HRESULT WINAPI GetMany(UINT32 start, UINT32 cap, HSTRING *items, UINT32 *actual) = 0;
};

struct IIPInformation;
struct IHostName : IInspectable {
    virtual HRESULT WINAPI get_IPInformation(IIPInformation **value) = 0;
    virtual HRESULT WINAPI get_RawName(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_DisplayName(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_CanonicalName(HSTRING *value) = 0;
    virtual HRESULT WINAPI get_Type(int32_t *value) = 0;
    virtual HRESULT WINAPI IsEqual(IHostName *hostName, BYTE *isEqual) = 0;
};

struct IHostNameFactory : IInspectable {
    virtual HRESULT WINAPI CreateHostName(HSTRING hostName, IHostName **value) = 0;
};

struct IHostNameStatics : IInspectable {
    virtual HRESULT WINAPI Compare(HSTRING value1, HSTRING value2, int32_t *result) = 0;
};

struct IEndpointPair : IInspectable {
    virtual HRESULT WINAPI get_LocalHostName(IHostName **value) = 0;
    virtual HRESULT WINAPI put_LocalHostName(IHostName *value) = 0;
    virtual HRESULT WINAPI get_LocalServiceName(HSTRING *value) = 0;
    virtual HRESULT WINAPI put_LocalServiceName(HSTRING value) = 0;
    virtual HRESULT WINAPI get_RemoteHostName(IHostName **value) = 0;
    virtual HRESULT WINAPI put_RemoteHostName(IHostName *value) = 0;
    virtual HRESULT WINAPI get_RemoteServiceName(HSTRING *value) = 0;
    virtual HRESULT WINAPI put_RemoteServiceName(HSTRING value) = 0;
};

struct IEndpointPairFactory : IInspectable {
    virtual HRESULT WINAPI CreateEndpointPair(IHostName *localHost, HSTRING localService,
                                              IHostName *remoteHost, HSTRING remoteService,
                                              IEndpointPair **value) = 0;
};

struct IAsyncInfo : IInspectable {
    virtual HRESULT WINAPI get_Id(UINT32 *value) = 0;
    virtual HRESULT WINAPI get_Status(int32_t *value) = 0;
    virtual HRESULT WINAPI get_ErrorCode(HRESULT *value) = 0;
    virtual HRESULT WINAPI Cancel() = 0;
    virtual HRESULT WINAPI Close() = 0;
};

struct IAsyncOp_Obj : IInspectable {
    virtual HRESULT WINAPI put_Completed(IAsyncOpHandler *handler) = 0;
    virtual HRESULT WINAPI get_Completed(IAsyncOpHandler **handler) = 0;
    virtual HRESULT WINAPI GetResults(IInspectable **results) = 0;
};

template <class T> struct IReference_T : IInspectable {
    virtual HRESULT WINAPI get_Value(T *value) = 0;
};

struct INetworkItem : IInspectable {
    virtual HRESULT WINAPI get_NetworkId(GUID *value) = 0;
    virtual HRESULT WINAPI GetNetworkTypes(uint32_t *value) = 0;
};

struct IConnectionProfile;
struct INetworkAdapter : IInspectable {
    virtual HRESULT WINAPI get_OutboundMaxBitsPerSecond(uint64_t *value) = 0;
    virtual HRESULT WINAPI get_InboundMaxBitsPerSecond(uint64_t *value) = 0;
    virtual HRESULT WINAPI get_IanaInterfaceType(UINT32 *value) = 0;
    virtual HRESULT WINAPI get_NetworkItem(INetworkItem **value) = 0;
    virtual HRESULT WINAPI get_NetworkAdapterId(GUID *value) = 0;
    virtual HRESULT WINAPI GetConnectedProfileAsync(IAsyncOp_Obj **value) = 0;
};

struct IIPInformation : IInspectable {
    virtual HRESULT WINAPI get_NetworkAdapter(INetworkAdapter **value) = 0;
    virtual HRESULT WINAPI get_PrefixLength(IReference_T<BYTE> **value) = 0;
};

struct IConnectionCost : IInspectable {
    virtual HRESULT WINAPI get_NetworkCostType(int32_t *value) = 0;
    virtual HRESULT WINAPI get_Roaming(BYTE *value) = 0;
    virtual HRESULT WINAPI get_OverDataLimit(BYTE *value) = 0;
    virtual HRESULT WINAPI get_ApproachingDataLimit(BYTE *value) = 0;
};

struct IDataPlanStatus : IInspectable {
    virtual HRESULT WINAPI get_DataPlanUsage(IInspectable **value) = 0;
    virtual HRESULT WINAPI get_DataLimitInMegabytes(IReference_T<UINT32> **value) = 0;
    virtual HRESULT WINAPI get_InboundBitsPerSecond(IReference_T<uint64_t> **value) = 0;
    virtual HRESULT WINAPI get_OutboundBitsPerSecond(IReference_T<uint64_t> **value) = 0;
    virtual HRESULT WINAPI get_NextBillingCycle(IReference_T<DateTime_> **value) = 0;
    virtual HRESULT WINAPI get_MaxTransferSizeInMegabytes(IReference_T<UINT32> **value) = 0;
};

struct IDataUsage : IInspectable {
    virtual HRESULT WINAPI get_BytesSent(uint64_t *value) = 0;
    virtual HRESULT WINAPI get_BytesReceived(uint64_t *value) = 0;
};

struct INetworkSecuritySettings : IInspectable {
    virtual HRESULT WINAPI get_NetworkAuthenticationType(int32_t *value) = 0;
    virtual HRESULT WINAPI get_NetworkEncryptionType(int32_t *value) = 0;
};

struct IWlanConnectionProfileDetails : IInspectable {
    virtual HRESULT WINAPI GetConnectedSsid(HSTRING *value) = 0;
};

struct IProxyConfiguration : IInspectable {
    virtual HRESULT WINAPI get_ProxyUris(IVectorView_Obj **value) = 0;
    virtual HRESULT WINAPI get_CanConnectDirectly(BYTE *value) = 0;
};

struct IConnectionProfile : IInspectable {
    virtual HRESULT WINAPI get_ProfileName(HSTRING *value) = 0;
    virtual HRESULT WINAPI GetNetworkConnectivityLevel(int32_t *value) = 0;
    virtual HRESULT WINAPI GetNetworkNames(IVectorView_Str **value) = 0;
    virtual HRESULT WINAPI GetConnectionCost(IConnectionCost **value) = 0;
    virtual HRESULT WINAPI GetDataPlanStatus(IDataPlanStatus **value) = 0;
    virtual HRESULT WINAPI get_NetworkAdapter(INetworkAdapter **value) = 0;
    virtual HRESULT WINAPI GetLocalUsage(DateTime_ start, DateTime_ end, IDataUsage **value) = 0;
    virtual HRESULT WINAPI GetLocalUsagePerRoamingStates(DateTime_ start, DateTime_ end, uint32_t states, IDataUsage **value) = 0;
    virtual HRESULT WINAPI get_NetworkSecuritySettings(INetworkSecuritySettings **value) = 0;
};

struct IConnectionProfile2 : IInspectable {
    virtual HRESULT WINAPI get_IsWwanConnectionProfile(BYTE *value) = 0;
    virtual HRESULT WINAPI get_IsWlanConnectionProfile(BYTE *value) = 0;
    virtual HRESULT WINAPI get_WwanConnectionProfileDetails(IInspectable **value) = 0;
    virtual HRESULT WINAPI get_WlanConnectionProfileDetails(IWlanConnectionProfileDetails **value) = 0;
    virtual HRESULT WINAPI get_ServiceProviderGuid(IReference_T<GUID> **value) = 0;
    virtual HRESULT WINAPI GetSignalBars(IReference_T<BYTE> **value) = 0;
    virtual HRESULT WINAPI GetDomainConnectivityLevel(int32_t *value) = 0;
    virtual HRESULT WINAPI GetNetworkUsageAsync(DateTime_ start, DateTime_ end, int32_t granularity,
                                                NetworkUsageStates_ states, IAsyncOp_Obj **value) = 0;
    virtual HRESULT WINAPI GetConnectivityIntervalsAsync(DateTime_ start, DateTime_ end,
                                                         NetworkUsageStates_ states, IAsyncOp_Obj **value) = 0;
};

struct INetworkInformationStatics : IInspectable {
    virtual HRESULT WINAPI GetConnectionProfiles(IVectorView_Obj **value) = 0;
    virtual HRESULT WINAPI GetInternetConnectionProfile(IConnectionProfile **value) = 0;
    virtual HRESULT WINAPI GetLanIdentifiers(IVectorView_Obj **value) = 0;
    virtual HRESULT WINAPI GetHostNames(IVectorView_Obj **value) = 0;
    virtual HRESULT WINAPI GetProxyConfigurationAsync(IInspectable *uri, IAsyncOp_Obj **value) = 0;
    virtual HRESULT WINAPI GetSortedEndpointPairs(IIterable_Obj *endpoints, uint32_t options, IVectorView_Obj **value) = 0;
    virtual HRESULT WINAPI add_NetworkStatusChanged(INetworkStatusChangedEventHandler *handler, EventRegistrationToken *cookie) = 0;
    virtual HRESULT WINAPI remove_NetworkStatusChanged(EventRegistrationToken cookie) = 0;
};

} // namespace tt_winrt_net

using namespace tt_winrt_net;

namespace {

/* ------------------------------------------------------------------ WinRT IIDs */

TT_GUID(IID_IStringable_,                 0x96369f54, 0x8eb6, 0x48f0, 0xab, 0xce, 0xc1, 0xb2, 0x11, 0xe6, 0x27, 0xc3);
TT_GUID(IID_IAsyncInfo_,                  0x00000036, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IReference_BYTE_,             0xe5198cc8, 0x2873, 0x55f5, 0xb0, 0xa1, 0x84, 0xff, 0x9e, 0x4a, 0xad, 0x62);
TT_GUID(IID_IReference_UINT32_,           0x513ef3af, 0xe784, 0x5325, 0xa9, 0x1e, 0x97, 0xc2, 0xb8, 0x11, 0x1c, 0xf3);
TT_GUID(IID_IReference_UINT64_,           0x6755e376, 0x53bb, 0x568b, 0xa1, 0x1d, 0x17, 0x23, 0x98, 0x68, 0x30, 0x9e);
TT_GUID(IID_IReference_GUID_,             0x7d50f649, 0x632c, 0x51f9, 0x84, 0x9a, 0xee, 0x49, 0x42, 0x89, 0x33, 0xea);

TT_GUID(IID_IHostName_,                   0xbf8ecaad, 0xed96, 0x49a7, 0x90, 0x84, 0xd4, 0x16, 0xca, 0xe8, 0x8d, 0xcb);
TT_GUID(IID_IHostNameFactory_,            0x458c23ed, 0x712f, 0x4576, 0xad, 0xf1, 0xc2, 0x0b, 0x2c, 0x64, 0x35, 0x58);
TT_GUID(IID_IHostNameStatics_,            0xf68cd4bf, 0xa388, 0x4e8b, 0x91, 0xea, 0x54, 0xdd, 0x6d, 0xd9, 0x01, 0xc0);
TT_GUID(IID_IEndpointPair_,               0x33a0aa36, 0xf8fa, 0x4b30, 0xb8, 0x56, 0x76, 0x51, 0x7c, 0x3b, 0xd0, 0x6d);
TT_GUID(IID_IEndpointPairFactory_,        0xb609d971, 0x64e0, 0x442b, 0xaa, 0x6f, 0xcc, 0x8c, 0x8f, 0x18, 0x1f, 0x78);

TT_GUID(IID_INetworkInformationStatics_,  0x5074f851, 0x950d, 0x4165, 0x9c, 0x15, 0x36, 0x56, 0x19, 0x48, 0x1e, 0xea);
TT_GUID(IID_IConnectionProfile_,          0x71ba143c, 0x598e, 0x49d0, 0x84, 0xeb, 0x8f, 0xeb, 0xae, 0xdc, 0xc1, 0x95);
TT_GUID(IID_IConnectionProfile2_,         0xe2045145, 0x4c9f, 0x400c, 0x91, 0x50, 0x7e, 0xc7, 0xd6, 0xe2, 0x88, 0x8a);
TT_GUID(IID_IConnectionCost_,             0xbad7d829, 0x3416, 0x4b10, 0xa2, 0x02, 0xba, 0xc0, 0xb0, 0x75, 0xbd, 0xae);
TT_GUID(IID_IDataPlanStatus_,             0x977a8b8c, 0x3885, 0x40f3, 0x88, 0x51, 0x42, 0xcd, 0x2b, 0xd5, 0x68, 0xbb);
TT_GUID(IID_IDataUsage_,                  0xc1431dd3, 0xb146, 0x4d39, 0xb9, 0x59, 0x0c, 0x69, 0xb0, 0x96, 0xc5, 0x12);
TT_GUID(IID_IIPInformation_,              0xd85145e0, 0x138f, 0x47d7, 0x9b, 0x3a, 0x36, 0xbb, 0x48, 0x8c, 0xef, 0x33);
TT_GUID(IID_INetworkAdapter_,             0x3b542e03, 0x5388, 0x496c, 0xa8, 0xa3, 0xaf, 0xfd, 0x39, 0xae, 0xc2, 0xe6);
TT_GUID(IID_INetworkItem_,                0x01bc4d39, 0xf5e0, 0x4567, 0xa2, 0x8c, 0x42, 0x08, 0x0c, 0x83, 0x1b, 0x2b);
TT_GUID(IID_INetworkSecuritySettings_,    0x7ca07e8d, 0x917b, 0x4b5f, 0xb8, 0x4d, 0x28, 0xf7, 0xa5, 0xac, 0x54, 0x02);
TT_GUID(IID_IProxyConfiguration_,         0xef3a60b4, 0x9004, 0x4dd6, 0xb7, 0xd8, 0xb3, 0xe5, 0x02, 0xf4, 0xaa, 0xd0);
TT_GUID(IID_IWlanConnProfileDetails_,     0x562098cb, 0xb35a, 0x4bf1, 0xa8, 0x84, 0xb7, 0x55, 0x7e, 0x88, 0xff, 0x86);

/* Parameterized collection IIDs (verified against Windows SDK / RFC 4122 WinRT UUIDv5) */
TT_GUID(IID_VV_ConnProfile,  0x6db1b492, 0x3852, 0x5df8, 0xa2, 0x9d, 0x69, 0x44, 0x00, 0x2f, 0x58, 0xd4);
TT_GUID(IID_IT_ConnProfile,  0x34dabef9, 0x87d0, 0x5b1c, 0xa7, 0xac, 0x9d, 0x29, 0x0a, 0xde, 0xb0, 0xc8);
TT_GUID(IID_IR_ConnProfile,  0x89913732, 0xa08b, 0x5cb2, 0xaf, 0x16, 0xbb, 0xbb, 0x22, 0x23, 0x83, 0x9e);

TT_GUID(IID_VV_HostName,     0xf4706ab1, 0x55a3, 0x5270, 0xaf, 0xb2, 0x73, 0x29, 0x88, 0xfe, 0x82, 0x27);
TT_GUID(IID_IT_HostName,     0x9e5f3ed0, 0xcf1c, 0x5d38, 0x83, 0x2c, 0xac, 0xea, 0x61, 0x64, 0xbf, 0x5c);
TT_GUID(IID_IR_HostName,     0x557bf83c, 0xa428, 0x5dbd, 0xa0, 0xfe, 0x05, 0xf6, 0xee, 0x54, 0x3d, 0x45);

TT_GUID(IID_VV_LanId,        0x41286159, 0xb91d, 0x5736, 0xad, 0x8b, 0xe1, 0x6f, 0xcf, 0x8a, 0xce, 0xd0);
TT_GUID(IID_IT_LanId,        0xaccef3cd, 0x5d92, 0x5c01, 0x8a, 0xc4, 0x79, 0xfe, 0x74, 0xcd, 0x73, 0x3e);
TT_GUID(IID_IR_LanId,        0x2c5d2f7e, 0xce9c, 0x5253, 0xa0, 0xf4, 0x01, 0xe5, 0xbd, 0xc1, 0x19, 0x88);

TT_GUID(IID_VV_EndpointPair, 0x8780a851, 0x6d48, 0x5006, 0x92, 0x88, 0x81, 0xf3, 0xd7, 0x04, 0x5a, 0x96);
TT_GUID(IID_IT_EndpointPair, 0xd7ec83c4, 0xa17b, 0x51bf, 0x89, 0x97, 0xaa, 0x33, 0xb9, 0x10, 0x2d, 0xc9);
TT_GUID(IID_IR_EndpointPair, 0xc899ff9f, 0xe6f5, 0x5673, 0x81, 0x0c, 0x04, 0xe2, 0xff, 0x98, 0x70, 0x4f);

TT_GUID(IID_VV_Uri,          0x4b8385bd, 0xa2cd, 0x5ff1, 0xbf, 0x74, 0x7e, 0xa5, 0x80, 0x42, 0x3e, 0x50);
TT_GUID(IID_IT_Uri,          0xb0d63b78, 0x78ad, 0x5e31, 0xb6, 0xd8, 0xe3, 0x2a, 0x0e, 0x16, 0xc4, 0x47);
TT_GUID(IID_IR_Uri,          0x1c157d0f, 0x5efe, 0x5cec, 0xbb, 0xd6, 0x0c, 0x6c, 0xe9, 0xaf, 0x07, 0xa5);

TT_GUID(IID_VV_HSTRING,      0x2f13c006, 0xa03a, 0x5f69, 0xb0, 0x90, 0x75, 0xa4, 0x3e, 0x33, 0x42, 0x3e);
TT_GUID(IID_IT_HSTRING,      0xe2fcc7c1, 0x3bfc, 0x5a0b, 0xb2, 0xb0, 0x72, 0xe7, 0x69, 0xd1, 0xcb, 0x7e);
TT_GUID(IID_IR_HSTRING,      0x8c304ebb, 0x6615, 0x50a4, 0x88, 0x29, 0x87, 0x9e, 0xcd, 0x44, 0x32, 0x36);

TT_GUID(IID_VV_NetUsage,     0xb3853391, 0x40b6, 0x5cf5, 0x8f, 0x46, 0x48, 0x82, 0x69, 0x1d, 0x1f, 0xf7);
TT_GUID(IID_IT_NetUsage,     0xdd2656b1, 0x8360, 0x5772, 0xb2, 0x72, 0xc4, 0x7f, 0x7f, 0x0f, 0xc7, 0xa6);
TT_GUID(IID_IR_NetUsage,     0x5fafb57b, 0x9c82, 0x50a1, 0x99, 0x70, 0x69, 0xf9, 0xcb, 0x06, 0x96, 0x95);
TT_GUID(IID_VV_ConnIntv,     0xa3d0d117, 0x9e21, 0x5919, 0xb7, 0xa0, 0xc8, 0x19, 0x0b, 0xd5, 0x5a, 0xc5);
TT_GUID(IID_IT_ConnIntv,     0x58051a8b, 0xb259, 0x5414, 0x9b, 0x9a, 0xca, 0xa0, 0x78, 0x9e, 0x83, 0x3e);
TT_GUID(IID_IR_ConnIntv,     0x741cea48, 0x651c, 0x5fd9, 0x93, 0x1e, 0x4f, 0x91, 0xb5, 0x21, 0xe1, 0x82);

TT_GUID(IID_AsyncOp_ConnProfile, 0x5bf519ca, 0x8adb, 0x5ab5, 0xab, 0xb8, 0xff, 0x1b, 0xbe, 0x5d, 0x2d, 0xe8);
TT_GUID(IID_AsyncOp_ProxyCfg,    0x1e7651f6, 0x6562, 0x59c7, 0x9a, 0xf3, 0x87, 0x56, 0x63, 0x6e, 0xee, 0xe2);
TT_GUID(IID_AsyncOp_NetUsage,    0x05c9e081, 0x6229, 0x5049, 0x8e, 0xea, 0xa4, 0x98, 0x40, 0x7c, 0x00, 0xd5);
TT_GUID(IID_AsyncOp_ConnIntv,    0xaf96d70b, 0x41c7, 0x5dc6, 0x98, 0x95, 0xea, 0x04, 0x3a, 0x88, 0x5d, 0x8d);

constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_    = (HRESULT)0x80040111;
constexpr HRESULT E_ILLEGAL_METHOD_CALL_        = (HRESULT)0x8000000E;
constexpr HRESULT E_ILLEGAL_DELEGATE_ASSIGNMENT_ = (HRESULT)0x80000018;

enum : int32_t {
    HOST_DOMAIN    = 0,
    HOST_IPV4      = 1,
    HOST_IPV6      = 2,
    HOST_BLUETOOTH = 3,
};

enum : int32_t {
    CONN_LVL_NONE        = 0,
    CONN_LVL_LOCAL       = 1,
    CONN_LVL_CONSTRAINED = 2,
    CONN_LVL_INTERNET    = 3,
};

enum : int32_t {
    COST_UNKNOWN      = 0,
    COST_UNRESTRICTED = 1,
    COST_FIXED        = 2,
    COST_VARIABLE     = 3,
};

enum : int32_t {
    AUTH_NONE      = 0,
    AUTH_UNKNOWN   = 1,
    AUTH_OPEN80211 = 2,
    AUTH_RSNA_PSK  = 8,
};

enum : int32_t {
    ENC_NONE    = 0,
    ENC_UNKNOWN = 1,
    ENC_CCMP    = 6,
};

/* ------------------------------------------------------------------ Helpers & IInspectable tear-off */

template <class I, class O> struct Part : I {
    O *o_;
    explicit Part(O *o) : o_(o) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return o_->AddRef(); }
    ULONG WINAPI Release() override { return o_->Release(); }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return o_->GetIids(c, g); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return o_->GetRuntimeClassName(n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return o_->GetTrustLevel(t); }
};

__attribute__((always_inline)) static inline bool wn_poke_u8(void *dst, uint8_t v) noexcept
{
    return dst != nullptr && tt_probe_poke_u8(dst, v);
}
__attribute__((always_inline)) static inline bool wn_poke_u32(void *dst, uint32_t v) noexcept
{
    return tt::com_poke_u32_ms(static_cast<uint32_t *>(dst), v);
}
__attribute__((always_inline)) static inline bool wn_poke_u64(void *dst, uint64_t v) noexcept
{
    uintptr_t a = reinterpret_cast<uintptr_t>(dst);
    return a != 0u && a + sizeof(v) - 1u >= a && tt_probe_poke_u64(dst, v);
}
template <class T> static inline HRESULT publish_com(T **out, T *obj)
{
    return tt::com_publish_owned(out, obj);
}
template <class T> static inline HRESULT publish_com_opt(T **out, bool has, T *obj)
{
    if (has) return tt::com_publish_owned(out, obj);
    return tt::com_clear(out) ? S_OK : E_POINTER;
}
WINAPI HRESULT class_name(const char16_t *n, HSTRING *out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    HSTRING h = nullptr;
    HRESULT hr = tt_hstring_create(n, &h);
    if (hr < 0) return hr;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), h)) { tt_hstring_delete(h); return E_POINTER; }
    return S_OK;
}
WINAPI HRESULT trust(int *t) { return wn_poke_u32(t, 0u) ? S_OK : E_POINTER; }

std::u16string hstr_to_u16(HSTRING h)
{
    uint32_t len = 0;
    const WCHAR *s = tt_hstring_buffer(h, &len);
    return (s && len) ? std::u16string((const char16_t *)s, len) : std::u16string();
}

std::u16string utf8_to_u16(const std::string &s)
{
    tt::U16 w(s.c_str());
    return w.c_str() ? std::u16string((const char16_t *)w.c_str()) : std::u16string();
}

HRESULT u16_to_hstr(const std::u16string &s, HSTRING *out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    HSTRING h = nullptr;
    HRESULT hr = tt_hstring_create(s.c_str(), &h);
    if (hr < 0) return hr;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), h)) { tt_hstring_delete(h); return E_POINTER; }
    return S_OK;
}

GUID derived_net_id(const uint8_t *adapter)
{
    GUID g;
    memcpy(&g, adapter, 16);
    g.d4[7] ^= 0x01;
    g.d4[6] ^= 0x4e;
    return g;
}

/* ------------------------------------------------------------------ IReference<T> */

template <class T> class ReferenceVal final : public tt::Com<ReferenceVal<T>, IReference_T<T>> {
    T val_;
    const GUID *iid_;
    const char16_t *name_;
public:
    ReferenceVal(T v, const GUID *iid, const char16_t *name) : val_(v), iid_(iid), name_(name) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return this->qi(iid, out, { &IID_IInspectable, &IID_IAgileObject, iid_ });
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { iid_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(name_, n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_Value(T *v) override { return (v && tt_probe_poke_copy(v, &val_, sizeof(val_))) ? S_OK : E_POINTER; }
};

/* ------------------------------------------------------------------ Safe QI & lock-free COM holder */

static HRESULT WINAPI TT_NOSP probe_qi_iid(const GUID *p, void **out, GUID *gid)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!tt_probe_read_guid(p, gid)) return E_INVALIDARG;
    return S_OK;
}

template <typename T>
static void release_com_node(void *p)
{
    if (p && !tt_unwind_ending) static_cast<tt::ComBoxNode<T> *>(p)->release();
}

/* ------------------------------------------------------------------ Completed IAsyncOperation<Obj*> */

class CompletedAsyncObj final : public IAsyncOp_Obj {
    LONG refs_ = 1;
    tt::ComBoxNode<IInspectable> *result_ = nullptr; /* referenced, may be nullptr */
    const GUID *iid_;
    const char16_t *name_;
    UINT32 id_;
    bool closed_ = false;
    bool handler_set_ = false;
    tt::ComBoxNode<IAsyncOpHandler> *handler_ = nullptr;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    struct Info final : Part<IAsyncInfo, CompletedAsyncObj> {
        using Part::Part;
        HRESULT WINAPI get_Id(UINT32 *v) override
        {
            if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
            if (o_->closed()) return E_ILLEGAL_METHOD_CALL_;
            return wn_poke_u32(v, o_->id_) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI get_Status(int32_t *v) override
        {
            if (o_->closed()) return wn_poke_u32(v, 4u) ? E_ILLEGAL_METHOD_CALL_ : E_POINTER;
            return wn_poke_u32(v, 1u /* Completed */) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI get_ErrorCode(HRESULT *v) override
        {
            if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
            if (o_->closed()) return E_ILLEGAL_METHOD_CALL_;
            return wn_poke_u32(v, (uint32_t)S_OK) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI Cancel() override { return o_->closed() ? E_ILLEGAL_METHOD_CALL_ : S_OK; }
        HRESULT WINAPI Close() override { o_->close(); return S_OK; }
    } info_{ this };
    bool closed() const { return __atomic_load_n(&closed_, __ATOMIC_ACQUIRE); }
    void close()
    {
        tt::ComBoxNode<IAsyncOpHandler> *h = nullptr;
        tt::ComBoxNode<IInspectable> *r = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            __atomic_store_n(&closed_, true, __ATOMIC_RELEASE);
            h = handler_; handler_ = nullptr;
            r = result_; result_ = nullptr;
        }
        tt::UnwindUndo r_undo(r, release_com_node<IInspectable>);
        if (h) h->release();
        r_undo.end();
        if (r) r->release();
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<CompletedAsyncObj *>(p);
        if (!self) return;
        if (!tt_unwind_ending && (self->handler_ || self->result_)) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *h = self->handler_) { self->handler_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); h->release(); }
            if (auto *r = self->result_) { self->result_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); r->release(); }
            retry.end();
        }
        delete self;
    }
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector)) destroy_cold(uintptr_t self, uintptr_t)
    {
        destroy(reinterpret_cast<void *>(self));
        return 0;
    }
public:
    CompletedAsyncObj(IInspectable *res, const GUID *iid, const char16_t *name)
        : result_(tt::ComBoxNode<IInspectable>::retain(res)), iid_(iid), name_(name)
    {
        static UINT32 next_id;
        id_ = __atomic_add_fetch(&next_id, 1, __ATOMIC_RELAXED);
    }
    ~CompletedAsyncObj()
    {
        pthread_mutex_destroy(&lock_);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(destroy_cold, this, 0);
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        if (g == IID_IAsyncInfo_) return tt::com_publish(out, static_cast<IAsyncInfo *>(&info_), this);
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == *iid_)
            return tt::com_publish(out, static_cast<IAsyncOp_Obj *>(this), this);
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { iid_, &IID_IAsyncInfo_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(name_, n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI put_Completed(IAsyncOpHandler *h) override
    {
        if (h && !tt_probe_com_iface(h, 4, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        auto *hnode = tt::ComBoxNode<IAsyncOpHandler>::retain(h);
        if (h && !hnode) return E_OUTOFMEMORY;
        if (hnode) refs.hold(hnode, release_com_node<IAsyncOpHandler>);
        HRESULT err = S_OK;
        {
            tt::SysvScopedLock l(lock_);
            if (closed()) err = E_ILLEGAL_METHOD_CALL_;
            else if (handler_set_) err = E_ILLEGAL_DELEGATE_ASSIGNMENT_;
            else {
                handler_set_ = true;
                if (hnode) {
                    hnode->pin();
                    handler_ = hnode;
                }
            }
        }
        if (err < 0) return err;
        if (hnode) {
            tt::AppCall app;
            hnode->ptr->Invoke(static_cast<IAsyncOp_Obj *>(this), 1 /* Completed */);
        }
        return S_OK;
    }
    HRESULT WINAPI get_Completed(IAsyncOpHandler **h) override
    {
        if (!tt::com_clear(h)) return E_POINTER;
        tt::ComBoxNode<IAsyncOpHandler> *hnode = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (closed()) return E_ILLEGAL_METHOD_CALL_;
            hnode = handler_;
            if (hnode) hnode->pin();
        }
        if (hnode) {
            tt::UnwindUndo h_undo(hnode, release_com_node<IAsyncOpHandler>);
            IAsyncOpHandler *out_h = hnode->ptr;
            { tt::AppCall app; out_h->AddRef(); }
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(h), out_h)) {
                tt::com_release_safe(out_h);
                h_undo.end();
                hnode->release();
                return E_POINTER;
            }
            h_undo.end();
            hnode->release();
        }
        return S_OK;
    }
    HRESULT WINAPI GetResults(IInspectable **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        tt::ComBoxNode<IInspectable> *rnode = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (closed()) return E_ILLEGAL_METHOD_CALL_;
            rnode = result_;
            if (rnode) rnode->pin();
        }
        if (rnode) {
            tt::UnwindUndo r_undo(rnode, release_com_node<IInspectable>);
            IInspectable *out_r = rnode->ptr;
            { tt::AppCall app; out_r->AddRef(); }
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), out_r)) {
                tt::com_release_safe(out_r);
                r_undo.end();
                rnode->release();
                return E_POINTER;
            }
            r_undo.end();
            rnode->release();
        }
        return S_OK;
    }
};

/* ------------------------------------------------------------------ Collections: IVectorView<Obj*> & IVectorView<HSTRING> */

struct ViewIids { const GUID *view, *iterable, *iterator; const char16_t *name; };

const ViewIids vv_profile  = { &IID_VV_ConnProfile,  &IID_IT_ConnProfile,  &IID_IR_ConnProfile,  u"Windows.Foundation.Collections.IVectorView`1<Windows.Networking.Connectivity.ConnectionProfile>" };
const ViewIids vv_hostname = { &IID_VV_HostName,     &IID_IT_HostName,     &IID_IR_HostName,     u"Windows.Foundation.Collections.IVectorView`1<Windows.Networking.HostName>" };
const ViewIids vv_lanid    = { &IID_VV_LanId,        &IID_IT_LanId,        &IID_IR_LanId,        u"Windows.Foundation.Collections.IVectorView`1<Windows.Networking.Connectivity.LanIdentifier>" };
const ViewIids vv_ep       = { &IID_VV_EndpointPair, &IID_IT_EndpointPair, &IID_IR_EndpointPair, u"Windows.Foundation.Collections.IVectorView`1<Windows.Networking.EndpointPair>" };
const ViewIids vv_uri      = { &IID_VV_Uri,          &IID_IT_Uri,          &IID_IR_Uri,          u"Windows.Foundation.Collections.IVectorView`1<Windows.Foundation.Uri>" };
const ViewIids vv_usage    = { &IID_VV_NetUsage,     &IID_IT_NetUsage,     &IID_IR_NetUsage,     u"Windows.Foundation.Collections.IVectorView`1<Windows.Networking.Connectivity.NetworkUsage>" };
const ViewIids vv_intv     = { &IID_VV_ConnIntv,     &IID_IT_ConnIntv,     &IID_IR_ConnIntv,     u"Windows.Foundation.Collections.IVectorView`1<Windows.Networking.Connectivity.ConnectivityInterval>" };

class ObjView;
class ObjIterator final : public IIterator_Obj {
    LONG refs_ = 1;
    ObjView *v_;
    UINT32 i_ = 0;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector)) destroy_cold(uintptr_t self, uintptr_t)
    {
        destroy(reinterpret_cast<void *>(self));
        return 0;
    }
public:
    explicit ObjIterator(ObjView *v);
    ~ObjIterator();
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(destroy_cold, this, 0);
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI TT_NOSP GetIids(ULONG *c, GUID **g) override;
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Foundation.Collections.IIterator`1", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_Current(IInspectable **v) override;
    HRESULT WINAPI get_HasCurrent(BYTE *v) override;
    HRESULT WINAPI MoveNext(BYTE *v) override;
    HRESULT WINAPI GetMany(UINT32 cap, IInspectable **out, UINT32 *n) override;
};

struct TryPtrs {
    tt::TryBuf buf;
    size_t size() const { return buf.size() / sizeof(IInspectable *); }
    IInspectable *operator[](size_t i) const { return reinterpret_cast<IInspectable *const *>(buf.data())[i]; }
    bool push_back(IInspectable *p) { return buf.append(&p, sizeof(p)); }
    IInspectable *pop_back()
    {
        size_t n = size();
        IInspectable *p = (*this)[n - 1];
        buf.resize((n - 1) * sizeof(IInspectable *));
        return p;
    }
};

class ObjView final : public IVectorView_Obj {
    LONG refs_ = 1;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ObjView *>(p);
        if (!self) return;
        if (!tt_unwind_ending && self->items.size()) {
            tt::UnwindUndo retry(self, destroy);
            while (self->items.size()) {
                IInspectable *cur = self->items.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(cur);
            }
            retry.end();
        }
        delete self;
    }
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector)) destroy_cold(uintptr_t self, uintptr_t)
    {
        destroy(reinterpret_cast<void *>(self));
        return 0;
    }
public:
    TryPtrs items;
    const ViewIids *ids;
    struct IterPart final : Part<IIterable_Obj, ObjView> {
        using Part::Part;
        HRESULT WINAPI First(IIterator_Obj **v) override { if (!tt::com_clear(v)) return E_POINTER; return publish_com(v, static_cast<IIterator_Obj *>(new (std::nothrow) ObjIterator(o_))); }
    } iterable{ this };
    explicit ObjView(const ViewIids *i) : ids(i) {}
    ~ObjView() = default;
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(destroy_cold, this, 0);
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == *ids->view)
            return tt::com_publish(out, static_cast<IVectorView_Obj *>(this), this);
        if (g == *ids->iterable) return tt::com_publish(out, static_cast<IIterable_Obj *>(&iterable), this);
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { ids->view, ids->iterable }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(ids->name, n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI GetAt(UINT32 i, IInspectable **v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        if (i >= items.size()) return E_BOUNDS;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        IInspectable *item = items[i];
        { tt::AppCall app; item->AddRef(); }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(v), item)) { tt::com_release_safe(item); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get_Size(UINT32 *v) override { return wn_poke_u32(v, (UINT32)items.size()) ? S_OK : E_POINTER; }
    HRESULT WINAPI IndexOf(IInspectable *item, UINT32 *idx, BYTE *found) override
    {
        if (!idx || !found || !tt_mem_writable(idx, sizeof(*idx)) || !tt_mem_writable(found, sizeof(*found)))
            return E_POINTER;
        if (!wn_poke_u32(idx, 0u) || !wn_poke_u8(found, 0u)) return E_POINTER;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        IUnknown *target = nullptr;
        if (item) {
            if (!tt_probe_com_iface(item, 3, true)) return E_INVALIDARG;
            GUID iid_unk = IID_IUnknown;   /* stack copy: guest-reachable on non-LAA i386 */
            tt::AppCall app;
            if (item->QueryInterface(iid_unk, (void **)&target) < 0) target = nullptr;
        }
        if (target) self_refs.hold(target, [](void *p) { tt::com_release_safe(static_cast<IUnknown *>(p)); });
        for (UINT32 k = 0; k < items.size(); k++) {
            IUnknown *cur = nullptr;
            HRESULT qhr;
            GUID iid_cur = IID_IUnknown;
            { tt::AppCall app; qhr = items[k]->QueryInterface(iid_cur, (void **)&cur); }
            if (qhr == S_OK && cur) {
                bool eq = (cur == target);
                tt::com_release_safe(cur);
                if (eq) {
                    if (!wn_poke_u32(idx, k) || !wn_poke_u8(found, 1u)) return E_POINTER;
                    break;
                }
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetMany(UINT32 start, UINT32 cap, IInspectable **out, UINT32 *n) override
    {
        if (!wn_poke_u32(n, 0u)) return E_POINTER;
        if (start > items.size()) return E_BOUNDS;
        size_t cap_bytes = 0;
        if (cap && (!out || !tt::checked_mul((size_t)cap, sizeof(*out), &cap_bytes) ||
                    !tt_mem_writable(out, cap_bytes) || !tt_poke_zero(out, cap_bytes)))
            return E_POINTER;
        if (!cap || start == items.size()) return S_OK;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        auto *staged = new (std::nothrow) TryPtrs();
        if (!staged) return E_OUTOFMEMORY;
        refs.hold(staged, [](void *p) { delete static_cast<TryPtrs *>(p); });
        UINT32 k = 0;
        for (; k < cap && (size_t)start + k < items.size(); k++) {
            IInspectable *item = items[(size_t)start + k];
            { tt::AppCall app; item->AddRef(); }
            refs.hold(item, [](void *p) { tt::com_release_safe(static_cast<IInspectable *>(p)); });
            if (!staged->push_back(item)) return E_OUTOFMEMORY;
        }
        size_t k_bytes = (size_t)k * sizeof(*out);
        if (!wn_poke_u32(n, k)) return E_POINTER;
        if (k && !tt_probe_poke_copy(out, staged->buf.data(), k_bytes)) {
            (void)wn_poke_u32(n, 0u);
            tt_poke_zero_rollback(out, k_bytes);
            return E_POINTER;
        }
        for (size_t j = 0; j < staged->size(); j++) refs.give((*staged)[j]);
        return S_OK;
    }
};

ObjIterator::ObjIterator(ObjView *v) : v_(v) { v_->AddRef(); }
ObjIterator::~ObjIterator() { pthread_mutex_destroy(&lock_); }
void ObjIterator::destroy(void *p)
{
    auto *self = static_cast<ObjIterator *>(p);
    if (!self) return;
    ObjView *v = self->v_;
    self->v_ = nullptr;
    delete self;
    if (v && !tt_unwind_ending) v->Release();
}
HRESULT WINAPI TT_NOSP ObjIterator::QueryInterface(const GUID &iid, void **out)
{
    GUID g{};
    HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
    if (hr < 0) return hr;
    if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == *v_->ids->iterator)
        return tt::com_publish(out, static_cast<IIterator_Obj *>(this), this);
    return E_NOINTERFACE;
}
HRESULT WINAPI ObjIterator::GetIids(ULONG *c, GUID **g) { return tt_winrt_iids(c, g, { v_->ids->iterator }); }
HRESULT WINAPI ObjIterator::get_Current(IInspectable **v)
{
    if (!tt::com_clear(v)) return E_POINTER;
    tt::CallRefs self_refs;
    AddRef();
    self_refs.hold(this);
    IInspectable *item = nullptr;
    {
        tt::SysvScopedLock l(lock_);
        if (i_ >= v_->items.size()) return E_BOUNDS;
        item = v_->items[i_];
    }
    { tt::AppCall app; item->AddRef(); }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(v), item)) { tt::com_release_safe(item); return E_POINTER; }
    return S_OK;
}
HRESULT WINAPI ObjIterator::get_HasCurrent(BYTE *v)
{
    if (!v) return E_POINTER;
    BYTE has = 0;
    { tt::ScopedLock l(lock_); has = i_ < v_->items.size() ? 1 : 0; }
    return wn_poke_u8(v, has) ? S_OK : E_POINTER;
}
HRESULT WINAPI ObjIterator::MoveNext(BYTE *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    BYTE has = 0;
    {
        tt::ScopedLock l(lock_);
        if (i_ < v_->items.size()) i_++;
        has = i_ < v_->items.size() ? 1 : 0;
    }
    return wn_poke_u8(v, has) ? S_OK : E_POINTER;
}
HRESULT WINAPI ObjIterator::GetMany(UINT32 cap, IInspectable **out, UINT32 *n)
{
    if (!wn_poke_u32(n, 0u)) return E_POINTER;
    size_t cap_bytes = 0;
    if (cap && (!out || !tt::checked_mul((size_t)cap, sizeof(*out), &cap_bytes) ||
                !tt_mem_writable(out, cap_bytes) || !tt_poke_zero(out, cap_bytes)))
        return E_POINTER;
    if (!cap) return S_OK;
    struct IterRollback {
        pthread_mutex_t *mu;
        UINT32 *idx;
        UINT32 start;
        UINT32 end;
        bool active;
        static void rollback(void *p)
        {
            auto *r = static_cast<IterRollback *>(p);
            if (!r) return;
            if (!tt_unwind_ending && r->active) {
                tt::SysvScopedLock lk(*r->mu);
                if (*r->idx == r->end) *r->idx = r->start;
            }
            delete r;
        }
    };
    tt::CallRefs refs;
    AddRef();
    refs.hold(this);
    auto *staged = new (std::nothrow) TryPtrs();
    auto *rb = new (std::nothrow) IterRollback{ &lock_, &i_, 0, 0, false };
    if (!staged || !rb) { delete staged; delete rb; return E_OUTOFMEMORY; }
    refs.hold(staged, [](void *p) { delete static_cast<TryPtrs *>(p); });
    refs.hold(rb, IterRollback::rollback);
    UINT32 start = 0, k = 0;
    {
        tt::SysvScopedLock l(lock_);
        start = i_;
        UINT32 avail = i_ < v_->items.size() ? (UINT32)(v_->items.size() - i_) : 0;
        k = cap < avail ? cap : avail;
        i_ = start + k;
        rb->start = start;
        rb->end = start + k;
        rb->active = (k > 0);
    }
    if (!k) {
        refs.give(rb);
        delete rb;
        return S_OK;
    }
    for (UINT32 j = 0; j < k; j++) {
        IInspectable *item = v_->items[(size_t)start + j];
        { tt::AppCall app; item->AddRef(); }
        refs.hold(item, [](void *p) { tt::com_release_safe(static_cast<IInspectable *>(p)); });
        if (!staged->push_back(item)) return E_OUTOFMEMORY;
    }
    size_t k_bytes = (size_t)k * sizeof(*out);
    if (!wn_poke_u32(n, k)) return E_POINTER;
    if (!tt_probe_poke_copy(out, staged->buf.data(), k_bytes)) {
        (void)wn_poke_u32(n, 0u);
        tt_poke_zero_rollback(out, k_bytes);
        return E_POINTER;
    }
    refs.give(rb);
    delete rb;
    for (size_t j = 0; j < staged->size(); j++) refs.give((*staged)[j]);
    return S_OK;
}

class StrView;
class StrIterator final : public tt::Com<StrIterator, IIterator_Str> {
    StrView *v_;
    UINT32 i_ = 0;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
public:
    explicit StrIterator(StrView *v);
    ~StrIterator();
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IInspectable, &IID_IAgileObject, &IID_IR_HSTRING });
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IR_HSTRING }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Foundation.Collections.IIterator`1<String>", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_Current(HSTRING *v) override;
    HRESULT WINAPI get_HasCurrent(BYTE *v) override;
    HRESULT WINAPI MoveNext(BYTE *v) override;
    HRESULT WINAPI GetMany(UINT32 cap, HSTRING *out, UINT32 *n) override;
};

class StrView final : public tt::Com<StrView, IVectorView_Str> {
public:
    std::vector<std::u16string> items;
    struct IterPart final : Part<IIterable_Str, StrView> {
        using Part::Part;
        HRESULT WINAPI First(IIterator_Str **v) override { if (!tt::com_clear(v)) return E_POINTER; return publish_com(v, static_cast<IIterator_Str *>(new (std::nothrow) StrIterator(o_))); }
    } iterable{ this };
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        void *iface = nullptr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_VV_HSTRING)
            iface = static_cast<IVectorView_Str *>(this);
        else if (g == IID_IT_HSTRING)
            iface = static_cast<IIterable_Str *>(&iterable);
        else
            return E_NOINTERFACE;
        AddRef();
        return tt_com_qi_publish_ref(out, iface, static_cast<IVectorView_Str *>(this));
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_VV_HSTRING, &IID_IT_HSTRING }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Foundation.Collections.IVectorView`1<String>", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI GetAt(UINT32 i, HSTRING *v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        if (i >= items.size()) return E_BOUNDS;
        return u16_to_hstr(items[i], v);
    }
    HRESULT WINAPI get_Size(UINT32 *v) override { return wn_poke_u32(v, (UINT32)items.size()) ? S_OK : E_POINTER; }
    HRESULT WINAPI IndexOf(HSTRING item, UINT32 *idx, BYTE *found) override
    {
        if (!idx || !found || !tt_mem_writable(idx, sizeof(*idx)) || !tt_mem_writable(found, sizeof(*found)))
            return E_POINTER;
        if (!wn_poke_u32(idx, 0u) || !wn_poke_u8(found, 0u)) return E_POINTER;
        std::u16string needle = hstr_to_u16(item);
        for (UINT32 k = 0; k < items.size(); k++) {
            if (items[k] == needle) {
                if (!wn_poke_u32(idx, k) || !wn_poke_u8(found, 1u)) return E_POINTER;
                break;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetMany(UINT32 start, UINT32 cap, HSTRING *out, UINT32 *n) override
    {
        if (!wn_poke_u32(n, 0u)) return E_POINTER;
        if (start > items.size()) return E_BOUNDS;
        size_t cap_bytes = 0;
        if (cap && (!out || !tt::checked_mul((size_t)cap, sizeof(*out), &cap_bytes) ||
                    !tt_mem_writable(out, cap_bytes) || !tt_poke_zero(out, cap_bytes)))
            return E_POINTER;
        size_t avail = items.size() - (size_t)start;
        UINT32 count = (size_t)cap < avail ? cap : (UINT32)avail;
        if (!count) return S_OK;
        std::vector<HSTRING> staged;
        if (!tt::try_vec_grow(staged, count)) return E_OUTOFMEMORY;
        for (UINT32 k = 0; k < count; k++) {
            HSTRING h = nullptr;
            HRESULT hr = tt_hstring_create(items[(size_t)start + k].c_str(), &h);
            if (hr < 0) {
                for (HSTRING s : staged) tt_hstring_delete(s);
                return hr;
            }
            staged.push_back(h);
        }
        size_t k_bytes = (size_t)count * sizeof(*out);
        if (!wn_poke_u32(n, count)) {
            for (HSTRING s : staged) tt_hstring_delete(s);
            return E_POINTER;
        }
        if (!tt_probe_poke_copy(out, staged.data(), k_bytes)) {
            (void)wn_poke_u32(n, 0u);
            tt_poke_zero_rollback(out, k_bytes);
            for (HSTRING s : staged) tt_hstring_delete(s);
            return E_POINTER;
        }
        return S_OK;
    }
};

StrIterator::StrIterator(StrView *v) : v_(v) { v_->AddRef(); }
StrIterator::~StrIterator() { v_->Release(); pthread_mutex_destroy(&lock_); }
HRESULT WINAPI StrIterator::get_Current(HSTRING *v)
{
    if (!tt::com_clear(v)) return E_POINTER;
    std::u16string cur;
    {
        tt::SysvScopedLock l(lock_);
        if (i_ >= v_->items.size()) return E_BOUNDS;
        cur = v_->items[i_];
    }
    return u16_to_hstr(cur, v);
}
HRESULT WINAPI StrIterator::get_HasCurrent(BYTE *v)
{
    if (!v) return E_POINTER;
    BYTE has = 0;
    {
        tt::ScopedLock l(lock_);
        has = i_ < v_->items.size() ? 1 : 0;
    }
    return wn_poke_u8(v, has) ? S_OK : E_POINTER;
}
HRESULT WINAPI StrIterator::MoveNext(BYTE *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    BYTE has = 0;
    {
        tt::ScopedLock l(lock_);
        if (i_ < v_->items.size()) i_++;
        has = i_ < v_->items.size() ? 1 : 0;
    }
    return wn_poke_u8(v, has) ? S_OK : E_POINTER;
}
HRESULT WINAPI StrIterator::GetMany(UINT32 cap, HSTRING *out, UINT32 *n)
{
    if (!wn_poke_u32(n, 0u)) return E_POINTER;
    size_t cap_bytes = 0;
    if (cap && (!out || !tt::checked_mul((size_t)cap, sizeof(*out), &cap_bytes) ||
                !tt_mem_writable(out, cap_bytes) || !tt_poke_zero(out, cap_bytes)))
        return E_POINTER;
    if (!cap) return S_OK;
    UINT32 start = 0, count = 0;
    {
        tt::SysvScopedLock l(lock_);
        start = i_;
        UINT32 avail = i_ < v_->items.size() ? (UINT32)(v_->items.size() - i_) : 0;
        count = cap < avail ? cap : avail;
        i_ = start + count;
    }
    if (!count) return S_OK;
    auto rollback_idx = [&]() {
        tt::SysvScopedLock l(lock_);
        if (i_ == start + count) i_ = start;
    };
    std::vector<HSTRING> hs;
    if (!tt::try_vec_grow(hs, count)) {
        rollback_idx();
        return E_OUTOFMEMORY;
    }
    for (UINT32 k = 0; k < count; k++) {
        HSTRING h = nullptr;
        HRESULT hr = tt_hstring_create(v_->items[(size_t)start + k].c_str(), &h);
        if (hr < 0) {
            for (HSTRING s : hs) tt_hstring_delete(s);
            rollback_idx();
            return hr;
        }
        hs.push_back(h);
    }
    size_t k_bytes = (size_t)count * sizeof(*out);
    if (!wn_poke_u32(n, count)) {
        for (HSTRING s : hs) tt_hstring_delete(s);
        rollback_idx();
        return E_POINTER;
    }
    if (!tt_probe_poke_copy(out, hs.data(), k_bytes)) {
        (void)wn_poke_u32(n, 0u);
        tt_poke_zero_rollback(out, k_bytes);
        for (HSTRING s : hs) tt_hstring_delete(s);
        rollback_idx();
        return E_POINTER;
    }
    return S_OK;
}

/* ------------------------------------------------------------------ HostName parsing & canonicalization */

struct parsed_host {
    int32_t type = HOST_DOMAIN;
    std::u16string raw;
    std::u16string display;
    std::u16string canonical;
};

bool is_hex(char16_t c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

char16_t ascii_lower(char16_t c) { return (c >= 'A' && c <= 'Z') ? (char16_t)(c + ('a' - 'A')) : c; }

bool parse_bluetooth(const std::u16string &raw, parsed_host &out)
{
    /* Windows format: (XX:XX:XX:XX:XX:XX), (XX-XX-XX-XX-XX-XX), or (XXXXXXXXXXXX) */
    if (raw.size() < 14 || raw.front() != '(' || raw.back() != ')') return false;
    std::u16string inner = raw.substr(1, raw.size() - 2);
    char16_t hex[12];
    if (inner.size() == 12) {
        for (size_t i = 0; i < 12; i++) {
            if (!is_hex(inner[i])) return false;
            hex[i] = ascii_lower(inner[i]);
        }
    } else if (inner.size() == 17) {
        char16_t sep = inner[2];
        if (sep != ':' && sep != '-') return false;
        size_t h = 0;
        for (size_t i = 0; i < 17; i++) {
            if (i % 3 == 2) { if (inner[i] != sep) return false; }
            else { if (!is_hex(inner[i])) return false; hex[h++] = ascii_lower(inner[i]); }
        }
    } else {
        return false;
    }
    std::u16string canon = u"(";
    for (size_t i = 0; i < 12; i += 2) {
        if (i) canon.push_back(':');
        canon.push_back(hex[i]);
        canon.push_back(hex[i + 1]);
    }
    canon.push_back(')');
    out.type = HOST_BLUETOOTH;
    out.raw = raw;
    out.display = canon;
    out.canonical = canon;
    return true;
}

bool parse_ipv6(const std::u16string &raw, parsed_host &out, bool *bracket_error)
{
    bool has_l = !raw.empty() && raw.front() == '[';
    bool has_r = !raw.empty() && raw.back() == ']';
    if (has_l != has_r) { *bracket_error = true; return false; }
    std::u16string s = has_l ? raw.substr(1, raw.size() - 2) : raw;
    if (s.empty()) { if (has_l) *bracket_error = true; return false; }
    if (s.find(':') == std::u16string::npos) { if (has_l) *bracket_error = true; return false; }

    /* Must be pure ASCII */
    std::string ascii;
    ascii.reserve(s.size());
    for (char16_t c : s) {
        if (c < 0x21 || c > 0x7e) { if (has_l) *bracket_error = true; return false; }
        ascii.push_back((char)c);
    }
    std::string addr_part = ascii, zone_part;
    size_t pct = ascii.find('%');
    if (pct != std::string::npos) {
        addr_part = ascii.substr(0, pct);
        zone_part = ascii.substr(pct + 1);
        if (zone_part.empty() || zone_part.find('%') != std::string::npos ||
            zone_part.find_first_of("/\\?#[]() \t\r\n") != std::string::npos) {
            *bracket_error = true;
            return false;
        }
    }
    in6_addr in6 = {};
    if (inet_pton(AF_INET6, addr_part.c_str(), &in6) != 1) {
        if (has_l) *bracket_error = true;
        return false;
    }
    char buf[INET6_ADDRSTRLEN] = {};
    if (!inet_ntop(AF_INET6, &in6, buf, sizeof buf)) return false;

    std::u16string disp = utf8_to_u16(buf);
    std::u16string canon = disp;
    if (!zone_part.empty()) {
        std::u16string z = utf8_to_u16(zone_part);
        disp += u"%" + z;
        for (char16_t &c : z) c = ascii_lower(c);
        canon += u"%" + z;
    }
    out.type = HOST_IPV6;
    out.raw = raw;
    out.display = std::move(disp);
    out.canonical = std::move(canon);
    return true;
}

bool parse_ipv4(const std::u16string &raw, parsed_host &out)
{
    if (raw.size() < 7 || raw.size() > 15) return false;
    std::string ascii;
    ascii.reserve(raw.size());
    for (char16_t c : raw) {
        if (!((c >= '0' && c <= '9') || c == '.')) return false;
        ascii.push_back((char)c);
    }
    in_addr in4 = {};
    if (inet_pton(AF_INET, ascii.c_str(), &in4) != 1) return false;
    char buf[INET_ADDRSTRLEN] = {};
    if (!inet_ntop(AF_INET, &in4, buf, sizeof buf)) return false;
    std::u16string norm = utf8_to_u16(buf);
    out.type = HOST_IPV4;
    out.raw = raw;
    out.display = norm;
    out.canonical = norm;
    return true;
}

bool parse_domain(const std::u16string &raw, parsed_host &out)
{
    if (raw.empty() || raw.size() > 255) return false;
    size_t len = raw.size();
    bool trailing_dot = (raw[len - 1] == '.');
    size_t check_len = trailing_dot ? len - 1 : len;
    if (check_len == 0 || check_len > 253 || raw[check_len - 1] == '.') return false;

    size_t pos = 0;
    bool last_all_digits = false;
    while (pos < check_len) {
        size_t dot = raw.find('.', pos);
        if (dot == std::u16string::npos || dot > check_len) dot = check_len;
        size_t llen = dot - pos;
        if (llen == 0 || llen > 63) return false;
        if (raw[pos] == '-' || raw[dot - 1] == '-') return false;
        bool all_digits = true;
        for (size_t i = pos; i < dot; i++) {
            char16_t c = raw[i];
            if (c < 0x80) {
                bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
                if (!ok) return false;
                if (!(c >= '0' && c <= '9')) all_digits = false;
            } else {
                if (c == 0x3002 || c == 0xFF0E || c == 0xFF61) return false;
                all_digits = false;
            }
        }
        last_all_digits = all_digits;
        pos = dot + 1;
    }
    /* Reject invalid IPv4-like strings or all-numeric final labels (e.g. "999.999.999.999", "12345") */
    if (last_all_digits) return false;

    out.canonical = raw;
    for (char16_t &c : out.canonical) c = ascii_lower(c);
    /* Win11 26100 (RFC 6761 §6.4): .invalid TLD (e.g. "example.invalid") is rejected with E_INVALIDARG. */
    size_t last_dot = out.canonical.rfind('.', check_len - 1);
    size_t tld_pos = (last_dot == std::u16string::npos) ? 0 : last_dot + 1;
    if (check_len - tld_pos == 7 && out.canonical.compare(tld_pos, 7, u"invalid") == 0) return false;
    out.type = HOST_DOMAIN;
    out.raw = raw;
    out.display = raw;
    return true;
}

bool parse_hostname(HSTRING h, parsed_host &out)
{
    if (!h) return false;
    uint32_t len = 0;
    const WCHAR *buf = tt_hstring_buffer(h, &len);
    if (!buf || !len) return false;
    std::u16string raw((const char16_t *)buf, len);
    for (char16_t c : raw) if (c < 0x21 || c == 0x7f) return false;

    if (raw.front() == '(') return parse_bluetooth(raw, out);
    bool bracket_err = false;
    if (parse_ipv6(raw, out, &bracket_err)) return true;
    if (bracket_err) return false;
    if (parse_ipv4(raw, out)) return true;
    return parse_domain(raw, out);
}

/* ------------------------------------------------------------------ Connectivity & Adapter objects */

struct adapter_snap {
    unsigned index = 0;
    std::string name;
    GUID guid = {};
    uint32_t iftype = 6;
    uint64_t speed = 1000000000;
    unsigned connectivity = 0;
    bool wireless = false;
    bool wwan = false;
    bool has_sp_guid = false;
    GUID sp_guid = {};
};

adapter_snap make_snap(const tt_net::ifc &i, unsigned conn)
{
    adapter_snap s;
    s.index = i.index;
    s.name = i.name;
    tt_net::IP_GUID ig = tt_net::guid_of(i.name);
    memcpy(&s.guid, &ig, 16);
    s.iftype = (uint32_t)i.iftype;
    s.speed = i.speed ? i.speed : 1000000000ull;
    s.connectivity = conn;
    s.wireless = i.wireless || (i.iftype == 71) || tt_wlan_is_wireless(i.name.c_str());
    return s;
}

std::vector<adapter_snap> connected_snaps()
{
    std::vector<tt_netlist_if> live = tt_netlist_connected();
    std::vector<tt_net::ifc> all = tt_net::interfaces();
    std::vector<adapter_snap> out;
    for (const tt_netlist_if &n : live) {
        adapter_snap s;
        s.index = n.index;
        s.name = n.name;
        memcpy(&s.guid, n.guid, 16);
        s.iftype = (uint32_t)n.iftype;
        s.connectivity = n.connectivity;
        s.wireless = (n.iftype == 71) || tt_wlan_is_wireless(n.name.c_str());
        for (const tt_net::ifc &i : all) {
            if (i.index == n.index) {
                if (i.speed) s.speed = i.speed;
                s.wireless = s.wireless || i.wireless || (i.iftype == 71);
                break;
            }
        }
        out.push_back(std::move(s));
    }
    return out;
}

int32_t level_from_nlm(unsigned c)
{
    if (!c) return CONN_LVL_NONE;
    if (c & TT_NLM_INTERNET) return CONN_LVL_INTERNET;
    return CONN_LVL_LOCAL;
}

class ConnectionProfileObj;

class NetworkItemObj final : public tt::Com<NetworkItemObj, INetworkItem> {
    GUID net_id_;
    unsigned conn_;
public:
    NetworkItemObj(const GUID &adapter_guid, unsigned conn) : conn_(conn)
    {
        net_id_ = derived_net_id((const uint8_t *)&adapter_guid);
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IInspectable, &IID_IAgileObject, &IID_INetworkItem_ });
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_INetworkItem_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Networking.Connectivity.NetworkItem", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_NetworkId(GUID *v) override { return (v && tt_probe_poke_copy(v, &net_id_, sizeof(net_id_))) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetNetworkTypes(uint32_t *v) override
    {
        uint32_t t = !conn_ ? 0u : ((conn_ & TT_NLM_INTERNET) ? 1u /* Internet */ : 2u /* PrivateNetwork */);
        return wn_poke_u32(v, t) ? S_OK : E_POINTER;
    }
};

class NetworkAdapterObj final : public tt::Com<NetworkAdapterObj, INetworkAdapter> {
    adapter_snap snap_;
public:
    explicit NetworkAdapterObj(const adapter_snap &s) : snap_(s) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IInspectable, &IID_IAgileObject, &IID_INetworkAdapter_ });
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_INetworkAdapter_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Networking.Connectivity.NetworkAdapter", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_OutboundMaxBitsPerSecond(uint64_t *v) override { return wn_poke_u64(v, snap_.speed) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_InboundMaxBitsPerSecond(uint64_t *v) override { return wn_poke_u64(v, snap_.speed) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_IanaInterfaceType(UINT32 *v) override { return wn_poke_u32(v, snap_.iftype) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_NetworkItem(INetworkItem **v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        return publish_com(v, static_cast<INetworkItem *>(new (std::nothrow) NetworkItemObj(snap_.guid, snap_.connectivity)));
    }
    HRESULT WINAPI get_NetworkAdapterId(GUID *v) override { return (v && tt_probe_poke_copy(v, &snap_.guid, sizeof(snap_.guid))) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetConnectedProfileAsync(IAsyncOp_Obj **v) override;
};

class IPInformationObj final : public tt::Com<IPInformationObj, IIPInformation> {
    NetworkAdapterObj *adapter_;
    BYTE prefix_;
public:
    IPInformationObj(NetworkAdapterObj *ad, BYTE prefix) : adapter_(ad), prefix_(prefix) { adapter_->AddRef(); }
    ~IPInformationObj() { adapter_->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IInspectable, &IID_IAgileObject, &IID_IIPInformation_ });
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IIPInformation_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Networking.Connectivity.IPInformation", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_NetworkAdapter(INetworkAdapter **v) override
    {
        return tt::com_publish(v, static_cast<INetworkAdapter *>(adapter_), adapter_);
    }
    HRESULT WINAPI get_PrefixLength(IReference_T<BYTE> **v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        return publish_com(v, static_cast<IReference_T<BYTE> *>(new (std::nothrow) ReferenceVal<BYTE>(prefix_, &IID_IReference_BYTE_, u"Windows.Foundation.IReference`1<Byte>")));
    }
};

class ConnectionCostObj final : public tt::Com<ConnectionCostObj, IConnectionCost> {
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IInspectable, &IID_IAgileObject, &IID_IConnectionCost_ });
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IConnectionCost_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Networking.Connectivity.ConnectionCost", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_NetworkCostType(int32_t *v) override { return wn_poke_u32(v, (uint32_t)COST_UNRESTRICTED) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_Roaming(BYTE *v) override { return wn_poke_u8(v, 0u) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_OverDataLimit(BYTE *v) override { return wn_poke_u8(v, 0u) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_ApproachingDataLimit(BYTE *v) override { return wn_poke_u8(v, 0u) ? S_OK : E_POINTER; }
};

static const GUID IID_IReference_DateTime_ = { 0x5541d8a7, 0x497c, 0x5aa4, { 0x86,0xfc,0x77,0x13,0xad,0xbf,0x2a,0x2c } };

class DataPlanStatusObj final : public tt::Com<DataPlanStatusObj, IDataPlanStatus> {
    LONG own_refs_ = 1;
    tt::ComBox<IInspectable> usage_;
    bool has_limit_ = false;
    UINT32 limit_mb_ = 0;
    bool has_in_bps_ = false;
    uint64_t in_bps_ = 0;
    bool has_out_bps_ = false;
    uint64_t out_bps_ = 0;
    bool has_next_billing_ = false;
    DateTime_ next_billing_ = { 0 };
    bool has_max_transfer_ = false;
    UINT32 max_transfer_mb_ = 0;
public:
    ~DataPlanStatusObj() { (void)usage_.detach(); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DataPlanStatusObj *>(p);
        if (!self || tt_unwind_ending) return;
        if (auto *u = self->usage_.detach()) {
            tt::UnwindUndo retry(self, destroy);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            u->release();
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IInspectable, &IID_IAgileObject, &IID_IDataPlanStatus_ });
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IDataPlanStatus_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Networking.Connectivity.DataPlanStatus", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_DataPlanUsage(IInspectable **v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        if (!usage_) return S_OK;
        tt::SelfPin<IDataPlanStatus> self_pin(this);
        IInspectable *u = usage_.get();
        { tt::AppCall app; u->AddRef(); }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(v), u)) {
            tt::com_release_safe(u);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI get_DataLimitInMegabytes(IReference_T<UINT32> **v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        IReference_T<UINT32> *obj = has_limit_ ? new (std::nothrow) ReferenceVal<UINT32>(limit_mb_, &IID_IReference_UINT32_, u"Windows.Foundation.IReference`1<UInt32>") : nullptr;
        return publish_com_opt(v, has_limit_, obj);
    }
    HRESULT WINAPI get_InboundBitsPerSecond(IReference_T<uint64_t> **v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        IReference_T<uint64_t> *obj = has_in_bps_ ? new (std::nothrow) ReferenceVal<uint64_t>(in_bps_, &IID_IReference_UINT64_, u"Windows.Foundation.IReference`1<UInt64>") : nullptr;
        return publish_com_opt(v, has_in_bps_, obj);
    }
    HRESULT WINAPI get_OutboundBitsPerSecond(IReference_T<uint64_t> **v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        IReference_T<uint64_t> *obj = has_out_bps_ ? new (std::nothrow) ReferenceVal<uint64_t>(out_bps_, &IID_IReference_UINT64_, u"Windows.Foundation.IReference`1<UInt64>") : nullptr;
        return publish_com_opt(v, has_out_bps_, obj);
    }
    HRESULT WINAPI get_NextBillingCycle(IReference_T<DateTime_> **v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        IReference_T<DateTime_> *obj = has_next_billing_ ? new (std::nothrow) ReferenceVal<DateTime_>(next_billing_, &IID_IReference_DateTime_, u"Windows.Foundation.IReference`1<Windows.Foundation.DateTime>") : nullptr;
        return publish_com_opt(v, has_next_billing_, obj);
    }
    HRESULT WINAPI get_MaxTransferSizeInMegabytes(IReference_T<UINT32> **v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        IReference_T<UINT32> *obj = has_max_transfer_ ? new (std::nothrow) ReferenceVal<UINT32>(max_transfer_mb_, &IID_IReference_UINT32_, u"Windows.Foundation.IReference`1<UInt32>") : nullptr;
        return publish_com_opt(v, has_max_transfer_, obj);
    }
};

class DataUsageObj final : public tt::Com<DataUsageObj, IDataUsage> {
    uint64_t sent_, recv_;
public:
    DataUsageObj(uint64_t s, uint64_t r) : sent_(s), recv_(r) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IInspectable, &IID_IAgileObject, &IID_IDataUsage_ });
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IDataUsage_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Networking.Connectivity.DataUsage", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_BytesSent(uint64_t *v) override { return wn_poke_u64(v, sent_) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_BytesReceived(uint64_t *v) override { return wn_poke_u64(v, recv_) ? S_OK : E_POINTER; }
};

class SecuritySettingsObj final : public tt::Com<SecuritySettingsObj, INetworkSecuritySettings> {
    int32_t auth_, enc_;
public:
    SecuritySettingsObj(int32_t a, int32_t e) : auth_(a), enc_(e) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IInspectable, &IID_IAgileObject, &IID_INetworkSecuritySettings_ });
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_INetworkSecuritySettings_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Networking.Connectivity.NetworkSecuritySettings", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_NetworkAuthenticationType(int32_t *v) override { return wn_poke_u32(v, (uint32_t)auth_) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_NetworkEncryptionType(int32_t *v) override { return wn_poke_u32(v, (uint32_t)enc_) ? S_OK : E_POINTER; }
};

class WlanDetailsObj final : public tt::Com<WlanDetailsObj, IWlanConnectionProfileDetails> {
    std::string ifname_;
public:
    explicit WlanDetailsObj(std::string ifname) : ifname_(std::move(ifname)) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IInspectable, &IID_IAgileObject, &IID_IWlanConnProfileDetails_ });
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IWlanConnProfileDetails_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Networking.Connectivity.WlanConnectionProfileDetails", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI GetConnectedSsid(HSTRING *v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        std::string ssid;
        tt_wlan_query_link(ifname_.c_str(), &ssid, nullptr, nullptr, nullptr);
        return u16_to_hstr(utf8_to_u16(ssid), v);
    }
};

class ProxyConfigObj final : public tt::Com<ProxyConfigObj, IProxyConfiguration> {
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IInspectable, &IID_IAgileObject, &IID_IProxyConfiguration_ });
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IProxyConfiguration_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Networking.Connectivity.ProxyConfiguration", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_ProxyUris(IVectorView_Obj **v) override { if (!tt::com_clear(v)) return E_POINTER; return publish_com(v, static_cast<IVectorView_Obj *>(new (std::nothrow) ObjView(&vv_uri))); }
    HRESULT WINAPI get_CanConnectDirectly(BYTE *v) override { return wn_poke_u8(v, 1u) ? S_OK : E_POINTER; }
};

class ConnectionProfileObj final : public tt::Com<ConnectionProfileObj, IConnectionProfile> {
    adapter_snap snap_;
    std::u16string profile_name_;
    struct Profile2 final : Part<IConnectionProfile2, ConnectionProfileObj> {
        using Part::Part;
        HRESULT WINAPI get_IsWwanConnectionProfile(BYTE *v) override { return wn_poke_u8(v, o_->snap_.wwan ? 1u : 0u) ? S_OK : E_POINTER; }
        HRESULT WINAPI get_IsWlanConnectionProfile(BYTE *v) override { return wn_poke_u8(v, o_->snap_.wireless ? 1u : 0u) ? S_OK : E_POINTER; }
        HRESULT WINAPI get_WwanConnectionProfileDetails(IInspectable **v) override
        {
            if (!tt::com_clear(v)) return E_POINTER;
            return o_->snap_.wwan ? E_NOTIMPL : S_OK;
        }
        HRESULT WINAPI get_WlanConnectionProfileDetails(IWlanConnectionProfileDetails **v) override
        {
            if (!tt::com_clear(v)) return E_POINTER;
            IWlanConnectionProfileDetails *obj = o_->snap_.wireless ? new (std::nothrow) WlanDetailsObj(o_->snap_.name) : nullptr;
            return publish_com_opt(v, o_->snap_.wireless, obj);
        }
        HRESULT WINAPI get_ServiceProviderGuid(IReference_T<GUID> **v) override
        {
            if (!tt::com_clear(v)) return E_POINTER;
            IReference_T<GUID> *obj = o_->snap_.has_sp_guid
                ? new (std::nothrow) ReferenceVal<GUID>(o_->snap_.sp_guid, &IID_IReference_GUID_, u"Windows.Foundation.IReference`1<Guid>")
                : nullptr;
            return publish_com_opt(v, o_->snap_.has_sp_guid, obj);
        }
        HRESULT WINAPI GetSignalBars(IReference_T<BYTE> **v) override
        {
            if (!tt::com_clear(v)) return E_POINTER;
            if (!o_->snap_.wireless) return S_OK;
            uint32_t q = 75;
            tt_wlan_query_link(o_->snap_.name.c_str(), nullptr, nullptr, &q, nullptr);
            BYTE bars = q == 0 ? 0 : (BYTE)((q + 19) / 20);
            if (bars > 5) bars = 5;
            return publish_com(v, static_cast<IReference_T<BYTE> *>(new (std::nothrow) ReferenceVal<BYTE>(bars, &IID_IReference_BYTE_, u"Windows.Foundation.IReference`1<Byte>")));
        }
        HRESULT WINAPI GetDomainConnectivityLevel(int32_t *v) override { return wn_poke_u32(v, 0u /* None */) ? S_OK : E_POINTER; }
        HRESULT WINAPI GetNetworkUsageAsync(DateTime_, DateTime_, int32_t, NetworkUsageStates_, IAsyncOp_Obj **v) override
        {
            if (!tt::com_clear(v)) return E_POINTER;
            ObjView *empty = new (std::nothrow) ObjView(&vv_usage);
            if (!empty) return E_OUTOFMEMORY;
            IAsyncOp_Obj *op = new (std::nothrow) CompletedAsyncObj(empty, &IID_AsyncOp_NetUsage,
                                       u"Windows.Foundation.IAsyncOperation`1<Windows.Foundation.Collections.IVectorView`1<Windows.Networking.Connectivity.NetworkUsage>>");
            empty->Release();
            return publish_com(v, op);
        }
        HRESULT WINAPI GetConnectivityIntervalsAsync(DateTime_, DateTime_, NetworkUsageStates_, IAsyncOp_Obj **v) override
        {
            if (!tt::com_clear(v)) return E_POINTER;
            ObjView *empty = new (std::nothrow) ObjView(&vv_intv);
            if (!empty) return E_OUTOFMEMORY;
            IAsyncOp_Obj *op = new (std::nothrow) CompletedAsyncObj(empty, &IID_AsyncOp_ConnIntv,
                                       u"Windows.Foundation.IAsyncOperation`1<Windows.Foundation.Collections.IVectorView`1<Windows.Networking.Connectivity.ConnectivityInterval>>");
            empty->Release();
            return publish_com(v, op);
        }
    } p2_{ this };
public:
    explicit ConnectionProfileObj(const adapter_snap &s) : snap_(s)
    {
        std::string pname = s.name;
        if (s.wireless) {
            std::string ssid;
            if (tt_wlan_query_link(s.name.c_str(), &ssid, nullptr, nullptr, nullptr) && !ssid.empty())
                pname = ssid;
        }
        profile_name_ = utf8_to_u16(pname);
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        if (g == IID_IConnectionProfile2_) return tt::com_publish(out, static_cast<IConnectionProfile2 *>(&p2_), this);
        return qi(g, out, { &IID_IInspectable, &IID_IAgileObject, &IID_IConnectionProfile_ });
    }
    HRESULT WINAPI TT_NOSP GetIids(ULONG *c, GUID **g) override
    {
        return tt_winrt_iids(c, g, { &IID_IConnectionProfile_, &IID_IConnectionProfile2_ });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Networking.Connectivity.ConnectionProfile", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_ProfileName(HSTRING *v) override { return u16_to_hstr(profile_name_, v); }
    HRESULT WINAPI GetNetworkConnectivityLevel(int32_t *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
        unsigned c = 0;
        for (const tt_netlist_if &n : tt_netlist_connected()) {
            if (!memcmp(n.guid, &snap_.guid, 16)) { c = n.connectivity; break; }
        }
        return wn_poke_u32(v, (uint32_t)level_from_nlm(c)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetNetworkNames(IVectorView_Str **v) override
    {
        if (!v || !tt_poke_zero(v, sizeof(*v))) return E_POINTER;
        StrView *sv = new (std::nothrow) StrView();
        if (!sv) return E_OUTOFMEMORY;
        sv->items.push_back(profile_name_);
        return publish_com(v, static_cast<IVectorView_Str *>(sv));
    }
    HRESULT WINAPI GetConnectionCost(IConnectionCost **v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        return publish_com(v, static_cast<IConnectionCost *>(new (std::nothrow) ConnectionCostObj()));
    }
    HRESULT WINAPI GetDataPlanStatus(IDataPlanStatus **v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        return publish_com(v, static_cast<IDataPlanStatus *>(new (std::nothrow) DataPlanStatusObj()));
    }
    HRESULT WINAPI get_NetworkAdapter(INetworkAdapter **v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        return publish_com(v, static_cast<INetworkAdapter *>(new (std::nothrow) NetworkAdapterObj(snap_)));
    }
    HRESULT WINAPI GetLocalUsage(DateTime_, DateTime_, IDataUsage **v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        tt_net::ifc dummy;
        dummy.name = snap_.name;
        return publish_com(v, static_cast<IDataUsage *>(new (std::nothrow) DataUsageObj(tt_net::stat_of(dummy, "tx_bytes"), tt_net::stat_of(dummy, "rx_bytes"))));
    }
    HRESULT WINAPI GetLocalUsagePerRoamingStates(DateTime_ s, DateTime_ e, uint32_t states, IDataUsage **v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        if (states == 2 /* Roaming only */) return publish_com(v, static_cast<IDataUsage *>(new (std::nothrow) DataUsageObj(0, 0)));
        return GetLocalUsage(s, e, v);
    }
    HRESULT WINAPI get_NetworkSecuritySettings(INetworkSecuritySettings **v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        int32_t auth = AUTH_NONE, enc = ENC_NONE;
        if (snap_.wireless) {
            bool secured = false;
            tt_wlan_query_link(snap_.name.c_str(), nullptr, nullptr, nullptr, &secured);
            auth = secured ? AUTH_RSNA_PSK : AUTH_OPEN80211;
            enc = secured ? ENC_CCMP : ENC_NONE;
        }
        return publish_com(v, static_cast<INetworkSecuritySettings *>(new (std::nothrow) SecuritySettingsObj(auth, enc)));
    }
};

HRESULT WINAPI NetworkAdapterObj::GetConnectedProfileAsync(IAsyncOp_Obj **v)
{
    if (!tt::com_clear(v)) return E_POINTER;
    ConnectionProfileObj *cp = nullptr;
    for (const adapter_snap &s : connected_snaps()) {
        if (s.guid == snap_.guid) {
            cp = new (std::nothrow) ConnectionProfileObj(s);
            if (!cp) return E_OUTOFMEMORY;
            break;
        }
    }
    IAsyncOp_Obj *op = new (std::nothrow) CompletedAsyncObj(cp, &IID_AsyncOp_ConnProfile,
                               u"Windows.Foundation.IAsyncOperation`1<Windows.Networking.Connectivity.ConnectionProfile>");
    if (cp) cp->Release();
    return publish_com(v, op);
}

/* ------------------------------------------------------------------ HostName & EndpointPair objects */

class HostNameObj final : public tt::Com<HostNameObj, IHostName> {
    parsed_host host_;
    IIPInformation *ip_info_ = nullptr;
    struct StringablePart final : Part<IStringable, HostNameObj> {
        using Part::Part;
        HRESULT WINAPI ToString(HSTRING *v) override { return o_->get_DisplayName(v); }
    } stringable_{ this };
public:
    HostNameObj(parsed_host h, IIPInformation *ip = nullptr) : host_(std::move(h)), ip_info_(ip)
    {
        if (ip_info_) ip_info_->AddRef();
    }
    ~HostNameObj() { if (ip_info_) ip_info_->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        if (g == IID_IStringable_) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IStringable *>(&stringable_), static_cast<IHostName *>(this));
        }
        return qi(g, out, { &IID_IInspectable, &IID_IAgileObject, &IID_IHostName_ });
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IHostName_, &IID_IStringable_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Networking.HostName", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_IPInformation(IIPInformation **v) override
    {
        if (!tt::com_clear(v)) return E_INVALIDARG;
        if (!ip_info_) return S_OK;
        return tt::com_publish(v, ip_info_) == S_OK ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI get_RawName(HSTRING *v) override { if (!tt::com_clear(v)) return E_INVALIDARG; return u16_to_hstr(host_.raw, v); }
    HRESULT WINAPI get_DisplayName(HSTRING *v) override { if (!tt::com_clear(v)) return E_INVALIDARG; return u16_to_hstr(host_.display, v); }
    HRESULT WINAPI get_CanonicalName(HSTRING *v) override { if (!tt::com_clear(v)) return E_INVALIDARG; return u16_to_hstr(host_.canonical, v); }
    HRESULT WINAPI get_Type(int32_t *v) override { return wn_poke_u32(v, (uint32_t)host_.type) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI IsEqual(IHostName *other, BYTE *eq) override
    {
        if (!wn_poke_u8(eq, 0u)) return E_INVALIDARG;
        if (!other) return S_OK;
        if (!tt_probe_com_iface(other, 11, true)) return E_INVALIDARG;
        tt::SelfPin<IHostName> self_pin(this);
        int32_t otype = -1;
        HRESULT hr;
        { tt::AppCall app; hr = other->get_Type(&otype); }
        if (hr >= 0 && otype == host_.type) {
            HSTRING ocanon = nullptr;
            { tt::AppCall app; hr = other->get_CanonicalName(&ocanon); }
            if (hr >= 0) {
                BYTE same = (hstr_to_u16(ocanon) == host_.canonical) ? 1 : 0;
                tt_hstring_delete(ocanon);
                hr = wn_poke_u8(eq, same) ? S_OK : E_POINTER;
            }
        }
        return hr;
    }
};

class HostNameFactory final : public tt::IActivationFactory {
    struct FactoryPart final : Part<IHostNameFactory, HostNameFactory> {
        using Part::Part;
        HRESULT WINAPI CreateHostName(HSTRING name, IHostName **value) override
        {
            if (!tt::com_clear(value)) return E_POINTER;
            parsed_host h;
            if (!parse_hostname(name, h)) return E_INVALIDARG;
            return publish_com(value, static_cast<IHostName *>(new (std::nothrow) HostNameObj(std::move(h))));
        }
    } factory_{ this };
    struct StaticsPart final : Part<IHostNameStatics, HostNameFactory> {
        using Part::Part;
        HRESULT WINAPI Compare(HSTRING value1, HSTRING value2, int32_t *result) override
        {
            if (!result || !tt_mem_writable(result, sizeof(*result))) return E_POINTER;
            parsed_host h1, h2;
            if (!parse_hostname(value1, h1) || !parse_hostname(value2, h2)) return E_INVALIDARG;
            int cmp = h1.canonical.compare(h2.canonical);
            int32_t out_v = cmp < 0 ? -1 : cmp > 0 ? 1 : 0;
            return wn_poke_u32(result, (uint32_t)out_v) ? S_OK : E_POINTER;
        }
    } statics_{ this };
    LONG refs_ = 1;
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IActivationFactory)
            return tt::com_publish(out, static_cast<tt::IActivationFactory *>(this), this);
        if (g == IID_IHostNameFactory_) return tt::com_publish(out, static_cast<IHostNameFactory *>(&factory_), this);
        if (g == IID_IHostNameStatics_) return tt::com_publish(out, static_cast<IHostNameStatics *>(&statics_), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (r > 1 && !__atomic_compare_exchange_n(&refs_, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
        return (ULONG)(r > 1 ? r - 1 : 1);
    }
    HRESULT WINAPI TT_NOSP GetIids(ULONG *c, GUID **g) override
    {
        return tt_winrt_iids(c, g, { &IID_IActivationFactory, &IID_IHostNameFactory_, &IID_IHostNameStatics_ });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI ActivateInstance(IInspectable **out) override { if (!tt::com_clear(out)) return E_POINTER; return E_NOTIMPL; }
} hostname_factory;

class EndpointPairObj final : public IEndpointPair {
    LONG refs_ = 1;
    tt::ComBoxNode<IHostName> *local_host_ = nullptr, *remote_host_ = nullptr;
    std::u16string local_svc_, remote_svc_;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<EndpointPairObj *>(p);
        if (!self) return;
        if (!tt_unwind_ending && (self->local_host_ || self->remote_host_)) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *lh = self->local_host_) { self->local_host_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); lh->release(); }
            if (auto *rh = self->remote_host_) { self->remote_host_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); rh->release(); }
            retry.end();
        }
        delete self;
    }
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector)) destroy_cold(uintptr_t self, uintptr_t)
    {
        destroy(reinterpret_cast<void *>(self));
        return 0;
    }
public:
    EndpointPairObj(tt::ComBoxNode<IHostName> *lh, HSTRING ls, tt::ComBoxNode<IHostName> *rh, HSTRING rs)
        : local_host_(lh), remote_host_(rh), local_svc_(hstr_to_u16(ls)), remote_svc_(hstr_to_u16(rs))
    {}
    ~EndpointPairObj()
    {
        pthread_mutex_destroy(&lock_);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(destroy_cold, this, 0);
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IEndpointPair_)
            return tt::com_publish(out, static_cast<IEndpointPair *>(this), this);
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IEndpointPair_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return class_name(u"Windows.Networking.EndpointPair", n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI get_LocalHostName(IHostName **v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        tt::ComBoxNode<IHostName> *hnode = nullptr;
        { tt::SysvScopedLock l(lock_); hnode = local_host_; if (hnode) hnode->pin(); }
        if (hnode) {
            tt::UnwindUndo h_undo(hnode, release_com_node<IHostName>);
            IHostName *out_h = hnode->ptr;
            { tt::AppCall app; out_h->AddRef(); }
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(v), out_h)) {
                tt::com_release_safe(out_h);
                h_undo.end();
                hnode->release();
                return E_POINTER;
            }
            h_undo.end();
            hnode->release();
        }
        return S_OK;
    }
    HRESULT WINAPI put_LocalHostName(IHostName *v) override
    {
        if (v && !tt_probe_com_iface(v, 3, true)) return E_INVALIDARG;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        auto *next = tt::ComBoxNode<IHostName>::retain(v);
        if (v && !next) return E_OUTOFMEMORY;
        tt::ComBoxNode<IHostName> *old = nullptr;
        { tt::SysvScopedLock l(lock_); old = local_host_; local_host_ = next; }
        if (old) old->release();
        return S_OK;
    }
    HRESULT WINAPI get_LocalServiceName(HSTRING *v) override { if (!tt::com_clear(v)) return E_POINTER; std::u16string s; { tt::SysvScopedLock l(lock_); s = local_svc_; } return u16_to_hstr(s, v); }
    HRESULT WINAPI put_LocalServiceName(HSTRING v) override { std::u16string s = hstr_to_u16(v); tt::SysvScopedLock l(lock_); local_svc_ = std::move(s); return S_OK; }
    HRESULT WINAPI get_RemoteHostName(IHostName **v) override
    {
        if (!tt::com_clear(v)) return E_POINTER;
        tt::ComBoxNode<IHostName> *hnode = nullptr;
        { tt::SysvScopedLock l(lock_); hnode = remote_host_; if (hnode) hnode->pin(); }
        if (hnode) {
            tt::UnwindUndo h_undo(hnode, release_com_node<IHostName>);
            IHostName *out_h = hnode->ptr;
            { tt::AppCall app; out_h->AddRef(); }
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(v), out_h)) {
                tt::com_release_safe(out_h);
                h_undo.end();
                hnode->release();
                return E_POINTER;
            }
            h_undo.end();
            hnode->release();
        }
        return S_OK;
    }
    HRESULT WINAPI put_RemoteHostName(IHostName *v) override
    {
        if (v && !tt_probe_com_iface(v, 3, true)) return E_INVALIDARG;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        auto *next = tt::ComBoxNode<IHostName>::retain(v);
        if (v && !next) return E_OUTOFMEMORY;
        tt::ComBoxNode<IHostName> *old = nullptr;
        { tt::SysvScopedLock l(lock_); old = remote_host_; remote_host_ = next; }
        if (old) old->release();
        return S_OK;
    }
    HRESULT WINAPI get_RemoteServiceName(HSTRING *v) override { if (!tt::com_clear(v)) return E_POINTER; std::u16string s; { tt::SysvScopedLock l(lock_); s = remote_svc_; } return u16_to_hstr(s, v); }
    HRESULT WINAPI put_RemoteServiceName(HSTRING v) override { std::u16string s = hstr_to_u16(v); tt::SysvScopedLock l(lock_); remote_svc_ = std::move(s); return S_OK; }
};

class EndpointPairFactory final : public tt::IActivationFactory {
    struct FactoryPart final : Part<IEndpointPairFactory, EndpointPairFactory> {
        using Part::Part;
        HRESULT WINAPI CreateEndpointPair(IHostName *lh, HSTRING ls, IHostName *rh, HSTRING rs, IEndpointPair **out) override
        {
            if (!tt::com_clear(out)) return E_POINTER;
            if ((lh && !tt_probe_com_iface(lh, 3, true)) || (rh && !tt_probe_com_iface(rh, 3, true))) return E_INVALIDARG;
            auto *lnode = tt::ComBoxNode<IHostName>::retain(lh);
            if (lh && !lnode) return E_OUTOFMEMORY;
            tt::UnwindUndo l_undo(lnode, release_com_node<IHostName>);
            auto *rnode = tt::ComBoxNode<IHostName>::retain(rh);
            if (rh && !rnode) { l_undo.end(); if (lnode) lnode->release(); return E_OUTOFMEMORY; }
            l_undo.end();
            auto *obj = new (std::nothrow) EndpointPairObj(lnode, ls, rnode, rs);
            if (!obj) { if (lnode) lnode->release(); if (rnode) rnode->release(); return E_OUTOFMEMORY; }
            return tt::com_publish_owned(out, static_cast<IEndpointPair *>(obj), obj);
        }
    } factory_{ this };
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IActivationFactory)
            return tt::com_publish(out, static_cast<tt::IActivationFactory *>(this), this);
        if (g == IID_IEndpointPairFactory_)
            return tt::com_publish(out, static_cast<IEndpointPairFactory *>(&factory_), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return 2; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI GetIids(ULONG *c, GUID **g) override { return tt_winrt_iids(c, g, { &IID_IActivationFactory, &IID_IEndpointPairFactory_ }); }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI ActivateInstance(IInspectable **out) override { if (!tt::com_clear(out)) return E_POINTER; return E_NOTIMPL; }
} endpoint_pair_factory;

/* ------------------------------------------------------------------ NetworkInformation events & statics */

struct status_sink {
    int64_t token;
    tt::ComBox<INetworkStatusChangedEventHandler> handler;
    long apt;
};

pthread_mutex_t status_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_once_t status_listen_once = PTHREAD_ONCE_INIT;
int64_t next_status_token = 1;

static std::vector<status_sink> *g_status_sinks = nullptr;
static WINAPI __attribute__((noinline, cold)) std::vector<status_sink> *status_sinks_init_slow()
{
    alignas(std::vector<status_sink>) static unsigned char buf[sizeof(std::vector<status_sink>)];
    static auto *v = new (buf) std::vector<status_sink>();
    __atomic_store_n(&g_status_sinks, v, __ATOMIC_RELEASE);
    return v;
}
std::vector<status_sink> &status_sinks()
{
    auto *p = __atomic_load_n(&g_status_sinks, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *status_sinks_init_slow();
}

bool status_registered(int64_t token)
{
    tt::SysvScopedLock l(status_lock);
    for (const auto &s : status_sinks()) if (s.token == token) return true;
    return false;
}

void drop_ended_sink(int64_t token)
{
    tt::ComBox<INetworkStatusChangedEventHandler> gone;
    {
        tt::SysvScopedLock l(status_lock);
        auto &v = status_sinks();
        for (size_t i = 0; i < v.size(); i++)
            if (v[i].token == token) { gone = std::move(v[i].handler); v.erase(v.begin() + (long)i); break; }
    }
}

struct status_delivery {
    tt::ComBox<INetworkStatusChangedEventHandler> handler;
    int64_t token;
    long apt;
};

void deliver_status(void *arg)
{
    status_delivery *d = (status_delivery *)arg;
    tt::ComBoxPin<INetworkStatusChangedEventHandler> handler(std::move(d->handler));
    int64_t token = d->token;
    long apt = d->apt;
    delete d;
    bool live = apt <= 0 || tt_com_apartment() == apt;
    if (!live) drop_ended_sink(token);
    else if (status_registered(token) && handler && tt_probe_com_slots(handler.get(), { 3 }, false)) {
        tt::AppCall app;
        handler->Invoke(nullptr);
    }
}

void on_network_status_change(void *)
{
    tt::BoxVec<status_sink> copy;
    if (!copy.v) return;
    bool copied = false;
    {
        tt::SysvScopedLock l(status_lock);
        auto &sinks = status_sinks();
        if (tt::try_vec_grow(*copy.v, sinks.size())) {
            *copy.v = sinks;
            copied = true;
        }
    }
    if (!copied) return;
    for (const auto &s : *copy.v) {
        status_delivery *d = new (std::nothrow) status_delivery{ s.handler, s.token, s.apt };
        if (!d) continue;
        if (s.apt <= 0) { deliver_status(d); continue; }
        if (orpc::apartment_run_async(s.apt, deliver_status, d)) continue;
        tt::ComBox<INetworkStatusChangedEventHandler> drop(std::move(d->handler));
        delete d;
        drop.reset();
        drop_ended_sink(s.token);
    }
}

void start_status_listener()
{
    tt_iphlp_listen(on_network_status_change, nullptr);
}

bool append_if_hostnames(ObjView *view, const tt_net::ifc &i, unsigned conn)
{
    NetworkAdapterObj *ad = new (std::nothrow) NetworkAdapterObj(make_snap(i, conn));
    if (!ad) return false;
    for (const tt_net::uaddr &u : i.v4) {
        char buf[INET_ADDRSTRLEN] = {};
        const sockaddr_in *s4 = (const sockaddr_in *)&u.a;
        if (!inet_ntop(AF_INET, &s4->sin_addr, buf, sizeof buf)) continue;
        parsed_host h;
        h.type = HOST_IPV4;
        h.raw = h.display = h.canonical = utf8_to_u16(buf);
        IPInformationObj *ip = new (std::nothrow) IPInformationObj(ad, (BYTE)u.prefix);
        if (!ip) { ad->Release(); return false; }
        HostNameObj *ho = new (std::nothrow) HostNameObj(std::move(h), ip);
        ip->Release();
        if (!ho) { ad->Release(); return false; }
        if (!view->items.push_back(ho)) { ho->Release(); ad->Release(); return false; }
    }
    for (const tt_net::uaddr &u : i.v6) {
        char buf[INET6_ADDRSTRLEN] = {};
        const sockaddr_in6 *s6 = (const sockaddr_in6 *)&u.a;
        if (!inet_ntop(AF_INET6, &s6->sin6_addr, buf, sizeof buf)) continue;
        std::string s(buf);
        const uint8_t *b = s6->sin6_addr.s6_addr;
        if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80 && i.index) {
            char scoped[INET6_ADDRSTRLEN + 16];
            snprintf(scoped, sizeof scoped, "%s%%%u", buf, i.index);
            s = scoped;
        }
        parsed_host h;
        h.type = HOST_IPV6;
        h.raw = h.display = h.canonical = utf8_to_u16(s);
        IPInformationObj *ip = new (std::nothrow) IPInformationObj(ad, (BYTE)u.prefix);
        if (!ip) { ad->Release(); return false; }
        HostNameObj *ho = new (std::nothrow) HostNameObj(std::move(h), ip);
        ip->Release();
        if (!ho) { ad->Release(); return false; }
        if (!view->items.push_back(ho)) { ho->Release(); ad->Release(); return false; }
    }
    ad->Release();
    return true;
}

class NetworkInformationFactory final : public tt::IActivationFactory {
    struct StaticsPart final : Part<INetworkInformationStatics, NetworkInformationFactory> {
        using Part::Part;
        HRESULT WINAPI GetConnectionProfiles(IVectorView_Obj **value) override
        {
            if (!tt::com_clear(value)) return E_POINTER;
            ObjView *view = new (std::nothrow) ObjView(&vv_profile);
            if (!view) return E_OUTOFMEMORY;
            for (const adapter_snap &s : connected_snaps()) {
                auto *o = new (std::nothrow) ConnectionProfileObj(s);
                if (!o || !view->items.push_back(o)) { if (o) o->Release(); view->Release(); return E_OUTOFMEMORY; }
            }
            return publish_com(value, static_cast<IVectorView_Obj *>(view));
        }
        HRESULT WINAPI GetInternetConnectionProfile(IConnectionProfile **value) override
        {
            if (!tt::com_clear(value)) return E_POINTER;
            std::vector<adapter_snap> snaps = connected_snaps();
            if (snaps.empty()) return S_OK;
            const adapter_snap *best = &snaps[0];
            for (const adapter_snap &s : snaps) {
                if (s.connectivity & TT_NLM_INTERNET) { best = &s; break; }
            }
            return publish_com(value, static_cast<IConnectionProfile *>(new (std::nothrow) ConnectionProfileObj(*best)));
        }
        HRESULT WINAPI GetLanIdentifiers(IVectorView_Obj **value) override
        {
            if (!tt::com_clear(value)) return E_POINTER;
            return publish_com(value, static_cast<IVectorView_Obj *>(new (std::nothrow) ObjView(&vv_lanid)));
        }
        HRESULT WINAPI GetHostNames(IVectorView_Obj **value) override
        {
            if (!tt::com_clear(value)) return E_POINTER;
            ObjView *view = new (std::nothrow) ObjView(&vv_hostname);
            if (!view) return E_OUTOFMEMORY;

            std::string host = tt_fp::dns_host_name();
            if (!host.empty()) {
                parsed_host h;
                h.type = HOST_DOMAIN;
                h.raw = h.display = utf8_to_u16(host);
                h.canonical = h.raw;
                for (char16_t &c : h.canonical) c = ascii_lower(c);
                auto *ho = new (std::nothrow) HostNameObj(std::move(h));
                if (!ho || !view->items.push_back(ho)) { if (ho) ho->Release(); view->Release(); return E_OUTOFMEMORY; }

                std::string dom = tt_fp::dns_domain();
                if (!dom.empty()) {
                    parsed_host fq;
                    fq.type = HOST_DOMAIN;
                    fq.raw = fq.display = utf8_to_u16(host + "." + dom);
                    fq.canonical = fq.raw;
                    for (char16_t &c : fq.canonical) c = ascii_lower(c);
                    auto *fqo = new (std::nothrow) HostNameObj(std::move(fq));
                    if (!fqo || !view->items.push_back(fqo)) { if (fqo) fqo->Release(); view->Release(); return E_OUTOFMEMORY; }
                }
            }

            std::vector<tt_netlist_if> live = tt_netlist_connected();
            std::vector<tt_net::ifc> all = tt_net::interfaces();
            size_t before = view->items.size();
            for (const tt_net::ifc &i : all) {
                if (i.iftype == 24 || !tt_net::up(i)) continue;
                unsigned conn = 0;
                for (const tt_netlist_if &n : live) if (n.index == i.index) { conn = n.connectivity; break; }
                if (!append_if_hostnames(view, i, conn)) { view->Release(); return E_OUTOFMEMORY; }
            }
            if (view->items.size() == before) {
                /* Offline / isolated namespace with only loopback up: expose loopback addresses */
                for (const tt_net::ifc &i : all) {
                    if (i.iftype == 24 && !append_if_hostnames(view, i, 0)) { view->Release(); return E_OUTOFMEMORY; }
                }
            }
            return publish_com(value, static_cast<IVectorView_Obj *>(view));
        }
        HRESULT WINAPI GetProxyConfigurationAsync(IInspectable *uri, IAsyncOp_Obj **value) override
        {
            if (!tt::com_clear(value)) return E_POINTER;
            if (!uri || !tt_probe_com_iface(uri, 3, true)) return E_INVALIDARG;
            ProxyConfigObj *cfg = new (std::nothrow) ProxyConfigObj();
            if (!cfg) return E_OUTOFMEMORY;
            IAsyncOp_Obj *op = new (std::nothrow) CompletedAsyncObj(cfg, &IID_AsyncOp_ProxyCfg,
                                           u"Windows.Foundation.IAsyncOperation`1<Windows.Networking.Connectivity.ProxyConfiguration>");
            cfg->Release();
            return publish_com(value, op);
        }
        [[gnu::noinline]] static WINAPI HRESULT get_sorted_endpoint_pairs_body(IIterable_Obj *endpoints, IVectorView_Obj **value)
        {
            IIterator_Obj *it = nullptr;
            HRESULT hr;
            { tt::AppCall app; hr = endpoints->First(&it); }
            if (hr < 0) return hr;
            if (it && !tt_probe_com_iface(it, 9, true)) {
                tt::com_release_safe(it);
                return E_INVALIDARG;
            }
            ObjView *view = new (std::nothrow) ObjView(&vv_ep);
            if (!view) { tt::com_release_safe(it); return E_OUTOFMEMORY; }
            if (it) {
                tt::UnwindUndo undo_view(view, [](void *p) { static_cast<ObjView *>(p)->Release(); });
                hr = S_OK;
                {
                    tt::UnwindUndo undo_it(it, [](void *p) { tt::com_release_safe(static_cast<IIterator_Obj *>(p)); });
                    BYTE has = 0;
                    for (;;) {
                        { tt::AppCall app; hr = it->get_HasCurrent(&has); }
                        if (hr < 0 || !has) break;
                        IInspectable *cur = nullptr;
                        { tt::AppCall app; hr = it->get_Current(&cur); }
                        if (hr < 0) break;
                        if (cur) {
                            if (!tt_probe_com_iface(cur, 3, true)) { hr = E_INVALIDARG; break; }
                            if (view->items.size() >= UINT32_MAX || !view->items.push_back(cur)) {
                                tt::com_release_safe(cur);
                                hr = E_OUTOFMEMORY;
                                break;
                            }
                        }
                        { tt::AppCall app; hr = it->MoveNext(&has); }
                        if (hr < 0) break;
                    }
                    undo_it.end();
                }
                tt::com_release_safe(it);
                undo_view.end();
                if (hr < 0) { view->Release(); return hr; }
            }
            return publish_com(value, static_cast<IVectorView_Obj *>(view));
        }
        HRESULT WINAPI GetSortedEndpointPairs(IIterable_Obj *endpoints, uint32_t, IVectorView_Obj **value) override
        {
            if (!tt::com_clear(value)) return E_POINTER;
            if (!endpoints || !tt_probe_com_iface(endpoints, 7, true)) return E_INVALIDARG;
            return get_sorted_endpoint_pairs_body(endpoints, value);
        }
        HRESULT WINAPI add_NetworkStatusChanged(INetworkStatusChangedEventHandler *handler, EventRegistrationToken *cookie) override
        {
            if (!cookie || !wn_poke_u64(&cookie->value, 0u)) return E_POINTER;
            if (!handler || !tt_probe_com_iface(handler, 4, true)) return E_INVALIDARG;
            long apt = tt_com_apartment();
            if (apt > 0) orpc::prepare_apartment();
            tt::ComBox<INetworkStatusChangedEventHandler> box = tt::ComBox<INetworkStatusChangedEventHandler>::retain(handler);
            if (!box) return E_OUTOFMEMORY;
            decltype(cookie->value) tok = 0;
            bool added = false;
            {
                tt::SysvScopedLock l(status_lock);
                auto &sinks = status_sinks();
                if (tt::try_vec_grow(sinks, sinks.size() + 1)) {
                    tok = next_status_token++;
                    sinks.push_back({ tok, std::move(box), apt });
                    added = true;
                }
            }
            if (!added) return E_OUTOFMEMORY;
            if (!wn_poke_u64(&cookie->value, (uint64_t)tok)) {
                tt::ComBox<INetworkStatusChangedEventHandler> gone;
                {
                    tt::SysvScopedLock l(status_lock);
                    auto &v = status_sinks();
                    for (auto it = v.begin(); it != v.end(); ++it) {
                        if (it->token == tok) { gone = std::move(it->handler); v.erase(it); break; }
                    }
                }
                return E_POINTER;
            }
            pthread_once(&status_listen_once, start_status_listener);
            return S_OK;
        }
        HRESULT WINAPI remove_NetworkStatusChanged(EventRegistrationToken cookie) override
        {
            tt::ComBox<INetworkStatusChangedEventHandler> gone;
            {
                tt::ScopedLock l(status_lock);
                auto &v = status_sinks();
                for (size_t i = 0; i < v.size(); i++) {
                    if (v[i].token == cookie.value) {
                        gone = std::move(v[i].handler);
                        v.erase(v.begin() + (long)i);
                        break;
                    }
                }
            }
            return S_OK;
        }
    } statics_{ this };
    LONG refs_ = 1;
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        if (g == IID_IUnknown || g == IID_IInspectable || g == IID_IAgileObject || g == IID_IActivationFactory)
            return tt::com_publish(out, static_cast<tt::IActivationFactory *>(this), this);
        if (g == IID_INetworkInformationStatics_)
            return tt::com_publish(out, static_cast<INetworkInformationStatics *>(&statics_), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (r > 1 && !__atomic_compare_exchange_n(&refs_, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
        return (ULONG)(r > 1 ? r - 1 : 1);
    }
    HRESULT WINAPI TT_NOSP GetIids(ULONG *c, GUID **g) override
    {
        return tt_winrt_iids(c, g, { &IID_IActivationFactory, &IID_INetworkInformationStatics_ });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *n) override { return tt_winrt_factory_class_name(n); }
    HRESULT WINAPI GetTrustLevel(int *t) override { return trust(t); }
    HRESULT WINAPI ActivateInstance(IInspectable **out) override { if (!tt::com_clear(out)) return E_POINTER; return E_NOTIMPL; }
} netinfo_factory;

HRESULT get_hostname_factory(const GUID &iid, void **out) { return hostname_factory.QueryInterface(iid, out); }
HRESULT get_endpoint_pair_factory(const GUID &iid, void **out) { return endpoint_pair_factory.QueryInterface(iid, out); }
HRESULT get_netinfo_factory(const GUID &iid, void **out) { return netinfo_factory.QueryInterface(iid, out); }

/* ------------------------------------------------------------------ DLL entry points */

bool media_streaming_mode = false;

pthread_mutex_t teredo_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<uintptr_t> teredo_handles;
uintptr_t next_teredo_handle = 0x54455201u;

bool parse_raw_u16_hostname(const std::u16string &raw, parsed_host &out)
{
    if (raw.empty()) return false;
    for (char16_t c : raw) if (c < 0x21 || c == 0x7f) return false;
    if (raw.front() == '(') return parse_bluetooth(raw, out);
    bool bracket_err = false;
    if (parse_ipv6(raw, out, &bracket_err)) return true;
    if (bracket_err) return false;
    if (parse_ipv4(raw, out)) return true;
    return parse_domain(raw, out);
}

bool sockaddr_to_host_and_port(const void *sa, parsed_host &out, uint16_t *out_port)
{
    if (!sa || !tt_mem_readable(sa, sizeof(uint16_t))) return false;
    uint16_t fam = 0;
    if (!tt_peek_copy(&fam, sa, sizeof fam)) return false;
    if (fam == 2 /* AF_INET */) {
        uint8_t b[16] = {};
        if (!tt_mem_readable(sa, sizeof b) || !tt_peek_copy(b, sa, sizeof b)) return false;
        uint16_t port_be = 0;
        memcpy(&port_be, b + 2, 2);
        if (out_port) *out_port = ntohs(port_be);
        in_addr a4 = {};
        memcpy(&a4, b + 4, 4);
        char buf[INET_ADDRSTRLEN] = {};
        if (!inet_ntop(AF_INET, &a4, buf, sizeof buf)) return false;
        out.type = HOST_IPV4;
        out.raw = out.display = out.canonical = utf8_to_u16(buf);
        return true;
    }
    if (fam == 23 /* Windows AF_INET6 */ || fam == AF_INET6) {
        uint8_t b[28] = {};
        if (!tt_mem_readable(sa, sizeof b) || !tt_peek_copy(b, sa, sizeof b)) return false;
        uint16_t port_be = 0;
        memcpy(&port_be, b + 2, 2);
        if (out_port) *out_port = ntohs(port_be);
        in6_addr a6 = {};
        memcpy(&a6, b + 8, 16);
        uint32_t scope = 0;
        memcpy(&scope, b + 24, 4);
        char buf[INET6_ADDRSTRLEN] = {};
        if (!inet_ntop(AF_INET6, &a6, buf, sizeof buf)) return false;
        std::string s(buf);
        if (scope) {
            char scoped[INET6_ADDRSTRLEN + 16];
            snprintf(scoped, sizeof scoped, "%s%%%u", buf, scope);
            s = scoped;
        }
        out.type = HOST_IPV6;
        out.raw = out.display = out.canonical = utf8_to_u16(s);
        return true;
    }
    return false;
}

} // namespace

TT_WINRT_CLASS(net_hostname, u"Windows.Networking.HostName", get_hostname_factory)
TT_WINRT_CLASS(net_endpoint_pair, u"Windows.Networking.EndpointPair", get_endpoint_pair_factory)
TT_WINRT_CLASS(net_info, u"Windows.Networking.Connectivity.NetworkInformation", get_netinfo_factory)

static WINAPI HRESULT tt_SetSocketMediaStreamingMode(BOOL value)
{
    __atomic_store_n(&media_streaming_mode, value != 0, __ATOMIC_RELAXED);
    return S_OK;
}

/* windows.networking.hostname.dll C exports (6) */
static WINAPI HRESULT tt_CreateHostNameFromString(const WCHAR *name, IHostName **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    std::u16string raw;
    if (!tt_read_guest_wstr(name, raw, 512)) return E_INVALIDARG;
    parsed_host ph;
    if (!parse_raw_u16_hostname(raw, ph)) return E_INVALIDARG;
    return publish_com(out, static_cast<IHostName *>(new (std::nothrow) HostNameObj(std::move(ph))));
}

static WINAPI HRESULT tt_CreateHostNameFromSockAddr(const void *sa, IHostName **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    parsed_host ph;
    if (!sockaddr_to_host_and_port(sa, ph, nullptr)) return E_INVALIDARG;
    return publish_com(out, static_cast<IHostName *>(new (std::nothrow) HostNameObj(std::move(ph))));
}

[[gnu::noinline]] static WINAPI HRESULT create_endpoint_pair_from_sockaddrs_body(const void *local_sa, const void *remote_sa, IEndpointPair **out)
{
    IHostName *lh = nullptr, *rh = nullptr;
    std::u16string ls_u16, rs_u16;
    if (local_sa) {
        parsed_host ph;
        uint16_t port = 0;
        if (!sockaddr_to_host_and_port(local_sa, ph, &port)) return E_INVALIDARG;
        lh = new (std::nothrow) HostNameObj(std::move(ph));
        if (!lh) return E_OUTOFMEMORY;
        if (port) {
            char pbuf[16]; snprintf(pbuf, sizeof pbuf, "%u", (unsigned)port);
            ls_u16 = utf8_to_u16(pbuf);
        }
    }
    if (remote_sa) {
        parsed_host ph;
        uint16_t port = 0;
        if (!sockaddr_to_host_and_port(remote_sa, ph, &port)) {
            if (lh) lh->Release();
            return E_INVALIDARG;
        }
        rh = new (std::nothrow) HostNameObj(std::move(ph));
        if (!rh) {
            if (lh) lh->Release();
            return E_OUTOFMEMORY;
        }
        if (port) {
            char pbuf[16]; snprintf(pbuf, sizeof pbuf, "%u", (unsigned)port);
            rs_u16 = utf8_to_u16(pbuf);
        }
    }
    if (!lh && !rh) return E_INVALIDARG;
    HSTRING lhs = nullptr, rhs = nullptr;
    if (!ls_u16.empty()) u16_to_hstr(ls_u16, &lhs);
    if (!rs_u16.empty()) u16_to_hstr(rs_u16, &rhs);
    auto *lnode = tt::ComBoxNode<IHostName>::adopt(lh), *rnode = tt::ComBoxNode<IHostName>::adopt(rh);
    HRESULT hr = S_OK;
    if ((lh && !lnode) || (rh && !rnode)) {
        if (lnode) lnode->release();
        if (rnode) rnode->release();
        hr = E_OUTOFMEMORY;
    } else {
        IEndpointPair *obj = new (std::nothrow) EndpointPairObj(lnode, lhs, rnode, rhs);
        if (!obj) {
            if (lnode) lnode->release();
            if (rnode) rnode->release();
            hr = E_OUTOFMEMORY;
        } else {
            hr = tt::com_publish_owned(out, obj);
        }
    }
    if (lhs || rhs) {
        static void *del_slot_ = nullptr;
        auto del = (HRESULT (WINAPI *)(HSTRING))tt_cached_builtin(&del_slot_, "combase", "WindowsDeleteString");
        if (del) { if (lhs) del(lhs); if (rhs) del(rhs); }
    }
    return hr;
}

static WINAPI HRESULT tt_CreateEndpointPairFromSockAddrs(const void *local_sa, const void *remote_sa, IEndpointPair **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!local_sa && !remote_sa) return E_INVALIDARG;
    return create_endpoint_pair_from_sockaddrs_body(local_sa, remote_sa, out);
}

static WINAPI HRESULT tt_CreateNetworkAdapterFromGuid(const GUID *id, INetworkAdapter **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID gid{};
    if (!tt_probe_read_guid(id, &gid)) return E_INVALIDARG;
    std::vector<adapter_snap> snaps = connected_snaps();
    for (const adapter_snap &s : snaps) {
        if (!memcmp(&s.guid, &gid, sizeof(GUID)))
            return publish_com(out, static_cast<INetworkAdapter *>(new (std::nothrow) NetworkAdapterObj(s)));
    }
    adapter_snap synth;
    synth.guid = gid;
    return publish_com(out, static_cast<INetworkAdapter *>(new (std::nothrow) NetworkAdapterObj(synth)));
}

static WINAPI HRESULT tt_GetAllHostNames(IVectorView_Obj **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    INetworkInformationStatics *st = nullptr;
    HRESULT hr = netinfo_factory.QueryInterface(IID_INetworkInformationStatics_, (void **)&st);
    if (hr < 0 || !st) return hr < 0 ? hr : E_FAIL;
    hr = st->GetHostNames(out);
    st->Release();
    return hr;
}

static WINAPI HRESULT tt_GetSortedEndpointPairs(IIterable_Obj *endpoints, uint32_t options, IVectorView_Obj **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    INetworkInformationStatics *st = nullptr;
    HRESULT hr = netinfo_factory.QueryInterface(IID_INetworkInformationStatics_, (void **)&st);
    if (hr < 0 || !st) return hr < 0 ? hr : E_FAIL;
    hr = st->GetSortedEndpointPairs(endpoints, options, out);
    st->Release();
    return hr;
}

/* windows.networking.connectivity.dll C exports (5) */
static WINAPI HRESULT tt_SetHostNameMediaStreamingMode(BOOL value)
{
    return tt_SetSocketMediaStreamingMode(value);
}

static WINAPI HRESULT tt_FixDisabledComponentsForTeredo(void)
{
    return S_OK;
}

static WINAPI HRESULT tt_RefreshTeredoClientState(void)
{
    return S_OK;
}

static constexpr HRESULT HRESULT_RPC_X_NULL_REF_POINTER_ = (HRESULT)0x800706F4u;
static constexpr HRESULT HRESULT_RPC_X_ENUM_VALUE_OUT_OF_RANGE_ = (HRESULT)0x800706F5u;

static WINAPI HRESULT tt_TeredoExtAcquireTeredoConsumerHandle(DWORD consumerType, HANDLE *out_handle)
{
    if (!out_handle) return HRESULT_RPC_X_NULL_REF_POINTER_;
    if (consumerType > 2u) return HRESULT_RPC_X_ENUM_VALUE_OUT_OF_RANGE_;
    HANDLE zh = nullptr;
    if (!tt_probe_poke_copy(out_handle, &zh, sizeof zh)) return E_POINTER;
    uintptr_t h = 0;
    {
        tt::SysvScopedLock l(teredo_lock);
        if (!tt::try_vec_grow(teredo_handles, teredo_handles.size() + 1)) return E_OUTOFMEMORY;
        h = next_teredo_handle++;
        if (!h) { h = 0x54455201u; next_teredo_handle = 0x54455202u; }
        teredo_handles.push_back(h);
    }
    HANDLE pub = (HANDLE)h;
    if (!tt_probe_poke_copy(out_handle, &pub, sizeof pub)) {
        tt::SysvScopedLock l(teredo_lock);
        for (auto it = teredo_handles.begin(); it != teredo_handles.end(); ++it) {
            if (*it == h) { teredo_handles.erase(it); break; }
        }
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_TeredoExtReleaseTeredoConsumerHandle(HANDLE handle)
{
    if (!handle) return HRESULT_RPC_X_NULL_REF_POINTER_;
    tt::SysvScopedLock l(teredo_lock);
    for (auto it = teredo_handles.begin(); it != teredo_handles.end(); ++it) {
        if (*it == (uintptr_t)handle) {
            teredo_handles.erase(it);
            return S_OK;
        }
    }
    return E_INVALIDARG;
}

static WINAPI HRESULT tt_winnet_DllGetActivationFactory(HSTRING classid, tt::IActivationFactory **factory)
{
    if (!tt::com_clear(factory)) return E_POINTER;
    if (!classid) return E_INVALIDARG;
    return CLASS_E_CLASSNOTAVAILABLE_;
}

static WINAPI HRESULT tt_hostname_DllGetActivationFactory(HSTRING classid, tt::IActivationFactory **factory)
{
    if (!tt::com_clear(factory)) return E_POINTER;
    if (!classid) return E_INVALIDARG;
    std::u16string cls = hstr_to_u16(classid);
    if (cls == u"Windows.Networking.HostName")
        return hostname_factory.QueryInterface(IID_IActivationFactory, (void **)factory);
    if (cls == u"Windows.Networking.EndpointPair")
        return endpoint_pair_factory.QueryInterface(IID_IActivationFactory, (void **)factory);
    return CLASS_E_CLASSNOTAVAILABLE_;
}

static WINAPI HRESULT tt_conn_DllGetActivationFactory(HSTRING classid, tt::IActivationFactory **factory)
{
    if (!tt::com_clear(factory)) return E_POINTER;
    if (!classid) return E_INVALIDARG;
    if (hstr_to_u16(classid) == u"Windows.Networking.Connectivity.NetworkInformation")
        return netinfo_factory.QueryInterface(IID_IActivationFactory, (void **)factory);
    return CLASS_E_CLASSNOTAVAILABLE_;
}

static WINAPI HRESULT TT_NOSP tt_winrt_net_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID gclsid{}, giid{};
    if (!tt_probe_read_guid(rclsid, &gclsid) || !tt_probe_read_guid(riid, &giid))
        return E_INVALIDARG;
    return CLASS_E_CLASSNOTAVAILABLE_;
}

static WINAPI HRESULT tt_winrt_net_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_winrt_net_DllRegisterServer(void) { return S_OK; }

TT_EXPORTS("windows.networking", windows_networking,
    TT_X(SetSocketMediaStreamingMode),
    { "DllGetActivationFactory", (void *)tt_winnet_DllGetActivationFactory },
    { "DllGetClassObject", (void *)tt_winrt_net_DllGetClassObject },
    { "DllCanUnloadNow", (void *)tt_winrt_net_DllCanUnloadNow },
    { "DllRegisterServer", (void *)tt_winrt_net_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_winrt_net_DllRegisterServer })

TT_EXPORTS("windows.networking.hostname", windows_networking_hostname,
    TT_X(CreateEndpointPairFromSockAddrs),
    TT_X(CreateHostNameFromSockAddr),
    TT_X(CreateHostNameFromString),
    TT_X(CreateNetworkAdapterFromGuid),
    TT_X(GetAllHostNames),
    TT_X(GetSortedEndpointPairs),
    { "DllGetActivationFactory", (void *)tt_hostname_DllGetActivationFactory },
    { "DllGetClassObject", (void *)tt_winrt_net_DllGetClassObject },
    { "DllCanUnloadNow", (void *)tt_winrt_net_DllCanUnloadNow },
    { "DllRegisterServer", (void *)tt_winrt_net_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_winrt_net_DllRegisterServer })

TT_EXPORTS("windows.networking.connectivity", windows_networking_connectivity,
    TT_X(SetHostNameMediaStreamingMode),
    TT_X(FixDisabledComponentsForTeredo),
    TT_X(RefreshTeredoClientState),
    TT_X(TeredoExtAcquireTeredoConsumerHandle),
    TT_X(TeredoExtReleaseTeredoConsumerHandle),
    { "DllGetActivationFactory", (void *)tt_conn_DllGetActivationFactory },
    { "DllGetClassObject", (void *)tt_winrt_net_DllGetClassObject },
    { "DllCanUnloadNow", (void *)tt_winrt_net_DllCanUnloadNow },
    { "DllRegisterServer", (void *)tt_winrt_net_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_winrt_net_DllRegisterServer })
