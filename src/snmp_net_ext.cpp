/*
 * SNMP, WSD, Cluster, NDF, Query, MPR, MSPorts & Traffic Builtins (Topic 474):
 *   - snmpapi.dll : 45/45 Wine .spec (real SnmpUtil OID/Octets/AsnAny/VarBind/Mem + SnmpSvc)
 *   - wsnmp32.dll : 48/48 Wine .spec (WinSNMP startup/session/mode/OID/VBL/PDU/entity APIs)
 *   - inetmib1.dll:  4/4  Wine .spec (SnmpExtensionInit/InitEx/Query/Trap)
 *   - mgmtapi.dll :  9/9  Wine .spec (SnmpMgrOpen/Close/Request/StrToOid/OidToStr/TrapListen/GetTrap/Ctl)
 *   - wsdapi.dll  : 45/45 Wine .spec (real linked memory tree, WSDXML DOM helpers, COM WSD objects)
 *   - clusapi.dll :115/115 Wine .spec (Failover Cluster APIs, standalone ClusterStateNotInstalled)
 *   - ndfapi.dll  : 28/28 Wine .spec (Network Diagnostics Framework tracked incident handles)
 *   - query.dll   : 46/46 Wine .spec (Indexing Service / IFilter / LocateCatalogs)
 *   - mprapi.dll  :132/132 Wine .spec (Routing and Remote Access MprAdmin/MprConfig/MprInfo/RasAdmin)
 *   - msports.dll : 11/11 Wine .spec (real stateful ComDB COM port bitmask database)
 *   - traffic.dll : 21/21 Wine .spec (Traffic Control client/interface/flow/filter APIs)
 */
#include "titania.h"
#include "nt_io.h"
#include "util/ascii.h"
#include "util/guid.h"
#include "util/guid_hash.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/locked_copy.h"
#include "util/unwind_undo.h"
#include "util/unwind_lock.h"
#include "util/fiber_tls.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/box_vec.h"
#include "util/wipe.h"
#include "util/com_box.h"
#include "util/com_alloc.h"
#include "util/k32_alloc.h"
#include "util/poll_eintr.h"
#include "util/random.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/proc_table.h"
#include "util/readlink_str.h"
#include "util/stack_room.h"
#include "util/win_id.h"
#include "util/xml_esc.h"
#include "iphlpapi_shared.h"
#include "com.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/sysv_lock.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string_view>
#include <deque>
#include <list>
#include <map>
#include <memory>
#include <new>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using HRESULT = LONG;
extern int tt_dbg_vsnprintf(char *buf, size_t size, const char *fmt, const void *args);
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

#define SNMP_NOSP __attribute__((no_stack_protector))
template <class T>
[[gnu::always_inline]] static inline bool wsd_poke_ptr(T **dst, void *v)
{
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(dst), v);
}
template <class T>
[[gnu::always_inline]] static inline bool wsd_poke_u32(T *dst, uint32_t v)
{
    static_assert(sizeof(T) == 4);
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dst), v);
}
template <class T>
[[gnu::always_inline]] static inline bool wsd_poke_cptr(const T **dst, const T *v)
{
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(const_cast<T **>(dst)), const_cast<T *>(v));
}
template <class T>
[[gnu::always_inline]] static inline bool wsd_clear_cptr(const T **dst)
{
    return tt::com_clear(const_cast<T **>(dst));
}
[[gnu::always_inline]] static inline bool wsd_poke_u16(void *dst, uint16_t v)
{
    return tt_probe_poke_u16(dst, v);
}

/* ============================================================================
 * Named namespace for WSD COM interfaces & classes (NEVER anonymous namespace:
 * audit_guardrails.py Check 10 prevents GCC IPA devirtualization hazards).
 * ============================================================================ */
namespace tt_wsd {

struct GUID_WSD {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
};
static_assert(sizeof(GUID_WSD) == 16);

static bool guid_eq(const GUID_WSD *a, const GUID_WSD &b)
{
    return a && tt_mem_readable(a, sizeof(GUID_WSD)) && tt_guid_eq(a, &b);
}

static constexpr GUID_WSD IID_IUnknown_WSD =
    { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static constexpr GUID_WSD IID_IWSDXMLContext_WSD =
    { 0x75d8f3ee, 0x3e5a, 0x43b4, { 0xa1,0x5a,0xbc,0xf6,0x88,0x74,0x60,0xc0 } };
static constexpr GUID_WSD IID_IWSDAddress_WSD =
    { 0xb9574c6c, 0x12a6, 0x4f74, { 0x93,0xa1,0x33,0x18,0xff,0x60,0x57,0x59 } };
static constexpr GUID_WSD IID_IWSDTransportAddress_WSD =
    { 0x70d23498, 0x4ee6, 0x4340, { 0xa3,0xdf,0xd8,0x45,0xd2,0x23,0x54,0x67 } };
static constexpr GUID_WSD IID_IWSDUdpAddress_WSD =
    { 0x74d6124a, 0xa441, 0x4f78, { 0xa1,0xeb,0x97,0xa8,0xd1,0x99,0x68,0x93 } };
static constexpr GUID_WSD IID_IWSDMessageParameters_WSD =
    { 0x1fafe8a2, 0xe6fc, 0x4b80, { 0xb6,0xcf,0xb7,0xd4,0x5c,0x41,0x6d,0x7c } };
static constexpr GUID_WSD IID_IWSDUdpMessageParameters_WSD =
    { 0x9934149f, 0x8f0c, 0x447b, { 0xaa,0x0b,0x73,0x12,0x4b,0x0c,0xa7,0xf0 } };
static constexpr GUID_WSD IID_IWSDHttpAddress_WSD =
    { 0xd09ac7bd, 0x2a3e, 0x4b85, { 0x86,0x05,0x27,0x37,0xff,0x3e,0x4e,0xa0 } };
static constexpr GUID_WSD IID_IWSDHttpMessageParameters_WSD =
    { 0x540bd122, 0x5c83, 0x4dec, { 0xb3,0x96,0xea,0x62,0xa2,0x69,0x7f,0xdf } };
static constexpr GUID_WSD IID_IWSDiscoveryProvider_WSD =
    { 0x8ffc8e55, 0xf0eb, 0x480f, { 0x88,0xb7,0xb4,0x35,0xdd,0x28,0x1d,0x45 } };
static constexpr GUID_WSD IID_IWSDiscoveryPublisher_WSD =
    { 0xae01e1a8, 0x3ff9, 0x4148, { 0x81,0x16,0x05,0x7c,0xc6,0x16,0xfe,0x13 } };
static constexpr GUID_WSD IID_IWSDDeviceHost_WSD =
    { 0x917fe891, 0x3d13, 0x4138, { 0x98,0x09,0x93,0x4c,0x8a,0xbe,0xb1,0x2c } };
static constexpr GUID_WSD IID_IWSDDeviceProxy_WSD =
    { 0xeee0c031, 0xc578, 0x4c0e, { 0x9a,0x3b,0x97,0x3c,0x35,0xf4,0x09,0xdb } };
static constexpr GUID_WSD IID_IWSDAttachment_WSD =
    { 0x5d55a616, 0x9df8, 0x4b09, { 0xb1,0x56,0x9b,0xa3,0x51,0xa4,0x8b,0x76 } };
static constexpr GUID_WSD IID_IWSDOutboundAttachment_WSD =
    { 0xaa302f8d, 0x5a22, 0x4ba5, { 0xb3,0x92,0xaa,0x84,0x86,0xf4,0xc1,0x5d } };
static constexpr GUID_WSD IID_IWSDHttpTransport_WSD =
    { 0xa9095b30, 0xa87c, 0x4f2d, { 0xa4,0xc0,0xf1,0xd0,0xee,0x88,0x2b,0xf4 } };
static constexpr GUID_WSD IID_IWSDUdpTransport_WSD =
    { 0xa9095b31, 0xa87c, 0x4f2d, { 0xa4,0xc0,0xf1,0xd0,0xee,0x88,0x2b,0xf4 } };
static constexpr GUID_WSD IID_IWSDMetadataAgent_WSD =
    { 0xb1b4b2a9, 0x6280, 0x475e, { 0x9b,0x28,0x87,0x4c,0x6a,0x4f,0x2e,0x15 } };

constexpr HRESULT HR_OK_          = 0;
constexpr HRESULT HR_FALSE_       = 1;
constexpr HRESULT HR_E_NOINTF_    = (HRESULT)0x80004002u;
constexpr HRESULT HR_E_POINTER_   = (HRESULT)0x80004003u;
constexpr HRESULT HR_E_FAIL_      = (HRESULT)0x80004005u;
constexpr HRESULT HR_E_INVALIDARG_= (HRESULT)0x80070057u;
constexpr HRESULT HR_E_OUTOFMEM_  = (HRESULT)0x8007000Eu;
constexpr HRESULT HR_E_NOTIMPL_   = (HRESULT)0x80004001u;

struct WSDXML_NAMESPACE_T;
struct WSDXML_NAME_T;
struct WSDXML_ATTRIBUTE_T;
struct WSDXML_PREFIX_MAPPING_T;
struct WSDXML_ELEMENT_T;

struct WSDXML_NAMESPACE_T {
    const WCHAR *Uri;
    const WCHAR *PreferredPrefix;
    WSDXML_NAME_T *Names;
    WORD NamesCount;
    WORD Encoding;
};

struct WSDXML_NAME_T {
    WSDXML_NAMESPACE_T *Space;
    WCHAR *LocalName;
};

struct WSDXML_PREFIX_MAPPING_T {
    DWORD Refs;
    WSDXML_PREFIX_MAPPING_T *Next;
    WSDXML_NAMESPACE_T *Space;
    WCHAR *Prefix;
};

struct WSDXML_ATTRIBUTE_T {
    WSDXML_ELEMENT_T *Element;
    WSDXML_ATTRIBUTE_T *Next;
    WSDXML_NAME_T *Name;
    WCHAR *Value;
};

struct WSDXML_NODE_T {
    int32_t Type; /* 0 = ElementType, 1 = TextType */
    WSDXML_ELEMENT_T *Parent;
    WSDXML_NODE_T *Next;
};

struct WSDXML_ELEMENT_T {
    WSDXML_NODE_T Node;
    WSDXML_NAME_T *Name;
    WSDXML_ATTRIBUTE_T *FirstAttribute;
    WSDXML_NODE_T *FirstChild;
    WSDXML_PREFIX_MAPPING_T *PrefixMappings;
};

struct WSDXML_TEXT_T {
    WSDXML_NODE_T Node;
    WCHAR *Text;
};

struct WSDUdpRetransmitParams_T {
    ULONG ulSendDelay;
    ULONG ulRepeat;
    ULONG ulRepeatMinDelay;
    ULONG ulRepeatMaxDelay;
    ULONG ulRepeatUpperDelay;
};

static void *wsd_linked_alloc(void *parent, size_t cb);
static void  wsd_linked_free(void *ptr);

struct IWSDUnknown {
    virtual HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) = 0;
    virtual ULONG   WINAPI AddRef() = 0;
    virtual ULONG   WINAPI Release() = 0;
protected:
    ~IWSDUnknown() = default;
};

struct IWSDXMLContextObj : public IWSDUnknown {
    virtual HRESULT WINAPI AddNamespace(const WCHAR *uri, const WCHAR *prefix, WSDXML_NAMESPACE_T **ppNs) = 0;
    virtual HRESULT WINAPI AddNameToNamespace(const WCHAR *uri, const WCHAR *name, WSDXML_NAME_T **ppName) = 0;
    virtual HRESULT WINAPI SetNamespaces(const WSDXML_NAMESPACE_T *const *pNs, WORD count, BYTE layer) = 0;
    virtual HRESULT WINAPI SetTypes(const void *const *pTypes, DWORD count, BYTE layer) = 0;
};

struct IWSDUdpAddressObj : public IWSDUnknown {
    virtual HRESULT WINAPI Serialize(WCHAR *buf, DWORD cch, BOOL fSafe) = 0;
    virtual HRESULT WINAPI Deserialize(const WCHAR *buf) = 0;
    virtual HRESULT WINAPI GetPort(WORD *pwPort) = 0;
    virtual HRESULT WINAPI SetPort(WORD wPort) = 0;
    virtual HRESULT WINAPI GetTransportAddress(const WCHAR **ppszAddr) = 0;
    virtual HRESULT WINAPI GetTransportAddressEx(BOOL fSafe, const WCHAR **ppszAddr) = 0;
    virtual HRESULT WINAPI SetTransportAddress(const WCHAR *pszAddr) = 0;
    virtual HRESULT WINAPI SetSockaddr(const void *pSockAddr) = 0;
    virtual HRESULT WINAPI GetSockaddr(void *pSockAddr) = 0;
    virtual HRESULT WINAPI SetExclusive(BOOL fExclusive) = 0;
    virtual HRESULT WINAPI GetExclusive() = 0;
    virtual HRESULT WINAPI SetMessageType(DWORD msgType) = 0;
    virtual HRESULT WINAPI GetMessageType(DWORD *pMsgType) = 0;
    virtual HRESULT WINAPI SetTTL(DWORD dwTTL) = 0;
    virtual HRESULT WINAPI GetTTL(DWORD *pdwTTL) = 0;
    virtual HRESULT WINAPI SetAlias(const GUID_WSD *pAlias) = 0;
    virtual HRESULT WINAPI GetAlias(GUID_WSD *pAlias) = 0;
};

struct IWSDUdpMessageParametersObj : public IWSDUnknown {
    virtual HRESULT WINAPI GetLocalAddress(IWSDUdpAddressObj **ppAddr) = 0;
    virtual HRESULT WINAPI SetLocalAddress(IWSDUdpAddressObj *pAddr) = 0;
    virtual HRESULT WINAPI GetRemoteAddress(IWSDUdpAddressObj **ppAddr) = 0;
    virtual HRESULT WINAPI SetRemoteAddress(IWSDUdpAddressObj *pAddr) = 0;
    virtual HRESULT WINAPI GetLowerParameters(IWSDUdpMessageParametersObj **ppLower) = 0;
    virtual HRESULT WINAPI SetRetransmitParams(const WSDUdpRetransmitParams_T *pParams) = 0;
    virtual HRESULT WINAPI GetRetransmitParams(WSDUdpRetransmitParams_T *pParams) = 0;
};

struct IWSDHttpAddressObj : public IWSDUnknown {
    virtual HRESULT WINAPI Serialize(WCHAR *buf, DWORD cch, BOOL fSafe) = 0;
    virtual HRESULT WINAPI Deserialize(const WCHAR *buf) = 0;
    virtual HRESULT WINAPI GetPort(WORD *pwPort) = 0;
    virtual HRESULT WINAPI SetPort(WORD wPort) = 0;
    virtual HRESULT WINAPI GetTransportAddress(const WCHAR **ppszAddr) = 0;
    virtual HRESULT WINAPI GetTransportAddressEx(BOOL fSafe, const WCHAR **ppszAddr) = 0;
    virtual HRESULT WINAPI SetTransportAddress(const WCHAR *pszAddr) = 0;
    virtual HRESULT WINAPI GetSecure() = 0;
    virtual HRESULT WINAPI SetSecure(BOOL fSecure) = 0;
    virtual HRESULT WINAPI GetPath(const WCHAR **ppszPath) = 0;
    virtual HRESULT WINAPI SetPath(const WCHAR *pszPath) = 0;
};

struct IWSDHttpMessageParametersObj : public IWSDUnknown {
    virtual HRESULT WINAPI GetLocalAddress(IWSDUnknown **ppAddr) = 0;
    virtual HRESULT WINAPI SetLocalAddress(IWSDUnknown *pAddr) = 0;
    virtual HRESULT WINAPI GetRemoteAddress(IWSDUnknown **ppAddr) = 0;
    virtual HRESULT WINAPI SetRemoteAddress(IWSDUnknown *pAddr) = 0;
    virtual HRESULT WINAPI GetLowerParameters(IWSDUnknown **ppLower) = 0;
    virtual HRESULT WINAPI SetInboundHttpHeaders(const WCHAR *pszHeaders) = 0;
    virtual HRESULT WINAPI GetInboundHttpHeaders(const WCHAR **ppszHeaders) = 0;
    virtual HRESULT WINAPI SetOutboundHttpHeaders(const WCHAR *pszHeaders) = 0;
    virtual HRESULT WINAPI GetOutboundHttpHeaders(const WCHAR **ppszHeaders) = 0;
    virtual HRESULT WINAPI SetID(const WCHAR *pszId) = 0;
    virtual HRESULT WINAPI GetID(const WCHAR **ppszId) = 0;
    virtual HRESULT WINAPI SetContext(IWSDUnknown *pContext) = 0;
    virtual HRESULT WINAPI GetContext(IWSDUnknown **ppContext) = 0;
    virtual HRESULT WINAPI Clear() = 0;
};

struct IWSDiscoveryProviderObj : public IWSDUnknown {
    virtual HRESULT WINAPI SetAddressFamily(DWORD dwAf) = 0;
    virtual HRESULT WINAPI Attach(void *pSink) = 0;
    virtual HRESULT WINAPI Detach() = 0;
    virtual HRESULT WINAPI SearchById(const WCHAR *id, const WCHAR *tag) = 0;
    virtual HRESULT WINAPI SearchByAddress(const WCHAR *addr, const WCHAR *tag) = 0;
    virtual HRESULT WINAPI SearchByType(const void *types, const void *scopes, const WCHAR *matchBy, const WCHAR *tag) = 0;
    virtual HRESULT WINAPI GetXMLContext(IWSDXMLContextObj **ppCtx) = 0;
};

struct IWSDiscoveryPublisherObj : public IWSDUnknown {
    virtual HRESULT WINAPI SetAddressFamily(DWORD dwAf) = 0;
    virtual HRESULT WINAPI RegisterNotificationSink(void *pSink) = 0;
    virtual HRESULT WINAPI UnRegisterNotificationSink(void *pSink) = 0;
    virtual HRESULT WINAPI Publish(const WCHAR *id, uint64_t ver, uint64_t inst, uint64_t msg, const WCHAR *sess,
                                   const void *types, const void *scopes, const void *xaddrs) = 0;
    virtual HRESULT WINAPI UnPublish(const WCHAR *id, uint64_t inst, uint64_t msg, const WCHAR *sess, const void *any) = 0;
    virtual HRESULT WINAPI MatchProbe(const void *probe, void *params, const WCHAR *id, uint64_t ver, uint64_t inst,
                                      uint64_t msg, const WCHAR *sess, const void *types, const void *scopes, const void *xaddrs) = 0;
    virtual HRESULT WINAPI MatchResolve(const void *res, void *params, const WCHAR *id, uint64_t ver, uint64_t inst,
                                        uint64_t msg, const WCHAR *sess, const void *types, const void *scopes, const void *xaddrs) = 0;
    virtual HRESULT WINAPI PublishEx(const WCHAR *id, uint64_t ver, uint64_t inst, uint64_t msg, const WCHAR *sess,
                                     const void *types, const void *scopes, const void *xaddrs,
                                     const void *hAny, const void *rpAny, const void *pAny, const void *epAny, const void *any) = 0;
    virtual HRESULT WINAPI MatchProbeEx(const void *probe, void *params, const WCHAR *id, uint64_t ver, uint64_t inst,
                                        uint64_t msg, const WCHAR *sess, const void *types, const void *scopes, const void *xaddrs,
                                        const void *hAny, const void *rpAny, const void *pAny, const void *epAny, const void *any) = 0;
    virtual HRESULT WINAPI MatchResolveEx(const void *res, void *params, const WCHAR *id, uint64_t ver, uint64_t inst,
                                          uint64_t msg, const WCHAR *sess, const void *types, const void *scopes, const void *xaddrs,
                                          const void *hAny, const void *rpAny, const void *pAny, const void *epAny, const void *any) = 0;
    virtual HRESULT WINAPI RegisterScopeMatchingRule(void *rule) = 0;
    virtual HRESULT WINAPI UnRegisterScopeMatchingRule(void *rule) = 0;
    virtual HRESULT WINAPI GetXMLContext(IWSDXMLContextObj **ppCtx) = 0;
};

struct IWSDDeviceHostObj : public IWSDUnknown {
    virtual HRESULT WINAPI Init(const WCHAR *pszLocalId, IWSDXMLContextObj *pContext,
                                IWSDUnknown **ppHostAddresses, DWORD dwHostAddressCount) = 0;
    virtual HRESULT WINAPI Start(ULONGLONG ullInstanceId, const void *pScopeList, void *pNotificationSink) = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI Terminate() = 0;
    virtual HRESULT WINAPI RegisterPortType(const void *pPortType) = 0;
    virtual HRESULT WINAPI SetMetadata(const void *pThisModelMetadata, const void *pThisDeviceMetadata,
                                       const void *pHostMetadata, const void *pCustomMetadata) = 0;
    virtual HRESULT WINAPI RegisterService(const WCHAR *pszServiceId, IWSDUnknown *pService) = 0;
    virtual HRESULT WINAPI RetireService(const WCHAR *pszServiceId) = 0;
    virtual HRESULT WINAPI AddDynamicService(const WCHAR *pszServiceId, const WCHAR *pszEndpointAddress,
                                             const void *pPortType, const WSDXML_NAME_T *pPortName,
                                             const void *pAny, IWSDUnknown *pService) = 0;
    virtual HRESULT WINAPI RemoveDynamicService(const WCHAR *pszServiceId) = 0;
    virtual HRESULT WINAPI SetServiceDiscoverable(const WCHAR *pszServiceId, BOOL fDiscoverable) = 0;
    virtual HRESULT WINAPI SignalEvent(const WCHAR *pszServiceId, const void *pBody, const void *pOperation) = 0;
    virtual HRESULT WINAPI SignalEventRaw(const WCHAR *pszServiceId, const BYTE *pBody, ULONG cbBody, const void *pOperation) = 0;
    virtual HRESULT WINAPI GetService(const WCHAR *pszServiceId, IWSDUnknown **ppService) = 0;
    virtual HRESULT WINAPI SetPostRegisterCallback(void *pCb) = 0;
};

struct IWSDDeviceProxyObj : public IWSDUnknown {
    virtual HRESULT WINAPI Init(const WCHAR *pszDeviceId, IWSDUnknown *pDeviceAddress, const WCHAR *pszLocalId,
                                IWSDXMLContextObj *pContext, IWSDDeviceProxyObj *pSponsor) = 0;
    virtual HRESULT WINAPI BeginGetMetadata(void **ppResult) = 0;
    virtual HRESULT WINAPI EndGetMetadata(void *pResult) = 0;
    virtual HRESULT WINAPI GetHostMetadata(const void **ppHostMetadata) = 0;
    virtual HRESULT WINAPI GetThisModelMetadata(const void **ppManufacturerMetadata) = 0;
    virtual HRESULT WINAPI GetThisDeviceMetadata(const void **ppThisDeviceMetadata) = 0;
    virtual HRESULT WINAPI GetAllMetadata(const void **ppMetadata) = 0;
    virtual HRESULT WINAPI GetServiceProxyById(const WCHAR *pszServiceId, void **ppServiceProxy) = 0;
    virtual HRESULT WINAPI GetServiceProxyByType(const WSDXML_NAME_T *pType, void **ppServiceProxy) = 0;
    virtual HRESULT WINAPI GetEndpointProxy(void **ppProxy) = 0;
};

struct IWSDOutboundAttachmentObj : public IWSDUnknown {
    virtual HRESULT WINAPI Write(const BYTE *pBuffer, DWORD dwBytesToWrite, DWORD *pdwNumberOfBytesWritten) = 0;
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI Abort() = 0;
};

struct IWSDHttpTransportObj : public IWSDUnknown {
    virtual HRESULT WINAPI GetAddress(IWSDUnknown **ppAddress) = 0;
    virtual HRESULT WINAPI SetAddress(IWSDUnknown *pAddress) = 0;
    virtual HRESULT WINAPI Stop() = 0;
};

struct IWSDUdpTransportObj : public IWSDUnknown {
    virtual HRESULT WINAPI GetAddress(IWSDUnknown **ppAddress) = 0;
    virtual HRESULT WINAPI SetAddress(IWSDUnknown *pAddress) = 0;
    virtual HRESULT WINAPI Bind(IWSDUnknown *pAddress) = 0;
    virtual HRESULT WINAPI SendMessage(const BYTE *pData, DWORD cbData, IWSDUnknown *pRemoteAddr) = 0;
    virtual HRESULT WINAPI Stop() = 0;
};

struct IWSDMetadataAgentObj : public IWSDUnknown {
    virtual HRESULT WINAPI GetXMLContext(IWSDXMLContextObj **ppCtx) = 0;
};

struct WSD_SOAP_FAULT_SUBCODE_T {
    WSDXML_NAME_T *Value;
    WSD_SOAP_FAULT_SUBCODE_T *Subcode;
};
struct WSD_SOAP_FAULT_CODE_T {
    WSDXML_NAME_T *Value;
    WSD_SOAP_FAULT_SUBCODE_T *Subcode;
};
struct WSD_LOCALIZED_STRING_T {
    const WCHAR *lang;
    const WCHAR *String;
};
struct WSD_LOCALIZED_STRING_LIST_T {
    WSD_LOCALIZED_STRING_LIST_T *Next;
    WSD_LOCALIZED_STRING_T *Element;
};
struct WSD_SOAP_FAULT_REASON_T {
    WSD_LOCALIZED_STRING_LIST_T *Text;
};
struct WSD_SOAP_FAULT_T {
    WSD_SOAP_FAULT_CODE_T *Code;
    WSD_SOAP_FAULT_REASON_T *Reason;
    const WCHAR *Node;
    const WCHAR *Role;
    WSDXML_ELEMENT_T *Detail;
};

static bool read_wstr_wsd(const WCHAR *p, std::u16string &out, size_t maxc = SIZE_MAX)
{
    return tt_read_guest_wstr(p, out, maxc, /*allow_null=*/true);
}

static bool com_ptr_readable(const void *p)
{
    return tt_probe_com_iface(p, 3, true);
}

class WsdXmlContextImpl final : public IWSDXMLContextObj {
    struct NsRec {
        std::u16string uri;
        std::u16string prefix;
        WORD encoding = 0;
    };
    std::atomic<ULONG> refs_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<NsRec> ns_list_;
    WORD next_enc_ = 1;

    static WSDXML_NAMESPACE_T *alloc_linked_ns(void *parent, const NsRec &rec) {
        auto *ns = (WSDXML_NAMESPACE_T *)wsd_linked_alloc(parent, sizeof(WSDXML_NAMESPACE_T));
        if (!ns) return nullptr;
        void *str_parent = parent ? parent : (void *)ns;
        auto *u_copy = (WCHAR *)wsd_linked_alloc(str_parent, (rec.uri.size() + 1) * sizeof(WCHAR));
        if (!u_copy) {
            if (!parent) wsd_linked_free(ns);
            return nullptr;
        }
        if (!rec.uri.empty()) memcpy(u_copy, rec.uri.data(), rec.uri.size() * sizeof(WCHAR));
        u_copy[rec.uri.size()] = 0;
        ns->Uri = u_copy;
        if (!rec.prefix.empty()) {
            auto *p_copy = (WCHAR *)wsd_linked_alloc(str_parent, (rec.prefix.size() + 1) * sizeof(WCHAR));
            if (p_copy) {
                memcpy(p_copy, rec.prefix.data(), rec.prefix.size() * sizeof(WCHAR));
                p_copy[rec.prefix.size()] = 0;
                ns->PreferredPrefix = p_copy;
            }
        }
        ns->Encoding = rec.encoding;
        return ns;
    }

    bool prefix_in_use_locked(const std::u16string &p, const std::u16string *skip_uri = nullptr) const {
        for (const auto &r : ns_list_) {
            if (skip_uri && r.uri == *skip_uri) continue;
            if (r.prefix == p) return true;
        }
        return false;
    }

    std::u16string alloc_un_prefix_locked() const {
        for (unsigned n = 0; ; n++) {
            char buf[24];
            snprintf(buf, sizeof buf, "un%u", n);
            std::u16string cand;
            for (const char *q = buf; *q; q++) cand.push_back((char16_t)(unsigned char)*q);
            if (!prefix_in_use_locked(cand)) return cand;
        }
    }

    bool find_or_insert_ns_locked(const std::u16string &u, const std::u16string &pref, bool rename_if_exists, NsRec &out) {
        for (auto &r : ns_list_) {
            if (r.uri == u) {
                if (rename_if_exists && !pref.empty() && r.prefix != pref && !prefix_in_use_locked(pref, &u)) {
                    if (!tt::try_str_reserve(r.prefix, pref.size())) return false;
                    r.prefix = pref;
                }
                if (!tt::try_str_reserve(out.uri, r.uri.size()) || !tt::try_str_reserve(out.prefix, r.prefix.size()))
                    return false;
                out.uri = r.uri;
                out.prefix = r.prefix;
                out.encoding = r.encoding;
                return true;
            }
        }
        std::u16string final_pref;
        if (!pref.empty() && !prefix_in_use_locked(pref)) {
            if (!tt::try_str_reserve(final_pref, pref.size())) return false;
            final_pref = pref;
        } else {
            final_pref = alloc_un_prefix_locked();
        }
        std::u16string u_rec, u_out, p_out;
        if (!tt::try_str_reserve(u_rec, u.size()) || !tt::try_str_reserve(u_out, u.size()) ||
            !tt::try_str_reserve(p_out, final_pref.size()) ||
            !tt::try_vec_grow(ns_list_, ns_list_.size() + 1u))
            return false;
        u_rec = u; u_out = u; p_out = final_pref;
        WORD enc = next_enc_++;
        ns_list_.push_back(NsRec{ std::move(u_rec), std::move(final_pref), enc });
        out.uri = std::move(u_out);
        out.prefix = std::move(p_out);
        out.encoding = enc;
        return true;
    }
public:
    ~WsdXmlContextImpl() = default;
    HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) override {
        if (!ppv || !tt::com_clear(ppv)) return HR_E_POINTER_;
        if (guid_eq(riid, IID_IUnknown_WSD) || guid_eq(riid, IID_IWSDXMLContext_WSD))
            return tt::com_publish(ppv, static_cast<IWSDXMLContextObj *>(this), this);
        return HR_E_NOINTF_;
    }
    ULONG WINAPI AddRef() override { return refs_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_DELETE_THIS();
        return r;
    }
    HRESULT WINAPI AddNamespace(const WCHAR *uri, const WCHAR *prefix, WSDXML_NAMESPACE_T **ppNs) override {
        std::u16string u, pref;
        if (!uri || !prefix || !read_wstr_wsd(uri, u) || u.empty() || !read_wstr_wsd(prefix, pref) || pref.empty())
            return HR_E_INVALIDARG_;
        if (ppNs && !tt::com_clear(ppNs)) return HR_E_POINTER_;
        NsRec rec;
        {
            tt::SysvScopedLock lk(mu_);
            if (!find_or_insert_ns_locked(u, pref, true, rec)) return HR_E_OUTOFMEM_;
        }
        if (ppNs) {
            WSDXML_NAMESPACE_T *ns = alloc_linked_ns(nullptr, rec);
            if (!ns) return HR_E_OUTOFMEM_;
            if (!wsd_poke_ptr(ppNs, ns)) {
                wsd_linked_free(ns);
                return HR_E_POINTER_;
            }
        }
        return HR_OK_;
    }
    HRESULT WINAPI AddNameToNamespace(const WCHAR *uri, const WCHAR *name, WSDXML_NAME_T **ppName) override {
        std::u16string u, nm;
        if (!uri || !name || !read_wstr_wsd(uri, u) || !read_wstr_wsd(name, nm) || u.empty() || nm.empty())
            return HR_E_INVALIDARG_;
        if (ppName && !tt::com_clear(ppName)) return HR_E_POINTER_;
        NsRec rec;
        {
            tt::SysvScopedLock lk(mu_);
            if (!find_or_insert_ns_locked(u, {}, false, rec)) return HR_E_OUTOFMEM_;
        }
        if (!ppName) return HR_OK_;
        auto *out = (WSDXML_NAME_T *)wsd_linked_alloc(nullptr, sizeof(WSDXML_NAME_T));
        if (!out) return HR_E_OUTOFMEM_;
        WSDXML_NAMESPACE_T *ns = alloc_linked_ns(out, rec);
        auto *nc = (WCHAR *)wsd_linked_alloc(out, (nm.size() + 1) * sizeof(WCHAR));
        if (!ns || !nc) { wsd_linked_free(out); return HR_E_OUTOFMEM_; }
        memcpy(nc, nm.data(), nm.size() * sizeof(WCHAR)); nc[nm.size()] = 0;
        out->Space = ns;
        out->LocalName = nc;
        if (!wsd_poke_ptr(ppName, out)) {
            wsd_linked_free(out);
            return HR_E_POINTER_;
        }
        return HR_OK_;
    }
    HRESULT WINAPI SetNamespaces(const WSDXML_NAMESPACE_T *const *pNs, WORD count, BYTE layer) override {
        (void)pNs; (void)count; (void)layer;
        return HR_OK_;
    }
    HRESULT WINAPI SetTypes(const void *const *pTypes, DWORD count, BYTE layer) override {
        (void)pTypes; (void)count; (void)layer;
        return HR_OK_;
    }
};

class WsdUdpAddressImpl final : public IWSDUdpAddressObj {
    std::atomic<ULONG> refs_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string addr_;
    WORD port_ = 0;
    BOOL exclusive_ = FALSE;
    DWORD msg_type_ = 0; /* ONE_WAY */
    DWORD ttl_ = 1;
    GUID_WSD alias_{};
    BYTE sockaddr_[128]{};
    bool has_sockaddr_ = false;
public:
    HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) override {
        if (!ppv || !tt::com_clear(ppv)) return HR_E_POINTER_;
        if (guid_eq(riid, IID_IUnknown_WSD) || guid_eq(riid, IID_IWSDAddress_WSD) ||
            guid_eq(riid, IID_IWSDTransportAddress_WSD) || guid_eq(riid, IID_IWSDUdpAddress_WSD))
            return tt::com_publish(ppv, static_cast<IWSDUdpAddressObj *>(this), this);
        return HR_E_NOINTF_;
    }
    ULONG WINAPI AddRef() override { return refs_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_DELETE_THIS();
        return r;
    }
    HRESULT WINAPI Serialize(WCHAR *buf, DWORD cch, BOOL fSafe) override {
        (void)fSafe;
        if (!buf) return HR_E_POINTER_;
        std::u16string copy;
        {
            tt::SysvScopedLock lk(mu_);
            copy = addr_;
        }
        size_t need = copy.size() + 1;
        if (cch < need) return (HRESULT)0x8007007Au; /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
        size_t bytes = 0;
        if (!tt::checked_mul(need, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes)) return HR_E_INVALIDARG_;
        if (!copy.empty() && !tt_poke_copy(buf, copy.data(), copy.size() * sizeof(WCHAR))) return HR_E_INVALIDARG_;
        if (!wsd_poke_u16(&buf[copy.size()], 0u)) return HR_E_INVALIDARG_;
        return HR_OK_;
    }
    HRESULT WINAPI Deserialize(const WCHAR *buf) override {
        std::u16string s;
        if (!buf || !read_wstr_wsd(buf, s)) return HR_E_INVALIDARG_;
        tt::SysvScopedLock lk(mu_);
        addr_ = std::move(s);
        return HR_OK_;
    }
    HRESULT WINAPI GetPort(WORD *pwPort) override {
        if (!pwPort || !tt_mem_writable(pwPort, sizeof(*pwPort))) return HR_E_POINTER_;
        WORD p;
        {
            tt::ScopedLock lk(mu_);
            p = port_;
        }
        return wsd_poke_u16(pwPort, p) ? HR_OK_ : HR_E_POINTER_;
    }
    HRESULT WINAPI SetPort(WORD wPort) override {
        tt::ScopedLock lk(mu_);
        port_ = wPort;
        return HR_OK_;
    }
    HRESULT WINAPI GetTransportAddress(const WCHAR **ppszAddr) override {
        return GetTransportAddressEx(FALSE, ppszAddr);
    }
    HRESULT WINAPI GetTransportAddressEx(BOOL fSafe, const WCHAR **ppszAddr) override {
        (void)fSafe;
        if (!ppszAddr || !tt_mem_writable(ppszAddr, sizeof(*ppszAddr))) return HR_E_POINTER_;
        const WCHAR *ptr;
        {
            tt::ScopedLock lk(mu_);
            ptr = addr_.empty() ? nullptr : (const WCHAR *)addr_.c_str();
        }
        return wsd_poke_cptr(ppszAddr, ptr) ? HR_OK_ : HR_E_POINTER_;
    }
    HRESULT WINAPI SetTransportAddress(const WCHAR *pszAddr) override {
        std::u16string s;
        if (!pszAddr || !read_wstr_wsd(pszAddr, s)) return HR_E_INVALIDARG_;
        if (s.empty()) return (HRESULT)0x80072AF9u /* WSAHOST_NOT_FOUND */;
        std::string a;
        a.reserve(s.size());
        for (char16_t ch : s) {
            if (ch < 0x21 || ch > 0x7E) return (HRESULT)0x80072AF9u;
            a.push_back((char)ch);
        }
        BYTE sa[128] = {};
        bool got_sa = false;
        if (a.front() == '[') {
            size_t rb = a.find(']');
            if (rb == std::string::npos || rb <= 1) return (HRESULT)0x80072AF9u;
            std::string host = a.substr(1, rb - 1);
            if (rb + 1 < a.size()) {
                if (a[rb + 1] != ':' || rb + 2 >= a.size()) return (HRESULT)0x80072AF9u;
                unsigned long port = 0;
                for (size_t k = rb + 2; k < a.size(); k++) {
                    if (a[k] < '0' || a[k] > '9') return (HRESULT)0x80072AF9u;
                    port = port * 10 + (unsigned long)(a[k] - '0');
                    if (port > 65535u) return (HRESULT)0x80072AF9u;
                }
            }
            unsigned char v6[16] = {};
            if (inet_pton(AF_INET6, host.c_str(), v6) != 1) return (HRESULT)0x80072AF9u;
            WORD fam = 23 /* Win AF_INET6 */;
            memcpy(sa, &fam, 2);
            memcpy(sa + 8, v6, 16);
            got_sa = true;
        } else {
            unsigned char v4[4] = {}, v6[16] = {};
            if (inet_pton(AF_INET, a.c_str(), v4) == 1) {
                WORD fam = 2 /* Win AF_INET */;
                memcpy(sa, &fam, 2);
                memcpy(sa + 4, v4, 4);
                got_sa = true;
            } else if (inet_pton(AF_INET6, a.c_str(), v6) == 1) {
                WORD fam = 23 /* Win AF_INET6 */;
                memcpy(sa, &fam, 2);
                memcpy(sa + 8, v6, 16);
                got_sa = true;
            } else {
                return (HRESULT)0x80072AF9u /* WSAHOST_NOT_FOUND */;
            }
        }
        tt::SysvScopedLock lk(mu_);
        addr_ = std::move(s);
        if (got_sa) { memcpy(sockaddr_, sa, sizeof(sockaddr_)); has_sockaddr_ = true; }
        return HR_OK_;
    }
    HRESULT WINAPI SetSockaddr(const void *pSockAddr) override {
        if (!pSockAddr || !tt_mem_readable(pSockAddr, sizeof(sockaddr_))) return HR_E_INVALIDARG_;
        BYTE tmp[128] = {};
        memcpy(tmp, pSockAddr, sizeof(tmp));
        WORD fam = 0, nport = 0;
        memcpy(&fam, tmp, 2);
        memcpy(&nport, tmp + 2, 2);
        WORD hport = ntohs(nport);
        char ip[128] = {};
        std::string fmt;
        if (fam == 2 /* Win AF_INET */ && inet_ntop(AF_INET, tmp + 4, ip, sizeof(ip))) {
            fmt = ip;
            if (hport) fmt += ":" + std::to_string(hport);
        } else if (fam == 23 /* Win AF_INET6 */ && inet_ntop(AF_INET6, tmp + 8, ip, sizeof(ip))) {
            if (hport) fmt = std::string("[") + ip + "]:" + std::to_string(hport);
            else fmt = ip;
        }
        std::u16string wfmt;
        for (char ch : fmt) wfmt.push_back((char16_t)(unsigned char)ch);
        tt::SysvScopedLock lk(mu_);
        memcpy(sockaddr_, tmp, sizeof(sockaddr_));
        has_sockaddr_ = true;
        if (!wfmt.empty()) addr_ = std::move(wfmt);
        return HR_OK_;
    }
    HRESULT WINAPI GetSockaddr(void *pSockAddr) override {
        if (!pSockAddr || !tt_mem_writable(pSockAddr, sizeof(sockaddr_))) return HR_E_POINTER_;
        BYTE tmp[128];
        {
            tt::SysvScopedLock lk(mu_);
            if (!has_sockaddr_) return HR_E_FAIL_;
            memcpy(tmp, sockaddr_, sizeof(sockaddr_));
        }
        return tt_poke_copy(pSockAddr, tmp, sizeof(tmp)) ? HR_OK_ : HR_E_POINTER_;
    }
    HRESULT WINAPI SetExclusive(BOOL fExclusive) override {
        tt::ScopedLock lk(mu_);
        exclusive_ = fExclusive ? TRUE : FALSE;
        return HR_OK_;
    }
    HRESULT WINAPI GetExclusive() override {
        tt::ScopedLock lk(mu_);
        return exclusive_ ? HR_OK_ : HR_FALSE_;
    }
    HRESULT WINAPI SetMessageType(DWORD msgType) override {
        tt::ScopedLock lk(mu_);
        msg_type_ = msgType;
        return HR_OK_;
    }
    HRESULT WINAPI GetMessageType(DWORD *pMsgType) override {
        if (!pMsgType || !tt_mem_writable(pMsgType, sizeof(*pMsgType))) return HR_E_POINTER_;
        return tt::com_poke_u32_ms(pMsgType, tt::locked_copy(mu_, msg_type_)) ? HR_OK_ : HR_E_POINTER_;
    }
    HRESULT WINAPI SetTTL(DWORD dwTTL) override {
        tt::ScopedLock lk(mu_);
        ttl_ = dwTTL;
        return HR_OK_;
    }
    HRESULT WINAPI GetTTL(DWORD *pdwTTL) override {
        if (!pdwTTL || !tt_mem_writable(pdwTTL, sizeof(*pdwTTL))) return HR_E_POINTER_;
        return tt::com_poke_u32_ms(pdwTTL, tt::locked_copy(mu_, ttl_)) ? HR_OK_ : HR_E_POINTER_;
    }
    SNMP_NOSP HRESULT WINAPI SetAlias(const GUID_WSD *pAlias) override {
        GUID_WSD tmp{};
        if (!pAlias || !tt_peek_copy(&tmp, pAlias, sizeof(tmp))) return HR_E_INVALIDARG_;
        tt::ScopedLock lk(mu_);
        alias_ = tmp;
        return HR_OK_;
    }
    SNMP_NOSP HRESULT WINAPI GetAlias(GUID_WSD *pAlias) override {
        if (!pAlias || !tt_mem_writable(pAlias, sizeof(*pAlias))) return HR_E_POINTER_;
        GUID_WSD tmp = tt::locked_copy(mu_, alias_);
        return tt_poke_copy(pAlias, &tmp, sizeof(tmp)) ? HR_OK_ : HR_E_POINTER_;
    }
};

class WsdUdpMsgParamsImpl final : public IWSDUdpMessageParametersObj {
    std::atomic<ULONG> refs_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    tt::ComBoxNode<IWSDUdpAddressObj> *local_ = nullptr;
    tt::ComBoxNode<IWSDUdpAddressObj> *remote_ = nullptr;
    WSDUdpRetransmitParams_T retransmit_{ 0, 1, 50, 250, 450 };
    static void release_node(void *x) { if (x) static_cast<tt::ComBoxNode<IWSDUdpAddressObj> *>(x)->release(); }
public:
    WsdUdpMsgParamsImpl() = default;
    ~WsdUdpMsgParamsImpl() {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p) {
        auto *self = static_cast<WsdUdpMsgParamsImpl *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy);
        if (tt::ComBoxNode<IWSDUdpAddressObj> *l = self->local_) {
            self->local_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            l->release();
        }
        if (tt::ComBoxNode<IWSDUdpAddressObj> *r = self->remote_) {
            self->remote_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            r->release();
        }
        retry.end();
        delete self;
    }
    WsdUdpMsgParamsImpl(const WsdUdpMsgParamsImpl &) = delete;
    WsdUdpMsgParamsImpl &operator=(const WsdUdpMsgParamsImpl &) = delete;
    HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) override {
        if (!ppv || !tt::com_clear(ppv)) return HR_E_POINTER_;
        if (guid_eq(riid, IID_IUnknown_WSD) || guid_eq(riid, IID_IWSDMessageParameters_WSD) ||
            guid_eq(riid, IID_IWSDUdpMessageParameters_WSD))
            return tt::com_publish(ppv, static_cast<IWSDUdpMessageParametersObj *>(this), this);
        return HR_E_NOINTF_;
    }
    ULONG WINAPI AddRef() override { return refs_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return r;
    }
    HRESULT WINAPI GetLocalAddress(IWSDUdpAddressObj **ppAddr) override {
        if (!tt::com_clear(ppAddr)) return HR_E_POINTER_;
        tt::ComBoxNode<IWSDUdpAddressObj> *cur = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            cur = local_;
            if (cur) cur->pin();
        }
        if (!cur) return (HRESULT)0x80004004u /* E_ABORT */;
        tt::UnwindUndo undo(cur, release_node);
        IWSDUdpAddressObj *p = cur->ptr;
        { tt::AppCall ac; p->AddRef(); }
        HRESULT hr = HR_OK_;
        if (!wsd_poke_ptr(ppAddr, p)) {
            tt::com_release_safe(p);
            hr = HR_E_POINTER_;
        }
        undo.end();
        cur->release();
        return hr;
    }
    HRESULT WINAPI SetLocalAddress(IWSDUdpAddressObj *pAddr) override {
        tt::SelfPin<WsdUdpMsgParamsImpl> self_pin(this);
        tt::ComBoxNode<IWSDUdpAddressObj> *next = nullptr;
        if (pAddr) {
            if (!com_ptr_readable(pAddr)) return HR_E_INVALIDARG_;
            { tt::AppCall ac; pAddr->AddRef(); }
            next = tt::ComBoxNode<IWSDUdpAddressObj>::adopt(pAddr);
            if (!next) return HR_E_OUTOFMEM_;
        }
        tt::ComBoxNode<IWSDUdpAddressObj> *old = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            old = local_;
            local_ = next;
        }
        if (old) old->release();
        return HR_OK_;
    }
    HRESULT WINAPI GetRemoteAddress(IWSDUdpAddressObj **ppAddr) override {
        if (!tt::com_clear(ppAddr)) return HR_E_POINTER_;
        tt::ComBoxNode<IWSDUdpAddressObj> *cur = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            cur = remote_;
            if (cur) cur->pin();
        }
        if (!cur) return (HRESULT)0x80004004u /* E_ABORT */;
        tt::UnwindUndo undo(cur, release_node);
        IWSDUdpAddressObj *p = cur->ptr;
        { tt::AppCall ac; p->AddRef(); }
        HRESULT hr = HR_OK_;
        if (!wsd_poke_ptr(ppAddr, p)) {
            tt::com_release_safe(p);
            hr = HR_E_POINTER_;
        }
        undo.end();
        cur->release();
        return hr;
    }
    HRESULT WINAPI SetRemoteAddress(IWSDUdpAddressObj *pAddr) override {
        tt::SelfPin<WsdUdpMsgParamsImpl> self_pin(this);
        tt::ComBoxNode<IWSDUdpAddressObj> *next = nullptr;
        if (pAddr) {
            if (!com_ptr_readable(pAddr)) return HR_E_INVALIDARG_;
            { tt::AppCall ac; pAddr->AddRef(); }
            next = tt::ComBoxNode<IWSDUdpAddressObj>::adopt(pAddr);
            if (!next) return HR_E_OUTOFMEM_;
        }
        tt::ComBoxNode<IWSDUdpAddressObj> *old = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            old = remote_;
            remote_ = next;
        }
        if (old) old->release();
        return HR_OK_;
    }
    HRESULT WINAPI GetLowerParameters(IWSDUdpMessageParametersObj **ppLower) override {
        if (!ppLower || !tt::com_clear(ppLower)) return HR_E_POINTER_;
        return HR_FALSE_;
    }
    SNMP_NOSP HRESULT WINAPI SetRetransmitParams(const WSDUdpRetransmitParams_T *pParams) override {
        WSDUdpRetransmitParams_T tmp{};
        if (!pParams || !tt_peek_copy(&tmp, pParams, sizeof(tmp))) return HR_E_INVALIDARG_;
        tt::ScopedLock lk(mu_);
        retransmit_ = tmp;
        return HR_OK_;
    }
    SNMP_NOSP HRESULT WINAPI GetRetransmitParams(WSDUdpRetransmitParams_T *pParams) override {
        if (!pParams || !tt_mem_writable(pParams, sizeof(*pParams))) return HR_E_POINTER_;
        WSDUdpRetransmitParams_T tmp = tt::locked_copy(mu_, retransmit_);
        return tt_poke_copy(pParams, &tmp, sizeof(tmp)) ? HR_OK_ : HR_E_POINTER_;
    }
};

class WsdHttpAddressImpl final : public IWSDHttpAddressObj {
    std::atomic<ULONG> refs_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string addr_;
    std::u16string path_;
    WORD port_ = 80;
    BOOL secure_ = FALSE;
public:
    WsdHttpAddressImpl() = default;
    ~WsdHttpAddressImpl() { pthread_mutex_destroy(&mu_); }
    WsdHttpAddressImpl(const WsdHttpAddressImpl &) = delete;
    WsdHttpAddressImpl &operator=(const WsdHttpAddressImpl &) = delete;
    HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) override {
        if (!ppv || !tt::com_clear(ppv)) return HR_E_POINTER_;
        if (guid_eq(riid, IID_IUnknown_WSD) || guid_eq(riid, IID_IWSDAddress_WSD) ||
            guid_eq(riid, IID_IWSDTransportAddress_WSD) || guid_eq(riid, IID_IWSDHttpAddress_WSD))
            return tt::com_publish(ppv, static_cast<IWSDHttpAddressObj *>(this), this);
        return HR_E_NOINTF_;
    }
    ULONG WINAPI AddRef() override { return refs_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_DELETE_THIS();
        return r;
    }
    HRESULT WINAPI Serialize(WCHAR *buf, DWORD cch, BOOL fSafe) override {
        (void)fSafe;
        if (!buf) return HR_E_POINTER_;
        std::u16string s;
        { tt::SysvScopedLock lk(mu_); s = addr_; }
        size_t need = s.size() + 1;
        if (cch < need) return (HRESULT)0x8007007Au;
        size_t bytes = 0;
        if (!tt::checked_mul(need, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes)) return HR_E_INVALIDARG_;
        if (!s.empty() && !tt_poke_copy(buf, s.data(), s.size() * sizeof(WCHAR))) return HR_E_INVALIDARG_;
        if (!wsd_poke_u16(&buf[s.size()], 0u)) return HR_E_INVALIDARG_;
        return HR_OK_;
    }
    HRESULT WINAPI Deserialize(const WCHAR *buf) override {
        std::u16string s;
        if (!buf || !read_wstr_wsd(buf, s)) return HR_E_INVALIDARG_;
        tt::SysvScopedLock lk(mu_);
        addr_ = std::move(s);
        return HR_OK_;
    }
    HRESULT WINAPI GetPort(WORD *pwPort) override {
        if (!pwPort || !tt_mem_writable(pwPort, sizeof(*pwPort))) return HR_E_POINTER_;
        WORD p;
        { tt::ScopedLock lk(mu_); p = port_; }
        return wsd_poke_u16(pwPort, p) ? HR_OK_ : HR_E_POINTER_;
    }
    HRESULT WINAPI SetPort(WORD wPort) override {
        tt::ScopedLock lk(mu_);
        port_ = wPort;
        return HR_OK_;
    }
    HRESULT WINAPI GetTransportAddress(const WCHAR **ppszAddr) override {
        return GetTransportAddressEx(FALSE, ppszAddr);
    }
    HRESULT WINAPI GetTransportAddressEx(BOOL fSafe, const WCHAR **ppszAddr) override {
        (void)fSafe;
        if (!ppszAddr || !tt_mem_writable(ppszAddr, sizeof(*ppszAddr))) return HR_E_POINTER_;
        const WCHAR *p;
        { tt::ScopedLock lk(mu_); p = addr_.empty() ? nullptr : (const WCHAR *)addr_.c_str(); }
        return wsd_poke_cptr(ppszAddr, p) ? HR_OK_ : HR_E_POINTER_;
    }
    HRESULT WINAPI SetTransportAddress(const WCHAR *pszAddr) override {
        std::u16string s;
        if (!pszAddr || !read_wstr_wsd(pszAddr, s)) return HR_E_INVALIDARG_;
        tt::SysvScopedLock lk(mu_);
        addr_ = std::move(s);
        return HR_OK_;
    }
    HRESULT WINAPI GetSecure() override {
        tt::ScopedLock lk(mu_);
        return secure_ ? HR_OK_ : HR_FALSE_;
    }
    HRESULT WINAPI SetSecure(BOOL fSecure) override {
        tt::ScopedLock lk(mu_);
        secure_ = fSecure ? TRUE : FALSE;
        return HR_OK_;
    }
    HRESULT WINAPI GetPath(const WCHAR **ppszPath) override {
        if (!ppszPath || !tt_mem_writable(ppszPath, sizeof(*ppszPath))) return HR_E_POINTER_;
        const WCHAR *p;
        { tt::ScopedLock lk(mu_); p = path_.empty() ? nullptr : (const WCHAR *)path_.c_str(); }
        return wsd_poke_cptr(ppszPath, p) ? HR_OK_ : HR_E_POINTER_;
    }
    HRESULT WINAPI SetPath(const WCHAR *pszPath) override {
        std::u16string s;
        if (!pszPath || !read_wstr_wsd(pszPath, s)) return HR_E_INVALIDARG_;
        tt::SysvScopedLock lk(mu_);
        path_ = std::move(s);
        return HR_OK_;
    }
};

class WsdHttpMsgParamsImpl final : public IWSDHttpMessageParametersObj {
    std::atomic<ULONG> refs_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    tt::ComBoxNode<IWSDUnknown> *local_ = nullptr;
    tt::ComBoxNode<IWSDUnknown> *remote_ = nullptr;
    tt::ComBoxNode<IWSDUnknown> *ctx_ = nullptr;
    std::u16string in_hdrs_;
    std::u16string out_hdrs_;
    std::u16string id_;
    static void addref_unk(IWSDUnknown *p) { if (p) { tt::AppCall ac; p->AddRef(); } }
    static void release_node(void *x) { if (x) static_cast<tt::ComBoxNode<IWSDUnknown> *>(x)->release(); }
public:
    WsdHttpMsgParamsImpl() = default;
    ~WsdHttpMsgParamsImpl() {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p) {
        auto *self = static_cast<WsdHttpMsgParamsImpl *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy);
        if (tt::ComBoxNode<IWSDUnknown> *l = self->local_) {
            self->local_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            l->release();
        }
        if (tt::ComBoxNode<IWSDUnknown> *r = self->remote_) {
            self->remote_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            r->release();
        }
        if (tt::ComBoxNode<IWSDUnknown> *c = self->ctx_) {
            self->ctx_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            c->release();
        }
        retry.end();
        delete self;
    }
    WsdHttpMsgParamsImpl(const WsdHttpMsgParamsImpl &) = delete;
    WsdHttpMsgParamsImpl &operator=(const WsdHttpMsgParamsImpl &) = delete;
    HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) override {
        if (!ppv || !tt::com_clear(ppv)) return HR_E_POINTER_;
        if (guid_eq(riid, IID_IUnknown_WSD) || guid_eq(riid, IID_IWSDMessageParameters_WSD) ||
            guid_eq(riid, IID_IWSDHttpMessageParameters_WSD))
            return tt::com_publish(ppv, static_cast<IWSDHttpMessageParametersObj *>(this), this);
        return HR_E_NOINTF_;
    }
    ULONG WINAPI AddRef() override { return refs_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return r;
    }
    HRESULT WINAPI GetLocalAddress(IWSDUnknown **ppAddr) override {
        if (!tt::com_clear(ppAddr)) return HR_E_POINTER_;
        tt::ComBoxNode<IWSDUnknown> *cur = nullptr;
        { tt::SysvScopedLock lk(mu_); cur = local_; if (cur) cur->pin(); }
        if (!cur) return (HRESULT)0x80004004u;
        tt::UnwindUndo undo(cur, release_node);
        IWSDUnknown *p = cur->ptr;
        addref_unk(p);
        HRESULT hr = HR_OK_;
        if (!wsd_poke_ptr(ppAddr, p)) {
            tt::com_release_safe(p);
            hr = HR_E_POINTER_;
        }
        undo.end();
        cur->release();
        return hr;
    }
    HRESULT WINAPI SetLocalAddress(IWSDUnknown *pAddr) override {
        tt::SelfPin<WsdHttpMsgParamsImpl> self_pin(this);
        tt::ComBoxNode<IWSDUnknown> *next = nullptr;
        if (pAddr) {
            if (!com_ptr_readable(pAddr)) return HR_E_INVALIDARG_;
            addref_unk(pAddr);
            next = tt::ComBoxNode<IWSDUnknown>::adopt(pAddr);
            if (!next) return HR_E_OUTOFMEM_;
        }
        tt::ComBoxNode<IWSDUnknown> *old = nullptr;
        { tt::SysvScopedLock lk(mu_); old = local_; local_ = next; }
        if (old) old->release();
        return HR_OK_;
    }
    HRESULT WINAPI GetRemoteAddress(IWSDUnknown **ppAddr) override {
        if (!tt::com_clear(ppAddr)) return HR_E_POINTER_;
        tt::ComBoxNode<IWSDUnknown> *cur = nullptr;
        { tt::SysvScopedLock lk(mu_); cur = remote_; if (cur) cur->pin(); }
        if (!cur) return (HRESULT)0x80004004u;
        tt::UnwindUndo undo(cur, release_node);
        IWSDUnknown *p = cur->ptr;
        addref_unk(p);
        HRESULT hr = HR_OK_;
        if (!wsd_poke_ptr(ppAddr, p)) {
            tt::com_release_safe(p);
            hr = HR_E_POINTER_;
        }
        undo.end();
        cur->release();
        return hr;
    }
    HRESULT WINAPI SetRemoteAddress(IWSDUnknown *pAddr) override {
        tt::SelfPin<WsdHttpMsgParamsImpl> self_pin(this);
        tt::ComBoxNode<IWSDUnknown> *next = nullptr;
        if (pAddr) {
            if (!com_ptr_readable(pAddr)) return HR_E_INVALIDARG_;
            addref_unk(pAddr);
            next = tt::ComBoxNode<IWSDUnknown>::adopt(pAddr);
            if (!next) return HR_E_OUTOFMEM_;
        }
        tt::ComBoxNode<IWSDUnknown> *old = nullptr;
        { tt::SysvScopedLock lk(mu_); old = remote_; remote_ = next; }
        if (old) old->release();
        return HR_OK_;
    }
    HRESULT WINAPI GetLowerParameters(IWSDUnknown **ppLower) override {
        if (!ppLower || !tt::com_clear(ppLower)) return HR_E_POINTER_;
        return HR_FALSE_;
    }
    HRESULT WINAPI SetInboundHttpHeaders(const WCHAR *pszHeaders) override {
        std::u16string s;
        if (pszHeaders && !read_wstr_wsd(pszHeaders, s)) return HR_E_INVALIDARG_;
        tt::SysvScopedLock lk(mu_);
        in_hdrs_ = std::move(s);
        return HR_OK_;
    }
    HRESULT WINAPI GetInboundHttpHeaders(const WCHAR **ppszHeaders) override {
        if (!ppszHeaders || !tt_mem_writable(ppszHeaders, sizeof(*ppszHeaders))) return HR_E_POINTER_;
        const WCHAR *p;
        { tt::ScopedLock lk(mu_); p = in_hdrs_.empty() ? nullptr : (const WCHAR *)in_hdrs_.c_str(); }
        return wsd_poke_cptr(ppszHeaders, p) ? HR_OK_ : HR_E_POINTER_;
    }
    HRESULT WINAPI SetOutboundHttpHeaders(const WCHAR *pszHeaders) override {
        std::u16string s;
        if (pszHeaders && !read_wstr_wsd(pszHeaders, s)) return HR_E_INVALIDARG_;
        tt::SysvScopedLock lk(mu_);
        out_hdrs_ = std::move(s);
        return HR_OK_;
    }
    HRESULT WINAPI GetOutboundHttpHeaders(const WCHAR **ppszHeaders) override {
        if (!ppszHeaders || !tt_mem_writable(ppszHeaders, sizeof(*ppszHeaders))) return HR_E_POINTER_;
        const WCHAR *p;
        { tt::ScopedLock lk(mu_); p = out_hdrs_.empty() ? nullptr : (const WCHAR *)out_hdrs_.c_str(); }
        return wsd_poke_cptr(ppszHeaders, p) ? HR_OK_ : HR_E_POINTER_;
    }
    HRESULT WINAPI SetID(const WCHAR *pszId) override {
        std::u16string s;
        if (pszId && !read_wstr_wsd(pszId, s)) return HR_E_INVALIDARG_;
        tt::SysvScopedLock lk(mu_);
        id_ = std::move(s);
        return HR_OK_;
    }
    HRESULT WINAPI GetID(const WCHAR **ppszId) override {
        if (!ppszId || !tt_mem_writable(ppszId, sizeof(*ppszId))) return HR_E_POINTER_;
        const WCHAR *p;
        { tt::ScopedLock lk(mu_); p = id_.empty() ? nullptr : (const WCHAR *)id_.c_str(); }
        return wsd_poke_cptr(ppszId, p) ? HR_OK_ : HR_E_POINTER_;
    }
    HRESULT WINAPI SetContext(IWSDUnknown *pContext) override {
        tt::SelfPin<WsdHttpMsgParamsImpl> self_pin(this);
        tt::ComBoxNode<IWSDUnknown> *next = nullptr;
        if (pContext) {
            if (!com_ptr_readable(pContext)) return HR_E_INVALIDARG_;
            addref_unk(pContext);
            next = tt::ComBoxNode<IWSDUnknown>::adopt(pContext);
            if (!next) return HR_E_OUTOFMEM_;
        }
        tt::ComBoxNode<IWSDUnknown> *old = nullptr;
        { tt::SysvScopedLock lk(mu_); old = ctx_; ctx_ = next; }
        if (old) old->release();
        return HR_OK_;
    }
    HRESULT WINAPI GetContext(IWSDUnknown **ppContext) override {
        if (!ppContext || !tt::com_clear(ppContext)) return HR_E_POINTER_;
        tt::ComBoxNode<IWSDUnknown> *cur = nullptr;
        { tt::SysvScopedLock lk(mu_); cur = ctx_; if (cur) cur->pin(); }
        if (!cur) return HR_OK_;
        tt::UnwindUndo undo(cur, release_node);
        IWSDUnknown *p = cur->ptr;
        addref_unk(p);
        HRESULT hr = HR_OK_;
        if (!wsd_poke_ptr(ppContext, p)) {
            tt::com_release_safe(p);
            hr = HR_E_POINTER_;
        }
        undo.end();
        cur->release();
        return hr;
    }
    HRESULT WINAPI Clear() override {
        tt::ComBoxNode<IWSDUnknown> *o1 = nullptr, *o2 = nullptr, *o3 = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            o1 = local_; local_ = nullptr;
            o2 = remote_; remote_ = nullptr;
            o3 = ctx_; ctx_ = nullptr;
            in_hdrs_.clear();
            out_hdrs_.clear();
            id_.clear();
        }
        tt::UnwindUndo u3(o3, release_node);
        tt::UnwindUndo u2(o2, release_node);
        if (o1) o1->release();
        u2.end();
        if (o2) o2->release();
        u3.end();
        if (o3) o3->release();
        return HR_OK_;
    }
};

class WsdDiscoveryProviderImpl final : public IWSDiscoveryProviderObj {
    std::atomic<ULONG> refs_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    IWSDXMLContextObj *ctx_ = nullptr;
    DWORD af_ = 1; /* WSDAPI_ADDRESSFAMILY_IPV4 */
public:
    explicit WsdDiscoveryProviderImpl(IWSDXMLContextObj *ctx) : ctx_(ctx) {
        if (ctx_) { tt::AppCall ac; ctx_->AddRef(); }
    }
    ~WsdDiscoveryProviderImpl() {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p) {
        auto *self = static_cast<WsdDiscoveryProviderImpl *>(p);
        if (!self || tt_unwind_ending) return;
        IWSDXMLContextObj *c = self->ctx_;
        self->ctx_ = nullptr;
        delete self;
        if (c) tt::com_release_safe(c);
    }
    HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) override {
        if (!ppv || !tt::com_clear(ppv)) return HR_E_POINTER_;
        if (guid_eq(riid, IID_IUnknown_WSD) || guid_eq(riid, IID_IWSDiscoveryProvider_WSD))
            return tt::com_publish(ppv, static_cast<IWSDiscoveryProviderObj *>(this), this);
        return HR_E_NOINTF_;
    }
    ULONG WINAPI AddRef() override { return refs_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        return r;
    }
    HRESULT WINAPI SetAddressFamily(DWORD dwAf) override {
        if (dwAf == 0 || (dwAf & ~3u) != 0) return HR_E_INVALIDARG_;
        tt::ScopedLock lk(mu_);
        af_ = dwAf;
        return HR_OK_;
    }
    HRESULT WINAPI Attach(void *pSink) override { return pSink ? HR_OK_ : HR_E_INVALIDARG_; }
    HRESULT WINAPI Detach() override { return HR_OK_; }
    HRESULT WINAPI SearchById(const WCHAR *id, const WCHAR *tag) override {
        std::u16string s1, s2;
        if (!id || !read_wstr_wsd(id, s1) || s1.empty() || !read_wstr_wsd(tag, s2)) return HR_E_INVALIDARG_;
        return HR_OK_;
    }
    HRESULT WINAPI SearchByAddress(const WCHAR *addr, const WCHAR *tag) override {
        std::u16string s1, s2;
        if (!addr || !read_wstr_wsd(addr, s1) || s1.empty() || !read_wstr_wsd(tag, s2)) return HR_E_INVALIDARG_;
        return HR_OK_;
    }
    HRESULT WINAPI SearchByType(const void *types, const void *scopes, const WCHAR *matchBy, const WCHAR *tag) override {
        (void)types; (void)scopes;
        std::u16string s1, s2;
        if (!read_wstr_wsd(matchBy, s1) || !read_wstr_wsd(tag, s2)) return HR_E_INVALIDARG_;
        return HR_OK_;
    }
    HRESULT WINAPI GetXMLContext(IWSDXMLContextObj **ppCtx) override {
        if (!ppCtx || !tt::com_clear(ppCtx)) return HR_E_POINTER_;
        if (!ctx_) return HR_OK_;
        if (!tt::com_addref_safe(ctx_)) return HR_E_FAIL_;
        return tt::com_publish_guest_owned(ppCtx, ctx_);
    }
};

struct WSD_APP_SEQUENCE_T {
    alignas(8) uint64_t InstanceId;
    const WCHAR *SequenceId;
    alignas(8) uint64_t MessageNumber;
};
static_assert(sizeof(WSD_APP_SEQUENCE_T) == 24);
static_assert(offsetof(WSD_APP_SEQUENCE_T, InstanceId) == 0);
static_assert(offsetof(WSD_APP_SEQUENCE_T, SequenceId) == 8);
static_assert(offsetof(WSD_APP_SEQUENCE_T, MessageNumber) == 16);

struct WSD_NAME_LIST_T {
    WSD_NAME_LIST_T *Next;
    WSDXML_NAME_T *Element;
};

struct WSD_URI_LIST_T {
    WSD_URI_LIST_T *Next;
    const WCHAR *Element;
};

struct WSD_HEADER_RELATESTO_T {
    WSDXML_NAME_T *RelationshipType;
    const WCHAR *MessageID;
};

struct WSD_SOAP_HEADER_T {
    const WCHAR *To;
    const WCHAR *Action;
    const WCHAR *MessageID;
    WSD_HEADER_RELATESTO_T RelatesTo;
    void *ReplyTo;
    void *From;
    void *FaultTo;
    WSD_APP_SEQUENCE_T *AppSequence;
    WSDXML_ELEMENT_T *AnyHeaders;
};

struct WSD_SOAP_MESSAGE_T {
    WSD_SOAP_HEADER_T Header;
    void *Body;
    void *BodyType;
};

struct WSD_SCOPES_T {
    const WCHAR *MatchBy;
    WSD_URI_LIST_T *Scopes;
};

struct WSD_PROBE_T {
    WSD_NAME_LIST_T *Types;
    WSD_SCOPES_T *Scopes;
    WSDXML_ELEMENT_T *Any;
};

struct IWSDiscoveryPublisherNotifyObj : public IWSDUnknown {
    virtual HRESULT WINAPI ProbeHandler(const WSD_SOAP_MESSAGE_T *pSoap, IWSDUdpMessageParametersObj *pMessageParameters) = 0;
    virtual HRESULT WINAPI ResolveHandler(const WSD_SOAP_MESSAGE_T *pSoap, IWSDUdpMessageParametersObj *pMessageParameters) = 0;
};

static std::string wsd_xml_escape(const std::string &s)
{
    return tt_xml_escape_u8(s, TT_XML_ESC_ATTR | TT_XML_ESC_STRIP_CTRL);
}

static std::string wsd_gen_uuid_urn()
{
    uint8_t b[16] = {};
    tt_getrandom_full(b, sizeof b);
    b[6] = (uint8_t)((b[6] & 0x0Fu) | 0x40u);
    b[8] = (uint8_t)((b[8] & 0x3Fu) | 0x80u);
    char buf[64];
    snprintf(buf, sizeof buf, "urn:uuid:%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return buf;
}

static bool wsd_is_builtin_ns(const std::string &uri)
{
    return uri == "http://www.w3.org/2003/05/soap-envelope" ||
           uri == "http://schemas.xmlsoap.org/ws/2004/08/addressing" ||
           uri == "http://schemas.xmlsoap.org/ws/2005/04/discovery";
}

static void wsd_collect_ns_from_name(const WSDXML_NAME_T *nm, std::vector<std::pair<std::string, std::string>> &ns_out)
{
    WSDXML_NAME_T nm_s{};
    WSDXML_NAMESPACE_T sp_s{};
    if (!nm || !tt_peek_copy(&nm_s, nm, sizeof(nm_s)) ||
        !nm_s.Space || !tt_peek_copy(&sp_s, nm_s.Space, sizeof(sp_s)))
        return;
    std::u16string u16, p16;
    if (!sp_s.Uri || !read_wstr_wsd(sp_s.Uri, u16) || u16.empty()) return;
    std::string uri = tt_u16_to_utf8(u16);
    if (wsd_is_builtin_ns(uri)) return;
    std::string pref;
    if (sp_s.PreferredPrefix && read_wstr_wsd(sp_s.PreferredPrefix, p16))
        pref = tt_u16_to_utf8(p16);
    if (pref.empty()) pref = "ns" + std::to_string(ns_out.size());
    for (const auto &kv : ns_out) {
        if (kv.second == uri) return;
    }
    if (!tt::try_vec_grow(ns_out, ns_out.size() + 1u)) return;
    ns_out.push_back({ pref, uri });
}

static void wsd_collect_ns_from_elem(const WSDXML_ELEMENT_T *el, std::vector<std::pair<std::string, std::string>> &ns_out)
{
    if (!el) return;
    std::vector<const WSDXML_NODE_T *> stack;
    std::unordered_set<uintptr_t> visited;
    if (!tt::try_vec_grow(stack, 16u)) return;
    stack.push_back(&el->Node);
    while (!stack.empty()) {
        const WSDXML_NODE_T *cur = stack.back();
        WSDXML_NODE_T node_s{};
        if (!cur || !tt_peek_copy(&node_s, cur, sizeof(node_s)) ||
            !tt::try_hash_insert_probe(visited) || !visited.insert((uintptr_t)cur).second) {
            stack.pop_back();
            continue;
        }
        stack.back() = node_s.Next;
        if (node_s.Type != 0) continue;
        WSDXML_ELEMENT_T el_s{};
        if (!tt_peek_copy(&el_s, cur, sizeof(el_s))) continue;
        wsd_collect_ns_from_name(el_s.Name, ns_out);
        if (el_s.FirstChild && tt::try_vec_grow(stack, stack.size() + 1u))
            stack.push_back((const WSDXML_NODE_T *)el_s.FirstChild);
    }
}

static std::string wsd_prefix_for_ns_snap(const WSDXML_NAME_T &nm_s, const std::vector<std::pair<std::string, std::string>> &ns_list)
{
    WSDXML_NAMESPACE_T sp_s{};
    if (!nm_s.Space || !tt_peek_copy(&sp_s, nm_s.Space, sizeof(sp_s))) return "";
    std::u16string u16;
    if (sp_s.Uri && read_wstr_wsd(sp_s.Uri, u16) && !u16.empty()) {
        std::string uri = tt_u16_to_utf8(u16);
        if (uri == "http://www.w3.org/2003/05/soap-envelope") return "soap";
        if (uri == "http://schemas.xmlsoap.org/ws/2004/08/addressing") return "wsa";
        if (uri == "http://schemas.xmlsoap.org/ws/2005/04/discovery") return "wsd";
        for (const auto &kv : ns_list) if (kv.second == uri) return kv.first;
    }
    std::u16string p16;
    if (sp_s.PreferredPrefix && read_wstr_wsd(sp_s.PreferredPrefix, p16) && !p16.empty())
        return tt_u16_to_utf8(p16);
    return "";
}

static void wsd_serialize_elem(const WSDXML_ELEMENT_T *el, const std::vector<std::pair<std::string, std::string>> &ns_list,
                               std::string &out)
{
    if (!el) return;
    struct Frame {
        const WSDXML_NODE_T *cur;
        std::string close_tag;
        const WSDXML_NODE_T *owner;
        std::unordered_set<uintptr_t> seen_sib;
    };
    std::vector<Frame> stack;
    std::unordered_set<uintptr_t> active;
    if (!tt::try_vec_grow(stack, 16u)) return;
    stack.push_back({ &el->Node, {}, nullptr, {} });
    while (!stack.empty()) {
        Frame &fr = stack.back();
        const WSDXML_NODE_T *cur = fr.cur;
        WSDXML_NODE_T node_s{};
        if (!cur || !tt_peek_copy(&node_s, cur, sizeof(node_s)) ||
            !tt::try_hash_insert_probe(fr.seen_sib) || !fr.seen_sib.insert((uintptr_t)cur).second) {
            if (!fr.close_tag.empty()) out += "</" + fr.close_tag + ">";
            if (fr.owner) active.erase((uintptr_t)fr.owner);
            stack.pop_back();
            continue;
        }
        fr.cur = node_s.Next;
        if (active.count((uintptr_t)cur)) continue;
        if (node_s.Type == 1) {
            WSDXML_TEXT_T tx_s{};
            if (!tt_peek_copy(&tx_s, cur, sizeof(tx_s)) || !tx_s.Text) continue;
            std::u16string t16;
            if (read_wstr_wsd(tx_s.Text, t16)) out += wsd_xml_escape(tt_u16_to_utf8(t16));
            continue;
        }
        if (node_s.Type != 0) continue;
        WSDXML_ELEMENT_T el_s{};
        WSDXML_NAME_T name_s{};
        if (!tt_peek_copy(&el_s, cur, sizeof(el_s)) ||
            !el_s.Name || !tt_peek_copy(&name_s, el_s.Name, sizeof(name_s)))
            continue;
        std::u16string l16;
        if (!name_s.LocalName || !read_wstr_wsd(name_s.LocalName, l16) || l16.empty()) continue;
        std::string pref = wsd_prefix_for_ns_snap(name_s, ns_list);
        std::string qname = pref.empty() ? tt_u16_to_utf8(l16) : (pref + ":" + tt_u16_to_utf8(l16));
        out += "<" + qname;
        std::unordered_set<uintptr_t> seen_attr;
        for (const WSDXML_ATTRIBUTE_T *a = el_s.FirstAttribute; a; ) {
            WSDXML_ATTRIBUTE_T attr_s{};
            if (!tt_peek_copy(&attr_s, a, sizeof(attr_s))) break;
            if (!tt::try_hash_insert_probe(seen_attr) || !seen_attr.insert((uintptr_t)a).second) break;
            a = attr_s.Next;
            WSDXML_NAME_T aname_s{};
            if (!attr_s.Name || !tt_peek_copy(&aname_s, attr_s.Name, sizeof(aname_s)) || !aname_s.LocalName) continue;
            std::u16string an16, av16;
            if (!read_wstr_wsd(aname_s.LocalName, an16) || an16.empty()) continue;
            if (attr_s.Value) read_wstr_wsd(attr_s.Value, av16);
            std::string ap = wsd_prefix_for_ns_snap(aname_s, ns_list);
            std::string aq = ap.empty() ? tt_u16_to_utf8(an16) : (ap + ":" + tt_u16_to_utf8(an16));
            out += " " + aq + "=\"" + wsd_xml_escape(tt_u16_to_utf8(av16)) + "\"";
        }
        out += ">";
        if (el_s.FirstChild && tt::try_vec_grow(stack, stack.size() + 1u) && tt::try_hash_insert_probe(active)) {
            active.insert((uintptr_t)cur);
            stack.push_back({ (const WSDXML_NODE_T *)el_s.FirstChild, std::move(qname), cur, {} });
        } else {
            out += "</" + qname + ">";
        }
    }
}

static std::string wsd_build_soap_message(const char *action_name, const char *body_tag, bool wrap_probe_match,
                                          const std::string &to_uri, const std::string &relates_to,
                                          const std::string &id, uint64_t ver, bool has_ver,
                                          uint64_t inst, uint64_t msg, const std::string &sess,
                                          const WSD_NAME_LIST_T *types, const WSD_URI_LIST_T *scopes,
                                          const WSD_URI_LIST_T *xaddrs,
                                          const WSDXML_ELEMENT_T *hAny, const WSDXML_ELEMENT_T *rpAny,
                                          const WSDXML_ELEMENT_T *pAny, const WSDXML_ELEMENT_T *epAny,
                                          const WSDXML_ELEMENT_T *bAny)
{
    std::vector<std::pair<std::string, std::string>> ns_list;
    wsd_collect_ns_from_elem(hAny, ns_list);
    wsd_collect_ns_from_elem(rpAny, ns_list);
    wsd_collect_ns_from_elem(pAny, ns_list);
    wsd_collect_ns_from_elem(epAny, ns_list);
    wsd_collect_ns_from_elem(bAny, ns_list);
    int tcnt = 0;
    for (const WSD_NAME_LIST_T *t = types; t && tcnt < 64; tcnt++) {
        WSD_NAME_LIST_T ts_node{};
        if (!tt_peek_copy(&ts_node, t, sizeof(ts_node))) break;
        wsd_collect_ns_from_name(ts_node.Element, ns_list);
        t = ts_node.Next;
    }

    std::string xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
                      "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\" "
                      "xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" "
                      "xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\"";
    for (const auto &kv : ns_list)
        xml += " xmlns:" + kv.first + "=\"" + wsd_xml_escape(kv.second) + "\"";
    xml += "><soap:Header>";
    xml += "<wsa:To>" + wsd_xml_escape(to_uri) + "</wsa:To>";
    xml += std::string("<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/") + action_name + "</wsa:Action>";
    xml += "<wsa:MessageID>" + wsd_gen_uuid_urn() + "</wsa:MessageID>";
    if (!relates_to.empty())
        xml += "<wsa:RelatesTo>" + wsd_xml_escape(relates_to) + "</wsa:RelatesTo>";
    xml += "<wsd:AppSequence InstanceId=\"" + std::to_string(inst) + "\"";
    if (!sess.empty()) xml += " SequenceId=\"" + wsd_xml_escape(sess) + "\"";
    xml += " MessageNumber=\"" + std::to_string(msg) + "\"></wsd:AppSequence>";
    wsd_serialize_elem(hAny, ns_list, xml);
    xml += "</soap:Header><soap:Body><wsd:";
    xml += body_tag;
    xml += ">";
    if (wrap_probe_match) xml += "<wsd:ProbeMatch>";
    xml += "<wsa:EndpointReference><wsa:Address>" + wsd_xml_escape(id) + "</wsa:Address>";
    if (rpAny) {
        xml += "<wsa:ReferenceParameters>";
        wsd_serialize_elem(rpAny, ns_list, xml);
        xml += "</wsa:ReferenceParameters>";
    }
    if (pAny) {
        xml += "<wsa:ReferenceProperties>";
        wsd_serialize_elem(pAny, ns_list, xml);
        xml += "</wsa:ReferenceProperties>";
    }
    if (epAny) wsd_serialize_elem(epAny, ns_list, xml);
    xml += "</wsa:EndpointReference>";
    if (types) {
        std::string ts;
        int n = 0;
        for (const WSD_NAME_LIST_T *t = types; t && n < 64; n++) {
            WSD_NAME_LIST_T ts_node{};
            if (!tt_peek_copy(&ts_node, t, sizeof(ts_node))) break;
            t = ts_node.Next;
            WSDXML_NAME_T nm_s{};
            if (!ts_node.Element || !tt_peek_copy(&nm_s, ts_node.Element, sizeof(nm_s)) || !nm_s.LocalName) continue;
            std::u16string l16;
            if (!read_wstr_wsd(nm_s.LocalName, l16) || l16.empty()) continue;
            std::string p = wsd_prefix_for_ns_snap(nm_s, ns_list);
            if (!ts.empty()) ts += ' ';
            ts += p.empty() ? tt_u16_to_utf8(l16) : (p + ":" + tt_u16_to_utf8(l16));
        }
        if (!ts.empty()) xml += "<wsd:Types>" + wsd_xml_escape(ts) + "</wsd:Types>";
    }
    if (scopes) {
        std::string ss;
        int n = 0;
        for (const WSD_URI_LIST_T *u = scopes; u && n < 64; n++) {
            WSD_URI_LIST_T us_node{};
            if (!tt_peek_copy(&us_node, u, sizeof(us_node))) break;
            u = us_node.Next;
            if (!us_node.Element) continue;
            std::u16string s16;
            if (!read_wstr_wsd(us_node.Element, s16) || s16.empty()) continue;
            if (!ss.empty()) ss += ' ';
            ss += tt_u16_to_utf8(s16);
        }
        if (!ss.empty()) xml += "<wsd:Scopes>" + wsd_xml_escape(ss) + "</wsd:Scopes>";
    }
    if (xaddrs) {
        std::string xs;
        int n = 0;
        for (const WSD_URI_LIST_T *u = xaddrs; u && n < 64; n++) {
            WSD_URI_LIST_T us_node{};
            if (!tt_peek_copy(&us_node, u, sizeof(us_node))) break;
            u = us_node.Next;
            if (!us_node.Element) continue;
            std::u16string s16;
            if (!read_wstr_wsd(us_node.Element, s16) || s16.empty()) continue;
            if (!xs.empty()) xs += ' ';
            xs += tt_u16_to_utf8(s16);
        }
        if (!xs.empty()) xml += "<wsd:XAddrs>" + wsd_xml_escape(xs) + "</wsd:XAddrs>";
    }
    if (has_ver) xml += "<wsd:MetadataVersion>" + std::to_string(ver) + "</wsd:MetadataVersion>";
    if (bAny) wsd_serialize_elem(bAny, ns_list, xml);
    if (wrap_probe_match) xml += "</wsd:ProbeMatch>";
    xml += "</wsd:";
    xml += body_tag;
    xml += "></soap:Body></soap:Envelope>";
    return xml;
}

static void wsd_send_multicast(DWORD af, const std::string &payload)
{
    if (payload.empty()) return;
    if (af & 1u) {
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(3702);
        inet_pton(AF_INET, "239.255.255.250", &dst.sin_addr);
        std::vector<in_addr> ifaces;
        struct ifaddrs *ifa = nullptr;
        if (getifaddrs(&ifa) == 0 && ifa) {
            for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
                if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET || !(p->ifa_flags & IFF_UP)) continue;
                in_addr a = ((const sockaddr_in *)p->ifa_addr)->sin_addr;
                bool dup = false;
                for (const auto &e : ifaces) if (e.s_addr == a.s_addr) { dup = true; break; }
                if (!dup) ifaces.push_back(a);
            }
            freeifaddrs(ifa);
        }
        if (ifaces.empty()) {
            in_addr lo{};
            lo.s_addr = htonl(INADDR_LOOPBACK);
            ifaces.push_back(lo);
        }
        for (const auto &ia : ifaces) {
            int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
            if (s < 0) continue;
            int v4_loop = 1, v4_ttl = 1;
            setsockopt(s, IPPROTO_IP, IP_MULTICAST_LOOP, &v4_loop, sizeof v4_loop);
            setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, &v4_ttl, sizeof v4_ttl);
            setsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, &ia, sizeof ia);
            ssize_t r;
            do r = sendto(s, payload.data(), payload.size(), 0, (const sockaddr *)&dst, sizeof dst);
            while (r < 0 && errno == EINTR);
            /* shortcut: Linux drops 239.255.255.250 datagrams on sockets bound to a unicast IP:3702
             * (Windows Winsock delivers them); remove once ws2_32 rebinds multicast-joined sockets to INADDR_ANY. */
            sockaddr_in ucast{};
            ucast.sin_family = AF_INET;
            ucast.sin_port = htons(3702);
            ucast.sin_addr = ia;
            do r = sendto(s, payload.data(), payload.size(), 0, (const sockaddr *)&ucast, sizeof ucast);
            while (r < 0 && errno == EINTR);
            (void)r;
            close(s);
        }
    }
    if (af & 2u) {
        sockaddr_in6 dst{};
        dst.sin6_family = AF_INET6;
        dst.sin6_port = htons(3702);
        inet_pton(AF_INET6, "ff02::c", &dst.sin6_addr);
        int s = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
        if (s >= 0) {
            int loop = 1, hops = 1;
            setsockopt(s, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &loop, sizeof loop);
            setsockopt(s, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof hops);
            ssize_t r;
            do r = sendto(s, payload.data(), payload.size(), 0, (const sockaddr *)&dst, sizeof dst);
            while (r < 0 && errno == EINTR);
            (void)r;
            close(s);
        }
    }
}

static bool wsd_send_unicast(const BYTE win_sa[128], const std::string &payload)
{
    WORD fam = 0;
    memcpy(&fam, win_sa, 2);
    if (fam == 2 /* Win AF_INET */) {
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        memcpy(&dst.sin_port, win_sa + 2, 2);
        memcpy(&dst.sin_addr, win_sa + 4, 4);
        int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
        if (s < 0) return false;
        ssize_t r;
        do r = sendto(s, payload.data(), payload.size(), 0, (const sockaddr *)&dst, sizeof dst);
        while (r < 0 && errno == EINTR);
        close(s);
        return r >= 0;
    }
    if (fam == 23 /* Win AF_INET6 */) {
        sockaddr_in6 dst{};
        dst.sin6_family = AF_INET6;
        memcpy(&dst.sin6_port, win_sa + 2, 2);
        memcpy(&dst.sin6_flowinfo, win_sa + 4, 4);
        memcpy(&dst.sin6_addr, win_sa + 8, 16);
        memcpy(&dst.sin6_scope_id, win_sa + 24, 4);
        int s = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
        if (s < 0) return false;
        ssize_t r;
        do r = sendto(s, payload.data(), payload.size(), 0, (const sockaddr *)&dst, sizeof dst);
        while (r < 0 && errno == EINTR);
        close(s);
        return r >= 0;
    }
    return false;
}

/* Minimal XML DOM for incoming WS-Discovery SOAP Probe datagrams */
struct WsdSimpleXmlNode {
    std::string prefix;
    std::string local;
    std::map<std::string, std::string> attrs;
    std::string text;
    std::vector<WsdSimpleXmlNode> children;
};

static bool wsd_parse_xml_elem(std::string_view s, size_t &pos, WsdSimpleXmlNode &out)
{
    if (tt_stack_ends(65536)) return false;
    while (pos < s.size()) {
        size_t lt = s.find('<', pos);
        if (lt == std::string_view::npos) return false;
        pos = lt;
        if (pos + 1 < s.size() && (s[pos + 1] == '?' || s[pos + 1] == '!')) {
            size_t end = s.find('>', pos + 2);
            if (end == std::string_view::npos) return false;
            pos = end + 1;
            continue;
        }
        break;
    }
    if (pos >= s.size() || s[pos] != '<' || (pos + 1 < s.size() && s[pos + 1] == '/')) return false;
    pos++;
    size_t name_start = pos;
    while (pos < s.size() && s[pos] != ' ' && s[pos] != '\t' && s[pos] != '\r' && s[pos] != '\n' && s[pos] != '/' && s[pos] != '>') pos++;
    std::string_view qname = s.substr(name_start, pos - name_start);
    if (qname.empty()) return false;
    size_t col = qname.find(':');
    if (col != std::string_view::npos) { out.prefix.assign(qname.data(), col); out.local.assign(qname.data() + col + 1, qname.size() - col - 1); }
    else { out.prefix.clear(); out.local.assign(qname.data(), qname.size()); }

    while (pos < s.size()) {
        while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n')) pos++;
        if (pos >= s.size()) return false;
        if (s[pos] == '/' && pos + 1 < s.size() && s[pos + 1] == '>') { pos += 2; return true; }
        if (s[pos] == '>') { pos++; break; }
        size_t as = pos;
        while (pos < s.size() && s[pos] != '=' && s[pos] != '>' && s[pos] != ' ') pos++;
        std::string an(s.substr(as, pos - as));
        while (pos < s.size() && s[pos] == ' ') pos++;
        if (pos >= s.size() || s[pos] != '=') return false;
        pos++;
        while (pos < s.size() && s[pos] == ' ') pos++;
        if (pos >= s.size() || (s[pos] != '"' && s[pos] != '\'')) return false;
        char q = s[pos++];
        size_t vs = pos;
        size_t ve = s.find(q, pos);
        if (ve == std::string_view::npos) return false;
        out.attrs[an] = std::string(s.substr(vs, ve - vs));
        pos = ve + 1;
    }
    while (pos < s.size()) {
        size_t lt = s.find('<', pos);
        if (lt == std::string_view::npos) return false;
        if (lt > pos) out.text.append(s.data() + pos, lt - pos);
        pos = lt;
        if (pos + 1 < s.size() && s[pos + 1] == '/') {
            size_t gt = s.find('>', pos + 2);
            if (gt == std::string_view::npos) return false;
            pos = gt + 1;
            return true;
        }
        if (pos + 1 < s.size() && (s[pos + 1] == '?' || s[pos + 1] == '!')) {
            size_t gt = s.find('>', pos + 2);
            if (gt == std::string_view::npos) return false;
            pos = gt + 1;
            continue;
        }
        WsdSimpleXmlNode ch;
        if (!wsd_parse_xml_elem(s, pos, ch)) return false;
        out.children.push_back(std::move(ch));
    }
    return false;
}

class WsdDiscoveryPublisherImpl final : public IWSDiscoveryPublisherObj {
    std::atomic<ULONG> refs_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    IWSDXMLContextObj *ctx_ = nullptr;
    DWORD af_ = 1;
    bool af_set_ = false;
    std::vector<tt::ComBox<IWSDiscoveryPublisherNotifyObj>> sinks_;
    int wake_pipe_[2] = { -1, -1 };
    int listen_fd_ = -1;
    HANDLE listen_thread_ = nullptr;
    std::atomic<uint64_t> listen_fid_{0};
    bool listen_starting_ = false;
    std::atomic<bool> stop_{false};

    struct ListenerStartArgs {
        WsdDiscoveryPublisherImpl *self;
        int wake_fd;
        int listen_fd;
    };
    struct StartCleanup {
        WsdDiscoveryPublisherImpl *self = nullptr;
        bool clear_starting = false;
        int pipe_r = -1;
        int pipe_w = -1;
        int lfd = -1;
        HANDLE th = nullptr;
        StartCleanup *next_retired = nullptr;
    };
    static inline StartCleanup *g_retired_starts_ = nullptr;
    static void retire_start_cleanup(StartCleanup *st);
    static void finish_start_cleanup(StartCleanup *st, tt::UnwindUndo *held_undo = nullptr) {
        if (!st) return;
        tt::UnwindUndo local_undo(nullptr, [](void *p) {
            if (p) retire_start_cleanup(static_cast<StartCleanup *>(p));
        }, /*at_end=*/true);
        {
            tt::NoStop ns;
            if (!held_undo) local_undo.held(st);
            if (st->lfd >= 0) { close(st->lfd); st->lfd = -1; }
        }
        if (st->th) {
            if (st->pipe_w >= 0) {
                char b = 1;
                ssize_t r;
                do r = write(st->pipe_w, &b, 1); while (r < 0 && errno == EINTR);
                (void)r;
            }
#define SNMP_CACHED_API(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
            typedef DWORD (WINAPI *wfso_t)(HANDLE, DWORD);
            auto wfso = (wfso_t)SNMP_CACHED_API("kernel32", "WaitForSingleObject");
            bool on_listener = st->self && (st->self->listen_fid_.load(std::memory_order_acquire) == tt_fiber_id());
            if (!on_listener && !tt_process_only_exiter() && wfso) wfso(st->th, 0xFFFFFFFFu);
        }
        WsdDiscoveryPublisherImpl *need_destroy = nullptr;
        {
            tt::NoStop ns;
            if (held_undo) held_undo->held(nullptr);
            else local_undo.end();
            if (st->th) {
                if (tt_object *tobj = tt_handle_get(st->th, TT_OBJ_THREAD)) {
                    tt_handle_close_if(st->th, tobj);
                    tt_object_release(tobj);
                }
                st->th = nullptr;
            }
            if (st->pipe_w >= 0) { close(st->pipe_w); st->pipe_w = -1; }
            if (st->pipe_r >= 0) { close(st->pipe_r); st->pipe_r = -1; }
            WsdDiscoveryPublisherImpl *self = st->self;
            st->self = nullptr;
            delete st;
            if (self && self->refs_.fetch_sub(1, std::memory_order_acq_rel) == 1)
                need_destroy = self;
        }
        if (need_destroy) destroy(need_destroy);
    }
    static void undo_start_cleanup(void *p) {
        auto *st = static_cast<StartCleanup *>(p);
        if (!st) return;
        if (st->clear_starting && st->self) {
            {
                tt::PlainLock lk(st->self->mu_);
                st->self->listen_starting_ = false;
            }
            st->clear_starting = false;
        }
        if (st->pipe_w >= 0 && st->th) {
            char b = 1;
            ssize_t r;
            do r = write(st->pipe_w, &b, 1); while (r < 0 && errno == EINTR);
            (void)r;
        }
        if (tt_unwind_ending || tt_nosuspend) {
            retire_start_cleanup(st);
        } else {
            finish_start_cleanup(st);
        }
    }

    static void addref_sink(IWSDiscoveryPublisherNotifyObj *p) { if (p) { tt::AppCall ac; p->AddRef(); } }
    static void release_sink(IWSDiscoveryPublisherNotifyObj *p) { if (p) { tt::AppCall ac; p->Release(); } }

    struct ProbeArena {
        std::deque<std::u16string> strs;
        std::deque<WSDXML_NAMESPACE_T> nss;
        std::deque<WSDXML_NAME_T> names;
        std::deque<WSDXML_ELEMENT_T> elems;
        std::deque<WSDXML_TEXT_T> texts;
        std::deque<WSD_NAME_LIST_T> nlists;
    };

    static bool build_probe_message(std::string_view datagram, ProbeArena &arena,
                                    WSD_SOAP_MESSAGE_T &soap, WSD_APP_SEQUENCE_T &appseq, WSD_PROBE_T &probe) {
        size_t pos = 0;
        WsdSimpleXmlNode env;
        if (!wsd_parse_xml_elem(datagram, pos, env)) return false;
        bool oom = false;
        std::vector<std::pair<std::string_view, std::string_view>> ns_map;
        auto collect_xmlns = [&](const WsdSimpleXmlNode &n) {
            if (oom) return;
            for (const auto &kv : n.attrs) {
                if (kv.first.rfind("xmlns:", 0) == 0) {
                    std::string_view k = std::string_view(kv.first).substr(6);
                    std::string_view u = kv.second;
                    while (u.size() > 1 && u.back() == '/') u.remove_suffix(1);
                    bool found = false;
                    for (auto &e : ns_map) {
                        if (e.first == k) { e.second = u; found = true; break; }
                    }
                    if (!found) {
                        if (!tt::try_vec_grow(ns_map, ns_map.size() + 1u)) { oom = true; return; }
                        ns_map.emplace_back(k, u);
                    }
                }
            }
        };
        collect_xmlns(env);
        if (oom) return false;
        const WsdSimpleXmlNode *hdr_n = nullptr, *body_n = nullptr;
        for (const auto &ch : env.children) {
            collect_xmlns(ch);
            if (oom) return false;
            if (ch.local == "Header") hdr_n = &ch;
            else if (ch.local == "Body") body_n = &ch;
        }
        if (!hdr_n || !body_n) return false;
        const WsdSimpleXmlNode *probe_n = nullptr;
        for (const auto &ch : body_n->children) {
            collect_xmlns(ch);
            if (oom) return false;
            if (ch.local == "Probe") { probe_n = &ch; break; }
        }
        if (!probe_n) return false;

        /* Arena for lifetime of synchronous ProbeHandler dispatch (heap-owned by caller) */
        auto &strs = arena.strs;
        auto &nss = arena.nss;
        auto &names = arena.names;
        auto &elems = arena.elems;
        auto &texts = arena.texts;
        auto &nlists = arena.nlists;
        auto keep_w = [&](std::string_view u8) -> const WCHAR * {
            if (oom) return nullptr;
            std::u16string w;
            if (!tt_utf8_to_u16(u8.data(), u8.size(), w)) { oom = true; return nullptr; }
            if (!tt::try_deque_push_ok(strs)) { oom = true; return nullptr; }
            strs.push_back(std::move(w));
            return reinterpret_cast<const WCHAR *>(strs.back().c_str());
        };
        auto make_name = [&](std::string_view pref, std::string_view local) -> WSDXML_NAME_T * {
            if (oom) return nullptr;
            std::string_view uri;
            for (const auto &e : ns_map) {
                if (e.first == pref) { uri = e.second; break; }
            }
            const WCHAR *w_uri = keep_w(uri);
            const WCHAR *w_pref = keep_w(pref);
            const WCHAR *w_local = keep_w(local);
            if (oom || !tt::try_deque_push_ok(nss) || !tt::try_deque_push_ok(names)) { oom = true; return nullptr; }
            nss.push_back(WSDXML_NAMESPACE_T{ w_uri, w_pref, nullptr, 0, 0 });
            names.push_back(WSDXML_NAME_T{ &nss.back(), const_cast<WCHAR *>(w_local) });
            return &names.back();
        };
        auto make_any_elem = [&](const WsdSimpleXmlNode &n) -> WSDXML_ELEMENT_T * {
            if (oom || !tt::try_deque_push_ok(elems)) { oom = true; return nullptr; }
            elems.push_back(WSDXML_ELEMENT_T{});
            WSDXML_ELEMENT_T *e = &elems.back();
            e->Node.Type = 0;
            e->Node.Parent = nullptr;
            e->Node.Next = nullptr;
            e->Name = make_name(n.prefix, n.local);
            if (oom) return nullptr;
            if (!n.text.empty()) {
                const WCHAR *wt = keep_w(n.text);
                if (oom || !tt::try_deque_push_ok(texts)) { oom = true; return nullptr; }
                texts.push_back(WSDXML_TEXT_T{});
                WSDXML_TEXT_T *t = &texts.back();
                t->Node.Type = 1;
                t->Node.Parent = e;
                t->Node.Next = nullptr;
                t->Text = const_cast<WCHAR *>(wt);
                e->FirstChild = &t->Node;
            }
            return e;
        };

        bool has_appseq = false;
        WSDXML_ELEMENT_T *hdr_any_head = nullptr, *hdr_any_tail = nullptr;
        for (const auto &ch : hdr_n->children) {
            collect_xmlns(ch);
            if (ch.local == "To") soap.Header.To = keep_w(ch.text);
            else if (ch.local == "Action") soap.Header.Action = keep_w(ch.text);
            else if (ch.local == "MessageID") soap.Header.MessageID = keep_w(ch.text);
            else if (ch.local == "AppSequence") {
                has_appseq = true;
                auto iit = ch.attrs.find("InstanceId");
                if (iit != ch.attrs.end()) appseq.InstanceId = strtoull(iit->second.c_str(), nullptr, 10);
                auto sit = ch.attrs.find("SequenceId");
                if (sit != ch.attrs.end()) appseq.SequenceId = keep_w(sit->second);
                auto mit = ch.attrs.find("MessageNumber");
                if (mit != ch.attrs.end()) appseq.MessageNumber = strtoull(mit->second.c_str(), nullptr, 10);
            } else if (ch.local != "RelatesTo" && ch.local != "ReplyTo" && ch.local != "From" && ch.local != "FaultTo") {
                WSDXML_ELEMENT_T *ae = make_any_elem(ch);
                if (!ae) return false;
                if (!hdr_any_head) hdr_any_head = hdr_any_tail = ae;
                else { hdr_any_tail->Node.Next = &ae->Node; hdr_any_tail = ae; }
            }
            if (oom) return false;
        }
        if (has_appseq) soap.Header.AppSequence = &appseq;
        soap.Header.AnyHeaders = hdr_any_head;

        WSD_NAME_LIST_T *t_head = nullptr, *t_tail = nullptr;
        WSDXML_ELEMENT_T *b_any_head = nullptr, *b_any_tail = nullptr;
        for (const auto &ch : probe_n->children) {
            collect_xmlns(ch);
            if (ch.local == "Types") {
                size_t k = 0;
                while (k < ch.text.size()) {
                    while (k < ch.text.size() && (ch.text[k] == ' ' || ch.text[k] == '\t' || ch.text[k] == '\r' || ch.text[k] == '\n')) k++;
                    if (k >= ch.text.size()) break;
                    size_t e = k;
                    while (e < ch.text.size() && ch.text[e] != ' ' && ch.text[e] != '\t' && ch.text[e] != '\r' && ch.text[e] != '\n') e++;
                    std::string_view tok = std::string_view(ch.text).substr(k, e - k);
                    k = e;
                    size_t c = tok.find(':');
                    std::string_view tp = (c != std::string_view::npos) ? tok.substr(0, c) : std::string_view{};
                    std::string_view tl = (c != std::string_view::npos) ? tok.substr(c + 1) : tok;
                    WSDXML_NAME_T *nm = make_name(tp, tl);
                    if (oom || !tt::try_deque_push_ok(nlists)) return false;
                    nlists.push_back(WSD_NAME_LIST_T{ nullptr, nm });
                    if (!t_head) t_head = t_tail = &nlists.back();
                    else { t_tail->Next = &nlists.back(); t_tail = &nlists.back(); }
                }
            } else if (ch.local != "Scopes") {
                WSDXML_ELEMENT_T *ae = make_any_elem(ch);
                if (!ae) return false;
                if (!b_any_head) b_any_head = b_any_tail = ae;
                else { b_any_tail->Node.Next = &ae->Node; b_any_tail = ae; }
            }
            if (oom) return false;
        }
        probe.Types = t_head;
        probe.Scopes = nullptr;
        probe.Any = b_any_head;
        soap.Body = &probe;
        return true;
    }

    void dispatch_incoming_probe(std::string_view datagram, const sockaddr_storage &src) {
        constexpr size_t pa_probe = sizeof(ProbeArena) + 6u * (512u + 32u * sizeof(void *)) +
            sizeof(WSDXML_NAMESPACE_T) + sizeof(WSDXML_NAME_T) + sizeof(WSDXML_ELEMENT_T) +
            sizeof(WSDXML_TEXT_T) + sizeof(WSD_NAME_LIST_T);
        auto *arena = tt::try_alloc_probe(pa_probe) ? new (std::nothrow) ProbeArena() : nullptr;
        if (!arena) return;
        WSD_SOAP_MESSAGE_T soap{};
        WSD_APP_SEQUENCE_T appseq{};
        WSD_PROBE_T probe{};
        if (!build_probe_message(datagram, *arena, soap, appseq, probe)) {
            delete arena;
            return;
        }

        auto *addr = new (std::nothrow) WsdUdpAddressImpl();
        auto *params = new (std::nothrow) WsdUdpMsgParamsImpl();
        if (!addr || !params) {
            if (addr) addr->Release();
            if (params) params->Release();
            delete arena;
            return;
        }
        BYTE win_sa[128] = {};
        if (src.ss_family == AF_INET) {
            const auto *s4 = (const sockaddr_in *)&src;
            WORD fam = 2;
            memcpy(win_sa, &fam, 2);
            memcpy(win_sa + 2, &s4->sin_port, 2);
            memcpy(win_sa + 4, &s4->sin_addr, 4);
            addr->SetSockaddr(win_sa);
        } else if (src.ss_family == AF_INET6) {
            const auto *s6 = (const sockaddr_in6 *)&src;
            WORD fam = 23;
            memcpy(win_sa, &fam, 2);
            memcpy(win_sa + 2, &s6->sin6_port, 2);
            memcpy(win_sa + 4, &s6->sin6_flowinfo, 4);
            memcpy(win_sa + 8, &s6->sin6_addr, 16);
            memcpy(win_sa + 24, &s6->sin6_scope_id, 4);
            addr->SetSockaddr(win_sa);
        }
        params->SetRemoteAddress(addr);
        addr->Release();

        tt::UnwindUndo arena_undo(arena, [](void *x) { delete static_cast<ProbeArena *>(x); });
        tt::UnwindUndo params_undo(params, [](void *x) { static_cast<WsdUdpMsgParamsImpl *>(x)->Release(); });
        {
            tt::BoxVec<tt::ComBox<IWSDiscoveryPublisherNotifyObj>> snap;
            if (snap.v) {
                bool ok = true;
                {
                    tt::SysvScopedLock lk(mu_);
                    if (!tt::try_vec_grow(*snap.v, sinks_.size())) ok = false;
                    else *snap.v = sinks_;
                }
                if (ok) {
                    for (const auto &s : *snap.v) {
                        if (stop_.load(std::memory_order_acquire)) break;
                        if (s && tt_probe_com_iface(s.get(), 5, true)) {
                            tt::AppCall ac;
                            s->ProbeHandler(&soap, params);
                        }
                    }
                }
            }
        }
        params_undo.end();
        arena_undo.end();
        params->Release();
        delete arena;
    }

    static int open_multicast_listener() {
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_UDP);
        if (fd < 0) return -1;
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#ifdef SO_REUSEPORT
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
#endif
        sockaddr_in ba{};
        ba.sin_family = AF_INET;
        ba.sin_port = htons(3702);
        ba.sin_addr.s_addr = htonl(INADDR_ANY);
        if (bind(fd, (const sockaddr *)&ba, sizeof ba) != 0) {
            close(fd);
            return -1;
        }
        ip_mreq mr{};
        inet_pton(AF_INET, "239.255.255.250", &mr.imr_multiaddr);
        struct ifaddrs *ifa = nullptr;
        bool joined_any = false;
        if (getifaddrs(&ifa) == 0 && ifa) {
            for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
                if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET || !(p->ifa_flags & IFF_UP)) continue;
                mr.imr_interface = ((const sockaddr_in *)p->ifa_addr)->sin_addr;
                if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr, sizeof mr) == 0) joined_any = true;
            }
            freeifaddrs(ifa);
        }
        if (!joined_any) {
            mr.imr_interface.s_addr = htonl(INADDR_ANY);
            setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr, sizeof mr);
        }
        return fd;
    }

    static void undo_close_fd(void *p) {
        int fd = (int)(intptr_t)p - 1;
        if (fd >= 0) close(fd);
    }

    static WINAPI DWORD listener_entry(void *arg) {
        auto *a = static_cast<ListenerStartArgs *>(arg);
        WsdDiscoveryPublisherImpl *self = a->self;
        int wake_fd = a->wake_fd;
        int fd = a->listen_fd;
        delete a;
        /* Guard multicast fd with at_end=true host-only close so guest SEH unwind or thread exit never leaks fd. */
        tt::UnwindUndo fd_undo((void *)(intptr_t)(fd >= 0 ? fd + 1 : 0), undo_close_fd, true);
        self->listen_fid_.store(tt_fiber_id(), std::memory_order_release);
        tt::BoxVec<char> buf;
        if (!buf.v || !tt::try_vec_grow(*buf.v, 65536)) goto done;
        buf.v->resize(65536);
        while (!self->stop_.load(std::memory_order_acquire)) {
            struct pollfd pfds[2];
            nfds_t nf = 0;
            pfds[nf++] = { wake_fd, POLLIN, 0 };
            if (fd >= 0) pfds[nf++] = { fd, POLLIN, 0 };
            int pr = tt_poll_eintr(pfds, nf, -1);
            if (pr <= 0) break;
            if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) break;
            if (nf > 1 && (pfds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL))) {
                if (pfds[1].revents & POLLNVAL) {
                    tt_nosuspend_enter();
                    int cfd = fd;
                    fd = -1;
                    fd_undo.held(nullptr);
                    close(cfd);
                    tt_nosuspend_leave();
                    continue;
                }
                if (pfds[1].revents & POLLERR) {
                    int soerr = 0;
                    socklen_t sl = sizeof soerr;
                    getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl);
                }
                for (;;) {
                    sockaddr_storage src{};
                    socklen_t slen = sizeof src;
                    ssize_t n;
                    do n = recvfrom(fd, buf.v->data(), buf.v->size(), 0, (sockaddr *)&src, &slen);
                    while (n < 0 && errno == EINTR);
                    if (n <= 0) break;
                    std::string_view pkt(buf.v->data(), (size_t)n);
                    if (pkt.find("discovery/Probe") != std::string_view::npos &&
                        pkt.find("discovery/ProbeMatches") == std::string_view::npos) {
                        if (!self->try_addref()) goto done;
                        {
                            tt::UnwindUndo self_undo(self, undo_release_self);
                            self->dispatch_incoming_probe(pkt, src);
                        }
                        if (self->Release() == 0) goto done;
                    }
                }
            }
        }
    done:
        tt_nosuspend_enter();
        fd_undo.end();
        if (fd >= 0) { close(fd); fd = -1; }
        tt_nosuspend_leave();
        return 0;
    }

    struct SelfRef {
        WsdDiscoveryPublisherImpl *self;
        ~SelfRef() { if (self) self->Release(); }
    };
    static void undo_release_self(void *p) { if (p && !tt_unwind_ending) static_cast<WsdDiscoveryPublisherImpl *>(p)->Release(); }
    bool try_addref() {
        ULONG cur = refs_.load(std::memory_order_relaxed);
        while (cur != 0) {
            if (refs_.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel, std::memory_order_relaxed))
                return true;
        }
        return false;
    }

    void ensure_listener_started() {
        if (__builtin_expect(__atomic_load_n(&g_retired_starts_, __ATOMIC_RELAXED) != nullptr, 0))
            drain_retired();
        auto *st = new (std::nothrow) StartCleanup{};
        if (!st) return;
        tt::UnwindUndo start_undo(nullptr, undo_start_cleanup, /*at_end=*/true);
        {
            tt::SysvScopedLock lk(mu_);
            if (listen_thread_ || listen_starting_ || stop_.load(std::memory_order_acquire) || !try_addref()) {
                lk.unlock();
                delete st;
                return;
            }
            /* Keep `this` alive and guard startup state/resources across unlocked thread creation. */
            listen_starting_ = true;
            st->self = this;
            st->clear_starting = true;
            start_undo.held(st);
        }
        int p[2] = { -1, -1 };
        {
            tt::NoStop ns;
            if (pipe2(p, O_CLOEXEC | O_NONBLOCK) == 0) {
                st->pipe_r = p[0];
                st->pipe_w = p[1];
            }
        }
        if (st->pipe_r < 0) {
            WsdDiscoveryPublisherImpl *need_destroy = nullptr;
            {
                tt::SysvScopedLock lk(mu_);
                listen_starting_ = false;
                st->clear_starting = false;
                start_undo.end();
                delete st;
                if (refs_.fetch_sub(1, std::memory_order_acq_rel) == 1) need_destroy = this;
            }
            if (need_destroy) destroy(need_destroy);
            return;
        }
        int lfd = -1;
        {
            tt::NoStop ns;
            lfd = open_multicast_listener();
            st->lfd = lfd;
        }
        auto *args = new (std::nothrow) ListenerStartArgs{ this, p[0], lfd };
        HANDLE th = nullptr;
        if (args) {
            tt::NoStop ns;
            DWORD err = 0;
            th = tt_thread_create_internal(0, listener_entry, args, 0, nullptr, &err);
            if (th) {
                st->th = th;
                st->lfd = -1; /* owned by listener_entry now */
            } else {
                delete args;
            }
        }
        if (!th) {
            WsdDiscoveryPublisherImpl *need_destroy = nullptr;
            {
                tt::SysvScopedLock lk(mu_);
                listen_starting_ = false;
                st->clear_starting = false;
                start_undo.end();
                if (st->lfd >= 0) close(st->lfd);
                if (st->pipe_w >= 0) close(st->pipe_w);
                if (st->pipe_r >= 0) close(st->pipe_r);
                delete st;
                if (refs_.fetch_sub(1, std::memory_order_acq_rel) == 1) need_destroy = this;
            }
            if (need_destroy) destroy(need_destroy);
            return;
        }
        bool raced_stop = false;
        WsdDiscoveryPublisherImpl *need_destroy = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            if (stop_.load(std::memory_order_acquire) || listen_thread_) {
                raced_stop = true;
            } else {
                wake_pipe_[0] = p[0];
                wake_pipe_[1] = p[1];
                listen_fd_ = lfd;
                listen_thread_ = th;
                st->pipe_r = -1;
                st->pipe_w = -1;
                st->th = nullptr;
            }
            listen_starting_ = false;
            st->clear_starting = false;
            if (!raced_stop) {
                start_undo.end();
                delete st;
                if (refs_.fetch_sub(1, std::memory_order_acq_rel) == 1) need_destroy = this;
            }
        }
        if (raced_stop) {
            char b = 1;
            ssize_t r;
            do r = write(p[1], &b, 1); while (r < 0 && errno == EINTR);
            (void)r;
            typedef DWORD (WINAPI *wfso_t)(HANDLE, DWORD);
            auto wfso = (wfso_t)SNMP_CACHED_API("kernel32", "WaitForSingleObject");
            bool on_listener = (listen_fid_.load(std::memory_order_acquire) == tt_fiber_id());
            if (!on_listener && !tt_process_only_exiter() && wfso) wfso(th, 0xFFFFFFFFu);
            {
                tt::NoStop ns;
                start_undo.end();
                st->th = nullptr;
                st->pipe_w = -1;
                st->pipe_r = -1;
                st->self = nullptr;
                if (tt_object *tobj = tt_handle_get(th, TT_OBJ_THREAD)) {
                    tt_handle_close_if(th, tobj);
                    tt_object_release(tobj);
                }
                close(p[1]);
                close(p[0]);
                delete st;
                if (refs_.fetch_sub(1, std::memory_order_acq_rel) == 1) need_destroy = this;
            }
        }
        if (need_destroy) destroy(need_destroy);
    }
    public:
    static void drain_retired();
    explicit WsdDiscoveryPublisherImpl(IWSDXMLContextObj *ctx) : ctx_(ctx) {
        if (ctx_) { tt::AppCall ac; ctx_->AddRef(); }
    }
    ~WsdDiscoveryPublisherImpl() {
        for (auto &s : sinks_) (void)s.detach();
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p) {
        auto *self = static_cast<WsdDiscoveryPublisherImpl *>(p);
        if (!self || tt_unwind_ending) return;
        HANDLE th = nullptr;
        int wfd = -1, rfd = -1;
        {
            tt::SysvScopedLock lk(self->mu_);
            self->stop_.store(true, std::memory_order_release);
            th = self->listen_thread_;
            self->listen_thread_ = nullptr;
            wfd = self->wake_pipe_[1];
            rfd = self->wake_pipe_[0];
            self->wake_pipe_[1] = -1;
            self->wake_pipe_[0] = -1;
            self->listen_fd_ = -1;
        }
        if (wfd >= 0) {
            char b = 1;
            ssize_t r;
            do r = write(wfd, &b, 1); while (r < 0 && errno == EINTR);
            (void)r;
        }
        if (th) {
            bool on_listener = (self->listen_fid_.load(std::memory_order_acquire) == tt_fiber_id());
            typedef DWORD (WINAPI *wfso_t)(HANDLE, DWORD);
            typedef BOOL (WINAPI *ch_t)(HANDLE);
            auto wfso = (wfso_t)SNMP_CACHED_API("kernel32", "WaitForSingleObject");
            auto ch = (ch_t)SNMP_CACHED_API("kernel32", "CloseHandle");
            if (!on_listener && wfso) wfso(th, 0xFFFFFFFFu);
            if (ch) ch(th);
        }
        if (wfd >= 0) close(wfd);
        if (rfd >= 0) close(rfd);
        if (!self->sinks_.empty() || self->ctx_) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->sinks_.empty()) {
                auto *n = self->sinks_.back().detach();
                self->sinks_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            if (IWSDXMLContextObj *c = self->ctx_) {
                self->ctx_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(c);
            }
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) override {
        if (!ppv || !tt::com_clear(ppv)) return HR_E_POINTER_;
        if (guid_eq(riid, IID_IUnknown_WSD) || guid_eq(riid, IID_IWSDiscoveryPublisher_WSD))
            return tt::com_publish(ppv, static_cast<IWSDiscoveryPublisherObj *>(this), this);
        return HR_E_NOINTF_;
    }
    ULONG WINAPI AddRef() override { return refs_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) TT_COM_COLD(destroy(this));
        if (__builtin_expect(__atomic_load_n(&g_retired_starts_, __ATOMIC_ACQUIRE) != nullptr, 0))
            TT_COM_COLD(drain_retired());
        return r;
    }
    HRESULT WINAPI SetAddressFamily(DWORD dwAf) override {
        drain_retired();
        if (dwAf == 0 || (dwAf & ~3u) != 0) return HR_E_INVALIDARG_;
        tt::SysvScopedLock lk(mu_);
        if (af_set_) return (HRESULT)0x80030001u /* STG_E_INVALIDFUNCTION */;
        af_ = dwAf;
        af_set_ = true;
        return HR_OK_;
    }
    HRESULT WINAPI RegisterNotificationSink(void *pSink) override {
        drain_retired();
        if (!pSink || !tt_probe_com_iface(pSink, 5, true)) return HR_E_INVALIDARG_;
        if (!try_addref()) return HR_E_FAIL_;
        SelfRef self_ref{this};
        /* at_end=false: Release()->~WsdDiscoveryPublisherImpl() joins a thread and calls guest sink->Release(). */
        tt::UnwindUndo self_undo(this, undo_release_self);
        auto *snk = static_cast<IWSDiscoveryPublisherNotifyObj *>(pSink);
        addref_sink(snk);
        auto holder = tt::ComBox<IWSDiscoveryPublisherNotifyObj>::adopt(snk);
        if (!holder) return HR_E_OUTOFMEM_;
        {
            tt::SysvScopedLock lk(mu_);
            for (const auto &s : sinks_) {
                if (s.get() == snk) return HR_OK_;
            }
            if (!tt::try_vec_grow(sinks_, sinks_.size() + 1u)) return HR_E_OUTOFMEM_;
            sinks_.push_back(std::move(holder));
        }
        ensure_listener_started();
        return HR_OK_;
    }
    HRESULT WINAPI UnRegisterNotificationSink(void *pSink) override {
        drain_retired();
        if (!pSink) return HR_E_INVALIDARG_;
        tt::ComBox<IWSDiscoveryPublisherNotifyObj> removed;
        {
            tt::SysvScopedLock lk(mu_);
            for (auto it = sinks_.begin(); it != sinks_.end(); ++it) {
                if (it->get() == pSink) {
                    removed = std::move(*it);
                    sinks_.erase(it);
                    break;
                }
            }
        }
        return removed ? HR_OK_ : HR_E_FAIL_;
    }
    HRESULT WINAPI Publish(const WCHAR *id, uint64_t ver, uint64_t inst, uint64_t msg, const WCHAR *sess,
                           const void *types, const void *scopes, const void *xaddrs) override {
        return PublishEx(id, ver, inst, msg, sess, types, scopes, xaddrs, nullptr, nullptr, nullptr, nullptr, nullptr);
    }
    HRESULT WINAPI UnPublish(const WCHAR *id, uint64_t inst, uint64_t msg, const WCHAR *sess, const void *any) override {
        drain_retired();
        std::u16string id16, sess16;
        if (!id || !read_wstr_wsd(id, id16) || id16.empty()) return HR_E_INVALIDARG_;
        if (sess && !read_wstr_wsd(sess, sess16)) return HR_E_INVALIDARG_;
        DWORD af;
        { tt::SysvScopedLock lk(mu_); af = af_; }
        std::string xml = wsd_build_soap_message(
            "Bye", "Bye", false, "urn:schemas-xmlsoap-org:ws:2005:04:discovery", "",
            tt_u16_to_utf8(id16), 0, false, inst, msg, tt_u16_to_utf8(sess16),
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            static_cast<const WSDXML_ELEMENT_T *>(any));
        wsd_send_multicast(af, xml);
        return HR_OK_;
    }
    HRESULT WINAPI MatchProbe(const void *probe, void *params, const WCHAR *id, uint64_t ver, uint64_t inst,
                              uint64_t msg, const WCHAR *sess, const void *types, const void *scopes, const void *xaddrs) override {
        return MatchProbeEx(probe, params, id, ver, inst, msg, sess, types, scopes, xaddrs,
                            nullptr, nullptr, nullptr, nullptr, nullptr);
    }
    HRESULT WINAPI MatchResolve(const void *res, void *params, const WCHAR *id, uint64_t ver, uint64_t inst,
                                uint64_t msg, const WCHAR *sess, const void *types, const void *scopes, const void *xaddrs) override {
        return MatchResolveEx(res, params, id, ver, inst, msg, sess, types, scopes, xaddrs,
                              nullptr, nullptr, nullptr, nullptr, nullptr);
    }
    HRESULT WINAPI PublishEx(const WCHAR *id, uint64_t ver, uint64_t inst, uint64_t msg, const WCHAR *sess,
                             const void *types, const void *scopes, const void *xaddrs,
                             const void *hAny, const void *rpAny, const void *pAny, const void *epAny, const void *any) override {
        drain_retired();
        std::u16string id16, sess16;
        if (!id || !read_wstr_wsd(id, id16) || id16.empty()) return HR_E_INVALIDARG_;
        if (sess && !read_wstr_wsd(sess, sess16)) return HR_E_INVALIDARG_;
        DWORD af;
        { tt::SysvScopedLock lk(mu_); af = af_; }
        std::string xml = wsd_build_soap_message(
            "Hello", "Hello", false, "urn:schemas-xmlsoap-org:ws:2005:04:discovery", "",
            tt_u16_to_utf8(id16), ver, true, inst, msg, tt_u16_to_utf8(sess16),
            static_cast<const WSD_NAME_LIST_T *>(types), static_cast<const WSD_URI_LIST_T *>(scopes),
            static_cast<const WSD_URI_LIST_T *>(xaddrs),
            static_cast<const WSDXML_ELEMENT_T *>(hAny), static_cast<const WSDXML_ELEMENT_T *>(rpAny),
            static_cast<const WSDXML_ELEMENT_T *>(pAny), static_cast<const WSDXML_ELEMENT_T *>(epAny),
            static_cast<const WSDXML_ELEMENT_T *>(any));
        wsd_send_multicast(af, xml);
        return HR_OK_;
    }
    HRESULT WINAPI MatchProbeEx(const void *probe, void *params, const WCHAR *id, uint64_t ver, uint64_t inst,
                                uint64_t msg, const WCHAR *sess, const void *types, const void *scopes, const void *xaddrs,
                                const void *hAny, const void *rpAny, const void *pAny, const void *epAny, const void *any) override {
        drain_retired();
        auto *xml = new (std::nothrow) std::string();
        if (!xml) return HR_E_OUTOFMEM_;
        {
            std::u16string id16, sess16, rel16;
            if (!id || !read_wstr_wsd(id, id16) || id16.empty()) { delete xml; return HR_E_INVALIDARG_; }
            if (sess && !read_wstr_wsd(sess, sess16)) { delete xml; return HR_E_INVALIDARG_; }
            if (probe && tt_mem_readable(probe, sizeof(WSD_SOAP_MESSAGE_T))) {
                const auto *pm = static_cast<const WSD_SOAP_MESSAGE_T *>(probe);
                if (pm->Header.MessageID) read_wstr_wsd(pm->Header.MessageID, rel16);
            }
            *xml = wsd_build_soap_message(
                "ProbeMatches", "ProbeMatches", true, "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous",
                tt_u16_to_utf8(rel16), tt_u16_to_utf8(id16), ver, true, inst, msg, tt_u16_to_utf8(sess16),
                static_cast<const WSD_NAME_LIST_T *>(types), static_cast<const WSD_URI_LIST_T *>(scopes),
                static_cast<const WSD_URI_LIST_T *>(xaddrs),
                static_cast<const WSDXML_ELEMENT_T *>(hAny), static_cast<const WSDXML_ELEMENT_T *>(rpAny),
                static_cast<const WSDXML_ELEMENT_T *>(pAny), static_cast<const WSDXML_ELEMENT_T *>(epAny),
                static_cast<const WSDXML_ELEMENT_T *>(any));
        }
        tt::UnwindUndo xml_u(xml, [](void *x) { delete static_cast<std::string *>(x); });
        if (params && tt_probe_com_iface(params, 6, true)) {
            auto *mp = static_cast<IWSDUdpMessageParametersObj *>(params);
            IWSDUdpAddressObj *ra = nullptr;
            HRESULT hr = HR_E_FAIL_;
            { tt::AppCall ac; hr = mp->GetRemoteAddress(&ra); }
            if (ra) {
                tt::UnwindUndo ra_u(ra, [](void *x) { tt::com_release_safe((IWSDUdpAddressObj *)x); });
                if (hr == HR_OK_ && tt_probe_com_iface(ra, 12, true)) {
                    auto *win_sa = (BYTE *)tt_heap_alloc(128, true);
                    if (win_sa) {
                        tt::UnwindUndo sa_u(win_sa, [](void *x) { tt_heap_free(x); });
                        HRESULT ghr = HR_E_FAIL_;
                        { tt::AppCall ac; ghr = ra->GetSockaddr(win_sa); }
                        BYTE local_sa[128];
                        memcpy(local_sa, win_sa, sizeof(local_sa));
                        sa_u.end();
                        tt_heap_free(win_sa);
                        ra_u.end();
                        tt::com_release_safe(ra);
                        if (ghr == HR_OK_) wsd_send_unicast(local_sa, *xml);
                    } else {
                        ra_u.end();
                        tt::com_release_safe(ra);
                    }
                } else {
                    ra_u.end();
                    tt::com_release_safe(ra);
                }
            }
        }
        xml_u.end();
        delete xml;
        return HR_OK_;
    }
    HRESULT WINAPI MatchResolveEx(const void *res, void *params, const WCHAR *id, uint64_t ver, uint64_t inst,
                                  uint64_t msg, const WCHAR *sess, const void *types, const void *scopes, const void *xaddrs,
                                  const void *hAny, const void *rpAny, const void *pAny, const void *epAny, const void *any) override {
        drain_retired();
        (void)res; (void)params; (void)id; (void)ver; (void)inst; (void)msg; (void)sess;
        (void)types; (void)scopes; (void)xaddrs; (void)hAny; (void)rpAny; (void)pAny; (void)epAny; (void)any;
        return HR_OK_;
    }
    HRESULT WINAPI RegisterScopeMatchingRule(void *rule) override { drain_retired(); return rule ? HR_OK_ : HR_E_INVALIDARG_; }
    HRESULT WINAPI UnRegisterScopeMatchingRule(void *rule) override { drain_retired(); return rule ? HR_OK_ : HR_E_INVALIDARG_; }
    HRESULT WINAPI GetXMLContext(IWSDXMLContextObj **ppCtx) override {
        drain_retired();
        if (!ppCtx) return HR_E_INVALIDARG_;
        if (!tt::com_clear(ppCtx)) return HR_E_POINTER_;
        if (!ctx_) return HR_OK_;
        if (!tt::com_addref_safe(ctx_)) return HR_E_FAIL_;
        return tt::com_publish_guest_owned(ppCtx, ctx_);
    }
};
/* Drained strictly at unlocked WSD entry points (never global TT_RETIRE_DRAIN_HOOK: joins thread + guest COM Release). */
void WsdDiscoveryPublisherImpl::retire_start_cleanup(StartCleanup *st)
{
    if (!st) return;
    StartCleanup *h = __atomic_load_n(&g_retired_starts_, __ATOMIC_RELAXED);
    do { st->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_starts_, &h, st, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
void WsdDiscoveryPublisherImpl::drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_starts_, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo repush(nullptr, [](void *p) {
        auto *rem = static_cast<StartCleanup *>(p);
        if (!rem) return;
        StartCleanup *tail = rem;
        while (tail->next_retired) tail = tail->next_retired;
        StartCleanup *h = __atomic_load_n(&g_retired_starts_, __ATOMIC_RELAXED);
        do { tail->next_retired = h; }
        while (!__atomic_compare_exchange_n(&g_retired_starts_, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }, /*at_end=*/true);
    tt::UnwindUndo cur_undo(nullptr, [](void *p) {
        if (p) retire_start_cleanup(static_cast<StartCleanup *>(p));
    }, /*at_end=*/true);
    StartCleanup *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_starts_, (StartCleanup *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        StartCleanup *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
            cur_undo.held(cur);
        }
        finish_start_cleanup(cur, &cur_undo);
    }
    cur_undo.end();
    repush.end();
}

/* ---- Real WSD Linked Memory Tree Pool ---- */
struct LinkedNode {
    void *parent = nullptr;
    std::vector<void *> children;
};

struct LinkedPool {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<void *, LinkedNode> nodes;
};
static LinkedPool *g_wsd_pool = nullptr;
static WINAPI __attribute__((noinline, cold)) LinkedPool *wsd_pool_init_slow()
{
    alignas(LinkedPool) static unsigned char buf[sizeof(LinkedPool)];
    static LinkedPool *p = new (buf) LinkedPool();
    __atomic_store_n(&g_wsd_pool, p, __ATOMIC_RELEASE);
    return p;
}
static inline LinkedPool &wsd_pool()
{
    LinkedPool *p = __atomic_load_n(&g_wsd_pool, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *wsd_pool_init_slow();
}

static void wsd_detach_locked(LinkedPool &pool, void *child)
{
    auto it = pool.nodes.find(child);
    if (it == pool.nodes.end() || !it->second.parent) return;
    auto pit = pool.nodes.find(it->second.parent);
    if (pit != pool.nodes.end()) {
        auto &ch = pit->second.children;
        ch.erase(std::remove(ch.begin(), ch.end(), child), ch.end());
    }
    it->second.parent = nullptr;
}

static void wsd_attach_locked(LinkedPool &pool, void *parent, void *child)
{
    if (!parent || !child || parent == child) return;
    auto pit = pool.nodes.find(parent);
    auto cit = pool.nodes.find(child);
    if (pit == pool.nodes.end() || cit == pool.nodes.end()) return;
    /* Cycle guard */
    for (void *cur = parent; cur; ) {
        if (cur == child) return;
        auto it = pool.nodes.find(cur);
        cur = (it != pool.nodes.end()) ? it->second.parent : nullptr;
    }
    if (!tt::try_vec_grow(pit->second.children, pit->second.children.size() + 1u)) return;
    wsd_detach_locked(pool, child);
    cit->second.parent = parent;
    pit->second.children.push_back(child);
}

static void *wsd_linked_alloc(void *parent, size_t cb)
{
    void *mem = tt_heap_alloc(cb ? cb : 1, true);
    if (!mem) return nullptr;
    auto &pool = wsd_pool();
    {
        tt::SysvScopedLock lk(pool.mu);
        LinkedNode *pnode = nullptr;
        if (parent) {
            auto pit = pool.nodes.find(parent);
            if (pit != pool.nodes.end()) {
                if (!tt::try_vec_grow(pit->second.children, pit->second.children.size() + 1u)) {
                    lk.unlock();
                    tt_heap_free(mem);
                    return nullptr;
                }
                pnode = &pit->second;
            }
        }
        if (!tt::try_hash_insert_probe(pool.nodes)) {
            lk.unlock();
            tt_heap_free(mem);
            return nullptr;
        }
        auto [cit, _] = pool.nodes.emplace(mem, LinkedNode{});
        if (pnode) {
            cit->second.parent = parent;
            pnode->children.push_back(mem);
        }
    }
    return mem;
}

static void wsd_linked_free(void *ptr)
{
    if (!ptr) return;
    std::vector<void *> to_free;
    {
        auto &pool = wsd_pool();
        tt::SysvScopedLock lk(pool.mu);
        if (!pool.nodes.count(ptr)) return;
        wsd_detach_locked(pool, ptr);
        std::vector<void *> stack;
        if (tt::try_vec_grow(stack, 1u)) stack.push_back(ptr);
        while (!stack.empty()) {
            void *cur = stack.back();
            stack.pop_back();
            auto it = pool.nodes.find(cur);
            if (it == pool.nodes.end()) continue;
            for (void *c : it->second.children) {
                if (tt::try_vec_grow(stack, stack.size() + 1u)) stack.push_back(c);
            }
            if (tt::try_vec_grow(to_free, to_free.size() + 1u)) {
                pool.nodes.erase(it);
                to_free.push_back(cur);
            }
        }
    }
    for (void *p : to_free) tt_heap_free(p);
}

static void wsd_linked_attach(void *parent, void *child)
{
    auto &pool = wsd_pool();
    tt::SysvScopedLock lk(pool.mu);
    wsd_attach_locked(pool, parent, child);
}

static void wsd_linked_detach(void *child)
{
    auto &pool = wsd_pool();
    tt::SysvScopedLock lk(pool.mu);
    wsd_detach_locked(pool, child);
}

static void release_wsd_unk_node(void *p)
{
    if (p) static_cast<tt::ComBoxNode<IWSDUnknown> *>(p)->release();
}

static void release_wsd_ctx_node(void *p)
{
    if (p) static_cast<tt::ComBoxNode<IWSDXMLContextObj> *>(p)->release();
}

static void drain_wsd_nodes(void *p)
{
    auto *v = static_cast<std::vector<tt::ComBoxNode<IWSDUnknown> *> *>(p);
    if (!v) return;
    tt::UnwindUndo re_guard(v, drain_wsd_nodes);
    while (!v->empty()) {
        tt::ComBoxNode<IWSDUnknown> *n = v->back();
        v->pop_back();
        if (n) n->release();
    }
    re_guard.end();
    delete v;
}

class WsdDeviceHostImpl final : public IWSDDeviceHostObj {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string local_id_;
    tt::ComBoxNode<IWSDXMLContextObj> *ctx_ = nullptr;
    bool running_ = false;
    ULONGLONG inst_id_ = 0;
    std::unordered_map<std::u16string, tt::ComBoxNode<IWSDUnknown> *> services_;
    std::unordered_map<std::u16string, bool> discoverable_;
public:
    WsdDeviceHostImpl(std::u16string id, IWSDXMLContextObj *ctx)
        : local_id_(std::move(id)), ctx_(ctx ? tt::ComBoxNode<IWSDXMLContextObj>::retain(ctx) : nullptr)
    {}
    ~WsdDeviceHostImpl()
    {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<WsdDeviceHostImpl *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy);
        if (auto *c = self->ctx_) {
            self->ctx_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            c->release();
        }
        while (!self->services_.empty()) {
            auto it = self->services_.begin();
            tt::ComBoxNode<IWSDUnknown> *n = it->second;
            self->services_.erase(it);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (n) n->release();
        }
        retry.end();
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) override
    {
        if (!ppv || !tt::com_clear(ppv)) return HR_E_POINTER_;
        if (!riid) return HR_E_INVALIDARG_;
        if (guid_eq(riid, IID_IUnknown_WSD) || guid_eq(riid, IID_IWSDDeviceHost_WSD))
            return tt::com_publish(ppv, static_cast<IWSDDeviceHostObj *>(this), this);
        return HR_E_NOINTF_;
    }
    ULONG WINAPI AddRef() override { return ++ref_; }
    ULONG WINAPI Release() override
    {
        ULONG r = --ref_;
        if (!r) TT_COM_COLD(destroy(this));
        return r;
    }
    HRESULT WINAPI Init(const WCHAR *pszLocalId, IWSDXMLContextObj *pContext,
                        IWSDUnknown **ppHostAddresses, DWORD dwHostAddressCount) override
    {
        std::u16string s;
        if (!pszLocalId || !read_wstr_wsd(pszLocalId, s) || s.empty()) return HR_E_INVALIDARG_;
        if (pContext && !com_ptr_readable(pContext)) return HR_E_INVALIDARG_;
        if (dwHostAddressCount > 0) {
            size_t abytes = 0;
            if (!ppHostAddresses || !tt::checked_mul((size_t)dwHostAddressCount, sizeof(IWSDUnknown *), &abytes) ||
                !tt_mem_readable(ppHostAddresses, abytes))
                return HR_E_INVALIDARG_;
        }
        tt::SelfPin<WsdDeviceHostImpl> self_pin(this);
        tt::ComBoxNode<IWSDXMLContextObj> *next_ctx = pContext ? tt::ComBoxNode<IWSDXMLContextObj>::retain(pContext) : nullptr;
        if (pContext && !next_ctx) return HR_E_OUTOFMEM_;
        tt::ComBoxNode<IWSDXMLContextObj> *old_ctx = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            local_id_ = std::move(s);
            if (next_ctx) {
                old_ctx = ctx_;
                ctx_ = next_ctx;
            }
        }
        if (old_ctx) old_ctx->release();
        return HR_OK_;
    }
    HRESULT WINAPI Start(ULONGLONG ullInstanceId, const void *, void *) override
    {
        tt::ScopedLock lk(mu_);
        inst_id_ = ullInstanceId;
        running_ = true;
        return HR_OK_;
    }
    HRESULT WINAPI Stop() override { tt::ScopedLock lk(mu_); running_ = false; return HR_OK_; }
    HRESULT WINAPI Terminate() override
    {
        auto *v = new (std::nothrow) std::vector<tt::ComBoxNode<IWSDUnknown> *>();
        {
            tt::SysvScopedLock lk(mu_);
            running_ = false;
            discoverable_.clear();
            if (v && tt::try_vec_grow(*v, services_.size())) {
                for (auto &kv : services_) if (kv.second) v->push_back(kv.second);
                services_.clear();
            } else {
                delete v;
                v = nullptr;
            }
        }
        if (v) {
            drain_wsd_nodes(v);
        } else {
            for (;;) {
                tt::ComBoxNode<IWSDUnknown> *n = nullptr;
                {
                    tt::SysvScopedLock lk(mu_);
                    if (services_.empty()) break;
                    auto it = services_.begin();
                    n = it->second;
                    services_.erase(it);
                }
                if (n) n->release();
            }
        }
        return HR_OK_;
    }
    HRESULT WINAPI RegisterPortType(const void *p) override { return p ? HR_OK_ : HR_E_INVALIDARG_; }
    HRESULT WINAPI SetMetadata(const void *, const void *, const void *, const void *) override { return HR_OK_; }
    HRESULT WINAPI RegisterService(const WCHAR *pszServiceId, IWSDUnknown *pService) override
    {
        std::u16string id;
        if (!pszServiceId || !read_wstr_wsd(pszServiceId, id) || id.empty()) return HR_E_INVALIDARG_;
        if (pService && !com_ptr_readable(pService)) return HR_E_INVALIDARG_;
        tt::SelfPin<WsdDeviceHostImpl> self_pin(this);
        tt::ComBoxNode<IWSDUnknown> *box = pService ? tt::ComBoxNode<IWSDUnknown>::retain(pService) : nullptr;
        if (pService && !box) return HR_E_OUTOFMEM_;
        std::u16string id_disc;
        if (!tt::try_str_reserve(id_disc, id.size())) {
            if (box) box->release();
            return HR_E_OUTOFMEM_;
        }
        id_disc = id;
        tt::ComBoxNode<IWSDUnknown> *old = nullptr;
        bool oom = false;
        {
            tt::SysvScopedLock lk(mu_);
            auto sit = services_.find(id);
            auto dit = discoverable_.find(id);
            size_t need_s = 0, need_d = 0, total = 0;
            bool ok_p = true;
            if (sit == services_.end()) ok_p = ok_p && tt::hash_insert_probe_bytes(services_, &need_s);
            if (dit == discoverable_.end()) ok_p = ok_p && tt::hash_insert_probe_bytes(discoverable_, &need_d);
            if (!ok_p || __builtin_add_overflow(need_s, need_d, &total) || (total && !tt::try_alloc_probe(total))) {
                oom = true;
            } else {
                if (sit != services_.end()) { old = sit->second; sit->second = box; }
                else services_.emplace(std::move(id), box);
                if (dit != discoverable_.end()) dit->second = true;
                else discoverable_.emplace(std::move(id_disc), true);
            }
        }
        if (oom) { if (box) box->release(); return HR_E_OUTOFMEM_; }
        if (old) old->release();
        return HR_OK_;
    }
    HRESULT WINAPI RetireService(const WCHAR *pszServiceId) override
    {
        std::u16string id;
        if (!pszServiceId || !read_wstr_wsd(pszServiceId, id) || id.empty()) return HR_E_INVALIDARG_;
        tt::ComBoxNode<IWSDUnknown> *old = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            auto it = services_.find(id);
            if (it == services_.end()) return HR_E_INVALIDARG_;
            old = it->second;
            services_.erase(it);
            discoverable_.erase(id);
        }
        if (old) old->release();
        return HR_OK_;
    }
    HRESULT WINAPI AddDynamicService(const WCHAR *pszServiceId, const WCHAR *, const void *, const WSDXML_NAME_T *,
                                     const void *, IWSDUnknown *pService) override
    {
        return RegisterService(pszServiceId, pService);
    }
    HRESULT WINAPI RemoveDynamicService(const WCHAR *pszServiceId) override { return RetireService(pszServiceId); }
    HRESULT WINAPI SetServiceDiscoverable(const WCHAR *pszServiceId, BOOL fDiscoverable) override
    {
        std::u16string id;
        if (!pszServiceId || !read_wstr_wsd(pszServiceId, id) || id.empty()) return HR_E_INVALIDARG_;
        tt::SysvScopedLock lk(mu_);
        if (!services_.count(id)) return HR_E_INVALIDARG_;
        auto dit = discoverable_.find(id);
        if (dit != discoverable_.end()) dit->second = (fDiscoverable != 0);
        else {
            if (!tt::try_hash_insert_probe(discoverable_)) return HR_E_OUTOFMEM_;
            discoverable_.emplace(std::move(id), fDiscoverable != 0);
        }
        return HR_OK_;
    }
    HRESULT WINAPI SignalEvent(const WCHAR *pszServiceId, const void *, const void *) override
    {
        std::u16string id;
        if (!pszServiceId || !read_wstr_wsd(pszServiceId, id) || id.empty()) return HR_E_INVALIDARG_;
        tt::SysvScopedLock lk(mu_);
        return services_.count(id) ? HR_OK_ : HR_E_INVALIDARG_;
    }
    HRESULT WINAPI SignalEventRaw(const WCHAR *pszServiceId, const BYTE *pBody, ULONG cbBody, const void *) override
    {
        std::u16string id;
        if (!pszServiceId || !read_wstr_wsd(pszServiceId, id) || id.empty()) return HR_E_INVALIDARG_;
        if (cbBody && (!pBody || !tt_mem_readable(pBody, cbBody))) return HR_E_INVALIDARG_;
        tt::SysvScopedLock lk(mu_);
        return services_.count(id) ? HR_OK_ : HR_E_INVALIDARG_;
    }
    HRESULT WINAPI GetService(const WCHAR *pszServiceId, IWSDUnknown **ppService) override
    {
        if (!ppService || !tt::com_clear(ppService)) return HR_E_POINTER_;
        std::u16string id;
        if (!pszServiceId || !read_wstr_wsd(pszServiceId, id) || id.empty()) return HR_E_INVALIDARG_;
        tt::ComBoxNode<IWSDUnknown> *box = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            auto it = services_.find(id);
            if (it == services_.end()) return HR_E_FAIL_;
            box = it->second;
            if (box) box->pin();
        }
        HRESULT hr = HR_OK_;
        if (box) {
            tt::UnwindUndo undo(box, release_wsd_unk_node);
            IWSDUnknown *svc = box->ptr;
            if (svc) {
                if (!tt::com_addref_safe(svc)) {
                    hr = HR_E_FAIL_;
                } else if (!wsd_poke_ptr(ppService, svc)) {
                    tt::com_release_safe(svc);
                    hr = HR_E_POINTER_;
                }
            }
            undo.end();
            box->release();
        }
        return hr;
    }
    HRESULT WINAPI SetPostRegisterCallback(void *) override { return HR_OK_; }
};

class WsdDeviceProxyImpl final : public IWSDDeviceProxyObj {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::u16string device_id_;
    std::u16string local_id_;
    tt::ComBoxNode<IWSDUnknown> *addr_ = nullptr;
    tt::ComBoxNode<IWSDXMLContextObj> *ctx_ = nullptr;
public:
    WsdDeviceProxyImpl(std::u16string did, std::u16string lid, IWSDUnknown *addr, IWSDXMLContextObj *ctx)
        : device_id_(std::move(did)), local_id_(std::move(lid)),
          addr_(addr ? tt::ComBoxNode<IWSDUnknown>::retain(addr) : nullptr),
          ctx_(ctx ? tt::ComBoxNode<IWSDXMLContextObj>::retain(ctx) : nullptr)
    {}
    ~WsdDeviceProxyImpl()
    {
        tt::ComBoxNode<IWSDUnknown> *a = addr_;
        tt::ComBoxNode<IWSDXMLContextObj> *c = ctx_;
        addr_ = nullptr;
        ctx_ = nullptr;
        pthread_mutex_destroy(&mu_);
        tt::UnwindUndo u_c(c, release_wsd_ctx_node);
        if (a) a->release();
        u_c.end();
        if (c) c->release();
    }
    HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) override
    {
        if (!ppv || !tt::com_clear(ppv)) return HR_E_POINTER_;
        if (!riid) return HR_E_INVALIDARG_;
        if (guid_eq(riid, IID_IUnknown_WSD) || guid_eq(riid, IID_IWSDDeviceProxy_WSD))
            return tt::com_publish(ppv, static_cast<IWSDDeviceProxyObj *>(this), this);
        return HR_E_NOINTF_;
    }
    ULONG WINAPI AddRef() override { return ++ref_; }
    ULONG WINAPI Release() override
    {
        ULONG r = --ref_;
        if (!r) TT_COM_COLD({
            tt::ComBoxNode<IWSDUnknown> *a = addr_;
            tt::ComBoxNode<IWSDXMLContextObj> *c = ctx_;
            addr_ = nullptr;
            ctx_ = nullptr;
            delete this;
            tt::UnwindUndo u_c(c, release_wsd_ctx_node);
            if (a) a->release();
            u_c.end();
            if (c) c->release();
        });
        return r;
    }
    HRESULT WINAPI Init(const WCHAR *pszDeviceId, IWSDUnknown *pDeviceAddress, const WCHAR *pszLocalId,
                        IWSDXMLContextObj *pContext, IWSDDeviceProxyObj *) override
    {
        std::u16string did, lid;
        if (!pszDeviceId || !read_wstr_wsd(pszDeviceId, did) || did.empty()) return HR_E_INVALIDARG_;
        if (pszLocalId && !read_wstr_wsd(pszLocalId, lid)) return HR_E_INVALIDARG_;
        if (pDeviceAddress && !com_ptr_readable(pDeviceAddress)) return HR_E_INVALIDARG_;
        if (pContext && !com_ptr_readable(pContext)) return HR_E_INVALIDARG_;
        tt::SelfPin<WsdDeviceProxyImpl> self_pin(this);
        tt::ComBoxNode<IWSDUnknown> *next_a = pDeviceAddress ? tt::ComBoxNode<IWSDUnknown>::retain(pDeviceAddress) : nullptr;
        if (pDeviceAddress && !next_a) return HR_E_OUTOFMEM_;
        tt::UnwindUndo u_na(next_a, release_wsd_unk_node);
        tt::ComBoxNode<IWSDXMLContextObj> *next_c = pContext ? tt::ComBoxNode<IWSDXMLContextObj>::retain(pContext) : nullptr;
        if (pContext && !next_c) {
            u_na.end();
            if (next_a) next_a->release();
            return HR_E_OUTOFMEM_;
        }
        u_na.end();
        tt::ComBoxNode<IWSDUnknown> *old_a = nullptr;
        tt::ComBoxNode<IWSDXMLContextObj> *old_c = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            device_id_ = std::move(did);
            local_id_ = std::move(lid);
            old_a = addr_; addr_ = next_a;
            old_c = ctx_; ctx_ = next_c;
        }
        tt::UnwindUndo u_oc(old_c, release_wsd_ctx_node);
        if (old_a) old_a->release();
        u_oc.end();
        if (old_c) old_c->release();
        return HR_OK_;
    }
    HRESULT WINAPI BeginGetMetadata(void **ppResult) override
    {
        if (!ppResult || !tt::com_clear(ppResult)) return HR_E_POINTER_;
        return HR_E_FAIL_;
    }
    HRESULT WINAPI EndGetMetadata(void *) override { return HR_E_INVALIDARG_; }
    HRESULT WINAPI GetHostMetadata(const void **pp) override
    {
        if (!pp || !wsd_clear_cptr(pp)) return HR_E_POINTER_;
        return HR_E_FAIL_;
    }
    HRESULT WINAPI GetThisModelMetadata(const void **pp) override
    {
        if (!pp || !wsd_clear_cptr(pp)) return HR_E_POINTER_;
        return HR_E_FAIL_;
    }
    HRESULT WINAPI GetThisDeviceMetadata(const void **pp) override
    {
        if (!pp || !wsd_clear_cptr(pp)) return HR_E_POINTER_;
        return HR_E_FAIL_;
    }
    HRESULT WINAPI GetAllMetadata(const void **pp) override
    {
        if (!pp || !wsd_clear_cptr(pp)) return HR_E_POINTER_;
        return HR_E_FAIL_;
    }
    HRESULT WINAPI GetServiceProxyById(const WCHAR *id, void **pp) override
    {
        if (!pp || !tt::com_clear(pp)) return HR_E_POINTER_;
        std::u16string s;
        if (!id || !read_wstr_wsd(id, s) || s.empty()) return HR_E_INVALIDARG_;
        return HR_E_FAIL_;
    }
    HRESULT WINAPI GetServiceProxyByType(const WSDXML_NAME_T *t, void **pp) override
    {
        if (!pp || !tt::com_clear(pp)) return HR_E_POINTER_;
        if (!t || !tt_mem_readable(t, sizeof(*t))) return HR_E_INVALIDARG_;
        return HR_E_FAIL_;
    }
    HRESULT WINAPI GetEndpointProxy(void **pp) override
    {
        if (!pp || !tt::com_clear(pp)) return HR_E_POINTER_;
        return HR_E_FAIL_;
    }
};

class WsdOutboundAttachmentImpl final : public IWSDOutboundAttachmentObj {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<BYTE> data_;
    bool closed_ = false;
    bool aborted_ = false;
public:
    ~WsdOutboundAttachmentImpl() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) override
    {
        if (!ppv || !tt::com_clear(ppv)) return HR_E_POINTER_;
        if (!riid) return HR_E_INVALIDARG_;
        if (guid_eq(riid, IID_IUnknown_WSD) || guid_eq(riid, IID_IWSDAttachment_WSD) ||
            guid_eq(riid, IID_IWSDOutboundAttachment_WSD))
            return tt::com_publish(ppv, static_cast<IWSDOutboundAttachmentObj *>(this), this);
        return HR_E_NOINTF_;
    }
    ULONG WINAPI AddRef() override { return ++ref_; }
    ULONG WINAPI Release() override { ULONG r = --ref_; if (!r) TT_COM_DELETE_THIS(); return r; }
    HRESULT WINAPI Write(const BYTE *pBuffer, DWORD dwBytesToWrite, DWORD *pdwNumberOfBytesWritten) override
    {
        if (!pdwNumberOfBytesWritten || !wsd_poke_u32(pdwNumberOfBytesWritten, 0u)) return HR_E_POINTER_;
        if (dwBytesToWrite && (!pBuffer || !tt_mem_readable(pBuffer, dwBytesToWrite))) return HR_E_INVALIDARG_;
        std::vector<BYTE> copy;
        if (dwBytesToWrite) {
            if (!tt::try_vec_grow(copy, dwBytesToWrite)) return HR_E_OUTOFMEM_;
            copy.resize(dwBytesToWrite);
            if (!tt_probe_peek_copy(copy.data(), pBuffer, dwBytesToWrite)) return HR_E_INVALIDARG_;
        }
        size_t old_sz = 0;
        {
            tt::SysvScopedLock lk(mu_);
            if (closed_ || aborted_) return HR_E_FAIL_;
            old_sz = data_.size();
            if (!copy.empty()) {
                size_t new_sz = 0;
                if (!tt::checked_add(data_.size(), copy.size(), &new_sz) || !tt::try_vec_grow(data_, new_sz))
                    return HR_E_OUTOFMEM_;
                data_.insert(data_.end(), copy.begin(), copy.end());
            }
        }
        if (!wsd_poke_u32(pdwNumberOfBytesWritten, dwBytesToWrite)) {
            if (!copy.empty()) {
                tt::SysvScopedLock lk(mu_);
                if (!aborted_ && data_.size() == old_sz + copy.size())
                    data_.resize(old_sz);
            }
            return HR_E_POINTER_;
        }
        return HR_OK_;
    }
    HRESULT WINAPI Close() override { tt::ScopedLock lk(mu_); closed_ = true; return HR_OK_; }
    HRESULT WINAPI Abort() override { tt::ScopedLock lk(mu_); aborted_ = true; data_.clear(); return HR_OK_; }
};

class WsdHttpTransportImpl final : public IWSDHttpTransportObj {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    tt::ComBoxNode<IWSDUnknown> *addr_ = nullptr;
public:
    explicit WsdHttpTransportImpl(IWSDUnknown *addr)
        : addr_(addr ? tt::ComBoxNode<IWSDUnknown>::retain(addr) : nullptr) {}
    ~WsdHttpTransportImpl()
    {
        tt::ComBoxNode<IWSDUnknown> *a = addr_;
        addr_ = nullptr;
        pthread_mutex_destroy(&mu_);
        if (a) a->release();
    }
    HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) override
    {
        if (!ppv || !tt::com_clear(ppv)) return HR_E_POINTER_;
        if (!riid) return HR_E_INVALIDARG_;
        if (guid_eq(riid, IID_IUnknown_WSD) || guid_eq(riid, IID_IWSDHttpTransport_WSD))
            return tt::com_publish(ppv, static_cast<IWSDHttpTransportObj *>(this), this);
        return HR_E_NOINTF_;
    }
    ULONG WINAPI AddRef() override { return ++ref_; }
    ULONG WINAPI Release() override
    {
        ULONG r = --ref_;
        if (!r) TT_COM_COLD({
            tt::ComBoxNode<IWSDUnknown> *a = addr_;
            addr_ = nullptr;
            delete this;
            if (a) a->release();
        });
        return r;
    }
    HRESULT WINAPI GetAddress(IWSDUnknown **pp) override
    {
        if (!pp || !tt::com_clear(pp)) return HR_E_POINTER_;
        tt::ComBoxNode<IWSDUnknown> *box = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            box = addr_;
            if (box) box->pin();
        }
        if (!box) return HR_E_FAIL_;
        tt::UnwindUndo undo(box, release_wsd_unk_node);
        IWSDUnknown *a = box->ptr;
        HRESULT hr = HR_E_FAIL_;
        if (a) {
            if (tt::com_addref_safe(a)) {
                if (wsd_poke_ptr(pp, a)) {
                    hr = HR_OK_;
                } else {
                    tt::com_release_safe(a);
                    hr = HR_E_POINTER_;
                }
            }
        }
        undo.end();
        box->release();
        return hr;
    }
    HRESULT WINAPI SetAddress(IWSDUnknown *p) override
    {
        if (p && !com_ptr_readable(p)) return HR_E_INVALIDARG_;
        tt::SelfPin<WsdHttpTransportImpl> self_pin(this);
        tt::ComBoxNode<IWSDUnknown> *box = p ? tt::ComBoxNode<IWSDUnknown>::retain(p) : nullptr;
        if (p && !box) return HR_E_OUTOFMEM_;
        tt::ComBoxNode<IWSDUnknown> *old = nullptr;
        { tt::SysvScopedLock lk(mu_); old = addr_; addr_ = box; }
        if (old) old->release();
        return HR_OK_;
    }
    HRESULT WINAPI Stop() override { return HR_OK_; }
};

class WsdUdpTransportImpl final : public IWSDUdpTransportObj {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    tt::ComBoxNode<IWSDUnknown> *addr_ = nullptr;
    int sock_ = -1;
public:
    ~WsdUdpTransportImpl()
    {
        if (sock_ >= 0) close(sock_);
        tt::ComBoxNode<IWSDUnknown> *a = addr_;
        addr_ = nullptr;
        pthread_mutex_destroy(&mu_);
        if (a) a->release();
    }
    HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) override
    {
        if (!ppv || !tt::com_clear(ppv)) return HR_E_POINTER_;
        if (!riid) return HR_E_INVALIDARG_;
        if (guid_eq(riid, IID_IUnknown_WSD) || guid_eq(riid, IID_IWSDUdpTransport_WSD))
            return tt::com_publish(ppv, static_cast<IWSDUdpTransportObj *>(this), this);
        return HR_E_NOINTF_;
    }
    ULONG WINAPI AddRef() override { return ++ref_; }
    ULONG WINAPI Release() override
    {
        ULONG r = --ref_;
        if (!r) TT_COM_COLD({
            tt::ComBoxNode<IWSDUnknown> *a = addr_;
            addr_ = nullptr;
            delete this;
            if (a) a->release();
        });
        return r;
    }
    HRESULT WINAPI GetAddress(IWSDUnknown **pp) override
    {
        if (!pp || !tt::com_clear(pp)) return HR_E_POINTER_;
        tt::ComBoxNode<IWSDUnknown> *box = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            box = addr_;
            if (box) box->pin();
        }
        if (!box) return HR_E_FAIL_;
        tt::UnwindUndo undo(box, release_wsd_unk_node);
        IWSDUnknown *a = box->ptr;
        HRESULT hr = HR_E_FAIL_;
        if (a) {
            if (tt::com_addref_safe(a)) {
                if (wsd_poke_ptr(pp, a)) {
                    hr = HR_OK_;
                } else {
                    tt::com_release_safe(a);
                    hr = HR_E_POINTER_;
                }
            }
        }
        undo.end();
        box->release();
        return hr;
    }
    HRESULT WINAPI SetAddress(IWSDUnknown *p) override
    {
        if (p && !com_ptr_readable(p)) return HR_E_INVALIDARG_;
        tt::SelfPin<WsdUdpTransportImpl> self_pin(this);
        tt::ComBoxNode<IWSDUnknown> *box = p ? tt::ComBoxNode<IWSDUnknown>::retain(p) : nullptr;
        if (p && !box) return HR_E_OUTOFMEM_;
        tt::ComBoxNode<IWSDUnknown> *old = nullptr;
        { tt::SysvScopedLock lk(mu_); old = addr_; addr_ = box; }
        if (old) old->release();
        return HR_OK_;
    }
    HRESULT WINAPI Bind(IWSDUnknown *p) override
    {
        HRESULT hr = SetAddress(p);
        if (hr < 0) return hr;
        tt::SysvScopedLock lk(mu_);
        if (sock_ < 0) sock_ = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        return (sock_ >= 0) ? HR_OK_ : HR_E_FAIL_;
    }
    HRESULT WINAPI SendMessage(const BYTE *pData, DWORD cbData, IWSDUnknown *) override
    {
        if (cbData && (!pData || !tt_mem_readable(pData, cbData))) return HR_E_INVALIDARG_;
        tt::ScopedLock lk(mu_);
        return (sock_ >= 0 || cbData == 0) ? HR_OK_ : HR_E_FAIL_;
    }
    HRESULT WINAPI Stop() override
    {
        tt::SysvScopedLock lk(mu_);
        if (sock_ >= 0) { close(sock_); sock_ = -1; }
        return HR_OK_;
    }
};

class WsdMetadataAgentImpl final : public IWSDMetadataAgentObj {
    std::atomic<ULONG> ref_{1};
    tt::ComBoxNode<IWSDXMLContextObj> *ctx_ = nullptr;
public:
    explicit WsdMetadataAgentImpl(IWSDXMLContextObj *ctx)
        : ctx_(ctx ? tt::ComBoxNode<IWSDXMLContextObj>::retain(ctx) : nullptr) {}
    ~WsdMetadataAgentImpl()
    {
        tt::ComBoxNode<IWSDXMLContextObj> *c = ctx_;
        ctx_ = nullptr;
        if (c) c->release();
    }
    HRESULT WINAPI QueryInterface(const GUID_WSD *riid, void **ppv) override
    {
        if (!ppv || !tt::com_clear(ppv)) return HR_E_POINTER_;
        if (!riid) return HR_E_INVALIDARG_;
        if (guid_eq(riid, IID_IUnknown_WSD) || guid_eq(riid, IID_IWSDMetadataAgent_WSD))
            return tt::com_publish(ppv, static_cast<IWSDMetadataAgentObj *>(this), this);
        return HR_E_NOINTF_;
    }
    ULONG WINAPI AddRef() override { return ++ref_; }
    ULONG WINAPI Release() override
    {
        ULONG r = --ref_;
        if (!r) TT_COM_COLD({
            tt::ComBoxNode<IWSDXMLContextObj> *c = ctx_;
            ctx_ = nullptr;
            delete this;
            if (c) c->release();
        });
        return r;
    }
    HRESULT WINAPI GetXMLContext(IWSDXMLContextObj **ppCtx) override
    {
        if (!ppCtx || !tt::com_clear(ppCtx)) return HR_E_POINTER_;
        if (!ctx_ || !ctx_->ptr) return HR_E_FAIL_;
        tt::ComBoxNode<IWSDXMLContextObj> *c = ctx_;
        c->pin();
        tt::UnwindUndo undo(c, release_wsd_ctx_node);
        IWSDXMLContextObj *p = c->ptr;
        HRESULT hr = HR_E_FAIL_;
        if (tt::com_addref_safe(p)) {
            if (wsd_poke_ptr(ppCtx, p)) {
                hr = HR_OK_;
            } else {
                tt::com_release_safe(p);
                hr = HR_E_POINTER_;
            }
        }
        undo.end();
        c->release();
        return hr;
    }
};

} // namespace tt_wsd

namespace tt_query {

static const tt_wsd::GUID_WSD IID_IFilter_Q = {
    0x89BCB740u, 0x6119u, 0x101Au, { 0xBC, 0xB7, 0x00, 0xDD, 0x01, 0x06, 0x55, 0xAF }
};

struct FILTERREGION_Q {
    ULONG idChunk;
    ULONG cwcStart;
    ULONG cwcExtent;
};
static_assert(sizeof(FILTERREGION_Q) == 12, "FILTERREGION size");

struct IFilterObj {
    virtual HRESULT WINAPI QueryInterface(const tt_wsd::GUID_WSD *riid, void **ppv) = 0;
    virtual ULONG   WINAPI AddRef() = 0;
    virtual ULONG   WINAPI Release() = 0;
    virtual HRESULT WINAPI Init(ULONG grfFlags, ULONG cAttributes, const void *aAttributes, ULONG *pFlags) = 0;
    virtual HRESULT WINAPI GetChunk(void *pStat) = 0;
    virtual HRESULT WINAPI GetText(ULONG *pcwcBuffer, WCHAR *awcBuffer) = 0;
    virtual HRESULT WINAPI GetValue(void **ppPropValue) = 0;
    virtual HRESULT WINAPI BindRegion(FILTERREGION_Q origPos, const tt_wsd::GUID_WSD *riid, void **ppunk) = 0;
    virtual ~IFilterObj() = default;
};

class NullIFilterImpl final : public IFilterObj {
    std::atomic<ULONG> ref_{1};
public:
    HRESULT WINAPI QueryInterface(const tt_wsd::GUID_WSD *riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return (HRESULT)0x80004003u;
        if (!riid) return (HRESULT)0x80070057u;
        if (tt_wsd::guid_eq(riid, tt_wsd::IID_IUnknown_WSD) || tt_wsd::guid_eq(riid, IID_IFilter_Q))
            return tt::com_publish(ppv, static_cast<IFilterObj *>(this), this);
        return (HRESULT)0x80004002u; /* E_NOINTERFACE */
    }
    ULONG WINAPI AddRef() override { return ++ref_; }
    ULONG WINAPI Release() override { ULONG r = --ref_; if (!r) TT_COM_DELETE_THIS(); return r; }
    HRESULT WINAPI Init(ULONG grfFlags, ULONG cAttributes, const void *aAttributes, ULONG *pFlags) override
    {
        (void)grfFlags; (void)cAttributes; (void)aAttributes;
        if (pFlags && !wsd_poke_u32(pFlags, 0u)) return (HRESULT)0x80004003u;
        return 0;
    }
    HRESULT WINAPI GetChunk(void *pStat) override
    {
        (void)pStat;
        return (HRESULT)0x80041700u; /* FILTER_E_END_OF_CHUNKS */
    }
    HRESULT WINAPI GetText(ULONG *pcwcBuffer, WCHAR *awcBuffer) override
    {
        (void)awcBuffer;
        if (pcwcBuffer && !wsd_poke_u32(pcwcBuffer, 0u)) return (HRESULT)0x80004003u;
        return (HRESULT)0x80041701u; /* FILTER_E_NO_TEXT */
    }
    HRESULT WINAPI GetValue(void **ppPropValue) override
    {
        if (ppPropValue && !tt::com_clear(ppPropValue)) return (HRESULT)0x80004003u;
        return (HRESULT)0x80041702u; /* FILTER_E_NO_VALUES */
    }
    HRESULT WINAPI BindRegion(FILTERREGION_Q origPos, const tt_wsd::GUID_WSD *riid, void **ppunk) override
    {
        (void)origPos; (void)riid;
        if (ppunk && !tt::com_clear(ppunk)) return (HRESULT)0x80004003u;
        return (HRESULT)0x80004001u; /* E_NOTIMPL */
    }
};

} // namespace tt_query

namespace {

/* ---- Shared helpers ---- */
static bool read_wstr_u16(const WCHAR *p, std::u16string &out, size_t maxc = SIZE_MAX)
{
    return tt_read_guest_wstr(p, out, maxc, /*allow_null=*/true);
}

static bool read_astr_std(const char *p, std::string &out, size_t maxc = SIZE_MAX)
{
    return tt_read_guest_astr(p, out, maxc, /*allow_null=*/true);
}

static uint64_t monotonic_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

constexpr DWORD ERR_NOT_SUPPORTED_       = 50u;
constexpr DWORD ERR_INSUFFICIENT_BUFFER_ = 122u;
constexpr DWORD ERROR_INVALID_LEVEL      = 124u;
constexpr DWORD ERR_NO_MORE_ITEMS_       = 259u;
constexpr DWORD ERR_SERVICE_NOT_ACTIVE_  = 1062u;
constexpr DWORD ERR_NOT_FOUND_           = 1168u;
constexpr DWORD ERR_SHARING_VIOLATION_   = 32u;
constexpr DWORD ERR_CLUSTER_NODE_NOT_FOUND_ = 5042u;
constexpr HRESULT HR_E_NOINTF_           = (HRESULT)0x80004002u;
constexpr HRESULT HR_E_POINTER_          = (HRESULT)0x80004003u;
constexpr HRESULT HR_E_FAIL_             = (HRESULT)0x80004005u;
constexpr HRESULT HR_E_INVALIDARG_       = (HRESULT)0x80070057u;
constexpr HRESULT HR_E_OUTOFMEM_         = (HRESULT)0x8007000Eu;
constexpr HRESULT HR_E_NOTIMPL_          = (HRESULT)0x80004001u;
constexpr HRESULT HR_CLASS_NOT_AVAIL_    = (HRESULT)0x80040111u;

/* ============================================================================
 * 1. snmpapi.dll (45/45 Wine .spec — EXACT #pragma pack(4) Windows snmp.h ABI)
 * ============================================================================ */

#pragma pack(push, 4)
struct AsnOctetString_ {
    BYTE *stream;
    UINT  length;
    BOOL  dynamic;
};

struct AsnObjectIdentifier_ {
    UINT  idLength;
    UINT *ids;
};

struct AsnAny_ {
    BYTE asnType;
    union {
        int32_t              number;
        uint32_t             unsigned32;
        uint64_t             counter64;
        AsnOctetString_      string;
        AsnObjectIdentifier_ object;
        AsnOctetString_      bits;
        AsnOctetString_      address;
        uint32_t             counter;
        uint32_t             gauge;
        uint32_t             ticks;
        AsnOctetString_      arbitrary;
    } asnValue;
};

struct SnmpVarBind_ {
    AsnObjectIdentifier_ name;
    AsnAny_              value;
};

struct SnmpVarBindList_ {
    SnmpVarBind_ *list;
    UINT          len;
};
#pragma pack(pop)

#ifdef __x86_64__
static_assert(sizeof(AsnOctetString_) == 16);
static_assert(sizeof(AsnObjectIdentifier_) == 12);
static_assert(sizeof(AsnAny_) == 20);
static_assert(offsetof(AsnAny_, asnValue) == 4);
static_assert(sizeof(SnmpVarBind_) == 32);
static_assert(sizeof(SnmpVarBindList_) == 12);
#else
static_assert(sizeof(AsnOctetString_) == 12);
static_assert(sizeof(AsnObjectIdentifier_) == 8);
static_assert(sizeof(AsnAny_) == 16);
static_assert(offsetof(AsnAny_, asnValue) == 4);
static_assert(sizeof(SnmpVarBind_) == 24);
static_assert(sizeof(SnmpVarBindList_) == 8);
#endif

constexpr BYTE ASN_INTEGER_          = 0x02;
constexpr BYTE ASN_BITS_             = 0x03;
constexpr BYTE ASN_OCTETSTRING_      = 0x04;
constexpr BYTE ASN_NULL_             = 0x05;
constexpr BYTE ASN_OBJECTIDENTIFIER_ = 0x06;
constexpr BYTE ASN_IPADDRESS_        = 0x40;
constexpr BYTE ASN_COUNTER32_        = 0x41;
constexpr BYTE ASN_GAUGE32_          = 0x42;
constexpr BYTE ASN_TIMETICKS_        = 0x43;
constexpr BYTE ASN_OPAQUE_           = 0x44;
constexpr BYTE ASN_COUNTER64_        = 0x46;
constexpr BYTE ASN_UINTEGER32_       = 0x47;

struct SnmpTrapRecord {
    std::vector<UINT> enterprise;
    int32_t generic_trap = 0;
    int32_t specific_trap = 0;
    uint32_t timestamp = 0;
    BYTE agent_ip[4] = { 127, 0, 0, 1 };
    std::string community = "public";
    struct VbEntry {
        std::vector<UINT> oid;
        BYTE asn_type = ASN_NULL_;
        int32_t num32 = 0;
        uint64_t num64 = 0;
        std::vector<BYTE> octets;
        std::vector<UINT> val_oid;
    };
    std::vector<VbEntry> vbs;
};

struct SnmpApiState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::atomic<uint64_t> start_ms{ 0 };
    std::unordered_map<void *, size_t> allocs;
    DWORD log_level = 0;
    DWORD log_type = 0;
    std::vector<SnmpTrapRecord> trap_queue;
    size_t trap_head = 0;
    DWORD reported_events = 0;
    std::string last_debug_line;
};
template <class T>
struct LazySingleton {
    static inline T *ptr = nullptr;
    static WINAPI __attribute__((noinline, cold)) T *init_slow()
    {
        alignas(T) static unsigned char buf[sizeof(T)];
        static T *s = new (buf) T();
        __atomic_store_n(&ptr, s, __ATOMIC_RELEASE);
        return s;
    }
    static inline T &get()
    {
        T *p = __atomic_load_n(&ptr, __ATOMIC_ACQUIRE);
        return __builtin_expect(p != nullptr, 1) ? *p : *init_slow();
    }
};

static inline SnmpApiState &snmp_state() { return LazySingleton<SnmpApiState>::get(); }

static const UINT g_ms_enterprise_ids[12] = { 1, 3, 6, 1, 4, 1, 311, 1, 1, 3, 1, 1 };
struct EnterpriseOidSlab {
    AsnObjectIdentifier_ oid;
    UINT ids[12];
};
static EnterpriseOidSlab *g_ms_enterprise_slab = nullptr;

static AsnObjectIdentifier_ *snmp_ms_enterprise_oid(void)
{
    EnterpriseOidSlab *s = __atomic_load_n(&g_ms_enterprise_slab, __ATOMIC_ACQUIRE);
    if (s) return &s->oid;
    auto *p = static_cast<EnterpriseOidSlab *>(tt_heap_alloc(sizeof(EnterpriseOidSlab), false));
    if (!p) return nullptr;
    memcpy(p->ids, g_ms_enterprise_ids, sizeof(g_ms_enterprise_ids));
    p->oid.idLength = 12;
    p->oid.ids = p->ids;
    EnterpriseOidSlab *exp = nullptr;
    if (!__atomic_compare_exchange_n(&g_ms_enterprise_slab, &exp, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(p);
        return &exp->oid;
    }
    return &p->oid;
}

static WINAPI void *tt_SnmpUtilMemAlloc(UINT nBytes)
{
    size_t sz = nBytes ? (size_t)nBytes : 1u;
    void *p = calloc(1, sz);
    if (!p) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    bool ok = false;
    {
        auto &st = snmp_state();
        tt::SysvScopedLock lk(st.mu);
        if (tt::try_hash_insert_probe(st.allocs)) {
            st.allocs[p] = sz;
            ok = true;
        }
    }
    if (!ok) {
        free(p);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    return p;
}

static WINAPI void tt_SnmpUtilMemFree(void *pMem)
{
    if (!pMem) return;
    bool owned = false;
    {
        auto &st = snmp_state();
        tt::ScopedLock lk(st.mu);
        owned = st.allocs.erase(pMem) > 0;
    }
    if (owned) free(pMem);
}

static WINAPI void *tt_SnmpUtilMemReAlloc(void *pMem, UINT nBytes)
{
    if (!pMem) return tt_SnmpUtilMemAlloc(nBytes);
    if (nBytes == 0) { tt_SnmpUtilMemFree(pMem); return nullptr; }
    auto &st = snmp_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.allocs.find(pMem);
    if (it == st.allocs.end()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    size_t old_sz = it->second;
    void *np = realloc(pMem, (size_t)nBytes);
    if (!np) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    if ((size_t)nBytes > old_sz)
        memset((BYTE *)np + old_sz, 0, (size_t)nBytes - old_sz);
    if (np != pMem) {
        auto nh = st.allocs.extract(it);
        nh.key() = np;
        nh.mapped() = (size_t)nBytes;
        auto res = st.allocs.insert(std::move(nh));
        if (!res.inserted) res.position->second = (size_t)nBytes;
    } else {
        it->second = (size_t)nBytes;
    }
    return np;
}

static WINAPI INT tt_SnmpUtilOidNCmp(const AsnObjectIdentifier_ *pOid1, const AsnObjectIdentifier_ *pOid2, UINT nSubIds)
{
    if (!pOid1 || !pOid2 || !tt_mem_readable(pOid1, sizeof(*pOid1)) || !tt_mem_readable(pOid2, sizeof(*pOid2)))
        return 0;
    AsnObjectIdentifier_ o1{}, o2{};
    memcpy(&o1, pOid1, sizeof(o1));
    memcpy(&o2, pOid2, sizeof(o2));
    UINT cmp_len = std::min(nSubIds, std::min(o1.idLength, o2.idLength));
    if (cmp_len > 0) {
        size_t b = 0;
        if (!tt::checked_mul((size_t)cmp_len, sizeof(UINT), &b) ||
            !o1.ids || !o2.ids ||
            !tt_mem_readable(o1.ids, b) || !tt_mem_readable(o2.ids, b))
            return 0;
        for (UINT i = 0; i < cmp_len; i++) {
            UINT a = o1.ids[i], v = o2.ids[i];
            if (a < v) return -1;
            if (a > v) return 1;
        }
    }
    if (cmp_len == nSubIds) return 0;
    if (o1.idLength < o2.idLength) return -1;
    if (o1.idLength > o2.idLength) return 1;
    return 0;
}

static WINAPI INT tt_SnmpUtilOidCmp(const AsnObjectIdentifier_ *pOid1, const AsnObjectIdentifier_ *pOid2)
{
    if (!pOid1 || !pOid2 || !tt_mem_readable(pOid1, sizeof(*pOid1)) || !tt_mem_readable(pOid2, sizeof(*pOid2)))
        return 0;
    AsnObjectIdentifier_ o1{}, o2{};
    memcpy(&o1, pOid1, sizeof(o1));
    memcpy(&o2, pOid2, sizeof(o2));
    return tt_SnmpUtilOidNCmp(&o1, &o2, std::max(o1.idLength, o2.idLength));
}

static WINAPI INT tt_SnmpUtilOidCpy(AsnObjectIdentifier_ *pOidDst, const AsnObjectIdentifier_ *pOidSrc)
{
    if (!pOidDst || !pOidSrc || !tt_mem_writable(pOidDst, sizeof(*pOidDst)) ||
        !tt_mem_readable(pOidSrc, sizeof(*pOidSrc))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    AsnObjectIdentifier_ src = *pOidSrc;
    AsnObjectIdentifier_ tmp{};
    if (src.idLength == 0 || !src.ids) {
        *pOidDst = tmp;
        return 1;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)src.idLength, sizeof(UINT), &bytes) ||
        bytes > UINT_MAX || !tt_mem_readable(src.ids, bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    UINT *buf = (UINT *)tt_SnmpUtilMemAlloc((UINT)bytes);
    if (!buf) return 0;
    memcpy(buf, src.ids, bytes);
    tmp.ids = buf;
    tmp.idLength = src.idLength;
    *pOidDst = tmp;
    return 1;
}

static WINAPI INT tt_SnmpUtilOidAppend(AsnObjectIdentifier_ *pOidDst, const AsnObjectIdentifier_ *pOidSrc)
{
    if (!pOidDst || !pOidSrc || !tt_mem_readable(pOidSrc, sizeof(*pOidSrc))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    AsnObjectIdentifier_ src = *pOidSrc;
    if (src.idLength == 0 || !src.ids) return 1;
    if (!tt_mem_writable(pOidDst, sizeof(*pOidDst))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    AsnObjectIdentifier_ dst = *pOidDst;
    size_t src_bytes = 0, dst_bytes = 0, new_len = 0, total_bytes = 0;
    if (!tt::checked_mul((size_t)src.idLength, sizeof(UINT), &src_bytes) ||
        !tt_mem_readable(src.ids, src_bytes) ||
        !tt::checked_add((size_t)dst.idLength, (size_t)src.idLength, &new_len) ||
        new_len > UINT_MAX ||
        !tt::checked_mul(new_len, sizeof(UINT), &total_bytes) || total_bytes > UINT_MAX) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (dst.idLength > 0) {
        if (!dst.ids || !tt::checked_mul((size_t)dst.idLength, sizeof(UINT), &dst_bytes) ||
            !tt_mem_readable(dst.ids, dst_bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    }
    UINT *nb = (UINT *)tt_SnmpUtilMemAlloc((UINT)total_bytes);
    if (!nb) return 0;
    if (dst_bytes) memcpy(nb, dst.ids, dst_bytes);
    memcpy(nb + dst.idLength, src.ids, src_bytes);
    if (dst.ids) tt_SnmpUtilMemFree(dst.ids);
    pOidDst->ids = nb;
    pOidDst->idLength = (UINT)new_len;
    return 1;
}

static WINAPI void tt_SnmpUtilOidFree(AsnObjectIdentifier_ *pOid)
{
    if (!pOid || !tt_mem_writable(pOid, sizeof(*pOid))) return;
    if (pOid->ids) tt_SnmpUtilMemFree(pOid->ids);
    pOid->ids = nullptr;
    pOid->idLength = 0;
}

struct SnmpOidTls {
    char *buf = nullptr;
    size_t cap = 0;
    bool armed = false;
};
static pthread_key_t g_snmp_oid_tls_key;
static pthread_once_t g_snmp_oid_tls_once = PTHREAD_ONCE_INIT;
static bool g_snmp_oid_tls_key_ok = false;
static thread_local SnmpOidTls g_snmp_oid_tls;

static void snmp_oid_tls_dtor(void *p)
{
    auto *t = static_cast<SnmpOidTls *>(p);
    if (!t) return;
    if (t->buf) { tt_heap_free(t->buf); t->buf = nullptr; }
    t->cap = 0;
    t->armed = false;
}
static void snmp_oid_tls_key_init(void)
{
    g_snmp_oid_tls_key_ok = (pthread_key_create(&g_snmp_oid_tls_key, snmp_oid_tls_dtor) == 0);
}
static char *snmp_oid_tls_copy(const char *src, size_t len)
{
    if (!g_snmp_oid_tls.armed) {
        pthread_once(&g_snmp_oid_tls_once, snmp_oid_tls_key_init);
        if (!g_snmp_oid_tls_key_ok || pthread_setspecific(g_snmp_oid_tls_key, &g_snmp_oid_tls) != 0)
            return nullptr;
        g_snmp_oid_tls.armed = true;
    }
    size_t need = len + 1u;
    if (!g_snmp_oid_tls.buf || g_snmp_oid_tls.cap < need) {
        size_t alloc_sz = std::max<size_t>(need, 64u);
        char *p = static_cast<char *>(tt_heap_alloc(alloc_sz, false));
        if (!p) return nullptr;
        if (g_snmp_oid_tls.buf) tt_heap_free(g_snmp_oid_tls.buf);
        g_snmp_oid_tls.buf = p;
        g_snmp_oid_tls.cap = alloc_sz;
    }
    memcpy(g_snmp_oid_tls.buf, src, len);
    g_snmp_oid_tls.buf[len] = '\0';
    return g_snmp_oid_tls.buf;
}

static WINAPI char *tt_SnmpUtilIdsToA(const UINT *ids, UINT idLength)
{
    static constexpr char kNullOid[] = "<null oid>";
    if (!ids || idLength == 0)
        return snmp_oid_tls_copy(kNullOid, sizeof(kNullOid) - 1u);
    if (idLength > 257) idLength = 257;
    UINT snap[257];
    size_t bytes = (size_t)idLength * sizeof(UINT);
    if (!tt_mem_readable(ids, bytes) || !tt_peek_copy(snap, ids, bytes))
        return snmp_oid_tls_copy(kNullOid, sizeof(kNullOid) - 1u);
    std::string out;
    if (!tt::try_str_reserve(out, (size_t)idLength * 4u))
        return nullptr;
    char num[24];
    for (UINT i = 0; i < idLength; i++) {
        int n = snprintf(num, sizeof(num), i ? ".%d" : "%d", (INT)snap[i]);
        if (n <= 0) continue;
        if (!tt::try_str_reserve(out, out.size() + (size_t)n)) return nullptr;
        out.append(num, (size_t)n);
    }
    return snmp_oid_tls_copy(out.data(), out.size());
}

static WINAPI char *tt_SnmpUtilOidToA(const AsnObjectIdentifier_ *pOid)
{
    AsnObjectIdentifier_ oid{};
    if (!pOid || !tt_mem_readable(pOid, sizeof(*pOid)) || !tt_peek_copy(&oid, pOid, sizeof(oid)))
        return tt_SnmpUtilIdsToA(nullptr, 0);
    return tt_SnmpUtilIdsToA(oid.ids, oid.idLength);
}

static WINAPI INT tt_SnmpUtilOctetsNCmp(const AsnOctetString_ *p1, const AsnOctetString_ *p2, UINT nChars)
{
    if (!p1 || !p2 || !tt_mem_readable(p1, sizeof(*p1)) || !tt_mem_readable(p2, sizeof(*p2))) return 0;
    AsnOctetString_ s1{}, s2{};
    memcpy(&s1, p1, sizeof(s1));
    memcpy(&s2, p2, sizeof(s2));
    UINT c = std::min(nChars, std::min(s1.length, s2.length));
    if (c > 0) {
        if (!s1.stream || !s2.stream || !tt_mem_readable(s1.stream, c) || !tt_mem_readable(s2.stream, c))
            return 0;
        for (UINT i = 0; i < c; i++) {
            BYTE a = s1.stream[i], b = s2.stream[i];
            if (a != b) return (INT)a - (INT)b;
        }
    }
    if (c == nChars) return 0;
    if (s1.length < s2.length) return -1;
    if (s1.length > s2.length) return 1;
    return 0;
}

static WINAPI INT tt_SnmpUtilOctetsCmp(const AsnOctetString_ *p1, const AsnOctetString_ *p2)
{
    if (!p1 || !p2 || !tt_mem_readable(p1, sizeof(*p1)) || !tt_mem_readable(p2, sizeof(*p2))) return 0;
    AsnOctetString_ s1{}, s2{};
    memcpy(&s1, p1, sizeof(s1));
    memcpy(&s2, p2, sizeof(s2));
    return tt_SnmpUtilOctetsNCmp(&s1, &s2, std::max(s1.length, s2.length));
}

static WINAPI INT tt_SnmpUtilOctetsCpy(AsnOctetString_ *pDst, const AsnOctetString_ *pSrc)
{
    if (!pDst || !tt_mem_writable(pDst, sizeof(*pDst))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (!pSrc) {
        AsnOctetString_ empty{};
        *pDst = empty;
        return 1;
    }
    if (!tt_mem_readable(pSrc, sizeof(*pSrc))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    AsnOctetString_ src = *pSrc;
    AsnOctetString_ tmp{};
    if (src.length == 0) {
        *pDst = tmp;
        return 1;
    }
    if (!src.stream || !tt_mem_readable(src.stream, src.length)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    BYTE *buf = (BYTE *)tt_SnmpUtilMemAlloc(src.length);
    if (!buf) return 0;
    memcpy(buf, src.stream, src.length);
    tmp.stream = buf;
    tmp.length = src.length;
    tmp.dynamic = TRUE;
    *pDst = tmp;
    return 1;
}

static WINAPI void tt_SnmpUtilOctetsFree(AsnOctetString_ *pOct)
{
    if (!pOct || !tt_mem_writable(pOct, sizeof(*pOct))) return;
    if (pOct->dynamic && pOct->stream) tt_SnmpUtilMemFree(pOct->stream);
    pOct->stream = nullptr;
    pOct->length = 0;
    pOct->dynamic = FALSE;
}

static WINAPI INT tt_SnmpUtilAsnAnyCpy(AsnAny_ *pDst, const AsnAny_ *pSrc)
{
    if (!pDst || !pSrc || !tt_mem_writable(pDst, sizeof(*pDst)) || !tt_mem_readable(pSrc, sizeof(*pSrc))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    AsnAny_ src = *pSrc;
    AsnAny_ tmp{};
    tmp.asnType = src.asnType;
    switch (src.asnType) {
    case ASN_INTEGER_:
    case ASN_COUNTER32_:
    case ASN_GAUGE32_:
    case ASN_TIMETICKS_:
    case ASN_UINTEGER32_:
        tmp.asnValue.unsigned32 = src.asnValue.unsigned32;
        break;
    case ASN_COUNTER64_:
        tmp.asnValue.counter64 = src.asnValue.counter64;
        break;
    case ASN_OCTETSTRING_:
    case ASN_BITS_:
    case ASN_IPADDRESS_:
    case ASN_OPAQUE_:
        if (!tt_SnmpUtilOctetsCpy(&tmp.asnValue.string, &src.asnValue.string)) return 0;
        break;
    case ASN_OBJECTIDENTIFIER_:
        if (!tt_SnmpUtilOidCpy(&tmp.asnValue.object, &src.asnValue.object)) return 0;
        break;
    case ASN_NULL_:
    default:
        break;
    }
    *pDst = tmp;
    return 1;
}

static WINAPI void tt_SnmpUtilAsnAnyFree(AsnAny_ *pAny)
{
    if (!pAny || !tt_mem_writable(pAny, sizeof(*pAny))) return;
    switch (pAny->asnType) {
    case ASN_OCTETSTRING_:
    case ASN_BITS_:
    case ASN_IPADDRESS_:
    case ASN_OPAQUE_:
        tt_SnmpUtilOctetsFree(&pAny->asnValue.string);
        break;
    case ASN_OBJECTIDENTIFIER_:
        tt_SnmpUtilOidFree(&pAny->asnValue.object);
        break;
    default:
        break;
    }
    pAny->asnType = ASN_NULL_;
}

static WINAPI INT tt_SnmpUtilVarBindCpy(SnmpVarBind_ *pDst, const SnmpVarBind_ *pSrc)
{
    if (!pDst || !pSrc || !tt_mem_writable(pDst, sizeof(*pDst)) || !tt_mem_readable(pSrc, sizeof(*pSrc))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    SnmpVarBind_ src = *pSrc;
    SnmpVarBind_ tmp{};
    if (!tt_SnmpUtilOidCpy(&tmp.name, &src.name)) return 0;
    if (!tt_SnmpUtilAsnAnyCpy(&tmp.value, &src.value)) {
        tt_SnmpUtilOidFree(&tmp.name);
        return 0;
    }
    *pDst = tmp;
    return 1;
}

static WINAPI void tt_SnmpUtilVarBindFree(SnmpVarBind_ *pVb)
{
    if (!pVb || !tt_mem_writable(pVb, sizeof(*pVb))) return;
    tt_SnmpUtilOidFree(&pVb->name);
    tt_SnmpUtilAsnAnyFree(&pVb->value);
}

static WINAPI INT tt_SnmpUtilVarBindListCpy(SnmpVarBindList_ *pDst, const SnmpVarBindList_ *pSrc)
{
    if (!pDst || !pSrc || !tt_mem_writable(pDst, sizeof(*pDst)) || !tt_mem_readable(pSrc, sizeof(*pSrc))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    SnmpVarBindList_ src = *pSrc;
    SnmpVarBindList_ tmp{};
    if (src.len == 0) {
        *pDst = tmp;
        return 1;
    }
    size_t bytes = 0;
    if (!src.list || !tt::checked_mul((size_t)src.len, sizeof(SnmpVarBind_), &bytes) ||
        bytes > UINT_MAX || !tt_mem_readable(src.list, bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    auto *arr = (SnmpVarBind_ *)tt_SnmpUtilMemAlloc((UINT)bytes);
    if (!arr) return 0;
    for (UINT i = 0; i < src.len; i++) {
        if (!tt_SnmpUtilVarBindCpy(&arr[i], &src.list[i])) {
            for (UINT j = 0; j < i; j++) tt_SnmpUtilVarBindFree(&arr[j]);
            tt_SnmpUtilMemFree(arr);
            return 0;
        }
    }
    tmp.list = arr;
    tmp.len = src.len;
    *pDst = tmp;
    return 1;
}

static WINAPI void tt_SnmpUtilVarBindListFree(SnmpVarBindList_ *pVbl)
{
    if (!pVbl || !tt_mem_writable(pVbl, sizeof(*pVbl))) return;
    SnmpVarBindList_ vbl = *pVbl;
    pVbl->list = nullptr;
    pVbl->len = 0;
    if (vbl.list) {
        size_t bytes = 0;
        if (tt::checked_mul((size_t)vbl.len, sizeof(SnmpVarBind_), &bytes) &&
            tt_mem_writable(vbl.list, bytes)) {
            for (UINT i = 0; i < vbl.len; i++) tt_SnmpUtilVarBindFree(&vbl.list[i]);
        }
        tt_SnmpUtilMemFree(vbl.list);
    }
}

static bool snmp_parse_hex_byte(char hi, char lo, BYTE *out)
{
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    int a = val(hi), b = val(lo);
    if (a < 0 || b < 0) return false;
    *out = (BYTE)((a << 4) | b);
    return true;
}

static bool snmp_push_trap(const AsnObjectIdentifier_ *ent, DWORD gen, DWORD spec, DWORD ts, const SnmpVarBindList_ *vbl)
{
    SnmpTrapRecord rec;
    if (ent) {
        AsnObjectIdentifier_ es{};
        if (!tt_mem_readable(ent, sizeof(es)) || !tt_peek_copy(&es, ent, sizeof(es))) return false;
        if (es.idLength > 0) {
            size_t b = 0;
            if (!es.ids || !tt::checked_mul((size_t)es.idLength, sizeof(UINT), &b) ||
                !tt_mem_readable(es.ids, b) || !tt::try_vec_grow(rec.enterprise, es.idLength))
                return false;
            rec.enterprise.resize(es.idLength);
            if (!tt_peek_copy(rec.enterprise.data(), es.ids, b)) return false;
        }
    } else {
        if (!tt::try_vec_grow(rec.enterprise, 12u)) return false;
        rec.enterprise.assign(g_ms_enterprise_ids, g_ms_enterprise_ids + 12);
    }
    rec.generic_trap = (int32_t)gen;
    rec.specific_trap = (int32_t)spec;
    rec.timestamp = ts;
    if (vbl) {
        SnmpVarBindList_ vs{};
        if (!tt_mem_readable(vbl, sizeof(vs)) || !tt_peek_copy(&vs, vbl, sizeof(vs))) return false;
        if (vs.len > 0) {
            size_t b = 0;
            if (!vs.list || !tt::checked_mul((size_t)vs.len, sizeof(SnmpVarBind_), &b) ||
                !tt_mem_readable(vs.list, b))
                return false;
            std::vector<SnmpVarBind_> vbs_snap;
            if (!tt::try_vec_grow(vbs_snap, vs.len) || !tt::try_vec_grow(rec.vbs, vs.len))
                return false;
            vbs_snap.resize(vs.len);
            if (!tt_peek_copy(vbs_snap.data(), vs.list, b)) return false;
            for (const SnmpVarBind_ &vb : vbs_snap) {
                SnmpTrapRecord::VbEntry ve;
                if (vb.name.idLength > 0) {
                    size_t nb = 0;
                    if (!vb.name.ids || vb.name.idLength > 128u ||
                        !tt::checked_mul((size_t)vb.name.idLength, sizeof(UINT), &nb) || !tt_mem_readable(vb.name.ids, nb) ||
                        !tt::try_vec_grow(ve.oid, vb.name.idLength))
                        return false;
                    ve.oid.resize(vb.name.idLength);
                    if (!tt_peek_copy(ve.oid.data(), vb.name.ids, nb)) return false;
                }
                ve.asn_type = vb.value.asnType;
                switch (ve.asn_type) {
                case ASN_INTEGER_:
                case ASN_COUNTER32_:
                case ASN_GAUGE32_:
                case ASN_TIMETICKS_:
                case ASN_UINTEGER32_:
                    ve.num32 = vb.value.asnValue.number;
                    break;
                case ASN_COUNTER64_:
                    ve.num64 = vb.value.asnValue.counter64;
                    break;
                case ASN_OCTETSTRING_:
                case ASN_BITS_:
                case ASN_IPADDRESS_:
                case ASN_OPAQUE_:
                    if (vb.value.asnValue.string.length > 0 && vb.value.asnValue.string.stream &&
                        tt_mem_readable(vb.value.asnValue.string.stream, vb.value.asnValue.string.length)) {
                        if (!tt::try_vec_grow(ve.octets, vb.value.asnValue.string.length)) return false;
                        ve.octets.resize(vb.value.asnValue.string.length);
                        if (!tt_peek_copy(ve.octets.data(), vb.value.asnValue.string.stream, vb.value.asnValue.string.length))
                            return false;
                    }
                    break;
                case ASN_OBJECTIDENTIFIER_:
                    if (vb.value.asnValue.object.idLength > 0) {
                        size_t ob = 0;
                        if (!vb.value.asnValue.object.ids || vb.value.asnValue.object.idLength > 128u ||
                            !tt::checked_mul((size_t)vb.value.asnValue.object.idLength, sizeof(UINT), &ob) ||
                            !tt_mem_readable(vb.value.asnValue.object.ids, ob) ||
                            !tt::try_vec_grow(ve.val_oid, vb.value.asnValue.object.idLength))
                            return false;
                        ve.val_oid.resize(vb.value.asnValue.object.idLength);
                        if (!tt_peek_copy(ve.val_oid.data(), vb.value.asnValue.object.ids, ob)) return false;
                    }
                    break;
                default:
                    break;
                }
                rec.vbs.push_back(std::move(ve));
            }
        }
    }
    auto &st = snmp_state();
    tt::SysvScopedLock lk(st.mu);
    if (!tt::try_vec_grow(st.trap_queue, st.trap_queue.size() + 1u))
        return false;
    st.trap_queue.push_back(std::move(rec));
    return true;
}

static bool snmp_pop_trap(SnmpTrapRecord &out)
{
    auto &st = snmp_state();
    tt::SysvScopedLock lk(st.mu);
    if (st.trap_head >= st.trap_queue.size()) return false;
    out = std::move(st.trap_queue[st.trap_head++]);
    if (st.trap_head >= st.trap_queue.size()) {
        st.trap_queue.clear();
        st.trap_head = 0;
    } else if (st.trap_head >= 64u && st.trap_head * 2u >= st.trap_queue.size()) {
        st.trap_queue.erase(st.trap_queue.begin(), st.trap_queue.begin() + (ptrdiff_t)st.trap_head);
        st.trap_head = 0;
    }
    return true;
}

static bool snmp_materialize_trap_vbl(const SnmpTrapRecord &rec, SnmpVarBindList_ *out_vbl)
{
    if (!out_vbl) return true;
    out_vbl->list = nullptr;
    out_vbl->len = 0;
    if (rec.vbs.empty()) return true;
    size_t bytes = 0;
    if (!tt::checked_mul(rec.vbs.size(), sizeof(SnmpVarBind_), &bytes)) return false;
    auto *arr = (SnmpVarBind_ *)tt_SnmpUtilMemAlloc((UINT)bytes);
    if (!arr) return false;
    for (size_t i = 0; i < rec.vbs.size(); i++) {
        const auto &ve = rec.vbs[i];
        if (!ve.oid.empty()) {
            UINT *ob = (UINT *)tt_SnmpUtilMemAlloc((UINT)(ve.oid.size() * sizeof(UINT)));
            if (!ob) { out_vbl->list = arr; out_vbl->len = (UINT)i; tt_SnmpUtilVarBindListFree(out_vbl); return false; }
            memcpy(ob, ve.oid.data(), ve.oid.size() * sizeof(UINT));
            arr[i].name.ids = ob;
            arr[i].name.idLength = (UINT)ve.oid.size();
        }
        arr[i].value.asnType = ve.asn_type;
        switch (ve.asn_type) {
        case ASN_INTEGER_:
        case ASN_COUNTER32_:
        case ASN_GAUGE32_:
        case ASN_TIMETICKS_:
        case ASN_UINTEGER32_:
            arr[i].value.asnValue.number = ve.num32;
            break;
        case ASN_COUNTER64_:
            arr[i].value.asnValue.counter64 = ve.num64;
            break;
        case ASN_OCTETSTRING_:
        case ASN_BITS_:
        case ASN_IPADDRESS_:
        case ASN_OPAQUE_:
            if (!ve.octets.empty()) {
                BYTE *sb = (BYTE *)tt_SnmpUtilMemAlloc((UINT)ve.octets.size());
                if (!sb) { out_vbl->list = arr; out_vbl->len = (UINT)(i + 1); tt_SnmpUtilVarBindListFree(out_vbl); return false; }
                memcpy(sb, ve.octets.data(), ve.octets.size());
                arr[i].value.asnValue.string.stream = sb;
                arr[i].value.asnValue.string.length = (UINT)ve.octets.size();
                arr[i].value.asnValue.string.dynamic = TRUE;
            }
            break;
        case ASN_OBJECTIDENTIFIER_:
            if (!ve.val_oid.empty()) {
                UINT *ob = (UINT *)tt_SnmpUtilMemAlloc((UINT)(ve.val_oid.size() * sizeof(UINT)));
                if (!ob) { out_vbl->list = arr; out_vbl->len = (UINT)(i + 1); tt_SnmpUtilVarBindListFree(out_vbl); return false; }
                memcpy(ob, ve.val_oid.data(), ve.val_oid.size() * sizeof(UINT));
                arr[i].value.asnValue.object.ids = ob;
                arr[i].value.asnValue.object.idLength = (UINT)ve.val_oid.size();
            }
            break;
        default:
            break;
        }
    }
    out_vbl->list = arr;
    out_vbl->len = (UINT)rec.vbs.size();
    return true;
}

static WINAPI void tt_SnmpUtilPrintOid(const AsnObjectIdentifier_ *pOid)
{
    const char *s = tt_SnmpUtilOidToA(pOid);
    auto &st = snmp_state();
    tt::SysvScopedLock lk(st.mu);
    st.last_debug_line = s ? s : "<null oid>";
}

static WINAPI void tt_SnmpUtilPrintAsnAny(const AsnAny_ *pAny)
{
    std::string line;
    if (!pAny || !tt_mem_readable(pAny, sizeof(*pAny))) {
        line = "<null any>";
    } else {
        char buf[64];
        switch (pAny->asnType) {
        case ASN_INTEGER_:
            snprintf(buf, sizeof(buf), "INTEGER %d", pAny->asnValue.number);
            line = buf;
            break;
        case ASN_COUNTER32_:
        case ASN_GAUGE32_:
        case ASN_TIMETICKS_:
        case ASN_UINTEGER32_:
            snprintf(buf, sizeof(buf), "UINT32 %u", pAny->asnValue.unsigned32);
            line = buf;
            break;
        case ASN_COUNTER64_:
            snprintf(buf, sizeof(buf), "COUNTER64 %llu", (unsigned long long)pAny->asnValue.counter64);
            line = buf;
            break;
        case ASN_OBJECTIDENTIFIER_:
            line = std::string("OID ") + tt_SnmpUtilOidToA(&pAny->asnValue.object);
            break;
        case ASN_OCTETSTRING_:
        case ASN_BITS_:
        case ASN_IPADDRESS_:
        case ASN_OPAQUE_:
            snprintf(buf, sizeof(buf), "OCTETS len=%u", pAny->asnValue.string.length);
            line = buf;
            break;
        default:
            line = "NULL";
            break;
        }
    }
    auto &st = snmp_state();
    tt::SysvScopedLock lk(st.mu);
    st.last_debug_line = std::move(line);
}

static CDECL void tt_SnmpUtilDbgPrint(INT nLogLevel, const char *szFormat, ...)
{
    DWORD cur_level = 0;
    {
        auto &st = snmp_state();
        tt::SysvScopedLock lk(st.mu);
        cur_level = st.log_level;
    }
    if (nLogLevel < 0 || (DWORD)nLogLevel > cur_level) return;
    std::string fmt;
    if (!szFormat || !read_astr_std(szFormat, fmt)) return;
    char out[512] = {};
    tt_va_list ap;
    tt_va_start(ap, szFormat);
    tt_dbg_vsnprintf(out, sizeof(out), fmt.c_str(), (const void *)ap);
    tt_va_end(ap);
    out[sizeof(out) - 1] = '\0';
    auto &st = snmp_state();
    tt::SysvScopedLock lk(st.mu);
    st.last_debug_line = out;
}

static WINAPI DWORD tt_SnmpSvcGetUptime(void)
{
    auto &st = snmp_state();
    uint64_t now = monotonic_ms();
    uint64_t start = st.start_ms.load(std::memory_order_relaxed);
    return (DWORD)((now >= start ? (now - start) : 0u) / 10u); /* centiseconds */
}
static WINAPI void tt_SnmpSvcInitUptime(void)
{
    auto &st = snmp_state();
    st.start_ms.store(monotonic_ms(), std::memory_order_relaxed);
}
static WINAPI AsnObjectIdentifier_ *tt_SnmpSvcGetEnterpriseOID(void) { return snmp_ms_enterprise_oid(); }
static WINAPI void tt_SnmpSvcSetLogLevel(INT level)
{ auto &st = snmp_state(); tt::ScopedLock lk(st.mu); st.log_level = (DWORD)level; }
static WINAPI void tt_SnmpSvcSetLogType(INT type)
{ auto &st = snmp_state(); tt::ScopedLock lk(st.mu); st.log_type = (DWORD)type; }

static WINAPI void tt_SnmpSvcBufRevInPlace(BYTE *buf, UINT len)
{
    if (!buf || len <= 1 || !tt_mem_writable(buf, len)) return;
    for (UINT i = 0; i < len / 2; i++) std::swap(buf[i], buf[len - 1 - i]);
}
static WINAPI void tt_SnmpSvcBufRevAndCpy(BYTE *dst, const BYTE *src, UINT len)
{
    if (!dst || !src || len == 0 || !tt_mem_readable(src, len) || !tt_mem_writable(dst, len)) return;
    for (UINT i = 0; i < len; i++) dst[i] = src[len - 1 - i];
}

static WINAPI BOOL tt_SnmpSvcAddrIsIpx(const char *addr, char *netNum, char *nodeNum)
{
    std::string s;
    if (!addr || !read_astr_std(addr, s)) return FALSE;
    /* IPX format: 8 hex digits (net) + '.' or ':' + 12 hex digits (node) */
    if (s.size() != 21 || (s[8] != '.' && s[8] != ':')) return FALSE;
    BYTE net[4], node[6];
    for (int i = 0; i < 4; i++) {
        if (!snmp_parse_hex_byte(s[i * 2], s[i * 2 + 1], &net[i])) return FALSE;
    }
    for (int i = 0; i < 6; i++) {
        if (!snmp_parse_hex_byte(s[9 + i * 2], s[9 + i * 2 + 1], &node[i])) return FALSE;
    }
    if (netNum) {
        if (!tt_mem_writable(netNum, 4)) return FALSE;
        memcpy(netNum, net, 4);
    }
    if (nodeNum) {
        if (!tt_mem_writable(nodeNum, 6)) return FALSE;
        memcpy(nodeNum, node, 6);
    }
    return TRUE;
}

static WINAPI BOOL tt_SnmpSvcAddrToSocket(const char *addr, void *sockAddr)
{
    std::string s;
    if (!addr || !sockAddr || !read_astr_std(addr, s) || s.empty() || !tt_mem_writable(sockAddr, 16))
        return FALSE;
    BYTE sa[16] = {};
    char ipx_net[4], ipx_node[6];
    if (tt_SnmpSvcAddrIsIpx(s.c_str(), ipx_net, ipx_node)) {
        WORD fam = 6; /* AF_IPX */
        WORD port = htons(36879);
        memcpy(sa, &fam, 2);
        memcpy(sa + 2, ipx_net, 4);
        memcpy(sa + 6, ipx_node, 6);
        memcpy(sa + 12, &port, 2);
        memcpy(sockAddr, sa, 16);
        return TRUE;
    }
    std::string host = s;
    WORD port = 161;
    size_t colon = s.rfind(':');
    if (colon != std::string::npos && s.find(':') == colon) {
        host = s.substr(0, colon);
        unsigned long p = strtoul(s.c_str() + colon + 1, nullptr, 10);
        if (p == 0 || p > 65535u) return FALSE;
        port = (WORD)p;
    }
    unsigned char v4[4] = {};
    if (host == "localhost" || host == "LOCALHOST") {
        v4[0] = 127; v4[1] = 0; v4[2] = 0; v4[3] = 1;
    } else if (inet_pton(AF_INET, host.c_str(), v4) != 1) {
        return FALSE;
    }
    WORD fam = 2; /* AF_INET */
    WORD nport = htons(port);
    memcpy(sa, &fam, 2);
    memcpy(sa + 2, &nport, 2);
    memcpy(sa + 4, v4, 4);
    memcpy(sockAddr, sa, 16);
    return TRUE;
}

/* Minimal ASN.1 BER helpers shared by snmpapi SnmpSvcEncode/Decode and wsnmp32 */
static bool ber_check_cap(std::vector<BYTE> &out, size_t add)
{
    size_t need = 0;
    return tt::checked_add(out.size(), add, &need) && tt::try_vec_grow(out, need);
}

static bool ber_push_len(std::vector<BYTE> &out, size_t len)
{
    if (len < 0x80) {
        if (!ber_check_cap(out, 1)) return false;
        out.push_back((BYTE)len);
        return true;
    }
    BYTE tmp[sizeof(size_t)];
    size_t n = 0;
    for (size_t v = len; v > 0; v >>= 8) tmp[n++] = (BYTE)(v & 0xFF);
    if (!ber_check_cap(out, 1 + n)) return false;
    out.push_back((BYTE)(0x80u | n));
    for (size_t i = n; i-- > 0;) out.push_back(tmp[i]);
    return true;
}

static bool ber_read_tlv(const BYTE *buf, size_t len, size_t &pos, BYTE &tag, const BYTE *&val, size_t &vlen)
{
    if (pos > len || len - pos < 2) return false;
    tag = buf[pos++];
    BYTE l0 = buf[pos++];
    if (l0 < 0x80) {
        vlen = l0;
    } else {
        size_t nbytes = l0 & 0x7Fu;
        if (nbytes == 0 || nbytes > sizeof(size_t) || len - pos < nbytes) return false;
        vlen = 0;
        for (size_t i = 0; i < nbytes; i++) vlen = (vlen << 8) | buf[pos++];
    }
    if (vlen > len - pos) return false;
    val = buf + pos;
    pos += vlen;
    return true;
}

static bool ber_push_int(std::vector<BYTE> &out, BYTE tag, int64_t v)
{
    BYTE tmp[9];
    int n = 0;
    bool neg = v < 0;
    uint64_t uv = (uint64_t)v;
    do {
        tmp[n++] = (BYTE)(uv & 0xFF);
        uv >>= 8;
        if (neg) uv |= 0xFF00000000000000ull;
    } while ((neg ? (uv != ~0ull || (tmp[n - 1] & 0x80) == 0) : (uv != 0 || (tmp[n - 1] & 0x80) != 0)) && n < 8);
    if (!ber_check_cap(out, 2u + (size_t)n)) return false;
    out.push_back(tag);
    out.push_back((BYTE)n);
    for (int i = n - 1; i >= 0; i--) out.push_back(tmp[i]);
    return true;
}

static bool ber_parse_int(const BYTE *val, size_t vlen, int64_t &out)
{
    if (!val || vlen == 0 || vlen > 8) return false;
    uint64_t uv = (val[0] & 0x80u) ? ~0ull : 0ull;
    for (size_t i = 0; i < vlen; i++) uv = (uv << 8) | val[i];
    out = (int64_t)uv;
    return true;
}

static bool ber_push_oid(std::vector<BYTE> &out, const uint32_t *ids, size_t count)
{
    std::vector<BYTE> body;
    if (count >= 2) {
        uint64_t first = (uint64_t)ids[0] * 40u + (uint64_t)ids[1];
        BYTE enc[10]; int k = 0;
        enc[k++] = (BYTE)(first & 0x7F); first >>= 7;
        while (first) { enc[k++] = (BYTE)((first & 0x7F) | 0x80); first >>= 7; }
        if (!ber_check_cap(body, (size_t)k)) return false;
        for (int i = k - 1; i >= 0; i--) body.push_back(enc[i]);
        for (size_t j = 2; j < count; j++) {
            uint32_t sub = ids[j];
            k = 0;
            enc[k++] = (BYTE)(sub & 0x7F); sub >>= 7;
            while (sub) { enc[k++] = (BYTE)((sub & 0x7F) | 0x80); sub >>= 7; }
            if (!ber_check_cap(body, (size_t)k)) return false;
            for (int i = k - 1; i >= 0; i--) body.push_back(enc[i]);
        }
    }
    if (!ber_check_cap(out, 1)) return false;
    out.push_back(ASN_OBJECTIDENTIFIER_);
    if (!ber_push_len(out, body.size()) || !ber_check_cap(out, body.size())) return false;
    out.insert(out.end(), body.begin(), body.end());
    return true;
}

static bool ber_parse_oid(const BYTE *val, size_t vlen, std::vector<uint32_t> &out)
{
    out.clear();
    if (vlen == 0) return true;
    size_t i = 0;
    uint64_t first = 0;
    bool first_ended = false;
    while (i < vlen) {
        BYTE b = val[i++];
        first = (first << 7) | (b & 0x7Fu);
        if (first > 0xFFFFFFFFull + 80ull) return false;
        if ((b & 0x80) == 0) { first_ended = true; break; }
    }
    if (!first_ended) return false;
    if (!tt::try_vec_grow(out, out.size() + 2)) return false;
    if (first < 40) { out.push_back(0); out.push_back((uint32_t)first); }
    else if (first < 80) { out.push_back(1); out.push_back((uint32_t)(first - 40)); }
    else { out.push_back(2); out.push_back((uint32_t)(first - 80)); }
    while (i < vlen) {
        if (out.size() >= 128) return false; /* RFC 2578 / MAXOBJIDSIZE: max 128 sub-identifiers */
        uint64_t sub = 0;
        bool ended = false;
        while (i < vlen) {
            BYTE b = val[i++];
            sub = (sub << 7) | (b & 0x7Fu);
            if (sub > 0xFFFFFFFFull) return false;
            if ((b & 0x80) == 0) { ended = true; break; }
        }
        if (!ended || !tt::try_vec_grow(out, out.size() + 1)) return false;
        out.push_back((uint32_t)sub);
    }
    return true;
}

static bool ber_wrap(std::vector<BYTE> &out, BYTE tag, const std::vector<BYTE> &inner)
{
    if (!ber_check_cap(out, 1)) return false;
    out.push_back(tag);
    if (!ber_push_len(out, inner.size()) || !ber_check_cap(out, inner.size())) return false;
    out.insert(out.end(), inner.begin(), inner.end());
    return true;
}

struct SnmpMgmtCom_ {
    AsnOctetString_ dstParty;
    AsnOctetString_ srcParty;
    AsnOctetString_ context;
    BYTE            pduType;
    BYTE            pad[3];
    int32_t         reqId;
    int32_t         errStatus;
    int32_t         errIndex;
    SnmpVarBindList_ vbl;
};

static WINAPI DWORD tt_SnmpSvcEncodeMessage(DWORD snmpAuthType, void *pMgmtPdu, BYTE **pBuffer, UINT *nLength)
{
    SnmpMgmtCom_ msg = {};
    if (!pMgmtPdu || !pBuffer || !nLength || !tt_mem_readable(pMgmtPdu, sizeof(SnmpMgmtCom_)) ||
        !tt_peek_copy(&msg, pMgmtPdu, sizeof msg) ||
        !tt_mem_writable(pBuffer, sizeof(*pBuffer)) || !tt_mem_writable(nLength, sizeof(*nLength)))
        return 10u /* SNMP_BERAPI_INVALID_LENGTH */;
    if (snmpAuthType > 2u) return 30u /* SNMP_AUTHAPI_INVALID_VERSION */;
    std::vector<BYTE> vbl_body;
    if (msg.vbl.len > 0) {
        size_t vb_bytes = 0;
        if (!msg.vbl.list ||
            !tt::checked_mul((size_t)msg.vbl.len, sizeof(SnmpVarBind_), &vb_bytes) ||
            !tt_mem_readable(msg.vbl.list, vb_bytes))
            return 10u;
        for (UINT i = 0; i < msg.vbl.len; i++) {
            std::vector<BYTE> vb;
            SnmpVarBind_ e = {};
            if (!tt_peek_copy(&e, &msg.vbl.list[i], sizeof e))
                return 10u;
            if (e.name.idLength > 0) {
                size_t nb = 0;
                UINT ids[128] = {};
                if (e.name.idLength > 128u || !e.name.ids ||
                    !tt::checked_mul((size_t)e.name.idLength, sizeof(UINT), &nb) ||
                    !tt_mem_readable(e.name.ids, nb) || !tt_peek_copy(ids, e.name.ids, nb))
                    return 14u;
                if (!ber_push_oid(vb, ids, e.name.idLength)) return 1u /* SNMP_MEM_ALLOC_ERROR */;
            } else {
                if (!ber_push_oid(vb, nullptr, 0)) return 1u /* SNMP_MEM_ALLOC_ERROR */;
            }
            switch (e.value.asnType) {
            case ASN_INTEGER_:
                if (!ber_push_int(vb, ASN_INTEGER_, e.value.asnValue.number)) return 1u;
                break;
            case ASN_COUNTER32_:
            case ASN_GAUGE32_:
            case ASN_TIMETICKS_:
            case ASN_UINTEGER32_:
                if (!ber_push_int(vb, e.value.asnType, (int64_t)e.value.asnValue.unsigned32)) return 1u;
                break;
            case ASN_OCTETSTRING_:
            case ASN_BITS_:
            case ASN_IPADDRESS_:
            case ASN_OPAQUE_: {
                UINT sl = e.value.asnValue.string.length;
                const BYTE *sp = e.value.asnValue.string.stream;
                if (sl > 0 && (!sp || !tt_mem_readable(sp, sl)))
                    return 10u;
                if (!ber_check_cap(vb, 1) || (vb.push_back(e.value.asnType), !ber_push_len(vb, sl)) || !ber_check_cap(vb, sl))
                    return 1u /* SNMP_MEM_ALLOC_ERROR */;
                if (sl > 0) {
                    size_t base = vb.size();
                    vb.resize(base + sl);
                    if (!tt_peek_copy(vb.data() + base, sp, sl)) return 10u;
                }
                break;
            }
            default:
                if (!ber_check_cap(vb, 2)) return 1u;
                vb.push_back(ASN_NULL_);
                vb.push_back(0);
                break;
            }
            if (!ber_wrap(vbl_body, 0x30, vb))
                return 1u /* SNMP_MEM_ALLOC_ERROR */;
        }
    }
    std::vector<BYTE> pdu_body;
    if (!ber_push_int(pdu_body, ASN_INTEGER_, msg.reqId) ||
        !ber_push_int(pdu_body, ASN_INTEGER_, msg.errStatus) ||
        !ber_push_int(pdu_body, ASN_INTEGER_, msg.errIndex) ||
        !ber_wrap(pdu_body, 0x30, vbl_body))
        return 1u /* SNMP_MEM_ALLOC_ERROR */;

    std::vector<BYTE> top_body;
    if (!ber_push_int(top_body, ASN_INTEGER_, (int64_t)snmpAuthType) || !ber_check_cap(top_body, 1))
        return 1u;
    top_body.push_back(ASN_OCTETSTRING_);
    UINT clen = msg.context.length;
    const BYTE *cp = msg.context.stream;
    if (clen > 0) {
        if (!cp || !tt_mem_readable(cp, clen))
            return 10u /* SNMP_BERAPI_INVALID_LENGTH */;
        if (!ber_push_len(top_body, clen) || !ber_check_cap(top_body, clen))
            return 1u /* SNMP_MEM_ALLOC_ERROR */;
        size_t base = top_body.size();
        top_body.resize(base + clen);
        if (!tt_peek_copy(top_body.data() + base, cp, clen))
            return 10u /* SNMP_BERAPI_INVALID_LENGTH */;
    } else {
        if (!ber_push_len(top_body, 0)) return 1u;
    }
    BYTE ptag = msg.pduType ? msg.pduType : (BYTE)0xA0;
    if (!ber_wrap(top_body, ptag, pdu_body))
        return 1u /* SNMP_MEM_ALLOC_ERROR */;

    std::vector<BYTE> pkt;
    if (!ber_wrap(pkt, 0x30, top_body) || pkt.size() > UINT_MAX)
        return 1u /* SNMP_MEM_ALLOC_ERROR */;
    BYTE *out = (BYTE *)tt_SnmpUtilMemAlloc((UINT)pkt.size());
    if (!out) return 1u /* SNMP_MEM_ALLOC_ERROR */;
    memcpy(out, pkt.data(), pkt.size());
    UINT out_len = (UINT)pkt.size();
    if (!tt_poke_copy(nLength, &out_len, sizeof out_len) || !tt_poke_copy(pBuffer, &out, sizeof out)) {
        tt_SnmpUtilMemFree(out);
        return 10u /* SNMP_BERAPI_INVALID_LENGTH */;
    }
    return 0u;
}

static WINAPI DWORD tt_SnmpSvcDecodeMessage(DWORD *pAuthType, void *pMgmtPdu, BYTE *pBuffer, UINT nLength, BOOL fParsePdu)
{
    if (!pAuthType || !pMgmtPdu || !pBuffer || nLength < 4 ||
        !tt_mem_writable(pAuthType, sizeof(*pAuthType)) ||
        !tt_mem_writable(pMgmtPdu, sizeof(SnmpMgmtCom_)) ||
        !tt_mem_readable(pBuffer, nLength))
        return 13u /* SNMP_BERAPI_SHORT_BUFFER */;
    size_t pos = 0;
    BYTE tag = 0; const BYTE *body = nullptr; size_t blen = 0;
    if (!ber_read_tlv(pBuffer, nLength, pos, tag, body, blen) || tag != 0x30)
        return 11u /* SNMP_BERAPI_INVALID_TAG */;
    size_t ipos = 0;
    BYTE vtag = 0; const BYTE *vval = nullptr; size_t vlen = 0;
    if (!ber_read_tlv(body, blen, ipos, vtag, vval, vlen) || vtag != ASN_INTEGER_)
        return 11u;
    int64_t ver = 0;
    if (!ber_parse_int(vval, vlen, ver) || ver < 0 || ver > 2) return 30u;
    BYTE ctag = 0; const BYTE *cval = nullptr; size_t clen = 0;
    if (!ber_read_tlv(body, blen, ipos, ctag, cval, clen) || ctag != ASN_OCTETSTRING_)
        return 11u;
    BYTE ptag = 0; const BYTE *pval = nullptr; size_t plen = 0;
    if (!ber_read_tlv(body, blen, ipos, ptag, pval, plen))
        return 13u;

    auto *msg = (SnmpMgmtCom_ *)pMgmtPdu;
    memset(msg, 0, sizeof(*msg));
    *pAuthType = (DWORD)ver;
    if (clen > 0) {
        BYTE *cb = (BYTE *)tt_SnmpUtilMemAlloc((UINT)clen);
        if (!cb) return 1u;
        memcpy(cb, cval, clen);
        msg->context.stream = cb;
        msg->context.length = (UINT)clen;
        msg->context.dynamic = TRUE;
    }
    msg->pduType = ptag;
    if (fParsePdu && plen > 0) {
        size_t ppos = 0;
        BYTE t1, t2, t3; const BYTE *v1, *v2, *v3; size_t l1, l2, l3;
        int64_t r = 0, es = 0, ei = 0;
        if (ber_read_tlv(pval, plen, ppos, t1, v1, l1) && ber_parse_int(v1, l1, r) &&
            ber_read_tlv(pval, plen, ppos, t2, v2, l2) && ber_parse_int(v2, l2, es) &&
            ber_read_tlv(pval, plen, ppos, t3, v3, l3) && ber_parse_int(v3, l3, ei)) {
            msg->reqId = (int32_t)r;
            msg->errStatus = (int32_t)es;
            msg->errIndex = (int32_t)ei;
        }
    }
    return 0u;
}

static WINAPI void tt_SnmpSvcReleaseMessage(void *pMgmtPdu)
{
    if (!pMgmtPdu || !tt_mem_writable(pMgmtPdu, sizeof(SnmpMgmtCom_))) return;
    auto *msg = (SnmpMgmtCom_ *)pMgmtPdu;
    tt_SnmpUtilOctetsFree(&msg->dstParty);
    tt_SnmpUtilOctetsFree(&msg->srcParty);
    tt_SnmpUtilOctetsFree(&msg->context);
    tt_SnmpUtilVarBindListFree(&msg->vbl);
}

static WINAPI BOOL tt_SnmpSvcGenerateAuthFailTrap(DWORD timeZero)
{
    DWORD now = tt_SnmpSvcGetUptime();
    return snmp_push_trap(nullptr, 4 /* SNMP_TRAP_AUTHFAIL */, 0, now >= timeZero ? now - timeZero : 0u, nullptr) ? TRUE : FALSE;
}
static WINAPI BOOL tt_SnmpSvcGenerateColdStartTrap(DWORD timeZero)
{
    DWORD now = tt_SnmpSvcGetUptime();
    return snmp_push_trap(nullptr, 0 /* SNMP_TRAP_COLDSTART */, 0, now >= timeZero ? now - timeZero : 0u, nullptr) ? TRUE : FALSE;
}
static WINAPI BOOL tt_SnmpSvcGenerateWarmStartTrap(DWORD timeZero)
{
    DWORD now = tt_SnmpSvcGetUptime();
    return snmp_push_trap(nullptr, 1 /* SNMP_TRAP_WARMSTART */, 0, now >= timeZero ? now - timeZero : 0u, nullptr) ? TRUE : FALSE;
}
static WINAPI BOOL tt_SnmpSvcGenerateLinkDownTrap(DWORD timeZero, DWORD ifIndex)
{
    DWORD now = tt_SnmpSvcGetUptime();
    return snmp_push_trap(nullptr, 2 /* SNMP_TRAP_LINKDOWN */, ifIndex, now >= timeZero ? now - timeZero : 0u, nullptr) ? TRUE : FALSE;
}
static WINAPI BOOL tt_SnmpSvcGenerateLinkUpTrap(DWORD timeZero, DWORD ifIndex)
{
    DWORD now = tt_SnmpSvcGetUptime();
    return snmp_push_trap(nullptr, 3 /* SNMP_TRAP_LINKUP */, ifIndex, now >= timeZero ? now - timeZero : 0u, nullptr) ? TRUE : FALSE;
}
static WINAPI BOOL tt_SnmpSvcGenerateTrap(AsnObjectIdentifier_ *enterprise, DWORD genericTrap, DWORD specificTrap,
                                          DWORD timeStamp, SnmpVarBindList_ *varBindList)
{
    if (!snmp_push_trap(enterprise, genericTrap, specificTrap, timeStamp, varBindList)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}
static WINAPI void tt_SnmpSvcReportEvent(DWORD nMsgId, DWORD cSubStrings, const char **ppSubStrings, DWORD nErrorCode)
{
    (void)nMsgId; (void)nErrorCode;
    std::string combined;
    if (ppSubStrings && cSubStrings > 0) {
        DWORD cap = std::min(cSubStrings, 32u);
        size_t bytes = 0;
        if (tt::checked_mul((size_t)cap, sizeof(const char *), &bytes) && tt_mem_readable(ppSubStrings, bytes)) {
            for (DWORD i = 0; i < cap; i++) {
                std::string part;
                if (ppSubStrings[i] && read_astr_std(ppSubStrings[i], part)) {
                    if (!combined.empty()) combined += " | ";
                    combined += part;
                }
            }
        }
    }
    auto &st = snmp_state();
    tt::SysvScopedLock lk(st.mu);
    st.reported_events++;
    if (!combined.empty()) st.last_debug_line = std::move(combined);
}

static WINAPI DWORD tt_SnmpUtilStrlenW(const WCHAR *s)
{
    size_t n = 0;
    if (!s || !tt_safe_cwcsnlen(s, 0x3FFFFFFF, &n)) return 0;
    return (DWORD)n;
}

static void snmp_raise_av(ULONG_PTR is_write, const void *addr)
{
    ULONG_PTR info[2] = { is_write, (ULONG_PTR)addr };
    tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
}

static WINAPI INT tt_SnmpUtilAnsiToUnicode(const char *pSrc, WCHAR **ppDst, BOOL bAlloc)
{
    if (!ppDst || !tt_mem_writable(ppDst, sizeof(*ppDst))) {
        snmp_raise_av(1, ppDst);
        return -1;
    }
    if (!pSrc) return -1;
    std::string a;
    if (!read_astr_std(pSrc, a)) {
        snmp_raise_av(0, pSrc);
        return -1;
    }
    int need = a.empty() ? 0 : tt_acp_to_utf16(a.c_str(), (int)a.size(), nullptr, 0);
    if (need < 0) return -1;
    WCHAR *out = *ppDst;
    if (bAlloc) {
        out = (WCHAR *)tt_SnmpUtilMemAlloc((UINT)((need + 1) * sizeof(WCHAR)));
        if (!out) return -1;
        *ppDst = out;
    } else if (!out || !tt_mem_writable(out, (size_t)(need + 1) * sizeof(WCHAR))) {
        snmp_raise_av(1, out);
        return -1;
    }
    if (need > 0) tt_acp_to_utf16(a.c_str(), (int)a.size(), out, need);
    out[need] = 0;
    return 0;
}

static WINAPI INT tt_SnmpUtilUnicodeToAnsi(const WCHAR *pSrc, char **ppDst, BOOL bAlloc)
{
    if (!ppDst || !tt_mem_writable(ppDst, sizeof(*ppDst))) {
        snmp_raise_av(1, ppDst);
        return -1;
    }
    if (!pSrc) return -1;
    std::u16string w;
    if (!read_wstr_u16(pSrc, w)) {
        snmp_raise_av(0, pSrc);
        return -1;
    }
    int need = w.empty() ? 0 : tt_utf16_to_acp((const WCHAR *)w.data(), (int)w.size(), nullptr, 0);
    if (need < 0) return -1;
    char *out = *ppDst;
    if (bAlloc) {
        out = (char *)tt_SnmpUtilMemAlloc((UINT)(need + 1));
        if (!out) return -1;
        *ppDst = out;
    } else if (!out || !tt_mem_writable(out, (size_t)(need + 1))) {
        snmp_raise_av(1, out);
        return -1;
    }
    if (need > 0) tt_utf16_to_acp((const WCHAR *)w.data(), (int)w.size(), out, need);
    out[need] = 0;
    return 0;
}

/* ============================================================================
 * 2. wsnmp32.dll (48/48 Wine .spec)
 * ============================================================================ */

constexpr DWORD SNMPAPI_FAILURE_ = 0u;
constexpr DWORD SNMPAPI_SUCCESS_ = 1u;
constexpr DWORD SNMPAPI_ALLOC_ERROR_ = 2u;
constexpr DWORD SNMPAPI_CONTEXT_INVALID_ = 3u;
constexpr DWORD SNMPAPI_ENTITY_INVALID_ = 5u;
constexpr DWORD SNMPAPI_INDEX_INVALID_ = 7u;
constexpr DWORD SNMPAPI_NOOP_        = 8u;
constexpr DWORD SNMPAPI_OID_INVALID_ = 9u;
constexpr DWORD SNMPAPI_PDU_INVALID_ = 12u;
constexpr DWORD SNMPAPI_SESSION_INVALID_ = 13u;
constexpr DWORD SNMPAPI_SYNTAX_INVALID_ = 14u;
constexpr DWORD SNMPAPI_VBL_INVALID_ = 15u;
constexpr DWORD SNMPAPI_MODE_INVALID_= 16u;
constexpr DWORD SNMPAPI_SIZE_INVALID_ = 17u;
constexpr DWORD SNMPAPI_MESSAGE_INVALID_ = 19u;
constexpr DWORD SNMPAPI_OTHER_ERROR_ = 99u;
constexpr DWORD SNMPAPI_TL_UNDELIVERABLE_ = 104u;

struct smiOCTETS_ {
    uint32_t len;
    BYTE    *ptr;
};

struct smiOID_ {
    uint32_t  len;
    uint32_t *ptr;
};

struct smiCNTR64_ {
    uint32_t hipart;
    uint32_t lopart;
};

struct smiVALUE_ {
    uint32_t syntax;
    union {
        int32_t    sNumber;
        uint32_t   uNumber;
        smiCNTR64_ hNumber;
        smiOCTETS_ string;
        smiOID_    oid;
        BYTE       empty;
    } value;
};

struct smiVENDORINFO_ {
    char     vendorName[64];
    char     vendorContact[64];
    char     vendorVersionId[32];
    char     vendorVersionDate[32];
    uint32_t vendorEnterprise;
};

struct WinSnmpEntity {
    HANDLE session = nullptr;
    std::string addr;
    UINT port = 161;
    DWORD timeout = 100;
    DWORD retry = 3;
    bool listening = false;
};

struct WinSnmpContext {
    HANDLE session = nullptr;
    std::vector<BYTE> data;
};

struct WinSnmpVb {
    std::vector<uint32_t> oid;
    uint32_t syntax = 0x05; /* SNMP_SYNTAX_NULL */
    int32_t snum = 0;
    uint32_t unum = 0;
    smiCNTR64_ c64{};
    std::vector<BYTE> octets;
    std::vector<uint32_t> val_oid;
};

struct WinSnmpVbl {
    HANDLE session = nullptr;
    std::vector<WinSnmpVb> items;
};

struct WinSnmpPdu {
    HANDLE session = nullptr;
    int32_t pdu_type = 0xA0; /* SNMP_PDU_GET */
    int32_t req_id = 0;
    int32_t err_status = 0;
    int32_t err_index = 0;
    std::vector<WinSnmpVb> vbs;
};

struct WinSnmpQueuedMsg {
    std::string src_addr;
    std::string dst_addr;
    std::vector<BYTE> context;
    WinSnmpPdu pdu;
};

struct WinSnmpReg {
    HANDLE src = nullptr;
    HANDLE dst = nullptr;
    HANDLE ctx = nullptr;
    std::vector<uint32_t> notif_oid;
};

struct WinSnmpSession {
    HANDLE hwnd = nullptr;
    DWORD wmsg = 0;
    void *cb = nullptr;
    void *cb_data = nullptr;
    DWORD last_error = 0;
    std::vector<WinSnmpQueuedMsg> inbox;
    size_t inbox_head = 0;
    std::vector<WinSnmpReg> regs;
};

struct WsnmpState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    DWORD translate_mode = 0;  /* SNMPAPI_TRANSLATED */
    DWORD retransmit_mode = 1; /* SNMPAPI_ON */
    DWORD last_error = 0;
    DWORD convey_agent_addr = 0;
    std::string agent_addr;
    uintptr_t next_handle = 0x5A00001u;
    std::unordered_map<HANDLE, WinSnmpSession> sessions;
    std::unordered_map<HANDLE, WinSnmpEntity> entities;
    std::unordered_map<HANDLE, WinSnmpContext> contexts;
    std::unordered_map<HANDLE, WinSnmpVbl> vbls;
    std::unordered_map<HANDLE, WinSnmpPdu> pdus;
};
static inline WsnmpState &wsnmp_state() { return LazySingleton<WsnmpState>::get(); }

static void wsnmp_set_err_locked(WsnmpState &st, HANDLE sess, DWORD err)
{
    st.last_error = err;
    if (sess) {
        auto it = st.sessions.find(sess);
        if (it != st.sessions.end()) it->second.last_error = err;
    }
}

static bool wsnmp_read_vb(const smiOID_ *name, const smiVALUE_ *val, WinSnmpVb &out, DWORD &err_out)
{
    err_out = 0;
    out = WinSnmpVb{};
    smiOID_ n{};
    if (!name || !tt_mem_readable(name, sizeof(n)) || !tt_peek_copy(&n, name, sizeof(n))) { err_out = SNMPAPI_OID_INVALID_; return false; }
    if (n.len > 0) {
        size_t nb = 0;
        if (!n.ptr || n.len > 128u || !tt::checked_mul((size_t)n.len, sizeof(uint32_t), &nb) ||
            !tt_mem_readable(n.ptr, nb)) {
            err_out = SNMPAPI_OID_INVALID_;
            return false;
        }
        if (!tt::try_vec_grow(out.oid, n.len)) { err_out = SNMPAPI_ALLOC_ERROR_; return false; }
        out.oid.resize(n.len);
        if (!tt_peek_copy(out.oid.data(), n.ptr, nb)) { err_out = SNMPAPI_OID_INVALID_; return false; }
    }
    if (!val) {
        out.syntax = 0x05; /* SNMP_SYNTAX_NULL */
        return true;
    }
    smiVALUE_ v{};
    if (!tt_mem_readable(val, sizeof(v)) || !tt_peek_copy(&v, val, sizeof(v))) { err_out = SNMPAPI_SYNTAX_INVALID_; return false; }
    out.syntax = v.syntax;
    switch (v.syntax) {
    case 0x02: /* INT */
        out.snum = v.value.sNumber;
        break;
    case 0x41: /* CNTR32 */
    case 0x42: /* GAUGE32 */
    case 0x43: /* TIMETICKS */
    case 0x47: /* UINT32 */
        out.unum = v.value.uNumber;
        break;
    case 0x46: /* CNTR64 */
        out.c64 = v.value.hNumber;
        break;
    case 0x03: /* BITS */
    case 0x04: /* OCTETS */
    case 0x40: /* IPADDR */
    case 0x44: /* OPAQUE */
    case 0x45: /* NSAPADDR */
        if (v.value.string.len > 0) {
            if (!v.value.string.ptr || !tt_mem_readable(v.value.string.ptr, v.value.string.len)) {
                err_out = SNMPAPI_SIZE_INVALID_;
                return false;
            }
            if (!tt::try_vec_grow(out.octets, v.value.string.len)) {
                err_out = SNMPAPI_ALLOC_ERROR_;
                return false;
            }
            out.octets.resize(v.value.string.len);
            if (!tt_peek_copy(out.octets.data(), v.value.string.ptr, v.value.string.len)) {
                err_out = SNMPAPI_SIZE_INVALID_;
                return false;
            }
        }
        break;
    case 0x06: /* OID */
        if (v.value.oid.len > 0) {
            size_t ob = 0;
            if (!v.value.oid.ptr || v.value.oid.len > 128u ||
                !tt::checked_mul((size_t)v.value.oid.len, sizeof(uint32_t), &ob) ||
                !tt_mem_readable(v.value.oid.ptr, ob)) {
                err_out = SNMPAPI_OID_INVALID_;
                return false;
            }
            if (!tt::try_vec_grow(out.val_oid, v.value.oid.len)) {
                err_out = SNMPAPI_ALLOC_ERROR_;
                return false;
            }
            out.val_oid.resize(v.value.oid.len);
            if (!tt_peek_copy(out.val_oid.data(), v.value.oid.ptr, ob)) {
                err_out = SNMPAPI_OID_INVALID_;
                return false;
            }
        }
        break;
    case 0x05: /* NULL */
    case 0x80: /* NOSUCHOBJECT */
    case 0x81: /* NOSUCHINSTANCE */
    case 0x82: /* ENDOFMIBVIEW */
        break;
    default:
        err_out = SNMPAPI_SYNTAX_INVALID_;
        return false;
    }
    return true;
}

static bool wsnmp_write_vb(const WinSnmpVb &in, smiOID_ *name, smiVALUE_ *val)
{
    smiOID_ tmp_name{};
    if (name && !in.oid.empty()) {
        uint32_t *nb = (uint32_t *)tt_SnmpUtilMemAlloc((UINT)(in.oid.size() * sizeof(uint32_t)));
        if (!nb) return false;
        memcpy(nb, in.oid.data(), in.oid.size() * sizeof(uint32_t));
        tmp_name.len = (uint32_t)in.oid.size();
        tmp_name.ptr = nb;
    }
    smiVALUE_ tmp_val{};
    if (val) {
        tmp_val.syntax = in.syntax;
        switch (in.syntax) {
        case 0x02: tmp_val.value.sNumber = in.snum; break;
        case 0x41: case 0x42: case 0x43: case 0x47: tmp_val.value.uNumber = in.unum; break;
        case 0x46: tmp_val.value.hNumber = in.c64; break;
        case 0x03: case 0x04: case 0x40: case 0x44: case 0x45:
            if (!in.octets.empty()) {
                BYTE *ob = (BYTE *)tt_SnmpUtilMemAlloc((UINT)in.octets.size());
                if (!ob) { if (tmp_name.ptr) tt_SnmpUtilMemFree(tmp_name.ptr); return false; }
                memcpy(ob, in.octets.data(), in.octets.size());
                tmp_val.value.string.len = (uint32_t)in.octets.size();
                tmp_val.value.string.ptr = ob;
            }
            break;
        case 0x06:
            if (!in.val_oid.empty()) {
                uint32_t *ob = (uint32_t *)tt_SnmpUtilMemAlloc((UINT)(in.val_oid.size() * sizeof(uint32_t)));
                if (!ob) { if (tmp_name.ptr) tt_SnmpUtilMemFree(tmp_name.ptr); return false; }
                memcpy(ob, in.val_oid.data(), in.val_oid.size() * sizeof(uint32_t));
                tmp_val.value.oid.len = (uint32_t)in.val_oid.size();
                tmp_val.value.oid.ptr = ob;
            }
            break;
        default:
            break;
        }
    }
    if (name) *name = tmp_name;
    if (val) *val = tmp_val;
    return true;
}

static bool parse_oid_str(const char *s, std::vector<uint32_t> &out)
{
    out.clear();
    if (!s || !*s) return false;
    const char *p = s;
    if (*p == '.') p++;
    while (*p) {
        if (*p < '0' || *p > '9') return false;
        uint64_t v = 0;
        while (*p >= '0' && *p <= '9') {
            v = v * 10u + (uint64_t)(*p - '0');
            if (v > 0xFFFFFFFFull) return false;
            p++;
        }
        out.push_back((uint32_t)v);
        if (*p == '.') { p++; if (!*p) return false; }
        else if (*p != 0) return false;
    }
    return !out.empty();
}

static WINAPI DWORD tt_SnmpStartup(DWORD *nMajor, DWORD *nMinor, DWORD *nLevel, DWORD *nTranslate, DWORD *nRetransmit)
{
    if ((nMajor && !tt_mem_writable(nMajor, 4)) ||
        (nMinor && !tt_mem_writable(nMinor, 4)) ||
        (nLevel && !tt_mem_writable(nLevel, 4)) ||
        (nTranslate && !tt_mem_writable(nTranslate, 4)) ||
        (nRetransmit && !tt_mem_writable(nRetransmit, 4)))
        return SNMPAPI_FAILURE_;
    DWORD tr = 0, ret = 0;
    {
        auto &st = wsnmp_state();
        tt::SysvScopedLock lk(st.mu);
        tr = st.translate_mode;
        ret = st.retransmit_mode;
    }
    DWORD maj = 2, min = 0, lvl = 2;
    if ((nMajor && !tt_probe_poke_copy(nMajor, &maj, sizeof(maj))) ||
        (nMinor && !tt_probe_poke_copy(nMinor, &min, sizeof(min))) ||
        (nLevel && !tt_probe_poke_copy(nLevel, &lvl, sizeof(lvl))) ||
        (nTranslate && !tt_probe_poke_copy(nTranslate, &tr, sizeof(tr))) ||
        (nRetransmit && !tt_probe_poke_copy(nRetransmit, &ret, sizeof(ret))))
        return SNMPAPI_FAILURE_;
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpCleanup(void)
{
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    st.sessions.clear();
    st.entities.clear();
    st.contexts.clear();
    st.vbls.clear();
    st.pdus.clear();
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpGetTranslateMode(DWORD *mode)
{
    if (!mode || !tt_mem_writable(mode, 4)) return SNMPAPI_FAILURE_;
    DWORD v = 0;
    {
        auto &st = wsnmp_state();
        tt::SysvScopedLock lk(st.mu);
        v = st.translate_mode;
    }
    return tt_probe_poke_copy(mode, &v, sizeof(v)) ? SNMPAPI_SUCCESS_ : SNMPAPI_FAILURE_;
}

static WINAPI DWORD tt_SnmpSetTranslateMode(DWORD mode)
{
    auto &st = wsnmp_state();
    tt::ScopedLock lk(st.mu);
    if (mode > 2) { st.last_error = SNMPAPI_MODE_INVALID_; return SNMPAPI_FAILURE_; }
    st.translate_mode = mode;
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpGetRetransmitMode(DWORD *mode)
{
    if (!mode || !tt_mem_writable(mode, 4)) return SNMPAPI_FAILURE_;
    DWORD v = 0;
    {
        auto &st = wsnmp_state();
        tt::SysvScopedLock lk(st.mu);
        v = st.retransmit_mode;
    }
    return tt_probe_poke_copy(mode, &v, sizeof(v)) ? SNMPAPI_SUCCESS_ : SNMPAPI_FAILURE_;
}

static WINAPI DWORD tt_SnmpSetRetransmitMode(DWORD mode)
{
    auto &st = wsnmp_state();
    tt::ScopedLock lk(st.mu);
    if (mode > 1) { st.last_error = SNMPAPI_MODE_INVALID_; return SNMPAPI_FAILURE_; }
    st.retransmit_mode = mode;
    return SNMPAPI_SUCCESS_;
}

static WINAPI HANDLE tt_SnmpOpen(HANDLE hWnd, DWORD wMsg)
{
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    if (!tt::try_hash_insert_probe(st.sessions)) {
        st.last_error = SNMPAPI_ALLOC_ERROR_;
        return nullptr;
    }
    HANDLE h = (HANDLE)(st.next_handle++);
    WinSnmpSession s;
    s.hwnd = hWnd;
    s.wmsg = wMsg;
    st.sessions.emplace(h, std::move(s));
    return h;
}

static WINAPI HANDLE tt_SnmpCreateSession(HANDLE hWnd, DWORD wMsg, void *cb, void *cbData)
{
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    if (!tt::try_hash_insert_probe(st.sessions)) {
        st.last_error = SNMPAPI_ALLOC_ERROR_;
        return nullptr;
    }
    HANDLE h = (HANDLE)(st.next_handle++);
    WinSnmpSession s;
    s.hwnd = hWnd;
    s.wmsg = wMsg;
    s.cb = cb;
    s.cb_data = cbData;
    st.sessions.emplace(h, std::move(s));
    return h;
}

static WINAPI DWORD tt_SnmpClose(HANDLE sess)
{
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    if (!st.sessions.erase(sess)) {
        st.last_error = SNMPAPI_SESSION_INVALID_;
        return SNMPAPI_FAILURE_;
    }
    for (auto it = st.entities.begin(); it != st.entities.end(); )
        it = (it->second.session == sess) ? st.entities.erase(it) : std::next(it);
    for (auto it = st.contexts.begin(); it != st.contexts.end(); )
        it = (it->second.session == sess) ? st.contexts.erase(it) : std::next(it);
    for (auto it = st.vbls.begin(); it != st.vbls.end(); )
        it = (it->second.session == sess) ? st.vbls.erase(it) : std::next(it);
    for (auto it = st.pdus.begin(); it != st.pdus.end(); )
        it = (it->second.session == sess) ? st.pdus.erase(it) : std::next(it);
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpGetVendorInfo(smiVENDORINFO_ *vi)
{
    if (!vi || !tt_mem_writable(vi, sizeof(*vi))) return SNMPAPI_FAILURE_;
    memset(vi, 0, sizeof(*vi));
    snprintf(vi->vendorName, sizeof(vi->vendorName), "Microsoft Corporation");
    snprintf(vi->vendorContact, sizeof(vi->vendorContact), "Microsoft");
    snprintf(vi->vendorVersionId, sizeof(vi->vendorVersionId), "2.0");
    snprintf(vi->vendorVersionDate, sizeof(vi->vendorVersionDate), "01/01/2020");
    vi->vendorEnterprise = 311;
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpStrToOid(const char *str, smiOID_ *dst)
{
    std::string s;
    if (!str || !dst || !read_astr_std(str, s) || !tt_mem_writable(dst, sizeof(*dst)))
        return SNMPAPI_FAILURE_;
    std::vector<uint32_t> ids;
    if (!parse_oid_str(s.c_str(), ids)) {
        auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); st.last_error = SNMPAPI_OID_INVALID_;
        return SNMPAPI_FAILURE_;
    }
    uint32_t *buf = (uint32_t *)tt_SnmpUtilMemAlloc((UINT)(ids.size() * sizeof(uint32_t)));
    if (!buf) return SNMPAPI_FAILURE_;
    memcpy(buf, ids.data(), ids.size() * sizeof(uint32_t));
    dst->len = (uint32_t)ids.size();
    dst->ptr = buf;
    return dst->len;
}

static WINAPI DWORD tt_SnmpOidToStr(const smiOID_ *src, DWORD size, char *str)
{
    if (!src || !str || size == 0 || !tt_mem_readable(src, sizeof(*src)) || !tt_mem_writable(str, size))
        return SNMPAPI_FAILURE_;
    smiOID_ snap{};
    memcpy(&snap, src, sizeof(snap));
    if (snap.len == 0 || !snap.ptr) return SNMPAPI_FAILURE_;
    size_t rbytes = 0;
    if (!tt::checked_mul((size_t)snap.len, sizeof(uint32_t), &rbytes) ||
        !tt_mem_readable(snap.ptr, rbytes))
        return SNMPAPI_FAILURE_;
    std::string out;
    char num[24];
    for (uint32_t i = 0; i < snap.len; i++) {
        int nlen = snprintf(num, sizeof(num), "%u", snap.ptr[i]);
        size_t add = (i ? 1u : 0u) + (size_t)nlen;
        size_t next_sz = 0;
        if (!tt::checked_add(out.size(), add, &next_sz) || next_sz >= size) {
            auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); st.last_error = SNMPAPI_SIZE_INVALID_;
            return SNMPAPI_FAILURE_;
        }
        if (!tt::try_str_reserve(out, next_sz)) {
            auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); st.last_error = SNMPAPI_ALLOC_ERROR_;
            return SNMPAPI_FAILURE_;
        }
        if (i) out.push_back('.');
        out.append(num, (size_t)nlen);
    }
    memcpy(str, out.c_str(), out.size() + 1);
    return (DWORD)(out.size() + 1);
}

static WINAPI DWORD tt_SnmpOidCopy(const smiOID_ *src, smiOID_ *dst)
{
    if (!src || !dst || !tt_mem_readable(src, sizeof(*src)) || !tt_mem_writable(dst, sizeof(*dst)))
        return SNMPAPI_FAILURE_;
    smiOID_ snap{};
    memcpy(&snap, src, sizeof(snap));
    if (snap.len == 0 || !snap.ptr) { dst->len = 0; dst->ptr = nullptr; return SNMPAPI_FAILURE_; }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)snap.len, sizeof(uint32_t), &bytes) || bytes > UINT_MAX ||
        !tt_mem_readable(snap.ptr, bytes))
        return SNMPAPI_FAILURE_;
    uint32_t *buf = (uint32_t *)tt_SnmpUtilMemAlloc((UINT)bytes);
    if (!buf) return SNMPAPI_FAILURE_;
    memcpy(buf, snap.ptr, bytes);
    dst->len = snap.len;
    dst->ptr = buf;
    return snap.len;
}

static WINAPI DWORD tt_SnmpOidCompare(const smiOID_ *x, const smiOID_ *y, DWORD maxlen, int32_t *result)
{
    if (!x || !y || !result || !tt_mem_readable(x, sizeof(*x)) || !tt_mem_readable(y, sizeof(*y)) ||
        !tt_mem_writable(result, sizeof(*result))) {
        auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); st.last_error = SNMPAPI_OID_INVALID_;
        return SNMPAPI_FAILURE_;
    }
    smiOID_ sx{}, sy{};
    memcpy(&sx, x, sizeof(sx));
    memcpy(&sy, y, sizeof(sy));
    uint32_t lim = maxlen ? std::min(maxlen, std::min(sx.len, sy.len)) : std::min(sx.len, sy.len);
    if (lim > 0) {
        size_t bytes = 0;
        if (!sx.ptr || !sy.ptr || !tt::checked_mul((size_t)lim, sizeof(uint32_t), &bytes) ||
            !tt_mem_readable(sx.ptr, bytes) || !tt_mem_readable(sy.ptr, bytes)) {
            auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); st.last_error = SNMPAPI_OID_INVALID_;
            return SNMPAPI_FAILURE_;
        }
        for (uint32_t i = 0; i < lim; i++) {
            uint32_t a = sx.ptr[i], b = sy.ptr[i];
            if (a != b) { *result = (a < b) ? -1 : 1; return SNMPAPI_SUCCESS_; }
        }
    }
    if (maxlen && lim == maxlen) { *result = 0; return SNMPAPI_SUCCESS_; }
    *result = (sx.len < sy.len) ? -1 : ((sx.len > sy.len) ? 1 : 0);
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpFreeDescriptor(DWORD syntax, void *desc)
{
    (void)syntax;
    if (!desc || !tt_mem_writable(desc, sizeof(smiOID_))) return SNMPAPI_FAILURE_;
    auto *d = (smiOID_ *)desc;
    if (d->ptr) tt_SnmpUtilMemFree(d->ptr);
    d->ptr = nullptr;
    d->len = 0;
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpGetLastError(HANDLE sess)
{
    auto &st = wsnmp_state();
    tt::ScopedLock lk(st.mu);
    if (sess) {
        auto it = st.sessions.find(sess);
        if (it != st.sessions.end()) return it->second.last_error;
    }
    return st.last_error;
}

static WINAPI DWORD tt_SnmpGetTimeout(HANDLE ent, DWORD *pol, DWORD *adj)
{
    if ((pol && !tt_mem_writable(pol, 4)) || (adj && !tt_mem_writable(adj, 4))) return SNMPAPI_FAILURE_;
    DWORD t = 100;
    {
        auto &st = wsnmp_state();
        tt::ScopedLock lk(st.mu);
        auto it = st.entities.find(ent);
        if (it == st.entities.end()) { st.last_error = SNMPAPI_ENTITY_INVALID_; return SNMPAPI_FAILURE_; }
        t = it->second.timeout;
    }
    if (pol) *pol = t;
    if (adj) *adj = t;
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpSetTimeout(HANDLE ent, DWORD to)
{
    auto &st = wsnmp_state();
    tt::ScopedLock lk(st.mu);
    auto it = st.entities.find(ent);
    if (it == st.entities.end()) { st.last_error = SNMPAPI_ENTITY_INVALID_; return SNMPAPI_FAILURE_; }
    it->second.timeout = to;
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpSetRetry(HANDLE ent, DWORD r)
{
    auto &st = wsnmp_state();
    tt::ScopedLock lk(st.mu);
    auto it = st.entities.find(ent);
    if (it == st.entities.end()) { st.last_error = SNMPAPI_ENTITY_INVALID_; return SNMPAPI_FAILURE_; }
    it->second.retry = r;
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpGetRetry(HANDLE ent, DWORD *pol, DWORD *act)
{
    if ((pol && !tt_mem_writable(pol, 4)) || (act && !tt_mem_writable(act, 4))) return SNMPAPI_FAILURE_;
    DWORD r = 3;
    {
        auto &st = wsnmp_state();
        tt::ScopedLock lk(st.mu);
        auto it = st.entities.find(ent);
        if (it == st.entities.end()) { st.last_error = SNMPAPI_ENTITY_INVALID_; return SNMPAPI_FAILURE_; }
        r = it->second.retry;
    }
    if (pol) *pol = r;
    if (act) *act = r;
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_wsnmp_ConveyAgentAddress(DWORD mode)
{
    auto &st = wsnmp_state();
    tt::ScopedLock lk(st.mu);
    if (mode > 1u) { st.last_error = SNMPAPI_MODE_INVALID_; return SNMPAPI_FAILURE_; }
    st.convey_agent_addr = mode;
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_wsnmp_SetAgentAddress(const char *addr)
{
    std::string s;
    if (addr && !read_astr_std(addr, s)) return SNMPAPI_FAILURE_;
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    st.agent_addr = std::move(s);
    return SNMPAPI_SUCCESS_;
}

static bool wsnmp_valid_entity_addr(const std::string &s)
{
    if (s.empty() || s.size() > 255) return false;
    unsigned char buf[16];
    if (inet_pton(AF_INET, s.c_str(), buf) == 1 || inet_pton(AF_INET6, s.c_str(), buf) == 1) return true;
    if (tt_SnmpSvcAddrIsIpx(s.c_str(), nullptr, nullptr)) return true;
    /* Accept RFC-1123 hostname characters only (rejects spaces, '!', etc.). */
    if (s.front() == '.' || s.back() == '.' || s.front() == '-' || s.back() == '-') return false;
    bool prev_dot = false;
    for (unsigned char ch : s) {
        if (ch == '.') {
            if (prev_dot) return false;
            prev_dot = true;
        } else if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-') {
            prev_dot = false;
        } else {
            return false;
        }
    }
    return true;
}

static WINAPI HANDLE tt_SnmpStrToEntity(HANDLE sess, const char *str)
{
    std::string s;
    if (!str || !read_astr_std(str, s) || !wsnmp_valid_entity_addr(s)) {
        auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); wsnmp_set_err_locked(st, sess, SNMPAPI_ENTITY_INVALID_);
        return nullptr;
    }
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    if (!st.sessions.count(sess)) { st.last_error = SNMPAPI_SESSION_INVALID_; return nullptr; }
    if (!tt::try_hash_insert_probe(st.entities)) { st.last_error = SNMPAPI_ALLOC_ERROR_; return nullptr; }
    HANDLE h = (HANDLE)(st.next_handle++);
    WinSnmpEntity e;
    e.session = sess;
    e.addr = std::move(s);
    st.entities.emplace(h, std::move(e));
    return h;
}

static WINAPI DWORD tt_SnmpEntityToStr(HANDLE ent, DWORD sz, char *str)
{
    if (!str || sz == 0 || !tt_mem_writable(str, sz)) return SNMPAPI_FAILURE_;
    std::string addr;
    {
        auto &st = wsnmp_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.entities.find(ent);
        if (it == st.entities.end()) { st.last_error = SNMPAPI_ENTITY_INVALID_; return SNMPAPI_FAILURE_; }
        addr = it->second.addr;
    }
    if (addr.size() + 1 > sz) {
        auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); st.last_error = SNMPAPI_SIZE_INVALID_;
        return SNMPAPI_FAILURE_;
    }
    memcpy(str, addr.c_str(), addr.size() + 1);
    return (DWORD)(addr.size() + 1);
}

static WINAPI DWORD tt_SnmpFreeEntity(HANDLE ent)
{
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    if (st.entities.erase(ent)) return SNMPAPI_SUCCESS_;
    st.last_error = SNMPAPI_ENTITY_INVALID_;
    return SNMPAPI_FAILURE_;
}

static WINAPI DWORD tt_SnmpSetPort(HANDLE ent, DWORD port)
{
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.entities.find(ent);
    if (it == st.entities.end()) { st.last_error = SNMPAPI_ENTITY_INVALID_; return SNMPAPI_FAILURE_; }
    if (port > 65535u) { wsnmp_set_err_locked(st, it->second.session, SNMPAPI_SIZE_INVALID_); return SNMPAPI_FAILURE_; }
    it->second.port = (UINT)port;
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpListen(HANDLE ent, DWORD status)
{
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.entities.find(ent);
    if (it == st.entities.end()) { st.last_error = SNMPAPI_ENTITY_INVALID_; return SNMPAPI_FAILURE_; }
    if (status != 0u && status != 1u) { wsnmp_set_err_locked(st, it->second.session, SNMPAPI_MODE_INVALID_); return SNMPAPI_FAILURE_; }
    it->second.listening = (status == 1u);
    return SNMPAPI_SUCCESS_;
}

static WINAPI HANDLE tt_SnmpStrToContext(HANDLE sess, const smiOCTETS_ *str)
{
    smiOCTETS_ snap{};
    if (!str || !tt_mem_readable(str, sizeof(snap)) || !tt_peek_copy(&snap, str, sizeof(snap))) {
        auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); wsnmp_set_err_locked(st, sess, SNMPAPI_CONTEXT_INVALID_);
        return nullptr;
    }
    std::vector<BYTE> data;
    if (snap.len > 0) {
        if (!snap.ptr || !tt_mem_readable(snap.ptr, snap.len)) {
            auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); wsnmp_set_err_locked(st, sess, SNMPAPI_CONTEXT_INVALID_);
            return nullptr;
        }
        if (!tt::try_vec_grow(data, snap.len)) {
            auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
            return nullptr;
        }
        data.resize(snap.len);
        if (!tt_peek_copy(data.data(), snap.ptr, snap.len)) {
            auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); wsnmp_set_err_locked(st, sess, SNMPAPI_CONTEXT_INVALID_);
            return nullptr;
        }
    }
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    if (!st.sessions.count(sess)) { st.last_error = SNMPAPI_SESSION_INVALID_; return nullptr; }
    if (!tt::try_hash_insert_probe(st.contexts)) { wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_); return nullptr; }
    HANDLE h = (HANDLE)(st.next_handle++);
    st.contexts.emplace(h, WinSnmpContext{ sess, std::move(data) });
    return h;
}

static WINAPI DWORD tt_SnmpContextToStr(HANDLE ctx, smiOCTETS_ *str)
{
    if (!str || !tt_mem_writable(str, sizeof(*str))) return SNMPAPI_FAILURE_;
    std::vector<BYTE> data;
    {
        auto &st = wsnmp_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.contexts.find(ctx);
        if (it == st.contexts.end()) { st.last_error = SNMPAPI_CONTEXT_INVALID_; return SNMPAPI_FAILURE_; }
        data = it->second.data;
    }
    if (data.empty()) {
        str->len = 0;
        str->ptr = nullptr;
        return SNMPAPI_SUCCESS_;
    }
    BYTE *buf = (BYTE *)tt_SnmpUtilMemAlloc((UINT)data.size());
    if (!buf) {
        auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); st.last_error = SNMPAPI_ALLOC_ERROR_;
        return SNMPAPI_FAILURE_;
    }
    memcpy(buf, data.data(), data.size());
    str->len = (uint32_t)data.size();
    str->ptr = buf;
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpFreeContext(HANDLE ctx)
{
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    if (st.contexts.erase(ctx)) return SNMPAPI_SUCCESS_;
    st.last_error = SNMPAPI_CONTEXT_INVALID_;
    return SNMPAPI_FAILURE_;
}

static bool wsnmp_try_copy_vbs(const std::vector<WinSnmpVb> &src, std::vector<WinSnmpVb> &dst)
{
    dst.clear();
    if (!tt::try_vec_grow(dst, src.size())) return false;
    for (const auto &s : src) {
        WinSnmpVb d{};
        if (!tt::try_vec_grow(d.oid, s.oid.size()) ||
            !tt::try_vec_grow(d.octets, s.octets.size()) ||
            !tt::try_vec_grow(d.val_oid, s.val_oid.size())) {
            dst.clear();
            return false;
        }
        d.oid.assign(s.oid.begin(), s.oid.end());
        d.syntax = s.syntax;
        d.snum = s.snum;
        d.unum = s.unum;
        d.c64 = s.c64;
        d.octets.assign(s.octets.begin(), s.octets.end());
        d.val_oid.assign(s.val_oid.begin(), s.val_oid.end());
        dst.push_back(std::move(d));
    }
    return true;
}

static WINAPI HANDLE tt_SnmpCreateVbl(HANDLE sess, const smiOID_ *name, const smiVALUE_ *val)
{
    WinSnmpVbl vbl;
    vbl.session = sess;
    if (name) {
        WinSnmpVb first;
        DWORD err = 0;
        if (!wsnmp_read_vb(name, val, first, err)) {
            auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); wsnmp_set_err_locked(st, sess, err);
            return nullptr;
        }
        if (!tt::try_vec_grow(vbl.items, 1u)) {
            auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
            return nullptr;
        }
        vbl.items.push_back(std::move(first));
    }
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    if (!st.sessions.count(sess)) { st.last_error = SNMPAPI_SESSION_INVALID_; return nullptr; }
    if (!tt::try_hash_insert_probe(st.vbls)) { wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_); return nullptr; }
    HANDLE h = (HANDLE)(st.next_handle++);
    st.vbls.emplace(h, std::move(vbl));
    return h;
}

static WINAPI HANDLE tt_SnmpDuplicateVbl(HANDLE sess, HANDLE vbl)
{
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    if (!st.sessions.count(sess)) { st.last_error = SNMPAPI_SESSION_INVALID_; return nullptr; }
    auto it = st.vbls.find(vbl);
    if (it == st.vbls.end()) { wsnmp_set_err_locked(st, sess, SNMPAPI_VBL_INVALID_); return nullptr; }
    WinSnmpVbl copy;
    copy.session = sess;
    if (!wsnmp_try_copy_vbs(it->second.items, copy.items) || !tt::try_hash_insert_probe(st.vbls)) {
        wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
        return nullptr;
    }
    HANDLE h = (HANDLE)(st.next_handle++);
    st.vbls.emplace(h, std::move(copy));
    return h;
}

static WINAPI DWORD tt_SnmpFreeVbl(HANDLE vbl)
{
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    if (st.vbls.erase(vbl)) return SNMPAPI_SUCCESS_;
    st.last_error = SNMPAPI_VBL_INVALID_;
    return SNMPAPI_FAILURE_;
}

static WINAPI DWORD tt_SnmpCountVbl(HANDLE vbl)
{
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.vbls.find(vbl);
    if (it == st.vbls.end()) { st.last_error = SNMPAPI_VBL_INVALID_; return SNMPAPI_FAILURE_; }
    if (it->second.items.empty()) { wsnmp_set_err_locked(st, it->second.session, SNMPAPI_NOOP_); return 0u; }
    return (DWORD)it->second.items.size();
}

static WINAPI DWORD tt_SnmpGetVb(HANDLE vbl, DWORD idx, smiOID_ *name, smiVALUE_ *val)
{
    if ((name && !tt_mem_writable(name, sizeof(*name))) || (val && !tt_mem_writable(val, sizeof(*val))))
        return SNMPAPI_FAILURE_;
    WinSnmpVb item;
    {
        auto &st = wsnmp_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.vbls.find(vbl);
        if (it == st.vbls.end()) { st.last_error = SNMPAPI_VBL_INVALID_; return SNMPAPI_FAILURE_; }
        if (idx == 0 || idx > it->second.items.size()) {
            wsnmp_set_err_locked(st, it->second.session, SNMPAPI_INDEX_INVALID_);
            return SNMPAPI_FAILURE_;
        }
        item = it->second.items[idx - 1];
    }
    if (!wsnmp_write_vb(item, name, val)) {
        auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); st.last_error = SNMPAPI_ALLOC_ERROR_;
        return SNMPAPI_FAILURE_;
    }
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpSetVb(HANDLE vbl, DWORD idx, const smiOID_ *name, const smiVALUE_ *val)
{
    WinSnmpVb item;
    DWORD err = 0;
    if (!wsnmp_read_vb(name, val, item, err)) {
        auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); st.last_error = err;
        return SNMPAPI_FAILURE_;
    }
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.vbls.find(vbl);
    if (it == st.vbls.end()) { st.last_error = SNMPAPI_VBL_INVALID_; return SNMPAPI_FAILURE_; }
    if (idx == 0) {
        if (!tt::try_vec_grow(it->second.items, it->second.items.size() + 1u)) {
            wsnmp_set_err_locked(st, it->second.session, SNMPAPI_ALLOC_ERROR_);
            return SNMPAPI_FAILURE_;
        }
        it->second.items.push_back(std::move(item));
        return (DWORD)it->second.items.size();
    }
    if (idx > it->second.items.size()) {
        wsnmp_set_err_locked(st, it->second.session, SNMPAPI_INDEX_INVALID_);
        return SNMPAPI_FAILURE_;
    }
    it->second.items[idx - 1] = std::move(item);
    return idx;
}

static WINAPI DWORD tt_SnmpDeleteVb(HANDLE vbl, DWORD idx)
{
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.vbls.find(vbl);
    if (it == st.vbls.end()) { st.last_error = SNMPAPI_VBL_INVALID_; return SNMPAPI_FAILURE_; }
    if (idx == 0 || idx > it->second.items.size()) {
        wsnmp_set_err_locked(st, it->second.session, SNMPAPI_INDEX_INVALID_);
        return SNMPAPI_FAILURE_;
    }
    it->second.items.erase(it->second.items.begin() + (ptrdiff_t)(idx - 1));
    return SNMPAPI_SUCCESS_;
}

static WINAPI HANDLE tt_SnmpCreatePdu(HANDLE sess, DWORD t, DWORD req, DWORD err, DWORD idx, HANDLE vbl)
{
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    if (!st.sessions.count(sess)) { st.last_error = SNMPAPI_SESSION_INVALID_; return nullptr; }
    WinSnmpPdu pdu;
    pdu.session = sess;
    pdu.pdu_type = t ? (int32_t)t : 0xA0;
    pdu.req_id = (int32_t)req;
    pdu.err_status = (int32_t)err;
    pdu.err_index = (int32_t)idx;
    if (vbl) {
        auto vit = st.vbls.find(vbl);
        if (vit == st.vbls.end()) { wsnmp_set_err_locked(st, sess, SNMPAPI_VBL_INVALID_); return nullptr; }
        if (!wsnmp_try_copy_vbs(vit->second.items, pdu.vbs)) { wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_); return nullptr; }
    }
    if (!tt::try_hash_insert_probe(st.pdus)) { wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_); return nullptr; }
    HANDLE h = (HANDLE)(st.next_handle++);
    st.pdus.emplace(h, std::move(pdu));
    return h;
}

static WINAPI DWORD tt_SnmpGetPduData(HANDLE pdu, DWORD *t, DWORD *req, DWORD *err, DWORD *idx, HANDLE *vbl)
{
    if ((t && !tt_mem_writable(t, 4)) || (req && !tt_mem_writable(req, 4)) ||
        (err && !tt_mem_writable(err, 4)) || (idx && !tt_mem_writable(idx, 4)) ||
        (vbl && !tt_mem_writable(vbl, sizeof(*vbl))))
        return SNMPAPI_FAILURE_;
    DWORD ot = 0, oreq = 0, oerr = 0, oidx = 0;
    HANDLE ovbl = nullptr;
    {
        auto &st = wsnmp_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.pdus.find(pdu);
        if (it == st.pdus.end()) { st.last_error = SNMPAPI_PDU_INVALID_; return SNMPAPI_FAILURE_; }
        ot = (DWORD)it->second.pdu_type;
        oreq = (DWORD)it->second.req_id;
        oerr = (DWORD)it->second.err_status;
        oidx = (DWORD)it->second.err_index;
        if (vbl) {
            WinSnmpVbl nv;
            nv.session = it->second.session;
            if (!wsnmp_try_copy_vbs(it->second.vbs, nv.items) || !tt::try_hash_insert_probe(st.vbls)) {
                wsnmp_set_err_locked(st, it->second.session, SNMPAPI_ALLOC_ERROR_);
                return SNMPAPI_FAILURE_;
            }
            HANDLE vh = (HANDLE)(st.next_handle++);
            st.vbls.emplace(vh, std::move(nv));
            ovbl = vh;
        }
    }
    if ((t && !tt_poke_copy(t, &ot, sizeof ot)) || (req && !tt_poke_copy(req, &oreq, sizeof oreq)) ||
        (err && !tt_poke_copy(err, &oerr, sizeof oerr)) || (idx && !tt_poke_copy(idx, &oidx, sizeof oidx)) ||
        (vbl && !tt_poke_copy(vbl, &ovbl, sizeof ovbl))) {
        if (ovbl) {
            auto &st = wsnmp_state();
            tt::SysvScopedLock lk(st.mu);
            st.vbls.erase(ovbl);
        }
        return SNMPAPI_FAILURE_;
    }
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpSetPduData(HANDLE pdu, const DWORD *t, const DWORD *req, const DWORD *err,
                                      const DWORD *idx, const HANDLE *vbl)
{
    DWORD nt = 0, nreq = 0, nerr = 0, nidx = 0;
    HANDLE nvbl = nullptr;
    if ((t && !tt_peek_copy(&nt, t, 4)) || (req && !tt_peek_copy(&nreq, req, 4)) ||
        (err && !tt_peek_copy(&nerr, err, 4)) || (idx && !tt_peek_copy(&nidx, idx, 4)) ||
        (vbl && !tt_peek_copy(&nvbl, vbl, sizeof(nvbl))))
        return SNMPAPI_FAILURE_;
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.pdus.find(pdu);
    if (it == st.pdus.end()) { st.last_error = SNMPAPI_PDU_INVALID_; return SNMPAPI_FAILURE_; }
    if (vbl) {
        if (!nvbl) {
            it->second.vbs.clear();
        } else {
            auto vit = st.vbls.find(nvbl);
            if (vit == st.vbls.end()) { wsnmp_set_err_locked(st, it->second.session, SNMPAPI_VBL_INVALID_); return SNMPAPI_FAILURE_; }
            std::vector<WinSnmpVb> copied;
            if (!wsnmp_try_copy_vbs(vit->second.items, copied)) {
                wsnmp_set_err_locked(st, it->second.session, SNMPAPI_ALLOC_ERROR_);
                return SNMPAPI_FAILURE_;
            }
            it->second.vbs = std::move(copied);
        }
    }
    if (t) it->second.pdu_type = (int32_t)nt;
    if (req) it->second.req_id = (int32_t)nreq;
    if (err) it->second.err_status = (int32_t)nerr;
    if (idx) it->second.err_index = (int32_t)nidx;
    return SNMPAPI_SUCCESS_;
}

static WINAPI HANDLE tt_SnmpDuplicatePdu(HANDLE sess, HANDLE pdu)
{
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    if (!st.sessions.count(sess)) { st.last_error = SNMPAPI_SESSION_INVALID_; return nullptr; }
    auto it = st.pdus.find(pdu);
    if (it == st.pdus.end()) { wsnmp_set_err_locked(st, sess, SNMPAPI_PDU_INVALID_); return nullptr; }
    WinSnmpPdu cp;
    cp.session = sess;
    cp.pdu_type = it->second.pdu_type;
    cp.req_id = it->second.req_id;
    cp.err_status = it->second.err_status;
    cp.err_index = it->second.err_index;
    if (!wsnmp_try_copy_vbs(it->second.vbs, cp.vbs) || !tt::try_hash_insert_probe(st.pdus)) {
        wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
        return nullptr;
    }
    HANDLE h = (HANDLE)(st.next_handle++);
    st.pdus.emplace(h, std::move(cp));
    return h;
}

static WINAPI DWORD tt_SnmpFreePdu(HANDLE pdu)
{
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    if (st.pdus.erase(pdu)) return SNMPAPI_SUCCESS_;
    st.last_error = SNMPAPI_PDU_INVALID_;
    return SNMPAPI_FAILURE_;
}

static WINAPI DWORD tt_SnmpEncodeMsg(HANDLE sess, HANDLE src, HANDLE dst, HANDLE ctx, HANDLE pdu, smiOCTETS_ *buf)
{
    if (!buf || !tt_mem_writable(buf, sizeof(*buf))) return SNMPAPI_FAILURE_;
    std::vector<BYTE> community;
    WinSnmpPdu pcopy;
    {
        auto &st = wsnmp_state();
        tt::SysvScopedLock lk(st.mu);
        if (!st.sessions.count(sess)) { st.last_error = SNMPAPI_SESSION_INVALID_; return SNMPAPI_FAILURE_; }
        if (src && !st.entities.count(src)) { wsnmp_set_err_locked(st, sess, SNMPAPI_ENTITY_INVALID_); return SNMPAPI_FAILURE_; }
        if (dst && !st.entities.count(dst)) { wsnmp_set_err_locked(st, sess, SNMPAPI_ENTITY_INVALID_); return SNMPAPI_FAILURE_; }
        auto cit = st.contexts.find(ctx);
        if (cit == st.contexts.end()) { wsnmp_set_err_locked(st, sess, SNMPAPI_CONTEXT_INVALID_); return SNMPAPI_FAILURE_; }
        auto pit = st.pdus.find(pdu);
        if (pit == st.pdus.end()) { wsnmp_set_err_locked(st, sess, SNMPAPI_PDU_INVALID_); return SNMPAPI_FAILURE_; }
        community = cit->second.data;
        pcopy = pit->second;
    }
    auto enc_oom = [&]() -> DWORD {
        auto &st = wsnmp_state();
        tt::SysvScopedLock lk(st.mu);
        wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
        return SNMPAPI_FAILURE_;
    };
    std::vector<BYTE> vbl_body;
    for (const auto &v : pcopy.vbs) {
        std::vector<BYTE> vb;
        if (!ber_push_oid(vb, v.oid.data(), v.oid.size())) return enc_oom();
        switch (v.syntax) {
        case 0x02: if (!ber_push_int(vb, 0x02, v.snum)) return enc_oom(); break;
        case 0x41: case 0x42: case 0x43: case 0x47: if (!ber_push_int(vb, (BYTE)v.syntax, (int64_t)v.unum)) return enc_oom(); break;
        case 0x46: if (!ber_push_int(vb, 0x46, (int64_t)(((uint64_t)v.c64.hipart << 32) | v.c64.lopart))) return enc_oom(); break;
        case 0x03: case 0x04: case 0x40: case 0x44: case 0x45:
            if (!ber_check_cap(vb, 1) || (vb.push_back((BYTE)v.syntax), !ber_push_len(vb, v.octets.size())) || !ber_check_cap(vb, v.octets.size()))
                return enc_oom();
            vb.insert(vb.end(), v.octets.begin(), v.octets.end());
            break;
        case 0x06: if (!ber_push_oid(vb, v.val_oid.data(), v.val_oid.size())) return enc_oom(); break;
        default:
            if (!ber_check_cap(vb, 2)) return enc_oom();
            vb.push_back(0x05); vb.push_back(0);
            break;
        }
        if (!ber_wrap(vbl_body, 0x30, vb)) return enc_oom();
    }
    std::vector<BYTE> pdu_body;
    if (!ber_push_int(pdu_body, 0x02, pcopy.req_id) ||
        !ber_push_int(pdu_body, 0x02, pcopy.err_status) ||
        !ber_push_int(pdu_body, 0x02, pcopy.err_index) ||
        !ber_wrap(pdu_body, 0x30, vbl_body))
        return enc_oom();
    std::vector<BYTE> top_body;
    if (!ber_push_int(top_body, 0x02, 1) || /* SNMPv2c */
        !ber_check_cap(top_body, 1) ||
        (top_body.push_back(0x04), !ber_push_len(top_body, community.size())) ||
        !ber_check_cap(top_body, community.size()))
        return enc_oom();
    top_body.insert(top_body.end(), community.begin(), community.end());
    if (!ber_wrap(top_body, (BYTE)(pcopy.pdu_type & 0xFF), pdu_body)) return enc_oom();
    std::vector<BYTE> pkt;
    if (!ber_wrap(pkt, 0x30, top_body) || pkt.size() > UINT_MAX) return enc_oom();

    BYTE *out = (BYTE *)tt_SnmpUtilMemAlloc((UINT)pkt.size());
    if (!out) return enc_oom();
    memcpy(out, pkt.data(), pkt.size());
    buf->len = (uint32_t)pkt.size();
    buf->ptr = out;
    return buf->len;
}

static WINAPI DWORD tt_SnmpDecodeMsg(HANDLE sess, HANDLE *pSrc, HANDLE *pDst, HANDLE *pCtx, HANDLE *pPdu, const smiOCTETS_ *buf)
{
    if (!buf || !tt_mem_readable(buf, sizeof(*buf)))
        return SNMPAPI_FAILURE_;
    smiOCTETS_ snap{};
    memcpy(&snap, buf, sizeof(snap));
    if (snap.len < 4 || !snap.ptr || !tt_mem_readable(snap.ptr, snap.len) ||
        (pSrc && !tt_mem_writable(pSrc, sizeof(*pSrc))) ||
        (pDst && !tt_mem_writable(pDst, sizeof(*pDst))) ||
        (pCtx && !tt_mem_writable(pCtx, sizeof(*pCtx))) ||
        (pPdu && !tt_mem_writable(pPdu, sizeof(*pPdu))))
        return SNMPAPI_FAILURE_;

    std::vector<BYTE> raw;
    if (!tt::try_vec_grow(raw, snap.len)) {
        auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
        return SNMPAPI_FAILURE_;
    }
    raw.assign(snap.ptr, snap.ptr + snap.len);
    size_t pos = 0;
    BYTE tag = 0; const BYTE *body = nullptr; size_t blen = 0;
    if (!ber_read_tlv(raw.data(), raw.size(), pos, tag, body, blen) || tag != 0x30) {
        auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); wsnmp_set_err_locked(st, sess, SNMPAPI_MESSAGE_INVALID_);
        return SNMPAPI_FAILURE_;
    }
    size_t ipos = 0;
    BYTE vtag, ctag, ptag; const BYTE *vval, *cval, *pval; size_t vlen, clen, plen;
    int64_t ver = 0;
    if (!ber_read_tlv(body, blen, ipos, vtag, vval, vlen) || vtag != 0x02 || !ber_parse_int(vval, vlen, ver) ||
        !ber_read_tlv(body, blen, ipos, ctag, cval, clen) || ctag != 0x04 ||
        !ber_read_tlv(body, blen, ipos, ptag, pval, plen)) {
        auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); wsnmp_set_err_locked(st, sess, SNMPAPI_MESSAGE_INVALID_);
        return SNMPAPI_FAILURE_;
    }
    WinSnmpPdu pdu;
    pdu.session = sess;
    pdu.pdu_type = ptag;
    size_t ppos = 0;
    BYTE t1, t2, t3, t4; const BYTE *v1, *v2, *v3, *v4; size_t l1, l2, l3, l4;
    int64_t r = 0, es = 0, ei = 0;
    if (!ber_read_tlv(pval, plen, ppos, t1, v1, l1) || !ber_parse_int(v1, l1, r) ||
        !ber_read_tlv(pval, plen, ppos, t2, v2, l2) || !ber_parse_int(v2, l2, es) ||
        !ber_read_tlv(pval, plen, ppos, t3, v3, l3) || !ber_parse_int(v3, l3, ei) ||
        !ber_read_tlv(pval, plen, ppos, t4, v4, l4) || t4 != 0x30) {
        auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); wsnmp_set_err_locked(st, sess, SNMPAPI_MESSAGE_INVALID_);
        return SNMPAPI_FAILURE_;
    }
    pdu.req_id = (int32_t)r;
    pdu.err_status = (int32_t)es;
    pdu.err_index = (int32_t)ei;
    size_t vpos = 0;
    while (vpos < l4) {
        BYTE bt; const BYTE *bv; size_t bl;
        if (!ber_read_tlv(v4, l4, vpos, bt, bv, bl) || bt != 0x30) break;
        size_t bpos = 0;
        BYTE ot, vt; const BYTE *ov, *vv; size_t ol, vl;
        if (!ber_read_tlv(bv, bl, bpos, ot, ov, ol) || ot != 0x06 ||
            !ber_read_tlv(bv, bl, bpos, vt, vv, vl))
            break;
        WinSnmpVb item;
        if (!ber_parse_oid(ov, ol, item.oid)) {
            auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); wsnmp_set_err_locked(st, sess, SNMPAPI_MESSAGE_INVALID_);
            return SNMPAPI_FAILURE_;
        }
        item.syntax = vt;
        if (vt == 0x02) { int64_t iv = 0; if (ber_parse_int(vv, vl, iv)) item.snum = (int32_t)iv; }
        else if (vt == 0x41 || vt == 0x42 || vt == 0x43 || vt == 0x47) { int64_t uv = 0; if (ber_parse_int(vv, vl, uv)) item.unum = (uint32_t)uv; }
        else if (vt == 0x46) { int64_t uv = 0; if (ber_parse_int(vv, vl, uv)) { item.c64.hipart = (uint32_t)((uint64_t)uv >> 32); item.c64.lopart = (uint32_t)uv; } }
        else if (vt == 0x03 || vt == 0x04 || vt == 0x40 || vt == 0x44 || vt == 0x45) {
            if (!tt::try_vec_grow(item.octets, vl)) {
                auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
                return SNMPAPI_FAILURE_;
            }
            item.octets.assign(vv, vv + vl);
        } else if (vt == 0x06) {
            if (!ber_parse_oid(vv, vl, item.val_oid)) {
                auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); wsnmp_set_err_locked(st, sess, SNMPAPI_MESSAGE_INVALID_);
                return SNMPAPI_FAILURE_;
            }
        }
        if (!tt::try_vec_grow(pdu.vbs, pdu.vbs.size() + 1)) {
            auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
            return SNMPAPI_FAILURE_;
        }
        pdu.vbs.push_back(std::move(item));
    }

    std::vector<BYTE> ctx_copy;
    if (pCtx && clen > 0) {
        if (!tt::try_vec_grow(ctx_copy, clen)) {
            auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
            return SNMPAPI_FAILURE_;
        }
        ctx_copy.assign(cval, cval + clen);
    }
    HANDLE osrc = nullptr, odst = nullptr, octx = nullptr, opdu = nullptr;
    {
        auto &st = wsnmp_state();
        tt::SysvScopedLock lk(st.mu);
        if (!st.sessions.count(sess)) { st.last_error = SNMPAPI_SESSION_INVALID_; return SNMPAPI_FAILURE_; }
        size_t ent_extra = 0;
        if (pSrc && pDst) {
            ent_extra = sizeof(decltype(st.entities)::value_type) + 64u;
            if (st.entities.size() + 2u >= st.entities.bucket_count()) {
                size_t bc = st.entities.bucket_count() < 16u ? 16u : st.entities.bucket_count();
                size_t rb = 0;
                if (!tt::checked_mul(bc, (size_t)(3u * sizeof(void *)), &rb) ||
                    !tt::checked_add(ent_extra, rb, &ent_extra)) {
                    wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
                    return SNMPAPI_FAILURE_;
                }
            }
        }
        size_t n_ent = 0, n_ctx = 0, n_pdu = 0, total = 0;
        if (((pSrc || pDst) && !tt::hash_insert_probe_bytes(st.entities, &n_ent, ent_extra)) ||
            (pCtx && !tt::hash_insert_probe_bytes(st.contexts, &n_ctx)) ||
            (pPdu && !tt::hash_insert_probe_bytes(st.pdus, &n_pdu)) ||
            __builtin_add_overflow(n_ent, n_ctx, &total) ||
            __builtin_add_overflow(total, n_pdu, &total) ||
            (total && !tt::try_alloc_probe(total))) {
            wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
            return SNMPAPI_FAILURE_;
        }
        if (pSrc) { osrc = (HANDLE)(st.next_handle++); st.entities[osrc] = WinSnmpEntity{ sess, "127.0.0.1" }; }
        if (pDst) { odst = (HANDLE)(st.next_handle++); st.entities[odst] = WinSnmpEntity{ sess, "127.0.0.1" }; }
        if (pCtx) { octx = (HANDLE)(st.next_handle++); st.contexts[octx] = WinSnmpContext{ sess, std::move(ctx_copy) }; }
        if (pPdu) { opdu = (HANDLE)(st.next_handle++); st.pdus[opdu] = std::move(pdu); }
    }
    if ((pSrc && !tt_probe_poke_copy(pSrc, &osrc, sizeof osrc)) ||
        (pDst && !tt_probe_poke_copy(pDst, &odst, sizeof odst)) ||
        (pCtx && !tt_probe_poke_copy(pCtx, &octx, sizeof octx)) ||
        (pPdu && !tt_probe_poke_copy(pPdu, &opdu, sizeof opdu))) {
        auto &st = wsnmp_state();
        tt::SysvScopedLock lk(st.mu);
        if (osrc) st.entities.erase(osrc);
        if (odst) st.entities.erase(odst);
        if (octx) st.contexts.erase(octx);
        if (opdu) st.pdus.erase(opdu);
        wsnmp_set_err_locked(st, sess, SNMPAPI_OTHER_ERROR_);
        return SNMPAPI_FAILURE_;
    }
    return (DWORD)raw.size();
}

static WINAPI DWORD tt_SnmpSendMsg(HANDLE sess, HANDLE src, HANDLE dst, HANDLE ctx, HANDLE pdu)
{
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    auto sit = st.sessions.find(sess);
    if (sit == st.sessions.end()) { st.last_error = SNMPAPI_SESSION_INVALID_; return SNMPAPI_FAILURE_; }
    auto src_it = src ? st.entities.find(src) : st.entities.end();
    if (src && src_it == st.entities.end()) { wsnmp_set_err_locked(st, sess, SNMPAPI_ENTITY_INVALID_); return SNMPAPI_FAILURE_; }
    auto dit = st.entities.find(dst);
    if (dit == st.entities.end()) { wsnmp_set_err_locked(st, sess, SNMPAPI_ENTITY_INVALID_); return SNMPAPI_FAILURE_; }
    auto cit = st.contexts.find(ctx);
    if (cit == st.contexts.end()) { wsnmp_set_err_locked(st, sess, SNMPAPI_CONTEXT_INVALID_); return SNMPAPI_FAILURE_; }
    auto pit = st.pdus.find(pdu);
    if (pit == st.pdus.end()) { wsnmp_set_err_locked(st, sess, SNMPAPI_PDU_INVALID_); return SNMPAPI_FAILURE_; }

    /* Deliver locally if dst is listening or loopback */
    bool local = dit->second.listening || dit->second.addr == "127.0.0.1" || dit->second.addr == "localhost";
    if (!local) {
        wsnmp_set_err_locked(st, sess, SNMPAPI_TL_UNDELIVERABLE_);
        return SNMPAPI_FAILURE_;
    }
    size_t extra = 0, vb_b = 0;
    const size_t src_len = src ? src_it->second.addr.size() : 9u;
    bool ok = tt::checked_add(src_len + 1u, dit->second.addr.size() + 1u, &extra) &&
              tt::checked_add(extra, cit->second.data.size(), &extra) &&
              tt::checked_mul(pit->second.vbs.size(), sizeof(WinSnmpVb), &vb_b) &&
              tt::checked_add(extra, vb_b, &extra);
    for (const auto &v : pit->second.vbs) {
        if (!ok) break;
        size_t ob = 0, vob = 0;
        ok = tt::checked_mul(v.oid.size(), sizeof(uint32_t), &ob) &&
             tt::checked_mul(v.val_oid.size(), sizeof(uint32_t), &vob) &&
             tt::checked_add(extra, ob, &extra) &&
             tt::checked_add(extra, v.octets.size(), &extra) &&
             tt::checked_add(extra, vob, &extra);
    }
    if (!ok || (extra && !tt::try_alloc_probe(extra)) ||
        !tt::try_vec_grow(sit->second.inbox, sit->second.inbox.size() + 1u)) {
        wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
        return SNMPAPI_FAILURE_;
    }
    WinSnmpQueuedMsg qm;
    qm.src_addr = src ? src_it->second.addr : std::string("127.0.0.1");
    qm.dst_addr = dit->second.addr;
    qm.context = cit->second.data;
    qm.pdu = pit->second;
    sit->second.inbox.push_back(std::move(qm));
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpRecvMsg(HANDLE sess, HANDLE *pSrc, HANDLE *pDst, HANDLE *pCtx, HANDLE *pPdu)
{
    if ((pSrc && !tt_mem_writable(pSrc, sizeof(*pSrc))) ||
        (pDst && !tt_mem_writable(pDst, sizeof(*pDst))) ||
        (pCtx && !tt_mem_writable(pCtx, sizeof(*pCtx))) ||
        (pPdu && !tt_mem_writable(pPdu, sizeof(*pPdu))))
        return SNMPAPI_FAILURE_;
    HANDLE osrc = nullptr, odst = nullptr, octx = nullptr, opdu = nullptr;
    {
        auto &st = wsnmp_state();
        tt::SysvScopedLock lk(st.mu);
        auto sit = st.sessions.find(sess);
        if (sit == st.sessions.end()) { st.last_error = SNMPAPI_SESSION_INVALID_; return SNMPAPI_FAILURE_; }
        if (sit->second.inbox_head >= sit->second.inbox.size()) {
            wsnmp_set_err_locked(st, sess, SNMPAPI_NOOP_);
            return SNMPAPI_FAILURE_;
        }
        size_t ent_extra = 0;
        if (pSrc && pDst) {
            ent_extra = sizeof(decltype(st.entities)::value_type) + 64u;
            if (st.entities.size() + 2u >= st.entities.bucket_count()) {
                size_t bc = st.entities.bucket_count() < 16u ? 16u : st.entities.bucket_count();
                size_t rb = 0;
                if (!tt::checked_mul(bc, (size_t)(3u * sizeof(void *)), &rb) ||
                    !tt::checked_add(ent_extra, rb, &ent_extra)) {
                    wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
                    return SNMPAPI_FAILURE_;
                }
            }
        }
        size_t probe_bytes = 0, part = 0;
        if (pSrc || pDst) {
            if (!tt::hash_insert_probe_bytes(st.entities, &part, ent_extra) ||
                !tt::checked_add(probe_bytes, part, &probe_bytes)) {
                wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
                return SNMPAPI_FAILURE_;
            }
        }
        if (pCtx) {
            if (!tt::hash_insert_probe_bytes(st.contexts, &part) ||
                !tt::checked_add(probe_bytes, part, &probe_bytes)) {
                wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
                return SNMPAPI_FAILURE_;
            }
        }
        if (pPdu) {
            if (!tt::hash_insert_probe_bytes(st.pdus, &part) ||
                !tt::checked_add(probe_bytes, part, &probe_bytes)) {
                wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
                return SNMPAPI_FAILURE_;
            }
        }
        if (probe_bytes && !tt::try_alloc_probe(probe_bytes)) {
            wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
            return SNMPAPI_FAILURE_;
        }
        WinSnmpQueuedMsg qm = std::move(sit->second.inbox[sit->second.inbox_head++]);
        if (sit->second.inbox_head >= sit->second.inbox.size()) {
            sit->second.inbox.clear();
            sit->second.inbox_head = 0;
        } else if (sit->second.inbox_head >= 64u && sit->second.inbox_head * 2u >= sit->second.inbox.size()) {
            sit->second.inbox.erase(sit->second.inbox.begin(), sit->second.inbox.begin() + (ptrdiff_t)sit->second.inbox_head);
            sit->second.inbox_head = 0;
        }
        if (pSrc) { osrc = (HANDLE)(st.next_handle++); st.entities[osrc] = WinSnmpEntity{ sess, std::move(qm.src_addr) }; }
        if (pDst) { odst = (HANDLE)(st.next_handle++); st.entities[odst] = WinSnmpEntity{ sess, std::move(qm.dst_addr) }; }
        if (pCtx) { octx = (HANDLE)(st.next_handle++); st.contexts[octx] = WinSnmpContext{ sess, std::move(qm.context) }; }
        if (pPdu) { opdu = (HANDLE)(st.next_handle++); qm.pdu.session = sess; st.pdus[opdu] = std::move(qm.pdu); }
    }
    if ((pSrc && !tt_probe_poke_copy(pSrc, &osrc, sizeof osrc)) ||
        (pDst && !tt_probe_poke_copy(pDst, &odst, sizeof odst)) ||
        (pCtx && !tt_probe_poke_copy(pCtx, &octx, sizeof octx)) ||
        (pPdu && !tt_probe_poke_copy(pPdu, &opdu, sizeof opdu))) {
        auto &st = wsnmp_state();
        tt::SysvScopedLock lk(st.mu);
        if (osrc) st.entities.erase(osrc);
        if (odst) st.entities.erase(odst);
        if (octx) st.contexts.erase(octx);
        if (opdu) st.pdus.erase(opdu);
        wsnmp_set_err_locked(st, sess, SNMPAPI_OTHER_ERROR_);
        return SNMPAPI_FAILURE_;
    }
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpRegister(HANDLE sess, HANDLE src, HANDLE dst, HANDLE ctx, const smiOID_ *notf, DWORD state)
{
    if (state != 0u && state != 1u) {
        auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); wsnmp_set_err_locked(st, sess, SNMPAPI_MODE_INVALID_);
        return SNMPAPI_FAILURE_;
    }
    std::vector<uint32_t> noid;
    if (notf) {
        smiOID_ ns{};
        if (!tt_mem_readable(notf, sizeof(ns)) || !tt_peek_copy(&ns, notf, sizeof(ns))) return SNMPAPI_FAILURE_;
        if (ns.len > 0) {
            size_t nb = 0;
            if (!ns.ptr || ns.len > 128u || !tt::checked_mul((size_t)ns.len, sizeof(uint32_t), &nb) ||
                !tt_mem_readable(ns.ptr, nb))
                return SNMPAPI_FAILURE_;
            if (!tt::try_vec_grow(noid, ns.len)) {
                auto &st = wsnmp_state(); tt::SysvScopedLock lk(st.mu); wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
                return SNMPAPI_FAILURE_;
            }
            noid.resize(ns.len);
            if (!tt_peek_copy(noid.data(), ns.ptr, nb)) return SNMPAPI_FAILURE_;
        }
    }
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    auto sit = st.sessions.find(sess);
    if (sit == st.sessions.end()) { st.last_error = SNMPAPI_SESSION_INVALID_; return SNMPAPI_FAILURE_; }
    if (src && !st.entities.count(src)) { wsnmp_set_err_locked(st, sess, SNMPAPI_ENTITY_INVALID_); return SNMPAPI_FAILURE_; }
    if (dst && !st.entities.count(dst)) { wsnmp_set_err_locked(st, sess, SNMPAPI_ENTITY_INVALID_); return SNMPAPI_FAILURE_; }
    if (ctx && !st.contexts.count(ctx)) { wsnmp_set_err_locked(st, sess, SNMPAPI_CONTEXT_INVALID_); return SNMPAPI_FAILURE_; }
    auto &regs = sit->second.regs;
    if (state == 1u) {
        if (!tt::try_vec_grow(regs, regs.size() + 1u)) {
            wsnmp_set_err_locked(st, sess, SNMPAPI_ALLOC_ERROR_);
            return SNMPAPI_FAILURE_;
        }
        regs.push_back(WinSnmpReg{ src, dst, ctx, std::move(noid) });
    } else {
        regs.erase(std::remove_if(regs.begin(), regs.end(), [&](const WinSnmpReg &r) {
            return r.src == src && r.dst == dst && r.ctx == ctx && r.notif_oid == noid;
        }), regs.end());
    }
    return SNMPAPI_SUCCESS_;
}

static WINAPI DWORD tt_SnmpCancelMsg(HANDLE sess, DWORD req)
{
    auto &st = wsnmp_state();
    tt::SysvScopedLock lk(st.mu);
    auto sit = st.sessions.find(sess);
    if (sit == st.sessions.end()) { st.last_error = SNMPAPI_SESSION_INVALID_; return SNMPAPI_FAILURE_; }
    auto &inbox = sit->second.inbox;
    auto old_sz = inbox.size();
    inbox.erase(std::remove_if(inbox.begin() + (ptrdiff_t)sit->second.inbox_head, inbox.end(),
        [req](const WinSnmpQueuedMsg &m) { return (DWORD)m.pdu.req_id == req; }), inbox.end());
    if (sit->second.inbox_head >= inbox.size()) { inbox.clear(); sit->second.inbox_head = 0; }
    if (inbox.size() < old_sz) return SNMPAPI_SUCCESS_;
    wsnmp_set_err_locked(st, sess, SNMPAPI_NOOP_);
    return SNMPAPI_FAILURE_;
}

/* ============================================================================
 * 3. inetmib1.dll (4/4) & 4. mgmtapi.dll (9/9)
 * ============================================================================ */

static UINT g_mib2_ids[] = { 1, 3, 6, 1, 2, 1, 1 };

struct MibEntry {
    std::vector<UINT> oid;
    BYTE type = ASN_INTEGER_;
    int32_t ival = 0;
    std::vector<BYTE> bytes;
};

static std::vector<MibEntry> inetmib1_build_entries()
{
    std::vector<MibEntry> out;
    struct IfRec { UINT idx; std::string name; unsigned flags; };
    std::map<UINT, IfRec> ifaces;
    struct IpRec { uint8_t ip[4]; uint8_t mask[4]; UINT idx; };
    std::map<uint32_t, IpRec> ipaddrs;
    struct RouteRec { uint8_t dest[4]; uint8_t gw[4]; uint8_t mask[4]; UINT idx; };
    std::map<uint32_t, RouteRec> routes;

    struct ifaddrs *ifa = nullptr;
    if (getifaddrs(&ifa) == 0 && ifa) {
        UINT fallback_idx = 1;
        for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
            if (!p->ifa_name) continue;
            UINT idx = if_nametoindex(p->ifa_name);
            if (idx == 0) idx = fallback_idx++;
            if (!ifaces.count(idx))
                ifaces[idx] = IfRec{ idx, p->ifa_name, p->ifa_flags };
            if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET) {
                const auto *s4 = (const sockaddr_in *)p->ifa_addr;
                uint32_t key = ntohl(s4->sin_addr.s_addr);
                IpRec r{};
                memcpy(r.ip, &s4->sin_addr.s_addr, 4);
                if (p->ifa_netmask && p->ifa_netmask->sa_family == AF_INET)
                    memcpy(r.mask, &((const sockaddr_in *)p->ifa_netmask)->sin_addr.s_addr, 4);
                else { r.mask[0] = 255; r.mask[1] = 255; r.mask[2] = 255; r.mask[3] = 255; }
                r.idx = idx;
                ipaddrs[key] = r;
                /* Seed local/subnet route so loopback-only sandboxes still report active local routes */
                uint8_t net[4];
                for (int k = 0; k < 4; k++) net[k] = (uint8_t)(r.ip[k] & r.mask[k]);
                uint32_t rkey = ((uint32_t)net[0] << 24) | ((uint32_t)net[1] << 16) | ((uint32_t)net[2] << 8) | net[3];
                if (!routes.count(rkey)) {
                    RouteRec rr{};
                    memcpy(rr.dest, net, 4);
                    memcpy(rr.gw, r.ip, 4);
                    memcpy(rr.mask, r.mask, 4);
                    rr.idx = idx;
                    routes[rkey] = rr;
                }
            }
        }
        freeifaddrs(ifa);
    }

    if (FILE *fp = tt_proc_table_open("/proc/net/route", 0xC7)) {
        std::string line;
        bool first = true;
        while (tt_getline_str(fp, line)) {
            if (first) { first = false; continue; }
            char ifn[64] = {};
            unsigned int dest = 0, gw = 0, flags = 0, ref = 0, use = 0, metric = 0, mask = 0;
            if (sscanf(line.c_str(), "%63s %x %x %x %u %u %u %x", ifn, &dest, &gw, &flags, &ref, &use, &metric, &mask) >= 8) {
                if (!(flags & 1u)) continue; /* RTF_UP */
                uint32_t d_be = (uint32_t)dest;
                uint8_t db[4]; memcpy(db, &d_be, 4);
                uint32_t rkey = ((uint32_t)db[0] << 24) | ((uint32_t)db[1] << 16) | ((uint32_t)db[2] << 8) | db[3];
                RouteRec rr{};
                memcpy(rr.dest, &d_be, 4);
                uint32_t g_be = (uint32_t)gw, m_be = (uint32_t)mask;
                memcpy(rr.gw, &g_be, 4);
                memcpy(rr.mask, &m_be, 4);
                rr.idx = if_nametoindex(ifn);
                routes[rkey] = rr;
            }
        }
        fclose(fp);
    }

    /* 1.3.6.1.2.1.2.1.0: ifNumber */
    out.push_back({ { 1, 3, 6, 1, 2, 1, 2, 1, 0 }, ASN_INTEGER_, (int32_t)ifaces.size(), {} });
    /* 1.3.6.1.2.1.2.2.1.{1,2,3,7,8}.<ifIndex> */
    for (const auto &kv : ifaces) {
        UINT idx = kv.first;
        const IfRec &ir = kv.second;
        out.push_back({ { 1, 3, 6, 1, 2, 1, 2, 2, 1, 1, idx }, ASN_INTEGER_, (int32_t)idx, {} });
        std::vector<BYTE> d(ir.name.begin(), ir.name.end());
        out.push_back({ { 1, 3, 6, 1, 2, 1, 2, 2, 1, 2, idx }, ASN_OCTETSTRING_, 0, std::move(d) });
        out.push_back({ { 1, 3, 6, 1, 2, 1, 2, 2, 1, 3, idx }, ASN_INTEGER_, (ir.flags & IFF_LOOPBACK) ? 24 : 6, {} });
        out.push_back({ { 1, 3, 6, 1, 2, 1, 2, 2, 1, 7, idx }, ASN_INTEGER_, (ir.flags & IFF_UP) ? 1 : 2, {} });
        out.push_back({ { 1, 3, 6, 1, 2, 1, 2, 2, 1, 8, idx }, ASN_INTEGER_, ((ir.flags & IFF_UP) && (ir.flags & IFF_RUNNING)) ? 1 : 2, {} });
    }
    /* 1.3.6.1.2.1.4.20.1.{1..4}.<a>.<b>.<c>.<d>: ipAddrTable */
    for (const auto &kv : ipaddrs) {
        const IpRec &r = kv.second;
        std::vector<BYTE> ipb(r.ip, r.ip + 4), mb(r.mask, r.mask + 4);
        out.push_back({ { 1, 3, 6, 1, 2, 1, 4, 20, 1, 1, r.ip[0], r.ip[1], r.ip[2], r.ip[3] }, ASN_IPADDRESS_, 0, ipb });
        out.push_back({ { 1, 3, 6, 1, 2, 1, 4, 20, 1, 2, r.ip[0], r.ip[1], r.ip[2], r.ip[3] }, ASN_INTEGER_, (int32_t)r.idx, {} });
        out.push_back({ { 1, 3, 6, 1, 2, 1, 4, 20, 1, 3, r.ip[0], r.ip[1], r.ip[2], r.ip[3] }, ASN_IPADDRESS_, 0, mb });
        out.push_back({ { 1, 3, 6, 1, 2, 1, 4, 20, 1, 4, r.ip[0], r.ip[1], r.ip[2], r.ip[3] }, ASN_INTEGER_, 1, {} });
    }
    /* 1.3.6.1.2.1.4.21.1.{1,2,7,11}.<a>.<b>.<c>.<d>: ipRouteTable */
    for (const auto &kv : routes) {
        const RouteRec &r = kv.second;
        std::vector<BYTE> db(r.dest, r.dest + 4), gb(r.gw, r.gw + 4), mb(r.mask, r.mask + 4);
        out.push_back({ { 1, 3, 6, 1, 2, 1, 4, 21, 1, 1, r.dest[0], r.dest[1], r.dest[2], r.dest[3] }, ASN_IPADDRESS_, 0, db });
        out.push_back({ { 1, 3, 6, 1, 2, 1, 4, 21, 1, 2, r.dest[0], r.dest[1], r.dest[2], r.dest[3] }, ASN_INTEGER_, (int32_t)r.idx, {} });
        out.push_back({ { 1, 3, 6, 1, 2, 1, 4, 21, 1, 7, r.dest[0], r.dest[1], r.dest[2], r.dest[3] }, ASN_IPADDRESS_, 0, gb });
        out.push_back({ { 1, 3, 6, 1, 2, 1, 4, 21, 1, 11, r.dest[0], r.dest[1], r.dest[2], r.dest[3] }, ASN_IPADDRESS_, 0, mb });
    }
    /* 1.3.6.1.2.1.7.5.1.{1,2}.<a>.<b>.<c>.<d>.<port>: udpTable */
    std::set<std::pair<uint32_t, UINT>> seen;
    for (const tt_net::conn &c : tt_net::connections(false, false, false)) {
        const uint8_t *ab = c.laddr;
        UINT lport = ntohs((uint16_t)c.lport);
        uint32_t k = ((uint32_t)ab[0] << 24) | ((uint32_t)ab[1] << 16) | ((uint32_t)ab[2] << 8) | ab[3];
        if (!seen.insert({ k, lport }).second) continue;
        out.push_back({ { 1, 3, 6, 1, 2, 1, 7, 5, 1, 1, ab[0], ab[1], ab[2], ab[3], lport }, ASN_IPADDRESS_, 0, std::vector<BYTE>(ab, ab + 4) });
        out.push_back({ { 1, 3, 6, 1, 2, 1, 7, 5, 1, 2, ab[0], ab[1], ab[2], ab[3], lport }, ASN_INTEGER_, (int32_t)lport, {} });
    }

    std::sort(out.begin(), out.end(), [](const MibEntry &a, const MibEntry &b) { return a.oid < b.oid; });
    out.erase(std::unique(out.begin(), out.end(), [](const MibEntry &a, const MibEntry &b) { return a.oid == b.oid; }), out.end());
    return out;
}

static bool inetmib1_assign_value(AsnAny_ &dst, const MibEntry &e)
{
    tt_SnmpUtilAsnAnyFree(&dst);
    dst.asnType = e.type;
    if (e.type == ASN_INTEGER_) {
        dst.asnValue.number = e.ival;
        return true;
    }
    if (e.type == ASN_OCTETSTRING_ || e.type == ASN_IPADDRESS_) {
        BYTE *buf = nullptr;
        if (!e.bytes.empty()) {
            buf = (BYTE *)tt_SnmpUtilMemAlloc((UINT)e.bytes.size());
            if (!buf) { dst.asnType = ASN_NULL_; return false; }
            memcpy(buf, e.bytes.data(), e.bytes.size());
        }
        dst.asnValue.string.stream = buf;
        dst.asnValue.string.length = (UINT)e.bytes.size();
        dst.asnValue.string.dynamic = buf ? TRUE : FALSE;
        return true;
    }
    dst.asnType = ASN_NULL_;
    return true;
}

static int inetmib1_cmp_vec_oid(const std::vector<UINT> &a, const AsnObjectIdentifier_ &b)
{
    UINT n = std::min<UINT>((UINT)a.size(), b.idLength);
    for (UINT i = 0; i < n; i++) {
        if (a[i] != b.ids[i]) return a[i] < b.ids[i] ? -1 : 1;
    }
    if (a.size() != b.idLength) return a.size() < b.idLength ? -1 : 1;
    return 0;
}

static WINAPI BOOL tt_SnmpExtensionInit(DWORD dwUptimeReference, HANDLE *phTrapEvent, AsnObjectIdentifier_ *pFirstRegion)
{
    (void)dwUptimeReference;
    if (phTrapEvent) {
        if (!tt_mem_writable(phTrapEvent, sizeof(*phTrapEvent))) return FALSE;
        *phTrapEvent = nullptr;
    }
    if (pFirstRegion) {
        if (!tt_mem_writable(pFirstRegion, sizeof(*pFirstRegion))) return FALSE;
        pFirstRegion->idLength = 7;
        pFirstRegion->ids = g_mib2_ids;
    }
    return TRUE;
}

static WINAPI BOOL tt_SnmpExtensionInitEx(AsnObjectIdentifier_ *pNextRegion)
{
    if (!pNextRegion || !tt_mem_writable(pNextRegion, sizeof(*pNextRegion))) return FALSE;
    pNextRegion->idLength = 0;
    pNextRegion->ids = nullptr;
    return FALSE; /* no additional regions beyond MIB-II */
}

static WINAPI BOOL tt_SnmpExtensionQuery(BYTE bPduType, SnmpVarBindList_ *pVarBindList,
                                         int32_t *pErrorStatus, int32_t *pErrorIndex)
{
    if (!pErrorStatus || !pErrorIndex || !tt_mem_writable(pErrorStatus, 4) || !tt_mem_writable(pErrorIndex, 4))
        return FALSE;
    if (!pVarBindList || !tt_mem_readable(pVarBindList, sizeof(*pVarBindList))) {
        *pErrorStatus = 5; /* SNMP_ERRORSTATUS_GENERR */
        *pErrorIndex = 0;
        return FALSE;
    }
    SnmpVarBindList_ vbl{};
    memcpy(&vbl, pVarBindList, sizeof(vbl));
    if (vbl.len == 0) {
        *pErrorStatus = 0;
        *pErrorIndex = 0;
        return TRUE;
    }
    size_t vbytes = 0;
    if (!vbl.list || !tt::checked_mul((size_t)vbl.len, sizeof(SnmpVarBind_), &vbytes) ||
        !tt_mem_writable(vbl.list, vbytes)) {
        *pErrorStatus = 5;
        *pErrorIndex = 1;
        return FALSE;
    }
    if (bPduType == 0xA3 /* SET */) {
        *pErrorStatus = 4; /* SNMP_ERRORSTATUS_READONLY */
        *pErrorIndex = 1;
        return TRUE;
    }
    static const UINT oid_mib2[] = { 1, 3, 6, 1, 2, 1 };
    static const UINT oid_past_mib2[] = { 1, 3, 6, 1, 2, 2 };
    AsnObjectIdentifier_ o_mib2{ 6, (UINT *)oid_mib2 };
    AsnObjectIdentifier_ o_past{ 6, (UINT *)oid_past_mib2 };
    std::vector<MibEntry> entries = inetmib1_build_entries();

    for (UINT i = 0; i < vbl.len; i++) {
        SnmpVarBind_ &vb = vbl.list[i];
        AsnObjectIdentifier_ name_snap{};
        memcpy(&name_snap, &vb.name, sizeof(name_snap));
        size_t obytes = 0;
        if (name_snap.idLength > 0 && (!name_snap.ids || !tt::checked_mul((size_t)name_snap.idLength, sizeof(UINT), &obytes) ||
                                       !tt_mem_readable(name_snap.ids, obytes))) {
            *pErrorStatus = 5; *pErrorIndex = (int32_t)(i + 1); return FALSE;
        }
        std::vector<UINT> oid_copy;
        if (name_snap.idLength) {
            if (!tt::try_vec_grow(oid_copy, name_snap.idLength)) {
                *pErrorStatus = 5; *pErrorIndex = (int32_t)(i + 1); return FALSE;
            }
            oid_copy.resize(name_snap.idLength);
            memcpy(oid_copy.data(), name_snap.ids, obytes);
        }
        AsnObjectIdentifier_ safe_name{ (UINT)oid_copy.size(), oid_copy.empty() ? nullptr : oid_copy.data() };
        if (bPduType == 0xA1 /* GETNEXT */) {
            const MibEntry *next = nullptr;
            for (const auto &e : entries) {
                if (inetmib1_cmp_vec_oid(e.oid, safe_name) > 0) { next = &e; break; }
            }
            if (next) {
                AsnObjectIdentifier_ src{ (UINT)next->oid.size(), const_cast<UINT *>(next->oid.data()) };
                tt_SnmpUtilOidFree(&vb.name);
                if (!tt_SnmpUtilOidCpy(&vb.name, &src) || !inetmib1_assign_value(vb.value, *next)) {
                    *pErrorStatus = 5; *pErrorIndex = (int32_t)(i + 1); return FALSE;
                }
            } else if (tt_SnmpUtilOidCmp(&safe_name, &o_past) < 0) {
                tt_SnmpUtilOidFree(&vb.name);
                if (!tt_SnmpUtilOidCpy(&vb.name, &o_past)) {
                    *pErrorStatus = 5; *pErrorIndex = (int32_t)(i + 1); return FALSE;
                }
                tt_SnmpUtilAsnAnyFree(&vb.value);
                vb.value.asnType = ASN_NULL_;
            } else {
                *pErrorStatus = 2; /* SNMP_ERRORSTATUS_NOSUCHNAME */
                *pErrorIndex = (int32_t)(i + 1);
                return TRUE;
            }
            continue;
        }
        /* GET: Win11 inetmib1 ignores out-of-region OIDs with NOERROR & unchanged OID. */
        if (safe_name.idLength < 6 || tt_SnmpUtilOidNCmp(&safe_name, &o_mib2, 6) != 0)
            continue;
        const MibEntry *hit = nullptr;
        for (const auto &e : entries) {
            if (inetmib1_cmp_vec_oid(e.oid, safe_name) == 0) { hit = &e; break; }
        }
        if (hit) {
            if (!inetmib1_assign_value(vb.value, *hit)) {
                *pErrorStatus = 5; *pErrorIndex = (int32_t)(i + 1); return FALSE;
            }
        } else {
            *pErrorStatus = 2; /* SNMP_ERRORSTATUS_NOSUCHNAME */
            *pErrorIndex = (int32_t)(i + 1);
            return TRUE;
        }
    }
    *pErrorStatus = 0;
    *pErrorIndex = 0;
    return TRUE;
}

static WINAPI BOOL tt_SnmpExtensionTrap(AsnObjectIdentifier_ *ent, int32_t *gen, int32_t *spec,
                                        uint32_t *ts, SnmpVarBindList_ *vbl)
{
    if (!ent || !gen || !spec || !ts || !vbl ||
        !tt_mem_writable(ent, sizeof(*ent)) || !tt_mem_writable(gen, 4) ||
        !tt_mem_writable(spec, 4) || !tt_mem_writable(ts, 4) || !tt_mem_writable(vbl, sizeof(*vbl)))
        return FALSE;
    SnmpTrapRecord rec;
    if (!snmp_pop_trap(rec)) return FALSE;
    ent->idLength = 0;
    ent->ids = nullptr;
    if (!rec.enterprise.empty()) {
        UINT *eb = (UINT *)tt_SnmpUtilMemAlloc((UINT)(rec.enterprise.size() * sizeof(UINT)));
        if (!eb) return FALSE;
        memcpy(eb, rec.enterprise.data(), rec.enterprise.size() * sizeof(UINT));
        ent->ids = eb;
        ent->idLength = (UINT)rec.enterprise.size();
    }
    *gen = rec.generic_trap;
    *spec = rec.specific_trap;
    *ts = rec.timestamp;
    if (!snmp_materialize_trap_vbl(rec, vbl)) {
        tt_SnmpUtilOidFree(ent);
        return FALSE;
    }
    return TRUE;
}

struct MgmtSession {
    std::string agent;
    std::string community;
    INT timeout = 6000;
    INT retries = 3;
    UINT port = 161;
};

struct MgmtState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uintptr_t next_h = 0x4600001u;
    std::unordered_map<HANDLE, MgmtSession> sessions;
};
static inline MgmtState &mgmt_state() { return LazySingleton<MgmtState>::get(); }

static WINAPI HANDLE tt_SnmpMgrOpen(const char *agent, const char *community, INT timeout, INT retries)
{
    std::string a, c;
    if (!agent || !read_astr_std(agent, a, SIZE_MAX) || a.empty() || !read_astr_std(community, c, SIZE_MAX)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    auto &st = mgmt_state();
    tt::SysvScopedLock lk(st.mu);
    if (!tt::try_hash_insert_probe(st.sessions)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    HANDLE h = (HANDLE)(st.next_h++);
    st.sessions.emplace(h, MgmtSession{ std::move(a), std::move(c), timeout, retries, 161u });
    return h;
}

static WINAPI BOOL tt_SnmpMgrClose(HANDLE session)
{
    auto &st = mgmt_state();
    tt::SysvScopedLock lk(st.mu);
    if (st.sessions.erase(session)) return TRUE;
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}

static WINAPI BOOL tt_SnmpMgrRequest(HANDLE session, BYTE reqType, SnmpVarBindList_ *vbl, int32_t *errStatus, int32_t *errIndex)
{
    (void)reqType; (void)vbl;
    bool valid = false;
    {
        auto &st = mgmt_state(); tt::ScopedLock lk(st.mu);
        valid = st.sessions.count(session) > 0;
    }
    if (!valid) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (errStatus && tt_mem_writable(errStatus, 4)) *errStatus = 0;
    if (errIndex && tt_mem_writable(errIndex, 4)) *errIndex = 0;
    tt_set_last_error(40 /* SNMP_MGMTAPI_TIMEOUT */);
    return FALSE;
}

static WINAPI BOOL tt_SnmpMgrStrToOid(const char *str, AsnObjectIdentifier_ *oid)
{
    std::string s;
    if (!str || !oid || !read_astr_std(str, s) || !tt_mem_writable(oid, sizeof(*oid))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<uint32_t> ids;
    if (!parse_oid_str(s.c_str(), ids)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    UINT *buf = (UINT *)tt_SnmpUtilMemAlloc((UINT)(ids.size() * sizeof(UINT)));
    if (!buf) return FALSE;
    memcpy(buf, ids.data(), ids.size() * sizeof(UINT));
    oid->idLength = (UINT)ids.size();
    oid->ids = buf;
    return TRUE;
}

static WINAPI BOOL tt_SnmpMgrOidToStr(const AsnObjectIdentifier_ *oid, char **ppStr)
{
    if (!oid || !ppStr || !tt_mem_readable(oid, sizeof(*oid)) || !tt_mem_writable(ppStr, sizeof(*ppStr))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *ppStr = nullptr;
    size_t rbytes = 0;
    if (oid->idLength == 0 || !oid->ids ||
        !tt::checked_mul((size_t)oid->idLength, sizeof(UINT), &rbytes) ||
        !tt_mem_readable(oid->ids, rbytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const char *s = tt_SnmpUtilOidToA(oid);
    size_t len = strlen(s) + 1;
    char *out = (char *)tt_SnmpUtilMemAlloc((UINT)len);
    if (!out) return FALSE;
    memcpy(out, s, len);
    *ppStr = out;
    return TRUE;
}

static WINAPI BOOL tt_SnmpMgrTrapListen(HANDLE *phTrapEvent)
{
    if (!phTrapEvent || !tt_mem_writable(phTrapEvent, sizeof(*phTrapEvent))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *phTrapEvent = nullptr;
    tt_set_last_error(ERR_SERVICE_NOT_ACTIVE_);
    return FALSE;
}

static WINAPI BOOL tt_SnmpMgrGetTrapEx(AsnObjectIdentifier_ *ent, AsnOctetString_ *agentAddr,
                                       AsnOctetString_ *srcAddr, int32_t *gen, int32_t *spec,
                                       AsnOctetString_ *comm, uint32_t *ts, SnmpVarBindList_ *vbl)
{
    if ((ent && !tt_mem_writable(ent, sizeof(*ent))) ||
        (agentAddr && !tt_mem_writable(agentAddr, sizeof(*agentAddr))) ||
        (srcAddr && !tt_mem_writable(srcAddr, sizeof(*srcAddr))) ||
        (gen && !tt_mem_writable(gen, 4)) || (spec && !tt_mem_writable(spec, 4)) ||
        (comm && !tt_mem_writable(comm, sizeof(*comm))) ||
        (ts && !tt_mem_writable(ts, 4)) || (vbl && !tt_mem_writable(vbl, sizeof(*vbl)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    SnmpTrapRecord rec;
    if (!snmp_pop_trap(rec)) {
        tt_set_last_error(ERR_NO_MORE_ITEMS_);
        return FALSE;
    }
    if (ent) {
        ent->idLength = 0; ent->ids = nullptr;
        if (!rec.enterprise.empty()) {
            UINT *eb = (UINT *)tt_SnmpUtilMemAlloc((UINT)(rec.enterprise.size() * sizeof(UINT)));
            if (!eb) return FALSE;
            memcpy(eb, rec.enterprise.data(), rec.enterprise.size() * sizeof(UINT));
            ent->ids = eb;
            ent->idLength = (UINT)rec.enterprise.size();
        }
    }
    auto fill_ip = [&](AsnOctetString_ *dst) {
        if (!dst) return true;
        BYTE *b = (BYTE *)tt_SnmpUtilMemAlloc(4);
        if (!b) return false;
        memcpy(b, rec.agent_ip, 4);
        dst->stream = b; dst->length = 4; dst->dynamic = TRUE;
        return true;
    };
    if (!fill_ip(agentAddr) || !fill_ip(srcAddr)) return FALSE;
    if (comm) {
        BYTE *cb = (BYTE *)tt_SnmpUtilMemAlloc((UINT)rec.community.size());
        if (!cb) return FALSE;
        memcpy(cb, rec.community.data(), rec.community.size());
        comm->stream = cb; comm->length = (UINT)rec.community.size(); comm->dynamic = TRUE;
    }
    if (gen) *gen = rec.generic_trap;
    if (spec) *spec = rec.specific_trap;
    if (ts) *ts = rec.timestamp;
    if (vbl && !snmp_materialize_trap_vbl(rec, vbl)) return FALSE;
    return TRUE;
}

static WINAPI BOOL tt_SnmpMgrGetTrap(AsnObjectIdentifier_ *ent, AsnOctetString_ *ipAddr,
                                     int32_t *gen, int32_t *spec, uint32_t *ts, SnmpVarBindList_ *vbl)
{
    return tt_SnmpMgrGetTrapEx(ent, ipAddr, nullptr, gen, spec, nullptr, ts, vbl);
}

static WINAPI BOOL tt_SnmpMgrCtl(HANDLE s, DWORD code, void *inB, DWORD inL, void *outB, DWORD outL, DWORD *ret)
{
    (void)outB; (void)outL;
    if (ret && !tt_mem_writable(ret, 4)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (ret) *ret = 0;
    if (code != 1u /* MGMCTL_SETAGENTPORT */ || !inB || inL < 4 || !tt_mem_readable(inB, 4)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD port = *(const DWORD *)inB;
    auto &st = mgmt_state();
    tt::ScopedLock lk(st.mu);
    auto it = st.sessions.find(s);
    if (it == st.sessions.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    it->second.port = (UINT)port;
    return TRUE;
}

/* ============================================================================
 * 5. wsdapi.dll (45/45 Wine .spec — real linked memory pool + WSDXML + COM)
 * ============================================================================ */

static pthread_mutex_t g_wsd_cfg_mu = PTHREAD_MUTEX_INITIALIZER;
static DWORD g_wsd_max_inbound = 32768u;
static std::unordered_set<std::u16string> g_wsd_firewall_checks;
static uintptr_t g_wsd_next_notify = 0x5D00001u;
static std::unordered_set<void *> g_wsd_net_notifies;

static WINAPI void *tt_WSDAllocateLinkedMemory(void *pParent, size_t cbSize)
{ return tt_wsd::wsd_linked_alloc(pParent, cbSize); }
static WINAPI void tt_WSDFreeLinkedMemory(void *pVoid)
{ tt_wsd::wsd_linked_free(pVoid); }
static WINAPI void tt_WSDAttachLinkedMemory(void *pParent, void *pChild)
{ tt_wsd::wsd_linked_attach(pParent, pChild); }
static WINAPI void tt_WSDDetachLinkedMemory(void *pVoid)
{ tt_wsd::wsd_linked_detach(pVoid); }

static WINAPI HRESULT tt_WSDXMLCreateContext(void **ppContext)
{
    if (!ppContext || !tt::com_clear(ppContext)) return HR_E_POINTER_;
    auto *obj = new (std::nothrow) tt_wsd::WsdXmlContextImpl();
    return tt::com_publish_owned(ppContext, static_cast<tt_wsd::IWSDXMLContextObj *>(obj), obj);
}

static WINAPI HRESULT tt_WSDCreateUdpAddress(void **ppAddress)
{
    if (!ppAddress || !tt::com_clear(ppAddress)) return HR_E_POINTER_;
    auto *obj = new (std::nothrow) tt_wsd::WsdUdpAddressImpl();
    return tt::com_publish_owned(ppAddress, static_cast<tt_wsd::IWSDUdpAddressObj *>(obj), obj);
}

static WINAPI HRESULT tt_WSDCreateUdpMessageParameters(void **ppTxParams)
{
    if (!ppTxParams || !tt::com_clear(ppTxParams)) return HR_E_POINTER_;
    auto *obj = new (std::nothrow) tt_wsd::WsdUdpMsgParamsImpl();
    return tt::com_publish_owned(ppTxParams, static_cast<tt_wsd::IWSDUdpMessageParametersObj *>(obj), obj);
}

static WINAPI HRESULT tt_WSDCreateDiscoveryProvider(void *pContext, void **ppProvider)
{
    if (!ppProvider || !tt::com_clear(ppProvider)) return HR_E_POINTER_;
    if (pContext && !tt_wsd::com_ptr_readable(pContext)) return HR_E_INVALIDARG_;
    tt_wsd::WsdXmlContextImpl *owned_ctx = nullptr;
    if (!pContext) {
        owned_ctx = new (std::nothrow) tt_wsd::WsdXmlContextImpl();
        if (!owned_ctx) return HR_E_OUTOFMEM_;
    }
    auto *ctx = pContext ? (tt_wsd::IWSDXMLContextObj *)pContext : static_cast<tt_wsd::IWSDXMLContextObj *>(owned_ctx);
    auto *obj = new (std::nothrow) tt_wsd::WsdDiscoveryProviderImpl(ctx);
    if (owned_ctx) owned_ctx->Release();
    return tt::com_publish_owned(ppProvider, static_cast<tt_wsd::IWSDiscoveryProviderObj *>(obj), obj);
}

static WINAPI HRESULT tt_WSDCreateDiscoveryProvider2(void *pContext, void *cfg, DWORD cfgCnt, void **ppProvider)
{ (void)cfg; (void)cfgCnt; return tt_WSDCreateDiscoveryProvider(pContext, ppProvider); }

static WINAPI HRESULT tt_WSDCreateDiscoveryPublisher(void *pContext, void **ppPublisher)
{
    tt_wsd::WsdDiscoveryPublisherImpl::drain_retired();
    if (!ppPublisher || !tt::com_clear(ppPublisher)) return HR_E_POINTER_;
    if (pContext && !tt_wsd::com_ptr_readable(pContext)) return HR_E_INVALIDARG_;
    tt_wsd::WsdXmlContextImpl *owned_ctx = nullptr;
    if (!pContext) {
        owned_ctx = new (std::nothrow) tt_wsd::WsdXmlContextImpl();
        if (!owned_ctx) return HR_E_OUTOFMEM_;
    }
    auto *ctx = pContext ? (tt_wsd::IWSDXMLContextObj *)pContext : static_cast<tt_wsd::IWSDXMLContextObj *>(owned_ctx);
    auto *obj = new (std::nothrow) tt_wsd::WsdDiscoveryPublisherImpl(ctx);
    if (owned_ctx) owned_ctx->Release();
    return tt::com_publish_owned(ppPublisher, static_cast<tt_wsd::IWSDiscoveryPublisherObj *>(obj), obj);
}

static WINAPI HRESULT tt_WSDCreateDiscoveryPublisher2(void *pContext, void *cfg, DWORD cfgCnt, void **ppPublisher)
{ (void)cfg; (void)cfgCnt; return tt_WSDCreateDiscoveryPublisher(pContext, ppPublisher); }

static WINAPI HRESULT tt_WSDXMLAddChild(tt_wsd::WSDXML_ELEMENT_T *pParent, tt_wsd::WSDXML_ELEMENT_T *pChild)
{
    tt_wsd::WSDXML_ELEMENT_T par_s{}, ch_s{};
    if (!pParent || !pChild || pParent == pChild ||
        !tt_peek_copy(&par_s, pParent, sizeof(par_s)) || !tt_peek_copy(&ch_s, pChild, sizeof(ch_s)) ||
        !tt_mem_writable(pParent, sizeof(*pParent)) || !tt_mem_writable(pChild, sizeof(*pChild)))
        return HR_E_INVALIDARG_;
    if (ch_s.Node.Parent) return HR_E_INVALIDARG_;
    if (!par_s.FirstChild) {
        tt_wsd::WSDXML_NODE_T *child_node = &pChild->Node;
        if (!tt_poke_copy(&pChild->Node.Parent, &pParent, sizeof(pParent)) ||
            !tt_poke_copy(&pParent->FirstChild, &child_node, sizeof(child_node)))
            return HR_E_INVALIDARG_;
    } else {
        tt_wsd::WSDXML_NODE_T *cur = par_s.FirstChild;
        tt_wsd::WSDXML_NODE_T *slow = cur;
        size_t steps = 0;
        while (true) {
            ++steps;
            tt_wsd::WSDXML_NODE_T cur_s{};
            if (!tt_peek_copy(&cur_s, cur, sizeof(cur_s))) return HR_E_INVALIDARG_;
            if (cur == &pChild->Node) return HR_E_INVALIDARG_;
            if (!cur_s.Next) break;
            cur = cur_s.Next;
            if ((steps & 1u) == 0u) {
                tt_wsd::WSDXML_NODE_T slow_s{};
                if (!tt_peek_copy(&slow_s, slow, sizeof(slow_s))) return HR_E_INVALIDARG_;
                slow = slow_s.Next;
            }
            if (cur == slow) return HR_E_INVALIDARG_;
        }
        if (!tt_mem_writable(cur, sizeof(*cur))) return HR_E_INVALIDARG_;
        tt_wsd::WSDXML_NODE_T *child_node = &pChild->Node;
        if (!tt_poke_copy(&pChild->Node.Parent, &pParent, sizeof(pParent)) ||
            !tt_poke_copy(&cur->Next, &child_node, sizeof(child_node)))
            return HR_E_INVALIDARG_;
    }
    return 0;
}

static WINAPI HRESULT tt_WSDXMLAddSibling(tt_wsd::WSDXML_ELEMENT_T *pFirst, tt_wsd::WSDXML_ELEMENT_T *pSecond)
{
    tt_wsd::WSDXML_ELEMENT_T f_s{}, s_s{};
    if (!pFirst || !pSecond || pFirst == pSecond ||
        !tt_peek_copy(&f_s, pFirst, sizeof(f_s)) || !tt_peek_copy(&s_s, pSecond, sizeof(s_s)) ||
        !tt_mem_writable(pFirst, sizeof(*pFirst)) || !tt_mem_writable(pSecond, sizeof(*pSecond)))
        return HR_E_INVALIDARG_;
    if (!f_s.Node.Parent || s_s.Node.Parent) return HR_E_INVALIDARG_;
    tt_wsd::WSDXML_NODE_T *cur = &pFirst->Node;
    tt_wsd::WSDXML_NODE_T *slow = cur;
    tt_wsd::WSDXML_NODE_T cur_s = f_s.Node;
    size_t steps = 0;
    while (cur_s.Next) {
        ++steps;
        tt_wsd::WSDXML_NODE_T next_s{};
        if (!tt_peek_copy(&next_s, cur_s.Next, sizeof(next_s))) return HR_E_INVALIDARG_;
        if (cur_s.Next == &pSecond->Node) return HR_E_INVALIDARG_;
        cur = cur_s.Next;
        cur_s = next_s;
        if ((steps & 1u) == 0u) {
            tt_wsd::WSDXML_NODE_T slow_s{};
            if (!tt_peek_copy(&slow_s, slow, sizeof(slow_s))) return HR_E_INVALIDARG_;
            slow = slow_s.Next;
        }
        if (cur == slow) return HR_E_INVALIDARG_;
    }
    if (!tt_mem_writable(cur, sizeof(*cur))) return HR_E_INVALIDARG_;
    tt_wsd::WSDXML_NODE_T *sec_node = &pSecond->Node;
    if (!tt_poke_copy(&pSecond->Node.Parent, &f_s.Node.Parent, sizeof(f_s.Node.Parent)) ||
        !tt_poke_copy(&cur->Next, &sec_node, sizeof(sec_node)))
        return HR_E_INVALIDARG_;
    return 0;
}

static WINAPI HRESULT tt_WSDXMLBuildAnyForSingleElement(tt_wsd::WSDXML_NAME_T *pElementName, const WCHAR *pszText,
                                                        tt_wsd::WSDXML_ELEMENT_T **ppAny)
{
    tt_wsd::WSDXML_NAME_T nm_s{};
    if (!pElementName || !tt_peek_copy(&nm_s, pElementName, sizeof(nm_s))) return HR_E_INVALIDARG_;
    if (!ppAny || !tt::com_clear(ppAny)) return HR_E_POINTER_;
    std::u16string txt, local, uri, pref;
    if (pszText && !read_wstr_u16(pszText, txt)) return HR_E_INVALIDARG_;
    if (nm_s.LocalName && !read_wstr_u16(nm_s.LocalName, local)) return HR_E_INVALIDARG_;
    bool has_space = false;
    tt_wsd::WSDXML_NAMESPACE_T sp_s{};
    if (nm_s.Space) {
        if (!tt_peek_copy(&sp_s, nm_s.Space, sizeof(sp_s))) return HR_E_INVALIDARG_;
        has_space = true;
        if (sp_s.Uri && !read_wstr_u16(sp_s.Uri, uri)) return HR_E_INVALIDARG_;
        if (sp_s.PreferredPrefix && !read_wstr_u16(sp_s.PreferredPrefix, pref))
            return HR_E_INVALIDARG_;
    }

    auto *el = (tt_wsd::WSDXML_ELEMENT_T *)tt_WSDAllocateLinkedMemory(nullptr, sizeof(tt_wsd::WSDXML_ELEMENT_T));
    if (!el) return HR_E_OUTOFMEM_;
    auto *nm = (tt_wsd::WSDXML_NAME_T *)tt_WSDAllocateLinkedMemory(el, sizeof(tt_wsd::WSDXML_NAME_T));
    if (!nm) { tt_WSDFreeLinkedMemory(el); return HR_E_OUTOFMEM_; }
    if (nm_s.LocalName) {
        auto *lc = (WCHAR *)tt_WSDAllocateLinkedMemory(el, (local.size() + 1) * sizeof(WCHAR));
        if (!lc) { tt_WSDFreeLinkedMemory(el); return HR_E_OUTOFMEM_; }
        if (!local.empty()) memcpy(lc, local.data(), local.size() * sizeof(WCHAR));
        lc[local.size()] = 0;
        nm->LocalName = lc;
    }
    if (has_space) {
        auto *sp = (tt_wsd::WSDXML_NAMESPACE_T *)tt_WSDAllocateLinkedMemory(el, sizeof(tt_wsd::WSDXML_NAMESPACE_T));
        if (!sp) { tt_WSDFreeLinkedMemory(el); return HR_E_OUTOFMEM_; }
        sp->Encoding = sp_s.Encoding;
        if (sp_s.Uri) {
            auto *uc = (WCHAR *)tt_WSDAllocateLinkedMemory(el, (uri.size() + 1) * sizeof(WCHAR));
            if (!uc) { tt_WSDFreeLinkedMemory(el); return HR_E_OUTOFMEM_; }
            if (!uri.empty()) memcpy(uc, uri.data(), uri.size() * sizeof(WCHAR));
            uc[uri.size()] = 0;
            sp->Uri = uc;
        }
        if (sp_s.PreferredPrefix) {
            auto *pc = (WCHAR *)tt_WSDAllocateLinkedMemory(el, (pref.size() + 1) * sizeof(WCHAR));
            if (!pc) { tt_WSDFreeLinkedMemory(el); return HR_E_OUTOFMEM_; }
            if (!pref.empty()) memcpy(pc, pref.data(), pref.size() * sizeof(WCHAR));
            pc[pref.size()] = 0;
            sp->PreferredPrefix = pc;
        }
        nm->Space = sp;
    }
    el->Node.Type = 0; /* ElementType */
    el->Name = nm;
    if (pszText) {
        auto *tn = (tt_wsd::WSDXML_TEXT_T *)tt_WSDAllocateLinkedMemory(el, sizeof(tt_wsd::WSDXML_TEXT_T));
        auto *tc = (WCHAR *)tt_WSDAllocateLinkedMemory(el, (txt.size() + 1) * sizeof(WCHAR));
        if (!tn || !tc) { tt_WSDFreeLinkedMemory(el); return HR_E_OUTOFMEM_; }
        if (!txt.empty()) memcpy(tc, txt.data(), txt.size() * sizeof(WCHAR));
        tc[txt.size()] = 0;
        tn->Node.Type = 1; /* TextType */
        tn->Node.Parent = el;
        tn->Text = tc;
        el->FirstChild = &tn->Node;
    }
    if (!wsd_poke_ptr(ppAny, el)) { tt_WSDFreeLinkedMemory(el); return HR_E_POINTER_; }
    return 0;
}

static WINAPI HRESULT tt_WSDXMLCleanupElement(tt_wsd::WSDXML_ELEMENT_T *pAny)
{
    if (!pAny) return HR_E_INVALIDARG_;
    tt_WSDFreeLinkedMemory(pAny);
    return 0;
}

static WINAPI HRESULT tt_WSDXMLGetValueFromAny(const WCHAR *pszNs, const WCHAR *pszName,
                                               tt_wsd::WSDXML_ELEMENT_T *pAny, const WCHAR **ppszValue)
{
    if (!pAny) return HR_E_INVALIDARG_;
    if (!ppszValue || !tt_mem_writable(ppszValue, sizeof(*ppszValue))) return HR_E_POINTER_;
    if (!pszNs || !pszName) return HR_E_INVALIDARG_;
    std::u16string ns, nm;
    if (!read_wstr_u16(pszNs, ns) || !read_wstr_u16(pszName, nm)) return HR_E_INVALIDARG_;
    tt_wsd::WSDXML_NODE_T *cur = &pAny->Node;
    tt_wsd::WSDXML_NODE_T *slow = cur;
    size_t steps = 0;
    while (cur) {
        ++steps;
        tt_wsd::WSDXML_NODE_T cur_s{};
        if (!tt_peek_copy(&cur_s, cur, sizeof(cur_s))) break;
        tt_wsd::WSDXML_NODE_T *next = cur_s.Next;
        if (cur_s.Type == 0) {
            tt_wsd::WSDXML_ELEMENT_T el_s{};
            if (!tt_peek_copy(&el_s, cur, sizeof(el_s))) break;
            tt_wsd::WSDXML_NAME_T name_s{};
            if (el_s.Name && tt_peek_copy(&name_s, el_s.Name, sizeof(name_s))) {
                std::u16string ens, enm;
                bool ok = true;
                if (name_s.Space) {
                    tt_wsd::WSDXML_NAMESPACE_T sp_s{};
                    if (!tt_peek_copy(&sp_s, name_s.Space, sizeof(sp_s)) ||
                        !read_wstr_u16(sp_s.Uri, ens))
                        ok = false;
                }
                if (ok && !read_wstr_u16(name_s.LocalName, enm)) ok = false;
                if (ok && ens == ns && enm == nm) {
                    tt_wsd::WSDXML_TEXT_T fc_s{};
                    if (el_s.FirstChild && tt_peek_copy(&fc_s, el_s.FirstChild, sizeof(fc_s)) &&
                        fc_s.Node.Type == 1) {
                        if (!wsd_poke_cptr(ppszValue, fc_s.Text)) return HR_E_POINTER_;
                        return 0;
                    }
                    return HR_E_FAIL_;
                }
            }
        }
        cur = next;
        if ((steps & 1u) == 0u && slow) {
            tt_wsd::WSDXML_NODE_T slow_s{};
            slow = tt_peek_copy(&slow_s, slow, sizeof(slow_s)) ? slow_s.Next : nullptr;
        }
        if (cur && cur == slow) break;
    }
    return HR_E_FAIL_;
}

static WINAPI HRESULT tt_WSDXMLCompareNames(const tt_wsd::WSDXML_NAME_T *n1, const tt_wsd::WSDXML_NAME_T *n2)
{
    tt_wsd::WSDXML_NAME_T n1_s{}, n2_s{};
    if (!n1 || !n2 || !tt_peek_copy(&n1_s, n1, sizeof(n1_s)) || !tt_peek_copy(&n2_s, n2, sizeof(n2_s)))
        return HR_E_INVALIDARG_;
    std::u16string l1, l2, u1, u2;
    if (!read_wstr_u16(n1_s.LocalName, l1) || !read_wstr_u16(n2_s.LocalName, l2))
        return HR_E_INVALIDARG_;
    if (n1_s.Space) {
        tt_wsd::WSDXML_NAMESPACE_T sp1{};
        if (!tt_peek_copy(&sp1, n1_s.Space, sizeof(sp1)) || !read_wstr_u16(sp1.Uri, u1))
            return HR_E_INVALIDARG_;
    }
    if (n2_s.Space) {
        tt_wsd::WSDXML_NAMESPACE_T sp2{};
        if (!tt_peek_copy(&sp2, n2_s.Space, sizeof(sp2)) || !read_wstr_u16(sp2.Uri, u2))
            return HR_E_INVALIDARG_;
    }
    return (l1 == l2 && u1 == u2) ? 0 : 1 /* S_FALSE */;
}

static WINAPI HRESULT tt_WSDGetConfigurationOption(DWORD opt, void *buf, DWORD cb)
{
    if (!buf || cb < 4 || !tt_mem_writable(buf, cb)) return HR_E_INVALIDARG_;
    DWORD val = 0;
    {
        tt::ScopedLock lk(g_wsd_cfg_mu);
        if (opt != 1u /* WSDAPI_OPTION_MAX_INBOUND_MESSAGE_SIZE */) return HR_E_INVALIDARG_;
        val = g_wsd_max_inbound;
    }
    return wsd_poke_u32(static_cast<DWORD *>(buf), val) ? 0 : HR_E_INVALIDARG_;
}

SNMP_NOSP static WINAPI HRESULT tt_WSDSetConfigurationOption(DWORD opt, void *buf, DWORD cb)
{
    DWORD val = 0;
    if (!buf || cb < 4 || !tt_mem_readable(buf, cb) || !tt_peek_copy(&val, buf, sizeof(val))) return HR_E_INVALIDARG_;
    tt::ScopedLock lk(g_wsd_cfg_mu);
    if (opt == 1u) {
        g_wsd_max_inbound = val;
        return 0;
    }
    return HR_E_INVALIDARG_;
}

static WINAPI DWORD tt_WSDGenerateRandomDelay(DWORD minDelay, DWORD maxDelay)
{
    if (minDelay >= maxDelay) return minDelay;
    uint64_t span = (uint64_t)maxDelay - (uint64_t)minDelay + 1ull;
    return (DWORD)((uint64_t)minDelay + (monotonic_ms() % span));
}

struct WSD_ENDPOINT_REF_ {
    const WCHAR *Address;
    void        *ReferencePropertiesAny;
    void        *ReferenceParametersAny;
    tt_wsd::WSDXML_NAME_T *PortType;
    tt_wsd::WSDXML_NAME_T *ServiceName;
    tt_wsd::WSDXML_ELEMENT_T *Any;
};

struct WSD_NAME_LIST_ {
    WSD_NAME_LIST_        *Next;
    tt_wsd::WSDXML_NAME_T *Element;
};

static WINAPI HRESULT tt_WSDAddFirewallCheck(const WCHAR *pszName)
{
    std::u16string s;
    if (!pszName || !read_wstr_u16(pszName, s) || s.empty()) return HR_E_INVALIDARG_;
    tt::SysvScopedLock lk(g_wsd_cfg_mu);
    if (g_wsd_firewall_checks.find(s) == g_wsd_firewall_checks.end()) {
        if (!tt::try_hash_insert_probe(g_wsd_firewall_checks)) return (HRESULT)0x8007000Eu /* E_OUTOFMEMORY */;
        g_wsd_firewall_checks.insert(std::move(s));
    }
    return 0;
}

static WINAPI HRESULT tt_WSDRemoveFirewallCheck(const WCHAR *pszName)
{
    std::u16string s;
    if (!pszName || !read_wstr_u16(pszName, s) || s.empty()) return HR_E_INVALIDARG_;
    tt::SysvScopedLock lk(g_wsd_cfg_mu);
    return g_wsd_firewall_checks.erase(s) ? 0 : 1 /* S_FALSE */;
}

static WINAPI HRESULT tt_WSDNotifyNetworkChange(void *pCallback, void **ppNotify)
{
    if (!pCallback) return HR_E_INVALIDARG_;
    if (!ppNotify || !tt_mem_writable(ppNotify, sizeof(*ppNotify))) return HR_E_POINTER_;
    void *h = nullptr;
    {
        tt::SysvScopedLock lk(g_wsd_cfg_mu);
        if (!tt::try_hash_insert_probe(g_wsd_net_notifies)) return (HRESULT)0x8007000Eu /* E_OUTOFMEMORY */;
        h = (void *)(g_wsd_next_notify++);
        g_wsd_net_notifies.insert(h);
    }
    if (!wsd_poke_ptr(ppNotify, h)) {
        tt::SysvScopedLock lk(g_wsd_cfg_mu);
        g_wsd_net_notifies.erase(h);
        return HR_E_POINTER_;
    }
    return 0;
}

static WINAPI HRESULT tt_WSDCancelNetworkChangeNotify(void *hNotify)
{
    if (!hNotify) return HR_E_INVALIDARG_;
    tt::SysvScopedLock lk(g_wsd_cfg_mu);
    return g_wsd_net_notifies.erase(hNotify) ? 0 : HR_E_INVALIDARG_;
}

static tt_wsd::WSDXML_NAME_T *wsd_clone_name(void *parent, const tt_wsd::WSDXML_NAME_T *src)
{
    if (!src || !tt_mem_readable(src, sizeof(*src))) return nullptr;
    tt_wsd::WSDXML_NAME_T src_snap{};
    memcpy(&src_snap, src, sizeof src_snap);
    std::u16string local, uri, pref;
    if (src_snap.LocalName && !read_wstr_u16(src_snap.LocalName, local)) return nullptr;
    bool has_sp = false, has_uri = false, has_pref = false;
    WORD enc = 0;
    if (src_snap.Space) {
        if (!tt_mem_readable(src_snap.Space, sizeof(tt_wsd::WSDXML_NAMESPACE_T))) return nullptr;
        tt_wsd::WSDXML_NAMESPACE_T sp_snap{};
        memcpy(&sp_snap, src_snap.Space, sizeof sp_snap);
        has_sp = true;
        enc = sp_snap.Encoding;
        if (sp_snap.Uri) {
            if (!read_wstr_u16(sp_snap.Uri, uri)) return nullptr;
            has_uri = true;
        }
        if (sp_snap.PreferredPrefix) {
            if (!read_wstr_u16(sp_snap.PreferredPrefix, pref)) return nullptr;
            has_pref = true;
        }
    }
    auto *nm = (tt_wsd::WSDXML_NAME_T *)tt_WSDAllocateLinkedMemory(parent, sizeof(tt_wsd::WSDXML_NAME_T));
    if (!nm) return nullptr;
    void *owner = parent ? parent : (void *)nm;
    if (src_snap.LocalName) {
        auto *lc = (WCHAR *)tt_WSDAllocateLinkedMemory(owner, (local.size() + 1) * sizeof(WCHAR));
        if (!lc) { if (!parent) tt_WSDFreeLinkedMemory(nm); return nullptr; }
        memcpy(lc, local.data(), local.size() * sizeof(WCHAR)); lc[local.size()] = 0;
        nm->LocalName = lc;
    }
    if (has_sp) {
        auto *sp = (tt_wsd::WSDXML_NAMESPACE_T *)tt_WSDAllocateLinkedMemory(owner, sizeof(tt_wsd::WSDXML_NAMESPACE_T));
        if (!sp) { if (!parent) tt_WSDFreeLinkedMemory(nm); return nullptr; }
        sp->Encoding = enc;
        if (has_uri) {
            auto *uc = (WCHAR *)tt_WSDAllocateLinkedMemory(owner, (uri.size() + 1) * sizeof(WCHAR));
            if (!uc) { if (!parent) tt_WSDFreeLinkedMemory(nm); return nullptr; }
            memcpy(uc, uri.data(), uri.size() * sizeof(WCHAR)); uc[uri.size()] = 0;
            sp->Uri = uc;
        }
        if (has_pref) {
            auto *pc = (WCHAR *)tt_WSDAllocateLinkedMemory(owner, (pref.size() + 1) * sizeof(WCHAR));
            if (!pc) { if (!parent) tt_WSDFreeLinkedMemory(nm); return nullptr; }
            memcpy(pc, pref.data(), pref.size() * sizeof(WCHAR)); pc[pref.size()] = 0;
            sp->PreferredPrefix = pc;
        }
        nm->Space = sp;
    }
    return nm;
}

static WINAPI HRESULT tt_WSDCopyNameList(const WSD_NAME_LIST_ *src, WSD_NAME_LIST_ **dst)
{
    if (!dst || !tt::com_clear(dst)) return HR_E_POINTER_;
    if (!src) return HR_E_INVALIDARG_;
    WSD_NAME_LIST_ *head = nullptr, *tail = nullptr;
    const WSD_NAME_LIST_ *cur = src, *slow = src;
    bool step_slow = false;
    while (cur) {
        if (!tt_mem_readable(cur, sizeof(*cur))) {
            if (head) tt_WSDFreeLinkedMemory(head);
            return HR_E_INVALIDARG_;
        }
        WSD_NAME_LIST_ snap{};
        memcpy(&snap, cur, sizeof snap);
        auto *node = (WSD_NAME_LIST_ *)tt_WSDAllocateLinkedMemory(head, sizeof(WSD_NAME_LIST_));
        if (!node) { if (head) tt_WSDFreeLinkedMemory(head); return HR_E_OUTOFMEM_; }
        if (!head) head = node;
        if (snap.Element) {
            node->Element = wsd_clone_name(head, snap.Element);
            if (!node->Element) { tt_WSDFreeLinkedMemory(head); return HR_E_INVALIDARG_; }
        }
        if (tail) tail->Next = node;
        tail = node;
        cur = snap.Next;
        if (step_slow && slow) {
            if (!tt_mem_readable(slow, sizeof(*slow))) { tt_WSDFreeLinkedMemory(head); return HR_E_INVALIDARG_; }
            slow = slow->Next;
        }
        step_slow = !step_slow;
        if (cur && cur == slow) {
            tt_WSDFreeLinkedMemory(head);
            return HR_E_INVALIDARG_;
        }
    }
    if (!wsd_poke_ptr(dst, head)) {
        if (head) tt_WSDFreeLinkedMemory(head);
        return HR_E_POINTER_;
    }
    return 0;
}

static WINAPI HRESULT tt_WSDCompareEndpoints(const WSD_ENDPOINT_REF_ *e1, const WSD_ENDPOINT_REF_ *e2)
{
    if (!e1 || !e2 || !tt_mem_readable(e1, sizeof(*e1)) || !tt_mem_readable(e2, sizeof(*e2)))
        return HR_E_INVALIDARG_;
    std::u16string a1, a2;
    if (!e1->Address || !e2->Address || !read_wstr_u16(e1->Address, a1) || !read_wstr_u16(e2->Address, a2))
        return HR_E_INVALIDARG_;
    if (a1 != a2) return 1 /* S_FALSE */;
    if ((e1->PortType != nullptr) != (e2->PortType != nullptr)) return 1;
    if (e1->PortType && tt_WSDXMLCompareNames(e1->PortType, e2->PortType) != 0) return 1;
    return 0;
}

static WINAPI HRESULT tt_WSDCopyEndpoint(const WSD_ENDPOINT_REF_ *src, WSD_ENDPOINT_REF_ **dst)
{
    if (!dst || !tt::com_clear(dst)) return HR_E_POINTER_;
    if (!src || !tt_mem_readable(src, sizeof(*src))) return HR_E_INVALIDARG_;
    std::u16string addr;
    if (src->Address && !read_wstr_u16(src->Address, addr)) return HR_E_INVALIDARG_;
    auto *out = (WSD_ENDPOINT_REF_ *)tt_WSDAllocateLinkedMemory(nullptr, sizeof(WSD_ENDPOINT_REF_));
    if (!out) return HR_E_OUTOFMEM_;
    if (src->Address) {
        auto *ac = (WCHAR *)tt_WSDAllocateLinkedMemory(out, (addr.size() + 1) * sizeof(WCHAR));
        if (!ac) { tt_WSDFreeLinkedMemory(out); return HR_E_OUTOFMEM_; }
        memcpy(ac, addr.data(), addr.size() * sizeof(WCHAR)); ac[addr.size()] = 0;
        out->Address = ac;
    }
    if (src->PortType) {
        out->PortType = wsd_clone_name(out, src->PortType);
        if (!out->PortType) { tt_WSDFreeLinkedMemory(out); return HR_E_INVALIDARG_; }
    }
    if (src->ServiceName) {
        out->ServiceName = wsd_clone_name(out, src->ServiceName);
        if (!out->ServiceName) { tt_WSDFreeLinkedMemory(out); return HR_E_INVALIDARG_; }
    }
    if (!wsd_poke_ptr(dst, out)) { tt_WSDFreeLinkedMemory(out); return HR_E_POINTER_; }
    return 0;
}

static tt_wsd::WSDXML_NAME_T *wsd_make_name(void *parent, const std::u16string &local, const std::u16string &ns_uri)
{
    auto *nm = (tt_wsd::WSDXML_NAME_T *)tt_WSDAllocateLinkedMemory(parent, sizeof(tt_wsd::WSDXML_NAME_T));
    if (!nm) return nullptr;
    void *owner = parent ? parent : (void *)nm;
    auto *lc = (WCHAR *)tt_WSDAllocateLinkedMemory(owner, (local.size() + 1) * sizeof(WCHAR));
    if (!lc) { if (!parent) tt_WSDFreeLinkedMemory(nm); return nullptr; }
    if (!local.empty()) memcpy(lc, local.data(), local.size() * sizeof(WCHAR));
    lc[local.size()] = 0;
    nm->LocalName = lc;
    if (!ns_uri.empty()) {
        auto *sp = (tt_wsd::WSDXML_NAMESPACE_T *)tt_WSDAllocateLinkedMemory(owner, sizeof(tt_wsd::WSDXML_NAMESPACE_T));
        auto *uc = (WCHAR *)tt_WSDAllocateLinkedMemory(owner, (ns_uri.size() + 1) * sizeof(WCHAR));
        if (!sp || !uc) { if (!parent) tt_WSDFreeLinkedMemory(nm); return nullptr; }
        memcpy(uc, ns_uri.data(), ns_uri.size() * sizeof(WCHAR));
        uc[ns_uri.size()] = 0;
        sp->Uri = uc;
        nm->Space = sp;
    }
    return nm;
}

static WINAPI __attribute__((noinline)) HRESULT tt_WSDCreateDeviceHost(const WCHAR *id, void *ctx, void **ppHost)
{
    if (!ppHost || !tt::com_clear(ppHost)) return HR_E_POINTER_;
    std::u16string lid;
    if (!id || !read_wstr_u16(id, lid)) return HR_E_INVALIDARG_;
    if (lid.empty()) return HR_E_FAIL_; /* Win11 26100 (S149-OPEN-4) */
    if (ctx && !tt_wsd::com_ptr_readable(ctx)) return HR_E_INVALIDARG_;
    tt_wsd::WsdXmlContextImpl *owned_ctx = nullptr;
    if (!ctx) {
        owned_ctx = new (std::nothrow) tt_wsd::WsdXmlContextImpl();
        if (!owned_ctx) return HR_E_OUTOFMEM_;
    }
    auto *xctx = ctx ? static_cast<tt_wsd::IWSDXMLContextObj *>(ctx) : static_cast<tt_wsd::IWSDXMLContextObj *>(owned_ctx);
    auto *obj = new (std::nothrow) tt_wsd::WsdDeviceHostImpl(std::move(lid), xctx);
    if (owned_ctx) owned_ctx->Release();
    return tt::com_publish_owned(ppHost, static_cast<tt_wsd::IWSDDeviceHostObj *>(obj), obj);
}
static WINAPI HRESULT tt_WSDCreateDeviceHost2(const WCHAR *id, void *ctx, void *cfg, DWORD cnt, void **ppHost)
{
    if (cnt > 0 && !cfg) {
        if (ppHost) (void)tt::com_clear(ppHost);
        return HR_E_INVALIDARG_;
    }
    return tt_WSDCreateDeviceHost(id, ctx, ppHost);
}
static WINAPI HRESULT tt_WSDCreateDeviceHostAdvanced(const WCHAR *id, void *ctx, void *addrs, DWORD cnt, void **ppHost)
{
    if (cnt > 0 && !addrs) {
        if (ppHost) (void)tt::com_clear(ppHost);
        return HR_E_INVALIDARG_;
    }
    return tt_WSDCreateDeviceHost(id, ctx, ppHost);
}
static WINAPI HRESULT tt_WSDCreateDeviceProxyAdvanced(const WCHAR *did, void *addr, const WCHAR *lid, void *ctx, void **ppProxy)
{
    if (!ppProxy || !tt::com_clear(ppProxy)) return HR_E_POINTER_;
    std::u16string sdid, slid;
    if (!did || !read_wstr_u16(did, sdid)) return HR_E_INVALIDARG_;
    if (sdid.empty()) return HR_E_FAIL_;
    if (lid && !read_wstr_u16(lid, slid)) return HR_E_INVALIDARG_;
    if (ctx && !tt_wsd::com_ptr_readable(ctx)) return HR_E_INVALIDARG_;
    /* Win11 26100 (S149-OPEN-4): WSDCreateDeviceProxy / ProxyAdvanced without a reachable transport address fails with E_FAIL */
    if (!addr) return HR_E_FAIL_;
    if (!tt_wsd::com_ptr_readable(addr)) return HR_E_INVALIDARG_;
    tt_wsd::WsdXmlContextImpl *owned_ctx = nullptr;
    if (!ctx) {
        owned_ctx = new (std::nothrow) tt_wsd::WsdXmlContextImpl();
        if (!owned_ctx) return HR_E_OUTOFMEM_;
    }
    auto *xctx = ctx ? static_cast<tt_wsd::IWSDXMLContextObj *>(ctx) : static_cast<tt_wsd::IWSDXMLContextObj *>(owned_ctx);
    auto *obj = new (std::nothrow) tt_wsd::WsdDeviceProxyImpl(std::move(sdid), std::move(slid),
                                                              static_cast<tt_wsd::IWSDUnknown *>(addr), xctx);
    if (owned_ctx) owned_ctx->Release();
    return tt::com_publish_owned(ppProxy, static_cast<tt_wsd::IWSDDeviceProxyObj *>(obj), obj);
}
static WINAPI HRESULT tt_WSDCreateDeviceProxy(const WCHAR *did, const WCHAR *lid, void *ctx, void **ppProxy)
{
    return tt_WSDCreateDeviceProxyAdvanced(did, nullptr, lid, ctx, ppProxy);
}
static WINAPI HRESULT tt_WSDCreateDeviceProxy2(const WCHAR *did, const WCHAR *lid, void *ctx, void *cfg, DWORD cnt, void **ppProxy)
{
    if (cnt > 0 && !cfg) {
        if (ppProxy) (void)tt::com_clear(ppProxy);
        return HR_E_INVALIDARG_;
    }
    return tt_WSDCreateDeviceProxyAdvanced(did, nullptr, lid, ctx, ppProxy);
}
static WINAPI HRESULT tt_WSDCreateHttpAddress(void **pp)
{
    if (!pp || !tt::com_clear(pp)) return HR_E_POINTER_;
    auto *obj = new (std::nothrow) tt_wsd::WsdHttpAddressImpl();
    return tt::com_publish_owned(pp, static_cast<tt_wsd::IWSDHttpAddressObj *>(obj), obj);
}
static WINAPI HRESULT tt_WSDCreateHttpMessageParameters(void **pp)
{
    if (!pp || !tt::com_clear(pp)) return HR_E_POINTER_;
    auto *obj = new (std::nothrow) tt_wsd::WsdHttpMsgParamsImpl();
    return tt::com_publish_owned(pp, static_cast<tt_wsd::IWSDHttpMessageParametersObj *>(obj), obj);
}
static WINAPI HRESULT tt_WSDCreateHttpTransport(void *addr, void **pp)
{
    if (!pp || !tt::com_clear(pp)) return HR_E_POINTER_;
    /* Win11 26100 (S149-OPEN-4): NULL address/config fails with E_INVALIDARG */
    if (!addr || !tt_wsd::com_ptr_readable(addr)) return HR_E_INVALIDARG_;
    auto *obj = new (std::nothrow) tt_wsd::WsdHttpTransportImpl(static_cast<tt_wsd::IWSDUnknown *>(addr));
    return tt::com_publish_owned(pp, static_cast<tt_wsd::IWSDHttpTransportObj *>(obj), obj);
}
static WINAPI HRESULT tt_WSDCreateMetadataAgent(void *a1, void *a2, void **pp)
{
    (void)a1;
    if (!pp || !tt::com_clear(pp)) return HR_E_POINTER_;
    if (a2 && !tt_wsd::com_ptr_readable(a2)) return HR_E_INVALIDARG_;
    tt_wsd::WsdXmlContextImpl *owned_ctx = nullptr;
    if (!a2) {
        owned_ctx = new (std::nothrow) tt_wsd::WsdXmlContextImpl();
        if (!owned_ctx) return HR_E_OUTOFMEM_;
    }
    auto *xctx = a2 ? static_cast<tt_wsd::IWSDXMLContextObj *>(a2) : static_cast<tt_wsd::IWSDXMLContextObj *>(owned_ctx);
    auto *obj = new (std::nothrow) tt_wsd::WsdMetadataAgentImpl(xctx);
    if (owned_ctx) owned_ctx->Release();
    return tt::com_publish_owned(pp, static_cast<tt_wsd::IWSDMetadataAgentObj *>(obj), obj);
}
static WINAPI HRESULT tt_WSDCreateOutboundAttachment(void **pp)
{
    if (!pp || !tt::com_clear(pp)) return HR_E_POINTER_;
    auto *obj = new (std::nothrow) tt_wsd::WsdOutboundAttachmentImpl();
    return tt::com_publish_owned(pp, static_cast<tt_wsd::IWSDOutboundAttachmentObj *>(obj), obj);
}
static WINAPI HRESULT tt_WSDCreateUdpTransport(void **pp)
{
    if (!pp || !tt::com_clear(pp)) return HR_E_POINTER_;
    auto *obj = new (std::nothrow) tt_wsd::WsdUdpTransportImpl();
    return tt::com_publish_owned(pp, static_cast<tt_wsd::IWSDUdpTransportObj *>(obj), obj);
}
static WINAPI HRESULT tt_WSDGenerateFault(const WCHAR *code, const WCHAR *sub, const WCHAR *reason, const WCHAR *detail, void *ctx, void **ppFault)
{
    if (!ppFault || !tt::com_clear(ppFault)) return HR_E_POINTER_;
    /* Win11 26100: pContext is [in] required IWSDXMLContext (NULL -> E_INVALIDARG) */
    if (!ctx || !tt_probe_com_iface(ctx, 3, true)) return HR_E_INVALIDARG_;
    std::u16string sc, ssub, srsn, sdet;
    if (!code || !read_wstr_u16(code, sc) || sc.empty()) return HR_E_INVALIDARG_;
    if (sub && !read_wstr_u16(sub, ssub)) return HR_E_INVALIDARG_;
    if (!reason || !read_wstr_u16(reason, srsn)) return HR_E_INVALIDARG_;
    if (detail && !read_wstr_u16(detail, sdet)) return HR_E_INVALIDARG_;
    auto *flt = (tt_wsd::WSD_SOAP_FAULT_T *)tt_WSDAllocateLinkedMemory(nullptr, sizeof(tt_wsd::WSD_SOAP_FAULT_T));
    if (!flt) return HR_E_OUTOFMEM_;
    auto *fc = (tt_wsd::WSD_SOAP_FAULT_CODE_T *)tt_WSDAllocateLinkedMemory(flt, sizeof(tt_wsd::WSD_SOAP_FAULT_CODE_T));
    auto *fr = (tt_wsd::WSD_SOAP_FAULT_REASON_T *)tt_WSDAllocateLinkedMemory(flt, sizeof(tt_wsd::WSD_SOAP_FAULT_REASON_T));
    auto *rl = (tt_wsd::WSD_LOCALIZED_STRING_LIST_T *)tt_WSDAllocateLinkedMemory(flt, sizeof(tt_wsd::WSD_LOCALIZED_STRING_LIST_T));
    auto *ls = (tt_wsd::WSD_LOCALIZED_STRING_T *)tt_WSDAllocateLinkedMemory(flt, sizeof(tt_wsd::WSD_LOCALIZED_STRING_T));
    auto *rtxt = (WCHAR *)tt_WSDAllocateLinkedMemory(flt, (srsn.size() + 1) * sizeof(WCHAR));
    if (!fc || !fr || !rl || !ls || !rtxt) { tt_WSDFreeLinkedMemory(flt); return HR_E_OUTOFMEM_; }
    fc->Value = wsd_make_name(flt, sc, u"http://www.w3.org/2003/05/soap-envelope");
    if (!fc->Value) { tt_WSDFreeLinkedMemory(flt); return HR_E_OUTOFMEM_; }
    if (!ssub.empty()) {
        auto *fsub = (tt_wsd::WSD_SOAP_FAULT_SUBCODE_T *)tt_WSDAllocateLinkedMemory(flt, sizeof(tt_wsd::WSD_SOAP_FAULT_SUBCODE_T));
        if (!fsub) { tt_WSDFreeLinkedMemory(flt); return HR_E_OUTOFMEM_; }
        fsub->Value = wsd_make_name(flt, ssub, u"");
        if (!fsub->Value) { tt_WSDFreeLinkedMemory(flt); return HR_E_OUTOFMEM_; }
        fc->Subcode = fsub;
    }
    if (!srsn.empty()) memcpy(rtxt, srsn.data(), srsn.size() * sizeof(WCHAR));
    rtxt[srsn.size()] = 0;
    ls->String = rtxt;
    rl->Element = ls;
    fr->Text = rl;
    flt->Code = fc;
    flt->Reason = fr;
    if (detail) {
        tt_wsd::WSDXML_NAME_T *dn = wsd_make_name(flt, u"Detail", u"");
        if (!dn) { tt_WSDFreeLinkedMemory(flt); return HR_E_OUTOFMEM_; }
        auto *el = (tt_wsd::WSDXML_ELEMENT_T *)tt_WSDAllocateLinkedMemory(flt, sizeof(tt_wsd::WSDXML_ELEMENT_T));
        auto *tn = (tt_wsd::WSDXML_TEXT_T *)tt_WSDAllocateLinkedMemory(flt, sizeof(tt_wsd::WSDXML_TEXT_T));
        auto *dt = (WCHAR *)tt_WSDAllocateLinkedMemory(flt, (sdet.size() + 1) * sizeof(WCHAR));
        if (!el || !tn || !dt) { tt_WSDFreeLinkedMemory(flt); return HR_E_OUTOFMEM_; }
        if (!sdet.empty()) memcpy(dt, sdet.data(), sdet.size() * sizeof(WCHAR));
        dt[sdet.size()] = 0;
        el->Node.Type = 0;
        el->Name = dn;
        tn->Node.Type = 1;
        tn->Node.Parent = el;
        tn->Text = dt;
        el->FirstChild = &tn->Node;
        flt->Detail = el;
    }
    if (!wsd_poke_ptr(ppFault, flt)) { tt_WSDFreeLinkedMemory(flt); return HR_E_POINTER_; }
    return 0;
}
static WINAPI HRESULT tt_WSDGenerateFaultEx(void *code, void *sub, void *reasons, const WCHAR *detail, void **ppFault)
{
    /* Win11 26100 (S149-OPEN-12): NULL ppFault and code->Space == NULL both return E_INVALIDARG (0x80070057) */
    if (!ppFault || !tt::com_clear(ppFault)) return HR_E_INVALIDARG_;
    if (!code || !tt_mem_readable(code, sizeof(tt_wsd::WSDXML_NAME_T))) return HR_E_INVALIDARG_;
    tt_wsd::WSDXML_NAME_T code_snap{};
    memcpy(&code_snap, code, sizeof code_snap);
    if (!code_snap.Space || !code_snap.LocalName) return HR_E_INVALIDARG_;
    if (!reasons || !tt_mem_readable(reasons, sizeof(tt_wsd::WSD_LOCALIZED_STRING_LIST_T))) return HR_E_INVALIDARG_;
    std::u16string sdet;
    if (detail && !read_wstr_u16(detail, sdet)) return HR_E_INVALIDARG_;
    auto *flt = (tt_wsd::WSD_SOAP_FAULT_T *)tt_WSDAllocateLinkedMemory(nullptr, sizeof(tt_wsd::WSD_SOAP_FAULT_T));
    if (!flt) return HR_E_OUTOFMEM_;
    auto *fc = (tt_wsd::WSD_SOAP_FAULT_CODE_T *)tt_WSDAllocateLinkedMemory(flt, sizeof(tt_wsd::WSD_SOAP_FAULT_CODE_T));
    auto *fr = (tt_wsd::WSD_SOAP_FAULT_REASON_T *)tt_WSDAllocateLinkedMemory(flt, sizeof(tt_wsd::WSD_SOAP_FAULT_REASON_T));
    if (!fc || !fr) { tt_WSDFreeLinkedMemory(flt); return HR_E_OUTOFMEM_; }
    fc->Value = wsd_clone_name(flt, static_cast<const tt_wsd::WSDXML_NAME_T *>(code));
    if (!fc->Value) { tt_WSDFreeLinkedMemory(flt); return HR_E_INVALIDARG_; }
    if (sub) {
        auto *fsub = (tt_wsd::WSD_SOAP_FAULT_SUBCODE_T *)tt_WSDAllocateLinkedMemory(flt, sizeof(tt_wsd::WSD_SOAP_FAULT_SUBCODE_T));
        if (!fsub) { tt_WSDFreeLinkedMemory(flt); return HR_E_OUTOFMEM_; }
        fsub->Value = wsd_clone_name(flt, static_cast<const tt_wsd::WSDXML_NAME_T *>(sub));
        if (!fsub->Value) { tt_WSDFreeLinkedMemory(flt); return HR_E_INVALIDARG_; }
        fc->Subcode = fsub;
    }
    const auto *in_rl = static_cast<const tt_wsd::WSD_LOCALIZED_STRING_LIST_T *>(reasons);
    const tt_wsd::WSD_LOCALIZED_STRING_LIST_T *tortoise = in_rl;
    tt_wsd::WSD_LOCALIZED_STRING_LIST_T *rhead = nullptr, *rtail = nullptr;
    size_t steps = 0;
    while (in_rl) {
        if (!tt_mem_readable(in_rl, sizeof(*in_rl))) { tt_WSDFreeLinkedMemory(flt); return HR_E_INVALIDARG_; }
        tt_wsd::WSD_LOCALIZED_STRING_LIST_T cur_rl{};
        memcpy(&cur_rl, in_rl, sizeof cur_rl);
        auto *node = (tt_wsd::WSD_LOCALIZED_STRING_LIST_T *)tt_WSDAllocateLinkedMemory(flt, sizeof(tt_wsd::WSD_LOCALIZED_STRING_LIST_T));
        if (!node) { tt_WSDFreeLinkedMemory(flt); return HR_E_OUTOFMEM_; }
        if (cur_rl.Element) {
            if (!tt_mem_readable(cur_rl.Element, sizeof(*cur_rl.Element))) { tt_WSDFreeLinkedMemory(flt); return HR_E_INVALIDARG_; }
            tt_wsd::WSD_LOCALIZED_STRING_T cur_el{};
            memcpy(&cur_el, cur_rl.Element, sizeof cur_el);
            auto *ls = (tt_wsd::WSD_LOCALIZED_STRING_T *)tt_WSDAllocateLinkedMemory(flt, sizeof(tt_wsd::WSD_LOCALIZED_STRING_T));
            if (!ls) { tt_WSDFreeLinkedMemory(flt); return HR_E_OUTOFMEM_; }
            std::u16string sl, ss;
            if (cur_el.lang) {
                if (!read_wstr_u16(cur_el.lang, sl)) { tt_WSDFreeLinkedMemory(flt); return HR_E_INVALIDARG_; }
                auto *lb = (WCHAR *)tt_WSDAllocateLinkedMemory(flt, (sl.size() + 1) * sizeof(WCHAR));
                if (!lb) { tt_WSDFreeLinkedMemory(flt); return HR_E_OUTOFMEM_; }
                memcpy(lb, sl.data(), sl.size() * sizeof(WCHAR)); lb[sl.size()] = 0;
                ls->lang = lb;
            }
            if (cur_el.String) {
                if (!read_wstr_u16(cur_el.String, ss)) { tt_WSDFreeLinkedMemory(flt); return HR_E_INVALIDARG_; }
                auto *sb = (WCHAR *)tt_WSDAllocateLinkedMemory(flt, (ss.size() + 1) * sizeof(WCHAR));
                if (!sb) { tt_WSDFreeLinkedMemory(flt); return HR_E_OUTOFMEM_; }
                memcpy(sb, ss.data(), ss.size() * sizeof(WCHAR)); sb[ss.size()] = 0;
                ls->String = sb;
            }
            node->Element = ls;
        }
        if (!rhead) rhead = node;
        if (rtail) rtail->Next = node;
        rtail = node;
        in_rl = cur_rl.Next;
        steps++;
        if (in_rl && (steps & 1u) == 0) {
            if (!tortoise || !tt_mem_readable(tortoise, sizeof(*tortoise))) { tt_WSDFreeLinkedMemory(flt); return HR_E_INVALIDARG_; }
            tt_wsd::WSD_LOCALIZED_STRING_LIST_T t_snap{};
            memcpy(&t_snap, tortoise, sizeof t_snap);
            tortoise = t_snap.Next;
        }
        if (in_rl && in_rl == tortoise) { tt_WSDFreeLinkedMemory(flt); return HR_E_INVALIDARG_; }
    }
    fr->Text = rhead;
    flt->Code = fc;
    flt->Reason = fr;
    if (detail) {
        tt_wsd::WSDXML_NAME_T *dn = wsd_make_name(flt, u"Detail", u"");
        auto *el = (tt_wsd::WSDXML_ELEMENT_T *)tt_WSDAllocateLinkedMemory(flt, sizeof(tt_wsd::WSDXML_ELEMENT_T));
        auto *tn = (tt_wsd::WSDXML_TEXT_T *)tt_WSDAllocateLinkedMemory(flt, sizeof(tt_wsd::WSDXML_TEXT_T));
        auto *dt = (WCHAR *)tt_WSDAllocateLinkedMemory(flt, (sdet.size() + 1) * sizeof(WCHAR));
        if (!dn || !el || !tn || !dt) { tt_WSDFreeLinkedMemory(flt); return HR_E_OUTOFMEM_; }
        if (!sdet.empty()) memcpy(dt, sdet.data(), sdet.size() * sizeof(WCHAR));
        dt[sdet.size()] = 0;
        el->Node.Type = 0; el->Name = dn;
        tn->Node.Type = 1; tn->Node.Parent = el; tn->Text = dt;
        el->FirstChild = &tn->Node;
        flt->Detail = el;
    }
    if (!wsd_poke_ptr(ppFault, flt)) { tt_WSDFreeLinkedMemory(flt); return HR_E_INVALIDARG_; }
    return 0;
}
static WINAPI HRESULT tt_WSDProcessFault(const void *fault, void *ctx, void **ppFault)
{
    (void)ctx;
    if (!ppFault || !tt::com_clear(ppFault)) return HR_E_POINTER_;
    if (!fault || !tt_mem_readable(fault, sizeof(tt_wsd::WSD_SOAP_FAULT_T))) return HR_E_INVALIDARG_;
    tt_wsd::WSD_SOAP_FAULT_T f_snap{};
    memcpy(&f_snap, fault, sizeof f_snap);
    if (!f_snap.Code || !tt_mem_readable(f_snap.Code, sizeof(tt_wsd::WSD_SOAP_FAULT_CODE_T)))
        return HR_E_INVALIDARG_;
    tt_wsd::WSD_SOAP_FAULT_CODE_T c_snap{};
    memcpy(&c_snap, f_snap.Code, sizeof c_snap);
    if (!c_snap.Value) return HR_E_INVALIDARG_;
    void *sub = nullptr;
    if (c_snap.Subcode) {
        if (!tt_mem_readable(c_snap.Subcode, sizeof(tt_wsd::WSD_SOAP_FAULT_SUBCODE_T))) return HR_E_INVALIDARG_;
        tt_wsd::WSD_SOAP_FAULT_SUBCODE_T sc_snap{};
        memcpy(&sc_snap, c_snap.Subcode, sizeof sc_snap);
        sub = sc_snap.Value;
    }
    tt_wsd::WSD_LOCALIZED_STRING_LIST_T empty_rl{};
    void *reasons = &empty_rl;
    if (f_snap.Reason) {
        if (!tt_mem_readable(f_snap.Reason, sizeof(tt_wsd::WSD_SOAP_FAULT_REASON_T))) return HR_E_INVALIDARG_;
        tt_wsd::WSD_SOAP_FAULT_REASON_T r_snap{};
        memcpy(&r_snap, f_snap.Reason, sizeof r_snap);
        if (r_snap.Text) reasons = r_snap.Text;
    }
    return tt_WSDGenerateFaultEx(c_snap.Value, sub, reasons, nullptr, ppFault);
}

static WINAPI HRESULT tt_WSDUriEncode(const WCHAR *src, DWORD cch, WCHAR **dst, DWORD *cchDst)
{
    if (!dst || !cchDst || !tt_mem_writable(dst, sizeof(*dst)) || !tt_mem_writable(cchDst, 4)) return HR_E_POINTER_;
    if (!tt::com_clear(dst) || !wsd_poke_u32(cchDst, 0u)) return HR_E_POINTER_;
    if (!src) return HR_E_INVALIDARG_;
    size_t slen = cch;
    if (slen == 0) {
        size_t max_w = SIZE_MAX / sizeof(WCHAR);
        if (!tt_safe_wcsnlen(src, max_w, &slen) || slen == 0 || slen >= max_w) return HR_E_INVALIDARG_;
    } else {
        size_t bytes = 0;
        if (!tt::checked_mul(slen, sizeof(WCHAR), &bytes) || !tt_mem_readable(src, bytes))
            return HR_E_INVALIDARG_;
    }
    static const char hex[] = "0123456789ABCDEF";
    std::u16string enc;
    if (!tt::try_str_reserve(enc, slen)) return HR_E_OUTOFMEM_;
    for (size_t i = 0; i < slen; i++) {
        WCHAR ch = src[i];
        bool unreserved = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
                          ch == '-' || ch == '_' || ch == '.' || ch == '~' || ch == '/' || ch == ':' ||
                          ch == '?' || ch == '#' || ch == '[' || ch == ']' || ch == '@' || ch == '!' ||
                          ch == '$' || ch == '&' || ch == '\'' || ch == '(' || ch == ')' || ch == '*' ||
                          ch == '+' || ch == ',' || ch == ';' || ch == '=';
        size_t need = 0;
        if (!tt::checked_add(enc.size(), unreserved ? (size_t)1u : (size_t)3u, &need) ||
            !tt::try_str_reserve(enc, need))
            return HR_E_OUTOFMEM_;
        if (unreserved) {
            enc.push_back((char16_t)ch);
        } else {
            BYTE b = (BYTE)(ch & 0xFF);
            enc.push_back(u'%');
            enc.push_back((char16_t)hex[b >> 4]);
            enc.push_back((char16_t)hex[b & 0x0F]);
        }
    }
    size_t out_chars = 0, out_bytes = 0;
    if (enc.size() > UINT32_MAX || !tt::checked_add(enc.size(), (size_t)1u, &out_chars) ||
        !tt::checked_mul(out_chars, sizeof(WCHAR), &out_bytes))
        return HR_E_OUTOFMEM_;
    auto *out = (WCHAR *)tt_WSDAllocateLinkedMemory(nullptr, out_bytes);
    if (!out) return HR_E_OUTOFMEM_;
    if (!enc.empty()) memcpy(out, enc.data(), enc.size() * sizeof(WCHAR));
    out[enc.size()] = 0;
    if (!wsd_poke_ptr(dst, out)) { tt_WSDFreeLinkedMemory(out); return HR_E_POINTER_; }
    if (!wsd_poke_u32(cchDst, (DWORD)enc.size())) {
        (void)tt::com_clear(dst);
        tt_WSDFreeLinkedMemory(out);
        return HR_E_POINTER_;
    }
    return 0;
}

static WINAPI HRESULT tt_WSDUriDecode(const WCHAR *src, DWORD cch, WCHAR **dst, DWORD *cchDst)
{
    if (!dst || !cchDst || !tt_mem_writable(dst, sizeof(*dst)) || !tt_mem_writable(cchDst, 4)) return HR_E_POINTER_;
    if (!tt::com_clear(dst) || !wsd_poke_u32(cchDst, 0u)) return HR_E_POINTER_;
    if (!src) return HR_E_INVALIDARG_;
    size_t slen = cch;
    if (slen == 0) {
        size_t max_w = SIZE_MAX / sizeof(WCHAR);
        if (!tt_safe_wcsnlen(src, max_w, &slen) || slen == 0 || slen >= max_w) return HR_E_INVALIDARG_;
    } else {
        size_t bytes = 0;
        if (!tt::checked_mul(slen, sizeof(WCHAR), &bytes) || !tt_mem_readable(src, bytes))
            return HR_E_INVALIDARG_;
    }
    std::u16string dec;
    if (!tt::try_str_reserve(dec, slen)) return HR_E_OUTOFMEM_;
    for (size_t i = 0; i < slen; i++) {
        if (src[i] == u'%' && i + 2 < slen && src[i + 1] < 128 && src[i + 2] < 128) {
            BYTE b = 0;
            if (snmp_parse_hex_byte((char)src[i + 1], (char)src[i + 2], &b)) {
                dec.push_back((char16_t)b);
                i += 2;
                continue;
            }
        }
        dec.push_back((char16_t)src[i]);
    }
    size_t out_chars = 0, out_bytes = 0;
    if (dec.size() > UINT32_MAX || !tt::checked_add(dec.size(), (size_t)1u, &out_chars) ||
        !tt::checked_mul(out_chars, sizeof(WCHAR), &out_bytes))
        return HR_E_OUTOFMEM_;
    auto *out = (WCHAR *)tt_WSDAllocateLinkedMemory(nullptr, out_bytes);
    if (!out) return HR_E_OUTOFMEM_;
    if (!dec.empty()) memcpy(out, dec.data(), dec.size() * sizeof(WCHAR));
    out[dec.size()] = 0;
    if (!wsd_poke_ptr(dst, out)) { tt_WSDFreeLinkedMemory(out); return HR_E_POINTER_; }
    if (!wsd_poke_u32(cchDst, (DWORD)dec.size())) {
        (void)tt::com_clear(dst);
        tt_WSDFreeLinkedMemory(out);
        return HR_E_POINTER_;
    }
    return 0;
}

static bool wsd_is_builtin_namespace(const std::u16string &u)
{
    static const char16_t *const kBuiltins[] = {
        u"http://www.w3.org/XML/1998/namespace",
        u"http://www.w3.org/2001/XMLSchema",
        u"http://www.w3.org/2001/XMLSchema-instance",
        u"http://www.w3.org/2003/05/soap-envelope",
        u"http://www.w3.org/2004/08/xop/include",
        u"http://www.w3.org/2005/08/addressing",
        u"http://schemas.xmlsoap.org/ws/2004/08/addressing",
        u"http://schemas.xmlsoap.org/ws/2004/08/eventing",
        u"http://schemas.xmlsoap.org/ws/2004/09/transfer",
        u"http://schemas.xmlsoap.org/ws/2004/09/mex",
        u"http://schemas.xmlsoap.org/ws/2004/09/policy",
        u"http://schemas.xmlsoap.org/ws/2005/04/discovery",
        u"http://schemas.xmlsoap.org/ws/2006/02/devprof",
        u"http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01",
        u"http://docs.oasis-open.org/ws-dd/ns/dpws/2009/01",
        u"http://schemas.microsoft.com/windows/2006/08/wdp/print",
        u"http://schemas.microsoft.com/windows/2006/08/wdp/scan",
        u"http://schemas.microsoft.com/windows/pnpx/2005/10",
        u"http://schemas.microsoft.com/windows/pub/2005/07",
    };
    for (const char16_t *ns : kBuiltins) {
        if (u == ns) return true;
    }
    return false;
}

static WINAPI HRESULT tt_WSDXMLGetNameFromBuiltinNamespace(const WCHAR *ns, const WCHAR *name, tt_wsd::WSDXML_NAME_T **ppName)
{
    if (!ppName || !tt::com_clear(ppName)) return HR_E_POINTER_;
    std::u16string u, nm;
    if (!ns || !name || !read_wstr_u16(ns, u) || !read_wstr_u16(name, nm) || u.empty() || nm.empty() ||
        !wsd_is_builtin_namespace(u))
        return HR_E_INVALIDARG_;
    auto *out = (tt_wsd::WSDXML_NAME_T *)tt_WSDAllocateLinkedMemory(nullptr, sizeof(tt_wsd::WSDXML_NAME_T));
    if (!out) return HR_E_OUTOFMEM_;
    auto *sp = (tt_wsd::WSDXML_NAMESPACE_T *)tt_WSDAllocateLinkedMemory(out, sizeof(tt_wsd::WSDXML_NAMESPACE_T));
    auto *uc = (WCHAR *)tt_WSDAllocateLinkedMemory(out, (u.size() + 1) * sizeof(WCHAR));
    auto *lc = (WCHAR *)tt_WSDAllocateLinkedMemory(out, (nm.size() + 1) * sizeof(WCHAR));
    if (!sp || !uc || !lc) { tt_WSDFreeLinkedMemory(out); return HR_E_OUTOFMEM_; }
    memcpy(uc, u.data(), u.size() * sizeof(WCHAR)); uc[u.size()] = 0;
    memcpy(lc, nm.data(), nm.size() * sizeof(WCHAR)); lc[nm.size()] = 0;
    sp->Uri = uc;
    out->Space = sp;
    out->LocalName = lc;
    if (!wsd_poke_ptr(ppName, out)) { tt_WSDFreeLinkedMemory(out); return HR_E_POINTER_; }
    return 0;
}

/* ============================================================================
 * 6. clusapi.dll (115/115 Wine .spec — stateful Failover Cluster handles + Win11 non-clustered host)
 * ============================================================================ */

constexpr DWORD ERR_MORE_DATA_ = 234u;
constexpr DWORD ERR_ALREADY_EXISTS_ = 183u;
constexpr DWORD ERR_WAIT_TIMEOUT_ = 258u;
constexpr DWORD ERR_FILE_NOT_FOUND_ = 2u;

enum class ClusEnumKind : uint8_t { Cluster, Group, Node, Resource, Network, ResType };

template <class Iter>
struct ClusEnumCursor {
    size_t idx = 0;
    Iter it{};
    bool valid = false;
    ClusEnumCursor() = default;
    ClusEnumCursor(const ClusEnumCursor &) {}
    ClusEnumCursor &operator=(const ClusEnumCursor &) { valid = false; return *this; }
    ClusEnumCursor(ClusEnumCursor &&) noexcept {}
    ClusEnumCursor &operator=(ClusEnumCursor &&) noexcept { valid = false; return *this; }
};

struct ClusRegKey {
    using ValMap = std::unordered_map<std::u16string, std::pair<DWORD, std::vector<BYTE>>>;
    using SubSet = std::unordered_set<std::u16string>;
    HANDLE cluster = nullptr;
    std::u16string path;
    ValMap values;
    SubSet subkeys;
    std::vector<BYTE> sec_desc;
    ClusEnumCursor<SubSet::const_iterator> sub_cur;
    ClusEnumCursor<ValMap::const_iterator> val_cur;
};

struct ClusNode {
    HANDLE cluster = nullptr;
    std::u16string name;
    std::u16string id;
    DWORD state = 0; /* ClusterNodeUp */
    HANDLE reg_key = nullptr;
};

struct ClusGroup {
    HANDLE cluster = nullptr;
    std::u16string name;
    std::u16string owner_node;
    DWORD state = 0; /* ClusterGroupOnline */
    std::vector<HANDLE> pref_nodes;
    std::vector<HANDLE> resources;
    HANDLE reg_key = nullptr;
};

struct ClusResource {
    HANDLE cluster = nullptr;
    HANDLE group = nullptr;
    std::u16string name;
    std::u16string type_name;
    std::u16string net_name;
    DWORD state = 2; /* ClusterResourceOnline */
    std::vector<HANDLE> deps;
    std::vector<HANDLE> possible_nodes;
    HANDLE reg_key = nullptr;
};

struct ClusNetwork {
    HANDLE cluster = nullptr;
    std::u16string name;
    std::u16string id;
    DWORD state = 3; /* ClusterNetworkUp */
    HANDLE reg_key = nullptr;
};

struct ClusNetIfc {
    HANDLE cluster = nullptr;
    std::u16string node_name;
    std::u16string net_name;
    std::u16string name;
    DWORD state = 3; /* ClusterNetInterfaceUp */
    HANDLE reg_key = nullptr;
};

struct ClusResType {
    std::u16string name;
    std::u16string display_name;
    std::u16string dll_name;
    DWORD looks_alive = 5000;
    DWORD is_alive = 60000;
    HANDLE reg_key = nullptr;
};

struct ClusCluster {
    std::u16string name;
    std::u16string quorum_res;
    std::u16string quorum_dev;
    DWORD quorum_log_sz = 0;
    HANDLE reg_key = nullptr;
    std::vector<HANDLE> nodes;
    std::vector<HANDLE> groups;
    std::vector<HANDLE> resources;
    std::vector<HANDLE> networks;
    std::vector<HANDLE> netifcs;
    std::unordered_map<std::u16string, ClusResType> res_types;
};

struct ClusEnumRec {
    ClusEnumKind kind = ClusEnumKind::Cluster;
    std::vector<std::pair<DWORD, std::u16string>> items;
};

struct ClusNotifyEvent {
    uintptr_t key = 0;
    DWORD filter = 0;
    std::u16string name;
};

struct ClusNotifyPort {
    struct Reg { DWORD filter; HANDLE obj; uintptr_t key; };
    std::vector<Reg> regs;
    std::list<ClusNotifyEvent> events;
};

struct ClusState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uintptr_t next_h = 0xC100001u;
    std::unordered_map<HANDLE, ClusCluster> clusters;
    std::unordered_map<HANDLE, ClusNode> nodes;
    std::unordered_map<HANDLE, ClusGroup> groups;
    std::unordered_map<HANDLE, ClusResource> resources;
    std::unordered_map<HANDLE, ClusNetwork> networks;
    std::unordered_map<HANDLE, ClusNetIfc> netifcs;
    std::unordered_map<HANDLE, ClusEnumRec> enums;
    std::unordered_map<HANDLE, ClusNotifyPort> notifies;
    std::unordered_map<HANDLE, ClusRegKey> regkeys;
};
static inline ClusState &clus_state() { return LazySingleton<ClusState>::get(); }

static DWORD clus_write_wstr(const std::u16string &src, WCHAR *buf, DWORD *pcch)
{
    if (!pcch || !tt_mem_writable(pcch, sizeof(*pcch))) return ERROR_INVALID_PARAMETER;
    DWORD cap = *pcch;
    if (!buf || cap <= src.size()) {
        *pcch = (DWORD)src.size();
        return ERR_MORE_DATA_;
    }
    size_t bytes = 0;
    if (!tt::checked_mul(src.size() + 1, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
        return ERROR_INVALID_PARAMETER;
    if (!src.empty()) memcpy(buf, src.data(), src.size() * sizeof(WCHAR));
    buf[src.size()] = 0;
    *pcch = (DWORD)src.size();
    return ERROR_SUCCESS;
}

static DWORD clus_enum_next(HANDLE hEnum, ClusEnumKind kind, DWORD idx, DWORD *type, WCHAR *name, DWORD *cch)
{
    if (!type || !cch || !tt_mem_writable(type, 4) || !tt_mem_writable(cch, 4))
        return ERROR_INVALID_PARAMETER;
    std::pair<DWORD, std::u16string> item;
    {
        auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.enums.find(hEnum);
        if (it == st.enums.end() || it->second.kind != kind) return ERROR_INVALID_HANDLE;
        if (idx >= it->second.items.size()) return ERR_NO_MORE_ITEMS_;
        item = it->second.items[idx];
    }
    *type = item.first;
    return clus_write_wstr(item.second, name, cch);
}

static DWORD clus_enum_count(HANDLE hEnum, ClusEnumKind kind)
{
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.enums.find(hEnum);
    if (it == st.enums.end() || it->second.kind != kind) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0xFFFFFFFFu;
    }
    return (DWORD)it->second.items.size();
}

static DWORD clus_enum_close(HANDLE hEnum, ClusEnumKind kind)
{
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.enums.find(hEnum);
    if (it == st.enums.end() || it->second.kind != kind) return ERROR_INVALID_HANDLE;
    st.enums.erase(it);
    return ERROR_SUCCESS;
}

static DWORD clus_control_common(bool valid, DWORD code, const void *inBuf, DWORD inSz,
                                 void *outBuf, DWORD outSz, DWORD *bytesRet)
{
    if (!valid) return ERROR_INVALID_HANDLE;
    if (inSz > 0 && (!inBuf || !tt_mem_readable(inBuf, inSz))) return ERROR_INVALID_PARAMETER;
    if (outSz > 0 && (!outBuf || !tt_mem_writable(outBuf, outSz))) return ERROR_INVALID_PARAMETER;
    if (bytesRet && !tt_mem_writable(bytesRet, 4)) return ERROR_INVALID_PARAMETER;
    if (bytesRet) *bytesRet = 0;
    (void)code;
    return ERROR_INVALID_FUNCTION;
}

static WINAPI DWORD tt_GetNodeClusterState(const WCHAR *nodeName, DWORD *pdwState)
{
    std::u16string s;
    if (!read_wstr_u16(nodeName, s))
        return ERROR_INVALID_PARAMETER;
    if (!pdwState || !tt_mem_writable(pdwState, sizeof(*pdwState))) {
        snmp_raise_av(1, pdwState);
        return ERROR_INVALID_PARAMETER;
    }
    if (!s.empty()) {
        tt_set_last_error(ERROR_SUCCESS);
        return 53u /* ERROR_BAD_NETPATH */;
    }
    *pdwState = 0u; /* ClusterStateNotInstalled */
    tt_set_last_error(1060u /* ERROR_SERVICE_DOES_NOT_EXIST */);
    return ERROR_SUCCESS;
}

static WINAPI HANDLE tt_OpenCluster(const WCHAR *name)
{
    std::u16string s;
    if (!read_wstr_u16(name, s)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    tt_set_last_error(s.empty() ? 1753u /* EPT_S_NOT_REGISTERED */ : 11001u /* WSAHOST_NOT_FOUND */);
    return nullptr;
}

static WINAPI BOOL tt_CloseCluster(HANDLE h)
{
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    if (st.clusters.erase(h)) return TRUE;
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}

static WINAPI DWORD tt_SetClusterName(HANDLE h, const WCHAR *newName)
{
    std::u16string nm;
    if (!newName || !read_wstr_u16(newName, nm) || nm.empty()) return ERROR_INVALID_PARAMETER;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.clusters.find(h);
    if (it == st.clusters.end()) return ERROR_INVALID_HANDLE;
    it->second.name = std::move(nm);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_GetClusterInformation(HANDLE h, WCHAR *name, DWORD *cch, void *info)
{
    if (!cch || !tt_mem_writable(cch, 4)) return ERROR_INVALID_PARAMETER;
    if (info && !tt_mem_writable(info, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    std::u16string cname;
    {
        auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.clusters.find(h);
        if (it == st.clusters.end()) return ERROR_INVALID_HANDLE;
        cname = it->second.name;
    }
    return clus_write_wstr(cname, name, cch);
}

static WINAPI DWORD tt_GetClusterQuorumResource(HANDLE h, WCHAR *resName, DWORD *cchRes,
                                                WCHAR *devName, DWORD *cchDev, DWORD *maxLog)
{
    if (!cchRes || !cchDev || !maxLog || !tt_mem_writable(cchRes, 4) ||
        !tt_mem_writable(cchDev, 4) || !tt_mem_writable(maxLog, 4))
        return ERROR_INVALID_PARAMETER;
    std::u16string rn, dn;
    DWORD msz = 0;
    {
        auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.clusters.find(h);
        if (it == st.clusters.end()) return ERROR_INVALID_HANDLE;
        rn = it->second.quorum_res;
        dn = it->second.quorum_dev;
        msz = it->second.quorum_log_sz;
    }
    *maxLog = msz;
    DWORD r1 = clus_write_wstr(rn, resName, cchRes);
    DWORD r2 = clus_write_wstr(dn, devName, cchDev);
    return r1 != ERROR_SUCCESS ? r1 : r2;
}

static WINAPI DWORD tt_SetClusterQuorumResource(HANDLE hRes, const WCHAR *devName, DWORD maxLog)
{
    std::u16string dn;
    if (devName && !read_wstr_u16(devName, dn)) return ERROR_INVALID_PARAMETER;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto rit = st.resources.find(hRes);
    if (rit == st.resources.end()) return ERROR_INVALID_HANDLE;
    auto cit = st.clusters.find(rit->second.cluster);
    if (cit == st.clusters.end()) return ERROR_INVALID_HANDLE;
    cit->second.quorum_res = rit->second.name;
    cit->second.quorum_dev = std::move(dn);
    cit->second.quorum_log_sz = maxLog;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_BackupClusterDatabase(HANDLE h, const WCHAR *path)
{
    std::u16string p;
    if (!path || !read_wstr_u16(path, p) || p.empty()) return ERROR_INVALID_PARAMETER;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    return st.clusters.count(h) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}

static WINAPI DWORD tt_RestoreClusterDatabase(const WCHAR *path, BOOL force, const WCHAR *quorumDrive)
{
    (void)force;
    std::u16string p, q;
    if (!path || !read_wstr_u16(path, p) || p.empty() || !read_wstr_u16(quorumDrive, q))
        return ERROR_INVALID_PARAMETER;
    return ERR_SERVICE_NOT_ACTIVE_;
}

static WINAPI DWORD tt_SetClusterNetworkPriorityOrder(HANDLE h, DWORD count, const HANDLE *nets)
{
    std::vector<HANDLE> net_list;
    if (count > 0) {
        size_t b = 0;
        if (!nets || !tt::checked_mul((size_t)count, sizeof(HANDLE), &b) || !tt_mem_readable(nets, b))
            return ERROR_INVALID_PARAMETER;
        if (!tt::try_vec_grow(net_list, count)) return ERROR_NOT_ENOUGH_MEMORY;
        net_list.resize(count);
        if (!tt_peek_copy(net_list.data(), nets, b)) return ERROR_INVALID_PARAMETER;
    }
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto cit = st.clusters.find(h);
    if (cit == st.clusters.end()) return ERROR_INVALID_HANDLE;
    for (HANDLE nh : net_list) {
        if (!st.networks.count(nh)) return ERROR_INVALID_HANDLE;
    }
    cit->second.networks = std::move(net_list);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_SetClusterServiceAccountPassword(const WCHAR *clusName, const WCHAR *newPwd, DWORD flags,
                                                        void *statusBuf, DWORD *cbBuf)
{
    (void)flags;
    std::u16string cn, pw;
    tt_wipe_on_exit w_pw{ pw };
    if (!read_wstr_u16(clusName, cn) || !newPwd || !read_wstr_u16(newPwd, pw))
        return ERROR_INVALID_PARAMETER;
    if (cbBuf && !tt_mem_writable(cbBuf, 4)) return ERROR_INVALID_PARAMETER;
    if (statusBuf && cbBuf && *cbBuf > 0 && !tt_mem_writable(statusBuf, *cbBuf)) return ERROR_INVALID_PARAMETER;
    if (cbBuf) *cbBuf = 0;
    return ERR_SERVICE_NOT_ACTIVE_;
}

static WINAPI DWORD tt_ClusterControl(HANDLE h, HANDLE hNode, DWORD code, void *inB, DWORD inSz,
                                      void *outB, DWORD outSz, DWORD *ret)
{
    bool ok = false;
    {
        auto &st = clus_state(); tt::ScopedLock lk(st.mu);
        ok = st.clusters.count(h) > 0 && (!hNode || st.nodes.count(hNode) > 0);
    }
    return clus_control_common(ok, code, inB, inSz, outB, outSz, ret);
}

static WINAPI HANDLE tt_CreateClusterNotifyPort(HANDLE hChange, HANDLE hCluster, DWORD dwFilter, uintptr_t dwKey)
{
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    if (hChange == INVALID_HANDLE_VALUE) {
        if (hCluster != INVALID_HANDLE_VALUE && !st.clusters.count(hCluster)) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return nullptr;
        }
        ClusNotifyPort np;
        if (hCluster != INVALID_HANDLE_VALUE && dwFilter) {
            if (!tt::try_vec_grow(np.regs, 1)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return nullptr;
            }
            np.regs.push_back({ dwFilter, hCluster, dwKey });
        }
        if (!tt::try_hash_insert_probe(st.notifies)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        HANDLE nh = (HANDLE)(st.next_h++);
        st.notifies.emplace(nh, std::move(np));
        return nh;
    }
    auto nit = st.notifies.find(hChange);
    if (nit == st.notifies.end() || (hCluster && !st.clusters.count(hCluster))) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    if (hCluster && dwFilter) {
        if (!tt::try_vec_grow(nit->second.regs, nit->second.regs.size() + 1)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        nit->second.regs.push_back({ dwFilter, hCluster, dwKey });
    }
    return hChange;
}

static WINAPI DWORD tt_RegisterClusterNotify(HANDLE hChange, DWORD dwFilter, HANDLE hObj, uintptr_t dwKey)
{
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto nit = st.notifies.find(hChange);
    if (nit == st.notifies.end()) return ERROR_INVALID_HANDLE;
    bool obj_ok = st.clusters.count(hObj) || st.nodes.count(hObj) || st.groups.count(hObj) ||
                  st.resources.count(hObj) || st.networks.count(hObj) || st.netifcs.count(hObj) ||
                  st.regkeys.count(hObj);
    if (!obj_ok) return ERROR_INVALID_HANDLE;
    if (!tt::try_vec_grow(nit->second.regs, nit->second.regs.size() + 1))
        return ERROR_NOT_ENOUGH_MEMORY;
    nit->second.regs.push_back({ dwFilter, hObj, dwKey });
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_GetClusterNotify(HANDLE hChange, uintptr_t *pKey, DWORD *pFilter,
                                        WCHAR *name, DWORD *cchName, DWORD ms)
{
    (void)ms;
    if ((pKey && !tt_mem_writable(pKey, sizeof(*pKey))) ||
        (pFilter && !tt_mem_writable(pFilter, 4)) ||
        (cchName && !tt_mem_writable(cchName, 4)))
        return ERROR_INVALID_PARAMETER;
    ClusNotifyEvent ev;
    {
        auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
        auto nit = st.notifies.find(hChange);
        if (nit == st.notifies.end()) return ERROR_INVALID_HANDLE;
        if (nit->second.events.empty()) return ERR_WAIT_TIMEOUT_;
        ev = std::move(nit->second.events.front());
        nit->second.events.pop_front();
    }
    if (pKey) *pKey = ev.key;
    if (pFilter) *pFilter = ev.filter;
    return cchName ? clus_write_wstr(ev.name, name, cchName) : ERROR_SUCCESS;
}

static WINAPI BOOL tt_CloseClusterNotifyPort(HANDLE hChange)
{
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    if (st.notifies.erase(hChange)) return TRUE;
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}

static WINAPI HANDLE tt_ClusterOpenEnum(HANDLE h, DWORD type)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto cit = st.clusters.find(h);
    if (cit == st.clusters.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    if (type == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    ClusEnumRec er{ ClusEnumKind::Cluster, {} };
    auto push_item = [&](DWORD t, const std::u16string &nm) -> bool {
        std::u16string cp;
        if (!tt::try_str_reserve(cp, nm.size()) || !tt::try_vec_grow(er.items, er.items.size() + 1u)) return false;
        cp = nm;
        er.items.push_back({ t, std::move(cp) });
        return true;
    };
    if (type & 0x01u) for (HANDLE nh : cit->second.nodes) { auto it = st.nodes.find(nh); if (it != st.nodes.end() && !push_item(0x01u, it->second.name)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; } }
    if (type & 0x02u) for (const auto &rt : cit->second.res_types) if (!push_item(0x02u, rt.first)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    if (type & 0x04u) for (HANDLE rh : cit->second.resources) { auto it = st.resources.find(rh); if (it != st.resources.end() && !push_item(0x04u, it->second.name)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; } }
    if (type & 0x08u) for (HANDLE gh : cit->second.groups) { auto it = st.groups.find(gh); if (it != st.groups.end() && !push_item(0x08u, it->second.name)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; } }
    if (type & 0x10u) for (HANDLE nh : cit->second.networks) { auto it = st.networks.find(nh); if (it != st.networks.end() && !push_item(0x10u, it->second.name)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; } }
    if (type & 0x20u) for (HANDLE nih : cit->second.netifcs) { auto it = st.netifcs.find(nih); if (it != st.netifcs.end() && !push_item(0x20u, it->second.name)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; } }
    if (!tt::try_hash_insert_probe(st.enums)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    HANDLE eh = (HANDLE)(st.next_h++);
    st.enums.emplace(eh, std::move(er));
    return eh;
}
static WINAPI DWORD tt_ClusterGetEnumCount(HANDLE h) { return clus_enum_count(h, ClusEnumKind::Cluster); }
static WINAPI DWORD tt_ClusterEnum(HANDLE h, DWORD idx, DWORD *type, WCHAR *name, DWORD *cch)
{ return clus_enum_next(h, ClusEnumKind::Cluster, idx, type, name, cch); }
static WINAPI DWORD tt_ClusterCloseEnum(HANDLE h) { return clus_enum_close(h, ClusEnumKind::Cluster); }

/* ---- Nodes ---- */
static WINAPI HANDLE tt_OpenClusterNode(HANDLE hClus, const WCHAR *name)
{
    std::u16string nm;
    if (!name || !read_wstr_u16(name, nm) || nm.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto cit = st.clusters.find(hClus);
    if (cit == st.clusters.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    for (HANDLE nh : cit->second.nodes) {
        auto nit = st.nodes.find(nh);
        if (nit != st.nodes.end() && nit->second.name == nm) return nh;
    }
    tt_set_last_error(ERR_CLUSTER_NODE_NOT_FOUND_);
    return nullptr;
}
static WINAPI BOOL tt_CloseClusterNode(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    if (st.nodes.count(h)) return TRUE;
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}
static WINAPI DWORD tt_GetClusterNodeState(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    auto it = st.nodes.find(h);
    if (it == st.nodes.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0xFFFFFFFFu; }
    return it->second.state;
}
static WINAPI DWORD tt_GetClusterNodeId(HANDLE h, WCHAR *idBuf, DWORD *cch)
{
    std::u16string id;
    {
        auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.nodes.find(h);
        if (it == st.nodes.end()) return ERROR_INVALID_HANDLE;
        if (!tt::try_str_reserve(id, it->second.id.size())) return ERROR_NOT_ENOUGH_MEMORY;
        id.assign(it->second.id);
    }
    return clus_write_wstr(id, idBuf, cch);
}
static WINAPI HANDLE tt_GetClusterFromNode(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    auto it = st.nodes.find(h);
    if (it == st.nodes.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    return it->second.cluster;
}
static WINAPI DWORD tt_PauseClusterNode(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    auto it = st.nodes.find(h);
    if (it == st.nodes.end()) return ERROR_INVALID_HANDLE;
    it->second.state = 2; /* ClusterNodePaused */
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_ResumeClusterNode(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    auto it = st.nodes.find(h);
    if (it == st.nodes.end()) return ERROR_INVALID_HANDLE;
    it->second.state = 0; /* ClusterNodeUp */
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_EvictClusterNode(HANDLE h)
{
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.nodes.find(h);
    if (it == st.nodes.end()) return ERROR_INVALID_HANDLE;
    HANDLE ch = it->second.cluster;
    st.nodes.erase(it);
    if (st.clusters.count(ch)) {
        auto &v = st.clusters[ch].nodes;
        v.erase(std::remove(v.begin(), v.end(), h), v.end());
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_EvictClusterNodeEx(HANDLE h, DWORD timeout, HRESULT *pStatus)
{
    (void)timeout;
    if (pStatus && !tt_mem_writable(pStatus, sizeof(*pStatus))) return ERROR_INVALID_PARAMETER;
    DWORD rc = tt_EvictClusterNode(h);
    if (pStatus) *pStatus = (rc == ERROR_SUCCESS) ? 0 : HR_E_FAIL_;
    return rc;
}
static WINAPI HANDLE tt_ClusterNodeOpenEnum(HANDLE hNode, DWORD dwType)
{
    if (dwType == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.nodes.find(hNode);
    if (it == st.nodes.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    ClusEnumRec er{ ClusEnumKind::Node, {} };
    for (const auto &kv : st.netifcs) {
        if (kv.second.cluster == it->second.cluster && kv.second.node_name == it->second.name) {
            std::u16string nm_copy;
            if (!tt::try_str_reserve(nm_copy, kv.second.name.size()) ||
                !tt::try_vec_grow(er.items, er.items.size() + 1)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return nullptr;
            }
            nm_copy = kv.second.name;
            er.items.push_back({ 1u, std::move(nm_copy) });
        }
    }
    if (!tt::try_hash_insert_probe(st.enums)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    HANDLE eh = (HANDLE)(st.next_h++);
    st.enums.emplace(eh, std::move(er));
    return eh;
}
static WINAPI DWORD tt_ClusterNodeGetEnumCount(HANDLE h) { return clus_enum_count(h, ClusEnumKind::Node); }
static WINAPI DWORD tt_ClusterNodeEnum(HANDLE h, DWORD idx, DWORD *t, WCHAR *n, DWORD *c)
{ return clus_enum_next(h, ClusEnumKind::Node, idx, t, n, c); }
static WINAPI DWORD tt_ClusterNodeCloseEnum(HANDLE h) { return clus_enum_close(h, ClusEnumKind::Node); }
static WINAPI DWORD tt_ClusterNodeControl(HANDLE hNode, HANDLE hHost, DWORD code, void *inB, DWORD inSz,
                                          void *outB, DWORD outSz, DWORD *ret)
{
    bool ok = false;
    { auto &st = clus_state(); tt::ScopedLock lk(st.mu); ok = st.nodes.count(hNode) > 0 && (!hHost || st.nodes.count(hHost) > 0); }
    return clus_control_common(ok, code, inB, inSz, outB, outSz, ret);
}

/* ---- Groups ---- */
static WINAPI HANDLE tt_CreateClusterGroup(HANDLE hClus, const WCHAR *name)
{
    std::u16string nm;
    if (!name || !read_wstr_u16(name, nm) || nm.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::u16string reg_path;
    if (!tt::try_str_reserve(reg_path, nm.size() + 7)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    reg_path = u"Groups\\";
    reg_path += nm;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto cit = st.clusters.find(hClus);
    if (cit == st.clusters.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    for (HANDLE gh : cit->second.groups) {
        if (st.groups.count(gh) && st.groups[gh].name == nm) { tt_set_last_error(ERR_ALREADY_EXISTS_); return nullptr; }
    }
    size_t rk_need = 0, grp_need = 0, comb_need = 0;
    if (!tt::try_vec_grow(cit->second.groups, cit->second.groups.size() + 1) ||
        !tt::hash_insert_probe_bytes(st.regkeys, &rk_need) ||
        !tt::hash_insert_probe_bytes(st.groups, &grp_need) ||
        !tt::checked_add(rk_need, grp_need, &comb_need) ||
        !tt::try_alloc_probe(comb_need)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    HANDLE gh = (HANDLE)(st.next_h++);
    HANDLE kh = (HANDLE)(st.next_h++);
    st.regkeys.emplace(kh, ClusRegKey{ hClus, std::move(reg_path), {}, {}, {} });
    st.groups.emplace(gh, ClusGroup{ hClus, std::move(nm), {}, 1, {}, {}, kh });
    cit->second.groups.push_back(gh);
    return gh;
}
static WINAPI HANDLE tt_OpenClusterGroup(HANDLE hClus, const WCHAR *name)
{
    std::u16string nm;
    if (!name || !read_wstr_u16(name, nm) || nm.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto cit = st.clusters.find(hClus);
    if (cit == st.clusters.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    for (HANDLE gh : cit->second.groups) {
        if (st.groups.count(gh) && st.groups[gh].name == nm) return gh;
    }
    tt_set_last_error(5013u /* ERROR_GROUP_NOT_FOUND */);
    return nullptr;
}
static WINAPI BOOL tt_CloseClusterGroup(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    if (st.groups.count(h)) return TRUE;
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}
static WINAPI HANDLE tt_GetClusterFromGroup(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    auto it = st.groups.find(h);
    if (it == st.groups.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    return it->second.cluster;
}
static WINAPI DWORD tt_GetClusterGroupState(HANDLE h, WCHAR *nodeName, DWORD *cch)
{
    DWORD gstate = 0;
    std::u16string owner;
    {
        auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.groups.find(h);
        if (it == st.groups.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0xFFFFFFFFu; }
        gstate = it->second.state;
        owner = it->second.owner_node;
    }
    if (cch) {
        DWORD wr = clus_write_wstr(owner, nodeName, cch);
        if (wr != ERROR_SUCCESS) { tt_set_last_error(wr); return 0xFFFFFFFFu; }
    }
    return gstate;
}
static WINAPI DWORD tt_SetClusterGroupName(HANDLE h, const WCHAR *name)
{
    std::u16string nm;
    if (!name || !read_wstr_u16(name, nm) || nm.empty()) return ERROR_INVALID_PARAMETER;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.groups.find(h);
    if (it == st.groups.end()) return ERROR_INVALID_HANDLE;
    it->second.name = std::move(nm);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_SetClusterGroupNodeList(HANDLE h, DWORD count, const HANDLE *nodes)
{
    std::vector<HANDLE> node_list;
    if (count > 0) {
        size_t b = 0;
        if (!nodes || !tt::checked_mul((size_t)count, sizeof(HANDLE), &b) || !tt_mem_readable(nodes, b))
            return ERROR_INVALID_PARAMETER;
        if (!tt::try_vec_grow(node_list, count)) return ERROR_NOT_ENOUGH_MEMORY;
        node_list.resize(count);
        if (!tt_peek_copy(node_list.data(), nodes, b)) return ERROR_INVALID_PARAMETER;
    }
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.groups.find(h);
    if (it == st.groups.end()) return ERROR_INVALID_HANDLE;
    for (HANDLE nh : node_list) if (!st.nodes.count(nh)) return ERROR_INVALID_HANDLE;
    it->second.pref_nodes = std::move(node_list);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_OnlineClusterGroup(HANDLE h, HANDLE hNode)
{
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.groups.find(h);
    if (it == st.groups.end() || (hNode && !st.nodes.count(hNode))) return ERROR_INVALID_HANDLE;
    it->second.state = 0; /* Online */
    if (hNode) it->second.owner_node = st.nodes[hNode].name;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MoveClusterGroup(HANDLE h, HANDLE hNode)
{
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.groups.find(h);
    if (it == st.groups.end() || (hNode && !st.nodes.count(hNode))) return ERROR_INVALID_HANDLE;
    if (hNode) it->second.owner_node = st.nodes[hNode].name;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_OfflineClusterGroup(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    auto it = st.groups.find(h);
    if (it == st.groups.end()) return ERROR_INVALID_HANDLE;
    it->second.state = 1; /* Offline */
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_DeleteClusterGroup(HANDLE h)
{
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.groups.find(h);
    if (it == st.groups.end()) return ERROR_INVALID_HANDLE;
    HANDLE ch = it->second.cluster;
    st.groups.erase(it);
    if (st.clusters.count(ch)) {
        auto &v = st.clusters[ch].groups;
        v.erase(std::remove(v.begin(), v.end(), h), v.end());
    }
    return ERROR_SUCCESS;
}
static WINAPI HANDLE tt_ClusterGroupOpenEnum(HANDLE hGroup, DWORD dwType)
{
    if (dwType == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.groups.find(hGroup);
    if (it == st.groups.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    ClusEnumRec er{ ClusEnumKind::Group, {} };
    if (dwType & 1u) {
        for (HANDLE rh : it->second.resources) {
            auto rit = st.resources.find(rh);
            if (rit == st.resources.end()) continue;
            std::u16string rname;
            if (!tt::try_str_reserve(rname, rit->second.name.size()) || !tt::try_vec_grow(er.items, er.items.size() + 1u)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
            }
            rname.assign(rit->second.name);
            er.items.push_back({ 1u, std::move(rname) });
        }
    }
    if (dwType & 2u) {
        for (HANDLE nh : it->second.pref_nodes) {
            auto nit = st.nodes.find(nh);
            if (nit == st.nodes.end()) continue;
            std::u16string nname;
            if (!tt::try_str_reserve(nname, nit->second.name.size()) || !tt::try_vec_grow(er.items, er.items.size() + 1u)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
            }
            nname.assign(nit->second.name);
            er.items.push_back({ 2u, std::move(nname) });
        }
    }
    if (!tt::try_hash_insert_probe(st.enums)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    HANDLE eh = (HANDLE)(st.next_h++);
    st.enums.emplace(eh, std::move(er));
    return eh;
}
static WINAPI DWORD tt_ClusterGroupGetEnumCount(HANDLE h) { return clus_enum_count(h, ClusEnumKind::Group); }
static WINAPI DWORD tt_ClusterGroupEnum(HANDLE h, DWORD idx, DWORD *t, WCHAR *n, DWORD *c)
{ return clus_enum_next(h, ClusEnumKind::Group, idx, t, n, c); }
static WINAPI DWORD tt_ClusterGroupCloseEnum(HANDLE h) { return clus_enum_close(h, ClusEnumKind::Group); }
static WINAPI DWORD tt_ClusterGroupControl(HANDLE hGroup, HANDLE hHost, DWORD code, void *inB, DWORD inSz,
                                           void *outB, DWORD outSz, DWORD *ret)
{
    bool ok = false;
    { auto &st = clus_state(); tt::ScopedLock lk(st.mu); ok = st.groups.count(hGroup) > 0 && (!hHost || st.nodes.count(hHost) > 0); }
    return clus_control_common(ok, code, inB, inSz, outB, outSz, ret);
}

/* ---- Resources & Resource Types ---- */
static WINAPI HANDLE tt_CreateClusterResource(HANDLE hGroup, const WCHAR *name, const WCHAR *type, DWORD flags)
{
    (void)flags;
    std::u16string nm, tp;
    if (!name || !type || !read_wstr_u16(name, nm) || nm.empty() || !read_wstr_u16(type, tp) || tp.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    std::u16string reg_path;
    if (!tt::try_str_reserve(reg_path, nm.size() + 10)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    reg_path = u"Resources\\";
    reg_path += nm;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto git = st.groups.find(hGroup);
    if (git == st.groups.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    HANDLE clus_h = git->second.cluster;
    auto cit = st.clusters.find(clus_h);
    size_t rk_need = 0, res_need = 0, comb_need = 0;
    if (!tt::try_vec_grow(git->second.resources, git->second.resources.size() + 1) ||
        (cit != st.clusters.end() && !tt::try_vec_grow(cit->second.resources, cit->second.resources.size() + 1)) ||
        !tt::hash_insert_probe_bytes(st.regkeys, &rk_need) ||
        !tt::hash_insert_probe_bytes(st.resources, &res_need) ||
        !tt::checked_add(rk_need, res_need, &comb_need) ||
        !tt::try_alloc_probe(comb_need)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    HANDLE rh = (HANDLE)(st.next_h++);
    HANDLE kh = (HANDLE)(st.next_h++);
    st.regkeys.emplace(kh, ClusRegKey{ clus_h, std::move(reg_path), {}, {}, {} });
    st.resources.emplace(rh, ClusResource{ clus_h, hGroup, std::move(nm), std::move(tp), {}, 3, {}, {}, kh });
    git->second.resources.push_back(rh);
    if (cit != st.clusters.end()) cit->second.resources.push_back(rh);
    return rh;
}
static WINAPI HANDLE tt_OpenClusterResource(HANDLE hClus, const WCHAR *name)
{
    std::u16string nm;
    if (!name || !read_wstr_u16(name, nm) || nm.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto cit = st.clusters.find(hClus);
    if (cit == st.clusters.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    for (HANDLE rh : cit->second.resources) {
        if (st.resources.count(rh) && st.resources[rh].name == nm) return rh;
    }
    tt_set_last_error(5007u /* ERROR_RESOURCE_NOT_FOUND */);
    return nullptr;
}
static WINAPI BOOL tt_CloseClusterResource(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    if (st.resources.count(h)) return TRUE;
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}
static WINAPI HANDLE tt_GetClusterFromResource(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    auto it = st.resources.find(h);
    if (it == st.resources.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    return it->second.cluster;
}
static WINAPI DWORD tt_DeleteClusterResource(HANDLE h)
{
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.resources.find(h);
    if (it == st.resources.end()) return ERROR_INVALID_HANDLE;
    HANDLE gh = it->second.group, ch = it->second.cluster;
    st.resources.erase(it);
    if (st.groups.count(gh)) {
        auto &v = st.groups[gh].resources;
        v.erase(std::remove(v.begin(), v.end(), h), v.end());
    }
    if (st.clusters.count(ch)) {
        auto &v = st.clusters[ch].resources;
        v.erase(std::remove(v.begin(), v.end(), h), v.end());
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_GetClusterResourceState(HANDLE h, WCHAR *nodeName, DWORD *cchNode, WCHAR *grpName, DWORD *cchGrp)
{
    DWORD rstate = 0;
    std::u16string owner, gname;
    {
        auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.resources.find(h);
        if (it == st.resources.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0xFFFFFFFFu; }
        rstate = it->second.state;
        auto git = st.groups.find(it->second.group);
        if (git != st.groups.end()) {
            if (!tt::try_str_reserve(owner, git->second.owner_node.size()) ||
                !tt::try_str_reserve(gname, git->second.name.size())) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0xFFFFFFFFu;
            }
            owner.assign(git->second.owner_node); gname.assign(git->second.name);
        }
    }
    if (cchNode) {
        DWORD wr = clus_write_wstr(owner, nodeName, cchNode);
        if (wr != ERROR_SUCCESS) { tt_set_last_error(wr); return 0xFFFFFFFFu; }
    }
    if (cchGrp) {
        DWORD wr = clus_write_wstr(gname, grpName, cchGrp);
        if (wr != ERROR_SUCCESS) { tt_set_last_error(wr); return 0xFFFFFFFFu; }
    }
    return rstate;
}
static WINAPI DWORD tt_SetClusterResourceName(HANDLE h, const WCHAR *name)
{
    std::u16string nm;
    if (!name || !read_wstr_u16(name, nm) || nm.empty()) return ERROR_INVALID_PARAMETER;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.resources.find(h);
    if (it == st.resources.end()) return ERROR_INVALID_HANDLE;
    it->second.name = std::move(nm);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_FailClusterResource(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    auto it = st.resources.find(h);
    if (it == st.resources.end()) return ERROR_INVALID_HANDLE;
    it->second.state = 4; /* ClusterResourceFailed */
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_OnlineClusterResource(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    auto it = st.resources.find(h);
    if (it == st.resources.end()) return ERROR_INVALID_HANDLE;
    it->second.state = 2; /* ClusterResourceOnline */
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_OfflineClusterResource(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    auto it = st.resources.find(h);
    if (it == st.resources.end()) return ERROR_INVALID_HANDLE;
    it->second.state = 3; /* ClusterResourceOffline */
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_ChangeClusterResourceGroup(HANDLE hRes, HANDLE hGrp)
{
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto rit = st.resources.find(hRes);
    auto git = st.groups.find(hGrp);
    if (rit == st.resources.end() || git == st.groups.end()) return ERROR_INVALID_HANDLE;
    if (!tt::try_vec_grow(git->second.resources, git->second.resources.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
    if (st.groups.count(rit->second.group)) {
        auto &v = st.groups[rit->second.group].resources;
        v.erase(std::remove(v.begin(), v.end(), hRes), v.end());
    }
    rit->second.group = hGrp;
    git->second.resources.push_back(hRes);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_AddClusterResourceNode(HANDLE hRes, HANDLE hNode)
{
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto rit = st.resources.find(hRes);
    if (rit == st.resources.end() || !st.nodes.count(hNode)) return ERROR_INVALID_HANDLE;
    auto &v = rit->second.possible_nodes;
    if (std::find(v.begin(), v.end(), hNode) == v.end()) {
        if (!tt::try_vec_grow(v, v.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
        v.push_back(hNode);
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_RemoveClusterResourceNode(HANDLE hRes, HANDLE hNode)
{
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto rit = st.resources.find(hRes);
    if (rit == st.resources.end() || !st.nodes.count(hNode)) return ERROR_INVALID_HANDLE;
    auto &v = rit->second.possible_nodes;
    v.erase(std::remove(v.begin(), v.end(), hNode), v.end());
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_AddClusterResourceDependency(HANDLE hRes, HANDLE hDep)
{
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto rit = st.resources.find(hRes);
    if (rit == st.resources.end() || !st.resources.count(hDep)) return ERROR_INVALID_HANDLE;
    if (hRes == hDep) return ERROR_INVALID_PARAMETER;
    auto &v = rit->second.deps;
    if (std::find(v.begin(), v.end(), hDep) == v.end()) {
        if (!tt::try_vec_grow(v, v.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
        v.push_back(hDep);
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_RemoveClusterResourceDependency(HANDLE hRes, HANDLE hDep)
{
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto rit = st.resources.find(hRes);
    if (rit == st.resources.end() || !st.resources.count(hDep)) return ERROR_INVALID_HANDLE;
    auto &v = rit->second.deps;
    v.erase(std::remove(v.begin(), v.end(), hDep), v.end());
    return ERROR_SUCCESS;
}
static WINAPI BOOL tt_CanResourceBeDependent(HANDLE hRes, HANDLE hDep)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    auto r1 = st.resources.find(hRes), r2 = st.resources.find(hDep);
    if (r1 == st.resources.end() || r2 == st.resources.end()) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    return (hRes != hDep && r1->second.group == r2->second.group) ? TRUE : FALSE;
}
static WINAPI BOOL tt_GetClusterResourceNetworkName(HANDLE hRes, WCHAR *buf, DWORD *cch)
{
    std::u16string nn;
    {
        auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.resources.find(hRes);
        if (it == st.resources.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (!tt::try_str_reserve(nn, it->second.net_name.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        nn.assign(it->second.net_name);
    }
    if (nn.empty()) { tt_set_last_error(ERR_NOT_FOUND_); return FALSE; }
    DWORD wr = clus_write_wstr(nn, buf, cch);
    if (wr != ERROR_SUCCESS) { tt_set_last_error(wr); return FALSE; }
    return TRUE;
}
static WINAPI HANDLE tt_ClusterResourceOpenEnum(HANDLE hRes, DWORD dwType)
{
    if (dwType == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.resources.find(hRes);
    if (it == st.resources.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    ClusEnumRec er{ ClusEnumKind::Resource, {} };
    if (dwType & 1u) {
        for (HANDLE dh : it->second.deps) {
            auto dit = st.resources.find(dh);
            if (dit == st.resources.end()) continue;
            std::u16string dname;
            if (!tt::try_str_reserve(dname, dit->second.name.size()) || !tt::try_vec_grow(er.items, er.items.size() + 1u)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
            }
            dname.assign(dit->second.name);
            er.items.push_back({ 1u, std::move(dname) });
        }
    }
    if (dwType & 4u) {
        for (HANDLE nh : it->second.possible_nodes) {
            auto nit = st.nodes.find(nh);
            if (nit == st.nodes.end()) continue;
            std::u16string nname;
            if (!tt::try_str_reserve(nname, nit->second.name.size()) || !tt::try_vec_grow(er.items, er.items.size() + 1u)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
            }
            nname.assign(nit->second.name);
            er.items.push_back({ 4u, std::move(nname) });
        }
    }
    if (!tt::try_hash_insert_probe(st.enums)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    HANDLE eh = (HANDLE)(st.next_h++);
    st.enums.emplace(eh, std::move(er));
    return eh;
}
static WINAPI DWORD tt_ClusterResourceGetEnumCount(HANDLE h) { return clus_enum_count(h, ClusEnumKind::Resource); }
static WINAPI DWORD tt_ClusterResourceEnum(HANDLE h, DWORD idx, DWORD *t, WCHAR *n, DWORD *c)
{ return clus_enum_next(h, ClusEnumKind::Resource, idx, t, n, c); }
static WINAPI DWORD tt_ClusterResourceCloseEnum(HANDLE h) { return clus_enum_close(h, ClusEnumKind::Resource); }
static WINAPI DWORD tt_ClusterResourceControl(HANDLE hRes, HANDLE hHost, DWORD code, void *inB, DWORD inSz,
                                              void *outB, DWORD outSz, DWORD *ret)
{
    bool ok = false;
    { auto &st = clus_state(); tt::ScopedLock lk(st.mu); ok = st.resources.count(hRes) > 0 && (!hHost || st.nodes.count(hHost) > 0); }
    return clus_control_common(ok, code, inB, inSz, outB, outSz, ret);
}

static WINAPI DWORD tt_CreateClusterResourceType(HANDLE hClus, const WCHAR *name, const WCHAR *disp,
                                                 const WCHAR *dll, DWORD looksAlive, DWORD isAlive)
{
    std::u16string nm, dp, dl;
    if (!name || !disp || !dll || !read_wstr_u16(name, nm) || nm.empty() ||
        !read_wstr_u16(disp, dp) || !read_wstr_u16(dll, dl))
        return ERROR_INVALID_PARAMETER;
    std::u16string rk_path = u"ResourceTypes\\" + nm;
    std::u16string nm_key = nm;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto cit = st.clusters.find(hClus);
    if (cit == st.clusters.end()) return ERROR_INVALID_HANDLE;
    if (cit->second.res_types.count(nm)) return ERR_ALREADY_EXISTS_;
    size_t need_rk = 0, need_rt = 0, total = 0;
    if (!tt::hash_insert_probe_bytes(st.regkeys, &need_rk) ||
        !tt::hash_insert_probe_bytes(cit->second.res_types, &need_rt) ||
        __builtin_add_overflow(need_rk, need_rt, &total) ||
        !tt::try_alloc_probe(total))
        return ERROR_NOT_ENOUGH_MEMORY;
    HANDLE kh = (HANDLE)(st.next_h++);
    st.regkeys.emplace(kh, ClusRegKey{ hClus, std::move(rk_path), {}, {}, {} });
    cit->second.res_types.emplace(std::move(nm_key), ClusResType{ std::move(nm), std::move(dp), std::move(dl), looksAlive, isAlive, kh });
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_DeleteClusterResourceType(HANDLE hClus, const WCHAR *name)
{
    std::u16string nm;
    if (!name || !read_wstr_u16(name, nm) || nm.empty()) return ERROR_INVALID_PARAMETER;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto cit = st.clusters.find(hClus);
    if (cit == st.clusters.end()) return ERROR_INVALID_HANDLE;
    return cit->second.res_types.erase(nm) ? ERROR_SUCCESS : ERR_NOT_FOUND_;
}
static WINAPI HANDLE tt_ClusterResourceTypeOpenEnum(HANDLE hClus, const WCHAR *typeName, DWORD dwType)
{
    std::u16string nm;
    if (!typeName || !read_wstr_u16(typeName, nm) || nm.empty() || dwType == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto cit = st.clusters.find(hClus);
    if (cit == st.clusters.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    ClusEnumRec er{ ClusEnumKind::ResType, {} };
    for (HANDLE rh : cit->second.resources) {
        auto rit = st.resources.find(rh);
        if (rit != st.resources.end() && rit->second.type_name == nm) {
            std::u16string rname;
            if (!tt::try_str_reserve(rname, rit->second.name.size()) ||
                !tt::try_vec_grow(er.items, er.items.size() + 1u)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return nullptr;
            }
            rname.assign(rit->second.name);
            er.items.push_back({ 2u, std::move(rname) });
        }
    }
    if (!tt::try_hash_insert_probe(st.enums)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    HANDLE eh = (HANDLE)(st.next_h++);
    st.enums.emplace(eh, std::move(er));
    return eh;
}
static WINAPI DWORD tt_ClusterResourceTypeGetEnumCount(HANDLE h) { return clus_enum_count(h, ClusEnumKind::ResType); }
static WINAPI DWORD tt_ClusterResourceTypeEnum(HANDLE h, DWORD idx, DWORD *t, WCHAR *n, DWORD *c)
{ return clus_enum_next(h, ClusEnumKind::ResType, idx, t, n, c); }
static WINAPI DWORD tt_ClusterResourceTypeCloseEnum(HANDLE h) { return clus_enum_close(h, ClusEnumKind::ResType); }
static WINAPI DWORD tt_ClusterResourceTypeControl(HANDLE hClus, const WCHAR *typeName, HANDLE hHost, DWORD code,
                                                  void *inB, DWORD inSz, void *outB, DWORD outSz, DWORD *ret)
{
    std::u16string nm;
    if (!typeName || !read_wstr_u16(typeName, nm) || nm.empty()) return ERROR_INVALID_PARAMETER;
    bool ok = false;
    { auto &st = clus_state(); tt::SysvScopedLock lk(st.mu); ok = st.clusters.count(hClus) > 0 && (!hHost || st.nodes.count(hHost) > 0); }
    return clus_control_common(ok, code, inB, inSz, outB, outSz, ret);
}

/* ---- Networks & NetInterfaces ---- */
static WINAPI HANDLE tt_OpenClusterNetwork(HANDLE hClus, const WCHAR *name)
{
    std::u16string nm;
    if (!name || !read_wstr_u16(name, nm) || nm.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto cit = st.clusters.find(hClus);
    if (cit == st.clusters.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    for (HANDLE nh : cit->second.networks) if (st.networks.count(nh) && st.networks[nh].name == nm) return nh;
    tt_set_last_error(5045u /* ERROR_CLUSTER_NETWORK_NOT_FOUND */);
    return nullptr;
}
static WINAPI BOOL tt_CloseClusterNetwork(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    if (st.networks.count(h)) return TRUE;
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}
static WINAPI HANDLE tt_GetClusterFromNetwork(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    auto it = st.networks.find(h);
    if (it == st.networks.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    return it->second.cluster;
}
static WINAPI DWORD tt_GetClusterNetworkState(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    auto it = st.networks.find(h);
    if (it == st.networks.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0xFFFFFFFFu; }
    return it->second.state;
}
static WINAPI DWORD tt_GetClusterNetworkId(HANDLE h, WCHAR *buf, DWORD *cch)
{
    std::u16string id;
    {
        auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.networks.find(h);
        if (it == st.networks.end()) return ERROR_INVALID_HANDLE;
        if (!tt::try_str_reserve(id, it->second.id.size())) return ERROR_NOT_ENOUGH_MEMORY;
        id.assign(it->second.id);
    }
    return clus_write_wstr(id, buf, cch);
}
static WINAPI DWORD tt_SetClusterNetworkName(HANDLE h, const WCHAR *name)
{
    std::u16string nm;
    if (!name || !read_wstr_u16(name, nm) || nm.empty()) return ERROR_INVALID_PARAMETER;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.networks.find(h);
    if (it == st.networks.end()) return ERROR_INVALID_HANDLE;
    it->second.name = std::move(nm);
    return ERROR_SUCCESS;
}
static WINAPI HANDLE tt_ClusterNetworkOpenEnum(HANDLE hNet, DWORD dwType)
{
    if (dwType == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.networks.find(hNet);
    if (it == st.networks.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    ClusEnumRec er{ ClusEnumKind::Network, {} };
    for (const auto &kv : st.netifcs) {
        if (kv.second.cluster == it->second.cluster && kv.second.net_name == it->second.name) {
            std::u16string nname;
            if (!tt::try_str_reserve(nname, kv.second.name.size()) || !tt::try_vec_grow(er.items, er.items.size() + 1u)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
            }
            nname.assign(kv.second.name);
            er.items.push_back({ 1u, std::move(nname) });
        }
    }
    if (!tt::try_hash_insert_probe(st.enums)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    HANDLE eh = (HANDLE)(st.next_h++);
    st.enums.emplace(eh, std::move(er));
    return eh;
}
static WINAPI DWORD tt_ClusterNetworkGetEnumCount(HANDLE h) { return clus_enum_count(h, ClusEnumKind::Network); }
static WINAPI DWORD tt_ClusterNetworkEnum(HANDLE h, DWORD idx, DWORD *t, WCHAR *n, DWORD *c)
{ return clus_enum_next(h, ClusEnumKind::Network, idx, t, n, c); }
static WINAPI DWORD tt_ClusterNetworkCloseEnum(HANDLE h) { return clus_enum_close(h, ClusEnumKind::Network); }
static WINAPI DWORD tt_ClusterNetworkControl(HANDLE hNet, HANDLE hHost, DWORD code, void *inB, DWORD inSz,
                                             void *outB, DWORD outSz, DWORD *ret)
{
    bool ok = false;
    { auto &st = clus_state(); tt::ScopedLock lk(st.mu); ok = st.networks.count(hNet) > 0 && (!hHost || st.nodes.count(hHost) > 0); }
    return clus_control_common(ok, code, inB, inSz, outB, outSz, ret);
}

static WINAPI HANDLE tt_OpenClusterNetInterface(HANDLE hClus, const WCHAR *name)
{
    std::u16string nm;
    if (!name || !read_wstr_u16(name, nm) || nm.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto cit = st.clusters.find(hClus);
    if (cit == st.clusters.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    for (HANDLE ih : cit->second.netifcs) if (st.netifcs.count(ih) && st.netifcs[ih].name == nm) return ih;
    tt_set_last_error(5047u /* ERROR_CLUSTER_NETINTERFACE_NOT_FOUND */);
    return nullptr;
}
static WINAPI DWORD tt_GetClusterNetInterface(HANDLE hClus, const WCHAR *nodeName, const WCHAR *netName,
                                              WCHAR *buf, DWORD *cch)
{
    std::u16string nn, netn;
    if (!nodeName || !netName || !read_wstr_u16(nodeName, nn) || !read_wstr_u16(netName, netn))
        return ERROR_INVALID_PARAMETER;
    std::u16string found;
    {
        auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
        auto cit = st.clusters.find(hClus);
        if (cit == st.clusters.end()) return ERROR_INVALID_HANDLE;
        for (HANDLE ih : cit->second.netifcs) {
            auto it = st.netifcs.find(ih);
            if (it != st.netifcs.end() && it->second.node_name == nn && it->second.net_name == netn) {
                found = it->second.name;
                break;
            }
        }
        if (found.empty()) return 5047u;
    }
    return clus_write_wstr(found, buf, cch);
}
static WINAPI BOOL tt_CloseClusterNetInterface(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    if (st.netifcs.count(h)) return TRUE;
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}
static WINAPI HANDLE tt_GetClusterFromNetInterface(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    auto it = st.netifcs.find(h);
    if (it == st.netifcs.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    return it->second.cluster;
}
static WINAPI DWORD tt_GetClusterNetInterfaceState(HANDLE h)
{
    auto &st = clus_state(); tt::ScopedLock lk(st.mu);
    auto it = st.netifcs.find(h);
    if (it == st.netifcs.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0xFFFFFFFFu; }
    return it->second.state;
}
static WINAPI DWORD tt_ClusterNetInterfaceControl(HANDLE hIfc, HANDLE hHost, DWORD code, void *inB, DWORD inSz,
                                                  void *outB, DWORD outSz, DWORD *ret)
{
    bool ok = false;
    { auto &st = clus_state(); tt::ScopedLock lk(st.mu); ok = st.netifcs.count(hIfc) > 0 && (!hHost || st.nodes.count(hHost) > 0); }
    return clus_control_common(ok, code, inB, inSz, outB, outSz, ret);
}

/* ---- Cluster Registry Keys ---- */
static HANDLE clus_dup_regkey_locked(ClusState &st, HANDLE src)
{
    auto it = st.regkeys.find(src);
    if (it == st.regkeys.end()) return nullptr;
    HANDLE nh = (HANDLE)(st.next_h++);
    st.regkeys[nh] = it->second;
    return nh;
}
static WINAPI HANDLE tt_GetClusterKey(HANDLE h, DWORD sam)
{
    (void)sam;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.clusters.find(h);
    if (it == st.clusters.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    return clus_dup_regkey_locked(st, it->second.reg_key);
}
static WINAPI HANDLE tt_GetClusterGroupKey(HANDLE h, DWORD sam)
{
    (void)sam;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.groups.find(h);
    if (it == st.groups.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    return clus_dup_regkey_locked(st, it->second.reg_key);
}
static WINAPI HANDLE tt_GetClusterResourceKey(HANDLE h, DWORD sam)
{
    (void)sam;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.resources.find(h);
    if (it == st.resources.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    return clus_dup_regkey_locked(st, it->second.reg_key);
}
static WINAPI HANDLE tt_GetClusterNodeKey(HANDLE h, DWORD sam)
{
    (void)sam;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.nodes.find(h);
    if (it == st.nodes.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    return clus_dup_regkey_locked(st, it->second.reg_key);
}
static WINAPI HANDLE tt_GetClusterNetworkKey(HANDLE h, DWORD sam)
{
    (void)sam;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.networks.find(h);
    if (it == st.networks.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    return clus_dup_regkey_locked(st, it->second.reg_key);
}
static WINAPI HANDLE tt_GetClusterNetInterfaceKey(HANDLE h, DWORD sam)
{
    (void)sam;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.netifcs.find(h);
    if (it == st.netifcs.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    return clus_dup_regkey_locked(st, it->second.reg_key);
}
static WINAPI HANDLE tt_GetClusterResourceTypeKey(HANDLE hClus, const WCHAR *typeName, DWORD sam)
{
    (void)sam;
    std::u16string nm;
    if (!typeName || !read_wstr_u16(typeName, nm) || nm.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto cit = st.clusters.find(hClus);
    if (cit == st.clusters.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    auto rit = cit->second.res_types.find(nm);
    if (rit == cit->second.res_types.end()) { tt_set_last_error(ERR_FILE_NOT_FOUND_); return nullptr; }
    return clus_dup_regkey_locked(st, rit->second.reg_key);
}
static WINAPI LONG tt_ClusterRegCreateKey(HANDLE hKey, const WCHAR *subKey, DWORD opts, DWORD sam,
                                          void *secAttr, HANDLE *phResult, DWORD *pDisp)
{
    (void)opts; (void)sam; (void)secAttr;
    std::u16string sk;
    if (!subKey || !read_wstr_u16(subKey, sk) || !phResult || !tt_mem_writable(phResult, sizeof(*phResult)))
        return (LONG)ERROR_INVALID_PARAMETER;
    if (pDisp && !tt_mem_writable(pDisp, 4)) return (LONG)ERROR_INVALID_PARAMETER;
    HANDLE nh = nullptr;
    bool existed = false;
    {
        auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.regkeys.find(hKey);
        if (it == st.regkeys.end()) return (LONG)ERROR_INVALID_HANDLE;
        existed = it->second.subkeys.count(sk) > 0;
        std::u16string sk_copy, full_path;
        size_t plen = 0;
        if (!tt::checked_add(it->second.path.size(), (size_t)1u, &plen) ||
            !tt::checked_add(plen, sk.size(), &plen) ||
            (!existed && !tt::try_str_reserve(sk_copy, sk.size())) ||
            !tt::try_str_reserve(full_path, plen))
            return (LONG)ERROR_NOT_ENOUGH_MEMORY;
        if (!existed) sk_copy = sk;
        full_path = it->second.path;
        full_path.push_back(u'\\');
        full_path.append(sk);
        size_t n1 = 0, n2 = 0, total = 0;
        if ((!existed && !tt::hash_insert_probe_bytes(it->second.subkeys, &n1)) ||
            !tt::hash_insert_probe_bytes(st.regkeys, &n2) ||
            __builtin_add_overflow(n1, n2, &total) ||
            !tt::try_alloc_probe(total))
            return (LONG)ERROR_NOT_ENOUGH_MEMORY;
        if (!existed) it->second.subkeys.insert(std::move(sk_copy));
        it->second.sub_cur.valid = false;
        HANDLE clus = it->second.cluster;
        nh = (HANDLE)(st.next_h++);
        st.regkeys.emplace(nh, ClusRegKey{ clus, std::move(full_path), {}, {}, {}, {}, {} });
    }
    DWORD disp = existed ? 2u /* REG_OPENED_EXISTING_KEY */ : 1u /* REG_CREATED_NEW_KEY */;
    if (!tt_probe_poke_copy(phResult, &nh, sizeof nh) ||
        (pDisp && !tt_probe_poke_copy(pDisp, &disp, sizeof disp))) {
        auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
        st.regkeys.erase(nh);
        return (LONG)ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_ClusterRegOpenKey(HANDLE hKey, const WCHAR *subKey, DWORD sam, HANDLE *phResult)
{
    (void)sam;
    std::u16string sk;
    if (!subKey || !read_wstr_u16(subKey, sk) || !phResult || !tt_mem_writable(phResult, sizeof(*phResult)))
        return (LONG)ERROR_INVALID_PARAMETER;
    HANDLE nh = nullptr;
    {
        auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.regkeys.find(hKey);
        if (it == st.regkeys.end()) return (LONG)ERROR_INVALID_HANDLE;
        if (!sk.empty() && !it->second.subkeys.count(sk)) return (LONG)ERR_FILE_NOT_FOUND_;
        if (!tt::try_hash_insert_probe(st.regkeys)) return (LONG)ERROR_NOT_ENOUGH_MEMORY;
        nh = (HANDLE)(st.next_h++);
        st.regkeys[nh] = ClusRegKey{ it->second.cluster, sk.empty() ? it->second.path : (it->second.path + u"\\" + sk), {}, {}, {}, {}, {} };
    }
    if (!tt_probe_poke_copy(phResult, &nh, sizeof nh)) {
        auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
        st.regkeys.erase(nh);
        return (LONG)ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_ClusterRegDeleteKey(HANDLE hKey, const WCHAR *subKey)
{
    std::u16string sk;
    if (!subKey || !read_wstr_u16(subKey, sk) || sk.empty()) return (LONG)ERROR_INVALID_PARAMETER;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.regkeys.find(hKey);
    if (it == st.regkeys.end()) return (LONG)ERROR_INVALID_HANDLE;
    if (it->second.subkeys.erase(sk)) {
        it->second.sub_cur.valid = false;
        return ERROR_SUCCESS;
    }
    return (LONG)ERR_FILE_NOT_FOUND_;
}
static WINAPI LONG tt_ClusterRegCloseKey(HANDLE hKey)
{
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    return st.regkeys.erase(hKey) ? ERROR_SUCCESS : (LONG)ERROR_INVALID_HANDLE;
}
static WINAPI LONG tt_ClusterRegEnumKey(HANDLE hKey, DWORD idx, WCHAR *name, DWORD *cch, void *ft)
{
    if (ft && !tt_mem_writable(ft, 8)) return (LONG)ERROR_INVALID_PARAMETER;
    std::u16string found;
    {
        auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.regkeys.find(hKey);
        if (it == st.regkeys.end()) return (LONG)ERROR_INVALID_HANDLE;
        if (idx >= it->second.subkeys.size()) return (LONG)ERR_NO_MORE_ITEMS_;
        auto &cur = it->second.sub_cur;
        auto sit = it->second.subkeys.cbegin();
        if (cur.valid && idx >= cur.idx) {
            sit = cur.it;
            std::advance(sit, (ptrdiff_t)(idx - cur.idx));
        } else {
            std::advance(sit, (ptrdiff_t)idx);
        }
        cur.idx = idx;
        cur.it = sit;
        cur.valid = true;
        found = *sit;
    }
    if (ft) memset(ft, 0, 8);
    return (LONG)clus_write_wstr(found, name, cch);
}
static WINAPI LONG tt_ClusterRegSetValue(HANDLE hKey, const WCHAR *valName, DWORD type, const BYTE *data, DWORD cbData)
{
    std::u16string vn;
    if (!read_wstr_u16(valName, vn)) return (LONG)ERROR_INVALID_PARAMETER;
    if (cbData > 0 && (!data || !tt_mem_readable(data, cbData))) return (LONG)ERROR_INVALID_PARAMETER;
    std::vector<BYTE> v;
    if (cbData > 0) {
        if (!tt::try_vec_grow(v, cbData)) return (LONG)ERROR_NOT_ENOUGH_MEMORY;
        v.resize(cbData);
        if (!tt_peek_copy(v.data(), data, cbData)) return (LONG)ERROR_INVALID_PARAMETER;
    }
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.regkeys.find(hKey);
    if (it == st.regkeys.end()) return (LONG)ERROR_INVALID_HANDLE;
    auto vit = it->second.values.find(vn);
    if (vit != it->second.values.end()) {
        vit->second = { type, std::move(v) };
    } else {
        if (!tt::try_hash_insert_probe(it->second.values)) return (LONG)ERROR_NOT_ENOUGH_MEMORY;
        it->second.values.emplace(std::move(vn), std::pair<DWORD, std::vector<BYTE>>{ type, std::move(v) });
    }
    it->second.val_cur.valid = false;
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_ClusterRegDeleteValue(HANDLE hKey, const WCHAR *valName)
{
    std::u16string vn;
    if (!read_wstr_u16(valName, vn)) return (LONG)ERROR_INVALID_PARAMETER;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.regkeys.find(hKey);
    if (it == st.regkeys.end()) return (LONG)ERROR_INVALID_HANDLE;
    if (it->second.values.erase(vn)) {
        it->second.val_cur.valid = false;
        return ERROR_SUCCESS;
    }
    return (LONG)ERR_FILE_NOT_FOUND_;
}
static WINAPI LONG tt_ClusterRegQueryValue(HANDLE hKey, const WCHAR *valName, DWORD *pType, BYTE *data, DWORD *pcbData)
{
    std::u16string vn;
    if (!read_wstr_u16(valName, vn)) return (LONG)ERROR_INVALID_PARAMETER;
    if ((pType && !tt_mem_writable(pType, 4)) || (pcbData && !tt_mem_writable(pcbData, 4)))
        return (LONG)ERROR_INVALID_PARAMETER;
    DWORD vtype = 0;
    std::vector<BYTE> vdata;
    {
        auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.regkeys.find(hKey);
        if (it == st.regkeys.end()) return (LONG)ERROR_INVALID_HANDLE;
        auto vit = it->second.values.find(vn);
        if (vit == it->second.values.end()) return (LONG)ERR_FILE_NOT_FOUND_;
        vtype = vit->second.first;
        vdata = vit->second.second;
    }
    if (pType) *pType = vtype;
    if (pcbData) {
        DWORD cap = *pcbData;
        *pcbData = (DWORD)vdata.size();
        if (data) {
            if (cap < vdata.size()) return (LONG)ERR_MORE_DATA_;
            if (!vdata.empty()) {
                if (!tt_mem_writable(data, vdata.size())) return (LONG)ERROR_INVALID_PARAMETER;
                memcpy(data, vdata.data(), vdata.size());
            }
        }
    }
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_ClusterRegEnumValue(HANDLE hKey, DWORD idx, WCHAR *valName, DWORD *cchName,
                                          DWORD *pType, BYTE *data, DWORD *pcbData)
{
    if (!cchName || !tt_mem_writable(cchName, 4) ||
        (pType && !tt_mem_writable(pType, 4)) || (pcbData && !tt_mem_writable(pcbData, 4)))
        return (LONG)ERROR_INVALID_PARAMETER;
    std::u16string vn;
    DWORD vtype = 0;
    std::vector<BYTE> vdata;
    {
        auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.regkeys.find(hKey);
        if (it == st.regkeys.end()) return (LONG)ERROR_INVALID_HANDLE;
        if (idx >= it->second.values.size()) return (LONG)ERR_NO_MORE_ITEMS_;
        auto &cur = it->second.val_cur;
        auto vit = it->second.values.cbegin();
        if (cur.valid && idx >= cur.idx) {
            vit = cur.it;
            std::advance(vit, (ptrdiff_t)(idx - cur.idx));
        } else {
            std::advance(vit, (ptrdiff_t)idx);
        }
        cur.idx = idx;
        cur.it = vit;
        cur.valid = true;
        vn = vit->first;
        vtype = vit->second.first;
        vdata = vit->second.second;
    }
    DWORD wr = clus_write_wstr(vn, valName, cchName);
    if (wr != ERROR_SUCCESS) return (LONG)wr;
    if (pType) *pType = vtype;
    if (pcbData) {
        DWORD cap = *pcbData;
        *pcbData = (DWORD)vdata.size();
        if (data) {
            if (cap < vdata.size()) return (LONG)ERR_MORE_DATA_;
            if (!vdata.empty()) {
                if (!tt_mem_writable(data, vdata.size())) return (LONG)ERROR_INVALID_PARAMETER;
                memcpy(data, vdata.data(), vdata.size());
            }
        }
    }
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_ClusterRegQueryInfoKey(HANDLE hKey, DWORD *cSubKeys, DWORD *cMaxSubLen, DWORD *cVals,
                                            DWORD *cMaxValName, DWORD *cMaxValLen, DWORD *cbSec, void *ft)
{
    if ((cSubKeys && !tt_mem_writable(cSubKeys, 4)) || (cMaxSubLen && !tt_mem_writable(cMaxSubLen, 4)) ||
        (cVals && !tt_mem_writable(cVals, 4)) || (cMaxValName && !tt_mem_writable(cMaxValName, 4)) ||
        (cMaxValLen && !tt_mem_writable(cMaxValLen, 4)) || (cbSec && !tt_mem_writable(cbSec, 4)) ||
        (ft && !tt_mem_writable(ft, 8)))
        return (LONG)ERROR_INVALID_PARAMETER;
    DWORD nsub = 0, msub = 0, nval = 0, mvnm = 0, mvln = 0, sd = 0;
    {
        auto &st = clus_state(); tt::ScopedLock lk(st.mu);
        auto it = st.regkeys.find(hKey);
        if (it == st.regkeys.end()) return (LONG)ERROR_INVALID_HANDLE;
        nsub = (DWORD)it->second.subkeys.size();
        for (const auto &s : it->second.subkeys) msub = std::max(msub, (DWORD)s.size());
        nval = (DWORD)it->second.values.size();
        for (const auto &kv : it->second.values) {
            mvnm = std::max(mvnm, (DWORD)kv.first.size());
            mvln = std::max(mvln, (DWORD)kv.second.second.size());
        }
        sd = (DWORD)it->second.sec_desc.size();
    }
    if (cSubKeys) *cSubKeys = nsub;
    if (cMaxSubLen) *cMaxSubLen = msub;
    if (cVals) *cVals = nval;
    if (cMaxValName) *cMaxValName = mvnm;
    if (cMaxValLen) *cMaxValLen = mvln;
    if (cbSec) *cbSec = sd;
    if (ft) memset(ft, 0, 8);
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_ClusterRegGetKeySecurity(HANDLE hKey, DWORD secInfo, void *pSd, DWORD *pcbSd)
{
    (void)secInfo;
    if (!pcbSd || !tt_mem_writable(pcbSd, 4)) return (LONG)ERROR_INVALID_PARAMETER;
    std::vector<BYTE> sd;
    {
        auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.regkeys.find(hKey);
        if (it == st.regkeys.end()) return (LONG)ERROR_INVALID_HANDLE;
        sd = it->second.sec_desc;
    }
    DWORD cap = *pcbSd;
    *pcbSd = (DWORD)sd.size();
    if (!pSd || cap < sd.size()) return sd.empty() ? ERROR_SUCCESS : (LONG)ERR_INSUFFICIENT_BUFFER_;
    if (!sd.empty()) {
        if (!tt_mem_writable(pSd, sd.size())) return (LONG)ERROR_INVALID_PARAMETER;
        memcpy(pSd, sd.data(), sd.size());
    }
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_ClusterRegSetKeySecurity(HANDLE hKey, DWORD secInfo, const void *pSd)
{
    (void)secInfo;
    if (!pSd || !tt_mem_readable(pSd, 20)) return (LONG)ERROR_INVALID_PARAMETER;
    auto &st = clus_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.regkeys.find(hKey);
    if (it == st.regkeys.end()) return (LONG)ERROR_INVALID_HANDLE;
    it->second.sec_desc.assign((const BYTE *)pSd, (const BYTE *)pSd + 20);
    return ERROR_SUCCESS;
}

/* ============================================================================
 * 7. ndfapi.dll (28/28 Wine .spec — tracked NDF incident handles)
 * ============================================================================ */

struct NdfState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uintptr_t next_h = 0x2DF0001u;
    std::unordered_set<HANDLE> incidents;
};
static inline NdfState &ndf_state() { return LazySingleton<NdfState>::get(); }

constexpr HRESULT HR_NDF_NOHELPERCLASS_ = (HRESULT)0x8008F901u;
constexpr HRESULT HR_NDF_BAD_PARAM_     = (HRESULT)0x8008F905u;

static HRESULT ndf_alloc_incident(HANDLE *ph)
{
    if (!ph || !tt_mem_writable(ph, sizeof(*ph))) return HR_NDF_BAD_PARAM_;
    HANDLE h = nullptr;
    {
        auto &st = ndf_state();
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.incidents)) return (HRESULT)0x8007000Eu /* E_OUTOFMEMORY */;
        h = (HANDLE)(st.next_h++);
        st.incidents.insert(h);
    }
    if (!wsd_poke_ptr(ph, h)) {
        auto &st = ndf_state();
        tt::SysvScopedLock lk(st.mu);
        st.incidents.erase(h);
        return HR_NDF_BAD_PARAM_;
    }
    return 0;
}

template <bool Sysv = false>
static bool ndf_valid(HANDLE h)
{
    auto &st = ndf_state();
    std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> lk(st.mu);
    return st.incidents.count(h) > 0;
}

static WINAPI HRESULT tt_NdfCreateConnectivityIncident(HANDLE *ph) { return ndf_alloc_incident(ph); }
static WINAPI HRESULT tt_NdfCreateWebIncident(const WCHAR *url, HANDLE *ph)
{
    std::u16string s;
    if (!url || !read_wstr_u16(url, s) || s.empty()) return HR_NDF_BAD_PARAM_;
    return ndf_alloc_incident(ph);
}
static WINAPI HRESULT tt_NdfCreateWebIncidentEx(const WCHAR *url, BOOL winhttp, const WCHAR *mod, HANDLE *ph)
{
    (void)winhttp;
    std::u16string s, m;
    if (!url || !read_wstr_u16(url, s) || s.empty() || !read_wstr_u16(mod, m)) return HR_NDF_BAD_PARAM_;
    return ndf_alloc_incident(ph);
}
static WINAPI HRESULT tt_NdfCreateDNSIncident(const WCHAR *host, WORD qtype, HANDLE *ph)
{
    (void)qtype;
    std::u16string s;
    if (!host || !read_wstr_u16(host, s) || s.empty()) return HR_NDF_BAD_PARAM_;
    return ndf_alloc_incident(ph);
}
static WINAPI HRESULT tt_NdfCreateSharingIncident(const WCHAR *unc, HANDLE *ph)
{
    std::u16string s;
    if (!unc || !read_wstr_u16(unc, s)) return HR_NDF_BAD_PARAM_;
    return ndf_alloc_incident(ph);
}
static WINAPI HRESULT tt_NdfCreateWinSockIncident(HANDLE sock, const WCHAR *host, USHORT port,
                                                  const WCHAR *appId, void *userId, HANDLE *ph)
{
    (void)sock; (void)port; (void)userId;
    std::u16string h, a;
    if (!read_wstr_u16(host, h) || !read_wstr_u16(appId, a)) return HR_NDF_BAD_PARAM_;
    return ndf_alloc_incident(ph);
}
static WINAPI HRESULT tt_NdfCreateIncident(const WCHAR *helper, ULONG cAttrs, void *pAttrs, HANDLE *ph)
{
    (void)cAttrs; (void)pAttrs;
    std::u16string s;
    if (!helper || !read_wstr_u16(helper, s) || s.empty()) return HR_NDF_NOHELPERCLASS_;
    return ndf_alloc_incident(ph);
}
static WINAPI HRESULT tt_NdfCreateGroupingIncident(const WCHAR *cloud, const WCHAR *grp, const WCHAR *id,
                                                   const WCHAR *inv, void *addr, const WCHAR *app, HANDLE *ph)
{ (void)cloud; (void)grp; (void)id; (void)inv; (void)addr; (void)app; return ndf_alloc_incident(ph); }
static WINAPI HRESULT tt_NdfCreateInboundIncident(const WCHAR *app, const WCHAR *svc, void *sid, void *addr,
                                                  DWORD proto, DWORD flags, HANDLE *ph)
{ (void)app; (void)svc; (void)sid; (void)addr; (void)proto; (void)flags; return ndf_alloc_incident(ph); }
static WINAPI HRESULT tt_NdfCreateNetConnectionIncident(HANDLE *ph, tt_wsd::GUID_WSD id)
{ (void)id; return ndf_alloc_incident(ph); }
static WINAPI HRESULT tt_NdfCreatePnrpIncident(const WCHAR *cloud, const WCHAR *peer, BOOL diag, const WCHAR *app, HANDLE *ph)
{ (void)cloud; (void)peer; (void)diag; (void)app; return ndf_alloc_incident(ph); }

static WINAPI HRESULT tt_NdfCloseIncident(HANDLE h)
{
    if (!h) return 0;
    auto &st = ndf_state();
    tt::SysvScopedLock lk(st.mu);
    return st.incidents.erase(h) ? 0 : HR_E_INVALIDARG_;
}
static WINAPI HRESULT tt_NdfCancelIncident(HANDLE h) { return ndf_valid(h) ? 0 : HR_E_INVALIDARG_; }
static WINAPI HRESULT tt_NdfExecuteDiagnosis(HANDLE h, HANDLE hwnd)
{ (void)hwnd; return ndf_valid(h) ? 0 : HR_E_INVALIDARG_; }
static WINAPI HRESULT tt_NdfDiagnoseIncident(HANDLE h, ULONG *pCount, void **ppRootCause, DWORD wait, DWORD flags)
{
    (void)wait; (void)flags;
    if (!ndf_valid<true>(h)) return HR_E_INVALIDARG_;
    if (pCount && !tt_mem_writable(pCount, 4)) return HR_E_POINTER_;
    if (ppRootCause && !tt_mem_writable(ppRootCause, sizeof(*ppRootCause))) return HR_E_POINTER_;
    if (pCount && !wsd_poke_u32(pCount, 0u)) return HR_E_POINTER_;
    if (ppRootCause && !tt::com_clear(ppRootCause)) return HR_E_POINTER_;
    return 0;
}
static WINAPI HRESULT tt_NdfRepairIncident(HANDLE h, void *repair, DWORD wait)
{ (void)repair; (void)wait; return ndf_valid(h) ? 0 : HR_E_INVALIDARG_; }
static WINAPI HRESULT tt_NdfRepairIncidentEx(HANDLE h, void *repair, DWORD wait, DWORD flags)
{ (void)repair; (void)wait; (void)flags; return ndf_valid(h) ? 0 : HR_E_INVALIDARG_; }
static WINAPI HRESULT tt_NdfGetTraceFile(HANDLE h, WCHAR **ppPath)
{
    if (ppPath && !tt::com_clear(ppPath)) return HR_E_POINTER_;
    return ndf_valid<true>(h) ? HR_E_FAIL_ : HR_E_INVALIDARG_;
}
static void ndf_rundll_common(const char *kind, HANDLE hwnd, const WCHAR *cmd, int show)
{
    (void)show;
    std::u16string cmdline;
    if (cmd && !read_wstr_u16(cmd, cmdline)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return;
    }
    HANDLE h = nullptr;
    HRESULT hr = (kind[0] == 'W' && !cmdline.empty())
        ? tt_NdfCreateWebIncident((const WCHAR *)cmdline.c_str(), &h)
        : tt_NdfCreateConnectivityIncident(&h);
    if (hr == 0 && h) {
        (void)hwnd;
        (void)ndf_valid<true>(h);
        tt_NdfCloseIncident(h);
        tt_set_last_error(ERROR_SUCCESS);
    } else {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
    }
}

static WINAPI void tt_NdfRunDllDiagnoseIncident(HANDLE hwnd, HANDLE hinst, const WCHAR *cmd, int show)
{ (void)hinst; ndf_rundll_common("Inc", hwnd, cmd, show); }
static WINAPI void tt_NdfRunDllDiagnoseNetConnectionIncident(HANDLE hwnd, HANDLE hinst, const WCHAR *cmd, int show)
{ (void)hinst; ndf_rundll_common("Net", hwnd, cmd, show); }
static WINAPI void tt_NdfRunDllDiagnoseWithAnswerFile(HANDLE hwnd, HANDLE hinst, const WCHAR *cmd, int show)
{ (void)hinst; ndf_rundll_common("Ans", hwnd, cmd, show); }
static WINAPI void tt_NdfRunDllDuplicateIPDefendingSystem(HANDLE hwnd, HANDLE hinst, const WCHAR *cmd, int show)
{ (void)hinst; ndf_rundll_common("DupDef", hwnd, cmd, show); }
static WINAPI void tt_NdfRunDllDuplicateIPOffendingSystem(HANDLE hwnd, HANDLE hinst, const WCHAR *cmd, int show)
{ (void)hinst; ndf_rundll_common("DupOff", hwnd, cmd, show); }
static WINAPI void tt_NdfRunDllHelpTopic(HANDLE hwnd, HANDLE hinst, const WCHAR *cmd, int show)
{ (void)hinst; ndf_rundll_common("Help", hwnd, cmd, show); }
static WINAPI HRESULT tt_ndf_DllCanUnloadNow(void) { return 0; }
static WINAPI HRESULT tt_ndf_DllGetClassObject(const void *c, const void *i, void **p)
{ (void)c; (void)i; if (!p || !tt::com_clear(p)) return HR_E_POINTER_; return HR_CLASS_NOT_AVAIL_; }
static WINAPI HRESULT tt_ndf_DllRegisterServer(void) { return 0; }
static WINAPI HRESULT tt_ndf_DllUnregisterServer(void) { return 0; }

/* ============================================================================
 * 8. query.dll (46/46 Wine .spec — Indexing Service / DBCOMMANDTREE / Perf / Cache)
 * ============================================================================ */

#if !TT_64
#pragma pack(push, 2)
#endif
struct DBCOMMANDTREE_ {
    WORD             op;
    WORD             wKind;
    DBCOMMANDTREE_  *pctFirstChild;
    DBCOMMANDTREE_  *pctNextSibling;
    ULONGLONG        value; /* 8-byte union (llValue / pwszValue / etc.) matching cmdtree.h */
    HRESULT          hrError;
};
#if !TT_64
#pragma pack(pop)
#endif
static_assert(sizeof(DBCOMMANDTREE_) == (TT_64 ? 40 : 24) &&
              offsetof(DBCOMMANDTREE_, value) == (TT_64 ? 24 : 12) &&
              offsetof(DBCOMMANDTREE_, hrError) == (TT_64 ? 32 : 20));

struct QueryCatalogRec {
    DWORD state = 0x1u; /* CICAT_STOPPED */
    bool  has_sec_store = false;
    std::unordered_map<std::u16string, DWORD> prop_cache;
};

struct QueryState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::atomic<LONG> perf_ci_refs{0};
    std::atomic<LONG> perf_isapi_refs{0};
    std::atomic<LONG> perf_filter_refs{0};
    bool svc_running = false;
    uintptr_t next_tx = 0x6200001u;
    std::unordered_map<uintptr_t, std::u16string> txs;
    std::unordered_map<std::u16string, QueryCatalogRec> catalogs;
};
static inline QueryState &query_state() { return LazySingleton<QueryState>::get(); }

static DBCOMMANDTREE_ *query_alloc_node(WORD op, WORD kind)
{
    auto *n = (DBCOMMANDTREE_ *)tt_CoTaskMemAlloc(sizeof(DBCOMMANDTREE_));
    if (!n) return nullptr;
    memset(n, 0, sizeof(*n));
    n->op = op;
    n->wKind = kind;
    return n;
}

static WINAPI HRESULT tt_CIState(const WCHAR *cat, const WCHAR *mach, void *state)
{
    (void)cat; (void)mach; (void)state;
    return HR_E_NOTIMPL_; /* Win11 26100 (sweep103): legacy Indexing Service removed */
}

static bool query_ext_is_null_filter(const std::u16string &p)
{
    size_t dot = p.rfind(u'.');
    if (dot == std::u16string::npos || dot + 1 >= p.size()) return false;
    std::u16string ext = p.substr(dot);
    return tt_u16_ascii_ieq(ext, ".bin") || tt_u16_ascii_ieq(ext, ".dll") ||
           tt_u16_ascii_ieq(ext, ".exe") || tt_u16_ascii_ieq(ext, ".sys") ||
           tt_u16_ascii_ieq(ext, ".obj") || tt_u16_ascii_ieq(ext, ".lib") ||
           tt_u16_ascii_ieq(ext, ".pdb");
}

static WINAPI HRESULT tt_LoadIFilter(const WCHAR *path, void *pUnkOuter, void **ppIUnk)
{
    std::u16string p;
    if (!path || !read_wstr_u16(path, p) || p.empty()) {
        if (ppIUnk) (void)tt::com_clear(ppIUnk);
        return HR_E_FAIL_; /* Win11 26100 (S145-OPEN-5 / S149-OPEN-12) */
    }
    /* Win11 26100: Plain Text PersistentHandler (.txt) opens the file before writing *ppIUnk, returning FILTER_E_ACCESS on missing files even when ppIUnk==NULL (S145-RP-06). */
    if (p.size() >= 4 && tt_u16_ascii_ieq(p.substr(p.size() - 4), ".txt")) {
        if (ppIUnk) (void)tt::com_clear(ppIUnk);
        return (HRESULT)0x80041703u; /* FILTER_E_ACCESS */
    }
    /* Win11 26100 (S149-OPEN-12): Null Filter extensions (.bin, .dll, .exe, ...) succeed without opening the file and validate ppIUnk with E_POINTER. */
    if (query_ext_is_null_filter(p)) {
        if (!ppIUnk || !tt::com_clear(ppIUnk)) return HR_E_POINTER_;
        if (pUnkOuter) return (HRESULT)0x80040110u; /* CLASS_E_NOAGGREGATION */
        auto *obj = new (std::nothrow) tt_query::NullIFilterImpl();
        return tt::com_publish_owned(ppIUnk, static_cast<tt_query::IFilterObj *>(obj), obj);
    }
    if (ppIUnk) (void)tt::com_clear(ppIUnk);
    return HR_E_FAIL_;
}

static WINAPI HRESULT tt_BindIFilterFromStorage(void *pStg, void *pUnk, void **pp)
{
    if (!pp || !tt::com_clear(pp)) return HR_E_POINTER_;
    if (!pStg || !tt_wsd::com_ptr_readable(pStg)) return HR_E_INVALIDARG_;
    if (pUnk) return (HRESULT)0x80040110u /* CLASS_E_NOAGGREGATION */;
    return HR_E_FAIL_;
}
static WINAPI HRESULT tt_BindIFilterFromStream(void *pStm, void *pUnk, void **pp)
{
    if (!pp || !tt::com_clear(pp)) return HR_E_POINTER_;
    if (!pStm || !tt_wsd::com_ptr_readable(pStm)) return HR_E_INVALIDARG_;
    if (pUnk) return (HRESULT)0x80040110u;
    return HR_E_FAIL_;
}
static WINAPI HRESULT tt_LoadBinaryFilter(const WCHAR *path, void **pp)
{
    if (!pp || !tt::com_clear(pp)) return HR_E_POINTER_;
    std::u16string s;
    if (!path || !read_wstr_u16(path, s) || s.empty()) return HR_E_INVALIDARG_;
    return HR_E_FAIL_;
}
static WINAPI HRESULT tt_LoadTextFilter(const WCHAR *path, void **pp)
{
    if (!pp || !tt::com_clear(pp)) return HR_E_POINTER_;
    std::u16string s;
    if (!path || !read_wstr_u16(path, s) || s.empty()) return HR_E_INVALIDARG_;
    return HR_E_FAIL_;
}

static WINAPI HRESULT tt_LocateCatalogsW(const WCHAR *scope, ULONG idx, WCHAR *mach, ULONG *cchMach, WCHAR *cat, ULONG *cchCat)
{
    (void)scope; (void)idx; (void)mach; (void)cchMach; (void)cat; (void)cchCat;
    return HR_E_NOTIMPL_; /* Win11 26100 (sweep103): legacy Indexing Service removed */
}
static WINAPI HRESULT tt_LocateCatalogsA(const char *scope, ULONG idx, char *mach, ULONG *cchMach, char *cat, ULONG *cchCat)
{
    (void)scope; (void)idx; (void)mach; (void)cchMach; (void)cat; (void)cchCat;
    return HR_E_NOTIMPL_; /* Win11 26100 (sweep103): legacy Indexing Service removed */
}

static WINAPI HRESULT tt_CIRestrictionToFullTree(const DBCOMMANDTREE_ *pTree, const WCHAR *cols, const WCHAR *sort,
                                                 const WCHAR *group, DBCOMMANDTREE_ **ppTree, ULONG cProps, void *pRes, DWORD lcid)
{
    (void)cProps; (void)pRes; (void)lcid;
    if (!ppTree || !tt::com_clear(ppTree)) return HR_E_POINTER_;
    std::u16string c, s, g;
    DBCOMMANDTREE_ in{};
    if (!pTree || !tt_peek_copy(&in, pTree, sizeof(in)) ||
        (cols && !read_wstr_u16(cols, c)) || (sort && !read_wstr_u16(sort, s)) ||
        (group && !read_wstr_u16(group, g)))
        return HR_E_INVALIDARG_;
    DBCOMMANDTREE_ *proj = query_alloc_node(45 /* DBOP_project */, 0);
    DBCOMMANDTREE_ *child = query_alloc_node(in.op, in.wKind);
    if (!proj || !child) {
        if (child) tt_CoTaskMemFree(child);
        if (proj) tt_CoTaskMemFree(proj);
        return HR_E_OUTOFMEM_;
    }
    child->value = in.value;
    proj->pctFirstChild = child;
    if (!wsd_poke_ptr(ppTree, proj)) {
        tt_CoTaskMemFree(child);
        tt_CoTaskMemFree(proj);
        return HR_E_POINTER_;
    }
    return 0;
}

static WINAPI HRESULT tt_CICreateCommand(void **ppCmd, void *pUnkOuter, const void *riid, const WCHAR *cat, const WCHAR *mach)
{
    if (!ppCmd || !tt::com_clear(ppCmd)) return HR_E_POINTER_;
    if (pUnkOuter) return (HRESULT)0x80040110u /* CLASS_E_NOAGGREGATION */;
    std::u16string c, m;
    if (!riid || !tt_mem_readable(riid, 16) || !read_wstr_u16(cat, c) || !read_wstr_u16(mach, m))
        return HR_E_INVALIDARG_;
    return (HRESULT)0x80070426u /* HRESULT_FROM_WIN32(ERROR_SERVICE_NOT_ACTIVE) */;
}

static WINAPI HRESULT tt_CIMakeICommand(void **ppCmd, ULONG cScope, const DWORD *aDepths, const WCHAR *const *awcsScope,
                                        const WCHAR *const *awcsCats, const WCHAR *const *awcsMach)
{
    if (!ppCmd || !tt::com_clear(ppCmd)) return HR_E_POINTER_;
    if (cScope == 0 || !aDepths || !awcsScope || !awcsCats || !awcsMach) return HR_E_INVALIDARG_;
    size_t dbytes = 0, pbytes = 0;
    if (!tt::checked_mul((size_t)cScope, sizeof(DWORD), &dbytes) || !tt_mem_readable(aDepths, dbytes) ||
        !tt::checked_mul((size_t)cScope, sizeof(WCHAR *), &pbytes) ||
        !tt_mem_readable(awcsScope, pbytes) || !tt_mem_readable(awcsCats, pbytes) || !tt_mem_readable(awcsMach, pbytes))
        return HR_E_INVALIDARG_;
    return (HRESULT)0x80070426u;
}

static WINAPI HRESULT tt_CIGetGlobalPropertyList(void **ppPropList)
{
    if (!ppPropList || !tt::com_clear(ppPropList)) return HR_E_POINTER_;
    return (HRESULT)0x80070426u;
}

static WINAPI HRESULT tt_SetCatalogState(const WCHAR *cat, const WCHAR *mach, DWORD newState, DWORD *oldState)
{
    std::u16string c, m;
    if (!cat || !read_wstr_u16(cat, c) || c.empty() || !read_wstr_u16(mach, m))
        return HR_E_INVALIDARG_;
    if (oldState && !tt_mem_writable(oldState, 4)) return HR_E_POINTER_;
    if (newState == 0 || (newState & ~0x3Fu) != 0) return HR_E_INVALIDARG_;
    DWORD prev = 0x1u;
    {
        auto &st = query_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.catalogs.find(c);
        if (it == st.catalogs.end()) {
            if ((newState & 0x10u /* CICAT_GET_STATE */) == 0) {
                if (!tt::try_hash_insert_probe(st.catalogs)) return HR_E_OUTOFMEM_;
                it = st.catalogs.emplace(std::move(c), QueryCatalogRec{}).first;
                prev = it->second.state;
                it->second.state = newState;
            }
        } else {
            prev = it->second.state;
            if ((newState & 0x10u /* CICAT_GET_STATE */) == 0) it->second.state = newState;
        }
    }
    if (oldState && !wsd_poke_u32(oldState, prev)) return HR_E_POINTER_;
    return 0;
}

static WINAPI HRESULT tt_BeginCacheTransaction(uintptr_t *pulToken, const WCHAR *cat)
{
    if (!pulToken || !tt_mem_writable(pulToken, sizeof(*pulToken))) return HR_E_POINTER_;
    std::u16string c;
    if (!cat || !read_wstr_u16(cat, c) || c.empty()) return HR_E_INVALIDARG_;
    uintptr_t tok = 0;
    {
        auto &st = query_state();
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.txs)) return (HRESULT)0x8007000Eu /* E_OUTOFMEMORY */;
        tok = st.next_tx++;
        st.txs[tok] = std::move(c);
    }
    if (!wsd_poke_ptr(reinterpret_cast<void **>(pulToken), reinterpret_cast<void *>(tok))) {
        auto &st = query_state();
        tt::SysvScopedLock lk(st.mu);
        st.txs.erase(tok);
        return HR_E_POINTER_;
    }
    return 0;
}

static WINAPI HRESULT tt_EndCacheTransaction(uintptr_t ulToken, BOOL fCommit)
{
    (void)fCommit;
    auto &st = query_state();
    tt::SysvScopedLock lk(st.mu);
    return st.txs.erase(ulToken) ? 0 : HR_E_INVALIDARG_;
}

static WINAPI HRESULT tt_SetupCacheEx(const WCHAR *cat, const WCHAR *mach, const void *propSpec,
                                      DWORD cbMaxLen, DWORD primaryStore, DWORD flags)
{
    (void)primaryStore; (void)flags;
    std::u16string c, m;
    if (!cat || !read_wstr_u16(cat, c) || c.empty() || !read_wstr_u16(mach, m) ||
        !propSpec || !tt_mem_readable(propSpec, 16))
        return HR_E_INVALIDARG_;
    std::u16string def_k(u"default");
    auto &st = query_state();
    tt::SysvScopedLock lk(st.mu);
    auto cit = st.catalogs.find(c);
    if (cit == st.catalogs.end()) {
        size_t inner_need = 0;
        std::unordered_map<std::u16string, DWORD> tmp_pc;
        if (!tt::hash_insert_probe_bytes(tmp_pc, &inner_need) ||
            !tt::try_hash_insert_probe(st.catalogs, inner_need))
            return HR_E_OUTOFMEM_;
        cit = st.catalogs.emplace(std::move(c), QueryCatalogRec{}).first;
        cit->second.prop_cache.emplace(std::move(def_k), cbMaxLen);
    } else {
        auto pit = cit->second.prop_cache.find(def_k);
        if (pit != cit->second.prop_cache.end()) pit->second = cbMaxLen;
        else {
            if (!tt::try_hash_insert_probe(cit->second.prop_cache)) return HR_E_OUTOFMEM_;
            cit->second.prop_cache.emplace(std::move(def_k), cbMaxLen);
        }
    }
    return 0;
}

static WINAPI HRESULT tt_SetupCache(const WCHAR *cat, const WCHAR *mach, const void *propSpec,
                                    DWORD cbMaxLen, DWORD primaryStore)
{
    return tt_SetupCacheEx(cat, mach, propSpec, cbMaxLen, primaryStore, 0);
}

static WINAPI HRESULT tt_CreateSecurityStore(const WCHAR *cat, const WCHAR *mach)
{
    std::u16string c, m;
    if (!cat || !read_wstr_u16(cat, c) || c.empty() || !read_wstr_u16(mach, m))
        return HR_E_INVALIDARG_;
    auto &st = query_state();
    tt::SysvScopedLock lk(st.mu);
    auto cit = st.catalogs.find(c);
    if (cit == st.catalogs.end()) {
        if (!tt::try_hash_insert_probe(st.catalogs)) return HR_E_OUTOFMEM_;
        cit = st.catalogs.emplace(std::move(c), QueryCatalogRec{}).first;
    }
    cit->second.has_sec_store = true;
    return 0;
}

static WINAPI HRESULT tt_QueryAbortMerges(const WCHAR *cat, const WCHAR *mach, DWORD r1, DWORD r2)
{
    (void)r1; (void)r2;
    std::u16string c, m;
    if (!cat || !read_wstr_u16(cat, c) || c.empty() || !read_wstr_u16(mach, m))
        return HR_E_INVALIDARG_;
    auto &st = query_state();
    tt::SysvScopedLock lk(st.mu);
    return st.catalogs.count(c) ? 0 : (HRESULT)0x80070426u;
}

static WINAPI HRESULT tt_QueryForceMasterMerge(const WCHAR *cat, const WCHAR *mach, DWORD partId, DWORD r2)
{
    (void)partId; (void)r2;
    std::u16string c, m;
    if (!cat || !read_wstr_u16(cat, c) || c.empty() || !read_wstr_u16(mach, m))
        return HR_E_INVALIDARG_;
    auto &st = query_state();
    tt::SysvScopedLock lk(st.mu);
    return st.catalogs.count(c) ? 0 : (HRESULT)0x80070426u;
}

static WINAPI HRESULT tt_QueryLoadBHIFilter(const WCHAR *path, void *pUnkOuter, const void *riid, void **ppIUnk)
{
    if (!ppIUnk || !tt::com_clear(ppIUnk)) return HR_E_POINTER_;
    std::u16string s;
    if (!path || !read_wstr_u16(path, s) || s.empty() || (riid && !tt_mem_readable(riid, 16)))
        return HR_E_INVALIDARG_;
    if (pUnkOuter) return (HRESULT)0x80040110u;
    return HR_E_FAIL_;
}

static DWORD query_perf_collect(const WCHAR *valName, void **lppData, DWORD *lpcbTotalBytes, DWORD *lpNumObj)
{
    std::u16string v;
    if (valName && !read_wstr_u16(valName, v)) return ERROR_INVALID_PARAMETER;
    if (!lppData || !lpcbTotalBytes || !lpNumObj ||
        !tt_mem_writable(lppData, sizeof(*lppData)) ||
        !tt_mem_writable(lpcbTotalBytes, 4) || !tt_mem_writable(lpNumObj, 4))
        return ERROR_INVALID_PARAMETER;
    if (!wsd_poke_u32(lpcbTotalBytes, 0u) || !wsd_poke_u32(lpNumObj, 0u))
        return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_InitializeCIPerformanceData(const WCHAR *dev)
{
    std::u16string s; if (dev && !read_wstr_u16(dev, s)) return ERROR_INVALID_PARAMETER;
    query_state().perf_ci_refs.fetch_add(1, std::memory_order_relaxed);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_CollectCIPerformanceData(const WCHAR *v, void **d, DWORD *cb, DWORD *num)
{ return query_perf_collect(v, d, cb, num); }
static WINAPI DWORD tt_DoneCIPerformanceData(void)
{
    auto &r = query_state().perf_ci_refs;
    LONG cur = r.load(std::memory_order_relaxed);
    if (cur > 0) r.fetch_sub(1, std::memory_order_relaxed);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_InitializeCIISAPIPerformanceData(const WCHAR *dev)
{
    std::u16string s; if (dev && !read_wstr_u16(dev, s)) return ERROR_INVALID_PARAMETER;
    query_state().perf_isapi_refs.fetch_add(1, std::memory_order_relaxed);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_CollectCIISAPIPerformanceData(const WCHAR *v, void **d, DWORD *cb, DWORD *num)
{ return query_perf_collect(v, d, cb, num); }
static WINAPI DWORD tt_DoneCIISAPIPerformanceData(void)
{
    auto &r = query_state().perf_isapi_refs;
    LONG cur = r.load(std::memory_order_relaxed);
    if (cur > 0) r.fetch_sub(1, std::memory_order_relaxed);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_InitializeFILTERPerformanceData(const WCHAR *dev)
{
    std::u16string s; if (dev && !read_wstr_u16(dev, s)) return ERROR_INVALID_PARAMETER;
    query_state().perf_filter_refs.fetch_add(1, std::memory_order_relaxed);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_CollectFILTERPerformanceData(const WCHAR *v, void **d, DWORD *cb, DWORD *num)
{ return query_perf_collect(v, d, cb, num); }
static WINAPI DWORD tt_DoneFILTERPerformanceData(void)
{
    auto &r = query_state().perf_filter_refs;
    LONG cur = r.load(std::memory_order_relaxed);
    if (cur > 0) r.fetch_sub(1, std::memory_order_relaxed);
    return ERROR_SUCCESS;
}

static WINAPI HRESULT tt_FsCiShutdown(void)
{
    auto &st = query_state();
    tt::ScopedLock lk(st.mu);
    st.svc_running = false;
    return 0;
}

static WINAPI HRESULT tt_CiSvcMain(DWORD argc, WCHAR **argv)
{
    if (argc > 0 && (!argv || !tt_mem_readable(argv, sizeof(WCHAR *)))) return HR_E_INVALIDARG_;
    auto &st = query_state();
    tt::ScopedLock lk(st.mu);
    st.svc_running = false;
    return 0;
}

static WINAPI HRESULT tt_SvcEntry_CiSvc(DWORD argc, WCHAR **argv)
{
    if (argc > 0 && (!argv || !tt_mem_readable(argv, sizeof(WCHAR *)))) return HR_E_INVALIDARG_;
    auto &st = query_state();
    tt::ScopedLock lk(st.mu);
    st.svc_running = false;
    return 0;
}

static WINAPI HRESULT tt_StartFWCiSvcWork(void *a1, void *a2, void *a3)
{
    (void)a1; (void)a2; (void)a3;
    auto &st = query_state();
    tt::ScopedLock lk(st.mu);
    st.svc_running = true;
    return 0;
}

static WINAPI HRESULT tt_StopFWCiSvcWork(void *a1, void *a2, void *a3, void *a4)
{
    (void)a1; (void)a2; (void)a3; (void)a4;
    auto &st = query_state();
    tt::ScopedLock lk(st.mu);
    st.svc_running = false;
    return 0;
}

/* ============================================================================
 * 9. mprapi.dll (132/132 Wine .spec — stateful RRAS Config/Admin/Info/User/MIB)
 * ============================================================================ */

struct RTR_TOC_ENTRY_ {
    DWORD InfoType;
    DWORD InfoSize;
    DWORD Count;
    DWORD Offset;
};
static_assert(sizeof(RTR_TOC_ENTRY_) == 16);

struct RTR_INFO_BLOCK_HEADER_ {
    DWORD          Version;
    DWORD          Size;
    DWORD          TocEntriesCount;
    RTR_TOC_ENTRY_ TocEntry[1];
};
static_assert(sizeof(RTR_INFO_BLOCK_HEADER_) == 28);

struct MPR_SERVER_0_ {
    BOOL  fLanOnlyMode;
    DWORD dwUpTime;
    DWORD dwTotalPorts;
    DWORD dwPortsInUse;
};

struct MPR_INTERFACE_0_ {
    WCHAR  wszInterfaceName[257];
    HANDLE hInterface;
    BOOL   fEnabled;
    DWORD  dwIfType;
    DWORD  dwConnectionState;
    DWORD  fUnReachabilityReasons;
    DWORD  dwLastError;
};

struct MPR_TRANSPORT_0_ {
    DWORD  dwTransportId;
    HANDLE hTransport;
    WCHAR  wszTransportName[41];
};

struct MPR_IFTRANSPORT_0_ {
    DWORD  dwTransportId;
    HANDLE hIfTransport;
    WCHAR  wszIfTransportName[41];
};

struct MPR_IPINIP_INTERFACE_0_ {
    WCHAR wszFriendlyName[257];
    alignas(4) BYTE Guid[16];
};
static_assert(sizeof(MPR_IPINIP_INTERFACE_0_) == 532, "MPR_IPINIP_INTERFACE_0 size");
static_assert(offsetof(MPR_IPINIP_INTERFACE_0_, wszFriendlyName) == 0, "MPR_IPINIP_INTERFACE_0 wszFriendlyName offset");
static_assert(offsetof(MPR_IPINIP_INTERFACE_0_, Guid) == 516, "MPR_IPINIP_INTERFACE_0 Guid offset");

struct MPR_CREDENTIALSEX_0_ {
    DWORD dwSize;
    BYTE *lpbCredentialsInfo;
};

struct RAS_USER_0_ {
    BYTE  bfPrivilege;
    WCHAR wszPhoneNumber[129];
};

struct MprTransportRec {
    DWORD transport_id = 0;
    std::u16string name;
    std::u16string dll_path;
    std::vector<BYTE> global_info;
    std::vector<BYTE> client_if_info;
};

struct MprIfTransportRec {
    DWORD transport_id = 0;
    std::u16string name;
    std::vector<BYTE> info;
};

struct MprInterfaceRec {
    std::u16string name;
    BOOL enabled = TRUE;
    DWORD if_type = 0;
    DWORD conn_state = 1; /* ROUTER_IF_STATE_DISCONNECTED */
    std::vector<BYTE> info_blob;
    std::unordered_map<DWORD, std::vector<BYTE>> device_infos;
    std::u16string cred_user, cred_domain, cred_pass;
    std::vector<BYTE> cred_ex;
    std::unordered_map<HANDLE, MprIfTransportRec> transports;
    MprInterfaceRec() = default;
    MprInterfaceRec(const MprInterfaceRec &) = default;
    MprInterfaceRec(MprInterfaceRec &&) noexcept = default;
    MprInterfaceRec &operator=(const MprInterfaceRec &) = default;
    MprInterfaceRec &operator=(MprInterfaceRec &&) noexcept = default;
    ~MprInterfaceRec() { tt_wipe(cred_pass); tt_wipe(cred_ex); }
};

struct MprServerRec {
    std::u16string server_name;
    bool is_admin = false;
    bool is_mib = false;
    bool is_user = false;
    std::vector<BYTE> server_creds;
    std::unordered_set<HANDLE> conn_notify_events;
    std::unordered_map<HANDLE, MprTransportRec> transports;
    std::unordered_map<HANDLE, MprInterfaceRec> interfaces;
    std::unordered_map<uint64_t, std::vector<BYTE>> mib_entries;
    std::unordered_map<std::u16string, std::u16string> guid_to_friendly;
    std::unordered_map<std::u16string, std::u16string> friendly_to_guid;
    MprServerRec() = default;
    MprServerRec(const MprServerRec &) = default;
    MprServerRec(MprServerRec &&) noexcept = default;
    MprServerRec &operator=(const MprServerRec &) = default;
    MprServerRec &operator=(MprServerRec &&) noexcept = default;
    ~MprServerRec() { tt_wipe(server_creds); }
};

struct MprUserRec {
    BYTE privilege = 0x01; /* RASPRIV_NoCallback */
    std::u16string phone;
    DWORD prof_flags = 0;
    std::u16string usr_params;
};

struct MprState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uintptr_t next_h = 0x4900001u;
    std::unordered_map<HANDLE, MprServerRec> servers;
    std::unordered_map<HANDLE, std::u16string> open_users;
    std::unordered_map<std::u16string, MprUserRec> users;
    std::unordered_map<std::u16string, bool> domain_ras_servers;
    std::unordered_map<std::u16string, DWORD> domain_access;
    std::vector<MPR_IPINIP_INTERFACE_0_> ipinip_names;
    std::unordered_set<void *> bufs;
};
static inline MprState &mprapi_state() { return LazySingleton<MprState>::get(); }

static void *mpr_alloc_buf(size_t sz)
{
    size_t alloc_sz = sz ? sz : 1u;
    if (!tt::can_alloc_hw(alloc_sz)) return nullptr;
    void *p = calloc(1, alloc_sz);
    if (!p) return nullptr;
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    if (!tt::try_hash_insert_probe(st.bufs)) { free(p); return nullptr; }
    st.bufs.insert(p);
    return p;
}

static bool mpr_is_local_server(const std::u16string &s)
{
    if (s.empty()) return true;
    return s == u"localhost" || s == u"\\\\localhost" || s == u"127.0.0.1" || s == u".";
}

static void mpr_copy_wstr_fixed(WCHAR *dst, size_t max_chars, const std::u16string &src)
{
    size_t n = std::min(src.size(), max_chars - 1);
    if (n) memcpy(dst, src.data(), n * sizeof(WCHAR));
    dst[n] = 0;
}

static WINAPI BOOL tt_MprAdminIsServiceRunning(const WCHAR *server)
{
    std::u16string s;
    if (!read_wstr_u16(server, s)) return FALSE;
    return FALSE;
}

static WINAPI DWORD tt_MprAdminGetErrorString(DWORD dwError, WCHAR **lplpwsErrorString)
{
    if (!lplpwsErrorString || !tt_mem_writable(lplpwsErrorString, sizeof(*lplpwsErrorString)))
        return ERROR_INVALID_PARAMETER;
    if (dwError != 0u && (dwError < 600u || dwError > 999u)) {
        *lplpwsErrorString = nullptr;
        return 317u /* ERROR_MR_MID_NOT_FOUND */;
    }
    char tmp[64];
    snprintf(tmp, sizeof(tmp), "RRAS error %u", (unsigned)dwError);
    size_t len = strlen(tmp) + 1;
    WCHAR *buf = (WCHAR *)tt_LocalAlloc(0x0040u /* LPTR */, len * sizeof(WCHAR));
    if (!buf) return ERROR_NOT_ENOUGH_MEMORY;
    for (size_t i = 0; i < len; i++) buf[i] = (WCHAR)(unsigned char)tmp[i];
    *lplpwsErrorString = buf;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_CompressPhoneNumber(const WCHAR *uncompressed, WCHAR *compressed)
{
    std::u16string in;
    if (!uncompressed || !compressed || !read_wstr_u16(uncompressed, in))
        return ERROR_INVALID_PARAMETER;
    std::u16string out;
    if (!tt::try_str_reserve(out, in.size())) return ERROR_NOT_ENOUGH_MEMORY;
    for (char16_t ch : in) {
        if (ch == u' ' || ch == u'-' || ch == u'(' || ch == u')' || ch == u'.') continue;
        out.push_back(ch);
    }
    size_t bytes = 0;
    if (!tt::checked_mul(out.size() + 1u, sizeof(WCHAR), &bytes) || !tt_mem_writable(compressed, bytes))
        return ERROR_INVALID_PARAMETER;
    WCHAR nul = 0;
    if ((!out.empty() && !tt_poke_copy(compressed, out.data(), out.size() * sizeof(WCHAR))) ||
        !tt_poke_copy(compressed + out.size(), &nul, sizeof(nul)))
        return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI __attribute__((noinline)) DWORD tt_MprAdminBufferFree(void *p)
{
    if (!p) return ERROR_SUCCESS;
    bool owned = false;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        owned = st.bufs.erase(p) > 0;
    }
    if (owned) free(p);
    return ERROR_SUCCESS;
}

/* ---- MprInfo* real RTR_INFO_BLOCK_HEADER builder/mutator ---- */
constexpr size_t MPR_INFO_HDR_MIN_ = offsetof(RTR_INFO_BLOCK_HEADER_, TocEntry); /* 12 bytes */

static DWORD mpr_info_rebuild(const RTR_INFO_BLOCK_HEADER_ *src, bool has_skip, DWORD skip_type, bool add_entry,
                              DWORD add_type, DWORD add_item_sz, DWORD add_count, const BYTE *add_data,
                              void **ppNew)
{
    if (!src || !ppNew || !tt_mem_readable(src, MPR_INFO_HDR_MIN_) || !tt_mem_writable(ppNew, sizeof(*ppNew)))
        return ERROR_INVALID_PARAMETER;
    DWORD hdr_words[3];
    if (!tt_peek_copy(hdr_words, src, MPR_INFO_HDR_MIN_)) return ERROR_INVALID_PARAMETER;
    const DWORD src_ver = hdr_words[0];
    const DWORD src_sz = hdr_words[1];
    const DWORD src_cnt = hdr_words[2];
    size_t toc_bytes = 0, min_hdr = 0;
    if (src_sz < MPR_INFO_HDR_MIN_ ||
        !tt::checked_mul((size_t)src_cnt, sizeof(RTR_TOC_ENTRY_), &toc_bytes) ||
        !tt::checked_add(MPR_INFO_HDR_MIN_, toc_bytes, &min_hdr) ||
        min_hdr > src_sz || !tt_mem_readable(src, src_sz))
        return ERROR_INVALID_PARAMETER;
    std::vector<BYTE> snap;
    if (!tt::try_vec_grow(snap, src_sz)) return ERROR_NOT_ENOUGH_MEMORY;
    snap.resize(src_sz);
    if (!tt_peek_copy(snap.data(), src, src_sz)) return ERROR_INVALID_PARAMETER;

    struct BlockRef { DWORD type, item_sz, count; bool from_add; size_t src_off, pbytes; };
    size_t max_blocks = 0;
    if (!tt::checked_add((size_t)src_cnt, (size_t)(add_entry ? 1u : 0u), &max_blocks))
        return ERROR_INVALID_PARAMETER;
    std::vector<BlockRef> blocks;
    if (max_blocks && !tt::try_vec_grow(blocks, max_blocks)) return ERROR_NOT_ENOUGH_MEMORY;
    for (DWORD i = 0; i < src_cnt; i++) {
        RTR_TOC_ENTRY_ e;
        memcpy(&e, snap.data() + MPR_INFO_HDR_MIN_ + (size_t)i * sizeof(RTR_TOC_ENTRY_), sizeof e);
        if (has_skip && e.InfoType == skip_type) continue;
        size_t pbytes = 0, end_off = 0;
        if (!tt::checked_mul((size_t)e.InfoSize, (size_t)e.Count, &pbytes) ||
            (pbytes > 0 && (!tt::checked_add((size_t)e.Offset, pbytes, &end_off) || end_off > src_sz || e.Offset < min_hdr)))
            return ERROR_INVALID_PARAMETER;
        blocks.push_back(BlockRef{ e.InfoType, e.InfoSize, e.Count, false, (size_t)e.Offset, pbytes });
    }
    std::vector<BYTE> add_buf;
    if (add_entry) {
        size_t abytes = 0;
        if (!tt::checked_mul((size_t)add_item_sz, (size_t)add_count, &abytes))
            return ERROR_INVALID_PARAMETER;
        if (abytes > 0) {
            if (!add_data || !tt_mem_readable(add_data, abytes)) return ERROR_INVALID_PARAMETER;
            if (!tt::try_vec_grow(add_buf, abytes)) return ERROR_NOT_ENOUGH_MEMORY;
            add_buf.resize(abytes);
            if (!tt_peek_copy(add_buf.data(), add_data, abytes)) return ERROR_INVALID_PARAMETER;
        }
        blocks.push_back(BlockRef{ add_type, add_item_sz, add_count, true, 0u, abytes });
    }

    size_t out_toc_bytes = 0, hdr_bytes = 0, cur_off = 0;
    if (blocks.size() > UINT32_MAX ||
        !tt::checked_mul(blocks.size(), sizeof(RTR_TOC_ENTRY_), &out_toc_bytes) ||
        !tt::checked_add(MPR_INFO_HDR_MIN_, out_toc_bytes, &hdr_bytes) ||
        !tt::checked_add(hdr_bytes, (size_t)7u, &cur_off))
        return ERROR_INVALID_PARAMETER;
    cur_off &= ~(size_t)7u;
    if (cur_off > UINT32_MAX) return ERROR_INVALID_PARAMETER;
    std::vector<DWORD> offsets;
    if (!blocks.empty() && !tt::try_vec_grow(offsets, blocks.size())) return ERROR_NOT_ENOUGH_MEMORY;
    for (const auto &b : blocks) {
        offsets.push_back(b.pbytes == 0 ? 0u : (DWORD)cur_off);
        if (b.pbytes > 0) {
            size_t aligned_sz = 0, next_off = 0;
            if (!tt::checked_add(b.pbytes, (size_t)7u, &aligned_sz)) return ERROR_INVALID_PARAMETER;
            aligned_sz &= ~(size_t)7u;
            if (!tt::checked_add(cur_off, aligned_sz, &next_off) || next_off > UINT32_MAX)
                return ERROR_INVALID_PARAMETER;
            cur_off = next_off;
        }
    }
    size_t total_sz = blocks.empty() ? MPR_INFO_HDR_MIN_ : cur_off;
    auto *out = (RTR_INFO_BLOCK_HEADER_ *)mpr_alloc_buf(total_sz);
    if (!out) return ERROR_NOT_ENOUGH_MEMORY;
    out->Version = src_ver;
    out->Size = (DWORD)total_sz;
    out->TocEntriesCount = (DWORD)blocks.size();
    for (size_t i = 0; i < blocks.size(); i++) {
        out->TocEntry[i].InfoType = blocks[i].type;
        out->TocEntry[i].InfoSize = blocks[i].item_sz;
        out->TocEntry[i].Count = blocks[i].count;
        out->TocEntry[i].Offset = offsets[i];
        if (blocks[i].pbytes > 0) {
            const BYTE *src_p = blocks[i].from_add ? add_buf.data() : (snap.data() + blocks[i].src_off);
            memcpy((BYTE *)out + offsets[i], src_p, blocks[i].pbytes);
        }
    }
    *ppNew = out;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_MprInfoCreate(DWORD version, void **ppHeader)
{
    if (!ppHeader || !tt_mem_writable(ppHeader, sizeof(*ppHeader))) return ERROR_INVALID_PARAMETER;
    auto *h = (RTR_INFO_BLOCK_HEADER_ *)mpr_alloc_buf(MPR_INFO_HDR_MIN_);
    if (!h) return ERROR_NOT_ENOUGH_MEMORY;
    h->Version = version;
    h->Size = (DWORD)MPR_INFO_HDR_MIN_;
    h->TocEntriesCount = 0;
    *ppHeader = h;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_MprInfoDelete(void *pHeader)
{
    if (!pHeader) return ERROR_INVALID_PARAMETER;
    return tt_MprAdminBufferFree(pHeader);
}

static WINAPI DWORD tt_MprInfoBlockQuerySize(void *pHeader)
{
    if (!pHeader || !tt_mem_readable(pHeader, 8)) return 0;
    return ((const DWORD *)pHeader)[1];
}

static WINAPI DWORD tt_MprInfoDuplicate(void *pSrc, void **ppDst)
{
    if (!pSrc || !ppDst || !tt_mem_readable(pSrc, MPR_INFO_HDR_MIN_) || !tt_mem_writable(ppDst, sizeof(*ppDst)))
        return ERROR_INVALID_PARAMETER;
    DWORD sz = 0;
    if (!tt_peek_copy(&sz, (const DWORD *)pSrc + 1, sizeof sz)) return ERROR_INVALID_PARAMETER;
    if (sz < MPR_INFO_HDR_MIN_ || !tt_mem_readable(pSrc, sz)) return ERROR_INVALID_PARAMETER;
    void *cp = mpr_alloc_buf(sz);
    if (!cp) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_peek_copy(cp, pSrc, sz)) { tt_MprAdminBufferFree(cp); return ERROR_INVALID_PARAMETER; }
    *ppDst = cp;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_MprInfoRemoveAll(void *pHeader, void **ppNew)
{
    if (!pHeader || !ppNew || !tt_mem_readable(pHeader, MPR_INFO_HDR_MIN_) || !tt_mem_writable(ppNew, sizeof(*ppNew)))
        return ERROR_INVALID_PARAMETER;
    return tt_MprInfoCreate(((const DWORD *)pHeader)[0], ppNew);
}

static WINAPI DWORD tt_MprInfoBlockFind(void *pHeader, DWORD dwInfoType, DWORD *pdwItemSize,
                                        DWORD *pdwItemCount, BYTE **ppItemData)
{
    if (!pHeader || !tt_mem_readable(pHeader, MPR_INFO_HDR_MIN_)) return ERROR_INVALID_PARAMETER;
    if ((pdwItemSize && !tt_mem_writable(pdwItemSize, 4)) ||
        (pdwItemCount && !tt_mem_writable(pdwItemCount, 4)) ||
        (ppItemData && !tt_mem_writable(ppItemData, sizeof(*ppItemData))))
        return ERROR_INVALID_PARAMETER;
    DWORD hdr_words[3];
    if (!tt_peek_copy(hdr_words, pHeader, MPR_INFO_HDR_MIN_)) return ERROR_INVALID_PARAMETER;
    const DWORD src_sz = hdr_words[1];
    const DWORD src_cnt = hdr_words[2];
    size_t toc_bytes = 0, min_hdr = 0;
    if (src_sz < MPR_INFO_HDR_MIN_ ||
        !tt::checked_mul((size_t)src_cnt, sizeof(RTR_TOC_ENTRY_), &toc_bytes) ||
        !tt::checked_add(MPR_INFO_HDR_MIN_, toc_bytes, &min_hdr) ||
        min_hdr > src_sz || !tt_mem_readable(pHeader, src_sz))
        return ERROR_INVALID_PARAMETER;
    std::vector<RTR_TOC_ENTRY_> toc;
    if (src_cnt > 0) {
        if (!tt::try_vec_grow(toc, src_cnt)) return ERROR_NOT_ENOUGH_MEMORY;
        toc.resize(src_cnt);
        if (!tt_peek_copy(toc.data(), (const BYTE *)pHeader + MPR_INFO_HDR_MIN_, toc_bytes))
            return ERROR_INVALID_PARAMETER;
    }
    for (DWORD i = 0; i < src_cnt; i++) {
        const RTR_TOC_ENTRY_ &e = toc[i];
        if (e.InfoType == dwInfoType) {
            if (pdwItemSize) *pdwItemSize = e.InfoSize;
            if (pdwItemCount) *pdwItemCount = e.Count;
            if (ppItemData) *ppItemData = (e.Offset && e.Offset < src_sz) ? ((BYTE *)pHeader + e.Offset) : nullptr;
            return ERROR_SUCCESS;
        }
    }
    return ERR_NOT_FOUND_;
}

static WINAPI DWORD tt_MprInfoBlockAdd(void *pHeader, DWORD dwInfoType, DWORD dwItemSize,
                                       DWORD dwItemCount, BYTE *lpItemData, void **ppNewHeader)
{
    if (!pHeader || !tt_mem_readable(pHeader, MPR_INFO_HDR_MIN_)) return ERROR_INVALID_PARAMETER;
    DWORD f = tt_MprInfoBlockFind(pHeader, dwInfoType, nullptr, nullptr, nullptr);
    if (f != ERR_NOT_FOUND_) return (f == ERROR_SUCCESS) ? ERROR_INVALID_PARAMETER : f;
    return mpr_info_rebuild((const RTR_INFO_BLOCK_HEADER_ *)pHeader, false, 0, true,
                            dwInfoType, dwItemSize, dwItemCount, lpItemData, ppNewHeader);
}

static WINAPI DWORD tt_MprInfoBlockRemove(void *pHeader, DWORD dwInfoType, void **ppNewHeader)
{
    if (!pHeader || !tt_mem_readable(pHeader, MPR_INFO_HDR_MIN_)) return ERROR_INVALID_PARAMETER;
    DWORD f = tt_MprInfoBlockFind(pHeader, dwInfoType, nullptr, nullptr, nullptr);
    if (f != ERROR_SUCCESS) return f;
    return mpr_info_rebuild((const RTR_INFO_BLOCK_HEADER_ *)pHeader, true, dwInfoType, false, 0, 0, 0, nullptr, ppNewHeader);
}

static WINAPI DWORD tt_MprInfoBlockSet(void *pHeader, DWORD dwInfoType, DWORD dwItemSize,
                                       DWORD dwItemCount, BYTE *lpItemData, void **ppNewHeader)
{
    if (!pHeader || !tt_mem_readable(pHeader, MPR_INFO_HDR_MIN_)) return ERROR_INVALID_PARAMETER;
    DWORD f = tt_MprInfoBlockFind(pHeader, dwInfoType, nullptr, nullptr, nullptr);
    if (f != ERROR_SUCCESS) return f;
    return mpr_info_rebuild((const RTR_INFO_BLOCK_HEADER_ *)pHeader, true, dwInfoType, true,
                            dwInfoType, dwItemSize, dwItemCount, lpItemData, ppNewHeader);
}

/* ---- Server Connect / Disconnect (Config, Admin, MIB, User, RasAdmin) ---- */
static DWORD mpr_connect_server(const WCHAR *server, HANDLE *phOut, bool is_admin, bool is_mib, bool is_user)
{
    if (!phOut || !tt_mem_writable(phOut, sizeof(*phOut))) return ERROR_INVALID_PARAMETER;
    *phOut = nullptr;
    std::u16string s;
    if (!read_wstr_u16(server, s)) return ERROR_INVALID_PARAMETER;
    if (!mpr_is_local_server(s)) return 53u /* ERROR_BAD_NETPATH */;
    HANDLE h = nullptr;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.servers)) return ERROR_NOT_ENOUGH_MEMORY;
        h = (HANDLE)(st.next_h++);
        MprServerRec rec;
        rec.server_name = std::move(s);
        rec.is_admin = is_admin;
        rec.is_mib = is_mib;
        rec.is_user = is_user;
        st.servers[h] = std::move(rec);
    }
    if (!tt_probe_poke_copy(phOut, &h, sizeof h)) {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        st.servers.erase(h);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static void mpr_disconnect_server(HANDLE h)
{
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    st.servers.erase(h);
}

static WINAPI DWORD tt_MprConfigServerConnect(const WCHAR *server, HANDLE *phMprConfig)
{ return mpr_connect_server(server, phMprConfig, false, false, false); }
static WINAPI void  tt_MprConfigServerDisconnect(HANDLE hMprConfig) { mpr_disconnect_server(hMprConfig); }

static WINAPI DWORD tt_MprAdminServerConnect(const WCHAR *server, HANDLE *phServer)
{ return mpr_connect_server(server, phServer, true, false, false); }
static WINAPI void  tt_MprAdminServerDisconnect(HANDLE hServer) { mpr_disconnect_server(hServer); }

static WINAPI DWORD tt_MprAdminMIBServerConnect(const WCHAR *server, HANDLE *phMib)
{ return mpr_connect_server(server, phMib, false, true, false); }
static WINAPI void  tt_MprAdminMIBServerDisconnect(HANDLE hMib) { mpr_disconnect_server(hMib); }

static WINAPI DWORD tt_MprAdminUserServerConnect(const WCHAR *server, BOOL fLocal, HANDLE *phUserSrv)
{ (void)fLocal; return mpr_connect_server(server, phUserSrv, false, false, true); }
static WINAPI void  tt_MprAdminUserServerDisconnect(HANDLE hUserSrv) { mpr_disconnect_server(hUserSrv); }

static WINAPI DWORD tt_RasAdminServerConnect(const WCHAR *server, HANDLE *phServer)
{ return mpr_connect_server(server, phServer, true, false, false); }
static WINAPI void  tt_RasAdminServerDisconnect(HANDLE hServer) { mpr_disconnect_server(hServer); }

/* ---- Server Info / Refresh / Backup / Restore / Install / Credentials ---- */
static WINAPI DWORD tt_MprConfigServerGetInfo(HANDLE hSrv, DWORD dwLevel, BYTE **ppBuf)
{
    if (!ppBuf || !tt_mem_writable(ppBuf, sizeof(*ppBuf))) return ERROR_INVALID_PARAMETER;
    *ppBuf = nullptr;
    if (dwLevel != 0u) return ERROR_INVALID_LEVEL;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        if (!st.servers.count(hSrv)) return ERROR_INVALID_HANDLE;
    }
    auto *info = (MPR_SERVER_0_ *)mpr_alloc_buf(sizeof(MPR_SERVER_0_));
    if (!info) return ERROR_NOT_ENOUGH_MEMORY;
    info->fLanOnlyMode = TRUE;
    info->dwUpTime = (DWORD)(monotonic_ms() / 1000u);
    *ppBuf = (BYTE *)info;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminServerGetInfo(HANDLE hSrv, DWORD dwLevel, BYTE **ppBuf)
{ return tt_MprConfigServerGetInfo(hSrv, dwLevel, ppBuf); }

static WINAPI DWORD tt_MprConfigServerRefresh(HANDLE hSrv)
{
    auto &st = mprapi_state(); tt::ScopedLock lk(st.mu);
    return st.servers.count(hSrv) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_MprConfigServerInstall(DWORD dwLevel, void *pBuf)
{
    (void)pBuf;
    return (dwLevel == 0u || dwLevel == 1u) ? ERROR_SUCCESS : ERROR_INVALID_LEVEL;
}
static WINAPI DWORD tt_MprConfigServerBackup(HANDLE hSrv, const WCHAR *path)
{
    std::u16string p;
    if (!path || !read_wstr_u16(path, p) || p.empty()) return ERROR_INVALID_PARAMETER;
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    return st.servers.count(hSrv) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_MprConfigServerRestore(HANDLE hSrv, const WCHAR *path)
{
    std::u16string p;
    if (!path || !read_wstr_u16(path, p) || p.empty()) return ERROR_INVALID_PARAMETER;
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    return st.servers.count(hSrv) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_MprAdminServerSetCredentials(HANDLE hSrv, DWORD dwLevel, BYTE *pBuf)
{
    if (dwLevel != 0u && dwLevel != 1u) return ERROR_INVALID_LEVEL;
    if (!pBuf || !tt_mem_readable(pBuf, sizeof(MPR_CREDENTIALSEX_0_))) return ERROR_INVALID_PARAMETER;
    MPR_CREDENTIALSEX_0_ snap{};
    if (!tt_peek_copy(&snap, pBuf, sizeof snap)) return ERROR_INVALID_PARAMETER;
    if (snap.dwSize > 0 && (!snap.lpbCredentialsInfo || !tt_mem_readable(snap.lpbCredentialsInfo, snap.dwSize)))
        return ERROR_INVALID_PARAMETER;
    std::vector<BYTE> v;
    tt_wipe_on_exit<std::vector<BYTE>> wipe_v{v};
    if (snap.dwSize > 0) {
        if (!tt::try_vec_grow(v, snap.dwSize)) return ERROR_NOT_ENOUGH_MEMORY;
        v.resize(snap.dwSize);
        if (!tt_peek_copy(v.data(), snap.lpbCredentialsInfo, snap.dwSize)) return ERROR_INVALID_PARAMETER;
    }
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.servers.find(hSrv);
    if (it == st.servers.end()) return ERROR_INVALID_HANDLE;
    tt_wipe(it->second.server_creds);
    it->second.server_creds = std::move(v);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminServerGetCredentials(HANDLE hSrv, DWORD dwLevel, BYTE **ppBuf)
{
    if (!ppBuf || !tt_mem_writable(ppBuf, sizeof(*ppBuf))) return ERROR_INVALID_PARAMETER;
    *ppBuf = nullptr;
    if (dwLevel != 0u && dwLevel != 1u) return ERROR_INVALID_LEVEL;
    std::vector<BYTE> v;
    tt_wipe_on_exit<std::vector<BYTE>> wipe_v{v};
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.servers.find(hSrv);
        if (it == st.servers.end()) return ERROR_INVALID_HANDLE;
        if (!it->second.server_creds.empty()) {
            if (!tt::try_vec_grow(v, it->second.server_creds.size())) return ERROR_NOT_ENOUGH_MEMORY;
            v.assign(it->second.server_creds.begin(), it->second.server_creds.end());
        }
    }
    size_t out_sz = 0;
    if (!tt::checked_add(sizeof(MPR_CREDENTIALSEX_0_), v.size(), &out_sz)) return ERROR_NOT_ENOUGH_MEMORY;
    auto *out = (MPR_CREDENTIALSEX_0_ *)mpr_alloc_buf(out_sz);
    if (!out) return ERROR_NOT_ENOUGH_MEMORY;
    out->dwSize = (DWORD)v.size();
    if (!v.empty()) {
        out->lpbCredentialsInfo = (BYTE *)(out + 1);
        memcpy(out->lpbCredentialsInfo, v.data(), v.size());
    }
    *ppBuf = (BYTE *)out;
    return ERROR_SUCCESS;
}

/* ---- Transports (Config & Admin) ---- */
static WINAPI DWORD tt_MprConfigTransportCreate(HANDLE hSrv, DWORD tid, const WCHAR *name,
                                                const BYTE *gInfo, DWORD gSz, const BYTE *cInfo, DWORD cSz,
                                                const WCHAR *dllPath, HANDLE *phTrans)
{
    if (!phTrans || !tt_mem_writable(phTrans, sizeof(*phTrans))) return ERROR_INVALID_PARAMETER;
    *phTrans = nullptr;
    std::u16string nm, dl;
    if (!read_wstr_u16(name, nm) || !read_wstr_u16(dllPath, dl))
        return ERROR_INVALID_PARAMETER;
    if ((gSz > 0 && (!gInfo || !tt_mem_readable(gInfo, gSz))) || (cSz > 0 && (!cInfo || !tt_mem_readable(cInfo, cSz))))
        return ERROR_INVALID_PARAMETER;
    MprTransportRec rec;
    rec.transport_id = tid;
    rec.name = std::move(nm);
    rec.dll_path = std::move(dl);
    if (gSz) {
        if (!tt::try_vec_grow(rec.global_info, gSz)) return ERROR_NOT_ENOUGH_MEMORY;
        rec.global_info.resize(gSz);
        if (!tt_peek_copy(rec.global_info.data(), gInfo, gSz)) return ERROR_INVALID_PARAMETER;
    }
    if (cSz) {
        if (!tt::try_vec_grow(rec.client_if_info, cSz)) return ERROR_NOT_ENOUGH_MEMORY;
        rec.client_if_info.resize(cSz);
        if (!tt_peek_copy(rec.client_if_info.data(), cInfo, cSz)) return ERROR_INVALID_PARAMETER;
    }
    HANDLE th = nullptr;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
        for (const auto &kv : sit->second.transports) if (kv.second.transport_id == tid) return ERR_ALREADY_EXISTS_;
        if (!tt::try_hash_insert_probe(sit->second.transports)) return ERROR_NOT_ENOUGH_MEMORY;
        th = (HANDLE)(st.next_h++);
        sit->second.transports[th] = std::move(rec);
    }
    if (!tt_probe_poke_copy(phTrans, &th, sizeof th)) {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit != st.servers.end()) sit->second.transports.erase(th);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminTransportCreate(HANDLE hSrv, DWORD tid, const WCHAR *name,
                                               const BYTE *gInfo, DWORD gSz, const BYTE *cInfo, DWORD cSz,
                                               const WCHAR *dllPath)
{
    HANDLE th = nullptr;
    return tt_MprConfigTransportCreate(hSrv, tid, name, gInfo, gSz, cInfo, cSz, dllPath, &th);
}
static WINAPI DWORD tt_MprConfigTransportDelete(HANDLE hSrv, HANDLE hTrans)
{
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto sit = st.servers.find(hSrv);
    if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
    return sit->second.transports.erase(hTrans) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}
template <class LockT>
static inline __attribute__((always_inline)) DWORD mpr_find_transport_handle(HANDLE hSrv, DWORD tid, HANDLE *phTrans)
{
    HANDLE found = nullptr;
    {
        auto &st = mprapi_state(); LockT lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
        for (const auto &kv : sit->second.transports) {
            if (kv.second.transport_id == tid) { found = kv.first; break; }
        }
    }
    if (!found) return 902u /* ERROR_UNKNOWN_PROTOCOL_ID */;
    *phTrans = found;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprConfigTransportGetHandle(HANDLE hSrv, DWORD tid, HANDLE *phTrans)
{
    if (!phTrans || !tt_mem_writable(phTrans, sizeof(*phTrans))) return ERROR_INVALID_PARAMETER;
    *phTrans = nullptr;
    return mpr_find_transport_handle<tt::ScopedLock>(hSrv, tid, phTrans);
}
static WINAPI DWORD tt_MprConfigTransportSetInfo(HANDLE hSrv, HANDLE hTrans, const BYTE *gInfo, DWORD gSz,
                                                 const BYTE *cInfo, DWORD cSz, const WCHAR *dllPath)
{
    std::u16string dl;
    if (dllPath && !read_wstr_u16(dllPath, dl))
        return ERROR_INVALID_PARAMETER;
    if ((gSz > 0 && (!gInfo || !tt_mem_readable(gInfo, gSz))) || (cSz > 0 && (!cInfo || !tt_mem_readable(cInfo, cSz))))
        return ERROR_INVALID_PARAMETER;
    std::vector<BYTE> gcopy, ccopy;
    if (gInfo && gSz > 0) {
        if (!tt::try_vec_grow(gcopy, gSz)) return ERROR_NOT_ENOUGH_MEMORY;
        gcopy.resize(gSz);
        if (!tt_peek_copy(gcopy.data(), gInfo, gSz)) return ERROR_INVALID_PARAMETER;
    }
    if (cInfo && cSz > 0) {
        if (!tt::try_vec_grow(ccopy, cSz)) return ERROR_NOT_ENOUGH_MEMORY;
        ccopy.resize(cSz);
        if (!tt_peek_copy(ccopy.data(), cInfo, cSz)) return ERROR_INVALID_PARAMETER;
    }
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto sit = st.servers.find(hSrv);
    if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
    auto tit = sit->second.transports.find(hTrans);
    if (tit == sit->second.transports.end()) return ERROR_INVALID_HANDLE;
    if (gInfo) tit->second.global_info = std::move(gcopy);
    if (cInfo) tit->second.client_if_info = std::move(ccopy);
    if (dllPath) tit->second.dll_path = std::move(dl);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminTransportSetInfo(HANDLE hSrv, DWORD tid, const BYTE *gInfo, DWORD gSz,
                                                const BYTE *cInfo, DWORD cSz)
{
    HANDLE th = nullptr;
    DWORD rc = mpr_find_transport_handle<tt::SysvScopedLock>(hSrv, tid, &th);
    if (rc != ERROR_SUCCESS) return rc;
    return tt_MprConfigTransportSetInfo(hSrv, th, gInfo, gSz, cInfo, cSz, nullptr);
}
static WINAPI DWORD tt_MprConfigTransportGetInfo(HANDLE hSrv, HANDLE hTrans, BYTE **ppG, DWORD *pGSz,
                                                 BYTE **ppC, DWORD *pCSz, WCHAR **ppDll)
{
    if ((ppG && !tt_mem_writable(ppG, sizeof(*ppG))) || (pGSz && !tt_mem_writable(pGSz, 4)) ||
        (ppC && !tt_mem_writable(ppC, sizeof(*ppC))) || (pCSz && !tt_mem_writable(pCSz, 4)) ||
        (ppDll && !tt_mem_writable(ppDll, sizeof(*ppDll))))
        return ERROR_INVALID_PARAMETER;
    std::vector<BYTE> g_info, c_info;
    std::u16string dll_path;
    DWORD g_sz = 0, c_sz = 0;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
        auto tit = sit->second.transports.find(hTrans);
        if (tit == sit->second.transports.end()) return ERROR_INVALID_HANDLE;
        g_sz = (DWORD)tit->second.global_info.size();
        c_sz = (DWORD)tit->second.client_if_info.size();
        if (ppG && g_sz) {
            if (!tt::try_vec_grow(g_info, g_sz)) return ERROR_NOT_ENOUGH_MEMORY;
            g_info.assign(tit->second.global_info.begin(), tit->second.global_info.end());
        }
        if (ppC && c_sz) {
            if (!tt::try_vec_grow(c_info, c_sz)) return ERROR_NOT_ENOUGH_MEMORY;
            c_info.assign(tit->second.client_if_info.begin(), tit->second.client_if_info.end());
        }
        if (ppDll && !tit->second.dll_path.empty()) {
            if (!tt::try_str_reserve(dll_path, tit->second.dll_path.size())) return ERROR_NOT_ENOUGH_MEMORY;
            dll_path.assign(tit->second.dll_path);
        }
    }
    if (pGSz) *pGSz = g_sz;
    if (ppG) {
        if (g_info.empty()) *ppG = nullptr;
        else {
            void *b = mpr_alloc_buf(g_info.size());
            if (!b) return ERROR_NOT_ENOUGH_MEMORY;
            memcpy(b, g_info.data(), g_info.size());
            *ppG = (BYTE *)b;
        }
    }
    if (pCSz) *pCSz = c_sz;
    if (ppC) {
        if (c_info.empty()) *ppC = nullptr;
        else {
            void *b = mpr_alloc_buf(c_info.size());
            if (!b) return ERROR_NOT_ENOUGH_MEMORY;
            memcpy(b, c_info.data(), c_info.size());
            *ppC = (BYTE *)b;
        }
    }
    if (ppDll) {
        auto *d = (WCHAR *)mpr_alloc_buf((dll_path.size() + 1) * sizeof(WCHAR));
        if (!d) return ERROR_NOT_ENOUGH_MEMORY;
        if (!dll_path.empty()) memcpy(d, dll_path.data(), dll_path.size() * sizeof(WCHAR));
        *ppDll = d;
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminTransportGetInfo(HANDLE hSrv, DWORD tid, BYTE **ppG, DWORD *pGSz,
                                                BYTE **ppC, DWORD *pCSz)
{
    HANDLE th = nullptr;
    DWORD rc = mpr_find_transport_handle<tt::SysvScopedLock>(hSrv, tid, &th);
    if (rc != ERROR_SUCCESS) return rc;
    return tt_MprConfigTransportGetInfo(hSrv, th, ppG, pGSz, ppC, pCSz, nullptr);
}
static WINAPI DWORD tt_MprConfigTransportEnum(HANDLE hSrv, DWORD dwLevel, BYTE **ppBuf, DWORD prefMax,
                                              DWORD *pRead, DWORD *pTotal, DWORD *pResume)
{
    (void)prefMax;
    if (dwLevel != 0u) return ERROR_INVALID_LEVEL;
    if (!ppBuf || !pRead || !pTotal || !tt_mem_writable(ppBuf, sizeof(*ppBuf)) ||
        !tt_mem_writable(pRead, 4) || !tt_mem_writable(pTotal, 4) ||
        (pResume && !tt_mem_writable(pResume, 4)))
        return ERROR_INVALID_PARAMETER;
    *ppBuf = nullptr; *pRead = 0; *pTotal = 0;
    struct TransSnap { HANDLE h; DWORD tid; WCHAR name[41]; };
    std::vector<TransSnap> snap;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
        if (!tt::try_vec_grow(snap, sit->second.transports.size())) return ERROR_NOT_ENOUGH_MEMORY;
        for (const auto &kv : sit->second.transports) {
            TransSnap e{};
            e.h = kv.first;
            e.tid = kv.second.transport_id;
            mpr_copy_wstr_fixed(e.name, 41, kv.second.name);
            snap.push_back(e);
        }
    }
    DWORD start = pResume ? *pResume : 0u;
    *pTotal = (DWORD)snap.size();
    if (start >= snap.size()) return ERR_NO_MORE_ITEMS_;
    size_t count = snap.size() - start;
    auto *arr = (MPR_TRANSPORT_0_ *)mpr_alloc_buf(count * sizeof(MPR_TRANSPORT_0_));
    if (!arr) return ERROR_NOT_ENOUGH_MEMORY;
    for (size_t i = 0; i < count; i++) {
        arr[i].dwTransportId = snap[start + i].tid;
        arr[i].hTransport = snap[start + i].h;
        memcpy(arr[i].wszTransportName, snap[start + i].name, sizeof(arr[i].wszTransportName));
    }
    *ppBuf = (BYTE *)arr;
    *pRead = (DWORD)count;
    if (pResume) *pResume = (DWORD)snap.size();
    return ERROR_SUCCESS;
}

/* ---- Interfaces & Interface Transports (Config & Admin) ---- */
static WINAPI DWORD tt_MprConfigInterfaceCreate(HANDLE hSrv, DWORD dwLevel, BYTE *pBuf, HANDLE *phIf)
{
    if (dwLevel > 3u) return ERROR_INVALID_LEVEL;
    if (!pBuf || !phIf || !tt_mem_readable(pBuf, sizeof(MPR_INTERFACE_0_)) || !tt_mem_writable(phIf, sizeof(*phIf)))
        return ERROR_INVALID_PARAMETER;
    *phIf = nullptr;
    const auto *in = (const MPR_INTERFACE_0_ *)pBuf;
    std::u16string nm;
    if (!read_wstr_u16(in->wszInterfaceName, nm, 257) || nm.empty()) return ERROR_INVALID_PARAMETER;
    BOOL en = in->fEnabled;
    DWORD if_ty = in->dwIfType;
    DWORD cstate = in->dwConnectionState;
    HANDLE ih = nullptr;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
        for (const auto &kv : sit->second.interfaces) if (kv.second.name == nm) return ERR_ALREADY_EXISTS_;
        if (!tt::try_hash_insert_probe(sit->second.interfaces)) return ERROR_NOT_ENOUGH_MEMORY;
        ih = (HANDLE)(st.next_h++);
        MprInterfaceRec rec;
        rec.name = std::move(nm);
        rec.enabled = en;
        rec.if_type = if_ty;
        rec.conn_state = cstate;
        sit->second.interfaces[ih] = std::move(rec);
    }
    if (!tt_probe_poke_copy(phIf, &ih, sizeof ih)) {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit != st.servers.end()) sit->second.interfaces.erase(ih);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminInterfaceCreate(HANDLE hSrv, DWORD dwLevel, BYTE *pBuf, HANDLE *phIf)
{ return tt_MprConfigInterfaceCreate(hSrv, dwLevel, pBuf, phIf); }

static WINAPI DWORD tt_MprConfigInterfaceDelete(HANDLE hSrv, HANDLE hIf)
{
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto sit = st.servers.find(hSrv);
    if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
    return sit->second.interfaces.erase(hIf) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_MprAdminInterfaceDelete(HANDLE hSrv, HANDLE hIf)
{ return tt_MprConfigInterfaceDelete(hSrv, hIf); }

static WINAPI DWORD tt_MprConfigInterfaceGetHandle(HANDLE hSrv, const WCHAR *ifName, HANDLE *phIf)
{
    if (!phIf || !tt_mem_writable(phIf, sizeof(*phIf))) return ERROR_INVALID_PARAMETER;
    *phIf = nullptr;
    std::u16string nm;
    if (!ifName || !read_wstr_u16(ifName, nm) || nm.empty()) return ERROR_INVALID_PARAMETER;
    HANDLE found = nullptr;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
        for (const auto &kv : sit->second.interfaces) {
            if (kv.second.name == nm) { found = kv.first; break; }
        }
    }
    if (!found) return 905u /* ERROR_NO_SUCH_INTERFACE */;
    *phIf = found;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminInterfaceGetHandle(HANDLE hSrv, const WCHAR *ifName, HANDLE *phIf, BOOL fClient)
{ (void)fClient; return tt_MprConfigInterfaceGetHandle(hSrv, ifName, phIf); }

static WINAPI DWORD tt_MprConfigInterfaceGetInfo(HANDLE hSrv, HANDLE hIf, DWORD dwLevel, BYTE **ppBuf, DWORD *pSz)
{
    if (dwLevel > 3u) return ERROR_INVALID_LEVEL;
    if (!ppBuf || !tt_mem_writable(ppBuf, sizeof(*ppBuf)) || (pSz && !tt_mem_writable(pSz, 4)))
        return ERROR_INVALID_PARAMETER;
    *ppBuf = nullptr;
    MprInterfaceRec rec;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
        auto iit = sit->second.interfaces.find(hIf);
        if (iit == sit->second.interfaces.end()) return ERROR_INVALID_HANDLE;
        rec = iit->second;
    }
    auto *out = (MPR_INTERFACE_0_ *)mpr_alloc_buf(sizeof(MPR_INTERFACE_0_));
    if (!out) return ERROR_NOT_ENOUGH_MEMORY;
    mpr_copy_wstr_fixed(out->wszInterfaceName, 257, rec.name);
    out->hInterface = hIf;
    out->fEnabled = rec.enabled;
    out->dwIfType = rec.if_type;
    out->dwConnectionState = rec.conn_state;
    *ppBuf = (BYTE *)out;
    if (pSz) *pSz = (DWORD)sizeof(MPR_INTERFACE_0_);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminInterfaceGetInfo(HANDLE hSrv, HANDLE hIf, DWORD dwLevel, BYTE **ppBuf)
{ return tt_MprConfigInterfaceGetInfo(hSrv, hIf, dwLevel, ppBuf, nullptr); }

static WINAPI DWORD tt_MprConfigInterfaceSetInfo(HANDLE hSrv, HANDLE hIf, DWORD dwLevel, BYTE *pBuf)
{
    if (dwLevel > 3u) return ERROR_INVALID_LEVEL;
    if (!pBuf || !tt_mem_readable(pBuf, sizeof(MPR_INTERFACE_0_))) return ERROR_INVALID_PARAMETER;
    const auto *in = (const MPR_INTERFACE_0_ *)pBuf;
    BOOL en = in->fEnabled;
    DWORD if_ty = in->dwIfType;
    auto &st = mprapi_state(); tt::ScopedLock lk(st.mu);
    auto sit = st.servers.find(hSrv);
    if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
    auto iit = sit->second.interfaces.find(hIf);
    if (iit == sit->second.interfaces.end()) return ERROR_INVALID_HANDLE;
    iit->second.enabled = en;
    iit->second.if_type = if_ty;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminInterfaceSetInfo(HANDLE hSrv, HANDLE hIf, DWORD dwLevel, BYTE *pBuf)
{ return tt_MprConfigInterfaceSetInfo(hSrv, hIf, dwLevel, pBuf); }

static WINAPI DWORD tt_MprConfigInterfaceEnum(HANDLE hSrv, DWORD dwLevel, BYTE **ppBuf, DWORD prefMax,
                                              DWORD *pRead, DWORD *pTotal, DWORD *pResume)
{
    (void)prefMax;
    if (dwLevel > 1u) return ERROR_INVALID_LEVEL;
    if (!ppBuf || !pRead || !pTotal || !tt_mem_writable(ppBuf, sizeof(*ppBuf)) ||
        !tt_mem_writable(pRead, 4) || !tt_mem_writable(pTotal, 4) ||
        (pResume && !tt_mem_writable(pResume, 4)))
        return ERROR_INVALID_PARAMETER;
    *ppBuf = nullptr; *pRead = 0; *pTotal = 0;
    struct IfSnap { HANDLE h; WCHAR name[257]; BOOL enabled; DWORD if_type; DWORD conn_state; };
    std::vector<IfSnap> snap;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
        if (!tt::try_vec_grow(snap, sit->second.interfaces.size())) return ERROR_NOT_ENOUGH_MEMORY;
        for (const auto &kv : sit->second.interfaces) {
            IfSnap e{};
            e.h = kv.first;
            mpr_copy_wstr_fixed(e.name, 257, kv.second.name);
            e.enabled = kv.second.enabled;
            e.if_type = kv.second.if_type;
            e.conn_state = kv.second.conn_state;
            snap.push_back(e);
        }
    }
    DWORD start = pResume ? *pResume : 0u;
    *pTotal = (DWORD)snap.size();
    if (start >= snap.size()) return ERR_NO_MORE_ITEMS_;
    size_t count = snap.size() - start;
    auto *arr = (MPR_INTERFACE_0_ *)mpr_alloc_buf(count * sizeof(MPR_INTERFACE_0_));
    if (!arr) return ERROR_NOT_ENOUGH_MEMORY;
    for (size_t i = 0; i < count; i++) {
        memcpy(arr[i].wszInterfaceName, snap[start + i].name, sizeof(arr[i].wszInterfaceName));
        arr[i].hInterface = snap[start + i].h;
        arr[i].fEnabled = snap[start + i].enabled;
        arr[i].dwIfType = snap[start + i].if_type;
        arr[i].dwConnectionState = snap[start + i].conn_state;
    }
    *ppBuf = (BYTE *)arr;
    *pRead = (DWORD)count;
    if (pResume) *pResume = (DWORD)snap.size();
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminInterfaceEnum(HANDLE hSrv, DWORD dwLevel, BYTE **ppBuf, DWORD prefMax,
                                             DWORD *pRead, DWORD *pTotal, DWORD *pResume)
{ return tt_MprConfigInterfaceEnum(hSrv, dwLevel, ppBuf, prefMax, pRead, pTotal, pResume); }

static WINAPI DWORD tt_MprConfigInterfaceTransportAdd(HANDLE hSrv, HANDLE hIf, DWORD tid, const WCHAR *name,
                                                      const BYTE *info, DWORD infoSz, HANDLE *phIfTrans)
{
    if (!phIfTrans || !tt_mem_writable(phIfTrans, sizeof(*phIfTrans))) return ERROR_INVALID_PARAMETER;
    *phIfTrans = nullptr;
    std::u16string nm;
    if (!read_wstr_u16(name, nm) || (infoSz > 0 && (!info || !tt_mem_readable(info, infoSz))))
        return ERROR_INVALID_PARAMETER;
    MprIfTransportRec rec;
    rec.transport_id = tid;
    rec.name = std::move(nm);
    if (infoSz) {
        if (!tt::try_vec_grow(rec.info, infoSz)) return ERROR_NOT_ENOUGH_MEMORY;
        rec.info.resize(infoSz);
        if (!tt_peek_copy(rec.info.data(), info, infoSz)) return ERROR_INVALID_PARAMETER;
    }
    HANDLE th = nullptr;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
        auto iit = sit->second.interfaces.find(hIf);
        if (iit == sit->second.interfaces.end()) return ERROR_INVALID_HANDLE;
        for (const auto &kv : iit->second.transports) if (kv.second.transport_id == tid) return ERR_ALREADY_EXISTS_;
        if (!tt::try_hash_insert_probe(iit->second.transports)) return ERROR_NOT_ENOUGH_MEMORY;
        th = (HANDLE)(st.next_h++);
        iit->second.transports[th] = std::move(rec);
    }
    if (!tt_probe_poke_copy(phIfTrans, &th, sizeof th)) {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit != st.servers.end()) {
            auto iit = sit->second.interfaces.find(hIf);
            if (iit != sit->second.interfaces.end()) iit->second.transports.erase(th);
        }
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminInterfaceTransportAdd(HANDLE hSrv, HANDLE hIf, DWORD tid, const BYTE *info, DWORD infoSz)
{
    HANDLE th = nullptr;
    static const WCHAR kIpName[] = { 'I', 'P', 0 };
    return tt_MprConfigInterfaceTransportAdd(hSrv, hIf, tid, kIpName, info, infoSz, &th);
}
static WINAPI DWORD tt_MprConfigInterfaceTransportRemove(HANDLE hSrv, HANDLE hIf, HANDLE hIfTrans)
{
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto sit = st.servers.find(hSrv);
    if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
    auto iit = sit->second.interfaces.find(hIf);
    if (iit == sit->second.interfaces.end()) return ERROR_INVALID_HANDLE;
    return iit->second.transports.erase(hIfTrans) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_MprAdminInterfaceTransportRemove(HANDLE hSrv, HANDLE hIf, DWORD tid)
{
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto sit = st.servers.find(hSrv);
    if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
    auto iit = sit->second.interfaces.find(hIf);
    if (iit == sit->second.interfaces.end()) return ERROR_INVALID_HANDLE;
    for (auto it = iit->second.transports.begin(); it != iit->second.transports.end(); ++it) {
        if (it->second.transport_id == tid) { iit->second.transports.erase(it); return ERROR_SUCCESS; }
    }
    return ERR_NOT_FOUND_;
}
template <class LockT>
static inline __attribute__((always_inline)) DWORD mpr_find_if_transport_handle(HANDLE hSrv, HANDLE hIf, DWORD tid, HANDLE *phIfTrans)
{
    HANDLE found = nullptr;
    {
        auto &st = mprapi_state(); LockT lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
        auto iit = sit->second.interfaces.find(hIf);
        if (iit == sit->second.interfaces.end()) return ERROR_INVALID_HANDLE;
        for (const auto &kv : iit->second.transports) {
            if (kv.second.transport_id == tid) { found = kv.first; break; }
        }
    }
    if (!found) return ERR_NOT_FOUND_;
    *phIfTrans = found;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprConfigInterfaceTransportGetHandle(HANDLE hSrv, HANDLE hIf, DWORD tid, HANDLE *phIfTrans)
{
    if (!phIfTrans || !tt_mem_writable(phIfTrans, sizeof(*phIfTrans))) return ERROR_INVALID_PARAMETER;
    *phIfTrans = nullptr;
    return mpr_find_if_transport_handle<tt::ScopedLock>(hSrv, hIf, tid, phIfTrans);
}
static WINAPI DWORD tt_MprConfigInterfaceTransportGetInfo(HANDLE hSrv, HANDLE hIf, HANDLE hIfTrans, BYTE **ppInfo, DWORD *pSz)
{
    if ((ppInfo && !tt_mem_writable(ppInfo, sizeof(*ppInfo))) || (pSz && !tt_mem_writable(pSz, 4)))
        return ERROR_INVALID_PARAMETER;
    std::vector<BYTE> data;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
        auto iit = sit->second.interfaces.find(hIf);
        if (iit == sit->second.interfaces.end()) return ERROR_INVALID_HANDLE;
        auto tit = iit->second.transports.find(hIfTrans);
        if (tit == iit->second.transports.end()) return ERROR_INVALID_HANDLE;
        if (!tit->second.info.empty()) {
            if (!tt::try_vec_grow(data, tit->second.info.size())) return ERROR_NOT_ENOUGH_MEMORY;
            data.assign(tit->second.info.begin(), tit->second.info.end());
        }
    }
    if (pSz) *pSz = (DWORD)data.size();
    if (ppInfo) {
        if (data.empty()) *ppInfo = nullptr;
        else {
            void *b = mpr_alloc_buf(data.size());
            if (!b) return ERROR_NOT_ENOUGH_MEMORY;
            memcpy(b, data.data(), data.size());
            *ppInfo = (BYTE *)b;
        }
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminInterfaceTransportGetInfo(HANDLE hSrv, HANDLE hIf, DWORD tid, BYTE **ppInfo, DWORD *pSz)
{
    HANDLE th = nullptr;
    DWORD rc = mpr_find_if_transport_handle<tt::SysvScopedLock>(hSrv, hIf, tid, &th);
    if (rc != ERROR_SUCCESS) return rc;
    return tt_MprConfigInterfaceTransportGetInfo(hSrv, hIf, th, ppInfo, pSz);
}
static WINAPI DWORD tt_MprConfigInterfaceTransportSetInfo(HANDLE hSrv, HANDLE hIf, HANDLE hIfTrans, const BYTE *info, DWORD sz)
{
    if (sz > 0 && (!info || !tt_mem_readable(info, sz))) return ERROR_INVALID_PARAMETER;
    std::vector<BYTE> data;
    if (sz) {
        if (!tt::try_vec_grow(data, sz)) return ERROR_NOT_ENOUGH_MEMORY;
        data.resize(sz);
        if (!tt_peek_copy(data.data(), info, sz)) return ERROR_INVALID_PARAMETER;
    }
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto sit = st.servers.find(hSrv);
    if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
    auto iit = sit->second.interfaces.find(hIf);
    if (iit == sit->second.interfaces.end()) return ERROR_INVALID_HANDLE;
    auto tit = iit->second.transports.find(hIfTrans);
    if (tit == iit->second.transports.end()) return ERROR_INVALID_HANDLE;
    tit->second.info = std::move(data);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminInterfaceTransportSetInfo(HANDLE hSrv, HANDLE hIf, DWORD tid, const BYTE *info, DWORD sz)
{
    HANDLE th = nullptr;
    DWORD rc = mpr_find_if_transport_handle<tt::SysvScopedLock>(hSrv, hIf, tid, &th);
    if (rc != ERROR_SUCCESS) return rc;
    return tt_MprConfigInterfaceTransportSetInfo(hSrv, hIf, th, info, sz);
}
static WINAPI DWORD tt_MprConfigInterfaceTransportEnum(HANDLE hSrv, HANDLE hIf, DWORD dwLevel, BYTE **ppBuf,
                                                       DWORD prefMax, DWORD *pRead, DWORD *pTotal, DWORD *pResume)
{
    (void)prefMax;
    if (dwLevel != 0u) return ERROR_INVALID_LEVEL;
    if (!ppBuf || !pRead || !pTotal || !tt_mem_writable(ppBuf, sizeof(*ppBuf)) ||
        !tt_mem_writable(pRead, 4) || !tt_mem_writable(pTotal, 4) ||
        (pResume && !tt_mem_writable(pResume, 4)))
        return ERROR_INVALID_PARAMETER;
    *ppBuf = nullptr; *pRead = 0; *pTotal = 0;
    struct IfTransSnap { HANDLE h; DWORD tid; WCHAR name[41]; };
    std::vector<IfTransSnap> snap;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
        auto iit = sit->second.interfaces.find(hIf);
        if (iit == sit->second.interfaces.end()) return ERROR_INVALID_HANDLE;
        if (!tt::try_vec_grow(snap, iit->second.transports.size())) return ERROR_NOT_ENOUGH_MEMORY;
        for (const auto &kv : iit->second.transports) {
            IfTransSnap e{};
            e.h = kv.first;
            e.tid = kv.second.transport_id;
            mpr_copy_wstr_fixed(e.name, 41, kv.second.name);
            snap.push_back(e);
        }
    }
    DWORD start = pResume ? *pResume : 0u;
    *pTotal = (DWORD)snap.size();
    if (start >= snap.size()) return snap.empty() ? ERROR_SUCCESS : ERR_NO_MORE_ITEMS_;
    size_t count = snap.size() - start;
    auto *arr = (MPR_IFTRANSPORT_0_ *)mpr_alloc_buf(count * sizeof(MPR_IFTRANSPORT_0_));
    if (!arr) return ERROR_NOT_ENOUGH_MEMORY;
    for (size_t i = 0; i < count; i++) {
        arr[i].dwTransportId = snap[start + i].tid;
        arr[i].hIfTransport = snap[start + i].h;
        memcpy(arr[i].wszIfTransportName, snap[start + i].name, sizeof(arr[i].wszIfTransportName));
    }
    *ppBuf = (BYTE *)arr;
    *pRead = (DWORD)count;
    if (pResume) *pResume = (DWORD)snap.size();
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_MprAdminInterfaceConnect(HANDLE hSrv, HANDLE hIf, HANDLE hEv, BOOL fBlock)
{
    (void)hEv; (void)fBlock;
    auto &st = mprapi_state(); tt::ScopedLock lk(st.mu);
    auto sit = st.servers.find(hSrv);
    if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
    auto iit = sit->second.interfaces.find(hIf);
    if (iit == sit->second.interfaces.end()) return ERROR_INVALID_HANDLE;
    iit->second.conn_state = 3; /* ROUTER_IF_STATE_CONNECTED */
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminInterfaceDisconnect(HANDLE hSrv, HANDLE hIf)
{
    auto &st = mprapi_state(); tt::ScopedLock lk(st.mu);
    auto sit = st.servers.find(hSrv);
    if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
    auto iit = sit->second.interfaces.find(hIf);
    if (iit == sit->second.interfaces.end()) return ERROR_INVALID_HANDLE;
    iit->second.conn_state = 1; /* ROUTER_IF_STATE_DISCONNECTED */
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminInterfaceDeviceSetInfo(HANDLE hSrv, HANDLE hIf, DWORD idx, DWORD dwLevel, BYTE *pBuf)
{
    if (dwLevel > 1u) return ERROR_INVALID_LEVEL;
    size_t sz = (dwLevel == 0u) ? 290u : 560u;
    if (!pBuf) return ERROR_INVALID_PARAMETER;
    std::vector<BYTE> v;
    if (!tt::try_vec_grow(v, sz)) return ERROR_NOT_ENOUGH_MEMORY;
    v.resize(sz);
    if (!tt_peek_copy(v.data(), pBuf, sz)) return ERROR_INVALID_PARAMETER;
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto sit = st.servers.find(hSrv);
    if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
    auto iit = sit->second.interfaces.find(hIf);
    if (iit == sit->second.interfaces.end()) return ERROR_INVALID_HANDLE;
    if (iit->second.device_infos.find(idx) == iit->second.device_infos.end() &&
        !tt::try_hash_insert_probe(iit->second.device_infos))
        return ERROR_NOT_ENOUGH_MEMORY;
    iit->second.device_infos[idx] = std::move(v);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminInterfaceDeviceGetInfo(HANDLE hSrv, HANDLE hIf, DWORD idx, DWORD dwLevel, BYTE **ppBuf)
{
    if (dwLevel > 1u) return ERROR_INVALID_LEVEL;
    if (!ppBuf || !tt_mem_writable(ppBuf, sizeof(*ppBuf))) return ERROR_INVALID_PARAMETER;
    *ppBuf = nullptr;
    std::vector<BYTE> v;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
        auto iit = sit->second.interfaces.find(hIf);
        if (iit == sit->second.interfaces.end()) return ERROR_INVALID_HANDLE;
        auto dit = iit->second.device_infos.find(idx);
        if (dit == iit->second.device_infos.end()) return ERR_NOT_FOUND_;
        if (!dit->second.empty()) {
            if (!tt::try_vec_grow(v, dit->second.size())) return ERROR_NOT_ENOUGH_MEMORY;
            v.assign(dit->second.begin(), dit->second.end());
        }
    }
    void *b = mpr_alloc_buf(v.size());
    if (!b) return ERROR_NOT_ENOUGH_MEMORY;
    memcpy(b, v.data(), v.size());
    *ppBuf = (BYTE *)b;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminInterfaceSetCredentials(const WCHAR *server, const WCHAR *ifName,
                                                       const WCHAR *user, const WCHAR *dom, const WCHAR *pwd)
{
    std::u16string s, nm, u, d, p;
    tt_wipe_on_exit<std::u16string> wipe_p{p};
    if (!read_wstr_u16(server, s) || !ifName || !read_wstr_u16(ifName, nm) || nm.empty() ||
        !read_wstr_u16(user, u) || !read_wstr_u16(dom, d) || !read_wstr_u16(pwd, p))
        return ERROR_INVALID_PARAMETER;
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    for (auto &skv : st.servers) {
        for (auto &ikv : skv.second.interfaces) {
            if (ikv.second.name == nm) {
                ikv.second.cred_user = std::move(u);
                ikv.second.cred_domain = std::move(d);
                tt_wipe(ikv.second.cred_pass);
                ikv.second.cred_pass = std::move(p);
                return ERROR_SUCCESS;
            }
        }
    }
    return ERR_NOT_FOUND_;
}
static WINAPI DWORD tt_MprAdminInterfaceGetCredentials(const WCHAR *server, const WCHAR *ifName,
                                                       WCHAR *user, WCHAR *dom, WCHAR *pwd)
{
    std::u16string s, nm;
    if (!read_wstr_u16(server, s) || !ifName || !read_wstr_u16(ifName, nm) || nm.empty())
        return ERROR_INVALID_PARAMETER;
    std::u16string u, d, p;
    tt_wipe_on_exit<std::u16string> wipe_p{p};
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        bool found = false;
        for (const auto &skv : st.servers) {
            for (const auto &ikv : skv.second.interfaces) {
                if (ikv.second.name == nm) {
                    if ((!ikv.second.cred_user.empty() && !tt::try_str_reserve(u, ikv.second.cred_user.size())) ||
                        (!ikv.second.cred_domain.empty() && !tt::try_str_reserve(d, ikv.second.cred_domain.size())) ||
                        (!ikv.second.cred_pass.empty() && !tt::try_str_reserve(p, ikv.second.cred_pass.size())))
                        return ERROR_NOT_ENOUGH_MEMORY;
                    u.assign(ikv.second.cred_user); d.assign(ikv.second.cred_domain); p.assign(ikv.second.cred_pass);
                    found = true; break;
                }
            }
            if (found) break;
        }
        if (!found) return ERR_NOT_FOUND_;
    }
    if (user && tt_mem_writable(user, (u.size() + 1) * sizeof(WCHAR))) mpr_copy_wstr_fixed(user, u.size() + 1, u);
    if (dom && tt_mem_writable(dom, (d.size() + 1) * sizeof(WCHAR))) mpr_copy_wstr_fixed(dom, d.size() + 1, d);
    if (pwd && tt_mem_writable(pwd, (p.size() + 1) * sizeof(WCHAR))) mpr_copy_wstr_fixed(pwd, p.size() + 1, p);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminInterfaceSetCredentialsEx(HANDLE hSrv, HANDLE hIf, DWORD dwLevel, BYTE *pBuf)
{
    if (dwLevel > 1u) return ERROR_INVALID_LEVEL;
    if (!pBuf || !tt_mem_readable(pBuf, sizeof(MPR_CREDENTIALSEX_0_))) return ERROR_INVALID_PARAMETER;
    MPR_CREDENTIALSEX_0_ snap{};
    if (!tt_peek_copy(&snap, pBuf, sizeof snap)) return ERROR_INVALID_PARAMETER;
    if (snap.dwSize > 0 && (!snap.lpbCredentialsInfo || !tt_mem_readable(snap.lpbCredentialsInfo, snap.dwSize)))
        return ERROR_INVALID_PARAMETER;
    std::vector<BYTE> v;
    tt_wipe_on_exit<std::vector<BYTE>> wipe_v{v};
    if (snap.dwSize > 0) {
        if (!tt::try_vec_grow(v, snap.dwSize)) return ERROR_NOT_ENOUGH_MEMORY;
        v.resize(snap.dwSize);
        if (!tt_peek_copy(v.data(), snap.lpbCredentialsInfo, snap.dwSize)) return ERROR_INVALID_PARAMETER;
    }
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto sit = st.servers.find(hSrv);
    if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
    auto iit = sit->second.interfaces.find(hIf);
    if (iit == sit->second.interfaces.end()) return ERROR_INVALID_HANDLE;
    tt_wipe(iit->second.cred_ex);
    iit->second.cred_ex = std::move(v);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminInterfaceGetCredentialsEx(HANDLE hSrv, HANDLE hIf, DWORD dwLevel, BYTE **ppBuf)
{
    if (dwLevel > 1u) return ERROR_INVALID_LEVEL;
    if (!ppBuf || !tt_mem_writable(ppBuf, sizeof(*ppBuf))) return ERROR_INVALID_PARAMETER;
    *ppBuf = nullptr;
    std::vector<BYTE> v;
    tt_wipe_on_exit<std::vector<BYTE>> wipe_v{v};
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
        auto iit = sit->second.interfaces.find(hIf);
        if (iit == sit->second.interfaces.end()) return ERROR_INVALID_HANDLE;
        if (!iit->second.cred_ex.empty()) {
            if (!tt::try_vec_grow(v, iit->second.cred_ex.size())) return ERROR_NOT_ENOUGH_MEMORY;
            v.assign(iit->second.cred_ex.begin(), iit->second.cred_ex.end());
        }
    }
    size_t out_sz = 0;
    if (!tt::checked_add(sizeof(MPR_CREDENTIALSEX_0_), v.size(), &out_sz)) return ERROR_NOT_ENOUGH_MEMORY;
    auto *out = (MPR_CREDENTIALSEX_0_ *)mpr_alloc_buf(out_sz);
    if (!out) return ERROR_NOT_ENOUGH_MEMORY;
    out->dwSize = (DWORD)v.size();
    if (!v.empty()) { out->lpbCredentialsInfo = (BYTE *)(out + 1); memcpy(out->lpbCredentialsInfo, v.data(), v.size()); }
    *ppBuf = (BYTE *)out;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminInterfaceUpdateRoutes(HANDLE hSrv, HANDLE hIf, DWORD tid, HANDLE hEv)
{
    (void)tid; (void)hEv;
    auto &st = mprapi_state(); tt::ScopedLock lk(st.mu);
    auto sit = st.servers.find(hSrv);
    if (sit == st.servers.end() || !sit->second.interfaces.count(hIf)) return ERROR_INVALID_HANDLE;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminInterfaceQueryUpdateResult(HANDLE hSrv, HANDLE hIf, DWORD tid, DWORD *pRes)
{
    (void)tid;
    if (!pRes || !tt_mem_writable(pRes, 4)) return ERROR_INVALID_PARAMETER;
    {
        auto &st = mprapi_state(); tt::ScopedLock lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit == st.servers.end() || !sit->second.interfaces.count(hIf)) return ERROR_INVALID_HANDLE;
    }
    *pRes = ERROR_SUCCESS;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminInterfaceUpdatePhonebookInfo(HANDLE hSrv, HANDLE hIf)
{
    auto &st = mprapi_state(); tt::ScopedLock lk(st.mu);
    auto sit = st.servers.find(hSrv);
    if (sit == st.servers.end() || !sit->second.interfaces.count(hIf)) return ERROR_INVALID_HANDLE;
    return ERROR_SUCCESS;
}

/* ---- Friendly Name / GUID mapping & IP-in-IP ---- */
static WINAPI DWORD tt_MprSetupIpInIpInterfaceFriendlyNameCreate(const WCHAR *mach, const MPR_IPINIP_INTERFACE_0_ *info)
{
    std::u16string m, fn;
    if (!read_wstr_u16(mach, m) || !info || !tt_mem_readable(info, sizeof(*info)))
        return ERROR_INVALID_PARAMETER;
    MPR_IPINIP_INTERFACE_0_ copy{};
    if (!tt_peek_copy(&copy, info, sizeof(copy))) return ERROR_INVALID_PARAMETER;
    if (!read_wstr_u16(copy.wszFriendlyName, fn, 257) || fn.empty())
        return ERROR_INVALID_PARAMETER;
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    for (auto &e : st.ipinip_names) {
        if (memcmp(e.Guid, copy.Guid, 16) == 0) { e = copy; return ERROR_SUCCESS; }
    }
    if (!tt::try_vec_grow(st.ipinip_names, st.ipinip_names.size() + 1u)) return ERROR_NOT_ENOUGH_MEMORY;
    st.ipinip_names.push_back(copy);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprSetupIpInIpInterfaceFriendlyNameDelete(const WCHAR *mach, const BYTE *guid)
{
    std::u16string m;
    if (!read_wstr_u16(mach, m) || !guid || !tt_mem_readable(guid, 16)) return ERROR_INVALID_PARAMETER;
    BYTE g[16];
    if (!tt_peek_copy(g, guid, sizeof(g))) return ERROR_INVALID_PARAMETER;
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto old_sz = st.ipinip_names.size();
    st.ipinip_names.erase(std::remove_if(st.ipinip_names.begin(), st.ipinip_names.end(),
        [&](const MPR_IPINIP_INTERFACE_0_ &e) { return memcmp(e.Guid, g, 16) == 0; }), st.ipinip_names.end());
    return st.ipinip_names.size() < old_sz ? ERROR_SUCCESS : ERR_NOT_FOUND_;
}
static WINAPI DWORD tt_MprSetupIpInIpInterfaceFriendlyNameEnum(const WCHAR *mach, BYTE **ppBuf, DWORD *pRead)
{
    std::u16string m;
    if (!read_wstr_u16(mach, m) || !ppBuf || !pRead ||
        !tt_mem_writable(ppBuf, sizeof(*ppBuf)) || !tt_mem_writable(pRead, 4))
        return ERROR_INVALID_PARAMETER;
    *ppBuf = nullptr; *pRead = 0;
    std::vector<MPR_IPINIP_INTERFACE_0_> snap;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        if (!st.ipinip_names.empty()) {
            if (!tt::try_vec_grow(snap, st.ipinip_names.size())) return ERROR_NOT_ENOUGH_MEMORY;
            snap.assign(st.ipinip_names.begin(), st.ipinip_names.end());
        }
    }
    if (snap.empty()) return ERROR_SUCCESS;
    auto *arr = (MPR_IPINIP_INTERFACE_0_ *)mpr_alloc_buf(snap.size() * sizeof(MPR_IPINIP_INTERFACE_0_));
    if (!arr) return ERROR_NOT_ENOUGH_MEMORY;
    memcpy(arr, snap.data(), snap.size() * sizeof(MPR_IPINIP_INTERFACE_0_));
    *ppBuf = (BYTE *)arr;
    *pRead = (DWORD)snap.size();
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprConfigGetFriendlyName(HANDLE hSrv, const WCHAR *guidName, WCHAR *buf, DWORD cbBuf)
{
    std::u16string gn;
    if (!guidName || !read_wstr_u16(guidName, gn) || gn.empty()) return ERROR_INVALID_PARAMETER;
    std::u16string found;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
        auto it = sit->second.guid_to_friendly.find(gn);
        if (it != sit->second.guid_to_friendly.end()) found = it->second;
        else {
            for (const auto &ikv : sit->second.interfaces) {
                if (ikv.second.name == gn) { found = ikv.second.name; break; }
            }
        }
        if (found.empty()) return ERR_NOT_FOUND_;
    }
    size_t need = (found.size() + 1) * sizeof(WCHAR);
    if (!buf || cbBuf < need) return ERR_INSUFFICIENT_BUFFER_;
    if (!tt_mem_writable(buf, need)) return ERROR_INVALID_PARAMETER;
    memcpy(buf, found.data(), found.size() * sizeof(WCHAR));
    buf[found.size()] = 0;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprConfigGetGuidName(HANDLE hSrv, const WCHAR *friendly, WCHAR *buf, DWORD cbBuf)
{
    std::u16string fn;
    if (!friendly || !read_wstr_u16(friendly, fn) || fn.empty()) return ERROR_INVALID_PARAMETER;
    std::u16string found;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto sit = st.servers.find(hSrv);
        if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
        auto it = sit->second.friendly_to_guid.find(fn);
        if (it != sit->second.friendly_to_guid.end()) found = it->second;
        else {
            for (const auto &ikv : sit->second.interfaces) {
                if (ikv.second.name == fn) { found = ikv.second.name; break; }
            }
        }
        if (found.empty()) return ERR_NOT_FOUND_;
    }
    size_t need = (found.size() + 1) * sizeof(WCHAR);
    if (!buf || cbBuf < need) return ERR_INSUFFICIENT_BUFFER_;
    if (!tt_mem_writable(buf, need)) return ERROR_INVALID_PARAMETER;
    memcpy(buf, found.data(), found.size() * sizeof(WCHAR));
    buf[found.size()] = 0;
    return ERROR_SUCCESS;
}

/* ---- Connections, Ports, Devices, Notifications (Admin & RasAdmin) ---- */
static WINAPI DWORD tt_MprAdminConnectionEnum(HANDLE hSrv, DWORD dwLevel, BYTE **ppBuf, DWORD prefMax,
                                              DWORD *pRead, DWORD *pTotal, DWORD *pResume)
{
    (void)prefMax;
    if (dwLevel > 3u) return ERROR_INVALID_LEVEL;
    if (!ppBuf || !pRead || !pTotal || !tt_mem_writable(ppBuf, sizeof(*ppBuf)) ||
        !tt_mem_writable(pRead, 4) || !tt_mem_writable(pTotal, 4) ||
        (pResume && !tt_mem_writable(pResume, 4)))
        return ERROR_INVALID_PARAMETER;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        if (!st.servers.count(hSrv)) return ERROR_INVALID_HANDLE;
    }
    *ppBuf = nullptr; *pRead = 0; *pTotal = 0;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_RasAdminConnectionEnum(HANDLE hSrv, DWORD dwLevel, BYTE **ppBuf, DWORD prefMax,
                                              DWORD *pRead, DWORD *pTotal, DWORD *pResume)
{ return tt_MprAdminConnectionEnum(hSrv, dwLevel, ppBuf, prefMax, pRead, pTotal, pResume); }

static WINAPI DWORD tt_MprAdminConnectionGetInfo(HANDLE hSrv, DWORD dwLevel, HANDLE hConn, BYTE **ppBuf)
{
    if (dwLevel > 3u) return ERROR_INVALID_LEVEL;
    if (!ppBuf || !tt_mem_writable(ppBuf, sizeof(*ppBuf))) return ERROR_INVALID_PARAMETER;
    *ppBuf = nullptr;
    auto &st = mprapi_state(); tt::ScopedLock lk(st.mu);
    if (!st.servers.count(hSrv) || !hConn) return ERROR_INVALID_HANDLE;
    return ERR_NOT_FOUND_;
}
static WINAPI DWORD tt_RasAdminConnectionGetInfo(HANDLE hSrv, DWORD dwLevel, HANDLE hConn, BYTE **ppBuf)
{ return tt_MprAdminConnectionGetInfo(hSrv, dwLevel, hConn, ppBuf); }

static WINAPI DWORD tt_MprAdminConnectionClearStats(HANDLE hSrv, HANDLE hConn)
{
    auto &st = mprapi_state(); tt::ScopedLock lk(st.mu);
    if (!st.servers.count(hSrv) || !hConn) return ERROR_INVALID_HANDLE;
    return ERR_NOT_FOUND_;
}
static WINAPI DWORD tt_RasAdminConnectionClearStats(HANDLE hSrv, HANDLE hConn)
{ return tt_MprAdminConnectionClearStats(hSrv, hConn); }

static WINAPI DWORD tt_MprAdminRegisterConnectionNotification(HANDLE hSrv, HANDLE hEv)
{
    if (!hEv) return ERROR_INVALID_PARAMETER;
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto sit = st.servers.find(hSrv);
    if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
    if (sit->second.conn_notify_events.find(hEv) == sit->second.conn_notify_events.end()) {
        if (!tt::try_hash_insert_probe(sit->second.conn_notify_events)) return ERROR_NOT_ENOUGH_MEMORY;
        sit->second.conn_notify_events.insert(hEv);
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminDeregisterConnectionNotification(HANDLE hSrv, HANDLE hEv)
{
    if (!hEv) return ERROR_INVALID_PARAMETER;
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto sit = st.servers.find(hSrv);
    if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
    return sit->second.conn_notify_events.erase(hEv) ? ERROR_SUCCESS : ERR_NOT_FOUND_;
}

static WINAPI DWORD tt_MprAdminPortEnum(HANDLE hSrv, DWORD dwLevel, HANDLE hConn, BYTE **ppBuf, DWORD prefMax,
                                        DWORD *pRead, DWORD *pTotal, DWORD *pResume)
{
    (void)hConn; (void)prefMax;
    if (dwLevel > 1u) return ERROR_INVALID_LEVEL;
    if (!ppBuf || !pRead || !pTotal || !tt_mem_writable(ppBuf, sizeof(*ppBuf)) ||
        !tt_mem_writable(pRead, 4) || !tt_mem_writable(pTotal, 4) ||
        (pResume && !tt_mem_writable(pResume, 4)))
        return ERROR_INVALID_PARAMETER;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        if (!st.servers.count(hSrv)) return ERROR_INVALID_HANDLE;
    }
    *ppBuf = nullptr; *pRead = 0; *pTotal = 0;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_RasAdminPortEnum(HANDLE hSrv, DWORD dwLevel, HANDLE hConn, BYTE **ppBuf, DWORD prefMax,
                                        DWORD *pRead, DWORD *pTotal, DWORD *pResume)
{ return tt_MprAdminPortEnum(hSrv, dwLevel, hConn, ppBuf, prefMax, pRead, pTotal, pResume); }

static WINAPI DWORD tt_MprAdminPortGetInfo(HANDLE hSrv, DWORD dwLevel, HANDLE hPort, BYTE **ppBuf)
{
    (void)hPort;
    if (dwLevel > 1u) return ERROR_INVALID_LEVEL;
    if (!ppBuf || !tt_mem_writable(ppBuf, sizeof(*ppBuf))) return ERROR_INVALID_PARAMETER;
    *ppBuf = nullptr;
    auto &st = mprapi_state(); tt::ScopedLock lk(st.mu);
    return st.servers.count(hSrv) ? ERR_NOT_FOUND_ : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_RasAdminPortGetInfo(HANDLE hSrv, DWORD dwLevel, HANDLE hPort, BYTE **ppBuf)
{ return tt_MprAdminPortGetInfo(hSrv, dwLevel, hPort, ppBuf); }

static WINAPI DWORD tt_MprAdminPortClearStats(HANDLE hSrv, HANDLE hPort)
{
    auto &st = mprapi_state(); tt::ScopedLock lk(st.mu);
    if (!st.servers.count(hSrv) || !hPort) return ERROR_INVALID_HANDLE;
    return ERR_NOT_FOUND_;
}
static WINAPI DWORD tt_RasAdminPortClearStats(HANDLE hSrv, HANDLE hPort)
{ return tt_MprAdminPortClearStats(hSrv, hPort); }
static WINAPI DWORD tt_MprAdminPortReset(HANDLE hSrv, HANDLE hPort)
{
    auto &st = mprapi_state(); tt::ScopedLock lk(st.mu);
    if (!st.servers.count(hSrv) || !hPort) return ERROR_INVALID_HANDLE;
    return ERR_NOT_FOUND_;
}
static WINAPI DWORD tt_RasAdminPortReset(HANDLE hSrv, HANDLE hPort)
{ return tt_MprAdminPortReset(hSrv, hPort); }
static WINAPI DWORD tt_MprAdminPortDisconnect(HANDLE hSrv, HANDLE hPort)
{
    auto &st = mprapi_state(); tt::ScopedLock lk(st.mu);
    if (!st.servers.count(hSrv) || !hPort) return ERROR_INVALID_HANDLE;
    return ERR_NOT_FOUND_;
}
static WINAPI DWORD tt_RasAdminPortDisconnect(HANDLE hSrv, HANDLE hPort)
{ return tt_MprAdminPortDisconnect(hSrv, hPort); }

static WINAPI DWORD tt_MprAdminDeviceEnum(HANDLE hSrv, DWORD dwLevel, BYTE **ppBuf, DWORD *pTotal)
{
    if (dwLevel > 1u) return ERROR_INVALID_LEVEL;
    if (!ppBuf || !pTotal || !tt_mem_writable(ppBuf, sizeof(*ppBuf)) || !tt_mem_writable(pTotal, 4))
        return ERROR_INVALID_PARAMETER;
    {
        auto &st = mprapi_state(); tt::ScopedLock lk(st.mu);
        if (!st.servers.count(hSrv)) return ERROR_INVALID_HANDLE;
    }
    *ppBuf = nullptr; *pTotal = 0;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_MprAdminSendUserMessage(HANDLE hSrv, HANDLE hConn, const WCHAR *msg)
{
    std::u16string m;
    if (!msg || !read_wstr_u16(msg, m)) return ERROR_INVALID_PARAMETER;
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    if (!st.servers.count(hSrv) || !hConn) return ERROR_INVALID_HANDLE;
    return ERR_NOT_FOUND_;
}

/* ---- MIB Entry CRUD ---- */
static uint64_t mpr_mib_key(DWORD dwPid, DWORD dwRoutingPid) { return ((uint64_t)dwPid << 32) | (uint64_t)dwRoutingPid; }

static WINAPI DWORD tt_MprAdminMIBEntryCreate(HANDLE hMib, DWORD dwPid, DWORD dwRPid, const void *inData, DWORD inSz)
{
    if (inSz > 0 && (!inData || !tt_mem_readable(inData, inSz))) return ERROR_INVALID_PARAMETER;
    std::vector<BYTE> v;
    if (inSz) {
        if (!tt::try_vec_grow(v, inSz)) return ERROR_NOT_ENOUGH_MEMORY;
        v.resize(inSz);
        if (!tt_peek_copy(v.data(), inData, inSz)) return ERROR_INVALID_PARAMETER;
    }
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto sit = st.servers.find(hMib);
    if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
    uint64_t k = mpr_mib_key(dwPid, dwRPid);
    if (sit->second.mib_entries.count(k)) return ERR_ALREADY_EXISTS_;
    if (!tt::try_hash_insert_probe(sit->second.mib_entries)) return ERROR_NOT_ENOUGH_MEMORY;
    sit->second.mib_entries[k] = std::move(v);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminMIBEntryDelete(HANDLE hMib, DWORD dwPid, DWORD dwRPid, const void *inData, DWORD inSz)
{
    if (inSz > 0 && (!inData || !tt_mem_readable(inData, inSz))) return ERROR_INVALID_PARAMETER;
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto sit = st.servers.find(hMib);
    if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
    return sit->second.mib_entries.erase(mpr_mib_key(dwPid, dwRPid)) ? ERROR_SUCCESS : ERR_NOT_FOUND_;
}
static WINAPI DWORD tt_MprAdminMIBEntrySet(HANDLE hMib, DWORD dwPid, DWORD dwRPid, const void *inData, DWORD inSz)
{
    if (inSz > 0 && (!inData || !tt_mem_readable(inData, inSz))) return ERROR_INVALID_PARAMETER;
    std::vector<BYTE> v;
    if (inSz) {
        if (!tt::try_vec_grow(v, inSz)) return ERROR_NOT_ENOUGH_MEMORY;
        v.resize(inSz);
        if (!tt_peek_copy(v.data(), inData, inSz)) return ERROR_INVALID_PARAMETER;
    }
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto sit = st.servers.find(hMib);
    if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
    uint64_t k = mpr_mib_key(dwPid, dwRPid);
    if (sit->second.mib_entries.find(k) == sit->second.mib_entries.end() &&
        !tt::try_hash_insert_probe(sit->second.mib_entries))
        return ERROR_NOT_ENOUGH_MEMORY;
    sit->second.mib_entries[k] = std::move(v);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminMIBEntryGet(HANDLE hMib, DWORD dwPid, DWORD dwRPid, const void *inData, DWORD inSz,
                                           void **ppOut, DWORD *pOutSz)
{
    if ((inSz > 0 && (!inData || !tt_mem_readable(inData, inSz))) ||
        !ppOut || !pOutSz || !tt_mem_writable(ppOut, sizeof(*ppOut)) || !tt_mem_writable(pOutSz, 4))
        return ERROR_INVALID_PARAMETER;
    *ppOut = nullptr; *pOutSz = 0;
    std::vector<BYTE> v;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto sit = st.servers.find(hMib);
        if (sit == st.servers.end()) return ERROR_INVALID_HANDLE;
        auto mit = sit->second.mib_entries.find(mpr_mib_key(dwPid, dwRPid));
        if (mit == sit->second.mib_entries.end()) return ERR_NOT_FOUND_;
        if (!mit->second.empty()) {
            if (!tt::try_vec_grow(v, mit->second.size())) return ERROR_NOT_ENOUGH_MEMORY;
            v.assign(mit->second.begin(), mit->second.end());
        }
    }
    if (!v.empty()) {
        void *b = mpr_alloc_buf(v.size());
        if (!b) return ERROR_NOT_ENOUGH_MEMORY;
        memcpy(b, v.data(), v.size());
        *ppOut = b;
        *pOutSz = (DWORD)v.size();
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminMIBEntryGetFirst(HANDLE hMib, DWORD dwPid, DWORD dwRPid, const void *inData, DWORD inSz,
                                                void **ppOut, DWORD *pOutSz)
{ return tt_MprAdminMIBEntryGet(hMib, dwPid, dwRPid, inData, inSz, ppOut, pOutSz); }
static WINAPI DWORD tt_MprAdminMIBEntryGetNext(HANDLE hMib, DWORD dwPid, DWORD dwRPid, const void *inData, DWORD inSz,
                                               void **ppOut, DWORD *pOutSz)
{
    if ((inSz > 0 && (!inData || !tt_mem_readable(inData, inSz))) ||
        !ppOut || !pOutSz || !tt_mem_writable(ppOut, sizeof(*ppOut)) || !tt_mem_writable(pOutSz, 4))
        return ERROR_INVALID_PARAMETER;
    *ppOut = nullptr; *pOutSz = 0;
    auto &st = mprapi_state(); tt::ScopedLock lk(st.mu);
    if (!st.servers.count(hMib)) return ERROR_INVALID_HANDLE;
    return ERR_NO_MORE_ITEMS_;
}

/* ---- Users, Domain RAS, and legacy helpers ---- */
static WINAPI DWORD tt_MprAdminUserOpen(HANDLE hUserSrv, const WCHAR *user, HANDLE *phUser)
{
    if (!phUser || !tt_mem_writable(phUser, sizeof(*phUser))) return ERROR_INVALID_PARAMETER;
    *phUser = nullptr;
    std::u16string u;
    if (!user || !read_wstr_u16(user, u) || u.empty()) return ERROR_INVALID_PARAMETER;
    std::u16string u_key;
    if (!tt::try_str_reserve(u_key, u.size())) return ERROR_NOT_ENOUGH_MEMORY;
    u_key = u;
    HANDLE uh = nullptr;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        if (hUserSrv && !st.servers.count(hUserSrv)) return ERROR_INVALID_HANDLE;
        bool need_user = (st.users.find(u_key) == st.users.end());
        size_t n1 = 0, n2 = 0, total = 0;
        if (!tt::hash_insert_probe_bytes(st.open_users, &n1) ||
            (need_user && !tt::hash_insert_probe_bytes(st.users, &n2)) ||
            !tt::checked_add(n1, n2, &total) ||
            !tt::try_alloc_probe(total))
            return ERROR_NOT_ENOUGH_MEMORY;
        uh = (HANDLE)(st.next_h++);
        st.open_users.emplace(uh, std::move(u));
        if (need_user) st.users.emplace(std::move(u_key), MprUserRec{});
    }
    if (!tt_probe_poke_copy(phUser, &uh, sizeof uh)) {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        st.open_users.erase(uh);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminUserClose(HANDLE hUser)
{
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    return st.open_users.erase(hUser) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_MprAdminUserSetInfo(const WCHAR *server, const WCHAR *user, DWORD dwLevel, const BYTE *pBuf)
{
    std::u16string s, u;
    if (!read_wstr_u16(server, s) || !user || !read_wstr_u16(user, u) || u.empty() || !pBuf)
        return ERROR_INVALID_PARAMETER;
    if (dwLevel > 1u) return ERROR_INVALID_LEVEL;
    RAS_USER_0_ ru{};
    if (!tt_peek_copy(&ru, pBuf, sizeof(ru))) return ERROR_INVALID_PARAMETER;
    std::u16string ph;
    if (!read_wstr_u16(ru.wszPhoneNumber, ph, 129)) return ERROR_INVALID_PARAMETER;
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto uit = st.users.find(u);
    if (uit == st.users.end()) {
        if (!tt::try_hash_insert_probe(st.users)) return ERROR_NOT_ENOUGH_MEMORY;
        uit = st.users.emplace(std::move(u), MprUserRec{}).first;
    }
    auto &rec = uit->second;
    rec.privilege = ru.bfPrivilege;
    rec.phone = std::move(ph);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminUserGetInfo(const WCHAR *server, const WCHAR *user, DWORD dwLevel, BYTE *pBuf)
{
    std::u16string s, u;
    if (!read_wstr_u16(server, s) || !user || !read_wstr_u16(user, u) || u.empty() || !pBuf)
        return ERROR_INVALID_PARAMETER;
    if (dwLevel > 1u) return ERROR_INVALID_LEVEL;
    if (!tt_mem_writable(pBuf, sizeof(RAS_USER_0_))) return ERROR_INVALID_PARAMETER;
    RAS_USER_0_ out{};
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.users.find(u);
        if (it != st.users.end()) {
            out.bfPrivilege = it->second.privilege;
            mpr_copy_wstr_fixed(out.wszPhoneNumber, 129, it->second.phone);
        }
    }
    if (!tt_poke_copy(pBuf, &out, sizeof(out))) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_RasAdminUserGetInfo(const WCHAR *server, const WCHAR *user, BYTE *pBuf)
{ return tt_MprAdminUserGetInfo(server, user, 0u, pBuf); }
static WINAPI DWORD tt_RasAdminUserSetInfo(const WCHAR *server, const WCHAR *user, const BYTE *pBuf)
{ return tt_MprAdminUserSetInfo(server, user, 0u, pBuf); }

static WINAPI DWORD tt_MprAdminUserRead(HANDLE hUser, DWORD dwLevel, BYTE *pBuf)
{
    if (dwLevel > 1u) return ERROR_INVALID_LEVEL;
    if (!pBuf || !tt_mem_writable(pBuf, sizeof(RAS_USER_0_))) return ERROR_INVALID_PARAMETER;
    std::u16string u;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.open_users.find(hUser);
        if (it == st.open_users.end()) return ERROR_INVALID_HANDLE;
        if (!it->second.empty()) {
            if (!tt::try_str_reserve(u, it->second.size())) return ERROR_NOT_ENOUGH_MEMORY;
            u.assign(it->second);
        }
    }
    return tt_MprAdminUserGetInfo(nullptr, (const WCHAR *)u.c_str(), dwLevel, pBuf);
}
static WINAPI DWORD tt_MprAdminUserWrite(HANDLE hUser, DWORD dwLevel, const BYTE *pBuf)
{
    if (dwLevel > 1u) return ERROR_INVALID_LEVEL;
    std::u16string u;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.open_users.find(hUser);
        if (it == st.open_users.end()) return ERROR_INVALID_HANDLE;
        if (!it->second.empty()) {
            if (!tt::try_str_reserve(u, it->second.size())) return ERROR_NOT_ENOUGH_MEMORY;
            u.assign(it->second);
        }
    }
    return tt_MprAdminUserSetInfo(nullptr, (const WCHAR *)u.c_str(), dwLevel, pBuf);
}
static WINAPI DWORD tt_MprAdminUserReadProfFlags(HANDLE hUser, DWORD *pFlags)
{
    if (!pFlags || !tt_mem_writable(pFlags, 4)) return ERROR_INVALID_PARAMETER;
    DWORD fl = 0;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.open_users.find(hUser);
        if (it == st.open_users.end()) return ERROR_INVALID_HANDLE;
        auto uit = st.users.find(it->second);
        fl = (uit != st.users.end()) ? uit->second.prof_flags : 0u;
    }
    *pFlags = fl;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminUserWriteProfFlags(HANDLE hUser, DWORD flags)
{
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.open_users.find(hUser);
    if (it == st.open_users.end()) return ERROR_INVALID_HANDLE;
    auto uit = st.users.find(it->second);
    if (uit == st.users.end()) {
        size_t extra = 0;
        if (__builtin_add_overflow(it->second.size(), (size_t)1u, &extra) ||
            __builtin_mul_overflow(extra, sizeof(char16_t), &extra) ||
            !tt::try_hash_insert_probe(st.users, extra))
            return ERROR_NOT_ENOUGH_MEMORY;
        uit = st.users.emplace(it->second, MprUserRec{}).first;
    }
    uit->second.prof_flags = flags;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminUpgradeUsers(const WCHAR *server, BOOL fLocal)
{
    (void)fLocal;
    std::u16string s;
    if (!read_wstr_u16(server, s)) return ERROR_INVALID_PARAMETER;
    return mpr_is_local_server(s) ? ERROR_SUCCESS : 53u;
}
static WINAPI DWORD tt_MprAdminEstablishDomainRasServer(const WCHAR *dom, const WCHAR *mach, BOOL enable)
{
    std::u16string d, m;
    if (!read_wstr_u16(dom, d) || !mach || !read_wstr_u16(mach, m) || m.empty())
        return ERROR_INVALID_PARAMETER;
    std::u16string key = d + u"\\" + m;
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.domain_ras_servers.find(key);
    if (it != st.domain_ras_servers.end()) it->second = (enable != FALSE);
    else {
        if (!tt::try_hash_insert_probe(st.domain_ras_servers)) return ERROR_NOT_ENOUGH_MEMORY;
        st.domain_ras_servers.emplace(std::move(key), enable != FALSE);
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminIsDomainRasServer(const WCHAR *dom, const WCHAR *mach, BOOL *pIsRas)
{
    std::u16string d, m;
    if (!read_wstr_u16(dom, d) || !mach || !read_wstr_u16(mach, m) || m.empty() ||
        !pIsRas || !tt_mem_writable(pIsRas, sizeof(*pIsRas)))
        return ERROR_INVALID_PARAMETER;
    std::u16string key = d + u"\\" + m;
    BOOL res = FALSE;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.domain_ras_servers.find(key);
        res = (it != st.domain_ras_servers.end() && it->second) ? TRUE : FALSE;
    }
    *pIsRas = res;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprDomainRegisterRasServer(const WCHAR *dom, const WCHAR *mach, BOOL enable)
{ return tt_MprAdminEstablishDomainRasServer(dom, mach, enable); }
static WINAPI DWORD tt_MprDomainQueryRasServer(const WCHAR *dom, const WCHAR *mach, BOOL *pIsRas)
{ return tt_MprAdminIsDomainRasServer(dom, mach, pIsRas); }

static WINAPI DWORD tt_MprDomainSetAccess(const WCHAR *dom, DWORD flags)
{
    std::u16string d;
    if (!read_wstr_u16(dom, d)) return ERROR_INVALID_PARAMETER;
    auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
    auto it = st.domain_access.find(d);
    if (it != st.domain_access.end()) it->second = flags;
    else {
        if (!tt::try_hash_insert_probe(st.domain_access)) return ERROR_NOT_ENOUGH_MEMORY;
        st.domain_access.emplace(std::move(d), flags);
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprDomainQueryAccess(const WCHAR *dom, DWORD *pFlags)
{
    std::u16string d;
    if (!read_wstr_u16(dom, d) || !pFlags || !tt_mem_writable(pFlags, 4)) return ERROR_INVALID_PARAMETER;
    DWORD fl = 0;
    {
        auto &st = mprapi_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.domain_access.find(d);
        fl = (it != st.domain_access.end()) ? it->second : 0u;
    }
    *pFlags = fl;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprAdminGetPDCServer(const WCHAR *dom, const WCHAR *srv, WCHAR *pdcBuf)
{
    std::u16string d, s;
    if (!read_wstr_u16(dom, d) || !read_wstr_u16(srv, s) || !pdcBuf || !tt_mem_writable(pdcBuf, 32))
        return ERROR_INVALID_PARAMETER;
    if (d.empty() && s.empty()) return 1355u /* ERROR_NO_SUCH_DOMAIN */;
    std::u16string out = !s.empty() ? s : (u"\\\\" + d);
    mpr_copy_wstr_fixed(pdcBuf, 16, out);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_RasAdminGetPDCServer(const WCHAR *dom, const WCHAR *srv, WCHAR *pdcBuf)
{ return tt_MprAdminGetPDCServer(dom, srv, pdcBuf); }

static WINAPI DWORD tt_MprGetUsrParams(DWORD type, const WCHAR *inParams, WCHAR *outBuf)
{
    (void)type;
    std::u16string in;
    if (!inParams || !outBuf || !read_wstr_u16(inParams, in)) return ERROR_INVALID_PARAMETER;
    size_t bytes = (in.size() + 1) * sizeof(WCHAR);
    if (!tt_mem_writable(outBuf, bytes)) return ERROR_INVALID_PARAMETER;
    if (!in.empty()) memcpy(outBuf, in.data(), in.size() * sizeof(WCHAR));
    outBuf[in.size()] = 0;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_MprPortSetUsage(DWORD usage)
{
    return (usage <= 3u) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_RasPrivilegeAndCallBackNumber(BOOL compress, RAS_USER_0_ *pUser)
{
    if (!pUser || !tt_mem_writable(pUser, sizeof(*pUser))) return ERROR_INVALID_PARAMETER;
    RAS_USER_0_ ru{};
    if (!tt_peek_copy(&ru, pUser, sizeof(ru))) return ERROR_INVALID_PARAMETER;
    if (compress) {
        size_t len = 0;
        while (len < 129u && ru.wszPhoneNumber[len]) len++;
        if (len == 129u) return ERROR_INVALID_PARAMETER;
        WCHAR tmp[129] = {};
        size_t out_n = 0;
        for (size_t i = 0; i < len; i++) {
            WCHAR ch = ru.wszPhoneNumber[i];
            if (ch == ' ' || ch == '-' || ch == '(' || ch == ')' || ch == '.') continue;
            tmp[out_n++] = ch;
        }
        tmp[out_n] = 0;
        if (!tt_poke_copy(pUser->wszPhoneNumber, tmp, sizeof(tmp))) return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

/* ============================================================================
 * 10. msports.dll (11/11 Wine .spec — real stateful COM port bitmask database)
 * ============================================================================ */

constexpr DWORD CDB_REPORT_BITS_  = 0u;
constexpr DWORD CDB_REPORT_BYTES_ = 1u;
constexpr DWORD COMDB_MIN_PORTS_  = 256u;
constexpr DWORD COMDB_MAX_PORTS_  = 4096u;

struct ComDbState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uintptr_t next_h = 0xC0DB001u;
    std::unordered_set<HANDLE> handles;
    DWORD db_size = COMDB_MIN_PORTS_;
    std::vector<uint8_t> bits = std::vector<uint8_t>(COMDB_MIN_PORTS_ / 8u, 0u);
};
static inline ComDbState &comdb_state() { return LazySingleton<ComDbState>::get(); }

static WINAPI LONG tt_ComDBOpen(HANDLE *phComDB)
{
    if (!phComDB || !tt_mem_writable(phComDB, sizeof(*phComDB))) {
        snmp_raise_av(1, phComDB);
        return (LONG)ERROR_INVALID_PARAMETER;
    }
    HANDLE h = nullptr;
    {
        auto &st = comdb_state();
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.handles)) return (LONG)ERROR_NOT_ENOUGH_MEMORY;
        h = (HANDLE)(st.next_h++);
        st.handles.insert(h);
    }
    if (!tt_probe_poke_copy(phComDB, &h, sizeof h)) {
        {
            auto &st = comdb_state();
            tt::SysvScopedLock lk(st.mu);
            st.handles.erase(h);
        }
        snmp_raise_av(1, phComDB);
        return (LONG)ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_ComDBClose(HANDLE hComDB)
{
    auto &st = comdb_state();
    tt::SysvScopedLock lk(st.mu);
    return st.handles.erase(hComDB) ? ERROR_SUCCESS : (LONG)ERROR_INVALID_HANDLE;
}

static WINAPI LONG tt_ComDBGetCurrentPortUsage(HANDLE hComDB, BYTE *Buffer, DWORD BufferSize,
                                               ULONG ReportType, DWORD *MaxPortsReported)
{
    if (MaxPortsReported && !tt_mem_writable(MaxPortsReported, sizeof(*MaxPortsReported)))
        return (LONG)ERROR_INVALID_PARAMETER;
    auto &st = comdb_state();
    DWORD db_size = 0;
    std::vector<uint8_t> bits;
    {
        tt::SysvScopedLock lk(st.mu);
        if (!st.handles.count(hComDB)) return (LONG)ERROR_INVALID_HANDLE;
        db_size = st.db_size;
        if (Buffer) bits = st.bits;
    }

    if (!Buffer) {
        if (MaxPortsReported) *MaxPortsReported = db_size;
        return ERROR_SUCCESS;
    }
    if (ReportType != CDB_REPORT_BITS_ && ReportType != CDB_REPORT_BYTES_) return (LONG)ERROR_INVALID_PARAMETER;
    if (BufferSize == 0 || !tt_mem_writable(Buffer, BufferSize)) return (LONG)ERROR_INVALID_PARAMETER;

    if (ReportType == CDB_REPORT_BITS_) {
        DWORD max_bytes = db_size / 8u;
        DWORD copy_bytes = std::min(BufferSize, max_bytes);
        memcpy(Buffer, bits.data(), copy_bytes);
        if (BufferSize > copy_bytes) memset(Buffer + copy_bytes, 0, BufferSize - copy_bytes);
        if (MaxPortsReported) *MaxPortsReported = copy_bytes * 8u;
    } else {
        DWORD copy_ports = std::min(BufferSize, db_size);
        for (DWORD i = 0; i < copy_ports; i++)
            Buffer[i] = (bits[i / 8u] & (1u << (i % 8u))) ? 1u : 0u;
        if (BufferSize > copy_ports) memset(Buffer + copy_ports, 0, BufferSize - copy_ports);
        /* Per MSDN / Win11 26100, CDB_REPORT_BYTES does not set *MaxPortsReported. */
    }
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_ComDBClaimPort(HANDLE hComDB, DWORD ComNumber, BOOL ForceClaim, BOOL *Forced)
{
    if (Forced && !tt_mem_writable(Forced, sizeof(*Forced))) return (LONG)ERROR_INVALID_PARAMETER;
    if (Forced) *Forced = FALSE;
    auto &st = comdb_state();
    bool was_forced = false;
    {
        tt::SysvScopedLock lk(st.mu);
        if (!st.handles.count(hComDB)) return (LONG)ERROR_INVALID_HANDLE;
        if (ComNumber < 1u || ComNumber > st.db_size) return (LONG)ERROR_INVALID_PARAMETER;
        DWORD idx = ComNumber - 1u;
        uint8_t mask = (uint8_t)(1u << (idx % 8u));
        if (st.bits[idx / 8u] & mask) {
            if (!ForceClaim) return (LONG)ERR_SHARING_VIOLATION_;
            was_forced = true;
        }
        st.bits[idx / 8u] |= mask;
    }
    if (Forced && was_forced) *Forced = TRUE;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_ComDBReleasePort(HANDLE hComDB, DWORD ComNumber)
{
    auto &st = comdb_state();
    tt::SysvScopedLock lk(st.mu);
    if (!st.handles.count(hComDB)) return (LONG)ERROR_INVALID_HANDLE;
    if (ComNumber < 1u || ComNumber > st.db_size) return (LONG)ERROR_INVALID_PARAMETER;
    DWORD idx = ComNumber - 1u;
    st.bits[idx / 8u] &= (uint8_t)~(1u << (idx % 8u));
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_ComDBClaimNextFreePort(HANDLE hComDB, DWORD *ComNumber)
{
    DWORD zero = 0;
    if (!ComNumber || !tt_mem_writable(ComNumber, sizeof(*ComNumber)) || !tt_poke_copy(ComNumber, &zero, sizeof(zero)))
        return (LONG)ERROR_INVALID_PARAMETER;
    auto &st = comdb_state();
    DWORD claimed = 0;
    {
        tt::SysvScopedLock lk(st.mu);
        if (!st.handles.count(hComDB)) return (LONG)ERROR_INVALID_HANDLE;
        for (DWORD idx = 0; idx < st.db_size; idx++) {
            uint8_t mask = (uint8_t)(1u << (idx % 8u));
            if (!(st.bits[idx / 8u] & mask)) {
                st.bits[idx / 8u] |= mask;
                claimed = idx + 1u;
                break;
            }
        }
    }
    if (!claimed) return (LONG)ERR_NO_MORE_ITEMS_;
    if (!tt_poke_copy(ComNumber, &claimed, sizeof(claimed))) {
        tt::SysvScopedLock lk(st.mu);
        DWORD idx = claimed - 1u;
        if (idx < st.db_size)
            st.bits[idx / 8u] &= (uint8_t)~(1u << (idx % 8u));
        return (LONG)ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_ComDBResizeDatabase(HANDLE hComDB, DWORD NewSize)
{
    auto &st = comdb_state();
    tt::SysvScopedLock lk(st.mu);
    if (!st.handles.count(hComDB)) return (LONG)ERROR_INVALID_HANDLE;
    if (NewSize < st.db_size || NewSize > COMDB_MAX_PORTS_ || (NewSize % 256u) != 0)
        return (LONG)ERROR_INVALID_PARAMETER;
    if (!tt::try_vec_grow(st.bits, (size_t)(NewSize / 8u)))
        return (LONG)ERROR_NOT_ENOUGH_MEMORY;
    st.db_size = NewSize;
    st.bits.resize((size_t)(NewSize / 8u), 0u);
    return ERROR_SUCCESS;
}

struct SP_PROPSHEETPAGE_REQ_ {
    DWORD  cbSize;
    DWORD  PageRequested;
    HANDLE DeviceInfoSet;
    void  *DeviceInfoData;
};

static WINAPI BOOL tt_ParallelPortPropPageProvider(const SP_PROPSHEETPAGE_REQ_ *lpInfo, void *lpfnAdd, LPARAM lParam)
{
    (void)lParam;
    if (!lpInfo || !lpfnAdd || !tt_mem_readable(lpInfo, sizeof(*lpInfo)) ||
        lpInfo->cbSize < sizeof(*lpInfo) || lpInfo->PageRequested != 1u /* SPPSR_ENUM_ADV_DEVICE_PROPERTIES */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SerialPortPropPageProvider(const SP_PROPSHEETPAGE_REQ_ *lpInfo, void *lpfnAdd, LPARAM lParam)
{
    (void)lParam;
    if (!lpInfo || !lpfnAdd || !tt_mem_readable(lpInfo, sizeof(*lpInfo)) ||
        lpInfo->cbSize < sizeof(*lpInfo) || lpInfo->PageRequested != 1u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI DWORD tt_PortsClassInstaller(UINT InstallFunction, HANDLE DeviceInfoSet, const void *DeviceInfoData)
{
    if (!DeviceInfoSet || DeviceInfoSet == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    if (DeviceInfoData) {
        if (!tt_mem_readable(DeviceInfoData, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
        DWORD cb = *(const DWORD *)DeviceInfoData;
        if (cb < 28u) return ERROR_INVALID_PARAMETER;
    }
    (void)InstallFunction;
    return 0xE000020Eu; /* ERROR_DI_DO_DEFAULT */
}

static WINAPI LONG tt_SerialDisplayAdvancedSettings(HANDLE hwnd, HANDLE DeviceInfoSet, const void *DeviceInfoData)
{
    (void)hwnd;
    if (!DeviceInfoSet || DeviceInfoSet == INVALID_HANDLE_VALUE) return (LONG)ERROR_INVALID_HANDLE;
    if (!DeviceInfoData || !tt_mem_readable(DeviceInfoData, sizeof(DWORD)) || *(const DWORD *)DeviceInfoData < 28u)
        return (LONG)ERROR_INVALID_PARAMETER;
    return (LONG)ERR_NOT_SUPPORTED_;
}

/* ============================================================================
 * 11. traffic.dll (21/21 Wine .spec — Stateful Traffic Control APIs)
 * ============================================================================ */

struct TcGuidKey {
    BYTE b[16];
    bool operator==(const TcGuidKey &o) const { return memcmp(b, o.b, 16) == 0; }
};

struct TcGenFilter_ {
    USHORT AddressType;
    ULONG  PatternSize;
    void  *Pattern;
    void  *Mask;
};

struct TcEnumBufHdr_ {
    ULONG  Length;
    ULONG  OwnerProcessId;
    USHORT FlowNameLength;
    WCHAR  FlowName[256];
    void  *pFlow;
    ULONG  NumberOfFilters;
};

struct TcFilterRec {
    HANDLE flow = nullptr;
    USHORT addr_type = 0;
    std::vector<BYTE> pattern;
    std::vector<BYTE> mask;
};

struct TcFlowRec {
    HANDLE ifc = nullptr;
    HANDLE ctx = nullptr;
    ULONG  flags = 0;
    std::u16string name;
    std::vector<BYTE> gen_flow;
    std::vector<HANDLE> filters;
    std::unordered_map<TcGuidKey, std::vector<BYTE>, tt::GuidHash> params;
};

struct TcIfcRec {
    HANDLE client = nullptr;
    HANDLE ctx = nullptr;
    std::u16string name;
    std::vector<HANDLE> flows;
    std::unordered_map<TcGuidKey, std::vector<BYTE>, tt::GuidHash> params;
};

struct TcFlowEnumRec {
    HANDLE ifc = nullptr;
    size_t cursor = 0;
    std::vector<HANDLE> snapshot;
};

struct TcState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uintptr_t next_h = 0x7C00001u;
    uint32_t next_flow_id = 1;
    std::unordered_set<HANDLE> clients;
    std::unordered_map<HANDLE, TcIfcRec> ifcs;
    std::unordered_map<HANDLE, TcFlowRec> flows;
    std::unordered_map<HANDLE, TcFilterRec> filters;
    std::unordered_map<HANDLE, HANDLE> class_maps; /* cm_handle -> flow_handle */
    std::unordered_map<HANDLE, TcFlowEnumRec> enums;
};
static inline TcState &tc_state() { return LazySingleton<TcState>::get(); }

static bool tc_is_loopback_name(const std::u16string &s)
{
    std::string a;
    a.reserve(s.size());
    for (char16_t c : s) {
        if (c >= 'A' && c <= 'Z') a.push_back((char)(c - 'A' + 'a'));
        else if (c < 128) a.push_back((char)c);
        else return false;
    }
    return a == "loopback" || a == "lo" || a == "\\device\\loopback" ||
           a == "\\device\\tcpip_{00000000-0000-0000-0000-000000000000}";
}

static DWORD tc_read_gen_flow(const void *pFlow, std::vector<BYTE> &out)
{
    /* FLOWSPEC is 32 bytes; TC_GEN_FLOW has SendingFlowspec (32) + ReceivingFlowspec (32) + TcObjectsLength (4) */
    if (!pFlow || !tt_mem_readable(pFlow, 68)) return ERROR_INVALID_PARAMETER;
    ULONG obj_len = 0;
    memcpy(&obj_len, (const BYTE *)pFlow + 64, 4);
    size_t total = 0;
    if (!tt::checked_add((size_t)68u, (size_t)obj_len, &total) || !tt_mem_readable(pFlow, total))
        return ERROR_INVALID_PARAMETER;
    if (!tt::try_vec_grow(out, total)) return ERROR_NOT_ENOUGH_MEMORY;
    out.assign((const BYTE *)pFlow, (const BYTE *)pFlow + total);
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TcRegisterClient(ULONG TciVersion, HANDLE ClRegCtx, void *HandlerList, HANDLE *pClientHandle)
{
    (void)ClRegCtx;
    if (!pClientHandle || !tt_mem_writable(pClientHandle, sizeof(*pClientHandle))) return ERROR_INVALID_PARAMETER;
    *pClientHandle = nullptr;
    if (TciVersion != 2u /* CURRENT_TCI_VERSION */) return 7501u /* ERROR_INCOMPATIBLE_TCI_VERSION */;
    if (!HandlerList || !tt_mem_readable(HandlerList, sizeof(void *))) return ERROR_INVALID_PARAMETER;
    HANDLE h = nullptr;
    {
        auto &st = tc_state();
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.clients)) return ERROR_NOT_ENOUGH_MEMORY;
        h = (HANDLE)(st.next_h++);
        st.clients.insert(h);
    }
    if (!tt_probe_poke_copy(pClientHandle, &h, sizeof h)) {
        auto &st = tc_state();
        tt::SysvScopedLock lk(st.mu);
        st.clients.erase(h);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TcDeregisterClient(HANDLE ClientHandle)
{
    auto &st = tc_state();
    tt::SysvScopedLock lk(st.mu);
    if (!st.clients.erase(ClientHandle)) return ERROR_INVALID_HANDLE;
    for (auto it = st.ifcs.begin(); it != st.ifcs.end(); ) {
        if (it->second.client == ClientHandle) {
            for (HANDLE fh : it->second.flows) {
                auto fit = st.flows.find(fh);
                if (fit != st.flows.end()) {
                    for (HANDLE flt : fit->second.filters) st.filters.erase(flt);
                    st.flows.erase(fit);
                }
            }
            it = st.ifcs.erase(it);
        } else {
            ++it;
        }
    }
    return ERROR_SUCCESS;
}

struct TcIfcDescHdr_ {
    ULONG  Length;
    WCHAR *pInterfaceName;
    WCHAR *pInterfaceID;
    ULONG  MediaType;
    LONG   AddressCount;
    USHORT AddressType;
    USHORT AddrLength;
    USHORT AddrType;
    BYTE   Addr[1];
};

static WINAPI ULONG tt_TcEnumerateInterfaces(HANDLE ClientHandle, ULONG *pBufferSize, void *InterfaceBuffer)
{
    if (!pBufferSize || !tt_mem_writable(pBufferSize, sizeof(*pBufferSize))) return ERROR_INVALID_PARAMETER;
    bool valid = false;
    {
        auto &st = tc_state(); tt::ScopedLock lk(st.mu);
        valid = st.clients.count(ClientHandle) > 0;
    }
    if (!valid) return ERROR_INVALID_HANDLE;
    static const char16_t kName[] = u"Loopback";
    static const char16_t kId[]   = u"\\Device\\Loopback";
    constexpr size_t hdr_sz = (sizeof(TcIfcDescHdr_) + 7u) & ~7u;
    constexpr ULONG need = (ULONG)((hdr_sz + sizeof(kName) + sizeof(kId) + 7u) & ~7u);
    if (!InterfaceBuffer || *pBufferSize < need) {
        *pBufferSize = need;
        return ERR_INSUFFICIENT_BUFFER_;
    }
    if (!tt_mem_writable(InterfaceBuffer, need)) return ERROR_INVALID_PARAMETER;
    memset(InterfaceBuffer, 0, need);
    auto *d = (TcIfcDescHdr_ *)InterfaceBuffer;
    auto *nm = (WCHAR *)((BYTE *)InterfaceBuffer + hdr_sz);
    auto *id = (WCHAR *)((BYTE *)nm + sizeof(kName));
    memcpy(nm, kName, sizeof(kName));
    memcpy(id, kId, sizeof(kId));
    d->Length = need;
    d->pInterfaceName = nm;
    d->pInterfaceID = id;
    d->MediaType = 0;
    d->AddressCount = 0;
    d->AddressType = 0;
    *pBufferSize = need;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TcOpenInterfaceW(const WCHAR *name, HANDLE client, HANDLE ctx, HANDLE *pIfc)
{
    if (!pIfc || !tt_mem_writable(pIfc, sizeof(*pIfc))) return ERROR_INVALID_PARAMETER;
    *pIfc = nullptr;
    std::u16string s;
    if (!name || !read_wstr_u16(name, s) || s.empty()) return ERROR_INVALID_PARAMETER;
    HANDLE h = nullptr;
    {
        auto &st = tc_state();
        tt::SysvScopedLock lk(st.mu);
        if (!st.clients.count(client)) return ERROR_INVALID_HANDLE;
        if (!tc_is_loopback_name(s)) return ERR_NOT_FOUND_;
        if (!tt::try_hash_insert_probe(st.ifcs)) return ERROR_NOT_ENOUGH_MEMORY;
        h = (HANDLE)(st.next_h++);
        st.ifcs[h] = TcIfcRec{ client, ctx, std::move(s), {}, {} };
    }
    if (!tt_probe_poke_copy(pIfc, &h, sizeof h)) {
        auto &st = tc_state();
        tt::SysvScopedLock lk(st.mu);
        st.ifcs.erase(h);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TcOpenInterfaceA(const char *name, HANDLE client, HANDLE ctx, HANDLE *pIfc)
{
    if (!pIfc || !tt_mem_writable(pIfc, sizeof(*pIfc))) return ERROR_INVALID_PARAMETER;
    *pIfc = nullptr;
    std::string a;
    if (!name || !read_astr_std(name, a) || a.empty()) return ERROR_INVALID_PARAMETER;
    std::u16string w;
    w.reserve(a.size());
    for (unsigned char ch : a) w.push_back((char16_t)ch);
    return tt_TcOpenInterfaceW((const WCHAR *)w.c_str(), client, ctx, pIfc);
}

static WINAPI ULONG tt_TcCloseInterface(HANDLE h)
{
    auto &st = tc_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.ifcs.find(h);
    if (it == st.ifcs.end()) return ERROR_INVALID_HANDLE;
    for (HANDLE fh : it->second.flows) {
        auto fit = st.flows.find(fh);
        if (fit != st.flows.end()) {
            for (HANDLE flt : fit->second.filters) st.filters.erase(flt);
            st.flows.erase(fit);
        }
    }
    for (auto eit = st.enums.begin(); eit != st.enums.end(); )
        eit = (eit->second.ifc == h) ? st.enums.erase(eit) : std::next(eit);
    st.ifcs.erase(it);
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TcAddFlow(HANDLE ifc, HANDLE ctx, ULONG flags, void *pFlow, HANDLE *pFlowH)
{
    if (!pFlowH || !tt_mem_writable(pFlowH, sizeof(*pFlowH))) return ERROR_INVALID_PARAMETER;
    *pFlowH = nullptr;
    std::vector<BYTE> fbytes;
    DWORD rrc = tc_read_gen_flow(pFlow, fbytes);
    if (rrc != ERROR_SUCCESS) return rrc;
    HANDLE fh = nullptr;
    {
        auto &st = tc_state();
        tt::SysvScopedLock lk(st.mu);
        auto iit = st.ifcs.find(ifc);
        if (iit == st.ifcs.end()) return ERROR_INVALID_HANDLE;
        char nbuf[48];
        int nlen = snprintf(nbuf, sizeof(nbuf), "TC_FLOW_%u", st.next_flow_id);
        std::u16string wname;
        if (nlen < 0 || !tt::try_str_reset_resize(wname, (size_t)nlen) ||
            !tt::try_vec_grow(iit->second.flows, iit->second.flows.size() + 1u) ||
            !tt::try_hash_insert_probe(st.flows))
            return ERROR_NOT_ENOUGH_MEMORY;
        for (int i = 0; i < nlen; i++) wname[(size_t)i] = (char16_t)(unsigned char)nbuf[i];
        st.next_flow_id++;
        fh = (HANDLE)(st.next_h++);
        TcFlowRec rec;
        rec.ifc = ifc;
        rec.ctx = ctx;
        rec.flags = flags;
        rec.name = std::move(wname);
        rec.gen_flow = std::move(fbytes);
        st.flows.emplace(fh, std::move(rec));
        iit->second.flows.push_back(fh);
    }
    if (!tt_probe_poke_copy(pFlowH, &fh, sizeof fh)) {
        auto &st = tc_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.flows.find(fh);
        if (it != st.flows.end()) {
            HANDLE owner = it->second.ifc;
            st.flows.erase(it);
            auto iit = st.ifcs.find(owner);
            if (iit != st.ifcs.end()) {
                auto &v = iit->second.flows;
                v.erase(std::remove(v.begin(), v.end(), fh), v.end());
            }
        }
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TcModifyFlow(HANDLE flow, void *pGen)
{
    std::vector<BYTE> fbytes;
    DWORD rrc = tc_read_gen_flow(pGen, fbytes);
    if (rrc != ERROR_SUCCESS) return rrc;
    auto &st = tc_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.flows.find(flow);
    if (it == st.flows.end()) return ERROR_INVALID_HANDLE;
    it->second.gen_flow = std::move(fbytes);
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TcDeleteFlow(HANDLE flow)
{
    auto &st = tc_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.flows.find(flow);
    if (it == st.flows.end()) return ERROR_INVALID_HANDLE;
    HANDLE ifc = it->second.ifc;
    for (HANDLE flt : it->second.filters) st.filters.erase(flt);
    for (auto cit = st.class_maps.begin(); cit != st.class_maps.end(); )
        cit = (cit->second == flow) ? st.class_maps.erase(cit) : std::next(cit);
    st.flows.erase(it);
    auto iit = st.ifcs.find(ifc);
    if (iit != st.ifcs.end()) {
        auto &fl = iit->second.flows;
        fl.erase(std::remove(fl.begin(), fl.end(), flow), fl.end());
    }
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TcAddFilter(HANDLE flow, const TcGenFilter_ *flt, HANDLE *pFlt)
{
    if (!pFlt || !tt_mem_writable(pFlt, sizeof(*pFlt))) return ERROR_INVALID_PARAMETER;
    *pFlt = nullptr;
    if (!flt || !tt_mem_readable(flt, sizeof(*flt)))
        return ERROR_INVALID_PARAMETER;
    TcGenFilter_ snap{};
    memcpy(&snap, flt, sizeof snap);
    TcFilterRec rec;
    rec.flow = flow;
    rec.addr_type = snap.AddressType;
    if (snap.PatternSize > 0) {
        if (!snap.Pattern || !snap.Mask ||
            !tt_mem_readable(snap.Pattern, snap.PatternSize) || !tt_mem_readable(snap.Mask, snap.PatternSize))
            return ERROR_INVALID_PARAMETER;
        if (!tt::try_vec_grow(rec.pattern, snap.PatternSize) ||
            !tt::try_vec_grow(rec.mask, snap.PatternSize))
            return ERROR_NOT_ENOUGH_MEMORY;
        rec.pattern.assign((const BYTE *)snap.Pattern, (const BYTE *)snap.Pattern + snap.PatternSize);
        rec.mask.assign((const BYTE *)snap.Mask, (const BYTE *)snap.Mask + snap.PatternSize);
    }
    HANDLE h = nullptr;
    {
        auto &st = tc_state();
        tt::SysvScopedLock lk(st.mu);
        auto fit = st.flows.find(flow);
        if (fit == st.flows.end()) return ERROR_INVALID_HANDLE;
        if (!tt::try_vec_grow(fit->second.filters, fit->second.filters.size() + 1u) ||
            !tt::try_hash_insert_probe(st.filters))
            return ERROR_NOT_ENOUGH_MEMORY;
        h = (HANDLE)(st.next_h++);
        st.filters[h] = std::move(rec);
        fit->second.filters.push_back(h);
    }
    if (!tt_probe_poke_copy(pFlt, &h, sizeof h)) {
        auto &st = tc_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.filters.find(h);
        if (it != st.filters.end()) {
            HANDLE owner = it->second.flow;
            st.filters.erase(it);
            auto fit = st.flows.find(owner);
            if (fit != st.flows.end()) {
                auto &v = fit->second.filters;
                v.erase(std::remove(v.begin(), v.end(), h), v.end());
            }
        }
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TcDeleteFilter(HANDLE flt)
{
    auto &st = tc_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.filters.find(flt);
    if (it == st.filters.end()) return ERROR_INVALID_HANDLE;
    HANDLE flow = it->second.flow;
    st.filters.erase(it);
    auto fit = st.flows.find(flow);
    if (fit != st.flows.end()) {
        auto &v = fit->second.filters;
        v.erase(std::remove(v.begin(), v.end(), flt), v.end());
    }
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TcAddClassMap(HANDLE flow, void *cm, HANDLE *pCm)
{
    if (!pCm || !tt_mem_writable(pCm, sizeof(*pCm)) || !cm || !tt_mem_readable(cm, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    *pCm = nullptr;
    HANDLE h = nullptr;
    {
        auto &st = tc_state();
        tt::SysvScopedLock lk(st.mu);
        if (!st.flows.count(flow)) return ERROR_INVALID_HANDLE;
        if (!tt::try_hash_insert_probe(st.class_maps)) return ERROR_NOT_ENOUGH_MEMORY;
        h = (HANDLE)(st.next_h++);
        st.class_maps[h] = flow;
    }
    if (!tt_probe_poke_copy(pCm, &h, sizeof h)) {
        auto &st = tc_state();
        tt::SysvScopedLock lk(st.mu);
        st.class_maps.erase(h);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TcEnumerateFlows(HANDLE ifc, HANDLE *pEnum, ULONG *pCnt, ULONG *pBufSz, void *buf)
{
    if (!pEnum || !pCnt || !pBufSz ||
        !tt_mem_writable(pEnum, sizeof(*pEnum)) || !tt_mem_writable(pCnt, 4) || !tt_mem_writable(pBufSz, 4))
        return ERROR_INVALID_PARAMETER;
    ULONG req_cnt = *pCnt;
    ULONG avail_sz = *pBufSz;
    HANDLE eh = *pEnum;
    struct FlowSnap { std::u16string name; ULONG nfilters; };
    std::vector<FlowSnap> batch;
    bool finished = false;
    bool short_buf = false;
    size_t need = 0;
    size_t next_idx = 0;
    {
        auto &st = tc_state();
        tt::SysvScopedLock lk(st.mu);
        auto iit = st.ifcs.find(ifc);
        if (iit == st.ifcs.end()) return ERROR_INVALID_HANDLE;
        if (!eh) {
            std::vector<HANDLE> snap_flows;
            if (!tt::try_vec_grow(snap_flows, iit->second.flows.size())) return ERROR_NOT_ENOUGH_MEMORY;
            snap_flows = iit->second.flows;
            if (!tt::try_hash_insert_probe(st.enums)) return ERROR_NOT_ENOUGH_MEMORY;
            eh = (HANDLE)(st.next_h++);
            st.enums.emplace(eh, TcFlowEnumRec{ ifc, 0, std::move(snap_flows) });
        }
        auto eit = st.enums.find(eh);
        if (eit == st.enums.end() || eit->second.ifc != ifc) return ERROR_INVALID_HANDLE;
        ULONG limit = req_cnt ? req_cnt : (ULONG)eit->second.snapshot.size();
        next_idx = eit->second.cursor;
        for (; next_idx < eit->second.snapshot.size() && batch.size() < limit; next_idx++) {
            auto fit = st.flows.find(eit->second.snapshot[next_idx]);
            if (fit != st.flows.end()) {
                std::u16string fn;
                if (!tt::try_str_reserve(fn, fit->second.name.size()) || !tt::try_vec_grow(batch, batch.size() + 1u))
                    return ERROR_NOT_ENOUGH_MEMORY;
                fn = fit->second.name;
                batch.push_back(FlowSnap{ std::move(fn), (ULONG)fit->second.filters.size() });
            }
        }
        if (!tt::checked_mul(batch.size(), sizeof(TcEnumBufHdr_), &need)) return ERROR_INVALID_PARAMETER;
        if (need > 0 && (!buf || avail_sz < need)) {
            short_buf = true;
        } else if (need == 0) {
            st.enums.erase(eit);
            finished = true;
        }
    }
    if (short_buf) {
        *pEnum = eh;
        *pCnt = (ULONG)batch.size();
        *pBufSz = (ULONG)need;
        return ERR_INSUFFICIENT_BUFFER_;
    }
    if (need > 0) {
        if (!tt_mem_writable(buf, need)) return ERROR_INVALID_PARAMETER;
        auto *out = (TcEnumBufHdr_ *)buf;
        for (size_t i = 0; i < batch.size(); i++) {
            memset(&out[i], 0, sizeof(TcEnumBufHdr_));
            out[i].Length = (ULONG)sizeof(TcEnumBufHdr_);
            out[i].OwnerProcessId = tt_win_id(getpid());
            size_t n = std::min(batch[i].name.size(), (size_t)255);
            out[i].FlowNameLength = (USHORT)n;
            if (n) memcpy(out[i].FlowName, batch[i].name.data(), n * sizeof(WCHAR));
            out[i].NumberOfFilters = batch[i].nfilters;
        }
        auto &st = tc_state();
        tt::SysvScopedLock lk(st.mu);
        auto eit = st.enums.find(eh);
        if (eit != st.enums.end()) {
            eit->second.cursor = next_idx;
            if (eit->second.cursor >= eit->second.snapshot.size()) {
                st.enums.erase(eit);
                finished = true;
            }
        } else {
            finished = true;
        }
    }
    *pEnum = finished ? nullptr : eh;
    *pCnt = (ULONG)batch.size();
    *pBufSz = (ULONG)need;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TcGetFlowNameW(HANDLE flow, ULONG sz, WCHAR *name)
{
    if (!name || sz == 0) return ERROR_INVALID_PARAMETER;
    std::u16string nm;
    {
        auto &st = tc_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.flows.find(flow);
        if (it == st.flows.end()) return ERROR_INVALID_HANDLE;
        nm = it->second.name;
    }
    if (sz < nm.size() + 1) return ERR_INSUFFICIENT_BUFFER_;
    size_t bytes = 0;
    if (!tt::checked_mul(nm.size() + 1, sizeof(WCHAR), &bytes) || !tt_mem_writable(name, bytes))
        return ERROR_INVALID_PARAMETER;
    memcpy(name, nm.data(), nm.size() * sizeof(WCHAR));
    name[nm.size()] = 0;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TcGetFlowNameA(HANDLE flow, ULONG sz, char *name)
{
    if (!name || sz == 0) return ERROR_INVALID_PARAMETER;
    std::u16string nm;
    {
        auto &st = tc_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.flows.find(flow);
        if (it == st.flows.end()) return ERROR_INVALID_HANDLE;
        nm = it->second.name;
    }
    if (sz < nm.size() + 1) return ERR_INSUFFICIENT_BUFFER_;
    if (!tt_mem_writable(name, nm.size() + 1)) return ERROR_INVALID_PARAMETER;
    for (size_t i = 0; i < nm.size(); i++) name[i] = (char)(nm[i] & 0x7F);
    name[nm.size()] = 0;
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TcQueryFlowW(const WCHAR *name, const void *guid, ULONG *pSz, void *buf)
{
    std::u16string nm;
    if (!name || !read_wstr_u16(name, nm) || nm.empty() || !guid || !tt_mem_readable(guid, 16) ||
        !pSz || !tt_mem_writable(pSz, 4))
        return ERROR_INVALID_PARAMETER;
    TcGuidKey gk{};
    memcpy(gk.b, guid, 16);
    std::vector<BYTE> val;
    {
        auto &st = tc_state(); tt::SysvScopedLock lk(st.mu);
        bool found_flow = false;
        for (const auto &kv : st.flows) {
            if (kv.second.name == nm) {
                found_flow = true;
                auto pit = kv.second.params.find(gk);
                if (pit == kv.second.params.end()) return ERR_NOT_FOUND_;
                val = pit->second;
                break;
            }
        }
        if (!found_flow) return ERR_NOT_FOUND_;
    }
    ULONG avail = *pSz;
    *pSz = (ULONG)val.size();
    if (!buf || avail < val.size()) return ERR_INSUFFICIENT_BUFFER_;
    if (!val.empty()) {
        if (!tt_mem_writable(buf, val.size())) return ERROR_INVALID_PARAMETER;
        memcpy(buf, val.data(), val.size());
    }
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TcQueryFlowA(const char *name, const void *guid, ULONG *pSz, void *buf)
{
    std::string a;
    if (!name || !read_astr_std(name, a) || a.empty()) return ERROR_INVALID_PARAMETER;
    std::u16string w;
    for (unsigned char ch : a) w.push_back((char16_t)ch);
    return tt_TcQueryFlowW((const WCHAR *)w.c_str(), guid, pSz, buf);
}

static WINAPI ULONG tt_TcSetFlowW(const WCHAR *name, const void *guid, ULONG sz, const void *buf)
{
    std::u16string nm;
    if (!name || !read_wstr_u16(name, nm) || nm.empty() || !guid || !tt_mem_readable(guid, 16))
        return ERROR_INVALID_PARAMETER;
    if (sz > 0 && (!buf || !tt_mem_readable(buf, sz))) return ERROR_INVALID_PARAMETER;
    TcGuidKey gk{};
    memcpy(gk.b, guid, 16);
    std::vector<BYTE> data;
    if (sz > 0) {
        if (!tt::try_vec_grow(data, sz)) return ERROR_NOT_ENOUGH_MEMORY;
        data.assign((const BYTE *)buf, (const BYTE *)buf + sz);
    }
    auto &st = tc_state();
    tt::SysvScopedLock lk(st.mu);
    for (auto &kv : st.flows) {
        if (kv.second.name == nm) {
            kv.second.params[gk] = std::move(data);
            return ERROR_SUCCESS;
        }
    }
    return ERR_NOT_FOUND_;
}

static WINAPI ULONG tt_TcSetFlowA(const char *name, const void *guid, ULONG sz, const void *buf)
{
    std::string a;
    if (!name || !read_astr_std(name, a) || a.empty()) return ERROR_INVALID_PARAMETER;
    std::u16string w;
    for (unsigned char ch : a) w.push_back((char16_t)ch);
    return tt_TcSetFlowW((const WCHAR *)w.c_str(), guid, sz, buf);
}

static WINAPI ULONG tt_TcQueryInterface(HANDLE ifc, const void *guid, BYTE notify, ULONG *pSz, void *buf)
{
    (void)notify;
    if (!guid || !tt_mem_readable(guid, 16) || !pSz || !tt_mem_writable(pSz, 4)) return ERROR_INVALID_PARAMETER;
    TcGuidKey gk{};
    memcpy(gk.b, guid, 16);
    std::vector<BYTE> val;
    {
        auto &st = tc_state(); tt::SysvScopedLock lk(st.mu);
        auto it = st.ifcs.find(ifc);
        if (it == st.ifcs.end()) return ERROR_INVALID_HANDLE;
        auto pit = it->second.params.find(gk);
        if (pit == it->second.params.end()) return ERR_NOT_FOUND_;
        val = pit->second;
    }
    ULONG avail = *pSz;
    *pSz = (ULONG)val.size();
    if (!buf || avail < val.size()) return ERR_INSUFFICIENT_BUFFER_;
    if (!val.empty()) {
        if (!tt_mem_writable(buf, val.size())) return ERROR_INVALID_PARAMETER;
        memcpy(buf, val.data(), val.size());
    }
    return ERROR_SUCCESS;
}

static WINAPI ULONG tt_TcSetInterface(HANDLE ifc, const void *guid, ULONG sz, const void *buf)
{
    if (!guid || !tt_mem_readable(guid, 16)) return ERROR_INVALID_PARAMETER;
    if (sz > 0 && (!buf || !tt_mem_readable(buf, sz))) return ERROR_INVALID_PARAMETER;
    TcGuidKey gk{};
    memcpy(gk.b, guid, 16);
    std::vector<BYTE> data;
    if (sz > 0) {
        if (!tt::try_vec_grow(data, sz)) return ERROR_NOT_ENOUGH_MEMORY;
        data.assign((const BYTE *)buf, (const BYTE *)buf + sz);
    }
    auto &st = tc_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.ifcs.find(ifc);
    if (it == st.ifcs.end()) return ERROR_INVALID_HANDLE;
    it->second.params[gk] = std::move(data);
    return ERROR_SUCCESS;
}

} // anonymous namespace

/* ============================================================================
 * Export Tables (11 DLLs, 100% Wine .spec coverage)
 * ============================================================================ */

TT_EXPORTS("snmpapi", snmpapi_api,
    TT_X(SnmpSvcAddrIsIpx),
    TT_X(SnmpSvcAddrToSocket),
    TT_X(SnmpSvcBufRevAndCpy),
    TT_X(SnmpSvcBufRevInPlace),
    TT_X(SnmpSvcDecodeMessage),
    TT_X(SnmpSvcEncodeMessage),
    TT_X(SnmpSvcGenerateAuthFailTrap),
    TT_X(SnmpSvcGenerateColdStartTrap),
    TT_X(SnmpSvcGenerateLinkDownTrap),
    TT_X(SnmpSvcGenerateLinkUpTrap),
    TT_X(SnmpSvcGenerateTrap),
    TT_X(SnmpSvcGenerateWarmStartTrap),
    TT_X(SnmpSvcGetEnterpriseOID),
    TT_X(SnmpSvcGetUptime),
    TT_X(SnmpSvcInitUptime),
    TT_X(SnmpSvcReleaseMessage),
    TT_X(SnmpSvcReportEvent),
    TT_X(SnmpSvcSetLogLevel),
    TT_X(SnmpSvcSetLogType),
    TT_X(SnmpUtilAnsiToUnicode),
    TT_X(SnmpUtilAsnAnyCpy),
    TT_X(SnmpUtilAsnAnyFree),
    TT_X(SnmpUtilDbgPrint),
    TT_X(SnmpUtilIdsToA),
    TT_X(SnmpUtilMemAlloc),
    TT_X(SnmpUtilMemFree),
    TT_X(SnmpUtilMemReAlloc),
    TT_X(SnmpUtilOctetsCmp),
    TT_X(SnmpUtilOctetsCpy),
    TT_X(SnmpUtilOctetsFree),
    TT_X(SnmpUtilOctetsNCmp),
    TT_X(SnmpUtilOidAppend),
    TT_X(SnmpUtilOidCmp),
    TT_X(SnmpUtilOidCpy),
    TT_X(SnmpUtilOidFree),
    TT_X(SnmpUtilOidNCmp),
    TT_X(SnmpUtilOidToA),
    TT_X(SnmpUtilPrintAsnAny),
    TT_X(SnmpUtilPrintOid),
    TT_X(SnmpUtilStrlenW),
    TT_X(SnmpUtilUnicodeToAnsi),
    TT_X(SnmpUtilVarBindCpy),
    TT_X(SnmpUtilVarBindFree),
    TT_X(SnmpUtilVarBindListCpy),
    TT_X(SnmpUtilVarBindListFree))

TT_EXPORTS("wsnmp32", wsnmp32_api,
    TT_X(SnmpGetTranslateMode),
    TT_X(SnmpSetTranslateMode),
    TT_X(SnmpGetRetransmitMode),
    TT_X(SnmpSetRetransmitMode),
    TT_X(SnmpGetTimeout),
    TT_X(SnmpSetTimeout),
    TT_X(SnmpSetRetry),
    TT_X(SnmpGetRetry),
    { "_SnmpConveyAgentAddress@4", (void *)tt_wsnmp_ConveyAgentAddress },
    { "_SnmpSetAgentAddress@4",    (void *)tt_wsnmp_SetAgentAddress },
    TT_X(SnmpGetVendorInfo),
    TT_X(SnmpStartup),
    TT_X(SnmpCleanup),
    TT_X(SnmpOpen),
    TT_X(SnmpClose),
    TT_X(SnmpSendMsg),
    TT_X(SnmpRecvMsg),
    TT_X(SnmpRegister),
    TT_X(SnmpCreateSession),
    TT_X(SnmpListen),
    TT_X(SnmpCancelMsg),
    TT_X(SnmpStrToEntity),
    TT_X(SnmpEntityToStr),
    TT_X(SnmpFreeEntity),
    TT_X(SnmpSetPort),
    TT_X(SnmpStrToContext),
    TT_X(SnmpContextToStr),
    TT_X(SnmpFreeContext),
    TT_X(SnmpCreatePdu),
    TT_X(SnmpGetPduData),
    TT_X(SnmpSetPduData),
    TT_X(SnmpDuplicatePdu),
    TT_X(SnmpFreePdu),
    TT_X(SnmpCreateVbl),
    TT_X(SnmpDuplicateVbl),
    TT_X(SnmpFreeVbl),
    TT_X(SnmpCountVbl),
    TT_X(SnmpGetVb),
    TT_X(SnmpSetVb),
    TT_X(SnmpDeleteVb),
    TT_X(SnmpFreeDescriptor),
    TT_X(SnmpEncodeMsg),
    TT_X(SnmpDecodeMsg),
    TT_X(SnmpStrToOid),
    TT_X(SnmpOidToStr),
    TT_X(SnmpOidCopy),
    TT_X(SnmpOidCompare),
    TT_X(SnmpGetLastError))

TT_EXPORTS("inetmib1", inetmib1_api,
    TT_X(SnmpExtensionInit),
    TT_X(SnmpExtensionInitEx),
    TT_X(SnmpExtensionQuery),
    TT_X(SnmpExtensionTrap))

TT_EXPORTS("mgmtapi", mgmtapi_api,
    TT_X(SnmpMgrClose),
    TT_X(SnmpMgrCtl),
    TT_X(SnmpMgrGetTrap),
    TT_X(SnmpMgrGetTrapEx),
    TT_X(SnmpMgrOidToStr),
    TT_X(SnmpMgrOpen),
    TT_X(SnmpMgrRequest),
    TT_X(SnmpMgrStrToOid),
    TT_X(SnmpMgrTrapListen))

TT_EXPORTS("wsdapi", wsdapi_api,
    TT_X(WSDAddFirewallCheck),
    TT_X(WSDAllocateLinkedMemory),
    TT_X(WSDAttachLinkedMemory),
    TT_X(WSDCancelNetworkChangeNotify),
    TT_X(WSDCompareEndpoints),
    TT_X(WSDCopyEndpoint),
    TT_X(WSDCopyNameList),
    TT_X(WSDCreateDeviceHost),
    TT_X(WSDCreateDeviceHost2),
    TT_X(WSDCreateDeviceHostAdvanced),
    TT_X(WSDCreateDeviceProxy),
    TT_X(WSDCreateDeviceProxy2),
    TT_X(WSDCreateDeviceProxyAdvanced),
    TT_X(WSDCreateDiscoveryProvider),
    TT_X(WSDCreateDiscoveryProvider2),
    TT_X(WSDCreateDiscoveryPublisher),
    TT_X(WSDCreateDiscoveryPublisher2),
    TT_X(WSDCreateHttpAddress),
    TT_X(WSDCreateHttpMessageParameters),
    TT_X(WSDCreateHttpTransport),
    TT_X(WSDCreateMetadataAgent),
    TT_X(WSDCreateOutboundAttachment),
    TT_X(WSDCreateUdpAddress),
    TT_X(WSDCreateUdpMessageParameters),
    TT_X(WSDCreateUdpTransport),
    TT_X(WSDDetachLinkedMemory),
    TT_X(WSDFreeLinkedMemory),
    TT_X(WSDGenerateFault),
    TT_X(WSDGenerateFaultEx),
    TT_X(WSDGenerateRandomDelay),
    TT_X(WSDGetConfigurationOption),
    TT_X(WSDNotifyNetworkChange),
    TT_X(WSDProcessFault),
    TT_X(WSDRemoveFirewallCheck),
    TT_X(WSDSetConfigurationOption),
    TT_X(WSDUriDecode),
    TT_X(WSDUriEncode),
    TT_X(WSDXMLAddChild),
    TT_X(WSDXMLAddSibling),
    TT_X(WSDXMLBuildAnyForSingleElement),
    TT_X(WSDXMLCleanupElement),
    TT_X(WSDXMLCompareNames),
    TT_X(WSDXMLCreateContext),
    TT_X(WSDXMLGetNameFromBuiltinNamespace),
    TT_X(WSDXMLGetValueFromAny))

TT_EXPORTS("clusapi", clusapi_api,
    TT_X(AddClusterResourceDependency),
    TT_X(AddClusterResourceNode),
    TT_X(BackupClusterDatabase),
    TT_X(CanResourceBeDependent),
    TT_X(ChangeClusterResourceGroup),
    TT_X(CloseCluster),
    TT_X(CloseClusterGroup),
    TT_X(CloseClusterNetInterface),
    TT_X(CloseClusterNetwork),
    TT_X(CloseClusterNode),
    TT_X(CloseClusterNotifyPort),
    TT_X(CloseClusterResource),
    TT_X(ClusterCloseEnum),
    TT_X(ClusterControl),
    TT_X(ClusterEnum),
    TT_X(ClusterGetEnumCount),
    TT_X(ClusterGroupCloseEnum),
    TT_X(ClusterGroupControl),
    TT_X(ClusterGroupEnum),
    TT_X(ClusterGroupGetEnumCount),
    TT_X(ClusterGroupOpenEnum),
    TT_X(ClusterNetInterfaceControl),
    TT_X(ClusterNetworkCloseEnum),
    TT_X(ClusterNetworkControl),
    TT_X(ClusterNetworkEnum),
    TT_X(ClusterNetworkGetEnumCount),
    TT_X(ClusterNetworkOpenEnum),
    TT_X(ClusterNodeCloseEnum),
    TT_X(ClusterNodeControl),
    TT_X(ClusterNodeEnum),
    TT_X(ClusterNodeGetEnumCount),
    TT_X(ClusterNodeOpenEnum),
    TT_X(ClusterOpenEnum),
    TT_X(ClusterRegCloseKey),
    TT_X(ClusterRegCreateKey),
    TT_X(ClusterRegDeleteKey),
    TT_X(ClusterRegDeleteValue),
    TT_X(ClusterRegEnumKey),
    TT_X(ClusterRegEnumValue),
    TT_X(ClusterRegGetKeySecurity),
    TT_X(ClusterRegOpenKey),
    TT_X(ClusterRegQueryInfoKey),
    TT_X(ClusterRegQueryValue),
    TT_X(ClusterRegSetKeySecurity),
    TT_X(ClusterRegSetValue),
    TT_X(ClusterResourceCloseEnum),
    TT_X(ClusterResourceControl),
    TT_X(ClusterResourceEnum),
    TT_X(ClusterResourceGetEnumCount),
    TT_X(ClusterResourceOpenEnum),
    TT_X(ClusterResourceTypeCloseEnum),
    TT_X(ClusterResourceTypeControl),
    TT_X(ClusterResourceTypeEnum),
    TT_X(ClusterResourceTypeGetEnumCount),
    TT_X(ClusterResourceTypeOpenEnum),
    TT_X(CreateClusterGroup),
    TT_X(CreateClusterNotifyPort),
    TT_X(CreateClusterResource),
    TT_X(CreateClusterResourceType),
    TT_X(DeleteClusterGroup),
    TT_X(DeleteClusterResource),
    TT_X(DeleteClusterResourceType),
    TT_X(EvictClusterNode),
    TT_X(EvictClusterNodeEx),
    TT_X(FailClusterResource),
    TT_X(GetClusterFromGroup),
    TT_X(GetClusterFromNetInterface),
    TT_X(GetClusterFromNetwork),
    TT_X(GetClusterFromNode),
    TT_X(GetClusterFromResource),
    TT_X(GetClusterGroupKey),
    TT_X(GetClusterGroupState),
    TT_X(GetClusterInformation),
    TT_X(GetClusterKey),
    TT_X(GetClusterNetInterface),
    TT_X(GetClusterNetInterfaceKey),
    TT_X(GetClusterNetInterfaceState),
    TT_X(GetClusterNetworkId),
    TT_X(GetClusterNetworkKey),
    TT_X(GetClusterNetworkState),
    TT_X(GetClusterNodeId),
    TT_X(GetClusterNodeKey),
    TT_X(GetClusterNodeState),
    TT_X(GetClusterNotify),
    TT_X(GetClusterQuorumResource),
    TT_X(GetClusterResourceKey),
    TT_X(GetClusterResourceNetworkName),
    TT_X(GetClusterResourceState),
    TT_X(GetClusterResourceTypeKey),
    TT_X(GetNodeClusterState),
    TT_X(MoveClusterGroup),
    TT_X(OfflineClusterGroup),
    TT_X(OfflineClusterResource),
    TT_X(OnlineClusterGroup),
    TT_X(OnlineClusterResource),
    TT_X(OpenCluster),
    TT_X(OpenClusterGroup),
    TT_X(OpenClusterNetInterface),
    TT_X(OpenClusterNetwork),
    TT_X(OpenClusterNode),
    TT_X(OpenClusterResource),
    TT_X(PauseClusterNode),
    TT_X(RegisterClusterNotify),
    TT_X(RemoveClusterResourceDependency),
    TT_X(RemoveClusterResourceNode),
    TT_X(RestoreClusterDatabase),
    TT_X(ResumeClusterNode),
    TT_X(SetClusterGroupName),
    TT_X(SetClusterGroupNodeList),
    TT_X(SetClusterName),
    TT_X(SetClusterNetworkName),
    TT_X(SetClusterNetworkPriorityOrder),
    TT_X(SetClusterQuorumResource),
    TT_X(SetClusterResourceName),
    TT_X(SetClusterServiceAccountPassword)
)

TT_EXPORTS("ndfapi", ndfapi_api,
    { "DllCanUnloadNow",    (void *)tt_ndf_DllCanUnloadNow },
    { "DllGetClassObject",  (void *)tt_ndf_DllGetClassObject },
    { "DllRegisterServer",  (void *)tt_ndf_DllRegisterServer },
    { "DllUnregisterServer",(void *)tt_ndf_DllUnregisterServer },
    TT_X(NdfCancelIncident),
    TT_X(NdfCloseIncident),
    TT_X(NdfCreateConnectivityIncident),
    TT_X(NdfCreateDNSIncident),
    TT_X(NdfCreateGroupingIncident),
    TT_X(NdfCreateInboundIncident),
    TT_X(NdfCreateIncident),
    TT_X(NdfCreateNetConnectionIncident),
    TT_X(NdfCreatePnrpIncident),
    TT_X(NdfCreateSharingIncident),
    TT_X(NdfCreateWebIncident),
    TT_X(NdfCreateWebIncidentEx),
    TT_X(NdfCreateWinSockIncident),
    TT_X(NdfDiagnoseIncident),
    TT_X(NdfExecuteDiagnosis),
    TT_X(NdfGetTraceFile),
    TT_X(NdfRepairIncident),
    TT_X(NdfRepairIncidentEx),
    TT_X(NdfRunDllDiagnoseIncident),
    TT_X(NdfRunDllDiagnoseNetConnectionIncident),
    TT_X(NdfRunDllDiagnoseWithAnswerFile),
    TT_X(NdfRunDllDuplicateIPDefendingSystem),
    TT_X(NdfRunDllDuplicateIPOffendingSystem),
    TT_X(NdfRunDllHelpTopic)
)

TT_EXPORTS("query", query_api,
    { "_AbortMerges@16",                (void *)tt_QueryAbortMerges },
    TT_X(BeginCacheTransaction),
    TT_X(BindIFilterFromStorage),
    TT_X(BindIFilterFromStream),
    TT_X(CICreateCommand),
    TT_X(CIGetGlobalPropertyList),
    TT_X(CIMakeICommand),
    TT_X(CIRestrictionToFullTree),
    TT_X(CIState),
    TT_X(CiSvcMain),
    TT_X(CollectCIISAPIPerformanceData),
    TT_X(CollectCIPerformanceData),
    TT_X(CollectFILTERPerformanceData),
    TT_X(CreateSecurityStore),
    { "DllCanUnloadNow",                (void *)tt_ndf_DllCanUnloadNow },
    { "DllGetClassObject",              (void *)tt_ndf_DllGetClassObject },
    { "DllRegisterServer",              (void *)tt_ndf_DllRegisterServer },
    { "DllUnregisterServer",            (void *)tt_ndf_DllUnregisterServer },
    TT_X(DoneCIISAPIPerformanceData),
    TT_X(DoneCIPerformanceData),
    TT_X(DoneFILTERPerformanceData),
    TT_X(EndCacheTransaction),
    { "_ForceMasterMerge@16",           (void *)tt_QueryForceMasterMerge },
    TT_X(FsCiShutdown),
    TT_X(InitializeCIISAPIPerformanceData),
    TT_X(InitializeCIPerformanceData),
    TT_X(InitializeFILTERPerformanceData),
    { "_LoadBHIFilter@16",              (void *)tt_QueryLoadBHIFilter },
    TT_X(LoadBinaryFilter),
    TT_X(LoadIFilter),
    TT_X(LoadTextFilter),
    { "LocateCatalogs",                 (void *)tt_LocateCatalogsW },
    TT_X(LocateCatalogsA),
    TT_X(LocateCatalogsW),
    TT_X(SetCatalogState),
    TT_X(SetupCache),
    TT_X(SetupCacheEx),
    { "_StartFWCiSvcWork@12",           (void *)tt_StartFWCiSvcWork },
    { "_StopFWCiSvcWork@16",            (void *)tt_StopFWCiSvcWork },
    TT_X(SvcEntry_CiSvc)
)

TT_EXPORTS("mprapi", mprapi_api,
    TT_X(CompressPhoneNumber),
    TT_X(MprAdminBufferFree),
    TT_X(MprAdminConnectionClearStats),
    TT_X(MprAdminConnectionEnum),
    TT_X(MprAdminConnectionGetInfo),
    TT_X(MprAdminDeregisterConnectionNotification),
    TT_X(MprAdminDeviceEnum),
    TT_X(MprAdminEstablishDomainRasServer),
    TT_X(MprAdminGetErrorString),
    TT_X(MprAdminGetPDCServer),
    TT_X(MprAdminInterfaceConnect),
    TT_X(MprAdminInterfaceCreate),
    TT_X(MprAdminInterfaceDelete),
    TT_X(MprAdminInterfaceDeviceGetInfo),
    TT_X(MprAdminInterfaceDeviceSetInfo),
    TT_X(MprAdminInterfaceDisconnect),
    TT_X(MprAdminInterfaceEnum),
    TT_X(MprAdminInterfaceGetCredentials),
    TT_X(MprAdminInterfaceGetCredentialsEx),
    TT_X(MprAdminInterfaceGetHandle),
    TT_X(MprAdminInterfaceGetInfo),
    TT_X(MprAdminInterfaceQueryUpdateResult),
    TT_X(MprAdminInterfaceSetCredentials),
    TT_X(MprAdminInterfaceSetCredentialsEx),
    TT_X(MprAdminInterfaceSetInfo),
    TT_X(MprAdminInterfaceTransportAdd),
    TT_X(MprAdminInterfaceTransportGetInfo),
    TT_X(MprAdminInterfaceTransportRemove),
    TT_X(MprAdminInterfaceTransportSetInfo),
    TT_X(MprAdminInterfaceUpdatePhonebookInfo),
    TT_X(MprAdminInterfaceUpdateRoutes),
    TT_X(MprAdminIsDomainRasServer),
    TT_X(MprAdminIsServiceRunning),
    { "MprAdminMIBBufferFree",                          (void *)tt_MprAdminBufferFree },
    TT_X(MprAdminMIBEntryCreate),
    TT_X(MprAdminMIBEntryDelete),
    TT_X(MprAdminMIBEntryGet),
    TT_X(MprAdminMIBEntryGetFirst),
    TT_X(MprAdminMIBEntryGetNext),
    TT_X(MprAdminMIBEntrySet),
    TT_X(MprAdminMIBServerConnect),
    TT_X(MprAdminMIBServerDisconnect),
    TT_X(MprAdminPortClearStats),
    TT_X(MprAdminPortDisconnect),
    TT_X(MprAdminPortEnum),
    TT_X(MprAdminPortGetInfo),
    TT_X(MprAdminPortReset),
    TT_X(MprAdminRegisterConnectionNotification),
    TT_X(MprAdminSendUserMessage),
    TT_X(MprAdminServerConnect),
    TT_X(MprAdminServerDisconnect),
    TT_X(MprAdminServerGetCredentials),
    TT_X(MprAdminServerGetInfo),
    TT_X(MprAdminServerSetCredentials),
    TT_X(MprAdminTransportCreate),
    TT_X(MprAdminTransportGetInfo),
    TT_X(MprAdminTransportSetInfo),
    TT_X(MprAdminUpgradeUsers),
    TT_X(MprAdminUserClose),
    TT_X(MprAdminUserGetInfo),
    TT_X(MprAdminUserOpen),
    TT_X(MprAdminUserRead),
    TT_X(MprAdminUserReadProfFlags),
    TT_X(MprAdminUserServerConnect),
    TT_X(MprAdminUserServerDisconnect),
    TT_X(MprAdminUserSetInfo),
    TT_X(MprAdminUserWrite),
    TT_X(MprAdminUserWriteProfFlags),
    { "MprConfigBufferFree",                            (void *)tt_MprAdminBufferFree },
    TT_X(MprConfigGetFriendlyName),
    TT_X(MprConfigGetGuidName),
    TT_X(MprConfigInterfaceCreate),
    TT_X(MprConfigInterfaceDelete),
    TT_X(MprConfigInterfaceEnum),
    TT_X(MprConfigInterfaceGetHandle),
    TT_X(MprConfigInterfaceGetInfo),
    TT_X(MprConfigInterfaceSetInfo),
    TT_X(MprConfigInterfaceTransportAdd),
    TT_X(MprConfigInterfaceTransportEnum),
    TT_X(MprConfigInterfaceTransportGetHandle),
    TT_X(MprConfigInterfaceTransportGetInfo),
    TT_X(MprConfigInterfaceTransportRemove),
    TT_X(MprConfigInterfaceTransportSetInfo),
    TT_X(MprConfigServerBackup),
    TT_X(MprConfigServerConnect),
    TT_X(MprConfigServerDisconnect),
    TT_X(MprConfigServerGetInfo),
    TT_X(MprConfigServerInstall),
    TT_X(MprConfigServerRefresh),
    TT_X(MprConfigServerRestore),
    TT_X(MprConfigTransportCreate),
    TT_X(MprConfigTransportDelete),
    TT_X(MprConfigTransportEnum),
    TT_X(MprConfigTransportGetHandle),
    TT_X(MprConfigTransportGetInfo),
    TT_X(MprConfigTransportSetInfo),
    TT_X(MprDomainQueryAccess),
    TT_X(MprDomainQueryRasServer),
    TT_X(MprDomainRegisterRasServer),
    TT_X(MprDomainSetAccess),
    TT_X(MprGetUsrParams),
    TT_X(MprInfoBlockAdd),
    TT_X(MprInfoBlockFind),
    TT_X(MprInfoBlockQuerySize),
    TT_X(MprInfoBlockRemove),
    TT_X(MprInfoBlockSet),
    TT_X(MprInfoCreate),
    TT_X(MprInfoDelete),
    TT_X(MprInfoDuplicate),
    TT_X(MprInfoRemoveAll),
    TT_X(MprPortSetUsage),
    TT_X(MprSetupIpInIpInterfaceFriendlyNameCreate),
    TT_X(MprSetupIpInIpInterfaceFriendlyNameDelete),
    TT_X(MprSetupIpInIpInterfaceFriendlyNameEnum),
    { "MprSetupIpInIpInterfaceFriendlyNameFree",        (void *)tt_MprAdminBufferFree },
    { "RasAdminBufferFree",                             (void *)tt_MprAdminBufferFree },
    TT_X(RasAdminConnectionClearStats),
    TT_X(RasAdminConnectionEnum),
    TT_X(RasAdminConnectionGetInfo),
    TT_X(RasAdminGetPDCServer),
    { "RasAdminIsServiceRunning",                       (void *)tt_MprAdminIsServiceRunning },
    TT_X(RasAdminPortClearStats),
    TT_X(RasAdminPortDisconnect),
    TT_X(RasAdminPortEnum),
    TT_X(RasAdminPortGetInfo),
    TT_X(RasAdminPortReset),
    TT_X(RasAdminServerConnect),
    TT_X(RasAdminServerDisconnect),
    TT_X(RasAdminUserGetInfo),
    TT_X(RasAdminUserSetInfo),
    TT_X(RasPrivilegeAndCallBackNumber)
)

TT_EXPORTS("msports", msports_api,
    TT_X(ComDBClaimNextFreePort),
    TT_X(ComDBClaimPort),
    TT_X(ComDBClose),
    TT_X(ComDBGetCurrentPortUsage),
    TT_X(ComDBOpen),
    TT_X(ComDBReleasePort),
    TT_X(ComDBResizeDatabase),
    TT_X(ParallelPortPropPageProvider),
    TT_X(PortsClassInstaller),
    TT_X(SerialDisplayAdvancedSettings),
    TT_X(SerialPortPropPageProvider)
)

TT_EXPORTS("traffic", traffic_api,
    TT_X(TcAddClassMap),
    TT_X(TcAddFilter),
    TT_X(TcAddFlow),
    TT_X(TcCloseInterface),
    TT_X(TcDeleteFilter),
    TT_X(TcDeleteFlow),
    TT_X(TcDeregisterClient),
    TT_X(TcEnumerateFlows),
    TT_X(TcEnumerateInterfaces),
    TT_X(TcGetFlowNameA),
    TT_X(TcGetFlowNameW),
    TT_X(TcModifyFlow),
    TT_X(TcOpenInterfaceA),
    TT_X(TcOpenInterfaceW),
    TT_X(TcQueryFlowA),
    TT_X(TcQueryFlowW),
    TT_X(TcQueryInterface),
    TT_X(TcRegisterClient),
    TT_X(TcSetFlowA),
    TT_X(TcSetFlowW),
    TT_X(TcSetInterface)
)
