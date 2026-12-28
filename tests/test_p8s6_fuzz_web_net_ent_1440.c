/*
 * Phase 8 Pass 1 Suite 6 (p8s6): 3-Stage Win11 26100 vs Titania Differential Fuzzer
 * Newly Implemented Web / Network / Enterprise Stubs (27 target src/ files).
 *
 * Target 27 src/ files:
 *   httpapi.cpp, ws2_32.cpp, ws2_32_sock.cpp, ws2_32_ws1.cpp, dnsapi.cpp, iphlpapi.cpp,
 *   qwave.cpp, wldap32.cpp, rasapi32.cpp, rasapi32_pbk.cpp, wlanapi.cpp, mpr.cpp,
 *   qmgr.cpp, snmp_net_ext.cpp, webservices_channel.cpp, urlmon.cpp, msxml.cpp,
 *   ieframe_webbrowser.cpp, mshtml_dom.cpp, mshtml_doc.cpp, mshtml_location.cpp,
 *   mshtml_events.cpp, p2_web_script_classes.cpp, p2_web_mshtml_classes.cpp,
 *   p2_web_ext.cpp, wmi.cpp, odbc32.cpp.
 *
 * Pools:
 *   http_net - httpapi (ServiceConfig, FindUrlGroupId, FragmentCache, DemandStart,
 *              DelegateRequest), ws2 (>IOV_MAX datagram, >64 AF_UNIX, multi-CF_DEFER
 *              WSAAccept, WSANSPIoctl, Tcpip4/6_WSH*), iphlpapi (IPv6 TCP ex table,
 *              CrossTimestamp), dnsapi (Ex/ExW/A/UTF8, Raw, ValidateServerArray, wire),
 *              qwave (Flow/Rate/Priority/Fundamentals/TrackClient/Notify/Cancel),
 *              wsdapi + query.dll, wlanapi, mpr, qmgr (BITS), webservices (net.pipe://),
 *              rasapi32 (>8192-line .pbk + change notification).
 *   web_xml  - urlmon (CreateUri, GetPropertyDWORD(ZONE), CreateUriWithFlags, FindMime),
 *              iertutil (GetPropertyName/FromName, Canonicalize, HostAndScheme, Domain,
 *              FastMime*), bcp47langs, msxml (DOMDocument60/NodeList IDispatchEx,
 *              XslProcessor setStartMode/addParameter/addObject), FreeThreadedXMLHTTP60,
 *              IActiveScript::AddTypeLib, XMLParserObj::Run (IXMLNodeFactory),
 *              WebBrowser + mshtml (DOM, form reset, anchor/area URL setters, moveRow,
 *              applyElement, replaceAdjacentText, StyleSheet imports, createPI,
 *              location/history, event dataTransfer, IMarkupServices, IImgCtx::StretchBlt).
 *   wmi_odbc - WMI (CreateClassEnum/Async, ExecNotificationQuery, ExecQuery, Methods),
 *              ODBC (env/dbc/stmt lifecycles, 24+ statement/catalog forwarders, diag,
 *              odbccp32 SQLGetAvailableDriversW/A), wldap32 (init/options/SSPI SASL bind
 *              on loopback mock LDAP server + invalid probes), rasapi32 & mpr lifecycles.
 *
 * Stages:
 *   Stage 1 (seed=0):    Deterministic parameter & boundary sweeps.
 *   Stage 2 (seeds=16):  Stateful multi-step lifecycles (24 steps/seed default).
 *   Stage 3A (seeds=16): Mutated static structured blobs via sf_mutate_blob.
 *   Stage 3B (step=9999): 150ms multi-threaded concurrency stress per pool.
 */

#define SF_DEFAULT_SEEDS 16u
#define SF_DEFAULT_STEPS 24u
#define SF_HEAVY_SEEDS   128u
#define COBJMACROS

#include "seq_fuzz_common.h"

#include <http.h>
#include <qos2.h>
#include <webservices.h>
#include <ole2.h>
#include <oleauto.h>
#include <oaidl.h>
#include <activscp.h>
#include <wbemcli.h>
#include <exdisp.h>
#include <exdispid.h>
#include <ocidl.h>
#include <mshtml.h>
#include <wchar.h>

#define VSLOT(obj, idx, fn_t) ((fn_t)(*(void ***)(obj))[(idx)])

#define DEF_GUID(name, l, w1, w2, b1,b2,b3,b4,b5,b6,b7,b8) \
    static const GUID name = { l, w1, w2, { b1,b2,b3,b4,b5,b6,b7,b8 } }

/* =========================================================================
 * Portable Structs & Dynamic API Table (x64 & i386 & Win11 26100)
 * ========================================================================= */

typedef struct {
    unsigned short sun_family;
    char sun_path[108];
} P8_SOCKADDR_UN;

/* DNS structs matching Win11 26100 x64/x86 layout */
typedef struct {
    void *pNext;
    void *pName;
    WORD  wType;
    WORD  wDataLength;
    DWORD Flags;
    DWORD dwTtl;
    DWORD dwReserved;
    union {
        DWORD A;
        BYTE  AAAA[16];
    } Data;
} P8_DNS_REC;

typedef struct {
    ULONG        Version;
    const WCHAR *QueryName;
    WORD         QueryType;
    ULONG64      QueryOptions;
    void        *pDnsServerList;
    ULONG        InterfaceIndex;
    void        *pQueryCompletionCallback;
    void        *pQueryContext;
} P8_DNS_QUERY_REQ;

typedef struct {
    ULONG       Version;
    LONG        QueryStatus;
    ULONG64     QueryOptions;
    P8_DNS_REC *pQueryRecords;
    void       *Reserved;
} P8_DNS_QUERY_RES;

typedef struct {
    const void *pName;
    WORD        wType;
    WORD        wPad;
    DWORD       Flags;
    DWORD       Status;
    P8_DNS_REC *pAnswerRecords;
    P8_DNS_REC *pAliasRecords;
    P8_DNS_REC *pAdditionalRecords;
    P8_DNS_REC *pAuthorityRecords;
    void       *pServerList;
} P8_DNS_QUERY_INFO;

typedef struct {
    DWORD   dwServerType;
    ULONG64 ullFlags;
    WCHAR  *pwszTemplate;
    BYTE    MaxSa[32];
} P8_DNS_CUSTOM_SERVER;

typedef struct {
    ULONG       version;
    LONG        queryStatus;
    ULONG64     queryOptions;
    ULONG64     queryRawOptions;
    ULONG64     responseFlags;
    ULONG       queryRawResponseSize;
    BYTE       *queryRawResponse;
    P8_DNS_REC *queryRecords;
    ULONG       protocol;
    BYTE        maxSa[32];
} P8_DNS_RAW_RES;

typedef void (WINAPI *p8_dns_raw_cb_t)(void *ctx, P8_DNS_RAW_RES *res);

typedef struct {
    ULONG                 version;
    ULONG                 resultsVersion;
    ULONG                 dnsQueryRawSize;
    BYTE                 *dnsQueryRaw;
    WCHAR                *dnsQueryName;
    USHORT                dnsQueryType;
    ULONG64               queryOptions;
    ULONG                 interfaceIndex;
    p8_dns_raw_cb_t       queryCompletionCallback;
    void                 *queryContext;
    ULONG64               queryRawOptions;
    ULONG                 customServersSize;
    P8_DNS_CUSTOM_SERVER *customServers;
    ULONG                 protocol;
    BYTE                  maxSa[32];
} P8_DNS_RAW_REQ;

typedef struct {
    void *pNext;
    WORD  BufferLength;
    WORD  MessageLength;
    DWORD fTcp;
    DWORD fSwapped;
    int   Socket;
    BYTE  RemoteAddr[32];
    BYTE  MessageHead[12];
    BYTE  MessageBody[512];
} P8_DNS_MSGBUF;

/* WSD fault structs */
typedef struct {
    void        *Space;
    const WCHAR *LocalName;
} P8_WSDXML_NAME;

typedef struct {
    const WCHAR *lang;
    const WCHAR *String;
} P8_WSD_LOC_STR;

typedef struct P8_WSD_LOC_STR_LIST {
    struct P8_WSD_LOC_STR_LIST *Next;
    P8_WSD_LOC_STR             *Element;
} P8_WSD_LOC_STR_LIST;

typedef struct {
    P8_WSDXML_NAME *Value;
    void           *Subcode;
} P8_WSD_FAULT_CODE;

typedef struct {
    P8_WSD_LOC_STR_LIST *Text;
} P8_WSD_FAULT_REASON;

typedef struct {
    P8_WSD_FAULT_CODE   *Code;
    P8_WSD_FAULT_REASON *Reason;
    const WCHAR         *Node;
    const WCHAR         *Role;
    void                *Detail;
} P8_WSD_SOAP_FAULT;

/* RAS phonebook entry v4 (4-byte packed as on Win32) */
#pragma pack(push, 4)
typedef struct {
    DWORD dwSize;
    DWORD dwfOptions;
    DWORD dwCountryID;
    DWORD dwCountryCode;
    WCHAR szAreaCode[11];
    WCHAR szLocalPhoneNumber[129];
    DWORD dwAlternateOffset;
    BYTE  ipaddr[4];
    BYTE  ipaddrDns[4];
    BYTE  ipaddrDnsAlt[4];
    BYTE  ipaddrWins[4];
    BYTE  ipaddrWinsAlt[4];
    DWORD dwFrameSize;
    DWORD dwfNetProtocols;
    DWORD dwFramingProtocol;
    WCHAR szScript[MAX_PATH];
    WCHAR szAutodialDll[MAX_PATH];
    WCHAR szAutodialFunc[MAX_PATH];
    WCHAR szDeviceType[17];
    WCHAR szDeviceName[129];
    WCHAR szX25PadType[33];
    WCHAR szX25Address[201];
    WCHAR szX25Facilities[201];
    WCHAR szX25UserData[201];
    DWORD dwChannels;
    DWORD dwReserved1;
    DWORD dwReserved2;
} P8_RASENTRYW_V4;

typedef struct {
    DWORD dwSize;
    WCHAR szEntryName[257];
} P8_RASENTRYNAMEW;
#pragma pack(pop)

/* ODBC types */
typedef short          P8_SQLRETURN;
typedef short          P8_SQLSMALLINT;
typedef unsigned short P8_SQLUSMALLINT;
typedef int            P8_SQLINTEGER;
typedef void          *P8_SQLHANDLE;
typedef void          *P8_SQLPOINTER;
typedef intptr_t       P8_SQLLEN;
typedef uintptr_t      P8_SQLULEN;
typedef unsigned char  P8_SQLCHAR;

#define P8_SQL_SUCCESS           0
#define P8_SQL_SUCCESS_WITH_INFO 1
#define P8_SQL_NO_DATA           100
#define P8_SQL_ERROR             (-1)
#define P8_SQL_INVALID_HANDLE    (-2)
#define P8_SQL_HANDLE_ENV        1
#define P8_SQL_HANDLE_DBC        2
#define P8_SQL_HANDLE_STMT       3
#define P8_SQL_NTS               (-3)

/* Dynamic API function pointers */
typedef struct {
    HMODULE h_httpapi;
    HMODULE h_mswsock;
    HMODULE h_iphlpapi;
    HMODULE h_dnsapi;
    HMODULE h_qwave;
    HMODULE h_wsdapi;
    HMODULE h_query;
    HMODULE h_wlanapi;
    HMODULE h_mpr;
    HMODULE h_rasapi;
    HMODULE h_wldap;
    HMODULE h_webservices;
    HMODULE h_urlmon;
    HMODULE h_iertutil;
    HMODULE h_bcp47;
    HMODULE h_combase;
    HMODULE h_odbc;
    HMODULE h_odbccp;
    HMODULE h_oleaut;

    /* httpapi */
    ULONG (WINAPI *HttpInitialize)(HTTPAPI_VERSION, ULONG, PVOID);
    ULONG (WINAPI *HttpTerminate)(ULONG, PVOID);
    ULONG (WINAPI *HttpSetServiceConfiguration)(HANDLE, HTTP_SERVICE_CONFIG_ID, PVOID, ULONG, LPOVERLAPPED);
    ULONG (WINAPI *HttpQueryServiceConfiguration)(HANDLE, HTTP_SERVICE_CONFIG_ID, PVOID, ULONG, PVOID, ULONG, PULONG, LPOVERLAPPED);
    ULONG (WINAPI *HttpDeleteServiceConfiguration)(HANDLE, HTTP_SERVICE_CONFIG_ID, PVOID, ULONG, LPOVERLAPPED);
    ULONG (WINAPI *HttpCreateServerSession)(HTTPAPI_VERSION, PHTTP_SERVER_SESSION_ID, ULONG);
    ULONG (WINAPI *HttpCloseServerSession)(HTTP_SERVER_SESSION_ID);
    ULONG (WINAPI *HttpCreateUrlGroup)(HTTP_SERVER_SESSION_ID, PHTTP_URL_GROUP_ID, ULONG);
    ULONG (WINAPI *HttpCloseUrlGroup)(HTTP_URL_GROUP_ID);
    ULONG (WINAPI *HttpAddUrlToUrlGroup)(HTTP_URL_GROUP_ID, PCWSTR, HTTP_URL_CONTEXT, ULONG);
    ULONG (WINAPI *HttpRemoveUrlFromUrlGroup)(HTTP_URL_GROUP_ID, PCWSTR, ULONG);
    ULONG (WINAPI *HttpSetUrlGroupProperty)(HTTP_URL_GROUP_ID, HTTP_SERVER_PROPERTY, PVOID, ULONG);
    ULONG (WINAPI *HttpCreateRequestQueue)(HTTPAPI_VERSION, PCWSTR, PSECURITY_ATTRIBUTES, ULONG, PHANDLE);
    ULONG (WINAPI *HttpCloseRequestQueue)(HANDLE);
    ULONG (WINAPI *HttpShutdownRequestQueue)(HANDLE);
    ULONG (WINAPI *HttpReceiveHttpRequest)(HANDLE, HTTP_REQUEST_ID, ULONG, PHTTP_REQUEST, ULONG, PULONG, LPOVERLAPPED);
    ULONG (WINAPI *HttpSendHttpResponse)(HANDLE, HTTP_REQUEST_ID, ULONG, PHTTP_RESPONSE, PHTTP_CACHE_POLICY, PULONG, PVOID, ULONG, LPOVERLAPPED, PHTTP_LOG_DATA);
    ULONG (WINAPI *HttpAddFragmentToCache)(HANDLE, PCWSTR, PHTTP_DATA_CHUNK, PHTTP_CACHE_POLICY, LPOVERLAPPED);
    ULONG (WINAPI *HttpReadFragmentFromCache)(HANDLE, PCWSTR, PHTTP_BYTE_RANGE, PVOID, ULONG, PULONG, LPOVERLAPPED);
    ULONG (WINAPI *HttpFlushResponseCache)(HANDLE, PCWSTR, ULONG, LPOVERLAPPED);
    ULONG (WINAPI *HttpWaitForDemandStart)(HANDLE, LPOVERLAPPED);
    ULONG (WINAPI *HttpDelegateRequest)(HANDLE, HANDLE, HTTP_REQUEST_ID, HTTP_URL_GROUP_ID, ULONG);
    ULONG (WINAPI *HttpFindUrlGroupId)(PCWSTR, HANDLE, PHTTP_URL_GROUP_ID);

    /* mswsock WSH */
    int (WINAPI *Tcpip4_WSHGetSocketInformation)(void *, SOCKET, HANDLE, HANDLE, int, int, char *, int *);
    int (WINAPI *Tcpip4_WSHSetSocketInformation)(void *, SOCKET, HANDLE, HANDLE, int, int, char *, int);
    int (WINAPI *Tcpip4_WSHIoctl)(void *, SOCKET, HANDLE, HANDLE, DWORD, void *, DWORD, void *, DWORD, DWORD *, WSAOVERLAPPED *, void *, int *);
    int (WINAPI *Tcpip4_WSHJoinLeaf)(void *, SOCKET, HANDLE, HANDLE, void *, SOCKET, void *, DWORD, void *, void *, void *, void *, DWORD);
    int (WINAPI *Tcpip6_WSHGetSocketInformation)(void *, SOCKET, HANDLE, HANDLE, int, int, char *, int *);
    int (WINAPI *Tcpip6_WSHSetSocketInformation)(void *, SOCKET, HANDLE, HANDLE, int, int, char *, int);
    int (WINAPI *Tcpip6_WSHIoctl)(void *, SOCKET, HANDLE, HANDLE, DWORD, void *, DWORD, void *, DWORD, DWORD *, WSAOVERLAPPED *, void *, int *);
    int (WINAPI *Tcpip6_WSHJoinLeaf)(void *, SOCKET, HANDLE, HANDLE, void *, SOCKET, void *, DWORD, void *, void *, void *, void *, DWORD);

    /* iphlpapi */
    DWORD (WINAPI *AllocateAndGetTcpExTableFromStack)(void **, BOOL, HANDLE, DWORD, DWORD);
    DWORD (WINAPI *CaptureInterfaceHardwareCrossTimestamp)(const uint64_t *, void *);
    DWORD (WINAPI *ConvertInterfaceIndexToLuid)(DWORD, uint64_t *);

    /* dnsapi */
    LONG  (WINAPI *DnsQueryEx)(P8_DNS_QUERY_REQ *, P8_DNS_QUERY_RES *, void *);
    LONG  (WINAPI *DnsQueryExW)(void *);
    LONG  (WINAPI *DnsQueryExA)(void *);
    LONG  (WINAPI *DnsQueryExUTF8)(void *);
    LONG  (WINAPI *DnsQueryRaw)(const P8_DNS_RAW_REQ *, void *);
    LONG  (WINAPI *DnsCancelQueryRaw)(void *);
    void  (WINAPI *DnsQueryRawResultFree)(void *);
    void  (WINAPI *DnsRecordListFree)(void *, int);
    DWORD (WINAPI *DnsValidateServerArray_W)(DWORD, const DWORD *, const WCHAR *);
    DWORD (WINAPI *DnsValidateServerArray_A)(DWORD, const DWORD *, const char *);
    BOOL  (WINAPI *DnsWriteQuestionToBuffer_W)(void *, DWORD *, const WCHAR *, WORD, WORD, BOOL);
    LONG  (WINAPI *DnsExtractRecordsFromMessage_W)(void *, WORD, P8_DNS_REC **);

    /* qwave */
    BOOL (WINAPI *QOSCreateHandle)(QOS_VERSION *, HANDLE *);
    BOOL (WINAPI *QOSCloseHandle)(HANDLE);
    BOOL (WINAPI *QOSAddSocketToFlow)(HANDLE, SOCKET, PSOCKADDR, QOS_TRAFFIC_TYPE, DWORD, PQOS_FLOWID);
    BOOL (WINAPI *QOSRemoveSocketFromFlow)(HANDLE, SOCKET, QOS_FLOWID, DWORD);
    BOOL (WINAPI *QOSSetFlow)(HANDLE, QOS_FLOWID, QOS_SET_FLOW, ULONG, PVOID, DWORD, LPOVERLAPPED);
    BOOL (WINAPI *QOSQueryFlow)(HANDLE, QOS_FLOWID, QOS_QUERY_FLOW, PULONG, PVOID, DWORD, LPOVERLAPPED);
    BOOL (WINAPI *QOSNotifyFlow)(HANDLE, QOS_FLOWID, QOS_NOTIFY_FLOW, PULONG, PVOID, DWORD, LPOVERLAPPED);
    BOOL (WINAPI *QOSCancel)(HANDLE, LPOVERLAPPED);
    BOOL (WINAPI *QOSStartTrackingClient)(HANDLE, PSOCKADDR, DWORD);
    BOOL (WINAPI *QOSStopTrackingClient)(HANDLE, PSOCKADDR, DWORD);

    /* wsdapi & query */
    HRESULT (WINAPI *WSDCreateDeviceHost)(const WCHAR *, void *, void **);
    HRESULT (WINAPI *WSDCreateDeviceHost2)(const WCHAR *, void *, void *, DWORD, void **);
    HRESULT (WINAPI *WSDCreateDeviceProxy)(const WCHAR *, const WCHAR *, void *, void **);
    HRESULT (WINAPI *WSDCreateHttpTransport)(void *, void **);
    HRESULT (WINAPI *WSDCreateUdpTransport)(void **);
    HRESULT (WINAPI *WSDCreateOutboundAttachment)(void **);
    HRESULT (WINAPI *WSDCreateMetadataAgent)(void *, void *, void **);
    HRESULT (WINAPI *WSDGenerateFault)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, void *, void **);
    HRESULT (WINAPI *WSDGenerateFaultEx)(void *, void *, void *, const WCHAR *, void **);
    HRESULT (WINAPI *WSDProcessFault)(const void *, void *, void **);
    void    (WINAPI *WSDFreeLinkedMemory)(void *);
    HRESULT (WINAPI *CIState)(const WCHAR *, const WCHAR *, void *);
    HRESULT (WINAPI *LoadIFilter)(const WCHAR *, void *, void **);

    /* wlanapi */
    DWORD (WINAPI *WlanOpenHandle)(DWORD, void *, DWORD *, HANDLE *);
    DWORD (WINAPI *WlanCloseHandle)(HANDLE, void *);
    void  (WINAPI *WlanFreeMemory)(void *);
    DWORD (WINAPI *WlanEnumInterfaces)(HANDLE, void *, void **);
    DWORD (WINAPI *WlanQueryInterface)(HANDLE, const GUID *, DWORD, void *, DWORD *, void **, DWORD *);
    DWORD (WINAPI *WlanSetInterface)(HANDLE, const GUID *, DWORD, DWORD, const void *, void *);
    DWORD (WINAPI *WlanHostedNetworkSetProperty)(HANDLE, DWORD, DWORD, void *, DWORD *, void *);
    DWORD (WINAPI *WlanHostedNetworkQueryProperty)(HANDLE, DWORD, DWORD *, void **, DWORD *, void *);
    DWORD (WINAPI *WlanHostedNetworkSetSecondaryKey)(HANDLE, DWORD, BYTE *, BOOL, BOOL, DWORD *, void *);
    DWORD (WINAPI *WlanHostedNetworkQuerySecondaryKey)(HANDLE, DWORD *, BYTE **, BOOL *, BOOL *, DWORD *, void *);
    DWORD (WINAPI *WlanHostedNetworkQueryStatus)(HANDLE, void **, void *);

    /* mpr */
    DWORD (WINAPI *I_MprSaveConn)(HANDLE, LPCWSTR, DWORD, LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD);
    DWORD (WINAPI *WNetDirectoryNotifyW)(HWND, LPWSTR, DWORD);
    DWORD (WINAPI *WNetDirectoryNotifyA)(HWND, LPSTR, DWORD);
    DWORD (WINAPI *WNetGetPropertyTextW)(DWORD, DWORD, LPWSTR, LPWSTR, DWORD, DWORD);
    DWORD (WINAPI *WNetGetPropertyTextA)(DWORD, DWORD, LPSTR, LPSTR, DWORD, DWORD);
    DWORD (WINAPI *WNetPropertyDialogW)(HWND, DWORD, DWORD, LPWSTR, DWORD);
    DWORD (WINAPI *WNetOpenEnumW)(DWORD, DWORD, DWORD, void *, HANDLE *);
    DWORD (WINAPI *WNetCloseEnum)(HANDLE);

    /* rasapi32 */
    DWORD (WINAPI *RasGetEntryPropertiesW)(const WCHAR *, const WCHAR *, void *, DWORD *, BYTE *, DWORD *);
    DWORD (WINAPI *RasSetEntryPropertiesW)(const WCHAR *, const WCHAR *, void *, DWORD, BYTE *, DWORD);
    DWORD (WINAPI *RasEnumEntriesW)(const WCHAR *, const WCHAR *, void *, DWORD *, DWORD *);
    DWORD (WINAPI *RasValidateEntryNameW)(const WCHAR *, const WCHAR *);
    DWORD (WINAPI *RasDeleteEntryW)(const WCHAR *, const WCHAR *);
    DWORD (WINAPI *RasRegisterEntryChangeNotification)(const WCHAR *, const WCHAR *, HANDLE, DWORD, void *, HANDLE *);
    DWORD (WINAPI *RasUnregisterEntryChangeNotification)(HANDLE);

    /* wldap32 (__cdecl on Win32!) */
    void *(__cdecl *ldap_initA)(const char *, ULONG);
    void *(__cdecl *ldap_initW)(const WCHAR *, ULONG);
    ULONG (__cdecl *ldap_bind_sA)(void *, char *, char *, ULONG);
    ULONG (__cdecl *ldap_bind_sW)(void *, WCHAR *, WCHAR *, ULONG);
    ULONG (__cdecl *ldap_bindA)(void *, char *, char *, ULONG);
    ULONG (__cdecl *ldap_result)(void *, ULONG, ULONG, void *, void **);
    ULONG (__cdecl *ldap_msgfree)(void *);
    ULONG (__cdecl *ldap_unbind_s)(void *);
    ULONG (__cdecl *ldap_set_option)(void *, int, const void *);
    ULONG (__cdecl *ldap_get_option)(void *, int, void *);
    ULONG (__cdecl *LdapGetLastError)(void);

    /* webservices */
    HRESULT (WINAPI *WsCreateListener)(WS_CHANNEL_TYPE, WS_CHANNEL_BINDING, const WS_LISTENER_PROPERTY *, ULONG, const WS_SECURITY_DESCRIPTION *, WS_LISTENER **, WS_ERROR *);
    HRESULT (WINAPI *WsOpenListener)(WS_LISTENER *, const WS_STRING *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
    HRESULT (WINAPI *WsCloseListener)(WS_LISTENER *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
    HRESULT (WINAPI *WsAbortListener)(WS_LISTENER *, WS_ERROR *);
    void    (WINAPI *WsFreeListener)(WS_LISTENER *);
    HRESULT (WINAPI *WsCreateChannel)(WS_CHANNEL_TYPE, WS_CHANNEL_BINDING, const WS_CHANNEL_PROPERTY *, ULONG, const WS_SECURITY_DESCRIPTION *, WS_CHANNEL **, WS_ERROR *);
    HRESULT (WINAPI *WsCreateChannelForListener)(WS_LISTENER *, const WS_CHANNEL_PROPERTY *, ULONG, WS_CHANNEL **, WS_ERROR *);
    HRESULT (WINAPI *WsAcceptChannel)(WS_LISTENER *, WS_CHANNEL *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
    HRESULT (WINAPI *WsOpenChannel)(WS_CHANNEL *, const WS_ENDPOINT_ADDRESS *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
    HRESULT (WINAPI *WsCloseChannel)(WS_CHANNEL *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
    HRESULT (WINAPI *WsAbortChannel)(WS_CHANNEL *, WS_ERROR *);
    HRESULT (WINAPI *WsShutdownSessionChannel)(WS_CHANNEL *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
    void    (WINAPI *WsFreeChannel)(WS_CHANNEL *);
    HRESULT (WINAPI *WsCreateMessageForChannel)(WS_CHANNEL *, const WS_MESSAGE_PROPERTY *, ULONG, WS_MESSAGE **, WS_ERROR *);
    void    (WINAPI *WsFreeMessage)(WS_MESSAGE *);
    HRESULT (WINAPI *WsSendMessage)(WS_CHANNEL *, WS_MESSAGE *, const WS_MESSAGE_DESCRIPTION *, WS_WRITE_OPTION, const void *, ULONG, const WS_ASYNC_CONTEXT *, WS_ERROR *);
    HRESULT (WINAPI *WsReceiveMessage)(WS_CHANNEL *, WS_MESSAGE *, const WS_MESSAGE_DESCRIPTION **, ULONG, WS_RECEIVE_OPTION, WS_READ_OPTION, WS_HEAP *, void *, ULONG, ULONG *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
    HRESULT (WINAPI *WsCreateHeap)(SIZE_T, SIZE_T, const WS_HEAP_PROPERTY *, ULONG, WS_HEAP **, WS_ERROR *);
    void    (WINAPI *WsFreeHeap)(WS_HEAP *);
    HRESULT (WINAPI *WsCreateXmlReader)(const WS_XML_READER_PROPERTY *, ULONG, WS_XML_READER **, WS_ERROR *);
    HRESULT (WINAPI *WsSetInput)(WS_XML_READER *, const WS_XML_READER_ENCODING *, const WS_XML_READER_INPUT *, const WS_XML_READER_PROPERTY *, ULONG, WS_ERROR *);
    HRESULT (WINAPI *WsReadNode)(WS_XML_READER *, WS_ERROR *);
    void    (WINAPI *WsFreeXmlReader)(WS_XML_READER *);

    /* urlmon & iertutil & bcp47langs & combase */
    HRESULT (WINAPI *CreateUri)(LPCWSTR, DWORD, DWORD_PTR, void **);
    HRESULT (WINAPI *CreateIUriBuilder)(void *, DWORD, DWORD_PTR, void **);
    HRESULT (WINAPI *FindMimeFromData)(void *, LPCWSTR, LPVOID, DWORD, LPCWSTR, DWORD, LPWSTR *, DWORD);
    const WCHAR *(WINAPI *GetPropertyName)(DWORD);
    HRESULT (WINAPI *GetPropertyFromName)(const WCHAR *, DWORD *);
    HRESULT (WINAPI *PrivateCoInternetCanonicalizeIUri)(void *, DWORD, void **);
    HRESULT (WINAPI *UriFromHostAndScheme)(DWORD, const WCHAR *, DWORD, DWORD, DWORD, void **);
    HRESULT (WINAPI *IUriBuilderInternalCreateDomain)(void *, DWORD, WCHAR **);
    HRESULT (WINAPI *FastMimeLookupKnownType)(const WCHAR *, DWORD *);
    HRESULT (WINAPI *FastMimeGetFileExtension)(const WCHAR *, WCHAR *, DWORD);
    DWORD   (WINAPI *CreateStringHashN)(const WCHAR *, DWORD);
    HRESULT (WINAPI *GetPortFromUrlScheme)(DWORD, DWORD *);
    BOOL    (WINAPI *IsDWORDProperty)(DWORD);
    BOOL    (WINAPI *IsStringProperty)(DWORD);
    BOOL    (WINAPI *IsDriveAndNotIPv6)(const WCHAR *, DWORD);
    HRESULT (WINAPI *Bcp47IsWellFormed)(void *, BOOL *);
    HRESULT (WINAPI *Bcp47Normalize)(void *, void **);
    HRESULT (WINAPI *Bcp47FromLcid)(DWORD, void **);
    HRESULT (WINAPI *Bcp47BufferFromLcid)(DWORD, WCHAR *, DWORD *);
    HRESULT (WINAPI *LcidFromBcp47)(void *, DWORD *);
    HRESULT (WINAPI *Bcp47GetDistance)(void *, void *, double *);
    HRESULT (WINAPI *Bcp47GetIsoLanguageCode)(void *, void **);
    HRESULT (WINAPI *Bcp47GetIsoScriptCode)(void *, void **);
    HRESULT (WINAPI *Bcp47GetUnIsoRegionCode)(void *, void **);
    HRESULT (WINAPI *Bcp47GetDirectionality)(void *, DWORD *);
    HRESULT (WINAPI *WindowsCreateString)(LPCWSTR, UINT32, void **);
    HRESULT (WINAPI *WindowsDeleteString)(void *);
    LPCWSTR (WINAPI *WindowsGetStringRawBuffer)(void *, UINT32 *);
    HRESULT (WINAPI *RegisterTypeLibForUser)(ITypeLib *, LPCOLESTR, LPCOLESTR);
    HRESULT (WINAPI *UnRegisterTypeLibForUser)(REFGUID, WORD, WORD, LCID, SYSKIND);

    /* odbc32 & odbccp32 */
    P8_SQLRETURN (WINAPI *SQLAllocHandle)(P8_SQLSMALLINT, P8_SQLHANDLE, P8_SQLHANDLE *);
    P8_SQLRETURN (WINAPI *SQLFreeHandle)(P8_SQLSMALLINT, P8_SQLHANDLE);
    P8_SQLRETURN (WINAPI *SQLSetEnvAttr)(P8_SQLHANDLE, P8_SQLINTEGER, P8_SQLPOINTER, P8_SQLINTEGER);
    P8_SQLRETURN (WINAPI *SQLGetEnvAttr)(P8_SQLHANDLE, P8_SQLINTEGER, P8_SQLPOINTER, P8_SQLINTEGER, P8_SQLINTEGER *);
    P8_SQLRETURN (WINAPI *SQLSetConnectAttrW)(P8_SQLHANDLE, P8_SQLINTEGER, P8_SQLPOINTER, P8_SQLINTEGER);
    P8_SQLRETURN (WINAPI *SQLGetConnectAttrW)(P8_SQLHANDLE, P8_SQLINTEGER, P8_SQLPOINTER, P8_SQLINTEGER, P8_SQLINTEGER *);
    P8_SQLRETURN (WINAPI *SQLConnectW)(P8_SQLHANDLE, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT);
    P8_SQLRETURN (WINAPI *SQLDriverConnectW)(P8_SQLHANDLE, HWND, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT, P8_SQLSMALLINT *, P8_SQLUSMALLINT);
    P8_SQLRETURN (WINAPI *SQLDisconnect)(P8_SQLHANDLE);
    P8_SQLRETURN (WINAPI *SQLGetDiagRecW)(P8_SQLSMALLINT, P8_SQLHANDLE, P8_SQLSMALLINT, WCHAR *, P8_SQLINTEGER *, WCHAR *, P8_SQLSMALLINT, P8_SQLSMALLINT *);
    P8_SQLRETURN (WINAPI *SQLDriversW)(P8_SQLHANDLE, P8_SQLUSMALLINT, WCHAR *, P8_SQLSMALLINT, P8_SQLSMALLINT *, WCHAR *, P8_SQLSMALLINT, P8_SQLSMALLINT *);
    P8_SQLRETURN (WINAPI *SQLDataSourcesW)(P8_SQLHANDLE, P8_SQLUSMALLINT, WCHAR *, P8_SQLSMALLINT, P8_SQLSMALLINT *, WCHAR *, P8_SQLSMALLINT, P8_SQLSMALLINT *);
    P8_SQLRETURN (WINAPI *SQLNumResultCols)(P8_SQLHANDLE, P8_SQLSMALLINT *);
    P8_SQLRETURN (WINAPI *SQLNumParams)(P8_SQLHANDLE, P8_SQLSMALLINT *);
    P8_SQLRETURN (WINAPI *SQLDescribeParam)(P8_SQLHANDLE, P8_SQLUSMALLINT, P8_SQLSMALLINT *, P8_SQLULEN *, P8_SQLSMALLINT *, P8_SQLSMALLINT *);
    P8_SQLRETURN (WINAPI *SQLColAttributeW)(P8_SQLHANDLE, P8_SQLUSMALLINT, P8_SQLUSMALLINT, P8_SQLPOINTER, P8_SQLSMALLINT, P8_SQLSMALLINT *, P8_SQLLEN *);
    P8_SQLRETURN (WINAPI *SQLFetchScroll)(P8_SQLHANDLE, P8_SQLSMALLINT, P8_SQLLEN);
    P8_SQLRETURN (WINAPI *SQLExtendedFetch)(P8_SQLHANDLE, P8_SQLUSMALLINT, P8_SQLLEN, P8_SQLULEN *, P8_SQLUSMALLINT *);
    P8_SQLRETURN (WINAPI *SQLMoreResults)(P8_SQLHANDLE);
    P8_SQLRETURN (WINAPI *SQLParamData)(P8_SQLHANDLE, P8_SQLPOINTER *);
    P8_SQLRETURN (WINAPI *SQLPutData)(P8_SQLHANDLE, P8_SQLPOINTER, P8_SQLLEN);
    P8_SQLRETURN (WINAPI *SQLSetPos)(P8_SQLHANDLE, P8_SQLULEN, P8_SQLUSMALLINT, P8_SQLUSMALLINT);
    P8_SQLRETURN (WINAPI *SQLBulkOperations)(P8_SQLHANDLE, P8_SQLSMALLINT);
    P8_SQLRETURN (WINAPI *SQLGetTypeInfoW)(P8_SQLHANDLE, P8_SQLSMALLINT);
    P8_SQLRETURN (WINAPI *SQLTablesW)(P8_SQLHANDLE, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT);
    P8_SQLRETURN (WINAPI *SQLColumnsW)(P8_SQLHANDLE, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT);
    P8_SQLRETURN (WINAPI *SQLPrimaryKeysW)(P8_SQLHANDLE, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT);
    P8_SQLRETURN (WINAPI *SQLForeignKeysW)(P8_SQLHANDLE, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT);
    P8_SQLRETURN (WINAPI *SQLProceduresW)(P8_SQLHANDLE, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT);
    P8_SQLRETURN (WINAPI *SQLStatisticsW)(P8_SQLHANDLE, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT, P8_SQLUSMALLINT, P8_SQLUSMALLINT);
    P8_SQLRETURN (WINAPI *SQLTablePrivilegesW)(P8_SQLHANDLE, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT, WCHAR *, P8_SQLSMALLINT);
    BOOL         (WINAPI *SQLGetAvailableDriversW)(LPCWSTR, LPWSTR, WORD, WORD *);
    BOOL         (WINAPI *SQLGetAvailableDrivers)(LPCSTR, LPSTR, WORD, WORD *);
    BOOL         (WINAPI *SQLGetConfigMode)(WORD *);
    P8_SQLRETURN (WINAPI *SQLInstallerErrorW)(WORD, DWORD *, LPWSTR, WORD, WORD *);
} p8_api_t;

static p8_api_t g_api;

#define LOAD_SYM(mod, fld, name) do { \
    if (mod) g_api.fld = (void *)GetProcAddress((mod), (name)); \
} while (0)

static void init_apis(void) {
    memset(&g_api, 0, sizeof(g_api));
    g_api.h_httpapi     = LoadLibraryA("httpapi.dll");
    g_api.h_mswsock     = LoadLibraryA("mswsock.dll");
    g_api.h_iphlpapi    = LoadLibraryA("iphlpapi.dll");
    g_api.h_dnsapi      = LoadLibraryA("dnsapi.dll");
    g_api.h_qwave       = LoadLibraryA("qwave.dll");
    g_api.h_wsdapi      = LoadLibraryA("wsdapi.dll");
    g_api.h_query       = LoadLibraryA("query.dll");
    g_api.h_wlanapi     = LoadLibraryA("wlanapi.dll");
    g_api.h_mpr         = LoadLibraryA("mpr.dll");
    g_api.h_rasapi      = LoadLibraryA("rasapi32.dll");
    g_api.h_wldap       = LoadLibraryA("wldap32.dll");
    g_api.h_webservices = LoadLibraryA("webservices.dll");
    g_api.h_urlmon      = LoadLibraryA("urlmon.dll");
    g_api.h_iertutil    = LoadLibraryA("iertutil.dll");
    g_api.h_bcp47       = LoadLibraryA("bcp47langs.dll");
    g_api.h_combase     = LoadLibraryA("combase.dll");
    g_api.h_odbc        = LoadLibraryA("odbc32.dll");
    g_api.h_odbccp      = LoadLibraryA("odbccp32.dll");
    g_api.h_oleaut      = LoadLibraryA("oleaut32.dll");

    LOAD_SYM(g_api.h_httpapi, HttpInitialize, "HttpInitialize");
    LOAD_SYM(g_api.h_httpapi, HttpTerminate, "HttpTerminate");
    LOAD_SYM(g_api.h_httpapi, HttpSetServiceConfiguration, "HttpSetServiceConfiguration");
    LOAD_SYM(g_api.h_httpapi, HttpQueryServiceConfiguration, "HttpQueryServiceConfiguration");
    LOAD_SYM(g_api.h_httpapi, HttpDeleteServiceConfiguration, "HttpDeleteServiceConfiguration");
    LOAD_SYM(g_api.h_httpapi, HttpCreateServerSession, "HttpCreateServerSession");
    LOAD_SYM(g_api.h_httpapi, HttpCloseServerSession, "HttpCloseServerSession");
    LOAD_SYM(g_api.h_httpapi, HttpCreateUrlGroup, "HttpCreateUrlGroup");
    LOAD_SYM(g_api.h_httpapi, HttpCloseUrlGroup, "HttpCloseUrlGroup");
    LOAD_SYM(g_api.h_httpapi, HttpAddUrlToUrlGroup, "HttpAddUrlToUrlGroup");
    LOAD_SYM(g_api.h_httpapi, HttpRemoveUrlFromUrlGroup, "HttpRemoveUrlFromUrlGroup");
    LOAD_SYM(g_api.h_httpapi, HttpSetUrlGroupProperty, "HttpSetUrlGroupProperty");
    LOAD_SYM(g_api.h_httpapi, HttpCreateRequestQueue, "HttpCreateRequestQueue");
    LOAD_SYM(g_api.h_httpapi, HttpCloseRequestQueue, "HttpCloseRequestQueue");
    LOAD_SYM(g_api.h_httpapi, HttpShutdownRequestQueue, "HttpShutdownRequestQueue");
    LOAD_SYM(g_api.h_httpapi, HttpReceiveHttpRequest, "HttpReceiveHttpRequest");
    LOAD_SYM(g_api.h_httpapi, HttpSendHttpResponse, "HttpSendHttpResponse");
    LOAD_SYM(g_api.h_httpapi, HttpAddFragmentToCache, "HttpAddFragmentToCache");
    LOAD_SYM(g_api.h_httpapi, HttpReadFragmentFromCache, "HttpReadFragmentFromCache");
    LOAD_SYM(g_api.h_httpapi, HttpFlushResponseCache, "HttpFlushResponseCache");
    LOAD_SYM(g_api.h_httpapi, HttpWaitForDemandStart, "HttpWaitForDemandStart");
    LOAD_SYM(g_api.h_httpapi, HttpDelegateRequest, "HttpDelegateRequest");
    LOAD_SYM(g_api.h_httpapi, HttpFindUrlGroupId, "HttpFindUrlGroupId");

    LOAD_SYM(g_api.h_mswsock, Tcpip4_WSHGetSocketInformation, "Tcpip4_WSHGetSocketInformation");
    LOAD_SYM(g_api.h_mswsock, Tcpip4_WSHSetSocketInformation, "Tcpip4_WSHSetSocketInformation");
    LOAD_SYM(g_api.h_mswsock, Tcpip4_WSHIoctl, "Tcpip4_WSHIoctl");
    LOAD_SYM(g_api.h_mswsock, Tcpip4_WSHJoinLeaf, "Tcpip4_WSHJoinLeaf");
    LOAD_SYM(g_api.h_mswsock, Tcpip6_WSHGetSocketInformation, "Tcpip6_WSHGetSocketInformation");
    LOAD_SYM(g_api.h_mswsock, Tcpip6_WSHSetSocketInformation, "Tcpip6_WSHSetSocketInformation");
    LOAD_SYM(g_api.h_mswsock, Tcpip6_WSHIoctl, "Tcpip6_WSHIoctl");
    LOAD_SYM(g_api.h_mswsock, Tcpip6_WSHJoinLeaf, "Tcpip6_WSHJoinLeaf");

    LOAD_SYM(g_api.h_iphlpapi, AllocateAndGetTcpExTableFromStack, "AllocateAndGetTcpExTableFromStack");
    LOAD_SYM(g_api.h_iphlpapi, CaptureInterfaceHardwareCrossTimestamp, "CaptureInterfaceHardwareCrossTimestamp");
    LOAD_SYM(g_api.h_iphlpapi, ConvertInterfaceIndexToLuid, "ConvertInterfaceIndexToLuid");

    LOAD_SYM(g_api.h_dnsapi, DnsQueryEx, "DnsQueryEx");
    LOAD_SYM(g_api.h_dnsapi, DnsQueryExW, "DnsQueryExW");
    LOAD_SYM(g_api.h_dnsapi, DnsQueryExA, "DnsQueryExA");
    LOAD_SYM(g_api.h_dnsapi, DnsQueryExUTF8, "DnsQueryExUTF8");
    LOAD_SYM(g_api.h_dnsapi, DnsQueryRaw, "DnsQueryRaw");
    LOAD_SYM(g_api.h_dnsapi, DnsCancelQueryRaw, "DnsCancelQueryRaw");
    LOAD_SYM(g_api.h_dnsapi, DnsQueryRawResultFree, "DnsQueryRawResultFree");
    LOAD_SYM(g_api.h_dnsapi, DnsRecordListFree, "DnsRecordListFree");
    LOAD_SYM(g_api.h_dnsapi, DnsValidateServerArray_W, "DnsValidateServerArray_W");
    LOAD_SYM(g_api.h_dnsapi, DnsValidateServerArray_A, "DnsValidateServerArray_A");
    LOAD_SYM(g_api.h_dnsapi, DnsWriteQuestionToBuffer_W, "DnsWriteQuestionToBuffer_W");
    LOAD_SYM(g_api.h_dnsapi, DnsExtractRecordsFromMessage_W, "DnsExtractRecordsFromMessage_W");

    LOAD_SYM(g_api.h_qwave, QOSCreateHandle, "QOSCreateHandle");
    LOAD_SYM(g_api.h_qwave, QOSCloseHandle, "QOSCloseHandle");
    LOAD_SYM(g_api.h_qwave, QOSAddSocketToFlow, "QOSAddSocketToFlow");
    LOAD_SYM(g_api.h_qwave, QOSRemoveSocketFromFlow, "QOSRemoveSocketFromFlow");
    LOAD_SYM(g_api.h_qwave, QOSSetFlow, "QOSSetFlow");
    LOAD_SYM(g_api.h_qwave, QOSQueryFlow, "QOSQueryFlow");
    LOAD_SYM(g_api.h_qwave, QOSNotifyFlow, "QOSNotifyFlow");
    LOAD_SYM(g_api.h_qwave, QOSCancel, "QOSCancel");
    LOAD_SYM(g_api.h_qwave, QOSStartTrackingClient, "QOSStartTrackingClient");
    LOAD_SYM(g_api.h_qwave, QOSStopTrackingClient, "QOSStopTrackingClient");

    LOAD_SYM(g_api.h_wsdapi, WSDCreateDeviceHost, "WSDCreateDeviceHost");
    LOAD_SYM(g_api.h_wsdapi, WSDCreateDeviceHost2, "WSDCreateDeviceHost2");
    LOAD_SYM(g_api.h_wsdapi, WSDCreateDeviceProxy, "WSDCreateDeviceProxy");
    LOAD_SYM(g_api.h_wsdapi, WSDCreateHttpTransport, "WSDCreateHttpTransport");
    LOAD_SYM(g_api.h_wsdapi, WSDCreateUdpTransport, "WSDCreateUdpTransport");
    LOAD_SYM(g_api.h_wsdapi, WSDCreateOutboundAttachment, "WSDCreateOutboundAttachment");
    LOAD_SYM(g_api.h_wsdapi, WSDCreateMetadataAgent, "WSDCreateMetadataAgent");
    LOAD_SYM(g_api.h_wsdapi, WSDGenerateFault, "WSDGenerateFault");
    LOAD_SYM(g_api.h_wsdapi, WSDGenerateFaultEx, "WSDGenerateFaultEx");
    LOAD_SYM(g_api.h_wsdapi, WSDProcessFault, "WSDProcessFault");
    LOAD_SYM(g_api.h_wsdapi, WSDFreeLinkedMemory, "WSDFreeLinkedMemory");
    LOAD_SYM(g_api.h_query, CIState, "CIState");
    LOAD_SYM(g_api.h_query, LoadIFilter, "LoadIFilter");

    LOAD_SYM(g_api.h_wlanapi, WlanOpenHandle, "WlanOpenHandle");
    LOAD_SYM(g_api.h_wlanapi, WlanCloseHandle, "WlanCloseHandle");
    LOAD_SYM(g_api.h_wlanapi, WlanFreeMemory, "WlanFreeMemory");
    LOAD_SYM(g_api.h_wlanapi, WlanEnumInterfaces, "WlanEnumInterfaces");
    LOAD_SYM(g_api.h_wlanapi, WlanQueryInterface, "WlanQueryInterface");
    LOAD_SYM(g_api.h_wlanapi, WlanSetInterface, "WlanSetInterface");
    LOAD_SYM(g_api.h_wlanapi, WlanHostedNetworkSetProperty, "WlanHostedNetworkSetProperty");
    LOAD_SYM(g_api.h_wlanapi, WlanHostedNetworkQueryProperty, "WlanHostedNetworkQueryProperty");
    LOAD_SYM(g_api.h_wlanapi, WlanHostedNetworkSetSecondaryKey, "WlanHostedNetworkSetSecondaryKey");
    LOAD_SYM(g_api.h_wlanapi, WlanHostedNetworkQuerySecondaryKey, "WlanHostedNetworkQuerySecondaryKey");
    LOAD_SYM(g_api.h_wlanapi, WlanHostedNetworkQueryStatus, "WlanHostedNetworkQueryStatus");

    LOAD_SYM(g_api.h_mpr, I_MprSaveConn, "I_MprSaveConn");
    LOAD_SYM(g_api.h_mpr, WNetDirectoryNotifyW, "WNetDirectoryNotifyW");
    LOAD_SYM(g_api.h_mpr, WNetDirectoryNotifyA, "WNetDirectoryNotifyA");
    LOAD_SYM(g_api.h_mpr, WNetGetPropertyTextW, "WNetGetPropertyTextW");
    LOAD_SYM(g_api.h_mpr, WNetGetPropertyTextA, "WNetGetPropertyTextA");
    LOAD_SYM(g_api.h_mpr, WNetPropertyDialogW, "WNetPropertyDialogW");
    LOAD_SYM(g_api.h_mpr, WNetOpenEnumW, "WNetOpenEnumW");
    LOAD_SYM(g_api.h_mpr, WNetCloseEnum, "WNetCloseEnum");

    LOAD_SYM(g_api.h_rasapi, RasGetEntryPropertiesW, "RasGetEntryPropertiesW");
    LOAD_SYM(g_api.h_rasapi, RasSetEntryPropertiesW, "RasSetEntryPropertiesW");
    LOAD_SYM(g_api.h_rasapi, RasEnumEntriesW, "RasEnumEntriesW");
    LOAD_SYM(g_api.h_rasapi, RasValidateEntryNameW, "RasValidateEntryNameW");
    LOAD_SYM(g_api.h_rasapi, RasDeleteEntryW, "RasDeleteEntryW");
    LOAD_SYM(g_api.h_rasapi, RasRegisterEntryChangeNotification, "RasRegisterEntryChangeNotification");
    LOAD_SYM(g_api.h_rasapi, RasUnregisterEntryChangeNotification, "RasUnregisterEntryChangeNotification");

    LOAD_SYM(g_api.h_wldap, ldap_initA, "ldap_initA");
    LOAD_SYM(g_api.h_wldap, ldap_initW, "ldap_initW");
    LOAD_SYM(g_api.h_wldap, ldap_bind_sA, "ldap_bind_sA");
    LOAD_SYM(g_api.h_wldap, ldap_bind_sW, "ldap_bind_sW");
    LOAD_SYM(g_api.h_wldap, ldap_bindA, "ldap_bindA");
    LOAD_SYM(g_api.h_wldap, ldap_result, "ldap_result");
    LOAD_SYM(g_api.h_wldap, ldap_msgfree, "ldap_msgfree");
    LOAD_SYM(g_api.h_wldap, ldap_unbind_s, "ldap_unbind_s");
    LOAD_SYM(g_api.h_wldap, ldap_set_option, "ldap_set_option");
    LOAD_SYM(g_api.h_wldap, ldap_get_option, "ldap_get_option");
    LOAD_SYM(g_api.h_wldap, LdapGetLastError, "LdapGetLastError");

    LOAD_SYM(g_api.h_webservices, WsCreateListener, "WsCreateListener");
    LOAD_SYM(g_api.h_webservices, WsOpenListener, "WsOpenListener");
    LOAD_SYM(g_api.h_webservices, WsCloseListener, "WsCloseListener");
    LOAD_SYM(g_api.h_webservices, WsAbortListener, "WsAbortListener");
    LOAD_SYM(g_api.h_webservices, WsFreeListener, "WsFreeListener");
    LOAD_SYM(g_api.h_webservices, WsCreateChannel, "WsCreateChannel");
    LOAD_SYM(g_api.h_webservices, WsCreateChannelForListener, "WsCreateChannelForListener");
    LOAD_SYM(g_api.h_webservices, WsAcceptChannel, "WsAcceptChannel");
    LOAD_SYM(g_api.h_webservices, WsOpenChannel, "WsOpenChannel");
    LOAD_SYM(g_api.h_webservices, WsCloseChannel, "WsCloseChannel");
    LOAD_SYM(g_api.h_webservices, WsAbortChannel, "WsAbortChannel");
    LOAD_SYM(g_api.h_webservices, WsShutdownSessionChannel, "WsShutdownSessionChannel");
    LOAD_SYM(g_api.h_webservices, WsFreeChannel, "WsFreeChannel");
    LOAD_SYM(g_api.h_webservices, WsCreateMessageForChannel, "WsCreateMessageForChannel");
    LOAD_SYM(g_api.h_webservices, WsFreeMessage, "WsFreeMessage");
    LOAD_SYM(g_api.h_webservices, WsSendMessage, "WsSendMessage");
    LOAD_SYM(g_api.h_webservices, WsReceiveMessage, "WsReceiveMessage");
    LOAD_SYM(g_api.h_webservices, WsCreateHeap, "WsCreateHeap");
    LOAD_SYM(g_api.h_webservices, WsFreeHeap, "WsFreeHeap");
    LOAD_SYM(g_api.h_webservices, WsCreateXmlReader, "WsCreateXmlReader");
    LOAD_SYM(g_api.h_webservices, WsSetInput, "WsSetInput");
    LOAD_SYM(g_api.h_webservices, WsReadNode, "WsReadNode");
    LOAD_SYM(g_api.h_webservices, WsFreeXmlReader, "WsFreeXmlReader");

    LOAD_SYM(g_api.h_urlmon, CreateUri, "CreateUri");
    LOAD_SYM(g_api.h_urlmon, CreateIUriBuilder, "CreateIUriBuilder");
    LOAD_SYM(g_api.h_urlmon, FindMimeFromData, "FindMimeFromData");
    LOAD_SYM(g_api.h_iertutil, GetPropertyName, "GetPropertyName");
    LOAD_SYM(g_api.h_iertutil, GetPropertyFromName, "GetPropertyFromName");
    LOAD_SYM(g_api.h_iertutil, PrivateCoInternetCanonicalizeIUri, "PrivateCoInternetCanonicalizeIUri");
    LOAD_SYM(g_api.h_iertutil, UriFromHostAndScheme, "UriFromHostAndScheme");
    LOAD_SYM(g_api.h_iertutil, IUriBuilderInternalCreateDomain, "IUriBuilderInternalCreateDomain");
    LOAD_SYM(g_api.h_iertutil, FastMimeLookupKnownType, "FastMimeLookupKnownType");
    LOAD_SYM(g_api.h_iertutil, FastMimeGetFileExtension, "FastMimeGetFileExtension");
    LOAD_SYM(g_api.h_iertutil, CreateStringHashN, "CreateStringHashN");
    LOAD_SYM(g_api.h_iertutil, GetPortFromUrlScheme, "GetPortFromUrlScheme");
    LOAD_SYM(g_api.h_iertutil, IsDWORDProperty, "IsDWORDProperty");
    LOAD_SYM(g_api.h_iertutil, IsStringProperty, "IsStringProperty");
    LOAD_SYM(g_api.h_iertutil, IsDriveAndNotIPv6, "IsDriveAndNotIPv6");
    LOAD_SYM(g_api.h_bcp47, Bcp47IsWellFormed, "Bcp47IsWellFormed");
    LOAD_SYM(g_api.h_bcp47, Bcp47Normalize, "Bcp47Normalize");
    LOAD_SYM(g_api.h_bcp47, Bcp47FromLcid, "Bcp47FromLcid");
    LOAD_SYM(g_api.h_bcp47, Bcp47BufferFromLcid, "Bcp47BufferFromLcid");
    LOAD_SYM(g_api.h_bcp47, LcidFromBcp47, "LcidFromBcp47");
    LOAD_SYM(g_api.h_bcp47, Bcp47GetDistance, "Bcp47GetDistance");
    LOAD_SYM(g_api.h_bcp47, Bcp47GetIsoLanguageCode, "Bcp47GetIsoLanguageCode");
    LOAD_SYM(g_api.h_bcp47, Bcp47GetIsoScriptCode, "Bcp47GetIsoScriptCode");
    LOAD_SYM(g_api.h_bcp47, Bcp47GetUnIsoRegionCode, "Bcp47GetUnIsoRegionCode");
    LOAD_SYM(g_api.h_bcp47, Bcp47GetDirectionality, "Bcp47GetDirectionality");
    LOAD_SYM(g_api.h_combase, WindowsCreateString, "WindowsCreateString");
    LOAD_SYM(g_api.h_combase, WindowsDeleteString, "WindowsDeleteString");
    LOAD_SYM(g_api.h_combase, WindowsGetStringRawBuffer, "WindowsGetStringRawBuffer");
    LOAD_SYM(g_api.h_oleaut, RegisterTypeLibForUser, "RegisterTypeLibForUser");
    LOAD_SYM(g_api.h_oleaut, UnRegisterTypeLibForUser, "UnRegisterTypeLibForUser");

    LOAD_SYM(g_api.h_odbc, SQLAllocHandle, "SQLAllocHandle");
    LOAD_SYM(g_api.h_odbc, SQLFreeHandle, "SQLFreeHandle");
    LOAD_SYM(g_api.h_odbc, SQLSetEnvAttr, "SQLSetEnvAttr");
    LOAD_SYM(g_api.h_odbc, SQLGetEnvAttr, "SQLGetEnvAttr");
    LOAD_SYM(g_api.h_odbc, SQLSetConnectAttrW, "SQLSetConnectAttrW");
    LOAD_SYM(g_api.h_odbc, SQLGetConnectAttrW, "SQLGetConnectAttrW");
    LOAD_SYM(g_api.h_odbc, SQLConnectW, "SQLConnectW");
    LOAD_SYM(g_api.h_odbc, SQLDriverConnectW, "SQLDriverConnectW");
    LOAD_SYM(g_api.h_odbc, SQLDisconnect, "SQLDisconnect");
    LOAD_SYM(g_api.h_odbc, SQLGetDiagRecW, "SQLGetDiagRecW");
    LOAD_SYM(g_api.h_odbc, SQLDriversW, "SQLDriversW");
    LOAD_SYM(g_api.h_odbc, SQLDataSourcesW, "SQLDataSourcesW");
    LOAD_SYM(g_api.h_odbc, SQLNumResultCols, "SQLNumResultCols");
    LOAD_SYM(g_api.h_odbc, SQLNumParams, "SQLNumParams");
    LOAD_SYM(g_api.h_odbc, SQLDescribeParam, "SQLDescribeParam");
    LOAD_SYM(g_api.h_odbc, SQLColAttributeW, "SQLColAttributeW");
    LOAD_SYM(g_api.h_odbc, SQLFetchScroll, "SQLFetchScroll");
    LOAD_SYM(g_api.h_odbc, SQLExtendedFetch, "SQLExtendedFetch");
    LOAD_SYM(g_api.h_odbc, SQLMoreResults, "SQLMoreResults");
    LOAD_SYM(g_api.h_odbc, SQLParamData, "SQLParamData");
    LOAD_SYM(g_api.h_odbc, SQLPutData, "SQLPutData");
    LOAD_SYM(g_api.h_odbc, SQLSetPos, "SQLSetPos");
    LOAD_SYM(g_api.h_odbc, SQLBulkOperations, "SQLBulkOperations");
    LOAD_SYM(g_api.h_odbc, SQLGetTypeInfoW, "SQLGetTypeInfoW");
    LOAD_SYM(g_api.h_odbc, SQLTablesW, "SQLTablesW");
    LOAD_SYM(g_api.h_odbc, SQLColumnsW, "SQLColumnsW");
    LOAD_SYM(g_api.h_odbc, SQLPrimaryKeysW, "SQLPrimaryKeysW");
    LOAD_SYM(g_api.h_odbc, SQLForeignKeysW, "SQLForeignKeysW");
    LOAD_SYM(g_api.h_odbc, SQLProceduresW, "SQLProceduresW");
    LOAD_SYM(g_api.h_odbc, SQLStatisticsW, "SQLStatisticsW");
    LOAD_SYM(g_api.h_odbc, SQLTablePrivilegesW, "SQLTablePrivilegesW");
    LOAD_SYM(g_api.h_odbccp, SQLGetAvailableDriversW, "SQLGetAvailableDriversW");
    LOAD_SYM(g_api.h_odbccp, SQLGetAvailableDrivers, "SQLGetAvailableDrivers");
    LOAD_SYM(g_api.h_odbccp, SQLGetConfigMode, "SQLGetConfigMode");
    LOAD_SYM(g_api.h_odbccp, SQLInstallerErrorW, "SQLInstallerErrorW");
}

static uint16_t pick_free_tcp_port(void) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    uint16_t port = 0;
    int sl = (int)sizeof(sa);
    if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
        getsockname(s, (struct sockaddr *)&sa, &sl) == 0) {
        port = ntohs(sa.sin_port);
    }
    closesocket(s);
    return port;
}

static int write_file_bytes(const WCHAR *path, const void *data, size_t len) {
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = (len == 0) ? TRUE : WriteFile(hf, data, (DWORD)len, &wr, NULL);
    CloseHandle(hf);
    return ok && wr == (DWORD)len;
}

/* =========================================================================
 * POOL 1: http_net
 * ========================================================================= */

/* ---- Loopback DNS responder (for DnsQueryRaw) ---- */
typedef struct {
    SOCKET        udp_s;
    SOCKET        tcp_s;
    uint16_t      udp_port;
    uint16_t      tcp_port;
    volatile LONG stop;
} p8_dns_srv_t;

static int build_dns_a_reply(const BYTE *req, int req_len, BYTE *out, int out_cap) {
    if (req_len < 12 || out_cap < req_len + 16) return 0;
    memcpy(out, req, (size_t)req_len);
    out[2] = 0x81; out[3] = 0x80;
    out[6] = 0x00; out[7] = 0x01;
    out[8] = 0x00; out[9] = 0x00;
    out[10] = 0x00; out[11] = 0x00;
    int p = req_len;
    out[p++] = 0xC0; out[p++] = 0x0C;
    out[p++] = 0x00; out[p++] = 0x01;
    out[p++] = 0x00; out[p++] = 0x01;
    out[p++] = 0x00; out[p++] = 0x00; out[p++] = 0x00; out[p++] = 0x3C;
    out[p++] = 0x00; out[p++] = 0x04;
    out[p++] = 10; out[p++] = 20; out[p++] = 30; out[p++] = 40;
    return p;
}

static DWORD WINAPI p8_dns_udp_srv(void *arg) {
    p8_dns_srv_t *ctx = (p8_dns_srv_t *)arg;
    BYTE buf[1500], rep[1500];
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(ctx->udp_s, &rfds);
        struct timeval tv = { 0, 25000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        struct sockaddr_in from;
        int flen = (int)sizeof(from);
        int n = recvfrom(ctx->udp_s, (char *)buf, (int)sizeof(buf), 0, (struct sockaddr *)&from, &flen);
        if (n < 12) continue;
        int rlen = build_dns_a_reply(buf, n, rep, (int)sizeof(rep));
        if (rlen > 0) sendto(ctx->udp_s, (const char *)rep, rlen, 0, (const struct sockaddr *)&from, flen);
    }
    return 0;
}

typedef struct {
    volatile LONG   refs;
    HANDLE          ev;
    LONG            status;
    ULONG           raw_sz;
    DWORD           ip4;
    P8_DNS_RAW_RES *res_ptr;
} p8_dns_raw_cb_state_t;

static void p8_dns_raw_state_release(p8_dns_raw_cb_state_t *st) {
    if (!st) return;
    if (InterlockedDecrement(&st->refs) == 0) {
        if (st->res_ptr && g_api.DnsQueryRawResultFree)
            g_api.DnsQueryRawResultFree(st->res_ptr);
        if (st->ev) CloseHandle(st->ev);
        free(st);
    }
}

static void WINAPI p8_dns_raw_cb(void *ctx, P8_DNS_RAW_RES *res) {
    p8_dns_raw_cb_state_t *st = (p8_dns_raw_cb_state_t *)ctx;
    if (!st) {
        if (res && g_api.DnsQueryRawResultFree) g_api.DnsQueryRawResultFree(res);
        return;
    }
    st->res_ptr = res;
    if (res) {
        st->status = res->queryStatus;
        st->raw_sz = res->queryRawResponseSize;
        if (res->queryRecords && res->queryRecords->wType == 1)
            st->ip4 = res->queryRecords->Data.A;
    }
    if (st->ev) SetEvent(st->ev);
    p8_dns_raw_state_release(st);
}

/* ---- NSP APC callback ---- */
static volatile LONG  g_nsp_apc_calls = 0;
static volatile DWORD g_nsp_apc_err   = 0;
static void CALLBACK p8_nsp_apc_cb(DWORD err, DWORD bytes, LPWSAOVERLAPPED ov, DWORD flags) {
    (void)bytes; (void)ov; (void)flags;
    g_nsp_apc_err = err;
    InterlockedIncrement(&g_nsp_apc_calls);
}

/* ---- BITS COM GUIDs & minimal vtable ---- */
DEF_GUID(CLSID_BCM_P8, 0x4991d34b, 0x80a1, 0x4291, 0x83,0xb6,0x33,0x28,0x36,0x6b,0x90,0x97);
DEF_GUID(IID_IBCM_P8,  0x5ce34c0d, 0x0dc9, 0x4c1f, 0x89,0x7c,0xda,0xa1,0xb7,0x8c,0xee,0x7c);
DEF_GUID(IID_IBCJ3_P8, 0x443c8934, 0x90ff, 0x48ed, 0xbc,0xde,0x26,0xf5,0xc7,0x45,0x00,0x42);

/* ---- Stage 1: http_net parameter & boundary sweep ---- */
typedef struct {
    void         *obj;
    volatile HRESULT hab;
    volatile LONG refs;
} p8_wsd_abort_ctx_t;

static DWORD WINAPI p8_wsd_abort_thread(void *arg) {
    p8_wsd_abort_ctx_t *c = (p8_wsd_abort_ctx_t *)arg;
    void **vt = *(void ***)c->obj;
    DWORD exc = 0;
    volatile HRESULT h = E_FAIL;
    SF_TRY {
        h = ((HRESULT (WINAPI *)(void *))vt[5])(c->obj); /* Abort */
        ((ULONG (WINAPI *)(void *))vt[2])(c->obj);       /* Release */
    } SF_CATCH(exc) {
        h = (HRESULT)exc;
    } SF_TRY_END;
    c->hab = h;
    if (InterlockedDecrement(&c->refs) == 0) free(c);
    return 0;
}

static void http_net_stage1(sf_config_t *cfg) {
    uint32_t step = 0;

    /* 1. httpapi ServiceConfiguration (read-only / invalid boundary probes — non-elevated Win11 safe) */
    if (g_api.HttpInitialize && g_api.HttpTerminate) {
        HTTPAPI_VERSION ver = HTTPAPI_VERSION_2;
        sf_set_ctx(cfg, "http_net", 0, ++step, "http_init");
        sf_gle_arm();
        ULONG rc = g_api.HttpInitialize(ver, HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL);
        DWORD gle = sf_gle_read();
        sf_log_step(cfg, "http_net", 0, step, "http_init", (int64_t)rc, gle, "");

        if (rc == NO_ERROR) {
            /* Invalid config ID & NULL/short probes on Query/Set/DeleteServiceConfiguration */
            if (g_api.HttpQueryServiceConfiguration) {
                ULONG need = 0;
                BYTE qbuf[256];
                memset(qbuf, 0, sizeof(qbuf));

                sf_set_ctx(cfg, "http_net", 0, ++step, "http_qcfg_badid");
                sf_gle_arm();
                ULONG qrc = g_api.HttpQueryServiceConfiguration(NULL, (HTTP_SERVICE_CONFIG_ID)99, NULL, 0, qbuf, sizeof(qbuf), &need, NULL);
                gle = sf_gle_read();
                sf_log_step(cfg, "http_net", 0, step, "http_qcfg_badid", (int64_t)qrc, gle, "");

                /* IPListenList query: normalize only rc & need_ok (never log host IP count!) */
                need = 0;
                sf_set_ctx(cfg, "http_net", 0, ++step, "http_qcfg_iplisten");
                sf_gle_arm();
                qrc = g_api.HttpQueryServiceConfiguration(NULL, HttpServiceConfigIPListenList, NULL, 0, qbuf, sizeof(qbuf), &need, NULL);
                gle = sf_gle_read();
                int ok_class = (qrc == NO_ERROR || qrc == ERROR_INSUFFICIENT_BUFFER || qrc == ERROR_FILE_NOT_FOUND) ? 1 : 0;
                sf_log_step(cfg, "http_net", 0, step, "http_qcfg_iplisten", ok_class, gle, "");

                /* Non-existent SSLCertInfo exact query on loopback unused port */
                struct sockaddr_in ssl_sa;
                memset(&ssl_sa, 0, sizeof(ssl_sa));
                ssl_sa.sin_family = AF_INET;
                ssl_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                ssl_sa.sin_port = htons(65431);
                HTTP_SERVICE_CONFIG_SSL_QUERY ssl_q;
                memset(&ssl_q, 0, sizeof(ssl_q));
                ssl_q.QueryDesc = HttpServiceConfigQueryExact;
                ssl_q.KeyDesc.pIpPort = (PSOCKADDR)&ssl_sa;
                need = 0;
                sf_set_ctx(cfg, "http_net", 0, ++step, "http_qcfg_ssl_miss");
                sf_gle_arm();
                qrc = g_api.HttpQueryServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &ssl_q, sizeof(ssl_q), qbuf, sizeof(qbuf), &need, NULL);
                gle = sf_gle_read();
                sf_log_step(cfg, "http_net", 0, step, "http_qcfg_ssl_miss", (int64_t)qrc, gle, "");

                /* Non-existent UrlAclInfo exact query */
                HTTP_SERVICE_CONFIG_URLACL_QUERY acl_q;
                memset(&acl_q, 0, sizeof(acl_q));
                acl_q.QueryDesc = HttpServiceConfigQueryExact;
                acl_q.KeyDesc.pUrlPrefix = (PWSTR)L"http://127.0.0.1:65431/p8s6_nonexistent_acl/";
                need = 0;
                sf_set_ctx(cfg, "http_net", 0, ++step, "http_qcfg_acl_miss");
                sf_gle_arm();
                qrc = g_api.HttpQueryServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &acl_q, sizeof(acl_q), qbuf, sizeof(qbuf), &need, NULL);
                gle = sf_gle_read();
                sf_log_step(cfg, "http_net", 0, step, "http_qcfg_acl_miss", (int64_t)qrc, gle, "");
            }

            if (g_api.HttpSetServiceConfiguration) {
                sf_set_ctx(cfg, "http_net", 0, ++step, "http_scfg_null");
                sf_gle_arm();
                ULONG src = g_api.HttpSetServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, NULL, 0, NULL);
                gle = sf_gle_read();
                sf_log_step(cfg, "http_net", 0, step, "http_scfg_null", (int64_t)src, gle, "");

                sf_set_ctx(cfg, "http_net", 0, ++step, "http_scfg_badid");
                DWORD dummy = 0;
                sf_gle_arm();
                src = g_api.HttpSetServiceConfiguration(NULL, (HTTP_SERVICE_CONFIG_ID)99, &dummy, sizeof(dummy), NULL);
                gle = sf_gle_read();
                sf_log_step(cfg, "http_net", 0, step, "http_scfg_badid", (int64_t)src, gle, "");
            }

            if (g_api.HttpDeleteServiceConfiguration) {
                HTTP_SERVICE_CONFIG_SSL_SET ssl_short;
                memset(&ssl_short, 0, sizeof(ssl_short));
                sf_set_ctx(cfg, "http_net", 0, ++step, "http_dcfg_short");
                sf_gle_arm();
                ULONG drc = g_api.HttpDeleteServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &ssl_short, sizeof(HTTP_SERVICE_CONFIG_SSL_KEY), NULL);
                gle = sf_gle_read();
                sf_log_step(cfg, "http_net", 0, step, "http_dcfg_short", (int64_t)drc, gle, "");
            }

            /* HttpFindUrlGroupId boundary probes (always keep step numbers aligned) */
            if (g_api.HttpFindUrlGroupId) {
                HTTP_URL_GROUP_ID fgid = 0;
                sf_set_ctx(cfg, "http_net", 0, ++step, "http_find_ug_null");
                sf_gle_arm();
                ULONG frc = g_api.HttpFindUrlGroupId(NULL, NULL, &fgid);
                gle = sf_gle_read();
                sf_log_step(cfg, "http_net", 0, step, "http_find_ug_null", (int64_t)frc, gle, "");

                sf_set_ctx(cfg, "http_net", 0, ++step, "http_find_ug_nullout");
                sf_gle_arm();
                frc = g_api.HttpFindUrlGroupId(L"http://127.0.0.1:80/", NULL, NULL);
                gle = sf_gle_read();
                sf_log_step(cfg, "http_net", 0, step, "http_find_ug_nullout", (int64_t)frc, gle, "");

                sf_set_ctx(cfg, "http_net", 0, ++step, "http_find_ug_badq");
                sf_gle_arm();
                frc = g_api.HttpFindUrlGroupId(L"http://127.0.0.1:65432/x/", NULL, &fgid);
                gle = sf_gle_read();
                sf_log_step(cfg, "http_net", 0, step, "http_find_ug_badq", (int64_t)frc, gle, "");
            } else {
                sf_log_step(cfg, "http_net", 0, ++step, "http_find_ug_null", 0, 0, "skip=1");
                sf_log_step(cfg, "http_net", 0, ++step, "http_find_ug_nullout", 0, 0, "skip=1");
                sf_log_step(cfg, "http_net", 0, ++step, "http_find_ug_badq", 0, 0, "skip=1");
            }

            g_api.HttpTerminate(HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL);
        }
    }

    /* 2. WSANSPIoctl(SIO_NSP_NOTIFY_CHANGE) EVENT / PORT / APC / HWND */
    {
        WSAQUERYSETW qs;
        memset(&qs, 0, sizeof(qs));
        qs.dwSize = sizeof(qs);
        qs.dwNameSpace = NS_NLA;

        /* EVENT */
        HANDLE lh = NULL;
        if (WSALookupServiceBeginW(&qs, LUP_RETURN_NAME, &lh) == 0 && lh) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            WSAOVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = ev;
            WSACOMPLETION comp;
            memset(&comp, 0, sizeof(comp));
            comp.Type = NSP_NOTIFY_EVENT;
            comp.Parameters.Event.lpOverlapped = &ov;
            DWORD retb = 0;
            sf_set_ctx(cfg, "http_net", 0, ++step, "nsp_ioctl_event");
            sf_gle_arm();
            int r = WSANSPIoctl(lh, 0x88000019u, NULL, 0, NULL, 0, &retb, &comp);
            DWORD gle = sf_gle_read();
            int er = WSALookupServiceEnd(lh);
            CloseHandle(ev);
            sf_log_step(cfg, "http_net", 0, step, "nsp_ioctl_event", r, gle, "end=%d", er);
        }

        /* PORT */
        lh = NULL;
        if (WSALookupServiceBeginW(&qs, LUP_RETURN_NAME, &lh) == 0 && lh) {
            HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
            WSAOVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            WSACOMPLETION comp;
            memset(&comp, 0, sizeof(comp));
            comp.Type = NSP_NOTIFY_PORT;
            comp.Parameters.Port.lpOverlapped = &ov;
            comp.Parameters.Port.hPort = iocp;
            comp.Parameters.Port.Key = 0x55AAu;
            DWORD retb = 0;
            sf_set_ctx(cfg, "http_net", 0, ++step, "nsp_ioctl_port");
            sf_gle_arm();
            int r = WSANSPIoctl(lh, 0x88000019u, NULL, 0, NULL, 0, &retb, &comp);
            DWORD gle = sf_gle_read();
            WSALookupServiceEnd(lh);
            DWORD b = 0; ULONG_PTR k = 0; LPOVERLAPPED pov = NULL;
            BOOL gq = GetQueuedCompletionStatus(iocp, &b, &k, &pov, 500);
            DWORD gq_err = GetLastError();
            CloseHandle(iocp);
            sf_log_step(cfg, "http_net", 0, step, "nsp_ioctl_port", r, gle, "gq=%d,e=%lu,km=%d",
                        gq ? 1 : 0, (unsigned long)gq_err, (k == 0x55AAu && pov == &ov) ? 1 : 0);
        }

        /* APC */
        lh = NULL;
        if (WSALookupServiceBeginW(&qs, LUP_RETURN_NAME, &lh) == 0 && lh) {
            WSAOVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            WSACOMPLETION comp;
            memset(&comp, 0, sizeof(comp));
            comp.Type = NSP_NOTIFY_APC;
            comp.Parameters.Apc.lpOverlapped = &ov;
            comp.Parameters.Apc.lpfnCompletionProc = p8_nsp_apc_cb;
            DWORD retb = 0;
            g_nsp_apc_calls = 0;
            g_nsp_apc_err = 0;
            sf_set_ctx(cfg, "http_net", 0, ++step, "nsp_ioctl_apc");
            sf_gle_arm();
            int r = WSANSPIoctl(lh, 0x88000019u, NULL, 0, NULL, 0, &retb, &comp);
            DWORD gle = sf_gle_read();
            WSALookupServiceEnd(lh);
            SleepEx(30, TRUE);
            sf_log_step(cfg, "http_net", 0, step, "nsp_ioctl_apc", r, gle, "cb=%ld,ae=%lu",
                        (long)g_nsp_apc_calls, (unsigned long)g_nsp_apc_err);
        }

        /* HWND */
        lh = NULL;
        if (WSALookupServiceBeginW(&qs, LUP_RETURN_NAME, &lh) == 0 && lh) {
            WSACOMPLETION comp;
            memset(&comp, 0, sizeof(comp));
            comp.Type = NSP_NOTIFY_HWND;
            comp.Parameters.WindowMessage.hWnd = NULL;
            comp.Parameters.WindowMessage.uMsg = WM_USER + 7;
            DWORD retb = 0;
            sf_set_ctx(cfg, "http_net", 0, ++step, "nsp_ioctl_hwnd_null");
            sf_gle_arm();
            int r = WSANSPIoctl(lh, 0x88000019u, NULL, 0, NULL, 0, &retb, &comp);
            DWORD gle = sf_gle_read();
            WSALookupServiceEnd(lh);
            sf_log_step(cfg, "http_net", 0, step, "nsp_ioctl_hwnd_null", r, gle, "");
        }
    }

    /* 3. Tcpip4/6_WSH* (SF_TRY-guarded: NULL HelperDllSocketContext may AV on Win11 mswsock) */
    if (g_api.Tcpip4_WSHSetSocketInformation && g_api.Tcpip4_WSHGetSocketInformation &&
        g_api.Tcpip4_WSHIoctl && g_api.Tcpip4_WSHJoinLeaf) {
        SOCKET s4 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s4 != INVALID_SOCKET) {
            int on = 1, got = 0, glen = (int)sizeof(got);
            volatile int sr = -1, gr = -1;
            volatile DWORD gle = 0, seh = 0;
            sf_set_ctx(cfg, "http_net", 0, ++step, "wsh4_set_get");
            sf_gle_arm();
            SF_TRY {
                sr = g_api.Tcpip4_WSHSetSocketInformation(NULL, s4, NULL, NULL, SOL_SOCKET, SO_REUSEADDR, (char *)&on, (int)sizeof(on));
                gr = g_api.Tcpip4_WSHGetSocketInformation(NULL, s4, NULL, NULL, SOL_SOCKET, SO_REUSEADDR, (char *)&got, &glen);
                gle = sf_gle_read();
            } SF_CATCH(seh) { sr = -1; } SF_TRY_END;
            sf_log_step(cfg, "http_net", 0, step, "wsh4_set_get", (sr == 0 && gr == 0) ? 0 : -1,
                        seh ? 0 : gle, "v=%d,seh=0x%lx", got ? 1 : 0, (unsigned long)seh);

            u_long avail = 0xDEADBEEFu;
            DWORD retb = 0;
            int comp = 0;
            volatile int ir = -1;
            gle = 0; seh = 0;
            sf_set_ctx(cfg, "http_net", 0, ++step, "wsh4_ioctl");
            sf_gle_arm();
            SF_TRY {
                ir = g_api.Tcpip4_WSHIoctl(NULL, s4, NULL, NULL, FIONREAD, NULL, 0, &avail, sizeof(avail), &retb, NULL, NULL, &comp);
                gle = sf_gle_read();
            } SF_CATCH(seh) { ir = -1; } SF_TRY_END;
            sf_log_step(cfg, "http_net", 0, step, "wsh4_ioctl", ir, seh ? 0 : gle,
                        "av=%lu,c=%d,seh=0x%lx", (unsigned long)avail, comp, (unsigned long)seh);

            struct sockaddr_in mc4;
            memset(&mc4, 0, sizeof(mc4));
            mc4.sin_family = AF_INET;
            mc4.sin_addr.s_addr = inet_addr("239.255.1.1");
            mc4.sin_port = htons(5000);
            volatile int jr = -1;
            gle = 0; seh = 0;
            sf_set_ctx(cfg, "http_net", 0, ++step, "wsh4_joinleaf");
            sf_gle_arm();
            SF_TRY {
                jr = g_api.Tcpip4_WSHJoinLeaf(NULL, s4, NULL, NULL, NULL, INVALID_SOCKET, &mc4, sizeof(mc4), NULL, NULL, NULL, NULL, 1);
                gle = sf_gle_read();
            } SF_CATCH(seh) { jr = -1; } SF_TRY_END;
            sf_log_step(cfg, "http_net", 0, step, "wsh4_joinleaf", jr, seh ? 0 : gle, "seh=0x%lx", (unsigned long)seh);
            closesocket(s4);
        } else {
            sf_log_step(cfg, "http_net", 0, ++step, "wsh4_set_get", 0, 0, "skip=1");
            sf_log_step(cfg, "http_net", 0, ++step, "wsh4_ioctl", 0, 0, "skip=1");
            sf_log_step(cfg, "http_net", 0, ++step, "wsh4_joinleaf", 0, 0, "skip=1");
        }
    } else {
        sf_log_step(cfg, "http_net", 0, ++step, "wsh4_set_get", 0, 0, "skip=1");
        sf_log_step(cfg, "http_net", 0, ++step, "wsh4_ioctl", 0, 0, "skip=1");
        sf_log_step(cfg, "http_net", 0, ++step, "wsh4_joinleaf", 0, 0, "skip=1");
    }
    if (g_api.Tcpip6_WSHSetSocketInformation && g_api.Tcpip6_WSHGetSocketInformation &&
        g_api.Tcpip6_WSHIoctl && g_api.Tcpip6_WSHJoinLeaf) {
        SOCKET s6 = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
        if (s6 != INVALID_SOCKET) {
            int on = 1, got = 0, glen = (int)sizeof(got);
            volatile int sr = -1, gr = -1;
            volatile DWORD gle = 0, seh = 0;
            sf_set_ctx(cfg, "http_net", 0, ++step, "wsh6_set_get");
            sf_gle_arm();
            SF_TRY {
                sr = g_api.Tcpip6_WSHSetSocketInformation(NULL, s6, NULL, NULL, SOL_SOCKET, SO_REUSEADDR, (char *)&on, (int)sizeof(on));
                gr = g_api.Tcpip6_WSHGetSocketInformation(NULL, s6, NULL, NULL, SOL_SOCKET, SO_REUSEADDR, (char *)&got, &glen);
                gle = sf_gle_read();
            } SF_CATCH(seh) { sr = -1; } SF_TRY_END;
            sf_log_step(cfg, "http_net", 0, step, "wsh6_set_get", (sr == 0 && gr == 0) ? 0 : -1,
                        seh ? 0 : gle, "v=%d,seh=0x%lx", got ? 1 : 0, (unsigned long)seh);

            u_long avail = 0xDEADBEEFu;
            DWORD retb = 0;
            int comp = 0;
            volatile int ir = -1;
            gle = 0; seh = 0;
            sf_set_ctx(cfg, "http_net", 0, ++step, "wsh6_ioctl");
            sf_gle_arm();
            SF_TRY {
                ir = g_api.Tcpip6_WSHIoctl(NULL, s6, NULL, NULL, FIONREAD, NULL, 0, &avail, sizeof(avail), &retb, NULL, NULL, &comp);
                gle = sf_gle_read();
            } SF_CATCH(seh) { ir = -1; } SF_TRY_END;
            sf_log_step(cfg, "http_net", 0, step, "wsh6_ioctl", ir, seh ? 0 : gle,
                        "av=%lu,c=%d,seh=0x%lx", (unsigned long)avail, comp, (unsigned long)seh);
            closesocket(s6);
        } else {
            sf_log_step(cfg, "http_net", 0, ++step, "wsh6_set_get", 0, 0, "skip=1");
            sf_log_step(cfg, "http_net", 0, ++step, "wsh6_ioctl", 0, 0, "skip=1");
        }
    } else {
        sf_log_step(cfg, "http_net", 0, ++step, "wsh6_set_get", 0, 0, "skip=1");
        sf_log_step(cfg, "http_net", 0, ++step, "wsh6_ioctl", 0, 0, "skip=1");
    }

    /* 4. iphlpapi: AllocateAndGetTcpExTableFromStack(AF_INET6) + CrossTimestamp */
    if (g_api.AllocateAndGetTcpExTableFromStack) {
        SOCKET ls6 = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        WORD port6 = 0;
        if (ls6 != INVALID_SOCKET) {
            struct sockaddr_in6 sa6;
            memset(&sa6, 0, sizeof(sa6));
            sa6.sin6_family = AF_INET6;
            sa6.sin6_addr.s6_addr[15] = 1;
            int sl = (int)sizeof(sa6);
            if (bind(ls6, (struct sockaddr *)&sa6, sizeof(sa6)) == 0 && listen(ls6, 2) == 0 &&
                getsockname(ls6, (struct sockaddr *)&sa6, &sl) == 0) {
                port6 = sa6.sin6_port;
            }
        }
        void *tbl = NULL;
        sf_set_ctx(cfg, "http_net", 0, ++step, "iphlp_tcpex6");
        sf_gle_arm();
        DWORD r = g_api.AllocateAndGetTcpExTableFromStack(&tbl, TRUE, GetProcessHeap(), 0, AF_INET6);
        DWORD gle = sf_gle_read();
        int found = (port6 == 0) ? 1 : 0;
        if (r == NO_ERROR && tbl) {
            DWORD cnt = *(DWORD *)tbl;
            const BYTE *rows = (const BYTE *)tbl + 4;
            for (DWORD i = 0; i < cnt; i++) {
                DWORD lport = 0;
                memcpy(&lport, rows + i * 56 + 20, 4);
                if ((WORD)lport == port6) { found = 1; break; }
            }
            HeapFree(GetProcessHeap(), 0, tbl);
        }
        if (ls6 != INVALID_SOCKET) closesocket(ls6);
        sf_log_step(cfg, "http_net", 0, step, "iphlp_tcpex6", (int64_t)r, gle, "found=%d", found);

        tbl = NULL;
        sf_set_ctx(cfg, "http_net", 0, ++step, "iphlp_tcpex_badaf");
        sf_gle_arm();
        r = g_api.AllocateAndGetTcpExTableFromStack(&tbl, TRUE, GetProcessHeap(), 0, 99);
        gle = sf_gle_read();
        if (tbl) HeapFree(GetProcessHeap(), 0, tbl);
        sf_log_step(cfg, "http_net", 0, step, "iphlp_tcpex_badaf", (int64_t)r, gle, "");
    } else {
        sf_log_step(cfg, "http_net", 0, ++step, "iphlp_tcpex6", 0, 0, "skip=1");
        sf_log_step(cfg, "http_net", 0, ++step, "iphlp_tcpex_badaf", 0, 0, "skip=1");
    }
    if (g_api.CaptureInterfaceHardwareCrossTimestamp) {
        uint64_t bad_luid = 0x000600FFFFFF0000ULL;
        uint64_t xts[3] = { 0, 0, 0 };
        sf_set_ctx(cfg, "http_net", 0, ++step, "iphlp_xts_null");
        sf_gle_arm();
        DWORD xr = g_api.CaptureInterfaceHardwareCrossTimestamp(NULL, xts);
        DWORD gle = sf_gle_read();
        sf_log_step(cfg, "http_net", 0, step, "iphlp_xts_null", (int64_t)xr, gle, "");

        sf_set_ctx(cfg, "http_net", 0, ++step, "iphlp_xts_bad");
        sf_gle_arm();
        xr = g_api.CaptureInterfaceHardwareCrossTimestamp(&bad_luid, xts);
        gle = sf_gle_read();
        sf_log_step(cfg, "http_net", 0, step, "iphlp_xts_bad", (int64_t)xr, gle, "");
    }

    /* 5. dnsapi: DnsQueryEx, DnsQueryExW/A/UTF8, DnsQueryRaw (loopback only), DnsValidateServerArray, Dns_* wire */
    if (g_api.DnsQueryEx) {
        P8_DNS_QUERY_REQ rq;
        P8_DNS_QUERY_RES rs;
        memset(&rq, 0, sizeof(rq));
        memset(&rs, 0, sizeof(rs));
        rq.Version = 1;
        rq.QueryName = L"";
        rq.QueryType = 1;
        rq.QueryOptions = 0x10; /* DNS_QUERY_NO_WIRE_QUERY */
        rs.Version = 1;
        sf_set_ctx(cfg, "http_net", 0, ++step, "dns_qex_empty");
        sf_gle_arm();
        LONG st = g_api.DnsQueryEx(&rq, &rs, NULL);
        DWORD gle = sf_gle_read();
        if (rs.pQueryRecords && g_api.DnsRecordListFree) g_api.DnsRecordListFree(rs.pQueryRecords, 1);
        sf_log_step(cfg, "http_net", 0, step, "dns_qex_empty", st, gle, "qs=%ld", (long)rs.QueryStatus);

        memset(&rq, 0, sizeof(rq));
        memset(&rs, 0, sizeof(rs));
        rq.Version = 1;
        rq.QueryName = L"localhost";
        rq.QueryType = 1;
        rs.Version = 1;
        sf_set_ctx(cfg, "http_net", 0, ++step, "dns_qex_lo");
        sf_gle_arm();
        st = g_api.DnsQueryEx(&rq, &rs, NULL);
        gle = sf_gle_read();
        int is_lo = (st == 0 && rs.pQueryRecords && rs.pQueryRecords->Data.A == htonl(INADDR_LOOPBACK)) ? 1 : 0;
        if (rs.pQueryRecords && g_api.DnsRecordListFree) g_api.DnsRecordListFree(rs.pQueryRecords, 1);
        sf_log_step(cfg, "http_net", 0, step, "dns_qex_lo", st, gle, "qs=%ld,lo=%d", (long)rs.QueryStatus, is_lo);
    }
    if (g_api.DnsQueryExW && g_api.DnsQueryExA && g_api.DnsQueryExUTF8 && g_api.DnsRecordListFree) {
        sf_set_ctx(cfg, "http_net", 0, ++step, "dns_qex1_null");
        sf_gle_arm();
        volatile LONG sw = 0, sa = 0, su = 0;
        DWORD exc_dns = 0;
        SF_TRY { sw = g_api.DnsQueryExW(NULL);    } SF_CATCH(exc_dns) { sw = (LONG)exc_dns; } SF_TRY_END;
        SF_TRY { sa = g_api.DnsQueryExA(NULL);    } SF_CATCH(exc_dns) { sa = (LONG)exc_dns; } SF_TRY_END;
        SF_TRY { su = g_api.DnsQueryExUTF8(NULL); } SF_CATCH(exc_dns) { su = (LONG)exc_dns; } SF_TRY_END;
        DWORD gle = sf_gle_read();
        sf_log_step(cfg, "http_net", 0, step, "dns_qex1_null", sw, gle, "a=%ld,u=%ld", (long)sa, (long)su);

        /* 1-arg DnsQueryExW/A/UTF8 take undocumented internal struct; probe safely with 256B zeroed buffer. */
        BYTE zbuf[256];
        memset(zbuf, 0, sizeof(zbuf));
        sf_set_ctx(cfg, "http_net", 0, ++step, "dns_qex1_zero");
        sf_gle_arm();
        SF_TRY { sw = g_api.DnsQueryExW(zbuf);    } SF_CATCH(exc_dns) { sw = (LONG)exc_dns; } SF_TRY_END;
        memset(zbuf, 0, sizeof(zbuf));
        SF_TRY { sa = g_api.DnsQueryExA(zbuf);    } SF_CATCH(exc_dns) { sa = (LONG)exc_dns; } SF_TRY_END;
        memset(zbuf, 0, sizeof(zbuf));
        SF_TRY { su = g_api.DnsQueryExUTF8(zbuf); } SF_CATCH(exc_dns) { su = (LONG)exc_dns; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, "http_net", 0, step, "dns_qex1_zero", sw, gle, "a=%ld,u=%ld", (long)sa, (long)su);
    }
    if (g_api.DnsQueryRaw && g_api.DnsQueryRawResultFree) {
        sf_set_ctx(cfg, "http_net", 0, ++step, "dns_qraw_null");
        BYTE cancel[32] = { 0 };
        sf_gle_arm();
        volatile LONG st = 0;
        DWORD exc_qr = 0;
        SF_TRY { st = g_api.DnsQueryRaw(NULL, cancel); } SF_CATCH(exc_qr) { st = (LONG)exc_qr; } SF_TRY_END;
        DWORD gle = sf_gle_read();
        sf_log_step(cfg, "http_net", 0, step, "dns_qraw_null", st, gle, "");

        p8_dns_srv_t ds;
        memset(&ds, 0, sizeof(ds));
        ds.udp_s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (ds.udp_s != INVALID_SOCKET) {
            struct sockaddr_in dsa;
            memset(&dsa, 0, sizeof(dsa));
            dsa.sin_family = AF_INET;
            dsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            int dl = (int)sizeof(dsa);
            if (bind(ds.udp_s, (struct sockaddr *)&dsa, sizeof(dsa)) == 0 &&
                getsockname(ds.udp_s, (struct sockaddr *)&dsa, &dl) == 0) {
                ds.udp_port = ntohs(dsa.sin_port);
                HANDLE th = CreateThread(NULL, 0, p8_dns_udp_srv, &ds, 0, NULL);
                P8_DNS_CUSTOM_SERVER cs_arr[2];
                memset(cs_arr, 0, sizeof(cs_arr));
                cs_arr[0].dwServerType = 1;
                cs_arr[1].dwServerType = 1;
                memcpy(cs_arr[1].MaxSa, &dsa, sizeof(dsa));

                p8_dns_raw_cb_state_t *cb_st = (p8_dns_raw_cb_state_t *)calloc(1, sizeof(*cb_st));
                if (cb_st) {
                    cb_st->refs = 1;
                    cb_st->ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                    P8_DNS_RAW_REQ rq;
                    memset(&rq, 0, sizeof(rq));
                    rq.version = 1;
                    rq.resultsVersion = 1;
                    rq.dnsQueryName = (WCHAR *)L"rawtest.example";
                    rq.dnsQueryType = 1;
                    rq.queryCompletionCallback = p8_dns_raw_cb;
                    rq.queryContext = cb_st;
                    rq.customServersSize = 2;
                    rq.customServers = cs_arr;
                    rq.protocol = 1;
                    sf_set_ctx(cfg, "http_net", 0, ++step, "dns_qraw_udp");
                    InterlockedIncrement(&cb_st->refs); /* callback's ref */
                    sf_gle_arm();
                    st = g_api.DnsQueryRaw(&rq, cancel);
                    gle = sf_gle_read();
                    int ip_ok = 0;
                    if (st == 9506) {
                        if (WaitForSingleObject(cb_st->ev, 2000) == WAIT_OBJECT_0) {
                            ip_ok = (cb_st->status == 0 && cb_st->ip4 == htonl(0x0A141E28u)) ? 1 : 0;
                        } else if (g_api.DnsCancelQueryRaw) {
                            g_api.DnsCancelQueryRaw(cancel);
                            WaitForSingleObject(cb_st->ev, 500);
                        }
                    } else {
                        p8_dns_raw_state_release(cb_st); /* callback won't run */
                    }
                    p8_dns_raw_state_release(cb_st);
                    InterlockedExchange(&ds.stop, 1);
                    if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
                    sf_log_step(cfg, "http_net", 0, step, "dns_qraw_udp", st, gle, "ok=%d", ip_ok);
                } else {
                    InterlockedExchange(&ds.stop, 1);
                    if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
                    sf_log_step(cfg, "http_net", 0, ++step, "dns_qraw_udp", 0, 0, "skip=1");
                }
            }
            closesocket(ds.udp_s);
        }
    }
    if (g_api.DnsValidateServerArray_W && g_api.DnsValidateServerArray_A) {
        DWORD zero_ip = 0, lo_ip = htonl(INADDR_LOOPBACK);
        sf_set_ctx(cfg, "http_net", 0, ++step, "dns_val_arr");
        sf_gle_arm();
        volatile DWORD r1 = 0, r2 = 0, r3 = 0, r4 = 0, r5 = 0;
        DWORD exc_dv = 0;
        SF_TRY { r1 = g_api.DnsValidateServerArray_W(0, NULL, NULL);     } SF_CATCH(exc_dv) { r1 = exc_dv; } SF_TRY_END;
        SF_TRY { r2 = g_api.DnsValidateServerArray_W(1, &zero_ip, NULL); } SF_CATCH(exc_dv) { r2 = exc_dv; } SF_TRY_END;
        SF_TRY { r3 = g_api.DnsValidateServerArray_W(1, &lo_ip, NULL);   } SF_CATCH(exc_dv) { r3 = exc_dv; } SF_TRY_END;
        SF_TRY { r4 = g_api.DnsValidateServerArray_A(1, &zero_ip, NULL); } SF_CATCH(exc_dv) { r4 = exc_dv; } SF_TRY_END;
        SF_TRY { r5 = g_api.DnsValidateServerArray_A(1, &lo_ip, NULL);   } SF_CATCH(exc_dv) { r5 = exc_dv; } SF_TRY_END;
        DWORD gle = sf_gle_read();
        sf_log_step(cfg, "http_net", 0, step, "dns_val_arr", (int64_t)r1, gle,
                    "z=%lu,lo=%lu,az=%lu,alo=%lu",
                    (unsigned long)r2, (unsigned long)r3, (unsigned long)r4, (unsigned long)r5);
    }
    /* Documented Win32 DNS wire question write + answer extract (safe on Win11 26100) */
    if (g_api.DnsWriteQuestionToBuffer_W && g_api.DnsExtractRecordsFromMessage_W && g_api.DnsRecordListFree) {
        BYTE qbuf[256], rbuf[256];
        memset(qbuf, 0, sizeof(qbuf));
        memset(rbuf, 0, sizeof(rbuf));
        DWORD qsz = sizeof(qbuf);
        sf_set_ctx(cfg, "http_net", 0, ++step, "dns_wire_rt");
        sf_gle_arm();
        BOOL wq = g_api.DnsWriteQuestionToBuffer_W(qbuf, &qsz, L"wire.example", 1, 0x1234, TRUE);
        DWORD gle = sf_gle_read();
        LONG est = -1;
        int match = 0;
        if (wq && qsz >= 12 && qsz < 200) {
            int rlen = build_dns_a_reply(qbuf, (int)qsz, rbuf, (int)sizeof(rbuf));
            if (rlen > 12) {
                P8_DNS_REC *parsed = NULL;
                est = g_api.DnsExtractRecordsFromMessage_W(rbuf, (WORD)rlen, &parsed);
                if (est == 0 && parsed && parsed->wType == 1 && parsed->Data.A == htonl(0x0A141E28u))
                    match = 1;
                if (parsed) g_api.DnsRecordListFree(parsed, 1);
            }
        }
        sf_log_step(cfg, "http_net", 0, step, "dns_wire_rt", wq ? 1 : 0, gle, "est=%ld,m=%d", (long)est, match);
    } else {
        sf_log_step(cfg, "http_net", 0, ++step, "dns_wire_rt", 0, 0, "skip=1");
    }

    /* 6. qwave: QOSCreateHandle, AddSocket, SetOutgoingRate, QueryFlow, TrackClient, Notify, Cancel */
    if (g_api.QOSCreateHandle && g_api.QOSCloseHandle && g_api.QOSAddSocketToFlow &&
        g_api.QOSSetFlow && g_api.QOSQueryFlow && g_api.QOSStartTrackingClient &&
        g_api.QOSStopTrackingClient) {
        QOS_VERSION qv = { 1, 0 };
        HANDLE qh = NULL;
        sf_set_ctx(cfg, "http_net", 0, ++step, "qos_create");
        sf_gle_arm();
        BOOL ok = g_api.QOSCreateHandle(&qv, &qh);
        DWORD gle = sf_gle_read();
        sf_log_step(cfg, "http_net", 0, step, "qos_create", ok ? 1 : 0, gle, "");

        if (ok && qh) {
            SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            int sl = (int)sizeof(sa);
            SOCKET cli = INVALID_SOCKET, srv = INVALID_SOCKET;
            if (ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
                listen(ls, 2) == 0 && getsockname(ls, (struct sockaddr *)&sa, &sl) == 0) {
                cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                if (cli != INVALID_SOCKET && connect(cli, (struct sockaddr *)&sa, sizeof(sa)) == 0)
                    srv = accept(ls, NULL, NULL);
            }
            QOS_FLOWID fid = 0;
            if (cli != INVALID_SOCKET) {
                sf_set_ctx(cfg, "http_net", 0, ++step, "qos_flow_ops");
                BOOL aok = g_api.QOSAddSocketToFlow(qh, cli, NULL, QOSTrafficTypeAudioVideo, 0, &fid);
                QOS_FLOWRATE_OUTGOING rate;
                memset(&rate, 0, sizeof(rate));
                rate.Bandwidth = 8000000ULL;
                rate.ShapingBehavior = QOSShapeOnly;
                rate.Reason = QOSFlowRateContentChange;
                sf_gle_arm();
                BOOL sok = aok ? g_api.QOSSetFlow(qh, fid, QOSSetOutgoingRate, sizeof(rate), &rate, 0, NULL) : FALSE;
                gle = sf_gle_read();
                QOS_FLOWRATE_OUTGOING qrate;
                memset(&qrate, 0, sizeof(qrate));
                ULONG qsz = 4;
                BOOL short_ok = g_api.QOSQueryFlow(qh, fid, QOSQueryOutgoingRate, &qsz, &qrate, 0, NULL);
                DWORD short_err = GetLastError();
                BOOL qok = g_api.QOSQueryFlow(qh, fid, QOSQueryOutgoingRate, &qsz, &qrate, 0, NULL);
                QOS_FLOW_FUNDAMENTALS ff;
                memset(&ff, 0, sizeof(ff));
                ULONG fsz = sizeof(ff);
                BOOL fok = g_api.QOSQueryFlow(qh, fid, QOSQueryFlowFundamentals, &fsz, &ff, 0, NULL);
                sf_log_step(cfg, "http_net", 0, step, "qos_flow_ops", sok ? 1 : 0, gle,
                            "a=%d,sh=%d,se=%lu,q=%d,bw=%d,f=%d,bws=%d",
                            aok ? 1 : 0, short_ok ? 1 : 0, (unsigned long)short_err,
                            qok ? 1 : 0, (qrate.Bandwidth == 8000000ULL) ? 1 : 0,
                            fok ? 1 : 0, ff.BottleneckBandwidthSet ? 1 : 0);

                sf_set_ctx(cfg, "http_net", 0, ++step, "qos_track_lo");
                sf_gle_arm();
                BOOL tlo = g_api.QOSStartTrackingClient(qh, (PSOCKADDR)&sa, 0);
                gle = sf_gle_read();
                sf_log_step(cfg, "http_net", 0, step, "qos_track_lo", tlo ? 1 : 0, gle, "");

                if (g_api.QOSNotifyFlow && g_api.QOSCancel && aok) {
                    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                    OVERLAPPED ov;
                    memset(&ov, 0, sizeof(ov));
                    ov.hEvent = ev;
                    sf_set_ctx(cfg, "http_net", 0, ++step, "qos_notify_cancel");
                    sf_gle_arm();
                    BOOL nr = g_api.QOSNotifyFlow(qh, fid, QOSNotifyCongested, NULL, NULL, 0, &ov);
                    gle = sf_gle_read();
                    BOOL cok = g_api.QOSCancel(qh, &ov);
                    WaitForSingleObject(ev, 500);
                    CloseHandle(ev);
                    sf_log_step(cfg, "http_net", 0, step, "qos_notify_cancel", nr ? 1 : 0, gle, "c=%d", cok ? 1 : 0);
                } else {
                    sf_set_ctx(cfg, "http_net", 0, ++step, "qos_notify_cancel");
                    sf_log_step(cfg, "http_net", 0, step, "qos_notify_cancel", 0, 0, "skip=1");
                }
                if (g_api.QOSRemoveSocketFromFlow && aok)
                    g_api.QOSRemoveSocketFromFlow(qh, cli, fid, 0);
            }
            if (srv != INVALID_SOCKET) closesocket(srv);
            if (cli != INVALID_SOCKET) closesocket(cli);
            if (ls != INVALID_SOCKET) closesocket(ls);
            g_api.QOSCloseHandle(qh);
        }
    }

    /* 7. wsdapi + query.dll (CIState dynamically optional on Win11 26100!) */
    if (g_api.WSDCreateDeviceHost && g_api.WSDCreateOutboundAttachment && g_api.WSDGenerateFault &&
        g_api.WSDGenerateFaultEx && g_api.WSDProcessFault && g_api.WSDFreeLinkedMemory) {
        void *obj = NULL;
        volatile HRESULT h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL;
        DWORD exc_wsd = 0;
        sf_set_ctx(cfg, "http_net", 0, ++step, "wsd_host_bounds");
        sf_gle_arm();
        SF_TRY { h1 = g_api.WSDCreateDeviceHost(L"urn:uuid:1111", NULL, NULL); } SF_CATCH(exc_wsd) { h1 = (HRESULT)exc_wsd; } SF_TRY_END;
        SF_TRY { h2 = g_api.WSDCreateDeviceHost(L"", NULL, &obj);              } SF_CATCH(exc_wsd) { h2 = (HRESULT)exc_wsd; } SF_TRY_END;
        SF_TRY { h3 = g_api.WSDCreateDeviceHost(L"urn:uuid:1111", NULL, &obj); } SF_CATCH(exc_wsd) { h3 = (HRESULT)exc_wsd; } SF_TRY_END;
        DWORD gle = sf_gle_read();
        if (obj) {
            void **vt = *(void ***)obj;
            ((HRESULT (WINAPI *)(void *))vt[6])(obj); /* Terminate */
            ((ULONG (WINAPI *)(void *))vt[2])(obj);
        }
        sf_log_step(cfg, "http_net", 0, step, "wsd_host_bounds", (int64_t)(uint32_t)h1, gle,
                    "h2=0x%lx,h3=0x%lx", (unsigned long)h2, (unsigned long)h3);

        obj = NULL;
        sf_set_ctx(cfg, "http_net", 0, ++step, "wsd_out_att");
        sf_gle_arm();
        HRESULT ha = g_api.WSDCreateOutboundAttachment(&obj);
        gle = sf_gle_read();
        HRESULT hab = E_FAIL;
        if (ha == S_OK && obj) {
            /* Do NOT call Write()/Close() without a consumer (blocks 60s on Win11).
             * Run Abort()+Release() on a bounded worker so even a blocking Release() cannot hang CI. */
            p8_wsd_abort_ctx_t *wctx = (p8_wsd_abort_ctx_t *)calloc(1, sizeof(*wctx));
            if (wctx) {
                wctx->obj = obj;
                wctx->hab = E_PENDING;
                wctx->refs = 2;
                HANDLE wth = CreateThread(NULL, 0, p8_wsd_abort_thread, wctx, 0, NULL);
                if (wth) {
                    if (WaitForSingleObject(wth, 500) == WAIT_OBJECT_0)
                        hab = wctx->hab;
                    else
                        hab = E_PENDING;
                    CloseHandle(wth);
                    if (InterlockedDecrement(&wctx->refs) == 0) free(wctx);
                } else {
                    free(wctx);
                    void **vt = *(void ***)obj;
                    hab = ((HRESULT (WINAPI *)(void *))vt[5])(obj);
                    ((ULONG (WINAPI *)(void *))vt[2])(obj);
                }
            } else {
                void **vt = *(void ***)obj;
                hab = ((HRESULT (WINAPI *)(void *))vt[5])(obj);
                ((ULONG (WINAPI *)(void *))vt[2])(obj);
            }
        }
        sf_log_step(cfg, "http_net", 0, step, "wsd_out_att", (int64_t)(uint32_t)ha, gle,
                    "ab=0x%lx", (unsigned long)hab);

        P8_WSD_SOAP_FAULT *flt = NULL;
        sf_set_ctx(cfg, "http_net", 0, ++step, "wsd_fault_rt");
        sf_gle_arm();
        HRESULT hf = g_api.WSDGenerateFault(L"Sender", L"BadArg", L"Invalid", L"det", NULL, (void **)&flt);
        gle = sf_gle_read();
        int fmatch = 0;
        if (hf == S_OK && flt) {
            P8_WSD_SOAP_FAULT *pf = NULL;
            if (g_api.WSDProcessFault(flt, NULL, (void **)&pf) == S_OK && pf) {
                fmatch = (pf->Code && pf->Code->Value && pf->Code->Value->LocalName &&
                          wcscmp(pf->Code->Value->LocalName, L"Sender") == 0) ? 1 : 0;
                g_api.WSDFreeLinkedMemory(pf);
            }
            g_api.WSDFreeLinkedMemory(flt);
        }
        /* Acyclic multi-reason list + NULL pCode probe (Win11-safe: never pass a cyclic list!) */
        P8_WSDXML_NAME cname = { NULL, L"Receiver" };
        P8_WSD_LOC_STR els[4] = {
            { L"en-US", L"r0" }, { L"en-US", L"r1" }, { L"en-US", L"r2" }, { L"en-US", L"r3" }
        };
        P8_WSD_LOC_STR_LIST nodes[4];
        for (int i = 0; i < 4; i++) {
            nodes[i].Element = &els[i];
            nodes[i].Next = (i < 3) ? &nodes[i + 1] : NULL;
        }
        P8_WSD_SOAP_FAULT *exf = NULL;
        HRESULT hex1 = g_api.WSDGenerateFaultEx(&cname, NULL, &nodes[0], NULL, (void **)&exf);
        int ex_cnt = 0;
        if (hex1 == S_OK && exf) {
            P8_WSD_LOC_STR_LIST *cur = exf->Reason ? exf->Reason->Text : NULL;
            while (cur && ex_cnt < 16) { ex_cnt++; cur = cur->Next; }
            g_api.WSDFreeLinkedMemory(exf);
        }
        P8_WSD_SOAP_FAULT *badf = NULL;
        volatile HRESULT hex2 = E_FAIL;
        DWORD exc_wfx = 0;
        SF_TRY { hex2 = g_api.WSDGenerateFaultEx(NULL, NULL, &nodes[0], NULL, (void **)&badf); } SF_CATCH(exc_wfx) { hex2 = (HRESULT)exc_wfx; } SF_TRY_END;
        if (badf) g_api.WSDFreeLinkedMemory(badf);
        sf_log_step(cfg, "http_net", 0, step, "wsd_fault_rt", (int64_t)(uint32_t)hf, gle,
                    "m=%d,ex1=0x%lx,n=%d,ex2=0x%lx", fmatch, (unsigned long)hex1, ex_cnt, (unsigned long)hex2);
    }

    /* query.dll CIState (absent on Win11 26100 -> emit skip=1) & LoadIFilter */
    {
        sf_set_ctx(cfg, "http_net", 0, ++step, "query_cistate");
        if (g_api.CIState) {
            DWORD stbuf[16];
            memset(stbuf, 0, sizeof(stbuf));
            sf_gle_arm();
            HRESULT hr = g_api.CIState(L"System", NULL, stbuf);
            DWORD gle = sf_gle_read();
            sf_log_step(cfg, "http_net", 0, step, "query_cistate", (int64_t)(uint32_t)hr, gle, "");
        } else {
            sf_log_step(cfg, "http_net", 0, step, "query_cistate", 0, 0, "skip=1");
        }
        if (g_api.LoadIFilter) {
            void *unk = NULL;
            volatile HRESULT h1 = E_FAIL, h2 = E_FAIL;
            DWORD exc_if = 0;
            sf_set_ctx(cfg, "http_net", 0, ++step, "query_loadifilter");
            sf_gle_arm();
            SF_TRY { h1 = g_api.LoadIFilter(L"", NULL, &unk); } SF_CATCH(exc_if) { h1 = (HRESULT)exc_if; } SF_TRY_END;
            SF_TRY { h2 = g_api.LoadIFilter(L"C:\\p8s6_missing_1440.bin", NULL, NULL); } SF_CATCH(exc_if) { h2 = (HRESULT)exc_if; } SF_TRY_END;
            DWORD gle = sf_gle_read();
            if (unk) ((IUnknown *)unk)->lpVtbl->Release((IUnknown *)unk);
            sf_log_step(cfg, "http_net", 0, step, "query_loadifilter", (int64_t)(uint32_t)h1, gle,
                        "h2=0x%lx", (unsigned long)h2);
        }
    }

    /* 8. wlanapi: Open/QueryInterface/SetInterface/HostedNetwork */
    if (g_api.WlanOpenHandle && g_api.WlanCloseHandle && g_api.WlanFreeMemory) {
        DWORD neg = 0;
        HANDLE wh = NULL;
        volatile DWORD r0 = 0;
        DWORD exc_wl = 0;
        sf_set_ctx(cfg, "http_net", 0, ++step, "wlan_open_bad");
        sf_gle_arm();
        SF_TRY { r0 = g_api.WlanOpenHandle(2, NULL, NULL, &wh); } SF_CATCH(exc_wl) { r0 = exc_wl; } SF_TRY_END;
        DWORD gle = sf_gle_read();
        sf_log_step(cfg, "http_net", 0, step, "wlan_open_bad", (int64_t)r0, gle, "");

        sf_set_ctx(cfg, "http_net", 0, ++step, "wlan_open");
        sf_gle_arm();
        DWORD r1 = g_api.WlanOpenHandle(2, NULL, &neg, &wh);
        gle = sf_gle_read();
        /* On Win11 without WlanSvc running, r1 can be ERROR_SERVICE_NOT_ACTIVE (1062); log normalized */
        sf_log_step(cfg, "http_net", 0, step, "wlan_open", (int64_t)r1, gle, "ok=%d", (r1 == ERROR_SUCCESS && wh) ? 1 : 0);
        if (r1 == ERROR_SUCCESS && wh) {
            if (g_api.WlanQueryInterface && g_api.WlanSetInterface) {
                GUID zero_g;
                memset(&zero_g, 0, sizeof(zero_g));
                DWORD dsz = 0, vt = 0;
                void *dp = NULL;
                sf_set_ctx(cfg, "http_net", 0, ++step, "wlan_qry_badguid");
                sf_gle_arm();
                DWORD qr = g_api.WlanQueryInterface(wh, &zero_g, 6, NULL, &dsz, &dp, &vt);
                gle = sf_gle_read();
                if (dp) g_api.WlanFreeMemory(dp);
                DWORD v = 1;
                DWORD sr = g_api.WlanSetInterface(wh, &zero_g, 6, sizeof(v), &v, NULL);
                sf_log_step(cfg, "http_net", 0, step, "wlan_qry_badguid", (int64_t)qr, gle, "sr=%lu", (unsigned long)sr);
            } else {
                sf_log_step(cfg, "http_net", 0, ++step, "wlan_qry_badguid", 0, 0, "skip=1");
            }
            if (g_api.WlanHostedNetworkSetSecondaryKey) {
                BYTE badk[] = "short";
                DWORD reason = 0;
                sf_set_ctx(cfg, "http_net", 0, ++step, "wlan_hn_badkey");
                sf_gle_arm();
                DWORD kr = g_api.WlanHostedNetworkSetSecondaryKey(wh, sizeof(badk), badk, TRUE, TRUE, &reason, NULL);
                gle = sf_gle_read();
                sf_log_step(cfg, "http_net", 0, step, "wlan_hn_badkey", (int64_t)kr, gle, "");
            } else {
                sf_log_step(cfg, "http_net", 0, ++step, "wlan_hn_badkey", 0, 0, "skip=1");
            }
            g_api.WlanCloseHandle(wh, NULL);
        } else {
            sf_log_step(cfg, "http_net", 0, ++step, "wlan_qry_badguid", 0, 0, "skip=1");
            sf_log_step(cfg, "http_net", 0, ++step, "wlan_hn_badkey", 0, 0, "skip=1");
        }
    } else {
        sf_log_step(cfg, "http_net", 0, ++step, "wlan_open_bad", 0, 0, "skip=1");
        sf_log_step(cfg, "http_net", 0, ++step, "wlan_open", 0, 0, "skip=1");
        sf_log_step(cfg, "http_net", 0, ++step, "wlan_qry_badguid", 0, 0, "skip=1");
        sf_log_step(cfg, "http_net", 0, ++step, "wlan_hn_badkey", 0, 0, "skip=1");
    }

    /* 9. mpr: WNetGetPropertyText / WNetDirectoryNotify / WNetPropertyDialog (unconnected) / I_MprSaveConn */
    if (g_api.WNetGetPropertyTextW && g_api.WNetGetPropertyTextA) {
        WCHAR unc_w[] = L"\\\\filesrv\\share", btn_w[32] = { 0 };
        char  unc_a[] = "\\\\filesrv\\share",  btn_a[32] = { 0 };
        sf_set_ctx(cfg, "http_net", 0, ++step, "mpr_proptext");
        sf_gle_arm();
        DWORD r1 = g_api.WNetGetPropertyTextW(1, 0, unc_w, btn_w, 32, 1);
        DWORD gle = sf_gle_read();
        DWORD r2 = g_api.WNetGetPropertyTextW(1, 0, unc_w, btn_w, 2, 1);
        DWORD r3 = g_api.WNetGetPropertyTextA(1, 0, unc_a, btn_a, 32, 1);
        sf_log_step(cfg, "http_net", 0, step, "mpr_proptext", (int64_t)r1, gle, "sh=%lu,a=%lu,h=%016llx",
                    (unsigned long)r2, (unsigned long)r3,
                    (unsigned long long)sf_hash_bytes(btn_a, strlen(btn_a)));
    }
    if (g_api.WNetDirectoryNotifyW && g_api.WNetPropertyDialogW) {
        WCHAR dirw[] = L"\\\\filesrv\\share\\d";
        WCHAR locw[] = L"Q:\\local";
        volatile DWORD r1 = 0, r2 = 0;
        DWORD exc_mp = 0;
        sf_set_ctx(cfg, "http_net", 0, ++step, "mpr_dir_dlg");
        sf_gle_arm();
        SF_TRY { r1 = g_api.WNetDirectoryNotifyW(NULL, dirw, 0); } SF_CATCH(exc_mp) { r1 = exc_mp; } SF_TRY_END;
        DWORD gle = sf_gle_read();
        SF_TRY { r2 = g_api.WNetPropertyDialogW(NULL, 1, 0, locw, 1); } SF_CATCH(exc_mp) { r2 = exc_mp; } SF_TRY_END;
        sf_log_step(cfg, "http_net", 0, step, "mpr_dir_dlg", (int64_t)r1, gle, "dlg=%lu", (unsigned long)r2);
    }
    if (g_api.I_MprSaveConn) {
        volatile DWORD r = 0;
        DWORD exc_ms = 0;
        sf_set_ctx(cfg, "http_net", 0, ++step, "mpr_saveconn_bad");
        sf_gle_arm();
        SF_TRY { r = g_api.I_MprSaveConn(NULL, NULL, 0, NULL, NULL, NULL, 0, 0, 0); } SF_CATCH(exc_ms) { r = exc_ms; } SF_TRY_END;
        DWORD gle = sf_gle_read();
        sf_log_step(cfg, "http_net", 0, step, "mpr_saveconn_bad", (int64_t)r, gle, "");
    } else {
        sf_log_step(cfg, "http_net", 0, ++step, "mpr_saveconn_bad", 0, 0, "skip=1");
    }

    /* 10. qmgr (BITS): param validation (no child processes or external transfers) */
    {
        void *mgr = NULL;
        sf_set_ctx(cfg, "http_net", 0, ++step, "bits_cocreate");
        sf_gle_arm();
        HRESULT hr = CoCreateInstance(&CLSID_BCM_P8, NULL, CLSCTX_LOCAL_SERVER, &IID_IBCM_P8, &mgr);
        DWORD gle = sf_gle_read();
        sf_log_step(cfg, "http_net", 0, step, "bits_cocreate", (int64_t)(uint32_t)hr, gle, "ok=%d", (hr == S_OK && mgr) ? 1 : 0);
        if (hr == S_OK && mgr) {
            GUID jid;
            void *job = NULL;
            volatile HRESULT hb = E_FAIL;
            DWORD exc_bt = 0;
            sf_set_ctx(cfg, "http_net", 0, ++step, "bits_create_bad");
            sf_gle_arm();
            SF_TRY { hb = VSLOT(mgr, 3, HRESULT (WINAPI *)(void *, LPCWSTR, DWORD, GUID *, void **))(mgr, NULL, 0, &jid, &job); } SF_CATCH(exc_bt) { hb = (HRESULT)exc_bt; } SF_TRY_END;
            gle = sf_gle_read();
            sf_log_step(cfg, "http_net", 0, step, "bits_create_bad", (int64_t)(uint32_t)hb, gle, "");

            sf_set_ctx(cfg, "http_net", 0, ++step, "bits_job_props");
            sf_gle_arm();
            HRESULT hc = VSLOT(mgr, 3, HRESULT (WINAPI *)(void *, LPCWSTR, DWORD, GUID *, void **))(mgr, L"P8S6Job", 0, &jid, &job);
            gle = sf_gle_read();
            HRESULT hp = E_FAIL, hgp = E_FAIL, hrng = E_FAIL;
            DWORD prio = 99;
            if (hc == S_OK && job) {
                hp  = VSLOT(job, 21, HRESULT (WINAPI *)(void *, DWORD))(job, 2 /* NORMAL */);
                hgp = VSLOT(job, 22, HRESULT (WINAPI *)(void *, DWORD *))(job, &prio);
                void *job3 = NULL;
                if (((IUnknown *)job)->lpVtbl->QueryInterface((IUnknown *)job, &IID_IBCJ3_P8, &job3) == S_OK && job3) {
                    hrng = VSLOT(job3, 44, HRESULT (WINAPI *)(void *, LPCWSTR, LPCWSTR, DWORD, const void *))(
                               job3, L"http://127.0.0.1:9/a", L"C:\\p8s6_none.bin", 0, NULL);
                    ((IUnknown *)job3)->lpVtbl->Release((IUnknown *)job3);
                }
                VSLOT(job, 8, HRESULT (WINAPI *)(void *))(job); /* Cancel */
                ((IUnknown *)job)->lpVtbl->Release((IUnknown *)job);
            }
            sf_log_step(cfg, "http_net", 0, step, "bits_job_props", (int64_t)(uint32_t)hc, gle,
                        "sp=0x%lx,gp=0x%lx,p=%lu,rng=0x%lx",
                        (unsigned long)hp, (unsigned long)hgp, (unsigned long)prio, (unsigned long)hrng);
            ((IUnknown *)mgr)->lpVtbl->Release((IUnknown *)mgr);
        }
    }

    /* 11. webservices: namedpipe channel binding invalid channel types */
    if (g_api.WsCreateListener && g_api.WsFreeListener) {
        WS_LISTENER *bad = NULL;
        sf_set_ctx(cfg, "http_net", 0, ++step, "ws_np_badtype");
        sf_gle_arm();
        HRESULT h1 = g_api.WsCreateListener(WS_CHANNEL_TYPE_DUPLEX, WS_NAMEDPIPE_CHANNEL_BINDING, NULL, 0, NULL, &bad, NULL);
        DWORD gle = sf_gle_read();
        HRESULT h2 = g_api.WsCreateListener(WS_CHANNEL_TYPE_REPLY, WS_NAMEDPIPE_CHANNEL_BINDING, NULL, 0, NULL, &bad, NULL);
        if (bad) g_api.WsFreeListener(bad);
        sf_log_step(cfg, "http_net", 0, step, "ws_np_badtype", (int64_t)(uint32_t)h1, gle, "h2=0x%lx", (unsigned long)h2);
    }

    /* 12. RAS >8192-line .pbk boundary probe (run ONCE in Stage 1 so Stage 2 stays fast on Win11) */
    sf_set_ctx(cfg, "http_net", 0, ++step, "ras_pbk_big");
    if (g_api.RasGetEntryPropertiesW && g_api.RasSetEntryPropertiesW && g_api.RasEnumEntriesW) {
        WCHAR bdir[MAX_PATH];
        if (sf_make_temp_dir(bdir, MAX_PATH, L"p8ras1")) {
            WCHAR bpbk[MAX_PATH];
            _snwprintf(bpbk, MAX_PATH, L"%ls\\big.pbk", bdir);
            HANDLE hf = CreateFileW(bpbk, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                const char hdr[] = "[BigEntry]\r\nEncoding=1\r\nType=2\r\n";
                WriteFile(hf, hdr, (DWORD)(sizeof(hdr) - 1), &wr, NULL);
                char chunk[4096];
                size_t pos = 0;
                for (int i = 0; i < 8300; i++) {
                    int n = snprintf(chunk + pos, sizeof(chunk) - pos, "K%04d=V%04d\r\n", i, i);
                    pos += (size_t)n;
                    if (pos > sizeof(chunk) - 48) { WriteFile(hf, chunk, (DWORD)pos, &wr, NULL); pos = 0; }
                }
                if (pos) WriteFile(hf, chunk, (DWORD)pos, &wr, NULL);
                const char tail[] = "MEDIA=rastapi\r\nPort=VPN1-0\r\nDevice=WAN Miniport (IKEv2)\r\nDEVICE=vpn\r\nPhoneNumber=10.0.0.1\r\n";
                WriteFile(hf, tail, (DWORD)(sizeof(tail) - 1), &wr, NULL);
                CloseHandle(hf);
            }
            P8_RASENTRYW_V4 e;
            memset(&e, 0, sizeof(e));
            e.dwSize = sizeof(e);
            DWORD cb = sizeof(e);
            sf_gle_arm();
            DWORD grc = g_api.RasGetEntryPropertiesW(bpbk, L"BigEntry", &e, &cb, NULL, NULL);
            DWORD gle = sf_gle_read();
            wcscpy(e.szLocalPhoneNumber, L"10.0.1.2");
            DWORD src = (grc == 0) ? g_api.RasSetEntryPropertiesW(bpbk, L"BigEntry", &e, sizeof(e), NULL, 0) : grc;
            P8_RASENTRYNAMEW en[4];
            memset(en, 0, sizeof(en));
            en[0].dwSize = sizeof(en[0]);
            DWORD ecb = sizeof(en), ecnt = 0;
            DWORD erc = g_api.RasEnumEntriesW(NULL, bpbk, en, &ecb, &ecnt);
            sf_rm_tree(bdir);
            sf_log_step(cfg, "http_net", 0, step, "ras_pbk_big", (int64_t)grc, gle,
                        "s=%lu,e=%lu,n=%lu", (unsigned long)src, (unsigned long)erc, (unsigned long)ecnt);
        } else {
            sf_log_step(cfg, "http_net", 0, step, "ras_pbk_big", 0, 0, "skip=1");
        }
    } else {
        sf_log_step(cfg, "http_net", 0, step, "ras_pbk_big", 0, 0, "skip=1");
    }
}

/* ---- Stage 2 helpers for http_net ---- */
typedef struct {
    uint16_t port;
    char     path[64];
    char     resp[512];
    int      ok;
} p8_http_cli_t;

static DWORD WINAPI p8_http_cli_thread(void *arg) {
    p8_http_cli_t *c = (p8_http_cli_t *)arg;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 0;
    DWORD tv = 2000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(c->port);
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
        char req[256];
        int rlen = snprintf(req, sizeof(req),
                            "GET %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                            c->path, (unsigned)c->port);
        send(s, req, rlen, 0);
        int tot = 0, n;
        while (tot < (int)sizeof(c->resp) - 1 && (n = recv(s, c->resp + tot, (int)sizeof(c->resp) - 1 - tot, 0)) > 0)
            tot += n;
        c->resp[tot] = '\0';
        c->ok = (tot > 0);
    }
    closesocket(s);
    return 0;
}

typedef struct {
    SOCKET ls;
    HANDLE entered;
    HANDLE release;
    SOCKET accepted;
    int    err;
} p8_defer_ctx_t;

static int CALLBACK p8_defer_cond(LPWSABUF a, LPWSABUF b, LPQOS c, LPQOS d,
                                  LPWSABUF e, LPWSABUF f, GROUP *g, DWORD_PTR data) {
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g;
    p8_defer_ctx_t *ctx = (p8_defer_ctx_t *)data;
    SetEvent(ctx->entered);
    WaitForSingleObject(ctx->release, 1500);
    return CF_DEFER;
}

static DWORD WINAPI p8_defer_thread(void *arg) {
    p8_defer_ctx_t *ctx = (p8_defer_ctx_t *)arg;
    ctx->accepted = WSAAccept(ctx->ls, NULL, NULL, p8_defer_cond, (DWORD_PTR)ctx);
    ctx->err = WSAGetLastError();
    return 0;
}

static WS_XML_STRING g_p8_ws_act = { 13, (BYTE *)"urn:p8s6:Ping", NULL, 0 };
static WS_XML_STRING g_p8_ws_loc = { 4,  (BYTE *)"Ping",          NULL, 0 };
static WS_XML_STRING g_p8_ws_ns  = { 11, (BYTE *)"urn:p8s6:ns",   NULL, 0 };
static WS_ELEMENT_DESCRIPTION g_p8_ws_elem = { &g_p8_ws_loc, &g_p8_ws_ns, WS_WSZ_TYPE, NULL };
static WS_MESSAGE_DESCRIPTION g_p8_ws_desc = { &g_p8_ws_act, &g_p8_ws_elem };

typedef struct {
    WCHAR          url[128];
    volatile LONG  refs;
    HRESULT        hr;
} p8_ws_cli_t;

static void p8_ws_cli_release(p8_ws_cli_t *a) {
    if (a && InterlockedDecrement(&a->refs) == 0) free(a);
}

static DWORD WINAPI p8_ws_np_cli_thread(void *arg) {
    p8_ws_cli_t *a = (p8_ws_cli_t *)arg;
    WS_CHANNEL *ch = NULL;
    WS_MESSAGE *msg = NULL;
    ULONG tm = 1500;
    WS_CHANNEL_PROPERTY cprops[4] = {
        { WS_CHANNEL_PROPERTY_CONNECT_TIMEOUT, &tm, sizeof(tm) },
        { WS_CHANNEL_PROPERTY_SEND_TIMEOUT,    &tm, sizeof(tm) },
        { WS_CHANNEL_PROPERTY_RECEIVE_TIMEOUT, &tm, sizeof(tm) },
        { WS_CHANNEL_PROPERTY_CLOSE_TIMEOUT,   &tm, sizeof(tm) }
    };
    HRESULT hr = g_api.WsCreateChannel(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_NAMEDPIPE_CHANNEL_BINDING, cprops, 4, NULL, &ch, NULL);
    if (hr == S_OK) {
        WS_ENDPOINT_ADDRESS ep = { { (ULONG)wcslen(a->url), a->url }, NULL, NULL, NULL };
        hr = g_api.WsOpenChannel(ch, &ep, NULL, NULL);
    }
    if (hr == S_OK) hr = g_api.WsCreateMessageForChannel(ch, NULL, 0, &msg, NULL);
    if (hr == S_OK) {
        WCHAR *txt = (WCHAR *)L"P8S6PipeOk";
        hr = g_api.WsSendMessage(ch, msg, &g_p8_ws_desc, WS_WRITE_REQUIRED_POINTER, &txt, sizeof(txt), NULL, NULL);
    }
    if (hr == S_OK) g_api.WsShutdownSessionChannel(ch, NULL, NULL);
    if (msg) g_api.WsFreeMessage(msg);
    if (ch) {
        if (hr != S_OK && g_api.WsAbortChannel) g_api.WsAbortChannel(ch, NULL);
        g_api.WsCloseChannel(ch, NULL, NULL);
        g_api.WsFreeChannel(ch);
    }
    a->hr = hr;
    p8_ws_cli_release(a);
    return 0;
}

/* ---- Stage 2 shared fixture for http_net ---- */
typedef struct {
    WCHAR                  tdir[MAX_PATH];
    char                   tdir_a[MAX_PATH];
    int                    http_ready;
    HTTP_SERVER_SESSION_ID sid;
    HTTP_URL_GROUP_ID      gid;
    HANDLE                 q1;
    HANDLE                 q2;
    uint16_t               hport;
    WCHAR                  base_url[128];
    WCHAR                  frag_url[128];
} p8_hn_env_t;

static int hn_env_init(p8_hn_env_t *e) {
    memset(e, 0, sizeof(*e));
    if (!sf_make_temp_dir(e->tdir, MAX_PATH, L"p8hn")) return 0;
    WideCharToMultiByte(CP_ACP, 0, e->tdir, -1, e->tdir_a, MAX_PATH, NULL, NULL);
    if (g_api.HttpInitialize && g_api.HttpCreateServerSession && g_api.HttpCreateUrlGroup &&
        g_api.HttpCreateRequestQueue && g_api.HttpSetUrlGroupProperty && g_api.HttpAddUrlToUrlGroup) {
        HTTPAPI_VERSION ver = HTTPAPI_VERSION_2;
        if (g_api.HttpInitialize(ver, HTTP_INITIALIZE_SERVER, NULL) == NO_ERROR) {
            e->hport = pick_free_tcp_port();
            if (e->hport &&
                g_api.HttpCreateServerSession(ver, &e->sid, 0) == NO_ERROR &&
                g_api.HttpCreateUrlGroup(e->sid, &e->gid, 0) == NO_ERROR &&
                g_api.HttpCreateRequestQueue(ver, NULL, NULL, 0, &e->q1) == NO_ERROR &&
                g_api.HttpCreateRequestQueue(ver, NULL, NULL, 0, &e->q2) == NO_ERROR) {
                HTTP_BINDING_INFO bi;
                memset(&bi, 0, sizeof(bi));
                bi.Flags.Present = 1;
                bi.RequestQueueHandle = e->q1;
                _snwprintf(e->base_url, 128, L"http://127.0.0.1:%u/p8/", (unsigned)e->hport);
                _snwprintf(e->frag_url, 128, L"http://127.0.0.1:%u/p8/frag", (unsigned)e->hport);
                if (g_api.HttpSetUrlGroupProperty(e->gid, HttpServerBindingProperty, &bi, sizeof(bi)) == NO_ERROR &&
                    g_api.HttpAddUrlToUrlGroup(e->gid, e->base_url, 0x1001, 0) == NO_ERROR) {
                    e->http_ready = 1;
                }
            }
            if (!e->http_ready) {
                if (e->gid) g_api.HttpCloseUrlGroup(e->gid);
                if (e->sid) g_api.HttpCloseServerSession(e->sid);
                if (e->q1)  g_api.HttpCloseRequestQueue(e->q1);
                if (e->q2)  g_api.HttpCloseRequestQueue(e->q2);
                g_api.HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
                e->gid = 0; e->sid = 0; e->q1 = NULL; e->q2 = NULL;
            }
        }
    }
    return 1;
}

static void hn_env_fini(p8_hn_env_t *e) {
    if (e->http_ready) {
        g_api.HttpCloseUrlGroup(e->gid);
        g_api.HttpCloseServerSession(e->sid);
        g_api.HttpCloseRequestQueue(e->q1);
        g_api.HttpCloseRequestQueue(e->q2);
        g_api.HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
    }
    if (e->tdir[0]) sf_rm_tree(e->tdir);
}

/* ---- Stage 2: http_net 16 seeds x 24 steps ---- */
static void http_net_stage2_seed(sf_config_t *cfg, uint64_t seed, const p8_hn_env_t *henv) {
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0xA11CE001ULL);

    const char *tdir_a = henv->tdir_a;
    int http_ready = henv->http_ready;
    HTTP_URL_GROUP_ID gid = henv->gid;
    HANDLE q1 = henv->q1, q2 = henv->q2;
    uint16_t hport = henv->hport;
    const WCHAR *frag_url = henv->frag_url;

    WCHAR pbk_path[MAX_PATH];
    _snwprintf(pbk_path, MAX_PATH, L"%ls\\s%llu.pbk", henv->tdir, (unsigned long long)seed);
    int pbk_big_done = 0;
    int af_unix_big_done = 0;

    for (uint32_t step = 1; step <= cfg->steps; step++) {
        /* Hoist ALL RNG draws before optional-API branches */
        uint32_t op = sf_rng_u32(&rng) % 8u;
        uint32_t sub = sf_rng_u32(&rng);
        uint32_t arg = sf_rng_u32(&rng);

        if (op == 0) {
            /* httpapi FragmentCache add / read / flush + FindUrlGroupId */
            sf_set_ctx(cfg, "http_net", seed, step, "http_frag_ops");
            if (http_ready && g_api.HttpAddFragmentToCache && g_api.HttpReadFragmentFromCache && g_api.HttpFlushResponseCache) {
                char payload[32];
                int plen = snprintf(payload, sizeof(payload), "FRAG_%08lx", (unsigned long)sub);
                HTTP_DATA_CHUNK dc;
                memset(&dc, 0, sizeof(dc));
                dc.DataChunkType = HttpDataChunkFromMemory;
                dc.FromMemory.pBuffer = payload;
                dc.FromMemory.BufferLength = (ULONG)plen;
                HTTP_CACHE_POLICY cp = { HttpCachePolicyUserInvalidates, 0 };
                sf_gle_arm();
                ULONG a_rc = g_api.HttpAddFragmentToCache(q1, frag_url, &dc, &cp, NULL);
                DWORD gle = sf_gle_read();
                char rbuf[32];
                memset(rbuf, 0, sizeof(rbuf));
                ULONG rlen = 0;
                ULONG r_rc = g_api.HttpReadFragmentFromCache(q1, frag_url, NULL, rbuf, sizeof(rbuf), &rlen, NULL);
                int match = (r_rc == NO_ERROR && rlen == (ULONG)plen && memcmp(rbuf, payload, (size_t)plen) == 0) ? 1 : 0;
                int ug_match = 0;
                if (g_api.HttpFindUrlGroupId) {
                    HTTP_URL_GROUP_ID fg = 0;
                    if (g_api.HttpFindUrlGroupId(henv->base_url, q1, &fg) == NO_ERROR && fg == gid) ug_match = 1;
                }
                if (arg & 1u) g_api.HttpFlushResponseCache(q1, frag_url, 0, NULL);
                sf_log_step(cfg, "http_net", seed, step, "http_frag_ops", (int64_t)a_rc, gle,
                            "r=%lu,m=%d,ug=%d", (unsigned long)r_rc, match, ug_match);
            } else {
                sf_log_step(cfg, "http_net", seed, step, "http_frag_ops", 0, 0, "skip=1");
            }
        } else if (op == 1) {
            /* httpapi async HttpWaitForDemandStart + loopback GET + HttpDelegateRequest (q1->q2) */
            sf_set_ctx(cfg, "http_net", seed, step, "http_demand_del");
            if (seed <= 4 && http_ready && g_api.HttpWaitForDemandStart && g_api.HttpReceiveHttpRequest &&
                g_api.HttpSendHttpResponse && g_api.HttpDelegateRequest) {
                OVERLAPPED dov;
                memset(&dov, 0, sizeof(dov));
                dov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                sf_gle_arm();
                ULONG drc = g_api.HttpWaitForDemandStart(q1, &dov);
                DWORD gle = sf_gle_read();

                p8_http_cli_t cli;
                memset(&cli, 0, sizeof(cli));
                cli.port = hport;
                snprintf(cli.path, sizeof(cli.path), "/p8/req_%u", (unsigned)(arg & 7u));
                HANDLE cth = CreateThread(NULL, 0, p8_http_cli_thread, &cli, 0, NULL);

                int woke = 0;
                if (drc == ERROR_IO_PENDING) {
                    if (WaitForSingleObject(dov.hEvent, 2000) == WAIT_OBJECT_0) {
                        woke = 1;
                    } else {
                        CancelIoEx(q1, &dov);
                        WaitForSingleObject(dov.hEvent, INFINITE);
                    }
                } else if (drc == NO_ERROR) {
                    woke = 1;
                }
                CloseHandle(dov.hEvent);

                BYTE rbuf[2048];
                memset(rbuf, 0, sizeof(rbuf));
                ULONG rgot = 0;
                ULONG rrc = g_api.HttpReceiveHttpRequest(q1, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof(rbuf), &rgot, NULL);
                ULONG del_rc = 9999;
                if (rrc == NO_ERROR) {
                    HTTP_REQUEST_ID rid = ((PHTTP_REQUEST)rbuf)->RequestId;
                    del_rc = g_api.HttpDelegateRequest(q1, q2, rid, 0, 0);
                    HANDLE target_q = (del_rc == NO_ERROR) ? q2 : q1;
                    if (del_rc == NO_ERROR) {
                        memset(rbuf, 0, sizeof(rbuf));
                        if (g_api.HttpReceiveHttpRequest(q2, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof(rbuf), &rgot, NULL) == NO_ERROR)
                            rid = ((PHTTP_REQUEST)rbuf)->RequestId;
                    }
                    const char *body = (del_rc == NO_ERROR) ? "DEL_OK" : "Q1_OK";
                    HTTP_DATA_CHUNK dc;
                    memset(&dc, 0, sizeof(dc));
                    dc.DataChunkType = HttpDataChunkFromMemory;
                    dc.FromMemory.pBuffer = (void *)body;
                    dc.FromMemory.BufferLength = (ULONG)strlen(body);
                    HTTP_RESPONSE resp;
                    memset(&resp, 0, sizeof(resp));
                    resp.StatusCode = 200;
                    resp.pReason = "OK";
                    resp.ReasonLength = 2;
                    resp.EntityChunkCount = 1;
                    resp.pEntityChunks = &dc;
                    ULONG sent = 0;
                    g_api.HttpSendHttpResponse(target_q, rid, 0x00000001u /* HTTP_SEND_RESPONSE_FLAG_DISCONNECT */,
                                               &resp, NULL, &sent, NULL, 0, NULL, NULL);
                }
                if (cth) { WaitForSingleObject(cth, INFINITE); CloseHandle(cth); }
                int body_ok = (cli.ok && strstr(cli.resp, "DEL_OK") != NULL) ? 1 : 0;
                sf_log_step(cfg, "http_net", seed, step, "http_demand_del", (int64_t)drc, gle,
                            "w=%d,r=%lu,del=%lu,ok=%d", woke, (unsigned long)rrc, (unsigned long)del_rc, body_ok);
            } else {
                sf_log_step(cfg, "http_net", seed, step, "http_demand_del", 0, 0, "skip=1");
            }
        } else if (op == 2) {
            /* ws2 >IOV_MAX (1060 buffers) UDP datagram WSASendTo / WSARecvFrom */
            sf_set_ctx(cfg, "http_net", seed, step, "ws2_iov_dgram");
            enum { P8_NIOV = 1060 };
            SOCKET srv = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
            SOCKET cli = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
            int rc = -1, match = 0;
            DWORD gle = 0;
            if (srv != INVALID_SOCKET && cli != INVALID_SOCKET) {
                struct sockaddr_in sa;
                memset(&sa, 0, sizeof(sa));
                sa.sin_family = AF_INET;
                sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                int sl = (int)sizeof(sa);
                if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
                    getsockname(srv, (struct sockaddr *)&sa, &sl) == 0) {
                    BYTE tx[P8_NIOV], rx[P8_NIOV];
                    WSABUF txb[P8_NIOV], rxb[P8_NIOV];
                    for (int i = 0; i < P8_NIOV; i++) {
                        tx[i] = (BYTE)((i ^ sub) & 0xFFu);
                        rx[i] = 0;
                        txb[i].buf = (char *)&tx[i]; txb[i].len = 1;
                        rxb[i].buf = (char *)&rx[i]; rxb[i].len = 1;
                    }
                    DWORD sent = 0, got = 0, fl = 0;
                    sf_gle_arm();
                    rc = WSASendTo(cli, txb, P8_NIOV, &sent, 0, (struct sockaddr *)&sa, sizeof(sa), NULL, NULL);
                    gle = sf_gle_read();
                    if (rc == 0 && sent == P8_NIOV) {
                        struct sockaddr_in from;
                        int flen = (int)sizeof(from);
                        if (WSARecvFrom(srv, rxb, P8_NIOV, &got, &fl, (struct sockaddr *)&from, &flen, NULL, NULL) == 0 &&
                            got == P8_NIOV && memcmp(tx, rx, P8_NIOV) == 0) {
                            match = 1;
                        }
                    }
                }
            }
            if (cli != INVALID_SOCKET) closesocket(cli);
            if (srv != INVALID_SOCKET) closesocket(srv);
            sf_log_step(cfg, "http_net", seed, step, "ws2_iov_dgram", rc, gle, "m=%d", match);
        } else if (op == 3) {
            /* ws2 AF_UNIX (>64 bound sockets on first hit per seed, 4 sockets otherwise) */
            sf_set_ctx(cfg, "http_net", seed, step, "ws2_afunix");
            int ncnt = (!af_unix_big_done && seed <= 2) ? 68 : 4;
            af_unix_big_done = 1;
            /* Keep path short (<100 chars) under tdir_a; skip if temp dir path too long for sun_path */
            if (strlen(tdir_a) < 88) {
                SOCKET us[68];
                char paths[68][108];
                int bound = 0;
                for (int i = 0; i < ncnt; i++) {
                    us[i] = socket(AF_UNIX, SOCK_STREAM, 0);
                    if (us[i] == INVALID_SOCKET) break;
                    snprintf(paths[i], sizeof(paths[i]), "%s\\u%u_%d.s", tdir_a, (unsigned)step, i);
                    DeleteFileA(paths[i]);
                    P8_SOCKADDR_UN ua;
                    memset(&ua, 0, sizeof(ua));
                    ua.sun_family = AF_UNIX;
                    memcpy(ua.sun_path, paths[i], sizeof(ua.sun_path));
                    if (bind(us[i], (struct sockaddr *)&ua, (int)(2 + strlen(ua.sun_path) + 1)) != 0 ||
                        listen(us[i], 2) != 0) {
                        closesocket(us[i]);
                        break;
                    }
                    bound++;
                }
                int peer_ok = 0;
                DWORD gle = 0;
                if (bound == ncnt) {
                    SOCKET cs = socket(AF_UNIX, SOCK_STREAM, 0);
                    char cpath[108];
                    snprintf(cpath, sizeof(cpath), "%s\\c%u.s", tdir_a, (unsigned)step);
                    DeleteFileA(cpath);
                    P8_SOCKADDR_UN ca, da;
                    memset(&ca, 0, sizeof(ca)); memset(&da, 0, sizeof(da));
                    ca.sun_family = AF_UNIX; snprintf(ca.sun_path, sizeof(ca.sun_path), "%s", cpath);
                    da.sun_family = AF_UNIX; snprintf(da.sun_path, sizeof(da.sun_path), "%s", paths[bound - 1]);
                    sf_gle_arm();
                    if (cs != INVALID_SOCKET &&
                        bind(cs, (struct sockaddr *)&ca, (int)(2 + strlen(ca.sun_path) + 1)) == 0 &&
                        connect(cs, (struct sockaddr *)&da, (int)(2 + strlen(da.sun_path) + 1)) == 0) {
                        gle = sf_gle_read();
                        SOCKET acc = accept(us[bound - 1], NULL, NULL);
                        if (acc != INVALID_SOCKET) {
                            P8_SOCKADDR_UN ps;
                            int pl = (int)sizeof(ps);
                            memset(&ps, 0, sizeof(ps));
                            if (getpeername(acc, (struct sockaddr *)&ps, &pl) == 0 && strcmp(ps.sun_path, cpath) == 0)
                                peer_ok = 1;
                            closesocket(acc);
                        }
                    } else {
                        gle = sf_gle_read();
                    }
                    if (cs != INVALID_SOCKET) closesocket(cs);
                    DeleteFileA(cpath);
                }
                for (int i = 0; i < bound; i++) { closesocket(us[i]); DeleteFileA(paths[i]); }
                sf_log_step(cfg, "http_net", seed, step, "ws2_afunix", (bound == ncnt) ? 0 : -1, gle,
                            "b=%d,p=%d", (bound == ncnt) ? 1 : 0, peer_ok);
            } else {
                sf_log_step(cfg, "http_net", seed, step, "ws2_afunix", 0, 0, "skip=1");
            }
        } else if (op == 4) {
            /* ws2 multi-CF_DEFER WSAAccept on loopback (bounded to seed <= 4 for Win11 CI budget) */
            sf_set_ctx(cfg, "http_net", seed, step, "ws2_cf_defer");
            if (seed <= 4) {
                SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                struct sockaddr_in sa;
                memset(&sa, 0, sizeof(sa));
                sa.sin_family = AF_INET;
                sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                int sl = (int)sizeof(sa);
                int ok_both = 0;
                int d1_err = 0, d2_err = 0;
                if (ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
                    listen(ls, 8) == 0 && getsockname(ls, (struct sockaddr *)&sa, &sl) == 0) {
                    SOCKET c1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                    SOCKET c2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                    if (c1 != INVALID_SOCKET && c2 != INVALID_SOCKET &&
                        connect(c1, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
                        connect(c2, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
                        send(c1, "AAA", 3, 0);
                        send(c2, "BBB", 3, 0);
                        p8_defer_ctx_t t1 = { ls, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), INVALID_SOCKET, 0 };
                        p8_defer_ctx_t t2 = { ls, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), INVALID_SOCKET, 0 };
                        HANDLE h1 = CreateThread(NULL, 0, p8_defer_thread, &t1, 0, NULL);
                        HANDLE h2 = CreateThread(NULL, 0, p8_defer_thread, &t2, 0, NULL);
                        WaitForSingleObject(t1.entered, 1500);
                        WaitForSingleObject(t2.entered, 1500);
                        SetEvent(t1.release);
                        SetEvent(t2.release);
                        if (h1) { WaitForSingleObject(h1, INFINITE); CloseHandle(h1); }
                        if (h2) { WaitForSingleObject(h2, INFINITE); CloseHandle(h2); }
                        CloseHandle(t1.entered); CloseHandle(t1.release);
                        CloseHandle(t2.entered); CloseHandle(t2.release);
                        d1_err = t1.err; d2_err = t2.err;
                        u_long nb = 1;
                        ioctlsocket(ls, FIONBIO, &nb);
                        SOCKET a1 = accept(ls, NULL, NULL);
                        SOCKET a2 = accept(ls, NULL, NULL);
                        if (a1 != INVALID_SOCKET && a2 != INVALID_SOCKET) {
                            u_long blk = 0;
                            ioctlsocket(a1, FIONBIO, &blk);
                            ioctlsocket(a2, FIONBIO, &blk);
                            char b1[4] = { 0 }, b2[4] = { 0 };
                            int r1 = recv(a1, b1, 3, 0);
                            int r2 = recv(a2, b2, 3, 0);
                            if (r1 == 3 && r2 == 3 &&
                                ((memcmp(b1, "AAA", 3) == 0 && memcmp(b2, "BBB", 3) == 0) ||
                                 (memcmp(b1, "BBB", 3) == 0 && memcmp(b2, "AAA", 3) == 0)))
                                ok_both = 1;
                        }
                        if (a1 != INVALID_SOCKET) closesocket(a1);
                        if (a2 != INVALID_SOCKET) closesocket(a2);
                    }
                    if (c1 != INVALID_SOCKET) closesocket(c1);
                    if (c2 != INVALID_SOCKET) closesocket(c2);
                }
                if (ls != INVALID_SOCKET) closesocket(ls);
                sf_log_step(cfg, "http_net", seed, step, "ws2_cf_defer", ok_both, 0, "e1=%d,e2=%d", d1_err, d2_err);
            } else {
                sf_log_step(cfg, "http_net", seed, step, "ws2_cf_defer", 0, 0, "skip=1");
            }
        } else if (op == 5) {
            /* webservices net.pipe:// WsOpenListener + WsOpenChannel roundtrip (bounded to keep Win11 CI < 20s) */
            sf_set_ctx(cfg, "http_net", seed, step, "ws_netpipe");
            if (seed <= 4 && step <= 8 &&
                g_api.WsCreateListener && g_api.WsOpenListener && g_api.WsCloseListener && g_api.WsFreeListener &&
                g_api.WsCreateChannel && g_api.WsCreateChannelForListener && g_api.WsAcceptChannel &&
                g_api.WsOpenChannel && g_api.WsCloseChannel && g_api.WsShutdownSessionChannel &&
                g_api.WsFreeChannel && g_api.WsCreateMessageForChannel && g_api.WsFreeMessage &&
                g_api.WsSendMessage && g_api.WsReceiveMessage && g_api.WsCreateHeap && g_api.WsFreeHeap) {
                WS_LISTENER *lst = NULL;
                WS_CHANNEL *srv = NULL;
                WS_MESSAGE *msg = NULL;
                WS_HEAP *heap = NULL;
                WCHAR url[128];
                _snwprintf(url, 128, L"net.pipe://localhost/p8s6_%lu_%llu_%u",
                           (unsigned long)GetCurrentProcessId(), (unsigned long long)seed, (unsigned)step);
                WS_STRING ustr = { (ULONG)wcslen(url), url };
                ULONG tm = 1500;
                WS_LISTENER_PROPERTY lprops[1] = {
                    { WS_LISTENER_PROPERTY_CONNECT_TIMEOUT, &tm, sizeof(tm) }
                };
                WS_CHANNEL_PROPERTY sprops[3] = {
                    { WS_CHANNEL_PROPERTY_SEND_TIMEOUT,    &tm, sizeof(tm) },
                    { WS_CHANNEL_PROPERTY_RECEIVE_TIMEOUT, &tm, sizeof(tm) },
                    { WS_CHANNEL_PROPERTY_CLOSE_TIMEOUT,   &tm, sizeof(tm) }
                };
                sf_gle_arm();
                HRESULT hr = g_api.WsCreateListener(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_NAMEDPIPE_CHANNEL_BINDING, lprops, 1, NULL, &lst, NULL);
                DWORD gle = sf_gle_read();
                int got_ok = 0;
                HRESULT chr = E_FAIL;
                if (hr == S_OK && lst) {
                    hr = g_api.WsOpenListener(lst, &ustr, NULL, NULL);
                    if (hr == S_OK) {
                        p8_ws_cli_t *ca = (p8_ws_cli_t *)calloc(1, sizeof(*ca));
                        HANDLE th = NULL;
                        if (ca) {
                            wcscpy(ca->url, url);
                            ca->refs = 2; /* main + worker */
                            ca->hr = E_FAIL;
                            /* Create server channel before spawning client so WsAcceptChannel is ready promptly. */
                            HRESULT cr_srv = g_api.WsCreateChannelForListener(lst, sprops, 3, &srv, NULL);
                            th = CreateThread(NULL, 0, p8_ws_np_cli_thread, ca, 0, NULL);
                            if (!th) p8_ws_cli_release(ca);
                            if (th && cr_srv == S_OK && srv && g_api.WsAcceptChannel(lst, srv, NULL, NULL) == S_OK) {
                                g_api.WsCreateMessageForChannel(srv, NULL, 0, &msg, NULL);
                                g_api.WsCreateHeap(32768, 0, NULL, 0, &heap, NULL);
                                const WS_MESSAGE_DESCRIPTION *descs[1] = { &g_p8_ws_desc };
                                WCHAR *got = NULL;
                                if (msg && heap &&
                                    g_api.WsReceiveMessage(srv, msg, descs, 1, WS_RECEIVE_REQUIRED_MESSAGE,
                                                           WS_READ_REQUIRED_POINTER, heap, &got, sizeof(got), NULL, NULL, NULL) == S_OK &&
                                    got && wcscmp(got, L"P8S6PipeOk") == 0) {
                                    got_ok = 1;
                                }
                            }
                            /* Close server session channel BEFORE joining client so Win11 WsCloseChannel(ch) cannot deadlock. */
                            if (msg) { g_api.WsFreeMessage(msg); msg = NULL; }
                            if (srv) {
                                if (got_ok) g_api.WsShutdownSessionChannel(srv, NULL, NULL);
                                else if (g_api.WsAbortChannel) g_api.WsAbortChannel(srv, NULL);
                                g_api.WsCloseChannel(srv, NULL, NULL);
                                g_api.WsFreeChannel(srv);
                                srv = NULL;
                            }
                            if (heap) { g_api.WsFreeHeap(heap); heap = NULL; }
                            if (th) {
                                if (WaitForSingleObject(th, 3000) != WAIT_OBJECT_0) {
                                    if (g_api.WsAbortListener) g_api.WsAbortListener(lst, NULL);
                                    if (WaitForSingleObject(th, 2000) == WAIT_OBJECT_0) chr = ca->hr;
                                } else {
                                    chr = ca->hr;
                                }
                                CloseHandle(th);
                            }
                            p8_ws_cli_release(ca);
                        }
                    }
                    g_api.WsCloseListener(lst, NULL, NULL);
                    g_api.WsFreeListener(lst);
                }
                sf_log_step(cfg, "http_net", seed, step, "ws_netpipe", (int64_t)(uint32_t)hr, gle,
                            "ok=%d,chr=0x%lx", got_ok, (unsigned long)chr);
            } else {
                sf_log_step(cfg, "http_net", seed, step, "ws_netpipe", 0, 0, "skip=1");
            }
        } else if (op == 6) {
            /* RAS small 12-line .pbk in Stage 2 (>8192-line probe runs once in Stage 1 ras_pbk_big; bounded to seed <= 4) */
            sf_set_ctx(cfg, "http_net", seed, step, "ras_pbk_ops");
            if (seed <= 4 && g_api.RasGetEntryPropertiesW && g_api.RasSetEntryPropertiesW && g_api.RasEnumEntriesW) {
                if (!pbk_big_done) {
                    pbk_big_done = 1;
                    int lines = 12;
                    HANDLE hf = CreateFileW(pbk_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                    if (hf != INVALID_HANDLE_VALUE) {
                        DWORD wr = 0;
                        const char hdr[] = "[BigEntry]\r\nEncoding=1\r\nType=2\r\n";
                        WriteFile(hf, hdr, (DWORD)(sizeof(hdr) - 1), &wr, NULL);
                        char chunk[4096];
                        size_t pos = 0;
                        for (int i = 0; i < lines; i++) {
                            int n = snprintf(chunk + pos, sizeof(chunk) - pos, "K%04d=V%04d\r\n", i, i);
                            pos += (size_t)n;
                            if (pos > sizeof(chunk) - 48) { WriteFile(hf, chunk, (DWORD)pos, &wr, NULL); pos = 0; }
                        }
                        if (pos) WriteFile(hf, chunk, (DWORD)pos, &wr, NULL);
                        const char tail[] = "MEDIA=rastapi\r\nPort=VPN1-0\r\nDevice=WAN Miniport (IKEv2)\r\nDEVICE=vpn\r\nPhoneNumber=10.0.0.1\r\n";
                        WriteFile(hf, tail, (DWORD)(sizeof(tail) - 1), &wr, NULL);
                        CloseHandle(hf);
                    }
                }
                P8_RASENTRYW_V4 e;
                memset(&e, 0, sizeof(e));
                e.dwSize = sizeof(e);
                DWORD cb = sizeof(e);
                sf_gle_arm();
                DWORD grc = g_api.RasGetEntryPropertiesW(pbk_path, L"BigEntry", &e, &cb, NULL, NULL);
                DWORD gle = sf_gle_read();
                WCHAR new_num[32];
                _snwprintf(new_num, 32, L"10.0.%u.%u", (unsigned)(sub & 31u), (unsigned)((arg & 31u) + 1u));
                wcscpy(e.szLocalPhoneNumber, new_num);
                DWORD src = (grc == 0) ? g_api.RasSetEntryPropertiesW(pbk_path, L"BigEntry", &e, sizeof(e), NULL, 0) : grc;
                P8_RASENTRYNAMEW en[4];
                memset(en, 0, sizeof(en));
                en[0].dwSize = sizeof(en[0]);
                DWORD ecb = sizeof(en), ecnt = 0;
                DWORD erc = g_api.RasEnumEntriesW(NULL, pbk_path, en, &ecb, &ecnt);
                sf_log_step(cfg, "http_net", seed, step, "ras_pbk_ops", (int64_t)grc, gle,
                            "s=%lu,e=%lu,n=%lu", (unsigned long)src, (unsigned long)erc, (unsigned long)ecnt);
            } else {
                sf_log_step(cfg, "http_net", seed, step, "ras_pbk_ops", 0, 0, "skip=1");
            }
        } else {
            /* RAS entry change notification + RasValidateEntryNameW (bounded to seed <= 4 for Win11 CI budget) */
            sf_set_ctx(cfg, "http_net", seed, step, "ras_notify_val");
            if (seed <= 4 && g_api.RasValidateEntryNameW) {
                const WCHAR *names[4] = { L"ValidEntry", L"", L"Bad\\Name", L"VPN_Test" };
                sf_gle_arm();
                DWORD vrc = g_api.RasValidateEntryNameW(pbk_path, names[sub & 3u]);
                DWORD gle = sf_gle_read();
                int reg_ok = -1;
                if (g_api.RasRegisterEntryChangeNotification && g_api.RasUnregisterEntryChangeNotification) {
                    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                    HANDLE hn = NULL;
                    DWORD r1 = g_api.RasRegisterEntryChangeNotification(pbk_path, NULL, ev, 0, NULL, &hn);
                    DWORD r2 = hn ? g_api.RasUnregisterEntryChangeNotification(hn) : ERROR_INVALID_HANDLE;
                    CloseHandle(ev);
                    reg_ok = (r1 == 0 && r2 == 0) ? 1 : 0;
                }
                sf_log_step(cfg, "http_net", seed, step, "ras_notify_val", (int64_t)vrc, gle, "rn=%d", reg_ok);
            } else {
                sf_log_step(cfg, "http_net", seed, step, "ras_notify_val", 0, 0, "skip=1");
            }
        }
    }

    DeleteFileW(pbk_path);
}

/* ---- Stage 3A: http_net static mutated structured blobs ---- */
static const uint8_t kSeedDnsPacket[] = {
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x04, 't', 'e', 's', 't', 0x05, 'l', 'o', 'c', 'a', 'l', 0x00,
    0x00, 0x01, 0x00, 0x01,
    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C,
    0x00, 0x04, 127, 0, 0, 1
};

static const uint8_t kSeedPbkBlob[] =
    "[FuzzEntry]\r\nEncoding=1\r\nType=2\r\nMEDIA=rastapi\r\nPort=VPN1-0\r\n"
    "Device=WAN Miniport (IKEv2)\r\nDEVICE=vpn\r\nPhoneNumber=10.1.2.3\r\n";

static const uint8_t kSeedWsBinXml[] = {
    0x40, 0x04, 'R', 'o', 'o', 't',
    0x40, 0x04, 'I', 't', 'e', 'm',
    0x99, 0x02, 'O', 'K',
    0x01, 0x01
};

static void http_net_stage3a(sf_config_t *cfg) {
    WCHAR tdir[MAX_PATH];
    if (!sf_make_temp_dir(tdir, MAX_PATH, L"p8h3")) return;
    WCHAR pbk_f[MAX_PATH];
    _snwprintf(pbk_f, MAX_PATH, L"%ls\\m.pbk", tdir);

    for (uint32_t s = 0; s < cfg->num_seeds; s++) {
        uint64_t seed = cfg->seed_start + s;
        sf_rng_t rng;
        sf_rng_seed(&rng, seed ^ 0x3A010001ULL);

        for (uint32_t m = 0; m < 4; m++) {
            uint32_t step = 3000u + m * 3u;

            /* 1. Mutated DNS wire packet via documented DnsExtractRecordsFromMessage_W */
            {
                uint8_t buf[128];
                memset(buf, 0, sizeof(buf));
                memcpy(buf, kSeedDnsPacket, sizeof(kSeedDnsPacket));
                size_t len = sf_mutate_blob(&rng, buf, sizeof(kSeedDnsPacket), sizeof(buf));
                sf_set_ctx(cfg, "http_net", seed, step, "m_dns_pkt");
                if (g_api.DnsExtractRecordsFromMessage_W && g_api.DnsRecordListFree) {
                    volatile LONG st = -1;
                    volatile DWORD gle = 0;
                    volatile DWORD seh = 0;
                    P8_DNS_REC * volatile rec = NULL;
                    sf_gle_arm();
                    SF_TRY {
                        P8_DNS_REC *tmp = NULL;
                        st = g_api.DnsExtractRecordsFromMessage_W(buf, (WORD)len, &tmp);
                        gle = sf_gle_read();
                        rec = tmp;
                    } SF_CATCH(seh) {
                        st = -1;
                    } SF_TRY_END;
                    if (rec) g_api.DnsRecordListFree(rec, 1);
                    sf_log_step(cfg, "http_net", seed, step, "m_dns_pkt", (int64_t)(st == 0 ? 0 : 1),
                                seh ? 0 : gle, "seh=0x%lx", (unsigned long)seh);
                } else {
                    sf_log_step(cfg, "http_net", seed, step, "m_dns_pkt", 0, 0, "skip=1");
                }
            }

            /* 2. Mutated .pbk phonebook */
            {
                uint8_t buf[256];
                memset(buf, 0, sizeof(buf));
                memcpy(buf, kSeedPbkBlob, sizeof(kSeedPbkBlob) - 1);
                size_t len = sf_mutate_blob(&rng, buf, sizeof(kSeedPbkBlob) - 1, sizeof(buf));
                sf_set_ctx(cfg, "http_net", seed, step + 1u, "m_ras_pbk");
                if (g_api.RasEnumEntriesW && write_file_bytes(pbk_f, buf, len)) {
                    P8_RASENTRYNAMEW en[4];
                    memset(en, 0, sizeof(en));
                    en[0].dwSize = sizeof(en[0]);
                    DWORD cb = sizeof(en), cnt = 0;
                    volatile DWORD rc = 0, gle = 0, seh = 0;
                    sf_gle_arm();
                    SF_TRY {
                        rc = g_api.RasEnumEntriesW(NULL, pbk_f, en, &cb, &cnt);
                        gle = sf_gle_read();
                    } SF_CATCH(seh) {
                        rc = 0xFFFFFFFFu;
                    } SF_TRY_END;
                    sf_log_step(cfg, "http_net", seed, step + 1u, "m_ras_pbk", (int64_t)(rc == 0 ? 0 : 1),
                                seh ? 0 : gle, "n=%lu,seh=0x%lx", (unsigned long)(cnt > 0 ? 1 : 0), (unsigned long)seh);
                } else {
                    sf_log_step(cfg, "http_net", seed, step + 1u, "m_ras_pbk", 0, 0, "skip=1");
                }
            }

            /* 3. Mutated net.pipe binary XML framing via WsCreateXmlReader */
            {
                uint8_t buf[128];
                memset(buf, 0, sizeof(buf));
                memcpy(buf, kSeedWsBinXml, sizeof(kSeedWsBinXml));
                size_t len = sf_mutate_blob(&rng, buf, sizeof(kSeedWsBinXml), sizeof(buf));
                sf_set_ctx(cfg, "http_net", seed, step + 2u, "m_ws_binxml");
                if (g_api.WsCreateXmlReader && g_api.WsSetInput && g_api.WsReadNode && g_api.WsFreeXmlReader) {
                    WS_XML_READER * volatile rdr = NULL;
                    volatile HRESULT hr = E_FAIL;
                    volatile DWORD seh = 0;
                    volatile int nodes = 0;
                    SF_TRY {
                        WS_XML_READER *tmp = NULL;
                        hr = g_api.WsCreateXmlReader(NULL, 0, &tmp, NULL);
                        rdr = tmp;
                        if (hr == S_OK && tmp) {
                            WS_XML_READER_BINARY_ENCODING enc;
                            memset(&enc, 0, sizeof(enc));
                            enc.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_BINARY;
                            WS_XML_READER_BUFFER_INPUT inp;
                            memset(&inp, 0, sizeof(inp));
                            inp.input.inputType = WS_XML_READER_INPUT_TYPE_BUFFER;
                            inp.encodedData = buf;
                            inp.encodedDataSize = (ULONG)len;
                            hr = g_api.WsSetInput(tmp, &enc.encoding, &inp.input, NULL, 0, NULL);
                            for (int k = 0; hr == S_OK && k < 32; k++) {
                                hr = g_api.WsReadNode(tmp, NULL);
                                if (hr == S_OK) nodes++;
                            }
                        }
                    } SF_CATCH(seh) {
                        hr = E_FAIL;
                    } SF_TRY_END;
                    if (rdr) g_api.WsFreeXmlReader(rdr);
                    sf_log_step(cfg, "http_net", seed, step + 2u, "m_ws_binxml",
                                (int64_t)(SUCCEEDED(hr) ? 0 : 1), 0, "n=%d,seh=0x%lx",
                                nodes > 0 ? 1 : 0, (unsigned long)seh);
                } else {
                    sf_log_step(cfg, "http_net", seed, step + 2u, "m_ws_binxml", 0, 0, "skip=1");
                }
            }
        }
    }
    sf_rm_tree(tdir);
}

/* ---- Stage 3B: http_net 150ms MT concurrency stress ---- */
typedef struct {
    DWORD  start_ms;
    HANDLE q;
    WCHAR  frag_url[128];
    char   tdir_a[MAX_PATH];
    int    tid_idx;
} p8_hn_mt_t;

static DWORD WINAPI p8_hn_mt_worker(void *arg) {
    p8_hn_mt_t *c = (p8_hn_mt_t *)arg;
    uint32_t iter = 0;
    while ((DWORD)(GetTickCount() - c->start_ms) < 150u) {
        iter++;
        if (c->q && g_api.HttpAddFragmentToCache && g_api.HttpReadFragmentFromCache && g_api.HttpFlushResponseCache) {
            char data[16];
            snprintf(data, sizeof(data), "MT_%d_%u", c->tid_idx, (unsigned)(iter & 15u));
            HTTP_DATA_CHUNK dc;
            memset(&dc, 0, sizeof(dc));
            dc.DataChunkType = HttpDataChunkFromMemory;
            dc.FromMemory.pBuffer = data;
            dc.FromMemory.BufferLength = (ULONG)strlen(data);
            HTTP_CACHE_POLICY cp = { HttpCachePolicyUserInvalidates, 0 };
            g_api.HttpAddFragmentToCache(c->q, c->frag_url, &dc, &cp, NULL);
            char rbuf[32];
            ULONG got = 0;
            g_api.HttpReadFragmentFromCache(c->q, c->frag_url, NULL, rbuf, sizeof(rbuf), &got, NULL);
            if ((iter & 3u) == 0) g_api.HttpFlushResponseCache(c->q, c->frag_url, 0, NULL);
        }
        if (g_api.QOSCreateHandle && g_api.QOSCloseHandle) {
            QOS_VERSION qv = { 1, 0 };
            HANDLE qh = NULL;
            if (g_api.QOSCreateHandle(&qv, &qh) && qh) g_api.QOSCloseHandle(qh);
        }
        if (strlen(c->tdir_a) < 88) {
            SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
            if (s != INVALID_SOCKET) {
                char upath[108];
                snprintf(upath, sizeof(upath), "%s\\mt%d_%u.s", c->tdir_a, c->tid_idx, (unsigned)(iter & 3u));
                DeleteFileA(upath);
                P8_SOCKADDR_UN ua;
                memset(&ua, 0, sizeof(ua));
                ua.sun_family = AF_UNIX;
                snprintf(ua.sun_path, sizeof(ua.sun_path), "%s", upath);
                bind(s, (struct sockaddr *)&ua, (int)(2 + strlen(ua.sun_path) + 1));
                closesocket(s);
                DeleteFileA(upath);
            }
        }
    }
    return 0;
}

static void http_net_stage3b(sf_config_t *cfg) {
    sf_set_ctx(cfg, "http_net", 0, 9999, "mt_stress");
    WCHAR tdir[MAX_PATH];
    if (!sf_make_temp_dir(tdir, MAX_PATH, L"p8hmt")) return;
    char tdir_a[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, tdir, -1, tdir_a, MAX_PATH, NULL, NULL);

    HANDLE q = NULL;
    int http_inited = 0;
    if (g_api.HttpInitialize && g_api.HttpCreateRequestQueue && g_api.HttpCloseRequestQueue && g_api.HttpTerminate) {
        HTTPAPI_VERSION ver = HTTPAPI_VERSION_2;
        if (g_api.HttpInitialize(ver, HTTP_INITIALIZE_SERVER, NULL) == NO_ERROR) {
            http_inited = 1;
            if (g_api.HttpCreateRequestQueue(ver, NULL, NULL, 0, &q) != NO_ERROR) q = NULL;
        }
    }

    p8_hn_mt_t ctx[3];
    HANDLE th[3] = { NULL, NULL, NULL };
    DWORD start = GetTickCount();
    for (int i = 0; i < 3; i++) {
        memset(&ctx[i], 0, sizeof(ctx[i]));
        ctx[i].start_ms = start;
        ctx[i].q = q;
        _snwprintf(ctx[i].frag_url, 128, L"http://127.0.0.1:18080/mt/%d", i);
        strcpy(ctx[i].tdir_a, tdir_a);
        ctx[i].tid_idx = i;
        th[i] = CreateThread(NULL, 0, p8_hn_mt_worker, &ctx[i], 0, NULL);
    }
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
    }
    if (q) g_api.HttpCloseRequestQueue(q);
    if (http_inited) g_api.HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
    sf_rm_tree(tdir);
    sf_log_step(cfg, "http_net", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* =========================================================================
 * POOL 2: web_xml
 * ========================================================================= */

/* ---- COM GUIDs & exact-arity vtables ---- */
DEF_GUID(CLSID_DOMDoc60_P8,    0x88d96a05, 0xf192, 0x11d4, 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5);
DEF_GUID(CLSID_FTDOMDoc60_P8,  0x88d96a06, 0xf192, 0x11d4, 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5);
DEF_GUID(CLSID_SchemaCache60,  0x88d96a07, 0xf192, 0x11d4, 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5);
DEF_GUID(CLSID_XSLTmpl60_P8,   0x88d96a08, 0xf192, 0x11d4, 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5);
DEF_GUID(CLSID_FTXHR60_P8,     0x88d96a09, 0xf192, 0x11d4, 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5);
DEF_GUID(CLSID_XMLParser30_P8, 0xf5078f31, 0xc551, 0x11d3, 0x89,0xb9,0x00,0x00,0xf8,0x1f,0xe2,0x21);
DEF_GUID(IID_IXMLParser_P8,    0xd242361e, 0x51a0, 0x11d2, 0x9c,0xaf,0x00,0x60,0xb0,0xec,0x3d,0x39);
DEF_GUID(IID_IXMLNodeFact_P8,  0xd242361f, 0x51a0, 0x11d2, 0x9c,0xaf,0x00,0x60,0xb0,0xec,0x3d,0x39);
DEF_GUID(IID_IDispatchEx_P8,   0xa6ef9860, 0xc720, 0x11d0, 0x93,0x37,0x00,0xa0,0xc9,0x0d,0xca,0xa9);
DEF_GUID(IID_IXHR3_P8,         0xa1c9feee, 0x0617, 0x4f23, 0x9d,0x58,0x89,0x61,0xea,0x43,0x56,0x7c);
DEF_GUID(IID_IXHR2CB_P8,       0xa44a9299, 0xe321, 0x40de, 0x88,0x66,0x34,0x1b,0x41,0x66,0x91,0x62);
DEF_GUID(CLSID_JS_P8,          0xf414c260, 0x6ac0, 0x11cf, 0xb6,0xd1,0x00,0xaa,0x00,0xbb,0xbb,0x58);
DEF_GUID(CLSID_VBS_P8,         0xb54f3741, 0x5b07, 0x11cf, 0xa4,0xb0,0x00,0xaa,0x00,0x4a,0x55,0xe8);
DEF_GUID(LIBID_P8S6_TLB,       0x7a9c1446, 0x33b6, 0x4f2a, 0x91,0x44,0xa0,0xb1,0xc2,0xd3,0xe4,0xf6);
#ifdef _WIN64
DEF_GUID(IID_ActScrParse_P8,   0xc7ef7658, 0xe1ee, 0x480e, 0x97,0xea,0xd5,0x2c,0xb4,0xd7,0x6d,0x17);
#else
DEF_GUID(IID_ActScrParse_P8,   0xbb1a2ae2, 0xa4f9, 0x11cf, 0x8f,0x20,0x00,0x80,0x5f,0x2c,0xd0,0x64);
#endif

/* MSHTML / IEFrame GUIDs */
DEF_GUID(CLSID_HTMLDoc_P8,     0x25336920, 0x03f9, 0x11cf, 0x8f,0xd0,0x00,0xaa,0x00,0x68,0x6f,0x13);
DEF_GUID(IID_IHTMLDoc2_P8,     0x332c4425, 0x26cb, 0x11d0, 0xb4,0x83,0x00,0xc0,0x4f,0xd9,0x01,0x19);
DEF_GUID(IID_IHTMLDoc3_P8,     0x3050f485, 0x98b5, 0x11cf, 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b);
DEF_GUID(IID_IHTMLDoc4_P8,     0x3050f69a, 0x98b5, 0x11cf, 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b);
DEF_GUID(IID_IHTMLDoc7_P8,     0x305104b8, 0x98b5, 0x11cf, 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b);
DEF_GUID(IID_IHTMLForm_P8,     0x3050f1f7, 0x98b5, 0x11cf, 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b);
DEF_GUID(IID_IHTMLInput_P8,    0x3050f5d2, 0x98b5, 0x11cf, 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b);
DEF_GUID(IID_IHTMLAnchor_P8,   0x3050f1da, 0x98b5, 0x11cf, 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b);
DEF_GUID(IID_IHTMLEvt2_P8,     0x3050f48b, 0x98b5, 0x11cf, 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b);
DEF_GUID(IID_IMarkupCont2_P8,  0x3050f648, 0x98b5, 0x11cf, 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b);
DEF_GUID(IID_IMarkupSvc_P8,    0x3050f4a0, 0x98b5, 0x11cf, 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b);
DEF_GUID(CLSID_IImgCtx_P8,     0x3050f3d6, 0x98b5, 0x11cf, 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b);
DEF_GUID(IID_IImgCtx_P8,       0x3050f3d7, 0x98b5, 0x11cf, 0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b);
DEF_GUID(IID_IPersistSI_P8,    0x7fd52380, 0x4e07, 0x101b, 0xae,0x2d,0x08,0x00,0x2b,0x2e,0xc7,0x13);

typedef struct P8_IDispEx P8_IDispEx;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(P8_IDispEx *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8_IDispEx *);
    ULONG   (WINAPI *Release)(P8_IDispEx *);
    HRESULT (WINAPI *GetTypeInfoCount)(P8_IDispEx *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(P8_IDispEx *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(P8_IDispEx *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(P8_IDispEx *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetDispID)(P8_IDispEx *, BSTR, DWORD, DISPID *);
    HRESULT (WINAPI *InvokeEx)(P8_IDispEx *, DISPID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, IUnknown *);
    HRESULT (WINAPI *DeleteMemberByName)(P8_IDispEx *, BSTR, DWORD);
    HRESULT (WINAPI *DeleteMemberByDispID)(P8_IDispEx *, DISPID);
    HRESULT (WINAPI *GetMemberProperties)(P8_IDispEx *, DISPID, DWORD, DWORD *);
    HRESULT (WINAPI *GetMemberName)(P8_IDispEx *, DISPID, BSTR *);
    HRESULT (WINAPI *GetNextDispID)(P8_IDispEx *, DWORD, DISPID, DISPID *);
    HRESULT (WINAPI *GetNameSpaceParent)(P8_IDispEx *, IUnknown **);
} P8_IDispExVtbl;
struct P8_IDispEx { const P8_IDispExVtbl *lpVtbl; };

/* Exact-arity guest IDispatch extension object for IXSLProcessor::addObject */
typedef struct {
    const IDispatchVtbl *lpVtbl;
    LONG refs;
    int  calls;
} p8_xsl_ext_t;

static HRESULT WINAPI p8_ext_qi(IDispatch *s, REFIID r, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) { IDispatch_AddRef(s); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8_ext_ar(IDispatch *s) { return (ULONG)InterlockedIncrement(&((p8_xsl_ext_t *)s)->refs); }
static ULONG WINAPI p8_ext_rl(IDispatch *s) { return (ULONG)InterlockedDecrement(&((p8_xsl_ext_t *)s)->refs); }
static HRESULT WINAPI p8_ext_gtic(IDispatch *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI p8_ext_gti(IDispatch *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8_ext_gids(IDispatch *s, REFIID r, LPOLESTR *names, UINT c, LCID l, DISPID *ids) {
    (void)s; (void)r; (void)l;
    if (c < 1 || !names || !names[0]) return DISP_E_UNKNOWNNAME;
    if (_wcsicmp(names[0], L"tag") == 0) { ids[0] = 101; return S_OK; }
    ids[0] = DISPID_UNKNOWN;
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI p8_ext_inv(IDispatch *s, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) {
    (void)r; (void)l; (void)f; (void)ei; (void)ae;
    p8_xsl_ext_t *e = (p8_xsl_ext_t *)s;
    e->calls++;
    if (!res) return S_OK;
    VariantInit(res);
    if (id == 101 && dp && dp->cArgs == 1) {
        VARIANT sv; VariantInit(&sv);
        if (VariantChangeType(&sv, &dp->rgvarg[0], 0, VT_BSTR) == S_OK) {
            WCHAR buf[128];
            _snwprintf(buf, 128, L"[%ls]", sv.bstrVal ? sv.bstrVal : L"");
            res->vt = VT_BSTR;
            res->bstrVal = SysAllocString(buf);
            VariantClear(&sv);
            return S_OK;
        }
    }
    return DISP_E_MEMBERNOTFOUND;
}
static const IDispatchVtbl g_p8_ext_vtbl = { p8_ext_qi, p8_ext_ar, p8_ext_rl, p8_ext_gtic, p8_ext_gti, p8_ext_gids, p8_ext_inv };

static HRESULT p8_disp_call(IDispatch *d, LPCWSTR name, WORD flags, VARIANT *res, int argc, VARIANT *argv) {
    DISPID id = DISPID_UNKNOWN;
    LPOLESTR nm = (LPOLESTR)name;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &IID_NULL, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp = { argv, NULL, (UINT)argc, 0 };
    DISPID putid = DISPID_PROPERTYPUT;
    if (flags & (DISPATCH_PROPERTYPUT | DISPATCH_PROPERTYPUTREF)) {
        dp.rgdispidNamedArgs = &putid;
        dp.cNamedArgs = 1;
    }
    return IDispatch_Invoke(d, id, &IID_NULL, 0, flags, &dp, res, NULL, NULL);
}

/* Exact-arity IXMLNodeFactory stub for XMLParser30::Run */
typedef struct p8_node_fact p8_node_fact;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(p8_node_fact *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(p8_node_fact *);
    ULONG   (WINAPI *Release)(p8_node_fact *);
    HRESULT (WINAPI *NotifyEvent)(p8_node_fact *, void *, DWORD);
    HRESULT (WINAPI *BeginChildren)(p8_node_fact *, void *, void *);
    HRESULT (WINAPI *EndChildren)(p8_node_fact *, void *, BOOL, void *);
    HRESULT (WINAPI *Error)(p8_node_fact *, void *, HRESULT, USHORT, void **);
    HRESULT (WINAPI *CreateNode)(p8_node_fact *, void *, void *, USHORT, void **);
} p8_node_fact_vtbl_t;
struct p8_node_fact {
    const p8_node_fact_vtbl_t *lpVtbl;
    LONG refs;
    int  nodes;
};
static HRESULT WINAPI p8_nf_qi(p8_node_fact *s, REFIID iid, void **out) {
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IXMLNodeFact_P8)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8_nf_ar(p8_node_fact *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI p8_nf_rl(p8_node_fact *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI p8_nf_ev(p8_node_fact *s, void *src, DWORD ev) { (void)s; (void)src; (void)ev; return S_OK; }
static HRESULT WINAPI p8_nf_bc(p8_node_fact *s, void *src, void *ni) { (void)s; (void)src; (void)ni; return S_OK; }
static HRESULT WINAPI p8_nf_ec(p8_node_fact *s, void *src, BOOL emp, void *ni) { (void)s; (void)src; (void)emp; (void)ni; return S_OK; }
static HRESULT WINAPI p8_nf_er(p8_node_fact *s, void *src, HRESULT hr, USHORT n, void **arr) { (void)s; (void)src; (void)hr; (void)n; (void)arr; return S_OK; }
static HRESULT WINAPI p8_nf_cn(p8_node_fact *s, void *src, void *par, USHORT n, void **arr) { (void)src; (void)par; (void)n; (void)arr; s->nodes++; return S_OK; }
static const p8_node_fact_vtbl_t g_p8_nf_vtbl = { p8_nf_qi, p8_nf_ar, p8_nf_rl, p8_nf_ev, p8_nf_bc, p8_nf_ec, p8_nf_er, p8_nf_cn };

/* Exact-arity IXMLHTTPRequest2Callback stub */
typedef struct p8_xhr_cb p8_xhr_cb;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(p8_xhr_cb *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(p8_xhr_cb *);
    ULONG   (WINAPI *Release)(p8_xhr_cb *);
    HRESULT (WINAPI *OnRedirect)(p8_xhr_cb *, void *, const WCHAR *);
    HRESULT (WINAPI *OnHeadersAvailable)(p8_xhr_cb *, void *, DWORD, const WCHAR *);
    HRESULT (WINAPI *OnDataAvailable)(p8_xhr_cb *, void *, ISequentialStream *);
    HRESULT (WINAPI *OnResponseReceived)(p8_xhr_cb *, void *, ISequentialStream *);
    HRESULT (WINAPI *OnError)(p8_xhr_cb *, void *, HRESULT);
} p8_xhr_cb_vtbl_t;
struct p8_xhr_cb {
    const p8_xhr_cb_vtbl_t *lpVtbl;
    LONG      refs;
    IUnknown *ftm;
    HANDLE    ev;
    DWORD     status;
    HRESULT   err_hr;
    int       done;
    char      body[128];
    ULONG     body_len;
};
static HRESULT WINAPI p8_xcb_qi(p8_xhr_cb *s, REFIID iid, void **out) {
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IXHR2CB_P8)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    if (s->ftm) return s->ftm->lpVtbl->QueryInterface(s->ftm, iid, out);
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8_xcb_ar(p8_xhr_cb *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI p8_xcb_rl(p8_xhr_cb *s) {
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) {
        s->refs = 1;
        if (s->ftm) s->ftm->lpVtbl->Release(s->ftm);
        if (s->ev) CloseHandle(s->ev);
        free(s);
    }
    return (ULONG)r;
}
static HRESULT WINAPI p8_xcb_rd(p8_xhr_cb *s, void *x, const WCHAR *u) { (void)s; (void)x; (void)u; return S_OK; }
static HRESULT WINAPI p8_xcb_hd(p8_xhr_cb *s, void *x, DWORD st, const WCHAR *t) { (void)x; (void)t; s->status = st; return S_OK; }
static HRESULT WINAPI p8_xcb_da(p8_xhr_cb *s, void *x, ISequentialStream *st) { (void)s; (void)x; (void)st; return S_OK; }
static HRESULT WINAPI p8_xcb_rr(p8_xhr_cb *s, void *x, ISequentialStream *st) {
    (void)x;
    s->body_len = 0;
    if (st) {
        ULONG got = 0;
        st->lpVtbl->Read(st, s->body, sizeof(s->body) - 1, &got);
        s->body_len = got;
        s->body[got] = '\0';
    }
    s->done = 1;
    if (s->ev) SetEvent(s->ev);
    return S_OK;
}
static HRESULT WINAPI p8_xcb_er(p8_xhr_cb *s, void *x, HRESULT hr) {
    (void)x;
    s->err_hr = hr;
    s->done = 2;
    if (s->ev) SetEvent(s->ev);
    return S_OK;
}
static const p8_xhr_cb_vtbl_t g_p8_xcb_vtbl = { p8_xcb_qi, p8_xcb_ar, p8_xcb_rl, p8_xcb_rd, p8_xcb_hd, p8_xcb_da, p8_xcb_rr, p8_xcb_er };

static p8_xhr_cb *p8_xhr_cb_new(void) {
    p8_xhr_cb *cb = (p8_xhr_cb *)calloc(1, sizeof(*cb));
    if (!cb) return NULL;
    cb->lpVtbl = &g_p8_xcb_vtbl;
    cb->refs = 1;
    cb->ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CoCreateFreeThreadedMarshaler((IUnknown *)cb, &cb->ftm);
    return cb;
}

/* Wait on an event while pumping STA messages so COM/DCOM async callbacks deliver on Win11 STA. */
static int p8_wait_ev_sta(HANDLE ev, DWORD timeout_ms) {
    DWORD start = GetTickCount();
    for (;;) {
        if (WaitForSingleObject(ev, 0) == WAIT_OBJECT_0) return 1;
        DWORD elapsed = GetTickCount() - start;
        if (elapsed >= timeout_ms) return 0;
        DWORD w = MsgWaitForMultipleObjectsEx(1, &ev, timeout_ms - elapsed, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        if (w == WAIT_OBJECT_0) return 1;
        if (w == WAIT_OBJECT_0 + 1) {
            MSG m;
            while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&m);
                DispatchMessageW(&m);
                if (WaitForSingleObject(ev, 0) == WAIT_OBJECT_0) return 1;
                if (GetTickCount() - start >= timeout_ms) return 0;
            }
            continue;
        }
        return 0;
    }
}

/* Minimal IActiveScriptSite stub */
typedef struct {
    const IActiveScriptSiteVtbl *lpVtbl;
    LONG refs;
} p8_script_site_t;
static HRESULT WINAPI p8_ss_qi(IActiveScriptSite *s, REFIID iid, void **out) {
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IActiveScriptSite)) {
        s->lpVtbl->AddRef(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8_ss_ar(IActiveScriptSite *s) { return (ULONG)InterlockedIncrement(&((p8_script_site_t *)s)->refs); }
static ULONG WINAPI p8_ss_rl(IActiveScriptSite *s) { return (ULONG)InterlockedDecrement(&((p8_script_site_t *)s)->refs); }
static HRESULT WINAPI p8_ss_lcid(IActiveScriptSite *s, LCID *p) { (void)s; if (p) *p = 0x0409; return S_OK; }
static HRESULT WINAPI p8_ss_item(IActiveScriptSite *s, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t) {
    (void)s; (void)n; (void)m; if (u) *u = NULL; if (t) *t = NULL; return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI p8_ss_ver(IActiveScriptSite *s, BSTR *p) { (void)s; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI p8_ss_term(IActiveScriptSite *s, const VARIANT *v, const EXCEPINFO *e) { (void)s; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI p8_ss_state(IActiveScriptSite *s, SCRIPTSTATE st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI p8_ss_err(IActiveScriptSite *s, IActiveScriptError *e) { (void)s; (void)e; return S_OK; }
static HRESULT WINAPI p8_ss_enter(IActiveScriptSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI p8_ss_leave(IActiveScriptSite *s) { (void)s; return S_OK; }
static const IActiveScriptSiteVtbl g_p8_ss_vtbl = {
    p8_ss_qi, p8_ss_ar, p8_ss_rl, p8_ss_lcid, p8_ss_item, p8_ss_ver, p8_ss_term, p8_ss_state, p8_ss_err, p8_ss_enter, p8_ss_leave
};

/* Loopback HTTP responder for FreeThreadedXMLHTTP60 & WebBrowser */
typedef struct {
    SOCKET        ls;
    uint16_t      port;
    volatile LONG stop;
} p8_web_srv_t;

static DWORD WINAPI p8_web_http_srv(void *arg) {
    p8_web_srv_t *s = (p8_web_srv_t *)arg;
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s->ls, &rfds);
        struct timeval tv = { 0, 25000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(s->ls, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        DWORD rtv = 500;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rtv, sizeof(rtv));
        char buf[1024];
        int n = recv(c, buf, (int)sizeof(buf) - 1, 0);
        if (n > 0) {
            buf[n] = '\0';
            if (strncmp(buf, "GET /html", 9) == 0) {
                static const char hresp[] =
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 62\r\nConnection: close\r\n\r\n"
                    "<html><head><title>P8</title></head><body><p>Hi</p></body></html>";
                send(c, hresp, (int)(sizeof(hresp) - 1), 0);
            } else {
                static const char oresp[] =
                    "HTTP/1.1 200 OK\r\nX-P8: OkVal\r\nSet-Cookie: p8c=v1; Path=/\r\n"
                    "Content-Length: 9\r\nConnection: close\r\n\r\nLoopWebOK";
                send(c, oresp, (int)(sizeof(oresp) - 1), 0);
            }
        }
        closesocket(c);
    }
    return 0;
}

static void p8_doc_write_html(void *doc2, const WCHAR *html) {
    SAFEARRAYBOUND b = { 1, 0 };
    SAFEARRAY *sa = SafeArrayCreate(VT_VARIANT, 1, &b);
    if (!sa) return;
    VARIANT v; VariantInit(&v);
    v.vt = VT_BSTR;
    v.bstrVal = SysAllocString(html);
    LONG idx = 0;
    SafeArrayPutElement(sa, &idx, &v);
    VariantClear(&v);
    VSLOT(doc2, 59, HRESULT (WINAPI *)(void *, SAFEARRAY *))(doc2, sa);
    VSLOT(doc2, 62, HRESULT (WINAPI *)(void *))(doc2);
    SafeArrayDestroy(sa);
}

/* ---- Stage 1: web_xml parameter & boundary sweep ---- */
static void web_xml_stage1(sf_config_t *cfg) {
    uint32_t step = 0;

    /* 1. urlmon: CreateUri, IUri::GetPropertyDWORD(ZONE), CreateIUriBuilder::CreateUriWithFlags, FindMimeFromData */
    if (g_api.CreateUri && g_api.CreateIUriBuilder) {
        void *uri = NULL;
        sf_set_ctx(cfg, "web_xml", 0, ++step, "urlmon_uri_zone");
        sf_gle_arm();
        HRESULT h0 = g_api.CreateUri(NULL, 0, 0, &uri);
        HRESULT h1 = g_api.CreateUri(L"https://example.com:8443/a/b?k=1#frag", 0x00000001u /* CANONICALIZE */, 0, &uri);
        DWORD gle = sf_gle_read();
        HRESULT hz = E_FAIL, hcf = E_FAIL;
        DWORD zone = 0x1234u;
        if (h1 == S_OK && uri) {
            /* IUri::GetPropertyDWORD is slot 5 (IUnknown=0..2, GetPropertyBSTR=3, GetPropertyLength=4, GetPropertyDWORD=5) */
            hz = VSLOT(uri, 5, HRESULT (WINAPI *)(void *, DWORD, DWORD *, DWORD))(uri, 18 /* Uri_PROPERTY_ZONE */, &zone, 0);
            void *ub = NULL;
            if (g_api.CreateIUriBuilder(uri, 0, 0, &ub) == S_OK && ub) {
                /* IUriBuilder::SetHost is slot 17; CreateUriWithFlags is slot 5 */
                VSLOT(ub, 17, HRESULT (WINAPI *)(void *, const WCHAR *))(ub, L"other.example.com");
                void *out = (void *)(uintptr_t)1;
                hcf = VSLOT(ub, 5, HRESULT (WINAPI *)(void *, DWORD, DWORD, DWORD, DWORD_PTR, void **))(ub, 1, 0, 1, 0, &out);
                if (out && out != (void *)(uintptr_t)1) ((IUnknown *)out)->lpVtbl->Release((IUnknown *)out);
                ((IUnknown *)ub)->lpVtbl->Release((IUnknown *)ub);
            }
            ((IUnknown *)uri)->lpVtbl->Release((IUnknown *)uri);
        }
        sf_log_step(cfg, "web_xml", 0, step, "urlmon_uri_zone", (int64_t)(uint32_t)h1, gle,
                    "h0=0x%lx,hz=0x%lx,z=0x%lx,cf=0x%lx",
                    (unsigned long)h0, (unsigned long)hz, (unsigned long)zone, (unsigned long)hcf);
    }

    if (g_api.FindMimeFromData) {
        char html_s[] = "<html><body>hello</body></html>";
        LPWSTR mime = NULL;
        sf_set_ctx(cfg, "web_xml", 0, ++step, "urlmon_findmime");
        sf_gle_arm();
        HRESULT hm = g_api.FindMimeFromData(NULL, NULL, html_s, (DWORD)(sizeof(html_s) - 1), NULL, 0, &mime, 0);
        DWORD gle = sf_gle_read();
        uint64_t h = mime ? sf_hash_bytes(mime, wcslen(mime) * sizeof(WCHAR)) : 0;
        if (mime) CoTaskMemFree(mime);
        sf_log_step(cfg, "web_xml", 0, step, "urlmon_findmime", (int64_t)(uint32_t)hm, gle, "h=%016llx", (unsigned long long)h);
    }

    /* 2. iertutil: GetPropertyName/FromName, FastMime*, UriFromHostAndScheme, Canonicalize, Domain */
    if (g_api.GetPropertyName && g_api.GetPropertyFromName) {
        sf_set_ctx(cfg, "web_xml", 0, ++step, "iert_prop_name");
        const WCHAR *nm = g_api.GetPropertyName(6 /* HOST */);
        const WCHAR *bad = g_api.GetPropertyName(99);
        DWORD pid = 999, pid2 = 999;
        sf_gle_arm();
        HRESULT h1 = nm ? g_api.GetPropertyFromName(nm, &pid) : E_FAIL;
        DWORD gle = sf_gle_read();
        HRESULT h2 = g_api.GetPropertyFromName(L"NoSuchProp1440", &pid2);
        sf_log_step(cfg, "web_xml", 0, step, "iert_prop_name", (int64_t)(uint32_t)h1, gle,
                    "pid=%lu,bad=%d,h2=0x%lx", (unsigned long)pid, bad ? 1 : 0, (unsigned long)h2);
    } else {
        sf_log_step(cfg, "web_xml", 0, ++step, "iert_prop_name", 0, 0, "skip=1");
    }
    if (g_api.FastMimeLookupKnownType && g_api.FastMimeGetFileExtension) {
        DWORD kid = 0, kid2 = 0;
        WCHAR ext[32] = { 0 };
        sf_set_ctx(cfg, "web_xml", 0, ++step, "iert_fastmime");
        sf_gle_arm();
        HRESULT h1 = g_api.FastMimeLookupKnownType(L"text/html", &kid);
        DWORD gle = sf_gle_read();
        HRESULT h2 = g_api.FastMimeLookupKnownType(L"application/x-p8s6-unknown", &kid2);
        HRESULT h3 = g_api.FastMimeGetFileExtension(L"image/png", ext, 32);
        sf_log_step(cfg, "web_xml", 0, step, "iert_fastmime", (int64_t)(uint32_t)h1, gle,
                    "nz=%d,h2=0x%lx,h3=0x%lx,png=%d",
                    kid != 0 ? 1 : 0, (unsigned long)h2, (unsigned long)h3,
                    (_wcsicmp(ext, L".png") == 0) ? 1 : 0);
    } else {
        sf_log_step(cfg, "web_xml", 0, ++step, "iert_fastmime", 0, 0, "skip=1");
    }
    if (g_api.UriFromHostAndScheme && g_api.PrivateCoInternetCanonicalizeIUri &&
        g_api.IUriBuilderInternalCreateDomain && g_api.CreateIUriBuilder) {
        void * volatile u = NULL;
        sf_set_ctx(cfg, "web_xml", 0, ++step, "iert_uri_dom");
        sf_gle_arm();
        volatile HRESULT h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL;
        volatile int dom_ok = 0;
        volatile DWORD exc_iu = 0;
        SF_TRY {
            void *ut = NULL;
            h1 = g_api.UriFromHostAndScheme(2 /* HTTP */, L"sub.example.com", 15, 8080, 0, &ut);
            u = ut;
        } SF_CATCH(exc_iu) { h1 = (HRESULT)exc_iu; u = NULL; } SF_TRY_END;
        DWORD gle = exc_iu ? 0 : sf_gle_read();
        if (h1 == S_OK && u) {
            void * volatile cu = NULL;
            SF_TRY {
                void *cut = NULL;
                h2 = g_api.PrivateCoInternetCanonicalizeIUri(u, 0, &cut);
                cu = cut;
            } SF_CATCH(exc_iu) { h2 = (HRESULT)exc_iu; cu = NULL; } SF_TRY_END;
            if (cu) ((IUnknown *)cu)->lpVtbl->Release((IUnknown *)cu);
            void *ub = NULL;
            if (g_api.CreateIUriBuilder(u, 0, 0, &ub) == S_OK && ub) {
                WCHAR * volatile dom = NULL;
                SF_TRY {
                    WCHAR *dt = NULL;
                    h3 = g_api.IUriBuilderInternalCreateDomain(ub, 0, &dt);
                    dom = dt;
                } SF_CATCH(exc_iu) { h3 = (HRESULT)exc_iu; dom = NULL; } SF_TRY_END;
                if (h3 == S_OK && dom) {
                    dom_ok = (wcscmp(dom, L"example.com") == 0) ? 1 : 0;
                    CoTaskMemFree(dom);
                }
                ((IUnknown *)ub)->lpVtbl->Release((IUnknown *)ub);
            }
            ((IUnknown *)u)->lpVtbl->Release((IUnknown *)u);
        }
        sf_log_step(cfg, "web_xml", 0, step, "iert_uri_dom", (int64_t)(uint32_t)h1, gle,
                    "c=0x%lx,d=0x%lx,ok=%d", (unsigned long)h2, (unsigned long)h3, (int)dom_ok);
    } else {
        sf_log_step(cfg, "web_xml", 0, ++step, "iert_uri_dom", 0, 0, "skip=1");
    }

    /* 3. bcp47langs */
    if (g_api.Bcp47IsWellFormed && g_api.Bcp47BufferFromLcid &&
        g_api.WindowsCreateString && g_api.WindowsDeleteString) {
        void *hs_ok = NULL, *hs_bad = NULL;
        g_api.WindowsCreateString(L"en-US", 5, &hs_ok);
        g_api.WindowsCreateString(L"bad--tag!!", 10, &hs_bad);
        BOOL wf1 = FALSE, wf2 = TRUE;
        sf_set_ctx(cfg, "web_xml", 0, ++step, "bcp47_wf");
        sf_gle_arm();
        HRESULT h1 = g_api.Bcp47IsWellFormed(hs_ok, &wf1);
        DWORD gle = sf_gle_read();
        HRESULT h2 = g_api.Bcp47IsWellFormed(hs_bad, &wf2);
        WCHAR buf[16] = { 0 };
        DWORD cch = 2;
        HRESULT h3 = g_api.Bcp47BufferFromLcid(0x0409, buf, &cch);
        cch = 16;
        HRESULT h4 = g_api.Bcp47BufferFromLcid(0x0409, buf, &cch);
        if (hs_ok) g_api.WindowsDeleteString(hs_ok);
        if (hs_bad) g_api.WindowsDeleteString(hs_bad);
        sf_log_step(cfg, "web_xml", 0, step, "bcp47_wf", (int64_t)(uint32_t)h1, gle,
                    "wf1=%d,h2=0x%lx,wf2=%d,h3=0x%lx,h4=0x%lx",
                    wf1 ? 1 : 0, (unsigned long)h2, wf2 ? 1 : 0, (unsigned long)h3, (unsigned long)h4);
    } else {
        sf_log_step(cfg, "web_xml", 0, ++step, "bcp47_wf", 0, 0, "skip=1");
    }

    /* 4. msxml DOMDocument60 IDispatchEx (GetNextDispID == E_NOTIMPL on Win11!) */
    {
        IDispatch *doc = NULL;
        sf_set_ctx(cfg, "web_xml", 0, ++step, "msxml_dispex");
        sf_gle_arm();
        HRESULT hr = CoCreateInstance(&CLSID_DOMDoc60_P8, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&doc);
        DWORD gle = sf_gle_read();
        HRESULT hnext = E_FAIL, hget = E_FAIL;
        if (hr == S_OK && doc) {
            P8_IDispEx *dex = NULL;
            if (IDispatch_QueryInterface(doc, &IID_IDispatchEx_P8, (void **)&dex) == S_OK && dex) {
                DISPID id = DISPID_STARTENUM;
                hnext = dex->lpVtbl->GetNextDispID(dex, 0, id, &id);
                BSTR qn = SysAllocString(L"nodeName");
                DISPID nn = -1;
                hget = dex->lpVtbl->GetDispID(dex, qn, 0, &nn);
                SysFreeString(qn);
                dex->lpVtbl->Release(dex);
            }
            IDispatch_Release(doc);
        }
        sf_log_step(cfg, "web_xml", 0, step, "msxml_dispex", (int64_t)(uint32_t)hr, gle,
                    "nxt=0x%lx,gd=0x%lx", (unsigned long)hnext, (unsigned long)hget);
    }

    /* 5. FreeThreadedXMLHTTP60 + XMLParser30 + HTMLDocument7::createProcessingInstruction + IImgCtx bounds */
    {
        void *xhr = NULL;
        sf_set_ctx(cfg, "web_xml", 0, ++step, "xhr60_bounds");
        sf_gle_arm();
        HRESULT hr = CoCreateInstance(&CLSID_FTXHR60_P8, NULL, CLSCTX_INPROC_SERVER, &IID_IXHR3_P8, &xhr);
        DWORD gle = sf_gle_read();
        volatile HRESULT ho = E_FAIL, hs = E_FAIL;
        if (hr == S_OK && xhr) {
            DWORD exc_xh = 0;
            SF_TRY {
                ho = VSLOT(xhr, 3, HRESULT (WINAPI *)(void *, const WCHAR *, const WCHAR *, IUnknown *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *))(
                         xhr, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
            } SF_CATCH(exc_xh) { ho = (HRESULT)exc_xh; } SF_TRY_END;
            SF_TRY {
                hs = VSLOT(xhr, 4, HRESULT (WINAPI *)(void *, ISequentialStream *, ULONGLONG))(xhr, NULL, 0);
            } SF_CATCH(exc_xh) { hs = (HRESULT)exc_xh; } SF_TRY_END;
            ((IUnknown *)xhr)->lpVtbl->Release((IUnknown *)xhr);
        }
        sf_log_step(cfg, "web_xml", 0, step, "xhr60_bounds", (int64_t)(uint32_t)hr, gle,
                    "o=0x%lx,s=0x%lx", (unsigned long)ho, (unsigned long)hs);
    }
    {
        void *doc2 = NULL;
        sf_set_ctx(cfg, "web_xml", 0, ++step, "mshtml_pi_mc");
        sf_gle_arm();
        HRESULT hr = CoCreateInstance(&CLSID_HTMLDoc_P8, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDoc2_P8, &doc2);
        DWORD gle = sf_gle_read();
        HRESULT hpi = E_FAIL, hmc = E_FAIL;
        if (hr == S_OK && doc2) {
            void *doc7 = NULL;
            if (((IUnknown *)doc2)->lpVtbl->QueryInterface((IUnknown *)doc2, &IID_IHTMLDoc7_P8, &doc7) == S_OK && doc7) {
                BSTR tgt = SysAllocString(L"xml-stylesheet"), dat = SysAllocString(L"type=\"text/css\"");
                void *pi = NULL;
                hpi = VSLOT(doc7, 19, HRESULT (WINAPI *)(void *, BSTR, BSTR, void **))(doc7, tgt, dat, &pi);
                if (pi) ((IUnknown *)pi)->lpVtbl->Release((IUnknown *)pi);
                SysFreeString(tgt); SysFreeString(dat);
                ((IUnknown *)doc7)->lpVtbl->Release((IUnknown *)doc7);
            }
            void *ms = NULL;
            if (((IUnknown *)doc2)->lpVtbl->QueryInterface((IUnknown *)doc2, &IID_IMarkupSvc_P8, &ms) == S_OK && ms) {
                volatile HRESULT hmc_v = E_FAIL;
                DWORD exc_ms = 0;
                SF_TRY { hmc_v = VSLOT(ms, 4, HRESULT (WINAPI *)(void *, void **))(ms, NULL); } SF_CATCH(exc_ms) { hmc_v = (HRESULT)exc_ms; } SF_TRY_END;
                hmc = hmc_v;
                ((IUnknown *)ms)->lpVtbl->Release((IUnknown *)ms);
            }
            void *mc2 = NULL;
            if (((IUnknown *)doc2)->lpVtbl->QueryInterface((IUnknown *)doc2, &IID_IMarkupCont2_P8, &mc2) == S_OK && mc2) {
                void *master = NULL;
                VSLOT(mc2, 9, HRESULT (WINAPI *)(void *, void **))(mc2, &master);
                if (master) ((IUnknown *)master)->lpVtbl->Release((IUnknown *)master);
                ((IUnknown *)mc2)->lpVtbl->Release((IUnknown *)mc2);
            }
            ((IUnknown *)doc2)->lpVtbl->Release((IUnknown *)doc2);
        }
        sf_log_step(cfg, "web_xml", 0, step, "mshtml_pi_mc", (int64_t)(uint32_t)hr, gle,
                    "pi=0x%lx,mc=0x%lx", (unsigned long)hpi, (unsigned long)hmc);
    }
    {
        IWebBrowser2 *wb = NULL;
        sf_set_ctx(cfg, "web_xml", 0, ++step, "ieframe_stop");
        sf_gle_arm();
        HRESULT hr = CoCreateInstance(&CLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb);
        DWORD gle = sf_gle_read();
        HRESULT hst = E_FAIL;
        if (hr == S_OK && wb) {
            hst = IWebBrowser2_Stop(wb);
            IWebBrowser2_Release(wb);
        }
        sf_log_step(cfg, "web_xml", 0, step, "ieframe_stop", (int64_t)(uint32_t)hr, gle, "st=0x%lx", (unsigned long)hst);
    }
}

/* ---- Stage 2 shared fixture for web_xml (loopback HTTP server + temp TLB + 2x2 red BMP) ---- */
typedef struct {
    p8_web_srv_t srv;
    HANDLE       srv_th;
    WCHAR        tdir[MAX_PATH];
    WCHAR        tlb_path[MAX_PATH];
    WCHAR        bmp_path[MAX_PATH];
    int          tlb_registered;
    int          tlb_used_user;
} p8_web_env_t;

static void web_env_init(p8_web_env_t *env) {
    memset(env, 0, sizeof(*env));
    env->srv.ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (env->srv.ls != INVALID_SOCKET) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int sl = (int)sizeof(sa);
        if (bind(env->srv.ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
            listen(env->srv.ls, 8) == 0 &&
            getsockname(env->srv.ls, (struct sockaddr *)&sa, &sl) == 0) {
            env->srv.port = ntohs(sa.sin_port);
            env->srv_th = CreateThread(NULL, 0, p8_web_http_srv, &env->srv, 0, NULL);
        } else {
            closesocket(env->srv.ls);
            env->srv.ls = INVALID_SOCKET;
        }
    }

    if (sf_make_temp_dir(env->tdir, MAX_PATH, L"p8wx")) {
        /* Write 2x2 24-bit solid red BMP for IImgCtx::StretchBlt */
        _snwprintf(env->bmp_path, MAX_PATH, L"%ls\\red2x2.bmp", env->tdir);
        BYTE bmp[70];
        memset(bmp, 0, sizeof(bmp));
        bmp[0] = 'B'; bmp[1] = 'M';
        *(DWORD *)(bmp + 2) = 70;
        *(DWORD *)(bmp + 10) = 54;
        *(DWORD *)(bmp + 14) = 40;
        *(LONG *)(bmp + 18) = 2;
        *(LONG *)(bmp + 22) = 2;
        *(WORD *)(bmp + 26) = 1;
        *(WORD *)(bmp + 28) = 24;
        for (int r = 0; r < 2; r++) {
            BYTE *rp = bmp + 54 + r * 8;
            rp[2] = 255; rp[5] = 255;
        }
        write_file_bytes(env->bmp_path, bmp, sizeof(bmp));

        /* Create minimal enum TypeLib for IActiveScript::AddTypeLib (per-user HKCU safe on non-elevated Win11!) */
        _snwprintf(env->tlb_path, MAX_PATH, L"%ls\\p8s6.tlb", env->tdir);
        ICreateTypeLib2 *ctlb = NULL;
        SYSKIND sk = (sizeof(void *) == 8) ? SYS_WIN64 : SYS_WIN32;
        if (CreateTypeLib2(sk, env->tlb_path, &ctlb) == S_OK && ctlb) {
            ICreateTypeLib2_SetGuid(ctlb, &LIBID_P8S6_TLB);
            ICreateTypeLib2_SetVersion(ctlb, 1, 0);
            ICreateTypeLib2_SetName(ctlb, L"P8S6FuzzLib");
            ICreateTypeInfo *cti = NULL;
            if (ICreateTypeLib2_CreateTypeInfo(ctlb, L"P8S6Enum", TKIND_ENUM, &cti) == S_OK && cti) {
                VARIANT v1; VariantInit(&v1); v1.vt = VT_I4; v1.lVal = 4242;
                VARDESC vd1; memset(&vd1, 0, sizeof(vd1));
                vd1.memid = 1; vd1.varkind = VAR_CONST; vd1.lpvarValue = &v1;
                vd1.elemdescVar.tdesc.vt = VT_I4;
                ICreateTypeInfo_AddVarDesc(cti, 0, &vd1);
                ICreateTypeInfo_SetVarName(cti, 0, L"P8_CONST_A");
                ICreateTypeInfo_LayOut(cti);
                ICreateTypeInfo_Release(cti);
            }
            if (ICreateTypeLib2_SaveAllChanges(ctlb) == S_OK) {
                ITypeLib *tlb = NULL;
                if (LoadTypeLibEx(env->tlb_path, REGKIND_NONE, &tlb) == S_OK && tlb) {
                    if (g_api.RegisterTypeLibForUser &&
                        g_api.RegisterTypeLibForUser(tlb, env->tlb_path, NULL) == S_OK) {
                        env->tlb_registered = 1;
                        env->tlb_used_user = 1;
                    } else if (RegisterTypeLib(tlb, env->tlb_path, NULL) == S_OK) {
                        env->tlb_registered = 1;
                    }
                    ITypeLib_Release(tlb);
                }
            }
            ICreateTypeLib2_Release(ctlb);
        }
    }
}

static void web_env_fini(p8_web_env_t *env) {
    if (env->tlb_registered) {
        SYSKIND sk = (sizeof(void *) == 8) ? SYS_WIN64 : SYS_WIN32;
        if (env->tlb_used_user && g_api.UnRegisterTypeLibForUser)
            g_api.UnRegisterTypeLibForUser(&LIBID_P8S6_TLB, 1, 0, 0, sk);
        else
            UnRegisterTypeLib(&LIBID_P8S6_TLB, 1, 0, 0, sk);
    }
    InterlockedExchange(&env->srv.stop, 1);
    if (env->srv.ls != INVALID_SOCKET) { closesocket(env->srv.ls); env->srv.ls = INVALID_SOCKET; }
    if (env->srv_th) { WaitForSingleObject(env->srv_th, INFINITE); CloseHandle(env->srv_th); }
    if (env->tdir[0]) sf_rm_tree(env->tdir);
}

/* ---- Stage 2: web_xml 16 seeds x 24 steps ---- */
static void web_xml_stage2_seed(sf_config_t *cfg, uint64_t seed, const p8_web_env_t *env) {
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0xB22DF002ULL);

    void *doc2 = NULL;
    if (CoCreateInstance(&CLSID_HTMLDoc_P8, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDoc2_P8, &doc2) == S_OK && doc2) {
        void *psi = NULL;
        if (((IUnknown *)doc2)->lpVtbl->QueryInterface((IUnknown *)doc2, &IID_IPersistSI_P8, &psi) == S_OK && psi) {
            VSLOT(psi, 8, HRESULT (WINAPI *)(void *))(psi);
            ((IUnknown *)psi)->lpVtbl->Release((IUnknown *)psi);
        }
        p8_doc_write_html(doc2,
            L"<html><body>"
            L"<form id='f1' action='http://example.local/go' method='get'>"
            L"<input id='i1' name='q' value='orig'/></form>"
            L"<a id='a1' href='http://old.example/p1?a=1#h1'>link</a>"
            L"<table id='t1'><tr id='r0'><td>R0</td></tr><tr id='r1'><td>R1</td></tr></table>"
            L"<div id='w'>pre<span id='mid'>in</span>post</div>"
            L"</body></html>");
    }

    for (uint32_t step = 1; step <= cfg->steps; step++) {
        /* Hoist ALL RNG draws */
        uint32_t op  = sf_rng_u32(&rng) % 7u;
        uint32_t sub = sf_rng_u32(&rng);
        uint32_t arg = sf_rng_u32(&rng);

        if (op == 0) {
            /* FreeThreadedXMLHTTP60 loopback GET + header + cookie (bounded to seed <= 2 for Win11 budget) */
            sf_set_ctx(cfg, "web_xml", seed, step, "xhr60_loopback");
            void *xhr = NULL;
            p8_xhr_cb *cb = NULL;
            if (seed <= 2 && env->srv.port &&
                CoCreateInstance(&CLSID_FTXHR60_P8, NULL, CLSCTX_INPROC_SERVER, &IID_IXHR3_P8, &xhr) == S_OK && xhr &&
                (cb = p8_xhr_cb_new()) != NULL) {
                WCHAR url[128];
                _snwprintf(url, 128, L"http://127.0.0.1:%u/p%u", (unsigned)env->srv.port, (unsigned)(sub & 7u));
                sf_gle_arm();
                HRESULT ho = VSLOT(xhr, 3, HRESULT (WINAPI *)(void *, const WCHAR *, const WCHAR *, IUnknown *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *))(
                                 xhr, L"GET", url, (IUnknown *)cb, NULL, NULL, NULL, NULL);
                HRESULT hs = (ho == S_OK) ? VSLOT(xhr, 4, HRESULT (WINAPI *)(void *, ISequentialStream *, ULONGLONG))(xhr, NULL, 0) : ho;
                DWORD gle = sf_gle_read();
                int woke = 0;
                if (hs == S_OK) {
                    if (p8_wait_ev_sta(cb->ev, 300)) {
                        woke = 1;
                    } else {
                        VSLOT(xhr, 5, HRESULT (WINAPI *)(void *))(xhr); /* Abort */
                        p8_wait_ev_sta(cb->ev, 100);
                    }
                }
                DWORD status = cb->status;
                int body_ok = (woke && status == 200 && strcmp(cb->body, "LoopWebOK") == 0) ? 1 : 0;
                ((IUnknown *)xhr)->lpVtbl->Release((IUnknown *)xhr);
                cb->lpVtbl->Release(cb);
                sf_log_step(cfg, "web_xml", seed, step, "xhr60_loopback", (int64_t)(uint32_t)hs, gle,
                            "w=%d,st=%lu,ok=%d", woke, (unsigned long)status, body_ok);
            } else {
                if (xhr) ((IUnknown *)xhr)->lpVtbl->Release((IUnknown *)xhr);
                if (cb)  cb->lpVtbl->Release(cb);
                sf_log_step(cfg, "web_xml", seed, step, "xhr60_loopback", 0, 0, "skip=1");
            }
        } else if (op == 1) {
            /* IActiveScript::AddTypeLib (JScript / VBScript) */
            sf_set_ctx(cfg, "web_xml", seed, step, "actscr_typelib");
            if (env->tlb_registered) {
                const CLSID *eng = (sub & 1u) ? &CLSID_VBS_P8 : &CLSID_JS_P8;
                IActiveScript *as = NULL;
                HRESULT hr = CoCreateInstance(eng, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
                LONG val = -1;
                HRESULT atl = E_FAIL, ev_hr = E_FAIL;
                if (hr == S_OK && as) {
                    IActiveScriptParse *asp = NULL;
                    if (IActiveScript_QueryInterface(as, &IID_ActScrParse_P8, (void **)&asp) == S_OK && asp) {
                        p8_script_site_t site = { &g_p8_ss_vtbl, 1 };
                        IActiveScript_SetScriptSite(as, (IActiveScriptSite *)&site);
                        asp->lpVtbl->InitNew(asp);
                        atl = IActiveScript_AddTypeLib(as, &LIBID_P8S6_TLB, 1, 0, 0);
                        IActiveScript_SetScriptState(as, SCRIPTSTATE_STARTED);
                        VARIANT res; VariantInit(&res);
                        EXCEPINFO ex; memset(&ex, 0, sizeof(ex));
                        ev_hr = asp->lpVtbl->ParseScriptText(asp, L"P8_CONST_A", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &res, &ex);
                        if (ex.bstrSource) SysFreeString(ex.bstrSource);
                        if (ex.bstrDescription) SysFreeString(ex.bstrDescription);
                        if (ex.bstrHelpFile) SysFreeString(ex.bstrHelpFile);
                        if (res.vt == VT_I4) val = res.lVal;
                        else if (res.vt == VT_R8) val = (LONG)res.dblVal;
                        VariantClear(&res);
                        IActiveScript_Close(as);
                        asp->lpVtbl->Release(asp);
                    }
                    IActiveScript_Release(as);
                }
                sf_log_step(cfg, "web_xml", seed, step, "actscr_typelib", (int64_t)(uint32_t)atl, 0,
                            "ev=0x%lx,v=%ld", (unsigned long)ev_hr, (long)val);
            } else {
                sf_log_step(cfg, "web_xml", seed, step, "actscr_typelib", 0, 0, "skip=1");
            }
        } else if (op == 2) {
            /* XMLParser30 PushData + SetFactory (IXMLNodeFactory) + Run + Reset */
            sf_set_ctx(cfg, "web_xml", seed, step, "xmlparser_run");
            void *xp = NULL;
            HRESULT hr = CoCreateInstance(&CLSID_XMLParser30_P8, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLParser_P8, &xp);
            if (hr == S_OK && xp) {
                p8_node_fact nf = { &g_p8_nf_vtbl, 1, 0 };
                /* IXMLNodeSource: SetFactory=3; IXMLParser: PushData=17, Run=24, Reset=27 */
                HRESULT hsf = VSLOT(xp, 3, HRESULT (WINAPI *)(void *, IUnknown *))(xp, (IUnknown *)&nf);
                char xml[64];
                int xl = snprintf(xml, sizeof(xml), "<r k='%u'>v%u</r>", (unsigned)(sub & 7u), (unsigned)(arg & 7u));
                HRESULT hpd = VSLOT(xp, 17, HRESULT (WINAPI *)(void *, const char *, ULONG, BOOL))(xp, xml, (ULONG)xl, TRUE);
                HRESULT hru = VSLOT(xp, 24, HRESULT (WINAPI *)(void *, LONG))(xp, -1);
                HRESULT hrs = VSLOT(xp, 27, HRESULT (WINAPI *)(void *))(xp);
                VSLOT(xp, 3, HRESULT (WINAPI *)(void *, IUnknown *))(xp, NULL);
                ((IUnknown *)xp)->lpVtbl->Release((IUnknown *)xp);
                sf_log_step(cfg, "web_xml", seed, step, "xmlparser_run", (int64_t)(uint32_t)hru, 0,
                            "sf=0x%lx,pd=0x%lx,rs=0x%lx", (unsigned long)hsf, (unsigned long)hpd, (unsigned long)hrs);
            } else {
                sf_log_step(cfg, "web_xml", seed, step, "xmlparser_run", (int64_t)(uint32_t)hr, 0, "skip=1");
            }
        } else if (op == 3) {
            /* msxml XslProcessor: setStartMode, namespaced+node addParameter, addObject, transform */
            sf_set_ctx(cfg, "web_xml", seed, step, "msxml_xsl_proc");
            IDispatch *doc = NULL, *xsl = NULL, *tpl = NULL;
            if (CoCreateInstance(&CLSID_DOMDoc60_P8, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&doc) == S_OK &&
                CoCreateInstance(&CLSID_FTDOMDoc60_P8, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&xsl) == S_OK &&
                CoCreateInstance(&CLSID_XSLTmpl60_P8, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&tpl) == S_OK) {
                VARIANT a, r;
                VariantInit(&a); VariantInit(&r);
                a.vt = VT_BSTR; a.bstrVal = SysAllocString(L"<root><b>hi</b></root>");
                p8_disp_call(doc, L"loadXML", DISPATCH_METHOD, &r, 1, &a);
                VariantClear(&a); VariantClear(&r);

                static const WCHAR xslt_src[] =
                    L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform' "
                    L"xmlns:p='urn:p' xmlns:ext='urn:ext'>"
                    L"<xsl:output method='text'/>"
                    L"<xsl:param name='p:lbl' select=\"'def'\"/>"
                    L"<xsl:template match='/' mode='alt'>"
                    L"<xsl:value-of select='$p:lbl'/>|<xsl:value-of select='ext:tag(string(/root/b))'/>"
                    L"</xsl:template></xsl:stylesheet>";
                VariantInit(&a); VariantInit(&r);
                a.vt = VT_BSTR; a.bstrVal = SysAllocString(xslt_src);
                p8_disp_call(xsl, L"loadXML", DISPATCH_METHOD, &r, 1, &a);
                VariantClear(&a); VariantClear(&r);

                VariantInit(&a); VariantInit(&r);
                a.vt = VT_DISPATCH; a.pdispVal = xsl;
                HRESULT shr = p8_disp_call(tpl, L"stylesheet", DISPATCH_PROPERTYPUTREF, &r, 1, &a);
                VariantClear(&r);
                if (shr == E_NOTIMPL && sizeof(void *) == 4) {
                    sf_log_step(cfg, "web_xml", seed, step, "msxml_xsl_proc", 0, 0, "skip=1");
                } else {
                    VariantInit(&r);
                    HRESULT cpr = p8_disp_call(tpl, L"createProcessor", DISPATCH_METHOD, &r, 0, NULL);
                    int out_ok = 0;
                    if (cpr == S_OK && r.vt == VT_DISPATCH && r.pdispVal) {
                        IDispatch *proc = r.pdispVal;
                        VARIANT vi, vr; VariantInit(&vi); VariantInit(&vr);
                        vi.vt = VT_DISPATCH; vi.pdispVal = doc;
                        p8_disp_call(proc, L"input", DISPATCH_PROPERTYPUT, &vr, 1, &vi);
                        VariantClear(&vr);

                        VARIANT sm[2]; VariantInit(&sm[0]); VariantInit(&sm[1]);
                        sm[1].vt = VT_BSTR; sm[1].bstrVal = SysAllocString(L"alt");
                        sm[0].vt = VT_BSTR; sm[0].bstrVal = SysAllocString(L"");
                        p8_disp_call(proc, L"setStartMode", DISPATCH_METHOD, &vr, 2, sm);
                        VariantClear(&sm[0]); VariantClear(&sm[1]); VariantClear(&vr);

                        VARIANT ap[3]; VariantInit(&ap[0]); VariantInit(&ap[1]); VariantInit(&ap[2]);
                        ap[2].vt = VT_BSTR; ap[2].bstrVal = SysAllocString(L"lbl");
                        ap[1].vt = VT_BSTR; ap[1].bstrVal = SysAllocString((sub & 1u) ? L"ONE" : L"TWO");
                        ap[0].vt = VT_BSTR; ap[0].bstrVal = SysAllocString(L"urn:p");
                        p8_disp_call(proc, L"addParameter", DISPATCH_METHOD, &vr, 3, ap);
                        VariantClear(&ap[0]); VariantClear(&ap[1]); VariantClear(&ap[2]); VariantClear(&vr);

                        p8_xsl_ext_t ext = { &g_p8_ext_vtbl, 1, 0 };
                        VARIANT ao[2]; VariantInit(&ao[0]); VariantInit(&ao[1]);
                        ao[1].vt = VT_DISPATCH; ao[1].pdispVal = (IDispatch *)&ext;
                        ao[0].vt = VT_BSTR; ao[0].bstrVal = SysAllocString(L"urn:ext");
                        p8_disp_call(proc, L"addObject", DISPATCH_METHOD, &vr, 2, ao);
                        VariantClear(&ao[0]); VariantClear(&vr);

                        VariantInit(&vr);
                        if (p8_disp_call(proc, L"transform", DISPATCH_METHOD, &vr, 0, NULL) == S_OK &&
                            vr.vt == VT_BOOL && vr.boolVal == VARIANT_TRUE) {
                            VariantClear(&vr);
                            if (p8_disp_call(proc, L"output", DISPATCH_PROPERTYGET, &vr, 0, NULL) == S_OK &&
                                vr.vt == VT_BSTR && vr.bstrVal) {
                                const WCHAR *want = (sub & 1u) ? L"ONE|[hi]" : L"TWO|[hi]";
                                out_ok = (wcscmp(vr.bstrVal, want) == 0 && ext.calls == 1) ? 1 : 0;
                            }
                        }
                        VariantClear(&vr);
                    }
                    VariantClear(&r);
                    sf_log_step(cfg, "web_xml", seed, step, "msxml_xsl_proc", (int64_t)(uint32_t)shr, 0,
                                "cp=0x%lx,ok=%d", (unsigned long)cpr, out_ok);
                }
            } else {
                sf_log_step(cfg, "web_xml", seed, step, "msxml_xsl_proc", 0, 0, "skip=1");
            }
            if (tpl) IDispatch_Release(tpl);
            if (xsl) IDispatch_Release(xsl);
            if (doc) IDispatch_Release(doc);
        } else if (op == 4) {
            /* mshtml DOM: form reset, anchor URL setters, table moveRow, window/location/history, event dataTransfer */
            sf_set_ctx(cfg, "web_xml", seed, step, "mshtml_dom_loc");
            if (doc2) {
                int form_ok = 0, anc_ok = 0, evt_ok = 0;
                void *doc3 = NULL;
                if (((IUnknown *)doc2)->lpVtbl->QueryInterface((IUnknown *)doc2, &IID_IHTMLDoc3_P8, &doc3) == S_OK && doc3) {
                    BSTR bf = SysAllocString(L"f1"), bi = SysAllocString(L"i1"), ba = SysAllocString(L"a1");
                    void *ef = NULL, *ei = NULL, *ea = NULL;
                    VSLOT(doc3, 46, HRESULT (WINAPI *)(void *, BSTR, void **))(doc3, bf, &ef);
                    VSLOT(doc3, 46, HRESULT (WINAPI *)(void *, BSTR, void **))(doc3, bi, &ei);
                    VSLOT(doc3, 46, HRESULT (WINAPI *)(void *, BSTR, void **))(doc3, ba, &ea);
                    SysFreeString(bf); SysFreeString(bi); SysFreeString(ba);
                    if (ef && ei) {
                        void *fm = NULL, *in1 = NULL;
                        ((IUnknown *)ef)->lpVtbl->QueryInterface((IUnknown *)ef, &IID_IHTMLForm_P8, &fm);
                        ((IUnknown *)ei)->lpVtbl->QueryInterface((IUnknown *)ei, &IID_IHTMLInput_P8, &in1);
                        if (fm && in1) {
                            BSTR mod = SysAllocString(L"dirty");
                            VSLOT(in1, 9, HRESULT (WINAPI *)(void *, BSTR))(in1, mod);
                            SysFreeString(mod);
                            if (VSLOT(fm, 25, HRESULT (WINAPI *)(void *))(fm) == S_OK) {
                                BSTR gv = NULL;
                                VSLOT(in1, 10, HRESULT (WINAPI *)(void *, BSTR *))(in1, &gv);
                                if (gv && wcscmp(gv, L"orig") == 0) form_ok = 1;
                                if (gv) SysFreeString(gv);
                            }
                        }
                        if (fm) ((IUnknown *)fm)->lpVtbl->Release((IUnknown *)fm);
                        if (in1) ((IUnknown *)in1)->lpVtbl->Release((IUnknown *)in1);
                    }
                    if (ea) {
                        void *anc = NULL;
                        ((IUnknown *)ea)->lpVtbl->QueryInterface((IUnknown *)ea, &IID_IHTMLAnchor_P8, &anc);
                        if (anc) {
                            BSTR bh = SysAllocString((sub & 1u) ? L"#sec1" : L"#sec2");
                            if (VSLOT(anc, 33, HRESULT (WINAPI *)(void *, BSTR))(anc, bh) == S_OK) {
                                BSTR hr_out = NULL;
                                VSLOT(anc, 8, HRESULT (WINAPI *)(void *, BSTR *))(anc, &hr_out);
                                if (hr_out && wcsstr(hr_out, (sub & 1u) ? L"#sec1" : L"#sec2")) anc_ok = 1;
                                if (hr_out) SysFreeString(hr_out);
                            }
                            SysFreeString(bh);
                            ((IUnknown *)anc)->lpVtbl->Release((IUnknown *)anc);
                        }
                    }
                    if (ef) ((IUnknown *)ef)->lpVtbl->Release((IUnknown *)ef);
                    if (ei) ((IUnknown *)ei)->lpVtbl->Release((IUnknown *)ei);
                    if (ea) ((IUnknown *)ea)->lpVtbl->Release((IUnknown *)ea);
                    ((IUnknown *)doc3)->lpVtbl->Release((IUnknown *)doc3);
                }

                void *doc4 = NULL;
                if (((IUnknown *)doc2)->lpVtbl->QueryInterface((IUnknown *)doc2, &IID_IHTMLDoc4_P8, &doc4) == S_OK && doc4) {
                    void *ev = NULL;
                    if (VSLOT(doc4, 15, HRESULT (WINAPI *)(void *, VARIANT *, void **))(doc4, NULL, &ev) == S_OK && ev) {
                        void *ev2 = NULL;
                        if (((IUnknown *)ev)->lpVtbl->QueryInterface((IUnknown *)ev, &IID_IHTMLEvt2_P8, &ev2) == S_OK && ev2) {
                            BSTR td = SysAllocString(L"drop");
                            VSLOT(ev2, 38, HRESULT (WINAPI *)(void *, BSTR))(ev2, td);
                            SysFreeString(td);
                            void *dt = NULL;
                            if (VSLOT(ev2, 62, HRESULT (WINAPI *)(void *, void **))(ev2, &dt) == S_OK && dt) {
                                evt_ok = 1;
                                ((IUnknown *)dt)->lpVtbl->Release((IUnknown *)dt);
                            }
                            ((IUnknown *)ev2)->lpVtbl->Release((IUnknown *)ev2);
                        }
                        ((IUnknown *)ev)->lpVtbl->Release((IUnknown *)ev);
                    }
                    ((IUnknown *)doc4)->lpVtbl->Release((IUnknown *)doc4);
                }
                sf_log_step(cfg, "web_xml", seed, step, "mshtml_dom_loc", 0, 0,
                            "f=%d,a=%d,e=%d", form_ok, anc_ok, evt_ok);
            } else {
                sf_log_step(cfg, "web_xml", seed, step, "mshtml_dom_loc", 0, 0, "skip=1");
            }
        } else if (op == 5) {
            /* IMarkupServices (CreateElement/CloneElement/InsertElement/InsertText/RemoveElement) + IImgCtx::StretchBlt */
            sf_set_ctx(cfg, "web_xml", seed, step, "markup_imgctx");
            int mk_ok = 0, img_ok = 0;
            if (doc2) {
                void *ms = NULL;
                if (((IUnknown *)doc2)->lpVtbl->QueryInterface((IUnknown *)doc2, &IID_IMarkupSvc_P8, &ms) == S_OK && ms) {
                    void *mp1 = NULL, *mp2 = NULL, *el = NULL, *cl = NULL;
                    VSLOT(ms, 3, HRESULT (WINAPI *)(void *, void **))(ms, &mp1);
                    VSLOT(ms, 3, HRESULT (WINAPI *)(void *, void **))(ms, &mp2);
                    if (VSLOT(ms, 5, HRESULT (WINAPI *)(void *, DWORD, WCHAR *, void **))(ms, 86, NULL, &el) == S_OK && el) {
                        if (VSLOT(ms, 6, HRESULT (WINAPI *)(void *, void *, void **))(ms, el, &cl) == S_OK && cl) {
                            WCHAR txt[] = L"P8MK";
                            if (VSLOT(ms, 7, HRESULT (WINAPI *)(void *, void *, void *, void *))(ms, el, mp1, mp2) == S_OK &&
                                VSLOT(ms, 12, HRESULT (WINAPI *)(void *, WCHAR *, LONG, void *))(ms, txt, 4, mp1) == S_OK &&
                                VSLOT(ms, 8, HRESULT (WINAPI *)(void *, void *))(ms, el) == S_OK) {
                                mk_ok = 1;
                            }
                            ((IUnknown *)cl)->lpVtbl->Release((IUnknown *)cl);
                        }
                        ((IUnknown *)el)->lpVtbl->Release((IUnknown *)el);
                    }
                    if (mp1) ((IUnknown *)mp1)->lpVtbl->Release((IUnknown *)mp1);
                    if (mp2) ((IUnknown *)mp2)->lpVtbl->Release((IUnknown *)mp2);
                    ((IUnknown *)ms)->lpVtbl->Release((IUnknown *)ms);
                }
            }
            void *img = NULL;
            if (env->bmp_path[0] &&
                CoCreateInstance(&CLSID_IImgCtx_P8, NULL, CLSCTX_INPROC_SERVER, &IID_IImgCtx_P8, &img) == S_OK && img) {
                if (VSLOT(img, 3, HRESULT (WINAPI *)(void *, const WCHAR *, DWORD))(img, env->bmp_path, 0) == S_OK) {
                    ULONG st = 0; SIZE sz = { 0, 0 };
                    VSLOT(img, 8, HRESULT (WINAPI *)(void *, ULONG *, SIZE *, BOOL))(img, &st, &sz, FALSE);
                    HDC hdc = CreateCompatibleDC(NULL);
                    BITMAPINFO bmi;
                    memset(&bmi, 0, sizeof(bmi));
                    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                    bmi.bmiHeader.biWidth = 4;
                    bmi.bmiHeader.biHeight = -4;
                    bmi.bmiHeader.biPlanes = 1;
                    bmi.bmiHeader.biBitCount = 32;
                    void *bits = NULL;
                    HBITMAP hbm = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
                    if (hdc && hbm) {
                        HGDIOBJ old = SelectObject(hdc, hbm);
                        if (VSLOT(img, 12, HRESULT (WINAPI *)(void *, HDC, INT, INT, INT, INT, INT, INT, INT, INT, DWORD))(
                                img, hdc, 0, 0, 4, 4, 0, 0, 2, 2, SRCCOPY) == S_OK) {
                            COLORREF px = GetPixel(hdc, 2, 2);
                            if (sz.cx == 2 && sz.cy == 2 && GetRValue(px) == 255 && GetGValue(px) == 0 && GetBValue(px) == 0)
                                img_ok = 1;
                        }
                        SelectObject(hdc, old);
                    }
                    if (hbm) DeleteObject(hbm);
                    if (hdc) DeleteDC(hdc);
                }
                ((IUnknown *)img)->lpVtbl->Release((IUnknown *)img);
            }
            sf_log_step(cfg, "web_xml", seed, step, "markup_imgctx", 0, 0, "mk=%d,img=%d", mk_ok, img_ok);
        } else {
            /* WebBrowser navigation & location/document delegation (bounded to seed <= 4 for headless Win11 budget) */
            sf_set_ctx(cfg, "web_xml", seed, step, "webbrowser_nav");
            IWebBrowser2 *wb = NULL;
            if (seed <= 4 && env->srv.port &&
                CoCreateInstance(&CLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb) == S_OK && wb) {
                WCHAR url[128];
                _snwprintf(url, 128, L"http://127.0.0.1:%u/html?k=%u#s", (unsigned)env->srv.port, (unsigned)(arg & 3u));
                BSTR bu = SysAllocString(url);
                VARIANT empty; VariantInit(&empty);
                HRESULT hr = IWebBrowser2_Navigate(wb, bu, &empty, &empty, &empty, &empty);
                SysFreeString(bu);
                int host_ok = 0;
                if (SUCCEEDED(hr)) {
                    for (int i = 0; i < 40; i++) {
                        MSG m;
                        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
                        BSTR cur = NULL;
                        if (IWebBrowser2_get_LocationURL(wb, &cur) == S_OK && cur) {
                            int ready = (wcsncmp(cur, L"http://", 7) == 0);
                            SysFreeString(cur);
                            if (ready) break;
                        }
                        Sleep(5);
                    }
                }
                IDispatch *disp = NULL;
                if (IWebBrowser2_get_Document(wb, &disp) == S_OK && disp) {
                    IHTMLDocument2 *d2 = NULL;
                    if (IDispatch_QueryInterface(disp, &IID_IHTMLDocument2, (void **)&d2) == S_OK && d2) {
                        IHTMLWindow2 *w2 = NULL;
                        if (IHTMLDocument2_get_parentWindow(d2, &w2) == S_OK && w2) {
                            IHTMLLocation *loc = NULL;
                            if (IHTMLWindow2_get_location(w2, &loc) == S_OK && loc) {
                                BSTR hn = NULL;
                                if (IHTMLLocation_get_hostname(loc, &hn) == S_OK && hn) {
                                    host_ok = (wcscmp(hn, L"127.0.0.1") == 0) ? 1 : 0;
                                    SysFreeString(hn);
                                }
                                IHTMLLocation_Release(loc);
                            }
                            IHTMLWindow2_Release(w2);
                        }
                        IHTMLDocument2_Release(d2);
                    }
                    IDispatch_Release(disp);
                }
                IWebBrowser2_Release(wb);
                sf_log_step(cfg, "web_xml", seed, step, "webbrowser_nav", (int64_t)(uint32_t)hr, 0, "ok=%d", host_ok);
            } else {
                sf_log_step(cfg, "web_xml", seed, step, "webbrowser_nav", 0, 0, "skip=1");
            }
        }
    }

    if (doc2) ((IUnknown *)doc2)->lpVtbl->Release((IUnknown *)doc2);
}

/* ---- Stage 3A: web_xml static mutated blobs (XML, XSLT, XSD, HTML, IRI, MIME, BCP-47) ---- */
static const uint8_t kSeedXml[]  = "<root id='1'><a x='2'>hello</a><b/></root>";
static const uint8_t kSeedXslt[] =
    "<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'>"
    "<xsl:template match='/'><out/></xsl:template></xsl:stylesheet>";
static const uint8_t kSeedXsd[]  =
    "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema' targetNamespace='urn:t'>"
    "<xs:element name='r' type='xs:string'/></xs:schema>";
static const uint8_t kSeedHtml[] = "<html><body><div id='d'><a href='#x'>t</a></div></body></html>";
static const uint8_t kSeedIri[]  = "https://user@sub.example.com:8443/a/../b?q=1#f";
static const uint8_t kSeedMime[] = "text/html; charset=utf-8";
static const uint8_t kSeedBcp[]  = "zh-Hans-CN-x-test";

static BSTR ascii_to_bstr(const uint8_t *buf, size_t len) {
    WCHAR w[256];
    size_t n = (len < 255) ? len : 255;
    for (size_t i = 0; i < n; i++) w[i] = (WCHAR)(buf[i] ? buf[i] : ' ');
    w[n] = 0;
    return SysAllocString(w);
}

static void web_xml_stage3a(sf_config_t *cfg) {
    IDispatch *doc = NULL, *xsl = NULL, *sc = NULL;
    void *hdoc = NULL;
    CoCreateInstance(&CLSID_DOMDoc60_P8, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&doc);
    CoCreateInstance(&CLSID_FTDOMDoc60_P8, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&xsl);
    CoCreateInstance(&CLSID_SchemaCache60, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&sc);
    CoCreateInstance(&CLSID_HTMLDoc_P8, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDoc2_P8, &hdoc);

    for (uint32_t s = 0; s < cfg->num_seeds; s++) {
        uint64_t seed = cfg->seed_start + s;
        sf_rng_t rng;
        sf_rng_seed(&rng, seed ^ 0x3A020002ULL);

        for (uint32_t m = 0; m < 2; m++) {
            uint32_t step = 3000u + m * 7u;

            /* 1. Mutated XML -> DOMDocument60::loadXML */
            {
                uint8_t buf[128];
                memcpy(buf, kSeedXml, sizeof(kSeedXml) - 1);
                size_t len = sf_mutate_blob(&rng, buf, sizeof(kSeedXml) - 1, sizeof(buf));
                sf_set_ctx(cfg, "web_xml", seed, step, "m_xml");
                if (doc) {
                    VARIANT a, r; VariantInit(&a); VariantInit(&r);
                    a.vt = VT_BSTR; a.bstrVal = ascii_to_bstr(buf, len);
                    volatile HRESULT hr = E_FAIL;
                    volatile DWORD seh = 0;
                    SF_TRY { hr = p8_disp_call(doc, L"loadXML", DISPATCH_METHOD, &r, 1, &a); }
                    SF_CATCH(seh) { hr = E_FAIL; } SF_TRY_END;
                    int ok = (hr == S_OK && r.vt == VT_BOOL && r.boolVal == VARIANT_TRUE) ? 1 : 0;
                    VariantClear(&a); VariantClear(&r);
                    sf_log_step(cfg, "web_xml", seed, step, "m_xml", ok, 0, "seh=0x%lx", (unsigned long)seh);
                } else {
                    sf_log_step(cfg, "web_xml", seed, step, "m_xml", 0, 0, "skip=1");
                }
            }

            /* 2. Mutated XSLT -> FTDOMDocument60::loadXML */
            {
                uint8_t buf[256];
                memcpy(buf, kSeedXslt, sizeof(kSeedXslt) - 1);
                size_t len = sf_mutate_blob(&rng, buf, sizeof(kSeedXslt) - 1, sizeof(buf));
                sf_set_ctx(cfg, "web_xml", seed, step + 1u, "m_xslt");
                if (xsl) {
                    VARIANT a, r; VariantInit(&a); VariantInit(&r);
                    a.vt = VT_BSTR; a.bstrVal = ascii_to_bstr(buf, len);
                    volatile HRESULT hr = E_FAIL;
                    volatile DWORD seh = 0;
                    SF_TRY { hr = p8_disp_call(xsl, L"loadXML", DISPATCH_METHOD, &r, 1, &a); }
                    SF_CATCH(seh) { hr = E_FAIL; } SF_TRY_END;
                    int ok = (hr == S_OK && r.vt == VT_BOOL && r.boolVal == VARIANT_TRUE) ? 1 : 0;
                    VariantClear(&a); VariantClear(&r);
                    sf_log_step(cfg, "web_xml", seed, step + 1u, "m_xslt", ok, 0, "seh=0x%lx", (unsigned long)seh);
                } else {
                    sf_log_step(cfg, "web_xml", seed, step + 1u, "m_xslt", 0, 0, "skip=1");
                }
            }

            /* 3. Mutated XSD -> loadXML + SchemaCache60::add */
            {
                uint8_t buf[256];
                memcpy(buf, kSeedXsd, sizeof(kSeedXsd) - 1);
                size_t len = sf_mutate_blob(&rng, buf, sizeof(kSeedXsd) - 1, sizeof(buf));
                sf_set_ctx(cfg, "web_xml", seed, step + 2u, "m_xsd");
                if (doc && sc) {
                    VARIANT a, r; VariantInit(&a); VariantInit(&r);
                    a.vt = VT_BSTR; a.bstrVal = ascii_to_bstr(buf, len);
                    volatile int loaded = 0;
                    volatile DWORD seh = 0;
                    SF_TRY {
                        if (p8_disp_call(doc, L"loadXML", DISPATCH_METHOD, &r, 1, &a) == S_OK &&
                            r.vt == VT_BOOL && r.boolVal == VARIANT_TRUE) {
                            loaded = 1;
                            VARIANT sa[2], sr; VariantInit(&sa[0]); VariantInit(&sa[1]); VariantInit(&sr);
                            sa[1].vt = VT_BSTR; sa[1].bstrVal = SysAllocString(L"urn:t");
                            sa[0].vt = VT_DISPATCH; sa[0].pdispVal = doc;
                            p8_disp_call(sc, L"add", DISPATCH_METHOD, &sr, 2, sa);
                            VariantClear(&sa[1]); VariantClear(&sr);
                        }
                    } SF_CATCH(seh) { loaded = -1; } SF_TRY_END;
                    VariantClear(&a); VariantClear(&r);
                    sf_log_step(cfg, "web_xml", seed, step + 2u, "m_xsd", loaded, 0, "seh=0x%lx", (unsigned long)seh);
                } else {
                    sf_log_step(cfg, "web_xml", seed, step + 2u, "m_xsd", 0, 0, "skip=1");
                }
            }

            /* 4. Mutated HTML -> IMarkupServices::ParseGlobal */
            {
                uint8_t buf[160];
                memcpy(buf, kSeedHtml, sizeof(kSeedHtml) - 1);
                size_t len = sf_mutate_blob(&rng, buf, sizeof(kSeedHtml) - 1, sizeof(buf));
                sf_set_ctx(cfg, "web_xml", seed, step + 3u, "m_html");
                if (hdoc) {
                    void *ms = NULL;
                    volatile HRESULT hr = E_FAIL;
                    volatile DWORD seh = 0;
                    if (((IUnknown *)hdoc)->lpVtbl->QueryInterface((IUnknown *)hdoc, &IID_IMarkupSvc_P8, &ms) == S_OK && ms) {
                        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len + 1);
                        if (hg) {
                            BYTE *p = (BYTE *)GlobalLock(hg);
                            if (p) { memcpy(p, buf, len); p[len] = 0; GlobalUnlock(hg); }
                            SF_TRY {
                                void *mc = NULL;
                                hr = VSLOT(ms, 14, HRESULT (WINAPI *)(void *, HGLOBAL, DWORD, void **, void *, void *))(ms, hg, 0, &mc, NULL, NULL);
                                if (mc) ((IUnknown *)mc)->lpVtbl->Release((IUnknown *)mc);
                            } SF_CATCH(seh) { hr = E_FAIL; } SF_TRY_END;
                            GlobalFree(hg);
                        }
                        ((IUnknown *)ms)->lpVtbl->Release((IUnknown *)ms);
                    }
                    sf_log_step(cfg, "web_xml", seed, step + 3u, "m_html", SUCCEEDED(hr) ? 0 : 1, 0,
                                "seh=0x%lx", (unsigned long)seh);
                } else {
                    sf_log_step(cfg, "web_xml", seed, step + 3u, "m_html", 0, 0, "skip=1");
                }
            }

            /* 5. Mutated IRI/URL -> CreateUri */
            {
                uint8_t buf[128];
                memcpy(buf, kSeedIri, sizeof(kSeedIri) - 1);
                size_t len = sf_mutate_blob(&rng, buf, sizeof(kSeedIri) - 1, sizeof(buf));
                sf_set_ctx(cfg, "web_xml", seed, step + 4u, "m_iri");
                if (g_api.CreateUri) {
                    BSTR u = ascii_to_bstr(buf, len);
                    volatile HRESULT hr = E_FAIL;
                    volatile DWORD seh = 0;
                    SF_TRY {
                        void *iu = NULL;
                        hr = g_api.CreateUri(u, 1, 0, &iu);
                        if (iu) ((IUnknown *)iu)->lpVtbl->Release((IUnknown *)iu);
                    } SF_CATCH(seh) { hr = E_FAIL; } SF_TRY_END;
                    SysFreeString(u);
                    sf_log_step(cfg, "web_xml", seed, step + 4u, "m_iri", SUCCEEDED(hr) ? 0 : 1, 0,
                                "seh=0x%lx", (unsigned long)seh);
                } else {
                    sf_log_step(cfg, "web_xml", seed, step + 4u, "m_iri", 0, 0, "skip=1");
                }
            }

            /* 6. Mutated MIME -> FastMimeLookupKnownType + FindMimeFromData */
            {
                uint8_t buf[128];
                memcpy(buf, kSeedMime, sizeof(kSeedMime) - 1);
                size_t len = sf_mutate_blob(&rng, buf, sizeof(kSeedMime) - 1, sizeof(buf));
                sf_set_ctx(cfg, "web_xml", seed, step + 5u, "m_mime");
                if (g_api.FastMimeLookupKnownType) {
                    BSTR ms = ascii_to_bstr(buf, len);
                    volatile HRESULT hr = E_FAIL;
                    volatile DWORD seh = 0;
                    DWORD kid = 0;
                    SF_TRY { hr = g_api.FastMimeLookupKnownType(ms, &kid); }
                    SF_CATCH(seh) { hr = E_FAIL; } SF_TRY_END;
                    SysFreeString(ms);
                    sf_log_step(cfg, "web_xml", seed, step + 5u, "m_mime", SUCCEEDED(hr) ? 0 : 1, 0,
                                "seh=0x%lx", (unsigned long)seh);
                } else {
                    sf_log_step(cfg, "web_xml", seed, step + 5u, "m_mime", 0, 0, "skip=1");
                }
            }

            /* 7. Mutated BCP-47 -> Bcp47IsWellFormed + Bcp47Normalize */
            {
                uint8_t buf[64];
                memcpy(buf, kSeedBcp, sizeof(kSeedBcp) - 1);
                size_t len = sf_mutate_blob(&rng, buf, sizeof(kSeedBcp) - 1, sizeof(buf));
                sf_set_ctx(cfg, "web_xml", seed, step + 6u, "m_bcp47");
                if (g_api.Bcp47IsWellFormed && g_api.Bcp47Normalize &&
                    g_api.WindowsCreateString && g_api.WindowsDeleteString) {
                    BSTR bs = ascii_to_bstr(buf, len);
                    void *hs = NULL;
                    g_api.WindowsCreateString(bs, (UINT32)wcslen(bs), &hs);
                    SysFreeString(bs);
                    volatile BOOL wf = FALSE;
                    volatile HRESULT hr = E_FAIL;
                    volatile DWORD seh = 0;
                    SF_TRY {
                        BOOL tmp_wf = FALSE;
                        hr = g_api.Bcp47IsWellFormed(hs, &tmp_wf);
                        wf = tmp_wf;
                        void *norm = NULL;
                        if (g_api.Bcp47Normalize(hs, &norm) == S_OK && norm)
                            g_api.WindowsDeleteString(norm);
                    } SF_CATCH(seh) { hr = E_FAIL; } SF_TRY_END;
                    if (hs) g_api.WindowsDeleteString(hs);
                    sf_log_step(cfg, "web_xml", seed, step + 6u, "m_bcp47", SUCCEEDED(hr) ? (wf ? 1 : 0) : -1, 0,
                                "seh=0x%lx", (unsigned long)seh);
                } else {
                    sf_log_step(cfg, "web_xml", seed, step + 6u, "m_bcp47", 0, 0, "skip=1");
                }
            }
        }
    }

    if (hdoc) ((IUnknown *)hdoc)->lpVtbl->Release((IUnknown *)hdoc);
    if (sc)   IDispatch_Release(sc);
    if (xsl)  IDispatch_Release(xsl);
    if (doc)  IDispatch_Release(doc);
}

/* ---- Stage 3B: web_xml 150ms MT stress ---- */
typedef struct {
    DWORD    start_ms;
    uint16_t port;
    int      tid_idx;
} p8_wx_mt_t;

static DWORD WINAPI p8_wx_mt_worker(void *arg) {
    p8_wx_mt_t *c = (p8_wx_mt_t *)arg;
    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    uint32_t iter = 0;
    while ((DWORD)(GetTickCount() - c->start_ms) < 150u) {
        iter++;
        if (g_api.CreateUri) {
            void *u = NULL;
            if (g_api.CreateUri(L"https://example.com/mt", 1, 0, &u) == S_OK && u)
                ((IUnknown *)u)->lpVtbl->Release((IUnknown *)u);
        }
        if (g_api.FastMimeLookupKnownType) {
            DWORD kid = 0;
            g_api.FastMimeLookupKnownType(L"text/html", &kid);
        }
        if (c->port && (iter & 3u) == 0) {
            void *xhr = NULL;
            p8_xhr_cb *cb = NULL;
            if (CoCreateInstance(&CLSID_FTXHR60_P8, NULL, CLSCTX_INPROC_SERVER, &IID_IXHR3_P8, &xhr) == S_OK && xhr &&
                (cb = p8_xhr_cb_new()) != NULL) {
                WCHAR url[128];
                _snwprintf(url, 128, L"http://127.0.0.1:%u/mt_%d", (unsigned)c->port, c->tid_idx);
                if (VSLOT(xhr, 3, HRESULT (WINAPI *)(void *, const WCHAR *, const WCHAR *, IUnknown *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *))(
                        xhr, L"GET", url, (IUnknown *)cb, NULL, NULL, NULL, NULL) == S_OK &&
                    VSLOT(xhr, 4, HRESULT (WINAPI *)(void *, ISequentialStream *, ULONGLONG))(xhr, NULL, 0) == S_OK) {
                    if (WaitForSingleObject(cb->ev, 300) != WAIT_OBJECT_0) {
                        VSLOT(xhr, 5, HRESULT (WINAPI *)(void *))(xhr); /* Abort */
                        WaitForSingleObject(cb->ev, 100);
                    }
                }
                ((IUnknown *)xhr)->lpVtbl->Release((IUnknown *)xhr);
                cb->lpVtbl->Release(cb);
            } else {
                if (xhr) ((IUnknown *)xhr)->lpVtbl->Release((IUnknown *)xhr);
                if (cb)  cb->lpVtbl->Release(cb);
            }
        }
    }
    if (SUCCEEDED(co)) CoUninitialize();
    return 0;
}

static void web_xml_stage3b(sf_config_t *cfg, const p8_web_env_t *env) {
    sf_set_ctx(cfg, "web_xml", 0, 9999, "mt_stress");
    p8_wx_mt_t ctx[3];
    HANDLE th[3] = { NULL, NULL, NULL };
    DWORD start = GetTickCount();
    for (int i = 0; i < 3; i++) {
        ctx[i].start_ms = start;
        ctx[i].port = env->srv.port;
        ctx[i].tid_idx = i;
        th[i] = CreateThread(NULL, 0, p8_wx_mt_worker, &ctx[i], 0, NULL);
    }
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "web_xml", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* =========================================================================
 * POOL 3: wmi_odbc
 * ========================================================================= */

/* ---- Exact-arity IWbemObjectSink for WMI CreateClassEnumAsync ---- */
typedef struct {
    const IWbemObjectSinkVtbl *lpVtbl;
    LONG    refs;
    HANDLE  ev;
    int     indicated;
    int     found_proc;
    int     complete;
    HRESULT complete_hr;
} p8_wmi_sink_t;

static HRESULT WINAPI p8_ws_qi(IWbemObjectSink *s, REFIID iid, void **out) {
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWbemObjectSink)) {
        s->lpVtbl->AddRef(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p8_ws_ar(IWbemObjectSink *s) { return (ULONG)InterlockedIncrement(&((p8_wmi_sink_t *)s)->refs); }
static ULONG WINAPI p8_ws_rl(IWbemObjectSink *s) {
    p8_wmi_sink_t *w = (p8_wmi_sink_t *)s;
    LONG r = InterlockedDecrement(&w->refs);
    if (r == 0) {
        if (w->ev) CloseHandle(w->ev);
        free(w);
    }
    return (ULONG)r;
}
static HRESULT WINAPI p8_ws_ind(IWbemObjectSink *s, LONG n, IWbemClassObject **arr) {
    p8_wmi_sink_t *w = (p8_wmi_sink_t *)s;
    for (LONG i = 0; i < n; i++) {
        w->indicated++;
        VARIANT v; VariantInit(&v);
        if (arr && arr[i] &&
            IWbemClassObject_Get(arr[i], L"__CLASS", 0, &v, NULL, NULL) == S_OK &&
            v.vt == VT_BSTR && v.bstrVal && _wcsicmp(v.bstrVal, L"Win32_Process") == 0) {
            w->found_proc = 1;
        }
        VariantClear(&v);
    }
    return S_OK;
}
static HRESULT WINAPI p8_ws_st(IWbemObjectSink *s, LONG flags, HRESULT hr, BSTR param, IWbemClassObject *obj) {
    (void)param; (void)obj;
    p8_wmi_sink_t *w = (p8_wmi_sink_t *)s;
    if (flags == WBEM_STATUS_COMPLETE) {
        w->complete = 1;
        w->complete_hr = hr;
        if (w->ev) SetEvent(w->ev);
    }
    return S_OK;
}
static const IWbemObjectSinkVtbl g_p8_ws_vtbl = { p8_ws_qi, p8_ws_ar, p8_ws_rl, p8_ws_ind, p8_ws_st };

static p8_wmi_sink_t *p8_wmi_sink_new(void) {
    p8_wmi_sink_t *w = (p8_wmi_sink_t *)calloc(1, sizeof(*w));
    if (!w) return NULL;
    w->lpVtbl = &g_p8_ws_vtbl;
    w->refs = 1;
    w->complete_hr = E_FAIL;
    w->ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    return w;
}

/* ---- Loopback mock LDAP SASL server (matching Win11 BER bind exchange) ---- */
typedef struct {
    SOCKET        ls;
    uint16_t      port;
    volatile LONG stop;
} p8_ldap_srv_t;

static int p8_ber_len(const BYTE *b, int n, int *p) {
    if (*p >= n) return -1;
    BYTE c = b[(*p)++];
    if ((c & 0x80) == 0) return (int)c;
    int nb = c & 0x7F;
    if (nb == 0 || nb > 3 || *p + nb > n) return -1;
    int len = 0;
    for (int i = 0; i < nb; i++) len = (len << 8) | b[(*p)++];
    return len;
}

static int p8_ldap_read_msg(SOCKET s, BYTE *buf, int cap) {
    int got = 0;
    while (got < 2) {
        int r = recv(s, (char *)buf + got, 2 - got, 0);
        if (r <= 0) return -1;
        got += r;
    }
    if (buf[0] != 0x30) return -1;
    int hdr = 2, body = 0;
    if ((buf[1] & 0x80) == 0) {
        body = buf[1];
    } else {
        int nb = buf[1] & 0x7F;
        if (nb == 0 || nb > 2) return -1;
        hdr = 2 + nb;
        while (got < hdr) {
            int r = recv(s, (char *)buf + got, hdr - got, 0);
            if (r <= 0) return -1;
            got += r;
        }
        for (int i = 0; i < nb; i++) body = (body << 8) | buf[2 + i];
    }
    if (hdr + body > cap) return -1;
    while (got < hdr + body) {
        int r = recv(s, (char *)buf + got, hdr + body - got, 0);
        if (r <= 0) return -1;
        got += r;
    }
    return got;
}

static void p8_ldap_send_bind_resp(SOCKET s, int msgid, BYTE rc, const BYTE *creds, int clen) {
    BYTE inner[256];
    int ip = 0;
    inner[ip++] = 0x02; inner[ip++] = 0x01; inner[ip++] = (BYTE)msgid;
    BYTE rb[200];
    int rp = 0;
    rb[rp++] = 0x0A; rb[rp++] = 0x01; rb[rp++] = rc;
    rb[rp++] = 0x04; rb[rp++] = 0x00;
    rb[rp++] = 0x04; rb[rp++] = 0x00;
    if (creds && clen > 0 && clen < 160) {
        rb[rp++] = 0x87; rb[rp++] = (BYTE)clen;
        memcpy(rb + rp, creds, (size_t)clen);
        rp += clen;
    }
    inner[ip++] = 0x61;
    if (rp < 128) { inner[ip++] = (BYTE)rp; }
    else { inner[ip++] = 0x81; inner[ip++] = (BYTE)rp; }
    memcpy(inner + ip, rb, (size_t)rp);
    ip += rp;

    BYTE msg[300];
    int mp = 0;
    msg[mp++] = 0x30;
    if (ip < 128) { msg[mp++] = (BYTE)ip; }
    else { msg[mp++] = 0x81; msg[mp++] = (BYTE)ip; }
    memcpy(msg + mp, inner, (size_t)ip);
    mp += ip;
    send(s, (const char *)msg, mp, 0);
}

static DWORD WINAPI p8_ldap_srv_thread(void *arg) {
    p8_ldap_srv_t *st = (p8_ldap_srv_t *)arg;
    static const BYTE kNtlmT2[56] = {
        'N','T','L','M','S','S','P',0,
        2,0,0,0,
        0,0,0,0, 56,0,0,0,
        0x05,0x82,0x08,0x00,
        0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,
        0,0,0,0,0,0,0,0,
        0,0,0,0, 56,0,0,0,
        10,0,0,0,0,0,0,15
    };
    while (!InterlockedCompareExchange(&st->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(st->ls, &rfds);
        struct timeval tv = { 0, 25000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(st->ls, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        DWORD rtv = 1000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rtv, sizeof(rtv));
        int leg = 0;
        for (;;) {
            BYTE buf[2048];
            int n = p8_ldap_read_msg(c, buf, (int)sizeof(buf));
            if (n <= 0) break;
            int pos = 1;
            (void)p8_ber_len(buf, n, &pos);
            if (pos >= n || buf[pos++] != 0x02) break;
            int idlen = p8_ber_len(buf, n, &pos);
            if (idlen <= 0 || pos + idlen > n) break;
            int msgid = buf[pos + idlen - 1];
            pos += idlen;
            if (pos >= n) break;
            BYTE op = buf[pos++];
            int oplen = p8_ber_len(buf, n, &pos);
            if (op == 0x42) break; /* Unbind */
            if (op != 0x60 || oplen < 0) break;
            if (pos < n && buf[pos] == 0x02) { pos++; int l = p8_ber_len(buf, n, &pos); if (l < 0) break; pos += l; }
            if (pos < n && buf[pos] == 0x04) { pos++; int l = p8_ber_len(buf, n, &pos); if (l < 0) break; pos += l; }
            if (pos < n && buf[pos] == 0xA3) {
                if (leg == 0) {
                    leg++;
                    p8_ldap_send_bind_resp(c, msgid, 0x0E, kNtlmT2, (int)sizeof(kNtlmT2));
                } else {
                    p8_ldap_send_bind_resp(c, msgid, 0x00, NULL, 0);
                }
            } else {
                p8_ldap_send_bind_resp(c, msgid, 0x00, NULL, 0);
            }
        }
        closesocket(c);
    }
    return 0;
}

/* ---- Stage 1: wmi_odbc parameter & boundary sweep ---- */
static void wmi_odbc_stage1(sf_config_t *cfg) {
    uint32_t step = 0;

    /* 1. WMI boundary probes */
    {
        IWbemLocator *loc = NULL;
        sf_set_ctx(cfg, "wmi_odbc", 0, ++step, "wmi_connect");
        sf_gle_arm();
        HRESULT hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
        DWORD gle = sf_gle_read();
        IWbemServices *svc = NULL;
        HRESULT hc = E_FAIL, hbad = E_FAIL;
        if (hr == S_OK && loc) {
            BSTR bbad = SysAllocString(L"ROOT\\NoSuchNs1440");
            hbad = IWbemLocator_ConnectServer(loc, bbad, NULL, NULL, NULL, 0, NULL, NULL, &svc);
            SysFreeString(bbad);
            if (svc) { IWbemServices_Release(svc); svc = NULL; }

            BSTR bns = SysAllocString(L"ROOT\\CIMV2");
            hc = IWbemLocator_ConnectServer(loc, bns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
            SysFreeString(bns);
        }
        sf_log_step(cfg, "wmi_odbc", 0, step, "wmi_connect", (int64_t)(uint32_t)hr, gle,
                    "bad=0x%lx,ok=0x%lx", (unsigned long)hbad, (unsigned long)hc);

        if (hc == S_OK && svc) {
            /* CreateClassEnum: invalid superclass + CIM_OperatingSystem */
            BSTR bsup_bad = SysAllocString(L"NoSuchSuperClassXYZ");
            IEnumWbemClassObject *en = NULL;
            sf_set_ctx(cfg, "wmi_odbc", 0, ++step, "wmi_cce_bounds");
            sf_gle_arm();
            HRESULT h1 = IWbemServices_CreateClassEnum(svc, bsup_bad, 0, NULL, &en);
            gle = sf_gle_read();
            SysFreeString(bsup_bad);
            if (en) { IEnumWbemClassObject_Release(en); en = NULL; }

            BSTR bsup_os = SysAllocString(L"CIM_OperatingSystem");
            HRESULT h2 = IWbemServices_CreateClassEnum(svc, bsup_os, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
            SysFreeString(bsup_os);
            int got_os = 0;
            if (h2 == S_OK && en) {
                IWbemClassObject *co = NULL; ULONG got = 0;
                if (IEnumWbemClassObject_Next(en, 2000, 1, &co, &got) == S_OK && got == 1 && co) {
                    got_os = 1;
                    IWbemClassObject_Release(co);
                }
                IEnumWbemClassObject_Release(en);
            }
            sf_log_step(cfg, "wmi_odbc", 0, step, "wmi_cce_bounds", (int64_t)(uint32_t)h1, gle,
                        "h2=0x%lx,os=%d", (unsigned long)h2, got_os);

            /* ExecNotificationQuery: lFlags=0, bad WQL, valid + Next(-2) + Next(WBEM_NO_WAIT) */
            BSTR wql = SysAllocString(L"WQL");
            BSTR nq  = SysAllocString(L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'");
            BSTR bq  = SysAllocString(L"NOT VALID WQL");
            en = NULL;
            sf_set_ctx(cfg, "wmi_odbc", 0, ++step, "wmi_enq_bounds");
            sf_gle_arm();
            HRESULT hf0 = IWbemServices_ExecNotificationQuery(svc, wql, nq, 0, NULL, &en);
            gle = sf_gle_read();
            if (en) { IEnumWbemClassObject_Release(en); en = NULL; }
            HRESULT hbq = IWbemServices_ExecNotificationQuery(svc, wql, bq, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
            if (en) { IEnumWbemClassObject_Release(en); en = NULL; }
            HRESULT hok = IWbemServices_ExecNotificationQuery(svc, wql, nq, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
            HRESULT hn_neg = E_FAIL, hn_now = E_FAIL;
            if (hok == S_OK && en) {
                IWbemClassObject *ev = NULL; ULONG got = 0;
                hn_neg = IEnumWbemClassObject_Next(en, -2, 1, &ev, &got);
                if (ev) { IWbemClassObject_Release(ev); ev = NULL; }
                hn_now = IEnumWbemClassObject_Next(en, WBEM_NO_WAIT, 1, &ev, &got);
                if (ev) { IWbemClassObject_Release(ev); ev = NULL; }
                IEnumWbemClassObject_Release(en);
            }
            BSTR qw = SysAllocString(L"SELECT * FROM Win32_Process WITHIN 1");
            en = NULL;
            HRESULT hqw = IWbemServices_ExecQuery(svc, wql, qw, 0, NULL, &en);
            if (en) IEnumWbemClassObject_Release(en);
            SysFreeString(qw); SysFreeString(bq); SysFreeString(nq); SysFreeString(wql);
            sf_log_step(cfg, "wmi_odbc", 0, step, "wmi_enq_bounds", (int64_t)(uint32_t)hf0, gle,
                        "bq=0x%lx,ok=0x%lx,neg=0x%lx,nw=0x%lx,qw=0x%lx",
                        (unsigned long)hbq, (unsigned long)hok, (unsigned long)hn_neg,
                        (unsigned long)hn_now, (unsigned long)hqw);

            /* Methods on Win32_Process class object: BeginMethodEnumeration / NextMethod / PutMethod */
            BSTR bcls = SysAllocString(L"Win32_Process");
            IWbemClassObject *cls = NULL;
            sf_set_ctx(cfg, "wmi_odbc", 0, ++step, "wmi_methods");
            sf_gle_arm();
            HRESULT hgo = IWbemServices_GetObject(svc, bcls, 0, NULL, &cls, NULL);
            gle = sf_gle_read();
            SysFreeString(bcls);
            HRESULT hbm = E_FAIL, hnm = E_FAIL, hpm = E_FAIL;
            if (hgo == S_OK && cls) {
                hbm = IWbemClassObject_BeginMethodEnumeration(cls, 0);
                BSTR mname = NULL;
                IWbemClassObject *minp = NULL, *mout = NULL;
                hnm = IWbemClassObject_NextMethod(cls, 0, &mname, &minp, &mout);
                if (mname) SysFreeString(mname);
                if (minp) IWbemClassObject_Release(minp);
                if (mout) IWbemClassObject_Release(mout);
                IWbemClassObject_EndMethodEnumeration(cls);
                hpm = IWbemClassObject_PutMethod(cls, L"P8DummyMethod", 0, NULL, NULL);
                IWbemClassObject_Release(cls);
            }
            sf_log_step(cfg, "wmi_odbc", 0, step, "wmi_methods", (int64_t)(uint32_t)hgo, gle,
                        "bm=0x%lx,nm=0x%lx,pm=0x%lx",
                        (unsigned long)hbm, (unsigned long)hnm, (unsigned long)hpm);

            IWbemServices_Release(svc);
        }
        if (loc) IWbemLocator_Release(loc);
    }

    /* 2. ODBC32: env/dbc/stmt bounds + 20+ statement/catalog forwarders on invalid/NULL handles + odbccp32 */
    if (g_api.SQLAllocHandle && g_api.SQLFreeHandle && g_api.SQLSetEnvAttr && g_api.SQLGetEnvAttr) {
        P8_SQLHANDLE env = NULL, dbc = NULL, bad = NULL;
        sf_set_ctx(cfg, "wmi_odbc", 0, ++step, "odbc_alloc_bounds");
        sf_gle_arm();
        P8_SQLRETURN r_bad = g_api.SQLAllocHandle(99, NULL, &bad);
        P8_SQLRETURN r_env = g_api.SQLAllocHandle(P8_SQL_HANDLE_ENV, NULL, &env);
        DWORD gle = sf_gle_read();
        P8_SQLRETURN r_dbc_early = env ? g_api.SQLAllocHandle(P8_SQL_HANDLE_DBC, env, &dbc) : P8_SQL_ERROR;
        if (dbc) { g_api.SQLFreeHandle(P8_SQL_HANDLE_DBC, dbc); dbc = NULL; }
        P8_SQLRETURN r_set = env ? g_api.SQLSetEnvAttr(env, 200 /* ODBC_VERSION */, (P8_SQLPOINTER)(uintptr_t)3, 0) : P8_SQL_ERROR;
        P8_SQLINTEGER ver_out = 0, len_out = 0;
        P8_SQLRETURN r_get = env ? g_api.SQLGetEnvAttr(env, 200, &ver_out, sizeof(ver_out), &len_out) : P8_SQL_ERROR;
        P8_SQLRETURN r_dbc = env ? g_api.SQLAllocHandle(P8_SQL_HANDLE_DBC, env, &dbc) : P8_SQL_ERROR;
        P8_SQLHANDLE stmt = NULL;
        P8_SQLRETURN r_stmt_unconn = dbc ? g_api.SQLAllocHandle(P8_SQL_HANDLE_STMT, dbc, &stmt) : P8_SQL_ERROR;
        if (stmt) g_api.SQLFreeHandle(P8_SQL_HANDLE_STMT, stmt);
        sf_log_step(cfg, "wmi_odbc", 0, step, "odbc_alloc_bounds", r_env, gle,
                    "bad=%d,ea=%d,set=%d,get=%d,v=%d,dbc=%d,su=%d",
                    r_bad, r_dbc_early, r_set, r_get, ver_out, r_dbc, r_stmt_unconn);

        /* Sweep all statement/catalog forwarders on NULL handle -> SQL_INVALID_HANDLE (-2) */
        sf_set_ctx(cfg, "wmi_odbc", 0, ++step, "odbc_stmt_fwd_null");
        int inv_cnt = 0, tot_cnt = 0;
        P8_SQLSMALLINT s16 = 0; P8_SQLULEN ulen = 0; P8_SQLUSMALLINT u16 = 0; P8_SQLLEN slen = 0; void *pv = NULL;
        if (g_api.SQLNumResultCols)    { tot_cnt++; if (g_api.SQLNumResultCols(NULL, &s16) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        if (g_api.SQLNumParams)        { tot_cnt++; if (g_api.SQLNumParams(NULL, &s16) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        if (g_api.SQLDescribeParam)    { tot_cnt++; if (g_api.SQLDescribeParam(NULL, 1, &s16, &ulen, &s16, &s16) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        if (g_api.SQLColAttributeW)    { tot_cnt++; if (g_api.SQLColAttributeW(NULL, 1, 1011, NULL, 0, &s16, &slen) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        if (g_api.SQLFetchScroll)      { tot_cnt++; if (g_api.SQLFetchScroll(NULL, 1, 0) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        if (g_api.SQLExtendedFetch)    { tot_cnt++; if (g_api.SQLExtendedFetch(NULL, 1, 0, &ulen, &u16) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        if (g_api.SQLMoreResults)      { tot_cnt++; if (g_api.SQLMoreResults(NULL) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        if (g_api.SQLParamData)        { tot_cnt++; if (g_api.SQLParamData(NULL, &pv) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        if (g_api.SQLPutData)          { tot_cnt++; if (g_api.SQLPutData(NULL, NULL, 0) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        if (g_api.SQLSetPos)           { tot_cnt++; if (g_api.SQLSetPos(NULL, 1, 0, 0) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        if (g_api.SQLBulkOperations)   { tot_cnt++; if (g_api.SQLBulkOperations(NULL, 4) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        if (g_api.SQLGetTypeInfoW)     { tot_cnt++; if (g_api.SQLGetTypeInfoW(NULL, 0) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        if (g_api.SQLTablesW)          { tot_cnt++; if (g_api.SQLTablesW(NULL, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        if (g_api.SQLColumnsW)         { tot_cnt++; if (g_api.SQLColumnsW(NULL, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        if (g_api.SQLPrimaryKeysW)     { tot_cnt++; if (g_api.SQLPrimaryKeysW(NULL, NULL, 0, NULL, 0, NULL, 0) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        if (g_api.SQLForeignKeysW)     { tot_cnt++; if (g_api.SQLForeignKeysW(NULL, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        if (g_api.SQLProceduresW)      { tot_cnt++; if (g_api.SQLProceduresW(NULL, NULL, 0, NULL, 0, NULL, 0) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        if (g_api.SQLStatisticsW)      { tot_cnt++; if (g_api.SQLStatisticsW(NULL, NULL, 0, NULL, 0, NULL, 0, 0, 0) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        if (g_api.SQLTablePrivilegesW) { tot_cnt++; if (g_api.SQLTablePrivilegesW(NULL, NULL, 0, NULL, 0, NULL, 0) == P8_SQL_INVALID_HANDLE) inv_cnt++; }
        sf_log_step(cfg, "wmi_odbc", 0, step, "odbc_stmt_fwd_null", (inv_cnt == tot_cnt) ? 0 : -1, 0, "n=%d", tot_cnt);

        if (dbc) g_api.SQLFreeHandle(P8_SQL_HANDLE_DBC, dbc);
        if (env) g_api.SQLFreeHandle(P8_SQL_HANDLE_ENV, env);
    }

    if (g_api.SQLGetAvailableDriversW && g_api.SQLGetAvailableDrivers) {
        WCHAR wbuf[64] = { 0 }; WORD wout = 0;
        char  abuf[64] = { 0 }; WORD aout = 0;
        sf_set_ctx(cfg, "wmi_odbc", 0, ++step, "odbccp_avail_drv");
        sf_gle_arm();
        BOOL bw = g_api.SQLGetAvailableDriversW(L"C:\\p8s6_no_such.inf", wbuf, 64, &wout);
        DWORD gle = sf_gle_read();
        BOOL ba = g_api.SQLGetAvailableDrivers("C:\\p8s6_no_such.inf", abuf, 64, &aout);
        WORD cm = 0;
        BOOL bcm = g_api.SQLGetConfigMode ? g_api.SQLGetConfigMode(&cm) : FALSE;
        sf_log_step(cfg, "wmi_odbc", 0, step, "odbccp_avail_drv", bw ? 1 : 0, gle,
                    "ba=%d,cm=%d", ba ? 1 : 0, bcm ? 1 : 0);
    }

    /* 3. wldap32: invalid / local SSPI bind probes (remember __cdecl!) */
    if (g_api.ldap_initA && g_api.ldap_bind_sA && g_api.ldap_unbind_s &&
        g_api.ldap_set_option && g_api.ldap_get_option) {
        sf_set_ctx(cfg, "wmi_odbc", 0, ++step, "wldap_bounds");
        void *ld = g_api.ldap_initA("127.0.0.1", 65433);
        int ver = 3, got_ver = 0;
        ULONG sopt = ld ? g_api.ldap_set_option(ld, 0x11 /* LDAP_OPT_PROTOCOL_VERSION */, &ver) : 0x59;
        ULONG gopt = ld ? g_api.ldap_get_option(ld, 0x11, &got_ver) : 0x59;
        volatile ULONG b_unk = 0, b_bad = 0;
        volatile DWORD seh = 0;
        if (ld) {
            SF_TRY {
                b_unk = g_api.ldap_bind_sA(ld, "cn=u", NULL, 0x9999);
                b_bad = g_api.ldap_bind_sA(ld, "cn=u", (char *)(uintptr_t)0x1234, 0x0486);
            } SF_CATCH(seh) { b_bad = 0xFFFFFFFFu; } SF_TRY_END;
            g_api.ldap_unbind_s(ld);
        }
        ULONG unb_null = g_api.ldap_unbind_s(NULL);
        sf_log_step(cfg, "wmi_odbc", 0, step, "wldap_bounds", (int64_t)sopt, 0,
                    "go=%lu,v=%d,unk=0x%lx,bad=0x%lx,un=0x%lx,seh=0x%lx",
                    (unsigned long)gopt, got_ver, (unsigned long)b_unk,
                    (unsigned long)b_bad, (unsigned long)unb_null, (unsigned long)seh);
    }
}

/* ---- Stage 2: wmi_odbc 16 seeds x 24 steps ---- */
static void wmi_odbc_stage2_seed(sf_config_t *cfg, uint64_t seed, uint16_t ldap_port) {
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0xC33EE003ULL);

    /* Open one WMI connection + one ODBC env per seed for stateful lifecycle walks */
    IWbemLocator *loc = NULL;
    IWbemServices *svc = NULL;
    if (CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc) == S_OK && loc) {
        BSTR bns = SysAllocString(L"ROOT\\CIMV2");
        IWbemLocator_ConnectServer(loc, bns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
        SysFreeString(bns);
    }

    P8_SQLHANDLE env = NULL, dbc = NULL;
    if (g_api.SQLAllocHandle && g_api.SQLSetEnvAttr &&
        g_api.SQLAllocHandle(P8_SQL_HANDLE_ENV, NULL, &env) == P8_SQL_SUCCESS && env) {
        g_api.SQLSetEnvAttr(env, 200, (P8_SQLPOINTER)(uintptr_t)3, 0);
        g_api.SQLAllocHandle(P8_SQL_HANDLE_DBC, env, &dbc);
    }

    for (uint32_t step = 1; step <= cfg->steps; step++) {
        /* Hoist ALL RNG draws */
        uint32_t op  = sf_rng_u32(&rng) % 6u;
        uint32_t sub = sf_rng_u32(&rng);
        uint32_t arg = sf_rng_u32(&rng);

        if (op == 0) {
            /* WMI CreateClassEnum (sync or async, bounded to seed <= 4 for Win11 DCOM budget) */
            sf_set_ctx(cfg, "wmi_odbc", seed, step, "wmi_class_enum");
            if (seed <= 4 && svc) {
                if ((sub & 1u) == 0) {
                    IEnumWbemClassObject *en = NULL;
                    HRESULT hr = IWbemServices_CreateClassEnum(svc, NULL, WBEM_FLAG_DEEP, NULL, &en);
                    int cnt = 0, has_proc = 0, has_os = 0, all_cls = 1;
                    if (hr == S_OK && en) {
                        while (cnt < 2048) {
                            IWbemClassObject *batch[64];
                            ULONG got = 0;
                            HRESULT nhr = IEnumWbemClassObject_Next(en, 2000, 64, batch, &got);
                            if (FAILED(nhr) || got == 0) break;
                            for (ULONG bi = 0; bi < got; bi++) {
                                IWbemClassObject *co = batch[bi];
                                if (!co) continue;
                                cnt++;
                                VARIANT g, c; VariantInit(&g); VariantInit(&c);
                                if (IWbemClassObject_Get(co, L"__GENUS", 0, &g, NULL, NULL) == S_OK &&
                                    (g.vt != VT_I4 || g.lVal != WBEM_GENUS_CLASS)) all_cls = 0;
                                if (IWbemClassObject_Get(co, L"__CLASS", 0, &c, NULL, NULL) == S_OK && c.vt == VT_BSTR && c.bstrVal) {
                                    if (_wcsicmp(c.bstrVal, L"Win32_Process") == 0) has_proc = 1;
                                    if (_wcsicmp(c.bstrVal, L"Win32_OperatingSystem") == 0) has_os = 1;
                                }
                                VariantClear(&g); VariantClear(&c);
                                IWbemClassObject_Release(co);
                            }
                            if (nhr == WBEM_S_FALSE) break;
                        }
                        IEnumWbemClassObject_Release(en);
                    }
                    sf_log_step(cfg, "wmi_odbc", seed, step, "wmi_class_enum", (int64_t)(uint32_t)hr, 0,
                                "m=0,ge10=%d,p=%d,o=%d,g=%d", cnt >= 10 ? 1 : 0, has_proc, has_os, all_cls);
                } else {
                    p8_wmi_sink_t *sink = p8_wmi_sink_new();
                    if (sink) {
                        HRESULT hr = IWbemServices_CreateClassEnumAsync(svc, NULL, WBEM_FLAG_DEEP, NULL, (IWbemObjectSink *)sink);
                        if (hr == S_OK && sink->ev) {
                            if (!p8_wait_ev_sta(sink->ev, 1500)) {
                                IWbemServices_CancelAsyncCall(svc, (IWbemObjectSink *)sink);
                                p8_wait_ev_sta(sink->ev, 300);
                            }
                        }
                        int comp = sink->complete;
                        HRESULT chr = sink->complete_hr;
                        int ge10 = (sink->indicated >= 10) ? 1 : 0;
                        int fproc = sink->found_proc;
                        sink->lpVtbl->Release((IWbemObjectSink *)sink);
                        sf_log_step(cfg, "wmi_odbc", seed, step, "wmi_class_enum", (int64_t)(uint32_t)hr, 0,
                                    "m=1,c=%d,chr=0x%lx,ge10=%d,p=%d",
                                    comp, (unsigned long)chr, ge10, fproc);
                    } else {
                        sf_log_step(cfg, "wmi_odbc", seed, step, "wmi_class_enum", 0, 0, "skip=1");
                    }
                }
            } else {
                sf_log_step(cfg, "wmi_odbc", seed, step, "wmi_class_enum", 0, 0, "skip=1");
            }
        } else if (op == 1) {
            /* WMI ExecNotificationQuery + Next(WBEM_NO_WAIT) + ExecQuery ISA */
            sf_set_ctx(cfg, "wmi_odbc", seed, step, "wmi_notif_isa");
            if (svc) {
                BSTR wql = SysAllocString(L"WQL");
                if ((sub & 1u) == 0) {
                    BSTR nq = SysAllocString(L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'");
                    IEnumWbemClassObject *en = NULL;
                    HRESULT hr = IWbemServices_ExecNotificationQuery(svc, wql, nq, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
                    HRESULT nhr = E_FAIL;
                    if (hr == S_OK && en) {
                        IWbemClassObject *ev = NULL; ULONG got = 0;
                        nhr = IEnumWbemClassObject_Next(en, WBEM_NO_WAIT, 1, &ev, &got);
                        if (ev) IWbemClassObject_Release(ev);
                        IEnumWbemClassObject_Release(en);
                    }
                    SysFreeString(nq);
                    sf_log_step(cfg, "wmi_odbc", seed, step, "wmi_notif_isa", (int64_t)(uint32_t)hr, 0,
                                "m=0,nhr=0x%lx", (unsigned long)nhr);
                } else {
                    BSTR q = SysAllocString(L"SELECT * FROM Win32_Process WHERE __CLASS ISA 'CIM_Process'");
                    IEnumWbemClassObject *en = NULL;
                    HRESULT hr = IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en);
                    int got1 = 0;
                    if (hr == S_OK && en) {
                        IWbemClassObject *co = NULL; ULONG got = 0;
                        if (IEnumWbemClassObject_Next(en, 2000, 1, &co, &got) == S_OK && got == 1 && co) {
                            got1 = 1;
                            IWbemClassObject_Release(co);
                        }
                        IEnumWbemClassObject_Release(en);
                    }
                    SysFreeString(q);
                    sf_log_step(cfg, "wmi_odbc", seed, step, "wmi_notif_isa", (int64_t)(uint32_t)hr, 0,
                                "m=1,got=%d", got1);
                }
                SysFreeString(wql);
            } else {
                sf_log_step(cfg, "wmi_odbc", seed, step, "wmi_notif_isa", 0, 0, "skip=1");
            }
        } else if (op == 2) {
            /* ODBC connect/attr/diag/disconnect lifecycle */
            sf_set_ctx(cfg, "wmi_odbc", seed, step, "odbc_dbc_ops");
            if (dbc && g_api.SQLSetConnectAttrW && g_api.SQLGetConnectAttrW && g_api.SQLConnectW && g_api.SQLGetDiagRecW) {
                P8_SQLRETURN r_set = g_api.SQLSetConnectAttrW(dbc, 103 /* LOGIN_TIMEOUT */, (P8_SQLPOINTER)(uintptr_t)(5 + (sub & 7u)), 0);
                P8_SQLINTEGER tv = 0, tl = 0;
                P8_SQLRETURN r_get = g_api.SQLGetConnectAttrW(dbc, 103, &tv, sizeof(tv), &tl);
                P8_SQLRETURN r_con = g_api.SQLConnectW(dbc, (WCHAR *)L"P8S6_NoSuchDsn", P8_SQL_NTS, NULL, 0, NULL, 0);
                WCHAR state[8] = { 0 }, msg[128] = { 0 };
                P8_SQLINTEGER native = 0;
                P8_SQLSMALLINT mlen = 0;
                P8_SQLRETURN r_dg = g_api.SQLGetDiagRecW(P8_SQL_HANDLE_DBC, dbc, 1, state, &native, msg, 128, &mlen);
                uint64_t sh = (r_dg == P8_SQL_SUCCESS || r_dg == P8_SQL_SUCCESS_WITH_INFO) ? sf_hash_bytes(state, 5 * sizeof(WCHAR)) : 0;
                P8_SQLRETURN r_dis = g_api.SQLDisconnect ? g_api.SQLDisconnect(dbc) : P8_SQL_ERROR;
                sf_log_step(cfg, "wmi_odbc", seed, step, "odbc_dbc_ops", r_con, 0,
                            "s=%d,g=%d,tv=%d,dg=%d,dis=%d,h=%016llx",
                            r_set, r_get, tv, r_dg, r_dis, (unsigned long long)sh);
            } else {
                sf_log_step(cfg, "wmi_odbc", seed, step, "odbc_dbc_ops", 0, 0, "skip=1");
            }
        } else if (op == 3) {
            /* ODBC SQLDriversW / SQLDataSourcesW (normalized: only return-class, never host names/counts!) */
            sf_set_ctx(cfg, "wmi_odbc", seed, step, "odbc_enum");
            if (env && g_api.SQLDriversW && g_api.SQLDataSourcesW) {
                WCHAR b1[128] = { 0 }, b2[128] = { 0 };
                P8_SQLSMALLINT l1 = 0, l2 = 0;
                P8_SQLRETURN rd = g_api.SQLDriversW(env, 2 /* SQL_FETCH_FIRST */, b1, 128, &l1, b2, 128, &l2);
                P8_SQLRETURN rs = g_api.SQLDataSourcesW(env, 2, b1, 128, &l1, b2, 128, &l2);
                int rd_ok = (rd == P8_SQL_SUCCESS || rd == P8_SQL_SUCCESS_WITH_INFO || rd == P8_SQL_NO_DATA) ? 1 : 0;
                int rs_ok = (rs == P8_SQL_SUCCESS || rs == P8_SQL_SUCCESS_WITH_INFO || rs == P8_SQL_NO_DATA) ? 1 : 0;
                sf_log_step(cfg, "wmi_odbc", seed, step, "odbc_enum", rd_ok, 0, "ds=%d", rs_ok);
            } else {
                sf_log_step(cfg, "wmi_odbc", seed, step, "odbc_enum", 0, 0, "skip=1");
            }
        } else if (op == 4) {
            /* wldap32 handle lifecycle + loopback SASL NTLM/NEGOTIATE bind + immediate unbind */
            sf_set_ctx(cfg, "wmi_odbc", seed, step, "wldap_lifecycle");
            if (g_api.ldap_initA && g_api.ldap_bind_sA && g_api.ldap_unbind_s && ldap_port) {
                void *ld = g_api.ldap_initA("127.0.0.1", ldap_port);
                ULONG brc = 0x59;
                if (ld) {
                    int ver = 3;
                    if (g_api.ldap_set_option) g_api.ldap_set_option(ld, 0x11, &ver);
                    struct {
                        unsigned char *User; ULONG UserLength;
                        unsigned char *Domain; ULONG DomainLength;
                        unsigned char *Password; ULONG PasswordLength;
                        ULONG Flags;
                    } ida = {
                        (unsigned char *)"alice", 5,
                        (unsigned char *)"WORKGROUP", 9,
                        (unsigned char *)"Secret123!", 10,
                        1 /* ANSI */
                    };
                    ULONG meth = (arg & 1u) ? 0x1086u /* NTLM */ : 0x0486u /* NEGOTIATE */;
                    brc = g_api.ldap_bind_sA(ld, NULL, (char *)&ida, meth);
                    g_api.ldap_unbind_s(ld);
                }
                sf_log_step(cfg, "wmi_odbc", seed, step, "wldap_lifecycle", (int64_t)brc, 0, "");
            } else {
                sf_log_step(cfg, "wmi_odbc", seed, step, "wldap_lifecycle", 0, 0, "skip=1");
            }
        } else {
            /* mpr WNetOpenEnumW / WNetCloseEnum + WNetGetPropertyTextW lifecycle */
            sf_set_ctx(cfg, "wmi_odbc", seed, step, "mpr_enum_prop");
            if (g_api.WNetOpenEnumW && g_api.WNetCloseEnum && g_api.WNetGetPropertyTextW) {
                HANDLE eh = NULL;
                sf_gle_arm();
                DWORD rc = g_api.WNetOpenEnumW(1 /* RESOURCE_CONNECTED */, 1 /* RESOURCETYPE_DISK */, 0, NULL, &eh);
                DWORD gle = sf_gle_read();
                DWORD crc = (rc == NO_ERROR && eh) ? g_api.WNetCloseEnum(eh) : 9999;
                WCHAR unc[] = L"\\\\srv\\share", btn[32] = { 0 };
                DWORD prc = g_api.WNetGetPropertyTextW((sub & 1u) ? 1u : 2u, 0, unc, btn, 32, 1);
                sf_log_step(cfg, "wmi_odbc", seed, step, "mpr_enum_prop", (int64_t)rc, gle,
                            "c=%lu,p=%lu,nz=%d", (unsigned long)crc, (unsigned long)prc, btn[0] ? 1 : 0);
            } else {
                sf_log_step(cfg, "wmi_odbc", seed, step, "mpr_enum_prop", 0, 0, "skip=1");
            }
        }
    }

    if (dbc && g_api.SQLFreeHandle) g_api.SQLFreeHandle(P8_SQL_HANDLE_DBC, dbc);
    if (env && g_api.SQLFreeHandle) g_api.SQLFreeHandle(P8_SQL_HANDLE_ENV, env);
    if (svc) IWbemServices_Release(svc);
    if (loc) IWbemLocator_Release(loc);
}

/* ---- Stage 3A: wmi_odbc mutated WQL + ODBC INI/DSN blobs ---- */
static const uint8_t kSeedWql[]     = "SELECT Name, ProcessId FROM Win32_Process WHERE __CLASS ISA 'CIM_Process'";
static const uint8_t kSeedOdbcDsn[] = "DSN=P8S6NoSuch;UID=sa;PWD=test;Driver={NoSuchDrv};";
static const uint8_t kSeedOdbcInf[] = "[ODBC Drivers]\r\nTestDrv=Installed\r\n[TestDrv]\r\nDriver=test.dll\r\n";

static void wmi_odbc_stage3a(sf_config_t *cfg) {
    WCHAR tdir[MAX_PATH];
    if (!sf_make_temp_dir(tdir, MAX_PATH, L"p8w3")) return;
    WCHAR inf_f[MAX_PATH];
    _snwprintf(inf_f, MAX_PATH, L"%ls\\drv.inf", tdir);

    IWbemLocator *loc = NULL;
    IWbemServices *svc = NULL;
    if (CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc) == S_OK && loc) {
        BSTR bns = SysAllocString(L"ROOT\\CIMV2");
        IWbemLocator_ConnectServer(loc, bns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
        SysFreeString(bns);
    }

    P8_SQLHANDLE env = NULL, dbc = NULL;
    if (g_api.SQLAllocHandle && g_api.SQLSetEnvAttr &&
        g_api.SQLAllocHandle(P8_SQL_HANDLE_ENV, NULL, &env) == P8_SQL_SUCCESS && env) {
        g_api.SQLSetEnvAttr(env, 200, (P8_SQLPOINTER)(uintptr_t)3, 0);
        g_api.SQLAllocHandle(P8_SQL_HANDLE_DBC, env, &dbc);
    }

    BSTR wql_lang = SysAllocString(L"WQL");

    for (uint32_t s = 0; s < cfg->num_seeds; s++) {
        uint64_t seed = cfg->seed_start + s;
        sf_rng_t rng;
        sf_rng_seed(&rng, seed ^ 0x3A030003ULL);

        for (uint32_t m = 0; m < 3; m++) {
            uint32_t step = 3000u + m * 3u;

            /* 1. Mutated WQL -> IWbemServices::ExecQuery */
            {
                uint8_t buf[160];
                memcpy(buf, kSeedWql, sizeof(kSeedWql) - 1);
                size_t len = sf_mutate_blob(&rng, buf, sizeof(kSeedWql) - 1, sizeof(buf));
                sf_set_ctx(cfg, "wmi_odbc", seed, step, "m_wql");
                if (svc) {
                    BSTR q = ascii_to_bstr(buf, len);
                    volatile HRESULT hr = E_FAIL;
                    volatile DWORD seh = 0;
                    SF_TRY {
                        IEnumWbemClassObject *en = NULL;
                        hr = IWbemServices_ExecQuery(svc, wql_lang, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
                        if (en) IEnumWbemClassObject_Release(en);
                    } SF_CATCH(seh) { hr = E_FAIL; } SF_TRY_END;
                    SysFreeString(q);
                    sf_log_step(cfg, "wmi_odbc", seed, step, "m_wql", SUCCEEDED(hr) ? 0 : 1, 0,
                                "seh=0x%lx", (unsigned long)seh);
                } else {
                    sf_log_step(cfg, "wmi_odbc", seed, step, "m_wql", 0, 0, "skip=1");
                }
            }

            /* 2. Mutated ODBC connection string -> SQLDriverConnectW (SQL_DRIVER_NOPROMPT = 0) */
            {
                uint8_t buf[160];
                memcpy(buf, kSeedOdbcDsn, sizeof(kSeedOdbcDsn) - 1);
                size_t len = sf_mutate_blob(&rng, buf, sizeof(kSeedOdbcDsn) - 1, sizeof(buf));
                sf_set_ctx(cfg, "wmi_odbc", seed, step + 1u, "m_odbc_conn");
                if (dbc && g_api.SQLDriverConnectW) {
                    BSTR cs = ascii_to_bstr(buf, len);
                    WCHAR outc[128] = { 0 };
                    P8_SQLSMALLINT outl = 0;
                    volatile P8_SQLRETURN rc = P8_SQL_ERROR;
                    volatile DWORD seh = 0;
                    SF_TRY {
                        rc = g_api.SQLDriverConnectW(dbc, NULL, cs, P8_SQL_NTS, outc, 128, &outl, 0 /* NOPROMPT */);
                    } SF_CATCH(seh) { rc = -99; } SF_TRY_END;
                    if (rc == P8_SQL_SUCCESS || rc == P8_SQL_SUCCESS_WITH_INFO) {
                        if (g_api.SQLDisconnect) g_api.SQLDisconnect(dbc);
                    }
                    SysFreeString(cs);
                    sf_log_step(cfg, "wmi_odbc", seed, step + 1u, "m_odbc_conn",
                                (rc == P8_SQL_SUCCESS || rc == P8_SQL_SUCCESS_WITH_INFO) ? 0 : 1, 0,
                                "seh=0x%lx", (unsigned long)seh);
                } else {
                    sf_log_step(cfg, "wmi_odbc", seed, step + 1u, "m_odbc_conn", 0, 0, "skip=1");
                }
            }

            /* 3. Mutated ODBC INF blob -> SQLGetAvailableDriversW */
            {
                uint8_t buf[160];
                memcpy(buf, kSeedOdbcInf, sizeof(kSeedOdbcInf) - 1);
                size_t len = sf_mutate_blob(&rng, buf, sizeof(kSeedOdbcInf) - 1, sizeof(buf));
                sf_set_ctx(cfg, "wmi_odbc", seed, step + 2u, "m_odbc_inf");
                if (g_api.SQLGetAvailableDriversW && write_file_bytes(inf_f, buf, len)) {
                    WCHAR obuf[64] = { 0 };
                    WORD oout = 0;
                    volatile BOOL ok = FALSE;
                    volatile DWORD seh = 0;
                    SF_TRY {
                        ok = g_api.SQLGetAvailableDriversW(inf_f, obuf, 64, &oout);
                    } SF_CATCH(seh) { ok = FALSE; } SF_TRY_END;
                    sf_log_step(cfg, "wmi_odbc", seed, step + 2u, "m_odbc_inf", ok ? 1 : 0, 0,
                                "seh=0x%lx", (unsigned long)seh);
                } else {
                    sf_log_step(cfg, "wmi_odbc", seed, step + 2u, "m_odbc_inf", 0, 0, "skip=1");
                }
            }
        }
    }

    SysFreeString(wql_lang);
    if (dbc && g_api.SQLFreeHandle) g_api.SQLFreeHandle(P8_SQL_HANDLE_DBC, dbc);
    if (env && g_api.SQLFreeHandle) g_api.SQLFreeHandle(P8_SQL_HANDLE_ENV, env);
    if (svc) IWbemServices_Release(svc);
    if (loc) IWbemLocator_Release(loc);
    sf_rm_tree(tdir);
}

/* ---- Stage 3B: wmi_odbc 150ms MT stress ---- */
typedef struct {
    DWORD start_ms;
    int   tid_idx;
} p8_wo_mt_t;

static DWORD WINAPI p8_wo_mt_worker(void *arg) {
    p8_wo_mt_t *c = (p8_wo_mt_t *)arg;
    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IWbemLocator *loc = NULL;
    IWbemServices *svc = NULL;
    if (CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc) == S_OK && loc) {
        BSTR bns = SysAllocString(L"ROOT\\CIMV2");
        IWbemLocator_ConnectServer(loc, bns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
        SysFreeString(bns);
    }
    BSTR wql = SysAllocString(L"WQL");
    BSTR nq  = SysAllocString(L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'");
    uint32_t iter = 0;
    while ((DWORD)(GetTickCount() - c->start_ms) < 150u) {
        iter++;
        if (svc) {
            IEnumWbemClassObject *en = NULL;
            if (IWbemServices_ExecNotificationQuery(svc, wql, nq, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en) == S_OK && en) {
                IWbemClassObject *ev = NULL; ULONG got = 0;
                IEnumWbemClassObject_Next(en, WBEM_NO_WAIT, 1, &ev, &got);
                if (ev) IWbemClassObject_Release(ev);
                IEnumWbemClassObject_Release(en);
            }
        }
        if (g_api.SQLAllocHandle && g_api.SQLSetEnvAttr && g_api.SQLFreeHandle) {
            P8_SQLHANDLE e = NULL, d = NULL;
            if (g_api.SQLAllocHandle(P8_SQL_HANDLE_ENV, NULL, &e) == P8_SQL_SUCCESS && e) {
                g_api.SQLSetEnvAttr(e, 200, (P8_SQLPOINTER)(uintptr_t)3, 0);
                if (g_api.SQLAllocHandle(P8_SQL_HANDLE_DBC, e, &d) == P8_SQL_SUCCESS && d)
                    g_api.SQLFreeHandle(P8_SQL_HANDLE_DBC, d);
                g_api.SQLFreeHandle(P8_SQL_HANDLE_ENV, e);
            }
        }
        if (g_api.ldap_initA && g_api.ldap_unbind_s && (iter & 1u)) {
            void *ld = g_api.ldap_initA("127.0.0.1", 65433);
            if (ld) g_api.ldap_unbind_s(ld);
        }
    }
    SysFreeString(nq);
    SysFreeString(wql);
    if (svc) IWbemServices_Release(svc);
    if (loc) IWbemLocator_Release(loc);
    if (SUCCEEDED(co)) CoUninitialize();
    return 0;
}

static void wmi_odbc_stage3b(sf_config_t *cfg) {
    sf_set_ctx(cfg, "wmi_odbc", 0, 9999, "mt_stress");
    p8_wo_mt_t ctx[3];
    HANDLE th[3] = { NULL, NULL, NULL };
    DWORD start = GetTickCount();
    for (int i = 0; i < 3; i++) {
        ctx[i].start_ms = start;
        ctx[i].tid_idx = i;
        th[i] = CreateThread(NULL, 0, p8_wo_mt_worker, &ctx[i], 0, NULL);
    }
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "wmi_odbc", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* =========================================================================
 * Main Entry
 * ========================================================================= */

int main(int argc, char **argv) {
    sf_config_t cfg;
    int pr = sf_parse_args(&cfg, argc, argv);
    if (pr != 0) return pr > 0 ? 0 : 2;

    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }

    init_apis();
    HRESULT co_hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HANDLE wd_th = sf_watchdog_start(&cfg);

    if (sf_pool_enabled(&cfg, "http_net")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) http_net_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            p8_hn_env_t henv;
            if (hn_env_init(&henv)) {
                for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                    cfg.total_seeds++;
                    http_net_stage2_seed(&cfg, cfg.seed_start + i, &henv);
                }
                hn_env_fini(&henv);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            http_net_stage3a(&cfg);
            http_net_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "web_xml")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) web_xml_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2) || sf_stage_enabled(&cfg, SF_STAGE_3)) {
            p8_web_env_t wenv;
            web_env_init(&wenv);
            if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
                for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                    cfg.total_seeds++;
                    web_xml_stage2_seed(&cfg, cfg.seed_start + i, &wenv);
                }
            }
            if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
                web_xml_stage3a(&cfg);
                web_xml_stage3b(&cfg, &wenv);
            }
            web_env_fini(&wenv);
        }
    }

    if (sf_pool_enabled(&cfg, "wmi_odbc")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) wmi_odbc_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            p8_ldap_srv_t lsrv;
            memset(&lsrv, 0, sizeof(lsrv));
            lsrv.ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            HANDLE lth = NULL;
            if (lsrv.ls != INVALID_SOCKET) {
                struct sockaddr_in sa;
                memset(&sa, 0, sizeof(sa));
                sa.sin_family = AF_INET;
                sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                int sl = (int)sizeof(sa);
                if (bind(lsrv.ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
                    listen(lsrv.ls, 8) == 0 &&
                    getsockname(lsrv.ls, (struct sockaddr *)&sa, &sl) == 0) {
                    lsrv.port = ntohs(sa.sin_port);
                    lth = CreateThread(NULL, 0, p8_ldap_srv_thread, &lsrv, 0, NULL);
                } else {
                    closesocket(lsrv.ls);
                    lsrv.ls = INVALID_SOCKET;
                }
            }
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                wmi_odbc_stage2_seed(&cfg, cfg.seed_start + i, lsrv.port);
            }
            InterlockedExchange(&lsrv.stop, 1);
            if (lsrv.ls != INVALID_SOCKET) closesocket(lsrv.ls);
            if (lth) { WaitForSingleObject(lth, INFINITE); CloseHandle(lth); }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            wmi_odbc_stage3a(&cfg);
            wmi_odbc_stage3b(&cfg);
        }
    }

    sf_watchdog_stop(wd_th);
    sf_veh_end();
    if (SUCCEEDED(co_hr)) CoUninitialize();
    WSACleanup();

    if (cfg.failures == 0) {
        if (!cfg.diff_log) {
            printf("TEST_P8S6_FUZZ_WEB_NET_ENT_1440 OK (seeds=%llu steps=%llu)\n",
                   (unsigned long long)cfg.total_seeds, (unsigned long long)cfg.total_steps);
        }
        return 0;
    }
    fprintf(stderr, "TEST_P8S6_FUZZ_WEB_NET_ENT_1440 FAILED (failures=%u steps=%llu)\n",
            (unsigned)cfg.failures, (unsigned long long)cfg.total_steps);
    return 1;
}
