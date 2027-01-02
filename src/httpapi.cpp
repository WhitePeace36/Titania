/*
 * httpapi.dll: Windows HTTP Server API (v1 & v2) and its service configuration store.
 *
 * - Service configuration store (HttpQuery/Set/DeleteServiceConfiguration): URL reservations
 *   (HttpServiceConfigUrlAclInfo) are persisted under
 *   HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters\UrlAclInfo, as on Windows.
 * - HTTP Server API v1 (HttpCreateHttpHandle, HttpAddUrl, HttpRemoveUrl) & v2 (server sessions,
 *   URL groups, request queues, properties, shutdown/cancel) backed by an in-process non-blocking
 *   HTTP/1.1 TCP server engine (Linux sockets + poll + eventfd + Titania OVERLAPPED/IOCP).
 *
 * Threading & lock discipline:
 *   - One global mutex (g_mu) protects server state (sessions, URL groups, queues, listeners,
 *     connections, pending ops).
 *   - g_mu is NEVER held across blocking I/O (poll, pread) or tt_overlapped_complete (whose IOCP
 *     sink callbacks or waiters could re-enter).
 *   - The background I/O pthread has no TEB and never calls TEB-touching or Windows APIs.
 *   - Listening/connection fds are closed synchronously by the I/O thread (g_fds_to_close +
 *     g_io_cv) so there is never an fd-reuse race with poll() while HttpRemoveUrl still releases
 *     ports before returning.
 */
#include "titania.h"
#include "util/nested_suspend.h"
#include "util/fd_io.h"
#include "util/guest_copy.h"
#include "util/handle_rights.h"
#include "util/io_threads.h"
#include "util/keep_errno.h"
#include "util/named_object.h"
#include "util/nosuspend.h"
#include "util/peek_len.h"
#include "util/plain_lock.h"
#include "util/vm_probe.h"
#include "util/reg_list.h"
#include "util/retire_drain.h"
#include "util/retire_obj.h"
#include "util/sa_copy.h"
#include "util/sd_tail.h"
#include "util/tls_certs.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
extern "C" bool tt_ws2_tcp_ep_in_use(int family, uint32_t addr4, const uint8_t addr6[16], uint16_t port_host);
void *tt_tls_get_x509_store(unsigned *out_gen);                                                          /* src/crypt32.cpp */
extern bool tt_sa_build_sd_for_type(int obj_type, int custom_kind, const void *sa, std::vector<BYTE> *out); /* src/security_objects.cpp */
extern DWORD tt_object_access_check(tt_object *o, DWORD desired, bool thread_only, DWORD *granted_out);     /* src/security_objects.cpp */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <new>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

namespace cr {
EVP_PKEY *capi_prov_key(ULONG_PTR hprov, DWORD keyspec, bool *exportable = nullptr);
EVP_PKEY *ncrypt_key_pkey(ULONG_PTR h);
}

#ifndef NO_ERROR
#define NO_ERROR 0u
#endif

namespace {

/* ================================================================== Win32 / NTSTATUS constants */

constexpr ULONG ERR_FILE_NOT_FOUND      = 2;
constexpr ULONG ERR_PATH_NOT_FOUND      = 3;
constexpr ULONG ERR_ACCESS_DENIED       = 5;
constexpr ULONG ERR_INVALID_HANDLE      = 6;
constexpr ULONG ERR_NOT_ENOUGH_MEMORY   = 8;
constexpr ULONG ERR_OUTOFMEMORY         = 14;
constexpr ULONG ERR_SHARING_VIOLATION   = 32;
constexpr ULONG ERR_HANDLE_EOF          = 38;
constexpr ULONG ERR_NOT_SUPPORTED       = 50;
constexpr ULONG ERR_NETNAME_DELETED     = 64;
constexpr ULONG ERR_INVALID_PARAMETER   = 87;
constexpr ULONG ERR_INSUFFICIENT_BUFFER = 122;
constexpr ULONG ERR_ALREADY_EXISTS      = 183;
constexpr ULONG ERR_MORE_DATA           = 234;
constexpr ULONG ERR_NO_MORE_ITEMS       = 259;
constexpr ULONG ERR_OPERATION_ABORTED   = 995;
constexpr ULONG ERR_IO_PENDING          = 997;
constexpr ULONG ERR_NOACCESS            = 998;
constexpr ULONG ERR_DLL_INIT_FAILED     = 1114;
constexpr ULONG ERR_CONNECTION_INVALID  = 1229;
constexpr ULONG ERR_INVALID_DLL         = 1154;
constexpr ULONG ERR_REVISION_MISMATCH   = 1306;
constexpr ULONG ERR_INVALID_ID_AUTHORITY = 1343;

constexpr DWORD ST_PENDING                  = 0x00000103u;
constexpr DWORD ST_BUFFER_OVERFLOW          = 0x80000005u;
constexpr DWORD ST_ACCESS_VIOLATION         = 0xC0000005u;
constexpr DWORD ST_END_OF_FILE              = 0xC0000011u;
constexpr DWORD ST_CANCELLED                = 0xC0000120u;
constexpr DWORD ST_CONNECTION_DISCONNECTED  = 0xC000020Cu;
constexpr DWORD ST_CONNECTION_INVALID       = 0xC000023Au;

constexpr int TT_HTTP_QUEUE_KIND = 0x48545450;   /* "HTTP" */

/* Streaming body backpressure high-water mark & file streaming chunk size (not transfer caps) */
constexpr size_t BODY_FLOW_HIGH_WATER = 256 * 1024;
constexpr size_t FILE_STREAM_CHUNK    = 64 * 1024;

/* HTTP API flags & enums */
constexpr ULONG HTTP_INIT_SERVER = 0x00000001u;
constexpr ULONG HTTP_INIT_CONFIG = 0x00000002u;

constexpr ULONG HTTP_CREATE_RQ_OPEN_EXISTING = 0x00000001u;
constexpr ULONG HTTP_CREATE_RQ_CONTROLLER    = 0x00000002u;

constexpr ULONG HTTP_RECV_REQ_COPY_BODY  = 0x00000001u;
constexpr ULONG HTTP_RECV_REQ_FLUSH_BODY = 0x00000002u;

constexpr ULONG HTTP_RECV_BODY_FILL_BUFFER = 0x00000001u;

constexpr ULONG HTTP_REQ_FLAG_MORE_ENTITY_BODY_EXISTS = 0x00000001u;

constexpr ULONG HTTP_SEND_FLAG_DISCONNECT     = 0x00000001u;
constexpr ULONG HTTP_SEND_FLAG_MORE_DATA      = 0x00000002u;
constexpr ULONG HTTP_SEND_FLAG_BUFFER_DATA    = 0x00000004u;
constexpr ULONG HTTP_SEND_FLAG_ENABLE_NAGLING = 0x00000008u;
constexpr ULONG HTTP_SEND_FLAG_PROCESS_RANGES = 0x00000020u;
constexpr ULONG HTTP_SEND_FLAG_OPAQUE         = 0x00000040u;

constexpr ULONG HTTP_URL_REMOVE_ALL = 0x00000001u;

constexpr uint64_t HTTP_NULL_ID_ = 0;
constexpr uint64_t HTTP_BYTE_RANGE_TO_EOF_ = ~0ULL;

constexpr uint16_t WIN_AF_INET  = 2;
constexpr uint16_t WIN_AF_INET6 = 23;

enum : uint32_t {
    VerbUnparsed = 0, VerbUnknown, VerbInvalid,
    VerbOPTIONS, VerbGET, VerbHEAD, VerbPOST, VerbPUT, VerbDELETE, VerbTRACE,
    VerbCONNECT, VerbTRACK, VerbMOVE, VerbCOPY, VerbPROPFIND, VerbPROPPATCH,
    VerbMKCOL, VerbLOCK, VerbUNLOCK, VerbSEARCH, VerbMaximum
};

enum : uint32_t {
    HdrCacheControl = 0, HdrConnection = 1, HdrDate = 2, HdrKeepAlive = 3,
    HdrPragma = 4, HdrTrailer = 5, HdrTransferEncoding = 6, HdrUpgrade = 7,
    HdrVia = 8, HdrWarning = 9, HdrAllow = 10, HdrContentLength = 11,
    HdrContentType = 12, HdrContentEncoding = 13, HdrContentLanguage = 14,
    HdrContentLocation = 15, HdrContentMd5 = 16, HdrContentRange = 17,
    HdrExpires = 18, HdrLastModified = 19,
    HdrAccept = 20, HdrAcceptCharset = 21, HdrAcceptEncoding = 22,
    HdrAcceptLanguage = 23, HdrAuthorization = 24, HdrCookie = 25,
    HdrExpect = 26, HdrFrom = 27, HdrHost = 28, HdrIfMatch = 29,
    HdrIfModifiedSince = 30, HdrIfNoneMatch = 31, HdrIfRange = 32,
    HdrIfUnmodifiedSince = 33, HdrMaxForwards = 34, HdrProxyAuthorization = 35,
    HdrReferer = 36, HdrRange = 37, HdrTe = 38, HdrTranslate = 39,
    HdrUserAgent = 40, HdrRequestMaximum = 41,
    HdrResponseMaximum = 30
};

enum : uint32_t {
    ChunkFromMemory = 0,
    ChunkFromFileHandle = 1,
    ChunkFromFragmentCache = 2,
    ChunkFromFragmentCacheEx = 3
};

enum : uint32_t {
    PropAuthentication = 0,
    PropLogging = 1,
    PropQos = 2,
    PropTimeouts = 3,
    PropQueueLength = 4,
    PropState = 5,
    Prop503Verbosity = 6,
    PropBinding = 7,
    PropExtendedAuthentication = 8,
    PropListenEndpoint = 9,
    PropChannelBind = 10,
    PropProtectionLevel = 11
};

/* ================================================================== Windows ABI structs */

struct OVERLAPPED_ {
    ULONG_PTR Internal, InternalHigh;
    union { struct { DWORD Offset, OffsetHigh; }; void *Pointer; };
    HANDLE hEvent;
};

struct HTTPAPI_VERSION_ { USHORT major, minor; };
struct HTTP_VERSION_ { USHORT MajorVersion, MinorVersion; };

struct HTTP_COOKED_URL_ {
    USHORT FullUrlLength;
    USHORT HostLength;
    USHORT AbsPathLength;
    USHORT QueryStringLength;
    const WCHAR *pFullUrl;
    const WCHAR *pHost;
    const WCHAR *pAbsPath;
    const WCHAR *pQueryString;
};

struct HTTP_TRANSPORT_ADDRESS_ {
    void *pRemoteAddress;
    void *pLocalAddress;
};

struct HTTP_UNKNOWN_HEADER_ {
    USHORT NameLength;
    USHORT RawValueLength;
    const char *pName;
    const char *pRawValue;
};

struct HTTP_KNOWN_HEADER_ {
    USHORT RawValueLength;
    const char *pRawValue;
};

struct HTTP_REQUEST_HEADERS_ {
    USHORT UnknownHeaderCount;
    HTTP_UNKNOWN_HEADER_ *pUnknownHeaders;
    USHORT TrailerCount;
    HTTP_UNKNOWN_HEADER_ *pTrailers;
    HTTP_KNOWN_HEADER_ KnownHeaders[HdrRequestMaximum];
};

struct HTTP_RESPONSE_HEADERS_ {
    USHORT UnknownHeaderCount;
    HTTP_UNKNOWN_HEADER_ *pUnknownHeaders;
    USHORT TrailerCount;
    HTTP_UNKNOWN_HEADER_ *pTrailers;
    HTTP_KNOWN_HEADER_ KnownHeaders[HdrResponseMaximum];
};

struct HTTP_BYTE_RANGE_ {
    alignas(8) uint64_t StartingOffset;
    alignas(8) uint64_t Length;
};

struct HTTP_DATA_CHUNK_ {
    uint32_t DataChunkType;
    union {
        struct {
            void *pBuffer;
            ULONG BufferLength;
        } FromMemory;
        struct {
            HTTP_BYTE_RANGE_ ByteRange;
            HANDLE FileHandle;
        } FromFileHandle;
        struct {
            USHORT FragmentNameLength;
            const WCHAR *pFragmentName;
        } FromFragmentCache;
        struct {
            HTTP_BYTE_RANGE_ ByteRange;
            const WCHAR *pFragmentName;
        } FromFragmentCacheEx;
    };
};

struct HTTP_REQUEST_V1_ {
    ULONG Flags;
    alignas(8) uint64_t ConnectionId;
    alignas(8) uint64_t RequestId;
    alignas(8) uint64_t UrlContext;
    HTTP_VERSION_ Version;
    uint32_t Verb;
    USHORT UnknownVerbLength;
    USHORT RawUrlLength;
    const char *pUnknownVerb;
    const char *pRawUrl;
    HTTP_COOKED_URL_ CookedUrl;
    HTTP_TRANSPORT_ADDRESS_ Address;
    HTTP_REQUEST_HEADERS_ Headers;
    alignas(8) uint64_t BytesReceived;
    USHORT EntityChunkCount;
    HTTP_DATA_CHUNK_ *pEntityChunks;
    alignas(8) uint64_t RawConnectionId;
    void *pSslInfo;
};

struct HTTP_REQUEST_V2_ {
    HTTP_REQUEST_V1_ v1;
    USHORT RequestInfoCount;
    void *pRequestInfo;
};

struct HTTP_RESPONSE_V1_ {
    ULONG Flags;
    HTTP_VERSION_ Version;
    USHORT StatusCode;
    USHORT ReasonLength;
    const char *pReason;
    HTTP_RESPONSE_HEADERS_ Headers;
    USHORT EntityChunkCount;
    HTTP_DATA_CHUNK_ *pEntityChunks;
};

struct HTTP_RESPONSE_V2_ {
    HTTP_RESPONSE_V1_ v1;
    USHORT ResponseInfoCount;
    void *pResponseInfo;
};

struct HTTP_BINDING_INFO_ {
    ULONG Flags;
    HANDLE RequestQueueHandle;
};

struct HTTP_CACHE_POLICY_ {
    ULONG Policy;
    ULONG SecondsToLive;
};

struct HTTP_STATE_INFO_ {
    ULONG Flags;
    ULONG State;
};

struct HTTP_TIMEOUT_LIMIT_INFO_ {
    ULONG Flags;
    USHORT EntityBody;
    USHORT DrainEntityBody;
    USHORT RequestQueue;
    USHORT IdleConnection;
    USHORT HeaderWait;
    ULONG MinSendRate;
};

struct HTTP_QOS_SETTING_INFO_ {
    ULONG QosType;
    void *QosSetting;
};

struct WIN_SOCKADDR_IN_ {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t sin_zero[8];
};

struct WIN_SOCKADDR_IN6_ {
    uint16_t sin6_family;
    uint16_t sin6_port;
    uint32_t sin6_flowinfo;
    uint8_t sin6_addr[16];
    uint32_t sin6_scope_id;
};

/* Pinned against x86_64-w64-mingw32-gcc and i686-w64-mingw32-gcc <http.h> */
static_assert(sizeof(HTTPAPI_VERSION_) == 4);
static_assert(sizeof(HTTP_VERSION_) == 4);
static_assert(sizeof(HTTP_COOKED_URL_) == (TT_64 ? 40 : 24));
static_assert(offsetof(HTTP_COOKED_URL_, pFullUrl) == 8);
static_assert(sizeof(HTTP_TRANSPORT_ADDRESS_) == (TT_64 ? 16 : 8));
static_assert(offsetof(HTTP_TRANSPORT_ADDRESS_, pLocalAddress) == (TT_64 ? 8 : 4));
static_assert(sizeof(HTTP_UNKNOWN_HEADER_) == (TT_64 ? 24 : 12));
static_assert(offsetof(HTTP_UNKNOWN_HEADER_, pName) == (TT_64 ? 8 : 4));
static_assert(sizeof(HTTP_KNOWN_HEADER_) == (TT_64 ? 16 : 8));
static_assert(offsetof(HTTP_KNOWN_HEADER_, pRawValue) == (TT_64 ? 8 : 4));
static_assert(sizeof(HTTP_REQUEST_HEADERS_) == (TT_64 ? 688 : 344));
static_assert(offsetof(HTTP_REQUEST_HEADERS_, pUnknownHeaders) == (TT_64 ? 8 : 4));
static_assert(offsetof(HTTP_REQUEST_HEADERS_, TrailerCount) == (TT_64 ? 16 : 8));
static_assert(offsetof(HTTP_REQUEST_HEADERS_, pTrailers) == (TT_64 ? 24 : 12));
static_assert(offsetof(HTTP_REQUEST_HEADERS_, KnownHeaders) == (TT_64 ? 32 : 16));
static_assert(sizeof(HTTP_RESPONSE_HEADERS_) == (TT_64 ? 512 : 256));
static_assert(offsetof(HTTP_RESPONSE_HEADERS_, KnownHeaders) == (TT_64 ? 32 : 16));
static_assert(sizeof(HTTP_BYTE_RANGE_) == 16);
static_assert(offsetof(HTTP_BYTE_RANGE_, Length) == 8);
static_assert(sizeof(HTTP_DATA_CHUNK_) == 32);
static_assert(offsetof(HTTP_DATA_CHUNK_, FromMemory) == 8);
static_assert(offsetof(HTTP_DATA_CHUNK_, FromMemory) + offsetof(decltype(HTTP_DATA_CHUNK_::FromMemory), BufferLength) == (TT_64 ? 16 : 12));
static_assert(offsetof(HTTP_DATA_CHUNK_, FromFileHandle) == 8);
static_assert(offsetof(HTTP_DATA_CHUNK_, FromFileHandle) + offsetof(decltype(HTTP_DATA_CHUNK_::FromFileHandle), FileHandle) == 24);
static_assert(sizeof(HTTP_REQUEST_V1_) == (TT_64 ? 848 : 464));
static_assert(offsetof(HTTP_REQUEST_V1_, ConnectionId) == 8);
static_assert(offsetof(HTTP_REQUEST_V1_, RequestId) == 16);
static_assert(offsetof(HTTP_REQUEST_V1_, UrlContext) == 24);
static_assert(offsetof(HTTP_REQUEST_V1_, Version) == 32);
static_assert(offsetof(HTTP_REQUEST_V1_, Verb) == 36);
static_assert(offsetof(HTTP_REQUEST_V1_, UnknownVerbLength) == 40);
static_assert(offsetof(HTTP_REQUEST_V1_, RawUrlLength) == 42);
static_assert(offsetof(HTTP_REQUEST_V1_, pUnknownVerb) == (TT_64 ? 48 : 44));
static_assert(offsetof(HTTP_REQUEST_V1_, pRawUrl) == (TT_64 ? 56 : 48));
static_assert(offsetof(HTTP_REQUEST_V1_, CookedUrl) == (TT_64 ? 64 : 52));
static_assert(offsetof(HTTP_REQUEST_V1_, Address) == (TT_64 ? 104 : 76));
static_assert(offsetof(HTTP_REQUEST_V1_, Headers) == (TT_64 ? 120 : 84));
static_assert(offsetof(HTTP_REQUEST_V1_, BytesReceived) == (TT_64 ? 808 : 432));
static_assert(offsetof(HTTP_REQUEST_V1_, EntityChunkCount) == (TT_64 ? 816 : 440));
static_assert(offsetof(HTTP_REQUEST_V1_, pEntityChunks) == (TT_64 ? 824 : 444));
static_assert(offsetof(HTTP_REQUEST_V1_, RawConnectionId) == (TT_64 ? 832 : 448));
static_assert(offsetof(HTTP_REQUEST_V1_, pSslInfo) == (TT_64 ? 840 : 456));
static_assert(sizeof(HTTP_REQUEST_V2_) == (TT_64 ? 864 : 472));
static_assert(offsetof(HTTP_REQUEST_V2_, RequestInfoCount) == (TT_64 ? 848 : 464));
static_assert(offsetof(HTTP_REQUEST_V2_, pRequestInfo) == (TT_64 ? 856 : 468));
static_assert(sizeof(HTTP_RESPONSE_V1_) == (TT_64 ? 552 : 280));
static_assert(offsetof(HTTP_RESPONSE_V1_, Version) == 4);
static_assert(offsetof(HTTP_RESPONSE_V1_, StatusCode) == 8);
static_assert(offsetof(HTTP_RESPONSE_V1_, ReasonLength) == 10);
static_assert(offsetof(HTTP_RESPONSE_V1_, pReason) == (TT_64 ? 16 : 12));
static_assert(offsetof(HTTP_RESPONSE_V1_, Headers) == (TT_64 ? 24 : 16));
static_assert(offsetof(HTTP_RESPONSE_V1_, EntityChunkCount) == (TT_64 ? 536 : 272));
static_assert(offsetof(HTTP_RESPONSE_V1_, pEntityChunks) == (TT_64 ? 544 : 276));
static_assert(sizeof(HTTP_RESPONSE_V2_) == (TT_64 ? 568 : 288));
static_assert(offsetof(HTTP_RESPONSE_V2_, ResponseInfoCount) == (TT_64 ? 552 : 280));
static_assert(offsetof(HTTP_RESPONSE_V2_, pResponseInfo) == (TT_64 ? 560 : 284));
static_assert(sizeof(HTTP_BINDING_INFO_) == (TT_64 ? 16 : 8));
static_assert(offsetof(HTTP_BINDING_INFO_, RequestQueueHandle) == (TT_64 ? 8 : 4));
static_assert(sizeof(HTTP_CACHE_POLICY_) == 8);
static_assert(offsetof(HTTP_CACHE_POLICY_, SecondsToLive) == 4);
static_assert(sizeof(HTTP_STATE_INFO_) == 8);
static_assert(sizeof(HTTP_TIMEOUT_LIMIT_INFO_) == 20);
static_assert(sizeof(HTTP_QOS_SETTING_INFO_) == (TT_64 ? 16 : 8));
static_assert(sizeof(WIN_SOCKADDR_IN_) == 16);
static_assert(sizeof(WIN_SOCKADDR_IN6_) == 28);

/* ================================================================== Service Configuration Store */

typedef void *HKEY;
typedef LONG (WINAPI *create_t)(HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY *, DWORD *);
typedef LONG (WINAPI *open_t)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *);
typedef LONG (WINAPI *close_t)(HKEY);
typedef LONG (WINAPI *setv_t)(HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *getv_t)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *delv_t)(HKEY, const WCHAR *);
typedef LONG (WINAPI *delk_t)(HKEY, const WCHAR *);
typedef LONG (WINAPI *enumv_t)(HKEY, DWORD, WCHAR *, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *enumk_t)(HKEY, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *);
#define HTTP_API(dll, name, ...) ({ static void *tt_cb_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
#define ADV_API(type, name) HTTP_API("advapi32", name, type)

const char16_t ACL_KEY[] = u"SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters\\UrlAclInfo";
const char16_t SSL_KEY[] = u"SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters\\SslBindingInfo";
constexpr DWORD HTTP_SSL_FLAG_NEGOTIATE_CLIENT_CERT_ = 0x00000002u;
#define HKLM ((HKEY)(ULONG_PTR)(LONG)0x80000002)
constexpr ULONG HttpServiceConfigIPListenList = 0;
constexpr ULONG HttpServiceConfigSSLCertInfo  = 1;
constexpr ULONG HttpServiceConfigUrlAclInfo   = 2;
constexpr DWORD KEY_QUERY_VALUE_ = 0x0001;
constexpr DWORD KEY_SET_VALUE_ = 0x0002;
constexpr DWORD KEY_READ_ = 0x20019;

struct URLACL_SET { WCHAR *url; WCHAR *sddl; };
struct URLACL_QUERY { int query; WCHAR *url; DWORD token; };
static_assert(sizeof(URLACL_SET) == 2 * sizeof(void *));
static_assert(sizeof(URLACL_QUERY) == (TT_64 ? 24 : 12));

struct IP_LISTEN_PARAM_ {
    USHORT AddrLength;
    const void *pAddress;
};
static_assert(sizeof(IP_LISTEN_PARAM_) == (TT_64 ? 16 : 8));

struct alignas(8) WIN_SOCKADDR_STORAGE_ {
    uint16_t ss_family;
    uint8_t  pad[126];
};
static_assert(sizeof(WIN_SOCKADDR_STORAGE_) == 128 && alignof(WIN_SOCKADDR_STORAGE_) == 8);

struct IP_LISTEN_QUERY_HDR_ {
    ULONG AddrCount;
    WIN_SOCKADDR_STORAGE_ AddrList[1];
};
static_assert(offsetof(IP_LISTEN_QUERY_HDR_, AddrList) == 8);

struct HTTP_GUID_ {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
};
static_assert(sizeof(HTTP_GUID_) == 16);

struct SSL_KEY_ { const void *pIpPort; };
struct SSL_PARAM_ {
    ULONG SslHashLength;
    void *pSslHash;
    HTTP_GUID_ AppId;
    WCHAR *pSslCertStoreName;
    DWORD DefaultCertCheckMode;
    DWORD DefaultRevocationFreshnessTime;
    DWORD DefaultRevocationUrlRetrievalTimeout;
    WCHAR *pDefaultSslCtlIdentifier;
    WCHAR *pDefaultSslCtlStoreName;
    DWORD DefaultFlags;
};
struct SSL_SET_ {
    SSL_KEY_ KeyDesc;
    SSL_PARAM_ ParamDesc;
};
struct SSL_QUERY_ {
    ULONG QueryDesc;
    SSL_KEY_ KeyDesc;
    DWORD dwToken;
};
static_assert(sizeof(SSL_PARAM_) == (TT_64 ? 80 : 52));
static_assert(sizeof(SSL_SET_) == (TT_64 ? 88 : 56));
static_assert(sizeof(SSL_QUERY_) == (TT_64 ? 24 : 12));

/* a URL prefix as http.sys compares it for UrlAclInfo: case-insensitive scheme and host, trailing slash */
bool valid_acl_prefix(const WCHAR *u)
{
    if (!u) return false;
    std::u16string s = (const char16_t *)u;
    for (auto &c : s) if (c >= u'A' && c <= u'Z') c += 32;
    size_t host = s.rfind(u"https://", 0) == 0 ? 8 : s.rfind(u"http://", 0) == 0 ? 7 : 0;
    return host && s.size() > host + 1 && s[host] != u'/' && s.back() == u'/';
}

LONG acl_key(bool create, DWORD access, HKEY *out)
{
    *out = nullptr;
    return create ? ADV_API(create_t, "RegCreateKeyExW")(HKLM, (const WCHAR *)ACL_KEY, 0, nullptr, 0, access, nullptr, out, nullptr)
                  : ADV_API(open_t, "RegOpenKeyExW")(HKLM, (const WCHAR *)ACL_KEY, 0, access, out);
}

bool acl_get(HKEY k, const WCHAR *url, std::vector<WCHAR> &sddl)
{
    for (int tries = 0; tries < 4; tries++) {
        DWORD type = 0, n = 0;
        if (ADV_API(getv_t, "RegQueryValueExW")(k, url, nullptr, &type, nullptr, &n) || type != 1 /* REG_SZ */) return false;
        size_t chars = (size_t)(n / 2) + 2;
        if (chars > (size_t)UINT32_MAX / 2) return false;
        sddl.assign(chars, 0);
        DWORD cb = (DWORD)((chars - 1) * 2);
        LONG e = ADV_API(getv_t, "RegQueryValueExW")(k, url, nullptr, &type, (BYTE *)sddl.data(), &cb);
        if (e == ERR_MORE_DATA) continue;
        if (e || type != 1) return false;
        sddl[cb / 2] = 0;
        return true;
    }
    return false;
}

ULONG pack_acl(const WCHAR *url, const WCHAR *sddl, void *out, ULONG outlen, ULONG *ret)
{
    size_t lu = tt_wcslen(url) + 1, ls = tt_wcslen(sddl) + 1;
    if (lu > (SIZE_MAX - sizeof(URLACL_SET)) / 2 || ls > (SIZE_MAX - sizeof(URLACL_SET)) / 2 - lu)
        return ERR_INVALID_PARAMETER;
    size_t total = sizeof(URLACL_SET) + (lu + ls) * 2;
    if (total > UINT32_MAX) return ERR_INVALID_PARAMETER;
    ULONG need = (ULONG)total;
    if (!out || outlen < need) {
        if (ret && !tt_poke_copy(ret, &need, sizeof need)) return ERR_NOACCESS;
        return ERR_INSUFFICIENT_BUFFER;
    }
    if (!tt_mem_writable(out, need)) return ERR_NOACCESS;
    if (ret && !tt_mem_writable(ret, sizeof *ret)) return ERR_NOACCESS;
    BYTE *base = (BYTE *)out;
    BYTE *p_url = base + sizeof(URLACL_SET);
    BYTE *p_sddl = p_url + lu * 2;
    URLACL_SET s = { (WCHAR *)p_url, (WCHAR *)p_sddl };
    if (!tt_poke_copy(p_url, url, lu * 2) ||
        !tt_poke_copy(p_sddl, sddl, ls * 2) ||
        !tt_poke_copy(base, &s, sizeof s))
        return ERR_NOACCESS;
    if (ret && !tt_poke_copy(ret, &need, sizeof need)) return ERR_NOACCESS;
    return NO_ERROR;
}

/* ================================================================== String / HTTP parsing helpers */

inline char ascii_lower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

std::string to_lower_ascii(const std::string &s)
{
    std::string out = s;
    for (char &c : out) c = ascii_lower(c);
    return out;
}

bool iequals(const char *a, size_t alen, const char *b, size_t blen)
{
    if (alen != blen) return false;
    for (size_t i = 0; i < alen; i++)
        if (ascii_lower(a[i]) != ascii_lower(b[i])) return false;
    return true;
}

bool iequals_lit(const char *a, size_t alen, const char *lit)
{
    return iequals(a, alen, lit, strlen(lit));
}

bool is_token_char(unsigned char c)
{
    if (c <= 0x20 || c >= 0x7F) return false;
    switch (c) {
    case '(': case ')': case '<': case '>': case '@': case ',': case ';': case ':':
    case '\\': case '"': case '/': case '[': case ']': case '?': case '=': case '{': case '}':
        return false;
    default:
        return true;
    }
}

ULONG read_guest_wstr_http(const WCHAR *w, std::u16string &out)
{
    out.clear();
    if (!w) return ERR_INVALID_PARAMETER;
    size_t len = 0, bytes = 0;
    if (!tt_peek_len(w, &len)) return ERR_NOACCESS;
    if (!tt::checked_mul(len, sizeof(WCHAR), &bytes) || !tt::try_str_reset_resize(out, len))
        return ERR_OUTOFMEMORY;
    if (len && !tt_peek_copy(out.data(), w, bytes)) {
        out.clear();
        return ERR_NOACCESS;
    }
    return NO_ERROR;
}

ULONG read_guest_wstr_u8_http(const WCHAR *w, std::string &out)
{
    out.clear();
    std::u16string wsnap;
    ULONG err = read_guest_wstr_http(w, wsnap);
    if (err != NO_ERROR) return err;
    if (wsnap.size() > (size_t)INT_MAX) return ERR_OUTOFMEMORY;
    if (wsnap.empty()) return NO_ERROR;
    char *u8 = tt_w2u((const WCHAR *)wsnap.c_str(), (int)wsnap.size());
    if (!u8) return ERR_OUTOFMEMORY;
    size_t ulen = strlen(u8);
    if (!tt::try_str_reset_resize(out, ulen)) { free(u8); return ERR_OUTOFMEMORY; }
    if (ulen) memcpy(out.data(), u8, ulen);
    free(u8);
    return NO_ERROR;
}

bool has_crlf_or_nul(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\r' || c == '\n' || c == '\0') return true;
    }
    return false;
}

uint32_t parse_verb(const char *s, size_t n)
{
    static const char *const verbs[] = {
        "OPTIONS", "GET", "HEAD", "POST", "PUT", "DELETE", "TRACE",
        "CONNECT", "TRACK", "MOVE", "COPY", "PROPFIND", "PROPPATCH",
        "MKCOL", "LOCK", "UNLOCK", "SEARCH"
    };
    for (uint32_t i = 0; i < sizeof(verbs) / sizeof(verbs[0]); i++) {
        if (strlen(verbs[i]) == n && memcmp(s, verbs[i], n) == 0)
            return VerbOPTIONS + i;
    }
    return VerbUnknown;
}

static const char *const REQ_HEADER_NAMES[HdrRequestMaximum] = {
    "Cache-Control", "Connection", "Date", "Keep-Alive", "Pragma",
    "Trailer", "Transfer-Encoding", "Upgrade", "Via", "Warning",
    "Allow", "Content-Length", "Content-Type", "Content-Encoding", "Content-Language",
    "Content-Location", "Content-MD5", "Content-Range", "Expires", "Last-Modified",
    "Accept", "Accept-Charset", "Accept-Encoding", "Accept-Language", "Authorization",
    "Cookie", "Expect", "From", "Host", "If-Match",
    "If-Modified-Since", "If-None-Match", "If-Range", "If-Unmodified-Since", "Max-Forwards",
    "Proxy-Authorization", "Referer", "Range", "TE", "Translate",
    "User-Agent"
};

static const char *const RESP_HEADER_NAMES[HdrResponseMaximum] = {
    "Cache-Control", "Connection", "Date", "Keep-Alive", "Pragma",
    "Trailer", "Transfer-Encoding", "Upgrade", "Via", "Warning",
    "Allow", "Content-Length", "Content-Type", "Content-Encoding", "Content-Language",
    "Content-Location", "Content-MD5", "Content-Range", "Expires", "Last-Modified",
    "Accept-Ranges", "Age", "ETag", "Location", "Proxy-Authenticate",
    "Retry-After", "Server", "Set-Cookie", "Vary", "WWW-Authenticate"
};

uint32_t parse_req_header_id(const char *name, size_t len)
{
    for (uint32_t i = 0; i < HdrRequestMaximum; i++)
        if (iequals_lit(name, len, REQ_HEADER_NAMES[i])) return i;
    return HdrRequestMaximum;
}

bool parse_u64_strict(const char *s, size_t n, uint64_t &out)
{
    if (!n) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
        unsigned d = (unsigned)(s[i] - '0');
        if (v > (UINT64_MAX - d) / 10) return false;
        v = v * 10 + d;
    }
    out = v;
    return true;
}

bool header_has_token_ci(const std::string &val, const char *tok)
{
    size_t tlen = strlen(tok);
    size_t i = 0, n = val.size();
    while (i < n) {
        while (i < n && (val[i] == ' ' || val[i] == '\t' || val[i] == ',')) i++;
        size_t start = i;
        while (i < n && val[i] != ',' && val[i] != ';' && val[i] != ' ' && val[i] != '\t') i++;
        if (iequals(val.data() + start, i - start, tok, tlen)) return true;
        while (i < n && val[i] != ',') i++;
    }
    return false;
}

size_t format_http_date_header_buf(char *buf, size_t cap)
{
    static const char days[7][4] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    static const char mons[12][4] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm;
    gmtime_r(&ts.tv_sec, &tm);
    int n = snprintf(buf, cap, "Date: %s, %02d %s %04d %02d:%02d:%02d GMT\r\n",
                     days[(unsigned)tm.tm_wday % 7], tm.tm_mday, mons[(unsigned)tm.tm_mon % 12],
                     tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec);
    if (n <= 0) { if (cap) buf[0] = '\0'; return 0; }
    return (size_t)n < cap ? (size_t)n : (cap ? cap - 1u : 0u);
}

/* ================================================================== URL prefix parsing & routing */

enum class HostKind { StrongWildcard, Exact, WeakWildcard };

struct BindEndpoint {
    int family = AF_INET;
    uint16_t port = 0;         /* host byte order */
    uint32_t addr4 = 0;        /* network byte order, for AF_INET */
    uint8_t addr6[16] = {};    /* network byte order, for AF_INET6 */

    bool operator==(const BindEndpoint &o) const {
        if (family != o.family || port != o.port) return false;
        return family == AF_INET ? addr4 == o.addr4 : memcmp(addr6, o.addr6, 16) == 0;
    }
};

struct ParsedUrl {
    bool https = false;
    HostKind host_kind = HostKind::Exact;
    std::string host_lower;    /* "+", "*", "localhost", "127.0.0.1", "[::1]", etc. */
    uint16_t port = 0;         /* host byte order */
    std::string path_lower;    /* canonical path starting & ending with '/', e.g. "/" or "/a/b/" */
    std::string canonical_key; /* scheme + "://" + host_lower + ":" + port + path_lower */
    BindEndpoint bind_ep;
};

/* Parse a Windows http.sys URL prefix: http://host:port/path/ */
ULONG parse_url_prefix(const WCHAR *url_w, ParsedUrl &out, bool allow_no_trailing_slash = false)
{
    if (!url_w) return ERR_INVALID_PARAMETER;
    std::string s;
    ULONG werr = read_guest_wstr_u8_http(url_w, s);
    if (werr != NO_ERROR) return werr;

    for (unsigned char c : s) {
        if (c <= 0x20 || c >= 0x7F || c == '?' || c == '#' || c == '\\')
            return ERR_INVALID_PARAMETER;
    }

    size_t pos = 0;
    if (s.size() >= 8 && iequals(s.data(), 8, "https://", 8)) {
        out.https = true;
        pos = 8;
    } else if (s.size() >= 7 && iequals(s.data(), 7, "http://", 7)) {
        out.https = false;
        pos = 7;
    } else {
        return ERR_INVALID_PARAMETER;
    }

    /* Host + mandatory :port + mandatory '/' */
    size_t host_start = pos;
    size_t colon = std::string::npos;
    bool is_ipv6_lit = false;
    if (pos < s.size() && s[pos] == '[') {
        size_t close_br = s.find(']', pos + 1);
        if (close_br == std::string::npos || close_br == pos + 1) return ERR_INVALID_PARAMETER;
        if (close_br + 1 >= s.size() || s[close_br + 1] != ':') return ERR_INVALID_PARAMETER;
        is_ipv6_lit = true;
        colon = close_br + 1;
    } else {
        size_t slash = s.find('/', pos);
        if (slash == std::string::npos) return ERR_INVALID_PARAMETER;
        colon = s.find(':', pos);
        if (colon == std::string::npos || colon >= slash) return ERR_INVALID_PARAMETER;
        /* Reject extra colons or brackets in non-IPv6 host */
        for (size_t i = pos; i < colon; i++) {
            char ch = s[i];
            if (ch == ':' || ch == '[' || ch == ']' || ch == '@') return ERR_INVALID_PARAMETER;
        }
    }

    size_t host_len = colon - host_start;
    if (!host_len) return ERR_INVALID_PARAMETER;

    size_t port_start = colon + 1;
    size_t slash = s.find('/', port_start);
    if (slash == std::string::npos || slash == port_start) return ERR_INVALID_PARAMETER;

    uint64_t port_val = 0;
    if (!parse_u64_strict(s.data() + port_start, slash - port_start, port_val) || port_val == 0 || port_val > 65535)
        return ERR_INVALID_PARAMETER;

    out.port = (uint16_t)port_val;
    out.host_lower = to_lower_ascii(s.substr(host_start, host_len));

    if (out.host_lower == "+") {
        out.host_kind = HostKind::StrongWildcard;
        out.bind_ep.family = AF_INET;
        out.bind_ep.port = out.port;
        out.bind_ep.addr4 = htonl(INADDR_ANY);
    } else if (out.host_lower == "*") {
        out.host_kind = HostKind::WeakWildcard;
        out.bind_ep.family = AF_INET;
        out.bind_ep.port = out.port;
        out.bind_ep.addr4 = htonl(INADDR_ANY);
    } else if (is_ipv6_lit) {
        out.host_kind = HostKind::Exact;
        std::string inner = out.host_lower.substr(1, out.host_lower.size() - 2);
        struct in6_addr a6;
        if (inet_pton(AF_INET6, inner.c_str(), &a6) != 1) return ERR_INVALID_PARAMETER;
        char canon6[INET6_ADDRSTRLEN];
        if (!inet_ntop(AF_INET6, &a6, canon6, sizeof canon6)) return ERR_INVALID_PARAMETER;
        out.host_lower = std::string("[") + canon6 + "]";
        out.bind_ep.family = AF_INET6;
        out.bind_ep.port = out.port;
        memcpy(out.bind_ep.addr6, &a6, 16);
    } else {
        out.host_kind = HostKind::Exact;
        struct in_addr a4;
        if (inet_pton(AF_INET, out.host_lower.c_str(), &a4) == 1) {
            char canon4[INET_ADDRSTRLEN];
            if (inet_ntop(AF_INET, &a4, canon4, sizeof canon4))
                out.host_lower = canon4;
            out.bind_ep.family = AF_INET;
            out.bind_ep.port = out.port;
            out.bind_ep.addr4 = a4.s_addr;
        } else {
            /* localhost or hostname: bind loopback locally (never external network / DNS) */
            out.bind_ep.family = AF_INET;
            out.bind_ep.port = out.port;
            out.bind_ep.addr4 = htonl(INADDR_LOOPBACK);
        }
    }

    /* Windows http.sys URL prefixes MUST start with '/', reject '//', '/./', '/../';
     * HttpAddUrl/HttpRemoveUrl (v1) also accept non-empty relative paths without a trailing '/'. */
    std::string rel = to_lower_ascii(s.substr(slash));
    if (rel.empty() || rel.front() != '/') return ERR_INVALID_PARAMETER;
    if (rel.back() != '/') {
        if (!allow_no_trailing_slash) return ERR_INVALID_PARAMETER;
        rel.push_back('/');
    }
    if (rel.size() > 1) {
        size_t seg_start = 1;
        while (seg_start < rel.size()) {
            size_t next_sl = rel.find('/', seg_start);
            if (next_sl == std::string::npos) return ERR_INVALID_PARAMETER;
            size_t seg_len = next_sl - seg_start;
            if (seg_len == 0) return ERR_INVALID_PARAMETER;
            if ((seg_len == 1 && rel[seg_start] == '.') ||
                (seg_len == 2 && rel[seg_start] == '.' && rel[seg_start + 1] == '.'))
                return ERR_INVALID_PARAMETER;
            seg_start = next_sl + 1;
        }
    }
    out.path_lower = std::move(rel);

    char port_buf[16];
    snprintf(port_buf, sizeof port_buf, "%u", (unsigned)out.port);
    out.canonical_key = "http://" + out.host_lower + ":" + port_buf + out.path_lower;
    return NO_ERROR;
}

/* Validate and canonicalize HTTP Host / URI authority (IPv6 canonicalized via inet_ntop). */
bool validate_authority(const std::string &auth, uint16_t default_port,
                        std::string &host_canon_out, uint16_t &port_out, bool &has_explicit_port)
{
    host_canon_out.clear();
    port_out = default_port;
    has_explicit_port = false;
    if (auth.empty()) return false;
    for (unsigned char c : auth) {
        if (c <= 0x20 || c >= 0x7F || c == '/' || c == '?' || c == '#' || c == '@' || c == '\\')
            return false;
    }
    if (auth[0] == '[') {
        size_t br = auth.find(']');
        if (br == std::string::npos || br <= 1) return false;
        std::string inner = auth.substr(1, br - 1);
        struct in6_addr a6;
        if (inet_pton(AF_INET6, inner.c_str(), &a6) != 1) return false;
        char canon6[INET6_ADDRSTRLEN];
        if (!inet_ntop(AF_INET6, &a6, canon6, sizeof canon6)) return false;
        host_canon_out = std::string("[") + canon6 + "]";
        if (br + 1 == auth.size()) return true;
        if (auth[br + 1] != ':' || br + 2 >= auth.size()) return false;
        uint64_t pv = 0;
        if (!parse_u64_strict(auth.data() + br + 2, auth.size() - (br + 2), pv) || pv == 0 || pv > 65535)
            return false;
        port_out = (uint16_t)pv;
        has_explicit_port = true;
        return true;
    }
    if (auth.find('[') != std::string::npos || auth.find(']') != std::string::npos) return false;
    size_t colon = auth.find(':');
    std::string host_part;
    if (colon != std::string::npos) {
        if (auth.find(':', colon + 1) != std::string::npos) return false;
        if (colon == 0 || colon + 1 >= auth.size()) return false;
        uint64_t pv = 0;
        if (!parse_u64_strict(auth.data() + colon + 1, auth.size() - (colon + 1), pv) || pv == 0 || pv > 65535)
            return false;
        host_part = auth.substr(0, colon);
        port_out = (uint16_t)pv;
        has_explicit_port = true;
    } else {
        host_part = auth;
    }
    if (host_part.empty()) return false;
    host_canon_out = to_lower_ascii(host_part);
    struct in_addr a4;
    if (inet_pton(AF_INET, host_canon_out.c_str(), &a4) == 1) {
        char canon4[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &a4, canon4, sizeof canon4))
            host_canon_out = canon4;
    }
    return true;
}

/* Normalize dot-segments ('.', '..') per RFC 3986 / http.sys; returns false if '..' escapes root. */
bool normalize_abs_path(const std::string &raw_path, std::string &norm_out)
{
    if (raw_path.empty() || raw_path[0] != '/') return false;
    std::vector<std::string> segs;
    bool trailing_slash = (raw_path.back() == '/');
    size_t i = 1;
    while (i <= raw_path.size()) {
        size_t sl = raw_path.find('/', i);
        bool at_end = (sl == std::string::npos);
        std::string seg = at_end ? raw_path.substr(i) : raw_path.substr(i, sl - i);
        if (seg == ".") {
            if (at_end) trailing_slash = true;
        } else if (seg == "..") {
            if (segs.empty()) return false;
            segs.pop_back();
            if (at_end) trailing_slash = true;
        } else if (!seg.empty()) {
            segs.push_back(std::move(seg));
        }
        if (at_end) break;
        i = sl + 1;
    }
    norm_out.clear();
    norm_out.push_back('/');
    for (size_t k = 0; k < segs.size(); k++) {
        if (k > 0) norm_out.push_back('/');
        norm_out += segs[k];
    }
    if (trailing_slash && norm_out.size() > 1)
        norm_out.push_back('/');
    return true;
}

/* Returns matched path length (> 0) if prefix matches req_path (without query), or 0 if no match. */
size_t match_path_prefix(const std::string &prefix_lower, const std::string &req_path)
{
    if (req_path.empty() || req_path[0] != '/') return 0;
    if (prefix_lower == "/") return 1;
    /* prefix_lower ends with '/'; strip trailing slash for segment-boundary check */
    size_t base_len = prefix_lower.size() - 1;
    if (req_path.size() < base_len) return 0;
    for (size_t i = 0; i < base_len; i++) {
        unsigned char c = (unsigned char)req_path[i];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + 32);
        if (c != (unsigned char)prefix_lower[i]) return 0;
    }
    if (req_path.size() == base_len || req_path[base_len] == '/')
        return prefix_lower.size();
    return 0;
}

/* ================================================================== Server Engine State */

struct HttpListener {
    uint64_t id = 0;
    int fd = -1;
    BindEndpoint ep;
    bool https = false;
    int refs = 0;
};

struct SslCertBinding {
    BindEndpoint ep;
    std::vector<uint8_t> hash;
    HTTP_GUID_ app_id = {};
    std::u16string store_name;
    DWORD cert_check_mode = 0;
    DWORD rev_fresh = 0;
    DWORD rev_timeout = 0;
    std::u16string ctl_id;
    std::u16string ctl_store;
    DWORD default_flags = 0;
    SSL_CTX *ssl_ctx = nullptr;
    ~SslCertBinding() { if (ssl_ctx) SSL_CTX_free(ssl_ctx); }
    SslCertBinding() = default;
    SslCertBinding(const SslCertBinding &) = delete;
    SslCertBinding &operator=(const SslCertBinding &) = delete;
    SslCertBinding(SslCertBinding &&o) noexcept
        : ep(o.ep), hash(std::move(o.hash)), app_id(o.app_id), store_name(std::move(o.store_name)),
          cert_check_mode(o.cert_check_mode), rev_fresh(o.rev_fresh), rev_timeout(o.rev_timeout),
          ctl_id(std::move(o.ctl_id)), ctl_store(std::move(o.ctl_store)), default_flags(o.default_flags),
          ssl_ctx(o.ssl_ctx) { o.ssl_ctx = nullptr; }
    SslCertBinding &operator=(SslCertBinding &&o) noexcept {
        if (this != &o) {
            if (ssl_ctx) SSL_CTX_free(ssl_ctx);
            ep = o.ep; hash = std::move(o.hash); app_id = o.app_id; store_name = std::move(o.store_name);
            cert_check_mode = o.cert_check_mode; rev_fresh = o.rev_fresh; rev_timeout = o.rev_timeout;
            ctl_id = std::move(o.ctl_id); ctl_store = std::move(o.ctl_store); default_flags = o.default_flags;
            ssl_ctx = o.ssl_ctx; o.ssl_ctx = nullptr;
        }
        return *this;
    }
};

struct HttpQueue;
struct HttpUrlGroup;
struct HttpConn;

struct HttpUrlReg {
    ParsedUrl url;
    uint64_t context = 0;
    HttpListener *listener = nullptr;
    HttpListener *listener6 = nullptr; /* companion IPv6 listener for '+' / '*' wildcards */
    HttpQueue *v1_queue = nullptr;     /* non-null for v1 HttpAddUrl */
    HttpUrlGroup *v2_group = nullptr;  /* non-null for v2 HttpAddUrlToUrlGroup */
};

enum class OpKind { RecvReq, RecvBody, SendTx, WaitDisc, WaitDemandStart };

struct PendingOp {
    OpKind kind = OpKind::RecvReq;
    tt_object *queue_obj = nullptr;    /* ref held while pending (for async ops) */
    HttpQueue *queue = nullptr;
    uint64_t req_id = 0;
    ULONG flags = 0;
    void *buf = nullptr;
    ULONG buf_len = 0;
    size_t buf_written = 0;            /* for RecvBody FILL_BUFFER incremental copies */
    size_t tx_target_bytes = 0;        /* for SendTx: total bytes to report when drained */
    uint64_t tx_end_seq = 0;           /* for SendTx: conn->tx_flushed target */
    uint64_t issuer = 0;
    void *ov = nullptr;                /* nullptr => synchronous */
    /* Synchronous completion fields (heap-allocated refcounted node when ov == nullptr) */
    bool sync_use_cv = false;
    bool sync_cv_init = false;
    pthread_cond_t sync_cv = PTHREAD_COND_INITIALIZER;
    bool sync_listed = false;
    int sync_refs = 0;                 /* g_mu: 0 for async; 1 (waiter/undo) + 1 while sync_listed */
    std::deque<PendingOp *> *sync_list = nullptr;
    int sync_efd = -1;
    bool sync_done = false;
    bool sync_abandoned = false;
    ULONG sync_err = NO_ERROR;
    ULONG sync_bytes = 0;
    DWORD done_status = 0;
    ULONG_PTR done_bytes = 0;
    PendingOp *next_retired = nullptr;
    ~PendingOp() { if (sync_cv_init) pthread_cond_destroy(&sync_cv); }
};

struct AsyncDoneList {
    PendingOp *head = nullptr;
    PendingOp *tail = nullptr;
    bool empty() const noexcept { return head == nullptr; }
    void push(PendingOp *op) noexcept {
        op->next_retired = nullptr;
        if (tail) tail->next_retired = op;
        else head = op;
        tail = op;
    }
    ~AsyncDoneList() {
        while (PendingOp *op = head) {
            head = op->next_retired;
            if (op->queue_obj) tt_object_release(op->queue_obj);
            delete op;
        }
    }
};

enum class ReqState {
    ReadingHeaders,  /* reading next HTTP/1.1 request line + headers */
    Queued,          /* headers parsed, routed to queue, awaiting HttpReceiveHttpRequest(HTTP_NULL_ID) */
    PendingRetry,    /* returned ERROR_MORE_DATA with req_id, awaiting retry with exact req_id */
    Active,          /* headers delivered to app; app may read body and call HttpSendHttpResponse */
    SendingMore,     /* HttpSendHttpResponse(MORE_DATA) sent; awaiting HttpSendResponseEntityBody */
    Finishing        /* final response queued in tx_buf; waiting for tx_buf to drain */
};

enum class BodyMode { None, ContentLength, Chunked };
enum class ChunkState { SizeLine, Data, DataCR, DataLF, Trailers, Done };

enum HttpWait { WaitNone, WaitIdle, WaitHeader, WaitBody };
constexpr USHORT HTTP_DEFAULT_LIMIT_S = 120;

struct TxSegment {
    tt::TryBuf mem;
    size_t mem_off = 0;
    int fd = -1;
    uint64_t file_off = 0;
    uint64_t file_rem = 0;

    TxSegment() = default;
    TxSegment(const TxSegment &) = delete;
    TxSegment &operator=(const TxSegment &) = delete;
    TxSegment(TxSegment &&o) noexcept
        : mem(std::move(o.mem)), mem_off(o.mem_off), fd(o.fd), file_off(o.file_off), file_rem(o.file_rem) {
        o.fd = -1; o.mem_off = 0; o.file_rem = 0;
    }
    TxSegment &operator=(TxSegment &&o) noexcept {
        if (this != &o) {
            if (fd >= 0) { tt::KeepErrno ke; close(fd); }
            mem = std::move(o.mem); mem_off = o.mem_off; fd = o.fd; file_off = o.file_off; file_rem = o.file_rem;
            o.fd = -1; o.mem_off = 0; o.file_rem = 0;
        }
        return *this;
    }
    ~TxSegment() { if (fd >= 0) { tt::KeepErrno ke; close(fd); } }

    size_t mem_avail() const { return mem.size() - mem_off; }
};

struct HttpConn {
    int fd = -1;
    uint64_t conn_id = 0;
    uint16_t local_port = 0;
    sockaddr_storage local_addr = {};
    sockaddr_storage remote_addr = {};
    int refs = 1;
    bool io_busy = false;
    bool closing = false;
    bool peer_eof = false;
    bool is_https = false;
    SSL *ssl = nullptr;
    bool tls_handshaking = false;
    bool tls_hs_want_read = false;
    bool tls_hs_want_write = false;
    bool tls_rd_want_wr = false;
    bool tls_wr_want_rd = false;
    bool has_client_cert = false;
    ULONG client_cert_flags = 0;
    std::vector<uint8_t> client_cert_der;

    /* Time limits: what the I/O thread waits for (HttpWait), since when, and the seconds the last routed request's URL allows */
    int wait = 0;
    uint64_t wait_mark = 0;
    int64_t wait_since_ms = 0;
    USHORT limit_s[4] = { 0, HTTP_DEFAULT_LIMIT_S, HTTP_DEFAULT_LIMIT_S, HTTP_DEFAULT_LIMIT_S };

    /* Receive pipeline (O(1) cursor rx_pos avoids O(N^2) front-erase) */
    std::string rx_buf;
    size_t rx_pos = 0;
    size_t hdr_scan = 0;               /* rx_buf searched up to here for the header block's end */

    size_t rx_avail() const { return rx_buf.size() - rx_pos; }
    const char *rx_data() const { return rx_buf.data() + rx_pos; }
    void rx_consume(size_t n) {
        rx_pos += n;
        if (rx_pos >= rx_buf.size()) {
            rx_buf.clear();
            rx_pos = 0;
        } else if (rx_pos * 2 >= rx_buf.size()) {
            rx_buf.erase(0, rx_pos);
            rx_pos = 0;
        }
    }

    /* Current request state */
    ReqState req_state = ReqState::ReadingHeaders;
    HttpQueue *queue = nullptr;
    uint64_t req_id = 0;
    uint64_t url_context = 0;
    bool keep_alive = true;
    bool close_after_response = false;
    bool sent_100_continue = false;
    bool expect_100_continue = false;

    /* Parsed HTTP/1.1 request fields */
    uint32_t req_verb = VerbUnparsed;
    std::string req_verb_str;
    std::string req_raw_url;
    std::string req_canon_host;        /* validated lowercase host (no :port; IPv6 canonicalized) */
    std::string req_norm_path;         /* dot-segment normalized abs path */
    std::string req_query;             /* optional '?...' query string */
    USHORT req_ver_major = 1;
    USHORT req_ver_minor = 1;
    std::string req_known_headers[HdrRequestMaximum];
    bool req_known_present[HdrRequestMaximum] = {};
    std::vector<std::pair<std::string, std::string>> req_unknown_headers;
    uint64_t req_bytes_received = 0;

    /* Entity body decoding */
    BodyMode body_mode = BodyMode::None;
    bool has_entity_body = false;
    uint64_t body_remaining = 0;       /* Content-Length remaining wire bytes */
    ChunkState chunk_state = ChunkState::SizeLine;
    uint64_t chunk_remaining = 0;
    size_t trailer_bytes = 0;
    size_t trailer_count = 0;
    std::string decoded_body;
    size_t decoded_off = 0;
    size_t decoded_avail() const { return decoded_body.size() - decoded_off; }
    const char *decoded_data() const { return decoded_body.data() + decoded_off; }
    void decoded_consume(size_t n) {
        decoded_off += n;
        if (decoded_off >= decoded_body.size()) {
            decoded_body.clear();
            decoded_off = 0;
        } else if (decoded_off * 2 >= decoded_body.size()) {
            decoded_body.erase(0, decoded_off);
            decoded_off = 0;
        }
    }
    bool body_eof = false;
    bool body_error = false;
    std::deque<PendingOp *> body_ops;

    /* Response transmit pipeline (inline memory segments + 64 KiB streamed file segments) */
    std::deque<TxSegment> tx_segs;
    uint64_t tx_queued = 0;
    uint64_t tx_flushed = 0;
    bool tx_error = false;
    bool disconnect_after_tx = false;
    std::deque<PendingOp *> tx_ops;
    std::deque<PendingOp *> disc_ops;

    bool tx_has_pending() const { return !tx_segs.empty(); }
    bool tx_needs_file_refill() const {
        return !tx_segs.empty() && tx_segs.front().mem_avail() == 0 && tx_segs.front().file_rem > 0;
    }
    bool tx_append_mem(const void *p, size_t n) {
        if (!n) return true;
        if (!tx_segs.empty() && tx_segs.back().fd < 0)
            return tx_segs.back().mem.append(p, n);
        if (!tt::try_deque_push_ok(tx_segs)) return false;
        TxSegment seg;
        if (!seg.mem.append(p, n)) return false;
        tx_segs.push_back(std::move(seg));
        return true;
    }

    void reset_request() {
        req_state = ReqState::ReadingHeaders;
        hdr_scan = 0;
        queue = nullptr;
        req_id = 0;
        url_context = 0;
        keep_alive = true;
        close_after_response = false;
        sent_100_continue = false;
        expect_100_continue = false;
        req_verb = VerbUnparsed;
        req_verb_str.clear();
        req_raw_url.clear();
        req_canon_host.clear();
        req_norm_path.clear();
        req_query.clear();
        req_ver_major = 1;
        req_ver_minor = 1;
        for (uint32_t i = 0; i < HdrRequestMaximum; i++) {
            req_known_headers[i].clear();
            req_known_present[i] = false;
        }
        req_unknown_headers.clear();
        req_bytes_received = 0;
        body_mode = BodyMode::None;
        has_entity_body = false;
        body_remaining = 0;
        chunk_state = ChunkState::SizeLine;
        chunk_remaining = 0;
        trailer_bytes = 0;
        trailer_count = 0;
        decoded_body.clear();
        decoded_off = 0;
        body_eof = false;
        body_error = false;
        disconnect_after_tx = false;
    }
};

struct HttpQueue {
    tt_object *obj = nullptr;          /* owning TT_OBJ_CUSTOM */
    std::string name_lower;            /* optional named queue (v2) */
    bool v2 = false;
    bool controller = false;
    bool shutdown = false;
    bool closed = false;
    bool enabled = true;
    ULONG max_queue_len = 1000;
    ULONG verbosity_503 = 0;
    HTTP_TIMEOUT_LIMIT_INFO_ timeouts = {};
    std::vector<HttpUrlReg *> v1_urls;
    std::deque<HttpConn *> queued_conns;
    std::deque<PendingOp *> recv_ops;
    std::deque<PendingOp *> demand_ops;
    std::unordered_map<std::string, tt::TryBuf> fragment_cache;
    size_t fragment_cache_bytes = 0;
};

struct HttpServerSession;

struct HttpUrlGroup {
    uint64_t id = 0;
    HttpServerSession *session = nullptr;
    HttpQueue *queue = nullptr;
    bool enabled = true;
    ULONG verbosity_503 = 0;
    HTTP_TIMEOUT_LIMIT_INFO_ timeouts = {};
    std::vector<HttpUrlReg *> urls;
};

struct HttpServerSession {
    uint64_t id = 0;
    bool enabled = true;
    ULONG verbosity_503 = 0;
    HTTP_TIMEOUT_LIMIT_INFO_ timeouts = {};
    std::vector<HttpUrlGroup *> groups;
};

/* Global engine state protected by g_mu */
pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t g_io_cv = PTHREAD_COND_INITIALIZER;

uint32_t g_server_init_count = 0;
uint32_t g_config_init_count = 0;

uint64_t g_next_id = 1;

std::vector<HttpListener *> g_listeners;
std::vector<HttpUrlReg *> g_all_urls;
std::vector<HttpQueue *> g_queues;
uint32_t g_http_queue_count = 0;
std::vector<HttpServerSession *> g_sessions;
std::vector<HttpUrlGroup *> g_groups;
std::unordered_map<uint64_t, HttpConn *> g_conns;
std::vector<BindEndpoint> g_ip_listen_list;
std::vector<SslCertBinding> g_ssl_certs;

/* Background I/O loop */
int g_wake_fd = -1;
pthread_t g_io_thread = {};
bool g_io_running = false;
bool g_io_stopping = false;
bool g_io_stop = false;
bool g_io_abandoned = false;
bool g_io_exited = false;
bool g_wake_pending = false;
uint32_t g_flushing = 0;   /* active flush_async_done calls writing guest OVERLAPPED (CancelIoEx/CloseHandle barrier) */
int64_t g_accept_resume_ms = 0;   /* out of fds: listeners leave the poll set until then (they stay readable) */
int64_t mono_ms()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
struct DrainingFd {
    int64_t deadline_ms;
    size_t drained;
};
constexpr size_t MAX_DRAIN_BYTES = 65536;
constexpr int MAX_DRAIN_ITERS_PER_TICK = 16;
std::vector<int> g_fds_to_close;
std::unordered_map<int, DrainingFd> g_draining_fds;

enum class FlushRes { Pending, Drained, DestroyedOk, DestroyedErr };

/* Forward declarations */
void *io_thread_main(void *);
void feed_body_from_rx_locked(HttpConn *conn, AsyncDoneList &done);
void process_conn_rx_locked(HttpConn *conn, AsyncDoneList &done);
bool finish_response_locked(HttpConn *conn, AsyncDoneList &done);
void destroy_conn_locked(HttpConn *conn, AsyncDoneList &done);

void drain_eventfd(int fd)
{
    tt::KeepErrno ke;
    uint64_t tmp;
    ssize_t r;
    do { r = read(fd, &tmp, sizeof tmp); } while (r < 0 && errno == EINTR);
}

void finish_io_stop_locked()
{
    tt::KeepErrno ke;
    g_io_running = false;
    g_io_stopping = false;
    g_io_stop = false;
    g_io_abandoned = false;
    g_io_exited = false;
    if (g_wake_fd >= 0) {
        close(g_wake_fd);
        g_wake_fd = -1;
    }
    if (!g_fds_to_close.empty()) {
        for (int fd : g_fds_to_close) close(fd);
        g_fds_to_close.clear();
    }
    if (!g_draining_fds.empty()) {
        for (const auto &kv : g_draining_fds) close(kv.first);
        g_draining_fds.clear();
    }
    pthread_cond_broadcast(&g_io_cv);
}

void reap_abandoned_io_stop_locked()
{
    if (g_io_stopping && g_io_abandoned && g_io_exited) {
        pthread_detach(g_io_thread);
        finish_io_stop_locked();
    }
}

void wait_io_stop_locked()
{
    for (;;) {
        reap_abandoned_io_stop_locked();
        if (!g_io_stopping || tt_process_only_exiter()) break;
        tt_cond_wait_look(&g_io_cv, &g_mu);
    }
}

void abandon_io_stop(void *p)
{
    if (!p) return;
    tt::PlainLock plk(g_mu);
    if (!g_io_stopping) return;
    g_io_abandoned = true;
    if (g_io_exited) pthread_cond_broadcast(&g_io_cv);
}

void wake_io_locked()
{
    if (!g_io_running || g_wake_fd < 0 || pthread_equal(pthread_self(), g_io_thread) || g_wake_pending)
        return;
    tt::KeepErrno ke;
    g_wake_pending = true;
    uint64_t one = 1;
    ssize_t r;
    do r = write(g_wake_fd, &one, sizeof one); while (r < 0 && errno == EINTR);
    (void)r;
}

bool ensure_io_thread_locked()
{
    tt::KeepErrno ke;
    wait_io_stop_locked();
    if (g_io_stopping) return false;
    if (g_io_running) return true;
    if (g_wake_fd < 0) {
        g_wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (g_wake_fd < 0) return false;
    } else {
        drain_eventfd(g_wake_fd);
    }
    g_io_stop = false;
    g_io_abandoned = false;
    g_io_exited = false;
    g_wake_pending = false;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    int rc = pthread_create(&g_io_thread, &attr, io_thread_main, nullptr);
    pthread_attr_destroy(&attr);
    if (rc != 0) return false;
    g_io_running = true;
    return true;
}

void schedule_fd_close_locked(int fd, bool sync_wait)
{
    if (fd < 0) return;
    tt::KeepErrno ke;
    if (!g_io_running || pthread_equal(pthread_self(), g_io_thread)) {
        close(fd);
        return;
    }
    if (!tt::try_vec_grow(g_fds_to_close, g_fds_to_close.size() + 1)) {
        close(fd);
        return;
    }
    g_fds_to_close.push_back(fd);
    wake_io_locked();
    if (sync_wait) {
        while (g_io_running && !g_fds_to_close.empty() && !tt_process_only_exiter())
            tt_cond_wait_look(&g_io_cv, &g_mu);
        if (!g_io_running && !g_fds_to_close.empty()) {
            for (int f : g_fds_to_close) close(f);
            g_fds_to_close.clear();
        }
    }
}

void flush_async_done(AsyncDoneList &done)
{
    PendingOp *op = done.head;
    done.head = done.tail = nullptr;
    while (op) {
        PendingOp *next = op->next_retired;
        tt_overlapped_complete(op->queue_obj, op->ov, op->done_status, op->done_bytes, false);
        tt_object_release(op->queue_obj);
        delete op;
        op = next;
    }
}

static PendingOp *g_retired_sync_ops = nullptr;
static void drain_retired_sync_ops();
TT_RETIRE_DRAIN_HOOK(g_http_sync_ops_drain_hook, drain_retired_sync_ops)

static void repush_retired_sync_ops(void *p)
{
    auto *list = static_cast<PendingOp *>(p);
    if (!list) return;
    PendingOp *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock l(g_mu);
        tail->next_retired = g_retired_sync_ops;
        __atomic_store_n(&g_retired_sync_ops, list, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_http_sync_ops_drain_hook);
}

static void drain_retired_sync_ops()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_sync_ops, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_http_sync_ops_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_sync_ops, /*at_end=*/true);
    PendingOp *list = nullptr;
    {
        tt::SysvScopedLock l(g_mu);
        list = g_retired_sync_ops;
        __atomic_store_n(&g_retired_sync_ops, (PendingOp *)nullptr, __ATOMIC_RELAXED);
        repush.held(list);
    }
    while (list) {
        PendingOp *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        delete cur;
    }
    repush.end();
}

struct OptSysvLock {
    pthread_mutex_t *m_ = nullptr;
    __attribute__((always_inline)) OptSysvLock() = default;
    __attribute__((always_inline)) explicit OptSysvLock(std::in_place_t, pthread_mutex_t &m) : m_(&m) { ::tt_mutex_lock_ns(m_); }
    __attribute__((always_inline)) ~OptSysvLock() { reset(); }
    __attribute__((always_inline)) void reset() { if (m_) { ::tt_mutex_unlock_ns(m_); m_ = nullptr; } }
    __attribute__((always_inline)) void unlock() { reset(); }
    __attribute__((always_inline)) void emplace(pthread_mutex_t &m) { reset(); m_ = &m; ::tt_mutex_lock_ns(m_); }
    __attribute__((always_inline)) explicit operator bool() const { return m_ != nullptr; }
    __attribute__((always_inline)) OptSysvLock &operator*() { return *this; }
    OptSysvLock(const OptSysvLock &) = delete;
    OptSysvLock &operator=(const OptSysvLock &) = delete;
};

template <class L>
void unlock_and_flush_done(L &lk, AsyncDoneList &done)
{
    if (done.empty()) {
        lk.unlock();
        drain_retired_sync_ops();
        return;
    }
    {
        /* Keep tt_nosuspend >= 1 across g_flushing so TerminateThread on lk.unlock() cannot self-deadlock in tt_http_thread_gone(). */
        tt::NoSuspend ns;
        g_flushing++;
        lk.unlock();
        flush_async_done(done);
        tt::SysvScopedLock lk2(g_mu);
        if (--g_flushing == 0) pthread_cond_broadcast(&g_io_cv);
    }
    drain_retired_sync_ops();
}

void wait_flush_barrier_locked()
{
    if (!g_io_running || !pthread_equal(pthread_self(), g_io_thread)) {
        while (g_flushing > 0 && !tt_process_only_exiter())
            tt_cond_wait_look(&g_io_cv, &g_mu);
    }
}

bool init_pending_ov_locked(void *ov)
{
    auto *ovp = (OVERLAPPED_ *)ov;
    void *ev_raw = nullptr;
    if (!tt_peek_ptr(&ovp->hEvent, &ev_raw)) return false;
    HANDLE ev = (HANDLE)((uintptr_t)ev_raw & ~(uintptr_t)1);
    if (ev) {
        tt::Ref e = tt::handle(ev, TT_OBJ_EVENT);
        if (e) tt_event_reset(e.get());
    }
    if (!tt_poke(&ovp->InternalHigh, (ULONG_PTR)0)) return false;
    if (!tt_poke<true>(&ovp->Internal, (ULONG_PTR)ST_PENDING)) return false;
    return true;
}

void sync_op_drop_locked(PendingOp *op)
{
    if (--op->sync_refs == 0) {
        if (op->sync_efd >= 0) {
            tt::KeepErrno ke;
            close(op->sync_efd);
            op->sync_efd = -1;
        }
        if (tt_unwind_ending || tt_nosuspend) {
            op->next_retired = g_retired_sync_ops;
            __atomic_store_n(&g_retired_sync_ops, op, __ATOMIC_RELEASE);
            tt_retire_drain_mark(&g_http_sync_ops_drain_hook);
        } else {
            delete op;
        }
    }
}

void drop_abandoned_front_locked(std::deque<PendingOp *> &list)
{
    while (!list.empty() && list.front()->sync_abandoned) {
        PendingOp *op = list.front();
        list.pop_front();
        op->sync_listed = false;
        op->sync_list = nullptr;
        sync_op_drop_locked(op);
    }
}

void sync_op_unlink_locked(PendingOp *op)
{
    if (!op->sync_listed) return;
    if (op->sync_list) {
        for (auto it = op->sync_list->begin(); it != op->sync_list->end(); ++it) {
            if (*it == op) { op->sync_list->erase(it); break; }
        }
    }
    op->sync_listed = false;
    op->sync_list = nullptr;
    sync_op_drop_locked(op);
}

void sync_op_undo(void *p)
{
    auto *op = (PendingOp *)p;
    if (!op) return;
    tt::PlainLock l(g_mu);
    op->sync_done = true;
    if (op->sync_efd >= 0) {
        tt::KeepErrno ke;
        close(op->sync_efd);
        op->sync_efd = -1;
    }
    if (tt_unwind_ending || tt_nosuspend) {
        op->sync_abandoned = true;
        sync_op_drop_locked(op);
        return;
    }
    sync_op_unlink_locked(op);
    sync_op_drop_locked(op);
}

bool enqueue_sync_op_locked(PendingOp *op, std::deque<PendingOp *> &list, tt::UnwindUndo &undo)
{
    if (!tt::try_deque_push_ok(list)) return false;
    op->ov = nullptr;
    op->sync_listed = true;
    op->sync_list = &list;
    op->sync_refs = 2;   /* 1 for list + 1 for waiter/undo */
    list.push_back(op);
    undo.held(op);
    return true;
}

void complete_op_locked(PendingOp *op, ULONG win_err, DWORD nt_status, ULONG bytes, AsyncDoneList &done)
{
    if (op->ov) {
        op->done_status = nt_status;
        op->done_bytes = bytes;
        done.push(op);
    } else {
        op->sync_listed = false;
        op->sync_list = nullptr;
        if (!op->sync_abandoned) {
            op->sync_err = win_err;
            op->sync_bytes = bytes;
            op->sync_done = true;
            if (op->sync_efd >= 0) {
                tt::KeepErrno ke;
                uint64_t one = 1;
                ssize_t w;
                do { w = write(op->sync_efd, &one, sizeof one); } while (w < 0 && errno == EINTR);
            }
            if (op->sync_use_cv) pthread_cond_signal(&op->sync_cv);
        }
        sync_op_drop_locked(op);
    }
}

/* Wait for a synchronous PendingOp under g_mu (released before return), waking on CancelSynchronousIo. */
template <class L>
ULONG wait_sync_op_unlock(PendingOp *op, tt::UnwindUndo &undo, L &lk, ULONG *bytes_out = nullptr)
{
    tt::KeepErrno ke;
    OptSysvLock rlk;
    auto unlock_cur = [&]() {
        if (rlk) rlk.reset();
        else lk.unlock();
    };
    if (!op->sync_done) {
        int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (efd < 0) {
            if (!op->sync_cv_init) {
                pthread_cond_init(&op->sync_cv, nullptr);
                op->sync_cv_init = true;
            }
            op->sync_use_cv = true;
            while (!op->sync_done && !tt_process_only_exiter() && !tt_process_is_terminating())
                tt_cond_wait_look(&op->sync_cv, &g_mu);
            op->sync_use_cv = false;
            if (!op->sync_done) {
                op->sync_err = ERR_OPERATION_ABORTED;
                op->sync_bytes = 0;
                op->sync_done = true;
                sync_op_unlink_locked(op);
            }
        } else {
            op->sync_efd = efd;
            tt::SyncIo sio(true);
            while (!op->sync_done) {
                if (tt_process_only_exiter() || tt_process_is_terminating()) {
                    op->sync_err = ERR_OPERATION_ABORTED;
                    op->sync_bytes = 0;
                    op->sync_done = true;
                    sync_op_unlink_locked(op);
                    break;
                }
                unlock_cur();
                struct pollfd pf = { efd, POLLIN, 0 };
                int pr = sio.poll(&pf, 1, -1);
                int se = errno;
                if (pr > 0 && (pf.revents & POLLIN)) {
                    drain_eventfd(efd);
                }
                rlk.emplace(g_mu);
                if (!op->sync_done && pr < 0 && se == ECANCELED) {
                    op->sync_err = ERR_OPERATION_ABORTED;
                    op->sync_bytes = 0;
                    op->sync_done = true;
                    sync_op_unlink_locked(op);
                }
            }
            if (op->sync_efd >= 0) {
                close(op->sync_efd);
                op->sync_efd = -1;
            }
        }
    }
    ULONG err = op->sync_err;
    if (bytes_out) *bytes_out = op->sync_bytes;
    undo.end();
    sync_op_drop_locked(op);
    unlock_cur();
    drain_retired_sync_ops();
    return err;
}

/* ================================================================== Listener management */

/* Parse a Windows SOCKADDR (AF_INET or AF_INET6) from guest memory into BindEndpoint. */
ULONG parse_win_sockaddr_ep(const void *sa_ptr, size_t max_len, bool want_port, BindEndpoint &out)
{
    if (!sa_ptr || max_len < 16) return ERR_INVALID_PARAMETER;
    uint16_t fam = 0;
    if (!tt_peek_copy(&fam, sa_ptr, sizeof fam)) return ERR_NOACCESS;
    out = {};
    if (fam == WIN_AF_INET) {
        WIN_SOCKADDR_IN_ w4 = {};
        if (!tt_peek_copy(&w4, sa_ptr, sizeof w4)) return ERR_NOACCESS;
        out.family = AF_INET;
        out.port = want_port ? ntohs(w4.sin_port) : 0;
        out.addr4 = w4.sin_addr;
        return NO_ERROR;
    }
    if (fam == WIN_AF_INET6) {
        if (max_len < sizeof(WIN_SOCKADDR_IN6_)) return ERR_INVALID_PARAMETER;
        WIN_SOCKADDR_IN6_ w6 = {};
        if (!tt_peek_copy(&w6, sa_ptr, sizeof w6)) return ERR_NOACCESS;
        out.family = AF_INET6;
        out.port = want_port ? ntohs(w6.sin6_port) : 0;
        memcpy(out.addr6, w6.sin6_addr, 16);
        return NO_ERROR;
    }
    return ERR_INVALID_PARAMETER;
}

size_t pack_ep_win_sockaddr(const BindEndpoint &ep, uint8_t out[28])
{
    memset(out, 0, 28);
    if (ep.family == AF_INET6) {
        WIN_SOCKADDR_IN6_ w6 = {};
        w6.sin6_family = WIN_AF_INET6;
        w6.sin6_port = htons(ep.port);
        memcpy(w6.sin6_addr, ep.addr6, 16);
        memcpy(out, &w6, sizeof w6);
        return sizeof w6;
    }
    WIN_SOCKADDR_IN_ w4 = {};
    w4.sin_family = WIN_AF_INET;
    w4.sin_port = htons(ep.port);
    w4.sin_addr = ep.addr4;
    memcpy(out, &w4, sizeof w4);
    return sizeof w4;
}

/* Registry persistence helpers for HttpServiceConfigSSLCertInfo under
 * HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters\SslBindingInfo\<ip>:<port>.
 * MUST be called on a Windows thread (with TEB) and NEVER while holding g_mu. */
std::u16string ssl_ep_reg_name(const BindEndpoint &ep)
{
    char buf[INET6_ADDRSTRLEN + 16];
    if (ep.family == AF_INET6) {
        char ip[INET6_ADDRSTRLEN] = {};
        inet_ntop(AF_INET6, ep.addr6, ip, sizeof ip);
        snprintf(buf, sizeof buf, "[%s]:%u", ip, (unsigned)ep.port);
    } else {
        char ip[INET_ADDRSTRLEN] = {};
        inet_ntop(AF_INET, &ep.addr4, ip, sizeof ip);
        snprintf(buf, sizeof buf, "%s:%u", ip, (unsigned)ep.port);
    }
    std::u16string out;
    out.reserve(strlen(buf));
    for (const char *p = buf; *p; ++p) out.push_back((char16_t)(unsigned char)*p);
    return out;
}

bool ssl_reg_name_to_ep(const std::u16string &name, BindEndpoint &ep)
{
    std::string s;
    s.reserve(name.size());
    for (char16_t c : name) {
        if (c > 0x7Fu) return false;
        s.push_back((char)c);
    }
    ep = {};
    size_t colon = std::string::npos;
    if (!s.empty() && s[0] == '[') {
        size_t rb = s.find("]:");
        if (rb == std::string::npos) return false;
        std::string ip = s.substr(1, rb - 1);
        if (inet_pton(AF_INET6, ip.c_str(), ep.addr6) != 1) return false;
        ep.family = AF_INET6;
        colon = rb + 1;
    } else {
        colon = s.rfind(':');
        if (colon == std::string::npos) return false;
        std::string ip = s.substr(0, colon);
        if (inet_pton(AF_INET, ip.c_str(), &ep.addr4) != 1) return false;
        ep.family = AF_INET;
    }
    if (colon + 1 >= s.size()) return false;
    unsigned long port = 0;
    for (size_t i = colon + 1; i < s.size(); ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
        port = port * 10u + (unsigned long)(s[i] - '0');
        if (port > 65535u) return false;
    }
    ep.port = (uint16_t)port;
    return true;
}

bool ssl_reg_read_u16(HKEY k, const char16_t *vname, std::u16string &out)
{
    out.clear();
    DWORD type = 0, n = 0;
    if (ADV_API(getv_t, "RegQueryValueExW")(k, (const WCHAR *)vname, nullptr, &type, nullptr, &n) || type != 1 /* REG_SZ */)
        return false;
    if (n < 2) return true;
    std::vector<WCHAR> tmp((n / 2) + 2, 0);
    DWORD cb = (DWORD)((tmp.size() - 1) * 2);
    if (ADV_API(getv_t, "RegQueryValueExW")(k, (const WCHAR *)vname, nullptr, &type, (BYTE *)tmp.data(), &cb) || type != 1)
        return false;
    size_t len = 0;
    while (len < cb / 2 && tmp[len] != 0) ++len;
    out.assign((const char16_t *)tmp.data(), len);
    return true;
}

bool ssl_reg_read_dw(HKEY k, const char16_t *vname, DWORD &out)
{
    DWORD type = 0, val = 0, cb = sizeof val;
    if (ADV_API(getv_t, "RegQueryValueExW")(k, (const WCHAR *)vname, nullptr, &type, (BYTE *)&val, &cb) ||
        type != 4 /* REG_DWORD */ || cb != sizeof val)
        return false;
    out = val;
    return true;
}

bool ssl_reg_read_bin(HKEY k, const char16_t *vname, std::vector<uint8_t> &out)
{
    out.clear();
    DWORD type = 0, n = 0;
    if (ADV_API(getv_t, "RegQueryValueExW")(k, (const WCHAR *)vname, nullptr, &type, nullptr, &n) || type != 3 /* REG_BINARY */)
        return false;
    if (!n) return true;
    if (!tt::try_vec_grow(out, n)) return false;
    out.resize(n);
    DWORD cb = n;
    if (ADV_API(getv_t, "RegQueryValueExW")(k, (const WCHAR *)vname, nullptr, &type, out.data(), &cb) || type != 3) {
        out.clear();
        return false;
    }
    out.resize(cb);
    return true;
}

bool ssl_reg_load_subkey(HKEY parent, const std::u16string &sub, SslCertBinding &out)
{
    BindEndpoint ep{};
    if (!ssl_reg_name_to_ep(sub, ep)) return false;
    HKEY sk = nullptr;
    if (ADV_API(open_t, "RegOpenKeyExW")(parent, (const WCHAR *)sub.c_str(), 0, KEY_READ_, &sk) != 0)
        return false;
    SslCertBinding b;
    b.ep = ep;
    bool ok = ssl_reg_read_bin(sk, u"SslCertHash", b.hash) && !b.hash.empty();
    if (ok) {
        std::vector<uint8_t> aid;
        if (ssl_reg_read_bin(sk, u"AppId", aid) && aid.size() == sizeof(HTTP_GUID_))
            memcpy(&b.app_id, aid.data(), sizeof(HTTP_GUID_));
        ssl_reg_read_u16(sk, u"SslCertStoreName", b.store_name);
        ssl_reg_read_dw(sk, u"DefaultCertCheckMode", b.cert_check_mode);
        ssl_reg_read_dw(sk, u"DefaultRevocationFreshnessTime", b.rev_fresh);
        ssl_reg_read_dw(sk, u"DefaultRevocationUrlRetrievalTimeout", b.rev_timeout);
        ssl_reg_read_u16(sk, u"DefaultSslCtlIdentifier", b.ctl_id);
        ssl_reg_read_u16(sk, u"DefaultSslCtlStoreName", b.ctl_store);
        ssl_reg_read_dw(sk, u"DefaultFlags", b.default_flags);
    }
    ADV_API(close_t, "RegCloseKey")(sk);
    if (!ok) return false;
    out = std::move(b);
    return true;
}

ULONG ssl_reg_write_binding(const SslCertBinding &b, bool update)
{
    std::u16string sub = ssl_ep_reg_name(b.ep);
    HKEY parent = nullptr;
    LONG err = update
        ? ADV_API(open_t, "RegOpenKeyExW")(HKLM, (const WCHAR *)SSL_KEY, 0, KEY_READ_ | KEY_SET_VALUE_, &parent)
        : ADV_API(create_t, "RegCreateKeyExW")(HKLM, (const WCHAR *)SSL_KEY, 0, nullptr, 0,
                                           KEY_READ_ | KEY_SET_VALUE_ | 0x0004u /* KEY_CREATE_SUB_KEY */ | 0x00010000u /* DELETE */,
                                           nullptr, &parent, nullptr);
    if (err) return (update && (err == ERR_FILE_NOT_FOUND || err == ERR_PATH_NOT_FOUND)) ? ERR_FILE_NOT_FOUND : (ULONG)err;

    HKEY sk = nullptr;
    DWORD disp = 0;
    if (update) {
        err = ADV_API(open_t, "RegOpenKeyExW")(parent, (const WCHAR *)sub.c_str(), 0, KEY_READ_ | KEY_SET_VALUE_, &sk);
        if (err) {
            ADV_API(close_t, "RegCloseKey")(parent);
            return (err == ERR_FILE_NOT_FOUND || err == ERR_PATH_NOT_FOUND) ? ERR_FILE_NOT_FOUND : (ULONG)err;
        }
    } else {
        err = ADV_API(create_t, "RegCreateKeyExW")(parent, (const WCHAR *)sub.c_str(), 0, nullptr, 0, KEY_READ_ | KEY_SET_VALUE_, nullptr, &sk, &disp);
        if (err) { ADV_API(close_t, "RegCloseKey")(parent); return (ULONG)err; }
        if (disp == 2 /* REG_OPENED_EXISTING_KEY */) {
            ADV_API(close_t, "RegCloseKey")(sk);
            ADV_API(close_t, "RegCloseKey")(parent);
            return ERR_ALREADY_EXISTS;
        }
    }

    auto set_bin = [&](const char16_t *n, const void *p, size_t len) -> LONG {
        return ADV_API(setv_t, "RegSetValueExW")(sk, (const WCHAR *)n, 0, 3 /* REG_BINARY */, (const BYTE *)p, (DWORD)len);
    };
    auto set_dw = [&](const char16_t *n, DWORD v) -> LONG {
        return ADV_API(setv_t, "RegSetValueExW")(sk, (const WCHAR *)n, 0, 4 /* REG_DWORD */, (const BYTE *)&v, sizeof v);
    };
    auto set_str = [&](const char16_t *n, const std::u16string &s) -> LONG {
        if (s.empty()) {
            ADV_API(delv_t, "RegDeleteValueW")(sk, (const WCHAR *)n);
            return 0;
        }
        return ADV_API(setv_t, "RegSetValueExW")(sk, (const WCHAR *)n, 0, 1 /* REG_SZ */,
                                             (const BYTE *)s.c_str(), (DWORD)((s.size() + 1) * 2));
    };

    LONG se = set_bin(u"SslCertHash", b.hash.data(), b.hash.size());
    if (!se) se = set_bin(u"AppId", &b.app_id, sizeof b.app_id);
    if (!se) se = set_str(u"SslCertStoreName", b.store_name);
    if (!se) se = set_dw(u"DefaultCertCheckMode", b.cert_check_mode);
    if (!se) se = set_dw(u"DefaultRevocationFreshnessTime", b.rev_fresh);
    if (!se) se = set_dw(u"DefaultRevocationUrlRetrievalTimeout", b.rev_timeout);
    if (!se) se = set_str(u"DefaultSslCtlIdentifier", b.ctl_id);
    if (!se) se = set_str(u"DefaultSslCtlStoreName", b.ctl_store);
    if (!se) se = set_dw(u"DefaultFlags", b.default_flags);

    ADV_API(close_t, "RegCloseKey")(sk);
    if (se && !update) ADV_API(delk_t, "RegDeleteKeyW")(parent, (const WCHAR *)sub.c_str());
    ADV_API(close_t, "RegCloseKey")(parent);
    return se ? (ULONG)se : NO_ERROR;
}

ULONG ssl_reg_delete_binding(const BindEndpoint &ep)
{
    HKEY parent = nullptr;
    LONG err = ADV_API(open_t, "RegOpenKeyExW")(HKLM, (const WCHAR *)SSL_KEY, 0, 0x00010000u /* DELETE */ | KEY_SET_VALUE_, &parent);
    if (err) return (err == ERR_FILE_NOT_FOUND || err == ERR_PATH_NOT_FOUND) ? ERR_FILE_NOT_FOUND : (ULONG)err;
    std::u16string sub = ssl_ep_reg_name(ep);
    LONG de = ADV_API(delk_t, "RegDeleteKeyW")(parent, (const WCHAR *)sub.c_str());
    ADV_API(close_t, "RegCloseKey")(parent);
    return de == 0 ? NO_ERROR : ((de == ERR_FILE_NOT_FOUND || de == ERR_PATH_NOT_FOUND) ? ERR_FILE_NOT_FOUND : (ULONG)de);
}

ULONG ssl_reg_query_exact(const BindEndpoint &ep, SslCertBinding &out)
{
    HKEY parent = nullptr;
    LONG err = ADV_API(open_t, "RegOpenKeyExW")(HKLM, (const WCHAR *)SSL_KEY, 0, KEY_READ_, &parent);
    if (err) return ERR_FILE_NOT_FOUND;
    bool ok = ssl_reg_load_subkey(parent, ssl_ep_reg_name(ep), out);
    ADV_API(close_t, "RegCloseKey")(parent);
    return ok ? NO_ERROR : ERR_FILE_NOT_FOUND;
}

void ssl_reg_list_all(std::vector<SslCertBinding> &out)
{
    out.clear();
    HKEY parent = nullptr;
    if (ADV_API(open_t, "RegOpenKeyExW")(HKLM, (const WCHAR *)SSL_KEY, 0, KEY_READ_, &parent) != 0)
        return;
    std::vector<std::u16string> names;
    if (tt_reg_list_keys(parent, names) == 0) {
        for (auto &nm : names) {
            if (nm.find(u'\0') != std::u16string::npos) continue;
            SslCertBinding b;
            if (ssl_reg_load_subkey(parent, nm, b))
                out.push_back(std::move(b));
        }
    }
    ADV_API(close_t, "RegCloseKey")(parent);
}

/* Load X509 + EVP_PKEY + intermediates from Windows cert store by SHA-1 hash and construct OpenSSL TLS server SSL_CTX.
 * MUST be called on a Windows thread (with TEB) and NEVER while holding g_mu! */
SSL_CTX *build_ssl_ctx_from_store(const std::vector<uint8_t> &hash, const std::u16string &store_name, DWORD default_flags = 0)
{
    if (hash.empty()) return nullptr;
    typedef void *(WINAPI *open_store_t)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
    typedef const void *(WINAPI *find_cert_t)(void *, DWORD, DWORD, DWORD, const void *, const void *);
    typedef BOOL (WINAPI *free_cert_t)(const void *);
    typedef BOOL (WINAPI *close_store_t)(void *, DWORD);
    typedef BOOL (WINAPI *acpk_t)(const void *, DWORD, void *, ULONG_PTR *, DWORD *, BOOL *);
    typedef BOOL (WINAPI *crc_t)(ULONG_PTR, DWORD);
    typedef LONG (WINAPI *nfo_t)(ULONG_PTR);

    auto pOpenStore = HTTP_API("crypt32", "CertOpenStore", open_store_t);
    auto pFindCert = HTTP_API("crypt32", "CertFindCertificateInStore", find_cert_t);
    auto pFreeCert = HTTP_API("crypt32", "CertFreeCertificateContext", free_cert_t);
    auto pCloseStore = HTTP_API("crypt32", "CertCloseStore", close_store_t);
    auto pAcpk = HTTP_API("crypt32", "CryptAcquireCertificatePrivateKey", acpk_t);
    auto pCrc = HTTP_API("advapi32", "CryptReleaseContext", crc_t);
    auto pNfo = HTTP_API("ncrypt", "NCryptFreeObject", nfo_t);
    if (!pOpenStore || !pFindCert || !pFreeCert || !pCloseStore || !pAcpk) return nullptr;

    std::u16string sname = store_name.empty() ? std::u16string(u"MY") : store_name;
    DWORD saved_err = tt_get_last_error();

    const DWORD locs[2] = { 0x00010000u /* CURRENT_USER */, 0x00020000u /* LOCAL_MACHINE */ };
    struct HashBlob { DWORD cbData; const BYTE *pbData; };
    struct CertCtxPrefix { DWORD enc; const BYTE *der; DWORD der_len; };
    HashBlob hb = { (DWORD)hash.size(), hash.data() };
    X509 *cert = nullptr;
    EVP_PKEY *pkey = nullptr;
    std::vector<X509 *> chain;

    for (DWORD loc : locs) {
        void *store = pOpenStore((const char *)(uintptr_t)10 /* CERT_STORE_PROV_SYSTEM_W */,
                                 0, 0, loc | 0x00008000u /* READONLY */, sname.c_str());
        if (!store) continue;
        const void *ctx = pFindCert(store, 0x00010001u /* X509_ASN | PKCS_7 */,
                                    0, 0x00010000u /* CERT_FIND_SHA1_HASH */, &hb, nullptr);
        if (ctx) {
            CertCtxPrefix cp = {};
            memcpy(&cp, ctx, sizeof cp);
            if (cp.der && cp.der_len) {
                const unsigned char *p = cp.der;
                X509 *x = d2i_X509(nullptr, &p, (long)cp.der_len);
                if (x) {
                    ULONG_PTR hkey = 0;
                    DWORD key_spec = 0;
                    BOOL free_key = FALSE;
                    if (pAcpk(ctx, 0x00010000u /* ALLOW_NCRYPT */, nullptr, &hkey, &key_spec, &free_key)) {
                        EVP_PKEY *pk = (key_spec == 0xFFFFFFFFu)
                            ? cr::ncrypt_key_pkey(hkey)
                            : cr::capi_prov_key(hkey, key_spec ? key_spec : 1u);
                        if (!pk && key_spec != 0xFFFFFFFFu && key_spec != 2u)
                            pk = cr::capi_prov_key(hkey, 2u);
                        if (free_key && hkey) {
                            if (key_spec == 0xFFFFFFFFu) { if (pNfo) pNfo(hkey); }
                            else { if (pCrc) pCrc(hkey, 0); }
                        }
                        if (pk) {
                            cert = x;
                            pkey = pk;
                            x = nullptr;
                            chain = tt_cert_store_intermediates_x509(ctx, cert);
                        }
                    }
                    if (x) X509_free(x);
                }
            }
            pFreeCert(ctx);
        }
        pCloseStore(store, 0);
        if (cert && pkey) break;
    }
    tt_set_last_error(saved_err);
    if (!cert || !pkey) {
        X509_free(cert);
        EVP_PKEY_free(pkey);
        for (X509 *ix : chain) X509_free(ix);
        return nullptr;
    }

    SSL_CTX *ssl_ctx = SSL_CTX_new(TLS_server_method());
    if (!ssl_ctx) {
        X509_free(cert);
        EVP_PKEY_free(pkey);
        for (X509 *ix : chain) X509_free(ix);
        return nullptr;
    }
    SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(ssl_ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_mode(ssl_ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    ERR_clear_error();
    if (SSL_CTX_use_certificate(ssl_ctx, cert) != 1 || SSL_CTX_use_PrivateKey(ssl_ctx, pkey) != 1) {
        ERR_clear_error();
        SSL_CTX_free(ssl_ctx);
        ssl_ctx = nullptr;
    } else {
        for (X509 *ix : chain) SSL_CTX_add1_chain_cert(ssl_ctx, ix);
        if (default_flags & HTTP_SSL_FLAG_NEGOTIATE_CLIENT_CERT_) {
            if (X509_STORE *st = (X509_STORE *)tt_tls_get_x509_store(nullptr))
                SSL_CTX_set_cert_store(ssl_ctx, st);
            SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER, [](int, X509_STORE_CTX *) { return 1; });
        }
    }
    X509_free(cert);
    EVP_PKEY_free(pkey);
    for (X509 *ix : chain) X509_free(ix);
    return ssl_ctx;
}

void ensure_ssl_ctx_for_port(uint16_t port)
{
    std::vector<SslCertBinding> reg_all;
    ssl_reg_list_all(reg_all);
    std::vector<SslCertBinding> todo;
    {
        tt::SysvScopedLock lk(g_mu);
        for (auto it = g_ssl_certs.begin(); it != g_ssl_certs.end(); ) {
            if (it->ep.port != port) { ++it; continue; }
            bool in_reg = false;
            for (const auto &rb : reg_all) {
                if (rb.ep == it->ep) { in_reg = true; break; }
            }
            if (!in_reg) it = g_ssl_certs.erase(it);
            else ++it;
        }
        for (auto &rb : reg_all) {
            if (rb.ep.port != port || rb.hash.empty()) continue;
            bool fresh = false;
            for (const auto &b : g_ssl_certs) {
                if (b.ep == rb.ep && b.ssl_ctx && b.hash == rb.hash &&
                    b.store_name == rb.store_name && b.default_flags == rb.default_flags) {
                    fresh = true;
                    break;
                }
            }
            if (!fresh && tt::try_vec_grow(todo, todo.size() + 1)) todo.push_back(std::move(rb));
        }
    }
    for (auto &n : todo) {
        SSL_CTX *ctx = build_ssl_ctx_from_store(n.hash, n.store_name, n.default_flags);
        if (!ctx) continue;
        n.ssl_ctx = ctx;
        tt::SysvScopedLock lk(g_mu);
        bool updated = false;
        for (auto &b : g_ssl_certs) {
            if (b.ep == n.ep) {
                b = std::move(n);
                updated = true;
                break;
            }
        }
        if (!updated && tt::try_vec_grow(g_ssl_certs, g_ssl_certs.size() + 1))
            g_ssl_certs.push_back(std::move(n));
    }
}

SSL_CTX *find_ssl_ctx_locked(const sockaddr_storage &local_sa, uint16_t local_port)
{
    BindEndpoint exact = {};
    exact.port = local_port;
    if (local_sa.ss_family == AF_INET6) {
        exact.family = AF_INET6;
        memcpy(exact.addr6, &((const sockaddr_in6 *)&local_sa)->sin6_addr, 16);
    } else {
        exact.family = AF_INET;
        exact.addr4 = ((const sockaddr_in *)&local_sa)->sin_addr.s_addr;
    }
    for (const auto &b : g_ssl_certs)
        if (b.ssl_ctx && b.ep == exact) return b.ssl_ctx;
    static const uint8_t zero6[16] = {};
    for (const auto &b : g_ssl_certs) {
        if (!b.ssl_ctx || b.ep.port != local_port) continue;
        if (b.ep.family == AF_INET && b.ep.addr4 == htonl(INADDR_ANY)) return b.ssl_ctx;
        if (b.ep.family == AF_INET6 && memcmp(b.ep.addr6, zero6, 16) == 0) return b.ssl_ctx;
    }
    for (const auto &b : g_ssl_certs)
        if (b.ssl_ctx && b.ep.port == local_port) return b.ssl_ctx;
    return nullptr;
}

HttpListener *find_reusable_listener_ep_locked(const BindEndpoint &ep, bool https, bool &scheme_conflict)
{
    scheme_conflict = false;
    for (HttpListener *l : g_listeners) {
        if (l->ep == ep) {
            if (l->https != https) { scheme_conflict = true; return nullptr; }
            return l;
        }
    }
    if (ep.family == AF_INET) {
        for (HttpListener *l : g_listeners) {
            if (l->ep.family == AF_INET && l->ep.port == ep.port && l->ep.addr4 == htonl(INADDR_ANY)) {
                if (l->https != https) { scheme_conflict = true; return nullptr; }
                return l;
            }
        }
    } else if (ep.family == AF_INET6) {
        static const uint8_t zero6[16] = {};
        for (HttpListener *l : g_listeners) {
            if (l->ep.family == AF_INET6 && l->ep.port == ep.port && memcmp(l->ep.addr6, zero6, 16) == 0) {
                if (l->https != https) { scheme_conflict = true; return nullptr; }
                return l;
            }
        }
    }
    return nullptr;
}

ULONG acquire_listener_ep_locked(const BindEndpoint &ep, bool https, HttpListener **out)
{
    tt::KeepErrno ke;
    bool conflict = false;
    if (HttpListener *l = find_reusable_listener_ep_locked(ep, https, conflict)) {
        l->refs++;
        *out = l;
        return NO_ERROR;
    }
    if (conflict) return ERR_SHARING_VIOLATION;
    if (tt_ws2_tcp_ep_in_use(ep.family, ep.addr4, ep.addr6, ep.port))
        return ERR_SHARING_VIOLATION;
    if (!ensure_io_thread_locked()) return ERR_NOT_ENOUGH_MEMORY;

    int fd = socket(ep.family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return ERR_NOT_ENOUGH_MEMORY;

    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (ep.family == AF_INET6)
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);

    int rc;
    if (ep.family == AF_INET) {
        sockaddr_in sa = {};
        sa.sin_family = AF_INET;
        sa.sin_port = htons(ep.port);
        sa.sin_addr.s_addr = ep.addr4;
        rc = bind(fd, (const sockaddr *)&sa, sizeof sa);
    } else {
        sockaddr_in6 sa6 = {};
        sa6.sin6_family = AF_INET6;
        sa6.sin6_port = htons(ep.port);
        memcpy(&sa6.sin6_addr, ep.addr6, 16);
        rc = bind(fd, (const sockaddr *)&sa6, sizeof sa6);
    }
    if (rc < 0) {
        int e = errno;
        close(fd);
        if (e == EADDRINUSE && ep.family == AF_INET && ep.addr4 == htonl(INADDR_ANY)) {
            for (HttpListener *l : g_listeners) {
                if (l->ep.family == AF_INET && l->ep.port == ep.port && l->https == https) {
                    l->refs++;
                    *out = l;
                    return NO_ERROR;
                }
            }
        }
        if (e == EADDRINUSE) return ERR_SHARING_VIOLATION;
        if (e == EACCES) return ERR_ACCESS_DENIED;
        return ERR_INVALID_PARAMETER;
    }

    if (listen(fd, SOMAXCONN) < 0) {
        int e = errno;
        close(fd);
        if (e == EADDRINUSE) return ERR_SHARING_VIOLATION;
        if (e == EACCES) return ERR_ACCESS_DENIED;
        return ERR_INVALID_PARAMETER;
    }

    auto *l = new (std::nothrow) HttpListener();
    if (!l) {
        close(fd);
        return ERR_OUTOFMEMORY;
    }
    l->id = g_next_id++;
    l->fd = fd;
    l->ep = ep;
    l->https = https;
    l->refs = 1;
    if (!tt::try_vec_grow(g_listeners, g_listeners.size() + 1)) {
        delete l;
        close(fd);
        return ERR_OUTOFMEMORY;
    }
    g_listeners.push_back(l);
    wake_io_locked();
    *out = l;
    return NO_ERROR;
}

ULONG acquire_listeners_for_url_locked(const ParsedUrl &pu, HttpListener **out4, HttpListener **out6)
{
    *out4 = nullptr;
    *out6 = nullptr;
    ULONG err = acquire_listener_ep_locked(pu.bind_ep, pu.https, out4);
    if (err != NO_ERROR) return err;
    if (pu.host_kind == HostKind::StrongWildcard || pu.host_kind == HostKind::WeakWildcard) {
        BindEndpoint ep6 = {};
        ep6.family = AF_INET6;
        ep6.port = pu.port;
        HttpListener *l6 = nullptr;
        if (acquire_listener_ep_locked(ep6, pu.https, &l6) == NO_ERROR)
            *out6 = l6;
    }
    return NO_ERROR;
}

int release_listener_locked(HttpListener *l)
{
    if (!l) return -1;
    if (--l->refs > 0) return -1;
    int fd = l->fd;
    g_listeners.erase(std::remove(g_listeners.begin(), g_listeners.end(), l), g_listeners.end());
    delete l;
    return fd;
}

bool url_exists_locked(const std::string &canonical_key)
{
    for (HttpUrlReg *u : g_all_urls)
        if (u->url.canonical_key == canonical_key) return true;
    return false;
}

/* ================================================================== Request packing (HTTP_REQUEST_V2) */

inline size_t align_up(size_t n, size_t a) { return (n + a - 1) & ~(a - 1); }

size_t pack_win_sockaddr(const sockaddr_storage &ss, uint8_t out[28])
{
    if (ss.ss_family == AF_INET6) {
        const auto *s6 = (const sockaddr_in6 *)&ss;
        WIN_SOCKADDR_IN6_ w6 = {};
        w6.sin6_family = WIN_AF_INET6;
        w6.sin6_port = s6->sin6_port;
        w6.sin6_flowinfo = s6->sin6_flowinfo;
        memcpy(w6.sin6_addr, &s6->sin6_addr, 16);
        w6.sin6_scope_id = s6->sin6_scope_id;
        memcpy(out, &w6, sizeof w6);
        return sizeof w6;
    }
    const auto *s4 = (const sockaddr_in *)&ss;
    WIN_SOCKADDR_IN_ w4 = {};
    w4.sin_family = WIN_AF_INET;
    w4.sin_port = s4->sin_port;
    w4.sin_addr = s4->sin_addr.s_addr;
    memcpy(out, &w4, sizeof w4);
    return sizeof w4;
}

bool build_cooked_url_parts(const HttpConn *conn, std::vector<WCHAR> &full_w,
                            size_t &host_chars, size_t &path_chars, size_t &query_chars)
{
    std::string host = conn->req_canon_host.empty() ? "localhost" : conn->req_canon_host;
    if (conn->local_port) {
        char pbuf[16];
        snprintf(pbuf, sizeof pbuf, ":%u", (unsigned)conn->local_port);
        host += pbuf;
    }
    const std::string &abs_path = conn->req_norm_path.empty() ? std::string("/") : conn->req_norm_path;
    const std::string &query = conn->req_query;

    constexpr size_t MAX_COOKED_WCHARS = UINT16_MAX / sizeof(WCHAR);
    const char *scheme = conn->is_https ? "https://" : "http://";
    size_t total_est = conn->is_https ? 8 : 7;
    if (!tt::checked_add(total_est, host.size(), &total_est) ||
        !tt::checked_add(total_est, abs_path.size(), &total_est) ||
        !tt::checked_add(total_est, query.size(), &total_est) ||
        total_est > MAX_COOKED_WCHARS)
        return false;

    auto append_u8_as_w = [&](const std::string &s, size_t &out_n) -> bool {
        out_n = 0;
        if (s.empty()) return true;
        if (s.size() > (size_t)INT_MAX) return false;
        int n = tt_utf8_to_utf16(s.data(), (int)s.size(), nullptr, 0);
        if (n <= 0) return true;
        size_t prev = full_w.size();
        if ((size_t)n > MAX_COOKED_WCHARS - prev) return false;
        full_w.resize(prev + (size_t)n);
        tt_utf8_to_utf16(s.data(), (int)s.size(), full_w.data() + prev, n);
        out_n = (size_t)n;
        return true;
    };

    full_w.clear();
    if (!tt::try_alloc_probe(total_est * sizeof(WCHAR))) return false;
    full_w.reserve(total_est);
    size_t scheme_chars = 0;
    return append_u8_as_w(scheme, scheme_chars) &&
           append_u8_as_w(host, host_chars) &&
           append_u8_as_w(abs_path, path_chars) &&
           append_u8_as_w(query, query_chars);
}

/* Pack conn's parsed HTTP request into caller's (possibly unaligned) buffer.
 * Returns NO_ERROR or ERR_MORE_DATA (in which case ConnectionId & RequestId are written). */
ULONG pack_http_request_locked(HttpConn *conn, ULONG flags, void *out_buf, ULONG out_len, ULONG &bytes_out)
{
    if (!conn->req_id) conn->req_id = g_next_id++;

    if (conn->req_unknown_headers.size() > UINT16_MAX) return ERR_NOT_ENOUGH_MEMORY;

    std::vector<WCHAR> cooked_w;
    size_t host_chars = 0, path_chars = 0, query_chars = 0;
    if (!build_cooked_url_parts(conn, cooked_w, host_chars, path_chars, query_chars))
        return ERR_NOT_ENOUGH_MEMORY;

    uint8_t remote_sa[28], local_sa[28];
    size_t remote_sa_len = pack_win_sockaddr(conn->remote_addr, remote_sa);
    size_t local_sa_len = pack_win_sockaddr(conn->local_addr, local_sa);

    size_t off = sizeof(HTTP_REQUEST_V2_);
    auto add_off = [&](size_t n) -> bool { return tt::checked_add(off, n, &off); };
    auto align_off = [&](size_t a) -> bool {
        size_t t = 0;
        if (!tt::checked_add(off, a - 1, &t)) return false;
        off = t & ~(a - 1);
        return true;
    };

    size_t unk_arr_off = 0;
    if (!conn->req_unknown_headers.empty()) {
        if (!align_off(alignof(HTTP_UNKNOWN_HEADER_))) return ERR_NOT_ENOUGH_MEMORY;
        unk_arr_off = off;
        size_t unk_bytes = 0;
        if (!tt::checked_mul(conn->req_unknown_headers.size(), sizeof(HTTP_UNKNOWN_HEADER_), &unk_bytes) ||
            !add_off(unk_bytes))
            return ERR_NOT_ENOUGH_MEMORY;
    }

    if (!align_off(4)) return ERR_NOT_ENOUGH_MEMORY;
    size_t remote_addr_off = off;
    if (!add_off(remote_sa_len)) return ERR_NOT_ENOUGH_MEMORY;

    if (!align_off(4)) return ERR_NOT_ENOUGH_MEMORY;
    size_t local_addr_off = off;
    if (!add_off(local_sa_len)) return ERR_NOT_ENOUGH_MEMORY;

    if (!align_off(2)) return ERR_NOT_ENOUGH_MEMORY;
    size_t cooked_off = off;
    if (!add_off((cooked_w.size() + 1) * sizeof(WCHAR))) return ERR_NOT_ENOUGH_MEMORY;

    size_t unk_verb_off = 0;
    if (conn->req_verb == VerbUnknown && !conn->req_verb_str.empty()) {
        unk_verb_off = off;
        if (!add_off(conn->req_verb_str.size() + 1)) return ERR_NOT_ENOUGH_MEMORY;
    }

    size_t raw_url_off = off;
    if (!add_off(conn->req_raw_url.size() + 1)) return ERR_NOT_ENOUGH_MEMORY;

    size_t known_off[HdrRequestMaximum] = {};
    for (uint32_t i = 0; i < HdrRequestMaximum; i++) {
        if (conn->req_known_present[i]) {
            known_off[i] = off;
            if (!add_off(conn->req_known_headers[i].size() + 1)) return ERR_NOT_ENOUGH_MEMORY;
        }
    }

    size_t unk_cnt = conn->req_unknown_headers.size();
    size_t off_vec_bytes = 0;
    if (unk_cnt && (!tt::checked_mul(unk_cnt, sizeof(size_t) * 2, &off_vec_bytes) ||
                    !tt::try_alloc_probe(off_vec_bytes)))
        return ERR_NOT_ENOUGH_MEMORY;
    std::vector<size_t> unk_name_off(unk_cnt);
    std::vector<size_t> unk_val_off(unk_cnt);
    for (size_t i = 0; i < unk_cnt; i++) {
        unk_name_off[i] = off;
        if (!add_off(conn->req_unknown_headers[i].first.size() + 1)) return ERR_NOT_ENOUGH_MEMORY;
        unk_val_off[i] = off;
        if (!add_off(conn->req_unknown_headers[i].second.size() + 1)) return ERR_NOT_ENOUGH_MEMORY;
    }

    size_t base_needed = off;
    if (base_needed > UINT32_MAX) return ERR_NOT_ENOUGH_MEMORY;

    if (out_len < base_needed) {
        size_t zlen = std::min<size_t>(out_len, sizeof(HTTP_REQUEST_V2_));
        HTTP_REQUEST_V2_ partial = {};
        partial.v1.ConnectionId = conn->conn_id;
        partial.v1.RequestId = conn->req_id;
        if (!tt_poke_copy(out_buf, &partial, zlen)) return ERR_NOACCESS;
        bytes_out = (ULONG)base_needed;
        conn->req_state = ReqState::PendingRetry;
        return ERR_MORE_DATA;
    }

    size_t total_written = base_needed;
    size_t chunk_off = 0, data_off = 0, take = 0;
    if ((flags & (HTTP_RECV_REQ_COPY_BODY | HTTP_RECV_REQ_FLUSH_BODY)) && conn->decoded_avail() > 0) {
        size_t tmp_chunk = 0;
        if (tt::checked_add(base_needed, alignof(HTTP_DATA_CHUNK_) - 1, &tmp_chunk)) {
            chunk_off = tmp_chunk & ~(alignof(HTTP_DATA_CHUNK_) - 1);
            if (tt::checked_add(chunk_off, sizeof(HTTP_DATA_CHUNK_), &data_off) && out_len > data_off) {
                take = std::min<size_t>(conn->decoded_avail(), out_len - data_off);
                total_written = data_off + take;
            }
        }
    }

    /* Pack into a host bounce buffer and publish via fault-safe tt_poke_copy so a guest
     * unmap/protect on the native I/O thread or under g_mu cannot trigger tt_host_fault_fatal. */
    std::unique_ptr<BYTE[]> bounce(new (std::nothrow) BYTE[total_written]());
    if (!bounce) return ERR_NOT_ENOUGH_MEMORY;
    BYTE *dst = bounce.get();
    BYTE *guest_base = (BYTE *)out_buf;

    HTTP_REQUEST_V2_ req = {};
    req.v1.ConnectionId = conn->conn_id;
    req.v1.RequestId = conn->req_id;
    req.v1.UrlContext = conn->url_context;
    req.v1.Version.MajorVersion = conn->req_ver_major;
    req.v1.Version.MinorVersion = conn->req_ver_minor;
    req.v1.Verb = conn->req_verb;

    if (conn->req_verb == VerbUnknown && !conn->req_verb_str.empty()) {
        req.v1.UnknownVerbLength = (USHORT)std::min<size_t>(conn->req_verb_str.size(), UINT16_MAX);
        req.v1.pUnknownVerb = (const char *)(guest_base + unk_verb_off);
        memcpy(dst + unk_verb_off, conn->req_verb_str.data(), conn->req_verb_str.size());
        dst[unk_verb_off + conn->req_verb_str.size()] = 0;
    }

    req.v1.RawUrlLength = (USHORT)std::min<size_t>(conn->req_raw_url.size(), UINT16_MAX);
    req.v1.pRawUrl = (const char *)(guest_base + raw_url_off);
    memcpy(dst + raw_url_off, conn->req_raw_url.data(), conn->req_raw_url.size());
    dst[raw_url_off + conn->req_raw_url.size()] = 0;

    req.v1.CookedUrl.FullUrlLength     = (USHORT)(cooked_w.size() * sizeof(WCHAR));
    req.v1.CookedUrl.HostLength        = (USHORT)(host_chars * sizeof(WCHAR));
    req.v1.CookedUrl.AbsPathLength     = (USHORT)(path_chars * sizeof(WCHAR));
    req.v1.CookedUrl.QueryStringLength = (USHORT)(query_chars * sizeof(WCHAR));
    const size_t scheme_chars = conn->is_https ? 8 : 7;
    const WCHAR *full_ptr = (const WCHAR *)(guest_base + cooked_off);
    req.v1.CookedUrl.pFullUrl     = full_ptr;
    req.v1.CookedUrl.pHost        = full_ptr + scheme_chars;
    req.v1.CookedUrl.pAbsPath     = full_ptr + scheme_chars + host_chars;
    req.v1.CookedUrl.pQueryString = query_chars ? (full_ptr + scheme_chars + host_chars + path_chars) : nullptr;
    if (!cooked_w.empty()) memcpy(dst + cooked_off, cooked_w.data(), cooked_w.size() * sizeof(WCHAR));
    WCHAR nul_w = 0;
    memcpy(dst + cooked_off + cooked_w.size() * sizeof(WCHAR), &nul_w, sizeof nul_w);

    req.v1.Address.pRemoteAddress = guest_base + remote_addr_off;
    memcpy(dst + remote_addr_off, remote_sa, remote_sa_len);
    req.v1.Address.pLocalAddress = guest_base + local_addr_off;
    memcpy(dst + local_addr_off, local_sa, local_sa_len);

    for (uint32_t i = 0; i < HdrRequestMaximum; i++) {
        if (conn->req_known_present[i]) {
            const std::string &v = conn->req_known_headers[i];
            req.v1.Headers.KnownHeaders[i].RawValueLength = (USHORT)std::min<size_t>(v.size(), UINT16_MAX);
            req.v1.Headers.KnownHeaders[i].pRawValue = (const char *)(guest_base + known_off[i]);
            memcpy(dst + known_off[i], v.data(), v.size());
            dst[known_off[i] + v.size()] = 0;
        }
    }

    if (!conn->req_unknown_headers.empty()) {
        req.v1.Headers.UnknownHeaderCount = (USHORT)conn->req_unknown_headers.size();
        req.v1.Headers.pUnknownHeaders = (HTTP_UNKNOWN_HEADER_ *)(guest_base + unk_arr_off);
        for (size_t i = 0; i < conn->req_unknown_headers.size(); i++) {
            const std::string &nm = conn->req_unknown_headers[i].first;
            const std::string &vl = conn->req_unknown_headers[i].second;
            HTTP_UNKNOWN_HEADER_ uh = {};
            uh.NameLength = (USHORT)std::min<size_t>(nm.size(), UINT16_MAX);
            uh.RawValueLength = (USHORT)std::min<size_t>(vl.size(), UINT16_MAX);
            uh.pName = (const char *)(guest_base + unk_name_off[i]);
            uh.pRawValue = (const char *)(guest_base + unk_val_off[i]);
            memcpy(dst + unk_name_off[i], nm.data(), nm.size());
            dst[unk_name_off[i] + nm.size()] = 0;
            memcpy(dst + unk_val_off[i], vl.data(), vl.size());
            dst[unk_val_off[i] + vl.size()] = 0;
            memcpy(dst + unk_arr_off + i * sizeof uh, &uh, sizeof uh);
        }
    }

    if (take > 0) {
        HTTP_DATA_CHUNK_ ch = {};
        ch.DataChunkType = ChunkFromMemory;
        ch.FromMemory.pBuffer = guest_base + data_off;
        ch.FromMemory.BufferLength = (ULONG)take;
        memcpy(dst + chunk_off, &ch, sizeof ch);
        memcpy(dst + data_off, conn->decoded_data(), take);
        req.v1.EntityChunkCount = 1;
        req.v1.pEntityChunks = (HTTP_DATA_CHUNK_ *)(guest_base + chunk_off);
    }

    bool prov_more = conn->has_entity_body && (!conn->body_eof || conn->decoded_avail() > take);
    if (prov_more) req.v1.Flags |= HTTP_REQ_FLAG_MORE_ENTITY_BODY_EXISTS;
    req.v1.BytesReceived = conn->req_bytes_received;
    memcpy(dst, &req, sizeof req);

    if (!tt_poke_copy(out_buf, dst, total_written)) return ERR_NOACCESS;

    if (take > 0) {
        conn->decoded_consume(take);
        /* Decode any remaining bytes sitting in rx_buf now that decoded_body has space (H2) */
        AsyncDoneList no_ops;
        feed_body_from_rx_locked(conn, no_ops);
        wake_io_locked();
        bool final_more = conn->has_entity_body && (!conn->body_eof || conn->decoded_avail() > 0);
        if (final_more != prov_more) {
            if (final_more) req.v1.Flags |= HTTP_REQ_FLAG_MORE_ENTITY_BODY_EXISTS;
            else req.v1.Flags &= ~HTTP_REQ_FLAG_MORE_ENTITY_BODY_EXISTS;
            req.v1.BytesReceived = conn->req_bytes_received;
            if (!tt_poke_copy(out_buf, &req, sizeof req)) {
                if (conn->decoded_off >= take) {
                    conn->decoded_off -= take;
                    memcpy(&conn->decoded_body[conn->decoded_off], dst + data_off, take);
                } else {
                    size_t want_sz = 0;
                    if (tt::checked_add(conn->decoded_body.size(), take, &want_sz) &&
                        tt::try_str_reserve(conn->decoded_body, want_sz))
                        conn->decoded_body.insert(conn->decoded_off, reinterpret_cast<const char *>(dst + data_off), take);
                    else
                        conn->body_error = true;
                }
                return ERR_NOACCESS;
            }
        }
    }

    bytes_out = (ULONG)total_written;
    conn->req_state = ReqState::Active;
    return NO_ERROR;
}

/* ================================================================== HTTP/1.1 protocol engine */

/* Finalize TX completions/teardown after a flush loop under g_mu. */
FlushRes finish_flush_tx_locked(HttpConn *conn, AsyncDoneList &done)
{
    if (conn->tx_error) {
        while (!conn->tx_ops.empty()) {
            PendingOp *op = conn->tx_ops.front();
            conn->tx_ops.pop_front();
            complete_op_locked(op, ERR_NETNAME_DELETED, ST_CONNECTION_DISCONNECTED, 0, done);
        }
        destroy_conn_locked(conn, done);
        return FlushRes::DestroyedErr;
    }

    while (!conn->tx_ops.empty() && conn->tx_flushed >= conn->tx_ops.front()->tx_end_seq) {
        PendingOp *op = conn->tx_ops.front();
        conn->tx_ops.pop_front();
        complete_op_locked(op, NO_ERROR, 0, (ULONG)op->tx_target_bytes, done);
    }

    if (!conn->tx_has_pending()) {
        if (conn->req_state == ReqState::Finishing) {
            bool dead = finish_response_locked(conn, done);
            return dead ? FlushRes::DestroyedOk : FlushRes::Drained;
        }
        return FlushRes::Drained;
    }
    return FlushRes::Pending;
}

/* Flush pending tx_segs bytes via non-blocking send(); file segments pause when their 64 KiB buffer empties
 * so io_thread_main refills the next 64 KiB chunk outside g_mu. */
FlushRes flush_tx_locked(HttpConn *conn, AsyncDoneList &done)
{
    tt::KeepErrno ke;
    while (!conn->tx_segs.empty() && !conn->closing && !conn->tx_error && !conn->io_busy) {
        if (conn->ssl && conn->tls_handshaking) break;
        TxSegment &seg = conn->tx_segs.front();
        size_t avail = seg.mem_avail();
        if (avail > 0) {
            ssize_t n;
            if (conn->ssl) {
                int w;
                int se = SSL_ERROR_NONE;
                int saved_errno = 0;
                for (;;) {
                    ERR_clear_error();
                    errno = 0;
                    w = SSL_write(conn->ssl, seg.mem.data() + seg.mem_off, (int)std::min<size_t>(avail, (size_t)INT_MAX));
                    saved_errno = errno;
                    if (w > 0) break;
                    se = SSL_get_error(conn->ssl, w);
                    if (se == SSL_ERROR_SYSCALL && w < 0 && saved_errno == EINTR) continue;
                    break;
                }
                if (w > 0) {
                    conn->tls_wr_want_rd = false;
                    n = w;
                } else {
                    if (se == SSL_ERROR_WANT_WRITE) { conn->tls_wr_want_rd = false; break; }
                    if (se == SSL_ERROR_WANT_READ) { conn->tls_wr_want_rd = true; break; }
                    conn->tx_error = true;
                    break;
                }
            } else {
                do n = send(conn->fd, seg.mem.data() + seg.mem_off, avail, MSG_NOSIGNAL);
                while (n < 0 && errno == EINTR);
            }
            if (n > 0) {
                seg.mem_off += (size_t)n;
                conn->tx_flushed += (uint64_t)n;
                if (seg.mem_avail() == 0) {
                    seg.mem = tt::TryBuf();
                    seg.mem_off = 0;
                }
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            } else {
                conn->tx_error = true;
                break;
            }
        }
        if (seg.mem_avail() == 0) {
            if (seg.file_rem > 0) break;   /* needs 64 KiB pread refill outside g_mu */
            if (seg.fd >= 0) {
                schedule_fd_close_locked(seg.fd, false);
                seg.fd = -1;
            }
            conn->tx_segs.pop_front();
        }
    }

    return finish_flush_tx_locked(conn, done);
}

void send_simple_error_and_close_locked(HttpConn *conn, int code, const char *reason, AsyncDoneList &done)
{
    char date[64];
    format_http_date_header_buf(date, sizeof date);
    char resp[512];
    int n = snprintf(resp, sizeof resp,
                     "HTTP/1.1 %d %s\r\n%s"
                     "Content-Type: text/html; charset=utf-8\r\n"
                     "Content-Length: 0\r\n"
                     "Connection: close\r\n\r\n",
                     code, reason ? reason : "", date);
    size_t rlen = (n > 0) ? ((size_t)n < sizeof resp ? (size_t)n : sizeof resp - 1u) : 0u;
    if (!conn->tx_append_mem(resp, rlen)) {
        destroy_conn_locked(conn, done);
        return;
    }
    conn->tx_queued += rlen;
    conn->disconnect_after_tx = true;
    conn->req_state = ReqState::Finishing;
    /* Never dereference conn after flush_tx_locked: DestroyedOk/DestroyedErr freed conn (H1) */
    if (flush_tx_locked(conn, done) == FlushRes::Pending)
        wake_io_locked();
}

void decode_body_step_locked(HttpConn *conn)
{
    if (conn->body_eof || conn->body_error) return;

    if (conn->body_mode == BodyMode::None) {
        conn->body_eof = true;
    } else if (conn->body_mode == BodyMode::ContentLength) {
        size_t cap = conn->decoded_avail() < BODY_FLOW_HIGH_WATER ? BODY_FLOW_HIGH_WATER - conn->decoded_avail() : 0;
        size_t take = std::min<size_t>(conn->rx_avail(), (size_t)std::min<uint64_t>(conn->body_remaining, cap));
        if (take > 0) {
            if (!tt::try_str_reserve(conn->decoded_body, conn->decoded_body.size() + take)) {
                conn->body_error = true;
                return;
            }
            conn->decoded_body.append(conn->rx_data(), take);
            conn->rx_consume(take);
            conn->body_remaining -= take;
            conn->req_bytes_received += take;
        }
        if (conn->body_remaining == 0) conn->body_eof = true;
    } else if (conn->body_mode == BodyMode::Chunked) {
        for (;;) {
            if (conn->chunk_state == ChunkState::SizeLine) {
                size_t crlf_abs = conn->rx_buf.find("\r\n", conn->rx_pos);
                if (crlf_abs == std::string::npos) break;
                size_t crlf = crlf_abs - conn->rx_pos;
                if (crlf == 0) { conn->body_error = true; break; }
                const char *p = conn->rx_data();
                /* Forbid bare '\r', '\n', NUL, or control chars in chunk size/extension line (H7) */
                bool bad_ch = false;
                for (size_t i = 0; i < crlf; i++) {
                    unsigned char c = (unsigned char)p[i];
                    if ((c < 0x20 && c != '\t') || c >= 0x7F) { bad_ch = true; break; }
                }
                if (bad_ch) { conn->body_error = true; break; }
                /* Parse hex size before optional ';' extension (bounded to current line) */
                size_t end_hex = crlf;
                const char *semi = (const char *)memchr(p, ';', crlf);
                if (semi) end_hex = (size_t)(semi - p);
                while (end_hex > 0 && (p[end_hex - 1] == ' ' || p[end_hex - 1] == '\t')) end_hex--;
                if (end_hex == 0) { conn->body_error = true; break; }
                uint64_t sz = 0;
                bool ok = true;
                for (size_t i = 0; i < end_hex; i++) {
                    char c = p[i];
                    unsigned v = 0;
                    if (c >= '0' && c <= '9') v = (unsigned)(c - '0');
                    else if (c >= 'a' && c <= 'f') v = (unsigned)(c - 'a' + 10);
                    else if (c >= 'A' && c <= 'F') v = (unsigned)(c - 'A' + 10);
                    else { ok = false; break; }
                    if (sz > (UINT64_MAX - v) / 16) { ok = false; break; }
                    sz = (sz << 4) | v;
                }
                if (!ok) { conn->body_error = true; break; }
                conn->rx_consume(crlf + 2);
                conn->req_bytes_received += crlf + 2;
                if (sz == 0) {
                    conn->chunk_state = ChunkState::Trailers;
                } else {
                    conn->chunk_remaining = sz;
                    conn->chunk_state = ChunkState::Data;
                }
            } else if (conn->chunk_state == ChunkState::Data) {
                size_t cap = conn->decoded_avail() < BODY_FLOW_HIGH_WATER ? BODY_FLOW_HIGH_WATER - conn->decoded_avail() : 0;
                if (cap == 0) break;
                size_t take = std::min<size_t>(conn->rx_avail(), (size_t)std::min<uint64_t>(conn->chunk_remaining, cap));
                if (take == 0) break;
                if (!tt::try_str_reserve(conn->decoded_body, conn->decoded_body.size() + take)) {
                    conn->body_error = true;
                    break;
                }
                conn->decoded_body.append(conn->rx_data(), take);
                conn->rx_consume(take);
                conn->chunk_remaining -= take;
                conn->req_bytes_received += take;
                if (conn->chunk_remaining == 0) conn->chunk_state = ChunkState::DataCR;
            } else if (conn->chunk_state == ChunkState::DataCR) {
                if (conn->rx_avail() == 0) break;
                if (conn->rx_data()[0] != '\r') { conn->body_error = true; break; }
                conn->rx_consume(1);
                conn->req_bytes_received += 1;
                conn->chunk_state = ChunkState::DataLF;
            } else if (conn->chunk_state == ChunkState::DataLF) {
                if (conn->rx_avail() == 0) break;
                if (conn->rx_data()[0] != '\n') { conn->body_error = true; break; }
                conn->rx_consume(1);
                conn->req_bytes_received += 1;
                conn->chunk_state = ChunkState::SizeLine;
            } else if (conn->chunk_state == ChunkState::Trailers) {
                if (conn->rx_avail() >= 2 && conn->rx_data()[0] == '\r' && conn->rx_data()[1] == '\n') {
                    conn->rx_consume(2);
                    conn->req_bytes_received += 2;
                    conn->chunk_state = ChunkState::Done;
                    conn->body_eof = true;
                    break;
                }
                size_t crlf_abs = conn->rx_buf.find("\r\n", conn->rx_pos);
                if (crlf_abs == std::string::npos) break;
                size_t crlf = crlf_abs - conn->rx_pos;
                /* Validate trailer header syntax: <token> ':' value without bare CR/controls (H7) */
                const char *p = conn->rx_data();
                const char *colon_p = (const char *)memchr(p, ':', crlf);
                if (!colon_p || colon_p == p) {
                    conn->body_error = true;
                    break;
                }
                size_t colon = (size_t)(colon_p - p);
                bool valid_tr = true;
                for (size_t i = 0; i < colon; i++)
                    if (!is_token_char((unsigned char)p[i])) { valid_tr = false; break; }
                for (size_t i = colon + 1; valid_tr && i < crlf; i++) {
                    unsigned char c = (unsigned char)p[i];
                    if ((c < 0x20 && c != '\t') || c == 0x7F) { valid_tr = false; break; }
                }
                if (!valid_tr) { conn->body_error = true; break; }
                conn->trailer_count++;
                conn->trailer_bytes += crlf + 2;
                conn->rx_consume(crlf + 2);
                conn->req_bytes_received += crlf + 2;
            } else {
                conn->body_eof = true;
                break;
            }
        }
    }
}

void feed_body_from_rx_locked(HttpConn *conn, AsyncDoneList &done)
{
    for (;;) {
        size_t prev_rx = conn->rx_avail();
        size_t prev_dec = conn->decoded_avail();
        bool prev_eof = conn->body_eof;

        decode_body_step_locked(conn);

        /* Satisfy pending HttpReceiveRequestEntityBody ops incrementally (supports FILL_BUFFER > MAX_READ_BUF, H2) */
        while (!conn->body_ops.empty()) {
            PendingOp *op = conn->body_ops.front();
            if (op->sync_abandoned) {
                conn->body_ops.pop_front();
                op->sync_listed = false;
                op->sync_list = nullptr;
                sync_op_drop_locked(op);
                continue;
            }
            if (conn->body_error) {
                conn->body_ops.pop_front();
                complete_op_locked(op, ERR_NETNAME_DELETED, ST_CONNECTION_DISCONNECTED, 0, done);
                continue;
            }
            bool fill = (op->flags & HTTP_RECV_BODY_FILL_BUFFER) != 0;
            if (conn->decoded_avail() > 0 && op->buf_written < op->buf_len) {
                size_t take = std::min<size_t>(conn->decoded_avail(), op->buf_len - op->buf_written);
                if (!tt_poke_copy((BYTE *)op->buf + op->buf_written, conn->decoded_data(), take)) {
                    conn->body_ops.pop_front();
                    complete_op_locked(op, ERR_NOACCESS, ST_ACCESS_VIOLATION, 0, done);
                    continue;
                }
                conn->decoded_consume(take);
                op->buf_written += take;
                if (!fill || op->buf_written == op->buf_len || conn->body_eof) {
                    conn->body_ops.pop_front();
                    complete_op_locked(op, NO_ERROR, 0, (ULONG)op->buf_written, done);
                    continue;
                }
                /* FILL_BUFFER needs more bytes: break to outer loop so rx_buf decodes into decoded_body */
                break;
            }
            if (conn->body_eof) {
                conn->body_ops.pop_front();
                if (op->buf_written > 0)
                    complete_op_locked(op, NO_ERROR, 0, (ULONG)op->buf_written, done);
                else
                    complete_op_locked(op, ERR_HANDLE_EOF, ST_END_OF_FILE, 0, done);
                continue;
            }
            break;
        }

        if (conn->rx_avail() != prev_rx || conn->decoded_avail() != prev_dec || conn->body_eof != prev_eof)
            continue;

        /* Only declare premature EOF when no progress can be made AND decoded_body is not backpressured (H2) */
        if (conn->peer_eof && !conn->body_eof && !conn->body_error && conn->decoded_avail() < BODY_FLOW_HIGH_WATER) {
            conn->body_error = true;
            continue;
        }
        break;
    }
}

/* Route a parsed request to the best matching registered URL (strong '+' > exact > weak '*', longest path). */
HttpUrlReg *route_request_locked(const HttpConn *conn, bool &matched_inactive)
{
    matched_inactive = false;
    const std::string &req_host = conn->req_canon_host;
    const std::string &req_path = conn->req_norm_path;

    HttpUrlReg *best = nullptr;
    int best_tier = -1;       /* 2 = '+', 1 = exact, 0 = '*' */
    size_t best_plen = 0;

    for (HttpUrlReg *u : g_all_urls) {
        if (u->url.port != conn->local_port || u->url.https != conn->is_https) continue;
        int tier = -1;
        if (u->url.host_kind == HostKind::StrongWildcard) {
            tier = 2;
        } else if (u->url.host_kind == HostKind::Exact) {
            if (u->url.host_lower == req_host)
                tier = 1;
            else
                continue;
        } else {
            tier = 0;
        }

        size_t plen = match_path_prefix(u->url.path_lower, req_path);
        if (!plen) continue;

        if (tier > best_tier || (tier == best_tier && plen > best_plen)) {
            best = u;
            best_tier = tier;
            best_plen = plen;
        }
    }

    if (!best) return nullptr;

    HttpQueue *q = nullptr;
    bool active = true;
    if (best->v1_queue) {
        q = best->v1_queue;
        active = q->enabled && !q->shutdown && !q->closed;
    } else if (best->v2_group) {
        q = best->v2_group->queue;
        active = q && q->enabled && !q->shutdown && !q->closed &&
                 best->v2_group->enabled && (!best->v2_group->session || best->v2_group->session->enabled);
    }
    if (!q || !active) {
        matched_inactive = true;
        return nullptr;
    }
    return best;
}

void deliver_to_queue_locked(HttpConn *conn, HttpQueue *q, AsyncDoneList &done)
{
    conn->queue = q;
    conn->req_state = ReqState::Queued;
    while (!q->demand_ops.empty()) {
        PendingOp *dop = q->demand_ops.front();
        q->demand_ops.pop_front();
        complete_op_locked(dop, NO_ERROR, 0, 0, done);
    }
    while (!q->recv_ops.empty()) {
        PendingOp *op = q->recv_ops.front();
        q->recv_ops.pop_front();
        if (op->sync_abandoned) {
            op->sync_listed = false;
            op->sync_list = nullptr;
            sync_op_drop_locked(op);
            continue;
        }
        ULONG bytes = 0;
        ULONG err = pack_http_request_locked(conn, op->flags, op->buf, op->buf_len, bytes);
        if (err == ERR_NOACCESS) {
            complete_op_locked(op, ERR_NOACCESS, ST_ACCESS_VIOLATION, 0, done);
            continue;
        }
        DWORD nt = (err == ERR_MORE_DATA) ? ST_BUFFER_OVERFLOW : (err ? ST_CONNECTION_INVALID : 0);
        complete_op_locked(op, err, nt, bytes, done);
        return;
    }
    if (!tt::try_deque_push_ok(q->queued_conns)) {
        send_simple_error_and_close_locked(conn, 503, "Service Unavailable", done);
        return;
    }
    q->queued_conns.push_back(conn);
}

/* Incremental HTTP/1.1 request parser.
 * Returns: 1 = complete headers parsed, 0 = need more bytes,
 *         -1 = 400 Bad Request, -2 = 505 HTTP Version Not Supported, -3 = 501 Not Implemented. */
int try_parse_headers_locked(HttpConn *conn)
{
    if (conn->rx_pos > 0) {
        if (conn->rx_pos >= conn->rx_buf.size()) conn->rx_buf.clear();
        else conn->rx_buf.erase(0, conn->rx_pos);
        conn->rx_pos = 0;
    }
    const std::string &buf = conn->rx_buf;
    if (buf.empty()) return 0;

    /* Step 1: request line */
    size_t line_end = buf.find("\r\n");
    if (line_end == std::string::npos) return 0;
    if (line_end == 0) return -1;
    /* Reject bare '\r' or '\n' inside request line */
    for (size_t i = 0; i < line_end; i++)
        if (buf[i] == '\r' || buf[i] == '\n') return -1;

    size_t sp1 = buf.find(' ');
    if (sp1 == std::string::npos || sp1 == 0 || sp1 >= line_end) return -1;
    for (size_t i = 0; i < sp1; i++)
        if (!is_token_char((unsigned char)buf[i])) return -1;

    size_t sp2 = buf.find(' ', sp1 + 1);
    if (sp2 == std::string::npos || sp2 == sp1 + 1 || sp2 >= line_end) return -1;
    size_t url_len = sp2 - (sp1 + 1);
    for (size_t i = sp1 + 1; i < sp2; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c <= 0x20 || c >= 0x7F) return -1;
    }

    size_t ver_off = sp2 + 1;
    size_t ver_len = line_end - ver_off;
    if (ver_len != 8 || memcmp(buf.data() + ver_off, "HTTP/", 5) != 0 || buf[ver_off + 6] != '.') return -1;
    if (buf[ver_off + 5] < '0' || buf[ver_off + 5] > '9' || buf[ver_off + 7] < '0' || buf[ver_off + 7] > '9')
        return -1;
    uint64_t maj = (uint64_t)(buf[ver_off + 5] - '0');
    uint64_t minv = (uint64_t)(buf[ver_off + 7] - '0');
    /* Reject HTTP/0.x (400) and HTTP/2.x..9.x (505) on cleartext HTTP/1.1 connection (N1) */
    if (maj == 0) return -1;
    if (maj != 1) return -2;

    /* the header block's end, searched from where the last call stopped: its lines are parsed once it is all there
     * (bug: every recv re-parsed every line under g_mu, quadratic in a slow sender's headers) */
    if (buf.find("\r\n\r\n", std::max(conn->hdr_scan, line_end)) == std::string::npos) {
        conn->hdr_scan = buf.size() >= 3 ? buf.size() - 3 : 0;
        return 0;
    }

    /* Step 2: header lines */
    size_t pos = line_end + 2;
    struct RawHdr { size_t n_off, n_len, v_off, v_len; };
    std::vector<RawHdr> hdrs;
    if (!tt::try_vec_grow(hdrs, 16)) return -1;

    for (;;) {
        size_t eol = buf.find("\r\n", pos);
        if (eol == std::string::npos) return 0;
        if (eol == pos) {
            pos += 2;
            break;
        }
        size_t colon = buf.find(':', pos);
        if (colon == std::string::npos || colon >= eol || colon == pos) return -1;
        size_t n_end = colon;
        for (size_t i = pos; i < n_end; i++)
            if (!is_token_char((unsigned char)buf[i])) return -1;
        size_t v_start = colon + 1;
        while (v_start < eol && (buf[v_start] == ' ' || buf[v_start] == '\t')) v_start++;
        size_t v_end = eol;
        while (v_end > v_start && (buf[v_end - 1] == ' ' || buf[v_end - 1] == '\t')) v_end--;
        for (size_t i = v_start; i < v_end; i++) {
            unsigned char c = (unsigned char)buf[i];
            if (c < 0x20 && c != '\t') return -1;
            if (c == 0x7F) return -1;
        }
        if (hdrs.size() == hdrs.capacity()) {
            size_t next_cap = 0, need_bytes = 0;
            if (!tt::checked_mul(hdrs.capacity() ? hdrs.capacity() : (size_t)16, (size_t)2, &next_cap) ||
                !tt::checked_mul(next_cap, sizeof(RawHdr), &need_bytes) ||
                !tt::try_alloc_probe(need_bytes))
                return -1;
            hdrs.reserve(next_cap);
        }
        hdrs.push_back({ pos, n_end - pos, v_start, v_end - v_start });
        pos = eol + 2;
    }

    /* Populate parsed request on conn (probed growth under -fno-exceptions; enforce Windows HTTP_REQUEST_V2 USHORT ABI bounds) */
    if (url_len > UINT16_MAX) return -1;
    conn->reset_request();
    conn->req_verb = parse_verb(buf.data(), sp1);
    if (conn->req_verb == VerbUnknown) {
        if (!tt::try_str_reset_resize(conn->req_verb_str, sp1)) return -1;
        memcpy(conn->req_verb_str.data(), buf.data(), sp1);
    }
    if (!tt::try_str_reset_resize(conn->req_raw_url, url_len)) return -1;
    memcpy(conn->req_raw_url.data(), buf.data() + sp1 + 1, url_len);
    conn->req_ver_major = (USHORT)maj;
    conn->req_ver_minor = (USHORT)minv;

    size_t unk_count = 0;
    for (const RawHdr &h : hdrs)
        if (parse_req_header_id(buf.data() + h.n_off, h.n_len) >= HdrRequestMaximum) unk_count++;
    if (unk_count > UINT16_MAX) return -1;
    if (unk_count) {
        size_t ubytes = 0;
        if (!tt::checked_mul(unk_count, sizeof(std::pair<std::string, std::string>), &ubytes) ||
            !tt::try_alloc_probe(ubytes))
            return -1;
        conn->req_unknown_headers.reserve(unk_count);
    }

    bool seen_cl = false;
    uint64_t cl_val = 0;
    for (const RawHdr &h : hdrs) {
        uint32_t id = parse_req_header_id(buf.data() + h.n_off, h.n_len);
        std::string val;
        if (!tt::try_str_reset_resize(val, h.v_len)) return -1;
        if (h.v_len) memcpy(val.data(), buf.data() + h.v_off, h.v_len);
        if (id < HdrRequestMaximum) {
            /* Reject duplicate Host and duplicate Content-Length headers (H7) */
            if (id == HdrHost && conn->req_known_present[HdrHost]) return -1;
            if (id == HdrContentLength) {
                if (seen_cl) return -1;
                uint64_t v = 0;
                if (!parse_u64_strict(val.data(), val.size(), v)) return -1;
                seen_cl = true;
                cl_val = v;
            }
            if (!conn->req_known_present[id]) {
                conn->req_known_present[id] = true;
                conn->req_known_headers[id] = std::move(val);
            } else {
                size_t want = 0;
                if (!tt::checked_add(conn->req_known_headers[id].size(), (size_t)2, &want) ||
                    !tt::checked_add(want, val.size(), &want) ||
                    !tt::try_str_reserve(conn->req_known_headers[id], want))
                    return -1;
                conn->req_known_headers[id] += (id == HdrCookie) ? "; " : ", ";
                conn->req_known_headers[id] += val;
            }
        } else {
            std::string nm;
            if (!tt::try_str_reset_resize(nm, h.n_len)) return -1;
            if (h.n_len) memcpy(nm.data(), buf.data() + h.n_off, h.n_len);
            if (!tt::try_vec_grow(conn->req_unknown_headers, conn->req_unknown_headers.size() + 1)) return -1;
            conn->req_unknown_headers.emplace_back(std::move(nm), std::move(val));
        }
    }

    /* Validate request-target, Host authority + port match, and normalize dot-segments (M5) */
    auto copy_slice = [](std::string &dst, const std::string &src, size_t off, size_t len) -> bool {
        if (!tt::try_str_reset_resize(dst, len)) return false;
        if (len) memcpy(dst.data(), src.data() + off, len);
        return true;
    };
    std::string raw_path;
    if (!conn->req_raw_url.empty() && conn->req_raw_url[0] == '/') {
        if (conn->req_ver_minor >= 1 && !conn->req_known_present[HdrHost]) return -1;
        if (conn->req_known_present[HdrHost]) {
            uint16_t req_port = conn->local_port;
            bool has_port = false;
            if (!validate_authority(conn->req_known_headers[HdrHost], conn->local_port,
                                    conn->req_canon_host, req_port, has_port))
                return -1;
            if (has_port && req_port != conn->local_port) return -1;
        } else {
            conn->req_canon_host = "localhost";
        }
        size_t q = conn->req_raw_url.find('?');
        if (q != std::string::npos) {
            if (!copy_slice(raw_path, conn->req_raw_url, 0, q) ||
                !copy_slice(conn->req_query, conn->req_raw_url, q, conn->req_raw_url.size() - q))
                return -1;
        } else {
            if (!copy_slice(raw_path, conn->req_raw_url, 0, conn->req_raw_url.size())) return -1;
        }
        if (!normalize_abs_path(raw_path, conn->req_norm_path)) return -1;
    } else if (conn->req_raw_url.size() >= 7 && iequals(conn->req_raw_url.data(), 7, "http://", 7)) {
        size_t slash = conn->req_raw_url.find('/', 7);
        size_t qmark = conn->req_raw_url.find('?', 7);
        size_t hend = std::min(slash, qmark);
        std::string auth;
        size_t auth_len = (hend == std::string::npos) ? (conn->req_raw_url.size() - 7) : (hend - 7);
        if (!copy_slice(auth, conn->req_raw_url, 7, auth_len)) return -1;
        uint16_t req_port = conn->local_port;
        bool has_port = false;
        if (!validate_authority(auth, conn->local_port, conn->req_canon_host, req_port, has_port))
            return -1;
        if (has_port && req_port != conn->local_port) return -1;
        if (slash != std::string::npos && slash < qmark) {
            if (qmark != std::string::npos) {
                if (!copy_slice(raw_path, conn->req_raw_url, slash, qmark - slash) ||
                    !copy_slice(conn->req_query, conn->req_raw_url, qmark, conn->req_raw_url.size() - qmark))
                    return -1;
            } else {
                if (!copy_slice(raw_path, conn->req_raw_url, slash, conn->req_raw_url.size() - slash)) return -1;
            }
        } else {
            raw_path = "/";
            if (qmark != std::string::npos &&
                !copy_slice(conn->req_query, conn->req_raw_url, qmark, conn->req_raw_url.size() - qmark))
                return -1;
        }
        if (!normalize_abs_path(raw_path, conn->req_norm_path)) return -1;
    } else if (conn->req_verb == VerbOPTIONS && conn->req_raw_url == "*") {
        if (conn->req_known_present[HdrHost]) {
            uint16_t req_port = conn->local_port;
            bool has_port = false;
            if (!validate_authority(conn->req_known_headers[HdrHost], conn->local_port,
                                    conn->req_canon_host, req_port, has_port))
                return -1;
            if (has_port && req_port != conn->local_port) return -1;
        } else if (conn->req_ver_minor >= 1) {
            return -1;
        } else {
            conn->req_canon_host = "localhost";
        }
        conn->req_norm_path = "/";
    } else {
        return -1;
    }

    /* Enforce genuine Windows HTTP_COOKED_URL::FullUrlLength USHORT ABI bound (<= 32767 WCHARs) */
    {
        size_t host_len = conn->req_canon_host.empty() ? 9 : conn->req_canon_host.size();
        size_t port_len = 0;
        if (conn->local_port) {
            char pbuf[16];
            port_len = (size_t)snprintf(pbuf, sizeof pbuf, ":%u", (unsigned)conn->local_port);
        }
        size_t path_len = conn->req_norm_path.empty() ? 1 : conn->req_norm_path.size();
        size_t cooked_chars = conn->is_https ? 8 : 7;
        if (!tt::checked_add(cooked_chars, host_len, &cooked_chars) ||
            !tt::checked_add(cooked_chars, port_len, &cooked_chars) ||
            !tt::checked_add(cooked_chars, path_len, &cooked_chars) ||
            !tt::checked_add(cooked_chars, conn->req_query.size(), &cooked_chars) ||
            cooked_chars > UINT16_MAX / sizeof(WCHAR))
            return -1;
    }

    /* Keep-alive policy */
    if (conn->req_ver_minor >= 1) {
        conn->keep_alive = !(conn->req_known_present[HdrConnection] &&
                             header_has_token_ci(conn->req_known_headers[HdrConnection], "close"));
    } else {
        conn->keep_alive = conn->req_known_present[HdrConnection] &&
                           header_has_token_ci(conn->req_known_headers[HdrConnection], "keep-alive");
    }

    /* Framing: reject CL + TE smuggling and unsupported/non-final Transfer-Encoding (H7) */
    if (conn->req_known_present[HdrTransferEncoding]) {
        if (seen_cl) return -1;
        const std::string &te = conn->req_known_headers[HdrTransferEncoding];
        /* Split comma-separated codings; only sole coding "chunked" is supported */
        size_t count = 0;
        bool any_chunked = false, last_chunked = false;
        size_t i = 0, n = te.size();
        while (i <= n) {
            size_t comma = te.find(',', i);
            size_t end = (comma == std::string::npos) ? n : comma;
            size_t a = i, b = end;
            while (a < b && (te[a] == ' ' || te[a] == '\t')) a++;
            while (b > a && (te[b - 1] == ' ' || te[b - 1] == '\t')) b--;
            if (a == b) return -1;
            bool is_ch = iequals_lit(te.data() + a, b - a, "chunked");
            if (is_ch) any_chunked = true;
            last_chunked = is_ch;
            count++;
            if (comma == std::string::npos) break;
            i = comma + 1;
        }
        if (!count) return -1;
        if (!last_chunked) return any_chunked ? -1 : -3;
        if (count != 1) return -3;
        conn->body_mode = BodyMode::Chunked;
        conn->has_entity_body = true;
        conn->chunk_state = ChunkState::SizeLine;
    } else if (seen_cl) {
        conn->body_mode = (cl_val > 0) ? BodyMode::ContentLength : BodyMode::None;
        conn->body_remaining = cl_val;
        conn->has_entity_body = (cl_val > 0);
        if (cl_val == 0) conn->body_eof = true;
    } else {
        conn->body_mode = BodyMode::None;
        conn->has_entity_body = false;
        conn->body_eof = true;
    }

    if (conn->req_known_present[HdrExpect] &&
        iequals_lit(conn->req_known_headers[HdrExpect].data(), conn->req_known_headers[HdrExpect].size(), "100-continue"))
        conn->expect_100_continue = true;

    conn->rx_consume(pos);
    conn->req_bytes_received = pos;
    return 1;
}

/* A time limit for a URL: its group's, its queue's, its session's; 0 is the default */
USHORT time_limit_locked(const HttpUrlReg *reg, const HttpQueue *q, USHORT HTTP_TIMEOUT_LIMIT_INFO_::*limit)
{
    const HttpUrlGroup *g = reg->v2_group;
    const HTTP_TIMEOUT_LIMIT_INFO_ *from[] = { g ? &g->timeouts : nullptr, &q->timeouts, g && g->session ? &g->session->timeouts : nullptr };
    for (const HTTP_TIMEOUT_LIMIT_INFO_ *t : from)
        if (t && (t->Flags & 1) && t->*limit) return t->*limit;
    return HTTP_DEFAULT_LIMIT_S;
}

/* What a connection that wants input waits for. Returns the milliseconds that are left, -1 = no limit now */
int64_t wait_left_locked(HttpConn *c, bool want_in, int64_t now)
{
    int wait = WaitNone;
    uint64_t mark = 0;
    if (!want_in) {}
    else if (c->req_state == ReqState::ReadingHeaders) wait = c->rx_avail() ? WaitHeader : WaitIdle;
    else if (!c->body_eof && !c->body_error && c->req_state != ReqState::Finishing) {
        wait = WaitBody;
        mark = c->req_bytes_received + c->rx_avail();   /* every piece of the body starts the time again */
    }
    if (wait != c->wait || mark != c->wait_mark) {
        c->wait = wait;
        c->wait_mark = mark;
        c->wait_since_ms = now;
    }
    if (wait == WaitNone) return -1;
    return std::max<int64_t>(0, c->wait_since_ms + (int64_t)c->limit_s[wait] * 1000 - now);
}

void process_conn_rx_locked(HttpConn *conn, AsyncDoneList &done)
{
    if (conn->closing) return;

    if (conn->req_state == ReqState::ReadingHeaders) {
        int pr = try_parse_headers_locked(conn);
        if (pr == -1) {
            send_simple_error_and_close_locked(conn, 400, "Bad Request", done);
            return;
        }
        if (pr == -2) {
            send_simple_error_and_close_locked(conn, 505, "HTTP Version Not Supported", done);
            return;
        }
        if (pr == -3) {
            send_simple_error_and_close_locked(conn, 501, "Not Implemented", done);
            return;
        }
        if (pr == 0) {
            if (conn->peer_eof) destroy_conn_locked(conn, done);
            return;
        }

        /* Complete headers parsed! Route to matching URL registration. */
        bool matched_inactive = false;
        HttpUrlReg *reg = route_request_locked(conn, matched_inactive);
        if (!reg) {
            if (matched_inactive)
                send_simple_error_and_close_locked(conn, 503, "Service Unavailable", done);
            else
                send_simple_error_and_close_locked(conn, 404, "Not Found", done);
            return;
        }

        HttpQueue *q = reg->v1_queue ? reg->v1_queue : reg->v2_group->queue;
        conn->wait = WaitNone;
        conn->limit_s[WaitIdle] = time_limit_locked(reg, q, &HTTP_TIMEOUT_LIMIT_INFO_::IdleConnection);
        conn->limit_s[WaitHeader] = time_limit_locked(reg, q, &HTTP_TIMEOUT_LIMIT_INFO_::HeaderWait);
        conn->limit_s[WaitBody] = time_limit_locked(reg, q, &HTTP_TIMEOUT_LIMIT_INFO_::EntityBody);
        drop_abandoned_front_locked(q->recv_ops);
        if (q->queued_conns.size() >= q->max_queue_len && q->recv_ops.empty()) {
            send_simple_error_and_close_locked(conn, 503, "Service Unavailable", done);
            return;
        }

        conn->url_context = reg->context;
        if (conn->expect_100_continue && !conn->sent_100_continue && conn->req_ver_major == 1 && conn->req_ver_minor >= 1) {
            conn->sent_100_continue = true;
            if (!conn->tx_append_mem("HTTP/1.1 100 Continue\r\n\r\n", 25)) {
                destroy_conn_locked(conn, done);
                return;
            }
            conn->tx_queued += 25;
            FlushRes fr = flush_tx_locked(conn, done);
            if (fr == FlushRes::DestroyedOk || fr == FlushRes::DestroyedErr) return;
        }

        /* Decode any entity body bytes already received in rx_buf */
        feed_body_from_rx_locked(conn, done);
        deliver_to_queue_locked(conn, q, done);
    } else if (conn->req_state == ReqState::Queued || conn->req_state == ReqState::PendingRetry ||
               conn->req_state == ReqState::Active || conn->req_state == ReqState::SendingMore) {
        feed_body_from_rx_locked(conn, done);
    }
}

/* Returns true if conn was destroyed, false if kept alive for the next request. */
bool finish_response_locked(HttpConn *conn, AsyncDoneList &done)
{
    /* Fail any leftover RecvBody waiters on this finished request */
    while (!conn->body_ops.empty()) {
        PendingOp *op = conn->body_ops.front();
        conn->body_ops.pop_front();
        complete_op_locked(op, ERR_CONNECTION_INVALID, ST_CONNECTION_INVALID, 0, done);
    }

    bool can_keep_alive = conn->keep_alive && !conn->disconnect_after_tx && !conn->close_after_response &&
                          !conn->peer_eof && !conn->body_error && conn->body_eof;
    if (!can_keep_alive) {
        if (conn->ssl) {
            destroy_conn_locked(conn, done);
            return true;
        }
        if (conn->fd >= 0) {
            { tt::KeepErrno ke; shutdown(conn->fd, SHUT_WR); }
            if (!conn->peer_eof && g_io_running && !g_io_stopping && g_draining_fds.size() < 256 &&
                tt::try_hash_insert_probe(g_draining_fds)) {
                /* Drain peer bytes after FIN until peer closes (or 2s) so Linux won't RST on late writes. */
                g_draining_fds[conn->fd] = { mono_ms() + 2000, 0 };
                conn->fd = -1;
                wake_io_locked();
            }
        }
        destroy_conn_locked(conn, done);
        return true;
    }

    uint64_t cid = conn->conn_id;
    conn->reset_request();
    process_conn_rx_locked(conn, done);
    /* process_conn_rx_locked may have destroyed conn on malformed pipelined request */
    bool still_alive = (g_conns.find(cid) != g_conns.end());
    if (still_alive) wake_io_locked();
    return !still_alive;
}

void finish_conn_teardown_locked(HttpConn *conn)
{
    tt::KeepErrno ke;
    if (conn->ssl) {
        ERR_clear_error();
        SSL_shutdown(conn->ssl);
        ERR_clear_error();
        SSL_free(conn->ssl);
        conn->ssl = nullptr;
    }
    int fd = conn->fd;
    conn->fd = -1;
    schedule_fd_close_locked(fd, false);
}

void conn_unref_locked(HttpConn *conn)
{
    if (--conn->refs == 0) delete conn;
}

void destroy_conn_locked(HttpConn *conn, AsyncDoneList &done)
{
    if (conn->closing) return;
    conn->closing = true;

    if (conn->queue) {
        auto &qc = conn->queue->queued_conns;
        qc.erase(std::remove(qc.begin(), qc.end(), conn), qc.end());
        conn->queue = nullptr;
    }

    while (!conn->body_ops.empty()) {
        PendingOp *op = conn->body_ops.front();
        conn->body_ops.pop_front();
        complete_op_locked(op, ERR_NETNAME_DELETED, ST_CONNECTION_DISCONNECTED, 0, done);
    }
    while (!conn->tx_ops.empty()) {
        PendingOp *op = conn->tx_ops.front();
        conn->tx_ops.pop_front();
        complete_op_locked(op, ERR_NETNAME_DELETED, ST_CONNECTION_DISCONNECTED, 0, done);
    }
    while (!conn->disc_ops.empty()) {
        PendingOp *op = conn->disc_ops.front();
        conn->disc_ops.pop_front();
        complete_op_locked(op, NO_ERROR, 0, 0, done);
    }

    for (auto &seg : conn->tx_segs) {
        if (seg.fd >= 0) {
            schedule_fd_close_locked(seg.fd, false);
            seg.fd = -1;
        }
    }
    g_conns.erase(conn->conn_id);
    if (!conn->io_busy) finish_conn_teardown_locked(conn);
    conn_unref_locked(conn);
}

/* Flush pending TX on the I/O thread, executing TLS SSL_write off g_mu so crypto never stalls workers. */
FlushRes flush_tx_io(HttpConn *conn, OptSysvLock &lk, char *io_buf, size_t io_buf_sz, AsyncDoneList &done)
{
    if (!conn->ssl) return flush_tx_locked(conn, done);
    conn->refs++;
    while (!conn->tx_segs.empty() && !conn->closing && !conn->tx_error && !conn->tls_handshaking && !g_io_stop) {
        TxSegment &seg = conn->tx_segs.front();
        size_t avail = seg.mem_avail();
        if (avail > 0) {
            if (!done.empty()) {
                unlock_and_flush_done(*lk, done);
                lk.emplace(g_mu);
                if (conn->closing || conn->tx_error || conn->tx_segs.empty() || g_io_stop) break;
            }
            TxSegment &seg_cur = conn->tx_segs.front();
            size_t avail_cur = seg_cur.mem_avail();
            if (avail_cur > 0) {
                size_t chunk = std::min<size_t>(avail_cur, std::min<size_t>(io_buf_sz, (size_t)INT_MAX));
                memcpy(io_buf, seg_cur.mem.data() + seg_cur.mem_off, chunk);
                SSL *ssl = conn->ssl;
                conn->io_busy = true;
                lk.reset();
                int w;
                int se = SSL_ERROR_NONE;
                int saved_errno = 0;
                for (;;) {
                    ERR_clear_error();
                    errno = 0;
                    w = SSL_write(ssl, io_buf, (int)chunk);
                    saved_errno = errno;
                    if (w > 0) break;
                    se = SSL_get_error(ssl, w);
                    if (se == SSL_ERROR_SYSCALL && w < 0 && saved_errno == EINTR) continue;
                    break;
                }
                lk.emplace(g_mu);
                conn->io_busy = false;
                if (conn->closing) {
                    finish_conn_teardown_locked(conn);
                    conn_unref_locked(conn);
                    return FlushRes::DestroyedErr;
                }
                if (w > 0) {
                    conn->tls_wr_want_rd = false;
                    TxSegment &seg_after = conn->tx_segs.front();
                    seg_after.mem_off += (size_t)w;
                    conn->tx_flushed += (uint64_t)w;
                    if (seg_after.mem_avail() == 0) {
                        seg_after.mem = tt::TryBuf();
                        seg_after.mem_off = 0;
                    }
                } else {
                    if (se == SSL_ERROR_WANT_WRITE) { conn->tls_wr_want_rd = false; break; }
                    if (se == SSL_ERROR_WANT_READ) { conn->tls_wr_want_rd = true; break; }
                    conn->tx_error = true;
                    break;
                }
            }
        }
        if (!conn->tx_segs.empty() && conn->tx_segs.front().mem_avail() == 0) {
            TxSegment &seg_done = conn->tx_segs.front();
            if (seg_done.file_rem > 0) break;   /* needs 64 KiB pread refill outside g_mu */
            if (seg_done.fd >= 0) {
                schedule_fd_close_locked(seg_done.fd, false);
                seg_done.fd = -1;
            }
            conn->tx_segs.pop_front();
        }
    }
    if (conn->closing) {
        finish_conn_teardown_locked(conn);
        conn_unref_locked(conn);
        return FlushRes::DestroyedErr;
    }
    FlushRes fr = finish_flush_tx_locked(conn, done);
    conn_unref_locked(conn);
    return fr;
}

void accept_on_listener_locked(HttpListener *l)
{
    for (;;) {
        sockaddr_storage peer = {};
        socklen_t plen = sizeof peer;
        int cfd = accept4(l->fd, (sockaddr *)&peer, &plen, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) g_accept_resume_ms = mono_ms() + 100;
            break;
        }
        int one = 1;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);

        constexpr size_t conn_probe = sizeof(HttpConn) + 3u * 512u +
            (sizeof(TxSegment) > 512u ? sizeof(TxSegment) : 512u) + 4u * 32u * sizeof(void *);
        auto *conn = tt::try_alloc_probe(conn_probe) ? new (std::nothrow) HttpConn() : nullptr;
        if (!conn) {
            close(cfd);
            continue;
        }
        conn->fd = cfd;
        conn->conn_id = g_next_id++;
        conn->local_port = l->ep.port;
        conn->remote_addr = peer;
        socklen_t llen = sizeof conn->local_addr;
        if (getsockname(cfd, (sockaddr *)&conn->local_addr, &llen) < 0)
            conn->local_addr = {};
        if (l->https) {
            SSL_CTX *ctx = find_ssl_ctx_locked(conn->local_addr, conn->local_port);
            SSL *ssl = ctx ? SSL_new(ctx) : nullptr;
            if (!ssl || SSL_set_fd(ssl, cfd) != 1) {
                if (ssl) SSL_free(ssl);
                delete conn;
                close(cfd);
                continue;
            }
            SSL_set_accept_state(ssl);
            conn->is_https = true;
            conn->ssl = ssl;
            conn->tls_handshaking = true;
            conn->tls_hs_want_read = true;
            conn->tls_hs_want_write = false;
        }
        if (!tt::try_hash_insert_probe(g_conns)) {
            if (conn->ssl) SSL_free(conn->ssl);
            delete conn;
            close(cfd);
            continue;
        }
        g_conns[conn->conn_id] = conn;
    }
}

HttpListener *find_listener_by_id_fd_locked(uint64_t id, int fd)
{
    for (HttpListener *l : g_listeners)
        if (l->id == id && l->fd == fd) return l;
    return nullptr;
}

HttpConn *find_conn_by_id_fd_locked(uint64_t id, int fd)
{
    auto it = g_conns.find(id);
    return (it != g_conns.end() && it->second->fd == fd) ? it->second : nullptr;
}

void *io_thread_main(void *)
{
    std::vector<pollfd> pfds;
    std::vector<int> pfd_kind;       /* 0 = wake, 1 = listener, 2 = conn */
    std::vector<uint64_t> pfd_id;    /* monotonic listener->id / conn->conn_id (H6) */
    AsyncDoneList done;
    /* Reusable heap I/O buffer keeps io_thread_main() stack frame < 4 KiB (H20-S5-01). */
    std::unique_ptr<char[]> io_heap(new (std::nothrow) char[FILE_STREAM_CHUNK]);
    char io_fallback[2048];
    char *io_buf = io_heap ? io_heap.get() : io_fallback;
    const size_t io_buf_sz = io_heap ? FILE_STREAM_CHUNK : sizeof(io_fallback);

    for (;;) {
        pfds.clear();
        pfd_kind.clear();
        pfd_id.clear();

        OptSysvLock lk(std::in_place, g_mu);
        if (!g_fds_to_close.empty()) {
            for (int fd : g_fds_to_close) close(fd);
            g_fds_to_close.clear();
            pthread_cond_broadcast(&g_io_cv);
        }
        if (g_io_stop) break;

        /* Drain any buffered rx_buf -> decoded_body when backpressure cleared (H2) */
        for (const auto &kv : g_conns) {
            HttpConn *c = kv.second;
            if (!c->closing && c->req_state != ReqState::ReadingHeaders &&
                !c->body_eof && !c->body_error && c->rx_avail() > 0 &&
                c->decoded_avail() < BODY_FLOW_HIGH_WATER) {
                feed_body_from_rx_locked(c, done);
            }
        }
        if (!done.empty()) {
            unlock_and_flush_done(*lk, done);
            continue;
        }

        /* Refill streamed 64 KiB file segments outside g_mu BEFORE building pfds so EAGAIN arms POLLOUT. */
        bool has_more_refills = false;
        {
            struct FileRefill { uint64_t cid; int cfd, ffd; uint64_t off; size_t want; };
            std::vector<FileRefill> refills;
            for (const auto &kv : g_conns) {
                HttpConn *c = kv.second;
                if (!c->tx_error && !c->closing && c->tx_needs_file_refill()) {
                    const TxSegment &seg = c->tx_segs.front();
                    size_t want = (size_t)std::min<uint64_t>(seg.file_rem, io_buf_sz);
                    if (tt::try_vec_grow(refills, refills.size() + 1))
                        refills.push_back({ c->conn_id, c->fd, seg.fd, seg.file_off, want });
                    else
                        has_more_refills = true;
                }
            }
            if (!refills.empty()) {
                bool flushed_done = false;
                for (int burst = 0; burst < 8 && !refills.empty() && !g_io_stop; burst++) {
                    lk.reset();
                    struct RefillRes { uint64_t cid; int cfd, ffd; uint64_t off; ssize_t got; tt::TryBuf data; };
                    std::vector<RefillRes> results;
                    (void)tt::try_vec_grow(results, refills.size());
                    for (const auto &rf : refills) {
                        if (!tt::try_vec_grow(results, results.size() + 1)) break;
                        RefillRes res{ rf.cid, rf.cfd, rf.ffd, rf.off, -1, tt::TryBuf() };
                        ssize_t got = tt_pread_some(rf.ffd, io_buf, rf.want, rf.off);
                        if (got > 0 && res.data.append(io_buf, (size_t)got)) res.got = got;
                        else res.got = -1;
                        results.push_back(std::move(res));
                    }
                    refills.clear();
                    lk.emplace(g_mu);
                    for (auto &res : results) {
                        HttpConn *c = find_conn_by_id_fd_locked(res.cid, res.cfd);
                        if (!c || c->closing || c->tx_error || !c->tx_needs_file_refill()) continue;
                        TxSegment &seg = c->tx_segs.front();
                        if (seg.fd != res.ffd || seg.file_off != res.off) continue;
                        if (res.got <= 0) {
                            c->tx_error = true;
                        } else {
                            seg.mem = std::move(res.data);
                            seg.mem_off = 0;
                            seg.file_off += (uint64_t)res.got;
                            seg.file_rem -= (uint64_t)res.got;
                        }
                        FlushRes fr = flush_tx_io(c, lk, io_buf, io_buf_sz, done);
                        if (g_io_stop) break;
                        if (fr == FlushRes::Pending && c->tx_needs_file_refill()) {
                            const TxSegment &ns = c->tx_segs.front();
                            size_t want = (size_t)std::min<uint64_t>(ns.file_rem, io_buf_sz);
                            if (tt::try_vec_grow(refills, refills.size() + 1))
                                refills.push_back({ c->conn_id, c->fd, ns.fd, ns.file_off, want });
                            else
                                has_more_refills = true;
                        }
                    }
                    if (!done.empty()) {
                        unlock_and_flush_done(*lk, done);
                        flushed_done = true;
                        break;
                    }
                }
                if (flushed_done) continue;
                has_more_refills = has_more_refills || !refills.empty();
            }
        }

        auto push_pfd = [&](int fd, short ev, int kind, uint64_t id) -> bool {
            if (!tt::try_vec_grow(pfds, pfds.size() + 1) ||
                !tt::try_vec_grow(pfd_kind, pfd_kind.size() + 1) ||
                !tt::try_vec_grow(pfd_id, pfd_id.size() + 1))
                return false;
            pfds.push_back({ fd, ev, 0 });
            pfd_kind.push_back(kind);
            pfd_id.push_back(id);
            return true;
        };

        int poll_ms = has_more_refills ? 0 : -1;
        if (!push_pfd(g_wake_fd, POLLIN, 0, 0)) {
            if (poll_ms < 0 || poll_ms > 50) poll_ms = 50;
        }
        if (g_accept_resume_ms) {
            int64_t left = g_accept_resume_ms - mono_ms();
            if (left > 0) {
                int lim = left > INT_MAX ? INT_MAX : (int)left;
                if (poll_ms < 0 || lim < poll_ms) poll_ms = lim;
            } else {
                g_accept_resume_ms = 0;
            }
        }
        if (!g_draining_fds.empty()) {
            int64_t now = mono_ms();
            for (auto it = g_draining_fds.begin(); it != g_draining_fds.end(); ) {
                int64_t left = it->second.deadline_ms - now;
                if (left <= 0) {
                    close(it->first);
                    it = g_draining_fds.erase(it);
                } else {
                    int lim = left > INT_MAX ? INT_MAX : (int)left;
                    if (poll_ms < 0 || lim < poll_ms) poll_ms = lim;
                    if (!push_pfd(it->first, POLLIN, 3, (uint64_t)(uint32_t)it->first)) {
                        if (poll_ms < 0 || poll_ms > 50) poll_ms = 50;
                    }
                    ++it;
                }
            }
        }
        for (HttpListener *l : g_listeners) {
            if (g_accept_resume_ms) break;
            if (!push_pfd(l->fd, POLLIN, 1, l->id)) {
                if (poll_ms < 0 || poll_ms > 50) poll_ms = 50;
                break;
            }
        }
        auto conn_want_in = [](const HttpConn *c) -> bool {
            if (c->peer_eof || c->closing) return false;
            bool reading_line = (c->req_state == ReqState::ReadingHeaders) ||
                (c->body_mode == BodyMode::Chunked && !c->body_eof && !c->body_error &&
                 (c->chunk_state == ChunkState::SizeLine || c->chunk_state == ChunkState::Trailers));
            if (reading_line) return true;
            if (!c->body_eof && !c->body_error)
                return (c->decoded_avail() < BODY_FLOW_HIGH_WATER) && (c->rx_avail() < BODY_FLOW_HIGH_WATER);
            return c->rx_avail() < BODY_FLOW_HIGH_WATER;
        };
        std::vector<HttpConn *> expired;
        bool expired_oom = false;
        const int64_t now_ms = g_conns.empty() ? 0 : mono_ms();
        for (const auto &kv : g_conns) {
            HttpConn *c = kv.second;
            short ev = 0;
            bool want_in = conn_want_in(c);
            if (c->ssl && c->tls_handshaking) {
                want_in = c->tls_hs_want_read || !c->tls_hs_want_write;
                int64_t left = wait_left_locked(c, true, now_ms);
                if (left == 0) {
                    if (tt::try_vec_grow(expired, expired.size() + 1)) expired.push_back(c);
                    else expired_oom = true;
                    continue;
                }
                if (left > 0 && (poll_ms < 0 || left < poll_ms)) poll_ms = (int)left;
                if (want_in) ev |= POLLIN;
                if (c->tls_hs_want_write) ev |= POLLOUT;
            } else {
                int64_t left = wait_left_locked(c, want_in, now_ms);
                if (left == 0) {
                    if (tt::try_vec_grow(expired, expired.size() + 1)) expired.push_back(c);
                    else expired_oom = true;
                    continue;
                }
                if (left > 0 && (poll_ms < 0 || left < poll_ms)) poll_ms = (int)left;
                if (want_in && c->ssl && SSL_pending(c->ssl) > 0) poll_ms = 0;
                bool want_out = c->tx_has_pending() && !c->tx_needs_file_refill() && !c->tx_error && !c->closing;
                if (want_in || (c->ssl && c->tls_wr_want_rd)) ev |= POLLIN;
                if ((want_out && !(c->ssl && c->tls_wr_want_rd)) || (c->ssl && c->tls_rd_want_wr)) ev |= POLLOUT;
            }
            if (ev != 0 && !push_pfd(c->fd, ev, 2, c->conn_id)) {
                if (poll_ms < 0 || poll_ms > 50) poll_ms = 50;
            }
        }
        if (!expired.empty() || expired_oom) {
            for (HttpConn *c : expired) destroy_conn_locked(c, done);
            if (expired_oom) {
                for (;;) {
                    HttpConn *victim = nullptr;
                    for (const auto &kv : g_conns) {
                        HttpConn *c = kv.second;
                        if (c->closing) continue;
                        bool wi = (c->ssl && c->tls_handshaking) ? true : conn_want_in(c);
                        if (wait_left_locked(c, wi, now_ms) == 0) { victim = c; break; }
                    }
                    if (!victim) break;
                    destroy_conn_locked(victim, done);
                }
            }
            unlock_and_flush_done(*lk, done);
            continue;
        }
        lk.reset();

        int pr = poll(pfds.data(), (nfds_t)pfds.size(), poll_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            /* Abnormal poll() exit: drain g_fds_to_close and exit through final cleanup (H4) */
            tt::SysvScopedLock elk(g_mu);
            for (int fd : g_fds_to_close) close(fd);
            g_fds_to_close.clear();
            for (const auto &kv : g_draining_fds) close(kv.first);
            g_draining_fds.clear();
            pthread_cond_broadcast(&g_io_cv);
            break;
        }

        lk.emplace(g_mu);
        if (!g_fds_to_close.empty()) {
            for (int fd : g_fds_to_close) close(fd);
            g_fds_to_close.clear();
            pthread_cond_broadcast(&g_io_cv);
        }
        if (g_io_stop) break;

        for (size_t i = 0; i < pfds.size() && !g_io_stop; i++) {
            short rev = pfds[i].revents;
            if (!rev && pfd_kind[i] != 2) continue;
            if (pfd_kind[i] == 0) {
                drain_eventfd(g_wake_fd);
                g_wake_pending = false;
            } else if (pfd_kind[i] == 1) {
                if (rev & POLLNVAL) continue;
                HttpListener *l = find_listener_by_id_fd_locked(pfd_id[i], pfds[i].fd);
                if (l) accept_on_listener_locked(l);
            } else if (pfd_kind[i] == 2) {
                uint64_t cid = pfd_id[i];
                int cfd = pfds[i].fd;
                HttpConn *c = find_conn_by_id_fd_locked(cid, cfd);
                if (!c) continue;
                if (!rev && !(c->ssl && !c->tls_handshaking && SSL_pending(c->ssl) > 0)) continue;

                if (rev & POLLNVAL) {
                    destroy_conn_locked(c, done);
                    continue;
                }

                if (c->ssl && c->tls_handshaking) {
                    if (!done.empty()) {
                        c->refs++;
                        unlock_and_flush_done(*lk, done);
                        lk.emplace(g_mu);
                        bool gone = c->closing || g_io_stop;
                        conn_unref_locked(c);
                        if (gone) continue;
                    }
                    SSL *ssl = c->ssl;
                    c->refs++;
                    c->io_busy = true;
                    lk.reset();
                    int hr;
                    int se = SSL_ERROR_NONE;
                    int saved_errno = 0;
                    for (;;) {
                        ERR_clear_error();
                        errno = 0;
                        hr = SSL_accept(ssl);
                        saved_errno = errno;
                        if (hr == 1) break;
                        se = SSL_get_error(ssl, hr);
                        if (se == SSL_ERROR_SYSCALL && hr < 0 && saved_errno == EINTR) continue;
                        break;
                    }
                    std::vector<uint8_t> cert_der;
                    bool has_cert = false;
                    ULONG cert_flags = 0;
                    if (hr == 1) {
                        if (X509 *peer_x = SSL_get1_peer_certificate(ssl)) {
                            unsigned char *der = nullptr;
                            int n = i2d_X509(peer_x, &der);
                            if (n > 0 && der) {
                                cert_der.assign(der, der + n);
                                has_cert = true;
                                long vr = SSL_get_verify_result(ssl);
                                cert_flags = (vr == X509_V_OK) ? 0u : 0x800B0109u /* CERT_E_UNTRUSTEDROOT */;
                            }
                            OPENSSL_free(der);
                            X509_free(peer_x);
                        }
                    }
                    lk.emplace(g_mu);
                    c->io_busy = false;
                    if (c->closing) {
                        finish_conn_teardown_locked(c);
                        conn_unref_locked(c);
                        continue;
                    }
                    conn_unref_locked(c);
                    if (g_io_stop) break;
                    if (hr == 1) {
                        c->tls_handshaking = false;
                        c->tls_hs_want_read = false;
                        c->tls_hs_want_write = false;
                        c->tls_rd_want_wr = false;
                        c->tls_wr_want_rd = false;
                        if (has_cert) {
                            c->client_cert_der = std::move(cert_der);
                            c->has_client_cert = true;
                            c->client_cert_flags = cert_flags;
                        }
                        rev |= POLLIN;
                    } else {
                        if (se == SSL_ERROR_WANT_READ) { c->tls_hs_want_read = true; c->tls_hs_want_write = false; }
                        else if (se == SSL_ERROR_WANT_WRITE) { c->tls_hs_want_write = true; c->tls_hs_want_read = false; }
                        else destroy_conn_locked(c, done);
                        continue;
                    }
                }

                if ((rev & POLLOUT) || ((rev & POLLIN) && c->ssl && c->tls_wr_want_rd)) {
                    FlushRes fr = flush_tx_io(c, lk, io_buf, io_buf_sz, done);
                    if (fr == FlushRes::DestroyedOk || fr == FlushRes::DestroyedErr) continue;
                    if (g_io_stop) break;
                }

                bool can_read_more = (c->req_state == ReqState::ReadingHeaders) ||
                    (c->body_mode == BodyMode::Chunked && !c->body_eof && !c->body_error &&
                     (c->chunk_state == ChunkState::SizeLine || c->chunk_state == ChunkState::Trailers)) ||
                    (c->rx_avail() < BODY_FLOW_HIGH_WATER &&
                     (c->body_eof || c->body_error || c->decoded_avail() < BODY_FLOW_HIGH_WATER));
                bool do_read = (rev & (POLLIN | POLLHUP | POLLERR)) ||
                               ((rev & POLLOUT) && c->ssl && c->tls_rd_want_wr) ||
                               (c->ssl && SSL_pending(c->ssl) > 0 && can_read_more);
                if (do_read) {
                    const size_t recv_cap = std::min<size_t>(io_buf_sz, 16384);
                    size_t burst_rx = 0;
                    for (;;) {
                        if (!done.empty()) {
                            c->refs++;
                            unlock_and_flush_done(*lk, done);
                            lk.emplace(g_mu);
                            bool gone = c->closing || g_io_stop;
                            conn_unref_locked(c);
                            if (gone) break;
                        }
                        SSL *ssl = c->ssl;
                        int rfd = c->fd;
                        c->refs++;
                        c->io_busy = true;
                        lk.reset();
                        ssize_t r = -1;
                        int sr = 0;
                        int se = SSL_ERROR_NONE;
                        int saved_errno = 0;
                        if (ssl) {
                            for (;;) {
                                ERR_clear_error();
                                errno = 0;
                                sr = SSL_read(ssl, io_buf, (int)recv_cap);
                                saved_errno = errno;
                                if (sr > 0) break;
                                se = SSL_get_error(ssl, sr);
                                if (se == SSL_ERROR_SYSCALL && sr < 0 && saved_errno == EINTR) continue;
                                break;
                            }
                        } else {
                            do r = recv(rfd, io_buf, recv_cap, 0); while (r < 0 && errno == EINTR);
                            saved_errno = errno;
                        }
                        lk.emplace(g_mu);
                        c->io_busy = false;
                        if (c->closing) {
                            finish_conn_teardown_locked(c);
                            conn_unref_locked(c);
                            break;
                        }
                        conn_unref_locked(c);
                        if (ssl) {
                            if (sr > 0) {
                                c->tls_rd_want_wr = false;
                                r = sr;
                            } else {
                                if (se == SSL_ERROR_WANT_READ) { c->tls_rd_want_wr = false; break; }
                                if (se == SSL_ERROR_WANT_WRITE) { c->tls_rd_want_wr = true; break; }
                                if (se == SSL_ERROR_ZERO_RETURN || (sr == 0 && se == SSL_ERROR_SYSCALL && saved_errno == 0)) {
                                    r = 0;
                                } else {
                                    c->body_error = true;
                                    destroy_conn_locked(c, done);
                                    break;
                                }
                            }
                        }
                        if (r > 0) {
                            if (!tt::try_str_reserve(c->rx_buf, c->rx_buf.size() + (size_t)r)) {
                                c->body_error = true;
                                destroy_conn_locked(c, done);
                                break;
                            }
                            c->rx_buf.append(io_buf, (size_t)r);
                            burst_rx += (size_t)r;
                            process_conn_rx_locked(c, done);
                            if (g_io_stop || !find_conn_by_id_fd_locked(cid, cfd)) break;
                            bool reading_line = (c->req_state == ReqState::ReadingHeaders) ||
                                (c->body_mode == BodyMode::Chunked && !c->body_eof && !c->body_error &&
                                 (c->chunk_state == ChunkState::SizeLine || c->chunk_state == ChunkState::Trailers));
                            if (reading_line) {
                                if (burst_rx >= 65536) break;
                            } else if (c->rx_avail() >= BODY_FLOW_HIGH_WATER || c->decoded_avail() >= BODY_FLOW_HIGH_WATER) {
                                break;
                            }
                        } else if (r == 0) {
                            c->peer_eof = true;
                            if (c->req_state == ReqState::ReadingHeaders) {
                                destroy_conn_locked(c, done);
                            } else if (!c->body_eof) {
                                /* Feed rx_buf first; only flag body_error if undecodable & not full (H2) */
                                feed_body_from_rx_locked(c, done);
                            }
                            break;
                        } else {
                            if (saved_errno == EAGAIN || saved_errno == EWOULDBLOCK) break;
                            c->body_error = true;
                            destroy_conn_locked(c, done);
                            break;
                        }
                    }
                }
            } else if (pfd_kind[i] == 3) {
                int dfd = pfds[i].fd;
                auto it = g_draining_fds.find(dfd);
                if (it == g_draining_fds.end()) continue;
                bool done_drain = (rev & (POLLNVAL | POLLERR)) != 0;
                if (!done_drain && (rev & (POLLIN | POLLHUP))) {
                    const size_t drain_cap = std::min<size_t>(io_buf_sz, 4096);
                    for (int iter = 0; iter < MAX_DRAIN_ITERS_PER_TICK; iter++) {
                        ssize_t r;
                        do r = recv(dfd, io_buf, drain_cap, 0); while (r < 0 && errno == EINTR);
                        if (r > 0) {
                            it->second.drained += (size_t)r;
                            if (it->second.drained >= MAX_DRAIN_BYTES) {
                                done_drain = true;
                                break;
                            }
                            continue;
                        }
                        if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) done_drain = true;
                        break;
                    }
                }
                if (done_drain) {
                    close(dfd);
                    g_draining_fds.erase(it);
                }
            }
        }
        unlock_and_flush_done(*lk, done);
    }

    /* Final drain in case g_fds_to_close received entries while stopping (H4) */
    tt::SysvScopedLock flk(g_mu);
    if (!g_fds_to_close.empty()) {
        for (int fd : g_fds_to_close) close(fd);
        g_fds_to_close.clear();
        pthread_cond_broadcast(&g_io_cv);
    }
    for (const auto &kv : g_draining_fds) close(kv.first);
    g_draining_fds.clear();
    unlock_and_flush_done(flk, done);
    {
        tt::SysvScopedLock xlk(g_mu);
        if (g_io_stopping) {
            if (g_io_abandoned) {
                pthread_detach(pthread_self());
                finish_io_stop_locked();
            } else {
                g_io_exited = true;
                pthread_cond_broadcast(&g_io_cv);
            }
        } else {
            pthread_detach(pthread_self());
            finish_io_stop_locked();
        }
    }
    return nullptr;
}

/* ================================================================== Queue / Group / Session helpers */

tt::Ref get_queue_obj(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) return {};
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != TT_HTTP_QUEUE_KIND) return {};
    return o;
}

HttpQueue *queue_of(tt_object *o)
{
    return (o && o->type == TT_OBJ_CUSTOM && o->u.custom.kind == TT_HTTP_QUEUE_KIND)
               ? (HttpQueue *)o->u.custom.data
               : nullptr;
}

HttpServerSession *find_session_locked(uint64_t id)
{
    for (HttpServerSession *s : g_sessions)
        if (s->id == id) return s;
    return nullptr;
}

HttpUrlGroup *find_group_locked(uint64_t id)
{
    for (HttpUrlGroup *g : g_groups)
        if (g->id == id) return g;
    return nullptr;
}

HttpConn *find_conn_by_req_locked(HttpQueue *q, uint64_t req_id)
{
    if (req_id == HTTP_NULL_ID_) return nullptr;
    for (const auto &kv : g_conns)
        if (kv.second->queue == q && kv.second->req_id == req_id) return kv.second;
    return nullptr;
}

void cancel_queue_ops_locked(HttpQueue *q, void *ov, uint64_t only_issuer, AsyncDoneList &done, bool &any, bool thread_exit = false)
{
    auto sweep = [&](std::deque<PendingOp *> &list, bool check_queue) {
        for (auto it = list.begin(); it != list.end();) {
            PendingOp *op = *it;
            if (op->sync_abandoned) {
                it = list.erase(it);
                op->sync_listed = false;
                op->sync_list = nullptr;
                sync_op_drop_locked(op);
                continue;
            }
            bool match = (!check_queue || op->queue == q) && (!ov || op->ov == ov) && (!only_issuer || op->issuer == only_issuer);
            /* CancelIo (only_issuer != 0) or CancelIoEx(h, ov) only targets matching ops;
             * CancelIoEx(h, NULL) / shutdown cancels all; thread_exit also unlinks dying stack-local sync ops. */
            if (match && (ov || !only_issuer || op->ov || thread_exit)) {
                it = list.erase(it);
                if (thread_exit && !op->ov) {
                    op->sync_listed = false;
                    op->sync_list = nullptr;
                    op->sync_done = true;
                    if (op->sync_efd >= 0) {
                        tt::KeepErrno ke;
                        close(op->sync_efd);
                        op->sync_efd = -1;
                    }
                    sync_op_drop_locked(op);
                } else {
                    complete_op_locked(op, ERR_OPERATION_ABORTED, ST_CANCELLED, 0, done);
                }
                any = true;
            } else {
                ++it;
            }
        }
    };
    sweep(q->recv_ops, false);
    sweep(q->demand_ops, false);
    for (const auto &kv : g_conns) {
        HttpConn *c = kv.second;
        sweep(c->disc_ops, true);
        if (c->queue != q) continue;
        sweep(c->body_ops, false);
        sweep(c->tx_ops, false);
    }
}

void remove_url_reg_locked(HttpUrlReg *reg, std::vector<int> &fds_to_close)
{
    tt::KeepErrno ke;
    g_all_urls.erase(std::remove(g_all_urls.begin(), g_all_urls.end(), reg), g_all_urls.end());
    int lfd = release_listener_locked(reg->listener);
    if (lfd >= 0) {
        if (tt::try_vec_grow(fds_to_close, fds_to_close.size() + 1)) fds_to_close.push_back(lfd);
        else close(lfd);
    }
    int lfd6 = release_listener_locked(reg->listener6);
    if (lfd6 >= 0) {
        if (tt::try_vec_grow(fds_to_close, fds_to_close.size() + 1)) fds_to_close.push_back(lfd6);
        else close(lfd6);
    }
    delete reg;
}

void close_fds_sync_locked(const std::vector<int> &fds)
{
    if (fds.empty()) return;
    tt::KeepErrno ke;
    if (!g_io_running || pthread_equal(pthread_self(), g_io_thread)) {
        for (int fd : fds) close(fd);
        return;
    }
    size_t want_fds = 0;
    if (!tt::checked_add(g_fds_to_close.size(), fds.size(), &want_fds) ||
        !tt::try_vec_grow(g_fds_to_close, want_fds)) {
        for (int fd : fds) close(fd);
        return;
    }
    for (int fd : fds) g_fds_to_close.push_back(fd);
    wake_io_locked();
    while (g_io_running && !g_fds_to_close.empty() && !tt_process_only_exiter())
        tt_cond_wait_look(&g_io_cv, &g_mu);
    if (!g_io_running && !g_fds_to_close.empty()) {
        for (int fd : g_fds_to_close) close(fd);
        g_fds_to_close.clear();
    }
}

void maybe_stop_io_thread_locked(OptSysvLock &lk);

void http_queue_last_close(void *data)
{
    auto *q = (HttpQueue *)data;
    AsyncDoneList done;
    std::vector<int> fds_to_close;

    OptSysvLock lk(std::in_place, g_mu);
    q->shutdown = true;
    q->closed = true;
    bool any = false;
    cancel_queue_ops_locked(q, nullptr, 0, done, any);

    for (HttpUrlGroup *g : g_groups)
        if (g->queue == q) g->queue = nullptr;

    for (HttpUrlReg *u : q->v1_urls)
        remove_url_reg_locked(u, fds_to_close);
    q->v1_urls.clear();

    std::vector<HttpConn *> owned;
    bool owned_oom = false;
    for (const auto &kv : g_conns) {
        if (kv.second->queue == q) {
            if (tt::try_vec_grow(owned, owned.size() + 1)) owned.push_back(kv.second);
            else { owned_oom = true; break; }
        }
    }
    for (HttpConn *c : owned)
        destroy_conn_locked(c, done);
    if (owned_oom) {
        for (;;) {
            HttpConn *victim = nullptr;
            for (const auto &kv : g_conns)
                if (kv.second->queue == q) { victim = kv.second; break; }
            if (!victim) break;
            destroy_conn_locked(victim, done);
        }
    }

    q->queued_conns.clear();
    size_t before_q = g_queues.size();
    g_queues.erase(std::remove(g_queues.begin(), g_queues.end(), q), g_queues.end());
    uint32_t removed_q = (uint32_t)(before_q - g_queues.size());
    close_fds_sync_locked(fds_to_close);
    maybe_stop_io_thread_locked(lk);
    wait_flush_barrier_locked();
    unlock_and_flush_done(*lk, done);
    if (removed_q) __atomic_sub_fetch(&g_http_queue_count, removed_q, __ATOMIC_RELEASE);
}

void http_queue_destroy(void *data)
{
    delete (HttpQueue *)data;
}

void close_url_group_locked(HttpUrlGroup *g, std::vector<int> &fds_to_close)
{
    if (g->session) {
        auto &sg = g->session->groups;
        sg.erase(std::remove(sg.begin(), sg.end(), g), sg.end());
    }
    for (HttpUrlReg *u : g->urls)
        remove_url_reg_locked(u, fds_to_close);
    g->urls.clear();
    g_groups.erase(std::remove(g_groups.begin(), g_groups.end(), g), g_groups.end());
    delete g;
}

static ULONG trybuf_append_guest(tt::TryBuf &buf, const void *src, size_t len)
{
    if (!len) return NO_ERROR;
    size_t old_sz = buf.size(), need = 0;
    if (!tt::checked_add(old_sz, len, &need)) return ERR_NOT_ENOUGH_MEMORY;
    if (!buf.resize(need)) return ERR_NOT_ENOUGH_MEMORY;
    if (!tt_peek_copy(buf.data() + old_sz, src, len)) {
        buf.resize(old_sz);
        return ERR_NOACCESS;
    }
    return NO_ERROR;
}

/* Prepare response entity chunks OUTSIDE g_mu: inline memory chunks via fallible TryBuf,
 * file-handle chunks streamed in 64 KiB increments via a dup'd fd (no 128 MiB cap or full-file RAM slurp). */
ULONG prepare_tx_chunks(HttpQueue *q, USHORT count, const void *chunks_raw, std::deque<TxSegment> &out_segs, uint64_t &out_total)
{
    tt::KeepErrno ke;
    out_total = 0;
    if (count > 0 && !chunks_raw) return ERR_INVALID_PARAMETER;
    if (count > 0 && !tt_mem_readable(chunks_raw, (size_t)count * sizeof(HTTP_DATA_CHUNK_)))
        return ERR_NOACCESS;
    const BYTE *cp = (const BYTE *)chunks_raw;
    for (USHORT i = 0; i < count; i++) {
        HTTP_DATA_CHUNK_ ch;
        if (!tt_peek_copy(&ch, cp + (size_t)i * sizeof ch, sizeof ch))
            return ERR_NOACCESS;
        if (ch.DataChunkType == ChunkFromMemory) {
            if (ch.FromMemory.BufferLength > 0 && !ch.FromMemory.pBuffer)
                return ERR_INVALID_PARAMETER;
            if (!tt::checked_add(out_total, (uint64_t)ch.FromMemory.BufferLength, &out_total))
                return ERR_NOT_ENOUGH_MEMORY;
            if (ch.FromMemory.BufferLength > 0) {
                if (!out_segs.empty() && out_segs.back().fd < 0) {
                    ULONG ae = trybuf_append_guest(out_segs.back().mem, ch.FromMemory.pBuffer, ch.FromMemory.BufferLength);
                    if (ae != NO_ERROR) return ae;
                } else {
                    TxSegment seg;
                    ULONG ae = trybuf_append_guest(seg.mem, ch.FromMemory.pBuffer, ch.FromMemory.BufferLength);
                    if (ae != NO_ERROR) return ae;
                    if (!tt::try_deque_push_ok(out_segs))
                        return ERR_NOT_ENOUGH_MEMORY;
                    out_segs.push_back(std::move(seg));
                }
            }
        } else if (ch.DataChunkType == ChunkFromFileHandle) {
            DWORD hacc = 0;
            tt::Ref f = tt_ref_rights(ch.FromFileHandle.FileHandle, TT_OBJ_FILE, &hacc);
            /* Reject sockets, pipes, directories, and non-regular files (M3) */
            if (!f || f->u.file.fd < 0 || f->u.file.sock || f->u.file.pipe || f->u.file.is_dir)
                return ERR_INVALID_HANDLE;
            DWORD eff = hacc ? hacc : f->u.file.access;
            if (eff && !(eff & 0x0001u /* FILE_READ_DATA */))
                return ERR_ACCESS_DENIED;
            int fd = f->u.file.fd;
            uint64_t off = ch.FromFileHandle.ByteRange.StartingOffset;
            uint64_t len = ch.FromFileHandle.ByteRange.Length;
            struct stat st = {};
            if (fstat(fd, &st) < 0) return tt_errno_to_win(errno);
            if (!S_ISREG(st.st_mode)) return ERR_INVALID_HANDLE;
            uint64_t fsize = st.st_size > 0 ? (uint64_t)st.st_size : 0;
            if (off > fsize) return ERR_INVALID_PARAMETER;
            if (len == HTTP_BYTE_RANGE_TO_EOF_) {
                len = fsize - off;
            } else if (len > fsize - off) {
                return ERR_INVALID_PARAMETER;
            }
            if (!tt::checked_add(out_total, len, &out_total))
                return ERR_NOT_ENOUGH_MEMORY;
            if (len) {
                size_t first = (size_t)std::min<uint64_t>(len, FILE_STREAM_CHUNK);
                std::unique_ptr<char[]> chunk(new (std::nothrow) char[first]);
                if (!chunk) return ERR_NOT_ENOUGH_MEMORY;
                ssize_t got = tt_pread_some(fd, chunk.get(), first, off);
                if (got < 0) return errno == EBADF ? ERR_ACCESS_DENIED : tt_errno_to_win(errno);
                if ((size_t)got < first) return ERR_HANDLE_EOF;
                TxSegment seg;
                if (!seg.mem.append(chunk.get(), (size_t)got))
                    return ERR_NOT_ENOUGH_MEMORY;
                if (len > (uint64_t)got) {
                    int dfd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
                    if (dfd < 0) return tt_errno_to_win(errno);
                    seg.fd = dfd;
                    seg.file_off = off + (uint64_t)got;
                    seg.file_rem = len - (uint64_t)got;
                }
                if (!tt::try_deque_push_ok(out_segs)) return ERR_NOT_ENOUGH_MEMORY;
                out_segs.push_back(std::move(seg));
            }
        } else if (ch.DataChunkType == ChunkFromFragmentCache || ch.DataChunkType == ChunkFromFragmentCacheEx) {
            if (!q) return ERR_INVALID_HANDLE;
            std::string key;
            uint64_t off = 0, want_len = HTTP_BYTE_RANGE_TO_EOF_;
            if (ch.DataChunkType == ChunkFromFragmentCache) {
                if (!ch.FromFragmentCache.pFragmentName || ch.FromFragmentCache.FragmentNameLength == 0 ||
                    (ch.FromFragmentCache.FragmentNameLength & 1u) != 0)
                    return ERR_INVALID_PARAMETER;
                if (!tt_mem_readable(ch.FromFragmentCache.pFragmentName, ch.FromFragmentCache.FragmentNameLength))
                    return ERR_NOACCESS;
                size_t wchars = ch.FromFragmentCache.FragmentNameLength / 2u;
                std::u16string ws;
                if (!tt::try_str_reset_resize(ws, wchars)) return ERR_NOT_ENOUGH_MEMORY;
                if (!tt_peek_copy(&ws[0], ch.FromFragmentCache.pFragmentName, ch.FromFragmentCache.FragmentNameLength))
                    return ERR_NOACCESS;
                while (!ws.empty() && ws.back() == 0) ws.pop_back();
                if (ws.empty()) return ERR_INVALID_PARAMETER;
                int u8n = tt_utf16_to_utf8((const WCHAR *)ws.data(), (int)ws.size(), nullptr, 0);
                if (u8n <= 0) return ERR_INVALID_PARAMETER;
                if (!tt::try_str_reset_resize(key, (size_t)u8n)) return ERR_NOT_ENOUGH_MEMORY;
                tt_utf16_to_utf8((const WCHAR *)ws.data(), (int)ws.size(), &key[0], u8n);
            } else {
                if (!ch.FromFragmentCacheEx.pFragmentName) return ERR_INVALID_PARAMETER;
                ULONG ue = read_guest_wstr_u8_http(ch.FromFragmentCacheEx.pFragmentName, key);
                if (ue != NO_ERROR) return ue;
                off = ch.FromFragmentCacheEx.ByteRange.StartingOffset;
                want_len = ch.FromFragmentCacheEx.ByteRange.Length;
            }
            for (char &c : key) c = ascii_lower(c);
            if (key.empty()) return ERR_INVALID_PARAMETER;
            ULONG ferr = NO_ERROR;
            TxSegment cached_seg;
            bool have_cached_seg = false;
            {
                tt::SysvScopedLock lk(g_mu);
                if (q->closed) {
                    ferr = ERR_INVALID_HANDLE;
                } else {
                    auto it = q->fragment_cache.find(key);
                    if (it == q->fragment_cache.end()) {
                        ferr = ERR_FILE_NOT_FOUND;
                    } else {
                        uint64_t fsz = it->second.size();
                        if (off > fsz) {
                            ferr = ERR_INVALID_PARAMETER;
                        } else {
                            uint64_t len = (want_len == HTTP_BYTE_RANGE_TO_EOF_) ? (fsz - off) : want_len;
                            if (len > fsz - off) {
                                ferr = ERR_INVALID_PARAMETER;
                            } else if (!tt::checked_add(out_total, len, &out_total)) {
                                ferr = ERR_NOT_ENOUGH_MEMORY;
                            } else if (len > 0) {
                                if (!out_segs.empty() && out_segs.back().fd < 0) {
                                    if (!out_segs.back().mem.append(it->second.data() + off, (size_t)len))
                                        ferr = ERR_NOT_ENOUGH_MEMORY;
                                } else {
                                    if (!cached_seg.mem.append(it->second.data() + off, (size_t)len))
                                        ferr = ERR_NOT_ENOUGH_MEMORY;
                                    else
                                        have_cached_seg = true;
                                }
                            }
                        }
                    }
                }
            }
            if (ferr != NO_ERROR) return ferr;
            if (have_cached_seg) {
                if (!tt::try_deque_push_ok(out_segs)) return ERR_NOT_ENOUGH_MEMORY;
                out_segs.push_back(std::move(cached_seg));
            }
        } else {
            return ERR_NOT_SUPPORTED;
        }
    }
    return NO_ERROR;
}

/* Read chunks (FromMemory and FromFileHandle) into fallible TryBuf OUTSIDE g_mu for fragment cache (64 KiB file loop). */
ULONG gather_data_chunks(USHORT count, const void *chunks_raw, tt::TryBuf &out_body)
{
    tt::KeepErrno ke;
    if (count > 0 && !chunks_raw) return ERR_INVALID_PARAMETER;
    if (count > 0 && !tt_mem_readable(chunks_raw, (size_t)count * sizeof(HTTP_DATA_CHUNK_)))
        return ERR_NOACCESS;
    const BYTE *cp = (const BYTE *)chunks_raw;
    for (USHORT i = 0; i < count; i++) {
        HTTP_DATA_CHUNK_ ch;
        if (!tt_peek_copy(&ch, cp + (size_t)i * sizeof ch, sizeof ch))
            return ERR_NOACCESS;
        if (ch.DataChunkType == ChunkFromMemory) {
            if (ch.FromMemory.BufferLength > 0 && !ch.FromMemory.pBuffer)
                return ERR_INVALID_PARAMETER;
            if (ch.FromMemory.BufferLength > 0) {
                ULONG ae = trybuf_append_guest(out_body, ch.FromMemory.pBuffer, ch.FromMemory.BufferLength);
                if (ae != NO_ERROR) return ae;
            }
        } else if (ch.DataChunkType == ChunkFromFileHandle) {
            DWORD hacc = 0;
            tt::Ref f = tt_ref_rights(ch.FromFileHandle.FileHandle, TT_OBJ_FILE, &hacc);
            /* Reject sockets, pipes, directories, and non-regular files (M3) */
            if (!f || f->u.file.fd < 0 || f->u.file.sock || f->u.file.pipe || f->u.file.is_dir)
                return ERR_INVALID_HANDLE;
            DWORD eff = hacc ? hacc : f->u.file.access;
            if (eff && !(eff & 0x0001u /* FILE_READ_DATA */))
                return ERR_ACCESS_DENIED;
            int fd = f->u.file.fd;
            uint64_t off = ch.FromFileHandle.ByteRange.StartingOffset;
            uint64_t len = ch.FromFileHandle.ByteRange.Length;
            struct stat st = {};
            if (fstat(fd, &st) < 0) return tt_errno_to_win(errno);
            if (!S_ISREG(st.st_mode)) return ERR_INVALID_HANDLE;
            uint64_t fsize = st.st_size > 0 ? (uint64_t)st.st_size : 0;
            if (off > fsize) return ERR_INVALID_PARAMETER;
            if (len == HTTP_BYTE_RANGE_TO_EOF_) {
                len = fsize - off;
            } else if (len > fsize - off) {
                return ERR_INVALID_PARAMETER;
            }
            if (len) {
                size_t buf_sz = (size_t)std::min<uint64_t>(len, FILE_STREAM_CHUNK);
                std::unique_ptr<char[]> chunk(new (std::nothrow) char[buf_sz]);
                if (!chunk) return ERR_NOT_ENOUGH_MEMORY;
                uint64_t rem = len, cur = off;
                while (rem > 0) {
                    size_t want = (size_t)std::min<uint64_t>(rem, buf_sz);
                    ssize_t got = tt_pread_some(fd, chunk.get(), want, cur);
                    if (got < 0) return errno == EBADF ? ERR_ACCESS_DENIED : tt_errno_to_win(errno);
                    if (got == 0) return ERR_HANDLE_EOF;
                    if (!out_body.append(chunk.get(), (size_t)got)) return ERR_NOT_ENOUGH_MEMORY;
                    cur += (uint64_t)got;
                    rem -= (uint64_t)got;
                }
            }
        } else {
            return ERR_NOT_SUPPORTED;
        }
    }
    return NO_ERROR;
}

void maybe_stop_io_thread_locked(OptSysvLock &lk)
{
    reap_abandoned_io_stop_locked();
    if (!g_io_running || g_io_stopping || __atomic_load_n(&g_server_init_count, __ATOMIC_ACQUIRE) > 0) return;
    if (!g_listeners.empty() || !g_conns.empty() || !g_queues.empty()) return;
    if (pthread_equal(pthread_self(), g_io_thread)) return;

    /* Drop g_mu before constructing/destroying UnwindUndo so tt_undo_grow/back never run under g_mu. */
    lk.reset();
    {
        tt::UnwindUndo stop_undo(nullptr, abandon_io_stop, /*at_end=*/true);
        lk.emplace(g_mu);
        reap_abandoned_io_stop_locked();
        if (g_io_running && !g_io_stopping && __atomic_load_n(&g_server_init_count, __ATOMIC_ACQUIRE) == 0 &&
            g_listeners.empty() && g_conns.empty() && g_queues.empty()) {
            /* Keep g_io_running = true while stopping so no second thread can spawn or close fds in poll() (H4).
             * Arm at_end=true UnwindUndo so TerminateThread during stop wait hands cleanup to io_thread_main. */
            g_io_stop = true;
            g_io_stopping = true;
            g_io_abandoned = false;
            g_io_exited = false;
            stop_undo.held(&g_mu);
            wake_io_locked();
            while (!g_io_exited && !tt_process_only_exiter())
                tt_cond_wait_look(&g_io_cv, &g_mu);
            if (g_io_exited) {
                pthread_t th = g_io_thread;
                stop_undo.end();
                finish_io_stop_locked();
                {
                    tt::NoStop ns;
                    lk.reset();
                    tt_nosuspend_enter();
                    tt_ns_blocked++;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    tt_promote_nested_suspend();
                    pthread_join(th, nullptr);
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    tt_ns_blocked--;
                    tt_nosuspend_leave();
                }
            } else {
                stop_undo.end();
                g_io_abandoned = true;
                lk.reset();
            }
        } else {
            stop_undo.end();
            lk.reset();
        }
    }
    lk.emplace(g_mu);
}

} // namespace

/* ================================================================== Hooks for src/iocp.cpp */

bool tt_http_queue_is(const tt_object *o)
{
    return o && o->type == TT_OBJ_CUSTOM && o->u.custom.kind == TT_HTTP_QUEUE_KIND;
}

bool tt_http_queue_cancel(tt_object *o, void *ov, tt_thread *only)
{
    HttpQueue *q = queue_of(o);
    if (!q) return false;
    AsyncDoneList done;
    bool any = false;
    uint64_t only_issuer = only ? only->serial : 0;
    tt::SysvScopedLock lk(g_mu);
    cancel_queue_ops_locked(q, ov, only_issuer, done, any);
    wait_flush_barrier_locked();
    unlock_and_flush_done(lk, done);
    return any;
}

void tt_http_thread_gone(tt_thread *t)
{
    if (!t || !t->serial) return;
    if (__atomic_load_n(&g_http_queue_count, __ATOMIC_ACQUIRE) == 0) return;
    AsyncDoneList done;
    bool any = false;
    tt::SysvScopedLock lk(g_mu);
    for (HttpQueue *q : g_queues)
        cancel_queue_ops_locked(q, nullptr, t->serial, done, any, true);
    if (any || g_flushing > 0) wait_flush_barrier_locked();
    unlock_and_flush_done(lk, done);
}

/* ================================================================== Exported Win32 APIs */

static WINAPI ULONG tt_HttpInitialize(HTTPAPI_VERSION_ v, ULONG flags, void *reserved)
{
    if (!((v.major == 1 && v.minor == 0) || (v.major == 2 && v.minor == 0))) return ERR_INVALID_DLL;
    if (reserved || (flags & ~7u) || (!flags && v.major == 1)) return ERR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_mu);
    reap_abandoned_io_stop_locked();
    if (flags & HTTP_INIT_SERVER)
        __atomic_store_n(&g_server_init_count, g_server_init_count + 1, __ATOMIC_RELEASE);
    if (flags & HTTP_INIT_CONFIG) g_config_init_count++;
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpTerminate(ULONG flags, void *reserved)
{
    OptSysvLock lk(std::in_place, g_mu);
    if (!g_server_init_count && !g_config_init_count && !flags && !reserved) return ERR_DLL_INIT_FAILED;
    /* HTTP_DEMAND_CBT (4) is an HttpInitialize-only flag: Win11 HttpTerminate(4) -> 87 */
    if (reserved || (flags & ~3u) || !flags) return ERR_INVALID_PARAMETER;
    if ((flags & HTTP_INIT_SERVER) && g_server_init_count > 0)
        __atomic_store_n(&g_server_init_count, g_server_init_count - 1, __ATOMIC_RELEASE);
    if ((flags & HTTP_INIT_CONFIG) && g_config_init_count > 0) g_config_init_count--;
    maybe_stop_io_thread_locked(lk);
    return NO_ERROR;
}

/* ---- Service configuration store ---- */

static ULONG pack_ssl_binding(const SslCertBinding &b, void *out, ULONG outlen, ULONG *ret)
{
    uint8_t sa_raw[28];
    size_t sa_len = pack_ep_win_sockaddr(b.ep, sa_raw);
    size_t store_bytes = b.store_name.empty() ? 0 : (b.store_name.size() + 1) * 2;
    size_t ctl_id_bytes = b.ctl_id.empty() ? 0 : (b.ctl_id.size() + 1) * 2;
    size_t ctl_st_bytes = b.ctl_store.empty() ? 0 : (b.ctl_store.size() + 1) * 2;
    size_t off = sizeof(SSL_SET_);
    auto align_up = [&](size_t a) -> bool {
        size_t t = 0;
        if (!tt::checked_add(off, a - 1, &t)) return false;
        off = t & ~(a - 1);
        return true;
    };
    if (!align_up(4)) return ERR_OUTOFMEMORY;
    size_t sa_off = off; if (!tt::checked_add(off, sa_len, &off)) return ERR_OUTOFMEMORY;
    size_t hash_off = off; if (!tt::checked_add(off, b.hash.size(), &off)) return ERR_OUTOFMEMORY;
    if (!align_up(2)) return ERR_OUTOFMEMORY;
    size_t store_off = off; if (!tt::checked_add(off, store_bytes, &off)) return ERR_OUTOFMEMORY;
    size_t cid_off = off; if (!tt::checked_add(off, ctl_id_bytes, &off)) return ERR_OUTOFMEMORY;
    size_t cst_off = off; if (!tt::checked_add(off, ctl_st_bytes, &off)) return ERR_OUTOFMEMORY;
    if (off > UINT32_MAX) return ERR_OUTOFMEMORY;
    ULONG need = (ULONG)off;
    if (!out || outlen < off) {
        if (ret && !tt_poke_copy(ret, &need, sizeof need)) return ERR_NOACCESS;
        return ERR_INSUFFICIENT_BUFFER;
    }
    if (!tt_mem_writable(out, off)) return ERR_NOACCESS;
    if (ret && !tt_mem_writable(ret, sizeof *ret)) return ERR_NOACCESS;
    BYTE *base = (BYTE *)out;
    if (!tt_poke_zero(base, off)) return ERR_NOACCESS;
    SSL_SET_ s = {};
    s.KeyDesc.pIpPort = base + sa_off;
    if (!tt_poke_copy(base + sa_off, sa_raw, sa_len)) return ERR_NOACCESS;
    s.ParamDesc.SslHashLength = (ULONG)b.hash.size();
    if (!b.hash.empty()) {
        s.ParamDesc.pSslHash = base + hash_off;
        if (!tt_poke_copy(base + hash_off, b.hash.data(), b.hash.size())) return ERR_NOACCESS;
    }
    s.ParamDesc.AppId = b.app_id;
    if (store_bytes) {
        s.ParamDesc.pSslCertStoreName = (WCHAR *)(base + store_off);
        if (!tt_poke_copy(base + store_off, b.store_name.c_str(), store_bytes)) return ERR_NOACCESS;
    }
    s.ParamDesc.DefaultCertCheckMode = b.cert_check_mode;
    s.ParamDesc.DefaultRevocationFreshnessTime = b.rev_fresh;
    s.ParamDesc.DefaultRevocationUrlRetrievalTimeout = b.rev_timeout;
    if (ctl_id_bytes) {
        s.ParamDesc.pDefaultSslCtlIdentifier = (WCHAR *)(base + cid_off);
        if (!tt_poke_copy(base + cid_off, b.ctl_id.c_str(), ctl_id_bytes)) return ERR_NOACCESS;
    }
    if (ctl_st_bytes) {
        s.ParamDesc.pDefaultSslCtlStoreName = (WCHAR *)(base + cst_off);
        if (!tt_poke_copy(base + cst_off, b.ctl_store.c_str(), ctl_st_bytes)) return ERR_NOACCESS;
    }
    s.ParamDesc.DefaultFlags = b.default_flags;
    if (!tt_poke_copy(base, &s, sizeof s)) return ERR_NOACCESS;
    if (ret && !tt_poke_copy(ret, &need, sizeof need)) return ERR_NOACCESS;
    return NO_ERROR;
}

static ULONG set_or_update_service_config(HANDLE h, ULONG id, void *info, ULONG len, void *ov, bool update)
{
    if (h || ov) return ERR_INVALID_PARAMETER;
    {
        bool cfg_init;
        { tt::SysvScopedLock lk(g_mu); cfg_init = g_config_init_count > 0; }
        if (!cfg_init && !id && !info && !len) { tt_set_last_error(0); return ERR_INVALID_HANDLE; }
    }
    if (id == HttpServiceConfigIPListenList) {
        if (update) return ERR_INVALID_PARAMETER;
        if (!info || len < sizeof(IP_LISTEN_PARAM_)) return ERR_INVALID_PARAMETER;
        IP_LISTEN_PARAM_ p = {};
        if (!tt_peek_copy(&p, info, sizeof p)) return ERR_NOACCESS;
        BindEndpoint ep;
        ULONG pe = parse_win_sockaddr_ep(p.pAddress, p.AddrLength, false, ep);
        if (pe != NO_ERROR) return pe;
        tt::SysvScopedLock lk(g_mu);
        for (const auto &e : g_ip_listen_list) {
            if (e == ep) return ERR_ALREADY_EXISTS;
        }
        if (!tt::try_vec_grow(g_ip_listen_list, g_ip_listen_list.size() + 1)) return ERR_OUTOFMEMORY;
        g_ip_listen_list.push_back(ep);
        return NO_ERROR;
    }
    if (id == HttpServiceConfigSSLCertInfo) {
        if (!info || len < sizeof(SSL_SET_)) return ERR_INVALID_PARAMETER;
        SSL_SET_ s = {};
        if (!tt_peek_copy(&s, info, sizeof s)) return ERR_NOACCESS;
        BindEndpoint ep;
        ULONG pe = parse_win_sockaddr_ep(s.KeyDesc.pIpPort, 28, true, ep);
        if (pe != NO_ERROR) return pe;
        if (!s.ParamDesc.SslHashLength || !s.ParamDesc.pSslHash) return ERR_INVALID_PARAMETER;
        if (!tt::try_alloc_probe(s.ParamDesc.SslHashLength)) return ERR_OUTOFMEMORY;
        SslCertBinding b;
        b.ep = ep;
        b.hash.resize(s.ParamDesc.SslHashLength);
        if (!tt_peek_copy(b.hash.data(), s.ParamDesc.pSslHash, s.ParamDesc.SslHashLength)) return ERR_NOACCESS;
        b.app_id = s.ParamDesc.AppId;
        if (s.ParamDesc.pSslCertStoreName) {
            ULONG e = read_guest_wstr_http(s.ParamDesc.pSslCertStoreName, b.store_name);
            if (e != NO_ERROR) return e;
        }
        b.cert_check_mode = s.ParamDesc.DefaultCertCheckMode;
        b.rev_fresh = s.ParamDesc.DefaultRevocationFreshnessTime;
        b.rev_timeout = s.ParamDesc.DefaultRevocationUrlRetrievalTimeout;
        if (s.ParamDesc.pDefaultSslCtlIdentifier) {
            ULONG e = read_guest_wstr_http(s.ParamDesc.pDefaultSslCtlIdentifier, b.ctl_id);
            if (e != NO_ERROR) return e;
        }
        if (s.ParamDesc.pDefaultSslCtlStoreName) {
            ULONG e = read_guest_wstr_http(s.ParamDesc.pDefaultSslCtlStoreName, b.ctl_store);
            if (e != NO_ERROR) return e;
        }
        b.default_flags = s.ParamDesc.DefaultFlags;
        ULONG reg_err = ssl_reg_write_binding(b, update);
        if (reg_err != NO_ERROR) return reg_err;
        b.ssl_ctx = build_ssl_ctx_from_store(b.hash, b.store_name, b.default_flags);

        tt::SysvScopedLock lk(g_mu);
        size_t found_idx = g_ssl_certs.size();
        for (size_t i = 0; i < g_ssl_certs.size(); ++i) {
            if (g_ssl_certs[i].ep == b.ep) { found_idx = i; break; }
        }
        if (found_idx < g_ssl_certs.size()) g_ssl_certs[found_idx] = std::move(b);
        else {
            if (!tt::try_vec_grow(g_ssl_certs, g_ssl_certs.size() + 1)) return ERR_OUTOFMEMORY;
            g_ssl_certs.push_back(std::move(b));
        }
        return NO_ERROR;
    }
    if (id != HttpServiceConfigUrlAclInfo) return ERR_INVALID_PARAMETER;
    if (!info || len < sizeof(URLACL_SET)) return ERR_INVALID_PARAMETER;
    if (!tt_mem_readable(info, sizeof(URLACL_SET))) return ERR_NOACCESS;
    URLACL_SET s;
    memcpy(&s, info, sizeof s);
    std::u16string url_w, sddl_w;
    if (s.url) {
        ULONG e = read_guest_wstr_http(s.url, url_w);
        if (e != NO_ERROR) return e;
    }
    if (s.sddl) {
        ULONG e = read_guest_wstr_http(s.sddl, sddl_w);
        if (e != NO_ERROR) return e;
    }
    const WCHAR *url_p = s.url ? (const WCHAR *)url_w.c_str() : nullptr;
    const WCHAR *sddl_p = s.sddl ? (const WCHAR *)sddl_w.c_str() : nullptr;
    if (!valid_acl_prefix(url_p) || !sddl_p || sddl_w.empty()) return ERR_INVALID_PARAMETER;
    size_t slen = sddl_w.size() + 1;
    if (slen > UINT32_MAX / 2) return ERR_INVALID_PARAMETER;
    HKEY k = nullptr;
    LONG err = acl_key(!update, KEY_QUERY_VALUE_ | KEY_SET_VALUE_, &k);
    if (err) return (update && (err == ERR_FILE_NOT_FOUND || err == ERR_PATH_NOT_FOUND)) ? ERR_FILE_NOT_FOUND : (ULONG)err;
    std::vector<WCHAR> have;
    bool exists = acl_get(k, url_p, have);
    ULONG r = NO_ERROR;
    if (!update && exists) r = ERR_ALREADY_EXISTS;
    else if (update && !exists) r = ERR_FILE_NOT_FOUND;
    else {
        LONG se = ADV_API(setv_t, "RegSetValueExW")(k, url_p, 0, 1, (const BYTE *)sddl_p, (DWORD)(slen * 2));
        if (se) r = (ULONG)se;
    }
    ADV_API(close_t, "RegCloseKey")(k);
    return r;
}

static WINAPI ULONG tt_HttpSetServiceConfiguration(HANDLE h, ULONG id, void *info, ULONG len, void *ov)
{
    return set_or_update_service_config(h, id, info, len, ov, false);
}

static WINAPI ULONG tt_HttpDeleteServiceConfiguration(HANDLE h, ULONG id, void *info, ULONG len, void *ov)
{
    if (h || ov) return ERR_INVALID_PARAMETER;
    {
        bool cfg_init;
        { tt::SysvScopedLock lk(g_mu); cfg_init = g_config_init_count > 0; }
        if (!cfg_init && !id && !info && !len) { tt_set_last_error(0); return ERR_INVALID_HANDLE; }
    }
    if (id == HttpServiceConfigIPListenList) {
        if (!info || len < sizeof(IP_LISTEN_PARAM_)) return ERR_INVALID_PARAMETER;
        IP_LISTEN_PARAM_ p = {};
        if (!tt_peek_copy(&p, info, sizeof p)) return ERR_NOACCESS;
        BindEndpoint ep;
        ULONG pe = parse_win_sockaddr_ep(p.pAddress, p.AddrLength, false, ep);
        if (pe != NO_ERROR) return pe;
        tt::SysvScopedLock lk(g_mu);
        for (auto it = g_ip_listen_list.begin(); it != g_ip_listen_list.end(); ++it) {
            if (*it == ep) {
                g_ip_listen_list.erase(it);
                return NO_ERROR;
            }
        }
        return ERR_FILE_NOT_FOUND;
    }
    if (id == HttpServiceConfigSSLCertInfo) {
        if (!info || len < sizeof(SSL_SET_)) return ERR_INVALID_PARAMETER;
        SSL_KEY_ k = {};
        if (!tt_peek_copy(&k, info, sizeof k)) return ERR_NOACCESS;
        BindEndpoint ep;
        ULONG pe = parse_win_sockaddr_ep(k.pIpPort, 28, true, ep);
        if (pe != NO_ERROR) return pe;
        {
            tt::SysvScopedLock lk(g_mu);
            for (auto it = g_ssl_certs.begin(); it != g_ssl_certs.end(); ++it) {
                if (it->ep == ep) {
                    g_ssl_certs.erase(it);
                    break;
                }
            }
        }
        return ssl_reg_delete_binding(ep);
    }
    if (id != HttpServiceConfigUrlAclInfo) return ERR_INVALID_PARAMETER;
    if (!info || len < sizeof(URLACL_SET)) return ERR_INVALID_PARAMETER;
    if (!tt_mem_readable(info, sizeof(URLACL_SET))) return ERR_NOACCESS;
    URLACL_SET s;
    memcpy(&s, info, sizeof s);
    std::u16string url_w;
    if (s.url) {
        ULONG e = read_guest_wstr_http(s.url, url_w);
        if (e != NO_ERROR) return e;
    }
    const WCHAR *url_p = s.url ? (const WCHAR *)url_w.c_str() : nullptr;
    if (!valid_acl_prefix(url_p)) return ERR_INVALID_PARAMETER;
    HKEY k = nullptr;
    LONG err = acl_key(false, KEY_SET_VALUE_, &k);
    if (err) return (err == ERR_FILE_NOT_FOUND || err == ERR_PATH_NOT_FOUND) ? ERR_FILE_NOT_FOUND : (ULONG)err;
    LONG e = ADV_API(delv_t, "RegDeleteValueW")(k, url_p);
    ADV_API(close_t, "RegCloseKey")(k);
    return e == 0 ? NO_ERROR : (ULONG)e;
}

static WINAPI ULONG tt_HttpQueryServiceConfiguration(HANDLE h, ULONG id, void *in, ULONG inlen, void *out, ULONG outlen, ULONG *ret, void *ov)
{
    if (h || ov) return ERR_INVALID_PARAMETER;
    if (!out && outlen) return ERR_INVALID_PARAMETER;
    if (out && outlen && !tt_mem_writable(out, outlen)) return ERR_NOACCESS;
    if (ret && !tt_mem_writable(ret, sizeof *ret)) return ERR_NOACCESS;
    if (id == HttpServiceConfigIPListenList) {
        std::vector<BindEndpoint> snap;
        {
            tt::SysvScopedLock lk(g_mu);
            if (!tt::try_vec_grow(snap, g_ip_listen_list.size())) return ERR_OUTOFMEMORY;
            snap.assign(g_ip_listen_list.begin(), g_ip_listen_list.end());
        }
        size_t count = snap.size();
        size_t need = 8;
        if (count > 0) {
            size_t arr_cb = 0;
            if (!tt::checked_mul(count, sizeof(WIN_SOCKADDR_STORAGE_), &arr_cb) ||
                !tt::checked_add(need, arr_cb, &need) || need > UINT32_MAX)
                return ERR_OUTOFMEMORY;
        } else {
            need = sizeof(IP_LISTEN_QUERY_HDR_);
        }
        ULONG need32 = (ULONG)need;
        if (!out || outlen < need) {
            if (ret && !tt_poke_copy(ret, &need32, sizeof need32)) return ERR_NOACCESS;
            return ERR_INSUFFICIENT_BUFFER;
        }
        if (ret && !tt_mem_writable(ret, sizeof *ret)) return ERR_NOACCESS;
        if (!tt_poke_zero(out, need)) return ERR_NOACCESS;
        ULONG cnt32 = (ULONG)count;
        if (!tt_poke_copy(out, &cnt32, sizeof cnt32)) return ERR_NOACCESS;
        for (size_t i = 0; i < count; ++i) {
            uint8_t sa_raw[28];
            size_t slen = pack_ep_win_sockaddr(snap[i], sa_raw);
            if (!tt_poke_copy((BYTE *)out + 8 + i * sizeof(WIN_SOCKADDR_STORAGE_), sa_raw, slen))
                return ERR_NOACCESS;
        }
        if (ret && !tt_poke_copy(ret, &need32, sizeof need32)) return ERR_NOACCESS;
        return NO_ERROR;
    }
    if (!in || !inlen) return ERR_INVALID_PARAMETER;
    if (id == HttpServiceConfigSSLCertInfo) {
        if (inlen < sizeof(SSL_QUERY_)) return ERR_INVALID_PARAMETER;
        SSL_QUERY_ q = {};
        if (!tt_peek_copy(&q, in, sizeof q)) return ERR_NOACCESS;
        if (q.QueryDesc == 0) {
            BindEndpoint ep;
            ULONG pe = parse_win_sockaddr_ep(q.KeyDesc.pIpPort, 28, true, ep);
            if (pe != NO_ERROR) return pe;
            SslCertBinding snap;
            ULONG r = ssl_reg_query_exact(ep, snap);
            return r == NO_ERROR ? pack_ssl_binding(snap, out, outlen, ret) : r;
        }
        if (q.QueryDesc == 1) {
            std::vector<SslCertBinding> reg_all;
            ssl_reg_list_all(reg_all);
            if (q.dwToken < reg_all.size())
                return pack_ssl_binding(reg_all[q.dwToken], out, outlen, ret);
            return ERR_NO_MORE_ITEMS;
        }
        return ERR_INVALID_PARAMETER;
    }
    if (id != HttpServiceConfigUrlAclInfo) return ERR_INVALID_PARAMETER;
    if (inlen < sizeof(URLACL_QUERY)) return ERR_INVALID_PARAMETER;
    if (!tt_mem_readable(in, sizeof(URLACL_QUERY))) return ERR_NOACCESS;
    URLACL_QUERY q;
    memcpy(&q, in, sizeof q);
    if (q.query == 0) {   /* HttpServiceConfigQueryExact */
        std::u16string url_w;
        if (q.url) {
            ULONG e = read_guest_wstr_http(q.url, url_w);
            if (e != NO_ERROR) return e;
        }
        const WCHAR *url_p = q.url ? (const WCHAR *)url_w.c_str() : nullptr;
        if (!valid_acl_prefix(url_p)) return ERR_INVALID_PARAMETER;
        HKEY k = nullptr;
        LONG err = acl_key(false, KEY_READ_, &k);
        if (err) return (err == ERR_FILE_NOT_FOUND || err == ERR_PATH_NOT_FOUND) ? ERR_FILE_NOT_FOUND : (ULONG)err;
        std::vector<WCHAR> sddl;
        bool found = acl_get(k, url_p, sddl);
        ADV_API(close_t, "RegCloseKey")(k);
        return found ? pack_acl(url_p, sddl.data(), out, outlen, ret) : ERR_FILE_NOT_FOUND;
    }
    if (q.query != 1) return ERR_INVALID_PARAMETER;   /* HttpServiceConfigQueryNext */
    HKEY k = nullptr;
    LONG err = acl_key(false, KEY_READ_, &k);
    if (err) return (err == ERR_FILE_NOT_FOUND || err == ERR_PATH_NOT_FOUND) ? ERR_NO_MORE_ITEMS : (ULONG)err;
    std::vector<WCHAR> name(1024);
    LONG e = 0;
    for (;;) {
        DWORD nl = (DWORD)name.size(), type = 0, dl = 0;
        e = ADV_API(enumv_t, "RegEnumValueW")(k, q.token, name.data(), &nl, nullptr, &type, nullptr, &dl);
        if (e == ERR_MORE_DATA) {
            size_t next_sz = 0;
            if (!tt::checked_mul(name.size(), (size_t)2, &next_sz) || next_sz > (size_t)std::numeric_limits<DWORD>::max() ||
                !tt::try_vec_grow(name, next_sz)) { e = ERR_OUTOFMEMORY; break; }
            name.resize(next_sz);
            continue;
        }
        if (!e) name[nl < name.size() ? nl : name.size() - 1] = 0;
        break;
    }
    ULONG r;
    std::vector<WCHAR> sddl;
    if (e) r = (e == ERR_OUTOFMEMORY) ? ERR_OUTOFMEMORY : ERR_NO_MORE_ITEMS;
    else r = acl_get(k, name.data(), sddl) ? pack_acl(name.data(), sddl.data(), out, outlen, ret) : ERR_NO_MORE_ITEMS;
    ADV_API(close_t, "RegCloseKey")(k);
    return r;
}

/* ---- HTTP Server API v1 ---- */

static WINAPI ULONG tt_HttpCreateHttpHandle(HANDLE *out_handle, ULONG reserved)
{
    if (!__atomic_load_n(&g_server_init_count, __ATOMIC_ACQUIRE)) return ERR_DLL_INIT_FAILED;
    if (!out_handle || reserved) return ERR_INVALID_PARAMETER;
    if (!tt_mem_writable(out_handle, sizeof *out_handle)) return ERR_NOACCESS;
    tt_object *o = nullptr;
    HANDLE h = nullptr;
    tt::Ref pin;
    {
        tt::SysvScopedLock lk(g_mu);
        if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
        if (!tt::try_vec_grow(g_queues, g_queues.size() + 1)) return ERR_OUTOFMEMORY;
        o = tt_object_new(TT_OBJ_CUSTOM);
        if (!o) return ERR_OUTOFMEMORY;
        constexpr size_t queue_probe = sizeof(HttpQueue) + 3u * (512u + 32u * sizeof(void *));
        auto *q = tt::try_alloc_probe(queue_probe) ? new (std::nothrow) HttpQueue() : nullptr;
        if (!q) {
            lk.unlock();
            tt_object_release(o);
            return ERR_OUTOFMEMORY;
        }
        q->obj = o;
        q->v2 = false;
        o->u.custom.data = q;
        o->u.custom.kind = TT_HTTP_QUEUE_KIND;
        o->u.custom.last_close = http_queue_last_close;
        o->u.custom.destroy = http_queue_destroy;
        pin = tt::Ref(tt_object_try_ref(o) ? o : nullptr);
        h = tt_handle_alloc(o);
        if (!h) {
            lk.unlock();
            pin = tt::Ref();
            tt_object_release(o);
            return ERR_NOT_ENOUGH_MEMORY;
        }
        g_queues.push_back(q);
        __atomic_add_fetch(&g_http_queue_count, 1u, __ATOMIC_RELEASE);
    }
    if (!tt_poke_copy(out_handle, &h, sizeof h)) {
        if (pin) tt_handle_close_if(h, pin.get());
        return ERR_NOACCESS;
    }
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpAddUrl(HANDLE queue, const WCHAR *url, void *reserved)
{
    if (!__atomic_load_n(&g_server_init_count, __ATOMIC_ACQUIRE)) return ERR_DLL_INIT_FAILED;
    if (reserved) return ERR_INVALID_PARAMETER;
    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;

    ParsedUrl pu;
    ULONG pe = parse_url_prefix(url, pu, true);
    if (pe != NO_ERROR) return pe;
    if (pu.https) ensure_ssl_ctx_for_port(pu.port);

    tt::SysvScopedLock lk(g_mu);
    wait_io_stop_locked();
    if (g_io_stopping) return ERR_OPERATION_ABORTED;
    if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) return ERR_INVALID_HANDLE;
    if (q->v2) return ERR_INVALID_PARAMETER;
    if (url_exists_locked(pu.canonical_key)) return ERR_ALREADY_EXISTS;
    if (!tt::try_vec_grow(q->v1_urls, q->v1_urls.size() + 1) ||
        !tt::try_vec_grow(g_all_urls, g_all_urls.size() + 1))
        return ERR_OUTOFMEMORY;
    auto *reg = new (std::nothrow) HttpUrlReg();
    if (!reg) return ERR_OUTOFMEMORY;
    HttpListener *l = nullptr, *l6 = nullptr;
    ULONG le = acquire_listeners_for_url_locked(pu, &l, &l6);
    if (le != NO_ERROR) {
        delete reg;
        return le;
    }
    reg->url = std::move(pu);
    reg->context = 0;
    reg->listener = l;
    reg->listener6 = l6;
    reg->v1_queue = q;
    q->v1_urls.push_back(reg);
    g_all_urls.push_back(reg);
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpRemoveUrl(HANDLE queue, const WCHAR *url)
{
    if (!__atomic_load_n(&g_server_init_count, __ATOMIC_ACQUIRE)) return ERR_DLL_INIT_FAILED;
    if (!queue) return ERR_INVALID_PARAMETER;
    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;

    ParsedUrl pu;
    ULONG pe = parse_url_prefix(url, pu, true);
    if (pe != NO_ERROR) return pe;

    OptSysvLock lk(std::in_place, g_mu);
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) return ERR_INVALID_HANDLE;
    if (q->v2) return ERR_INVALID_PARAMETER;
    for (auto it = q->v1_urls.begin(); it != q->v1_urls.end(); ++it) {
        if ((*it)->url.canonical_key == pu.canonical_key) {
            HttpUrlReg *reg = *it;
            q->v1_urls.erase(it);
            std::vector<int> fds;
            remove_url_reg_locked(reg, fds);
            close_fds_sync_locked(fds);
            maybe_stop_io_thread_locked(lk);
            return NO_ERROR;
        }
    }
    return ERR_FILE_NOT_FOUND;
}

/* ---- HTTP Server API v2 ---- */

static WINAPI ULONG tt_HttpCreateServerSession(HTTPAPI_VERSION_ v, uint64_t *out_id, ULONG reserved)
{
    if (!out_id || reserved) return ERR_INVALID_PARAMETER;
    if (!tt_mem_writable(out_id, sizeof *out_id)) return ERR_NOACCESS;
    if (!((v.major == 1 && v.minor == 0) || (v.major == 2 && v.minor == 0)))
        return ERR_REVISION_MISMATCH;
    uint64_t id = 0;
    {
        tt::SysvScopedLock lk(g_mu);
        if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
        if (!tt::try_vec_grow(g_sessions, g_sessions.size() + 1)) return ERR_OUTOFMEMORY;
        auto *s = new (std::nothrow) HttpServerSession();
        if (!s) return ERR_OUTOFMEMORY;
        s->id = g_next_id++;
        g_sessions.push_back(s);
        id = s->id;
    }
    if (!tt_poke_copy(out_id, &id, sizeof id)) {
        OptSysvLock lk(std::in_place, g_mu);
        if (HttpServerSession *s = find_session_locked(id)) {
            std::vector<int> fds;
            while (!s->groups.empty()) close_url_group_locked(s->groups.back(), fds);
            g_sessions.erase(std::remove(g_sessions.begin(), g_sessions.end(), s), g_sessions.end());
            delete s;
            close_fds_sync_locked(fds);
            maybe_stop_io_thread_locked(lk);
        }
        return ERR_NOACCESS;
    }
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpCloseServerSession(uint64_t session_id)
{
    OptSysvLock lk(std::in_place, g_mu);
    if (!g_server_init_count) {
        lk.reset();
        tt_set_last_error(0);
        return ERR_INVALID_HANDLE;
    }
    HttpServerSession *s = find_session_locked(session_id);
    if (!s) {
        lk.reset();
        tt_set_last_error(0);
        return ERR_INVALID_PARAMETER;
    }
    std::vector<int> fds;
    while (!s->groups.empty())
        close_url_group_locked(s->groups.back(), fds);
    g_sessions.erase(std::remove(g_sessions.begin(), g_sessions.end(), s), g_sessions.end());
    delete s;
    close_fds_sync_locked(fds);
    maybe_stop_io_thread_locked(lk);
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpSetServerSessionProperty(uint64_t session_id, ULONG prop, void *info, ULONG len)
{
    if (!info) return ERR_INVALID_PARAMETER;
    if (!__atomic_load_n(&g_server_init_count, __ATOMIC_ACQUIRE)) {
        tt_set_last_error(0);
        return ERR_INVALID_HANDLE;
    }
    if (len && !tt_mem_readable(info, len)) return ERR_NOACCESS;
    HTTP_STATE_INFO_ si = {};
    HTTP_QOS_SETTING_INFO_ qi = {};
    HTTP_TIMEOUT_LIMIT_INFO_ ti = {};
    ULONG uval = 0;
    if (prop == PropState) {
        if (len < sizeof si) return ERR_INSUFFICIENT_BUFFER;
        memcpy(&si, info, sizeof si);
        if (si.State > 1) return ERR_INVALID_PARAMETER;
    } else if (prop == PropTimeouts) {
        if (len < sizeof(HTTP_TIMEOUT_LIMIT_INFO_)) return ERR_INSUFFICIENT_BUFFER;
        memcpy(&ti, info, sizeof ti);
    } else if (prop == PropQos) {
        if (len < sizeof qi) return ERR_INSUFFICIENT_BUFFER;
        memcpy(&qi, info, sizeof qi);
        if (qi.QosType > 2) return ERR_INVALID_PARAMETER;
    } else if (prop == Prop503Verbosity) {
        if (len < sizeof(ULONG)) return ERR_INSUFFICIENT_BUFFER;
        memcpy(&uval, info, sizeof uval);
        if (uval > 2) return ERR_INVALID_PARAMETER;
    } else if (prop == PropAuthentication || prop == PropLogging ||
               prop == PropExtendedAuthentication || prop == PropChannelBind) {
        if (len < sizeof(ULONG)) return ERR_INSUFFICIENT_BUFFER;
    } else {
        return ERR_INVALID_PARAMETER;
    }

    {
        tt::SysvScopedLock lk(g_mu);
        if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
        HttpServerSession *s = find_session_locked(session_id);
        if (!s) {
            lk.unlock();
            tt_set_last_error(0);
            return ERR_INVALID_PARAMETER;
        }
        if (prop == PropState) s->enabled = (si.Flags & 1) ? (si.State == 0) : true;
        else if (prop == PropTimeouts) s->timeouts = ti;
        else if (prop == Prop503Verbosity) s->verbosity_503 = uval;
    }
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpQueryServerSessionProperty(uint64_t session_id, ULONG prop, void *info, ULONG len, ULONG *ret_len)
{
    if (ret_len && !tt_mem_writable(ret_len, sizeof *ret_len)) return ERR_NOACCESS;
    if (info && len && !tt_mem_writable(info, len)) return ERR_NOACCESS;
    if (!info && !ret_len) return ERR_INVALID_PARAMETER;

    bool enabled = false;
    HTTP_TIMEOUT_LIMIT_INFO_ ti = {};
    ULONG v503 = 0;
    {
        tt::SysvScopedLock lk(g_mu);
        if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
        HttpServerSession *s = find_session_locked(session_id);
        if (!s) {
            lk.unlock();
            tt_set_last_error(0);
            return ERR_INVALID_PARAMETER;
        }
        enabled = s->enabled;
        ti = s->timeouts;
        v503 = s->verbosity_503;
    }

    ULONG need = 0;
    BYTE tmp[sizeof(HTTP_TIMEOUT_LIMIT_INFO_)] = {};
    if (prop == PropState) {
        HTTP_STATE_INFO_ si{};
        si.Flags = 1;
        si.State = enabled ? 0u : 1u;
        need = sizeof si;
        memcpy(tmp, &si, need);
    } else if (prop == PropTimeouts) {
        need = sizeof ti;
        memcpy(tmp, &ti, need);
    } else if (prop == Prop503Verbosity) {
        need = sizeof v503;
        memcpy(tmp, &v503, need);
    } else {
        return ERR_INVALID_PARAMETER;
    }
    if (!info || len < need) {
        if (ret_len && !tt_poke_copy(ret_len, &need, sizeof need)) return ERR_NOACCESS;
        return ERR_MORE_DATA;
    }
    if (ret_len && !tt_mem_writable(ret_len, sizeof *ret_len)) return ERR_NOACCESS;
    if (!tt_poke_copy(info, tmp, need)) return ERR_NOACCESS;
    if (ret_len && !tt_poke_copy(ret_len, &need, sizeof need)) return ERR_NOACCESS;
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpCreateUrlGroup(uint64_t session_id, uint64_t *out_group_id, ULONG reserved)
{
    if (!out_group_id || reserved) return ERR_INVALID_PARAMETER;
    if (!tt_mem_writable(out_group_id, sizeof *out_group_id)) return ERR_NOACCESS;
    uint64_t id = 0;
    {
        tt::SysvScopedLock lk(g_mu);
        if (!g_server_init_count) {
            lk.unlock();
            tt_set_last_error(0);
            return ERR_INVALID_HANDLE;
        }
        HttpServerSession *s = find_session_locked(session_id);
        if (!s) {
            lk.unlock();
            tt_set_last_error(0);
            return ERR_INVALID_PARAMETER;
        }
        if (!tt::try_vec_grow(s->groups, s->groups.size() + 1) ||
            !tt::try_vec_grow(g_groups, g_groups.size() + 1))
            return ERR_OUTOFMEMORY;
        auto *g = new (std::nothrow) HttpUrlGroup();
        if (!g) return ERR_OUTOFMEMORY;
        g->id = g_next_id++;
        g->session = s;
        s->groups.push_back(g);
        g_groups.push_back(g);
        id = g->id;
    }
    if (!tt_poke_copy(out_group_id, &id, sizeof id)) {
        OptSysvLock lk(std::in_place, g_mu);
        if (HttpUrlGroup *g = find_group_locked(id)) {
            std::vector<int> fds;
            close_url_group_locked(g, fds);
            close_fds_sync_locked(fds);
            maybe_stop_io_thread_locked(lk);
        }
        return ERR_NOACCESS;
    }
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpCloseUrlGroup(uint64_t group_id)
{
    OptSysvLock lk(std::in_place, g_mu);
    if (!g_server_init_count) {
        lk.reset();
        tt_set_last_error(0);
        return ERR_INVALID_HANDLE;
    }
    HttpUrlGroup *g = find_group_locked(group_id);
    if (!g) {
        lk.reset();
        tt_set_last_error(0);
        return ERR_INVALID_PARAMETER;
    }
    std::vector<int> fds;
    close_url_group_locked(g, fds);
    close_fds_sync_locked(fds);
    maybe_stop_io_thread_locked(lk);
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpAddUrlToUrlGroup(uint64_t group_id, const WCHAR *url, uint64_t context, ULONG reserved)
{
    if (reserved) return ERR_INVALID_PARAMETER;
    if (!__atomic_load_n(&g_server_init_count, __ATOMIC_ACQUIRE)) {
        tt_set_last_error(0);
        return ERR_INVALID_HANDLE;
    }
    if (!url) { tt_set_last_error(0); return ERR_INVALID_PARAMETER; }
    ParsedUrl pu;
    ULONG pe = parse_url_prefix(url, pu, true);
    if (pe != NO_ERROR) return pe;
    if (pu.https) ensure_ssl_ctx_for_port(pu.port);

    tt::SysvScopedLock lk(g_mu);
    wait_io_stop_locked();
    if (g_io_stopping) return ERR_OPERATION_ABORTED;
    if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
    HttpUrlGroup *g = find_group_locked(group_id);
    if (!g) {
        lk.unlock();
        tt_set_last_error(0);
        return ERR_INVALID_PARAMETER;
    }
    if (url_exists_locked(pu.canonical_key)) return ERR_ALREADY_EXISTS;
    if (!tt::try_vec_grow(g->urls, g->urls.size() + 1) ||
        !tt::try_vec_grow(g_all_urls, g_all_urls.size() + 1))
        return ERR_OUTOFMEMORY;
    auto *reg = new (std::nothrow) HttpUrlReg();
    if (!reg) return ERR_OUTOFMEMORY;
    HttpListener *l = nullptr, *l6 = nullptr;
    ULONG le = acquire_listeners_for_url_locked(pu, &l, &l6);
    if (le != NO_ERROR) {
        delete reg;
        return le;
    }
    reg->url = std::move(pu);
    reg->context = context;
    reg->listener = l;
    reg->listener6 = l6;
    reg->v2_group = g;
    g->urls.push_back(reg);
    g_all_urls.push_back(reg);
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpRemoveUrlFromUrlGroup(uint64_t group_id, const WCHAR *url, ULONG flags)
{
    if (flags & ~HTTP_URL_REMOVE_ALL) return ERR_INVALID_PARAMETER;
    if ((flags & HTTP_URL_REMOVE_ALL) && url) return ERR_INVALID_PARAMETER;
    if (!__atomic_load_n(&g_server_init_count, __ATOMIC_ACQUIRE)) {
        tt_set_last_error(0);
        return ERR_INVALID_HANDLE;
    }
    ParsedUrl pu;
    if (!(flags & HTTP_URL_REMOVE_ALL)) {
        ULONG pe = parse_url_prefix(url, pu, true);
        if (pe != NO_ERROR) return pe;
    }

    OptSysvLock lk(std::in_place, g_mu);
    HttpUrlGroup *g = find_group_locked(group_id);
    if (!g) {
        lk.reset();
        tt_set_last_error(0);
        return ERR_INVALID_PARAMETER;
    }
    std::vector<int> fds;
    if (flags & HTTP_URL_REMOVE_ALL) {
        for (HttpUrlReg *u : g->urls)
            remove_url_reg_locked(u, fds);
        g->urls.clear();
        close_fds_sync_locked(fds);
        maybe_stop_io_thread_locked(lk);
        return NO_ERROR;
    }
    for (auto it = g->urls.begin(); it != g->urls.end(); ++it) {
        if ((*it)->url.canonical_key == pu.canonical_key) {
            HttpUrlReg *reg = *it;
            g->urls.erase(it);
            remove_url_reg_locked(reg, fds);
            close_fds_sync_locked(fds);
            maybe_stop_io_thread_locked(lk);
            return NO_ERROR;
        }
    }
    return ERR_FILE_NOT_FOUND;
}

static WINAPI ULONG tt_HttpSetUrlGroupProperty(uint64_t group_id, ULONG prop, void *info, ULONG len)
{
    if (!info) return ERR_INVALID_PARAMETER;
    if (!__atomic_load_n(&g_server_init_count, __ATOMIC_ACQUIRE)) {
        tt_set_last_error(0);
        return ERR_INVALID_HANDLE;
    }
    if (len && !tt_mem_readable(info, len)) return ERR_NOACCESS;

    /* Copy & validate caller memory and resolve any RequestQueueHandle outside g_mu (H3) */
    tt::Ref bind_qobj;
    bool bind_present = false;
    bool bind_null_handle = false;
    HTTP_STATE_INFO_ si = {};
    HTTP_QOS_SETTING_INFO_ qi = {};
    HTTP_TIMEOUT_LIMIT_INFO_ ti = {};
    ULONG uval = 0;

    switch (prop) {
    case PropBinding: {
        if (len < sizeof(HTTP_BINDING_INFO_)) return ERR_INSUFFICIENT_BUFFER;
        HTTP_BINDING_INFO_ bi;
        memcpy(&bi, info, sizeof bi);
        if (bi.Flags & 1) {
            bind_present = true;
            if (!bi.RequestQueueHandle) bind_null_handle = true;
            else bind_qobj = get_queue_obj(bi.RequestQueueHandle);
        }
        break;
    }
    case PropState:
        if (len < sizeof si) return ERR_INSUFFICIENT_BUFFER;
        memcpy(&si, info, sizeof si);
        if (si.State > 1) return ERR_INVALID_PARAMETER;
        break;
    case PropTimeouts:
        if (len < sizeof(HTTP_TIMEOUT_LIMIT_INFO_)) return ERR_INSUFFICIENT_BUFFER;
        memcpy(&ti, info, sizeof ti);
        break;
    case PropQos:
        if (len < sizeof qi) return ERR_INSUFFICIENT_BUFFER;
        memcpy(&qi, info, sizeof qi);
        if (qi.QosType > 2) return ERR_INVALID_PARAMETER;
        break;
    case Prop503Verbosity:
        if (len < sizeof(ULONG)) return ERR_INSUFFICIENT_BUFFER;
        memcpy(&uval, info, sizeof uval);
        if (uval > 2) return ERR_INVALID_PARAMETER;
        break;
    case PropAuthentication:
    case PropLogging:
    case PropExtendedAuthentication:
    case PropChannelBind:
        if (len < sizeof(ULONG)) return ERR_INSUFFICIENT_BUFFER;
        break;
    default:
        return ERR_INVALID_PARAMETER;
    }

    tt::SysvScopedLock lk(g_mu);
    if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
    HttpUrlGroup *g = find_group_locked(group_id);
    if (!g) {
        lk.unlock();
        tt_set_last_error(0);
        return ERR_INVALID_PARAMETER;
    }
    ULONG r = NO_ERROR;
    if (prop == PropBinding) {
        if (bind_present) {
            if (bind_null_handle) r = ERR_INVALID_PARAMETER;
            else if (!bind_qobj) r = ERR_INVALID_HANDLE;
            else {
                HttpQueue *q = queue_of(bind_qobj.get());
                if (!q || q->closed) r = ERR_INVALID_HANDLE;
                else if (!q->v2) r = ERR_INVALID_PARAMETER;
                else g->queue = q;
            }
        } else {
            g->queue = nullptr;
        }
    } else if (prop == PropState) {
        g->enabled = (si.Flags & 1) ? (si.State == 0) : true;
    } else if (prop == PropTimeouts) {
        g->timeouts = ti;
    } else if (prop == Prop503Verbosity) {
        g->verbosity_503 = uval;
    }
    return r;
}

static WINAPI ULONG tt_HttpQueryUrlGroupProperty(uint64_t group_id, ULONG prop, void *info, ULONG len, ULONG *ret_len)
{
    if (ret_len && !tt_mem_writable(ret_len, sizeof *ret_len)) return ERR_NOACCESS;
    if (info && len && !tt_mem_writable(info, len)) return ERR_NOACCESS;
    if (!info && !ret_len) return ERR_INVALID_PARAMETER;

    bool enabled = false;
    HTTP_TIMEOUT_LIMIT_INFO_ ti = {};
    ULONG v503 = 0;
    {
        tt::SysvScopedLock lk(g_mu);
        if (!g_server_init_count) {
            /* like Set/AddUrl: without server init no group handle is valid (Win11: 6) */
            lk.unlock();
            tt_set_last_error(0);
            return ERR_INVALID_HANDLE;
        }
        HttpUrlGroup *g = find_group_locked(group_id);
        if (!g) {
            lk.unlock();
            tt_set_last_error(0);
            return ERR_INVALID_PARAMETER;
        }
        enabled = g->enabled;
        ti = g->timeouts;
        v503 = g->verbosity_503;
    }

    ULONG need = 0;
    BYTE tmp[sizeof(HTTP_TIMEOUT_LIMIT_INFO_)] = {};
    if (prop == PropState) {
        HTTP_STATE_INFO_ si{};
        si.Flags = 1;
        si.State = enabled ? 0u : 1u;
        need = sizeof si;
        memcpy(tmp, &si, need);
    } else if (prop == PropTimeouts) {
        need = sizeof ti;
        memcpy(tmp, &ti, need);
    } else if (prop == Prop503Verbosity) {
        need = sizeof v503;
        memcpy(tmp, &v503, need);
    } else {
        return ERR_INVALID_PARAMETER;   /* incl. Binding: not a documented query property; Win11 -> 87 */
    }
    if (!info || len < need) {
        if (ret_len && !tt_poke_copy(ret_len, &need, sizeof need)) return ERR_NOACCESS;
        return ERR_MORE_DATA;
    }
    if (ret_len && !tt_mem_writable(ret_len, sizeof *ret_len)) return ERR_NOACCESS;
    if (!tt_poke_copy(info, tmp, need)) return ERR_NOACCESS;
    if (ret_len && !tt_poke_copy(ret_len, &need, sizeof need)) return ERR_NOACCESS;
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpCreateRequestQueue(HTTPAPI_VERSION_ v, const WCHAR *name, void *sa, ULONG flags, HANDLE *out_handle)
{
    if (!out_handle) return ERR_INVALID_PARAMETER;
    if (!tt_mem_writable(out_handle, sizeof *out_handle)) return ERR_NOACCESS;
    if (flags & ~(HTTP_CREATE_RQ_OPEN_EXISTING | HTTP_CREATE_RQ_CONTROLLER)) return ERR_INVALID_PARAMETER;
    if ((flags & HTTP_CREATE_RQ_OPEN_EXISTING) && (flags & HTTP_CREATE_RQ_CONTROLLER)) return ERR_INVALID_PARAMETER;
    if ((flags & HTTP_CREATE_RQ_OPEN_EXISTING) && !name) return ERR_INVALID_PARAMETER;
    if (!__atomic_load_n(&g_server_init_count, __ATOMIC_ACQUIRE)) return ERR_DLL_INIT_FAILED;
    if (!((v.major == 1 && v.minor == 0) || (v.major == 2 && v.minor == 0)))
        return ERR_REVISION_MISMATCH;

    /* Copy & validate SECURITY_ATTRIBUTES once (no TOCTOU) and build self-relative SD before taking g_mu (H3, NH-50) */
    struct SA_ { DWORD nLength; void *lpSecurityDescriptor; BOOL bInheritHandle; };
    tt_sa_copy sa_own;
    const void *sa_ptr = nullptr;
    std::vector<BYTE> sd_raw;
    if (sa) {
        if (!tt_mem_readable(sa, sizeof(SA_))) return ERR_NOACCESS;
        SA_ sa_peek = {};
        memcpy(&sa_peek, sa, sizeof sa_peek);
        sa_ptr = &sa_peek;
        if (DWORD sa_err = sa_own.check(sa_ptr)) return sa_err;
        if (sa_peek.lpSecurityDescriptor && !(flags & HTTP_CREATE_RQ_OPEN_EXISTING)) {
            if (!sa_own.own.sd || !tt_sa_build_sd_for_type(TT_OBJ_CUSTOM, TT_HTTP_QUEUE_KIND, sa_ptr, &sd_raw))
                return ERR_OUTOFMEMORY;
        }
    }

    std::string name_lower;
    if (name) {
        std::string name_u8;
        ULONG ne = read_guest_wstr_u8_http(name, name_u8);
        if (ne != NO_ERROR) return ne;
        if (!name_u8.empty()) {
            name_lower = to_lower_ascii(name_u8);
        } else if (flags & HTTP_CREATE_RQ_OPEN_EXISTING) {
            return ERR_INVALID_PARAMETER;
        }
    }

    tt_object *o = nullptr;
    HANDLE h = nullptr;
    {
        tt::SysvScopedLock lk(g_mu);
        if (!g_server_init_count) return ERR_DLL_INIT_FAILED;

        if (!name_lower.empty()) {
            if (flags & HTTP_CREATE_RQ_OPEN_EXISTING) {
                /* Atomically pin (refs, handles) (> 0 -> +1) so concurrent last-close cannot race (H5) */
                tt_object *pinned = nullptr;
                for (HttpQueue *q : g_queues) {
                    if (q->closed || q->name_lower != name_lower) continue;
                    if (tt_object_handle_pin(q->obj)) {
                        pinned = q->obj;
                        break;
                    }
                }
                lk.unlock();
                if (!pinned) return ERR_FILE_NOT_FOUND;
                DWORD granted = 0;
                if (DWORD ae = tt_object_access_check(pinned, 0xC0100000u /* GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE */, false, &granted)) {
                    tt_object_handle_unpin(pinned);
                    return ae;
                }
                tt::Ref pin(tt_object_try_ref(pinned) ? pinned : nullptr);
                HANDLE oh = tt_handle_alloc_counted(pinned, granted, sa_ptr && tt_sa_inherit(sa_ptr), true);
                if (!oh) {
                    pin = tt::Ref();
                    tt_object_release(pinned); /* handle_alloc_counted already dropped the counted handle on failure */
                    return ERR_NOT_ENOUGH_MEMORY;
                }
                if (!tt_poke_copy(out_handle, &oh, sizeof oh)) {
                    if (pin) tt_handle_close_if(oh, pin.get());
                    return ERR_NOACCESS;
                }
                return NO_ERROR;
            }
            for (HttpQueue *q : g_queues) {
                if (!q->closed && q->name_lower == name_lower &&
                    __atomic_load_n(&q->obj->handles, __ATOMIC_ACQUIRE) > 0) {
                    return ERR_ALREADY_EXISTS;
                }
            }
        }

        if (!tt::try_vec_grow(g_queues, g_queues.size() + 1)) return ERR_OUTOFMEMORY;
        o = tt_object_new(TT_OBJ_CUSTOM);
        if (!o) return ERR_OUTOFMEMORY;
        constexpr size_t queue_probe = sizeof(HttpQueue) + 3u * (512u + 32u * sizeof(void *));
        auto *q = tt::try_alloc_probe(queue_probe) ? new (std::nothrow) HttpQueue() : nullptr;
        if (!q) {
            lk.unlock();
            tt_object_release(o);
            return ERR_OUTOFMEMORY;
        }
        q->obj = o;
        q->v2 = true;
        q->controller = (flags & HTTP_CREATE_RQ_CONTROLLER) != 0;
        q->name_lower = std::move(name_lower);
        o->u.custom.data = q;
        o->u.custom.kind = TT_HTTP_QUEUE_KIND;
        o->u.custom.last_close = http_queue_last_close;
        o->u.custom.destroy = http_queue_destroy;
        if (!sd_raw.empty()) tt_object_sd_set_raw(o, sd_raw.data(), sd_raw.size());
        tt::Ref pin_create(tt_object_try_ref(o) ? o : nullptr);
        h = tt_handle_alloc_sa(o, sa_ptr);
        if (!h) {
            lk.unlock();
            pin_create = tt::Ref();
            tt_object_release(o);
            return ERR_NOT_ENOUGH_MEMORY;
        }
        g_queues.push_back(q);
        __atomic_add_fetch(&g_http_queue_count, 1u, __ATOMIC_RELEASE);
        lk.unlock();
        if (!tt_poke_copy(out_handle, &h, sizeof h)) {
            if (pin_create) tt_handle_close_if(h, pin_create.get());
            return ERR_NOACCESS;
        }
        return NO_ERROR;
    }
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpCloseRequestQueue(HANDLE queue)
{
    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) { tt_set_last_error(ERR_INVALID_HANDLE); return ERR_INVALID_HANDLE; }
    if (!tt_handle_close_if(queue, qobj.get())) { tt_set_last_error(ERR_INVALID_HANDLE); return ERR_INVALID_HANDLE; }
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpShutdownRequestQueue(HANDLE queue)
{
    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;
    AsyncDoneList done;
    tt::SysvScopedLock lk(g_mu);
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) return ERR_INVALID_HANDLE;
    q->shutdown = true;
    bool any = false;
    cancel_queue_ops_locked(q, nullptr, 0, done, any);
    wait_flush_barrier_locked();
    unlock_and_flush_done(lk, done);
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpSetRequestQueueProperty(HANDLE queue, ULONG prop, void *info, ULONG len, ULONG r1, void *r2)
{
    if (r1 || r2 || !info || !len) return ERR_INVALID_PARAMETER;
    if (!tt_mem_readable(info, len)) return ERR_NOACCESS;
    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;

    /* Copy & validate caller property struct before taking g_mu (H3) */
    ULONG uval = 0;
    HTTP_STATE_INFO_ si = {};
    HTTP_QOS_SETTING_INFO_ qi = {};
    HTTP_TIMEOUT_LIMIT_INFO_ ti = {};
    switch (prop) {
    case PropQueueLength:
        if (len < sizeof(ULONG)) return ERR_INVALID_PARAMETER;
        memcpy(&uval, info, sizeof uval);
        if (uval == 0) return ERR_INVALID_PARAMETER;
        break;
    case PropState:
        if (len < sizeof si) return ERR_INVALID_PARAMETER;
        memcpy(&si, info, sizeof si);
        if (si.State > 1) return ERR_INVALID_PARAMETER;
        break;
    case Prop503Verbosity:
        if (len < sizeof(ULONG)) return ERR_INVALID_PARAMETER;
        memcpy(&uval, info, sizeof uval);
        if (uval > 2) return ERR_INVALID_PARAMETER;
        break;
    case PropTimeouts:
        if (len < sizeof(HTTP_TIMEOUT_LIMIT_INFO_)) return ERR_INVALID_PARAMETER;
        memcpy(&ti, info, sizeof ti);
        break;
    case PropQos:
        if (len < sizeof qi) return ERR_INVALID_PARAMETER;
        memcpy(&qi, info, sizeof qi);
        if (qi.QosType > 2) return ERR_INVALID_PARAMETER;
        break;
    default:
        return ERR_INVALID_PARAMETER;
    }

    tt::SysvScopedLock lk(g_mu);
    if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) return ERR_INVALID_HANDLE;
    if (prop == PropQueueLength) q->max_queue_len = uval;
    else if (prop == PropState) q->enabled = (si.Flags & 1) ? (si.State == 0) : true;
    else if (prop == Prop503Verbosity) q->verbosity_503 = uval;
    else if (prop == PropTimeouts) q->timeouts = ti;
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpQueryRequestQueueProperty(HANDLE queue, ULONG prop, void *info, ULONG len, ULONG r1, ULONG *ret_len, void *r2)
{
    if (r1 || r2) return ERR_INVALID_PARAMETER;
    if (ret_len && !tt_mem_writable(ret_len, sizeof *ret_len)) return ERR_NOACCESS;
    if (info && len && !tt_mem_writable(info, len)) return ERR_NOACCESS;
    if (!info && !ret_len) return ERR_INVALID_PARAMETER;
    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;

    ULONG max_q = 0;
    bool enabled = false;
    ULONG v503 = 0;
    HTTP_TIMEOUT_LIMIT_INFO_ ti = {};
    {
        tt::SysvScopedLock lk(g_mu);
        if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
        HttpQueue *q = queue_of(qobj.get());
        if (!q || q->closed) return ERR_INVALID_HANDLE;
        max_q = q->max_queue_len;
        enabled = q->enabled;
        v503 = q->verbosity_503;
        ti = q->timeouts;
    }

    ULONG need = 0;
    BYTE tmp[sizeof(HTTP_TIMEOUT_LIMIT_INFO_)] = {};
    if (prop == PropQueueLength) {
        need = sizeof max_q;
        memcpy(tmp, &max_q, need);
    } else if (prop == PropState) {
        HTTP_STATE_INFO_ si{};
        si.Flags = 1;
        si.State = enabled ? 0u : 1u;
        need = sizeof si;
        memcpy(tmp, &si, need);
    } else if (prop == Prop503Verbosity) {
        need = sizeof v503;
        memcpy(tmp, &v503, need);
    } else if (prop == PropTimeouts) {
        need = sizeof ti;
        memcpy(tmp, &ti, need);
    } else {
        return ERR_INVALID_PARAMETER;
    }
    if (!info || len < need) {
        if (ret_len && !tt_poke_copy(ret_len, &need, sizeof need)) return ERR_NOACCESS;
        return ERR_MORE_DATA;
    }
    if (ret_len && !tt_mem_writable(ret_len, sizeof *ret_len)) return ERR_NOACCESS;
    if (!tt_poke_copy(info, tmp, need)) return ERR_NOACCESS;
    if (ret_len && !tt_poke_copy(ret_len, &need, sizeof need)) return ERR_NOACCESS;
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpCancelHttpRequest(HANDLE queue, uint64_t req_id, void *ov)
{
    if (ov && !tt_mem_writable(ov, sizeof(OVERLAPPED_))) return ERR_NOACCESS;
    tt::RetireObjPin qobj;
    {
        tt::NoStop ns;
        qobj.take_locked(get_queue_obj(queue).release());
    }
    if (!qobj) return ERR_INVALID_HANDLE;
    if (req_id == HTTP_NULL_ID_) return ERR_CONNECTION_INVALID;

    AsyncDoneList done;
    {
        tt::SysvScopedLock lk(g_mu);
        HttpQueue *q = queue_of(qobj.get());
        if (!q || q->closed) return ERR_INVALID_HANDLE;
        HttpConn *conn = find_conn_by_req_locked(q, req_id);
        if (!conn) return ERR_CONNECTION_INVALID;
        if (conn->fd >= 0) { tt::KeepErrno ke; shutdown(conn->fd, SHUT_RDWR); }
        destroy_conn_locked(conn, done);
        wait_flush_barrier_locked();
        unlock_and_flush_done(lk, done);
    }

    if (ov) {
        tt_overlapped_start(ov);
        tt_overlapped_complete(qobj.get(), ov, 0, 0, true);
    }
    return NO_ERROR;
}

/* ---- Request / Entity Body / Response I/O ---- */

static WINAPI ULONG tt_HttpReceiveHttpRequest(HANDLE queue, uint64_t req_id, ULONG flags,
                                              void *req_buf, ULONG req_buf_len,
                                              ULONG *bytes_returned, void *ov)
{
    tt::RetireObjPin qobj;
    {
        tt::NoStop ns;
        qobj.take_locked(get_queue_obj(queue).release());
    }
    if (queue && !qobj) return ERR_INVALID_HANDLE;
    if (!queue && !req_buf && !req_buf_len && !flags) { tt_set_last_error(0); return ERR_INVALID_HANDLE; }
    if (flags & ~(HTTP_RECV_REQ_COPY_BODY | HTTP_RECV_REQ_FLUSH_BODY)) return ERR_INVALID_PARAMETER;
    if ((flags & HTTP_RECV_REQ_COPY_BODY) && (flags & HTTP_RECV_REQ_FLUSH_BODY)) return ERR_INVALID_PARAMETER;
    if (!__atomic_load_n(&g_server_init_count, __ATOMIC_ACQUIRE)) return ERR_DLL_INIT_FAILED;
    if (!qobj) return ERR_INVALID_HANDLE;
    if (!req_buf) return ERR_INVALID_PARAMETER;
    if (req_buf_len < sizeof(HTTP_REQUEST_V1_)) return ERR_INSUFFICIENT_BUFFER;

    /* Probe all caller-writable buffers BEFORE locking g_mu or queueing to native I/O thread (H3) */
    if (!tt_vm_buf_writable(req_buf, req_buf_len)) return ERR_NOACCESS;
    if (bytes_returned && !tt_mem_writable(bytes_returned, sizeof *bytes_returned)) return ERR_NOACCESS;
    if (ov && !tt_mem_writable(ov, sizeof(OVERLAPPED_))) return ERR_NOACCESS;

    tt::UnwindUndo sync_undo(nullptr, sync_op_undo, true);
    tt::SysvScopedLock lk(g_mu);
    if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) return ERR_INVALID_HANDLE;
    if (q->shutdown) return ERR_OPERATION_ABORTED;

    if (req_id != HTTP_NULL_ID_) {
        HttpConn *conn = find_conn_by_req_locked(q, req_id);
        if (!conn || conn->req_state != ReqState::PendingRetry) return ERR_CONNECTION_INVALID;
        ULONG bytes = 0;
        ULONG err = pack_http_request_locked(conn, flags, req_buf, req_buf_len, bytes);
        lk.unlock();
        if (err == ERR_NOACCESS) return ERR_NOACCESS;
        if (bytes_returned && !tt_poke_copy(bytes_returned, &bytes, sizeof bytes)) return ERR_NOACCESS;
        if (ov) {
            if (err == NO_ERROR) {
                tt_overlapped_start(ov);
                tt_overlapped_complete(qobj.get(), ov, 0, bytes, true);
            } else if (err == ERR_MORE_DATA) {
                tt_overlapped_start(ov);
                tt_overlapped_complete(qobj.get(), ov, ST_BUFFER_OVERFLOW, bytes, false);
            }
        }
        return err;
    }

    /* RequestId == HTTP_NULL_ID: check if a queued request is already waiting */
    if (!q->queued_conns.empty()) {
        HttpConn *conn = q->queued_conns.front();
        ULONG bytes = 0;
        ULONG err = pack_http_request_locked(conn, flags, req_buf, req_buf_len, bytes);
        if (err == ERR_NOACCESS)
            return ERR_NOACCESS;
        q->queued_conns.pop_front();
        lk.unlock();
        if (bytes_returned && !tt_poke_copy(bytes_returned, &bytes, sizeof bytes)) return ERR_NOACCESS;
        if (ov) {
            if (err == NO_ERROR) {
                tt_overlapped_start(ov);
                tt_overlapped_complete(qobj.get(), ov, 0, bytes, true);
            } else if (err == ERR_MORE_DATA) {
                tt_overlapped_start(ov);
                tt_overlapped_complete(qobj.get(), ov, ST_BUFFER_OVERFLOW, bytes, false);
            }
        }
        return err;
    }

    /* Nothing ready yet: pend (async) or block (sync) */
    if (ov) {
        auto *op = new (std::nothrow) PendingOp();
        if (!op) return ERR_OUTOFMEMORY;
        if (!tt::try_deque_push_ok(q->recv_ops)) {
            delete op;
            return ERR_OUTOFMEMORY;
        }
        if (!init_pending_ov_locked(ov)) {
            delete op;
            return ERR_NOACCESS;
        }
        op->kind = OpKind::RecvReq;
        op->queue_obj = qobj.get();
        __atomic_add_fetch(&op->queue_obj->refs, 1, __ATOMIC_ACQ_REL);
        op->queue = q;
        op->req_id = HTTP_NULL_ID_;
        op->flags = flags;
        op->buf = req_buf;
        op->buf_len = req_buf_len;
        op->issuer = tt_issuer();
        op->ov = ov;
        q->recv_ops.push_back(op);
        return ERR_IO_PENDING;
    }

    auto *op = new (std::nothrow) PendingOp();
    if (!op) return ERR_OUTOFMEMORY;
    op->kind = OpKind::RecvReq;
    op->queue_obj = qobj.get();
    op->queue = q;
    op->req_id = HTTP_NULL_ID_;
    op->flags = flags;
    op->buf = req_buf;
    op->buf_len = req_buf_len;
    op->issuer = tt_issuer();
    if (!enqueue_sync_op_locked(op, q->recv_ops, sync_undo)) {
        delete op;
        return ERR_OUTOFMEMORY;
    }
    ULONG out_bytes = 0;
    ULONG err = wait_sync_op_unlock(op, sync_undo, lk, &out_bytes);
    if (bytes_returned && (err == NO_ERROR || err == ERR_MORE_DATA))
        if (!tt_poke_copy(bytes_returned, &out_bytes, sizeof out_bytes)) return ERR_NOACCESS;
    return err;
}

static WINAPI ULONG tt_HttpReceiveRequestEntityBody(HANDLE queue, uint64_t req_id, ULONG flags,
                                                    void *buf, ULONG buf_len,
                                                    ULONG *bytes_returned, void *ov)
{
    tt::RetireObjPin qobj;
    {
        tt::NoStop ns;
        qobj.take_locked(get_queue_obj(queue).release());
    }
    if (!qobj) {
        if (!queue && !buf && !buf_len && !flags) tt_set_last_error(0);
        return ERR_INVALID_HANDLE;
    }
    if (flags & ~HTTP_RECV_BODY_FILL_BUFFER) return ERR_INVALID_PARAMETER;
    if (!__atomic_load_n(&g_server_init_count, __ATOMIC_ACQUIRE)) return ERR_DLL_INIT_FAILED;
    if (!buf || !buf_len) return ERR_INVALID_PARAMETER;
    if (req_id == HTTP_NULL_ID_) return ERR_CONNECTION_INVALID;

    /* Probe caller buffers BEFORE taking g_mu or queueing to native I/O thread (H3) */
    if (!tt_vm_buf_writable(buf, buf_len)) return ERR_NOACCESS;
    if (bytes_returned && !tt_mem_writable(bytes_returned, sizeof *bytes_returned)) return ERR_NOACCESS;
    if (ov && !tt_mem_writable(ov, sizeof(OVERLAPPED_))) return ERR_NOACCESS;

    tt::UnwindUndo sync_undo(nullptr, sync_op_undo, true);

    AsyncDoneList done;
    OptSysvLock lk(std::in_place, g_mu);
    if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) return ERR_INVALID_HANDLE;
    if (q->shutdown) return ERR_OPERATION_ABORTED;

    HttpConn *conn = find_conn_by_req_locked(q, req_id);
    if (!conn || (conn->req_state != ReqState::Active && conn->req_state != ReqState::SendingMore))
        return ERR_CONNECTION_INVALID;

    /* Decode any buffered rx_buf bytes first so decoded_body/body_eof/body_error are up to date (H2) */
    feed_body_from_rx_locked(conn, done);
    drop_abandoned_front_locked(conn->body_ops);

    if (conn->body_error && conn->body_ops.empty()) {
        unlock_and_flush_done(*lk, done);
        return ERR_NETNAME_DELETED;
    }

    bool fill = (flags & HTTP_RECV_BODY_FILL_BUFFER) != 0;
    size_t pre_written = 0;
    tt::TryBuf taken_copy;
    auto restore_consumed = [&]() {
        if (taken_copy.size() > 0) {
            if (conn->decoded_off >= taken_copy.size()) {
                conn->decoded_off -= taken_copy.size();
                memcpy(&conn->decoded_body[conn->decoded_off], taken_copy.data(), taken_copy.size());
            } else {
                size_t want_sz = 0;
                if (tt::checked_add(conn->decoded_body.size(), taken_copy.size(), &want_sz) &&
                    tt::try_str_reserve(conn->decoded_body, want_sz))
                    conn->decoded_body.insert(conn->decoded_off, taken_copy.data(), taken_copy.size());
                else
                    conn->body_error = true;
            }
        }
    };

    /* Only consume directly when no earlier body_ops are queued (preserves FIFO ordering, M4) */
    if (conn->body_ops.empty()) {
        while (conn->decoded_avail() > 0 && pre_written < buf_len) {
            size_t take = std::min<size_t>(conn->decoded_avail(), buf_len - pre_written);
            if (!tt_poke_copy((BYTE *)buf + pre_written, conn->decoded_data(), take)) {
                restore_consumed();
                wake_io_locked();
                unlock_and_flush_done(*lk, done);
                return ERR_NOACCESS;
            }
            if (fill && !taken_copy.append(conn->decoded_data(), take)) {
                restore_consumed();
                wake_io_locked();
                unlock_and_flush_done(*lk, done);
                return ERR_OUTOFMEMORY;
            }
            conn->decoded_consume(take);
            pre_written += take;
            /* Immediately pull more from rx_buf into decoded_body so keep-alive >256KB never stalls (H2) */
            feed_body_from_rx_locked(conn, done);
            if (!fill) break;
        }

        if (pre_written > 0 && (!fill || pre_written == buf_len || conn->body_eof)) {
            wake_io_locked();
            unlock_and_flush_done(*lk, done);
            ULONG got = (ULONG)pre_written;
            if (bytes_returned && !tt_poke_copy(bytes_returned, &got, sizeof got)) return ERR_NOACCESS;
            if (ov) {
                tt_overlapped_start(ov);
                tt_overlapped_complete(qobj.get(), ov, 0, got, true);
            }
            return NO_ERROR;
        }

        if (conn->body_error) {
            unlock_and_flush_done(*lk, done);
            return ERR_NETNAME_DELETED;
        }

        if (conn->body_eof) {
            unlock_and_flush_done(*lk, done);
            if (bytes_returned) {
                ULONG z = 0;
                if (!tt_poke_copy(bytes_returned, &z, sizeof z)) return ERR_NOACCESS;
            }
            return ERR_HANDLE_EOF;
        }
    }

    /* Wait for more body bytes from the client socket (incremental FILL_BUFFER keeps pre_written, H2) */
    if (ov) {
        auto *op = new (std::nothrow) PendingOp();
        if (!op || !tt::try_deque_push_ok(conn->body_ops)) {
            delete op;
            restore_consumed();
            wake_io_locked();
            unlock_and_flush_done(*lk, done);
            return ERR_OUTOFMEMORY;
        }
        if (!init_pending_ov_locked(ov)) {
            delete op;
            restore_consumed();
            wake_io_locked();
            unlock_and_flush_done(*lk, done);
            return ERR_NOACCESS;
        }
        op->kind = OpKind::RecvBody;
        op->queue_obj = qobj.get();
        __atomic_add_fetch(&op->queue_obj->refs, 1, __ATOMIC_ACQ_REL);
        op->queue = q;
        op->req_id = req_id;
        op->flags = flags;
        op->buf = buf;
        op->buf_len = buf_len;
        op->buf_written = pre_written;
        op->issuer = tt_issuer();
        op->ov = ov;
        conn->body_ops.push_back(op);
        wake_io_locked();
        unlock_and_flush_done(*lk, done);
        return ERR_IO_PENDING;
    }

    auto *op = new (std::nothrow) PendingOp();
    if (!op) {
        restore_consumed();
        wake_io_locked();
        unlock_and_flush_done(*lk, done);
        return ERR_OUTOFMEMORY;
    }
    op->kind = OpKind::RecvBody;
    op->queue_obj = qobj.get();
    op->queue = q;
    op->req_id = req_id;
    op->flags = flags;
    op->buf = buf;
    op->buf_len = buf_len;
    op->buf_written = pre_written;
    op->issuer = tt_issuer();
    if (!enqueue_sync_op_locked(op, conn->body_ops, sync_undo)) {
        delete op;
        restore_consumed();
        wake_io_locked();
        unlock_and_flush_done(*lk, done);
        return ERR_OUTOFMEMORY;
    }
    wake_io_locked();
    if (!done.empty()) {
        unlock_and_flush_done(*lk, done);
        lk.emplace(g_mu);
    }
    ULONG out_bytes = 0;
    ULONG err = wait_sync_op_unlock(op, sync_undo, *lk, &out_bytes);
    if (bytes_returned && (err == NO_ERROR || err == ERR_HANDLE_EOF))
        if (!tt_poke_copy(bytes_returned, &out_bytes, sizeof out_bytes)) return ERR_NOACCESS;
    return err;
}

static WINAPI ULONG tt_HttpSendHttpResponse(HANDLE queue, uint64_t req_id, ULONG flags,
                                            void *resp_raw, void *cache_policy,
                                            ULONG *bytes_sent, void *r1, ULONG r2,
                                            void *ov, void *log_data)
{
    (void)cache_policy;
    (void)log_data;
    if (r1 || r2 || !resp_raw) return ERR_INVALID_PARAMETER;
    if (flags & ~(HTTP_SEND_FLAG_DISCONNECT | HTTP_SEND_FLAG_MORE_DATA | HTTP_SEND_FLAG_BUFFER_DATA |
                  HTTP_SEND_FLAG_ENABLE_NAGLING | HTTP_SEND_FLAG_PROCESS_RANGES | HTTP_SEND_FLAG_OPAQUE))
        return ERR_INVALID_PARAMETER;
    if (!__atomic_load_n(&g_server_init_count, __ATOMIC_ACQUIRE)) return ERR_DLL_INIT_FAILED;

    tt::RetireObjPin qobj;
    {
        tt::NoStop ns;
        qobj.take_locked(get_queue_obj(queue).release());
    }
    if (!qobj) return ERR_INVALID_HANDLE;
    if (req_id == HTTP_NULL_ID_) return ERR_CONNECTION_INVALID;

    /* Probe caller buffers BEFORE dereferencing or taking g_mu (H3) */
    if (!tt_mem_readable(resp_raw, sizeof(HTTP_RESPONSE_V1_))) return ERR_NOACCESS;
    if (bytes_sent && !tt_mem_writable(bytes_sent, sizeof *bytes_sent)) return ERR_NOACCESS;
    if (ov && !tt_mem_writable(ov, sizeof(OVERLAPPED_))) return ERR_NOACCESS;

    HTTP_RESPONSE_V1_ resp;
    memcpy(&resp, resp_raw, sizeof resp);
    if (resp.StatusCode == 0 || resp.StatusCode > 999) return ERR_INVALID_PARAMETER;
    /* Snapshot guest reason and headers BEFORE validation and blocking chunk I/O (H14L-38). */
    std::string reason;
    if (resp.ReasonLength > 0) {
        if (!resp.pReason) return ERR_INVALID_PARAMETER;
        if (!tt::try_str_reset_resize(reason, resp.ReasonLength)) return ERR_NOT_ENOUGH_MEMORY;
        if (!tt_peek_copy(reason.data(), resp.pReason, resp.ReasonLength)) return ERR_NOACCESS;
        if (has_crlf_or_nul(reason.data(), reason.size())) return ERR_INVALID_PARAMETER;
    }
    if (resp.Headers.UnknownHeaderCount > 0) {
        if (!resp.Headers.pUnknownHeaders) return ERR_INVALID_PARAMETER;
        if (!tt_mem_readable(resp.Headers.pUnknownHeaders,
                             (size_t)resp.Headers.UnknownHeaderCount * sizeof(HTTP_UNKNOWN_HEADER_)))
            return ERR_NOACCESS;
    }

    /* Validate unknown headers upfront & detect Content-Length / Transfer-Encoding / Connection (H3, M6) */
    bool has_cl = resp.Headers.KnownHeaders[HdrContentLength].RawValueLength > 0;
    bool has_te = resp.Headers.KnownHeaders[HdrTransferEncoding].RawValueLength > 0;
    bool caller_close = false;
    std::string known_vals[HdrResponseMaximum];
    for (uint32_t i = 0; i < HdrResponseMaximum; i++) {
        const HTTP_KNOWN_HEADER_ &kh = resp.Headers.KnownHeaders[i];
        if (kh.RawValueLength > 0) {
            if (!kh.pRawValue) return ERR_INVALID_PARAMETER;
            if (!tt::try_str_reset_resize(known_vals[i], kh.RawValueLength)) return ERR_NOT_ENOUGH_MEMORY;
            if (!tt_peek_copy(known_vals[i].data(), kh.pRawValue, kh.RawValueLength)) return ERR_NOACCESS;
            if (has_crlf_or_nul(known_vals[i].data(), known_vals[i].size())) return ERR_INVALID_PARAMETER;
        }
    }
    std::vector<std::pair<std::string, std::string>> unk_hdrs;
    if (resp.Headers.UnknownHeaderCount > 0 && !tt::try_vec_grow(unk_hdrs, resp.Headers.UnknownHeaderCount))
        return ERR_NOT_ENOUGH_MEMORY;
    const BYTE *up = (const BYTE *)resp.Headers.pUnknownHeaders;
    for (USHORT i = 0; i < resp.Headers.UnknownHeaderCount; i++) {
        HTTP_UNKNOWN_HEADER_ uh;
        if (!tt_peek_copy(&uh, up + (size_t)i * sizeof uh, sizeof uh)) return ERR_NOACCESS;
        if (uh.NameLength == 0 || !uh.pName) return ERR_INVALID_PARAMETER;
        std::string nm;
        if (!tt::try_str_reset_resize(nm, uh.NameLength)) return ERR_NOT_ENOUGH_MEMORY;
        if (!tt_peek_copy(nm.data(), uh.pName, uh.NameLength)) return ERR_NOACCESS;
        for (unsigned char c : nm)
            if (!is_token_char(c)) return ERR_INVALID_PARAMETER;
        std::string vl;
        if (uh.RawValueLength > 0) {
            if (!uh.pRawValue) return ERR_INVALID_PARAMETER;
            if (!tt::try_str_reset_resize(vl, uh.RawValueLength)) return ERR_NOT_ENOUGH_MEMORY;
            if (!tt_peek_copy(vl.data(), uh.pRawValue, uh.RawValueLength)) return ERR_NOACCESS;
            if (has_crlf_or_nul(vl.data(), vl.size())) return ERR_INVALID_PARAMETER;
        }
        if (iequals_lit(nm.data(), nm.size(), "Content-Length")) has_cl = true;
        else if (iequals_lit(nm.data(), nm.size(), "Transfer-Encoding")) has_te = true;
        else if (iequals_lit(nm.data(), nm.size(), "Connection") && header_has_token_ci(vl, "close"))
            caller_close = true;
        unk_hdrs.emplace_back(std::move(nm), std::move(vl));
    }

    /* Prepare entity chunks (memory + streamed 64 KiB file fds + fragment cache) BEFORE taking g_mu */
    constexpr size_t tx_dq_probe = (sizeof(TxSegment) > 512u ? sizeof(TxSegment) : 512u) + 32u * sizeof(void *);
    if (!tt::try_alloc_probe(tx_dq_probe)) return ERR_NOT_ENOUGH_MEMORY;
    std::deque<TxSegment> body_segs;
    uint64_t body_total = 0;
    ULONG ge = prepare_tx_chunks(queue_of(qobj.get()), resp.EntityChunkCount, resp.pEntityChunks, body_segs, body_total);
    if (ge != NO_ERROR) return ge;

    /* Build wire HTTP/1.1 response header from validated snapshots */
    char sline[32];
    int slen = snprintf(sline, sizeof sline, "HTTP/1.1 %u ", (unsigned)resp.StatusCode);
    std::string wire;
    auto wire_append = [&](const char *p, size_t n) -> bool {
        size_t need = 0;
        if (!n) return true;
        if (!tt::checked_add(wire.size(), n, &need) || !tt::try_str_reserve(wire, need)) return false;
        wire.append(p, n);
        return true;
    };
    if ((slen > 0 && !wire_append(sline, (size_t)slen)) ||
        !wire_append(reason.data(), reason.size()) ||
        !wire_append("\r\n", 2))
        return ERR_NOT_ENOUGH_MEMORY;

    bool more_data = (flags & HTTP_SEND_FLAG_MORE_DATA) != 0;
    bool disconnect = (flags & HTTP_SEND_FLAG_DISCONNECT) != 0;
    bool no_body_status = (resp.StatusCode >= 100 && resp.StatusCode < 200) ||
                          resp.StatusCode == 204 || resp.StatusCode == 304;
    bool close_for_framing = more_data && !has_cl && !has_te && !no_body_status;
    bool force_close = disconnect || close_for_framing;

    std::vector<std::pair<size_t, size_t>> conn_hdr_spans;
    for (uint32_t i = 0; i < HdrResponseMaximum; i++) {
        const std::string &kv = known_vals[i];
        if (i == HdrDate) {
            char dbuf[64];
            size_t dn = format_http_date_header_buf(dbuf, sizeof dbuf);
            if (!wire_append(dbuf, dn)) return ERR_NOT_ENOUGH_MEMORY;
        } else if (!kv.empty()) {
            size_t span_start = wire.size();
            if (i == HdrConnection) {
                if (header_has_token_ci(kv, "close")) caller_close = true;
                if (force_close) continue;   /* override with Connection: close below (M6) */
            }
            if (!wire_append(RESP_HEADER_NAMES[i], strlen(RESP_HEADER_NAMES[i])) ||
                !wire_append(": ", 2) ||
                !wire_append(kv.data(), kv.size()) ||
                !wire_append("\r\n", 2))
                return ERR_NOT_ENOUGH_MEMORY;
            if (i == HdrConnection) {
                if (!tt::try_vec_grow(conn_hdr_spans, conn_hdr_spans.size() + 1u)) return ERR_NOT_ENOUGH_MEMORY;
                conn_hdr_spans.emplace_back(span_start, wire.size() - span_start);
            }
        } else if (i == HdrContentLength && !has_cl && !more_data && !has_te && !no_body_status) {
            char clbuf[64];
            int cln = snprintf(clbuf, sizeof clbuf, "Content-Length: %llu\r\n", (unsigned long long)body_total);
            if (cln > 0 && !wire_append(clbuf, (size_t)cln)) return ERR_NOT_ENOUGH_MEMORY;
        }
    }

    for (const auto &kv : unk_hdrs) {
        bool is_conn = iequals_lit(kv.first.data(), kv.first.size(), "Connection");
        if (force_close && is_conn)
            continue;
        size_t span_start = wire.size();
        if (!wire_append(kv.first.data(), kv.first.size()) ||
            !wire_append(": ", 2) ||
            !wire_append(kv.second.data(), kv.second.size()) ||
            !wire_append("\r\n", 2))
            return ERR_NOT_ENOUGH_MEMORY;
        if (is_conn) {
            if (!tt::try_vec_grow(conn_hdr_spans, conn_hdr_spans.size() + 1u)) return ERR_NOT_ENOUGH_MEMORY;
            conn_hdr_spans.emplace_back(span_start, wire.size() - span_start);
        }
    }

    if (force_close) {
        if (!wire_append("Connection: close\r\n", 19)) return ERR_NOT_ENOUGH_MEMORY;
    }

    size_t hdr_end = wire.size();
    if (!wire_append("\r\n", 2)) return ERR_NOT_ENOUGH_MEMORY;

    uint64_t total_wire64 = 0;
    if (!tt::checked_add((uint64_t)wire.size(), body_total, &total_wire64))
        return ERR_NOT_ENOUGH_MEMORY;
    ULONG total_wire = (ULONG)std::min<uint64_t>(total_wire64, UINT32_MAX);

    tt::UnwindUndo sync_undo(nullptr, sync_op_undo, true);

    AsyncDoneList done;
    OptSysvLock lk(std::in_place, g_mu);
    if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) return ERR_INVALID_HANDLE;
    if (q->shutdown) return ERR_OPERATION_ABORTED;
    HttpConn *conn = find_conn_by_req_locked(q, req_id);
    if (!conn || conn->req_state != ReqState::Active) return ERR_CONNECTION_INVALID;

    bool early_close = !more_data && !conn->body_eof;
    if (early_close && !force_close) {
        /* Early response before request body EOF closes the socket; replace any Connection headers with Connection: close (SIB-H14C-4). */
        static const char kConnClose[] = "Connection: close\r\n";
        size_t need_wire = 0;
        if (!tt::checked_add(wire.size(), sizeof(kConnClose) - 1, &need_wire) ||
            !tt::try_str_reserve(wire, need_wire))
            return ERR_NOT_ENOUGH_MEMORY;
        for (auto it = conn_hdr_spans.rbegin(); it != conn_hdr_spans.rend(); ++it) {
            wire.erase(it->first, it->second);
            hdr_end -= it->second;
        }
        wire.insert(hdr_end, kConnClose, sizeof(kConnClose) - 1);
        if (!tt::checked_add((uint64_t)wire.size(), body_total, &total_wire64))
            return ERR_NOT_ENOUGH_MEMORY;
        total_wire = (ULONG)std::min<uint64_t>(total_wire64, UINT32_MAX);
    }
    if (!tt::try_deque_push_n_ok(conn->tx_segs, body_segs.size() + 1))
        return ERR_NOT_ENOUGH_MEMORY;
    if (!conn->tx_append_mem(wire.data(), wire.size()))
        return ERR_NOT_ENOUGH_MEMORY;
    if (disconnect || caller_close || close_for_framing || early_close)
        conn->close_after_response = true;
    for (auto &seg : body_segs) conn->tx_segs.push_back(std::move(seg));
    body_segs.clear();
    conn->disconnect_after_tx = disconnect || conn->close_after_response;
    conn->req_state = more_data ? ReqState::SendingMore : ReqState::Finishing;
    conn->tx_queued += total_wire64;
    uint64_t end_seq = conn->tx_queued;
    FlushRes fr = flush_tx_locked(conn, done);

    if (fr == FlushRes::DestroyedErr) {
        unlock_and_flush_done(*lk, done);
        return ERR_NETNAME_DELETED;
    }

    if (fr == FlushRes::DestroyedOk || fr == FlushRes::Drained || conn->tx_flushed >= end_seq) {
        unlock_and_flush_done(*lk, done);
        if (bytes_sent && !tt_poke_copy(bytes_sent, &total_wire, sizeof total_wire)) return ERR_NOACCESS;
        if (ov) {
            tt_overlapped_start(ov);
            tt_overlapped_complete(qobj.get(), ov, 0, total_wire, true);
        }
        return NO_ERROR;
    }

    /* Remaining bytes queued for POLLOUT on I/O thread */
    if (ov) {
        auto *op = new (std::nothrow) PendingOp();
        if (!op || !tt::try_deque_push_ok(conn->tx_ops)) {
            delete op;
            wake_io_locked();
            unlock_and_flush_done(*lk, done);
            return ERR_OUTOFMEMORY;
        }
        if (!init_pending_ov_locked(ov)) {
            delete op;
            wake_io_locked();
            unlock_and_flush_done(*lk, done);
            return ERR_NOACCESS;
        }
        op->kind = OpKind::SendTx;
        op->queue_obj = qobj.get();
        __atomic_add_fetch(&op->queue_obj->refs, 1, __ATOMIC_ACQ_REL);
        op->queue = q;
        op->req_id = req_id;
        op->tx_target_bytes = total_wire;
        op->tx_end_seq = end_seq;
        op->issuer = tt_issuer();
        op->ov = ov;
        conn->tx_ops.push_back(op);
        wake_io_locked();
        unlock_and_flush_done(*lk, done);
        return ERR_IO_PENDING;
    }

    auto *op = new (std::nothrow) PendingOp();
    if (!op) {
        wake_io_locked();
        unlock_and_flush_done(*lk, done);
        return ERR_OUTOFMEMORY;
    }
    op->kind = OpKind::SendTx;
    op->queue_obj = qobj.get();
    op->queue = q;
    op->req_id = req_id;
    op->tx_target_bytes = total_wire;
    op->tx_end_seq = end_seq;
    op->issuer = tt_issuer();
    if (!enqueue_sync_op_locked(op, conn->tx_ops, sync_undo)) {
        delete op;
        wake_io_locked();
        unlock_and_flush_done(*lk, done);
        return ERR_OUTOFMEMORY;
    }
    wake_io_locked();
    /* Flush any prior async completions BEFORE blocking (M2) */
    if (!done.empty()) {
        unlock_and_flush_done(*lk, done);
        lk.emplace(g_mu);
    }
    ULONG out_bytes = 0;
    ULONG err = wait_sync_op_unlock(op, sync_undo, *lk, &out_bytes);
    if (bytes_sent && err == NO_ERROR)
        if (!tt_poke_copy(bytes_sent, &out_bytes, sizeof out_bytes)) return ERR_NOACCESS;
    return err;
}

static WINAPI ULONG tt_HttpSendResponseEntityBody(HANDLE queue, uint64_t req_id, ULONG flags,
                                                  USHORT chunk_count, void *chunks_raw,
                                                  ULONG *bytes_sent, void *r1, ULONG r2,
                                                  void *ov, void *log_data)
{
    (void)log_data;
    if (r1 || r2) return ERR_INVALID_PARAMETER;
    if (flags & ~(HTTP_SEND_FLAG_DISCONNECT | HTTP_SEND_FLAG_MORE_DATA | HTTP_SEND_FLAG_BUFFER_DATA |
                  HTTP_SEND_FLAG_ENABLE_NAGLING | HTTP_SEND_FLAG_PROCESS_RANGES | HTTP_SEND_FLAG_OPAQUE))
        return ERR_INVALID_PARAMETER;
    tt::RetireObjPin qobj;
    {
        tt::NoStop ns;
        qobj.take_locked(get_queue_obj(queue).release());
    }
    if (!qobj) {
        if (!queue && !req_id && !flags && !chunk_count && !chunks_raw) tt_set_last_error(0);
        return ERR_INVALID_HANDLE;
    }
    if (!__atomic_load_n(&g_server_init_count, __ATOMIC_ACQUIRE)) return ERR_DLL_INIT_FAILED;
    if (req_id == HTTP_NULL_ID_) return ERR_CONNECTION_INVALID;

    /* Probe caller output/overlapped pointers BEFORE taking g_mu (H3) */
    if (bytes_sent && !tt_mem_writable(bytes_sent, sizeof *bytes_sent)) return ERR_NOACCESS;
    if (ov && !tt_mem_writable(ov, sizeof(OVERLAPPED_))) return ERR_NOACCESS;

    constexpr size_t tx_dq_probe = (sizeof(TxSegment) > 512u ? sizeof(TxSegment) : 512u) + 32u * sizeof(void *);
    if (!tt::try_alloc_probe(tx_dq_probe)) return ERR_NOT_ENOUGH_MEMORY;
    std::deque<TxSegment> body_segs;
    uint64_t body_total = 0;
    ULONG ge = prepare_tx_chunks(queue_of(qobj.get()), chunk_count, chunks_raw, body_segs, body_total);
    if (ge != NO_ERROR) return ge;

    ULONG total_body = (ULONG)std::min<uint64_t>(body_total, UINT32_MAX);
    bool more_data = (flags & HTTP_SEND_FLAG_MORE_DATA) != 0;
    bool disconnect = (flags & HTTP_SEND_FLAG_DISCONNECT) != 0;

    tt::UnwindUndo sync_undo(nullptr, sync_op_undo, true);

    AsyncDoneList done;
    OptSysvLock lk(std::in_place, g_mu);
    if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) return ERR_INVALID_HANDLE;
    if (q->shutdown) return ERR_OPERATION_ABORTED;
    HttpConn *conn = find_conn_by_req_locked(q, req_id);
    if (!conn || conn->req_state != ReqState::SendingMore)
        return conn ? ERR_INVALID_PARAMETER : ERR_CONNECTION_INVALID;

    if (!tt::try_deque_push_n_ok(conn->tx_segs, body_segs.size()))
        return ERR_NOT_ENOUGH_MEMORY;
    if (disconnect) conn->disconnect_after_tx = true;
    if (!more_data) conn->req_state = ReqState::Finishing;
    for (auto &seg : body_segs) conn->tx_segs.push_back(std::move(seg));
    body_segs.clear();
    conn->tx_queued += body_total;
    uint64_t end_seq = conn->tx_queued;
    FlushRes fr = flush_tx_locked(conn, done);

    if (fr == FlushRes::DestroyedErr) {
        unlock_and_flush_done(*lk, done);
        return ERR_NETNAME_DELETED;
    }

    if (fr == FlushRes::DestroyedOk || fr == FlushRes::Drained || conn->tx_flushed >= end_seq) {
        unlock_and_flush_done(*lk, done);
        if (bytes_sent && !tt_poke_copy(bytes_sent, &total_body, sizeof total_body)) return ERR_NOACCESS;
        if (ov) {
            tt_overlapped_start(ov);
            tt_overlapped_complete(qobj.get(), ov, 0, total_body, true);
        }
        return NO_ERROR;
    }

    if (ov) {
        auto *op = new (std::nothrow) PendingOp();
        if (!op || !tt::try_deque_push_ok(conn->tx_ops)) {
            delete op;
            wake_io_locked();
            unlock_and_flush_done(*lk, done);
            return ERR_OUTOFMEMORY;
        }
        if (!init_pending_ov_locked(ov)) {
            delete op;
            wake_io_locked();
            unlock_and_flush_done(*lk, done);
            return ERR_NOACCESS;
        }
        op->kind = OpKind::SendTx;
        op->queue_obj = qobj.get();
        __atomic_add_fetch(&op->queue_obj->refs, 1, __ATOMIC_ACQ_REL);
        op->queue = q;
        op->req_id = req_id;
        op->tx_target_bytes = total_body;
        op->tx_end_seq = end_seq;
        op->issuer = tt_issuer();
        op->ov = ov;
        conn->tx_ops.push_back(op);
        wake_io_locked();
        unlock_and_flush_done(*lk, done);
        return ERR_IO_PENDING;
    }

    auto *op = new (std::nothrow) PendingOp();
    if (!op) {
        wake_io_locked();
        unlock_and_flush_done(*lk, done);
        return ERR_OUTOFMEMORY;
    }
    op->kind = OpKind::SendTx;
    op->queue_obj = qobj.get();
    op->queue = q;
    op->req_id = req_id;
    op->tx_target_bytes = total_body;
    op->tx_end_seq = end_seq;
    op->issuer = tt_issuer();
    if (!enqueue_sync_op_locked(op, conn->tx_ops, sync_undo)) {
        delete op;
        wake_io_locked();
        unlock_and_flush_done(*lk, done);
        return ERR_OUTOFMEMORY;
    }
    wake_io_locked();
    if (!done.empty()) {
        unlock_and_flush_done(*lk, done);
        lk.emplace(g_mu);
    }
    ULONG out_bytes = 0;
    ULONG err = wait_sync_op_unlock(op, sync_undo, *lk, &out_bytes);
    if (bytes_sent && err == NO_ERROR)
        if (!tt_poke_copy(bytes_sent, &out_bytes, sizeof out_bytes)) return ERR_NOACCESS;
    return err;
}

static WINAPI ULONG tt_HttpAddFragmentToCache(HANDLE queue, const WCHAR *url_prefix, void *data_chunk, void *cache_policy, void *ov)
{
    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;
    if (!url_prefix || !data_chunk) return ERR_INVALID_PARAMETER;
    std::string key;
    ULONG ue = read_guest_wstr_u8_http(url_prefix, key);
    if (ue != NO_ERROR) return ue;
    if (cache_policy && !tt_mem_readable(cache_policy, sizeof(HTTP_CACHE_POLICY_))) return ERR_NOACCESS;
    if (ov && !tt_mem_writable(ov, sizeof(OVERLAPPED_))) return ERR_NOACCESS;

    key = to_lower_ascii(key);
    if (key.empty()) return ERR_INVALID_PARAMETER;

    tt::TryBuf body;
    ULONG ge = gather_data_chunks(1, data_chunk, body);
    if (ge != NO_ERROR) return ge;

    {
        tt::SysvScopedLock lk(g_mu);
        if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
        HttpQueue *q = queue_of(qobj.get());
        if (!q || q->closed) return ERR_INVALID_HANDLE;
        auto existing = q->fragment_cache.find(key);
        if (existing == q->fragment_cache.end()) {
            if (!tt::try_hash_insert_probe(q->fragment_cache))
                return ERR_OUTOFMEMORY;
            q->fragment_cache_bytes += body.size();
            q->fragment_cache.emplace(std::move(key), std::move(body));
        } else {
            size_t old_sz = existing->second.size();
            q->fragment_cache_bytes = (q->fragment_cache_bytes - old_sz) + body.size();
            existing->second = std::move(body);
        }
    }

    if (ov) {
        tt_overlapped_start(ov);
        tt_overlapped_complete(qobj.get(), ov, 0, 0, true);
    }
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpReadFragmentFromCache(HANDLE queue, const WCHAR *url_prefix, void *byte_range,
                                                 void *buf, ULONG buf_len, ULONG *bytes_read, void *ov)
{
    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;
    if (!url_prefix) return ERR_INVALID_PARAMETER;
    std::string key;
    ULONG ue = read_guest_wstr_u8_http(url_prefix, key);
    if (ue != NO_ERROR) return ue;
    if (bytes_read && !tt_mem_writable(bytes_read, sizeof *bytes_read)) return ERR_NOACCESS;
    if (buf && buf_len && !tt_mem_writable(buf, buf_len)) return ERR_NOACCESS;
    if (ov && !tt_mem_writable(ov, sizeof(OVERLAPPED_))) return ERR_NOACCESS;

    HTTP_BYTE_RANGE_ br{ 0, HTTP_BYTE_RANGE_TO_EOF_ };
    if (byte_range && !tt_peek_copy(&br, byte_range, sizeof br)) return ERR_NOACCESS;

    key = to_lower_ascii(key);

    tt::TryBuf slice;
    ULONG need = 0;
    bool eof = false, more_data = false, oom = false;
    {
        tt::SysvScopedLock lk(g_mu);
        if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
        HttpQueue *q = queue_of(qobj.get());
        if (!q || q->closed) return ERR_INVALID_HANDLE;
        auto it = q->fragment_cache.find(key);
        if (it == q->fragment_cache.end()) return ERR_FILE_NOT_FOUND;
        if (br.StartingOffset >= it->second.size()) {
            eof = true;
        } else {
            uint64_t avail = it->second.size() - br.StartingOffset;
            uint64_t want = (br.Length == HTTP_BYTE_RANGE_TO_EOF_ || br.Length > avail) ? avail : br.Length;
            if (want > UINT32_MAX) want = UINT32_MAX;
            need = (ULONG)want;
            if (need > 0 && (!buf || buf_len < need)) {
                more_data = true;
            } else if (need > 0) {
                if (!slice.append(it->second.data() + br.StartingOffset, need)) oom = true;
            }
        }
    }

    if (eof) {
        ULONG z = 0;
        if (bytes_read && !tt_poke_copy(bytes_read, &z, sizeof z)) return ERR_NOACCESS;
        return ERR_HANDLE_EOF;
    }
    if (oom) return ERR_NOT_ENOUGH_MEMORY;
    if (more_data) {
        if (bytes_read && !tt_poke_copy(bytes_read, &need, sizeof need)) return ERR_NOACCESS;
        if (ov) {
            tt_overlapped_start(ov);
            tt_overlapped_complete(qobj.get(), ov, ST_BUFFER_OVERFLOW, need, false);
        }
        return ERR_MORE_DATA;
    }
    if (need > 0 && !tt_mem_writable(buf, need)) return ERR_NOACCESS;
    if (bytes_read && !tt_mem_writable(bytes_read, sizeof *bytes_read)) return ERR_NOACCESS;
    if (need > 0 && !tt_poke_copy(buf, slice.data(), need)) return ERR_NOACCESS;
    if (bytes_read && !tt_poke_copy(bytes_read, &need, sizeof need)) return ERR_NOACCESS;
    if (ov) {
        tt_overlapped_start(ov);
        tt_overlapped_complete(qobj.get(), ov, 0, need, true);
    }
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpFlushResponseCache(HANDLE queue, const WCHAR *url_prefix, ULONG flags, void *ov)
{
    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;
    if (!url_prefix) return ERR_INVALID_PARAMETER;
    std::string key;
    ULONG ue = read_guest_wstr_u8_http(url_prefix, key);
    if (ue != NO_ERROR) return ue;
    if (flags & ~1u) return ERR_INVALID_PARAMETER;
    if (ov && !tt_mem_writable(ov, sizeof(OVERLAPPED_))) return ERR_NOACCESS;

    key = to_lower_ascii(key);

    {
        tt::SysvScopedLock lk(g_mu);
        if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
        HttpQueue *q = queue_of(qobj.get());
        if (!q || q->closed) return ERR_INVALID_HANDLE;
        if (flags & 1u) {
            for (auto it = q->fragment_cache.begin(); it != q->fragment_cache.end(); ) {
                if (it->first.size() >= key.size() && it->first.compare(0, key.size(), key) == 0) {
                    q->fragment_cache_bytes -= it->second.size();
                    it = q->fragment_cache.erase(it);
                } else {
                    ++it;
                }
            }
        } else {
            auto it = q->fragment_cache.find(key);
            if (it != q->fragment_cache.end()) {
                q->fragment_cache_bytes -= it->second.size();
                q->fragment_cache.erase(it);
            }
        }
    }

    if (ov) {
        tt_overlapped_start(ov);
        tt_overlapped_complete(qobj.get(), ov, 0, 0, true);
    }
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpReceiveClientCertificate(HANDLE queue, uint64_t conn_id, ULONG flags,
                                                    void *cert_info, ULONG cert_info_size,
                                                    ULONG *bytes_received, void *ov)
{
    struct HTTP_SSL_CLIENT_CERT_INFO_ {
        ULONG CertFlags;
        ULONG CertEncodedSize;
        BYTE *pCertEncoded;
        HANDLE Token;
        BOOLEAN CertDeniedByMapper;
    };
    static_assert(sizeof(HTTP_SSL_CLIENT_CERT_INFO_) == (TT_64 ? 32 : 20), "HTTP_SSL_CLIENT_CERT_INFO ABI");

    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;
    if (conn_id == HTTP_NULL_ID_) return ERR_CONNECTION_INVALID;
    if (flags & ~1u) return ERR_INVALID_PARAMETER;
    if (bytes_received && !tt_mem_writable(bytes_received, sizeof *bytes_received)) return ERR_NOACCESS;
    if (cert_info && cert_info_size && !tt_mem_writable(cert_info, cert_info_size)) return ERR_NOACCESS;
    if (ov && !tt_mem_writable(ov, sizeof(OVERLAPPED_))) return ERR_NOACCESS;

    bool found = false, has_cert = false, oom = false;
    ULONG cert_flags = 0;
    std::vector<uint8_t> cert_der;
    {
        tt::SysvScopedLock lk(g_mu);
        if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
        HttpQueue *q = queue_of(qobj.get());
        if (!q || q->closed) return ERR_INVALID_HANDLE;
        auto it = g_conns.find(conn_id);
        if (it != g_conns.end()) {
            found = true;
            HttpConn *c = it->second;
            if (c->is_https && c->has_client_cert && !c->client_cert_der.empty()) {
                if (!tt::try_vec_grow(cert_der, c->client_cert_der.size())) {
                    oom = true;
                } else {
                    has_cert = true;
                    cert_flags = c->client_cert_flags;
                    cert_der.assign(c->client_cert_der.begin(), c->client_cert_der.end());
                }
            }
        }
    }
    if (oom) return ERR_OUTOFMEMORY;
    if (!found) return ERR_CONNECTION_INVALID;
    if (!has_cert) {
        ULONG z = 0;
        if (bytes_received && !tt_poke_copy(bytes_received, &z, sizeof z)) return ERR_NOACCESS;
        return ERR_FILE_NOT_FOUND;
    }

    size_t need = 0;
    if (!tt::checked_add(sizeof(HTTP_SSL_CLIENT_CERT_INFO_), cert_der.size(), &need) || need > UINT32_MAX)
        return ERR_OUTOFMEMORY;
    ULONG need32 = (ULONG)need;
    if (!cert_info || cert_info_size < need) {
        if (bytes_received && !tt_poke_copy(bytes_received, &need32, sizeof need32)) return ERR_NOACCESS;
        return ERR_MORE_DATA;
    }
    if (!tt_mem_writable(cert_info, need)) return ERR_NOACCESS;
    if (bytes_received && !tt_mem_writable(bytes_received, sizeof *bytes_received)) return ERR_NOACCESS;

    HTTP_SSL_CLIENT_CERT_INFO_ info{};
    info.CertFlags = cert_flags;
    info.CertEncodedSize = (ULONG)cert_der.size();
    info.pCertEncoded = (BYTE *)cert_info + sizeof(HTTP_SSL_CLIENT_CERT_INFO_);
    info.Token = nullptr;
    info.CertDeniedByMapper = FALSE;
    if (!tt_poke_copy(cert_info, &info, sizeof info)) return ERR_NOACCESS;
    if (!tt_poke_copy((BYTE *)cert_info + sizeof(HTTP_SSL_CLIENT_CERT_INFO_), cert_der.data(), cert_der.size()))
        return ERR_NOACCESS;
    if (bytes_received && !tt_poke_copy(bytes_received, &need32, sizeof need32)) return ERR_NOACCESS;
    if (ov) {
        tt_overlapped_start(ov);
        tt_overlapped_complete(qobj.get(), ov, 0, (DWORD)need, true);
    }
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpWaitForDemandStart(HANDLE queue, void *ov)
{
    tt::RetireObjPin qobj;
    {
        tt::NoStop ns;
        qobj.take_locked(get_queue_obj(queue).release());
    }
    if (!qobj) return ERR_INVALID_HANDLE;
    if (ov && !tt_mem_writable(ov, sizeof(OVERLAPPED_))) return ERR_NOACCESS;

    tt::UnwindUndo sync_undo(nullptr, sync_op_undo, true);
    tt::SysvScopedLock lk(g_mu);
    if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) return ERR_INVALID_HANDLE;
    if (!q->v2) return ERR_INVALID_PARAMETER;
    if (!q->controller) return ERR_INVALID_ID_AUTHORITY;
    if (q->shutdown) return ERR_OPERATION_ABORTED;
    if (!q->queued_conns.empty()) {
        lk.unlock();
        if (ov) {
            tt_overlapped_start(ov);
            tt_overlapped_complete(qobj.get(), ov, 0, 0, true);
        }
        return NO_ERROR;
    }
    if (ov) {
        auto *op = new (std::nothrow) PendingOp();
        if (!op) return ERR_OUTOFMEMORY;
        if (!tt::try_deque_push_ok(q->demand_ops)) {
            delete op;
            return ERR_OUTOFMEMORY;
        }
        if (!init_pending_ov_locked(ov)) {
            delete op;
            return ERR_NOACCESS;
        }
        op->kind = OpKind::WaitDemandStart;
        op->queue_obj = qobj.get();
        __atomic_add_fetch(&op->queue_obj->refs, 1, __ATOMIC_ACQ_REL);
        op->queue = q;
        op->issuer = tt_issuer();
        op->ov = ov;
        q->demand_ops.push_back(op);
        return ERR_IO_PENDING;
    }
    auto *op = new (std::nothrow) PendingOp();
    if (!op) return ERR_OUTOFMEMORY;
    op->kind = OpKind::WaitDemandStart;
    op->queue_obj = qobj.get();
    op->queue = q;
    op->issuer = tt_issuer();
    if (!enqueue_sync_op_locked(op, q->demand_ops, sync_undo)) {
        delete op;
        return ERR_OUTOFMEMORY;
    }
    return wait_sync_op_unlock(op, sync_undo, lk);
}

static WINAPI ULONG tt_HttpWaitForDisconnectEx(HANDLE queue, uint64_t conn_id, ULONG reserved, void *ov)
{
    if (reserved) return ERR_INVALID_PARAMETER;
    tt::RetireObjPin qobj;
    {
        tt::NoStop ns;
        qobj.take_locked(get_queue_obj(queue).release());
    }
    if (!qobj) return ERR_INVALID_HANDLE;
    if (conn_id == HTTP_NULL_ID_) return ERR_CONNECTION_INVALID;
    if (ov && !tt_mem_writable(ov, sizeof(OVERLAPPED_))) return ERR_NOACCESS;

    tt::UnwindUndo sync_undo(nullptr, sync_op_undo, true);
    tt::SysvScopedLock lk(g_mu);
    if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) return ERR_INVALID_HANDLE;
    if (q->shutdown) return ERR_OPERATION_ABORTED;
    auto cit = g_conns.find(conn_id);
    HttpConn *conn = (cit != g_conns.end() && cit->second && !cit->second->closing) ? cit->second : nullptr;
    if (!conn) return ERR_CONNECTION_INVALID;
    if (ov) {
        auto *op = new (std::nothrow) PendingOp();
        if (!op) return ERR_OUTOFMEMORY;
        if (!tt::try_deque_push_ok(conn->disc_ops)) {
            delete op;
            return ERR_OUTOFMEMORY;
        }
        if (!init_pending_ov_locked(ov)) {
            delete op;
            return ERR_NOACCESS;
        }
        op->kind = OpKind::WaitDisc;
        op->queue_obj = qobj.get();
        __atomic_add_fetch(&op->queue_obj->refs, 1, __ATOMIC_ACQ_REL);
        op->queue = q;
        op->issuer = tt_issuer();
        op->ov = ov;
        conn->disc_ops.push_back(op);
        return ERR_IO_PENDING;
    }
    auto *op = new (std::nothrow) PendingOp();
    if (!op) return ERR_OUTOFMEMORY;
    op->kind = OpKind::WaitDisc;
    op->queue_obj = qobj.get();
    op->queue = q;
    op->issuer = tt_issuer();
    if (!enqueue_sync_op_locked(op, conn->disc_ops, sync_undo)) {
        delete op;
        return ERR_OUTOFMEMORY;
    }
    return wait_sync_op_unlock(op, sync_undo, lk);
}

static WINAPI ULONG tt_HttpWaitForDisconnect(HANDLE queue, uint64_t conn_id, void *ov)
{
    return tt_HttpWaitForDisconnectEx(queue, conn_id, 0, ov);
}

static WINAPI ULONG tt_HttpControlService(HANDLE control_channel, ULONG op_code, void *buf, ULONG buf_len, ULONG *ret_len)
{
    (void)control_channel; (void)op_code;
    if (ret_len && !tt_mem_writable(ret_len, sizeof *ret_len)) return ERR_NOACCESS;
    if (buf && buf_len && !tt_mem_readable(buf, buf_len)) return ERR_NOACCESS;
    ULONG zero = 0;
    if (ret_len && !tt_poke_copy(ret_len, &zero, sizeof zero)) return ERR_NOACCESS;
    return ERR_ACCESS_DENIED;
}

static WINAPI ULONG tt_HttpGetCounters(HANDLE control_channel, ULONG group, ULONG *blocks, void *buf, ULONG buf_len, ULONG *ret_len)
{
    (void)control_channel; (void)group;
    if (blocks && !tt_mem_writable(blocks, sizeof *blocks)) return ERR_NOACCESS;
    if (ret_len && !tt_mem_writable(ret_len, sizeof *ret_len)) return ERR_NOACCESS;
    if (buf && buf_len && !tt_mem_writable(buf, buf_len)) return ERR_NOACCESS;
    ULONG zero = 0;
    if (blocks && !tt_poke_copy(blocks, &zero, sizeof zero)) return ERR_NOACCESS;
    if (ret_len && !tt_poke_copy(ret_len, &zero, sizeof zero)) return ERR_NOACCESS;
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpCreateRequestQueueEx(HTTPAPI_VERSION_ v, const WCHAR *name, void *sa, ULONG flags,
                                                void *prop_info, ULONG prop_count, HANDLE *out_handle)
{
    if (prop_count && (!prop_info || !tt_mem_readable(prop_info, sizeof(DWORD)))) return ERR_INVALID_PARAMETER;
    return tt_HttpCreateRequestQueue(v, name, sa, flags, out_handle);
}

static WINAPI ULONG tt_HttpDeclarePush(HANDLE queue, uint64_t req_id, ULONG verb, const WCHAR *path,
                                       const char *query, void *headers)
{
    (void)req_id; (void)verb; (void)headers;
    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;
    size_t plen = 0;
    if (!path || !tt_peek_len(path, &plen) || plen == 0) return ERR_INVALID_PARAMETER;
    if (query) {
        size_t qlen = 0;
        if (!tt_peek_len(query, &qlen)) return ERR_INVALID_PARAMETER;
    }
    return ERR_NOT_SUPPORTED;
}

static ULONG delegate_request_impl(HANDLE src_queue, HANDLE dst_queue, uint64_t req_id,
                                   uint64_t url_group_id, ULONG flags)
{
    tt::Ref src_obj = get_queue_obj(src_queue);
    tt::Ref dst_obj = get_queue_obj(dst_queue);
    if (!src_obj || !dst_obj) return ERR_INVALID_HANDLE;
    if (req_id == HTTP_NULL_ID_) return ERR_CONNECTION_INVALID;
    if (flags != 0) return ERR_INVALID_PARAMETER;

    AsyncDoneList done;
    tt::SysvScopedLock lk(g_mu);
    if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
    HttpQueue *src_q = queue_of(src_obj.get());
    HttpQueue *dst_q = queue_of(dst_obj.get());
    if (!src_q || src_q->closed || !dst_q || dst_q->closed) return ERR_INVALID_HANDLE;
    if (dst_q->shutdown) return ERR_OPERATION_ABORTED;
    HttpUrlGroup *dst_g = url_group_id ? find_group_locked(url_group_id) : nullptr;
    if (!dst_g || dst_g->queue != dst_q) return ERR_INVALID_PARAMETER;
    HttpConn *conn = find_conn_by_req_locked(src_q, req_id);
    if (!conn || conn->closing ||
        (conn->req_state != ReqState::Active && conn->req_state != ReqState::PendingRetry &&
         conn->req_state != ReqState::Queued))
        return ERR_CONNECTION_INVALID;
    auto &sqc = src_q->queued_conns;
    sqc.erase(std::remove(sqc.begin(), sqc.end(), conn), sqc.end());
    /* Fail any pending body/tx ops bound to src_q so they cannot be orphaned when conn->queue changes. */
    while (!conn->body_ops.empty()) {
        PendingOp *op = conn->body_ops.front();
        conn->body_ops.pop_front();
        complete_op_locked(op, ERR_CONNECTION_INVALID, ST_CONNECTION_INVALID, 0, done);
    }
    while (!conn->tx_ops.empty()) {
        PendingOp *op = conn->tx_ops.front();
        conn->tx_ops.pop_front();
        complete_op_locked(op, ERR_CONNECTION_INVALID, ST_CONNECTION_INVALID, 0, done);
    }
    conn->req_id = g_next_id++;
    deliver_to_queue_locked(conn, dst_q, done);
    unlock_and_flush_done(lk, done);
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpDelegateRequest(HANDLE src_queue, HANDLE dst_queue, uint64_t req_id,
                                           uint64_t url_group_id, ULONG flags)
{
    return delegate_request_impl(src_queue, dst_queue, req_id, url_group_id, flags);
}

static WINAPI ULONG tt_HttpDelegateRequestEx(HANDLE src_queue, HANDLE dst_queue, uint64_t req_id,
                                             uint64_t url_group_id, ULONG prop_count, void *prop_set)
{
    struct DELEGATE_PROP_ { ULONG id; ULONG len; void *info; };
    if (prop_count > 0) {
        size_t cb = 0;
        if (!prop_set || !tt::checked_mul((size_t)prop_count, sizeof(DELEGATE_PROP_), &cb) ||
            !tt_mem_readable(prop_set, cb))
            return ERR_INVALID_PARAMETER;
        for (ULONG i = 0; i < prop_count; ++i) {
            DELEGATE_PROP_ p = {};
            memcpy(&p, (const BYTE *)prop_set + (size_t)i * sizeof p, sizeof p);
            if (p.len > 0 && (!p.info || !tt_mem_readable(p.info, p.len)))
                return ERR_INVALID_PARAMETER;
        }
    }
    return delegate_request_impl(src_queue, dst_queue, req_id, url_group_id, 0);
}

static WINAPI ULONG tt_HttpEvaluateRequest(HANDLE queue, uint64_t req_id, ULONG flags, void *out_buf,
                                           ULONG out_len, ULONG *ret_len)
{
    (void)req_id; (void)flags;
    if (!get_queue_obj(queue)) return ERR_INVALID_HANDLE;
    if (ret_len && !tt_mem_writable(ret_len, sizeof *ret_len)) return ERR_NOACCESS;
    if (out_len && (!out_buf || !tt_mem_writable(out_buf, out_len))) return ERR_NOACCESS;
    ULONG zero = 0;
    if (ret_len && !tt_poke_copy(ret_len, &zero, sizeof zero)) return ERR_NOACCESS;
    return ERR_NOT_SUPPORTED;
}

static WINAPI ULONG tt_HttpFindUrlGroupId(const WCHAR *url, HANDLE queue, uint64_t *out_group_id)
{
    if (!out_group_id) return ERR_INVALID_PARAMETER;
    if (!tt_mem_writable(out_group_id, sizeof *out_group_id)) return ERR_NOACCESS;
    uint64_t zero = 0;
    if (!tt_poke_copy(out_group_id, &zero, sizeof zero)) return ERR_NOACCESS;
    if (!url || !queue) return ERR_INVALID_PARAMETER;
    ParsedUrl parsed;
    ULONG pe = parse_url_prefix(url, parsed, true);
    if (pe == ERR_NOACCESS || pe == ERR_OUTOFMEMORY || pe == ERR_INVALID_PARAMETER) return pe;
    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;
    if (pe != NO_ERROR) return ERR_FILE_NOT_FOUND;
    uint64_t found = 0;
    {
        tt::SysvScopedLock lk(g_mu);
        if (!g_server_init_count) return ERR_DLL_INIT_FAILED;
        HttpQueue *q = queue_of(qobj.get());
        if (!q || q->closed) return ERR_INVALID_HANDLE;
        for (HttpUrlGroup *g : g_groups) {
            if (g->queue != q) continue;
            for (HttpUrlReg *u : g->urls) {
                if (u->url.canonical_key == parsed.canonical_key) { found = g->id; break; }
            }
            if (found) break;
        }
    }
    if (!found) return ERR_FILE_NOT_FOUND;
    if (!tt_poke_copy(out_group_id, &found, sizeof found)) return ERR_NOACCESS;
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpGetExtension(HTTPAPI_VERSION_ v, ULONG ext, void *buf, ULONG buf_len)
{
    (void)ext;
    if (v.major < 1) return ERR_REVISION_MISMATCH;
    if (buf_len && (!buf || !tt_mem_writable(buf, buf_len))) return ERR_NOACCESS;
    return ERR_NOT_SUPPORTED;
}

static WINAPI BOOL tt_HttpIsFeatureSupported(ULONG feature_id)
{
    (void)feature_id;
    return FALSE;
}

static WINAPI ULONG tt_HttpPrepareUrl(void *reserved, ULONG flags, const WCHAR *url, WCHAR **prepared_url)
{
    if (reserved || flags) return ERR_INVALID_PARAMETER;
    if (!prepared_url) return ERR_INVALID_PARAMETER;
    if (!tt_mem_writable(prepared_url, sizeof *prepared_url)) return ERR_NOACCESS;
    WCHAR *null_w = nullptr;
    if (!tt_poke_copy(prepared_url, &null_w, sizeof null_w)) return ERR_NOACCESS;
    size_t len = 0, elems = 0, bytes = 0;
    if (!url || !tt_peek_len(url, &len) || len == 0)
        return ERR_INVALID_PARAMETER;
    if (!tt::checked_add(len, (size_t)1, &elems) || !tt::checked_mul(elems, sizeof(WCHAR), &bytes))
        return ERR_OUTOFMEMORY;
    auto get_heap = HTTP_API("kernel32", "GetProcessHeap", HANDLE (WINAPI *)(void));
    auto heap_alloc = HTTP_API("kernel32", "HeapAlloc", void *(WINAPI *)(HANDLE, DWORD, SIZE_T));
    auto heap_free = HTTP_API("kernel32", "HeapFree", BOOL (WINAPI *)(HANDLE, DWORD, void *));
    if (!get_heap || !heap_alloc) return ERR_OUTOFMEMORY;
    HANDLE heap = get_heap();
    WCHAR *copy = (WCHAR *)heap_alloc(heap, 0, bytes);
    if (!copy) return ERR_OUTOFMEMORY;
    if (!tt_peek_copy(copy, url, len * sizeof(WCHAR))) {
        if (heap_free) heap_free(heap, 0, copy);
        return ERR_NOACCESS;
    }
    copy[len] = 0;
    if (!tt_poke_copy(prepared_url, &copy, sizeof copy)) {
        if (heap_free) heap_free(heap, 0, copy);
        return ERR_NOACCESS;
    }
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpQueryRequestProperty(HANDLE queue, uint64_t id, ULONG prop_id, void *qualifier,
                                                ULONG qualifier_len, void *out_buf, ULONG out_len,
                                                ULONG *bytes_ret, void *ov)
{
    (void)id; (void)prop_id; (void)ov;
    if (!get_queue_obj(queue)) return ERR_INVALID_HANDLE;
    if (qualifier_len && (!qualifier || !tt_mem_readable(qualifier, qualifier_len))) return ERR_NOACCESS;
    if (bytes_ret && !tt_mem_writable(bytes_ret, sizeof *bytes_ret)) return ERR_NOACCESS;
    if (out_len && (!out_buf || !tt_mem_writable(out_buf, out_len))) return ERR_NOACCESS;
    ULONG zero = 0;
    if (bytes_ret && !tt_poke_copy(bytes_ret, &zero, sizeof zero)) return ERR_NOACCESS;
    return ERR_NOT_SUPPORTED;
}

static WINAPI ULONG tt_HttpSetRequestProperty(HANDLE queue, uint64_t id, ULONG prop_id, void *in_buf,
                                              ULONG in_len, void *ov)
{
    (void)id; (void)prop_id; (void)ov;
    if (!get_queue_obj(queue)) return ERR_INVALID_HANDLE;
    if (in_len && (!in_buf || !tt_mem_readable(in_buf, in_len))) return ERR_NOACCESS;
    return ERR_NOT_SUPPORTED;
}

static WINAPI ULONG tt_HttpUpdateServiceConfiguration(HANDLE handle, ULONG config_id, void *config_info,
                                                      ULONG config_len, void *ov)
{
    return set_or_update_service_config(handle, config_id, config_info, config_len, ov, true);
}

TT_EXPORTS("httpapi", httpapi,
    TT_X(HttpInitialize),
    TT_X(HttpTerminate),
    TT_X(HttpSetServiceConfiguration),
    TT_X(HttpDeleteServiceConfiguration),
    TT_X(HttpQueryServiceConfiguration),
    TT_X(HttpUpdateServiceConfiguration),
    TT_X(HttpCreateHttpHandle),
    TT_X(HttpAddUrl),
    TT_X(HttpRemoveUrl),
    TT_X(HttpCreateServerSession),
    TT_X(HttpCloseServerSession),
    TT_X(HttpSetServerSessionProperty),
    TT_X(HttpQueryServerSessionProperty),
    TT_X(HttpCreateUrlGroup),
    TT_X(HttpCloseUrlGroup),
    TT_X(HttpAddUrlToUrlGroup),
    TT_X(HttpRemoveUrlFromUrlGroup),
    TT_X(HttpSetUrlGroupProperty),
    TT_X(HttpQueryUrlGroupProperty),
    TT_X(HttpFindUrlGroupId),
    TT_X(HttpCreateRequestQueue),
    TT_X(HttpCreateRequestQueueEx),
    TT_X(HttpCloseRequestQueue),
    TT_X(HttpSetRequestQueueProperty),
    TT_X(HttpQueryRequestQueueProperty),
    TT_X(HttpShutdownRequestQueue),
    TT_X(HttpCancelHttpRequest),
    TT_X(HttpReceiveHttpRequest),
    TT_X(HttpReceiveRequestEntityBody),
    TT_X(HttpSendHttpResponse),
    TT_X(HttpSendResponseEntityBody),
    TT_X(HttpAddFragmentToCache),
    TT_X(HttpReadFragmentFromCache),
    TT_X(HttpFlushResponseCache),
    TT_X(HttpReceiveClientCertificate),
    TT_X(HttpWaitForDemandStart),
    TT_X(HttpWaitForDisconnect),
    TT_X(HttpWaitForDisconnectEx),
    TT_X(HttpControlService),
    TT_X(HttpGetCounters),
    TT_X(HttpDeclarePush),
    TT_X(HttpDelegateRequest),
    TT_X(HttpDelegateRequestEx),
    TT_X(HttpEvaluateRequest),
    TT_X(HttpGetExtension),
    TT_X(HttpIsFeatureSupported),
    TT_X(HttpPrepareUrl),
    TT_X(HttpQueryRequestProperty),
    TT_X(HttpSetRequestProperty))
