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
#include <string>
#include <utility>
#include <vector>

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
constexpr ULONG ERR_DLL_INIT_FAILED     = 1114;
constexpr ULONG ERR_CONNECTION_INVALID  = 1229;
constexpr ULONG ERR_REVISION_MISMATCH   = 1306;

constexpr DWORD ST_PENDING                  = 0x00000103u;
constexpr DWORD ST_BUFFER_OVERFLOW          = 0x80000005u;
constexpr DWORD ST_END_OF_FILE              = 0xC0000011u;
constexpr DWORD ST_CANCELLED                = 0xC0000120u;
constexpr DWORD ST_CONNECTION_DISCONNECTED  = 0xC000020Cu;
constexpr DWORD ST_CONNECTION_INVALID       = 0xC000023Au;

constexpr int TT_HTTP_QUEUE_KIND = 0x48545450;   /* "HTTP" */

/* Security / resource bounds */
constexpr size_t MAX_HEADER_BYTES   = 64 * 1024;
constexpr size_t MAX_URL_BYTES      = 16000;
constexpr size_t MAX_HOST_BYTES     = 2048;
constexpr size_t MAX_HEADER_COUNT   = 256;
constexpr size_t MAX_READ_BUF       = 256 * 1024;
constexpr size_t MAX_CONNECTIONS    = 1024;
constexpr size_t MAX_FILE_CHUNK_LEN = 128 * 1024 * 1024;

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
typedef LONG (WINAPI *enumv_t)(HKEY, DWORD, WCHAR *, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *);
template <class F> F adv(const char *n) { return (F)tt_builtin_lookup("advapi32", n); }

const char16_t ACL_KEY[] = u"SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters\\UrlAclInfo";
#define HKLM ((HKEY)(ULONG_PTR)(LONG)0x80000002)
constexpr ULONG HttpServiceConfigUrlAclInfo = 2;
constexpr DWORD KEY_QUERY_VALUE_ = 0x0001;
constexpr DWORD KEY_SET_VALUE_ = 0x0002;
constexpr DWORD KEY_READ_ = 0x20019;

struct URLACL_SET { WCHAR *url; WCHAR *sddl; };
struct URLACL_QUERY { int query; WCHAR *url; DWORD token; };
static_assert(sizeof(URLACL_SET) == 2 * sizeof(void *));
static_assert(sizeof(URLACL_QUERY) == (TT_64 ? 24 : 12));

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
    return create ? adv<create_t>("RegCreateKeyExW")(HKLM, (const WCHAR *)ACL_KEY, 0, nullptr, 0, access, nullptr, out, nullptr)
                  : adv<open_t>("RegOpenKeyExW")(HKLM, (const WCHAR *)ACL_KEY, 0, access, out);
}

bool acl_get(HKEY k, const WCHAR *url, std::vector<WCHAR> &sddl)
{
    for (int tries = 0; tries < 4; tries++) {
        DWORD type = 0, n = 0;
        if (adv<getv_t>("RegQueryValueExW")(k, url, nullptr, &type, nullptr, &n) || type != 1 /* REG_SZ */) return false;
        size_t chars = (size_t)(n / 2) + 2;
        if (chars > (size_t)UINT32_MAX / 2) return false;
        sddl.assign(chars, 0);
        DWORD cb = (DWORD)((chars - 1) * 2);
        LONG e = adv<getv_t>("RegQueryValueExW")(k, url, nullptr, &type, (BYTE *)sddl.data(), &cb);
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
    if (ret) memcpy(ret, &need, sizeof need);
    if (!out || outlen < need) return ERR_INSUFFICIENT_BUFFER;
    BYTE *base = (BYTE *)out;
    BYTE *p_url = base + sizeof(URLACL_SET);
    BYTE *p_sddl = p_url + lu * 2;
    URLACL_SET s = { (WCHAR *)p_url, (WCHAR *)p_sddl };
    memmove(p_url, url, lu * 2);
    memcpy(p_sddl, sddl, ls * 2);
    memcpy(base, &s, sizeof s);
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

std::string format_http_date_header()
{
    static const char days[7][4] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    static const char mons[12][4] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm;
    gmtime_r(&ts.tv_sec, &tm);
    char buf[64];
    int n = snprintf(buf, sizeof buf, "Date: %s, %02d %s %04d %02d:%02d:%02d GMT\r\n",
                     days[(unsigned)tm.tm_wday % 7], tm.tm_mday, mons[(unsigned)tm.tm_mon % 12],
                     tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec);
    return std::string(buf, n > 0 ? (size_t)n : 0);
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

/* Parse a Windows http.sys URL prefix: http://host:port/path[/] */
ULONG parse_url_prefix(const WCHAR *url_w, ParsedUrl &out)
{
    if (!url_w) return ERR_INVALID_PARAMETER;
    char *u8 = tt_w2u(url_w, -1);
    if (!u8) return ERR_OUTOFMEMORY;
    std::string s(u8);
    free(u8);

    if (s.size() > MAX_URL_BYTES) return ERR_INVALID_PARAMETER;
    for (unsigned char c : s) {
        if (c <= 0x20 || c >= 0x7F || c == '?' || c == '#')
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

    if (out.https) return ERR_NOT_SUPPORTED;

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
    }

    size_t host_len = colon - host_start;
    if (!host_len || host_len > MAX_HOST_BYTES) return ERR_INVALID_PARAMETER;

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
        out.bind_ep.family = AF_INET6;
        out.bind_ep.port = out.port;
        memcpy(out.bind_ep.addr6, &a6, 16);
    } else {
        out.host_kind = HostKind::Exact;
        struct in_addr a4;
        if (inet_pton(AF_INET, out.host_lower.c_str(), &a4) == 1) {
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

    std::string rel = to_lower_ascii(s.substr(slash));
    if (rel.empty() || rel[0] != '/') return ERR_INVALID_PARAMETER;
    if (rel.back() != '/') rel.push_back('/');
    out.path_lower = std::move(rel);

    char port_buf[16];
    snprintf(port_buf, sizeof port_buf, "%u", (unsigned)out.port);
    out.canonical_key = "http://" + out.host_lower + ":" + port_buf + out.path_lower;
    return NO_ERROR;
}

/* Extract lowercase host (without :port) and optional port from a request Host/URI authority */
void split_authority(const std::string &auth, uint16_t default_port, std::string &host_out, uint16_t &port_out)
{
    port_out = default_port;
    if (auth.empty()) { host_out.clear(); return; }
    if (auth[0] == '[') {
        size_t br = auth.find(']');
        if (br == std::string::npos) { host_out = to_lower_ascii(auth); return; }
        host_out = to_lower_ascii(auth.substr(0, br + 1));
        if (br + 1 < auth.size() && auth[br + 1] == ':') {
            uint64_t pv = 0;
            if (parse_u64_strict(auth.data() + br + 2, auth.size() - br - 2, pv) && pv > 0 && pv <= 65535)
                port_out = (uint16_t)pv;
        }
        return;
    }
    size_t colon = auth.rfind(':');
    if (colon != std::string::npos) {
        uint64_t pv = 0;
        if (parse_u64_strict(auth.data() + colon + 1, auth.size() - colon - 1, pv) && pv > 0 && pv <= 65535) {
            host_out = to_lower_ascii(auth.substr(0, colon));
            port_out = (uint16_t)pv;
            return;
        }
    }
    host_out = to_lower_ascii(auth);
}

/* Returns matched path length (> 0) if prefix matches req_path (without query), or 0 if no match. */
size_t match_path_prefix(const std::string &prefix_lower, const std::string &req_path_lower)
{
    if (req_path_lower.empty() || req_path_lower[0] != '/') return 0;
    if (prefix_lower == "/") return 1;
    /* prefix_lower ends with '/'; strip trailing slash for segment-boundary check */
    size_t base_len = prefix_lower.size() - 1;
    if (req_path_lower.size() < base_len) return 0;
    if (memcmp(req_path_lower.data(), prefix_lower.data(), base_len) != 0) return 0;
    if (req_path_lower.size() == base_len || req_path_lower[base_len] == '/')
        return prefix_lower.size();
    return 0;
}

/* ================================================================== Server Engine State */

struct HttpListener {
    int fd = -1;
    BindEndpoint ep;
    int refs = 0;
};

struct HttpQueue;
struct HttpUrlGroup;
struct HttpConn;

struct HttpUrlReg {
    ParsedUrl url;
    uint64_t context = 0;
    HttpListener *listener = nullptr;
    HttpQueue *v1_queue = nullptr;     /* non-null for v1 HttpAddUrl */
    HttpUrlGroup *v2_group = nullptr;  /* non-null for v2 HttpAddUrlToUrlGroup */
};

enum class OpKind { RecvReq, RecvBody, SendTx };

struct PendingOp {
    OpKind kind = OpKind::RecvReq;
    tt_object *queue_obj = nullptr;    /* ref held while pending (for async ops) */
    HttpQueue *queue = nullptr;
    uint64_t req_id = 0;
    ULONG flags = 0;
    void *buf = nullptr;
    ULONG buf_len = 0;
    size_t tx_target_bytes = 0;        /* for SendTx: total bytes to report when drained */
    uint64_t tx_end_seq = 0;           /* for SendTx: conn->tx_flushed target */
    uint64_t issuer = 0;
    void *ov = nullptr;                /* nullptr => synchronous */
    /* Synchronous completion fields (live on waiter's stack when ov == nullptr) */
    pthread_cond_t *sync_cv = nullptr;
    bool sync_done = false;
    ULONG sync_err = NO_ERROR;
    ULONG sync_bytes = 0;
};

struct AsyncDone {
    tt_object *queue_obj;
    void *ov;
    DWORD status;
    ULONG_PTR bytes;
    bool sync_success;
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

struct HttpConn {
    int fd = -1;
    uint64_t conn_id = 0;
    uint16_t local_port = 0;
    sockaddr_storage local_addr = {};
    sockaddr_storage remote_addr = {};
    bool closing = false;
    bool peer_eof = false;

    /* Receive pipeline */
    std::string rx_buf;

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
    std::string decoded_body;
    bool body_eof = false;
    bool body_error = false;
    std::deque<PendingOp *> body_ops;

    /* Response transmit pipeline */
    std::string tx_buf;
    uint64_t tx_queued = 0;
    uint64_t tx_flushed = 0;
    bool tx_error = false;
    bool disconnect_after_tx = false;
    std::deque<PendingOp *> tx_ops;

    void reset_request() {
        req_state = ReqState::ReadingHeaders;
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
        decoded_body.clear();
        body_eof = false;
        body_error = false;
        disconnect_after_tx = false;
    }
};

struct HttpQueue {
    tt_object *obj = nullptr;          /* owning TT_OBJ_CUSTOM */
    std::string name_lower;            /* optional named queue (v2) */
    bool v2 = false;
    bool shutdown = false;
    bool closed = false;
    bool enabled = true;
    ULONG max_queue_len = 1000;
    ULONG verbosity_503 = 0;
    std::vector<HttpUrlReg *> v1_urls;
    std::deque<HttpConn *> queued_conns;
    std::deque<PendingOp *> recv_ops;
};

struct HttpServerSession;

struct HttpUrlGroup {
    uint64_t id = 0;
    HttpServerSession *session = nullptr;
    HttpQueue *queue = nullptr;
    bool enabled = true;
    std::vector<HttpUrlReg *> urls;
};

struct HttpServerSession {
    uint64_t id = 0;
    bool enabled = true;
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
std::vector<HttpServerSession *> g_sessions;
std::vector<HttpUrlGroup *> g_groups;
std::vector<HttpConn *> g_conns;

/* Background I/O loop */
int g_wake_fd = -1;
pthread_t g_io_thread = {};
bool g_io_running = false;
bool g_io_stop = false;
std::vector<int> g_fds_to_close;

/* Forward declarations */
void *io_thread_main(void *);
void process_conn_rx_locked(HttpConn *conn, std::vector<AsyncDone> &done);
void finish_response_locked(HttpConn *conn, std::vector<AsyncDone> &done);
void destroy_conn_locked(HttpConn *conn, std::vector<AsyncDone> &done);

void wake_io_locked()
{
    if (g_wake_fd >= 0) {
        uint64_t one = 1;
        ssize_t r;
        do r = write(g_wake_fd, &one, sizeof one); while (r < 0 && errno == EINTR);
        (void)r;
    }
}

bool ensure_io_thread_locked()
{
    if (g_io_running) return true;
    if (g_wake_fd < 0) {
        g_wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (g_wake_fd < 0) return false;
    }
    g_io_stop = false;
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
    if (!g_io_running || pthread_equal(pthread_self(), g_io_thread)) {
        close(fd);
        return;
    }
    g_fds_to_close.push_back(fd);
    wake_io_locked();
    if (sync_wait) {
        while (g_io_running && !g_fds_to_close.empty())
            pthread_cond_wait(&g_io_cv, &g_mu);
    }
}

void flush_async_done(std::vector<AsyncDone> &done)
{
    for (auto &d : done) {
        tt_overlapped_complete(d.queue_obj, d.ov, d.status, d.bytes, d.sync_success);
        tt_object_release(d.queue_obj);
    }
    done.clear();
}

void complete_op_locked(PendingOp *op, ULONG win_err, DWORD nt_status, ULONG bytes, std::vector<AsyncDone> &done)
{
    if (op->ov) {
        done.push_back({ op->queue_obj, op->ov, nt_status, bytes, false });
        delete op;
    } else {
        op->sync_err = win_err;
        op->sync_bytes = bytes;
        op->sync_done = true;
        if (op->sync_cv) pthread_cond_signal(op->sync_cv);
    }
}

/* ================================================================== Listener management */

HttpListener *find_reusable_listener_locked(const ParsedUrl &pu)
{
    for (HttpListener *l : g_listeners) {
        if (l->ep == pu.bind_ep) return l;
    }
    /* If INADDR_ANY on this port is already listening in our process, specific IPv4 binds can share it */
    if (pu.bind_ep.family == AF_INET) {
        for (HttpListener *l : g_listeners) {
            if (l->ep.family == AF_INET && l->ep.port == pu.bind_ep.port && l->ep.addr4 == htonl(INADDR_ANY))
                return l;
        }
    }
    return nullptr;
}

ULONG acquire_listener_locked(const ParsedUrl &pu, HttpListener **out)
{
    if (HttpListener *l = find_reusable_listener_locked(pu)) {
        l->refs++;
        *out = l;
        return NO_ERROR;
    }
    if (!ensure_io_thread_locked()) return ERR_NOT_ENOUGH_MEMORY;

    int fd = socket(pu.bind_ep.family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return ERR_NOT_ENOUGH_MEMORY;

    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (pu.bind_ep.family == AF_INET6)
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);

    int rc;
    if (pu.bind_ep.family == AF_INET) {
        sockaddr_in sa = {};
        sa.sin_family = AF_INET;
        sa.sin_port = htons(pu.bind_ep.port);
        sa.sin_addr.s_addr = pu.bind_ep.addr4;
        rc = bind(fd, (const sockaddr *)&sa, sizeof sa);
    } else {
        sockaddr_in6 sa6 = {};
        sa6.sin6_family = AF_INET6;
        sa6.sin6_port = htons(pu.bind_ep.port);
        memcpy(&sa6.sin6_addr, pu.bind_ep.addr6, 16);
        rc = bind(fd, (const sockaddr *)&sa6, sizeof sa6);
    }
    if (rc < 0) {
        int e = errno;
        close(fd);
        /* If '+' / '*' failed with EADDRINUSE only because we ourselves already bound loopback on that port */
        if (e == EADDRINUSE && pu.bind_ep.family == AF_INET && pu.bind_ep.addr4 == htonl(INADDR_ANY)) {
            for (HttpListener *l : g_listeners) {
                if (l->ep.family == AF_INET && l->ep.port == pu.bind_ep.port) {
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

    auto *l = new HttpListener();
    l->fd = fd;
    l->ep = pu.bind_ep;
    l->refs = 1;
    g_listeners.push_back(l);
    wake_io_locked();
    *out = l;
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

void build_cooked_url_parts(const HttpConn *conn, std::vector<WCHAR> &full_w,
                            size_t &host_chars, size_t &path_chars, size_t &query_chars)
{
    std::string host;
    std::string abs_path;
    std::string query;

    if (!conn->req_raw_url.empty() && conn->req_raw_url[0] == '/') {
        host = conn->req_known_headers[HdrHost];
        size_t q = conn->req_raw_url.find('?');
        if (q != std::string::npos) {
            abs_path = conn->req_raw_url.substr(0, q);
            query = conn->req_raw_url.substr(q);
        } else {
            abs_path = conn->req_raw_url;
        }
    } else if (conn->req_raw_url.size() >= 7 && iequals(conn->req_raw_url.data(), 7, "http://", 7)) {
        size_t slash = conn->req_raw_url.find('/', 7);
        size_t qmark = conn->req_raw_url.find('?', 7);
        size_t host_end = std::min(slash, qmark);
        if (host_end == std::string::npos) {
            host = conn->req_raw_url.substr(7);
            abs_path = "/";
        } else if (slash != std::string::npos && slash < qmark) {
            host = conn->req_raw_url.substr(7, slash - 7);
            if (qmark != std::string::npos) {
                abs_path = conn->req_raw_url.substr(slash, qmark - slash);
                query = conn->req_raw_url.substr(qmark);
            } else {
                abs_path = conn->req_raw_url.substr(slash);
            }
        } else {
            host = conn->req_raw_url.substr(7, qmark - 7);
            abs_path = "/";
            query = conn->req_raw_url.substr(qmark);
        }
    } else {
        host = conn->req_known_headers[HdrHost];
        abs_path = conn->req_raw_url.empty() ? "/" : conn->req_raw_url;
    }

    if (host.empty()) host = "localhost";
    /* Windows CookedUrl always includes :port in host */
    bool has_port = false;
    if (!host.empty()) {
        if (host[0] == '[') {
            size_t br = host.find(']');
            has_port = (br != std::string::npos && br + 1 < host.size() && host[br + 1] == ':');
        } else {
            has_port = (host.find(':') != std::string::npos);
        }
    }
    if (!has_port && conn->local_port) {
        char pbuf[16];
        snprintf(pbuf, sizeof pbuf, ":%u", (unsigned)conn->local_port);
        host += pbuf;
    }

    auto append_u8_as_w = [&](const std::string &s) -> size_t {
        if (s.empty()) return 0;
        int n = tt_utf8_to_utf16(s.data(), (int)s.size(), nullptr, 0);
        if (n <= 0) return 0;
        size_t prev = full_w.size();
        full_w.resize(prev + (size_t)n);
        tt_utf8_to_utf16(s.data(), (int)s.size(), full_w.data() + prev, n);
        return (size_t)n;
    };

    full_w.clear();
    full_w.reserve(7 + host.size() + abs_path.size() + query.size());
    append_u8_as_w("http://");
    host_chars  = append_u8_as_w(host);
    path_chars  = append_u8_as_w(abs_path);
    query_chars = append_u8_as_w(query);
}

/* Pack conn's parsed HTTP request into caller's (possibly unaligned) buffer.
 * Returns NO_ERROR or ERR_MORE_DATA (in which case ConnectionId & RequestId are written). */
ULONG pack_http_request_locked(HttpConn *conn, ULONG flags, void *out_buf, ULONG out_len, ULONG &bytes_out)
{
    if (!conn->req_id) conn->req_id = g_next_id++;

    std::vector<WCHAR> cooked_w;
    size_t host_chars = 0, path_chars = 0, query_chars = 0;
    build_cooked_url_parts(conn, cooked_w, host_chars, path_chars, query_chars);

    uint8_t remote_sa[28], local_sa[28];
    size_t remote_sa_len = pack_win_sockaddr(conn->remote_addr, remote_sa);
    size_t local_sa_len = pack_win_sockaddr(conn->local_addr, local_sa);

    size_t off = sizeof(HTTP_REQUEST_V2_);

    size_t unk_arr_off = 0;
    if (!conn->req_unknown_headers.empty()) {
        off = align_up(off, alignof(HTTP_UNKNOWN_HEADER_));
        unk_arr_off = off;
        off += conn->req_unknown_headers.size() * sizeof(HTTP_UNKNOWN_HEADER_);
    }

    off = align_up(off, 4);
    size_t remote_addr_off = off;
    off += remote_sa_len;

    off = align_up(off, 4);
    size_t local_addr_off = off;
    off += local_sa_len;

    off = align_up(off, 2);
    size_t cooked_off = off;
    off += (cooked_w.size() + 1) * sizeof(WCHAR);

    size_t unk_verb_off = 0;
    if (conn->req_verb == VerbUnknown && !conn->req_verb_str.empty()) {
        unk_verb_off = off;
        off += conn->req_verb_str.size() + 1;
    }

    size_t raw_url_off = off;
    off += conn->req_raw_url.size() + 1;

    size_t known_off[HdrRequestMaximum] = {};
    for (uint32_t i = 0; i < HdrRequestMaximum; i++) {
        if (conn->req_known_present[i]) {
            known_off[i] = off;
            off += conn->req_known_headers[i].size() + 1;
        }
    }

    std::vector<size_t> unk_name_off(conn->req_unknown_headers.size());
    std::vector<size_t> unk_val_off(conn->req_unknown_headers.size());
    for (size_t i = 0; i < conn->req_unknown_headers.size(); i++) {
        unk_name_off[i] = off;
        off += conn->req_unknown_headers[i].first.size() + 1;
        unk_val_off[i] = off;
        off += conn->req_unknown_headers[i].second.size() + 1;
    }

    size_t base_needed = off;
    if (base_needed > UINT32_MAX) return ERR_NOT_ENOUGH_MEMORY;

    if (out_len < base_needed) {
        size_t zlen = std::min<size_t>(out_len, sizeof(HTTP_REQUEST_V2_));
        memset(out_buf, 0, zlen);
        HTTP_REQUEST_V1_ partial = {};
        partial.ConnectionId = conn->conn_id;
        partial.RequestId = conn->req_id;
        memcpy(out_buf, &partial, std::min<size_t>(out_len, sizeof partial));
        bytes_out = (ULONG)base_needed;
        conn->req_state = ReqState::PendingRetry;
        return ERR_MORE_DATA;
    }

    BYTE *base = (BYTE *)out_buf;
    HTTP_REQUEST_V2_ req = {};
    req.v1.ConnectionId = conn->conn_id;
    req.v1.RequestId = conn->req_id;
    req.v1.UrlContext = conn->url_context;
    req.v1.Version.MajorVersion = conn->req_ver_major;
    req.v1.Version.MinorVersion = conn->req_ver_minor;
    req.v1.Verb = conn->req_verb;

    if (conn->req_verb == VerbUnknown && !conn->req_verb_str.empty()) {
        req.v1.UnknownVerbLength = (USHORT)std::min<size_t>(conn->req_verb_str.size(), UINT16_MAX);
        req.v1.pUnknownVerb = (const char *)(base + unk_verb_off);
        memcpy(base + unk_verb_off, conn->req_verb_str.data(), conn->req_verb_str.size());
        base[unk_verb_off + conn->req_verb_str.size()] = 0;
    }

    req.v1.RawUrlLength = (USHORT)std::min<size_t>(conn->req_raw_url.size(), UINT16_MAX);
    req.v1.pRawUrl = (const char *)(base + raw_url_off);
    memcpy(base + raw_url_off, conn->req_raw_url.data(), conn->req_raw_url.size());
    base[raw_url_off + conn->req_raw_url.size()] = 0;

    req.v1.CookedUrl.FullUrlLength     = (USHORT)(cooked_w.size() * sizeof(WCHAR));
    req.v1.CookedUrl.HostLength        = (USHORT)(host_chars * sizeof(WCHAR));
    req.v1.CookedUrl.AbsPathLength     = (USHORT)(path_chars * sizeof(WCHAR));
    req.v1.CookedUrl.QueryStringLength = (USHORT)(query_chars * sizeof(WCHAR));
    const WCHAR *full_ptr = (const WCHAR *)(base + cooked_off);
    req.v1.CookedUrl.pFullUrl     = full_ptr;
    req.v1.CookedUrl.pHost        = full_ptr + 7;
    req.v1.CookedUrl.pAbsPath     = full_ptr + 7 + host_chars;
    req.v1.CookedUrl.pQueryString = query_chars ? (full_ptr + 7 + host_chars + path_chars) : nullptr;
    if (!cooked_w.empty()) memcpy(base + cooked_off, cooked_w.data(), cooked_w.size() * sizeof(WCHAR));
    WCHAR nul_w = 0;
    memcpy(base + cooked_off + cooked_w.size() * sizeof(WCHAR), &nul_w, sizeof nul_w);

    req.v1.Address.pRemoteAddress = base + remote_addr_off;
    memcpy(base + remote_addr_off, remote_sa, remote_sa_len);
    req.v1.Address.pLocalAddress = base + local_addr_off;
    memcpy(base + local_addr_off, local_sa, local_sa_len);

    for (uint32_t i = 0; i < HdrRequestMaximum; i++) {
        if (conn->req_known_present[i]) {
            const std::string &v = conn->req_known_headers[i];
            req.v1.Headers.KnownHeaders[i].RawValueLength = (USHORT)std::min<size_t>(v.size(), UINT16_MAX);
            req.v1.Headers.KnownHeaders[i].pRawValue = (const char *)(base + known_off[i]);
            memcpy(base + known_off[i], v.data(), v.size());
            base[known_off[i] + v.size()] = 0;
        }
    }

    if (!conn->req_unknown_headers.empty()) {
        req.v1.Headers.UnknownHeaderCount = (USHORT)conn->req_unknown_headers.size();
        req.v1.Headers.pUnknownHeaders = (HTTP_UNKNOWN_HEADER_ *)(base + unk_arr_off);
        for (size_t i = 0; i < conn->req_unknown_headers.size(); i++) {
            const std::string &nm = conn->req_unknown_headers[i].first;
            const std::string &vl = conn->req_unknown_headers[i].second;
            HTTP_UNKNOWN_HEADER_ uh = {};
            uh.NameLength = (USHORT)std::min<size_t>(nm.size(), UINT16_MAX);
            uh.RawValueLength = (USHORT)std::min<size_t>(vl.size(), UINT16_MAX);
            uh.pName = (const char *)(base + unk_name_off[i]);
            uh.pRawValue = (const char *)(base + unk_val_off[i]);
            memcpy(base + unk_name_off[i], nm.data(), nm.size());
            base[unk_name_off[i] + nm.size()] = 0;
            memcpy(base + unk_val_off[i], vl.data(), vl.size());
            base[unk_val_off[i] + vl.size()] = 0;
            memcpy(base + unk_arr_off + i * sizeof uh, &uh, sizeof uh);
        }
    }

    size_t total_written = base_needed;
    if ((flags & (HTTP_RECV_REQ_COPY_BODY | HTTP_RECV_REQ_FLUSH_BODY)) && !conn->decoded_body.empty()) {
        size_t chunk_off = align_up(base_needed, alignof(HTTP_DATA_CHUNK_));
        size_t data_off = chunk_off + sizeof(HTTP_DATA_CHUNK_);
        if (out_len > data_off) {
            size_t take = std::min<size_t>(conn->decoded_body.size(), out_len - data_off);
            HTTP_DATA_CHUNK_ ch = {};
            ch.DataChunkType = ChunkFromMemory;
            ch.FromMemory.pBuffer = base + data_off;
            ch.FromMemory.BufferLength = (ULONG)take;
            memcpy(base + chunk_off, &ch, sizeof ch);
            memcpy(base + data_off, conn->decoded_body.data(), take);
            conn->decoded_body.erase(0, take);
            req.v1.EntityChunkCount = 1;
            req.v1.pEntityChunks = (HTTP_DATA_CHUNK_ *)(base + chunk_off);
            total_written = data_off + take;
            wake_io_locked();
        }
    }

    if (conn->has_entity_body && (!conn->body_eof || !conn->decoded_body.empty()))
        req.v1.Flags |= HTTP_REQ_FLAG_MORE_ENTITY_BODY_EXISTS;

    req.v1.BytesReceived = conn->req_bytes_received;
    memcpy(base, &req, sizeof req);
    bytes_out = (ULONG)total_written;
    conn->req_state = ReqState::Active;
    return NO_ERROR;
}

/* ================================================================== HTTP/1.1 protocol engine */

/* Returns true if a socket write error occurred (and conn was destroyed). */
bool flush_tx_locked(HttpConn *conn, std::vector<AsyncDone> &done)
{
    while (!conn->tx_buf.empty() && !conn->closing && !conn->tx_error) {
        ssize_t n;
        do n = send(conn->fd, conn->tx_buf.data(), conn->tx_buf.size(), MSG_NOSIGNAL);
        while (n < 0 && errno == EINTR);
        if (n > 0) {
            conn->tx_buf.erase(0, (size_t)n);
            conn->tx_flushed += (uint64_t)n;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            conn->tx_error = true;
            break;
        }
    }

    if (conn->tx_error) {
        while (!conn->tx_ops.empty()) {
            PendingOp *op = conn->tx_ops.front();
            conn->tx_ops.pop_front();
            complete_op_locked(op, ERR_NETNAME_DELETED, ST_CONNECTION_DISCONNECTED, 0, done);
        }
        destroy_conn_locked(conn, done);
        return true;
    }

    while (!conn->tx_ops.empty() && conn->tx_flushed >= conn->tx_ops.front()->tx_end_seq) {
        PendingOp *op = conn->tx_ops.front();
        conn->tx_ops.pop_front();
        complete_op_locked(op, NO_ERROR, 0, (ULONG)op->tx_target_bytes, done);
    }

    if (conn->tx_buf.empty() && conn->req_state == ReqState::Finishing) {
        finish_response_locked(conn, done);
    }
    return false;
}

void send_simple_error_and_close_locked(HttpConn *conn, int code, const char *reason, std::vector<AsyncDone> &done)
{
    char head[256];
    snprintf(head, sizeof head, "HTTP/1.1 %d %s\r\n", code, reason);
    std::string resp = head;
    resp += format_http_date_header();
    resp += "Content-Type: text/html; charset=utf-8\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n";
    conn->tx_buf.append(resp);
    conn->tx_queued += resp.size();
    conn->disconnect_after_tx = true;
    conn->req_state = ReqState::Finishing;
    if (!flush_tx_locked(conn, done) && !conn->closing && !conn->tx_buf.empty())
        wake_io_locked();
}

void feed_body_from_rx_locked(HttpConn *conn, std::vector<AsyncDone> &done)
{
    if (conn->body_eof || conn->body_error) return;

    if (conn->body_mode == BodyMode::None) {
        conn->body_eof = true;
    } else if (conn->body_mode == BodyMode::ContentLength) {
        size_t cap = conn->decoded_body.size() < MAX_READ_BUF ? MAX_READ_BUF - conn->decoded_body.size() : 0;
        size_t take = std::min<size_t>(conn->rx_buf.size(), (size_t)std::min<uint64_t>(conn->body_remaining, cap));
        if (take > 0) {
            conn->decoded_body.append(conn->rx_buf.data(), take);
            conn->rx_buf.erase(0, take);
            conn->body_remaining -= take;
            conn->req_bytes_received += take;
        }
        if (conn->body_remaining == 0) conn->body_eof = true;
    } else if (conn->body_mode == BodyMode::Chunked) {
        for (;;) {
            if (conn->chunk_state == ChunkState::SizeLine) {
                size_t crlf = conn->rx_buf.find("\r\n");
                if (crlf == std::string::npos) {
                    if (conn->rx_buf.size() > 1024) conn->body_error = true;
                    break;
                }
                /* Parse hex size before optional ';' extension */
                size_t end_hex = crlf;
                size_t semi = conn->rx_buf.find(';');
                if (semi != std::string::npos && semi < end_hex) end_hex = semi;
                while (end_hex > 0 && (conn->rx_buf[end_hex - 1] == ' ' || conn->rx_buf[end_hex - 1] == '\t')) end_hex--;
                if (end_hex == 0) { conn->body_error = true; break; }
                uint64_t sz = 0;
                bool ok = true;
                for (size_t i = 0; i < end_hex; i++) {
                    char c = conn->rx_buf[i];
                    unsigned v = 0;
                    if (c >= '0' && c <= '9') v = (unsigned)(c - '0');
                    else if (c >= 'a' && c <= 'f') v = (unsigned)(c - 'a' + 10);
                    else if (c >= 'A' && c <= 'F') v = (unsigned)(c - 'A' + 10);
                    else { ok = false; break; }
                    if (sz > (UINT64_MAX - v) / 16) { ok = false; break; }
                    sz = (sz << 4) | v;
                }
                if (!ok) { conn->body_error = true; break; }
                conn->rx_buf.erase(0, crlf + 2);
                conn->req_bytes_received += crlf + 2;
                if (sz == 0) {
                    conn->chunk_state = ChunkState::Trailers;
                } else {
                    conn->chunk_remaining = sz;
                    conn->chunk_state = ChunkState::Data;
                }
            } else if (conn->chunk_state == ChunkState::Data) {
                size_t cap = conn->decoded_body.size() < MAX_READ_BUF ? MAX_READ_BUF - conn->decoded_body.size() : 0;
                if (cap == 0) break;
                size_t take = std::min<size_t>(conn->rx_buf.size(), (size_t)std::min<uint64_t>(conn->chunk_remaining, cap));
                if (take == 0) break;
                conn->decoded_body.append(conn->rx_buf.data(), take);
                conn->rx_buf.erase(0, take);
                conn->chunk_remaining -= take;
                conn->req_bytes_received += take;
                if (conn->chunk_remaining == 0) conn->chunk_state = ChunkState::DataCR;
            } else if (conn->chunk_state == ChunkState::DataCR) {
                if (conn->rx_buf.empty()) break;
                if (conn->rx_buf[0] != '\r') { conn->body_error = true; break; }
                conn->rx_buf.erase(0, 1);
                conn->req_bytes_received += 1;
                conn->chunk_state = ChunkState::DataLF;
            } else if (conn->chunk_state == ChunkState::DataLF) {
                if (conn->rx_buf.empty()) break;
                if (conn->rx_buf[0] != '\n') { conn->body_error = true; break; }
                conn->rx_buf.erase(0, 1);
                conn->req_bytes_received += 1;
                conn->chunk_state = ChunkState::SizeLine;
            } else if (conn->chunk_state == ChunkState::Trailers) {
                if (conn->rx_buf.size() >= 2 && conn->rx_buf[0] == '\r' && conn->rx_buf[1] == '\n') {
                    conn->rx_buf.erase(0, 2);
                    conn->req_bytes_received += 2;
                    conn->chunk_state = ChunkState::Done;
                    conn->body_eof = true;
                    break;
                }
                size_t crlf = conn->rx_buf.find("\r\n");
                if (crlf == std::string::npos) {
                    if (conn->rx_buf.size() > MAX_HEADER_BYTES) conn->body_error = true;
                    break;
                }
                conn->rx_buf.erase(0, crlf + 2);
                conn->req_bytes_received += crlf + 2;
            } else {
                conn->body_eof = true;
                break;
            }
        }
    }

    /* Satisfy any pending HttpReceiveRequestEntityBody operations */
    while (!conn->body_ops.empty()) {
        PendingOp *op = conn->body_ops.front();
        if (conn->body_error) {
            conn->body_ops.pop_front();
            complete_op_locked(op, ERR_NETNAME_DELETED, ST_CONNECTION_DISCONNECTED, 0, done);
            continue;
        }
        bool fill = (op->flags & HTTP_RECV_BODY_FILL_BUFFER) != 0;
        if (!conn->decoded_body.empty() && (!fill || conn->decoded_body.size() >= op->buf_len || conn->body_eof)) {
            size_t take = std::min<size_t>(conn->decoded_body.size(), op->buf_len);
            memcpy(op->buf, conn->decoded_body.data(), take);
            conn->decoded_body.erase(0, take);
            conn->body_ops.pop_front();
            complete_op_locked(op, NO_ERROR, 0, (ULONG)take, done);
            continue;
        }
        if (conn->body_eof) {
            conn->body_ops.pop_front();
            complete_op_locked(op, ERR_HANDLE_EOF, ST_END_OF_FILE, 0, done);
            continue;
        }
        break;
    }
}

/* Route a parsed request to the best matching registered URL (strong '+' > exact > weak '*', longest path). */
HttpUrlReg *route_request_locked(const HttpConn *conn, bool &matched_inactive)
{
    matched_inactive = false;
    std::string raw_host, abs_path;
    if (!conn->req_raw_url.empty() && conn->req_raw_url[0] == '/') {
        raw_host = conn->req_known_headers[HdrHost];
        size_t q = conn->req_raw_url.find('?');
        abs_path = (q != std::string::npos) ? conn->req_raw_url.substr(0, q) : conn->req_raw_url;
    } else if (conn->req_raw_url.size() >= 7 && iequals(conn->req_raw_url.data(), 7, "http://", 7)) {
        size_t slash = conn->req_raw_url.find('/', 7);
        size_t q = conn->req_raw_url.find('?', 7);
        size_t hend = std::min(slash, q);
        raw_host = (hend == std::string::npos) ? conn->req_raw_url.substr(7) : conn->req_raw_url.substr(7, hend - 7);
        if (slash != std::string::npos && slash < q)
            abs_path = (q != std::string::npos) ? conn->req_raw_url.substr(slash, q - slash) : conn->req_raw_url.substr(slash);
        else
            abs_path = "/";
    } else {
        return nullptr;
    }

    std::string req_host;
    uint16_t req_port = conn->local_port;
    split_authority(raw_host, conn->local_port, req_host, req_port);
    std::string req_path_lower = to_lower_ascii(abs_path);

    HttpUrlReg *best = nullptr;
    int best_tier = -1;       /* 2 = '+', 1 = exact, 0 = '*' */
    size_t best_plen = 0;

    for (HttpUrlReg *u : g_all_urls) {
        if (u->url.port != conn->local_port) continue;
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

        size_t plen = match_path_prefix(u->url.path_lower, req_path_lower);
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

void deliver_to_queue_locked(HttpConn *conn, HttpQueue *q, std::vector<AsyncDone> &done)
{
    conn->queue = q;
    conn->req_state = ReqState::Queued;
    if (!q->recv_ops.empty()) {
        PendingOp *op = q->recv_ops.front();
        q->recv_ops.pop_front();
        ULONG bytes = 0;
        ULONG err = pack_http_request_locked(conn, op->flags, op->buf, op->buf_len, bytes);
        DWORD nt = (err == ERR_MORE_DATA) ? ST_BUFFER_OVERFLOW : (err ? ST_CONNECTION_INVALID : 0);
        complete_op_locked(op, err, nt, bytes, done);
    } else {
        q->queued_conns.push_back(conn);
    }
}

/* Incremental HTTP/1.1 request parser.
 * Returns: 1 = complete headers parsed, 0 = need more bytes, -1 = malformed request (400). */
int try_parse_headers_locked(HttpConn *conn)
{
    const std::string &buf = conn->rx_buf;
    if (buf.empty()) return 0;

    /* Step 1: request line */
    size_t line_end = buf.find("\r\n");
    if (line_end == std::string::npos) {
        if (buf.size() > MAX_HEADER_BYTES) return -1;
        return 0;
    }
    if (line_end == 0) return -1;

    size_t sp1 = buf.find(' ');
    if (sp1 == std::string::npos || sp1 == 0 || sp1 >= line_end) return -1;
    for (size_t i = 0; i < sp1; i++)
        if (!is_token_char((unsigned char)buf[i])) return -1;

    size_t sp2 = buf.find(' ', sp1 + 1);
    if (sp2 == std::string::npos || sp2 == sp1 + 1 || sp2 >= line_end) return -1;
    size_t url_len = sp2 - (sp1 + 1);
    if (url_len > MAX_URL_BYTES) return -1;
    for (size_t i = sp1 + 1; i < sp2; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c <= 0x20 || c >= 0x7F) return -1;
    }

    size_t ver_off = sp2 + 1;
    size_t ver_len = line_end - ver_off;
    if (ver_len < 8 || memcmp(buf.data() + ver_off, "HTTP/", 5) != 0) return -1;
    size_t dot = buf.find('.', ver_off + 5);
    if (dot == std::string::npos || dot >= line_end || dot == ver_off + 5 || dot + 1 >= line_end) return -1;
    uint64_t maj = 0, minv = 0;
    if (!parse_u64_strict(buf.data() + ver_off + 5, dot - (ver_off + 5), maj) ||
        !parse_u64_strict(buf.data() + dot + 1, line_end - (dot + 1), minv) ||
        maj > 9 || minv > 9)
        return -1;

    /* Step 2: header lines (validate incrementally so invalid lines fail immediately) */
    size_t pos = line_end + 2;
    struct RawHdr { size_t n_off, n_len, v_off, v_len; };
    std::vector<RawHdr> hdrs;
    hdrs.reserve(16);

    for (;;) {
        size_t eol = buf.find("\r\n", pos);
        if (eol == std::string::npos) {
            if (buf.size() > MAX_HEADER_BYTES) return -1;
            return 0;
        }
        if (eol == pos) {
            pos += 2;
            break;
        }
        if (hdrs.size() >= MAX_HEADER_COUNT) return -1;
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
        hdrs.push_back({ pos, n_end - pos, v_start, v_end - v_start });
        pos = eol + 2;
        if (pos > MAX_HEADER_BYTES) return -1;
    }

    /* Populate parsed request on conn */
    conn->reset_request();
    conn->req_verb = parse_verb(buf.data(), sp1);
    if (conn->req_verb == VerbUnknown) conn->req_verb_str.assign(buf.data(), sp1);
    conn->req_raw_url.assign(buf.data() + sp1 + 1, url_len);
    conn->req_ver_major = (USHORT)maj;
    conn->req_ver_minor = (USHORT)minv;

    bool seen_cl = false;
    uint64_t cl_val = 0;
    for (const RawHdr &h : hdrs) {
        uint32_t id = parse_req_header_id(buf.data() + h.n_off, h.n_len);
        std::string val(buf.data() + h.v_off, h.v_len);
        if (id < HdrRequestMaximum) {
            if (id == HdrContentLength) {
                uint64_t v = 0;
                if (!parse_u64_strict(val.data(), val.size(), v)) return -1;
                if (seen_cl && v != cl_val) return -1;
                seen_cl = true;
                cl_val = v;
            }
            if (!conn->req_known_present[id]) {
                conn->req_known_present[id] = true;
                conn->req_known_headers[id] = std::move(val);
            } else {
                conn->req_known_headers[id] += (id == HdrCookie) ? "; " : ", ";
                conn->req_known_headers[id] += val;
            }
        } else {
            conn->req_unknown_headers.emplace_back(std::string(buf.data() + h.n_off, h.n_len), std::move(val));
        }
    }

    /* HTTP/1.1 origin-form requires Host header */
    if (!conn->req_raw_url.empty() && conn->req_raw_url[0] == '/' &&
        conn->req_ver_major == 1 && conn->req_ver_minor >= 1 && !conn->req_known_present[HdrHost])
        return -1;
    if (conn->req_known_present[HdrHost] && conn->req_known_headers[HdrHost].size() > MAX_HOST_BYTES)
        return -1;

    /* Keep-alive policy */
    if (conn->req_ver_major == 1 && conn->req_ver_minor >= 1) {
        conn->keep_alive = !(conn->req_known_present[HdrConnection] &&
                             header_has_token_ci(conn->req_known_headers[HdrConnection], "close"));
    } else {
        conn->keep_alive = conn->req_known_present[HdrConnection] &&
                           header_has_token_ci(conn->req_known_headers[HdrConnection], "keep-alive");
    }

    /* Framing: Transfer-Encoding: chunked vs Content-Length */
    if (conn->req_known_present[HdrTransferEncoding] &&
        header_has_token_ci(conn->req_known_headers[HdrTransferEncoding], "chunked")) {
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

    conn->rx_buf.erase(0, pos);
    conn->req_bytes_received = pos;
    return 1;
}

void process_conn_rx_locked(HttpConn *conn, std::vector<AsyncDone> &done)
{
    if (conn->closing) return;

    if (conn->req_state == ReqState::ReadingHeaders) {
        int pr = try_parse_headers_locked(conn);
        if (pr < 0) {
            send_simple_error_and_close_locked(conn, 400, "Bad Request", done);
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
        if (q->queued_conns.size() >= q->max_queue_len && q->recv_ops.empty()) {
            send_simple_error_and_close_locked(conn, 503, "Service Unavailable", done);
            return;
        }

        conn->url_context = reg->context;
        if (conn->expect_100_continue && !conn->sent_100_continue && conn->req_ver_major == 1 && conn->req_ver_minor >= 1) {
            conn->sent_100_continue = true;
            conn->tx_buf.append("HTTP/1.1 100 Continue\r\n\r\n");
            conn->tx_queued += 25;
            if (flush_tx_locked(conn, done) || conn->closing) return;
        }

        /* Decode any entity body bytes already received in rx_buf */
        feed_body_from_rx_locked(conn, done);
        deliver_to_queue_locked(conn, q, done);
    } else if (conn->req_state == ReqState::Queued || conn->req_state == ReqState::PendingRetry ||
               conn->req_state == ReqState::Active || conn->req_state == ReqState::SendingMore) {
        feed_body_from_rx_locked(conn, done);
    }
}

void finish_response_locked(HttpConn *conn, std::vector<AsyncDone> &done)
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
        if (conn->fd >= 0) shutdown(conn->fd, SHUT_WR);
        destroy_conn_locked(conn, done);
        return;
    }

    conn->reset_request();
    process_conn_rx_locked(conn, done);
    wake_io_locked();
}

void destroy_conn_locked(HttpConn *conn, std::vector<AsyncDone> &done)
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

    int fd = conn->fd;
    conn->fd = -1;
    g_conns.erase(std::remove(g_conns.begin(), g_conns.end(), conn), g_conns.end());
    delete conn;
    schedule_fd_close_locked(fd, false);
}

void accept_on_listener_locked(HttpListener *l)
{
    for (;;) {
        sockaddr_storage peer = {};
        socklen_t plen = sizeof peer;
        int cfd = accept4(l->fd, (sockaddr *)&peer, &plen, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (g_conns.size() >= MAX_CONNECTIONS) {
            close(cfd);
            continue;
        }
        int one = 1;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);

        auto *conn = new HttpConn();
        conn->fd = cfd;
        conn->conn_id = g_next_id++;
        conn->local_port = l->ep.port;
        conn->remote_addr = peer;
        socklen_t llen = sizeof conn->local_addr;
        if (getsockname(cfd, (sockaddr *)&conn->local_addr, &llen) < 0)
            conn->local_addr = {};
        g_conns.push_back(conn);
    }
}

void *io_thread_main(void *)
{
    std::vector<pollfd> pfds;
    std::vector<int> pfd_kind;       /* 0 = wake, 1 = listener, 2 = conn */
    std::vector<void *> pfd_ptr;
    std::vector<AsyncDone> done;

    for (;;) {
        pfds.clear();
        pfd_kind.clear();
        pfd_ptr.clear();

        pthread_mutex_lock(&g_mu);
        if (!g_fds_to_close.empty()) {
            for (int fd : g_fds_to_close) close(fd);
            g_fds_to_close.clear();
            pthread_cond_broadcast(&g_io_cv);
        }
        if (g_io_stop) {
            pthread_mutex_unlock(&g_mu);
            break;
        }

        pfds.push_back({ g_wake_fd, POLLIN, 0 });
        pfd_kind.push_back(0);
        pfd_ptr.push_back(nullptr);

        for (HttpListener *l : g_listeners) {
            pfds.push_back({ l->fd, POLLIN, 0 });
            pfd_kind.push_back(1);
            pfd_ptr.push_back(l);
        }
        for (HttpConn *c : g_conns) {
            short ev = 0;
            bool want_in = false;
            if (!c->peer_eof && !c->closing) {
                if (c->req_state == ReqState::ReadingHeaders) {
                    want_in = c->rx_buf.size() < MAX_HEADER_BYTES + 16;
                } else if (!c->body_eof && !c->body_error) {
                    want_in = (c->decoded_body.size() < MAX_READ_BUF) && (c->rx_buf.size() < MAX_READ_BUF);
                } else {
                    /* Keep watching for peer close on idle/active connection without over-buffering */
                    want_in = (c->rx_buf.size() < MAX_READ_BUF);
                }
            }
            if (want_in) ev |= POLLIN;
            if (!c->tx_buf.empty() && !c->tx_error && !c->closing) ev |= POLLOUT;
            if (ev != 0) {
                pfds.push_back({ c->fd, ev, 0 });
                pfd_kind.push_back(2);
                pfd_ptr.push_back(c);
            }
        }
        pthread_mutex_unlock(&g_mu);

        int pr = poll(pfds.data(), (nfds_t)pfds.size(), -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }

        pthread_mutex_lock(&g_mu);
        if (!g_fds_to_close.empty()) {
            for (int fd : g_fds_to_close) close(fd);
            g_fds_to_close.clear();
            pthread_cond_broadcast(&g_io_cv);
        }
        if (g_io_stop) {
            pthread_mutex_unlock(&g_mu);
            break;
        }

        for (size_t i = 0; i < pfds.size(); i++) {
            short rev = pfds[i].revents;
            if (!rev) continue;
            if (pfd_kind[i] == 0) {
                uint64_t tmp;
                while (read(g_wake_fd, &tmp, sizeof tmp) > 0) {}
            } else if (pfd_kind[i] == 1) {
                auto *l = (HttpListener *)pfd_ptr[i];
                if (std::find(g_listeners.begin(), g_listeners.end(), l) != g_listeners.end())
                    accept_on_listener_locked(l);
            } else if (pfd_kind[i] == 2) {
                auto *c = (HttpConn *)pfd_ptr[i];
                if (std::find(g_conns.begin(), g_conns.end(), c) == g_conns.end()) continue;

                if (rev & POLLOUT) {
                    flush_tx_locked(c, done);
                    if (std::find(g_conns.begin(), g_conns.end(), c) == g_conns.end()) continue;
                }

                if (rev & (POLLIN | POLLHUP | POLLERR)) {
                    char tmp[16384];
                    for (;;) {
                        ssize_t r;
                        do r = recv(c->fd, tmp, sizeof tmp, 0); while (r < 0 && errno == EINTR);
                        if (r > 0) {
                            c->rx_buf.append(tmp, (size_t)r);
                            process_conn_rx_locked(c, done);
                            if (std::find(g_conns.begin(), g_conns.end(), c) == g_conns.end()) break;
                            if (c->rx_buf.size() >= MAX_READ_BUF || c->decoded_body.size() >= MAX_READ_BUF) break;
                        } else if (r == 0) {
                            c->peer_eof = true;
                            if (c->req_state == ReqState::ReadingHeaders) {
                                destroy_conn_locked(c, done);
                            } else if (!c->body_eof) {
                                c->body_error = true;
                                feed_body_from_rx_locked(c, done);
                            }
                            break;
                        } else {
                            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                            c->body_error = true;
                            destroy_conn_locked(c, done);
                            break;
                        }
                    }
                }
            }
        }
        pthread_mutex_unlock(&g_mu);
        flush_async_done(done);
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
    for (HttpConn *c : g_conns)
        if (c->queue == q && c->req_id == req_id) return c;
    return nullptr;
}

void cancel_queue_ops_locked(HttpQueue *q, void *ov, uint64_t only_issuer, std::vector<AsyncDone> &done, bool &any)
{
    for (auto it = q->recv_ops.begin(); it != q->recv_ops.end();) {
        PendingOp *op = *it;
        bool match = (!ov || op->ov == ov) && (!only_issuer || op->issuer == only_issuer);
        /* CancelIo (only_issuer != 0) or CancelIoEx(h, ov) only targets matching ops; CancelIoEx(h, NULL) / shutdown cancels all */
        if (match && (ov || !only_issuer || op->ov)) {
            it = q->recv_ops.erase(it);
            complete_op_locked(op, ERR_OPERATION_ABORTED, ST_CANCELLED, 0, done);
            any = true;
        } else {
            ++it;
        }
    }
    for (HttpConn *c : g_conns) {
        if (c->queue != q) continue;
        for (auto it = c->body_ops.begin(); it != c->body_ops.end();) {
            PendingOp *op = *it;
            bool match = (!ov || op->ov == ov) && (!only_issuer || op->issuer == only_issuer);
            if (match && (ov || !only_issuer || op->ov)) {
                it = c->body_ops.erase(it);
                complete_op_locked(op, ERR_OPERATION_ABORTED, ST_CANCELLED, 0, done);
                any = true;
            } else {
                ++it;
            }
        }
        for (auto it = c->tx_ops.begin(); it != c->tx_ops.end();) {
            PendingOp *op = *it;
            bool match = (!ov || op->ov == ov) && (!only_issuer || op->issuer == only_issuer);
            if (match && (ov || !only_issuer || op->ov)) {
                it = c->tx_ops.erase(it);
                complete_op_locked(op, ERR_OPERATION_ABORTED, ST_CANCELLED, 0, done);
                any = true;
            } else {
                ++it;
            }
        }
    }
}

void remove_url_reg_locked(HttpUrlReg *reg, std::vector<int> &fds_to_close)
{
    g_all_urls.erase(std::remove(g_all_urls.begin(), g_all_urls.end(), reg), g_all_urls.end());
    int lfd = release_listener_locked(reg->listener);
    if (lfd >= 0) fds_to_close.push_back(lfd);
    delete reg;
}

void close_fds_sync_locked(const std::vector<int> &fds)
{
    if (fds.empty()) return;
    if (!g_io_running || pthread_equal(pthread_self(), g_io_thread)) {
        for (int fd : fds) close(fd);
        return;
    }
    for (int fd : fds) g_fds_to_close.push_back(fd);
    wake_io_locked();
    while (g_io_running && !g_fds_to_close.empty())
        pthread_cond_wait(&g_io_cv, &g_mu);
}

void http_queue_last_close(void *data)
{
    auto *q = (HttpQueue *)data;
    std::vector<AsyncDone> done;
    std::vector<int> fds_to_close;

    pthread_mutex_lock(&g_mu);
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
    for (HttpConn *c : g_conns)
        if (c->queue == q) owned.push_back(c);
    for (HttpConn *c : owned)
        destroy_conn_locked(c, done);

    q->queued_conns.clear();
    g_queues.erase(std::remove(g_queues.begin(), g_queues.end(), q), g_queues.end());
    close_fds_sync_locked(fds_to_close);
    pthread_mutex_unlock(&g_mu);

    flush_async_done(done);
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

/* Read chunks (FromMemory and FromFileHandle) into wire buffer OUTSIDE g_mu! */
ULONG gather_data_chunks(USHORT count, const void *chunks_raw, std::string &out_body)
{
    if (count > 0 && !chunks_raw) return ERR_INVALID_PARAMETER;
    const BYTE *cp = (const BYTE *)chunks_raw;
    for (USHORT i = 0; i < count; i++) {
        HTTP_DATA_CHUNK_ ch;
        memcpy(&ch, cp + (size_t)i * sizeof ch, sizeof ch);
        if (ch.DataChunkType == ChunkFromMemory) {
            if (ch.FromMemory.BufferLength > 0 && !ch.FromMemory.pBuffer)
                return ERR_INVALID_PARAMETER;
            if (ch.FromMemory.BufferLength > MAX_FILE_CHUNK_LEN ||
                out_body.size() > MAX_FILE_CHUNK_LEN - ch.FromMemory.BufferLength)
                return ERR_NOT_ENOUGH_MEMORY;
            if (ch.FromMemory.BufferLength > 0)
                out_body.append((const char *)ch.FromMemory.pBuffer, ch.FromMemory.BufferLength);
        } else if (ch.DataChunkType == ChunkFromFileHandle) {
            tt::Ref f = tt::handle(ch.FromFileHandle.FileHandle, TT_OBJ_FILE);
            if (!f || f->u.file.fd < 0) return ERR_INVALID_HANDLE;
            int fd = f->u.file.fd;
            uint64_t off = ch.FromFileHandle.ByteRange.StartingOffset;
            uint64_t len = ch.FromFileHandle.ByteRange.Length;
            struct stat st = {};
            if (fstat(fd, &st) < 0) return tt_errno_to_win(errno);
            uint64_t fsize = st.st_size > 0 ? (uint64_t)st.st_size : 0;
            if (len == HTTP_BYTE_RANGE_TO_EOF_) {
                len = (off < fsize) ? (fsize - off) : 0;
            } else if (off > fsize || len > fsize - off) {
                len = (off < fsize) ? (fsize - off) : 0;
            }
            if (len > MAX_FILE_CHUNK_LEN || out_body.size() > MAX_FILE_CHUNK_LEN - len)
                return ERR_NOT_ENOUGH_MEMORY;
            size_t prev = out_body.size();
            out_body.resize(prev + (size_t)len);
            size_t got = 0;
            while (got < (size_t)len) {
                ssize_t r;
                do r = pread(fd, &out_body[prev + got], (size_t)len - got, (off_t)(off + got));
                while (r < 0 && errno == EINTR);
                if (r < 0) return tt_errno_to_win(errno);
                if (r == 0) {
                    out_body.resize(prev + got);
                    break;
                }
                got += (size_t)r;
            }
        } else {
            return ERR_NOT_SUPPORTED;
        }
    }
    return NO_ERROR;
}

void maybe_stop_io_thread_locked()
{
    if (!g_io_running || g_server_init_count > 0) return;
    if (!g_listeners.empty() || !g_conns.empty() || !g_queues.empty()) return;
    g_io_stop = true;
    wake_io_locked();
    pthread_t th = g_io_thread;
    g_io_running = false;
    pthread_mutex_unlock(&g_mu);
    pthread_join(th, nullptr);
    pthread_mutex_lock(&g_mu);
    if (!g_io_running && g_wake_fd >= 0) {
        close(g_wake_fd);
        g_wake_fd = -1;
    }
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
    std::vector<AsyncDone> done;
    bool any = false;
    uint64_t only_issuer = only ? only->serial : 0;
    pthread_mutex_lock(&g_mu);
    cancel_queue_ops_locked(q, ov, only_issuer, done, any);
    pthread_mutex_unlock(&g_mu);
    flush_async_done(done);
    return any;
}

/* ================================================================== Exported Win32 APIs */

static WINAPI ULONG tt_HttpInitialize(HTTPAPI_VERSION_ v, ULONG flags, void *reserved)
{
    if (reserved || (flags & ~7u) || !flags) return ERR_INVALID_PARAMETER;
    if (!((v.major == 1 && v.minor == 0) || (v.major == 2 && v.minor == 0))) return ERR_INVALID_PARAMETER;
    pthread_mutex_lock(&g_mu);
    if (flags & HTTP_INIT_SERVER) g_server_init_count++;
    if (flags & HTTP_INIT_CONFIG) g_config_init_count++;
    pthread_mutex_unlock(&g_mu);
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpTerminate(ULONG flags, void *reserved)
{
    if (reserved || (flags & ~7u) || !flags) return ERR_INVALID_PARAMETER;
    pthread_mutex_lock(&g_mu);
    if ((flags & HTTP_INIT_SERVER) && g_server_init_count > 0) g_server_init_count--;
    if ((flags & HTTP_INIT_CONFIG) && g_config_init_count > 0) g_config_init_count--;
    maybe_stop_io_thread_locked();
    pthread_mutex_unlock(&g_mu);
    return NO_ERROR;
}

/* ---- Service configuration store ---- */

static WINAPI ULONG tt_HttpSetServiceConfiguration(HANDLE h, ULONG id, void *info, ULONG len, void *ov)
{
    if (h || ov) return ERR_INVALID_PARAMETER;
    if (id != HttpServiceConfigUrlAclInfo) return ERR_NOT_SUPPORTED;
    if (!info || len < sizeof(URLACL_SET)) return ERR_INVALID_PARAMETER;
    URLACL_SET s;
    memcpy(&s, info, sizeof s);
    if (!valid_acl_prefix(s.url) || !s.sddl || !*s.sddl) return ERR_INVALID_PARAMETER;
    size_t slen = tt_wcslen(s.sddl) + 1;
    if (slen > UINT32_MAX / 2) return ERR_INVALID_PARAMETER;
    HKEY k = nullptr;
    LONG err = acl_key(true, KEY_QUERY_VALUE_ | KEY_SET_VALUE_, &k);
    if (err) return (ULONG)err;
    std::vector<WCHAR> have;
    ULONG r = NO_ERROR;
    if (acl_get(k, s.url, have)) r = ERR_ALREADY_EXISTS;
    else {
        LONG se = adv<setv_t>("RegSetValueExW")(k, s.url, 0, 1, (const BYTE *)s.sddl, (DWORD)(slen * 2));
        if (se) r = (ULONG)se;
    }
    adv<close_t>("RegCloseKey")(k);
    return r;
}

static WINAPI ULONG tt_HttpDeleteServiceConfiguration(HANDLE h, ULONG id, void *info, ULONG len, void *ov)
{
    if (h || ov) return ERR_INVALID_PARAMETER;
    if (id != HttpServiceConfigUrlAclInfo) return ERR_NOT_SUPPORTED;
    if (!info || len < sizeof(URLACL_SET)) return ERR_INVALID_PARAMETER;
    URLACL_SET s;
    memcpy(&s, info, sizeof s);
    if (!valid_acl_prefix(s.url)) return ERR_INVALID_PARAMETER;
    HKEY k = nullptr;
    LONG err = acl_key(false, KEY_SET_VALUE_, &k);
    if (err) return (err == ERR_FILE_NOT_FOUND || err == ERR_PATH_NOT_FOUND) ? ERR_FILE_NOT_FOUND : (ULONG)err;
    LONG e = adv<delv_t>("RegDeleteValueW")(k, s.url);
    adv<close_t>("RegCloseKey")(k);
    return e == 0 ? NO_ERROR : (ULONG)e;
}

static WINAPI ULONG tt_HttpQueryServiceConfiguration(HANDLE h, ULONG id, void *in, ULONG inlen, void *out, ULONG outlen, ULONG *ret, void *ov)
{
    if (h || ov) return ERR_INVALID_PARAMETER;
    if (id != HttpServiceConfigUrlAclInfo) return ERR_NOT_SUPPORTED;
    if (!in || inlen < sizeof(URLACL_QUERY)) return ERR_INVALID_PARAMETER;
    if (!out && outlen) return ERR_INVALID_PARAMETER;
    URLACL_QUERY q;
    memcpy(&q, in, sizeof q);
    if (q.query == 0) {   /* HttpServiceConfigQueryExact */
        if (!valid_acl_prefix(q.url)) return ERR_INVALID_PARAMETER;
        HKEY k = nullptr;
        LONG err = acl_key(false, KEY_READ_, &k);
        if (err) return (err == ERR_FILE_NOT_FOUND || err == ERR_PATH_NOT_FOUND) ? ERR_FILE_NOT_FOUND : (ULONG)err;
        std::vector<WCHAR> sddl;
        bool found = acl_get(k, q.url, sddl);
        adv<close_t>("RegCloseKey")(k);
        return found ? pack_acl(q.url, sddl.data(), out, outlen, ret) : ERR_FILE_NOT_FOUND;
    }
    if (q.query != 1) return ERR_INVALID_PARAMETER;   /* HttpServiceConfigQueryNext */
    HKEY k = nullptr;
    LONG err = acl_key(false, KEY_READ_, &k);
    if (err) return (err == ERR_FILE_NOT_FOUND || err == ERR_PATH_NOT_FOUND) ? ERR_NO_MORE_ITEMS : (ULONG)err;
    std::vector<WCHAR> name(1024);
    LONG e = 0;
    for (;;) {
        DWORD nl = (DWORD)name.size(), type = 0, dl = 0;
        e = adv<enumv_t>("RegEnumValueW")(k, q.token, name.data(), &nl, nullptr, &type, nullptr, &dl);
        if (e == ERR_MORE_DATA && name.size() < 65536) { name.resize(name.size() * 2); continue; }
        if (!e) name[nl < name.size() ? nl : name.size() - 1] = 0;
        break;
    }
    ULONG r;
    std::vector<WCHAR> sddl;
    if (e) r = ERR_NO_MORE_ITEMS;
    else r = acl_get(k, name.data(), sddl) ? pack_acl(name.data(), sddl.data(), out, outlen, ret) : ERR_NO_MORE_ITEMS;
    adv<close_t>("RegCloseKey")(k);
    return r;
}

/* ---- HTTP Server API v1 ---- */

static WINAPI ULONG tt_HttpCreateHttpHandle(HANDLE *out_handle, ULONG reserved)
{
    if (!out_handle || reserved) return ERR_INVALID_PARAMETER;
    pthread_mutex_lock(&g_mu);
    if (!g_server_init_count) {
        pthread_mutex_unlock(&g_mu);
        return ERR_DLL_INIT_FAILED;
    }
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) {
        pthread_mutex_unlock(&g_mu);
        return ERR_OUTOFMEMORY;
    }
    auto *q = new HttpQueue();
    q->obj = o;
    q->v2 = false;
    o->u.custom.data = q;
    o->u.custom.kind = TT_HTTP_QUEUE_KIND;
    o->u.custom.last_close = http_queue_last_close;
    o->u.custom.destroy = http_queue_destroy;
    HANDLE h = tt_handle_alloc(o);
    if (!h) {
        pthread_mutex_unlock(&g_mu);
        tt_object_release(o);
        return ERR_NOT_ENOUGH_MEMORY;
    }
    g_queues.push_back(q);
    pthread_mutex_unlock(&g_mu);
    memcpy(out_handle, &h, sizeof h);
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpAddUrl(HANDLE queue, const WCHAR *url, void *reserved)
{
    if (reserved) return ERR_INVALID_PARAMETER;
    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;

    ParsedUrl pu;
    ULONG pe = parse_url_prefix(url, pu);
    if (pe != NO_ERROR) return pe;

    pthread_mutex_lock(&g_mu);
    if (!g_server_init_count) {
        pthread_mutex_unlock(&g_mu);
        return ERR_DLL_INIT_FAILED;
    }
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) {
        pthread_mutex_unlock(&g_mu);
        return ERR_INVALID_HANDLE;
    }
    if (url_exists_locked(pu.canonical_key)) {
        pthread_mutex_unlock(&g_mu);
        return ERR_ALREADY_EXISTS;
    }
    HttpListener *l = nullptr;
    ULONG le = acquire_listener_locked(pu, &l);
    if (le != NO_ERROR) {
        pthread_mutex_unlock(&g_mu);
        return le;
    }
    auto *reg = new HttpUrlReg();
    reg->url = std::move(pu);
    reg->context = 0;
    reg->listener = l;
    reg->v1_queue = q;
    q->v1_urls.push_back(reg);
    g_all_urls.push_back(reg);
    pthread_mutex_unlock(&g_mu);
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpRemoveUrl(HANDLE queue, const WCHAR *url)
{
    if (!queue) return ERR_INVALID_PARAMETER;
    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;

    ParsedUrl pu;
    ULONG pe = parse_url_prefix(url, pu);
    if (pe != NO_ERROR) return pe;

    pthread_mutex_lock(&g_mu);
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) {
        pthread_mutex_unlock(&g_mu);
        return ERR_INVALID_HANDLE;
    }
    for (auto it = q->v1_urls.begin(); it != q->v1_urls.end(); ++it) {
        if ((*it)->url.canonical_key == pu.canonical_key) {
            HttpUrlReg *reg = *it;
            q->v1_urls.erase(it);
            std::vector<int> fds;
            remove_url_reg_locked(reg, fds);
            close_fds_sync_locked(fds);
            pthread_mutex_unlock(&g_mu);
            return NO_ERROR;
        }
    }
    pthread_mutex_unlock(&g_mu);
    return ERR_FILE_NOT_FOUND;
}

/* ---- HTTP Server API v2 ---- */

static WINAPI ULONG tt_HttpCreateServerSession(HTTPAPI_VERSION_ v, uint64_t *out_id, ULONG reserved)
{
    if (!out_id || reserved) return ERR_INVALID_PARAMETER;
    if (!((v.major == 1 && v.minor == 0) || (v.major == 2 && v.minor == 0)))
        return ERR_REVISION_MISMATCH;
    pthread_mutex_lock(&g_mu);
    if (!g_server_init_count) {
        pthread_mutex_unlock(&g_mu);
        return ERR_DLL_INIT_FAILED;
    }
    auto *s = new HttpServerSession();
    s->id = g_next_id++;
    g_sessions.push_back(s);
    uint64_t id = s->id;
    pthread_mutex_unlock(&g_mu);
    memcpy(out_id, &id, sizeof id);
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpCloseServerSession(uint64_t session_id)
{
    pthread_mutex_lock(&g_mu);
    HttpServerSession *s = find_session_locked(session_id);
    if (!s) {
        pthread_mutex_unlock(&g_mu);
        return ERR_INVALID_PARAMETER;
    }
    std::vector<int> fds;
    while (!s->groups.empty())
        close_url_group_locked(s->groups.back(), fds);
    g_sessions.erase(std::remove(g_sessions.begin(), g_sessions.end(), s), g_sessions.end());
    delete s;
    close_fds_sync_locked(fds);
    pthread_mutex_unlock(&g_mu);
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpSetServerSessionProperty(uint64_t session_id, ULONG prop, void *info, ULONG len)
{
    if (!info || !len) return ERR_INVALID_PARAMETER;
    pthread_mutex_lock(&g_mu);
    if (!g_server_init_count) {
        pthread_mutex_unlock(&g_mu);
        return ERR_DLL_INIT_FAILED;
    }
    HttpServerSession *s = find_session_locked(session_id);
    if (!s) {
        pthread_mutex_unlock(&g_mu);
        return ERR_INVALID_PARAMETER;
    }
    ULONG r = NO_ERROR;
    switch (prop) {
    case PropState: {
        if (len < sizeof(HTTP_STATE_INFO_)) { r = ERR_INVALID_PARAMETER; break; }
        HTTP_STATE_INFO_ si;
        memcpy(&si, info, sizeof si);
        if (si.State > 1) { r = ERR_INVALID_PARAMETER; break; }
        s->enabled = (si.Flags & 1) ? (si.State == 0) : true;
        break;
    }
    case PropTimeouts:
        if (len < sizeof(HTTP_TIMEOUT_LIMIT_INFO_)) r = ERR_INVALID_PARAMETER;
        break;
    case PropQos: {
        if (len < sizeof(HTTP_QOS_SETTING_INFO_)) { r = ERR_INVALID_PARAMETER; break; }
        HTTP_QOS_SETTING_INFO_ qi;
        memcpy(&qi, info, sizeof qi);
        if (qi.QosType > 2) r = ERR_INVALID_PARAMETER;
        break;
    }
    case PropAuthentication:
    case PropLogging:
    case Prop503Verbosity:
    case PropExtendedAuthentication:
    case PropChannelBind:
        break;
    default:
        r = ERR_INVALID_PARAMETER;
        break;
    }
    pthread_mutex_unlock(&g_mu);
    return r;
}

static WINAPI ULONG tt_HttpCreateUrlGroup(uint64_t session_id, uint64_t *out_group_id, ULONG reserved)
{
    if (!out_group_id || reserved) return ERR_INVALID_PARAMETER;
    pthread_mutex_lock(&g_mu);
    if (!g_server_init_count) {
        pthread_mutex_unlock(&g_mu);
        return ERR_DLL_INIT_FAILED;
    }
    HttpServerSession *s = find_session_locked(session_id);
    if (!s) {
        pthread_mutex_unlock(&g_mu);
        return ERR_INVALID_PARAMETER;
    }
    auto *g = new HttpUrlGroup();
    g->id = g_next_id++;
    g->session = s;
    s->groups.push_back(g);
    g_groups.push_back(g);
    uint64_t id = g->id;
    pthread_mutex_unlock(&g_mu);
    memcpy(out_group_id, &id, sizeof id);
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpCloseUrlGroup(uint64_t group_id)
{
    pthread_mutex_lock(&g_mu);
    HttpUrlGroup *g = find_group_locked(group_id);
    if (!g) {
        pthread_mutex_unlock(&g_mu);
        return ERR_INVALID_PARAMETER;
    }
    std::vector<int> fds;
    close_url_group_locked(g, fds);
    close_fds_sync_locked(fds);
    pthread_mutex_unlock(&g_mu);
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpAddUrlToUrlGroup(uint64_t group_id, const WCHAR *url, uint64_t context, ULONG reserved)
{
    if (reserved) return ERR_INVALID_PARAMETER;
    ParsedUrl pu;
    ULONG pe = parse_url_prefix(url, pu);
    if (pe != NO_ERROR) return pe;

    pthread_mutex_lock(&g_mu);
    if (!g_server_init_count) {
        pthread_mutex_unlock(&g_mu);
        return ERR_DLL_INIT_FAILED;
    }
    HttpUrlGroup *g = find_group_locked(group_id);
    if (!g) {
        pthread_mutex_unlock(&g_mu);
        return ERR_INVALID_PARAMETER;
    }
    if (url_exists_locked(pu.canonical_key)) {
        pthread_mutex_unlock(&g_mu);
        return ERR_ALREADY_EXISTS;
    }
    HttpListener *l = nullptr;
    ULONG le = acquire_listener_locked(pu, &l);
    if (le != NO_ERROR) {
        pthread_mutex_unlock(&g_mu);
        return le;
    }
    auto *reg = new HttpUrlReg();
    reg->url = std::move(pu);
    reg->context = context;
    reg->listener = l;
    reg->v2_group = g;
    g->urls.push_back(reg);
    g_all_urls.push_back(reg);
    pthread_mutex_unlock(&g_mu);
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpRemoveUrlFromUrlGroup(uint64_t group_id, const WCHAR *url, ULONG flags)
{
    if (flags & ~HTTP_URL_REMOVE_ALL) return ERR_INVALID_PARAMETER;
    ParsedUrl pu;
    if (!(flags & HTTP_URL_REMOVE_ALL)) {
        ULONG pe = parse_url_prefix(url, pu);
        if (pe != NO_ERROR) return pe;
    }

    pthread_mutex_lock(&g_mu);
    HttpUrlGroup *g = find_group_locked(group_id);
    if (!g) {
        pthread_mutex_unlock(&g_mu);
        return ERR_INVALID_PARAMETER;
    }
    std::vector<int> fds;
    if (flags & HTTP_URL_REMOVE_ALL) {
        for (HttpUrlReg *u : g->urls)
            remove_url_reg_locked(u, fds);
        g->urls.clear();
        close_fds_sync_locked(fds);
        pthread_mutex_unlock(&g_mu);
        return NO_ERROR;
    }
    for (auto it = g->urls.begin(); it != g->urls.end(); ++it) {
        if ((*it)->url.canonical_key == pu.canonical_key) {
            HttpUrlReg *reg = *it;
            g->urls.erase(it);
            remove_url_reg_locked(reg, fds);
            close_fds_sync_locked(fds);
            pthread_mutex_unlock(&g_mu);
            return NO_ERROR;
        }
    }
    pthread_mutex_unlock(&g_mu);
    return ERR_FILE_NOT_FOUND;
}

static WINAPI ULONG tt_HttpSetUrlGroupProperty(uint64_t group_id, ULONG prop, void *info, ULONG len)
{
    if (!info || !len) return ERR_INVALID_PARAMETER;

    /* Resolve any RequestQueueHandle outside g_mu so ~tt::Ref never runs under g_mu */
    tt::Ref bind_qobj;
    bool bind_present = false;
    bool bind_null_handle = false;
    if (prop == PropBinding) {
        if (len < sizeof(HTTP_BINDING_INFO_)) return ERR_INVALID_PARAMETER;
        HTTP_BINDING_INFO_ bi;
        memcpy(&bi, info, sizeof bi);
        if (bi.Flags & 1) {
            bind_present = true;
            if (!bi.RequestQueueHandle) bind_null_handle = true;
            else bind_qobj = get_queue_obj(bi.RequestQueueHandle);
        }
    }

    pthread_mutex_lock(&g_mu);
    if (!g_server_init_count) {
        pthread_mutex_unlock(&g_mu);
        return ERR_DLL_INIT_FAILED;
    }
    HttpUrlGroup *g = find_group_locked(group_id);
    if (!g) {
        pthread_mutex_unlock(&g_mu);
        return ERR_INVALID_PARAMETER;
    }
    ULONG r = NO_ERROR;
    switch (prop) {
    case PropBinding: {
        if (bind_present) {
            if (bind_null_handle) { r = ERR_INVALID_PARAMETER; break; }
            if (!bind_qobj) { r = ERR_INVALID_HANDLE; break; }
            HttpQueue *q = queue_of(bind_qobj.get());
            if (!q || q->closed) { r = ERR_INVALID_HANDLE; break; }
            g->queue = q;
        } else {
            g->queue = nullptr;
        }
        break;
    }
    case PropState: {
        if (len < sizeof(HTTP_STATE_INFO_)) { r = ERR_INVALID_PARAMETER; break; }
        HTTP_STATE_INFO_ si;
        memcpy(&si, info, sizeof si);
        if (si.State > 1) { r = ERR_INVALID_PARAMETER; break; }
        g->enabled = (si.Flags & 1) ? (si.State == 0) : true;
        break;
    }
    case PropTimeouts:
        if (len < sizeof(HTTP_TIMEOUT_LIMIT_INFO_)) r = ERR_INVALID_PARAMETER;
        break;
    case PropQos: {
        if (len < sizeof(HTTP_QOS_SETTING_INFO_)) { r = ERR_INVALID_PARAMETER; break; }
        HTTP_QOS_SETTING_INFO_ qi;
        memcpy(&qi, info, sizeof qi);
        if (qi.QosType > 2) r = ERR_INVALID_PARAMETER;
        break;
    }
    case PropAuthentication:
    case PropLogging:
    case Prop503Verbosity:
    case PropExtendedAuthentication:
    case PropChannelBind:
        break;
    default:
        r = ERR_INVALID_PARAMETER;
        break;
    }
    pthread_mutex_unlock(&g_mu);
    return r;
}

static WINAPI ULONG tt_HttpCreateRequestQueue(HTTPAPI_VERSION_ v, const WCHAR *name, void *sa, ULONG flags, HANDLE *out_handle)
{
    if (!out_handle) return ERR_INVALID_PARAMETER;
    if (v.major != 2 || v.minor != 0) return ERR_REVISION_MISMATCH;
    if (flags & ~(HTTP_CREATE_RQ_OPEN_EXISTING | HTTP_CREATE_RQ_CONTROLLER)) return ERR_INVALID_PARAMETER;
    if ((flags & HTTP_CREATE_RQ_OPEN_EXISTING) && (!name || !*name)) return ERR_INVALID_PARAMETER;

    std::string name_lower;
    if (name && *name) {
        char *u8 = tt_w2u(name, -1);
        if (!u8) return ERR_OUTOFMEMORY;
        name_lower = to_lower_ascii(u8);
        free(u8);
    }

    pthread_mutex_lock(&g_mu);
    if (!g_server_init_count) {
        pthread_mutex_unlock(&g_mu);
        return ERR_DLL_INIT_FAILED;
    }

    if (!name_lower.empty()) {
        HttpQueue *existing = nullptr;
        for (HttpQueue *q : g_queues)
            if (!q->closed && q->name_lower == name_lower) { existing = q; break; }
        if (flags & HTTP_CREATE_RQ_OPEN_EXISTING) {
            if (!existing) {
                pthread_mutex_unlock(&g_mu);
                return ERR_FILE_NOT_FOUND;
            }
            tt_object *eobj = existing->obj;
            __atomic_add_fetch(&eobj->refs, 1, __ATOMIC_ACQ_REL);
            HANDLE h = tt_handle_alloc_sa(eobj, sa);
            if (!h) {
                pthread_mutex_unlock(&g_mu);
                tt_object_release(eobj);
                return ERR_NOT_ENOUGH_MEMORY;
            }
            pthread_mutex_unlock(&g_mu);
            memcpy(out_handle, &h, sizeof h);
            return NO_ERROR;
        }
        if (existing) {
            pthread_mutex_unlock(&g_mu);
            return ERR_ALREADY_EXISTS;
        }
    }

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) {
        pthread_mutex_unlock(&g_mu);
        return ERR_OUTOFMEMORY;
    }
    auto *q = new HttpQueue();
    q->obj = o;
    q->v2 = true;
    q->name_lower = std::move(name_lower);
    o->u.custom.data = q;
    o->u.custom.kind = TT_HTTP_QUEUE_KIND;
    o->u.custom.last_close = http_queue_last_close;
    o->u.custom.destroy = http_queue_destroy;
    HANDLE h = tt_handle_alloc_sa(o, sa);
    if (!h) {
        pthread_mutex_unlock(&g_mu);
        tt_object_release(o);
        return ERR_NOT_ENOUGH_MEMORY;
    }
    g_queues.push_back(q);
    pthread_mutex_unlock(&g_mu);
    memcpy(out_handle, &h, sizeof h);
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpCloseRequestQueue(HANDLE queue)
{
    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;
    return tt_handle_close_if(queue, qobj.get()) ? NO_ERROR : ERR_INVALID_HANDLE;
}

static WINAPI ULONG tt_HttpShutdownRequestQueue(HANDLE queue)
{
    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;
    std::vector<AsyncDone> done;
    pthread_mutex_lock(&g_mu);
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) {
        pthread_mutex_unlock(&g_mu);
        return ERR_INVALID_HANDLE;
    }
    q->shutdown = true;
    bool any = false;
    cancel_queue_ops_locked(q, nullptr, 0, done, any);
    pthread_mutex_unlock(&g_mu);
    flush_async_done(done);
    return NO_ERROR;
}

static WINAPI ULONG tt_HttpSetRequestQueueProperty(HANDLE queue, ULONG prop, void *info, ULONG len, ULONG r1, void *r2)
{
    if (r1 || r2 || !info || !len) return ERR_INVALID_PARAMETER;
    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;
    pthread_mutex_lock(&g_mu);
    if (!g_server_init_count) {
        pthread_mutex_unlock(&g_mu);
        return ERR_DLL_INIT_FAILED;
    }
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) {
        pthread_mutex_unlock(&g_mu);
        return ERR_INVALID_HANDLE;
    }
    ULONG r = NO_ERROR;
    switch (prop) {
    case PropQueueLength: {
        if (len < sizeof(ULONG)) { r = ERR_INVALID_PARAMETER; break; }
        ULONG qlen = 0;
        memcpy(&qlen, info, sizeof qlen);
        if (qlen == 0) { r = ERR_INVALID_PARAMETER; break; }
        q->max_queue_len = qlen;
        break;
    }
    case PropState: {
        if (len < sizeof(HTTP_STATE_INFO_)) { r = ERR_INVALID_PARAMETER; break; }
        HTTP_STATE_INFO_ si;
        memcpy(&si, info, sizeof si);
        if (si.State > 1) { r = ERR_INVALID_PARAMETER; break; }
        q->enabled = (si.Flags & 1) ? (si.State == 0) : true;
        break;
    }
    case Prop503Verbosity: {
        if (len < sizeof(ULONG)) { r = ERR_INVALID_PARAMETER; break; }
        ULONG v = 0;
        memcpy(&v, info, sizeof v);
        if (v > 2) { r = ERR_INVALID_PARAMETER; break; }
        q->verbosity_503 = v;
        break;
    }
    case PropTimeouts:
        if (len < sizeof(HTTP_TIMEOUT_LIMIT_INFO_)) r = ERR_INVALID_PARAMETER;
        break;
    case PropQos: {
        if (len < sizeof(HTTP_QOS_SETTING_INFO_)) { r = ERR_INVALID_PARAMETER; break; }
        HTTP_QOS_SETTING_INFO_ qi;
        memcpy(&qi, info, sizeof qi);
        if (qi.QosType > 2) r = ERR_INVALID_PARAMETER;
        break;
    }
    default:
        r = ERR_INVALID_PARAMETER;
        break;
    }
    pthread_mutex_unlock(&g_mu);
    return r;
}

static WINAPI ULONG tt_HttpCancelHttpRequest(HANDLE queue, uint64_t req_id, void *ov)
{
    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;
    if (req_id == HTTP_NULL_ID_) return ERR_CONNECTION_INVALID;

    std::vector<AsyncDone> done;
    pthread_mutex_lock(&g_mu);
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) {
        pthread_mutex_unlock(&g_mu);
        return ERR_INVALID_HANDLE;
    }
    HttpConn *conn = find_conn_by_req_locked(q, req_id);
    if (!conn) {
        pthread_mutex_unlock(&g_mu);
        return ERR_CONNECTION_INVALID;
    }
    if (conn->fd >= 0) shutdown(conn->fd, SHUT_RDWR);
    destroy_conn_locked(conn, done);
    pthread_mutex_unlock(&g_mu);
    flush_async_done(done);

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
    if (flags & ~(HTTP_RECV_REQ_COPY_BODY | HTTP_RECV_REQ_FLUSH_BODY)) return ERR_INVALID_PARAMETER;
    if ((flags & HTTP_RECV_REQ_COPY_BODY) && (flags & HTTP_RECV_REQ_FLUSH_BODY)) return ERR_INVALID_PARAMETER;

    pthread_mutex_lock(&g_mu);
    if (!g_server_init_count) {
        pthread_mutex_unlock(&g_mu);
        return ERR_DLL_INIT_FAILED;
    }
    pthread_mutex_unlock(&g_mu);

    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;
    if (!req_buf) return ERR_INVALID_PARAMETER;
    if (req_buf_len < sizeof(HTTP_REQUEST_V1_)) return ERR_INSUFFICIENT_BUFFER;

    if (ov) tt_overlapped_start(ov);

    pthread_mutex_lock(&g_mu);
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) {
        pthread_mutex_unlock(&g_mu);
        return ERR_INVALID_HANDLE;
    }
    if (q->shutdown) {
        pthread_mutex_unlock(&g_mu);
        return ERR_OPERATION_ABORTED;
    }

    if (req_id != HTTP_NULL_ID_) {
        HttpConn *conn = find_conn_by_req_locked(q, req_id);
        if (!conn || conn->req_state != ReqState::PendingRetry) {
            pthread_mutex_unlock(&g_mu);
            return ERR_CONNECTION_INVALID;
        }
        ULONG bytes = 0;
        ULONG err = pack_http_request_locked(conn, flags, req_buf, req_buf_len, bytes);
        pthread_mutex_unlock(&g_mu);
        if (bytes_returned) memcpy(bytes_returned, &bytes, sizeof bytes);
        if (ov) {
            if (err == NO_ERROR) {
                tt_overlapped_complete(qobj.get(), ov, 0, bytes, true);
            } else if (err == ERR_MORE_DATA) {
                auto *ovp = (OVERLAPPED_ *)ov;
                ovp->InternalHigh = bytes;
                __atomic_store_n(&ovp->Internal, (ULONG_PTR)ST_BUFFER_OVERFLOW, __ATOMIC_RELEASE);
            }
        }
        return err;
    }

    /* RequestId == HTTP_NULL_ID: check if a queued request is already waiting */
    if (!q->queued_conns.empty()) {
        HttpConn *conn = q->queued_conns.front();
        q->queued_conns.pop_front();
        ULONG bytes = 0;
        ULONG err = pack_http_request_locked(conn, flags, req_buf, req_buf_len, bytes);
        pthread_mutex_unlock(&g_mu);
        if (bytes_returned) memcpy(bytes_returned, &bytes, sizeof bytes);
        if (ov) {
            if (err == NO_ERROR) {
                tt_overlapped_complete(qobj.get(), ov, 0, bytes, true);
            } else if (err == ERR_MORE_DATA) {
                auto *ovp = (OVERLAPPED_ *)ov;
                ovp->InternalHigh = bytes;
                __atomic_store_n(&ovp->Internal, (ULONG_PTR)ST_BUFFER_OVERFLOW, __ATOMIC_RELEASE);
            }
        }
        return err;
    }

    /* Nothing ready yet: pend (async) or block (sync) */
    if (ov) {
        auto *ovp = (OVERLAPPED_ *)ov;
        ovp->InternalHigh = 0;
        __atomic_store_n(&ovp->Internal, (ULONG_PTR)ST_PENDING, __ATOMIC_RELEASE);
        auto *op = new PendingOp();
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
        pthread_mutex_unlock(&g_mu);
        return ERR_IO_PENDING;
    }

    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    PendingOp op;
    op.kind = OpKind::RecvReq;
    op.queue_obj = qobj.get();
    op.queue = q;
    op.req_id = HTTP_NULL_ID_;
    op.flags = flags;
    op.buf = req_buf;
    op.buf_len = req_buf_len;
    op.issuer = tt_issuer();
    op.ov = nullptr;
    op.sync_cv = &cv;
    q->recv_ops.push_back(&op);
    while (!op.sync_done)
        pthread_cond_wait(&cv, &g_mu);
    pthread_mutex_unlock(&g_mu);
    pthread_cond_destroy(&cv);
    if (bytes_returned && (op.sync_err == NO_ERROR || op.sync_err == ERR_MORE_DATA))
        memcpy(bytes_returned, &op.sync_bytes, sizeof op.sync_bytes);
    return op.sync_err;
}

static WINAPI ULONG tt_HttpReceiveRequestEntityBody(HANDLE queue, uint64_t req_id, ULONG flags,
                                                    void *buf, ULONG buf_len,
                                                    ULONG *bytes_returned, void *ov)
{
    if (flags & ~HTTP_RECV_BODY_FILL_BUFFER) return ERR_INVALID_PARAMETER;

    pthread_mutex_lock(&g_mu);
    if (!g_server_init_count) {
        pthread_mutex_unlock(&g_mu);
        return ERR_DLL_INIT_FAILED;
    }
    pthread_mutex_unlock(&g_mu);

    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;
    if (!buf || !buf_len) return ERR_INVALID_PARAMETER;
    if (req_id == HTTP_NULL_ID_) return ERR_CONNECTION_INVALID;

    if (ov) tt_overlapped_start(ov);

    pthread_mutex_lock(&g_mu);
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) {
        pthread_mutex_unlock(&g_mu);
        return ERR_INVALID_HANDLE;
    }
    if (q->shutdown) {
        pthread_mutex_unlock(&g_mu);
        return ERR_OPERATION_ABORTED;
    }

    HttpConn *conn = find_conn_by_req_locked(q, req_id);
    if (!conn || (conn->req_state != ReqState::Active && conn->req_state != ReqState::SendingMore)) {
        pthread_mutex_unlock(&g_mu);
        return ERR_CONNECTION_INVALID;
    }

    if (conn->body_error) {
        pthread_mutex_unlock(&g_mu);
        return ERR_NETNAME_DELETED;
    }

    bool fill = (flags & HTTP_RECV_BODY_FILL_BUFFER) != 0;
    if (!conn->decoded_body.empty() && (!fill || conn->decoded_body.size() >= buf_len || conn->body_eof)) {
        size_t take = std::min<size_t>(conn->decoded_body.size(), buf_len);
        memcpy(buf, conn->decoded_body.data(), take);
        conn->decoded_body.erase(0, take);
        wake_io_locked();
        pthread_mutex_unlock(&g_mu);
        ULONG got = (ULONG)take;
        if (bytes_returned) memcpy(bytes_returned, &got, sizeof got);
        if (ov) tt_overlapped_complete(qobj.get(), ov, 0, got, true);
        return NO_ERROR;
    }

    if (conn->body_eof) {
        pthread_mutex_unlock(&g_mu);
        if (bytes_returned) {
            ULONG z = 0;
            memcpy(bytes_returned, &z, sizeof z);
        }
        return ERR_HANDLE_EOF;
    }

    /* Wait for more body bytes from the client socket */
    if (ov) {
        auto *ovp = (OVERLAPPED_ *)ov;
        ovp->InternalHigh = 0;
        __atomic_store_n(&ovp->Internal, (ULONG_PTR)ST_PENDING, __ATOMIC_RELEASE);
        auto *op = new PendingOp();
        op->kind = OpKind::RecvBody;
        op->queue_obj = qobj.get();
        __atomic_add_fetch(&op->queue_obj->refs, 1, __ATOMIC_ACQ_REL);
        op->queue = q;
        op->req_id = req_id;
        op->flags = flags;
        op->buf = buf;
        op->buf_len = buf_len;
        op->issuer = tt_issuer();
        op->ov = ov;
        conn->body_ops.push_back(op);
        wake_io_locked();
        pthread_mutex_unlock(&g_mu);
        return ERR_IO_PENDING;
    }

    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    PendingOp op;
    op.kind = OpKind::RecvBody;
    op.queue_obj = qobj.get();
    op.queue = q;
    op.req_id = req_id;
    op.flags = flags;
    op.buf = buf;
    op.buf_len = buf_len;
    op.issuer = tt_issuer();
    op.ov = nullptr;
    op.sync_cv = &cv;
    conn->body_ops.push_back(&op);
    wake_io_locked();
    while (!op.sync_done)
        pthread_cond_wait(&cv, &g_mu);
    pthread_mutex_unlock(&g_mu);
    pthread_cond_destroy(&cv);
    if (bytes_returned && (op.sync_err == NO_ERROR || op.sync_err == ERR_HANDLE_EOF))
        memcpy(bytes_returned, &op.sync_bytes, sizeof op.sync_bytes);
    return op.sync_err;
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

    pthread_mutex_lock(&g_mu);
    if (!g_server_init_count) {
        pthread_mutex_unlock(&g_mu);
        return ERR_DLL_INIT_FAILED;
    }
    pthread_mutex_unlock(&g_mu);

    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;
    if (req_id == HTTP_NULL_ID_) return ERR_CONNECTION_INVALID;

    HTTP_RESPONSE_V1_ resp;
    memcpy(&resp, resp_raw, sizeof resp);
    if (resp.StatusCode == 0 || resp.StatusCode > 999) return ERR_INVALID_PARAMETER;
    if (resp.ReasonLength > 0 && !resp.pReason) return ERR_INVALID_PARAMETER;
    if (resp.Headers.UnknownHeaderCount > 0 && !resp.Headers.pUnknownHeaders) return ERR_INVALID_PARAMETER;

    /* Read all entity chunks (including FromFileHandle) BEFORE taking g_mu */
    std::string body;
    ULONG ge = gather_data_chunks(resp.EntityChunkCount, resp.pEntityChunks, body);
    if (ge != NO_ERROR) return ge;

    /* Build wire HTTP/1.1 response */
    char sline[32];
    snprintf(sline, sizeof sline, "HTTP/1.1 %u ", (unsigned)resp.StatusCode);
    std::string wire = sline;
    if (resp.ReasonLength > 0) wire.append(resp.pReason, resp.ReasonLength);
    wire.append("\r\n");

    bool has_cl = resp.Headers.KnownHeaders[HdrContentLength].RawValueLength > 0;
    bool has_te = resp.Headers.KnownHeaders[HdrTransferEncoding].RawValueLength > 0;
    bool has_conn_hdr = resp.Headers.KnownHeaders[HdrConnection].RawValueLength > 0;
    bool caller_close = false;
    bool more_data = (flags & HTTP_SEND_FLAG_MORE_DATA) != 0;
    bool disconnect = (flags & HTTP_SEND_FLAG_DISCONNECT) != 0;

    bool no_body_status = (resp.StatusCode >= 100 && resp.StatusCode < 200) ||
                          resp.StatusCode == 204 || resp.StatusCode == 304;
    bool close_for_framing = more_data && !has_cl && !has_te && !no_body_status;

    for (uint32_t i = 0; i < HdrResponseMaximum; i++) {
        const HTTP_KNOWN_HEADER_ &kh = resp.Headers.KnownHeaders[i];
        if (kh.RawValueLength > 0 && !kh.pRawValue) return ERR_INVALID_PARAMETER;
        if (i == HdrDate) {
            wire += format_http_date_header();
        } else if (kh.RawValueLength > 0) {
            if (i == HdrConnection) {
                std::string cv(kh.pRawValue, kh.RawValueLength);
                if (header_has_token_ci(cv, "close")) caller_close = true;
            }
            wire.append(RESP_HEADER_NAMES[i]);
            wire.append(": ");
            wire.append(kh.pRawValue, kh.RawValueLength);
            wire.append("\r\n");
        } else if (i == HdrContentLength && !more_data && !has_te && !no_body_status) {
            char clbuf[64];
            snprintf(clbuf, sizeof clbuf, "Content-Length: %zu\r\n", body.size());
            wire += clbuf;
        }
    }

    if ((disconnect || close_for_framing) && !has_conn_hdr) {
        wire.append("Connection: close\r\n");
    }

    const BYTE *up = (const BYTE *)resp.Headers.pUnknownHeaders;
    for (USHORT i = 0; i < resp.Headers.UnknownHeaderCount; i++) {
        HTTP_UNKNOWN_HEADER_ uh;
        memcpy(&uh, up + (size_t)i * sizeof uh, sizeof uh);
        if ((uh.NameLength > 0 && !uh.pName) || (uh.RawValueLength > 0 && !uh.pRawValue))
            return ERR_INVALID_PARAMETER;
        wire.append(uh.pName, uh.NameLength);
        wire.append(": ");
        wire.append(uh.pRawValue, uh.RawValueLength);
        wire.append("\r\n");
    }

    wire.append("\r\n");
    wire.append(body);

    if (wire.size() > UINT32_MAX) return ERR_NOT_ENOUGH_MEMORY;
    ULONG total_wire = (ULONG)wire.size();

    if (ov) tt_overlapped_start(ov);

    std::vector<AsyncDone> done;
    pthread_mutex_lock(&g_mu);
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) {
        pthread_mutex_unlock(&g_mu);
        return ERR_INVALID_HANDLE;
    }
    HttpConn *conn = find_conn_by_req_locked(q, req_id);
    if (!conn || conn->req_state != ReqState::Active) {
        pthread_mutex_unlock(&g_mu);
        return ERR_CONNECTION_INVALID;
    }

    if (disconnect || caller_close || close_for_framing)
        conn->close_after_response = true;
    conn->disconnect_after_tx = disconnect || conn->close_after_response;
    conn->req_state = more_data ? ReqState::SendingMore : ReqState::Finishing;
    conn->tx_buf.append(wire);
    conn->tx_queued += wire.size();
    uint64_t end_seq = conn->tx_queued;
    bool tx_failed = flush_tx_locked(conn, done);

    if (tx_failed) {
        pthread_mutex_unlock(&g_mu);
        flush_async_done(done);
        return ERR_NETNAME_DELETED;
    }

    bool still_alive = std::find(g_conns.begin(), g_conns.end(), conn) != g_conns.end();
    if (!still_alive || conn->tx_flushed >= end_seq) {
        pthread_mutex_unlock(&g_mu);
        flush_async_done(done);
        if (bytes_sent) memcpy(bytes_sent, &total_wire, sizeof total_wire);
        if (ov) tt_overlapped_complete(qobj.get(), ov, 0, total_wire, true);
        return NO_ERROR;
    }

    /* Remaining bytes queued for POLLOUT on I/O thread */
    if (ov) {
        auto *ovp = (OVERLAPPED_ *)ov;
        ovp->InternalHigh = 0;
        __atomic_store_n(&ovp->Internal, (ULONG_PTR)ST_PENDING, __ATOMIC_RELEASE);
        auto *op = new PendingOp();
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
        pthread_mutex_unlock(&g_mu);
        flush_async_done(done);
        return ERR_IO_PENDING;
    }

    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    PendingOp op;
    op.kind = OpKind::SendTx;
    op.queue_obj = qobj.get();
    op.queue = q;
    op.req_id = req_id;
    op.tx_target_bytes = total_wire;
    op.tx_end_seq = end_seq;
    op.issuer = tt_issuer();
    op.ov = nullptr;
    op.sync_cv = &cv;
    conn->tx_ops.push_back(&op);
    wake_io_locked();
    while (!op.sync_done)
        pthread_cond_wait(&cv, &g_mu);
    pthread_mutex_unlock(&g_mu);
    pthread_cond_destroy(&cv);
    flush_async_done(done);
    if (bytes_sent && op.sync_err == NO_ERROR)
        memcpy(bytes_sent, &op.sync_bytes, sizeof op.sync_bytes);
    return op.sync_err;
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

    pthread_mutex_lock(&g_mu);
    if (!g_server_init_count) {
        pthread_mutex_unlock(&g_mu);
        return ERR_DLL_INIT_FAILED;
    }
    pthread_mutex_unlock(&g_mu);

    tt::Ref qobj = get_queue_obj(queue);
    if (!qobj) return ERR_INVALID_HANDLE;
    if (req_id == HTTP_NULL_ID_) return ERR_CONNECTION_INVALID;

    std::string body;
    ULONG ge = gather_data_chunks(chunk_count, chunks_raw, body);
    if (ge != NO_ERROR) return ge;

    if (body.size() > UINT32_MAX) return ERR_NOT_ENOUGH_MEMORY;
    ULONG total_body = (ULONG)body.size();
    bool more_data = (flags & HTTP_SEND_FLAG_MORE_DATA) != 0;
    bool disconnect = (flags & HTTP_SEND_FLAG_DISCONNECT) != 0;

    if (ov) tt_overlapped_start(ov);

    std::vector<AsyncDone> done;
    pthread_mutex_lock(&g_mu);
    HttpQueue *q = queue_of(qobj.get());
    if (!q || q->closed) {
        pthread_mutex_unlock(&g_mu);
        return ERR_INVALID_HANDLE;
    }
    HttpConn *conn = find_conn_by_req_locked(q, req_id);
    if (!conn || conn->req_state != ReqState::SendingMore) {
        pthread_mutex_unlock(&g_mu);
        return conn ? ERR_INVALID_PARAMETER : ERR_CONNECTION_INVALID;
    }

    if (disconnect) conn->disconnect_after_tx = true;
    if (!more_data) conn->req_state = ReqState::Finishing;
    conn->tx_buf.append(body);
    conn->tx_queued += body.size();
    uint64_t end_seq = conn->tx_queued;
    bool tx_failed = flush_tx_locked(conn, done);

    if (tx_failed) {
        pthread_mutex_unlock(&g_mu);
        flush_async_done(done);
        return ERR_NETNAME_DELETED;
    }

    bool still_alive = std::find(g_conns.begin(), g_conns.end(), conn) != g_conns.end();
    if (!still_alive || conn->tx_flushed >= end_seq) {
        pthread_mutex_unlock(&g_mu);
        flush_async_done(done);
        if (bytes_sent) memcpy(bytes_sent, &total_body, sizeof total_body);
        if (ov) tt_overlapped_complete(qobj.get(), ov, 0, total_body, true);
        return NO_ERROR;
    }

    if (ov) {
        auto *ovp = (OVERLAPPED_ *)ov;
        ovp->InternalHigh = 0;
        __atomic_store_n(&ovp->Internal, (ULONG_PTR)ST_PENDING, __ATOMIC_RELEASE);
        auto *op = new PendingOp();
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
        pthread_mutex_unlock(&g_mu);
        flush_async_done(done);
        return ERR_IO_PENDING;
    }

    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    PendingOp op;
    op.kind = OpKind::SendTx;
    op.queue_obj = qobj.get();
    op.queue = q;
    op.req_id = req_id;
    op.tx_target_bytes = total_body;
    op.tx_end_seq = end_seq;
    op.issuer = tt_issuer();
    op.ov = nullptr;
    op.sync_cv = &cv;
    conn->tx_ops.push_back(&op);
    wake_io_locked();
    while (!op.sync_done)
        pthread_cond_wait(&cv, &g_mu);
    pthread_mutex_unlock(&g_mu);
    pthread_cond_destroy(&cv);
    flush_async_done(done);
    if (bytes_sent && op.sync_err == NO_ERROR)
        memcpy(bytes_sent, &op.sync_bytes, sizeof op.sync_bytes);
    return op.sync_err;
}

TT_EXPORTS("httpapi", httpapi,
    TT_X(HttpInitialize),
    TT_X(HttpTerminate),
    TT_X(HttpSetServiceConfiguration),
    TT_X(HttpDeleteServiceConfiguration),
    TT_X(HttpQueryServiceConfiguration),
    TT_X(HttpCreateHttpHandle),
    TT_X(HttpAddUrl),
    TT_X(HttpRemoveUrl),
    TT_X(HttpCreateServerSession),
    TT_X(HttpCloseServerSession),
    TT_X(HttpSetServerSessionProperty),
    TT_X(HttpCreateUrlGroup),
    TT_X(HttpCloseUrlGroup),
    TT_X(HttpAddUrlToUrlGroup),
    TT_X(HttpRemoveUrlFromUrlGroup),
    TT_X(HttpSetUrlGroupProperty),
    TT_X(HttpCreateRequestQueue),
    TT_X(HttpCloseRequestQueue),
    TT_X(HttpSetRequestQueueProperty),
    TT_X(HttpShutdownRequestQueue),
    TT_X(HttpCancelHttpRequest),
    TT_X(HttpReceiveHttpRequest),
    TT_X(HttpReceiveRequestEntityBody),
    TT_X(HttpSendHttpResponse),
    TT_X(HttpSendResponseEntityBody))
