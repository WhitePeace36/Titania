/*
 * DHCP Client Service (dhcpcsvc.dll) & DHCPv6 Client Service (dhcpcsvc6.dll)
 *
 * Implements DHCPv4 client parameter/lease/option/notification APIs, MADCAP multicast address
 * allocation APIs (Mcast*), and DHCPv6 client parameter/prefix/lease/user-class APIs backed by
 * Titania's shared Linux network layer (src/iphlpapi_shared.h), /etc/resolv.conf, /proc/net/route,
 * and Linux getrandom(2).
 */
#include "titania.h"
#include "fingerprint.h"
#include "iphlpapi_shared.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/random.h"
#include "util/str_conv.h"
#include "util/svc_main.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <map>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

/* ---- Win32 error codes ---- */
enum : DWORD {
    DHCP_ERR_SUCCESS             = 0,
    DHCP_ERR_FILE_NOT_FOUND      = 2,
    DHCP_ERR_NOT_ENOUGH_MEMORY   = 8,
    DHCP_ERR_OUTOFMEMORY         = 14,
    DHCP_ERR_NOT_SUPPORTED       = 50,
    DHCP_ERR_INVALID_PARAMETER   = 87,
    DHCP_ERR_INSUFFICIENT_BUFFER = 122,
    DHCP_ERR_ALREADY_EXISTS      = 183,
    DHCP_ERR_MORE_DATA           = 234,
    DHCP_ERR_NOT_FOUND           = 1168,
};

/* ---- DHCPv4 option IDs (RFC 2132 / dhcpcsdk.h) ---- */
enum : ULONG {
    OPT_SUBNET_MASK          = 1,
    OPT_TIME_OFFSET          = 2,
    OPT_ROUTER_ADDRESS       = 3,
    OPT_DOMAIN_NAME_SERVERS  = 6,
    OPT_HOST_NAME            = 12,
    OPT_DOMAIN_NAME          = 15,
    OPT_DEFAULT_TTL          = 23,
    OPT_MTU                  = 26,
    OPT_BROADCAST_ADDRESS    = 28,
    OPT_STATIC_ROUTES        = 33,
    OPT_VENDOR_SPEC_INFO     = 43,
    OPT_REQUESTED_ADDRESS    = 50,
    OPT_LEASE_TIME           = 51,
    OPT_SERVER_IDENTIFIER    = 54,
    OPT_RENEWAL_TIME         = 58,
    OPT_REBIND_TIME          = 59,
    OPT_CLIENT_ID            = 61,
    OPT_DOMAIN_SEARCH        = 119,
};

/* ---- DHCPv4 request/register flags ---- */
enum : DWORD {
    DHCPCAPI_REQ_PERSISTENT     = 0x01,
    DHCPCAPI_REQ_SYNCHRONOUS    = 0x02,
    DHCPCAPI_REQ_ASYNCHRONOUS   = 0x04,
    DHCPCAPI_REQ_CANCEL         = 0x08,
    DHCPCAPI_REQ_MASK           = 0x0F,
    DHCPCAPI_REG_HANDLE_EVENT   = 0x01,
    DHCPCAPI_DEREG_HANDLE_EVENT = 0x01,
};

/* ---- DHCPv6 option IDs (RFC 3315 / dhcpv6csdk.h) ---- */
enum : ULONG {
    DHCPV6_OPT_CLIENTID      = 1,
    DHCPV6_OPT_SERVERID      = 2,
    DHCPV6_OPT_UNICAST       = 12,
    DHCPV6_OPT_USER_CLASS    = 15,
    DHCPV6_OPT_DNS_SERVERS   = 23,
    DHCPV6_OPT_DOMAIN_LIST   = 24,
};

enum : DWORD {
    DHCPV6_STATUS_NO_ERROR      = 0,
    DHCPV6_STATUS_UNSPEC_FAIL   = 1,
    DHCPV6_STATUS_NO_BINDING    = 3,
    DHCPV6_STATUS_NOPREFIX_AVAIL = 6,
};

/* ---- Windows ABI structs (verified against x86_64 & i686 mingw-w64) ---- */

struct DHCPCAPI_PARAMS_ {
    ULONG Flags;
    ULONG OptionId;
    BOOL IsVendor;
    BYTE *Data;
    DWORD nBytesData;
};
static_assert(sizeof(DHCPCAPI_PARAMS_) == (TT_64 ? 32 : 20), "DHCPCAPI_PARAMS layout");

struct DHCPCAPI_PARAMS_ARRAY_ {
    ULONG nParams;
    DHCPCAPI_PARAMS_ *Params;
};
static_assert(sizeof(DHCPCAPI_PARAMS_ARRAY_) == (TT_64 ? 16 : 8), "DHCPCAPI_PARAMS_ARRAY layout");

struct DHCPCAPI_CLASSID_ {
    ULONG Flags;
    BYTE *Data;
    ULONG nBytesData;
};
static_assert(sizeof(DHCPCAPI_CLASSID_) == (TT_64 ? 24 : 12), "DHCPCAPI_CLASSID layout");

/* RAS / DHCP lease allocator structs */
struct DHCP_CLIENT_UID_ {
    BYTE *ClientUID;
    DWORD ClientUIDLength;
};
static_assert(sizeof(DHCP_CLIENT_UID_) == (TT_64 ? 16 : 8), "DHCP_CLIENT_UID layout");

struct DHCP_OPTION_LIST_ {
    DWORD NumOptions;
    BYTE *OptionIDArray;
};

struct DHCP_OPTION_INFO_ {
    BYTE *OptionBuffer;
    DWORD OptionBufferSize;
};

struct DHCP_LEASE_INFO_ {
    DHCP_CLIENT_UID_ ClientUID;
    DWORD IpAddress;
    DWORD SubnetMask;
    DWORD DhcpServerAddress;
    DWORD Lease;
    DWORD LeaseObtained;
    DWORD T1Time;
    DWORD T2Time;
    DWORD LeaseExpires;
};

/* MADCAP structs (exact madcapcl.h ABI) */
constexpr DWORD MCAST_CLIENT_ID_LEN_ = 17;
constexpr DWORD MCAST_API_VERSION_1_ = 1;

union IPNG_ADDRESS_ {
    DWORD IpAddrV4;
    BYTE IpAddrV6[16];
};
static_assert(sizeof(IPNG_ADDRESS_) == 16, "IPNG_ADDRESS layout");

struct MCAST_CLIENT_UID_ {
    BYTE *ClientUID;
    DWORD ClientUIDLength;
};
static_assert(sizeof(MCAST_CLIENT_UID_) == (TT_64 ? 16 : 8), "MCAST_CLIENT_UID layout");

struct MCAST_SCOPE_CTX_ {
    IPNG_ADDRESS_ ScopeID;
    IPNG_ADDRESS_ Interface;
    IPNG_ADDRESS_ ServerID;
};
static_assert(sizeof(MCAST_SCOPE_CTX_) == 48, "MCAST_SCOPE_CTX layout");

struct MCAST_SCOPE_ENTRY_ {
    MCAST_SCOPE_CTX_ ScopeCtx;
    IPNG_ADDRESS_ LastAddr;
    DWORD TTL;
    UNICODE_STRING ScopeDesc;
};
static_assert(sizeof(MCAST_SCOPE_ENTRY_) == (TT_64 ? 88 : 76) &&
              offsetof(MCAST_SCOPE_ENTRY_, ScopeDesc) == (TT_64 ? 72 : 68),
              "MCAST_SCOPE_ENTRY layout");

struct MCAST_LEASE_REQUEST_ {
    LONG LeaseStartTime;
    LONG MaxLeaseStartTime;
    DWORD LeaseDuration;
    DWORD MinLeaseDuration;
    IPNG_ADDRESS_ ServerAddress;
    WORD MinAddrCount;
    WORD AddrCount;
    BYTE *pAddrBuf;
};
static_assert(sizeof(MCAST_LEASE_REQUEST_) == (TT_64 ? 48 : 40) &&
              offsetof(MCAST_LEASE_REQUEST_, pAddrBuf) == (TT_64 ? 40 : 36),
              "MCAST_LEASE_REQUEST layout");

struct MCAST_LEASE_RESPONSE_ {
    LONG LeaseStartTime;
    LONG LeaseEndTime;
    IPNG_ADDRESS_ ServerAddress;
    WORD AddrCount;
    BYTE *pAddrBuf;
};
static_assert(sizeof(MCAST_LEASE_RESPONSE_) == (TT_64 ? 40 : 32) &&
              offsetof(MCAST_LEASE_RESPONSE_, pAddrBuf) == (TT_64 ? 32 : 28),
              "MCAST_LEASE_RESPONSE layout");

/* DHCPv6 structs (exact dhcpv6csdk.h ABI — note 8-byte aligned 64-bit time_t on Win32 & Win64) */
using DHCPV6CAPI_CLASSID_ = DHCPCAPI_CLASSID_;
using DHCPV6CAPI_PARAMS_ = DHCPCAPI_PARAMS_;
using DHCPV6CAPI_PARAMS_ARRAY_ = DHCPCAPI_PARAMS_ARRAY_;

struct DHCPV6Prefix_ {
    BYTE prefix[16];
    DWORD prefixLength;
    DWORD preferredLifeTime;
    DWORD validLifeTime;
    DWORD status;
};
static_assert(sizeof(DHCPV6Prefix_) == 32, "DHCPV6Prefix layout");

struct alignas(8) DHCPV6PrefixLeaseInformation_ {
    DWORD nPrefixes;
    DHCPV6Prefix_ *prefixArray;
    DWORD iaid;
    alignas(8) int64_t T1;
    int64_t T2;
    int64_t MaxLeaseExpirationTime;
    int64_t LastRenewalTime;
    DWORD status;
    BYTE *ServerId;
    DWORD ServerIdLen;
};
static_assert(sizeof(DHCPV6PrefixLeaseInformation_) == (TT_64 ? 80 : 64) &&
              offsetof(DHCPV6PrefixLeaseInformation_, T1) == (TT_64 ? 24 : 16) &&
              offsetof(DHCPV6PrefixLeaseInformation_, status) == (TT_64 ? 56 : 48) &&
              offsetof(DHCPV6PrefixLeaseInformation_, ServerId) == (TT_64 ? 64 : 52) &&
              offsetof(DHCPV6PrefixLeaseInformation_, ServerIdLen) == (TT_64 ? 72 : 56),
              "DHCPV6PrefixLeaseInformation layout");

struct alignas(8) DHCPV6_LEASE_INFO_ {
    WCHAR *AdapterName;
    DWORD Iaid;
    BYTE IpAddress[16];
    DWORD PrefixLength;
    alignas(8) int64_t LeaseObtained;
    int64_t T1;
    int64_t T2;
    int64_t LeaseExpires;
    BYTE *ServerId;
    DWORD ServerIdLen;
};
static_assert(offsetof(DHCPV6_LEASE_INFO_, LeaseObtained) % 8 == 0 &&
              sizeof(DHCPV6_LEASE_INFO_) % 8 == 0,
              "DHCPV6_LEASE_INFO 8-byte alignment");

struct DHCPV6_TRACE_ARRAY_ {
    DWORD Count;
    void *Traces;
};

/* ---- kernel32 helpers ---- */
HANDLE get_process_heap()
{
    static void *slot;
    auto fn = (HANDLE (WINAPI *)(void))tt_cached_builtin(&slot, "kernel32", "GetProcessHeap");
    return fn ? fn() : nullptr;
}
void *k32_heap_alloc(SIZE_T n)
{
    static void *slot;
    auto fn = (void *(WINAPI *)(HANDLE, DWORD, SIZE_T))tt_cached_builtin(&slot, "kernel32", "HeapAlloc");
    HANDLE h = get_process_heap();
    return (fn && h) ? fn(h, 8 /* HEAP_ZERO_MEMORY */, n ? n : 1) : nullptr;
}
void k32_heap_free(void *p)
{
    if (!p) return;
    static void *slot;
    auto fn = (BOOL (WINAPI *)(HANDLE, DWORD, void *))tt_cached_builtin(&slot, "kernel32", "HeapFree");
    HANDLE h = get_process_heap();
    if (fn && h) fn(h, 0, p);
}
HANDLE k32_create_event(BOOL manual, BOOL init)
{
    static void *slot;
    auto fn = (HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *))tt_cached_builtin(&slot, "kernel32", "CreateEventW");
    return fn ? fn(nullptr, manual, init, nullptr) : nullptr;
}
BOOL k32_set_event(HANDLE h)
{
    static void *slot;
    auto fn = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&slot, "kernel32", "SetEvent");
    return (fn && h) ? fn(h) : FALSE;
}

/* ---- Tracked heap allocation safety ---- */
pthread_mutex_t g_alloc_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<void *> g_dhcp_allocs;
std::unordered_map<void *, std::vector<void *>> g_v6_lease_allocs;
std::unordered_map<void *, std::vector<void *>> g_v6_lease_arr_allocs;

void *dhcp_tracked_alloc(SIZE_T bytes)
{
    void *p = k32_heap_alloc(bytes);
    if (!p) return nullptr;
    {
        tt::SysvScopedLock l(g_alloc_lock);
        if (!g_dhcp_allocs.count(p) && !tt::try_hash_insert_probe(g_dhcp_allocs)) {
            l.unlock();
            k32_heap_free(p);
            return nullptr;
        }
        g_dhcp_allocs.insert(p);
    }
    return p;
}

bool dhcp_tracked_free(void *p)
{
    if (!p) return false;
    bool owned = false;
    {
        tt::SysvScopedLock l(g_alloc_lock);
        auto it = g_dhcp_allocs.find(p);
        if (it != g_dhcp_allocs.end()) {
            g_dhcp_allocs.erase(it);
            owned = true;
        }
    }
    if (owned) k32_heap_free(p);
    return owned;
}

/* ---- Safe guest string reading ---- */
[[gnu::noinline]] bool safe_read_wstr(const WCHAR *ws, std::string &out)
{
    out.clear();
    if (!ws) return false;
    size_t len = 0;
    if (!tt_peek_len(ws, &len)) return false;
    if (len == 0) return true;
    size_t bytes = 0;
    if (!tt::checked_mul(len, sizeof(WCHAR), &bytes)) return false;
    std::u16string tmp;
    if (!tt::try_str_reset_resize(tmp, len)) return false;
    if (!tt_peek_copy(&tmp[0], ws, bytes)) return false;
    if (!tt_u16_to_utf8(tmp, out)) { out.clear(); return false; }
    return true;
}

std::string ascii_lower(std::string s)
{
    for (char &c : s) c = (char)tolower((unsigned char)c);
    return s;
}

/* Strip optional \Device\Tcpip_ prefix and normalize braces for adapter GUID lookup */
std::string normalize_adapter_key(const std::string &raw)
{
    std::string s = ascii_lower(raw);
    const char *pfx = "\\device\\tcpip_";
    size_t plen = strlen(pfx);
    if (s.size() > plen && !s.compare(0, plen, pfx)) s.erase(0, plen);
    if (s.size() >= 2 && s.front() == '{' && s.back() == '}')
        s = s.substr(1, s.size() - 2);
    return s;
}

const tt_net::ifc *find_adapter_by_name(const std::vector<tt_net::ifc> &list, const std::string &name_utf8)
{
    if (name_utf8.empty()) return nullptr;
    std::string key = normalize_adapter_key(name_utf8);
    std::string raw_low = ascii_lower(name_utf8);
    for (const tt_net::ifc &i : list) {
        if (ascii_lower(i.name) == raw_low) return &i;
        if (!i.alias.empty() && ascii_lower(i.alias) == raw_low) return &i;
        std::string g = normalize_adapter_key(tt_net::guid_str(tt_net::guid_of(i.name)));
        if (g == key) return &i;
    }
    return nullptr;
}

const tt_net::ifc *find_adapter_by_ipv4(const std::vector<tt_net::ifc> &list, DWORD ip_net_order)
{
    if (ip_net_order == 0) {
        for (const tt_net::ifc &i : list)
            if (i.iftype != 24 && !i.v4.empty()) return &i;
        for (const tt_net::ifc &i : list)
            if (!i.v4.empty()) return &i;
        return list.empty() ? nullptr : &list[0];
    }
    for (const tt_net::ifc &i : list) {
        for (const tt_net::uaddr &u : i.v4) {
            if (u.a.ss_family == AF_INET &&
                ((const sockaddr_in *)&u.a)->sin_addr.s_addr == ip_net_order)
                return &i;
        }
    }
    return nullptr;
}

/* ---- EINTR-safe file reading & /etc/resolv.conf parsing ---- */
std::string read_small_file(const char *path, size_t max_bytes = 65536)
{
    int fd;
    do { fd = open(path, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return {};
    std::string out;
    char buf[2048];
    while (out.size() < max_bytes) {
        size_t want = std::min(sizeof buf, max_bytes - out.size());
        ssize_t n;
        do { n = read(fd, buf, want); } while (n < 0 && errno == EINTR);
        if (n <= 0) break;
        out.append(buf, (size_t)n);
    }
    close(fd);
    return out;
}

struct resolv_info {
    std::vector<uint32_t> dns4;                /* network byte order */
    std::vector<std::array<uint8_t, 16>> dns6; /* 16-byte IPv6 addresses */
    std::string domain;
    std::vector<std::string> search;
};

resolv_info parse_resolv_conf()
{
    resolv_info info;
    std::string text = read_small_file("/etc/resolv.conf");
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string::npos) nl = text.size();
        std::string line = text.substr(pos, nl - pos);
        pos = nl + 1;
        size_t hash = line.find_first_of("#;");
        if (hash != std::string::npos) line.resize(hash);
        /* tokenize whitespace */
        std::vector<std::string> toks;
        size_t i = 0;
        while (i < line.size()) {
            while (i < line.size() && isspace((unsigned char)line[i])) i++;
            size_t start = i;
            while (i < line.size() && !isspace((unsigned char)line[i])) i++;
            if (i > start) toks.push_back(line.substr(start, i - start));
        }
        if (toks.size() < 2) continue;
        if (toks[0] == "nameserver") {
            std::string addr = toks[1];
            size_t pct = addr.find('%');
            if (pct != std::string::npos) addr.resize(pct);
            in_addr a4;
            in6_addr a6;
            if (inet_pton(AF_INET, addr.c_str(), &a4) == 1) {
                info.dns4.push_back(a4.s_addr);
            } else if (inet_pton(AF_INET6, addr.c_str(), &a6) == 1) {
                std::array<uint8_t, 16> b;
                memcpy(b.data(), a6.s6_addr, 16);
                info.dns6.push_back(b);
            }
        } else if (toks[0] == "domain") {
            if (info.domain.empty()) info.domain = toks[1];
        } else if (toks[0] == "search") {
            for (size_t k = 1; k < toks.size(); k++) {
                info.search.push_back(toks[k]);
                if (info.domain.empty()) info.domain = toks[k];
            }
        }
    }
    if (info.search.empty() && !info.domain.empty())
        info.search.push_back(info.domain);
    return info;
}

void encode_dns_wire_domain(const std::string &dom, std::vector<BYTE> &out)
{
    size_t i = 0;
    while (i < dom.size()) {
        while (i < dom.size() && dom[i] == '.') i++;
        if (i >= dom.size()) break;
        size_t dot = dom.find('.', i);
        if (dot == std::string::npos) dot = dom.size();
        size_t lbl = dot - i;
        if (lbl == 0 || lbl > 63) break;
        out.push_back((BYTE)lbl);
        for (size_t k = 0; k < lbl; k++) out.push_back((BYTE)dom[i + k]);
        i = dot + 1;
    }
    out.push_back(0);
}

std::string host_name_str()
{
    std::string h = tt_fp::dns_host_name();
    return h.empty() ? std::string("localhost") : h;
}

bool fill_random_bytes(BYTE *dst, size_t n)
{
    return tt_getrandom_full(dst, n);
}

void push_be32(std::vector<BYTE> &v, uint32_t x)
{
    v.push_back((BYTE)((x >> 24) & 0xFF));
    v.push_back((BYTE)((x >> 16) & 0xFF));
    v.push_back((BYTE)((x >> 8) & 0xFF));
    v.push_back((BYTE)(x & 0xFF));
}

void push_be16(std::vector<BYTE> &v, uint16_t x)
{
    v.push_back((BYTE)((x >> 8) & 0xFF));
    v.push_back((BYTE)(x & 0xFF));
}

uint32_t prefix_to_mask_net(int prefix)
{
    if (prefix <= 0) return 0;
    if (prefix >= 32) return 0xFFFFFFFFu;
    return htonl(~((1u << (32 - prefix)) - 1u));
}

/* ---- Global DHCPv4 / MADCAP / DHCPv6 runtime state ---- */
pthread_mutex_t g_state_lock = PTHREAD_MUTEX_INITIALIZER;
int g_dhcp4_init_ref = 0;
int g_mcast_init_ref = 0;
int g_dhcp6_init_ref = 0;
bool g_v6_tracing_enabled = false;

struct persistent_req {
    std::string adapter_key;
    std::string req_id;
    std::vector<ULONG> option_ids;
};
std::vector<persistent_req> g_persistent_reqs;

struct param_reg {
    HANDLE event;
    tt::Ref ev_obj;
    std::string adapter_key; /* empty = any adapter */
    std::vector<ULONG> option_ids;
};
std::vector<param_reg> g_param_regs;

struct conn_state_reg {
    HANDLE handle;
    std::string adapter_key;
    void *callback;
};
std::vector<conn_state_reg> g_conn_regs;
uintptr_t g_next_conn_handle = 0x5101;

struct adapter_dhcp4_state {
    int64_t last_refresh = 0;
    std::vector<BYTE> msft_vendor_opts;
    bool dhcp_enabled = true;
    bool released = false;
};
std::unordered_map<std::string, adapter_dhcp4_state> g_adapter4_state;

struct active_ip4_lease {
    uint64_t id = 0;
    std::vector<BYTE> uid;
    DWORD adapter_ip;
    DWORD ip_addr;
    DWORD mask;
    DWORD server_ip;
    DWORD lease_secs;
    DWORD obtained;
    DWORD t1;
    DWORD t2;
    DWORD expires;
};
std::vector<active_ip4_lease> g_ip4_leases;
uint64_t g_ip4_lease_seq = 0;

struct active_mcast_lease {
    uint64_t id = 0;
    USHORT family;
    std::vector<BYTE> uid;
    BYTE first_addr[16];
    WORD count;
    LONG start_time;
    LONG end_time;
    IPNG_ADDRESS_ server_addr;
};
std::vector<active_mcast_lease> g_mcast_leases;
uint64_t g_mcast_lease_seq = 0;
uint32_t g_mcast_next_v4_host = 1; /* 239.255.0.1 .. 239.255.255.254 */
uint32_t g_mcast_next_v6_host = 1; /* ff05::1:1 .. */

struct active_v6_prefix_lease {
    std::string adapter_key;
    DWORD iaid;
    std::vector<DHCPV6Prefix_> prefixes;
    int64_t t1;
    int64_t t2;
    int64_t max_exp;
    int64_t last_renew;
};
std::vector<active_v6_prefix_lease> g_v6_prefix_leases;
std::unordered_map<std::string, bool> g_v6_enabled;
std::unordered_map<std::string, std::vector<BYTE>> g_v6_user_classes;

/* Signal param-change events matching adapter_key OUTSIDE g_state_lock */
void signal_param_events(const std::string &adapter_key)
{
    std::vector<HANDLE> to_signal;
    {
        tt::SysvScopedLock l(g_state_lock);
        for (const param_reg &r : g_param_regs) {
            if (adapter_key.empty() || r.adapter_key.empty() || r.adapter_key == adapter_key) {
                if (tt::try_vec_grow(to_signal, to_signal.size() + 1u))
                    to_signal.push_back(r.event);
            }
        }
    }
    for (HANDLE h : to_signal) k32_set_event(h);
}

/* Resolve a single DHCPv4 option for interface `i` (returns false on OOM) */
bool resolve_dhcp4_option(const tt_net::ifc &i, const resolv_info &res,
                          ULONG opt_id, bool is_vendor, std::vector<BYTE> &out)
{
    out.clear();
    if (is_vendor) {
        std::string akey = ascii_lower(i.name);
        tt::SysvScopedLock l(g_state_lock);
        auto it = g_adapter4_state.find(akey);
        if (it != g_adapter4_state.end() && !it->second.msft_vendor_opts.empty()) {
            const auto &src = it->second.msft_vendor_opts;
            if (!tt::try_vec_grow(out, src.size())) return false;
            out.assign(src.begin(), src.end());
        }
        return true;
    }

    uint32_t ip_net = 0, mask_net = 0;
    if (!i.v4.empty() && i.v4[0].a.ss_family == AF_INET) {
        ip_net = ((const sockaddr_in *)&i.v4[0].a)->sin_addr.s_addr;
        mask_net = prefix_to_mask_net(i.v4[0].prefix);
    }

    switch (opt_id) {
    case OPT_SUBNET_MASK:
        if (mask_net) {
            out.resize(4);
            memcpy(out.data(), &mask_net, 4);
        }
        break;
    case OPT_TIME_OFFSET: {
        time_t now = time(nullptr);
        struct tm lt = {};
        localtime_r(&now, &lt);
        push_be32(out, (uint32_t)(int32_t)lt.tm_gmtoff);
        break;
    }
    case OPT_ROUTER_ADDRESS:
        for (const sockaddr_storage &gw : i.gw4) {
            if (gw.ss_family == AF_INET) {
                const uint8_t *p = (const uint8_t *)&((const sockaddr_in *)&gw)->sin_addr;
                out.insert(out.end(), p, p + 4);
            }
        }
        break;
    case OPT_DOMAIN_NAME_SERVERS:
        for (uint32_t d : res.dns4) {
            const uint8_t *p = (const uint8_t *)&d;
            out.insert(out.end(), p, p + 4);
        }
        break;
    case OPT_HOST_NAME: {
        std::string h = host_name_str();
        out.assign(h.begin(), h.end());
        break;
    }
    case OPT_DOMAIN_NAME:
        if (!res.domain.empty())
            out.assign(res.domain.begin(), res.domain.end());
        break;
    case OPT_DEFAULT_TTL: {
        unsigned ttl = tt_net::proc_sys_uint("/proc/sys/net/ipv4/ip_default_ttl", "", 64);
        if (ttl == 0 || ttl > 255) ttl = 64;
        out.push_back((BYTE)ttl);
        break;
    }
    case OPT_MTU:
        if (i.mtu > 0) push_be16(out, (uint16_t)std::min<int>(i.mtu, 65535));
        break;
    case OPT_BROADCAST_ADDRESS:
        if (ip_net && mask_net) {
            uint32_t bcast = (ip_net & mask_net) | (~mask_net);
            out.resize(4);
            memcpy(out.data(), &bcast, 4);
        }
        break;
    case OPT_STATIC_ROUTES: {
        std::vector<tt_net::route_row> rts = tt_net::list_routes(AF_INET);
        for (const tt_net::route_row &rr : rts) {
            if (rr.oif != i.index || !rr.has_gw || rr.dst_len == 0) continue;
            out.insert(out.end(), rr.dst, rr.dst + 4);
            out.insert(out.end(), rr.gw, rr.gw + 4);
        }
        break;
    }
    case OPT_VENDOR_SPEC_INFO: {
        std::string akey = ascii_lower(i.name);
        tt::SysvScopedLock l(g_state_lock);
        auto it = g_adapter4_state.find(akey);
        if (it != g_adapter4_state.end() && !it->second.msft_vendor_opts.empty()) {
            const auto &src = it->second.msft_vendor_opts;
            if (!tt::try_vec_grow(out, src.size())) return false;
            out.assign(src.begin(), src.end());
        }
        break;
    }
    case OPT_REQUESTED_ADDRESS:
        if (ip_net) {
            out.resize(4);
            memcpy(out.data(), &ip_net, 4);
        }
        break;
    case OPT_LEASE_TIME:
        push_be32(out, 86400u);
        break;
    case OPT_SERVER_IDENTIFIER: {
        uint32_t srv = 0;
        if (!i.gw4.empty() && i.gw4[0].ss_family == AF_INET)
            srv = ((const sockaddr_in *)&i.gw4[0])->sin_addr.s_addr;
        else if (ip_net)
            srv = (ip_net & mask_net) | htonl(1);
        if (srv) {
            out.resize(4);
            memcpy(out.data(), &srv, 4);
        }
        break;
    }
    case OPT_RENEWAL_TIME:
        push_be32(out, 43200u);
        break;
    case OPT_REBIND_TIME:
        push_be32(out, 75600u);
        break;
    case OPT_CLIENT_ID:
        if (i.maclen > 0 && i.maclen <= 8) {
            out.push_back(1); /* Ethernet hardware type */
            out.insert(out.end(), i.mac, i.mac + i.maclen);
        }
        break;
    case OPT_DOMAIN_SEARCH:
        for (const std::string &dom : res.search)
            encode_dns_wire_domain(dom, out);
        break;
    default:
        break;
    }
    return true;
}

/* Build deterministic DUID-LL for an interface */
std::vector<BYTE> make_duid_ll(const tt_net::ifc &i, bool server)
{
    std::vector<BYTE> duid;
    push_be16(duid, 3); /* DUID-LL */
    push_be16(duid, 1); /* Ethernet */
    BYTE mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, (BYTE)(i.index & 0xFF) };
    if (i.maclen >= 6) memcpy(mac, i.mac, 6);
    if (server) mac[0] ^= 0x04;
    duid.insert(duid.end(), mac, mac + 6);
    return duid;
}

/* Resolve a single DHCPv6 option for interface `i` (returns false on OOM) */
bool resolve_dhcp6_option(const tt_net::ifc &i, const resolv_info &res, ULONG opt_id, std::vector<BYTE> &out)
{
    out.clear();
    switch (opt_id) {
    case DHCPV6_OPT_CLIENTID:
        out = make_duid_ll(i, false);
        return true;
    case DHCPV6_OPT_SERVERID:
        out = make_duid_ll(i, true);
        return true;
    case DHCPV6_OPT_UNICAST:
        if (!i.v6.empty() && i.v6[0].a.ss_family == AF_INET6) {
            const uint8_t *p = ((const sockaddr_in6 *)&i.v6[0].a)->sin6_addr.s6_addr;
            out.assign(p, p + 16);
        }
        break;
    case DHCPV6_OPT_USER_CLASS: {
        std::string akey = ascii_lower(i.name);
        tt::SysvScopedLock l(g_state_lock);
        auto it = g_v6_user_classes.find(akey);
        if (it != g_v6_user_classes.end() && !it->second.empty()) {
            const auto &src = it->second;
            if (!tt::try_vec_grow(out, src.size())) return false;
            out.assign(src.begin(), src.end());
        }
        break;
    }
    case DHCPV6_OPT_DNS_SERVERS:
        for (const auto &a6 : res.dns6)
            out.insert(out.end(), a6.begin(), a6.end());
        break;
    case DHCPV6_OPT_DOMAIN_LIST:
        for (const std::string &dom : res.search)
            encode_dns_wire_domain(dom, out);
        break;
    default:
        break;
    }
    return true;
}

DWORD do_dhcp4_request_params(DWORD flags, void *reserved, const WCHAR *adapter_w,
                              const DHCPCAPI_CLASSID_ *class_id,
                              DHCPCAPI_PARAMS_ARRAY_ send_params,
                              DHCPCAPI_PARAMS_ARRAY_ recd_params,
                              BYTE *buffer, DWORD *pSize, const WCHAR *req_id_w)
{
    if (reserved != nullptr) return DHCP_ERR_INVALID_PARAMETER;
    if ((flags & ~DHCPCAPI_REQ_MASK) != 0) return DHCP_ERR_INVALID_PARAMETER;
    if (!adapter_w || !pSize || !tt_mem_writable(pSize, sizeof(DWORD)))
        return DHCP_ERR_INVALID_PARAMETER;
    if ((flags & DHCPCAPI_REQ_PERSISTENT) && !req_id_w)
        return DHCP_ERR_INVALID_PARAMETER;

    std::string adapter_utf8;
    if (!safe_read_wstr(adapter_w, adapter_utf8) || adapter_utf8.empty())
        return DHCP_ERR_INVALID_PARAMETER;

    std::string req_id_utf8;
    if (req_id_w && !safe_read_wstr(req_id_w, req_id_utf8))
        return DHCP_ERR_INVALID_PARAMETER;
    if ((flags & DHCPCAPI_REQ_PERSISTENT) && req_id_utf8.empty())
        return DHCP_ERR_INVALID_PARAMETER;

    if (class_id) {
        if (!tt_mem_readable(class_id, sizeof *class_id)) return DHCP_ERR_INVALID_PARAMETER;
        if (class_id->nBytesData > 0 &&
            (!class_id->Data || !tt_mem_readable(class_id->Data, class_id->nBytesData)))
            return DHCP_ERR_INVALID_PARAMETER;
    }

    if (send_params.nParams > 0) {
        size_t sbytes = 0;
        if (!send_params.Params || !tt::checked_mul((size_t)send_params.nParams, sizeof(DHCPCAPI_PARAMS_), &sbytes) ||
            !tt_mem_readable(send_params.Params, sbytes))
            return DHCP_ERR_INVALID_PARAMETER;
    }

    if (recd_params.nParams > 0) {
        size_t rbytes = 0;
        if (!recd_params.Params || !tt::checked_mul((size_t)recd_params.nParams, sizeof(DHCPCAPI_PARAMS_), &rbytes) ||
            !tt_mem_writable(recd_params.Params, rbytes))
            return DHCP_ERR_INVALID_PARAMETER;
    }

    DWORD cap = *pSize;
    if (cap > 0 && !buffer) return DHCP_ERR_INVALID_PARAMETER;
    if (send_params.nParams == 0 && recd_params.nParams == 0) return DHCP_ERR_INVALID_PARAMETER;

    std::vector<tt_net::ifc> list = tt_net::interfaces();
    const tt_net::ifc *ifc = find_adapter_by_name(list, adapter_utf8);
    if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;

    resolv_info res = parse_resolv_conf();
    std::vector<std::vector<BYTE>> payloads;
    if (recd_params.nParams > 0) {
        if (!tt::try_vec_grow(payloads, recd_params.nParams)) return DHCP_ERR_OUTOFMEMORY;
        payloads.resize(recd_params.nParams);
    }
    size_t total = 0;
    for (ULONG k = 0; k < recd_params.nParams; k++) {
        if (!resolve_dhcp4_option(*ifc, res, recd_params.Params[k].OptionId,
                                  recd_params.Params[k].IsVendor != FALSE, payloads[k]))
            return DHCP_ERR_OUTOFMEMORY;
        if (!tt::checked_add(total, payloads[k].size(), &total) || total > 0x7FFFFFFFu)
            return DHCP_ERR_OUTOFMEMORY;
    }

    if (total > 0 && (!buffer || cap < (DWORD)total)) {
        *pSize = (DWORD)total;
        return DHCP_ERR_MORE_DATA;
    }

    if (total > 0 && !tt_mem_writable(buffer, total))
        return DHCP_ERR_INVALID_PARAMETER;

    if (flags & DHCPCAPI_REQ_PERSISTENT) {
        std::vector<ULONG> ids;
        if (recd_params.nParams > 0 && !tt::try_vec_grow(ids, recd_params.nParams))
            return DHCP_ERR_OUTOFMEMORY;
        for (ULONG k = 0; k < recd_params.nParams; k++) ids.push_back(recd_params.Params[k].OptionId);
        std::string akey = ascii_lower(ifc->name);
        tt::SysvScopedLock l(g_state_lock);
        auto it = std::find_if(g_persistent_reqs.begin(), g_persistent_reqs.end(),
                               [&](const persistent_req &pr) { return pr.adapter_key == akey && pr.req_id == req_id_utf8; });
        if (it != g_persistent_reqs.end()) it->option_ids = std::move(ids);
        else {
            if (!tt::try_vec_grow(g_persistent_reqs, g_persistent_reqs.size() + 1u))
                return DHCP_ERR_OUTOFMEMORY;
            g_persistent_reqs.push_back({ std::move(akey), std::move(req_id_utf8), std::move(ids) });
        }
    }

    size_t off = 0;
    for (ULONG k = 0; k < recd_params.nParams; k++) {
        if (!payloads[k].empty()) {
            memcpy(buffer + off, payloads[k].data(), payloads[k].size());
            recd_params.Params[k].Data = buffer + off;
            recd_params.Params[k].nBytesData = (DWORD)payloads[k].size();
            off += payloads[k].size();
        } else {
            recd_params.Params[k].Data = nullptr;
            recd_params.Params[k].nBytesData = 0;
        }
    }
    *pSize = (DWORD)off;
    return DHCP_ERR_SUCCESS;
}

DWORD do_dhcp4_lease_ip(DWORD adapter_ip, DHCP_CLIENT_UID_ *client_uid, DWORD desired_ip,
                        DHCP_OPTION_LIST_ *opt_list, DHCP_LEASE_INFO_ **lease_out,
                        DHCP_OPTION_INFO_ **opt_out)
{
    DHCP_CLIENT_UID_ cuid{};
    if (!client_uid || !tt_mem_readable(client_uid, sizeof cuid) ||
        !tt_peek_copy(&cuid, client_uid, sizeof cuid))
        return DHCP_ERR_INVALID_PARAMETER;
    BYTE uid_buf[256];
    if (cuid.ClientUIDLength == 0 || cuid.ClientUIDLength > sizeof(uid_buf) ||
        !cuid.ClientUID || !tt_mem_readable(cuid.ClientUID, cuid.ClientUIDLength) ||
        !tt_peek_copy(uid_buf, cuid.ClientUID, cuid.ClientUIDLength))
        return DHCP_ERR_INVALID_PARAMETER;
    if (!lease_out || !tt_mem_writable(lease_out, sizeof *lease_out) ||
        !tt_poke(lease_out, (DHCP_LEASE_INFO_ *)nullptr))
        return DHCP_ERR_INVALID_PARAMETER;
    if (opt_out && (!tt_mem_writable(opt_out, sizeof *opt_out) ||
                    !tt_poke(opt_out, (DHCP_OPTION_INFO_ *)nullptr)))
        return DHCP_ERR_INVALID_PARAMETER;

    std::vector<tt_net::ifc> list = tt_net::interfaces();
    const tt_net::ifc *ifc = find_adapter_by_ipv4(list, adapter_ip);
    if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;

    DWORD ip = desired_ip;
    DWORD mask = htonl(0xFFFFFF00u);
    if (!ifc->v4.empty() && ifc->v4[0].a.ss_family == AF_INET) {
        if (!ip) ip = ((const sockaddr_in *)&ifc->v4[0].a)->sin_addr.s_addr;
        mask = prefix_to_mask_net(ifc->v4[0].prefix);
    } else if (!ip) {
        ip = htonl(INADDR_LOOPBACK);
        mask = htonl(0xFF000000u);
    }
    DWORD srv = (!ifc->gw4.empty() && ifc->gw4[0].ss_family == AF_INET)
                    ? ((const sockaddr_in *)&ifc->gw4[0])->sin_addr.s_addr
                    : ((ip & mask) | htonl(1));

    size_t uid_len = cuid.ClientUIDLength;
    size_t alloc_sz = 0;
    if (!tt::checked_add(sizeof(DHCP_LEASE_INFO_), uid_len, &alloc_sz))
        return DHCP_ERR_OUTOFMEMORY;
    BYTE *blk = (BYTE *)dhcp_tracked_alloc(alloc_sz);
    if (!blk) return DHCP_ERR_NOT_ENOUGH_MEMORY;

    DHCP_LEASE_INFO_ *li = (DHCP_LEASE_INFO_ *)blk;
    BYTE *uid_copy = blk + sizeof(DHCP_LEASE_INFO_);
    memcpy(uid_copy, uid_buf, uid_len);

    DWORD now = (DWORD)time(nullptr);
    li->ClientUID.ClientUID = uid_copy;
    li->ClientUID.ClientUIDLength = (DWORD)uid_len;
    li->IpAddress = ip;
    li->SubnetMask = mask;
    li->DhcpServerAddress = srv;
    li->Lease = 86400u;
    li->LeaseObtained = now;
    li->T1Time = now + 43200u;
    li->T2Time = now + 75600u;
    li->LeaseExpires = now + 86400u;

    DHCP_OPTION_INFO_ *oi = nullptr;
    if (opt_out && opt_list && tt_mem_readable(opt_list, sizeof *opt_list)) {
        DHCP_OPTION_LIST_ olist_snap;
        if (tt_peek_copy(&olist_snap, opt_list, sizeof olist_snap) &&
            olist_snap.NumOptions > 0 && olist_snap.NumOptions <= 256 &&
            olist_snap.OptionIDArray) {
            std::vector<BYTE> opt_ids;
            if (!tt::try_vec_grow(opt_ids, olist_snap.NumOptions)) {
                dhcp_tracked_free(blk);
                return DHCP_ERR_NOT_ENOUGH_MEMORY;
            }
            opt_ids.resize(olist_snap.NumOptions);
            if (!tt_peek_copy(opt_ids.data(), olist_snap.OptionIDArray, olist_snap.NumOptions)) opt_ids.clear();
            resolv_info res = parse_resolv_conf();
            std::vector<BYTE> tlv;
            for (BYTE id : opt_ids) {
                std::vector<BYTE> v;
                if (!resolve_dhcp4_option(*ifc, res, id, false, v)) {
                    dhcp_tracked_free(blk);
                    return DHCP_ERR_NOT_ENOUGH_MEMORY;
                }
                if (!v.empty() && v.size() <= 255) {
                    size_t need = 0;
                    if (!tt::checked_add(tlv.size(), v.size() + 2u, &need) || !tt::try_vec_grow(tlv, need)) {
                        dhcp_tracked_free(blk);
                        return DHCP_ERR_NOT_ENOUGH_MEMORY;
                    }
                    tlv.push_back(id);
                    tlv.push_back((BYTE)v.size());
                    tlv.insert(tlv.end(), v.begin(), v.end());
                }
            }
            size_t osz = 0;
            if (tt::checked_add(sizeof(DHCP_OPTION_INFO_), tlv.size(), &osz)) {
                BYTE *oblk = (BYTE *)dhcp_tracked_alloc(osz);
                if (oblk) {
                    oi = (DHCP_OPTION_INFO_ *)oblk;
                    if (!tlv.empty()) {
                        memcpy(oblk + sizeof(DHCP_OPTION_INFO_), tlv.data(), tlv.size());
                        oi->OptionBuffer = oblk + sizeof(DHCP_OPTION_INFO_);
                        oi->OptionBufferSize = (DWORD)tlv.size();
                    }
                }
            }
        }
    }

    active_ip4_lease rec;
    if (!tt::try_vec_grow(rec.uid, uid_len)) {
        if (oi) dhcp_tracked_free(oi);
        dhcp_tracked_free(blk);
        return DHCP_ERR_NOT_ENOUGH_MEMORY;
    }
    rec.uid.assign(uid_copy, uid_copy + uid_len);
    rec.adapter_ip = adapter_ip;
    rec.ip_addr = ip;
    rec.mask = mask;
    rec.server_ip = srv;
    rec.lease_secs = li->Lease;
    rec.obtained = now;
    rec.t1 = li->T1Time;
    rec.t2 = li->T2Time;
    rec.expires = li->LeaseExpires;

    uint64_t my_id = 0;
    {
        tt::SysvScopedLock l(g_state_lock);
        if (!tt::try_vec_grow(g_ip4_leases, g_ip4_leases.size() + 1u)) {
            l.unlock();
            if (oi) dhcp_tracked_free(oi);
            dhcp_tracked_free(blk);
            return DHCP_ERR_NOT_ENOUGH_MEMORY;
        }
        my_id = ++g_ip4_lease_seq;
        rec.id = my_id;
        g_ip4_leases.push_back(std::move(rec));
    }

    if ((oi && !tt_poke(opt_out, oi)) || !tt_poke(lease_out, li)) {
        if (oi) (void)tt_poke(opt_out, (DHCP_OPTION_INFO_ *)nullptr);
        {
            tt::SysvScopedLock l(g_state_lock);
            for (auto it = g_ip4_leases.begin(); it != g_ip4_leases.end(); ++it) {
                if (it->id == my_id) { g_ip4_leases.erase(it); break; }
            }
        }
        if (oi) dhcp_tracked_free(oi);
        dhcp_tracked_free(blk);
        return DHCP_ERR_INVALID_PARAMETER;
    }
    return DHCP_ERR_SUCCESS;
}

DWORD do_dhcp4_renew_lease(DWORD adapter_ip, DHCP_LEASE_INFO_ *lease_info,
                           DHCP_OPTION_LIST_ *opt_list, DHCP_OPTION_INFO_ **opt_out)
{
    (void)adapter_ip;
    (void)opt_list;
    DHCP_LEASE_INFO_ li{};
    if (!lease_info || !tt_mem_writable(lease_info, sizeof *lease_info) ||
        !tt_peek_copy(&li, lease_info, sizeof li))
        return DHCP_ERR_INVALID_PARAMETER;
    if (opt_out) {
        if (!tt_mem_writable(opt_out, sizeof *opt_out) ||
            !tt_poke(opt_out, (DHCP_OPTION_INFO_ *)nullptr))
            return DHCP_ERR_INVALID_PARAMETER;
    }
    DWORD uid_len = li.ClientUID.ClientUIDLength;
    BYTE *uid_ptr = li.ClientUID.ClientUID;
    if (uid_len == 0 || uid_len > 256 || !uid_ptr)
        return DHCP_ERR_INVALID_PARAMETER;
    std::vector<BYTE> uid;
    if (!tt::try_vec_grow(uid, uid_len)) return DHCP_ERR_NOT_ENOUGH_MEMORY;
    uid.resize(uid_len);
    if (!tt_peek_copy(uid.data(), uid_ptr, uid_len))
        return DHCP_ERR_INVALID_PARAMETER;
    DWORD ip_addr = li.IpAddress;

    DWORD now = (DWORD)time(nullptr);
    DWORD dur = li.Lease ? li.Lease : 86400u;
    DWORD t1_off = dur / 2u;
    DWORD t2_off = (DWORD)(((uint64_t)dur * 7u) / 8u);
    {
        tt::SysvScopedLock l(g_state_lock);
        bool found = false;
        for (active_ip4_lease &rec : g_ip4_leases) {
            if (rec.uid.size() == uid.size() &&
                !memcmp(rec.uid.data(), uid.data(), rec.uid.size()) &&
                rec.ip_addr == ip_addr) {
                rec.obtained = now;
                rec.t1 = now + t1_off;
                rec.t2 = now + t2_off;
                rec.expires = now + dur;
                found = true;
                break;
            }
        }
        if (!found) return DHCP_ERR_NOT_FOUND;
    }
    if (!tt_poke(&lease_info->LeaseObtained, now) ||
        !tt_poke(&lease_info->T1Time, now + t1_off) ||
        !tt_poke(&lease_info->T2Time, now + t2_off) ||
        !tt_poke(&lease_info->LeaseExpires, now + dur))
        return DHCP_ERR_INVALID_PARAMETER;
    return DHCP_ERR_SUCCESS;
}

DWORD do_dhcp4_release_lease(DWORD adapter_ip, DHCP_LEASE_INFO_ *lease_info)
{
    (void)adapter_ip;
    DHCP_LEASE_INFO_ li{};
    if (!lease_info || !tt_peek_copy(&li, lease_info, sizeof li))
        return DHCP_ERR_INVALID_PARAMETER;
    DWORD uid_len = li.ClientUID.ClientUIDLength;
    BYTE *uid_ptr = li.ClientUID.ClientUID;
    if (uid_len == 0 || uid_len > 256 || !uid_ptr)
        return DHCP_ERR_INVALID_PARAMETER;
    std::vector<BYTE> uid;
    if (!tt::try_vec_grow(uid, uid_len)) return DHCP_ERR_NOT_ENOUGH_MEMORY;
    uid.resize(uid_len);
    if (!tt_peek_copy(uid.data(), uid_ptr, uid_len))
        return DHCP_ERR_INVALID_PARAMETER;
    DWORD ip_addr = li.IpAddress;

    tt::SysvScopedLock l(g_state_lock);
    for (auto it = g_ip4_leases.begin(); it != g_ip4_leases.end(); ++it) {
        if (it->uid.size() == uid.size() &&
            !memcmp(it->uid.data(), uid.data(), it->uid.size()) &&
            it->ip_addr == ip_addr) {
            g_ip4_leases.erase(it);
            return DHCP_ERR_SUCCESS;
        }
    }
    return DHCP_ERR_NOT_FOUND;
}

DWORD do_v6_request_prefix(const WCHAR *adapter_w, const DHCPV6CAPI_CLASSID_ *class_id,
                           DHCPV6PrefixLeaseInformation_ *lease_info, DWORD *time_to_wait, DWORD flags)
{
    (void)flags;
    if (!adapter_w || !lease_info || !time_to_wait) return DHCP_ERR_INVALID_PARAMETER;
    if (!tt_mem_writable(lease_info, sizeof *lease_info) ||
        !tt_mem_writable(time_to_wait, sizeof(DWORD)))
        return DHCP_ERR_INVALID_PARAMETER;
    if (class_id) {
        DHCPV6CAPI_CLASSID_ cid{};
        if (!tt_mem_readable(class_id, sizeof cid) || !tt_peek_copy(&cid, class_id, sizeof cid))
            return DHCP_ERR_INVALID_PARAMETER;
        if (cid.nBytesData > 0 &&
            (!cid.Data || !tt_mem_readable(cid.Data, cid.nBytesData)))
            return DHCP_ERR_INVALID_PARAMETER;
    }

    std::string adapter_utf8;
    if (!safe_read_wstr(adapter_w, adapter_utf8) || adapter_utf8.empty())
        return DHCP_ERR_INVALID_PARAMETER;

    std::vector<tt_net::ifc> list = tt_net::interfaces();
    const tt_net::ifc *ifc = find_adapter_by_name(list, adapter_utf8);
    if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;

    DHCPV6PrefixLeaseInformation_ snap{};
    if (!tt_peek_copy(&snap, lease_info, sizeof snap))
        return DHCP_ERR_INVALID_PARAMETER;
    DWORD n_prefixes = snap.nPrefixes;
    DHCPV6Prefix_ *prefix_arr = snap.prefixArray;
    if (n_prefixes > 0) {
        size_t pbytes = 0;
        if (!prefix_arr ||
            !tt::checked_mul((size_t)n_prefixes, sizeof(DHCPV6Prefix_), &pbytes) ||
            !tt_mem_writable(prefix_arr, pbytes))
            return DHCP_ERR_INVALID_PARAMETER;
    }

    int64_t now = (int64_t)time(nullptr);
    DWORD iaid = snap.iaid ? snap.iaid : (0x1000u + ifc->index);
    snap.iaid = iaid;
    snap.T1 = now + 1800;
    snap.T2 = now + 2880;
    snap.MaxLeaseExpirationTime = now + 7200;
    snap.LastRenewalTime = now;
    snap.status = DHCPV6_STATUS_NO_ERROR;
    if (!tt_poke_copy(lease_info, &snap, sizeof snap))
        return DHCP_ERR_INVALID_PARAMETER;

    std::vector<DHCPV6Prefix_> stored;
    for (DWORD k = 0; k < n_prefixes; k++) {
        DHCPV6Prefix_ p{};
        if (!tt_peek_copy(&p, &prefix_arr[k], sizeof p))
            return DHCP_ERR_INVALID_PARAMETER;
        bool all_zero = true;
        for (int b = 0; b < 16; b++) if (p.prefix[b]) { all_zero = false; break; }
        if (all_zero) {
            if (k < ifc->v6.size() && ifc->v6[k].a.ss_family == AF_INET6) {
                memcpy(p.prefix, ((const sockaddr_in6 *)&ifc->v6[k].a)->sin6_addr.s6_addr, 16);
                p.prefixLength = (DWORD)(ifc->v6[k].prefix > 0 ? ifc->v6[k].prefix : 64);
            } else {
                memset(p.prefix, 0, 16);
                p.prefix[0] = 0xfd;
                p.prefix[1] = 0x74;
                p.prefix[2] = (BYTE)((ifc->index >> 8) & 0xFF);
                p.prefix[3] = (BYTE)(ifc->index & 0xFF);
                p.prefix[7] = (BYTE)(k + 1);
                if (p.prefixLength == 0 || p.prefixLength > 128) p.prefixLength = 64;
            }
        } else if (p.prefixLength == 0 || p.prefixLength > 128) {
            p.prefixLength = 64;
        }
        p.preferredLifeTime = 3600;
        p.validLifeTime = 7200;
        p.status = DHCPV6_STATUS_NO_ERROR;
        if (!tt_poke_copy(&prefix_arr[k], &p, sizeof p))
            return DHCP_ERR_INVALID_PARAMETER;
        if (!tt::try_vec_grow(stored, stored.size() + 1)) return DHCP_ERR_NOT_ENOUGH_MEMORY;
        stored.push_back(p);
    }

    if (!tt_poke(time_to_wait, (DWORD)1800))
        return DHCP_ERR_INVALID_PARAMETER;

    active_v6_prefix_lease rec = { ascii_lower(ifc->name), iaid, std::move(stored), now + 1800,
                                   now + 2880, now + 7200, now };
    {
        tt::SysvScopedLock l(g_state_lock);
        auto it = std::find_if(g_v6_prefix_leases.begin(), g_v6_prefix_leases.end(),
                               [&](const active_v6_prefix_lease &x) { return x.adapter_key == rec.adapter_key && x.iaid == iaid; });
        if (it != g_v6_prefix_leases.end()) *it = std::move(rec);
        else {
            if (!tt::try_vec_grow(g_v6_prefix_leases, g_v6_prefix_leases.size() + 1u))
                return DHCP_ERR_NOT_ENOUGH_MEMORY;
            g_v6_prefix_leases.push_back(std::move(rec));
        }
    }

    return DHCP_ERR_SUCCESS;
}

DWORD do_v6_renew_prefix(const WCHAR *adapter_w, const DHCPV6CAPI_CLASSID_ *class_id,
                         DHCPV6PrefixLeaseInformation_ *lease_info, DWORD *time_to_wait,
                         DWORD validate, DWORD flags)
{
    (void)validate;
    (void)flags;
    if (!adapter_w || !lease_info || !time_to_wait) return DHCP_ERR_INVALID_PARAMETER;
    if (!tt_mem_writable(lease_info, sizeof *lease_info) ||
        !tt_mem_writable(time_to_wait, sizeof(DWORD)))
        return DHCP_ERR_INVALID_PARAMETER;
    if (class_id && !tt_mem_readable(class_id, sizeof *class_id))
        return DHCP_ERR_INVALID_PARAMETER;

    std::string adapter_utf8;
    if (!safe_read_wstr(adapter_w, adapter_utf8) || adapter_utf8.empty())
        return DHCP_ERR_INVALID_PARAMETER;

    std::vector<tt_net::ifc> list = tt_net::interfaces();
    const tt_net::ifc *ifc = find_adapter_by_name(list, adapter_utf8);
    if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;

    DHCPV6PrefixLeaseInformation_ snap{};
    if (!tt_peek_copy(&snap, lease_info, sizeof snap))
        return DHCP_ERR_INVALID_PARAMETER;
    std::string akey = ascii_lower(ifc->name);
    DWORD iaid = snap.iaid;
    int64_t now = (int64_t)time(nullptr);
    bool found = false;
    {
        tt::SysvScopedLock l(g_state_lock);
        auto it = std::find_if(g_v6_prefix_leases.begin(), g_v6_prefix_leases.end(),
                               [&](const active_v6_prefix_lease &x) {
                                   return x.adapter_key == akey && x.iaid == iaid;
                               });
        if (it != g_v6_prefix_leases.end()) {
            it->t1 = now + 1800;
            it->t2 = now + 2880;
            it->max_exp = now + 7200;
            it->last_renew = now;
            found = true;
        }
    }
    if (!found) {
        if (!tt_poke(&lease_info->status, (DWORD)DHCPV6_STATUS_NO_BINDING))
            return DHCP_ERR_INVALID_PARAMETER;
        return DHCP_ERR_NOT_FOUND;
    }

    snap.T1 = now + 1800;
    snap.T2 = now + 2880;
    snap.MaxLeaseExpirationTime = now + 7200;
    snap.LastRenewalTime = now;
    snap.status = DHCPV6_STATUS_NO_ERROR;
    if (!tt_poke_copy(lease_info, &snap, sizeof snap))
        return DHCP_ERR_INVALID_PARAMETER;
    DWORD n_prefixes = snap.nPrefixes;
    DHCPV6Prefix_ *prefix_arr = snap.prefixArray;
    if (n_prefixes > 0 && n_prefixes <= 64 && prefix_arr) {
        size_t pbytes = 0;
        if (tt::checked_mul((size_t)n_prefixes, sizeof(DHCPV6Prefix_), &pbytes) &&
            tt_mem_writable(prefix_arr, pbytes)) {
            for (DWORD k = 0; k < n_prefixes; k++) {
                DHCPV6Prefix_ p{};
                if (!tt_peek_copy(&p, &prefix_arr[k], sizeof p)) return DHCP_ERR_INVALID_PARAMETER;
                p.preferredLifeTime = 3600;
                p.validLifeTime = 7200;
                p.status = DHCPV6_STATUS_NO_ERROR;
                if (!tt_poke_copy(&prefix_arr[k], &p, sizeof p)) return DHCP_ERR_INVALID_PARAMETER;
            }
        }
    }
    if (!tt_poke(time_to_wait, (DWORD)1800))
        return DHCP_ERR_INVALID_PARAMETER;
    return DHCP_ERR_SUCCESS;
}

DWORD do_v6_release_prefix(const WCHAR *adapter_w, const DHCPV6CAPI_CLASSID_ *class_id,
                           DHCPV6PrefixLeaseInformation_ *lease_info, DWORD flags)
{
    (void)flags;
    if (!adapter_w || !lease_info || !tt_mem_writable(lease_info, sizeof *lease_info))
        return DHCP_ERR_INVALID_PARAMETER;
    if (class_id && !tt_mem_readable(class_id, sizeof *class_id))
        return DHCP_ERR_INVALID_PARAMETER;

    std::string adapter_utf8;
    if (!safe_read_wstr(adapter_w, adapter_utf8) || adapter_utf8.empty())
        return DHCP_ERR_INVALID_PARAMETER;

    std::vector<tt_net::ifc> list = tt_net::interfaces();
    const tt_net::ifc *ifc = find_adapter_by_name(list, adapter_utf8);
    if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;

    std::string akey = ascii_lower(ifc->name);
    DWORD iaid = 0;
    if (!tt_peek_copy(&iaid, &lease_info->iaid, sizeof iaid))
        return DHCP_ERR_INVALID_PARAMETER;
    bool found = false;
    {
        tt::SysvScopedLock l(g_state_lock);
        for (auto it = g_v6_prefix_leases.begin(); it != g_v6_prefix_leases.end(); ++it) {
            if (it->adapter_key == akey && it->iaid == iaid) {
                g_v6_prefix_leases.erase(it);
                found = true;
                break;
            }
        }
    }
    if (!tt_poke(&lease_info->status, (DWORD)(found ? DHCPV6_STATUS_NO_ERROR : DHCPV6_STATUS_NO_BINDING)))
        return DHCP_ERR_INVALID_PARAMETER;
    return found ? DHCP_ERR_SUCCESS : DHCP_ERR_NOT_FOUND;
}

bool populate_v6_lease_entry(const tt_net::ifc &ifc, DHCPV6_LEASE_INFO_ *dst, std::vector<void *> &sub_allocs)
{
    memset(dst, 0, sizeof *dst);
    std::string gstr = tt_net::guid_str(tt_net::guid_of(ifc.name));
    int wlen = tt_utf8_to_utf16(gstr.c_str(), (int)gstr.size(), nullptr, 0);
    if (wlen < 0) wlen = 0;
    WCHAR *name_buf = (WCHAR *)k32_heap_alloc(((size_t)wlen + 1) * sizeof(WCHAR));
    if (!name_buf) return false;
    sub_allocs.push_back(name_buf);
    if (wlen > 0) tt_utf8_to_utf16(gstr.c_str(), (int)gstr.size(), name_buf, wlen);
    name_buf[wlen] = 0;

    std::vector<BYTE> srv = make_duid_ll(ifc, true);
    BYTE *srv_buf = (BYTE *)k32_heap_alloc(srv.size());
    if (!srv_buf) return false;
    sub_allocs.push_back(srv_buf);
    memcpy(srv_buf, srv.data(), srv.size());

    int64_t now = (int64_t)time(nullptr);
    dst->AdapterName = name_buf;
    dst->Iaid = 0x1000u + ifc.index;
    if (!ifc.v6.empty() && ifc.v6[0].a.ss_family == AF_INET6) {
        memcpy(dst->IpAddress, ((const sockaddr_in6 *)&ifc.v6[0].a)->sin6_addr.s6_addr, 16);
        dst->PrefixLength = (DWORD)(ifc.v6[0].prefix > 0 ? ifc.v6[0].prefix : 64);
    } else {
        dst->IpAddress[15] = 1; /* ::1 fallback */
        dst->PrefixLength = 128;
    }
    dst->LeaseObtained = now;
    dst->T1 = now + 1800;
    dst->T2 = now + 2880;
    dst->LeaseExpires = now + 7200;
    dst->ServerId = srv_buf;
    dst->ServerIdLen = (DWORD)srv.size();
    return true;
}

} // namespace

/* ================================================================== dhcpcsvc.dll exports */

static WINAPI DWORD tt_DhcpCApiInitialize(DWORD *Version)
{
    if (Version) {
        if (!tt_mem_writable(Version, sizeof(DWORD)) || !tt_poke(Version, (DWORD)2))
            return DHCP_ERR_INVALID_PARAMETER;
    }
    tt::ScopedLock l(g_state_lock);
    g_dhcp4_init_ref++;
    return DHCP_ERR_SUCCESS;
}

static WINAPI void tt_DhcpCApiCleanup(void)
{
    tt::ScopedLock l(g_state_lock);
    if (g_dhcp4_init_ref > 0) g_dhcp4_init_ref--;
}

#ifdef __x86_64__
/* Win64 ABI passes 16-byte DHCPCAPI_PARAMS_ARRAY by hidden pointer; probe before dereferencing */
static WINAPI DWORD tt_DhcpRequestParams(
    DWORD Flags, void *Reserved, WCHAR *AdapterName, DHCPCAPI_CLASSID_ *ClassId,
    const DHCPCAPI_PARAMS_ARRAY_ *SendParams, const DHCPCAPI_PARAMS_ARRAY_ *RecdParams,
    BYTE *Buffer, DWORD *pSize, WCHAR *RequestIdStr)
{
    if (!SendParams || !tt_mem_readable(SendParams, sizeof(*SendParams)) ||
        !RecdParams || !tt_mem_readable(RecdParams, sizeof(*RecdParams)))
        return DHCP_ERR_INVALID_PARAMETER;
    return do_dhcp4_request_params(Flags, Reserved, AdapterName, ClassId,
                                   *SendParams, *RecdParams, Buffer, pSize, RequestIdStr);
}
#else
static WINAPI DWORD tt_DhcpRequestParams(
    DWORD Flags, void *Reserved, WCHAR *AdapterName, DHCPCAPI_CLASSID_ *ClassId,
    DHCPCAPI_PARAMS_ARRAY_ SendParams, DHCPCAPI_PARAMS_ARRAY_ RecdParams,
    BYTE *Buffer, DWORD *pSize, WCHAR *RequestIdStr)
{
    return do_dhcp4_request_params(Flags, Reserved, AdapterName, ClassId,
                                   SendParams, RecdParams, Buffer, pSize, RequestIdStr);
}
#endif

static WINAPI DWORD tt_DhcpUndoRequestParams(
    DWORD Flags, void *Reserved, WCHAR *AdapterName, WCHAR *RequestIdStr)
{
    if (Flags != 0 || Reserved != nullptr || !RequestIdStr)
        return DHCP_ERR_INVALID_PARAMETER;
    std::string req_id;
    if (!safe_read_wstr(RequestIdStr, req_id) || req_id.empty())
        return DHCP_ERR_INVALID_PARAMETER;

    std::string akey;
    if (AdapterName) {
        std::string a_utf8;
        if (!safe_read_wstr(AdapterName, a_utf8)) return DHCP_ERR_INVALID_PARAMETER;
        std::vector<tt_net::ifc> list = tt_net::interfaces();
        const tt_net::ifc *ifc = find_adapter_by_name(list, a_utf8);
        if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;
        akey = ascii_lower(ifc->name);
    }

    tt::SysvScopedLock l(g_state_lock);
    auto old_end = g_persistent_reqs.end();
    auto new_end = std::remove_if(g_persistent_reqs.begin(), old_end, [&](const persistent_req &pr) {
        if (pr.req_id != req_id) return false;
        return akey.empty() || pr.adapter_key == akey;
    });
    if (new_end == old_end) return DHCP_ERR_FILE_NOT_FOUND;
    g_persistent_reqs.erase(new_end, old_end);
    return DHCP_ERR_SUCCESS;
}

#ifdef __x86_64__
static WINAPI DWORD tt_DhcpRegisterParamChange(
    DWORD Flags, void *Reserved, WCHAR *AdapterName, DHCPCAPI_CLASSID_ *ClassId,
    const DHCPCAPI_PARAMS_ARRAY_ *ParamsPtr, void *Handle)
{
    if (!ParamsPtr || !tt_mem_readable(ParamsPtr, sizeof(*ParamsPtr)))
        return DHCP_ERR_INVALID_PARAMETER;
    DHCPCAPI_PARAMS_ARRAY_ Params = *ParamsPtr;
#else
static WINAPI DWORD tt_DhcpRegisterParamChange(
    DWORD Flags, void *Reserved, WCHAR *AdapterName, DHCPCAPI_CLASSID_ *ClassId,
    DHCPCAPI_PARAMS_ARRAY_ Params, void *Handle)
{
#endif
    if (Reserved != nullptr || Flags != DHCPCAPI_REG_HANDLE_EVENT ||
        !Handle || !tt_mem_writable(Handle, sizeof(HANDLE)))
        return DHCP_ERR_INVALID_PARAMETER;
    if (ClassId && !tt_mem_readable(ClassId, sizeof *ClassId))
        return DHCP_ERR_INVALID_PARAMETER;
    if (Params.nParams > 0) {
        size_t pbytes = 0;
        if (!Params.Params || !tt::checked_mul((size_t)Params.nParams, sizeof(DHCPCAPI_PARAMS_), &pbytes) ||
            !tt_mem_readable(Params.Params, pbytes))
            return DHCP_ERR_INVALID_PARAMETER;
    }

    std::string akey;
    if (AdapterName) {
        std::string a_utf8;
        if (!safe_read_wstr(AdapterName, a_utf8)) return DHCP_ERR_INVALID_PARAMETER;
        if (!a_utf8.empty()) {
            std::vector<tt_net::ifc> list = tt_net::interfaces();
            const tt_net::ifc *ifc = find_adapter_by_name(list, a_utf8);
            if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;
            akey = ascii_lower(ifc->name);
        }
    }

    std::vector<ULONG> ids;
    if (Params.nParams > 0 && !tt::try_vec_grow(ids, Params.nParams))
        return DHCP_ERR_NOT_ENOUGH_MEMORY;
    HANDLE ev = k32_create_event(TRUE, FALSE);
    if (!ev) return DHCP_ERR_NOT_ENOUGH_MEMORY;
    tt::Ref ev_obj = tt::handle(ev, TT_OBJ_EVENT);
    tt::Ref pin(ev_obj && tt_object_try_ref(ev_obj.get()) ? ev_obj.get() : nullptr);
    for (ULONG k = 0; k < Params.nParams; k++) ids.push_back(Params.Params[k].OptionId);

    {
        tt::SysvScopedLock l(g_state_lock);
        if (!tt::try_vec_grow(g_param_regs, g_param_regs.size() + 1u)) {
            l.unlock();
            if (ev_obj) tt_handle_close_if(ev, ev_obj.get());
            return DHCP_ERR_NOT_ENOUGH_MEMORY;
        }
        g_param_regs.push_back({ ev, std::move(ev_obj), std::move(akey), std::move(ids) });
    }
    if (!tt_poke((HANDLE *)Handle, ev)) {
        tt::Ref drop_obj;
        bool erased = false;
        {
            tt::SysvScopedLock l(g_state_lock);
            for (auto it = g_param_regs.begin(); it != g_param_regs.end(); ++it) {
                if (it->event == ev && it->ev_obj.get() == pin.get()) { drop_obj = std::move(it->ev_obj); g_param_regs.erase(it); erased = true; break; }
            }
        }
        if (erased && drop_obj) tt_handle_close_if(ev, drop_obj.get());
        return DHCP_ERR_INVALID_PARAMETER;
    }
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_DhcpDeRegisterParamChange(DWORD Flags, void *Reserved, void *Event)
{
    if (Reserved != nullptr || (Flags != DHCPCAPI_DEREG_HANDLE_EVENT && Flags != 0) || !Event)
        return DHCP_ERR_INVALID_PARAMETER;
    tt::Ref drop_obj;
    bool found = false;
    {
        tt::SysvScopedLock l(g_state_lock);
        for (auto it = g_param_regs.begin(); it != g_param_regs.end(); ++it) {
            if (it->event == (HANDLE)Event) {
                drop_obj = std::move(it->ev_obj);
                g_param_regs.erase(it);
                found = true;
                break;
            }
        }
    }
    if (!found) return DHCP_ERR_FILE_NOT_FOUND;
    if (drop_obj) tt_handle_close_if((HANDLE)Event, drop_obj.get());
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_DhcpEnumClasses(
    DWORD Flags, WCHAR *AdapterName, DWORD *PreferredMaximum, void *ClassInfoArray)
{
    if (Flags != 0 || !PreferredMaximum || !tt_mem_writable(PreferredMaximum, sizeof(DWORD)))
        return DHCP_ERR_INVALID_PARAMETER;
    if (AdapterName) {
        std::string a_utf8;
        if (!safe_read_wstr(AdapterName, a_utf8)) return DHCP_ERR_INVALID_PARAMETER;
        if (!a_utf8.empty()) {
            std::vector<tt_net::ifc> list = tt_net::interfaces();
            if (!find_adapter_by_name(list, a_utf8)) return DHCP_ERR_FILE_NOT_FOUND;
        }
    }
    if (ClassInfoArray && !tt_mem_writable(ClassInfoArray, sizeof(DWORD)))
        return DHCP_ERR_INVALID_PARAMETER;
    if (!tt_poke(PreferredMaximum, (DWORD)0)) return DHCP_ERR_INVALID_PARAMETER;
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_DhcpAcquireParameters(WCHAR *AdapterName)
{
    std::vector<tt_net::ifc> list = tt_net::interfaces();
    std::string akey;
    if (AdapterName) {
        std::string a_utf8;
        if (!safe_read_wstr(AdapterName, a_utf8)) return DHCP_ERR_INVALID_PARAMETER;
        if (!a_utf8.empty()) {
            const tt_net::ifc *ifc = find_adapter_by_name(list, a_utf8);
            if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;
            akey = ascii_lower(ifc->name);
        }
    }
    std::vector<std::string> akeys;
    if (akey.empty()) {
        if (!tt::try_vec_grow(akeys, list.size())) return DHCP_ERR_NOT_ENOUGH_MEMORY;
        for (const tt_net::ifc &i : list) akeys.push_back(ascii_lower(i.name));
    }
    {
        tt::SysvScopedLock l(g_state_lock);
        int64_t now = (int64_t)time(nullptr);
        auto touch = [&](std::string &k) -> bool {
            auto it = g_adapter4_state.find(k);
            if (it == g_adapter4_state.end()) {
                if (!tt::try_hash_insert_probe(g_adapter4_state)) return false;
                it = g_adapter4_state.emplace(std::move(k), adapter_dhcp4_state{}).first;
            }
            it->second.released = false;
            it->second.last_refresh = now;
            return true;
        };
        if (!akey.empty()) {
            if (!touch(akey)) return DHCP_ERR_NOT_ENOUGH_MEMORY;
        } else {
            for (std::string &k : akeys) {
                if (!touch(k)) return DHCP_ERR_NOT_ENOUGH_MEMORY;
            }
        }
    }
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_DhcpAcquireParametersByBroadcast(WCHAR *AdapterName)
{
    return tt_DhcpAcquireParameters(AdapterName);
}

static WINAPI DWORD tt_DhcpReleaseParameters(WCHAR *AdapterName)
{
    std::vector<tt_net::ifc> list = tt_net::interfaces();
    std::string akey;
    if (AdapterName) {
        std::string a_utf8;
        if (!safe_read_wstr(AdapterName, a_utf8)) return DHCP_ERR_INVALID_PARAMETER;
        if (!a_utf8.empty()) {
            const tt_net::ifc *ifc = find_adapter_by_name(list, a_utf8);
            if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;
            akey = ascii_lower(ifc->name);
        }
    }
    std::vector<std::string> akeys;
    if (akey.empty()) {
        if (!tt::try_vec_grow(akeys, list.size())) return DHCP_ERR_NOT_ENOUGH_MEMORY;
        for (const tt_net::ifc &i : list) akeys.push_back(ascii_lower(i.name));
    }
    {
        tt::SysvScopedLock l(g_state_lock);
        auto mark = [&](std::string &k) -> bool {
            auto it = g_adapter4_state.find(k);
            if (it == g_adapter4_state.end()) {
                if (!tt::try_hash_insert_probe(g_adapter4_state)) return false;
                it = g_adapter4_state.emplace(std::move(k), adapter_dhcp4_state{}).first;
            }
            it->second.released = true;
            return true;
        };
        if (!akey.empty()) {
            if (!mark(akey)) return DHCP_ERR_NOT_ENOUGH_MEMORY;
        } else {
            for (std::string &k : akeys) {
                if (!mark(k)) return DHCP_ERR_NOT_ENOUGH_MEMORY;
            }
        }
    }
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_DhcpFallbackRefreshParams(WCHAR *AdapterName)
{
    if (!AdapterName) return DHCP_ERR_INVALID_PARAMETER;
    return tt_DhcpAcquireParameters(AdapterName);
}

static WINAPI DWORD tt_DhcpStaticRefreshParams(WCHAR *AdapterName)
{
    if (!AdapterName) return DHCP_ERR_INVALID_PARAMETER;
    return tt_DhcpAcquireParameters(AdapterName);
}

static WINAPI DWORD tt_DhcpRequestCachedParams(
    WCHAR *AdapterName, DHCPCAPI_PARAMS_ *Params, DWORD nParams, BYTE *Buffer, DWORD *pSize)
{
    DHCPCAPI_PARAMS_ARRAY_ empty_send = { 0, nullptr };
    DHCPCAPI_PARAMS_ARRAY_ recd = { nParams, Params };
    return do_dhcp4_request_params(DHCPCAPI_REQ_SYNCHRONOUS, nullptr, AdapterName, nullptr,
                                   empty_send, recd, Buffer, pSize, nullptr);
}

static WINAPI DWORD tt_DhcpPersistentRequestParams(
    WCHAR *AdapterName, DHCPCAPI_CLASSID_ *ClassId,
    DHCPCAPI_PARAMS_ *SendParams, DWORD nSendParams,
    DHCPCAPI_PARAMS_ *RecdParams, DWORD nRecdParams,
    WCHAR *RequestIdStr)
{
    if (!AdapterName || !RequestIdStr) return DHCP_ERR_INVALID_PARAMETER;
    std::string a_utf8, req_id;
    if (!safe_read_wstr(AdapterName, a_utf8) || a_utf8.empty() ||
        !safe_read_wstr(RequestIdStr, req_id) || req_id.empty())
        return DHCP_ERR_INVALID_PARAMETER;
    if (ClassId && !tt_mem_readable(ClassId, sizeof *ClassId))
        return DHCP_ERR_INVALID_PARAMETER;
    if (nSendParams > 0) {
        size_t sbytes = 0;
        if (!SendParams || !tt::checked_mul((size_t)nSendParams, sizeof(DHCPCAPI_PARAMS_), &sbytes) ||
            !tt_mem_readable(SendParams, sbytes))
            return DHCP_ERR_INVALID_PARAMETER;
    }
    if (nRecdParams > 0) {
        size_t rbytes = 0;
        if (!RecdParams || !tt::checked_mul((size_t)nRecdParams, sizeof(DHCPCAPI_PARAMS_), &rbytes) ||
            !tt_mem_readable(RecdParams, rbytes))
            return DHCP_ERR_INVALID_PARAMETER;
    }
    std::vector<tt_net::ifc> list = tt_net::interfaces();
    const tt_net::ifc *ifc = find_adapter_by_name(list, a_utf8);
    if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;

    std::string akey = ascii_lower(ifc->name);
    std::vector<ULONG> ids;
    if (nRecdParams > 0 && !tt::try_vec_grow(ids, nRecdParams)) return DHCP_ERR_NOT_ENOUGH_MEMORY;
    for (DWORD k = 0; k < nRecdParams; k++) ids.push_back(RecdParams[k].OptionId);

    tt::SysvScopedLock l(g_state_lock);
    auto it = std::find_if(g_persistent_reqs.begin(), g_persistent_reqs.end(),
                           [&](const persistent_req &pr) { return pr.adapter_key == akey && pr.req_id == req_id; });
    if (it != g_persistent_reqs.end()) it->option_ids = std::move(ids);
    else {
        if (!tt::try_vec_grow(g_persistent_reqs, g_persistent_reqs.size() + 1u))
            return DHCP_ERR_NOT_ENOUGH_MEMORY;
        g_persistent_reqs.push_back({ std::move(akey), std::move(req_id), std::move(ids) });
    }
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_DhcpDelPersistentRequestParams(WCHAR *AdapterName, WCHAR *RequestIdStr)
{
    return tt_DhcpUndoRequestParams(0, nullptr, AdapterName, RequestIdStr);
}

static WINAPI DWORD tt_DhcpNotifyConfigChangeEx(
    WCHAR *ServerName, WCHAR *AdapterName, BOOL IsNewIpAddress,
    DWORD IpIndex, DWORD IpAddress, DWORD SubnetMask, DWORD DhcpAction, DWORD Flags)
{
    (void)IsNewIpAddress;
    (void)IpIndex;
    (void)IpAddress;
    (void)SubnetMask;
    (void)Flags;
    if (ServerName) {
        std::string srv;
        if (!safe_read_wstr(ServerName, srv)) return DHCP_ERR_INVALID_PARAMETER;
    }
    if (!AdapterName || DhcpAction > 2) return DHCP_ERR_INVALID_PARAMETER;
    std::string a_utf8;
    if (!safe_read_wstr(AdapterName, a_utf8) || a_utf8.empty())
        return DHCP_ERR_INVALID_PARAMETER;

    std::vector<tt_net::ifc> list = tt_net::interfaces();
    const tt_net::ifc *ifc = find_adapter_by_name(list, a_utf8);
    if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;

    std::string akey = ascii_lower(ifc->name);
    std::string akey_copy;
    if (!tt::try_str_reserve(akey_copy, akey.size())) return DHCP_ERR_NOT_ENOUGH_MEMORY;
    akey_copy = akey;
    {
        tt::SysvScopedLock l(g_state_lock);
        auto it = g_adapter4_state.find(akey);
        if (it == g_adapter4_state.end()) {
            if (!tt::try_hash_insert_probe(g_adapter4_state))
                return DHCP_ERR_NOT_ENOUGH_MEMORY;
            it = g_adapter4_state.emplace(std::move(akey_copy), adapter_dhcp4_state{}).first;
        }
        adapter_dhcp4_state &st = it->second;
        if (DhcpAction == 1) st.dhcp_enabled = true;
        else if (DhcpAction == 2) st.dhcp_enabled = false;
        st.last_refresh = (int64_t)time(nullptr);
    }
    signal_param_events(akey);
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_DhcpNotifyConfigChange(
    WCHAR *ServerName, WCHAR *AdapterName, BOOL IsNewIpAddress,
    DWORD IpIndex, DWORD IpAddress, DWORD SubnetMask, DWORD DhcpAction)
{
    return tt_DhcpNotifyConfigChangeEx(ServerName, AdapterName, IsNewIpAddress,
                                       IpIndex, IpAddress, SubnetMask, DhcpAction, 0);
}

static WINAPI DWORD tt_DhcpNotifyMediaReconnected(WCHAR *AdapterName)
{
    std::string akey;
    if (AdapterName) {
        std::string a_utf8;
        if (!safe_read_wstr(AdapterName, a_utf8)) return DHCP_ERR_INVALID_PARAMETER;
        if (!a_utf8.empty()) {
            std::vector<tt_net::ifc> list = tt_net::interfaces();
            const tt_net::ifc *ifc = find_adapter_by_name(list, a_utf8);
            if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;
            akey = ascii_lower(ifc->name);
        }
    }
    signal_param_events(akey);
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_DhcpRemoveDNSRegistration(void)
{
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_DhcpHandlePnPEvent(
    DWORD Flags, DWORD Caller, WCHAR *AdapterName, void *PnPContext, void *Reserved)
{
    (void)Flags;
    (void)Caller;
    (void)PnPContext;
    if (Reserved != nullptr) return DHCP_ERR_INVALID_PARAMETER;
    if (AdapterName) {
        std::string a_utf8;
        if (!safe_read_wstr(AdapterName, a_utf8)) return DHCP_ERR_INVALID_PARAMETER;
    }
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_DhcpQueryHWInfo(
    DWORD AdapterIndex, DWORD *MediaType, DWORD *Mtu, DWORD *Speed)
{
    if (!AdapterIndex || !MediaType || !Mtu || !Speed) return DHCP_ERR_INVALID_PARAMETER;
    if (!tt_mem_writable(MediaType, sizeof(DWORD)) ||
        !tt_mem_writable(Mtu, sizeof(DWORD)) ||
        !tt_mem_writable(Speed, sizeof(DWORD)))
        return DHCP_ERR_INVALID_PARAMETER;

    std::vector<tt_net::ifc> list = tt_net::interfaces();
    const tt_net::ifc *ifc = nullptr;
    if (!tt_net::find_if(list, 0, AdapterIndex, &ifc))
        return DHCP_ERR_FILE_NOT_FOUND;

    *MediaType = (DWORD)ifc->iftype;
    *Mtu = (DWORD)(ifc->mtu > 0 ? ifc->mtu : 1500);
    *Speed = (DWORD)std::min<uint64_t>(ifc->speed, 0xFFFFFFFFu);
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_DhcpGetNotificationStatus(WCHAR *AdapterName, DWORD *StatusFlags)
{
    if (!StatusFlags || !tt_mem_writable(StatusFlags, sizeof(DWORD)))
        return DHCP_ERR_INVALID_PARAMETER;
    std::string akey;
    if (AdapterName) {
        std::string a_utf8;
        if (!safe_read_wstr(AdapterName, a_utf8)) return DHCP_ERR_INVALID_PARAMETER;
        if (!a_utf8.empty()) {
            std::vector<tt_net::ifc> list = tt_net::interfaces();
            const tt_net::ifc *ifc = find_adapter_by_name(list, a_utf8);
            if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;
            akey = ascii_lower(ifc->name);
        }
    }
    DWORD flags = 0;
    {
        tt::SysvScopedLock l(g_state_lock);
        for (const param_reg &r : g_param_regs) {
            if (akey.empty() || r.adapter_key.empty() || r.adapter_key == akey) {
                flags |= 1u;
                break;
            }
        }
    }
    *StatusFlags = flags;
    return DHCP_ERR_SUCCESS;
}

static WINAPI HANDLE tt_DhcpOpenGlobalEvent(void)
{
    return k32_create_event(TRUE, FALSE);
}

static WINAPI void tt_DhcpFreeMem(void *Buffer)
{
    dhcp_tracked_free(Buffer);
}

static WINAPI DWORD tt_DhcpRegisterOptions(
    WCHAR *AdapterName, BYTE *OptionList, DWORD OptionListSize, HANDLE *Handle)
{
    if (!Handle || !tt_mem_writable(Handle, sizeof(HANDLE)))
        return DHCP_ERR_INVALID_PARAMETER;
    if (OptionListSize > 0 && (!OptionList || !tt_mem_readable(OptionList, OptionListSize)))
        return DHCP_ERR_INVALID_PARAMETER;

    std::string akey;
    if (AdapterName) {
        std::string a_utf8;
        if (!safe_read_wstr(AdapterName, a_utf8)) return DHCP_ERR_INVALID_PARAMETER;
        if (!a_utf8.empty()) {
            std::vector<tt_net::ifc> list = tt_net::interfaces();
            const tt_net::ifc *ifc = find_adapter_by_name(list, a_utf8);
            if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;
            akey = ascii_lower(ifc->name);
        }
    }

    std::vector<ULONG> ids;
    if (OptionListSize > 0 && !tt::try_vec_grow(ids, OptionListSize))
        return DHCP_ERR_NOT_ENOUGH_MEMORY;
    for (DWORD k = 0; k < OptionListSize; k++) ids.push_back(OptionList[k]);
    HANDLE ev = k32_create_event(TRUE, FALSE);
    if (!ev) return DHCP_ERR_NOT_ENOUGH_MEMORY;
    tt::Ref ev_obj = tt::handle(ev, TT_OBJ_EVENT);
    tt::Ref pin(ev_obj && tt_object_try_ref(ev_obj.get()) ? ev_obj.get() : nullptr);

    {
        tt::SysvScopedLock l(g_state_lock);
        if (!tt::try_vec_grow(g_param_regs, g_param_regs.size() + 1u)) {
            l.unlock();
            if (ev_obj) tt_handle_close_if(ev, ev_obj.get());
            return DHCP_ERR_NOT_ENOUGH_MEMORY;
        }
        g_param_regs.push_back({ ev, std::move(ev_obj), std::move(akey), std::move(ids) });
    }
    if (!tt_poke(Handle, ev)) {
        tt::Ref drop_obj;
        bool erased = false;
        {
            tt::SysvScopedLock l(g_state_lock);
            for (auto it = g_param_regs.begin(); it != g_param_regs.end(); ++it) {
                if (it->event == ev && it->ev_obj.get() == pin.get()) { drop_obj = std::move(it->ev_obj); g_param_regs.erase(it); erased = true; break; }
            }
        }
        if (erased && drop_obj) tt_handle_close_if(ev, drop_obj.get());
        return DHCP_ERR_INVALID_PARAMETER;
    }
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_DhcpDeRegisterOptions(HANDLE Event)
{
    return tt_DhcpDeRegisterParamChange(DHCPCAPI_DEREG_HANDLE_EVENT, nullptr, Event);
}

static WINAPI DWORD tt_DhcpRequestOptions(
    WCHAR *AdapterName, BYTE *OptionList, DWORD OptionListSize,
    BYTE **ReturnBuffer, DWORD *ReturnBufferSize, DWORD *LastUpdated, DWORD *Flags)
{
    if (!AdapterName || !ReturnBuffer || !ReturnBufferSize) return DHCP_ERR_INVALID_PARAMETER;
    if (!tt_mem_writable(ReturnBuffer, sizeof(BYTE *)) ||
        !tt_mem_writable(ReturnBufferSize, sizeof(DWORD)))
        return DHCP_ERR_INVALID_PARAMETER;
    if (LastUpdated && !tt_mem_writable(LastUpdated, sizeof(DWORD))) return DHCP_ERR_INVALID_PARAMETER;
    if (Flags && !tt_mem_writable(Flags, sizeof(DWORD))) return DHCP_ERR_INVALID_PARAMETER;
    if (OptionListSize > 0 && (!OptionList || !tt_mem_readable(OptionList, OptionListSize)))
        return DHCP_ERR_INVALID_PARAMETER;

    if (!tt_poke(ReturnBuffer, (BYTE *)nullptr) || !tt_poke(ReturnBufferSize, (DWORD)0))
        return DHCP_ERR_INVALID_PARAMETER;

    std::string a_utf8;
    if (!safe_read_wstr(AdapterName, a_utf8) || a_utf8.empty())
        return DHCP_ERR_INVALID_PARAMETER;

    std::vector<tt_net::ifc> list = tt_net::interfaces();
    const tt_net::ifc *ifc = find_adapter_by_name(list, a_utf8);
    if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;

    resolv_info res = parse_resolv_conf();
    std::vector<BYTE> out;
    for (DWORD k = 0; k < OptionListSize; k++) {
        BYTE opt = OptionList[k];
        std::vector<BYTE> val;
        if (!resolve_dhcp4_option(*ifc, res, opt, false, val))
            return DHCP_ERR_NOT_ENOUGH_MEMORY;
        if (!val.empty() && val.size() <= 255) {
            size_t add = 2u + val.size();
            if (add > SIZE_MAX - out.size() || !tt::try_vec_grow(out, out.size() + add))
                return DHCP_ERR_NOT_ENOUGH_MEMORY;
            out.push_back(opt);
            out.push_back((BYTE)val.size());
            out.insert(out.end(), val.begin(), val.end());
        }
    }
    BYTE *buf = nullptr;
    if (!out.empty()) {
        buf = (BYTE *)dhcp_tracked_alloc(out.size());
        if (!buf) return DHCP_ERR_NOT_ENOUGH_MEMORY;
        memcpy(buf, out.data(), out.size());
        if (!tt_poke(ReturnBuffer, buf) || !tt_poke(ReturnBufferSize, (DWORD)out.size())) {
            (void)tt_poke(ReturnBuffer, (BYTE *)nullptr);
            (void)tt_poke(ReturnBufferSize, (DWORD)0);
            dhcp_tracked_free(buf);
            return DHCP_ERR_INVALID_PARAMETER;
        }
    }
    DWORD now = (DWORD)time(nullptr);
    if ((LastUpdated && !tt_poke(LastUpdated, now)) || (Flags && !tt_poke(Flags, (DWORD)0))) {
        if (buf) {
            (void)tt_poke(ReturnBuffer, (BYTE *)nullptr);
            (void)tt_poke(ReturnBufferSize, (DWORD)0);
            dhcp_tracked_free(buf);
        }
        return DHCP_ERR_INVALID_PARAMETER;
    }
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_DhcpRegisterConnectionStateNotification(
    WCHAR *AdapterName, void *Callback, HANDLE *Handle)
{
    if (!Callback || !Handle || !tt_mem_writable(Handle, sizeof(HANDLE)))
        return DHCP_ERR_INVALID_PARAMETER;
    std::string akey;
    if (AdapterName) {
        std::string a_utf8;
        if (!safe_read_wstr(AdapterName, a_utf8)) return DHCP_ERR_INVALID_PARAMETER;
        if (!a_utf8.empty()) {
            std::vector<tt_net::ifc> list = tt_net::interfaces();
            const tt_net::ifc *ifc = find_adapter_by_name(list, a_utf8);
            if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;
            akey = ascii_lower(ifc->name);
        }
    }
    HANDLE h;
    {
        tt::SysvScopedLock l(g_state_lock);
        if (!tt::try_vec_grow(g_conn_regs, g_conn_regs.size() + 1u))
            return DHCP_ERR_NOT_ENOUGH_MEMORY;
        h = (HANDLE)(g_next_conn_handle += 2);
        g_conn_regs.push_back({ h, std::move(akey), Callback });
    }
    if (!tt_poke(Handle, h)) {
        tt::SysvScopedLock l(g_state_lock);
        for (auto it = g_conn_regs.begin(); it != g_conn_regs.end(); ++it) {
            if (it->handle == h) { g_conn_regs.erase(it); break; }
        }
        return DHCP_ERR_INVALID_PARAMETER;
    }
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_DhcpDeRegisterConnectionStateNotification(WCHAR *AdapterName, HANDLE Handle)
{
    if (!Handle) return DHCP_ERR_INVALID_PARAMETER;
    if (AdapterName) {
        std::string a_utf8;
        if (!safe_read_wstr(AdapterName, a_utf8)) return DHCP_ERR_INVALID_PARAMETER;
    }
    tt::SysvScopedLock l(g_state_lock);
    for (auto it = g_conn_regs.begin(); it != g_conn_regs.end(); ++it) {
        if (it->handle == Handle) {
            g_conn_regs.erase(it);
            return DHCP_ERR_SUCCESS;
        }
    }
    return DHCP_ERR_NOT_FOUND;
}

static WINAPI DWORD tt_DhcpLeaseIpAddress(
    DWORD AdapterIpAddress, DHCP_CLIENT_UID_ *ClientUID, DWORD DesiredIpAddress,
    DHCP_OPTION_LIST_ *OptionList, DHCP_LEASE_INFO_ **LeaseInfo, DHCP_OPTION_INFO_ **OptionInfo)
{
    return do_dhcp4_lease_ip(AdapterIpAddress, ClientUID, DesiredIpAddress,
                             OptionList, LeaseInfo, OptionInfo);
}

static WINAPI DWORD tt_DhcpLeaseIpAddressEx(
    DWORD AdapterIpAddress, DHCP_CLIENT_UID_ *ClientUID, DWORD DesiredIpAddress,
    DHCP_OPTION_LIST_ *OptionList, DHCP_LEASE_INFO_ **LeaseInfo, DHCP_OPTION_INFO_ **OptionInfo,
    void *Reserved, BOOL IsLocal)
{
    (void)Reserved;
    (void)IsLocal;
    return do_dhcp4_lease_ip(AdapterIpAddress, ClientUID, DesiredIpAddress,
                             OptionList, LeaseInfo, OptionInfo);
}

static WINAPI DWORD tt_DhcpRenewIpAddressLease(
    DWORD AdapterIpAddress, DHCP_LEASE_INFO_ *LeaseInfo,
    DHCP_OPTION_LIST_ *OptionList, DHCP_OPTION_INFO_ **OptionInfo)
{
    return do_dhcp4_renew_lease(AdapterIpAddress, LeaseInfo, OptionList, OptionInfo);
}

static WINAPI DWORD tt_DhcpRenewIpAddressLeaseEx(
    DWORD AdapterIpAddress, DHCP_LEASE_INFO_ *LeaseInfo,
    DHCP_OPTION_LIST_ *OptionList, DHCP_OPTION_INFO_ **OptionInfo,
    void *Reserved, BOOL IsLocal)
{
    (void)Reserved;
    (void)IsLocal;
    return do_dhcp4_renew_lease(AdapterIpAddress, LeaseInfo, OptionList, OptionInfo);
}

static WINAPI DWORD tt_DhcpReleaseIpAddressLease(DWORD AdapterIpAddress, DHCP_LEASE_INFO_ *LeaseInfo)
{
    return do_dhcp4_release_lease(AdapterIpAddress, LeaseInfo);
}

static WINAPI DWORD tt_DhcpReleaseIpAddressLeaseEx(
    DWORD AdapterIpAddress, DHCP_LEASE_INFO_ *LeaseInfo, void *Reserved, BOOL IsLocal)
{
    (void)Reserved;
    (void)IsLocal;
    return do_dhcp4_release_lease(AdapterIpAddress, LeaseInfo);
}

static WINAPI DWORD tt_DhcpSetMSFTVendorSpecificOptions(
    WCHAR *AdapterName, BYTE *OptionList, DWORD OptionListSize,
    DWORD VendorClassLen, BYTE *VendorClass, DWORD Flags)
{
    (void)Flags;
    if (!AdapterName) return DHCP_ERR_INVALID_PARAMETER;
    if (OptionListSize > 0 && (!OptionList || !tt_mem_readable(OptionList, OptionListSize)))
        return DHCP_ERR_INVALID_PARAMETER;
    if (VendorClassLen > 0 && (!VendorClass || !tt_mem_readable(VendorClass, VendorClassLen)))
        return DHCP_ERR_INVALID_PARAMETER;

    std::string a_utf8;
    if (!safe_read_wstr(AdapterName, a_utf8) || a_utf8.empty())
        return DHCP_ERR_INVALID_PARAMETER;

    std::vector<tt_net::ifc> list = tt_net::interfaces();
    const tt_net::ifc *ifc = find_adapter_by_name(list, a_utf8);
    if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;

    std::string akey = ascii_lower(ifc->name);
    std::vector<BYTE> opts;
    if (OptionListSize > 0) {
        if (!tt::try_alloc_probe(OptionListSize)) return DHCP_ERR_NOT_ENOUGH_MEMORY;
        opts.resize(OptionListSize);
        if (!tt_peek_copy(opts.data(), OptionList, OptionListSize))
            return DHCP_ERR_INVALID_PARAMETER;
    }
    {
        tt::SysvScopedLock l(g_state_lock);
        if (!opts.empty())
            g_adapter4_state[akey].msft_vendor_opts = std::move(opts);
        else
            g_adapter4_state[akey].msft_vendor_opts.clear();
    }
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_DhcpGetDhcpServicedConnctions(
    WCHAR ***ConnectionNames, DWORD *Count, DWORD *Reserved)
{
    if (Reserved && !tt_mem_writable(Reserved, sizeof(DWORD))) return DHCP_ERR_INVALID_PARAMETER;
    if (!ConnectionNames || !Count ||
        !tt_mem_writable(ConnectionNames, sizeof(WCHAR **)) ||
        !tt_mem_writable(Count, sizeof(DWORD)))
        return DHCP_ERR_INVALID_PARAMETER;

    if (!tt_poke(ConnectionNames, (WCHAR **)nullptr) || !tt_poke(Count, (DWORD)0))
        return DHCP_ERR_INVALID_PARAMETER;

    std::vector<tt_net::ifc> list = tt_net::interfaces();
    std::vector<std::u16string> names;
    for (const tt_net::ifc &i : list) {
        if (i.iftype == 24 || i.v4.empty()) continue;
        std::string g = tt_net::guid_str(tt_net::guid_of(i.name));
        int wl = tt_utf8_to_utf16(g.c_str(), (int)g.size(), nullptr, 0);
        if (wl <= 0) continue;
        std::u16string u16((size_t)wl, 0);
        tt_utf8_to_utf16(g.c_str(), (int)g.size(), (WCHAR *)&u16[0], wl);
        names.push_back(std::move(u16));
    }
    if (names.empty()) {
        for (const tt_net::ifc &i : list) {
            if (i.v4.empty()) continue;
            std::string g = tt_net::guid_str(tt_net::guid_of(i.name));
            int wl = tt_utf8_to_utf16(g.c_str(), (int)g.size(), nullptr, 0);
            if (wl <= 0) continue;
            std::u16string u16((size_t)wl, 0);
            tt_utf8_to_utf16(g.c_str(), (int)g.size(), (WCHAR *)&u16[0], wl);
            names.push_back(std::move(u16));
        }
    }
    if (names.empty()) return DHCP_ERR_SUCCESS;

    size_t ptr_bytes = 0, total_bytes = 0;
    if (!tt::checked_mul(names.size(), sizeof(WCHAR *), &ptr_bytes)) return DHCP_ERR_OUTOFMEMORY;
    total_bytes = ptr_bytes;
    for (const std::u16string &s : names) {
        size_t sb = 0;
        if (!tt::checked_mul(s.size() + 1, sizeof(WCHAR), &sb) ||
            !tt::checked_add(total_bytes, sb, &total_bytes))
            return DHCP_ERR_OUTOFMEMORY;
    }

    BYTE *blk = (BYTE *)dhcp_tracked_alloc(total_bytes);
    if (!blk) return DHCP_ERR_NOT_ENOUGH_MEMORY;

    WCHAR **ptrs = (WCHAR **)blk;
    BYTE *str_dst = blk + ptr_bytes;
    for (size_t k = 0; k < names.size(); k++) {
        ptrs[k] = (WCHAR *)str_dst;
        size_t sb = (names[k].size() + 1) * sizeof(WCHAR);
        memcpy(str_dst, names[k].c_str(), names[k].size() * sizeof(WCHAR));
        ((WCHAR *)str_dst)[names[k].size()] = 0;
        str_dst += sb;
    }

    if (!tt_poke(ConnectionNames, ptrs) || !tt_poke(Count, (DWORD)names.size())) {
        (void)tt_poke(ConnectionNames, (WCHAR **)nullptr);
        (void)tt_poke(Count, (DWORD)0);
        dhcp_tracked_free(blk);
        return DHCP_ERR_INVALID_PARAMETER;
    }
    return DHCP_ERR_SUCCESS;
}

static WINAPI void tt_ServiceMain(DWORD argc, WCHAR **argv)
{
    static const char16_t def_name[] = u"Dhcp";
    tt_svchost_service_main(def_name, argc, argv);
}

/* ================================================================== MADCAP APIs (dhcpcsvc.dll) */

static WINAPI DWORD tt_McastApiStartup(DWORD *Version)
{
    if (!Version || !tt_mem_writable(Version, sizeof(DWORD)))
        return DHCP_ERR_INVALID_PARAMETER;
    if (*Version == 0) {
        *Version = MCAST_API_VERSION_1_;
    } else if (*Version != MCAST_API_VERSION_1_) {
        *Version = MCAST_API_VERSION_1_;
        return DHCP_ERR_NOT_SUPPORTED;
    }
    {
        tt::ScopedLock l(g_state_lock);
        g_mcast_init_ref++;
    }
    tt_set_last_error(0);
    return DHCP_ERR_SUCCESS;
}

static WINAPI void tt_McastApiCleanup(void)
{
    tt::ScopedLock l(g_state_lock);
    if (g_mcast_init_ref > 0) g_mcast_init_ref--;
}

static WINAPI DWORD tt_McastGenUID(MCAST_CLIENT_UID_ *pRequestID)
{
    MCAST_CLIENT_UID_ req{};
    if (!pRequestID || !tt_mem_writable(pRequestID, sizeof *pRequestID) ||
        !tt_peek_copy(&req, pRequestID, sizeof req) || !req.ClientUID)
        return DHCP_ERR_INVALID_PARAMETER;
    if (req.ClientUIDLength < MCAST_CLIENT_ID_LEN_) {
        pRequestID->ClientUIDLength = MCAST_CLIENT_ID_LEN_;
        return DHCP_ERR_INSUFFICIENT_BUFFER;
    }
    if (!tt_mem_writable(req.ClientUID, MCAST_CLIENT_ID_LEN_))
        return DHCP_ERR_INVALID_PARAMETER;
    if (!fill_random_bytes(req.ClientUID, MCAST_CLIENT_ID_LEN_))
        return DHCP_ERR_NOT_ENOUGH_MEMORY;
    pRequestID->ClientUIDLength = MCAST_CLIENT_ID_LEN_;
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_McastEnumerateScopes(
    USHORT AddrFamily, BOOL ReQuery, MCAST_SCOPE_ENTRY_ *pScopeList,
    DWORD *pScopeLen, DWORD *pScopeCount)
{
    (void)ReQuery;
    bool is_v4 = (AddrFamily == AF_INET);
    bool is_v6 = (AddrFamily == tt_net::WS_AF_INET6_);
    if (!is_v4 && !is_v6) return DHCP_ERR_INVALID_PARAMETER;
    if (!pScopeLen || !pScopeCount ||
        !tt_mem_writable(pScopeLen, sizeof(DWORD)) ||
        !tt_mem_writable(pScopeCount, sizeof(DWORD)))
        return DHCP_ERR_INVALID_PARAMETER;

    struct scope_tmp {
        MCAST_SCOPE_ENTRY_ entry;
        std::u16string desc;
    };
    std::vector<scope_tmp> scopes;
    std::vector<tt_net::ifc> list = tt_net::interfaces();

    auto add_scope_for = [&](const tt_net::ifc &i, uint32_t idx_num) {
        scope_tmp st = {};
        if (is_v4) {
            if (i.v4.empty() || i.v4[0].a.ss_family != AF_INET) return;
            DWORD ip = ((const sockaddr_in *)&i.v4[0].a)->sin_addr.s_addr;
            DWORD srv = (!i.gw4.empty() && i.gw4[0].ss_family == AF_INET)
                            ? ((const sockaddr_in *)&i.gw4[0])->sin_addr.s_addr : ip;
            /* RFC 2365 administratively-scoped 239.255.X.1 - 239.255.X.254 */
            uint8_t subnet = (uint8_t)(idx_num & 0xFF);
            st.entry.ScopeCtx.ScopeID.IpAddrV4 = htonl(0xEFFF0001u | ((uint32_t)subnet << 8));
            st.entry.ScopeCtx.Interface.IpAddrV4 = ip;
            st.entry.ScopeCtx.ServerID.IpAddrV4 = srv;
            st.entry.LastAddr.IpAddrV4 = htonl(0xEFFF00FEu | ((uint32_t)subnet << 8));
        } else {
            if (i.v6.empty() || i.v6[0].a.ss_family != AF_INET6) return;
            const uint8_t *a6 = ((const sockaddr_in6 *)&i.v6[0].a)->sin6_addr.s6_addr;
            const uint8_t *s6 = (!i.gw6.empty() && i.gw6[0].ss_family == AF_INET6)
                                    ? ((const sockaddr_in6 *)&i.gw6[0])->sin6_addr.s6_addr : a6;
            BYTE start6[16] = { 0xff, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, (BYTE)(idx_num & 0xFF), 0x01 };
            BYTE end6[16]   = { 0xff, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, (BYTE)(idx_num & 0xFF), 0xfe };
            memcpy(st.entry.ScopeCtx.ScopeID.IpAddrV6, start6, 16);
            memcpy(st.entry.ScopeCtx.Interface.IpAddrV6, a6, 16);
            memcpy(st.entry.ScopeCtx.ServerID.IpAddrV6, s6, 16);
            memcpy(st.entry.LastAddr.IpAddrV6, end6, 16);
        }
        st.entry.TTL = 1;
        std::string label = std::string(is_v4 ? "Local Multicast Scope (" : "Local IPv6 Multicast Scope (") + i.name + ")";
        int wl = tt_utf8_to_utf16(label.c_str(), (int)label.size(), nullptr, 0);
        if (wl > 0) {
            st.desc.resize((size_t)wl);
            tt_utf8_to_utf16(label.c_str(), (int)label.size(), (WCHAR *)&st.desc[0], wl);
        }
        scopes.push_back(std::move(st));
    };

    uint32_t seq = 0;
    for (const tt_net::ifc &i : list) {
        if (i.iftype == 24) continue;
        add_scope_for(i, seq++);
    }
    if (scopes.empty()) {
        for (const tt_net::ifc &i : list) add_scope_for(i, seq++);
    }

    size_t entries_bytes = 0, total_bytes = 0;
    if (!tt::checked_mul(scopes.size(), sizeof(MCAST_SCOPE_ENTRY_), &entries_bytes))
        return DHCP_ERR_OUTOFMEMORY;
    total_bytes = entries_bytes;
    for (const scope_tmp &st : scopes) {
        size_t db = 0;
        if (!tt::checked_mul(st.desc.size() + 1, sizeof(WCHAR), &db) ||
            !tt::checked_add(total_bytes, db, &total_bytes) ||
            total_bytes > 0x7FFFFFFFu)
            return DHCP_ERR_OUTOFMEMORY;
    }

    *pScopeCount = (DWORD)scopes.size();
    DWORD cap = *pScopeLen;
    if (!pScopeList || cap < (DWORD)total_bytes) {
        *pScopeLen = (DWORD)total_bytes;
        return DHCP_ERR_MORE_DATA;
    }
    if (total_bytes > 0 && !tt_mem_writable(pScopeList, total_bytes))
        return DHCP_ERR_INVALID_PARAMETER;

    BYTE *base = (BYTE *)pScopeList;
    BYTE *str_dst = base + entries_bytes;
    for (size_t k = 0; k < scopes.size(); k++) {
        MCAST_SCOPE_ENTRY_ e = scopes[k].entry;
        size_t chars = scopes[k].desc.size();
        size_t bytes = chars * sizeof(WCHAR);
        memcpy(str_dst, scopes[k].desc.c_str(), bytes);
        ((WCHAR *)str_dst)[chars] = 0;
        e.ScopeDesc.Length = (USHORT)bytes;
        e.ScopeDesc.MaximumLength = (USHORT)(bytes + sizeof(WCHAR));
        e.ScopeDesc.Buffer = (WCHAR *)str_dst;
        memcpy(base + k * sizeof(MCAST_SCOPE_ENTRY_), &e, sizeof e);
        str_dst += bytes + sizeof(WCHAR);
    }
    *pScopeLen = (DWORD)total_bytes;
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_McastRequestAddress(
    USHORT AddrFamily, MCAST_CLIENT_UID_ *pRequestID, MCAST_SCOPE_CTX_ *pScopeCtx,
    MCAST_LEASE_REQUEST_ *pAddrRequest, MCAST_LEASE_RESPONSE_ *pAddrResponse)
{
    bool is_v4 = (AddrFamily == AF_INET);
    bool is_v6 = (AddrFamily == tt_net::WS_AF_INET6_);
    if (!is_v4 && !is_v6) return DHCP_ERR_INVALID_PARAMETER;
    if (!pRequestID || !pScopeCtx || !pAddrRequest || !pAddrResponse)
        return DHCP_ERR_INVALID_PARAMETER;
    MCAST_CLIENT_UID_ req_id = {};
    MCAST_SCOPE_CTX_ scope_ctx = {};
    MCAST_LEASE_REQUEST_ addr_req = {};
    MCAST_LEASE_RESPONSE_ addr_resp = {};
    if (!tt_peek_copy(&req_id, pRequestID, sizeof req_id) ||
        !tt_peek_copy(&scope_ctx, pScopeCtx, sizeof scope_ctx) ||
        !tt_peek_copy(&addr_req, pAddrRequest, sizeof addr_req) ||
        !tt_peek_copy(&addr_resp, pAddrResponse, sizeof addr_resp) ||
        !tt_mem_writable(pAddrResponse, sizeof *pAddrResponse))
        return DHCP_ERR_INVALID_PARAMETER;
    if (req_id.ClientUIDLength == 0 || req_id.ClientUIDLength > 256 || !req_id.ClientUID)
        return DHCP_ERR_INVALID_PARAMETER;
    std::vector<BYTE> uid;
    if (!tt::try_vec_grow(uid, req_id.ClientUIDLength)) return DHCP_ERR_NOT_ENOUGH_MEMORY;
    uid.resize(req_id.ClientUIDLength);
    if (!tt_peek_copy(uid.data(), req_id.ClientUID, req_id.ClientUIDLength))
        return DHCP_ERR_INVALID_PARAMETER;

    WORD req_count = addr_req.AddrCount;
    WORD max_count = is_v4 ? 254u : 256u;
    if (req_count == 0 || req_count > max_count || addr_req.MinAddrCount > req_count)
        return DHCP_ERR_INVALID_PARAMETER;
    size_t addr_sz = is_v4 ? 4u : 16u;
    size_t buf_bytes = (size_t)req_count * addr_sz;
    if (!addr_resp.pAddrBuf || !tt_mem_writable(addr_resp.pAddrBuf, buf_bytes))
        return DHCP_ERR_INVALID_PARAMETER;

    LONG now = (LONG)time(nullptr);
    LONG start = addr_req.LeaseStartTime > now ? addr_req.LeaseStartTime : now;
    DWORD dur = addr_req.LeaseDuration ? addr_req.LeaseDuration : 3600u;
    if (dur > 86400u * 30u) dur = 86400u * 30u;
    int64_t end64 = (int64_t)start + (int64_t)dur;
    LONG end = end64 > INT32_MAX ? INT32_MAX : (LONG)end64;

    std::vector<BYTE> addrs;
    if (!tt::try_vec_grow(addrs, buf_bytes)) return DHCP_ERR_NOT_ENOUGH_MEMORY;
    addrs.assign(buf_bytes, 0);
    BYTE first[16] = {};
    {
        tt::SysvScopedLock l(g_state_lock);
        if (!tt::try_vec_grow(g_mcast_leases, g_mcast_leases.size() + 1u))
            return DHCP_ERR_NOT_ENOUGH_MEMORY;
        if (is_v4) {
            uint32_t scope_base = ntohl(scope_ctx.ScopeID.IpAddrV4);
            if ((scope_base & 0xF0000000u) != 0xE0000000u) scope_base = 0xEFFF0001u;
            uint32_t base_net = (scope_base & 0xFFFFFF00u);
            uint32_t host = g_mcast_next_v4_host;
            if (host == 0 || host + req_count - 1u > 254u) host = 1;
            g_mcast_next_v4_host = (host + req_count <= 254u) ? (host + req_count) : 1u;
            for (WORD k = 0; k < req_count; k++) {
                uint32_t a = htonl(base_net | (host + k));
                memcpy(addrs.data() + (size_t)k * 4, &a, 4);
            }
            memcpy(first, addrs.data(), 4);
        } else {
            BYTE base6[16];
            memcpy(base6, scope_ctx.ScopeID.IpAddrV6, 16);
            if (base6[0] != 0xff) {
                memset(base6, 0, 16);
                base6[0] = 0xff; base6[1] = 0x05; base6[13] = 0x01;
            }
            uint32_t host = g_mcast_next_v6_host;
            if (host == 0 || host + req_count > 0xFFFEu) host = 1;
            g_mcast_next_v6_host = (host + req_count <= 0xFFFEu) ? (host + req_count) : 1u;
            for (WORD k = 0; k < req_count; k++) {
                uint32_t h = host + k;
                BYTE cur[16];
                memcpy(cur, base6, 16);
                cur[14] = (BYTE)((h >> 8) & 0xFF);
                cur[15] = (BYTE)(h & 0xFF);
                memcpy(addrs.data() + (size_t)k * 16, cur, 16);
            }
            memcpy(first, addrs.data(), 16);
        }

        uint64_t my_id = ++g_mcast_lease_seq;
        active_mcast_lease rec = {};
        rec.id = my_id;
        rec.family = AddrFamily;
        rec.uid = std::move(uid);
        memcpy(rec.first_addr, first, 16);
        rec.count = req_count;
        rec.start_time = start;
        rec.end_time = end;
        rec.server_addr = scope_ctx.ServerID;
        g_mcast_leases.push_back(std::move(rec));
        l.unlock();

        if (!tt_poke_copy(addr_resp.pAddrBuf, addrs.data(), buf_bytes) ||
            !tt_poke(&pAddrResponse->LeaseStartTime, start) ||
            !tt_poke(&pAddrResponse->LeaseEndTime, end) ||
            !tt_poke_copy(&pAddrResponse->ServerAddress, &scope_ctx.ServerID, sizeof scope_ctx.ServerID) ||
            !tt_poke_copy(&pAddrResponse->AddrCount, &req_count, sizeof req_count)) {
            tt::SysvScopedLock rb(g_state_lock);
            for (auto it = g_mcast_leases.begin(); it != g_mcast_leases.end(); ++it) {
                if (it->id == my_id) { g_mcast_leases.erase(it); break; }
            }
            return DHCP_ERR_INVALID_PARAMETER;
        }
    }
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_McastRenewAddress(
    USHORT AddrFamily, MCAST_CLIENT_UID_ *pRequestID,
    MCAST_LEASE_REQUEST_ *pRenewRequest, MCAST_LEASE_RESPONSE_ *pRenewResponse)
{
    bool is_v4 = (AddrFamily == AF_INET);
    bool is_v6 = (AddrFamily == tt_net::WS_AF_INET6_);
    if (!is_v4 && !is_v6) return DHCP_ERR_INVALID_PARAMETER;
    if (!pRequestID || !pRenewRequest || !pRenewResponse) return DHCP_ERR_INVALID_PARAMETER;
    MCAST_CLIENT_UID_ req_id = {};
    MCAST_LEASE_REQUEST_ renew_req = {};
    MCAST_LEASE_RESPONSE_ renew_resp = {};
    if (!tt_peek_copy(&req_id, pRequestID, sizeof req_id) ||
        !tt_peek_copy(&renew_req, pRenewRequest, sizeof renew_req) ||
        !tt_peek_copy(&renew_resp, pRenewResponse, sizeof renew_resp) ||
        !tt_mem_writable(pRenewResponse, sizeof *pRenewResponse))
        return DHCP_ERR_INVALID_PARAMETER;
    if (req_id.ClientUIDLength == 0 || req_id.ClientUIDLength > 256 || !req_id.ClientUID)
        return DHCP_ERR_INVALID_PARAMETER;
    std::vector<BYTE> uid;
    if (!tt::try_vec_grow(uid, req_id.ClientUIDLength)) return DHCP_ERR_NOT_ENOUGH_MEMORY;
    uid.resize(req_id.ClientUIDLength);
    if (!tt_peek_copy(uid.data(), req_id.ClientUID, req_id.ClientUIDLength))
        return DHCP_ERR_INVALID_PARAMETER;

    WORD cnt = renew_req.AddrCount;
    if (cnt == 0) return DHCP_ERR_INVALID_PARAMETER;
    size_t addr_sz = is_v4 ? 4u : 16u;
    size_t buf_bytes = (size_t)cnt * addr_sz;
    if (!renew_req.pAddrBuf || !tt_mem_readable(renew_req.pAddrBuf, buf_bytes) ||
        !renew_resp.pAddrBuf || !tt_mem_writable(renew_resp.pAddrBuf, buf_bytes))
        return DHCP_ERR_INVALID_PARAMETER;
    std::vector<BYTE> req_addrs;
    if (!tt::try_vec_grow(req_addrs, buf_bytes)) return DHCP_ERR_NOT_ENOUGH_MEMORY;
    req_addrs.resize(buf_bytes);
    if (!tt_peek_copy(req_addrs.data(), renew_req.pAddrBuf, buf_bytes)) return DHCP_ERR_INVALID_PARAMETER;

    LONG now = (LONG)time(nullptr);
    DWORD dur = renew_req.LeaseDuration ? renew_req.LeaseDuration : 3600u;
    if (dur > 86400u * 30u) dur = 86400u * 30u;
    int64_t end64 = (int64_t)now + (int64_t)dur;
    LONG end = end64 > INT32_MAX ? INT32_MAX : (LONG)end64;
    IPNG_ADDRESS_ srv = {};
    uint64_t matched_id = 0;
    LONG old_start = 0, old_end = 0;
    {
        tt::SysvScopedLock l(g_state_lock);
        bool found = false;
        for (active_mcast_lease &rec : g_mcast_leases) {
            if (rec.family == AddrFamily &&
                rec.uid.size() == uid.size() &&
                !memcmp(rec.uid.data(), uid.data(), rec.uid.size()) &&
                !memcmp(rec.first_addr, req_addrs.data(), addr_sz)) {
                matched_id = rec.id;
                old_start = rec.start_time;
                old_end = rec.end_time;
                rec.start_time = now;
                rec.end_time = end;
                srv = rec.server_addr;
                found = true;
                break;
            }
        }
        if (!found) return DHCP_ERR_NOT_FOUND;
    }

    if (!tt_poke_copy(renew_resp.pAddrBuf, req_addrs.data(), buf_bytes) ||
        !tt_poke(&pRenewResponse->LeaseStartTime, now) ||
        !tt_poke(&pRenewResponse->LeaseEndTime, end) ||
        !tt_poke_copy(&pRenewResponse->ServerAddress, &srv, sizeof srv) ||
        !tt_poke_copy(&pRenewResponse->AddrCount, &cnt, sizeof cnt)) {
        tt::SysvScopedLock rb(g_state_lock);
        for (active_mcast_lease &rec : g_mcast_leases) {
            if (rec.id == matched_id) {
                rec.start_time = old_start;
                rec.end_time = old_end;
                break;
            }
        }
        return DHCP_ERR_INVALID_PARAMETER;
    }
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_McastReleaseAddress(
    USHORT AddrFamily, MCAST_CLIENT_UID_ *pRequestID, MCAST_LEASE_REQUEST_ *pReleaseRequest)
{
    bool is_v4 = (AddrFamily == AF_INET);
    bool is_v6 = (AddrFamily == tt_net::WS_AF_INET6_);
    if (!is_v4 && !is_v6) return DHCP_ERR_INVALID_PARAMETER;
    if (!pRequestID || !pReleaseRequest) return DHCP_ERR_INVALID_PARAMETER;
    MCAST_CLIENT_UID_ req_id = {};
    MCAST_LEASE_REQUEST_ rel_req = {};
    if (!tt_peek_copy(&req_id, pRequestID, sizeof req_id) ||
        !tt_peek_copy(&rel_req, pReleaseRequest, sizeof rel_req))
        return DHCP_ERR_INVALID_PARAMETER;
    if (req_id.ClientUIDLength == 0 || req_id.ClientUIDLength > 256 || !req_id.ClientUID)
        return DHCP_ERR_INVALID_PARAMETER;
    std::vector<BYTE> uid;
    if (!tt::try_vec_grow(uid, req_id.ClientUIDLength)) return DHCP_ERR_NOT_ENOUGH_MEMORY;
    uid.resize(req_id.ClientUIDLength);
    if (!tt_peek_copy(uid.data(), req_id.ClientUID, req_id.ClientUIDLength))
        return DHCP_ERR_INVALID_PARAMETER;

    size_t addr_sz = is_v4 ? 4u : 16u;
    BYTE first_addr[16] = {};
    if (rel_req.AddrCount == 0 || !rel_req.pAddrBuf ||
        !tt_peek_copy(first_addr, rel_req.pAddrBuf, addr_sz))
        return DHCP_ERR_INVALID_PARAMETER;

    tt::SysvScopedLock l(g_state_lock);
    for (auto it = g_mcast_leases.begin(); it != g_mcast_leases.end(); ++it) {
        if (it->family == AddrFamily &&
            it->uid.size() == uid.size() &&
            !memcmp(it->uid.data(), uid.data(), it->uid.size()) &&
            !memcmp(it->first_addr, first_addr, addr_sz)) {
            g_mcast_leases.erase(it);
            return DHCP_ERR_SUCCESS;
        }
    }
    return DHCP_ERR_NOT_FOUND;
}

/* ================================================================== dhcpcsvc6.dll exports */

static WINAPI void tt_Dhcpv6CApiInitialize(DWORD *Version)
{
    if (Version && tt_mem_writable(Version, sizeof(DWORD)))
        (void)tt_poke(Version, (DWORD)2);
    tt::ScopedLock l(g_state_lock);
    g_dhcp6_init_ref++;
}

static WINAPI void tt_Dhcpv6CApiCleanup(void)
{
    tt::ScopedLock l(g_state_lock);
    if (g_dhcp6_init_ref > 0) g_dhcp6_init_ref--;
}

#ifdef __x86_64__
static WINAPI DWORD tt_Dhcpv6RequestParams(
    BOOL forceNewInform, void *reserved, WCHAR *adapterName,
    DHCPV6CAPI_CLASSID_ *classId, const DHCPV6CAPI_PARAMS_ARRAY_ *recdParamsPtr,
    BYTE *buffer, DWORD *pSize)
{
    DHCPV6CAPI_PARAMS_ARRAY_ recdParams{};
    if (!recdParamsPtr || !tt_mem_readable(recdParamsPtr, sizeof(*recdParamsPtr)) ||
        !tt_peek_copy(&recdParams, recdParamsPtr, sizeof recdParams))
        return DHCP_ERR_INVALID_PARAMETER;
#else
static WINAPI DWORD tt_Dhcpv6RequestParams(
    BOOL forceNewInform, void *reserved, WCHAR *adapterName,
    DHCPV6CAPI_CLASSID_ *classId, DHCPV6CAPI_PARAMS_ARRAY_ recdParams,
    BYTE *buffer, DWORD *pSize)
{
#endif
    (void)forceNewInform;
    if (reserved != nullptr || !adapterName || !pSize ||
        !tt_mem_writable(pSize, sizeof(DWORD)))
        return DHCP_ERR_INVALID_PARAMETER;
    if (classId) {
        DHCPV6CAPI_CLASSID_ cid{};
        if (!tt_mem_readable(classId, sizeof *classId) || !tt_peek_copy(&cid, classId, sizeof cid))
            return DHCP_ERR_INVALID_PARAMETER;
        if (cid.nBytesData > 0 &&
            (!cid.Data || !tt_mem_readable(cid.Data, cid.nBytesData)))
            return DHCP_ERR_INVALID_PARAMETER;
    }
    if (recdParams.nParams > 0) {
        size_t rbytes = 0;
        if (!recdParams.Params || !tt::checked_mul((size_t)recdParams.nParams, sizeof(DHCPV6CAPI_PARAMS_), &rbytes) ||
            !tt_mem_writable(recdParams.Params, rbytes))
            return DHCP_ERR_INVALID_PARAMETER;
    }

    std::string a_utf8;
    if (!safe_read_wstr(adapterName, a_utf8) || a_utf8.empty())
        return DHCP_ERR_INVALID_PARAMETER;

    DWORD cap = 0;
    if (!tt_peek_copy(&cap, pSize, sizeof cap)) return DHCP_ERR_INVALID_PARAMETER;
    if (cap > 0 && !buffer) return DHCP_ERR_INVALID_PARAMETER;
    if (recdParams.nParams == 0) return DHCP_ERR_INVALID_PARAMETER;

    std::vector<tt_net::ifc> list = tt_net::interfaces();
    const tt_net::ifc *ifc = find_adapter_by_name(list, a_utf8);
    if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;

    resolv_info res = parse_resolv_conf();
    std::vector<DHCPV6CAPI_PARAMS_> param_snaps;
    if (!tt::try_vec_grow(param_snaps, recdParams.nParams)) return DHCP_ERR_OUTOFMEMORY;
    param_snaps.resize(recdParams.nParams);
    std::vector<std::vector<BYTE>> payloads;
    if (!tt::try_vec_grow(payloads, recdParams.nParams)) return DHCP_ERR_OUTOFMEMORY;
    payloads.resize(recdParams.nParams);
    size_t total = 0;
    for (ULONG k = 0; k < recdParams.nParams; k++) {
        if (!tt_peek_copy(&param_snaps[k], &recdParams.Params[k], sizeof(DHCPV6CAPI_PARAMS_)))
            return DHCP_ERR_INVALID_PARAMETER;
        if (!resolve_dhcp6_option(*ifc, res, param_snaps[k].OptionId, payloads[k]))
            return DHCP_ERR_OUTOFMEMORY;
        if (!tt::checked_add(total, payloads[k].size(), &total) || total > 0x7FFFFFFFu)
            return DHCP_ERR_OUTOFMEMORY;
    }

    if (total > 0 && (!buffer || cap < (DWORD)total)) {
        if (!tt_poke(pSize, (DWORD)total)) return DHCP_ERR_INVALID_PARAMETER;
        return DHCP_ERR_MORE_DATA;
    }
    if (total > 0 && !tt_mem_writable(buffer, total))
        return DHCP_ERR_INVALID_PARAMETER;

    size_t off = 0;
    for (ULONG k = 0; k < recdParams.nParams; k++) {
        if (!payloads[k].empty()) {
            if (!tt_poke_copy(buffer + off, payloads[k].data(), payloads[k].size()))
                return DHCP_ERR_INVALID_PARAMETER;
            param_snaps[k].Data = buffer + off;
            param_snaps[k].nBytesData = (DWORD)payloads[k].size();
            off += payloads[k].size();
        } else {
            param_snaps[k].Data = nullptr;
            param_snaps[k].nBytesData = 0;
        }
        if (!tt_poke_copy(&recdParams.Params[k], &param_snaps[k], sizeof(DHCPV6CAPI_PARAMS_)))
            return DHCP_ERR_INVALID_PARAMETER;
    }
    if (!tt_poke(pSize, (DWORD)off)) return DHCP_ERR_INVALID_PARAMETER;
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_Dhcpv6RequestPrefix(
    WCHAR *adapterName, DHCPV6CAPI_CLASSID_ *classId,
    DHCPV6PrefixLeaseInformation_ *prefixleaseInfo, DWORD *pdwTimeToWait)
{
    return do_v6_request_prefix(adapterName, classId, prefixleaseInfo, pdwTimeToWait, 0);
}

static WINAPI DWORD tt_Dhcpv6RequestPrefixEx(
    WCHAR *adapterName, DHCPV6CAPI_CLASSID_ *classId,
    DHCPV6PrefixLeaseInformation_ *prefixleaseInfo, DWORD *pdwTimeToWait, DWORD Flags)
{
    return do_v6_request_prefix(adapterName, classId, prefixleaseInfo, pdwTimeToWait, Flags);
}

static WINAPI DWORD tt_Dhcpv6RenewPrefix(
    WCHAR *adapterName, DHCPV6CAPI_CLASSID_ *classId,
    DHCPV6PrefixLeaseInformation_ *prefixleaseInfo, DWORD *pdwTimeToWait, DWORD bValidatePrefix)
{
    return do_v6_renew_prefix(adapterName, classId, prefixleaseInfo, pdwTimeToWait, bValidatePrefix, 0);
}

static WINAPI DWORD tt_Dhcpv6RenewPrefixEx(
    WCHAR *adapterName, DHCPV6CAPI_CLASSID_ *classId,
    DHCPV6PrefixLeaseInformation_ *prefixleaseInfo, DWORD *pdwTimeToWait, DWORD bValidatePrefix, DWORD Flags)
{
    return do_v6_renew_prefix(adapterName, classId, prefixleaseInfo, pdwTimeToWait, bValidatePrefix, Flags);
}

static WINAPI DWORD tt_Dhcpv6ReleasePrefix(
    WCHAR *adapterName, DHCPV6CAPI_CLASSID_ *classId,
    DHCPV6PrefixLeaseInformation_ *prefixleaseInfo)
{
    return do_v6_release_prefix(adapterName, classId, prefixleaseInfo, 0);
}

static WINAPI DWORD tt_Dhcpv6ReleasePrefixEx(
    WCHAR *adapterName, DHCPV6CAPI_CLASSID_ *classId,
    DHCPV6PrefixLeaseInformation_ *prefixleaseInfo, DWORD Flags)
{
    return do_v6_release_prefix(adapterName, classId, prefixleaseInfo, Flags);
}

static WINAPI DWORD tt_Dhcpv6AcquireParameters(WCHAR *adapterName)
{
    if (adapterName) {
        std::string a_utf8;
        if (!safe_read_wstr(adapterName, a_utf8)) return DHCP_ERR_INVALID_PARAMETER;
        if (!a_utf8.empty()) {
            std::vector<tt_net::ifc> list = tt_net::interfaces();
            if (!find_adapter_by_name(list, a_utf8)) return DHCP_ERR_FILE_NOT_FOUND;
        }
    }
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_Dhcpv6ReleaseParameters(WCHAR *adapterName)
{
    return tt_Dhcpv6AcquireParameters(adapterName);
}

static WINAPI DWORD tt_Dhcpv6CancelOperation(void)
{
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_Dhcpv6EnableDhcp(WCHAR *adapterName, BOOL enable)
{
    if (!adapterName) return DHCP_ERR_INVALID_PARAMETER;
    std::string a_utf8;
    if (!safe_read_wstr(adapterName, a_utf8) || a_utf8.empty())
        return DHCP_ERR_INVALID_PARAMETER;
    std::vector<tt_net::ifc> list = tt_net::interfaces();
    const tt_net::ifc *ifc = find_adapter_by_name(list, a_utf8);
    if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;

    std::string akey = ascii_lower(ifc->name);
    tt::SysvScopedLock l(g_state_lock);
    auto it = g_v6_enabled.find(akey);
    if (it != g_v6_enabled.end()) {
        it->second = (enable != FALSE);
    } else {
        if (!tt::try_hash_insert_probe(g_v6_enabled))
            return DHCP_ERR_NOT_ENOUGH_MEMORY;
        g_v6_enabled.emplace(std::move(akey), enable != FALSE);
    }
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_Dhcpv6EnableTracing(BOOL enable)
{
    tt::ScopedLock l(g_state_lock);
    g_v6_tracing_enabled = (enable != FALSE);
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_Dhcpv6IsEnabled(WCHAR *adapterName, BOOL *enabled)
{
    if (!adapterName || !enabled || !tt_mem_writable(enabled, sizeof(BOOL)))
        return DHCP_ERR_INVALID_PARAMETER;
    std::string a_utf8;
    if (!safe_read_wstr(adapterName, a_utf8) || a_utf8.empty())
        return DHCP_ERR_INVALID_PARAMETER;
    std::vector<tt_net::ifc> list = tt_net::interfaces();
    const tt_net::ifc *ifc = find_adapter_by_name(list, a_utf8);
    if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;

    std::string akey = ascii_lower(ifc->name);
    BOOL en = !ifc->v6.empty() ? TRUE : FALSE;
    {
        tt::SysvScopedLock l(g_state_lock);
        auto it = g_v6_enabled.find(akey);
        if (it != g_v6_enabled.end())
            en = it->second ? TRUE : FALSE;
    }
    if (!tt_poke(enabled, en)) return DHCP_ERR_INVALID_PARAMETER;
    return DHCP_ERR_SUCCESS;
}

static WINAPI void tt_Dhcpv6FreeLeaseInfo(DHCPV6_LEASE_INFO_ *leaseInfo);
static WINAPI void tt_Dhcpv6FreeLeaseInfoArray(DWORD count, DHCPV6_LEASE_INFO_ *leaseInfoArray);

static WINAPI DWORD tt_Dhcpv6QueryLeaseInfo(WCHAR *adapterName, DHCPV6_LEASE_INFO_ **leaseInfo)
{
    if (!adapterName || !leaseInfo || !tt_mem_writable(leaseInfo, sizeof *leaseInfo) ||
        !tt_poke(leaseInfo, (DHCPV6_LEASE_INFO_ *)nullptr))
        return DHCP_ERR_INVALID_PARAMETER;

    std::string a_utf8;
    if (!safe_read_wstr(adapterName, a_utf8) || a_utf8.empty())
        return DHCP_ERR_INVALID_PARAMETER;
    std::vector<tt_net::ifc> list = tt_net::interfaces();
    const tt_net::ifc *ifc = find_adapter_by_name(list, a_utf8);
    if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;

    DHCPV6_LEASE_INFO_ *info = (DHCPV6_LEASE_INFO_ *)k32_heap_alloc(sizeof(DHCPV6_LEASE_INFO_));
    if (!info) return DHCP_ERR_NOT_ENOUGH_MEMORY;

    std::vector<void *> subs;
    if (!populate_v6_lease_entry(*ifc, info, subs)) {
        for (void *s : subs) k32_heap_free(s);
        k32_heap_free(info);
        return DHCP_ERR_NOT_ENOUGH_MEMORY;
    }

    {
        tt::SysvScopedLock l(g_alloc_lock);
        if (!tt::try_hash_insert_probe(g_v6_lease_allocs)) {
            l.unlock();
            for (void *s : subs) k32_heap_free(s);
            k32_heap_free(info);
            return DHCP_ERR_NOT_ENOUGH_MEMORY;
        }
        g_v6_lease_allocs.emplace(info, std::move(subs));
    }
    if (!tt_poke(leaseInfo, info)) {
        tt_Dhcpv6FreeLeaseInfo(info);
        return DHCP_ERR_INVALID_PARAMETER;
    }
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_Dhcpv6QueryLeaseInfoArray(
    DWORD *count, DHCPV6_LEASE_INFO_ **leaseInfoArray, DWORD *reserved)
{
    if (reserved && !tt_mem_writable(reserved, sizeof(DWORD))) return DHCP_ERR_INVALID_PARAMETER;
    if (!count || !leaseInfoArray ||
        !tt_mem_writable(count, sizeof(DWORD)) ||
        !tt_mem_writable(leaseInfoArray, sizeof *leaseInfoArray))
        return DHCP_ERR_INVALID_PARAMETER;

    if (!tt_poke(count, (DWORD)0) || !tt_poke(leaseInfoArray, (DHCPV6_LEASE_INFO_ *)nullptr))
        return DHCP_ERR_INVALID_PARAMETER;

    std::vector<tt_net::ifc> list = tt_net::interfaces();
    std::vector<const tt_net::ifc *> v6_ifs;
    for (const tt_net::ifc &i : list)
        if (!i.v6.empty()) v6_ifs.push_back(&i);
    if (v6_ifs.empty()) return DHCP_ERR_SUCCESS;

    size_t arr_bytes = 0;
    if (!tt::checked_mul(v6_ifs.size(), sizeof(DHCPV6_LEASE_INFO_), &arr_bytes))
        return DHCP_ERR_OUTOFMEMORY;

    DHCPV6_LEASE_INFO_ *arr = (DHCPV6_LEASE_INFO_ *)k32_heap_alloc(arr_bytes);
    if (!arr) return DHCP_ERR_NOT_ENOUGH_MEMORY;

    std::vector<void *> subs;
    for (size_t k = 0; k < v6_ifs.size(); k++) {
        if (!populate_v6_lease_entry(*v6_ifs[k], &arr[k], subs)) {
            for (void *s : subs) k32_heap_free(s);
            k32_heap_free(arr);
            return DHCP_ERR_NOT_ENOUGH_MEMORY;
        }
    }

    {
        tt::SysvScopedLock l(g_alloc_lock);
        if (!tt::try_hash_insert_probe(g_v6_lease_arr_allocs)) {
            l.unlock();
            for (void *s : subs) k32_heap_free(s);
            k32_heap_free(arr);
            return DHCP_ERR_NOT_ENOUGH_MEMORY;
        }
        g_v6_lease_arr_allocs.emplace(arr, std::move(subs));
    }
    DWORD cnt = (DWORD)v6_ifs.size();
    if (!tt_poke(count, cnt) || !tt_poke(leaseInfoArray, arr)) {
        (void)tt_poke(count, (DWORD)0);
        tt_Dhcpv6FreeLeaseInfoArray(cnt, arr);
        return DHCP_ERR_INVALID_PARAMETER;
    }
    return DHCP_ERR_SUCCESS;
}

static WINAPI void tt_Dhcpv6FreeLeaseInfo(DHCPV6_LEASE_INFO_ *leaseInfo)
{
    if (!leaseInfo) return;
    std::vector<void *> subs;
    bool owned = false;
    {
        tt::SysvScopedLock l(g_alloc_lock);
        auto it = g_v6_lease_allocs.find(leaseInfo);
        if (it != g_v6_lease_allocs.end()) {
            subs = std::move(it->second);
            g_v6_lease_allocs.erase(it);
            owned = true;
        }
    }
    if (!owned) return;
    for (void *s : subs) k32_heap_free(s);
    k32_heap_free(leaseInfo);
}

static WINAPI void tt_Dhcpv6FreeLeaseInfoArray(DWORD count, DHCPV6_LEASE_INFO_ *leaseInfoArray)
{
    (void)count;
    if (!leaseInfoArray) return;
    std::vector<void *> subs;
    bool owned = false;
    {
        tt::SysvScopedLock l(g_alloc_lock);
        auto it = g_v6_lease_arr_allocs.find(leaseInfoArray);
        if (it != g_v6_lease_arr_allocs.end()) {
            subs = std::move(it->second);
            g_v6_lease_arr_allocs.erase(it);
            owned = true;
        }
    }
    if (!owned) return;
    for (void *s : subs) k32_heap_free(s);
    k32_heap_free(leaseInfoArray);
}

static WINAPI DWORD tt_Dhcpv6GetTraceArray(DHCPV6_TRACE_ARRAY_ *traceArray)
{
    if (!traceArray || !tt_mem_writable(traceArray, sizeof *traceArray))
        return DHCP_ERR_INVALID_PARAMETER;
    DHCPV6_TRACE_ARRAY_ z = {};
    if (!tt_poke_copy(traceArray, &z, sizeof z)) return DHCP_ERR_INVALID_PARAMETER;
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_Dhcpv6GetUserClasses(
    DWORD Flags, WCHAR *AdapterName, DWORD *BufferSize, BYTE *Buffer)
{
    (void)Flags;
    if (!AdapterName || !BufferSize || !tt_mem_writable(BufferSize, sizeof(DWORD)))
        return DHCP_ERR_INVALID_PARAMETER;
    std::string a_utf8;
    if (!safe_read_wstr(AdapterName, a_utf8) || a_utf8.empty())
        return DHCP_ERR_INVALID_PARAMETER;

    std::vector<tt_net::ifc> list = tt_net::interfaces();
    const tt_net::ifc *ifc = find_adapter_by_name(list, a_utf8);
    if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;

    DWORD cap = 0;
    if (!tt_peek_copy(&cap, BufferSize, sizeof cap)) return DHCP_ERR_INVALID_PARAMETER;
    std::string akey = ascii_lower(ifc->name);
    size_t need = 0;
    std::vector<BYTE> data;
    {
        tt::SysvScopedLock l(g_state_lock);
        auto it = g_v6_user_classes.find(akey);
        if (it != g_v6_user_classes.end() && !it->second.empty()) {
            need = it->second.size();
            if (Buffer && cap >= need) {
                if (!tt::try_vec_grow(data, need)) return DHCP_ERR_NOT_ENOUGH_MEMORY;
                data.resize(need);
                memcpy(data.data(), it->second.data(), need);
            }
        }
    }

    if (need > 0 && (!Buffer || cap < need)) {
        DWORD out_need = need > 0xFFFFFFFFu ? 0xFFFFFFFFu : (DWORD)need;
        if (!tt_poke(BufferSize, out_need)) return DHCP_ERR_INVALID_PARAMETER;
        return DHCP_ERR_MORE_DATA;
    }
    if (!data.empty()) {
        if (!tt_mem_writable(Buffer, data.size()) || !tt_poke_copy(Buffer, data.data(), data.size()))
            return DHCP_ERR_INVALID_PARAMETER;
    }
    if (!tt_poke(BufferSize, (DWORD)need)) return DHCP_ERR_INVALID_PARAMETER;
    return DHCP_ERR_SUCCESS;
}

static WINAPI DWORD tt_Dhcpv6SetUserClass(WCHAR *AdapterName, DWORD ClassLen, BYTE *ClassData)
{
    if (!AdapterName) return DHCP_ERR_INVALID_PARAMETER;
    if (ClassLen > 0 && (!ClassData || !tt_mem_readable(ClassData, ClassLen)))
        return DHCP_ERR_INVALID_PARAMETER;

    std::string a_utf8;
    if (!safe_read_wstr(AdapterName, a_utf8) || a_utf8.empty())
        return DHCP_ERR_INVALID_PARAMETER;

    std::vector<tt_net::ifc> list = tt_net::interfaces();
    const tt_net::ifc *ifc = find_adapter_by_name(list, a_utf8);
    if (!ifc) return DHCP_ERR_FILE_NOT_FOUND;

    std::string akey = ascii_lower(ifc->name);
    std::vector<BYTE> data;
    if (ClassLen > 0) {
        if (!tt::try_alloc_probe(ClassLen)) return DHCP_ERR_NOT_ENOUGH_MEMORY;
        data.resize(ClassLen);
        if (!tt_peek_copy(data.data(), ClassData, ClassLen))
            return DHCP_ERR_INVALID_PARAMETER;
    }
    tt::SysvScopedLock l(g_state_lock);
    if (!data.empty()) {
        auto it = g_v6_user_classes.find(akey);
        if (it != g_v6_user_classes.end()) {
            it->second = std::move(data);
        } else {
            if (!tt::try_hash_insert_probe(g_v6_user_classes)) return DHCP_ERR_NOT_ENOUGH_MEMORY;
            g_v6_user_classes.emplace(std::move(akey), std::move(data));
        }
    } else {
        g_v6_user_classes.erase(akey);
    }
    return DHCP_ERR_SUCCESS;
}

TT_EXPORTS("dhcpcsvc", dhcpcsvc,
    TT_X(DhcpAcquireParameters),
    TT_X(DhcpAcquireParametersByBroadcast),
    TT_X(DhcpCApiCleanup),
    TT_X(DhcpCApiInitialize),
    TT_X(DhcpDeRegisterConnectionStateNotification),
    TT_X(DhcpDeRegisterOptions),
    TT_X(DhcpDeRegisterParamChange),
    TT_X(DhcpDelPersistentRequestParams),
    TT_X(DhcpEnumClasses),
    TT_X(DhcpFallbackRefreshParams),
    TT_X(DhcpFreeMem),
    TT_X(DhcpGetDhcpServicedConnctions),
    { "DhcpGetDhcpServicedConnections", (void *)tt_DhcpGetDhcpServicedConnctions },
    TT_X(DhcpGetNotificationStatus),
    TT_X(DhcpHandlePnPEvent),
    TT_X(DhcpLeaseIpAddress),
    TT_X(DhcpLeaseIpAddressEx),
    TT_X(DhcpNotifyConfigChange),
    TT_X(DhcpNotifyConfigChangeEx),
    TT_X(DhcpNotifyMediaReconnected),
    TT_X(DhcpOpenGlobalEvent),
    TT_X(DhcpPersistentRequestParams),
    TT_X(DhcpQueryHWInfo),
    TT_X(DhcpRegisterConnectionStateNotification),
    TT_X(DhcpRegisterOptions),
    TT_X(DhcpRegisterParamChange),
    TT_X(DhcpReleaseIpAddressLease),
    TT_X(DhcpReleaseIpAddressLeaseEx),
    TT_X(DhcpReleaseParameters),
    TT_X(DhcpRemoveDNSRegistration),
    { "DhcpRemoveDNSRegistrations", (void *)tt_DhcpRemoveDNSRegistration },
    TT_X(DhcpRenewIpAddressLease),
    TT_X(DhcpRenewIpAddressLeaseEx),
    TT_X(DhcpRequestCachedParams),
    TT_X(DhcpRequestOptions),
    TT_X(DhcpRequestParams),
    TT_X(DhcpSetMSFTVendorSpecificOptions),
    TT_X(DhcpStaticRefreshParams),
    TT_X(DhcpUndoRequestParams),
    TT_X(McastApiCleanup),
    TT_X(McastApiStartup),
    TT_X(McastEnumerateScopes),
    TT_X(McastGenUID),
    TT_X(McastReleaseAddress),
    TT_X(McastRenewAddress),
    TT_X(McastRequestAddress),
    TT_X(ServiceMain))

TT_EXPORTS("dhcpcsvc6", dhcpcsvc6,
    TT_X(Dhcpv6AcquireParameters),
    TT_X(Dhcpv6CApiCleanup),
    TT_X(Dhcpv6CApiInitialize),
    TT_X(Dhcpv6CancelOperation),
    TT_X(Dhcpv6EnableDhcp),
    TT_X(Dhcpv6EnableTracing),
    TT_X(Dhcpv6FreeLeaseInfo),
    TT_X(Dhcpv6FreeLeaseInfoArray),
    TT_X(Dhcpv6GetTraceArray),
    TT_X(Dhcpv6GetUserClasses),
    TT_X(Dhcpv6IsEnabled),
    TT_X(Dhcpv6QueryLeaseInfo),
    TT_X(Dhcpv6QueryLeaseInfoArray),
    TT_X(Dhcpv6ReleaseParameters),
    TT_X(Dhcpv6ReleasePrefix),
    TT_X(Dhcpv6ReleasePrefixEx),
    TT_X(Dhcpv6RenewPrefix),
    TT_X(Dhcpv6RenewPrefixEx),
    TT_X(Dhcpv6RequestParams),
    TT_X(Dhcpv6RequestPrefix),
    TT_X(Dhcpv6RequestPrefixEx),
    TT_X(Dhcpv6SetUserClass))
