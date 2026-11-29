/*
 * IP Helper (iphlpapi): network adapters, interfaces and change notifications.
 *
 * Interfaces come from getifaddrs and /sys/class/net, gateways from /proc/net/route and
 * /proc/net/ipv6_route, DNS servers from /etc/resolv.conf. An adapter's interface index is the
 * Linux ifindex and its LUID is built from that index and the interface type, as on Windows.
 * Adapter names are GUIDs derived from the Linux name (stable across runs); friendly names and
 * the names if_indextoname returns are the Linux names.
 *
 * Change notifications (NotifyAddrChange, NotifyIpInterfaceChange, ...) come from a netlink
 * monitor that runs on a Windows thread, so it can call the applications' callbacks.
 */
#include "titania.h"
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dirent.h>
#include <algorithm>
#include <string>
#include <vector>

extern bool tt_sha256(const void *data, size_t n, uint8_t out[32]);

#define NO_ERROR_ 0
#define ERR_FILE_NOT_FOUND 2
#define ERR_NOT_SUPPORTED 50
#define ERR_INVALID_PARAMETER 87
#define ERR_BUFFER_OVERFLOW 111
#define ERR_INSUFFICIENT_BUFFER 122
#define ERR_NO_DATA 232
#define ERR_IO_PENDING 997
#define WS_AF_INET6 23

typedef struct { uint32_t Data1; uint16_t Data2, Data3; uint8_t Data4[8]; } IP_GUID;
typedef struct { void *lpSockaddr; INT iSockaddrLength; } SOCKADDR_REF;

/* ------------------------------------------------------------------ the host's interfaces */

namespace {
struct uaddr { sockaddr_storage a; int prefix; };
struct ifc {
    std::string name;
    unsigned index = 0, flags = 0;
    int mtu = 1500, iftype = 6, maclen = 0;
    uint8_t mac[8] = {};
    uint64_t speed = 1000000000;
    bool wireless = false;
    std::vector<uaddr> v4, v6;
    std::vector<sockaddr_storage> gw4, gw6;
};

std::string sysfs(const std::string &ifname, const char *attr)
{
    std::string p = "/sys/class/net/" + ifname + "/" + attr;
    FILE *f = fopen(p.c_str(), "r");
    if (!f) return "";
    char buf[256]; size_t n = fread(buf, 1, sizeof buf - 1, f); fclose(f);
    buf[n] = 0;
    while (n && (buf[n - 1] == '\n' || buf[n - 1] == ' ')) buf[--n] = 0;
    return buf;
}
int prefix_len(const sockaddr *mask)
{
    if (!mask) return 0;
    const uint8_t *b; int n;
    if (mask->sa_family == AF_INET) { b = (const uint8_t *)&((const sockaddr_in *)mask)->sin_addr; n = 4; }
    else if (mask->sa_family == AF_INET6) { b = (const uint8_t *)&((const sockaddr_in6 *)mask)->sin6_addr; n = 16; }
    else return 0;
    int bits = 0;
    for (int i = 0; i < n; i++) bits += __builtin_popcount(b[i]);
    return bits;
}
void gateways(std::vector<ifc> &list)
{
    if (FILE *f = fopen("/proc/net/route", "r")) {   /* Iface Destination Gateway Flags ... (hex, network order) */
        char line[512];
        if (fgets(line, sizeof line, f))
            while (fgets(line, sizeof line, f)) {
                char name[64]; unsigned dest, gw, flags;
                if (sscanf(line, "%63s %x %x %x", name, &dest, &gw, &flags) != 4 || dest || !gw) continue;
                for (ifc &i : list) if (i.name == name) { sockaddr_storage s = {}; sockaddr_in *a = (sockaddr_in *)&s; a->sin_family = AF_INET; a->sin_addr.s_addr = gw; i.gw4.push_back(s); }
            }
        fclose(f);
    }
    if (FILE *f = fopen("/proc/net/ipv6_route", "r")) {   /* dest plen src plen nexthop metric refcnt use flags iface */
        char d[33], dp[3], s[33], sp[3], nh[33], name[64]; unsigned metric, ref, use, flags;
        while (fscanf(f, "%32s %2s %32s %2s %32s %x %x %x %x %63s", d, dp, s, sp, nh, &metric, &ref, &use, &flags, name) == 10) {
            if (strcmp(dp, "00") || strspn(d, "0") != 32 || strspn(nh, "0") == 32) continue;
            sockaddr_storage st = {}; sockaddr_in6 *a = (sockaddr_in6 *)&st; a->sin6_family = AF_INET6;
            for (int k = 0; k < 16; k++) { unsigned v; sscanf(nh + 2 * k, "%2x", &v); a->sin6_addr.s6_addr[k] = (uint8_t)v; }
            for (ifc &i : list) if (i.name == name) { a->sin6_scope_id = i.index; i.gw6.push_back(st); }
        }
        fclose(f);
    }
}
std::vector<ifc> interfaces()
{
    std::vector<ifc> list;
    struct if_nameindex *ni = if_nameindex();
    for (struct if_nameindex *p = ni; p && p->if_index; p++) {
        ifc i; i.name = p->if_name; i.index = p->if_index;
        std::string t = sysfs(i.name, "type"), m = sysfs(i.name, "mtu"), sp = sysfs(i.name, "speed"), mac = sysfs(i.name, "address");
        if (!m.empty()) i.mtu = atoi(m.c_str());
        int type = t.empty() ? 1 : atoi(t.c_str());
        struct stat st;
        i.wireless = !stat(("/sys/class/net/" + i.name + "/wireless").c_str(), &st);
        i.iftype = type == 772 ? 24 /* SOFTWARE_LOOPBACK */ : i.wireless ? 71 /* IEEE80211 */ : type == 1 ? 6 /* ETHERNET_CSMACD */ : type == 512 ? 23 /* PPP */ : 131 /* TUNNEL */;
        if (!sp.empty() && atol(sp.c_str()) > 0) i.speed = (uint64_t)atol(sp.c_str()) * 1000000;
        if (i.iftype != 24) {
            unsigned b[8]; int n = sscanf(mac.c_str(), "%x:%x:%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7]);
            if (n >= 6) { i.maclen = n; for (int k = 0; k < n; k++) i.mac[k] = (uint8_t)b[k]; }
        }
        list.push_back(i);
    }
    if (ni) if_freenameindex(ni);
    ifaddrs *ifs = nullptr;
    if (!getifaddrs(&ifs)) {
        for (ifaddrs *a = ifs; a; a = a->ifa_next)
            for (ifc &i : list) {
                if (i.name != a->ifa_name) continue;
                i.flags |= a->ifa_flags;
                if (!a->ifa_addr) continue;
                uaddr u = {}; u.prefix = prefix_len(a->ifa_netmask);
                if (a->ifa_addr->sa_family == AF_INET) { memcpy(&u.a, a->ifa_addr, sizeof(sockaddr_in)); i.v4.push_back(u); }
                if (a->ifa_addr->sa_family == AF_INET6) { memcpy(&u.a, a->ifa_addr, sizeof(sockaddr_in6)); i.v6.push_back(u); }
            }
        freeifaddrs(ifs);
    }
    gateways(list);
    return list;
}
std::vector<sockaddr_storage> dns_servers()
{
    std::vector<sockaddr_storage> out;
    FILE *f = fopen("/etc/resolv.conf", "r");
    if (!f) return out;
    char line[256];
    while (fgets(line, sizeof line, f)) {
        char addr[64];
        if (sscanf(line, " nameserver %63s", addr) != 1) continue;
        sockaddr_storage s = {};
        if (inet_pton(AF_INET, addr, &((sockaddr_in *)&s)->sin_addr) == 1) s.ss_family = AF_INET;
        else if (inet_pton(AF_INET6, strtok(addr, "%"), &((sockaddr_in6 *)&s)->sin6_addr) == 1) s.ss_family = AF_INET6;
        else continue;
        out.push_back(s);
    }
    fclose(f);
    return out;
}
uint64_t luid_of(const ifc &i) { return ((uint64_t)i.iftype << 48) | ((uint64_t)(i.index & 0xFFFFFF) << 24); }
IP_GUID guid_of(const std::string &name)   /* stable per interface name */
{
    uint8_t h[32];
    std::string s = "titania-netif:" + name;
    tt_sha256(s.data(), s.size(), h);
    IP_GUID g; memcpy(&g, h, 16);
    g.Data3 = (uint16_t)((g.Data3 & 0x0FFF) | 0x5000);
    g.Data4[0] = (uint8_t)((g.Data4[0] & 0x3F) | 0x80);
    return g;
}
std::string guid_str(const IP_GUID &g)
{
    char b[48];
    snprintf(b, sizeof b, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", g.Data1, g.Data2, g.Data3,
             g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3], g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
    return b;
}
int win_addr_len(const sockaddr_storage &a) { return a.ss_family == AF_INET6 ? 28 : 16; }
void win_addr(const sockaddr_storage &a, void *out)
{
    memcpy(out, &a, (size_t)win_addr_len(a));
    if (a.ss_family == AF_INET6) ((uint16_t *)out)[0] = WS_AF_INET6;
}
bool family_ok(ULONG family, int host) { return !family || (family == AF_INET && host == AF_INET) || (family == WS_AF_INET6 && host == AF_INET6); }
bool up(const ifc &i) { return (i.flags & IFF_UP) && ((i.flags & IFF_RUNNING) || i.iftype == 24); }

/* lays a result out twice: once to measure (base == NULL), once to write */
struct bump {
    char *base; size_t off = 0;
    template <class T> T *get(size_t n = sizeof(T)) { off = (off + 7) & ~(size_t)7; T *p = base ? (T *)(base + off) : nullptr; if (p) memset((void *)p, 0, n); off += n; return p; }
};
}

/* ------------------------------------------------------------------ GetAdaptersAddresses */

struct ADDR_NODE { ULONG Length; DWORD Flags; ADDR_NODE *Next; SOCKADDR_REF Address; };   /* anycast/multicast/DNS/gateway/WINS */
struct UNICAST_NODE {
    ULONG Length; DWORD Flags; UNICAST_NODE *Next; SOCKADDR_REF Address;
    int PrefixOrigin, SuffixOrigin, DadState; ULONG ValidLifetime, PreferredLifetime, LeaseLifetime; uint8_t OnLinkPrefixLength;
};
struct PREFIX_NODE { ULONG Length; DWORD Flags; PREFIX_NODE *Next; SOCKADDR_REF Address; ULONG PrefixLength; };
struct DNS_SUFFIX_NODE { DNS_SUFFIX_NODE *Next; WCHAR String[256]; };
struct ADAPTER {
    ULONG Length; DWORD IfIndex;
    ADAPTER *Next;
    char *AdapterName;
    UNICAST_NODE *FirstUnicastAddress;
    ADDR_NODE *FirstAnycastAddress, *FirstMulticastAddress, *FirstDnsServerAddress;
    WCHAR *DnsSuffix, *Description, *FriendlyName;
    BYTE PhysicalAddress[8]; ULONG PhysicalAddressLength;
    ULONG Flags, Mtu, IfType; int OperStatus; DWORD Ipv6IfIndex;
    ULONG ZoneIndices[16];
    PREFIX_NODE *FirstPrefix;
    ULONG64 TransmitLinkSpeed, ReceiveLinkSpeed;
    ADDR_NODE *FirstWinsServerAddress, *FirstGatewayAddress;
    ULONG Ipv4Metric, Ipv6Metric;
    ULONG64 Luid;
    SOCKADDR_REF Dhcpv4Server;
    ULONG CompartmentId;
    IP_GUID NetworkGuid;
    int ConnectionType, TunnelType;
    SOCKADDR_REF Dhcpv6Server;
    BYTE Dhcpv6ClientDuid[130]; ULONG Dhcpv6ClientDuidLength, Dhcpv6Iaid;
    DNS_SUFFIX_NODE *FirstDnsSuffix;
};
TT_ASSERT64(sizeof(ADAPTER) == 448 && offsetof(ADAPTER, Luid) == 224 && offsetof(ADAPTER, FirstDnsSuffix) == 440, "IP_ADAPTER_ADDRESSES_LH layout");
TT_ASSERT64(sizeof(UNICAST_NODE) == 64 && sizeof(ADDR_NODE) == 32 && sizeof(PREFIX_NODE) == 40, "address node layouts");

static WCHAR *put_wstr(bump &b, const std::string &s)
{
    WCHAR *w = b.get<WCHAR>((s.size() + 1) * 2);
    if (w) tt_utf8_to_utf16(s.c_str(), -1, w, (int)s.size() + 1);
    return w;
}
static SOCKADDR_REF put_addr(bump &b, const sockaddr_storage &a)
{
    SOCKADDR_REF r = { b.get<char>((size_t)win_addr_len(a)), win_addr_len(a) };
    if (r.lpSockaddr) win_addr(a, r.lpSockaddr);
    return r;
}
static size_t layout_adapters(char *base, ULONG family, ULONG flags, const std::vector<ifc> &list, const std::vector<sockaddr_storage> &dns)
{
    bump b{ base };
    ADAPTER *prev = nullptr;
    for (const ifc &i : list) {
        ADAPTER *ad = b.get<ADAPTER>();
        if (ad) {
            if (prev) prev->Next = ad;
            ad->Length = sizeof *ad; ad->IfIndex = i.index; ad->Ipv6IfIndex = i.index;
            ad->PhysicalAddressLength = (ULONG)i.maclen; memcpy(ad->PhysicalAddress, i.mac, 8);
            ad->Flags = 0x01 | 0x02 | (!i.v4.empty() ? 0x80 : 0) | (!i.v6.empty() ? 0x100 : 0);   /* DDNS, register suffix, IPv4/IPv6 enabled */
            if (!(i.flags & IFF_MULTICAST)) ad->Flags |= 0x10;
            ad->Mtu = (ULONG)i.mtu; ad->IfType = (ULONG)i.iftype;
            ad->OperStatus = up(i) ? 1 : 2;
            ad->ZoneIndices[1] = ad->ZoneIndices[2] = i.index;
            ad->TransmitLinkSpeed = ad->ReceiveLinkSpeed = i.speed;
            ad->Ipv4Metric = ad->Ipv6Metric = i.iftype == 24 ? 75 : 25;
            ad->Luid = luid_of(i);
            ad->CompartmentId = 1;
            ad->NetworkGuid = guid_of(i.name + "/network");
            ad->ConnectionType = 1;   /* NET_IF_CONNECTION_DEDICATED */
            prev = ad;
        }
        std::string gs = guid_str(guid_of(i.name));
        char *name = b.get<char>(gs.size() + 1);
        if (name) { memcpy(name, gs.c_str(), gs.size() + 1); ad->AdapterName = name; }
        WCHAR *suffix = put_wstr(b, "");
        WCHAR *fname = put_wstr(b, i.name), *desc = put_wstr(b, i.name);
        if (ad) { ad->DnsSuffix = suffix; ad->Description = desc; ad->FriendlyName = (flags & 0x20) ? suffix : fname; }
        if (!(flags & 0x01)) {   /* unicast addresses */
            UNICAST_NODE **tail = ad ? &ad->FirstUnicastAddress : nullptr;
            for (const std::vector<uaddr> *v : { &i.v4, &i.v6 })
                for (const uaddr &u : *v) {
                    if (!family_ok(family, u.a.ss_family)) continue;
                    UNICAST_NODE *n = b.get<UNICAST_NODE>();
                    SOCKADDR_REF r = put_addr(b, u.a);
                    if (!n) continue;
                    bool ll = u.a.ss_family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&((const sockaddr_in6 *)&u.a)->sin6_addr);
                    n->Length = sizeof *n; n->Flags = i.iftype == 24 ? 0 : 1;   /* IP_ADAPTER_ADDRESS_DNS_ELIGIBLE */
                    n->Address = r;
                    n->PrefixOrigin = ll ? 2 /* WellKnown */ : 1 /* Manual */; n->SuffixOrigin = ll ? 4 /* LinkLayerAddress */ : 1;
                    n->DadState = 4;   /* IpDadStatePreferred */
                    n->ValidLifetime = n->PreferredLifetime = n->LeaseLifetime = 0xFFFFFFFF;
                    n->OnLinkPrefixLength = (uint8_t)u.prefix;
                    *tail = n; tail = &n->Next;
                }
        }
        if (!(flags & 0x08) && up(i) && i.iftype != 24) {   /* DNS servers */
            ADDR_NODE **tail = ad ? &ad->FirstDnsServerAddress : nullptr;
            for (const sockaddr_storage &d : dns) {
                if (!family_ok(family, d.ss_family)) continue;
                ADDR_NODE *n = b.get<ADDR_NODE>();
                SOCKADDR_REF r = put_addr(b, d);
                if (n) { n->Length = sizeof *n; n->Address = r; *tail = n; tail = &n->Next; }
            }
        }
        if (flags & 0x10) {   /* GAA_FLAG_INCLUDE_PREFIX: the on-link networks */
            PREFIX_NODE **tail = ad ? &ad->FirstPrefix : nullptr;
            for (const std::vector<uaddr> *v : { &i.v4, &i.v6 })
                for (const uaddr &u : *v) {
                    if (!family_ok(family, u.a.ss_family)) continue;
                    sockaddr_storage net = u.a;
                    uint8_t *p = net.ss_family == AF_INET ? (uint8_t *)&((sockaddr_in *)&net)->sin_addr : (uint8_t *)&((sockaddr_in6 *)&net)->sin6_addr;
                    int bytes = net.ss_family == AF_INET ? 4 : 16;
                    for (int k = 0; k < bytes; k++) { int keep = u.prefix - k * 8; p[k] &= keep >= 8 ? 0xFF : keep <= 0 ? 0 : (uint8_t)(0xFF << (8 - keep)); }
                    PREFIX_NODE *n = b.get<PREFIX_NODE>();
                    SOCKADDR_REF r = put_addr(b, net);
                    if (n) { n->Length = sizeof *n; n->Address = r; n->PrefixLength = (ULONG)u.prefix; *tail = n; tail = &n->Next; }
                }
        }
        if (flags & 0x80) {   /* GAA_FLAG_INCLUDE_GATEWAYS */
            ADDR_NODE **tail = ad ? &ad->FirstGatewayAddress : nullptr;
            for (const std::vector<sockaddr_storage> *v : { &i.gw4, &i.gw6 })
                for (const sockaddr_storage &g : *v) {
                    if (!family_ok(family, g.ss_family)) continue;
                    ADDR_NODE *n = b.get<ADDR_NODE>();
                    SOCKADDR_REF r = put_addr(b, g);
                    if (n) { n->Length = sizeof *n; n->Address = r; *tail = n; tail = &n->Next; }
                }
        }
    }
    return b.off;
}
static WINAPI ULONG tt_GetAdaptersAddresses(ULONG family, ULONG flags, void *reserved, void *buf, ULONG *size)
{
    (void)reserved;
    if (!size || (family && family != AF_INET && family != WS_AF_INET6)) return ERR_INVALID_PARAMETER;
    std::vector<ifc> list = interfaces();
    if (family) {   /* adapters without that protocol are left out */
        std::vector<ifc> keep;
        for (ifc &i : list) if ((family == AF_INET && !i.v4.empty()) || (family == WS_AF_INET6 && !i.v6.empty()) || (flags & 0x100)) keep.push_back(i);
        list.swap(keep);
    }
    if (list.empty()) return ERR_NO_DATA;
    std::vector<sockaddr_storage> dns = dns_servers();
    size_t need = layout_adapters(nullptr, family, flags, list, dns);
    if (!buf || *size < need) { *size = (ULONG)need; return ERR_BUFFER_OVERFLOW; }
    layout_adapters((char *)buf, family, flags, list, dns);
    return NO_ERROR_;
}

/* ------------------------------------------------------------------ GetAdaptersInfo (IPv4, no loopback) */

struct IP_ADDR_STR { IP_ADDR_STR *Next; char IpAddress[16]; char IpMask[16]; DWORD Context; };
struct ADAPTER_INFO {
    ADAPTER_INFO *Next; DWORD ComboIndex;
    char AdapterName[260]; char Description[132];
    UINT AddressLength; BYTE Address[8]; DWORD Index; UINT Type; UINT DhcpEnabled;
    IP_ADDR_STR *CurrentIpAddress;
    IP_ADDR_STR IpAddressList, GatewayList, DhcpServer;
    BOOL HaveWins;
    IP_ADDR_STR PrimaryWinsServer, SecondaryWinsServer;
    int64_t LeaseObtained, LeaseExpires;
};
TT_ASSERT64(sizeof(ADAPTER_INFO) == 704 && sizeof(IP_ADDR_STR) == 48, "IP_ADAPTER_INFO layout");

static void ipstr(char out[16], const sockaddr_storage *a) { inet_ntop(AF_INET, &((const sockaddr_in *)a)->sin_addr, out, 16); }
static void maskstr(char out[16], int prefix) { in_addr m; m.s_addr = prefix ? htonl(0xFFFFFFFFu << (32 - prefix)) : 0; inet_ntop(AF_INET, &m, out, 16); }
static WINAPI DWORD tt_GetAdaptersInfo(ADAPTER_INFO *buf, ULONG *size)
{
    if (!size) return ERR_INVALID_PARAMETER;
    std::vector<ifc> list, all = interfaces();
    for (ifc &i : all) if (i.iftype != 24) list.push_back(i);
    if (list.empty()) return ERR_NO_DATA;
    size_t need = 0;
    for (ifc &i : list) need += sizeof(ADAPTER_INFO) + (i.v4.size() > 1 ? (i.v4.size() - 1) * sizeof(IP_ADDR_STR) : 0);
    if (!buf || *size < need) { *size = (ULONG)need; return ERR_BUFFER_OVERFLOW; }
    memset(buf, 0, need);
    ADAPTER_INFO *a = buf;
    IP_ADDR_STR *extra = (IP_ADDR_STR *)(buf + list.size());
    for (size_t k = 0; k < list.size(); k++, a++) {
        ifc &i = list[k];
        a->Next = k + 1 < list.size() ? a + 1 : nullptr;
        a->ComboIndex = a->Index = i.index;
        snprintf(a->AdapterName, sizeof a->AdapterName, "%s", guid_str(guid_of(i.name)).c_str());
        snprintf(a->Description, sizeof a->Description, "%s", i.name.c_str());
        a->AddressLength = (UINT)i.maclen; memcpy(a->Address, i.mac, 8);
        a->Type = i.iftype == 71 ? 71 : i.iftype == 6 ? 6 : 1;   /* MIB_IF_TYPE_ETHERNET, IEEE80211, OTHER */
        a->CurrentIpAddress = &a->IpAddressList;
        strcpy(a->IpAddressList.IpAddress, "0.0.0.0"); strcpy(a->IpAddressList.IpMask, "0.0.0.0");
        IP_ADDR_STR *s = &a->IpAddressList;
        for (size_t n = 0; n < i.v4.size(); n++) {
            if (n) { s->Next = extra; s = extra++; }
            ipstr(s->IpAddress, &i.v4[n].a); maskstr(s->IpMask, i.v4[n].prefix);
        }
        strcpy(a->GatewayList.IpAddress, "0.0.0.0"); strcpy(a->GatewayList.IpMask, "255.255.255.255");
        if (!i.gw4.empty()) ipstr(a->GatewayList.IpAddress, &i.gw4[0]);
        strcpy(a->DhcpServer.IpAddress, "0.0.0.0");
    }
    return NO_ERROR_;
}

/* ------------------------------------------------------------------ interface tables */

struct IF_ROW2 {
    ULONG64 InterfaceLuid; DWORD InterfaceIndex; IP_GUID InterfaceGuid;
    WCHAR Alias[257], Description[257];
    ULONG PhysicalAddressLength; BYTE PhysicalAddress[32], PermanentPhysicalAddress[32];
    ULONG Mtu, Type; int TunnelType, MediaType, PhysicalMediumType, AccessType, DirectionType;
    BYTE InterfaceAndOperStatusFlags;
    int OperStatus, AdminStatus, MediaConnectState;
    IP_GUID NetworkGuid;
    int ConnectionType;
    ULONG64 TransmitLinkSpeed, ReceiveLinkSpeed;
    ULONG64 InOctets, InUcastPkts, InNUcastPkts, InDiscards, InErrors, InUnknownProtos, InUcastOctets, InMulticastOctets, InBroadcastOctets;
    ULONG64 OutOctets, OutUcastPkts, OutNUcastPkts, OutDiscards, OutErrors, OutUcastOctets, OutMulticastOctets, OutBroadcastOctets, OutQLen;
};
static_assert(sizeof(IF_ROW2) == 1352 && offsetof(IF_ROW2, TransmitLinkSpeed) == 1192, "MIB_IF_ROW2 layout");

static uint64_t stat_of(const ifc &i, const char *name) { std::string v = sysfs(i.name, (std::string("statistics/") + name).c_str()); return v.empty() ? 0 : strtoull(v.c_str(), nullptr, 10); }
static void fill_row(IF_ROW2 *r, const ifc &i)
{
    memset(r, 0, sizeof *r);
    r->InterfaceLuid = luid_of(i); r->InterfaceIndex = i.index; r->InterfaceGuid = guid_of(i.name);
    tt_utf8_to_utf16(i.name.c_str(), -1, r->Alias, 257);
    tt_utf8_to_utf16(i.name.c_str(), -1, r->Description, 257);
    r->PhysicalAddressLength = (ULONG)i.maclen; memcpy(r->PhysicalAddress, i.mac, 8); memcpy(r->PermanentPhysicalAddress, i.mac, 8);
    r->Mtu = (ULONG)i.mtu; r->Type = (ULONG)i.iftype;
    r->TunnelType = i.iftype == 131 ? 1 /* TUNNEL_TYPE_OTHER */ : 0;
    r->MediaType = i.wireless ? 16 /* NdisMediumNative802_11 */ : 0 /* NdisMedium802_3 */;
    r->PhysicalMediumType = i.wireless ? 9 : i.iftype == 6 ? 14 : 0;
    r->AccessType = i.iftype == 24 ? 1 /* LOOPBACK */ : 2 /* BROADCAST */;
    bool hw = i.iftype == 6 || i.iftype == 71;
    r->InterfaceAndOperStatusFlags = (BYTE)((hw ? 0x01 | 0x04 : 0) | (up(i) ? 0 : 0x10));   /* HardwareInterface, ConnectorPresent, NotMediaConnected */
    r->OperStatus = up(i) ? 1 : 2;
    r->AdminStatus = (i.flags & IFF_UP) ? 1 : 2;
    r->MediaConnectState = up(i) ? 1 : 2;
    r->NetworkGuid = guid_of(i.name + "/network");
    r->ConnectionType = 1;
    r->TransmitLinkSpeed = r->ReceiveLinkSpeed = i.speed;
    r->InOctets = stat_of(i, "rx_bytes"); r->InUcastPkts = stat_of(i, "rx_packets"); r->InNUcastPkts = stat_of(i, "multicast");
    r->InDiscards = stat_of(i, "rx_dropped"); r->InErrors = stat_of(i, "rx_errors"); r->InUcastOctets = r->InOctets;
    r->OutOctets = stat_of(i, "tx_bytes"); r->OutUcastPkts = stat_of(i, "tx_packets");
    r->OutDiscards = stat_of(i, "tx_dropped"); r->OutErrors = stat_of(i, "tx_errors"); r->OutUcastOctets = r->OutOctets;
}
static WINAPI DWORD tt_GetIfTable2(void **table)
{
    if (!table) return ERR_INVALID_PARAMETER;
    std::vector<ifc> list = interfaces();
    char *t = (char *)calloc(1, 8 + list.size() * sizeof(IF_ROW2));
    if (!t) return 8;
    *(ULONG *)t = (ULONG)list.size();
    for (size_t k = 0; k < list.size(); k++) fill_row((IF_ROW2 *)(t + 8) + k, list[k]);
    *table = t;
    return NO_ERROR_;
}
static WINAPI DWORD tt_GetIfTable2Ex(int level, void **table) { (void)level; return tt_GetIfTable2(table); }
static WINAPI void tt_FreeMibTable(void *p) { free(p); }
static bool find_if(const std::vector<ifc> &list, uint64_t luid, DWORD index, const ifc **out)
{
    for (const ifc &i : list) if ((luid && luid_of(i) == luid) || (!luid && index && i.index == index)) { *out = &i; return true; }
    return false;
}
static WINAPI DWORD tt_GetIfEntry2(IF_ROW2 *row)
{
    if (!row) return ERR_INVALID_PARAMETER;
    std::vector<ifc> list = interfaces(); const ifc *i;
    if (!find_if(list, row->InterfaceLuid, row->InterfaceIndex, &i)) return ERR_FILE_NOT_FOUND;
    fill_row(row, *i);
    return NO_ERROR_;
}
static WINAPI DWORD tt_GetIfEntry2Ex(int level, IF_ROW2 *row) { (void)level; return tt_GetIfEntry2(row); }
static WINAPI DWORD tt_GetNumberOfInterfaces(DWORD *n) { if (!n) return ERR_INVALID_PARAMETER; *n = (DWORD)interfaces().size(); return NO_ERROR_; }

struct INDEX_MAP { ULONG Index; WCHAR Name[128]; };
static WINAPI DWORD tt_GetInterfaceInfo(void *buf, ULONG *size)
{
    if (!size) return ERR_INVALID_PARAMETER;
    std::vector<ifc> list, all = interfaces();
    for (ifc &i : all) if (i.iftype != 24) list.push_back(i);
    ULONG need = (ULONG)(4 + list.size() * sizeof(INDEX_MAP));
    if (!buf || *size < need) { *size = need; return ERR_INSUFFICIENT_BUFFER; }
    memset(buf, 0, need);
    *(LONG *)buf = (LONG)list.size();
    INDEX_MAP *m = (INDEX_MAP *)((char *)buf + 4);
    for (size_t k = 0; k < list.size(); k++) {
        m[k].Index = list[k].index;
        std::string n = "\\DEVICE\\TCPIP_" + guid_str(guid_of(list[k].name));
        tt_utf8_to_utf16(n.c_str(), -1, m[k].Name, 128);
    }
    return NO_ERROR_;
}
struct IPADDR_ROW { DWORD dwAddr, dwIndex, dwMask, dwBCastAddr, dwReasmSize; unsigned short unused1, wType; };
static WINAPI DWORD tt_GetIpAddrTable(void *buf, ULONG *size, BOOL order)
{
    (void)order;
    if (!size) return ERR_INVALID_PARAMETER;
    std::vector<ifc> list = interfaces();
    std::vector<IPADDR_ROW> rows;
    for (ifc &i : list)
        for (uaddr &u : i.v4) {
            IPADDR_ROW r = {};
            r.dwAddr = ((sockaddr_in *)&u.a)->sin_addr.s_addr; r.dwIndex = i.index;
            r.dwMask = u.prefix ? htonl(0xFFFFFFFFu << (32 - u.prefix)) : 0;
            r.dwBCastAddr = 1; r.dwReasmSize = 65535; r.wType = 1;   /* MIB_IPADDR_PRIMARY */
            rows.push_back(r);
        }
    ULONG need = (ULONG)(4 + rows.size() * sizeof(IPADDR_ROW));
    if (!buf || *size < need) { *size = need; return ERR_INSUFFICIENT_BUFFER; }
    *(DWORD *)buf = (DWORD)rows.size();
    if (!rows.empty()) memcpy((char *)buf + 4, rows.data(), rows.size() * sizeof(IPADDR_ROW));
    return NO_ERROR_;
}

/* FIXED_INFO: host name, domain, DNS servers */
struct FIXED_INFO_ { char HostName[132], DomainName[132]; IP_ADDR_STR *CurrentDnsServer; IP_ADDR_STR DnsServerList; UINT NodeType; char ScopeId[260]; UINT EnableRouting, EnableProxy, EnableDns; };
TT_ASSERT64(sizeof(FIXED_INFO_) == 600, "FIXED_INFO layout");
static WINAPI DWORD tt_GetNetworkParams(FIXED_INFO_ *fi, ULONG *size)
{
    if (!size) return ERR_INVALID_PARAMETER;
    std::vector<sockaddr_storage> dns, all = dns_servers();
    for (auto &d : all) if (d.ss_family == AF_INET) dns.push_back(d);
    ULONG need = (ULONG)(sizeof(FIXED_INFO_) + (dns.size() > 1 ? (dns.size() - 1) * sizeof(IP_ADDR_STR) : 0));
    if (!fi || *size < need) { *size = need; return ERR_BUFFER_OVERFLOW; }
    memset(fi, 0, need);
    char host[256] = "";
    gethostname(host, sizeof host);
    char *dot = strchr(host, '.');
    if (dot) { *dot = 0; snprintf(fi->DomainName, sizeof fi->DomainName, "%s", dot + 1); }
    snprintf(fi->HostName, sizeof fi->HostName, "%s", host);
    IP_ADDR_STR *s = &fi->DnsServerList, *extra = (IP_ADDR_STR *)(fi + 1);
    for (size_t k = 0; k < dns.size(); k++) { if (k) { s->Next = extra; s = extra++; } ipstr(s->IpAddress, &dns[k]); }
    fi->CurrentDnsServer = dns.empty() ? nullptr : &fi->DnsServerList;
    fi->NodeType = 8;   /* HYBRID_NODETYPE */
    fi->EnableDns = 1;
    return NO_ERROR_;
}

/* ------------------------------------------------------------------ names, indexes, LUIDs */

static WINAPI DWORD tt_if_nametoindex(const char *name) { return name ? if_nametoindex(name) : 0; }
static WINAPI char *tt_if_indextoname(DWORD idx, char *buf) { return buf ? if_indextoname(idx, buf) : nullptr; }
static WINAPI DWORD tt_ConvertInterfaceIndexToLuid(DWORD idx, ULONG64 *luid)
{
    if (!luid) return ERR_INVALID_PARAMETER;
    std::vector<ifc> list = interfaces(); const ifc *i;
    if (!idx || !find_if(list, 0, idx, &i)) { *luid = 0; return ERR_FILE_NOT_FOUND; }
    *luid = luid_of(*i);
    return NO_ERROR_;
}
static WINAPI DWORD tt_ConvertInterfaceLuidToIndex(const ULONG64 *luid, DWORD *idx)
{
    if (!luid || !idx) return ERR_INVALID_PARAMETER;
    std::vector<ifc> list = interfaces(); const ifc *i;
    if (!*luid || !find_if(list, *luid, 0, &i)) { *idx = 0; return ERR_FILE_NOT_FOUND; }
    *idx = i->index;
    return NO_ERROR_;
}
static WINAPI DWORD tt_ConvertInterfaceLuidToNameA(const ULONG64 *luid, char *name, SIZE_T len)
{
    if (!luid || !name) return ERR_INVALID_PARAMETER;
    std::vector<ifc> list = interfaces(); const ifc *i;
    if (!find_if(list, *luid, 0, &i)) return ERR_FILE_NOT_FOUND;
    if (len < i->name.size() + 1) return ERR_INSUFFICIENT_BUFFER;
    memcpy(name, i->name.c_str(), i->name.size() + 1);
    return NO_ERROR_;
}
static WINAPI DWORD tt_ConvertInterfaceLuidToNameW(const ULONG64 *luid, WCHAR *name, SIZE_T len)
{
    char b[IF_NAMESIZE + 1];
    DWORD r = tt_ConvertInterfaceLuidToNameA(luid, b, sizeof b);
    if (r) return r;
    if (len < strlen(b) + 1) return ERR_INSUFFICIENT_BUFFER;
    tt_utf8_to_utf16(b, -1, name, (int)len);
    return NO_ERROR_;
}
static WINAPI DWORD tt_ConvertInterfaceNameToLuidA(const char *name, ULONG64 *luid)
{
    if (!name || !luid) return ERR_INVALID_PARAMETER;
    std::vector<ifc> list = interfaces();
    for (const ifc &i : list) if (i.name == name) { *luid = luid_of(i); return NO_ERROR_; }
    return ERR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_ConvertInterfaceNameToLuidW(const WCHAR *name, ULONG64 *luid) { tt::U8 n(name); return tt_ConvertInterfaceNameToLuidA(n.c_str(), luid); }
static WINAPI DWORD tt_ConvertInterfaceLuidToGuid(const ULONG64 *luid, IP_GUID *g)
{
    if (!luid || !g) return ERR_INVALID_PARAMETER;
    std::vector<ifc> list = interfaces(); const ifc *i;
    if (!find_if(list, *luid, 0, &i)) return ERR_FILE_NOT_FOUND;
    *g = guid_of(i->name);
    return NO_ERROR_;
}
static WINAPI DWORD tt_ConvertInterfaceGuidToLuid(const IP_GUID *g, ULONG64 *luid)
{
    if (!g || !luid) return ERR_INVALID_PARAMETER;
    std::vector<ifc> list = interfaces();
    for (const ifc &i : list) { IP_GUID x = guid_of(i.name); if (!memcmp(&x, g, sizeof x)) { *luid = luid_of(i); return NO_ERROR_; } }
    return ERR_FILE_NOT_FOUND;
}

/* the interface a packet to dst would leave by (a connected UDP socket tells the source address) */
static DWORD best_interface(const sockaddr_storage &dst, socklen_t dl, DWORD *idx)
{
    int u = socket(dst.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    sockaddr_storage loc; socklen_t ll = sizeof loc;
    bool ok = u >= 0 && !connect(u, (const sockaddr *)&dst, dl) && !getsockname(u, (sockaddr *)&loc, &ll);
    if (u >= 0) close(u);
    if (!ok) return 1232;   /* ERROR_HOST_UNREACHABLE */
    std::vector<ifc> list = interfaces();
    for (const ifc &i : list)
        for (const uaddr &a : loc.ss_family == AF_INET ? i.v4 : i.v6) {
            bool same = loc.ss_family == AF_INET ? ((sockaddr_in *)&a.a)->sin_addr.s_addr == ((sockaddr_in *)&loc)->sin_addr.s_addr
                                                 : !memcmp(&((sockaddr_in6 *)&a.a)->sin6_addr, &((sockaddr_in6 *)&loc)->sin6_addr, 16);
            if (same) { *idx = i.index; return NO_ERROR_; }
        }
    return ERR_FILE_NOT_FOUND;
}
static WINAPI DWORD tt_GetBestInterface(DWORD dst, DWORD *idx)
{
    if (!idx) return ERR_INVALID_PARAMETER;
    sockaddr_storage s = {}; sockaddr_in *a = (sockaddr_in *)&s; a->sin_family = AF_INET; a->sin_port = htons(9); a->sin_addr.s_addr = dst;
    return best_interface(s, sizeof *a, idx);
}
static WINAPI DWORD tt_GetBestInterfaceEx(const void *dst, DWORD *idx)
{
    if (!dst || !idx) return ERR_INVALID_PARAMETER;
    sockaddr_storage s = {};
    uint16_t f = *(const uint16_t *)dst;
    if (f == WS_AF_INET6) { memcpy(&s, dst, sizeof(sockaddr_in6)); s.ss_family = AF_INET6; if (!((sockaddr_in6 *)&s)->sin6_port) ((sockaddr_in6 *)&s)->sin6_port = htons(9); return best_interface(s, sizeof(sockaddr_in6), idx); }
    if (f != AF_INET) return ERR_INVALID_PARAMETER;
    memcpy(&s, dst, sizeof(sockaddr_in));
    if (!((sockaddr_in *)&s)->sin_port) ((sockaddr_in *)&s)->sin_port = htons(9);
    return best_interface(s, sizeof(sockaddr_in), idx);
}
/* GetBestRoute2: the kernel's own route lookup (RTM_GETROUTE, what "ip route get" asks). A plain
 * lookup gives the interface, gateway and preferred source; RTM_F_FIB_MATCH gives the routing table
 * entry that matched (its prefix, metric and origin), which is what Windows reports as the route. */
namespace {
struct route_info { bool ok; int err; unsigned char dst_len, type, protocol; unsigned oif; uint32_t prio;
                    uint8_t dst[16], gw[16], src[16]; bool has_dst, has_gw, has_src; };
route_info route_get(int fam, const uint8_t *dst, const uint8_t *src, unsigned oif, bool fib_match)
{
    route_info ri = {};
    int alen = fam == AF_INET ? 4 : 16;
    struct { nlmsghdr h; rtmsg r; char attrs[128]; } req = {};
    req.h.nlmsg_len = NLMSG_LENGTH(sizeof(rtmsg));
    req.h.nlmsg_type = RTM_GETROUTE;
    req.h.nlmsg_flags = NLM_F_REQUEST;
    req.r.rtm_family = (unsigned char)fam;
    req.r.rtm_dst_len = (unsigned char)(alen * 8);
    if (fib_match) req.r.rtm_flags = RTM_F_FIB_MATCH;
    auto add = [&](unsigned short type, const void *data, int n) {
        rtattr *a = (rtattr *)((char *)&req + NLMSG_ALIGN(req.h.nlmsg_len));
        a->rta_type = type; a->rta_len = (unsigned short)RTA_LENGTH(n);
        memcpy(RTA_DATA(a), data, (size_t)n);
        req.h.nlmsg_len = NLMSG_ALIGN(req.h.nlmsg_len) + RTA_ALIGN(a->rta_len);
    };
    add(RTA_DST, dst, alen);
    if (src) { add(RTA_SRC, src, alen); req.r.rtm_src_len = (unsigned char)(alen * 8); }
    if (oif) add(RTA_OIF, &oif, 4);
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) { ri.err = errno; return ri; }
    sockaddr_nl sa = {}; sa.nl_family = AF_NETLINK;
    timeval tv = { 2, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    alignas(nlmsghdr) char buf[4096];
    ssize_t n = -1;
    if (sendto(fd, &req, req.h.nlmsg_len, 0, (sockaddr *)&sa, sizeof sa) >= 0) n = recv(fd, buf, sizeof buf, 0);
    if (n < 0) ri.err = errno;
    close(fd);
    for (nlmsghdr *h = (nlmsghdr *)buf; n > 0 && NLMSG_OK(h, (unsigned)n); h = NLMSG_NEXT(h, n)) {
        if (h->nlmsg_type == NLMSG_ERROR) { ri.err = -((nlmsgerr *)NLMSG_DATA(h))->error; break; }
        if (h->nlmsg_type != RTM_NEWROUTE) continue;
        rtmsg *r = (rtmsg *)NLMSG_DATA(h);
        ri.ok = true; ri.dst_len = r->rtm_dst_len; ri.type = r->rtm_type; ri.protocol = r->rtm_protocol;
        int len = (int)RTM_PAYLOAD(h);
        for (rtattr *a = RTM_RTA(r); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
            int dl = (int)RTA_PAYLOAD(a);
            if (a->rta_type == RTA_OIF && dl == 4) memcpy(&ri.oif, RTA_DATA(a), 4);
            else if (a->rta_type == RTA_PRIORITY && dl == 4) memcpy(&ri.prio, RTA_DATA(a), 4);
            else if (a->rta_type == RTA_DST && dl == alen) { memcpy(ri.dst, RTA_DATA(a), (size_t)alen); ri.has_dst = true; }
            else if (a->rta_type == RTA_GATEWAY && dl == alen) { memcpy(ri.gw, RTA_DATA(a), (size_t)alen); ri.has_gw = true; }
            else if (a->rta_type == RTA_PREFSRC && dl == alen) { memcpy(ri.src, RTA_DATA(a), (size_t)alen); ri.has_src = true; }
        }
        break;
    }
    return ri;
}
#pragma pack(push, 4)
struct SOCKADDR_INET_ { uint16_t family; uint16_t port; union { struct { uint8_t a4[4]; uint8_t zero[8]; } v4; struct { uint32_t flow; uint8_t a6[16]; uint32_t scope; } v6; } u; };
struct IPFORWARD_ROW2 {
    uint64_t InterfaceLuid; DWORD InterfaceIndex;
    SOCKADDR_INET_ DestinationPrefix; uint8_t PrefixLength;   /* IP_ADDRESS_PREFIX */
    SOCKADDR_INET_ NextHop; uint8_t SitePrefixLength;
    DWORD ValidLifetime, PreferredLifetime, Metric; int Protocol;
    uint8_t Loopback, AutoconfigureAddress, Publish, Immortal;
    DWORD Age; int Origin;
};
#pragma pack(pop)
static_assert(sizeof(SOCKADDR_INET_) == 28 && sizeof(IPFORWARD_ROW2) == 104, "MIB_IPFORWARD_ROW2 layout");
void put_inet(SOCKADDR_INET_ *s, int fam, const uint8_t *a, uint32_t scope)
{
    memset(s, 0, sizeof *s);
    if (fam == AF_INET) { s->family = AF_INET; if (a) memcpy(s->u.v4.a4, a, 4); }
    else { s->family = WS_AF_INET6; if (a) memcpy(s->u.v6.a6, a, 16); s->u.v6.scope = scope; }
}
}
static WINAPI DWORD tt_GetBestRoute2(const uint64_t *luid, DWORD index, const SOCKADDR_INET_ *source, const SOCKADDR_INET_ *dest,
                                     ULONG sort, IPFORWARD_ROW2 *route, SOCKADDR_INET_ *best_src)
{
    (void)sort;
    if (!dest || !route || !best_src) return ERR_INVALID_PARAMETER;
    int fam = dest->family == AF_INET ? AF_INET : dest->family == WS_AF_INET6 ? AF_INET6 : 0;
    if (!fam || (source && source->family && source->family != dest->family)) return ERR_INVALID_PARAMETER;
    const uint8_t *d = fam == AF_INET ? dest->u.v4.a4 : dest->u.v6.a6;
    const uint8_t *s = nullptr;
    static const uint8_t zero[16] = {};
    if (source && source->family && memcmp(fam == AF_INET ? source->u.v4.a4 : source->u.v6.a6, zero, fam == AF_INET ? 4 : 16))
        s = fam == AF_INET ? source->u.v4.a4 : source->u.v6.a6;
    std::vector<ifc> list = interfaces(); const ifc *want = nullptr;
    if (((luid && *luid) || index) && !find_if(list, luid ? *luid : 0, index, &want)) return ERR_FILE_NOT_FOUND;
    unsigned oif = want ? want->index : fam == AF_INET6 ? dest->u.v6.scope : 0;   /* a link-local destination names its link */
    route_info r = route_get(fam, d, s, oif, false);
    if (!r.ok) return r.err == ENETUNREACH || r.err == EHOSTUNREACH ? 1231 /* ERROR_NETWORK_UNREACHABLE */ : r.err == EINVAL ? ERR_INVALID_PARAMETER : 1168 /* ERROR_NOT_FOUND */;
    if (r.type == RTN_UNREACHABLE || r.type == RTN_BLACKHOLE || r.type == RTN_PROHIBIT) return 1231;
    route_info m = route_get(fam, d, s, oif, true);   /* the table entry (falls back to the host route on old kernels) */
    if (!m.ok) m = r;
    const ifc *out = nullptr;
    for (const ifc &i : list) if (i.index == r.oif) out = &i;
    if (!out) return 1168;
    memset(route, 0, sizeof *route);
    route->InterfaceLuid = luid_of(*out); route->InterfaceIndex = out->index;
    put_inet(&route->DestinationPrefix, fam, m.has_dst ? m.dst : nullptr, 0);
    route->PrefixLength = m.dst_len;
    put_inet(&route->NextHop, fam, r.has_gw ? r.gw : nullptr, 0);   /* on-link: the unspecified address */
    route->ValidLifetime = route->PreferredLifetime = 0xFFFFFFFF;
    route->Metric = m.prio;
    bool kernel = m.protocol == RTPROT_KERNEL || m.type == RTN_LOCAL;
    route->Protocol = kernel ? 2 /* MIB_IPPROTO_LOCAL */ : 3 /* MIB_IPPROTO_NETMGMT */;
    route->Loopback = m.type == RTN_LOCAL || (out->flags & IFF_LOOPBACK);
    route->AutoconfigureAddress = m.protocol == RTPROT_RA;
    route->Immortal = kernel;
    route->Origin = m.protocol == RTPROT_DHCP ? 2 /* NlroDHCP */ : m.protocol == RTPROT_RA ? 3 /* NlroRouterAdvertisement */ : kernel ? 1 /* NlroWellKnown */ : 0 /* NlroManual */;
    uint8_t src[16] = {};
    if (s) memcpy(src, s, fam == AF_INET ? 4 : 16);
    else if (r.has_src) memcpy(src, r.src, sizeof src);
    else {   /* no preferred source in the route: the address a connected socket would use */
        int u = socket(fam, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        sockaddr_storage to = {}, loc = {}; socklen_t tl, ll = sizeof loc;
        if (fam == AF_INET) { sockaddr_in *a = (sockaddr_in *)&to; a->sin_family = AF_INET; a->sin_port = htons(9); memcpy(&a->sin_addr, d, 4); tl = sizeof *a; }
        else { sockaddr_in6 *a = (sockaddr_in6 *)&to; a->sin6_family = AF_INET6; a->sin6_port = htons(9); memcpy(&a->sin6_addr, d, 16); a->sin6_scope_id = out->index; tl = sizeof *a; }
        if (u >= 0 && !connect(u, (sockaddr *)&to, tl) && !getsockname(u, (sockaddr *)&loc, &ll))
            memcpy(src, fam == AF_INET ? (void *)&((sockaddr_in *)&loc)->sin_addr : (void *)&((sockaddr_in6 *)&loc)->sin6_addr, fam == AF_INET ? 4 : 16);
        if (u >= 0) close(u);
    }
    put_inet(best_src, fam, src, fam == AF_INET6 && src[0] == 0xFE && (src[1] & 0xC0) == 0x80 ? out->index : 0);
    return NO_ERROR_;
}
static WINAPI DWORD tt_IpReleaseAddress(void *a) { (void)a; return ERR_NOT_SUPPORTED; }
static WINAPI DWORD tt_IpRenewAddress(void *a) { (void)a; return ERR_NOT_SUPPORTED; }

/* ------------------------------------------------------------------ change notifications */

namespace {
typedef struct { ULONG_PTR Internal, InternalHigh; DWORD Offset, OffsetHigh; HANDLE hEvent; } OV_;
typedef void (WINAPI *mib_cb)(void *ctx, void *row, int type);
struct mib_sub { int kind; mib_cb cb; void *ctx; ULONG family; bool initial; };   /* kind 0 interface, 1 unicast address, 2 route */
pthread_mutex_t note_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t note_cond = PTHREAD_COND_INITIALIZER;
std::vector<OV_ *> addr_waiters, route_waiters;   /* NotifyAddrChange / NotifyRouteChange, one-shot */
std::vector<mib_sub *> subs;
uint64_t note_gen;
bool monitor_started;
HANDLE note_handle;

void complete_waiters(std::vector<OV_ *> &w)
{
    for (OV_ *ov : w) {
        __atomic_store_n(&ov->Internal, (ULONG_PTR)0, __ATOMIC_RELEASE);
        if (ov->hEvent) { tt::Ref e = tt::handle(ov->hEvent, TT_OBJ_EVENT); if (e) tt_event_set(e.get()); }
    }
    w.clear();
}
void call_subs(int kind, int type, const ifc *i)
{
    std::vector<mib_sub> now;
    { tt::ScopedLock l(note_lock); for (mib_sub *s : subs) if (s->kind == kind) now.push_back(*s); }
    alignas(8) uint8_t row[256];   /* MIB_IPINTERFACE_ROW / MIB_UNICASTIPADDRESS_ROW / MIB_IPFORWARD_ROW2: the identifying fields */
    for (mib_sub &s : now) {
        memset(row, 0, sizeof row);
        if (i) {
            if (kind == 0) { *(ULONG *)row = s.family ? s.family : AF_INET; *(ULONG64 *)(row + 8) = luid_of(*i); *(DWORD *)(row + 16) = i->index; }
            else if (kind == 1) { ((uint16_t *)row)[0] = (uint16_t)(s.family ? s.family : AF_INET); *(ULONG64 *)(row + 32) = luid_of(*i); *(DWORD *)(row + 40) = i->index; }
            else { *(ULONG64 *)row = luid_of(*i); *(DWORD *)(row + 8) = i->index; }
        }
        s.cb(s.ctx, i ? row : nullptr, type);
    }
}
/* a Windows thread: callbacks are PE code */
WINAPI DWORD monitor(void *)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    sockaddr_nl sa = {}; sa.nl_family = AF_NETLINK;
    sa.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE;
    if (fd < 0 || bind(fd, (sockaddr *)&sa, sizeof sa)) { if (fd >= 0) close(fd); return 1; }
    char buf[8192];
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n < 0) { if (errno == EINTR || errno == ENOBUFS) continue; break; }
        bool addr = false, link = false, route = false;
        for (nlmsghdr *h = (nlmsghdr *)buf; NLMSG_OK(h, (unsigned)n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == RTM_NEWADDR || h->nlmsg_type == RTM_DELADDR) addr = true;
            if (h->nlmsg_type == RTM_NEWLINK || h->nlmsg_type == RTM_DELLINK) link = true;
            if (h->nlmsg_type == RTM_NEWROUTE || h->nlmsg_type == RTM_DELROUTE) route = true;
        }
        {
            tt::ScopedLock l(note_lock);
            if (addr || link) complete_waiters(addr_waiters);
            if (route) complete_waiters(route_waiters);
            note_gen++;
            pthread_cond_broadcast(&note_cond);
        }
        std::vector<ifc> list = interfaces();
        const ifc *any = list.empty() ? nullptr : &list.back();
        if (link || addr) call_subs(0, 0 /* MibParameterNotification */, any);
        if (addr) call_subs(1, 0, any);
        if (route) call_subs(2, 0, any);
    }
    close(fd);
    return 0;
}
void start_monitor()
{
    tt::ScopedLock l(note_lock);
    if (monitor_started) return;
    monitor_started = true;
    typedef HANDLE (WINAPI *ct_t)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
    HANDLE th = ((ct_t)tt_builtin_lookup("kernel32", "CreateThread"))(nullptr, 64 << 10, monitor, nullptr, 0, nullptr);
    if (th) tt_handle_close(th);
}
HANDLE notify_handle()   /* the handle NotifyAddrChange hands out: a manual-reset event nobody signals */
{
    tt::ScopedLock l(note_lock);
    if (!note_handle) { tt_object *o = tt_object_new(TT_OBJ_EVENT); o->u.event.manual = true; note_handle = tt_handle_alloc(o); }
    return note_handle;
}
DWORD notify(std::vector<OV_ *> &w, HANDLE *h, OV_ *ov)
{
    start_monitor();
    if (!ov) {   /* synchronous: wait for the next change */
        tt::ScopedLock l(note_lock);
        uint64_t g = note_gen;
        while (note_gen == g) pthread_cond_wait(&note_cond, &note_lock);
        return NO_ERROR_;
    }
    if (h) *h = notify_handle();
    ov->InternalHigh = 0;
    __atomic_store_n(&ov->Internal, (ULONG_PTR)0x103, __ATOMIC_RELEASE);
    { tt::ScopedLock l(note_lock); w.push_back(ov); }
    return ERR_IO_PENDING;
}
}
static WINAPI DWORD tt_NotifyAddrChange(HANDLE *h, OV_ *ov) { return notify(addr_waiters, h, ov); }
static WINAPI DWORD tt_NotifyRouteChange(HANDLE *h, OV_ *ov) { return notify(route_waiters, h, ov); }
static WINAPI BOOL tt_CancelIPChangeNotify(OV_ *ov)
{
    if (!ov) return FALSE;
    tt::ScopedLock l(note_lock);
    for (std::vector<OV_ *> *w : { &addr_waiters, &route_waiters })
        for (size_t k = 0; k < w->size(); k++)
            if ((*w)[k] == ov) { w->erase(w->begin() + (long)k); __atomic_store_n(&ov->Internal, (ULONG_PTR)0xC0000120, __ATOMIC_RELEASE); return TRUE; }
    return FALSE;
}
struct initial_note { mib_cb cb; void *ctx; };
static WINAPI DWORD initial_thread(void *p)   /* MibInitialNotification arrives on another thread, as on Windows */
{
    initial_note *n = (initial_note *)p;
    n->cb(n->ctx, nullptr, 3 /* MibInitialNotification */);
    delete n;
    return 0;
}
static DWORD subscribe(int kind, ULONG family, mib_cb cb, void *ctx, BOOLEAN initial, HANDLE *out)
{
    if (!cb || !out) return ERR_INVALID_PARAMETER;
    mib_sub *s = new mib_sub{ kind, cb, ctx, family, initial != 0 };
    { tt::ScopedLock l(note_lock); subs.push_back(s); }
    start_monitor();
    *out = (HANDLE)s;
    if (initial) {
        typedef HANDLE (WINAPI *ct_t)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
        HANDLE th = ((ct_t)tt_builtin_lookup("kernel32", "CreateThread"))(nullptr, 64 << 10, initial_thread, new initial_note{ cb, ctx }, 0, nullptr);
        if (th) tt_handle_close(th);
    }
    return NO_ERROR_;
}
static WINAPI DWORD tt_NotifyIpInterfaceChange(USHORT family, mib_cb cb, void *ctx, BOOLEAN initial, HANDLE *h) { return subscribe(0, family, cb, ctx, initial, h); }
static WINAPI DWORD tt_NotifyUnicastIpAddressChange(USHORT family, mib_cb cb, void *ctx, BOOLEAN initial, HANDLE *h) { return subscribe(1, family, cb, ctx, initial, h); }
static WINAPI DWORD tt_NotifyRouteChange2(USHORT family, mib_cb cb, void *ctx, BOOLEAN initial, HANDLE *h) { return subscribe(2, family, cb, ctx, initial, h); }
static WINAPI DWORD tt_CancelMibChangeNotify2(HANDLE h)
{
    tt::ScopedLock l(note_lock);
    for (size_t k = 0; k < subs.size(); k++) if ((HANDLE)subs[k] == h) { delete subs[k]; subs.erase(subs.begin() + (long)k); return NO_ERROR_; }
    return ERR_INVALID_PARAMETER;
}

/* SendARP(dest, src, mac, len): from /proc/net/arp (no packet is sent; the kernel table is current
 * for gateways and recently contacted hosts) */
static WINAPI DWORD tt_SendARP(DWORD dest, DWORD src, void *mac, ULONG *len)
{
    (void)src;
    if (!mac || !len || *len < 6) return ERROR_INVALID_PARAMETER;
    FILE *f = fopen("/proc/net/arp", "r");
    if (!f) return 31;   /* ERROR_GEN_FAILURE */
    char line[256]; DWORD r = 67;   /* ERROR_BAD_NET_NAME: not in the table */
    unsigned char ip[4]; memcpy(ip, &dest, 4);
    char want[20]; snprintf(want, sizeof want, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    while (fgets(line, sizeof line, f)) {
        char addr[64], hw[64]; unsigned type, flags;
        if (sscanf(line, "%63s 0x%x 0x%x %63s", addr, &type, &flags, hw) != 4 || strcmp(addr, want) || !(flags & 2)) continue;
        unsigned m[6];
        if (sscanf(hw, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6) continue;
        for (int k = 0; k < 6; k++) ((BYTE *)mac)[k] = (BYTE)m[k];
        *len = 6; r = 0;
        break;
    }
    fclose(f);
    return r;
}

/* ---- connection tables: /proc/net/{tcp,tcp6,udp,udp6}, owners from /proc/<pid>/fd ---- */
/* GetExtendedTcpTable / GetExtendedUdpTable / GetTcpTable / GetUdpTable. Programs find their own
 * helper processes' ports this way (Battle.net's setup looks for its Update Agent's listener).
 * Addresses and ports in network byte order, states as MIB_TCP_STATE; process IDs are host PIDs,
 * like Titania's GetCurrentProcessId. Owners are found for the user's own processes. */
namespace {
struct conn { bool v6; uint8_t laddr[16], raddr[16]; uint32_t lport, rport, state, scope, pid; unsigned long inode; };
DWORD mib_state(unsigned st)
{
    static const DWORD map[] = { 0, 5, 3, 4, 6, 7, 11, 1, 8, 10, 2, 9 };   /* Linux TCP_* -> MIB_TCP_STATE */
    return st < sizeof map / sizeof map[0] ? map[st] : 1;
}
void hex_addr(const char *h, bool v6, uint8_t *out)
{
    memset(out, 0, 16);
    int words = v6 ? 4 : 1;
    for (int w = 0; w < words; w++) {   /* each 32-bit word printed in host (little-endian) order */
        char b[9]; memcpy(b, h + w * 8, 8); b[8] = 0;
        uint32_t v = (uint32_t)strtoul(b, nullptr, 16);
        memcpy(out + w * 4, &v, 4);
    }
}
void read_proc_net(const char *file, bool v6, bool tcp, std::vector<conn> &out)
{
    FILE *f = fopen(file, "r");
    if (!f) return;
    char line[512];
    if (!fgets(line, sizeof line, f)) { fclose(f); return; }
    while (fgets(line, sizeof line, f)) {
        char la[64], ra[64]; unsigned st; unsigned long inode;
        if (sscanf(line, "%*d: %63s %63s %x %*s %*s %*s %*d %*d %lu", la, ra, &st, &inode) != 4) continue;
        conn c = {};
        c.v6 = v6;
        char *lp = strchr(la, ':'), *rp = strchr(ra, ':');
        if (!lp || !rp) continue;
        *lp++ = 0; *rp++ = 0;
        hex_addr(la, v6, c.laddr); hex_addr(ra, v6, c.raddr);
        c.lport = htons((uint16_t)strtoul(lp, nullptr, 16)); c.rport = htons((uint16_t)strtoul(rp, nullptr, 16));
        c.state = tcp ? mib_state(st) : 0;
        c.inode = inode;
        out.push_back(c);
    }
    fclose(f);
}
/* socket inode -> owning pid, for the processes we may look into */
void find_owners(std::vector<conn> &v)
{
    if (v.empty()) return;
    DIR *d = opendir("/proc");
    if (!d) return;
    while (dirent *e = readdir(d)) {
        if (e->d_name[0] < '1' || e->d_name[0] > '9') continue;
        char path[64]; snprintf(path, sizeof path, "/proc/%s/fd", e->d_name);
        DIR *fd = opendir(path);
        if (!fd) continue;
        while (dirent *x = readdir(fd)) {
            char l[96], t[64];
            snprintf(l, sizeof l, "%s/%s", path, x->d_name);
            ssize_t n = readlink(l, t, sizeof t - 1);
            if (n <= 8 || strncmp(t, "socket:[", 8)) continue;
            t[n] = 0;
            unsigned long ino = strtoul(t + 8, nullptr, 10);
            for (conn &c : v) if (c.inode == ino) c.pid = (uint32_t)atoi(e->d_name);
        }
        closedir(fd);
    }
    closedir(d);
}
bool by_local(const conn &a, const conn &b)
{
    int r = memcmp(a.laddr, b.laddr, 16);
    if (r) return r < 0;
    if (ntohs((uint16_t)a.lport) != ntohs((uint16_t)b.lport)) return ntohs((uint16_t)a.lport) < ntohs((uint16_t)b.lport);
    r = memcmp(a.raddr, b.raddr, 16);
    return r ? r < 0 : ntohs((uint16_t)a.rport) < ntohs((uint16_t)b.rport);
}
std::vector<conn> connections(bool tcp, bool v6, bool owners)
{
    std::vector<conn> v;
    read_proc_net(tcp ? (v6 ? "/proc/net/tcp6" : "/proc/net/tcp") : (v6 ? "/proc/net/udp6" : "/proc/net/udp"), v6, tcp, v);
    if (owners) find_owners(v);
    return v;
}
DWORD put_table(void *buf, DWORD *size, const std::vector<conn> &rows, size_t rowsz, size_t align, void (*row)(const conn &, BYTE *))
{
    if (!size) return ERROR_INVALID_PARAMETER;
    size_t head = align > 4 ? align : 4, need = head + rowsz * rows.size();
    if (!buf || *size < need) { *size = (DWORD)need; return 122 /* ERROR_INSUFFICIENT_BUFFER */; }
    memset(buf, 0, need);
    *(DWORD *)buf = (DWORD)rows.size();
    for (size_t i = 0; i < rows.size(); i++) row(rows[i], (BYTE *)buf + head + rowsz * i);
    *size = (DWORD)need;
    return 0;
}
void put32(BYTE *p, size_t off, uint32_t v) { memcpy(p + off, &v, 4); }
/* MIB_TCPROW(_OWNER_PID/_OWNER_MODULE): state, local addr, local port, remote addr, remote port, pid */
void tcp4_row(const conn &c, BYTE *p) { put32(p, 0, c.state); memcpy(p + 4, c.laddr, 4); put32(p, 8, c.lport); memcpy(p + 12, c.raddr, 4); put32(p, 16, c.rport); put32(p, 20, c.pid); }
/* MIB_TCP6ROW_OWNER_PID: local addr, scope, port, remote addr, scope, port, state, pid */
void tcp6_row(const conn &c, BYTE *p) { memcpy(p, c.laddr, 16); put32(p, 20, c.lport); memcpy(p + 24, c.raddr, 16); put32(p, 44, c.rport); put32(p, 48, c.state); put32(p, 52, c.pid); }
void udp4_row(const conn &c, BYTE *p) { memcpy(p, c.laddr, 4); put32(p, 4, c.lport); put32(p, 8, c.pid); }
void udp6_row(const conn &c, BYTE *p) { memcpy(p, c.laddr, 16); put32(p, 20, c.lport); put32(p, 24, c.pid); }
} // namespace

static WINAPI DWORD tt_GetExtendedTcpTable(void *buf, DWORD *size, BOOL order, ULONG af, int cls, ULONG reserved)
{
    (void)reserved;
    if (af != AF_INET && af != 23 /* AF_INET6 */) return ERROR_INVALID_PARAMETER;
    bool v6 = af != AF_INET;
    if (cls < 0 || cls > 8 || (v6 && cls < 3)) return ERROR_INVALID_PARAMETER;   /* IPv6 has only the owner classes */
    int kind = cls % 3;   /* 0 listeners, 1 connections, 2 all */
    std::vector<conn> all = connections(true, v6, cls >= 3), rows;
    for (const conn &c : all) if (kind == 2 || (kind == 0) == (c.state == 2 /* LISTEN */)) rows.push_back(c);
    if (order) std::sort(rows.begin(), rows.end(), by_local);
    bool module = cls >= 6;   /* OWNER_MODULE rows: + creation time and 16 module words */
    if (!v6) return put_table(buf, size, rows, cls < 3 ? 20 : module ? 160 : 24, module ? 8 : 4, tcp4_row);
    return put_table(buf, size, rows, module ? 192 : 56, module ? 8 : 4, tcp6_row);
}
static WINAPI DWORD tt_GetExtendedUdpTable(void *buf, DWORD *size, BOOL order, ULONG af, int cls, ULONG reserved)
{
    (void)reserved;
    if ((af != AF_INET && af != 23) || cls < 0 || cls > 2) return ERROR_INVALID_PARAMETER;
    bool v6 = af != AF_INET;
    std::vector<conn> rows = connections(false, v6, cls >= 1);
    if (order) std::sort(rows.begin(), rows.end(), by_local);
    bool module = cls == 2;
    if (!v6) return put_table(buf, size, rows, cls == 0 ? 8 : module ? 160 : 12, module ? 8 : 4, udp4_row);
    return put_table(buf, size, rows, module ? 176 : 28, module ? 8 : 4, udp6_row);
}
static WINAPI DWORD tt_GetTcpTable(void *buf, DWORD *size, BOOL order) { return tt_GetExtendedTcpTable(buf, size, order, AF_INET, 2 /* TCP_TABLE_BASIC_ALL */, 0); }
static WINAPI DWORD tt_GetUdpTable(void *buf, DWORD *size, BOOL order) { return tt_GetExtendedUdpTable(buf, size, order, AF_INET, 0, 0); }

TT_EXPORTS("iphlpapi", iphlpapi,
    TT_X(SendARP), TT_X(GetExtendedTcpTable), TT_X(GetExtendedUdpTable), TT_X(GetTcpTable), TT_X(GetUdpTable),
    TT_X(GetAdaptersAddresses), TT_X(GetAdaptersInfo), TT_X(GetIfTable2), TT_X(GetIfTable2Ex), TT_X(FreeMibTable), TT_X(GetIfEntry2),
    TT_X(GetIfEntry2Ex), TT_X(GetNumberOfInterfaces), TT_X(GetInterfaceInfo), TT_X(GetIpAddrTable), TT_X(GetNetworkParams),
    TT_X(if_nametoindex), TT_X(if_indextoname), TT_X(ConvertInterfaceIndexToLuid), TT_X(ConvertInterfaceLuidToIndex),
    TT_X(ConvertInterfaceLuidToNameA), TT_X(ConvertInterfaceLuidToNameW), TT_X(ConvertInterfaceNameToLuidA), TT_X(ConvertInterfaceNameToLuidW),
    TT_X(ConvertInterfaceLuidToGuid), TT_X(ConvertInterfaceGuidToLuid), TT_X(GetBestInterface), TT_X(GetBestInterfaceEx), TT_X(GetBestRoute2),
    TT_X(IpReleaseAddress), TT_X(IpRenewAddress), TT_X(NotifyAddrChange), TT_X(NotifyRouteChange), TT_X(CancelIPChangeNotify),
    TT_X(NotifyIpInterfaceChange), TT_X(NotifyUnicastIpAddressChange), TT_X(NotifyRouteChange2), TT_X(CancelMibChangeNotify2))
