/* IP Helper: adapters, interface tables, LUID/index/name conversions, change notifications. */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static volatile LONG initial_seen; static DWORD initial_tid;
static void WINAPI on_change(PVOID ctx, PMIB_IPINTERFACE_ROW row, MIB_NOTIFICATION_TYPE type)
{
    (void)ctx;
    if (type == MibInitialNotification && !row) { initial_tid = GetCurrentThreadId(); InterlockedExchange(&initial_seen, 1); }
}

int main(void)
{
    WSADATA d; WSAStartup(MAKEWORD(2, 2), &d);
    ULONG size = 0;
    CHECK(GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS, NULL, NULL, &size) == ERROR_BUFFER_OVERFLOW && size > sizeof(IP_ADAPTER_ADDRESSES));
    IP_ADAPTER_ADDRESSES *aa = (IP_ADAPTER_ADDRESSES *)malloc(size);
    CHECK(GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS, NULL, aa, &size) == NO_ERROR);
    IP_ADAPTER_ADDRESSES *lo = NULL;
    int adapters = 0;
    for (IP_ADAPTER_ADDRESSES *a = aa; a; a = a->Next) {
        adapters++;
        CHECK(a->Length == sizeof(IP_ADAPTER_ADDRESSES));
        CHECK(a->AdapterName && a->AdapterName[0] == '{' && strlen(a->AdapterName) == 38);
        CHECK(a->FriendlyName && a->FriendlyName[0] && a->DnsSuffix && a->Description);
        CHECK(a->Luid.Info.NetLuidIndex == a->IfIndex && a->Luid.Info.IfType == a->IfType);
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) lo = a;
    }
    CHECK(adapters > 0 && lo != NULL);
    if (lo) {
        int found = 0;
        for (IP_ADAPTER_UNICAST_ADDRESS *u = lo->FirstUnicastAddress; u; u = u->Next) {
            CHECK(u->Length == sizeof(IP_ADAPTER_UNICAST_ADDRESS));
            if (u->Address.lpSockaddr->sa_family == AF_INET && ((struct sockaddr_in *)u->Address.lpSockaddr)->sin_addr.s_addr == htonl(INADDR_LOOPBACK)) {
                found = 1;
                CHECK(u->Address.iSockaddrLength == sizeof(struct sockaddr_in) && u->OnLinkPrefixLength == 8 && u->DadState == IpDadStatePreferred);
            }
        }
        CHECK(found);
        CHECK(lo->OperStatus == IfOperStatusUp && lo->PhysicalAddressLength == 0);
        int pfx = 0;
        for (IP_ADAPTER_PREFIX *p = lo->FirstPrefix; p; p = p->Next)
            if (p->Address.lpSockaddr->sa_family == AF_INET && p->PrefixLength == 8 && ((struct sockaddr_in *)p->Address.lpSockaddr)->sin_addr.s_addr == htonl(0x7F000000)) pfx = 1;
        CHECK(pfx);
    }
    /* family filter */
    size = 0; GetAdaptersAddresses(AF_INET6, 0, NULL, NULL, &size);
    IP_ADAPTER_ADDRESSES *a6 = (IP_ADAPTER_ADDRESSES *)malloc(size ? size : 1);
    ULONG r6 = GetAdaptersAddresses(AF_INET6, 0, NULL, a6, &size);
    CHECK(r6 == NO_ERROR || r6 == ERROR_NO_DATA);
    if (r6 == NO_ERROR) for (IP_ADAPTER_ADDRESSES *a = a6; a; a = a->Next) for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u; u = u->Next) CHECK(u->Address.lpSockaddr->sa_family == AF_INET6 && u->Address.iSockaddrLength == sizeof(struct sockaddr_in6));
    free(a6);

    if (lo) {
        /* index <-> LUID <-> name */
        NET_LUID luid; NET_IFINDEX idx = 0;
        CHECK(ConvertInterfaceIndexToLuid(lo->IfIndex, &luid) == NO_ERROR && luid.Value == lo->Luid.Value);
        CHECK(ConvertInterfaceLuidToIndex(&luid, &idx) == NO_ERROR && idx == lo->IfIndex);
        WCHAR name[IF_MAX_STRING_SIZE + 1]; NET_LUID back;
        CHECK(ConvertInterfaceLuidToNameW(&luid, name, IF_MAX_STRING_SIZE + 1) == NO_ERROR && ConvertInterfaceNameToLuidW(name, &back) == NO_ERROR && back.Value == luid.Value);
        char nm[IF_NAMESIZE + 1];
        CHECK(if_indextoname(lo->IfIndex, nm) && if_nametoindex(nm) == lo->IfIndex);
        GUID g; NET_LUID gl;
        CHECK(ConvertInterfaceLuidToGuid(&luid, &g) == NO_ERROR && ConvertInterfaceGuidToLuid(&g, &gl) == NO_ERROR && gl.Value == luid.Value);
        CHECK(ConvertInterfaceIndexToLuid(0x7FFFFFF, &luid) != NO_ERROR);
        /* interface tables */
        MIB_IF_TABLE2 *t = NULL;
        CHECK(GetIfTable2(&t) == NO_ERROR && t && t->NumEntries == (ULONG)adapters);
        int seen = 0;
        if (t) for (ULONG i = 0; i < t->NumEntries; i++) if (t->Table[i].InterfaceIndex == lo->IfIndex) { seen = 1; CHECK(t->Table[i].Type == IF_TYPE_SOFTWARE_LOOPBACK && t->Table[i].InterfaceLuid.Value == lo->Luid.Value && t->Table[i].Mtu == lo->Mtu); }
        CHECK(seen);
        FreeMibTable(t);
        MIB_IF_ROW2 row; memset(&row, 0, sizeof row); row.InterfaceIndex = lo->IfIndex;
        CHECK(GetIfEntry2(&row) == NO_ERROR && row.OperStatus == IfOperStatusUp && !wcscmp(row.Alias, lo->FriendlyName));
        DWORD best = 0;
        CHECK(GetBestInterface(htonl(INADDR_LOOPBACK), &best) == NO_ERROR && best == lo->IfIndex);
        struct sockaddr_in dst = { 0 }; dst.sin_family = AF_INET; dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(GetBestInterfaceEx((struct sockaddr *)&dst, &best) == NO_ERROR && best == lo->IfIndex);
        /* GetBestRoute2 (Chromium/Electron delay-load it from the network service and crash when it is missing) */
        {
            SOCKADDR_INET to, src; MIB_IPFORWARD_ROW2 r;
            memset(&to, 0, sizeof to); to.Ipv4.sin_family = AF_INET; to.Ipv4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            memset(&r, 0xcc, sizeof r); memset(&src, 0xcc, sizeof src);
            CHECK(GetBestRoute2(NULL, 0, NULL, &to, 0, &r, &src) == NO_ERROR);
            CHECK(r.InterfaceIndex == lo->IfIndex && r.InterfaceLuid.Value == lo->Luid.Value);
            CHECK(r.DestinationPrefix.Prefix.si_family == AF_INET && r.DestinationPrefix.PrefixLength >= 8 && r.DestinationPrefix.PrefixLength <= 32);
            CHECK((ntohl(r.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr) >> 24) == 127);
            CHECK(r.NextHop.si_family == AF_INET && r.NextHop.Ipv4.sin_addr.s_addr == 0);   /* on-link */
            CHECK(r.Loopback && r.ValidLifetime == 0xFFFFFFFF && r.Protocol == MIB_IPPROTO_LOCAL);
            CHECK(src.si_family == AF_INET && src.Ipv4.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
            /* restricted to an interface, by index and by LUID */
            CHECK(GetBestRoute2(NULL, lo->IfIndex, NULL, &to, 0, &r, &src) == NO_ERROR && r.InterfaceIndex == lo->IfIndex);
            CHECK(GetBestRoute2(&lo->Luid, 0, NULL, &to, 0, &r, &src) == NO_ERROR && r.InterfaceIndex == lo->IfIndex);
            /* IPv6 loopback, when the host has IPv6 */
            SOCKADDR_INET to6; memset(&to6, 0, sizeof to6); to6.Ipv6.sin6_family = AF_INET6; to6.Ipv6.sin6_addr.s6_addr[15] = 1;
            DWORD r6x = GetBestRoute2(NULL, 0, NULL, &to6, 0, &r, &src);
            if (r6x == NO_ERROR) CHECK(r.DestinationPrefix.Prefix.si_family == AF_INET6 && r.InterfaceIndex == lo->IfIndex && src.si_family == AF_INET6 && src.Ipv6.sin6_addr.s6_addr[15] == 1);
            /* a route through a gateway reports its table entry (prefix shorter than a host route) and the gateway */
            DWORD via = 0;
            SOCKADDR_INET remote; memset(&remote, 0, sizeof remote); remote.Ipv4.sin_family = AF_INET; remote.Ipv4.sin_addr.s_addr = htonl(0xC0000201);   /* 192.0.2.1, TEST-NET-1 */
            if (GetBestInterface(remote.Ipv4.sin_addr.s_addr, &via) == NO_ERROR && via != lo->IfIndex && GetBestRoute2(NULL, 0, NULL, &remote, 0, &r, &src) == NO_ERROR) {
                CHECK(r.InterfaceIndex == via && src.si_family == AF_INET && src.Ipv4.sin_addr.s_addr != 0);
                if (r.NextHop.Ipv4.sin_addr.s_addr) CHECK(r.DestinationPrefix.PrefixLength < 32);
            }
            /* failures */
            CHECK(GetBestRoute2(NULL, 0, NULL, NULL, 0, &r, &src) == ERROR_INVALID_PARAMETER);
            CHECK(GetBestRoute2(NULL, 0, NULL, &to, 0, NULL, &src) == ERROR_INVALID_PARAMETER);
            CHECK(GetBestRoute2(NULL, 0, NULL, &to, 0, &r, NULL) == ERROR_INVALID_PARAMETER);
            SOCKADDR_INET bad; memset(&bad, 0, sizeof bad); bad.si_family = AF_UNIX;
            CHECK(GetBestRoute2(NULL, 0, NULL, &bad, 0, &r, &src) == ERROR_INVALID_PARAMETER);
            CHECK(GetBestRoute2(NULL, 0, &to6, &to, 0, &r, &src) == ERROR_INVALID_PARAMETER);   /* source of another family */
            CHECK(GetBestRoute2(NULL, 0x7FFFFFF, NULL, &to, 0, &r, &src) == ERROR_FILE_NOT_FOUND);   /* no such interface */
        }
        ULONG ts = 0; GetIpAddrTable(NULL, &ts, FALSE);
        MIB_IPADDRTABLE *it = (MIB_IPADDRTABLE *)malloc(ts);
        int lo_row = 0;
        CHECK(GetIpAddrTable(it, &ts, FALSE) == NO_ERROR);
        for (DWORD i = 0; i < it->dwNumEntries; i++) if (it->table[i].dwAddr == htonl(INADDR_LOOPBACK) && it->table[i].dwIndex == lo->IfIndex && it->table[i].dwMask == htonl(0xFF000000)) lo_row = 1;
        CHECK(lo_row);
        free(it);
    }
    free(aa);
    DWORD nif = 0;
    CHECK(GetNumberOfInterfaces(&nif) == NO_ERROR && nif == (DWORD)adapters);

    /* the IPv4 adapter list leaves loopback out */
    ULONG is = 0;
    DWORD ir = GetAdaptersInfo(NULL, &is);
    CHECK(ir == ERROR_BUFFER_OVERFLOW || ir == ERROR_NO_DATA);
    if (ir == ERROR_BUFFER_OVERFLOW) {
        IP_ADAPTER_INFO *ai = (IP_ADAPTER_INFO *)malloc(is);
        CHECK(GetAdaptersInfo(ai, &is) == NO_ERROR);
        for (IP_ADAPTER_INFO *a = ai; a; a = a->Next) CHECK(a->Type != MIB_IF_TYPE_LOOPBACK && a->AdapterName[0] == '{' && a->CurrentIpAddress);
        free(ai);
    }
    ULONG ii = 0;
    CHECK(GetInterfaceInfo(NULL, &ii) == ERROR_INSUFFICIENT_BUFFER && ii >= sizeof(LONG));
    /* host name */
    ULONG fs = 0;
    CHECK(GetNetworkParams(NULL, &fs) == ERROR_BUFFER_OVERFLOW);
    FIXED_INFO *fi = (FIXED_INFO *)malloc(fs);
    char host[256]; gethostname(host, sizeof host);
    CHECK(GetNetworkParams(fi, &fs) == NO_ERROR && !strncmp(fi->HostName, host, strlen(fi->HostName)) && fi->HostName[0]);
    free(fi);

    /* change notifications */
    OVERLAPPED ov = { 0 }; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE nh = NULL;
    CHECK(NotifyAddrChange(&nh, &ov) == ERROR_IO_PENDING && nh != NULL);
    CHECK(WaitForSingleObject(ov.hEvent, 0) == WAIT_TIMEOUT);
    CHECK(CancelIPChangeNotify(&ov));
    CloseHandle(ov.hEvent);
    HANDLE sub = NULL;
    CHECK(NotifyIpInterfaceChange(AF_UNSPEC, on_change, NULL, TRUE, &sub) == NO_ERROR && sub);
    for (int i = 0; i < 200 && !initial_seen; i++) Sleep(10);
    CHECK(initial_seen && initial_tid != GetCurrentThreadId());
    CHECK(CancelMibChangeNotify2(sub) == NO_ERROR);

    /* connection tables: our listener, both ends of a connection and a UDP socket, with our PID */
    {
        SOCKET ls = socket(AF_INET, SOCK_STREAM, 0), cs = socket(AF_INET, SOCK_STREAM, 0), us = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in a = { 0 }; int al = sizeof a;
        a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(!bind(ls, (struct sockaddr *)&a, sizeof a) && !listen(ls, 1) && !getsockname(ls, (struct sockaddr *)&a, &al));
        CHECK(!connect(cs, (struct sockaddr *)&a, sizeof a));
        SOCKET as = accept(ls, NULL, NULL);
        struct sockaddr_in ua = { 0 }; int ual = sizeof ua;
        ua.sin_family = AF_INET; ua.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(!bind(us, (struct sockaddr *)&ua, sizeof ua) && !getsockname(us, (struct sockaddr *)&ua, &ual));
        DWORD pid = GetCurrentProcessId(), tsz = 0;
        CHECK(GetExtendedTcpTable(NULL, &tsz, TRUE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) == ERROR_INSUFFICIENT_BUFFER && tsz >= sizeof(DWORD));
        MIB_TCPTABLE_OWNER_PID *tt = (MIB_TCPTABLE_OWNER_PID *)malloc(tsz + 4096); tsz += 4096;
        CHECK(GetExtendedTcpTable(tt, &tsz, TRUE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) == NO_ERROR);
        int listener = 0, established = 0;
        for (DWORD i = 0; i < tt->dwNumEntries; i++)
            if (tt->table[i].dwLocalPort == (DWORD)a.sin_port && tt->table[i].dwState == MIB_TCP_STATE_LISTEN && tt->table[i].dwOwningPid == pid &&
                tt->table[i].dwLocalAddr == htonl(INADDR_LOOPBACK)) listener++;
        CHECK(listener == 1);
        tsz = 0; GetExtendedTcpTable(NULL, &tsz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
        tt = (MIB_TCPTABLE_OWNER_PID *)realloc(tt, tsz + 4096); tsz += 4096;
        CHECK(GetExtendedTcpTable(tt, &tsz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) == NO_ERROR);
        for (DWORD i = 0; i < tt->dwNumEntries; i++)
            if (tt->table[i].dwState == MIB_TCP_STATE_ESTAB && tt->table[i].dwOwningPid == pid &&
                (tt->table[i].dwLocalPort == (DWORD)a.sin_port || tt->table[i].dwRemotePort == (DWORD)a.sin_port)) established++;
        CHECK(established == 2);
        free(tt);
        DWORD usz = 0; GetExtendedUdpTable(NULL, &usz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
        MIB_UDPTABLE_OWNER_PID *ut = (MIB_UDPTABLE_OWNER_PID *)malloc(usz + 4096); usz += 4096;
        CHECK(GetExtendedUdpTable(ut, &usz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR);
        int udp = 0;
        for (DWORD i = 0; i < ut->dwNumEntries; i++) if (ut->table[i].dwLocalPort == (DWORD)ua.sin_port && ut->table[i].dwOwningPid == pid) udp++;
        CHECK(udp == 1);
        free(ut);
        SOCKET l6 = socket(AF_INET6, SOCK_STREAM, 0);
        struct sockaddr_in6 a6 = { 0 }; int a6l = sizeof a6;
        a6.sin6_family = AF_INET6; a6.sin6_addr = in6addr_loopback;
        if (l6 != INVALID_SOCKET && !bind(l6, (struct sockaddr *)&a6, sizeof a6) && !listen(l6, 1) && !getsockname(l6, (struct sockaddr *)&a6, &a6l)) {
            DWORD t6 = 0; GetExtendedTcpTable(NULL, &t6, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, 0);
            MIB_TCP6TABLE_OWNER_PID *t = (MIB_TCP6TABLE_OWNER_PID *)malloc(t6 + 4096); t6 += 4096;
            CHECK(GetExtendedTcpTable(t, &t6, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, 0) == NO_ERROR);
            int v6 = 0;
            for (DWORD i = 0; i < t->dwNumEntries; i++)
                if (t->table[i].dwLocalPort == (DWORD)a6.sin6_port && t->table[i].dwOwningPid == pid && t->table[i].ucLocalAddr[15] == 1) v6++;
            CHECK(v6 == 1);
            free(t);
        }
        CHECK(GetExtendedTcpTable(NULL, &tsz, FALSE, AF_INET6, TCP_TABLE_BASIC_ALL, 0) == ERROR_INVALID_PARAMETER);
        closesocket(l6); closesocket(as); closesocket(cs); closesocket(ls); closesocket(us);
    }

    WSACleanup();
    if (!fails) printf("IPHLPAPI OK\n");
    return fails;
}
