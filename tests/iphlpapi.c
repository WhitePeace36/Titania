/* IP Helper: adapters, interface tables, LUID/index/name conversions, change notifications. */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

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

    WSACleanup();
    if (!fails) printf("IPHLPAPI OK\n");
    return fails;
}
