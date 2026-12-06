/* IP Helper: adapters, interface tables, LUID/index/name conversions, change notifications. */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windns.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <icmpapi.h>
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "abi32.h"

/* in the import library, missing from mingw's headers */
DWORD WINAPI ConvertGuidToStringW(const GUID *, PWSTR, DWORD);
DWORD WINAPI ConvertGuidToStringA(const GUID *, PSTR, DWORD);
DWORD WINAPI ConvertStringToGuidW(PCWSTR, GUID *);
typedef struct { LONG_PTR Status; ULONG_PTR Information; } TEST_IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static volatile LONG initial_seen; static DWORD initial_tid;
static void WINAPI on_change(PVOID ctx, PMIB_IPINTERFACE_ROW row, MIB_NOTIFICATION_TYPE type)
{
    (void)ctx;
    if (type == MibInitialNotification && !row) { initial_tid = GetCurrentThreadId(); InterlockedExchange(&initial_seen, 1); }
}

/* ------------------------------------------------------------------ change notifications vs cancellation (topic 250) */

typedef struct {
    HANDLE entered;            /* set when the callback starts */
    HANDLE finished;           /* set when the callback returns */
    volatile LONG calls, done;
    DWORD sleep_ms;            /* how long the callback takes */
    HANDLE *self;              /* the subscription to cancel from inside the callback, or NULL */
    volatile LONG self_cancel; /* CancelMibChangeNotify2's result there (+1) */
} cb_state;
static void WINAPI slow_cb(PVOID ctx, PMIB_IPINTERFACE_ROW row, MIB_NOTIFICATION_TYPE type)
{
    cb_state *s = (cb_state *)ctx;
    (void)row; (void)type;
    InterlockedIncrement(&s->calls);
    if (s->entered) SetEvent(s->entered);
    if (s->sleep_ms) Sleep(s->sleep_ms);
    if (s->self) InterlockedExchange(&s->self_cancel, (LONG)CancelMibChangeNotify2(*s->self) + 1);
    InterlockedExchange(&s->done, 1);
    if (s->finished) SetEvent(s->finished);
}
static DWORD WINAPI ov_waiter(void *p)   /* GetOverlappedResult(wait) on NotifyAddrChange's OVERLAPPED */
{
    void **a = (void **)p;
    DWORD n = 77;
    BOOL ok = GetOverlappedResult((HANDLE)a[0], (OVERLAPPED *)a[1], &n, TRUE);
    return ok ? 0 : GetLastError();
}
static void test_notify_cancel(void)
{
    HANDLE h = (HANDLE)0x1234;
    cb_state st;
    /* arguments: only AF_UNSPEC, AF_INET and AF_INET6 (bug: any family was taken) */
    CHECK(NotifyIpInterfaceChange(12345, (PIPINTERFACE_CHANGE_CALLBACK)slow_cb, NULL, FALSE, &h) == ERROR_INVALID_PARAMETER);
    CHECK(NotifyUnicastIpAddressChange(AF_UNSPEC + 1, (PUNICAST_IPADDRESS_CHANGE_CALLBACK)slow_cb, NULL, FALSE, &h) == ERROR_INVALID_PARAMETER);
    CHECK(NotifyRouteChange2(0xFFFF, (PIPFORWARD_CHANGE_CALLBACK)slow_cb, NULL, FALSE, &h) == ERROR_INVALID_PARAMETER);
    CHECK(NotifyIpInterfaceChange(AF_INET, NULL, NULL, FALSE, &h) == ERROR_INVALID_PARAMETER);
    CHECK(NotifyIpInterfaceChange(AF_INET, (PIPINTERFACE_CHANGE_CALLBACK)slow_cb, NULL, FALSE, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(CancelMibChangeNotify2(NULL) == ERROR_INVALID_PARAMETER);
    h = NULL;
    memset(&st, 0, sizeof st);
    CHECK(NotifyRouteChange2(AF_INET6, (PIPFORWARD_CHANGE_CALLBACK)slow_cb, &st, FALSE, &h) == NO_ERROR && h);
    CHECK(CancelMibChangeNotify2(h) == NO_ERROR);

    /* a callback in progress: CancelMibChangeNotify2 returns after it (bug: at once, and the program freed the
     * context the callback was still using) */
    memset(&st, 0, sizeof st);
    st.entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    st.sleep_ms = 300;
    h = NULL;
    CHECK(NotifyIpInterfaceChange(AF_UNSPEC, slow_cb, &st, TRUE, &h) == NO_ERROR && h);
    CHECK(WaitForSingleObject(st.entered, 5000) == WAIT_OBJECT_0);
    CHECK(CancelMibChangeNotify2(h) == NO_ERROR);
    CHECK(st.done == 1 && st.calls == 1);
    CloseHandle(st.entered);

    /* cancelled before the initial notification ran: no callback after CancelMibChangeNotify2 returned (bug: the
     * initial notification still came, with the freed context) */
    for (int i = 0; i < 20; i++) {
        memset(&st, 0, sizeof st);
        h = NULL;
        CHECK(NotifyUnicastIpAddressChange(AF_INET, (PUNICAST_IPADDRESS_CHANGE_CALLBACK)slow_cb, &st, TRUE, &h) == NO_ERROR && h);
        CHECK(CancelMibChangeNotify2(h) == NO_ERROR);
        LONG c0 = st.calls, d0 = st.done;
        Sleep(i ? 5 : 100);
        CHECK(st.calls == c0 && d0 == c0);   /* none started later, none still running */
    }

    /* from inside its own callback: no deadlock, NO_ERROR, and no more callbacks */
    memset(&st, 0, sizeof st);
    st.finished = CreateEventW(NULL, TRUE, FALSE, NULL);
    h = NULL;
    st.self = &h;
    CHECK(NotifyIpInterfaceChange(AF_INET6, slow_cb, &st, TRUE, &h) == NO_ERROR && h);
    CHECK(WaitForSingleObject(st.finished, 5000) == WAIT_OBJECT_0);
    CHECK(st.self_cancel == NO_ERROR + 1);
    CloseHandle(st.finished);

    /* NotifyAddrChange, overlapped: the start resets the event; CancelIPChangeNotify completes the request with
     * STATUS_CANCELLED, sets the event and wakes GetOverlappedResult (bug: the event stayed clear and a
     * GetOverlappedResult(TRUE) waiter hung for good) */
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventW(NULL, TRUE, TRUE, NULL);   /* signalled before */
    HANDLE nh = NULL;
    DWORD n = 5;
    CHECK(NotifyAddrChange(&nh, &ov) == ERROR_IO_PENDING && nh != NULL);
    CHECK(WaitForSingleObject(ov.hEvent, 0) == WAIT_TIMEOUT);
    CHECK(ov.Internal == STATUS_PENDING);
    SetLastError(0);
    CHECK(!GetOverlappedResult(nh, &ov, &n, FALSE) && GetLastError() == ERROR_IO_INCOMPLETE);
    void *args[2] = { nh, &ov };
    HANDLE th = CreateThread(NULL, 0, ov_waiter, args, 0, NULL);
    Sleep(50);
    CHECK(CancelIPChangeNotify(&ov));
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0);
    DWORD code = 0;
    GetExitCodeThread(th, &code);
    CHECK(code == ERROR_OPERATION_ABORTED);
    CloseHandle(th);
    CHECK(WaitForSingleObject(ov.hEvent, 0) == WAIT_OBJECT_0);
    CHECK(ov.Internal == (ULONG_PTR)0xC0000120 /* STATUS_CANCELLED */ && ov.InternalHigh == 0);
    CHECK(!CancelIPChangeNotify(&ov));   /* no longer pending */
    CHECK(!CancelIPChangeNotify(NULL));
    CloseHandle(ov.hEvent);
}

/* ------------------------------------------------------------------ MIB-I/MIB-II tables, statistics, conversions, ICMP
 * (all of these were missing exports: unresolved imports returned 0) */

static DWORD loopback_index(void)
{
    ULONG64 luid = 0; DWORD idx = 0;
    if (ConvertInterfaceAliasToLuid(L"lo", (NET_LUID *)&luid) == NO_ERROR) ConvertInterfaceLuidToIndex((NET_LUID *)&luid, &idx);
    return idx;
}
static void if_tables(void)
{
    DWORD lo = loopback_index();
    CHECK(lo != 0);
    ULONG size = 0;
    CHECK(GetIfTable(NULL, &size, FALSE) == ERROR_INSUFFICIENT_BUFFER && size >= sizeof(DWORD) + sizeof(MIB_IFROW));
    CHECK(GetIfTable(NULL, NULL, FALSE) == ERROR_INVALID_PARAMETER);
    MIB_IFTABLE *t = (MIB_IFTABLE *)malloc(size);
    CHECK(GetIfTable(t, &size, TRUE) == NO_ERROR);
    int seen = 0;
    for (DWORD i = 0; i < t->dwNumEntries; i++) {
        if (i) CHECK(t->table[i - 1].dwIndex < t->table[i].dwIndex);   /* sorted */
        if (t->table[i].dwIndex == lo) {
            seen = 1;
            CHECK(t->table[i].dwType == MIB_IF_TYPE_LOOPBACK && t->table[i].dwOperStatus == IF_OPER_STATUS_OPERATIONAL && t->table[i].dwAdminStatus == 1);
            CHECK(!wcsncmp(t->table[i].wszName, L"\\DEVICE\\TCPIP_{", 15));
            ULONG idx = 0;
            CHECK(GetAdapterIndex(t->table[i].wszName, &idx) == NO_ERROR && idx == lo);
        }
    }
    CHECK(seen);
    free(t);
    MIB_IFROW row = { 0 }; row.dwIndex = lo;
    CHECK(GetIfEntry(&row) == NO_ERROR && row.dwType == MIB_IF_TYPE_LOOPBACK && row.dwMtu > 0 && row.dwDescrLen == 3 && !memcmp(row.bDescr, "lo", 3));
    row.dwIndex = 0x7FFFFFF0;
    CHECK(GetIfEntry(&row) == ERROR_INVALID_DATA);
    CHECK(GetIfEntry(NULL) == ERROR_INVALID_PARAMETER);
    ULONG idx = 7;
    CHECK(GetAdapterIndex((LPWSTR)L"\\DEVICE\\TCPIP_{00000000-0000-0000-0000-000000000000}", &idx) == ERROR_INVALID_PARAMETER);
    CHECK(GetFriendlyIfIndex(lo) == lo);
    /* MIB-II tables */
    MIB_UNICASTIPADDRESS_TABLE *ut = NULL;
    CHECK(GetUnicastIpAddressTable(AF_UNSPEC, &ut) == NO_ERROR && ut);
    int lo4 = 0;
    for (ULONG i = 0; ut && i < ut->NumEntries; i++) {
        MIB_UNICASTIPADDRESS_ROW *r = &ut->Table[i];
        if (r->Address.si_family == AF_INET && r->Address.Ipv4.sin_addr.s_addr == htonl(INADDR_LOOPBACK)) {
            lo4 = 1;
            CHECK(r->InterfaceIndex == lo && r->OnLinkPrefixLength == 8 && r->DadState == IpDadStatePreferred && r->ValidLifetime == 0xFFFFFFFF);
            MIB_UNICASTIPADDRESS_ROW q = { 0 }; q.Address = r->Address; q.InterfaceIndex = lo;
            CHECK(GetUnicastIpAddressEntry(&q) == NO_ERROR && q.InterfaceLuid.Value == r->InterfaceLuid.Value && q.OnLinkPrefixLength == 8);
            q.Address.Ipv4.sin_addr.s_addr = htonl(0x7F000063);   /* 127.0.0.99: not configured */
            CHECK(GetUnicastIpAddressEntry(&q) == ERROR_NOT_FOUND);
        }
    }
    CHECK(lo4);
    FreeMibTable(ut);
    CHECK(GetUnicastIpAddressTable(AF_INET, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(GetUnicastIpAddressTable(1234, (PMIB_UNICASTIPADDRESS_TABLE *)&ut) == ERROR_INVALID_PARAMETER);
    MIB_ANYCASTIPADDRESS_TABLE *at = NULL;
    CHECK(GetAnycastIpAddressTable(AF_UNSPEC, &at) == NO_ERROR && at);
    FreeMibTable(at);
    MIB_IPINTERFACE_TABLE *it = NULL;
    CHECK(GetIpInterfaceTable(AF_INET, &it) == NO_ERROR && it);
    seen = 0;
    for (ULONG i = 0; it && i < it->NumEntries; i++)
        if (it->Table[i].InterfaceIndex == lo) { seen = 1; CHECK(it->Table[i].Family == AF_INET && it->Table[i].Connected && it->Table[i].NlMtu > 0); }
    CHECK(seen);
    FreeMibTable(it);
    MIB_IPINTERFACE_ROW ir = { 0 }; ir.Family = AF_INET; ir.InterfaceIndex = lo;
    CHECK(GetIpInterfaceEntry(&ir) == NO_ERROR && ir.InterfaceLuid.Value != 0 && ir.Metric > 0);
    ir.Family = 1234;
    CHECK(GetIpInterfaceEntry(&ir) == ERROR_INVALID_PARAMETER);
    ir.Family = AF_INET; ir.InterfaceLuid.Value = 0; ir.InterfaceIndex = 0x7FFFFFF0;
    CHECK(GetIpInterfaceEntry(&ir) == ERROR_NOT_FOUND);
}

static void route_tables(void)
{
    DWORD lo = loopback_index();
    /* GetBestRoute to the loopback address leaves through lo */
    MIB_IPFORWARDROW br;
    CHECK(GetBestRoute(htonl(INADDR_LOOPBACK), 0, &br) == NO_ERROR && br.dwForwardIfIndex == lo);
    CHECK(GetBestRoute(htonl(INADDR_LOOPBACK), 0, NULL) == ERROR_INVALID_PARAMETER);
    ULONG size = 0;
    DWORD r = GetIpForwardTable(NULL, &size, FALSE);
    CHECK(r == ERROR_INSUFFICIENT_BUFFER && size >= sizeof(DWORD));
    MIB_IPFORWARDTABLE *ft = (MIB_IPFORWARDTABLE *)malloc(size + 1024); size += 1024;
    CHECK(GetIpForwardTable(ft, &size, TRUE) == NO_ERROR);
    for (DWORD i = 1; i < ft->dwNumEntries; i++) CHECK(ntohl(ft->table[i - 1].dwForwardDest) <= ntohl(ft->table[i].dwForwardDest));
    free(ft);
    CHECK(GetIpForwardTable(NULL, NULL, FALSE) == ERROR_INVALID_PARAMETER);
    MIB_IPFORWARD_TABLE2 *f2 = NULL;
    CHECK(GetIpForwardTable2(AF_INET, &f2) == NO_ERROR && f2);
    int lo_route = 0;
    for (ULONG i = 0; f2 && i < f2->NumEntries; i++)
        if (f2->Table[i].InterfaceIndex == lo && f2->Table[i].DestinationPrefix.Prefix.si_family == AF_INET) lo_route = 1;
    CHECK(lo_route);   /* the local table's 127.0.0.0/8 */
    FreeMibTable(f2);
    CHECK(GetIpForwardTable2(AF_INET, NULL) == ERROR_INVALID_PARAMETER);
    MIB_IPNET_TABLE2 *n2 = NULL;
    CHECK(GetIpNetTable2(AF_UNSPEC, &n2) == NO_ERROR && n2);
    FreeMibTable(n2);
    size = 0;
    r = GetIpNetTable(NULL, &size, FALSE);
    CHECK(r == ERROR_INSUFFICIENT_BUFFER || r == ERROR_NO_DATA);
    /* AllocateAndGet*FromStack (not in the 32-bit import library) */
    HMODULE ip = GetModuleHandleA("iphlpapi.dll");
    DWORD (WINAPI *AllocateAndGetIfTableFromStack)(PMIB_IFTABLE *, BOOL, HANDLE, DWORD) = (void *)GetProcAddress(ip, "AllocateAndGetIfTableFromStack");
    DWORD (WINAPI *AllocateAndGetTcpTableFromStack)(PMIB_TCPTABLE *, BOOL, HANDLE, DWORD) = (void *)GetProcAddress(ip, "AllocateAndGetTcpTableFromStack");
    CHECK(AllocateAndGetIfTableFromStack && AllocateAndGetTcpTableFromStack);
    if (!AllocateAndGetIfTableFromStack || !AllocateAndGetTcpTableFromStack) return;
    MIB_IFTABLE *ht = NULL;
    CHECK(AllocateAndGetIfTableFromStack(&ht, TRUE, GetProcessHeap(), 0) == NO_ERROR && ht && ht->dwNumEntries > 0);
    if (ht) HeapFree(GetProcessHeap(), 0, ht);
    MIB_TCPTABLE *tt = NULL;
    CHECK(AllocateAndGetTcpTableFromStack(&tt, FALSE, GetProcessHeap(), 0) == NO_ERROR && tt);
    if (tt) HeapFree(GetProcessHeap(), 0, tt);
    CHECK(AllocateAndGetIfTableFromStack(NULL, TRUE, GetProcessHeap(), 0) == ERROR_INVALID_PARAMETER);
    /* basic TCP/UDP rows have no pid: nothing is written past an exactly sized table (bug: the pid of
     * the last row went 4 bytes beyond it and corrupted the heap) */
    SOCKET g = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in ga = { 0 }; ga.sin_family = AF_INET; ga.sin_addr.s_addr = htonl(INADDR_LOOPBACK); bind(g, (struct sockaddr *)&ga, sizeof ga);
    for (int kind = 0; kind < 2; kind++) {
        DWORD need = 0;
        if (kind) GetUdpTable(NULL, &need, FALSE); else GetTcpTable(NULL, &need, FALSE);
        BYTE *b = (BYTE *)malloc(need + 16);
        memset(b, 0xAB, need + 16);
        DWORD have = need;
        DWORD rr = kind ? GetUdpTable((PMIB_UDPTABLE)b, &have, FALSE) : GetTcpTable((PMIB_TCPTABLE)b, &have, FALSE);
        if (rr == NO_ERROR) { int clean = 1; for (DWORD k = have; k < need + 16; k++) if (b[k] != 0xAB) clean = 0; CHECK(clean); }
        free(b);
    }
    closesocket(g);
}

static void statistics(void)
{
    MIB_IPSTATS ip;
    CHECK(GetIpStatistics(&ip) == NO_ERROR && ip.dwDefaultTTL > 0 && ip.dwNumIf > 0 && ip.dwNumAddr > 0 && ip.dwInReceives > 0);
    CHECK(GetIpStatisticsEx(&ip, AF_INET6) == NO_ERROR && ip.dwNumIf > 0);
    CHECK(GetIpStatistics(NULL) == ERROR_INVALID_PARAMETER);
    CHECK(GetIpStatisticsEx(&ip, 1234) == ERROR_INVALID_PARAMETER);
    /* a connection shows up in the TCP counters */
    MIB_TCPSTATS before, after;
    CHECK(GetTcpStatistics(&before) == NO_ERROR);
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { 0 }; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(l, (struct sockaddr *)&a, sizeof a); int al = sizeof a; getsockname(l, (struct sockaddr *)&a, &al); listen(l, 1);
    SOCKET c = socket(AF_INET, SOCK_STREAM, 0); connect(c, (struct sockaddr *)&a, sizeof a);
    SOCKET s = accept(l, NULL, NULL);
    CHECK(GetTcpStatisticsEx(&after, AF_INET) == NO_ERROR && after.dwActiveOpens > before.dwActiveOpens && after.dwCurrEstab >= 2 && after.dwNumConns >= 3);
    CHECK(GetTcpStatisticsEx(NULL, AF_INET) == ERROR_INVALID_PARAMETER);
    MIB_UDPSTATS us;
    CHECK(GetUdpStatistics(&us) == NO_ERROR && GetUdpStatisticsEx(&us, AF_INET6) == NO_ERROR && GetUdpStatisticsEx(&us, 99) == ERROR_INVALID_PARAMETER);
    MIB_ICMP icmp; MIB_ICMP_EX icmpx;
    CHECK(GetIcmpStatistics(&icmp) == NO_ERROR && GetIcmpStatisticsEx(&icmpx, AF_INET) == NO_ERROR && GetIcmpStatisticsEx(&icmpx, AF_INET6) == NO_ERROR);
    CHECK(GetIcmpStatistics(NULL) == ERROR_INVALID_PARAMETER);
    /* connection tables of the other row kinds */
    DWORD pid = GetCurrentProcessId(), sz = 0;
    CHECK(GetTcpTable2(NULL, &sz, TRUE) == ERROR_INSUFFICIENT_BUFFER);
    MIB_TCPTABLE2 *t2 = (MIB_TCPTABLE2 *)malloc(sz + 4096); sz += 4096;
    CHECK(GetTcpTable2(t2, &sz, TRUE) == NO_ERROR);
    int mine = 0;
    for (DWORD i = 0; i < t2->dwNumEntries; i++) if (t2->table[i].dwLocalPort == (DWORD)a.sin_port && t2->table[i].dwOwningPid == pid) mine++;
    CHECK(mine == 2);   /* the listener and the accepted connection */
    /* the owner module of our listener: this executable */
    MIB_TCPTABLE_OWNER_MODULE *om = NULL; sz = 0;
    GetExtendedTcpTable(NULL, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_MODULE_LISTENER, 0);
    om = (MIB_TCPTABLE_OWNER_MODULE *)malloc(sz + 4096); sz += 4096;
    if (GetExtendedTcpTable(om, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_MODULE_LISTENER, 0) == NO_ERROR) {
        for (DWORD i = 0; i < om->dwNumEntries; i++) if (om->table[i].dwLocalPort == (DWORD)a.sin_port) {
            char buf[2048]; DWORD bl = sizeof buf;
            CHECK(GetOwnerModuleFromTcpEntry(&om->table[i], TCPIP_OWNER_MODULE_INFO_BASIC, buf, &bl) == NO_ERROR);
            TCPIP_OWNER_MODULE_BASIC_INFO *bi = (TCPIP_OWNER_MODULE_BASIC_INFO *)buf;
            CHECK(bi->pModuleName && !_wcsicmp(bi->pModuleName, L"iphlpapi.exe"));
            bl = 8;
            CHECK(GetOwnerModuleFromTcpEntry(&om->table[i], TCPIP_OWNER_MODULE_INFO_BASIC, buf, &bl) == ERROR_INSUFFICIENT_BUFFER && bl > 8);
        }
    }
    free(om);
    sz = 0;
    CHECK(GetTcp6Table(NULL, &sz, FALSE) == ERROR_INSUFFICIENT_BUFFER && GetTcp6Table2(NULL, &sz, FALSE) == ERROR_INSUFFICIENT_BUFFER && GetUdp6Table(NULL, &sz, FALSE) == ERROR_INSUFFICIENT_BUFFER);
    CHECK(GetTcp6Table(NULL, NULL, FALSE) == ERROR_INVALID_PARAMETER);
    free(t2);
    /* extended statistics: collection is off (it needs administrator rights) */
    struct sockaddr_in cl; int cll = sizeof cl; getsockname(c, (struct sockaddr *)&cl, &cll);
    MIB_TCPROW row = { 0 };
    row.dwState = MIB_TCP_STATE_ESTAB; row.dwLocalAddr = cl.sin_addr.s_addr; row.dwLocalPort = cl.sin_port; row.dwRemoteAddr = a.sin_addr.s_addr; row.dwRemotePort = a.sin_port;
    TCP_ESTATS_DATA_RW_v0 rw; memset(&rw, 0xcc, sizeof rw);
    CHECK(GetPerTcpConnectionEStats(&row, TcpConnectionEstatsData, (PUCHAR)&rw, 0, sizeof rw, NULL, 0, 0, NULL, 0, 0) == NO_ERROR && !rw.EnableCollection);
    CHECK(SetPerTcpConnectionEStats(&row, TcpConnectionEstatsData, (PUCHAR)&rw, 0, sizeof rw, 0) == ERROR_ACCESS_DENIED);
    row.dwRemotePort = htons(1);
    CHECK(GetPerTcpConnectionEStats(&row, TcpConnectionEstatsData, (PUCHAR)&rw, 0, sizeof rw, NULL, 0, 0, NULL, 0, 0) == ERROR_NOT_FOUND);
    CHECK(GetPerTcpConnectionEStats(NULL, TcpConnectionEstatsData, (PUCHAR)&rw, 0, sizeof rw, NULL, 0, 0, NULL, 0, 0) == ERROR_INVALID_PARAMETER);
    closesocket(s); closesocket(c); closesocket(l);
}

static void conversions(void)
{
    ULONG m = 0;
    CHECK(ConvertLengthToIpv4Mask(24, &m) == NO_ERROR && m == htonl(0xFFFFFF00));
    CHECK(ConvertLengthToIpv4Mask(0, &m) == NO_ERROR && m == 0);
    CHECK(ConvertLengthToIpv4Mask(33, &m) == ERROR_INVALID_PARAMETER && m == INADDR_NONE);
    NET_LUID luid;
    CHECK(ConvertInterfaceAliasToLuid(L"lo", &luid) == NO_ERROR && luid.Info.IfType == IF_TYPE_SOFTWARE_LOOPBACK);
    WCHAR alias[64];
    CHECK(ConvertInterfaceLuidToAlias(&luid, alias, 64) == NO_ERROR && !wcscmp(alias, L"lo"));
    CHECK(ConvertInterfaceLuidToAlias(&luid, alias, 2) == ERROR_NOT_ENOUGH_MEMORY);
    CHECK(ConvertInterfaceAliasToLuid(L"no such interface", &luid) == ERROR_INVALID_PARAMETER);
    GUID g = { 0x12345678, 0x9abc, 0xdef0, { 1, 2, 3, 4, 5, 6, 7, 8 } }, g2;
    WCHAR gs[39]; char ga[39];
    CHECK(ConvertGuidToStringW(&g, gs, 39) == NO_ERROR && !wcscmp(gs, L"{12345678-9ABC-DEF0-0102-030405060708}"));
    CHECK(ConvertGuidToStringA(&g, ga, 39) == NO_ERROR && !strcmp(ga, "{12345678-9ABC-DEF0-0102-030405060708}"));
    CHECK(ConvertGuidToStringW(&g, gs, 38) == ERROR_INSUFFICIENT_BUFFER);
    CHECK(ConvertStringToGuidW(gs, &g2) == NO_ERROR && IsEqualGUID(&g, &g2));
    CHECK(ConvertStringToGuidW(L"{1234}", &g2) == ERROR_INVALID_PARAMETER);
    /* ParseNetworkString */
    NET_ADDRESS_INFO ni; USHORT port; BYTE prefix;
    CHECK(ParseNetworkString(L"192.168.1.2:8080", NET_STRING_IPV4_SERVICE, &ni, &port, &prefix) == NO_ERROR && ni.Format == NET_ADDRESS_IPV4 && port == 8080 && ni.Ipv4Address.sin_port == htons(8080));
    CHECK(ParseNetworkString(L"192.168.1.2:8080", NET_STRING_IPV4_ADDRESS, &ni, &port, &prefix) == ERROR_INVALID_PARAMETER);
    CHECK(ParseNetworkString(L"10.0.0.0/8", NET_STRING_IPV4_NETWORK, &ni, &port, &prefix) == NO_ERROR && prefix == 8);
    CHECK(ParseNetworkString(L"[fe80::1%2]:443", NET_STRING_IPV6_SERVICE, &ni, &port, &prefix) == NO_ERROR && ni.Format == NET_ADDRESS_IPV6 && port == 443 && ni.Ipv6Address.sin6_scope_id == 2);
    CHECK(ParseNetworkString(L"[fe80::1%2]:443", NET_STRING_IPV6_SERVICE_NO_SCOPE, &ni, &port, &prefix) == ERROR_INVALID_PARAMETER);
    CHECK(ParseNetworkString(L"example.com:80", NET_STRING_NAMED_SERVICE, &ni, &port, &prefix) == NO_ERROR && ni.Format == NET_ADDRESS_DNS_NAME && !wcscmp(ni.NamedAddress.Address, L"example.com") && !wcscmp(ni.NamedAddress.Port, L"80"));
    CHECK(ParseNetworkString(L"not a host!", NET_STRING_ANY_ADDRESS, &ni, &port, &prefix) == ERROR_INVALID_PARAMETER);
    CHECK(ParseNetworkString(NULL, NET_STRING_ANY_ADDRESS, &ni, &port, &prefix) == ERROR_INVALID_PARAMETER);
    /* CreateSortedAddressPairs: ::1 gets ::1 as its source */
    SOCKADDR_IN6 dst[1] = { { 0 } }; dst[0].sin6_family = AF_INET6; dst[0].sin6_addr = in6addr_loopback;
    PSOCKADDR_IN6_PAIR pairs = NULL; ULONG n = 0;
    if (CreateSortedAddressPairs(NULL, 0, dst, 1, 0, &pairs, &n) == NO_ERROR) {
        CHECK(n == 1 && pairs[0].DestinationAddress->sin6_addr.s6_addr[15] == 1 && pairs[0].SourceAddress->sin6_addr.s6_addr[15] == 1);
        FreeMibTable(pairs);
    } else CHECK(!"CreateSortedAddressPairs");
    CHECK(CreateSortedAddressPairs(NULL, 0, NULL, 1, 0, &pairs, &n) == ERROR_INVALID_PARAMETER);
    /* adapters */
    DWORD lo = loopback_index();
    ULONG sz = 0;
    CHECK(GetPerAdapterInfo(lo, NULL, &sz) == ERROR_NO_DATA);   /* loopback */
    CHECK(GetPerAdapterInfo(0x7FFFFFF0, NULL, &sz) == ERROR_INVALID_PARAMETER);
    IP_UNIDIRECTIONAL_ADAPTER_ADDRESS ua; sz = sizeof ua;
    CHECK(GetUniDirectionalAdapterInfo(&ua, &sz) == NO_ERROR && ua.NumAdapters == 0);
    CHECK(GetCurrentThreadCompartmentId() == 1 && SetCurrentThreadCompartmentId(1) == NO_ERROR && SetCurrentThreadCompartmentId(5) == ERROR_INVALID_PARAMETER);
    /* configuration changes need administrator rights */
    MIB_IPFORWARDROW fr = { 0 };
    CHECK(CreateIpForwardEntry(&fr) == ERROR_ACCESS_DENIED && CreateIpForwardEntry(NULL) == ERROR_INVALID_PARAMETER);
    CHECK(SetIpTTL(64) == ERROR_ACCESS_DENIED);
    CHECK(DeleteIPAddress(1) == ERROR_ACCESS_DENIED && FlushIpNetTable(lo) == ERROR_ACCESS_DENIED);
    CHECK(CreateProxyArpEntry(htonl(0x0A000001), 0xFFFFFFFF, lo) == ERROR_ACCESS_DENIED && DeleteProxyArpEntry(htonl(0x0A000001), 0xFFFFFFFF, lo) == ERROR_ACCESS_DENIED);
    HANDLE rh = NULL; OVERLAPPED rov = { 0 }; DWORD rcount = 0;
    CHECK(EnableRouter(&rh, &rov) == ERROR_ACCESS_DENIED && UnenableRouter(&rov, &rcount) == ERROR_ACCESS_DENIED);
    /* DHCP leases belong to the host's DHCP client */
    IP_ADAPTER_INDEX_MAP im = { lo, L"lo" };
    CHECK(IpReleaseAddress(&im) == ERROR_NOT_SUPPORTED && IpRenewAddress(&im) == ERROR_NOT_SUPPORTED);
    CHECK(IpReleaseAddress(NULL) == ERROR_INVALID_PARAMETER && IpRenewAddress(NULL) == ERROR_INVALID_PARAMETER);
    /* the Windows 2000 packet filter: creating an interface needs administrator rights, so no handle exists */
    typedef DWORD (WINAPI *pf1_t)(HANDLE);
    typedef DWORD (WINAPI *pfbind_t)(HANDLE, int, BYTE *);
    HMODULE ip = GetModuleHandleA("iphlpapi.dll");
    pf1_t pdel = (pf1_t)(void *)GetProcAddress(ip, "_PfDeleteInterface@4"), punbind = (pf1_t)(void *)GetProcAddress(ip, "_PfUnBindInterface@4");
    pfbind_t pbind = (pfbind_t)(void *)GetProcAddress(ip, "_PfBindInterfaceToIPAddress@12");
    BYTE a4[4] = { 127, 0, 0, 1 };
    CHECK(pdel && punbind && pbind);
    if (pdel && punbind && pbind) CHECK(pdel(NULL) == ERROR_INVALID_HANDLE && punbind(NULL) == ERROR_INVALID_HANDLE && pbind(NULL, 0, a4) == ERROR_INVALID_HANDLE);
}

/* ICMP echo over loopback */
static int apc_calls;
static void NTAPI on_echo(PVOID ctx, PIO_STATUS_BLOCK iosb, ULONG reserved) { (void)iosb; (void)reserved; if (ctx == (PVOID)0x1234) apc_calls++; }
static void icmp(void)
{
    /* icmp.dll: the pre-Vista home of the ICMP API, now iphlpapi's */
    HMODULE im = LoadLibraryA("icmp.dll");
    CHECK(im && GetProcAddress(im, "IcmpCreateFile") == GetProcAddress(GetModuleHandleA("iphlpapi.dll"), "IcmpCreateFile"));
    CHECK(im && GetProcAddress(im, "IcmpSendEcho2") && GetProcAddress(im, "IcmpParseReplies") && GetProcAddress(im, "IcmpCloseHandle"));
    HANDLE h = IcmpCreateFile();
    CHECK(h != INVALID_HANDLE_VALUE);
    char req[] = "titania ping", reply[sizeof(ICMP_ECHO_REPLY) + sizeof req + 64];
    DWORD n = IcmpSendEcho(h, htonl(INADDR_LOOPBACK), req, sizeof req, NULL, reply, sizeof reply, 2000);
    if (!n && GetLastError() == IP_GENERAL_FAILURE) printf("icmp: no ICMP sockets here (net.ipv4.ping_group_range), skipped\n");
    else {
        ICMP_ECHO_REPLY *r = (ICMP_ECHO_REPLY *)reply;
        CHECK(n == 1 && r->Status == IP_SUCCESS && r->Address == htonl(INADDR_LOOPBACK) && r->DataSize == sizeof req && !memcmp(r->Data, req, sizeof req));
        CHECK(r->Options.Ttl > 0);
        CHECK(IcmpParseReplies(reply, sizeof reply) == 1);
        /* asynchronous, with an event and with an APC */
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        memset(reply, 0, sizeof reply);
        CHECK(IcmpSendEcho2(h, ev, NULL, NULL, htonl(INADDR_LOOPBACK), req, sizeof req, NULL, reply, sizeof reply, 2000) == 0 && GetLastError() == ERROR_IO_PENDING);
        CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0 && ((ICMP_ECHO_REPLY *)reply)->Status == IP_SUCCESS);
        CHECK(IcmpSendEcho2(h, NULL, (FARPROC)on_echo, (PVOID)0x1234, htonl(INADDR_LOOPBACK), req, sizeof req, NULL, reply, sizeof reply, 2000) == 0 && GetLastError() == ERROR_IO_PENDING);
        CHECK(SleepEx(3000, TRUE) == WAIT_IO_COMPLETION && apc_calls == 1);
        CloseHandle(ev);
        /* IPv6 */
        HANDLE h6 = Icmp6CreateFile();
        SOCKADDR_IN6 src = { 0 }, dst = { 0 }; src.sin6_family = dst.sin6_family = AF_INET6; dst.sin6_addr = in6addr_loopback;
        char r6[sizeof(ICMPV6_ECHO_REPLY) + sizeof req + 64];
        n = Icmp6SendEcho2(h6, NULL, NULL, NULL, &src, &dst, req, sizeof req, NULL, r6, sizeof r6, 2000);
        CHECK(n == 1 && ((ICMPV6_ECHO_REPLY *)r6)->Status == IP_SUCCESS && Icmp6ParseReplies(r6, sizeof r6) == 1);
        CHECK(IcmpCloseHandle(h6));
        ULONG hops = 0, rtt = 0;
        CHECK(GetRTTAndHopCount(htonl(INADDR_LOOPBACK), &hops, 30, &rtt) && hops == 1);
    }
    /* failing cases */
    CHECK(IcmpSendEcho(h, htonl(INADDR_LOOPBACK), req, sizeof req, NULL, reply, 8, 1000) == 0 && GetLastError() == IP_BUF_TOO_SMALL);
    CHECK(IcmpSendEcho(INVALID_HANDLE_VALUE, htonl(INADDR_LOOPBACK), req, sizeof req, NULL, reply, sizeof reply, 1000) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(IcmpCloseHandle(h));
    CHECK(!IcmpCloseHandle(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE);
}

/* a loopback DNS responder: titania-test.example A -> CNAME alias.example + A 192.0.2.7, NODATA for other
 * types of it, NXDOMAIN for every other name */
static SOCKET dns_sock = INVALID_SOCKET;
static volatile LONG dns_queries;
static DWORD WINAPI dns_responder(void *arg)
{
    (void)arg;
    for (;;) {
        unsigned char q[512], a[600];
        struct sockaddr_in from; int fl = sizeof from;
        int n = recvfrom(dns_sock, (char *)q, sizeof q, 0, (struct sockaddr *)&from, &fl);
        if (n <= 0) return 0;
        if (n < 17) continue;
        InterlockedIncrement(&dns_queries);
        int p = 12;
        char name[256]; int nl = 0;
        while (p < n && q[p] && nl < 200) { int l = q[p++]; if (p + l > n) break; if (nl) name[nl++] = '.'; memcpy(name + nl, q + p, l); nl += l; p += l; }
        name[nl] = 0;
        p++;   /* the root label */
        if (p + 4 > n) continue;
        int qtype = q[p] << 8 | q[p + 1];
        p += 4;
        memcpy(a, q, p);
        a[2] = 0x81; a[3] = 0x80;                                /* QR, RD, RA */
        a[6] = a[7] = 0; a[8] = a[9] = a[10] = a[11] = 0;        /* answer, authority, additional counts */
        int o = p;
        if (!_stricmp(name, "titania-silent.example")) continue;   /* never answered: a query that stays pending */
        if (_stricmp(name, "titania-test.example")) a[3] |= 3;   /* NXDOMAIN */
        else if (qtype == DNS_TYPE_A) {
            static const unsigned char cname[] = { 0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60, 0, 15, 5, 'a', 'l', 'i', 'a', 's', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
            memcpy(a + o, cname, sizeof cname);
            int alias = o + 12;
            o += sizeof cname;
            unsigned char arec[] = { 0xC0, 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7 };
            arec[1] = (unsigned char)alias;
            memcpy(a + o, arec, sizeof arec);
            o += sizeof arec;
            a[7] = 2;
        }
        sendto(dns_sock, (const char *)a, o, 0, (struct sockaddr *)&from, fl);
    }
}
static int dns_responder_start(void)
{
    if (dns_sock != INVALID_SOCKET) return 1;
    dns_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in sa = { 0 };
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int l = sizeof sa;
    if (dns_sock == INVALID_SOCKET || bind(dns_sock, (struct sockaddr *)&sa, sizeof sa) || getsockname(dns_sock, (struct sockaddr *)&sa, &l)) { CHECK(0); return 0; }
    char v[32]; snprintf(v, sizeof v, "127.0.0.1:%u", ntohs(sa.sin_port));
    SetEnvironmentVariableA("TITANIA_TEST_DNS_SERVER", v);
    HANDLE t = CreateThread(NULL, 0, dns_responder, NULL, 0, NULL);
    CHECK(t != NULL);
    if (t) CloseHandle(t);
    return t != NULL;
}
/* ---- dnsapi DnsQuery (it was unresolved: SuperTuxKart and Superposition import DnsQuery_W/DnsFree) ---- */
static void test_dns_query(void)
{
    HMODULE d = LoadLibraryA("dnsapi.dll");
    CHECK(d != NULL);
    if (!d) return;
    DNS_STATUS (WINAPI *qw)(PCWSTR, WORD, DWORD, PVOID, PDNS_RECORD *, PVOID *) = (void *)GetProcAddress(d, "DnsQuery_W");
    DNS_STATUS (WINAPI *qa)(PCSTR, WORD, DWORD, PVOID, PDNS_RECORD *, PVOID *) = (void *)GetProcAddress(d, "DnsQuery_A");
    DNS_STATUS (WINAPI *qu)(PCSTR, WORD, DWORD, PVOID, PDNS_RECORD *, PVOID *) = (void *)GetProcAddress(d, "DnsQuery_UTF8");
    void (WINAPI *dfree)(PVOID, DNS_FREE_TYPE) = (void *)GetProcAddress(d, "DnsFree");
    void (WINAPI *lfree)(PDNS_RECORD, DNS_FREE_TYPE) = (void *)GetProcAddress(d, "DnsRecordListFree");
    CHECK(qw && qa && qu && dfree && lfree);
    if (!qw || !qa || !qu || !dfree || !lfree) return;
    PDNS_RECORD r = (PDNS_RECORD)1;
    CHECK(qw(NULL, DNS_TYPE_A, 0, NULL, &r, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(qw(L"localhost", DNS_TYPE_A, 0, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER);
    /* localhost and literals: answered without a query */
    r = NULL;
    CHECK(qw(L"localhost", DNS_TYPE_A, 0, NULL, &r, NULL) == 0);
    CHECK(r && r->wType == DNS_TYPE_A && r->wDataLength == 4 && r->Data.A.IpAddress == htonl(INADDR_LOOPBACK) && !r->pNext);
    CHECK(r && !wcscmp((WCHAR *)r->pName, L"localhost") && r->Flags.S.Section == DnsSectionAnswer && r->Flags.S.CharSet == DnsCharSetUnicode);
    dfree(r, DnsFreeRecordList);
    r = NULL;
    CHECK(qw(L"LOCALHOST.", DNS_TYPE_AAAA, 0, NULL, &r, NULL) == 0);
    IN6_ADDR lo6 = IN6ADDR_LOOPBACK_INIT;
    CHECK(r && r->wType == DNS_TYPE_AAAA && r->wDataLength == 16 && !memcmp(&r->Data.AAAA.Ip6Address, &lo6, 16));
    lfree(r, DnsFreeRecordList);
    r = (PDNS_RECORD)1;
    CHECK(qw(L"localhost", DNS_TYPE_MX, 0, NULL, &r, NULL) == DNS_INFO_NO_RECORDS && r == NULL);
    r = NULL;
    CHECK(qa("10.1.2.3", DNS_TYPE_A, 0, NULL, &r, NULL) == 0);
    CHECK(r && r->Data.A.IpAddress == inet_addr("10.1.2.3") && !strcmp((char *)r->pName, "10.1.2.3") && r->Flags.S.CharSet == DnsCharSetAnsi);
    dfree(r, DnsFreeRecordList);
    r = NULL;
    CHECK(qu("fe80::1", DNS_TYPE_AAAA, 0, NULL, &r, NULL) == 0);
    CHECK(r && r->Flags.S.CharSet == DnsCharSetUtf8 && r->Data.AAAA.Ip6Address.IP6Byte[0] == 0xfe && r->Data.AAAA.Ip6Address.IP6Byte[15] == 1);
    dfree(r, DnsFreeRecordList);
    r = (PDNS_RECORD)1;
    CHECK(qa("10.1.2.3", DNS_TYPE_AAAA, 0, NULL, &r, NULL) == DNS_INFO_NO_RECORDS && r == NULL);   /* an IPv4 literal has no AAAA */
    /* bad names */
    r = (PDNS_RECORD)1;
    CHECK(qa("", DNS_TYPE_A, 0, NULL, &r, NULL) == DNS_ERROR_INVALID_NAME && r == NULL);
    char longname[300]; memset(longname, 'a', sizeof longname - 1); longname[sizeof longname - 1] = 0;
    CHECK(qa(longname, DNS_TYPE_A, 0, NULL, &r, NULL) == DNS_ERROR_INVALID_NAME && r == NULL);
    /* DNS_QUERY_NO_WIRE_QUERY: nothing in the cache */
    CHECK(qa("titania-nocache.example", DNS_TYPE_A, DNS_QUERY_NO_WIRE_QUERY, NULL, &r, NULL) == DNS_ERROR_RCODE_NAME_ERROR && r == NULL);
    /* wire queries go only to the loopback responder below (TITANIA_TEST_HOOKS points dnsapi at it): the
     * test never queries a real resolver (bug: it sent a query for a .invalid name to the host's) */
    char hooks[8];
    if (!GetEnvironmentVariableA("TITANIA_TEST_HOOKS", hooks, sizeof hooks) || hooks[0] != '1') printf("    (no TITANIA_TEST_HOOKS: wire queries skipped)\n");
    else if (dns_responder_start()) {
        r = NULL;
        CHECK(qw(L"titania-test.example", DNS_TYPE_A, 0, NULL, &r, NULL) == 0);
        /* the CNAME first, then the alias' address */
        CHECK(r && r->wType == DNS_TYPE_CNAME && !wcscmp((PCWSTR)r->pName, L"titania-test.example") && !wcscmp((PCWSTR)r->Data.CNAME.pNameHost, L"alias.example"));
        PDNS_RECORD a = r ? r->pNext : NULL;
        CHECK(a && a->wType == DNS_TYPE_A && !wcscmp((PCWSTR)a->pName, L"alias.example") && a->Data.A.IpAddress == htonl(0xC0000207) && !a->pNext);
        dfree(r, DnsFreeFlat);                                   /* bug: freed only the first record */
        r = (PDNS_RECORD)1;
        CHECK(qa("titania-no-such-host.invalid", DNS_TYPE_A, 0, NULL, &r, NULL) == DNS_ERROR_RCODE_NAME_ERROR && r == NULL);
        r = (PDNS_RECORD)1;
        CHECK(qa("titania-test.example", DNS_TYPE_MX, 0, NULL, &r, NULL) == DNS_INFO_NO_RECORDS && r == NULL);
        CHECK(dns_queries >= 3);
    }
    dfree(NULL, DnsFreeRecordList);                              /* no-op */
}

/* ---- dnsapi beyond DnsQuery (round 2): names, cache, copies, DnsQueryEx sync/async/cancel ---- */
typedef struct { ULONG Version; PCWSTR QueryName; WORD QueryType; ULONG64 QueryOptions; void *pDnsServerList; ULONG InterfaceIndex; void *pQueryCompletionCallback; PVOID pQueryContext; } QREQ;
typedef struct { ULONG Version; DNS_STATUS QueryStatus; ULONG64 QueryOptions; PDNS_RECORD pQueryRecords; PVOID Reserved; } QRES;
typedef struct { CHAR Reserved[32]; } QCANCEL;
typedef struct CACHE_ENTRY_ { struct CACHE_ENTRY_ *pNext; PWSTR pszName; WORD wType, wDataLength; ULONG dwFlags; } CACHE_ENTRY, *PCACHE_ENTRY;   /* DNS_CACHE_ENTRY (not in mingw's windns.h) */
static HANDLE qex_done; static volatile LONG qex_calls; static volatile DWORD qex_tid; static void *volatile qex_ctx; static QRES *volatile qex_res;
static void WINAPI qex_cb(PVOID ctx, QRES *res) { InterlockedIncrement(&qex_calls); qex_ctx = ctx; qex_res = res; qex_tid = GetCurrentThreadId(); SetEvent(qex_done); }
static void test_dnsapi_more(void)
{
    HMODULE d = LoadLibraryA("dnsapi.dll");
    DNS_STATUS (WINAPI *vA)(PCSTR, DNS_NAME_FORMAT) = (void *)GetProcAddress(d, "DnsValidateName_A");
    DNS_STATUS (WINAPI *vW)(PCWSTR, DNS_NAME_FORMAT) = (void *)GetProcAddress(d, "DnsValidateName_W");
    DNS_STATUS (WINAPI *vU)(PCSTR, DNS_NAME_FORMAT) = (void *)GetProcAddress(d, "DnsValidateName_UTF8");
    BOOL (WINAPI *cA)(PCSTR, PCSTR) = (void *)GetProcAddress(d, "DnsNameCompare_A");
    BOOL (WINAPI *cW)(PCWSTR, PCWSTR) = (void *)GetProcAddress(d, "DnsNameCompare_W");
    BOOL (WINAPI *flush)(void) = (void *)GetProcAddress(d, "DnsFlushResolverCache");
    BOOL (WINAPI *flushA)(PCSTR) = (void *)GetProcAddress(d, "DnsFlushResolverCacheEntry_A");
    BOOL (WINAPI *cache)(PCACHE_ENTRY *) = (void *)GetProcAddress(d, "DnsGetCacheDataTable");
    PDNS_RECORD (WINAPI *copy)(PDNS_RECORD, DNS_CHARSET, DNS_CHARSET) = (void *)GetProcAddress(d, "DnsRecordCopyEx");
    PDNS_RECORD (WINAPI *setcopy)(PDNS_RECORD, DNS_CHARSET, DNS_CHARSET) = (void *)GetProcAddress(d, "DnsRecordSetCopyEx");
    PDNS_RECORD (WINAPI *detach)(PDNS_RECORD) = (void *)GetProcAddress(d, "DnsRecordSetDetach");
    DNS_STATUS (WINAPI *qex)(QREQ *, QRES *, QCANCEL *) = (void *)GetProcAddress(d, "DnsQueryEx");
    DNS_STATUS (WINAPI *qcancel)(QCANCEL *) = (void *)GetProcAddress(d, "DnsCancelQuery");
    void (WINAPI *dfree)(PVOID, DNS_FREE_TYPE) = (void *)GetProcAddress(d, "DnsFree");
    CHECK(vA && vW && vU && cA && cW && flush && flushA && cache && copy && setcopy && detach && qex && qcancel && dfree);   /* bug: none existed */
    if (!(vA && vW && vU && cA && cW && flush && flushA && cache && copy && setcopy && detach && qex && qcancel && dfree)) return;

    /* DnsValidateName: Windows' answers (Wine's dnsapi name.c tests) */
    static const struct { const char *n; DNS_NAME_FORMAT f; DNS_STATUS st; } vt[] = {
        { "", DnsNameDomain, ERROR_INVALID_NAME }, { ".", DnsNameDomain, 0 }, { "..", DnsNameDomain, ERROR_INVALID_NAME },
        { ".a", DnsNameDomain, ERROR_INVALID_NAME }, { "a.", DnsNameDomain, 0 }, { "a.?", DnsNameDomain, DNS_ERROR_INVALID_NAME_CHAR },
        { "a ", DnsNameDomain, DNS_ERROR_INVALID_NAME_CHAR }, { "a._b", DnsNameDomain, DNS_ERROR_NON_RFC_NAME }, { "123.456", DnsNameDomain, 0 },
        { "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", DnsNameDomain, ERROR_INVALID_NAME },   /* a 64-character label */
        { "c.d", DnsNameDomainLabel, ERROR_INVALID_NAME }, { "456", DnsNameDomainLabel, 0 }, { "_c", DnsNameDomainLabel, DNS_ERROR_NON_RFC_NAME },
        { "e.f", DnsNameHostnameFull, 0 }, { "g.h", DnsNameHostnameLabel, ERROR_INVALID_NAME }, { "*", DnsNameHostnameLabel, DNS_ERROR_INVALID_NAME_CHAR },
        { "*", DnsNameWildcard, 0 }, { "*.j", DnsNameWildcard, 0 }, { "*j", DnsNameWildcard, DNS_ERROR_INVALID_NAME_CHAR }, { "i.*", DnsNameWildcard, ERROR_INVALID_NAME },
        { "123", DnsNameWildcard, ERROR_INVALID_NAME }, { "_k.l", DnsNameSrvRecord, 0 }, { "_", DnsNameSrvRecord, DNS_ERROR_NON_RFC_NAME },
        { "k._l", DnsNameSrvRecord, ERROR_INVALID_NAME }, { "a.b", (DNS_NAME_FORMAT)77, 0 },
    };
    for (int i = 0; i < (int)(sizeof vt / sizeof *vt); i++) {
        DNS_STATUS st = vA(vt[i].n, vt[i].f);
        if (st != vt[i].st) { printf("FAIL DnsValidateName_A(\"%s\", %d) = %lu, want %lu\n", vt[i].n, vt[i].f, st, vt[i].st); fails++; }
    }
    CHECK(vA(NULL, DnsNameDomain) == ERROR_INVALID_NAME && vW(NULL, DnsNameDomain) == ERROR_INVALID_NAME);
    CHECK(vW(L"x\x00e9.example", DnsNameDomain) == DNS_ERROR_NON_RFC_NAME);   /* non-ASCII */
    CHECK(vU("x\xc3\xa9.example", DnsNameHostnameFull) == DNS_ERROR_NON_RFC_NAME);
    char long_name[300]; memset(long_name, 'a', sizeof long_name); for (int i = 50; i < 299; i += 51) long_name[i] = '.'; long_name[299] = 0;
    CHECK(vA(long_name, DnsNameDomain) == ERROR_INVALID_NAME);   /* over 255 characters */
    /* DnsNameCompare: case-insensitive, trailing dots ignored */
    CHECK(cA(NULL, NULL) && !cA("", NULL) && !cA(NULL, ""));
    CHECK(cA("", ".") && cA(".", "..") && cA("a.b", "A.B") && cA("a.b.", "a.b..") && cA("a.b", "a.b."));
    CHECK(!cA("a.b", "b.a") && !cA("a", "b") && !cA("a.b", "a.a") && !cA("a.b", "a.bb"));
    CHECK(cW(L"Example.COM.", L"example.com") && !cW(L"example.com", L"example.co"));

    CHECK(flush() && flushA("localhost") && !flushA(NULL));
    /* the cache table: the hosts file's names (localhost always there on Linux) */
    PCACHE_ENTRY ce = (PCACHE_ENTRY)1;
    CHECK(!cache(NULL));
    CHECK(cache(&ce));
    int found = 0;
    for (PCACHE_ENTRY e = ce; e; e = e->pNext) if (!_wcsicmp(e->pszName, L"localhost") && (e->wType == DNS_TYPE_A || e->wType == DNS_TYPE_AAAA)) found = 1;
    CHECK(ce != (PCACHE_ENTRY)1 && (found || !ce));
    dfree(ce, DnsFreeFlat);

    /* copies between charsets */
    WCHAR wname[] = L"h\x00f6st.example", target[] = L"srv.example";
    DNS_RECORDW src[3]; memset(src, 0, sizeof src);
    src[0].pName = wname; src[0].wType = DNS_TYPE_A; src[0].wDataLength = 4; src[0].dwTtl = 30; src[0].Data.A.IpAddress = 0x0100007f; src[0].pNext = &src[1];
    src[0].Flags.S.CharSet = DnsCharSetUnicode;
    src[1].pName = wname; src[1].wType = DNS_TYPE_SRV; src[1].wDataLength = sizeof(DNS_SRV_DATAW); src[1].Data.SRV.pNameTarget = target; src[1].Data.SRV.wPort = 443; src[1].pNext = &src[2];
    src[2].pName = wname; src[2].wType = DNS_TYPE_AAAA; src[2].wDataLength = 16; src[2].Data.AAAA.Ip6Address.IP6Byte[15] = 1;
    PDNS_RECORD c8 = copy((PDNS_RECORD)&src[1], DnsCharSetUnicode, DnsCharSetUtf8);
    CHECK(c8 && !c8->pNext && c8->wType == DNS_TYPE_SRV && c8->Data.SRV.wPort == 443 && !strcmp((char *)c8->pName, "h\xc3\xb6st.example") &&
          !strcmp((char *)c8->Data.SRV.pNameTarget, "srv.example") && c8->Flags.S.CharSet == DnsCharSetUtf8);
    PDNS_RECORD cw = c8 ? copy(c8, DnsCharSetUtf8, DnsCharSetUnicode) : NULL;
    CHECK(cw && !wcscmp((WCHAR *)cw->pName, wname) && !wcscmp((WCHAR *)cw->Data.SRV.pNameTarget, target));
    dfree(c8, DnsFreeRecordList); dfree(cw, DnsFreeRecordList);
    PDNS_RECORD set = setcopy((PDNS_RECORD)src, DnsCharSetUnicode, DnsCharSetUnicode);
    CHECK(set && set->Data.A.IpAddress == 0x0100007f && set->dwTtl == 30 && set->pNext && set->pNext->pNext && set->pNext->pNext->Data.AAAA.Ip6Address.IP6Byte[15] == 1 && !set->pNext->pNext->pNext);
    CHECK(set && (void *)set->pName != (void *)src[0].pName);   /* a deep copy */
    PDNS_RECORD last = set ? detach(set) : NULL;   /* Windows: the last record comes off */
    CHECK(last && last->wType == DNS_TYPE_AAAA && set->pNext && !set->pNext->pNext);
    dfree(set, DnsFreeRecordList); dfree(last, DnsFreeRecordList);
    CHECK(!copy(NULL, DnsCharSetUnicode, DnsCharSetUtf8) && !copy((PDNS_RECORD)src, (DNS_CHARSET)9, DnsCharSetUtf8) && !detach(NULL));
    /* bug (round 2 review F10): the other types with pointers (DNAME as PTR, HINFO as TXT, MINFO/RP)
       were copied byte for byte: the copy pointed into the source, which the caller may free */
    {
        WCHAR n1[] = L"one.example", n2[] = L"two.example", *hs[2] = { n1, n2 };
        static const WORD types[] = { DNS_TYPE_DNAME, DNS_TYPE_MB, DNS_TYPE_HINFO, DNS_TYPE_ISDN, DNS_TYPE_MINFO, DNS_TYPE_RP, DNS_TYPE_AFSDB };
        for (int i = 0; i < (int)(sizeof types / sizeof *types); i++) {
            BYTE rb[sizeof(DNS_RECORDW) + 16]; DNS_RECORDW *r = (DNS_RECORDW *)rb; memset(rb, 0, sizeof rb);
            r->pName = wname; r->wType = types[i]; r->Flags.S.CharSet = DnsCharSetUnicode;
            WORD t = types[i];
            if (t == DNS_TYPE_HINFO || t == DNS_TYPE_ISDN) { r->Data.TXT.dwStringCount = 2; r->Data.TXT.pStringArray[0] = n1; r->Data.TXT.pStringArray[1] = n2; r->wDataLength = sizeof(DNS_TXT_DATAW) + sizeof(PWSTR); }
            else if (t == DNS_TYPE_MINFO || t == DNS_TYPE_RP) { r->Data.MINFO.pNameMailbox = n1; r->Data.MINFO.pNameErrorsMailbox = n2; r->wDataLength = sizeof(DNS_MINFO_DATAW); }
            else if (t == DNS_TYPE_AFSDB) { r->Data.MX.pNameExchange = n1; r->Data.MX.wPreference = 7; r->wDataLength = sizeof(DNS_MX_DATAW); }
            else { r->Data.PTR.pNameHost = n1; r->wDataLength = sizeof(DNS_PTR_DATAW); }
            PDNS_RECORD c = copy((PDNS_RECORD)r, DnsCharSetUnicode, DnsCharSetUnicode);
            CHECK(c != NULL);
            if (!c) continue;
            WCHAR *p0, *p1 = NULL;
            if (t == DNS_TYPE_HINFO || t == DNS_TYPE_ISDN) { CHECK(c->Data.TXT.dwStringCount == 2); p0 = (WCHAR *)c->Data.TXT.pStringArray[0]; p1 = (WCHAR *)c->Data.TXT.pStringArray[1]; }
            else if (t == DNS_TYPE_MINFO || t == DNS_TYPE_RP) { p0 = (WCHAR *)c->Data.MINFO.pNameMailbox; p1 = (WCHAR *)c->Data.MINFO.pNameErrorsMailbox; }
            else if (t == DNS_TYPE_AFSDB) { p0 = (WCHAR *)c->Data.MX.pNameExchange; CHECK(c->Data.MX.wPreference == 7); }
            else p0 = (WCHAR *)c->Data.PTR.pNameHost;
            if (p0 == n1 || (p1 && p1 == n2)) printf("FAIL DnsRecordCopyEx type %u shares the source's strings\n", t), fails++;
            else { CHECK(p0 && !wcscmp(p0, L"one.example")); if (p1) CHECK(!wcscmp(p1, L"two.example")); }
            dfree(c, DnsFreeRecordList);
        }
        (void)hs;
        /* a type whose pointers it cannot follow: refused, not shared */
        DNS_RECORDW na; memset(&na, 0, sizeof na); na.pName = wname; na.wType = DNS_TYPE_NAPTR; na.wDataLength = sizeof(DNS_NAPTR_DATAW); na.Flags.S.CharSet = DnsCharSetUnicode;
        CHECK(!copy((PDNS_RECORD)&na, DnsCharSetUnicode, DnsCharSetUtf8));
    }

    /* DnsQueryEx: argument checks, sync, async, cancel */
    QREQ rq = { 1, L"localhost", DNS_TYPE_A, 0 };
    QRES rs = { 1 };
    CHECK(qex(NULL, &rs, NULL) == ERROR_INVALID_PARAMETER && qex(&rq, NULL, NULL) == ERROR_INVALID_PARAMETER);
    rq.Version = 0; CHECK(qex(&rq, &rs, NULL) == ERROR_INVALID_PARAMETER); rq.Version = 1;
    rs.Version = 0; CHECK(qex(&rq, &rs, NULL) == ERROR_INVALID_PARAMETER); rs.Version = 1;
    rq.QueryName = NULL; CHECK(qex(&rq, &rs, NULL) == ERROR_INVALID_PARAMETER); rq.QueryName = L"localhost";
    CHECK(qex(&rq, &rs, NULL) == 0 && rs.QueryStatus == 0 && rs.pQueryRecords && rs.pQueryRecords->Data.A.IpAddress == htonl(INADDR_LOOPBACK) &&
          rs.pQueryRecords->Flags.S.CharSet == DnsCharSetUnicode);
    dfree(rs.pQueryRecords, DnsFreeRecordList);
    rq.QueryType = DNS_TYPE_MX;
    CHECK(qex(&rq, &rs, NULL) == DNS_INFO_NO_RECORDS && rs.QueryStatus == DNS_INFO_NO_RECORDS && !rs.pQueryRecords);
    qex_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    rq.QueryType = DNS_TYPE_AAAA; rq.pQueryCompletionCallback = qex_cb; rq.pQueryContext = (void *)0x77;
    QCANCEL qc;
    qex_calls = 0;
    CHECK(qex(&rq, &rs, &qc) == DNS_REQUEST_PENDING);
    CHECK(WaitForSingleObject(qex_done, 5000) == WAIT_OBJECT_0 && qex_calls == 1 && qex_ctx == (void *)0x77 && qex_res == (QRES *)&rs && qex_tid != GetCurrentThreadId());
    CHECK(rs.QueryStatus == 0 && rs.pQueryRecords && rs.pQueryRecords->wType == DNS_TYPE_AAAA);
    dfree(rs.pQueryRecords, DnsFreeRecordList);
    CHECK(qcancel(&qc) == 0 && qex_calls == 1);   /* completed: nothing to cancel, no second callback */
    QCANCEL junk; memset(&junk, 0x11, sizeof junk);
    CHECK(qcancel(&junk) == ERROR_INVALID_PARAMETER && qcancel(NULL) == ERROR_INVALID_PARAMETER);
    char hooks[8];
    if (GetEnvironmentVariableA("TITANIA_TEST_HOOKS", hooks, sizeof hooks) && hooks[0] == '1' && dns_responder_start()) {
        /* a query the responder never answers stays pending; DnsCancelQuery ends it at once with ERROR_CANCELLED */
        rq.QueryName = L"titania-silent.example"; rq.QueryType = DNS_TYPE_A;
        qex_calls = 0;
        CHECK(qex(&rq, &rs, &qc) == DNS_REQUEST_PENDING);
        Sleep(100);
        CHECK(qex_calls == 0);
        DWORD t0 = GetTickCount();
        CHECK(qcancel(&qc) == 0);
        CHECK(WaitForSingleObject(qex_done, 1000) == WAIT_OBJECT_0 && qex_calls == 1 && rs.QueryStatus == ERROR_CANCELLED && !rs.pQueryRecords);
        CHECK(GetTickCount() - t0 < 1000);
        CHECK(qcancel(&qc) == 0);   /* twice */
        /* a wire answer through the async path */
        rq.QueryName = L"titania-test.example";
        CHECK(qex(&rq, &rs, NULL) == DNS_REQUEST_PENDING);
        CHECK(WaitForSingleObject(qex_done, 5000) == WAIT_OBJECT_0 && rs.QueryStatus == 0 && rs.pQueryRecords && rs.pQueryRecords->wType == DNS_TYPE_CNAME);
        dfree(rs.pQueryRecords, DnsFreeRecordList);
        Sleep(4000);   /* the cancelled query's own answer (its timeout) must not call back again */
        CHECK(qex_calls == 2);
    }
    CloseHandle(qex_done);
}

/* the owner of port (network order) in the IPv4 listener table (0: none, -1: no such listener) */
static long listener_owner(DWORD port)
{
    DWORD sz = 0; long o = -1;
    GetExtendedTcpTable(NULL, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
    MIB_TCPTABLE_OWNER_PID *t = (MIB_TCPTABLE_OWNER_PID *)malloc(sz + 4096); sz += 4096;
    if (GetExtendedTcpTable(t, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) == NO_ERROR)
        for (DWORD i = 0; i < t->dwNumEntries; i++) if (t->table[i].dwLocalPort == port) o = (long)t->table[i].dwOwningPid;
    free(t);
    return o;
}
/* child: a helper process that opens a listener once told to (review 237 L3) */
static int listen_child(void)
{
    HANDLE go = OpenEventA(SYNCHRONIZE, FALSE, "tt_iphlp_go"), ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, "tt_iphlp_ready");
    HANDLE done = OpenEventA(SYNCHRONIZE, FALSE, "tt_iphlp_done");
    if (!go || !ready || !done) return 1;
    SetEvent(ready);   /* running: the parent fills the owner cache now */
    if (WaitForSingleObject(go, 10000)) return 1;
    SOCKET ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { 0 }; int al = sizeof a;
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(ls, (struct sockaddr *)&a, sizeof a) || listen(ls, 1) || getsockname(ls, (struct sockaddr *)&a, &al)) return 1;
    printf("%u\n", (unsigned)ntohs(a.sin_port));
    fflush(stdout);
    SetEvent(ready);
    WaitForSingleObject(done, 10000);
    closesocket(ls);
    return 0;
}
/* another Titania process's listener opened just after the owner cache was filled has that owner at once (bug,
 * review 237 L3: owner 0 for up to a second, and a caller that checked once saw "port taken by someone else") */
/* DNS messages: DnsWriteQuestionToBuffer, DnsExtractRecordsFromMessage (header counts in host order, as after
 * DNS_BYTE_FLIP_HEADER_COUNTS), DnsRecordCompare / DnsRecordSetCompare, context handles */
static void test_dnsapi_msg(void)
{
    HMODULE d = LoadLibraryA("dnsapi.dll");
    BOOL (WINAPI *wq)(PDNS_MESSAGE_BUFFER, PDWORD, PCWSTR, WORD, WORD, BOOL) = (void *)GetProcAddress(d, "DnsWriteQuestionToBuffer_W");
    BOOL (WINAPI *wq8)(PDNS_MESSAGE_BUFFER, PDWORD, PCSTR, WORD, WORD, BOOL) = (void *)GetProcAddress(d, "DnsWriteQuestionToBuffer_UTF8");
    DNS_STATUS (WINAPI *ex)(PDNS_MESSAGE_BUFFER, WORD, PDNS_RECORD *) = (void *)GetProcAddress(d, "DnsExtractRecordsFromMessage_W");
    DNS_STATUS (WINAPI *ex8)(PDNS_MESSAGE_BUFFER, WORD, PDNS_RECORDA *) = (void *)GetProcAddress(d, "DnsExtractRecordsFromMessage_UTF8");
    BOOL (WINAPI *cmp)(PDNS_RECORD, PDNS_RECORD) = (void *)GetProcAddress(d, "DnsRecordCompare");
    BOOL (WINAPI *scmp)(PDNS_RECORD, PDNS_RECORD, PDNS_RECORD *, PDNS_RECORD *) = (void *)GetProcAddress(d, "DnsRecordSetCompare");
    DNS_STATUS (WINAPI *acqW)(DWORD, PVOID, PHANDLE) = (void *)GetProcAddress(d, "DnsAcquireContextHandle_W");
    DNS_STATUS (WINAPI *acqA)(DWORD, PVOID, PHANDLE) = (void *)GetProcAddress(d, "DnsAcquireContextHandle_A");
    void (WINAPI *rel)(HANDLE) = (void *)GetProcAddress(d, "DnsReleaseContextHandle");
    void (WINAPI *lfree)(PDNS_RECORD, DNS_FREE_TYPE) = (void *)GetProcAddress(d, "DnsRecordListFree");
    CHECK(wq && wq8 && ex && ex8 && cmp && scmp && acqW && acqA && rel && lfree);
    if (!(wq && wq8 && ex && ex8 && cmp && scmp && acqW && acqA && rel && lfree)) return;

    /* the question: header, "\x07example\x03com\0", type, class IN */
    BYTE buf[512]; DWORD size = 0;
    SetLastError(0xdead);
    CHECK(!wq(NULL, &size, L"example.com", DNS_TYPE_SRV, 0x1234, TRUE) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && size == 12 + 13 + 4);
    size = 12;
    CHECK(!wq((PDNS_MESSAGE_BUFFER)buf, &size, L"example.com", DNS_TYPE_SRV, 0x1234, TRUE) && size == 29);
    size = sizeof buf;
    CHECK(wq((PDNS_MESSAGE_BUFFER)buf, &size, L"example.com.", DNS_TYPE_SRV, 0x1234, TRUE) && size == 29);
    DNS_HEADER *h = (DNS_HEADER *)buf;
    CHECK(h->Xid == 0x1234 && h->RecursionDesired == 1 && !h->IsResponse && h->QuestionCount == 1 && !h->AnswerCount);
    CHECK(!memcmp(buf + 12, "\x07" "example\x03" "com\0\0\x21\0\x01", 17));
    size = sizeof buf;
    CHECK(wq8((PDNS_MESSAGE_BUFFER)buf, &size, "a.b", DNS_TYPE_A, 7, FALSE) && size == 12 + 5 + 4 && !((DNS_HEADER *)buf)->RecursionDesired);
    size = sizeof buf;
    SetLastError(0xdead);
    CHECK(!wq8((PDNS_MESSAGE_BUFFER)buf, &size, "a..b", DNS_TYPE_A, 7, FALSE) && GetLastError() == ERROR_INVALID_NAME);
    CHECK(!wq8((PDNS_MESSAGE_BUFFER)buf, NULL, "a.b", DNS_TYPE_A, 7, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* a response: the question, an A answer (compressed name), an SRV answer, an NS authority, a TXT additional */
    static const BYTE msg[] = {
        0x12, 0x34, 0x81, 0x80, 1, 0, 3, 0, 1, 0, 1, 0,   /* counts in host order (little-endian here) */
        7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
        0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1,
        0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 2,
        4, '_', 's', 'v', 'c', 0xC0, 12, 0, 33, 0, 1, 0, 0, 1, 0, 0, 8, 0, 5, 0, 10, 0x1F, 0x90, 0xC0, 12,
        0xC0, 12, 0, 2, 0, 1, 0, 0, 0, 30, 0, 5, 2, 'n', 's', 0xC0, 12,
        0xC0, 12, 0, 16, 0, 1, 0, 0, 0, 30, 0, 6, 2, 'h', 'i', 2, 'y', 'o',
    };
    PDNS_RECORD r = NULL, r2 = NULL;
    CHECK(ex((PDNS_MESSAGE_BUFFER)msg, sizeof msg, &r) == 0 && r);
    if (r) {
        PDNS_RECORD a1 = r, a2 = a1->pNext, srv = a2 ? a2->pNext : NULL, ns = srv ? srv->pNext : NULL, txt = ns ? ns->pNext : NULL;
        CHECK(a1->wType == DNS_TYPE_A && !wcscmp((const WCHAR *)a1->pName, L"example.com") && a1->Data.A.IpAddress == htonl(0x0A000001) && a1->dwTtl == 60 && a1->Flags.S.Section == DnsSectionAnswer);
        CHECK(a2 && a2->Data.A.IpAddress == htonl(0x0A000002));
        CHECK(srv && srv->wType == DNS_TYPE_SRV && !wcscmp((const WCHAR *)srv->pName, L"_svc.example.com") && srv->Data.SRV.wPort == 8080 && srv->Data.SRV.wWeight == 10 && !wcscmp((const WCHAR *)srv->Data.SRV.pNameTarget, L"example.com"));
        CHECK(ns && ns->wType == DNS_TYPE_NS && ns->Flags.S.Section == DnsSectionAuthority && !wcscmp((const WCHAR *)ns->Data.NS.pNameHost, L"ns.example.com"));
        CHECK(txt && txt->wType == DNS_TYPE_TEXT && txt->Flags.S.Section == DnsSectionAddtional && txt->Data.TXT.dwStringCount == 2 && !wcscmp((const WCHAR *)txt->Data.TXT.pStringArray[1], L"yo") && !txt->pNext);
        /* compare: the TTL does not count, the data and the name (case-insensitive) do */
        CHECK(ex((PDNS_MESSAGE_BUFFER)msg, sizeof msg, &r2) == 0 && r2);
        if (r2) {
            CHECK(cmp(r, r2) && cmp(srv, r2->pNext->pNext) && !cmp(r, r2->pNext) && !cmp(r, srv));
            r2->dwTtl = 5; CHECK(cmp(r, r2));
            ((WCHAR *)(void *)r2->pName)[0] = L'E'; CHECK(cmp(r, r2));
            r2->Flags.S.Section = DnsSectionAuthority; CHECK(!cmp(r, r2));
            r2->Flags.S.Section = DnsSectionAnswer;
            ((WCHAR *)(void *)r2->pNext->pNext->pNext->pNext->Data.TXT.pStringArray[1])[0] = L'Y'; CHECK(!cmp(txt, r2->pNext->pNext->pNext->pNext));   /* TXT: case counts (not checked on Windows; Wine ignores it) */
            /* sets: order does not count; the differences come back as copies */
            PDNS_RECORD d1 = (PDNS_RECORD)1, d2 = (PDNS_RECORD)1;
            CHECK(!scmp(r, r2, &d1, &d2) && d1 && d1->wType == DNS_TYPE_TEXT && !d1->pNext && d2 && d2->wType == DNS_TYPE_TEXT && d2 != r2->pNext->pNext->pNext->pNext);
            lfree(d1, DnsFreeRecordList); lfree(d2, DnsFreeRecordList);
            PDNS_RECORD t = r->pNext; r->pNext = NULL;   /* {a1} vs {a2, a1}: a2 is extra */
            PDNS_RECORD t2 = r2->pNext->pNext; r2->pNext->pNext = NULL;
            CHECK(!scmp(r, r2, &d1, &d2) && !d1 && d2 && d2->Data.A.IpAddress == htonl(0x0A000002));
            lfree(d2, DnsFreeRecordList);
            CHECK(scmp(r2, r2, &d1, &d2) && !d1 && !d2);
            d1 = d2 = (PDNS_RECORD)1;   /* two empty sets: FALSE on Windows (Wine's tests) */
            CHECK(!scmp(NULL, NULL, &d1, &d2) && !d1 && !d2 && !scmp(NULL, NULL, NULL, NULL));
            r->pNext = t; r2->pNext->pNext = t2;
            lfree(r2, DnsFreeRecordList);
        }
        lfree(r, DnsFreeRecordList);
    }
    {   /* the charset does not count, and CharSet 0 (DnsCharSetUnknown) is Unicode (Wine's tests, run on Windows) */
        DNS_RECORDW w1 = { 0 }, w2 = { 0 }; DNS_RECORDA a1 = { 0 };
        w1.pName = (PWSTR)L"localhost"; w1.wType = DNS_TYPE_A; w1.wDataLength = sizeof(DNS_A_DATA);
        a1.pName = (PSTR)"localhost"; a1.wType = DNS_TYPE_A; a1.wDataLength = sizeof(DNS_A_DATA); a1.Flags.S.CharSet = DnsCharSetAnsi;
        CHECK(cmp((PDNS_RECORD)&w1, (PDNS_RECORD)&a1) && cmp((PDNS_RECORD)&a1, (PDNS_RECORD)&w1));
        w1.wType = w2.wType = DNS_TYPE_PTR; w1.wDataLength = w2.wDataLength = sizeof(DNS_PTR_DATAW);
        w2.pName = (PWSTR)L"LOCALHOST.";
        w1.Data.PTR.pNameHost = (PWSTR)L"foo.com"; w2.Data.PTR.pNameHost = (PWSTR)L"fxyz.net";
        CHECK(!cmp((PDNS_RECORD)&w1, (PDNS_RECORD)&w2));
        w2.Data.PTR.pNameHost = (PWSTR)L"Foo.com"; CHECK(cmp((PDNS_RECORD)&w1, (PDNS_RECORD)&w2));
        w2.pName = (PWSTR)L"localhose"; CHECK(!cmp((PDNS_RECORD)&w1, (PDNS_RECORD)&w2));
        PDNS_RECORD d1 = NULL, d2 = NULL;   /* the difference copies of CharSet-0 records come out in Unicode */
        CHECK(!scmp((PDNS_RECORD)&w1, (PDNS_RECORD)&w2, &d1, &d2) && d1 && d2 && !wcscmp((PCWSTR)d2->pName, L"localhose") && !wcscmp((PCWSTR)d1->Data.PTR.pNameHost, L"foo.com"));
        lfree(d1, DnsFreeRecordList); lfree(d2, DnsFreeRecordList);
    }
    {   /* HINFO in the TXT shape, a type windns.h does not know as DNS_NULL_DATA */
        static const BYTE m2[] = {
            0, 1, 0x81, 0x80, 0, 0, 2, 0, 0, 0, 0, 0,
            1, 'h', 0, 0, 13, 0, 1, 0, 0, 0, 9, 0, 7, 3, 'c', 'p', 'u', 2, 'o', 's',
            1, 'u', 0, 0x12, 0x34, 0, 1, 0, 0, 0, 9, 0, 3, 1, 2, 3,
        };
        CHECK(ex((PDNS_MESSAGE_BUFFER)m2, sizeof m2, &r) == 0 && r);
        if (r) {
            PDNS_RECORD u = r->pNext;
            CHECK(r->wType == DNS_TYPE_HINFO && r->Data.HINFO.dwStringCount == 2 && !wcscmp((PCWSTR)r->Data.HINFO.pStringArray[0], L"cpu") && !wcscmp((PCWSTR)r->Data.HINFO.pStringArray[1], L"os"));
            CHECK(u && u->wType == 0x1234 && u->Data.Null.dwByteCount == 3 && !memcmp(u->Data.Null.Data, "\1\2\3", 3) && !u->pNext);
            lfree(r, DnsFreeRecordList);
        }
    }
    PDNS_RECORDA ra = NULL;
    CHECK(ex8((PDNS_MESSAGE_BUFFER)msg, sizeof msg, &ra) == 0 && ra && !strcmp(ra->pName, "example.com"));
    if (ra) lfree((PDNS_RECORD)ra, DnsFreeRecordList);
    r = (PDNS_RECORD)1;
    CHECK(ex((PDNS_MESSAGE_BUFFER)msg, sizeof msg - 3, &r) == DNS_ERROR_BAD_PACKET && !r);   /* the last record cut short */
    CHECK(ex((PDNS_MESSAGE_BUFFER)msg, 11, &r) == ERROR_INVALID_PARAMETER && ex((PDNS_MESSAGE_BUFFER)msg, sizeof msg, NULL) == ERROR_INVALID_PARAMETER);
    BYTE q[64]; size = sizeof q;   /* a question alone: no records */
    CHECK(wq8((PDNS_MESSAGE_BUFFER)q, &size, "x.y", DNS_TYPE_A, 1, TRUE) && ex((PDNS_MESSAGE_BUFFER)q, (WORD)size, &r) == DNS_INFO_NO_RECORDS && !r);

    /* context handles for dynamic updates */
    struct { const WCHAR *User; ULONG UserLength; const WCHAR *Domain; ULONG DomainLength; const WCHAR *Password; ULONG PasswordLength; ULONG Flags; } id = { L"user", 4, L"dom", 3, L"pw", 2, 2 /* SEC_WINNT_AUTH_IDENTITY_UNICODE */ };   /* SEC_WINNT_AUTH_IDENTITY_W */
    HANDLE c1 = NULL, c2 = NULL;
    CHECK(acqW(0, &id, &c1) == 0 && c1 && acqA(0, NULL, &c2) == 0 && c2 && c1 != c2);
    CHECK(acqW(0, NULL, NULL) == ERROR_INVALID_PARAMETER);
    rel(c1); rel(c2); rel(NULL);
    /* the strings are counted, not NUL-terminated: a password ending at a page with no access must not be read past */
    BYTE *pg = VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD old;
    CHECK(pg && VirtualProtect(pg + 0x1000, 0x1000, PAGE_NOACCESS, &old));
    if (pg) {
        memcpy(pg + 0x1000 - 4, L"pw", 4);
        id.Password = (const WCHAR *)(pg + 0x1000 - 4); id.PasswordLength = 2;
        CHECK(acqW(0, &id, &c1) == 0 && c1); rel(c1);
        memcpy(pg + 0x1000 - 2, "pw", 2);
        struct { const char *User; ULONG UserLength; const char *Domain; ULONG DomainLength; const char *Password; ULONG PasswordLength; ULONG Flags; } ida = { "user", 4, "dom", 3, (const char *)pg + 0x1000 - 2, 2, 1 /* ANSI */ };
        CHECK(acqA(0, &ida, &c2) == 0 && c2); rel(c2);
        VirtualFree(pg, 0, MEM_RELEASE);
    }
}
static void test_owner_refresh(void)
{
    HANDLE go = CreateEventA(NULL, FALSE, FALSE, "tt_iphlp_go"), ready = CreateEventA(NULL, FALSE, FALSE, "tt_iphlp_ready");
    HANDLE done = CreateEventA(NULL, TRUE, FALSE, "tt_iphlp_done");
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd, wr;
    CHECK(CreatePipe(&rd, &wr, &sa, 0));
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    char exe[MAX_PATH], cmd[MAX_PATH + 16];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" listen", exe);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = wr; si.hStdError = wr; si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(ok);
    CloseHandle(wr);
    if (!ok) { CloseHandle(rd); return; }
    CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);
    CHECK(listener_owner(0) == -1);   /* fills the cache: the child runs, without a listener yet */
    SetEvent(go);
    CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);
    char buf[32] = { 0 }; DWORD n = 0;
    ReadFile(rd, buf, sizeof buf - 1, &n, NULL);
    unsigned port = (unsigned)atoi(buf);
    CHECK(port != 0);
    Sleep(150);   /* past the 100 ms refresh limit, well within the one-second cache */
    long o = listener_owner(htons((u_short)port));
    if (o != (long)pi.dwProcessId) printf("owner of the helper's listener: %ld, not %lu\n", o, pi.dwProcessId);
    CHECK(o == (long)pi.dwProcessId);
    CHECK(listener_owner(htons((u_short)port)) == (long)pi.dwProcessId);   /* cached now */
    SetEvent(done);
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
    DWORD code = 99; GetExitCodeProcess(pi.hProcess, &code);
    CHECK(code == 0);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(rd);
    CloseHandle(go); CloseHandle(ready); CloseHandle(done);
}

/* ------------------------------------------------------------------ dhcpcsvc */
#ifndef DHCPCAPI_REQUEST_SYNCHRONOUS
#define DHCPCAPI_REQUEST_SYNCHRONOUS 0x02
#endif
static void dhcp_api(void)
{
    HMODULE m = LoadLibraryW(L"dhcpcsvc.dll");
    DWORD (WINAPI *init)(DWORD *) = m ? (void *)GetProcAddress(m, "DhcpCApiInitialize") : NULL;
    const void *req = m ? (void *)GetProcAddress(m, "DhcpRequestParams") : NULL;
    CHECK(init && req);
    if (!init || !req) return;
    DWORD ver = 0;
    CHECK(init(&ver) == 0 && ver == 2);
#ifdef __i386__
    /* DhcpRequestParams(flags, reserved, adapter, class id, DHCPCAPI_PARAMS_ARRAY send, DHCPCAPI_PARAMS_ARRAY recv,
     * buffer, size, request id): both arrays by value, 44 bytes of arguments. Bug: it popped 36 (arrays as pointers) */
    DWORD size = 0;
    unsigned a[11] = { DHCPCAPI_REQUEST_SYNCHRONOUS, 0, (unsigned)(uintptr_t)L"{00000000-0000-0000-0000-000000000000}", 0, 0, 0, 0, 0,
                       0, (unsigned)(uintptr_t)&size, 0 }, eax = 0;
    CHECK(abi32_esp_drift(req, a, 11, 0, &eax) == 0);
    CHECK(eax != 0);   /* no such adapter: an error */
#endif
}

int main(int argc, char **argv)
{
    WSADATA d; WSAStartup(MAKEWORD(2, 2), &d);
    if (argc > 1 && !strcmp(argv[1], "listen")) return listen_child();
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
    /* Windows lists the loopback pseudo-interface after the real adapters (bug: first, so programs
     * taking the first adapter's address got none) */
    if (lo && adapters > 1) CHECK(lo->Next == NULL);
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
        /* bOrder TRUE: the same rows, ascending by address (audit2 3.6: the order was ignored) */
        DWORD n_unsorted = it->dwNumEntries;
        ULONG ts2 = ts;
        CHECK(GetIpAddrTable(it, &ts2, TRUE) == NO_ERROR && it->dwNumEntries == n_unsorted);
        for (DWORD i = 1; i < it->dwNumEntries; i++) CHECK(ntohl(it->table[i - 1].dwAddr) <= ntohl(it->table[i].dwAddr));
        ts2 = 0;   /* sizing with bOrder TRUE: the same size */
        CHECK(GetIpAddrTable(NULL, &ts2, TRUE) == ERROR_INSUFFICIENT_BUFFER && ts2 == ts);
        CHECK(GetIpAddrTable(it, NULL, TRUE) == ERROR_INVALID_PARAMETER);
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
    test_notify_cancel();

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
        {   /* owners are processes the program can see (audit2 3.6: host PIDs of any process, unknown to toolhelp) */
            DWORD asz = 0; GetExtendedTcpTable(NULL, &asz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            MIB_TCPTABLE_OWNER_PID *all = (MIB_TCPTABLE_OWNER_PID *)malloc(asz + 4096); asz += 4096;
            CHECK(GetExtendedTcpTable(all, &asz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR);
            HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            DWORD known[256]; int nk = 0;
            PROCESSENTRY32W pe = { sizeof pe };
            if (snap != INVALID_HANDLE_VALUE && Process32FirstW(snap, &pe)) do { if (nk < 256) known[nk++] = pe.th32ProcessID; } while (Process32NextW(snap, &pe));
            if (snap != INVALID_HANDLE_VALUE) CloseHandle(snap);
            int foreign = 0, own = 0;
            for (DWORD i = 0; i < all->dwNumEntries; i++) {
                DWORD o = all->table[i].dwOwningPid;
                if (o == pid) own++;
                if (!o) continue;
                int k = 0; while (k < nk && known[k] != o) k++;
                if (k == nk) { if (!foreign) printf("owner pid %lu is no process of the snapshot\n", o); foreign++; }
            }
            CHECK(!foreign); CHECK(own >= 2);
            /* a second call within the second the other processes are cached for: our own sockets are still found */
            SOCKET extra = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            struct sockaddr_in ea = { 0 }; int eal = sizeof ea;
            ea.sin_family = AF_INET; ea.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            CHECK(!bind(extra, (struct sockaddr *)&ea, sizeof ea) && !listen(extra, 1) && !getsockname(extra, (struct sockaddr *)&ea, &eal));
            asz = 0; GetExtendedTcpTable(NULL, &asz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
            free(all); all = (MIB_TCPTABLE_OWNER_PID *)malloc(asz + 4096); asz += 4096;
            CHECK(GetExtendedTcpTable(all, &asz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) == NO_ERROR);
            int found = 0;
            for (DWORD i = 0; i < all->dwNumEntries; i++) if (all->table[i].dwLocalPort == (DWORD)ea.sin_port && all->table[i].dwOwningPid == pid) found++;
            CHECK(found == 1);
            closesocket(extra); free(all);
        }
        test_owner_refresh();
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

    if_tables();
    route_tables();
    statistics();
    conversions();
    icmp();
    test_dns_query();
    test_dnsapi_more();
    test_dnsapi_msg();
    dhcp_api();
    /* Topic 385: SNMP single-pass ICMP stats consistency & cached adapter snapshot stability */
    {
        MIB_ICMP ic4 = { 0 };
        MIB_ICMP_EX ic4ex = { 0 }, ic6ex = { 0 };
        CHECK(GetIcmpStatistics(&ic4) == NO_ERROR);
        CHECK(GetIcmpStatisticsEx(&ic4ex, AF_INET) == NO_ERROR);
        CHECK(GetIcmpStatisticsEx(&ic6ex, AF_INET6) == NO_ERROR);
        /* Within the same instant, IPv4 ICMP totals in Ex must be >= earlier non-Ex snapshot */
        CHECK(ic4ex.icmpInStats.dwMsgs >= ic4.stats.icmpInStats.dwMsgs);
        CHECK(ic4ex.icmpOutStats.dwMsgs >= ic4.stats.icmpOutStats.dwMsgs);
        CHECK(ic4ex.icmpInStats.dwErrors >= ic4.stats.icmpInStats.dwErrors);
        CHECK(ic4ex.icmpOutStats.dwErrors >= ic4.stats.icmpOutStats.dwErrors);
        /* Cached interfaces() calls within TTL and after TTL expiry return consistent adapter sets */
        DWORD n1 = 0, n2 = 0, n3 = 0;
        CHECK(GetNumberOfInterfaces(&n1) == NO_ERROR && n1 > 0);
        CHECK(GetNumberOfInterfaces(&n2) == NO_ERROR && n2 == n1);
        MIB_IF_TABLE2 *t1 = NULL, *t2 = NULL;
        CHECK(GetIfTable2(&t1) == NO_ERROR && t1 && t1->NumEntries == n1);
        Sleep(280);   /* past 250 ms TTL: force refresh */
        CHECK(GetNumberOfInterfaces(&n3) == NO_ERROR && n3 == n1);
        CHECK(GetIfTable2(&t2) == NO_ERROR && t2 && t2->NumEntries == n3);
        if (t1 && t2 && t1->NumEntries == t2->NumEntries) {
            for (ULONG i = 0; i < t1->NumEntries; i++) {
                CHECK(t1->Table[i].InterfaceIndex == t2->Table[i].InterfaceIndex);
                CHECK(t1->Table[i].InterfaceLuid.Value == t2->Table[i].InterfaceLuid.Value);
            }
        }
        if (t1) FreeMibTable(t1);
        if (t2) FreeMibTable(t2);
    }

    WSACleanup();   /* after the DNS tests: their loopback responder is a Winsock socket (it ran after WSACleanup, which Windows refuses) */
    if (!fails) printf("IPHLPAPI OK\n");
    return fails;
}
