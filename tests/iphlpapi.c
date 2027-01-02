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
#include <stddef.h>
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
    CHECK(CancelMibChangeNotify2(NULL) == ERROR_INVALID_HANDLE);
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
    CHECK(GetIfEntry(&row) == NO_ERROR && row.dwType == MIB_IF_TYPE_LOOPBACK && row.dwMtu > 0 && row.dwDescrLen == 30 && !memcmp(row.bDescr, "Software Loopback Interface 1", 30));
    row.dwIndex = 0x7FFFFFF0;
    CHECK(GetIfEntry(&row) == ERROR_FILE_NOT_FOUND);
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
    CHECK(GetUdpStatistics(&us) == NO_ERROR && GetUdpStatisticsEx(&us, AF_INET6) == NO_ERROR && GetUdpStatisticsEx(&us, 99) == ERROR_NOT_SUPPORTED);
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
    CHECK(ConvertInterfaceAliasToLuid(L"Loopback Pseudo-Interface 1", &luid) == NO_ERROR && luid.Info.IfType == IF_TYPE_SOFTWARE_LOOPBACK);
    WCHAR alias[64];
    CHECK(ConvertInterfaceLuidToAlias(&luid, alias, 64) == NO_ERROR && !wcscmp(alias, L"Loopback Pseudo-Interface 1"));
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
    /* failing cases (Win10 26100 parity: size < sizeof(ICMP_ECHO_REPLY) and invalid handle -> ERROR_INVALID_PARAMETER) */
    CHECK(IcmpSendEcho(h, htonl(INADDR_LOOPBACK), req, sizeof req, NULL, reply, 8, 1000) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(IcmpSendEcho(h, htonl(INADDR_LOOPBACK), req, sizeof req, NULL, reply, sizeof(ICMP_ECHO_REPLY), 1000) == 0 && GetLastError() == IP_GENERAL_FAILURE);
    CHECK(IcmpSendEcho(INVALID_HANDLE_VALUE, htonl(INADDR_LOOPBACK), req, sizeof req, NULL, reply, sizeof reply, 1000) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(IcmpCloseHandle(h));
    CHECK(!IcmpCloseHandle(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_PARAMETER);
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
    CHECK(qa("a..b", DNS_TYPE_A, DNS_QUERY_NO_WIRE_QUERY, NULL, &r, NULL) == ERROR_INVALID_NAME && r == NULL);   /* an empty label */
    /* no result pointer: the query's status, its records dropped (oracle p14.net.dns.null_out) */
    CHECK(qw(L"localhost", DNS_TYPE_A, 0, NULL, NULL, NULL) == 0);
    /* DNS_QUERY_NO_WIRE_QUERY: nothing in the cache is DNS_ERROR_RECORD_DOES_NOT_EXIST (Windows 26100, oracle
     * p14.net.dns.nowire_missing) */
    CHECK(qa("titania-nocache.example", DNS_TYPE_A, DNS_QUERY_NO_WIRE_QUERY, NULL, &r, NULL) == DNS_ERROR_RECORD_DOES_NOT_EXIST && r == NULL);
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
        { "k._l", DnsNameSrvRecord, ERROR_INVALID_NAME }, { "a.b", (DNS_NAME_FORMAT)77, ERROR_INVALID_PARAMETER },
    };
    for (int i = 0; i < (int)(sizeof vt / sizeof *vt); i++) {
        DNS_STATUS st = vA(vt[i].n, vt[i].f);
        if (st != vt[i].st) { printf("FAIL DnsValidateName_A(\"%s\", %d) = %lu, want %lu\n", vt[i].n, vt[i].f, st, vt[i].st); fails++; }
    }
    CHECK(vA(NULL, DnsNameDomain) == ERROR_INVALID_NAME && vW(NULL, DnsNameDomain) == ERROR_INVALID_NAME);
    CHECK(vW(L"x\x00e9.example", DnsNameDomain) == ERROR_SUCCESS);   /* IDN (Win11 26100) */
    CHECK(vU("x\xc3\xa9.example", DnsNameHostnameFull) == ERROR_SUCCESS);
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
    CHECK(!copy(NULL, DnsCharSetUnicode, DnsCharSetUtf8) && !detach(NULL));
    /* Win11 26100 (Wave 872 parity): unknown DNS_CHARSET defaults to Unicode rather than failing */
    {
        PDNS_RECORD c9 = copy((PDNS_RECORD)src, (DNS_CHARSET)9, DnsCharSetUtf8);
        CHECK(c9 != NULL && c9->wType == DNS_TYPE_A && c9->Flags.S.CharSet == DnsCharSetUtf8);
        if (c9) dfree(c9, DnsFreeRecordList);
    }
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
/* DNS messages: DnsWriteQuestionToBuffer, DnsExtractRecordsFromMessage (its header counts in host order, as after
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
    /* the buffer must hold a whole UDP message (1472 bytes), told in size without a last error; the question
     * count is in network order (Windows 26100, oracle p14.net.dns.write_question[_small]) */
    BYTE buf[1472]; DWORD size = 0;
    SetLastError(0xdead);
    CHECK(!wq(NULL, &size, L"example.com", DNS_TYPE_SRV, 0x1234, TRUE) && GetLastError() == 0xdead && size == 1472);
    size = 128;
    CHECK(!wq((PDNS_MESSAGE_BUFFER)buf, &size, L"example.com", DNS_TYPE_SRV, 0x1234, TRUE) && size == 1472);
    size = sizeof buf;
    CHECK(wq((PDNS_MESSAGE_BUFFER)buf, &size, L"example.com.", DNS_TYPE_SRV, 0x1234, TRUE) && size == 29);
    DNS_HEADER *h = (DNS_HEADER *)buf;
    CHECK(h->Xid == 0x1234 && h->RecursionDesired == 1 && !h->IsResponse && buf[4] == 0 && buf[5] == 1 && !h->AnswerCount);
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
        DNS_RECORDW w1 = { 0 }, w2 = { 0 }, a1 = { 0 };
        w1.pName = (PWSTR)L"localhost"; w1.wType = DNS_TYPE_A; w1.wDataLength = sizeof(DNS_A_DATA);
        a1.pName = (PWSTR)L"localhost"; a1.wType = DNS_TYPE_A; a1.wDataLength = sizeof(DNS_A_DATA); a1.Flags.S.CharSet = DnsCharSetAnsi;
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
    BYTE q[1472]; size = sizeof q;   /* a question alone: no records (its count flipped to host order, as extract wants) */
    CHECK(wq8((PDNS_MESSAGE_BUFFER)q, &size, "x.y", DNS_TYPE_A, 1, TRUE));
    q[4] = 1; q[5] = 0;
    CHECK(ex((PDNS_MESSAGE_BUFFER)q, (WORD)size, &r) == 0 && !r);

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

/* ------------------------------------------------------------------ Topic 427: dnsapi & iphlpapi v2 tests */

static volatile LONG custom_alloc_calls, custom_realloc_calls, custom_free_calls;
static void *WINAPI test_dns_alloc(DWORD sz) { InterlockedIncrement(&custom_alloc_calls); return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz ? sz : 1); }
static void *WINAPI test_dns_realloc(void *p, DWORD sz) { InterlockedIncrement(&custom_realloc_calls); return HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, p, sz ? sz : 1); }
static void WINAPI test_dns_free(void *p) { InterlockedIncrement(&custom_free_calls); HeapFree(GetProcessHeap(), 0, p); }
static void *g_bad_alloc_ptr;
static void *WINAPI test_dns_bad_alloc(DWORD sz) { (void)sz; return g_bad_alloc_ptr; }

typedef struct { DWORD ipAddress; DWORD Priority; } T427_DNS_SRV_INFO;
typedef struct { char *pszAdapterGuidName; char *pszDomain; PIP4_ARRAY pIPAddresses; PIP4_ARRAY pIPSubnetMasks; DWORD InfoFlags; DWORD cServerCount; T427_DNS_SRV_INFO aipServers[1]; } T427_DNS_ADAPTER_INFO;
typedef struct { char *pszPrimaryDomainName; DWORD cNameCount; char *aSearchListNames[1]; } T427_DNS_SEARCH_INFO;
typedef struct { T427_DNS_SEARCH_INFO *pSearchInformation; DWORD cAdapterCount; T427_DNS_ADAPTER_INFO *aAdapterInfoList[1]; } T427_DNS_NET_INFO;
typedef struct { DWORD ipAddress; DWORD subnetMask; } T427_DNS_IP_INFO;

static void test_dnsapi_427(void)
{
    HMODULE d = LoadLibraryA("dnsapi.dll");
    CHECK(d != NULL);
    if (!d) return;

    PDNS_RECORD (WINAPI *alloc_rec)(WORD) = (void *)GetProcAddress(d, "DnsAllocateRecord");
    void *(WINAPI *api_alloc)(DWORD) = (void *)GetProcAddress(d, "DnsApiAlloc");
    void *(WINAPI *api_alloc0)(DWORD) = (void *)GetProcAddress(d, "DnsApiAllocZero");
    void *(WINAPI *api_realloc)(void *, DWORD) = (void *)GetProcAddress(d, "DnsApiRealloc");
    void (WINAPI *api_free)(void *) = (void *)GetProcAddress(d, "DnsApiFree");
    void (WINAPI *heap_reset)(void *, void *, void *) = (void *)GetProcAddress(d, "DnsApiHeapReset");
    void (WINAPI *dfree)(void *, DNS_FREE_TYPE) = (void *)GetProcAddress(d, "DnsFree");
    DWORD (WINAPI *buf_len)(const void *, DWORD, int, int) = (void *)GetProcAddress(d, "DnsGetBufferLengthForStringCopy");
    DWORD (WINAPI *copy_str_ex)(void *, const void *, DWORD, int, int) = (void *)GetProcAddress(d, "DnsCopyStringEx");
    char *(WINAPI *create_str)(const char *, DWORD) = (void *)GetProcAddress(d, "DnsCreateStringCopy");
    char *(WINAPI *create_std)(const char *, DWORD, DWORD) = (void *)GetProcAddress(d, "DnsCreateStandardDnsNameCopy");
    DWORD (WINAPI *downcase)(char *, DWORD, const char *, DWORD) = (void *)GetProcAddress(d, "DnsDowncaseDnsNameLabel");
    char *(WINAPI *create_rev)(DWORD) = (void *)GetProcAddress(d, "DnsCreateReverseNameStringForIpAddress");
    char *(WINAPI *write_rev)(char *, DWORD) = (void *)GetProcAddress(d, "DnsWriteReverseNameStringForIpAddress");
    char *(WINAPI *v6_to_str)(char *, const BYTE *) = (void *)GetProcAddress(d, "DnsIpv6AddressToString");
    BOOL (WINAPI *str_to_v6)(BYTE *, const char *, DWORD) = (void *)GetProcAddress(d, "DnsIpv6StringToAddress");
    BOOL (WINAPI *is_mb)(WORD) = (void *)GetProcAddress(d, "DnsIsAMailboxType");
    BYTE (WINAPI *is_rcode)(LONG) = (void *)GetProcAddress(d, "DnsIsStatusRcode");
    BOOL (WINAPI *str_cnt_ok)(WORD, WORD) = (void *)GetProcAddress(d, "DnsIsStringCountValidForTextType");
    LONG (WINAPI *map_rcode)(BYTE) = (void *)GetProcAddress(d, "DnsMapRcodeToStatus");
    const char *(WINAPI *status_str)(LONG) = (void *)GetProcAddress(d, "DnsStatusString");
    DWORD (WINAPI *cmp_ex_a)(const char *, const char *, DWORD) = (void *)GetProcAddress(d, "DnsNameCompareEx_A");
    DWORD (WINAPI *cmp_ex_w)(const WCHAR *, const WCHAR *, DWORD) = (void *)GetProcAddress(d, "DnsNameCompareEx_W");
    DWORD (WINAPI *cmp_ex_u)(const char *, const char *, DWORD) = (void *)GetProcAddress(d, "DnsNameCompareEx_UTF8");
    LONG (WINAPI *val_or_ip)(const WCHAR *, int) = (void *)GetProcAddress(d, "DnsValidateNameOrIp_TempW");
    const char *(WINAPI *str_for_type)(WORD) = (void *)GetProcAddress(d, "DnsRecordStringForType");
    const char *(WINAPI *str_for_wtype)(WORD) = (void *)GetProcAddress(d, "DnsRecordStringForWritableType");
    WORD (WINAPI *type_for_name)(const char *, DWORD) = (void *)GetProcAddress(d, "DnsRecordTypeForName");
    CHECK(alloc_rec && api_alloc && api_alloc0 && api_realloc && api_free && heap_reset && dfree);
    CHECK(buf_len && copy_str_ex && create_str && create_std && downcase && create_rev && write_rev);
    CHECK(v6_to_str && str_to_v6 && is_mb && is_rcode && str_cnt_ok && map_rcode && status_str);
    CHECK(cmp_ex_a && cmp_ex_w && cmp_ex_u && val_or_ip && str_for_type && str_for_wtype && type_for_name);
    if (!alloc_rec || !heap_reset || !buf_len || !copy_str_ex || !v6_to_str || !str_to_v6 || !cmp_ex_w) return;

    /* DnsAllocateRecord + DnsApiAlloc/Realloc/Free + DnsApiHeapReset */
    PDNS_RECORD r = alloc_rec(16);
    CHECK(r != NULL && r->wDataLength == 16 && r->pNext == NULL);
    dfree(r, DnsFreeRecordList);

    custom_alloc_calls = custom_realloc_calls = custom_free_calls = 0;
    heap_reset(test_dns_alloc, test_dns_realloc, test_dns_free);
    char *p = (char *)api_alloc(32);
    CHECK(p != NULL && custom_alloc_calls == 1);
    if (p) {
        memcpy(p, "hello", 6);
        /* Resetting heap after allocation must still realloc/free p via the original custom heap */
        heap_reset(NULL, NULL, NULL);
        p = (char *)api_realloc(p, 64);
        CHECK(p != NULL && !strcmp(p, "hello") && custom_realloc_calls == 1);
        api_free(p);
        CHECK(custom_free_calls == 1);
    } else {
        heap_reset(NULL, NULL, NULL);
    }
    char *p2 = (char *)api_alloc0(16);
    CHECK(p2 != NULL && p2[0] == 0 && custom_alloc_calls == 1);
    api_free(p2);

    /* M3: custom allocator returning unwritable pointer must fail cleanly without crashing */
    {
        BYTE *ro_pg = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro_pg != NULL);
        if (ro_pg) {
            g_bad_alloc_ptr = ro_pg;
            heap_reset(test_dns_bad_alloc, NULL, test_dns_free);
            CHECK(api_alloc(32) == NULL);
            heap_reset(NULL, NULL, NULL);
            VirtualFree(ro_pg, 0, MEM_RELEASE);
        }
    }

    /* String/name/IPv6/reverse helpers */
    CHECK(buf_len("abc", 0, DnsCharSetUtf8, DnsCharSetUnicode) == 8);
    CHECK(buf_len(L"abc", 0, DnsCharSetUnicode, DnsCharSetUtf8) == 4);
    CHECK(buf_len(NULL, 0, DnsCharSetUtf8, DnsCharSetUnicode) == 0);
    WCHAR wbuf[16];
    CHECK(copy_str_ex(wbuf, "Test", 0, DnsCharSetUtf8, DnsCharSetUnicode) == 8 && !wcscmp(wbuf, L"Test"));
    char abuf[64];
    CHECK(copy_str_ex(abuf, L"Test", 2, DnsCharSetUnicode, DnsCharSetUtf8) == 2 && !strcmp(abuf, "Te"));
    char *sc = create_str("HelloWorld", 5);
    CHECK(sc != NULL && !strcmp(sc, "Hello"));
    dfree(sc, DnsFreeFlat);
    char *sn = create_std("  Example.COM  ", 0, 0);
    CHECK(sn != NULL && !strcmp(sn, "Example.COM"));
    dfree(sn, DnsFreeFlat);
    CHECK(create_std("bad..name", 0, 0) == NULL);
    CHECK(downcase(abuf, sizeof abuf, "MyLabel-01", 0) == 10 && !strcmp(abuf, "mylabel-01"));
    CHECK(downcase(abuf, 4, "MyLabel", 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    /* M1: overlapping pchResult > pchLabel must not corrupt source; 1024-byte label succeeds (H85-AV-13 lifted artificial cap) */
    strcpy(abuf, "AbCdEf");
    CHECK(downcase(abuf + 1, sizeof(abuf) - 1, abuf, 0) == 6 && !strcmp(abuf + 1, "abcdef"));
    {
        char big[1025];
        memset(big, 'A', 1024);
        big[1024] = '\0';
        char dst1024[1025];
        CHECK(downcase(dst1024, sizeof dst1024, big, 0) == 1024 && dst1024[0] == 'a' && dst1024[1023] == 'a' && dst1024[1024] == '\0');
        CHECK(downcase(dst1024, 1024, big, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    }
    /* M2: embedded NUL consistency across charsets */
    {
        static const WCHAR wemb[5] = { L'A', L'B', 0, L'C', L'D' };
        static const char cemb[5] = { 'A', 'B', 0, 'C', 'D' };
        WCHAR wout[8];
        char cout[8];
        CHECK(buf_len(wemb, 5, DnsCharSetUnicode, DnsCharSetUnicode) == 6);
        CHECK(buf_len(wemb, 5, DnsCharSetUnicode, DnsCharSetUtf8) == 3);
        CHECK(copy_str_ex(wout, wemb, 5, DnsCharSetUnicode, DnsCharSetUnicode) == 4 && !wcscmp(wout, L"AB"));
        CHECK(copy_str_ex(cout, wemb, 5, DnsCharSetUnicode, DnsCharSetUtf8) == 2 && !strcmp(cout, "AB"));
        char *sc_emb = create_str(cemb, 5);
        CHECK(sc_emb != NULL && !strcmp(sc_emb, "AB"));
        dfree(sc_emb, DnsFreeFlat);
        char *sn_emb = create_std(cemb, 5, 0);
        CHECK(sn_emb != NULL && !strcmp(sn_emb, "AB"));
        dfree(sn_emb, DnsFreeFlat);
    }

    char *rev = create_rev(htonl(0x7F000001));
    CHECK(rev != NULL && !strcmp(rev, "1.0.0.127.in-addr.arpa."));
    dfree(rev, DnsFreeFlat);
    char *rev_end = write_rev(abuf, htonl(0x0A141E28));
    CHECK(rev_end == abuf + strlen("40.30.20.10.in-addr.arpa.") && !strcmp(abuf, "40.30.20.10.in-addr.arpa."));

    BYTE v6[16];
    memset(v6, 0, sizeof v6);
    CHECK(str_to_v6(v6, "2001:db8::1", 0) && v6[0] == 0x20 && v6[1] == 0x01 && v6[15] == 1);
    CHECK(!str_to_v6(v6, "not-an-ipv6", 0));
    char *v6_end = v6_to_str(abuf, v6);
    CHECK(v6_end != NULL && !strcmp(abuf, "2001:db8::1"));

    /* Types / rcodes / status / name comparisons / validate-or-ip */
    CHECK(is_mb(DNS_TYPE_MB) && is_mb(DNS_TYPE_MG) && is_mb(DNS_TYPE_MR) && is_mb(DNS_TYPE_MINFO) && !is_mb(DNS_TYPE_A));
    CHECK(map_rcode(0) == 0 && map_rcode(3) == DNS_ERROR_RCODE_NAME_ERROR && map_rcode(5) == DNS_ERROR_RCODE_REFUSED);
    CHECK(is_rcode(DNS_ERROR_RCODE_NAME_ERROR) == 3 && is_rcode(0) == 0 && is_rcode(ERROR_INVALID_PARAMETER) == 0);
    CHECK(str_cnt_ok(DNS_TYPE_HINFO, 2) && !str_cnt_ok(DNS_TYPE_HINFO, 1) && str_cnt_ok(DNS_TYPE_TEXT, 3) && !str_cnt_ok(DNS_TYPE_TEXT, 0) && !str_cnt_ok(DNS_TYPE_A, 1));
    CHECK(status_str(DNS_ERROR_RCODE_NAME_ERROR) && strstr(status_str(DNS_ERROR_RCODE_NAME_ERROR), "NAME_ERROR"));
    CHECK(cmp_ex_w(L"example.com", L"EXAMPLE.COM.", 0) == 1);
    CHECK(cmp_ex_w(L"example.com", L"sub.example.com", 0) == 2);
    CHECK(cmp_ex_w(L"sub.example.com", L"example.com", 0) == 3);
    CHECK(cmp_ex_a("a.com", "b.com", 0) == 0);
    CHECK(cmp_ex_u(NULL, "a.com", 0) == 4);
    CHECK(cmp_ex_w(L"a.com..", L"a.com", 0) == 4 && cmp_ex_w(L"", L"", 0) == 4);
    DWORD (WINAPI *wins_flag)(const char *, DWORD) = (void *)GetProcAddress(d, "DnsWinsRecordFlagForString");
    char long64[65]; memset(long64, 'A', 64); long64[64] = '\0';
    CHECK(wins_flag && wins_flag("LOCAL", 0) == 0x00010000u && wins_flag(long64, 0) == 0);
    PDNS_SERVICE_INSTANCE (WINAPI *svc_ctor)(PCWSTR, PCWSTR, PIP4_ADDRESS, PIP6_ADDRESS, WORD, WORD, WORD, DWORD, PCWSTR *, PCWSTR *) = (void *)GetProcAddress(d, "DnsServiceConstructInstance");
    PDNS_SERVICE_INSTANCE (WINAPI *svc_copy)(PDNS_SERVICE_INSTANCE) = (void *)GetProcAddress(d, "DnsServiceCopyInstance");
    void (WINAPI *svc_free)(PDNS_SERVICE_INSTANCE) = (void *)GetProcAddress(d, "DnsServiceFreeInstance");
    if (svc_ctor && svc_copy && svc_free) {
        PDNS_SERVICE_INSTANCE si0 = svc_ctor(L"inst._http._tcp.local", L"host.local", NULL, NULL, 8080, 1, 2, 0, NULL, NULL);
        CHECK(si0 != NULL);
        if (si0) {
            si0->dwInterfaceIndex = 7;
            PDNS_SERVICE_INSTANCE si1 = svc_copy(si0);
            CHECK(si1 != NULL && si1->wPort == 8080 && si1->dwInterfaceIndex == 7 && !wcscmp(si1->pszInstanceName, L"inst._http._tcp.local"));
            svc_free(si1);
            svc_free(si0);
        }
    }
    CHECK(val_or_ip(L"127.0.0.1", DnsNameDomain) == 0 && val_or_ip(L"::1", DnsNameDomain) == 0 && val_or_ip(L"example.com", DnsNameDomain) == 0 && val_or_ip(L"bad..name", DnsNameDomain) != 0);
    CHECK(!strcmp(str_for_type(DNS_TYPE_AAAA), "AAAA") && !strcmp(str_for_type(DNS_TYPE_ANY), "ANY"));
    CHECK(!strcmp(str_for_wtype(DNS_TYPE_SRV), "SRV") && str_for_wtype(DNS_TYPE_ANY) == NULL);
    CHECK(type_for_name("srv", 0) == DNS_TYPE_SRV && type_for_name("AAAA", 4) == DNS_TYPE_AAAA && type_for_name("TYPE28", 0) == DNS_TYPE_AAAA && type_for_name("NO_SUCH", 0) == 0);
    /* L2: strict RFC 3597 TYPE<n> parsing rejects spaces/signs/wraparound */
    CHECK(type_for_name("TYPE1", 0) == DNS_TYPE_A && type_for_name("TYPE 1", 0) == 0 && type_for_name("TYPE+1", 0) == 0 && type_for_name("TYPE-4294967295", 0) == 0);

    /* System/network/search/adapter info */
    char *(WINAPI *get_hn_a)(void) = (void *)GetProcAddress(d, "DnsGetHostName_A");
    WCHAR *(WINAPI *get_hn_w)(void) = (void *)GetProcAddress(d, "DnsGetHostName_W");
    char *(WINAPI *get_hn_u)(void) = (void *)GetProcAddress(d, "DnsGetHostName_UTF8");
    WCHAR *(WINAPI *get_dom)(void) = (void *)GetProcAddress(d, "DnsGetDomainName");
    DWORD (WINAPI *get_srvs)(PIP4_ARRAY *) = (void *)GetProcAddress(d, "DnsGetDnsServerList");
    DWORD (WINAPI *get_ips)(PIP4_ARRAY *) = (void *)GetProcAddress(d, "DnsGetIpAddressList");
    DWORD (WINAPI *get_ipinfos)(T427_DNS_IP_INFO **) = (void *)GetProcAddress(d, "DnsGetIpAddressInfoList");
    T427_DNS_SEARCH_INFO *(WINAPI *get_search)(void) = (void *)GetProcAddress(d, "DnsGetSearchInformation");
    void (WINAPI *free_search)(T427_DNS_SEARCH_INFO *) = (void *)GetProcAddress(d, "DnsFreeSearchInformation");
    T427_DNS_NET_INFO *(WINAPI *get_net)(void) = (void *)GetProcAddress(d, "DnsGetNetworkInformation");
    void (WINAPI *free_net)(T427_DNS_NET_INFO *) = (void *)GetProcAddress(d, "DnsFreeNetworkInformation");
    void (WINAPI *free_adp)(T427_DNS_ADAPTER_INFO *) = (void *)GetProcAddress(d, "DnsFreeAdapterInformation");
    LONG (WINAPI *find_az)(const char *, DWORD, void *, T427_DNS_NET_INFO **) = (void *)GetProcAddress(d, "DnsFindAuthoritativeZone");
    DWORD (WINAPI *last_upd_ip)(void) = (void *)GetProcAddress(d, "DnsGetLastServerUpdateIP");
    CHECK(get_hn_a && get_hn_w && get_hn_u && get_dom && get_srvs && get_ips && get_ipinfos && get_search && free_search && get_net && free_net && free_adp && find_az && last_upd_ip);
    if (get_hn_a && get_hn_w && get_hn_u && get_dom) {
        char *ha = get_hn_a(), *hu = get_hn_u();
        WCHAR *hw = get_hn_w(), *dm = get_dom();
        CHECK(ha && ha[0] && hu && hu[0] && hw && hw[0] && dm != NULL);
        dfree(ha, DnsFreeFlat); dfree(hu, DnsFreeFlat); dfree(hw, DnsFreeFlat); dfree(dm, DnsFreeFlat);
    }
    if (get_srvs && get_ips && get_ipinfos) {
        PIP4_ARRAY srvs = NULL, ips = NULL;
        T427_DNS_IP_INFO *ipis = NULL;
        DWORD ns = get_srvs(&srvs), ni = get_ips(&ips), nii = get_ipinfos(&ipis);
        CHECK(srvs != NULL && srvs->AddrCount == ns);
        CHECK(ips != NULL && ni >= 1 && ips->AddrCount == ni);
        CHECK(ipis != NULL && nii == ni && ipis[0].ipAddress == ips->AddrArray[0]);
        dfree(srvs, DnsFreeFlat); dfree(ips, DnsFreeFlat); dfree(ipis, DnsFreeFlat);
    }
    if (get_search && free_search && get_net && free_net && free_adp && find_az && last_upd_ip) {
        T427_DNS_SEARCH_INFO *si = get_search();
        CHECK(si != NULL && si->pszPrimaryDomainName != NULL);
        /* H1: mutating guest-writable counts and child pointers must not crash or corrupt heap on free */
        if (si) {
            si->cNameCount = 0x7FFFFFFFu;
            si->pszPrimaryDomainName = (char *)(uintptr_t)0x1234;
        }
        free_search(si);
        T427_DNS_NET_INFO *ni = get_net();
        CHECK(ni != NULL && ni->pSearchInformation != NULL && ni->cAdapterCount >= 1 && ni->aAdapterInfoList[0]->pszAdapterGuidName != NULL);
        if (ni) {
            ni->aAdapterInfoList[0]->pszAdapterGuidName = (char *)(uintptr_t)0x5678;
            ni->pSearchInformation = (T427_DNS_SEARCH_INFO *)(uintptr_t)0x9ABC;
            ni->cAdapterCount = 0x7FFFFFFFu;
        }
        free_net(ni);
        free_adp(NULL);
        T427_DNS_NET_INFO *faz = NULL;
        CHECK(find_az("localhost", DNS_QUERY_NO_WIRE_QUERY, NULL, &faz) == 0 && faz != NULL && faz->cAdapterCount == 1);
        CHECK(last_upd_ip() != 0);
        free_net(faz);
        CHECK(find_az(NULL, 0, NULL, &faz) == ERROR_INVALID_PARAMETER);
        /* L1: unreadable aipQueryServers must fail with ERROR_INVALID_PARAMETER */
        CHECK(find_az("localhost", DNS_QUERY_NO_WIRE_QUERY, (void *)(uintptr_t)0x1234, &faz) == ERROR_INVALID_PARAMETER);
    }

    /* Dynamic registration, policy, record-set & async/DHCP helpers */
    BOOL (WINAPI *en_dyn)(const WCHAR *) = (void *)GetProcAddress(d, "DnsEnableDynamicRegistration");
    BOOL (WINAPI *dis_dyn)(const WCHAR *) = (void *)GetProcAddress(d, "DnsDisableDynamicRegistration");
    BOOL (WINAPI *is_dyn)(const WCHAR *) = (void *)GetProcAddress(d, "DnsIsDynamicRegistrationEnabled");
    BOOL (WINAPI *en_adp)(const WCHAR *) = (void *)GetProcAddress(d, "DnsEnableAdapterDomainNameRegistration");
    BOOL (WINAPI *dis_adp)(const WCHAR *) = (void *)GetProcAddress(d, "DnsDisableAdapterDomainNameRegistration");
    BOOL (WINAPI *is_adp)(const WCHAR *) = (void *)GetProcAddress(d, "DnsIsAdapterDomainNameRegistrationEnabled");
    DWORD (WINAPI *get_max)(const WCHAR *) = (void *)GetProcAddress(d, "DnsGetMaxNumberOfAddressesToRegister");
    DWORD (WINAPI *set_max)(const WCHAR *, DWORD) = (void *)GetProcAddress(d, "DnsSetMaxNumberOfAddressesToRegister");
    DWORD (WINAPI *en_bnode)(void) = (void *)GetProcAddress(d, "DnsEnableBNodeResolverThread");
    DWORD (WINAPI *dis_bnode)(void) = (void *)GetProcAddress(d, "DnsDisableBNodeResolverThread");
    LONG (WINAPI *chk_col_w)(const WCHAR *, DWORD) = (void *)GetProcAddress(d, "DnsCheckNameCollision_W");
    LONG (WINAPI *add_rs_w)(HANDLE, PDNS_RECORD, DWORD, void *, void *) = (void *)GetProcAddress(d, "DnsAddRecordSet_W");
    LONG (WINAPI *mod_rs_w)(HANDLE, PDNS_RECORD, PDNS_RECORD, DWORD, void *, void *) = (void *)GetProcAddress(d, "DnsModifyRecordSet_W");
    LONG (WINAPI *rep_rs_w)(PDNS_RECORD, DWORD, HANDLE, void *, void *) = (void *)GetProcAddress(d, "DnsReplaceRecordSet_W");
    DWORD (WINAPI *areg_init)(const WCHAR *) = (void *)GetProcAddress(d, "DnsAsyncRegisterInit");
    DWORD (WINAPI *areg_term)(void) = (void *)GetProcAddress(d, "DnsAsyncRegisterTerm");
    DWORD (WINAPI *areg_w)(const WCHAR *, const WCHAR *, void *, DWORD, void *, DWORD, const WCHAR *, void *, void *, DWORD) = (void *)GetProcAddress(d, "DnsAsyncRegisterHostAddrs_W");
    DWORD (WINAPI *dreg_init)(const WCHAR *, DWORD) = (void *)GetProcAddress(d, "DnsDhcpSrvRegisterInit");
    DWORD (WINAPI *dreg_term)(void) = (void *)GetProcAddress(d, "DnsDhcpSrvRegisterTerm");
    DWORD (WINAPI *dreg_w)(DWORD, const WCHAR *, DWORD, DWORD, void *, void *, void *, DWORD, HANDLE, DWORD, DWORD, DWORD) = (void *)GetProcAddress(d, "DnsDhcpSrvRegisterHostName_W");
    CHECK(en_dyn && dis_dyn && is_dyn && en_adp && dis_adp && is_adp && get_max && set_max && en_bnode && dis_bnode);
    CHECK(chk_col_w && add_rs_w && mod_rs_w && rep_rs_w && areg_init && areg_term && areg_w && dreg_init && dreg_term && dreg_w);
    if (en_dyn && dis_dyn && is_dyn && en_adp && dis_adp && is_adp && get_max && set_max) {
        CHECK(is_dyn(L"eth-test") && dis_dyn(L"eth-test") && !is_dyn(L"eth-test") && en_dyn(L"eth-test") && is_dyn(L"eth-test"));
        CHECK(is_adp(L"eth-test") && dis_adp(L"eth-test") && !is_adp(L"eth-test") && en_adp(L"eth-test") && is_adp(L"eth-test"));
        CHECK(get_max(L"eth-test") == 1 && set_max(L"eth-test", 4) == 0 && get_max(L"eth-test") == 4);
        DWORD qv = 0, qsz = sizeof qv;
        LONG (WINAPI *qcfg)(DWORD, DWORD, const WCHAR *, void *, void *, DWORD *) = (void *)GetProcAddress(d, "DnsQueryConfig");
        CHECK(qcfg && qcfg(DnsConfigAddressRegistrationMaxCount, 0, L"eth-test", NULL, &qv, &qsz) == 0 && qv == 4);
        CHECK(en_bnode() == 0 && dis_bnode() == 0);
    }
    if (chk_col_w && add_rs_w && mod_rs_w && rep_rs_w) {
        CHECK(chk_col_w(L"localhost", DNS_QUERY_NO_WIRE_QUERY) == DNS_ERROR_RCODE_YXDOMAIN);
        CHECK(chk_col_w(L"no-such-t427.invalid", DNS_QUERY_NO_WIRE_QUERY) == 0);
        CHECK(chk_col_w(NULL, 0) == ERROR_INVALID_PARAMETER);
        DNS_RECORDW rec = { 0 };
        rec.pName = (PWSTR)L"host.example"; rec.wType = DNS_TYPE_A; rec.wDataLength = 4;
        CHECK(add_rs_w(NULL, (PDNS_RECORD)&rec, 0, NULL, NULL) == DNS_ERROR_RCODE_NOT_IMPLEMENTED);
        CHECK(add_rs_w(NULL, NULL, 0, NULL, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(mod_rs_w(NULL, (PDNS_RECORD)&rec, NULL, 0, NULL, NULL) == DNS_ERROR_RCODE_NOT_IMPLEMENTED);
        CHECK(rep_rs_w((PDNS_RECORD)&rec, 0, NULL, NULL, NULL) == DNS_ERROR_RCODE_NOT_IMPLEMENTED);
        /* M4: compact DNS_RECORD (header + 4B A data) right before a PAGE_NOACCESS guard page */
        {
            BYTE *pg = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            DWORD old = 0;
            CHECK(pg != NULL && VirtualProtect(pg + 0x1000, 0x1000, PAGE_NOACCESS, &old));
            if (pg) {
                size_t compact_sz = offsetof(DNS_RECORDW, Data) + 4;
                DNS_RECORDW *crec = (DNS_RECORDW *)(pg + 0x1000 - compact_sz);
                memset(crec, 0, compact_sz);
                crec->pName = (PWSTR)L"host.example";
                crec->wType = DNS_TYPE_A;
                crec->wDataLength = 4;
                LONG (WINAPI *dns_upd)(PDNS_RECORD, DWORD, HANDLE, void *, void *) = (void *)GetProcAddress(d, "DnsUpdate");
                CHECK(add_rs_w(NULL, (PDNS_RECORD)crec, 0, NULL, NULL) == DNS_ERROR_RCODE_NOT_IMPLEMENTED);
                CHECK(rep_rs_w((PDNS_RECORD)crec, 0, NULL, NULL, NULL) == DNS_ERROR_RCODE_NOT_IMPLEMENTED);
                CHECK(dns_upd && dns_upd((PDNS_RECORD)crec, 0, NULL, NULL, NULL) == DNS_ERROR_RCODE_NOT_IMPLEMENTED);
                VirtualFree(pg, 0, MEM_RELEASE);
            }
        }
    }
    if (areg_init && areg_term && areg_w && dreg_init && dreg_term && dreg_w) {
        DWORD ip = htonl(INADDR_LOOPBACK);
        CHECK(areg_init(L"lo") == 0);
        CHECK(areg_w(L"lo", L"host.example", &ip, 1, NULL, 0, L"example", NULL, NULL, 0) == 0);
        CHECK(areg_w(L"lo", NULL, &ip, 1, NULL, 0, NULL, NULL, NULL, 0) == ERROR_INVALID_PARAMETER);
        CHECK(areg_term() == 0);
        CHECK(dreg_w(ip, L"host.example", 60, 0, NULL, NULL, NULL, 0, NULL, 0, 0, 0) == ERROR_NOT_READY);
        CHECK(dreg_init(NULL, 16) == 0);
        CHECK(dreg_w(ip, L"host.example", 60, 0, NULL, NULL, NULL, 0, NULL, 0, 0, 0) == 0);
        CHECK(dreg_term() == 0);
    }
}

static volatile LONG teredo_calls;
static volatile USHORT teredo_port = 0xFFFF;
static volatile int teredo_type = -1;
static HANDLE teredo_ev;
static void WINAPI on_teredo(PVOID ctx, USHORT port, MIB_NOTIFICATION_TYPE type)
{
    if (ctx == (PVOID)0x4270) {
        teredo_port = port;
        teredo_type = (int)type;
        InterlockedIncrement(&teredo_calls);
        if (teredo_ev) SetEvent(teredo_ev);
    }
}

static void test_iphlpapi_427(void)
{
    HMODULE ip = GetModuleHandleA("iphlpapi.dll");
    CHECK(ip != NULL);
    if (!ip) return;
    DWORD lo = loopback_index();
    CHECK(lo != 0);
    NET_LUID lo_luid = { 0 };
    CHECK(ConvertInterfaceIndexToLuid(lo, &lo_luid) == NO_ERROR);

    /* Burned-down stubs: real parameter validation + stateful compartment + Pf* checks */
    CHECK(DeleteIPAddress(0) == ERROR_INVALID_PARAMETER && DeleteIPAddress(1) == ERROR_ACCESS_DENIED);
    CHECK(FlushIpNetTable(0) == ERROR_INVALID_PARAMETER && FlushIpNetTable(0x7FFFFFF0) == ERROR_INVALID_PARAMETER && FlushIpNetTable(lo) == ERROR_ACCESS_DENIED);
    CHECK(CreateProxyArpEntry(0, 0xFFFFFFFF, lo) == ERROR_INVALID_PARAMETER);
    CHECK(CreateProxyArpEntry(htonl(0x0A000001), htonl(0x00FF00FF), lo) == ERROR_INVALID_PARAMETER);
    CHECK(DeleteProxyArpEntry(htonl(0x0A000001), 0xFFFFFFFF, 0x7FFFFFF0) == ERROR_FILE_NOT_FOUND);
    CHECK(SetIpTTL(0) == ERROR_INVALID_PARAMETER && SetIpTTL(256) == ERROR_INVALID_PARAMETER && SetIpTTL(64) == ERROR_ACCESS_DENIED);
    HANDLE rh = (HANDLE)1; OVERLAPPED rov = { 0 }; DWORD rcnt = 7;
    CHECK(EnableRouter(NULL, &rov) == ERROR_INVALID_PARAMETER && EnableRouter(&rh, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(EnableRouter(&rh, &rov) == ERROR_ACCESS_DENIED && rh == NULL);
    CHECK(UnenableRouter(NULL, &rcnt) == ERROR_INVALID_PARAMETER && UnenableRouter(&rov, &rcnt) == ERROR_ACCESS_DENIED && rcnt == 0);

    DWORD (WINAPI *get_sc)(ULONG) = (void *)GetProcAddress(ip, "GetSessionCompartmentId");
    DWORD (WINAPI *set_sc)(ULONG, DWORD) = (void *)GetProcAddress(ip, "SetSessionCompartmentId");
    CHECK(get_sc && set_sc);
    if (get_sc && set_sc) {
        CHECK(get_sc(0) == 1);
        CHECK(set_sc(0, 0) == ERROR_INVALID_PARAMETER && set_sc(0, 99) == ERROR_NOT_FOUND);
        CHECK(set_sc(42, 1) == NO_ERROR && get_sc(42) == 1);
    }

    /* Persistent TCP & UDP port reservations */
    ULONG (WINAPI *ctcp)(USHORT, USHORT, PULONG64) = (void *)GetProcAddress(ip, "CreatePersistentTcpPortReservation");
    ULONG (WINAPI *ltcp)(USHORT, USHORT, PULONG64) = (void *)GetProcAddress(ip, "LookupPersistentTcpPortReservation");
    ULONG (WINAPI *dtcp)(USHORT, USHORT) = (void *)GetProcAddress(ip, "DeletePersistentTcpPortReservation");
    ULONG (WINAPI *cudp)(USHORT, USHORT, PULONG64) = (void *)GetProcAddress(ip, "CreatePersistentUdpPortReservation");
    ULONG (WINAPI *ludp)(USHORT, USHORT, PULONG64) = (void *)GetProcAddress(ip, "LookupPersistentUdpPortReservation");
    ULONG (WINAPI *dudp)(USHORT, USHORT) = (void *)GetProcAddress(ip, "DeletePersistentUdpPortReservation");
    CHECK(ctcp && ltcp && dtcp && cudp && ludp && dudp);
    if (ctcp && ltcp && dtcp && cudp && ludp && dudp) {
        ULONG64 tok = 0, tok2 = 0, utok = 0;
        CHECK(ctcp(htons(41000), 0, &tok) == ERROR_INVALID_PARAMETER);
        CHECK(ctcp(0, 4, &tok) == ERROR_INVALID_PARAMETER);
        CHECK(ctcp(htons(65535), 2, &tok) == ERROR_INVALID_PARAMETER);
        CHECK(ctcp(htons(41000), 4, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(ctcp(htons(41000), 4, &tok) == NO_ERROR && tok != 0);
        CHECK(ctcp(htons(41002), 2, &tok2) == ERROR_ALREADY_EXISTS);
        CHECK(ltcp(htons(41000), 4, &tok2) == NO_ERROR && tok2 == tok);
        CHECK(ltcp(htons(41000), 2, &tok2) == ERROR_NOT_FOUND && tok2 == 0);
        /* UDP table is independent from TCP */
        CHECK(cudp(htons(41000), 4, &utok) == NO_ERROR && utok != 0 && utok != tok);
        CHECK(ludp(htons(41000), 4, &tok2) == NO_ERROR && tok2 == utok);
        CHECK(dtcp(htons(41000), 4) == NO_ERROR && ltcp(htons(41000), 4, &tok2) == ERROR_NOT_FOUND);
        CHECK(dtcp(htons(41000), 4) == ERROR_NOT_FOUND);
        CHECK(dudp(htons(41000), 4) == NO_ERROR && dudp(htons(41000), 4) == ERROR_NOT_FOUND);
    }

    /* IP Helper v2 entry/table/stats/network/media-sense APIs */
    DWORD (WINAPI *c_any)(const MIB_ANYCASTIPADDRESS_ROW *) = (void *)GetProcAddress(ip, "CreateAnycastIpAddressEntry");
    DWORD (WINAPI *d_any)(const MIB_ANYCASTIPADDRESS_ROW *) = (void *)GetProcAddress(ip, "DeleteAnycastIpAddressEntry");
    DWORD (WINAPI *c_uni)(const MIB_UNICASTIPADDRESS_ROW *) = (void *)GetProcAddress(ip, "CreateUnicastIpAddressEntry");
    DWORD (WINAPI *d_uni)(const MIB_UNICASTIPADDRESS_ROW *) = (void *)GetProcAddress(ip, "DeleteUnicastIpAddressEntry");
    DWORD (WINAPI *s_uni)(const MIB_UNICASTIPADDRESS_ROW *) = (void *)GetProcAddress(ip, "SetUnicastIpAddressEntry");
    DWORD (WINAPI *c_fwd2)(const MIB_IPFORWARD_ROW2 *) = (void *)GetProcAddress(ip, "CreateIpForwardEntry2");
    DWORD (WINAPI *d_fwd2)(const MIB_IPFORWARD_ROW2 *) = (void *)GetProcAddress(ip, "DeleteIpForwardEntry2");
    DWORD (WINAPI *s_fwd2)(const MIB_IPFORWARD_ROW2 *) = (void *)GetProcAddress(ip, "SetIpForwardEntry2");
    DWORD (WINAPI *c_net2)(const MIB_IPNET_ROW2 *) = (void *)GetProcAddress(ip, "CreateIpNetEntry2");
    DWORD (WINAPI *d_net2)(const MIB_IPNET_ROW2 *) = (void *)GetProcAddress(ip, "DeleteIpNetEntry2");
    DWORD (WINAPI *s_net2)(PMIB_IPNET_ROW2) = (void *)GetProcAddress(ip, "SetIpNetEntry2");
    DWORD (WINAPI *fl_net2)(ADDRESS_FAMILY, NET_IFINDEX) = (void *)GetProcAddress(ip, "FlushIpNetTable2");
    DWORD (WINAPI *fl_path)(ADDRESS_FAMILY) = (void *)GetProcAddress(ip, "FlushIpPathTable");
    DWORD (WINAPI *res_net2)(PMIB_IPNET_ROW2, const SOCKADDR_INET *) = (void *)GetProcAddress(ip, "ResolveIpNetEntry2");
    ULONG (WINAPI *res_nb)(SOCKADDR *, void *, PULONG) = (void *)GetProcAddress(ip, "ResolveNeighbor");
    DWORD (WINAPI *set_if)(PMIB_IPINTERFACE_ROW) = (void *)GetProcAddress(ip, "SetIpInterfaceEntry");
    ULONG (WINAPI *set_stex)(PMIB_IPSTATS, ULONG) = (void *)GetProcAddress(ip, "SetIpStatisticsEx");
    DWORD (WINAPI *set_neti)(const GUID *, DWORD, const WCHAR *) = (void *)GetProcAddress(ip, "SetNetworkInformation");
    DWORD (WINAPI *dis_ms)(HANDLE *, OVERLAPPED *) = (void *)GetProcAddress(ip, "DisableMediaSense");
    DWORD (WINAPI *res_ms)(OVERLAPPED *, LPDWORD) = (void *)GetProcAddress(ip, "RestoreMediaSense");
    DWORD (WINAPI *nt_teredo)(void *, void *, BOOLEAN, HANDLE *) = (void *)GetProcAddress(ip, "NotifyTeredoPortChange");
    CHECK(c_any && d_any && c_uni && d_uni && s_uni && c_fwd2 && d_fwd2 && s_fwd2 && c_net2 && d_net2 && s_net2);
    CHECK(fl_net2 && fl_path && res_net2 && res_nb && set_if && set_stex && set_neti && dis_ms && res_ms && nt_teredo);

    if (c_any && d_any && c_uni && d_uni && s_uni) {
        MIB_ANYCASTIPADDRESS_ROW ar = { 0 };
        ar.Address.Ipv4.sin_family = AF_INET; ar.InterfaceIndex = lo;
        CHECK(c_any(NULL) == ERROR_INVALID_PARAMETER && c_any(&ar) == ERROR_ACCESS_DENIED && d_any(&ar) == ERROR_ACCESS_DENIED);
        MIB_UNICASTIPADDRESS_ROW ur = { 0 };
        ur.Address.Ipv4.sin_family = AF_INET; ur.InterfaceIndex = lo; ur.OnLinkPrefixLength = 24;
        CHECK(c_uni(NULL) == ERROR_INVALID_PARAMETER && c_uni(&ur) == ERROR_ACCESS_DENIED && s_uni(&ur) == ERROR_ACCESS_DENIED && d_uni(&ur) == ERROR_ACCESS_DENIED);
        ur.OnLinkPrefixLength = 33;
        CHECK(c_uni(&ur) == ERROR_INVALID_PARAMETER);
    }
    if (c_fwd2 && d_fwd2 && s_fwd2 && c_net2 && d_net2 && s_net2 && fl_net2 && fl_path) {
        MIB_IPFORWARD_ROW2 fr = { 0 };
        fr.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET; fr.DestinationPrefix.PrefixLength = 24; fr.InterfaceIndex = lo;
        CHECK(c_fwd2(NULL) == ERROR_INVALID_PARAMETER && c_fwd2(&fr) == ERROR_ACCESS_DENIED && s_fwd2(&fr) == ERROR_ACCESS_DENIED && d_fwd2(&fr) == ERROR_ACCESS_DENIED);
        MIB_IPNET_ROW2 nr = { 0 };
        nr.Address.Ipv4.sin_family = AF_INET; nr.Address.Ipv4.sin_addr.s_addr = htonl(INADDR_LOOPBACK); nr.InterfaceIndex = lo;
        CHECK(c_net2(NULL) == ERROR_INVALID_PARAMETER && c_net2(&nr) == ERROR_ACCESS_DENIED && s_net2(&nr) == ERROR_ACCESS_DENIED && d_net2(&nr) == ERROR_ACCESS_DENIED);
        CHECK(fl_net2(999, lo) == ERROR_INVALID_PARAMETER && fl_net2(AF_INET, 0x7FFFFFF0) == ERROR_FILE_NOT_FOUND && fl_net2(AF_INET, lo) == ERROR_ACCESS_DENIED);
        CHECK(fl_path(999) == ERROR_INVALID_PARAMETER && fl_path(AF_UNSPEC) == ERROR_ACCESS_DENIED);
    }
    if (res_net2 && res_nb) {
        MIB_IPNET_ROW2 nr = { 0 };
        nr.Address.Ipv4.sin_family = AF_INET; nr.Address.Ipv4.sin_addr.s_addr = htonl(INADDR_LOOPBACK); nr.InterfaceIndex = lo;
        CHECK(res_net2(&nr, NULL) == NO_ERROR && nr.State == NlnsReachable && nr.InterfaceLuid.Value == lo_luid.Value);
        CHECK(res_net2(NULL, NULL) == ERROR_INVALID_PARAMETER);
        struct sockaddr_in sa = { 0 }; sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        BYTE mac[32]; ULONG mlen = sizeof mac;
        CHECK(res_nb((SOCKADDR *)&sa, mac, &mlen) == NO_ERROR && mlen == 0);
        CHECK(res_nb(NULL, mac, &mlen) == ERROR_INVALID_PARAMETER);
    }
    if (set_if && set_stex && set_neti && dis_ms && res_ms) {
        MIB_IPINTERFACE_ROW ir = { 0 }; ir.Family = AF_INET; ir.InterfaceIndex = lo;
        CHECK(set_if(NULL) == ERROR_INVALID_PARAMETER && set_if(&ir) == ERROR_ACCESS_DENIED);
        MIB_IPSTATS st = { 0 }; st.dwDefaultTTL = 64;
        CHECK(set_stex(&st, AF_INET) == ERROR_ACCESS_DENIED && set_stex(&st, 999) == ERROR_INVALID_PARAMETER);
        st.dwDefaultTTL = 0; CHECK(set_stex(&st, AF_INET) == ERROR_INVALID_PARAMETER);
        GUID zero_g = { 0 };
        CHECK(set_neti(&zero_g, 0, L"x") == ERROR_INVALID_PARAMETER && set_neti(&zero_g, 1, L"x") == ERROR_NOT_FOUND);
        HANDLE mh = (HANDLE)1; OVERLAPPED mov = { 0 }; DWORD mcnt = 5;
        CHECK(dis_ms(NULL, &mov) == ERROR_INVALID_PARAMETER && dis_ms(&mh, &mov) == ERROR_ACCESS_DENIED && mh == NULL);
        CHECK(res_ms(NULL, &mcnt) == ERROR_INVALID_PARAMETER && res_ms(&mov, &mcnt) == ERROR_ACCESS_DENIED && mcnt == 0);
    }
    if (nt_teredo) {
        HANDLE th = NULL;
        CHECK(nt_teredo(NULL, NULL, FALSE, &th) == ERROR_INVALID_PARAMETER && nt_teredo(on_teredo, NULL, FALSE, NULL) == ERROR_INVALID_PARAMETER);
        teredo_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        teredo_calls = 0; teredo_port = 0xFFFF; teredo_type = -1;
        CHECK(nt_teredo(on_teredo, (PVOID)0x4270, TRUE, &th) == NO_ERROR && th != NULL);
        CHECK(WaitForSingleObject(teredo_ev, 3000) == WAIT_OBJECT_0 && teredo_calls == 1 && teredo_port == 0 && teredo_type == (int)MibInitialNotification);
        CHECK(CancelMibChangeNotify2(th) == NO_ERROR);
        CloseHandle(teredo_ev); teredo_ev = NULL;
    }

    /* Stack allocators & remote/physical/GUID conversions */
    DWORD (WINAPI *nhp_if)(IP_INTERFACE_NAME_INFO **, PDWORD, BOOL, HANDLE, DWORD) = (void *)GetProcAddress(ip, "NhpAllocateAndGetInterfaceInfoFromStack");
    DWORD (WINAPI *alloc_if)(IP_INTERFACE_NAME_INFO **, PDWORD, BOOL, HANDLE, DWORD) = (void *)GetProcAddress(ip, "AllocateAndGetInterfaceInfoFromStack");
    DWORD (WINAPI *alloc_arp)(PMIB_IPNETTABLE *, BOOL, HANDLE, DWORD) = (void *)GetProcAddress(ip, "AllocateAndGetArpEntTableFromStack");
    DWORD (WINAPI *phys_to_luid)(const BYTE *, DWORD, NET_LUID *) = (void *)GetProcAddress(ip, "ConvertInterfacePhysicalAddressToLuid");
    DWORD (WINAPI *rem_a2l)(PCWSTR, PCWSTR, NET_LUID *) = (void *)GetProcAddress(ip, "ConvertRemoteInterfaceAliasToLuid");
    DWORD (WINAPI *rem_g2l)(PCWSTR, const GUID *, NET_LUID *) = (void *)GetProcAddress(ip, "ConvertRemoteInterfaceGuidToLuid");
    DWORD (WINAPI *rem_i2l)(PCWSTR, NET_IFINDEX, NET_LUID *) = (void *)GetProcAddress(ip, "ConvertRemoteInterfaceIndexToLuid");
    DWORD (WINAPI *rem_l2a)(PCWSTR, const NET_LUID *, PWSTR, SIZE_T) = (void *)GetProcAddress(ip, "ConvertRemoteInterfaceLuidToAlias");
    DWORD (WINAPI *rem_l2g)(PCWSTR, const NET_LUID *, GUID *) = (void *)GetProcAddress(ip, "ConvertRemoteInterfaceLuidToGuid");
    DWORD (WINAPI *rem_l2i)(PCWSTR, const NET_LUID *, PNET_IFINDEX) = (void *)GetProcAddress(ip, "ConvertRemoteInterfaceLuidToIndex");
    DWORD (WINAPI *str2guid_a)(const char *, GUID *) = (void *)GetProcAddress(ip, "ConvertStringToGuidA");
    CHECK(nhp_if && alloc_if && alloc_arp && phys_to_luid && rem_a2l && rem_g2l && rem_i2l && rem_l2a && rem_l2g && rem_l2i && str2guid_a);
    if (nhp_if && alloc_if && alloc_arp) {
        IP_INTERFACE_NAME_INFO *info = NULL; DWORD cnt = 0;
        CHECK(nhp_if(&info, &cnt, TRUE, GetProcessHeap(), 0) == NO_ERROR && info != NULL && cnt >= 1);
        if (info) {
            for (DWORD i = 1; i < cnt; i++) CHECK(info[i - 1].Index < info[i].Index);
            HeapFree(GetProcessHeap(), 0, info);
        }
        info = NULL; cnt = 0;
        CHECK(alloc_if(&info, &cnt, FALSE, GetProcessHeap(), 0) == NO_ERROR && info != NULL && cnt >= 1);
        if (info) HeapFree(GetProcessHeap(), 0, info);
        MIB_IPNETTABLE *arp = NULL;
        CHECK(alloc_arp(&arp, FALSE, GetProcessHeap(), 0) == NO_ERROR && arp != NULL);
        if (arp) HeapFree(GetProcessHeap(), 0, arp);
    }
    if (phys_to_luid && rem_a2l && rem_g2l && rem_i2l && rem_l2a && rem_l2g && rem_l2i && str2guid_a) {
        BYTE dummy_mac[6] = { 0x02, 0xFE, 0xDC, 0xBA, 0x98, 0x76 };
        NET_LUID l2 = { 0 };
        CHECK(phys_to_luid(dummy_mac, 6, &l2) == ERROR_NOT_FOUND && l2.Value == 0);
        CHECK(phys_to_luid(dummy_mac, 0, &l2) == NO_ERROR && l2.Value == lo_luid.Value);
        CHECK(rem_a2l(NULL, L"lo", &l2) == NO_ERROR && l2.Value == lo_luid.Value);
        CHECK(rem_i2l(L"localhost", lo, &l2) == NO_ERROR && l2.Value == lo_luid.Value);
        WCHAR al[64]; GUID gg; NET_IFINDEX idx2 = 0;
        CHECK(rem_l2a(NULL, &lo_luid, al, 64) == NO_ERROR && !wcscmp(al, L"Loopback Pseudo-Interface 1"));
        /* H2: large SIZE_T (> INT_MAX) into small buffer must not truncate to 0/negative or over-probe */
        {
            WCHAR small_al[32];
            SIZE_T huge_len = (sizeof(SIZE_T) > 4) ? ((SIZE_T)1ULL << 32) : (SIZE_T)0x80000000U;
            memset(small_al, 0xCC, sizeof small_al);
            CHECK(rem_l2a(NULL, &lo_luid, small_al, huge_len) == NO_ERROR && !wcscmp(small_al, L"Loopback Pseudo-Interface 1"));
            memset(small_al, 0xCC, sizeof small_al);
            CHECK(ConvertInterfaceLuidToAlias(&lo_luid, small_al, huge_len) == NO_ERROR && !wcscmp(small_al, L"Loopback Pseudo-Interface 1"));
            memset(small_al, 0xCC, sizeof small_al);
            CHECK(ConvertInterfaceLuidToNameW(&lo_luid, small_al, huge_len) == NO_ERROR && small_al[0] != 0);
            NET_LUID bogus_luid = { 0 }; bogus_luid.Value = 0x123456789ABCDEF0ULL;
            CHECK(rem_l2a(NULL, &bogus_luid, small_al, huge_len) == ERROR_FILE_NOT_FOUND);
        }
        CHECK(rem_l2g(NULL, &lo_luid, &gg) == NO_ERROR && rem_g2l(NULL, &gg, &l2) == NO_ERROR && l2.Value == lo_luid.Value);
        CHECK(rem_l2i(L".", &lo_luid, &idx2) == NO_ERROR && idx2 == lo);
        CHECK(rem_a2l(L"\\\\nonexistent-remote-427", L"lo", &l2) == 1722 /* RPC_S_SERVER_UNAVAILABLE */);
        GUID ga = { 0 };
        CHECK(str2guid_a("{12345678-9ABC-DEF0-0102-030405060708}", &ga) == NO_ERROR && ga.Data1 == 0x12345678 && ga.Data4[7] == 8);
        CHECK(str2guid_a("{12345678-9ABC-DEF0-0102-03040506070Z}", &ga) == ERROR_INVALID_PARAMETER);
        CHECK(str2guid_a(NULL, &ga) == ERROR_INVALID_PARAMETER);
    }
}


/* the resolver cache (wave 819): a repeated lookup answers from it with a list of its own (freed independently, in
 * any order), a flush (all, or one name in any case or with a trailing dot) empties it, and lookups work after */
static int same_list(const struct addrinfo *a, const struct addrinfo *b)
{
    for (; a && b; a = a->ai_next, b = b->ai_next) {
        if (a == b || a->ai_addr == b->ai_addr || a->ai_family != b->ai_family || a->ai_socktype != b->ai_socktype ||
            a->ai_protocol != b->ai_protocol || a->ai_addrlen != b->ai_addrlen || memcmp(a->ai_addr, b->ai_addr, a->ai_addrlen))
            return 0;
        if (!a->ai_canonname != !b->ai_canonname || (a->ai_canonname && (a->ai_canonname == b->ai_canonname || strcmp(a->ai_canonname, b->ai_canonname))))
            return 0;
    }
    return !a && !b;
}
static void test_dns_cache(void)
{
    HMODULE d = LoadLibraryA("dnsapi.dll");
    BOOL (WINAPI *flush)(void) = (void *)GetProcAddress(d, "DnsFlushResolverCache");
    BOOL (WINAPI *flushA)(PCSTR) = (void *)GetProcAddress(d, "DnsFlushResolverCacheEntry_A");
    BOOL (WINAPI *flushW)(PCWSTR) = (void *)GetProcAddress(d, "DnsFlushResolverCacheEntry_W");
    CHECK(flush && flushA && flushW);
    if (!flush || !flushA || !flushW) return;
    struct addrinfo hints = { 0 }, *r[4] = { 0 };
    hints.ai_flags = AI_CANONNAME; hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
    CHECK(getaddrinfo("localhost", "80", &hints, &r[0]) == 0 && r[0] && r[0]->ai_canonname);
    CHECK(getaddrinfo("LOCALHOST", "80", &hints, &r[1]) == 0 && same_list(r[0], r[1]));   /* the cached copy */
    CHECK(getaddrinfo("localhost", "80", &hints, &r[2]) == 0 && same_list(r[0], r[2]));
    freeaddrinfo(r[1]);   /* out of order: each list is the caller's own */
    CHECK(flushA("LocalHost."));
    CHECK(getaddrinfo("localhost", "80", &hints, &r[3]) == 0 && same_list(r[0], r[3]));
    freeaddrinfo(r[0]); freeaddrinfo(r[3]);
    CHECK(flush());
    CHECK(flushW(L"localhost") && !flushW(NULL) && !flushA(NULL));
    CHECK(getaddrinfo("localhost", "80", &hints, &r[0]) == 0 && same_list(r[0], r[2]));
    freeaddrinfo(r[0]); freeaddrinfo(r[2]);
    /* a name that does not exist fails again from the (short) negative entry with the same error */
    int e1 = getaddrinfo("tt-w819-no-such-host.invalid", NULL, &hints, &r[0]);
    int e2 = getaddrinfo("tt-w819-no-such-host.invalid", NULL, &hints, &r[1]);
    CHECK(e1 != 0 && e2 == e1);
    CHECK(flush());
}

/* the process's host tasks (threads), counted from /proc via Z: */
static int task_count(void)
{
    WIN32_FIND_DATAA fd; int n = 0;
    HANDLE h = FindFirstFileA("Z:\\proc\\self\\task\\*", &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    do if (fd.cFileName[0] >= '0' && fd.cFileName[0] <= '9') n++; while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}

/* the adapter queries watch for changes without a thread of their own (rev-818: a netlink socket polled by the caller) */
static void test_queries_spawn_no_threads(void)
{
    int before = task_count();
    for (int i = 0; i < 3; i++) {
        ULONG sz = 0;
        GetAdaptersAddresses(AF_UNSPEC, 0, NULL, NULL, &sz);
        sz = 0; GetAdaptersInfo(NULL, &sz);
        MIB_IF_TABLE2 *t = NULL;
        if (GetIfTable2(&t) == NO_ERROR) FreeMibTable(t);
    }
    int after = task_count();
    CHECK(before > 0 && after == before);
    if (after != before) printf("tasks %d -> %d\n", before, after);
}

int main(int argc, char **argv)
{
    WSADATA d; WSAStartup(MAKEWORD(2, 2), &d);
    if (argc > 1 && !strcmp(argv[1], "listen")) return listen_child();
    test_queries_spawn_no_threads();
    test_dns_cache();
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
        /* Windows: the loopback pseudo-interface is NetLuidIndex 0 ("loopback_0") */
        CHECK(a->Luid.Info.NetLuidIndex == (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK ? 0u : a->IfIndex) && a->Luid.Info.IfType == a->IfType);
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
            CHECK(GetBestRoute2(NULL, 0, &to6, &to, 0, &r, &src) == NO_ERROR);   /* Win11 26100 ignores mismatched source family */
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
    CHECK(initial_seen && initial_tid == GetCurrentThreadId());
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

    test_dnsapi_427();
    test_iphlpapi_427();

    WSACleanup();   /* after the DNS tests: their loopback responder is a Winsock socket (it ran after WSACleanup, which Windows refuses) */
    if (!fails) printf("IPHLPAPI OK\n");
    return fails;
}
