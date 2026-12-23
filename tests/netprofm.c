/* Network List Manager (netprofm) and the network state every API reports alike: iphlpapi OperStatus, ws2_32
 * SIO_ADDRESS_LIST_QUERY/CHANGE, NLA, NLM connectivity and events.
 *   netprofm.exe                    API cases on the host's network (read only)
 *   netprofm.exe carrier DIR        in a network namespace (tests/netcarrier.sh): tvc0 a veth end without a
 *                                   carrier (10.9.8.7/24; its peer tvc1 10.9.7.1/24), tvd0 a dummy adapter (10.1.2.3/24);
 *                                   the script switches tvc0's carrier on, adds the default route via 10.9.8.1
 *                                   and switches the carrier off when files appear in DIR */
#define _WIN32_WINNT 0x0A00
#define INITGUID
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <windows.h>
#include <ole2.h>
#include <olectl.h>
#include <netlistmgr.h>
#include <nspapi.h>
#include <wlanapi.h>
#include <roapi.h>
#include <winstring.h>
#define WIDL_using_Windows_Foundation
#define WIDL_using_Windows_Foundation_Collections
#include <windows.foundation.h>
#define WIDL_using_Windows_Networking
#define WIDL_using_Windows_Networking_Connectivity
#include <windows.networking.h>
#include <windows.networking.connectivity.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stddef.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

DEFINE_GUID(NLA_SERVICE_CLASS_GUID_, 0x0037e515, 0xb5c9, 0x4a43, 0xba, 0xda, 0x8b, 0x48, 0xa8, 0x7a, 0xd2, 0x39);

/* ------------------------------------------------------------------ an INetworkListManagerEvents / INetworkConnectionEvents sink */

static volatile LONG conn_changes, last_conn = -1, connection_changes;
static HANDLE conn_event, csink_event;
static volatile DWORD mta_cb_tid;
static HRESULT WINAPI sink_qi(INetworkListManagerEvents *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_INetworkListManagerEvents)) { *out = This; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sink_addref(INetworkListManagerEvents *This) { (void)This; return 2; }
static ULONG WINAPI sink_release(INetworkListManagerEvents *This) { (void)This; return 1; }
static HRESULT WINAPI sink_changed(INetworkListManagerEvents *This, NLM_CONNECTIVITY c)
{
    (void)This;
    mta_cb_tid = GetCurrentThreadId();
    InterlockedExchange(&last_conn, (LONG)c); InterlockedIncrement(&conn_changes);
    SetEvent(conn_event);
    return S_OK;
}
static INetworkListManagerEventsVtbl sink_vtbl = { sink_qi, sink_addref, sink_release, sink_changed };
static INetworkListManagerEvents sink = { &sink_vtbl };

static HRESULT WINAPI csink_qi(INetworkConnectionEvents *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_INetworkConnectionEvents)) { *out = This; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI csink_addref(INetworkConnectionEvents *This) { (void)This; return 2; }
static ULONG WINAPI csink_release(INetworkConnectionEvents *This) { (void)This; return 1; }
static GUID last_connection_id;
static HRESULT WINAPI csink_changed(INetworkConnectionEvents *This, GUID id, NLM_CONNECTIVITY c)
{
    (void)This; (void)c;
    last_connection_id = id; InterlockedIncrement(&connection_changes);
    SetEvent(csink_event);
    return S_OK;
}
static HRESULT WINAPI csink_prop(INetworkConnectionEvents *This, GUID id, NLM_CONNECTION_PROPERTY_CHANGE f) { (void)This; (void)id; (void)f; return S_OK; }
static INetworkConnectionEventsVtbl csink_vtbl = { csink_qi, csink_addref, csink_release, csink_changed, csink_prop };
static INetworkConnectionEvents csink = { &csink_vtbl };

/* the same for a single-threaded apartment's thread: it hears its events on that thread */
static volatile LONG sta_last = -1;
static volatile DWORD sta_tid, sta_cb_tid;
static HANDLE sta_event, sta_ready, sta_stop;
static HRESULT WINAPI ssink_changed(INetworkListManagerEvents *This, NLM_CONNECTIVITY c)
{
    (void)This;
    sta_cb_tid = GetCurrentThreadId();
    InterlockedExchange(&sta_last, (LONG)c);
    SetEvent(sta_event);
    return S_OK;
}
static INetworkListManagerEventsVtbl ssink_vtbl = { sink_qi, sink_addref, sink_release, ssink_changed };
static INetworkListManagerEvents ssink = { &ssink_vtbl };

/* ------------------------------------------------------------------ helpers */

static IP_ADAPTER_ADDRESSES *adapters(void)
{
    ULONG size = 0;
    GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS, NULL, NULL, &size);
    IP_ADAPTER_ADDRESSES *aa = (IP_ADAPTER_ADDRESSES *)malloc(size);
    if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS, NULL, aa, &size)) { free(aa); return NULL; }
    return aa;
}
/* by its index: FriendlyName is "Ethernet 3" and the like, not the Linux name */
static IP_ADAPTER_ADDRESSES *adapter_indexed(IP_ADAPTER_ADDRESSES *aa, DWORD index)
{
    for (; aa; aa = aa->Next) if (index && aa->IfIndex == index) return aa;
    return NULL;
}
/* does SIO_ADDRESS_LIST_QUERY of an IPv4 socket list a.b.c.d? */
static int address_listed(const char *ip)
{
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    char buf[4096]; DWORD ret = 0;
    int r = WSAIoctl(s, SIO_ADDRESS_LIST_QUERY, NULL, 0, buf, sizeof buf, &ret, NULL, NULL);
    closesocket(s);
    if (r) return -1;
    SOCKET_ADDRESS_LIST *l = (SOCKET_ADDRESS_LIST *)buf;
    for (int k = 0; k < l->iAddressCount; k++) {
        struct sockaddr_in *a = (struct sockaddr_in *)l->Address[k].lpSockaddr;
        if (a->sin_family == AF_INET && a->sin_addr.s_addr == inet_addr(ip)) return 1;
    }
    return 0;
}
/* the NLA network list: 0 not listed, 1 listed (NLA_INTERNET in *internet) */
static int nla_listed(const char *name, int *internet)
{
    WSAQUERYSETW q; memset(&q, 0, sizeof q);
    q.dwSize = sizeof q; q.dwNameSpace = NS_NLA; q.lpServiceClassId = (GUID *)&NLA_SERVICE_CLASS_GUID_;
    HANDLE h;
    if (WSALookupServiceBeginW(&q, LUP_RETURN_ALL, &h)) return -1;
    int found = 0;
    for (;;) {
        union { WSAQUERYSETW q; char b[4096]; } r; DWORD len = sizeof r;
        if (WSALookupServiceNextW(h, LUP_RETURN_ALL, &len, &r.q)) break;
        char n[64] = ""; WideCharToMultiByte(CP_UTF8, 0, r.q.lpszServiceInstanceName, -1, n, sizeof n, NULL, NULL);
        if (strcmp(n, name) || !r.q.lpBlob) continue;
        found = 1;
        for (NLA_BLOB *b = (NLA_BLOB *)r.q.lpBlob->pBlobData; ; b = (NLA_BLOB *)((char *)b + b->header.nextOffset)) {
            if (b->header.type == NLA_CONNECTIVITY) *internet = b->data.connectivity.internet;
            if (!b->header.nextOffset) break;
        }
    }
    WSALookupServiceEnd(h);
    return found;
}
static INetworkListManager *manager(void)
{
    INetworkListManager *m = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NetworkListManager, NULL, CLSCTX_ALL, &IID_INetworkListManager, (void **)&m);
    CHECK(hr == S_OK && m);
    return m;
}
static NLM_CONNECTIVITY connectivity(INetworkListManager *m)
{
    NLM_CONNECTIVITY c = (NLM_CONNECTIVITY)-1;
    CHECK(INetworkListManager_GetConnectivity(m, &c) == S_OK);
    return c;
}
static int count_networks(INetworkListManager *m, NLM_ENUM_NETWORK f)
{
    IEnumNetworks *e = NULL; int n = 0;
    if (INetworkListManager_GetNetworks(m, f, &e) != S_OK || !e) return -1;
    INetwork *net; ULONG got;
    while (IEnumNetworks_Next(e, 1, &net, &got) == S_OK) { n++; INetwork_Release(net); }
    IEnumNetworks_Release(e);
    return n;
}

/* ------------------------------------------------------------------ API cases on the host */

/* sensapi agrees with the Network List Manager: alive while an adapter other than loopback is connected */
typedef struct { DWORD dwSize, dwFlags, dwInSpeed, dwOutSpeed; } QOC;
static void sensapi(int up)
{
    HMODULE h = LoadLibraryA("sensapi.dll");
    BOOL (WINAPI *alive)(DWORD *) = (void *)GetProcAddress(h, "IsNetworkAlive");
    BOOL (WINAPI *reach_a)(const char *, QOC *) = (void *)GetProcAddress(h, "IsDestinationReachableA");
    BOOL (WINAPI *reach_w)(const WCHAR *, QOC *) = (void *)GetProcAddress(h, "IsDestinationReachableW");
    CHECK(h && alive && reach_a && reach_w);
    if (!alive || !reach_a || !reach_w) return;
    DWORD f = 7;
    SetLastError(0xdead);
    BOOL r = alive(&f);
    CHECK(r == (up ? TRUE : FALSE) && f == (up ? 1u /* NETWORK_ALIVE_LAN */ : 0u) && GetLastError() == 0);
    SetLastError(0xdead);
    CHECK(!alive(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* loopback is always routed: as an address, a name, a URL with port and credentials, a UNC name, IPv6 */
    QOC q; memset(&q, 0xcc, sizeof q);
    CHECK(reach_a("127.0.0.1", &q) && q.dwSize == sizeof q && q.dwFlags == 1 && q.dwInSpeed && q.dwInSpeed == q.dwOutSpeed);
    CHECK(reach_a("localhost", NULL) && reach_a("localhost:443", NULL) && reach_a("127.0.0.1:8080", NULL));
    CHECK(reach_w(L"http://user:pw@127.0.0.1:8080/path?x=1", NULL) && reach_w(L"\\\\127.0.0.1\\share", NULL));
    CHECK(reach_w(L"[::1]", NULL) == reach_w(L"::1", NULL) && reach_w(L"http://[::1]:80/", NULL) == reach_w(L"::1", NULL));   /* brackets stripped; ::1 may be absent in a sandbox */
    SetLastError(0xdead);
    CHECK(!reach_a(NULL, &q) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead);
    CHECK(!reach_w(L"", NULL) && GetLastError() == ERROR_HOST_UNREACHABLE);
    SetLastError(0xdead);
    CHECK(!reach_w(L"http:///nohost", NULL) && GetLastError() == ERROR_HOST_UNREACHABLE);
}
static void test_wlanapi(IP_ADAPTER_ADDRESSES *aa);
static void test_winrt_networking(int up, int gw, IP_ADAPTER_ADDRESSES *aa);
static void api(void)
{
    INetworkListManager *m = manager();
    if (!m) return;
    /* failure cases */
    CHECK(INetworkListManager_GetConnectivity(m, NULL) == E_POINTER);
    CHECK(INetworkListManager_IsConnected(m, NULL) == E_POINTER);
    CHECK(INetworkListManager_IsConnectedToInternet(m, NULL) == E_POINTER);
    CHECK(INetworkListManager_GetNetworks(m, NLM_ENUM_NETWORK_ALL, NULL) == E_POINTER);
    IEnumNetworks *en = (IEnumNetworks *)1;
    CHECK(INetworkListManager_GetNetworks(m, (NLM_ENUM_NETWORK)8, &en) == E_INVALIDARG && en == NULL);
    INetwork *net = (INetwork *)1;
    GUID zero; memset(&zero, 0, sizeof zero);
    CHECK(INetworkListManager_GetNetwork(m, zero, &net) == E_INVALIDARG && net == NULL);
    INetworkConnection *nc = (INetworkConnection *)1;
    CHECK(INetworkListManager_GetNetworkConnection(m, zero, &nc) == E_INVALIDARG && nc == NULL);

    /* the state agrees with GetAdaptersAddresses: connected = an adapter other than loopback is up */
    IP_ADAPTER_ADDRESSES *aa = adapters();
    CHECK(aa != NULL);
    int up = 0, gw = 0;
    for (IP_ADAPTER_ADDRESSES *a = aa; a; a = a->Next)
        if (a->IfType != IF_TYPE_SOFTWARE_LOOPBACK && a->OperStatus == IfOperStatusUp) { up++; if (a->FirstGatewayAddress) gw = 1; }
    VARIANT_BOOL b = 7, bi = 7;
    CHECK(INetworkListManager_IsConnected(m, &b) == S_OK && b == (up ? VARIANT_TRUE : VARIANT_FALSE));
    CHECK(INetworkListManager_IsConnectedToInternet(m, &bi) == S_OK && bi == (gw ? VARIANT_TRUE : VARIANT_FALSE));
    NLM_CONNECTIVITY c = connectivity(m);
    CHECK(up ? c != NLM_CONNECTIVITY_DISCONNECTED : c == NLM_CONNECTIVITY_DISCONNECTED);
    CHECK(!!(c & (NLM_CONNECTIVITY_IPV4_INTERNET | NLM_CONNECTIVITY_IPV6_INTERNET)) == (bi == VARIANT_TRUE));
    CHECK(count_networks(m, NLM_ENUM_NETWORK_CONNECTED) == up && count_networks(m, NLM_ENUM_NETWORK_ALL) == up);
    CHECK(count_networks(m, NLM_ENUM_NETWORK_DISCONNECTED) == 0);
    sensapi(up);

    /* every connection: its adapter is an up adapter; its network and the ID lookups agree */
    IEnumNetworkConnections *ec = NULL;
    CHECK(INetworkListManager_GetNetworkConnections(m, &ec) == S_OK && ec);
    int conns = 0;
    while (ec && IEnumNetworkConnections_Next(ec, 1, &nc, NULL) == S_OK) {
        conns++;
        GUID ad, cid, nid, nid2;
        CHECK(INetworkConnection_GetAdapterId(nc, &ad) == S_OK && INetworkConnection_GetConnectionId(nc, &cid) == S_OK);
        CHECK(!IsEqualGUID(&ad, &cid));
        WCHAR ws[64]; char s[64]; StringFromGUID2(&ad, ws, 64); WideCharToMultiByte(CP_ACP, 0, ws, -1, s, 64, NULL, NULL);
        int match = 0;
        for (IP_ADAPTER_ADDRESSES *a = aa; a; a = a->Next) if (!_stricmp(a->AdapterName, s)) match = a->OperStatus == IfOperStatusUp;
        CHECK(match);
        VARIANT_BOOL cb = 0; NLM_CONNECTIVITY cc = 0;
        CHECK(INetworkConnection_get_IsConnected(nc, &cb) == S_OK && cb == VARIANT_TRUE);
        CHECK(INetworkConnection_GetConnectivity(nc, &cc) == S_OK && cc && (cc & ~c) == 0);
        CHECK(INetworkConnection_GetConnectivity(nc, NULL) == E_POINTER);
        INetwork *n2 = NULL;
        CHECK(INetworkConnection_GetNetwork(nc, &n2) == S_OK && n2);
        if (n2) {
            CHECK(INetwork_GetNetworkId(n2, &nid) == S_OK);
            INetwork *n3 = NULL;
            CHECK(INetworkListManager_GetNetwork(m, nid, &n3) == S_OK && n3);
            if (n3) { CHECK(INetwork_GetNetworkId(n3, &nid2) == S_OK && IsEqualGUID(&nid, &nid2)); INetwork_Release(n3); }
            BSTR name = NULL;
            CHECK(INetwork_GetName(n2, &name) == S_OK && name && name[0]);
            SysFreeString(name);
            CHECK(INetwork_SetName(n2, NULL) == E_POINTER);
            NLM_NETWORK_CATEGORY cat = 9;
            CHECK(INetwork_GetCategory(n2, &cat) == S_OK && cat == NLM_NETWORK_CATEGORY_PUBLIC);
            CHECK(INetwork_SetCategory(n2, (NLM_NETWORK_CATEGORY)7) == E_INVALIDARG);
            INetwork_Release(n2);
        }
        INetworkConnection *n4 = NULL;
        CHECK(INetworkListManager_GetNetworkConnection(m, cid, &n4) == S_OK && n4);
        if (n4) INetworkConnection_Release(n4);
        INetworkConnection_Release(nc);
    }
    if (ec) {
        CHECK(IEnumNetworkConnections_Next(ec, 1, &nc, NULL) == S_FALSE);
        INetworkConnection *two[2]; ULONG got = 9;
        CHECK(IEnumNetworkConnections_Next(ec, 2, two, NULL) == E_INVALIDARG);
        CHECK(IEnumNetworkConnections_Reset(ec) == S_OK && IEnumNetworkConnections_Skip(ec, (ULONG)up + 1) == S_FALSE);
        CHECK(IEnumNetworkConnections_Next(ec, 2, two, &got) == S_FALSE && got == 0);
        IEnumNetworkConnections_Release(ec);
    }
    CHECK(conns == up);

    /* _NewEnum: an IEnumVARIANT of the networks (VT_DISPATCH), also through IDispatch (DISPID_NEWENUM), which
     * .NET's foreach uses (bug: E_NOTIMPL) */
    IEnumNetworks *enets = NULL;
    CHECK(INetworkListManager_GetNetworks(m, NLM_ENUM_NETWORK_ALL, &enets) == S_OK && enets);
    if (enets) {
        IEnumVARIANT *u = NULL, *ev = NULL;
        CHECK(IEnumNetworks_get__NewEnum(enets, &u) == S_OK && u);
        if (u) { CHECK(IEnumVARIANT_QueryInterface(u, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev); IEnumVARIANT_Release(u); }
        int n = 0; VARIANT v; ULONG got;
        while (ev && IEnumVARIANT_Next(ev, 1, &v, &got) == S_OK) {
            INetwork *in = NULL;
            CHECK(V_VT(&v) == VT_DISPATCH && IDispatch_QueryInterface(V_DISPATCH(&v), &IID_INetwork, (void **)&in) == S_OK && in);
            if (in) INetwork_Release(in);
            VariantClear(&v); n++;
        }
        CHECK(n == up);
        if (ev) IEnumVARIANT_Release(ev);
        DISPPARAMS none = { NULL, NULL, 0, 0 }; VARIANT r; VariantInit(&r); GUID null_iid; memset(&null_iid, 0, sizeof null_iid);
        CHECK(IEnumNetworks_Invoke(enets, DISPID_NEWENUM, &null_iid, 0, DISPATCH_PROPERTYGET, &none, &r, NULL, NULL) == S_OK && V_VT(&r) == VT_UNKNOWN && V_UNKNOWN(&r));
        VariantClear(&r);
        CHECK(IEnumNetworks_Invoke(enets, 1, &null_iid, 0, DISPATCH_METHOD, &none, &r, NULL, NULL) == DISP_E_MEMBERNOTFOUND);
        IEnumNetworks_Release(enets);
    }
    CHECK(INetworkListManager_GetNetworkConnections(m, &ec) == S_OK && ec);
    if (ec) {
        IEnumVARIANT *u = NULL, *ev = NULL;
        CHECK(IEnumNetworkConnections_get__NewEnum(ec, &u) == S_OK && u);
        if (u) { CHECK(IEnumVARIANT_QueryInterface(u, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev); IEnumVARIANT_Release(u); }
        ULONG got = 0; VARIANT vs[8];
        if (ev) { IEnumVARIANT_Next(ev, 8, vs, &got); for (ULONG k = 0; k < got; k++) VariantClear(&vs[k]); IEnumVARIANT_Release(ev); }
        CHECK((int)got == up);
        IEnumNetworkConnections_Release(ec);
    }

    /* connection points: the four event interfaces, others none; Advise/Unadvise misuse */
    IConnectionPointContainer *cpc = NULL;
    CHECK(INetworkListManager_QueryInterface(m, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc);
    if (cpc) {
        IConnectionPoint *cp = NULL;
        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &IID_IUnknown, &cp) == CONNECT_E_NOCONNECTION && cp == NULL);
        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &IID_INetworkCostManagerEvents, &cp) == S_OK && cp);
        if (cp) IConnectionPoint_Release(cp);
        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &IID_INetworkListManagerEvents, &cp) == S_OK && cp);
        if (cp) {
            DWORD cookie = 5;
            CHECK(IConnectionPoint_Advise(cp, NULL, &cookie) == E_POINTER);
            CHECK(IConnectionPoint_Advise(cp, (IUnknown *)&csink, &cookie) == CONNECT_E_CANNOTCONNECT && cookie == 0);
            CHECK(IConnectionPoint_Advise(cp, (IUnknown *)&sink, &cookie) == S_OK && cookie);
            IEnumConnections *ecn = NULL;
            CHECK(IConnectionPoint_EnumConnections(cp, &ecn) == S_OK && ecn);
            if (ecn) {
                CONNECTDATA cd[2]; ULONG got = 0;
                CHECK(IEnumConnections_Next(ecn, 2, cd, &got) == S_FALSE && got == 1 && cd[0].dwCookie == cookie && cd[0].pUnk == (IUnknown *)&sink);
                if (got) IUnknown_Release(cd[0].pUnk);
                IEnumConnections_Release(ecn);
            }
            CHECK(IConnectionPoint_Unadvise(cp, cookie + 100) == CONNECT_E_NOCONNECTION);
            CHECK(IConnectionPoint_Unadvise(cp, cookie) == S_OK);
            CHECK(IConnectionPoint_Unadvise(cp, cookie) == CONNECT_E_NOCONNECTION);
            IID iid; CHECK(IConnectionPoint_GetConnectionInterface(cp, &iid) == S_OK && IsEqualIID(&iid, &IID_INetworkListManagerEvents));
            IConnectionPointContainer *back = NULL;
            CHECK(IConnectionPoint_GetConnectionPointContainer(cp, &back) == S_OK && back);
            if (back) IConnectionPointContainer_Release(back);
            IConnectionPoint_Release(cp);
        }
        IEnumConnectionPoints *ecp = NULL;
        CHECK(IConnectionPointContainer_EnumConnectionPoints(cpc, &ecp) == S_OK && ecp);
        if (ecp) {
            IConnectionPoint *pts[8]; ULONG got = 0; int list = 0;
            CHECK(IEnumConnectionPoints_Next(ecp, 8, pts, &got) == S_FALSE && got == 4);
            for (ULONG k = 0; k < got; k++) {
                IID iid; if (IConnectionPoint_GetConnectionInterface(pts[k], &iid) == S_OK && IsEqualIID(&iid, &IID_INetworkListManagerEvents)) list++;
                IConnectionPoint_Release(pts[k]);
            }
            CHECK(list == 1);
            IEnumConnectionPoints_Release(ecp);
        }
        /* COM identity: the container's IUnknown is the manager's */
        IUnknown *u1 = NULL, *u2 = NULL;
        IConnectionPointContainer_QueryInterface(cpc, &IID_IUnknown, (void **)&u1);
        INetworkListManager_QueryInterface(m, &IID_IUnknown, (void **)&u2);
        CHECK(u1 && u1 == u2);
        if (u1) IUnknown_Release(u1);
        if (u2) IUnknown_Release(u2);
        IConnectionPointContainer_Release(cpc);
    }
    INetworkCostManager *cost = NULL;
    CHECK(INetworkListManager_QueryInterface(m, &IID_INetworkCostManager, (void **)&cost) == S_OK && cost);
    if (cost) {
        DWORD cv = 0;
        CHECK(INetworkCostManager_GetCost(cost, &cv, NULL) == S_OK && cv == NLM_CONNECTION_COST_UNRESTRICTED);
        CHECK(INetworkCostManager_GetCost(cost, NULL, NULL) == E_POINTER);
        NLM_DATAPLAN_STATUS st; memset(&st, 0, sizeof st);
        CHECK(INetworkCostManager_GetDataPlanStatus(cost, &st, NULL) == S_OK && st.DataLimitInMegabytes == NLM_UNKNOWN_DATAPLAN_STATUS && st.Reserved == 0);
        INetworkCostManager_Release(cost);
    }
    /* SIO_ADDRESS_LIST_QUERY: the IPv4 addresses of the up adapters, laid out as SOCKET_ADDRESS_LIST (bug: the array
     * started at offset 8 also for 32-bit programs, which read garbage pointers) */
    int v4 = 0;
    for (IP_ADAPTER_ADDRESSES *a = aa; a; a = a->Next)
        if (a->IfType != IF_TYPE_SOFTWARE_LOOPBACK && a->OperStatus == IfOperStatusUp)
            for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u; u = u->Next) if (u->Address.lpSockaddr->sa_family == AF_INET) v4++;
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    char buf[4096]; DWORD ret = 0, need = (DWORD)(offsetof(SOCKET_ADDRESS_LIST, Address) + v4 * (sizeof(SOCKET_ADDRESS) + sizeof(struct sockaddr_in)));
    CHECK(WSAIoctl(s, SIO_ADDRESS_LIST_QUERY, NULL, 0, buf, sizeof buf, &ret, NULL, NULL) == 0 && ret == need);
    SOCKET_ADDRESS_LIST *l = (SOCKET_ADDRESS_LIST *)buf;
    CHECK(l->iAddressCount == v4);
    for (int k = 0; k < l->iAddressCount && k < v4; k++) {
        char *p = (char *)l->Address[k].lpSockaddr;
        CHECK(p >= buf && p + sizeof(struct sockaddr_in) <= buf + ret && l->Address[k].iSockaddrLength == sizeof(struct sockaddr_in) && ((struct sockaddr *)p)->sa_family == AF_INET);
    }
    /* Win11 26100 (x64 and WOW64 x86, Wave 933 7de0651d): 0 < outl < 8 is WSAEINVAL and 0 even where the header is 4 bytes;
     * 8 bytes without room for the addresses: WSAEFAULT and the size */
    ret = 0xdeadbeef;
    CHECK(WSAIoctl(s, SIO_ADDRESS_LIST_QUERY, NULL, 0, buf, 2, &ret, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL && ret == 0);
    ret = 0;
    CHECK(WSAIoctl(s, SIO_ADDRESS_LIST_QUERY, NULL, 0, buf, v4 ? 8 : 0, &ret, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && ret == need);
    closesocket(s);
    test_wlanapi(aa);
    test_winrt_networking(up, gw, aa);
    free(aa);
    INetworkListManager_Release(m);
}

/* ------------------------------------------------------------------ wlanapi.dll & WinRT networking tests */

#ifndef E_ILLEGAL_METHOD_CALL
#define E_ILLEGAL_METHOD_CALL ((HRESULT)0x8000000EL)
#endif

static void WINAPI dummy_wlan_cb(PWLAN_NOTIFICATION_DATA data, PVOID ctx)
{
    (void)data;
    if (ctx) InterlockedIncrement((volatile LONG *)ctx);
}

struct scan_cb_ctx {
    HANDLE ev;
    volatile DWORD tid;
    volatile DWORD code;
};
static void WINAPI scan_wlan_cb(PWLAN_NOTIFICATION_DATA data, PVOID ctx)
{
    struct scan_cb_ctx *sc = (struct scan_cb_ctx *)ctx;
    if (sc && data && data->NotificationSource == WLAN_NOTIFICATION_SOURCE_ACM &&
        data->NotificationCode == wlan_notification_acm_scan_complete) {
        sc->tid = GetCurrentThreadId();
        sc->code = data->NotificationCode;
        SetEvent(sc->ev);
    }
}

static void test_wlanapi(IP_ADAPTER_ADDRESSES *aa)
{
    HMODULE h = LoadLibraryA("wlanapi.dll");
    CHECK(h != NULL);
    if (!h) return;

    DWORD (WINAPI *pOpen)(DWORD, PVOID, PDWORD, PHANDLE) = (void *)GetProcAddress(h, "WlanOpenHandle");
    DWORD (WINAPI *pClose)(HANDLE, PVOID) = (void *)GetProcAddress(h, "WlanCloseHandle");
    PVOID (WINAPI *pAlloc)(DWORD) = (void *)GetProcAddress(h, "WlanAllocateMemory");
    VOID  (WINAPI *pFree)(PVOID) = (void *)GetProcAddress(h, "WlanFreeMemory");
    DWORD (WINAPI *pEnum)(HANDLE, PVOID, PWLAN_INTERFACE_INFO_LIST *) = (void *)GetProcAddress(h, "WlanEnumInterfaces");
    DWORD (WINAPI *pRegNotif)(HANDLE, DWORD, BOOL, WLAN_NOTIFICATION_CALLBACK, PVOID, PVOID, PDWORD) =
        (void *)GetProcAddress(h, "WlanRegisterNotification");
    DWORD (WINAPI *pReason)(DWORD, DWORD, PWCHAR, PVOID) = (void *)GetProcAddress(h, "WlanReasonCodeToString");
    DWORD (WINAPI *pQueryIf)(HANDLE, const GUID *, WLAN_INTF_OPCODE, PVOID, PDWORD, PVOID *, PWLAN_OPCODE_VALUE_TYPE) =
        (void *)GetProcAddress(h, "WlanQueryInterface");
    DWORD (WINAPI *pQueryAC)(HANDLE, WLAN_AUTOCONF_OPCODE, PVOID, PDWORD, PVOID *, PWLAN_OPCODE_VALUE_TYPE) =
        (void *)GetProcAddress(h, "WlanQueryAutoConfigParameter");
    DWORD (WINAPI *pSetAC)(HANDLE, WLAN_AUTOCONF_OPCODE, DWORD, const PVOID, PVOID) =
        (void *)GetProcAddress(h, "WlanSetAutoConfigParameter");
    DWORD (WINAPI *pGetFilter)(HANDLE, WLAN_FILTER_LIST_TYPE, PVOID, PDOT11_NETWORK_LIST *) =
        (void *)GetProcAddress(h, "WlanGetFilterList");
    DWORD (WINAPI *pSetFilter)(HANDLE, WLAN_FILTER_LIST_TYPE, const PDOT11_NETWORK_LIST, PVOID) =
        (void *)GetProcAddress(h, "WlanSetFilterList");
    DWORD (WINAPI *pGetSec)(HANDLE, WLAN_SECURABLE_OBJECT, PWLAN_OPCODE_VALUE_TYPE, LPWSTR *, PDWORD) =
        (void *)GetProcAddress(h, "WlanGetSecuritySettings");
    DWORD (WINAPI *pSetSec)(HANDLE, WLAN_SECURABLE_OBJECT, LPCWSTR) =
        (void *)GetProcAddress(h, "WlanSetSecuritySettings");
    DWORD (WINAPI *pHostedStat)(HANDLE, void **, PVOID) = (void *)GetProcAddress(h, "WlanHostedNetworkQueryStatus");
    DWORD (WINAPI *pHostedProp)(HANDLE, DWORD, PDWORD, PVOID *, PWLAN_OPCODE_VALUE_TYPE, PVOID) =
        (void *)GetProcAddress(h, "WlanHostedNetworkQueryProperty");
    DWORD (WINAPI *pCap)(HANDLE, const GUID *, PVOID, PWLAN_INTERFACE_CAPABILITY *) =
        (void *)GetProcAddress(h, "WlanGetInterfaceCapability");
    DWORD (WINAPI *pAvail)(HANDLE, const GUID *, DWORD, PVOID, PWLAN_AVAILABLE_NETWORK_LIST *) =
        (void *)GetProcAddress(h, "WlanGetAvailableNetworkList");
    DWORD (WINAPI *pProfList)(HANDLE, const GUID *, PVOID, PWLAN_PROFILE_INFO_LIST *) =
        (void *)GetProcAddress(h, "WlanGetProfileList");
    DWORD (WINAPI *pSetProf)(HANDLE, const GUID *, DWORD, LPCWSTR, LPCWSTR, BOOL, PVOID, DWORD *) =
        (void *)GetProcAddress(h, "WlanSetProfile");
    DWORD (WINAPI *pDelProf)(HANDLE, const GUID *, LPCWSTR, PVOID) =
        (void *)GetProcAddress(h, "WlanDeleteProfile");
    DWORD (WINAPI *pRenProf)(HANDLE, const GUID *, LPCWSTR, LPCWSTR, PVOID) =
        (void *)GetProcAddress(h, "WlanRenameProfile");
    DWORD (WINAPI *pSetProfList)(HANDLE, const GUID *, DWORD, LPCWSTR *, PVOID) =
        (void *)GetProcAddress(h, "WlanSetProfileList");
    DWORD (WINAPI *pSetCust)(HANDLE, const GUID *, LPCWSTR, DWORD, const PBYTE, PVOID) =
        (void *)GetProcAddress(h, "WlanSetProfileCustomUserData");
    DWORD (WINAPI *pSetEap)(HANDLE, const GUID *, LPCWSTR, EAP_METHOD_TYPE, DWORD, DWORD, const LPBYTE, PVOID) =
        (void *)GetProcAddress(h, "WlanSetProfileEapUserData");

    CHECK(pOpen && pClose && pAlloc && pFree && pEnum && pRegNotif && pReason && pQueryIf &&
          pQueryAC && pSetAC && pGetFilter && pSetFilter && pGetSec && pSetSec && pHostedStat && pHostedProp &&
          pCap && pAvail && pProfList && pSetProf && pDelProf && pRenProf && pSetProfList && pSetCust && pSetEap);
    if (!pOpen || !pClose || !pAlloc || !pFree || !pEnum || !pRegNotif || !pReason || !pQueryIf) {
        FreeLibrary(h);
        return;
    }

    /* WlanAllocateMemory / WlanFreeMemory */
    SetLastError(0xdeadbeef);
    CHECK(pAlloc(0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    void *mem = pAlloc(256);
    CHECK(mem != NULL);
    if (mem) {
        CHECK(((unsigned char *)mem)[0] == 0 && ((unsigned char *)mem)[255] == 0);
        memset(mem, 0x5a, 256);
        pFree(mem);
    }
    pFree(NULL);

    /* WlanOpenHandle / WlanCloseHandle validation */
    HANDLE bad_h = (HANDLE)(uintptr_t)0xdeadcafe, cli = bad_h, cli2 = bad_h;
    DWORD neg = 0xdeadbeef, resv = 1;
    CHECK(pOpen(0, NULL, &neg, &cli) == ERROR_NOT_SUPPORTED && neg == 0xdeadbeef && cli == bad_h);
    CHECK(pOpen(10, NULL, &neg, &cli) == ERROR_NOT_SUPPORTED && neg == 0xdeadbeef && cli == bad_h);
    CHECK(pOpen(1, &resv, &neg, &cli) == ERROR_INVALID_PARAMETER && neg == 0xdeadbeef && cli == bad_h);
    CHECK(pOpen(1, NULL, NULL, &cli) == ERROR_INVALID_PARAMETER && cli == bad_h);
    CHECK(pOpen(1, NULL, &neg, NULL) == ERROR_INVALID_PARAMETER && neg == 0xdeadbeef);

    CHECK(pOpen(1, NULL, &neg, &cli) == ERROR_SUCCESS && neg == 1 && cli != NULL && cli != bad_h);
    CHECK(pOpen(2, NULL, &neg, &cli2) == ERROR_SUCCESS && neg == 2 && cli2 != NULL && cli2 != cli);
    CHECK(pClose(NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pClose(cli, &resv) == ERROR_INVALID_PARAMETER);
    CHECK(pClose(bad_h, NULL) == ERROR_INVALID_HANDLE);
    CHECK(pClose(cli, NULL) == ERROR_SUCCESS);
    CHECK(pClose(cli, NULL) == ERROR_INVALID_HANDLE); /* double close */

    /* WlanEnumInterfaces */
    PWLAN_INTERFACE_INFO_LIST bad_list = (PWLAN_INTERFACE_INFO_LIST)(uintptr_t)0xdeadcafe, list = bad_list;
    CHECK(pEnum(NULL, NULL, &list) == ERROR_INVALID_PARAMETER && list == bad_list);
    CHECK(pEnum(cli2, &resv, &list) == ERROR_INVALID_PARAMETER && list == bad_list);
    CHECK(pEnum(cli2, NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pEnum(bad_h, NULL, &list) == ERROR_INVALID_HANDLE && list == bad_list);
    list = NULL;
    CHECK(pEnum(cli2, NULL, &list) == ERROR_SUCCESS && list != NULL && list->dwIndex == 0);
    if (list) {
        for (DWORD i = 0; i < list->dwNumberOfItems; i++) {
            const GUID *g = &list->InterfaceInfo[i].InterfaceGuid;
            DWORD dsz = 0; void *pdata = NULL; WLAN_OPCODE_VALUE_TYPE vtype = wlan_opcode_value_type_invalid;
            CHECK(pQueryIf(cli2, g, wlan_intf_opcode_interface_state, NULL, &dsz, &pdata, &vtype) == ERROR_SUCCESS &&
                  dsz == sizeof(DWORD) && pdata != NULL);
            if (pdata) pFree(pdata);
            if (pCap) {
                PWLAN_INTERFACE_CAPABILITY cap = NULL;
                CHECK(pCap(cli2, g, NULL, &cap) == ERROR_SUCCESS && cap != NULL && cap->dwNumberOfSupportedPhys >= 1);
                if (cap) pFree(cap);
            }
            if (pAvail) {
                PWLAN_AVAILABLE_NETWORK_LIST al = NULL;
                CHECK(pAvail(cli2, g, 0, NULL, &al) == ERROR_SUCCESS && al != NULL);
                if (al) pFree(al);
            }
            if (pProfList) {
                PWLAN_PROFILE_INFO_LIST pl = NULL;
                CHECK(pProfList(cli2, g, NULL, &pl) == ERROR_SUCCESS && pl != NULL);
                if (pl) pFree(pl);
            }
            (void)aa;
        }
        pFree(list);
    }

    /* WlanQueryInterface on unknown GUID & bad args */
    GUID bogus = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };
    DWORD qsz = 0xdeadbeef; void *qdata = (void *)(uintptr_t)0xdeadcafe;
    CHECK(pQueryIf(NULL, &bogus, wlan_intf_opcode_interface_state, NULL, &qsz, &qdata, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pQueryIf(cli2, NULL, wlan_intf_opcode_interface_state, NULL, &qsz, &qdata, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pQueryIf(cli2, &bogus, wlan_intf_opcode_interface_state, &resv, &qsz, &qdata, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pQueryIf(cli2, &bogus, wlan_intf_opcode_interface_state, NULL, NULL, &qdata, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pQueryIf(cli2, &bogus, wlan_intf_opcode_interface_state, NULL, &qsz, NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pQueryIf(bad_h, &bogus, wlan_intf_opcode_interface_state, NULL, &qsz, &qdata, NULL) == ERROR_INVALID_HANDLE);
    CHECK(pQueryIf(cli2, &bogus, wlan_intf_opcode_interface_state, NULL, &qsz, &qdata, NULL) == ERROR_NOT_FOUND);
    CHECK(qsz == 0xdeadbeef && qdata == (void *)(uintptr_t)0xdeadcafe);

    /* WlanRegisterNotification register + callback/context replacement + unregister */
    volatile LONG cb_hits = 0, cb_hits2 = 0;
    DWORD prev = 0xdeadbeef;
    CHECK(pRegNotif(NULL, WLAN_NOTIFICATION_SOURCE_ALL, FALSE, dummy_wlan_cb, (void *)&cb_hits, NULL, &prev) == ERROR_INVALID_PARAMETER);
    CHECK(pRegNotif(cli2, WLAN_NOTIFICATION_SOURCE_ACM, FALSE, NULL, NULL, NULL, &prev) == ERROR_INVALID_PARAMETER);
    CHECK(pRegNotif(cli2, WLAN_NOTIFICATION_SOURCE_ACM, FALSE, dummy_wlan_cb, NULL, &resv, &prev) == ERROR_INVALID_PARAMETER);
    CHECK(pRegNotif(bad_h, WLAN_NOTIFICATION_SOURCE_ACM, FALSE, dummy_wlan_cb, NULL, NULL, &prev) == ERROR_INVALID_HANDLE);
    CHECK(pRegNotif(cli2, WLAN_NOTIFICATION_SOURCE_ALL, TRUE, dummy_wlan_cb, (void *)&cb_hits, NULL, &prev) == ERROR_SUCCESS && prev == 0);
    CHECK(pRegNotif(cli2, WLAN_NOTIFICATION_SOURCE_ACM, FALSE, dummy_wlan_cb, (void *)&cb_hits2, NULL, &prev) == ERROR_SUCCESS && prev == WLAN_NOTIFICATION_SOURCE_ALL);
    CHECK(pRegNotif(cli2, WLAN_NOTIFICATION_SOURCE_NONE, FALSE, NULL, NULL, NULL, &prev) == ERROR_SUCCESS && prev == WLAN_NOTIFICATION_SOURCE_ACM);

    /* WlanReasonCodeToString */
    WCHAR rbuf[128];
    CHECK(pReason(WLAN_REASON_CODE_SUCCESS, 128, rbuf, &resv) == ERROR_INVALID_PARAMETER);
    CHECK(pReason(WLAN_REASON_CODE_SUCCESS, 128, NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pReason(WLAN_REASON_CODE_SUCCESS, 0, rbuf, NULL) == ERROR_INVALID_PARAMETER);
    memset(rbuf, 0xcc, sizeof rbuf);
    CHECK(pReason(WLAN_REASON_CODE_SUCCESS, 128, rbuf, NULL) == ERROR_SUCCESS && wcslen(rbuf) > 0);
    CHECK(pReason(WLAN_REASON_CODE_NOT_VISIBLE, 128, rbuf, NULL) == ERROR_SUCCESS && wcslen(rbuf) > 0);
    CHECK(pReason(WLAN_REASON_CODE_INVALID_PROFILE_SCHEMA, 128, rbuf, NULL) == ERROR_SUCCESS && wcslen(rbuf) > 0);
    CHECK(pReason(0x12345678, 128, rbuf, NULL) == ERROR_SUCCESS && wcsstr(rbuf, L"12345678") != NULL);
    CHECK(pReason(WLAN_REASON_CODE_NOT_VISIBLE, 8, rbuf, NULL) == ERROR_SUCCESS && wcslen(rbuf) == 7);

    /* WlanQueryAutoConfigParameter / WlanSetAutoConfigParameter */
    if (pQueryAC && pSetAC) {
        DWORD acsz = 0; DWORD *acval = NULL; WLAN_OPCODE_VALUE_TYPE vt = wlan_opcode_value_type_invalid;
        CHECK(pQueryAC(cli2, wlan_autoconf_opcode_block_period, NULL, &acsz, (void **)&acval, &vt) == ERROR_SUCCESS &&
              acsz == sizeof(DWORD) && acval && *acval == 60);
        if (acval) pFree(acval);
        DWORD new_bp = 120;
        CHECK(pSetAC(cli2, wlan_autoconf_opcode_block_period, sizeof new_bp, &new_bp, NULL) == ERROR_SUCCESS);
        acval = NULL;
        CHECK(pQueryAC(cli2, wlan_autoconf_opcode_block_period, NULL, &acsz, (void **)&acval, NULL) == ERROR_SUCCESS &&
              acval && *acval == 120);
        if (acval) pFree(acval);
        new_bp = 60;
        CHECK(pSetAC(cli2, wlan_autoconf_opcode_block_period, sizeof new_bp, &new_bp, NULL) == ERROR_SUCCESS);
    }

    /* WlanGetFilterList / WlanSetFilterList */
    if (pGetFilter && pSetFilter) {
        PDOT11_NETWORK_LIST fl = (PDOT11_NETWORK_LIST)(uintptr_t)0x1;
        CHECK(pGetFilter(cli2, wlan_filter_list_type_user_deny, NULL, &fl) == ERROR_SUCCESS && fl == NULL);
        DOT11_NETWORK_LIST one; memset(&one, 0, sizeof one);
        one.dwNumberOfItems = 1;
        one.Network[0].dot11Ssid.uSSIDLength = 4;
        memcpy(one.Network[0].dot11Ssid.ucSSID, "Test", 4);
        one.Network[0].dot11BssType = dot11_BSS_type_infrastructure;
        CHECK(pSetFilter(cli2, wlan_filter_list_type_user_deny, &one, NULL) == ERROR_SUCCESS);
        CHECK(pGetFilter(cli2, wlan_filter_list_type_user_deny, NULL, &fl) == ERROR_SUCCESS && fl != NULL &&
              fl->dwNumberOfItems == 1 && fl->Network[0].dot11Ssid.uSSIDLength == 4 &&
              !memcmp(fl->Network[0].dot11Ssid.ucSSID, "Test", 4));
        if (fl) pFree(fl);
        CHECK(pSetFilter(cli2, wlan_filter_list_type_user_deny, NULL, NULL) == ERROR_SUCCESS);
        CHECK(pGetFilter(cli2, wlan_filter_list_type_user_deny, NULL, &fl) == ERROR_SUCCESS && fl == NULL);
    }

    /* WlanGetSecuritySettings / WlanSetSecuritySettings & WlanHostedNetwork* */
    if (pGetSec) {
        LPWSTR sddl = NULL; DWORD access = 0; WLAN_OPCODE_VALUE_TYPE vt = wlan_opcode_value_type_invalid;
        CHECK(pGetSec(cli2, wlan_secure_ac_enabled, &vt, &sddl, &access) == ERROR_SUCCESS &&
              vt == wlan_opcode_value_type_query_only && sddl && sddl[0] && access != 0);
        if (sddl) pFree(sddl);
        if (pSetSec) {
            static const WCHAR custom_sddl[] = L"D:(A;;GA;;;SY)(A;;GRGX;;;BA)";
            CHECK(pSetSec(cli2, wlan_secure_ac_enabled, custom_sddl) == ERROR_SUCCESS);
            sddl = NULL; vt = wlan_opcode_value_type_invalid; access = 0;
            CHECK(pGetSec(cli2, wlan_secure_ac_enabled, &vt, &sddl, &access) == ERROR_SUCCESS &&
                  vt == wlan_opcode_value_type_set_by_user && sddl && !wcscmp(sddl, custom_sddl));
            if (sddl) pFree(sddl);
        }
    }
    if (pHostedStat && pHostedProp) {
        DWORD *hst = NULL;
        CHECK(pHostedStat(cli2, (void **)&hst, NULL) == ERROR_SUCCESS && hst != NULL && hst[0] == 0 /* unavailable */);
        if (hst) pFree(hst);
        DWORD hsz = 0; BOOL *hen = NULL;
        CHECK(pHostedProp(cli2, 3 /* enable */, &hsz, (void **)&hen, NULL, NULL) == ERROR_SUCCESS &&
              hsz == sizeof(BOOL) && hen && *hen == FALSE);
        if (hen) pFree(hen);
    }

    /* WlanExtractPsdIEDataList / WlanSetPsdIEDataList / WlanHostedNetworkQuerySecondaryKey */
    DWORD (WINAPI *pExtractPsd)(HANDLE, DWORD, const PBYTE, LPCWSTR, PVOID, PWLAN_RAW_DATA_LIST *) =
        (void *)GetProcAddress(h, "WlanExtractPsdIEDataList");
    DWORD (WINAPI *pSetPsd)(HANDLE, LPCWSTR, const PWLAN_RAW_DATA_LIST, PVOID) =
        (void *)GetProcAddress(h, "WlanSetPsdIEDataList");
    DWORD (WINAPI *pHostedSecKey)(HANDLE, PDWORD, BYTE **, PBOOL, PBOOL, PDWORD, PVOID) =
        (void *)GetProcAddress(h, "WlanHostedNetworkQuerySecondaryKey");
    DWORD (WINAPI *pScan)(HANDLE, const GUID *, const PDOT11_SSID, const PWLAN_RAW_DATA, PVOID) =
        (void *)GetProcAddress(h, "WlanScan");
    DWORD (WINAPI *pBss)(HANDLE, const GUID *, const PDOT11_SSID, DOT11_BSS_TYPE, BOOL, PVOID, PWLAN_BSS_LIST *) =
        (void *)GetProcAddress(h, "WlanGetNetworkBssList");
    DWORD (WINAPI *pAvail2)(HANDLE, const GUID *, DWORD, PVOID, PWLAN_AVAILABLE_NETWORK_LIST_V2 *) =
        (void *)GetProcAddress(h, "WlanGetAvailableNetworkList2");
    DWORD (WINAPI *pSetIf)(HANDLE, const GUID *, WLAN_INTF_OPCODE, DWORD, const PVOID, PVOID) =
        (void *)GetProcAddress(h, "WlanSetInterface");
    DWORD (WINAPI *pConn)(HANDLE, const GUID *, const PWLAN_CONNECTION_PARAMETERS, PVOID) =
        (void *)GetProcAddress(h, "WlanConnect");
    DWORD (WINAPI *pDisc)(HANDLE, const GUID *, PVOID) = (void *)GetProcAddress(h, "WlanDisconnect");
    DWORD (WINAPI *pIhv)(HANDLE, const GUID *, WLAN_IHV_CONTROL_TYPE, DWORD, PVOID, DWORD, PVOID, PDWORD) =
        (void *)GetProcAddress(h, "WlanIhvControl");
    CHECK(pExtractPsd && pSetPsd && pHostedSecKey && pScan && pBss && pAvail2 && pSetIf && pConn && pDisc && pIhv);
    if (pExtractPsd && pSetPsd) {
        /* Two PSD IEs: verify dwDataOffset is relative to &DataList[i] (not start of WLAN_RAW_DATA_LIST) */
        BYTE ie_psd[] = {
            0xDD, 0x07, 0x00, 0x50, 0xF2, 0x06, 'A', 'B', 'C',
            0xDD, 0x08, 0x00, 0x50, 0xF2, 0x06, 'D', 'E', 'F', 'G'
        };
        PWLAN_RAW_DATA_LIST psd = NULL;
        CHECK(pExtractPsd(cli2, sizeof ie_psd, ie_psd, L"fmt", NULL, &psd) == ERROR_SUCCESS && psd != NULL &&
              psd->dwNumberOfItems == 2 &&
              psd->DataList[0].dwDataSize == 3 &&
              psd->DataList[1].dwDataSize == 4 &&
              !memcmp((BYTE *)&psd->DataList[0] + psd->DataList[0].dwDataOffset, "ABC", 3) &&
              !memcmp((BYTE *)&psd->DataList[1] + psd->DataList[1].dwDataOffset, "DEFG", 4));
        if (psd) pFree(psd);
        BYTE ie_none[] = { 0x00, 0x03, 'f', 'o', 'o' };
        CHECK(pExtractPsd(cli2, sizeof ie_none, ie_none, L"fmt", NULL, &psd) == ERROR_NOT_FOUND);
        CHECK(pSetPsd(cli2, L"fmt", NULL, NULL) == ERROR_SUCCESS);
        CHECK(pSetPsd(cli2, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER);
    }
    if (pHostedSecKey) {
        DWORD klen = 99, freason = 0; BYTE *kdata = (BYTE *)(uintptr_t)1; BOOL pp = TRUE, pers = TRUE;
        CHECK(pHostedSecKey(cli2, &klen, &kdata, &pp, &pers, &freason, NULL) == ERROR_INVALID_STATE &&
              klen == 0 && kdata == NULL && freason == 12 /* interface_unavailable */);
    }
    if (pScan && pBss && pAvail2 && pSetIf && pConn && pDisc && pIhv) {
        /* Invalid SSID length (> 32) and invalid BSS type rejected before interface lookup */
        DOT11_SSID bad_ssid; memset(&bad_ssid, 0, sizeof bad_ssid);
        bad_ssid.uSSIDLength = 33;
        CHECK(pScan(cli2, &bogus, &bad_ssid, NULL, NULL) == ERROR_INVALID_PARAMETER);
        PWLAN_BSS_LIST bl = NULL;
        CHECK(pBss(cli2, &bogus, &bad_ssid, dot11_BSS_type_infrastructure, FALSE, NULL, &bl) == ERROR_INVALID_PARAMETER);
        DOT11_SSID ok_ssid; memset(&ok_ssid, 0, sizeof ok_ssid);
        ok_ssid.uSSIDLength = 4; memcpy(ok_ssid.ucSSID, "Test", 4);
        CHECK(pBss(cli2, &bogus, &ok_ssid, (DOT11_BSS_TYPE)99, FALSE, NULL, &bl) == ERROR_INVALID_PARAMETER);

        /* Oversized user/EAP blobs rejected cleanly without bad_alloc abort */
        BYTE dummy_b = 1;
        if (pSetCust) CHECK(pSetCust(cli2, &bogus, L"prof", 0x10000000u, &dummy_b, NULL) == ERROR_INVALID_PARAMETER);
        if (pSetEap) {
            EAP_METHOD_TYPE em; memset(&em, 0, sizeof em);
            CHECK(pSetEap(cli2, &bogus, L"prof", em, 0, 0x10000000u, &dummy_b, NULL) == ERROR_INVALID_PARAMETER);
        }

        /* Multi-byte opcode (WLAN_PHY_RADIO_STATE, 12 bytes) must not fail early with ERROR_INVALID_PARAMETER */
        BYTE rs_buf[12] = {0};
        CHECK(pSetIf(cli2, &bogus, wlan_intf_opcode_radio_state, sizeof rs_buf, rs_buf, NULL) == ERROR_NOT_FOUND);

        /* WlanSetProfileList with a NULL element must fail with ERROR_INVALID_PARAMETER before mutating state */
        if (pSetProfList) {
            LPCWSTR bad_list[2] = { L"Existing", NULL };
            CHECK(pSetProfList(cli2, &bogus, 2, bad_list, NULL) == ERROR_INVALID_PARAMETER);
        }

        CHECK(pScan(cli2, &bogus, NULL, NULL, NULL) == ERROR_NOT_FOUND);
        CHECK(pBss(cli2, &bogus, NULL, dot11_BSS_type_any, FALSE, NULL, &bl) == ERROR_NOT_FOUND);
        PWLAN_AVAILABLE_NETWORK_LIST_V2 al2 = NULL;
        CHECK(pAvail2(cli2, &bogus, 0, NULL, &al2) == ERROR_NOT_FOUND);
        DWORD one_val = 1;
        CHECK(pSetIf(cli2, &bogus, wlan_intf_opcode_autoconf_enabled, sizeof one_val, &one_val, NULL) == ERROR_NOT_FOUND);
        WLAN_CONNECTION_PARAMETERS cp; memset(&cp, 0, sizeof cp);
        CHECK(pConn(cli2, &bogus, &cp, NULL) == ERROR_NOT_FOUND);
        CHECK(pDisc(cli2, &bogus, NULL) == ERROR_NOT_FOUND);
        DWORD br = 99;
        CHECK(pIhv(cli2, &bogus, wlan_ihv_control_type_service, 0, NULL, 0, NULL, &br) == ERROR_NOT_FOUND && br == 0);
    }

    /* If a live wireless interface exists, verify profile dedup, rename order, and async WlanScan notification */
    list = NULL;
    if (pEnum(cli2, NULL, &list) == ERROR_SUCCESS && list) {
        if (list->dwNumberOfItems > 0 && pSetProf && pDelProf && pRenProf && pSetProfList && pScan) {
            const GUID *g = &list->InterfaceInfo[0].InterfaceGuid;
            BYTE rs_buf2[12] = {0};
            CHECK(pSetIf(cli2, g, wlan_intf_opcode_radio_state, sizeof rs_buf2, rs_buf2, NULL) == ERROR_NOT_SUPPORTED);
            DWORD rcode = 0;
            static const WCHAR xml_a[] = L"<WLANProfile><name>TtTestA</name></WLANProfile>";
            static const WCHAR xml_b[] = L"<WLANProfile><name>TtTestB</name></WLANProfile>";
            CHECK(pSetProf(cli2, g, 0, xml_a, NULL, TRUE, NULL, &rcode) == ERROR_SUCCESS);
            CHECK(pSetProf(cli2, g, 0, xml_b, NULL, TRUE, NULL, &rcode) == ERROR_SUCCESS);
            /* Duplicate names in WlanSetProfileList must not duplicate stored profiles */
            LPCWSTR dup_order[3] = { L"TtTestB", L"TtTestB", L"TtTestA" };
            CHECK(pSetProfList(cli2, g, 3, dup_order, NULL) == ERROR_SUCCESS);
            PWLAN_PROFILE_INFO_LIST pl = NULL;
            if (pProfList(cli2, g, NULL, &pl) == ERROR_SUCCESS && pl) {
                int cnt_b = 0;
                for (DWORD k = 0; k < pl->dwNumberOfItems; k++)
                    if (!wcscmp(pl->ProfileInfo[k].strProfileName, L"TtTestB")) cnt_b++;
                CHECK(cnt_b == 1);
                pFree(pl);
            }
            /* NULL element in WlanSetProfileList must fail without emptying earlier existing profiles */
            LPCWSTR bad_order[2] = { L"TtTestB", NULL };
            CHECK(pSetProfList(cli2, g, 2, bad_order, NULL) == ERROR_INVALID_PARAMETER);
            pl = NULL;
            if (pProfList(cli2, g, NULL, &pl) == ERROR_SUCCESS && pl) {
                int cnt_a = 0, cnt_b = 0;
                for (DWORD k = 0; k < pl->dwNumberOfItems; k++) {
                    if (!wcscmp(pl->ProfileInfo[k].strProfileName, L"TtTestA")) cnt_a++;
                    if (!wcscmp(pl->ProfileInfo[k].strProfileName, L"TtTestB")) cnt_b++;
                }
                CHECK(cnt_a == 1 && cnt_b == 1);
                pFree(pl);
            }
            /* WlanRenameProfile: missing source -> ERROR_NOT_FOUND; self-rename -> ERROR_SUCCESS; collision -> ERROR_ALREADY_EXISTS */
            CHECK(pRenProf(cli2, g, L"TtNoSuchProf", L"TtTestB", NULL) == ERROR_NOT_FOUND);
            CHECK(pRenProf(cli2, g, L"TtTestA", L"TtTestA", NULL) == ERROR_SUCCESS);
            CHECK(pRenProf(cli2, g, L"TtTestA", L"TtTestB", NULL) == ERROR_ALREADY_EXISTS);
            CHECK(pDelProf(cli2, g, L"TtTestA", NULL) == ERROR_SUCCESS);
            CHECK(pDelProf(cli2, g, L"TtTestB", NULL) == ERROR_SUCCESS);

            /* WlanScan must fire WLAN_NOTIF_ACM_SCAN_COMPLETE asynchronously on a worker thread */
            struct scan_cb_ctx sc = { CreateEventA(NULL, TRUE, FALSE, NULL), 0, 0 };
            if (sc.ev) {
                CHECK(pRegNotif(cli2, WLAN_NOTIFICATION_SOURCE_ACM, FALSE, scan_wlan_cb, &sc, NULL, NULL) == ERROR_SUCCESS);
                CHECK(pScan(cli2, g, NULL, NULL, NULL) == ERROR_SUCCESS);
                CHECK(WaitForSingleObject(sc.ev, 5000) == WAIT_OBJECT_0);
                CHECK(sc.tid != 0 && sc.tid != GetCurrentThreadId());
                CHECK(pRegNotif(cli2, WLAN_NOTIFICATION_SOURCE_NONE, FALSE, NULL, NULL, NULL, NULL) == ERROR_SUCCESS);
                CloseHandle(sc.ev);
            }
        }
        pFree(list);
    }

    CHECK(pClose(cli2, NULL) == ERROR_SUCCESS);
    FreeLibrary(h);
}

/* NetworkStatusChangedEventHandler test sink */
static volatile LONG netstat_hits;
static HRESULT WINAPI netstat_qi(INetworkStatusChangedEventHandler *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_INetworkStatusChangedEventHandler)) { *out = This; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI netstat_addref(INetworkStatusChangedEventHandler *This) { (void)This; return 2; }
static ULONG WINAPI netstat_release(INetworkStatusChangedEventHandler *This) { (void)This; return 1; }
static HRESULT WINAPI netstat_invoke(INetworkStatusChangedEventHandler *This, IInspectable *sender)
{
    (void)This; (void)sender;
    InterlockedIncrement(&netstat_hits);
    return S_OK;
}
static INetworkStatusChangedEventHandlerVtbl netstat_vtbl = { netstat_qi, netstat_addref, netstat_release, netstat_invoke };
static INetworkStatusChangedEventHandler netstat_sink = { &netstat_vtbl };

/* Self-releasing ProxyConfiguration completed handler to test CompletedAsyncObj::put_Completed lifetime (H5) */
typedef struct {
    __FIAsyncOperationCompletedHandler_1_Windows__CNetworking__CConnectivity__CProxyConfiguration iface;
    __FIAsyncOperation_1_Windows__CNetworking__CConnectivity__CProxyConfiguration *op_to_release;
    IProxyConfiguration *cfg;
    AsyncStatus got_status;
    LONG invokes;
} ProxyDoneHandler;
static HRESULT WINAPI pdh_qi(__FIAsyncOperationCompletedHandler_1_Windows__CNetworking__CConnectivity__CProxyConfiguration *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID___FIAsyncOperationCompletedHandler_1_Windows__CNetworking__CConnectivity__CProxyConfiguration)) {
        *out = This; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pdh_addref(__FIAsyncOperationCompletedHandler_1_Windows__CNetworking__CConnectivity__CProxyConfiguration *This) { (void)This; return 2; }
static ULONG WINAPI pdh_release(__FIAsyncOperationCompletedHandler_1_Windows__CNetworking__CConnectivity__CProxyConfiguration *This) { (void)This; return 1; }
static HRESULT WINAPI pdh_invoke(__FIAsyncOperationCompletedHandler_1_Windows__CNetworking__CConnectivity__CProxyConfiguration *This,
                                 __FIAsyncOperation_1_Windows__CNetworking__CConnectivity__CProxyConfiguration *op, AsyncStatus status)
{
    ProxyDoneHandler *self = (ProxyDoneHandler *)This;
    self->invokes++;
    self->got_status = status;
    __FIAsyncOperation_1_Windows__CNetworking__CConnectivity__CProxyConfiguration_GetResults(op, &self->cfg);
    /* Drop caller's last external reference to op inside Invoke; put_Completed must stay safe */
    if (self->op_to_release) {
        __FIAsyncOperation_1_Windows__CNetworking__CConnectivity__CProxyConfiguration_Release(self->op_to_release);
        self->op_to_release = NULL;
    }
    return S_OK;
}
static __FIAsyncOperationCompletedHandler_1_Windows__CNetworking__CConnectivity__CProxyConfigurationVtbl pdh_vtbl = {
    pdh_qi, pdh_addref, pdh_release, pdh_invoke
};

/* Failing IIterable<EndpointPair*> / IIterator<EndpointPair*> mock to test GetSortedEndpointPairs error propagation (M10) */
static HRESULT WINAPI bad_ep_it_qi(__FIIterator_1_Windows__CNetworking__CEndpointPair *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID___FIIterator_1_Windows__CNetworking__CEndpointPair)) { *out = This; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bad_ep_it_addref(__FIIterator_1_Windows__CNetworking__CEndpointPair *This) { (void)This; return 2; }
static ULONG WINAPI bad_ep_it_release(__FIIterator_1_Windows__CNetworking__CEndpointPair *This) { (void)This; return 1; }
static HRESULT WINAPI bad_ep_it_iids(__FIIterator_1_Windows__CNetworking__CEndpointPair *This, ULONG *c, IID **i) { (void)This; *c = 0; *i = NULL; return S_OK; }
static HRESULT WINAPI bad_ep_it_rcn(__FIIterator_1_Windows__CNetworking__CEndpointPair *This, HSTRING *n) { (void)This; *n = NULL; return S_OK; }
static HRESULT WINAPI bad_ep_it_tl(__FIIterator_1_Windows__CNetworking__CEndpointPair *This, TrustLevel *t) { (void)This; *t = BaseTrust; return S_OK; }
static HRESULT WINAPI bad_ep_it_cur(__FIIterator_1_Windows__CNetworking__CEndpointPair *This, IEndpointPair **v) { (void)This; *v = NULL; return E_FAIL; }
static HRESULT WINAPI bad_ep_it_has(__FIIterator_1_Windows__CNetworking__CEndpointPair *This, boolean *v) { (void)This; *v = 0; return E_FAIL; }
static HRESULT WINAPI bad_ep_it_next(__FIIterator_1_Windows__CNetworking__CEndpointPair *This, boolean *v) { (void)This; *v = 0; return E_FAIL; }
static HRESULT WINAPI bad_ep_it_many(__FIIterator_1_Windows__CNetworking__CEndpointPair *This, UINT32 cap, IEndpointPair **it, UINT32 *n) { (void)This; (void)cap; (void)it; *n = 0; return E_FAIL; }
static __FIIterator_1_Windows__CNetworking__CEndpointPairVtbl bad_ep_it_vtbl = {
    bad_ep_it_qi, bad_ep_it_addref, bad_ep_it_release, bad_ep_it_iids, bad_ep_it_rcn, bad_ep_it_tl,
    bad_ep_it_cur, bad_ep_it_has, bad_ep_it_next, bad_ep_it_many
};
static __FIIterator_1_Windows__CNetworking__CEndpointPair bad_ep_it = { &bad_ep_it_vtbl };

static HRESULT WINAPI bad_ep_ib_qi(__FIIterable_1_Windows__CNetworking__CEndpointPair *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID___FIIterable_1_Windows__CNetworking__CEndpointPair)) { *out = This; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bad_ep_ib_addref(__FIIterable_1_Windows__CNetworking__CEndpointPair *This) { (void)This; return 2; }
static ULONG WINAPI bad_ep_ib_release(__FIIterable_1_Windows__CNetworking__CEndpointPair *This) { (void)This; return 1; }
static HRESULT WINAPI bad_ep_ib_iids(__FIIterable_1_Windows__CNetworking__CEndpointPair *This, ULONG *c, IID **i) { (void)This; *c = 0; *i = NULL; return S_OK; }
static HRESULT WINAPI bad_ep_ib_rcn(__FIIterable_1_Windows__CNetworking__CEndpointPair *This, HSTRING *n) { (void)This; *n = NULL; return S_OK; }
static HRESULT WINAPI bad_ep_ib_tl(__FIIterable_1_Windows__CNetworking__CEndpointPair *This, TrustLevel *t) { (void)This; *t = BaseTrust; return S_OK; }
static HRESULT WINAPI bad_ep_ib_first(__FIIterable_1_Windows__CNetworking__CEndpointPair *This, __FIIterator_1_Windows__CNetworking__CEndpointPair **v)
{
    (void)This; *v = &bad_ep_it; return S_OK;
}
static __FIIterable_1_Windows__CNetworking__CEndpointPairVtbl bad_ep_ib_vtbl = {
    bad_ep_ib_qi, bad_ep_ib_addref, bad_ep_ib_release, bad_ep_ib_iids, bad_ep_ib_rcn, bad_ep_ib_tl, bad_ep_ib_first
};
static __FIIterable_1_Windows__CNetworking__CEndpointPair bad_ep_ib = { &bad_ep_ib_vtbl };

/* Failing IHostName mock whose get_Type returns E_FAIL to test HostName::IsEqual error propagation (N3) */
static HRESULT WINAPI bad_hn_qi(IHostName *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IHostName)) { *out = This; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bad_hn_addref(IHostName *This) { (void)This; return 2; }
static ULONG WINAPI bad_hn_release(IHostName *This) { (void)This; return 1; }
static HRESULT WINAPI bad_hn_iids(IHostName *This, ULONG *c, IID **i) { (void)This; *c = 0; *i = NULL; return S_OK; }
static HRESULT WINAPI bad_hn_rcn(IHostName *This, HSTRING *n) { (void)This; *n = NULL; return S_OK; }
static HRESULT WINAPI bad_hn_tl(IHostName *This, TrustLevel *t) { (void)This; *t = BaseTrust; return S_OK; }
static HRESULT WINAPI bad_hn_ipinfo(IHostName *This, IIPInformation **v) { (void)This; *v = NULL; return E_FAIL; }
static HRESULT WINAPI bad_hn_str(IHostName *This, HSTRING *v) { (void)This; *v = NULL; return E_FAIL; }
static HRESULT WINAPI bad_hn_type(IHostName *This, HostNameType *v) { (void)This; *v = HostNameType_DomainName; return E_FAIL; }
static HRESULT WINAPI bad_hn_eq(IHostName *This, IHostName *o, boolean *v) { (void)This; (void)o; *v = 0; return E_FAIL; }
static IHostNameVtbl bad_hn_vtbl = {
    bad_hn_qi, bad_hn_addref, bad_hn_release, bad_hn_iids, bad_hn_rcn, bad_hn_tl,
    bad_hn_ipinfo, bad_hn_str, bad_hn_str, bad_hn_str, bad_hn_type, bad_hn_eq
};
static IHostName bad_hn = { &bad_hn_vtbl };

static void test_winrt_networking(int up, int gw, IP_ADAPTER_ADDRESSES *aa)
{
    /* 1. windows.networking.dll: SetSocketMediaStreamingMode */
    HMODULE hwn = LoadLibraryA("windows.networking.dll");
    CHECK(hwn != NULL);
    if (hwn) {
        HRESULT (WINAPI *pSetStream)(BOOL) = (void *)GetProcAddress(hwn, "SetSocketMediaStreamingMode");
        HRESULT (WINAPI *pCanUnload)(void) = (void *)GetProcAddress(hwn, "DllCanUnloadNow");
        HRESULT (WINAPI *pGetAct)(HSTRING, IActivationFactory **) = (void *)GetProcAddress(hwn, "DllGetActivationFactory");
        HRESULT (WINAPI *pGetCO)(REFCLSID, REFIID, void **) = (void *)GetProcAddress(hwn, "DllGetClassObject");
        CHECK(pSetStream && pCanUnload && pGetAct && pGetCO);
        if (pSetStream) {
            CHECK(pSetStream(TRUE) == S_OK);
            CHECK(pSetStream(FALSE) == S_OK);
        }
        if (pCanUnload) CHECK(pCanUnload() == S_FALSE);
        if (pGetAct) {
            IActivationFactory *af = (IActivationFactory *)(uintptr_t)1;
            CHECK(pGetAct(NULL, &af) == E_INVALIDARG && af == NULL);
            CHECK(pGetAct(NULL, NULL) == E_POINTER);
        }
        if (pGetCO) {
            void *co = (void *)(uintptr_t)1;
            CHECK(pGetCO(&IID_IUnknown, &IID_IUnknown, &co) == CLASS_E_CLASSNOTAVAILABLE && co == NULL);
        }
        FreeLibrary(hwn);
    }

    /* Resolve WinRT combase helpers dynamically */
    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL);
    if (!hcb) return;
    HRESULT (WINAPI *pRoGetAF)(HSTRING, REFIID, void **) = (void *)GetProcAddress(hcb, "RoGetActivationFactory");
    HRESULT (WINAPI *pWinCreateStr)(LPCWSTR, UINT32, HSTRING *) = (void *)GetProcAddress(hcb, "WindowsCreateString");
    HRESULT (WINAPI *pWinDeleteStr)(HSTRING) = (void *)GetProcAddress(hcb, "WindowsDeleteString");
    PCWSTR  (WINAPI *pWinGetBuf)(HSTRING, UINT32 *) = (void *)GetProcAddress(hcb, "WindowsGetStringRawBuffer");
    CHECK(pRoGetAF && pWinCreateStr && pWinDeleteStr && pWinGetBuf);
    if (!pRoGetAF || !pWinCreateStr || !pWinDeleteStr || !pWinGetBuf) { FreeLibrary(hcb); return; }

    /* Direct DLL DllGetActivationFactory sanity checks */
    HMODULE hhn = LoadLibraryA("windows.networking.hostname.dll");
    HMODULE hnc = LoadLibraryA("windows.networking.connectivity.dll");
    CHECK(hhn != NULL && hnc != NULL);
    if (hhn && hnc) {
        HRESULT (WINAPI *pHnAF)(HSTRING, IActivationFactory **) = (void *)GetProcAddress(hhn, "DllGetActivationFactory");
        HRESULT (WINAPI *pNcAF)(HSTRING, IActivationFactory **) = (void *)GetProcAddress(hnc, "DllGetActivationFactory");
        CHECK(pHnAF && pNcAF);
        HSTRING cls = NULL, badcls = NULL;
        IActivationFactory *af = NULL;
        pWinCreateStr(L"Windows.Networking.HostName", 27, &cls);
        pWinCreateStr(L"Windows.Networking.NoSuchClass", 30, &badcls);
        if (pHnAF) {
            CHECK(pHnAF(cls, &af) == S_OK && af != NULL);
            if (af) IActivationFactory_Release(af);
            af = (IActivationFactory *)(uintptr_t)1;
            CHECK(pHnAF(badcls, &af) == CLASS_E_CLASSNOTAVAILABLE && af == NULL);
        }
        pWinDeleteStr(cls);
        pWinCreateStr(L"Windows.Networking.Connectivity.NetworkInformation", 50, &cls);
        if (pNcAF) {
            af = NULL;
            CHECK(pNcAF(cls, &af) == S_OK && af != NULL);
            if (af) IActivationFactory_Release(af);
            af = (IActivationFactory *)(uintptr_t)1;
            CHECK(pNcAF(badcls, &af) == CLASS_E_CLASSNOTAVAILABLE && af == NULL);
        }
        pWinDeleteStr(cls);
        pWinDeleteStr(badcls);
    }
    if (hhn) FreeLibrary(hhn);
    if (hnc) FreeLibrary(hnc);

    /* 2. Windows.Networking.HostName via RoGetActivationFactory */
    HSTRING hcls = NULL;
    CHECK(pWinCreateStr(L"Windows.Networking.HostName", 27, &hcls) == S_OK);
    IHostNameFactory *hn_fac = NULL;
    IHostNameStatics *hn_stat = NULL;
    CHECK(pRoGetAF(hcls, &IID_IHostNameFactory, (void **)&hn_fac) == S_OK && hn_fac != NULL);
    CHECK(pRoGetAF(hcls, &IID_IHostNameStatics, (void **)&hn_stat) == S_OK && hn_stat != NULL);
    pWinDeleteStr(hcls);

    if (hn_fac && hn_stat) {
        /* Invalid inputs */
        IHostName *hn = (IHostName *)(uintptr_t)0x1;
        CHECK(IHostNameFactory_CreateHostName(hn_fac, NULL, NULL) == E_POINTER);
        CHECK(IHostNameFactory_CreateHostName(hn_fac, NULL, &hn) == E_INVALIDARG && hn == NULL);
        static const WCHAR *bad_hosts[] = {
            L"", L" ", L"bad host", L"a..b", L".example.com", L"example.com..",
            L"[127.0.0.1]", L"[2001:db8::1", L"2001:db8::1]", L"999.999.999.999",
            L"00:11:22:33:44:55", L"(zz:11:22:33:44:55)", L"(00:11-22:33:44:55)"
        };
        for (size_t i = 0; i < sizeof(bad_hosts) / sizeof(bad_hosts[0]); i++) {
            HSTRING s = NULL;
            pWinCreateStr(bad_hosts[i], (UINT32)wcslen(bad_hosts[i]), &s);
            hn = (IHostName *)(uintptr_t)0x1;
            CHECK(IHostNameFactory_CreateHostName(hn_fac, s, &hn) == E_INVALIDARG && hn == NULL);
            pWinDeleteStr(s);
        }

        /* IPv4: 127.0.0.1 */
        HSTRING s_v4 = NULL; pWinCreateStr(L"127.0.0.1", 9, &s_v4);
        CHECK(IHostNameFactory_CreateHostName(hn_fac, s_v4, NULL) == E_POINTER);
        IHostName *h_v4 = NULL;
        CHECK(IHostNameFactory_CreateHostName(hn_fac, s_v4, &h_v4) == S_OK && h_v4 != NULL);
        if (h_v4) {
            HostNameType t = (HostNameType)-1;
            HSTRING raw = NULL, disp = NULL, canon = NULL, str = NULL;
            IIPInformation *ipi = (IIPInformation *)(uintptr_t)1;
            CHECK(IHostName_get_Type(h_v4, &t) == S_OK && t == HostNameType_Ipv4);
            CHECK(IHostName_get_RawName(h_v4, NULL) == E_INVALIDARG);
            CHECK(IHostName_get_RawName(h_v4, &raw) == S_OK && !wcscmp(pWinGetBuf(raw, NULL), L"127.0.0.1"));
            CHECK(IHostName_get_DisplayName(h_v4, &disp) == S_OK && !wcscmp(pWinGetBuf(disp, NULL), L"127.0.0.1"));
            CHECK(IHostName_get_CanonicalName(h_v4, &canon) == S_OK && !wcscmp(pWinGetBuf(canon, NULL), L"127.0.0.1"));
            CHECK(IHostName_get_IPInformation(h_v4, &ipi) == S_OK && ipi == NULL);
            IStringable *strable = NULL;
            CHECK(IHostName_QueryInterface(h_v4, &IID_IStringable, (void **)&strable) == S_OK && strable != NULL);
            if (strable) {
                CHECK(IStringable_ToString(strable, &str) == S_OK && !wcscmp(pWinGetBuf(str, NULL), L"127.0.0.1"));
                pWinDeleteStr(str);
                IStringable_Release(strable);
            }
            pWinDeleteStr(raw); pWinDeleteStr(disp); pWinDeleteStr(canon);
        }

        /* IPv6: ::1 and [2001:0DB8::0001] */
        HSTRING s_v6a = NULL, s_v6b = NULL, s_v6c = NULL;
        pWinCreateStr(L"::1", 3, &s_v6a);
        pWinCreateStr(L"[2001:0DB8::0001]", 17, &s_v6b);
        pWinCreateStr(L"2001:db8::1", 11, &s_v6c);
        IHostName *h_v6a = NULL, *h_v6b = NULL, *h_v6c = NULL;
        CHECK(IHostNameFactory_CreateHostName(hn_fac, s_v6a, &h_v6a) == S_OK && h_v6a != NULL);
        CHECK(IHostNameFactory_CreateHostName(hn_fac, s_v6b, &h_v6b) == S_OK && h_v6b != NULL);
        CHECK(IHostNameFactory_CreateHostName(hn_fac, s_v6c, &h_v6c) == S_OK && h_v6c != NULL);
        if (h_v6a && h_v6b && h_v6c) {
            HostNameType t = (HostNameType)-1;
            HSTRING raw = NULL, disp = NULL, canon = NULL;
            CHECK(IHostName_get_Type(h_v6a, &t) == S_OK && t == HostNameType_Ipv6);
            CHECK(IHostName_get_Type(h_v6b, &t) == S_OK && t == HostNameType_Ipv6);
            CHECK(IHostName_get_RawName(h_v6b, &raw) == S_OK && !wcscmp(pWinGetBuf(raw, NULL), L"[2001:0DB8::0001]"));
            CHECK(IHostName_get_DisplayName(h_v6b, &disp) == S_OK && !wcscmp(pWinGetBuf(disp, NULL), L"2001:db8::1"));
            CHECK(IHostName_get_CanonicalName(h_v6b, &canon) == S_OK && !wcscmp(pWinGetBuf(canon, NULL), L"2001:db8::1"));
            boolean eq = 0;
            CHECK(IHostName_IsEqual(h_v6b, h_v6c, &eq) == S_OK && eq == 1);
            CHECK(IHostName_IsEqual(h_v6a, h_v6b, &eq) == S_OK && eq == 0);
            CHECK(IHostName_IsEqual(h_v6a, NULL, &eq) == S_OK && eq == 0);
            CHECK(IHostName_IsEqual(h_v6a, &bad_hn, &eq) == E_FAIL);
            pWinDeleteStr(raw); pWinDeleteStr(disp); pWinDeleteStr(canon);
        }

        /* Domain: Example.COM -> canonical example.com */
        HSTRING s_dom1 = NULL, s_dom2 = NULL;
        pWinCreateStr(L"Example.COM", 11, &s_dom1);
        pWinCreateStr(L"example.com", 11, &s_dom2);
        IHostName *h_dom1 = NULL, *h_dom2 = NULL;
        CHECK(IHostNameFactory_CreateHostName(hn_fac, s_dom1, &h_dom1) == S_OK && h_dom1 != NULL);
        CHECK(IHostNameFactory_CreateHostName(hn_fac, s_dom2, &h_dom2) == S_OK && h_dom2 != NULL);
        if (h_dom1 && h_dom2) {
            HostNameType t = (HostNameType)-1;
            HSTRING raw = NULL, disp = NULL, canon = NULL, tostr = NULL;
            CHECK(IHostName_get_Type(h_dom1, &t) == S_OK && t == HostNameType_DomainName);
            CHECK(IHostName_get_RawName(h_dom1, &raw) == S_OK && !wcscmp(pWinGetBuf(raw, NULL), L"Example.COM"));
            CHECK(IHostName_get_DisplayName(h_dom1, &disp) == S_OK && !wcscmp(pWinGetBuf(disp, NULL), L"Example.COM"));
            CHECK(IHostName_get_CanonicalName(h_dom1, &canon) == S_OK && !wcscmp(pWinGetBuf(canon, NULL), L"example.com"));
            IStringable *strable = NULL;
            CHECK(IHostName_QueryInterface(h_dom1, &IID_IStringable, (void **)&strable) == S_OK && strable != NULL);
            if (strable) {
                CHECK(IStringable_ToString(strable, &tostr) == S_OK && !wcscmp(pWinGetBuf(tostr, NULL), L"Example.COM"));
                pWinDeleteStr(tostr);
                IStringable_Release(strable);
            }
            boolean eq = 0;
            CHECK(IHostName_IsEqual(h_dom1, h_dom2, &eq) == S_OK && eq == 1);
            if (h_v4) CHECK(IHostName_IsEqual(h_dom1, h_v4, &eq) == S_OK && eq == 0);
            pWinDeleteStr(raw); pWinDeleteStr(disp); pWinDeleteStr(canon);
        }

        /* Bluetooth: (00:11:22:33:44:55) & (00-11-22-33-44-55) */
        HSTRING s_bt1 = NULL, s_bt2 = NULL;
        pWinCreateStr(L"(00:11:22:33:44:55)", 19, &s_bt1);
        pWinCreateStr(L"(00-11-22-33-44-55)", 19, &s_bt2);
        IHostName *h_bt1 = NULL, *h_bt2 = NULL;
        CHECK(IHostNameFactory_CreateHostName(hn_fac, s_bt1, &h_bt1) == S_OK && h_bt1 != NULL);
        CHECK(IHostNameFactory_CreateHostName(hn_fac, s_bt2, &h_bt2) == S_OK && h_bt2 != NULL);
        if (h_bt1 && h_bt2) {
            HostNameType t = (HostNameType)-1;
            HSTRING canon = NULL; boolean eq = 0;
            CHECK(IHostName_get_Type(h_bt1, &t) == S_OK && t == HostNameType_Bluetooth);
            CHECK(IHostName_get_CanonicalName(h_bt2, &canon) == S_OK && !wcscmp(pWinGetBuf(canon, NULL), L"(00:11:22:33:44:55)"));
            CHECK(IHostName_IsEqual(h_bt1, h_bt2, &eq) == S_OK && eq == 1);
            pWinDeleteStr(canon);
        }

        /* IHostNameStatics::Compare */
        INT32 cmp = 99;
        CHECK(IHostNameStatics_Compare(hn_stat, s_dom1, s_dom2, NULL) == E_POINTER);
        CHECK(IHostNameStatics_Compare(hn_stat, NULL, s_dom2, &cmp) == E_INVALIDARG);
        CHECK(IHostNameStatics_Compare(hn_stat, s_dom1, s_dom2, &cmp) == S_OK && cmp == 0);
        CHECK(IHostNameStatics_Compare(hn_stat, s_v6b, s_v6c, &cmp) == S_OK && cmp == 0);
        CHECK(IHostNameStatics_Compare(hn_stat, s_bt1, s_bt2, &cmp) == S_OK && cmp == 0);
        HSTRING s_v4b = NULL; pWinCreateStr(L"127.0.0.2", 9, &s_v4b);
        CHECK(IHostNameStatics_Compare(hn_stat, s_v4, s_v4b, &cmp) == S_OK && cmp < 0);
        CHECK(IHostNameStatics_Compare(hn_stat, s_v4b, s_v4, &cmp) == S_OK && cmp > 0);

        /* EndpointPair via RoGetActivationFactory */
        HSTRING epcls = NULL;
        pWinCreateStr(L"Windows.Networking.EndpointPair", 31, &epcls);
        IEndpointPairFactory *ep_fac = NULL;
        CHECK(pRoGetAF(epcls, &IID_IEndpointPairFactory, (void **)&ep_fac) == S_OK && ep_fac != NULL);
        pWinDeleteStr(epcls);
        if (ep_fac && h_v4 && h_dom1) {
            HSTRING s80 = NULL, s443 = NULL;
            pWinCreateStr(L"80", 2, &s80); pWinCreateStr(L"443", 3, &s443);
            IEndpointPair *ep = NULL;
            CHECK(IEndpointPairFactory_CreateEndpointPair(ep_fac, h_v4, s80, h_dom1, s443, &ep) == S_OK && ep != NULL);
            if (ep) {
                IHostName *lh = NULL, *rh = NULL; HSTRING ls = NULL, rs = NULL;
                CHECK(IEndpointPair_get_LocalHostName(ep, &lh) == S_OK && lh != NULL);
                CHECK(IEndpointPair_get_RemoteHostName(ep, &rh) == S_OK && rh != NULL);
                CHECK(IEndpointPair_get_LocalServiceName(ep, &ls) == S_OK && !wcscmp(pWinGetBuf(ls, NULL), L"80"));
                CHECK(IEndpointPair_get_RemoteServiceName(ep, &rs) == S_OK && !wcscmp(pWinGetBuf(rs, NULL), L"443"));
                pWinDeleteStr(ls); pWinDeleteStr(rs);
                if (lh) IHostName_Release(lh);
                if (rh) IHostName_Release(rh);
                IEndpointPair_Release(ep);
            }
            pWinDeleteStr(s80); pWinDeleteStr(s443);
            IEndpointPairFactory_Release(ep_fac);
        }

        pWinDeleteStr(s_v4); pWinDeleteStr(s_v4b); pWinDeleteStr(s_v6a); pWinDeleteStr(s_v6b); pWinDeleteStr(s_v6c);
        pWinDeleteStr(s_dom1); pWinDeleteStr(s_dom2); pWinDeleteStr(s_bt1); pWinDeleteStr(s_bt2);
        if (h_v4) IHostName_Release(h_v4);
        if (h_v6a) IHostName_Release(h_v6a);
        if (h_v6b) IHostName_Release(h_v6b);
        if (h_v6c) IHostName_Release(h_v6c);
        if (h_dom1) IHostName_Release(h_dom1);
        if (h_dom2) IHostName_Release(h_dom2);
        if (h_bt1) IHostName_Release(h_bt1);
        if (h_bt2) IHostName_Release(h_bt2);
    }
    if (hn_fac) IHostNameFactory_Release(hn_fac);
    if (hn_stat) IHostNameStatics_Release(hn_stat);

    /* 3. Windows.Networking.Connectivity.NetworkInformation via RoGetActivationFactory */
    HSTRING ncls = NULL;
    CHECK(pWinCreateStr(L"Windows.Networking.Connectivity.NetworkInformation", 50, &ncls) == S_OK);
    INetworkInformationStatics *ni = NULL;
    CHECK(pRoGetAF(ncls, &IID_INetworkInformationStatics, (void **)&ni) == S_OK && ni != NULL);
    pWinDeleteStr(ncls);

    if (ni) {
        /* GetConnectionProfiles: IVectorView + GetAt + IIterable::First */
        __FIVectorView_1_Windows__CNetworking__CConnectivity__CConnectionProfile *profs = NULL;
        CHECK(INetworkInformationStatics_GetConnectionProfiles(ni, NULL) == E_POINTER);
        CHECK(INetworkInformationStatics_GetConnectionProfiles(ni, &profs) == S_OK && profs != NULL);
        if (profs) {
            UINT32 sz = 999;
            CHECK(__FIVectorView_1_Windows__CNetworking__CConnectivity__CConnectionProfile_get_Size(profs, &sz) == S_OK && (int)sz == up);
            IConnectionProfile *oob = (IConnectionProfile *)(uintptr_t)1;
            CHECK(__FIVectorView_1_Windows__CNetworking__CConnectivity__CConnectionProfile_GetAt(profs, sz, &oob) == E_BOUNDS && oob == NULL);
            for (UINT32 k = 0; k < sz; k++) {
                IConnectionProfile *p = NULL;
                CHECK(__FIVectorView_1_Windows__CNetworking__CConnectivity__CConnectionProfile_GetAt(profs, k, &p) == S_OK && p != NULL);
                if (p) IConnectionProfile_Release(p);
            }
            /* Iterate via IIterable::First() */
            static const GUID IID_IT_CP_ = { 0x34dabef9, 0x87d0, 0x5b1c, { 0xa7, 0xac, 0x9d, 0x29, 0x0a, 0xde, 0xb0, 0xc8 } };
            typedef struct ItObj ItObj;
            typedef struct {
                HRESULT (WINAPI *QI)(void *, REFIID, void **);
                ULONG (WINAPI *AddRef)(void *);
                ULONG (WINAPI *Release)(void *);
                HRESULT (WINAPI *GetIids)(void *, ULONG *, IID **);
                HRESULT (WINAPI *GetRCN)(void *, HSTRING *);
                HRESULT (WINAPI *GetTL)(void *, TrustLevel *);
                HRESULT (WINAPI *get_Current)(void *, IConnectionProfile **);
                HRESULT (WINAPI *get_HasCurrent)(void *, boolean *);
                HRESULT (WINAPI *MoveNext)(void *, boolean *);
                HRESULT (WINAPI *GetMany)(void *, UINT32, IConnectionProfile **, UINT32 *);
            } ItVtbl;
            struct ItObj { ItVtbl *v; };
            typedef struct {
                HRESULT (WINAPI *QI)(void *, REFIID, void **);
                ULONG (WINAPI *AddRef)(void *);
                ULONG (WINAPI *Release)(void *);
                HRESULT (WINAPI *GetIids)(void *, ULONG *, IID **);
                HRESULT (WINAPI *GetRCN)(void *, HSTRING *);
                HRESULT (WINAPI *GetTL)(void *, TrustLevel *);
                HRESULT (WINAPI *First)(void *, ItObj **);
            } IterableVtbl;
            struct { IterableVtbl *v; } *iterable = NULL;
            CHECK(IUnknown_QueryInterface((IUnknown *)profs, &IID_IT_CP_, (void **)&iterable) == S_OK && iterable != NULL);
            if (iterable) {
                ItObj *it = NULL;
                CHECK(iterable->v->First(iterable, &it) == S_OK && it != NULL);
                UINT32 seen = 0;
                if (it) {
                    boolean has = 0;
                    while (it->v->get_HasCurrent(it, &has) == S_OK && has) {
                        IConnectionProfile *p = NULL;
                        CHECK(it->v->get_Current(it, &p) == S_OK && p != NULL);
                        if (p) IConnectionProfile_Release(p);
                        seen++;
                        it->v->MoveNext(it, &has);
                    }
                    it->v->Release(it);
                }
                CHECK(seen == sz);
                iterable->v->Release(iterable);
            }
            __FIVectorView_1_Windows__CNetworking__CConnectivity__CConnectionProfile_Release(profs);
        }

        /* GetInternetConnectionProfile */
        IConnectionProfile *inet_p = (IConnectionProfile *)(uintptr_t)0xdeadbeef;
        CHECK(INetworkInformationStatics_GetInternetConnectionProfile(ni, NULL) == E_POINTER);
        CHECK(INetworkInformationStatics_GetInternetConnectionProfile(ni, &inet_p) == S_OK);
        if (!up) {
            CHECK(inet_p == NULL);
        } else {
            CHECK(inet_p != NULL);
            if (inet_p) {
                HSTRING pname = NULL;
                CHECK(IConnectionProfile_get_ProfileName(inet_p, &pname) == S_OK && pname && pWinGetBuf(pname, NULL)[0]);
                pWinDeleteStr(pname);

                NetworkConnectivityLevel lvl = (NetworkConnectivityLevel)-1;
                CHECK(IConnectionProfile_GetNetworkConnectivityLevel(inet_p, NULL) == E_POINTER);
                CHECK(IConnectionProfile_GetNetworkConnectivityLevel(inet_p, &lvl) == S_OK);
                CHECK(lvl == (gw ? NetworkConnectivityLevel_InternetAccess : NetworkConnectivityLevel_LocalAccess));

                __FIVectorView_1_HSTRING *nnames = NULL;
                CHECK(IConnectionProfile_GetNetworkNames(inet_p, &nnames) == S_OK && nnames != NULL);
                if (nnames) {
                    UINT32 nsz = 0;
                    CHECK(__FIVectorView_1_HSTRING_get_Size(nnames, &nsz) == S_OK && nsz >= 1);
                    HSTRING first = NULL;
                    CHECK(__FIVectorView_1_HSTRING_GetAt(nnames, 0, &first) == S_OK && first && pWinGetBuf(first, NULL)[0]);
                    pWinDeleteStr(first);
                    /* StrView::GetMany & StrIterator::GetMany error zeroing (M8) */
                    UINT32 mgot = 0xdeadbeef;
                    CHECK(__FIVectorView_1_HSTRING_GetMany(nnames, 0, 1, NULL, &mgot) == E_POINTER && mgot == 0);
                    static const GUID IID_IT_HSTR_ = { 0xe2fcc7c1, 0x3bfc, 0x5a0b, { 0xb2, 0xb0, 0x72, 0xe7, 0x69, 0xd1, 0xcb, 0x7e } };
                    typedef struct StrItObj StrItObj;
                    typedef struct {
                        HRESULT (WINAPI *QI)(void *, REFIID, void **);
                        ULONG (WINAPI *AddRef)(void *);
                        ULONG (WINAPI *Release)(void *);
                        HRESULT (WINAPI *GetIids)(void *, ULONG *, IID **);
                        HRESULT (WINAPI *GetRCN)(void *, HSTRING *);
                        HRESULT (WINAPI *GetTL)(void *, TrustLevel *);
                        HRESULT (WINAPI *get_Current)(void *, HSTRING *);
                        HRESULT (WINAPI *get_HasCurrent)(void *, boolean *);
                        HRESULT (WINAPI *MoveNext)(void *, boolean *);
                        HRESULT (WINAPI *GetMany)(void *, UINT32, HSTRING *, UINT32 *);
                    } StrItVtbl;
                    struct StrItObj { StrItVtbl *v; };
                    typedef struct {
                        HRESULT (WINAPI *QI)(void *, REFIID, void **);
                        ULONG (WINAPI *AddRef)(void *);
                        ULONG (WINAPI *Release)(void *);
                        HRESULT (WINAPI *GetIids)(void *, ULONG *, IID **);
                        HRESULT (WINAPI *GetRCN)(void *, HSTRING *);
                        HRESULT (WINAPI *GetTL)(void *, TrustLevel *);
                        HRESULT (WINAPI *First)(void *, StrItObj **);
                    } StrIbVtbl;
                    struct { StrIbVtbl *v; } *sib = NULL;
                    CHECK(IUnknown_QueryInterface((IUnknown *)nnames, &IID_IT_HSTR_, (void **)&sib) == S_OK && sib != NULL);
                    if (sib) {
                        StrItObj *sit = NULL;
                        CHECK(sib->v->First(sib, &sit) == S_OK && sit != NULL);
                        if (sit) {
                            mgot = 0xdeadbeef;
                            CHECK(sit->v->GetMany(sit, 1, NULL, &mgot) == E_POINTER && mgot == 0);
                            HSTRING hs[4] = {0};
                            CHECK(sit->v->GetMany(sit, 4, hs, &mgot) == S_OK && mgot >= 1 && hs[0] != NULL);
                            for (UINT32 j = 0; j < mgot; j++) pWinDeleteStr(hs[j]);
                            sit->v->Release(sit);
                        }
                        sib->v->Release(sib);
                    }
                    __FIVectorView_1_HSTRING_Release(nnames);
                }

                IConnectionCost *ccost = NULL;
                CHECK(IConnectionProfile_GetConnectionCost(inet_p, &ccost) == S_OK && ccost != NULL);
                if (ccost) {
                    NetworkCostType ct = (NetworkCostType)-1;
                    boolean roam = 1, over = 1, appr = 1;
                    CHECK(IConnectionCost_get_NetworkCostType(ccost, &ct) == S_OK && ct == NetworkCostType_Unrestricted);
                    CHECK(IConnectionCost_get_Roaming(ccost, &roam) == S_OK && roam == 0);
                    CHECK(IConnectionCost_get_OverDataLimit(ccost, &over) == S_OK && over == 0);
                    CHECK(IConnectionCost_get_ApproachingDataLimit(ccost, &appr) == S_OK && appr == 0);
                    IConnectionCost_Release(ccost);
                }

                IDataPlanStatus *dps = NULL;
                CHECK(IConnectionProfile_GetDataPlanStatus(inet_p, &dps) == S_OK && dps != NULL);
                if (dps) {
                    __FIReference_1_UINT32 *lim = (void *)(uintptr_t)1;
                    CHECK(IDataPlanStatus_get_DataLimitInMegabytes(dps, &lim) == S_OK && lim == NULL);
                    IDataPlanStatus_Release(dps);
                }

                DateTime dt0 = { 0 }, dt1 = { 10000000LL };
                IDataUsage *du = NULL;
                CHECK(IConnectionProfile_GetLocalUsage(inet_p, dt0, dt1, &du) == S_OK && du != NULL);
                if (du) {
                    UINT64 bs = 0, br = 0;
                    CHECK(IDataUsage_get_BytesSent(du, &bs) == S_OK && IDataUsage_get_BytesReceived(du, &br) == S_OK);
                    IDataUsage_Release(du);
                }

                INetworkAdapter *nad = NULL;
                CHECK(IConnectionProfile_get_NetworkAdapter(inet_p, &nad) == S_OK && nad != NULL);
                if (nad) {
                    GUID aid = {0}; UINT32 iana = 0; UINT64 inbps = 0, outbps = 0;
                    CHECK(INetworkAdapter_get_NetworkAdapterId(nad, &aid) == S_OK);
                    CHECK(INetworkAdapter_get_IanaInterfaceType(nad, &iana) == S_OK && iana != 0);
                    CHECK(INetworkAdapter_get_InboundMaxBitsPerSecond(nad, &inbps) == S_OK && inbps > 0);
                    CHECK(INetworkAdapter_get_OutboundMaxBitsPerSecond(nad, &outbps) == S_OK && outbps > 0);
                    WCHAR gws[64]; char gs[64];
                    StringFromGUID2(&aid, gws, 64);
                    WideCharToMultiByte(CP_ACP, 0, gws, -1, gs, 64, NULL, NULL);
                    int matched = 0;
                    for (IP_ADAPTER_ADDRESSES *a = aa; a; a = a->Next)
                        if (!_stricmp(a->AdapterName, gs) && a->IfType == iana) matched = 1;
                    CHECK(matched);
                    INetworkItem *nitem = NULL;
                    CHECK(INetworkAdapter_get_NetworkItem(nad, &nitem) == S_OK && nitem != NULL);
                    if (nitem) {
                        GUID nid = {0}; NetworkTypes nt = NetworkTypes_None;
                        CHECK(INetworkItem_get_NetworkId(nitem, &nid) == S_OK && !IsEqualGUID(&nid, &aid));
                        CHECK(INetworkItem_GetNetworkTypes(nitem, &nt) == S_OK && nt != NetworkTypes_None);
                        INetworkItem_Release(nitem);
                    }
                    __FIAsyncOperation_1_Windows__CNetworking__CConnectivity__CConnectionProfile *aop = NULL;
                    CHECK(INetworkAdapter_GetConnectedProfileAsync(nad, &aop) == S_OK && aop != NULL);
                    if (aop) {
                        IConnectionProfile *res_p = NULL;
                        CHECK(__FIAsyncOperation_1_Windows__CNetworking__CConnectivity__CConnectionProfile_GetResults(aop, &res_p) == S_OK && res_p != NULL);
                        if (res_p) IConnectionProfile_Release(res_p);
                        __FIAsyncOperation_1_Windows__CNetworking__CConnectivity__CConnectionProfile_Release(aop);
                    }
                    INetworkAdapter_Release(nad);
                }

                INetworkSecuritySettings *sec = NULL;
                CHECK(IConnectionProfile_get_NetworkSecuritySettings(inet_p, &sec) == S_OK && sec != NULL);
                if (sec) {
                    NetworkAuthenticationType at = (NetworkAuthenticationType)-1;
                    NetworkEncryptionType et = (NetworkEncryptionType)-1;
                    CHECK(INetworkSecuritySettings_get_NetworkAuthenticationType(sec, &at) == S_OK && at >= NetworkAuthenticationType_None);
                    CHECK(INetworkSecuritySettings_get_NetworkEncryptionType(sec, &et) == S_OK && et >= NetworkEncryptionType_None);
                    INetworkSecuritySettings_Release(sec);
                }

                /* IConnectionProfile2 & COM identity */
                IConnectionProfile2 *p2 = NULL;
                CHECK(IConnectionProfile_QueryInterface(inet_p, &IID_IConnectionProfile2, (void **)&p2) == S_OK && p2 != NULL);
                if (p2) {
                    CHECK((void *)p2 != (void *)inet_p);
                    IUnknown *u1 = NULL, *u2 = NULL;
                    IConnectionProfile_QueryInterface(inet_p, &IID_IUnknown, (void **)&u1);
                    IConnectionProfile2_QueryInterface(p2, &IID_IUnknown, (void **)&u2);
                    CHECK(u1 != NULL && u1 == u2);
                    if (u1) IUnknown_Release(u1);
                    if (u2) IUnknown_Release(u2);
                    boolean is_wwan = 1, is_wlan = 2;
                    CHECK(IConnectionProfile2_get_IsWwanConnectionProfile(p2, &is_wwan) == S_OK && is_wwan == 0);
                    CHECK(IConnectionProfile2_get_IsWlanConnectionProfile(p2, &is_wlan) == S_OK && (is_wlan == 0 || is_wlan == 1));
                    DomainConnectivityLevel dcl = (DomainConnectivityLevel)-1;
                    CHECK(IConnectionProfile2_GetDomainConnectivityLevel(p2, &dcl) == S_OK && dcl == DomainConnectivityLevel_None);
                    IConnectionProfile2_Release(p2);
                }
                IConnectionProfile_Release(inet_p);
            }
        }

        /* GetHostNames: verify local hostname + IPv4/IPv6 with valid IPInformation */
        __FIVectorView_1_Windows__CNetworking__CHostName *hosts = NULL;
        CHECK(INetworkInformationStatics_GetHostNames(ni, NULL) == E_POINTER);
        CHECK(INetworkInformationStatics_GetHostNames(ni, &hosts) == S_OK && hosts != NULL);
        if (hosts) {
            UINT32 hsz = 0;
            CHECK(__FIVectorView_1_Windows__CNetworking__CHostName_get_Size(hosts, &hsz) == S_OK && hsz >= 1);
            int got_domain = 0, got_ip = 0, got_v4 = 0, got_v6 = 0;
            __FIIterable_1_Windows__CNetworking__CHostName *hitbl = NULL;
            CHECK(IUnknown_QueryInterface((IUnknown *)hosts, &IID___FIIterable_1_Windows__CNetworking__CHostName, (void **)&hitbl) == S_OK && hitbl != NULL);
            if (hitbl) {
                __FIIterator_1_Windows__CNetworking__CHostName *hit = NULL;
                CHECK(__FIIterable_1_Windows__CNetworking__CHostName_First(hitbl, &hit) == S_OK && hit != NULL);
                UINT32 iter_n = 0;
                if (hit) {
                    boolean has = 0;
                    while (__FIIterator_1_Windows__CNetworking__CHostName_get_HasCurrent(hit, &has) == S_OK && has) {
                        IHostName *hobj = NULL;
                        CHECK(__FIIterator_1_Windows__CNetworking__CHostName_get_Current(hit, &hobj) == S_OK && hobj != NULL);
                        if (hobj) {
                            HostNameType t = (HostNameType)-1;
                            IIPInformation *ipi = NULL;
                            CHECK(IHostName_get_Type(hobj, &t) == S_OK);
                            CHECK(IHostName_get_IPInformation(hobj, &ipi) == S_OK);
                            if (t == HostNameType_DomainName) {
                                got_domain++;
                                CHECK(ipi == NULL);
                            } else if (t == HostNameType_Ipv4 || t == HostNameType_Ipv6) {
                                got_ip++;
                                if (t == HostNameType_Ipv4) got_v4++; else got_v6++;
                                CHECK(ipi != NULL);
                                if (ipi) {
                                    INetworkAdapter *ad = NULL;
                                    __FIReference_1_BYTE *plen = NULL;
                                    BYTE pv = 0;
                                    CHECK(IIPInformation_get_NetworkAdapter(ipi, &ad) == S_OK && ad != NULL);
                                    CHECK(IIPInformation_get_PrefixLength(ipi, &plen) == S_OK && plen != NULL);
                                    if (plen) {
                                        CHECK(__FIReference_1_BYTE_get_Value(plen, &pv) == S_OK && pv > 0 && pv <= (t == HostNameType_Ipv4 ? 32 : 128));
                                        __FIReference_1_BYTE_Release(plen);
                                    }
                                    if (ad) INetworkAdapter_Release(ad);
                                    IIPInformation_Release(ipi);
                                }
                            }
                            IHostName_Release(hobj);
                        }
                        iter_n++;
                        __FIIterator_1_Windows__CNetworking__CHostName_MoveNext(hit, &has);
                    }
                    __FIIterator_1_Windows__CNetworking__CHostName_Release(hit);
                }
                CHECK(iter_n == hsz);
                /* ObjIterator::GetMany error zeroing + normal batch fetch (M8) */
                hit = NULL;
                if (__FIIterable_1_Windows__CNetworking__CHostName_First(hitbl, &hit) == S_OK && hit) {
                    UINT32 ogot = 0xdeadbeef;
                    CHECK(__FIIterator_1_Windows__CNetworking__CHostName_GetMany(hit, 1, NULL, &ogot) == E_POINTER && ogot == 0);
                    IHostName *harr[4] = {0};
                    CHECK(__FIIterator_1_Windows__CNetworking__CHostName_GetMany(hit, 4, harr, &ogot) == S_OK && ogot >= 1 && harr[0] != NULL);
                    for (UINT32 j = 0; j < ogot; j++) IHostName_Release(harr[j]);
                    __FIIterator_1_Windows__CNetworking__CHostName_Release(hit);
                }
                __FIIterable_1_Windows__CNetworking__CHostName_Release(hitbl);
            }
            CHECK(got_domain >= 1);
            CHECK(got_ip >= 1 && (got_v4 >= 1 || got_v6 >= 1));
            __FIVectorView_1_Windows__CNetworking__CHostName_Release(hosts);
        }

        /* GetLanIdentifiers & GetProxyConfigurationAsync */
        __FIVectorView_1_Windows__CNetworking__CConnectivity__CLanIdentifier *lans = NULL;
        CHECK(INetworkInformationStatics_GetLanIdentifiers(ni, &lans) == S_OK && lans != NULL);
        if (lans) {
            UINT32 lsz = 99;
            CHECK(__FIVectorView_1_Windows__CNetworking__CConnectivity__CLanIdentifier_get_Size(lans, &lsz) == S_OK && lsz == 0);
            __FIVectorView_1_Windows__CNetworking__CConnectivity__CLanIdentifier_Release(lans);
        }
        __FIAsyncOperation_1_Windows__CNetworking__CConnectivity__CProxyConfiguration *pop = NULL;
        CHECK(INetworkInformationStatics_GetProxyConfigurationAsync(ni, NULL, &pop) == E_INVALIDARG && pop == NULL);

        /* CompletedAsyncObj::put_Completed releasing last ref inside Invoke (H5) + Close/E_POINTER checks (M8) */
        CHECK(INetworkInformationStatics_GetProxyConfigurationAsync(ni, (IUriRuntimeClass *)ni, &pop) == S_OK && pop != NULL);
        if (pop) {
            ProxyDoneHandler pdh = { { &pdh_vtbl }, pop, NULL, Started, 0 };
            CHECK(__FIAsyncOperation_1_Windows__CNetworking__CConnectivity__CProxyConfiguration_put_Completed(pop, &pdh.iface) == S_OK);
            CHECK(pdh.invokes == 1 && pdh.got_status == Completed && pdh.op_to_release == NULL && pdh.cfg != NULL);
            if (pdh.cfg) {
                boolean direct = 0;
                __FIVectorView_1_Windows__CFoundation__CUri *uris = NULL;
                CHECK(IProxyConfiguration_get_CanConnectDirectly(pdh.cfg, &direct) == S_OK && direct == 1);
                CHECK(IProxyConfiguration_get_ProxyUris(pdh.cfg, &uris) == S_OK && uris != NULL);
                if (uris) __FIVectorView_1_Windows__CFoundation__CUri_Release(uris);
                IProxyConfiguration_Release(pdh.cfg);
            }
        }
        pop = NULL;
        CHECK(INetworkInformationStatics_GetProxyConfigurationAsync(ni, (IUriRuntimeClass *)ni, &pop) == S_OK && pop != NULL);
        if (pop) {
            CHECK(__FIAsyncOperation_1_Windows__CNetworking__CConnectivity__CProxyConfiguration_GetResults(pop, NULL) == E_POINTER);
            IAsyncInfo *ai = NULL;
            CHECK(IUnknown_QueryInterface((IUnknown *)pop, &IID_IAsyncInfo, (void **)&ai) == S_OK && ai != NULL);
            if (ai) {
                CHECK(IAsyncInfo_Close(ai) == S_OK);
                IAsyncInfo_Release(ai);
            }
            IProxyConfiguration *cfg = (IProxyConfiguration *)(uintptr_t)1;
            __FIAsyncOperationCompletedHandler_1_Windows__CNetworking__CConnectivity__CProxyConfiguration *ch = (void *)(uintptr_t)1;
            CHECK(__FIAsyncOperation_1_Windows__CNetworking__CConnectivity__CProxyConfiguration_GetResults(pop, &cfg) == E_ILLEGAL_METHOD_CALL && cfg == NULL);
            CHECK(__FIAsyncOperation_1_Windows__CNetworking__CConnectivity__CProxyConfiguration_get_Completed(pop, &ch) == E_ILLEGAL_METHOD_CALL && ch == NULL);
            __FIAsyncOperation_1_Windows__CNetworking__CConnectivity__CProxyConfiguration_Release(pop);
        }

        /* GetSortedEndpointPairs propagates iterator failure (M10) */
        __FIVectorView_1_Windows__CNetworking__CEndpointPair *sorted = (void *)(uintptr_t)1;
        CHECK(INetworkInformationStatics_GetSortedEndpointPairs(ni, &bad_ep_ib, HostNameSortOptions_None, &sorted) == E_FAIL && sorted == NULL);

        /* add_NetworkStatusChanged / remove_NetworkStatusChanged */
        EventRegistrationToken tok = { 0 };
        CHECK(INetworkInformationStatics_add_NetworkStatusChanged(ni, NULL, &tok) == E_INVALIDARG);
        CHECK(INetworkInformationStatics_add_NetworkStatusChanged(ni, &netstat_sink, NULL) == E_POINTER);
        CHECK(INetworkInformationStatics_add_NetworkStatusChanged(ni, &netstat_sink, &tok) == S_OK && tok.value != 0);
        CHECK(INetworkInformationStatics_remove_NetworkStatusChanged(ni, tok) == S_OK);
        EventRegistrationToken bogus_tok = { 999999 };
        CHECK(INetworkInformationStatics_remove_NetworkStatusChanged(ni, bogus_tok) == S_OK);

        INetworkInformationStatics_Release(ni);
    }

    FreeLibrary(hcb);
}

/* ------------------------------------------------------------------ carrier changes (tests/netcarrier.sh) */

static char dir[MAX_PATH];
static void signal_file(const char *name)
{
    char p[MAX_PATH]; snprintf(p, sizeof p, "%s\\%s", dir, name);
    HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    CloseHandle(h);
}
static int wait_file(const char *name)
{
    char p[MAX_PATH]; snprintf(p, sizeof p, "%s\\%s", dir, name);
    for (int k = 0; k < 1500; k++) { if (GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES) return 1; Sleep(20); }
    printf("FAIL: the script did not answer (%s)\n", name); fails++;
    return 0;
}
static volatile LONG if_changes; static volatile LONG if_index_seen;
static HANDLE if_event;
static DWORD tvc0_index;
static void WINAPI on_if(PVOID ctx, PMIB_IPINTERFACE_ROW row, MIB_NOTIFICATION_TYPE type)
{
    (void)ctx;
    if (type == MibParameterNotification && row && row->InterfaceIndex == tvc0_index) { InterlockedIncrement(&if_index_seen); SetEvent(if_event); }
    InterlockedIncrement(&if_changes);
}
struct armed { OVERLAPPED addr, sio; HANDLE haddr; SOCKET s; };
static void arm(struct armed *a)
{
    memset(a, 0, sizeof *a);
    a->addr.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    a->sio.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(NotifyAddrChange(&a->haddr, &a->addr) == ERROR_IO_PENDING);
    a->s = WSASocketW(AF_INET, SOCK_DGRAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED);
    DWORD ret;
    CHECK(WSAIoctl(a->s, SIO_ADDRESS_LIST_CHANGE, NULL, 0, NULL, 0, &ret, &a->sio, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING);
}
static void disarm(struct armed *a)
{
    CancelIPChangeNotify(&a->addr);
    closesocket(a->s);
    CloseHandle(a->addr.hEvent); CloseHandle(a->sio.hEvent);
}
/* the view in each state: tvc0 connected (carrier) or not, the Internet through it (default route) or not; tvd0 always */
static void check_state(INetworkListManager *m, int carrier, int internet)
{
    IP_ADAPTER_ADDRESSES *aa = adapters();
    IP_ADAPTER_ADDRESSES *c = adapter_indexed(aa, if_nametoindex("tvc0")), *d = adapter_indexed(aa, if_nametoindex("tvd0"));
    CHECK(c && d);
    if (!c || c->OperStatus != (carrier ? IfOperStatusUp : IfOperStatusDown))   /* what the adapters looked like */
        for (IP_ADAPTER_ADDRESSES *a = aa; a; a = a->Next) printf("adapter %ls type %lu oper %d\n", a->FriendlyName, a->IfType, a->OperStatus);
    if (c) CHECK(c->OperStatus == (carrier ? IfOperStatusUp : IfOperStatusDown));
    if (d) CHECK(d->OperStatus == IfOperStatusUp);
    free(aa);
    /* bug: an adapter without a carrier had its addresses in SIO_ADDRESS_LIST_QUERY and the NLA list */
    CHECK(address_listed("10.1.2.3") == 1);
    CHECK(address_listed("10.9.8.7") == carrier);
    int inet = -1, r = nla_listed("tvd0", &inet);
    if (r != 1 || inet != NLA_INTERNET_NO) printf("NLA tvd0: %d, internet %d\n", r, inet);
    CHECK(r == 1 && inet == NLA_INTERNET_NO);
    inet = -1;
    CHECK(nla_listed("tvc0", &inet) == carrier);
    if (carrier) CHECK(inet == (internet ? NLA_INTERNET_YES : NLA_INTERNET_NO));
    /* NLM: tvd0 a subnet, tvc0 the Internet when it has a carrier and the default route */
    NLM_CONNECTIVITY want = NLM_CONNECTIVITY_IPV4_SUBNET | NLM_CONNECTIVITY_IPV6_NOTRAFFIC | (internet ? NLM_CONNECTIVITY_IPV4_INTERNET : 0);
    NLM_CONNECTIVITY got = connectivity(m);
    if (got != want) printf("connectivity %#x, expected %#x\n", (unsigned)got, (unsigned)want);
    CHECK(got == want);
    VARIANT_BOOL b = 7;
    CHECK(INetworkListManager_IsConnectedToInternet(m, &b) == S_OK && b == (internet ? VARIANT_TRUE : VARIANT_FALSE));
    CHECK(count_networks(m, NLM_ENUM_NETWORK_CONNECTED) == 1 + 2 * carrier);   /* tvc1 has the carrier too */
    sensapi(1);   /* tvd0 is up either way */
}
/* a single-threaded apartment that subscribes and pumps messages until sta_stop */
static DWORD WINAPI sta_thread(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    sta_tid = GetCurrentThreadId();
    INetworkListManager *m = manager();
    IConnectionPointContainer *cpc = NULL; IConnectionPoint *cp = NULL; DWORD cookie = 0;
    if (m) INetworkListManager_QueryInterface(m, &IID_IConnectionPointContainer, (void **)&cpc);
    CHECK(cpc && IConnectionPointContainer_FindConnectionPoint(cpc, &IID_INetworkListManagerEvents, &cp) == S_OK);
    CHECK(cp && IConnectionPoint_Advise(cp, (IUnknown *)&ssink, &cookie) == S_OK);
    SetEvent(sta_ready);
    MSG msg;
    while (MsgWaitForMultipleObjects(1, &sta_stop, FALSE, INFINITE, QS_ALLINPUT) != WAIT_OBJECT_0)
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    if (cp) { CHECK(IConnectionPoint_Unadvise(cp, cookie) == S_OK); IConnectionPoint_Release(cp); }
    if (cpc) IConnectionPointContainer_Release(cpc);
    if (m) INetworkListManager_Release(m);
    CoUninitialize();
    return 0;
}
static void carrier(void)
{
    const NLM_CONNECTIVITY subnet = NLM_CONNECTIVITY_IPV4_SUBNET | NLM_CONNECTIVITY_IPV6_NOTRAFFIC;
    tvc0_index = if_nametoindex("tvc0");
    CHECK(tvc0_index != 0);
    conn_event = CreateEventA(NULL, FALSE, FALSE, NULL);
    csink_event = CreateEventA(NULL, FALSE, FALSE, NULL);
    if_event = CreateEventA(NULL, FALSE, FALSE, NULL);
    sta_event = CreateEventA(NULL, FALSE, FALSE, NULL);
    sta_ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    sta_stop = CreateEventA(NULL, TRUE, FALSE, NULL);
    INetworkListManager *m = manager();
    if (!m) return;
    check_state(m, 0, 0);
    IConnectionPointContainer *cpc = NULL; IConnectionPoint *cp = NULL, *ccp = NULL; DWORD cookie = 0, ccookie = 0;
    INetworkListManager_QueryInterface(m, &IID_IConnectionPointContainer, (void **)&cpc);
    CHECK(cpc && IConnectionPointContainer_FindConnectionPoint(cpc, &IID_INetworkListManagerEvents, &cp) == S_OK);
    CHECK(cpc && IConnectionPointContainer_FindConnectionPoint(cpc, &IID_INetworkConnectionEvents, &ccp) == S_OK);
    CHECK(cp && IConnectionPoint_Advise(cp, (IUnknown *)&sink, &cookie) == S_OK);
    CHECK(ccp && IConnectionPoint_Advise(ccp, (IUnknown *)&csink, &ccookie) == S_OK);
    HANDLE sta = CreateThread(NULL, 0, sta_thread, NULL, 0, NULL);
    CHECK(WaitForSingleObject(sta_ready, 10000) == WAIT_OBJECT_0);
    HANDLE sub = NULL;
    CHECK(NotifyIpInterfaceChange(AF_INET, on_if, NULL, FALSE, &sub) == NO_ERROR);
    struct armed a; arm(&a);

    /* 1. a link change that is no change of state (an alias) and an address lifetime refresh: nothing fires
     *    (bug: every RTM_NEWLINK and RTM_NEWADDR completed NotifyAddrChange and SIO_ADDRESS_LIST_CHANGE; wireless
     *    links and IPv6 router advertisements send them all the time) */
    signal_file("ready1");
    if (wait_file("alias")) {
        Sleep(500);
        CHECK(WaitForSingleObject(a.addr.hEvent, 0) == WAIT_TIMEOUT);
        CHECK(WaitForSingleObject(a.sio.hEvent, 0) == WAIT_TIMEOUT);
        CHECK(if_changes == 0 && conn_changes == 0);
    }

    /* 2. carrier on, no default route yet: every API sees it, promptly, and each notification fires; the
     *    connectivity (a subnet already) does not change */
    signal_file("up");
    CHECK(WaitForSingleObject(a.addr.hEvent, 10000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(a.sio.hEvent, 10000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(csink_event, 10000) == WAIT_OBJECT_0 && connection_changes >= 1);
    /* bug: the callback named the last interface, not the one that changed */
    CHECK(WaitForSingleObject(if_event, 10000) == WAIT_OBJECT_0 && if_index_seen >= 1);
    check_state(m, 1, 0);
    CHECK(conn_changes == 0);
    disarm(&a);

    /* 3. the default route comes after the address (DHCP, SLAAC): the Internet (bug: route changes sent no NLM
     *    event, so a program started before the network stayed offline). The STA hears it on its own thread
     *    through its message loop, the MTA on another thread (bug: both on IP Helper's monitor thread) */
    signal_file("route");
    CHECK(WaitForSingleObject(conn_event, 10000) == WAIT_OBJECT_0);
    if (last_conn != (LONG)(subnet | NLM_CONNECTIVITY_IPV4_INTERNET)) printf("ConnectivityChanged %#lx\n", last_conn);
    CHECK(conn_changes == 1 && last_conn == (LONG)(subnet | NLM_CONNECTIVITY_IPV4_INTERNET));
    CHECK(WaitForSingleObject(sta_event, 10000) == WAIT_OBJECT_0);
    CHECK(sta_last == (LONG)(subnet | NLM_CONNECTIVITY_IPV4_INTERNET));
    if (sta_cb_tid != sta_tid) printf("STA sink called on thread %lu, the STA is %lu\n", sta_cb_tid, sta_tid);
    CHECK(sta_cb_tid == sta_tid);
    CHECK(mta_cb_tid && mta_cb_tid != GetCurrentThreadId() && mta_cb_tid != sta_tid);
    check_state(m, 1, 1);

    /* 4. carrier off again */
    arm(&a);
    LONG before = conn_changes;
    InterlockedExchange(&if_index_seen, 0); ResetEvent(if_event);
    signal_file("down");
    CHECK(WaitForSingleObject(a.addr.hEvent, 10000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(a.sio.hEvent, 10000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(conn_event, 10000) == WAIT_OBJECT_0);
    CHECK(conn_changes == before + 1 && last_conn == (LONG)subnet);
    CHECK(WaitForSingleObject(if_event, 10000) == WAIT_OBJECT_0 && if_index_seen >= 1);
    CHECK(WaitForSingleObject(sta_event, 10000) == WAIT_OBJECT_0 && sta_last == (LONG)subnet && sta_cb_tid == sta_tid);
    check_state(m, 0, 0);
    disarm(&a);

    SetEvent(sta_stop);
    CHECK(WaitForSingleObject(sta, 10000) == WAIT_OBJECT_0);
    CloseHandle(sta);
    CancelMibChangeNotify2(sub);
    if (cp) { CHECK(IConnectionPoint_Unadvise(cp, cookie) == S_OK); IConnectionPoint_Release(cp); }
    if (ccp) { CHECK(IConnectionPoint_Unadvise(ccp, ccookie) == S_OK); IConnectionPoint_Release(ccp); }
    if (cpc) IConnectionPointContainer_Release(cpc);
    INetworkListManager_Release(m);
    signal_file("done");
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    WSADATA d; WSAStartup(MAKEWORD(2, 2), &d);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (argc > 2 && !strcmp(argv[1], "carrier")) {
        snprintf(dir, sizeof dir, "%s", argv[2]);
        carrier();
        if (!fails) printf("NETCARRIER OK\n");
    } else {
        api();
        if (!fails) printf("NETPROFM OK\n");
    }
    CoUninitialize();
    return fails ? 1 : 0;
}
