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
static IP_ADAPTER_ADDRESSES *adapter_named(IP_ADAPTER_ADDRESSES *aa, const WCHAR *name)
{
    for (; aa; aa = aa->Next) if (!wcscmp(aa->FriendlyName, name)) return aa;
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
    /* shorter than the header: WSAEINVAL and 0; a header without room for the addresses: WSAEFAULT and the size */
    ret = 0xdeadbeef;
    CHECK(WSAIoctl(s, SIO_ADDRESS_LIST_QUERY, NULL, 0, buf, 2, &ret, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL && ret == 0);
    ret = 0;
    CHECK(WSAIoctl(s, SIO_ADDRESS_LIST_QUERY, NULL, 0, buf, v4 ? sizeof(void *) : 0, &ret, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && ret == need);
    closesocket(s);
    free(aa);
    INetworkListManager_Release(m);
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
    IP_ADAPTER_ADDRESSES *c = adapter_named(aa, L"tvc0"), *d = adapter_named(aa, L"tvd0");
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
