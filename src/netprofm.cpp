/*
 * Network List Manager (netprofm: CLSID_NetworkListManager): the networks and connections the machine is
 * connected to, connectivity and its change events, which launchers and games ask before going online.
 *
 * One network and one connection per connected adapter (up with a carrier, src/netlist.h), the same state
 * iphlpapi, NLA and SIO_ADDRESS_LIST_QUERY report. The network's name is the adapter's; its ID and the
 * connection's ID are derived from the adapter GUID, so they are stable. Disconnected networks (Windows:
 * remembered profiles) are not kept. Events come from IP Helper's netlink monitor (no polling) on its
 * Windows thread: ConnectivityChanged, NetworkAdded/Deleted/ConnectivityChanged and
 * NetworkConnectionConnectivityChanged. As on Windows an STA's sink is called on its thread through its
 * message loop (orpc's apartment queue, in order); other sinks on the monitor thread.
 * INetworkCostManager reports an unrestricted network.
 */
#include "titania.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/unwind_undo.h"
#include "com.h"
#include "oleauto.h"
#include "netlist.h"
#include "orpc.h"
#include "snap_enum.h"
#include <time.h>
#include <new>
#include <string>
#include <vector>

#define CONNECT_E_NOCONNECTION ((HRESULT)0x80040200)
#define CONNECT_E_CANNOTCONNECT ((HRESULT)0x80040202)
#define CLASS_E_CLASSNOTAVAILABLE ((HRESULT)0x80040111)

namespace nlm {
using tt::IUnknown;
TT_GUID(CLSID_NetworkListManager, 0xdcb00c01, 0x570f, 0x4a9b, 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b);
TT_GUID(IID_INetworkListManager, 0xdcb00000, 0x570f, 0x4a9b, 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b);
TT_GUID(IID_INetworkListManagerEvents, 0xdcb00001, 0x570f, 0x4a9b, 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b);
TT_GUID(IID_INetwork, 0xdcb00002, 0x570f, 0x4a9b, 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b);
TT_GUID(IID_IEnumNetworks, 0xdcb00003, 0x570f, 0x4a9b, 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b);
TT_GUID(IID_INetworkEvents, 0xdcb00004, 0x570f, 0x4a9b, 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b);
TT_GUID(IID_INetworkConnection, 0xdcb00005, 0x570f, 0x4a9b, 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b);
TT_GUID(IID_IEnumNetworkConnections, 0xdcb00006, 0x570f, 0x4a9b, 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b);
TT_GUID(IID_INetworkConnectionEvents, 0xdcb00007, 0x570f, 0x4a9b, 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b);
TT_GUID(IID_INetworkCostManager, 0xdcb00008, 0x570f, 0x4a9b, 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b);
TT_GUID(IID_INetworkCostManagerEvents, 0xdcb00009, 0x570f, 0x4a9b, 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b);
TT_GUID(IID_IDispatch_nlm, 0x00020400, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IConnectionPointContainer_nlm, 0xB196B284, 0xBAB4, 0x101A, 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
TT_GUID(IID_IConnectionPoint_nlm, 0xB196B286, 0xBAB4, 0x101A, 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
TT_GUID(IID_IEnumConnectionPoints_nlm, 0xB196B285, 0xBAB4, 0x101A, 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
TT_GUID(IID_IEnumConnections_nlm, 0xB196B287, 0xBAB4, 0x101A, 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
TT_GUID(IID_IEnumVARIANT_nlm, 0x00020404, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

struct INetwork;
struct INetworkConnection;
struct IEnumNetworks;
struct IEnumNetworkConnections;
struct INetworkListManager : IDispatch {
    virtual HRESULT WINAPI GetNetworks(int flags, IEnumNetworks **out) = 0;
    virtual HRESULT WINAPI GetNetwork(GUID id, INetwork **out) = 0;
    virtual HRESULT WINAPI GetNetworkConnections(IEnumNetworkConnections **out) = 0;
    virtual HRESULT WINAPI GetNetworkConnection(GUID id, INetworkConnection **out) = 0;
    virtual HRESULT WINAPI IsConnectedToInternet(VARIANT_BOOL *b) = 0;
    virtual HRESULT WINAPI IsConnected(VARIANT_BOOL *b) = 0;
    virtual HRESULT WINAPI GetConnectivity(int *c) = 0;
    virtual HRESULT WINAPI SetSimulatedProfileInfo(void *info) = 0;
    virtual HRESULT WINAPI ClearSimulatedProfileInfo() = 0;
};
struct INetwork : IDispatch {
    virtual HRESULT WINAPI GetName(BSTR *name) = 0;
    virtual HRESULT WINAPI SetName(BSTR name) = 0;
    virtual HRESULT WINAPI GetDescription(BSTR *d) = 0;
    virtual HRESULT WINAPI SetDescription(BSTR d) = 0;
    virtual HRESULT WINAPI GetNetworkId(GUID *id) = 0;
    virtual HRESULT WINAPI GetDomainType(int *t) = 0;
    virtual HRESULT WINAPI GetNetworkConnections(IEnumNetworkConnections **out) = 0;
    virtual HRESULT WINAPI GetTimeCreatedAndConnected(DWORD *cl, DWORD *ch, DWORD *ol, DWORD *oh) = 0;
    virtual HRESULT WINAPI get_IsConnectedToInternet(VARIANT_BOOL *b) = 0;
    virtual HRESULT WINAPI get_IsConnected(VARIANT_BOOL *b) = 0;
    virtual HRESULT WINAPI GetConnectivity(int *c) = 0;
    virtual HRESULT WINAPI GetCategory(int *c) = 0;
    virtual HRESULT WINAPI SetCategory(int c) = 0;
};
struct INetworkConnection : IDispatch {
    virtual HRESULT WINAPI GetNetwork(INetwork **out) = 0;
    virtual HRESULT WINAPI get_IsConnectedToInternet(VARIANT_BOOL *b) = 0;
    virtual HRESULT WINAPI get_IsConnected(VARIANT_BOOL *b) = 0;
    virtual HRESULT WINAPI GetConnectivity(int *c) = 0;
    virtual HRESULT WINAPI GetConnectionId(GUID *id) = 0;
    virtual HRESULT WINAPI GetAdapterId(GUID *id) = 0;
    virtual HRESULT WINAPI GetDomainType(int *t) = 0;
};
template <class T> struct IEnumOf : IDispatch {
    virtual HRESULT WINAPI get__NewEnum(IUnknown **out) = 0;
    virtual HRESULT WINAPI Next(ULONG n, T **out, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumOf **out) = 0;
};
struct IEnumNetworks : IEnumOf<INetwork> {};
struct IEnumNetworkConnections : IEnumOf<INetworkConnection> {};
struct INetworkCostManager : IUnknown {
    virtual HRESULT WINAPI GetCost(DWORD *cost, void *dest) = 0;
    virtual HRESULT WINAPI GetDataPlanStatus(void *status, void *dest) = 0;
    virtual HRESULT WINAPI SetDestinationAddresses(UINT n, void *list, VARIANT_BOOL append) = 0;
};
struct IConnectionPoint;
struct IConnectionPointContainer : IUnknown {
    virtual HRESULT WINAPI EnumConnectionPoints(IUnknown **out) = 0;
    virtual HRESULT WINAPI FindConnectionPoint(const GUID &iid, IConnectionPoint **out) = 0;
};
struct IConnectionPoint : IUnknown {
    virtual HRESULT WINAPI GetConnectionInterface(GUID *iid) = 0;
    virtual HRESULT WINAPI GetConnectionPointContainer(IConnectionPointContainer **out) = 0;
    virtual HRESULT WINAPI Advise(IUnknown *sink, DWORD *cookie) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD cookie) = 0;
    virtual HRESULT WINAPI EnumConnections(IUnknown **out) = 0;
};
/* the applications' sinks (called by Titania: not in an anonymous namespace) */
struct INetworkListManagerEvents : IUnknown {
    virtual HRESULT WINAPI ConnectivityChanged(int c) = 0;
};
struct INetworkEvents : IUnknown {
    virtual HRESULT WINAPI NetworkAdded(GUID id) = 0;
    virtual HRESULT WINAPI NetworkDeleted(GUID id) = 0;
    virtual HRESULT WINAPI NetworkConnectivityChanged(GUID id, int c) = 0;
    virtual HRESULT WINAPI NetworkPropertyChanged(GUID id, int flags) = 0;
};
struct INetworkConnectionEvents : IUnknown {
    virtual HRESULT WINAPI NetworkConnectionConnectivityChanged(GUID id, int c) = 0;
    virtual HRESULT WINAPI NetworkConnectionPropertyChanged(GUID id, int flags) = 0;
};
}   // namespace nlm

using namespace nlm;
long tt_com_apartment(void);   /* misc.cpp */

namespace {

#define DISPATCH_INFO_STUBS                                                                                                  \
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n) return E_POINTER; *n = 0; return S_OK; }                      \
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { if (ti) *ti = nullptr; return E_NOTIMPL; }             \
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWNNAME; }
#define DISPATCH_STUBS                                                                                                       \
    DISPATCH_INFO_STUBS                                                                                                      \
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }

} // namespace

namespace {
using namespace tt_snap;

GUID derived(const uint8_t *adapter, uint8_t salt)   /* a network or connection ID: the adapter GUID, marked */
{
    GUID g; memcpy(&g, adapter, 16);
    g.d4[7] ^= salt; g.d4[6] ^= 0x4e;
    return g;
}
GUID network_id(const tt_netlist_if &i) { return derived(i.guid, 0x01); }
GUID connection_id(const tt_netlist_if &i) { return derived(i.guid, 0x02); }
unsigned total(const std::vector<tt_netlist_if> &l)
{
    unsigned c = 0;
    for (const tt_netlist_if &i : l) c |= i.connectivity;
    return c;
}
VARIANT_BOOL vb(bool b) { return b ? VARIANT_TRUE : VARIANT_FALSE; }
uint64_t filetime_now() { return tt_now_ft100(); }

class Network;
class Connection final : public tt::Com<Connection, INetworkConnection> {
public:
    tt_netlist_if i;
    explicit Connection(const tt_netlist_if &n) : i(n) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_nlm, &IID_INetworkConnection }); }
    DISPATCH_STUBS
    HRESULT WINAPI GetNetwork(INetwork **out) override;
    HRESULT WINAPI get_IsConnectedToInternet(VARIANT_BOOL *b) override { if (!b) return E_POINTER; *b = vb(i.connectivity & TT_NLM_INTERNET); return S_OK; }
    HRESULT WINAPI get_IsConnected(VARIANT_BOOL *b) override { if (!b) return E_POINTER; *b = VARIANT_TRUE; return S_OK; }
    HRESULT WINAPI GetConnectivity(int *c) override { if (!c) return E_POINTER; *c = (int)i.connectivity; return S_OK; }
    HRESULT WINAPI GetConnectionId(GUID *id) override { if (!id) return E_POINTER; *id = connection_id(i); return S_OK; }
    HRESULT WINAPI GetAdapterId(GUID *id) override { if (!id) return E_POINTER; memcpy(id, i.guid, 16); return S_OK; }
    HRESULT WINAPI GetDomainType(int *t) override { if (!t) return E_POINTER; *t = 0 /* NLM_DOMAIN_TYPE_NON_DOMAIN_NETWORK */; return S_OK; }
};

template <class T, class Item, class Elem> class Enum final : public tt::Com<Enum<T, Item, Elem>, T> {
    std::vector<tt_netlist_if> l_; size_t pos_ = 0;
    const GUID *iid_;
public:
    Enum(std::vector<tt_netlist_if> l, const GUID *iid) : l_(static_cast<std::vector<tt_netlist_if> &&>(l)), iid_(iid) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return this->qi(iid, out, { &IID_IDispatch_nlm, iid_ }); }
    DISPATCH_INFO_STUBS
    /* an IEnumVARIANT of the items (VT_DISPATCH): .NET's foreach over the tlbimp'd IEnumerable (bug: E_NOTIMPL
     * threw a COMException) */
    HRESULT WINAPI get__NewEnum(IUnknown **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        std::vector<VARIANT> v;
        for (const tt_netlist_if &i : l_) {
            Elem *el = new (std::nothrow) Elem(i);
            if (!el) {
                for (VARIANT &x : v) x.pdispVal->Release();
                return E_OUTOFMEMORY;
            }
            VARIANT x; tt_VariantInit(&x); x.vt = VT_DISPATCH; x.pdispVal = el; v.push_back(x);
        }
        *out = new (std::nothrow) SnapEnum<VARIANT>(v, &IID_IEnumVARIANT_nlm);
        for (VARIANT &x : v) x.pdispVal->Release();
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (id != -4 /* DISPID_NEWENUM */ || !(flags & 3 /* DISPATCH_METHOD | DISPATCH_PROPERTYGET */)) return DISP_E_MEMBERNOTFOUND;
        IUnknown *u = nullptr;
        HRESULT hr = get__NewEnum(&u);
        if (hr < 0) return hr;
        if (!res) { u->Release(); return S_OK; }
        tt_VariantInit(res); res->vt = VT_UNKNOWN; res->punkVal = u;
        return S_OK;
    }
    HRESULT WINAPI Next(ULONG n, Item **out, ULONG *fetched) override
    {
        if (!out) return E_POINTER;
        if (n != 1 && !fetched) return E_INVALIDARG;
        ULONG k = 0;
        for (; k < n && pos_ < l_.size(); k++, pos_++) {
            out[k] = new (std::nothrow) Elem(l_[pos_]);
            if (!out[k]) {
                for (ULONG j = 0; j < k; j++) { out[j]->Release(); out[j] = nullptr; }
                for (ULONG j = k + 1; j < n; j++) out[j] = nullptr;
                pos_ -= k;
                if (fetched) *fetched = 0;
                return E_OUTOFMEMORY;
            }
        }
        for (ULONG j = k; j < n; j++) out[j] = nullptr;
        if (fetched) *fetched = k;
        return k == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        size_t left = l_.size() - pos_;
        pos_ += n < left ? n : left;
        return n <= left ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumOf<Item> **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        Enum *e = new (std::nothrow) Enum(l_, iid_);
        if (!e) return E_OUTOFMEMORY;
        e->pos_ = pos_;
        *out = e;
        return S_OK;
    }
};
typedef Enum<IEnumNetworkConnections, INetworkConnection, Connection> ConnEnum;

class Network final : public tt::Com<Network, INetwork> {
public:
    tt_netlist_if i;
    std::string name, desc;
    int category = 0;   /* NLM_NETWORK_CATEGORY_PUBLIC: a new network's default */
    uint64_t created;
    explicit Network(const tt_netlist_if &n) : i(n), name(n.name), desc(n.name), created(filetime_now()) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_nlm, &IID_INetwork }); }
    DISPATCH_STUBS
    static HRESULT str_out(const std::string &s, BSTR *out) { if (!out) return E_POINTER; tt::U16 w(s.c_str()); *out = tt_SysAllocString(w); return *out ? S_OK : E_OUTOFMEMORY; }
    static HRESULT str_in(BSTR s, std::string &to)
    {
        if (!s) return E_POINTER;
        if (!*s || tt_SysStringLen(s) > 255) return E_INVALIDARG;
        tt::U8 u(s); to = u.c_str();
        return S_OK;
    }
    HRESULT WINAPI GetName(BSTR *out) override { return str_out(name, out); }
    HRESULT WINAPI SetName(BSTR s) override { return str_in(s, name); }
    HRESULT WINAPI GetDescription(BSTR *out) override { return str_out(desc, out); }
    HRESULT WINAPI SetDescription(BSTR s) override { return str_in(s, desc); }
    HRESULT WINAPI GetNetworkId(GUID *id) override { if (!id) return E_POINTER; *id = network_id(i); return S_OK; }
    HRESULT WINAPI GetDomainType(int *t) override { if (!t) return E_POINTER; *t = 0; return S_OK; }
    HRESULT WINAPI GetNetworkConnections(IEnumNetworkConnections **out) override
    {
        if (!out) return E_POINTER;
        *out = new (std::nothrow) ConnEnum(std::vector<tt_netlist_if>{ i }, &IID_IEnumNetworkConnections);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetTimeCreatedAndConnected(DWORD *cl, DWORD *ch, DWORD *ol, DWORD *oh) override
    {
        if (!cl || !ch || !ol || !oh) return E_POINTER;
        *cl = *ol = (DWORD)created; *ch = *oh = (DWORD)(created >> 32);
        return S_OK;
    }
    HRESULT WINAPI get_IsConnectedToInternet(VARIANT_BOOL *b) override { if (!b) return E_POINTER; *b = vb(i.connectivity & TT_NLM_INTERNET); return S_OK; }
    HRESULT WINAPI get_IsConnected(VARIANT_BOOL *b) override { if (!b) return E_POINTER; *b = VARIANT_TRUE; return S_OK; }
    HRESULT WINAPI GetConnectivity(int *c) override { if (!c) return E_POINTER; *c = (int)i.connectivity; return S_OK; }
    HRESULT WINAPI GetCategory(int *c) override { if (!c) return E_POINTER; *c = category; return S_OK; }
    HRESULT WINAPI SetCategory(int c) override { if (c < 0 || c > 2) return E_INVALIDARG; category = c; return S_OK; }
};
HRESULT WINAPI Connection::GetNetwork(INetwork **out) { if (!out) return E_POINTER; *out = new (std::nothrow) Network(i); return *out ? S_OK : E_OUTOFMEMORY; }
typedef Enum<IEnumNetworks, INetwork, Network> NetEnum;

/* ------------------------------------------------------------------ events */

enum { EV_LIST, EV_NETWORK, EV_CONNECTION, EV_COST, EV_KINDS };
const GUID *const event_iids[EV_KINDS] = { &IID_INetworkListManagerEvents, &IID_INetworkEvents, &IID_INetworkConnectionEvents, &IID_INetworkCostManagerEvents };
struct SinkBox {
    LONG refs = 1;
    IUnknown *p;
    explicit SinkBox(IUnknown *u) : p(u) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            IUnknown *u = p;
            delete this;
            tt::com_release_safe(u);
        }
    }
};
struct sink { int kind; SinkBox *box; DWORD cookie; int32_t apt; };   /* apt: the subscriber's (tt_com_apartment) */
pthread_mutex_t ev_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<sink> sinks;
DWORD next_cookie = 1;
bool listening;
std::vector<tt_netlist_if> last;   /* what the sinks last heard */

/* one event for the sinks of a kind */
struct event { int what; GUID id; int c; };   /* what: 0 ConnectivityChanged, 1 NetworkAdded, 2 NetworkDeleted, 3 NetworkConnectivityChanged, 4 NetworkConnectionConnectivityChanged */
struct delivery { SinkBox *box; DWORD cookie; int kind; int32_t apt; std::vector<event> ev; };
bool registered(DWORD cookie)
{
    tt::ScopedLock l(ev_lock);
    for (const sink &k : sinks) if (k.cookie == cookie) return true;
    return false;
}
/* in the sink's apartment: the events, while it stays advised (Unadvise from a call stops the rest) */
void unadvise_ended(DWORD cookie)   /* a sink whose apartment ended without Unadvise */
{
    SinkBox *gone = nullptr;
    {
        tt::ScopedLock l(ev_lock);
        for (size_t j = 0; j < sinks.size(); j++)
            if (sinks[j].cookie == cookie) { gone = sinks[j].box; sinks.erase(sinks.begin() + (long)j); break; }
    }
    if (gone) gone->unpin();
}
void deliver_undo(void *arg)
{
    delivery *d = static_cast<delivery *>(arg);
    SinkBox *box = d->box;
    delete d;
    box->unpin();
}
void deliver(void *arg)
{
    delivery *d = (delivery *)arg;
    tt::UnwindUndo d_undo(d, deliver_undo, false);
    /* queued events of an STA run inside its CoUninitialize too (orpc apartment_ended): Windows drops those
     * calls (RPC_E_DISCONNECTED), and the sink goes (its thread id may come back as another STA's) */
    bool live = d->apt <= 0 || tt_com_apartment() == d->apt;
    if (!live) unadvise_ended(d->cookie);
    for (const event &e : d->ev) {
        if (!live) break;
        if (!registered(d->cookie)) break;
        IUnknown *sink_p = d->box->p;
        switch (e.what) {
        case 0:
            if (tt_probe_com_slots(sink_p, { 3 })) {
                tt::AppCall app;
                ((INetworkListManagerEvents *)sink_p)->ConnectivityChanged(e.c);
            }
            break;
        case 1:
            if (tt_probe_com_slots(sink_p, { 3 })) {
                tt::AppCall app;
                ((INetworkEvents *)sink_p)->NetworkAdded(e.id);
            }
            break;
        case 2:
            if (tt_probe_com_slots(sink_p, { 4 })) {
                tt::AppCall app;
                ((INetworkEvents *)sink_p)->NetworkDeleted(e.id);
            }
            break;
        case 3:
            if (tt_probe_com_slots(sink_p, { 5 })) {
                tt::AppCall app;
                ((INetworkEvents *)sink_p)->NetworkConnectivityChanged(e.id, e.c);
            }
            break;
        case 4:
            if (tt_probe_com_slots(sink_p, { 3 })) {
                tt::AppCall app;
                ((INetworkConnectionEvents *)sink_p)->NetworkConnectionConnectivityChanged(e.id, e.c);
            }
            break;
        }
    }
    d_undo.end();
    SinkBox *box = d->box;
    delete d;
    box->unpin();
}
/* IP Helper's monitor thread: tell the sinks what changed since they last heard */
void on_change(void *)
{
    std::vector<tt_netlist_if> now = tt_netlist_connected();
    std::vector<event> ev[EV_KINDS];
    std::vector<sink> s;
    {
        tt::ScopedLock l(ev_lock);
        std::vector<tt_netlist_if> before;
        before.swap(last); last = now;
        auto find = [](const std::vector<tt_netlist_if> &v, unsigned idx) -> const tt_netlist_if * { for (const tt_netlist_if &i : v) if (i.index == idx) return &i; return nullptr; };
        unsigned t0 = total(before), t1 = total(now);
        if (t0 != t1) ev[EV_LIST].push_back({ 0, {}, (int)t1 });
        for (const tt_netlist_if &i : now) {
            const tt_netlist_if *b = find(before, i.index);
            if (!b) ev[EV_NETWORK].push_back({ 1, network_id(i), 0 });
            if (!b || b->connectivity != i.connectivity) {
                ev[EV_NETWORK].push_back({ 3, network_id(i), (int)i.connectivity });
                ev[EV_CONNECTION].push_back({ 4, connection_id(i), (int)i.connectivity });
            }
        }
        for (const tt_netlist_if &i : before)
            if (!find(now, i.index)) {
                ev[EV_NETWORK].push_back({ 3, network_id(i), 0 });
                ev[EV_NETWORK].push_back({ 2, network_id(i), 0 });
                ev[EV_CONNECTION].push_back({ 4, connection_id(i), 0 });
            }
        for (const sink &k : sinks) if (!ev[k.kind].empty()) { s.push_back(k); k.box->pin(); }
    }
    for (const sink &k : s) {
        delivery *d = new (std::nothrow) delivery{ k.box, k.cookie, k.kind, k.apt, ev[k.kind] };
        if (!d) { k.box->unpin(); continue; }
        if (k.apt <= 0) { deliver(d); continue; }   /* the MTA or no COM: this worker thread, as Windows' */
        if (orpc::apartment_run_async(k.apt, deliver, d)) continue;
        /* the apartment ended without Unadvise: drop the sink */
        delete d;
        k.box->unpin();
        unadvise_ended(k.cookie);
    }
}

class Manager;
class CostManager final : public INetworkCostManager {
    tt::IUnknown *outer_;
public:
    explicit CostManager(tt::IUnknown *o) : outer_(o) {}
    ULONG WINAPI AddRef() override { return outer_->AddRef(); }
    ULONG WINAPI Release() override { return outer_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return outer_->QueryInterface(iid, out);
    }
    HRESULT WINAPI GetCost(DWORD *cost, void *) override
    {
        if (!cost || !tt_mem_writable(cost, sizeof *cost) || !tt_poke(cost, (DWORD)1 /* NLM_CONNECTION_COST_UNRESTRICTED */))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetDataPlanStatus(void *status, void *) override
    {
        if (!status || !tt_mem_writable(status, 56)) return E_POINTER;
        /* NLM_DATAPLAN_STATUS (56 bytes): the adapter, usage, limit, bandwidths and transfer size unknown (no data plan) */
        uint8_t buf[56] = {};
        std::vector<tt_netlist_if> l = tt_netlist_connected();
        if (!l.empty()) memcpy(buf, l[0].guid, 16);
        for (int off : { 16, 28, 32, 36, 48 }) memset(buf + off, 0xFF, 4);   /* NLM_UNKNOWN_DATAPLAN_STATUS */
        return tt_poke_copy(status, buf, sizeof buf) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetDestinationAddresses(UINT n, void *list, VARIANT_BOOL) override { if (n && !list) return E_POINTER; return S_OK; }
};

/* Safe IEnumConnections over pinned SinkBox entries: no guest COM calls in ctor,
 * and every guest AddRef/Release is probed and wrapped in tt::AppCall. */
struct ConnSnapEnum final : tt::Com<ConnSnapEnum, IEnumBase<CONNECTDATA_>> {
    struct Entry { SinkBox *box; DWORD cookie; };
    std::vector<Entry> items;
    ULONG at = 0;
    ConnSnapEnum() = default;
    ~ConnSnapEnum()
    {
        for (const Entry &e : items) e.box->unpin();
    }
    HRESULT WINAPI QueryInterface(const GUID &i, void **out) override { return this->qi(i, out, { &IID_IEnumConnections_nlm }); }
    HRESULT WINAPI Next(ULONG n, CONNECTDATA_ *out, ULONG *got) override
    {
        if (!out) return E_POINTER;
        if (n != 1 && !got) return E_INVALIDARG;
        const ULONG base = at < (ULONG)items.size() ? at : (ULONG)items.size();
        const ULONG left = (ULONG)items.size() - base, todo = n < left ? n : left;
        if (!tt_probe_write_array(out, todo, sizeof(CONNECTDATA_)) || (got && !tt_mem_writable(got, sizeof *got)))
            return E_POINTER;
        struct Rollback { ConnSnapEnum *self; ULONG base; ULONG count; ULONG rel_idx; };
        auto *rb = new (std::nothrow) Rollback{ this, base, 0, 0 };
        if (!rb) return E_OUTOFMEMORY;
        this->AddRef();
        tt::UnwindUndo undo(rb, [](void *p) {
            auto *r = static_cast<Rollback *>(p);
            auto *self = r->self;
            while (r->rel_idx < r->count) {
                ULONG j = r->rel_idx++;
                tt::com_release_safe(self->items[r->base + j].box->p);
            }
            delete r;
            self->Release();
        }, false);
        auto fail_rollback = [&](HRESULT hr) -> HRESULT {
            while (rb->rel_idx < rb->count) {
                ULONG j = rb->rel_idx++;
                tt::com_release_safe(items[rb->base + j].box->p);
            }
            undo.end();
            delete rb;
            if (got) { ULONG zero = 0; (void)tt_poke_copy(got, &zero, sizeof zero); }
            this->Release();
            return hr;
        };
        for (ULONG k = 0; k < todo; k++) {
            const Entry &e = items[rb->base + k];
            if (!tt::com_addref_safe(e.box->p)) return fail_rollback((HRESULT)0x8000FFFF /* E_UNEXPECTED */);
            rb->count++;
            CONNECTDATA_ cd{ e.box->p, e.cookie };
            if (!tt_poke_copy(out + k, &cd, sizeof(cd))) return fail_rollback(E_POINTER);
        }
        if (got && !tt_poke_copy(got, &rb->count, sizeof rb->count)) return fail_rollback(E_POINTER);
        undo.end();
        const ULONG next_at = rb->base + rb->count;
        const HRESULT hr = rb->count == n ? S_OK : S_FALSE;
        delete rb;
        at = next_at <= (ULONG)items.size() ? next_at : (ULONG)items.size();
        this->Release();
        return hr;
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        const ULONG cur = at < (ULONG)items.size() ? at : (ULONG)items.size();
        const ULONG left = (ULONG)items.size() - cur;
        at = cur + (n < left ? n : left);
        return n <= left ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Reset() override { at = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumBase<CONNECTDATA_> **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        auto *c = new (std::nothrow) ConnSnapEnum();
        if (!c) return E_OUTOFMEMORY;
        c->items.reserve(items.size());
        for (const Entry &e : items) { e.box->pin(); c->items.push_back(e); }
        c->at = at;
        *out = c;
        return S_OK;
    }
};

class Container;
class Point final : public IConnectionPoint {
    tt::IUnknown *outer_; int kind_;
public:
    Point(tt::IUnknown *o, int kind) : outer_(o), kind_(kind) {}
    ULONG WINAPI AddRef() override { return outer_->AddRef(); }
    ULONG WINAPI Release() override { return outer_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        if (*p == IID_IUnknown || *p == IID_IConnectionPoint_nlm) {
            AddRef();
            *out = static_cast<IConnectionPoint *>(this);
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetConnectionInterface(GUID *iid) override { if (!iid) return E_POINTER; *iid = *event_iids[kind_]; return S_OK; }
    HRESULT WINAPI GetConnectionPointContainer(IConnectionPointContainer **out) override
    {
        if (!out) return E_POINTER;
        return outer_->QueryInterface(IID_IConnectionPointContainer_nlm, (void **)out);
    }
    HRESULT WINAPI Advise(tt::IUnknown *s, DWORD *cookie) override
    {
        if (cookie) {
            DWORD zero = 0;
            if (!tt_poke_copy(cookie, &zero, sizeof zero)) return E_POINTER;
        }
        if (!s || !cookie) return E_POINTER;
        if (!tt_probe_com_slots(s, {})) return CONNECT_E_CANNOTCONNECT;
        tt::CallRefs refs;
        outer_->AddRef();
        refs.hold(outer_, [](void *x) { static_cast<tt::IUnknown *>(x)->Release(); });
        GUID *giid = static_cast<GUID *>(tt_heap_alloc(sizeof(GUID), false));
        if (!giid) return E_OUTOFMEMORY;
        *giid = *event_iids[kind_];
        refs.hold(giid, tt_heap_free);
        tt::IUnknown *p = nullptr;
        HRESULT qhr;
        {
            tt::AppCall app;
            qhr = s->QueryInterface(*giid, (void **)&p);
        }
        refs.undo(giid);
        if (qhr < 0 || !p) return CONNECT_E_CANNOTCONNECT;
        refs.hold(p, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
        if (!tt_probe_com_slots(p, {})) return CONNECT_E_CANNOTCONNECT;
        int32_t apt = (int32_t)tt_com_apartment();
        if (apt > 0) orpc::prepare_apartment();   /* its thread receives the events through its message loop */
        SinkBox *box = new (std::nothrow) SinkBox(p);
        if (!box) return E_OUTOFMEMORY;
        refs.give(p);
        DWORD assigned = 0;
        bool start;
        {
            tt::ScopedLock l(ev_lock);
            start = !listening; listening = true;
            if (start) last = tt_netlist_connected();   /* the state the sink knows: changes from here on */
            assigned = next_cookie++;
            sinks.push_back({ kind_, box, assigned, apt });
        }
        if (start) tt_iphlp_listen(on_change, nullptr);
        if (!tt_poke_copy(cookie, &assigned, sizeof assigned)) {
            unadvise_ended(assigned);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI Unadvise(DWORD cookie) override
    {
        SinkBox *box = nullptr;
        {
            tt::ScopedLock l(ev_lock);
            for (size_t k = 0; k < sinks.size(); k++)
                if (sinks[k].cookie == cookie && sinks[k].kind == kind_) { box = sinks[k].box; sinks.erase(sinks.begin() + (long)k); break; }
        }
        if (!box) return CONNECT_E_NOCONNECTION;
        box->unpin();
        return S_OK;
    }
    HRESULT WINAPI EnumConnections(tt::IUnknown **out) override
    {
        if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
        auto *en = new (std::nothrow) ConnSnapEnum();
        if (!en) return E_OUTOFMEMORY;
        {
            tt::ScopedLock l(ev_lock);
            for (const sink &k : sinks) if (k.kind == kind_) { k.box->pin(); en->items.push_back({ k.box, k.cookie }); }
        }
        *out = en;
        return S_OK;
    }
};
class Container final : public IConnectionPointContainer {
    tt::IUnknown *outer_;
    Point pts_[EV_KINDS];
public:
    explicit Container(tt::IUnknown *o)
        : outer_(o), pts_{ Point(o, EV_LIST), Point(o, EV_NETWORK), Point(o, EV_CONNECTION), Point(o, EV_COST) } {}
    ULONG WINAPI AddRef() override { return outer_->AddRef(); }
    ULONG WINAPI Release() override { return outer_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return outer_->QueryInterface(iid, out);
    }
    HRESULT WINAPI EnumConnectionPoints(tt::IUnknown **out) override
    {
        if (!out) return E_POINTER;
        std::vector<tt::IUnknown *> v;
        for (int k = 0; k < EV_KINDS; k++) v.push_back(&pts_[k]);
        *out = new (std::nothrow) SnapEnum<tt::IUnknown *>(v, &IID_IEnumConnectionPoints_nlm);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI FindConnectionPoint(const GUID &iid, IConnectionPoint **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        for (int k = 0; k < EV_KINDS; k++)
            if (*p == *event_iids[k]) { pts_[k].AddRef(); *out = &pts_[k]; return S_OK; }
        return CONNECT_E_NOCONNECTION;
    }
};

class Manager final : public tt::Com<Manager, INetworkListManager> {
    /* Windows embeds CPC, CostManager, and all ConnectionPoints on Manager so they share one refcount and identity */
    Container cpc_;
    CostManager cost_mgr_;
public:
    Manager() : cpc_(this), cost_mgr_(this) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        if (*p == IID_IConnectionPointContainer_nlm) { AddRef(); *out = static_cast<IConnectionPointContainer *>(&cpc_); return S_OK; }
        if (*p == IID_INetworkCostManager) { AddRef(); *out = static_cast<INetworkCostManager *>(&cost_mgr_); return S_OK; }
        return qi(*p, out, { &IID_IDispatch_nlm, &IID_INetworkListManager });
    }
    DISPATCH_STUBS
    HRESULT WINAPI GetNetworks(int flags, IEnumNetworks **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (flags & ~3) return E_INVALIDARG;
        /* NLM_ENUM_NETWORK_CONNECTED (1) / DISCONNECTED (2) / ALL (3): no disconnected network is remembered */
        *out = new (std::nothrow) NetEnum((flags & 1) ? tt_netlist_connected() : std::vector<tt_netlist_if>{}, &IID_IEnumNetworks);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetNetwork(GUID id, INetwork **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        for (const tt_netlist_if &i : tt_netlist_connected()) if (network_id(i) == id) { *out = new (std::nothrow) Network(i); return *out ? S_OK : E_OUTOFMEMORY; }
        return E_INVALIDARG;
    }
    HRESULT WINAPI GetNetworkConnections(IEnumNetworkConnections **out) override
    {
        if (!out) return E_POINTER;
        *out = new (std::nothrow) ConnEnum(tt_netlist_connected(), &IID_IEnumNetworkConnections);
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetNetworkConnection(GUID id, INetworkConnection **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        for (const tt_netlist_if &i : tt_netlist_connected()) if (connection_id(i) == id) { *out = new (std::nothrow) Connection(i); return *out ? S_OK : E_OUTOFMEMORY; }
        return E_INVALIDARG;
    }
    HRESULT WINAPI IsConnectedToInternet(VARIANT_BOOL *b) override { if (!b) return E_POINTER; *b = vb(total(tt_netlist_connected()) & TT_NLM_INTERNET); return S_OK; }
    HRESULT WINAPI IsConnected(VARIANT_BOOL *b) override { if (!b) return E_POINTER; *b = vb(!tt_netlist_connected().empty()); return S_OK; }
    HRESULT WINAPI GetConnectivity(int *c) override { if (!c) return E_POINTER; *c = (int)total(tt_netlist_connected()); return S_OK; }
    HRESULT WINAPI SetSimulatedProfileInfo(void *info) override { return info ? S_OK : E_POINTER; }
    HRESULT WINAPI ClearSimulatedProfileInfo() override { return S_OK; }
};

HRESULT create_manager(const GUID &iid, void **out)
{
    Manager *m = new (std::nothrow) Manager();
    if (!m) return E_OUTOFMEMORY;
    HRESULT hr = m->QueryInterface(iid, out);
    m->Release();
    return hr;
}
}   // namespace

TT_COM_CLASS(NetworkListManager, CLSID_NetworkListManager, create_manager)

HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
static WINAPI HRESULT tt_netprofm_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!clsid || !iid) return E_INVALIDARG;
    if (!(*clsid == CLSID_NetworkListManager)) return CLASS_E_CLASSNOTAVAILABLE;
    return tt_com_builtin_class_object(*clsid, *iid, out);
}
static WINAPI HRESULT tt_netprofm_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_netprofm_DllRegisterServer(void) { return S_OK; }

TT_EXPORTS("netprofm", netprofm,
    { "DllGetClassObject", (void *)tt_netprofm_DllGetClassObject }, { "DllCanUnloadNow", (void *)tt_netprofm_DllCanUnloadNow },
    { "DllRegisterServer", (void *)tt_netprofm_DllRegisterServer }, { "DllUnregisterServer", (void *)tt_netprofm_DllRegisterServer })
