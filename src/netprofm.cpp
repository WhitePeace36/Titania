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
#include "util/guest_probe.h"
#include "util/poke_rollback.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "com.h"
#include "util/com_publish.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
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
WINAPI long tt_com_apartment(void);   /* misc.cpp */

namespace {

#define DISPATCH_INFO_STUBS                                                                                                  \
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return tt::com_poke_u32_ms(n, 0u) ? S_OK : E_POINTER; }              \
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { if (ti && !tt::com_clear(ti)) return E_POINTER; return E_NOTIMPL; } \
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
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g = {};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IDispatch_nlm || g == IID_INetworkConnection) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<INetworkConnection *>(this), static_cast<INetworkConnection *>(this));
        }
        return E_NOINTERFACE;
    }
    DISPATCH_STUBS
    HRESULT WINAPI GetNetwork(INetwork **out) override;
    HRESULT WINAPI get_IsConnectedToInternet(VARIANT_BOOL *b) override { VARIANT_BOOL v = vb(i.connectivity & TT_NLM_INTERNET); return tt_probe_poke_copy(b, &v, sizeof v) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_IsConnected(VARIANT_BOOL *b) override { VARIANT_BOOL v = VARIANT_TRUE; return tt_probe_poke_copy(b, &v, sizeof v) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetConnectivity(int *c) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(c), i.connectivity) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetConnectionId(GUID *id) override { GUID g = connection_id(i); return tt_probe_poke_copy(id, &g, sizeof g) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetAdapterId(GUID *id) override { return tt_probe_poke_copy(id, i.guid, 16) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetDomainType(int *t) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(t), 0u /* NLM_DOMAIN_TYPE_NON_DOMAIN_NETWORK */) ? S_OK : E_POINTER; }
};

template <class T, class Item, class Elem> class Enum final : public tt::Com<Enum<T, Item, Elem>, T> {
    std::vector<tt_netlist_if> l_; size_t pos_ = 0;
    const GUID *iid_;
public:
    Enum(std::vector<tt_netlist_if> l, const GUID *iid) : l_(static_cast<std::vector<tt_netlist_if> &&>(l)), iid_(iid) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g = {};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IDispatch_nlm || g == *iid_) {
            this->AddRef();
            return tt_com_qi_publish_ref(out, static_cast<T *>(this), static_cast<T *>(this));
        }
        return E_NOINTERFACE;
    }
    DISPATCH_INFO_STUBS
    /* an IEnumVARIANT of the items (VT_DISPATCH): .NET's foreach over the tlbimp'd IEnumerable (bug: E_NOTIMPL
     * threw a COMException) */
    HRESULT WINAPI get__NewEnum(IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        std::vector<VARIANT> v;
        if (!tt::try_vec_grow(v, l_.size())) return E_OUTOFMEMORY;
        for (const tt_netlist_if &i : l_) {
            Elem *el = new (std::nothrow) Elem(i);
            if (!el) {
                for (VARIANT &x : v) x.pdispVal->Release();
                return E_OUTOFMEMORY;
            }
            VARIANT x = {}; tt_VariantInit(&x); x.vt = VT_DISPATCH; x.pdispVal = el; v.push_back(x);
        }
        IUnknown *en = new (std::nothrow) SnapEnum<VARIANT>(v, &IID_IEnumVARIANT_nlm);
        for (VARIANT &x : v) x.pdispVal->Release();
        return tt::com_publish_owned(out, en);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
    {
        if (id != -4 /* DISPID_NEWENUM */ || !(flags & 3 /* DISPATCH_METHOD | DISPATCH_PROPERTYGET */)) return DISP_E_MEMBERNOTFOUND;
        if (res && !tt_mem_writable(res, sizeof *res)) return E_POINTER;
        IUnknown *u = nullptr;
        HRESULT hr = get__NewEnum(&u);
        if (hr < 0) return hr;
        if (!res) { u->Release(); return S_OK; }
        VARIANT v = {}; tt_VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = u;
        if (!tt_probe_poke_copy(res, &v, sizeof v)) { u->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI Next(ULONG n, Item **out, ULONG *fetched) override
    {
        if (!out) return E_POINTER;
        if (n != 1 && !fetched) return E_INVALIDARG;
        if (!tt_probe_write_array(out, n, sizeof(Item *)) || (fetched && !tt_mem_writable(fetched, sizeof *fetched)))
            return E_POINTER;
        const size_t left = l_.size() - pos_;
        const size_t todo = (size_t)n < left ? (size_t)n : left;
        std::vector<Item *> tmp;
        if (!tt::try_vec_grow(tmp, todo)) return E_OUTOFMEMORY;
        for (size_t k = 0; k < todo; k++) {
            Item *el = new (std::nothrow) Elem(l_[pos_ + k]);
            if (!el) {
                if (fetched) (void)tt::com_poke_u32_ms(fetched, 0u);
                if (n) tt_poke_zero_rollback(out, (size_t)n * sizeof(Item *));
                for (Item *p : tmp) p->Release();
                return E_OUTOFMEMORY;
            }
            tmp.push_back(el);
        }
        bool ok = !fetched || tt::com_poke_u32_ms(fetched, (uint32_t)todo);
        bool wrote_out = false;
        if (ok && todo) {
            wrote_out = true;
            ok = tt_poke_copy(out, tmp.data(), todo * sizeof(Item *));
        }
        if (ok && todo < (size_t)n) {
            wrote_out = true;
            ok = tt_poke_zero(out + todo, ((size_t)n - todo) * sizeof(Item *));
        }
        if (!ok) {
            if (fetched) (void)tt::com_poke_u32_ms(fetched, 0u);
            if (wrote_out && n) tt_poke_zero_rollback(out, (size_t)n * sizeof(Item *));
            for (Item *p : tmp) p->Release();
            return E_POINTER;
        }
        pos_ += todo;
        return todo == (size_t)n ? S_OK : S_FALSE;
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
        if (!tt::com_clear(out)) return E_POINTER;
        Enum *e = new (std::nothrow) Enum(l_, iid_);
        if (!e) return E_OUTOFMEMORY;
        e->pos_ = pos_;
        return tt::com_publish_owned(out, static_cast<IEnumOf<Item> *>(e), e);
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
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g = {};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IDispatch_nlm || g == IID_INetwork) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<INetwork *>(this), static_cast<INetwork *>(this));
        }
        return E_NOINTERFACE;
    }
    DISPATCH_STUBS
    static HRESULT str_out(const std::string &s, BSTR *out)
    {
        if (!tt::com_clear(out)) return E_POINTER;
        tt::U16 w(s.c_str());
        BSTR b = tt_SysAllocString(w);
        if (!b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    static HRESULT str_in(BSTR s, std::string &to)
    {
        if (!s || (uintptr_t)s < 4) return E_POINTER;
        DWORD blen = 0;
        if (!tt_peek_copy(&blen, (const BYTE *)s - 4, sizeof blen)) return E_POINTER;
        UINT len = blen / 2;
        if (!len) return E_INVALIDARG;
        std::u16string buf;
        bool oom = false;
        if (!tt_peek_guest_wstr_n(s, len, buf, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        if (!buf[0]) return E_INVALIDARG;
        tt::U8 u(reinterpret_cast<const WCHAR *>(buf.c_str()));
        if (!u.c_str()) return E_OUTOFMEMORY;
        size_t ulen = strlen(u.c_str());
        if (!tt::try_str_reserve(to, ulen)) return E_OUTOFMEMORY;
        to.assign(u.c_str(), ulen);
        return S_OK;
    }
    HRESULT WINAPI GetName(BSTR *out) override { return str_out(name, out); }
    HRESULT WINAPI SetName(BSTR s) override { return str_in(s, name); }
    HRESULT WINAPI GetDescription(BSTR *out) override { return str_out(desc, out); }
    HRESULT WINAPI SetDescription(BSTR s) override { return str_in(s, desc); }
    HRESULT WINAPI GetNetworkId(GUID *id) override { GUID g = network_id(i); return tt_probe_poke_copy(id, &g, sizeof g) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetDomainType(int *t) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(t), 0u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetNetworkConnections(IEnumNetworkConnections **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        IEnumNetworkConnections *en = new (std::nothrow) ConnEnum(std::vector<tt_netlist_if>{ i }, &IID_IEnumNetworkConnections);
        return tt::com_publish_owned(out, en);
    }
    HRESULT WINAPI GetTimeCreatedAndConnected(DWORD *cl, DWORD *ch, DWORD *ol, DWORD *oh) override
    {
        if (!cl || !ch || !ol || !oh ||
            !tt_mem_writable(cl, sizeof *cl) || !tt_mem_writable(ch, sizeof *ch) ||
            !tt_mem_writable(ol, sizeof *ol) || !tt_mem_writable(oh, sizeof *oh))
            return E_POINTER;
        DWORD lo = (DWORD)created, hi = (DWORD)(created >> 32);
        if (!tt::com_poke_u32_ms(cl, lo) || !tt::com_poke_u32_ms(ol, lo) ||
            !tt::com_poke_u32_ms(ch, hi) || !tt::com_poke_u32_ms(oh, hi))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI get_IsConnectedToInternet(VARIANT_BOOL *b) override { VARIANT_BOOL v = vb(i.connectivity & TT_NLM_INTERNET); return tt_probe_poke_copy(b, &v, sizeof v) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_IsConnected(VARIANT_BOOL *b) override { VARIANT_BOOL v = VARIANT_TRUE; return tt_probe_poke_copy(b, &v, sizeof v) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetConnectivity(int *c) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(c), i.connectivity) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetCategory(int *c) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(c), static_cast<uint32_t>(category)) ? S_OK : E_POINTER; }
    HRESULT WINAPI SetCategory(int c) override { if (c < 0 || c > 2) return E_INVALIDARG; category = c; return S_OK; }
};
HRESULT WINAPI Connection::GetNetwork(INetwork **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    INetwork *net = new (std::nothrow) Network(i);
    return tt::com_publish_owned(out, net);
}
typedef Enum<IEnumNetworks, INetwork, Network> NetEnum;

/* ------------------------------------------------------------------ events */

enum { EV_LIST, EV_NETWORK, EV_CONNECTION, EV_COST, EV_KINDS };
const GUID *const event_iids[EV_KINDS] = { &IID_INetworkListManagerEvents, &IID_INetworkEvents, &IID_INetworkConnectionEvents, &IID_INetworkCostManagerEvents };
using SinkBox = tt::ComBoxNode<IUnknown>;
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
    tt::SysvScopedLock l(ev_lock);
    for (const sink &k : sinks) if (k.cookie == cookie) return true;
    return false;
}
/* in the sink's apartment: the events, while it stays advised (Unadvise from a call stops the rest) */
void unadvise_ended(DWORD cookie)   /* a sink whose apartment ended without Unadvise */
{
    SinkBox *gone = nullptr;
    {
        tt::SysvScopedLock l(ev_lock);
        for (size_t j = 0; j < sinks.size(); j++)
            if (sinks[j].cookie == cookie) { gone = sinks[j].box; sinks.erase(sinks.begin() + (long)j); break; }
    }
    if (gone) gone->unpin();
}
void deliver_undo(void *arg)
{
    if (!arg || tt_unwind_ending) return;
    delivery *d = static_cast<delivery *>(arg);
    SinkBox *box = d->box;
    delete d;
    if (box) box->unpin();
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
        IUnknown *sink_p = d->box->ptr;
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
    std::vector<tt_netlist_if> next_last;
    if (!tt::try_vec_grow(next_last, now.size())) return;
    next_last = now;
    std::vector<event> ev[EV_KINDS];
    std::vector<sink> s;
    {
        tt::SysvScopedLock l(ev_lock);
        std::vector<tt_netlist_if> before;
        before.swap(last);
        last.swap(next_last);
        auto find = [](const std::vector<tt_netlist_if> &v, unsigned idx) -> const tt_netlist_if * { for (const tt_netlist_if &i : v) if (i.index == idx) return &i; return nullptr; };
        unsigned t0 = total(before), t1 = total(now);
        if (t0 != t1 && tt::try_vec_grow(ev[EV_LIST], ev[EV_LIST].size() + 1)) ev[EV_LIST].push_back({ 0, {}, (int)t1 });
        for (const tt_netlist_if &i : now) {
            const tt_netlist_if *b = find(before, i.index);
            if (!b && tt::try_vec_grow(ev[EV_NETWORK], ev[EV_NETWORK].size() + 1)) ev[EV_NETWORK].push_back({ 1, network_id(i), 0 });
            if (!b || b->connectivity != i.connectivity) {
                if (tt::try_vec_grow(ev[EV_NETWORK], ev[EV_NETWORK].size() + 1)) ev[EV_NETWORK].push_back({ 3, network_id(i), (int)i.connectivity });
                if (tt::try_vec_grow(ev[EV_CONNECTION], ev[EV_CONNECTION].size() + 1)) ev[EV_CONNECTION].push_back({ 4, connection_id(i), (int)i.connectivity });
            }
        }
        for (const tt_netlist_if &i : before)
            if (!find(now, i.index)) {
                if (tt::try_vec_grow(ev[EV_NETWORK], ev[EV_NETWORK].size() + 2)) {
                    ev[EV_NETWORK].push_back({ 3, network_id(i), 0 });
                    ev[EV_NETWORK].push_back({ 2, network_id(i), 0 });
                }
                if (tt::try_vec_grow(ev[EV_CONNECTION], ev[EV_CONNECTION].size() + 1)) ev[EV_CONNECTION].push_back({ 4, connection_id(i), 0 });
            }
        for (const sink &k : sinks)
            if (!ev[k.kind].empty() && tt::try_vec_grow(s, s.size() + 1)) { s.push_back(k); k.box->pin(); }
    }
    for (const sink &k : s) {
        delivery *d = new (std::nothrow) delivery{ k.box, k.cookie, k.kind, k.apt, {} };
        if (!d || !tt::try_vec_grow(d->ev, ev[k.kind].size())) { delete d; k.box->unpin(); continue; }
        d->ev = ev[k.kind];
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
        return tt::com_poke_u32_ms(cost, 1u /* NLM_CONNECTION_COST_UNRESTRICTED */) ? S_OK : E_POINTER;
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
    LONG own_refs_ = 1;
    std::vector<Entry> items;
    ULONG at = 0;
    ConnSnapEnum() = default;
    ~ConnSnapEnum() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *e = static_cast<ConnSnapEnum *>(p);
        if (!e || tt_unwind_ending) return;
        if (!e->items.empty()) {
            tt::UnwindUndo retry(e, destroy);
            while (!e->items.empty()) {
                SinkBox *box = e->items.back().box;
                e->items.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (box) box->unpin();
            }
            retry.end();
        }
        delete e;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &i, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g = {};
        if (!tt_probe_read_guid(tt_refiid_ptr(i), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IEnumConnections_nlm) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IEnumBase<CONNECTDATA_> *>(this), static_cast<IEnumBase<CONNECTDATA_> *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Next(ULONG n, CONNECTDATA_ *out, ULONG *got) override
    {
        if (!out) return E_POINTER;
        if (n != 1 && !got) return E_INVALIDARG;
        const ULONG base = at < (ULONG)items.size() ? at : (ULONG)items.size();
        const ULONG left = (ULONG)items.size() - base, todo = n < left ? n : left;
        if (!tt_probe_write_array(out, todo, sizeof(CONNECTDATA_)) || (got && !tt_mem_writable(got, sizeof *got)))
            return E_POINTER;
        if (!todo) {
            if (got && !tt::com_poke_u32_ms(got, 0u)) return E_POINTER;
            return n == 0 ? S_OK : S_FALSE;
        }
        const size_t out_bytes = (size_t)todo * sizeof(CONNECTDATA_);
        struct Rollback {
            ConnSnapEnum *self;
            ULONG base;
            ULONG count;
            ULONG rel_idx;
            CONNECTDATA_ *staged;
            ~Rollback() { free(staged); }
            void drain()
            {
                while (rel_idx < count) {
                    ULONG j = rel_idx++;
                    tt::com_release_safe(self->items[base + j].box->ptr);
                }
            }
            static void cleanup(void *p)
            {
                auto *r = static_cast<Rollback *>(p);
                if (!r) return;
                auto *self = r->self;
                if (!tt_unwind_ending) {
                    tt::UnwindUndo rearm(r, cleanup);
                    r->drain();
                    rearm.end();
                }
                delete r;
                if (self && !tt_unwind_ending) self->Release();
            }
        };
        auto *staged = static_cast<CONNECTDATA_ *>(calloc(todo, sizeof(CONNECTDATA_)));
        if (!staged) return E_OUTOFMEMORY;
        auto *rb = new (std::nothrow) Rollback{ this, base, 0, 0, staged };
        if (!rb) { free(staged); return E_OUTOFMEMORY; }
        this->AddRef();
        tt::UnwindUndo undo(rb, Rollback::cleanup, false);
        auto fail_rollback = [&](HRESULT hr, bool wipe_out) -> HRESULT {
            if (got) (void)tt::com_poke_u32_ms(got, 0u);
            if (wipe_out) tt_poke_zero_rollback(out, out_bytes);
            rb->drain();
            undo.end();
            delete rb;
            this->Release();
            return hr;
        };
        for (ULONG k = 0; k < todo; k++) {
            const Entry &e = items[rb->base + k];
            if (!tt::com_addref_safe(e.box->ptr)) return fail_rollback((HRESULT)0x8000FFFF /* E_UNEXPECTED */, false);
            rb->staged[k].unk = e.box->ptr;
            rb->staged[k].cookie = e.cookie;
            rb->count++;
        }
        if (got && !tt::com_poke_u32_ms(got, rb->count)) return fail_rollback(E_POINTER, false);
        if (!tt_poke_copy(out, rb->staged, out_bytes)) return fail_rollback(E_POINTER, true);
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
        if (!tt::com_clear(out)) return E_POINTER;
        auto *c = new (std::nothrow) ConnSnapEnum();
        if (!c) return E_OUTOFMEMORY;
        if (!tt::try_vec_grow(c->items, items.size())) { c->Release(); return E_OUTOFMEMORY; }
        for (const Entry &e : items) { e.box->pin(); c->items.push_back(e); }
        c->at = at;
        return tt::com_publish_owned(out, static_cast<IEnumBase<CONNECTDATA_> *>(c), c);
    }
};

class Container;
class Point final : public IConnectionPoint {
    tt::IUnknown *outer_; int kind_;
public:
    Point(tt::IUnknown *o, int kind) : outer_(o), kind_(kind) {}
    ULONG WINAPI AddRef() override { return outer_->AddRef(); }
    ULONG WINAPI Release() override { return outer_->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g = {};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IConnectionPoint_nlm) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IConnectionPoint *>(this), static_cast<IConnectionPoint *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetConnectionInterface(GUID *iid) override { return tt_probe_poke_copy(iid, event_iids[kind_], sizeof(GUID)) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetConnectionPointContainer(IConnectionPointContainer **out) override
    {
        if (!out) return E_POINTER;
        return outer_->QueryInterface(IID_IConnectionPointContainer_nlm, (void **)out);
    }
    HRESULT WINAPI Advise(tt::IUnknown *s, DWORD *cookie) override
    {
        if (cookie && !tt::com_poke_u32_ms(cookie, 0u)) return E_POINTER;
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
        refs.give(p);
        tt::ComBoxPin<IUnknown> box_pin(SinkBox::adopt(p));
        if (!box_pin) return E_OUTOFMEMORY;
        DWORD assigned = 0;
        bool start = false, oom = false;
        {
            tt::SysvScopedLock l(ev_lock);
            if (!tt::try_vec_grow(sinks, sinks.size() + 1)) {
                oom = true;
            } else {
                start = !listening; listening = true;
                if (start) last = tt_netlist_connected();   /* the state the sink knows: changes from here on */
                assigned = next_cookie++;
                sinks.push_back({ kind_, box_pin.detach(), assigned, apt });
            }
        }
        if (oom) return E_OUTOFMEMORY;
        if (start) tt_iphlp_listen(on_change, nullptr);
        if (!tt::com_poke_u32_ms(cookie, assigned)) {
            unadvise_ended(assigned);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI Unadvise(DWORD cookie) override
    {
        SinkBox *box = nullptr;
        {
            tt::SysvScopedLock l(ev_lock);
            for (size_t k = 0; k < sinks.size(); k++)
                if (sinks[k].cookie == cookie && sinks[k].kind == kind_) { box = sinks[k].box; sinks.erase(sinks.begin() + (long)k); break; }
        }
        if (!box) return CONNECT_E_NOCONNECTION;
        box->unpin();
        return S_OK;
    }
    HRESULT WINAPI EnumConnections(tt::IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        auto *en = new (std::nothrow) ConnSnapEnum();
        if (!en) return E_OUTOFMEMORY;
        bool oom = false;
        {
            tt::SysvScopedLock l(ev_lock);
            size_t need = 0;
            for (const sink &k : sinks) if (k.kind == kind_) need++;
            if (!tt::try_vec_grow(en->items, need)) {
                oom = true;
            } else {
                for (const sink &k : sinks) if (k.kind == kind_) { k.box->pin(); en->items.push_back({ k.box, k.cookie }); }
            }
        }
        if (oom) { en->Release(); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(out, static_cast<tt::IUnknown *>(en), en);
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
        if (!tt::com_clear(out)) return E_POINTER;
        std::vector<tt::IUnknown *> v;
        if (!tt::try_vec_grow(v, (size_t)EV_KINDS)) return E_OUTOFMEMORY;
        for (int k = 0; k < EV_KINDS; k++) v.push_back(&pts_[k]);
        tt::IUnknown *en = new (std::nothrow) SnapEnum<tt::IUnknown *>(v, &IID_IEnumConnectionPoints_nlm);
        return tt::com_publish_owned(out, en);
    }
    HRESULT WINAPI FindConnectionPoint(const GUID &iid, IConnectionPoint **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g = {};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        for (int k = 0; k < EV_KINDS; k++)
            if (g == *event_iids[k])
                return tt::com_publish(out, &pts_[k], &pts_[k]);
        return CONNECT_E_NOCONNECTION;
    }
};

class Manager final : public tt::Com<Manager, INetworkListManager> {
    /* Windows embeds CPC, CostManager, and all ConnectionPoints on Manager so they share one refcount and identity */
    Container cpc_;
    CostManager cost_mgr_;
public:
    Manager() : cpc_(this), cost_mgr_(this) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g = {};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IConnectionPointContainer_nlm) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IConnectionPointContainer *>(&cpc_), static_cast<INetworkListManager *>(this));
        }
        if (g == IID_INetworkCostManager) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<INetworkCostManager *>(&cost_mgr_), static_cast<INetworkListManager *>(this));
        }
        if (g == IID_IUnknown || g == IID_IDispatch_nlm || g == IID_INetworkListManager) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<INetworkListManager *>(this), static_cast<INetworkListManager *>(this));
        }
        return E_NOINTERFACE;
    }
    DISPATCH_STUBS
    HRESULT WINAPI GetNetworks(int flags, IEnumNetworks **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (flags & ~3) return E_INVALIDARG;
        /* NLM_ENUM_NETWORK_CONNECTED (1) / DISCONNECTED (2) / ALL (3): no disconnected network is remembered */
        IEnumNetworks *en = new (std::nothrow) NetEnum((flags & 1) ? tt_netlist_connected() : std::vector<tt_netlist_if>{}, &IID_IEnumNetworks);
        return tt::com_publish_owned(out, en);
    }
    HRESULT WINAPI GetNetwork(GUID id, INetwork **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        for (const tt_netlist_if &i : tt_netlist_connected())
            if (network_id(i) == id) {
                INetwork *net = new (std::nothrow) Network(i);
                return tt::com_publish_owned(out, net);
            }
        return E_INVALIDARG;
    }
    HRESULT WINAPI GetNetworkConnections(IEnumNetworkConnections **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        IEnumNetworkConnections *en = new (std::nothrow) ConnEnum(tt_netlist_connected(), &IID_IEnumNetworkConnections);
        return tt::com_publish_owned(out, en);
    }
    HRESULT WINAPI GetNetworkConnection(GUID id, INetworkConnection **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        for (const tt_netlist_if &i : tt_netlist_connected())
            if (connection_id(i) == id) {
                INetworkConnection *conn = new (std::nothrow) Connection(i);
                return tt::com_publish_owned(out, conn);
            }
        return E_INVALIDARG;
    }
    HRESULT WINAPI IsConnectedToInternet(VARIANT_BOOL *b) override { VARIANT_BOOL v = vb(total(tt_netlist_connected()) & TT_NLM_INTERNET); return tt_probe_poke_copy(b, &v, sizeof v) ? S_OK : E_POINTER; }
    HRESULT WINAPI IsConnected(VARIANT_BOOL *b) override { VARIANT_BOOL v = vb(!tt_netlist_connected().empty()); return tt_probe_poke_copy(b, &v, sizeof v) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetConnectivity(int *c) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(c), total(tt_netlist_connected())) ? S_OK : E_POINTER; }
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

WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
static WINAPI HRESULT tt_netprofm_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID c = {}, i = {};
    if (!tt_probe_read_guid(clsid, &c) || !tt_probe_read_guid(iid, &i)) return E_INVALIDARG;
    if (!(c == CLSID_NetworkListManager)) return CLASS_E_CLASSNOTAVAILABLE;
    return tt_com_builtin_class_object(c, i, out);
}
static WINAPI HRESULT tt_netprofm_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_netprofm_DllRegisterServer(void) { return S_OK; }

TT_EXPORTS("netprofm", netprofm,
    { "DllGetClassObject", (void *)tt_netprofm_DllGetClassObject }, { "DllCanUnloadNow", (void *)tt_netprofm_DllCanUnloadNow },
    { "DllRegisterServer", (void *)tt_netprofm_DllRegisterServer }, { "DllUnregisterServer", (void *)tt_netprofm_DllRegisterServer })
