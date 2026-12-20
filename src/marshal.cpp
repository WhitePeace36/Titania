/*
 * COM interface marshalling (ole32): CoMarshalInterface and friends write an OBJREF (the 'MEOW'
 * signature, OBJREF_CUSTOM: the IID, the unmarshaller's CLSID, the data size, then the marshaller's
 * data) for the object's own IMarshal or, without one, Titania's standard marshaller. The free-threaded
 * marshaller (CoCreateFreeThreadedMarshaler, aggregatable) passes the pointer for in-process contexts.
 *
 * Within the process (MSHCTX_INPROC, MSHCTX_CROSSCTX) the standard marshaller keeps the interface in a
 * table of this process and writes its cookie: MSHLFLAGS_NORMAL data unmarshals once, TABLESTRONG/
 * TABLEWEAK data until CoReleaseMarshalData. For other processes (MSHCTX_LOCAL and the others) it
 * exports the object for out-of-process COM (src/orpc.cpp) and writes its object reference; that data
 * unmarshals to a proxy in another process and to the object itself in this one.
 * Also CoGetPSClsid/CoRegisterPSClsid (proxy/stub CLSIDs).
 */
#include "sxs_com.h"
#include "istream.h"
#include "oleauto.h"
#include "orpc.h"
#include "ndr.h"
#include "com_server.h"
#include <memory>
#include <new>
#include <pthread.h>
#include <string>
#include <sys/random.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

TT_GUID(IID_IMarshal_,        0x00000003, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMarshal2_m,      0x000001CF, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IAgileObject_m,   0x94EA2B94, 0xE9CC, 0x49E0, 0xC0, 0xFF, 0xEE, 0x64, 0xCA, 0x8F, 0x5B, 0x90);
TT_GUID(IID_IClassFactory_m,  0x00000001, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IClientSecurity_m,0x0000013D, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMultiQI_m,       0x00000020, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDBProperties_m,  0x0C733A8A, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(IID_IDispatch_m,      0x00020400, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDispatchEx_m,    0xA6EF9860, 0xC720, 0x11D0, 0x93, 0x37, 0x00, 0xA0, 0xC9, 0x0D, 0xCA, 0xA9);
TT_GUID(CLSID_StdMarshal_,    0x00000017, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_InProcFreeMarshaler_, 0x0000033A, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
/* the unmarshal class Windows 11's free-threaded marshaller names for other processes: standard marshal data */
TT_GUID(CLSID_FtmStdMarshal_, 0x00000359, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

/* called on application objects: external linkage (CLAUDE.md, known gotchas) */
struct IMarshal_ : tt::IUnknown {
    virtual HRESULT WINAPI GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid) = 0;
    virtual HRESULT WINAPI GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size) = 0;
    virtual HRESULT WINAPI MarshalInterface(IStream_ *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags) = 0;
    virtual HRESULT WINAPI UnmarshalInterface(IStream_ *st, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI ReleaseMarshalData(IStream_ *st) = 0;
    virtual HRESULT WINAPI DisconnectObject(DWORD reserved) = 0;
};
struct IClassFactory_m : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};
struct IClientSecurity_m : tt::IUnknown {
    virtual HRESULT WINAPI QueryBlanket(tt::IUnknown *pProxy, DWORD *pAuthnSvc, DWORD *pAuthzSvc, WCHAR **pServerPrincName,
                                        DWORD *pAuthnLevel, DWORD *pImpLevel, void **pAuthInfo, DWORD *pCapabilities) = 0;
    virtual HRESULT WINAPI SetBlanket(tt::IUnknown *pProxy, DWORD dwAuthnSvc, DWORD dwAuthzSvc, WCHAR *pServerPrincName,
                                      DWORD dwAuthnLevel, DWORD dwImpLevel, void *pAuthInfo, DWORD dwCapabilities) = 0;
    virtual HRESULT WINAPI CopyProxy(tt::IUnknown *pProxy, tt::IUnknown **ppCopy) = 0;
};
struct MULTI_QI_m { const GUID *pIID; tt::IUnknown *pItf; HRESULT hr; };
struct IMultiQI_m : tt::IUnknown {
    virtual HRESULT WINAPI QueryMultipleInterfaces(ULONG cMQIs, MULTI_QI_m *pMQIs) = 0;
};
struct IDBProperties_m : tt::IUnknown {
    virtual HRESULT WINAPI GetProperties(ULONG cPropertyIDSets, const void *rgPropertyIDSets,
                                         ULONG *pcPropertySets, void **prgPropertySets) = 0;
    virtual HRESULT WINAPI GetPropertyInfo(ULONG cPropertyIDSets, const void *rgPropertyIDSets,
                                           ULONG *pcPropertyInfoSets, void **prgPropertyInfoSets,
                                           WCHAR **ppDescBuffer) = 0;
    virtual HRESULT WINAPI SetProperties(ULONG cPropertySets, void *rgPropertySets) = 0;
};
struct IDispatchEx_m : IDispatch {
    virtual HRESULT WINAPI GetDispID(BSTR bstrName, DWORD grfdex, DISPID *pid) = 0;
    virtual HRESULT WINAPI InvokeEx(DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp,
                                    VARIANT *pvarRes, EXCEPINFO *pei, tt::IUnknown *pspCaller) = 0;
    virtual HRESULT WINAPI DeleteMemberByName(BSTR bstrName, DWORD grfdex) = 0;
    virtual HRESULT WINAPI DeleteMemberByDispID(DISPID id) = 0;
    virtual HRESULT WINAPI GetMemberProperties(DISPID id, DWORD grfdexFetch, DWORD *pgrfdex) = 0;
    virtual HRESULT WINAPI GetMemberName(DISPID id, BSTR *pbstrName) = 0;
    virtual HRESULT WINAPI GetNextDispID(DWORD grfdex, DISPID id, DISPID *pid) = 0;
    virtual HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **ppunk) = 0;
};

namespace tt_marshal_ps {

class DBPropertiesProxy final : public IDBProperties_m {
    LONG refs_ = 1;
    IDBProperties_m *target_;
public:
    explicit DBPropertiesProxy(IDBProperties_m *owned) : target_(owned) {}
    ~DBPropertiesProxy() { if (target_) target_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        if (*p == IID_IUnknown || *p == IID_IDBProperties_m) {
            AddRef();
            *out = static_cast<IDBProperties_m *>(this);
            return S_OK;
        }
        return target_->QueryInterface(*p, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI GetProperties(ULONG cPropertyIDSets, const void *rgPropertyIDSets,
                                 ULONG *pcPropertySets, void **prgPropertySets) override
    {
        if (!pcPropertySets || !tt_mem_writable(pcPropertySets, sizeof(ULONG)) ||
            !prgPropertySets || !tt_mem_writable(prgPropertySets, sizeof(void *)))
            return E_POINTER;
        *pcPropertySets = 0;
        *prgPropertySets = nullptr;
        return target_->GetProperties(cPropertyIDSets, rgPropertyIDSets, pcPropertySets, prgPropertySets);
    }
    HRESULT WINAPI GetPropertyInfo(ULONG cPropertyIDSets, const void *rgPropertyIDSets,
                                   ULONG *pcPropertyInfoSets, void **prgPropertyInfoSets,
                                   WCHAR **ppDescBuffer) override
    {
        if (pcPropertyInfoSets && tt_mem_writable(pcPropertyInfoSets, sizeof(ULONG))) *pcPropertyInfoSets = 0;
        if (prgPropertyInfoSets && tt_mem_writable(prgPropertyInfoSets, sizeof(void *))) *prgPropertyInfoSets = nullptr;
        if (ppDescBuffer && tt_mem_writable(ppDescBuffer, sizeof(WCHAR *))) *ppDescBuffer = nullptr;
        return target_->GetPropertyInfo(cPropertyIDSets, rgPropertyIDSets, pcPropertyInfoSets, prgPropertyInfoSets, ppDescBuffer);
    }
    HRESULT WINAPI SetProperties(ULONG cPropertySets, void *rgPropertySets) override
    {
        return target_->SetProperties(cPropertySets, rgPropertySets);
    }
};

class DispatchExProxy final : public IDispatchEx_m {
    LONG refs_ = 1;
    IDispatchEx_m *target_;
public:
    explicit DispatchExProxy(IDispatchEx_m *owned) : target_(owned) {}
    ~DispatchExProxy() { if (target_) target_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        if (*p == IID_IUnknown || *p == IID_IDispatch_m || *p == IID_IDispatchEx_m) {
            AddRef();
            *out = static_cast<IDispatchEx_m *>(this);
            return S_OK;
        }
        return target_->QueryInterface(*p, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return target_->GetTypeInfoCount(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID lcid, ITypeInfo **ti) override { return target_->GetTypeInfo(i, lcid, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &iid, WCHAR **names, UINT n, LCID lcid, DISPID *ids) override
    {
        return target_->GetIDsOfNames(iid, names, n, lcid, ids);
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &iid, LCID lcid, WORD flags, DISPPARAMS *p,
                          VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        return target_->Invoke(id, iid, lcid, flags, p, res, ei, argerr);
    }
    HRESULT WINAPI GetDispID(BSTR bstrName, DWORD grfdex, DISPID *pid) override
    {
        return target_->GetDispID(bstrName, grfdex, pid);
    }
    HRESULT WINAPI InvokeEx(DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp,
                            VARIANT *pvarRes, EXCEPINFO *pei, tt::IUnknown *pspCaller) override
    {
        if (pdp && !tt_mem_readable(pdp, sizeof(DISPPARAMS))) return E_POINTER;
        if (pvarRes && !tt_mem_writable(pvarRes, sizeof(VARIANT))) return E_POINTER;
        if (pei && !tt_mem_writable(pei, sizeof(EXCEPINFO))) return E_POINTER;
        if (pvarRes) tt_VariantInit(pvarRes);
        if (pei) memset(pei, 0, sizeof(*pei));

        DISPPARAMS local_dp = {};
        std::vector<VARIANT> args_copy;
        std::vector<VARTYPE> orig_vts;
        std::vector<uint8_t> owned_copy;
        auto cleanup_args = [&]() {
            for (size_t i = 0; i < args_copy.size(); i++) {
                if (owned_copy[i]) (void)tt_VariantClear(&args_copy[i]);
            }
        };
        if (pdp) {
            local_dp = *pdp;
            if (local_dp.cArgs > 0) {
                if (local_dp.cArgs > 0x10000u || !local_dp.rgvarg ||
                    !tt_mem_readable(local_dp.rgvarg, (size_t)local_dp.cArgs * sizeof(VARIANT)))
                    return E_INVALIDARG;
                args_copy.resize(local_dp.cArgs);
                orig_vts.resize(local_dp.cArgs);
                owned_copy.assign(local_dp.cArgs, 0);
                for (UINT i = 0; i < local_dp.cArgs; i++) {
                    tt_VariantInit(&args_copy[i]);
                    orig_vts[i] = local_dp.rgvarg[i].vt;
                    if (orig_vts[i] & 0x4000u /* VT_BYREF */) {
                        args_copy[i] = local_dp.rgvarg[i];
                    } else {
                        HRESULT chr = tt_VariantCopy(&args_copy[i], &local_dp.rgvarg[i]);
                        if (chr < 0) {
                            cleanup_args();
                            return chr;
                        }
                        owned_copy[i] = 1;
                    }
                }
                local_dp.rgvarg = args_copy.data();
            }
        }
        HRESULT hr = target_->InvokeEx(id, lcid, (WORD)(wFlags & 0x0Fu),
                                       pdp ? &local_dp : nullptr, pvarRes, pei, pspCaller);
        bool bad_callee = false;
        if (pdp && !orig_vts.empty()) {
            for (size_t i = 0; i < orig_vts.size(); i++) {
                if (args_copy[i].vt != orig_vts[i]) {
                    bad_callee = true;
                    break;
                }
            }
        }
        cleanup_args();
        if (bad_callee) {
            if (hr >= 0 && pvarRes) (void)tt_VariantClear(pvarRes);
            return (HRESULT)0x80020010; /* DISP_E_BADCALLEE */
        }
        if (hr == (HRESULT)0x80020009 /* DISP_E_EXCEPTION */ && pei && pei->pfnDeferredFillIn &&
            tt_mem_readable((const void *)pei->pfnDeferredFillIn, 1)) {
            pei->pfnDeferredFillIn(pei);
            pei->pfnDeferredFillIn = nullptr;
        }
        return hr;
    }
    HRESULT WINAPI DeleteMemberByName(BSTR bstrName, DWORD grfdex) override { return target_->DeleteMemberByName(bstrName, grfdex); }
    HRESULT WINAPI DeleteMemberByDispID(DISPID id) override { return target_->DeleteMemberByDispID(id); }
    HRESULT WINAPI GetMemberProperties(DISPID id, DWORD grfdexFetch, DWORD *pgrfdex) override { return target_->GetMemberProperties(id, grfdexFetch, pgrfdex); }
    HRESULT WINAPI GetMemberName(DISPID id, BSTR *pbstrName) override { return target_->GetMemberName(id, pbstrName); }
    HRESULT WINAPI GetNextDispID(DWORD grfdex, DISPID id, DISPID *pid) override { return target_->GetNextDispID(grfdex, id, pid); }
    HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **ppunk) override { return target_->GetNameSpaceParent(ppunk); }
};

struct IPSFactoryBuffer_m : tt::IUnknown {
    virtual HRESULT WINAPI CreateProxy(tt::IUnknown *outer, const GUID &iid, void **proxy, void **ppv) = 0;
    virtual HRESULT WINAPI CreateStub(const GUID &iid, tt::IUnknown *server, void **stub) = 0;
};
struct FORMATETC_m { WORD cfFormat; void *ptd; DWORD dwAspect; LONG lindex; DWORD tymed; };
struct STGMEDIUM_m { DWORD tymed; union { HANDLE h; tt::IUnknown *u; }; tt::IUnknown *pUnkForRelease; };
struct IDataObject_m : tt::IUnknown {
    virtual HRESULT WINAPI GetData(FORMATETC_m *f, STGMEDIUM_m *m) = 0;
    virtual HRESULT WINAPI GetDataHere(FORMATETC_m *f, STGMEDIUM_m *m) = 0;
    virtual HRESULT WINAPI QueryGetData(FORMATETC_m *f) = 0;
    virtual HRESULT WINAPI GetCanonicalFormatEtc(FORMATETC_m *in, FORMATETC_m *out) = 0;
    virtual HRESULT WINAPI SetData(FORMATETC_m *f, STGMEDIUM_m *m, BOOL rel) = 0;
    virtual HRESULT WINAPI EnumFormatEtc(DWORD dir, void **out) = 0;
    virtual HRESULT WINAPI DAdvise(FORMATETC_m *f, DWORD advf, void *sink, DWORD *conn) = 0;
    virtual HRESULT WINAPI DUnadvise(DWORD conn) = 0;
    virtual HRESULT WINAPI EnumDAdvise(void **out) = 0;
};
TT_GUID(IID_IDataObject_m, 0x0000010E, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

class DataObjectProxy final : public IDataObject_m {
    LONG refs_ = 1;
    IDataObject_m *target_;
public:
    explicit DataObjectProxy(IDataObject_m *owned) : target_(owned) {}
    ~DataObjectProxy() { if (target_) target_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        if (*p == IID_IUnknown || *p == IID_IDataObject_m) {
            AddRef();
            *out = static_cast<IDataObject_m *>(this);
            return S_OK;
        }
        return target_->QueryInterface(*p, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI GetData(FORMATETC_m *f, STGMEDIUM_m *m) override { return target_->GetData(f, m); }
    HRESULT WINAPI GetDataHere(FORMATETC_m *f, STGMEDIUM_m *m) override
    {
        if (!f || !m) return E_INVALIDARG;
        DWORD ty = m->tymed;
        if (!(ty & (1u | 2u | 4u | 8u)) || (ty & (ty - 1u)) != 0 || !(f->tymed & ty))
            return (HRESULT)0x80040069; /* DV_E_TYMED */
        STGMEDIUM_m local = *m;
        local.pUnkForRelease = nullptr;
        if ((ty == 4u || ty == 8u) && local.u) local.u->AddRef();
        HRESULT hr = target_->GetDataHere(f, &local);
        if ((ty == 4u || ty == 8u) && local.u) local.u->Release();
        return hr;
    }
    HRESULT WINAPI QueryGetData(FORMATETC_m *f) override { return target_->QueryGetData(f); }
    HRESULT WINAPI GetCanonicalFormatEtc(FORMATETC_m *in, FORMATETC_m *out) override { return target_->GetCanonicalFormatEtc(in, out); }
    HRESULT WINAPI SetData(FORMATETC_m *f, STGMEDIUM_m *m, BOOL rel) override { return target_->SetData(f, m, rel); }
    HRESULT WINAPI EnumFormatEtc(DWORD dir, void **out) override { return target_->EnumFormatEtc(dir, out); }
    HRESULT WINAPI DAdvise(FORMATETC_m *f, DWORD advf, void *sink, DWORD *conn) override { return target_->DAdvise(f, advf, sink, conn); }
    HRESULT WINAPI DUnadvise(DWORD conn) override { return target_->DUnadvise(conn); }
    HRESULT WINAPI EnumDAdvise(void **out) override { return target_->EnumDAdvise(out); }
};

}   // namespace tt_marshal_ps

namespace {
constexpr DWORD MSHCTX_INPROC = 3, MSHCTX_CROSSCTX = 4;
constexpr DWORD MSHLFLAGS_NORMAL = 0, MSHLFLAGS_TABLESTRONG = 1, MSHLFLAGS_TABLEWEAK = 2;
constexpr HRESULT CO_E_OBJNOTCONNECTED = (HRESULT)0x800401FD, RPC_E_INVALID_OBJREF = (HRESULT)0x8001011D,
                  REGDB_E_IIDNOTREG = (HRESULT)0x80040155, STG_E_READFAULT = (HRESULT)0x8003001E;
constexpr DWORD OBJREF_SIGNATURE = 0x574f454d /* 'MEOW' */, OBJREF_CUSTOM = 4;
/* Synthetic host-STA apartment ID (> PID_MAX_LIMIT, positive on both 32-bit and 64-bit long) */
constexpr long kSyntheticHostStaApt = 0x7FFFFFFFl;

#pragma pack(push, 4)
struct ObjrefCustom { DWORD signature, flags; GUID iid, clsid; DWORD cbExtension, size; };
#pragma pack(pop)
static_assert(sizeof(ObjrefCustom) == 48, "OBJREF header with u_custom");

HRESULT read_all(IStream_ *st, void *p, ULONG n)
{
    ULONG got = 0;
    HRESULT hr = st->Read(p, n, &got);
    if (hr < 0) return hr;
    return got == n ? S_OK : STG_E_READFAULT;
}
HRESULT write_all(IStream_ *st, const void *p, ULONG n)
{
    ULONG put = 0;
    HRESULT hr = st->Write(p, n, &put);
    if (hr < 0) return hr;
    return put == n ? S_OK : (HRESULT)0x8003001D /* STG_E_WRITEFAULT */;
}

/* ---- the standard marshaller: interfaces in a process table ---- */
struct Entry { uint64_t cookie; tt::IUnknown *itf; tt::IUnknown *identity; GUID iid; DWORD flags; long apt = -1; int in_use = 0; bool removed = false; void *orig_vtbl = nullptr; int marshals = 1; };
struct Pinner { uint64_t cookie; pthread_t tid; };
pthread_mutex_t table_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t table_cv = PTHREAD_COND_INITIALIZER;
std::vector<Entry> table;
std::unordered_map<uint64_t, size_t> cookie_idx;
std::vector<Pinner> active_pinners;
uint64_t next_cookie = 1;
static void table_push(const Entry &e)
{
    cookie_idx[e.cookie] = table.size();
    table.push_back(e);
}
static void table_erase_at(size_t i)
{
    cookie_idx.erase(table[i].cookie);
    size_t last = table.size() - 1;
    if (i != last) {
        table[i] = table[last];
        cookie_idx[table[i].cookie] = i;
    }
    table.pop_back();
}
static Entry *table_find(uint64_t cookie, size_t *out_idx = nullptr)
{
    auto it = cookie_idx.find(cookie);
    if (it == cookie_idx.end()) return nullptr;
    if (out_idx) *out_idx = it->second;
    return &table[it->second];
}
struct StdData { DWORD magic, pid; uint64_t cookie; };
constexpr DWORD STD_MAGIC = 0x4d535454 /* 'TTSM' */, REMOTE_MAGIC = 0x52535454 /* 'TTSR' */;
#pragma pack(push, 4)
struct RemoteData { DWORD magic; orpc::ObjRef ref; };
#pragma pack(pop)
bool cross_process(DWORD ctx) { return ctx != MSHCTX_INPROC && ctx != MSHCTX_CROSSCTX; }

tt::IUnknown *identity_of(tt::IUnknown *u)
{
    tt::IUnknown *id = nullptr;
    if (u->QueryInterface(IID_IUnknown, (void **)&id) < 0) return nullptr;
    id->Release();   /* only compared */
    return id;
}

bool av_filter(const EXCEPTION_RECORD *rec, void *) { return rec && rec->ExceptionCode == 0xC0000005u; }
void release_thunk(void *arg) { static_cast<tt::IUnknown *>(arg)->Release(); }
/* Windows XP+ catches STATUS_ACCESS_VIOLATION from broken object destructors during stub teardown (marshal.c:2007) */
void safe_release(tt::IUnknown *u)
{
    if (!u) return;
    DWORD code = 0;
    tt_seh_guard(release_thunk, u, av_filter, nullptr, &code);
}

}   /* namespace */
struct IExternalConnection_m : tt::IUnknown {
    virtual DWORD WINAPI AddConnection(DWORD extconn, DWORD reserved) = 0;
    virtual DWORD WINAPI ReleaseConnection(DWORD extconn, DWORD reserved, BOOL fLastReleaseCloses) = 0;
};
static const GUID IID_IExternalConnection_m = { 0x00000019, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
namespace {
struct ExtConnSlot { tt::IUnknown *id; GUID iid; int refs; bool has_ec; long apt; };
pthread_mutex_t extconn_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<ExtConnSlot> extconns;
struct EcRelArg { tt::IUnknown *identity; BOOL last_closes; };
void extconn_release_thunk(void *arg)
{
    EcRelArg *a = static_cast<EcRelArg *>(arg);
    IExternalConnection_m *ec = nullptr;
    if (a->identity->QueryInterface(IID_IExternalConnection_m, (void **)&ec) >= 0 && ec) {
        ec->ReleaseConnection(1 /* EXTCONN_STRONG */, 0, a->last_closes);
        ec->Release();
    }
}
}
extern "C" void tt_extconn_acquire(tt::IUnknown *identity, const GUID &iid)
{
    if (!identity) return;
    long apt = tt_com_apartment();
    bool notify = false;
    {
        tt::ScopedLock l(extconn_lock);
        for (auto &s : extconns) if (s.id == identity && s.iid == iid) { s.refs++; return; }
        extconns.push_back({ identity, iid, 1, false, apt });
        notify = true;
    }
    if (notify) {
        IExternalConnection_m *ec = nullptr;
        if (identity->QueryInterface(IID_IExternalConnection_m, (void **)&ec) >= 0 && ec) {
            {
                tt::ScopedLock l(extconn_lock);
                for (auto &s : extconns) if (s.id == identity && s.iid == iid) { s.has_ec = true; break; }
            }
            ec->AddConnection(1 /* EXTCONN_STRONG */, 0);
            ec->Release();
        }
    }
}
static void disconnect_weak_if_unreferenced(tt::IUnknown *identity)
{
    if (!identity) return;
    {
        tt::ScopedLock l(extconn_lock);
        for (const auto &s : extconns) if (s.id == identity) return;
    }
    tt::ScopedLock l(table_lock);
    for (size_t i = 0; i < table.size();) {
        if ((table[i].flags & MSHLFLAGS_TABLEWEAK) && table[i].identity == identity) {
            table[i].removed = true;
            if (table[i].in_use == 0) {
                table_erase_at(i);
                continue;
            }
        }
        i++;
    }
}
static void extconn_release_ex(tt::IUnknown *identity, const GUID &iid, bool last_closes)
{
    if (!identity) return;
    bool notify = false;
    bool any_left = false;
    {
        tt::ScopedLock l(extconn_lock);
        for (size_t i = 0; i < extconns.size(); i++) {
            if (extconns[i].id == identity && extconns[i].iid == iid) {
                if (--extconns[i].refs > 0) return;
                notify = extconns[i].has_ec;
                extconns.erase(extconns.begin() + (long)i);
                break;
            }
        }
        for (const auto &s : extconns) if (s.id == identity) { any_left = true; break; }
    }
    if (!any_left) disconnect_weak_if_unreferenced(identity);
    if (notify) {
        EcRelArg arg = { identity, last_closes ? TRUE : FALSE };
        DWORD code = 0;
        tt_seh_guard(extconn_release_thunk, &arg, av_filter, nullptr, &code);
    }
}
extern "C" void tt_extconn_release(tt::IUnknown *identity, const GUID &iid)
{
    extconn_release_ex(identity, iid, true);
}
bool tt_marshal_lookup_registered_ps(const GUID &iid, GUID *clsid);
void tt_marshal_clear_registered_ps(long apt);
extern HRESULT tt_orpc_wrap_inproc(tt::IUnknown *itf, long src_apt, const GUID &iid, void **out);
extern HRESULT tt_urlmon_wrap_bsc_proxy(tt::IUnknown *itf, const GUID &iid, void **out);
static WINAPI HRESULT tt_CoGetPSClsid(const GUID *iid, GUID *clsid);
namespace {
bool is_typelib_ps(const GUID &iid)
{
    static const GUID CLSID_PSOAInterface_m = { 0x00020424, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    static const GUID CLSID_PSDispatch_m    = { 0x00020420, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    GUID ps{};
    return tt_CoGetPSClsid(&iid, &ps) >= 0 && (ps == CLSID_PSOAInterface_m || ps == CLSID_PSDispatch_m);
}
HRESULT wrap_cross_apt_proxy(tt::IUnknown *itf, long src_apt, const GUID &iid, void **out);

class StdMarshal final : public tt::Com<StdMarshal, IMarshal_> {
    tt::IUnknown *object_;   /* the marshalled object (null for an unmarshaller) */
    long apt_override_;
public:
    explicit StdMarshal(tt::IUnknown *o, long apt_override = -1) : object_(o), apt_override_(apt_override) { if (o) o->AddRef(); }
    ~StdMarshal() { if (object_) object_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IMarshal_ }); }
    HRESULT WINAPI GetUnmarshalClass(const GUID &, void *, DWORD, void *, DWORD, GUID *clsid) override
    {
        if (!clsid) return E_POINTER;
        *clsid = CLSID_StdMarshal_;
        return S_OK;
    }
    HRESULT WINAPI GetMarshalSizeMax(const GUID &, void *, DWORD ctx, void *, DWORD, DWORD *size) override
    {
        if (!size) return E_POINTER;
        /* Windows 11 reports a fixed 216-byte in-process OBJREF bound (header + 168) for every flag. */
        static_assert(sizeof(StdData) <= 216 - 48, "in-process data fits the Windows bound");
        *size = cross_process(ctx) ? sizeof(RemoteData) : 216 - 48;
        return S_OK;
    }
    HRESULT WINAPI MarshalInterface(IStream_ *st, const GUID &iid, void *pv, DWORD ctx, void *, DWORD flags) override
    {
        if (!st) return E_INVALIDARG;
        tt::IUnknown *src = pv ? (tt::IUnknown *)pv : object_;
        if (!src) return E_INVALIDARG;
        long cur_apt = tt_com_apartment();
        if (cur_apt < 0) return (HRESULT)0x800401F0;   /* CO_E_NOTINITIALIZED */
        long apt = apt_override_ >= 0 ? apt_override_ : cur_apt;
        if (cross_process(ctx)) {
            RemoteData d = { REMOTE_MAGIC, {} };
            HRESULT hr = orpc::export_itf(src, iid, 0, &d.ref);
            if (hr < 0) return hr;
            if (flags & (MSHLFLAGS_TABLESTRONG | MSHLFLAGS_TABLEWEAK)) d.ref.flags = (d.ref.flags & ~orpc::REF_UNCLAIMED) | orpc::REF_TABLE;
            hr = write_all(st, &d, sizeof d);
            if (hr < 0) orpc::drop_ref(d.ref);
            return hr;
        }
        if (apt > 0 && apt == cur_apt) orpc::prepare_apartment();
        tt::IUnknown *itf = nullptr;
        HRESULT hr = src->QueryInterface(iid, (void **)&itf);
        if (hr < 0) return hr;
        tt::IUnknown *id = identity_of(itf);                /* outside table_lock: calls QueryInterface + Release */
        /* If the caller registered a custom PSClsid via CoRegisterPSClsid, ask its IPSFactoryBuffer::CreateStub once per (id, iid). */
        {
            GUID ps_clsid{};
            if (::tt_marshal_lookup_registered_ps(iid, &ps_clsid)) {
                bool have_entry = false;
                {
                    tt::ScopedLock l(table_lock);
                    for (const auto &e : table) if (!e.removed && e.identity == id && e.iid == iid) { have_entry = true; break; }
                }
                if (!have_entry) {
                    typedef HRESULT (WINAPI *cgco_t)(const GUID *, DWORD, void *, const GUID *, void **);
                    static const GUID IID_IPSFactoryBuffer_loc = { 0xD5F569D0, 0x593B, 0x101A, { 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A } };
                    cgco_t cgco = (cgco_t)tt_builtin_lookup("ole32", "CoGetClassObject");
                    tt_marshal_ps::IPSFactoryBuffer_m *ps = nullptr;
                    if (cgco && cgco(&ps_clsid, 1 /* CLSCTX_INPROC_SERVER */, nullptr, &IID_IPSFactoryBuffer_loc, (void **)&ps) >= 0 && ps) {
                        tt::IUnknown *stub = nullptr;
                        HRESULT shr = ps->CreateStub(iid, id ? id : itf, (void **)&stub);
                        ps->Release();
                        if (stub) stub->Release();
                        if (shr < 0) { itf->Release(); return shr; }
                    }
                }
            }
        }
        bool strong = !(flags & MSHLFLAGS_TABLEWEAK);
        if (strong) tt_extconn_acquire(id, iid);
        void *orig_vtbl = tt_mem_readable(itf, sizeof(void *)) ? *(void *const *)itf : nullptr;
        StdData d = { STD_MAGIC, (DWORD)getpid(), 0 };
        bool reused = false;
        {
            tt::ScopedLock l(table_lock);
            if (flags == MSHLFLAGS_NORMAL) {
                for (auto &e : table) {
                    if (!e.removed && e.identity == id && e.iid == iid && e.flags == MSHLFLAGS_NORMAL && e.apt == apt) {
                        d.cookie = e.cookie;
                        e.marshals++;
                        reused = true;
                        break;
                    }
                }
            }
            if (!reused) {
                uint64_t raw_cookie = next_cookie++;
                d.cookie = strong ? raw_cookie : (raw_cookie | (1ULL << 63));
                /* a weak table entry does not keep the object alive */
                table_push({ d.cookie, itf, id, iid, flags, apt, 0, false, orig_vtbl, 1 });
            }
        }
        if (reused) {
            if (strong) tt_extconn_release(id, iid);
            itf->Release();
        } else if (!strong) {
            itf->Release();
        }
        hr = write_all(st, &d, sizeof d);
        if (hr < 0) {
            tt::IUnknown *drop = nullptr;
            {
                tt::ScopedLock l(table_lock);
                size_t idx = 0;
                if (Entry *e = table_find(d.cookie, &idx); e && !e->removed) {
                    if (e->flags == MSHLFLAGS_NORMAL && e->marshals > 1) {
                        e->marshals--;
                    } else {
                        e->removed = true;
                        if (e->in_use == 0) {
                            if (!(e->flags & MSHLFLAGS_TABLEWEAK)) drop = e->itf;
                            table_erase_at(idx);
                        }
                    }
                }
            }
            if (drop) {
                tt_extconn_release(id, iid);
                drop->Release();
            }
        }
        return hr;
    }
    HRESULT WINAPI UnmarshalInterface(IStream_ *st, const GUID &iid, void **out) override
    {
        if (!st || !out) return E_INVALIDARG;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        GUID local_iid = *piid;
        StdData d;
        HRESULT hr = read_all(st, &d.magic, 4);
        if (hr < 0) return hr;
        if (d.magic == REMOTE_MAGIC) {
            RemoteData rd;
            hr = read_all(st, &rd.ref, sizeof rd.ref);
            if (hr < 0) return hr;
            return orpc::import_itf(rd.ref, local_iid, out);
        }
        hr = read_all(st, &d.pid, sizeof d - 4);
        if (hr < 0) return hr;
        if (d.magic != STD_MAGIC || d.pid != (DWORD)getpid()) return CO_E_OBJNOTCONNECTED;
        tt::IUnknown *itf = nullptr;
        tt::IUnknown *entry_id = nullptr;
        GUID entry_iid{};
        bool release_ec = false;
        long src_apt = -1;
        bool pinned = false;
        pthread_t self = pthread_self();
        {
            tt::ScopedLock l(table_lock);
            size_t idx = 0;
            if (Entry *e = table_find(d.cookie, &idx); e && !e->removed) {
                itf = e->itf;
                entry_id = e->identity;
                entry_iid = e->iid;
                src_apt = e->apt;
                if (e->flags == MSHLFLAGS_NORMAL) {
                    if (e->marshals > 1) {
                        e->marshals--;
                        e->in_use++;
                        active_pinners.push_back({ d.cookie, self });
                        pinned = true;
                    } else if (e->in_use > 0) {
                        e->marshals = 0;
                        e->removed = true;
                        e->in_use++;
                        active_pinners.push_back({ d.cookie, self });
                        pinned = true;
                    } else {
                        /* Transfer the normal entry's existing reference directly: no AddRef needed under lock. */
                        release_ec = true;
                        table_erase_at(idx);
                    }
                } else {
                    e->in_use++;
                    active_pinners.push_back({ d.cookie, self });
                    pinned = true;
                }
            }
        }
        if (!itf) return (d.cookie & (1ULL << 63)) ? (HRESULT)0x800401FB /* CO_E_OBJNOTREG */ : CO_E_OBJNOTCONNECTED;
        if (pinned) {
            itf->AddRef();                                  /* outside table_lock while entry is pinned against Release/disconnect */
            tt::IUnknown *drop = nullptr;
            tt::IUnknown *drop_id = nullptr;
            GUID drop_iid{};
            {
                tt::ScopedLock l(table_lock);
                for (size_t i = 0; i < active_pinners.size(); i++) {
                    if (active_pinners[i].cookie == d.cookie && pthread_equal(active_pinners[i].tid, self)) {
                        active_pinners[i] = active_pinners.back();
                        active_pinners.pop_back();
                        break;
                    }
                }
                size_t idx = 0;
                if (Entry *e = table_find(d.cookie, &idx)) {
                    bool wake = e->removed;
                    if (--e->in_use == 0 && e->removed) {
                        if (!(e->flags & MSHLFLAGS_TABLEWEAK)) { drop = e->itf; drop_id = e->identity; drop_iid = e->iid; }
                        table_erase_at(idx);
                    }
                    if (wake) pthread_cond_broadcast(&table_cv);
                }
            }
            if (drop) {
                tt_extconn_release(drop_id, drop_iid);
                drop->Release();
            }
        }
        hr = wrap_cross_apt_proxy(itf, src_apt, local_iid, out);
        bool same_apt = (src_apt == tt_com_apartment());
        if (release_ec) extconn_release_ex(entry_id, entry_iid, !same_apt);
        itf->Release();
        return hr;
    }
    HRESULT WINAPI ReleaseMarshalData(IStream_ *st) override
    {
        if (!st) return E_INVALIDARG;
        StdData d;
        HRESULT hr = read_all(st, &d.magic, 4);
        if (hr < 0) return hr;
        if (d.magic == REMOTE_MAGIC) {
            RemoteData rd;
            hr = read_all(st, &rd.ref, sizeof rd.ref);
            if (hr < 0) return hr;
            orpc::drop_ref(rd.ref);
            return S_OK;
        }
        hr = read_all(st, &d.pid, sizeof d - 4);
        if (hr < 0) return hr;
        if (d.magic != STD_MAGIC || d.pid != (DWORD)getpid()) return CO_E_OBJNOTCONNECTED;
        tt::IUnknown *release = nullptr;
        tt::IUnknown *release_id = nullptr;
        GUID release_iid{};
        {
            tt::ScopedLock l(table_lock);
            size_t idx = 0;
            Entry *e = table_find(d.cookie, &idx);
            if (!e || e->removed) return S_OK;   /* Windows: data of a released or disconnected object releases nothing and succeeds */
            if (e->flags == MSHLFLAGS_NORMAL && e->marshals > 1) {
                e->marshals--;
            } else {
                e->removed = true;
                if (e->in_use == 0) {
                    if (!(e->flags & MSHLFLAGS_TABLEWEAK)) { release = e->itf; release_id = e->identity; release_iid = e->iid; }
                    table_erase_at(idx);
                }
            }
        }
        if (release) {
            tt_extconn_release(release_id, release_iid);
            safe_release(release);
        }
        return S_OK;
    }
    HRESULT WINAPI DisconnectObject(DWORD) override;
};

/* Cross-apartment in-process proxy manager exposing IUnknown, IClassFactory, IMarshal, IClientSecurity, IMultiQI */
struct InprocProxyManager {
    struct Unk final : tt::IUnknown {
        InprocProxyManager *m;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return m->qi(iid, out); }
        ULONG WINAPI AddRef() override { return m->addref(); }
        ULONG WINAPI Release() override { return m->release(); }
    } unk;
    struct Cf final : IClassFactory_m {
        InprocProxyManager *m;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return m->qi(iid, out); }
        ULONG WINAPI AddRef() override { return m->addref(); }
        ULONG WINAPI Release() override { return m->release(); }
        HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
        {
            IClassFactory_m *cf_t = __atomic_load_n(&m->cf_target, __ATOMIC_ACQUIRE);
            if (!cf_t) return E_NOINTERFACE;
            return cf_t->CreateInstance(outer, iid, out);
        }
        HRESULT WINAPI LockServer(BOOL lock) override
        {
            IClassFactory_m *cf_t = __atomic_load_n(&m->cf_target, __ATOMIC_ACQUIRE);
            if (!cf_t) return E_NOINTERFACE;
            return cf_t->LockServer(lock);
        }
    } cf;
    struct Marshal final : IMarshal_ {
        InprocProxyManager *m;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return m->qi(iid, out); }
        ULONG WINAPI AddRef() override { return m->addref(); }
        ULONG WINAPI Release() override { return m->release(); }
        HRESULT WINAPI GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid) override
        {
            StdMarshal sm(m->target, m->src_apt);
            return sm.GetUnmarshalClass(iid, m->forward_pv(pv), ctx, pvctx, flags, clsid);
        }
        HRESULT WINAPI GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size) override
        {
            StdMarshal sm(m->target, m->src_apt);
            return sm.GetMarshalSizeMax(iid, m->forward_pv(pv), ctx, pvctx, flags, size);
        }
        HRESULT WINAPI MarshalInterface(IStream_ *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags) override
        {
            StdMarshal sm(m->target, m->src_apt);
            return sm.MarshalInterface(st, iid, m->forward_pv(pv), ctx, pvctx, flags);
        }
        HRESULT WINAPI UnmarshalInterface(IStream_ *st, const GUID &iid, void **out) override
        {
            StdMarshal sm(nullptr);
            return sm.UnmarshalInterface(st, iid, out);
        }
        HRESULT WINAPI ReleaseMarshalData(IStream_ *st) override
        {
            StdMarshal sm(nullptr);
            return sm.ReleaseMarshalData(st);
        }
        HRESULT WINAPI DisconnectObject(DWORD r) override
        {
            StdMarshal sm(m->target, m->src_apt);
            return sm.DisconnectObject(r);
        }
    } marshal;
    struct CliSec final : IClientSecurity_m {
        InprocProxyManager *m;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return m->qi(iid, out); }
        ULONG WINAPI AddRef() override { return m->addref(); }
        ULONG WINAPI Release() override { return m->release(); }
        HRESULT WINAPI QueryBlanket(tt::IUnknown *pProxy, DWORD *pAuthnSvc, DWORD *pAuthzSvc, WCHAR **pServerPrincName,
                                    DWORD *pAuthnLevel, DWORD *pImpLevel, void **pAuthInfo, DWORD *pCapabilities) override
        {
            if (!pProxy) return E_INVALIDARG;
            if (m->is_local(pProxy)) return E_NOINTERFACE;
            if (!m->is_proxy_iface(pProxy)) return E_INVALIDARG;
            pthread_mutex_lock(&m->lock);
            DWORD authn_svc = m->authn_svc, authz_svc = m->authz_svc;
            DWORD authn_level = m->authn_level, imp_level = m->imp_level, caps = m->caps;
            std::u16string princ = m->princ;
            pthread_mutex_unlock(&m->lock);
            if (pServerPrincName) {
                *pServerPrincName = nullptr;
                auto alloc = (void *(WINAPI *)(SIZE_T))tt_builtin_lookup("ole32", "CoTaskMemAlloc");
                size_t bytes = (princ.size() + 1) * sizeof(WCHAR);
                WCHAR *buf = alloc ? (WCHAR *)alloc(bytes) : nullptr;
                if (!buf) return E_OUTOFMEMORY;
                memcpy(buf, princ.c_str(), bytes);
                *pServerPrincName = buf;
            }
            if (pAuthnSvc) *pAuthnSvc = authn_svc;
            if (pAuthzSvc) *pAuthzSvc = authz_svc;
            if (pAuthnLevel) *pAuthnLevel = authn_level;
            if (pImpLevel) *pImpLevel = imp_level;
            if (pAuthInfo) *pAuthInfo = nullptr;
            if (pCapabilities) *pCapabilities = caps;
            return S_OK;
        }
        HRESULT WINAPI SetBlanket(tt::IUnknown *pProxy, DWORD dwAuthnSvc, DWORD dwAuthzSvc, WCHAR *pServerPrincName,
                                  DWORD dwAuthnLevel, DWORD dwImpLevel, void *pAuthInfo, DWORD dwCapabilities) override
        {
            (void)pAuthInfo;
            if (!pProxy) return E_INVALIDARG;
            if (m->is_local(pProxy)) return E_NOINTERFACE;
            if (!m->is_proxy_iface(pProxy)) return E_INVALIDARG;
            if (dwAuthnSvc != 0 && dwAuthnSvc != 9 && dwAuthnSvc != 10 && dwAuthnSvc != 14 &&
                dwAuthnSvc != 16 && dwAuthnSvc != 0xFFFFFFFFu)
                return E_INVALIDARG;
            bool has_princ = false;
            std::u16string new_princ;
            if (pServerPrincName && pServerPrincName != (WCHAR *)(intptr_t)-1) {
                size_t len = 0;
                if (!tt_safe_cwcsnlen(pServerPrincName, 65536, &len)) return E_INVALIDARG;
                new_princ.assign((const char16_t *)pServerPrincName, len);
                has_princ = true;
            }
            pthread_mutex_lock(&m->lock);
            if (dwAuthnSvc != 0xFFFFFFFFu) m->authn_svc = dwAuthnSvc;
            if (dwAuthzSvc != 0xFFFFFFFFu) m->authz_svc = dwAuthzSvc;
            if (dwAuthnLevel != 0) m->authn_level = dwAuthnLevel;
            if (dwImpLevel != 0) m->imp_level = dwImpLevel;
            if (dwCapabilities != 0xFFFFFFFFu) m->caps = dwCapabilities;
            if (has_princ) m->princ.swap(new_princ);
            pthread_mutex_unlock(&m->lock);
            return S_OK;
        }
        HRESULT WINAPI CopyProxy(tt::IUnknown *pProxy, tt::IUnknown **ppCopy) override
        {
            if (!ppCopy) return E_POINTER;
            *ppCopy = nullptr;
            if (!pProxy) return E_INVALIDARG;
            if (m->is_local(pProxy)) return E_NOINTERFACE;
            if (!m->is_proxy_iface(pProxy)) return E_INVALIDARG;
            IClassFactory_m *cur_cf = __atomic_load_n(&m->cf_target, __ATOMIC_ACQUIRE);
            if (cur_cf) cur_cf->AddRef();
            m->target->AddRef();
            auto *copy = new (std::nothrow) InprocProxyManager(m->target, cur_cf, m->src_apt);
            if (!copy) {
                if (cur_cf) cur_cf->Release();
                m->target->Release();
                return E_OUTOFMEMORY;
            }
            pthread_mutex_lock(&m->lock);
            copy->authn_svc = m->authn_svc;
            copy->authz_svc = m->authz_svc;
            copy->authn_level = m->authn_level;
            copy->imp_level = m->imp_level;
            copy->caps = m->caps;
            std::u16string princ_copy = m->princ;
            pthread_mutex_unlock(&m->lock);
            copy->princ.swap(princ_copy);
            HRESULT hr = copy->qi(pProxy == &m->cf ? IID_IClassFactory_m : IID_IUnknown, (void **)ppCopy);
            copy->release();
            return hr;
        }
    } clisec;
    struct Mqi final : IMultiQI_m {
        InprocProxyManager *m;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return m->qi(iid, out); }
        ULONG WINAPI AddRef() override { return m->addref(); }
        ULONG WINAPI Release() override { return m->release(); }
        HRESULT WINAPI QueryMultipleInterfaces(ULONG cMQIs, MULTI_QI_m *pMQIs) override
        {
            if (!cMQIs || !pMQIs) return E_INVALIDARG;
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)cMQIs, sizeof(MULTI_QI_m), &bytes) || !tt_mem_writable(pMQIs, bytes))
                return E_INVALIDARG;
            ULONG ok = 0;
            for (ULONG i = 0; i < cMQIs; i++) {
                pMQIs[i].pItf = nullptr;
                if (!pMQIs[i].pIID || !tt_mem_readable(pMQIs[i].pIID, sizeof(GUID))) {
                    pMQIs[i].hr = E_INVALIDARG;
                    continue;
                }
                pMQIs[i].hr = m->qi(*pMQIs[i].pIID, (void **)&pMQIs[i].pItf);
                if (pMQIs[i].hr >= 0) ok++;
            }
            return ok == cMQIs ? S_OK : (ok ? S_FALSE : E_NOINTERFACE);
        }
    } mqi;

    tt::IUnknown *const target;  /* immutable, owns 1 ref */
    IClassFactory_m *cf_target;  /* owns 1 ref when non-null; write-once via lock + atomic release */
    tt::IUnknown *ec_id = nullptr;
    GUID ec_iid{};
    long src_apt;
    LONG refs = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    DWORD authn_svc = 10 /* RPC_C_AUTHN_WINNT */, authz_svc = 0, authn_level = 2 /* CONNECT */, imp_level = 3 /* IMPERSONATE */, caps = 0;
    std::u16string princ;

    InprocProxyManager(tt::IUnknown *owned_target, IClassFactory_m *owned_cf, long apt, tt::IUnknown *ec_identity = nullptr, const GUID *ec_iface = nullptr)
        : target(owned_target), cf_target(owned_cf), ec_id(ec_identity), src_apt(apt)
    {
        unk.m = this; cf.m = this; marshal.m = this; clisec.m = this; mqi.m = this;
        if (ec_id && ec_iface) { ec_iid = *ec_iface; tt_extconn_acquire(ec_id, ec_iid); }
        else ec_id = nullptr;
    }
    ~InprocProxyManager()
    {
        if (ec_id) tt_extconn_release(ec_id, ec_iid);
        if (cf_target) cf_target->Release();
        if (target) target->Release();
        pthread_mutex_destroy(&lock);
    }
    bool is_local(tt::IUnknown *p) const
    {
        return p == static_cast<const tt::IUnknown *>(&marshal) ||
               p == static_cast<const tt::IUnknown *>(&clisec) ||
               p == static_cast<const tt::IUnknown *>(&mqi);
    }
    bool is_proxy_iface(tt::IUnknown *p) const
    {
        return p == static_cast<const tt::IUnknown *>(&unk) ||
               p == static_cast<const tt::IUnknown *>(&cf);
    }
    bool is_own_tearoff(const void *p) const
    {
        return p == &unk || p == &cf || p == &marshal || p == &clisec || p == &mqi;
    }
    void *forward_pv(void *pv) const
    {
        return (!pv || is_own_tearoff(pv)) ? (void *)target : pv;
    }
    ULONG addref() { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG release()
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT qi(const GUID &iid, void **out)
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        GUID local_iid = *p;
        if (local_iid == IID_IUnknown) { *out = &unk; addref(); return S_OK; }
        if (local_iid == IID_IMarshal_ || local_iid == IID_IMarshal2_m) { *out = &marshal; addref(); return S_OK; }
        if (local_iid == IID_IClientSecurity_m) { *out = &clisec; addref(); return S_OK; }
        if (local_iid == IID_IMultiQI_m) { *out = &mqi; addref(); return S_OK; }
        if (local_iid == IID_IClassFactory_m) {
            IClassFactory_m *cur_cf = __atomic_load_n(&cf_target, __ATOMIC_ACQUIRE);
            if (!cur_cf) {
                IClassFactory_m *probe = nullptr;
                HRESULT hr = target->QueryInterface(IID_IClassFactory_m, (void **)&probe);
                if (hr < 0 || !probe) return hr < 0 ? hr : E_NOINTERFACE;
                IClassFactory_m *drop = nullptr;
                pthread_mutex_lock(&lock);
                if (!cf_target) {
                    __atomic_store_n(&cf_target, probe, __ATOMIC_RELEASE);
                } else {
                    drop = probe;
                }
                pthread_mutex_unlock(&lock);
                if (drop) drop->Release();
            }
            *out = &cf;
            addref();
            return S_OK;
        }
        return target->QueryInterface(local_iid, out);
    }
};

HRESULT wrap_cross_apt_proxy(tt::IUnknown *itf, long src_apt, const GUID &iid, void **out)
{
    long dst_apt = tt_com_apartment();
    if (src_apt >= 0 && dst_apt >= 0 && src_apt != dst_apt) {
        if (iid == IID_IUnknown || iid == IID_IClassFactory_m) {
            tt::IUnknown *got = nullptr;
            HRESULT hr = itf->QueryInterface(iid, (void **)&got);
            if (hr < 0 || !got) return hr < 0 ? hr : E_NOINTERFACE;
            IClassFactory_m *cf_ref = nullptr;
            if (iid == IID_IClassFactory_m) {
                got->AddRef();
                cf_ref = static_cast<IClassFactory_m *>(got);
            }
            tt::IUnknown *ec_id = identity_of(got);
            auto *pm = new (std::nothrow) InprocProxyManager(got, cf_ref, src_apt, ec_id, &iid);
            if (!pm) {
                if (cf_ref) cf_ref->Release();
                got->Release();
                return E_OUTOFMEMORY;
            }
            hr = pm->qi(iid, out);
            pm->release();
            return hr;
        }
        if (iid == tt_marshal_ps::IID_IDataObject_m) {
            tt_marshal_ps::IDataObject_m *got = nullptr;
            HRESULT hr = itf->QueryInterface(iid, (void **)&got);
            if (hr < 0 || !got) return hr < 0 ? hr : E_NOINTERFACE;
            auto *px = new (std::nothrow) tt_marshal_ps::DataObjectProxy(got);
            if (!px) { got->Release(); return E_OUTOFMEMORY; }
            *out = static_cast<tt_marshal_ps::IDataObject_m *>(px);
            return S_OK;
        }
        if (iid == IID_IDBProperties_m) {
            IDBProperties_m *got = nullptr;
            HRESULT hr = itf->QueryInterface(iid, (void **)&got);
            if (hr < 0 || !got) return hr < 0 ? hr : E_NOINTERFACE;
            auto *px = new (std::nothrow) tt_marshal_ps::DBPropertiesProxy(got);
            if (!px) { got->Release(); return E_OUTOFMEMORY; }
            *out = static_cast<IDBProperties_m *>(px);
            return S_OK;
        }
        if (iid == IID_IDispatchEx_m) {
            IDispatchEx_m *got = nullptr;
            HRESULT hr = itf->QueryInterface(iid, (void **)&got);
            if (hr < 0 || !got) return hr < 0 ? hr : E_NOINTERFACE;
            auto *px = new (std::nothrow) tt_marshal_ps::DispatchExProxy(got);
            if (!px) { got->Release(); return E_OUTOFMEMORY; }
            *out = static_cast<IDispatchEx_m *>(px);
            return S_OK;
        }
        {
            HRESULT bhr = ::tt_urlmon_wrap_bsc_proxy(itf, iid, out);
            if (bhr != E_NOINTERFACE) return bhr;
        }
        if (is_typelib_ps(iid)) {
            long orpc_apt = (src_apt == kSyntheticHostStaApt) ? 0 : src_apt;
            HRESULT phr = tt_orpc_wrap_inproc(itf, orpc_apt, iid, out);
            if (phr >= 0) return phr;
        }
    }
    return itf->QueryInterface(iid, out);
}

/* drops every table entry of the object (CoDisconnectObject, IMarshal::DisconnectObject) */
void disconnect(tt::IUnknown *identity)
{
    struct DropEC { tt::IUnknown *itf, *id; GUID iid; };
    std::vector<DropEC> drop;
    pthread_t self = pthread_self();
    {
        tt::ScopedLock l(table_lock);
        for (;;) {
            bool wait_weak = false;
            for (size_t i = 0; i < table.size();) {
                if (table[i].identity == identity) {
                    table[i].removed = true;
                    if (table[i].in_use == 0) {
                        if (!(table[i].flags & MSHLFLAGS_TABLEWEAK)) drop.push_back({ table[i].itf, table[i].identity, table[i].iid });
                        table_erase_at(i);
                        continue;
                    }
                    if (table[i].flags & MSHLFLAGS_TABLEWEAK) {
                        /* Weak entries hold no ref: wait for other threads' unlocked AddRef() to finish
                         * before CoDisconnectObject returns so the caller's destructor cannot UAF. */
                        for (const Pinner &p : active_pinners) {
                            if (p.cookie == table[i].cookie && !pthread_equal(p.tid, self)) {
                                wait_weak = true;
                                break;
                            }
                        }
                    }
                }
                i++;
            }
            if (!wait_weak) break;
            pthread_cond_wait(&table_cv, &table_lock);
        }
    }
    for (auto &d : drop) { tt_extconn_release(d.id, d.iid); safe_release(d.itf); }
}
}   /* namespace */
void tt_marshal_revoke_apartment(long apt)
{
    struct DropEC { tt::IUnknown *itf, *id; GUID iid; void *orig_vtbl; };
    std::vector<DropEC> drop;
    pthread_t self = pthread_self();
    {
        tt::ScopedLock l(table_lock);
        for (;;) {
            bool wait_weak = false;
            for (size_t i = 0; i < table.size();) {
                if (table[i].apt == apt) {
                    table[i].removed = true;
                    if (table[i].in_use == 0) {
                        if (!(table[i].flags & MSHLFLAGS_TABLEWEAK)) drop.push_back({ table[i].itf, table[i].identity, table[i].iid, table[i].orig_vtbl });
                        table_erase_at(i);
                        continue;
                    }
                    if (table[i].flags & MSHLFLAGS_TABLEWEAK) {
                        /* Weak entries hold no ref: wait for other threads' unlocked AddRef() to finish
                         * before CoUninitialize() returns so the caller's teardown cannot UAF. */
                        for (const Pinner &p : active_pinners) {
                            if (p.cookie == table[i].cookie && !pthread_equal(p.tid, self)) {
                                wait_weak = true;
                                break;
                            }
                        }
                    }
                }
                i++;
            }
            if (!wait_weak) break;
            pthread_cond_wait(&table_cv, &table_lock);
        }
    }
    for (auto &d : drop) {
        /* Skip objects whose storage was already reclaimed (e.g. stack-allocated objects leaked in marshal streams). */
        if (d.orig_vtbl && (!tt_mem_readable(d.itf, sizeof(void *)) || *(void *const *)d.itf != d.orig_vtbl)) continue;
        tt_extconn_release(d.id, d.iid);
        safe_release(d.itf);
    }
    /* Clear any leftover extconn slots owned by this shutting-down apartment so leaked client proxies do not poison later runs. */
    {
        tt::ScopedLock l(extconn_lock);
        for (size_t i = 0; i < extconns.size();) {
            if (extconns[i].apt == apt) extconns.erase(extconns.begin() + (long)i);
            else i++;
        }
    }
    ::tt_marshal_clear_registered_ps(apt);
}
namespace {
HRESULT WINAPI StdMarshal::DisconnectObject(DWORD)
{
    if (object_) if (tt::IUnknown *id = identity_of(object_)) disconnect(id);
    return S_OK;
}

/* ---- the free-threaded marshaller: an aggregatable object; IMarshal/IAgileObject delegate to the outer unknown ---- */
#pragma pack(push, 4)
struct FtmData { DWORD flags; uint64_t object; GUID secret; };
#pragma pack(pop)
static_assert(sizeof(FtmData) == 28, "FtmData wire layout must be 28 bytes");

struct FtmEntry { tt::IUnknown *itf; DWORD flags; size_t count; size_t in_use; size_t pending_releases; };
pthread_mutex_t ftm_lock = PTHREAD_MUTEX_INITIALIZER;
bool ftm_secret_ready = false;
GUID ftm_secret = {};
std::vector<FtmEntry> ftm_entries;

GUID ftm_get_secret_locked()
{
    if (!ftm_secret_ready) {
        if (getrandom(&ftm_secret, sizeof ftm_secret, 0) != (ssize_t)sizeof ftm_secret) {
            ftm_secret.d1 = (DWORD)getpid() ^ 0x46544D31u;
            ftm_secret.d2 = (WORD)(uintptr_t)&ftm_secret;
            ftm_secret.d3 = 0x976Au;
        }
        ftm_secret_ready = true;
    }
    return ftm_secret;
}

HRESULT ftm_get_unmarshal_class(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid)
{
    if (!clsid || !tt_mem_writable(clsid, sizeof(GUID))) return E_POINTER;
    (void)iid; (void)pv; (void)pvctx; (void)flags;
    *clsid = ctx == MSHCTX_INPROC || ctx == MSHCTX_CROSSCTX ? CLSID_InProcFreeMarshaler_ : CLSID_FtmStdMarshal_;
    return S_OK;
}
HRESULT ftm_get_marshal_size_max(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size)
{
    if (!size || !tt_mem_writable(size, sizeof(DWORD))) return E_POINTER;
    if (ctx == MSHCTX_INPROC || ctx == MSHCTX_CROSSCTX) { *size = sizeof(FtmData); return S_OK; }
    StdMarshal std(nullptr);
    return std.GetMarshalSizeMax(iid, pv, ctx, pvctx, flags, size);
}
HRESULT ftm_marshal_interface(IStream_ *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags)
{
    if (!st || !pv) return E_INVALIDARG;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    GUID local_iid = *piid;
    if (ctx != MSHCTX_INPROC && ctx != MSHCTX_CROSSCTX) {
        StdMarshal *std = new (std::nothrow) StdMarshal(nullptr);
        if (!std) return E_OUTOFMEMORY;
        HRESULT hr = std->MarshalInterface(st, local_iid, pv, ctx, pvctx, flags);
        std->Release();
        return hr;
    }
    tt::IUnknown *itf = nullptr;
    HRESULT hr = ((tt::IUnknown *)pv)->QueryInterface(local_iid, (void **)&itf);
    if (hr < 0) return hr;
    FtmData d = { flags, (uint64_t)(uintptr_t)itf, {} };
    {
        tt::ScopedLock l(ftm_lock);
        d.secret = ftm_get_secret_locked();
    }
    hr = write_all(st, &d, sizeof d);
    if (hr < 0) { itf->Release(); return hr; }
    {
        tt::ScopedLock l(ftm_lock);
        bool found = false;
        for (FtmEntry &e : ftm_entries) {
            if (e.itf == itf && e.flags == flags) { e.count++; found = true; break; }
        }
        if (!found) ftm_entries.push_back({ itf, flags, 1, 0, 0 });
    }
    if (flags & MSHLFLAGS_TABLEWEAK) itf->Release();   /* the data holds a reference, except weak */
    return S_OK;
}
HRESULT ftm_unmarshal_interface(IStream_ *st, const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    if (!st) return E_INVALIDARG;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    GUID local_iid = *piid;
    FtmData d;
    HRESULT hr = read_all(st, &d, sizeof d);
    if (hr < 0) return hr;
    if (!d.object || (sizeof(void *) == 4 && (d.object >> 32) != 0)) return CO_E_OBJNOTCONNECTED;
    tt::IUnknown *itf = (tt::IUnknown *)(uintptr_t)d.object;
    bool normal = !(d.flags & (MSHLFLAGS_TABLESTRONG | MSHLFLAGS_TABLEWEAK));
    {
        tt::ScopedLock l(ftm_lock);
        if (!ftm_secret_ready || !(d.secret == ftm_secret)) return CO_E_OBJNOTCONNECTED;
        bool found = false;
        for (size_t i = 0; i < ftm_entries.size(); i++) {
            FtmEntry &e = ftm_entries[i];
            if (e.itf != itf || e.flags != d.flags || e.count == 0) continue;
            if (normal) {
                e.count--;
                if (e.count == 0 && e.in_use == 0) ftm_entries.erase(ftm_entries.begin() + (long)i);
            } else {
                e.in_use++;
            }
            found = true;
            break;
        }
        if (!found) return CO_E_OBJNOTCONNECTED;
    }
    hr = itf->QueryInterface(local_iid, out);
    if (normal) {
        itf->Release();   /* normal data is consumed */
    } else {
        size_t rels = 0;
        {
            tt::ScopedLock l(ftm_lock);
            for (size_t i = 0; i < ftm_entries.size(); i++) {
                FtmEntry &e = ftm_entries[i];
                if (e.itf != itf || e.flags != d.flags) continue;
                if (--e.in_use == 0) {
                    rels = e.pending_releases;
                    e.pending_releases = 0;
                    if (e.count == 0) ftm_entries.erase(ftm_entries.begin() + (long)i);
                }
                break;
            }
        }
        while (rels--) itf->Release();
    }
    return hr;
}
HRESULT ftm_release_marshal_data(IStream_ *st)
{
    if (!st) return E_INVALIDARG;
    FtmData d;
    HRESULT hr = read_all(st, &d, sizeof d);
    if (hr < 0) return hr;
    if (!d.object || (sizeof(void *) == 4 && (d.object >> 32) != 0)) return CO_E_OBJNOTCONNECTED;
    tt::IUnknown *itf = (tt::IUnknown *)(uintptr_t)d.object;
    bool need_rel = !(d.flags & MSHLFLAGS_TABLEWEAK);
    {
        tt::ScopedLock l(ftm_lock);
        if (!ftm_secret_ready || !(d.secret == ftm_secret)) return CO_E_OBJNOTCONNECTED;
        bool found = false;
        for (size_t i = 0; i < ftm_entries.size(); i++) {
            FtmEntry &e = ftm_entries[i];
            if (e.itf != itf || e.flags != d.flags || e.count == 0) continue;
            e.count--;
            if (e.in_use > 0) {
                if (need_rel) { e.pending_releases++; need_rel = false; }
            } else if (e.count == 0) {
                ftm_entries.erase(ftm_entries.begin() + (long)i);
            }
            found = true;
            break;
        }
        if (!found) return CO_E_OBJNOTCONNECTED;
    }
    if (need_rel) itf->Release();
    return S_OK;
}

struct Ftm;
struct FtmInner final : tt::IUnknown {   /* the non-delegating IUnknown the aggregator keeps */
    Ftm *ftm;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
};
struct FtmMarshal final : IMarshal_ {
    Ftm *ftm;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid) override
    { return ftm_get_unmarshal_class(iid, pv, ctx, pvctx, flags, clsid); }
    HRESULT WINAPI GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size) override
    { return ftm_get_marshal_size_max(iid, pv, ctx, pvctx, flags, size); }
    HRESULT WINAPI MarshalInterface(IStream_ *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags) override
    { return ftm_marshal_interface(st, iid, pv, ctx, pvctx, flags); }
    HRESULT WINAPI UnmarshalInterface(IStream_ *st, const GUID &iid, void **out) override
    { return ftm_unmarshal_interface(st, iid, out); }
    HRESULT WINAPI ReleaseMarshalData(IStream_ *st) override { return ftm_release_marshal_data(st); }
    HRESULT WINAPI DisconnectObject(DWORD) override { return S_OK; }
};
struct FtmAgile final : tt::IUnknown {   /* Win8+ FTM also exposes IAgileObject (empty marker interface) */
    Ftm *ftm;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
};
struct Ftm {
    LONG refs = 1;
    tt::IUnknown *outer;
    FtmInner inner;
    FtmMarshal marshal;
    FtmAgile agile;
};
HRESULT WINAPI FtmInner::QueryInterface(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
    if (*piid == IID_IUnknown) { *out = this; AddRef(); return S_OK; }
    if (*piid == IID_IMarshal_ || *piid == IID_IMarshal2_m) { *out = &ftm->marshal; ftm->marshal.AddRef(); return S_OK; }
    if (*piid == IID_IAgileObject_m) { *out = &ftm->agile; ftm->agile.AddRef(); return S_OK; }
    return E_NOINTERFACE;
}
ULONG WINAPI FtmInner::AddRef() { return (ULONG)__atomic_add_fetch(&ftm->refs, 1, __ATOMIC_ACQ_REL); }
ULONG WINAPI FtmInner::Release()
{
    LONG r = __atomic_sub_fetch(&ftm->refs, 1, __ATOMIC_ACQ_REL);
    if (!r) delete ftm;
    return (ULONG)r;
}
HRESULT WINAPI FtmMarshal::QueryInterface(const GUID &iid, void **out) { return ftm->outer->QueryInterface(iid, out); }
ULONG WINAPI FtmMarshal::AddRef() { return ftm->outer->AddRef(); }
ULONG WINAPI FtmMarshal::Release() { return ftm->outer->Release(); }
HRESULT WINAPI FtmAgile::QueryInterface(const GUID &iid, void **out) { return ftm->outer->QueryInterface(iid, out); }
ULONG WINAPI FtmAgile::AddRef() { return ftm->outer->AddRef(); }
ULONG WINAPI FtmAgile::Release() { return ftm->outer->Release(); }

/* Stateless tear-off FTM IMarshal for builtin COM classes: holds one strong ref on `outer` and delegates
 * QueryInterface back to `outer`, preserving canonical IUnknown identity with zero per-class fields. */
class FtmTearOff final : public IMarshal_ {
    LONG refs_ = 1;
    tt::IUnknown *outer_;
public:
    explicit FtmTearOff(tt::IUnknown *outer) : outer_(outer) { outer_->AddRef(); }
    ~FtmTearOff() { outer_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IMarshal_ || *piid == IID_IMarshal2_m) {
            AddRef();
            *out = static_cast<IMarshal_ *>(this);
            return S_OK;
        }
        return outer_->QueryInterface(*piid, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid) override
    { return ftm_get_unmarshal_class(iid, pv ? pv : (void *)outer_, ctx, pvctx, flags, clsid); }
    HRESULT WINAPI GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size) override
    { return ftm_get_marshal_size_max(iid, pv ? pv : (void *)outer_, ctx, pvctx, flags, size); }
    HRESULT WINAPI MarshalInterface(IStream_ *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags) override
    { return ftm_marshal_interface(st, iid, pv ? pv : (void *)outer_, ctx, pvctx, flags); }
    HRESULT WINAPI UnmarshalInterface(IStream_ *st, const GUID &iid, void **out) override
    { return ftm_unmarshal_interface(st, iid, out); }
    HRESULT WINAPI ReleaseMarshalData(IStream_ *st) override { return ftm_release_marshal_data(st); }
    HRESULT WINAPI DisconnectObject(DWORD) override { return S_OK; }
};

Ftm *new_ftm(tt::IUnknown *outer)
{
    Ftm *f = new Ftm;
    f->inner.ftm = f; f->marshal.ftm = f; f->agile.ftm = f;
    f->outer = outer ? outer : &f->inner;
    return f;
}
HRESULT create_ftm(const GUID &iid, void **out) { Ftm *f = new_ftm(nullptr); HRESULT hr = f->inner.QueryInterface(iid, out); f->inner.Release(); return hr; }

/* the IMarshal that marshals `unk`: its own, else the standard one */
IMarshal_ *marshaller_for(tt::IUnknown *unk)
{
    IMarshal_ *m = nullptr;
    if (unk->QueryInterface(IID_IMarshal_, (void **)&m) >= 0 && m) return m;
    return new StdMarshal(unk);
}
/* the IMarshal that unmarshals data of class `clsid` */
HRESULT unmarshaller(const GUID &clsid, IMarshal_ **out)
{
    *out = nullptr;
    if (clsid == CLSID_StdMarshal_ || clsid == CLSID_FtmStdMarshal_) { *out = new StdMarshal(nullptr); return S_OK; }
    if (clsid == CLSID_InProcFreeMarshaler_) return create_ftm(IID_IMarshal_, (void **)out);
    typedef HRESULT (WINAPI *cci_t)(const GUID &, tt::IUnknown *, DWORD, const GUID &, void **);
    cci_t cci = (cci_t)tt_builtin_lookup("ole32", "CoCreateInstance");
    return cci ? cci(clsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */, IID_IMarshal_, (void **)out) : REGDB_E_CLASSNOTREG;
}
HRESULT read_header(IStream_ *st, ObjrefCustom *h)
{
    HRESULT hr = read_all(st, h, sizeof *h);
    if (hr < 0) return hr;
    if (h->signature != OBJREF_SIGNATURE || h->flags != OBJREF_CUSTOM) return RPC_E_INVALID_OBJREF;
    return S_OK;
}
}   /* namespace */

TT_COM_CLASS(InProcFreeMarshaler, CLSID_InProcFreeMarshaler_, create_ftm)

HRESULT tt_com_qi_ftm(tt::IUnknown *outer, const GUID &iid, void **out, bool with_agile)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
    if (!outer) return E_INVALIDARG;
    if (*piid == IID_IMarshal_ || *piid == IID_IMarshal2_m) {
        auto *t = new (std::nothrow) FtmTearOff(outer);
        if (!t) return E_OUTOFMEMORY;
        *out = static_cast<IMarshal_ *>(t);
        return S_OK;
    }
    if (with_agile && *piid == IID_IAgileObject_m) {
        outer->AddRef();
        *out = outer;
        return S_OK;
    }
    return E_NOINTERFACE;
}

HRESULT tt_marshal_wrap_sta_proxy(tt::IUnknown *obj, const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    if (!obj) return E_INVALIDARG;
    GUID local_iid = *piid;
    bool proxy_iid = (local_iid == IID_IUnknown || local_iid == IID_IMarshal_ || local_iid == IID_IMarshal2_m ||
                      local_iid == IID_IClientSecurity_m || local_iid == IID_IMultiQI_m || local_iid == IID_IClassFactory_m);
    if (!proxy_iid) return obj->QueryInterface(local_iid, out);
    /* Objects that already implement IMarshal handle their own cross-apartment marshaling. */
    IMarshal_ *own_m = nullptr;
    if (obj->QueryInterface(IID_IMarshal_, (void **)&own_m) >= 0 && own_m) {
        own_m->Release();
        return obj->QueryInterface(local_iid, out);
    }
    tt::IUnknown *canon = nullptr;
    HRESULT hr = obj->QueryInterface(IID_IUnknown, (void **)&canon);
    if (hr < 0 || !canon) return hr < 0 ? hr : E_NOINTERFACE;
    /* Synthetic host-STA apartment ID (kSyntheticHostStaApt != 0 MTA) so re-marshaling carries STA origin. */
    auto *pm = new (std::nothrow) InprocProxyManager(canon, nullptr, kSyntheticHostStaApt);
    if (!pm) {
        canon->Release();
        return E_OUTOFMEMORY;
    }
    hr = pm->qi(local_iid, out);
    pm->release();
    return hr;
}

/* ---- standard ole32 IPSFactoryBuffer (CLSID_PSFactoryBuffer = {00000320-...}) ---- */
namespace tt_marshal_ps {
struct IRpcStubBuffer_m : tt::IUnknown {
    virtual HRESULT WINAPI Connect(tt::IUnknown *server) = 0;
    virtual void WINAPI Disconnect() = 0;
    virtual HRESULT WINAPI Invoke(void *msg, tt::IUnknown *channel) = 0;
    virtual IRpcStubBuffer_m *WINAPI IsIIDSupported(const GUID &iid) = 0;
    virtual ULONG WINAPI CountRefs() = 0;
    virtual HRESULT WINAPI DebugServerQueryInterface(void **ppv) = 0;
    virtual void WINAPI DebugServerRelease(void *pv) = 0;
};
struct IRpcProxyBuffer_m : tt::IUnknown {
    virtual HRESULT WINAPI Connect(tt::IUnknown *channel) = 0;
    virtual void WINAPI Disconnect() = 0;
};
struct IPersist_m : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *clsid) = 0;
};
struct ITypeLib_m : tt::IUnknown {
    virtual UINT WINAPI GetTypeInfoCount() = 0;
};
} // namespace tt_marshal_ps

namespace {
using namespace tt_marshal_ps;
TT_GUID(CLSID_PSFactoryBuffer_, 0x00000320, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPSFactoryBuffer_m, 0xD5F569D0, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
TT_GUID(IID_IRpcStubBuffer_m,   0xD5F56AFC, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
TT_GUID(IID_IRpcProxyBuffer_m,  0xD5F56A34, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
TT_GUID(IID_IPersist_m,         0x0000010C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITypeLib_m,         0x00020402, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ISequentialStream_m, 0x0C733A30, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);

class Ole32ProxyBuffer;
struct Ole32ProxyIface {
    void *const *lpVtbl;
    Ole32ProxyBuffer *owner;
};
WINAPI HRESULT proxy_iface_qi(Ole32ProxyIface *This, const GUID &iid, void **out);
WINAPI ULONG proxy_iface_addref(Ole32ProxyIface *This);
WINAPI ULONG proxy_iface_release(Ole32ProxyIface *This);
WINAPI HRESULT proxy_persist_get_class_id(Ole32ProxyIface *This, GUID *clsid);
static void *const persist_proxy_vtbl[4] = {
    (void *)proxy_iface_qi, (void *)proxy_iface_addref, (void *)proxy_iface_release,
    (void *)proxy_persist_get_class_id,
};
#if TT_64
WINAPI HRESULT proxy_iface_stub(Ole32ProxyIface *This);
/* 3 IUnknown slots + 32 safe fallback slots so calls on standard interface proxies never jump past the vtable */
static void *const proxy_iface_vtbl[35] = {
    (void *)proxy_iface_qi, (void *)proxy_iface_addref, (void *)proxy_iface_release,
    (void *)proxy_iface_stub, (void *)proxy_iface_stub, (void *)proxy_iface_stub, (void *)proxy_iface_stub,
    (void *)proxy_iface_stub, (void *)proxy_iface_stub, (void *)proxy_iface_stub, (void *)proxy_iface_stub,
    (void *)proxy_iface_stub, (void *)proxy_iface_stub, (void *)proxy_iface_stub, (void *)proxy_iface_stub,
    (void *)proxy_iface_stub, (void *)proxy_iface_stub, (void *)proxy_iface_stub, (void *)proxy_iface_stub,
    (void *)proxy_iface_stub, (void *)proxy_iface_stub, (void *)proxy_iface_stub, (void *)proxy_iface_stub,
    (void *)proxy_iface_stub, (void *)proxy_iface_stub, (void *)proxy_iface_stub, (void *)proxy_iface_stub,
    (void *)proxy_iface_stub, (void *)proxy_iface_stub, (void *)proxy_iface_stub, (void *)proxy_iface_stub,
    (void *)proxy_iface_stub, (void *)proxy_iface_stub, (void *)proxy_iface_stub, (void *)proxy_iface_stub,
};
#else
/* On i386 (stdcall, callee-clean), each COM vtable slot must pop its exact argument byte count
 * (4 bytes for This + 4*ExtraWords, accounting for 8-byte by-value params like LARGE_INTEGER/SIZE/POINTL). */
template <size_t N> struct ProxyWords { DWORD w[N]; };
HRESULT proxy_iface_stub_body(Ole32ProxyIface *This);
WINAPI HRESULT proxy_iface_stub_w0(Ole32ProxyIface *This) { return proxy_iface_stub_body(This); }
template <size_t ExtraWords>
WINAPI HRESULT proxy_iface_stub_w(Ole32ProxyIface *This, ProxyWords<ExtraWords>) { return proxy_iface_stub_body(This); }
template <size_t... ExtraWords>
struct ProxyVtbl {
    static inline void *const vtbl[3 + sizeof...(ExtraWords)] = {
        (void *)proxy_iface_qi, (void *)proxy_iface_addref, (void *)proxy_iface_release,
        (ExtraWords == 0 ? (void *)proxy_iface_stub_w0 : (void *)proxy_iface_stub_w<ExtraWords ? ExtraWords : 1>)...
    };
};
#endif

void *const *ole32_std_iid_vtbl(const GUID &g)
{
#if TT_64
#define STD_VTBL(...) proxy_iface_vtbl
#else
#define STD_VTBL(...) ProxyVtbl<__VA_ARGS__>::vtbl
#endif
    if (g == IID_ISequentialStream_m) return STD_VTBL(3, 3);
    static const BYTE ole_tail[8] = { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 };
    if (g.d2 != 0 || g.d3 != 0 || memcmp(g.d4, ole_tail, 8) != 0) return nullptr;
    switch (g.d1) {
    case 0x00000001: return STD_VTBL(3, 1); /* IClassFactory */
    case 0x00000003: return STD_VTBL(6, 6, 6, 3, 1, 1); /* IMarshal */
    case 0x0000000A: return STD_VTBL(5, 5, 0, 2, 5, 5, 2); /* ILockBytes */
    case 0x0000000B: return STD_VTBL(5, 5, 5, 6, 4, 4, 1, 0, 4, 1, 2, 4, 1, 2, 2); /* IStorage */
    case 0x0000000C: return STD_VTBL(3, 3, 4, 2, 5, 1, 0, 5, 5, 2, 1); /* IStream */
    case 0x0000000D: return STD_VTBL(3, 1, 0, 1); /* IEnumSTATSTG */
    case 0x0000000E: return STD_VTBL(1, 1, 0, 1, 1, 1, 2, 2, 1, 1); /* IBindCtx */
    case 0x0000000F: return STD_VTBL(1, 0, 1, 2, 1, 4, 4, 4, 3, 2, 1, 1, 3, 3, 1, 2, 2, 3, 5, 1); /* IMoniker */
    case 0x00000010: return STD_VTBL(4, 1, 1, 2, 2, 2, 1); /* IRunningObjectTable */
    case 0x00000019: return STD_VTBL(2, 3); /* IExternalConnection */
    case 0x00000100: return STD_VTBL(3, 1, 0, 1); /* IEnumUnknown */
    case 0x00000101: return STD_VTBL(3, 1, 0, 1); /* IEnumString */
    case 0x00000102: return STD_VTBL(3, 1, 0, 1); /* IEnumMoniker */
    case 0x00000103: return STD_VTBL(3, 1, 0, 1); /* IEnumFORMATETC */
    case 0x00000104: return STD_VTBL(3, 1, 0, 1); /* IEnumOLEVERB */
    case 0x00000105: return STD_VTBL(3, 1, 0, 1); /* IEnumSTATDATA */
    case 0x00000109: return STD_VTBL(1, 0, 1, 2, 1); /* IPersistStream */
    case 0x0000010A: return STD_VTBL(1, 0, 1, 1, 2, 1, 0); /* IPersistStorage */
    case 0x0000010B: return STD_VTBL(1, 0, 2, 2, 1, 1); /* IPersistFile */
    case 0x0000010C: return persist_proxy_vtbl; /* IPersist */
    case 0x0000010D: return STD_VTBL(10, 6, 4, 1, 3, 3); /* IViewObject */
    case 0x0000010E: return STD_VTBL(2, 2, 1, 2, 3, 2, 4, 1, 1); /* IDataObject */
    case 0x0000010F: return STD_VTBL(2, 2, 1, 0, 0); /* IAdviseSink */
    case 0x00000112: return STD_VTBL(1, 1, 2, 1, 2, 3, 3, 2, 6, 1, 0, 0, 1, 2, 2, 2, 2, 1, 1, 2, 1); /* IOleObject */
    case 0x00000114: return STD_VTBL(1, 1); /* IOleWindow */
    case 0x00000116: return STD_VTBL(1, 1, 1, 1, 1, 2, 2, 3, 1, 1, 1, 2); /* IOleInPlaceFrame */
    case 0x00000118: return STD_VTBL(0, 3, 1, 0, 1, 0); /* IOleClientSite */
    case 0x00000119: return STD_VTBL(1, 1, 0, 0, 0, 5, 2, 1, 0, 0, 0, 1); /* IOleInPlaceSite */
    case 0x0000011B: return STD_VTBL(4, 2, 1); /* IOleContainer */
    case 0x00000121: return STD_VTBL(2, 1); /* IDropSource */
    case 0x00000122: return STD_VTBL(5, 4, 0, 5); /* IDropTarget */
    case 0x00000126: return STD_VTBL(1, 1, 0, 2, 1); /* IRunnableObject */
    case 0x00000127: return STD_VTBL(10, 6, 4, 1, 3, 3, 4); /* IViewObject2 */
    case 0x00000131: return STD_VTBL(5, 3, 2); /* IRemUnknown */
    case 0x00000143: return STD_VTBL(5, 3, 2, 5); /* IRemUnknown2 */
    case 0x00020402: return STD_VTBL(0, 2, 2, 2, 1, 1, 5, 3, 5, 1); /* ITypeLib */
    default:
        return nullptr;
    }
#undef STD_VTBL
}

bool is_ole32_std_iid(const GUID &g) { return ole32_std_iid_vtbl(g) != nullptr; }

static std::shared_ptr<tt::IUnknown> wrap_com_owned(tt::IUnknown *u)
{
    return u ? std::shared_ptr<tt::IUnknown>(u, safe_release) : std::shared_ptr<tt::IUnknown>();
}

class Ole32StubBuffer final : public IRpcStubBuffer_m {
    LONG refs_ = 1;
    GUID iid_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::shared_ptr<tt::IUnknown> server_;
    std::shared_ptr<tt::IUnknown> snap_server()
    {
        pthread_mutex_lock(&mu_);
        std::shared_ptr<tt::IUnknown> s = server_;
        pthread_mutex_unlock(&mu_);
        return s;
    }
public:
    Ole32StubBuffer(const GUID &iid, tt::IUnknown *srv) : iid_(iid), server_(wrap_com_owned(srv)) {}
    ~Ole32StubBuffer() { Disconnect(); pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_IUnknown || *piid == IID_IRpcStubBuffer_m) { *out = this; AddRef(); return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI Connect(tt::IUnknown *srv) override
    {
        if (!srv) return E_INVALIDARG;
        tt::IUnknown *obj = nullptr;
        HRESULT hr = srv->QueryInterface(iid_, (void **)&obj);
        std::shared_ptr<tt::IUnknown> next = (hr >= 0) ? wrap_com_owned(obj) : std::shared_ptr<tt::IUnknown>();
        std::shared_ptr<tt::IUnknown> old;
        pthread_mutex_lock(&mu_);
        old = std::move(server_);
        server_ = std::move(next);
        pthread_mutex_unlock(&mu_);
        old.reset();
        return hr;
    }
    void WINAPI Disconnect() override
    {
        std::shared_ptr<tt::IUnknown> old;
        pthread_mutex_lock(&mu_);
        old = std::move(server_);
        pthread_mutex_unlock(&mu_);
        old.reset();
    }
    HRESULT WINAPI Invoke(void *pmsg, tt::IUnknown *pchan) override
    {
        auto *msg = (RPCOLEMESSAGE_ *)pmsg;
        if (!msg || !pchan) return E_INVALIDARG;
        if (iid_ == IID_IPersist_m && (msg->ProcNum & ~0x8000u) == 3) {
            std::shared_ptr<tt::IUnknown> srv = snap_server();
            if (!srv) return (HRESULT)0x8000FFFF;
            GUID clsid = {};
            HRESULT mhr = static_cast<IPersist_m *>(srv.get())->GetClassID(&clsid);
            srv.reset();
            auto *ch = static_cast<IRpcChannelBuffer_ *>(pchan);
            msg->BufferLength = sizeof(GUID) + sizeof(HRESULT);
            HRESULT hr = ch->GetBuffer(msg, iid_);
            if (hr >= 0) {
                if (msg->Buffer && msg->BufferLength >= sizeof(GUID) + sizeof(HRESULT)) {
                    memcpy(msg->Buffer, &clsid, sizeof(GUID));
                    memcpy((BYTE *)msg->Buffer + sizeof(GUID), &mhr, sizeof(HRESULT));
                } else {
                    hr = E_OUTOFMEMORY;
                }
            }
            return hr;
        }
        if (iid_ == IID_ITypeLib_m && (msg->ProcNum & ~0x8000u) == 3) {
            std::shared_ptr<tt::IUnknown> srv = snap_server();
            if (!srv) return (HRESULT)0x8000FFFF;
            DWORD count = (DWORD)static_cast<ITypeLib_m *>(srv.get())->GetTypeInfoCount();
            srv.reset();
            auto *ch = static_cast<IRpcChannelBuffer_ *>(pchan);
            msg->BufferLength = sizeof(DWORD) + sizeof(HRESULT);
            HRESULT hr = ch->GetBuffer(msg, iid_);
            if (hr >= 0) {
                if (msg->Buffer && msg->BufferLength >= sizeof(DWORD) + sizeof(HRESULT)) {
                    HRESULT mhr = S_OK;
                    memcpy(msg->Buffer, &count, sizeof(DWORD));
                    memcpy((BYTE *)msg->Buffer + sizeof(DWORD), &mhr, sizeof(HRESULT));
                } else {
                    hr = E_OUTOFMEMORY;
                }
            }
            return hr;
        }
        return E_NOTIMPL;
    }
    IRpcStubBuffer_m *WINAPI IsIIDSupported(const GUID &iid) override
    {
        if (iid == iid_) { AddRef(); return this; }
        return nullptr;
    }
    ULONG WINAPI CountRefs() override
    {
        pthread_mutex_lock(&mu_);
        ULONG n = server_ ? 1u : 0u;
        pthread_mutex_unlock(&mu_);
        return n;
    }
    HRESULT WINAPI DebugServerQueryInterface(void **ppv) override
    {
        if (!ppv) return E_POINTER;
        pthread_mutex_lock(&mu_);
        *ppv = server_.get();
        pthread_mutex_unlock(&mu_);
        return *ppv ? S_OK : (HRESULT)0x8000FFFF;
    }
    void WINAPI DebugServerRelease(void *) override {}
};

class Ole32ProxyBuffer final : public IRpcProxyBuffer_m {
    LONG refs_ = 1;
    GUID iid_;
    tt::IUnknown *outer_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::shared_ptr<tt::IUnknown> channel_;
public:
    Ole32ProxyIface iface;
    Ole32ProxyBuffer(tt::IUnknown *outer, const GUID &iid, void *const *vtbl) : iid_(iid), outer_(outer ? outer : this)
    {
        iface.lpVtbl = vtbl;
        iface.owner = this;
    }
    ~Ole32ProxyBuffer() { Disconnect(); pthread_mutex_destroy(&mu_); }
    tt::IUnknown *ctrl() const { return outer_; }
    const GUID &iid() const { return iid_; }
    std::shared_ptr<tt::IUnknown> snap_channel()
    {
        pthread_mutex_lock(&mu_);
        std::shared_ptr<tt::IUnknown> c = channel_;
        pthread_mutex_unlock(&mu_);
        return c;
    }
    bool connected()
    {
        pthread_mutex_lock(&mu_);
        bool ok = channel_ != nullptr;
        pthread_mutex_unlock(&mu_);
        return ok;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_IUnknown || *piid == IID_IRpcProxyBuffer_m) { *out = this; AddRef(); return S_OK; }
        if (*piid == iid_) { *out = &iface; outer_->AddRef(); return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI Connect(tt::IUnknown *chan) override
    {
        if (!chan) return E_INVALIDARG;
        chan->AddRef();
        std::shared_ptr<tt::IUnknown> next = wrap_com_owned(chan);
        std::shared_ptr<tt::IUnknown> old;
        pthread_mutex_lock(&mu_);
        old = std::move(channel_);
        channel_ = std::move(next);
        pthread_mutex_unlock(&mu_);
        old.reset();
        return S_OK;
    }
    void WINAPI Disconnect() override
    {
        std::shared_ptr<tt::IUnknown> old;
        pthread_mutex_lock(&mu_);
        old = std::move(channel_);
        pthread_mutex_unlock(&mu_);
        old.reset();
    }
};
WINAPI HRESULT proxy_iface_qi(Ole32ProxyIface *This, const GUID &iid, void **out) { return This->owner->ctrl()->QueryInterface(iid, out); }
WINAPI ULONG proxy_iface_addref(Ole32ProxyIface *This) { return This->owner->ctrl()->AddRef(); }
WINAPI ULONG proxy_iface_release(Ole32ProxyIface *This) { return This->owner->ctrl()->Release(); }
WINAPI HRESULT proxy_persist_get_class_id(Ole32ProxyIface *This, GUID *clsid)
{
    if (!clsid || !tt_mem_writable(clsid, sizeof(GUID))) return E_POINTER;
    if (!This || !This->owner) return (HRESULT)0x8000FFFF;
    std::shared_ptr<tt::IUnknown> raw = This->owner->snap_channel();
    if (!raw) return (HRESULT)0x80010108 /* RPC_E_DISCONNECTED */;
    auto *ch = static_cast<IRpcChannelBuffer_ *>(raw.get());
    RPCOLEMESSAGE_ msg = {};
    msg.ProcNum = 3;
    msg.BufferLength = 0;
    msg.DataRepresentation = 0x10;
    HRESULT hr = ch->GetBuffer(&msg, This->owner->iid());
    if (hr >= 0) {
        ULONG status = 0;
        hr = ch->SendReceive(&msg, &status);
        bool sent = (hr >= 0);
        if (sent) {
            if (msg.Buffer && msg.BufferLength >= sizeof(GUID) + sizeof(HRESULT)) {
                memcpy(clsid, msg.Buffer, sizeof(GUID));
                HRESULT mhr = S_OK;
                memcpy(&mhr, (const BYTE *)msg.Buffer + sizeof(GUID), sizeof(HRESULT));
                hr = mhr;
            } else {
                hr = (HRESULT)0x800706F7 /* HRESULT_FROM_WIN32(RPC_X_BAD_STUB_DATA) */;
            }
        }
        if (sent && msg.Buffer) ch->FreeBuffer(&msg);
    }
    return hr;
}
#if TT_64
WINAPI HRESULT proxy_iface_stub(Ole32ProxyIface *This)
{
    return (This && This->owner && This->owner->connected()) ? E_NOTIMPL : (HRESULT)0x80010108 /* RPC_E_DISCONNECTED */;
}
#else
HRESULT proxy_iface_stub_body(Ole32ProxyIface *This)
{
    return (This && This->owner && This->owner->connected()) ? E_NOTIMPL : (HRESULT)0x80010108 /* RPC_E_DISCONNECTED */;
}
#endif

class Ole32PSFactoryBuffer final : public IPSFactoryBuffer_m {
    struct ClassFactoryTearOff final : IClassFactory_m {
        Ole32PSFactoryBuffer *owner_;
        explicit ClassFactoryTearOff(Ole32PSFactoryBuffer *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            const GUID *piid = tt_refiid_ptr(iid);
            if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
            typedef HRESULT (WINAPI *odh_t)(const GUID *, tt::IUnknown *, const GUID *, void **);
            auto odh = (odh_t)tt_builtin_lookup("ole32", "OleCreateDefaultHandler");
            return odh ? odh(&CLSID_PSFactoryBuffer_, outer, piid, out) : (HRESULT)0x80040111;
        }
        HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
    };
    LONG refs_ = 1;
    ClassFactoryTearOff cf_{ this };
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_IUnknown || *piid == IID_IPSFactoryBuffer_m) { *out = this; AddRef(); return S_OK; }
        if (*piid == IID_IClassFactory_m) { *out = static_cast<IClassFactory_m *>(&cf_); AddRef(); return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI CreateProxy(tt::IUnknown *outer, const GUID &iid, void **proxy, void **ppv) override
    {
        if (!proxy || !ppv) return E_POINTER;
        *proxy = nullptr; *ppv = nullptr;
        void *const *vtbl = ole32_std_iid_vtbl(iid);
        if (!vtbl) return E_NOINTERFACE;
        Ole32ProxyBuffer *p = new (std::nothrow) Ole32ProxyBuffer(outer, iid, vtbl);
        if (!p) return E_OUTOFMEMORY;
        *proxy = static_cast<IRpcProxyBuffer_m *>(p);
        *ppv = &p->iface;
        p->ctrl()->AddRef();
        return S_OK;
    }
    HRESULT WINAPI CreateStub(const GUID &iid, tt::IUnknown *server, void **stub) override
    {
        if (!stub) return E_POINTER;
        *stub = nullptr;
        if (!is_ole32_std_iid(iid)) return E_NOINTERFACE;
        tt::IUnknown *obj = nullptr;
        if (server) {
            HRESULT hr = server->QueryInterface(iid, (void **)&obj);
            if (hr < 0) return hr;
        }
        auto *s = new (std::nothrow) Ole32StubBuffer(iid, obj);
        if (!s) { if (obj) obj->Release(); return E_OUTOFMEMORY; }
        *stub = static_cast<IRpcStubBuffer_m *>(s);
        return S_OK;
    }
};

HRESULT create_ole32_psfactory(const GUID &iid, void **out)
{
    Ole32PSFactoryBuffer *f = new Ole32PSFactoryBuffer();
    HRESULT hr = f->QueryInterface(iid, out);
    f->Release();
    return hr;
}
}   /* namespace */
TT_COM_CLASS(PSFactoryBuffer, CLSID_PSFactoryBuffer_, create_ole32_psfactory)

static bool valid_com_iface_ptr(const void *p)
{
    void *vt = nullptr, *fn = nullptr;
    return p && tt_peek_ptr(p, &vt) && vt && tt_peek_ptr(vt, &fn) && fn;
}
static WINAPI HRESULT tt_CoGetMarshalSizeMax(ULONG *size, const GUID *iid, tt::IUnknown *unk, DWORD ctx, void *pvctx, DWORD flags)
{
    if (!size || !tt_mem_writable(size, sizeof(ULONG))) return E_INVALIDARG;
    *size = 0;
    if (!iid || !tt_mem_readable(iid, sizeof(GUID)) || !unk || ctx > 5 || pvctx != nullptr || (flags & ~7u) != 0) return E_INVALIDARG;
    if (!valid_com_iface_ptr(unk)) return E_INVALIDARG;
    GUID local_iid;
    memcpy(&local_iid, iid, sizeof(local_iid));
    IMarshal_ *m = marshaller_for(unk);
    DWORD n = 0;
    HRESULT hr = m->GetMarshalSizeMax(local_iid, unk, ctx, pvctx, flags, &n);
    m->Release();
    if (hr >= 0) {
        if (n > 0xFFFFFFFFu - (DWORD)sizeof(ObjrefCustom)) return E_OUTOFMEMORY;
        *size = n + (ULONG)sizeof(ObjrefCustom);
    }
    return hr;
}
static WINAPI HRESULT tt_CoMarshalInterface(IStream_ *st, const GUID *iid, tt::IUnknown *unk, DWORD ctx, void *pvctx, DWORD flags)
{
    if (!st || !iid || !tt_mem_readable(iid, sizeof(GUID)) || !unk || ctx > 5 || pvctx != nullptr || (flags & ~7u) != 0) return E_INVALIDARG;
    if (!valid_com_iface_ptr(st) || !valid_com_iface_ptr(unk)) return E_INVALIDARG;
    GUID local_iid;
    memcpy(&local_iid, iid, sizeof(local_iid));
    tt::IUnknown *probe = nullptr;
    HRESULT hr = unk->QueryInterface(local_iid, (void **)&probe);   /* E_NOINTERFACE before anything is written */
    if (hr < 0) return hr;
    IMarshal_ *m = marshaller_for(unk);
    ObjrefCustom h = { OBJREF_SIGNATURE, OBJREF_CUSTOM, local_iid, {}, 0, 0 };
    hr = m->GetUnmarshalClass(local_iid, unk, ctx, pvctx, flags, &h.clsid);
    if (hr >= 0) hr = m->GetMarshalSizeMax(local_iid, unk, ctx, pvctx, flags, &h.size);
    if (hr >= 0) hr = write_all(st, &h, sizeof h);
    if (hr >= 0) hr = m->MarshalInterface(st, local_iid, unk, ctx, pvctx, flags);
    m->Release();
    probe->Release();
    return hr;
}
static WINAPI HRESULT tt_CoUnmarshalInterface(IStream_ *st, const GUID *iid, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!st || !iid || !tt_mem_readable(iid, sizeof(GUID))) return E_INVALIDARG;
    GUID local_iid;
    memcpy(&local_iid, iid, sizeof(local_iid));
    if (tt_com_apartment() < 0) { tt_set_last_error(0); return (HRESULT)0x800401F0; }   /* CO_E_NOTINITIALIZED */
    if (!valid_com_iface_ptr(st)) return E_INVALIDARG;
    ObjrefCustom h;
    HRESULT hr = read_header(st, &h);
    if (hr < 0) return hr;
    IMarshal_ *m;
    hr = unmarshaller(h.clsid, &m);
    if (hr < 0) return hr;
    static const GUID null = {};
    hr = m->UnmarshalInterface(st, local_iid == null ? h.iid : local_iid, out);   /* IID_NULL: the marshalled interface */
    m->Release();
    return hr;
}
static WINAPI HRESULT tt_CoReleaseMarshalData(IStream_ *st)
{
    if (!st) return E_INVALIDARG;
    ObjrefCustom h;
    HRESULT hr = read_header(st, &h);
    if (hr < 0) return hr;
    IMarshal_ *m;
    hr = unmarshaller(h.clsid, &m);
    if (hr < 0) return hr;
    hr = m->ReleaseMarshalData(st);
    m->Release();
    return hr;
}
static WINAPI HRESULT tt_CoGetStandardMarshal(const GUID *iid, tt::IUnknown *unk, DWORD ctx, void *pvctx, DWORD flags, IMarshal_ **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = nullptr;
    if (!iid || !tt_mem_readable(iid, sizeof(GUID)) || ctx > 5 || pvctx != nullptr || (flags & ~7u) != 0) return E_INVALIDARG;
    if (unk && !valid_com_iface_ptr(unk)) return E_INVALIDARG;
    StdMarshal *m = new (std::nothrow) StdMarshal(unk);
    if (!m) return E_OUTOFMEMORY;
    *out = m;
    return S_OK;
}
static WINAPI HRESULT tt_CoCreateFreeThreadedMarshaler(tt::IUnknown *outer, tt::IUnknown **out)
{
    if (!out) return E_INVALIDARG;
    *out = &new_ftm(outer)->inner;
    return S_OK;
}
static WINAPI HRESULT tt_CoDisconnectObject(tt::IUnknown *unk, DWORD reserved)
{
    if (reserved != 0 || !unk) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return (HRESULT)0x800401F0;   /* CO_E_NOTINITIALIZED */
    if (!valid_com_iface_ptr(unk)) return E_INVALIDARG;
    IMarshal_ *m = nullptr;
    if (unk->QueryInterface(IID_IMarshal_, (void **)&m) >= 0 && m) { HRESULT hr = m->DisconnectObject(0); m->Release(); return hr; }
    if (tt::IUnknown *id = identity_of(unk)) disconnect(id);
    return S_OK;
}
static WINAPI HRESULT tt_CoMarshalInterThreadInterfaceInStream(const GUID *iid, tt::IUnknown *unk, IStream_ **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!iid || !tt_mem_readable(iid, sizeof(GUID)) || !unk) return E_INVALIDARG;
    IStream_ *s = tt_create_memory_stream();
    if (!s) return E_OUTOFMEMORY;
    HRESULT hr = tt_CoMarshalInterface(s, iid, unk, MSHCTX_INPROC, nullptr, MSHLFLAGS_NORMAL);
    if (hr < 0) { s->Release(); return hr; }
    s->Seek(0, 0, nullptr);
    *out = s;
    return S_OK;
}
static WINAPI HRESULT tt_CoGetInterfaceAndReleaseStream(IStream_ *st, const GUID *iid, void **out)
{
    if (!st) {
        if (out) *out = nullptr;
        return E_INVALIDARG;
    }
    HRESULT hr = tt_CoUnmarshalInterface(st, iid, out);
    st->Release();
    return hr;
}

/* ---- proxy/stub CLSIDs ---- */
namespace {
struct PsRegEntry { GUID iid; GUID clsid; int64_t apt; };
pthread_mutex_t ps_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<PsRegEntry> ps_registered;   /* CoRegisterPSClsid: this process only */
}
bool tt_marshal_lookup_registered_ps(const GUID &iid, GUID *clsid)
{
    tt::ScopedLock l(ps_lock);
    for (const auto &p : ps_registered) if (p.iid == iid) { *clsid = p.clsid; return true; }
    return false;
}
void tt_marshal_clear_registered_ps(long apt)
{
    (void)apt;
    extern bool tt_com_has_any_apartment(void);
    if (tt_com_has_any_apartment()) return;   /* CoRegisterPSClsid is process-wide until the last COM apartment exits */
    tt::ScopedLock l(ps_lock);
    ps_registered.clear();
}
namespace {
bool parse_guid(const WCHAR *s, GUID *g)
{
    char a[64];
    int n = 0;
    for (; s[n] && n < 63; n++) a[n] = (char)s[n];
    a[n] = 0;
    unsigned d[11];
    if (sscanf(a, "{%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x}", &d[0], &d[1], &d[2], &d[3], &d[4], &d[5], &d[6], &d[7], &d[8], &d[9], &d[10]) != 11) return false;
    g->d1 = d[0]; g->d2 = (USHORT)d[1]; g->d3 = (USHORT)d[2];
    for (int i = 0; i < 8; i++) g->d4[i] = (BYTE)d[3 + i];
    return true;
}
}
static WINAPI HRESULT tt_CoRegisterPSClsid(const GUID *iid, const GUID *clsid)
{
    if (!iid || !clsid || !tt_mem_readable(iid, sizeof(GUID)) || !tt_mem_readable(clsid, sizeof(GUID))) return E_INVALIDARG;
    GUID local_iid, local_clsid;
    memcpy(&local_iid, iid, sizeof(local_iid));
    memcpy(&local_clsid, clsid, sizeof(local_clsid));
    long cur_apt = tt_com_apartment();
    if (cur_apt < 0) return (HRESULT)0x800401F0;   /* CO_E_NOTINITIALIZED */
    tt::ScopedLock l(ps_lock);
    for (auto &p : ps_registered) if (p.iid == local_iid) { p.clsid = local_clsid; p.apt = cur_apt; return S_OK; }
    ps_registered.push_back({ local_iid, local_clsid, cur_apt });
    return S_OK;
}
static WINAPI HRESULT tt_CoGetPSClsid(const GUID *iid, GUID *clsid)
{
    if (tt_com_apartment() < 0) return (HRESULT)0x800401F0;   /* CO_E_NOTINITIALIZED */
    if (!clsid || !iid || !tt_mem_readable(iid, sizeof(GUID))) return E_INVALIDARG;
    GUID local_iid;
    memcpy(&local_iid, iid, sizeof(local_iid));
    {
        tt::ScopedLock l(ps_lock);
        for (auto &p : ps_registered) if (p.iid == local_iid) { *clsid = p.clsid; return S_OK; }
    }
    if (tt_sxs_com_proxy(local_iid, clsid)) return S_OK;
    char path[96];
    snprintf(path, sizeof path, "Interface\\{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}\\ProxyStubClsid32", local_iid.d1, local_iid.d2, local_iid.d3,
             local_iid.d4[0], local_iid.d4[1], local_iid.d4[2], local_iid.d4[3], local_iid.d4[4], local_iid.d4[5], local_iid.d4[6], local_iid.d4[7]);
    WCHAR wpath[96], value[64];
    tt_utf8_to_utf16(path, -1, wpath, 96);
    typedef LONG (WINAPI *getv_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    getv_t getv = (getv_t)tt_builtin_lookup("advapi32", "RegGetValueW");
    DWORD size = sizeof value;
    HANDLE hkcr = (HANDLE)(LONG_PTR)(LONG)0x80000000 /* HKEY_CLASSES_ROOT */;
    LONG rc = getv ? getv(hkcr, wpath, nullptr, 0x2 /* RRF_RT_REG_SZ */, nullptr, value, &size) : 1;
    if (rc && getv) {
        size = sizeof value;
        rc = getv(hkcr, wpath, nullptr, 0x2u | (TT_64 ? 0x00020000u /* RRF_SUBKEY_WOW6432KEY */ : 0x00010000u /* RRF_SUBKEY_WOW6464KEY */),
                  nullptr, value, &size);
    }
    if (rc || !parse_guid(value, clsid)) {
        if (is_ole32_std_iid(local_iid)) { *clsid = CLSID_PSFactoryBuffer_; return S_OK; }
        return REGDB_E_IIDNOTREG;
    }
    return S_OK;
}

TT_EXPORTS("ole32", ole32_marshal, TT_X(CoMarshalInterface), TT_X(CoUnmarshalInterface), TT_X(CoReleaseMarshalData),
    TT_X(CoMarshalInterThreadInterfaceInStream), TT_X(CoGetInterfaceAndReleaseStream), TT_X(CoGetMarshalSizeMax),
    TT_X(CoGetStandardMarshal), TT_X(CoCreateFreeThreadedMarshaler), TT_X(CoDisconnectObject), TT_X(CoRegisterPSClsid),
    TT_X(CoGetPSClsid))
