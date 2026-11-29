/*
 * rpcrt4's runtime for MIDL proxy/stub DLLs (dlldata.c, rpcproxy.h): NdrDllGetClassObject hands out the
 * DLL's CStdPSFactoryBuffer as an IPSFactoryBuffer whose CreateStub/CreateProxy build stubs and proxies
 * from the ProxyFileInfo tables; NdrDllRegisterProxy/NdrDllUnregisterProxy write Interface\{iid}
 * (ProxyStubClsid32, NumMethods) and CLSID\{clsid}\InProcServer32; the CStdStubBuffer_* methods the
 * generated stub vtables point at, delegating stubs (base interfaces through the base's stub) and
 * IUnknown_*_Proxy; NdrOleAllocate/NdrOleFree.
 *
 * The NDR format-string engine is not here yet: stub dispatch tables of /Os stubs run, purely
 * interpreted stubs (no dispatch table) answer RPC_S_CANNOT_SUPPORT, and stubless proxy methods (the
 * -1 entries) raise it.
 */
#include "titania.h"
#include "com.h"

namespace {
TT_GUID(IID_IPSFactoryBuffer_, 0xD5F569D0, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
TT_GUID(IID_IRpcStubBuffer_, 0xD5F56AFC, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
TT_GUID(IID_IRpcProxyBuffer_, 0xD5F56A34, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
constexpr HRESULT RPC_E_UNEXPECTED_ = (HRESULT)0x8001FFFF, CLASS_E_CLASSNOTAVAILABLE_ = (HRESULT)0x80040111,
                  E_HANDLE_ = (HRESULT)0x80070006, HR_CANNOT_SUPPORT = (HRESULT)0x800706E4 /* RPC_S_CANNOT_SUPPORT */,
                  HR_PROCNUM_OUT_OF_RANGE = (HRESULT)0x800706D1;
constexpr DWORD RPC_S_CANNOT_SUPPORT = 1764;
}

/* ---- the C structures of rpcproxy.h / objidl.h (the generated code reads and writes them) ---- */
struct IRpcStubBuffer_;
struct IRpcChannelBuffer_;
struct IPSFactoryBuffer_;
struct RPCOLEMESSAGE_ { void *reserved1; ULONG dataRepresentation; void *Buffer; ULONG cbBuffer, iMethod; void *reserved2[5]; ULONG rpcFlags; };
typedef void (WINAPI *stub_fn)(IRpcStubBuffer_ *, IRpcChannelBuffer_ *, void *msg, DWORD *phase);
struct IRpcStubBufferVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IRpcStubBuffer_ *, const GUID &, void **);
    ULONG (WINAPI *AddRef)(IRpcStubBuffer_ *);
    ULONG (WINAPI *Release)(IRpcStubBuffer_ *);
    HRESULT (WINAPI *Connect)(IRpcStubBuffer_ *, tt::IUnknown *);
    void (WINAPI *Disconnect)(IRpcStubBuffer_ *);
    HRESULT (WINAPI *Invoke)(IRpcStubBuffer_ *, RPCOLEMESSAGE_ *, IRpcChannelBuffer_ *);
    IRpcStubBuffer_ *(WINAPI *IsIIDSupported)(IRpcStubBuffer_ *, const GUID &);
    ULONG (WINAPI *CountRefs)(IRpcStubBuffer_ *);
    HRESULT (WINAPI *DebugServerQueryInterface)(IRpcStubBuffer_ *, void **);
    void (WINAPI *DebugServerRelease)(IRpcStubBuffer_ *, void *);
};
struct IRpcStubBuffer_ { const IRpcStubBufferVtbl_ *lpVtbl; };
struct CInterfaceStubHeader_ { const GUID *piid; const void *pServerInfo; ULONG DispatchTableCount; const stub_fn *pDispatchTable; };
struct CInterfaceStubVtbl_ { CInterfaceStubHeader_ header; IRpcStubBufferVtbl_ Vtbl; };
struct CStdStubBuffer_ { const IRpcStubBufferVtbl_ *lpVtbl; LONG RefCount; tt::IUnknown *pvServerObject; const void *pCallFactoryVtbl; const GUID *pAsyncIID;
                         IPSFactoryBuffer_ *pPSFactory; const void *pRMBVtbl; };
typedef int (WINAPI *iid_lookup_fn)(const GUID *, int *);
struct ProxyFileInfo_ {
    void *const *pProxyVtblList;                 /* CInterfaceProxyVtbl * (with a stubless-info pointer first for TableVersion 2) */
    CInterfaceStubVtbl_ *const *pStubVtblList;
    const char *const *pNamesArray;
    const GUID **pDelegatedIIDs;
    iid_lookup_fn pIIDLookupRtn;
    USHORT TableSize, TableVersion;
    const GUID **pAsyncIIDLookup;
    LONG_PTR Filler2, Filler3, Filler4;
};
struct IPSFactoryBufferVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IPSFactoryBuffer_ *, const GUID &, void **);
    ULONG (WINAPI *AddRef)(IPSFactoryBuffer_ *);
    ULONG (WINAPI *Release)(IPSFactoryBuffer_ *);
    HRESULT (WINAPI *CreateProxy)(IPSFactoryBuffer_ *, tt::IUnknown *, const GUID &, void **, void **);
    HRESULT (WINAPI *CreateStub)(IPSFactoryBuffer_ *, const GUID &, tt::IUnknown *, IRpcStubBuffer_ **);
};
struct IPSFactoryBuffer_ { const IPSFactoryBufferVtbl_ *lpVtbl; };
struct CStdPSFactoryBuffer_ { const IPSFactoryBufferVtbl_ *lpVtbl; LONG RefCount; const ProxyFileInfo_ **pProxyFileList; LONG Filler1; };

namespace {
const CInterfaceStubHeader_ *stub_header(const CStdStubBuffer_ *s) { return &((const CInterfaceStubVtbl_ *)((const char *)s->lpVtbl - offsetof(CInterfaceStubVtbl_, Vtbl)))->header; }

bool find_interface(const ProxyFileInfo_ **list, const GUID &iid, const ProxyFileInfo_ **info, int *index)
{
    for (; *list; list++) {
        const ProxyFileInfo_ *f = *list;
        if (f->pIIDLookupRtn) {
            if (f->pIIDLookupRtn(&iid, index)) { *info = f; return true; }
            continue;
        }
        for (int i = 0; i < f->TableSize; i++)
            if (*f->pStubVtblList[i]->header.piid == iid) { *info = f; *index = i; return true; }
    }
    return false;
}
void guid_text(const GUID &g, WCHAR *out)
{
    char b[40];
    snprintf(b, sizeof b, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", g.d1, g.d2, g.d3, g.d4[0], g.d4[1], g.d4[2], g.d4[3], g.d4[4], g.d4[5], g.d4[6], g.d4[7]);
    tt_utf8_to_utf16(b, -1, out, 40);
}
}   /* namespace */

/* ================================================================== stubs */

/* a stub for an interface whose base is not IUnknown: the base's methods go to the base's own stub */
struct DelegatingStub { IRpcStubBuffer_ *base_stub; CStdStubBuffer_ stub; };
static DelegatingStub *delegating(IRpcStubBuffer_ *s) { return (DelegatingStub *)((char *)s - offsetof(DelegatingStub, stub)); }

extern "C" {
WINAPI HRESULT tt_CStdStubBuffer_QueryInterface(IRpcStubBuffer_ *This, const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    if (iid == IID_IUnknown || iid == IID_IRpcStubBuffer_) { *out = This; This->lpVtbl->AddRef(This); return S_OK; }
    *out = nullptr;
    return E_NOINTERFACE;
}
WINAPI ULONG tt_CStdStubBuffer_AddRef(IRpcStubBuffer_ *This) { return (ULONG)__atomic_add_fetch(&((CStdStubBuffer_ *)This)->RefCount, 1, __ATOMIC_ACQ_REL); }
WINAPI HRESULT tt_CStdStubBuffer_Connect(IRpcStubBuffer_ *This, tt::IUnknown *server)
{
    CStdStubBuffer_ *s = (CStdStubBuffer_ *)This;
    if (!server) return E_INVALIDARG;
    tt::IUnknown *obj = nullptr;
    HRESULT hr = server->QueryInterface(*stub_header(s)->piid, (void **)&obj);
    tt::IUnknown *old = __atomic_exchange_n(&s->pvServerObject, obj, __ATOMIC_ACQ_REL);
    if (old) old->Release();
    return hr;
}
WINAPI void tt_CStdStubBuffer_Disconnect(IRpcStubBuffer_ *This)
{
    CStdStubBuffer_ *s = (CStdStubBuffer_ *)This;
    tt::IUnknown *old = __atomic_exchange_n(&s->pvServerObject, (tt::IUnknown *)nullptr, __ATOMIC_ACQ_REL);
    if (old) old->Release();
}
WINAPI HRESULT tt_CStdStubBuffer_Invoke(IRpcStubBuffer_ *This, RPCOLEMESSAGE_ *msg, IRpcChannelBuffer_ *channel)
{
    if (!msg) return E_INVALIDARG;
    const CInterfaceStubHeader_ *h = stub_header((CStdStubBuffer_ *)This);
    if (msg->iMethod >= h->DispatchTableCount) return HR_PROCNUM_OUT_OF_RANGE;
    if (!h->pDispatchTable || !h->pDispatchTable[msg->iMethod]) return HR_CANNOT_SUPPORT;   /* interpreted stubs: no NDR engine yet */
    DWORD phase = 0;   /* STUB_UNMARSHAL */
    /* exceptions the stub raises reach the caller: builtins cannot catch SEH exceptions */
    h->pDispatchTable[msg->iMethod](This, channel, msg, &phase);
    return S_OK;
}
WINAPI IRpcStubBuffer_ *tt_CStdStubBuffer_IsIIDSupported(IRpcStubBuffer_ *This, const GUID &iid)
{
    CStdStubBuffer_ *s = (CStdStubBuffer_ *)This;
    if (*stub_header(s)->piid != iid) return nullptr;
    This->lpVtbl->AddRef(This);
    return This;
}
WINAPI ULONG tt_CStdStubBuffer_CountRefs(IRpcStubBuffer_ *This) { return (ULONG)((CStdStubBuffer_ *)This)->RefCount; }
WINAPI HRESULT tt_CStdStubBuffer_DebugServerQueryInterface(IRpcStubBuffer_ *This, void **out)
{
    if (!out) return E_POINTER;
    *out = ((CStdStubBuffer_ *)This)->pvServerObject;
    return *out ? S_OK : (HRESULT)0x8000FFFF;
}
WINAPI void tt_CStdStubBuffer_DebugServerRelease(IRpcStubBuffer_ *This, void *pv) { (void)This; (void)pv; }
WINAPI ULONG tt_NdrCStdStubBuffer_Release(IRpcStubBuffer_ *This, IPSFactoryBuffer_ *factory)
{
    CStdStubBuffer_ *s = (CStdStubBuffer_ *)This;
    LONG r = __atomic_sub_fetch(&s->RefCount, 1, __ATOMIC_ACQ_REL);
    if (!r) {
        tt_CStdStubBuffer_Disconnect(This);
        if (factory) factory->lpVtbl->Release(factory);
        free(s);
    }
    return (ULONG)r;
}
WINAPI ULONG tt_NdrCStdStubBuffer2_Release(IRpcStubBuffer_ *This, IPSFactoryBuffer_ *factory)
{
    DelegatingStub *d = delegating(This);
    LONG r = __atomic_sub_fetch(&d->stub.RefCount, 1, __ATOMIC_ACQ_REL);
    if (!r) {
        tt_CStdStubBuffer_Disconnect(This);
        if (d->base_stub) d->base_stub->lpVtbl->Release(d->base_stub);
        if (factory) factory->lpVtbl->Release(factory);
        free(d);
    }
    return (ULONG)r;
}
/* the dispatch-table entry of a delegating stub for the base interface's methods */
WINAPI void tt_NdrStubForwardingFunction(IRpcStubBuffer_ *This, IRpcChannelBuffer_ *channel, void *msg, DWORD *phase)
{
    (void)phase;
    IRpcStubBuffer_ *base = delegating(This)->base_stub;
    HRESULT hr = base->lpVtbl->Invoke(base, (RPCOLEMESSAGE_ *)msg, channel);
    if (hr < 0) ((void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *))tt_builtin_lookup("kernel32", "RaiseException"))((DWORD)hr, 0, 0, nullptr);
}
}   /* extern "C" */

static WINAPI HRESULT deleg_connect(IRpcStubBuffer_ *This, tt::IUnknown *server)
{
    HRESULT hr = tt_CStdStubBuffer_Connect(This, server);
    IRpcStubBuffer_ *base = delegating(This)->base_stub;
    if (hr >= 0) hr = base->lpVtbl->Connect(base, ((CStdStubBuffer_ *)This)->pvServerObject);
    return hr;
}
static WINAPI void deleg_disconnect(IRpcStubBuffer_ *This)
{
    IRpcStubBuffer_ *base = delegating(This)->base_stub;
    base->lpVtbl->Disconnect(base);
    tt_CStdStubBuffer_Disconnect(This);
}
static WINAPI ULONG deleg_countrefs(IRpcStubBuffer_ *This)
{
    IRpcStubBuffer_ *base = delegating(This)->base_stub;
    return tt_CStdStubBuffer_CountRefs(This) + base->lpVtbl->CountRefs(base);
}
static const IRpcStubBufferVtbl_ std_stub_vtbl = { tt_CStdStubBuffer_QueryInterface, tt_CStdStubBuffer_AddRef, nullptr, tt_CStdStubBuffer_Connect,
    tt_CStdStubBuffer_Disconnect, tt_CStdStubBuffer_Invoke, tt_CStdStubBuffer_IsIIDSupported, tt_CStdStubBuffer_CountRefs,
    tt_CStdStubBuffer_DebugServerQueryInterface, tt_CStdStubBuffer_DebugServerRelease };
static const IRpcStubBufferVtbl_ deleg_stub_vtbl = { tt_CStdStubBuffer_QueryInterface, tt_CStdStubBuffer_AddRef, nullptr, deleg_connect,
    deleg_disconnect, tt_CStdStubBuffer_Invoke, tt_CStdStubBuffer_IsIIDSupported, deleg_countrefs,
    tt_CStdStubBuffer_DebugServerQueryInterface, tt_CStdStubBuffer_DebugServerRelease };

/* the stub of `iid` from the proxy/stub DLL registered for it (a delegating stub's base) */
static HRESULT create_registered_stub(const GUID &iid, tt::IUnknown *server, IRpcStubBuffer_ **out)
{
    typedef HRESULT (WINAPI *psclsid_t)(const GUID &, GUID *);
    typedef HRESULT (WINAPI *gco_t)(const GUID &, DWORD, void *, const GUID &, void **);
    GUID clsid;
    HRESULT hr = ((psclsid_t)tt_builtin_lookup("ole32", "CoGetPSClsid"))(iid, &clsid);
    if (hr < 0) return hr;
    IPSFactoryBuffer_ *f = nullptr;
    hr = ((gco_t)tt_builtin_lookup("ole32", "CoGetClassObject"))(clsid, 1 /* CLSCTX_INPROC_SERVER */, nullptr, IID_IPSFactoryBuffer_, (void **)&f);
    if (hr < 0) return hr;
    hr = f->lpVtbl->CreateStub(f, iid, server, out);
    f->lpVtbl->Release(f);
    return hr;
}

/* ================================================================== proxies */

namespace {
/* raised by stubless proxy methods: the NDR engine that marshals their arguments is not implemented */
WINAPI void stubless_unsupported(void)
{
    ((void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *))tt_builtin_lookup("kernel32", "RaiseException"))(RPC_S_CANNOT_SUPPORT, 0, 0, nullptr);
}
struct IRpcProxyBufferVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID &, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Connect)(void *, tt::IUnknown *channel);
    void (WINAPI *Disconnect)(void *);
};
struct StdProxy {
    const IRpcProxyBufferVtbl_ *lpVtbl;   /* the IRpcProxyBuffer */
    void *const *PVtbl;                   /* the interface pointer is &PVtbl */
    LONG refs;
    const GUID *piid;
    tt::IUnknown *outer;
    IPSFactoryBuffer_ *factory;
    tt::IUnknown *channel;
    void *base_proxy;                     /* IRpcProxyBuffer of the base interface (delegation) */
    tt::IUnknown *base_object;
};
StdProxy *proxy_of_itf(void *itf) { return (StdProxy *)((char *)itf - offsetof(StdProxy, PVtbl)); }
WINAPI HRESULT proxy_qi(void *This, const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    StdProxy *p = (StdProxy *)This;
    if (iid == IID_IUnknown || iid == IID_IRpcProxyBuffer_) { *out = p; __atomic_add_fetch(&p->refs, 1, __ATOMIC_ACQ_REL); return S_OK; }
    if (iid == *p->piid) { *out = &p->PVtbl; p->outer->AddRef(); return S_OK; }
    *out = nullptr;
    return E_NOINTERFACE;
}
WINAPI ULONG proxy_addref(void *This) { return (ULONG)__atomic_add_fetch(&((StdProxy *)This)->refs, 1, __ATOMIC_ACQ_REL); }
WINAPI void proxy_disconnect(void *This);
WINAPI ULONG proxy_release(void *This)
{
    StdProxy *p = (StdProxy *)This;
    LONG r = __atomic_sub_fetch(&p->refs, 1, __ATOMIC_ACQ_REL);
    if (!r) {
        proxy_disconnect(p);
        if (p->base_object) p->base_object->Release();
        if (p->base_proxy) ((IRpcProxyBufferVtbl_ *)*(void **)p->base_proxy)->Release(p->base_proxy);
        p->factory->lpVtbl->Release(p->factory);
        free(p);
    }
    return (ULONG)r;
}
WINAPI HRESULT proxy_connect(void *This, tt::IUnknown *channel)
{
    StdProxy *p = (StdProxy *)This;
    if (!channel) return E_INVALIDARG;
    channel->AddRef();
    tt::IUnknown *old = __atomic_exchange_n(&p->channel, channel, __ATOMIC_ACQ_REL);
    if (old) old->Release();
    if (p->base_proxy) return ((IRpcProxyBufferVtbl_ *)*(void **)p->base_proxy)->Connect(p->base_proxy, channel);
    return S_OK;
}
WINAPI void proxy_disconnect(void *This)
{
    StdProxy *p = (StdProxy *)This;
    if (p->base_proxy) ((IRpcProxyBufferVtbl_ *)*(void **)p->base_proxy)->Disconnect(p->base_proxy);
    tt::IUnknown *old = __atomic_exchange_n(&p->channel, (tt::IUnknown *)nullptr, __ATOMIC_ACQ_REL);
    if (old) old->Release();
}
const IRpcProxyBufferVtbl_ proxy_vtbl = { proxy_qi, proxy_addref, proxy_release, proxy_connect, proxy_disconnect };
}   /* namespace */

extern "C" {
/* the IUnknown methods of a generated proxy vtable: the proxy answers through its outer unknown */
WINAPI HRESULT tt_IUnknown_QueryInterface_Proxy(void *This, const GUID &iid, void **out) { return proxy_of_itf(This)->outer->QueryInterface(iid, out); }
WINAPI ULONG tt_IUnknown_AddRef_Proxy(void *This) { return proxy_of_itf(This)->outer->AddRef(); }
WINAPI ULONG tt_IUnknown_Release_Proxy(void *This) { return proxy_of_itf(This)->outer->Release(); }
}

/* ================================================================== the PS factory buffer */

static WINAPI HRESULT psf_qi(IPSFactoryBuffer_ *This, const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    if (iid == IID_IUnknown || iid == IID_IPSFactoryBuffer_) { *out = This; This->lpVtbl->AddRef(This); return S_OK; }
    *out = nullptr;
    return E_NOINTERFACE;
}
static WINAPI ULONG psf_addref(IPSFactoryBuffer_ *This) { return (ULONG)__atomic_add_fetch(&((CStdPSFactoryBuffer_ *)This)->RefCount, 1, __ATOMIC_ACQ_REL); }
static WINAPI ULONG psf_release(IPSFactoryBuffer_ *This) { return (ULONG)__atomic_sub_fetch(&((CStdPSFactoryBuffer_ *)This)->RefCount, 1, __ATOMIC_ACQ_REL); }   /* static in the DLL */
static WINAPI HRESULT psf_create_stub(IPSFactoryBuffer_ *This, const GUID &iid, tt::IUnknown *server, IRpcStubBuffer_ **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    CStdPSFactoryBuffer_ *f = (CStdPSFactoryBuffer_ *)This;
    const ProxyFileInfo_ *info; int index;
    if (!find_interface(f->pProxyFileList, iid, &info, &index)) return E_NOINTERFACE;
    CInterfaceStubVtbl_ *vt = info->pStubVtblList[index];
    if (*vt->header.piid != iid) return RPC_E_UNEXPECTED_;
    tt::IUnknown *obj = nullptr;
    if (server) {
        HRESULT hr = server->QueryInterface(iid, (void **)&obj);
        if (hr < 0) return hr;
    }
    CStdStubBuffer_ *s;
    if (info->pDelegatedIIDs && info->pDelegatedIIDs[index]) {
        DelegatingStub *d = (DelegatingStub *)calloc(1, sizeof *d);
        HRESULT hr = create_registered_stub(*info->pDelegatedIIDs[index], obj, &d->base_stub);
        if (hr < 0) { free(d); if (obj) obj->Release(); return hr; }
        s = &d->stub;
    } else s = (CStdStubBuffer_ *)calloc(1, sizeof *s);
    s->lpVtbl = &vt->Vtbl;
    s->RefCount = 1;
    s->pvServerObject = obj;
    s->pPSFactory = This;
    This->lpVtbl->AddRef(This);
    *out = (IRpcStubBuffer_ *)s;
    return S_OK;
}
static WINAPI HRESULT psf_create_proxy(IPSFactoryBuffer_ *This, tt::IUnknown *outer, const GUID &iid, void **proxy, void **itf)
{
    if (!proxy || !itf) return E_POINTER;
    *proxy = *itf = nullptr;
    CStdPSFactoryBuffer_ *f = (CStdPSFactoryBuffer_ *)This;
    const ProxyFileInfo_ *info; int index;
    if (!find_interface(f->pProxyFileList, iid, &info, &index)) return E_NOINTERFACE;
    void **vt = (void **)info->pProxyVtblList[index];
    if (info->TableVersion > 1) vt++;   /* the stubless proxy info comes first */
    const GUID *piid = (const GUID *)vt[0];
    void **methods = vt + 1;
    if (*piid != iid) return RPC_E_UNEXPECTED_;
    ULONG count = info->pStubVtblList[index]->header.DispatchTableCount;
    for (ULONG i = 3; i < count; i++)   /* stubless methods (and empty delegated slots) */
        if (methods[i] == (void *)(LONG_PTR)-1 || !methods[i]) methods[i] = (void *)stubless_unsupported;
    StdProxy *p = (StdProxy *)calloc(1, sizeof *p);
    p->lpVtbl = &proxy_vtbl;
    p->PVtbl = methods;
    p->refs = 1;
    p->piid = piid;
    p->outer = outer ? outer : (tt::IUnknown *)p;
    p->factory = This;
    if (info->pDelegatedIIDs && info->pDelegatedIIDs[index]) {
        typedef HRESULT (WINAPI *psclsid_t)(const GUID &, GUID *);
        typedef HRESULT (WINAPI *gco_t)(const GUID &, DWORD, void *, const GUID &, void **);
        GUID clsid;
        IPSFactoryBuffer_ *bf = nullptr;
        const GUID &base = *info->pDelegatedIIDs[index];
        HRESULT hr = ((psclsid_t)tt_builtin_lookup("ole32", "CoGetPSClsid"))(base, &clsid);
        if (hr >= 0) hr = ((gco_t)tt_builtin_lookup("ole32", "CoGetClassObject"))(clsid, 1, nullptr, IID_IPSFactoryBuffer_, (void **)&bf);
        if (hr >= 0) { hr = bf->lpVtbl->CreateProxy(bf, nullptr, base, &p->base_proxy, (void **)&p->base_object); bf->lpVtbl->Release(bf); }
        if (hr < 0) { free(p); return hr; }
    }
    This->lpVtbl->AddRef(This);
    *proxy = p;
    *itf = &p->PVtbl;
    p->outer->AddRef();
    return S_OK;
}
static const IPSFactoryBufferVtbl_ psf_vtbl = { psf_qi, psf_addref, psf_release, psf_create_proxy, psf_create_stub };

/* the DLL's stub vtables leave the methods it does not define (all but Release when delegating) to us */
static void init_factory(CStdPSFactoryBuffer_ *f, const ProxyFileInfo_ **list)
{
    f->lpVtbl = &psf_vtbl;
    f->pProxyFileList = list;
    for (; *list; list++)
        for (int i = 0; i < (*list)->TableSize; i++) {
            bool deleg = (*list)->pDelegatedIIDs && (*list)->pDelegatedIIDs[i];
            void **dst = (void **)&(*list)->pStubVtblList[i]->Vtbl;
            void *const *src = (void *const *)(deleg ? &deleg_stub_vtbl : &std_stub_vtbl);
            for (size_t k = 0; k < sizeof(IRpcStubBufferVtbl_) / sizeof(void *); k++)
                if (!dst[k]) dst[k] = src[k];
        }
}

static WINAPI HRESULT tt_NdrDllGetClassObject(const GUID &clsid, const GUID &iid, void **out, const ProxyFileInfo_ **list, const GUID *dll_clsid,
                                              CStdPSFactoryBuffer_ *factory)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!list || !factory) return E_INVALIDARG;
    if (!factory->lpVtbl) init_factory(factory, list);
    const ProxyFileInfo_ *info; int index;
    /* the DLL's CLSID, or (without PROXY_CLSID) the IID of one of its interfaces */
    if ((dll_clsid && clsid == *dll_clsid) || find_interface(list, clsid, &info, &index))
        return psf_qi((IPSFactoryBuffer_ *)factory, iid, out);
    return CLASS_E_CLASSNOTAVAILABLE_;
}
static WINAPI HRESULT tt_NdrDllCanUnloadNow(CStdPSFactoryBuffer_ *factory) { return factory && factory->RefCount ? S_FALSE : S_OK; }

typedef LONG (WINAPI *regcreate_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *regset_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *regclose_t)(HANDLE);
typedef LONG (WINAPI *regtree_t)(HANDLE, const WCHAR *);
static const HANDLE HKCR = (HANDLE)(LONG_PTR)(LONG)0x80000000;
static LONG set_sz(HANDLE k, const char *name, const WCHAR *value)
{
    WCHAR wn[32];
    if (name) tt_utf8_to_utf16(name, -1, wn, 32);
    return ((regset_t)tt_builtin_lookup("advapi32", "RegSetValueExW"))(k, name ? wn : nullptr, 0, 1 /* REG_SZ */, (const BYTE *)value, (DWORD)(tt_wcslen(value) + 1) * 2);
}
static HANDLE create_key(HANDLE root, const WCHAR *path)
{
    HANDLE k = nullptr;
    if (((regcreate_t)tt_builtin_lookup("advapi32", "RegCreateKeyExW"))(root, path, 0, nullptr, 0, 0x20006 /* KEY_WRITE */, nullptr, &k, nullptr)) return nullptr;
    return k;
}
static bool dll_clsid_of(const ProxyFileInfo_ **list, const GUID *clsid, GUID *out)
{
    if (clsid) { *out = *clsid; return true; }
    if (!*list || !(*list)->TableSize) return false;
    *out = *(*list)->pStubVtblList[0]->header.piid;   /* GET_DLL_CLSID */
    return true;
}
static WINAPI HRESULT tt_NdrDllRegisterProxy(HMODULE dll, const ProxyFileInfo_ **list, const GUID *clsid)
{
    if (!dll) return E_HANDLE_;
    if (!list || !*list) return E_NOINTERFACE;
    GUID dc;
    if (!dll_clsid_of(list, clsid, &dc)) return E_NOINTERFACE;
    WCHAR cs[40], path[64];
    guid_text(dc, cs);
    regclose_t closek = (regclose_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    for (const ProxyFileInfo_ **l = list; *l; l++)
        for (int i = 0; i < (*l)->TableSize; i++) {
            const CInterfaceStubHeader_ &h = (*l)->pStubVtblList[i]->header;
            WCHAR is[40];
            guid_text(*h.piid, is);
            tt_utf8_to_utf16("Interface\\", -1, path, 64);
            memcpy(path + 10, is, sizeof is);
            HANDLE k = create_key(HKCR, path);
            if (!k) return (HRESULT)0x80070005;
            if ((*l)->pNamesArray && (*l)->pNamesArray[i]) {
                WCHAR *name = tt_u2w((*l)->pNamesArray[i], -1);
                set_sz(k, nullptr, name);
                free(name);
            }
            WCHAR num[16];
            char nb[16];
            snprintf(nb, sizeof nb, "%u", (unsigned)h.DispatchTableCount);
            tt_utf8_to_utf16(nb, -1, num, 16);
            HANDLE ps = create_key(k, (const WCHAR *)u"ProxyStubClsid32");
            if (ps) { set_sz(ps, nullptr, cs); closek(ps); }
            HANDLE nm = create_key(k, (const WCHAR *)u"NumMethods");
            if (nm) { set_sz(nm, nullptr, num); closek(nm); }
            closek(k);
        }
    WCHAR module[1024];
    DWORD n = ((DWORD (WINAPI *)(HMODULE, WCHAR *, DWORD))tt_builtin_lookup("kernel32", "GetModuleFileNameW"))(dll, module, 1024);
    if (!n || n >= 1024) return E_HANDLE_;
    tt_utf8_to_utf16("CLSID\\", -1, path, 64);
    memcpy(path + 6, cs, sizeof cs);
    HANDLE k = create_key(HKCR, path);
    if (!k) return (HRESULT)0x80070005;
    set_sz(k, nullptr, (const WCHAR *)u"PSFactoryBuffer");
    HANDLE ip = create_key(k, (const WCHAR *)u"InProcServer32");
    if (ip) { set_sz(ip, nullptr, module); set_sz(ip, "ThreadingModel", (const WCHAR *)u"Both"); closek(ip); }
    closek(k);
    return S_OK;
}
static WINAPI HRESULT tt_NdrDllUnregisterProxy(HMODULE dll, const ProxyFileInfo_ **list, const GUID *clsid)
{
    (void)dll;
    if (!list || !*list) return E_NOINTERFACE;
    GUID dc;
    if (!dll_clsid_of(list, clsid, &dc)) return E_NOINTERFACE;
    regtree_t tree = (regtree_t)tt_builtin_lookup("advapi32", "RegDeleteTreeW");
    WCHAR path[64], g[40];
    for (const ProxyFileInfo_ **l = list; *l; l++)
        for (int i = 0; i < (*l)->TableSize; i++) {
            guid_text(*(*l)->pStubVtblList[i]->header.piid, g);
            tt_utf8_to_utf16("Interface\\", -1, path, 64);
            memcpy(path + 10, g, sizeof g);
            tree(HKCR, path);
        }
    guid_text(dc, g);
    tt_utf8_to_utf16("CLSID\\", -1, path, 64);
    memcpy(path + 6, g, sizeof g);
    tree(HKCR, path);
    return S_OK;
}
/* not marked continuable-only: Windows raises it with no flags */
static WINAPI void tt_RpcRaiseException(DWORD status)
{
    ((void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *))tt_builtin_lookup("kernel32", "RaiseException"))(status, 0, 0, nullptr);
}
static WINAPI void *tt_NdrOleAllocate(SIZE_T n) { return tt_heap_alloc(n, false); }
static WINAPI void tt_NdrOleFree(void *p) { if (p) tt_heap_free(p); }

TT_EXPORTS("rpcrt4", rpcrt4_proxy,
    TT_X(NdrDllGetClassObject), TT_X(NdrDllCanUnloadNow), TT_X(NdrDllRegisterProxy), TT_X(NdrDllUnregisterProxy), TT_X(NdrOleAllocate),
    TT_X(NdrOleFree), TT_X(CStdStubBuffer_QueryInterface), TT_X(CStdStubBuffer_AddRef), TT_X(CStdStubBuffer_Connect),
    TT_X(CStdStubBuffer_Disconnect), TT_X(CStdStubBuffer_Invoke), TT_X(CStdStubBuffer_IsIIDSupported), TT_X(CStdStubBuffer_CountRefs),
    TT_X(CStdStubBuffer_DebugServerQueryInterface), TT_X(CStdStubBuffer_DebugServerRelease), TT_X(NdrCStdStubBuffer_Release),
    TT_X(NdrCStdStubBuffer2_Release), TT_X(NdrStubForwardingFunction), TT_X(IUnknown_QueryInterface_Proxy), TT_X(IUnknown_AddRef_Proxy),
    TT_X(IUnknown_Release_Proxy), TT_X(RpcRaiseException))
