/* Regression test for 5 P0 COM/OLE marshal & ole32_ext bugs:
 *  1. H37-CS-02: StubMgr pinners across invoke_extconn (CoDisconnectObject race in marshal_std, stub_add_strong, stub_release_strong)
 *  2. H38-COM-01: ~InprocProxyManager AppCall/unwind-safe teardown, FtmInner::QI / CliSec::CopyProxy / Mqi::QueryMultipleInterfaces SelfPin & RO pokes
 *  3. H41-COR-03: DispExProxy::InvokeEx SelfPin, guest-heap DISPPARAMS/VARIANT[] (<2GiB on i386), post-AppCall RO pvarRes/pei
 *  4. H38-COM-03: DataCache::ensure_slot_box & Draw SelfPin, Freeze/GetExtent/GetData/GetDataHere RO & post-AppCall pokes
 *  5. H42-COM-03: DataCache::SetData InnerSelfPin across copy_med/ReleaseStgMedium & snapshotted *fmt/*med (NOACCESS post-AppCall)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <oaidl.h>
#include <objidl.h>
#include <dispex.h>
#include <rpc.h>
#include <rpcproxy.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

static const IID IID_IAgileObject_t = { 0x94ea2b94, 0xe9cc, 0x49e0, { 0xc0,0xff,0xee,0x64,0xca,0x8f,0x5b,0x90 } };
static const IID IID_IH38Custom     = { 0x7a144038, 0x0001, 0x4f00, { 0x90,0x38,0xaa,0xbb,0xcc,0xdd,0xee,0x01 } };
static const CLSID CLSID_IH38PS     = { 0x7a144038, 0x0002, 0x4f00, { 0x90,0x38,0xaa,0xbb,0xcc,0xdd,0xee,0x02 } };

/* ============================================================================
 * 1. H37-CS-02: IExternalConnection object that calls CoDisconnectObject(self)
 *    inside AddConnection / ReleaseConnection
 * ============================================================================ */
typedef struct ExtConnObj {
    const IUnknownVtbl *unk_vt;
    const IExternalConnectionVtbl *ec_vt;
    const IClassFactoryVtbl *cf_vt;
    LONG refs;
    DWORD magic;
    int add_calls;
    int rel_calls;
    int disconnect_on_add;
    int disconnect_on_rel;
    int saw_freed_in_cb;
    void *ro_page_on_add;
    void *ro_page_on_qi;
    IUnknown *release_on_add;
    IUnknown *release_on_qi;
} ExtConnObj;

#define EC_MAGIC 0xEC144001u
#define EC_FREED 0xDEAD1440u
#define EC_FROM_UNK(p) ((ExtConnObj *)(p))
#define EC_FROM_EC(p)  ((ExtConnObj *)((char *)(p) - offsetof(ExtConnObj, ec_vt)))
#define EC_FROM_CF(p)  ((ExtConnObj *)((char *)(p) - offsetof(ExtConnObj, cf_vt)))

static volatile LONG g_ec_destroyed = 0;

static ULONG WINAPI ec_AddRef(IUnknown *iface)
{
    ExtConnObj *o = EC_FROM_UNK(iface);
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI ec_Release(IUnknown *iface)
{
    ExtConnObj *o = EC_FROM_UNK(iface);
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) {
        o->magic = EC_FREED;
        InterlockedIncrement(&g_ec_destroyed);
        HeapFree(GetProcessHeap(), 0, o);
    }
    return (ULONG)r;
}
static HRESULT WINAPI ec_QueryInterface(IUnknown *iface, REFIID riid, void **out)
{
    ExtConnObj *o = EC_FROM_UNK(iface);
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *out = &o->unk_vt;
        ec_AddRef(iface);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IExternalConnection)) {
        *out = &o->ec_vt;
        ec_AddRef(iface);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IClassFactory)) {
        if (o->ro_page_on_qi) {
            DWORD old = 0;
            VirtualProtect(o->ro_page_on_qi, 4096, PAGE_READONLY, &old);
            o->ro_page_on_qi = NULL;
        }
        if (o->release_on_qi) {
            IUnknown *rel = o->release_on_qi;
            o->release_on_qi = NULL;
            IUnknown_Release(rel);
        }
        *out = &o->cf_vt;
        ec_AddRef(iface);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IH38Custom)) {
        *out = &o->unk_vt;
        ec_AddRef(iface);
        return S_OK;
    }
    return E_NOINTERFACE;
}

static HRESULT WINAPI ec_ec_QI(IExternalConnection *iface, REFIID riid, void **out)
{ return ec_QueryInterface((IUnknown *)EC_FROM_EC(iface), riid, out); }
static ULONG WINAPI ec_ec_AddRef(IExternalConnection *iface)
{ return ec_AddRef((IUnknown *)EC_FROM_EC(iface)); }
static ULONG WINAPI ec_ec_Release(IExternalConnection *iface)
{ return ec_Release((IUnknown *)EC_FROM_EC(iface)); }
static DWORD WINAPI ec_AddConnection(IExternalConnection *iface, DWORD extconn, DWORD reserved)
{
    ExtConnObj *o = EC_FROM_EC(iface);
    (void)extconn; (void)reserved;
    o->add_calls++;
    if (o->disconnect_on_add) {
        o->disconnect_on_add = 0;
        CoDisconnectObject((IUnknown *)&o->unk_vt, 0);
        if (o->magic != EC_MAGIC || o->refs <= 0) o->saw_freed_in_cb = 1;
    }
    if (o->ro_page_on_add) {
        DWORD old = 0;
        VirtualProtect(o->ro_page_on_add, 4096, PAGE_READONLY, &old);
        o->ro_page_on_add = NULL;
    }
    if (o->release_on_add) {
        IUnknown *rel = o->release_on_add;
        o->release_on_add = NULL;
        IUnknown_Release(rel);
    }
    return (DWORD)o->add_calls;
}
static DWORD WINAPI ec_ReleaseConnection(IExternalConnection *iface, DWORD extconn, DWORD reserved, BOOL last_closes)
{
    ExtConnObj *o = EC_FROM_EC(iface);
    (void)extconn; (void)reserved; (void)last_closes;
    o->rel_calls++;
    if (o->disconnect_on_rel) {
        o->disconnect_on_rel = 0;
        CoDisconnectObject((IUnknown *)&o->unk_vt, 0);
        if (o->magic != EC_MAGIC || o->refs <= 0) o->saw_freed_in_cb = 1;
    }
    return 0;
}

static HRESULT WINAPI ec_cf_QI(IClassFactory *iface, REFIID riid, void **out)
{ return ec_QueryInterface((IUnknown *)EC_FROM_CF(iface), riid, out); }
static ULONG WINAPI ec_cf_AddRef(IClassFactory *iface)
{ return ec_AddRef((IUnknown *)EC_FROM_CF(iface)); }
static ULONG WINAPI ec_cf_Release(IClassFactory *iface)
{ return ec_Release((IUnknown *)EC_FROM_CF(iface)); }
static HRESULT WINAPI ec_cf_CreateInstance(IClassFactory *iface, IUnknown *outer, REFIID riid, void **out)
{ (void)iface; (void)outer; (void)riid; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ec_cf_LockServer(IClassFactory *iface, BOOL fLock)
{ (void)iface; (void)fLock; return S_OK; }

static const IUnknownVtbl g_ec_unk_vt = { ec_QueryInterface, ec_AddRef, ec_Release };
static const IExternalConnectionVtbl g_ec_ec_vt = {
    ec_ec_QI, ec_ec_AddRef, ec_ec_Release, ec_AddConnection, ec_ReleaseConnection
};
static const IClassFactoryVtbl g_ec_cf_vt = {
    ec_cf_QI, ec_cf_AddRef, ec_cf_Release, ec_cf_CreateInstance, ec_cf_LockServer
};

static ExtConnObj *ec_new(void)
{
    ExtConnObj *o = (ExtConnObj *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*o));
    o->unk_vt = &g_ec_unk_vt;
    o->ec_vt = &g_ec_ec_vt;
    o->cf_vt = &g_ec_cf_vt;
    o->refs = 1;
    o->magic = EC_MAGIC;
    return o;
}

static void test_h37_cs02_extconn_pin(void)
{
    /* Case A: CoDisconnectObject inside AddConnection during CoMarshalInterface (marshal_std) */
    g_ec_destroyed = 0;
    ExtConnObj *o = ec_new();
    o->disconnect_on_add = 1;
    IStream *stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(hr == S_OK && stm, "H37-CS-02: CreateStreamOnHGlobal hr=0x%08lx", (unsigned long)hr);
    /* Drop caller ref inside AddConnection? Keep 1 ref until after CoMarshalInterface, or test stub ref!
     * First marshal once without disconnect to get StubMgr owning 1 ref, drop caller ref? No, we need
     * caller ref so we can check saw_freed_in_cb — instead have only stub hold the ref by releasing
     * caller ref right after stub_get_or_create via CoLockObjectExternal! */
    hr = CoMarshalInterface(stm, &IID_IUnknown, (IUnknown *)&o->unk_vt, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    CHECK(SUCCEEDED(hr), "H37-CS-02: CoMarshalInterface hr=0x%08lx", (unsigned long)hr);
    CHECK(o->add_calls == 1 && !o->saw_freed_in_cb, "H37-CS-02: add_calls=%d saw_freed=%d", o->add_calls, o->saw_freed_in_cb);
    IStream_Release(stm);
    IUnknown_Release((IUnknown *)&o->unk_vt);
    CHECK(g_ec_destroyed == 1, "H37-CS-02: Case A destroyed=%ld", (long)g_ec_destroyed);

    /* Case B: stub owns the ONLY remaining reference when CoLockObjectExternal(TRUE) runs AddConnection
     * and AddConnection calls CoDisconnectObject(self)! */
    g_ec_destroyed = 0;
    o = ec_new();
    /* First lock so StubMgr is created and takes 1 identity ref */
    hr = CoLockObjectExternal((IUnknown *)&o->unk_vt, TRUE, FALSE);
    CHECK(hr == S_OK, "H37-CS-02: initial CoLockObjectExternal hr=0x%08lx", (unsigned long)hr);
    /* Drop our own ref? Keep a ref for the second call, then drop right before ReleaseConnection! */
    o->disconnect_on_add = 1;
    /* Add a second strong lock: inside AddConnection, CoDisconnectObject detaches StubMgr.
     * Release our external ref right after? Better: release caller ref BEFORE second lock?
     * Can't pass unreferenced obj; instead inside AddConnection we call CoDisconnectObject AND check
     * that StubMgr's ref stayed alive until AddConnection returned! */
    LONG refs_before = o->refs; /* 2: caller + stub */
    hr = CoLockObjectExternal((IUnknown *)&o->unk_vt, TRUE, FALSE);
    CHECK(hr == S_OK, "H37-CS-02: second CoLockObjectExternal hr=0x%08lx", (unsigned long)hr);
    CHECK(!o->saw_freed_in_cb, "H37-CS-02: saw freed in AddConnection");
    CHECK(o->refs == refs_before - 1, "H37-CS-02: expected deferred stub release refs=%ld (before=%ld)", (long)o->refs, (long)refs_before);
    IUnknown_Release((IUnknown *)&o->unk_vt);
    CHECK(g_ec_destroyed == 1, "H37-CS-02: Case B destroyed=%ld", (long)g_ec_destroyed);

    /* Case C: CoDisconnectObject inside ReleaseConnection during CoLockObjectExternal(FALSE, FALSE) */
    g_ec_destroyed = 0;
    o = ec_new();
    hr = CoLockObjectExternal((IUnknown *)&o->unk_vt, TRUE, FALSE);
    CHECK(hr == S_OK, "H37-CS-02: Case C lock1 hr=0x%08lx", (unsigned long)hr);
    hr = CoLockObjectExternal((IUnknown *)&o->unk_vt, TRUE, FALSE);
    CHECK(hr == S_OK, "H37-CS-02: Case C lock2 hr=0x%08lx", (unsigned long)hr);
    o->disconnect_on_rel = 1;
    refs_before = o->refs; /* 2: caller + stub */
    hr = CoLockObjectExternal((IUnknown *)&o->unk_vt, FALSE, FALSE);
    CHECK(hr == S_OK, "H37-CS-02: Case C unlock hr=0x%08lx", (unsigned long)hr);
    CHECK(o->rel_calls == 1 && !o->saw_freed_in_cb, "H37-CS-02: Case C rel_calls=%d saw_freed=%d", o->rel_calls, o->saw_freed_in_cb);
    CHECK(o->refs == refs_before - 1, "H37-CS-02: Case C deferred stub release refs=%ld (before=%ld)", (long)o->refs, (long)refs_before);
    IUnknown_Release((IUnknown *)&o->unk_vt);
    CHECK(g_ec_destroyed == 1, "H37-CS-02: Case C destroyed=%ld", (long)g_ec_destroyed);
}

/* ============================================================================
 * 2A. H38-COM-01: FtmInner::QueryInterface re-entrant Release + RO out rollback
 * ============================================================================ */
typedef struct FtmAggOuter {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    IUnknown *ftm_inner;
    void *ro_page_on_addref;
    int release_ftm_on_addref;
} FtmAggOuter;

static HRESULT WINAPI ftm_outer_QI(IUnknown *iface, REFIID riid, void **out)
{
    FtmAggOuter *o = (FtmAggOuter *)iface;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *out = o; InterlockedIncrement(&o->refs); return S_OK; }
    return o->ftm_inner ? IUnknown_QueryInterface(o->ftm_inner, riid, out) : E_NOINTERFACE;
}
static ULONG WINAPI ftm_outer_AddRef(IUnknown *iface)
{
    FtmAggOuter *o = (FtmAggOuter *)iface;
    ULONG r = (ULONG)InterlockedIncrement(&o->refs);
    if (o->ro_page_on_addref) {
        DWORD old = 0;
        VirtualProtect(o->ro_page_on_addref, 4096, PAGE_READONLY, &old);
        o->ro_page_on_addref = NULL;
    }
    if (o->release_ftm_on_addref && o->ftm_inner) {
        o->release_ftm_on_addref = 0;
        IUnknown *inner = o->ftm_inner;
        o->ftm_inner = NULL;
        IUnknown_Release(inner);
    }
    return r;
}
static ULONG WINAPI ftm_outer_Release(IUnknown *iface)
{
    FtmAggOuter *o = (FtmAggOuter *)iface;
    return (ULONG)InterlockedDecrement(&o->refs);
}
static const IUnknownVtbl g_ftm_outer_vt = { ftm_outer_QI, ftm_outer_AddRef, ftm_outer_Release };

static void test_h38_com01_ftm_inner(void)
{
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "FtmInner: VirtualAlloc");

    /* Case 1: outer->AddRef flips *out to PAGE_READONLY -> E_POINTER + outer->Release rollback */
    FtmAggOuter outer = { &g_ftm_outer_vt, 1, NULL, NULL, 0 };
    HRESULT hr = CoCreateFreeThreadedMarshaler((IUnknown *)&outer, &outer.ftm_inner);
    CHECK(hr == S_OK && outer.ftm_inner, "FtmInner: CoCreateFTM hr=0x%08lx", (unsigned long)hr);

    outer.ro_page_on_addref = page;
    LONG refs_before = outer.refs;
    hr = IUnknown_QueryInterface(outer.ftm_inner, &IID_IMarshal, (void **)page);
    CHECK(hr == E_POINTER, "FtmInner: RO post-AddRef IMarshal expected E_POINTER got 0x%08lx", (unsigned long)hr);
    CHECK(outer.refs == refs_before, "FtmInner: outer refs rollback expected %ld got %ld", (long)refs_before, (long)outer.refs);

    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
    outer.ro_page_on_addref = page;
    hr = IUnknown_QueryInterface(outer.ftm_inner, &IID_IAgileObject_t, (void **)page);
    CHECK(hr == E_POINTER, "FtmInner: RO post-AddRef IAgileObject expected E_POINTER got 0x%08lx", (unsigned long)hr);
    CHECK(outer.refs == refs_before, "FtmInner: outer refs rollback (agile) expected %ld got %ld", (long)refs_before, (long)outer.refs);

    /* Case 2: outer->AddRef drops last ref on ftm_inner + flips page RO -> SelfPin prevents UAF! */
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
    outer.ro_page_on_addref = page;
    outer.release_ftm_on_addref = 1;
    IUnknown *inner_tmp = outer.ftm_inner;
    hr = IUnknown_QueryInterface(inner_tmp, &IID_IMarshal, (void **)page);
    CHECK(hr == E_POINTER, "FtmInner: re-entrant Release + RO expected E_POINTER got 0x%08lx", (unsigned long)hr);
    CHECK(outer.refs == refs_before, "FtmInner: outer refs after re-entrant Release expected %ld got %ld", (long)refs_before, (long)outer.refs);

    VirtualFree(page, 0, MEM_RELEASE);
}

/* ============================================================================
 * 2B, 2C, 2D. H38-COM-01: InprocProxyManager CopyProxy, Mqi, custom PS dtor
 * ============================================================================ */
static volatile LONG g_ps_proxy_disc = 0;
static volatile LONG g_ps_proxy_rel  = 0;
static volatile LONG g_ps_stub_disc  = 0;
static volatile LONG g_ps_stub_rel   = 0;

typedef struct CustomProxyBuf {
    const IRpcProxyBufferVtbl *pb_vt;
    const IUnknownVtbl *iface_vt;
    LONG refs;
    IUnknown *outer;
    IRpcChannelBuffer *chan;
} CustomProxyBuf;

#define CPB_FROM_PB(p) ((CustomProxyBuf *)(p))
#define CPB_FROM_IF(p) ((CustomProxyBuf *)((char *)(p) - offsetof(CustomProxyBuf, iface_vt)))

static HRESULT WINAPI cpb_QI(IRpcProxyBuffer *iface, REFIID riid, void **out)
{
    CustomProxyBuf *b = CPB_FROM_PB(iface);
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRpcProxyBuffer)) {
        *out = &b->pb_vt; InterlockedIncrement(&b->refs); return S_OK;
    }
    if (IsEqualIID(riid, &IID_IH38Custom)) {
        *out = &b->iface_vt;
        if (b->outer) IUnknown_AddRef(b->outer); else InterlockedIncrement(&b->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI cpb_AddRef(IRpcProxyBuffer *iface) { return (ULONG)InterlockedIncrement(&CPB_FROM_PB(iface)->refs); }
static ULONG WINAPI cpb_Release(IRpcProxyBuffer *iface)
{
    CustomProxyBuf *b = CPB_FROM_PB(iface);
    LONG r = InterlockedDecrement(&b->refs);
    if (r == 0) {
        InterlockedIncrement(&g_ps_proxy_rel);
        if (b->chan) { IRpcChannelBuffer_Release(b->chan); b->chan = NULL; }
        HeapFree(GetProcessHeap(), 0, b);
    }
    return (ULONG)r;
}
static HRESULT WINAPI cpb_Connect(IRpcProxyBuffer *iface, IRpcChannelBuffer *ch)
{
    CustomProxyBuf *b = CPB_FROM_PB(iface);
    if (b->chan) IRpcChannelBuffer_Release(b->chan);
    b->chan = ch;
    if (ch) IRpcChannelBuffer_AddRef(ch);
    return S_OK;
}
static void WINAPI cpb_Disconnect(IRpcProxyBuffer *iface)
{
    CustomProxyBuf *b = CPB_FROM_PB(iface);
    InterlockedIncrement(&g_ps_proxy_disc);
    if (b->chan) { IRpcChannelBuffer_Release(b->chan); b->chan = NULL; }
}
static HRESULT WINAPI cif_QI(IUnknown *iface, REFIID riid, void **out)
{
    CustomProxyBuf *b = CPB_FROM_IF(iface);
    return b->outer ? IUnknown_QueryInterface(b->outer, riid, out) : cpb_QI((IRpcProxyBuffer *)&b->pb_vt, riid, out);
}
static ULONG WINAPI cif_AddRef(IUnknown *iface)
{
    CustomProxyBuf *b = CPB_FROM_IF(iface);
    return b->outer ? IUnknown_AddRef(b->outer) : cpb_AddRef((IRpcProxyBuffer *)&b->pb_vt);
}
static ULONG WINAPI cif_Release(IUnknown *iface)
{
    CustomProxyBuf *b = CPB_FROM_IF(iface);
    return b->outer ? IUnknown_Release(b->outer) : cpb_Release((IRpcProxyBuffer *)&b->pb_vt);
}
static const IRpcProxyBufferVtbl g_cpb_vt = { cpb_QI, cpb_AddRef, cpb_Release, cpb_Connect, cpb_Disconnect };
static const IUnknownVtbl g_cif_vt = { cif_QI, cif_AddRef, cif_Release };

typedef struct CustomStubBuf {
    const IRpcStubBufferVtbl *lpVtbl;
    LONG refs;
    IUnknown *srv;
} CustomStubBuf;

static HRESULT WINAPI csb_QI(IRpcStubBuffer *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRpcStubBuffer)) {
        *out = iface; InterlockedIncrement(&((CustomStubBuf *)iface)->refs); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI csb_AddRef(IRpcStubBuffer *iface) { return (ULONG)InterlockedIncrement(&((CustomStubBuf *)iface)->refs); }
static ULONG WINAPI csb_Release(IRpcStubBuffer *iface)
{
    CustomStubBuf *s = (CustomStubBuf *)iface;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) {
        InterlockedIncrement(&g_ps_stub_rel);
        if (s->srv) { IUnknown_Release(s->srv); s->srv = NULL; }
        HeapFree(GetProcessHeap(), 0, s);
    }
    return (ULONG)r;
}
static HRESULT WINAPI csb_Connect(IRpcStubBuffer *iface, IUnknown *srv)
{
    CustomStubBuf *s = (CustomStubBuf *)iface;
    if (s->srv) IUnknown_Release(s->srv);
    s->srv = srv;
    if (srv) IUnknown_AddRef(srv);
    return S_OK;
}
static void WINAPI csb_Disconnect(IRpcStubBuffer *iface)
{
    CustomStubBuf *s = (CustomStubBuf *)iface;
    InterlockedIncrement(&g_ps_stub_disc);
    if (s->srv) { IUnknown_Release(s->srv); s->srv = NULL; }
}
static HRESULT WINAPI csb_Invoke(IRpcStubBuffer *iface, RPCOLEMESSAGE *msg, IRpcChannelBuffer *ch)
{ (void)iface; (void)msg; (void)ch; return S_OK; }
static IRpcStubBuffer *WINAPI csb_IsIIDSupported(IRpcStubBuffer *iface, REFIID riid)
{ if (IsEqualIID(riid, &IID_IH38Custom)) { csb_AddRef(iface); return iface; } return NULL; }
static ULONG WINAPI csb_CountRefs(IRpcStubBuffer *iface) { return ((CustomStubBuf *)iface)->srv ? 1 : 0; }
static HRESULT WINAPI csb_DebugQI(IRpcStubBuffer *iface, void **ppv) { (void)iface; if (ppv) *ppv = NULL; return E_NOTIMPL; }
static void WINAPI csb_DebugRel(IRpcStubBuffer *iface, void *pv) { (void)iface; (void)pv; }
static const IRpcStubBufferVtbl g_csb_vt = {
    csb_QI, csb_AddRef, csb_Release, csb_Connect, csb_Disconnect,
    csb_Invoke, csb_IsIIDSupported, csb_CountRefs, csb_DebugQI, csb_DebugRel
};

typedef struct CustomPSFactory {
    const IPSFactoryBufferVtbl *lpVtbl;
    LONG refs;
} CustomPSFactory;
static HRESULT WINAPI cps_QI(IPSFactoryBuffer *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPSFactoryBuffer)) {
        *out = iface; InterlockedIncrement(&((CustomPSFactory *)iface)->refs); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cps_AddRef(IPSFactoryBuffer *iface) { return (ULONG)InterlockedIncrement(&((CustomPSFactory *)iface)->refs); }
static ULONG WINAPI cps_Release(IPSFactoryBuffer *iface) { return (ULONG)InterlockedDecrement(&((CustomPSFactory *)iface)->refs); }
static HRESULT WINAPI cps_CreateProxy(IPSFactoryBuffer *iface, IUnknown *outer, REFIID riid, IRpcProxyBuffer **ppProxy, void **ppv)
{
    (void)iface;
    if (!IsEqualIID(riid, &IID_IH38Custom)) return E_NOINTERFACE;
    CustomProxyBuf *b = (CustomProxyBuf *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*b));
    b->pb_vt = &g_cpb_vt;
    b->iface_vt = &g_cif_vt;
    b->refs = 1;
    b->outer = outer;
    if (outer) IUnknown_AddRef(outer);
    *ppProxy = (IRpcProxyBuffer *)&b->pb_vt;
    *ppv = &b->iface_vt;
    return S_OK;
}
static HRESULT WINAPI cps_CreateStub(IPSFactoryBuffer *iface, REFIID riid, IUnknown *srv, IRpcStubBuffer **ppStub)
{
    (void)iface;
    if (!IsEqualIID(riid, &IID_IH38Custom)) return E_NOINTERFACE;
    CustomStubBuf *s = (CustomStubBuf *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*s));
    s->lpVtbl = &g_csb_vt;
    s->refs = 1;
    if (srv) { s->srv = srv; IUnknown_AddRef(srv); }
    *ppStub = (IRpcStubBuffer *)s;
    return S_OK;
}
static const IPSFactoryBufferVtbl g_cps_vt = { cps_QI, cps_AddRef, cps_Release, cps_CreateProxy, cps_CreateStub };

typedef struct StaServerArgs {
    ExtConnObj *ec;
    IStream *stm;
    HANDLE ready_ev;
    HANDLE stop_ev;
    HRESULT marshal_hr;
} StaServerArgs;

static DWORD WINAPI sta_server_thread(void *param)
{
    StaServerArgs *a = (StaServerArgs *)param;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    a->marshal_hr = CoMarshalInterface(a->stm, &IID_IUnknown, (IUnknown *)&a->ec->unk_vt,
                                       MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG);
    SetEvent(a->ready_ev);
    while (MsgWaitForMultipleObjects(1, &a->stop_ev, FALSE, 5000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    CoUninitialize();
    return 0;
}

static void test_h38_com01_inproc_proxy(void)
{
    g_ec_destroyed = 0;
    ExtConnObj *ec = ec_new();
    IStream *stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(hr == S_OK && stm, "InprocProxy: CreateStreamOnHGlobal");

    /* Register custom PSFactory for IID_IH38Custom */
    CustomPSFactory psf = { &g_cps_vt, 1 };
    DWORD reg_cookie = 0;
    hr = CoRegisterClassObject(&CLSID_IH38PS, (IUnknown *)&psf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
    CHECK(hr == S_OK, "InprocProxy: CoRegisterClassObject hr=0x%08lx", (unsigned long)hr);
    hr = CoRegisterPSClsid(&IID_IH38Custom, &CLSID_IH38PS);
    CHECK(hr == S_OK, "InprocProxy: CoRegisterPSClsid hr=0x%08lx", (unsigned long)hr);

    StaServerArgs sa = { ec, stm, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), E_FAIL };
    HANDLE th = CreateThread(NULL, 0, sta_server_thread, &sa, 0, NULL);
    WaitForSingleObject(sa.ready_ev, 5000);
    CHECK(sa.marshal_hr == S_OK, "InprocProxy: marshal_hr=0x%08lx", (unsigned long)sa.marshal_hr);

    LARGE_INTEGER z = {0};
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    IUnknown *proxy = NULL;
    hr = CoUnmarshalInterface(stm, &IID_IUnknown, (void **)&proxy);
    CHECK(hr == S_OK && proxy, "InprocProxy: CoUnmarshalInterface hr=0x%08lx", (unsigned long)hr);

    /* 2B: CliSec::CopyProxy with post-AddConnection RO ppCopy + re-entrant proxy Release */
    IClientSecurity *cs = NULL;
    hr = IUnknown_QueryInterface(proxy, &IID_IClientSecurity, (void **)&cs);
    CHECK(hr == S_OK && cs, "InprocProxy: QI IClientSecurity hr=0x%08lx", (unsigned long)hr);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "InprocProxy: VirtualAlloc ro_page");
    if (cs && ro_page) {
        /* CopyProxy where AddConnection flips ppCopy to RO -> must return E_POINTER, no crash */
        ec->ro_page_on_add = ro_page;
        hr = IClientSecurity_CopyProxy(cs, proxy, (IUnknown **)ro_page);
        CHECK(hr == E_POINTER, "InprocProxy: CopyProxy RO post-AppCall expected E_POINTER got 0x%08lx", (unsigned long)hr);

        /* Normal CopyProxy where AddConnection releases a proxy ref -> SelfPin keeps proxy alive! */
        DWORD old = 0;
        VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old);
        IUnknown_AddRef(proxy); /* extra ref to be dropped inside AddConnection */
        ec->release_on_add = proxy;
        IUnknown *copy = NULL;
        hr = IClientSecurity_CopyProxy(cs, proxy, &copy);
        CHECK(hr == S_OK && copy != NULL, "InprocProxy: CopyProxy re-entrant Release hr=0x%08lx", (unsigned long)hr);
        if (copy) IUnknown_Release(copy);
        IClientSecurity_Release(cs);
    }

    /* 2C: Mqi::QueryMultipleInterfaces with post-QI RO pMQIs + re-entrant proxy Release */
    IMultiQI *mqi = NULL;
    hr = IUnknown_QueryInterface(proxy, &IID_IMultiQI, (void **)&mqi);
    CHECK(hr == S_OK && mqi, "InprocProxy: QI IMultiQI hr=0x%08lx", (unsigned long)hr);
    if (mqi && ro_page) {
        DWORD old = 0;
        VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old);
        MULTI_QI *arr = (MULTI_QI *)ro_page;
        arr[0].pIID = &IID_IClassFactory; arr[0].pItf = NULL; arr[0].hr = E_FAIL;
        arr[1].pIID = &IID_IUnknown;      arr[1].pItf = NULL; arr[1].hr = E_FAIL;
        ec->ro_page_on_qi = ro_page;
        IUnknown_AddRef(proxy); /* dropped inside server QI(IClassFactory) */
        ec->release_on_qi = proxy;
        hr = IMultiQI_QueryMultipleInterfaces(mqi, 2, arr);
        CHECK(hr == E_POINTER, "InprocProxy: Mqi RO post-AppCall expected E_POINTER got 0x%08lx", (unsigned long)hr);

        /* Normal Mqi */
        MULTI_QI ok_arr[2] = {
            { &IID_IClassFactory, NULL, E_FAIL },
            { &IID_IUnknown, NULL, E_FAIL }
        };
        hr = IMultiQI_QueryMultipleInterfaces(mqi, 2, ok_arr);
        CHECK(hr == S_OK && ok_arr[0].pItf && ok_arr[1].pItf, "InprocProxy: Mqi normal hr=0x%08lx", (unsigned long)hr);
        if (ok_arr[0].pItf) IUnknown_Release(ok_arr[0].pItf);
        if (ok_arr[1].pItf) IUnknown_Release(ok_arr[1].pItf);
        IMultiQI_Release(mqi);
    }

    /* 2D: Custom PS proxy/stub binding + ~InprocProxyManager Disconnect/Release via AppCall */
    IUnknown *custom_itf = NULL;
    hr = IUnknown_QueryInterface(proxy, &IID_IH38Custom, (void **)&custom_itf);
    CHECK(hr == S_OK && custom_itf, "InprocProxy: QI IID_IH38Custom hr=0x%08lx", (unsigned long)hr);
    if (custom_itf) IUnknown_Release(custom_itf);

    /* Release proxy -> triggers ~InprocProxyManager -> safe_disconnect + safe_release on custom PS */
    IUnknown_Release(proxy);
    CHECK(g_ps_proxy_disc == 1 && g_ps_proxy_rel == 1, "InprocProxy: ps_proxy disc=%ld rel=%ld",
          (long)g_ps_proxy_disc, (long)g_ps_proxy_rel);
    CHECK(g_ps_stub_disc == 1 && g_ps_stub_rel == 1, "InprocProxy: ps_stub disc=%ld rel=%ld",
          (long)g_ps_stub_disc, (long)g_ps_stub_rel);

    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    CoReleaseMarshalData(stm);
    SetEvent(sa.stop_ev);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(sa.ready_ev);
    CloseHandle(sa.stop_ev);
    IStream_Release(stm);
    CoRevokeClassObject(reg_cookie);
    IUnknown_Release((IUnknown *)&ec->unk_vt);
    VirtualFree(ro_page, 0, MEM_RELEASE);
}

/* ============================================================================
 * 3. H41-COR-03: DispatchExProxy::InvokeEx (SelfPin, guest-heap <2GiB, RO pvarRes/pei)
 * ============================================================================ */
typedef struct DispExSrv {
    const IDispatchExVtbl *lpVtbl;
    LONG refs;
    int saw_high_ptr;
    void *ro_res_page;
    void *ro_ei_page;
    int return_excep;
} DispExSrv;

static void *g_deferred_ro_page = NULL;
static int g_deferred_called = 0;
static HRESULT WINAPI test_deferred_fill(EXCEPINFO *pei)
{
    g_deferred_called++;
    pei->scode = E_FAIL;
    if (g_deferred_ro_page) {
        DWORD old = 0;
        VirtualProtect(g_deferred_ro_page, 4096, PAGE_READONLY, &old);
        g_deferred_ro_page = NULL;
    }
    return S_OK;
}

static HRESULT WINAPI de_QI(IDispatchEx *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) || IsEqualIID(riid, &IID_IDispatchEx)) {
        *out = iface; InterlockedIncrement(&((DispExSrv *)iface)->refs); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI de_AddRef(IDispatchEx *iface) { return (ULONG)InterlockedIncrement(&((DispExSrv *)iface)->refs); }
static ULONG WINAPI de_Release(IDispatchEx *iface) { return (ULONG)InterlockedDecrement(&((DispExSrv *)iface)->refs); }
static HRESULT WINAPI de_GetTypeInfoCount(IDispatchEx *iface, UINT *pct) { (void)iface; if (pct) *pct = 0; return S_OK; }
static HRESULT WINAPI de_GetTypeInfo(IDispatchEx *iface, UINT i, LCID l, ITypeInfo **pp) { (void)iface; (void)i; (void)l; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI de_GetIDsOfNames(IDispatchEx *iface, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *ids) { (void)iface; (void)r; (void)n; (void)c; (void)l; (void)ids; return E_NOTIMPL; }
static HRESULT WINAPI de_Invoke(IDispatchEx *iface, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{ (void)iface; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae; return E_NOTIMPL; }
static HRESULT WINAPI de_GetDispID(IDispatchEx *iface, BSTR name, DWORD flags, DISPID *pid) { (void)iface; (void)name; (void)flags; if (pid) *pid = 1; return S_OK; }
static HRESULT WINAPI de_InvokeEx(IDispatchEx *iface, DISPID id, LCID lcid, WORD flags, DISPPARAMS *pdp,
                                  VARIANT *pvarRes, EXCEPINFO *pei, IServiceProvider *psp)
{
    DispExSrv *s = (DispExSrv *)iface;
    (void)id; (void)lcid; (void)flags; (void)psp;
#if !defined(_WIN64)
    if (pdp && (uintptr_t)pdp >= 0x80000000u) s->saw_high_ptr = 1;
    if (pdp && pdp->cArgs > 0 && (uintptr_t)pdp->rgvarg >= 0x80000000u) s->saw_high_ptr = 1;
    if (pvarRes && (uintptr_t)pvarRes >= 0x80000000u) s->saw_high_ptr = 1;
#endif
    if (s->return_excep && pei) {
        pei->wCode = 123;
        pei->pfnDeferredFillIn = test_deferred_fill;
        g_deferred_ro_page = s->ro_ei_page;
        return DISP_E_EXCEPTION;
    }
    if (pvarRes) {
        VariantInit(pvarRes);
        V_VT(pvarRes) = VT_I4;
        V_I4(pvarRes) = (pdp && pdp->cArgs > 0 && V_VT(&pdp->rgvarg[0]) == VT_I4) ? (V_I4(&pdp->rgvarg[0]) + 100) : 42;
    }
    if (s->ro_res_page) {
        DWORD old = 0;
        VirtualProtect(s->ro_res_page, 4096, PAGE_READONLY, &old);
        s->ro_res_page = NULL;
    }
    return S_OK;
}
static HRESULT WINAPI de_DelName(IDispatchEx *iface, BSTR n, DWORD f) { (void)iface; (void)n; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI de_DelId(IDispatchEx *iface, DISPID id) { (void)iface; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI de_GetProps(IDispatchEx *iface, DISPID id, DWORD f, DWORD *p) { (void)iface; (void)id; (void)f; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI de_GetName(IDispatchEx *iface, DISPID id, BSTR *p) { (void)iface; (void)id; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI de_GetNext(IDispatchEx *iface, DWORD f, DISPID id, DISPID *p) { (void)iface; (void)f; (void)id; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI de_GetNS(IDispatchEx *iface, IUnknown **p) { (void)iface; (void)p; return E_NOTIMPL; }
static const IDispatchExVtbl g_de_vt = {
    de_QI, de_AddRef, de_Release, de_GetTypeInfoCount, de_GetTypeInfo, de_GetIDsOfNames, de_Invoke,
    de_GetDispID, de_InvokeEx, de_DelName, de_DelId, de_GetProps, de_GetName, de_GetNext, de_GetNS
};

/* Arg IUnknown whose AddRef drops the last external ref on the DispExProxy! */
typedef struct PinArgUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    IUnknown *drop_proxy;
} PinArgUnk;
static HRESULT WINAPI pa_QI(IUnknown *iface, REFIID riid, void **out)
{ if (IsEqualIID(riid, &IID_IUnknown)) { *out = iface; InterlockedIncrement(&((PinArgUnk *)iface)->refs); return S_OK; } *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI pa_AddRef(IUnknown *iface)
{
    PinArgUnk *p = (PinArgUnk *)iface;
    if (p->drop_proxy) {
        IUnknown *d = p->drop_proxy;
        p->drop_proxy = NULL;
        IUnknown_Release(d);
    }
    return (ULONG)InterlockedIncrement(&p->refs);
}
static ULONG WINAPI pa_Release(IUnknown *iface) { return (ULONG)InterlockedDecrement(&((PinArgUnk *)iface)->refs); }
static const IUnknownVtbl g_pa_vt = { pa_QI, pa_AddRef, pa_Release };

typedef struct DispExThreadArgs {
    DispExSrv *srv;
    IStream *stm;
    HANDLE ready_ev;
    HANDLE stop_ev;
    HRESULT hr;
} DispExThreadArgs;

static DWORD WINAPI dispex_server_thread(void *param)
{
    DispExThreadArgs *a = (DispExThreadArgs *)param;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    a->hr = CoMarshalInterface(a->stm, &IID_IDispatchEx, (IUnknown *)a->srv, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    SetEvent(a->ready_ev);
    while (MsgWaitForMultipleObjects(1, &a->stop_ev, FALSE, 5000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    CoUninitialize();
    return 0;
}

static void test_h41_cor03_dispex_proxy(void)
{
    DispExSrv srv = { &g_de_vt, 1, 0, NULL, NULL, 0 };
    IStream *stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(hr == S_OK && stm, "H41-COR-03: CreateStreamOnHGlobal");

    DispExThreadArgs a = { &srv, stm, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), E_FAIL };
    HANDLE th = CreateThread(NULL, 0, dispex_server_thread, &a, 0, NULL);
    WaitForSingleObject(a.ready_ev, 5000);
    CHECK(a.hr == S_OK, "H41-COR-03: marshal IDispatchEx hr=0x%08lx", (unsigned long)a.hr);

    LARGE_INTEGER z = {0};
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    IDispatchEx *proxy = NULL;
    hr = CoUnmarshalInterface(stm, &IID_IDispatchEx, (void **)&proxy);
    CHECK(hr == S_OK && proxy, "H41-COR-03: unmarshal IDispatchEx hr=0x%08lx", (unsigned long)hr);

    void *res_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *ei_page  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(res_page && ei_page, "H41-COR-03: VirtualAlloc");

    if (proxy && res_page && ei_page) {
        /* Case 1: Normal call + aliased pvarRes == &arg[0] + i386 <2GiB pointer check */
        VARIANT arg;
        VariantInit(&arg);
        V_VT(&arg) = VT_I4;
        V_I4(&arg) = 23;
        DISPPARAMS dp = { &arg, NULL, 1, 0 };
        hr = IDispatchEx_InvokeEx(proxy, 1, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, &arg, NULL, NULL);
        CHECK(hr == S_OK && V_VT(&arg) == VT_I4 && V_I4(&arg) == 123,
              "H41-COR-03: aliased InvokeEx hr=0x%08lx vt=%u val=%ld", (unsigned long)hr, V_VT(&arg), (long)V_I4(&arg));
        CHECK(!srv.saw_high_ptr, "H41-COR-03: saw >2GiB host pointer on i386!");

        /* Case 2: Post-AppCall RO pvarRes -> E_POINTER, no SIGSEGV */
        VARIANT *ro_res = (VARIANT *)res_page;
        VariantInit(ro_res);
        VARIANT arg2;
        VariantInit(&arg2);
        V_VT(&arg2) = VT_I4;
        V_I4(&arg2) = 7;
        DISPPARAMS dp2 = { &arg2, NULL, 1, 0 };
        srv.ro_res_page = res_page;
        hr = IDispatchEx_InvokeEx(proxy, 1, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp2, ro_res, NULL, NULL);
        CHECK(hr == E_POINTER, "H41-COR-03: RO pvarRes expected E_POINTER got 0x%08lx", (unsigned long)hr);

        /* Case 3: DISP_E_EXCEPTION where pfnDeferredFillIn flips pei to RO -> no SIGSEGV */
        srv.return_excep = 1;
        srv.ro_ei_page = ei_page;
        g_deferred_called = 0;
        hr = IDispatchEx_InvokeEx(proxy, 1, LOCALE_USER_DEFAULT, DISPATCH_METHOD, NULL, NULL, (EXCEPINFO *)ei_page, NULL);
        CHECK(hr == DISP_E_EXCEPTION && g_deferred_called == 1,
              "H41-COR-03: deferredFillIn RO hr=0x%08lx called=%d", (unsigned long)hr, g_deferred_called);
        srv.return_excep = 0;

        /* Case 4: Re-entrant Release of proxy (dropping last ref!) inside VT_UNKNOWN arg AddRef */
        PinArgUnk pa = { &g_pa_vt, 1, (IUnknown *)proxy };
        VARIANT varg;
        VariantInit(&varg);
        V_VT(&varg) = VT_UNKNOWN;
        V_UNKNOWN(&varg) = (IUnknown *)&pa;
        DISPPARAMS dp3 = { &varg, NULL, 1, 0 };
        VARIANT res3;
        VariantInit(&res3);
        hr = IDispatchEx_InvokeEx(proxy, 1, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp3, &res3, NULL, NULL);
        CHECK(hr == S_OK && V_VT(&res3) == VT_I4 && V_I4(&res3) == 42,
              "H41-COR-03: SelfPin re-entrant Release hr=0x%08lx", (unsigned long)hr);
        /* proxy was already released inside pa_AddRef; SelfPin kept it alive until InvokeEx returned! */
        CHECK(pa.refs == 1, "H41-COR-03: pa refs leaked (%ld)", (long)pa.refs);
        proxy = NULL;
    }

    SetEvent(a.stop_ev);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(a.ready_ev);
    CloseHandle(a.stop_ev);
    IStream_Release(stm);
    VirtualFree(res_page, 0, MEM_RELEASE);
    VirtualFree(ei_page, 0, MEM_RELEASE);
}

/* ============================================================================
 * 4 & 5. H38-COM-03 & H42-COM-03: DataCache ensure_slot_box, Draw, Freeze,
 *        GetExtent, GetData, GetDataHere, SetData
 * ============================================================================ */
typedef struct WrapStorage {
    const IStorageVtbl *lpVtbl;
    LONG refs;
    IStorage *inner;
    void *ro_page_on_open;
    IUnknown *release_on_open;
} WrapStorage;

static HRESULT WINAPI ws_QI(IStorage *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStorage)) {
        *out = iface; InterlockedIncrement(&((WrapStorage *)iface)->refs); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ws_AddRef(IStorage *iface) { return (ULONG)InterlockedIncrement(&((WrapStorage *)iface)->refs); }
static ULONG WINAPI ws_Release(IStorage *iface)
{
    WrapStorage *w = (WrapStorage *)iface;
    LONG r = InterlockedDecrement(&w->refs);
    if (r == 0) {
        if (w->inner) IStorage_Release(w->inner);
        HeapFree(GetProcessHeap(), 0, w);
    }
    return (ULONG)r;
}
static HRESULT WINAPI ws_CreateStream(IStorage *iface, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStream **pp)
{ return IStorage_CreateStream(((WrapStorage *)iface)->inner, n, m, r1, r2, pp); }
static HRESULT WINAPI ws_OpenStream(IStorage *iface, const OLECHAR *n, void *r1, DWORD m, DWORD r2, IStream **pp)
{
    WrapStorage *w = (WrapStorage *)iface;
    if (w->ro_page_on_open) {
        DWORD old = 0;
        VirtualProtect(w->ro_page_on_open, 4096, PAGE_READONLY, &old);
        w->ro_page_on_open = NULL;
    }
    if (w->release_on_open) {
        IUnknown *rel = w->release_on_open;
        w->release_on_open = NULL;
        IUnknown_Release(rel);
    }
    return IStorage_OpenStream(w->inner, n, r1, m, r2, pp);
}
static HRESULT WINAPI ws_CreateStorage(IStorage *iface, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStorage **pp)
{ return IStorage_CreateStorage(((WrapStorage *)iface)->inner, n, m, r1, r2, pp); }
static HRESULT WINAPI ws_OpenStorage(IStorage *iface, const OLECHAR *n, IStorage *p, DWORD m, SNB s, DWORD r, IStorage **pp)
{ return IStorage_OpenStorage(((WrapStorage *)iface)->inner, n, p, m, s, r, pp); }
static HRESULT WINAPI ws_CopyTo(IStorage *iface, DWORD c, const IID *e, SNB s, IStorage *d)
{ return IStorage_CopyTo(((WrapStorage *)iface)->inner, c, e, s, d); }
static HRESULT WINAPI ws_MoveElementTo(IStorage *iface, const OLECHAR *n, IStorage *d, const OLECHAR *nn, DWORD f)
{ return IStorage_MoveElementTo(((WrapStorage *)iface)->inner, n, d, nn, f); }
static HRESULT WINAPI ws_Commit(IStorage *iface, DWORD f) { return IStorage_Commit(((WrapStorage *)iface)->inner, f); }
static HRESULT WINAPI ws_Revert(IStorage *iface) { return IStorage_Revert(((WrapStorage *)iface)->inner); }
static HRESULT WINAPI ws_EnumElements(IStorage *iface, DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **pp)
{ return IStorage_EnumElements(((WrapStorage *)iface)->inner, r1, r2, r3, pp); }
static HRESULT WINAPI ws_DestroyElement(IStorage *iface, const OLECHAR *n) { return IStorage_DestroyElement(((WrapStorage *)iface)->inner, n); }
static HRESULT WINAPI ws_RenameElement(IStorage *iface, const OLECHAR *o, const OLECHAR *n) { return IStorage_RenameElement(((WrapStorage *)iface)->inner, o, n); }
static HRESULT WINAPI ws_SetElementTimes(IStorage *iface, const OLECHAR *n, const FILETIME *c, const FILETIME *a, const FILETIME *m)
{ return IStorage_SetElementTimes(((WrapStorage *)iface)->inner, n, c, a, m); }
static HRESULT WINAPI ws_SetClass(IStorage *iface, REFCLSID c) { return IStorage_SetClass(((WrapStorage *)iface)->inner, c); }
static HRESULT WINAPI ws_SetStateBits(IStorage *iface, DWORD s, DWORD m) { return IStorage_SetStateBits(((WrapStorage *)iface)->inner, s, m); }
static HRESULT WINAPI ws_Stat(IStorage *iface, STATSTG *st, DWORD f) { return IStorage_Stat(((WrapStorage *)iface)->inner, st, f); }
static const IStorageVtbl g_ws_vt = {
    ws_QI, ws_AddRef, ws_Release, ws_CreateStream, ws_OpenStream, ws_CreateStorage, ws_OpenStorage,
    ws_CopyTo, ws_MoveElementTo, ws_Commit, ws_Revert, ws_EnumElements, ws_DestroyElement,
    ws_RenameElement, ws_SetElementTimes, ws_SetClass, ws_SetStateBits, ws_Stat
};

static WrapStorage *make_wrap_storage(void)
{
    ILockBytes *lb = NULL;
    IStorage *inner = NULL;
    if (FAILED(CreateILockBytesOnHGlobal(NULL, TRUE, &lb))) return NULL;
    HRESULT hr = StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &inner);
    ILockBytes_Release(lb);
    if (FAILED(hr) || !inner) return NULL;
    WrapStorage *w = (WrapStorage *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*w));
    w->lpVtbl = &g_ws_vt;
    w->refs = 1;
    w->inner = inner;
    return w;
}

static HGLOBAL make_tiny_dib(void)
{
    size_t sz = sizeof(BITMAPINFOHEADER) + 16;
    HGLOBAL hg = GlobalAlloc(GHND, sz);
    if (!hg) return NULL;
    BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)GlobalLock(hg);
    bih->biSize = sizeof(*bih);
    bih->biWidth = 2;
    bih->biHeight = 2;
    bih->biPlanes = 1;
    bih->biBitCount = 32;
    bih->biCompression = BI_RGB;
    bih->biSizeImage = 16;
    GlobalUnlock(hg);
    return hg;
}

static BOOL CALLBACK draw_release_continue(ULONG_PTR dw)
{
    IUnknown *u = (IUnknown *)dw;
    if (u) IUnknown_Release(u);
    return FALSE; /* E_ABORT */
}

static HRESULT setup_discarded_cache(IOleCache2 **out_cache, WrapStorage **out_ws)
{
    IOleCache2 *cache = NULL;
    HRESULT hr = CreateDataCache(NULL, &CLSID_NULL, &IID_IOleCache2, (void **)&cache);
    if (FAILED(hr)) return hr;
    WrapStorage *ws = make_wrap_storage();
    if (!ws) { IOleCache2_Release(cache); return E_FAIL; }

    FORMATETC fmt = { CF_DIB, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    DWORD conn = 0;
    hr = IOleCache2_Cache(cache, &fmt, 0, &conn);
    if (FAILED(hr)) { IStorage_Release((IStorage *)ws); IOleCache2_Release(cache); return hr; }

    STGMEDIUM med = {0};
    med.tymed = TYMED_HGLOBAL;
    med.hGlobal = make_tiny_dib();
    hr = IOleCache2_SetData(cache, &fmt, &med, TRUE);
    if (FAILED(hr)) { ReleaseStgMedium(&med); IStorage_Release((IStorage *)ws); IOleCache2_Release(cache); return hr; }

    IPersistStorage *ps = NULL;
    hr = IOleCache2_QueryInterface(cache, &IID_IPersistStorage, (void **)&ps);
    if (SUCCEEDED(hr) && ps) {
        hr = IPersistStorage_InitNew(ps, (IStorage *)ws);
        if (SUCCEEDED(hr)) hr = IPersistStorage_Save(ps, (IStorage *)ws, TRUE);
        if (SUCCEEDED(hr)) hr = IPersistStorage_SaveCompleted(ps, NULL);
        IPersistStorage_Release(ps);
    }
    if (SUCCEEDED(hr)) hr = IOleCache2_DiscardCache(cache, DISCARDCACHE_NOSAVE);
    if (FAILED(hr)) { IStorage_Release((IStorage *)ws); IOleCache2_Release(cache); return hr; }
    *out_cache = cache;
    *out_ws = ws;
    return S_OK;
}

static void test_h38_com03_olecache(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "H38-COM-03: VirtualAlloc");
    DWORD old = 0;

    /* 4A: Unprobed upfront RO Freeze / GetExtent */
    IOleCache2 *cache = NULL;
    WrapStorage *ws = NULL;
    HRESULT hr = setup_discarded_cache(&cache, &ws);
    CHECK(hr == S_OK, "H38-COM-03: setup_discarded_cache hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        IViewObject2 *vo = NULL;
        IDataObject *dob = NULL;
        IOleCache2_QueryInterface(cache, &IID_IViewObject2, (void **)&vo);
        IOleCache2_QueryInterface(cache, &IID_IDataObject, (void **)&dob);
        CHECK(vo && dob, "H38-COM-03: QI IViewObject2/IDataObject");

        VirtualProtect(ro_page, 4096, PAGE_READONLY, &old);
        hr = IViewObject2_Freeze(vo, DVASPECT_CONTENT, -1, NULL, (DWORD *)ro_page);
        CHECK(hr == E_POINTER, "H38-COM-03: upfront RO Freeze expected E_POINTER got 0x%08lx", (unsigned long)hr);
        hr = IViewObject2_GetExtent(vo, DVASPECT_CONTENT, -1, NULL, (SIZEL *)ro_page);
        CHECK(hr == E_POINTER, "H38-COM-03: upfront RO GetExtent expected E_POINTER got 0x%08lx", (unsigned long)hr);

        /* 4B: Post-AppCall RO inside OpenStream for Freeze, GetExtent, GetData */
        VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old);
        ws->ro_page_on_open = ro_page;
        hr = IViewObject2_Freeze(vo, DVASPECT_CONTENT, -1, NULL, (DWORD *)ro_page);
        CHECK(hr == E_POINTER, "H38-COM-03: post-OpenStream RO Freeze expected E_POINTER got 0x%08lx", (unsigned long)hr);

        IOleCache2_DiscardCache(cache, DISCARDCACHE_NOSAVE);
        VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old);
        ws->ro_page_on_open = ro_page;
        hr = IViewObject2_GetExtent(vo, DVASPECT_CONTENT, -1, NULL, (SIZEL *)ro_page);
        CHECK(hr == E_POINTER, "H38-COM-03: post-OpenStream RO GetExtent expected E_POINTER got 0x%08lx", (unsigned long)hr);

        IOleCache2_DiscardCache(cache, DISCARDCACHE_NOSAVE);
        VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old);
        FORMATETC fmt = { CF_DIB, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        ws->ro_page_on_open = ro_page;
        hr = IDataObject_GetData(dob, &fmt, (STGMEDIUM *)ro_page);
        CHECK(hr == E_POINTER, "H38-COM-03: post-OpenStream RO GetData expected E_POINTER got 0x%08lx", (unsigned long)hr);

        /* 4C: Post-AppCall RO med in GetDataHere when GlobalReAlloc is needed */
        IOleCache2_DiscardCache(cache, DISCARDCACHE_NOSAVE);
        VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old);
        STGMEDIUM *gh_med = (STGMEDIUM *)ro_page;
        memset(gh_med, 0, sizeof(*gh_med));
        gh_med->tymed = TYMED_HGLOBAL;
        gh_med->hGlobal = GlobalAlloc(GHND, 1); /* smaller than DIB so GlobalReAlloc triggers */
        ws->ro_page_on_open = ro_page;
        hr = IDataObject_GetDataHere(dob, &fmt, gh_med);
        CHECK(hr == E_POINTER, "H38-COM-03: post-OpenStream RO GetDataHere expected E_POINTER got 0x%08lx", (unsigned long)hr);
        VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old);
        GlobalFree(gh_med->hGlobal);

        IDataObject_Release(dob);
        IViewObject2_Release(vo);
        IOleCache2_Release(cache);
        IStorage_Release((IStorage *)ws);
    }

    /* 4D: Re-entrant last-Release of DataCache inside OpenStream (ensure_slot_box SelfPin!) */
    cache = NULL; ws = NULL;
    hr = setup_discarded_cache(&cache, &ws);
    CHECK(hr == S_OK, "H38-COM-03: setup2 hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        IViewObject2 *vo = NULL;
        IOleCache2_QueryInterface(cache, &IID_IViewObject2, (void **)&vo);
        IOleCache2_Release(cache); /* vo holds the sole remaining ref! */
        ws->release_on_open = (IUnknown *)vo;
        DWORD frozen = 0;
        hr = IViewObject2_Freeze(vo, DVASPECT_CONTENT, -1, NULL, &frozen);
        CHECK(hr == S_OK && frozen == 1, "H38-COM-03: ensure_slot_box last-Release Freeze hr=0x%08lx frozen=%lu",
              (unsigned long)hr, (unsigned long)frozen);
        /* vo was already released inside OpenStream; ensure_slot_box InnerSelfPin kept DataCache alive! */
        IStorage_Release((IStorage *)ws);
    }

    /* 4E: Re-entrant last-Release of DataCache inside Draw pfnContinue */
    cache = NULL; ws = NULL;
    hr = setup_discarded_cache(&cache, &ws);
    CHECK(hr == S_OK, "H38-COM-03: setup3 hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        IViewObject2 *vo = NULL;
        IOleCache2_QueryInterface(cache, &IID_IViewObject2, (void **)&vo);
        IOleCache2_Release(cache); /* vo holds sole remaining ref */
        HDC hdc = CreateCompatibleDC(NULL);
        RECT rc = { 0, 0, 10, 10 };
        hr = IViewObject2_Draw(vo, DVASPECT_CONTENT, -1, NULL, NULL, NULL, hdc, (const RECTL *)&rc, NULL,
                               draw_release_continue, (ULONG_PTR)vo);
        CHECK(hr == E_ABORT, "H38-COM-03: Draw pfnContinue last-Release expected E_ABORT got 0x%08lx", (unsigned long)hr);
        DeleteDC(hdc);
        IStorage_Release((IStorage *)ws);
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
}

/* ============================================================================
 * 5. H42-COM-03: DataCache::SetData InnerSelfPin + snapshotted *fmt/*med
 * ============================================================================ */
typedef struct SetDataUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    IUnknown *release_cache;
    void *noaccess_page;
} SetDataUnk;

static HRESULT WINAPI sdu_QI(IUnknown *iface, REFIID riid, void **out)
{ if (IsEqualIID(riid, &IID_IUnknown)) { *out = iface; InterlockedIncrement(&((SetDataUnk *)iface)->refs); return S_OK; } *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI sdu_AddRef(IUnknown *iface)
{
    SetDataUnk *u = (SetDataUnk *)iface;
    if (u->noaccess_page) {
        DWORD old = 0;
        VirtualProtect(u->noaccess_page, 4096, PAGE_NOACCESS, &old);
        u->noaccess_page = NULL;
    }
    if (u->release_cache) {
        IUnknown *rel = u->release_cache;
        u->release_cache = NULL;
        IUnknown_Release(rel);
    }
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI sdu_Release(IUnknown *iface) { return (ULONG)InterlockedDecrement(&((SetDataUnk *)iface)->refs); }
static const IUnknownVtbl g_sdu_vt = { sdu_QI, sdu_AddRef, sdu_Release };

static void test_h42_com03_datacache_setdata(void)
{
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *rw_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(na_page && rw_page, "H42-COM-03: VirtualAlloc");

    IOleCache2 *cache = NULL;
    HRESULT hr = CreateDataCache(NULL, &CLSID_NULL, &IID_IOleCache2, (void **)&cache);
    CHECK(hr == S_OK && cache, "H42-COM-03: CreateDataCache hr=0x%08lx", (unsigned long)hr);
    if (cache && na_page && rw_page) {
        /* 5A: Unprobed PAGE_NOACCESS fmt / med -> E_INVALIDARG (no SIGSEGV!) */
        FORMATETC ok_fmt = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        STGMEDIUM ok_med = {0};
        hr = IOleCache2_SetData(cache, (FORMATETC *)na_page, &ok_med, FALSE);
        CHECK(hr == E_INVALIDARG, "H42-COM-03: NOACCESS fmt expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);
        hr = IOleCache2_SetData(cache, &ok_fmt, (STGMEDIUM *)na_page, FALSE);
        CHECK(hr == E_INVALIDARG, "H42-COM-03: NOACCESS med expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);

        /* 5B: Re-entrant last-Release of cache + VirtualProtect(fmt/med, PAGE_NOACCESS) inside copy_med AddRef! */
        DWORD conn = 0;
        hr = IOleCache2_Cache(cache, &ok_fmt, 0, &conn);
        CHECK(SUCCEEDED(hr), "H42-COM-03: Cache hr=0x%08lx", (unsigned long)hr);

        FORMATETC *gfmt = (FORMATETC *)rw_page;
        STGMEDIUM *gmed = (STGMEDIUM *)((char *)rw_page + 128);
        *gfmt = ok_fmt;
        memset(gmed, 0, sizeof(*gmed));
        gmed->tymed = TYMED_HGLOBAL;
        gmed->hGlobal = GlobalAlloc(GHND, 16);
        SetDataUnk sdu = { &g_sdu_vt, 1, (IUnknown *)cache, rw_page };
        gmed->pUnkForRelease = (IUnknown *)&sdu;

        /* fRelease == FALSE -> copy_med calls sdu.AddRef(), which drops the LAST ref on cache
         * AND marks gfmt/gmed PAGE_NOACCESS! InnerSelfPin keeps cache alive through lock_ + notify_view(flocal.dwAspect)! */
        hr = IOleCache2_SetData(cache, gfmt, gmed, FALSE);
        CHECK(hr == S_OK, "H42-COM-03: SetData last-Release + NOACCESS fmt/med hr=0x%08lx", (unsigned long)hr);
        /* When SetData returns, InnerSelfPin destroys cache -> releases nb -> calls sdu.Release()! */
        CHECK(sdu.refs == 1, "H42-COM-03: sdu refs expected 1 after cache destroyed got %ld", (long)sdu.refs);

        DWORD old = 0;
        VirtualProtect(rw_page, 4096, PAGE_READWRITE, &old);
        GlobalFree(gmed->hGlobal);
    }

    VirtualFree(na_page, 0, MEM_RELEASE);
    VirtualFree(rw_page, 0, MEM_RELEASE);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_h37_cs02_extconn_pin();
    test_h38_com01_ftm_inner();
    test_h38_com01_inproc_proxy();
    test_h41_cor03_dispex_proxy();
    test_h38_com03_olecache();
    test_h42_com03_datacache_setdata();

    CoUninitialize();
    if (fails) {
        fprintf(stderr, "TEST_H38_P0_MAR_OLE_EXT_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H38_P0_MAR_OLE_EXT_1440 OK\n");
    return 0;
}
