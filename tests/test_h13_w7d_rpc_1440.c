/*
 * Regression tests for Hunt-13 Wave 7D (ORPC, RPCProxy, RPCRT4-Ext & RPC-RT):
 *   H13S-9  (P1, src/orpc.cpp): mgr_qi/ndr_proxy off-lock *out writes + ndr_proxy SEH-unwind cleanup
 *   H13S-17 (P2, src/rpcproxy.cpp): UnwindUndo & live_stdproxies/factory/obj/stub cleanup across COM AppCalls
 *   H13S-20 (P2, src/rpcrt4_ext.cpp): RpcErrorStartEnumeration/LoadErrorInfo writable probe + rollback (no g_live_ee leak)
 *   H13S-24 (P3, src/rpc_rt.cpp, src/rpcrt4_ext.cpp, src/orpc.cpp): tt::AppCall inside tt_seh_guard callback lambdas
 */
#define COBJMACROS
#define USE_STUBLESS_PROXY
#define _WIN32_WINNT 0x0A00
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <rpc.h>
#include <rpcndr.h>
#include <rpcasync.h>
#include <rpcproxy.h>

static volatile LONG g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        DWORD e_ = GetLastError(); \
        LONG n_ = InterlockedIncrement(&g_fails); \
        if (n_ <= 40) { \
            printf("FAIL line %d: ", __LINE__); \
            printf(__VA_ARGS__); \
            printf(" (gle=%lu)\n", (unsigned long)e_); \
            fflush(stdout); \
        } \
    } \
} while (0)

/* ================================================================== Per-thread VEH+longjmp helper */

typedef struct SehSlot {
    jmp_buf jb;
    DWORD expect_code;
    volatile LONG active;
    volatile LONG caught;
    DWORD caught_code;
} SehSlot;

static DWORD g_seh_tls = TLS_OUT_OF_INDEXES;

static LONG CALLBACK h13_seh_veh(PEXCEPTION_POINTERS ep)
{
    if (g_seh_tls == TLS_OUT_OF_INDEXES) return EXCEPTION_CONTINUE_SEARCH;
    SehSlot *s = (SehSlot *)TlsGetValue(g_seh_tls);
    if (!s || !s->active) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (s->expect_code == 0 || code == s->expect_code) {
        s->active = 0;
        s->caught = 1;
        s->caught_code = code;
        longjmp(s->jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void seh_bind(SehSlot *s)
{
    memset(s, 0, sizeof *s);
    TlsSetValue(g_seh_tls, s);
}

static void seh_unbind(void)
{
    TlsSetValue(g_seh_tls, NULL);
}

/* ================================================================== 1. H13S-20: RpcErrorStartEnumeration */

static void test_h13s20_rpc_error_start_enum(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibraryA(rpcrt4.dll)");
    if (!rpc) return;

    typedef RPC_STATUS (WINAPI *pAddRec)(RPC_EXTENDED_ERROR_INFO *);
    typedef RPC_STATUS (WINAPI *pStart)(RPC_ERROR_ENUM_HANDLE *);
    typedef RPC_STATUS (WINAPI *pNext)(RPC_ERROR_ENUM_HANDLE *, BOOL, RPC_EXTENDED_ERROR_INFO *);
    typedef RPC_STATUS (WINAPI *pEnd)(RPC_ERROR_ENUM_HANDLE *);
    typedef RPC_STATUS (WINAPI *pSave)(RPC_ERROR_ENUM_HANDLE *, PVOID *, SIZE_T *);
    typedef RPC_STATUS (WINAPI *pLoad)(PVOID, SIZE_T, RPC_ERROR_ENUM_HANDLE *);
    typedef void (WINAPI *pClear)(void);

    pAddRec fnAdd = (pAddRec)GetProcAddress(rpc, "RpcErrorAddRecord");
    pStart fnStart = (pStart)GetProcAddress(rpc, "RpcErrorStartEnumeration");
    pNext fnNext = (pNext)GetProcAddress(rpc, "RpcErrorGetNextRecord");
    pEnd fnEnd = (pEnd)GetProcAddress(rpc, "RpcErrorEndEnumeration");
    pSave fnSave = (pSave)GetProcAddress(rpc, "RpcErrorSaveErrorInfo");
    pLoad fnLoad = (pLoad)GetProcAddress(rpc, "RpcErrorLoadErrorInfo");
    pClear fnClear = (pClear)GetProcAddress(rpc, "RpcErrorClearInformation");
    CHECK(fnAdd && fnStart && fnNext && fnEnd && fnSave && fnLoad && fnClear, "RpcError* exports missing");
    if (!fnAdd || !fnStart || !fnNext || !fnEnd || !fnSave || !fnLoad || !fnClear) return;

    fnClear();
    RPC_EXTENDED_ERROR_INFO ei;
    memset(&ei, 0, sizeof ei);
    ei.Version = RPC_EEINFO_VERSION;
    ei.GeneratingComponent = 13;
    ei.Status = 1722;
    ei.DetectionLocation = 20;
    CHECK(fnAdd(&ei) == RPC_S_OK, "RpcErrorAddRecord");

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc PAGE_READONLY");
    if (!ro) { fnClear(); return; }

    /* H13S-20: RpcErrorStartEnumeration on RO page must return RPC_S_INVALID_ARG without AV or leaking g_live_ee */
    SehSlot slot;
    seh_bind(&slot);
    int av_count = 0;
    int bad_st = 0;
    for (int i = 0; i < 4200; i++) {
        RPC_STATUS st = -1;
        slot.expect_code = STATUS_ACCESS_VIOLATION;
        slot.caught = 0;
        if (setjmp(slot.jb) == 0) {
            slot.active = 1;
            st = fnStart((RPC_ERROR_ENUM_HANDLE *)ro);
            slot.active = 0;
        }
        if (slot.caught) {
            av_count++;
            if (av_count >= 5) break; /* fail fast on golden */
        } else if (st != RPC_S_INVALID_ARG) {
            bad_st++;
            if (bad_st == 1) CHECK(0, "RpcErrorStartEnumeration(RO) iter=%d st=%ld", i, (long)st);
            break;
        }
    }
    seh_unbind();
    CHECK(av_count == 0, "H13S-20 RpcErrorStartEnumeration(RO) caused %d AVs (expected 0)", av_count);
    CHECK(bad_st == 0, "H13S-20 RpcErrorStartEnumeration(RO) returned wrong status");
    CHECK(fnStart(NULL) == RPC_S_INVALID_ARG, "RpcErrorStartEnumeration(NULL)");

    /* Valid enumeration MUST still succeed (proves g_live_ee did not leak 4096 slots!) */
    RPC_ERROR_ENUM_HANDLE h;
    memset(&h, 0, sizeof h);
    RPC_STATUS st = fnStart(&h);
    CHECK(st == RPC_S_OK, "H13S-20 RpcErrorStartEnumeration(valid) after 4200 RO calls st=%ld", (long)st);
    if (st == RPC_S_OK) {
        RPC_EXTENDED_ERROR_INFO got;
        memset(&got, 0, sizeof got);
        got.Version = RPC_EEINFO_VERSION;
        CHECK(fnNext(&h, FALSE, &got) == RPC_S_OK && got.Status == 1722 && got.DetectionLocation == 20,
              "RpcErrorGetNextRecord after RO stress");
        PVOID blob = NULL;
        SIZE_T bsz = 0;
        CHECK(fnSave(&h, &blob, &bsz) == RPC_S_OK && blob && bsz >= 8, "RpcErrorSaveErrorInfo");
        if (blob) {
            CHECK(fnLoad(blob, bsz, (RPC_ERROR_ENUM_HANDLE *)ro) == RPC_S_INVALID_ARG,
                  "RpcErrorLoadErrorInfo(RO) must return RPC_S_INVALID_ARG");
            HeapFree(GetProcessHeap(), 0, blob);
        }
        CHECK(fnEnd(&h) == RPC_S_OK, "RpcErrorEndEnumeration");
    }

    VirtualFree(ro, 0, MEM_RELEASE);
    fnClear();
}

/* ================================================================== 2. H13S-17: rpcproxy.cpp SEH-unwind safety */

static const IID IID_IH13Simple = { 0x7d130001, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x01 } };
static const IID IID_IH13Deleg  = { 0x7d130002, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x02 } };
static const IID IID_IH13Base   = { 0x7d130003, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x03 } };
static const CLSID CLSID_H13PS      = { 0x7d130010, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x10 } };
static const CLSID CLSID_H13BasePS  = { 0x7d130011, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x11 } };

static CStdPSFactoryBuffer g_h13_fac = { 0, 0, 0, 0 };

static ULONG WINAPI h13_stub1_release(IRpcStubBuffer *This)
{
    return NdrCStdStubBuffer_Release(This, (IPSFactoryBuffer *)&g_h13_fac);
}
static ULONG WINAPI h13_stub2_release(IRpcStubBuffer *This)
{
    return NdrCStdStubBuffer2_Release(This, (IPSFactoryBuffer *)&g_h13_fac);
}

static const PRPC_STUB_FUNCTION g_h13_disp[] = { (PRPC_STUB_FUNCTION)(void *)NdrStubCall2 };

static CInterfaceStubVtbl g_h13_stub_simple = {
    { &IID_IH13Simple, NULL, 4, g_h13_disp - 3 },
    { CStdStubBuffer_QueryInterface, CStdStubBuffer_AddRef, h13_stub1_release,
      CStdStubBuffer_Connect, CStdStubBuffer_Disconnect, CStdStubBuffer_Invoke,
      CStdStubBuffer_IsIIDSupported, CStdStubBuffer_CountRefs,
      CStdStubBuffer_DebugServerQueryInterface, CStdStubBuffer_DebugServerRelease }
};
static CInterfaceStubVtbl g_h13_stub_deleg = {
    { &IID_IH13Deleg, NULL, 4, g_h13_disp - 3 },
    { CStdStubBuffer_QueryInterface, CStdStubBuffer_AddRef, h13_stub2_release,
      CStdStubBuffer_Connect, CStdStubBuffer_Disconnect, CStdStubBuffer_Invoke,
      CStdStubBuffer_IsIIDSupported, CStdStubBuffer_CountRefs,
      CStdStubBuffer_DebugServerQueryInterface, CStdStubBuffer_DebugServerRelease }
};

static CINTERFACE_PROXY_VTABLE(4) g_h13_proxy_simple = {
    { NULL, &IID_IH13Simple },
    { IUnknown_QueryInterface_Proxy, IUnknown_AddRef_Proxy, IUnknown_Release_Proxy, (void *)(LONG_PTR)-1 }
};
static CINTERFACE_PROXY_VTABLE(4) g_h13_proxy_deleg = {
    { NULL, &IID_IH13Deleg },
    { IUnknown_QueryInterface_Proxy, IUnknown_AddRef_Proxy, IUnknown_Release_Proxy, (void *)(LONG_PTR)-1 }
};

static const CInterfaceProxyVtbl *const g_h13_proxies[] = {
    (const CInterfaceProxyVtbl *)&g_h13_proxy_simple,
    (const CInterfaceProxyVtbl *)&g_h13_proxy_deleg,
    NULL
};
static const CInterfaceStubVtbl *const g_h13_stubs[] = { &g_h13_stub_simple, &g_h13_stub_deleg, NULL };
static const PCInterfaceName g_h13_names[] = { "IH13Simple", "IH13Deleg", NULL };
static const IID *g_h13_deleg_iids[] = { NULL, &IID_IH13Base, NULL };

static int __stdcall h13_iid_lookup(const IID *iid, int *idx)
{
    if (IsEqualIID(iid, &IID_IH13Simple)) { *idx = 0; return 1; }
    if (IsEqualIID(iid, &IID_IH13Deleg))  { *idx = 1; return 1; }
    return 0;
}

static const ProxyFileInfo g_h13_pfi = {
    (const PCInterfaceProxyVtblList *)g_h13_proxies,
    (const PCInterfaceStubVtblList *)g_h13_stubs,
    g_h13_names, g_h13_deleg_iids, h13_iid_lookup, 2, 2, NULL, 0, 0, 0
};
static const ProxyFileInfo *g_h13_pfi_list[] = { &g_h13_pfi, NULL };

/* Throwing outer IUnknown for 17a */
static HRESULT WINAPI throw_outer_qi(IUnknown *This, REFIID r, void **out) { (void)This; (void)r; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI throw_outer_addref(IUnknown *This) { (void)This; RaiseException(0xE0001701u, 0, 0, NULL); return 1; }
static ULONG WINAPI throw_outer_release(IUnknown *This) { (void)This; return 1; }
static IUnknownVtbl g_throw_outer_vtbl = { throw_outer_qi, throw_outer_addref, throw_outer_release };
static IUnknown g_throw_outer = { &g_throw_outer_vtbl };

/* Mock IRpcChannelBuffer that can raise on AddRef or Release (17b, 17c) */
typedef struct ThrowChan {
    IRpcChannelBufferVtbl *lpVtbl;
    volatile LONG refs;
    int throw_addref;
    int throw_release;
} ThrowChan;

static HRESULT WINAPI tc_qi(IRpcChannelBuffer *This, REFIID r, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IRpcChannelBuffer)) {
        *out = This;
        IRpcChannelBuffer_AddRef(This);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI tc_addref(IRpcChannelBuffer *This)
{
    ThrowChan *c = (ThrowChan *)This;
    if (c->throw_addref) RaiseException(0xE0001705u, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&c->refs);
}
static ULONG WINAPI tc_release(IRpcChannelBuffer *This)
{
    ThrowChan *c = (ThrowChan *)This;
    if (c->throw_release) RaiseException(0xE0001702u, 0, 0, NULL);
    return (ULONG)InterlockedDecrement(&c->refs);
}
static HRESULT WINAPI tc_getbuf(IRpcChannelBuffer *This, RPCOLEMESSAGE *m, REFIID r) { (void)This; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI tc_sendrecv(IRpcChannelBuffer *This, RPCOLEMESSAGE *m, ULONG *s) { (void)This; (void)m; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI tc_freebuf(IRpcChannelBuffer *This, RPCOLEMESSAGE *m) { (void)This; (void)m; return S_OK; }
static HRESULT WINAPI tc_getdest(IRpcChannelBuffer *This, DWORD *d, void **p) { (void)This; if (d) *d = MSHCTX_INPROC; if (p) *p = NULL; return S_OK; }
static HRESULT WINAPI tc_isconn(IRpcChannelBuffer *This) { (void)This; return S_OK; }
static IRpcChannelBufferVtbl g_tc_vtbl = { tc_qi, tc_addref, tc_release, tc_getbuf, tc_sendrecv, tc_freebuf, tc_getdest, tc_isconn };

/* Tracked server IUnknown for 17d/17e */
typedef struct TrackedSrv {
    IUnknownVtbl *lpVtbl;
    volatile LONG refs;
} TrackedSrv;
static HRESULT WINAPI ts_qi(IUnknown *This, REFIID r, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IH13Deleg) || IsEqualIID(r, &IID_IH13Base)) {
        *out = This;
        InterlockedIncrement(&((TrackedSrv *)This)->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(IUnknown *This) { return (ULONG)InterlockedIncrement(&((TrackedSrv *)This)->refs); }
static ULONG WINAPI ts_release(IUnknown *This) { return (ULONG)InterlockedDecrement(&((TrackedSrv *)This)->refs); }
static IUnknownVtbl g_ts_vtbl = { ts_qi, ts_addref, ts_release };

/* Mock base IRpcStubBuffer whose Release raises 0xE0001704 (17e) */
typedef struct MockBaseStub {
    IRpcStubBufferVtbl *lpVtbl;
    volatile LONG refs;
    int throw_release;
} MockBaseStub;
static HRESULT WINAPI mbs_qi(IRpcStubBuffer *This, REFIID r, void **out) { (void)This; (void)r; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mbs_addref(IRpcStubBuffer *This) { return (ULONG)InterlockedIncrement(&((MockBaseStub *)This)->refs); }
static ULONG WINAPI mbs_release(IRpcStubBuffer *This)
{
    MockBaseStub *m = (MockBaseStub *)This;
    LONG r = InterlockedDecrement(&m->refs);
    if (m->throw_release) RaiseException(0xE0001704u, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI mbs_connect(IRpcStubBuffer *This, IUnknown *u) { (void)This; (void)u; return S_OK; }
static void WINAPI mbs_disconnect(IRpcStubBuffer *This) { (void)This; }
static HRESULT WINAPI mbs_invoke(IRpcStubBuffer *This, RPCOLEMESSAGE *m, IRpcChannelBuffer *c) { (void)This; (void)m; (void)c; return S_OK; }
static IRpcStubBuffer *WINAPI mbs_issup(IRpcStubBuffer *This, REFIID r) { (void)This; (void)r; return NULL; }
static ULONG WINAPI mbs_countrefs(IRpcStubBuffer *This) { (void)This; return 0; }
static HRESULT WINAPI mbs_dbgqi(IRpcStubBuffer *This, void **p) { (void)This; *p = NULL; return E_NOTIMPL; }
static void WINAPI mbs_dbgrel(IRpcStubBuffer *This, void *p) { (void)This; (void)p; }
static IRpcStubBufferVtbl g_mbs_vtbl = { mbs_qi, mbs_addref, mbs_release, mbs_connect, mbs_disconnect, mbs_invoke, mbs_issup, mbs_countrefs, mbs_dbgqi, mbs_dbgrel };
static MockBaseStub g_mock_base_stub = { &g_mbs_vtbl, 0, 1 };

/* Mock base IPSFactoryBuffer for IID_IH13Base (17d, 17e) */
typedef struct MockBasePSF {
    IPSFactoryBufferVtbl *lpVtbl;
    volatile LONG refs;
    int throw_create_stub;
} MockBasePSF;
static HRESULT WINAPI mbp_qi(IPSFactoryBuffer *This, REFIID r, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPSFactoryBuffer)) {
        *out = This;
        InterlockedIncrement(&((MockBasePSF *)This)->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mbp_addref(IPSFactoryBuffer *This) { return (ULONG)InterlockedIncrement(&((MockBasePSF *)This)->refs); }
static ULONG WINAPI mbp_release(IPSFactoryBuffer *This) { return (ULONG)InterlockedDecrement(&((MockBasePSF *)This)->refs); }
static HRESULT WINAPI mbp_create_proxy(IPSFactoryBuffer *This, IUnknown *outer, REFIID riid, IRpcProxyBuffer **pp, void **pv)
{
    (void)This; (void)outer; (void)riid; *pp = NULL; *pv = NULL; return E_NOTIMPL;
}
static HRESULT WINAPI mbp_create_stub(IPSFactoryBuffer *This, REFIID riid, IUnknown *srv, IRpcStubBuffer **pp)
{
    MockBasePSF *m = (MockBasePSF *)This;
    (void)riid; (void)srv;
    if (m->throw_create_stub) RaiseException(0xE0001703u, 0, 0, NULL);
    g_mock_base_stub.refs = 1;
    g_mock_base_stub.throw_release = 1;
    *pp = (IRpcStubBuffer *)&g_mock_base_stub;
    return S_OK;
}
static IPSFactoryBufferVtbl g_mbp_vtbl = { mbp_qi, mbp_addref, mbp_release, mbp_create_proxy, mbp_create_stub };
static MockBasePSF g_base_psf = { &g_mbp_vtbl, 1, 1 };

static void test_h13s17_rpcproxy_unwind(void)
{
    IPSFactoryBuffer *psfb = NULL;
    HRESULT hr = NdrDllGetClassObject(&CLSID_H13PS, &IID_IPSFactoryBuffer, (void **)&psfb,
                                      g_h13_pfi_list, &CLSID_H13PS, &g_h13_fac);
    CHECK(hr == S_OK && psfb != NULL, "NdrDllGetClassObject hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !psfb) return;

    SehSlot slot;
    seh_bind(&slot);

    /* 17a: psf_create_proxy when outer->AddRef raises SEH -> must NOT leak factory ref or live_stdproxies */
    {
        LONG fac_refs0 = g_h13_fac.RefCount;
        IRpcProxyBuffer *proxy = NULL;
        void *itf = NULL;
        slot.expect_code = 0xE0001701u;
        slot.caught = 0;
        if (setjmp(slot.jb) == 0) {
            slot.active = 1;
            (void)IPSFactoryBuffer_CreateProxy(psfb, &g_throw_outer, &IID_IH13Simple, &proxy, &itf);
            slot.active = 0;
        }
        CHECK(slot.caught == 1, "17a CreateProxy outer->AddRef SEH caught=%ld", (long)slot.caught);
        CHECK(g_h13_fac.RefCount == fac_refs0,
              "17a factory RefCount leaked: before=%ld after=%ld", (long)fac_refs0, (long)g_h13_fac.RefCount);
        CHECK(proxy == NULL && itf == NULL, "17a out params remain NULL");
    }

    /* 17b: proxy_release when channel->Release raises SEH -> factory->Release MUST still run */
    {
        IRpcProxyBuffer *proxy = NULL;
        void *itf = NULL;
        hr = IPSFactoryBuffer_CreateProxy(psfb, NULL, &IID_IH13Simple, &proxy, &itf);
        CHECK(hr == S_OK && proxy && itf, "17b CreateProxy hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && proxy) {
            ThrowChan ch = { &g_tc_vtbl, 1, 0, 1 };
            CHECK(IRpcProxyBuffer_Connect(proxy, (IRpcChannelBuffer *)&ch) == S_OK, "17b Connect");
            CHECK(ch.refs == 2, "17b ch refs=%ld", (long)ch.refs);
            /* Drop interface ref (outer==self -> refs 2->1) so proxy_release drops 1->0 */
            IUnknown_Release((IUnknown *)itf);
            LONG fac_refs0 = g_h13_fac.RefCount;
            slot.expect_code = 0xE0001702u;
            slot.caught = 0;
            if (setjmp(slot.jb) == 0) {
                slot.active = 1;
                IRpcProxyBuffer_Release(proxy);
                slot.active = 0;
            }
            CHECK(slot.caught == 1, "17b proxy_release SEH caught=%ld", (long)slot.caught);
            CHECK(g_h13_fac.RefCount == fac_refs0 - 1,
                  "17b factory RefCount after proxy_release unwind: before=%ld after=%ld (expected %ld)",
                  (long)fac_refs0, (long)g_h13_fac.RefCount, (long)(fac_refs0 - 1));
        }
    }

    /* 17c: proxy_connect when channel->AddRef raises SEH -> must unwind cleanly without corrupting proxy */
    {
        IRpcProxyBuffer *proxy = NULL;
        void *itf = NULL;
        hr = IPSFactoryBuffer_CreateProxy(psfb, NULL, &IID_IH13Simple, &proxy, &itf);
        CHECK(hr == S_OK && proxy && itf, "17c CreateProxy");
        if (hr == S_OK && proxy) {
            ThrowChan bad_ch = { &g_tc_vtbl, 1, 1, 0 };
            slot.expect_code = 0xE0001705u;
            slot.caught = 0;
            if (setjmp(slot.jb) == 0) {
                slot.active = 1;
                (void)IRpcProxyBuffer_Connect(proxy, (IRpcChannelBuffer *)&bad_ch);
                slot.active = 0;
            }
            CHECK(slot.caught == 1, "17c proxy_connect SEH caught=%ld", (long)slot.caught);
            ThrowChan good_ch = { &g_tc_vtbl, 1, 0, 0 };
            CHECK(IRpcProxyBuffer_Connect(proxy, (IRpcChannelBuffer *)&good_ch) == S_OK, "17c subsequent Connect");
            IRpcProxyBuffer_Disconnect(proxy);
            CHECK(good_ch.refs == 1, "17c good_ch refs=%ld", (long)good_ch.refs);
            IUnknown_Release((IUnknown *)itf);
            IRpcProxyBuffer_Release(proxy);
        }
    }

    /* 17d & 17e: delegating stub CreateStub & NdrCStdStubBuffer2_Release SEH unwind */
    DWORD reg = 0;
    CHECK(CoRegisterPSClsid(&IID_IH13Base, &CLSID_H13BasePS) == S_OK, "CoRegisterPSClsid(IID_IH13Base)");
    CHECK(CoRegisterClassObject(&CLSID_H13BasePS, (IUnknown *)&g_base_psf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg) == S_OK,
          "CoRegisterClassObject(CLSID_H13BasePS)");

    /* 17d: create_registered_stub -> CreateStub raises SEH -> obj AND base factory must be released */
    {
        g_base_psf.throw_create_stub = 1;
        LONG base_refs0 = g_base_psf.refs;
        TrackedSrv srv = { &g_ts_vtbl, 1 };
        IRpcStubBuffer *stub = NULL;
        slot.expect_code = 0xE0001703u;
        slot.caught = 0;
        if (setjmp(slot.jb) == 0) {
            slot.active = 1;
            (void)IPSFactoryBuffer_CreateStub(psfb, &IID_IH13Deleg, (IUnknown *)&srv, &stub);
            slot.active = 0;
        }
        CHECK(slot.caught == 1, "17d CreateStub SEH caught=%ld", (long)slot.caught);
        CHECK(srv.refs == 1, "17d server ref leaked on CreateStub unwind: refs=%ld (expected 1)", (long)srv.refs);
        CHECK(g_base_psf.refs == base_refs0,
              "17d base PSFactory ref leaked on CreateStub unwind: before=%ld after=%ld",
              (long)base_refs0, (long)g_base_psf.refs);
    }

    /* 17e: NdrCStdStubBuffer2_Release when base_stub->Release raises SEH -> factory->Release MUST still run */
    {
        g_base_psf.throw_create_stub = 0;
        TrackedSrv srv = { &g_ts_vtbl, 1 };
        IRpcStubBuffer *stub = NULL;
        hr = IPSFactoryBuffer_CreateStub(psfb, &IID_IH13Deleg, (IUnknown *)&srv, &stub);
        CHECK(hr == S_OK && stub != NULL, "17e CreateStub hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && stub) {
            IRpcStubBuffer_Disconnect(stub);
            CHECK(srv.refs == 1, "17e srv refs after Disconnect=%ld", (long)srv.refs);
            LONG fac_refs0 = g_h13_fac.RefCount;
            slot.expect_code = 0xE0001704u;
            slot.caught = 0;
            if (setjmp(slot.jb) == 0) {
                slot.active = 1;
                IRpcStubBuffer_Release(stub);
                slot.active = 0;
            }
            CHECK(slot.caught == 1, "17e Stub2_Release SEH caught=%ld", (long)slot.caught);
            CHECK(g_h13_fac.RefCount == fac_refs0 - 1,
                  "17e factory RefCount leaked on Stub2_Release unwind: before=%ld after=%ld (expected %ld)",
                  (long)fac_refs0, (long)g_h13_fac.RefCount, (long)(fac_refs0 - 1));
        }
    }

    CoRevokeClassObject(reg);
    seh_unbind();
    IPSFactoryBuffer_Release(psfb);
}

/* ================================================================== 3. H13S-9: orpc.cpp mgr_qi / ndr_proxy */

static const IID IID_IH13OrpcThrow = { 0x7d130021, 0x3333, 0x4444, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x01 } };
static const IID IID_IH13OrpcRace  = { 0x7d130022, 0x3333, 0x4444, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x02 } };
static const IID IID_IH13OrpcProt  = { 0x7d130023, 0x3333, 0x4444, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x03 } };
static const CLSID CLSID_H13OrpcPS = { 0x7d130029, 0x3333, 0x4444, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x09 } };

/* Server object exported from STA thread */
typedef struct OrpcSrv {
    IUnknownVtbl *lpVtbl;
    volatile LONG refs;
} OrpcSrv;
static HRESULT WINAPI os_qi(IUnknown *This, REFIID r, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IH13OrpcThrow) ||
        IsEqualIID(r, &IID_IH13OrpcRace) || IsEqualIID(r, &IID_IH13OrpcProt)) {
        *out = This;
        InterlockedIncrement(&((OrpcSrv *)This)->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI os_addref(IUnknown *This) { return (ULONG)InterlockedIncrement(&((OrpcSrv *)This)->refs); }
static ULONG WINAPI os_release(IUnknown *This) { return (ULONG)InterlockedDecrement(&((OrpcSrv *)This)->refs); }
static IUnknownVtbl g_os_vtbl = { os_qi, os_addref, os_release };
static OrpcSrv g_orpc_srv = { &g_os_vtbl, 1 };

/* Custom IRpcProxyBuffer used by H13S-9 subtests */
enum { MODE_THROW_CONNECT = 1, MODE_RACE_WINNER = 2, MODE_RACE_LOSER = 3, MODE_PROT_OUT = 4 };

typedef struct MockOrpcBuf {
    IRpcProxyBufferVtbl *lpVtbl;
    IUnknownVtbl *itf_vtbl;
    IUnknown *outer;
    IRpcChannelBuffer *ch;
    volatile LONG refs;
    volatile LONG disconnect_calls;
    volatile LONG release_zero_calls;
    int mode;
} MockOrpcBuf;

static void *g_prot_out_page = NULL;
static HANDLE g_race_loser_in = NULL;
static HANDLE g_race_winner_done = NULL;
static volatile LONG g_race_seq = 0;

static MockOrpcBuf *g_buf_throw = NULL;
static MockOrpcBuf *g_buf_race_loser = NULL;

static HRESULT WINAPI mob_itf_qi(IUnknown *This, REFIID r, void **out)
{
    MockOrpcBuf *b = (MockOrpcBuf *)((char *)This - offsetof(MockOrpcBuf, itf_vtbl));
    return IUnknown_QueryInterface(b->outer, r, out);
}
static ULONG WINAPI mob_itf_addref(IUnknown *This)
{
    MockOrpcBuf *b = (MockOrpcBuf *)((char *)This - offsetof(MockOrpcBuf, itf_vtbl));
    return IUnknown_AddRef(b->outer);
}
static ULONG WINAPI mob_itf_release(IUnknown *This)
{
    MockOrpcBuf *b = (MockOrpcBuf *)((char *)This - offsetof(MockOrpcBuf, itf_vtbl));
    return IUnknown_Release(b->outer);
}
static IUnknownVtbl g_mob_itf_vtbl = { mob_itf_qi, mob_itf_addref, mob_itf_release };

static HRESULT WINAPI mob_qi(IRpcProxyBuffer *This, REFIID r, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IRpcProxyBuffer)) {
        *out = This;
        InterlockedIncrement(&((MockOrpcBuf *)This)->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mob_addref(IRpcProxyBuffer *This)
{
    return (ULONG)InterlockedIncrement(&((MockOrpcBuf *)This)->refs);
}
static ULONG WINAPI mob_release(IRpcProxyBuffer *This)
{
    MockOrpcBuf *b = (MockOrpcBuf *)This;
    LONG r = InterlockedDecrement(&b->refs);
    if (r == 0) {
        InterlockedIncrement(&b->release_zero_calls);
        if (b->ch) { IRpcChannelBuffer_Release(b->ch); b->ch = NULL; }
    }
    return (ULONG)r;
}
static HRESULT WINAPI mob_connect(IRpcProxyBuffer *This, IRpcChannelBuffer *ch)
{
    MockOrpcBuf *b = (MockOrpcBuf *)This;
    if (ch) { IRpcChannelBuffer_AddRef(ch); b->ch = ch; }
    if (b->mode == MODE_THROW_CONNECT) {
        RaiseException(0xE0000901u, 0, 0, NULL);
    } else if (b->mode == MODE_RACE_LOSER) {
        SetEvent(g_race_loser_in);
        WaitForSingleObject(g_race_winner_done, 4000);
    } else if (b->mode == MODE_PROT_OUT && g_prot_out_page) {
        DWORD oldp = 0;
        VirtualProtect(g_prot_out_page, 4096, PAGE_READONLY, &oldp);
    }
    return S_OK;
}
static void WINAPI mob_disconnect(IRpcProxyBuffer *This)
{
    MockOrpcBuf *b = (MockOrpcBuf *)This;
    InterlockedIncrement(&b->disconnect_calls);
    if (b->ch) { IRpcChannelBuffer_Release(b->ch); b->ch = NULL; }
    if (b->mode == MODE_RACE_LOSER) {
        RaiseException(0xE0000902u, 0, 0, NULL);
    }
}
static IRpcProxyBufferVtbl g_mob_vtbl = { mob_qi, mob_addref, mob_release, mob_connect, mob_disconnect };

/* Static pool of MockOrpcBuf instances so we can safely inspect counters after Release() */
static MockOrpcBuf g_mob_pool[8];
static volatile LONG g_mob_next = 0;

static HRESULT WINAPI orpc_psf_qi(IPSFactoryBuffer *This, REFIID r, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPSFactoryBuffer)) {
        *out = This;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI orpc_psf_addref(IPSFactoryBuffer *This) { (void)This; return 2; }
static ULONG WINAPI orpc_psf_release(IPSFactoryBuffer *This) { (void)This; return 1; }
static HRESULT WINAPI orpc_psf_create_proxy(IPSFactoryBuffer *This, IUnknown *outer, REFIID riid, IRpcProxyBuffer **pp, void **pv)
{
    (void)This;
    LONG idx = InterlockedIncrement(&g_mob_next) - 1;
    if (idx >= 8) return E_OUTOFMEMORY;
    MockOrpcBuf *b = &g_mob_pool[idx];
    memset(b, 0, sizeof *b);
    b->lpVtbl = &g_mob_vtbl;
    b->itf_vtbl = &g_mob_itf_vtbl;
    b->outer = outer;
    b->refs = 1;
    if (IsEqualIID(riid, &IID_IH13OrpcThrow)) {
        b->mode = MODE_THROW_CONNECT;
        g_buf_throw = b;
    } else if (IsEqualIID(riid, &IID_IH13OrpcRace)) {
        LONG seq = InterlockedIncrement(&g_race_seq);
        if (seq == 1) {
            b->mode = MODE_RACE_LOSER;
            g_buf_race_loser = b;
        } else {
            b->mode = MODE_RACE_WINNER;
        }
    } else if (IsEqualIID(riid, &IID_IH13OrpcProt)) {
        b->mode = MODE_PROT_OUT;
    }
    if (outer) IUnknown_AddRef(outer);
    *pp = (IRpcProxyBuffer *)b;
    *pv = &b->itf_vtbl;
    return S_OK;
}
static HRESULT WINAPI orpc_psf_create_stub(IPSFactoryBuffer *This, REFIID riid, IUnknown *srv, IRpcStubBuffer **pp)
{
    (void)This; (void)riid; (void)srv; *pp = NULL; return E_NOTIMPL;
}
static IPSFactoryBufferVtbl g_orpc_psf_vtbl = {
    orpc_psf_qi, orpc_psf_addref, orpc_psf_release, orpc_psf_create_proxy, orpc_psf_create_stub
};
static IPSFactoryBuffer g_orpc_psf = { &g_orpc_psf_vtbl };

typedef struct StaArgs {
    HANDLE ready;
    DWORD tid;
    IStream *stm;
    HRESULT hr;
} StaArgs;

static DWORD WINAPI orpc_sta_thread(void *arg)
{
    StaArgs *a = (StaArgs *)arg;
    a->tid = GetCurrentThreadId();
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    g_orpc_srv.refs = 1;
    a->hr = CreateStreamOnHGlobal(NULL, TRUE, &a->stm);
    if (a->hr == S_OK && a->stm) {
        a->hr = CoMarshalInterface(a->stm, &IID_IUnknown, (IUnknown *)&g_orpc_srv, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
        if (a->hr == S_OK) {
            LARGE_INTEGER z;
            z.QuadPart = 0;
            IStream_Seek(a->stm, z, STREAM_SEEK_SET, NULL);
        }
    }
    SetEvent(a->ready);
    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    CoUninitialize();
    return 0;
}

typedef struct RaceLoserArg {
    IUnknown *proxy_unk;
    LONG caught;
    HRESULT hr;
} RaceLoserArg;

static DWORD WINAPI race_loser_thread(void *arg)
{
    RaceLoserArg *a = (RaceLoserArg *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    SehSlot slot;
    seh_bind(&slot);
    void *itf = NULL;
    slot.expect_code = 0xE0000902u;
    slot.caught = 0;
    a->hr = S_OK;
    if (setjmp(slot.jb) == 0) {
        slot.active = 1;
        a->hr = IUnknown_QueryInterface(a->proxy_unk, &IID_IH13OrpcRace, &itf);
        slot.active = 0;
    }
    a->caught = slot.caught;
    if (itf) IUnknown_Release((IUnknown *)itf);
    seh_unbind();
    CoUninitialize();
    return 0;
}

typedef struct ProtToggleArg {
    void *page;
    volatile LONG stop;
} ProtToggleArg;

static DWORD WINAPI prot_toggle_thread(void *arg)
{
    ProtToggleArg *a = (ProtToggleArg *)arg;
    DWORD oldp = 0;
    while (!a->stop) {
        VirtualProtect(a->page, 4096, PAGE_READONLY, &oldp);
        VirtualProtect(a->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(a->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_h13s9_orpc_proxy_qi_and_ndr_unwind(void)
{
    DWORD reg = 0;
    CHECK(CoRegisterPSClsid(&IID_IH13OrpcThrow, &CLSID_H13OrpcPS) == S_OK, "CoRegisterPSClsid Throw");
    CHECK(CoRegisterPSClsid(&IID_IH13OrpcRace,  &CLSID_H13OrpcPS) == S_OK, "CoRegisterPSClsid Race");
    CHECK(CoRegisterPSClsid(&IID_IH13OrpcProt,  &CLSID_H13OrpcPS) == S_OK, "CoRegisterPSClsid Prot");
    CHECK(CoRegisterClassObject(&CLSID_H13OrpcPS, (IUnknown *)&g_orpc_psf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg) == S_OK,
          "CoRegisterClassObject(CLSID_H13OrpcPS)");

    StaArgs sa;
    memset(&sa, 0, sizeof sa);
    sa.ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE hsta = CreateThread(NULL, 0, orpc_sta_thread, &sa, 0, NULL);
    CHECK(WaitForSingleObject(sa.ready, 4000) == WAIT_OBJECT_0 && sa.hr == S_OK && sa.stm != NULL,
          "STA marshal ready hr=0x%08lx", (unsigned long)sa.hr);
    CloseHandle(sa.ready);
    if (!sa.stm) { PostThreadMessageA(sa.tid, WM_QUIT, 0, 0); WaitForSingleObject(hsta, 3000); CloseHandle(hsta); CoRevokeClassObject(reg); return; }

    IUnknown *proxy_unk = NULL;
    HRESULT hr = CoGetInterfaceAndReleaseStream(sa.stm, &IID_IUnknown, (void **)&proxy_unk);
    CHECK(hr == S_OK && proxy_unk != NULL, "CoGetInterfaceAndReleaseStream hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !proxy_unk) {
        PostThreadMessageA(sa.tid, WM_QUIT, 0, 0);
        WaitForSingleObject(hsta, 3000);
        CloseHandle(hsta);
        CoRevokeClassObject(reg);
        return;
    }

    SehSlot slot;
    seh_bind(&slot);

    /* 9a: ndr_proxy Connect raises SEH -> buf MUST be disconnected & released, ch released */
    {
        void *itf = NULL;
        slot.expect_code = 0xE0000901u;
        slot.caught = 0;
        if (setjmp(slot.jb) == 0) {
            slot.active = 1;
            (void)IUnknown_QueryInterface(proxy_unk, &IID_IH13OrpcThrow, &itf);
            slot.active = 0;
        }
        CHECK(slot.caught == 1, "9a ndr_proxy Connect SEH caught=%ld", (long)slot.caught);
        CHECK(g_buf_throw != NULL && g_buf_throw->disconnect_calls == 1 && g_buf_throw->release_zero_calls == 1,
              "9a buf cleanup on Connect unwind: disc=%ld rel0=%ld",
              g_buf_throw ? (long)g_buf_throw->disconnect_calls : -1L,
              g_buf_throw ? (long)g_buf_throw->release_zero_calls : -1L);
    }

    /* 9b: ndr_proxy duplicate-race path Disconnect raises SEH -> buf2 released & no ProxyMgr ref leak */
    {
        g_race_loser_in = CreateEventA(NULL, FALSE, FALSE, NULL);
        g_race_winner_done = CreateEventA(NULL, FALSE, FALSE, NULL);
        g_race_seq = 0;
        RaceLoserArg rla = { proxy_unk, 0, S_OK };
        HANDLE hloser = CreateThread(NULL, 0, race_loser_thread, &rla, 0, NULL);
        CHECK(WaitForSingleObject(g_race_loser_in, 4000) == WAIT_OBJECT_0, "9b loser entered Connect");
        /* Winner thread installs IID_IH13OrpcRace first */
        void *winner_itf = NULL;
        hr = IUnknown_QueryInterface(proxy_unk, &IID_IH13OrpcRace, &winner_itf);
        CHECK(hr == S_OK && winner_itf != NULL, "9b winner QI hr=0x%08lx", (unsigned long)hr);
        SetEvent(g_race_winner_done);
        CHECK(WaitForSingleObject(hloser, 4000) == WAIT_OBJECT_0, "9b loser exited");
        CloseHandle(hloser);
        CloseHandle(g_race_loser_in);
        CloseHandle(g_race_winner_done);
        CHECK(rla.caught == 1, "9b loser Disconnect SEH caught=%ld", (long)rla.caught);
        CHECK(g_buf_race_loser != NULL && g_buf_race_loser->release_zero_calls == 1,
              "9b loser buf released on Disconnect unwind: rel0=%ld",
              g_buf_race_loser ? (long)g_buf_race_loser->release_zero_calls : -1L);
        if (winner_itf) IUnknown_Release((IUnknown *)winner_itf);
    }

    /* 9c: ndr_proxy *out write MUST happen outside m->lock (deterministically PAGE_READONLY in Connect) */
    {
        void **out_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(out_page != NULL, "9c VirtualAlloc out_page");
        if (out_page) {
            g_prot_out_page = out_page;
            slot.expect_code = STATUS_ACCESS_VIOLATION;
            slot.caught = 0;
            volatile HRESULT qhr = S_OK;
            if (setjmp(slot.jb) == 0) {
                slot.active = 1;
                qhr = IUnknown_QueryInterface(proxy_unk, &IID_IH13OrpcProt, out_page);
                slot.active = 0;
            }
            g_prot_out_page = NULL;
            DWORD oldp = 0;
            VirtualProtect(out_page, 4096, PAGE_READWRITE, &oldp);
            CHECK(qhr == E_POINTER && slot.caught == 0 && *out_page == NULL,
                  "9c ndr_proxy *out PAGE_READONLY returns E_POINTER cleanly off-lock (hr=0x%08lx caught=%ld out=%p)",
                  (unsigned long)qhr, (long)slot.caught, *out_page);

            /* Subsequent QI hits cached m->itfs and proves m->lock is NOT wedged! */
            *out_page = NULL;
            hr = IUnknown_QueryInterface(proxy_unk, &IID_IH13OrpcProt, out_page);
            CHECK(hr == S_OK && *out_page != NULL, "9c post-AV cached QI hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && *out_page) IUnknown_Release((IUnknown *)*out_page);

            /* 9d: Concurrent PAGE_READONLY race against mgr_qi cached m->itfs *out store (must not fatal-abort) */
            ProtToggleArg pta = { out_page, 0 };
            HANDLE htog = CreateThread(NULL, 0, prot_toggle_thread, &pta, 0, NULL);
            DWORD t0 = GetTickCount();
            int ok_cnt = 0;
            while (GetTickCount() - t0 < 80) {
                void *got = NULL;
                HRESULT rhr = E_FAIL;
                slot.expect_code = STATUS_ACCESS_VIOLATION;
                slot.caught = 0;
                if (setjmp(slot.jb) == 0) {
                    slot.active = 1;
                    rhr = IUnknown_QueryInterface(proxy_unk, &IID_IH13OrpcProt, out_page);
                    if (rhr == S_OK) got = *out_page;
                    slot.active = 0;
                }
                if (!slot.caught && rhr == S_OK && got) {
                    IUnknown_Release((IUnknown *)got);
                    ok_cnt++;
                }
            }
            InterlockedExchange(&pta.stop, 1);
            WaitForSingleObject(htog, 3000);
            CloseHandle(htog);
            CHECK(ok_cnt >= 0, "9d cached QI RO race survived");
            VirtualFree(out_page, 0, MEM_RELEASE);
        }
    }

    seh_unbind();

    /* Final refcount balance proof: releasing proxy_unk must drop ProxyMgr->refs to 0 and release STA server */
    ULONG rem = IUnknown_Release(proxy_unk);
    /* Wait briefly for M_RELEASE_SYNC / STA drop to finish */
    for (int i = 0; i < 40 && g_orpc_srv.refs > 1; i++) Sleep(10);
    CHECK(rem == 0 && g_orpc_srv.refs == 1,
          "H13S-9 ProxyMgr/server refcount leak: proxy_rem=%lu server_refs=%ld (expected 0, 1)", (unsigned long)rem, (long)g_orpc_srv.refs);

    PostThreadMessageA(sa.tid, WM_QUIT, 0, 0);
    WaitForSingleObject(hsta, 3000);
    CloseHandle(hsta);
    CoRevokeClassObject(reg);
}

/* ================================================================== 4. H13S-24: AppCall in tt_seh_guard RPC callbacks */

static const GUID kIfH13Rpc = { 0x7d130040, 0xaaaa, 0xbbbb, { 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03, 0x04 } };
static const RPC_SYNTAX_IDENTIFIER kNdr20 = {
    { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } },
    { 2, 0 }
};

void *__RPC_USER MIDL_user_allocate(size_t n) { return malloc(n); }
void __RPC_USER MIDL_user_free(void *p) { free(p); }

#ifdef _WIN64
#define P_SZ 8
#else
#define P_SZ 4
#endif
#define U16(x) (unsigned char)((x) & 0xFF), (unsigned char)(((x) >> 8) & 0xFF)

static volatile LONG g_sec_mode = 0; /* 0=allow, 1=deny, 2=raise SEH */
static volatile LONG g_sec_calls = 0;
static volatile LONG g_rundown_calls = 0;
static HANDLE g_rundown_ev = NULL;
static HANDLE g_async_srv_in = NULL;
static HANDLE g_async_srv_go = NULL;
static HANDLE g_async_cb_in = NULL;
static HANDLE g_async_cb_go = NULL;
static volatile LONG g_async_cb_calls = 0;
static volatile LONG g_async_cb_throw = 0;

static void WINAPI h13_ctx_rundown(void *ctx)
{
    (void)ctx;
    /* Exercise nested Win32 call inside rundown callback + raise SEH caught by tt_seh_guard + AppCall */
    LARGE_INTEGER qpc;
    QueryPerformanceCounter(&qpc);
    InterlockedIncrement(&g_rundown_calls);
    if (g_rundown_ev) SetEvent(g_rundown_ev);
    RaiseException(0xE0002402u, 0, 0, NULL);
}

static RPC_STATUS CALLBACK h13_sec_cb(RPC_IF_HANDLE ifh, void *ctx)
{
    (void)ifh; (void)ctx;
    LARGE_INTEGER qpc;
    QueryPerformanceCounter(&qpc);
    InterlockedIncrement(&g_sec_calls);
    LONG m = g_sec_mode;
    if (m == 1) return RPC_S_ACCESS_DENIED;
    if (m == 2) RaiseException(0xE0002401u, 0, 0, NULL);
    return RPC_S_OK;
}

static LONG __stdcall h13_srv_op(handle_t h, LONG mode, LONG val, LONG *out_v)
{
    (void)h;
    if (mode == 1) {
        /* Create an unclosed server context handle with h13_ctx_rundown so assoc_end runs it */
        HMODULE rpc = GetModuleHandleA("rpcrt4.dll");
        typedef NDR_SCONTEXT (WINAPI *fn_Unm)(void *, ULONG);
        typedef void (WINAPI *fn_Mar)(NDR_SCONTEXT, void *, NDR_RUNDOWN);
        fn_Unm pUnm = rpc ? (fn_Unm)GetProcAddress(rpc, "NDRSContextUnmarshall") : NULL;
        fn_Mar pMar = rpc ? (fn_Mar)GetProcAddress(rpc, "NDRSContextMarshall") : NULL;
        if (pUnm && pMar) {
            BYTE wire[20];
            memset(wire, 0, sizeof wire);
            NDR_SCONTEXT sc = pUnm(NULL, 0x10);
            if (sc) {
                sc->userContext = (void *)(uintptr_t)0x2424u;
                pMar(sc, wire, h13_ctx_rundown);
            }
        }
        *out_v = val + 1;
        return 24;
    }
    if (mode == 2) {
        SetEvent(g_async_srv_in);
        WaitForSingleObject(g_async_srv_go, 4000);
        *out_v = val + 2;
        return 25;
    }
    *out_v = val + 10;
    return 100;
}

static const unsigned char kH13TypeFmt[] = { 0x00, 0x00 };
static const unsigned char kH13SrvProcFmt[] = {
    0x00, 0x00, U16(0), U16(4 * P_SZ),
    0x32, 0x00, U16(0),
    0x00, 0x00, 0x00, 0x00, 0x04, 0x04,
    U16(0x0048), U16(1 * P_SZ), 0x08, 0x00,
    U16(0x0048), U16(2 * P_SZ), 0x08, 0x00,
    U16(0x0150), U16(3 * P_SZ), 0x08, 0x00,
    U16(0x0070), U16(4 * P_SZ), 0x08, 0x00,
};
static const unsigned char kH13CliSyncProcFmt[] = {
    0x00, 0x00, U16(0), U16(4 * P_SZ),
    0x32, 0x00, U16(0),
    0x00, 0x00, 0x00, 0x00, 0x04, 0x04,
    U16(0x0048), U16(1 * P_SZ), 0x08, 0x00,
    U16(0x0048), U16(2 * P_SZ), 0x08, 0x00,
    U16(0x0150), U16(3 * P_SZ), 0x08, 0x00,
    U16(0x0070), U16(4 * P_SZ), 0x08, 0x00,
};
static const unsigned char kH13CliAsyncProcFmt[] = {
    0x00, 0x00, U16(0), U16(5 * P_SZ),
    0x32, 0x00, U16(1 * P_SZ),
    0x00, 0x00, 0x00, 0x00, 0x84, 0x04,
    U16(0x0048), U16(2 * P_SZ), 0x08, 0x00,
    U16(0x0048), U16(3 * P_SZ), 0x08, 0x00,
    U16(0x0150), U16(4 * P_SZ), 0x08, 0x00,
    U16(0x0070), U16(5 * P_SZ), 0x08, 0x00,
};
static const unsigned short kH13Offsets[] = { 0 };
static const SERVER_ROUTINE kH13Routines[] = { (SERVER_ROUTINE)h13_srv_op };
static RPC_DISPATCH_FUNCTION kH13DispFns[] = { NdrServerCall2 };
static RPC_DISPATCH_TABLE kH13Disp = { 1, kH13DispFns, 0 };
static RPC_SERVER_INTERFACE kH13SrvIf;
static RPC_CLIENT_INTERFACE kH13CliIf;
static MIDL_STUB_DESC kH13SrvDesc, kH13CliDesc;
static MIDL_SERVER_INFO kH13SrvInfo;

static LONG call_sync_op(handle_t h, LONG mode, LONG val, LONG *out_v)
{
#ifdef _WIN64
    return (LONG)NdrClientCall2(&kH13CliDesc, kH13CliSyncProcFmt, h, mode, val, out_v).Simple;
#else
    void *frame[4] = { h, (void *)(intptr_t)mode, (void *)(intptr_t)val, out_v };
    return (LONG)NdrClientCall2(&kH13CliDesc, kH13CliSyncProcFmt, frame).Simple;
#endif
}

static void call_async_op(PRPC_ASYNC_STATE as, handle_t h, LONG mode, LONG val, LONG *out_v)
{
#ifdef _WIN64
    NdrAsyncClientCall(&kH13CliDesc, kH13CliAsyncProcFmt, as, h, mode, val, out_v);
#else
    void *frame[5] = { as, h, (void *)(intptr_t)mode, (void *)(intptr_t)val, out_v };
    NdrAsyncClientCall(&kH13CliDesc, kH13CliAsyncProcFmt, frame);
#endif
}

static void WINAPI h13_async_cb(PRPC_ASYNC_STATE as, void *ctx, RPC_ASYNC_EVENT ev)
{
    (void)as; (void)ctx; (void)ev;
    LARGE_INTEGER qpc;
    QueryPerformanceCounter(&qpc);
    InterlockedIncrement(&g_async_cb_calls);
    if (g_async_cb_in) SetEvent(g_async_cb_in);
    if (g_async_cb_go) WaitForSingleObject(g_async_cb_go, 4000);
    if (g_async_cb_throw) RaiseException(0xE0002403u, 0, 0, NULL);
}

static DWORD WINAPI suspend_helper(void *arg)
{
    HANDLE th = (HANDLE)arg;
    if (WaitForSingleObject(g_async_cb_in, 4000) == WAIT_OBJECT_0) {
        DWORD sr = SuspendThread(th);
        CHECK(sr != (DWORD)-1, "H13S-24 SuspendThread inside async callback sr=%lu", (unsigned long)sr);
        ResumeThread(th);
        SetEvent(g_async_cb_go);
    }
    return 0;
}

static void test_h13s24_rpc_seh_guard_appcall(void)
{
    kH13SrvIf.Length = sizeof kH13SrvIf;
    kH13SrvIf.InterfaceId.SyntaxGUID = kIfH13Rpc;
    kH13SrvIf.InterfaceId.SyntaxVersion.MajorVersion = 1;
    kH13SrvIf.TransferSyntax = kNdr20;
    kH13SrvIf.DispatchTable = &kH13Disp;
    kH13SrvIf.InterpreterInfo = &kH13SrvInfo;
    kH13CliIf.Length = sizeof kH13CliIf;
    kH13CliIf.InterfaceId = kH13SrvIf.InterfaceId;
    kH13CliIf.TransferSyntax = kNdr20;
    kH13SrvDesc.RpcInterfaceInformation = &kH13SrvIf;
    kH13SrvDesc.pfnAllocate = MIDL_user_allocate;
    kH13SrvDesc.pfnFree = MIDL_user_free;
    kH13SrvDesc.pFormatTypes = kH13TypeFmt;
    kH13SrvDesc.Version = 0x50002;
    kH13SrvDesc.MIDLVersion = 0x8000253;
    kH13CliDesc = kH13SrvDesc;
    kH13CliDesc.RpcInterfaceInformation = &kH13CliIf;
    kH13SrvInfo.pStubDesc = &kH13SrvDesc;
    kH13SrvInfo.DispatchTable = kH13Routines;
    kH13SrvInfo.ProcString = kH13SrvProcFmt;
    kH13SrvInfo.FmtStringOffset = kH13Offsets;

    char ep[64];
    snprintf(ep, sizeof ep, "h13w7d_ep_%lu", (unsigned long)GetCurrentProcessId());
    CHECK(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)ep, NULL) == RPC_S_OK, "RpcServerUseProtseqEpA");
    CHECK(RpcServerRegisterIfEx(&kH13SrvIf, NULL, NULL, 0, 10, h13_sec_cb) == RPC_S_OK, "RpcServerRegisterIfEx");
    CHECK(RpcServerListen(1, 10, TRUE) == RPC_S_OK, "RpcServerListen");

    RPC_CSTR sb = NULL;
    CHECK(RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)ep, NULL, &sb) == RPC_S_OK, "Compose");
    RPC_BINDING_HANDLE bh = NULL;
    CHECK(RpcBindingFromStringBindingA(sb, &bh) == RPC_S_OK, "FromStringBinding");

    /* 24a: Security callback allow, deny, and SEH raise (rpc_rt.cpp:682) */
    if (bh) {
        LONG out_v = 0;
        g_sec_mode = 0;
        LONG r = call_sync_op(bh, 0, 5, &out_v);
        CHECK(r == 100 && out_v == 15 && g_sec_calls >= 1, "24a sec_cb allow r=%ld out=%ld", (long)r, (long)out_v);

        SehSlot slot;
        seh_bind(&slot);

        g_sec_mode = 1;
        slot.expect_code = 0;
        slot.caught = 0;
        if (setjmp(slot.jb) == 0) {
            slot.active = 1;
            (void)call_sync_op(bh, 0, 5, &out_v);
            slot.active = 0;
        }
        CHECK(slot.caught == 1 && slot.caught_code == RPC_S_ACCESS_DENIED,
              "24a sec_cb deny caught=%ld code=%lu", (long)slot.caught, (unsigned long)slot.caught_code);

        g_sec_mode = 2;
        slot.expect_code = 0;
        slot.caught = 0;
        if (setjmp(slot.jb) == 0) {
            slot.active = 1;
            (void)call_sync_op(bh, 0, 5, &out_v);
            slot.active = 0;
        }
        CHECK(slot.caught == 1 && slot.caught_code == 0xE0002401u,
              "24a sec_cb SEH caught=%ld code=0x%08lx", (long)slot.caught, (unsigned long)slot.caught_code);
        seh_unbind();
    }

    /* 24b: Context rundown callback with nested call + SEH raise (rpc_rt.cpp:729) */
    g_sec_mode = 0;
    g_rundown_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (sb) {
        RPC_BINDING_HANDLE bh_ctx = NULL;
        CHECK(RpcBindingFromStringBindingA(sb, &bh_ctx) == RPC_S_OK && bh_ctx != NULL, "24b binding");
        if (bh_ctx) {
            LONG out_v = 0;
            LONG r = call_sync_op(bh_ctx, 1, 7, &out_v);
            CHECK(r == 24 && out_v == 8, "24b create sctx r=%ld out=%ld", (long)r, (long)out_v);
            RpcBindingFree(&bh_ctx);
            CHECK(WaitForSingleObject(g_rundown_ev, 4000) == WAIT_OBJECT_0 && g_rundown_calls == 1,
                  "24b rundown executed cleanly calls=%ld", (long)g_rundown_calls);
        }
    }
    CloseHandle(g_rundown_ev);
    g_rundown_ev = NULL;

    /* 24c: Async RpcNotificationTypeCallback via RpcAsyncCancelCall (rpcrt4_ext.cpp:127) */
    if (bh) {
        g_async_srv_in = CreateEventA(NULL, FALSE, FALSE, NULL);
        g_async_srv_go = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_async_cb_in = CreateEventA(NULL, FALSE, FALSE, NULL);
        g_async_cb_go = CreateEventA(NULL, FALSE, FALSE, NULL);
        g_async_cb_calls = 0;
        g_async_cb_throw = 1;

        RPC_ASYNC_STATE as;
        CHECK(RpcAsyncInitializeHandle(&as, sizeof as) == RPC_S_OK, "24c RpcAsyncInitializeHandle");
        as.NotificationType = RpcNotificationTypeCallback;
        as.u.NotificationRoutine = (PFN_RPCNOTIFICATION_ROUTINE)h13_async_cb;

        HANDLE me = NULL;
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &me,
                        THREAD_SUSPEND_RESUME, FALSE, 0);
        HANDLE hsusp = CreateThread(NULL, 0, suspend_helper, me, 0, NULL);

        LONG out_v = 0;
        call_async_op(&as, bh, 2, 9, &out_v);
        CHECK(WaitForSingleObject(g_async_srv_in, 4000) == WAIT_OBJECT_0, "24c server entered");
        /* Abort cancel invokes async_notify_snap synchronously on calling thread inside tt_seh_guard + AppCall */
        CHECK(RpcAsyncCancelCall(&as, TRUE) == RPC_S_OK, "24c RpcAsyncCancelCall(abort=TRUE)");
        CHECK(WaitForSingleObject(hsusp, 4000) == WAIT_OBJECT_0, "24c suspend_helper finished");
        CloseHandle(hsusp);
        CloseHandle(me);
        SetEvent(g_async_srv_go);
        LONG ret = 0;
        RPC_STATUS cst = RpcAsyncCompleteCall(&as, &ret);
        CHECK(cst == RPC_S_CALL_CANCELLED && g_async_cb_calls == 1,
              "24c async cancel callback ran + SEH caught cst=%ld calls=%ld", (long)cst, (long)g_async_cb_calls);

        CloseHandle(g_async_srv_in);
        CloseHandle(g_async_srv_go);
        CloseHandle(g_async_cb_in);
        CloseHandle(g_async_cb_go);
        RpcBindingFree(&bh);
    }

    if (sb) RpcStringFreeA(&sb);
    RpcMgmtStopServerListening(NULL);
    RpcMgmtWaitServerListen();
    RpcServerUnregisterIf(&kH13SrvIf, NULL, TRUE);
}

int main(void)
{
    g_seh_tls = TlsAlloc();
    PVOID veh = AddVectoredExceptionHandler(1, h13_seh_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_h13s20_rpc_error_start_enum();
    test_h13s17_rpcproxy_unwind();
    test_h13s9_orpc_proxy_qi_and_ndr_unwind();
    test_h13s24_rpc_seh_guard_appcall();

    CoUninitialize();
    RemoveVectoredExceptionHandler(veh);
    TlsFree(g_seh_tls);

    if (g_fails) {
        printf("TEST_H13_W7D_RPC_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H13_W7D_RPC_1440 OK\n");
    return 0;
}
