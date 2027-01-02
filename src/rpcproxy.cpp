/*
 * rpcrt4's runtime for MIDL proxy/stub DLLs (dlldata.c, rpcproxy.h): NdrDllGetClassObject hands out the
 * DLL's CStdPSFactoryBuffer as an IPSFactoryBuffer whose CreateStub/CreateProxy build stubs and proxies
 * from the ProxyFileInfo tables; NdrDllRegisterProxy/NdrDllUnregisterProxy write Interface\{iid}
 * (ProxyStubClsid32, NumMethods) and CLSID\{clsid}\InProcServer32; the CStdStubBuffer_* methods the
 * generated stub vtables point at, delegating stubs (base interfaces through the base's stub) and
 * IUnknown_*_Proxy; NdrOleAllocate/NdrOleFree.
 *
 * Stubless proxy methods (the -1 entries) are thunks into the NDR engine (src/ndr_call.cpp); interpreted
 * stubs (no dispatch table, or NdrStubCall2 in it) run through it too.
 */
#include "ndr.h"
#define TT_CACHED_FN(dll, name) ({ \
    static void *slot_ = nullptr; \
    tt_cached_builtin(&slot_, "" dll, "" name); \
})
#include "util/code_ptr.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include <climits>
#include <new>
#include <pthread.h>
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/reg_list.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"

static inline void rpc_release_unk(void *p)
{
    void *fn = nullptr;
    if (p && tt_peek_com_slot(p, 2, &fn, false)) {
        tt::AppCall app;
        ((ULONG (WINAPI *)(void *))fn)(p);
    }
}
static HRESULT rpc_qi_with_fn(tt::IUnknown *unk, void *fn, const GUID &iid, void **out)
{
    *out = nullptr;
    struct QiStage { GUID iid; void *res; };
    tt::GuestScratch<QiStage> st;
    if (!st) return E_OUTOFMEMORY;
    st->iid = iid;
    st->res = nullptr;
    __asm__ volatile("" : "+m"(*st.get()));
    tt::UnwindUndo st_undo(st.heap ? (void *)st.get() : nullptr,
                           [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); });
    HRESULT hr;
    {
        tt::AppCall app;
        hr = reinterpret_cast<HRESULT (WINAPI *)(tt::IUnknown *, const GUID &, void **)>(fn)(unk, st->iid, &st->res);
    }
    if (hr >= 0 && st->res) *out = st->res;
    return hr;
}
#include <unordered_map>
#include <vector>
extern "C" void tt_com_safe_release(void *);
extern "C" void tt_com_safe_disconnect(void *);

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
typedef void (WINAPI *stub_fn)(IRpcStubBuffer_ *, IRpcChannelBuffer_ *, void *msg, DWORD *phase);
void *tt_ndr_thunk(unsigned i);   /* src/ndr_call.cpp */
struct IRpcStubBufferVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IRpcStubBuffer_ *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(IRpcStubBuffer_ *);
    ULONG (WINAPI *Release)(IRpcStubBuffer_ *);
    HRESULT (WINAPI *Connect)(IRpcStubBuffer_ *, tt::IUnknown *);
    void (WINAPI *Disconnect)(IRpcStubBuffer_ *);
    HRESULT (WINAPI *Invoke)(IRpcStubBuffer_ *, RPCOLEMESSAGE_ *, IRpcChannelBuffer_ *);
    IRpcStubBuffer_ *(WINAPI *IsIIDSupported)(IRpcStubBuffer_ *, const GUID *);
    ULONG (WINAPI *CountRefs)(IRpcStubBuffer_ *);
    HRESULT (WINAPI *DebugServerQueryInterface)(IRpcStubBuffer_ *, void **);
    void (WINAPI *DebugServerRelease)(IRpcStubBuffer_ *, void *);
};
struct IRpcStubBuffer_ {
    const IRpcStubBufferVtbl_ *lpVtbl;
    void AddRef();
    void Release();
};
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
bool safe_stub_header(const CStdStubBuffer_ *s, CInterfaceStubHeader_ *out)
{
    const void *vtbl = nullptr;
    if (!s || !tt_peek_copy(&vtbl, &s->lpVtbl, sizeof(vtbl))) return false;
    if (!vtbl || (uintptr_t)vtbl < offsetof(CInterfaceStubVtbl_, Vtbl)) return false;
    const CInterfaceStubHeader_ *h = &((const CInterfaceStubVtbl_ *)((const char *)vtbl - offsetof(CInterfaceStubVtbl_, Vtbl)))->header;
    return tt_peek_copy(out, h, sizeof(*out));
}

bool find_interface(const ProxyFileInfo_ **list, const GUID &iid, const ProxyFileInfo_ **info, int *index)
{
    for (; *list; list++) {
        const ProxyFileInfo_ *f = *list;
        iid_lookup_fn lookup = f->pIIDLookupRtn;
        if (lookup) {
            if (tt_code_callable((const void *)lookup)) {
                int hit;
                { tt::AppCall app; hit = lookup(&iid, index); }
                if (hit) { *info = f; return true; }
            }
            continue;
        }
        for (int i = 0; i < f->TableSize; i++)
            if (*f->pStubVtblList[i]->header.piid == iid) { *info = f; *index = i; return true; }
    }
    return false;
}
void guid_text(const GUID &g, WCHAR *out)
{
    tt_guid_format_w(g, out, 40, true, true);
}
}   /* namespace */

/* ================================================================== stubs */

/* a stub for an interface whose base is not IUnknown (Windows CStdStubBuffer2 binary layout):
 *   ((void **)pstub)[-2] = lpForwardingVtbl (passed as IUnknown* to base_stub->Connect)
 *   ((void **)pstub)[-1] = base_stub (base interface's IRpcStubBuffer*)
 *   pstub                = CStdStubBuffer */
struct DelegatingStub {
    const void *const *lpForwardingVtbl;
    IRpcStubBuffer_ *base_stub;
    CStdStubBuffer_ stub;
};
static_assert(offsetof(DelegatingStub, base_stub) + sizeof(void *) == offsetof(DelegatingStub, stub), "CStdStubBuffer2 base_stub");
static_assert(offsetof(DelegatingStub, lpForwardingVtbl) + 2 * sizeof(void *) == offsetof(DelegatingStub, stub), "CStdStubBuffer2 lpForwardingVtbl");
static_assert(offsetof(DelegatingStub, stub) + offsetof(CStdStubBuffer_, pvServerObject) == (TT_64 ? 32 : 16), "tt_stub_fwd_entry");
static DelegatingStub *delegating(IRpcStubBuffer_ *s) { return (DelegatingStub *)((char *)s - offsetof(DelegatingStub, stub)); }

/* forwarding object vtable for CStdStubBuffer2: base_stub calls methods on &d->lpForwardingVtbl,
 * which forward slots >= 3 to d->stub.pvServerObject with it as `this` */
extern "C" char tt_stub_fwd_thunks[];
#if TT_64
asm(".text\n.p2align 4\n.globl tt_stub_fwd_thunks\ntt_stub_fwd_thunks:\n"
    ".set i, 0\n.rept 1024\n.p2align 4\nmovl $i, %eax\njmp tt_stub_fwd_entry\n.set i, i+1\n.endr\n"
    ".p2align 4\ntt_stub_fwd_entry:\n"
    "movq 32(%rcx), %r10\ntestq %r10, %r10\njz 1f\nmovq %r10, %rcx\nmovq (%r10), %r10\njmp *(%r10,%rax,8)\n"
    "1: jmp tt_ndr_fwd_none\n");
#else
asm(".text\n.p2align 4\n.globl tt_stub_fwd_thunks\ntt_stub_fwd_thunks:\n"
    ".set i, 0\n.rept 1024\n.p2align 4\nmovl $i, %eax\njmp tt_stub_fwd_entry\n.set i, i+1\n.endr\n"
    ".p2align 4\ntt_stub_fwd_entry:\n"
    "movl 4(%esp), %ecx\nmovl 16(%ecx), %ecx\ntestl %ecx, %ecx\njz 1f\nmovl %ecx, 4(%esp)\nmovl (%ecx), %ecx\njmp *(%ecx,%eax,4)\n"
    "1: jmp tt_ndr_fwd_none\n");
#endif
static WINAPI HRESULT stub_fwd_qi(tt::IUnknown *This, const GUID &, void **out) { return tt::com_poke_ptr_ms(out, This) ? S_OK : E_POINTER; }
static WINAPI ULONG stub_fwd_addref(tt::IUnknown *) { return 1; }
static WINAPI ULONG stub_fwd_release(tt::IUnknown *) { return 0; }
static const void *const *g_stub_fwd_vtbl = nullptr;
static WINAPI __attribute__((noinline, cold)) const void *const *stub_fwd_vtbl_init_slow()
{
    static const struct StubFwdVtbl {
        const void *slots[1024];
        StubFwdVtbl()
        {
            slots[0] = (const void *)stub_fwd_qi;
            slots[1] = (const void *)stub_fwd_addref;
            slots[2] = (const void *)stub_fwd_release;
            for (unsigned i = 3; i < 1024; i++) slots[i] = tt_stub_fwd_thunks + 16 * i;
        }
    } vtbl;
    const void *const *p = vtbl.slots;
    __atomic_store_n(&g_stub_fwd_vtbl, p, __ATOMIC_RELEASE);
    return p;
}
static const void *const *get_stub_fwd_vtbl()
{
    const void *const *p = __atomic_load_n(&g_stub_fwd_vtbl, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? p : stub_fwd_vtbl_init_slow();
}

static void stub_self_release(void *p)
{
    auto *sb = static_cast<IRpcStubBuffer_ *>(p);
    if (!sb) return;
    void *fn = nullptr;
    if (tt_peek_com_slot(sb, 2, &fn, false)) { tt::AppCall app; ((ULONG (WINAPI *)(IRpcStubBuffer_ *))fn)(sb); }
    else __atomic_sub_fetch(&((CStdStubBuffer_ *)sb)->RefCount, 1, __ATOMIC_ACQ_REL);
}
inline void IRpcStubBuffer_::AddRef()
{
    __atomic_add_fetch(&((CStdStubBuffer_ *)this)->RefCount, 1, __ATOMIC_ACQ_REL);
}
inline void IRpcStubBuffer_::Release() { stub_self_release(this); }

static void rpc_release_factory(void *p)
{
    rpc_release_unk(p);
}

extern "C" {
WINAPI HRESULT tt_rpc_cstd_buf_QueryInterface(IRpcStubBuffer_ *This, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!This || !iid || !tt_mem_readable(This, sizeof(CStdStubBuffer_))) return E_INVALIDARG;
    GUID req_iid{};
    if (!tt_probe_read_guid(iid, &req_iid)) return E_INVALIDARG;
    if (req_iid == IID_IUnknown || req_iid == IID_IRpcStubBuffer_) {
        void *fn = nullptr;
        if (!tt_peek_com_slot(This, 1, &fn, false)) return E_FAIL;
        { tt::AppCall app; ((ULONG (WINAPI *)(IRpcStubBuffer_ *))fn)(This); }
        if (!tt::com_poke_ptr_ms(out, (void *)This)) {
            rpc_release_unk(This);
            return E_POINTER;
        }
        return S_OK;
    }
    return E_NOINTERFACE;
}
WINAPI ULONG tt_rpc_cstd_buf_AddRef(IRpcStubBuffer_ *This)
{
    if (!This) return 0;
    return (ULONG)__atomic_add_fetch(&((CStdStubBuffer_ *)This)->RefCount, 1, __ATOMIC_ACQ_REL);
}
WINAPI HRESULT tt_rpc_cstd_buf_Connect(IRpcStubBuffer_ *This, tt::IUnknown *server)
{
    if (!This) return E_INVALIDARG;
    if (!server) return E_INVALIDARG;
    CStdStubBuffer_ *s = (CStdStubBuffer_ *)This;
    CInterfaceStubHeader_ h{};
    GUID want_iid{};
    if (!safe_stub_header(s, &h) || !h.piid || !tt_peek_copy(&want_iid, h.piid, sizeof(want_iid)))
        return E_INVALIDARG;
    void *qi_fn = nullptr;
    if (!tt_peek_com_slot(server, 0, &qi_fn, false)) return E_FAIL;
    tt::SelfPin<IRpcStubBuffer_> pin(This);
    tt::IUnknown *obj = nullptr;
    HRESULT hr = rpc_qi_with_fn(server, qi_fn, want_iid, (void **)&obj);
    if (hr < 0) return hr;
    tt::IUnknown *old = __atomic_exchange_n(&s->pvServerObject, obj, __ATOMIC_ACQ_REL);
    rpc_release_unk(old);
    return hr;
}
WINAPI void tt_rpc_cstd_buf_Disconnect(IRpcStubBuffer_ *This)
{
    if (!This) return;
    CStdStubBuffer_ *s = (CStdStubBuffer_ *)This;
    tt::IUnknown *old = __atomic_exchange_n(&s->pvServerObject, (tt::IUnknown *)nullptr, __ATOMIC_ACQ_REL);
    if (old) {
        tt::AppCall app;
        tt_com_safe_release(old);
    }
}
WINAPI void tt_rpc_ndr_fwd_fn(IRpcStubBuffer_ *This, IRpcChannelBuffer_ *channel, void *msg, DWORD *phase);
WINAPI HRESULT tt_rpc_cstd_buf_Invoke(IRpcStubBuffer_ *This, RPCOLEMESSAGE_ *msg, IRpcChannelBuffer_ *channel)
{
    ULONG proc = 0;
    if (!This || !msg || !tt_mem_readable(msg, sizeof(*msg)) || !tt_peek_copy(&proc, &msg->ProcNum, sizeof(proc)))
        return E_INVALIDARG;
    CInterfaceStubHeader_ h{};
    if (!safe_stub_header((CStdStubBuffer_ *)This, &h)) return E_INVALIDARG;
    if (proc >= h.DispatchTableCount) return HR_PROCNUM_OUT_OF_RANGE;
    static void *interp, *interp3, *fwd;
    stub_fn fn = nullptr;
    if (h.pDispatchTable) {
        if (!tt_peek_copy(&fn, h.pDispatchTable + proc, sizeof(fn))) return (HRESULT)0xC0000005u;
    }
    void *target = fn ? ndr::through_thunk((void *)fn) : nullptr;
    /* a base method of a delegating stub: forward directly without raising across C++ frames */
    if (fn && target == tt_cached_builtin(&fwd, "rpcrt4", "NdrStubForwardingFunction")) {
        DelegatingStub *del = delegating(This);
        IRpcStubBuffer_ *base = nullptr;
        if (!tt_mem_readable(del, sizeof(*del)) || !tt_peek_copy(&base, &del->base_stub, sizeof(base)))
            return HR_PROCNUM_OUT_OF_RANGE;
        void *inv_fn = nullptr;
        if (!base || !tt_peek_com_slot(base, 5, &inv_fn, false)) return HR_PROCNUM_OUT_OF_RANGE;
        using invoke_t = HRESULT (WINAPI *)(IRpcStubBuffer_ *, RPCOLEMESSAGE_ *, IRpcChannelBuffer_ *);
        struct FwdArg { invoke_t fn; IRpcStubBuffer_ *base; RPCOLEMESSAGE_ *msg; IRpcChannelBuffer_ *channel; HRESULT hr; };
        FwdArg fa = { (invoke_t)inv_fn, base, msg, channel, S_OK };
        DWORD code = 0;
        bool ok;
        { tt::AppCall app; ok = tt_seh_guard([](void *arg) { FwdArg *a = (FwdArg *)arg; a->hr = a->fn(a->base, a->msg, a->channel); }, &fa, nullptr, nullptr, &code); }
        if (!ok)
            return (LONG)code < 0 ? (HRESULT)code : (HRESULT)(0x80070000u | (code & 0xFFFF));
        return fa.hr;
    }
    if (!fn || target == tt_cached_builtin(&interp, "rpcrt4", "NdrStubCall2") ||
        (TT_64 && target == tt_cached_builtin(&interp3, "rpcrt4", "NdrStubCall3"))) {
        /* interpreted (/Oicf): the engine returns its status instead of raising it */
        DWORD st = ndr::stub_call(This, channel, msg);
        if (!st) return S_OK;
        return (LONG)st < 0 ? (HRESULT)st : (HRESULT)(0x80070000u | (st & 0xFFFF));
    }
    if (!tt_code_callable((const void *)fn)) return (HRESULT)0xC0000005u;
    struct StubArg { stub_fn fn; IRpcStubBuffer_ *This; IRpcChannelBuffer_ *channel; RPCOLEMESSAGE_ *msg; DWORD phase; };
    StubArg sa = { fn, This, channel, msg, 0 };
    DWORD code = 0;
    bool ok;
    { tt::AppCall app; ok = tt_seh_guard([](void *arg) { StubArg *a = (StubArg *)arg; a->fn(a->This, a->channel, a->msg, &a->phase); }, &sa, nullptr, nullptr, &code); }
    if (!ok)
        return (LONG)code < 0 ? (HRESULT)code : (HRESULT)(0x80070000u | (code & 0xFFFF));
    return S_OK;
}
WINAPI IRpcStubBuffer_ *tt_rpc_cstd_buf_IsIIDSupported(IRpcStubBuffer_ *This, const GUID *iid)
{
    if (!This || !iid) return nullptr;
    GUID req_iid{};
    if (!tt_peek_copy(&req_iid, iid, sizeof(req_iid))) return nullptr;
    CInterfaceStubHeader_ h{};
    if (!safe_stub_header((CStdStubBuffer_ *)This, &h) || !h.piid) return nullptr;
    GUID stub_iid{};
    if (!tt_peek_copy(&stub_iid, h.piid, sizeof(stub_iid))) return nullptr;
    if (stub_iid != req_iid) return nullptr;
    void *ar_fn = nullptr;
    if (tt_peek_com_slot(This, 1, &ar_fn, false)) { tt::AppCall app; ((ULONG (WINAPI *)(IRpcStubBuffer_ *))ar_fn)(This); }
    return This;
}
WINAPI ULONG tt_rpc_cstd_buf_CountRefs(IRpcStubBuffer_ *This)
{
    if (!This || !tt_mem_readable(This, sizeof(CStdStubBuffer_))) return 0;
    return (ULONG)__atomic_load_n(&((CStdStubBuffer_ *)This)->RefCount, __ATOMIC_ACQUIRE);
}
WINAPI HRESULT tt_rpc_cstd_buf_DebugServerQueryInterface(IRpcStubBuffer_ *This, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    CStdStubBuffer_ *s = (CStdStubBuffer_ *)This;
    if (!s || !tt_mem_readable(s, sizeof(*s))) return E_INVALIDARG;
    void *srv = nullptr;
    if (!tt_peek_copy(&srv, &s->pvServerObject, sizeof(srv))) return E_INVALIDARG;
    if (!srv) return (HRESULT)0x800401FD /* CO_E_OBJNOTCONNECTED */;
    if (!tt::com_poke_ptr_ms(out, srv)) return E_POINTER;
    return S_OK;
}
WINAPI void tt_rpc_cstd_buf_DebugServerRelease(IRpcStubBuffer_ *This, void *pv)
{
    if (!This || !pv || !tt_mem_readable(This, sizeof(CStdStubBuffer_))) return;
    tt::IUnknown *cur = __atomic_load_n(&((CStdStubBuffer_ *)This)->pvServerObject, __ATOMIC_ACQUIRE);
    if (cur && cur != (tt::IUnknown *)pv) TT_TRACE("CStdStubBuffer_DebugServerRelease: pv=%p differs from server=%p\n", pv, cur);
}
WINAPI ULONG tt_rpc_ndr_cstd_buf_Release(IRpcStubBuffer_ *This, IPSFactoryBuffer_ *factory)
{
    if (!This) return 0;
    CStdStubBuffer_ *s = (CStdStubBuffer_ *)This;
    LONG r = __atomic_sub_fetch(&s->RefCount, 1, __ATOMIC_ACQ_REL);
    if (!r) {
        /* Windows NdrCStdStubBuffer_Release does not call Disconnect (caller Disconnects first) */
        free(s);
        rpc_release_factory(factory);
    }
    return (ULONG)r;
}
WINAPI ULONG tt_rpc_ndr_cstd_buf2_Release(IRpcStubBuffer_ *This, IPSFactoryBuffer_ *factory)
{
    if (!This) return 0;
    DelegatingStub *d = delegating(This);
    LONG r = __atomic_sub_fetch(&d->stub.RefCount, 1, __ATOMIC_ACQ_REL);
    if (!r) {
        IRpcStubBuffer_ *base = d->base_stub;
        tt::UnwindUndo fac_undo(factory, rpc_release_factory);
        void *rel_fn = nullptr;
        if (base && tt_peek_com_slot(base, 2, &rel_fn, false)) {
            tt::UnwindUndo d_undo(d, free);
            { tt::AppCall app; ((ULONG (WINAPI *)(IRpcStubBuffer_ *))rel_fn)(base); }
            d_undo.end();
        }
        free(d);
        fac_undo.end();
        rpc_release_factory(factory);
    }
    return (ULONG)r;
}
/* the dispatch-table entry of a delegating stub for the base interface's methods */
WINAPI void tt_rpc_ndr_fwd_fn(IRpcStubBuffer_ *This, IRpcChannelBuffer_ *channel, void *msg, DWORD *phase)
{
    (void)phase;   /* Windows leaves *pdwStubPhase alone: rpcrt4:cstub passes 0x12345678 */
    IRpcStubBuffer_ *base = This ? delegating(This)->base_stub : nullptr;
    HRESULT hr = HR_PROCNUM_OUT_OF_RANGE;
    void *inv_fn = nullptr;
    if (base && tt_peek_com_slot(base, 5, &inv_fn, false)) {
        tt::AppCall app;
        hr = ((HRESULT (WINAPI *)(IRpcStubBuffer_ *, RPCOLEMESSAGE_ *, IRpcChannelBuffer_ *))inv_fn)(base, (RPCOLEMESSAGE_ *)msg, channel);
    }
    if (hr < 0) ((void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *))TT_CACHED_FN("kernel32", "RaiseException"))((DWORD)hr, 0, 0, nullptr);
}
}   /* extern "C" */

static WINAPI HRESULT deleg_connect(IRpcStubBuffer_ *This, tt::IUnknown *server)
{
    if (!This) return E_INVALIDARG;
    tt::SelfPin<IRpcStubBuffer_> pin(This);
    HRESULT hr = tt_rpc_cstd_buf_Connect(This, server);
    IRpcStubBuffer_ *base = delegating(This)->base_stub;
    if (hr >= 0 && base) {
        void *conn_fn = nullptr;
        if (!tt_peek_com_slot(base, 3, &conn_fn, false)) return E_POINTER;
        tt::AppCall app;
        hr = ((HRESULT (WINAPI *)(IRpcStubBuffer_ *, tt::IUnknown *))conn_fn)(base, (tt::IUnknown *)&delegating(This)->lpForwardingVtbl);
    }
    return hr;
}
static WINAPI void deleg_disconnect(IRpcStubBuffer_ *This)
{
    if (!This) return;
    tt::SelfPin<IRpcStubBuffer_> pin(This);
    IRpcStubBuffer_ *base = delegating(This)->base_stub;
    if (base) {
        tt::AppCall app;
        tt_com_safe_disconnect(base);
    }
    tt_rpc_cstd_buf_Disconnect(This);
}
static WINAPI ULONG deleg_countrefs(IRpcStubBuffer_ *This)
{
    if (!This) return 0;
    tt::SelfPin<IRpcStubBuffer_> pin(This);
    IRpcStubBuffer_ *base = delegating(This)->base_stub;
    ULONG extra = 0;
    void *cr_fn = nullptr;
    if (base && tt_peek_com_slot(base, 7, &cr_fn, false)) {
        tt::AppCall app;
        extra = ((ULONG (WINAPI *)(IRpcStubBuffer_ *))cr_fn)(base);
    }
    ULONG own = tt_rpc_cstd_buf_CountRefs(This);
    return (own > 0 ? own - 1 : 0) + extra;
}
/* stub vtable templates are filled dynamically from rpcrt4 exports inside init_factory */

/* the stub of `iid` from the proxy/stub DLL registered for it (a delegating stub's base) */
static HRESULT create_registered_stub(const GUID &iid, tt::IUnknown *server, IRpcStubBuffer_ **out)
{
    typedef HRESULT (WINAPI *psclsid_t)(const GUID &, GUID *);
    typedef HRESULT (WINAPI *gco_t)(const GUID &, DWORD, void *, const GUID &, void **);
    GUID clsid;
    HRESULT hr = ((psclsid_t)TT_CACHED_FN("ole32", "CoGetPSClsid"))(iid, &clsid);
    if (hr < 0) return hr;
    IPSFactoryBuffer_ *f = nullptr;
    hr = ((gco_t)TT_CACHED_FN("ole32", "CoGetClassObject"))(clsid, 1 /* CLSCTX_INPROC_SERVER */, nullptr, IID_IPSFactoryBuffer_, (void **)&f);
    if (hr < 0) return hr;
    if (!f) return E_FAIL;
    void *cs_fn = nullptr;
    if (!tt_peek_com_slot(f, 4, &cs_fn, false)) {
        rpc_release_factory(f);
        return E_FAIL;
    }
    tt::UnwindUndo f_undo(f, rpc_release_factory);
    { tt::AppCall app; hr = ((HRESULT (WINAPI *)(IPSFactoryBuffer_ *, const GUID &, tt::IUnknown *, IRpcStubBuffer_ **))cs_fn)(f, iid, server, out); }
    f_undo.end();
    rpc_release_factory(f);
    return hr;
}

/* ================================================================== proxies */

/* a delegated proxy's base methods: slot i of the base's proxy (StdProxy::base_object) with it as `this`, as Windows'
 * and Wine's delegating thunks; no base proxy: RPC_S_CANNOT_SUPPORT is raised */
extern "C" WINAPI void tt_ndr_fwd_none(void)
{
    ((void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *))TT_CACHED_FN("kernel32", "RaiseException"))(RPC_S_CANNOT_SUPPORT, 0, 0, nullptr);
}
extern "C" char tt_ndr_fwd_thunks[];
#if TT_64
asm(".text\n.p2align 4\n.globl tt_ndr_fwd_thunks\ntt_ndr_fwd_thunks:\n"
    ".set i, 0\n.rept 1024\n.p2align 4\nmovl $i, %eax\njmp tt_ndr_fwd_entry\n.set i, i+1\n.endr\n"
    ".p2align 4\ntt_ndr_fwd_entry:\n"
    "movq 56(%rcx), %r10\ntestq %r10, %r10\njz 1f\nmovq %r10, %rcx\nmovq (%r10), %r10\njmp *(%r10,%rax,8)\n"
    "1: jmp tt_ndr_fwd_none\n");
#else
asm(".text\n.p2align 4\n.globl tt_ndr_fwd_thunks\ntt_ndr_fwd_thunks:\n"
    ".set i, 0\n.rept 1024\n.p2align 4\nmovl $i, %eax\njmp tt_ndr_fwd_entry\n.set i, i+1\n.endr\n"
    ".p2align 4\ntt_ndr_fwd_entry:\n"
    "movl 4(%esp), %ecx\nmovl 28(%ecx), %ecx\ntestl %ecx, %ecx\njz 1f\nmovl %ecx, 4(%esp)\nmovl (%ecx), %ecx\njmp *(%ecx,%eax,4)\n"
    "1: jmp tt_ndr_fwd_none\n");
#endif
static void *tt_ndr_fwd_thunk(unsigned i) { return i < 1024 ? tt_ndr_fwd_thunks + 16 * i : nullptr; }

namespace {
/* last-resort fallback only when a proxy vtable has neither MIDL_STUBLESS_PROXY_INFO nor MIDL_SERVER_INFO (or slot >= 1024) */
WINAPI void stubless_unsupported(void)
{
    ((void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *))TT_CACHED_FN("kernel32", "RaiseException"))(RPC_S_CANNOT_SUPPORT, 0, 0, nullptr);
}

/* Synthesize a stubless proxy vtable [MIDL_STUBLESS_PROXY_INFO*, piid, methods[0..count-1]] backed by
 * CInterfaceStubHeader::pServerInfo when the proxy vtable lacks its own MIDL_STUBLESS_PROXY_INFO (TableVersion 1 or null vt[-1]). */
void **build_synth_stubless_vtbl(void **methods, ULONG count, const GUID *piid, const void *server_info_raw,
                                 bool delegated, void *qi_exp, void *ar_exp, void *rel_exp)
{
    if (!methods || count < 3 || !server_info_raw || !tt_mem_readable(server_info_raw, sizeof(MIDL_SERVER_INFO_)))
        return nullptr;
    MIDL_SERVER_INFO_ si{};
    if (!tt_probe_peek_copy(&si, server_info_raw, sizeof si)) return nullptr;
    if (!si.pStubDesc || !((si.ProcString && si.FmtStringOffset) || (si.pSyntaxInfo && si.nCount)))
        return nullptr;
    size_t nslots = 0, slot_bytes = 0, total = 0;
    if (!tt::checked_add((size_t)count, (size_t)2u, &nslots) ||
        !tt::checked_mul(nslots, sizeof(void *), &slot_bytes) ||
        !tt::checked_add(slot_bytes, sizeof(MIDL_STUBLESS_PROXY_INFO_) + alignof(MIDL_STUBLESS_PROXY_INFO_), &total))
        return nullptr;
    uint8_t *raw = (uint8_t *)calloc(1, total);
    if (!raw) return nullptr;
    size_t info_off = (slot_bytes + alignof(MIDL_STUBLESS_PROXY_INFO_) - 1u) & ~(alignof(MIDL_STUBLESS_PROXY_INFO_) - 1u);
    auto *pinfo = reinterpret_cast<MIDL_STUBLESS_PROXY_INFO_ *>(raw + info_off);
    pinfo->pStubDesc = si.pStubDesc;
    pinfo->ProcFormatString = si.ProcString;
    pinfo->FormatStringOffset = si.FmtStringOffset;
    pinfo->pTransferSyntax = si.pTransferSyntax;
    pinfo->nCount = si.nCount;
    pinfo->pSyntaxInfo = si.pSyntaxInfo;
    void **vt = reinterpret_cast<void **>(raw);
    vt[0] = (void *)pinfo;
    vt[1] = (void *)piid;
    void *iunk[3] = { qi_exp, ar_exp, rel_exp };
    for (ULONG i = 0; i < count; i++) {
        void *f = __atomic_load_n(&methods[i], __ATOMIC_ACQUIRE);
        if (i < 3) {
            vt[2 + i] = (delegated || !f || f == (void *)(LONG_PTR)-1) ? iunk[i] : f;
        } else if (f == (void *)(LONG_PTR)-1 || f == (void *)stubless_unsupported) {
            vt[2 + i] = i < 1024 ? tt_ndr_thunk(i) : (void *)stubless_unsupported;
        } else if (!f) {
            vt[2 + i] = delegated ? (i < 1024 ? tt_ndr_fwd_thunk(i) : (void *)stubless_unsupported)
                                  : (i < 1024 ? tt_ndr_thunk(i) : (void *)stubless_unsupported);
        } else {
            vt[2 + i] = f;
        }
    }
    return vt;
}
static pthread_mutex_t vtbl_patch_lock = PTHREAD_MUTEX_INITIALIZER;

struct MBI_ {
    void *BaseAddress;
    void *AllocationBase;
    DWORD AllocationProtect;
    SIZE_T RegionSize;
    DWORD State;
    DWORD Protect;
    DWORD Type;
};

struct VtblWriteGuard {
    struct Region { void *base; SIZE_T size; DWORD old_prot; };
    std::vector<Region> regs;

    VtblWriteGuard(void *addr, SIZE_T len)
    {
        if (!addr || !len) return;
        BYTE *cur = (BYTE *)addr, *end = cur + len;
        while (cur < end) {
            MBI_ mbi = {};
            DWORD vq_err = 0;
            if (!tt_virtual_query(cur, &mbi, sizeof mbi, &vq_err) || !mbi.RegionSize) break;
            uintptr_t r_end_u = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
            if (r_end_u <= (uintptr_t)cur) break;
            BYTE *r_end = (BYTE *)r_end_u;
            SIZE_T chunk = (r_end < end ? r_end : end) - cur;
            DWORD prot = mbi.Protect;
            bool already_rw = (prot & 0xCC) != 0 && (prot & 0x100 /* PAGE_GUARD */) == 0;
            if (!already_rw) {
                DWORD want = (prot & 0xF0) ? 0x40 /* PAGE_EXECUTE_READWRITE */ : 0x04 /* PAGE_READWRITE */;
                DWORD old_prot = 0;
                if (tt_virtual_protect(cur, chunk, want, &old_prot) == 0 && old_prot != want)
                    regs.push_back({ cur, chunk, old_prot });
            }
            cur = r_end;
        }
        if (cur >= end) return;
        DWORD old_prot = 0;
        if (tt_virtual_protect(cur, (SIZE_T)(end - cur), 0x40 /* PAGE_EXECUTE_READWRITE */, &old_prot) == 0 && old_prot != 0x40)
            regs.push_back({ cur, (SIZE_T)(end - cur), old_prot });
    }
    ~VtblWriteGuard()
    {
        for (size_t i = regs.size(); i > 0; i--) {
            DWORD dummy = 0;
            tt_virtual_protect(regs[i - 1].base, regs[i - 1].size, regs[i - 1].old_prot, &dummy);
        }
    }
};

/* patch a proxy vtable in place during NdrDllGetClassObject (as Windows does, so callers see the
 * populated vtable and CreateProxy's interface pointer points straight to it without a heap copy);
 * caller holds vtbl_patch_lock */
void patch_proxy_vtbl_locked(void **vt, ULONG count, bool has_info, bool delegated, void *qi_exp, void *ar_exp, void *rel_exp)
{
    if (!count) return;
    void **methods = vt + 1;
    void *iunk[3] = { qi_exp, ar_exp, rel_exp };
    bool needs = false;
    for (ULONG i = 0; i < count && i < 3; i++) {
        void *cur = __atomic_load_n(&methods[i], __ATOMIC_ACQUIRE);
        if (delegated ? (cur != iunk[i]) : (!cur || cur == (void *)(LONG_PTR)-1)) { needs = true; break; }
    }
    if (!needs) {
        for (ULONG i = 3; i < count; i++) {
            void *cur = __atomic_load_n(&methods[i], __ATOMIC_ACQUIRE);
            if (!cur || cur == (void *)(LONG_PTR)-1) { needs = true; break; }
        }
    }
    if (!needs) return;
    VtblWriteGuard guard(methods, (SIZE_T)count * sizeof(void *));
    for (ULONG i = 0; i < count && i < 3; i++) {
        void *cur = __atomic_load_n(&methods[i], __ATOMIC_ACQUIRE);
        if (delegated || !cur || cur == (void *)(LONG_PTR)-1)
            __atomic_store_n(&methods[i], iunk[i], __ATOMIC_RELEASE);
    }
    for (ULONG i = 3; i < count; i++) {
        void *f = __atomic_load_n(&methods[i], __ATOMIC_ACQUIRE);
        if (f == (void *)(LONG_PTR)-1) {
            void *dst = (has_info && vt[-1] && i < 1024) ? tt_ndr_thunk(i) : (void *)stubless_unsupported;
            __atomic_store_n(&methods[i], dst, __ATOMIC_RELEASE);
        } else if (!f) {
            void *dst = delegated
                ? (i < 1024 ? tt_ndr_fwd_thunk(i) : (void *)stubless_unsupported)
                : ((has_info && vt[-1] && i < 1024) ? tt_ndr_thunk(i) : (void *)stubless_unsupported);
            __atomic_store_n(&methods[i], dst, __ATOMIC_RELEASE);
        }
    }
}
struct IRpcProxyBufferVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID &, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Connect)(void *, tt::IUnknown *channel);
    void (WINAPI *Disconnect)(void *);
};
struct ChannelBox {
    LONG refs;
    tt::IUnknown *ch;
};
static void channel_box_release(ChannelBox *b)
{
    if (!b) return;
    if (__atomic_sub_fetch(&b->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        tt::IUnknown *ch = b->ch;
        delete b;
        rpc_release_unk(ch);
    }
}
struct StdProxy {
    const IRpcProxyBufferVtbl_ *lpVtbl;   /* the IRpcProxyBuffer */
    void *const *PVtbl;                   /* the interface pointer is &PVtbl */
    LONG refs;
    const GUID *piid;
    tt::IUnknown *outer;
    IPSFactoryBuffer_ *factory;
    ChannelBox *channel_box;
    void *base_proxy;                     /* IRpcProxyBuffer of the base interface (delegation) */
    tt::IUnknown *base_object;            /* what the base methods' slots forward to (tt_ndr_fwd_thunks) */
    const GUID *lazy_base;                /* a base without a MIDL factory: base_object is the outer's (Connect) */
    bool base_weak;                       /* base_object is the outer unknown's, not referenced (it owns this proxy) */
    void **owned_vtbl;                    /* heap copy from stubless_vtable, freed on proxy_release */
    void AddRef();
    void Release();
};
static_assert(offsetof(StdProxy, base_object) - offsetof(StdProxy, PVtbl) == (TT_64 ? 56 : 28), "tt_ndr_fwd_entry");
StdProxy *proxy_of_itf(void *itf) { return (StdProxy *)((char *)itf - offsetof(StdProxy, PVtbl)); }
WINAPI HRESULT proxy_qi(void *This, const GUID &iid, void **out);
WINAPI ULONG proxy_addref(void *This);
WINAPI ULONG proxy_release(void *This);
inline void StdProxy::AddRef() { proxy_addref(this); }
inline void StdProxy::Release() { proxy_release(this); }
static bool proxy_is_agg(const StdProxy *p) { return p->outer && p->outer != (tt::IUnknown *)p; }
static HRESULT proxy_outer_qi(StdProxy *p, const GUID &iid, void **out)
{
    if (!proxy_is_agg(p)) return proxy_qi(p, iid, out);
    void *fn = nullptr;
    if (!tt_peek_com_slot(p->outer, 0, &fn, false)) {
        if (out) tt::com_clear(out);
        return E_FAIL;
    }
    void *res = nullptr;
    HRESULT hr = rpc_qi_with_fn(p->outer, fn, iid, &res);
    if (hr >= 0) {
        if (!tt::com_poke_ptr_ms(out, res)) {
            rpc_release_unk(res);
            return E_POINTER;
        }
    } else if (out) {
        tt::com_clear(out);
    }
    return hr;
}
static ULONG proxy_outer_addref(StdProxy *p)
{
    if (!proxy_is_agg(p)) return proxy_addref(p);
    void *fn = nullptr;
    if (!tt_peek_com_slot(p->outer, 1, &fn, false)) return 0;
    tt::AppCall app;
    return ((ULONG (WINAPI *)(tt::IUnknown *))fn)(p->outer);
}
static ULONG proxy_outer_release(StdProxy *p)
{
    if (!proxy_is_agg(p)) return proxy_release(p);
    void *fn = nullptr;
    if (!tt_peek_com_slot(p->outer, 2, &fn, false)) return 0;
    tt::AppCall app;
    return ((ULONG (WINAPI *)(tt::IUnknown *))fn)(p->outer);
}
WINAPI HRESULT proxy_qi(void *This, const GUID &iid, void **out)
{
    GUID g{};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
    StdProxy *p = (StdProxy *)This;
    if (!p) return E_INVALIDARG;
    if (g == IID_IUnknown || g == IID_IRpcProxyBuffer_) {
        __atomic_add_fetch(&p->refs, 1, __ATOMIC_ACQ_REL);
        if (!tt::com_poke_ptr_ms(out, p)) {
            proxy_release(p);
            return E_POINTER;
        }
        return S_OK;
    }
    GUID own_iid{};
    if (p->piid && tt_probe_read_guid(p->piid, &own_iid) && g == own_iid) {
        if (proxy_is_agg(p) && !tt::com_outer_slot_ok(p->outer, 1)) return E_FAIL;
        proxy_outer_addref(p);
        if (!tt::com_poke_ptr_ms(out, &p->PVtbl)) {
            proxy_outer_release(p);
            return E_POINTER;
        }
        return S_OK;
    }
    return E_NOINTERFACE;
}
WINAPI ULONG proxy_addref(void *This) { return (ULONG)__atomic_add_fetch(&((StdProxy *)This)->refs, 1, __ATOMIC_ACQ_REL); }
WINAPI void proxy_disconnect(void *This);
pthread_mutex_t stdproxy_live_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<const void *, StdProxy *> live_stdproxies;

bool proxy_try_addref(StdProxy *p)
{
    LONG cur = __atomic_load_n(&p->refs, __ATOMIC_ACQUIRE);
    while (cur > 0) {
        if (__atomic_compare_exchange_n(&p->refs, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return true;
    }
    return false;
}

StdProxy *acquire_own_proxy(void *itf)
{
    if (!itf) return nullptr;
    tt::SysvScopedLock l(stdproxy_live_lock);
    auto it = live_stdproxies.find(itf);
    if (it == live_stdproxies.end()) return nullptr;
    return proxy_try_addref(it->second) ? it->second : nullptr;
}

WINAPI ULONG proxy_release(void *This)
{
    StdProxy *p = (StdProxy *)This;
    LONG r = __atomic_sub_fetch(&p->refs, 1, __ATOMIC_ACQ_REL);
    if (!r) {
        ChannelBox *old = nullptr;
        {
            tt::SysvScopedLock l(stdproxy_live_lock);
            live_stdproxies.erase(&p->PVtbl);
            old = p->channel_box;
            p->channel_box = nullptr;
        }
        tt::IUnknown *base_obj = p->base_weak ? nullptr : p->base_object;
        void *base_proxy = p->base_proxy;
        IPSFactoryBuffer_ *factory = p->factory;
        free(p->owned_vtbl);
        free(p);
        tt::UnwindUndo fac_undo(factory, rpc_release_factory);
        tt::UnwindUndo bp_undo(base_proxy, rpc_release_unk);
        tt::UnwindUndo obj_undo(base_obj, rpc_release_unk);
        tt::UnwindUndo old_undo(old, [](void *b) { channel_box_release(static_cast<ChannelBox *>(b)); });
        void *disc_fn = nullptr;
        if (base_proxy && tt_peek_com_slot(base_proxy, 4, &disc_fn, false)) {
            tt::AppCall app;
            ((void (WINAPI *)(void *))disc_fn)(base_proxy);
        }
        old_undo.end();
        channel_box_release(old);
        obj_undo.end();
        rpc_release_unk(base_obj);
        bp_undo.end();
        rpc_release_unk(base_proxy);
        fac_undo.end();
        rpc_release_factory(factory);
    }
    return (ULONG)r;
}
WINAPI HRESULT proxy_connect(void *This, tt::IUnknown *channel)
{
    StdProxy *p = (StdProxy *)This;
    if (!channel) return E_INVALIDARG;
    void *ar_fn = nullptr;
    if (!tt_peek_com_slot(channel, 1, &ar_fn, false) || !tt_peek_com_slot(channel, 2, nullptr, false)) return E_FAIL;
    tt::SelfPin<StdProxy> pin(p);
    ChannelBox *nb = new (std::nothrow) ChannelBox{ 1, channel };
    if (!nb) return E_OUTOFMEMORY;
    tt::UnwindUndo nb_undo(nb, [](void *b) { delete static_cast<ChannelBox *>(b); });
    { tt::AppCall app; ((ULONG (WINAPI *)(tt::IUnknown *))ar_fn)(channel); }
    ChannelBox *old = nullptr;
    {
        tt::SysvScopedLock l(stdproxy_live_lock);
        old = p->channel_box;
        p->channel_box = nb;
        nb_undo.end();
    }
    channel_box_release(old);
    if (p->base_proxy) {
        void *conn_fn = nullptr;
        if (!tt_peek_com_slot(p->base_proxy, 3, &conn_fn, false)) return E_FAIL;
        tt::AppCall app;
        return ((HRESULT (WINAPI *)(void *, tt::IUnknown *))conn_fn)(p->base_proxy, channel);
    }
    if (p->lazy_base && !__atomic_load_n(&p->base_object, __ATOMIC_ACQUIRE) && proxy_is_agg(p)) {
        /* the base interface's proxy is the outer unknown's (orpc's proxy manager: its typelib/IDispatch proxy). Not
         * referenced: the manager owns both proxies and frees them together (a reference would be a cycle) */
        tt::IUnknown *b = nullptr;
        if (proxy_outer_qi(p, *p->lazy_base, (void **)&b) >= 0 && b) {
            tt::IUnknown *expect = nullptr;
            p->base_weak = true;
            __atomic_compare_exchange_n(&p->base_object, &expect, b, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
            rpc_release_unk(b);
        }
    }
    return S_OK;
}
WINAPI void proxy_disconnect(void *This)
{
    StdProxy *p = (StdProxy *)This;
    tt::SelfPin<StdProxy> pin(p);
    void *disc_fn = nullptr;
    if (p->base_proxy && tt_peek_com_slot(p->base_proxy, 4, &disc_fn, false)) {
        tt::AppCall app;
        ((void (WINAPI *)(void *))disc_fn)(p->base_proxy);
    }
    ChannelBox *old = nullptr;
    {
        tt::SysvScopedLock l(stdproxy_live_lock);
        old = p->channel_box;
        p->channel_box = nullptr;
    }
    channel_box_release(old);
}
const IRpcProxyBufferVtbl_ proxy_vtbl = { proxy_qi, proxy_addref, proxy_release, proxy_connect, proxy_disconnect };
}   /* namespace */

/* the channel of a stubless proxy's call (src/ndr_call.cpp, src/ndr_ext.cpp); returns an owned ref (caller must Release) or null */
IRpcChannelBuffer_ *tt_ndr_proxy_channel(void *itf, const GUID **iid)
{
    if (iid) *iid = nullptr;
    if (!itf) return nullptr;
    ChannelBox *box = nullptr;
    const GUID *piid = nullptr;
    {
        tt::SysvScopedLock l(stdproxy_live_lock);
        auto it = live_stdproxies.find(itf);
        if (it == live_stdproxies.end() || __atomic_load_n(&it->second->refs, __ATOMIC_ACQUIRE) <= 0)
            return nullptr;
        piid = it->second->piid;
        box = it->second->channel_box;
        if (box) __atomic_add_fetch(&box->refs, 1, __ATOMIC_ACQ_REL);
    }
    if (iid) *iid = piid;
    if (!box) return nullptr;
    tt::IUnknown *ch = box->ch;
    void *ar_fn = nullptr;
    bool ok = ch && tt_peek_com_slot(ch, 1, &ar_fn, false);
    if (ok) {
        tt::UnwindUndo box_undo(box, [](void *b) { channel_box_release(static_cast<ChannelBox *>(b)); });
        { tt::AppCall app; ((ULONG (WINAPI *)(tt::IUnknown *))ar_fn)(ch); }
        box_undo.end();
    }
    channel_box_release(box);
    return ok ? (IRpcChannelBuffer_ *)ch : nullptr;
}

extern "C" {
/* the IUnknown methods of a generated proxy vtable: the proxy answers through its outer unknown */
WINAPI HRESULT tt_IUnknown_QueryInterface_Proxy(void *This, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!This || !tt_probe_read_guid(iid, &g)) return E_INVALIDARG;
    return proxy_outer_qi(proxy_of_itf(This), g, out);
}
}   /* extern "C" */
/* the outer unknown of a proxy/stub DLL's proxy interface (orpc's proxy manager when remote), else null */
tt::IUnknown *tt_ndr_proxy_outer(void *itf)
{
    StdProxy *p = acquire_own_proxy(itf);
    if (!p) return nullptr;
    tt::IUnknown *outer = p->outer;
    proxy_release(p);
    return outer;
}
extern "C" {
WINAPI ULONG tt_IUnknown_AddRef_Proxy(void *This) { return This ? proxy_outer_addref(proxy_of_itf(This)) : 0; }
WINAPI ULONG tt_IUnknown_Release_Proxy(void *This) { return This ? proxy_outer_release(proxy_of_itf(This)) : 0; }
}

/* ================================================================== the PS factory buffer */

static WINAPI __attribute__((no_stack_protector)) HRESULT psf_qi(IPSFactoryBuffer_ *This, const GUID &iid, void **out)
{
    GUID g{};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
    if (g == IID_IUnknown || g == IID_IPSFactoryBuffer_) {
        if (!This) return E_INVALIDARG;
        This->lpVtbl->AddRef(This);
        if (!tt::com_poke_ptr_ms(out, This)) {
            This->lpVtbl->Release(This);
            return E_POINTER;
        }
        return S_OK;
    }
    return E_NOINTERFACE;
}
static WINAPI ULONG psf_addref(IPSFactoryBuffer_ *This) { return (ULONG)__atomic_add_fetch(&((CStdPSFactoryBuffer_ *)This)->RefCount, 1, __ATOMIC_ACQ_REL); }
static WINAPI ULONG psf_release(IPSFactoryBuffer_ *This) { return (ULONG)__atomic_sub_fetch(&((CStdPSFactoryBuffer_ *)This)->RefCount, 1, __ATOMIC_ACQ_REL); }   /* static in the DLL */
static WINAPI HRESULT psf_create_stub(IPSFactoryBuffer_ *This, const GUID &iid, tt::IUnknown *server, IRpcStubBuffer_ **out)
{
    GUID want{};
    if (!tt_com_qi_begin(tt_refiid_ptr(iid), reinterpret_cast<void **>(out), &want)) return E_POINTER;
    CStdPSFactoryBuffer_ *f = (CStdPSFactoryBuffer_ *)This;
    const ProxyFileInfo_ *info; int index;
    if (!find_interface(f->pProxyFileList, want, &info, &index)) return E_NOINTERFACE;
    CInterfaceStubVtbl_ *vt = info->pStubVtblList[index];
    if (*vt->header.piid != want) return RPC_E_UNEXPECTED_;
    tt::IUnknown *obj = nullptr;
    if (server) {
        void *qi_fn = nullptr;
        if (!tt_peek_com_slot(server, 0, &qi_fn, false)) return E_FAIL;
        HRESULT hr = rpc_qi_with_fn(server, qi_fn, want, (void **)&obj);
        if (hr < 0) return hr;
    }
    CStdStubBuffer_ *s;
    if (info->pDelegatedIIDs && info->pDelegatedIIDs[index]) {
        DelegatingStub *d = (DelegatingStub *)calloc(1, sizeof *d);
        if (!d) { rpc_release_unk(obj); return E_OUTOFMEMORY; }
        d->lpForwardingVtbl = get_stub_fwd_vtbl();
        d->stub.lpVtbl = &vt->Vtbl;
        d->stub.RefCount = 1;
        d->stub.pvServerObject = obj;
        d->stub.pPSFactory = This;
        /* a base without a MIDL proxy/stub DLL (IDispatch of a dual interface: PSDispatch): no base stub, the client's
         * delegated proxy calls the base interface itself (review 153 H5) */
        tt::UnwindUndo obj_undo(obj, rpc_release_unk);
        tt::UnwindUndo d_undo(d, free);
        HRESULT hr = create_registered_stub(*info->pDelegatedIIDs[index],
                                            obj ? (tt::IUnknown *)&d->lpForwardingVtbl : nullptr,
                                            &d->base_stub);
        d_undo.end();
        obj_undo.end();
        if (hr < 0) { TT_TRACE("rpcproxy: no stub for the base {%08x-...} (%08x): its methods go through it\n", info->pDelegatedIIDs[index]->d1, (unsigned)hr); d->base_stub = nullptr; }
        s = &d->stub;
    } else {
        s = (CStdStubBuffer_ *)calloc(1, sizeof *s);
        if (!s) { rpc_release_unk(obj); return E_OUTOFMEMORY; }
    }
    s->lpVtbl = &vt->Vtbl;
    s->RefCount = 1;
    s->pvServerObject = obj;
    s->pPSFactory = This;
    This->lpVtbl->AddRef(This);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), s)) {
        auto rel_stub = [](void *x) {
            auto *sb = static_cast<CStdStubBuffer_ *>(x);
            void *rel_fn = nullptr;
            if (tt_peek_com_slot((IRpcStubBuffer_ *)sb, 2, &rel_fn, false)) {
                tt::AppCall app;
                ((ULONG (WINAPI *)(IRpcStubBuffer_ *))rel_fn)((IRpcStubBuffer_ *)sb);
            } else {
                tt_rpc_ndr_cstd_buf_Release((IRpcStubBuffer_ *)sb, sb->pPSFactory);
            }
        };
        tt::UnwindUndo s_rel_u(s, rel_stub);
        void *disc_fn = nullptr;
        if (tt_peek_com_slot((IRpcStubBuffer_ *)s, 4, &disc_fn, false)) {
            tt::AppCall app;
            ((void (WINAPI *)(IRpcStubBuffer_ *))disc_fn)((IRpcStubBuffer_ *)s);
        } else {
            tt_rpc_cstd_buf_Disconnect((IRpcStubBuffer_ *)s);
        }
        s_rel_u.end();
        rel_stub(s);
        return E_POINTER;
    }
    return S_OK;
}
static void free_unregistered_proxy(void *arg)
{
    auto *sp = static_cast<StdProxy *>(arg);
    if (!sp) return;
    {
        tt::SysvScopedLock l(stdproxy_live_lock);
        auto it = live_stdproxies.find(&sp->PVtbl);
        if (it != live_stdproxies.end() && it->second == sp)
            live_stdproxies.erase(it);
    }
    tt::IUnknown *bo = sp->base_object;
    void *bp = sp->base_proxy;
    free(sp->owned_vtbl);
    free(sp);
    if (tt_unwind_ending) return;
    if (bo) {
        tt::UnwindUndo bp_u(bp, [](void *x) {
            if (x && !tt_unwind_ending) { tt::AppCall app; tt_com_safe_release(x); }
        });
        { tt::AppCall app; tt_com_safe_release(bo); }
        bp_u.end();
    }
    if (bp) { tt::AppCall app; tt_com_safe_release(bp); }
}

static WINAPI HRESULT psf_create_proxy(IPSFactoryBuffer_ *This, tt::IUnknown *outer, const GUID &iid, void **proxy, void **itf)
{
    if (!proxy || !itf || !tt_mem_writable(proxy, sizeof(*proxy)) || !tt_mem_writable(itf, sizeof(*itf))) return E_POINTER;
    if (!tt::com_clear(proxy) || !tt::com_clear(itf)) return E_POINTER;
    GUID want{};
    if (!tt_probe_read_guid(tt_refiid_ptr(iid), &want)) return E_POINTER;
    CStdPSFactoryBuffer_ *f = (CStdPSFactoryBuffer_ *)This;
    const ProxyFileInfo_ *info; int index;
    if (!find_interface(f->pProxyFileList, want, &info, &index)) return E_NOINTERFACE;
    void **vt = (void **)info->pProxyVtblList[index];
    if (info->TableVersion > 1) vt++;   /* the stubless proxy info comes first */
    const GUID *piid = (const GUID *)vt[0];
    void **methods = vt + 1;
    if (*piid != want) return RPC_E_UNEXPECTED_;
    if (outer && !tt::com_outer_slot_ok(outer, 1)) return E_FAIL;
    ULONG count = info->pStubVtblList[index]->header.DispatchTableCount;
    bool delegated = info->pDelegatedIIDs && info->pDelegatedIIDs[index];
    bool has_info = info->TableVersion > 1;
    bool has_proxy_info = has_info && vt[-1] != nullptr;
    bool needs_patch = false;
    bool needs_synth = false;
    for (ULONG i = 0; i < count; i++) {
        void *m = __atomic_load_n(&methods[i], __ATOMIC_ACQUIRE);
        if (m == (void *)(LONG_PTR)-1 || !m) {
            needs_patch = true;
            if (i >= 3 && !has_proxy_info) needs_synth = true;
        } else if (i >= 3 && m == (void *)stubless_unsupported && !has_proxy_info) {
            needs_synth = true;
        }
    }
    void *qi_exp = (void *)tt_IUnknown_QueryInterface_Proxy;
    void *ar_exp = (void *)tt_IUnknown_AddRef_Proxy;
    void *rel_exp = (void *)tt_IUnknown_Release_Proxy;
    if (needs_patch || needs_synth) {
        typedef HMODULE (WINAPI *gmha_t)(const char *);
        typedef void *(WINAPI *gpa_t)(HMODULE, const char *);
        HMODULE hm = ((gmha_t)TT_CACHED_FN("kernel32", "GetModuleHandleA"))("rpcrt4.dll");
        gpa_t gpa = (gpa_t)TT_CACHED_FN("kernel32", "GetProcAddress");
        auto exp = [&](const char *n, void *fb) -> void * { void *r = (hm && gpa) ? gpa(hm, n) : nullptr; return r ? r : fb; };
        qi_exp  = exp("IUnknown_QueryInterface_Proxy", (void *)tt_IUnknown_QueryInterface_Proxy);
        ar_exp  = exp("IUnknown_AddRef_Proxy", (void *)tt_IUnknown_AddRef_Proxy);
        rel_exp = exp("IUnknown_Release_Proxy", (void *)tt_IUnknown_Release_Proxy);
        if (needs_patch && !needs_synth) {
            tt::SysvScopedLock lk(vtbl_patch_lock);
            patch_proxy_vtbl_locked(vt, count, has_info, delegated, qi_exp, ar_exp, rel_exp);
        }
    }
    void **owned_vt = nullptr;
    if (needs_synth) {
        owned_vt = build_synth_stubless_vtbl(methods, count, piid, info->pStubVtblList[index]->header.pServerInfo,
                                             delegated, qi_exp, ar_exp, rel_exp);
        if (!owned_vt && needs_patch) {
            tt::SysvScopedLock lk(vtbl_patch_lock);
            patch_proxy_vtbl_locked(vt, count, has_info, delegated, qi_exp, ar_exp, rel_exp);
        }
    }
    StdProxy *p = (StdProxy *)calloc(1, sizeof *p);
    if (!p) { free(owned_vt); return E_OUTOFMEMORY; }
    p->lpVtbl = &proxy_vtbl;
    p->PVtbl = owned_vt ? &owned_vt[2] : methods;
    p->owned_vtbl = owned_vt;
    p->refs = 1;
    p->piid = piid;
    p->outer = outer ? outer : (tt::IUnknown *)p;
    p->factory = This;
    tt::UnwindUndo p_undo(p, free_unregistered_proxy);
    if (info->pDelegatedIIDs && info->pDelegatedIIDs[index]) {
        typedef HRESULT (WINAPI *psclsid_t)(const GUID &, GUID *);
        typedef HRESULT (WINAPI *gco_t)(const GUID &, DWORD, void *, const GUID &, void **);
        GUID clsid;
        IPSFactoryBuffer_ *bf = nullptr;
        const GUID &base = *info->pDelegatedIIDs[index];
        HRESULT hr = ((psclsid_t)TT_CACHED_FN("ole32", "CoGetPSClsid"))(base, &clsid);
        if (hr >= 0) hr = ((gco_t)TT_CACHED_FN("ole32", "CoGetClassObject"))(clsid, 1, nullptr, IID_IPSFactoryBuffer_, (void **)&bf);
        if (hr >= 0 && bf) {
            tt::UnwindUndo bf_undo(bf, rpc_release_factory);
            void *cp_fn = nullptr;
            if (tt_peek_com_slot(bf, 3, &cp_fn, false)) {
                tt::AppCall app;
                hr = ((HRESULT (WINAPI *)(IPSFactoryBuffer_ *, tt::IUnknown *, const GUID &, void **, void **))cp_fn)(bf, nullptr, base, &p->base_proxy, (void **)&p->base_object);
            } else {
                hr = E_FAIL;
            }
            bf_undo.end();
            rpc_release_factory(bf);
        } else if (hr >= 0) {
            hr = E_FAIL;
        }
        /* no MIDL factory for the base (PSDispatch / PSOAInterface: IDispatch of a dual interface): its methods go to
         * the outer unknown's proxy for it, found at Connect (bug, review 153 H5: CreateProxy failed for every dual
         * interface registered to its proxy DLL) */
        if (hr < 0) { p->base_proxy = nullptr; p->base_object = nullptr; p->lazy_base = &base; hr = S_OK; }
    }
    if (!tt_mem_writable(proxy, sizeof(*proxy)) || !tt_mem_writable(itf, sizeof(*itf))) {
        p_undo.end();
        free_unregistered_proxy(p);
        return E_POINTER;
    }
    bool map_ok = false;
    {
        tt::SysvScopedLock l(stdproxy_live_lock);
        if (live_stdproxies.find(&p->PVtbl) != live_stdproxies.end() || tt::try_hash_insert_probe(live_stdproxies)) {
            live_stdproxies[&p->PVtbl] = p;
            map_ok = true;
        }
    }
    if (!map_ok) {
        p_undo.end();
        free_unregistered_proxy(p);
        return E_OUTOFMEMORY;
    }
    proxy_outer_addref(p);
    This->lpVtbl->AddRef(This);
    p_undo.end();
    if (!tt_mem_writable(proxy, sizeof(*proxy)) || !tt_mem_writable(itf, sizeof(*itf)) ||
        !tt::com_poke_ptr_ms(proxy, (void *)p)) {
        tt::UnwindUndo rel_u(p, [](void *x) { proxy_release(x); });
        proxy_outer_release(p);
        rel_u.end();
        proxy_release(p);
        return E_POINTER;
    }
    if (!tt::com_poke_ptr_ms(itf, (void *)&p->PVtbl)) {
        if (tt::com_poke_ptr_ms(proxy, nullptr)) {
            tt::UnwindUndo rel_u(p, [](void *x) { proxy_release(x); });
            proxy_outer_release(p);
            rel_u.end();
            proxy_release(p);
        } else {
            /* *proxy turned read-only while holding p: keep p alive so guest memory never sees a freed pointer. */
            proxy_outer_release(p);
        }
        return E_POINTER;
    }
    return S_OK;
}
static const IPSFactoryBufferVtbl_ psf_vtbl = { psf_qi, psf_addref, psf_release, psf_create_proxy, psf_create_stub };

/* the DLL's stub and proxy vtables leave unfilled methods to us: populate them with rpcrt4's exported
 * entry points (synthetic PE thunks) so GetProcAddress comparisons and CreateProxy vtable pointers match Windows */
static void init_factory(CStdPSFactoryBuffer_ *f, const ProxyFileInfo_ **list)
{
    typedef HMODULE (WINAPI *gmha_t)(const char *);
    typedef HMODULE (WINAPI *lla_t)(const char *);
    typedef void *(WINAPI *gpa_t)(HMODULE, const char *);
    HMODULE hm = ((gmha_t)TT_CACHED_FN("kernel32", "GetModuleHandleA"))("rpcrt4.dll");
    if (!hm) hm = ((lla_t)TT_CACHED_FN("kernel32", "LoadLibraryA"))("rpcrt4.dll");
    gpa_t gpa = (gpa_t)TT_CACHED_FN("kernel32", "GetProcAddress");
    auto exp = [&](const char *n, void *fb) -> void * { void *r = (hm && gpa) ? gpa(hm, n) : nullptr; return r ? r : fb; };

    void *std_exp[10] = {
        exp("CStdStubBuffer_QueryInterface", (void *)tt_rpc_cstd_buf_QueryInterface),
        exp("CStdStubBuffer_AddRef", (void *)tt_rpc_cstd_buf_AddRef),
        nullptr,
        exp("CStdStubBuffer_Connect", (void *)tt_rpc_cstd_buf_Connect),
        exp("CStdStubBuffer_Disconnect", (void *)tt_rpc_cstd_buf_Disconnect),
        exp("CStdStubBuffer_Invoke", (void *)tt_rpc_cstd_buf_Invoke),
        exp("CStdStubBuffer_IsIIDSupported", (void *)tt_rpc_cstd_buf_IsIIDSupported),
        exp("CStdStubBuffer_CountRefs", (void *)tt_rpc_cstd_buf_CountRefs),
        exp("CStdStubBuffer_DebugServerQueryInterface", (void *)tt_rpc_cstd_buf_DebugServerQueryInterface),
        exp("CStdStubBuffer_DebugServerRelease", (void *)tt_rpc_cstd_buf_DebugServerRelease),
    };
    void *deleg_exp[10] = {
        std_exp[0], std_exp[1], nullptr,
        (void *)deleg_connect, (void *)deleg_disconnect,
        std_exp[5], std_exp[6],
        (void *)deleg_countrefs,
        std_exp[8], std_exp[9],
    };
    void *qi_exp  = exp("IUnknown_QueryInterface_Proxy", (void *)tt_IUnknown_QueryInterface_Proxy);
    void *ar_exp  = exp("IUnknown_AddRef_Proxy", (void *)tt_IUnknown_AddRef_Proxy);
    void *rel_exp = exp("IUnknown_Release_Proxy", (void *)tt_IUnknown_Release_Proxy);

    /* the program's tables are walked and touched without the lock: a bad pointer in them is its access violation */
    struct Entry { void **stub, **proxy; ULONG count; bool has_info, deleg; };
    constexpr size_t nslots = sizeof(IRpcStubBufferVtbl_) / sizeof(void *);
    auto touch = [](void **p, size_t n) { for (size_t k = 0; k < n; k++) (void)*(void *volatile *)&p[k]; };
    std::vector<Entry> entries;
    for (const ProxyFileInfo_ **cur = list; const ProxyFileInfo_ *info = *cur; cur++) {
        for (int i = 0; i < info->TableSize; i++) {
            if (!info->pStubVtblList || !info->pStubVtblList[i]) continue;
            Entry e = { (void **)&info->pStubVtblList[i]->Vtbl, info->pProxyVtblList ? (void **)info->pProxyVtblList[i] : nullptr,
                        info->pStubVtblList[i]->header.DispatchTableCount, info->TableVersion > 1, info->pDelegatedIIDs && info->pDelegatedIIDs[i] };
            touch(e.stub, nslots);
            if (e.proxy) touch(e.proxy, (size_t)e.has_info + 1 + e.count);
            entries.push_back(e);
        }
    }
    f->pProxyFileList = list;

    tt::SysvScopedLock lk(vtbl_patch_lock);
    if (__atomic_load_n(&f->lpVtbl, __ATOMIC_ACQUIRE)) return;
    for (const Entry &e : entries) {
        void *const *src = e.deleg ? deleg_exp : std_exp;
        bool needs = false;
        for (size_t k = 0; k < nslots; k++)
            if (!__atomic_load_n(&e.stub[k], __ATOMIC_ACQUIRE) && src[k]) { needs = true; break; }
        if (needs) {
            VtblWriteGuard guard(e.stub, sizeof(IRpcStubBufferVtbl_));
            for (size_t k = 0; k < nslots; k++)
                if (!__atomic_load_n(&e.stub[k], __ATOMIC_ACQUIRE) && src[k])
                    __atomic_store_n(&e.stub[k], src[k], __ATOMIC_RELEASE);
        }
        if (e.proxy) patch_proxy_vtbl_locked(e.proxy + e.has_info, e.count, e.has_info, e.deleg, qi_exp, ar_exp, rel_exp);
    }
    __atomic_store_n(&f->lpVtbl, &psf_vtbl, __ATOMIC_RELEASE);
}

static WINAPI HRESULT tt_NdrDllGetClassObject(const GUID *clsid, const GUID *iid, void **out, const ProxyFileInfo_ **list, const GUID *dll_clsid,
                                              CStdPSFactoryBuffer_ *factory)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID cg, ig, dg;
    /* non-null bad list must raise guest AV in unlocked init_factory/find_interface (Win11 contract) */
    if (!tt_probe_read_guid(clsid, &cg) || !tt_probe_read_guid(iid, &ig) || !list ||
        !factory || !tt_mem_writable(factory, sizeof(*factory)))
        return E_INVALIDARG;
    if (dll_clsid && !tt_probe_read_guid(dll_clsid, &dg)) return E_INVALIDARG;
    if (!__atomic_load_n(&factory->lpVtbl, __ATOMIC_ACQUIRE)) init_factory(factory, list);
    const ProxyFileInfo_ *info; int index;
    /* the DLL's CLSID, or (without PROXY_CLSID) the IID of one of its interfaces */
    if ((dll_clsid && cg == dg) || find_interface(list, cg, &info, &index))
        return psf_qi((IPSFactoryBuffer_ *)factory, ig, out);
    return CLASS_E_CLASSNOTAVAILABLE_;
}
static WINAPI HRESULT tt_NdrDllCanUnloadNow(CStdPSFactoryBuffer_ *factory)
{
    uint32_t rc = 0;
    if (!factory || !tt_peek_u32(&factory->RefCount, &rc)) return S_OK;
    return rc ? S_FALSE : S_OK;
}

typedef LONG (WINAPI *regcreate_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *regset_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *regclose_t)(HANDLE);
static const HANDLE HKCR = (HANDLE)(LONG_PTR)(LONG)0x80000000;
static LONG set_sz(HANDLE k, const char *name, const WCHAR *value)
{
    WCHAR wn[32];
    if (name) tt_utf8_to_utf16(name, -1, wn, 32);
    return ((regset_t)TT_CACHED_FN("advapi32", "RegSetValueExW"))(k, name ? wn : nullptr, 0, 1 /* REG_SZ */, (const BYTE *)value, (DWORD)(tt_wcslen(value) + 1) * 2);
}
static HANDLE create_key(HANDLE root, const WCHAR *path)
{
    HANDLE k = nullptr;
    if (((regcreate_t)TT_CACHED_FN("advapi32", "RegCreateKeyExW"))(root, path, 0, nullptr, 0, 0x20006 /* KEY_WRITE */, nullptr, &k, nullptr)) return nullptr;
    return k;
}
static bool probe_stub_hdr(const ProxyFileInfo_ &f, int i, CInterfaceStubHeader_ *hdr_out, GUID *iid_out)
{
    if (!f.pStubVtblList || !tt_mem_readable(f.pStubVtblList + i, sizeof(void *))) return false;
    const CInterfaceStubVtbl_ *v = nullptr;
    if (!tt_probe_peek_copy(&v, f.pStubVtblList + i, sizeof v) || !v) return false;
    if (!tt_mem_readable(v, sizeof(CInterfaceStubHeader_))) return false;
    CInterfaceStubHeader_ h{};
    if (!tt_probe_peek_copy(&h, &v->header, sizeof h)) return false;
    if (!tt_probe_read_guid(h.piid, iid_out)) return false;
    if (hdr_out) *hdr_out = h;
    return true;
}
static bool dll_clsid_of(const ProxyFileInfo_ **list, const GUID *clsid, GUID *out)
{
    if (clsid) return tt_probe_read_guid(clsid, out);
    const ProxyFileInfo_ *fptr = nullptr;
    if (!list || !tt_mem_readable(list, sizeof(*list)) || !tt_probe_peek_copy(&fptr, list, sizeof fptr) || !fptr) return false;
    ProxyFileInfo_ f{};
    if (!tt_mem_readable(fptr, sizeof f) || !tt_probe_peek_copy(&f, fptr, sizeof f)) return false;
    if (!f.TableSize || !tt_probe_read_array(f.pStubVtblList, f.TableSize, sizeof(void *))) return false;
    return probe_stub_hdr(f, 0, nullptr, out);   /* GET_DLL_CLSID */
}
static bool get_module_path_w(HMODULE dll, std::vector<WCHAR> &out)
{
    auto gmfn = (DWORD (WINAPI *)(HMODULE, WCHAR *, DWORD))TT_CACHED_FN("kernel32", "GetModuleFileNameW");
    if (!gmfn) { tt_set_last_error(6 /* ERROR_INVALID_HANDLE */); return false; }
    for (size_t cap = 1024; ; ) {
        if (cap > (size_t)UINT32_MAX || !tt::try_vec_grow(out, cap)) {
            tt_set_last_error(14 /* ERROR_OUTOFMEMORY */);
            return false;
        }
        out.resize(cap);
        DWORD n = gmfn(dll, out.data(), (DWORD)cap);
        if (!n) return false;
        if (n < cap) { out[n] = 0; return true; }
        if (cap > (size_t)UINT32_MAX / 2u) { tt_set_last_error(14); return false; }
        cap *= 2u;
    }
}
static WINAPI HRESULT tt_NdrDllRegisterProxy(HMODULE dll, const ProxyFileInfo_ **list, const GUID *clsid)
{
    if (!dll) return E_HANDLE_;
    std::vector<WCHAR> module;
    if (!get_module_path_w(dll, module)) {
        DWORD e = tt_get_last_error();
        return e ? (HRESULT)(0x80070000u | (e & 0xFFFFu)) : E_HANDLE_;
    }
    const ProxyFileInfo_ *first = nullptr;
    if (!list || !tt_mem_readable(list, sizeof(*list)) || !tt_probe_peek_copy(&first, list, sizeof first) || !first) return E_NOINTERFACE;
    GUID dc;
    if (!dll_clsid_of(list, clsid, &dc)) return clsid ? E_POINTER : E_NOINTERFACE;
    WCHAR cs[40], path[64];
    guid_text(dc, cs);
    regclose_t closek = (regclose_t)TT_CACHED_FN("advapi32", "RegCloseKey");
    for (const ProxyFileInfo_ **l = list; ; l++) {
        const ProxyFileInfo_ *fptr = nullptr;
        if (!tt_mem_readable(l, sizeof(*l)) || !tt_probe_peek_copy(&fptr, l, sizeof fptr)) return E_POINTER;
        if (!fptr) break;
        ProxyFileInfo_ f{};
        if (!tt_mem_readable(fptr, sizeof f) || !tt_probe_peek_copy(&f, fptr, sizeof f)) return E_POINTER;
        if (f.TableSize && !tt_probe_read_array(f.pStubVtblList, f.TableSize, sizeof(void *))) return E_POINTER;
        for (int i = 0; i < f.TableSize; i++) {
            CInterfaceStubHeader_ h{};
            GUID iid{};
            if (!probe_stub_hdr(f, i, &h, &iid)) return E_POINTER;
            WCHAR is[40];
            guid_text(iid, is);
            tt_utf8_to_utf16("Interface\\", -1, path, 64);
            memcpy(path + 10, is, sizeof is);
            HANDLE k = create_key(HKCR, path);
            if (!k) return (HRESULT)0x80070005;
            if (f.pNamesArray && tt_mem_readable(f.pNamesArray + i, sizeof(void *))) {
                const char *nm = nullptr;
                std::string nstr;
                if (tt_probe_peek_copy(&nm, f.pNamesArray + i, sizeof nm) && nm && tt_read_guest_astr(nm, nstr) && nstr.size() <= (size_t)INT_MAX) {
                    WCHAR *name = tt_u2w(nstr.c_str(), (int)nstr.size());
                    if (name) { set_sz(k, nullptr, name); free(name); }
                }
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
    }
    tt_utf8_to_utf16("CLSID\\", -1, path, 64);
    memcpy(path + 6, cs, sizeof cs);
    HANDLE k = create_key(HKCR, path);
    if (!k) return (HRESULT)0x80070005;
    set_sz(k, nullptr, (const WCHAR *)u"PSFactoryBuffer");
    HANDLE ip = create_key(k, (const WCHAR *)u"InProcServer32");
    if (ip) { set_sz(ip, nullptr, module.data()); set_sz(ip, "ThreadingModel", (const WCHAR *)u"Both"); closek(ip); }
    closek(k);
    return S_OK;
}
static WINAPI HRESULT tt_NdrDllUnregisterProxy(HMODULE dll, const ProxyFileInfo_ **list, const GUID *clsid)
{
    if (!dll) return E_HANDLE_;
    std::vector<WCHAR> module;
    if (!get_module_path_w(dll, module)) {
        DWORD e = tt_get_last_error();
        return e ? (HRESULT)(0x80070000u | (e & 0xFFFFu)) : E_HANDLE_;
    }
    const ProxyFileInfo_ *first = nullptr;
    if (!list || !tt_mem_readable(list, sizeof(*list)) || !tt_probe_peek_copy(&first, list, sizeof first) || !first) return E_NOINTERFACE;
    GUID dc;
    if (!dll_clsid_of(list, clsid, &dc)) return clsid ? E_POINTER : E_NOINTERFACE;
    WCHAR path[64], g[40];
    for (const ProxyFileInfo_ **l = list; ; l++) {
        const ProxyFileInfo_ *fptr = nullptr;
        if (!tt_mem_readable(l, sizeof(*l)) || !tt_probe_peek_copy(&fptr, l, sizeof fptr)) return E_POINTER;
        if (!fptr) break;
        ProxyFileInfo_ f{};
        if (!tt_mem_readable(fptr, sizeof f) || !tt_probe_peek_copy(&f, fptr, sizeof f)) return E_POINTER;
        if (f.TableSize && !tt_probe_read_array(f.pStubVtblList, f.TableSize, sizeof(void *))) return E_POINTER;
        for (int i = 0; i < f.TableSize; i++) {
            GUID iid{};
            if (!probe_stub_hdr(f, i, nullptr, &iid)) return E_POINTER;
            guid_text(iid, g);
            tt_utf8_to_utf16("Interface\\", -1, path, 64);
            memcpy(path + 10, g, sizeof g);
            tt_reg_delete_tree(HKCR, (const char16_t *)path);
        }
    }
    guid_text(dc, g);
    tt_utf8_to_utf16("CLSID\\", -1, path, 64);
    memcpy(path + 6, g, sizeof g);
    tt_reg_delete_tree(HKCR, (const char16_t *)path);
    return S_OK;
}
/* not marked continuable-only: Windows raises it with no flags */
static WINAPI void tt_RpcRaiseException(DWORD status)
{
    ((void (WINAPI *)(DWORD, DWORD, DWORD, const ULONG_PTR *))TT_CACHED_FN("kernel32", "RaiseException"))(status, 0, 0, nullptr);
}
static WINAPI void *tt_NdrOleAllocate(SIZE_T n) { return tt_CoTaskMemAlloc(n); }
static WINAPI void tt_NdrOleFree(void *p) { if (p) tt_CoTaskMemFree(p); }

TT_EXPORTS("rpcrt4", rpcrt4_proxy,
    TT_X(NdrDllGetClassObject), TT_X(NdrDllCanUnloadNow), TT_X(NdrDllRegisterProxy), TT_X(NdrDllUnregisterProxy), TT_X(NdrOleAllocate),
    TT_X(NdrOleFree),
    { "CStdStubBuffer_QueryInterface", (void *)tt_rpc_cstd_buf_QueryInterface },
    { "CStdStubBuffer_AddRef", (void *)tt_rpc_cstd_buf_AddRef },
    { "CStdStubBuffer_Connect", (void *)tt_rpc_cstd_buf_Connect },
    { "CStdStubBuffer_Disconnect", (void *)tt_rpc_cstd_buf_Disconnect },
    { "CStdStubBuffer_Invoke", (void *)tt_rpc_cstd_buf_Invoke },
    { "CStdStubBuffer_IsIIDSupported", (void *)tt_rpc_cstd_buf_IsIIDSupported },
    { "CStdStubBuffer_CountRefs", (void *)tt_rpc_cstd_buf_CountRefs },
    { "CStdStubBuffer_DebugServerQueryInterface", (void *)tt_rpc_cstd_buf_DebugServerQueryInterface },
    { "CStdStubBuffer_DebugServerRelease", (void *)tt_rpc_cstd_buf_DebugServerRelease },
    { "NdrCStdStubBuffer_Release", (void *)tt_rpc_ndr_cstd_buf_Release },
    { "NdrCStdStubBuffer2_Release", (void *)tt_rpc_ndr_cstd_buf2_Release },
    { "NdrStubForwardingFunction", (void *)tt_rpc_ndr_fwd_fn },
    TT_X(IUnknown_QueryInterface_Proxy), TT_X(IUnknown_AddRef_Proxy),
    TT_X(IUnknown_Release_Proxy), TT_X(RpcRaiseException))
