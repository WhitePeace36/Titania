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

#define MARSHAL_BUILTIN(dll, name) ({ \
    static void *tt_cached_slot_ = nullptr; \
    tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); \
})
#include "istream.h"
#include "oleauto.h"
#include "orpc.h"
#include "rpc_server_flag.h"
#include "ndr.h"
#include "com_server.h"
extern void tt_com_mark_security_initialized(void);   /* src/misc.cpp */
#include "util/code_ptr.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/com_publish.h"

template <typename T>
static inline __attribute__((always_inline)) bool zero_out(T **out) { return tt::com_clear(out); }
#include "util/istream_read.h"
#include "util/peek_len.h"
#include "util/guid.h"
#include "util/com_alloc.h"
#include "util/com_identity.h"
#include "util/disp_result.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/try_alloc.h"
#include "util/box_vec.h"
#include <deque>
#include <memory>
#include <new>
#include <pthread.h>
#include <string>
#include "util/memory_fault.h"
#include "util/random.h"
#define TT_NOSP __attribute__((no_stack_protector))
#include "util/io_threads.h"
#include "util/win_id.h"
#include "util/sysv_lock.h"
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

extern bool tt_com_seh_filter(const EXCEPTION_RECORD *rec, void *);
extern HRESULT tt_com_seh_hresult(DWORD code);
extern bool tt_com_in_input_sync_call(void);
extern tt::IUnknown *tt_com_ei_take(void);
extern void tt_com_ei_set(tt::IUnknown *ei);
extern void tt_orpc_disconnect_object(tt::IUnknown *identity, long apt);
/* Synthetic host-STA apartment ID (> PID_MAX_LIMIT, positive on both 32-bit and 64-bit long) */
static constexpr long kSyntheticHostStaApt = 0x7FFFFFFFl;

namespace {
void marshal_release_thunk(void *arg)
{
    if (!tt_probe_com_slots(arg, { 2 }, false)) return;
    tt::AppCall app;
    static_cast<tt::IUnknown *>(arg)->Release();
}
void safe_release(tt::IUnknown *u)
{
    if (!u) return;
    DWORD code = 0;
    tt_seh_guard(marshal_release_thunk, u, tt::memory_fault, nullptr, &code);
}
template <typename T>
void marshal_disconnect_thunk(void *arg)
{
    if (!tt_probe_com_slots(arg, { 4 }, false)) return;
    tt::AppCall app;
    static_cast<T *>(arg)->Disconnect();
}
template <typename T>
void safe_disconnect(T *p)
{
    if (!p) return;
    DWORD code = 0;
    tt_seh_guard(marshal_disconnect_thunk<T>, p, tt::memory_fault, nullptr, &code);
}
void marshal_release_on_apt(tt::IUnknown *u, long apt)
{
    if (!u) return;
    if (apt > 0 && apt != kSyntheticHostStaApt && apt != tt_com_apartment()) {
        if (orpc::call_sta(apt, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); }, u) < 0)
            safe_release(u);
    } else {
        safe_release(u);
    }
}
template <typename Fn>
HRESULT marshal_apt_invoke(long target_apt, Fn &&fn)
{
    long cur = tt_com_apartment();
    if (cur > 0 && target_apt != cur && tt_com_in_input_sync_call())
        return (HRESULT)0x8001010Du; /* RPC_E_CANTCALLOUT_ININPUTSYNCCALL */
    struct CallBox { Fn *fn; HRESULT hr; tt::IUnknown *ei; };
    CallBox box = { &fn, S_OK, nullptr };
    auto run = [](void *p) {
        auto *b = static_cast<CallBox *>(p);
        tt::IUnknown *saved = tt_com_ei_take();
        DWORD code = 0;
        bool ok = tt_seh_guard([](void *q) {
            auto *x = static_cast<CallBox *>(q);
            tt::AppCall app;
            x->hr = (*x->fn)();
        }, b, tt_com_seh_filter, nullptr, &code);
        b->ei = tt_com_ei_take();
        tt_com_ei_set(saved);
        if (saved) safe_release(saved);
        if (!ok) {
            if (b->ei) { safe_release(b->ei); b->ei = nullptr; }
            b->hr = tt_com_seh_hresult(code);
        }
    };
    HRESULT chr = S_OK;
    if (target_apt >= 0 && target_apt != kSyntheticHostStaApt && cur != target_apt)
        chr = orpc::call_sta(target_apt, run, &box);
    else
        run(&box);
    if (chr < 0) {
        tt_com_ei_set(nullptr);
        if (box.ei) safe_release(box.ei);
        return chr;
    }
    tt_com_ei_set(box.ei);
    if (box.ei) safe_release(box.ei);
    return box.hr;
}
HRESULT wrap_iface_proxy(tt::IUnknown *raw, long src_apt, const GUID &iid, void **out);
HRESULT marshal_proxy_qi(tt::IUnknown *target, long src_apt, const GUID &g, void **out)
{
    if (!tt_probe_com_slots(target, { 0 }, false)) return E_FAIL;
    tt::IUnknown *raw = nullptr;
    HRESULT hr = marshal_apt_invoke(src_apt, [&]() {
        if (!tt_probe_com_slots(target, { 0 }, false)) return E_FAIL;
        GUID giid = g;
        return target->QueryInterface(giid, (void **)&raw);
    });
    if (hr < 0 || !raw) return hr < 0 ? hr : E_NOINTERFACE;
    if (src_apt != tt_com_apartment()) return wrap_iface_proxy(raw, src_apt, g, out);
    if (!tt::com_poke_ptr_ms(out, static_cast<void *>(raw))) {
        marshal_release_on_apt(raw, src_apt);
        return E_POINTER;
    }
    return S_OK;
}
}

TT_GUID(IID_IMarshal_,        0x00000003, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMarshal2_m,      0x000001CF, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IAgileObject_m,   0x94EA2B94, 0xE9CC, 0x49E0, 0xC0, 0xFF, 0xEE, 0x64, 0xCA, 0x8F, 0x5B, 0x90);
TT_GUID(IID_IClassFactory_m,  0x00000001, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IClientSecurity_m,0x0000013D, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMultiQI_m,       0x00000020, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDBProperties_m,  0x0C733A8A, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(IID_IDispatch_m,      0x00020400, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDispatchEx_m,    0xA6EF9860, 0xC720, 0x11D0, 0x93, 0x37, 0x00, 0xA0, 0xC9, 0x0D, 0xCA, 0xA9);
TT_GUID(IID_IStdMarshalInfo_m,0x00000018, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMessageFilter_m, 0x00000016, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleWindow_m,     0x00000114, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IRemUnknown_m,    0x00000131, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IRemUnknown2_m,   0x00000143, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IRpcChannelBuffer_m, 0xD5F56B60, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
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
struct IStdMarshalInfo_m : tt::IUnknown {
    virtual HRESULT WINAPI GetClassForHandler(DWORD ctx, void *pvctx, GUID *clsid) = 0;
};
struct INTERFACEINFO_m { tt::IUnknown *pUnk; GUID iid; WORD wMethod; };
struct IMessageFilter_m : tt::IUnknown {
    virtual DWORD WINAPI HandleInComingCall(DWORD dwCallType, HANDLE htaskCaller, DWORD dwTickCount, INTERFACEINFO_m *lpInterfaceInfo) = 0;
    virtual DWORD WINAPI RetryRejectedCall(HANDLE htaskCallee, DWORD dwTickCount, DWORD dwRejectType) = 0;
    virtual DWORD WINAPI MessagePending(HANDLE htaskCallee, DWORD dwTickCount, DWORD dwPendingType) = 0;
};
struct IOleWindow_m : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *phwnd) = 0;
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL fEnterMode) = 0;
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
    long src_apt_;
public:
    explicit DBPropertiesProxy(IDBProperties_m *owned, long src_apt = 0) : target_(owned), src_apt_(src_apt) {}
    ~DBPropertiesProxy() { marshal_release_on_apt(target_, src_apt_); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        if (*p == IID_IUnknown || *p == IID_IDBProperties_m || *p == orpc::IID_TitaniaInprocProxy)
            return tt::com_publish(out, static_cast<IDBProperties_m *>(this), this);
        GUID g = *p;
        return marshal_proxy_qi(target_, src_apt_, g, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI GetProperties(ULONG cPropertyIDSets, const void *rgPropertyIDSets,
                                 ULONG *pcPropertySets, void **prgPropertySets) override
    {
        if (!pcPropertySets || !tt_mem_writable(pcPropertySets, sizeof(ULONG)) ||
            !prgPropertySets || !tt_mem_writable(prgPropertySets, sizeof(void *)))
            return E_POINTER;
        if (!tt::com_poke_u32_ms(pcPropertySets, 0u) || !tt::com_clear(prgPropertySets))
            return E_POINTER;
        return marshal_apt_invoke(src_apt_, [&]() {
            return target_->GetProperties(cPropertyIDSets, rgPropertyIDSets, pcPropertySets, prgPropertySets);
        });
    }
    HRESULT WINAPI GetPropertyInfo(ULONG cPropertyIDSets, const void *rgPropertyIDSets,
                                   ULONG *pcPropertyInfoSets, void **prgPropertyInfoSets,
                                   WCHAR **ppDescBuffer) override
    {
        if ((pcPropertyInfoSets && !tt_mem_writable(pcPropertyInfoSets, sizeof(ULONG))) ||
            (prgPropertyInfoSets && !tt_mem_writable(prgPropertyInfoSets, sizeof(void *))) ||
            (ppDescBuffer && !tt_mem_writable(ppDescBuffer, sizeof(WCHAR *))))
            return E_POINTER;
        if (pcPropertyInfoSets && !tt::com_poke_u32_ms(pcPropertyInfoSets, 0u)) return E_POINTER;
        if (prgPropertyInfoSets && !tt::com_clear(prgPropertyInfoSets)) return E_POINTER;
        if (ppDescBuffer && !tt::com_clear(ppDescBuffer)) return E_POINTER;
        return marshal_apt_invoke(src_apt_, [&]() {
            return target_->GetPropertyInfo(cPropertyIDSets, rgPropertyIDSets, pcPropertyInfoSets, prgPropertyInfoSets, ppDescBuffer);
        });
    }
    HRESULT WINAPI SetProperties(ULONG cPropertySets, void *rgPropertySets) override
    {
        return marshal_apt_invoke(src_apt_, [&]() { return target_->SetProperties(cPropertySets, rgPropertySets); });
    }
};

class DispatchExProxy final : public IDispatchEx_m {
    LONG refs_ = 1;
    IDispatchEx_m *target_;
    long src_apt_;
public:
    explicit DispatchExProxy(IDispatchEx_m *owned, long src_apt = 0) : target_(owned), src_apt_(src_apt) {}
    ~DispatchExProxy() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DispatchExProxy *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        if (IDispatchEx_m *t = self->target_) {
            long apt = self->src_apt_;
            self->target_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            marshal_release_on_apt(t, apt);
        }
        retry.end();
        delete self;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        if (*p == IID_IUnknown || *p == IID_IDispatch_m || *p == IID_IDispatchEx_m || *p == orpc::IID_TitaniaInprocProxy)
            return tt::com_publish(out, static_cast<IDispatchEx_m *>(this), this);
        GUID g = *p;
        return marshal_proxy_qi(target_, src_apt_, g, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return marshal_apt_invoke(src_apt_, [&]() { return target_->GetTypeInfoCount(n); }); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID lcid, ITypeInfo **ti) override { return marshal_apt_invoke(src_apt_, [&]() { return target_->GetTypeInfo(i, lcid, ti); }); }
    HRESULT WINAPI GetIDsOfNames(const GUID &iid, WCHAR **names, UINT n, LCID lcid, DISPID *ids) override
    {
        const GUID *p = tt_refiid_ptr(iid);
        GUID g = (p && tt_mem_readable(p, sizeof(GUID))) ? *p : GUID{};
        return marshal_apt_invoke(src_apt_, [&]() { return target_->GetIDsOfNames(g, names, n, lcid, ids); });
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &iid, LCID lcid, WORD flags, DISPPARAMS *p,
                          VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        const GUID *pg = tt_refiid_ptr(iid);
        GUID g = (pg && tt_mem_readable(pg, sizeof(GUID))) ? *pg : GUID{};
        return marshal_apt_invoke(src_apt_, [&]() { return target_->Invoke(id, g, lcid, flags, p, res, ei, argerr); });
    }
    HRESULT WINAPI GetDispID(BSTR bstrName, DWORD grfdex, DISPID *pid) override
    {
        return marshal_apt_invoke(src_apt_, [&]() { return target_->GetDispID(bstrName, grfdex, pid); });
    }
    HRESULT WINAPI InvokeEx(DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp,
                            VARIANT *pvarRes, EXCEPINFO *pei, tt::IUnknown *pspCaller) override
    {
        if (pdp && !tt_mem_readable(pdp, sizeof(DISPPARAMS))) return E_POINTER;
        if (pvarRes && !tt_mem_writable(pvarRes, sizeof(VARIANT))) return E_POINTER;
        if (pei && !tt_mem_writable(pei, sizeof(EXCEPINFO))) return E_POINTER;
        tt::SelfPin<DispatchExProxy> self_pin(this);
        if (pei) {
            EXCEPINFO zero_ei{};
            if (!tt_probe_poke_copy(pei, &zero_ei, sizeof(zero_ei))) return E_POINTER;
        }

        DISPPARAMS snap_dp{};
        if (pdp && !tt_probe_peek_copy(&snap_dp, pdp, sizeof(snap_dp))) return E_POINTER;
        struct ArgsCopyState {
            DISPPARAMS *guest_dp = nullptr;   /* tt_heap_alloc (< 2 GiB on i386) */
            VARIANT *guest_args = nullptr;    /* tt_heap_alloc (< 2 GiB on i386) */
            VARIANT *guest_res = nullptr;     /* tt_heap_alloc (< 2 GiB on i386) */
            bool res_owned = false;
            std::unique_ptr<VARTYPE[]> orig_vts;
            std::unique_ptr<uint8_t[]> owned;
            size_t count = 0;
            void clear_args()
            {
                while (count > 0) {
                    size_t i = --count;
                    if (owned && owned[i]) {
                        owned[i] = 0;
                        if (!tt_unwind_ending && guest_args) (void)tt_VariantClear(&guest_args[i]);
                    }
                }
                if (VARIANT *ga = guest_args) { guest_args = nullptr; if (!tt_unwind_ending) tt_heap_free(ga); }
                if (DISPPARAMS *gd = guest_dp) { guest_dp = nullptr; if (!tt_unwind_ending) tt_heap_free(gd); }
            }
            void clear()
            {
                clear_args();
                if (res_owned && guest_res) {
                    res_owned = false;
                    if (!tt_unwind_ending) (void)tt_VariantClear(guest_res);
                }
                if (VARIANT *gr = guest_res) { guest_res = nullptr; if (!tt_unwind_ending) tt_heap_free(gr); }
            }
            static void unwind_clear(void *p)
            {
                if (!p || tt_unwind_ending) return;
                auto *s = static_cast<ArgsCopyState *>(p);
                tt::UnwindUndo retry(s, unwind_clear);
                s->clear();
                retry.end();
                delete s;
            }
        };
        ArgsCopyState *ac = nullptr;
        if (pdp || pvarRes) {
            size_t args_bytes = 0;
            if (pdp && snap_dp.cArgs > 0) {
                if (!snap_dp.rgvarg || !tt::checked_mul((size_t)snap_dp.cArgs, sizeof(VARIANT), &args_bytes) ||
                    !tt_mem_readable(snap_dp.rgvarg, args_bytes))
                    return E_INVALIDARG;
            }
            ac = new (std::nothrow) ArgsCopyState;
            if (!ac) return E_OUTOFMEMORY;
            if (pdp) {
                ac->guest_dp = (DISPPARAMS *)tt_heap_alloc(sizeof(DISPPARAMS), true);
                if (!ac->guest_dp) { ac->clear(); delete ac; return E_OUTOFMEMORY; }
                if (snap_dp.cArgs > 0) {
                    ac->guest_args = (VARIANT *)tt_heap_alloc(args_bytes, true);
                    ac->orig_vts.reset(new (std::nothrow) VARTYPE[snap_dp.cArgs]);
                    ac->owned.reset(new (std::nothrow) uint8_t[snap_dp.cArgs]());
                    if (!ac->guest_args || !ac->orig_vts || !ac->owned) { ac->clear(); delete ac; return E_OUTOFMEMORY; }
                    ac->count = snap_dp.cArgs;
                }
            }
            if (pvarRes) {
                ac->guest_res = (VARIANT *)tt_heap_alloc(sizeof(VARIANT), true);
                if (!ac->guest_res) { ac->clear(); delete ac; return E_OUTOFMEMORY; }
                tt_VariantInit(ac->guest_res);
            }
        }
        tt::UnwindUndo ac_undo(ac, ArgsCopyState::unwind_clear);
        if (ac && ac->guest_dp) {
            for (UINT i = 0; i < snap_dp.cArgs; i++) {
                VARIANT src_v{};
                if (!tt_probe_peek_copy(&src_v, snap_dp.rgvarg + i, sizeof(VARIANT))) {
                    ac->clear();
                    ac_undo.end();
                    delete ac;
                    return E_INVALIDARG;
                }
                tt_VariantInit(&ac->guest_args[i]);
                ac->orig_vts[i] = src_v.vt;
                if (src_v.vt & 0x4000u /* VT_BYREF */) {
                    ac->guest_args[i] = src_v;
                } else {
                    HRESULT chr = tt_VariantCopy(&ac->guest_args[i], &src_v);
                    if (chr < 0) {
                        ac->clear();
                        ac_undo.end();
                        delete ac;
                        return chr;
                    }
                    ac->owned[i] = 1;
                }
            }
            *ac->guest_dp = snap_dp;
            if (ac->guest_args) ac->guest_dp->rgvarg = ac->guest_args;
        }
        if (ac && ac->guest_res) ac->res_owned = true;
        HRESULT hr = marshal_apt_invoke(src_apt_, [&]() {
            return target_->InvokeEx(id, lcid, (WORD)(wFlags & 0x0Fu),
                                     (ac && ac->guest_dp) ? ac->guest_dp : nullptr,
                                     (ac && ac->guest_res) ? ac->guest_res : nullptr,
                                     pei, pspCaller);
        });
        bool bad_callee = false;
        if (ac && ac->guest_args) {
            for (size_t i = 0; i < ac->count; i++) {
                VARTYPE cur_vt = 0;
                if (!tt_probe_peek_copy(&cur_vt, &ac->guest_args[i].vt, sizeof(cur_vt)) ||
                    cur_vt != ac->orig_vts[i]) {
                    bad_callee = true;
                    break;
                }
            }
        }
        if (bad_callee) {
            ac->clear();
            ac_undo.end();
            delete ac;
            if (pvarRes) {
                VARIANT zv{};
                tt_VariantInit(&zv);
                (void)tt_probe_poke_copy(pvarRes, &zv, sizeof(zv));
            }
            return (HRESULT)0x80020010; /* DISP_E_BADCALLEE */
        }
        if (ac) ac->clear_args();
        if (hr == (HRESULT)0x80020009 /* DISP_E_EXCEPTION */ && pei) {
            HRESULT (WINAPI *fill)(EXCEPINFO *) = nullptr;
            if (tt_probe_peek_copy(&fill, &pei->pfnDeferredFillIn, sizeof(fill)) &&
                fill && tt_code_callable((const void *)fill)) {
                { tt::AppCall app; fill(pei); }
                HRESULT (WINAPI *null_fill)(EXCEPINFO *) = nullptr;
                (void)tt_probe_poke_copy(&pei->pfnDeferredFillIn, &null_fill, sizeof(null_fill));
            }
        }
        if (ac) {
            if (pvarRes && ac->guest_res) {
                VARIANT res_snap{};
                tt_VariantInit(&res_snap);
                if (tt_probe_peek_copy(&res_snap, ac->guest_res, sizeof(res_snap)) &&
                    tt_mem_writable(pvarRes, sizeof(*pvarRes)) &&
                    tt_probe_poke_copy(pvarRes, &res_snap, sizeof(res_snap))) {
                    ac->res_owned = false;
                } else if (hr >= 0) {
                    hr = E_POINTER;
                }
            }
            ac->clear();
            ac_undo.end();
            delete ac;
        }
        return hr;
    }
    HRESULT WINAPI DeleteMemberByName(BSTR bstrName, DWORD grfdex) override { return marshal_apt_invoke(src_apt_, [&]() { return target_->DeleteMemberByName(bstrName, grfdex); }); }
    HRESULT WINAPI DeleteMemberByDispID(DISPID id) override { return marshal_apt_invoke(src_apt_, [&]() { return target_->DeleteMemberByDispID(id); }); }
    HRESULT WINAPI GetMemberProperties(DISPID id, DWORD grfdexFetch, DWORD *pgrfdex) override { return marshal_apt_invoke(src_apt_, [&]() { return target_->GetMemberProperties(id, grfdexFetch, pgrfdex); }); }
    HRESULT WINAPI GetMemberName(DISPID id, BSTR *pbstrName) override { return marshal_apt_invoke(src_apt_, [&]() { return target_->GetMemberName(id, pbstrName); }); }
    HRESULT WINAPI GetNextDispID(DWORD grfdex, DISPID id, DISPID *pid) override { return marshal_apt_invoke(src_apt_, [&]() { return target_->GetNextDispID(grfdex, id, pid); }); }
    HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **ppunk) override { return marshal_apt_invoke(src_apt_, [&]() { return target_->GetNameSpaceParent(ppunk); }); }
};

struct IPSFactoryBuffer_m : tt::IUnknown {
    virtual HRESULT WINAPI CreateProxy(tt::IUnknown *outer, const GUID &iid, void **proxy, void **ppv) = 0;
    virtual HRESULT WINAPI CreateStub(const GUID &iid, tt::IUnknown *server, void **stub) = 0;
};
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
    long src_apt_;
public:
    explicit DataObjectProxy(IDataObject_m *owned, long src_apt = 0) : target_(owned), src_apt_(src_apt) {}
    ~DataObjectProxy() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DataObjectProxy *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        if (IDataObject_m *t = self->target_) {
            long apt = self->src_apt_;
            self->target_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            marshal_release_on_apt(t, apt);
        }
        retry.end();
        delete self;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (!zero_out(out)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        if (*p == IID_IUnknown || *p == IID_IDataObject_m || *p == orpc::IID_TitaniaInprocProxy)
            return tt::com_publish(out, static_cast<IDataObject_m *>(this), this);
        GUID g = *p;
        return marshal_proxy_qi(target_, src_apt_, g, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetData(FORMATETC_m *f, STGMEDIUM_m *m) override { return marshal_apt_invoke(src_apt_, [&]() { return target_->GetData(f, m); }); }
    HRESULT WINAPI GetDataHere(FORMATETC_m *f, STGMEDIUM_m *m) override
    {
        if (!f || !m || !tt_mem_readable(f, sizeof(*f)) || !tt_mem_readable(m, sizeof(*m))) return E_INVALIDARG;
        STGMEDIUM_m local = *m;
        DWORD ty = local.tymed;
        if (!(ty & (1u | 2u | 4u | 8u)) || (ty & (ty - 1u)) != 0 || !(f->tymed & ty))
            return (HRESULT)0x80040069; /* DV_E_TYMED */
        local.pUnkForRelease = nullptr;
        tt::IUnknown *kept = nullptr;
        if ((ty == 4u || ty == 8u) && local.u) {
            if (!tt_probe_com_slots(local.u, {})) return E_INVALIDARG;
            kept = local.u;
        }
        tt::SelfPin<DataObjectProxy> self_pin(this);
        if (kept) {
            tt::AppCall app;
            kept->AddRef();
        }
        tt::UnwindUndo u_undo(kept, [](void *p) { if (p) safe_release(static_cast<tt::IUnknown *>(p)); });
        HRESULT hr = marshal_apt_invoke(src_apt_, [&]() { return target_->GetDataHere(f, &local); });
        u_undo.end();
        if (kept) safe_release(kept);
        return hr;
    }
    HRESULT WINAPI QueryGetData(FORMATETC_m *f) override { return marshal_apt_invoke(src_apt_, [&]() { return target_->QueryGetData(f); }); }
    HRESULT WINAPI GetCanonicalFormatEtc(FORMATETC_m *in, FORMATETC_m *out) override { return marshal_apt_invoke(src_apt_, [&]() { return target_->GetCanonicalFormatEtc(in, out); }); }
    HRESULT WINAPI SetData(FORMATETC_m *f, STGMEDIUM_m *m, BOOL rel) override { return marshal_apt_invoke(src_apt_, [&]() { return target_->SetData(f, m, rel); }); }
    HRESULT WINAPI EnumFormatEtc(DWORD dir, void **out) override { return marshal_apt_invoke(src_apt_, [&]() { return target_->EnumFormatEtc(dir, out); }); }
    HRESULT WINAPI DAdvise(FORMATETC_m *f, DWORD advf, void *sink, DWORD *conn) override { return marshal_apt_invoke(src_apt_, [&]() { return target_->DAdvise(f, advf, sink, conn); }); }
    HRESULT WINAPI DUnadvise(DWORD conn) override { return marshal_apt_invoke(src_apt_, [&]() { return target_->DUnadvise(conn); }); }
    HRESULT WINAPI EnumDAdvise(void **out) override { return marshal_apt_invoke(src_apt_, [&]() { return target_->EnumDAdvise(out); }); }
};

}   // namespace tt_marshal_ps

namespace {
constexpr DWORD MSHCTX_INPROC = 3, MSHCTX_CROSSCTX = 4;
constexpr DWORD MSHLFLAGS_NORMAL = 0, MSHLFLAGS_TABLESTRONG = 1, MSHLFLAGS_TABLEWEAK = 2;
constexpr HRESULT CO_E_OBJNOTCONNECTED = (HRESULT)0x800401FD, CO_E_OBJNOTREG = (HRESULT)0x800401FB,
                  CO_E_NOTINITIALIZED = (HRESULT)0x800401F0, RPC_E_INVALID_OBJREF = (HRESULT)0x8001011D,
                  RPC_E_DISCONNECTED_M = (HRESULT)0x80010108, RPC_E_WRONG_THREAD_M = (HRESULT)0x8001010E,
                  RPC_E_CANTCALLOUT_ININPUTSYNCCALL_M = (HRESULT)0x8001010D, RPC_E_CALL_REJECTED_M = (HRESULT)0x80010001,
                  REGDB_E_IIDNOTREG = (HRESULT)0x80040155, STG_E_READFAULT = (HRESULT)0x8003001E;
constexpr DWORD OBJREF_SIGNATURE = 0x574f454d /* 'MEOW' */, OBJREF_STANDARD = 1, OBJREF_HANDLER = 2, OBJREF_CUSTOM = 4;
constexpr ULONG kSizeofObjref = 88; /* sizeof(OBJREF) on Windows (header 24 + u_handler 64) */

#pragma pack(push, 4)
struct ObjrefHeader { DWORD signature, flags; GUID iid; };
struct StdObjRefWire { DWORD flags, cPublicRefs; uint64_t oxid, oid; GUID ipid; };
struct DualStringArrayEmpty { WORD wNumEntries, wSecurityOffset; };
struct ObjrefStdWire { DWORD signature, flags; GUID iid; StdObjRefWire std; DualStringArrayEmpty sa; };
struct ObjrefHandlerWire { DWORD signature, flags; GUID iid; StdObjRefWire std; GUID clsid; DualStringArrayEmpty sa; };
struct ObjrefCustomTail { GUID clsid; DWORD cbExtension, size; };
struct ObjrefCustom { DWORD signature, flags; GUID iid, clsid; DWORD cbExtension, size; };
#pragma pack(pop)
static_assert(sizeof(ObjrefHeader) == 24, "OBJREF common header");
static_assert(sizeof(StdObjRefWire) == 40, "STDOBJREF wire size");
static_assert(sizeof(ObjrefStdWire) == 68, "OBJREF_STANDARD with empty DUALSTRINGARRAY");
static_assert(sizeof(ObjrefHandlerWire) == 84, "OBJREF_HANDLER with empty DUALSTRINGARRAY");
static_assert(sizeof(ObjrefCustom) == 48, "OBJREF header with u_custom");

static void *g_memstream_vtbl = nullptr;
bool is_memstream(const IStream_ *st)
{
    void *mv = __atomic_load_n(&g_memstream_vtbl, __ATOMIC_ACQUIRE);
    void *vt = nullptr;
    return mv && st && tt_peek_ptr(st, &vt) && vt == mv;
}
HRESULT read_all(IStream_ *st, void *p, ULONG n)
{
    if (is_memstream(st)) {
        ULONG got = 0;
        HRESULT hr = st->Read(p, n, &got);
        if (hr < 0) return hr;
        return got == n ? S_OK : STG_E_READFAULT;
    }
    if (!st || !tt_probe_com_slots(st, { 3 }, false)) return E_INVALIDARG;
    return tt_istream_read_exact(st, p, n, nullptr, STG_E_READFAULT, false, false, true);
}
HRESULT write_all(IStream_ *st, const void *p, ULONG n, bool trusted_mem_st = false)
{
    if (trusted_mem_st || is_memstream(st)) {
        ULONG put = 0;
        HRESULT hr = st->Write(p, n, &put);
        if (hr < 0) return hr;
        return put == n ? S_OK : (HRESULT)0x8003001D /* STG_E_WRITEFAULT */;
    }
    if (!st || !tt_probe_com_slots(st, { 4 }, false)) return E_INVALIDARG;
    return tt_istream_write_exact(st, p, n, nullptr, (HRESULT)0x8003001D /* STG_E_WRITEFAULT */, false, false);
}

/* ---- remote out-of-process wire tail inside DUALSTRINGARRAY ---- */
constexpr DWORD REMOTE_MAGIC = 0x52535454 /* 'TTSR' */;
#pragma pack(push, 4)
struct RemoteData { DWORD magic; orpc::ObjRef ref; };
#pragma pack(pop)
constexpr size_t kRemoteWireBytes = (sizeof(RemoteData) + 1) & ~size_t(1);
bool cross_process(DWORD ctx) { return ctx != MSHCTX_INPROC && ctx != MSHCTX_CROSSCTX; }
bool valid_vtbl_match(tt::IUnknown *u, void *orig_vtbl)
{
    if (!u) return false;
    if (!orig_vtbl) return true;
    void *vt = nullptr;
    return tt_peek_ptr(u, &vt) && vt == orig_vtbl;
}
}   /* namespace */

struct IExternalConnection_m : tt::IUnknown {
    virtual DWORD WINAPI AddConnection(DWORD extconn, DWORD reserved) = 0;
    virtual DWORD WINAPI ReleaseConnection(DWORD extconn, DWORD reserved, BOOL fLastReleaseCloses) = 0;
};
static const GUID IID_IExternalConnection_m = { 0x00000019, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
extern tt::IUnknown *tt_com_current_message_filter(void);

namespace {
struct EcCallArg { tt::IUnknown *identity; BOOL last_closes; bool add; };
void extconn_call_thunk(void *arg)
{
    EcCallArg *a = static_cast<EcCallArg *>(arg);
    if (!tt_probe_com_slots(a->identity, { 0 }, false)) return;
    IExternalConnection_m *ec = nullptr;
    GUID giid_ec = IID_IExternalConnection_m;
    HRESULT hr = E_NOINTERFACE;
    { tt::AppCall app; hr = a->identity->QueryInterface(giid_ec, (void **)&ec); }
    if (hr >= 0 && ec) {
        tt::UnwindUndo ec_u(ec, [](void *p) {
            if (tt_probe_com_slots(p, { 2 }, false)) {
                tt::AppCall app;
                static_cast<tt::IUnknown *>(p)->Release();
            }
        });
        if (a->add) {
            if (tt_probe_com_slots(ec, { 3 }, false)) { tt::AppCall app; ec->AddConnection(1 /* EXTCONN_STRONG */, 0); }
        } else {
            if (tt_probe_com_slots(ec, { 4 }, false)) { tt::AppCall app; ec->ReleaseConnection(1 /* EXTCONN_STRONG */, 0, a->last_closes); }
        }
        ec_u.end();
        if (tt_probe_com_slots(ec, { 2 }, false)) { tt::AppCall app; ec->Release(); }
    }
}
void invoke_extconn(tt::IUnknown *identity, void *orig_vtbl, bool add, bool last_closes)
{
    if (!valid_vtbl_match(identity, orig_vtbl)) return;
    EcCallArg arg = { identity, last_closes ? TRUE : FALSE, add };
    DWORD code = 0;
    tt_seh_guard(extconn_call_thunk, &arg, tt::memory_fault, nullptr, &code);
}

/* ---- unified COM stub manager + in-process marshal table ---- */
struct StubIface { GUID iid; tt::IUnknown *ptr; };
struct InprocProxyManager;
struct Entry;
struct StubMgr;
/* Detach a StubMgr under table_lock and collect its COM interface refs to release outside lock. */
struct StubTeardown {
    StubMgr *sm = nullptr;
    tt::IUnknown *identity = nullptr;
    void *orig_vtbl = nullptr;
    std::vector<StubIface> ifaces;
};
static void marshal_drain_retired_all(void);
TT_RETIRE_DRAIN_HOOK(marshal_retire_hook, marshal_drain_retired_all)
template <class T, T *&Head>
static void marshal_repush_retired_list(void *p)
{
    auto *list = static_cast<T *>(p);
    if (!list) return;
    T *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    T *h = __atomic_load_n(&Head, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&Head, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&marshal_retire_hook);
}
template <class T, T *&Head>
static void marshal_drain_retired_list()
{
    if (__builtin_expect(!__atomic_load_n(&Head, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&marshal_retire_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, marshal_repush_retired_list<T, Head>, /*at_end=*/true);
    T *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&Head, (T *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        T *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        delete cur;
    }
    repush.end();
}
struct StubMgr {
    uint64_t oid = 0;
    tt::IUnknown *identity = nullptr; /* owns 1 ref until disconnected */
    void *orig_vtbl = nullptr;
    int64_t apt = -1;
    int ext_strong_refs = 0;
    int weak_refs = 0;
    bool has_ec = false;
    bool disconnected = false;
    uint32_t disconnecting = 0;
    LONG cpp_refs = 1;
    tt_io_threads pinners;            /* threads in a call of the identity: teardown waits for the last one to unpin */
    StubTeardown pending_td;          /* detached while pinned: finished by the last thread to unpin */
    bool pending_td_queued = false;
    StubMgr *next_teardown = nullptr;
    std::vector<StubIface> ifaces;    /* cached QI'd pointers owned by the stub until disconnected */
    std::vector<GUID> ps_created_iids; /* IIDs for which custom IPSFactoryBuffer::CreateStub was already called */
    std::vector<Entry *> entries[2];  /* its entries in `table`: MSHLFLAGS_NORMAL ones (one per interface), all others */
    std::vector<InprocProxyManager *> proxies;
    StubMgr *next_retired = nullptr;
    static inline StubMgr *retired_head = nullptr;
    void addref_cpp() { __atomic_add_fetch(&cpp_refs, 1, __ATOMIC_ACQ_REL); }
    bool dec_cpp() { return __atomic_sub_fetch(&cpp_refs, 1, __ATOMIC_ACQ_REL) == 0; }
    void release_cpp() { if (dec_cpp()) delete this; }
    void release_cpp_deferred()
    {
        if (!__atomic_sub_fetch(&cpp_refs, 1, __ATOMIC_ACQ_REL)) {
            StubMgr *h = __atomic_load_n(&retired_head, __ATOMIC_RELAXED);
            do { next_retired = h; }
            while (!__atomic_compare_exchange_n(&retired_head, &h, this, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            tt_retire_drain_mark(&marshal_retire_hook);
        }
    }
    static void drain_retired()
    {
        marshal_drain_retired_list<StubMgr, retired_head>();
    }
};
static void release_cpp_disarm(StubMgr *sm, tt::UnwindUndo &u)
{
    bool del = false;
    { tt::NoStop ns; u.end(); del = sm->dec_cpp(); }
    if (del) delete sm;
}
static void stub_release_cpp_unwind(void *p)
{
    if (p) static_cast<StubMgr *>(p)->release_cpp_deferred();
}
struct Entry {
    uint64_t cookie;
    StubMgr *stub;   /* not disconnected: the entry goes first */
    GUID iid;
    DWORD flags;
    int64_t apt;
    int marshals = 1;
    size_t at = 0;   /* place in stub->entries */
    std::vector<Entry *> &list() const { return stub->entries[flags != MSHLFLAGS_NORMAL]; }
};
/* Lists whose elements know their place (*at): any one is taken out without a search. */
template <class T> void list_add(std::vector<T *> &v, T *e, size_t T::*at) { e->*at = v.size(); v.push_back(e); }
template <class T> void list_del(std::vector<T *> &v, T *e, size_t T::*at)
{
    v.back()->*at = e->*at;
    v[e->*at] = v.back();
    v.pop_back();
}

pthread_mutex_t table_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t table_cv = PTHREAD_COND_INITIALIZER;
/* the stubs that are not disconnected */
std::unordered_map<uint64_t, StubMgr *> stubs_by_oid;
std::unordered_map<tt::IUnknown *, StubMgr *> stubs_by_id;
std::vector<InprocProxyManager *> active_proxies;
std::unordered_map<uint64_t, Entry> table;   /* by cookie */
std::unordered_set<uint64_t> disc_oids;
uint64_t next_oid = 1;
uint64_t next_cookie = 1;

static void table_push(const Entry &e)
{
    Entry *in = &table.emplace(e.cookie, e).first->second;
    list_add(in->list(), in, &Entry::at);
}
static void table_erase(Entry *e)
{
    list_del(e->list(), e, &Entry::at);
    table.erase(table.find(e->cookie));
}
static Entry *table_find(uint64_t cookie)
{
    auto it = table.find(cookie);
    return it == table.end() ? nullptr : &it->second;
}
static StubMgr *stub_find_by_oid_locked(uint64_t oid)
{
    auto it = stubs_by_oid.find(oid);
    return it == stubs_by_oid.end() ? nullptr : it->second;
}
static StubMgr *stub_find_by_id_locked(tt::IUnknown *id)
{
    auto it = stubs_by_id.find(id);
    return it == stubs_by_id.end() ? nullptr : it->second;
}

static GUID make_ipid(uint64_t cookie, DWORD flags, DWORD pid)
{
    GUID g{};
    g.d1 = pid;
    g.d2 = (USHORT)(flags & 0xFFFFu);
    g.d3 = 0x5454; /* 'TT' */
    memcpy(g.d4, &cookie, 8);
    return g;
}
static bool decode_ipid(const GUID &g, uint64_t *cookie, DWORD *flags, DWORD *pid)
{
    if (g.d3 != 0x5454) return false;
    *pid = g.d1;
    *flags = g.d2;
    memcpy(cookie, g.d4, 8);
    return true;
}
static uint64_t make_oxid(DWORD pid, long apt)
{
    return ((uint64_t)pid << 32) | (uint32_t)(apt & 0xFFFFFFFFl);
}
static long oxid_apt(uint64_t oxid)
{
    return (long)(int32_t)(oxid & 0xFFFFFFFFu);
}
static DWORD oxid_pid(uint64_t oxid)
{
    return (DWORD)(oxid >> 32);
}

static void proxy_detach_for_stub_locked(StubMgr *sm);
static StubTeardown stub_detach_locked(StubMgr *sm)
{
    StubTeardown td;
    if (!sm || sm->disconnected) return td;
    sm->disconnected = true;
    sm->ext_strong_refs = 0;
    sm->weak_refs = 0;
    stubs_by_oid.erase(sm->oid);
    stubs_by_id.erase(sm->identity);
    for (auto &v : sm->entries) while (!v.empty()) table_erase(v.back());
    proxy_detach_for_stub_locked(sm);
    td.sm = sm; /* takes table's cpp_ref */
    td.identity = sm->identity;
    td.orig_vtbl = sm->orig_vtbl;
    td.ifaces = std::move(sm->ifaces);
    sm->ifaces.clear();
    return td;
}
static void stub_finish_teardown_now(StubTeardown *td)
{
    if (!td || tt_unwind_ending) return;
    bool vtbl_ok = valid_vtbl_match(td->identity, td->orig_vtbl);
    if (vtbl_ok) {
        while (!td->ifaces.empty()) {
            tt::IUnknown *p = td->ifaces.back().ptr;
            td->ifaces.pop_back();
            if (p) safe_release(p);
        }
        if (tt::IUnknown *id = td->identity) {
            td->identity = nullptr;
            safe_release(id);
        }
    } else {
        td->ifaces.clear();
        td->identity = nullptr;
    }
}
static void stub_finish_teardown_sta_unwind(void *p)
{
    if (!p || tt_unwind_ending) return;
    auto *t = static_cast<StubTeardown *>(p);
    tt::UnwindUndo retry(t, stub_finish_teardown_sta_unwind);
    stub_finish_teardown_now(t);
    retry.end();
}
static void stub_finish_teardown_heap_unwind(void *p)
{
    if (!p || tt_unwind_ending) return;
    auto *t = static_cast<StubTeardown *>(p);
    tt::UnwindUndo retry(t, stub_finish_teardown_heap_unwind);
    stub_finish_teardown_now(t);
    if (StubMgr *sm = t->sm) { t->sm = nullptr; sm->release_cpp(); }
    retry.end();
    delete t;
}
static void stub_finish_teardown(StubTeardown &td, bool async_sta = false)
{
    if (!td.sm) return;
    long apt = td.sm->apt;
    StubTeardown *heap_td = new (std::nothrow) StubTeardown(std::move(td));
    if (heap_td) {
        td.sm = nullptr;
        if (apt > 0 && apt != kSyntheticHostStaApt && apt != tt_com_apartment()) {
            if (async_sta) {
                if (!orpc::apartment_run_async(apt, stub_finish_teardown_heap_unwind, heap_td))
                    stub_finish_teardown_heap_unwind(heap_td);
                return;
            }
            tt::UnwindUndo u(heap_td, stub_finish_teardown_heap_unwind);
            if (orpc::call_sta(apt, stub_finish_teardown_sta_unwind, heap_td) < 0)
                stub_finish_teardown_now(heap_td);
            if (StubMgr *sm = heap_td->sm) { heap_td->sm = nullptr; sm->release_cpp(); }
            u.end();
            delete heap_td;
            return;
        }
        stub_finish_teardown_heap_unwind(heap_td);
        return;
    }
    if (apt > 0 && apt != kSyntheticHostStaApt && apt != tt_com_apartment()) {
        if (orpc::call_sta(apt, stub_finish_teardown_sta_unwind, &td) < 0)
            stub_finish_teardown_now(&td);
    } else {
        stub_finish_teardown_now(&td);
    }
    if (StubMgr *sm = td.sm) { td.sm = nullptr; sm->release_cpp(); }
}

static StubMgr *stub_get_or_create(tt::IUnknown *id, long apt, tt::UnwindUndo *sm_u = nullptr)
{
    if (!id) return nullptr;
    {
        tt::SysvScopedLock l(table_lock);
        if (StubMgr *ex = stub_find_by_id_locked(id)) {
            ex->addref_cpp();
            if (sm_u) sm_u->held(ex);
            return ex;
        }
    }
    /* Probe IExternalConnection and take stub's identity reference outside table_lock. */
    if (!tt_probe_com_slots(id, { 1 }, false)) return nullptr;
    { tt::AppCall app; id->AddRef(); }
    tt::UnwindUndo id_undo(id, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
    bool has_ec = false;
    IExternalConnection_m *ec = nullptr;
    if (tt_probe_com_slots(id, { 0 }, false)) {
        GUID giid_ec = IID_IExternalConnection_m;
        HRESULT ehr = E_NOINTERFACE;
        { tt::AppCall app; ehr = id->QueryInterface(giid_ec, (void **)&ec); }
        if (ehr >= 0 && ec) {
            has_ec = true;
            safe_release(ec);
        }
    }
    void *vtbl = nullptr;
    (void)tt_peek_ptr(id, &vtbl);
    StubMgr *fresh = new (std::nothrow) StubMgr();
    if (!fresh) { id_undo.end(); safe_release(id); return nullptr; }
    fresh->identity = id;
    fresh->orig_vtbl = vtbl;
    fresh->apt = apt;
    fresh->has_ec = has_ec;
    fresh->cpp_refs = 2; /* 1 for stubs_by_oid, 1 returned to caller */
    StubMgr *winner = nullptr;
    {
        tt::SysvScopedLock l(table_lock);
        if (StubMgr *ex = stub_find_by_id_locked(id)) {
            ex->addref_cpp();
            winner = ex;
        } else {
            size_t n1 = 0, n2 = 0, need = 0;
            if (!tt::hash_insert_probe_bytes(stubs_by_oid, &n1) ||
                !tt::hash_insert_probe_bytes(stubs_by_id, &n2) ||
                __builtin_add_overflow(n1, n2, &need) ||
                !tt::try_alloc_probe(need)) {
                id_undo.end();
                l.unlock();
                delete fresh;
                safe_release(id);
                return nullptr;
            }
            fresh->oid = next_oid++;
            stubs_by_oid[fresh->oid] = stubs_by_id[id] = fresh;
            winner = fresh;
        }
        if (sm_u) sm_u->held(winner);
        id_undo.end();
    }
    if (winner != fresh) {
        delete fresh;
        safe_release(id);
    }
    return winner;
}

/* Running (non-suspended, non-terminated) pinners on other threads; tt_thread_tid_stopped arms look_epoch
 * so SuspendThread/TerminateThread wakes tt_cond_wait_look(&table_cv, &table_lock). */
static bool stub_has_other_running_pinner_locked(StubMgr *sm)
{
    sm->pinners.drop_ended([](pid_t) {});
    pid_t self = tt_current()->tid;
    for (pid_t t : sm->pinners.tids) {
        if (t != self && !tt_thread_tid_stopped(t, true)) return true;
    }
    return false;
}
/* Detach immediately; if any live pinner is inside an identity call (including one suspended there),
 * defer releasing the stub's COM refs to the last thread that unpins instead of blocking the apartment. */
static StubTeardown stub_detach_or_defer_locked(StubMgr *sm, bool *detached_out = nullptr)
{
    StubTeardown td = stub_detach_locked(sm);
    if (detached_out) *detached_out = (td.sm != nullptr);
    if (!td.sm) return td;
    sm->pinners.drop_ended([](pid_t) {});
    if (!sm->pinners.idle()) {
        sm->pending_td = std::move(td);
        sm->pending_td_queued = false;
        td.sm = nullptr;
    }
    return td;
}

static StubMgr *pending_teardowns = nullptr; /* mutated under table_lock; atomic store/load allows lock-free empty check */
static bool stub_detach_or_defer_and_queue_locked(StubMgr *sm, bool *detached_out = nullptr)
{
    StubTeardown td = stub_detach_or_defer_locked(sm, detached_out);
    if (!td.sm) return false;
    sm->pending_td = std::move(td);
    sm->pending_td_queued = true;
    sm->next_teardown = __atomic_load_n(&pending_teardowns, __ATOMIC_RELAXED);
    __atomic_store_n(&pending_teardowns, sm, __ATOMIC_RELEASE);
    return true;
}
static bool stub_unpin_and_queue_locked(StubMgr *sm)
{
    sm->pinners.leave(tt_current()->tid);
    sm->pinners.drop_ended([](pid_t) {});
    pthread_cond_broadcast(&table_cv);
    bool queued = false;
    if (sm->pinners.idle() && sm->pending_td.sm && !sm->pending_td_queued) {
        sm->pending_td_queued = true;
        sm->next_teardown = __atomic_load_n(&pending_teardowns, __ATOMIC_RELAXED);
        __atomic_store_n(&pending_teardowns, sm, __ATOMIC_RELEASE);
        queued = true;
    }
    sm->release_cpp_deferred();
    return queued;
}
static void marshal_drain_teardown_for(StubMgr *want, bool async_sta = true)
{
    if (!want || __builtin_expect(!__atomic_load_n(&pending_teardowns, __ATOMIC_RELAXED), 1)) return;
    StubTeardown td;
    {
        tt::SysvScopedLock l(table_lock);
        StubMgr *head = __atomic_load_n(&pending_teardowns, __ATOMIC_RELAXED);
        StubMgr *prev = nullptr;
        for (StubMgr *cur = head; cur; prev = cur, cur = cur->next_teardown) {
            if (cur == want) {
                if (prev) prev->next_teardown = cur->next_teardown;
                else __atomic_store_n(&pending_teardowns, cur->next_teardown, __ATOMIC_RELEASE);
                cur->next_teardown = nullptr;
                td = std::move(cur->pending_td);
                cur->pending_td.sm = nullptr;
                break;
            }
        }
    }
    stub_finish_teardown(td, async_sta);
}
static void marshal_drain_teardowns()
{
    if (__builtin_expect(!__atomic_load_n(&pending_teardowns, __ATOMIC_RELAXED), 1)) return;
    for (;;) {
        StubTeardown td;
        {
            tt::SysvScopedLock l(table_lock);
            StubMgr *sm = __atomic_load_n(&pending_teardowns, __ATOMIC_RELAXED);
            if (!sm) break;
            __atomic_store_n(&pending_teardowns, sm->next_teardown, __ATOMIC_RELEASE);
            sm->next_teardown = nullptr;
            td = std::move(sm->pending_td);
            sm->pending_td.sm = nullptr;
        }
        stub_finish_teardown(td, true);
    }
}

static void marshal_drain_teardowns_unwind(void *p)
{
    if (!p || tt_unwind_ending) return;
    tt::UnwindUndo retry(p, marshal_drain_teardowns_unwind);
    marshal_drain_teardowns();
    retry.end();
}

struct StubPinUndo { StubMgr *sm; pid_t tid; StubPinUndo *next_retired = nullptr; };
static StubPinUndo *retired_stub_pins = nullptr;
struct RevokeAptState {
    long apt = 0;
    std::vector<StubMgr *> clients;
    size_t client_idx = 0;
    std::vector<StubMgr *> targets;
    size_t target_idx = 0;
    bool targets_collected = false;
    RevokeAptState *next_retired = nullptr;
};
static RevokeAptState *retired_revoke_states = nullptr;
static void revoke_apt_retire(RevokeAptState *s)
{
    for (size_t i = s->client_idx; i < s->clients.size(); i++) s->clients[i]->release_cpp_deferred();
    s->client_idx = s->clients.size();
    for (size_t i = s->target_idx; i < s->targets.size(); i++) s->targets[i]->release_cpp_deferred();
    s->target_idx = s->targets.size();
    RevokeAptState *h = __atomic_load_n(&retired_revoke_states, __ATOMIC_RELAXED);
    do { s->next_retired = h; }
    while (!__atomic_compare_exchange_n(&retired_revoke_states, &h, s, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&marshal_retire_hook);
}
static void marshal_drain_retired()
{
    StubMgr::drain_retired();
    marshal_drain_retired_list<StubPinUndo, retired_stub_pins>();
    marshal_drain_retired_list<RevokeAptState, retired_revoke_states>();
}
static void stub_unpin_undo_cb(void *p)
{
    if (!p) return;
    StubPinUndo *u = static_cast<StubPinUndo *>(p);
    StubMgr *sm = u->sm;
    pid_t tid = u->tid;
    {
        StubPinUndo *h = __atomic_load_n(&retired_stub_pins, __ATOMIC_RELAXED);
        do { u->next_retired = h; }
        while (!__atomic_compare_exchange_n(&retired_stub_pins, &h, u, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&marshal_retire_hook);
    }
    {
        tt::PlainLock l(table_lock);
        sm->pinners.leave(tid);
        pthread_cond_broadcast(&table_cv);
        if (sm->pinners.idle() && sm->pending_td.sm && !sm->pending_td_queued) {
            sm->pending_td_queued = true;
            sm->next_teardown = __atomic_load_n(&pending_teardowns, __ATOMIC_RELAXED);
            __atomic_store_n(&pending_teardowns, sm, __ATOMIC_RELEASE);
        }
    }
    sm->release_cpp_deferred();
}

static bool stub_add_strong(StubMgr *sm)
{
    if (!sm) return false;
    if (sm->has_ec) {
        marshal_drain_retired();
        marshal_drain_teardowns();
    }
    StubPinUndo *pu = nullptr;
    bool call_ec = false;
    bool pinned = false;
    tt::IUnknown *id = nullptr;
    void *vtbl = nullptr;
    tt::UnwindUndo td_drain_u(nullptr, marshal_drain_teardowns_unwind);
    tt::UnwindUndo pin_u(nullptr, stub_unpin_undo_cb, true);
    {
        tt::SysvScopedLock l(table_lock);
        if (sm->disconnected) return false;
        if (sm->has_ec) {
            if (!tt::try_vec_grow(sm->pinners.tids, sm->pinners.tids.size() + 1)) return false;
            pu = new (std::nothrow) StubPinUndo{ sm, tt_current()->tid };
            if (!pu) return false;
        }
        sm->ext_strong_refs++;
        call_ec = sm->has_ec;
        id = sm->identity;
        vtbl = sm->orig_vtbl;
        if (call_ec) {
            sm->addref_cpp();
            sm->pinners.enter();
            td_drain_u.held((void *)1);
            pin_u.held(pu);
            pinned = true;
        }
    }
    if (call_ec) invoke_extconn(id, vtbl, true, false);
    if (pinned) {
        bool queued = false;
        {
            tt::SysvScopedLock l(table_lock);
            pin_u.end();
            td_drain_u.end();
            queued = stub_unpin_and_queue_locked(sm);
        }
        delete pu;
        if (queued) marshal_drain_teardown_for(sm, true);
        StubMgr::drain_retired();
    }
    return true;
}

static void stub_release_strong(StubMgr *sm, bool last_release_closes, bool async_teardown = false)
{
    if (!sm) return;
    marshal_drain_retired();
    marshal_drain_teardowns();
    StubPinUndo *pu = nullptr;
    bool call_ec = false;
    bool destroyed = false;
    bool pinned = false;
    bool queued_td = false;
    tt::IUnknown *id = nullptr;
    void *vtbl = nullptr;
    tt::UnwindUndo sm_u(nullptr, stub_release_cpp_unwind, true);
    tt::UnwindUndo td_drain_u(nullptr, marshal_drain_teardowns_unwind);
    tt::UnwindUndo pin_u(nullptr, stub_unpin_undo_cb, true);
    {
        tt::SysvScopedLock l(table_lock);
        sm->addref_cpp();
        sm_u.held(sm);
        if (!sm->disconnected) {
            if (sm->ext_strong_refs > 0) sm->ext_strong_refs--;
            call_ec = sm->has_ec;
            id = sm->identity;
            vtbl = sm->orig_vtbl;
            destroyed = !sm->disconnecting && (sm->ext_strong_refs == 0) &&
                        (sm->weak_refs == 0 || (last_release_closes && !sm->has_ec));
            if (call_ec && tt::try_vec_grow(sm->pinners.tids, sm->pinners.tids.size() + 1) &&
                (pu = new (std::nothrow) StubPinUndo{ sm, tt_current()->tid }) != nullptr) {
                sm->addref_cpp();
                sm->pinners.enter();
                td_drain_u.held((void *)1);
                pin_u.held(pu);
                pinned = true;
            } else if (call_ec) {
                call_ec = false; /* OOM: never invoke guest extconn without pinning identity */
            }
            if (destroyed) queued_td = stub_detach_or_defer_and_queue_locked(sm);
        }
    }
    if (call_ec) invoke_extconn(id, vtbl, false, last_release_closes);
    if (pinned) {
        bool queued_unpin = false;
        {
            tt::SysvScopedLock l(table_lock);
            pin_u.end();
            td_drain_u.end();
            queued_unpin = stub_unpin_and_queue_locked(sm);
        }
        delete pu;
        if (queued_unpin) marshal_drain_teardown_for(sm, destroyed ? async_teardown : true);
    } else if (queued_td) {
        marshal_drain_teardown_for(sm, async_teardown);
    }
    release_cpp_disarm(sm, sm_u);
    StubMgr::drain_retired();
}

static void stub_release_weak(StubMgr *sm)
{
    if (!sm) return;
    bool queued_td = false;
    tt::UnwindUndo sm_u(nullptr, stub_release_cpp_unwind, true);
    {
        tt::SysvScopedLock l(table_lock);
        sm->addref_cpp();
        sm_u.held(sm);
        if (!sm->disconnected) {
            if (sm->weak_refs > 0) sm->weak_refs--;
            if (!sm->disconnecting && sm->ext_strong_refs == 0 && sm->weak_refs == 0)
                queued_td = stub_detach_or_defer_and_queue_locked(sm);
        }
    }
    if (queued_td) marshal_drain_teardown_for(sm, false);
    release_cpp_disarm(sm, sm_u);
}

/* Pin `sm` under table_lock long enough to take an owned COM ref on `sm->identity` (caller must release). */
static tt::IUnknown *stub_acquire_identity(StubMgr *sm)
{
    marshal_drain_retired();
    marshal_drain_teardowns();
    if (!sm) return nullptr;
    StubPinUndo *pu = nullptr;
    tt::IUnknown *id = nullptr;
    void *vtbl = nullptr;
    tt::UnwindUndo td_drain_u(nullptr, marshal_drain_teardowns_unwind);
    tt::UnwindUndo pin_u(nullptr, stub_unpin_undo_cb, true);
    {
        tt::SysvScopedLock l(table_lock);
        if (sm->disconnected || !sm->identity) return nullptr;
        if (!tt::try_vec_grow(sm->pinners.tids, sm->pinners.tids.size() + 1)) return nullptr;
        pu = new (std::nothrow) StubPinUndo{ sm, tt_current()->tid };
        if (!pu) return nullptr;
        id = sm->identity;
        vtbl = sm->orig_vtbl;
        sm->addref_cpp();
        sm->pinners.enter();
        td_drain_u.held((void *)1);
        pin_u.held(pu);
    }
    tt::IUnknown *ret = nullptr;
    if (valid_vtbl_match(id, vtbl) && tt_probe_com_slots(id, { 1 }, false)) {
        { tt::AppCall app; id->AddRef(); }
        ret = id;
    }
    bool queued = false;
    tt::IUnknown *drop_ret = nullptr;
    {
        tt::SysvScopedLock l(table_lock);
        pin_u.end();
        td_drain_u.end();
        if (ret && sm->disconnected) {
            drop_ret = ret;
            ret = nullptr;
        }
        queued = stub_unpin_and_queue_locked(sm);
    }
    delete pu;
    if (drop_ret) safe_release(drop_ret);
    if (queued) marshal_drain_teardown_for(sm, true);
    StubMgr::drain_retired();
    return ret;
}

/* Query an interface on a live stub, cache it on the stub until disconnect, and return an OWNED (AddRef'd) pointer. */
static HRESULT stub_ensure_iface(StubMgr *sm, const GUID &iid, tt::IUnknown **out_owned)
{
    marshal_drain_retired();
    marshal_drain_teardowns();
    *out_owned = nullptr;
    if (!sm) return RPC_E_DISCONNECTED_M;
    StubPinUndo *pu = nullptr;
    tt::IUnknown *id = nullptr;
    tt::IUnknown *cached = nullptr;
    void *vtbl = nullptr;
    tt::UnwindUndo td_drain_u(nullptr, marshal_drain_teardowns_unwind);
    tt::UnwindUndo pin_u(nullptr, stub_unpin_undo_cb, true);
    {
        tt::SysvScopedLock l(table_lock);
        if (sm->disconnected) return RPC_E_DISCONNECTED_M;
        if (!tt::try_vec_grow(sm->pinners.tids, sm->pinners.tids.size() + 1)) return E_OUTOFMEMORY;
        pu = new (std::nothrow) StubPinUndo{ sm, tt_current()->tid };
        if (!pu) return E_OUTOFMEMORY;
        id = sm->identity;
        vtbl = sm->orig_vtbl;
        if (iid == IID_IUnknown) cached = sm->identity;
        else {
            for (const auto &it : sm->ifaces) if (it.iid == iid) { cached = it.ptr; break; }
        }
        sm->addref_cpp();
        sm->pinners.enter();
        td_drain_u.held((void *)1);
        pin_u.held(pu);
    }
    auto unpin_normal = [&]() {
        bool queued = false;
        {
            tt::SysvScopedLock l(table_lock);
            pin_u.end();
            td_drain_u.end();
            queued = stub_unpin_and_queue_locked(sm);
        }
        delete pu;
        if (queued) marshal_drain_teardown_for(sm, true);
        StubMgr::drain_retired();
    };
    if (cached) {
        HRESULT hr = RPC_E_DISCONNECTED_M;
        tt::IUnknown *drop_cached = nullptr;
        if (valid_vtbl_match(id, vtbl) && tt_probe_com_slots(cached, { 1 }, false)) {
            { tt::AppCall app; cached->AddRef(); }
            *out_owned = cached;
            hr = S_OK;
        }
        bool queued = false;
        {
            tt::SysvScopedLock l(table_lock);
            pin_u.end();
            td_drain_u.end();
            if (hr == S_OK && sm->disconnected) {
                drop_cached = cached;
                *out_owned = nullptr;
                hr = RPC_E_DISCONNECTED_M;
            }
            queued = stub_unpin_and_queue_locked(sm);
        }
        delete pu;
        if (drop_cached) safe_release(drop_cached);
        if (queued) marshal_drain_teardown_for(sm, true);
        StubMgr::drain_retired();
        return hr;
    }
    tt::IUnknown *got = nullptr;
    HRESULT hr = RPC_E_DISCONNECTED_M;
    if (valid_vtbl_match(id, vtbl) && tt_probe_com_slots(id, { 0 }, false)) {
        GUID giid = iid;
        tt::AppCall app;
        hr = id->QueryInterface(giid, (void **)&got);
    }
    if (hr < 0 || !got) {
        unpin_normal();
        return hr < 0 ? hr : E_NOINTERFACE;
    }
    if (!tt_probe_com_slots(got, { 1, 2 }, false)) {
        unpin_normal();
        return E_NOINTERFACE;
    }
    /* Take a second ref for caching while pinned; caller owns the other ref. */
    tt::UnwindUndo got_undo(got, [](void *p) { if (p) safe_release(static_cast<tt::IUnknown *>(p)); });
    { tt::AppCall app; got->AddRef(); }
    tt::IUnknown *drop_cache = nullptr;
    tt::IUnknown *drop_caller = nullptr;
    bool queued = false;
    {
        tt::SysvScopedLock l(table_lock);
        got_undo.end();
        pin_u.end();
        td_drain_u.end();
        if (sm->disconnected) {
            drop_cache = got;
            drop_caller = got;
            hr = RPC_E_DISCONNECTED_M;
        } else {
            bool found = false;
            for (const auto &it : sm->ifaces) {
                if (it.iid == iid) { drop_cache = got; found = true; break; }
            }
            if (!found) {
                if (tt::try_vec_grow(sm->ifaces, sm->ifaces.size() + 1))
                    sm->ifaces.push_back({ iid, got });
                else
                    drop_cache = got;
            }
            *out_owned = got;
        }
        queued = stub_unpin_and_queue_locked(sm);
    }
    delete pu;
    if (drop_cache) safe_release(drop_cache);
    if (drop_caller) safe_release(drop_caller);
    if (queued) marshal_drain_teardown_for(sm, true);
    StubMgr::drain_retired();
    return hr;
}
}   /* namespace */

/* Compatibility shims for external callers (orpc.cpp): invoke IExternalConnection without taking extra StubMgr refs. */
extern "C" void tt_extconn_acquire(tt::IUnknown *identity, const GUID &)
{
    if (identity) invoke_extconn(identity, nullptr, true, false);
}
extern "C" void tt_extconn_release(tt::IUnknown *identity, const GUID &)
{
    if (identity) invoke_extconn(identity, nullptr, false, true);
}
static bool valid_com_iface_ptr(const void *p);
WINAPI HRESULT tt_marshal_lock_object_external(tt::IUnknown *obj, BOOL lock, BOOL last_unlock_releases)
{
    if (!obj || !valid_com_iface_ptr(obj)) return E_INVALIDARG;
    long apt = tt_com_apartment();
    if (apt < 0) return CO_E_NOTINITIALIZED;
    tt::IUnknown *id = tt::com_identity(obj);
    if (!id) return E_INVALIDARG;
    if (lock) {
        tt::UnwindUndo sm_u(nullptr, stub_release_cpp_unwind, true);
        StubMgr *sm = stub_get_or_create(id, apt, &sm_u);
        if (!sm) return E_OUTOFMEMORY;
        stub_add_strong(sm);
        release_cpp_disarm(sm, sm_u);
        return S_OK;
    }
    StubMgr *sm = nullptr;
    tt::UnwindUndo sm_u(nullptr, stub_release_cpp_unwind, true);
    {
        tt::SysvScopedLock l(table_lock);
        sm = stub_find_by_id_locked(id);
        if (sm) { sm->addref_cpp(); sm_u.held(sm); }
    }
    if (sm) {
        stub_release_strong(sm, last_unlock_releases != FALSE);
        release_cpp_disarm(sm, sm_u);
    }
    return S_OK;
}

bool tt_marshal_lookup_registered_ps(const GUID &iid, GUID *clsid);
void tt_marshal_clear_registered_ps(long apt);
extern HRESULT tt_orpc_wrap_inproc(tt::IUnknown *itf, long src_apt, const GUID &iid, void **out);
extern HRESULT tt_orpc_export_class(tt::IUnknown *obj, const GUID &iid, DWORD dest, long apt, orpc::ObjRef *out, bool extconn = true, bool table = false);
extern HRESULT tt_urlmon_wrap_bsc_proxy(tt::IUnknown *itf, const GUID &iid, void **out);
namespace {
HRESULT wrap_iface_proxy(tt::IUnknown *raw, long src_apt, const GUID &iid, void **out);
HRESULT wrap_cross_apt_proxy_stub(StubMgr *sm, bool *adopted_strong, long src_apt, const GUID &iid, const GUID *handler_clsid, void **out);
HRESULT make_disconnected_proxy(long src_apt, const GUID &iid, void **out);

/* In-process IRpcChannelBuffer connecting a custom/ole32 IRpcProxyBuffer to its IRpcStubBuffer. */
class InprocChannelBuffer final : public IRpcChannelBuffer_ {
    LONG refs_ = 1;
    tt_marshal_ps::IRpcStubBuffer_m *stub_;
    long stub_apt_;
    bool disconnected_ = false;
    pthread_mutex_t bufs_lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_set<void *> alloc_bufs_;
public:
    InprocChannelBuffer(tt_marshal_ps::IRpcStubBuffer_m *stub, long stub_apt) : stub_(stub), stub_apt_(stub_apt)
    {
        if (stub_) stub_->AddRef();
    }
    ~InprocChannelBuffer()
    {
        for (void *b : alloc_bufs_) tt_heap_free(b);
        alloc_bufs_.clear();
        pthread_mutex_destroy(&bufs_lock_);
        marshal_release_on_apt(stub_, stub_apt_);
    }
    void mark_disconnected() { __atomic_store_n(&disconnected_, true, __ATOMIC_RELEASE); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IRpcChannelBuffer_m)
            return tt::com_publish(out, static_cast<IRpcChannelBuffer_ *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetBuffer(RPCOLEMESSAGE_ *msg, const GUID &) override
    {
        if (!msg || !tt_mem_writable(msg, sizeof(*msg))) return E_INVALIDARG;
        void *old = msg->Buffer;
        void *drop = nullptr;
        if (old) {
            tt::SysvScopedLock l(bufs_lock_);
            if (alloc_bufs_.erase(old) > 0) drop = old;
        }
        if (drop) tt_heap_free(drop);
        msg->Buffer = nullptr;
        size_t sz = msg->BufferLength ? msg->BufferLength : 16;
        void *buf = tt_heap_alloc(sz, true);
        if (!buf) return E_OUTOFMEMORY;
        bool ok = false;
        {
            tt::SysvScopedLock l(bufs_lock_);
            if (tt::try_hash_insert_probe(alloc_bufs_)) {
                alloc_bufs_.insert(buf);
                ok = true;
            }
        }
        if (!ok) { tt_heap_free(buf); return E_OUTOFMEMORY; }
        msg->Buffer = buf;
        return S_OK;
    }
    HRESULT WINAPI SendReceive(RPCOLEMESSAGE_ *msg, ULONG *status) override
    {
        if (!msg || !stub_) return RPC_E_DISCONNECTED_M;
        if (!tt_mem_writable(msg, sizeof(*msg))) return E_POINTER;
        if (status && !tt::com_poke_u32_ms(status, 0u)) return E_POINTER;
        if (__atomic_load_n(&disconnected_, __ATOMIC_ACQUIRE)) return CO_E_OBJNOTCONNECTED;
        return marshal_apt_invoke(stub_apt_, [&]() { return stub_->Invoke(msg, this); });
    }
    HRESULT WINAPI FreeBuffer(RPCOLEMESSAGE_ *msg) override
    {
        if (!msg) return S_OK;
        if (!tt_mem_writable(msg, sizeof(*msg))) return E_INVALIDARG;
        void *b = msg->Buffer;
        msg->Buffer = nullptr;
        if (b) {
            bool owned = false;
            { tt::SysvScopedLock l(bufs_lock_); owned = alloc_bufs_.erase(b) > 0; }
            if (owned) tt_heap_free(b);
        }
        return S_OK;
    }
    HRESULT WINAPI GetDestCtx(DWORD *ctx, void **pv) override
    {
        if ((ctx && !tt_mem_writable(ctx, sizeof(*ctx))) ||
            (pv && !tt_mem_writable(pv, sizeof(*pv))))
            return E_POINTER;
        if (ctx && !tt::com_poke_u32_ms(ctx, MSHCTX_INPROC)) return E_POINTER;
        if (pv && !tt::com_clear(pv)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI IsConnected() override { return (stub_ && !__atomic_load_n(&disconnected_, __ATOMIC_ACQUIRE)) ? S_OK : S_FALSE; }
};

static void *g_stdmarshal_vtbl = nullptr;
static void *g_proxymarshal_vtbl = nullptr;
static void *g_ftm_vtbl = nullptr;

class StdMarshal final : public tt::Com<StdMarshal, IMarshal_> {
    LONG own_refs_ = 1;
    tt::IUnknown *object_;   /* the marshalled object (null for an unmarshaller) */
    long apt_override_;
    bool from_proxy_;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<StdMarshal *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (tt::IUnknown *o = self->object_) {
                self->object_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                safe_release(o);
            }
            retry.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(StdMarshal *self) { destroy(self); }
public:
    explicit StdMarshal(tt::IUnknown *o, long apt_override = -1, bool from_proxy = false)
        : object_(nullptr), apt_override_(apt_override), from_proxy_(from_proxy)
    {
        if (!__atomic_load_n(&g_stdmarshal_vtbl, __ATOMIC_RELAXED))
            __atomic_store_n(&g_stdmarshal_vtbl, *(void *const *)static_cast<IMarshal_ *>(this), __ATOMIC_RELEASE);
        if (o && tt_probe_com_slots(o, { 1 }, false)) {
            { tt::AppCall app; o->AddRef(); }
            object_ = o;
        }
    }
    ~StdMarshal() { if (object_) safe_release(object_); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = qi(iid, out, { &IID_IMarshal_ });
        /* what CoAllowSetForegroundWindow gives for it (Windows 11, sweep169 marshaler_of_the_standard) */
        return hr == E_NOINTERFACE && *tt_refiid_ptr(iid) == orpc::IID_TitaniaInprocProxy ? E_INVALIDARG : hr;
    }
    HRESULT WINAPI GetUnmarshalClass(const GUID &, void *, DWORD, void *, DWORD, GUID *clsid) override
    {
        if (!clsid || !tt_poke_copy(clsid, &CLSID_StdMarshal_, sizeof(CLSID_StdMarshal_))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetMarshalSizeMax(const GUID &, void *, DWORD ctx, void *, DWORD, DWORD *size) override
    {
        if (!size) return E_POINTER;
        /* Windows 11 reports a fixed 216-byte in-process OBJREF bound (matching CoGetMarshalSizeMax). */
        DWORD sz = cross_process(ctx) ? (DWORD)(sizeof(ObjrefStdWire) + kRemoteWireBytes) : 216u;
        return tt::com_poke_u32_ms(size, sz) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI MarshalInterface(IStream_ *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags) override
    {
        return marshal_std(st, iid, pv ? (tt::IUnknown *)pv : object_, ctx, pvctx, flags, nullptr, false, false);
    }
    HRESULT marshal_std(IStream_ *st, const GUID &iid, tt::IUnknown *src, DWORD ctx, void *pvctx, DWORD flags,
                        tt::IUnknown *pre_itf, bool src_validated, bool trusted_mem_st)
    {
        if (!st || !src) return E_INVALIDARG;
        long cur_apt = tt_com_apartment();
        if (cur_apt < 0) return CO_E_NOTINITIALIZED;
        long apt = apt_override_ >= 0 ? apt_override_ : cur_apt;
        if (cross_process(ctx)) {
            RemoteData rd = { REMOTE_MAGIC, {} };
            bool extconn = !(flags & MSHLFLAGS_TABLEWEAK);
            bool table = (flags & (MSHLFLAGS_TABLESTRONG | MSHLFLAGS_TABLEWEAK)) != 0;
            HRESULT hr = (apt_override_ >= 0 && apt != kSyntheticHostStaApt)
                ? tt_orpc_export_class(src, iid, 0, apt, &rd.ref, extconn, table)
                : orpc::export_itf(src, iid, 0, &rd.ref, extconn, table);
            if (hr < 0) return hr;
            ObjrefStdWire w{};
            w.signature = OBJREF_SIGNATURE;
            w.flags = OBJREF_STANDARD;
            w.iid = iid;
            w.std.flags = 0;
            w.std.cPublicRefs = (flags & (MSHLFLAGS_TABLESTRONG | MSHLFLAGS_TABLEWEAK)) ? 0u : 5u;
            w.std.oxid = make_oxid((DWORD)getpid(), apt);
            w.std.oid = 0;
            w.sa.wNumEntries = (WORD)(kRemoteWireBytes / 2);
            w.sa.wSecurityOffset = 0;
            BYTE tail[kRemoteWireBytes] = {};
            memcpy(tail, &rd, sizeof rd);
            hr = write_all(st, &w, sizeof w);
            if (hr >= 0) hr = write_all(st, tail, (ULONG)sizeof tail);
            if (hr < 0) orpc::drop_ref(rd.ref);
            else tt_com_mark_security_initialized();
            return hr;
        }
        if (apt > 0 && apt == cur_apt) orpc::prepare_apartment();
        if (!src_validated && !tt_probe_com_slots(src, { 0 })) return E_INVALIDARG;
        tt::IUnknown *id = nullptr;
        GUID handler_clsid{};
        bool has_handler = false;
        bool ps_found = false;
        HRESULT hr = S_OK;
        auto resolve_id_and_ps = [&](tt::IUnknown *itf_p) -> HRESULT {
            if (itf_p != src && !tt_probe_com_slots(itf_p, { 0 })) return E_INVALIDARG;
            if (iid == IID_IUnknown) {
                id = itf_p;
            } else {
                tt::IUnknown *u = nullptr;
                GUID giid_unk = IID_IUnknown;
                HRESULT uhr;
                { tt::AppCall app; uhr = itf_p->QueryInterface(giid_unk, (void **)&u); }
                if (uhr >= 0 && u) {
                    id = u;
                    safe_release(u);
                }
            }
            /* Check IStdMarshalInfo for OBJREF_HANDLER */
            {
                IStdMarshalInfo_m *smi = nullptr;
                GUID giid_smi = IID_IStdMarshalInfo_m;
                HRESULT shr;
                { tt::AppCall app; shr = src->QueryInterface(giid_smi, (void **)&smi); }
                if (shr >= 0 && smi) {
                    tt::UnwindUndo smi_undo(smi, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
                    if (tt_probe_com_slots(smi, { 3 })) {
                        GUID hclsid{};
                        HRESULT ghr;
                        { tt::AppCall app; ghr = smi->GetClassForHandler(ctx, pvctx, &hclsid); }
                        if (ghr == S_OK && !(hclsid == GUID{})) {
                            handler_clsid = hclsid;
                            has_handler = true;
                        }
                    }
                    smi_undo.end();
                    safe_release(smi);
                }
            }
            /* Check custom PSClsid once per (stub, iid) if caller registered one before CoMarshalInterface */
            GUID ps_clsid{};
            if (::tt_marshal_lookup_registered_ps(iid, &ps_clsid)) {
                ps_found = true;
                bool already = false;
                {
                    tt::SysvScopedLock l(table_lock);
                    if (StubMgr *ex = stub_find_by_id_locked(id)) {
                        for (const GUID &g : ex->ps_created_iids) if (g == iid) { already = true; break; }
                    }
                }
                if (!already) {
                    typedef HRESULT (WINAPI *cgco_t)(const GUID *, DWORD, void *, const GUID *, void **);
                    static const GUID IID_IPSFactoryBuffer_loc = { 0xD5F569D0, 0x593B, 0x101A, { 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A } };
                    cgco_t cgco = (cgco_t)MARSHAL_BUILTIN("ole32", "CoGetClassObject");
                    tt_marshal_ps::IPSFactoryBuffer_m *ps = nullptr;
                    if (cgco && cgco(&ps_clsid, 1 /* CLSCTX_INPROC_SERVER */, nullptr, &IID_IPSFactoryBuffer_loc, (void **)&ps) >= 0 && ps) {
                        tt::UnwindUndo ps_undo(ps, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
                        tt::IUnknown *stub = nullptr;
                        HRESULT shr = E_INVALIDARG;
                        if (tt_probe_com_slots(ps, { 4 })) {
                            GUID giid = iid;
                            tt::AppCall app;
                            shr = ps->CreateStub(giid, id ? id : itf_p, (void **)&stub);
                        }
                        if (shr >= 0 && stub) safe_release(stub);
                        ps_undo.end();
                        safe_release(ps);
                        if (shr < 0) return shr;
                    }
                }
            }
            return S_OK;
        };
        if (pre_itf) {
            hr = resolve_id_and_ps(pre_itf);
            if (hr < 0) return hr;
        } else {
            tt::IUnknown *itf = nullptr;
            GUID giid = iid;
            { tt::AppCall app; hr = src->QueryInterface(giid, (void **)&itf); }
            if (hr < 0 || !itf) return hr < 0 ? hr : E_NOINTERFACE;
            tt::UnwindUndo itf_undo(itf, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
            hr = resolve_id_and_ps(itf);
            itf_undo.end();
            safe_release(itf);
            if (hr < 0) return hr;
        }
        if (!id) return (HRESULT)0x8000FFFF /* E_UNEXPECTED */;
        tt::UnwindUndo sm_undo(nullptr, stub_release_cpp_unwind, true);
        StubMgr *sm = stub_get_or_create(id, apt, &sm_undo);
        if (!sm) return E_OUTOFMEMORY;
        bool strong = !(flags & MSHLFLAGS_TABLEWEAK);
        bool add_weak = !strong && !from_proxy_; /* Marshaling a client proxy TABLEWEAK does not add a server weak ref (marshal.c:1170) */
        struct EntryGuard {
            StubMgr *sm;
            uint64_t cookie;
            bool strong;
            bool add_weak;
            void rollback() const
            {
                bool drop_strong = false;
                {
                    tt::SysvScopedLock l(table_lock);
                    if (Entry *e = table_find(cookie)) {
                        if (e->flags == MSHLFLAGS_NORMAL && e->marshals > 1) e->marshals--;
                        else { table_erase(e); drop_strong = strong; }
                    }
                }
                if (drop_strong) stub_release_strong(sm, true);
                else if (add_weak) stub_release_weak(sm);
            }
        };
        bool need_ec_pin = strong && sm->has_ec;
        if (need_ec_pin) {
            marshal_drain_retired();
            marshal_drain_teardowns();
        }
        EntryGuard *eg = (!trusted_mem_st || need_ec_pin) ? new (std::nothrow) EntryGuard{ sm, 0, strong, add_weak } : nullptr;
        if ((!trusted_mem_st || need_ec_pin) && !eg) {
            release_cpp_disarm(sm, sm_undo);
            return E_OUTOFMEMORY;
        }
        StubPinUndo *pu = nullptr;
        uint64_t cookie = 0;
        bool disc = false;
        bool oom = false;
        bool reused = false;
        bool call_ec = false;
        bool pinned = false;
        tt::IUnknown *ec_id = nullptr;
        void *ec_vtbl = nullptr;
        tt::UnwindUndo entry_undo(nullptr, [](void *p) {
            if (!p) return;
            auto *g = static_cast<EntryGuard *>(p);
            g->rollback();
            delete g;
        });
        tt::UnwindUndo td_drain_u(nullptr, marshal_drain_teardowns_unwind);
        tt::UnwindUndo pin_u(nullptr, stub_unpin_undo_cb, true);
        {
            tt::SysvScopedLock l(table_lock);
            if (sm->disconnected) {
                disc = true;
            } else {
                if (flags == MSHLFLAGS_NORMAL) {
                    for (Entry *e : sm->entries[0]) {
                        if (e->iid == iid && e->apt == apt) {
                            cookie = e->cookie;
                            reused = true;
                            break;
                        }
                    }
                }
                bool has_ps = !ps_found;
                if (ps_found) {
                    for (const GUID &g : sm->ps_created_iids) if (g == iid) { has_ps = true; break; }
                }
                auto &ent_list = sm->entries[flags != MSHLFLAGS_NORMAL];
                if ((!reused && (!tt::try_hash_insert_probe(table) ||
                                 !tt::try_vec_grow(ent_list, ent_list.size() + 1))) ||
                    (!has_ps && !tt::try_vec_grow(sm->ps_created_iids, sm->ps_created_iids.size() + 1)) ||
                    (!reused && need_ec_pin &&
                     (!tt::try_vec_grow(sm->pinners.tids, sm->pinners.tids.size() + 1) ||
                      !(pu = new (std::nothrow) StubPinUndo{ sm, tt_current()->tid })))) {
                    oom = true;
                } else {
                    if (!has_ps) sm->ps_created_iids.push_back(iid);
                    if (add_weak) sm->weak_refs++;
                    if (reused) {
                        if (Entry *e = table_find(cookie)) e->marshals++;
                    } else {
                        cookie = next_cookie++;
                        table_push({ cookie, sm, iid, flags, apt, 1 });
                        if (strong) {
                            sm->ext_strong_refs++;
                            call_ec = sm->has_ec;
                            ec_id = sm->identity;
                            ec_vtbl = sm->orig_vtbl;
                            if (call_ec) {
                                sm->addref_cpp();
                                sm->pinners.enter();
                                td_drain_u.held((void *)1);
                                pin_u.held(pu);
                                pinned = true;
                            }
                        }
                    }
                    if (eg) {
                        eg->cookie = cookie;
                        entry_undo.held(eg);
                    }
                }
            }
        }
        if (disc || oom) {
            bool del_sm = false;
            {
                tt::NoStop ns;
                entry_undo.end();
                sm_undo.end();
                del_sm = sm->dec_cpp();
            }
            delete eg;
            if (del_sm) delete sm;
            return disc ? CO_E_OBJNOTCONNECTED : E_OUTOFMEMORY;
        }
        StdObjRefWire std_ref{};
        std_ref.flags = 0;
        std_ref.cPublicRefs = (flags & (MSHLFLAGS_TABLESTRONG | MSHLFLAGS_TABLEWEAK)) ? 0u : 5u;
        std_ref.oxid = make_oxid((DWORD)getpid(), apt);
        std_ref.oid = sm->oid;
        std_ref.ipid = make_ipid(cookie, flags, (DWORD)getpid());
        auto write_objref = [&]() -> HRESULT {
            if (has_handler) {
                ObjrefHandlerWire hw{};
                hw.signature = OBJREF_SIGNATURE;
                hw.flags = OBJREF_HANDLER;
                hw.iid = iid;
                hw.std = std_ref;
                hw.clsid = handler_clsid;
                return write_all(st, &hw, sizeof hw, trusted_mem_st);
            }
            ObjrefStdWire sw{};
            sw.signature = OBJREF_SIGNATURE;
            sw.flags = OBJREF_STANDARD;
            sw.iid = iid;
            sw.std = std_ref;
            return write_all(st, &sw, sizeof sw, trusted_mem_st);
        };
        if (call_ec) {
            invoke_extconn(ec_id, ec_vtbl, true, false);
            if (pinned) {
                bool queued = false;
                {
                    tt::SysvScopedLock l(table_lock);
                    pin_u.end();
                    td_drain_u.end();
                    queued = stub_unpin_and_queue_locked(sm);
                }
                delete pu;
                if (queued) marshal_drain_teardown_for(sm, true);
            }
        }
        hr = write_objref();
        entry_undo.end();
        if (hr < 0) {
            if (eg) eg->rollback();
            else EntryGuard{ sm, cookie, strong, add_weak }.rollback();
        }
        delete eg;
        release_cpp_disarm(sm, sm_undo);
        StubMgr::drain_retired();
        if (hr >= 0) tt_com_mark_security_initialized();
        return hr;
    }
    HRESULT unmarshal_std_tail(IStream_ *st, const ObjrefHeader &hdr, const GUID &req_iid, void **out)
    {
        StdObjRefWire std_ref{};
        GUID handler_clsid{};
        DualStringArrayEmpty sa{};
        bool has_handler = (hdr.flags == OBJREF_HANDLER);
        HRESULT hr;
        if (has_handler) {
            #pragma pack(push, 4)
            struct { StdObjRefWire std_ref; GUID handler_clsid; DualStringArrayEmpty sa; } tail{};
            #pragma pack(pop)
            static_assert(sizeof(tail) == 60, "OBJREF_HANDLER tail wire size");
            hr = read_all(st, &tail, sizeof tail);
            if (hr < 0) return hr;
            std_ref = tail.std_ref;
            handler_clsid = tail.handler_clsid;
            sa = tail.sa;
        } else {
            #pragma pack(push, 4)
            struct { StdObjRefWire std_ref; DualStringArrayEmpty sa; } tail{};
            #pragma pack(pop)
            static_assert(sizeof(tail) == 44, "OBJREF_STANDARD tail wire size");
            hr = read_all(st, &tail, sizeof tail);
            if (hr < 0) return hr;
            std_ref = tail.std_ref;
            sa = tail.sa;
        }
        GUID target_iid = (req_iid == GUID{}) ? hdr.iid : req_iid;
        if (sa.wNumEntries > 0) {
            size_t extra = (size_t)sa.wNumEntries * 2;
            tt::BoxVec<BYTE> buf_box;
            if (!buf_box.v || !tt::try_vec_grow(*buf_box.v, extra)) return E_OUTOFMEMORY;
            buf_box.v->resize(extra);
            hr = read_all(st, buf_box.v->data(), (ULONG)extra);
            if (hr < 0) return hr;
            if (extra >= sizeof(RemoteData)) {
                RemoteData rd{};
                memcpy(&rd, buf_box.v->data(), sizeof rd);
                if (rd.magic == REMOTE_MAGIC) {
                    hr = orpc::import_itf(rd.ref, target_iid, out);
                    if (hr >= 0) tt_com_mark_security_initialized();
                    return hr;
                }
            }
            return CO_E_OBJNOTCONNECTED;
        }
        uint64_t cookie = 0;
        DWORD mflags = 0, pid = 0;
        if (!decode_ipid(std_ref.ipid, &cookie, &mflags, &pid) || pid != (DWORD)getpid() || oxid_pid(std_ref.oxid) != (DWORD)getpid())
            return CO_E_OBJNOTCONNECTED;
        long src_apt = oxid_apt(std_ref.oxid);
        long dst_apt = tt_com_apartment();
        bool normal = !(mflags & (MSHLFLAGS_TABLESTRONG | MSHLFLAGS_TABLEWEAK));
        bool weak = (mflags & MSHLFLAGS_TABLEWEAK) != 0;
        StubMgr *sm = nullptr;
        bool adopted_strong = false;
        bool pinned = false;
        bool was_disconnected = false;
        bool oom = false;
        StubPinUndo *pu = nullptr;
        marshal_drain_retired();
        marshal_drain_teardowns();
        tt::UnwindUndo sm_u(nullptr, stub_release_cpp_unwind, true);
        tt::UnwindUndo td_drain_u(nullptr, marshal_drain_teardowns_unwind);
        tt::UnwindUndo pin_u(nullptr, stub_unpin_undo_cb, true);
        {
            tt::SysvScopedLock l(table_lock);
            if (weak) {
                /* TABLEWEAK looks up the live StubMgr by OID even if CoReleaseMarshalData already ran (marshal.c:2138). */
                sm = stub_find_by_oid_locked(std_ref.oid);
                if (sm) {
                    if (!tt::try_vec_grow(sm->pinners.tids, sm->pinners.tids.size() + 1) ||
                        !(pu = new (std::nothrow) StubPinUndo{ sm, tt_current()->tid })) {
                        sm = nullptr;
                        oom = true;
                    } else {
                        sm->addref_cpp();
                        sm_u.held(sm);
                        sm->addref_cpp();
                        sm->pinners.enter();
                        td_drain_u.held((void *)1);
                        pin_u.held(pu);
                        pinned = true;
                    }
                }
            } else {
                if (Entry *e = table_find(cookie)) {
                    sm = e->stub;
                    sm->addref_cpp();
                    sm_u.held(sm);
                    if (normal) {
                        if (e->marshals > 1) e->marshals--;
                        else {
                            table_erase(e);
                            adopted_strong = true;
                        }
                    }
                }
            }
            if (!sm && !oom) was_disconnected = disc_oids.count(std_ref.oid) != 0;
        }
        if (oom) return E_OUTOFMEMORY;
        auto unpin_sm = [&]() {
            if (!pinned) return;
            bool queued = false;
            {
                tt::SysvScopedLock l(table_lock);
                pin_u.end();
                td_drain_u.end();
                queued = stub_unpin_and_queue_locked(sm);
                pinned = false;
            }
            delete pu;
            pu = nullptr;
            if (queued) marshal_drain_teardown_for(sm, true);
        };
        if (!sm) {
            if (!normal) return (was_disconnected && src_apt == dst_apt) ? CO_E_OBJNOTCONNECTED : CO_E_OBJNOTREG;
            if (src_apt >= 0 && dst_apt >= 0 && src_apt != dst_apt) {
                hr = make_disconnected_proxy(src_apt, target_iid, out);
                if (hr >= 0) tt_com_mark_security_initialized();
                return hr;
            }
            return CO_E_OBJNOTCONNECTED;
        }
        if (src_apt == dst_apt) {
            tt::UnwindUndo strong_u(adopted_strong ? sm : nullptr, [](void *p) {
                if (p) stub_release_strong(static_cast<StubMgr *>(p), false);
            });
            tt::IUnknown *owned = nullptr;
            hr = stub_ensure_iface(sm, target_iid, &owned);
            if (hr >= 0 && owned) {
                if (!tt::com_poke_ptr_ms(out, owned)) {
                    safe_release(owned);
                    hr = E_POINTER;
                }
            }
            strong_u.end();
            if (adopted_strong) stub_release_strong(sm, false);
            unpin_sm();
            release_cpp_disarm(sm, sm_u);
            StubMgr::drain_retired();
            if (hr >= 0) tt_com_mark_security_initialized();
            return hr;
        }
        /* For weak cross-apt unmarshal, take an owned identity ref (keeping the guest object alive)
         * and acquire the proxy's strong ref while pinned, then UNPIN before wrap_cross_apt_proxy_stub
         * so the stub is not kept pinned while handler/PS creation re-enters the server STA. */
        tt::IUnknown *weak_id_ref = nullptr;
        tt::UnwindUndo wid_u(nullptr, [](void *p) { if (p) safe_release(static_cast<tt::IUnknown *>(p)); });
        if (weak) {
            if (valid_vtbl_match(sm->identity, sm->orig_vtbl) && tt_probe_com_slots(sm->identity, { 1 }, false)) {
                { tt::AppCall app; sm->identity->AddRef(); }
                weak_id_ref = sm->identity;
                wid_u.held(weak_id_ref);
            }
            if (!adopted_strong && (has_handler || target_iid == IID_IUnknown || target_iid == IID_IClassFactory_m))
                adopted_strong = stub_add_strong(sm);
            unpin_sm();
        }
        hr = wrap_cross_apt_proxy_stub(sm, &adopted_strong, src_apt, target_iid, has_handler ? &handler_clsid : nullptr, out);
        if (hr < 0 && adopted_strong) stub_release_strong(sm, true);
        wid_u.end();
        if (weak_id_ref) safe_release(weak_id_ref);
        release_cpp_disarm(sm, sm_u);
        StubMgr::drain_retired();
        if (hr >= 0) tt_com_mark_security_initialized();
        return hr;
    }
    HRESULT release_std_tail(IStream_ *st, const ObjrefHeader &hdr)
    {
        StdObjRefWire std_ref{};
        DualStringArrayEmpty sa{};
        HRESULT hr;
        if (hdr.flags == OBJREF_HANDLER) {
            #pragma pack(push, 4)
            struct { StdObjRefWire std_ref; GUID skip; DualStringArrayEmpty sa; } tail{};
            #pragma pack(pop)
            static_assert(sizeof(tail) == 60, "OBJREF_HANDLER tail wire size");
            hr = read_all(st, &tail, sizeof tail);
            if (hr < 0) return hr;
            std_ref = tail.std_ref;
            sa = tail.sa;
        } else {
            #pragma pack(push, 4)
            struct { StdObjRefWire std_ref; DualStringArrayEmpty sa; } tail{};
            #pragma pack(pop)
            static_assert(sizeof(tail) == 44, "OBJREF_STANDARD tail wire size");
            hr = read_all(st, &tail, sizeof tail);
            if (hr < 0) return hr;
            std_ref = tail.std_ref;
            sa = tail.sa;
        }
        if (sa.wNumEntries > 0) {
            size_t extra = (size_t)sa.wNumEntries * 2;
            tt::BoxVec<BYTE> buf_box;
            if (!buf_box.v || !tt::try_vec_grow(*buf_box.v, extra)) return E_OUTOFMEMORY;
            buf_box.v->resize(extra);
            hr = read_all(st, buf_box.v->data(), (ULONG)extra);
            if (hr < 0) return hr;
            if (extra >= sizeof(RemoteData)) {
                RemoteData rd{};
                memcpy(&rd, buf_box.v->data(), sizeof rd);
                if (rd.magic == REMOTE_MAGIC) { orpc::drop_ref(rd.ref); return S_OK; }
            }
            return CO_E_OBJNOTCONNECTED;
        }
        uint64_t cookie = 0;
        DWORD mflags = 0, pid = 0;
        if (!decode_ipid(std_ref.ipid, &cookie, &mflags, &pid) || pid != (DWORD)getpid())
            return CO_E_OBJNOTCONNECTED;
        StubMgr *sm = nullptr;
        DWORD entry_flags = 0;
        bool drop_ref = false;
        tt::UnwindUndo sm_u(nullptr, stub_release_cpp_unwind, true);
        {
            tt::SysvScopedLock l(table_lock);
            Entry *e = table_find(cookie);
            if (!e) return S_OK; /* Windows: already-released or disconnected marshal data succeeds */
            entry_flags = e->flags;
            sm = e->stub;
            sm->addref_cpp();
            sm_u.held(sm);
            if (e->flags == MSHLFLAGS_NORMAL && e->marshals > 1) e->marshals--;
            else {
                table_erase(e);
                drop_ref = true;
            }
        }
        if (drop_ref) {
            if (entry_flags & MSHLFLAGS_TABLEWEAK) stub_release_weak(sm);
            else stub_release_strong(sm, true);
        }
        release_cpp_disarm(sm, sm_u);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP UnmarshalInterface(IStream_ *st, const GUID &iid, void **out) override
    {
        if (!st || !out) return E_INVALIDARG;
        if (!tt::com_clear(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        GUID local_iid = *piid;
        ObjrefHeader hdr{};
        HRESULT hr = read_all(st, &hdr, sizeof hdr);
        if (hr < 0) return hr;
        if (hdr.signature != OBJREF_SIGNATURE || (hdr.flags != OBJREF_STANDARD && hdr.flags != OBJREF_HANDLER))
            return RPC_E_INVALID_OBJREF;
        return unmarshal_std_tail(st, hdr, local_iid, out);
    }
    HRESULT WINAPI TT_NOSP ReleaseMarshalData(IStream_ *st) override
    {
        if (!st) return E_INVALIDARG;
        ObjrefHeader hdr{};
        HRESULT hr = read_all(st, &hdr, sizeof hdr);
        if (hr < 0) return hr;
        if (hdr.signature != OBJREF_SIGNATURE || (hdr.flags != OBJREF_STANDARD && hdr.flags != OBJREF_HANDLER))
            return RPC_E_INVALID_OBJREF;
        return release_std_tail(st, hdr);
    }
    HRESULT WINAPI DisconnectObject(DWORD) override;
};

/* Cross-apartment in-process proxy manager exposing IUnknown, IClassFactory, IMarshal, IClientSecurity, IMultiQI, plus optional handler / custom PS proxies */
struct InprocProxyManager {
    struct PsBinding {
        GUID iid;
        tt_marshal_ps::IRpcProxyBuffer_m *proxy_buf;
        tt_marshal_ps::IRpcStubBuffer_m *stub_buf;
        InprocChannelBuffer *chan;
        void *iface_ptr;
    };
    struct Unk final : tt::IUnknown {
        InprocProxyManager *m;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { if (!out) return E_POINTER; return m->qi(iid, out); }
        ULONG WINAPI AddRef() override { return m->addref(); }
        ULONG WINAPI __attribute__((no_stack_protector)) Release() override { return m->release(); }
    } unk;
    struct Cf final : IClassFactory_m {
        InprocProxyManager *m;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { if (!out) return E_POINTER; return m->qi(iid, out); }
        ULONG WINAPI AddRef() override { return m->addref(); }
        ULONG WINAPI __attribute__((no_stack_protector)) Release() override { return m->release(); }
        HRESULT check_call_state(IClassFactory_m **out_cf)
        {
            if (m->rpc_disconnected) return RPC_E_DISCONNECTED_M;
            if (__atomic_load_n(&m->disconnected, __ATOMIC_ACQUIRE)) return CO_E_OBJNOTCONNECTED;
            long cur = tt_com_apartment();
            if (cur < 0) return CO_E_NOTINITIALIZED;
            if (m->dst_apt >= 0 && cur != m->dst_apt) return RPC_E_WRONG_THREAD_M;
            if (!m->stub) return RPC_E_DISCONNECTED_M;
            {
                tt::SysvScopedLock l(table_lock);
                if (m->stub->disconnected) return RPC_E_DISCONNECTED_M;
            }
            if (cur > 0 && m->src_apt != cur && tt_com_in_input_sync_call())
                return RPC_E_CANTCALLOUT_ININPUTSYNCCALL_M;
            tt::IUnknown *raw = nullptr;
            HRESULT hr = stub_ensure_iface(m->stub, IID_IClassFactory_m, &raw);
            if (hr < 0 || !raw) return hr < 0 ? hr : E_NOINTERFACE;
            *out_cf = static_cast<IClassFactory_m *>(raw);
            return S_OK;
        }
        template <typename Fn>
        HRESULT call_with_sta_and_filter(IClassFactory_m *cf_t, WORD method, Fn &&fn)
        {
            long cur = tt_com_apartment();
            if (m->src_apt <= 0 || m->src_apt == kSyntheticHostStaApt || cur == m->src_apt)
                return marshal_apt_invoke((long)m->src_apt, [&]() { return fn(cf_t); });
            DWORD caller_tid = tt_win_id(cur > 0 ? (uint32_t)cur : 0);
            DWORD callee_tid = tt_win_id((uint32_t)m->src_apt);
            uint64_t t0 = tt_monotonic_100ns();
            for (int attempt = 0; attempt < 64; attempt++) {
                struct CallCtx {
                    IClassFactory_m *cf;
                    WORD method;
                    DWORD caller_tid;
                    Fn *fn;
                    DWORD servercall;
                    HRESULT hr;
                    tt::IUnknown *ei;
                };
                CallCtx ctx = { cf_t, method, caller_tid, &fn, 0 /* SERVERCALL_ISHANDLED */, S_OK, nullptr };
                HRESULT chr = orpc::call_sta(m->src_apt, [](void *p) {
                    auto *c = static_cast<CallCtx *>(p);
                    if (tt::IUnknown *mf_u = tt_com_current_message_filter()) {
                        auto *mf = static_cast<IMessageFilter_m *>(mf_u);
                        INTERFACEINFO_m info = { c->cf, IID_IClassFactory_m, c->method };
                        DWORD sc = 0 /* SERVERCALL_ISHANDLED */;
                        if (tt_probe_com_slots(mf, { 3 }, false)) {
                            tt::AppCall app;
                            sc = mf->HandleInComingCall(1 /* CALLTYPE_TOPLEVEL */, (HANDLE)(uintptr_t)c->caller_tid, 0, &info);
                        }
                        if (sc == 1 /* SERVERCALL_REJECTED */ || sc == 2 /* SERVERCALL_RETRYLATER */) {
                            c->servercall = sc;
                            return;
                        }
                    }
                    tt::IUnknown *saved = tt_com_ei_take();
                    DWORD code = 0;
                    bool ok = tt_seh_guard([](void *q) { auto *x = static_cast<CallCtx *>(q); tt::AppCall app; x->hr = (*x->fn)(x->cf); },
                                           c, tt_com_seh_filter, nullptr, &code);
                    c->ei = tt_com_ei_take();
                    tt_com_ei_set(saved);
                    if (saved) safe_release(saved);
                    if (!ok) {
                        if (c->ei) { safe_release(c->ei); c->ei = nullptr; }
                        c->hr = tt_com_seh_hresult(code);
                    }
                }, &ctx);
                if (chr < 0) {
                    tt_com_ei_set(nullptr);
                    if (ctx.ei) safe_release(ctx.ei);
                    return chr;
                }
                if (ctx.servercall == 0) {
                    tt_com_ei_set(ctx.ei);
                    if (ctx.ei) safe_release(ctx.ei);
                    return ctx.hr;
                }
                if (ctx.ei) safe_release(ctx.ei);
                DWORD elapsed = (DWORD)((tt_monotonic_100ns() - t0) / 10000);
                if (tt::IUnknown *cmf_u = tt_com_current_message_filter()) {
                    auto *cmf = static_cast<IMessageFilter_m *>(cmf_u);
                    DWORD act = 0xFFFFFFFFu;
                    if (tt_probe_com_slots(cmf, { 4 }, false)) {
                        tt::AppCall app;
                        act = cmf->RetryRejectedCall((HANDLE)(uintptr_t)callee_tid, elapsed, ctx.servercall);
                    }
                    if (act == 0xFFFFFFFFu) return RPC_E_CALL_REJECTED_M;
                    if (act >= 100) {
                        auto slp = (void (WINAPI *)(DWORD))MARSHAL_BUILTIN("kernel32", "Sleep");
                        if (slp) slp(act > 1000 ? 1000 : act);
                    }
                    continue;
                }
                if (ctx.servercall == 1 /* SERVERCALL_REJECTED */) return RPC_E_CALL_REJECTED_M;
                auto slp = (void (WINAPI *)(DWORD))MARSHAL_BUILTIN("kernel32", "Sleep");
                if (slp) slp(10);
            }
            return RPC_E_CALL_REJECTED_M;
        }
        HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
        {
            if (out && !tt::com_clear(out)) return E_POINTER;
            IClassFactory_m *cf_t = nullptr;
            HRESULT hr = check_call_state(&cf_t);
            if (hr < 0) return hr;
            const GUID *piid = tt_refiid_ptr(iid);
            if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { safe_release(cf_t); return E_INVALIDARG; }
            GUID local_iid = *piid;
            hr = call_with_sta_and_filter(cf_t, 3, [&](IClassFactory_m *t) {
                return t->CreateInstance(outer, local_iid, out);
            });
            safe_release(cf_t);
            return hr;
        }
        HRESULT WINAPI LockServer(BOOL lock) override
        {
            IClassFactory_m *cf_t = nullptr;
            HRESULT hr = check_call_state(&cf_t);
            if (hr < 0) return hr;
            hr = call_with_sta_and_filter(cf_t, 4, [&](IClassFactory_m *t) {
                return t->LockServer(lock);
            });
            safe_release(cf_t);
            return hr;
        }
    } cf;
    struct Marshal final : IMarshal_ {
        InprocProxyManager *m;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { if (!out) return E_POINTER; return m->qi(iid, out); }
        ULONG WINAPI AddRef() override { return m->addref(); }
        ULONG WINAPI __attribute__((no_stack_protector)) Release() override { return m->release(); }
        HRESULT WINAPI GetUnmarshalClass(const GUID &, void *, DWORD, void *, DWORD, GUID *clsid) override
        {
            if (!clsid || !tt_mem_writable(clsid, sizeof(*clsid)) ||
                !tt_poke_copy(clsid, &CLSID_StdMarshal_, sizeof(*clsid)))
                return E_POINTER;
            return S_OK;
        }
        HRESULT WINAPI TT_NOSP GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size) override
        {
            StdMarshal sm(nullptr, m->src_apt);
            return sm.GetMarshalSizeMax(iid, pv, ctx, pvctx, flags, size);
        }
        HRESULT WINAPI MarshalInterface(IStream_ *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags) override
        {
            if (m->rpc_disconnected || __atomic_load_n(&m->disconnected, __ATOMIC_ACQUIRE))
                return CO_E_OBJNOTCONNECTED;
            tt::SelfPin<Unk> pin(&m->unk);
            tt::IUnknown *id = m->stub_identity_ref();
            if (!id && m->stub) return CO_E_OBJNOTCONNECTED;
            tt::UnwindUndo id_undo(id, [](void *p) { if (p) safe_release(static_cast<tt::IUnknown *>(p)); });
            StdMarshal sm(nullptr, m->src_apt, true);
            void *fwd = m->forward_pv(pv, id);
            HRESULT hr = sm.marshal_std(st, iid, (tt::IUnknown *)fwd, ctx, pvctx, flags,
                                        (fwd && fwd == id && iid == IID_IUnknown) ? id : nullptr, false, false);
            id_undo.end();
            if (id) safe_release(id);
            return hr;
        }
        HRESULT WINAPI TT_NOSP UnmarshalInterface(IStream_ *st, const GUID &iid, void **out) override
        {
            StdMarshal sm(nullptr);
            return sm.UnmarshalInterface(st, iid, out);
        }
        HRESULT WINAPI TT_NOSP ReleaseMarshalData(IStream_ *st) override
        {
            StdMarshal sm(nullptr);
            return sm.ReleaseMarshalData(st);
        }
        HRESULT WINAPI DisconnectObject(DWORD r) override
        {
            tt::SelfPin<Unk> pin(&m->unk);
            tt::IUnknown *id = m->stub_identity_ref();
            tt::UnwindUndo id_undo(id, [](void *p) { if (p) safe_release(static_cast<tt::IUnknown *>(p)); });
            StdMarshal sm(id, m->src_apt);
            HRESULT hr = sm.DisconnectObject(r);
            id_undo.end();
            if (id) safe_release(id);
            return hr;
        }
    } marshal;
    struct CliSec final : IClientSecurity_m {
        InprocProxyManager *m;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { if (!out) return E_POINTER; return m->qi(iid, out); }
        ULONG WINAPI AddRef() override { return m->addref(); }
        ULONG WINAPI __attribute__((no_stack_protector)) Release() override { return m->release(); }
        HRESULT WINAPI QueryBlanket(tt::IUnknown *pProxy, DWORD *pAuthnSvc, DWORD *pAuthzSvc, WCHAR **pServerPrincName,
                                    DWORD *pAuthnLevel, DWORD *pImpLevel, void **pAuthInfo, DWORD *pCapabilities) override
        {
            if (!pProxy) return E_INVALIDARG;
            if (m->is_local(pProxy)) return E_NOINTERFACE;
            if (!m->is_proxy_iface(pProxy)) return E_INVALIDARG;
            if ((pAuthnSvc && !tt_mem_writable(pAuthnSvc, sizeof(*pAuthnSvc))) ||
                (pAuthzSvc && !tt_mem_writable(pAuthzSvc, sizeof(*pAuthzSvc))) ||
                (pServerPrincName && !tt_mem_writable(pServerPrincName, sizeof(*pServerPrincName))) ||
                (pAuthnLevel && !tt_mem_writable(pAuthnLevel, sizeof(*pAuthnLevel))) ||
                (pImpLevel && !tt_mem_writable(pImpLevel, sizeof(*pImpLevel))) ||
                (pAuthInfo && !tt_mem_writable(pAuthInfo, sizeof(*pAuthInfo))) ||
                (pCapabilities && !tt_mem_writable(pCapabilities, sizeof(*pCapabilities))))
                return E_POINTER;
            pthread_mutex_lock(&m->lock);
            DWORD authn_svc = m->authn_svc, authz_svc = m->authz_svc;
            DWORD authn_level = m->authn_level, imp_level = m->imp_level, caps = m->caps;
            std::u16string princ = m->princ;
            pthread_mutex_unlock(&m->lock);
            WCHAR *buf = nullptr;
            if (pServerPrincName) {
                (void)tt::com_clear(pServerPrincName);
                size_t bytes = (princ.size() + 1) * sizeof(WCHAR);
                buf = (WCHAR *)tt_CoTaskMemAlloc(bytes);
                if (!buf) return E_OUTOFMEMORY;
                memcpy(buf, princ.c_str(), bytes);
            }
            bool ok = true;
            if (pAuthnSvc && !tt::com_poke_u32_ms(pAuthnSvc, authn_svc)) ok = false;
            if (ok && pAuthzSvc && !tt::com_poke_u32_ms(pAuthzSvc, authz_svc)) ok = false;
            if (ok && pAuthnLevel && !tt::com_poke_u32_ms(pAuthnLevel, authn_level)) ok = false;
            if (ok && pImpLevel && !tt::com_poke_u32_ms(pImpLevel, imp_level)) ok = false;
            if (ok && pAuthInfo && !tt::com_clear(pAuthInfo)) ok = false;
            if (ok && pCapabilities && !tt::com_poke_u32_ms(pCapabilities, caps)) ok = false;
            if (ok && pServerPrincName && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(pServerPrincName), buf)) ok = false;
            if (!ok) {
                if (buf) tt_CoTaskMemFree(buf);
                return E_POINTER;
            }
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
                if (!tt_peek_len(pServerPrincName, &len)) return E_INVALIDARG;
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
            if (!tt::com_clear(ppCopy)) return E_POINTER;
            if (!pProxy) return E_INVALIDARG;
            if (m->is_local(pProxy)) return E_NOINTERFACE;
            if (!m->is_proxy_iface(pProxy)) return E_INVALIDARG;
            tt::SelfPin<Unk> pin(&m->unk);
            if (!m->stub || !stub_add_strong(m->stub)) return CO_E_OBJNOTCONNECTED;
            auto *copy = new (std::nothrow) InprocProxyManager(m->stub, m->src_apt, tt_com_apartment(), true, false);
            if (!copy) {
                stub_release_strong(m->stub, true);
                return E_OUTOFMEMORY;
            }
            tt::UnwindUndo copy_u(copy, [](void *p) { if (p) static_cast<InprocProxyManager *>(p)->release(); });
            pthread_mutex_lock(&m->lock);
            copy->authn_svc = m->authn_svc;
            copy->authz_svc = m->authz_svc;
            copy->authn_level = m->authn_level;
            copy->imp_level = m->imp_level;
            copy->caps = m->caps;
            std::u16string princ_copy = m->princ;
            pthread_mutex_unlock(&m->lock);
            copy->princ.swap(princ_copy);
            void *out_ptr = nullptr;
            HRESULT hr = copy->qi(pProxy == &m->cf ? IID_IClassFactory_m : IID_IUnknown, &out_ptr);
            copy_u.end();
            copy->release();
            if (hr >= 0 && out_ptr) {
                if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppCopy), out_ptr)) {
                    safe_release(static_cast<tt::IUnknown *>(out_ptr));
                    return E_POINTER;
                }
            }
            return hr;
        }
    } clisec;
    struct Mqi final : IMultiQI_m {
        InprocProxyManager *m;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { if (!out) return E_POINTER; return m->qi(iid, out); }
        ULONG WINAPI AddRef() override { return m->addref(); }
        ULONG WINAPI __attribute__((no_stack_protector)) Release() override { return m->release(); }
        HRESULT WINAPI QueryMultipleInterfaces(ULONG cMQIs, MULTI_QI_m *pMQIs) override
        {
            if (!cMQIs || !pMQIs) return E_INVALIDARG;
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)cMQIs, sizeof(MULTI_QI_m), &bytes) || !tt_mem_writable(pMQIs, bytes))
                return E_INVALIDARG;
            tt::SelfPin<Unk> pin(&m->unk);
            struct MqiStage {
                std::vector<MULTI_QI_m> items;
                std::vector<GUID> iids;
                std::vector<uint8_t> valid;
                bool committed = false;
                static void drop(MqiStage *s)
                {
                    if (!s || s->committed || tt_unwind_ending) return;
                    while (!s->items.empty()) {
                        tt::IUnknown *u = s->items.back().pItf;
                        s->items.pop_back();
                        if (u) safe_release(u);
                    }
                }
                static void unwind_drop(void *p)
                {
                    if (!p || tt_unwind_ending) return;
                    auto *s = static_cast<MqiStage *>(p);
                    tt::UnwindUndo retry(s, unwind_drop);
                    drop(s);
                    retry.end();
                    delete s;
                }
            };
            struct MqiGuard {
                MqiStage *p;
                tt::UnwindUndo u;
                __attribute__((always_inline)) MqiGuard() : p(new (std::nothrow) MqiStage()), u(p, MqiStage::unwind_drop) {}
                __attribute__((always_inline)) ~MqiGuard()
                {
                    if (p) {
                        MqiStage::drop(p);
                        u.end();
                        delete p;
                    }
                }
                MqiStage *operator->() const { return p; }
                explicit operator bool() const { return p != nullptr; }
                MqiGuard(const MqiGuard &) = delete;
                MqiGuard &operator=(const MqiGuard &) = delete;
            } st;
            if (!st || !tt::try_vec_grow(st->items, (size_t)cMQIs) ||
                !tt::try_vec_grow(st->iids, (size_t)cMQIs) ||
                !tt::try_vec_grow(st->valid, (size_t)cMQIs))
                return E_OUTOFMEMORY;
            st->items.resize(cMQIs);
            st->iids.resize(cMQIs);
            st->valid.assign(cMQIs, 0);
            if (!tt_peek_copy(st->items.data(), pMQIs, bytes)) return E_INVALIDARG;
            for (ULONG i = 0; i < cMQIs; i++) {
                st->items[i].pItf = nullptr;
                st->items[i].hr = E_NOINTERFACE;
                if (st->items[i].pIID && tt_peek_copy(&st->iids[i], st->items[i].pIID, sizeof(GUID)))
                    st->valid[i] = 1;
            }
            ULONG ok = 0;
            for (ULONG i = 0; i < cMQIs; i++) {
                if (!st->valid[i]) {
                    st->items[i].hr = E_INVALIDARG;
                    continue;
                }
                void *itf = nullptr;
                HRESULT ihr = m->qi(st->iids[i], &itf);
                st->items[i].hr = ihr;
                if (ihr >= 0) {
                    st->items[i].pItf = static_cast<tt::IUnknown *>(itf);
                    ok++;
                }
            }
            if (!tt_mem_writable(pMQIs, bytes) || !tt_poke_copy(pMQIs, st->items.data(), bytes))
                return E_POINTER;
            st->committed = true;
            return ok == cMQIs ? S_OK : (ok ? S_FALSE : E_NOINTERFACE);
        }
    } mqi;

    StubMgr *stub = nullptr;          /* owns 1 cpp_ref when non-null */
    tt::IUnknown *handler_inner = nullptr; /* aggregated OBJREF_HANDLER inner unknown */
    int64_t src_apt = -1;
    int64_t dst_apt = -1;
    bool rpc_disconnected = false;
    bool disconnected = false;
    bool stub_strong_held = false;
    LONG refs = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    DWORD authn_svc = 10 /* RPC_C_AUTHN_WINNT */, authz_svc = 0, authn_level = 2 /* CONNECT */, imp_level = 3 /* IMPERSONATE */, caps = 0;
    std::u16string princ;
    std::vector<PsBinding> ps_bindings;
    bool detached_ = false;
    size_t at_active = 0, at_stub = 0;   /* places in active_proxies and stub->proxies */

    struct ProxyTeardown {
        std::vector<PsBinding> bindings;
        tt::IUnknown *pending_rel = nullptr;
        tt::IUnknown *handler_inner = nullptr;
        StubMgr *stub = nullptr;
        bool drop_strong = false;
        void finish()
        {
            if (tt::IUnknown *pr = pending_rel) {
                pending_rel = nullptr;
                safe_release(pr);
            }
            while (!bindings.empty()) {
                PsBinding &b = bindings.back();
                if (b.chan) b.chan->mark_disconnected();
                if (auto *pb = b.proxy_buf) {
                    b.proxy_buf = nullptr;
                    pending_rel = pb;
                    safe_disconnect(pb);
                    pending_rel = nullptr;
                    safe_release(pb);
                }
                if (auto *sb = b.stub_buf) {
                    b.stub_buf = nullptr;
                    pending_rel = sb;
                    safe_disconnect(sb);
                    pending_rel = nullptr;
                    safe_release(sb);
                }
                if (auto *ch = b.chan) {
                    b.chan = nullptr;
                    ch->Release();
                }
                bindings.pop_back();
            }
            if (tt::IUnknown *hi = handler_inner) {
                handler_inner = nullptr;
                safe_release(hi);
            }
            if (drop_strong && stub) {
                drop_strong = false;
                stub_release_strong(stub, true);
            }
            if (StubMgr *sm = stub) {
                stub = nullptr;
                sm->release_cpp();
            }
        }
    };
    ProxyTeardown *detach_for_teardown()
    {
        auto *td = new (std::nothrow) ProxyTeardown();
        if (!td) return nullptr;
        bool drop_strong = false;
        {
            tt::SysvScopedLock l(table_lock);
            list_del(active_proxies, this, &InprocProxyManager::at_active);
            if (stub) list_del(stub->proxies, this, &InprocProxyManager::at_stub);
            drop_strong = stub_strong_held;
            stub_strong_held = false;
        }
        pthread_mutex_lock(&lock);
        td->bindings.swap(ps_bindings);
        pthread_mutex_unlock(&lock);
        td->handler_inner = handler_inner;
        handler_inner = nullptr;
        td->stub = stub;
        stub = nullptr;
        td->drop_strong = drop_strong;
        detached_ = true;
        return td;
    }
    static void unwind_proxy_teardown(void *p)
    {
        if (!p || tt_unwind_ending) return;
        auto *t = static_cast<ProxyTeardown *>(p);
        tt::UnwindUndo retry(t, unwind_proxy_teardown);
        t->finish();
        retry.end();
        delete t;
    }
    static void finish_proxy_teardown(ProxyTeardown *td)
    {
        if (!td) return;
        tt::UnwindUndo u(td, unwind_proxy_teardown);
        td->finish();
        u.end();
        delete td;
    }

    InprocProxyManager(StubMgr *sm, long src, long dst, bool holds_strong, bool rpc_disc)
        : stub(sm), src_apt(src), dst_apt(dst), rpc_disconnected(rpc_disc), stub_strong_held(holds_strong)
    {
        unk.m = this; cf.m = this; marshal.m = this; clisec.m = this; mqi.m = this;
        if (!__atomic_load_n(&g_proxymarshal_vtbl, __ATOMIC_RELAXED))
            __atomic_store_n(&g_proxymarshal_vtbl, *(void *const *)static_cast<IMarshal_ *>(&marshal), __ATOMIC_RELEASE);
        if (stub) stub->addref_cpp();
        tt::SysvScopedLock l(table_lock);
        if (stub && stub->disconnected) {
            __atomic_store_n(&disconnected, true, __ATOMIC_RELEASE);
            stub_strong_held = false;
        }
        list_add(active_proxies, this, &InprocProxyManager::at_active);
        if (stub) list_add(stub->proxies, this, &InprocProxyManager::at_stub);
    }
    ~InprocProxyManager()
    {
        if (!detached_) {
            if (ProxyTeardown *td = detach_for_teardown()) {
                pthread_mutex_destroy(&lock);
                finish_proxy_teardown(td);
                return;
            }
            /* OOM fallback: detach and tear down safely without bare guest calls. */
            bool drop_strong = false;
            {
                tt::SysvScopedLock l(table_lock);
                list_del(active_proxies, this, &InprocProxyManager::at_active);
                if (stub) list_del(stub->proxies, this, &InprocProxyManager::at_stub);
                drop_strong = stub_strong_held;
                stub_strong_held = false;
            }
            while (!ps_bindings.empty()) {
                PsBinding b = ps_bindings.back();
                ps_bindings.pop_back();
                if (b.chan) b.chan->mark_disconnected();
                if (b.proxy_buf) { safe_disconnect(b.proxy_buf); safe_release(b.proxy_buf); }
                if (b.stub_buf) { safe_disconnect(b.stub_buf); safe_release(b.stub_buf); }
                if (b.chan) b.chan->Release();
            }
            if (handler_inner) {
                tt::IUnknown *hi = handler_inner;
                handler_inner = nullptr;
                safe_release(hi);
            }
            if (drop_strong && stub) stub_release_strong(stub, true);
            if (stub) { StubMgr *sm = stub; stub = nullptr; sm->release_cpp(); }
        }
        pthread_mutex_destroy(&lock);
    }
    tt::IUnknown *stub_identity_ref() const
    {
        return stub_acquire_identity(stub);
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
    void *forward_pv(void *pv, tt::IUnknown *id) const
    {
        return (!pv || is_own_tearoff(pv)) ? (void *)id : pv;
    }
    ULONG addref() { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void WINAPI release_last_cold(InprocProxyManager *self)
    {
        ProxyTeardown *td = self->detach_for_teardown();
        delete self;
        if (td) finish_proxy_teardown(td);
    }
    ULONG release()
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) release_last_cold(this);
        return (ULONG)r;
    }
    HRESULT qi(const GUID &iid, void **out)
    {
        if (!out) return E_POINTER;
        if (!tt::com_clear(out)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        GUID local_iid{};
        if (!p || !tt_peek_copy(&local_iid, p, sizeof(GUID))) return E_INVALIDARG;
        if (local_iid == IID_IUnknown || local_iid == orpc::IID_TitaniaInprocProxy) {
            addref();
            if (!tt::com_poke_ptr_ms(out, static_cast<void *>(&unk))) { release(); return E_POINTER; }
            return S_OK;
        }
        long cur = tt_com_apartment();
        if (dst_apt >= 0 && cur != dst_apt) return RPC_E_WRONG_THREAD_M;
        if (local_iid == IID_IRemUnknown_m || local_iid == IID_IRemUnknown2_m) return E_NOINTERFACE;
        if (local_iid == IID_IMarshal_ || local_iid == IID_IMarshal2_m) {
            addref();
            if (!tt::com_poke_ptr_ms(out, static_cast<void *>(&marshal))) { release(); return E_POINTER; }
            return S_OK;
        }
        if (local_iid == IID_IClientSecurity_m) {
            addref();
            if (!tt::com_poke_ptr_ms(out, static_cast<void *>(&clisec))) { release(); return E_POINTER; }
            return S_OK;
        }
        if (local_iid == IID_IMultiQI_m) {
            addref();
            if (!tt::com_poke_ptr_ms(out, static_cast<void *>(&mqi))) { release(); return E_POINTER; }
            return S_OK;
        }
        addref();
        tt::CallRefs self_pin;
        self_pin.hold(this, [](void *x) { static_cast<InprocProxyManager *>(x)->release(); });
        if (handler_inner && tt_probe_com_slots(handler_inner, { 0 }, false)) {
            void *hout = nullptr;
            HRESULT hhr = E_NOINTERFACE;
            { tt::AppCall app; hhr = handler_inner->QueryInterface(local_iid, &hout); }
            if (hhr >= 0 && hout) {
                if (!tt::com_poke_ptr_ms(out, hout)) { safe_release(static_cast<tt::IUnknown *>(hout)); return E_POINTER; }
                return S_OK;
            }
            (void)tt::com_clear(out);
        }
        if (rpc_disconnected) {
            if (local_iid == IID_IClassFactory_m) {
                addref();
                if (!tt::com_poke_ptr_ms(out, static_cast<void *>(&cf))) { release(); return E_POINTER; }
                return S_OK;
            }
            return RPC_E_DISCONNECTED_M;
        }
        if (__atomic_load_n(&disconnected, __ATOMIC_ACQUIRE)) return CO_E_OBJNOTCONNECTED;
        if (local_iid == IID_IClassFactory_m) {
            tt::IUnknown *raw = nullptr;
            HRESULT hr = stub_ensure_iface(stub, IID_IClassFactory_m, &raw);
            if (hr < 0 || !raw) return hr < 0 ? hr : E_NOINTERFACE;
            safe_release(raw);
            addref();
            if (!tt::com_poke_ptr_ms(out, static_cast<void *>(&cf))) { release(); return E_POINTER; }
            return S_OK;
        }
        /* Check cached or registered custom IPSFactoryBuffer proxy/stub pair */
        {
            void *found = nullptr;
            pthread_mutex_lock(&lock);
            for (const auto &b : ps_bindings) {
                if (b.iid == local_iid) {
                    found = b.iface_ptr;
                    break;
                }
            }
            pthread_mutex_unlock(&lock);
            if (found) {
                addref();
                if (!tt::com_poke_ptr_ms(out, found)) { release(); return E_POINTER; }
                return S_OK;
            }
            GUID ps_clsid{};
            if (::tt_marshal_lookup_registered_ps(local_iid, &ps_clsid) && stub) {
                auto rel_unk = [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); };
                tt::IUnknown *raw = nullptr;
                HRESULT hr = stub_ensure_iface(stub, local_iid, &raw);
                if (hr < 0 || !raw) return hr < 0 ? hr : E_NOINTERFACE;
                tt::CallRefs refs;
                refs.hold(raw, rel_unk);
                tt::IUnknown *id_ref = stub_identity_ref();
                if (id_ref) refs.hold(id_ref, rel_unk);
                typedef HRESULT (WINAPI *cgco_t)(const GUID *, DWORD, void *, const GUID *, void **);
                static const GUID IID_IPSFactoryBuffer_loc = { 0xD5F569D0, 0x593B, 0x101A, { 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A } };
                cgco_t cgco = (cgco_t)MARSHAL_BUILTIN("ole32", "CoGetClassObject");
                tt_marshal_ps::IPSFactoryBuffer_m *ps = nullptr;
                if (id_ref && cgco && cgco(&ps_clsid, 1 /* CLSCTX_INPROC_SERVER */, nullptr, &IID_IPSFactoryBuffer_loc, (void **)&ps) >= 0 && ps) {
                    tt::UnwindUndo ps_undo(ps, rel_unk);
                    tt_marshal_ps::IRpcStubBuffer_m *sb = nullptr;
                    tt_marshal_ps::IRpcProxyBuffer_m *pb = nullptr;
                    void *iface_ptr = nullptr;
                    HRESULT shr = E_INVALIDARG, phr = E_INVALIDARG;
                    if (tt_probe_com_slots(ps, { 3, 4 })) {
                        { tt::AppCall app; shr = ps->CreateStub(local_iid, id_ref, (void **)&sb); }
                        if (shr >= 0 && sb) {
                            refs.hold(sb, rel_unk);
                            if (!tt_probe_com_slots(sb, { 3, 4, 5 })) {
                                refs.undo(sb);
                                sb = nullptr;
                                shr = E_INVALIDARG;
                            } else {
                                { tt::AppCall app; phr = ps->CreateProxy(&unk, local_iid, (void **)&pb, &iface_ptr); }
                                if (phr >= 0) {
                                    if (iface_ptr) refs.hold(this, [](void *p) { static_cast<InprocProxyManager *>(p)->release(); });
                                    if (pb) refs.hold(pb, rel_unk);
                                }
                            }
                        } else {
                            phr = shr;
                        }
                    }
                    ps_undo.end();
                    safe_release(ps);
                    if (phr >= 0 && pb && iface_ptr && tt_probe_com_slots(pb, { 3, 4 })) {
                        auto *ch = new (std::nothrow) InprocChannelBuffer(sb, src_apt);
                        if (!ch) return E_OUTOFMEMORY;
                        refs.hold(ch);
                        HRESULT chr;
                        { tt::AppCall app; chr = pb->Connect(ch); }
                        if (chr < 0) return chr;
                        bool raced_disc = false;
                        bool oom_bind = false;
                        void *existing_iface = nullptr;
                        pthread_mutex_lock(&lock);
                        if (__atomic_load_n(&disconnected, __ATOMIC_ACQUIRE)) {
                            raced_disc = true;
                        } else {
                            for (const auto &b : ps_bindings) {
                                if (b.iid == local_iid) { existing_iface = b.iface_ptr; break; }
                            }
                            if (!existing_iface) {
                                if (tt::try_vec_grow(ps_bindings, ps_bindings.size() + 1))
                                    ps_bindings.push_back({ local_iid, pb, sb, ch, iface_ptr });
                                else
                                    oom_bind = true;
                            }
                        }
                        pthread_mutex_unlock(&lock);
                        if (raced_disc || existing_iface || oom_bind) {
                            ch->mark_disconnected();
                            { tt::AppCall app; pb->Disconnect(); }
                            { tt::AppCall app; sb->Disconnect(); }
                            if (existing_iface) {
                                addref();
                                if (!tt::com_poke_ptr_ms(out, existing_iface)) { release(); return E_POINTER; }
                                return S_OK;
                            }
                            return oom_bind ? E_OUTOFMEMORY : CO_E_OBJNOTCONNECTED;
                        }
                        refs.give(ch);
                        refs.give(pb);
                        refs.give(sb);
                        if (!tt::com_poke_ptr_ms(out, iface_ptr)) return E_POINTER; /* refs drops caller's outer ref */
                        refs.give(this);
                        return S_OK;
                    }
                }
            }
        }
        tt::IUnknown *owned = nullptr;
        HRESULT hr = stub_ensure_iface(stub, local_iid, &owned);
        if (hr < 0 || !owned) return hr < 0 ? hr : E_NOINTERFACE;
        if (src_apt != dst_apt)
            return wrap_iface_proxy(owned, (long)src_apt, local_iid, out);
        if (!tt::com_poke_ptr_ms(out, static_cast<void *>(owned))) {
            safe_release(owned);
            return E_POINTER;
        }
        return S_OK;
    }
};

static void proxy_detach_for_stub_locked(StubMgr *sm)
{
    for (InprocProxyManager *pm : sm->proxies) {
        __atomic_store_n(&pm->disconnected, true, __ATOMIC_RELEASE);
        pthread_mutex_lock(&pm->lock);
        for (const auto &b : pm->ps_bindings) if (b.chan) b.chan->mark_disconnected();
        pthread_mutex_unlock(&pm->lock);
        pm->stub_strong_held = false;
    }
}

HRESULT make_disconnected_proxy(long src_apt, const GUID &iid, void **out)
{
    auto *pm = new (std::nothrow) InprocProxyManager(nullptr, src_apt, tt_com_apartment(), false, true);
    if (!pm) return E_OUTOFMEMORY;
    HRESULT hr = pm->qi(iid, out);
    pm->release();
    return hr;
}

HRESULT wrap_iface_proxy(tt::IUnknown *raw, long src_apt, const GUID &iid, void **out)
{
    if (iid == tt_marshal_ps::IID_IDataObject_m) {
        auto *px = new (std::nothrow) tt_marshal_ps::DataObjectProxy(static_cast<tt_marshal_ps::IDataObject_m *>(raw), src_apt);
        if (!px) { safe_release(raw); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(out, static_cast<tt_marshal_ps::IDataObject_m *>(px), px);
    }
    if (iid == IID_IDBProperties_m) {
        auto *px = new (std::nothrow) tt_marshal_ps::DBPropertiesProxy(static_cast<IDBProperties_m *>(raw), src_apt);
        if (!px) { safe_release(raw); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(out, static_cast<IDBProperties_m *>(px), px);
    }
    if (iid == IID_IDispatchEx_m) {
        auto *px = new (std::nothrow) tt_marshal_ps::DispatchExProxy(static_cast<IDispatchEx_m *>(raw), src_apt);
        if (!px) { safe_release(raw); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(out, static_cast<IDispatchEx_m *>(px), px);
    }
    {
        HRESULT bhr = ::tt_urlmon_wrap_bsc_proxy(raw, iid, out);
        if (bhr != E_NOINTERFACE) {
            safe_release(raw);
            return bhr;
        }
    }
    /* RCM-1: wrap every interface that orpc::lookup can marshal (builtin, typelib, or PS DLL) via ORPC proxy
     * so STA methods run on the owning STA and MTA methods called from STA run on an MTA thread (COMW-2). */
    {
        long orpc_apt = (src_apt == kSyntheticHostStaApt) ? 0 : src_apt;
        HRESULT phr = tt_orpc_wrap_inproc(raw, orpc_apt, iid, out);
        if (phr != E_NOINTERFACE) {
            safe_release(raw);
            return phr;
        }
    }
    if (!tt::com_poke_ptr_ms(out, static_cast<void *>(raw))) { safe_release(raw); return E_POINTER; }
    return S_OK;
}

HRESULT wrap_cross_apt_proxy_stub(StubMgr *sm, bool *adopted_strong, long src_apt, const GUID &iid, const GUID *handler_clsid, void **out)
{
    long dst_apt = tt_com_apartment();
    GUID reg_ps{};
    bool use_pm = handler_clsid || iid == IID_IUnknown || iid == IID_IClassFactory_m ||
                  iid == IID_IMarshal_ || iid == IID_IMarshal2_m ||
                  iid == IID_IClientSecurity_m || iid == IID_IMultiQI_m ||
                  ::tt_marshal_lookup_registered_ps(iid, &reg_ps);
    if (use_pm) {
        if (iid != IID_IUnknown && iid != IID_IMarshal_ && iid != IID_IMarshal2_m &&
            iid != IID_IClientSecurity_m && iid != IID_IMultiQI_m) {
            tt::IUnknown *probe = nullptr;
            HRESULT phr = stub_ensure_iface(sm, iid, &probe);
            if (probe) safe_release(probe);
            if (phr < 0 && !handler_clsid) return phr;
        }
        bool had_strong = *adopted_strong;
        if (!had_strong && !stub_add_strong(sm)) return CO_E_OBJNOTCONNECTED;
        auto *pm = new (std::nothrow) InprocProxyManager(sm, src_apt, dst_apt, true, false);
        if (!pm) {
            if (!had_strong) stub_release_strong(sm, true);
            return E_OUTOFMEMORY;
        }
        *adopted_strong = false;   /* pm now owns the strong ref (~InprocProxyManager releases it if qi() fails) */
        if (handler_clsid) {
            typedef HRESULT (WINAPI *cci_t)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
            auto cci = (cci_t)MARSHAL_BUILTIN("ole32", "CoCreateInstance");
            tt::IUnknown *hi = nullptr;
            HRESULT hhr = cci ? cci(handler_clsid, &pm->unk, 2 /* CLSCTX_INPROC_HANDLER */, &IID_IUnknown, (void **)&hi) : E_FAIL;
            if ((hhr < 0 || !hi)) {
                typedef HRESULT (WINAPI *odh_t)(const GUID *, tt::IUnknown *, const GUID *, void **);
                auto odh = (odh_t)MARSHAL_BUILTIN("ole32", "OleCreateDefaultHandler");
                if (odh) hhr = odh(handler_clsid, &pm->unk, &IID_IUnknown, (void **)&hi);
            }
            if (hhr >= 0 && hi) pm->handler_inner = hi;
        }
        HRESULT hr = pm->qi(iid, out);
        pm->release();
        return hr;
    }
    tt::IUnknown *raw = nullptr;
    HRESULT hr = stub_ensure_iface(sm, iid, &raw);
    if (hr < 0 || !raw) return hr < 0 ? hr : E_NOINTERFACE;
    hr = wrap_iface_proxy(raw, src_apt, iid, out);
    if (hr >= 0 && *adopted_strong) {
        *adopted_strong = false;
        stub_release_strong(sm, false, true);
    }
    return hr;
}

static void disc_wait_undo_cb(void *p)
{
    if (!p) return;
    StubMgr *sm = static_cast<StubMgr *>(p);
    {
        tt::PlainLock l(table_lock);
        if (sm->disconnecting > 0) sm->disconnecting--;
    }
    sm->release_cpp_deferred();
}

/* drops the stub of `identity` (CoDisconnectObject, IMarshal::DisconnectObject) WITHOUT calling ReleaseConnection (marshal.c:2489-2490, 2600-2601).
 * Another apartment than the object's changes nothing (Windows 11, sweep269 discon.*) */
void disconnect(tt::IUnknown *identity)
{
    if (!identity) return;
    long apt = tt_com_apartment();
    StubMgr *detached_sm = nullptr;
    tt::UnwindUndo disc_u(nullptr, disc_wait_undo_cb, true);
    {
        tt::SysvScopedLock l(table_lock);
        for (;;) {
            StubMgr *sm = stub_find_by_id_locked(identity);
            /* (the made-up apartment stands for one that is not known, the caller's own perhaps: a registered class object) */
            if (!sm || (sm->apt != apt && sm->apt != kSyntheticHostStaApt)) break;
            if (stub_has_other_running_pinner_locked(sm)) {
                sm->addref_cpp();
                sm->disconnecting++;
                disc_u.held(sm);
                tt_cond_wait_look(&table_cv, &table_lock);
                disc_u.held(nullptr);
                sm->disconnecting--;
                sm->release_cpp_deferred();
                continue;
            }
            uint64_t oid = sm->oid;
            bool detached = false;
            if (stub_detach_or_defer_and_queue_locked(sm, &detached)) detached_sm = sm;
            if (detached && !disc_oids.count(oid) && tt::try_hash_insert_probe(disc_oids))
                disc_oids.insert(oid);
            break;
        }
    }
    StubMgr::drain_retired();
    if (detached_sm) marshal_drain_teardown_for(detached_sm, false);
    marshal_drain_teardowns();
    tt_orpc_disconnect_object(identity, apt);
}
}   /* namespace */

static void revoke_apt_retire_at_end(void *p)
{
    if (p && tt_unwind_ending) revoke_apt_retire(static_cast<RevokeAptState *>(p));
}
static void revoke_apt_drain_unwind(void *p);
static void revoke_apt_drain_body(RevokeAptState *s, tt::UnwindUndo &drain_guard, tt::UnwindUndo &retire_guard)
{
    /* 1. Release strong refs held by client proxies in this apartment. */
    while (s->client_idx < s->clients.size()) {
        tt::UnwindUndo sm_u(nullptr, stub_release_cpp_unwind, true);
        StubMgr *sm = nullptr;
        {
            tt::NoStop ns;
            sm = s->clients[s->client_idx++];
            sm_u.held(sm);
        }
        stub_release_strong(sm, true);
        release_cpp_disarm(sm, sm_u);
    }
    /* 2. Collect and disconnect all server stubs hosted in this apartment (calls ReleaseConnection(..., FALSE) then drops identity). */
    if (!s->targets_collected) {
        marshal_drain_retired();
        tt::SysvScopedLock l(table_lock);
        for (auto &it : stubs_by_oid) {
            if (it.second->apt == s->apt && tt::try_vec_grow(s->targets, s->targets.size() + 1)) {
                it.second->addref_cpp();
                s->targets.push_back(it.second);
            }
        }
        std::sort(s->targets.begin(), s->targets.end(), [](const StubMgr *a, const StubMgr *b) { return a->oid < b->oid; });
        s->targets_collected = true;
    }
    while (s->target_idx < s->targets.size()) {
        tt::UnwindUndo tgt_u(nullptr, stub_release_cpp_unwind, true);
        StubMgr *target = nullptr;
        {
            tt::NoStop ns;
            target = s->targets[s->target_idx++];
            tgt_u.held(target);
        }
        StubPinUndo *pu = nullptr;
        int rem_strong = 0;
        bool has_ec = false;
        bool pinned = false;
        bool queued_td = false;
        tt::IUnknown *id = nullptr;
        void *vtbl = nullptr;
        tt::UnwindUndo td_drain_u(nullptr, marshal_drain_teardowns_unwind);
        tt::UnwindUndo pin_u(nullptr, stub_unpin_undo_cb, true);
        {
            tt::SysvScopedLock l(table_lock);
            if (!target->disconnected) {
                rem_strong = target->ext_strong_refs;
                has_ec = target->has_ec;
                id = target->identity;
                vtbl = target->orig_vtbl;
                if (has_ec && rem_strong > 0 &&
                    tt::try_vec_grow(target->pinners.tids, target->pinners.tids.size() + 1) &&
                    (pu = new (std::nothrow) StubPinUndo{ target, tt_current()->tid }) != nullptr) {
                    target->addref_cpp();
                    target->pinners.enter();
                    td_drain_u.held((void *)1);
                    pin_u.held(pu);
                    pinned = true;
                } else if (has_ec && rem_strong > 0) {
                    has_ec = false;
                }
                queued_td = stub_detach_or_defer_and_queue_locked(target); /* removes target from stubs_by_oid */
            }
        }
        if (has_ec && rem_strong > 0) {
            for (int k = 0; k < rem_strong; k++)
                invoke_extconn(id, vtbl, false, false);
        }
        if (pinned) {
            bool queued_unpin = false;
            {
                tt::SysvScopedLock l(table_lock);
                pin_u.end();
                td_drain_u.end();
                queued_unpin = stub_unpin_and_queue_locked(target);
            }
            delete pu;
            if (queued_unpin) marshal_drain_teardown_for(target, false);
        } else if (queued_td) {
            marshal_drain_teardown_for(target, false);
        }
        release_cpp_disarm(target, tgt_u);
    }
    marshal_drain_teardowns();
    ::tt_marshal_clear_registered_ps(s->apt);
    { tt::NoStop ns; retire_guard.end(); drain_guard.end(); }
    delete s;
    marshal_drain_retired();
}
static void revoke_apt_drain_unwind(void *p)
{
    auto *s = static_cast<RevokeAptState *>(p);
    if (!s || tt_unwind_ending) return;
    tt::UnwindUndo drain_retry(s, revoke_apt_drain_unwind, false);
    tt::UnwindUndo retire_retry(s, revoke_apt_retire_at_end, true);
    revoke_apt_drain_body(s, drain_retry, retire_retry);
}

void tt_marshal_revoke_apartment(long apt)
{
    /* 1. Disconnect all client proxies belonging to this apartment (releases strong ref with fLastReleaseCloses=TRUE). */
    marshal_drain_retired();
    RevokeAptState *s = nullptr;
    tt::UnwindUndo drain_u(nullptr, revoke_apt_drain_unwind, false);
    tt::UnwindUndo retire_u(nullptr, revoke_apt_retire_at_end, true);
    {
        tt::SysvScopedLock l(table_lock);
        s = new (std::nothrow) RevokeAptState();
        if (s) s->apt = apt;
        for (InprocProxyManager *pm : active_proxies) {
            if (pm->dst_apt == apt) {
                __atomic_store_n(&pm->disconnected, true, __ATOMIC_RELEASE);
                pthread_mutex_lock(&pm->lock);
                for (const auto &b : pm->ps_bindings) if (b.chan) b.chan->mark_disconnected();
                pthread_mutex_unlock(&pm->lock);
                if (pm->stub_strong_held && pm->stub) {
                    pm->stub_strong_held = false;
                    if (s && tt::try_vec_grow(s->clients, s->clients.size() + 1)) {
                        pm->stub->addref_cpp();
                        s->clients.push_back(pm->stub);
                    }
                }
            }
        }
        if (s) {
            drain_u.held(s);
            retire_u.held(s);
        } else {
            for (auto it = stubs_by_oid.begin(); it != stubs_by_oid.end(); ) {
                StubMgr *sm = it->second;
                ++it;
                if (sm->apt == apt) (void)stub_detach_or_defer_and_queue_locked(sm);
            }
        }
    }
    if (s) {
        revoke_apt_drain_body(s, drain_u, retire_u);
        return;
    }
    {
        tt::UnwindUndo td_u((void *)1, marshal_drain_teardowns_unwind);
        marshal_drain_teardowns();
        td_u.end();
    }
    ::tt_marshal_clear_registered_ps(apt);
    marshal_drain_retired();
}
namespace {
HRESULT WINAPI StdMarshal::DisconnectObject(DWORD)
{
    if (object_) if (tt::IUnknown *id = tt::com_identity(object_)) disconnect(id);
    return S_OK;
}

/* ---- the free-threaded marshaller: an aggregatable object; IMarshal/IAgileObject delegate to the outer unknown ---- */
#pragma pack(push, 4)
struct FtmData { DWORD flags; uint64_t object; GUID secret; };
#pragma pack(pop)
static_assert(sizeof(FtmData) == 28, "FtmData wire layout must be 28 bytes");

struct FtmKey {
    tt::IUnknown *itf;
    DWORD flags;
    bool operator==(const FtmKey &o) const { return itf == o.itf && flags == o.flags; }
};
struct FtmKeyHash {
    size_t operator()(const FtmKey &k) const
    {
        return std::hash<void *>{}(k.itf) ^ ((size_t)k.flags * 0x9e3779b9u);
    }
};
struct FtmEntry { size_t count; size_t in_use; size_t pending_releases; };
pthread_mutex_t ftm_lock = PTHREAD_MUTEX_INITIALIZER;
bool ftm_secret_ready = false;
GUID ftm_secret = {};
std::unordered_map<FtmKey, FtmEntry, FtmKeyHash> ftm_entries;
bool ftm_entries_dirty = false;
static void ftm_sweep_dirty_locked()
{
    if (!ftm_entries_dirty) return;
    for (auto it = ftm_entries.begin(); it != ftm_entries.end(); ) {
        if (it->second.count == 0 && it->second.in_use == 0) it = ftm_entries.erase(it);
        else ++it;
    }
    ftm_entries_dirty = false;
}

GUID ftm_get_secret_locked()
{
    if (!ftm_secret_ready) {
        if (!tt_getrandom_full(&ftm_secret, sizeof ftm_secret, 0)) {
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
    (void)iid; (void)pv; (void)pvctx; (void)flags;
    const GUID *src = (ctx == MSHCTX_INPROC || ctx == MSHCTX_CROSSCTX) ? &CLSID_InProcFreeMarshaler_ : &CLSID_FtmStdMarshal_;
    return (clsid && tt_poke_copy(clsid, src, sizeof(GUID))) ? S_OK : E_POINTER;
}
HRESULT WINAPI TT_NOSP ftm_get_marshal_size_max(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size)
{
    if (!size) return E_POINTER;
    if (ctx == MSHCTX_INPROC || ctx == MSHCTX_CROSSCTX)
        return tt::com_poke_u32_ms(size, (DWORD)sizeof(FtmData)) ? S_OK : E_POINTER;
    StdMarshal std(nullptr);
    return std.GetMarshalSizeMax(iid, pv, ctx, pvctx, flags, size);
}
struct FtmPinUndo { tt::IUnknown *itf; DWORD flags; size_t rels; FtmPinUndo *next_retired = nullptr; };
static FtmPinUndo *retired_ftm_pins = nullptr;
static void ftm_drain_retired_pins()
{
    marshal_drain_retired_list<FtmPinUndo, retired_ftm_pins>();
}
static void marshal_drain_retired_all(void)
{
    marshal_drain_retired();
    ftm_drain_retired_pins();
}
static void ftm_unpin_host_cb(void *p)
{
    if (!p) return;
    FtmPinUndo *u = static_cast<FtmPinUndo *>(p);
    size_t rels = 0;
    {
        tt::PlainLock l(ftm_lock);
        auto it = ftm_entries.find({ u->itf, u->flags });
        if (it != ftm_entries.end()) {
            FtmEntry &e = it->second;
            if (e.in_use > 0 && --e.in_use == 0) {
                rels = e.pending_releases;
                e.pending_releases = 0;
                if (e.count == 0) ftm_entries_dirty = true;
            }
        }
    }
    if (tt_unwind_ending) {
        FtmPinUndo *h = __atomic_load_n(&retired_ftm_pins, __ATOMIC_RELAXED);
        do { u->next_retired = h; }
        while (!__atomic_compare_exchange_n(&retired_ftm_pins, &h, u, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&marshal_retire_hook);
    } else {
        u->rels = rels;
    }
}
static void ftm_unpin_guest_cb(void *p)
{
    if (!p) return;
    FtmPinUndo *u = static_cast<FtmPinUndo *>(p);
    tt::IUnknown *itf = u->itf;
    size_t rels = u->rels;
    delete u;
    while (rels--) safe_release(itf);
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
        tt::UnwindUndo std_undo(std, [](void *p) { if (p) static_cast<StdMarshal *>(p)->Release(); });
        HRESULT hr = std->MarshalInterface(st, local_iid, pv, ctx, pvctx, flags);
        std_undo.end();
        std->Release();
        return hr;
    }
    if (!tt_probe_com_iface(pv, 3, true)) return E_INVALIDARG;
    tt::IUnknown *itf = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = ((tt::IUnknown *)pv)->QueryInterface(local_iid, (void **)&itf); }
    if (hr < 0 || !itf) return hr < 0 ? hr : E_NOINTERFACE;
    tt::UnwindUndo itf_undo(itf, [](void *p) { if (p) safe_release(static_cast<tt::IUnknown *>(p)); });
    if (!tt_probe_com_iface(itf, 3, true)) { itf_undo.end(); safe_release(itf); return E_INVALIDARG; }
    FtmData d = { flags, (uint64_t)(uintptr_t)itf, {} };
    {
        tt::SysvScopedLock l(ftm_lock);
        d.secret = ftm_get_secret_locked();
    }
    hr = write_all(st, &d, sizeof d);
    if (hr < 0) { itf_undo.end(); safe_release(itf); return hr; }
    bool tracked = false;
    {
        tt::SysvScopedLock l(ftm_lock);
        ftm_sweep_dirty_locked();
        FtmKey fk{ itf, flags };
        auto it = ftm_entries.find(fk);
        if (it != ftm_entries.end()) {
            it->second.count++;
            tracked = true;
        } else if (tt::try_hash_insert_probe(ftm_entries)) {
            ftm_entries.emplace(fk, FtmEntry{}).first->second.count++;
            tracked = true;
        }
    }
    if (!tracked) { itf_undo.end(); safe_release(itf); return E_OUTOFMEMORY; }
    itf_undo.end();
    if (flags & MSHLFLAGS_TABLEWEAK) safe_release(itf);   /* the data holds a reference, except weak */
    return S_OK;
}
HRESULT ftm_unmarshal_interface(IStream_ *st, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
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
    ftm_drain_retired_pins();
    FtmPinUndo *pu = nullptr;
    tt::UnwindUndo itf_undo(nullptr, [](void *p) { if (p) safe_release(static_cast<tt::IUnknown *>(p)); });
    tt::UnwindUndo rel_u(nullptr, ftm_unpin_guest_cb);
    tt::UnwindUndo pin_u(nullptr, ftm_unpin_host_cb, true);
    bool found = false;
    {
        tt::SysvScopedLock l(ftm_lock);
        ftm_sweep_dirty_locked();
        if (!ftm_secret_ready || !(d.secret == ftm_secret)) return CO_E_OBJNOTCONNECTED;
        auto it = ftm_entries.find({ itf, d.flags });
        if (it != ftm_entries.end() && it->second.count > 0) {
            FtmEntry &e = it->second;
            if (normal) {
                e.count--;
                if (e.count == 0 && e.in_use == 0) ftm_entries.erase(it);
                itf_undo.held(itf);
            } else {
                pu = new (std::nothrow) FtmPinUndo{ itf, d.flags, 0 };
                if (!pu) return E_OUTOFMEMORY;
                e.in_use++;
                rel_u.held(pu);
                pin_u.held(pu);
            }
            found = true;
        }
        if (!found && !normal) return CO_E_OBJNOTCONNECTED;
    }
    if (!found) {
        /* Win11 FTM: NORMAL unmarshal does not enforce single-unmarshal/post-release tracking;
         * QI + Release returns the pointer without increasing lock count (marshal.c:3649-3651). */
        if (!valid_com_iface_ptr(itf)) return CO_E_OBJNOTCONNECTED;
        { tt::AppCall app; hr = itf->QueryInterface(local_iid, out); }
        if (hr >= 0) safe_release(itf);
        return hr;
    }
    if (!valid_com_iface_ptr(itf)) {
        hr = CO_E_OBJNOTCONNECTED;
    } else {
        tt::AppCall app;
        hr = itf->QueryInterface(local_iid, out);
    }
    if (normal) {
        itf_undo.end();
        safe_release(itf);   /* normal data is consumed */
    } else {
        size_t rels = 0;
        {
            tt::SysvScopedLock l(ftm_lock);
            pin_u.end();
            rel_u.end();
            auto it = ftm_entries.find({ itf, d.flags });
            if (it != ftm_entries.end()) {
                FtmEntry &e = it->second;
                if (e.in_use > 0 && --e.in_use == 0) {
                    rels = e.pending_releases;
                    e.pending_releases = 0;
                    if (e.count == 0) ftm_entries.erase(it);
                }
            }
        }
        delete pu;
        while (rels--) safe_release(itf);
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
        tt::SysvScopedLock l(ftm_lock);
        if (!ftm_secret_ready || !(d.secret == ftm_secret)) return CO_E_OBJNOTCONNECTED;
        auto it = ftm_entries.find({ itf, d.flags });
        if (it == ftm_entries.end() || it->second.count == 0) return CO_E_OBJNOTCONNECTED;
        FtmEntry &e = it->second;
        e.count--;
        if (e.in_use > 0) {
            if (need_rel) { e.pending_releases++; need_rel = false; }
        } else if (e.count == 0) {
            ftm_entries.erase(it);
        }
    }
    if (need_rel) itf->Release();
    return S_OK;
}

struct Ftm;
struct FtmInner final : tt::IUnknown {   /* the non-delegating IUnknown the aggregator keeps */
    Ftm *ftm;
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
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
    HRESULT WINAPI TT_NOSP GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size) override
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
    Ftm()
    {
        if (!__atomic_load_n(&g_ftm_vtbl, __ATOMIC_RELAXED))
            __atomic_store_n(&g_ftm_vtbl, *(void *const *)static_cast<IMarshal_ *>(&marshal), __ATOMIC_RELEASE);
    }
    bool is_agg() const { return outer && outer != static_cast<const tt::IUnknown *>(&inner); }
    HRESULT outer_qi(const GUID &iid, void **out)
    {
        if (!is_agg()) return inner.QueryInterface(iid, out);
        if (!tt::com_outer_slot_ok(outer, 0)) {
            if (out) (void)tt::com_clear(out);
            return E_FAIL;
        }
        tt::AppCall app;
        return outer->QueryInterface(iid, out);
    }
    ULONG outer_addref()
    {
        if (!is_agg()) return inner.AddRef();
        if (!tt::com_outer_slot_ok(outer, 1)) return 0;
        tt::AppCall app;
        return outer->AddRef();
    }
    [[gnu::noinline]] static ULONG WINAPI outer_release_agg_ms(Ftm *self)
    {
        if (!tt::com_outer_slot_ok(self->outer, 2)) return 0;
        tt::AppCall app;
        return self->outer->Release();
    }
    ULONG outer_release()
    {
        if (!is_agg()) return inner.Release();
        return outer_release_agg_ms(this);
    }
};
HRESULT WINAPI TT_NOSP FtmInner::QueryInterface(const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    if (!zero_out(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    GUID local_iid{};
    if (!piid || !tt_peek_copy(&local_iid, piid, sizeof(GUID))) return E_POINTER;
    if (local_iid == IID_IUnknown)
        return tt::com_publish(out, static_cast<tt::IUnknown *>(this), this);
    if (local_iid == IID_IMarshal_ || local_iid == IID_IMarshal2_m || local_iid == IID_IAgileObject_m) {
        void *iface = (local_iid == IID_IAgileObject_m)
            ? static_cast<void *>(&ftm->agile)
            : static_cast<void *>(&ftm->marshal);
        if (ftm->is_agg()) {
            if (!tt::com_outer_slot_ok(ftm->outer, 1)) return E_FAIL;
            tt::SelfPin<FtmInner> pin(this);
            ftm->outer_addref();
            if (!tt::com_poke_ptr_ms(out, iface)) {
                ftm->outer_release();
                return E_POINTER;
            }
            return S_OK;
        }
        return tt::com_publish(out, iface, this);
    }
    return E_NOINTERFACE;
}
ULONG WINAPI FtmInner::AddRef() { return (ULONG)__atomic_add_fetch(&ftm->refs, 1, __ATOMIC_ACQ_REL); }
ULONG WINAPI __attribute__((no_stack_protector)) FtmInner::Release()
{
    LONG r = __atomic_sub_fetch(&ftm->refs, 1, __ATOMIC_ACQ_REL);
    if (__builtin_expect(!r, 0)) TT_COM_COLD(delete ftm);
    return (ULONG)r;
}
HRESULT WINAPI FtmMarshal::QueryInterface(const GUID &iid, void **out) { return ftm->outer_qi(iid, out); }
ULONG WINAPI FtmMarshal::AddRef() { return ftm->outer_addref(); }
ULONG WINAPI __attribute__((no_stack_protector)) FtmMarshal::Release() { return ftm->outer_release(); }
HRESULT WINAPI FtmAgile::QueryInterface(const GUID &iid, void **out) { return ftm->outer_qi(iid, out); }
ULONG WINAPI FtmAgile::AddRef() { return ftm->outer_addref(); }
ULONG WINAPI __attribute__((no_stack_protector)) FtmAgile::Release() { return ftm->outer_release(); }

/* Stateless tear-off FTM IMarshal for builtin COM classes: holds one strong ref on `outer` and delegates
 * QueryInterface back to `outer`, preserving canonical IUnknown identity with zero per-class fields. */
class FtmTearOff final : public IMarshal_ {
    LONG refs_ = 1;
    tt::IUnknown *outer_;
public:
    explicit FtmTearOff(tt::IUnknown *outer) : outer_(outer) {}   /* caller already AddRef'd outer */
    ~FtmTearOff() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<FtmTearOff *>(p);
        if (!self || tt_unwind_ending) return;
        tt::IUnknown *o = self->outer_;
        self->outer_ = nullptr;
        delete self;
        if (o && tt::com_outer_slot_ok(o, 2)) {
            tt::AppCall app;
            o->Release();
        }
    }
    [[gnu::noinline, gnu::cold]] static WINAPI HRESULT qi_outer_ms(FtmTearOff *self, const GUID *piid, void **out)
    {
        if (!tt::com_outer_slot_ok(self->outer_, 0)) return E_FAIL;
        tt::SelfPin<FtmTearOff> pin(self);
        tt::AppCall app;
        return self->outer_->QueryInterface(*piid, out);
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID local_iid{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &local_iid)) return E_POINTER;
        if (local_iid == IID_IMarshal_ || local_iid == IID_IMarshal2_m)
            return tt::com_publish(out, static_cast<IMarshal_ *>(this), this);
        return qi_outer_ms(this, &local_iid, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid) override
    { return ftm_get_unmarshal_class(iid, pv ? pv : (void *)outer_, ctx, pvctx, flags, clsid); }
    HRESULT WINAPI TT_NOSP GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size) override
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
    Ftm *f = new (std::nothrow) Ftm;
    if (!f) return nullptr;
    f->inner.ftm = f; f->marshal.ftm = f; f->agile.ftm = f;
    f->outer = outer ? outer : &f->inner;
    return f;
}
HRESULT create_ftm(const GUID &iid, void **out)
{
    Ftm *f = new_ftm(nullptr);
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->inner.QueryInterface(iid, out);
    f->inner.Release();
    return hr;
}

/* the IMarshal that unmarshals data of class `clsid` */
HRESULT unmarshaller(const GUID &clsid, IMarshal_ **out)
{
    *out = nullptr;
    if (clsid == CLSID_StdMarshal_ || clsid == CLSID_FtmStdMarshal_) {
        StdMarshal *sm = new (std::nothrow) StdMarshal(nullptr);
        if (!sm) return E_OUTOFMEMORY;
        *out = sm;
        return S_OK;
    }
    if (clsid == CLSID_InProcFreeMarshaler_) return create_ftm(IID_IMarshal_, (void **)out);
    typedef HRESULT (WINAPI *cci_t)(const GUID &, tt::IUnknown *, DWORD, const GUID &, void **);
    cci_t cci = (cci_t)MARSHAL_BUILTIN("ole32", "CoCreateInstance");
    return cci ? cci(clsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */, IID_IMarshal_, (void **)out) : REGDB_E_CLASSNOTREG;
}
}   /* namespace */

TT_COM_CLASS(InProcFreeMarshaler, CLSID_InProcFreeMarshaler_, create_ftm)

static WINAPI __attribute__((noinline, cold))
HRESULT com_qi_ftm_marshal(tt::IUnknown *outer, void **out)
{
    if (!tt::com_outer_slot_ok(outer, 1)) return E_FAIL;
    { tt::AppCall app; outer->AddRef(); }
    auto *t = new (std::nothrow) FtmTearOff(outer);
    if (!t) {
        if (tt::com_outer_slot_ok(outer, 2)) { tt::AppCall app; outer->Release(); }
        return E_OUTOFMEMORY;
    }
    return tt::com_publish_owned(out, static_cast<IMarshal_ *>(t), t);
}

static WINAPI __attribute__((noinline, cold))
HRESULT com_qi_ftm_agile(tt::IUnknown *outer, void **out)
{
    if (!tt::com_outer_slot_ok(outer, 1)) return E_FAIL;
    { tt::AppCall app; outer->AddRef(); }
    if (!tt::com_poke_ptr_ms(out, static_cast<void *>(outer))) {
        if (tt::com_outer_slot_ok(outer, 2)) { tt::AppCall app; outer->Release(); }
        return E_POINTER;
    }
    return S_OK;
}

HRESULT WINAPI TT_NOSP tt_com_qi_ftm(tt::IUnknown *outer, const GUID &iid, void **out, bool with_agile)
{
    if (!tt::com_clear(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
    if (!outer) return E_INVALIDARG;
    if (*piid == IID_IMarshal_ || *piid == IID_IMarshal2_m) return com_qi_ftm_marshal(outer, out);
    if (with_agile && *piid == IID_IAgileObject_m) return com_qi_ftm_agile(outer, out);
    return E_NOINTERFACE;
}

HRESULT tt_marshal_wrap_sta_proxy(tt::IUnknown *obj, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    if (!obj) return E_INVALIDARG;
    if (!tt_probe_com_slots(obj, { 0 }, false)) return E_FAIL;
    GUID local_iid = *piid;
    auto safe_qi = [&](const GUID &g, void **dst) -> HRESULT {
        if (!tt_probe_com_slots(obj, { 0 }, false)) return E_FAIL;
        GUID giid = g;
        tt::AppCall app;
        return obj->QueryInterface(giid, dst);
    };
    bool proxy_iid = (local_iid == IID_IUnknown || local_iid == IID_IMarshal_ || local_iid == IID_IMarshal2_m ||
                      local_iid == IID_IClientSecurity_m || local_iid == IID_IMultiQI_m || local_iid == IID_IClassFactory_m);
    if (!proxy_iid) return safe_qi(local_iid, out);
    /* Objects that already implement IMarshal handle their own cross-apartment marshaling. */
    IMarshal_ *own_m = nullptr;
    if (safe_qi(IID_IMarshal_, (void **)&own_m) >= 0 && own_m) {
        safe_release(own_m);
        return safe_qi(local_iid, out);
    }
    tt::IUnknown *canon = nullptr;
    HRESULT hr = safe_qi(IID_IUnknown, (void **)&canon);
    if (hr < 0 || !canon) return hr < 0 ? hr : E_NOINTERFACE;
    /* Synthetic host-STA apartment ID (kSyntheticHostStaApt != 0 MTA) so re-marshaling carries STA origin. */
    StubMgr *sm = nullptr;
    tt::UnwindUndo sm_u(nullptr, stub_release_cpp_unwind, true);
    {
        tt::UnwindUndo canon_undo(canon, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
        sm = stub_get_or_create(canon, kSyntheticHostStaApt, &sm_u);
        canon_undo.end();
    }
    safe_release(canon);
    if (!sm) return E_OUTOFMEMORY;
    if (!stub_add_strong(sm)) {
        release_cpp_disarm(sm, sm_u);
        return CO_E_OBJNOTCONNECTED;
    }
    auto *pm = new (std::nothrow) InprocProxyManager(sm, kSyntheticHostStaApt, tt_com_apartment(), true, false);
    if (!pm) {
        stub_release_strong(sm, true);
        release_cpp_disarm(sm, sm_u);
        return E_OUTOFMEMORY;
    }
    hr = pm->qi(local_iid, out);
    pm->release();
    release_cpp_disarm(sm, sm_u);
    if (hr >= 0) tt_com_mark_security_initialized();
    return hr;
}

/* ---- standard ole32 IPSFactoryBuffer (CLSID_PSFactoryBuffer = {00000320-...}) ---- */
namespace tt_marshal_ps {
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
WINAPI TT_NOSP HRESULT proxy_ole_window_get_window(Ole32ProxyIface *This, HWND *phwnd);
WINAPI HRESULT proxy_ole_window_csh(Ole32ProxyIface *This, BOOL fEnterMode);
static void *const persist_proxy_vtbl[4] = {
    (void *)proxy_iface_qi, (void *)proxy_iface_addref, (void *)proxy_iface_release,
    (void *)proxy_persist_get_class_id,
};
static void *const ole_window_proxy_vtbl[5] = {
    (void *)proxy_iface_qi, (void *)proxy_iface_addref, (void *)proxy_iface_release,
    (void *)proxy_ole_window_get_window, (void *)proxy_ole_window_csh,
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
    case 0x00000114: return ole_window_proxy_vtbl; /* IOleWindow */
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

static void release_com_node(void *p)
{
    if (p) static_cast<tt::ComBoxNode<tt::IUnknown> *>(p)->release();
}

class Ole32StubBuffer final : public IRpcStubBuffer_m {
    LONG refs_ = 1;
    GUID iid_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    tt::ComBoxNode<tt::IUnknown> *server_ = nullptr;
    tt::ComBoxNode<tt::IUnknown> *snap_server()
    {
        tt::SysvScopedLock l(mu_);
        if (server_) server_->pin();
        return server_;
    }
public:
    Ole32StubBuffer(const GUID &iid, tt::ComBoxNode<tt::IUnknown> *srv) : iid_(iid), server_(srv) {}
    ~Ole32StubBuffer() { Disconnect(); pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IRpcStubBuffer_m)
            return tt::com_publish(out, static_cast<IRpcStubBuffer_m *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI Connect(tt::IUnknown *srv) override
    {
        if (!srv) return E_INVALIDARG;
        if (!tt_probe_com_iface(srv, 3, true)) return E_INVALIDARG;
        tt::SelfPin<Ole32StubBuffer> self_pin(this);
        GUID local_iid = iid_;
        tt::IUnknown *obj = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = srv->QueryInterface(local_iid, (void **)&obj); }
        tt::ComBoxNode<tt::IUnknown> *next = nullptr;
        if (hr >= 0 && obj) {
            next = tt::ComBoxNode<tt::IUnknown>::adopt(obj);
            if (!next) return E_OUTOFMEMORY;
        }
        tt::ComBoxNode<tt::IUnknown> *old = nullptr;
        {
            tt::SysvScopedLock l(mu_);
            old = server_;
            server_ = next;
        }
        if (old) old->release();
        return hr;
    }
    void WINAPI Disconnect() override
    {
        tt::ComBoxNode<tt::IUnknown> *old = nullptr;
        {
            tt::ScopedLock l(mu_);
            old = server_;
            server_ = nullptr;
        }
        if (old) old->release();
    }
    HRESULT WINAPI Invoke(void *pmsg, tt::IUnknown *pchan) override
    {
        auto *msg = (RPCOLEMESSAGE_ *)pmsg;
        if (!msg || !pchan) return E_INVALIDARG;
        RPCOLEMESSAGE_ msg_copy{};
        if (!tt_peek_copy(&msg_copy, msg, sizeof(msg_copy)) || !tt_mem_writable(msg, sizeof(RPCOLEMESSAGE_)))
            return E_POINTER;
        if ((msg_copy.ProcNum & ~0x8000u) != 3) return E_NOTIMPL;
        GUID local_iid = iid_;
        bool is_persist = (local_iid == IID_IPersist_m);
        bool is_window = (local_iid == IID_IOleWindow_m);
        bool is_typelib = (local_iid == IID_ITypeLib_m);
        if (!is_persist && !is_window && !is_typelib) return E_NOTIMPL;
        if (!tt_probe_com_slots(pchan, { 3 })) return E_INVALIDARG;
        tt::SelfPin<Ole32StubBuffer> self_pin(this);
        tt::ComBoxNode<tt::IUnknown> *node = snap_server();
        if (!node) return (HRESULT)0x8000FFFF;
        tt::UnwindUndo node_undo(node, release_com_node);
        tt::IUnknown *srv = node->ptr;
        if (!tt_probe_com_slots(srv, { 3 })) {
            node_undo.end();
            node->release();
            return E_INVALIDARG;
        }
        BYTE reply[sizeof(GUID) + sizeof(HRESULT)] = {};
        ULONG reply_len = 0;
        if (is_persist) {
            GUID clsid = {};
            HRESULT mhr;
            { tt::AppCall app; mhr = static_cast<IPersist_m *>(srv)->GetClassID(&clsid); }
            memcpy(reply, &clsid, sizeof(GUID));
            memcpy(reply + sizeof(GUID), &mhr, sizeof(HRESULT));
            reply_len = (ULONG)(sizeof(GUID) + sizeof(HRESULT));
        } else if (is_window) {
            HWND hwnd = nullptr;
            HRESULT mhr;
            { tt::AppCall app; mhr = static_cast<IOleWindow_m *>(srv)->GetWindow(&hwnd); }
            int32_t w = (int32_t)(intptr_t)hwnd;
            memcpy(reply, &w, sizeof(w));
            memcpy(reply + sizeof(w), &mhr, sizeof(HRESULT));
            reply_len = (ULONG)(sizeof(w) + sizeof(HRESULT));
        } else {
            DWORD count = 0;
            { tt::AppCall app; count = (DWORD)static_cast<ITypeLib_m *>(srv)->GetTypeInfoCount(); }
            HRESULT mhr = S_OK;
            memcpy(reply, &count, sizeof(DWORD));
            memcpy(reply + sizeof(DWORD), &mhr, sizeof(HRESULT));
            reply_len = (ULONG)(sizeof(DWORD) + sizeof(HRESULT));
        }
        node_undo.end();
        node->release();
        HRESULT hr;
        if (!tt::com_poke_u32_ms(&msg->BufferLength, reply_len)) {
            hr = E_POINTER;
        } else {
            auto *ch = static_cast<IRpcChannelBuffer_ *>(pchan);
            { tt::AppCall app; hr = ch->GetBuffer(msg, local_iid); }
            if (hr >= 0) {
                if (!tt_peek_copy(&msg_copy, msg, sizeof(msg_copy))) {
                    hr = E_POINTER;
                } else if (!msg_copy.Buffer || msg_copy.BufferLength < reply_len) {
                    hr = E_OUTOFMEMORY;
                } else if (!tt_poke_copy(msg_copy.Buffer, reply, reply_len)) {
                    hr = E_POINTER;
                }
            }
        }
        return hr;
    }
    IRpcStubBuffer_m *WINAPI IsIIDSupported(const GUID &iid) override
    {
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return nullptr;
        if (*piid == iid_) { AddRef(); return this; }
        return nullptr;
    }
    ULONG WINAPI CountRefs() override
    {
        tt::ScopedLock l(mu_);
        return server_ ? 1u : 0u;
    }
    HRESULT WINAPI DebugServerQueryInterface(void **ppv) override
    {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
        void *p = nullptr;
        {
            tt::ScopedLock l(mu_);
            p = server_ ? server_->ptr : nullptr;
        }
        if (!tt::com_poke_ptr_ms(ppv, p)) return E_POINTER;
        return p ? S_OK : (HRESULT)0x8000FFFF;
    }
    void WINAPI DebugServerRelease(void *) override {}
};

class Ole32ProxyBuffer final : public IRpcProxyBuffer_m {
    LONG refs_ = 1;
    GUID iid_;
    tt::IUnknown *outer_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    tt::ComBoxNode<tt::IUnknown> *channel_ = nullptr;
public:
    Ole32ProxyIface iface;
    Ole32ProxyBuffer(tt::IUnknown *outer, const GUID &iid, void *const *vtbl) : iid_(iid), outer_(outer ? outer : this)
    {
        iface.lpVtbl = vtbl;
        iface.owner = this;
    }
    ~Ole32ProxyBuffer() { Disconnect(); pthread_mutex_destroy(&mu_); }
    tt::IUnknown *ctrl() const { return outer_; }
    bool is_agg() const { return outer_ && outer_ != static_cast<const tt::IUnknown *>(this); }
    HRESULT outer_qi(const GUID &iid, void **out)
    {
        if (!is_agg()) return QueryInterface(iid, out);
        if (!tt::com_outer_slot_ok(outer_, 0)) {
            if (out) (void)tt::com_clear(out);
            return E_FAIL;
        }
        tt::AppCall app;
        return outer_->QueryInterface(iid, out);
    }
    ULONG outer_addref()
    {
        if (!is_agg()) return AddRef();
        if (!tt::com_outer_slot_ok(outer_, 1)) return 0;
        tt::AppCall app;
        return outer_->AddRef();
    }
    ULONG outer_release()
    {
        if (!is_agg()) return Release();
        if (!tt::com_outer_slot_ok(outer_, 2)) return 0;
        tt::AppCall app;
        return outer_->Release();
    }
    const GUID &iid() const { return iid_; }
    tt::ComBoxNode<tt::IUnknown> *snap_channel()
    {
        tt::SysvScopedLock l(mu_);
        if (channel_) channel_->pin();
        return channel_;
    }
    bool connected()
    {
        tt::ScopedLock l(mu_);
        return channel_ != nullptr;
    }
    [[gnu::noinline, gnu::cold]] static WINAPI HRESULT qi_agg_ms(Ole32ProxyBuffer *self, void **out)
    {
        if (!tt::com_outer_slot_ok(self->outer_, 1)) return E_FAIL;
        tt::SelfPin<Ole32ProxyBuffer> self_pin(self);
        self->outer_addref();
        bool ok = tt::com_poke_ptr_ms(out, static_cast<void *>(&self->iface));
        if (!ok) self->outer_release();
        return ok ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IRpcProxyBuffer_m)
            return tt::com_publish(out, static_cast<IRpcProxyBuffer_m *>(this), this);
        if (g == iid_) {
            if (is_agg()) return qi_agg_ms(this, out);
            return tt::com_publish(out, static_cast<void *>(&iface), this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI Connect(tt::IUnknown *chan) override
    {
        if (!chan) return E_INVALIDARG;
        if (!tt_probe_com_iface(chan, 3, true)) return E_INVALIDARG;
        tt::SelfPin<Ole32ProxyBuffer> self_pin(this);
        { tt::AppCall app; chan->AddRef(); }
        tt::ComBoxNode<tt::IUnknown> *next = tt::ComBoxNode<tt::IUnknown>::adopt(chan);
        if (!next) return E_OUTOFMEMORY;
        tt::ComBoxNode<tt::IUnknown> *old = nullptr;
        {
            tt::SysvScopedLock l(mu_);
            old = channel_;
            channel_ = next;
        }
        if (old) old->release();
        return S_OK;
    }
    void WINAPI Disconnect() override
    {
        tt::ComBoxNode<tt::IUnknown> *old = nullptr;
        {
            tt::ScopedLock l(mu_);
            old = channel_;
            channel_ = nullptr;
        }
        if (old) old->release();
    }
};
static HRESULT proxy_call_out_buf(Ole32ProxyIface *This, void *out_val, size_t val_size)
{
    if (!out_val || !tt_mem_writable(out_val, val_size)) return E_POINTER;
    if (!This || !tt_mem_readable(This, sizeof(*This)) || !This->owner) return (HRESULT)0x8000FFFF;
    Ole32ProxyBuffer *owner = This->owner;
    tt::SelfPin<Ole32ProxyBuffer> owner_pin(owner);
    GUID local_iid = owner->iid();
    tt::ComBoxNode<tt::IUnknown> *node = owner->snap_channel();
    if (!node) return RPC_E_DISCONNECTED_M;
    tt::UnwindUndo node_undo(node, release_com_node);
    auto *ch = static_cast<IRpcChannelBuffer_ *>(node->ptr);
    if (!tt_probe_com_slots(ch, { 3, 4, 5 })) {
        node_undo.end();
        node->release();
        return E_INVALIDARG;
    }
    RPCOLEMESSAGE_ msg = {};
    msg.ProcNum = 3;
    msg.BufferLength = 0;
    msg.DataRepresentation = 0x10;
    HRESULT hr;
    { tt::AppCall app; hr = ch->GetBuffer(&msg, local_iid); }
    if (hr >= 0) {
        ULONG status = 0;
        { tt::AppCall app; hr = ch->SendReceive(&msg, &status); }
        bool sent = (hr >= 0);
        BYTE val_buf[sizeof(GUID)] = {};
        bool have_val = false;
        if (sent) {
            size_t need = val_size + sizeof(HRESULT);
            BYTE reply[sizeof(GUID) + sizeof(HRESULT)] = {};
            if (msg.Buffer && msg.BufferLength >= need && tt_peek_copy(reply, msg.Buffer, need)) {
                memcpy(val_buf, reply, val_size);
                HRESULT mhr = S_OK;
                memcpy(&mhr, reply + val_size, sizeof(HRESULT));
                hr = mhr;
                have_val = true;
            } else {
                hr = (HRESULT)0x800706F7 /* HRESULT_FROM_WIN32(RPC_X_BAD_STUB_DATA) */;
            }
        }
        if (sent && msg.Buffer) { tt::AppCall app; ch->FreeBuffer(&msg); }
        if (have_val && !tt_poke_copy(out_val, val_buf, val_size)) hr = E_POINTER;
    }
    node_undo.end();
    node->release();
    return hr;
}
WINAPI HRESULT proxy_iface_qi(Ole32ProxyIface *This, const GUID &iid, void **out) { return This->owner->outer_qi(iid, out); }
WINAPI ULONG proxy_iface_addref(Ole32ProxyIface *This) { return This->owner->outer_addref(); }
WINAPI ULONG proxy_iface_release(Ole32ProxyIface *This) { return This->owner->outer_release(); }
WINAPI HRESULT proxy_persist_get_class_id(Ole32ProxyIface *This, GUID *clsid)
{
    return proxy_call_out_buf(This, clsid, sizeof(GUID));
}
WINAPI TT_NOSP HRESULT proxy_ole_window_get_window(Ole32ProxyIface *This, HWND *phwnd)
{
    if (!phwnd) return E_POINTER;
    if (!tt::com_clear(phwnd)) return E_POINTER;
    int32_t w = 0;
    HRESULT hr = proxy_call_out_buf(This, &w, sizeof(w));
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(phwnd), (void *)(intptr_t)w)) return E_POINTER;
    return hr;
}
WINAPI HRESULT proxy_ole_window_csh(Ole32ProxyIface *This, BOOL)
{
    return (This && This->owner && This->owner->connected()) ? E_NOTIMPL : RPC_E_DISCONNECTED_M;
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
        ULONG WINAPI __attribute__((no_stack_protector)) Release() override { return owner_->Release(); }
        HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
        {
            if (!tt::com_clear(out)) return E_POINTER;
            const GUID *piid = tt_refiid_ptr(iid);
            if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
            typedef HRESULT (WINAPI *odh_t)(const GUID *, tt::IUnknown *, const GUID *, void **);
            auto odh = (odh_t)MARSHAL_BUILTIN("ole32", "OleCreateDefaultHandler");
            return odh ? odh(&CLSID_PSFactoryBuffer_, outer, piid, out) : (HRESULT)0x80040111;
        }
        HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
    };
    LONG refs_ = 1;
    ClassFactoryTearOff cf_{ this };
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        void *p = nullptr;
        if (g == IID_IUnknown || g == IID_IPSFactoryBuffer_m) p = this;
        else if (g == IID_IClassFactory_m) p = static_cast<IClassFactory_m *>(&cf_);
        else return E_NOINTERFACE;
        return tt::com_publish(out, p, this);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI CreateProxy(tt::IUnknown *outer, const GUID &iid, void **proxy, void **ppv) override
    {
        if (!proxy || !ppv || !tt_mem_writable(proxy, sizeof(*proxy)) || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
        if (!zero_out(proxy) || !zero_out(ppv)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        void *const *vtbl = ole32_std_iid_vtbl(*piid);
        if (!vtbl) return E_NOINTERFACE;
        if (outer && !tt::com_outer_slot_ok(outer, 1)) return E_FAIL;
        Ole32ProxyBuffer *p = new (std::nothrow) Ole32ProxyBuffer(outer, *piid, vtbl);
        if (!p) return E_OUTOFMEMORY;
        tt::UnwindUndo p_undo(p, [](void *x) { static_cast<Ole32ProxyBuffer *>(x)->Release(); });
        p->outer_addref();
        if (!tt::com_poke_ptr_ms(proxy, static_cast<void *>(static_cast<IRpcProxyBuffer_m *>(p))) ||
            !tt::com_poke_ptr_ms(ppv, static_cast<void *>(&p->iface))) {
            (void)tt::com_clear(proxy);
            p->outer_release();
            p_undo.end();
            p->Release();
            return E_POINTER;
        }
        p_undo.end();
        return S_OK;
    }
    HRESULT WINAPI CreateStub(const GUID &iid, tt::IUnknown *server, void **stub) override
    {
        if (!tt::com_clear(stub)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        GUID local_iid = *piid;
        if (!is_ole32_std_iid(local_iid)) return E_NOINTERFACE;
        tt::ComBoxNode<tt::IUnknown> *node = nullptr;
        if (server) {
            if (!tt::com_outer_slot_ok(server, 0)) return E_FAIL;
            tt::IUnknown *obj = nullptr;
            HRESULT hr;
            { tt::AppCall app; hr = server->QueryInterface(local_iid, (void **)&obj); }
            if (hr < 0) return hr;
            if (obj) {
                node = tt::ComBoxNode<tt::IUnknown>::adopt(obj);
                if (!node) return E_OUTOFMEMORY;
            }
        }
        auto *s = new (std::nothrow) Ole32StubBuffer(local_iid, node);
        if (!s) {
            if (node) node->release();
            return E_OUTOFMEMORY;
        }
        return tt::com_publish_owned(stub, static_cast<IRpcStubBuffer_m *>(s), s);
    }
};

HRESULT create_ole32_psfactory(const GUID &iid, void **out)
{
    Ole32PSFactoryBuffer *f = new (std::nothrow) Ole32PSFactoryBuffer();
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(iid, out);
    f->Release();
    return hr;
}
}   /* namespace */
TT_COM_CLASS(PSFactoryBuffer, CLSID_PSFactoryBuffer_, create_ole32_psfactory)

static bool valid_com_iface_ptr(const void *p)
{
    return tt_probe_com_iface(p, 3, true);
}
static WINAPI HRESULT tt_CoGetMarshalSizeMax(ULONG *size, const GUID *iid, tt::IUnknown *unk, DWORD ctx, void *pvctx, DWORD flags)
{
    if (!size || !tt::com_poke_u32_ms(size, 0u)) return E_INVALIDARG;
    if (!iid || !tt_mem_readable(iid, sizeof(GUID)) || !unk || ctx > 5 || pvctx != nullptr || (flags & ~7u) != 0) return E_INVALIDARG;
    if (!valid_com_iface_ptr(unk)) return E_INVALIDARG;
    GUID local_iid;
    memcpy(&local_iid, iid, sizeof(local_iid));
    IMarshal_ *custom = nullptr;
    GUID giid_m = IID_IMarshal_;
    HRESULT qhr;
    { tt::AppCall app; qhr = unk->QueryInterface(giid_m, (void **)&custom); }
    if (qhr >= 0 && custom) {
        tt::UnwindUndo custom_undo(custom, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
        if (!tt_probe_com_slots(custom, { 4 })) { custom_undo.end(); safe_release(custom); return E_INVALIDARG; }
        void *vt = nullptr;
        if (!tt_peek_ptr(custom, &vt)) { custom_undo.end(); safe_release(custom); return E_INVALIDARG; }
        bool is_std = vt && (vt == __atomic_load_n(&g_stdmarshal_vtbl, __ATOMIC_ACQUIRE) ||
                             vt == __atomic_load_n(&g_proxymarshal_vtbl, __ATOMIC_ACQUIRE) ||
                             (vt == __atomic_load_n(&g_ftm_vtbl, __ATOMIC_ACQUIRE) &&
                              ctx != MSHCTX_INPROC && ctx != MSHCTX_CROSSCTX));
        DWORD n = 0;
        HRESULT hr;
        { tt::AppCall app; hr = custom->GetMarshalSizeMax(local_iid, unk, ctx, pvctx, flags, &n); }
        custom_undo.end();
        safe_release(custom);
        if (hr >= 0) {
            if (is_std) {
                if (!tt::com_poke_u32_ms(size, n)) return E_POINTER;
            } else {
                if (n > 0xFFFFFFFFu - kSizeofObjref) return E_OUTOFMEMORY;
                if (!tt::com_poke_u32_ms(size, n + kSizeofObjref)) return E_POINTER;
            }
        }
        return hr;
    }
    StdMarshal sm(nullptr);
    DWORD n = 0;
    HRESULT hr = sm.GetMarshalSizeMax(local_iid, unk, ctx, pvctx, flags, &n);
    if (hr >= 0 && !tt::com_poke_u32_ms(size, n)) return E_POINTER;
    return hr;
}
static HRESULT co_marshal_interface_impl(IStream_ *st, const GUID *iid, tt::IUnknown *unk, DWORD ctx, void *pvctx, DWORD flags,
                                         bool trusted_mem_st, long apt_override = -1)
{
    if (!st || !iid || !tt_mem_readable(iid, sizeof(GUID)) || !unk || ctx > 5 || pvctx != nullptr || (flags & ~7u) != 0) return E_INVALIDARG;
    if ((!trusted_mem_st && !is_memstream(st) && !valid_com_iface_ptr(st)) || !valid_com_iface_ptr(unk)) return E_INVALIDARG;
    GUID local_iid;
    memcpy(&local_iid, iid, sizeof(local_iid));
    tt::IUnknown *probe = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = unk->QueryInterface(local_iid, (void **)&probe); }   /* E_NOINTERFACE before anything is written */
    if (hr < 0) return hr;
    tt::UnwindUndo probe_undo(probe, [](void *p) { if (p) safe_release(static_cast<tt::IUnknown *>(p)); });
    IMarshal_ *m = nullptr;
    GUID giid_m = IID_IMarshal_;
    HRESULT mhr;
    { tt::AppCall app; mhr = unk->QueryInterface(giid_m, (void **)&m); }
    if (mhr < 0 || !m) {
        StdMarshal sm(nullptr, apt_override);
        hr = sm.marshal_std(st, local_iid, unk, ctx, pvctx, flags, probe, true, trusted_mem_st);
    } else {
        tt::UnwindUndo m_undo(m, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
        void *pm_vtbl = __atomic_load_n(&g_proxymarshal_vtbl, __ATOMIC_ACQUIRE);
        void *m_vtbl = nullptr;
        if (pm_vtbl && tt_peek_ptr(m, &m_vtbl) && m_vtbl == pm_vtbl) {
            tt::AppCall app;
            hr = m->MarshalInterface(st, local_iid, unk, ctx, pvctx, flags);
        } else {
            GUID unm_clsid{};
            if (!tt_probe_com_slots(m, { 3 })) {
                hr = E_INVALIDARG;
            } else {
                tt::AppCall app;
                hr = m->GetUnmarshalClass(local_iid, unk, ctx, pvctx, flags, &unm_clsid);
            }
            if (hr >= 0) {
                if (unm_clsid == CLSID_StdMarshal_ || unm_clsid == CLSID_FtmStdMarshal_) {
                    /* Standard marshaler writes its own OBJREF_STANDARD/OBJREF_HANDLER directly (no custom header, no GetMarshalSizeMax). */
                    if (!tt_probe_com_slots(m, { 5 })) hr = E_INVALIDARG;
                    else { tt::AppCall app; hr = m->MarshalInterface(st, local_iid, unk, ctx, pvctx, flags); }
                } else {
                    ObjrefCustom h = { OBJREF_SIGNATURE, OBJREF_CUSTOM, local_iid, unm_clsid, 0, 0 };
                    if (!tt_probe_com_slots(m, { 4, 5 })) {
                        hr = E_INVALIDARG;
                    } else {
                        { tt::AppCall app; hr = m->GetMarshalSizeMax(local_iid, unk, ctx, pvctx, flags, &h.size); }
                        if (hr >= 0) hr = write_all(st, &h, sizeof h, trusted_mem_st);
                        if (hr >= 0) { tt::AppCall app; hr = m->MarshalInterface(st, local_iid, unk, ctx, pvctx, flags); }
                    }
                }
            }
        }
        m_undo.end();
        safe_release(m);
    }
    probe_undo.end();
    if (probe) safe_release(probe);
    if (hr >= 0) {
        tt_com_mark_security_initialized();
        tt_rpc_server_start();
    }
    return hr;
}
static WINAPI HRESULT tt_CoMarshalInterface(IStream_ *st, const GUID *iid, tt::IUnknown *unk, DWORD ctx, void *pvctx, DWORD flags)
{
    return co_marshal_interface_impl(st, iid, unk, ctx, pvctx, flags, false);
}
static WINAPI HRESULT tt_CoUnmarshalInterface(IStream_ *st, const GUID *iid, void **out)
{
    if (!out || !tt::com_clear(out)) return E_INVALIDARG;
    if (!st || !iid || !tt_mem_readable(iid, sizeof(GUID))) return E_INVALIDARG;
    GUID local_iid;
    memcpy(&local_iid, iid, sizeof(local_iid));
    if (tt_com_apartment() < 0) { tt_set_last_error(0); return CO_E_NOTINITIALIZED; }
    if (!is_memstream(st) && !valid_com_iface_ptr(st)) return E_INVALIDARG;
    ObjrefHeader hdr{};
    HRESULT hr = read_all(st, &hdr, sizeof hdr);
    if (hr < 0) return hr;
    if (hdr.signature != OBJREF_SIGNATURE) return RPC_E_INVALID_OBJREF;
    if (hdr.flags == OBJREF_STANDARD || hdr.flags == OBJREF_HANDLER) {
        StdMarshal sm(nullptr);
        return sm.unmarshal_std_tail(st, hdr, local_iid, out);
    }
    if (hdr.flags != OBJREF_CUSTOM) return RPC_E_INVALID_OBJREF;
    ObjrefCustomTail tail{};
    hr = read_all(st, &tail, sizeof tail);
    if (hr < 0) return hr;
    IMarshal_ *m = nullptr;
    hr = unmarshaller(tail.clsid, &m);
    if (hr < 0 || !m) return hr < 0 ? hr : E_NOINTERFACE;
    tt::UnwindUndo m_undo(m, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
    static const GUID null = {};
    if (!tt_probe_com_slots(m, { 6 })) {
        hr = E_INVALIDARG;
    } else {
        tt::AppCall app;
        hr = m->UnmarshalInterface(st, local_iid == null ? hdr.iid : local_iid, out);   /* IID_NULL: the marshalled interface */
    }
    m_undo.end();
    safe_release(m);
    if (hr >= 0) tt_com_mark_security_initialized();
    return hr;
}
static WINAPI HRESULT tt_CoReleaseMarshalData(IStream_ *st)
{
    if (!st || (!is_memstream(st) && !valid_com_iface_ptr(st))) return E_INVALIDARG;
    ObjrefHeader hdr{};
    HRESULT hr = read_all(st, &hdr, sizeof hdr);
    if (hr < 0) return hr;
    if (hdr.signature != OBJREF_SIGNATURE) return RPC_E_INVALID_OBJREF;
    if (hdr.flags == OBJREF_STANDARD || hdr.flags == OBJREF_HANDLER) {
        StdMarshal sm(nullptr);
        return sm.release_std_tail(st, hdr);
    }
    if (hdr.flags != OBJREF_CUSTOM) return RPC_E_INVALID_OBJREF;
    ObjrefCustomTail tail{};
    hr = read_all(st, &tail, sizeof tail);
    if (hr < 0) return hr;
    IMarshal_ *m = nullptr;
    hr = unmarshaller(tail.clsid, &m);
    if (hr < 0 || !m) return hr < 0 ? hr : E_NOINTERFACE;
    tt::UnwindUndo m_undo(m, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
    if (!tt_probe_com_slots(m, { 7 })) hr = E_INVALIDARG;
    else { tt::AppCall app; hr = m->ReleaseMarshalData(st); }
    m_undo.end();
    safe_release(m);
    return hr;
}
HRESULT tt_marshal_cross_apt(tt::IUnknown *obj, long src_apt, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
    if (!obj) return E_INVALIDARG;
    GUID local_iid = *piid;
    IStream_ *st = tt_create_memory_stream();
    if (!st) return E_OUTOFMEMORY;
    tt::UnwindUndo st_undo(st, [](void *p) { static_cast<IStream_ *>(p)->Release(); });
    HRESULT hr = co_marshal_interface_impl(st, &local_iid, obj, MSHCTX_INPROC, nullptr, MSHLFLAGS_NORMAL, true, src_apt);
    if (hr >= 0) {
        st->Seek(0, 0, nullptr);
        hr = tt_CoUnmarshalInterface(st, &local_iid, out);
        if (hr < 0) {
            st->Seek(0, 0, nullptr);
            tt_CoReleaseMarshalData(st);
        }
    }
    st_undo.end();
    st->Release();
    return hr;
}
HRESULT tt_marshal_interface_with_apt(void *stream, const GUID &iid, tt::IUnknown *obj,
                                      DWORD ctx, DWORD flags, long src_apt)
{
    return co_marshal_interface_impl(static_cast<IStream_ *>(stream), &iid, obj, ctx, nullptr, flags, true, src_apt);
}
size_t tt_marshal_encode_orpc_objref(const void *orpc_ref, long apt, void *buf, size_t cap)
{
    constexpr size_t need = sizeof(ObjrefStdWire) + kRemoteWireBytes;
    if (!orpc_ref || !buf || cap < need) return 0;
    orpc::ObjRef ref{};
    memcpy(&ref, orpc_ref, sizeof ref);
    RemoteData rd = { REMOTE_MAGIC, ref };
    ObjrefStdWire w{};
    w.signature = OBJREF_SIGNATURE;
    w.flags = OBJREF_STANDARD;
    w.iid = ref.iid;
    w.std.flags = 0;
    w.std.cPublicRefs = (ref.flags & orpc::REF_TABLE) ? 0u : 5u;
    w.std.oxid = make_oxid(ref.pid, apt);
    w.std.oid = 0;
    w.sa.wNumEntries = (WORD)(kRemoteWireBytes / 2);
    w.sa.wSecurityOffset = 0;
    BYTE tail[kRemoteWireBytes] = {};
    memcpy(tail, &rd, sizeof rd);
    memcpy(buf, &w, sizeof w);
    memcpy((BYTE *)buf + sizeof w, tail, sizeof tail);
    return need;
}
static WINAPI HRESULT tt_CoGetStandardMarshal(const GUID *iid, tt::IUnknown *unk, DWORD ctx, void *pvctx, DWORD flags, IMarshal_ **out)
{
    if (!out || !tt::com_clear(out)) return E_INVALIDARG;
    if (!iid || !tt_mem_readable(iid, sizeof(GUID)) || ctx > 5 || pvctx != nullptr || (flags & ~7u) != 0) return E_INVALIDARG;
    if (unk && !valid_com_iface_ptr(unk)) return E_INVALIDARG;
    StdMarshal *m = new (std::nothrow) StdMarshal(unk);
    return tt::com_publish_owned(out, static_cast<IMarshal_ *>(m), m);
}
static WINAPI HRESULT tt_CoCreateFreeThreadedMarshaler(tt::IUnknown *outer, tt::IUnknown **out)
{
    if (!out || !tt::com_clear(out)) return E_INVALIDARG;
    Ftm *f = new_ftm(outer);
    if (!f) return E_OUTOFMEMORY;
    return tt::com_publish_owned(out, static_cast<tt::IUnknown *>(&f->inner), &f->inner);
}
static WINAPI HRESULT tt_CoDisconnectObject(tt::IUnknown *unk, DWORD reserved)
{
    if (reserved != 0 || !unk) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return (HRESULT)0x800401F0;   /* CO_E_NOTINITIALIZED */
    if (!valid_com_iface_ptr(unk)) return E_INVALIDARG;
    IMarshal_ *m = nullptr;
    GUID giid_m = IID_IMarshal_;
    HRESULT qhr;
    { tt::AppCall app; qhr = unk->QueryInterface(giid_m, (void **)&m); }
    if (qhr >= 0 && m) {
        tt::UnwindUndo m_undo(m, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
        HRESULT hr;
        if (!tt_probe_com_slots(m, { 8 })) hr = E_INVALIDARG;
        else { tt::AppCall app; hr = m->DisconnectObject(0); }
        m_undo.end();
        safe_release(m);
        return hr;
    }
    if (tt::IUnknown *id = tt::com_identity(unk)) disconnect(id);
    return S_OK;
}
static WINAPI HRESULT tt_CoMarshalInterThreadInterfaceInStream(const GUID *iid, tt::IUnknown *unk, IStream_ **out)
{
    if (!out || !tt::com_clear(out)) return E_INVALIDARG;
    if (!iid || !tt_mem_readable(iid, sizeof(GUID)) || !unk) return E_INVALIDARG;
    IStream_ *s = tt_create_memory_stream();
    if (!s) return E_OUTOFMEMORY;
    if (!__atomic_load_n(&g_memstream_vtbl, __ATOMIC_RELAXED))
        __atomic_store_n(&g_memstream_vtbl, *(void *const *)s, __ATOMIC_RELEASE);
    tt::UnwindUndo s_undo(s, [](void *p) { static_cast<IStream_ *>(p)->Release(); });
    HRESULT hr = co_marshal_interface_impl(s, iid, unk, MSHCTX_INPROC, nullptr, MSHLFLAGS_NORMAL, true);
    if (hr < 0) { s_undo.end(); s->Release(); return hr; }
    s->Seek(0, 0, nullptr);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), s)) {
        tt_CoReleaseMarshalData(s);
        s_undo.end();
        s->Release();
        return E_POINTER;
    }
    s_undo.end();
    return S_OK;
}
static WINAPI HRESULT tt_CoGetInterfaceAndReleaseStream(IStream_ *st, const GUID *iid, void **out)
{
    if (!st || (!is_memstream(st) && !valid_com_iface_ptr(st))) {
        if (out) (void)tt::com_clear(out);
        return E_INVALIDARG;
    }
    tt::UnwindUndo st_undo(st, [](void *p) { safe_release(static_cast<tt::IUnknown *>(p)); });
    HRESULT hr = tt_CoUnmarshalInterface(st, iid, out);
    st_undo.end();
    safe_release(st);
    return hr;
}

/* ---- proxy/stub CLSIDs ---- */
namespace {
struct PsRegEntry { GUID iid; GUID clsid; int64_t apt; };
pthread_mutex_t ps_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<PsRegEntry> ps_registered;   /* CoRegisterPSClsid: this process only */
uint32_t ps_registered_count = 0;
}
bool tt_marshal_lookup_registered_ps(const GUID &iid, GUID *clsid)
{
    if (__atomic_load_n(&ps_registered_count, __ATOMIC_ACQUIRE) == 0) return false;
    tt::SysvScopedLock l(ps_lock);
    for (const auto &p : ps_registered) if (p.iid == iid) { *clsid = p.clsid; return true; }
    return false;
}
void tt_marshal_clear_registered_ps(long apt)
{
    (void)apt;
    extern bool tt_com_has_any_apartment(void);
    if (tt_com_has_any_apartment()) return;   /* CoRegisterPSClsid is process-wide until the last COM apartment exits */
    tt::SysvScopedLock l(ps_lock);
    ps_registered.clear();
    __atomic_store_n(&ps_registered_count, 0u, __ATOMIC_RELEASE);
    orpc::invalidate_neg_cache();
}
static WINAPI HRESULT tt_CoRegisterPSClsid(const GUID *iid, const GUID *clsid)
{
    if (!iid || !clsid || !tt_mem_readable(iid, sizeof(GUID)) || !tt_mem_readable(clsid, sizeof(GUID))) return E_INVALIDARG;
    GUID local_iid, local_clsid;
    memcpy(&local_iid, iid, sizeof(local_iid));
    memcpy(&local_clsid, clsid, sizeof(local_clsid));
    long cur_apt = tt_com_apartment();
    if (cur_apt < 0) return (HRESULT)0x800401F0;   /* CO_E_NOTINITIALIZED */
    tt::SysvScopedLock l(ps_lock);
    for (auto &p : ps_registered) if (p.iid == local_iid) { p.clsid = local_clsid; p.apt = cur_apt; orpc::invalidate_neg_cache(); return S_OK; }
    if (!tt::try_vec_grow(ps_registered, ps_registered.size() + 1)) return E_OUTOFMEMORY;
    ps_registered.push_back({ local_iid, local_clsid, cur_apt });
    __atomic_store_n(&ps_registered_count, (uint32_t)ps_registered.size(), __ATOMIC_RELEASE);
    orpc::invalidate_neg_cache();
    return S_OK;
}
static WINAPI HRESULT tt_CoGetPSClsid(const GUID *iid, GUID *clsid)
{
    if (tt_com_apartment() < 0) return (HRESULT)0x800401F0;   /* CO_E_NOTINITIALIZED */
    if (!clsid || !iid || !tt_mem_readable(iid, sizeof(GUID)) || !tt_mem_writable(clsid, sizeof(GUID))) return E_INVALIDARG;
    GUID local_iid, found_clsid;
    bool found = false;
    memcpy(&local_iid, iid, sizeof(local_iid));
    if (__atomic_load_n(&ps_registered_count, __ATOMIC_ACQUIRE) != 0) {
        tt::SysvScopedLock l(ps_lock);
        for (auto &p : ps_registered) if (p.iid == local_iid) { found_clsid = p.clsid; found = true; break; }
    }
    if (found) return tt_poke_copy(clsid, &found_clsid, sizeof(found_clsid)) ? S_OK : E_POINTER;
    GUID sxs_clsid{};
    if (tt_sxs_com_proxy(local_iid, &sxs_clsid))
        return tt_poke_copy(clsid, &sxs_clsid, sizeof(sxs_clsid)) ? S_OK : E_POINTER;
    char path[96];
    snprintf(path, sizeof path, "Interface\\{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}\\ProxyStubClsid32", local_iid.d1, local_iid.d2, local_iid.d3,
             local_iid.d4[0], local_iid.d4[1], local_iid.d4[2], local_iid.d4[3], local_iid.d4[4], local_iid.d4[5], local_iid.d4[6], local_iid.d4[7]);
    WCHAR wpath[96], value[64];
    tt_utf8_to_utf16(path, -1, wpath, 96);
    typedef LONG (WINAPI *getv_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    getv_t getv = (getv_t)MARSHAL_BUILTIN("advapi32", "RegGetValueW");
    DWORD size = sizeof value;
    HANDLE hkcr = (HANDLE)(LONG_PTR)(LONG)0x80000000 /* HKEY_CLASSES_ROOT */;
    LONG rc = getv ? getv(hkcr, wpath, nullptr, 0x2 /* RRF_RT_REG_SZ */, nullptr, value, &size) : 1;
    if (rc && getv) {
        size = sizeof value;
        rc = getv(hkcr, wpath, nullptr, 0x2u | (TT_64 ? 0x00020000u /* RRF_SUBKEY_WOW6432KEY */ : 0x00010000u /* RRF_SUBKEY_WOW6464KEY */),
                  nullptr, value, &size);
    }
    GUID reg_clsid{};
    if (rc || !tt_guid_parse_w(value, &reg_clsid, TT_GUID_BRACED_ONLY)) {
        if (is_ole32_std_iid(local_iid)) return tt_poke_copy(clsid, &CLSID_PSFactoryBuffer_, sizeof(GUID)) ? S_OK : E_POINTER;
        return REGDB_E_IIDNOTREG;
    }
    return tt_poke_copy(clsid, &reg_clsid, sizeof(reg_clsid)) ? S_OK : E_POINTER;
}

TT_EXPORTS("ole32", ole32_marshal, TT_X(CoMarshalInterface), TT_X(CoUnmarshalInterface), TT_X(CoReleaseMarshalData),
    TT_X(CoMarshalInterThreadInterfaceInStream), TT_X(CoGetInterfaceAndReleaseStream), TT_X(CoGetMarshalSizeMax),
    TT_X(CoGetStandardMarshal), TT_X(CoCreateFreeThreadedMarshaler), TT_X(CoDisconnectObject), TT_X(CoRegisterPSClsid),
    TT_X(CoGetPSClsid))
