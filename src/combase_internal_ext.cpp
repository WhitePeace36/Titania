/*
 * combase.dll Wave CB-3 (Topic 560): Final 34 combase.dll exports -> 100.0% real (353/353, 0 stubs, 0 missing).
 *
 * Exports (34 total, all registered in TT_EXPORTS("combase", combase_internal_ext, ...)):
 *  - Exception Filters (4):
 *      InternalAppInvokeExceptionFilter, InternalCallAsProxyExceptionFilter,
 *      InternalCallFrameExceptionFilter, InternalServerExceptionFilter
 *  - Class Cache & DDE (4):
 *      InternalCCFreeUnused, InternalCCGetClassInformationForDde,
 *      InternalCCGetClassInformationFromKey, InternalCCSetDdeServerWindow
 *  - ObjRef / OXID / Standard Marshaling / Identity (8):
 *      InternalCompleteObjRef, InternalCreateCAggId, InternalCreateIdentityHandler,
 *      InternalFillLocalOXIDInfo, InternalFreeObjRef, InternalMarshalObjRef,
 *      InternalReleaseMarshalObjRef, InternalUnmarshalObjRef
 *  - Apartment / Call Control / Channel / STA & Stub Invoke (9):
 *      InternalCMLSendReceive, InternalCallerIsAppContainer, InternalCanMakeOutCall,
 *      InternalDoATClassCreate, InternalIsApartmentInitialized, InternalOleModalLoopBlockFn,
 *      InternalSTAInvoke, InternalSetAptCallCtrlOnTlsIfRequired, InternalStubInvoke
 *  - Surrogate / Disconnect / Window Prop / DragDrop / WOW / Hook (9):
 *      HkOleRegisterObject, InternalCoIsSurrogateProcess, InternalCoRegisterDisconnectCallback,
 *      InternalCoRegisterSurrogatedObject, InternalCoUnregisterDisconnectCallback,
 *      InternalGetWindowPropInterface, InternalNotifyDDStartOrStop,
 *      InternalRegisterWindowPropInterface, InternalSetOleThunkWowPtr
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/builtin_api.h"
#include "util/call_refs.h"
#include "util/code_ptr.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/win_id.h"
extern "C" void tt_com_safe_release(void *);
#include "user.h"
#include "com.h"
#include "util/com_publish.h"
#include "com_server.h"
#include "ndr.h"
#include "orpc.h"
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <algorithm>
#include <new>
#include <unordered_map>
#include <unordered_set>
#include <vector>

WINAPI long tt_com_apartment(void);                 /* src/misc.cpp */
void *tt_ole_tls_alloc(void);                /* src/misc.cpp */
bool tt_ole32_is_surrogate_registered(void); /* src/ole32_ext.cpp */

/* ================================================================== Named COM namespace
 * All guest-visible COM interfaces and concrete classes MUST live in a named namespace
 * (never an anonymous namespace) to avoid GCC -O2 IPA devirtualization hazards.
 */
namespace combase_internal_ext {

constexpr HRESULT CO_E_NOTINITIALIZED_            = (HRESULT)0x800401F0;
constexpr HRESULT CO_E_OBJNOTCONNECTED_           = (HRESULT)0x800401FD;
constexpr HRESULT RPC_E_CALL_CANCELED_            = (HRESULT)0x80010002;
constexpr HRESULT RPC_E_CANTCALLOUT_ININPUTSYNC_  = (HRESULT)0x8001010D;
constexpr HRESULT RPC_E_INVALID_OBJREF_           = (HRESULT)0x8001011D;

constexpr DWORD MSHCTX_INPROC_                    = 3u;
constexpr DWORD MSHCTX_CROSSCTX_                  = 4u;
constexpr DWORD MSHLFLAGS_NORMAL_                 = 0u;
constexpr DWORD MSHLFLAGS_TABLESTRONG_            = 1u;
constexpr DWORD MSHLFLAGS_TABLEWEAK_              = 2u;
constexpr DWORD MSHLFLAGS_NOPING_                 = 4u;
constexpr DWORD MSHLFLAGS_VALID_MASK_             = MSHLFLAGS_TABLESTRONG_ | MSHLFLAGS_TABLEWEAK_ | MSHLFLAGS_NOPING_;

constexpr DWORD OBJREF_SIGNATURE_                 = 0x574F454Du; /* 'MEOW' */
constexpr DWORD OBJREF_STANDARD_                  = 0x00000001u;
constexpr DWORD OBJREF_HANDLER_                   = 0x00000002u;
constexpr DWORD OBJREF_CUSTOM_                    = 0x00000004u;
constexpr DWORD OBJREF_EXTENDED_                  = 0x00000008u;

constexpr DWORD CLSCTX_INPROC_SERVER_             = 0x1u;
constexpr DWORD CLSCTX_LOCAL_SERVER_              = 0x4u;
constexpr DWORD CLSCTX_ALL_                       = 0x17u;

constexpr DWORD CALLCAT_SYNCHRONOUS_              = 1u;
constexpr DWORD CALLCAT_INPUTSYNC_                = 3u;
constexpr DWORD CALLCAT_INTERNALINPUTSYNC_        = 5u;
constexpr DWORD CALLCAT_MAX_                      = 6u;

constexpr LONG EXCEPTION_CONTINUE_SEARCH_         = 0;
constexpr LONG EXCEPTION_EXECUTE_HANDLER_         = 1;

TT_GUID(IID_IMarshal_,      0x00000003, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IStdIdentity_,  0x0000001B, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_StdMarshal_,  0x00000017, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

TT_DEFINE_CACHED_API(cb_api)

/* Fault-safe page-walking probes for COM interface methods callable by BOTH guest code
 * and internal host callers (non-clamped via tt_mem_readable/tt_mem_writable, matching util/guest_probe.h). */
inline bool safe_write_range(void *p, size_t n) { return p && tt_mem_writable(p, n); }
inline bool safe_read_range(const void *p, size_t n) { return p && tt_mem_readable(p, n); }

/* Probe COM object pointer and verify at least min_slots non-NULL readable vtable slots
 * (default 3 = QueryInterface/AddRef/Release; 5 = IStream/IRpcChannelBuffer; 6 = IRpcStubBuffer). */
inline bool probe_com_obj(const void *p, size_t min_slots = 3)
{
    return tt_probe_com_iface(p, min_slots, true);
}

inline bool probe_fn_ptr(const void *p)
{
    return p && tt_code_callable(p);
}

inline DWORD current_tid(void)
{
    auto fn = cb_api<DWORD (WINAPI *)(void)>("kernel32", "GetCurrentThreadId");
    return fn ? fn() : tt_win_id((uint32_t)syscall(SYS_gettid));
}

inline DWORD current_pid(void)
{
    auto fn = cb_api<DWORD (WINAPI *)(void)>("kernel32", "GetCurrentProcessId");
    return fn ? fn() : tt_win_id(getpid());
}

/* ---- Windows COM/RPC/SEH ABI structures ---- */

struct EXCEPTION_RECORD_ {
    DWORD ExceptionCode;
    DWORD ExceptionFlags;
    EXCEPTION_RECORD_ *ExceptionRecord;
    void *ExceptionAddress;
    DWORD NumberParameters;
};

struct EXCEPTION_POINTERS_ {
    EXCEPTION_RECORD_ *ExceptionRecord;
    void *ContextRecord;
};

struct DDECLASSINFO_ {
    DWORD dwContextMask;
    BOOL  fClaimFactory;
    DWORD dwContext;
    DWORD dwFlags;
    DWORD dwThreadId;
    DWORD dwRegistrationKey;
    tt::IUnknown *punk;
};
static_assert(sizeof(DDECLASSINFO_) == (TT_64 ? 32 : 28), "DDECLASSINFO layout");

#pragma pack(push, 4)
struct STDOBJREF_ {
    DWORD    flags;
    DWORD    cPublicRefs;
    uint64_t oxid;
    uint64_t oid;
    GUID     ipid;
};
static_assert(sizeof(STDOBJREF_) == 40, "STDOBJREF wire layout");

struct DUALSTRINGARRAY_ {
    USHORT wNumEntries;
    USHORT wSecurityOffset;
    USHORT aStringArray[2];
};
static_assert(sizeof(DUALSTRINGARRAY_) == 8, "minimal DUALSTRINGARRAY layout");

struct OBJREF_HDR_ {
    DWORD signature;
    DWORD flags;
    GUID  iid;
};
static_assert(sizeof(OBJREF_HDR_) == 24, "OBJREF header layout");

struct OBJREF_STANDARD_BODY_ {
    STDOBJREF_       std;
    DUALSTRINGARRAY_ saResAddr;
};

struct OBJREF_HANDLER_BODY_ {
    STDOBJREF_       std;
    GUID             clsid;
    DUALSTRINGARRAY_ saResAddr;
};

struct OBJREF_CUSTOM_BODY_ {
    GUID   clsid;
    ULONG  cbExtension;
    ULONG  size;
    BYTE  *pData;
};

struct OBJREF_ {
    DWORD signature;
    DWORD flags;
    GUID  iid;
    union {
        OBJREF_STANDARD_BODY_ u_standard;
        OBJREF_HANDLER_BODY_  u_handler;
        OBJREF_CUSTOM_BODY_   u_custom;
    } u_objref;
};
#pragma pack(pop)

constexpr size_t OBJREF_HDR_SIZE_      = sizeof(OBJREF_HDR_);                                     /* 24 B */
constexpr size_t OBJREF_STANDARD_SIZE_ = OBJREF_HDR_SIZE_ + sizeof(OBJREF_STANDARD_BODY_);        /* 72 B */
constexpr size_t OBJREF_HANDLER_SIZE_  = OBJREF_HDR_SIZE_ + sizeof(OBJREF_HANDLER_BODY_);         /* 88 B */
constexpr size_t OBJREF_CUSTOM_SIZE_   = OBJREF_HDR_SIZE_ + sizeof(OBJREF_CUSTOM_BODY_);          /* 56 B (x64) / 52 B (i386) */

static_assert(offsetof(OBJREF_, iid) == 8 && offsetof(OBJREF_, u_objref) == OBJREF_HDR_SIZE_, "OBJREF header offsets");
static_assert(OBJREF_STANDARD_SIZE_ == 72 && OBJREF_HANDLER_SIZE_ == 88, "OBJREF variant sizes");

struct COMVERSION_ {
    USHORT MajorVersion;
    USHORT MinorVersion;
};

struct OXID_INFO_ {
    DWORD            dwTid;
    DWORD            dwPid;
    DWORD            dwAuthnHint;
    COMVERSION_      version;
    GUID             ipidRemUnknown;
    DWORD            dwFlags;
    DUALSTRINGARRAY_ *psa;
};
static_assert(sizeof(OXID_INFO_) == (TT_64 ? 48 : 40), "OXID_INFO layout");

typedef HRESULT (WINAPI *LPFNGETCLASSOBJECT_)(const GUID *, const GUID *, void **);

/* Overflow-safe guest probe for DUALSTRINGARRAY headers and variable-length aStringArray[]. */
static bool probe_dual_string_array_read(const DUALSTRINGARRAY_ *dsa)
{
    if (!dsa) return false;
    NTSTATUS st = 0;
    struct DsaHdr { USHORT wNumEntries; USHORT wSecurityOffset; } hdr{};
    if (!tt_probe_read_val((const DsaHdr *)dsa, &hdr, &st)) return false;
    if (hdr.wSecurityOffset > hdr.wNumEntries) return false;
    constexpr size_t k_hdr = offsetof(DUALSTRINGARRAY_, aStringArray);
    if ((size_t)hdr.wNumEntries > (SIZE_MAX - k_hdr) / sizeof(USHORT)) return false;
    size_t total = k_hdr + (size_t)hdr.wNumEntries * sizeof(USHORT);
    return tt_probe_read_range(dsa, total, &st);
}

/* ---- COM Interfaces (named namespace -> external linkage, no IPA devirt) ---- */

struct IMarshal_ : tt::IUnknown {
    virtual HRESULT WINAPI GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid) = 0;
    virtual HRESULT WINAPI GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size) = 0;
    virtual HRESULT WINAPI MarshalInterface(void *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags) = 0;
    virtual HRESULT WINAPI UnmarshalInterface(void *st, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI ReleaseMarshalData(void *st) = 0;
    virtual HRESULT WINAPI DisconnectObject(DWORD reserved) = 0;
};

struct IRpcStubBuffer_ : tt::IUnknown {
    virtual HRESULT WINAPI Connect(tt::IUnknown *pUnkServer) = 0;
    virtual void    WINAPI Disconnect(void) = 0;
    virtual HRESULT WINAPI Invoke(RPCOLEMESSAGE_ *_prpcmsg, IRpcChannelBuffer_ *_pRpcChannelBuffer) = 0;
    virtual IRpcStubBuffer_ *WINAPI IsIIDSupported(const GUID &riid) = 0;
    virtual ULONG   WINAPI CountRefs(void) = 0;
    virtual HRESULT WINAPI DebugServerQueryInterface(void **ppv) = 0;
    virtual void    WINAPI DebugServerRelease(void *pv) = 0;
};

/* ---- Standard Identity Handler (InternalCreateIdentityHandler) ---- */

struct StdIdentityHandler;

struct StdIdentityMarshalTearOff final : IMarshal_ {
    StdIdentityHandler *owner = nullptr;

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG   WINAPI AddRef() override;
    ULONG   WINAPI Release() override;
    HRESULT WINAPI GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid) override;
    HRESULT WINAPI GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size) override;
    HRESULT WINAPI MarshalInterface(void *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags) override;
    HRESULT WINAPI UnmarshalInterface(void *st, const GUID &iid, void **out) override;
    HRESULT WINAPI ReleaseMarshalData(void *st) override;
    HRESULT WINAPI DisconnectObject(DWORD reserved) override;
};

struct StdIdentityHandler;
struct AggIdHandler;
static pthread_mutex_t g_live_id_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<const void *, StdIdentityHandler *> g_live_std_ids;
static std::unordered_map<const void *, AggIdHandler *> g_live_agg_ids;
static void *g_std_id_vtbl = nullptr;
static void *g_std_id_tearoff_vtbl = nullptr;
static void *g_agg_id_vtbl = nullptr;
static void *g_agg_id_tearoff_vtbl = nullptr;

static bool is_own_vtbl_ptr(const void *vt)
{
    return vt && (vt == __atomic_load_n(&g_std_id_vtbl, __ATOMIC_ACQUIRE) ||
                  vt == __atomic_load_n(&g_std_id_tearoff_vtbl, __ATOMIC_ACQUIRE) ||
                  vt == __atomic_load_n(&g_agg_id_vtbl, __ATOMIC_ACQUIRE) ||
                  vt == __atomic_load_n(&g_agg_id_tearoff_vtbl, __ATOMIC_ACQUIRE));
}
static void *foreign_com_slot(const void *obj, size_t slot)
{
    void *vt = nullptr;
    if (!obj || !tt_peek_ptr(obj, &vt) || !vt || is_own_vtbl_ptr(vt)) return nullptr;
    size_t need = (slot < 3 ? 3 : slot + 1) * sizeof(void *);
    if (!tt_mem_readable(vt, need)) return nullptr;
    void *fn = nullptr;
    if (!tt_peek_ptr(static_cast<const uint8_t *>(vt) + slot * sizeof(void *), &fn) || !tt_code_callable(fn))
        return nullptr;
    return fn;
}

struct StdIdentityHandler final : tt::IUnknown {
    LONG refs = 1;
    tt::IUnknown *outer = nullptr;   /* Non-owning when aggregated (zero refcount cycle) */
    DWORD flags = 0;
    void *server_ctx = nullptr;
    DWORD apt_id = 0;
    IMarshal_ *stdm = nullptr;       /* Created with target=nullptr (zero refcount cycle) */
    StdIdentityMarshalTearOff marshal_tearoff;

    StdIdentityHandler(tt::IUnknown *pUnkOuter, DWORD fl, void *pCtx, DWORD dwApt)
        : outer(pUnkOuter), flags(fl), server_ctx(pCtx), apt_id(dwApt)
    {
        marshal_tearoff.owner = this;
        __atomic_store_n(&g_std_id_vtbl, *(void **)static_cast<tt::IUnknown *>(this), __ATOMIC_RELEASE);
        __atomic_store_n(&g_std_id_tearoff_vtbl, *(void **)static_cast<IMarshal_ *>(&marshal_tearoff), __ATOMIC_RELEASE);
    }

    bool publish()
    {
        tt::SysvScopedLock l(g_live_id_lock);
        const void *k1 = static_cast<const void *>(static_cast<tt::IUnknown *>(this));
        const void *k2 = static_cast<const void *>(static_cast<IMarshal_ *>(&marshal_tearoff));
        if (!tt::try_hash_insert_probe(g_live_std_ids)) return false;
        g_live_std_ids.emplace(k1, this);
        if (!tt::try_hash_insert_probe(g_live_std_ids)) {
            g_live_std_ids.erase(k1);
            return false;
        }
        g_live_std_ids.emplace(k2, this);
        return true;
    }

    void unpublish()
    {
        tt::SysvScopedLock l(g_live_id_lock);
        g_live_std_ids.erase(static_cast<const void *>(static_cast<tt::IUnknown *>(this)));
        g_live_std_ids.erase(static_cast<const void *>(static_cast<IMarshal_ *>(&marshal_tearoff)));
    }

    ~StdIdentityHandler()
    {
        unpublish();
        if (stdm) stdm->Release();
    }

    IMarshal_ *ensure_stdm(const GUID &iid, DWORD ctx, void *pvctx, DWORD mflags)
    {
        IMarshal_ *m = __atomic_load_n(&stdm, __ATOMIC_ACQUIRE);
        if (m) return m;
        auto get_stdm = cb_api<HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, void *, DWORD, IMarshal_ **)>("ole32", "CoGetStandardMarshal");
        if (!get_stdm) return nullptr;
        IMarshal_ *created = nullptr;
        if (get_stdm(&iid, nullptr, ctx, pvctx, mflags, &created) < 0 || !created) return nullptr;
        IMarshal_ *expected = nullptr;
        if (!__atomic_compare_exchange_n(&stdm, &expected, created, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            created->Release();
            return expected;
        }
        return created;
    }

    [[gnu::noinline, gnu::cold]] static HRESULT WINAPI qi_outer_cold(StdIdentityHandler *self, void *res, void **out)
    {
        tt::IUnknown *out_unk = self->outer;
        if (!tt::com_outer_slot_ok(out_unk, 1)) return E_FAIL;
        tt::SelfPin pin(self);
        { tt::AppCall app; out_unk->AddRef(); }
        if (!tt::com_poke_ptr_ms(out, res)) {
            tt_com_safe_release(out_unk);
            return E_POINTER;
        }
        return S_OK;
    }

    /* Non-delegating IUnknown (returned directly to aggregator when outer != nullptr).
     * Under COM aggregation rules, ONLY IID_IUnknown returns non-delegating this when outer != nullptr;
     * IID_IStdIdentity_ and IID_IMarshal_ return the delegating tear-off AddRef'd via outer. */
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID giid{};
        if (!tt_probe_guid_ref(iid, &giid)) return E_INVALIDARG;
        if (giid == IID_IUnknown || (!outer && giid == IID_IStdIdentity_)) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<tt::IUnknown *>(this), static_cast<tt::IUnknown *>(this));
        }
        if (giid == IID_IMarshal_ || (outer && giid == IID_IStdIdentity_)) {
            void *res = (giid == IID_IMarshal_)
                ? static_cast<void *>(static_cast<IMarshal_ *>(&marshal_tearoff))
                : static_cast<void *>(static_cast<tt::IUnknown *>(&marshal_tearoff));
            if (outer) return qi_outer_cold(this, res, out);
            AddRef();
            return tt_com_qi_publish_ref(out, res, static_cast<tt::IUnknown *>(this));
        }
        return E_NOINTERFACE;
    }

    ULONG WINAPI TT_NOSP AddRef() override
    {
        return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL);
    }

    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }

    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(r == 0, 0)) TT_COM_COLD(unpublish(); delete this);
        return (ULONG)r;
    }
};

static StdIdentityHandler *acquire_std_id(tt::IUnknown *pStdId)
{
    if (!pStdId) return nullptr;
    tt::SysvScopedLock l(g_live_id_lock);
    auto it = g_live_std_ids.find(static_cast<const void *>(pStdId));
    if (it != g_live_std_ids.end() && it->second->try_addref())
        return it->second;
    return nullptr;
}

[[gnu::noinline, gnu::cold]] static HRESULT WINAPI stdid_tear_qi_outer_cold(StdIdentityHandler *owner, tt::IUnknown *out_unk, const GUID *giid, void **out)
{
    if (!tt::com_outer_slot_ok(out_unk, 0)) return E_FAIL;
    tt::SelfPin pin(owner);
    tt::StackGuid sg(*giid);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return out_unk->QueryInterface(sg, out);
}

HRESULT WINAPI TT_NOSP StdIdentityMarshalTearOff::QueryInterface(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    GUID giid{};
    if (!tt_probe_guid_ref(iid, &giid)) return E_INVALIDARG;
    tt::IUnknown *out_unk = owner->outer;
    if (out_unk) return stdid_tear_qi_outer_cold(owner, out_unk, &giid, out);
    return owner->QueryInterface(giid, out);
}

ULONG WINAPI StdIdentityMarshalTearOff::AddRef()
{
    tt::IUnknown *out_unk = owner->outer;
    if (out_unk) {
        if (!tt::com_outer_slot_ok(out_unk, 1)) return 0;
        tt::AppCall app;
        return out_unk->AddRef();
    }
    return owner->AddRef();
}

ULONG WINAPI TT_NOSP StdIdentityMarshalTearOff::Release()
{
    tt::IUnknown *out_unk = owner->outer;
    if (out_unk) {
        if (!tt::com_outer_slot_ok(out_unk, 2)) return 0;
        tt::AppCall app;
        return out_unk->Release();
    }
    return owner->Release();
}

HRESULT WINAPI StdIdentityMarshalTearOff::GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid)
{
    if (!safe_write_range(clsid, sizeof(GUID))) return E_POINTER;
    GUID giid{};
    if (!tt_probe_guid_ref(iid, &giid)) return E_INVALIDARG;
    tt::SelfPin pin(owner);
    IMarshal_ *m = owner->ensure_stdm(giid, ctx, pvctx, flags);
    if (!m) return tt_probe_poke_copy(clsid, &CLSID_StdMarshal_, sizeof(GUID)) ? S_OK : E_POINTER;
    void *target = pv ? pv : (owner->outer ? (void *)owner->outer : (void *)owner);
    GUID out_clsid{};
    HRESULT hr = m->GetUnmarshalClass(giid, target, ctx, pvctx, flags, &out_clsid);
    if (hr < 0) return hr;
    return tt_probe_poke_copy(clsid, &out_clsid, sizeof(GUID)) ? hr : E_POINTER;
}

HRESULT WINAPI StdIdentityMarshalTearOff::GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size)
{
    if (!safe_write_range(size, sizeof(DWORD))) return E_POINTER;
    GUID giid{};
    if (!tt_probe_guid_ref(iid, &giid)) return E_INVALIDARG;
    tt::SelfPin pin(owner);
    IMarshal_ *m = owner->ensure_stdm(giid, ctx, pvctx, flags);
    if (!m) return E_OUTOFMEMORY;
    void *target = pv ? pv : (owner->outer ? (void *)owner->outer : (void *)owner);
    DWORD sz = 0;
    HRESULT hr = m->GetMarshalSizeMax(giid, target, ctx, pvctx, flags, &sz);
    if (hr < 0) return hr;
    return tt::com_poke_u32_ms((uint32_t *)size, sz) ? hr : E_POINTER;
}

HRESULT WINAPI StdIdentityMarshalTearOff::MarshalInterface(void *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags)
{
    GUID giid{};
    if (!probe_com_obj(st, 5) || !tt_probe_guid_ref(iid, &giid)) return E_INVALIDARG;
    if (pv && !probe_com_obj(pv, 3)) return E_INVALIDARG;
    tt::SelfPin pin(owner);
    IMarshal_ *m = owner->ensure_stdm(giid, ctx, pvctx, flags);
    if (!m) return E_OUTOFMEMORY;
    void *target = pv ? pv : (owner->outer ? (void *)owner->outer : (void *)owner);
    return m->MarshalInterface(st, giid, target, ctx, pvctx, flags);
}

HRESULT WINAPI StdIdentityMarshalTearOff::UnmarshalInterface(void *st, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID giid{};
    if (!probe_com_obj(st, 5) || !tt_probe_guid_ref(iid, &giid)) return E_INVALIDARG;
    tt::SelfPin pin(owner);
    IMarshal_ *m = owner->ensure_stdm(giid, MSHCTX_INPROC_, nullptr, MSHLFLAGS_NORMAL_);
    if (!m) return E_OUTOFMEMORY;
    void *obj = nullptr;
    HRESULT hr = m->UnmarshalInterface(st, giid, &obj);
    if (hr < 0) {
        if (obj) tt_com_release_safe_ms(obj);
        return hr;
    }
    return tt::com_publish_guest_owned(out, obj);
}

HRESULT WINAPI StdIdentityMarshalTearOff::ReleaseMarshalData(void *st)
{
    if (!probe_com_obj(st, 5)) return E_INVALIDARG;
    tt::SelfPin pin(owner);
    IMarshal_ *m = owner->ensure_stdm(IID_IUnknown, MSHCTX_INPROC_, nullptr, MSHLFLAGS_NORMAL_);
    if (!m) return E_OUTOFMEMORY;
    return m->ReleaseMarshalData(st);
}

HRESULT WINAPI StdIdentityMarshalTearOff::DisconnectObject(DWORD reserved)
{
    tt::SelfPin pin(owner);
    IMarshal_ *m = __atomic_load_n(&owner->stdm, __ATOMIC_ACQUIRE);
    if (m) return m->DisconnectObject(reserved);
    return S_OK;
}

/* ---- Aggregated Identity Handler (InternalCreateCAggId) ---- */

struct AggIdHandler;

struct AggIdMarshalTearOff final : IMarshal_ {
    AggIdHandler *owner = nullptr;

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG   WINAPI AddRef() override;
    ULONG   WINAPI Release() override;
    HRESULT WINAPI GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid) override;
    HRESULT WINAPI GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size) override;
    HRESULT WINAPI MarshalInterface(void *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags) override;
    HRESULT WINAPI UnmarshalInterface(void *st, const GUID &iid, void **out) override;
    HRESULT WINAPI ReleaseMarshalData(void *st) override;
    HRESULT WINAPI DisconnectObject(DWORD reserved) override;
};

struct AggIdHandler final : tt::IUnknown {
    LONG refs = 1;
    LONG pins = 0;   /* internal pins guarded by g_live_id_lock; delete waits for dead && pins == 0 */
    bool dead = false;
    AggIdHandler *retired_next = nullptr;
    GUID clsid{};
    DWORD flags = 0;
    tt::IUnknown *outer = nullptr;   /* Non-owning when aggregated */
    tt::IUnknown *handler = nullptr;
    IMarshal_ *stdm = nullptr;
    AggIdMarshalTearOff marshal_tearoff;

    AggIdHandler(const GUID &c, DWORD fl, tt::IUnknown *pUnkOuter)
        : clsid(c), flags(fl), outer(pUnkOuter)
    {
        marshal_tearoff.owner = this;
        __atomic_store_n(&g_agg_id_vtbl, *(void **)static_cast<tt::IUnknown *>(this), __ATOMIC_RELEASE);
        __atomic_store_n(&g_agg_id_tearoff_vtbl, *(void **)static_cast<IMarshal_ *>(&marshal_tearoff), __ATOMIC_RELEASE);
    }

    bool publish()
    {
        tt::SysvScopedLock l(g_live_id_lock);
        const void *k1 = static_cast<const void *>(static_cast<tt::IUnknown *>(this));
        const void *k2 = static_cast<const void *>(static_cast<IMarshal_ *>(&marshal_tearoff));
        if (!tt::try_hash_insert_probe(g_live_agg_ids)) return false;
        g_live_agg_ids.emplace(k1, this);
        if (!tt::try_hash_insert_probe(g_live_agg_ids)) {
            g_live_agg_ids.erase(k1);
            return false;
        }
        g_live_agg_ids.emplace(k2, this);
        return true;
    }

    void unpublish()
    {
        tt::SysvScopedLock l(g_live_id_lock);
        g_live_agg_ids.erase(static_cast<const void *>(static_cast<tt::IUnknown *>(this)));
        g_live_agg_ids.erase(static_cast<const void *>(static_cast<IMarshal_ *>(&marshal_tearoff)));
    }

    ~AggIdHandler()
    {
        unpublish();
    }

    static void destroy(AggIdHandler *agg)
    {
        if (!agg) return;
        tt::IUnknown *h = __atomic_exchange_n(&agg->handler, (tt::IUnknown *)nullptr, __ATOMIC_ACQ_REL);
        IMarshal_ *m = __atomic_exchange_n(&agg->stdm, (IMarshal_ *)nullptr, __ATOMIC_ACQ_REL);
        delete agg;
        if (tt_unwind_ending) return;
        tt::UnwindUndo m_u(m, [](void *p) {
            if (p && !tt_unwind_ending) tt_com_safe_release(p);
        });
        if (h && tt::com_outer_slot_ok(h, 2)) { tt::AppCall app; h->Release(); }
        m_u.end();
        if (m) tt_com_safe_release(m);
    }

    IMarshal_ *ensure_stdm(const GUID &iid, DWORD ctx, void *pvctx, DWORD mflags)
    {
        IMarshal_ *m = __atomic_load_n(&stdm, __ATOMIC_ACQUIRE);
        if (m) return m;
        auto get_stdm = cb_api<HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, void *, DWORD, IMarshal_ **)>("ole32", "CoGetStandardMarshal");
        if (!get_stdm) return nullptr;
        IMarshal_ *created = nullptr;
        if (get_stdm(&iid, nullptr, ctx, pvctx, mflags, &created) < 0 || !created) return nullptr;
        IMarshal_ *expected = nullptr;
        if (!__atomic_compare_exchange_n(&stdm, &expected, created, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            created->Release();
            return expected;
        }
        return created;
    }

    [[gnu::noinline, gnu::cold]] static HRESULT WINAPI qi_outer_cold(AggIdHandler *self, void *res, void **out)
    {
        tt::IUnknown *out_unk = self->outer;
        if (!tt::com_outer_slot_ok(out_unk, 1)) return E_FAIL;
        tt::SelfPin pin(self);
        { tt::AppCall app; out_unk->AddRef(); }
        if (!tt::com_poke_ptr_ms(out, res)) {
            tt_com_safe_release(out_unk);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID giid{};
        if (!tt_probe_guid_ref(iid, &giid)) return E_INVALIDARG;
        if (giid == IID_IUnknown || (!outer && giid == IID_IStdIdentity_)) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<tt::IUnknown *>(this), static_cast<tt::IUnknown *>(this));
        }
        if (giid == IID_IMarshal_ || (outer && giid == IID_IStdIdentity_)) {
            void *res = (giid == IID_IMarshal_)
                ? static_cast<void *>(static_cast<IMarshal_ *>(&marshal_tearoff))
                : static_cast<void *>(static_cast<tt::IUnknown *>(&marshal_tearoff));
            if (outer) return qi_outer_cold(this, res, out);
            AddRef();
            return tt_com_qi_publish_ref(out, res, static_cast<tt::IUnknown *>(this));
        }
        return E_NOINTERFACE;
    }

    void release_last()
    {
        bool del = false;
        {
            tt::SysvScopedLock l(g_live_id_lock);
            g_live_agg_ids.erase(static_cast<const void *>(static_cast<tt::IUnknown *>(this)));
            g_live_agg_ids.erase(static_cast<const void *>(static_cast<IMarshal_ *>(&marshal_tearoff)));
            dead = true;
            del = (pins == 0);
        }
        if (del) destroy(this);
    }

    ULONG WINAPI TT_NOSP AddRef() override
    {
        return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL);
    }

    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(r == 0, 0)) TT_COM_COLD(release_last());
        return (ULONG)r;
    }
};

static AggIdHandler *g_retired_agg_ids = nullptr;
static void drain_retired_agg_ids(void);
TT_RETIRE_DRAIN_HOOK(g_agg_id_drain_hook, drain_retired_agg_ids)
static void repush_retired_agg_ids(void *p)
{
    auto *rem = static_cast<AggIdHandler *>(p);
    if (!rem) return;
    AggIdHandler *tail = rem;
    while (tail->retired_next) tail = tail->retired_next;
    {
        tt::PlainLock l(g_live_id_lock);
        tail->retired_next = g_retired_agg_ids;
        __atomic_store_n(&g_retired_agg_ids, rem, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_agg_id_drain_hook);
}
static void drain_retired_agg_ids(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_agg_ids, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_agg_id_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_agg_ids, /*at_end=*/true);
    AggIdHandler *list = nullptr;
    {
        tt::SysvScopedLock l(g_live_id_lock);
        list = g_retired_agg_ids;
        __atomic_store_n(&g_retired_agg_ids, (AggIdHandler *)nullptr, __ATOMIC_RELEASE);
        repush.held(list);
    }
    while (list) {
        AggIdHandler *nxt = nullptr;
        {
            tt::NoStop ns;
            nxt = list->retired_next;
            repush.held(nxt);
            list->retired_next = nullptr;
        }
        __atomic_store_n(&list->handler, (tt::IUnknown *)nullptr, __ATOMIC_RELAXED);
        __atomic_store_n(&list->stdm, (IMarshal_ *)nullptr, __ATOMIC_RELAXED);
        delete list;
        list = nxt;
    }
    repush.end();
}

static AggIdHandler *acquire_agg_id(tt::IUnknown *pAggId, tt::UnwindUndo *undo = nullptr)
{
    if (!pAggId) return nullptr;
    tt::SysvScopedLock l(g_live_id_lock);
    auto it = g_live_agg_ids.find(static_cast<const void *>(pAggId));
    if (it != g_live_agg_ids.end() && __atomic_load_n(&it->second->refs, __ATOMIC_ACQUIRE) > 0) {
        it->second->pins++;
        if (undo) undo->held(it->second);
        return it->second;
    }
    return nullptr;
}

static void unpin_agg_id(AggIdHandler *agg, tt::UnwindUndo *undo = nullptr)
{
    if (!agg) { if (undo) undo->end(); return; }
    bool del = false;
    {
        tt::SysvScopedLock l(g_live_id_lock);
        if (--agg->pins == 0 && agg->dead)
            del = true;
        if (undo) undo->end();
    }
    if (del) AggIdHandler::destroy(agg);
}

static void unpin_agg_id_unwind(void *p)
{
    auto *agg = static_cast<AggIdHandler *>(p);
    if (!agg) return;
    /* at_end=true runs under tt_nosuspend >= 1 even on SEH/longjmp unwind: PlainLock + retire only. */
    bool retired = false;
    {
        tt::PlainLock l(g_live_id_lock);
        if (--agg->pins == 0 && agg->dead) {
            agg->retired_next = g_retired_agg_ids;
            __atomic_store_n(&g_retired_agg_ids, agg, __ATOMIC_RELEASE);
            retired = true;
        }
    }
    if (retired) tt_retire_drain_mark(&g_agg_id_drain_hook);
}

[[gnu::noinline, gnu::cold]] static HRESULT WINAPI aggid_tear_qi_outer_cold(AggIdHandler *owner, tt::IUnknown *out_unk, const GUID *giid, void **out)
{
    if (!tt::com_outer_slot_ok(out_unk, 0)) return E_FAIL;
    tt::SelfPin pin(owner);
    tt::StackGuid sg(*giid);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall app;
    return out_unk->QueryInterface(sg, out);
}

HRESULT WINAPI TT_NOSP AggIdMarshalTearOff::QueryInterface(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    GUID giid{};
    if (!tt_probe_guid_ref(iid, &giid)) return E_INVALIDARG;
    tt::IUnknown *out_unk = owner->outer;
    if (out_unk) return aggid_tear_qi_outer_cold(owner, out_unk, &giid, out);
    return owner->QueryInterface(giid, out);
}

ULONG WINAPI AggIdMarshalTearOff::AddRef()
{
    tt::IUnknown *out_unk = owner->outer;
    if (out_unk) {
        if (!tt::com_outer_slot_ok(out_unk, 1)) return 0;
        tt::AppCall app;
        return out_unk->AddRef();
    }
    return owner->AddRef();
}

ULONG WINAPI TT_NOSP AggIdMarshalTearOff::Release()
{
    tt::IUnknown *out_unk = owner->outer;
    if (out_unk) {
        if (!tt::com_outer_slot_ok(out_unk, 2)) return 0;
        tt::AppCall app;
        return out_unk->Release();
    }
    return owner->Release();
}

HRESULT WINAPI AggIdMarshalTearOff::GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid)
{
    if (!safe_write_range(clsid, sizeof(GUID))) return E_POINTER;
    GUID giid{};
    if (!tt_probe_guid_ref(iid, &giid)) return E_INVALIDARG;
    tt::SelfPin pin(owner);
    IMarshal_ *m = owner->ensure_stdm(giid, ctx, pvctx, flags);
    if (!m) return tt_probe_poke_copy(clsid, &CLSID_StdMarshal_, sizeof(GUID)) ? S_OK : E_POINTER;
    void *target = pv ? pv : (owner->outer ? (void *)owner->outer : (void *)owner);
    GUID out_clsid{};
    HRESULT hr = m->GetUnmarshalClass(giid, target, ctx, pvctx, flags, &out_clsid);
    if (hr < 0) return hr;
    return tt_probe_poke_copy(clsid, &out_clsid, sizeof(GUID)) ? hr : E_POINTER;
}

HRESULT WINAPI AggIdMarshalTearOff::GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size)
{
    if (!safe_write_range(size, sizeof(DWORD))) return E_POINTER;
    GUID giid{};
    if (!tt_probe_guid_ref(iid, &giid)) return E_INVALIDARG;
    tt::SelfPin pin(owner);
    IMarshal_ *m = owner->ensure_stdm(giid, ctx, pvctx, flags);
    if (!m) return E_OUTOFMEMORY;
    void *target = pv ? pv : (owner->outer ? (void *)owner->outer : (void *)owner);
    DWORD sz = 0;
    HRESULT hr = m->GetMarshalSizeMax(giid, target, ctx, pvctx, flags, &sz);
    if (hr < 0) return hr;
    return tt::com_poke_u32_ms((uint32_t *)size, sz) ? hr : E_POINTER;
}

HRESULT WINAPI AggIdMarshalTearOff::MarshalInterface(void *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags)
{
    GUID giid{};
    if (!probe_com_obj(st, 5) || !tt_probe_guid_ref(iid, &giid)) return E_INVALIDARG;
    if (pv && !probe_com_obj(pv, 3)) return E_INVALIDARG;
    tt::SelfPin pin(owner);
    IMarshal_ *m = owner->ensure_stdm(giid, ctx, pvctx, flags);
    if (!m) return E_OUTOFMEMORY;
    void *target = pv ? pv : (owner->outer ? (void *)owner->outer : (void *)owner);
    return m->MarshalInterface(st, giid, target, ctx, pvctx, flags);
}

HRESULT WINAPI AggIdMarshalTearOff::UnmarshalInterface(void *st, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID giid{};
    if (!probe_com_obj(st, 5) || !tt_probe_guid_ref(iid, &giid)) return E_INVALIDARG;
    tt::SelfPin pin(owner);
    IMarshal_ *m = owner->ensure_stdm(giid, MSHCTX_INPROC_, nullptr, MSHLFLAGS_NORMAL_);
    if (!m) return E_OUTOFMEMORY;
    void *obj = nullptr;
    HRESULT hr = m->UnmarshalInterface(st, giid, &obj);
    if (hr < 0) {
        if (obj) tt_com_release_safe_ms(obj);
        return hr;
    }
    return tt::com_publish_guest_owned(out, obj);
}

HRESULT WINAPI AggIdMarshalTearOff::ReleaseMarshalData(void *st)
{
    if (!probe_com_obj(st, 5)) return E_INVALIDARG;
    tt::SelfPin pin(owner);
    IMarshal_ *m = owner->ensure_stdm(IID_IUnknown, MSHCTX_INPROC_, nullptr, MSHLFLAGS_NORMAL_);
    if (!m) return E_OUTOFMEMORY;
    return m->ReleaseMarshalData(st);
}

HRESULT WINAPI AggIdMarshalTearOff::DisconnectObject(DWORD reserved)
{
    tt::SelfPin pin(owner);
    IMarshal_ *m = __atomic_load_n(&owner->stdm, __ATOMIC_ACQUIRE);
    if (m) return m->DisconnectObject(reserved);
    return S_OK;
}

/* ---- Internal State & Registries ---- */

static pthread_mutex_t g_state_lock = PTHREAD_MUTEX_INITIALIZER;

/* Exception filter telemetry */
struct ExcTelemetry {
    DWORD last_code;
    DWORD last_tid;
    ULONG last_method;
    GUID  last_iid;
    ULONG count;
};
static ExcTelemetry g_exc_telemetry{};

/* Live tt_window helpers: tt_window structs are never freed and w->destroyed is set atomically
 * on DestroyWindow, so keying by tt_window* eliminates recycled-HWND aliasing and TOCTOU races. */
static inline bool window_dead(const tt_window *w)
{
    return !w || __atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE);
}

static inline tt_window *resolve_live_window(HWND hwnd)
{
    if (!hwnd) return nullptr;
    tt_window *w = tt_window_get(hwnd);
    return window_dead(w) ? nullptr : w;
}

/* DDE class cache entries (keyed by registration key, referencing live tt_window*) */
struct DdeCacheEntry {
    DWORD      key;
    GUID       clsid;
    DWORD      context;
    DWORD      flags;
    DWORD      tid;
    tt_window *win_dde;
    tt::IUnknown *punk;
    int        in_use;
    bool       removed;
};
static std::vector<DdeCacheEntry> g_dde_cache;

static void prune_dead_dde_locked(void)
{
    g_dde_cache.erase(std::remove_if(g_dde_cache.begin(), g_dde_cache.end(), [](DdeCacheEntry &e) {
        if (e.win_dde && window_dead(e.win_dde)) e.win_dde = nullptr;
        return e.in_use == 0 && !e.punk && (e.removed || !e.win_dde);
    }), g_dde_cache.end());
}

/* Internal OBJREF marshal table */
struct ObjRefEntry {
    uint64_t oxid;
    uint64_t oid;
    GUID     ipid;
    GUID     iid;
    tt::IUnknown *itf;
    DWORD    mshlflags;
    DWORD    dest_ctx;
    DWORD    pid;
    DWORD    tid;
    uintptr_t pin_id;
    int      in_use;
    bool     removed;
    bool     has_remote;
    orpc::ObjRef remote_ref;
};
static std::vector<ObjRefEntry> g_objref_table;
static uint64_t g_next_oid = 1;
static uintptr_t g_next_objref_pin = 1;

template <class T> static inline void swap_erase(std::vector<T> &v, size_t i)
{
    if (i + 1 < v.size()) v[i] = std::move(v.back());
    v.pop_back();
}

/* Count-only unpin safe inside at_end=true unwind (zero guest COM or orpc calls). */
static void unpin_objref_count_only(void *p)
{
    uintptr_t pin_id = (uintptr_t)p;
    if (!pin_id) return;
    tt_mutex_lock_plain(&g_state_lock);
    for (size_t i = 0; i < g_objref_table.size(); i++) {
        auto &e = g_objref_table[i];
        if (e.pin_id != pin_id) continue;
        if (e.in_use > 0) e.in_use--;
        if (e.in_use == 0 && e.removed && (e.mshlflags & MSHLFLAGS_TABLEWEAK_) && !e.has_remote)
            swap_erase(g_objref_table, i);
        break;
    }
    tt_mutex_unlock_plain(&g_state_lock);
}

/* Off-lock reclamation of a removed OBJREF entry (safe for normal exit & SEH/longjmp via CallRefs). */
static void drain_removed_objref(void *p)
{
    uintptr_t pin_id = (uintptr_t)p;
    if (!pin_id) return;
    tt::IUnknown *drop = nullptr;
    orpc::ObjRef drop_remote{};
    bool do_drop_remote = false;
    {
        tt::SysvScopedLock l(g_state_lock);
        for (size_t i = 0; i < g_objref_table.size(); i++) {
            auto &e = g_objref_table[i];
            if (e.pin_id != pin_id) continue;
            if (e.in_use == 0 && e.removed) {
                if (!(e.mshlflags & MSHLFLAGS_TABLEWEAK_)) drop = e.itf;
                if (e.has_remote) { drop_remote = e.remote_ref; do_drop_remote = true; }
                swap_erase(g_objref_table, i);
            }
            break;
        }
    }
    if (do_drop_remote) orpc::drop_ref(drop_remote);
    if (drop) tt_com_safe_release(drop);
}

static void unpin_dde_count_only(void *p)
{
    uintptr_t key = (uintptr_t)p;
    if (!key) return;
    tt_mutex_lock_plain(&g_state_lock);
    for (size_t i = 0; i < g_dde_cache.size(); i++) {
        if ((uintptr_t)g_dde_cache[i].key != key) continue;
        if (g_dde_cache[i].in_use > 0) g_dde_cache[i].in_use--;
        if (g_dde_cache[i].in_use == 0 && g_dde_cache[i].removed && !g_dde_cache[i].punk)
            swap_erase(g_dde_cache, i);
        break;
    }
    tt_mutex_unlock_plain(&g_state_lock);
}

static void drain_removed_dde(void *p)
{
    uintptr_t key = (uintptr_t)p;
    if (!key) return;
    tt::IUnknown *drop = nullptr;
    {
        tt::SysvScopedLock l(g_state_lock);
        for (size_t i = 0; i < g_dde_cache.size(); i++) {
            if ((uintptr_t)g_dde_cache[i].key != key) continue;
            if (g_dde_cache[i].in_use == 0 && g_dde_cache[i].removed) {
                drop = g_dde_cache[i].punk;
                swap_erase(g_dde_cache, i);
            }
            break;
        }
    }
    if (drop) tt_com_safe_release(drop);
}

/* Window property interface table (keyed by live tt_window*, pruned on every access) */
struct WinPropEntry {
    tt_window *win;
    DWORD_PTR  cookie;
    STDOBJREF_ std;
    OXID_INFO_ oxid;
};
static std::vector<WinPropEntry> g_winprop_table;
static uint64_t g_next_winprop_cookie = 1;

static void prune_dead_winprops_locked(void)
{
    g_winprop_table.erase(std::remove_if(g_winprop_table.begin(), g_winprop_table.end(), [](const WinPropEntry &e) {
        return window_dead(e.win);
    }), g_winprop_table.end());
}

/* Surrogate state */
static volatile LONG g_is_surrogate_proc = 0;
static std::vector<tt::IUnknown *> g_surrogate_objs;

/* Disconnect callbacks (opaque integer cookie -> zero host heap address leaks) */
struct DisconnectCookie {
    uintptr_t     cookie_id;
    GUID          iid;
    DWORD         flags;
    tt::IUnknown *punk;
    void         *pfn_callback;
    void         *context;
};
static std::vector<DisconnectCookie> g_disconnect_cookies;
static uint64_t g_next_disconnect_cookie = 0x44430001u;

/* HkOleRegisterObject registry */
struct HookRegEntry {
    GUID  clsid;
    GUID  iid;
    void *pv_object;
    BOOL  new_instance;
    DWORD tid;
};
static std::vector<HookRegEntry> g_hook_regs;

/* WOW thunk pointer & DragDrop counters */
static void *g_ole_thunk_wow_ptr = nullptr;
static volatile ULONG g_dd_active_global = 0;

/* Tiny per-thread call-control / drag-drop state (12 bytes total — well within 48 KiB TLS budget) */
static tt::FiberVal<DWORD> t_active_callcat;
static __thread DWORD t_dd_depth = 0;
static __thread DWORD t_apt_call_ctrl_ready = 0;

/* ---- Internal Helpers ---- */

static bool is_fatal_exception_code(DWORD code)
{
    switch (code) {
    case 0x80000003u: /* STATUS_BREAKPOINT */
    case 0x80000004u: /* STATUS_SINGLE_STEP */
    case 0xC00000FDu: /* STATUS_STACK_OVERFLOW */
    case 0xC0000409u: /* STATUS_STACK_BUFFER_OVERRUN */
    case 0x40000015u: /* STATUS_FATAL_APP_EXIT */
    case 0xC0000420u: /* STATUS_ASSERTION_FAILURE */
    case 0xC000027Bu: /* STATUS_STOWED_EXCEPTION */
    case 0xC0000194u: /* STATUS_POSSIBLE_DEADLOCK */
        return true;
    default:
        return false;
    }
}

static LONG eval_exception_filter(EXCEPTION_POINTERS_ *lpep, const GUID *riid, ULONG dwMethod)
{
    if (!lpep) return EXCEPTION_CONTINUE_SEARCH_;
    NTSTATUS st = 0;
    EXCEPTION_POINTERS_ ep{};
    if (!tt_probe_read_val(lpep, &ep, &st) || !ep.ExceptionRecord)
        return EXCEPTION_CONTINUE_SEARCH_;
    EXCEPTION_RECORD_ er{};
    if (!tt_probe_read_val(ep.ExceptionRecord, &er, &st))
        return EXCEPTION_CONTINUE_SEARCH_;

    GUID giid{};
    if (riid) {
        NTSTATUS st2 = 0;
        tt_probe_read_val(riid, &giid, &st2);
    }

    if (is_fatal_exception_code(er.ExceptionCode))
        return EXCEPTION_CONTINUE_SEARCH_;

    DWORD tid = current_tid(); /* Outside g_state_lock */
    {
        tt::SysvScopedLock l(g_state_lock);
        g_exc_telemetry.last_code   = er.ExceptionCode;
        g_exc_telemetry.last_tid    = tid;
        g_exc_telemetry.last_method = dwMethod;
        g_exc_telemetry.last_iid    = giid;
        g_exc_telemetry.count++;
    }
    return EXCEPTION_EXECUTE_HANDLER_;
}

static uint64_t make_local_oxid(DWORD pid, DWORD tid)
{
    return ((uint64_t)pid << 32) | (uint64_t)(tid ? tid : 1u);
}

static GUID make_ipid(uint64_t oid, DWORD pid, DWORD tid)
{
    GUID g{};
    g.d1 = (DWORD)(oid & 0xFFFFFFFFu);
    g.d2 = (WORD)((oid >> 32) & 0xFFFFu);
    g.d3 = (WORD)(0x4000u | ((oid >> 48) & 0x0FFFu));
    g.d4[0] = (BYTE)(pid & 0xFFu);
    g.d4[1] = (BYTE)((pid >> 8) & 0xFFu);
    g.d4[2] = (BYTE)(tid & 0xFFu);
    g.d4[3] = (BYTE)((tid >> 8) & 0xFFu);
    g.d4[4] = 0x54u; /* 'T' */
    g.d4[5] = 0x49u; /* 'I' */
    g.d4[6] = 0x50u; /* 'P' */
    g.d4[7] = 0x49u; /* 'I' */
    return g;
}

static GUID make_remunknown_ipid(DWORD pid, DWORD tid)
{
    GUID g{};
    g.d1 = 0x00000131u; /* IID_IRemUnknown marker */
    g.d2 = (WORD)(pid & 0xFFFFu);
    g.d3 = (WORD)(tid & 0xFFFFu);
    g.d4[0] = 0xC0u;
    g.d4[1] = 0x00u;
    g.d4[2] = 0x00u;
    g.d4[3] = 0x00u;
    g.d4[4] = 0x00u;
    g.d4[5] = 0x00u;
    g.d4[6] = 0x00u;
    g.d4[7] = 0x46u;
    return g;
}

static bool is_zero_guid(const GUID &g)
{
    static const GUID z{};
    return g == z;
}

/* Read & validate a standard or handler OBJREF without over-probing past its active variant arm. */
static HRESULT read_std_or_handler_objref(const OBJREF_ *objref, OBJREF_HDR_ *hdr_out, STDOBJREF_ *std_out)
{
    NTSTATUS st = 0;
    OBJREF_HDR_ hdr{};
    if (!objref || !tt_probe_read_val((const OBJREF_HDR_ *)objref, &hdr, &st))
        return E_INVALIDARG;
    if (hdr.signature != OBJREF_SIGNATURE_)
        return RPC_E_INVALID_OBJREF_;

    if (hdr.flags == OBJREF_STANDARD_) {
        if (!tt_probe_read_range(objref, OBJREF_STANDARD_SIZE_, &st))
            return E_INVALIDARG;
        if (!probe_dual_string_array_read(&objref->u_objref.u_standard.saResAddr))
            return RPC_E_INVALID_OBJREF_;
        STDOBJREF_ tmp{};
        if (!tt_probe_peek_copy(&tmp, &objref->u_objref.u_standard.std, sizeof(tmp)))
            return E_INVALIDARG;
        *hdr_out = hdr;
        *std_out = tmp;
        return S_OK;
    }
    if (hdr.flags == OBJREF_HANDLER_) {
        if (!tt_probe_read_range(objref, OBJREF_HANDLER_SIZE_, &st))
            return E_INVALIDARG;
        if (!probe_dual_string_array_read(&objref->u_objref.u_handler.saResAddr))
            return RPC_E_INVALID_OBJREF_;
        STDOBJREF_ tmp{};
        if (!tt_probe_peek_copy(&tmp, &objref->u_objref.u_handler.std, sizeof(tmp)))
            return E_INVALIDARG;
        *hdr_out = hdr;
        *std_out = tmp;
        return S_OK;
    }
    return RPC_E_INVALID_OBJREF_;
}

struct CallCatGuard {
    DWORD prev;
    tt::UnwindUndo on_unwind;
    __attribute__((always_inline)) explicit CallCatGuard(DWORD next) : on_unwind([this] { return (void *)(uintptr_t)(prev = t_active_callcat.get()); }, [](void *callcat_id) { t_active_callcat.set((DWORD)(uintptr_t)callcat_id); }) { t_active_callcat.set(next); }
    __attribute__((always_inline)) ~CallCatGuard() { t_active_callcat.set(prev); }
};

} // namespace combase_internal_ext

using namespace combase_internal_ext;

/* ================================================================== Group 1: Exception Filters (4) */

static WINAPI LONG tt_InternalAppInvokeExceptionFilter(EXCEPTION_POINTERS_ *lpep, void *pvObject,
                                                       const GUID *riid, ULONG dwMethod)
{
    (void)pvObject;
    return eval_exception_filter(lpep, riid, dwMethod);
}

static WINAPI LONG tt_InternalCallAsProxyExceptionFilter(EXCEPTION_POINTERS_ *lpep)
{
    return eval_exception_filter(lpep, nullptr, 0);
}

static WINAPI LONG tt_InternalCallFrameExceptionFilter(EXCEPTION_POINTERS_ *lpep, HRESULT *phr)
{
    LONG r = eval_exception_filter(lpep, nullptr, 0);
    if (r == EXCEPTION_EXECUTE_HANDLER_ && phr) {
        NTSTATUS st = 0;
        HRESULT fault_hr = (HRESULT)0x80010105; /* RPC_E_SERVERFAULT */
        if (tt_probe_write_range(phr, sizeof(HRESULT), &st))
            (void)tt_probe_poke_copy(phr, &fault_hr, sizeof(fault_hr));
    }
    return r;
}

static WINAPI LONG tt_InternalServerExceptionFilter(EXCEPTION_POINTERS_ *lpep)
{
    return eval_exception_filter(lpep, nullptr, 0);
}

/* ================================================================== Group 2: Class Cache & DDE (4) */

static WINAPI void tt_InternalCCFreeUnused(DWORD dwUnloadDelay)
{
    auto free_unused = cb_api<void (WINAPI *)(DWORD, DWORD)>("ole32", "CoFreeUnusedLibrariesEx");
    if (free_unused) free_unused(dwUnloadDelay, 0);

    tt::SysvScopedLock l(g_state_lock);
    prune_dead_dde_locked();
    prune_dead_winprops_locked();
}

static WINAPI BOOL tt_InternalCCSetDdeServerWindow(DWORD dwKey, HWND hwndDdeServer)
{
    if (dwKey == 0) return FALSE;
    tt_window *win = nullptr;
    if (hwndDdeServer) {
        win = resolve_live_window(hwndDdeServer);
        if (!win) return FALSE;
    }

    DWORD tid = current_tid();
    tt::SysvScopedLock l(g_state_lock);
    prune_dead_dde_locked();

    for (size_t i = 0; i < g_dde_cache.size(); i++) {
        auto &e = g_dde_cache[i];
        if (!e.removed && e.key == dwKey) {
            e.win_dde = win;
            if (!e.win_dde && !e.punk && e.in_use == 0)
                swap_erase(g_dde_cache, i);
            return TRUE;
        }
    }
    if (!win) return FALSE;

    DdeCacheEntry ne{};
    ne.key     = dwKey;
    ne.context = CLSCTX_LOCAL_SERVER_;
    ne.flags   = 0;
    ne.tid     = tid;
    ne.win_dde = win;
    ne.punk    = nullptr;
    ne.in_use  = 0;
    ne.removed = false;
    if (!tt::try_vec_grow(g_dde_cache, g_dde_cache.size() + 1)) return FALSE;
    g_dde_cache.push_back(ne);
    return TRUE;
}

static WINAPI BOOL tt_InternalCCGetClassInformationFromKey(DDECLASSINFO_ *lpDdeInfo)
{
    NTSTATUS st = 0;
    if (!lpDdeInfo || !tt_probe_write_range(lpDdeInfo, sizeof(DDECLASSINFO_), &st))
        return FALSE;

    DDECLASSINFO_ in{};
    if (!tt_probe_read_val(lpDdeInfo, &in, &st)) return FALSE;
    if (in.dwRegistrationKey == 0) return FALSE;

    DWORD ctx = 0, fl = 0, tid = 0, key = 0;
    tt::IUnknown *punk = nullptr;
    bool found = false;
    bool pinned = false;
    tt::CallRefs refs;
    tt::UnwindUndo dde_undo(nullptr, unpin_dde_count_only, /*at_end=*/true);
    {
        tt::SysvScopedLock l(g_state_lock);
        prune_dead_dde_locked();
        for (auto &e : g_dde_cache) {
            if (!e.removed && e.key == in.dwRegistrationKey) {
                ctx = e.context;
                fl  = e.flags;
                tid = e.tid;
                key = e.key;
                if (in.fClaimFactory && e.punk) {
                    punk = e.punk;
                    e.in_use++;
                    pinned = true;
                    dde_undo.held((void *)(uintptr_t)key);
                }
                found = true;
                break;
            }
        }
    }
    if (!found) return FALSE;

    if (pinned && punk) {
        refs.hold((void *)(uintptr_t)key, drain_removed_dde);
        bool alive = probe_com_obj(punk, 3);
        if (alive) {
            { tt::AppCall app; punk->AddRef(); }
            refs.hold(punk, [](void *p) { tt_com_safe_release(p); });
        }
        tt::IUnknown *drop = nullptr;
        {
            tt::SysvScopedLock l(g_state_lock);
            for (size_t i = 0; i < g_dde_cache.size(); i++) {
                if (g_dde_cache[i].key != key) continue;
                if (g_dde_cache[i].in_use > 0) g_dde_cache[i].in_use--;
                if (g_dde_cache[i].in_use == 0 && g_dde_cache[i].removed) {
                    drop = g_dde_cache[i].punk;
                    swap_erase(g_dde_cache, i);
                }
                break;
            }
            dde_undo.end();
        }
        refs.give((void *)(uintptr_t)key);
        if (drop) tt_com_safe_release(drop);
        if (!alive) punk = nullptr;
    }

    DDECLASSINFO_ out = in;
    out.dwContext         = ctx;
    out.dwFlags           = fl;
    out.dwThreadId        = tid;
    out.dwRegistrationKey = key;
    out.punk              = in.fClaimFactory ? punk : nullptr;
    if (!tt_poke_copy(lpDdeInfo, &out, sizeof(out))) return FALSE;
    if (out.punk) refs.give(out.punk);
    return TRUE;
}

static WINAPI BOOL tt_InternalCCGetClassInformationForDde(const GUID *rclsid, DDECLASSINFO_ *lpDdeInfo)
{
    NTSTATUS st = 0;
    GUID gclsid{};
    if (!rclsid || !tt_probe_read_val(rclsid, &gclsid, &st)) return FALSE;
    if (!lpDdeInfo || !tt_probe_write_range(lpDdeInfo, sizeof(DDECLASSINFO_), &st)) return FALSE;

    DDECLASSINFO_ in{};
    if (!tt_probe_read_val(lpDdeInfo, &in, &st)) return FALSE;

    DWORD mask = in.dwContextMask ? in.dwContextMask : CLSCTX_ALL_;
    DWORD ctx = 0, fl = 0, tid = 0, key = 0;
    tt::IUnknown *punk = nullptr;
    bool found = false;
    bool pinned = false;
    tt::CallRefs refs;
    tt::UnwindUndo dde_undo(nullptr, unpin_dde_count_only, /*at_end=*/true);
    {
        tt::SysvScopedLock l(g_state_lock);
        prune_dead_dde_locked();
        for (auto &e : g_dde_cache) {
            if (!e.removed && !is_zero_guid(e.clsid) && e.clsid == gclsid && (e.context & mask)) {
                ctx = e.context;
                fl  = e.flags;
                tid = e.tid;
                key = e.key;
                if (in.fClaimFactory && e.punk) {
                    punk = e.punk;
                    e.in_use++;
                    pinned = true;
                    dde_undo.held((void *)(uintptr_t)key);
                }
                found = true;
                break;
            }
        }
    }
    if (found) {
        if (pinned && punk) {
            refs.hold((void *)(uintptr_t)key, drain_removed_dde);
            bool alive = probe_com_obj(punk, 3);
            if (alive) {
                { tt::AppCall app; punk->AddRef(); }
                refs.hold(punk, [](void *p) { tt_com_safe_release(p); });
            }
            tt::IUnknown *drop = nullptr;
            {
                tt::SysvScopedLock l(g_state_lock);
                for (size_t i = 0; i < g_dde_cache.size(); i++) {
                    if (g_dde_cache[i].key != key) continue;
                    if (g_dde_cache[i].in_use > 0) g_dde_cache[i].in_use--;
                    if (g_dde_cache[i].in_use == 0 && g_dde_cache[i].removed) {
                        drop = g_dde_cache[i].punk;
                        swap_erase(g_dde_cache, i);
                    }
                    break;
                }
                dde_undo.end();
            }
            refs.give((void *)(uintptr_t)key);
            if (drop) tt_com_safe_release(drop);
            if (!alive) punk = nullptr;
        }
        DDECLASSINFO_ out = in;
        out.dwContext         = ctx;
        out.dwFlags           = fl;
        out.dwThreadId        = tid;
        out.dwRegistrationKey = key;
        out.punk              = in.fClaimFactory ? punk : nullptr;
        if (!tt_poke_copy(lpDdeInfo, &out, sizeof(out))) return FALSE;
        if (out.punk) refs.give(out.punk);
        return TRUE;
    }

    /* Fall back to live COM class object query (finds registered/builtin/registry servers) */
    auto get_co = cb_api<HRESULT (WINAPI *)(const GUID *, DWORD, void *, const GUID *, void **)>("ole32", "CoGetClassObject");
    if (!get_co) return FALSE;
    tt::IUnknown *cf = nullptr;
    if (get_co(&gclsid, mask, nullptr, &IID_IUnknown, (void **)&cf) < 0 || !probe_com_obj(cf, 3))
        return FALSE;

    refs.hold(cf, [](void *p) { tt_com_safe_release(p); });
    DDECLASSINFO_ out = in;
    out.dwContext         = (mask & CLSCTX_LOCAL_SERVER_) ? CLSCTX_LOCAL_SERVER_ : (mask & CLSCTX_INPROC_SERVER_ ? CLSCTX_INPROC_SERVER_ : mask);
    out.dwFlags           = 0;
    out.dwThreadId        = current_tid();
    out.dwRegistrationKey = 0;
    if (in.fClaimFactory) {
        out.punk = cf;
    } else {
        refs.undo(cf);
        out.punk = nullptr;
    }
    if (!tt_poke_copy(lpDdeInfo, &out, sizeof(out))) return FALSE;
    if (out.punk) refs.give(out.punk);
    return TRUE;
}

/* ================================================================== Group 3: ObjRef / OXID / Marshaling / Identity (8) */

static WINAPI HRESULT tt_InternalMarshalObjRef(OBJREF_ *objref, const GUID *riid, tt::IUnknown *punk,
                                               DWORD mshlflags, DWORD dwDestCtx, void *pvDestCtx)
{
    (void)pvDestCtx;
    NTSTATUS st = 0;
    /* Only probe & write OBJREF_STANDARD_SIZE_ (72 B), never 88 B union max (u_handler) */
    if (!objref || !tt_probe_write_range(objref, OBJREF_STANDARD_SIZE_, &st)) return E_INVALIDARG;
    GUID giid{};
    if (!riid || !tt_probe_read_val(riid, &giid, &st)) return E_INVALIDARG;
    if (!probe_com_obj(punk, 3)) return E_INVALIDARG;
    if ((mshlflags & ~MSHLFLAGS_VALID_MASK_) != 0u) return E_INVALIDARG;
    if ((mshlflags & MSHLFLAGS_TABLESTRONG_) && (mshlflags & MSHLFLAGS_TABLEWEAK_)) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;

    /* Query snapshotted giid (no TOCTOU re-read of *riid) and probe returned COM pointer */
    tt::IUnknown *itf = nullptr;
    HRESULT hr = tt::com_qi_guest(punk, giid, (void **)&itf);
    if (hr < 0 || !probe_com_obj(itf, 3)) return hr < 0 ? hr : E_NOINTERFACE;
    tt::CallRefs itf_refs;
    itf_refs.hold(itf, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });

    DWORD pid = current_pid();
    DWORD tid = current_tid();
    uint64_t oxid = make_local_oxid(pid, tid);
    uint64_t oid  = __atomic_fetch_add(&g_next_oid, 1, __ATOMIC_RELAXED);
    GUID ipid     = make_ipid(oid, pid, tid);

    bool is_weak = (mshlflags & MSHLFLAGS_TABLEWEAK_) != 0u;
    bool cross_proc = (dwDestCtx != MSHCTX_INPROC_ && dwDestCtx != MSHCTX_CROSSCTX_);
    orpc::ObjRef remote_ref{};
    bool has_remote = false;
    /* Do not retain a strong orpc export ref for MSHLFLAGS_TABLEWEAK */
    if (cross_proc && !is_weak) {
        if (orpc::export_itf(itf, giid, 0, &remote_ref) >= 0) {
            if (mshlflags & MSHLFLAGS_TABLESTRONG_)
                remote_ref.flags = (remote_ref.flags & ~orpc::REF_UNCLAIMED) | orpc::REF_TABLE;
            has_remote = true;
        }
    }

    bool oom = false;
    {
        tt::SysvScopedLock l(g_state_lock);
        if (!tt::try_vec_grow(g_objref_table, g_objref_table.size() + 1)) {
            oom = true;
        } else {
            ObjRefEntry e{};
            e.oxid       = oxid;
            e.oid        = oid;
            e.ipid       = ipid;
            e.iid        = giid;
            e.itf        = itf;
            e.mshlflags  = mshlflags;
            e.dest_ctx   = dwDestCtx;
            e.pid        = pid;
            e.tid        = tid;
            e.pin_id     = g_next_objref_pin++;
            if (!e.pin_id) e.pin_id = g_next_objref_pin++;
            e.in_use     = 0;
            e.removed    = false;
            e.has_remote = has_remote;
            e.remote_ref = remote_ref;
            g_objref_table.push_back(e);
            itf_refs.give(itf);
        }
    }
    if (oom) {
        if (has_remote) orpc::drop_ref(remote_ref);
        return E_OUTOFMEMORY;
    }
    if (is_weak) {
        /* Weak table marshal holds no strong reference */
        tt::AppCall app;
        itf->Release();
    }

    OBJREF_ out{};
    out.signature = OBJREF_SIGNATURE_;
    out.flags     = OBJREF_STANDARD_;
    out.iid       = giid;
    out.u_objref.u_standard.std.flags       = mshlflags;
    out.u_objref.u_standard.std.cPublicRefs = is_weak ? 0u : 1u; /* MS-DCOM 2.2.18.1 */
    out.u_objref.u_standard.std.oxid        = oxid;
    out.u_objref.u_standard.std.oid         = oid;
    out.u_objref.u_standard.std.ipid        = ipid;
    out.u_objref.u_standard.saResAddr.wNumEntries     = 0;
    out.u_objref.u_standard.saResAddr.wSecurityOffset = 0;
    if (!tt_poke_copy(objref, &out, OBJREF_STANDARD_SIZE_)) {
        tt::IUnknown *drop_itf = nullptr;
        orpc::ObjRef drop_rem{};
        bool do_drop_rem = false;
        {
            tt::SysvScopedLock l(g_state_lock);
            for (size_t i = 0; i < g_objref_table.size(); i++) {
                auto &ent = g_objref_table[i];
                if (ent.removed) continue;
                if (ent.oxid != oxid || ent.oid != oid || !(ent.ipid == ipid)) continue;
                ent.removed = true;
                if (ent.in_use == 0) {
                    if (!(ent.mshlflags & MSHLFLAGS_TABLEWEAK_)) drop_itf = ent.itf;
                    if (ent.has_remote) { drop_rem = ent.remote_ref; do_drop_rem = true; }
                    swap_erase(g_objref_table, i);
                }
                break;
            }
        }
        if (do_drop_rem) orpc::drop_ref(drop_rem);
        if (drop_itf) tt_com_safe_release(drop_itf);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_InternalUnmarshalObjRef(OBJREF_ *objref, void **ppv, BOOL fBypassActLock)
{
    (void)fBypassActLock;
    NTSTATUS st = 0;
    if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st) || !tt::com_clear(ppv)) return E_POINTER;
    if (tt_com_apartment() < 0) {
        /* Still validate objref pointer so callers pass valid args even when uninitialized */
        if (!objref || !tt_probe_read_range(objref, OBJREF_HDR_SIZE_, &st)) return E_INVALIDARG;
        return CO_E_NOTINITIALIZED_;
    }

    OBJREF_HDR_ hdr{};
    STDOBJREF_ std_ref{};
    HRESULT hr = read_std_or_handler_objref(objref, &hdr, &std_ref);
    if (hr < 0) return hr;

    tt::IUnknown *itf = nullptr;
    bool pinned = false;
    orpc::ObjRef normal_drop_remote{};
    bool normal_do_drop_remote = false;
    uintptr_t match_pin_id = 0;
    tt::CallRefs refs;
    tt::UnwindUndo pin_undo(nullptr, unpin_objref_count_only, /*at_end=*/true);
    {
        tt::SysvScopedLock l(g_state_lock);
        for (size_t i = 0; i < g_objref_table.size(); i++) {
            auto &e = g_objref_table[i];
            if (e.removed) continue;
            if (e.oxid != std_ref.oxid || e.oid != std_ref.oid || !(e.ipid == std_ref.ipid)) continue;
            itf = e.itf;
            match_pin_id = e.pin_id;
            if ((e.mshlflags & (MSHLFLAGS_TABLESTRONG_ | MSHLFLAGS_TABLEWEAK_)) == 0) {
                /* MSHLFLAGS_NORMAL: consume entry and transfer its held reference directly */
                e.removed = true;
                if (e.in_use == 0) {
                    if (e.has_remote) { normal_drop_remote = e.remote_ref; normal_do_drop_remote = true; }
                    swap_erase(g_objref_table, i);
                }
            } else {
                e.in_use++;
                pinned = true;
                pin_undo.held((void *)(uintptr_t)match_pin_id);
            }
            break;
        }
    }
    if (!itf) return CO_E_OBJNOTCONNECTED_;
    if (normal_do_drop_remote) orpc::drop_ref(normal_drop_remote);

    if (pinned) {
        refs.hold((void *)(uintptr_t)match_pin_id, drain_removed_objref);
        bool alive = probe_com_obj(itf, 3);
        if (alive) { tt::AppCall app; itf->AddRef(); }
        {
            tt::SysvScopedLock l(g_state_lock);
            for (size_t i = 0; i < g_objref_table.size(); i++) {
                auto &e = g_objref_table[i];
                if (e.pin_id != match_pin_id) continue;
                if (e.in_use > 0) e.in_use--;
                break;
            }
            pin_undo.end();
        }
        refs.undo((void *)(uintptr_t)match_pin_id);
        if (!alive) return CO_E_OBJNOTCONNECTED_;
    }

    if (!probe_com_obj(itf, 3)) return CO_E_OBJNOTCONNECTED_;
    refs.hold(itf, [](void *p) { tt_com_safe_release(p); });
    /* Use snapshotted hdr.iid (never re-read guest objref->iid) */
    void *res = nullptr;
    hr = tt::com_qi_guest(itf, hdr.iid, &res);
    {
        tt::UnwindUndo res_u(res, [](void *p) {
            if (p && !tt_unwind_ending) tt_com_safe_release(p);
        });
        refs.undo(itf);
        res_u.end();
    }
    if (hr < 0) {
        if (res) tt_com_release_safe_ms(res);
        (void)tt::com_clear(ppv);
        return hr;
    }
    return tt::com_publish_guest_owned(ppv, res);
}

static WINAPI HRESULT tt_InternalReleaseMarshalObjRef(OBJREF_ *objref)
{
    OBJREF_HDR_ hdr{};
    STDOBJREF_ std_ref{};
    HRESULT hr = read_std_or_handler_objref(objref, &hdr, &std_ref);
    if (hr < 0) return hr;

    tt::IUnknown *drop = nullptr;
    orpc::ObjRef drop_remote{};
    bool do_drop_remote = false;
    bool found = false;
    {
        tt::SysvScopedLock l(g_state_lock);
        for (size_t i = 0; i < g_objref_table.size(); i++) {
            auto &e = g_objref_table[i];
            if (e.removed) continue;
            if (e.oxid != std_ref.oxid || e.oid != std_ref.oid || !(e.ipid == std_ref.ipid)) continue;
            e.removed = true;
            if (e.in_use == 0) {
                if (!(e.mshlflags & MSHLFLAGS_TABLEWEAK_)) drop = e.itf;
                if (e.has_remote) { drop_remote = e.remote_ref; do_drop_remote = true; }
                swap_erase(g_objref_table, i);
            }
            found = true;
            break;
        }
    }
    if (do_drop_remote) orpc::drop_ref(drop_remote);
    if (drop) tt_com_safe_release(drop);
    return found ? S_OK : CO_E_OBJNOTCONNECTED_;
}

static WINAPI HRESULT tt_InternalFillLocalOXIDInfo(OBJREF_ *objref, OXID_INFO_ *pOxidInfo)
{
    NTSTATUS st = 0;
    if (!pOxidInfo || !tt_probe_write_range(pOxidInfo, sizeof(OXID_INFO_), &st)) return E_INVALIDARG;

    OBJREF_HDR_ hdr{};
    if (!objref || !tt_probe_read_val((const OBJREF_HDR_ *)objref, &hdr, &st)) return E_INVALIDARG;
    if (hdr.signature != OBJREF_SIGNATURE_) return RPC_E_INVALID_OBJREF_;

    DWORD pid = current_pid();
    DWORD tid = current_tid();
    if (hdr.flags == OBJREF_STANDARD_ || hdr.flags == OBJREF_HANDLER_) {
        STDOBJREF_ s{};
        HRESULT hr = read_std_or_handler_objref(objref, &hdr, &s);
        if (hr < 0) return hr;
        tt::SysvScopedLock l(g_state_lock);
        for (const auto &e : g_objref_table) {
            if (!e.removed && e.oxid == s.oxid && e.oid == s.oid && e.ipid == s.ipid) {
                pid = e.pid;
                tid = e.tid;
                break;
            }
        }
    } else if (hdr.flags == OBJREF_CUSTOM_) {
        if (!tt_probe_read_range(objref, OBJREF_CUSTOM_SIZE_, &st)) return E_INVALIDARG;
    } else {
        return RPC_E_INVALID_OBJREF_;
    }

    OXID_INFO_ info{};
    info.dwTid                = tid;
    info.dwPid                = pid;
    info.dwAuthnHint          = 2u; /* RPC_C_AUTHN_LEVEL_CONNECT */
    info.version.MajorVersion = 5u;
    info.version.MinorVersion = 7u;
    info.ipidRemUnknown       = make_remunknown_ipid(pid, tid);
    info.dwFlags              = 0u;
    info.psa                  = nullptr;
    return tt_probe_poke_copy(pOxidInfo, &info, sizeof(info)) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_InternalCompleteObjRef(OBJREF_ *objref, const OXID_INFO_ *pOxidInfo,
                                                const GUID *riid, BOOL *pfLocal)
{
    NTSTATUS st = 0;
    if (!objref || !tt_probe_write_range(objref, OBJREF_HDR_SIZE_, &st)) return E_INVALIDARG;
    OXID_INFO_ ox{};
    if (!pOxidInfo || !tt_probe_read_val(pOxidInfo, &ox, &st)) return E_INVALIDARG;
    if (ox.psa && !probe_dual_string_array_read(ox.psa)) return E_INVALIDARG;
    GUID giid{};
    if (!riid || !tt_probe_read_val(riid, &giid, &st)) return E_INVALIDARG;
    if (pfLocal && !tt_probe_write_range(pfLocal, sizeof(BOOL), &st)) return E_INVALIDARG;

    OBJREF_HDR_ hdr{};
    if (!tt_probe_read_val((const OBJREF_HDR_ *)objref, &hdr, &st)) return E_INVALIDARG;
    if (hdr.signature != 0u && hdr.signature != OBJREF_SIGNATURE_)
        return RPC_E_INVALID_OBJREF_;

    DWORD target_flags = hdr.flags ? hdr.flags : OBJREF_STANDARD_;
    if (target_flags != OBJREF_STANDARD_ && target_flags != OBJREF_HANDLER_)
        return RPC_E_INVALID_OBJREF_;

    size_t arm_size = (target_flags == OBJREF_HANDLER_) ? OBJREF_HANDLER_SIZE_ : OBJREF_STANDARD_SIZE_;
    if (!tt_probe_write_range(objref, arm_size, &st)) return E_INVALIDARG;

    OBJREF_ orig{};
    if (!tt_probe_peek_copy(&orig, objref, arm_size)) return E_INVALIDARG;
    OBJREF_ cur = orig;
    cur.signature = OBJREF_SIGNATURE_;
    cur.flags     = target_flags;
    cur.iid       = giid;

    STDOBJREF_ &std_ref = (target_flags == OBJREF_HANDLER_) ? cur.u_objref.u_handler.std : cur.u_objref.u_standard.std;
    if (std_ref.oxid == 0)
        std_ref.oxid = make_local_oxid(ox.dwPid ? ox.dwPid : current_pid(), ox.dwTid ? ox.dwTid : current_tid());
    if (is_zero_guid(std_ref.ipid))
        std_ref.ipid = ox.ipidRemUnknown;
    BOOL is_loc = FALSE;
    if (pfLocal) {
        DWORD my_pid = current_pid();
        is_loc = (ox.dwPid == 0 || ox.dwPid == my_pid) ? TRUE : FALSE;
        if (!tt_probe_write_range(pfLocal, sizeof(BOOL), &st)) return E_INVALIDARG;
    }
    if (!tt_probe_poke_copy(objref, &cur, arm_size)) return E_INVALIDARG;

    if (pfLocal && !tt::com_poke_u32_ms((uint32_t *)pfLocal, (uint32_t)is_loc)) {
        (void)tt_probe_poke_copy(objref, &orig, arm_size);
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI TT_NOSP void tt_InternalFreeObjRef(OBJREF_ *objref)
{
    NTSTATUS st = 0;
    /* Probe only the common 24-byte header (never over-probe past compact OBJREF_STANDARD/CUSTOM) */
    if (!objref || !tt_probe_write_range(objref, OBJREF_HDR_SIZE_, &st)) return;
    OBJREF_HDR_ hdr{};
    if (!tt_probe_read_val((const OBJREF_HDR_ *)objref, &hdr, &st)) return;

    if (hdr.flags == OBJREF_CUSTOM_ && tt_probe_write_range(objref, OBJREF_CUSTOM_SIZE_, &st)) {
        BYTE *null_data = nullptr;
        (void)tt_probe_poke_copy(&objref->u_objref.u_custom.pData, &null_data, sizeof(null_data));
    }
    DWORD z[2] = { 0u, 0u };
    (void)tt_probe_poke_copy(objref, z, sizeof(z));
}

static WINAPI HRESULT tt_InternalCreateIdentityHandler(tt::IUnknown *pUnkOuter, DWORD flags, void **ppv)
{
    NTSTATUS st = 0;
    if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st) || !tt_probe_out_ptr(ppv)) return E_POINTER;
    if (pUnkOuter && !probe_com_obj(pUnkOuter, 3)) return E_INVALIDARG;

    StdIdentityHandler *obj = new (std::nothrow) StdIdentityHandler(pUnkOuter, flags, nullptr, current_tid());
    if (!obj) return E_OUTOFMEMORY;
    if (!obj->publish()) { obj->Release(); return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(IID_IUnknown, ppv);
    obj->Release();
    return hr;
}

static WINAPI HRESULT tt_InternalCreateCAggId(const GUID *rclsid, void **ppv)
{
    NTSTATUS st = 0;
    if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st) || !tt_probe_out_ptr(ppv)) return E_POINTER;
    GUID gclsid{};
    if (!rclsid || !tt_probe_read_val(rclsid, &gclsid, &st)) return E_INVALIDARG;

    AggIdHandler *obj = new (std::nothrow) AggIdHandler(gclsid, 0, nullptr);
    if (!obj) return E_OUTOFMEMORY;
    if (!obj->publish()) { obj->Release(); return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(IID_IUnknown, ppv);
    obj->Release();
    return hr;
}

/* ================================================================== Group 4: Apartment / Call Control / Channel / STA & Stub Invoke (9) */

static WINAPI HRESULT tt_InternalCMLSendReceive(RPCOLEMESSAGE_ *pMsg, ULONG *pulStatus, IRpcChannelBuffer_ *pChnl, void *pReserved)
{
    (void)pReserved;
    NTSTATUS st = 0;
    if (!pMsg || !tt_probe_write_range(pMsg, sizeof(RPCOLEMESSAGE_), &st)) return E_INVALIDARG;
    if (pulStatus && !tt_probe_write_range(pulStatus, sizeof(ULONG), &st)) return E_INVALIDARG;
    if (pulStatus) {
        ULONG z = 0;
        if (!tt_probe_poke_copy(pulStatus, &z, sizeof(z))) return E_INVALIDARG;
    }
    if (!probe_com_obj(pChnl, 5)) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;

    tt::AppCall app;
    return pChnl->SendReceive(pMsg, pulStatus);
}

static WINAPI HRESULT tt_InternalCallerIsAppContainer(BOOL *pfIsAppContainer)
{
    NTSTATUS st = 0;
    BOOL val = FALSE;
    if (!pfIsAppContainer || !tt_probe_write_range(pfIsAppContainer, sizeof(BOOL), &st) ||
        !tt_probe_poke_copy(pfIsAppContainer, &val, sizeof(val)))
        return E_POINTER;

    /* Preserve caller's LastError across internal OpenThreadToken fallback */
    DWORD saved_gle = tt_get_last_error();

    auto open_thread_tok = cb_api<BOOL (WINAPI *)(HANDLE, DWORD, BOOL, HANDLE *)>("advapi32", "OpenThreadToken");
    auto open_proc_tok   = cb_api<BOOL (WINAPI *)(HANDLE, DWORD, HANDLE *)>("advapi32", "OpenProcessToken");
    auto get_tok_info    = cb_api<BOOL (WINAPI *)(HANDLE, DWORD, void *, DWORD, DWORD *)>("advapi32", "GetTokenInformation");
    auto close_handle    = cb_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    auto cur_thread      = cb_api<HANDLE (WINAPI *)(void)>("kernel32", "GetCurrentThread");
    auto cur_proc        = cb_api<HANDLE (WINAPI *)(void)>("kernel32", "GetCurrentProcess");

    HANDLE tok = nullptr;
    if (open_thread_tok && cur_thread) {
        open_thread_tok(cur_thread(), 0x0008u /* TOKEN_QUERY */, TRUE, &tok);
    }
    if (!tok && open_proc_tok && cur_proc) {
        open_proc_tok(cur_proc(), 0x0008u /* TOKEN_QUERY */, &tok);
    }
    if (tok && get_tok_info) {
        DWORD is_ac = 0, ret_len = 0;
        if (get_tok_info(tok, 29u /* TokenIsAppContainer */, &is_ac, sizeof(is_ac), &ret_len))
            val = is_ac ? TRUE : FALSE;
    }
    if (tok && close_handle) close_handle(tok);
    tt_set_last_error(saved_gle);
    return tt_probe_poke_copy(pfIsAppContainer, &val, sizeof(val)) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_InternalCanMakeOutCall(DWORD callcat)
{
    if (callcat > CALLCAT_MAX_) return E_INVALIDARG;

    long apt = tt_com_apartment();
    if (apt < 0) return CO_E_NOTINITIALIZED_;

    /* In an STA, synchronous outgoing calls are prohibited while dispatching an input-synchronous call */
    if (apt > 0 && callcat == CALLCAT_SYNCHRONOUS_) {
        DWORD active_cc = t_active_callcat.get();
        if (active_cc == CALLCAT_INPUTSYNC_ || active_cc == CALLCAT_INTERNALINPUTSYNC_)
            return RPC_E_CANTCALLOUT_ININPUTSYNC_;
        auto in_send_ex = cb_api<DWORD (WINAPI *)(void *)>("user32", "InSendMessageEx");
        if (in_send_ex) {
            DWORD ism = in_send_ex(nullptr);
            if ((ism & 0x1u /* ISMEX_SEND */) && !(ism & 0x8u /* ISMEX_REPLIED */))
                return RPC_E_CANTCALLOUT_ININPUTSYNC_;
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_InternalDoATClassCreate(LPFNGETCLASSOBJECT_ pfn, const GUID *rclsid,
                                                 const GUID *riid, tt::IUnknown **ppunk)
{
    NTSTATUS st = 0;
    if (!ppunk || !tt_probe_write_range(ppunk, sizeof(tt::IUnknown *), &st) || !tt_probe_out_ptr((void **)ppunk)) return E_POINTER;
    if (!probe_fn_ptr((const void *)pfn)) return E_INVALIDARG;
    GUID gclsid{}, giid{};
    if (!rclsid || !tt_probe_read_val(rclsid, &gclsid, &st)) return E_INVALIDARG;
    if (!riid || !tt_probe_read_val(riid, &giid, &st)) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;

    /* Stage snapshotted GUIDs in guest-accessible memory so guest pfn never sees host stack addresses or TOCTOU */
    tt::StackGuid sg_clsid(gclsid);
    tt::StackGuid sg_iid(giid);
    if (!sg_clsid || !sg_iid) return E_OUTOFMEMORY;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = pfn(sg_clsid.ptr(), sg_iid.ptr(), (void **)ppunk); }
    if (hr < 0) (void)tt::com_clear(ppunk);
    return hr;
}

static WINAPI BOOL tt_InternalIsApartmentInitialized(void)
{
    auto get_apt = cb_api<HRESULT (WINAPI *)(int *, int *)>("ole32", "CoGetApartmentType");
    if (get_apt) {
        int type = -1, qual = 0;
        return get_apt(&type, &qual) == S_OK ? TRUE : FALSE;
    }
    return tt_com_apartment() >= 0 ? TRUE : FALSE;
}

static WINAPI HRESULT tt_InternalOleModalLoopBlockFn(void)
{
    auto test_cancel = cb_api<HRESULT (WINAPI *)(void)>("combase", "CoTestCancel");
    if (test_cancel && test_cancel() == RPC_E_CALL_CANCELED_)
        return RPC_E_CALL_CANCELED_;

    auto peek_msg  = cb_api<BOOL (WINAPI *)(MSG *, HWND, UINT, UINT, UINT)>("user32", "PeekMessageW");
    auto trans_msg = cb_api<BOOL (WINAPI *)(const MSG *)>("user32", "TranslateMessage");
    auto disp_msg  = cb_api<LRESULT (WINAPI *)(const MSG *)>("user32", "DispatchMessageW");
    auto post_quit = cb_api<void (WINAPI *)(int)>("user32", "PostQuitMessage");
    if (peek_msg && disp_msg) {
        tt::GuestScratch<MSG> msg;
        if (!msg) return E_OUTOFMEMORY;
        tt::UnwindUndo msg_undo(msg.heap ? (void *)msg.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        for (int i = 0; i < 16; i++) {
            if (!peek_msg(msg.get(), nullptr, 0, 0, 1u /* PM_REMOVE */)) break;
            if (msg->message == 0x0012u /* WM_QUIT */) {
                if (post_quit) post_quit((int)msg->wParam);
                break;
            }
            if (trans_msg) trans_msg(msg.get());
            disp_msg(msg.get());
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_InternalSTAInvoke(RPCOLEMESSAGE_ *pMsg, DWORD CallCatIn, IRpcStubBuffer_ *pStub,
                                           IRpcChannelBuffer_ *pChnl, void *pv, DWORD *pdwFault, void *pReserved)
{
    (void)pv;
    (void)pReserved;
    NTSTATUS st = 0;
    if (!pMsg || !tt_probe_write_range(pMsg, sizeof(RPCOLEMESSAGE_), &st)) return E_INVALIDARG;
    if (pdwFault) {
        if (!tt_probe_write_range(pdwFault, sizeof(DWORD), &st)) return E_INVALIDARG;
        DWORD z = 0;
        if (!tt_probe_poke_copy(pdwFault, &z, sizeof(z))) return E_INVALIDARG;
    }
    if (!probe_com_obj(pStub, 6) || !probe_com_obj(pChnl, 3)) return E_INVALIDARG;

    CallCatGuard guard(CallCatIn);
    tt::AppCall app;
    return pStub->Invoke(pMsg, pChnl);
}

static WINAPI HRESULT tt_InternalSetAptCallCtrlOnTlsIfRequired(void)
{
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;
    if (!tt_ole_tls_alloc()) return E_OUTOFMEMORY;
    t_apt_call_ctrl_ready = 1u;
    return S_OK;
}

/* Exact Windows combase.dll 6-parameter InternalStubInvoke (@24 on i386):
 *   (RPCOLEMESSAGE *pMsg, CStdIdentity *pStdId, IRpcStubBuffer *pStub,
 *    IRpcChannelBuffer *pChnl, tagIPIDEntry *pIPIDEntry, DWORD *pdwFault) */
static WINAPI HRESULT tt_InternalSbufInvoke(RPCOLEMESSAGE_ *pMsg, void *pStdId, IRpcStubBuffer_ *pStub,
                                            IRpcChannelBuffer_ *pChnl, void *pIPIDEntry, DWORD *pdwFault)
{
    (void)pStdId;
    (void)pIPIDEntry;
    NTSTATUS st = 0;
    if (!pMsg || !tt_probe_write_range(pMsg, sizeof(RPCOLEMESSAGE_), &st)) return E_INVALIDARG;
    if (pdwFault) {
        if (!tt_probe_write_range(pdwFault, sizeof(DWORD), &st)) return E_INVALIDARG;
        DWORD z = 0;
        if (!tt_probe_poke_copy(pdwFault, &z, sizeof(z))) return E_INVALIDARG;
    }
    if (!probe_com_obj(pStub, 6) || !probe_com_obj(pChnl, 3)) return E_INVALIDARG;

    tt::AppCall app;
    return pStub->Invoke(pMsg, pChnl);
}

/* ================================================================== Group 5: Surrogate / Disconnect / WinProp / DD / WOW / Hook (9) */

static WINAPI HRESULT tt_HkOleRegisterObject(const GUID *rclsid, const GUID *riid, void *pvObject, BOOL fNewInstance)
{
    NTSTATUS st = 0;
    GUID gclsid{}, giid{};
    if (!rclsid || !tt_probe_read_val(rclsid, &gclsid, &st)) return E_INVALIDARG;
    if (!riid || !tt_probe_read_val(riid, &giid, &st)) return E_INVALIDARG;
    if (pvObject && !tt_probe_read_range(pvObject, 1, &st)) return E_INVALIDARG;

    HookRegEntry entry{ gclsid, giid, pvObject, fNewInstance ? TRUE : FALSE, current_tid() };
    tt::SysvScopedLock l(g_state_lock);
    if (!tt::try_vec_grow(g_hook_regs, g_hook_regs.size() + 1)) return E_OUTOFMEMORY;
    g_hook_regs.push_back(entry);
    return S_OK;
}

static WINAPI BOOL tt_InternalCoIsSurrogateProcess(void)
{
    if (__atomic_load_n(&g_is_surrogate_proc, __ATOMIC_ACQUIRE)) return TRUE;
    return tt_ole32_is_surrogate_registered() ? TRUE : FALSE;
}

static WINAPI HRESULT tt_InternalCoRegisterSurrogatedObject(tt::IUnknown *pObject)
{
    if (!probe_com_obj(pObject, 3)) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;

    tt::IUnknown *id = nullptr;
    HRESULT qhr = tt::com_qi_guest(pObject, IID_IUnknown, (void **)&id);
    if (qhr < 0 || !probe_com_obj(id, 3)) {
        { tt::AppCall app; pObject->AddRef(); }
        id = pObject;
    }

    bool dup = false, oom = false;
    {
        tt::SysvScopedLock l(g_state_lock);
        for (tt::IUnknown *existing : g_surrogate_objs) {
            if (existing == id) { dup = true; break; }
        }
        if (!dup) {
            if (!tt::try_vec_grow(g_surrogate_objs, g_surrogate_objs.size() + 1)) oom = true;
            else g_surrogate_objs.push_back(id);
        }
    }
    if (oom) {
        tt_com_safe_release(id);
        return E_OUTOFMEMORY;
    }
    if (dup) {
        { tt::AppCall app; id->Release(); }
        __atomic_store_n(&g_is_surrogate_proc, 1, __ATOMIC_RELEASE);
        return S_OK;
    }
    __atomic_store_n(&g_is_surrogate_proc, 1, __ATOMIC_RELEASE);
    return S_OK;
}

static WINAPI HRESULT tt_InternalCoRegisterDisconnectCallback(const GUID *riid, DWORD dwFlags, tt::IUnknown *pUnk,
                                                              void *pfnCallback, void **ppvCookie)
{
    NTSTATUS st = 0;
    if (!ppvCookie || !tt_probe_write_range(ppvCookie, sizeof(void *), &st) || !tt_probe_out_ptr(ppvCookie)) return E_POINTER;

    GUID giid{};
    if (!riid || !tt_probe_read_val(riid, &giid, &st)) return E_INVALIDARG;
    if (!probe_com_obj(pUnk, 3)) return E_INVALIDARG;
    if (!probe_fn_ptr(pfnCallback)) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;

    uintptr_t cid = (uintptr_t)__atomic_fetch_add(&g_next_disconnect_cookie, 1, __ATOMIC_RELAXED);
    if (!cid) cid = (uintptr_t)__atomic_fetch_add(&g_next_disconnect_cookie, 1, __ATOMIC_RELAXED);

    { tt::AppCall app; pUnk->AddRef(); }
    bool oom = false;
    {
        tt::SysvScopedLock l(g_state_lock);
        if (!tt::try_vec_grow(g_disconnect_cookies, g_disconnect_cookies.size() + 1)) oom = true;
        else g_disconnect_cookies.push_back(DisconnectCookie{ cid, giid, dwFlags, pUnk, pfnCallback, nullptr });
    }
    if (oom) {
        tt_com_safe_release(pUnk);
        return E_OUTOFMEMORY;
    }
    if (!tt::com_poke_ptr_ms(ppvCookie, (void *)cid)) {
        tt::IUnknown *drop = nullptr;
        {
            tt::SysvScopedLock l(g_state_lock);
            for (size_t i = 0; i < g_disconnect_cookies.size(); i++) {
                if (g_disconnect_cookies[i].cookie_id == cid) {
                    drop = g_disconnect_cookies[i].punk;
                    swap_erase(g_disconnect_cookies, i);
                    break;
                }
            }
        }
        if (drop) tt_com_safe_release(drop);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_InternalCoUnregisterDisconnectCallback(void *pvCookie)
{
    if (!pvCookie) return E_INVALIDARG;
    uintptr_t cid = (uintptr_t)pvCookie;

    tt::IUnknown *punk = nullptr;
    bool found = false;
    {
        tt::SysvScopedLock l(g_state_lock);
        for (size_t i = 0; i < g_disconnect_cookies.size(); i++) {
            if (g_disconnect_cookies[i].cookie_id == cid) {
                punk = g_disconnect_cookies[i].punk;
                swap_erase(g_disconnect_cookies, i);
                found = true;
                break;
            }
        }
    }
    if (!found) return E_INVALIDARG;

    if (punk) tt_com_safe_release(punk);
    return S_OK;
}

static WINAPI HRESULT tt_InternalRegisterWindowPropInterface(HWND hWnd, const STDOBJREF_ *pStd,
                                                             const OXID_INFO_ *pOxidInfo, DWORD_PTR *pdwCookie,
                                                             DWORD dwReserved)
{
    (void)dwReserved;
    NTSTATUS st = 0;
    DWORD_PTR z = 0;
    if (!pdwCookie || !tt_probe_write_range(pdwCookie, sizeof(DWORD_PTR), &st) ||
        !tt_probe_poke_copy(pdwCookie, &z, sizeof(z))) return E_POINTER;

    STDOBJREF_ std_copy{};
    OXID_INFO_ ox_copy{};
    if (!pStd || !tt_probe_read_val(pStd, &std_copy, &st)) return E_INVALIDARG;
    if (!pOxidInfo || !tt_probe_read_val(pOxidInfo, &ox_copy, &st)) return E_INVALIDARG;
    if (ox_copy.psa && !probe_dual_string_array_read(ox_copy.psa)) return E_INVALIDARG;

    tt_window *win = resolve_live_window(hWnd);
    if (!win) return E_INVALIDARG;

    DWORD_PTR cookie = (DWORD_PTR)__atomic_fetch_add(&g_next_winprop_cookie, 1, __ATOMIC_RELAXED);
    if (!cookie) cookie = (DWORD_PTR)__atomic_fetch_add(&g_next_winprop_cookie, 1, __ATOMIC_RELAXED);

    {
        tt::SysvScopedLock l(g_state_lock);
        prune_dead_winprops_locked();
        if (g_winprop_table.size() >= g_winprop_table.max_size() ||
            !tt::try_vec_grow(g_winprop_table, g_winprop_table.size() + 1)) return E_OUTOFMEMORY;
        g_winprop_table.push_back({ win, cookie, std_copy, ox_copy });
    }
    if (!tt_probe_poke_copy(pdwCookie, &cookie, sizeof(cookie))) {
        tt::SysvScopedLock l(g_state_lock);
        for (size_t i = 0; i < g_winprop_table.size(); i++) {
            if (g_winprop_table[i].win == win && g_winprop_table[i].cookie == cookie) {
                swap_erase(g_winprop_table, i);
                break;
            }
        }
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_InternalGetWindowPropInterface(HWND hWnd, DWORD_PTR dwCookie, BOOL fRevoke,
                                                        STDOBJREF_ *pStd, OXID_INFO_ *pOxidInfo)
{
    NTSTATUS st = 0;
    if (!pStd || !tt_probe_write_range(pStd, sizeof(STDOBJREF_), &st)) return E_INVALIDARG;
    if (!pOxidInfo || !tt_probe_write_range(pOxidInfo, sizeof(OXID_INFO_), &st)) return E_INVALIDARG;
    if (!dwCookie) return E_INVALIDARG;

    tt_window *win = resolve_live_window(hWnd);
    if (!win) return E_INVALIDARG;

    WinPropEntry saved{};
    bool found = false;
    {
        tt::SysvScopedLock l(g_state_lock);
        prune_dead_winprops_locked();
        for (size_t i = 0; i < g_winprop_table.size(); i++) {
            if (g_winprop_table[i].win == win && g_winprop_table[i].cookie == dwCookie) {
                saved = g_winprop_table[i];
                if (fRevoke) swap_erase(g_winprop_table, i);
                found = true;
                break;
            }
        }
    }
    if (!found) return E_FAIL;

    auto rollback = [&]() {
        if (!fRevoke) return;
        tt::SysvScopedLock l(g_state_lock);
        if (g_winprop_table.size() < g_winprop_table.max_size() &&
            tt::try_vec_grow(g_winprop_table, g_winprop_table.size() + 1)) g_winprop_table.push_back(saved);
    };
    if (!tt_probe_write_range(pOxidInfo, sizeof(OXID_INFO_), &st) ||
        !tt_probe_poke_copy(pStd, &saved.std, sizeof(saved.std))) {
        rollback();
        return E_INVALIDARG;
    }
    if (!tt_probe_poke_copy(pOxidInfo, &saved.oxid, sizeof(saved.oxid))) {
        rollback();
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_InternalNotifyDDStartOrStop(BOOL fStarting)
{
    if (fStarting) {
        if (t_dd_depth < 0xFFFFFFFFu) t_dd_depth++;
        ULONG cur = __atomic_load_n(&g_dd_active_global, __ATOMIC_ACQUIRE);
        while (cur < 0xFFFFFFFFu && !__atomic_compare_exchange_n(&g_dd_active_global, &cur, cur + 1u, false,
                                                                 __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
    } else {
        if (t_dd_depth > 0) t_dd_depth--;
        ULONG cur = __atomic_load_n(&g_dd_active_global, __ATOMIC_ACQUIRE);
        while (cur > 0u && !__atomic_compare_exchange_n(&g_dd_active_global, &cur, cur - 1u, false,
                                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
    }
    return S_OK;
}

static WINAPI void tt_InternalSetOleThunkWowPtr(void *pOleThunkWow)
{
    if (pOleThunkWow) {
        NTSTATUS st = 0;
        if (!tt_probe_read_range(pOleThunkWow, 1, &st)) return;
    }
    __atomic_store_n(&g_ole_thunk_wow_ptr, pOleThunkWow, __ATOMIC_RELEASE);
}

/* ================================================================== Group 6: Additional Internal* & CStdStubBuffer* (28) */

static WINAPI ULONG tt_InternalCAggIdRelease(tt::IUnknown *pAggId)
{
    if (!pAggId) return 0;
    AggIdHandler *to_delete = nullptr;
    AggIdHandler *pinned = nullptr;
    ULONG direct_res = 0;
    bool handled_direct = false;
    tt::UnwindUndo agg_undo((void *)nullptr, unpin_agg_id_unwind, /*at_end=*/true);
    {
        tt::SysvScopedLock l(g_live_id_lock);
        auto it = g_live_agg_ids.find(static_cast<const void *>(pAggId));
        if (it != g_live_agg_ids.end()) {
            AggIdHandler *agg = it->second;
            bool is_primary = (static_cast<const void *>(pAggId) == static_cast<const void *>(static_cast<tt::IUnknown *>(agg)));
            if (is_primary || !agg->outer) {
                LONG cur = __atomic_load_n(&agg->refs, __ATOMIC_ACQUIRE);
                while (cur > 0) {
                    if (__atomic_compare_exchange_n(&agg->refs, &cur, cur - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                        direct_res = (ULONG)(cur - 1);
                        if (cur == 1) {
                            g_live_agg_ids.erase(static_cast<const void *>(static_cast<tt::IUnknown *>(agg)));
                            g_live_agg_ids.erase(static_cast<const void *>(static_cast<IMarshal_ *>(&agg->marshal_tearoff)));
                            agg->dead = true;
                            if (agg->pins == 0) to_delete = agg;
                        }
                        break;
                    }
                }
                handled_direct = true;
            } else if (__atomic_load_n(&agg->refs, __ATOMIC_ACQUIRE) > 0) {
                agg->pins++;
                pinned = agg;
                agg_undo.held(agg);
            }
        }
    }
    if (to_delete) { AggIdHandler::destroy(to_delete); return 0; }
    if (handled_direct) return direct_res;
    if (pinned) {
        ULONG r = 0;
        if (tt::com_outer_slot_ok(pinned->outer, 2)) { tt::AppCall app; r = pinned->outer->Release(); }
        unpin_agg_id(pinned, &agg_undo);
        return r;
    }
    typedef ULONG (WINAPI *rel_fn_t)(tt::IUnknown *);
    auto fn = (rel_fn_t)foreign_com_slot(pAggId, 2);
    if (!fn) return 0;
    tt::AppCall app;
    return fn(pAggId);
}

static WINAPI HRESULT tt_InternalCAggIdSetHandler(tt::IUnknown *pAggId, tt::IUnknown *pHandler)
{
    if (!pAggId) return E_INVALIDARG;
    if (pHandler && !probe_com_obj(pHandler, 3)) return E_INVALIDARG;
    tt::UnwindUndo agg_undo((void *)nullptr, unpin_agg_id_unwind, /*at_end=*/true);
    AggIdHandler *agg = acquire_agg_id(pAggId, &agg_undo);
    if (!agg) return E_INVALIDARG;
    if (pHandler) { tt::AppCall app; pHandler->AddRef(); }
    tt::IUnknown *old = __atomic_exchange_n(&agg->handler, pHandler, __ATOMIC_ACQ_REL);
    unpin_agg_id(agg, &agg_undo);
    if (old && tt::com_outer_slot_ok(old, 2)) { tt::AppCall app; old->Release(); }
    return S_OK;
}

static WINAPI HRESULT tt_InternalCMLSendReceive2(RPCOLEMESSAGE_ *pMsg, ULONG *pulStatus, IRpcChannelBuffer_ *pChnl)
{
    return tt_InternalCMLSendReceive(pMsg, pulStatus, pChnl, nullptr);
}

static WINAPI void *tt_InternalCStdIdentityGetIProxyManager(tt::IUnknown *pStdId)
{
    if (!pStdId) return nullptr;
    if (StdIdentityHandler *h = acquire_std_id(pStdId)) {
        tt::UnwindUndo h_undo(h, [](void *p) { static_cast<StdIdentityHandler *>(p)->Release(); });
        void *pm = nullptr;
        HRESULT hr = h->QueryInterface(IID_IMarshal_, &pm);
        h_undo.end();
        h->Release();
        return hr >= 0 ? pm : nullptr;
    }
    typedef HRESULT (WINAPI *qi_fn_t)(tt::IUnknown *, const GUID &, void **);
    auto fn = (qi_fn_t)foreign_com_slot(pStdId, 0);
    if (!fn) return nullptr;
    tt::GuestScratch<void *> out_slot;
    if (!out_slot) return nullptr;
    *out_slot.get() = nullptr;
    tt::UnwindUndo slot_undo(out_slot.heap ? (void *)out_slot.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    tt::StackGuid sg(IID_IMarshal_);
    if (!sg) return nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = fn(pStdId, sg, out_slot.get()); }
    void *res = hr >= 0 ? *out_slot.get() : nullptr;
    slot_undo.end();
    return res;
}

static WINAPI tt::IUnknown *tt_InternalCStdIdentityGetInternalUnk(tt::IUnknown *pStdId)
{
    if (!pStdId) return nullptr;
    if (StdIdentityHandler *h = acquire_std_id(pStdId))
        return static_cast<tt::IUnknown *>(h);
    typedef HRESULT (WINAPI *qi_fn_t)(tt::IUnknown *, const GUID &, void **);
    auto fn = (qi_fn_t)foreign_com_slot(pStdId, 0);
    if (!fn) return nullptr;
    tt::GuestScratch<tt::IUnknown *> out_slot;
    if (!out_slot) return nullptr;
    *out_slot.get() = nullptr;
    tt::UnwindUndo slot_undo(out_slot.heap ? (void *)out_slot.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    tt::StackGuid sg(IID_IUnknown);
    if (!sg) return nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = fn(pStdId, sg, (void **)out_slot.get()); }
    tt::IUnknown *res = hr >= 0 ? *out_slot.get() : nullptr;
    slot_undo.end();
    return res;
}

static WINAPI HRESULT tt_InternalCStdIdentityUpdateFlags(tt::IUnknown *pStdId, DWORD dwFlags)
{
    if (!pStdId || !probe_com_obj(pStdId, 3)) return E_INVALIDARG;
    StdIdentityHandler *h = acquire_std_id(pStdId);
    if (!h) return E_INVALIDARG;
    __atomic_fetch_or(&h->flags, dwFlags, __ATOMIC_ACQ_REL);
    h->Release();
    return S_OK;
}

static WINAPI HRESULT tt_InternalCanMakeOutCall2(DWORD callcat)
{
    return tt_InternalCanMakeOutCall(callcat);
}

static WINAPI HRESULT tt_InternalRegisterWindowPropInterface2(HWND hWnd, const STDOBJREF_ *pStd,
                                                              const OXID_INFO_ *pOxidInfo, DWORD dwFlags, DWORD_PTR *pdwCookie)
{
    return tt_InternalRegisterWindowPropInterface(hWnd, pStd, pOxidInfo, pdwCookie, dwFlags);
}

static WINAPI HRESULT tt_InternalGetWindowPropInterface2(HWND hWnd, DWORD_PTR dwCookie, BOOL fRevoke,
                                                         STDOBJREF_ *pStd, OXID_INFO_ *pOxidInfo, DWORD dwReserved)
{
    (void)dwReserved;
    return tt_InternalGetWindowPropInterface(hWnd, dwCookie, fRevoke, pStd, pOxidInfo);
}

static WINAPI HRESULT tt_InternalRevokeWindowPropInterface(HWND hWnd, DWORD_PTR dwCookie,
                                                           STDOBJREF_ *pStd, OXID_INFO_ *pOxidInfo, DWORD dwReserved)
{
    (void)dwReserved;
    NTSTATUS st = 0;
    if (pStd && !tt_probe_write_range(pStd, sizeof(STDOBJREF_), &st)) return E_INVALIDARG;
    if (pOxidInfo && !tt_probe_write_range(pOxidInfo, sizeof(OXID_INFO_), &st)) return E_INVALIDARG;
    if (!dwCookie) return E_INVALIDARG;
    tt_window *win = resolve_live_window(hWnd);
    if (!win) return E_INVALIDARG;
    WinPropEntry saved{};
    bool found = false;
    {
        tt::SysvScopedLock l(g_state_lock);
        prune_dead_winprops_locked();
        for (size_t i = 0; i < g_winprop_table.size(); i++) {
            if (g_winprop_table[i].win == win && g_winprop_table[i].cookie == dwCookie) {
                saved = g_winprop_table[i];
                swap_erase(g_winprop_table, i);
                found = true;
                break;
            }
        }
    }
    if (!found) return E_FAIL;
    auto rollback = [&]() {
        tt::SysvScopedLock l(g_state_lock);
        if (g_winprop_table.size() < g_winprop_table.max_size() &&
            tt::try_vec_grow(g_winprop_table, g_winprop_table.size() + 1)) g_winprop_table.push_back(saved);
    };
    if ((pOxidInfo && !tt_probe_write_range(pOxidInfo, sizeof(OXID_INFO_), &st)) ||
        (pStd && !tt_probe_poke_copy(pStd, &saved.std, sizeof(saved.std)))) {
        rollback();
        return E_INVALIDARG;
    }
    if (pOxidInfo && !tt_probe_poke_copy(pOxidInfo, &saved.oxid, sizeof(saved.oxid))) {
        rollback();
        return E_INVALIDARG;
    }
    return S_OK;
}

struct MonikerCmpBuf_cb_ { ULONG ulCntData; BYTE abData[1]; };

static bool irot_read_key(const void *pmnkeqbuf, tt::TryBuf *key_out, HRESULT *err_out)
{
    if (!pmnkeqbuf || !tt_mem_readable(pmnkeqbuf, sizeof(ULONG))) { *err_out = E_INVALIDARG; return false; }
    const auto *mk = (const MonikerCmpBuf_cb_ *)pmnkeqbuf;
    ULONG klen = 0;
    if (!tt_probe_peek_copy(&klen, &mk->ulCntData, sizeof(klen))) { *err_out = E_INVALIDARG; return false; }
    if (klen && !tt_mem_readable(mk->abData, klen)) { *err_out = E_INVALIDARG; return false; }
    if (klen) {
        if (!key_out->resize(klen)) { *err_out = E_OUTOFMEMORY; return false; }
        if (!tt_probe_peek_copy(key_out->data(), mk->abData, klen)) { *err_out = E_INVALIDARG; return false; }
    }
    return true;
}

static WINAPI HRESULT tt_InternalIrotEnumRunning2(DWORD dwFlags, void **ppmk)
{
    (void)dwFlags;
    NTSTATUS st = 0;
    if (!ppmk || !tt_probe_write_range(ppmk, sizeof(void *), &st) || !tt_probe_out_ptr(ppmk)) return E_POINTER;
    auto fn = cb_api<HRESULT (WINAPI *)(void **)>("combase", "InternalIrotEnumRunning");
    return fn ? fn(ppmk) : E_NOTIMPL;
}

static WINAPI HRESULT tt_InternalIrotGetObject2(DWORD dwProcessId, const void *pmnkeqbuf, void **pObjRef,
                                                DWORD *pdwRegister, DWORD dwReserved1, DWORD dwReserved2)
{
    (void)dwReserved1; (void)dwReserved2;
    NTSTATUS st = 0;
    if (tt_com_apartment() < 0) {
        if (pObjRef && tt_probe_write_range(pObjRef, sizeof(void *), &st)) (void)tt_probe_out_ptr(pObjRef);
        if (pdwRegister && tt_probe_write_range(pdwRegister, sizeof(DWORD), &st)) {
            DWORD z = 0;
            (void)tt_probe_poke_copy(pdwRegister, &z, sizeof(z));
        }
        return E_NOTIMPL;
    }
    if (!pmnkeqbuf || !pObjRef || !tt_probe_write_range(pObjRef, sizeof(void *), &st)) return E_INVALIDARG;
    if (pdwRegister && !tt_probe_write_range(pdwRegister, sizeof(DWORD), &st)) return E_INVALIDARG;
    if (!tt_probe_out_ptr(pObjRef)) return E_INVALIDARG;
    DWORD z = 0;
    if (pdwRegister && !tt_probe_poke_copy(pdwRegister, &z, sizeof(z))) return E_INVALIDARG;
    tt::TryBuf key;
    HRESULT kerr = S_OK;
    if (!irot_read_key(pmnkeqbuf, &key, &kerr)) return kerr;
    BYTE *od = nullptr;
    DWORD ck = 0;
    HRESULT hr = tt_rot_irot_get_object(dwProcessId, (const BYTE *)key.data(), key.size(), &od, nullptr, &ck);
    if (hr < 0) return hr;
    void *od_ptr = od;
    if ((pdwRegister && !tt_probe_write_range(pdwRegister, sizeof(DWORD), &st)) ||
        !tt_probe_poke_copy(pObjRef, &od_ptr, sizeof(od_ptr))) {
        if (od) tt_CoTaskMemFree(od);
        return E_INVALIDARG;
    }
    if (pdwRegister && !tt_probe_poke_copy(pdwRegister, &ck, sizeof(ck))) {
        void *null_p = nullptr;
        (void)tt_probe_poke_copy(pObjRef, &null_p, sizeof(null_p));
        if (od) tt_CoTaskMemFree(od);
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_InternalIrotGetObject3(DWORD dwProcessId, DWORD dwFlags, const void *pmnkeqbuf, void **pObjRef,
                                                DWORD *pdwRegister, DWORD dwReserved1, DWORD dwReserved2)
{
    (void)dwFlags;
    return tt_InternalIrotGetObject2(dwProcessId, pmnkeqbuf, pObjRef, pdwRegister, dwReserved1, dwReserved2);
}

struct FILETIME_cb_ { DWORD dwLowDateTime; DWORD dwHighDateTime; };
static WINAPI HRESULT tt_InternalIrotGetTimeOfLastChange2(DWORD dwProcessId, const void *pmnkeqbuf, FILETIME_cb_ *pFileTime)
{
    NTSTATUS st = 0;
    FILETIME_cb_ z{};
    if (!pmnkeqbuf || !pFileTime || !tt_probe_write_range(pFileTime, sizeof(FILETIME_cb_), &st) ||
        !tt_probe_poke_copy(pFileTime, &z, sizeof(z))) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return E_NOTIMPL;
    tt::TryBuf key;
    HRESULT kerr = S_OK;
    if (!irot_read_key(pmnkeqbuf, &key, &kerr)) return kerr;
    tt_irot_filetime ft{};
    HRESULT hr = tt_rot_irot_get_time(dwProcessId, (const BYTE *)key.data(), key.size(), &ft);
    if (hr < 0) return hr;
    FILETIME_cb_ out_ft{ ft.dwLowDateTime, ft.dwHighDateTime };
    return tt_probe_poke_copy(pFileTime, &out_ft, sizeof(out_ft)) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_InternalIrotIsRunning2(DWORD dwProcessId, const void *pmnkeqbuf)
{
    if (tt_com_apartment() < 0) return E_NOTIMPL;
    tt::TryBuf key;
    HRESULT kerr = S_OK;
    if (!irot_read_key(pmnkeqbuf, &key, &kerr)) return kerr;
    return tt_rot_irot_is_running(dwProcessId, (const BYTE *)key.data(), key.size());
}

static WINAPI HRESULT tt_InternalOle1ClassFromCLSID2(const GUID *rclsid, WCHAR *pszClass, UINT cbMax)
{
    NTSTATUS st = 0;
    GUID g{};
    if (!rclsid || !tt_probe_read_val(rclsid, &g, &st)) return E_INVALIDARG;
    WCHAR nul = 0;
    if (!pszClass || cbMax < sizeof(WCHAR) || !tt_probe_write_range(pszClass, cbMax, &st) ||
        !tt_probe_poke_copy(pszClass, &nul, sizeof(nul))) return E_INVALIDARG;
    auto progid = cb_api<HRESULT (WINAPI *)(const GUID *, WCHAR **)>("ole32", "ProgIDFromCLSID");
    if (!progid) return REGDB_E_CLASSNOTREG;
    WCHAR *str = nullptr;
    HRESULT hr = progid(&g, &str);
    if (hr < 0 || !str) return hr < 0 ? hr : REGDB_E_CLASSNOTREG;
    size_t max_cch = cbMax / sizeof(WCHAR);
    size_t i = 0;
    while (i + 1 < max_cch && str[i]) i++;
    bool ok = (!i || tt_probe_poke_copy(pszClass, str, i * sizeof(WCHAR))) &&
              tt_probe_poke_copy(pszClass + i, &nul, sizeof(nul));
    tt_CoTaskMemFree(str);
    return ok ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_InternalRegOpenClassKey(const GUID *rclsid, DWORD samDesired, HANDLE *phkey)
{
    NTSTATUS st = 0;
    if (!phkey || !tt_probe_write_range(phkey, sizeof(HANDLE), &st) || !tt_probe_out_ptr((void **)phkey)) return E_POINTER;
    GUID g{};
    if (!rclsid || !tt_probe_read_val(rclsid, &g, &st)) return E_INVALIDARG;
    char buf[64];
    snprintf(buf, sizeof buf, "CLSID\\{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
             g.d1, g.d2, g.d3, g.d4[0], g.d4[1], g.d4[2], g.d4[3], g.d4[4], g.d4[5], g.d4[6], g.d4[7]);
    WCHAR wbuf[64];
    tt_utf8_to_utf16(buf, -1, wbuf, 64);
    auto reg_open = cb_api<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *)>("advapi32", "RegOpenKeyExW");
    if (!reg_open) return REGDB_E_CLASSNOTREG;
    HANDLE hk = nullptr;
    LONG err = reg_open((HANDLE)(uintptr_t)0x80000000u /* HKEY_CLASSES_ROOT */, wbuf, 0, samDesired ? samDesired : 0x20019u, &hk);
    if (err == 0) {
        if (!tt::com_poke_ptr_ms((void **)phkey, hk)) {
            if (auto rc = cb_api<LONG (WINAPI *)(HANDLE)>("advapi32", "RegCloseKey")) rc(hk);
            return E_POINTER;
        }
        return S_OK;
    }
    return err == 2 ? REGDB_E_CLASSNOTREG : (HRESULT)(0x80070000u | (err & 0xFFFFu));
}

/* ---- CStdStubBuffer_* / NdrCStdStubBuffer*_Release forwarders to rpcrt4 ---- */
static WINAPI HRESULT tt_cb_CStdStubBuffer_QueryInterface(void *This, const GUID *iid, void **out)
{
    if (out) (void)tt_probe_out_ptr(out);
    auto fn = cb_api<HRESULT (WINAPI *)(void *, const GUID *, void **)>("rpcrt4", "CStdStubBuffer_QueryInterface");
    return fn ? fn(This, iid, out) : E_NOINTERFACE;
}
static WINAPI ULONG tt_cb_CStdStubBuffer_AddRef(void *This)
{
    auto fn = cb_api<ULONG (WINAPI *)(void *)>("rpcrt4", "CStdStubBuffer_AddRef");
    return fn ? fn(This) : 0;
}
static WINAPI HRESULT tt_cb_CStdStubBuffer_Connect(void *This, tt::IUnknown *server)
{
    auto fn = cb_api<HRESULT (WINAPI *)(void *, tt::IUnknown *)>("rpcrt4", "CStdStubBuffer_Connect");
    return fn ? fn(This, server) : E_NOTIMPL;
}
static WINAPI void tt_cb_CStdStubBuffer_Disconnect(void *This)
{
    auto fn = cb_api<void (WINAPI *)(void *)>("rpcrt4", "CStdStubBuffer_Disconnect");
    if (fn) fn(This);
}
static WINAPI HRESULT tt_cb_CStdStubBuffer_Invoke(void *This, void *msg, void *channel)
{
    auto fn = cb_api<HRESULT (WINAPI *)(void *, void *, void *)>("rpcrt4", "CStdStubBuffer_Invoke");
    return fn ? fn(This, msg, channel) : E_NOTIMPL;
}
static WINAPI void *tt_cb_CStdStubBuffer_IsIIDSupported(void *This, const GUID *iid)
{
    auto fn = cb_api<void *(WINAPI *)(void *, const GUID *)>("rpcrt4", "CStdStubBuffer_IsIIDSupported");
    return fn ? fn(This, iid) : nullptr;
}
static WINAPI ULONG tt_cb_CStdStubBuffer_CountRefs(void *This)
{
    auto fn = cb_api<ULONG (WINAPI *)(void *)>("rpcrt4", "CStdStubBuffer_CountRefs");
    return fn ? fn(This) : 0;
}
static WINAPI HRESULT tt_cb_CStdStubBuffer_DebugServerQueryInterface(void *This, void **out)
{
    if (out) (void)tt_probe_out_ptr(out);
    auto fn = cb_api<HRESULT (WINAPI *)(void *, void **)>("rpcrt4", "CStdStubBuffer_DebugServerQueryInterface");
    return fn ? fn(This, out) : E_NOTIMPL;
}
static WINAPI void tt_cb_CStdStubBuffer_DebugServerRelease(void *This, void *pv)
{
    auto fn = cb_api<void (WINAPI *)(void *, void *)>("rpcrt4", "CStdStubBuffer_DebugServerRelease");
    if (fn) fn(This, pv);
}
static WINAPI ULONG tt_cb_NdrCStdStubBuffer_Release(void *This, void *factory)
{
    auto fn = cb_api<ULONG (WINAPI *)(void *, void *)>("rpcrt4", "NdrCStdStubBuffer_Release");
    return fn ? fn(This, factory) : 0;
}
static WINAPI ULONG tt_cb_NdrCStdStubBuffer2_Release(void *This, void *factory)
{
    auto fn = cb_api<ULONG (WINAPI *)(void *, void *)>("rpcrt4", "NdrCStdStubBuffer2_Release");
    return fn ? fn(This, factory) : 0;
}

/* ================================================================== Export Registration (62 total) */

TT_EXPORTS("combase", combase_internal_ext,
    /* Exception Filters (4) */
    TT_X(InternalAppInvokeExceptionFilter),
    TT_X(InternalCallAsProxyExceptionFilter),
    TT_X(InternalCallFrameExceptionFilter),
    TT_X(InternalServerExceptionFilter),
    /* Class Cache & DDE (4) */
    TT_X(InternalCCFreeUnused),
    TT_X(InternalCCGetClassInformationForDde),
    TT_X(InternalCCGetClassInformationFromKey),
    TT_X(InternalCCSetDdeServerWindow),
    /* ObjRef / OXID / Standard Marshaling / Identity (8) */
    TT_X(InternalCompleteObjRef),
    TT_X(InternalCreateCAggId),
    TT_X(InternalCreateIdentityHandler),
    TT_X(InternalFillLocalOXIDInfo),
    TT_X(InternalFreeObjRef),
    TT_X(InternalMarshalObjRef),
    TT_X(InternalReleaseMarshalObjRef),
    TT_X(InternalUnmarshalObjRef),
    /* Apartment / Call Control / Channel / STA & Stub Invoke (9) */
    TT_X(InternalCMLSendReceive),
    TT_X(InternalCallerIsAppContainer),
    TT_X(InternalCanMakeOutCall),
    TT_X(InternalDoATClassCreate),
    TT_X(InternalIsApartmentInitialized),
    TT_X(InternalOleModalLoopBlockFn),
    TT_X(InternalSTAInvoke),
    TT_X(InternalSetAptCallCtrlOnTlsIfRequired),
    { "InternalStubInvoke", (void *)tt_InternalSbufInvoke },
    /* Surrogate / Disconnect / Window Prop / DragDrop / WOW / Hook (9) */
    TT_X(HkOleRegisterObject),
    TT_X(InternalCoIsSurrogateProcess),
    TT_X(InternalCoRegisterDisconnectCallback),
    TT_X(InternalCoRegisterSurrogatedObject),
    TT_X(InternalCoUnregisterDisconnectCallback),
    TT_X(InternalGetWindowPropInterface),
    TT_X(InternalNotifyDDStartOrStop),
    TT_X(InternalRegisterWindowPropInterface),
    TT_X(InternalSetOleThunkWowPtr),
    /* Group 6: Additional Internal* (17) + CStdStubBuffer* / NdrCStdStubBuffer*_Release (11) */
    TT_X(InternalCAggIdRelease),
    TT_X(InternalCAggIdSetHandler),
    TT_X(InternalCMLSendReceive2),
    TT_X(InternalCStdIdentityGetIProxyManager),
    TT_X(InternalCStdIdentityGetInternalUnk),
    TT_X(InternalCStdIdentityUpdateFlags),
    TT_X(InternalCanMakeOutCall2),
    TT_X(InternalGetWindowPropInterface2),
    TT_X(InternalRegisterWindowPropInterface2),
    TT_X(InternalRevokeWindowPropInterface),
    TT_X(InternalIrotEnumRunning2),
    TT_X(InternalIrotGetObject2),
    TT_X(InternalIrotGetObject3),
    TT_X(InternalIrotGetTimeOfLastChange2),
    TT_X(InternalIrotIsRunning2),
    TT_X(InternalOle1ClassFromCLSID2),
    TT_X(InternalRegOpenClassKey),
    { "CStdStubBuffer_QueryInterface",            (void *)tt_cb_CStdStubBuffer_QueryInterface },
    { "CStdStubBuffer_AddRef",                    (void *)tt_cb_CStdStubBuffer_AddRef },
    { "CStdStubBuffer_Connect",                   (void *)tt_cb_CStdStubBuffer_Connect },
    { "CStdStubBuffer_Disconnect",                (void *)tt_cb_CStdStubBuffer_Disconnect },
    { "CStdStubBuffer_Invoke",                    (void *)tt_cb_CStdStubBuffer_Invoke },
    { "CStdStubBuffer_IsIIDSupported",            (void *)tt_cb_CStdStubBuffer_IsIIDSupported },
    { "CStdStubBuffer_CountRefs",                 (void *)tt_cb_CStdStubBuffer_CountRefs },
    { "CStdStubBuffer_DebugServerQueryInterface", (void *)tt_cb_CStdStubBuffer_DebugServerQueryInterface },
    { "CStdStubBuffer_DebugServerRelease",        (void *)tt_cb_CStdStubBuffer_DebugServerRelease },
    { "NdrCStdStubBuffer_Release",                (void *)tt_cb_NdrCStdStubBuffer_Release },
    { "NdrCStdStubBuffer2_Release",               (void *)tt_cb_NdrCStdStubBuffer2_Release })
