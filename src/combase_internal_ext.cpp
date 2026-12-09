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
#include "com.h"
#include "ndr.h"
#include "orpc.h"
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <new>
#include <unordered_set>
#include <vector>

long tt_com_apartment(void);                /* src/misc.cpp */
void *tt_ole_tls_alloc(void);               /* src/misc.cpp */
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

template <class F> inline F cb_api(const char *dll, const char *n)
{
    return (F)tt_builtin_lookup(dll, n);
}

/* Fault-safe page-walking probes for COM interface methods callable by BOTH guest code
 * and internal host callers (e.g. host stack variables above tt_probe_user_max() on
 * non-LAA i386 or high x64 stacks). Catches NULL / PAGE_NOACCESS / read-only faults
 * cleanly via tt_peek_table without falsely rejecting valid host stack pointers. */
inline bool safe_write_range(void *p, size_t n)
{
    if (!p) return false;
    if (!n) return true;
    uintptr_t start = (uintptr_t)p;
    if (n > ~(uintptr_t)0 - start) return false;
    uintptr_t end = start + n - 1;
    for (uintptr_t cur = start; ; ) {
        if (!tt_touch_write_byte((void *)cur)) return false;
        uintptr_t next = (cur | 0xFFFu) + 1;
        if (next <= cur || next > end) break;
        cur = next;
    }
    return tt_touch_write_byte((void *)end);
}

inline bool safe_read_range(const void *p, size_t n)
{
    if (!p) return false;
    if (!n) return true;
    uintptr_t start = (uintptr_t)p;
    if (n > ~(uintptr_t)0 - start) return false;
    uintptr_t end = start + n - 1;
    uint8_t b = 0;
    for (uintptr_t cur = start; ; ) {
        if (!tt_peek_u8((const void *)cur, &b)) return false;
        uintptr_t next = (cur | 0xFFFu) + 1;
        if (next <= cur || next > end) break;
        cur = next;
    }
    return tt_peek_u8((const void *)end, &b);
}

inline bool probe_com_obj(const void *p)
{
    if (!p) return false;
    void *vtbl = nullptr, *fn0 = nullptr;
    return tt_peek_ptr(p, &vtbl) && vtbl != nullptr && tt_peek_ptr(vtbl, &fn0) && fn0 != nullptr;
}

inline bool probe_fn_ptr(const void *p)
{
    if (!p) return false;
    NTSTATUS st = 0;
    return tt_probe_read_range(p, 1, &st);
}

inline DWORD current_tid(void)
{
    auto fn = cb_api<DWORD (WINAPI *)(void)>("kernel32", "GetCurrentThreadId");
    return fn ? fn() : (DWORD)syscall(SYS_gettid);
}

inline DWORD current_pid(void)
{
    auto fn = cb_api<DWORD (WINAPI *)(void)>("kernel32", "GetCurrentProcessId");
    return fn ? fn() : (DWORD)getpid();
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

struct OBJREF_ {
    DWORD signature;
    DWORD flags;
    GUID  iid;
    union {
        struct {
            STDOBJREF_       std;
            DUALSTRINGARRAY_ saResAddr;
        } u_standard;
        struct {
            STDOBJREF_       std;
            GUID             clsid;
            DUALSTRINGARRAY_ saResAddr;
        } u_handler;
        struct {
            GUID   clsid;
            ULONG  cbExtension;
            ULONG  size;
            BYTE  *pData;
        } u_custom;
    } u_objref;
};
#pragma pack(pop)
static_assert(offsetof(OBJREF_, iid) == 8 && offsetof(OBJREF_, u_objref) == 24, "OBJREF header layout");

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

struct MSG_ {
    HWND   hwnd;
    UINT   message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD  time;
    LONG   pt_x;
    LONG   pt_y;
};

typedef HRESULT (WINAPI *LPFNGETCLASSOBJECT_)(const GUID *, const GUID *, void **);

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
    }

    ~StdIdentityHandler()
    {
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

    /* Non-delegating IUnknown (returned directly to aggregator when outer != nullptr) */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!safe_write_range(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        if (!safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
        if (iid == IID_IUnknown || iid == IID_IStdIdentity_) {
            AddRef();
            *out = static_cast<tt::IUnknown *>(this);
            return S_OK;
        }
        if (iid == IID_IMarshal_) {
            if (outer) outer->AddRef();
            else AddRef();
            *out = static_cast<IMarshal_ *>(&marshal_tearoff);
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    ULONG WINAPI AddRef() override
    {
        return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL);
    }

    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }
};

HRESULT WINAPI StdIdentityMarshalTearOff::QueryInterface(const GUID &iid, void **out)
{
    if (!safe_write_range(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    if (!safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
    if (owner->outer) return owner->outer->QueryInterface(iid, out);
    return owner->QueryInterface(iid, out);
}

ULONG WINAPI StdIdentityMarshalTearOff::AddRef()
{
    return owner->outer ? owner->outer->AddRef() : owner->AddRef();
}

ULONG WINAPI StdIdentityMarshalTearOff::Release()
{
    return owner->outer ? owner->outer->Release() : owner->Release();
}

HRESULT WINAPI StdIdentityMarshalTearOff::GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid)
{
    if (!safe_write_range(clsid, sizeof(GUID))) return E_POINTER;
    if (!safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
    IMarshal_ *m = owner->ensure_stdm(iid, ctx, pvctx, flags);
    if (!m) { *clsid = CLSID_StdMarshal_; return S_OK; }
    void *target = pv ? pv : (owner->outer ? (void *)owner->outer : (void *)owner);
    return m->GetUnmarshalClass(iid, target, ctx, pvctx, flags, clsid);
}

HRESULT WINAPI StdIdentityMarshalTearOff::GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size)
{
    if (!safe_write_range(size, sizeof(DWORD))) return E_POINTER;
    if (!safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
    IMarshal_ *m = owner->ensure_stdm(iid, ctx, pvctx, flags);
    if (!m) return E_OUTOFMEMORY;
    void *target = pv ? pv : (owner->outer ? (void *)owner->outer : (void *)owner);
    return m->GetMarshalSizeMax(iid, target, ctx, pvctx, flags, size);
}

HRESULT WINAPI StdIdentityMarshalTearOff::MarshalInterface(void *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags)
{
    if (!probe_com_obj(st) || !safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
    IMarshal_ *m = owner->ensure_stdm(iid, ctx, pvctx, flags);
    if (!m) return E_OUTOFMEMORY;
    void *target = pv ? pv : (owner->outer ? (void *)owner->outer : (void *)owner);
    return m->MarshalInterface(st, iid, target, ctx, pvctx, flags);
}

HRESULT WINAPI StdIdentityMarshalTearOff::UnmarshalInterface(void *st, const GUID &iid, void **out)
{
    if (!safe_write_range(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    if (!probe_com_obj(st) || !safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
    IMarshal_ *m = owner->ensure_stdm(iid, MSHCTX_INPROC_, nullptr, MSHLFLAGS_NORMAL_);
    if (!m) return E_OUTOFMEMORY;
    return m->UnmarshalInterface(st, iid, out);
}

HRESULT WINAPI StdIdentityMarshalTearOff::ReleaseMarshalData(void *st)
{
    if (!probe_com_obj(st)) return E_INVALIDARG;
    IMarshal_ *m = owner->ensure_stdm(IID_IUnknown, MSHCTX_INPROC_, nullptr, MSHLFLAGS_NORMAL_);
    if (!m) return E_OUTOFMEMORY;
    return m->ReleaseMarshalData(st);
}

HRESULT WINAPI StdIdentityMarshalTearOff::DisconnectObject(DWORD reserved)
{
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
    GUID clsid{};
    DWORD flags = 0;
    tt::IUnknown *outer = nullptr;   /* Non-owning when aggregated */
    IMarshal_ *stdm = nullptr;
    AggIdMarshalTearOff marshal_tearoff;

    AggIdHandler(const GUID &c, DWORD fl, tt::IUnknown *pUnkOuter)
        : clsid(c), flags(fl), outer(pUnkOuter)
    {
        marshal_tearoff.owner = this;
    }

    ~AggIdHandler()
    {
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

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!safe_write_range(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        if (!safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
        if (iid == IID_IUnknown || iid == IID_IStdIdentity_) {
            AddRef();
            *out = static_cast<tt::IUnknown *>(this);
            return S_OK;
        }
        if (iid == IID_IMarshal_) {
            if (outer) outer->AddRef();
            else AddRef();
            *out = static_cast<IMarshal_ *>(&marshal_tearoff);
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    ULONG WINAPI AddRef() override
    {
        return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL);
    }

    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }
};

HRESULT WINAPI AggIdMarshalTearOff::QueryInterface(const GUID &iid, void **out)
{
    if (!safe_write_range(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    if (!safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
    if (owner->outer) return owner->outer->QueryInterface(iid, out);
    return owner->QueryInterface(iid, out);
}

ULONG WINAPI AggIdMarshalTearOff::AddRef()
{
    return owner->outer ? owner->outer->AddRef() : owner->AddRef();
}

ULONG WINAPI AggIdMarshalTearOff::Release()
{
    return owner->outer ? owner->outer->Release() : owner->Release();
}

HRESULT WINAPI AggIdMarshalTearOff::GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid)
{
    if (!safe_write_range(clsid, sizeof(GUID))) return E_POINTER;
    if (!safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
    IMarshal_ *m = owner->ensure_stdm(iid, ctx, pvctx, flags);
    if (!m) { *clsid = CLSID_StdMarshal_; return S_OK; }
    void *target = pv ? pv : (owner->outer ? (void *)owner->outer : (void *)owner);
    return m->GetUnmarshalClass(iid, target, ctx, pvctx, flags, clsid);
}

HRESULT WINAPI AggIdMarshalTearOff::GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size)
{
    if (!safe_write_range(size, sizeof(DWORD))) return E_POINTER;
    if (!safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
    IMarshal_ *m = owner->ensure_stdm(iid, ctx, pvctx, flags);
    if (!m) return E_OUTOFMEMORY;
    void *target = pv ? pv : (owner->outer ? (void *)owner->outer : (void *)owner);
    return m->GetMarshalSizeMax(iid, target, ctx, pvctx, flags, size);
}

HRESULT WINAPI AggIdMarshalTearOff::MarshalInterface(void *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags)
{
    if (!probe_com_obj(st) || !safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
    IMarshal_ *m = owner->ensure_stdm(iid, ctx, pvctx, flags);
    if (!m) return E_OUTOFMEMORY;
    void *target = pv ? pv : (owner->outer ? (void *)owner->outer : (void *)owner);
    return m->MarshalInterface(st, iid, target, ctx, pvctx, flags);
}

HRESULT WINAPI AggIdMarshalTearOff::UnmarshalInterface(void *st, const GUID &iid, void **out)
{
    if (!safe_write_range(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    if (!probe_com_obj(st) || !safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
    IMarshal_ *m = owner->ensure_stdm(iid, MSHCTX_INPROC_, nullptr, MSHLFLAGS_NORMAL_);
    if (!m) return E_OUTOFMEMORY;
    return m->UnmarshalInterface(st, iid, out);
}

HRESULT WINAPI AggIdMarshalTearOff::ReleaseMarshalData(void *st)
{
    if (!probe_com_obj(st)) return E_INVALIDARG;
    IMarshal_ *m = owner->ensure_stdm(IID_IUnknown, MSHCTX_INPROC_, nullptr, MSHLFLAGS_NORMAL_);
    if (!m) return E_OUTOFMEMORY;
    return m->ReleaseMarshalData(st);
}

HRESULT WINAPI AggIdMarshalTearOff::DisconnectObject(DWORD reserved)
{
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

/* DDE class cache entries */
struct DdeCacheEntry {
    DWORD key;
    GUID  clsid;
    DWORD context;
    DWORD flags;
    DWORD tid;
    HWND  hwnd_dde;
    tt::IUnknown *punk;
    int   in_use;
    bool  removed;
};
static std::vector<DdeCacheEntry> g_dde_cache;
constexpr size_t MAX_DDE_ENTRIES = 1024;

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
    int      in_use;
    bool     removed;
    bool     has_remote;
    orpc::ObjRef remote_ref;
};
static std::vector<ObjRefEntry> g_objref_table;
static std::unordered_set<void *> g_tracked_objref_ptrs;
static uint64_t g_next_oid = 1;
constexpr size_t MAX_OBJREF_ENTRIES = 4096;

/* Window property interface table (RegisterDragDrop / AssignEndpointObject) */
struct WinPropEntry {
    HWND       hwnd;
    DWORD_PTR  cookie;
    STDOBJREF_ std;
    OXID_INFO_ oxid;
};
static std::vector<WinPropEntry> g_winprop_table;
static uint64_t g_next_winprop_cookie = 1;
constexpr size_t MAX_WINPROP_ENTRIES = 1024;

/* Surrogate state */
static volatile LONG g_is_surrogate_proc = 0;
static std::vector<tt::IUnknown *> g_surrogate_objs;
constexpr size_t MAX_SURROGATE_OBJS = 1024;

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
constexpr size_t MAX_DISCONNECT_COOKIES = 1024;

/* HkOleRegisterObject registry */
struct HookRegEntry {
    GUID  clsid;
    GUID  iid;
    void *pv_object;
    BOOL  new_instance;
    DWORD tid;
};
static std::vector<HookRegEntry> g_hook_regs;
constexpr size_t MAX_HOOK_REGS = 512;

/* WOW thunk pointer & DragDrop counters */
static void *g_ole_thunk_wow_ptr = nullptr;
static volatile LONG g_dd_active_global = 0;

/* Tiny per-thread call-control / drag-drop state (12 bytes total — well within 48 KiB TLS budget) */
static __thread DWORD t_active_callcat = 0;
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

    {
        tt::ScopedLock l(g_state_lock);
        g_exc_telemetry.last_code   = er.ExceptionCode;
        g_exc_telemetry.last_tid    = current_tid();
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

struct CallCatGuard {
    DWORD prev;
    explicit CallCatGuard(DWORD next) : prev(t_active_callcat) { t_active_callcat = next; }
    ~CallCatGuard() { t_active_callcat = prev; }
};

static bool check_is_window(HWND hwnd)
{
    if (!hwnd) return false;
    auto fn = cb_api<BOOL (WINAPI *)(HWND)>("user32", "IsWindow");
    return fn ? (fn(hwnd) != FALSE) : true;
}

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

static WINAPI LONG tt_InternalCallFrameExceptionFilter(EXCEPTION_POINTERS_ *lpep)
{
    return eval_exception_filter(lpep, nullptr, 0);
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

    /* Snapshot candidate HWNDs under lock, validate outside lock, then clear destroyed ones */
    std::vector<std::pair<DWORD, HWND>> hwnds;
    {
        tt::ScopedLock l(g_state_lock);
        for (const auto &e : g_dde_cache) {
            if (!e.removed && e.hwnd_dde) hwnds.push_back({ e.key, e.hwnd_dde });
        }
    }
    std::vector<DWORD> stale_keys;
    for (const auto &p : hwnds) {
        if (!check_is_window(p.second)) stale_keys.push_back(p.first);
    }
    if (!stale_keys.empty()) {
        tt::ScopedLock l(g_state_lock);
        for (DWORD k : stale_keys) {
            for (auto &e : g_dde_cache) {
                if (e.key == k) e.hwnd_dde = nullptr;
            }
        }
    }
}

static WINAPI BOOL tt_InternalCCSetDdeServerWindow(DWORD dwKey, HWND hwndDdeServer)
{
    if (dwKey == 0) return FALSE;
    if (hwndDdeServer && !check_is_window(hwndDdeServer)) return FALSE;

    DWORD tid = current_tid();
    tt::ScopedLock l(g_state_lock);
    for (auto &e : g_dde_cache) {
        if (!e.removed && e.key == dwKey) {
            e.hwnd_dde = hwndDdeServer;
            return TRUE;
        }
    }
    if (!hwndDdeServer) return FALSE;
    if (g_dde_cache.size() >= MAX_DDE_ENTRIES) return FALSE;
    DdeCacheEntry ne{};
    ne.key      = dwKey;
    ne.context  = CLSCTX_LOCAL_SERVER_;
    ne.flags    = 0;
    ne.tid      = tid;
    ne.hwnd_dde = hwndDdeServer;
    ne.punk     = nullptr;
    ne.in_use   = 0;
    ne.removed  = false;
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
    {
        tt::ScopedLock l(g_state_lock);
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
                }
                found = true;
                break;
            }
        }
    }
    if (!found) return FALSE;

    if (pinned && punk) {
        punk->AddRef();
        tt::IUnknown *drop = nullptr;
        {
            tt::ScopedLock l(g_state_lock);
            for (size_t i = 0; i < g_dde_cache.size(); i++) {
                if (g_dde_cache[i].key != key) continue;
                if (--g_dde_cache[i].in_use == 0 && g_dde_cache[i].removed) {
                    drop = g_dde_cache[i].punk;
                    g_dde_cache.erase(g_dde_cache.begin() + (long)i);
                }
                break;
            }
        }
        if (drop) drop->Release();
    }

    DDECLASSINFO_ out = in;
    out.dwContext         = ctx;
    out.dwFlags           = fl;
    out.dwThreadId        = tid;
    out.dwRegistrationKey = key;
    out.punk              = in.fClaimFactory ? punk : nullptr;
    *lpDdeInfo = out;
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
    {
        tt::ScopedLock l(g_state_lock);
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
                }
                found = true;
                break;
            }
        }
    }
    if (found) {
        if (pinned && punk) {
            punk->AddRef();
            tt::IUnknown *drop = nullptr;
            {
                tt::ScopedLock l(g_state_lock);
                for (size_t i = 0; i < g_dde_cache.size(); i++) {
                    if (g_dde_cache[i].key != key) continue;
                    if (--g_dde_cache[i].in_use == 0 && g_dde_cache[i].removed) {
                        drop = g_dde_cache[i].punk;
                        g_dde_cache.erase(g_dde_cache.begin() + (long)i);
                    }
                    break;
                }
            }
            if (drop) drop->Release();
        }
        DDECLASSINFO_ out = in;
        out.dwContext         = ctx;
        out.dwFlags           = fl;
        out.dwThreadId        = tid;
        out.dwRegistrationKey = key;
        out.punk              = in.fClaimFactory ? punk : nullptr;
        *lpDdeInfo = out;
        return TRUE;
    }

    /* Fall back to live COM class object query (finds registered/builtin/registry servers) */
    auto get_co = cb_api<HRESULT (WINAPI *)(const GUID *, DWORD, void *, const GUID *, void **)>("ole32", "CoGetClassObject");
    if (!get_co) return FALSE;
    tt::IUnknown *cf = nullptr;
    if (get_co(&gclsid, mask, nullptr, &IID_IUnknown, (void **)&cf) < 0 || !cf)
        return FALSE;

    DDECLASSINFO_ out = in;
    out.dwContext         = (mask & CLSCTX_LOCAL_SERVER_) ? CLSCTX_LOCAL_SERVER_ : (mask & CLSCTX_INPROC_SERVER_ ? CLSCTX_INPROC_SERVER_ : mask);
    out.dwFlags           = 0;
    out.dwThreadId        = current_tid();
    out.dwRegistrationKey = 0;
    if (in.fClaimFactory) {
        out.punk = cf;
    } else {
        cf->Release();
        out.punk = nullptr;
    }
    *lpDdeInfo = out;
    return TRUE;
}

/* ================================================================== Group 3: ObjRef / OXID / Marshaling / Identity (8) */

static WINAPI HRESULT tt_InternalMarshalObjRef(OBJREF_ *objref, const GUID *riid, tt::IUnknown *punk,
                                               DWORD mshlflags, DWORD dwDestCtx, void *pvDestCtx)
{
    (void)pvDestCtx;
    NTSTATUS st = 0;
    if (!objref || !tt_probe_write_range(objref, sizeof(OBJREF_), &st)) return E_INVALIDARG;
    GUID giid{};
    if (!riid || !tt_probe_read_val(riid, &giid, &st)) return E_INVALIDARG;
    if (!probe_com_obj(punk)) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;

    tt::IUnknown *itf = nullptr;
    HRESULT hr = punk->QueryInterface(*riid, (void **)&itf);
    if (hr < 0 || !itf) return hr < 0 ? hr : E_NOINTERFACE;

    DWORD pid = current_pid();
    DWORD tid = current_tid();
    uint64_t oxid = make_local_oxid(pid, tid);
    uint64_t oid  = __atomic_fetch_add(&g_next_oid, 1, __ATOMIC_RELAXED);
    GUID ipid     = make_ipid(oid, pid, tid);

    bool cross_proc = (dwDestCtx != MSHCTX_INPROC_ && dwDestCtx != MSHCTX_CROSSCTX_);
    orpc::ObjRef remote_ref{};
    bool has_remote = false;
    if (cross_proc) {
        if (orpc::export_itf(itf, giid, 0, &remote_ref) >= 0) {
            if (mshlflags & (MSHLFLAGS_TABLESTRONG_ | MSHLFLAGS_TABLEWEAK_))
                remote_ref.flags = (remote_ref.flags & ~orpc::REF_UNCLAIMED) | orpc::REF_TABLE;
            has_remote = true;
        }
    }

    bool inserted = false;
    {
        tt::ScopedLock l(g_state_lock);
        if (g_objref_table.size() < MAX_OBJREF_ENTRIES) {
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
            e.in_use     = 0;
            e.removed    = false;
            e.has_remote = has_remote;
            e.remote_ref = remote_ref;
            g_objref_table.push_back(e);
            inserted = true;
        }
    }
    if (!inserted) {
        if (has_remote) orpc::drop_ref(remote_ref);
        itf->Release();
        return E_OUTOFMEMORY;
    }
    if (mshlflags & MSHLFLAGS_TABLEWEAK_) {
        /* Weak table marshal does not hold a strong reference */
        itf->Release();
    }

    OBJREF_ out{};
    out.signature = OBJREF_SIGNATURE_;
    out.flags     = OBJREF_STANDARD_;
    out.iid       = giid;
    out.u_objref.u_standard.std.flags       = mshlflags;
    out.u_objref.u_standard.std.cPublicRefs = 1u;
    out.u_objref.u_standard.std.oxid        = oxid;
    out.u_objref.u_standard.std.oid         = oid;
    out.u_objref.u_standard.std.ipid        = ipid;
    out.u_objref.u_standard.saResAddr.wNumEntries     = 0;
    out.u_objref.u_standard.saResAddr.wSecurityOffset = 0;
    *objref = out;
    return S_OK;
}

static WINAPI HRESULT tt_InternalUnmarshalObjRef(OBJREF_ *objref, void **ppv, BOOL fBypassActLock)
{
    (void)fBypassActLock;
    NTSTATUS st = 0;
    if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st)) return E_POINTER;
    *ppv = nullptr;
    OBJREF_ in{};
    if (!objref || !tt_probe_read_val(objref, &in, &st)) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;
    if (in.signature != OBJREF_SIGNATURE_) return RPC_E_INVALID_OBJREF_;

    STDOBJREF_ std_ref{};
    if (in.flags == OBJREF_STANDARD_) {
        std_ref = in.u_objref.u_standard.std;
    } else if (in.flags == OBJREF_HANDLER_) {
        std_ref = in.u_objref.u_handler.std;
    } else {
        return RPC_E_INVALID_OBJREF_;
    }

    tt::IUnknown *itf = nullptr;
    bool pinned = false;
    orpc::ObjRef normal_drop_remote{};
    bool normal_do_drop_remote = false;
    uint64_t match_oid = 0;
    {
        tt::ScopedLock l(g_state_lock);
        for (size_t i = 0; i < g_objref_table.size(); i++) {
            auto &e = g_objref_table[i];
            if (e.removed) continue;
            if (e.oxid != std_ref.oxid || e.oid != std_ref.oid || !(e.ipid == std_ref.ipid)) continue;
            itf = e.itf;
            match_oid = e.oid;
            if ((e.mshlflags & (MSHLFLAGS_TABLESTRONG_ | MSHLFLAGS_TABLEWEAK_)) == 0) {
                /* MSHLFLAGS_NORMAL: consume entry and transfer its held reference directly */
                e.removed = true;
                if (e.in_use == 0) {
                    if (e.has_remote) { normal_drop_remote = e.remote_ref; normal_do_drop_remote = true; }
                    g_objref_table.erase(g_objref_table.begin() + (long)i);
                }
            } else {
                e.in_use++;
                pinned = true;
            }
            break;
        }
    }
    if (!itf) return CO_E_OBJNOTCONNECTED_;
    if (normal_do_drop_remote) orpc::drop_ref(normal_drop_remote);

    if (pinned) {
        itf->AddRef();
        tt::IUnknown *drop = nullptr;
        orpc::ObjRef drop_remote{};
        bool do_drop_remote = false;
        {
            tt::ScopedLock l(g_state_lock);
            for (size_t i = 0; i < g_objref_table.size(); i++) {
                auto &e = g_objref_table[i];
                if (e.oid != match_oid) continue;
                if (--e.in_use == 0 && e.removed) {
                    if (!(e.mshlflags & MSHLFLAGS_TABLEWEAK_)) drop = e.itf;
                    if (e.has_remote) { drop_remote = e.remote_ref; do_drop_remote = true; }
                    g_objref_table.erase(g_objref_table.begin() + (long)i);
                }
                break;
            }
        }
        if (do_drop_remote) orpc::drop_ref(drop_remote);
        if (drop) drop->Release();
    }

    HRESULT hr = itf->QueryInterface(objref->iid, ppv);
    itf->Release();
    return hr;
}

static WINAPI HRESULT tt_InternalReleaseMarshalObjRef(OBJREF_ *objref)
{
    NTSTATUS st = 0;
    OBJREF_ in{};
    if (!objref || !tt_probe_read_val(objref, &in, &st)) return E_INVALIDARG;
    if (in.signature != OBJREF_SIGNATURE_) return RPC_E_INVALID_OBJREF_;

    STDOBJREF_ std_ref{};
    if (in.flags == OBJREF_STANDARD_) std_ref = in.u_objref.u_standard.std;
    else if (in.flags == OBJREF_HANDLER_) std_ref = in.u_objref.u_handler.std;
    else return RPC_E_INVALID_OBJREF_;

    tt::IUnknown *drop = nullptr;
    orpc::ObjRef drop_remote{};
    bool do_drop_remote = false;
    bool found = false;
    {
        tt::ScopedLock l(g_state_lock);
        for (size_t i = 0; i < g_objref_table.size(); i++) {
            auto &e = g_objref_table[i];
            if (e.removed) continue;
            if (e.oxid != std_ref.oxid || e.oid != std_ref.oid || !(e.ipid == std_ref.ipid)) continue;
            e.removed = true;
            if (e.in_use == 0) {
                if (!(e.mshlflags & MSHLFLAGS_TABLEWEAK_)) drop = e.itf;
                if (e.has_remote) { drop_remote = e.remote_ref; do_drop_remote = true; }
                g_objref_table.erase(g_objref_table.begin() + (long)i);
            }
            found = true;
            break;
        }
    }
    if (do_drop_remote) orpc::drop_ref(drop_remote);
    if (drop) drop->Release();
    return found ? S_OK : CO_E_OBJNOTCONNECTED_;
}

static WINAPI HRESULT tt_InternalFillLocalOXIDInfo(OBJREF_ *objref, OXID_INFO_ *pOxidInfo)
{
    NTSTATUS st = 0;
    OBJREF_ in{};
    if (!objref || !tt_probe_read_val(objref, &in, &st)) return E_INVALIDARG;
    if (!pOxidInfo || !tt_probe_write_range(pOxidInfo, sizeof(OXID_INFO_), &st)) return E_INVALIDARG;
    if (in.signature != OBJREF_SIGNATURE_) return RPC_E_INVALID_OBJREF_;

    DWORD pid = current_pid();
    DWORD tid = current_tid();
    if (in.flags == OBJREF_STANDARD_ || in.flags == OBJREF_HANDLER_) {
        const STDOBJREF_ &s = (in.flags == OBJREF_STANDARD_) ? in.u_objref.u_standard.std : in.u_objref.u_handler.std;
        tt::ScopedLock l(g_state_lock);
        for (const auto &e : g_objref_table) {
            if (!e.removed && e.oxid == s.oxid && e.oid == s.oid && e.ipid == s.ipid) {
                pid = e.pid;
                tid = e.tid;
                break;
            }
        }
    }

    OXID_INFO_ info{};
    info.dwTid              = tid;
    info.dwPid              = pid;
    info.dwAuthnHint        = 2u; /* RPC_C_AUTHN_LEVEL_CONNECT */
    info.version.MajorVersion = 5u;
    info.version.MinorVersion = 7u;
    info.ipidRemUnknown     = make_remunknown_ipid(pid, tid);
    info.dwFlags            = 0u;
    info.psa                = nullptr;
    *pOxidInfo = info;
    return S_OK;
}

static WINAPI HRESULT tt_InternalCompleteObjRef(OBJREF_ *objref, const OXID_INFO_ *pOxidInfo,
                                                const GUID *riid, BOOL *pfLocal)
{
    NTSTATUS st = 0;
    if (!objref || !tt_probe_write_range(objref, sizeof(OBJREF_), &st)) return E_INVALIDARG;
    OXID_INFO_ ox{};
    if (!pOxidInfo || !tt_probe_read_val(pOxidInfo, &ox, &st)) return E_INVALIDARG;
    GUID giid{};
    if (!riid || !tt_probe_read_val(riid, &giid, &st)) return E_INVALIDARG;
    if (pfLocal && !tt_probe_write_range(pfLocal, sizeof(BOOL), &st)) return E_INVALIDARG;

    OBJREF_ cur{};
    if (!tt_probe_read_val(objref, &cur, &st)) return E_INVALIDARG;

    cur.signature = OBJREF_SIGNATURE_;
    if (cur.flags != OBJREF_STANDARD_ && cur.flags != OBJREF_HANDLER_)
        cur.flags = OBJREF_STANDARD_;
    cur.iid = giid;

    STDOBJREF_ &std_ref = (cur.flags == OBJREF_HANDLER_) ? cur.u_objref.u_handler.std : cur.u_objref.u_standard.std;
    if (std_ref.oxid == 0) std_ref.oxid = make_local_oxid(ox.dwPid ? ox.dwPid : current_pid(), ox.dwTid ? ox.dwTid : current_tid());
    if (is_zero_guid(std_ref.ipid)) std_ref.ipid = ox.ipidRemUnknown;
    *objref = cur;

    if (pfLocal) {
        DWORD my_pid = current_pid();
        *pfLocal = (ox.dwPid == 0 || ox.dwPid == my_pid) ? TRUE : FALSE;
    }
    return S_OK;
}

static WINAPI void tt_InternalFreeObjRef(OBJREF_ *objref)
{
    NTSTATUS st = 0;
    if (!objref || !tt_probe_write_range(objref, sizeof(OBJREF_), &st)) return;
    OBJREF_ cur{};
    if (!tt_probe_read_val(objref, &cur, &st)) return;

    void *to_free = nullptr;
    if (cur.flags == OBJREF_CUSTOM_ && cur.u_objref.u_custom.pData) {
        tt::ScopedLock l(g_state_lock);
        auto it = g_tracked_objref_ptrs.find(cur.u_objref.u_custom.pData);
        if (it != g_tracked_objref_ptrs.end()) {
            to_free = *it;
            g_tracked_objref_ptrs.erase(it);
        }
    }
    if (to_free) {
        auto co_free = cb_api<void (WINAPI *)(void *)>("ole32", "CoTaskMemFree");
        if (co_free) co_free(to_free);
    }

    objref->signature = 0;
    objref->flags     = 0;
    if (cur.flags == OBJREF_CUSTOM_) objref->u_objref.u_custom.pData = nullptr;
}

static WINAPI HRESULT tt_InternalCreateIdentityHandler(tt::IUnknown *pUnkOuter, DWORD flags, void *pServerCtx,
                                                       DWORD dwAptId, const GUID *riid, void **ppv)
{
    NTSTATUS st = 0;
    if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st)) return E_POINTER;
    *ppv = nullptr;
    GUID giid{};
    if (!riid || !tt_probe_read_val(riid, &giid, &st)) return E_INVALIDARG;
    if (pUnkOuter) {
        if (!probe_com_obj(pUnkOuter)) return E_INVALIDARG;
        if (!(giid == IID_IUnknown)) return CLASS_E_NOAGGREGATION;
    }

    DWORD apt = dwAptId ? dwAptId : current_tid();
    StdIdentityHandler *obj = new (std::nothrow) StdIdentityHandler(pUnkOuter, flags, pServerCtx, apt);
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(giid, ppv);
    obj->Release();
    return hr;
}

static WINAPI HRESULT tt_InternalCreateCAggId(const GUID *rclsid, DWORD dwFlags, tt::IUnknown *pUnkOuter,
                                              const GUID *riid, void **ppv)
{
    NTSTATUS st = 0;
    if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st)) return E_POINTER;
    *ppv = nullptr;
    GUID gclsid{}, giid{};
    if (!rclsid || !tt_probe_read_val(rclsid, &gclsid, &st)) return E_INVALIDARG;
    if (!riid || !tt_probe_read_val(riid, &giid, &st)) return E_INVALIDARG;
    if (pUnkOuter) {
        if (!probe_com_obj(pUnkOuter)) return E_INVALIDARG;
        if (!(giid == IID_IUnknown)) return CLASS_E_NOAGGREGATION;
    }

    AggIdHandler *obj = new (std::nothrow) AggIdHandler(gclsid, dwFlags, pUnkOuter);
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(giid, ppv);
    obj->Release();
    return hr;
}

/* ================================================================== Group 4: Apartment / Call Control / Channel / STA & Stub Invoke (9) */

static WINAPI HRESULT tt_InternalCMLSendReceive(RPCOLEMESSAGE_ *pMsg, ULONG *pulStatus, IRpcChannelBuffer_ *pChnl)
{
    NTSTATUS st = 0;
    if (!pMsg || !tt_probe_write_range(pMsg, sizeof(RPCOLEMESSAGE_), &st)) return E_INVALIDARG;
    if (pulStatus) {
        if (!tt_probe_write_range(pulStatus, sizeof(ULONG), &st)) return E_INVALIDARG;
        *pulStatus = 0;
    }
    if (!probe_com_obj(pChnl)) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;

    return pChnl->SendReceive(pMsg, pulStatus);
}

static WINAPI HRESULT tt_InternalCallerIsAppContainer(BOOL *pfIsAppContainer)
{
    NTSTATUS st = 0;
    if (!pfIsAppContainer || !tt_probe_write_range(pfIsAppContainer, sizeof(BOOL), &st))
        return E_POINTER;
    *pfIsAppContainer = FALSE;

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
            *pfIsAppContainer = is_ac ? TRUE : FALSE;
    }
    if (tok && close_handle) close_handle(tok);
    return S_OK;
}

static WINAPI HRESULT tt_InternalCanMakeOutCall(DWORD callcat, const GUID *riid)
{
    NTSTATUS st = 0;
    GUID giid{};
    if (!riid || !tt_probe_read_val(riid, &giid, &st)) return E_INVALIDARG;
    if (callcat > CALLCAT_MAX_) return E_INVALIDARG;

    long apt = tt_com_apartment();
    if (apt < 0) return CO_E_NOTINITIALIZED_;

    /* In an STA, synchronous outgoing calls are prohibited while dispatching an input-synchronous call */
    if (apt > 0 && callcat == CALLCAT_SYNCHRONOUS_) {
        if (t_active_callcat == CALLCAT_INPUTSYNC_ || t_active_callcat == CALLCAT_INTERNALINPUTSYNC_)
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
    if (!ppunk || !tt_probe_write_range(ppunk, sizeof(tt::IUnknown *), &st)) return E_POINTER;
    *ppunk = nullptr;
    if (!probe_fn_ptr((const void *)pfn)) return E_INVALIDARG;
    GUID gclsid{}, giid{};
    if (!rclsid || !tt_probe_read_val(rclsid, &gclsid, &st)) return E_INVALIDARG;
    if (!riid || !tt_probe_read_val(riid, &giid, &st)) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;

    /* Pass validated guest pointers directly so guest pfn never sees host stack addresses */
    HRESULT hr = pfn(rclsid, riid, (void **)ppunk);
    if (hr < 0) *ppunk = nullptr;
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

    auto peek_msg  = cb_api<BOOL (WINAPI *)(MSG_ *, HWND, UINT, UINT, UINT)>("user32", "PeekMessageW");
    auto trans_msg = cb_api<BOOL (WINAPI *)(const MSG_ *)>("user32", "TranslateMessage");
    auto disp_msg  = cb_api<LRESULT (WINAPI *)(const MSG_ *)>("user32", "DispatchMessageW");
    auto post_quit = cb_api<void (WINAPI *)(int)>("user32", "PostQuitMessage");
    if (peek_msg && disp_msg) {
        MSG_ msg{};
        for (int i = 0; i < 16; i++) {
            if (!peek_msg(&msg, nullptr, 0, 0, 1u /* PM_REMOVE */)) break;
            if (msg.message == 0x0012u /* WM_QUIT */) {
                if (post_quit) post_quit((int)msg.wParam);
                break;
            }
            if (trans_msg) trans_msg(&msg);
            disp_msg(&msg);
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_InternalSTAInvoke(RPCOLEMESSAGE_ *pMsg, DWORD CallCatIn, IRpcStubBuffer_ *pStub,
                                           IRpcChannelBuffer_ *pChnl, void *pv, DWORD *pdwFault)
{
    (void)pv;
    NTSTATUS st = 0;
    if (pdwFault) {
        if (!tt_probe_write_range(pdwFault, sizeof(DWORD), &st)) return E_INVALIDARG;
        *pdwFault = 0;
    }
    if (!pMsg || !tt_probe_write_range(pMsg, sizeof(RPCOLEMESSAGE_), &st)) return E_INVALIDARG;
    if (!probe_com_obj(pStub) || !probe_com_obj(pChnl)) return E_INVALIDARG;

    CallCatGuard guard(CallCatIn);
    return pStub->Invoke(pMsg, pChnl);
}

static WINAPI HRESULT tt_InternalSetAptCallCtrlOnTlsIfRequired(void)
{
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;
    if (!tt_ole_tls_alloc()) return E_OUTOFMEMORY;
    t_apt_call_ctrl_ready = 1u;
    return S_OK;
}

static WINAPI HRESULT tt_InternalSbufInvoke(RPCOLEMESSAGE_ *pMsg, const GUID *riid, IRpcStubBuffer_ *pStub,
                                            IRpcChannelBuffer_ *pChnl, DWORD *pdwFault)
{
    NTSTATUS st = 0;
    if (pdwFault) {
        if (!tt_probe_write_range(pdwFault, sizeof(DWORD), &st)) return E_INVALIDARG;
        *pdwFault = 0;
    }
    if (!pMsg || !tt_probe_write_range(pMsg, sizeof(RPCOLEMESSAGE_), &st)) return E_INVALIDARG;
    if (riid) {
        GUID giid{};
        if (!tt_probe_read_val(riid, &giid, &st)) return E_INVALIDARG;
    }
    if (!probe_com_obj(pStub) || !probe_com_obj(pChnl)) return E_INVALIDARG;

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
    tt::ScopedLock l(g_state_lock);
    if (g_hook_regs.size() >= MAX_HOOK_REGS)
        g_hook_regs.erase(g_hook_regs.begin());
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
    if (!probe_com_obj(pObject)) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;

    tt::IUnknown *id = nullptr;
    if (pObject->QueryInterface(IID_IUnknown, (void **)&id) < 0 || !id) {
        pObject->AddRef();
        id = pObject;
    }

    bool dup = false;
    bool full = false;
    {
        tt::ScopedLock l(g_state_lock);
        for (tt::IUnknown *existing : g_surrogate_objs) {
            if (existing == id) { dup = true; break; }
        }
        if (!dup) {
            if (g_surrogate_objs.size() >= MAX_SURROGATE_OBJS) full = true;
            else g_surrogate_objs.push_back(id);
        }
    }
    if (dup) {
        id->Release();
        __atomic_store_n(&g_is_surrogate_proc, 1, __ATOMIC_RELEASE);
        return S_OK;
    }
    if (full) {
        id->Release();
        return E_OUTOFMEMORY;
    }
    __atomic_store_n(&g_is_surrogate_proc, 1, __ATOMIC_RELEASE);
    return S_OK;
}

static WINAPI HRESULT tt_InternalCoRegisterDisconnectCallback(const GUID *riid, DWORD dwFlags, tt::IUnknown *pUnk,
                                                              void *pfnCallback, void *pvContext, void **ppvCookie)
{
    NTSTATUS st = 0;
    if (!ppvCookie || !tt_probe_write_range(ppvCookie, sizeof(void *), &st)) return E_POINTER;
    *ppvCookie = nullptr;

    GUID giid{};
    if (!riid || !tt_probe_read_val(riid, &giid, &st)) return E_INVALIDARG;
    if (!probe_com_obj(pUnk)) return E_INVALIDARG;
    if (!probe_fn_ptr(pfnCallback)) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;

    uintptr_t cid = (uintptr_t)__atomic_fetch_add(&g_next_disconnect_cookie, 1, __ATOMIC_RELAXED);
    if (!cid) cid = (uintptr_t)__atomic_fetch_add(&g_next_disconnect_cookie, 1, __ATOMIC_RELAXED);

    pUnk->AddRef();
    bool added = false;
    {
        tt::ScopedLock l(g_state_lock);
        if (g_disconnect_cookies.size() < MAX_DISCONNECT_COOKIES) {
            g_disconnect_cookies.push_back(DisconnectCookie{ cid, giid, dwFlags, pUnk, pfnCallback, pvContext });
            added = true;
        }
    }
    if (!added) {
        pUnk->Release();
        return E_OUTOFMEMORY;
    }
    *ppvCookie = (void *)cid;
    return S_OK;
}

static WINAPI HRESULT tt_InternalCoUnregisterDisconnectCallback(void *pvCookie)
{
    if (!pvCookie) return E_INVALIDARG;
    uintptr_t cid = (uintptr_t)pvCookie;

    tt::IUnknown *punk = nullptr;
    bool found = false;
    {
        tt::ScopedLock l(g_state_lock);
        for (size_t i = 0; i < g_disconnect_cookies.size(); i++) {
            if (g_disconnect_cookies[i].cookie_id == cid) {
                punk = g_disconnect_cookies[i].punk;
                g_disconnect_cookies.erase(g_disconnect_cookies.begin() + (long)i);
                found = true;
                break;
            }
        }
    }
    if (!found) return E_INVALIDARG;

    if (punk) punk->Release();
    return S_OK;
}

static WINAPI HRESULT tt_InternalRegisterWindowPropInterface(HWND hWnd, const STDOBJREF_ *pStd,
                                                             const OXID_INFO_ *pOxidInfo, DWORD_PTR *pdwCookie)
{
    NTSTATUS st = 0;
    if (!pdwCookie || !tt_probe_write_range(pdwCookie, sizeof(DWORD_PTR), &st)) return E_POINTER;
    *pdwCookie = 0;

    STDOBJREF_ std_copy{};
    OXID_INFO_ ox_copy{};
    if (!pStd || !tt_probe_read_val(pStd, &std_copy, &st)) return E_INVALIDARG;
    if (!pOxidInfo || !tt_probe_read_val(pOxidInfo, &ox_copy, &st)) return E_INVALIDARG;
    if (!hWnd || !check_is_window(hWnd)) return E_INVALIDARG;

    DWORD_PTR cookie = (DWORD_PTR)__atomic_fetch_add(&g_next_winprop_cookie, 1, __ATOMIC_RELAXED);
    if (!cookie) cookie = (DWORD_PTR)__atomic_fetch_add(&g_next_winprop_cookie, 1, __ATOMIC_RELAXED);

    {
        tt::ScopedLock l(g_state_lock);
        if (g_winprop_table.size() >= MAX_WINPROP_ENTRIES) return E_OUTOFMEMORY;
        g_winprop_table.push_back({ hWnd, cookie, std_copy, ox_copy });
    }
    *pdwCookie = cookie;
    return S_OK;
}

static WINAPI HRESULT tt_InternalGetWindowPropInterface(HWND hWnd, DWORD_PTR dwCookie, BOOL fRevoke,
                                                        STDOBJREF_ *pStd, OXID_INFO_ *pOxidInfo)
{
    NTSTATUS st = 0;
    if (!pStd || !tt_probe_write_range(pStd, sizeof(STDOBJREF_), &st)) return E_INVALIDARG;
    if (!pOxidInfo || !tt_probe_write_range(pOxidInfo, sizeof(OXID_INFO_), &st)) return E_INVALIDARG;
    if (!hWnd || !dwCookie) return E_INVALIDARG;

    STDOBJREF_ std_out{};
    OXID_INFO_ ox_out{};
    bool found = false;
    {
        tt::ScopedLock l(g_state_lock);
        for (size_t i = 0; i < g_winprop_table.size(); i++) {
            if (g_winprop_table[i].hwnd == hWnd && g_winprop_table[i].cookie == dwCookie) {
                std_out = g_winprop_table[i].std;
                ox_out  = g_winprop_table[i].oxid;
                if (fRevoke) g_winprop_table.erase(g_winprop_table.begin() + (long)i);
                found = true;
                break;
            }
        }
    }
    if (!found) return E_FAIL;

    *pStd      = std_out;
    *pOxidInfo = ox_out;
    return S_OK;
}

static WINAPI HRESULT tt_InternalNotifyDDStartOrStop(BOOL fStarting)
{
    if (fStarting) {
        if (t_dd_depth < 0xFFFFFFFFu) t_dd_depth++;
        __atomic_add_fetch(&g_dd_active_global, 1, __ATOMIC_ACQ_REL);
    } else {
        if (t_dd_depth > 0) t_dd_depth--;
        LONG cur = __atomic_load_n(&g_dd_active_global, __ATOMIC_ACQUIRE);
        while (cur > 0 && !__atomic_compare_exchange_n(&g_dd_active_global, &cur, cur - 1, false,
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

/* ================================================================== Export Registration (34 total) */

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
    TT_X(InternalSetOleThunkWowPtr))
