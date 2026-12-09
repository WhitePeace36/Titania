/*
 * combase.dll Wave CB-2 (Topic 557): Remaining 20 Microsoft-documented combase exports +
 * 25 undocumented/internal combase exports (45 total, closing 100% of DOC combase exports).
 *
 * Exports (45 total, all registered in TT_EXPORTS("combase", ...)):
 *  - WinRT Ro* Error / Activation / Stack Inspection (10):
 *      RoCaptureErrorContext, RoClearError, RoFailFastWithErrorContextInternal,
 *      RoGetActivatableClassRegistration, RoGetMatchingRestrictedErrorInfo,
 *      RoInspectCapturedStackBackTrace, RoInspectThreadErrorInfo,
 *      RoReportCapabilityCheckFailure, RoReportFailedDelegate,
 *      RoResolveRestrictedErrorInfoReference
 *  - WinRT Strings & Error Propagation (3):
 *      IsErrorPropagationEnabled, WindowsInspectString, WindowsReplaceString
 *  - COM Call Cancellation, Marshaling, Security & Context (10):
 *      CoAllowUnmarshalerCLSID, CoCancelCall, CoDisconnectContext, CoGetCancelObject,
 *      CoGetStdMarshalEx, CoGetSystemSecurityPermissions, CoInvalidateRemoteMachineBindings,
 *      CoSetCancelObject, CoTestCancel, DcomChannelSetHResult
 *  - COM Context / ServiceDomain / Lifecycle / Verifier / Tracing (14):
 *      CoCreateObjectInContext, CoDeactivateObject, CoGetApartmentID, CoGetClassVersion,
 *      CoGetModuleType, CoGetProcessIdentifier, CoPopServiceDomain, CoPushServiceDomain,
 *      CoReactivateObject, CoRetireServer, CoVrfCheckThreadState, CoVrfGetThreadState,
 *      CoVrfReleaseThreadState, UpdateProcessTracing
 *  - COM Legacy / TLS Cleanup / PropVariant / Catalog / FuncDescs (8):
 *      CLSIDFromOle1Class, CleanupOleStateInAllTls, ClearCleanupFlag,
 *      FreePropVariantArrayWorker, GetCatalogHelper, GetFuncDescs,
 *      ReleaseFuncDescs, SetCleanupFlag
 */
#include "titania.h"
#include "winrt.h"
#include "com.h"
#include "oaidl.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

long tt_com_apartment(void);                /* src/misc.cpp */
void tt_ole_errorinfo_clear(bool allow);    /* src/oleaut32.cpp */

/* ================================================================== Named COM namespace
 * All guest-visible COM/WinRT interfaces and concrete classes MUST live in a named
 * namespace (never an anonymous namespace) to avoid GCC -O2 IPA devirtualization hazards.
 */
namespace combase_winrt_co_ext {

constexpr HRESULT E_UNEXPECTED_               = (HRESULT)0x8000FFFF;
constexpr HRESULT E_ACCESSDENIED_             = (HRESULT)0x80070005;
constexpr HRESULT E_BOUNDS_                   = (HRESULT)0x8000000B;
constexpr HRESULT CO_E_NOTINITIALIZED_        = (HRESULT)0x800401F0;
constexpr HRESULT CO_E_CLASSSTRING_           = (HRESULT)0x800401F3;
constexpr HRESULT CO_E_BAD_PATH_              = (HRESULT)0x80080004;
constexpr HRESULT REGDB_E_CLASSNOTREG_        = (HRESULT)0x80040154;
constexpr HRESULT RPC_E_CALL_CANCELED_        = (HRESULT)0x80010002;
constexpr HRESULT RPC_S_CALLPENDING_          = (HRESULT)0x80010115;
constexpr HRESULT CO_E_CANCEL_DISABLED_       = (HRESULT)0x80010141;
constexpr HRESULT CO_S_MACHINENAMENOTFOUND_   = (HRESULT)0x00080015;
constexpr HRESULT STATUS_STOWED_EXCEPTION_    = (HRESULT)0xC000027B;

constexpr USHORT IMAGE_FILE_MACHINE_I386_     = 0x014Cu;
constexpr USHORT IMAGE_FILE_MACHINE_IA64_     = 0x0200u;
constexpr USHORT IMAGE_FILE_MACHINE_ARM_      = 0x01C0u;
constexpr USHORT IMAGE_FILE_MACHINE_ARMNT_    = 0x01C4u;
constexpr USHORT IMAGE_FILE_MACHINE_AMD64_    = 0x8664u;
constexpr USHORT IMAGE_FILE_MACHINE_ARM64_    = 0xAA64u;

constexpr uint32_t CAPTURED_ERR_MAGIC         = 0x524F4543u; /* 'ROEC' */
constexpr uint32_t VRF_STATE_MAGIC            = 0x56524654u; /* 'VRFT' */

TT_GUID(IID_IRestrictedErrorInfo_,       0x82BA7092, 0x4C88, 0x427D, 0xA7, 0xBC, 0x16, 0xDD, 0x93, 0xFE, 0xB6, 0x7E);
TT_GUID(IID_IErrorInfo_,                 0x1CF2B120, 0x547D, 0x101B, 0x8E, 0x65, 0x08, 0x00, 0x2B, 0x2B, 0xD1, 0x19);
TT_GUID(IID_ICancelMethodCalls_,         0x00000029, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMarshal_,                   0x00000003, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IActivatableClassReg_,       0x60D27C8D, 0x5F61, 0x4CCE, 0xB7, 0x51, 0x69, 0x0F, 0xAE, 0x66, 0xAA, 0x53);
TT_GUID(IID_IComCatalog_,                0x000001E0, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IComCatalogSCM_,             0x000001FD, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_TT_DeactivationCookie_,      0x7C9A4E21, 0x3F82, 0x4B6A, 0x9E, 0x11, 0x2D, 0x5F, 0x8A, 0x43, 0xC1, 0x09);

template <class F> inline F cb_api(const char *dll, const char *n)
{
    return (F)tt_builtin_lookup(dll, n);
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

/* Matches src/session.cpp's HSTRING_HEADER layout identically */
struct hstr_hdr_ {
    uint32_t flags;
    uint32_t len;
    uint32_t reserved[2];
    const WCHAR *buf;
};
static_assert(offsetof(hstr_hdr_, buf) == 16 && sizeof(hstr_hdr_) == (TT_64 ? 24 : 20), "HSTRING header layout");

inline bool probe_hstring(HSTRING h, const WCHAR **out_buf, uint32_t *out_len)
{
    if (out_buf) *out_buf = nullptr;
    if (out_len) *out_len = 0;
    if (!h) return true; /* NULL HSTRING is the empty string */
    NTSTATUS st = 0;
    hstr_hdr_ hdr{};
    if (!tt_probe_read_val((const hstr_hdr_ *)h, &hdr, &st)) return false;
    if (hdr.len > 0x7FFFFFF0u / sizeof(WCHAR)) return false;
    if (hdr.len) {
        if (!hdr.buf) return false;
        if (!tt_probe_read_range(hdr.buf, (size_t)hdr.len * sizeof(WCHAR), &st)) return false;
    }
    if (out_buf) *out_buf = hdr.buf;
    if (out_len) *out_len = hdr.len;
    return true;
}

inline BSTR alloc_bstr_u16(const std::u16string &s)
{
    auto fn = cb_api<BSTR (WINAPI *)(const WCHAR *, UINT)>("oleaut32", "SysAllocStringLen");
    return fn ? fn((const WCHAR *)s.c_str(), (UINT)s.size()) : nullptr;
}

inline std::u16string format_hr_desc(HRESULT hr)
{
    WCHAR buf[512];
    auto fn = cb_api<DWORD (WINAPI *)(DWORD, const void *, DWORD, DWORD, WCHAR *, DWORD, void *)>("kernel32", "FormatMessageW");
    DWORD n = fn ? fn(0x1000u | 0x200u, nullptr, (DWORD)hr, 0, buf, 512, nullptr) : 0;
    while (n && (buf[n - 1] == '\r' || buf[n - 1] == '\n')) n--;
    if (n) return std::u16string((const char16_t *)buf, n);
    char fallback[64];
    int m = snprintf(fallback, sizeof fallback, "Error 0x%08X", (unsigned)hr);
    std::u16string out;
    for (int i = 0; i < m; i++) out.push_back((char16_t)(unsigned char)fallback[i]);
    return out;
}

/* ---- COM Interfaces ---- */

struct IRestrictedErrorInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI GetErrorDetails(BSTR *desc, HRESULT *err, BSTR *rdesc, BSTR *sid) = 0;
    virtual HRESULT WINAPI GetReference(BSTR *ref) = 0;
};

struct ICancelMethodCalls_ : tt::IUnknown {
    virtual HRESULT WINAPI Cancel(ULONG ulSeconds) = 0;
    virtual HRESULT WINAPI TestCancel(void) = 0;
};

struct IMarshal_ : tt::IUnknown {
    virtual HRESULT WINAPI GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid) = 0;
    virtual HRESULT WINAPI GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size) = 0;
    virtual HRESULT WINAPI MarshalInterface(void *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags) = 0;
    virtual HRESULT WINAPI UnmarshalInterface(void *st, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI ReleaseMarshalData(void *st) = 0;
    virtual HRESULT WINAPI DisconnectObject(DWORD reserved) = 0;
};

struct IActivatableClassRegistration_ : tt::IInspectable {
    virtual HRESULT WINAPI get_ActivatableClassId(HSTRING *activatableClassId) = 0;
    virtual HRESULT WINAPI get_DllPath(HSTRING *dllPath) = 0;
    virtual HRESULT WINAPI get_ActivationType(int *activationType) = 0;
    virtual HRESULT WINAPI get_RegistrationScope(int *registrationScope) = 0;
    virtual HRESULT WINAPI get_Attributes(void **attributes) = 0;
};

struct IComCatalog_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassInfo(const GUID &clsid, const GUID &iid, void **ppv) = 0;
    virtual HRESULT WINAPI GetApplicationInfo(const GUID &applid, const GUID &iid, void **ppv) = 0;
    virtual HRESULT WINAPI GetProcessInfo(const GUID &pid, const GUID &iid, void **ppv) = 0;
    virtual HRESULT WINAPI GetServerGroupInfo(const GUID &sgid, const GUID &iid, void **ppv) = 0;
    virtual HRESULT WINAPI GetRetQueueInfo(WCHAR *wszFormatName, const GUID &iid, void **ppv) = 0;
    virtual HRESULT WINAPI GetApplicationInfoForExe(WCHAR *pwszExeName, const GUID &iid, void **ppv) = 0;
    virtual HRESULT WINAPI GetTypeLibrary(const GUID &tlbid, DWORD ver_maj, DWORD ver_min, const GUID &iid, void **ppv) = 0;
    virtual HRESULT WINAPI GetInterfaceInfo(const GUID &iface_iid, const GUID &iid, void **ppv) = 0;
    virtual HRESULT WINAPI FlushCache(void) = 0;
    virtual HRESULT WINAPI GetClassInfoFromProgId(WCHAR *wszProgID, const GUID &iid, void **ppv) = 0;
};

/* ---- Restricted Error Info with Resolvable Reference Registry ---- */

struct MatchingRestrictedError;

struct RefErrorEntry {
    std::u16string key;
    MatchingRestrictedError *obj;
};

static pthread_mutex_t g_ref_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<RefErrorEntry> g_ref_errors;
static uint64_t g_next_ref_id = 1;
constexpr size_t MAX_REF_ERRORS = 256;

static std::u16string make_ref_token(void)
{
    uint64_t id = __atomic_fetch_add(&g_next_ref_id, 1, __ATOMIC_RELAXED);
    char buf[64];
    int n = snprintf(buf, sizeof buf, "TitaniaRestrictedErrorRef#%llu", (unsigned long long)id);
    std::u16string out;
    for (int i = 0; i < n; i++) out.push_back((char16_t)(unsigned char)buf[i]);
    return out;
}

struct MatchingRestrictedTearOff final : IRestrictedErrorInfo_ {
    MatchingRestrictedError *outer = nullptr;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetErrorDetails(BSTR *desc, HRESULT *err, BSTR *rdesc, BSTR *sid) override;
    HRESULT WINAPI GetReference(BSTR *ref) override;
};

struct MatchingRestrictedError final : IErrorInfo {
    LONG refs = 1;
    HRESULT hr = S_OK;
    std::u16string desc;
    std::u16string restricted;
    std::u16string capability_sid;
    std::u16string ref_token;
    MatchingRestrictedTearOff tear;

    MatchingRestrictedError() { tear.outer = this; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_IErrorInfo_ || iid == IID_IAgileObject) {
            AddRef();
            *out = static_cast<IErrorInfo *>(this);
            return S_OK;
        }
        if (iid == IID_IRestrictedErrorInfo_) {
            AddRef();
            *out = &tear;
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI GetGUID(GUID *g) override
    {
        NTSTATUS st = 0;
        if (!g || !tt_probe_write_range(g, sizeof(GUID), &st)) return E_INVALIDARG;
        memset(g, 0, sizeof *g);
        return S_OK;
    }
    HRESULT WINAPI GetSource(BSTR *s) override
    {
        NTSTATUS st = 0;
        if (!s || !tt_probe_write_range(s, sizeof(BSTR), &st)) return E_INVALIDARG;
        *s = nullptr;
        return S_OK;
    }
    HRESULT WINAPI GetDescription(BSTR *d) override
    {
        NTSTATUS st = 0;
        if (!d || !tt_probe_write_range(d, sizeof(BSTR), &st)) return E_INVALIDARG;
        *d = alloc_bstr_u16(restricted.empty() ? desc : restricted);
        return S_OK;
    }
    HRESULT WINAPI GetHelpFile(BSTR *f) override
    {
        NTSTATUS st = 0;
        if (!f || !tt_probe_write_range(f, sizeof(BSTR), &st)) return E_INVALIDARG;
        *f = nullptr;
        return S_OK;
    }
    HRESULT WINAPI GetHelpContext(DWORD *c) override
    {
        NTSTATUS st = 0;
        if (!c || !tt_probe_write_range(c, sizeof(DWORD), &st)) return E_INVALIDARG;
        *c = 0;
        return S_OK;
    }
};

HRESULT WINAPI MatchingRestrictedTearOff::QueryInterface(const GUID &iid, void **out) { return outer->QueryInterface(iid, out); }
ULONG WINAPI MatchingRestrictedTearOff::AddRef() { return outer->AddRef(); }
ULONG WINAPI MatchingRestrictedTearOff::Release() { return outer->Release(); }
HRESULT WINAPI MatchingRestrictedTearOff::GetErrorDetails(BSTR *desc, HRESULT *err, BSTR *rdesc, BSTR *sid)
{
    if (!desc || !err || !rdesc || !sid) return E_POINTER;
    *desc = alloc_bstr_u16(outer->desc);
    *err = outer->hr;
    *rdesc = alloc_bstr_u16(outer->restricted);
    *sid = outer->capability_sid.empty() ? nullptr : alloc_bstr_u16(outer->capability_sid);
    return S_OK;
}
HRESULT WINAPI MatchingRestrictedTearOff::GetReference(BSTR *ref)
{
    if (!ref) return E_POINTER;
    *ref = outer->ref_token.empty() ? nullptr : alloc_bstr_u16(outer->ref_token);
    return S_OK;
}

static void register_ref_error(MatchingRestrictedError *e)
{
    if (!e || e->ref_token.empty()) return;
    MatchingRestrictedError *evicted = nullptr;
    e->AddRef();
    {
        tt::ScopedLock l(g_ref_lock);
        if (g_ref_errors.size() >= MAX_REF_ERRORS) {
            evicted = g_ref_errors.front().obj;
            g_ref_errors.erase(g_ref_errors.begin());
        }
        g_ref_errors.push_back({ e->ref_token, e });
    }
    if (evicted) evicted->Release();
}

static MatchingRestrictedError *lookup_ref_error(const std::u16string &key)
{
    tt::ScopedLock l(g_ref_lock);
    for (auto &it : g_ref_errors) {
        if (it.key == key) {
            it.obj->AddRef();
            return it.obj;
        }
    }
    return nullptr;
}

/* ---- ActivatableClassRegistration COM/WinRT Implementation ---- */

struct ActivatableClassRegistrationImpl final : IActivatableClassRegistration_ {
    LONG refs = 1;
    std::u16string class_id;
    std::u16string dll_path;
    int activation_type = 0;     /* ActivationType_InProcess */
    int registration_scope = 0;  /* RegistrationScope_Inbox */
    int trust_level = 0;         /* BaseTrust */

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        NTSTATUS st = 0;
        if (!out || !tt_probe_write_range(out, sizeof(void *), &st)) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_IInspectable || iid == IID_IAgileObject || iid == IID_IActivatableClassReg_) {
            AddRef();
            *out = static_cast<IActivatableClassRegistration_ *>(this);
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        NTSTATUS st = 0;
        if (!count || !iids || !tt_probe_write_range(count, sizeof(ULONG), &st) || !tt_probe_write_range(iids, sizeof(GUID *), &st))
            return E_POINTER;
        return tt_winrt_iids(count, iids, { &IID_IActivatableClassReg_ });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override
    {
        NTSTATUS st = 0;
        if (!name || !tt_probe_write_range(name, sizeof(HSTRING), &st)) return E_POINTER;
        HSTRING h = nullptr;
        HRESULT hr = tt_hstring_create(u"Windows.Foundation.ActivatableClassRegistration", &h);
        if (hr >= 0) *name = h;
        else *name = nullptr;
        return hr;
    }
    HRESULT WINAPI GetTrustLevel(int *level) override
    {
        NTSTATUS st = 0;
        if (!level || !tt_probe_write_range(level, sizeof(int), &st)) return E_POINTER;
        *level = trust_level;
        return S_OK;
    }
    HRESULT WINAPI get_ActivatableClassId(HSTRING *activatableClassId) override
    {
        NTSTATUS st = 0;
        if (!activatableClassId || !tt_probe_write_range(activatableClassId, sizeof(HSTRING), &st)) return E_POINTER;
        HSTRING h = nullptr;
        HRESULT hr = tt_hstring_create(class_id.c_str(), &h);
        if (hr >= 0) *activatableClassId = h;
        else *activatableClassId = nullptr;
        return hr;
    }
    HRESULT WINAPI get_DllPath(HSTRING *dllPath) override
    {
        NTSTATUS st = 0;
        if (!dllPath || !tt_probe_write_range(dllPath, sizeof(HSTRING), &st)) return E_POINTER;
        HSTRING h = nullptr;
        HRESULT hr = tt_hstring_create(dll_path.c_str(), &h);
        if (hr >= 0) *dllPath = h;
        else *dllPath = nullptr;
        return hr;
    }
    HRESULT WINAPI get_ActivationType(int *activationType) override
    {
        NTSTATUS st = 0;
        if (!activationType || !tt_probe_write_range(activationType, sizeof(int), &st)) return E_POINTER;
        *activationType = activation_type;
        return S_OK;
    }
    HRESULT WINAPI get_RegistrationScope(int *registrationScope) override
    {
        NTSTATUS st = 0;
        if (!registrationScope || !tt_probe_write_range(registrationScope, sizeof(int), &st)) return E_POINTER;
        *registrationScope = registration_scope;
        return S_OK;
    }
    HRESULT WINAPI get_Attributes(void **attributes) override
    {
        NTSTATUS st = 0;
        if (!attributes || !tt_probe_write_range(attributes, sizeof(void *), &st)) return E_POINTER;
        *attributes = nullptr;
        return S_OK;
    }
};

/* ---- Aggregated Standard Marshaler (CoGetStdMarshalEx) ---- */

struct AggStdMarshalInner;

struct AggStdMarshalTearOff final : IMarshal_ {
    AggStdMarshalInner *owner = nullptr;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid) override;
    HRESULT WINAPI GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size) override;
    HRESULT WINAPI MarshalInterface(void *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags) override;
    HRESULT WINAPI UnmarshalInterface(void *st, const GUID &iid, void **out) override;
    HRESULT WINAPI ReleaseMarshalData(void *st) override;
    HRESULT WINAPI DisconnectObject(DWORD reserved) override;
};

struct AggStdMarshalInner final : tt::IUnknown {
    LONG refs = 1;
    tt::IUnknown *outer = nullptr;   /* non-owning controlling outer IUnknown per COM aggregation */
    IMarshal_ *stdm = nullptr;       /* real CoGetStandardMarshal instance */
    DWORD smexflags = 0;
    AggStdMarshalTearOff marshal_iface;

    AggStdMarshalInner(tt::IUnknown *o, IMarshal_ *m, DWORD flags) : outer(o), stdm(m), smexflags(flags)
    {
        marshal_iface.owner = this;
    }
    ~AggStdMarshalInner()
    {
        if (stdm) stdm->Release();
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        NTSTATUS st = 0;
        if (!out || !tt_probe_write_range(out, sizeof(void *), &st)) return E_POINTER;
        if (iid == IID_IUnknown) {
            AddRef();
            *out = static_cast<tt::IUnknown *>(this);
            return S_OK;
        }
        if (iid == IID_IMarshal_) {
            outer->AddRef();
            *out = &marshal_iface;
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }
};

HRESULT WINAPI AggStdMarshalTearOff::QueryInterface(const GUID &iid, void **out) { return owner->outer->QueryInterface(iid, out); }
ULONG WINAPI AggStdMarshalTearOff::AddRef() { return owner->outer->AddRef(); }
ULONG WINAPI AggStdMarshalTearOff::Release() { return owner->outer->Release(); }
HRESULT WINAPI AggStdMarshalTearOff::GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid)
{
    return owner->stdm->GetUnmarshalClass(iid, pv, ctx, pvctx, flags, clsid);
}
HRESULT WINAPI AggStdMarshalTearOff::GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size)
{
    return owner->stdm->GetMarshalSizeMax(iid, pv, ctx, pvctx, flags, size);
}
HRESULT WINAPI AggStdMarshalTearOff::MarshalInterface(void *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags)
{
    return owner->stdm->MarshalInterface(st, iid, pv, ctx, pvctx, flags);
}
HRESULT WINAPI AggStdMarshalTearOff::UnmarshalInterface(void *st, const GUID &iid, void **out)
{
    return owner->stdm->UnmarshalInterface(st, iid, out);
}
HRESULT WINAPI AggStdMarshalTearOff::ReleaseMarshalData(void *st) { return owner->stdm->ReleaseMarshalData(st); }
HRESULT WINAPI AggStdMarshalTearOff::DisconnectObject(DWORD reserved) { return owner->stdm->DisconnectObject(reserved); }

/* ---- Deactivation Cookie COM Object (CoDeactivateObject / CoReactivateObject) ---- */

struct DeactivationCookieImpl final : tt::IUnknown {
    LONG refs = 1;
    tt::IUnknown *target = nullptr;
    LONG active = 1; /* 1 = deactivated, 0 = reactivated */

    explicit DeactivationCookieImpl(tt::IUnknown *t) : target(t)
    {
        if (target) target->AddRef();
    }
    ~DeactivationCookieImpl()
    {
        if (target) target->Release();
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_TT_DeactivationCookie_) {
            AddRef();
            *out = static_cast<tt::IUnknown *>(this);
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }
};

/* ---- COM Catalog Helper Object (GetCatalogHelper) ---- */

struct CatalogHelperImpl final : IComCatalog_ {
    LONG refs = 1;

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_IComCatalog_ || iid == IID_IComCatalogSCM_) {
            AddRef();
            *out = static_cast<IComCatalog_ *>(this);
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (r == 0) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI GetClassInfo(const GUID &clsid, const GUID &iid, void **ppv) override
    {
        NTSTATUS st = 0;
        if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st)) return E_POINTER;
        *ppv = nullptr;
        auto fn = cb_api<HRESULT (WINAPI *)(const GUID *, DWORD, void *, const GUID *, void **)>("ole32", "CoGetClassObject");
        if (!fn) return REGDB_E_CLASSNOTREG_;
        return fn(&clsid, 1 /* CLSCTX_INPROC_SERVER */, nullptr, &iid, ppv);
    }
    HRESULT WINAPI GetApplicationInfo(const GUID &applid, const GUID &iid, void **ppv) override
    {
        (void)applid; (void)iid;
        NTSTATUS st = 0;
        if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st)) return E_POINTER;
        *ppv = nullptr;
        return REGDB_E_CLASSNOTREG_;
    }
    HRESULT WINAPI GetProcessInfo(const GUID &pid, const GUID &iid, void **ppv) override
    {
        (void)pid; (void)iid;
        NTSTATUS st = 0;
        if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st)) return E_POINTER;
        *ppv = nullptr;
        return REGDB_E_CLASSNOTREG_;
    }
    HRESULT WINAPI GetServerGroupInfo(const GUID &sgid, const GUID &iid, void **ppv) override
    {
        (void)sgid; (void)iid;
        NTSTATUS st = 0;
        if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st)) return E_POINTER;
        *ppv = nullptr;
        return REGDB_E_CLASSNOTREG_;
    }
    HRESULT WINAPI GetRetQueueInfo(WCHAR *wszFormatName, const GUID &iid, void **ppv) override
    {
        (void)wszFormatName; (void)iid;
        NTSTATUS st = 0;
        if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st)) return E_POINTER;
        *ppv = nullptr;
        return REGDB_E_CLASSNOTREG_;
    }
    HRESULT WINAPI GetApplicationInfoForExe(WCHAR *pwszExeName, const GUID &iid, void **ppv) override
    {
        (void)pwszExeName; (void)iid;
        NTSTATUS st = 0;
        if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st)) return E_POINTER;
        *ppv = nullptr;
        return REGDB_E_CLASSNOTREG_;
    }
    HRESULT WINAPI GetTypeLibrary(const GUID &tlbid, DWORD ver_maj, DWORD ver_min, const GUID &iid, void **ppv) override
    {
        (void)tlbid; (void)ver_maj; (void)ver_min; (void)iid;
        NTSTATUS st = 0;
        if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st)) return E_POINTER;
        *ppv = nullptr;
        return REGDB_E_CLASSNOTREG_;
    }
    HRESULT WINAPI GetInterfaceInfo(const GUID &iface_iid, const GUID &iid, void **ppv) override
    {
        (void)iface_iid; (void)iid;
        NTSTATUS st = 0;
        if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st)) return E_POINTER;
        *ppv = nullptr;
        return REGDB_E_CLASSNOTREG_;
    }
    HRESULT WINAPI FlushCache(void) override
    {
        return S_OK;
    }
    HRESULT WINAPI GetClassInfoFromProgId(WCHAR *wszProgID, const GUID &iid, void **ppv) override
    {
        NTSTATUS st = 0;
        if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st)) return E_POINTER;
        *ppv = nullptr;
        size_t len = 0;
        if (!wszProgID || !tt_safe_cwcsnlen(wszProgID, 512, &len) || len == 0) return E_INVALIDARG;
        GUID clsid{};
        auto fn = cb_api<HRESULT (WINAPI *)(const WCHAR *, GUID *)>("ole32", "CLSIDFromProgID");
        if (!fn) return REGDB_E_CLASSNOTREG_;
        HRESULT hr = fn(wszProgID, &clsid);
        if (hr < 0) return hr;
        return GetClassInfo(clsid, iid, ppv);
    }
};

} // namespace combase_winrt_co_ext

/* ================================================================== Internal State (non-COM) */
namespace {

using namespace combase_winrt_co_ext;

typedef HRESULT (WINAPI *PINSPECT_MEMORY_CALLBACK_)(void *context, UINT_PTR readAddress, UINT32 length, BYTE *buffer);

struct CapturedErrorBlock {
    uint32_t magic;        /* CAPTURED_ERR_MAGIC */
    uint32_t version;      /* 1 */
    HRESULT hr;
    uint32_t frame_count;
    uint32_t reserved;
    uint64_t frames_addr;  /* guest address of frames[] */
    uintptr_t frames[32];
};

struct CapturedErrorHeader {
    uint32_t magic;
    uint32_t version;
    HRESULT hr;
    uint32_t frame_count;
    uint32_t reserved;
    uint64_t frames_addr;
};
static_assert(offsetof(CapturedErrorBlock, frames) == sizeof(CapturedErrorHeader), "CapturedErrorHeader layout");

struct CancelEntry {
    tt::IUnknown *obj;
    uint64_t id;
    int in_use = 0;
    bool popped = false;
};

struct ThreadCancelState {
    std::vector<CancelEntry> stack;
    bool canceled = false;
    ULONG timeout = 0;
    HRESULT dcom_hr = S_OK;
};

struct VrfThreadState {
    uint32_t magic;
    DWORD tid;
    long apartment;
    int apt_type;
    int apt_qualifier;
    uint32_t service_domain_depth;
    uint32_t cancel_depth;
};

struct uCLSSPEC_ {
    DWORD tyspec;
    union {
        GUID clsid;
        WCHAR *pFileExt;
        WCHAR *pMimeType;
        WCHAR *pProgId;
        WCHAR *pFileName;
    } tagged_union;
};

struct FuncDescAllocRecord {
    void *arr;
    ULONG count;
};

pthread_mutex_t g_state_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, CapturedErrorBlock *> g_thread_err_ctx;
std::unordered_map<DWORD, ThreadCancelState> g_cancel_threads;
std::unordered_map<DWORD, std::vector<tt::IUnknown *>> g_service_domains;
std::vector<GUID> g_allowed_unmarshalers;
std::vector<std::u16string> g_remote_bindings;
std::unordered_map<std::u16string, GUID> g_ole1_clsids;
std::vector<FuncDescAllocRecord> g_funcdesc_allocs;
std::vector<tt::IUnknown *> g_context_objects;

GUID g_process_id{};
bool g_process_id_init = false;
volatile LONG g_server_retired = 0;
volatile ULONG_PTR g_tracing_flags = 0;
volatile DWORD g_cleanup_flags = 0;
volatile LONG g_failed_delegate_count = 0;
volatile LONG g_cap_failure_count = 0;
uint64_t g_next_cancel_id = 1;

void unpin_cancel_entry(DWORD tid, uint64_t id)
{
    tt::IUnknown *drop = nullptr;
    {
        tt::ScopedLock l(g_state_lock);
        auto it = g_cancel_threads.find(tid);
        if (it != g_cancel_threads.end()) {
            auto &st = it->second.stack;
            for (size_t i = 0; i < st.size(); i++) {
                if (st[i].id == id) {
                    if (--st[i].in_use == 0 && st[i].popped) {
                        drop = st[i].obj;
                        st.erase(st.begin() + (long)i);
                    }
                    break;
                }
            }
        }
    }
    if (drop) drop->Release();
}

/* Returns an AddRef'd pointer to the top live cancel object on tid (0 locks held on return). */
tt::IUnknown *acquire_top_cancel_obj(DWORD tid, bool mark_canceled, ULONG timeout_val, bool *out_canceled)
{
    tt::IUnknown *obj = nullptr;
    uint64_t id = 0;
    {
        tt::ScopedLock l(g_state_lock);
        auto it = g_cancel_threads.find(tid);
        if (it != g_cancel_threads.end()) {
            if (out_canceled) *out_canceled = it->second.canceled;
            auto &st = it->second.stack;
            for (size_t i = st.size(); i > 0; i--) {
                if (!st[i - 1].popped) {
                    if (mark_canceled) {
                        it->second.canceled = true;
                        it->second.timeout = timeout_val;
                    }
                    st[i - 1].in_use++;
                    obj = st[i - 1].obj;
                    id = st[i - 1].id;
                    break;
                }
            }
        }
    }
    if (!obj) return nullptr;
    obj->AddRef();
    unpin_cancel_entry(tid, id);
    return obj;
}

uint32_t live_cancel_depth_locked(DWORD tid)
{
    auto it = g_cancel_threads.find(tid);
    if (it == g_cancel_threads.end()) return 0;
    uint32_t n = 0;
    for (const auto &e : it->second.stack) if (!e.popped) n++;
    return n;
}

bool valid_inspect_machine(USHORT machine)
{
    return machine == IMAGE_FILE_MACHINE_AMD64_ ||
           machine == IMAGE_FILE_MACHINE_I386_  ||
           machine == IMAGE_FILE_MACHINE_ARM_   ||
           machine == IMAGE_FILE_MACHINE_ARMNT_ ||
           machine == IMAGE_FILE_MACHINE_ARM64_;
}

bool machine_is_64bit(USHORT machine)
{
    return machine == IMAGE_FILE_MACHINE_AMD64_ ||
           machine == IMAGE_FILE_MACHINE_ARM64_ ||
           machine == IMAGE_FILE_MACHINE_IA64_;
}

std::u16string ascii_lower_u16(const WCHAR *s, size_t n)
{
    std::u16string out;
    out.reserve(n);
    for (size_t i = 0; i < n; i++) {
        WCHAR c = s[i];
        if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + ('a' - 'A'));
        out.push_back((char16_t)c);
    }
    return out;
}

bool guid_is_zero(const GUID &g)
{
    static const GUID z{};
    return memcmp(&g, &z, sizeof g) == 0;
}

void ensure_process_id(GUID *out)
{
    {
        tt::ScopedLock l(g_state_lock);
        if (g_process_id_init) {
            *out = g_process_id;
            return;
        }
    }
    GUID gen{};
    auto fn = cb_api<HRESULT (WINAPI *)(GUID *)>("ole32", "CoCreateGuid");
    if (fn) fn(&gen);
    if (guid_is_zero(gen)) {
        gen.d1 = (DWORD)getpid();
        gen.d2 = 0x5454u;
        gen.d3 = 0x4342u;
        gen.d4[0] = 0x80u;
        gen.d4[7] = 0x01u;
    }
    tt::ScopedLock l(g_state_lock);
    if (!g_process_id_init) {
        g_process_id = gen;
        g_process_id_init = true;
    }
    *out = g_process_id;
}

bool same_com_identity(tt::IUnknown *a, tt::IUnknown *b)
{
    if (a == b) return true;
    if (!a || !b) return false;
    void *ia = nullptr, *ib = nullptr;
    HRESULT ha = a->QueryInterface(IID_IUnknown, &ia);
    HRESULT hb = b->QueryInterface(IID_IUnknown, &ib);
    bool eq = (ha >= 0 && hb >= 0 && ia == ib);
    if (ha >= 0 && ia) ((tt::IUnknown *)ia)->Release();
    if (hb >= 0 && ib) ((tt::IUnknown *)ib)->Release();
    return eq;
}

} // namespace

/* ================================================================== 1. WinRT Ro* Error / Activation / Inspection (10) */

static WINAPI HRESULT tt_RoCaptureErrorContext(HRESULT hr)
{
    CapturedErrorBlock *blk = (CapturedErrorBlock *)tt_heap_alloc(sizeof(CapturedErrorBlock), true);
    if (!blk) return E_OUTOFMEMORY;
    blk->magic = CAPTURED_ERR_MAGIC;
    blk->version = 1;
    blk->hr = hr;
    blk->frames_addr = (uint64_t)(uintptr_t)&blk->frames[0];

    /* Capture live return-address frames (prefer RtlCaptureStackBackTrace, fallback to return_address) */
    uint32_t count = 0;
    auto cap_bt = cb_api<USHORT (WINAPI *)(ULONG, ULONG, void **, ULONG *)>("kernel32", "RtlCaptureStackBackTrace");
    if (cap_bt) {
        USHORT got = cap_bt(0, 32, (void **)blk->frames, nullptr);
        if (got > 32) got = 32;
        count = got;
    }
    if (count == 0) {
        blk->frames[0] = (uintptr_t)__builtin_return_address(0);
        count = 1;
    }
    blk->frame_count = count;

    uintptr_t teb = (uintptr_t)tt_teb();
    CapturedErrorBlock *old_blk = nullptr;
    {
        tt::ScopedLock l(g_state_lock);
        auto it = g_thread_err_ctx.find(teb);
        if (it != g_thread_err_ctx.end()) old_blk = it->second;
        g_thread_err_ctx[teb] = blk;
    }
    if (old_blk) tt_heap_free(old_blk);
    return S_OK;
}

static WINAPI void tt_RoClearError(void)
{
    /* Clear thread error slot without initializing COM or creating OLE TLS */
    tt_ole_errorinfo_clear(true);
    uintptr_t teb = (uintptr_t)tt_teb();
    CapturedErrorBlock *old_blk = nullptr;
    {
        tt::ScopedLock l(g_state_lock);
        auto it = g_thread_err_ctx.find(teb);
        if (it != g_thread_err_ctx.end()) {
            old_blk = it->second;
            g_thread_err_ctx.erase(it);
        }
    }
    if (old_blk) tt_heap_free(old_blk);
}

static WINAPI void tt_RoFailFastWithErrorContextInternal(HRESULT hr, ULONG cStowedExceptions, void *aStowedExceptionPointers)
{
    struct ExRec_ {
        DWORD ExceptionCode;
        DWORD ExceptionFlags;
        void *ExceptionRecord;
        void *ExceptionAddress;
        DWORD NumberParameters;
        ULONG_PTR ExceptionInformation[15];
    } rec{};
    rec.ExceptionCode = hr ? (DWORD)hr : (DWORD)STATUS_STOWED_EXCEPTION_;
    rec.ExceptionFlags = 1u; /* EXCEPTION_NONCONTINUABLE */
    rec.ExceptionAddress = __builtin_return_address(0);
    if (cStowedExceptions && aStowedExceptionPointers) {
        NTSTATUS st = 0;
        if (tt_probe_read_range(aStowedExceptionPointers, sizeof(void *), &st)) {
            rec.NumberParameters = 2;
            rec.ExceptionInformation[0] = (ULONG_PTR)aStowedExceptionPointers;
            rec.ExceptionInformation[1] = (ULONG_PTR)cStowedExceptions;
        }
    }
    auto ff = cb_api<void (WINAPI *)(void *, void *, DWORD)>("kernel32", "RaiseFailFastException");
    if (ff) ff(&rec, nullptr, 0);
}

static WINAPI HRESULT tt_RoGetActivatableClassRegistration(HSTRING activatableClassId, void **activatableClassRegistration)
{
    NTSTATUS st = 0;
    if (!activatableClassRegistration || !tt_probe_write_range(activatableClassRegistration, sizeof(void *), &st))
        return E_POINTER;
    *activatableClassRegistration = nullptr;

    const WCHAR *raw = nullptr;
    uint32_t len = 0;
    if (!activatableClassId || !probe_hstring(activatableClassId, &raw, &len) || len == 0 || !raw)
        return E_INVALIDARG;

    std::u16string cname((const char16_t *)raw, len);
    std::u16string dll_path = u"combase.dll";
    int act_type = 0;
    int reg_scope = 0;
    int trust_level = 0;
    bool found = false;

    /* 1. Try active factories (RoRegisterActivationFactories + builtin TT_WINRT_CLASS) */
    auto get_fac = cb_api<HRESULT (WINAPI *)(HSTRING, const GUID *, void **)>("combase", "RoGetActivationFactory");
    if (get_fac) {
        void *fac = nullptr;
        HRESULT hr = get_fac(activatableClassId, &IID_IActivationFactory, &fac);
        if (hr >= 0 && fac) {
            ((tt::IUnknown *)fac)->Release();
            found = true;
        }
    }

    /* 2. Fallback to HKLM\SOFTWARE\Microsoft\WindowsRuntime\ActivatableClassId\<className> */
    if (!found) {
        std::u16string subkey = u"SOFTWARE\\Microsoft\\WindowsRuntime\\ActivatableClassId\\";
        subkey += cname;
        auto reg_open = cb_api<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *)>("advapi32", "RegOpenKeyExW");
        auto reg_qval = cb_api<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)>("advapi32", "RegQueryValueExW");
        auto reg_close = cb_api<LONG (WINAPI *)(HANDLE)>("advapi32", "RegCloseKey");
        HANDLE hk = nullptr;
        if (reg_open && reg_open((HANDLE)(uintptr_t)0x80000002u /* HKEY_LOCAL_MACHINE */,
                                 (const WCHAR *)subkey.c_str(), 0, 0x20019u /* KEY_READ */, &hk) == 0 && hk) {
            found = true;
            reg_scope = 3; /* RegistrationScope_Machine */
            if (reg_qval) {
                WCHAR path_buf[512] = {};
                DWORD cb = sizeof(path_buf) - sizeof(WCHAR), type = 0;
                if (reg_qval(hk, (const WCHAR *)u"DllPath", nullptr, &type, (BYTE *)path_buf, &cb) == 0 &&
                    (type == 1 || type == 2) && cb >= sizeof(WCHAR)) {
                    size_t n = cb / sizeof(WCHAR);
                    while (n && path_buf[n - 1] == 0) n--;
                    if (n) dll_path.assign((const char16_t *)path_buf, n);
                }
                DWORD dw = 0;
                cb = sizeof(dw);
                if (reg_qval(hk, (const WCHAR *)u"ActivationType", nullptr, &type, (BYTE *)&dw, &cb) == 0 && type == 4)
                    act_type = (int)dw;
                cb = sizeof(dw);
                if (reg_qval(hk, (const WCHAR *)u"TrustLevel", nullptr, &type, (BYTE *)&dw, &cb) == 0 && type == 4)
                    trust_level = (int)dw;
            }
            if (reg_close) reg_close(hk);
        }
    }

    if (!found) return REGDB_E_CLASSNOTREG_;

    ActivatableClassRegistrationImpl *obj = new (std::nothrow) ActivatableClassRegistrationImpl();
    if (!obj) return E_OUTOFMEMORY;
    obj->class_id = std::move(cname);
    obj->dll_path = std::move(dll_path);
    obj->activation_type = act_type;
    obj->registration_scope = reg_scope;
    obj->trust_level = trust_level;
    *activatableClassRegistration = static_cast<IActivatableClassRegistration_ *>(obj);
    return S_OK;
}

static WINAPI HRESULT tt_RoGetMatchingRestrictedErrorInfo(HRESULT hrIn, void **ppRestrictedErrorInfo)
{
    NTSTATUS st = 0;
    if (!ppRestrictedErrorInfo || !tt_probe_write_range(ppRestrictedErrorInfo, sizeof(void *), &st))
        return E_POINTER;
    *ppRestrictedErrorInfo = nullptr;

    auto get_rei = cb_api<HRESULT (WINAPI *)(IRestrictedErrorInfo_ **)>("combase", "GetRestrictedErrorInfo");
    auto free_bstr = cb_api<void (WINAPI *)(BSTR)>("oleaut32", "SysFreeString");
    if (get_rei) {
        IRestrictedErrorInfo_ *cur = nullptr;
        if (get_rei(&cur) == S_OK && cur) {
            BSTR d = nullptr, r = nullptr, sid = nullptr;
            HRESULT cur_hr = S_OK;
            HRESULT qh = cur->GetErrorDetails(&d, &cur_hr, &r, &sid);
            if (free_bstr) { free_bstr(d); free_bstr(r); free_bstr(sid); }
            if (qh >= 0 && cur_hr == hrIn) {
                *ppRestrictedErrorInfo = cur;
                return S_OK;
            }
            cur->Release();
        }
    }

    MatchingRestrictedError *e = new (std::nothrow) MatchingRestrictedError();
    if (!e) return E_OUTOFMEMORY;
    e->hr = hrIn;
    e->desc = format_hr_desc(hrIn);
    e->restricted = e->desc;
    e->ref_token = make_ref_token();
    register_ref_error(e);

    HRESULT hr = e->QueryInterface(IID_IRestrictedErrorInfo_, ppRestrictedErrorInfo);
    e->Release();
    return hr;
}

static WINAPI HRESULT tt_RoInspectCapturedStackBackTrace(UINT_PTR targetErrorInfoAddress, USHORT machine,
                                                         PINSPECT_MEMORY_CALLBACK_ readMemoryCallback, void *context,
                                                         UINT32 *frameCount, UINT_PTR *targetBackTraceAddress)
{
    NTSTATUS st = 0;
    if (!frameCount || !targetBackTraceAddress ||
        !tt_probe_write_range(frameCount, sizeof(UINT32), &st) ||
        !tt_probe_write_range(targetBackTraceAddress, sizeof(UINT_PTR), &st))
        return E_INVALIDARG;
    *frameCount = 0;
    *targetBackTraceAddress = 0;

    if (!targetErrorInfoAddress || !readMemoryCallback || !probe_fn_ptr((const void *)readMemoryCallback) ||
        !valid_inspect_machine(machine))
        return E_INVALIDARG;

    CapturedErrorHeader *hdr = (CapturedErrorHeader *)tt_heap_alloc(sizeof(CapturedErrorHeader), true);
    if (!hdr) return E_OUTOFMEMORY;
    HRESULT hr = readMemoryCallback(context, targetErrorInfoAddress, (UINT32)sizeof(*hdr), (BYTE *)hdr);
    CapturedErrorHeader local_hdr = *hdr;
    tt_heap_free(hdr);
    if (hr < 0) return hr;
    if (local_hdr.magic != CAPTURED_ERR_MAGIC || local_hdr.frame_count > 32u) return E_INVALIDARG;
#if !TT_64
    if (local_hdr.frames_addr > 0xFFFFFFFFull) return E_INVALIDARG;
#endif
    *frameCount = local_hdr.frame_count;
    *targetBackTraceAddress = (UINT_PTR)local_hdr.frames_addr;
    return S_OK;
}

static WINAPI HRESULT tt_RoInspectThreadErrorInfo(UINT_PTR targetTebAddress, USHORT machine,
                                                  PINSPECT_MEMORY_CALLBACK_ readMemoryCallback, void *context,
                                                  UINT_PTR *targetErrorInfoAddress)
{
    NTSTATUS st = 0;
    if (!targetErrorInfoAddress || !tt_probe_write_range(targetErrorInfoAddress, sizeof(UINT_PTR), &st))
        return E_INVALIDARG;
    *targetErrorInfoAddress = 0;

    if (!targetTebAddress || !readMemoryCallback || !probe_fn_ptr((const void *)readMemoryCallback) ||
        !valid_inspect_machine(machine))
        return E_INVALIDARG;

    const bool is64 = machine_is_64bit(machine);
    const UINT_PTR ole_off = is64 ? 0x1758u : 0x0F80u;
    const UINT32 ptr_sz = is64 ? 8u : 4u;
    if (targetTebAddress > ~(UINT_PTR)0 - ole_off) return E_INVALIDARG;

    BYTE *scratch = (BYTE *)tt_heap_alloc(16, true);
    if (!scratch) return E_OUTOFMEMORY;
    HRESULT hr = readMemoryCallback(context, targetTebAddress + ole_off, ptr_sz, scratch);
    if (hr < 0) { tt_heap_free(scratch); return hr; }

    CapturedErrorBlock *blk = nullptr;
    {
        tt::ScopedLock l(g_state_lock);
        auto it = g_thread_err_ctx.find((uintptr_t)targetTebAddress);
        if (it != g_thread_err_ctx.end()) blk = it->second;
    }
    if (!blk) { tt_heap_free(scratch); return E_FAIL; }

    hr = readMemoryCallback(context, (UINT_PTR)blk, sizeof(uint32_t), scratch);
    uint32_t magic = 0;
    if (hr >= 0) memcpy(&magic, scratch, sizeof(magic));
    tt_heap_free(scratch);
    if (hr < 0) return hr;
    if (magic != CAPTURED_ERR_MAGIC) return E_FAIL;

    *targetErrorInfoAddress = (UINT_PTR)blk;
    return S_OK;
}

static WINAPI HRESULT tt_RoReportCapabilityCheckFailure(HRESULT error, UINT32 cchMax, const WCHAR *message, const WCHAR *capabilityName)
{
    if (error >= 0) return E_INVALIDARG;

    std::u16string msg_u16;
    if (message) {
        size_t limit = (cchMax && cchMax < 512u) ? (size_t)cchMax : 512u;
        size_t len = 0;
        if (!tt_safe_cwcsnlen(message, limit, &len)) return E_INVALIDARG;
        msg_u16.assign((const char16_t *)message, len);
    }

    std::u16string cap_u16;
    if (capabilityName) {
        size_t clen = 0;
        if (!tt_safe_cwcsnlen(capabilityName, 256, &clen)) return E_INVALIDARG;
        cap_u16.assign((const char16_t *)capabilityName, clen);
    }

    MatchingRestrictedError *e = new (std::nothrow) MatchingRestrictedError();
    if (!e) return E_OUTOFMEMORY;
    e->hr = error;
    e->desc = format_hr_desc(error);
    e->restricted = msg_u16.empty() ? e->desc : msg_u16;
    e->capability_sid = cap_u16;
    e->ref_token = make_ref_token();
    register_ref_error(e);

    auto set_rei = cb_api<HRESULT (WINAPI *)(IRestrictedErrorInfo_ *)>("combase", "SetRestrictedErrorInfo");
    if (set_rei) set_rei(&e->tear);
    e->Release();

    __atomic_add_fetch(&g_cap_failure_count, 1, __ATOMIC_RELAXED);
    return S_OK;
}

static WINAPI HRESULT tt_RoReportFailedDelegate(tt::IUnknown *punkDelegate, tt::IUnknown *pRestrictedErrorInfo)
{
    if (!probe_com_obj(punkDelegate) || !probe_com_obj(pRestrictedErrorInfo))
        return E_INVALIDARG;
    __atomic_add_fetch(&g_failed_delegate_count, 1, __ATOMIC_RELAXED);
    auto rep = cb_api<HRESULT (WINAPI *)(tt::IUnknown *)>("combase", "RoReportUnhandledError");
    if (rep) return rep(pRestrictedErrorInfo);
    return S_OK;
}

static WINAPI HRESULT tt_RoResolveRestrictedErrorInfoReference(const WCHAR *reference, void **ppRestrictedErrorInfo)
{
    NTSTATUS st = 0;
    if (!ppRestrictedErrorInfo || !tt_probe_write_range(ppRestrictedErrorInfo, sizeof(void *), &st))
        return E_POINTER;
    *ppRestrictedErrorInfo = nullptr;

    size_t len = 0;
    if (!reference || !tt_safe_cwcsnlen(reference, 512, &len) || len == 0)
        return E_INVALIDARG;

    std::u16string key((const char16_t *)reference, len);
    MatchingRestrictedError *e = lookup_ref_error(key);
    if (!e) return E_INVALIDARG;

    HRESULT hr = e->QueryInterface(IID_IRestrictedErrorInfo_, ppRestrictedErrorInfo);
    e->Release();
    return hr;
}

/* ================================================================== 2. WinRT Strings & Error Propagation (3) */

static WINAPI BOOL tt_IsErrorPropagationEnabled(void)
{
    /* On Windows 8.1 / 10+, error propagation is enabled unless explicitly suppressed */
    uint32_t flags = 0;
    auto fn = cb_api<HRESULT (WINAPI *)(uint32_t *)>("combase", "RoGetErrorReportingFlags");
    if (fn && fn(&flags) == S_OK) {
        return (flags & 0x8u /* RO_ERROR_REPORTING_SUPPRESSSETERRORINFO */) ? FALSE : TRUE;
    }
    return TRUE;
}

static WINAPI HRESULT tt_WindowsInspectString(UINT_PTR targetHString, USHORT machine,
                                              PINSPECT_MEMORY_CALLBACK_ callback, void *context,
                                              UINT32 *length, UINT_PTR *targetStringAddress)
{
    NTSTATUS st = 0;
    if (!length || !targetStringAddress ||
        !tt_probe_write_range(length, sizeof(UINT32), &st) ||
        !tt_probe_write_range(targetStringAddress, sizeof(UINT_PTR), &st))
        return E_INVALIDARG;
    *length = 0;
    *targetStringAddress = 0;

    if (!callback || !probe_fn_ptr((const void *)callback) || !valid_inspect_machine(machine))
        return E_INVALIDARG;

    if (!targetHString) return S_OK; /* NULL HSTRING is the empty string */

    const bool is64 = machine_is_64bit(machine);
    const UINT32 hdr_sz = is64 ? 24u : 20u;
    BYTE *raw = (BYTE *)tt_heap_alloc(24, true);
    if (!raw) return E_OUTOFMEMORY;
    HRESULT hr = callback(context, targetHString, hdr_sz, raw);
    BYTE local_raw[24];
    memcpy(local_raw, raw, 24);
    tt_heap_free(raw);
    if (hr < 0) return hr;

    uint32_t slen = 0;
    memcpy(&slen, local_raw + 4, sizeof(slen));
    uint64_t buf_addr = 0;
    if (is64) {
        memcpy(&buf_addr, local_raw + 16, sizeof(uint64_t));
    } else {
        uint32_t b32 = 0;
        memcpy(&b32, local_raw + 16, sizeof(uint32_t));
        buf_addr = b32;
    }
#if !TT_64
    if (buf_addr > 0xFFFFFFFFull) return E_INVALIDARG;
#endif
    *length = slen;
    *targetStringAddress = (UINT_PTR)buf_addr;
    return S_OK;
}

static WINAPI HRESULT tt_WindowsReplaceString(HSTRING string, HSTRING stringReplaced, HSTRING stringReplaceWith, HSTRING *newString)
{
    NTSTATUS st = 0;
    if (!newString || !tt_probe_write_range(newString, sizeof(HSTRING), &st))
        return E_INVALIDARG;
    *newString = nullptr;

    const WCHAR *sp = nullptr, *oldp = nullptr, *repp = nullptr;
    uint32_t slen = 0, oldlen = 0, replen = 0;
    if (!probe_hstring(string, &sp, &slen) ||
        !probe_hstring(stringReplaced, &oldp, &oldlen) ||
        !probe_hstring(stringReplaceWith, &repp, &replen))
        return E_INVALIDARG;

    if (oldlen == 0) return E_INVALIDARG;
    if (slen == 0) return S_OK;

    constexpr size_t MAX_HSTR_CHARS = 0x7FFFFFF0u / sizeof(WCHAR);
    std::vector<WCHAR> out;
    out.reserve(slen);
    uint32_t i = 0;
    while (i < slen) {
        if (i <= slen - oldlen && memcmp(sp + i, oldp, (size_t)oldlen * sizeof(WCHAR)) == 0) {
            if (replen > MAX_HSTR_CHARS - out.size()) return E_OUTOFMEMORY;
            if (replen) out.insert(out.end(), repp, repp + replen);
            i += oldlen;
        } else {
            if (1u > MAX_HSTR_CHARS - out.size()) return E_OUTOFMEMORY;
            out.push_back(sp[i]);
            i++;
        }
    }
    if (out.empty()) return S_OK;

    auto create_fn = cb_api<HRESULT (WINAPI *)(const WCHAR *, uint32_t, HSTRING *)>("combase", "WindowsCreateString");
    if (!create_fn) return E_FAIL;
    HSTRING res = nullptr;
    HRESULT hr = create_fn(out.data(), (uint32_t)out.size(), &res);
    if (hr >= 0) *newString = res;
    return hr;
}

/* ================================================================== 3. COM Call Cancellation, Marshaling, Security & Context (10) */

static WINAPI HRESULT tt_CoAllowUnmarshalerCLSID(const GUID *clsid)
{
    NTSTATUS st = 0;
    GUID g{};
    if (!clsid || !tt_probe_read_val(clsid, &g, &st)) return E_INVALIDARG;
    tt::ScopedLock l(g_state_lock);
    for (const auto &e : g_allowed_unmarshalers) {
        if (e == g) return S_OK;
    }
    g_allowed_unmarshalers.push_back(g);
    return S_OK;
}

static WINAPI HRESULT tt_CoSetCancelObject(tt::IUnknown *pUnk)
{
    DWORD tid = current_tid();
    if (pUnk) {
        if (!probe_com_obj(pUnk)) return E_INVALIDARG;
        pUnk->AddRef();
        uint64_t id = __atomic_fetch_add(&g_next_cancel_id, 1, __ATOMIC_RELAXED);
        tt::ScopedLock l(g_state_lock);
        g_cancel_threads[tid].stack.push_back({ pUnk, id, 0, false });
        return S_OK;
    }
    tt::IUnknown *popped = nullptr;
    {
        tt::ScopedLock l(g_state_lock);
        auto it = g_cancel_threads.find(tid);
        if (it != g_cancel_threads.end()) {
            auto &st = it->second.stack;
            for (size_t i = st.size(); i > 0; i--) {
                if (!st[i - 1].popped) {
                    st[i - 1].popped = true;
                    if (st[i - 1].in_use == 0) {
                        popped = st[i - 1].obj;
                        st.erase(st.begin() + (long)(i - 1));
                    }
                    break;
                }
            }
            if (live_cancel_depth_locked(tid) == 0) it->second.canceled = false;
        }
    }
    if (popped) popped->Release();
    return S_OK;
}

static WINAPI HRESULT tt_CoGetCancelObject(DWORD dwThreadId, const GUID *iid, void **ppUnk)
{
    NTSTATUS st = 0;
    if (!ppUnk || !tt_probe_write_range(ppUnk, sizeof(void *), &st)) return E_POINTER;
    *ppUnk = nullptr;

    GUID giid{};
    if (!iid || !tt_probe_read_val(iid, &giid, &st)) return E_INVALIDARG;

    DWORD tid = dwThreadId ? dwThreadId : current_tid();
    tt::IUnknown *obj = acquire_top_cancel_obj(tid, false, 0, nullptr);
    if (!obj) return E_NOINTERFACE;
    HRESULT hr = obj->QueryInterface(giid, ppUnk);
    obj->Release();
    return hr;
}

static WINAPI HRESULT tt_CoCancelCall(DWORD dwThreadId, ULONG ulTimeout)
{
    DWORD tid = dwThreadId ? dwThreadId : current_tid();
    tt::IUnknown *obj = acquire_top_cancel_obj(tid, true, ulTimeout, nullptr);
    if (!obj) return CO_E_CANCEL_DISABLED_;
    ICancelMethodCalls_ *cmc = nullptr;
    HRESULT hr = obj->QueryInterface(IID_ICancelMethodCalls_, (void **)&cmc);
    obj->Release();
    if (hr < 0 || !cmc) return E_NOINTERFACE;
    hr = cmc->Cancel(ulTimeout);
    cmc->Release();
    return hr;
}

static WINAPI HRESULT tt_CoTestCancel(void)
{
    DWORD tid = current_tid();
    bool canceled = false;
    tt::IUnknown *obj = acquire_top_cancel_obj(tid, false, 0, &canceled);
    if (obj) {
        ICancelMethodCalls_ *cmc = nullptr;
        HRESULT hr = obj->QueryInterface(IID_ICancelMethodCalls_, (void **)&cmc);
        obj->Release();
        if (hr >= 0 && cmc) {
            hr = cmc->TestCancel();
            cmc->Release();
            return hr;
        }
    }
    return canceled ? RPC_E_CALL_CANCELED_ : RPC_S_CALLPENDING_;
}

static WINAPI HRESULT tt_CoDisconnectContext(DWORD dwTimeout)
{
    (void)dwTimeout;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;
    std::vector<tt::IUnknown *> to_disconnect;
    {
        tt::ScopedLock l(g_state_lock);
        to_disconnect.swap(g_context_objects);
    }
    auto disc_fn = cb_api<HRESULT (WINAPI *)(tt::IUnknown *, DWORD)>("ole32", "CoDisconnectObject");
    for (tt::IUnknown *o : to_disconnect) {
        if (disc_fn) disc_fn(o, 0);
        o->Release();
    }
    return S_OK;
}

static WINAPI HRESULT tt_CoGetStdMarshalEx(tt::IUnknown *pUnkOuter, DWORD smexflags, tt::IUnknown **ppUnkInner)
{
    NTSTATUS st = 0;
    if (!ppUnkInner || !tt_probe_write_range(ppUnkInner, sizeof(tt::IUnknown *), &st))
        return E_POINTER;
    *ppUnkInner = nullptr;

    if (!probe_com_obj(pUnkOuter)) return E_INVALIDARG;
    if (smexflags & ~1u) return E_INVALIDARG; /* SMEXF_HANDLER (0) or SMEXF_SERVER (1) */

    auto get_stdm = cb_api<HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, void *, DWORD, IMarshal_ **)>("ole32", "CoGetStandardMarshal");
    if (!get_stdm) return E_FAIL;

    IMarshal_ *stdm = nullptr;
    HRESULT hr = get_stdm(&IID_IUnknown, pUnkOuter, 0, nullptr, 0, &stdm);
    if (hr < 0 || !stdm) return hr < 0 ? hr : E_OUTOFMEMORY;

    AggStdMarshalInner *inner = new (std::nothrow) AggStdMarshalInner(pUnkOuter, stdm, smexflags);
    if (!inner) {
        stdm->Release();
        return E_OUTOFMEMORY;
    }
    *ppUnkInner = static_cast<tt::IUnknown *>(inner);
    return S_OK;
}

static WINAPI HRESULT tt_CoGetSystemSecurityPermissions(DWORD comSDType, void **ppSD)
{
    NTSTATUS st = 0;
    if (!ppSD || !tt_probe_write_range(ppSD, sizeof(void *), &st))
        return E_INVALIDARG;
    *ppSD = nullptr;
    if (comSDType > 3u) return E_INVALIDARG;

    /* COMSD: 0=SD_LAUNCHPERMISSIONS, 1=SD_ACCESSPERMISSIONS, 2=SD_LAUNCHRESTRICTIONS, 3=SD_ACCESSRESTRICTIONS */
    const WCHAR *sddl = (comSDType <= 1u)
        ? (const WCHAR *)u"O:BAG:BAD:(A;;CCDCSW;;;BA)(A;;CCDCSW;;;SY)(A;;CCDCSW;;;IU)"
        : (const WCHAR *)u"O:BAG:BAD:(A;;CCDCSW;;;WD)(A;;CCDCSW;;;AC)";
    auto conv = cb_api<BOOL (WINAPI *)(const WCHAR *, DWORD, void **, ULONG *)>(
        "advapi32", "ConvertStringSecurityDescriptorToSecurityDescriptorW");
    if (!conv) return E_FAIL;

    void *sd = nullptr;
    if (!conv(sddl, 1 /* SDDL_REVISION_1 */, &sd, nullptr) || !sd)
        return E_OUTOFMEMORY;
    *ppSD = sd;
    return S_OK;
}

static WINAPI HRESULT tt_CoInvalidateRemoteMachineBindings(WCHAR *pszMachineName)
{
    size_t len = 0;
    if (!pszMachineName || !tt_safe_cwcsnlen(pszMachineName, 1024, &len))
        return E_INVALIDARG;

    tt::ScopedLock l(g_state_lock);
    if (len == 0) {
        if (g_remote_bindings.empty()) return CO_S_MACHINENAMENOTFOUND_;
        g_remote_bindings.clear();
        return S_OK;
    }
    std::u16string target = ascii_lower_u16(pszMachineName, len);
    bool removed = false;
    for (size_t i = 0; i < g_remote_bindings.size(); ) {
        if (g_remote_bindings[i] == target) {
            g_remote_bindings.erase(g_remote_bindings.begin() + (long)i);
            removed = true;
        } else {
            i++;
        }
    }
    return removed ? S_OK : CO_S_MACHINENAMENOTFOUND_;
}

static WINAPI HRESULT tt_DcomChannelSetHResult(void *pvReserved, ULONG *pulReserved, HRESULT appsHR)
{
    if (pvReserved != nullptr) return E_INVALIDARG;
    if (pulReserved) {
        NTSTATUS st = 0;
        ULONG dummy = 0;
        if (!tt_probe_read_val(pulReserved, &dummy, &st)) return E_INVALIDARG;
    }
    DWORD tid = current_tid();
    tt::ScopedLock l(g_state_lock);
    g_cancel_threads[tid].dcom_hr = appsHR;
    return S_OK;
}

/* ================================================================== 4. Context / ServiceDomain / Lifecycle / Verifier / Tracing (14) */

static WINAPI HRESULT tt_CoPushServiceDomain(tt::IUnknown *pObjContext)
{
    if (!probe_com_obj(pObjContext)) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;
    pObjContext->AddRef();
    DWORD tid = current_tid();
    tt::ScopedLock l(g_state_lock);
    g_service_domains[tid].push_back(pObjContext);
    return S_OK;
}

static WINAPI HRESULT tt_CoPopServiceDomain(tt::IUnknown **ppObjContext)
{
    NTSTATUS st = 0;
    if (!ppObjContext || !tt_probe_write_range(ppObjContext, sizeof(tt::IUnknown *), &st))
        return E_INVALIDARG;
    *ppObjContext = nullptr;

    DWORD tid = current_tid();
    tt::IUnknown *ctx = nullptr;
    {
        tt::ScopedLock l(g_state_lock);
        auto it = g_service_domains.find(tid);
        if (it == g_service_domains.end() || it->second.empty()) return E_UNEXPECTED_;
        ctx = it->second.back();
        it->second.pop_back();
    }
    *ppObjContext = ctx;
    return S_OK;
}

static WINAPI HRESULT tt_CoCreateObjectInContext(tt::IUnknown *pUnk, tt::IUnknown *pObjContext, const GUID *riid, void **ppv)
{
    NTSTATUS st = 0;
    if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st)) return E_POINTER;
    *ppv = nullptr;

    GUID giid{};
    if (!riid || !tt_probe_read_val(riid, &giid, &st)) return E_INVALIDARG;
    if (!probe_com_obj(pUnk)) return E_INVALIDARG;
    if (pObjContext && !probe_com_obj(pObjContext)) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;

    bool pushed = false;
    if (pObjContext) {
        HRESULT phr = tt_CoPushServiceDomain(pObjContext);
        if (phr < 0) return phr;
        pushed = true;
    }

    HRESULT hr = pUnk->QueryInterface(giid, ppv);

    if (pushed) {
        tt::IUnknown *popped = nullptr;
        DWORD tid = current_tid();
        {
            tt::ScopedLock l(g_state_lock);
            auto it = g_service_domains.find(tid);
            if (it != g_service_domains.end() && !it->second.empty()) {
                popped = it->second.back();
                it->second.pop_back();
            }
        }
        if (popped) popped->Release();
    }
    return hr;
}

static WINAPI HRESULT tt_CoDeactivateObject(tt::IUnknown *pUnk, tt::IUnknown **ppCookie)
{
    NTSTATUS st = 0;
    if (!ppCookie || !tt_probe_write_range(ppCookie, sizeof(tt::IUnknown *), &st))
        return E_POINTER;
    *ppCookie = nullptr;
    if (!probe_com_obj(pUnk)) return E_INVALIDARG;

    DeactivationCookieImpl *cookie = new (std::nothrow) DeactivationCookieImpl(pUnk);
    if (!cookie) return E_OUTOFMEMORY;
    *ppCookie = static_cast<tt::IUnknown *>(cookie);
    return S_OK;
}

static WINAPI HRESULT tt_CoReactivateObject(tt::IUnknown *pUnk, tt::IUnknown *pCookie)
{
    if (!probe_com_obj(pUnk) || !probe_com_obj(pCookie)) return E_INVALIDARG;

    void *raw = nullptr;
    if (pCookie->QueryInterface(IID_TT_DeactivationCookie_, &raw) < 0 || !raw)
        return E_INVALIDARG;
    DeactivationCookieImpl *cookie = static_cast<DeactivationCookieImpl *>((tt::IUnknown *)raw);
    HRESULT hr = S_OK;
    if (!same_com_identity(cookie->target, pUnk)) {
        hr = E_INVALIDARG;
    } else if (__atomic_exchange_n(&cookie->active, 0, __ATOMIC_ACQ_REL) == 0) {
        hr = E_UNEXPECTED_;
    }
    cookie->Release();
    return hr;
}

static WINAPI HRESULT tt_CoGetApartmentID(DWORD dwAptType, DWORD *pAptID)
{
    NTSTATUS st = 0;
    if (!pAptID || !tt_probe_write_range(pAptID, sizeof(DWORD), &st))
        return E_INVALIDARG;
    *pAptID = 0;

    if (dwAptType > 3u && dwAptType != 0xFFFFFFFFu) return E_INVALIDARG;
    long apt = tt_com_apartment();
    if (apt < 0) return CO_E_NOTINITIALIZED_;

    if (dwAptType == 1u /* APTTYPE_MTA */) {
        *pAptID = 0;
    } else if (dwAptType == 2u /* APTTYPE_NA */) {
        *pAptID = 0xFFFFFFFFu;
    } else {
        *pAptID = (DWORD)apt;
    }
    return S_OK;
}

static WINAPI HRESULT tt_CoGetClassVersion(void *pClassSpec, DWORD *pdwVersionMS, DWORD *pdwVersionLS)
{
    NTSTATUS st = 0;
    if (!pdwVersionMS || !pdwVersionLS ||
        !tt_probe_write_range(pdwVersionMS, sizeof(DWORD), &st) ||
        !tt_probe_write_range(pdwVersionLS, sizeof(DWORD), &st))
        return E_INVALIDARG;
    *pdwVersionMS = 0;
    *pdwVersionLS = 0;

    uCLSSPEC_ spec{};
    if (!pClassSpec || !tt_probe_read_val((const uCLSSPEC_ *)pClassSpec, &spec, &st))
        return E_INVALIDARG;

    GUID clsid{};
    if (spec.tyspec == 0u /* TYSPEC_CLSID */) {
        clsid = spec.tagged_union.clsid;
    } else if (spec.tyspec == 4u /* TYSPEC_PROGID */) {
        size_t len = 0;
        if (!spec.tagged_union.pProgId || !tt_safe_cwcsnlen(spec.tagged_union.pProgId, 512, &len) || len == 0)
            return E_INVALIDARG;
        auto fn = cb_api<HRESULT (WINAPI *)(const WCHAR *, GUID *)>("ole32", "CLSIDFromProgID");
        if (!fn) return REGDB_E_CLASSNOTREG_;
        HRESULT hr = fn(spec.tagged_union.pProgId, &clsid);
        if (hr < 0) return hr;
    } else if (spec.tyspec == 1u /* TYSPEC_FILEEXT */ || spec.tyspec == 3u /* TYSPEC_FILENAME */) {
        const WCHAR *s = spec.tagged_union.pFileName;
        size_t len = 0;
        if (!s || !tt_safe_cwcsnlen(s, 1024, &len) || len == 0) return E_INVALIDARG;
        auto fn = cb_api<HRESULT (WINAPI *)(const WCHAR *, GUID *)>("ole32", "GetClassFile");
        if (!fn) return REGDB_E_CLASSNOTREG_;
        HRESULT hr = fn(s, &clsid);
        if (hr < 0) return hr;
    } else {
        return E_INVALIDARG;
    }

    char key_a[96];
    snprintf(key_a, sizeof key_a, "CLSID\\{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
             clsid.d1, clsid.d2, clsid.d3, clsid.d4[0], clsid.d4[1], clsid.d4[2], clsid.d4[3],
             clsid.d4[4], clsid.d4[5], clsid.d4[6], clsid.d4[7]);
    auto reg_open = cb_api<LONG (WINAPI *)(HANDLE, const char *, DWORD, DWORD, HANDLE *)>("advapi32", "RegOpenKeyExA");
    auto reg_qval = cb_api<LONG (WINAPI *)(HANDLE, const char *, DWORD *, DWORD *, BYTE *, DWORD *)>("advapi32", "RegQueryValueExA");
    auto reg_close = cb_api<LONG (WINAPI *)(HANDLE)>("advapi32", "RegCloseKey");
    HANDLE hk = nullptr;
    if (!reg_open || reg_open((HANDLE)(uintptr_t)0x80000000u /* HKEY_CLASSES_ROOT */, key_a, 0, 0x20019u, &hk) != 0 || !hk)
        return REGDB_E_CLASSNOTREG_;

    HANDLE hver = nullptr;
    if (reg_open(hk, "Version", 0, 0x20019u, &hver) == 0 && hver) {
        char vbuf[64] = {};
        DWORD cb = sizeof(vbuf) - 1, type = 0;
        if (reg_qval && reg_qval(hver, nullptr, nullptr, &type, (BYTE *)vbuf, &cb) == 0 && (type == 1 || type == 2)) {
            unsigned maj = 0, min = 0;
            if (sscanf(vbuf, "%u.%u", &maj, &min) >= 1) {
                *pdwVersionMS = maj;
                *pdwVersionLS = min;
            }
        }
        if (reg_close) reg_close(hver);
    }
    if (reg_close) reg_close(hk);
    return S_OK;
}

static WINAPI HRESULT tt_CoGetModuleType(const WCHAR *pwszFile, int *pModuleType)
{
    NTSTATUS st = 0;
    if (!pModuleType || !tt_probe_write_range(pModuleType, sizeof(int), &st))
        return E_INVALIDARG;
    *pModuleType = 0;

    size_t len = 0;
    if (!pwszFile || !tt_safe_cwcsnlen(pwszFile, 32768, &len) || len == 0)
        return E_INVALIDARG;

    char *u8 = tt_w2u(pwszFile, (int)len);
    if (!u8) return E_OUTOFMEMORY;
    char *unix_path = tt_win_to_unix(u8);
    free(u8);
    if (!unix_path) return (HRESULT)0x80070002; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */

    int fd = open(unix_path, O_RDONLY | O_CLOEXEC);
    int saved_err = errno;
    free(unix_path);
    if (fd < 0) {
        if (saved_err == EACCES) return E_ACCESSDENIED_;
        return (HRESULT)0x80070002;
    }

    BYTE dos[64] = {};
    ssize_t r = pread(fd, dos, sizeof(dos), 0);
    if (r != (ssize_t)sizeof(dos) || dos[0] != 'M' || dos[1] != 'Z') {
        close(fd);
        return CO_E_BAD_PATH_;
    }
    uint32_t pe_off = 0;
    memcpy(&pe_off, dos + 60, sizeof(pe_off));
    if (pe_off > 0x10000000u) {
        close(fd);
        return CO_E_BAD_PATH_;
    }
    BYTE pe_hdr[6] = {};
    r = pread(fd, pe_hdr, sizeof(pe_hdr), (off_t)pe_off);
    close(fd);
    if (r != (ssize_t)sizeof(pe_hdr) || pe_hdr[0] != 'P' || pe_hdr[1] != 'E' || pe_hdr[2] != 0 || pe_hdr[3] != 0)
        return CO_E_BAD_PATH_;

    uint16_t machine = 0;
    memcpy(&machine, pe_hdr + 4, sizeof(machine));
    if (machine == IMAGE_FILE_MACHINE_I386_ || machine == IMAGE_FILE_MACHINE_ARM_ || machine == IMAGE_FILE_MACHINE_ARMNT_) {
        *pModuleType = 1; /* 32-bit binary */
        return S_OK;
    }
    if (machine == IMAGE_FILE_MACHINE_AMD64_ || machine == IMAGE_FILE_MACHINE_IA64_ || machine == IMAGE_FILE_MACHINE_ARM64_) {
        *pModuleType = 2; /* 64-bit binary */
        return S_OK;
    }
    return CO_E_BAD_PATH_;
}

static WINAPI HRESULT tt_CoGetProcessIdentifier(GUID *pguidProcessId)
{
    NTSTATUS st = 0;
    if (!pguidProcessId || !tt_probe_write_range(pguidProcessId, sizeof(GUID), &st))
        return E_INVALIDARG;
    GUID g{};
    ensure_process_id(&g);
    *pguidProcessId = g;
    return S_OK;
}

static WINAPI HRESULT tt_CoRetireServer(const GUID *pguidProcessIdentifier)
{
    NTSTATUS st = 0;
    GUID req{};
    if (!pguidProcessIdentifier || !tt_probe_read_val(pguidProcessIdentifier, &req, &st))
        return E_INVALIDARG;
    GUID cur{};
    ensure_process_id(&cur);
    if (!guid_is_zero(req) && !(req == cur)) return E_INVALIDARG;

    __atomic_store_n(&g_server_retired, 1, __ATOMIC_RELEASE);
    auto susp = cb_api<HRESULT (WINAPI *)(void)>("ole32", "CoSuspendClassObjects");
    if (susp) susp();
    return S_OK;
}

static WINAPI HRESULT tt_CoVrfGetThreadState(void **ppvState)
{
    NTSTATUS st = 0;
    if (!ppvState || !tt_probe_write_range(ppvState, sizeof(void *), &st))
        return E_INVALIDARG;
    *ppvState = nullptr;

    VrfThreadState *vs = (VrfThreadState *)tt_heap_alloc(sizeof(VrfThreadState), true);
    if (!vs) return E_OUTOFMEMORY;

    DWORD tid = current_tid();
    int apt_type = -1, apt_qual = 0;
    auto get_apt = cb_api<HRESULT (WINAPI *)(int *, int *)>("ole32", "CoGetApartmentType");
    if (get_apt) get_apt(&apt_type, &apt_qual);

    uint32_t sd_depth = 0, cancel_depth = 0;
    {
        tt::ScopedLock l(g_state_lock);
        auto it_sd = g_service_domains.find(tid);
        if (it_sd != g_service_domains.end()) sd_depth = (uint32_t)it_sd->second.size();
        cancel_depth = live_cancel_depth_locked(tid);
    }

    vs->magic = VRF_STATE_MAGIC;
    vs->tid = tid;
    vs->apartment = tt_com_apartment();
    vs->apt_type = apt_type;
    vs->apt_qualifier = apt_qual;
    vs->service_domain_depth = sd_depth;
    vs->cancel_depth = cancel_depth;
    *ppvState = vs;
    return S_OK;
}

static WINAPI HRESULT tt_CoVrfCheckThreadState(void *pvState)
{
    NTSTATUS st = 0;
    VrfThreadState snap{};
    if (!pvState || !tt_probe_read_val((const VrfThreadState *)pvState, &snap, &st) || snap.magic != VRF_STATE_MAGIC)
        return E_INVALIDARG;

    DWORD tid = current_tid();
    if (snap.tid != tid || snap.apartment != tt_com_apartment())
        return S_FALSE;

    uint32_t sd_depth = 0, cancel_depth = 0;
    {
        tt::ScopedLock l(g_state_lock);
        auto it_sd = g_service_domains.find(tid);
        if (it_sd != g_service_domains.end()) sd_depth = (uint32_t)it_sd->second.size();
        cancel_depth = live_cancel_depth_locked(tid);
    }
    if (snap.service_domain_depth != sd_depth || snap.cancel_depth != cancel_depth)
        return S_FALSE;
    return S_OK;
}

static WINAPI void tt_CoVrfReleaseThreadState(void *pvState)
{
    if (!pvState) return;
    NTSTATUS st = 0;
    if (!tt_probe_write_range(pvState, sizeof(VrfThreadState), &st)) return;
    VrfThreadState *vs = (VrfThreadState *)pvState;
    if (__atomic_exchange_n(&vs->magic, 0u, __ATOMIC_ACQ_REL) != VRF_STATE_MAGIC) return;
    tt_heap_free(vs);
}

static WINAPI HRESULT tt_UpdateProcessTracing(ULONG_PTR dwFlags, BOOL bEnable)
{
    ULONG_PTR mask = dwFlags ? dwFlags : 1u;
    if (bEnable) __atomic_fetch_or(&g_tracing_flags, mask, __ATOMIC_ACQ_REL);
    else __atomic_fetch_and(&g_tracing_flags, ~mask, __ATOMIC_ACQ_REL);
    return S_OK;
}

/* ================================================================== 5. Legacy / TLS Cleanup / PropVariant / Catalog / FuncDescs (8) */

static WINAPI HRESULT tt_CLSIDFromOle1Class(const WCHAR *lpsz, GUID *lpclsid, BOOL fForceAssign)
{
    NTSTATUS st = 0;
    if (!lpclsid || !tt_probe_write_range(lpclsid, sizeof(GUID), &st))
        return E_INVALIDARG;
    memset(lpclsid, 0, sizeof(GUID));

    size_t len = 0;
    if (!lpsz || !tt_safe_cwcsnlen(lpsz, 1024, &len) || len == 0)
        return CO_E_CLASSSTRING_;

    auto progid_fn = cb_api<HRESULT (WINAPI *)(const WCHAR *, GUID *)>("ole32", "CLSIDFromProgID");
    if (progid_fn) {
        GUID g{};
        if (progid_fn(lpsz, &g) == S_OK) {
            *lpclsid = g;
            return S_OK;
        }
    }

    std::u16string key = ascii_lower_u16(lpsz, len);
    {
        tt::ScopedLock l(g_state_lock);
        auto it = g_ole1_clsids.find(key);
        if (it != g_ole1_clsids.end()) {
            *lpclsid = it->second;
            return S_OK;
        }
    }

    if (!fForceAssign) return CO_E_CLASSSTRING_;

    GUID gen{};
    auto gen_fn = cb_api<HRESULT (WINAPI *)(GUID *)>("ole32", "CoCreateGuid");
    if (gen_fn) gen_fn(&gen);
    if (guid_is_zero(gen)) {
        gen.d1 = 0x00030000u | (DWORD)len;
        gen.d4[0] = 0xC0u;
        gen.d4[7] = 0x46u;
    }
    {
        tt::ScopedLock l(g_state_lock);
        auto it = g_ole1_clsids.find(key);
        if (it != g_ole1_clsids.end()) gen = it->second;
        else g_ole1_clsids[key] = gen;
    }
    *lpclsid = gen;
    return S_OK;
}

static WINAPI void tt_CleanupOleStateInAllTls(void)
{
    tt_ole_errorinfo_clear(true);

    std::vector<CapturedErrorBlock *> err_blks;
    std::vector<tt::IUnknown *> release_list;
    {
        tt::ScopedLock l(g_state_lock);
        for (auto &kv : g_thread_err_ctx) {
            if (kv.second) err_blks.push_back(kv.second);
        }
        g_thread_err_ctx.clear();
        for (auto &kv : g_cancel_threads) {
            auto &st = kv.second.stack;
            for (size_t i = 0; i < st.size(); ) {
                st[i].popped = true;
                if (st[i].in_use == 0) {
                    release_list.push_back(st[i].obj);
                    st.erase(st.begin() + (long)i);
                } else {
                    i++;
                }
            }
            kv.second.canceled = false;
        }
        for (auto &kv : g_service_domains) {
            for (tt::IUnknown *u : kv.second) release_list.push_back(u);
        }
        g_service_domains.clear();
    }
    for (CapturedErrorBlock *b : err_blks) tt_heap_free(b);
    for (tt::IUnknown *u : release_list) if (u) u->Release();
    __atomic_store_n(&g_cleanup_flags, 0u, __ATOMIC_RELEASE);
}

static WINAPI void tt_SetCleanupFlag(DWORD dwFlag)
{
    __atomic_fetch_or(&g_cleanup_flags, dwFlag ? dwFlag : 1u, __ATOMIC_ACQ_REL);
}

static WINAPI void tt_ClearCleanupFlag(DWORD dwFlag)
{
    __atomic_fetch_and(&g_cleanup_flags, ~(dwFlag ? dwFlag : 1u), __ATOMIC_ACQ_REL);
}

static WINAPI HRESULT tt_FreePropVariantArrayWorker(ULONG cVariants, void *rgvars)
{
    if (cVariants == 0) return S_OK;
    if (!rgvars) return E_INVALIDARG;
    constexpr size_t PV_SIZE = TT_64 ? 24u : 16u;
    if ((size_t)cVariants > SIZE_MAX / PV_SIZE) return E_INVALIDARG;

    NTSTATUS st = 0;
    if (!tt_probe_write_range(rgvars, (size_t)cVariants * PV_SIZE, &st))
        return E_INVALIDARG;

    auto fn = cb_api<HRESULT (WINAPI *)(ULONG, void *)>("ole32", "FreePropVariantArray");
    if (!fn) return E_FAIL;
    return fn(cVariants, rgvars);
}

static WINAPI HRESULT tt_GetCatalogHelper(const GUID *riid, void **ppv)
{
    NTSTATUS st = 0;
    if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st)) return E_POINTER;
    *ppv = nullptr;

    GUID giid{};
    if (!riid || !tt_probe_read_val(riid, &giid, &st)) return E_INVALIDARG;

    CatalogHelperImpl *cat = new (std::nothrow) CatalogHelperImpl();
    if (!cat) return E_OUTOFMEMORY;
    HRESULT hr = cat->QueryInterface(giid, ppv);
    cat->Release();
    return hr;
}

static WINAPI HRESULT tt_GetFuncDescs(ITypeInfo *pTypeInfo, FUNCDESC ***pppFuncDescs)
{
    NTSTATUS st = 0;
    if (!pppFuncDescs || !tt_probe_write_range(pppFuncDescs, sizeof(FUNCDESC **), &st))
        return E_POINTER;
    *pppFuncDescs = nullptr;
    if (!probe_com_obj(pTypeInfo)) return E_INVALIDARG;

    TYPEATTR *ta = nullptr;
    HRESULT hr = pTypeInfo->GetTypeAttr(&ta);
    if (hr < 0 || !ta) return hr < 0 ? hr : E_FAIL;
    ULONG nfuncs = ta->cFuncs;
    pTypeInfo->ReleaseTypeAttr(ta);

    if (nfuncs == 0) return S_OK;
    if ((size_t)nfuncs > SIZE_MAX / sizeof(FUNCDESC *)) return E_OUTOFMEMORY;

    auto co_alloc = cb_api<void *(WINAPI *)(SIZE_T)>("ole32", "CoTaskMemAlloc");
    auto co_free = cb_api<void (WINAPI *)(void *)>("ole32", "CoTaskMemFree");
    if (!co_alloc || !co_free) return E_FAIL;

    FUNCDESC **arr = (FUNCDESC **)co_alloc((size_t)nfuncs * sizeof(FUNCDESC *));
    if (!arr) return E_OUTOFMEMORY;
    memset(arr, 0, (size_t)nfuncs * sizeof(FUNCDESC *));

    for (ULONG i = 0; i < nfuncs; i++) {
        hr = pTypeInfo->GetFuncDesc((UINT)i, &arr[i]);
        if (hr < 0) {
            for (ULONG j = 0; j < i; j++) {
                if (arr[j]) pTypeInfo->ReleaseFuncDesc(arr[j]);
            }
            co_free(arr);
            return hr;
        }
    }

    {
        tt::ScopedLock l(g_state_lock);
        g_funcdesc_allocs.push_back({ arr, nfuncs });
    }
    *pppFuncDescs = arr;
    return S_OK;
}

static WINAPI HRESULT tt_ReleaseFuncDescs(ITypeInfo *pTypeInfo, FUNCDESC **ppFuncDescs)
{
    if (!ppFuncDescs) return S_OK;
    if (!probe_com_obj(pTypeInfo)) return E_INVALIDARG;
    NTSTATUS st = 0;
    if (!tt_probe_read_range(ppFuncDescs, sizeof(FUNCDESC *), &st)) return E_INVALIDARG;

    ULONG count = 0;
    bool found = false;
    {
        tt::ScopedLock l(g_state_lock);
        for (size_t i = 0; i < g_funcdesc_allocs.size(); i++) {
            if (g_funcdesc_allocs[i].arr == ppFuncDescs) {
                count = g_funcdesc_allocs[i].count;
                g_funcdesc_allocs.erase(g_funcdesc_allocs.begin() + (long)i);
                found = true;
                break;
            }
        }
    }
    if (!found) {
        TYPEATTR *ta = nullptr;
        if (pTypeInfo->GetTypeAttr(&ta) >= 0 && ta) {
            count = ta->cFuncs;
            pTypeInfo->ReleaseTypeAttr(ta);
        }
    }
    if (count > 0) {
        if ((size_t)count > SIZE_MAX / sizeof(FUNCDESC *)) return E_INVALIDARG;
        NTSTATUS st = 0;
        if (!tt_probe_read_range(ppFuncDescs, (size_t)count * sizeof(FUNCDESC *), &st))
            return E_INVALIDARG;
        for (ULONG i = 0; i < count; i++) {
            if (ppFuncDescs[i]) pTypeInfo->ReleaseFuncDesc(ppFuncDescs[i]);
        }
    }
    auto co_free = cb_api<void (WINAPI *)(void *)>("ole32", "CoTaskMemFree");
    if (co_free) co_free(ppFuncDescs);
    return S_OK;
}

/* ================================================================== Exports Registration (45 total) */

TT_EXPORTS("combase", combase_winrt_co_ext,
    /* WinRT Ro* Error / Activation / Stack Inspection (10) */
    TT_X(RoCaptureErrorContext),
    TT_X(RoClearError),
    TT_X(RoFailFastWithErrorContextInternal),
    TT_X(RoGetActivatableClassRegistration),
    TT_X(RoGetMatchingRestrictedErrorInfo),
    TT_X(RoInspectCapturedStackBackTrace),
    TT_X(RoInspectThreadErrorInfo),
    TT_X(RoReportCapabilityCheckFailure),
    TT_X(RoReportFailedDelegate),
    TT_X(RoResolveRestrictedErrorInfoReference),
    /* WinRT Strings & Error Propagation (3) */
    TT_X(IsErrorPropagationEnabled),
    TT_X(WindowsInspectString),
    TT_X(WindowsReplaceString),
    /* COM Call Cancellation, Marshaling, Security & Context (10) */
    TT_X(CoAllowUnmarshalerCLSID),
    TT_X(CoCancelCall),
    TT_X(CoDisconnectContext),
    TT_X(CoGetCancelObject),
    TT_X(CoGetStdMarshalEx),
    TT_X(CoGetSystemSecurityPermissions),
    TT_X(CoInvalidateRemoteMachineBindings),
    TT_X(CoSetCancelObject),
    TT_X(CoTestCancel),
    TT_X(DcomChannelSetHResult),
    /* COM Context / ServiceDomain / Lifecycle / Verifier / Tracing (14) */
    TT_X(CoCreateObjectInContext),
    TT_X(CoDeactivateObject),
    TT_X(CoGetApartmentID),
    TT_X(CoGetClassVersion),
    TT_X(CoGetModuleType),
    TT_X(CoGetProcessIdentifier),
    TT_X(CoPopServiceDomain),
    TT_X(CoPushServiceDomain),
    TT_X(CoReactivateObject),
    TT_X(CoRetireServer),
    TT_X(CoVrfCheckThreadState),
    TT_X(CoVrfGetThreadState),
    TT_X(CoVrfReleaseThreadState),
    TT_X(UpdateProcessTracing),
    /* COM Legacy / TLS Cleanup / PropVariant / Catalog / FuncDescs (8) */
    TT_X(CLSIDFromOle1Class),
    TT_X(CleanupOleStateInAllTls),
    TT_X(ClearCleanupFlag),
    TT_X(FreePropVariantArrayWorker),
    TT_X(GetCatalogHelper),
    TT_X(GetFuncDescs),
    TT_X(ReleaseFuncDescs),
    TT_X(SetCleanupFlag))
