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
#include "util/box_vec.h"
#include "util/builtin_api.h"
#include "util/call_refs.h"
#include <set>
#include "util/rwlock.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "winrt.h"
#include "com.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/oleaut_decl.h"
#include "util/win_id.h"
#include "util/fd_io.h"
#include "util/open_eintr.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include "oaidl.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <new>
extern "C" void tt_com_safe_release(void *);
extern "C" void tt_com_safe_disconnect_object(void *);
#include <string>
#include <unordered_map>
#include <unordered_set>

[[gnu::noinline]] static bool cb_peek_wlen(const WCHAR *s, size_t *out)
{
    return tt_peek_len(s, out);
}
#include <vector>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

template <class T>
[[gnu::noinline, gnu::cold]] static void WINAPI tt_com_delete_ms(T *p) { delete p; }

WINAPI long tt_com_apartment(void);                /* src/misc.cpp */
void tt_ole_errorinfo_clear(bool allow);    /* src/oleaut32.cpp */

/* ================================================================== Named COM namespace
 * All guest-visible COM/WinRT interfaces and concrete classes MUST live in a named
 * namespace (never an anonymous namespace) to avoid GCC -O2 IPA devirtualization hazards.
 */
namespace combase_winrt_co_ext {

constexpr HRESULT E_UNEXPECTED_               = (HRESULT)0x8000FFFF;
constexpr HRESULT E_ACCESSDENIED_             = (HRESULT)0x80070005;
constexpr HRESULT E_BOUNDS_                   = (HRESULT)0x8000000B;
constexpr HRESULT DISP_E_BADVARTYPE_          = (HRESULT)0x80020008;
constexpr HRESULT CO_E_NOTINITIALIZED_        = (HRESULT)0x800401F0;
constexpr HRESULT CO_E_CLASSSTRING_           = (HRESULT)0x800401F3;
constexpr HRESULT REGDB_E_CLASSNOTREG_        = (HRESULT)0x80040154;
constexpr HRESULT RPC_E_CALL_CANCELED_        = (HRESULT)0x80010002;
constexpr HRESULT RPC_S_CALLPENDING_          = (HRESULT)0x80010115;
constexpr HRESULT RPC_E_CALL_COMPLETE_        = (HRESULT)0x80010117;
constexpr HRESULT CO_E_CANCEL_DISABLED_       = (HRESULT)0x80010140;
constexpr HRESULT CO_S_MACHINENAMENOTFOUND_   = (HRESULT)0x00080013;
constexpr HRESULT HR_ERROR_FILE_NOT_FOUND_    = (HRESULT)0x80070002;
constexpr HRESULT HR_ERROR_BAD_EXE_FORMAT_    = (HRESULT)0x800700C1;
constexpr HRESULT STATUS_STOWED_EXCEPTION_    = (HRESULT)0xC000027B;

constexpr USHORT IMAGE_FILE_MACHINE_I386_     = 0x014Cu;
constexpr USHORT IMAGE_FILE_MACHINE_IA64_     = 0x0200u;
constexpr USHORT IMAGE_FILE_MACHINE_ARM_      = 0x01C0u;
constexpr USHORT IMAGE_FILE_MACHINE_ARMNT_    = 0x01C4u;
constexpr USHORT IMAGE_FILE_MACHINE_AMD64_    = 0x8664u;
constexpr USHORT IMAGE_FILE_MACHINE_ARM64_    = 0xAA64u;

constexpr DWORD SMEXF_SERVER_                 = 0x01u;
constexpr DWORD SMEXF_HANDLER_                = 0x02u;

constexpr uint32_t CAPTURED_ERR_MAGIC         = 0x524F4543u; /* 'ROEC' */
constexpr uint32_t VRF_STATE_MAGIC            = 0x56524654u; /* 'VRFT' */

TT_GUID(IID_IRestrictedErrorInfo_,       0x82BA7092, 0x4C88, 0x427D, 0xA7, 0xBC, 0x16, 0xDD, 0x93, 0xFE, 0xB6, 0x7E);
TT_GUID(IID_IErrorInfo_,                 0x1CF2B120, 0x547D, 0x101B, 0x8E, 0x65, 0x08, 0x00, 0x2B, 0x2B, 0xD1, 0x19);
TT_GUID(IID_ICancelMethodCalls_,         0x00000029, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMarshal_,                   0x00000003, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IActivatableClassReg_,       0x60D27C8D, 0x5F61, 0x4CCE, 0xB7, 0x51, 0x69, 0x0F, 0xAE, 0x66, 0xAA, 0x53);
TT_GUID(IID_IDllServerActivatableReg_,   0x00E9476E, 0x45E0, 0x4D97, 0x9D, 0xA4, 0xFD, 0x29, 0x36, 0x74, 0xBE, 0xD4);
TT_GUID(IID_IComCatalog_,                0x000001E0, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IComCatalogSCM_,             0x000001FD, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_TT_DeactivationCookie_,      0x7C9A4E21, 0x3F82, 0x4B6A, 0x9E, 0x11, 0x2D, 0x5F, 0x8A, 0x43, 0xC1, 0x09);

TT_DEFINE_CACHED_API(cb_api)

/* Fault-safe page-walking probes for COM interface methods callable by BOTH guest code
 * and internal host callers (non-clamped via tt_mem_readable/tt_mem_writable, matching util/guest_probe.h). */
inline bool safe_write_range(void *p, size_t n) { return p && tt_mem_writable(p, n); }
inline bool safe_read_range(const void *p, size_t n) { return p && tt_mem_readable(p, n); }

inline bool probe_com_obj(const void *p)
{
    return tt_probe_com_iface(p, 3, true);
}

inline bool probe_fn_ptr(const void *p)
{
    return tt_code_callable(p);
}

inline DWORD current_tid(void)
{
    auto fn = cb_api<DWORD (WINAPI *)(void)>("kernel32", "GetCurrentThreadId");
    return fn ? fn() : tt_win_id((uint32_t)syscall(SYS_gettid));
}

/* Matches src/session.cpp's HSTRING_HEADER layout identically */
struct hstr_hdr_ {
    uint32_t flags;
    uint32_t len;
    uint32_t reserved[2];
    const WCHAR *buf;
};
static_assert(offsetof(hstr_hdr_, buf) == 16 && sizeof(hstr_hdr_) == (TT_64 ? 24 : 20), "HSTRING header layout");

static bool probe_hstring(HSTRING h, const WCHAR **out_buf, uint32_t *out_len)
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
    return tt_alloc_bstr(s);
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

/* Exact Windows SDK activationregistration.h vtable (slots 6-10) */
struct IActivatableClassRegistration_ : tt::IInspectable {
    virtual HRESULT WINAPI get_ActivatableClassId(HSTRING *activatableClassId) = 0;
    virtual HRESULT WINAPI get_ActivationType(int *activationType) = 0;
    virtual HRESULT WINAPI get_RegistrationScope(int *registrationScope) = 0;
    virtual HRESULT WINAPI get_RegisteredTrustLevel(int *trustLevel) = 0;
    virtual HRESULT WINAPI get_Attributes(void **attributes) = 0;
};

/* Separate interface per Windows SDK activationregistration.h (IID {00E9476E-...}) */
struct IDllServerActivatableClassRegistration_ : tt::IInspectable {
    virtual HRESULT WINAPI get_DllPath(HSTRING *dllPath) = 0;
    virtual HRESULT WINAPI get_ThreadingType(int *threadingType) = 0;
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

/* Exact Windows IComCatalogSCM vtable (IID {000001FD-...}) with flags/pUserToken parameters */
struct IComCatalogSCM_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassInfo(DWORD flags, void *pUserToken, const GUID &clsid, const GUID &iid, void **ppv) = 0;
    virtual HRESULT WINAPI GetApplicationInfo(void *pUserToken, const GUID &applid, const GUID &iid, void **ppv) = 0;
    virtual HRESULT WINAPI GetProcessInfo(DWORD flags, void *pUserToken, const GUID &pid, const GUID &iid, void **ppv) = 0;
    virtual HRESULT WINAPI GetServerGroupInfo(void *pUserToken, const GUID &sgid, const GUID &iid, void **ppv) = 0;
    virtual HRESULT WINAPI GetRetQueueInfo(void *pUserToken, WCHAR *wszFormatName, const GUID &iid, void **ppv) = 0;
    virtual HRESULT WINAPI GetApplicationInfoForExe(void *pUserToken, WCHAR *pwszExeName, const GUID &iid, void **ppv) = 0;
    virtual HRESULT WINAPI GetTypeLibrary(void *pUserToken, const GUID &tlbid, DWORD ver_maj, DWORD ver_min, const GUID &iid, void **ppv) = 0;
    virtual HRESULT WINAPI GetInterfaceInfo(void *pUserToken, const GUID &iface_iid, const GUID &iid, void **ppv) = 0;
    virtual HRESULT WINAPI FlushCache(void) = 0;
    virtual HRESULT WINAPI GetClassInfoFromProgId(void *pUserToken, WCHAR *wszProgID, const GUID &iid, void **ppv) = 0;
};

/* ---- Restricted Error Info with Resolvable Reference Registry ---- */

struct MatchingRestrictedError;

static pthread_mutex_t g_ref_lock = PTHREAD_MUTEX_INITIALIZER;
static MatchingRestrictedError **g_ref_slots = nullptr;
static size_t g_ref_count = 0;
static size_t g_ref_cap = 0;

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
    std::u16string source;
    std::u16string help_file;
    MatchingRestrictedTearOff tear;

    MatchingRestrictedError() { tear.outer = this; }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IErrorInfo_ || g == IID_IAgileObject) {
            AddRef();
            void *p = static_cast<IErrorInfo *>(this);
            if (!tt_probe_poke_copy(out, &p, sizeof(p))) { Release(); return E_POINTER; }
            return S_OK;
        }
        if (g == IID_IRestrictedErrorInfo_) {
            AddRef();
            void *p = &tear;
            if (!tt_probe_poke_copy(out, &p, sizeof(p))) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    void addref_internal() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (r == 0) tt_com_delete_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI GetGUID(GUID *g) override
    {
        if (!safe_write_range(g, sizeof(GUID))) return E_INVALIDARG;
        memset(g, 0, sizeof *g);
        return S_OK;
    }
    HRESULT WINAPI GetSource(BSTR *s) override
    {
        if (!safe_write_range(s, sizeof(BSTR))) return E_INVALIDARG;
        *s = source.empty() ? nullptr : alloc_bstr_u16(source);
        return S_OK;
    }
    HRESULT WINAPI GetDescription(BSTR *d) override
    {
        if (!safe_write_range(d, sizeof(BSTR))) return E_INVALIDARG;
        *d = alloc_bstr_u16(restricted.empty() ? desc : restricted);
        return S_OK;
    }
    HRESULT WINAPI GetHelpFile(BSTR *f) override
    {
        if (!safe_write_range(f, sizeof(BSTR))) return E_INVALIDARG;
        *f = help_file.empty() ? nullptr : alloc_bstr_u16(help_file);
        return S_OK;
    }
    HRESULT WINAPI GetHelpContext(DWORD *c) override
    {
        if (!safe_write_range(c, sizeof(DWORD))) return E_INVALIDARG;
        *c = 0;
        return S_OK;
    }
};

HRESULT WINAPI TT_NOSP MatchingRestrictedTearOff::QueryInterface(const GUID &iid, void **out) { return outer->QueryInterface(iid, out); }
ULONG WINAPI MatchingRestrictedTearOff::AddRef() { return outer->AddRef(); }
ULONG WINAPI MatchingRestrictedTearOff::Release() { return outer->Release(); }
HRESULT WINAPI MatchingRestrictedTearOff::GetErrorDetails(BSTR *desc, HRESULT *err, BSTR *rdesc, BSTR *sid)
{
    if (!safe_write_range(desc, sizeof(BSTR)) ||
        !safe_write_range(err, sizeof(HRESULT)) ||
        !safe_write_range(rdesc, sizeof(BSTR)) ||
        !safe_write_range(sid, sizeof(BSTR)))
        return E_POINTER;
    *desc = alloc_bstr_u16(outer->desc);
    *err = outer->hr;
    *rdesc = alloc_bstr_u16(outer->restricted);
    *sid = outer->capability_sid.empty() ? nullptr : alloc_bstr_u16(outer->capability_sid);
    return S_OK;
}
HRESULT WINAPI MatchingRestrictedTearOff::GetReference(BSTR *ref)
{
    if (!safe_write_range(ref, sizeof(BSTR))) return E_POINTER;
    *ref = outer->ref_token.empty() ? nullptr : alloc_bstr_u16(outer->ref_token);
    return S_OK;
}

static void register_ref_error(MatchingRestrictedError *e)
{
    if (!e) return;
    tt::SysvScopedLock l(g_ref_lock);
    if (g_ref_count == g_ref_cap) {
        size_t next_cap = g_ref_cap ? g_ref_cap : 64;
        if (g_ref_cap && !tt::checked_mul(g_ref_cap, (size_t)2, &next_cap)) next_cap = g_ref_count + 1;
        if (next_cap <= g_ref_count) return;
        size_t bytes = 0;
        MatchingRestrictedError **grown = nullptr;
        if (tt::checked_mul(next_cap, sizeof(*grown), &bytes))
            grown = static_cast<MatchingRestrictedError **>(realloc(g_ref_slots, bytes));
        if (!grown && next_cap > g_ref_count + 1) {
            next_cap = g_ref_count + 1;
            if (tt::checked_mul(next_cap, sizeof(*grown), &bytes))
                grown = static_cast<MatchingRestrictedError **>(realloc(g_ref_slots, bytes));
        }
        if (!grown) return;
        g_ref_slots = grown;
        g_ref_cap = next_cap;
    }
    uint64_t id = (uint64_t)g_ref_count + 1;
    char buf[64];
    int n = snprintf(buf, sizeof buf, "TitaniaRestrictedErrorRef#%llu", (unsigned long long)id);
    if (n <= 0 || !tt::try_str_reset_resize(e->ref_token, (size_t)n)) return;
    for (int i = 0; i < n; i++) e->ref_token[(size_t)i] = (char16_t)(unsigned char)buf[i];
    e->addref_internal();
    g_ref_slots[g_ref_count++] = e;
}

static MatchingRestrictedError *lookup_ref_error(const std::u16string &key)
{
    static constexpr char16_t kPrefix[] = u"TitaniaRestrictedErrorRef#";
    static constexpr size_t kPrefixLen = sizeof(kPrefix) / sizeof(kPrefix[0]) - 1;
    if (key.size() <= kPrefixLen || key.compare(0, kPrefixLen, kPrefix, kPrefixLen) != 0)
        return nullptr;
    if (key[kPrefixLen] < u'1' || key[kPrefixLen] > u'9') return nullptr;
    uint64_t id = 0;
    for (size_t i = kPrefixLen; i < key.size(); i++) {
        char16_t c = key[i];
        if (c < u'0' || c > u'9') return nullptr;
        uint64_t d = (uint64_t)(c - u'0');
        if (id > (UINT64_MAX - d) / 10) return nullptr;
        id = id * 10 + d;
    }
    tt::SysvScopedLock l(g_ref_lock);
    if (id == 0 || id > g_ref_count) return nullptr;
    MatchingRestrictedError *obj = g_ref_slots[(size_t)(id - 1)];
    if (obj) obj->addref_internal();
    return obj;
}

/* ---- ActivatableClassRegistration + IDllServerActivatableClassRegistration ---- */

struct ActivatableClassRegistrationImpl;

struct DllServerActivatableRegTearOff final : IDllServerActivatableClassRegistration_ {
    ActivatableClassRegistrationImpl *owner = nullptr;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override;
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override;
    HRESULT WINAPI GetTrustLevel(int *level) override;
    HRESULT WINAPI get_DllPath(HSTRING *dllPath) override;
    HRESULT WINAPI get_ThreadingType(int *threadingType) override;
};

struct ActivatableClassRegistrationImpl final : IActivatableClassRegistration_ {
    LONG refs = 1;
    std::u16string class_id;
    std::u16string dll_path;
    int activation_type = 0;     /* ActivationType_InProcess */
    int registration_scope = 0;  /* RegistrationScope_Inbox */
    int trust_level = 0;         /* BaseTrust */
    int threading_type = 0;      /* ThreadingType_BOTH */
    tt::IUnknown *custom_attrs = nullptr;
    DllServerActivatableRegTearOff dll_tear;

    ActivatableClassRegistrationImpl() { dll_tear.owner = this; }
    ~ActivatableClassRegistrationImpl() { if (custom_attrs) custom_attrs->Release(); }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID giid{};
        if (!tt_probe_guid_ref(iid, &giid)) return E_INVALIDARG;
        void *res = nullptr;
        if (giid == IID_IUnknown || giid == IID_IInspectable || giid == IID_IAgileObject || giid == IID_IActivatableClassReg_) {
            res = static_cast<IActivatableClassRegistration_ *>(this);
        } else if (giid == IID_IDllServerActivatableReg_) {
            res = &dll_tear;
        } else {
            return E_NOINTERFACE;
        }
        AddRef();
        if (!tt_probe_poke_copy(out, &res, sizeof(res))) {
            Release();
            return E_POINTER;
        }
        return S_OK;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (r == 0) tt_com_delete_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI GetIids(ULONG *count, GUID **iids) override
    {
        return tt_winrt_iids(count, iids, { &IID_IActivatableClassReg_, &IID_IDllServerActivatableReg_ });
    }
    HRESULT WINAPI GetRuntimeClassName(HSTRING *name) override
    {
        return tt_hstring_create(u"Windows.Foundation.ActivatableClassRegistration", name);
    }
    HRESULT WINAPI GetTrustLevel(int *level) override
    {
        if (!safe_write_range(level, sizeof(int)) || !tt_probe_poke_copy(level, &trust_level, sizeof(int)))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI get_ActivatableClassId(HSTRING *activatableClassId) override
    {
        return tt_hstring_create(class_id.c_str(), activatableClassId);
    }
    HRESULT WINAPI get_ActivationType(int *activationType) override
    {
        if (!safe_write_range(activationType, sizeof(int)) || !tt_probe_poke_copy(activationType, &activation_type, sizeof(int)))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI get_RegistrationScope(int *registrationScope) override
    {
        if (!safe_write_range(registrationScope, sizeof(int)) || !tt_probe_poke_copy(registrationScope, &registration_scope, sizeof(int)))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI get_RegisteredTrustLevel(int *trustLevel) override
    {
        if (!safe_write_range(trustLevel, sizeof(int)) || !tt_probe_poke_copy(trustLevel, &trust_level, sizeof(int)))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI get_Attributes(void **attributes) override
    {
        if (!tt_probe_out_ptr(attributes)) return E_POINTER;
        void *res = custom_attrs;
        if (custom_attrs) custom_attrs->AddRef();
        if (!tt_probe_poke_copy(attributes, &res, sizeof(res))) {
            if (custom_attrs) custom_attrs->Release();
            return E_POINTER;
        }
        return S_OK;
    }
};

HRESULT WINAPI TT_NOSP DllServerActivatableRegTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI DllServerActivatableRegTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI DllServerActivatableRegTearOff::Release() { return owner->Release(); }
HRESULT WINAPI DllServerActivatableRegTearOff::GetIids(ULONG *count, GUID **iids) { return owner->GetIids(count, iids); }
HRESULT WINAPI DllServerActivatableRegTearOff::GetRuntimeClassName(HSTRING *name) { return owner->GetRuntimeClassName(name); }
HRESULT WINAPI DllServerActivatableRegTearOff::GetTrustLevel(int *level) { return owner->GetTrustLevel(level); }
HRESULT WINAPI DllServerActivatableRegTearOff::get_DllPath(HSTRING *dllPath)
{
    return tt_hstring_create(owner->dll_path.c_str(), dllPath);
}
HRESULT WINAPI DllServerActivatableRegTearOff::get_ThreadingType(int *threadingType)
{
    if (!safe_write_range(threadingType, sizeof(int)) || !tt_probe_poke_copy(threadingType, &owner->threading_type, sizeof(int)))
        return E_POINTER;
    return S_OK;
}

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
    IMarshal_ *stdm = nullptr;       /* CoGetStandardMarshal(nullptr): zero ref cycle on outer */
    DWORD smexflags = 0;
    AggStdMarshalTearOff marshal_iface;

    AggStdMarshalInner(tt::IUnknown *o, IMarshal_ *m, DWORD flags) : outer(o), stdm(m), smexflags(flags)
    {
        marshal_iface.owner = this;
    }
    ~AggStdMarshalInner() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<AggStdMarshalInner *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (IMarshal_ *m = self->stdm) {
                self->stdm = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(m);
            }
            retry.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(AggStdMarshalInner *self) { destroy(self); }
    [[gnu::noinline, gnu::cold]] static HRESULT WINAPI qi_marshal_cold(AggStdMarshalInner *self, void **out)
    {
        tt::IUnknown *out_unk = self->outer;
        if (!tt::com_outer_slot_ok(out_unk, 1)) return E_FAIL;
        self->AddRef();
        tt::CallRefs pin;
        pin.hold(static_cast<tt::IUnknown *>(self));
        void *res = static_cast<void *>(&self->marshal_iface);
        { tt::AppCall app; out_unk->AddRef(); }
        if (!tt_probe_poke_copy(out, &res, sizeof(res))) {
            tt_com_safe_release(out_unk);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!safe_write_range(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !safe_read_range(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_IUnknown) {
            AddRef();
            *out = static_cast<tt::IUnknown *>(this);
            return S_OK;
        }
        if (*piid == IID_IMarshal_) return qi_marshal_cold(this, out);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (r == 0) destroy_ms(this);
        return (ULONG)r;
    }
};

HRESULT WINAPI AggStdMarshalTearOff::QueryInterface(const GUID &iid, void **out)
{
    if (!tt::com_outer_slot_ok(owner->outer, 0)) {
        if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
        return E_FAIL;
    }
    tt::AppCall app;
    return owner->outer->QueryInterface(iid, out);
}
ULONG WINAPI AggStdMarshalTearOff::AddRef()
{
    if (!tt::com_outer_slot_ok(owner->outer, 1)) return 0;
    tt::AppCall app;
    return owner->outer->AddRef();
}
ULONG WINAPI AggStdMarshalTearOff::Release()
{
    if (!tt::com_outer_slot_ok(owner->outer, 2)) return 0;
    tt::AppCall app;
    return owner->outer->Release();
}
HRESULT WINAPI AggStdMarshalTearOff::GetUnmarshalClass(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, GUID *clsid)
{
    return owner->stdm->GetUnmarshalClass(iid, pv ? pv : owner->outer, ctx, pvctx, flags, clsid);
}
HRESULT WINAPI AggStdMarshalTearOff::GetMarshalSizeMax(const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags, DWORD *size)
{
    return owner->stdm->GetMarshalSizeMax(iid, pv ? pv : owner->outer, ctx, pvctx, flags, size);
}
HRESULT WINAPI AggStdMarshalTearOff::MarshalInterface(void *st, const GUID &iid, void *pv, DWORD ctx, void *pvctx, DWORD flags)
{
    return owner->stdm->MarshalInterface(st, iid, pv ? pv : owner->outer, ctx, pvctx, flags);
}
HRESULT WINAPI AggStdMarshalTearOff::UnmarshalInterface(void *st, const GUID &iid, void **out)
{
    return owner->stdm->UnmarshalInterface(st, iid, out);
}
HRESULT WINAPI AggStdMarshalTearOff::ReleaseMarshalData(void *st) { return owner->stdm->ReleaseMarshalData(st); }
HRESULT WINAPI AggStdMarshalTearOff::DisconnectObject(DWORD reserved) { return owner->stdm->DisconnectObject(reserved); }

/* ---- Deactivation Cookie COM Object (CoDeactivateObject / CoReactivateObject) ---- */

struct DeactivationCookieImpl;
static pthread_mutex_t g_cookie_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<DeactivationCookieImpl *> g_live_cookies;

struct DeactivationCookieImpl final : tt::IUnknown {
    LONG refs = 1;
    tt::IUnknown *target = nullptr;
    LONG active = 1; /* 1 = deactivated, 0 = reactivated */

    /* Adopts an already-retained target ref so operator new never runs guest AddRef(). */
    explicit DeactivationCookieImpl(tt::IUnknown *t) : target(t) {}
    static DeactivationCookieImpl *create(tt::IUnknown *t)
    {
        auto *c = new (std::nothrow) DeactivationCookieImpl(t);
        if (!c) return nullptr;
        tt::SysvScopedLock l(g_cookie_lock);
        if (!tt::try_hash_insert_probe(g_live_cookies)) {
            l.unlock();
            c->target = nullptr;
            delete c;
            return nullptr;
        }
        g_live_cookies.insert(c);
        return c;
    }
    ~DeactivationCookieImpl() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<DeactivationCookieImpl *>(p);
        if (!self) return;
        {
            tt::SysvScopedLock l(g_cookie_lock);
            g_live_cookies.erase(self);
        }
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            if (tt::IUnknown *t = self->target) {
                self->target = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(t);
            }
            retry.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(DeactivationCookieImpl *self) { destroy(self); }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_TT_DeactivationCookie_) {
            AddRef();
            void *p = static_cast<tt::IUnknown *>(this);
            if (!tt_probe_poke_copy(out, &p, sizeof(p))) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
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
        if (__builtin_expect(r == 0, 0)) destroy_ms(this);
        return (ULONG)r;
    }
};

/* ---- COM Catalog Helper Object (GetCatalogHelper: IComCatalog + IComCatalogSCM) ---- */

struct CatalogHelperImpl;

struct ComCatalogScmTearOff final : IComCatalogSCM_ {
    CatalogHelperImpl *owner = nullptr;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetClassInfo(DWORD flags, void *pUserToken, const GUID &clsid, const GUID &iid, void **ppv) override;
    HRESULT WINAPI GetApplicationInfo(void *pUserToken, const GUID &applid, const GUID &iid, void **ppv) override;
    HRESULT WINAPI GetProcessInfo(DWORD flags, void *pUserToken, const GUID &pid, const GUID &iid, void **ppv) override;
    HRESULT WINAPI GetServerGroupInfo(void *pUserToken, const GUID &sgid, const GUID &iid, void **ppv) override;
    HRESULT WINAPI GetRetQueueInfo(void *pUserToken, WCHAR *wszFormatName, const GUID &iid, void **ppv) override;
    HRESULT WINAPI GetApplicationInfoForExe(void *pUserToken, WCHAR *pwszExeName, const GUID &iid, void **ppv) override;
    HRESULT WINAPI GetTypeLibrary(void *pUserToken, const GUID &tlbid, DWORD ver_maj, DWORD ver_min, const GUID &iid, void **ppv) override;
    HRESULT WINAPI GetInterfaceInfo(void *pUserToken, const GUID &iface_iid, const GUID &iid, void **ppv) override;
    HRESULT WINAPI FlushCache(void) override;
    HRESULT WINAPI GetClassInfoFromProgId(void *pUserToken, WCHAR *wszProgID, const GUID &iid, void **ppv) override;
};

struct CatalogHelperImpl final : IComCatalog_ {
    LONG refs = 1;
    ComCatalogScmTearOff scm_tear;

    CatalogHelperImpl() { scm_tear.owner = this; }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IComCatalog_) {
            AddRef();
            void *p = static_cast<IComCatalog_ *>(this);
            if (!tt_probe_poke_copy(out, &p, sizeof(p))) { Release(); return E_POINTER; }
            return S_OK;
        }
        if (g == IID_IComCatalogSCM_) {
            AddRef();
            void *p = &scm_tear;
            if (!tt_probe_poke_copy(out, &p, sizeof(p))) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (r == 0) tt_com_delete_ms(this);
        return (ULONG)r;
    }
    HRESULT lookup_class(DWORD clsctx, const GUID &clsid, const GUID &iid, void **ppv)
    {
        if (!safe_write_range(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        if (!safe_read_range(&clsid, sizeof(GUID)) || !safe_read_range(&iid, sizeof(GUID)))
            return E_INVALIDARG;
        GUID c = clsid, ri = iid;
        auto fn = cb_api<HRESULT (WINAPI *)(const GUID *, DWORD, void *, const GUID *, void **)>("ole32", "CoGetClassObject");
        if (!fn) return REGDB_E_CLASSNOTREG_;
        return fn(&c, clsctx ? clsctx : 1u /* CLSCTX_INPROC_SERVER */, nullptr, &ri, ppv);
    }
    HRESULT lookup_progid(WCHAR *wszProgID, const GUID &iid, void **ppv)
    {
        if (!safe_write_range(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        if (!safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
        size_t len = 0;
        if (!wszProgID || !cb_peek_wlen(wszProgID, &len) || len == 0) return E_INVALIDARG;
        GUID clsid{};
        auto fn = cb_api<HRESULT (WINAPI *)(const WCHAR *, GUID *)>("ole32", "CLSIDFromProgID");
        if (!fn) return REGDB_E_CLASSNOTREG_;
        HRESULT hr = fn(wszProgID, &clsid);
        if (hr < 0) return hr;
        return lookup_class(1u, clsid, iid, ppv);
    }
    HRESULT WINAPI TT_NOSP GetClassInfo(const GUID &clsid, const GUID &iid, void **ppv) override
    {
        return lookup_class(1u, clsid, iid, ppv);
    }
    HRESULT WINAPI GetApplicationInfo(const GUID &applid, const GUID &iid, void **ppv) override
    {
        if (!safe_write_range(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        if (!safe_read_range(&applid, sizeof(GUID)) || !safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
        return REGDB_E_CLASSNOTREG_;
    }
    HRESULT WINAPI GetProcessInfo(const GUID &pid, const GUID &iid, void **ppv) override
    {
        if (!safe_write_range(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        if (!safe_read_range(&pid, sizeof(GUID)) || !safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
        return REGDB_E_CLASSNOTREG_;
    }
    HRESULT WINAPI GetServerGroupInfo(const GUID &sgid, const GUID &iid, void **ppv) override
    {
        if (!safe_write_range(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        if (!safe_read_range(&sgid, sizeof(GUID)) || !safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
        return REGDB_E_CLASSNOTREG_;
    }
    HRESULT WINAPI GetRetQueueInfo(WCHAR *wszFormatName, const GUID &iid, void **ppv) override
    {
        (void)wszFormatName;
        if (!safe_write_range(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        if (!safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
        return REGDB_E_CLASSNOTREG_;
    }
    HRESULT WINAPI GetApplicationInfoForExe(WCHAR *pwszExeName, const GUID &iid, void **ppv) override
    {
        (void)pwszExeName;
        if (!safe_write_range(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        if (!safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
        return REGDB_E_CLASSNOTREG_;
    }
    HRESULT WINAPI GetTypeLibrary(const GUID &tlbid, DWORD ver_maj, DWORD ver_min, const GUID &iid, void **ppv) override
    {
        (void)ver_maj; (void)ver_min;
        if (!safe_write_range(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        if (!safe_read_range(&tlbid, sizeof(GUID)) || !safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
        return REGDB_E_CLASSNOTREG_;
    }
    HRESULT WINAPI GetInterfaceInfo(const GUID &iface_iid, const GUID &iid, void **ppv) override
    {
        if (!safe_write_range(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        if (!safe_read_range(&iface_iid, sizeof(GUID)) || !safe_read_range(&iid, sizeof(GUID))) return E_INVALIDARG;
        return REGDB_E_CLASSNOTREG_;
    }
    HRESULT WINAPI FlushCache(void) override
    {
        return S_OK;
    }
    HRESULT WINAPI GetClassInfoFromProgId(WCHAR *wszProgID, const GUID &iid, void **ppv) override
    {
        return lookup_progid(wszProgID, iid, ppv);
    }
};

HRESULT WINAPI TT_NOSP ComCatalogScmTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI ComCatalogScmTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI ComCatalogScmTearOff::Release() { return owner->Release(); }
HRESULT WINAPI TT_NOSP ComCatalogScmTearOff::GetClassInfo(DWORD flags, void *pUserToken, const GUID &clsid, const GUID &iid, void **ppv)
{
    (void)pUserToken;
    return owner->lookup_class(flags & 0x17u ? (flags & 0x17u) : 1u, clsid, iid, ppv);
}
HRESULT WINAPI ComCatalogScmTearOff::GetApplicationInfo(void *pUserToken, const GUID &applid, const GUID &iid, void **ppv)
{
    (void)pUserToken;
    return owner->GetApplicationInfo(applid, iid, ppv);
}
HRESULT WINAPI ComCatalogScmTearOff::GetProcessInfo(DWORD flags, void *pUserToken, const GUID &pid, const GUID &iid, void **ppv)
{
    (void)flags; (void)pUserToken;
    return owner->GetProcessInfo(pid, iid, ppv);
}
HRESULT WINAPI ComCatalogScmTearOff::GetServerGroupInfo(void *pUserToken, const GUID &sgid, const GUID &iid, void **ppv)
{
    (void)pUserToken;
    return owner->GetServerGroupInfo(sgid, iid, ppv);
}
HRESULT WINAPI ComCatalogScmTearOff::GetRetQueueInfo(void *pUserToken, WCHAR *wszFormatName, const GUID &iid, void **ppv)
{
    (void)pUserToken;
    return owner->GetRetQueueInfo(wszFormatName, iid, ppv);
}
HRESULT WINAPI ComCatalogScmTearOff::GetApplicationInfoForExe(void *pUserToken, WCHAR *pwszExeName, const GUID &iid, void **ppv)
{
    (void)pUserToken;
    return owner->GetApplicationInfoForExe(pwszExeName, iid, ppv);
}
HRESULT WINAPI ComCatalogScmTearOff::GetTypeLibrary(void *pUserToken, const GUID &tlbid, DWORD ver_maj, DWORD ver_min, const GUID &iid, void **ppv)
{
    (void)pUserToken;
    return owner->GetTypeLibrary(tlbid, ver_maj, ver_min, iid, ppv);
}
HRESULT WINAPI ComCatalogScmTearOff::GetInterfaceInfo(void *pUserToken, const GUID &iface_iid, const GUID &iid, void **ppv)
{
    (void)pUserToken;
    return owner->GetInterfaceInfo(iface_iid, iid, ppv);
}
HRESULT WINAPI ComCatalogScmTearOff::FlushCache(void) { return owner->FlushCache(); }
HRESULT WINAPI ComCatalogScmTearOff::GetClassInfoFromProgId(void *pUserToken, WCHAR *wszProgID, const GUID &iid, void **ppv)
{
    (void)pUserToken;
    return owner->lookup_progid(wszProgID, iid, ppv);
}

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
    alignas(8) uint64_t frames_addr;  /* guest address of frames[] */
    uintptr_t frames[32];
};

struct CapturedErrorHeader {
    uint32_t magic;
    uint32_t version;
    HRESULT hr;
    uint32_t frame_count;
    uint32_t reserved;
    alignas(8) uint64_t frames_addr;
};
static_assert(sizeof(CapturedErrorHeader) == 32 && offsetof(CapturedErrorHeader, frames_addr) == 24, "CapturedErrorHeader cross-arch layout");
static_assert(offsetof(CapturedErrorBlock, frames) == sizeof(CapturedErrorHeader), "CapturedErrorHeader layout");

struct CancelEntry {
    tt::IUnknown *obj;
    uint64_t id;
    uintptr_t pin_id = 0;
    int in_use = 0;
    bool popped = false;
    bool canceled = false;
    ULONG timeout = 0;
};

struct ThreadCancelState {
    std::vector<CancelEntry> stack;
    HRESULT dcom_hr = S_OK;
};

struct VrfThreadState {
    uint32_t magic;
    DWORD tid;
    int32_t apartment;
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
    uint64_t gen;
};

struct CLIPDATA_PV {
    ULONG cbSize;
    LONG ulClipFmt;
    BYTE *pClipData;
};

struct PV_ {
    USHORT vt, r1, r2, r3;
    union {
        char cVal; BYTE bVal; short iVal; USHORT uiVal; LONG lVal; ULONG ulVal; int64_t hVal; uint64_t uhVal;
        float fltVal; double dblVal; char *pszVal; WCHAR *pwszVal; GUID *puuid; CLIPDATA_PV *pclipdata; void *punk; void *parray;
        struct { ULONG n; void *p; } ca;
        struct { ULONG cb; BYTE *p; } blob;
    };
};
static_assert(sizeof(PV_) == (TT_64 ? 24 : 16), "PROPVARIANT layout");

pthread_mutex_t g_state_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uint64_t, CapturedErrorBlock *> g_thread_err_ctx;
std::unordered_map<uint64_t, ThreadCancelState> g_cancel_threads;
std::unordered_map<uint64_t, std::vector<tt::IUnknown *>> g_service_domains;
uint32_t g_thread_state_live = 0;

void sync_thread_state_live_locked()
{
    uint32_t live = (!g_thread_err_ctx.empty() || !g_cancel_threads.empty() ||
                     !g_service_domains.empty()) ? 1u : 0u;
    __atomic_store_n(&g_thread_state_live, live, __ATOMIC_RELEASE);
}
std::unordered_set<void *> g_live_vrf_states;
std::vector<std::u16string> g_remote_bindings;
std::unordered_map<std::u16string, GUID> g_ole1_clsids;
std::vector<FuncDescAllocRecord> g_funcdesc_allocs;
uint64_t g_funcdesc_gen = 0;
std::vector<tt::IUnknown *> g_context_objects;

GUID g_process_id{};
bool g_process_id_init = false;
volatile LONG g_server_retired = 0;
volatile ULONG_PTR g_tracing_flags = 0;
volatile DWORD g_cleanup_flags = 0;
volatile LONG g_failed_delegate_count = 0;
volatile LONG g_cap_failure_count = 0;
uint64_t g_next_cancel_id = 1;
uintptr_t g_next_cancel_pin = 1;

static uint64_t serial_for_tid(DWORD tid)
{
    if (!tid || tid == current_tid()) return tt_issuer();
    uint64_t s = 0;
    tt::SysvScopedRdLock rlk(tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next) {
        if (t->tid == tt_linux_id(tid)) { s = t->serial; break; }
    }
    return s;
}

static uint64_t serial_for_teb(uintptr_t teb_addr)
{
    if (!teb_addr) return 0;
    if (tt_thread_has_teb() && (uintptr_t)tt_teb() == teb_addr) return tt_issuer();
    uint64_t s = 0;
    tt::SysvScopedRdLock rlk(tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next) {
        if ((uintptr_t)t->teb == teb_addr) { s = t->serial; break; }
    }
    return s;
}

void maybe_prune_cancel_thread_locked(uint64_t serial)
{
    auto it = g_cancel_threads.find(serial);
    if (it != g_cancel_threads.end() && it->second.stack.empty() && it->second.dcom_hr == S_OK) {
        g_cancel_threads.erase(it);
    }
    sync_thread_state_live_locked();
}

void maybe_prune_service_domain_locked(uint64_t serial)
{
    auto it = g_service_domains.find(serial);
    if (it != g_service_domains.end() && it->second.empty()) {
        g_service_domains.erase(it);
    }
    sync_thread_state_live_locked();
}

static void unpin_cancel_count_only(void *p)
{
    uintptr_t pin_id = (uintptr_t)p;
    if (!pin_id) return;
    tt_mutex_lock_plain(&g_state_lock);
    for (auto it = g_cancel_threads.begin(); it != g_cancel_threads.end(); ++it) {
        auto &st = it->second.stack;
        for (size_t i = 0; i < st.size(); i++) {
            if (st[i].pin_id != pin_id) continue;
            if (st[i].in_use > 0) st[i].in_use--;
            tt_mutex_unlock_plain(&g_state_lock);
            return;
        }
    }
    tt_mutex_unlock_plain(&g_state_lock);
}

static void drain_popped_cancel(void *p)
{
    uintptr_t pin_id = (uintptr_t)p;
    if (!pin_id) return;
    tt::IUnknown *drop = nullptr;
    {
        tt::SysvScopedLock l(g_state_lock);
        for (auto it = g_cancel_threads.begin(); it != g_cancel_threads.end(); ++it) {
            auto &st = it->second.stack;
            bool found = false;
            for (size_t i = 0; i < st.size(); i++) {
                if (st[i].pin_id != pin_id) continue;
                if (st[i].in_use == 0 && st[i].popped) {
                    drop = st[i].obj;
                    st.erase(st.begin() + (long)i);
                }
                found = true;
                break;
            }
            if (found) {
                maybe_prune_cancel_thread_locked(it->first);
                break;
            }
        }
    }
    if (drop) tt_com_safe_release(drop);
}

/* Returns an AddRef'd pointer to the top live cancel object on serial (0 locks held on return). */
tt::IUnknown *acquire_top_cancel_obj(uint64_t serial, uint64_t *out_id, bool *out_entry_canceled)
{
    tt::IUnknown *obj = nullptr;
    uint64_t id = 0;
    uintptr_t pin_id = 0;
    bool canceled = false;
    if (out_id) *out_id = 0;
    if (out_entry_canceled) *out_entry_canceled = false;
    if (!serial) return nullptr;
    tt::CallRefs refs;
    tt::UnwindUndo pin_undo(nullptr, unpin_cancel_count_only, /*at_end=*/true);
    {
        tt::SysvScopedLock l(g_state_lock);
        auto it = g_cancel_threads.find(serial);
        if (it != g_cancel_threads.end()) {
            auto &st = it->second.stack;
            for (size_t i = st.size(); i > 0; i--) {
                if (!st[i - 1].popped) {
                    st[i - 1].in_use++;
                    obj = st[i - 1].obj;
                    id = st[i - 1].id;
                    pin_id = st[i - 1].pin_id;
                    canceled = st[i - 1].canceled;
                    pin_undo.held((void *)(uintptr_t)pin_id);
                    break;
                }
            }
        }
    }
    if (!obj) return nullptr;
    if (out_id) *out_id = id;
    if (out_entry_canceled) *out_entry_canceled = canceled;
    refs.hold((void *)(uintptr_t)pin_id, drain_popped_cancel);
    { tt::AppCall app; obj->AddRef(); }
    {
        tt::SysvScopedLock l(g_state_lock);
        auto it = g_cancel_threads.find(serial);
        if (it != g_cancel_threads.end()) {
            auto &st = it->second.stack;
            for (size_t i = 0; i < st.size(); i++) {
                if (st[i].pin_id == pin_id) {
                    if (st[i].in_use > 0) st[i].in_use--;
                    break;
                }
            }
        }
        pin_undo.end();
    }
    refs.undo((void *)(uintptr_t)pin_id);
    return obj;
}

uint32_t live_cancel_depth_locked(uint64_t serial)
{
    auto it = g_cancel_threads.find(serial);
    if (it == g_cancel_threads.end()) return 0;
    uint32_t n = 0;
    for (const auto &e : it->second.stack) if (!e.popped) n++;
    return n;
}

bool valid_inspect_machine(USHORT machine)
{
#if TT_64
    return machine == IMAGE_FILE_MACHINE_AMD64_ ||
           machine == IMAGE_FILE_MACHINE_I386_  ||
           machine == IMAGE_FILE_MACHINE_ARM_   ||
           machine == IMAGE_FILE_MACHINE_ARMNT_ ||
           machine == IMAGE_FILE_MACHINE_ARM64_;
#else
    /* 32-bit WindowsInspectString / RoInspect* only supports 32-bit target machines */
    return machine == IMAGE_FILE_MACHINE_I386_  ||
           machine == IMAGE_FILE_MACHINE_ARM_   ||
           machine == IMAGE_FILE_MACHINE_ARMNT_;
#endif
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
    GUID res{};
    bool have = false;
    {
        tt::SysvScopedLock l(g_state_lock);
        if (g_process_id_init) {
            res = g_process_id;
            have = true;
        }
    }
    if (have) { *out = res; return; }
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
    {
        tt::SysvScopedLock l(g_state_lock);
        if (!g_process_id_init) {
            g_process_id = gen;
            g_process_id_init = true;
        }
        res = g_process_id;
    }
    *out = res;
}

bool same_com_identity(tt::IUnknown *a, tt::IUnknown *b)
{
    if (a == b) return true;
    if (!a || !b) return false;
    void *ia = nullptr, *ib = nullptr;
    HRESULT ha, hb;
    tt::CallRefs refs;
    GUID giid_unk = IID_IUnknown;
    { tt::AppCall app; ha = a->QueryInterface(giid_unk, &ia); }
    if (ha >= 0 && probe_com_obj(ia)) refs.hold(ia, [](void *p) { tt_com_safe_release(p); });
    { tt::AppCall app; hb = b->QueryInterface(giid_unk, &ib); }
    if (hb >= 0 && probe_com_obj(ib)) refs.hold(ib, [](void *p) { tt_com_safe_release(p); });
    return (ha >= 0 && hb >= 0 && ia == ib);
}

/* ---- Hardened cycle-safe iterative PROPVARIANT clearer (for FreePropVariantArrayWorker) ---- */

size_t pv_elem_size(USHORT vt)
{
    switch (vt) {
    case 16 /* VT_I1 */: case 17 /* VT_UI1 */: return 1;
    case 2 /* VT_I2 */: case 18 /* VT_UI2 */: case 11 /* VT_BOOL */: return 2;
    case 3 /* VT_I4 */: case 19 /* VT_UI4 */: case 4 /* VT_R4 */: case 10 /* VT_ERROR */:
    case 22 /* VT_INT */: case 23 /* VT_UINT */: case 25 /* VT_HRESULT */: return 4;
    case 20 /* VT_I8 */: case 21 /* VT_UI8 */: case 5 /* VT_R8 */: case 6 /* VT_CY */:
    case 7 /* VT_DATE */: case 64 /* VT_FILETIME */: return 8;
    case 72 /* VT_CLSID */: return sizeof(GUID);
    case 30 /* VT_LPSTR */: case 31 /* VT_LPWSTR */: case 8 /* VT_BSTR */: return sizeof(void *);
    case 71 /* VT_CF */: return sizeof(CLIPDATA_PV);
    case 12 /* VT_VARIANT */: return sizeof(PV_);
    default: return 0;
    }
}

void pv_safe_co_free(void *p)
{
    if (!p) return;
    NTSTATUS st = 0;
    if (!tt_probe_read_range(p, 1, &st)) return;
    tt_CoTaskMemFree(p);
}

void pv_safe_bstr_free(WCHAR *b)
{
    if (!b) return;
    NTSTATUS st = 0;
    if (!tt_probe_read_range(b, sizeof(WCHAR), &st)) return;
    tt_SysFreeString(b);
}

HRESULT pv_clear_safe(PV_ *root)
{
    if (!root) return S_OK;

    struct Frame {
        uintptr_t pv_addr;
        void *buf;
        ULONG count;
        ULONG next_idx;
    };
    struct State {
        std::vector<Frame> frames;
        std::set<uintptr_t> active;
    };
    tt::Box<State> st_box;
    if (!st_box) return E_OUTOFMEMORY;

    HRESULT ret = S_OK;
    auto record_err = [&](HRESULT hr) {
        if (hr < 0 && ret >= 0) ret = hr;
    };

    auto overlaps_active = [&](uintptr_t lo, uintptr_t hi) -> bool {
        uintptr_t search_lo = (lo >= sizeof(PV_)) ? (lo - sizeof(PV_) + 1u) : 0u;
        auto it = st_box->active.lower_bound(search_lo);
        return it != st_box->active.end() && *it < hi;
    };

    auto process_one = [&](PV_ *p) {
        if (!p) return;
        uintptr_t p_lo = (uintptr_t)p;
        if (st_box->active.find(p_lo) != st_box->active.end()) {
            record_err(DISP_E_BADVARTYPE_);
            return;
        }
        NTSTATUS st = 0;
        if (!tt_probe_write_range(p, sizeof(PV_), &st)) {
            record_err(E_INVALIDARG);
            return;
        }

        PV_ cur{};
        memcpy(&cur, p, sizeof(cur));
        memset(p, 0, sizeof(PV_)); /* Clear caller slot before guest Release/SafeArrayDestroy (SEH/re-entry UAF guard) */
        USHORT vt = cur.vt;
        if ((vt & 0x2000u /* VT_ARRAY */) && (vt & 0x1000u /* VT_VECTOR */)) {
            record_err(DISP_E_BADVARTYPE_);
            return;
        }

        if (vt & 0x1000u /* VT_VECTOR */) {
            USHORT base = (USHORT)(vt & ~0x1000u);
            size_t es = pv_elem_size(base);
            if (!es) {
                record_err(DISP_E_BADVARTYPE_);
                return;
            }
            if (cur.ca.n > 0) {
                if (!cur.ca.p || (size_t)cur.ca.n > SIZE_MAX / es) {
                    record_err(E_INVALIDARG);
                    return;
                }
                size_t total = (size_t)cur.ca.n * es;
                if (!tt_probe_write_range(cur.ca.p, total, &st)) {
                    record_err(E_INVALIDARG);
                    return;
                }
                /* Reject cyclic/overlapping vector buffers that alias p or any active ancestor PROPVARIANT
                 * (prevents both infinite loops and calling CoTaskMemFree on a stack/parent PROPVARIANT) */
                uintptr_t v_lo = (uintptr_t)cur.ca.p;
                uintptr_t v_hi = v_lo + total;
                uintptr_t p_hi = p_lo + sizeof(PV_);
                if ((v_lo < p_hi && p_lo < v_hi) || overlaps_active(v_lo, v_hi)) {
                    record_err(DISP_E_BADVARTYPE_);
                    return;
                }
                if (base == 12 /* VT_VARIANT */) {
                    if (!tt::try_vec_grow(st_box->frames, st_box->frames.size() + 1) ||
                        !tt::try_alloc_probe(sizeof(uintptr_t) + 64u)) {
                        record_err(E_OUTOFMEMORY);
                        return;
                    }
                    st_box->active.insert(p_lo);
                    st_box->frames.push_back({ p_lo, cur.ca.p, cur.ca.n, 0u });
                    return;
                }
                for (ULONG i = 0; i < cur.ca.n; i++) {
                    uint8_t *elem = (uint8_t *)cur.ca.p + (size_t)i * es;
                    if (base == 30 /* VT_LPSTR */ || base == 31 /* VT_LPWSTR */) {
                        void *sp = nullptr;
                        memcpy(&sp, elem, sizeof(sp));
                        pv_safe_co_free(sp);
                    } else if (base == 8 /* VT_BSTR */) {
                        WCHAR *bp = nullptr;
                        memcpy(&bp, elem, sizeof(bp));
                        pv_safe_bstr_free(bp);
                    } else if (base == 71 /* VT_CF */) {
                        CLIPDATA_PV cd{};
                        memcpy(&cd, elem, sizeof(cd));
                        pv_safe_co_free(cd.pClipData);
                    }
                }
                pv_safe_co_free(cur.ca.p);
            } else if (cur.ca.p) {
                pv_safe_co_free(cur.ca.p);
            }
        } else if ((vt & 0x2000u /* VT_ARRAY */) && !(vt & 0x4000u /* VT_BYREF */)) {
            if (cur.parray) {
                if (!tt_probe_read_range(cur.parray, sizeof(void *), &st)) {
                    record_err(E_INVALIDARG);
                    return;
                }
                auto sa_fn = cb_api<HRESULT (WINAPI *)(void *)>("oleaut32", "SafeArrayDestroy");
                if (sa_fn) {
                    HRESULT shr = sa_fn(cur.parray);
                    if (shr < 0) record_err(shr);
                }
            }
        } else {
            switch (vt) {
            case 30 /* VT_LPSTR */:
            case 31 /* VT_LPWSTR */:
                pv_safe_co_free(cur.pszVal);
                break;
            case 8 /* VT_BSTR */:
                pv_safe_bstr_free(cur.pwszVal);
                break;
            case 72 /* VT_CLSID */:
                pv_safe_co_free(cur.puuid);
                break;
            case 65 /* VT_BLOB */:
            case 70 /* VT_BLOB_OBJECT */:
                pv_safe_co_free(cur.blob.p);
                break;
            case 71 /* VT_CF */:
                if (cur.pclipdata) {
                    CLIPDATA_PV cd{};
                    if (tt_probe_read_val(cur.pclipdata, &cd, &st)) {
                        pv_safe_co_free(cd.pClipData);
                        pv_safe_co_free(cur.pclipdata);
                    } else {
                        record_err(E_INVALIDARG);
                    }
                }
                break;
            case 13 /* VT_UNKNOWN */:
            case 9  /* VT_DISPATCH */:
            case 66 /* VT_STREAM */:
            case 67 /* VT_STORAGE */:
            case 68 /* VT_STREAMED_OBJECT */:
            case 69 /* VT_STORED_OBJECT */:
                if (cur.punk) {
                    if (probe_com_obj(cur.punk)) { tt::AppCall app; ((tt::IUnknown *)cur.punk)->Release(); }
                    else record_err(E_INVALIDARG);
                }
                break;
            case 0 /* VT_EMPTY */: case 1 /* VT_NULL */:
            case 16 /* VT_I1 */: case 17 /* VT_UI1 */:
            case 2 /* VT_I2 */: case 18 /* VT_UI2 */: case 11 /* VT_BOOL */:
            case 3 /* VT_I4 */: case 19 /* VT_UI4 */: case 4 /* VT_R4 */:
            case 10 /* VT_ERROR */: case 22 /* VT_INT */: case 23 /* VT_UINT */:
            case 20 /* VT_I8 */: case 21 /* VT_UI8 */: case 5 /* VT_R8 */:
            case 6 /* VT_CY */: case 7 /* VT_DATE */: case 64 /* VT_FILETIME */:
            case 14 /* VT_DECIMAL */: case 25 /* VT_HRESULT */:
                break;
            default:
                if (!(vt & 0x4000u /* VT_BYREF */)) record_err(DISP_E_BADVARTYPE_);
                break;
            }
        }
    };

    process_one(root);
    while (!st_box->frames.empty()) {
        Frame &top = st_box->frames.back();
        if (top.next_idx < top.count) {
            PV_ *elem = (PV_ *)((uint8_t *)top.buf + (size_t)top.next_idx * sizeof(PV_));
            top.next_idx++;
            process_one(elem);
        } else {
            uintptr_t addr = top.pv_addr;
            void *buf = top.buf;
            st_box->frames.pop_back();
            st_box->active.erase(addr);
            pv_safe_co_free(buf);
        }
    }

    return ret;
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

    /* Capture live return-address frames directly into guest-heap blk->frames */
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

    uint64_t serial = tt_issuer();
    CapturedErrorBlock *old_blk = nullptr;
    {
        tt::SysvScopedLock l(g_state_lock);
        auto it = g_thread_err_ctx.find(serial);
        if (it != g_thread_err_ctx.end()) {
            old_blk = it->second;
            it->second = blk;
        } else {
            if (!tt::try_hash_insert_probe(g_thread_err_ctx)) {
                l.unlock();
                tt_heap_free(blk);
                return E_OUTOFMEMORY;
            }
            g_thread_err_ctx.emplace(serial, blk);
        }
        sync_thread_state_live_locked();
    }
    if (old_blk) tt_heap_free(old_blk);
    return S_OK;
}

static WINAPI void tt_RoClearError(void)
{
    /* Clear thread error slot without initializing COM or creating OLE TLS */
    tt_ole_errorinfo_clear(true);
    uint64_t serial = tt_issuer();
    CapturedErrorBlock *old_blk = nullptr;
    {
        tt::SysvScopedLock l(g_state_lock);
        auto it = g_thread_err_ctx.find(serial);
        if (it != g_thread_err_ctx.end()) {
            old_blk = it->second;
            g_thread_err_ctx.erase(it);
            sync_thread_state_live_locked();
        }
    }
    if (old_blk) tt_heap_free(old_blk);
}

static WINAPI TT_NOSP void tt_RoFailFastWithErrorContextInternal(HRESULT hr, ULONG cStowedExceptions, void *aStowedExceptionPointers)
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
    void *zero_out = nullptr;
    if (!activatableClassRegistration || !tt_probe_poke_copy(activatableClassRegistration, &zero_out, sizeof zero_out))
        return E_POINTER;

    const WCHAR *raw = nullptr;
    uint32_t len = 0;
    if (!activatableClassId || !probe_hstring(activatableClassId, &raw, &len) || len == 0 || !raw)
        return E_INVALIDARG;

    std::u16string cname((const char16_t *)raw, len);
    std::u16string dll_path = u"combase.dll";
    int act_type = 0;
    int reg_scope = 0;
    int trust_level = 0;
    int threading_type = 0;
    bool found = false;

    /* 1. Try active factories (RoRegisterActivationFactories + builtin TT_WINRT_CLASS) */
    auto get_fac = cb_api<HRESULT (WINAPI *)(HSTRING, const GUID *, void **)>("combase", "RoGetActivationFactory");
    if (get_fac) {
        void *fac = nullptr;
        HRESULT hr = get_fac(activatableClassId, &IID_IActivationFactory, &fac);
        if (hr >= 0 && fac) {
            tt_com_safe_release(fac);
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
                DWORD cb = 0, type = 0;
                LONG qrc = reg_qval(hk, (const WCHAR *)u"DllPath", nullptr, &type, nullptr, &cb);
                if (qrc == 0 && (type == 1 || type == 2) && cb >= sizeof(WCHAR)) {
                    std::vector<WCHAR> pbuf;
                    for (int tries = 0; tries < 4; tries++) {
                        size_t nw = (size_t)cb / sizeof(WCHAR) + 1u;
                        size_t qbytes = 0;
                        if (!tt::checked_mul(nw, sizeof(WCHAR), &qbytes) || qbytes > UINT32_MAX ||
                            !tt::try_vec_grow(pbuf, nw))
                            break;
                        pbuf.assign(nw, 0);
                        DWORD qcb = (DWORD)qbytes;
                        qrc = reg_qval(hk, (const WCHAR *)u"DllPath", nullptr, &type, (BYTE *)pbuf.data(), &qcb);
                        if (qrc == 234 /* ERROR_MORE_DATA */ && qcb > cb) { cb = qcb; continue; }
                        if (qrc == 0 && (type == 1 || type == 2) && qcb >= sizeof(WCHAR)) {
                            size_t n = qcb / sizeof(WCHAR);
                            if (n > pbuf.size()) n = pbuf.size();
                            while (n && pbuf[n - 1] == 0) n--;
                            if (n && tt::try_str_reset_resize(dll_path, n))
                                memcpy(&dll_path[0], pbuf.data(), n * sizeof(char16_t));
                        }
                        break;
                    }
                }
                DWORD dw = 0;
                cb = sizeof(dw);
                if (reg_qval(hk, (const WCHAR *)u"ActivationType", nullptr, &type, (BYTE *)&dw, &cb) == 0 && type == 4)
                    act_type = (int)dw;
                cb = sizeof(dw);
                if (reg_qval(hk, (const WCHAR *)u"TrustLevel", nullptr, &type, (BYTE *)&dw, &cb) == 0 && type == 4)
                    trust_level = (int)dw;
                cb = sizeof(dw);
                if (reg_qval(hk, (const WCHAR *)u"Threading", nullptr, &type, (BYTE *)&dw, &cb) == 0 && type == 4)
                    threading_type = (int)dw;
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
    obj->threading_type = threading_type;
    void *reg_ptr = static_cast<IActivatableClassRegistration_ *>(obj);
    if (!tt_probe_poke_copy(activatableClassRegistration, &reg_ptr, sizeof reg_ptr)) {
        obj->Release();
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_RoGetMatchingRestrictedErrorInfo(HRESULT hrIn, void **ppRestrictedErrorInfo)
{
    NTSTATUS st = 0;
    if (!ppRestrictedErrorInfo || !tt_probe_write_range(ppRestrictedErrorInfo, sizeof(void *), &st))
        return E_POINTER;
    *ppRestrictedErrorInfo = nullptr;

    auto get_rei = cb_api<HRESULT (WINAPI *)(IRestrictedErrorInfo_ **)>("combase", "GetRestrictedErrorInfo");
    auto set_rei = cb_api<HRESULT (WINAPI *)(IRestrictedErrorInfo_ *)>("combase", "SetRestrictedErrorInfo");
    if (get_rei) {
        IRestrictedErrorInfo_ *cur = nullptr;
        if (get_rei(&cur) == S_OK && cur) {
            if (!tt_probe_com_iface(cur, 5, true)) {
                tt_com_safe_release(cur);
            } else {
                tt::UnwindUndo cur_undo(cur, [](void *p) { tt_com_safe_release(p); });
                BSTR d = nullptr, r = nullptr, sid = nullptr;
                HRESULT cur_hr = S_OK;
                HRESULT qh;
                { tt::AppCall app; qh = cur->GetErrorDetails(&d, &cur_hr, &r, &sid); }
                if (qh >= 0) {
                    tt_SysFreeString(d); tt_SysFreeString(r); tt_SysFreeString(sid);
                    if (cur_hr == hrIn) {
                        /* Preserve the matching error info in the thread slot (SetRestrictedErrorInfo AddRefs) */
                        if (set_rei) set_rei(cur);
                        if (!tt_poke(ppRestrictedErrorInfo, static_cast<void *>(cur))) {
                            cur_undo.end();
                            tt_com_safe_release(cur);
                            return E_POINTER;
                        }
                        cur_undo.end();
                        return S_OK;
                    }
                }
                cur_undo.end();
                tt_com_safe_release(cur);
            }
        }
    }

    MatchingRestrictedError *e = new (std::nothrow) MatchingRestrictedError();
    if (!e) return E_OUTOFMEMORY;
    e->hr = hrIn;
    e->desc = format_hr_desc(hrIn);
    e->restricted = e->desc;
    register_ref_error(e);

    /* Originate into the thread error slot so subsequent queries observe the matching error */
    if (set_rei) set_rei(&e->tear);

    HRESULT hr = e->QueryInterface(IID_IRestrictedErrorInfo_, ppRestrictedErrorInfo);
    e->Release();
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_RoInspectCapturedStackBackTrace(UINT_PTR targetErrorInfoAddress, USHORT machine,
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
    tt::UnwindUndo hdr_undo(hdr, [](void *p) { tt_heap_free(p); });
    HRESULT hr;
    { tt::AppCall app; hr = readMemoryCallback(context, targetErrorInfoAddress, (UINT32)sizeof(*hdr), (BYTE *)hdr); }
    CapturedErrorHeader local_hdr = *hdr;
    hdr_undo.end();
    tt_heap_free(hdr);
    if (hr < 0) return hr;
    if (local_hdr.magic != CAPTURED_ERR_MAGIC || local_hdr.frame_count > 32u) return E_INVALIDARG;
#if !TT_64
    if (local_hdr.frames_addr > 0xFFFFFFFFull) return E_INVALIDARG;
#endif
    if (!tt_poke(frameCount, local_hdr.frame_count)) return E_INVALIDARG;
    if (!tt_poke(targetBackTraceAddress, (UINT_PTR)local_hdr.frames_addr)) {
        tt_poke(frameCount, (UINT32)0);
        return E_INVALIDARG;
    }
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
    tt::UnwindUndo scratch_undo(scratch, [](void *p) { tt_heap_free(p); });
    HRESULT hr;
    { tt::AppCall app; hr = readMemoryCallback(context, targetTebAddress + ole_off, ptr_sz, scratch); }
    if (hr < 0) { scratch_undo.end(); tt_heap_free(scratch); return hr; }

    uint64_t target_serial = serial_for_teb((uintptr_t)targetTebAddress);
    CapturedErrorBlock *blk = nullptr;
    if (target_serial) {
        tt::SysvScopedLock l(g_state_lock);
        auto it = g_thread_err_ctx.find(target_serial);
        if (it != g_thread_err_ctx.end()) blk = it->second;
    }
    if (!blk) { scratch_undo.end(); tt_heap_free(scratch); return E_FAIL; }

    { tt::AppCall app; hr = readMemoryCallback(context, (UINT_PTR)blk, sizeof(uint32_t), scratch); }
    uint32_t magic = 0;
    if (hr >= 0) memcpy(&magic, scratch, sizeof(magic));
    scratch_undo.end();
    tt_heap_free(scratch);
    if (hr < 0) return hr;
    if (magic != CAPTURED_ERR_MAGIC) return E_FAIL;

    if (!tt_poke(targetErrorInfoAddress, (UINT_PTR)blk)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_RoReportCapabilityCheckFailure(HRESULT error, UINT32 cchMax, const WCHAR *message, const WCHAR *capabilityName)
{
    if (error >= 0) return E_INVALIDARG;

    std::u16string msg_u16;
    if (message) {
        if (cchMax) {
            size_t len = 0;
            /* tt_safe_wcsnlen honors caller-supplied cchMax (with or without trailing NUL within cchMax) */
            if (!tt_safe_wcsnlen(message, (size_t)cchMax, &len) || !tt_peek_guest_wstr_n(message, len, msg_u16))
                return E_INVALIDARG;
        } else if (!tt_peek_guest_wstr(message, msg_u16)) {
            return E_INVALIDARG;
        }
    }

    std::u16string cap_u16;
    if (capabilityName && !tt_peek_guest_wstr(capabilityName, cap_u16))
        return E_INVALIDARG;

    MatchingRestrictedError *e = new (std::nothrow) MatchingRestrictedError();
    if (!e) return E_OUTOFMEMORY;
    e->hr = error;
    e->desc = format_hr_desc(error);
    e->restricted = msg_u16.empty() ? e->desc : msg_u16;
    e->capability_sid = cap_u16;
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

    std::u16string key;
    if (!reference || !tt_peek_guest_wstr(reference, key) || key.empty())
        return E_INVALIDARG;
    MatchingRestrictedError *e = lookup_ref_error(key);
    if (!e) return E_INVALIDARG;

    HRESULT hr = e->QueryInterface(IID_IRestrictedErrorInfo_, ppRestrictedErrorInfo);
    e->Release();
    return hr;
}

/* ================================================================== 2. WinRT Strings & Error Propagation (3) */

static WINAPI TT_NOSP BOOL tt_IsErrorPropagationEnabled(void)
{
    /* Win11 26100: unpackaged Win32 desktop processes return FALSE */
    auto pkg_fn = cb_api<LONG (WINAPI *)(UINT32 *, WCHAR *)>("kernelbase", "GetCurrentPackageFullName");
    UINT32 plen = 0;
    if (!pkg_fn) return FALSE;
    LONG pr = pkg_fn(&plen, nullptr);
    if (pr != 0 && pr != 122 /* ERROR_INSUFFICIENT_BUFFER */) return FALSE;
    uint32_t flags = 0;
    auto fn = cb_api<HRESULT (WINAPI *)(uint32_t *)>("combase", "RoGetErrorReportingFlags");
    if (fn && fn(&flags) == S_OK) {
        return (flags & 0x8u /* RO_ERROR_REPORTING_SUPPRESSSETERRORINFO */) ? FALSE : TRUE;
    }
    return TRUE;
}

static WINAPI TT_NOSP HRESULT tt_WindowsInspectString(UINT_PTR targetHString, USHORT machine,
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
    tt::UnwindUndo raw_undo(raw, [](void *p) { tt_heap_free(p); });
    HRESULT hr;
    { tt::AppCall app; hr = callback(context, targetHString, hdr_sz, raw); }
    BYTE local_raw[24];
    memcpy(local_raw, raw, 24);
    raw_undo.end();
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
    if (slen > 0x7FFFFFF0u / sizeof(WCHAR) || (slen > 0 && buf_addr == 0))
        return E_INVALIDARG;
#if !TT_64
    if (buf_addr > 0xFFFFFFFFull) return E_INVALIDARG;
#endif
    if (!tt_poke(length, slen)) return E_INVALIDARG;
    if (!tt_poke(targetStringAddress, (UINT_PTR)buf_addr)) {
        tt_poke(length, (UINT32)0);
        return E_INVALIDARG;
    }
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

    auto create_fn = cb_api<HRESULT (WINAPI *)(const WCHAR *, uint32_t, HSTRING *)>("combase", "WindowsCreateString");
    if (!create_fn) return E_FAIL;

    /* Fast path when needle is longer than haystack: no match possible (avoids unsigned slen - oldlen underflow) */
    if (oldlen > slen) {
        HSTRING res = nullptr;
        HRESULT hr = create_fn(sp, slen, &res);
        if (hr >= 0) *newString = res;
        return hr;
    }

    constexpr size_t MAX_HSTR_CHARS = 0x7FFFFFF0u / sizeof(WCHAR);
    const uint32_t limit = slen - oldlen;

    /* Pass 1: exact output length with overflow checks */
    size_t out_len = 0;
    for (uint32_t i = 0; i < slen; ) {
        if (i <= limit && memcmp(sp + i, oldp, (size_t)oldlen * sizeof(WCHAR)) == 0) {
            if ((size_t)replen > MAX_HSTR_CHARS - out_len) return E_OUTOFMEMORY;
            out_len += replen;
            i += oldlen;
        } else {
            if (1u > MAX_HSTR_CHARS - out_len) return E_OUTOFMEMORY;
            out_len++;
            i++;
        }
    }
    if (out_len == 0) return S_OK;
    if (out_len > SIZE_MAX / sizeof(WCHAR)) return E_OUTOFMEMORY;

    /* Checked allocation (never aborts under -fno-exceptions) */
    WCHAR *buf = (WCHAR *)malloc(out_len * sizeof(WCHAR));
    if (!buf) return E_OUTOFMEMORY;

    /* Pass 2: populate output buffer */
    size_t pos = 0;
    for (uint32_t i = 0; i < slen; ) {
        if (i <= limit && memcmp(sp + i, oldp, (size_t)oldlen * sizeof(WCHAR)) == 0) {
            if (replen) {
                memcpy(buf + pos, repp, (size_t)replen * sizeof(WCHAR));
                pos += replen;
            }
            i += oldlen;
        } else {
            buf[pos++] = sp[i++];
        }
    }

    HSTRING res = nullptr;
    HRESULT hr = create_fn(buf, (uint32_t)out_len, &res);
    free(buf);
    if (hr >= 0) *newString = res;
    return hr;
}

/* ================================================================== 3. COM Call Cancellation, Marshaling, Security & Context (10) */

static WINAPI TT_NOSP HRESULT tt_CoAllowUnmarshalerCLSID(const GUID *clsid)
{
    NTSTATUS st = 0;
    GUID g{};
    if (!clsid || !tt_probe_read_val(clsid, &g, &st)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_CoSetCancelObject(tt::IUnknown *pUnk)
{
    uint64_t serial = tt_issuer();
    if (pUnk) {
        if (!probe_com_obj(pUnk)) return E_INVALIDARG;
        { tt::AppCall app; pUnk->AddRef(); }
        uint64_t id = __atomic_fetch_add(&g_next_cancel_id, 1, __ATOMIC_RELAXED);
        {
            tt::SysvScopedLock l(g_state_lock);
            auto it = g_cancel_threads.find(serial);
            if (it == g_cancel_threads.end()) {
                if (!tt::try_hash_insert_probe(g_cancel_threads)) {
                    l.unlock();
                    tt::com_release_safe(pUnk);
                    return E_OUTOFMEMORY;
                }
                it = g_cancel_threads.emplace(serial, ThreadCancelState{}).first;
            }
            if (!tt::try_vec_grow(it->second.stack, it->second.stack.size() + 1)) {
                maybe_prune_cancel_thread_locked(serial);
                l.unlock();
                tt::com_release_safe(pUnk);
                return E_OUTOFMEMORY;
            }
            uintptr_t pin_id = g_next_cancel_pin++;
            if (!pin_id) pin_id = g_next_cancel_pin++;
            it->second.stack.push_back({ pUnk, id, pin_id, 0, false, false, 0 });
            sync_thread_state_live_locked();
        }
        return S_OK;
    }
    tt::IUnknown *popped = nullptr;
    {
        tt::SysvScopedLock l(g_state_lock);
        auto it = g_cancel_threads.find(serial);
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
            maybe_prune_cancel_thread_locked(serial);
        }
    }
    if (popped) { tt::AppCall app; popped->Release(); }
    return S_OK;
}

static WINAPI HRESULT tt_CoGetCancelObject(DWORD dwThreadId, const GUID *iid, void **ppUnk)
{
    NTSTATUS st = 0;
    if (!ppUnk || !tt_probe_write_range(ppUnk, sizeof(void *), &st)) return E_POINTER;
    *ppUnk = nullptr;

    GUID giid{};
    if (!iid || !tt_probe_read_val(iid, &giid, &st)) return E_INVALIDARG;

    uint64_t serial = serial_for_tid(dwThreadId);
    tt::IUnknown *obj = acquire_top_cancel_obj(serial, nullptr, nullptr);
    if (!obj) return E_NOINTERFACE;
    tt::CallRefs refs;
    refs.hold(obj, [](void *p) { tt_com_safe_release(p); });
    HRESULT hr;
    { tt::AppCall app; hr = obj->QueryInterface(giid, ppUnk); }
    return hr;
}

static WINAPI HRESULT tt_CoCancelCall(DWORD dwThreadId, ULONG ulTimeout)
{
    uint64_t serial = serial_for_tid(dwThreadId);
    uint64_t entry_id = 0;
    tt::IUnknown *obj = acquire_top_cancel_obj(serial, &entry_id, nullptr);
    if (!obj) return CO_E_CANCEL_DISABLED_;

    tt::CallRefs refs;
    refs.hold(obj, [](void *p) { tt_com_safe_release(p); });
    ICancelMethodCalls_ *cmc = nullptr;
    GUID giid_cmc = IID_ICancelMethodCalls_;
    HRESULT hr;
    { tt::AppCall app; hr = obj->QueryInterface(giid_cmc, (void **)&cmc); }
    if (hr >= 0 && tt_probe_com_iface(cmc, 3, true))
        refs.hold(cmc, [](void *p) { tt_com_safe_release(p); });
    refs.undo(obj);
    if (hr < 0 || !tt_probe_com_iface(cmc, 5, true)) return E_NOINTERFACE;

    { tt::AppCall app; hr = cmc->Cancel(ulTimeout); }
    refs.undo(cmc);
    if (hr >= 0) {
        tt::SysvScopedLock l(g_state_lock);
        auto it = g_cancel_threads.find(serial);
        if (it != g_cancel_threads.end()) {
            for (auto &e : it->second.stack) {
                if (e.id == entry_id && !e.popped) {
                    e.canceled = true;
                    e.timeout = ulTimeout;
                    break;
                }
            }
        }
    }
    return hr;
}

static WINAPI HRESULT tt_CoTestCancel(void)
{
    uint64_t serial = tt_issuer();
    bool entry_canceled = false;
    tt::IUnknown *obj = acquire_top_cancel_obj(serial, nullptr, &entry_canceled);
    if (obj) {
        tt::CallRefs refs;
        refs.hold(obj, [](void *p) { tt_com_safe_release(p); });
        ICancelMethodCalls_ *cmc = nullptr;
        GUID giid_cmc = IID_ICancelMethodCalls_;
        HRESULT hr;
        { tt::AppCall app; hr = obj->QueryInterface(giid_cmc, (void **)&cmc); }
        if (hr >= 0 && tt_probe_com_iface(cmc, 3, true))
            refs.hold(cmc, [](void *p) { tt_com_safe_release(p); });
        refs.undo(obj);
        if (hr >= 0 && tt_probe_com_iface(cmc, 5, true)) {
            tt::AppCall app;
            return cmc->TestCancel();
        }
        return entry_canceled ? RPC_E_CALL_CANCELED_ : RPC_S_CALLPENDING_;
    }
    return RPC_E_CALL_COMPLETE_;
}

static WINAPI HRESULT tt_CoDisconnectContext(DWORD dwTimeout)
{
    (void)dwTimeout;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;
    struct DisconnectBatch {
        std::vector<tt::IUnknown *> objs;
        size_t idx = 0;
        tt::IUnknown *cur = nullptr;
        static void drain(void *p) {
            auto *b = static_cast<DisconnectBatch *>(p);
            if (!b) return;
            if (!tt_unwind_ending) {
                tt::UnwindUndo retry(b, drain, false, true);
                if (tt::IUnknown *c = b->cur) {
                    b->cur = nullptr;
                    tt_com_safe_release(c);
                }
                while (b->idx < b->objs.size()) {
                    tt::IUnknown *o = b->objs[b->idx++];
                    b->cur = o;
                    tt_com_safe_disconnect_object(o);
                    b->cur = nullptr;
                    tt_com_safe_release(o);
                }
                retry.end();
            }
            delete b;
        }
    };
    auto *batch = new (std::nothrow) DisconnectBatch();
    if (!batch) {
        for (;;) {
            tt::IUnknown *o = nullptr;
            {
                tt::SysvScopedLock l(g_state_lock);
                if (g_context_objects.empty()) break;
                o = g_context_objects.back();
                g_context_objects.pop_back();
            }
            tt::UnwindUndo o_undo(o, [](void *p) {
                if (!tt_unwind_ending) tt_com_safe_release(p);
            }, false, true);
            tt_com_safe_disconnect_object(o);
            o_undo.end();
            tt_com_safe_release(o);
        }
        return S_OK;
    }
    {
        tt::SysvScopedLock l(g_state_lock);
        batch->objs.swap(g_context_objects);
    }
    if (batch->objs.empty()) { delete batch; return S_OK; }
    tt::UnwindUndo batch_undo(batch, DisconnectBatch::drain, false, true);
    while (batch->idx < batch->objs.size()) {
        tt::IUnknown *o = batch->objs[batch->idx++];
        batch->cur = o;
        tt_com_safe_disconnect_object(o);
        batch->cur = nullptr;
        tt_com_safe_release(o);
    }
    batch_undo.end();
    delete batch;
    return S_OK;
}

static WINAPI HRESULT tt_CoGetStdMarshalEx(tt::IUnknown *pUnkOuter, DWORD smexflags, tt::IUnknown **ppUnkInner)
{
    NTSTATUS st = 0;
    if (!ppUnkInner || !tt_probe_write_range(ppUnkInner, sizeof(tt::IUnknown *), &st))
        return E_POINTER;
    *ppUnkInner = nullptr;

    if (!probe_com_obj(pUnkOuter)) return E_INVALIDARG;
    /* Windows combaseapi.h: SMEXF_SERVER (0x01) or SMEXF_HANDLER (0x02) */
    if (smexflags != SMEXF_SERVER_ && smexflags != SMEXF_HANDLER_) return E_INVALIDARG;

    auto get_stdm = cb_api<HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, void *, DWORD, IMarshal_ **)>("ole32", "CoGetStandardMarshal");
    if (!get_stdm) return E_FAIL;

    /* Pass nullptr so StdMarshal does NOT AddRef pUnkOuter (prevents COM aggregation cycle) */
    IMarshal_ *stdm = nullptr;
    HRESULT hr = get_stdm(&IID_IUnknown, nullptr, 0, nullptr, 0, &stdm);
    if (hr < 0 || !stdm) return hr < 0 ? hr : E_OUTOFMEMORY;

    AggStdMarshalInner *inner = new (std::nothrow) AggStdMarshalInner(pUnkOuter, stdm, smexflags);
    if (!inner) {
        stdm->Release();
        return E_OUTOFMEMORY;
    }
    tt::IUnknown *out_unk = static_cast<tt::IUnknown *>(inner);
    if (!tt_probe_poke_copy(ppUnkInner, &out_unk, sizeof out_unk)) {
        inner->Release();
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_CoGetSystemSecurityPermissions(DWORD comSDType, void **ppSD)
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
    std::u16string raw;
    if (!pszMachineName || !tt_peek_guest_wstr(pszMachineName, raw))
        return E_INVALIDARG;
    size_t len = raw.size();

    /* Snapshot and lowercase guest string BEFORE acquiring g_state_lock */
    std::u16string target = len ? ascii_lower_u16((const WCHAR *)raw.c_str(), len) : std::u16string();

    tt::SysvScopedLock l(g_state_lock);
    if (len == 0) {
        if (g_remote_bindings.empty()) return CO_S_MACHINENAMENOTFOUND_;
        g_remote_bindings.clear();
        return S_OK;
    }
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
    uint64_t serial = tt_issuer();
    tt::SysvScopedLock l(g_state_lock);
    auto it = g_cancel_threads.find(serial);
    if (it == g_cancel_threads.end()) {
        if (appsHR == S_OK) return S_OK;
        if (!tt::try_hash_insert_probe(g_cancel_threads)) return E_OUTOFMEMORY;
        it = g_cancel_threads.emplace(serial, ThreadCancelState{}).first;
    }
    it->second.dcom_hr = appsHR;
    maybe_prune_cancel_thread_locked(serial);
    return S_OK;
}

/* ================================================================== 4. Context / ServiceDomain / Lifecycle / Verifier / Tracing (14) */

struct ServiceDomainUndo {
    uint64_t fid = 0;
    tt::IUnknown *popped = nullptr;
    ServiceDomainUndo *next_retired = nullptr;
};
struct RetiredSdKey {
    uint64_t fid = 0;
    RetiredSdKey *next = nullptr;
};
static ServiceDomainUndo *g_retired_sd_undos = nullptr;
static RetiredSdKey *g_retired_sd_keys = nullptr;
static uint32_t g_sd_retired_pending = 0;
static std::vector<tt::IUnknown *> g_sd_deferred_unks; /* guarded by g_state_lock */
static uint32_t g_sd_deferred_pending = 0;
static void sd_host_drain_hook();
TT_RETIRE_DRAIN_HOOK(g_combase_sd_drain_hook, sd_host_drain_hook)

static void sd_undo_repush_list(ServiceDomainUndo *list)
{
    if (!list) return;
    ServiceDomainUndo *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    ServiceDomainUndo *h = __atomic_load_n(&g_retired_sd_undos, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_sd_undos, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    __atomic_store_n(&g_sd_retired_pending, 1u, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_combase_sd_drain_hook);
}
static void sd_key_repush_list(RetiredSdKey *list)
{
    if (!list) return;
    RetiredSdKey *tail = list;
    while (tail->next) tail = tail->next;
    RetiredSdKey *h = __atomic_load_n(&g_retired_sd_keys, __ATOMIC_RELAXED);
    do { tail->next = h; }
    while (!__atomic_compare_exchange_n(&g_retired_sd_keys, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    __atomic_store_n(&g_sd_retired_pending, 1u, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_combase_sd_drain_hook);
}

struct SdFiberCleanup {
    RetiredSdKey *key = nullptr;
    ~SdFiberCleanup()
    {
        if (RetiredSdKey *k = key) {
            key = nullptr;
            k->next = nullptr;
            sd_key_repush_list(k);
        }
    }
};
static tt::FiberObj<SdFiberCleanup> tl_sd_fiber_cleanup;

/* 100% host-only retire-drain hook: prunes g_service_domains, frees host nodes, and defers guest COM Release(). */
static void sd_host_drain_hook()
{
    if (__builtin_expect(!__atomic_load_n(&g_sd_retired_pending, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_combase_sd_drain_hook);
        return;
    }
    tt::UnwindUndo repush_u((void *)nullptr, [](void *p) { sd_undo_repush_list(static_cast<ServiceDomainUndo *>(p)); }, /*at_end=*/true);
    tt::UnwindUndo repush_k((void *)nullptr, [](void *p) { sd_key_repush_list(static_cast<RetiredSdKey *>(p)); }, /*at_end=*/true);
    ServiceDomainUndo *ulist = nullptr;
    RetiredSdKey *klist = nullptr;
    {
        tt::NoStop ns;
        __atomic_store_n(&g_sd_retired_pending, 0u, __ATOMIC_RELEASE);
        ulist = __atomic_exchange_n(&g_retired_sd_undos, (ServiceDomainUndo *)nullptr, __ATOMIC_ACQ_REL);
        klist = __atomic_exchange_n(&g_retired_sd_keys, (RetiredSdKey *)nullptr, __ATOMIC_ACQ_REL);
        repush_u.held(ulist);
        repush_k.held(klist);
    }
    while (ulist) {
        ServiceDomainUndo *cur = ulist;
        {
            tt::NoStop ns;
            ulist = cur->next_retired;
            repush_u.held(ulist);
            cur->next_retired = nullptr;
        }
        bool oom = false;
        if (cur->fid || cur->popped) {
            tt::SysvScopedLock l(g_state_lock);
            if (cur->popped) {
                if (tt::try_vec_grow(g_sd_deferred_unks, g_sd_deferred_unks.size() + 1u)) {
                    g_sd_deferred_unks.push_back(cur->popped);
                    cur->popped = nullptr;
                    __atomic_store_n(&g_sd_deferred_pending, 1u, __ATOMIC_RELEASE);
                } else {
                    oom = true;
                }
            }
            if (!oom && cur->fid) maybe_prune_service_domain_locked(cur->fid);
        }
        if (oom) {
            sd_undo_repush_list(cur);
            break;
        }
        delete cur;
    }
    {
        tt::NoStop ns;
        ServiceDomainUndo *rem = ulist;
        ulist = nullptr;
        repush_u.held(nullptr);
        repush_u.end();
        if (rem) sd_undo_repush_list(rem);
    }
    while (klist) {
        RetiredSdKey *cur = klist;
        {
            tt::NoStop ns;
            klist = cur->next;
            repush_k.held(klist);
            cur->next = nullptr;
        }
        bool oom = false;
        {
            tt::SysvScopedLock l(g_state_lock);
            auto it = g_service_domains.find(cur->fid);
            if (it != g_service_domains.end()) {
                if (!it->second.empty()) {
                    if (tt::try_vec_grow(g_sd_deferred_unks, g_sd_deferred_unks.size() + it->second.size())) {
                        for (tt::IUnknown *u : it->second)
                            if (u) g_sd_deferred_unks.push_back(u);
                        __atomic_store_n(&g_sd_deferred_pending, 1u, __ATOMIC_RELEASE);
                    } else {
                        oom = true;
                    }
                }
                if (!oom) {
                    g_service_domains.erase(it);
                    sync_thread_state_live_locked();
                }
            }
        }
        if (oom) {
            sd_key_repush_list(cur);
            break;
        }
        delete cur;
    }
    {
        tt::NoStop ns;
        RetiredSdKey *rem = klist;
        klist = nullptr;
        repush_k.held(nullptr);
        repush_k.end();
        if (rem) sd_key_repush_list(rem);
    }
}

/* Drains deferred guest COM Release() calls one-by-one strictly from ServiceDomain entry points / SEH drain. */
static void drain_retired_service_domains()
{
    sd_host_drain_hook();
    if (__builtin_expect(!__atomic_load_n(&g_sd_deferred_pending, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
    for (;;) {
        tt::IUnknown *u = nullptr;
        {
            tt::SysvScopedLock l(g_state_lock);
            if (g_sd_deferred_unks.empty()) {
                __atomic_store_n(&g_sd_deferred_pending, 0u, __ATOMIC_RELEASE);
                break;
            }
            u = g_sd_deferred_unks.back();
            g_sd_deferred_unks.pop_back();
            if (g_sd_deferred_unks.empty())
                __atomic_store_n(&g_sd_deferred_pending, 0u, __ATOMIC_RELEASE);
        }
        if (u) tt_com_safe_release(u);
    }
}
static void drain_retired_service_domains_cb(void *) { drain_retired_service_domains(); }

static HRESULT push_service_domain_impl(tt::IUnknown *pObjContext, ServiceDomainUndo *arm_sdu)
{
    drain_retired_service_domains();
    if (!probe_com_obj(pObjContext)) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;
    uint64_t fid = tt_fiber_id();
    if (auto *fc = tl_sd_fiber_cleanup.get(); fc && !fc->key) {
        fc->key = new (std::nothrow) RetiredSdKey{ fid, nullptr };
    }
    { tt::AppCall app; pObjContext->AddRef(); }
    {
        tt::SysvScopedLock l(g_state_lock);
        auto it = g_service_domains.find(fid);
        if (it == g_service_domains.end()) {
            if (!tt::try_hash_insert_probe(g_service_domains)) {
                l.unlock();
                tt::com_release_safe(pObjContext);
                return E_OUTOFMEMORY;
            }
            it = g_service_domains.emplace(fid, std::vector<tt::IUnknown *>{}).first;
        }
        if (!tt::try_vec_grow(it->second, it->second.size() + 1)) {
            maybe_prune_service_domain_locked(fid);
            l.unlock();
            tt::com_release_safe(pObjContext);
            return E_OUTOFMEMORY;
        }
        it->second.push_back(pObjContext);
        if (arm_sdu) arm_sdu->fid = fid;
        sync_thread_state_live_locked();
    }
    return S_OK;
}

static WINAPI HRESULT tt_CoPushServiceDomain(tt::IUnknown *pObjContext)
{
    return push_service_domain_impl(pObjContext, nullptr);
}

static WINAPI HRESULT tt_CoPopServiceDomain(tt::IUnknown **ppObjContext)
{
    drain_retired_service_domains();
    NTSTATUS st = 0;
    if (!ppObjContext || !tt_probe_write_range(ppObjContext, sizeof(tt::IUnknown *), &st))
        return E_INVALIDARG;
    *ppObjContext = nullptr;

    uint64_t fid = tt_fiber_id();
    tt::IUnknown *ctx = nullptr;
    {
        tt::SysvScopedLock l(g_state_lock);
        auto it = g_service_domains.find(fid);
        if (it == g_service_domains.end() || it->second.empty()) return E_UNEXPECTED_;
        ctx = it->second.back();
        it->second.pop_back();
        maybe_prune_service_domain_locked(fid);
    }
    *ppObjContext = ctx;
    return S_OK;
}

/* Host-only at_end=true unwind: pops the captured fiber's stack (if pushed) under PlainLock and retires node/ref. */
static void pop_service_domain_at_end(void *p)
{
    auto *sdu = static_cast<ServiceDomainUndo *>(p);
    if (!sdu) return;
    if (sdu->fid) {
        tt::PlainLock l(g_state_lock);
        auto it = g_service_domains.find(sdu->fid);
        if (it != g_service_domains.end() && !it->second.empty()) {
            sdu->popped = it->second.back();
            it->second.pop_back();
        }
    }
    sdu->next_retired = nullptr;
    sd_undo_repush_list(sdu);
}

static WINAPI HRESULT tt_CoCreateObjectInContext(tt::IUnknown *pUnk, tt::IUnknown *pObjContext, const GUID *riid, void **ppv)
{
    drain_retired_service_domains();
    NTSTATUS st = 0;
    if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st)) return E_POINTER;
    *ppv = nullptr;

    GUID giid{};
    if (!riid || !tt_probe_read_val(riid, &giid, &st)) return E_INVALIDARG;
    if (!probe_com_obj(pUnk)) return E_INVALIDARG;
    if (pObjContext && !probe_com_obj(pObjContext)) return E_INVALIDARG;
    if (tt_com_apartment() < 0) return CO_E_NOTINITIALIZED_;

    ServiceDomainUndo *sdu = nullptr;
    if (pObjContext) {
        sdu = new (std::nothrow) ServiceDomainUndo();
        if (!sdu) return E_OUTOFMEMORY;
    }
    tt::UnwindUndo drain_seh((void *)1, drain_retired_service_domains_cb, /*at_end=*/false);
    /* Armed with sdu before push_service_domain_impl so AddRef() unwind/termination never leaks sdu (fid==0 -> free only). */
    tt::UnwindUndo sd_undo(sdu, pop_service_domain_at_end, /*at_end=*/true);
    if (pObjContext) {
        HRESULT phr = push_service_domain_impl(pObjContext, sdu);
        if (phr < 0) {
            { tt::NoStop ns; sd_undo.end(); }
            delete sdu;
            drain_seh.end();
            return phr;
        }
    }

    HRESULT hr;
    { tt::AppCall app; hr = pUnk->QueryInterface(giid, ppv); }

    if (sdu) {
        tt::IUnknown *popped = nullptr;
        {
            tt::SysvScopedLock l(g_state_lock);
            sd_undo.end();
            auto it = g_service_domains.find(sdu->fid);
            if (it != g_service_domains.end() && !it->second.empty()) {
                popped = it->second.back();
                it->second.pop_back();
                maybe_prune_service_domain_locked(sdu->fid);
            }
        }
        delete sdu;
        drain_seh.end();
        if (popped) tt_com_safe_release(popped);
    } else {
        drain_seh.end();
    }
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_CoDeactivateObject(tt::IUnknown *pUnk, tt::IUnknown **ppCookie)
{
    NTSTATUS st = 0;
    if (!ppCookie || !tt_probe_write_range(ppCookie, sizeof(tt::IUnknown *), &st))
        return E_POINTER;
    *ppCookie = nullptr;
    if (!probe_com_obj(pUnk)) return E_INVALIDARG;

    tt::CallRefs refs;
    { tt::AppCall app; pUnk->AddRef(); }
    refs.hold(pUnk, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });

    DeactivationCookieImpl *cookie = DeactivationCookieImpl::create(pUnk);
    if (!cookie) return E_OUTOFMEMORY;
    refs.give(pUnk);
    if (!tt_poke(ppCookie, static_cast<tt::IUnknown *>(cookie))) {
        cookie->Release();
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_CoReactivateObject(tt::IUnknown *pUnk, tt::IUnknown *pCookie)
{
    if (!probe_com_obj(pUnk) || !probe_com_obj(pCookie)) return E_INVALIDARG;

    /* Direct live-set lookup + CAS try_addref (no untrusted guest QI round-trip). */
    DeactivationCookieImpl *cookie = nullptr;
    {
        tt::ScopedLock l(g_cookie_lock);
        auto it = g_live_cookies.find(static_cast<DeactivationCookieImpl *>(pCookie));
        if (it != g_live_cookies.end() && (*it)->try_addref())
            cookie = *it;
    }
    if (!cookie) return E_INVALIDARG;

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

    long apt = tt_com_apartment();
    if (apt < 0) return CO_E_NOTINITIALIZED_;
    /* Win11 26100: dwAptType == 0 returns E_INVALIDARG even in an initialized STA */
    if (dwAptType == 0u || (dwAptType > 3u && dwAptType != 0xFFFFFFFFu)) return E_INVALIDARG;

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
        if (!spec.tagged_union.pProgId || !tt_peek_len(spec.tagged_union.pProgId, &len) || len == 0)
            return E_INVALIDARG;
        auto fn = cb_api<HRESULT (WINAPI *)(const WCHAR *, GUID *)>("ole32", "CLSIDFromProgID");
        if (!fn) return REGDB_E_CLASSNOTREG_;
        HRESULT hr = fn(spec.tagged_union.pProgId, &clsid);
        if (hr < 0) return hr;
    } else if (spec.tyspec == 1u /* TYSPEC_FILEEXT */ || spec.tyspec == 3u /* TYSPEC_FILENAME */) {
        const WCHAR *s = spec.tagged_union.pFileName;
        size_t len = 0;
        if (!s || !tt_peek_len(s, &len) || len == 0) return E_INVALIDARG;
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

static HRESULT read_pe_machine(const WCHAR *pwszFile, USHORT *pMachine)
{
    std::u16string wf;
    bool oom = false;
    if (!pwszFile || !tt_peek_guest_wstr(pwszFile, wf, false, &oom) || wf.empty())
        return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    char *u8 = tt_w2u((const WCHAR *)wf.c_str(), -1);
    if (!u8) return E_OUTOFMEMORY;
    char *unix_path = tt_win_to_unix(u8);
    free(u8);
    if (!unix_path) return HR_ERROR_FILE_NOT_FOUND_;
    /* O_NONBLOCK + S_ISREG prevents blocking on FIFOs/special files */
    int fd = tt_open_eintr(unix_path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    int saved_err = errno;
    free(unix_path);
    if (fd < 0) return saved_err == EACCES ? E_ACCESSDENIED_ : HR_ERROR_FILE_NOT_FOUND_;
    struct stat fst{};
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode)) { close(fd); return HR_ERROR_BAD_EXE_FORMAT_; }
    BYTE dos[64] = {};
    if (!tt_pread_all(fd, dos, sizeof(dos), 0) || dos[0] != 'M' || dos[1] != 'Z') { close(fd); return HR_ERROR_BAD_EXE_FORMAT_; }
    uint32_t pe_off = 0;
    memcpy(&pe_off, dos + 60, sizeof(pe_off));
    /* PE spec IMAGE_DOS_HEADER::e_lfanew is a signed 32-bit LONG */
    if ((int32_t)pe_off < 0) { close(fd); return HR_ERROR_BAD_EXE_FORMAT_; }
    BYTE pe_hdr[6] = {};
    bool pe_ok = tt_pread_all(fd, pe_hdr, sizeof(pe_hdr), (uint64_t)pe_off);
    close(fd);
    if (!pe_ok || pe_hdr[0] != 'P' || pe_hdr[1] != 'E' || pe_hdr[2] != 0 || pe_hdr[3] != 0)
        return HR_ERROR_BAD_EXE_FORMAT_;
    memcpy(pMachine, pe_hdr + 4, sizeof(USHORT));
    return S_OK;
}

static WINAPI __attribute__((no_stack_protector)) HRESULT tt_CoGetModuleType(const WCHAR *pwszFile, int *pModuleType)
{
    NTSTATUS st = 0;
    if (!pModuleType || !tt_probe_write_range(pModuleType, sizeof(int), &st))
        return E_INVALIDARG;
    *pModuleType = 0;
    USHORT machine = 0;
    HRESULT hr = read_pe_machine(pwszFile, &machine);
    if (hr < 0) return hr;
    if (machine == IMAGE_FILE_MACHINE_I386_ || machine == IMAGE_FILE_MACHINE_ARM_ || machine == IMAGE_FILE_MACHINE_ARMNT_) {
        *pModuleType = 1; /* 32-bit binary */
        return S_OK;
    }
    if (machine == IMAGE_FILE_MACHINE_AMD64_ || machine == IMAGE_FILE_MACHINE_IA64_ || machine == IMAGE_FILE_MACHINE_ARM64_) {
        *pModuleType = 2; /* 64-bit binary */
        return S_OK;
    }
    return HR_ERROR_BAD_EXE_FORMAT_;
}

static WINAPI __attribute__((no_stack_protector)) HRESULT tt_CoGetProcessIdentifier(GUID *pguidProcessId)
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
    sd_host_drain_hook();
    NTSTATUS st = 0;
    if (!ppvState || !tt_probe_write_val(ppvState, (void *)nullptr, &st))
        return E_INVALIDARG;

    VrfThreadState *vs = (VrfThreadState *)tt_heap_alloc(sizeof(VrfThreadState), true);
    if (!vs) return E_OUTOFMEMORY;

    DWORD tid = current_tid();
    uint64_t serial = tt_issuer();
    uint64_t fid = tt_fiber_id();
    int apt_type = -1, apt_qual = 0;
    auto get_apt = cb_api<HRESULT (WINAPI *)(int *, int *)>("ole32", "CoGetApartmentType");
    if (get_apt) get_apt(&apt_type, &apt_qual);

    uint32_t sd_depth = 0, cancel_depth = 0;
    {
        tt::SysvScopedLock l(g_state_lock);
        auto it_sd = g_service_domains.find(fid);
        if (it_sd != g_service_domains.end()) sd_depth = (uint32_t)it_sd->second.size();
        cancel_depth = live_cancel_depth_locked(serial);
        if (!tt::try_hash_insert_probe(g_live_vrf_states)) {
            l.unlock();
            tt_heap_free(vs);
            return E_OUTOFMEMORY;
        }
        g_live_vrf_states.insert(vs);
    }

    vs->magic = VRF_STATE_MAGIC;
    vs->tid = tid;
    vs->apartment = tt_com_apartment();
    vs->apt_type = apt_type;
    vs->apt_qualifier = apt_qual;
    vs->service_domain_depth = sd_depth;
    vs->cancel_depth = cancel_depth;
    void *pub = vs;
    if (!tt_probe_poke_copy(ppvState, &pub, sizeof pub)) {
        bool owned = false;
        {
            tt::SysvScopedLock l(g_state_lock);
            owned = g_live_vrf_states.erase(vs) != 0;
        }
        if (owned) tt_heap_free(vs);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_CoVrfCheckThreadState(void *pvState)
{
    sd_host_drain_hook();
    if (!pvState) return E_INVALIDARG;
    {
        tt::SysvScopedLock l(g_state_lock);
        if (g_live_vrf_states.find(pvState) == g_live_vrf_states.end()) return E_INVALIDARG;
    }

    NTSTATUS st = 0;
    VrfThreadState snap{};
    if (!tt_probe_read_val((const VrfThreadState *)pvState, &snap, &st) || snap.magic != VRF_STATE_MAGIC)
        return E_INVALIDARG;

    DWORD tid = current_tid();
    uint64_t serial = tt_issuer();
    uint64_t fid = tt_fiber_id();
    if (snap.tid != tid || snap.apartment != tt_com_apartment())
        return S_FALSE;

    uint32_t sd_depth = 0, cancel_depth = 0;
    {
        tt::SysvScopedLock l(g_state_lock);
        auto it_sd = g_service_domains.find(fid);
        if (it_sd != g_service_domains.end()) sd_depth = (uint32_t)it_sd->second.size();
        cancel_depth = live_cancel_depth_locked(serial);
    }
    if (snap.service_domain_depth != sd_depth || snap.cancel_depth != cancel_depth)
        return S_FALSE;
    return S_OK;
}

static WINAPI void tt_CoVrfReleaseThreadState(void *pvState)
{
    if (!pvState) return;
    /* Only free pointers genuinely allocated by CoVrfGetThreadState (prevents arbitrary guest free) */
    bool owned = false;
    {
        tt::SysvScopedLock l(g_state_lock);
        auto it = g_live_vrf_states.find(pvState);
        if (it != g_live_vrf_states.end()) {
            g_live_vrf_states.erase(it);
            owned = true;
        }
    }
    if (!owned) return;
    NTSTATUS st = 0;
    if (tt_probe_write_range(pvState, sizeof(VrfThreadState), &st)) {
        VrfThreadState *vs = (VrfThreadState *)pvState;
        __atomic_store_n(&vs->magic, 0u, __ATOMIC_RELEASE);
    }
    tt_heap_free(pvState);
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
    GUID zero_g{};
    if (!lpclsid || !tt_probe_write_range(lpclsid, sizeof(GUID), &st) ||
        !tt_probe_poke_copy(lpclsid, &zero_g, sizeof(GUID)))
        return E_INVALIDARG;

    std::u16string lpsz_w;
    if (!lpsz || !tt_peek_guest_wstr(lpsz, lpsz_w) || lpsz_w.empty())
        return CO_E_CLASSSTRING_;

    auto progid_fn = cb_api<HRESULT (WINAPI *)(const WCHAR *, GUID *)>("ole32", "CLSIDFromProgID");
    if (progid_fn) {
        GUID g{};
        if (progid_fn((const WCHAR *)lpsz_w.c_str(), &g) == S_OK)
            return tt_probe_poke_copy(lpclsid, &g, sizeof(GUID)) ? S_OK : E_INVALIDARG;
    }

    std::u16string key = ascii_lower_u16((const WCHAR *)lpsz_w.c_str(), lpsz_w.size());
    {
        GUID found_clsid{};
        bool found = false;
        {
            tt::SysvScopedLock l(g_state_lock);
            auto it = g_ole1_clsids.find(key);
            if (it != g_ole1_clsids.end()) {
                found_clsid = it->second;
                found = true;
            }
        }
        if (found)
            return tt_probe_poke_copy(lpclsid, &found_clsid, sizeof(GUID)) ? S_OK : E_INVALIDARG;
    }

    if (!fForceAssign) return CO_E_CLASSSTRING_;

    GUID gen{};
    auto gen_fn = cb_api<HRESULT (WINAPI *)(GUID *)>("ole32", "CoCreateGuid");
    if (gen_fn) gen_fn(&gen);
    if (guid_is_zero(gen)) {
        gen.d1 = 0x00030000u | (DWORD)lpsz_w.size();
        gen.d4[0] = 0xC0u;
        gen.d4[7] = 0x46u;
    }
    bool inserted = true;
    {
        tt::SysvScopedLock l(g_state_lock);
        auto it = g_ole1_clsids.find(key);
        if (it != g_ole1_clsids.end()) {
            gen = it->second;
        } else {
            size_t key_bytes = 0;
            if (!tt::checked_mul(key.size() + 1u, sizeof(char16_t), &key_bytes) ||
                !tt::try_hash_insert_probe(g_ole1_clsids, key_bytes))
                inserted = false;
            else
                g_ole1_clsids.emplace(key, gen);
        }
    }
    if (!inserted) return E_OUTOFMEMORY;
    return tt_probe_poke_copy(lpclsid, &gen, sizeof(GUID)) ? S_OK : E_INVALIDARG;
}

struct ComReleaseBatch {
    std::vector<tt::IUnknown *> objs;
    static void drain(void *p)
    {
        auto *b = static_cast<ComReleaseBatch *>(p);
        if (!b) return;
        if (!tt_unwind_ending && !b->objs.empty()) {
            tt::UnwindUndo retry(b, drain, false, true);
            while (!b->objs.empty()) {
                tt::IUnknown *u = b->objs.back();
                b->objs.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_com_safe_release(u);
            }
            retry.end();
        }
        delete b;
    }
};

static WINAPI void tt_CleanupOleStateInAllTls(void)
{
    drain_retired_service_domains();
    tt_ole_errorinfo_clear(true);

    auto *batch = new (std::nothrow) ComReleaseBatch();
    if (!batch) {
        __atomic_store_n(&g_cleanup_flags, 0u, __ATOMIC_RELEASE);
        for (;;) {
            CapturedErrorBlock *err_blk = nullptr;
            tt::IUnknown *u = nullptr;
            {
                tt::SysvScopedLock l(g_state_lock);
                for (auto it = g_thread_err_ctx.begin(); it != g_thread_err_ctx.end(); ) {
                    err_blk = it->second;
                    it = g_thread_err_ctx.erase(it);
                    if (err_blk) break;
                }
                if (!err_blk) {
                    for (auto it = g_cancel_threads.begin(); it != g_cancel_threads.end(); ) {
                        auto &st = it->second.stack;
                        for (size_t i = 0; i < st.size(); ) {
                            st[i].popped = true;
                            if (!u && st[i].in_use == 0) {
                                u = st[i].obj;
                                st.erase(st.begin() + (long)i);
                            } else {
                                i++;
                            }
                        }
                        it->second.dcom_hr = S_OK;
                        if (st.empty()) it = g_cancel_threads.erase(it);
                        else ++it;
                        if (u) break;
                    }
                }
                if (!err_blk && !u) {
                    for (auto it = g_service_domains.begin(); it != g_service_domains.end(); ) {
                        auto &v = it->second;
                        if (!v.empty()) {
                            u = v.back();
                            v.pop_back();
                            if (v.empty()) g_service_domains.erase(it);
                            break;
                        }
                        it = g_service_domains.erase(it);
                    }
                }
                sync_thread_state_live_locked();
            }
            if (err_blk) { tt_heap_free(err_blk); continue; }
            if (u) { tt_com_safe_release(u); continue; }
            break;
        }
        return;
    }

    {
        std::vector<CapturedErrorBlock *> err_blks;
        {
            tt::SysvScopedLock l(g_state_lock);
            for (auto it = g_thread_err_ctx.begin(); it != g_thread_err_ctx.end(); ) {
                if (!it->second) {
                    it = g_thread_err_ctx.erase(it);
                } else if (tt::try_vec_grow(err_blks, err_blks.size() + 1u)) {
                    err_blks.push_back(it->second);
                    it = g_thread_err_ctx.erase(it);
                } else {
                    ++it;
                }
            }
            for (auto it = g_cancel_threads.begin(); it != g_cancel_threads.end(); ) {
                auto &st = it->second.stack;
                for (size_t i = 0; i < st.size(); ) {
                    st[i].popped = true;
                    if (st[i].in_use == 0 && tt::try_vec_grow(batch->objs, batch->objs.size() + 1u)) {
                        batch->objs.push_back(st[i].obj);
                        st.erase(st.begin() + (long)i);
                    } else {
                        i++;
                    }
                }
                it->second.dcom_hr = S_OK;
                if (st.empty()) it = g_cancel_threads.erase(it);
                else ++it;
            }
            for (auto it = g_service_domains.begin(); it != g_service_domains.end(); ) {
                auto &v = it->second;
                while (!v.empty() && tt::try_vec_grow(batch->objs, batch->objs.size() + 1u)) {
                    batch->objs.push_back(v.back());
                    v.pop_back();
                }
                if (v.empty()) it = g_service_domains.erase(it);
                else ++it;
            }
            sync_thread_state_live_locked();
        }
        for (CapturedErrorBlock *b : err_blks) tt_heap_free(b);
    }
    __atomic_store_n(&g_cleanup_flags, 0u, __ATOMIC_RELEASE);
    ComReleaseBatch::drain(batch);
}

extern "C" void tt_combase_winrt_thread_exit(uint64_t serial)
{
    if (!serial || !__atomic_load_n(&g_thread_state_live, __ATOMIC_ACQUIRE)) return;
    CapturedErrorBlock *err_blk = nullptr;
    ComReleaseBatch *batch = nullptr;
    bool oom_fallback = false;
    {
        tt::SysvScopedLock l(g_state_lock);
        auto ite = g_thread_err_ctx.find(serial);
        if (ite != g_thread_err_ctx.end()) {
            err_blk = ite->second;
            g_thread_err_ctx.erase(ite);
        }
        auto itc = g_cancel_threads.find(serial);
        if (itc != g_cancel_threads.end()) {
            auto &st = itc->second.stack;
            if (!st.empty()) batch = new (std::nothrow) ComReleaseBatch();
            if (!st.empty() && !batch) {
                oom_fallback = true;
            } else {
                for (size_t i = 0; i < st.size(); ) {
                    st[i].popped = true;
                    if (st[i].in_use == 0 && tt::try_vec_grow(batch->objs, batch->objs.size() + 1u)) {
                        batch->objs.push_back(st[i].obj);
                        st.erase(st.begin() + (long)i);
                    } else {
                        i++;
                    }
                }
                itc->second.dcom_hr = S_OK;
                if (st.empty()) g_cancel_threads.erase(itc);
            }
        }
        sync_thread_state_live_locked();
    }
    if (err_blk) tt_heap_free(err_blk);
    if (batch) { ComReleaseBatch::drain(batch); return; }
    if (oom_fallback) {
        for (;;) {
            tt::IUnknown *u = nullptr;
            {
                tt::SysvScopedLock l(g_state_lock);
                auto itc = g_cancel_threads.find(serial);
                if (itc == g_cancel_threads.end()) break;
                auto &st = itc->second.stack;
                for (size_t i = 0; i < st.size(); ) {
                    st[i].popped = true;
                    if (!u && st[i].in_use == 0) {
                        u = st[i].obj;
                        st.erase(st.begin() + (long)i);
                    } else {
                        i++;
                    }
                }
                itc->second.dcom_hr = S_OK;
                if (st.empty()) g_cancel_threads.erase(itc);
                sync_thread_state_live_locked();
            }
            if (!u) break;
            tt_com_safe_release(u);
        }
    }
}

static WINAPI void tt_SetCleanupFlag(DWORD dwFlag)
{
    __atomic_fetch_or(&g_cleanup_flags, dwFlag ? dwFlag : 1u, __ATOMIC_ACQ_REL);
}

static WINAPI void tt_ClearCleanupFlag(DWORD dwFlag)
{
    __atomic_fetch_and(&g_cleanup_flags, ~(dwFlag ? dwFlag : 1u), __ATOMIC_ACQ_REL);
}

static WINAPI HRESULT tt_FreePropVariantArrayWorker(ULONG cVariants, void *rgvars, BOOL fFlags)
{
    (void)fFlags;
    if (cVariants == 0) return S_OK;
    if (!rgvars) return E_INVALIDARG;
    if ((size_t)cVariants > SIZE_MAX / sizeof(PV_)) return E_INVALIDARG;

    NTSTATUS st = 0;
    if (!tt_probe_write_range(rgvars, (size_t)cVariants * sizeof(PV_), &st))
        return E_INVALIDARG;

    PV_ *arr = (PV_ *)rgvars;
    HRESULT first_err = S_OK;
    for (ULONG i = 0; i < cVariants; i++) {
        HRESULT hr = pv_clear_safe(&arr[i]);
        if (hr < 0 && first_err >= 0) first_err = hr;
    }
    return first_err;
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
    if (!tt_probe_com_iface(pTypeInfo, 21, true)) return E_INVALIDARG;

    TYPEATTR *ta = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = pTypeInfo->GetTypeAttr(&ta); }
    if (hr < 0 || !ta) return hr < 0 ? hr : E_FAIL;
    if (!safe_read_range(ta, sizeof(TYPEATTR))) return E_INVALIDARG;
    ULONG nfuncs = ta->cFuncs;
    { tt::AppCall app; pTypeInfo->ReleaseTypeAttr(ta); }

    if (nfuncs == 0) return S_OK;
    if ((size_t)nfuncs > SIZE_MAX / sizeof(FUNCDESC *)) return E_OUTOFMEMORY;

    FUNCDESC **arr = (FUNCDESC **)tt_CoTaskMemAlloc((size_t)nfuncs * sizeof(FUNCDESC *));
    if (!arr) return E_OUTOFMEMORY;
    memset(arr, 0, (size_t)nfuncs * sizeof(FUNCDESC *));

    struct FuncDescGuard {
        ITypeInfo *ti;
        FUNCDESC **arr;
        ULONG count;
        static void drain(void *p)
        {
            auto *g = static_cast<FuncDescGuard *>(p);
            if (!g) return;
            if (!tt_unwind_ending && g->count > 0) {
                tt::UnwindUndo retry(g, drain, false, true);
                while (g->count > 0) {
                    FUNCDESC *fd = g->arr[--g->count];
                    g->arr[g->count] = nullptr;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    if (fd && tt_probe_com_iface(g->ti, 21, true)) { tt::AppCall app; g->ti->ReleaseFuncDesc(fd); }
                }
                retry.end();
            }
            tt_CoTaskMemFree(g->arr);
            delete g;
        }
    };
    FuncDescGuard *guard = new (std::nothrow) FuncDescGuard{ pTypeInfo, arr, 0 };
    if (!guard) { tt_CoTaskMemFree(arr); return E_OUTOFMEMORY; }
    tt::UnwindUndo fd_undo(guard, FuncDescGuard::drain);

    for (ULONG i = 0; i < nfuncs; i++) {
        { tt::AppCall app; hr = pTypeInfo->GetFuncDesc((UINT)i, &arr[i]); }
        if (hr < 0) {
            fd_undo.end();
            FuncDescGuard::drain(guard);
            return hr;
        }
        guard->count = i + 1;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    }
    bool pushed = false;
    uint64_t my_gen = 0;
    {
        tt::SysvScopedLock l(g_state_lock);
        if (tt::try_vec_grow(g_funcdesc_allocs, g_funcdesc_allocs.size() + 1)) {
            my_gen = ++g_funcdesc_gen;
            g_funcdesc_allocs.push_back({ arr, nfuncs, my_gen });
            pushed = true;
        }
    }
    if (!pushed) {
        fd_undo.end();
        FuncDescGuard::drain(guard);
        return E_OUTOFMEMORY;
    }
    if (!tt_poke(pppFuncDescs, arr)) {
        bool owned = false;
        {
            tt::SysvScopedLock l(g_state_lock);
            for (size_t i = 0; i < g_funcdesc_allocs.size(); i++) {
                if (g_funcdesc_allocs[i].arr == arr && g_funcdesc_allocs[i].gen == my_gen) {
                    g_funcdesc_allocs.erase(g_funcdesc_allocs.begin() + (long)i);
                    owned = true;
                    break;
                }
            }
        }
        fd_undo.end();
        if (owned) FuncDescGuard::drain(guard);
        else delete guard;
        return E_POINTER;
    }
    fd_undo.end();
    delete guard;
    return S_OK;
}

static WINAPI HRESULT tt_ReleaseFuncDescs(ITypeInfo *pTypeInfo, FUNCDESC **ppFuncDescs)
{
    if (!ppFuncDescs) return S_OK;
    if (!tt_probe_com_iface(pTypeInfo, 21, true)) return E_INVALIDARG;
    NTSTATUS st = 0;
    if (!tt_probe_read_range(ppFuncDescs, sizeof(FUNCDESC *), &st)) return E_INVALIDARG;

    ULONG count = 0;
    bool found = false;
    {
        tt::SysvScopedLock l(g_state_lock);
        for (size_t i = 0; i < g_funcdesc_allocs.size(); i++) {
            if (g_funcdesc_allocs[i].arr == ppFuncDescs) {
                count = g_funcdesc_allocs[i].count;
                g_funcdesc_allocs.erase(g_funcdesc_allocs.begin() + (long)i);
                found = true;
                break;
            }
        }
    }
    tt::UnwindUndo arr_undo(found ? (void *)ppFuncDescs : nullptr, [](void *p) { if (p) tt_CoTaskMemFree(p); });
    if (!found) {
        TYPEATTR *ta = nullptr;
        HRESULT thr;
        { tt::AppCall app; thr = pTypeInfo->GetTypeAttr(&ta); }
        if (thr >= 0 && ta) {
            if (!safe_read_range(ta, sizeof(TYPEATTR))) return E_INVALIDARG;
            count = ta->cFuncs;
            { tt::AppCall app; pTypeInfo->ReleaseTypeAttr(ta); }
        }
    }
    if (count > 0) {
        if ((size_t)count > SIZE_MAX / sizeof(FUNCDESC *)) { arr_undo.end(); return E_INVALIDARG; }
        if (!tt_probe_read_range(ppFuncDescs, (size_t)count * sizeof(FUNCDESC *), &st)) {
            arr_undo.end();
            return E_INVALIDARG;
        }
        for (ULONG i = 0; i < count; i++) {
            FUNCDESC *fd = nullptr;
            if (!tt_peek_copy(&fd, &ppFuncDescs[i], sizeof(fd))) {
                arr_undo.end();
                if (found) tt_CoTaskMemFree(ppFuncDescs);
                return E_INVALIDARG;
            }
            if (fd) { tt::AppCall app; pTypeInfo->ReleaseFuncDesc(fd); }
        }
    }
    /* Only CoTaskMemFree arrays tracked from GetFuncDescs (never free untrusted guest pointers) */
    arr_undo.end();
    if (found) tt_CoTaskMemFree(ppFuncDescs);
    return S_OK;
}

/* ================================================================== Win26100 Combase Extensions (21) */

static WINAPI ULONG tt_HRGN_UserSize64(ULONG *flags, ULONG start, HANDLE *h)
{
    auto fn = cb_api<ULONG (WINAPI *)(ULONG *, ULONG, HANDLE *)>("ole32", "HRGN_UserSize");
    return fn ? fn(flags, start, h) : start;
}
static WINAPI unsigned char *tt_HRGN_UserMarshal64(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    auto fn = cb_api<unsigned char *(WINAPI *)(ULONG *, unsigned char *, HANDLE *)>("ole32", "HRGN_UserMarshal");
    return fn ? fn(flags, buf, h) : buf;
}
static WINAPI unsigned char *tt_HRGN_UserUnmarshal64(ULONG *flags, unsigned char *buf, HANDLE *h)
{
    auto fn = cb_api<unsigned char *(WINAPI *)(ULONG *, unsigned char *, HANDLE *)>("ole32", "HRGN_UserUnmarshal");
    return fn ? fn(flags, buf, h) : buf;
}
static WINAPI void tt_HRGN_UserFree64(ULONG *flags, HANDLE *h)
{
    auto fn = cb_api<void (WINAPI *)(ULONG *, HANDLE *)>("ole32", "HRGN_UserFree");
    if (fn) fn(flags, h);
}

static WINAPI HRESULT tt_cb_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    NTSTATUS st = 0;
    if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st)) return E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_probe_read_range(rclsid, sizeof(GUID), &st) || !tt_probe_read_range(riid, sizeof(GUID), &st))
        return E_INVALIDARG;
    auto fn = cb_api<HRESULT (WINAPI *)(const GUID *, const GUID *, void **)>("ole32", "DllGetClassObject");
    return fn ? fn(rclsid, riid, ppv) : (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
}

static WINAPI TT_NOSP HRESULT tt_cb_DllGetActivationFactory(HSTRING activatableClassId, void **factory)
{
    if (!factory || !tt_mem_writable(factory, sizeof(void *))) return E_POINTER;
    *factory = nullptr;
    if (!activatableClassId || !tt_mem_readable(activatableClassId, sizeof(hstr_hdr_))) { tt_set_last_error(0); return E_INVALIDARG; }
    auto get_raw = cb_api<const WCHAR *(WINAPI *)(HSTRING, uint32_t *)>("combase", "WindowsGetStringRawBuffer");
    uint32_t len = 0;
    const WCHAR *raw = get_raw ? get_raw(activatableClassId, &len) : nullptr;
    if (!raw || !len) { tt_set_last_error(0); return E_INVALIDARG; }
    static constexpr GUID kIActivationFactory = { 0x00000035, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    auto fn = cb_api<HRESULT (WINAPI *)(HSTRING, const GUID *, void **)>("combase", "RoGetActivationFactory");
    return fn ? fn(activatableClassId, &kIActivationFactory, factory) : (HRESULT)0x80040111;
}

static WINAPI void tt_CleanupComl2StateInAllTls(void) {}
static WINAPI void tt_CleanupTlsComl2State(void *) {}

static WINAPI HRESULT tt_CoAddComDependencyOnPackage(const WCHAR *packageFullName)
{
    size_t len = 0;
    if (!packageFullName || !tt_peek_len(packageFullName, &len) || len == 0)
        return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_CoCreateInstanceFromPackage(const GUID *rclsid, tt::IUnknown *pUnkOuter, DWORD dwClsContext,
                                                     const WCHAR *packageFullName, const GUID *riid, void **ppv)
{
    NTSTATUS st = 0;
    if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st)) return E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_probe_read_range(rclsid, sizeof(GUID), &st) || !tt_probe_read_range(riid, sizeof(GUID), &st))
        return E_INVALIDARG;
    if (packageFullName) {
        size_t plen = 0;
        if (!tt_peek_len(packageFullName, &plen)) return E_INVALIDARG;
    }
    auto fn = cb_api<HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **)>("ole32", "CoCreateInstance");
    return fn ? fn(rclsid, pUnkOuter, dwClsContext, riid, ppv) : E_FAIL;
}

static WINAPI HRESULT tt_CoCreateInstanceExFromPackage(const GUID *rclsid, tt::IUnknown *pUnkOuter, DWORD dwClsContext,
                                                       const WCHAR *packageFullName,
                                                       DWORD dwCount, void *pResults)
{
    NTSTATUS st = 0;
    if (!rclsid || !tt_probe_read_range(rclsid, sizeof(GUID), &st)) return E_INVALIDARG;
    if (packageFullName) {
        size_t plen = 0;
        if (!tt_peek_len(packageFullName, &plen)) return E_INVALIDARG;
    }
    auto fn = cb_api<HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, void *, DWORD, void *)>("ole32", "CoCreateInstanceEx");
    return fn ? fn(rclsid, pUnkOuter, dwClsContext, nullptr, dwCount, pResults) : E_FAIL;
}

static WINAPI HRESULT tt_CoGetClassObjectFromPackage(const GUID *rclsid, DWORD dwClsContext,
                                                     const WCHAR *packageFullName, const GUID *riid, void **ppv)
{
    NTSTATUS st = 0;
    if (!ppv || !tt_probe_write_range(ppv, sizeof(void *), &st)) return E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_probe_read_range(rclsid, sizeof(GUID), &st) || !tt_probe_read_range(riid, sizeof(GUID), &st))
        return E_INVALIDARG;
    if (packageFullName) {
        size_t plen = 0;
        if (!tt_peek_len(packageFullName, &plen)) return E_INVALIDARG;
    }
    auto fn = cb_api<HRESULT (WINAPI *)(const GUID *, DWORD, void *, const GUID *, void **)>("ole32", "CoGetClassObject");
    return fn ? fn(rclsid, dwClsContext, nullptr, riid, ppv) : E_FAIL;
}

static WINAPI __attribute__((no_stack_protector)) HRESULT tt_CoGetModuleArchitecture(const WCHAR *pwszFile, USHORT *pArch)
{
    NTSTATUS st = 0;
    if (!pArch || !tt_probe_write_range(pArch, sizeof(USHORT), &st)) return E_INVALIDARG;
    *pArch = 0;
    USHORT mach = 0;
    HRESULT hr = read_pe_machine(pwszFile, &mach);
    if (hr < 0) return hr;
    *pArch = mach;
    return S_OK;
}

namespace {
struct ConsoleHandleReg_ { uint64_t cookie; HANDLE hIn, hOut, hErr; };
struct RacTokenReg_ { uint64_t cookie; HANDLE token; };
pthread_mutex_t g_cb26_lock = PTHREAD_MUTEX_INITIALIZER;
tt::TryBuf g_console_regs;
tt::TryBuf g_devcat_regs;
tt::TryBuf g_rac_regs;
uint64_t g_cb26_seq = 1;
thread_local int g_tls_outgoing_call_state = 0;
}

static WINAPI HRESULT tt_CoRevokeConsoleHandles(uint64_t dwCookie);
static WINAPI HRESULT tt_CoRegisterConsoleHandles(HANDLE hStdIn, HANDLE hStdOut, HANDLE hStdErr, uint64_t *pdwCookie)
{
    NTSTATUS st = 0;
    uint64_t zero = 0;
    if (!pdwCookie || !tt_probe_write_range(pdwCookie, sizeof(uint64_t), &st) || !tt_poke_copy(pdwCookie, &zero, sizeof zero))
        return E_INVALIDARG;
    uint64_t c = __atomic_fetch_add(&g_cb26_seq, 1, __ATOMIC_RELAXED);
    if (!c) c = __atomic_fetch_add(&g_cb26_seq, 1, __ATOMIC_RELAXED);
    ConsoleHandleReg_ rec{ c, hStdIn, hStdOut, hStdErr };
    pthread_mutex_lock(&g_cb26_lock);
    bool ok = g_console_regs.append(&rec, sizeof(rec));
    pthread_mutex_unlock(&g_cb26_lock);
    if (!ok) return E_OUTOFMEMORY;
    if (!tt_poke_copy(pdwCookie, &c, sizeof c)) {
        tt_CoRevokeConsoleHandles(c);
        return E_INVALIDARG;
    }
    return S_OK;
}
static WINAPI HRESULT tt_CoRevokeConsoleHandles(uint64_t dwCookie)
{
    if (!dwCookie) return E_INVALIDARG;
    bool found = false;
    pthread_mutex_lock(&g_cb26_lock);
    size_t n = g_console_regs.size() / sizeof(ConsoleHandleReg_);
    auto *p = const_cast<ConsoleHandleReg_ *>(reinterpret_cast<const ConsoleHandleReg_ *>(g_console_regs.data()));
    for (size_t i = 0; i < n; i++) {
        if (p[i].cookie == dwCookie) {
            if (i != 0) p[i] = p[0];
            g_console_regs.drop_front(sizeof(ConsoleHandleReg_));
            found = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_cb26_lock);
    return found ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT tt_CoRevokeDeviceCatalog(void *cookie);
static WINAPI HRESULT tt_CoRegisterDeviceCatalog(const WCHAR *deviceInstanceId, void **cookie)
{
    NTSTATUS st = 0;
    void *zero = nullptr;
    if (!cookie || !tt_probe_write_range(cookie, sizeof(void *), &st) || !tt_poke_copy(cookie, &zero, sizeof zero))
        return E_INVALIDARG;
    size_t len = 0;
    if (!deviceInstanceId || !tt_peek_len(deviceInstanceId, &len) || len == 0) return E_INVALIDARG;
    void *tok = (void *)(uintptr_t)__atomic_fetch_add(&g_cb26_seq, 1, __ATOMIC_RELAXED);
    if (!tok) tok = (void *)(uintptr_t)__atomic_fetch_add(&g_cb26_seq, 1, __ATOMIC_RELAXED);
    pthread_mutex_lock(&g_cb26_lock);
    bool ok = g_devcat_regs.append(&tok, sizeof(tok));
    pthread_mutex_unlock(&g_cb26_lock);
    if (!ok) return E_OUTOFMEMORY;
    if (!tt_poke_copy(cookie, &tok, sizeof tok)) {
        tt_CoRevokeDeviceCatalog(tok);
        return E_INVALIDARG;
    }
    return S_OK;
}
static WINAPI HRESULT tt_CoRevokeDeviceCatalog(void *cookie)
{
    if (!cookie) return E_INVALIDARG;
    bool found = false;
    pthread_mutex_lock(&g_cb26_lock);
    size_t n = g_devcat_regs.size() / sizeof(void *);
    auto *p = const_cast<void **>(reinterpret_cast<void *const *>(g_devcat_regs.data()));
    for (size_t i = 0; i < n; i++) {
        if (p[i] == cookie) {
            if (i != 0) p[i] = p[0];
            g_devcat_regs.drop_front(sizeof(void *));
            found = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_cb26_lock);
    return found ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT tt_CoRevokeRacActivationToken(uint64_t cookie);
static WINAPI HRESULT tt_CoRegisterRacActivationToken(HANDLE hToken, uint64_t *pCookie)
{
    NTSTATUS st = 0;
    uint64_t zero = 0;
    if (!pCookie || !tt_probe_write_range(pCookie, sizeof(uint64_t), &st) || !tt_poke_copy(pCookie, &zero, sizeof zero))
        return E_INVALIDARG;
    if (!hToken) return E_INVALIDARG;
    uint64_t c = __atomic_fetch_add(&g_cb26_seq, 1, __ATOMIC_RELAXED);
    if (!c) c = __atomic_fetch_add(&g_cb26_seq, 1, __ATOMIC_RELAXED);
    RacTokenReg_ rec{ c, hToken };
    pthread_mutex_lock(&g_cb26_lock);
    bool ok = g_rac_regs.append(&rec, sizeof(rec));
    pthread_mutex_unlock(&g_cb26_lock);
    if (!ok) return E_OUTOFMEMORY;
    if (!tt_poke_copy(pCookie, &c, sizeof c)) {
        tt_CoRevokeRacActivationToken(c);
        return E_INVALIDARG;
    }
    return S_OK;
}
static WINAPI HRESULT tt_CoRevokeRacActivationToken(uint64_t cookie)
{
    if (!cookie) return E_INVALIDARG;
    bool found = false;
    pthread_mutex_lock(&g_cb26_lock);
    size_t n = g_rac_regs.size() / sizeof(RacTokenReg_);
    auto *p = const_cast<RacTokenReg_ *>(reinterpret_cast<const RacTokenReg_ *>(g_rac_regs.data()));
    for (size_t i = 0; i < n; i++) {
        if (p[i].cookie == cookie) {
            if (i != 0) p[i] = p[0];
            g_rac_regs.drop_front(sizeof(RacTokenReg_));
            found = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_cb26_lock);
    return found ? S_OK : E_INVALIDARG;
}
static WINAPI HRESULT tt_CoSetOutgoingCallState(int state, int *pPrevState)
{
    NTSTATUS st = 0;
    if (pPrevState) {
        if (!tt_probe_write_range(pPrevState, sizeof(int), &st)) return E_INVALIDARG;
        *pPrevState = g_tls_outgoing_call_state;
    }
    g_tls_outgoing_call_state = state;
    return S_OK;
}

typedef HRESULT (WINAPI *PINSPECT_MEMORY_CALLBACK2_)(void *context, uint64_t readAddress, UINT32 length, BYTE *buffer);
static WINAPI HRESULT tt_WindowsInspectString2(uint64_t targetHString, USHORT machine,
                                               PINSPECT_MEMORY_CALLBACK2_ callback, void *context,
                                               UINT32 *length, uint64_t *targetStringAddress)
{
    NTSTATUS st = 0;
    if (!length || !targetStringAddress ||
        !tt_probe_write_range(length, sizeof(UINT32), &st) ||
        !tt_probe_write_range(targetStringAddress, sizeof(uint64_t), &st))
        return E_INVALIDARG;
    *length = 0;
    *targetStringAddress = 0;
    if (!callback || !probe_fn_ptr((const void *)callback) || !valid_inspect_machine(machine))
        return E_INVALIDARG;
    if (!targetHString) return S_OK;
    const bool is64 = machine_is_64bit(machine);
    const UINT32 hdr_sz = is64 ? 24u : 20u;
    BYTE *raw = (BYTE *)tt_heap_alloc(24, true);
    if (!raw) return E_OUTOFMEMORY;
    tt::UnwindUndo raw_undo(raw, [](void *p) { tt_heap_free(p); });
    HRESULT hr;
    { tt::AppCall app; hr = callback(context, targetHString, hdr_sz, raw); }
    BYTE local_raw[24];
    memcpy(local_raw, raw, 24);
    raw_undo.end();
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
    if (slen > 0x7FFFFFF0u / sizeof(WCHAR) || (slen > 0 && buf_addr == 0))
        return E_INVALIDARG;
    if (!tt_poke(length, slen)) return E_INVALIDARG;
    if (!tt_poke_copy(targetStringAddress, &buf_addr, sizeof(buf_addr))) {
        tt_poke(length, (UINT32)0);
        return E_INVALIDARG;
    }
    return S_OK;
}

/* ================================================================== Exports Registration (66 total) */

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
    /* WinRT Strings & Error Propagation (4) */
    TT_X(IsErrorPropagationEnabled),
    TT_X(WindowsInspectString),
    TT_X(WindowsInspectString2),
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
    TT_X(SetCleanupFlag),
    /* Win26100 Combase Extensions (20 + WindowsInspectString2 above = 21) */
    TT_X(HRGN_UserSize64),
    TT_X(HRGN_UserMarshal64),
    TT_X(HRGN_UserUnmarshal64),
    TT_X(HRGN_UserFree64),
    { "DllGetClassObject",       (void *)tt_cb_DllGetClassObject },
    { "DllGetActivationFactory", (void *)tt_cb_DllGetActivationFactory },
    TT_X(CleanupComl2StateInAllTls),
    TT_X(CleanupTlsComl2State),
    TT_X(CoAddComDependencyOnPackage),
    TT_X(CoCreateInstanceFromPackage),
    TT_X(CoCreateInstanceExFromPackage),
    TT_X(CoGetClassObjectFromPackage),
    TT_X(CoGetModuleArchitecture),
    TT_X(CoRegisterConsoleHandles),
    TT_X(CoRevokeConsoleHandles),
    TT_X(CoRegisterDeviceCatalog),
    TT_X(CoRevokeDeviceCatalog),
    TT_X(CoRegisterRacActivationToken),
    TT_X(CoRevokeRacActivationToken),
    TT_X(CoSetOutgoingCallState))
