/*
 * winbio.dll: Windows Biometric Framework (WBF) client API (all 74 Win11 26100 exports).
 *
 * Implements authentic Win11 26100 no-sensor desktop behavior: real tracked session, framework,
 * and NGC authorization handles, tracked WinBioFree allocations, service provider / unit /
 * database enumeration (sync & async with tt::AppCall callback delivery), policy/setting queries,
 * in-memory biometric credential store, event & service monitors, and strict WBF error codes.
 */
#include "titania.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include "util/wipe.h"
#include "util/sysv_lock.h"
#include "security_internal.h"
#include "util/com_publish.h"
#include <map>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace tt_winbio {

/* WBF HRESULT error codes (winbio_err.h) */
constexpr HRESULT WB_E_UNSUPPORTED_FACTOR       = (HRESULT)0x80098001;
constexpr HRESULT WB_E_INVALID_UNIT             = (HRESULT)0x80098002;
constexpr HRESULT WB_E_UNKNOWN_ID               = (HRESULT)0x80098003;
constexpr HRESULT WB_E_CANCELED                 = (HRESULT)0x80098004;
constexpr HRESULT WB_E_NO_MATCH                 = (HRESULT)0x80098005;
constexpr HRESULT WB_E_INVALID_CONTROL_CODE     = (HRESULT)0x80098009;
constexpr HRESULT WB_E_DATABASE_NO_SUCH_RECORD  = (HRESULT)0x8009801B;
constexpr HRESULT WB_E_NO_CAPTURE_DATA          = (HRESULT)0x80098026;
constexpr HRESULT WB_E_INVALID_OPERATION        = (HRESULT)0x8009802C;
constexpr HRESULT WB_E_CRED_PROV_NO_CREDENTIAL  = (HRESULT)0x80098031;
constexpr HRESULT WB_E_SENSOR_UNAVAILABLE       = (HRESULT)0x80098034;
constexpr HRESULT WB_E_EVENT_MONITOR_ACTIVE     = (HRESULT)0x80098039;
constexpr HRESULT WB_E_INVALID_PROPERTY_TYPE    = (HRESULT)0x8009803A;
constexpr HRESULT WB_E_INVALID_PROPERTY_ID      = (HRESULT)0x8009803B;
constexpr HRESULT WB_E_UNSUPPORTED_PROPERTY     = (HRESULT)0x8009803C;
constexpr HRESULT WB_E_INCORRECT_SESSION_TYPE   = (HRESULT)0x8009803E;
constexpr HRESULT WB_E_INVALID_TICKET           = (HRESULT)0x80098044;
constexpr HRESULT WB_E_DATA_PROTECTION_FAILURE  = (HRESULT)0x80098046;
constexpr HRESULT WB_E_UNSUPPORTED_POOL_TYPE    = (HRESULT)0x80098048;
constexpr HRESULT WB_E_PRESENCE_MONITOR_ACTIVE  = (HRESULT)0x8009804A;
constexpr HRESULT WB_E_POLICY_PROTECTION_UNAVAIL = (HRESULT)0x80098056;
constexpr HRESULT WB_E_INVALID_IDENTITY         = (HRESULT)0x8009805D;
constexpr HRESULT WB_E_HANDLE                   = (HRESULT)0x80070006;

/* WBF biometric factor flags */
constexpr ULONG WB_TYPE_THERMAL_FACE_IMAGE  = 0x00000001u;
constexpr ULONG WB_TYPE_FACIAL_FEATURES     = 0x00000002u;
constexpr ULONG WB_TYPE_VOICE               = 0x00000004u;
constexpr ULONG WB_TYPE_FINGERPRINT         = 0x00000008u;
constexpr ULONG WB_TYPE_IRIS                = 0x00000010u;
constexpr ULONG WB_TYPE_RETINA              = 0x00000020u;
constexpr ULONG WB_TYPE_HAND_GEOMETRY       = 0x00000040u;
constexpr ULONG WB_TYPE_SIGNATURE_DYNAMICS  = 0x00000080u;
constexpr ULONG WB_TYPE_KEYSTROKE_DYNAMICS  = 0x00000100u;
constexpr ULONG WB_TYPE_LIP_MOVEMENT        = 0x00000200u;
constexpr ULONG WB_TYPE_THERMAL_HAND_IMAGE  = 0x00000400u;
constexpr ULONG WB_TYPE_GAIT                = 0x00000800u;
constexpr ULONG WB_TYPE_SCENT               = 0x00001000u;
constexpr ULONG WB_TYPE_DNA                 = 0x00002000u;
constexpr ULONG WB_TYPE_EAR_SHAPE           = 0x00004000u;
constexpr ULONG WB_TYPE_FINGER_GEOMETRY     = 0x00008000u;
constexpr ULONG WB_TYPE_PALM_PRINT          = 0x00010000u;
constexpr ULONG WB_TYPE_VEIN_PATTERN        = 0x00020000u;
constexpr ULONG WB_TYPE_FOOT_PRINT          = 0x00040000u;
constexpr ULONG WB_TYPE_ALL_VALID           = 0x0007FFFFu;

/* Pool types */
constexpr ULONG WB_POOL_SYSTEM     = 1;
constexpr ULONG WB_POOL_PRIVATE    = 2;
constexpr ULONG WB_POOL_UNASSIGNED = 3;

/* Async notification methods */
constexpr ULONG WB_ASYNC_NOTIFY_NONE     = 0;
constexpr ULONG WB_ASYNC_NOTIFY_CALLBACK = 1;
constexpr ULONG WB_ASYNC_NOTIFY_MESSAGE  = 2;

/* Async operation codes */
constexpr ULONG WB_OP_OPEN_FRAMEWORK            = 18;
constexpr ULONG WB_OP_CLOSE_FRAMEWORK           = 19;
constexpr ULONG WB_OP_ENUM_SERVICE_PROVIDERS    = 20;
constexpr ULONG WB_OP_ENUM_BIOMETRIC_UNITS      = 21;
constexpr ULONG WB_OP_ENUM_DATABASES            = 22;
constexpr ULONG WB_OP_UNIT_ARRIVAL              = 23;
constexpr ULONG WB_OP_UNIT_REMOVAL              = 24;

/* Setting source / credential state */
constexpr ULONG WB_SETTING_SOURCE_DEFAULT = 1;
constexpr ULONG WB_CREDENTIAL_SET         = 1;
constexpr ULONG WB_CREDENTIAL_NOT_SET     = 2;

/* Property types & IDs */
constexpr ULONG WB_PROP_TYPE_SESSION  = 1;
constexpr ULONG WB_PROP_TYPE_UNIT     = 2;
constexpr ULONG WB_PROP_TYPE_TEMPLATE = 3;
constexpr ULONG WB_PROP_TYPE_ACCOUNT  = 4;
constexpr ULONG WB_PROP_SAMPLE_HINT       = 1;
constexpr ULONG WB_PROP_EXTENDED_ENROLL   = 2;
constexpr ULONG WB_PROP_ANTI_SPOOF_POLICY = 6;

/* Identity types */
constexpr ULONG WB_ID_TYPE_NULL     = 0;
constexpr ULONG WB_ID_TYPE_WILDCARD = 1;
constexpr ULONG WB_ID_TYPE_GUID     = 2;
constexpr ULONG WB_ID_TYPE_SID      = 3;

/* ABI structs matching winbio_types.h */
struct WB_VERSION_ {
    DWORD MajorVersion;
    DWORD MinorVersion;
};

struct WB_BSP_SCHEMA_ {
    ULONG BiometricFactor;
    GUID  BspId;
    WCHAR Description[256];
    WCHAR Vendor[256];
    WB_VERSION_ Version;
};

struct WB_IDENTITY_ {
    ULONG Type;
    union {
        ULONG Null;
        ULONG Wildcard;
        GUID  TemplateGuid;
        struct {
            ULONG Size;
            BYTE  Data[68];
        } AccountSid;
    } Value;
};
static_assert(sizeof(WB_IDENTITY_) == 76, "WINBIO_IDENTITY ABI size");

struct WB_ANTI_SPOOF_POLICY_ {
    ULONG Action;
    ULONG Source;
};

struct WB_FILETIME_ {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};

struct WB_ASYNC_RESULT_ {
    ULONG    SessionHandle;
    ULONG    Operation;
    uint64_t SequenceNumber;
    int64_t  TimeStamp;
    HRESULT  ApiStatus;
    ULONG    UnitId;
    void    *UserData;
    alignas(8) union {
        struct {
            SIZE_T BspCount;
            WB_BSP_SCHEMA_ *BspSchemaArray;
        } EnumServiceProviders;
        struct {
            SIZE_T UnitCount;
            void  *UnitSchemaArray;
        } EnumBiometricUnits;
        struct {
            SIZE_T StorageCount;
            void  *StorageSchemaArray;
        } EnumDatabases;
        BYTE raw[128];
    } Parameters;
};
static_assert(offsetof(WB_ASYNC_RESULT_, UserData) == 32, "WINBIO_ASYNC_RESULT UserData offset");
static_assert(offsetof(WB_ASYNC_RESULT_, Parameters) == 40, "WINBIO_ASYNC_RESULT Parameters offset");

typedef void (WINAPI *PFN_WB_ASYNC_COMPLETION)(WB_ASYNC_RESULT_ *AsyncResult);
typedef void (WINAPI *PFN_WB_EVENT_CALLBACK)(void *EventCallbackContext, HRESULT OperationStatus, void *Event);

/* Built-in Microsoft Windows Biometric Service Provider GUID */
static const GUID GUID_MS_WBF_BSP = {
    0x78C864A8, 0x3D1C, 0x41D8, { 0x9F, 0x62, 0x8F, 0x8C, 0x7E, 0x3A, 0x11, 0x01 }
};

struct WbSession {
    ULONG factor = 0;
    ULONG pool_type = 0;
    ULONG flags = 0;
    bool is_async = false;
    ULONG notify_method = WB_ASYNC_NOTIFY_NONE;
    PFN_WB_ASYNC_COMPLETION async_cb = nullptr;
    void *user_data = nullptr;
    bool event_monitor_active = false;
    bool presence_monitor_active = false;
    PFN_WB_EVENT_CALLBACK event_cb = nullptr;
    void *event_ctx = nullptr;
    WB_ANTI_SPOOF_POLICY_ anti_spoof = { 0, WB_SETTING_SOURCE_DEFAULT };
};

struct WbFramework {
    ULONG notify_method = WB_ASYNC_NOTIFY_NONE;
    HWND  target_wnd = nullptr;
    UINT  msg_code = 0;
    PFN_WB_ASYNC_COMPLETION cb = nullptr;
    void *user_data = nullptr;
    uint64_t seq = 1;
};

struct WbCredKey {
    std::vector<BYTE> sid;
    ULONG type = 0;
    bool operator<(const WbCredKey &o) const {
        if (type != o.type) return type < o.type;
        return sid < o.sid;
    }
};

struct WbState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<ULONG, WbSession> sessions;
    std::unordered_map<ULONG, WbFramework> frameworks;
    std::unordered_set<uintptr_t> ngc_sessions;
    std::unordered_set<void *> allocs;
    std::unordered_map<void *, void *> child_allocs;
    std::map<WbCredKey, std::vector<BYTE>> creds;
    std::unordered_set<uintptr_t> service_monitors;
    ULONG next_session = 0x1001u;
    ULONG next_framework = 0x2001u;
    uintptr_t next_ngc = 0x5B100000u;
    uintptr_t next_monitor = 0x5B200000u;
    ULONG focus_count = 0;
    ~WbState() { for (auto &kv : creds) tt_wipe(kv.second); }
};

static WINAPI __attribute__((noinline)) WbState &wb_state()
{
    static WbState s;
    return s;
}

static void *wb_alloc(size_t bytes)
{
    if (bytes == 0) bytes = 1;
    void *p = tt_heap_alloc(bytes, true);
    if (!p) return nullptr;
    bool ok = false;
    {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        if (tt::try_hash_insert_probe(st.allocs)) {
            st.allocs.insert(p);
            ok = true;
        }
    }
    if (!ok) { tt_heap_free(p); return nullptr; }
    return p;
}

static bool wb_link_child(void *parent, void *child)
{
    if (!parent || !child) return true;
    auto &st = wb_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.child_allocs.find(parent);
    if (it != st.child_allocs.end()) {
        it->second = child;
        return true;
    }
    if (!tt::try_hash_insert_probe(st.child_allocs)) return false;
    st.child_allocs.emplace(parent, child);
    return true;
}

static bool wb_free(void *p)
{
    bool owned = false;
    void *child = nullptr;
    {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        owned = st.allocs.erase(p) > 0;
        if (owned) {
            auto cit = st.child_allocs.find(p);
            if (cit != st.child_allocs.end()) {
                if (st.allocs.erase(cit->second) > 0) child = cit->second;
                st.child_allocs.erase(cit);
            }
            for (auto it = st.child_allocs.begin(); it != st.child_allocs.end(); ) {
                if (it->second == p) it = st.child_allocs.erase(it);
                else ++it;
            }
        }
    }
    if (child) tt_heap_free(child);
    if (owned) tt_heap_free(p);
    return owned;
}

static void copy_u16_fixed(WCHAR *dst, size_t cap, const char16_t *src)
{
    size_t i = 0;
    while (i + 1 < cap && src[i]) { dst[i] = (WCHAR)src[i]; i++; }
    dst[i] = 0;
}

static bool valid_factor(ULONG factor)
{
    return factor != 0 && (factor & ~WB_TYPE_ALL_VALID) == 0;
}

static bool valid_pool(ULONG pool)
{
    return pool == WB_POOL_SYSTEM || pool == WB_POOL_PRIVATE || pool == WB_POOL_UNASSIGNED;
}

[[gnu::noinline, gnu::noipa, gnu::section(".text"), gnu::no_stack_protector]]
static WINAPI bool wb_poke_u8_ms(uint8_t *dst, uint8_t val)
{
    return dst && tt_probe_poke_copy(dst, &val, sizeof(val));
}

[[gnu::noinline, gnu::noipa, gnu::section(".text"), gnu::no_stack_protector]]
static WINAPI bool wb_poke_u64_ms(uint64_t *dst, uint64_t val)
{
    return dst && tt_probe_poke_copy(dst, &val, sizeof(val));
}

static inline __attribute__((always_inline)) bool wb_poke_size_ms(SIZE_T *dst, SIZE_T val)
{
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(dst), reinterpret_cast<void *>(val));
}

static bool probe_identity(const WB_IDENTITY_ *id, WB_IDENTITY_ &out)
{
    if (!id || !tt_probe_peek_copy(&out, id, sizeof(out))) return false;
    if (out.Type > WB_ID_TYPE_SID) return false;
    if (out.Type == WB_ID_TYPE_SID) {
        if (out.Value.AccountSid.Size < 8 || out.Value.AccountSid.Size > 68) return false;
        if (!tt_sec::sid_valid(out.Value.AccountSid.Data)) return false;
    }
    return true;
}

static std::vector<BYTE> current_user_sid_bytes()
{
    tt_sec::sid_buf sb = tt_sec::user_sid();
    DWORD len = tt_sec::sid_len(sb.b);
    return std::vector<BYTE>(sb.b, sb.b + len);
}

static WB_BSP_SCHEMA_ *alloc_default_bsp(ULONG factor, SIZE_T *cnt_out)
{
    if ((factor & WB_TYPE_FINGERPRINT) == 0) {
        *cnt_out = 0;
        return nullptr;
    }
    auto *bsp = (WB_BSP_SCHEMA_ *)wb_alloc(sizeof(WB_BSP_SCHEMA_));
    if (!bsp) { *cnt_out = 0; return nullptr; }
    bsp->BiometricFactor = WB_TYPE_FINGERPRINT;
    bsp->BspId = GUID_MS_WBF_BSP;
    copy_u16_fixed(bsp->Description, 256, u"Windows Biometric Service Provider");
    copy_u16_fixed(bsp->Vendor, 256, u"Microsoft Corporation");
    bsp->Version.MajorVersion = 10;
    bsp->Version.MinorVersion = 0;
    *cnt_out = 1;
    return bsp;
}

static void invoke_async_cb(PFN_WB_ASYNC_COMPLETION cb, WB_ASYNC_RESULT_ *res)
{
    if (!res || !tt_code_callable((const void *)cb)) {
        if (res) wb_free(res);
        return;
    }
    tt::AppCall app;
    cb(res);
}

/* =====================================================================
 * 1. Memory, Focus, Settings & Enumeration
 * ===================================================================== */

static WINAPI HRESULT tt_WinBioFree(void *Address)
{
    if (!Address) return S_OK;
    return wb_free(Address) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_WinBioAcquireFocus(void)
{
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    st.focus_count++;
    return S_OK;
}

static WINAPI HRESULT tt_WinBioReleaseFocus(void)
{
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    if (st.focus_count > 0) st.focus_count--;
    return S_OK;
}

static WINAPI HRESULT tt_WinBioGetEnabledSetting(BOOLEAN *Value, ULONG *Source)
{
    if (!Value || !tt_mem_writable(Value, sizeof(*Value)) ||
        !Source || !tt_mem_writable(Source, sizeof(*Source)))
        return E_POINTER;
    if (!wb_poke_u8_ms(Value, TRUE) || !tt::com_poke_u32_ms(Source, WB_SETTING_SOURCE_DEFAULT))
        return E_POINTER;
    return S_OK;
}

static WINAPI HRESULT tt_WinBioGetLogonSetting(BOOLEAN *Value, ULONG *Source)
{
    if (!Value || !tt_mem_writable(Value, sizeof(*Value)) ||
        !Source || !tt_mem_writable(Source, sizeof(*Source)))
        return E_POINTER;
    if (!wb_poke_u8_ms(Value, FALSE) || !tt::com_poke_u32_ms(Source, WB_SETTING_SOURCE_DEFAULT))
        return E_POINTER;
    return S_OK;
}

static WINAPI HRESULT tt_WinBioGetDomainLogonSetting(BOOLEAN *Value, ULONG *Source)
{
    if (!Value || !tt_mem_writable(Value, sizeof(*Value)) ||
        !Source || !tt_mem_writable(Source, sizeof(*Source)))
        return E_POINTER;
    if (!wb_poke_u8_ms(Value, FALSE) || !tt::com_poke_u32_ms(Source, WB_SETTING_SOURCE_DEFAULT))
        return E_POINTER;
    return S_OK;
}

static WINAPI HRESULT tt_WinBioEnumServiceProviders(ULONG Factor, WB_BSP_SCHEMA_ **BspSchemaArray, SIZE_T *BspCount)
{
    if (!BspSchemaArray || !tt_mem_writable(BspSchemaArray, sizeof(*BspSchemaArray)) ||
        !BspCount || !tt_mem_writable(BspCount, sizeof(*BspCount)))
        return E_POINTER;
    if (!tt::com_clear(BspSchemaArray) || !wb_poke_size_ms(BspCount, 0))
        return E_POINTER;
    if (Factor == 0) return E_INVALIDARG;
    if (!valid_factor(Factor)) return WB_E_UNSUPPORTED_FACTOR;
    SIZE_T cnt = 0;
    WB_BSP_SCHEMA_ *arr = alloc_default_bsp(Factor, &cnt);
    if ((Factor & WB_TYPE_FINGERPRINT) && !arr) return E_OUTOFMEMORY;
    if (!wb_poke_size_ms(BspCount, cnt) || !tt::com_poke_ptr_ms(reinterpret_cast<void **>(BspSchemaArray), arr)) {
        (void)wb_poke_size_ms(BspCount, 0);
        if (arr) wb_free(arr);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_WinBioEnumBiometricUnits(ULONG Factor, void **UnitSchemaArray, SIZE_T *UnitCount)
{
    if (!UnitSchemaArray || !tt_mem_writable(UnitSchemaArray, sizeof(*UnitSchemaArray)) ||
        !UnitCount || !tt_mem_writable(UnitCount, sizeof(*UnitCount)))
        return E_POINTER;
    if (!tt::com_clear(UnitSchemaArray) || !wb_poke_size_ms(UnitCount, 0))
        return E_POINTER;
    if (Factor == 0) return E_INVALIDARG;
    if (!valid_factor(Factor)) return WB_E_UNSUPPORTED_FACTOR;
    return S_OK;
}

static WINAPI HRESULT tt_WinBioEnumDatabases(ULONG Factor, void **StorageSchemaArray, SIZE_T *StorageCount)
{
    if (!StorageSchemaArray || !tt_mem_writable(StorageSchemaArray, sizeof(*StorageSchemaArray)) ||
        !StorageCount || !tt_mem_writable(StorageCount, sizeof(*StorageCount)))
        return E_POINTER;
    if (!tt::com_clear(StorageSchemaArray) || !wb_poke_size_ms(StorageCount, 0))
        return E_POINTER;
    if (Factor == 0) return E_INVALIDARG;
    if (!valid_factor(Factor)) return WB_E_UNSUPPORTED_FACTOR;
    return S_OK;
}

/* =====================================================================
 * 2. Framework & Session Lifecycle (Sync & Async)
 * ===================================================================== */

static WINAPI HRESULT tt_WinBioAsyncOpenFramework(ULONG NotificationMethod, HWND TargetWindow, UINT MessageCode,
                                                  PFN_WB_ASYNC_COMPLETION CallbackRoutine, void *UserData,
                                                  BOOL AsynchronousOpen, ULONG *FrameworkHandle)
{
    if (!FrameworkHandle || !tt::com_poke_u32_ms(FrameworkHandle, 0))
        return E_POINTER;
    if (NotificationMethod != WB_ASYNC_NOTIFY_CALLBACK && NotificationMethod != WB_ASYNC_NOTIFY_MESSAGE)
        return E_INVALIDARG;
    if (NotificationMethod == WB_ASYNC_NOTIFY_CALLBACK) {
        if (!tt_code_callable((const void *)CallbackRoutine))
            return E_INVALIDARG;
    } else {
        if (!TargetWindow || MessageCode == 0) return E_INVALIDARG;
    }

    ULONG fh = 0;
    {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.frameworks)) return E_OUTOFMEMORY;
        fh = st.next_framework++;
        WbFramework f;
        f.notify_method = NotificationMethod;
        f.target_wnd = TargetWindow;
        f.msg_code = MessageCode;
        f.cb = CallbackRoutine;
        f.user_data = UserData;
        st.frameworks[fh] = f;
    }
    if (!tt_probe_poke_copy(FrameworkHandle, &fh, sizeof fh)) {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        st.frameworks.erase(fh);
        return E_POINTER;
    }
    if (AsynchronousOpen && NotificationMethod == WB_ASYNC_NOTIFY_CALLBACK) {
        auto *res = (WB_ASYNC_RESULT_ *)wb_alloc(sizeof(WB_ASYNC_RESULT_));
        if (res) {
            res->SessionHandle = fh;
            res->Operation = WB_OP_OPEN_FRAMEWORK;
            res->SequenceNumber = 1;
            res->ApiStatus = S_OK;
            res->UserData = UserData;
            invoke_async_cb(CallbackRoutine, res);
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_WinBioCloseFramework(ULONG FrameworkHandle)
{
    if (FrameworkHandle == 0) return WB_E_HANDLE;
    auto &st = wb_state();
    tt::SysvScopedLock lk(st.mu);
    return st.frameworks.erase(FrameworkHandle) ? S_OK : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioAsyncEnumServiceProviders(ULONG FrameworkHandle, ULONG Factor)
{
    if (Factor == 0) return E_INVALIDARG;
    if (!valid_factor(Factor)) return WB_E_UNSUPPORTED_FACTOR;
    WbFramework fw;
    uint64_t seq = 0;
    {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.frameworks.find(FrameworkHandle);
        if (it == st.frameworks.end()) return WB_E_HANDLE;
        seq = ++it->second.seq;
        fw = it->second;
    }
    if (fw.notify_method == WB_ASYNC_NOTIFY_CALLBACK && fw.cb) {
        auto *res = (WB_ASYNC_RESULT_ *)wb_alloc(sizeof(WB_ASYNC_RESULT_));
        if (!res) return E_OUTOFMEMORY;
        SIZE_T cnt = 0;
        WB_BSP_SCHEMA_ *arr = alloc_default_bsp(Factor, &cnt);
        if ((Factor & WB_TYPE_FINGERPRINT) && !arr) {
            wb_free(res);
            return E_OUTOFMEMORY;
        }
        if (arr && !wb_link_child(res, arr)) {
            wb_free(arr);
            wb_free(res);
            return E_OUTOFMEMORY;
        }
        res->SessionHandle = FrameworkHandle;
        res->Operation = WB_OP_ENUM_SERVICE_PROVIDERS;
        res->SequenceNumber = seq;
        res->ApiStatus = S_OK;
        res->UserData = fw.user_data;
        res->Parameters.EnumServiceProviders.BspCount = cnt;
        res->Parameters.EnumServiceProviders.BspSchemaArray = arr;
        invoke_async_cb(fw.cb, res);
    }
    return S_OK;
}

static WINAPI HRESULT tt_WinBioAsyncEnumBiometricUnits(ULONG FrameworkHandle, ULONG Factor)
{
    if (Factor == 0) return E_INVALIDARG;
    if (!valid_factor(Factor)) return WB_E_UNSUPPORTED_FACTOR;
    WbFramework fw;
    uint64_t seq = 0;
    {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.frameworks.find(FrameworkHandle);
        if (it == st.frameworks.end()) return WB_E_HANDLE;
        seq = ++it->second.seq;
        fw = it->second;
    }
    if (fw.notify_method == WB_ASYNC_NOTIFY_CALLBACK && fw.cb) {
        auto *res = (WB_ASYNC_RESULT_ *)wb_alloc(sizeof(WB_ASYNC_RESULT_));
        if (!res) return E_OUTOFMEMORY;
        res->SessionHandle = FrameworkHandle;
        res->Operation = WB_OP_ENUM_BIOMETRIC_UNITS;
        res->SequenceNumber = seq;
        res->ApiStatus = S_OK;
        res->UserData = fw.user_data;
        invoke_async_cb(fw.cb, res);
    }
    return S_OK;
}

static WINAPI HRESULT tt_WinBioAsyncEnumDatabases(ULONG FrameworkHandle, ULONG Factor)
{
    if (Factor == 0) return E_INVALIDARG;
    if (!valid_factor(Factor)) return WB_E_UNSUPPORTED_FACTOR;
    WbFramework fw;
    uint64_t seq = 0;
    {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.frameworks.find(FrameworkHandle);
        if (it == st.frameworks.end()) return WB_E_HANDLE;
        seq = ++it->second.seq;
        fw = it->second;
    }
    if (fw.notify_method == WB_ASYNC_NOTIFY_CALLBACK && fw.cb) {
        auto *res = (WB_ASYNC_RESULT_ *)wb_alloc(sizeof(WB_ASYNC_RESULT_));
        if (!res) return E_OUTOFMEMORY;
        res->SessionHandle = FrameworkHandle;
        res->Operation = WB_OP_ENUM_DATABASES;
        res->SequenceNumber = seq;
        res->ApiStatus = S_OK;
        res->UserData = fw.user_data;
        invoke_async_cb(fw.cb, res);
    }
    return S_OK;
}

static WINAPI HRESULT tt_WinBioAsyncMonitorFrameworkChanges(ULONG FrameworkHandle, ULONG ChangeTypes)
{
    if (ChangeTypes == 0 || (ChangeTypes & ~3u) != 0) return E_INVALIDARG;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    if (!st.frameworks.count(FrameworkHandle)) return WB_E_HANDLE;
    return S_OK;
}

static HRESULT validate_session_params(ULONG Factor, ULONG PoolType, ULONG Flags,
                                       ULONG *UnitArray, SIZE_T UnitCount, GUID *DatabaseId)
{
    (void)Flags;
    if (Factor == 0) return E_INVALIDARG;
    if (!valid_factor(Factor)) return WB_E_UNSUPPORTED_FACTOR;
    if (!valid_pool(PoolType)) return WB_E_UNSUPPORTED_POOL_TYPE;
    if (PoolType == WB_POOL_SYSTEM) {
        if (UnitArray != nullptr || UnitCount != 0) return E_INVALIDARG;
    } else if (PoolType == WB_POOL_PRIVATE) {
        size_t bytes = 0;
        if (!UnitArray || UnitCount == 0 || !tt::checked_mul(UnitCount, sizeof(ULONG), &bytes) ||
            !tt_mem_readable(UnitArray, bytes))
            return E_INVALIDARG;
        return WB_E_INVALID_UNIT;
    }
    if (DatabaseId && (uintptr_t)DatabaseId > 4u && !tt_mem_readable(DatabaseId, sizeof(GUID)))
        return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_WinBioOpenSession(ULONG Factor, ULONG PoolType, ULONG Flags,
                                           ULONG *UnitArray, SIZE_T UnitCount, GUID *DatabaseId,
                                           ULONG *SessionHandle)
{
    if (!SessionHandle || !tt::com_poke_u32_ms(SessionHandle, 0))
        return E_POINTER;
    HRESULT hr = validate_session_params(Factor, PoolType, Flags, UnitArray, UnitCount, DatabaseId);
    if (hr < 0) return hr;

    ULONG sh = 0;
    {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.sessions)) return E_OUTOFMEMORY;
        sh = st.next_session++;
        WbSession s;
        s.factor = Factor;
        s.pool_type = PoolType;
        s.flags = Flags;
        st.sessions[sh] = s;
    }
    if (!tt_probe_poke_copy(SessionHandle, &sh, sizeof sh)) {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        st.sessions.erase(sh);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_WinBioAsyncOpenSession(ULONG Factor, ULONG PoolType, ULONG Flags,
                                                ULONG *UnitArray, SIZE_T UnitCount, GUID *DatabaseId,
                                                ULONG NotificationMethod, HWND TargetWindow, UINT MessageCode,
                                                PFN_WB_ASYNC_COMPLETION CallbackRoutine, void *UserData,
                                                BOOL AsynchronousOpen, ULONG *SessionHandle)
{
    (void)AsynchronousOpen;
    if (!SessionHandle || !tt::com_poke_u32_ms(SessionHandle, 0))
        return E_POINTER;
    if (NotificationMethod != WB_ASYNC_NOTIFY_CALLBACK && NotificationMethod != WB_ASYNC_NOTIFY_MESSAGE)
        return E_INVALIDARG;
    if (NotificationMethod == WB_ASYNC_NOTIFY_CALLBACK) {
        if (!tt_code_callable((const void *)CallbackRoutine))
            return E_INVALIDARG;
    } else {
        if (!TargetWindow || MessageCode == 0) return E_INVALIDARG;
    }
    HRESULT hr = validate_session_params(Factor, PoolType, Flags, UnitArray, UnitCount, DatabaseId);
    if (hr < 0) return hr;

    ULONG sh = 0;
    {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.sessions)) return E_OUTOFMEMORY;
        sh = st.next_session++;
        WbSession s;
        s.factor = Factor;
        s.pool_type = PoolType;
        s.flags = Flags;
        s.is_async = true;
        s.notify_method = NotificationMethod;
        s.async_cb = CallbackRoutine;
        s.user_data = UserData;
        st.sessions[sh] = s;
    }
    if (!tt_probe_poke_copy(SessionHandle, &sh, sizeof sh)) {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        st.sessions.erase(sh);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_WinBioCloseSession(ULONG SessionHandle)
{
    if (SessionHandle == 0) return WB_E_HANDLE;
    auto &st = wb_state();
    tt::SysvScopedLock lk(st.mu);
    return st.sessions.erase(SessionHandle) ? S_OK : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioWait(ULONG SessionHandle)
{
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? S_OK : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioCancel(ULONG SessionHandle)
{
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? S_OK : WB_E_HANDLE;
}

/* =====================================================================
 * 3. Properties, Enrollments, Capture, Verify, Identify, Monitors
 * ===================================================================== */

static WINAPI HRESULT tt_WinBioGetProperty(ULONG SessionHandle, ULONG PropertyType, ULONG PropertyId,
                                           ULONG UnitId, WB_IDENTITY_ *Identity, BYTE SubFactor,
                                           void **PropertyBuffer, SIZE_T *PropertyBufferSize)
{
    (void)UnitId; (void)SubFactor;
    if (!PropertyBuffer || !tt_mem_writable(PropertyBuffer, sizeof(*PropertyBuffer)) ||
        !PropertyBufferSize || !tt_mem_writable(PropertyBufferSize, sizeof(*PropertyBufferSize)))
        return E_POINTER;
    if (!tt::com_clear(PropertyBuffer) || !wb_poke_size_ms(PropertyBufferSize, 0))
        return E_POINTER;

    if (Identity) {
        WB_IDENTITY_ tmp{};
        if (!probe_identity(Identity, tmp)) return WB_E_INVALID_IDENTITY;
    }

    WbSession snap;
    {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.sessions.find(SessionHandle);
        if (it == st.sessions.end()) return WB_E_HANDLE;
        snap = it->second;
    }

    if (PropertyType == WB_PROP_TYPE_UNIT) return WB_E_INVALID_UNIT;
    if (PropertyType == WB_PROP_TYPE_TEMPLATE) return WB_E_DATABASE_NO_SUCH_RECORD;
    if (PropertyType != WB_PROP_TYPE_SESSION && PropertyType != WB_PROP_TYPE_ACCOUNT)
        return WB_E_INVALID_PROPERTY_TYPE;

    void *p = nullptr;
    SIZE_T sz = 0;
    if (PropertyId == WB_PROP_SAMPLE_HINT) {
        auto *v = (ULONG *)wb_alloc(sizeof(ULONG));
        if (!v) return E_OUTOFMEMORY;
        *v = 0;
        p = v;
        sz = sizeof(ULONG);
    } else if (PropertyId == WB_PROP_ANTI_SPOOF_POLICY) {
        auto *v = (WB_ANTI_SPOOF_POLICY_ *)wb_alloc(sizeof(WB_ANTI_SPOOF_POLICY_));
        if (!v) return E_OUTOFMEMORY;
        *v = snap.anti_spoof;
        p = v;
        sz = sizeof(WB_ANTI_SPOOF_POLICY_);
    } else {
        return WB_E_INVALID_PROPERTY_ID;
    }
    if (!wb_poke_size_ms(PropertyBufferSize, sz) || !tt::com_poke_ptr_ms(PropertyBuffer, p)) {
        (void)wb_poke_size_ms(PropertyBufferSize, 0);
        wb_free(p);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_WinBioSetProperty(ULONG SessionHandle, ULONG PropertyType, ULONG PropertyId,
                                           ULONG UnitId, WB_IDENTITY_ *Identity, BYTE SubFactor,
                                           void *PropertyBuffer, SIZE_T PropertyBufferSize)
{
    (void)UnitId; (void)SubFactor;
    if (!PropertyBuffer || PropertyBufferSize == 0 || !tt_mem_readable(PropertyBuffer, PropertyBufferSize))
        return E_INVALIDARG;
    if (Identity) {
        WB_IDENTITY_ tmp{};
        if (!probe_identity(Identity, tmp)) return WB_E_INVALID_IDENTITY;
    }

    WB_ANTI_SPOOF_POLICY_ pol{};
    if (PropertyType == WB_PROP_TYPE_UNIT) {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        return st.sessions.count(SessionHandle) ? WB_E_INVALID_UNIT : WB_E_HANDLE;
    }
    if (PropertyType != WB_PROP_TYPE_SESSION && PropertyType != WB_PROP_TYPE_ACCOUNT)
        return WB_E_INVALID_PROPERTY_TYPE;
    if (PropertyId != WB_PROP_ANTI_SPOOF_POLICY) return WB_E_UNSUPPORTED_PROPERTY;
    if (PropertyBufferSize < sizeof(WB_ANTI_SPOOF_POLICY_)) return E_INVALIDARG;
    if (!tt_probe_peek_copy(&pol, PropertyBuffer, sizeof(pol))) return E_INVALIDARG;

    auto &st = wb_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.sessions.find(SessionHandle);
    if (it == st.sessions.end()) return WB_E_HANDLE;
    it->second.anti_spoof = pol;
    return S_OK;
}

static WINAPI HRESULT tt_WinBioGetEnrolledFactors(WB_IDENTITY_ *AccountOwner, ULONG *EnrolledFactors)
{
    if (!EnrolledFactors || !tt::com_poke_u32_ms(EnrolledFactors, 0))
        return E_POINTER;
    WB_IDENTITY_ id{};
    if (!probe_identity(AccountOwner, id)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_WinBioEnumEnrollments(ULONG SessionHandle, ULONG UnitId, WB_IDENTITY_ *Identity,
                                               BYTE **SubFactorArray, SIZE_T *SubFactorCount)
{
    (void)UnitId;
    if (!SubFactorArray || !tt_mem_writable(SubFactorArray, sizeof(*SubFactorArray)) ||
        !SubFactorCount || !tt_mem_writable(SubFactorCount, sizeof(*SubFactorCount)))
        return E_POINTER;
    if (!tt::com_clear(SubFactorArray) || !wb_poke_size_ms(SubFactorCount, 0))
        return E_POINTER;
    WB_IDENTITY_ id{};
    if (!probe_identity(Identity, id)) return E_INVALIDARG;
    auto &st = wb_state();
    tt::SysvScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_INVALID_UNIT : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioLockUnit(ULONG SessionHandle, ULONG UnitId)
{
    (void)UnitId;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_INVALID_UNIT : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioUnlockUnit(ULONG SessionHandle, ULONG UnitId)
{
    (void)UnitId;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_INVALID_UNIT : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioControlUnit(ULONG SessionHandle, ULONG UnitId, ULONG Component, ULONG ControlCode,
                                           BYTE *SendBuffer, SIZE_T SendBufferSize, BYTE *ReceiveBuffer,
                                           SIZE_T ReceiveDataSize, SIZE_T *ReceiveDataSizeOut, ULONG *OperationStatus)
{
    (void)UnitId; (void)Component; (void)ControlCode;
    if (ReceiveDataSizeOut && !tt_mem_writable(ReceiveDataSizeOut, sizeof(*ReceiveDataSizeOut))) return E_POINTER;
    if (OperationStatus && !tt_mem_writable(OperationStatus, sizeof(*OperationStatus))) return E_POINTER;
    if (ReceiveDataSizeOut && !wb_poke_size_ms(ReceiveDataSizeOut, 0)) return E_POINTER;
    if (OperationStatus && !tt::com_poke_u32_ms(OperationStatus, 0)) return E_POINTER;
    if (SendBufferSize && (!SendBuffer || !tt_mem_readable(SendBuffer, SendBufferSize))) return E_INVALIDARG;
    if (ReceiveDataSize && (!ReceiveBuffer || !tt_mem_writable(ReceiveBuffer, ReceiveDataSize))) return E_INVALIDARG;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_INVALID_UNIT : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioControlUnitPrivileged(ULONG SessionHandle, ULONG UnitId, ULONG Component, ULONG ControlCode,
                                                     BYTE *SendBuffer, SIZE_T SendBufferSize, BYTE *ReceiveBuffer,
                                                     SIZE_T ReceiveDataSize, SIZE_T *ReceiveDataSizeOut, ULONG *OperationStatus)
{
    return tt_WinBioControlUnit(SessionHandle, UnitId, Component, ControlCode, SendBuffer, SendBufferSize,
                                ReceiveBuffer, ReceiveDataSize, ReceiveDataSizeOut, OperationStatus);
}

static WINAPI HRESULT tt_WinBioDeleteTemplate(ULONG SessionHandle, ULONG UnitId, WB_IDENTITY_ *Identity, BYTE SubFactor)
{
    (void)UnitId; (void)SubFactor;
    WB_IDENTITY_ id{};
    if (!probe_identity(Identity, id)) return E_INVALIDARG;
    auto &st = wb_state();
    tt::SysvScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_INVALID_UNIT : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioEnrollBegin(ULONG SessionHandle, BYTE SubFactor, ULONG UnitId)
{
    (void)SubFactor; (void)UnitId;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_INVALID_UNIT : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioEnrollSelect(ULONG SessionHandle, uint64_t SelectorValue)
{
    (void)SelectorValue;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_INVALID_OPERATION : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioEnrollCapture(ULONG SessionHandle, ULONG *RejectDetail)
{
    if (RejectDetail && !tt::com_poke_u32_ms(RejectDetail, 0)) return E_POINTER;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_SENSOR_UNAVAILABLE : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioEnrollCaptureWithCallback(ULONG SessionHandle, void *EnrollCallback, void *EnrollCallbackContext)
{
    (void)EnrollCallbackContext;
    if (!tt_code_callable(EnrollCallback)) return E_INVALIDARG;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_SENSOR_UNAVAILABLE : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioEnrollCommit(ULONG SessionHandle, WB_IDENTITY_ *Identity, BOOLEAN *IsNewTemplate)
{
    if (Identity && !tt_mem_writable(Identity, sizeof(*Identity))) return E_POINTER;
    if (IsNewTemplate && !tt_mem_writable(IsNewTemplate, sizeof(*IsNewTemplate))) return E_POINTER;
    if (Identity && !tt_poke_zero(Identity, sizeof(*Identity))) return E_POINTER;
    if (IsNewTemplate && !wb_poke_u8_ms(IsNewTemplate, FALSE)) return E_POINTER;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_INVALID_OPERATION : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioEnrollDiscard(ULONG SessionHandle)
{
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_INVALID_OPERATION : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioCaptureSample(ULONG SessionHandle, BYTE Purpose, BYTE Flags,
                                             ULONG *UnitId, void **Sample, SIZE_T *SampleSize, ULONG *RejectDetail)
{
    (void)Purpose; (void)Flags;
    if (UnitId && !tt_mem_writable(UnitId, sizeof(*UnitId))) return E_POINTER;
    if (Sample && !tt_mem_writable(Sample, sizeof(*Sample))) return E_POINTER;
    if (SampleSize && !tt_mem_writable(SampleSize, sizeof(*SampleSize))) return E_POINTER;
    if (RejectDetail && !tt_mem_writable(RejectDetail, sizeof(*RejectDetail))) return E_POINTER;
    if (UnitId && !tt::com_poke_u32_ms(UnitId, 0)) return E_POINTER;
    if (Sample && !tt::com_clear(Sample)) return E_POINTER;
    if (SampleSize && !wb_poke_size_ms(SampleSize, 0)) return E_POINTER;
    if (RejectDetail && !tt::com_poke_u32_ms(RejectDetail, 0)) return E_POINTER;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_SENSOR_UNAVAILABLE : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioCaptureSampleWithCallback(ULONG SessionHandle, BYTE Purpose, BYTE Flags,
                                                         void *CaptureCallback, void *CaptureCallbackContext)
{
    (void)Purpose; (void)Flags; (void)CaptureCallbackContext;
    if (!tt_code_callable(CaptureCallback)) return E_INVALIDARG;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_SENSOR_UNAVAILABLE : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioIdentify(ULONG SessionHandle, ULONG *UnitId, WB_IDENTITY_ *Identity,
                                        BYTE *SubFactor, ULONG *RejectDetail)
{
    if (UnitId && !tt_mem_writable(UnitId, sizeof(*UnitId))) return E_POINTER;
    if (Identity && !tt_mem_writable(Identity, sizeof(*Identity))) return E_POINTER;
    if (SubFactor && !tt_mem_writable(SubFactor, sizeof(*SubFactor))) return E_POINTER;
    if (RejectDetail && !tt_mem_writable(RejectDetail, sizeof(*RejectDetail))) return E_POINTER;
    if (UnitId && !tt::com_poke_u32_ms(UnitId, 0)) return E_POINTER;
    if (Identity && !tt_poke_zero(Identity, sizeof(*Identity))) return E_POINTER;
    if (SubFactor && !wb_poke_u8_ms(SubFactor, 0)) return E_POINTER;
    if (RejectDetail && !tt::com_poke_u32_ms(RejectDetail, 0)) return E_POINTER;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_SENSOR_UNAVAILABLE : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioIdentifyWithCallback(ULONG SessionHandle, void *IdentifyCallback, void *IdentifyCallbackContext)
{
    (void)IdentifyCallbackContext;
    if (!tt_code_callable(IdentifyCallback)) return E_INVALIDARG;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_SENSOR_UNAVAILABLE : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioVerify(ULONG SessionHandle, WB_IDENTITY_ *Identity, BYTE SubFactor,
                                      ULONG *UnitId, BOOLEAN *Match, ULONG *RejectDetail)
{
    (void)SubFactor;
    if (UnitId && !tt_mem_writable(UnitId, sizeof(*UnitId))) return E_POINTER;
    if (Match && !tt_mem_writable(Match, sizeof(*Match))) return E_POINTER;
    if (RejectDetail && !tt_mem_writable(RejectDetail, sizeof(*RejectDetail))) return E_POINTER;
    if (UnitId && !tt::com_poke_u32_ms(UnitId, 0)) return E_POINTER;
    if (Match && !wb_poke_u8_ms(Match, FALSE)) return E_POINTER;
    if (RejectDetail && !tt::com_poke_u32_ms(RejectDetail, 0)) return E_POINTER;
    WB_IDENTITY_ id{};
    if (!probe_identity(Identity, id)) return E_INVALIDARG;
    auto &st = wb_state();
    tt::SysvScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_SENSOR_UNAVAILABLE : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioVerifyWithCallback(ULONG SessionHandle, WB_IDENTITY_ *Identity, BYTE SubFactor,
                                                  void *VerifyCallback, void *VerifyCallbackContext)
{
    (void)SubFactor; (void)VerifyCallbackContext;
    WB_IDENTITY_ id{};
    if (!probe_identity(Identity, id)) return E_INVALIDARG;
    if (!tt_code_callable(VerifyCallback)) return E_INVALIDARG;
    auto &st = wb_state();
    tt::SysvScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_SENSOR_UNAVAILABLE : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioLocateSensor(ULONG SessionHandle, ULONG *UnitId)
{
    if (!UnitId || !tt::com_poke_u32_ms(UnitId, 0)) return E_POINTER;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_SENSOR_UNAVAILABLE : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioLocateSensorWithCallback(ULONG SessionHandle, void *LocateCallback, void *LocateCallbackContext)
{
    (void)LocateCallbackContext;
    if (!tt_code_callable(LocateCallback)) return E_INVALIDARG;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_SENSOR_UNAVAILABLE : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioLogonIdentifiedUser(ULONG SessionHandle)
{
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_UNKNOWN_ID : WB_E_HANDLE;
}

static WINAPI HRESULT tt__BioLogonIdentifiedUser(ULONG SessionHandle)
{
    return tt_WinBioLogonIdentifiedUser(SessionHandle);
}

static WINAPI HRESULT tt_WinBioMonitorPresence(ULONG SessionHandle, ULONG UnitId)
{
    (void)UnitId;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    auto it = st.sessions.find(SessionHandle);
    if (it == st.sessions.end()) return WB_E_HANDLE;
    if (!it->second.is_async) return WB_E_INCORRECT_SESSION_TYPE;
    if (it->second.presence_monitor_active) return WB_E_PRESENCE_MONITOR_ACTIVE;
    return WB_E_INVALID_UNIT;
}

static WINAPI HRESULT tt_WinBioRegisterEventMonitor(ULONG SessionHandle, ULONG EventMask,
                                                    PFN_WB_EVENT_CALLBACK EventCallback, void *EventCallbackContext)
{
    if (EventMask == 0 || !tt_code_callable((const void *)EventCallback))
        return E_INVALIDARG;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    auto it = st.sessions.find(SessionHandle);
    if (it == st.sessions.end()) return WB_E_HANDLE;
    if (it->second.event_monitor_active) return WB_E_EVENT_MONITOR_ACTIVE;
    it->second.event_monitor_active = true;
    it->second.event_cb = EventCallback;
    it->second.event_ctx = EventCallbackContext;
    return S_OK;
}

static WINAPI HRESULT tt_WinBioUnregisterEventMonitor(ULONG SessionHandle)
{
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    auto it = st.sessions.find(SessionHandle);
    if (it == st.sessions.end()) return WB_E_HANDLE;
    if (!it->second.event_monitor_active) return E_INVALIDARG;
    it->second.event_monitor_active = false;
    it->second.event_cb = nullptr;
    it->second.event_ctx = nullptr;
    return S_OK;
}

/* =====================================================================
 * 4. Credentials Store
 * ===================================================================== */

static WINAPI HRESULT tt_WinBioSetCredential(ULONG Type, BYTE *Credential, SIZE_T CredentialSize, ULONG Format)
{
    if (Type != 1 && Type != 2 && Type != 3) return E_INVALIDARG;
    if (Format != 1 && Format != 2 && Format != 3) return E_INVALIDARG;
    if (!Credential || CredentialSize == 0 || !tt_mem_readable(Credential, CredentialSize))
        return E_INVALIDARG;
    std::vector<BYTE> data;
    tt_wipe_on_exit<std::vector<BYTE>> wipe_data{ data };
    if (!tt::try_vec_grow(data, CredentialSize)) return E_OUTOFMEMORY;
    data.resize(CredentialSize);
    if (!tt_peek_copy(data.data(), Credential, CredentialSize)) return E_INVALIDARG;
    WbCredKey key{ current_user_sid_bytes(), Type };
    std::vector<BYTE> old_data;
    {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.creds.find(key);
        if (it != st.creds.end()) {
            old_data = std::move(it->second);
            it->second = std::move(data);
        } else {
            if (!tt::try_alloc_probe(sizeof(decltype(st.creds)::value_type) + sizeof(void *) * 4u + 64u))
                return E_OUTOFMEMORY;
            st.creds.emplace(std::move(key), std::move(data));
        }
    }
    if (!old_data.empty()) tt_wipe(old_data);
    return S_OK;
}

static WINAPI HRESULT tt_WinBioGetCredentialState(WB_IDENTITY_ Identity, ULONG Type, ULONG *CredentialState)
{
    if (!CredentialState || !tt::com_poke_u32_ms(CredentialState, WB_CREDENTIAL_NOT_SET))
        return E_POINTER;
    if (Type != 1 && Type != 2 && Type != 3) return E_INVALIDARG;
    std::vector<BYTE> sid;
    if (Identity.Type == WB_ID_TYPE_SID) {
        if (Identity.Value.AccountSid.Size < 8 || Identity.Value.AccountSid.Size > 68 ||
            !tt_sec::sid_valid(Identity.Value.AccountSid.Data))
            return E_INVALIDARG;
        sid.assign(Identity.Value.AccountSid.Data, Identity.Value.AccountSid.Data + Identity.Value.AccountSid.Size);
    } else if (Identity.Type == WB_ID_TYPE_WILDCARD || Identity.Type == WB_ID_TYPE_NULL) {
        sid = current_user_sid_bytes();
    } else {
        return E_INVALIDARG;
    }
    bool found = false;
    {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        found = st.creds.count(WbCredKey{ sid, Type }) > 0;
    }
    return tt::com_poke_u32_ms(CredentialState, found ? WB_CREDENTIAL_SET : WB_CREDENTIAL_NOT_SET) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_WinBioRemoveCredential(WB_IDENTITY_ Identity, ULONG Type)
{
    if (Type != 1 && Type != 2 && Type != 3) return E_INVALIDARG;
    std::vector<BYTE> sid;
    if (Identity.Type == WB_ID_TYPE_SID) {
        if (Identity.Value.AccountSid.Size < 8 || Identity.Value.AccountSid.Size > 68 ||
            !tt_sec::sid_valid(Identity.Value.AccountSid.Data))
            return E_INVALIDARG;
        sid.assign(Identity.Value.AccountSid.Data, Identity.Value.AccountSid.Data + Identity.Value.AccountSid.Size);
    } else if (Identity.Type == WB_ID_TYPE_WILDCARD || Identity.Type == WB_ID_TYPE_NULL) {
        sid = current_user_sid_bytes();
    } else {
        return E_INVALIDARG;
    }
    auto &st = wb_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.creds.find(WbCredKey{ sid, Type });
    if (it == st.creds.end()) return WB_E_CRED_PROV_NO_CREDENTIAL;
    tt_wipe(it->second);
    st.creds.erase(it);
    return S_OK;
}

static WINAPI HRESULT tt_WinBioRemoveAllCredentials(void)
{
    auto &st = wb_state();
    tt::SysvScopedLock lk(st.mu);
    for (auto &kv : st.creds) tt_wipe(kv.second);
    st.creds.clear();
    return S_OK;
}

static WINAPI HRESULT tt_WinBioRemoveAllDomainCredentials(void)
{
    auto &st = wb_state();
    tt::SysvScopedLock lk(st.mu);
    for (auto it = st.creds.begin(); it != st.creds.end(); ) {
        if (it->first.type == 2) { tt_wipe(it->second); it = st.creds.erase(it); }
        else ++it;
    }
    return S_OK;
}

static WINAPI HRESULT tt_WinBioSetMSACredential(BYTE *Credential, SIZE_T CredentialSize, ULONG Format)
{
    return tt_WinBioSetCredential(3, Credential, CredentialSize, Format);
}

/* =====================================================================
 * 5. Win10/11 Ticket, Protection, NGC, Service Monitor & Misc Exports
 * ===================================================================== */

static WINAPI HRESULT tt_WinBioNotifyPasswordChange(void *UserSid, ULONG Flags)
{
    (void)Flags;
    if (UserSid && !tt_sec::sid_readable_valid(UserSid)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_WinBioDiscardTicket(ULONG SessionHandle, uint64_t Ticket)
{
    (void)Ticket;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_INVALID_TICKET : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioEnrollAuthorize(ULONG SessionHandle, void *AuthData, SIZE_T AuthDataSize)
{
    if (AuthDataSize && (!AuthData || !tt_mem_readable(AuthData, AuthDataSize))) return E_INVALIDARG;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_INVALID_OPERATION : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioEnrollRevoke(ULONG SessionHandle)
{
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? S_OK : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioGetCredentialWithTicket(ULONG SessionHandle, uint64_t Ticket,
                                                       BYTE **Credential, SIZE_T *CredentialSize)
{
    (void)Ticket;
    if (!Credential || !tt_mem_writable(Credential, sizeof(*Credential)) ||
        !CredentialSize || !tt_mem_writable(CredentialSize, sizeof(*CredentialSize)))
        return E_POINTER;
    if (!tt::com_clear(Credential) || !wb_poke_size_ms(CredentialSize, 0))
        return E_POINTER;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_INVALID_TICKET : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioGetGestureMetadata(ULONG SessionHandle, void **Metadata, SIZE_T *MetadataSize)
{
    if (!Metadata || !tt_mem_writable(Metadata, sizeof(*Metadata)) ||
        !MetadataSize || !tt_mem_writable(MetadataSize, sizeof(*MetadataSize)))
        return E_POINTER;
    if (!tt::com_clear(Metadata) || !wb_poke_size_ms(MetadataSize, 0))
        return E_POINTER;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.sessions.count(SessionHandle) ? WB_E_NO_CAPTURE_DATA : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioGetLastBioUseTime(WB_IDENTITY_ *Identity, WB_FILETIME_ *LastUseTime)
{
    if (!LastUseTime || !tt_poke_zero(LastUseTime, sizeof(*LastUseTime))) return E_POINTER;
    if (Identity) {
        WB_IDENTITY_ id{};
        if (!probe_identity(Identity, id)) return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_WinBioGetPolicyProtectionSupport(ULONG Factor, BOOLEAN *Supported)
{
    if (!Supported || !wb_poke_u8_ms(Supported, FALSE)) return E_POINTER;
    if (Factor == 0) return E_INVALIDARG;
    if (!valid_factor(Factor)) return WB_E_UNSUPPORTED_FACTOR;
    return S_OK;
}

static WINAPI HRESULT tt_WinBioGetProtectionPolicy(WB_IDENTITY_ *Identity, void **Policy, SIZE_T *PolicySize)
{
    if (!Policy || !tt_mem_writable(Policy, sizeof(*Policy)) ||
        !PolicySize || !tt_mem_writable(PolicySize, sizeof(*PolicySize)))
        return E_POINTER;
    if (!tt::com_clear(Policy) || !wb_poke_size_ms(PolicySize, 0))
        return E_POINTER;
    if (Identity) {
        WB_IDENTITY_ id{};
        if (!probe_identity(Identity, id)) return E_INVALIDARG;
    }
    return WB_E_POLICY_PROTECTION_UNAVAIL;
}

static WINAPI HRESULT tt_WinBioIdentifyAndReleaseTicket(ULONG SessionHandle, ULONG *UnitId, WB_IDENTITY_ *Identity,
                                                        BYTE *SubFactor, ULONG *RejectDetail, uint64_t *Ticket)
{
    if ((UnitId && !tt_mem_writable(UnitId, sizeof(*UnitId))) ||
        (Identity && !tt_mem_writable(Identity, sizeof(*Identity))) ||
        (SubFactor && !tt_mem_writable(SubFactor, sizeof(*SubFactor))) ||
        (RejectDetail && !tt_mem_writable(RejectDetail, sizeof(*RejectDetail))) ||
        (Ticket && !tt_mem_writable(Ticket, sizeof(*Ticket))))
        return E_POINTER;
    if (Ticket && !wb_poke_u64_ms(Ticket, 0)) return E_POINTER;
    return tt_WinBioIdentify(SessionHandle, UnitId, Identity, SubFactor, RejectDetail);
}

static WINAPI HRESULT tt_WinBioVerifyAndReleaseTicket(ULONG SessionHandle, WB_IDENTITY_ *Identity, BYTE SubFactor,
                                                      ULONG *UnitId, BOOLEAN *Match, ULONG *RejectDetail, uint64_t *Ticket)
{
    if ((UnitId && !tt_mem_writable(UnitId, sizeof(*UnitId))) ||
        (Match && !tt_mem_writable(Match, sizeof(*Match))) ||
        (RejectDetail && !tt_mem_writable(RejectDetail, sizeof(*RejectDetail))) ||
        (Ticket && !tt_mem_writable(Ticket, sizeof(*Ticket))))
        return E_POINTER;
    if (Ticket && !wb_poke_u64_ms(Ticket, 0)) return E_POINTER;
    return tt_WinBioVerify(SessionHandle, Identity, SubFactor, UnitId, Match, RejectDetail);
}

static WINAPI HRESULT tt_WinBioNgcOpenAuthorizationSession(HANDLE *AuthSessionHandle)
{
    if (!tt::com_clear(AuthSessionHandle))
        return E_POINTER;
    uintptr_t h = 0;
    {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.ngc_sessions)) return E_OUTOFMEMORY;
        h = st.next_ngc;
        st.next_ngc += 4;
        st.ngc_sessions.insert(h);
    }
    HANDLE hv = (HANDLE)h;
    if (!tt_probe_poke_copy(AuthSessionHandle, &hv, sizeof hv)) {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        st.ngc_sessions.erase(h);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_WinBioNgcCloseAuthorizationSession(HANDLE AuthSessionHandle)
{
    if (!AuthSessionHandle) return WB_E_HANDLE;
    auto &st = wb_state();
    tt::SysvScopedLock lk(st.mu);
    return st.ngc_sessions.erase((uintptr_t)AuthSessionHandle) ? S_OK : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioNgcAuthorizeEnrollment(HANDLE AuthSessionHandle, ULONG SessionHandle,
                                                     void *AuthData, SIZE_T AuthDataSize)
{
    if (AuthDataSize && (!AuthData || !tt_mem_readable(AuthData, AuthDataSize))) return E_INVALIDARG;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    if (!st.ngc_sessions.count((uintptr_t)AuthSessionHandle) || !st.sessions.count(SessionHandle))
        return WB_E_HANDLE;
    return WB_E_SENSOR_UNAVAILABLE;
}

static WINAPI HRESULT tt_WinBioNgcGetAuthorizationWithTicket(HANDLE AuthSessionHandle, uint64_t Ticket,
                                                             void **AuthOut, SIZE_T *AuthOutSize)
{
    (void)Ticket;
    if (!AuthOut || !tt_mem_writable(AuthOut, sizeof(*AuthOut)) ||
        !AuthOutSize || !tt_mem_writable(AuthOutSize, sizeof(*AuthOutSize)))
        return E_POINTER;
    if (!tt::com_clear(AuthOut) || !wb_poke_size_ms(AuthOutSize, 0))
        return E_POINTER;
    auto &st = wb_state();
    tt::ScopedLock lk(st.mu);
    return st.ngc_sessions.count((uintptr_t)AuthSessionHandle) ? WB_E_INVALID_TICKET : WB_E_HANDLE;
}

static WINAPI HRESULT tt_WinBioProtectData(WB_IDENTITY_ *Identity, BYTE *Plaintext, SIZE_T PlaintextSize,
                                           BYTE **ProtectedData, SIZE_T *ProtectedDataSize)
{
    if (!ProtectedData || !tt_mem_writable(ProtectedData, sizeof(*ProtectedData)) ||
        !ProtectedDataSize || !tt_mem_writable(ProtectedDataSize, sizeof(*ProtectedDataSize)))
        return E_POINTER;
    if (!tt::com_clear(ProtectedData) || !wb_poke_size_ms(ProtectedDataSize, 0))
        return E_POINTER;
    if (Identity) {
        WB_IDENTITY_ id{};
        if (!probe_identity(Identity, id)) return E_INVALIDARG;
    }
    if (!Plaintext || PlaintextSize == 0 || !tt_mem_readable(Plaintext, PlaintextSize))
        return E_INVALIDARG;
    return WB_E_DATA_PROTECTION_FAILURE;
}

static WINAPI HRESULT tt_WinBioProtectDataWithPolicy(WB_IDENTITY_ *Identity, void *Policy, SIZE_T PolicySize,
                                                     BYTE *Plaintext, SIZE_T PlaintextSize,
                                                     BYTE **ProtectedData, SIZE_T *ProtectedDataSize)
{
    if (!ProtectedData || !tt_mem_writable(ProtectedData, sizeof(*ProtectedData)) ||
        !ProtectedDataSize || !tt_mem_writable(ProtectedDataSize, sizeof(*ProtectedDataSize)))
        return E_POINTER;
    if (!tt::com_clear(ProtectedData) || !wb_poke_size_ms(ProtectedDataSize, 0))
        return E_POINTER;
    if (PolicySize && (!Policy || !tt_mem_readable(Policy, PolicySize))) return E_INVALIDARG;
    return tt_WinBioProtectData(Identity, Plaintext, PlaintextSize, ProtectedData, ProtectedDataSize);
}

static WINAPI HRESULT tt_WinBioUnprotectData(BYTE *ProtectedData, SIZE_T ProtectedDataSize,
                                             BYTE **Plaintext, SIZE_T *PlaintextSize)
{
    if (!Plaintext || !tt_mem_writable(Plaintext, sizeof(*Plaintext)) ||
        !PlaintextSize || !tt_mem_writable(PlaintextSize, sizeof(*PlaintextSize)))
        return E_POINTER;
    if (!tt::com_clear(Plaintext) || !wb_poke_size_ms(PlaintextSize, 0))
        return E_POINTER;
    if (!ProtectedData || ProtectedDataSize == 0 || !tt_mem_readable(ProtectedData, ProtectedDataSize))
        return E_INVALIDARG;
    return WB_E_DATA_PROTECTION_FAILURE;
}

static WINAPI HRESULT tt_WinBioRegisterServiceMonitor(void *Callback, void *Context, void **MonitorHandle)
{
    (void)Context;
    if (!tt::com_clear(MonitorHandle)) return E_POINTER;
    if (!tt_code_callable(Callback)) return E_INVALIDARG;
    uintptr_t tok = 0;
    {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.service_monitors)) return E_OUTOFMEMORY;
        tok = st.next_monitor;
        st.next_monitor += 4;
        st.service_monitors.insert(tok);
    }
    void *tv = (void *)tok;
    if (!tt_probe_poke_copy(MonitorHandle, &tv, sizeof tv)) {
        auto &st = wb_state();
        tt::SysvScopedLock lk(st.mu);
        st.service_monitors.erase(tok);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_WinBioUnregisterServiceMonitor(void *MonitorHandle)
{
    if (!MonitorHandle) return E_INVALIDARG;
    auto &st = wb_state();
    tt::SysvScopedLock lk(st.mu);
    return st.service_monitors.erase((uintptr_t)MonitorHandle) ? S_OK : E_INVALIDARG;
}

} /* namespace tt_winbio */

using namespace tt_winbio;

TT_EXPORTS("winbio", winbio_api,
    TT_X(WinBioAcquireFocus),
    TT_X(WinBioAsyncEnumBiometricUnits),
    TT_X(WinBioAsyncEnumDatabases),
    TT_X(WinBioAsyncEnumServiceProviders),
    TT_X(WinBioAsyncMonitorFrameworkChanges),
    TT_X(WinBioAsyncOpenFramework),
    TT_X(WinBioAsyncOpenSession),
    TT_X(WinBioCancel),
    TT_X(WinBioCaptureSample),
    TT_X(WinBioCaptureSampleWithCallback),
    TT_X(WinBioCloseFramework),
    TT_X(WinBioCloseSession),
    TT_X(WinBioControlUnit),
    TT_X(WinBioControlUnitPrivileged),
    TT_X(WinBioDeleteTemplate),
    TT_X(WinBioDiscardTicket),
    TT_X(WinBioEnrollAuthorize),
    TT_X(WinBioEnrollBegin),
    TT_X(WinBioEnrollCapture),
    TT_X(WinBioEnrollCaptureWithCallback),
    TT_X(WinBioEnrollCommit),
    TT_X(WinBioEnrollDiscard),
    TT_X(WinBioEnrollRevoke),
    TT_X(WinBioEnrollSelect),
    TT_X(WinBioEnumBiometricUnits),
    TT_X(WinBioEnumDatabases),
    TT_X(WinBioEnumEnrollments),
    TT_X(WinBioEnumServiceProviders),
    TT_X(WinBioFree),
    TT_X(WinBioGetCredentialState),
    TT_X(WinBioGetCredentialWithTicket),
    TT_X(WinBioGetDomainLogonSetting),
    TT_X(WinBioGetEnabledSetting),
    TT_X(WinBioGetEnrolledFactors),
    TT_X(WinBioGetGestureMetadata),
    TT_X(WinBioGetLastBioUseTime),
    TT_X(WinBioGetLogonSetting),
    TT_X(WinBioGetPolicyProtectionSupport),
    TT_X(WinBioGetProperty),
    TT_X(WinBioGetProtectionPolicy),
    TT_X(WinBioIdentify),
    TT_X(WinBioIdentifyAndReleaseTicket),
    TT_X(WinBioIdentifyWithCallback),
    TT_X(WinBioLocateSensor),
    TT_X(WinBioLocateSensorWithCallback),
    TT_X(WinBioLockUnit),
    TT_X(WinBioLogonIdentifiedUser),
    TT_X(WinBioMonitorPresence),
    TT_X(WinBioNgcAuthorizeEnrollment),
    TT_X(WinBioNgcCloseAuthorizationSession),
    TT_X(WinBioNgcGetAuthorizationWithTicket),
    TT_X(WinBioNgcOpenAuthorizationSession),
    TT_X(WinBioNotifyPasswordChange),
    TT_X(WinBioOpenSession),
    TT_X(WinBioProtectData),
    TT_X(WinBioProtectDataWithPolicy),
    TT_X(WinBioRegisterEventMonitor),
    TT_X(WinBioRegisterServiceMonitor),
    TT_X(WinBioReleaseFocus),
    TT_X(WinBioRemoveAllCredentials),
    TT_X(WinBioRemoveAllDomainCredentials),
    TT_X(WinBioRemoveCredential),
    TT_X(WinBioSetCredential),
    TT_X(WinBioSetMSACredential),
    TT_X(WinBioSetProperty),
    TT_X(WinBioUnlockUnit),
    TT_X(WinBioUnprotectData),
    TT_X(WinBioUnregisterEventMonitor),
    TT_X(WinBioUnregisterServiceMonitor),
    TT_X(WinBioVerify),
    TT_X(WinBioVerifyAndReleaseTicket),
    TT_X(WinBioVerifyWithCallback),
    TT_X(WinBioWait),
    TT_X(_BioLogonIdentifiedUser))
