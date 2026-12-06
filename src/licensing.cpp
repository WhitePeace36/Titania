/*
 * Licensing & System Integrity builtins:
 *   - slc.dll, sppc.dll (Software Licensing Client / Software Protection Platform Client)
 *   - amsi.dll (Antimalware Scan Interface)
 *   - wldp.dll (Windows Lockdown Policy)
 *   - apphelp.dll (Application Compatibility Client)
 *
 * Every export validates untrusted caller pointers (tt_mem_readable / tt_mem_writable),
 * reads/writes caller buffers alignment-safely via memcpy, tracks handles under mutexes,
 * and returns honest Windows HRESULTs / Win32 error codes.
 */
#include "titania.h"
#include "com.h"
#include <pthread.h>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

/* ---- alignment-safe untrusted pointer helpers ---- */

bool read_guid(const void *p, GUID *out)
{
    if (!p || !tt_mem_readable(p, sizeof(GUID))) return false;
    memcpy(out, p, sizeof(GUID));
    return true;
}

void store_u32(void *p, DWORD v) { memcpy(p, &v, sizeof(DWORD)); }
void store_u64(void *p, UINT64 v) { memcpy(p, &v, sizeof(UINT64)); }
void store_ptr(void *p, void *v) { memcpy(p, &v, sizeof(void *)); }

bool is_valid_file_handle(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) return false;
    typedef DWORD (WINAPI *GetFileType_t)(HANDLE);
    static const GetFileType_t get_type = (GetFileType_t)tt_builtin_lookup("kernel32", "GetFileType");
    if (!get_type) return true;
    DWORD saved = tt_get_last_error();
    DWORD ft = get_type(h);
    tt_set_last_error(saved);
    return ft != 0;
}

/* Safe, alignment-agnostic, zero-allocation UTF-16LE string probe (1 syscall per 4 KB page, no length cap). */
bool probe_wstr(const WCHAR *s, bool *out_empty = nullptr)
{
    size_t len = 0;
    if (!tt_safe_wcsnlen(s, SIZE_MAX, &len)) return false;
    if (out_empty) *out_empty = (len == 0);
    return true;
}

/* Safe, alignment-agnostic UTF-16LE string reader (probing 1 byte per 4 KB page without faulting). */
bool read_wstr(const WCHAR *s, std::u16string &out, size_t max_chars = 16384)
{
    out.clear();
    size_t len = 0;
    if (!tt_safe_wcsnlen(s, max_chars, &len) || len >= max_chars) return false;
    out.resize(len);
    if (len) memcpy(out.data(), s, len * sizeof(WCHAR));
    return true;
}

bool ascii_ieq(const std::u16string &a, const char16_t *b)
{
    size_t i = 0;
    for (; i < a.size() && b[i]; i++) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + 32);
        if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + 32);
        if (ca != cb) return false;
    }
    return i == a.size() && b[i] == 0;
}

bool is_null_guid(const GUID &g)
{
    static constexpr GUID zero = {};
    return g == zero;
}

/* ==================================================================
 *  slc.dll & sppc.dll (Software Licensing Client)
 * ================================================================== */

typedef GUID SLID;
typedef void *HSLC;

enum SLDATATYPE : DWORD {
    SL_DATA_NONE     = 0,
    SL_DATA_SZ       = 1,
    SL_DATA_BINARY   = 3,
    SL_DATA_DWORD    = 4,
    SL_DATA_MULTI_SZ = 7,
    SL_DATA_SUM      = 100,
};

enum SLIDTYPE : DWORD {
    SL_ID_APPLICATION       = 0,
    SL_ID_PRODUCT_SKU       = 1,
    SL_ID_LICENSE_FILE      = 2,
    SL_ID_LICENSE           = 3,
    SL_ID_PKEY              = 4,
    SL_ID_ALL_LICENSES      = 5,
    SL_ID_ALL_LICENSE_FILES = 6,
    SL_ID_STORE_TOKEN       = 7,
    SL_ID_LAST              = 8,
};

enum SLLICENSINGSTATUS : DWORD {
    SL_LICENSING_STATUS_UNLICENSED      = 0,
    SL_LICENSING_STATUS_LICENSED        = 1,
    SL_LICENSING_STATUS_IN_GRACE_PERIOD = 2,
    SL_LICENSING_STATUS_NOTIFICATION    = 3,
    SL_LICENSING_STATUS_LAST            = 4,
};

struct SL_LICENSING_STATUS {
    SLID   SkuId;
    DWORD  eStatus;
    DWORD  dwGraceTime;
    DWORD  dwTotalGraceDays;
    HRESULT hrReason;
    UINT64 qwValidityExpiration;
};
static_assert(sizeof(SL_LICENSING_STATUS) == 40, "SL_LICENSING_STATUS ABI size");
static_assert(alignof(SL_LICENSING_STATUS) == 8, "SL_LICENSING_STATUS ABI alignment");
static_assert(offsetof(SL_LICENSING_STATUS, SkuId) == 0);
static_assert(offsetof(SL_LICENSING_STATUS, eStatus) == 16);
static_assert(offsetof(SL_LICENSING_STATUS, dwGraceTime) == 20);
static_assert(offsetof(SL_LICENSING_STATUS, dwTotalGraceDays) == 24);
static_assert(offsetof(SL_LICENSING_STATUS, hrReason) == 28);
static_assert(offsetof(SL_LICENSING_STATUS, qwValidityExpiration) == 32);

constexpr HRESULT SL_E_RIGHT_NOT_CONSUMED         = (HRESULT)0xC004F002;
constexpr HRESULT SL_E_LICENSE_FILE_NOT_INSTALLED = (HRESULT)0xC004F011;
constexpr HRESULT SL_E_VALUE_NOT_FOUND            = (HRESULT)0xC004F012;
constexpr HRESULT SL_E_RIGHT_NOT_GRANTED          = (HRESULT)0xC004F013;
constexpr HRESULT SL_E_PKEY_NOT_INSTALLED         = (HRESULT)0xC004F014;
constexpr HRESULT SL_E_PRODUCT_SKU_NOT_INSTALLED  = (HRESULT)0xC004F015;
constexpr HRESULT SL_E_DATATYPE_MISMATCHED        = (HRESULT)0xC004F01E;
constexpr HRESULT SL_E_REARM_COUNT_EXCEEDED       = (HRESULT)0xC004D307;
constexpr HRESULT SL_HRESULT_INVALID_HANDLE       = (HRESULT)0x80070006;
constexpr UINT    SL_MAX_BLOB_BYTES               = 16u * 1024u * 1024u;

typedef void *HSLP;

enum SL_GENUINE_STATE : DWORD {
    SL_GEN_STATE_IS_GENUINE      = 0,
    SL_GEN_STATE_INVALID_LICENSE = 1,
    SL_GEN_STATE_TAMPERED        = 2,
    SL_GEN_STATE_OFFLINE         = 3,
    SL_GEN_STATE_LAST            = 4,
};
static_assert(sizeof(SL_GENUINE_STATE) == 4, "SL_GENUINE_STATE ABI size");

struct SL_ACTIVATION_INFO_HEADER {
    DWORD cbSize;
    DWORD type;
};
static_assert(sizeof(SL_ACTIVATION_INFO_HEADER) == 8, "SL_ACTIVATION_INFO_HEADER ABI size");

constexpr DWORD SL_REARM_REBOOT_REQUIRED = 1u;

/* Standard Windows OS Application ID {55c92734-d682-4d71-983e-d6ec3f16059f},
 * Windows 10 Professional Retail SKU ID {4de7cb65-cdf1-4de9-8ae8-e3cce27b9f2c},
 * and built-in default Windows 10 Pro Product Key ID {7f1b5208-2f3e-4c4b-9e6a-0c8b7f4d1a30}. */
TT_GUID(WINDOWS_APP_ID,      0x55c92734, 0xd682, 0x4d71, 0x98, 0x3e, 0xd6, 0xec, 0x3f, 0x16, 0x05, 0x9f);
TT_GUID(WINDOWS_PRO_SKU_ID,  0x4de7cb65, 0xcdf1, 0x4de9, 0x8a, 0xe8, 0xe3, 0xcc, 0xe2, 0x7b, 0x9f, 0x2c);
TT_GUID(WINDOWS_PRO_PKEY_ID, 0x7f1b5208, 0x2f3e, 0x4c4b, 0x9e, 0x6a, 0x0c, 0x8b, 0x7f, 0x4d, 0x1a, 0x30);

struct GuidHash {
    size_t operator()(const GUID &g) const noexcept
    {
        uint64_t a = 0, b = 0;
        memcpy(&a, &g, 8);
        memcpy(&b, (const uint8_t *)&g + 8, 8);
        uint64_t h = a ^ (b * 0x9E3779B97F4A7C15ULL + 0x517CC1B727220A95ULL);
        return (size_t)(h ^ (h >> 32));
    }
};

struct SLLicenseEntry {
    SLID id;
    std::vector<BYTE> blob;
    std::u16string name;
    std::u16string description;
};

struct SLPKeyEntry {
    SLID id;
    SLID app_id;
    SLID sku_id;
    std::u16string algorithm;
    std::u16string key_string;
    std::u16string partial_key;
    std::u16string channel;
    std::vector<BYTE> specific_data;
};

struct SLPolicyCtxEntry {
    SLID app_id;
    SLID sku_id;
    DWORD flags;
};

struct SLEventRegEntry {
    HSLC hSLC;
    std::u16string event_id;
    SLID app_id;
    HANDLE client_handle;
    HANDLE dup_handle;
};

struct SLGenuineValue {
    SLDATATYPE type;
    std::vector<BYTE> data;
};

struct SLPluginEntry {
    std::u16string path;
    DWORD flags;
};

pthread_mutex_t sl_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_rwlock_t sl_ev_rwlock = PTHREAD_RWLOCK_INITIALIZER;
std::unordered_set<uintptr_t> sl_handles;
uint32_t sl_next_id = 1;

std::unordered_map<GUID, SLLicenseEntry, GuidHash> sl_licenses;
std::unordered_map<GUID, SLPKeyEntry, GuidHash> sl_pkeys;
std::unordered_map<GUID, SLID, GuidHash> sl_current_pkey;
bool sl_default_pkey_uninstalled = false;

std::unordered_map<uintptr_t, SLPolicyCtxEntry> sl_policy_handles;
uint32_t sl_next_policy_id = 1;

std::vector<SLEventRegEntry> sl_events;
std::unordered_map<GUID, std::unordered_map<std::u16string, SLGenuineValue>, GuidHash> sl_genuine_store;
std::unordered_map<uintptr_t, std::vector<BYTE>> sl_auth_data;
std::unordered_map<GUID, std::u16string, GuidHash> sl_offline_iids;
std::unordered_map<GUID, std::u16string, GuidHash> sl_offline_cids;
std::unordered_map<GUID, std::vector<BYTE>, GuidHash> sl_rts_overrides;
std::vector<std::vector<BYTE>> sl_store_tokens;
std::unordered_map<std::u16string, SLPluginEntry> sl_plugins;
DWORD sl_remaining_rearms = 1001u;

std::u16string ascii_lower(const std::u16string &s)
{
    std::u16string r = s;
    for (char16_t &c : r) {
        if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
    }
    return r;
}

SLID sl_derive_guid(uint64_t domain_seed, const void *data, size_t len)
{
    uint64_t h1 = 0xCBF29CE484222325ULL ^ domain_seed;
    uint64_t h2 = 0x84222325CBF29CE4ULL ^ (domain_seed * 0x100000001B3ULL);
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0; i < len; i++) {
        h1 ^= p[i];
        h1 *= 0x100000001B3ULL;
        h2 ^= (uint64_t)(p[i] ^ (uint8_t)(i & 0xFF));
        h2 *= 0x9E3779B185EBCA87ULL;
        h2 ^= (h2 >> 29);
    }
    uint8_t raw[16] = {};
    memcpy(raw, &h1, 8);
    memcpy(raw + 8, &h2, 8);
    raw[7] = (uint8_t)((raw[7] & 0x0Fu) | 0x50u);
    raw[8] = (uint8_t)((raw[8] & 0x3Fu) | 0x80u);
    SLID g = {};
    memcpy(&g, raw, 16);
    return g;
}

void sl_close_handles_unlocked(const std::vector<HANDLE> &handles)
{
    if (handles.empty()) return;
    /* Brief wrlock/unlock barrier ensures no concurrent SLFireEvent (holding rdlock)
     * is still using any of these duplicated handles before CloseHandle. */
    pthread_rwlock_wrlock(&sl_ev_rwlock);
    pthread_rwlock_unlock(&sl_ev_rwlock);
    typedef BOOL (WINAPI *CloseHandle_t)(HANDLE);
    static const CloseHandle_t close_handle = (CloseHandle_t)tt_builtin_lookup("kernel32", "CloseHandle");
    if (close_handle) {
        DWORD saved = tt_get_last_error();
        for (HANDLE h : handles) {
            if (h && h != INVALID_HANDLE_VALUE) close_handle(h);
        }
        tt_set_last_error(saved);
    }
}

bool sl_duplicate_event_handle(HANDLE src, HANDLE *out_dup)
{
    typedef BOOL (WINAPI *DuplicateHandle_t)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD);
    static const DuplicateHandle_t dup_handle = (DuplicateHandle_t)tt_builtin_lookup("kernel32", "DuplicateHandle");
    if (!dup_handle) {
        *out_dup = src;
        return true;
    }
    HANDLE self = (HANDLE)(intptr_t)-1;
    HANDLE dup = nullptr;
    DWORD saved = tt_get_last_error();
    BOOL ok = dup_handle(self, src, self, &dup, 0x0002u /* EVENT_MODIFY_STATE */, FALSE, 0);
    tt_set_last_error(saved);
    if (!ok || !dup) return false;
    *out_dup = dup;
    return true;
}

bool is_valid_event_handle(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) return false;
    typedef NTSTATUS (WINAPI *NtQueryEvent_t)(HANDLE, int, void *, ULONG, ULONG *);
    static const NtQueryEvent_t query_ev = (NtQueryEvent_t)tt_builtin_lookup("ntdll", "NtQueryEvent");
    if (!query_ev) return true;
    DWORD saved = tt_get_last_error();
    LONG info[2] = { 0, 0 };
    NTSTATUS st = query_ev(h, 0, info, sizeof(info), nullptr);
    tt_set_last_error(saved);
    return st == 0 || st == (NTSTATUS)0xC0000022 /* STATUS_ACCESS_DENIED */;
}

bool sl_valid_handle(HSLC h)
{
    if (!h) return false;
    pthread_mutex_lock(&sl_lock);
    bool ok = sl_handles.find((uintptr_t)h) != sl_handles.end();
    pthread_mutex_unlock(&sl_lock);
    return ok;
}

SLPKeyEntry sl_make_default_pkey(void)
{
    SLPKeyEntry e = {};
    e.id          = WINDOWS_PRO_PKEY_ID;
    e.app_id      = WINDOWS_APP_ID;
    e.sku_id      = WINDOWS_PRO_SKU_ID;
    e.algorithm   = u"msft:rm/algorithm/pkey/2009";
    e.key_string  = u"VK7JG-NPHTM-C97JM-9MPGT-3V66T";
    e.partial_key = u"3V66T";
    e.channel     = u"Retail";
    return e;
}

SLID sl_compute_pkey_id(const std::u16string &alg, const std::u16string &key, const BYTE *extra, UINT cb_extra)
{
    std::vector<uint8_t> buf;
    std::u16string lalg = ascii_lower(alg);
    std::u16string lkey = ascii_lower(key);
    buf.reserve((lalg.size() + lkey.size() + 2) * 2 + cb_extra);
    auto append = [&](const void *p, size_t n) {
        if (!n) return;
        size_t old = buf.size();
        buf.resize(old + n);
        memcpy(buf.data() + old, p, n);
    };
    append(lalg.data(), lalg.size() * 2);
    uint16_t sep = 0;
    append(&sep, 2);
    append(lkey.data(), lkey.size() * 2);
    append(&sep, 2);
    if (cb_extra && extra) append(extra, cb_extra);
    return sl_derive_guid(0x504B455949443031ULL, buf.data(), buf.size());
}

std::u16string sl_extract_partial_key(const std::u16string &key)
{
    if (key.size() <= 5) return key;
    return key.substr(key.size() - 5);
}

std::u16string sl_format_offline_iid(const SLID &sku)
{
    uint64_t a = 0, b = 0;
    memcpy(&a, &sku, 8);
    memcpy(&b, (const uint8_t *)&sku + 8, 8);
    std::u16string out;
    out.reserve(63);
    uint64_t state = a ^ (b * 0x9E3779B97F4A7C15ULL) ^ 0x534C494944303031ULL;
    for (int i = 0; i < 63; i++) {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        out.push_back((char16_t)(u'0' + ((state >> 33) % 10)));
    }
    return out;
}

/* Helper to allocate a LocalAlloc buffer (freed by caller via LocalFree) and copy payload.
 * Callers must validate peDataType/pcbValue/ppbValue with tt_mem_writable upfront. */
HRESULT sl_return_blob(SLDATATYPE type, const void *data, UINT size, SLDATATYPE *peDataType, UINT *pcbValue, BYTE **ppbValue)
{
    BYTE *buf = (BYTE *)tt_local_alloc(size ? size : 1, false);
    if (!buf) return E_OUTOFMEMORY;
    if (size) memcpy(buf, data, size);
    if (peDataType) store_u32(peDataType, (DWORD)type);
    store_u32(pcbValue, size);
    store_ptr(ppbValue, buf);
    return S_OK;
}

HRESULT sl_return_sz(const char16_t *s, SLDATATYPE *peDataType, UINT *pcbValue, BYTE **ppbValue)
{
    size_t len = 0;
    while (s[len]) len++;
    UINT bytes = (UINT)((len + 1) * sizeof(char16_t));
    return sl_return_blob(SL_DATA_SZ, s, bytes, peDataType, pcbValue, ppbValue);
}

HRESULT sl_return_dword(DWORD v, SLDATATYPE *peDataType, UINT *pcbValue, BYTE **ppbValue)
{
    return sl_return_blob(SL_DATA_DWORD, &v, sizeof(v), peDataType, pcbValue, ppbValue);
}

/* Default Windows 10 Pro (22H2, build 19045) licensing policy values. */
struct sl_policy_dword { const char16_t *name; DWORD value; };
struct sl_policy_sz    { const char16_t *name; const char16_t *value; };

static constexpr sl_policy_dword sl_default_dwords[] = {
    { u"Kernel-WindowsMaxMemAllowedx64",                                  2097152u }, /* 2 TB (Windows 10 Pro x64) */
    { u"Kernel-WindowsMaxMemAllowedx86",                                  4096u    }, /* 4 GB (Windows 10 Pro x86) */
    { u"Kernel-ProductInfo",                                              0x30u    }, /* PRODUCT_PROFESSIONAL */
    { u"Kernel-MUI-Number-Allowed",                                       1000u    },
    { u"Kernel-ExpirationDate",                                           0u       },
    { u"Kernel-OneCore-DeviceFamilyID",                                   3u       }, /* Desktop */
    { u"Security-SPP-GenuineLocalStatus",                                 1u       }, /* Genuine */
    { u"Security-SPP-GenuineLocalStatus-0000",                            1u       },
    { u"Security-SPP-Action-StateData",                                   1u       },
    { u"Shell-InBoxGames-FreeCell-EnableGame",                            1u       },
    { u"Shell-InBoxGames-Hearts-EnableGame",                              1u       },
    { u"Shell-InBoxGames-Minesweeper-EnableGame",                         1u       },
    { u"Shell-InBoxGames-PurblePlace-EnableGame",                         1u       },
    { u"Shell-InBoxGames-Shanghai-EnableGame",                            1u       },
    { u"Shell-InBoxGames-Solitaire-EnableGame",                           1u       },
    { u"Shell-InBoxGames-SpiderSolitaire-EnableGame",                     1u       },
    { u"Shell-PremiumInBoxGames-Chess-EnableGame",                        1u       },
    { u"TerminalServices-RemoteConnectionManager-AllowRemoteConnections", 1u       },
    { u"TerminalServices-RemoteConnectionManager-MaxUserSessions",        0u       },
    { u"microsoft-windows-core-AllowMultipleSessions",                    0u       },
    { u"ContentDeliveryManager-License-ContentDeliveryAllowed",           1u       },
    { u"Winlogon-Licensing-AllowMultipleSessions",                        0u       },
    { u"CodeIntegrity-AllowConfigurablePolicy-CustomKernelSigners",       0u       },
};

static constexpr sl_policy_sz sl_default_szs[] = {
    { u"Kernel-MUI-Language-Allowed",    u"EMPTY" },
    { u"Kernel-MUI-Language-Disallowed", u"EMPTY" },
    { u"Kernel-BrandingInfo",            u"Windows 10 Pro" },
};

/* Look up a Windows licensing policy value: first via ntdll!NtQueryLicenseValue
 * (HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions\ProductPolicy), then the built-in
 * Windows 10 Pro policy table. */
bool sl_lookup_windows_policy(const std::u16string &name, SLDATATYPE *out_type, std::vector<BYTE> &out_data)
{
    typedef NTSTATUS (WINAPI *NtQueryLicenseValue_t)(UNICODE_STRING *, ULONG *, void *, ULONG, ULONG *);
    static const NtQueryLicenseValue_t query_nt = (NtQueryLicenseValue_t)tt_builtin_lookup("ntdll", "NtQueryLicenseValue");
    if (query_nt && name.size() * 2 <= 0xFFFEu) {
        std::vector<WCHAR> tmp(name.begin(), name.end());
        UNICODE_STRING u = {};
        u.Length = (USHORT)(tmp.size() * 2);
        u.MaximumLength = u.Length;
        u.Buffer = tmp.data();
        ULONG type = 0, need = 0;
        NTSTATUS st = query_nt(&u, &type, nullptr, 0, &need);
        if (st == 0 || st == (NTSTATUS)0xC0000023 /* STATUS_BUFFER_TOO_SMALL */) {
            out_data.resize(need);
            ULONG got = 0;
            if (need == 0 || query_nt(&u, &type, out_data.data(), need, &got) == 0) {
                out_data.resize(need ? got : 0);
                *out_type = (SLDATATYPE)type;
                return true;
            }
        }
    }
    for (const auto &e : sl_default_dwords) {
        if (ascii_ieq(name, e.name)) {
            *out_type = SL_DATA_DWORD;
            out_data.resize(sizeof(DWORD));
            memcpy(out_data.data(), &e.value, sizeof(DWORD));
            return true;
        }
    }
    for (const auto &e : sl_default_szs) {
        if (ascii_ieq(name, e.name)) {
            size_t n = 0;
            while (e.value[n]) n++;
            *out_type = SL_DATA_SZ;
            out_data.resize((n + 1) * sizeof(char16_t));
            memcpy(out_data.data(), e.value, out_data.size());
            return true;
        }
    }
    return false;
}

} /* anonymous namespace */

static WINAPI HRESULT tt_SLOpen(HSLC *phSLC)
{
    if (!phSLC) return E_INVALIDARG;
    if (!tt_mem_writable(phSLC, sizeof(HSLC))) return E_POINTER;
    pthread_mutex_lock(&sl_lock);
    uintptr_t token = 0;
    for (uint32_t tries = 0; tries < 0x10000u; tries++) {
        uint32_t id = sl_next_id++;
        if (id == 0) id = sl_next_id++;
        uintptr_t cand = (uintptr_t)(0x534C0000u ^ (id & 0xFFFFu));
        if (id > 0xFFFFu) cand = (uintptr_t)(0x53000000u | (id & 0x00FFFFFFu));
        if (cand && sl_handles.find(cand) == sl_handles.end()) {
            sl_handles.insert(cand);
            token = cand;
            break;
        }
    }
    pthread_mutex_unlock(&sl_lock);
    if (!token) return E_OUTOFMEMORY;
    store_ptr(phSLC, (HSLC)token);
    TT_TRACE("slc: SLOpen -> %p\n", (void *)token);
    return S_OK;
}

static WINAPI HRESULT tt_SLClose(HSLC hSLC)
{
    if (!hSLC) return E_INVALIDARG;
    std::vector<HANDLE> to_close;
    pthread_mutex_lock(&sl_lock);
    size_t erased = sl_handles.erase((uintptr_t)hSLC);
    if (erased) {
        sl_auth_data.erase((uintptr_t)hSLC);
        for (auto it = sl_events.begin(); it != sl_events.end(); ) {
            if (it->hSLC == hSLC) {
                if (it->dup_handle) to_close.push_back(it->dup_handle);
                it = sl_events.erase(it);
            } else {
                ++it;
            }
        }
    }
    pthread_mutex_unlock(&sl_lock);
    if (!erased) return E_INVALIDARG;
    sl_close_handles_unlocked(to_close);
    TT_TRACE("slc: SLClose(%p)\n", hSLC);
    return S_OK;
}

static WINAPI HRESULT tt_SLGetWindowsInformation(LPCWSTR pwszValueName, SLDATATYPE *peDataType, UINT *pcbValue, BYTE **ppbValue)
{
    if (!pwszValueName || !pcbValue || !ppbValue) return E_INVALIDARG;
    if (!tt_mem_writable(pcbValue, sizeof(UINT)) || !tt_mem_writable(ppbValue, sizeof(BYTE *))) return E_POINTER;
    if (peDataType && !tt_mem_writable(peDataType, sizeof(SLDATATYPE))) return E_POINTER;

    std::u16string name;
    if (!read_wstr(pwszValueName, name)) return E_POINTER;
    if (name.empty()) return SL_E_RIGHT_NOT_GRANTED;

    SLDATATYPE type = SL_DATA_NONE;
    std::vector<BYTE> data;
    if (!sl_lookup_windows_policy(name, &type, data)) return SL_E_VALUE_NOT_FOUND;

    return sl_return_blob(type, data.data(), (UINT)data.size(), peDataType, pcbValue, ppbValue);
}

static WINAPI HRESULT tt_SLGetWindowsInformationDWORD(LPCWSTR pwszValueName, DWORD *pdwValue)
{
    if (!pwszValueName || !pdwValue) return E_INVALIDARG;
    if (!tt_mem_writable(pdwValue, sizeof(DWORD))) return E_POINTER;

    std::u16string name;
    if (!read_wstr(pwszValueName, name)) return E_POINTER;
    if (name.empty()) return SL_E_RIGHT_NOT_GRANTED;

    SLDATATYPE type = SL_DATA_NONE;
    std::vector<BYTE> data;
    if (!sl_lookup_windows_policy(name, &type, data)) return SL_E_VALUE_NOT_FOUND;
    if (type != SL_DATA_DWORD || data.size() != sizeof(DWORD)) return SL_E_DATATYPE_MISMATCHED;

    DWORD val = 0;
    memcpy(&val, data.data(), sizeof(val));
    store_u32(pdwValue, val);
    return S_OK;
}

static WINAPI HRESULT tt_SLGetPolicyInformation(HSLC hSLC, LPCWSTR pwszValueName, SLDATATYPE *peDataType, UINT *pcbValue, BYTE **ppbValue)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    return tt_SLGetWindowsInformation(pwszValueName, peDataType, pcbValue, ppbValue);
}

static WINAPI HRESULT tt_SLGetPolicyInformationDWORD(HSLC hSLC, LPCWSTR pwszValueName, DWORD *pdwValue)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    return tt_SLGetWindowsInformationDWORD(pwszValueName, pdwValue);
}

static WINAPI HRESULT tt_SLGetLicensingStatusInformation(HSLC hSLC, const SLID *pAppID, const SLID *pProductSkuId,
                                                         LPCWSTR pwszRightName, UINT *pnStatusCount, SL_LICENSING_STATUS **ppLicensingStatus)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pnStatusCount || !ppLicensingStatus) return E_INVALIDARG;
    if (!tt_mem_writable(pnStatusCount, sizeof(UINT)) || !tt_mem_writable(ppLicensingStatus, sizeof(SL_LICENSING_STATUS *)))
        return E_POINTER;

    GUID app_id = {}, sku_id = {};
    bool has_app = false, has_sku = false;
    if (pAppID) {
        if (!read_guid(pAppID, &app_id)) return E_POINTER;
        has_app = !is_null_guid(app_id);
    }
    if (pProductSkuId) {
        if (!read_guid(pProductSkuId, &sku_id)) return E_POINTER;
        has_sku = !is_null_guid(sku_id);
    }
    if (pwszRightName && !probe_wstr(pwszRightName)) return E_POINTER;

    if ((has_app && !(app_id == WINDOWS_APP_ID)) || (has_sku && !(sku_id == WINDOWS_PRO_SKU_ID)))
        return SL_E_VALUE_NOT_FOUND;

    SL_LICENSING_STATUS *st = (SL_LICENSING_STATUS *)tt_local_alloc(sizeof(SL_LICENSING_STATUS), true);
    if (!st) return E_OUTOFMEMORY;
    st->SkuId                = WINDOWS_PRO_SKU_ID;
    st->eStatus              = SL_LICENSING_STATUS_LICENSED;
    st->dwGraceTime          = 0;
    st->dwTotalGraceDays     = 0;
    st->hrReason             = S_OK;
    st->qwValidityExpiration = 0;

    store_u32(pnStatusCount, 1);
    store_ptr(ppLicensingStatus, st);
    return S_OK;
}

static WINAPI HRESULT tt_SLGetApplicationInformation(HSLC hSLC, const SLID *pApplicationId, LPCWSTR pwszValueName,
                                                     SLDATATYPE *peDataType, UINT *pcbValue, BYTE **ppbValue)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pApplicationId || !pwszValueName || !pcbValue || !ppbValue) return E_INVALIDARG;
    if (!tt_mem_writable(pcbValue, sizeof(UINT)) || !tt_mem_writable(ppbValue, sizeof(BYTE *))) return E_POINTER;
    if (peDataType && !tt_mem_writable(peDataType, sizeof(SLDATATYPE))) return E_POINTER;

    GUID app_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    std::u16string name;
    if (!read_wstr(pwszValueName, name)) return E_POINTER;
    if (name.empty()) return E_INVALIDARG;
    if (!(app_id == WINDOWS_APP_ID)) return SL_E_VALUE_NOT_FOUND;

    if (ascii_ieq(name, u"Name"))                   return sl_return_sz(u"Windows", peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"Description"))            return sl_return_sz(u"Windows Operating System", peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"Version"))                return sl_return_sz(u"10.0.19045.3803", peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"RemainingRearmCount") ||
        ascii_ieq(name, u"RemainingAppReArmCount") ||
        ascii_ieq(name, u"RemainingSkuReArmCount")) {
        pthread_mutex_lock(&sl_lock);
        DWORD cnt = sl_remaining_rearms;
        pthread_mutex_unlock(&sl_lock);
        return sl_return_dword(cnt, peDataType, pcbValue, ppbValue);
    }
    if (ascii_ieq(name, u"VLActivationType"))       return sl_return_dword(0u, peDataType, pcbValue, ppbValue);
    return SL_E_VALUE_NOT_FOUND;
}

static WINAPI HRESULT tt_SLGetProductSkuInformation(HSLC hSLC, const SLID *pProductSkuId, LPCWSTR pwszValueName,
                                                    SLDATATYPE *peDataType, UINT *pcbValue, BYTE **ppbValue)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pProductSkuId || !pwszValueName || !pcbValue || !ppbValue) return E_INVALIDARG;
    if (!tt_mem_writable(pcbValue, sizeof(UINT)) || !tt_mem_writable(ppbValue, sizeof(BYTE *))) return E_POINTER;
    if (peDataType && !tt_mem_writable(peDataType, sizeof(SLDATATYPE))) return E_POINTER;

    GUID sku_id = {};
    if (!read_guid(pProductSkuId, &sku_id)) return E_POINTER;
    std::u16string name;
    if (!read_wstr(pwszValueName, name)) return E_POINTER;
    if (name.empty()) return E_INVALIDARG;
    if (!(sku_id == WINDOWS_PRO_SKU_ID)) return SL_E_VALUE_NOT_FOUND;

    if (ascii_ieq(name, u"Name"))              return sl_return_sz(u"Windows(R), Professional edition", peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"Description"))       return sl_return_sz(u"Windows(R) Operating System, RETAIL channel", peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"Author"))            return sl_return_sz(u"Microsoft Corporation", peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"Channel"))           return sl_return_sz(u"Retail", peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"PartialProductKey")) {
        std::u16string pk = u"3V66T";
        pthread_mutex_lock(&sl_lock);
        auto cur = sl_current_pkey.find(sku_id);
        if (cur != sl_current_pkey.end()) {
            auto kit = sl_pkeys.find(cur->second);
            if (kit != sl_pkeys.end() && !kit->second.partial_key.empty())
                pk = kit->second.partial_key;
        }
        pthread_mutex_unlock(&sl_lock);
        return sl_return_sz(pk.c_str(), peDataType, pcbValue, ppbValue);
    }
    if (ascii_ieq(name, u"LicenseStatus"))     return sl_return_dword(SL_LICENSING_STATUS_LICENSED, peDataType, pcbValue, ppbValue);
    return SL_E_VALUE_NOT_FOUND;
}

static WINAPI HRESULT tt_SLGetSLIDList(HSLC hSLC, SLIDTYPE eQueryIdType, const SLID *pQueryId,
                                       SLIDTYPE eReturnIdType, UINT *pnReturnIds, SLID **ppReturnIds)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pnReturnIds || !ppReturnIds) return E_INVALIDARG;
    if (eQueryIdType >= SL_ID_LAST || eReturnIdType >= SL_ID_LAST) return E_INVALIDARG;
    if (!tt_mem_writable(pnReturnIds, sizeof(UINT)) || !tt_mem_writable(ppReturnIds, sizeof(SLID *)))
        return E_POINTER;

    GUID qid = {};
    bool has_qid = false;
    if (pQueryId) {
        if (!read_guid(pQueryId, &qid)) return E_POINTER;
        has_qid = !is_null_guid(qid);
    }

    auto query_matches = [&]() -> bool {
        if (eQueryIdType == SL_ID_APPLICATION) return !has_qid || qid == WINDOWS_APP_ID;
        if (eQueryIdType == SL_ID_PRODUCT_SKU) return !has_qid || qid == WINDOWS_PRO_SKU_ID;
        return false;
    };

    std::vector<SLID> results;
    if (eReturnIdType == SL_ID_APPLICATION && query_matches()) {
        results.push_back(WINDOWS_APP_ID);
    } else if (eReturnIdType == SL_ID_PRODUCT_SKU && query_matches()) {
        results.push_back(WINDOWS_PRO_SKU_ID);
    } else if ((eReturnIdType == SL_ID_LICENSE_FILE || eReturnIdType == SL_ID_LICENSE ||
                eReturnIdType == SL_ID_ALL_LICENSE_FILES || eReturnIdType == SL_ID_ALL_LICENSES) && query_matches()) {
        pthread_mutex_lock(&sl_lock);
        for (const auto &kv : sl_licenses) results.push_back(kv.first);
        pthread_mutex_unlock(&sl_lock);
    } else if (eReturnIdType == SL_ID_PKEY && query_matches()) {
        pthread_mutex_lock(&sl_lock);
        if (!sl_default_pkey_uninstalled) results.push_back(WINDOWS_PRO_PKEY_ID);
        for (const auto &kv : sl_pkeys) {
            if (!(kv.first == WINDOWS_PRO_PKEY_ID)) results.push_back(kv.first);
        }
        pthread_mutex_unlock(&sl_lock);
    }

    if (results.empty()) return SL_E_VALUE_NOT_FOUND;

    size_t bytes = 0;
    if (__builtin_mul_overflow(results.size(), sizeof(SLID), &bytes)) return E_OUTOFMEMORY;
    SLID *out = (SLID *)tt_local_alloc(bytes, false);
    if (!out) return E_OUTOFMEMORY;
    memcpy(out, results.data(), bytes);
    store_u32(pnReturnIds, (UINT)results.size());
    store_ptr(ppReturnIds, out);
    return S_OK;
}

static WINAPI HRESULT tt_SLPersistApplicationPolicies(const SLID *pApplicationId, const SLID *pProductSkuId, DWORD dwFlags)
{
    (void)dwFlags;
    if (!pApplicationId) return E_INVALIDARG;
    GUID app_id = {}, sku_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    if (pProductSkuId && !read_guid(pProductSkuId, &sku_id)) return E_POINTER;
    return S_OK;
}

/* ---- License management (SLInstallLicense / SLUninstallLicense / SLGetLicense*) ---- */

static WINAPI HRESULT tt_SLInstallLicense(HSLC hSLC, UINT cbLicenseBlob, const BYTE *pbLicenseBlob, SLID *pLicenseFileId)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (cbLicenseBlob == 0 || cbLicenseBlob > SL_MAX_BLOB_BYTES || !pbLicenseBlob) return E_INVALIDARG;
    if (!tt_mem_readable(pbLicenseBlob, cbLicenseBlob)) return E_POINTER;
    if (pLicenseFileId && !tt_mem_writable(pLicenseFileId, sizeof(SLID))) return E_POINTER;

    std::vector<BYTE> blob(cbLicenseBlob);
    memcpy(blob.data(), pbLicenseBlob, cbLicenseBlob);
    SLID id = sl_derive_guid(0x4C4943454E534531ULL, blob.data(), blob.size());

    SLLicenseEntry entry;
    entry.id          = id;
    entry.blob        = std::move(blob);
    entry.name        = u"Installed License";
    entry.description = u"Software Licensing XML License";

    pthread_mutex_lock(&sl_lock);
    sl_licenses[id] = std::move(entry);
    pthread_mutex_unlock(&sl_lock);

    if (pLicenseFileId) memcpy(pLicenseFileId, &id, sizeof(SLID));
    return S_OK;
}

static WINAPI HRESULT tt_SLUninstallLicense(HSLC hSLC, const SLID *pLicenseFileId)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pLicenseFileId) return E_INVALIDARG;
    SLID id = {};
    if (!read_guid(pLicenseFileId, &id)) return E_POINTER;

    pthread_mutex_lock(&sl_lock);
    size_t erased = sl_licenses.erase(id);
    pthread_mutex_unlock(&sl_lock);
    return erased ? S_OK : SL_E_LICENSE_FILE_NOT_INSTALLED;
}

static WINAPI HRESULT tt_SLGetLicense(HSLC hSLC, const SLID *pLicenseFileId, UINT *pcbLicenseFile, BYTE **ppbLicenseFile)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pLicenseFileId || !pcbLicenseFile || !ppbLicenseFile) return E_INVALIDARG;
    if (!tt_mem_writable(pcbLicenseFile, sizeof(UINT)) || !tt_mem_writable(ppbLicenseFile, sizeof(BYTE *)))
        return E_POINTER;
    SLID id = {};
    if (!read_guid(pLicenseFileId, &id)) return E_POINTER;

    std::vector<BYTE> copy;
    pthread_mutex_lock(&sl_lock);
    auto it = sl_licenses.find(id);
    bool found = (it != sl_licenses.end());
    if (found) copy = it->second.blob;
    pthread_mutex_unlock(&sl_lock);
    if (!found) return SL_E_LICENSE_FILE_NOT_INSTALLED;

    return sl_return_blob(SL_DATA_BINARY, copy.empty() ? nullptr : copy.data(), (UINT)copy.size(),
                          nullptr, pcbLicenseFile, ppbLicenseFile);
}

static WINAPI HRESULT tt_SLGetLicenseFileId(HSLC hSLC, UINT cbLicenseBlob, const BYTE *pbLicenseBlob, SLID *pLicenseFileId)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (cbLicenseBlob == 0 || cbLicenseBlob > SL_MAX_BLOB_BYTES || !pbLicenseBlob || !pLicenseFileId)
        return E_INVALIDARG;
    if (!tt_mem_readable(pbLicenseBlob, cbLicenseBlob)) return E_POINTER;
    if (!tt_mem_writable(pLicenseFileId, sizeof(SLID))) return E_POINTER;

    std::vector<BYTE> blob(cbLicenseBlob);
    memcpy(blob.data(), pbLicenseBlob, cbLicenseBlob);
    SLID id = sl_derive_guid(0x4C4943454E534531ULL, blob.data(), blob.size());

    pthread_mutex_lock(&sl_lock);
    bool found = sl_licenses.find(id) != sl_licenses.end();
    pthread_mutex_unlock(&sl_lock);
    if (!found) return SL_E_LICENSE_FILE_NOT_INSTALLED;

    memcpy(pLicenseFileId, &id, sizeof(SLID));
    return S_OK;
}

static WINAPI HRESULT tt_SLGetLicenseInformation(HSLC hSLC, const SLID *pSllId, LPCWSTR pwszValueName,
                                                 SLDATATYPE *peDataType, UINT *pcbValue, BYTE **ppbValue)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pSllId || !pwszValueName || !pcbValue || !ppbValue) return E_INVALIDARG;
    if (!tt_mem_writable(pcbValue, sizeof(UINT)) || !tt_mem_writable(ppbValue, sizeof(BYTE *))) return E_POINTER;
    if (peDataType && !tt_mem_writable(peDataType, sizeof(SLDATATYPE))) return E_POINTER;

    SLID id = {};
    if (!read_guid(pSllId, &id)) return E_POINTER;
    std::u16string name;
    if (!read_wstr(pwszValueName, name)) return E_POINTER;
    if (name.empty()) return E_INVALIDARG;

    SLLicenseEntry entry;
    bool found = false;
    pthread_mutex_lock(&sl_lock);
    auto it = sl_licenses.find(id);
    if (it != sl_licenses.end()) {
        entry = it->second;
        found = true;
    }
    pthread_mutex_unlock(&sl_lock);
    if (!found) return SL_E_VALUE_NOT_FOUND;

    if (ascii_ieq(name, u"Name"))        return sl_return_sz(entry.name.c_str(), peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"Description")) return sl_return_sz(entry.description.c_str(), peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"Type"))        return sl_return_sz(u"msft:sl/EUL/STORE", peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"Size"))        return sl_return_dword((DWORD)entry.blob.size(), peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"LicenseData"))
        return sl_return_blob(SL_DATA_BINARY, entry.blob.empty() ? nullptr : entry.blob.data(),
                              (UINT)entry.blob.size(), peDataType, pcbValue, ppbValue);
    return SL_E_VALUE_NOT_FOUND;
}

/* ---- Proof of Purchase / Product Keys ---- */

static HRESULT sl_install_pkey_impl(HSLC hSLC, const SLID *pApplicationId, const SLID *pProductSkuId,
                                    LPCWSTR pwszPKeyAlgorithm, LPCWSTR pwszPKeyString,
                                    UINT cbPKeySpecificData, const BYTE *pbPKeySpecificData, SLID *pPkeyId)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pwszPKeyAlgorithm || !pwszPKeyString || !pPkeyId) return E_INVALIDARG;
    if (cbPKeySpecificData > SL_MAX_BLOB_BYTES || (cbPKeySpecificData > 0 && !pbPKeySpecificData))
        return E_INVALIDARG;
    if (!tt_mem_writable(pPkeyId, sizeof(SLID))) return E_POINTER;
    if (cbPKeySpecificData > 0 && !tt_mem_readable(pbPKeySpecificData, cbPKeySpecificData)) return E_POINTER;

    GUID app_id = WINDOWS_APP_ID, sku_id = WINDOWS_PRO_SKU_ID;
    if (pApplicationId) {
        if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
        if (is_null_guid(app_id)) app_id = WINDOWS_APP_ID;
    }
    if (pProductSkuId) {
        if (!read_guid(pProductSkuId, &sku_id)) return E_POINTER;
        if (is_null_guid(sku_id)) sku_id = WINDOWS_PRO_SKU_ID;
    }

    std::u16string alg, key;
    if (!read_wstr(pwszPKeyAlgorithm, alg) || !read_wstr(pwszPKeyString, key)) return E_POINTER;
    if (alg.empty() || key.empty()) return E_INVALIDARG;

    std::vector<BYTE> extra;
    if (cbPKeySpecificData > 0) {
        extra.resize(cbPKeySpecificData);
        memcpy(extra.data(), pbPKeySpecificData, cbPKeySpecificData);
    }

    SLID pkid = sl_compute_pkey_id(alg, key, extra.empty() ? nullptr : extra.data(), (UINT)extra.size());
    SLPKeyEntry entry;
    entry.id            = pkid;
    entry.app_id        = app_id;
    entry.sku_id        = sku_id;
    entry.algorithm     = std::move(alg);
    entry.key_string    = key;
    entry.partial_key   = sl_extract_partial_key(key);
    entry.channel       = u"Retail";
    entry.specific_data = std::move(extra);

    pthread_mutex_lock(&sl_lock);
    sl_pkeys[pkid] = std::move(entry);
    sl_current_pkey[sku_id] = pkid;
    if (pkid == WINDOWS_PRO_PKEY_ID) sl_default_pkey_uninstalled = false;
    pthread_mutex_unlock(&sl_lock);

    memcpy(pPkeyId, &pkid, sizeof(SLID));
    return S_OK;
}

static WINAPI HRESULT tt_SLInstallProofOfPurchase(HSLC hSLC, LPCWSTR pwszPKeyAlgorithm, LPCWSTR pwszPKeyString,
                                                  UINT cbPKeySpecificData, const BYTE *pbPKeySpecificData, SLID *pPkeyId)
{
    return sl_install_pkey_impl(hSLC, nullptr, nullptr, pwszPKeyAlgorithm, pwszPKeyString,
                                cbPKeySpecificData, pbPKeySpecificData, pPkeyId);
}

static WINAPI HRESULT tt_SLInstallProofOfPurchaseEx(HSLC hSLC, const SLID *pApplicationId, const SLID *pProductSkuId,
                                                    LPCWSTR pwszPKeyAlgorithm, LPCWSTR pwszPKeyString,
                                                    UINT cbPKeySpecificData, const BYTE *pbPKeySpecificData, SLID *pPkeyId)
{
    if (!pApplicationId) return E_INVALIDARG;
    return sl_install_pkey_impl(hSLC, pApplicationId, pProductSkuId, pwszPKeyAlgorithm, pwszPKeyString,
                                cbPKeySpecificData, pbPKeySpecificData, pPkeyId);
}

static WINAPI HRESULT tt_SLUninstallProofOfPurchase(HSLC hSLC, const SLID *pPKeyId)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pPKeyId) return E_INVALIDARG;
    SLID pkid = {};
    if (!read_guid(pPKeyId, &pkid)) return E_POINTER;

    pthread_mutex_lock(&sl_lock);
    bool removed = sl_pkeys.erase(pkid) > 0;
    if (!removed && pkid == WINDOWS_PRO_PKEY_ID && !sl_default_pkey_uninstalled) {
        sl_default_pkey_uninstalled = true;
        removed = true;
    }
    if (removed) {
        for (auto it = sl_current_pkey.begin(); it != sl_current_pkey.end(); ) {
            if (it->second == pkid) it = sl_current_pkey.erase(it);
            else ++it;
        }
    }
    pthread_mutex_unlock(&sl_lock);
    return removed ? S_OK : SL_E_PKEY_NOT_INSTALLED;
}

static WINAPI HRESULT tt_SLGetPKeyId(HSLC hSLC, LPCWSTR pwszPKeyAlgorithm, LPCWSTR pwszPKeyString,
                                     UINT cbPKeySpecificData, const BYTE *pbPKeySpecificData, SLID *pPKeyId)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pwszPKeyAlgorithm || !pwszPKeyString || !pPKeyId) return E_INVALIDARG;
    if (cbPKeySpecificData > SL_MAX_BLOB_BYTES || (cbPKeySpecificData > 0 && !pbPKeySpecificData))
        return E_INVALIDARG;
    if (!tt_mem_writable(pPKeyId, sizeof(SLID))) return E_POINTER;
    if (cbPKeySpecificData > 0 && !tt_mem_readable(pbPKeySpecificData, cbPKeySpecificData)) return E_POINTER;

    std::u16string alg, key;
    if (!read_wstr(pwszPKeyAlgorithm, alg) || !read_wstr(pwszPKeyString, key)) return E_POINTER;
    if (alg.empty() || key.empty()) return E_INVALIDARG;

    std::vector<BYTE> extra;
    if (cbPKeySpecificData > 0) {
        extra.resize(cbPKeySpecificData);
        memcpy(extra.data(), pbPKeySpecificData, cbPKeySpecificData);
    }

    SLID pkid = sl_compute_pkey_id(alg, key, extra.empty() ? nullptr : extra.data(), (UINT)extra.size());
    pthread_mutex_lock(&sl_lock);
    bool found = sl_pkeys.find(pkid) != sl_pkeys.end();
    pthread_mutex_unlock(&sl_lock);
    if (!found) return SL_E_PKEY_NOT_INSTALLED;

    memcpy(pPKeyId, &pkid, sizeof(SLID));
    return S_OK;
}

static WINAPI HRESULT tt_SLGetPKeyInformation(HSLC hSLC, const SLID *pPKeyId, LPCWSTR pwszValueName,
                                              SLDATATYPE *peDataType, UINT *pcbValue, BYTE **ppbValue)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pPKeyId || !pwszValueName || !pcbValue || !ppbValue) return E_INVALIDARG;
    if (!tt_mem_writable(pcbValue, sizeof(UINT)) || !tt_mem_writable(ppbValue, sizeof(BYTE *))) return E_POINTER;
    if (peDataType && !tt_mem_writable(peDataType, sizeof(SLDATATYPE))) return E_POINTER;

    SLID pkid = {};
    if (!read_guid(pPKeyId, &pkid)) return E_POINTER;
    std::u16string name;
    if (!read_wstr(pwszValueName, name)) return E_POINTER;
    if (name.empty()) return E_INVALIDARG;

    SLPKeyEntry entry;
    bool found = false;
    pthread_mutex_lock(&sl_lock);
    auto it = sl_pkeys.find(pkid);
    if (it != sl_pkeys.end()) {
        entry = it->second;
        found = true;
    } else if (pkid == WINDOWS_PRO_PKEY_ID && !sl_default_pkey_uninstalled) {
        entry = sl_make_default_pkey();
        found = true;
    }
    pthread_mutex_unlock(&sl_lock);
    if (!found) return SL_E_PKEY_NOT_INSTALLED;

    if (ascii_ieq(name, u"PartialProductKey")) return sl_return_sz(entry.partial_key.c_str(), peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"Channel"))           return sl_return_sz(entry.channel.c_str(), peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"Algorithm"))         return sl_return_sz(entry.algorithm.c_str(), peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"Description"))       return sl_return_sz(u"Windows(R) Operating System, RETAIL channel", peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"ProductKeyType"))    return sl_return_sz(u"Retail", peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"DigitalProductId") || ascii_ieq(name, u"DigitalProductId4")) {
        BYTE dpid[164] = {};
        DWORD sz = sizeof(dpid);
        memcpy(dpid, &sz, sizeof(sz));
        memcpy(dpid + 8, &entry.id, sizeof(SLID));
        return sl_return_blob(SL_DATA_BINARY, dpid, sizeof(dpid), peDataType, pcbValue, ppbValue);
    }
    return SL_E_VALUE_NOT_FOUND;
}

static WINAPI HRESULT tt_SLGetInstalledProductKeyIds(HSLC hSLC, const SLID *pProductSkuId,
                                                     UINT *pnProductKeyIds, SLID **ppProductKeyIds)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pProductSkuId || !pnProductKeyIds || !ppProductKeyIds) return E_INVALIDARG;
    if (!tt_mem_writable(pnProductKeyIds, sizeof(UINT)) || !tt_mem_writable(ppProductKeyIds, sizeof(SLID *)))
        return E_POINTER;

    SLID sku_id = {};
    if (!read_guid(pProductSkuId, &sku_id)) return E_POINTER;

    std::vector<SLID> ids;
    pthread_mutex_lock(&sl_lock);
    if (sku_id == WINDOWS_PRO_SKU_ID && !sl_default_pkey_uninstalled)
        ids.push_back(WINDOWS_PRO_PKEY_ID);
    for (const auto &kv : sl_pkeys) {
        if (kv.second.sku_id == sku_id && !(kv.first == WINDOWS_PRO_PKEY_ID && !sl_default_pkey_uninstalled))
            ids.push_back(kv.first);
    }
    pthread_mutex_unlock(&sl_lock);

    if (ids.empty()) return SL_E_VALUE_NOT_FOUND;

    size_t bytes = 0;
    if (__builtin_mul_overflow(ids.size(), sizeof(SLID), &bytes)) return E_OUTOFMEMORY;
    SLID *out = (SLID *)tt_local_alloc(bytes, false);
    if (!out) return E_OUTOFMEMORY;
    memcpy(out, ids.data(), bytes);
    store_u32(pnProductKeyIds, (UINT)ids.size());
    store_ptr(ppProductKeyIds, out);
    return S_OK;
}

static WINAPI HRESULT tt_SLSetCurrentProductKey(HSLC hSLC, const SLID *pProductSkuId, const SLID *pProductKeyId)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pProductSkuId || !pProductKeyId) return E_INVALIDARG;

    SLID sku_id = {}, pkid = {};
    if (!read_guid(pProductSkuId, &sku_id) || !read_guid(pProductKeyId, &pkid)) return E_POINTER;

    pthread_mutex_lock(&sl_lock);
    bool exists = (sl_pkeys.find(pkid) != sl_pkeys.end()) ||
                  (pkid == WINDOWS_PRO_PKEY_ID && !sl_default_pkey_uninstalled);
    if (exists) sl_current_pkey[sku_id] = pkid;
    pthread_mutex_unlock(&sl_lock);
    return exists ? S_OK : SL_E_PKEY_NOT_INSTALLED;
}

/* ---- Rights, Service Information & Application Policy Contexts ---- */

static WINAPI HRESULT tt_SLConsumeRight(HSLC hSLC, const SLID *pAppId, const SLID *pProductSkuId,
                                        LPCWSTR pwszRightName, void *pvReserved)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (pvReserved != nullptr) return E_INVALIDARG;

    GUID app_id = {}, sku_id = {};
    bool has_app = false, has_sku = false;
    if (pAppId) {
        if (!read_guid(pAppId, &app_id)) return E_POINTER;
        has_app = !is_null_guid(app_id);
    }
    if (pProductSkuId) {
        if (!read_guid(pProductSkuId, &sku_id)) return E_POINTER;
        has_sku = !is_null_guid(sku_id);
    }
    if (pwszRightName && !probe_wstr(pwszRightName)) return E_POINTER;

    if ((has_app && !(app_id == WINDOWS_APP_ID)) || (has_sku && !(sku_id == WINDOWS_PRO_SKU_ID)))
        return SL_E_VALUE_NOT_FOUND;
    return S_OK;
}

static WINAPI HRESULT tt_SLConsumeWindowsRight(DWORD dwFlags)
{
    if (dwFlags != 0) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_SLGetServiceInformation(HSLC hSLC, LPCWSTR pwszValueName,
                                                 SLDATATYPE *peDataType, UINT *pcbValue, BYTE **ppbValue)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pwszValueName || !pcbValue || !ppbValue) return E_INVALIDARG;
    if (!tt_mem_writable(pcbValue, sizeof(UINT)) || !tt_mem_writable(ppbValue, sizeof(BYTE *))) return E_POINTER;
    if (peDataType && !tt_mem_writable(peDataType, sizeof(SLDATATYPE))) return E_POINTER;

    std::u16string name;
    if (!read_wstr(pwszValueName, name)) return E_POINTER;
    if (name.empty()) return E_INVALIDARG;

    if (ascii_ieq(name, u"ServiceVersion"))       return sl_return_sz(u"10.0.19045.3803", peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"ClientMachineID"))      return sl_return_sz(u"{55c92734-d682-4d71-983e-d6ec3f16059f}", peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"TrustedStoreId"))       return sl_return_sz(u"{4de7cb65-cdf1-4de9-8ae8-e3cce27b9f2c}", peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"VLActivationInterval")) return sl_return_dword(120u, peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"VLRenewalInterval"))    return sl_return_dword(10080u, peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"KeyManagementServicePort")) return sl_return_dword(1688u, peDataType, pcbValue, ppbValue);
    return SL_E_VALUE_NOT_FOUND;
}

static WINAPI HRESULT tt_SLLoadApplicationPolicies(const SLID *pApplicationId, const SLID *pProductSkuId,
                                                   DWORD dwFlags, HSLP *phPolicyContext)
{
    if (!pApplicationId || !phPolicyContext) return E_INVALIDARG;
    if (!tt_mem_writable(phPolicyContext, sizeof(HSLP))) return E_POINTER;

    GUID app_id = {}, sku_id = WINDOWS_PRO_SKU_ID;
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    bool has_sku = false;
    if (pProductSkuId) {
        if (!read_guid(pProductSkuId, &sku_id)) return E_POINTER;
        has_sku = !is_null_guid(sku_id);
    }
    if (!(app_id == WINDOWS_APP_ID) || (has_sku && !(sku_id == WINDOWS_PRO_SKU_ID)))
        return SL_E_VALUE_NOT_FOUND;

    pthread_mutex_lock(&sl_lock);
    uintptr_t token = 0;
    for (uint32_t tries = 0; tries < 0x10000u; tries++) {
        uint32_t id = sl_next_policy_id++;
        if (id == 0) id = sl_next_policy_id++;
        uintptr_t cand = (uintptr_t)(0x53500000u ^ (id & 0xFFFFu));
        if (id > 0xFFFFu) cand = (uintptr_t)(0x54000000u | (id & 0x00FFFFFFu));
        if (cand && sl_policy_handles.find(cand) == sl_policy_handles.end()) {
            sl_policy_handles.emplace(cand, SLPolicyCtxEntry{ app_id, sku_id, dwFlags });
            token = cand;
            break;
        }
    }
    pthread_mutex_unlock(&sl_lock);
    if (!token) return E_OUTOFMEMORY;
    store_ptr(phPolicyContext, (HSLP)token);
    return S_OK;
}

static WINAPI HRESULT tt_SLGetApplicationPolicy(HSLP hPolicyContext, LPCWSTR pwszValueName,
                                                SLDATATYPE *peDataType, UINT *pcbValue, BYTE **ppbValue)
{
    if (!hPolicyContext || !pwszValueName || !pcbValue || !ppbValue) return E_INVALIDARG;
    if (!tt_mem_writable(pcbValue, sizeof(UINT)) || !tt_mem_writable(ppbValue, sizeof(BYTE *))) return E_POINTER;
    if (peDataType && !tt_mem_writable(peDataType, sizeof(SLDATATYPE))) return E_POINTER;

    pthread_mutex_lock(&sl_lock);
    bool ok = sl_policy_handles.find((uintptr_t)hPolicyContext) != sl_policy_handles.end();
    pthread_mutex_unlock(&sl_lock);
    if (!ok) return E_INVALIDARG;

    return tt_SLGetWindowsInformation(pwszValueName, peDataType, pcbValue, ppbValue);
}

static WINAPI HRESULT tt_SLUnloadApplicationPolicies(HSLP hPolicyContext, DWORD dwFlags)
{
    (void)dwFlags;
    if (!hPolicyContext) return E_INVALIDARG;
    pthread_mutex_lock(&sl_lock);
    size_t erased = sl_policy_handles.erase((uintptr_t)hPolicyContext);
    pthread_mutex_unlock(&sl_lock);
    return erased ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_SLPersistRTSPayloadOverride(HSLC hSLC, const SLID *pApplicationId, const SLID *pProductSkuId,
                                                     BYTE *pbData, DWORD cbData)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pApplicationId || !pbData || cbData != 3u) return E_INVALIDARG;
    if (!tt_mem_readable(pbData, cbData)) return E_POINTER;

    GUID app_id = {}, sku_id = WINDOWS_PRO_SKU_ID;
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    if (pProductSkuId) {
        if (!read_guid(pProductSkuId, &sku_id)) return E_POINTER;
        if (is_null_guid(sku_id)) sku_id = WINDOWS_PRO_SKU_ID;
    }

    BYTE data[3] = {};
    memcpy(data, pbData, 3);
    /* Per MSDN: 20-bit value in 3 bytes; high nibble of Byte[0] must be zero. */
    if ((data[0] & 0xF0u) != 0) return E_INVALIDARG;

    pthread_mutex_lock(&sl_lock);
    sl_rts_overrides[sku_id] = std::vector<BYTE>(data, data + 3);
    pthread_mutex_unlock(&sl_lock);
    return S_OK;
}

/* ---- Offline Activation, Migration & Store Tokens ---- */

static HRESULT sl_probe_activation_info(const SL_ACTIVATION_INFO_HEADER *pActivationInfo)
{
    if (!pActivationInfo) return S_OK;
    if (!tt_mem_readable(pActivationInfo, sizeof(SL_ACTIVATION_INFO_HEADER))) return E_POINTER;
    SL_ACTIVATION_INFO_HEADER hdr = {};
    memcpy(&hdr, pActivationInfo, sizeof(hdr));
    if (hdr.cbSize < sizeof(SL_ACTIVATION_INFO_HEADER) || hdr.cbSize > SL_MAX_BLOB_BYTES) return E_INVALIDARG;
    if (!tt_mem_readable(pActivationInfo, hdr.cbSize)) return E_POINTER;
    return S_OK;
}

static WINAPI HRESULT tt_SLGenerateOfflineInstallationIdEx(HSLC hSLC, const SLID *pProductSkuId,
                                                           const SL_ACTIVATION_INFO_HEADER *pActivationInfo,
                                                           LPWSTR *ppwszInstallationId)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!ppwszInstallationId) return E_INVALIDARG;
    if (!tt_mem_writable(ppwszInstallationId, sizeof(LPWSTR))) return E_POINTER;

    HRESULT hr = sl_probe_activation_info(pActivationInfo);
    if (hr != S_OK) return hr;

    GUID sku_id = WINDOWS_PRO_SKU_ID;
    if (pProductSkuId) {
        if (!read_guid(pProductSkuId, &sku_id)) return E_POINTER;
        if (is_null_guid(sku_id)) sku_id = WINDOWS_PRO_SKU_ID;
    }
    if (!(sku_id == WINDOWS_PRO_SKU_ID)) return SL_E_VALUE_NOT_FOUND;

    std::u16string iid = sl_format_offline_iid(sku_id);
    size_t bytes = (iid.size() + 1) * sizeof(WCHAR);
    WCHAR *buf = (WCHAR *)tt_local_alloc(bytes, false);
    if (!buf) return E_OUTOFMEMORY;
    memcpy(buf, iid.data(), iid.size() * sizeof(WCHAR));
    buf[iid.size()] = 0;

    pthread_mutex_lock(&sl_lock);
    sl_offline_iids[sku_id] = std::move(iid);
    pthread_mutex_unlock(&sl_lock);

    store_ptr(ppwszInstallationId, buf);
    return S_OK;
}

static WINAPI HRESULT tt_SLGenerateOfflineInstallationId(HSLC hSLC, const SLID *pProductSkuId,
                                                         LPWSTR *ppwszInstallationId)
{
    return tt_SLGenerateOfflineInstallationIdEx(hSLC, pProductSkuId, nullptr, ppwszInstallationId);
}

static WINAPI HRESULT tt_SLDepositOfflineConfirmationIdEx(HSLC hSLC, const SLID *pProductSkuId,
                                                          const SL_ACTIVATION_INFO_HEADER *pActivationInfo,
                                                          LPCWSTR pwszInstallationId, LPCWSTR pwszConfirmationId)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pwszInstallationId || !pwszConfirmationId) return E_INVALIDARG;

    HRESULT hr = sl_probe_activation_info(pActivationInfo);
    if (hr != S_OK) return hr;

    GUID sku_id = WINDOWS_PRO_SKU_ID;
    if (pProductSkuId) {
        if (!read_guid(pProductSkuId, &sku_id)) return E_POINTER;
        if (is_null_guid(sku_id)) sku_id = WINDOWS_PRO_SKU_ID;
    }

    std::u16string iid, cid;
    if (!read_wstr(pwszInstallationId, iid) || !read_wstr(pwszConfirmationId, cid)) return E_POINTER;
    if (iid.empty() || cid.empty()) return E_INVALIDARG;
    if (!(sku_id == WINDOWS_PRO_SKU_ID)) return SL_E_VALUE_NOT_FOUND;

    pthread_mutex_lock(&sl_lock);
    sl_offline_iids[sku_id] = std::move(iid);
    sl_offline_cids[sku_id] = std::move(cid);
    pthread_mutex_unlock(&sl_lock);
    return S_OK;
}

static WINAPI HRESULT tt_SLDepositOfflineConfirmationId(HSLC hSLC, const SLID *pProductSkuId,
                                                        LPCWSTR pwszInstallationId, LPCWSTR pwszConfirmationId)
{
    return tt_SLDepositOfflineConfirmationIdEx(hSLC, pProductSkuId, nullptr, pwszInstallationId, pwszConfirmationId);
}

static constexpr char SL_MIGRATION_MAGIC[8] = { 'T', 'T', 'S', 'L', 'M', 'I', 'G', '1' };

static WINAPI HRESULT tt_SLGatherMigrationBlobEx(DWORD dwFlags, LPCWSTR pwszEncryptorUri, HANDLE hFile)
{
    (void)dwFlags;
    if (!hFile || hFile == INVALID_HANDLE_VALUE) return E_INVALIDARG;
    if (pwszEncryptorUri && !probe_wstr(pwszEncryptorUri)) return E_POINTER;
    if (!is_valid_file_handle(hFile)) return SL_HRESULT_INVALID_HANDLE;

    typedef BOOL (WINAPI *WriteFile_t)(HANDLE, const void *, DWORD, DWORD *, void *);
    static const WriteFile_t write_file = (WriteFile_t)tt_builtin_lookup("kernel32", "WriteFile");
    if (!write_file) return E_FAIL;

    BYTE blob[24] = {};
    memcpy(blob, SL_MIGRATION_MAGIC, sizeof(SL_MIGRATION_MAGIC));
    memcpy(blob + 8, &WINDOWS_PRO_SKU_ID, sizeof(SLID));

    DWORD saved = tt_get_last_error();
    DWORD written = 0;
    BOOL ok = write_file(hFile, blob, sizeof(blob), &written, nullptr);
    DWORD werr = ok ? 0 : tt_get_last_error();
    tt_set_last_error(saved);
    if (!ok || written != sizeof(blob))
        return werr ? (HRESULT)(0x80070000u | (werr & 0xFFFFu)) : E_FAIL;
    return S_OK;
}

static WINAPI HRESULT tt_SLGatherMigrationBlob(BOOL bMigratableOnly, LPCWSTR pwszEncryptorUri, HANDLE hFile)
{
    return tt_SLGatherMigrationBlobEx(bMigratableOnly ? 1u : 0u, pwszEncryptorUri, hFile);
}

static WINAPI HRESULT tt_SLDepositMigrationBlob(HANDLE hFile)
{
    if (!hFile || hFile == INVALID_HANDLE_VALUE) return E_INVALIDARG;
    if (!is_valid_file_handle(hFile)) return SL_HRESULT_INVALID_HANDLE;

    typedef BOOL (WINAPI *ReadFile_t)(HANDLE, void *, DWORD, DWORD *, void *);
    static const ReadFile_t read_file = (ReadFile_t)tt_builtin_lookup("kernel32", "ReadFile");
    if (!read_file) return E_FAIL;

    BYTE hdr[8] = {};
    DWORD saved = tt_get_last_error();
    DWORD rd = 0;
    BOOL ok = read_file(hFile, hdr, sizeof(hdr), &rd, nullptr);
    DWORD rerr = ok ? 0 : tt_get_last_error();
    tt_set_last_error(saved);
    if (!ok) return rerr ? (HRESULT)(0x80070000u | (rerr & 0xFFFFu)) : E_FAIL;
    if (rd < sizeof(SL_MIGRATION_MAGIC) || memcmp(hdr, SL_MIGRATION_MAGIC, sizeof(SL_MIGRATION_MAGIC)) != 0)
        return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_SLDepositStoreToken(HSLC hSLC, UINT cbValue, const BYTE *pbValue)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (cbValue == 0 || cbValue > SL_MAX_BLOB_BYTES || !pbValue) return E_INVALIDARG;
    if (!tt_mem_readable(pbValue, cbValue)) return E_POINTER;

    std::vector<BYTE> tok(cbValue);
    memcpy(tok.data(), pbValue, cbValue);
    pthread_mutex_lock(&sl_lock);
    sl_store_tokens.push_back(std::move(tok));
    pthread_mutex_unlock(&sl_lock);
    return S_OK;
}

/* ---- Event Registration & Firing ---- */

static HRESULT sl_register_event_impl(HSLC hSLC, LPCWSTR pwszEventId, const SLID *pApplicationId, HANDLE hEvent)
{
    if (hSLC && !sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pwszEventId || !pApplicationId || !hEvent || hEvent == INVALID_HANDLE_VALUE) return E_INVALIDARG;
    if (!is_valid_event_handle(hEvent)) return SL_HRESULT_INVALID_HANDLE;

    GUID app_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    std::u16string ev_id;
    if (!read_wstr(pwszEventId, ev_id)) return E_POINTER;
    if (ev_id.empty()) return E_INVALIDARG;

    HANDLE dup = nullptr;
    if (!sl_duplicate_event_handle(hEvent, &dup)) return SL_HRESULT_INVALID_HANDLE;

    std::u16string key = ascii_lower(ev_id);
    std::vector<HANDLE> to_close;
    HRESULT hr = S_OK;
    pthread_mutex_lock(&sl_lock);
    if (hSLC && sl_handles.find((uintptr_t)hSLC) == sl_handles.end()) {
        to_close.push_back(dup);
        hr = E_INVALIDARG;
    } else {
        bool exists = false;
        for (auto &e : sl_events) {
            if (e.event_id == key && e.app_id == app_id && e.client_handle == hEvent && e.hSLC == hSLC) {
                /* Replace duplicated handle in case client recycled the numeric handle value. */
                if (e.dup_handle) to_close.push_back(e.dup_handle);
                e.dup_handle = dup;
                exists = true;
                break;
            }
        }
        if (!exists)
            sl_events.push_back(SLEventRegEntry{ hSLC, std::move(key), app_id, hEvent, dup });
    }
    pthread_mutex_unlock(&sl_lock);
    sl_close_handles_unlocked(to_close);
    return hr;
}

static HRESULT sl_unregister_event_impl(HSLC hSLC, LPCWSTR pwszEventId, const SLID *pApplicationId, HANDLE hEvent)
{
    if (hSLC && !sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pwszEventId || !pApplicationId || !hEvent || hEvent == INVALID_HANDLE_VALUE) return E_INVALIDARG;

    GUID app_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    std::u16string ev_id;
    if (!read_wstr(pwszEventId, ev_id)) return E_POINTER;
    if (ev_id.empty()) return E_INVALIDARG;

    std::u16string key = ascii_lower(ev_id);
    std::vector<HANDLE> to_close;
    bool removed = false;
    pthread_mutex_lock(&sl_lock);
    for (auto it = sl_events.begin(); it != sl_events.end(); ++it) {
        if (it->event_id == key && it->app_id == app_id && it->client_handle == hEvent &&
            (!hSLC || it->hSLC == hSLC || it->hSLC == nullptr)) {
            if (it->dup_handle) to_close.push_back(it->dup_handle);
            sl_events.erase(it);
            removed = true;
            break;
        }
    }
    pthread_mutex_unlock(&sl_lock);
    sl_close_handles_unlocked(to_close);
    return removed ? S_OK : SL_E_VALUE_NOT_FOUND;
}

static WINAPI HRESULT tt_SLRegisterEvent(HSLC hSLC, LPCWSTR pwszEventId, const SLID *pApplicationId, HANDLE hEvent)
{
    return sl_register_event_impl(hSLC, pwszEventId, pApplicationId, hEvent);
}

static WINAPI HRESULT tt_SLUnregisterEvent(HSLC hSLC, LPCWSTR pwszEventId, const SLID *pApplicationId, HANDLE hEvent)
{
    return sl_unregister_event_impl(hSLC, pwszEventId, pApplicationId, hEvent);
}

static WINAPI HRESULT tt_SLRegisterWindowsEvent(HSLC hSLC, LPCWSTR pwszEventId, HANDLE hEvent)
{
    return sl_register_event_impl(hSLC, pwszEventId, &WINDOWS_APP_ID, hEvent);
}

static WINAPI HRESULT tt_SLUnregisterWindowsEvent(HSLC hSLC, LPCWSTR pwszEventId, HANDLE hEvent)
{
    return sl_unregister_event_impl(hSLC, pwszEventId, &WINDOWS_APP_ID, hEvent);
}

static WINAPI HRESULT tt_SLFireEvent(HSLC hSLC, LPCWSTR pwszEventId, const SLID *pApplicationId)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pwszEventId || !pApplicationId) return E_INVALIDARG;

    GUID app_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    std::u16string ev_id;
    if (!read_wstr(pwszEventId, ev_id)) return E_POINTER;
    if (ev_id.empty()) return E_INVALIDARG;

    std::u16string key = ascii_lower(ev_id);
    std::vector<HANDLE> to_signal;

    /* Hold sl_ev_rwlock rdlock across snapshot + SetEvent so SLUnregisterEvent/SLClose
     * cannot CloseHandle any dup_handle while we are signaling it. Lock order:
     * sl_ev_rwlock -> sl_lock (never reversed). */
    pthread_rwlock_rdlock(&sl_ev_rwlock);
    pthread_mutex_lock(&sl_lock);
    for (const auto &e : sl_events) {
        if (e.event_id == key && e.app_id == app_id && e.dup_handle)
            to_signal.push_back(e.dup_handle);
    }
    pthread_mutex_unlock(&sl_lock);

    typedef BOOL (WINAPI *SetEvent_t)(HANDLE);
    static const SetEvent_t set_event = (SetEvent_t)tt_builtin_lookup("kernel32", "SetEvent");
    if (set_event && !to_signal.empty()) {
        DWORD saved = tt_get_last_error();
        for (HANDLE h : to_signal) set_event(h);
        tt_set_last_error(saved);
    }
    pthread_rwlock_unlock(&sl_ev_rwlock);
    return S_OK;
}

/* ---- Genuine Info, Authentication, ReArm, Active License, PID, Plugins, Server ---- */

static WINAPI HRESULT tt_SLGetGenuineInformation(const SLID *pAppId, LPCWSTR pwszValueName,
                                                 SLDATATYPE *peDataType, UINT *pcbValue, BYTE **ppbValue)
{
    if (!pAppId || !pwszValueName || !pcbValue || !ppbValue) return E_INVALIDARG;
    if (!tt_mem_writable(pcbValue, sizeof(UINT)) || !tt_mem_writable(ppbValue, sizeof(BYTE *))) return E_POINTER;
    if (peDataType && !tt_mem_writable(peDataType, sizeof(SLDATATYPE))) return E_POINTER;

    GUID app_id = {};
    if (!read_guid(pAppId, &app_id)) return E_POINTER;
    std::u16string name;
    if (!read_wstr(pwszValueName, name)) return E_POINTER;
    if (name.empty()) return E_INVALIDARG;

    std::u16string key = ascii_lower(name);
    SLGenuineValue val = { SL_DATA_NONE, {} };
    bool found = false;
    pthread_mutex_lock(&sl_lock);
    auto ait = sl_genuine_store.find(app_id);
    if (ait != sl_genuine_store.end()) {
        auto vit = ait->second.find(key);
        if (vit != ait->second.end()) {
            val = vit->second;
            found = true;
        }
    }
    pthread_mutex_unlock(&sl_lock);

    if (found) {
        return sl_return_blob(val.type, val.data.empty() ? nullptr : val.data.data(),
                              (UINT)val.data.size(), peDataType, pcbValue, ppbValue);
    }

    if (app_id == WINDOWS_APP_ID) {
        if (ascii_ieq(name, u"SL_GENUINE_STATE") || ascii_ieq(name, u"GenuineLocalStatus"))
            return sl_return_dword(SL_GEN_STATE_IS_GENUINE, peDataType, pcbValue, ppbValue);
        if (ascii_ieq(name, u"GenuineStatus"))
            return sl_return_sz(u"Genuine", peDataType, pcbValue, ppbValue);
    }
    return SL_E_VALUE_NOT_FOUND;
}

static WINAPI HRESULT tt_SLSetGenuineInformation(const SLID *pAppId, LPCWSTR pwszValueName,
                                                 SLDATATYPE eDataType, UINT cbValue, const BYTE *pbValue)
{
    if (!pAppId || !pwszValueName) return E_INVALIDARG;
    if (cbValue > SL_MAX_BLOB_BYTES || (cbValue > 0 && !pbValue)) return E_INVALIDARG;
    if (cbValue > 0 && !tt_mem_readable(pbValue, cbValue)) return E_POINTER;

    GUID app_id = {};
    if (!read_guid(pAppId, &app_id)) return E_POINTER;
    std::u16string name;
    if (!read_wstr(pwszValueName, name)) return E_POINTER;
    if (name.empty()) return E_INVALIDARG;

    std::vector<BYTE> data(cbValue);
    if (cbValue > 0) memcpy(data.data(), pbValue, cbValue);

    std::u16string key = ascii_lower(name);
    pthread_mutex_lock(&sl_lock);
    sl_genuine_store[app_id][key] = SLGenuineValue{ eDataType, std::move(data) };
    pthread_mutex_unlock(&sl_lock);
    return S_OK;
}

static WINAPI HRESULT tt_SLIsGenuineLocalEx(const SLID *pAppId, const SLID *pSkuId, SL_GENUINE_STATE *pGenuineState)
{
    if (!pAppId || !pGenuineState) return E_INVALIDARG;
    if (!tt_mem_writable(pGenuineState, sizeof(SL_GENUINE_STATE))) return E_POINTER;

    GUID app_id = {}, sku_id = {};
    if (!read_guid(pAppId, &app_id)) return E_POINTER;
    bool has_sku = false;
    if (pSkuId) {
        if (!read_guid(pSkuId, &sku_id)) return E_POINTER;
        has_sku = !is_null_guid(sku_id);
    }

    if (!(app_id == WINDOWS_APP_ID) || (has_sku && !(sku_id == WINDOWS_PRO_SKU_ID))) {
        store_u32(pGenuineState, SL_GEN_STATE_INVALID_LICENSE);
        return SL_E_VALUE_NOT_FOUND;
    }

    store_u32(pGenuineState, SL_GEN_STATE_IS_GENUINE);
    return S_OK;
}

static WINAPI HRESULT tt_SLSetAuthenticationData(HSLC hSLC, UINT cbValue, const BYTE *pbValue)
{
    if (!hSLC) return E_INVALIDARG;
    if (cbValue > SL_MAX_BLOB_BYTES || (cbValue > 0 && !pbValue)) return E_INVALIDARG;
    if (cbValue > 0 && !tt_mem_readable(pbValue, cbValue)) return E_POINTER;

    std::vector<BYTE> data(cbValue);
    if (cbValue > 0) memcpy(data.data(), pbValue, cbValue);

    pthread_mutex_lock(&sl_lock);
    if (sl_handles.find((uintptr_t)hSLC) == sl_handles.end()) {
        pthread_mutex_unlock(&sl_lock);
        return E_INVALIDARG;
    }
    sl_auth_data[(uintptr_t)hSLC] = std::move(data);
    pthread_mutex_unlock(&sl_lock);
    return S_OK;
}

static WINAPI HRESULT tt_SLGetAuthenticationResult(HSLC hSLC, UINT *pcbValue, BYTE **ppbValue)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pcbValue || !ppbValue) return E_INVALIDARG;
    if (!tt_mem_writable(pcbValue, sizeof(UINT)) || !tt_mem_writable(ppbValue, sizeof(BYTE *))) return E_POINTER;

    std::vector<BYTE> copy;
    bool found = false;
    pthread_mutex_lock(&sl_lock);
    auto it = sl_auth_data.find((uintptr_t)hSLC);
    if (it != sl_auth_data.end()) {
        copy = it->second;
        found = true;
    }
    pthread_mutex_unlock(&sl_lock);

    if (!found) {
        DWORD ok_val = 0;
        return sl_return_blob(SL_DATA_BINARY, &ok_val, sizeof(ok_val), nullptr, pcbValue, ppbValue);
    }
    return sl_return_blob(SL_DATA_BINARY, copy.empty() ? nullptr : copy.data(), (UINT)copy.size(),
                          nullptr, pcbValue, ppbValue);
}

static WINAPI HRESULT tt_SLReArm(HSLC hSLC, const SLID *pApplicationId, const SLID *pProductSkuId, DWORD dwFlags)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pApplicationId) return E_INVALIDARG;
    if (dwFlags != 0 && dwFlags != SL_REARM_REBOOT_REQUIRED) return E_INVALIDARG;

    GUID app_id = {}, sku_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    bool has_sku = false;
    if (pProductSkuId) {
        if (!read_guid(pProductSkuId, &sku_id)) return E_POINTER;
        has_sku = !is_null_guid(sku_id);
    }
    if (!(app_id == WINDOWS_APP_ID) || (has_sku && !(sku_id == WINDOWS_PRO_SKU_ID)))
        return SL_E_VALUE_NOT_FOUND;

    pthread_mutex_lock(&sl_lock);
    if (sl_remaining_rearms == 0) {
        pthread_mutex_unlock(&sl_lock);
        return SL_E_REARM_COUNT_EXCEEDED;
    }
    sl_remaining_rearms--;
    pthread_mutex_unlock(&sl_lock);
    return S_OK;
}

static WINAPI HRESULT tt_SLReArmWindows(void)
{
    pthread_mutex_lock(&sl_lock);
    if (sl_remaining_rearms == 0) {
        pthread_mutex_unlock(&sl_lock);
        return SL_E_REARM_COUNT_EXCEEDED;
    }
    sl_remaining_rearms--;
    pthread_mutex_unlock(&sl_lock);
    return S_OK;
}

static WINAPI HRESULT tt_SLGetActiveLicenseInfo(HSLC hSLC, const SLID *pApplicationId,
                                                UINT *pcbLicenseInfo, BYTE **ppbLicenseInfo)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pApplicationId || !pcbLicenseInfo || !ppbLicenseInfo) return E_INVALIDARG;
    if (!tt_mem_writable(pcbLicenseInfo, sizeof(UINT)) || !tt_mem_writable(ppbLicenseInfo, sizeof(BYTE *)))
        return E_POINTER;

    GUID app_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    if (!(app_id == WINDOWS_APP_ID)) return SL_E_VALUE_NOT_FOUND;

    static constexpr char16_t active_xml[] = u"<ActiveLicense Status=\"Licensed\" Edition=\"Professional\"/>";
    return sl_return_sz(active_xml, nullptr, pcbLicenseInfo, ppbLicenseInfo);
}

static WINAPI HRESULT tt_SLGetEncryptedPIDEx(HSLC hSLC, const SLID *pPKeyId,
                                             UINT *pcbEncryptedPID, BYTE **ppbEncryptedPID)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pPKeyId || !pcbEncryptedPID || !ppbEncryptedPID) return E_INVALIDARG;
    if (!tt_mem_writable(pcbEncryptedPID, sizeof(UINT)) || !tt_mem_writable(ppbEncryptedPID, sizeof(BYTE *)))
        return E_POINTER;

    SLID pkid = {};
    if (!read_guid(pPKeyId, &pkid)) return E_POINTER;

    pthread_mutex_lock(&sl_lock);
    bool exists = (sl_pkeys.find(pkid) != sl_pkeys.end()) ||
                  (pkid == WINDOWS_PRO_PKEY_ID && !sl_default_pkey_uninstalled);
    pthread_mutex_unlock(&sl_lock);
    if (!exists) return SL_E_PKEY_NOT_INSTALLED;

    BYTE ep[32] = {};
    SLID g1 = sl_derive_guid(0x4550494430303031ULL, &pkid, sizeof(pkid));
    SLID g2 = sl_derive_guid(0x4550494430303032ULL, &pkid, sizeof(pkid));
    memcpy(ep, &g1, 16);
    memcpy(ep + 16, &g2, 16);
    return sl_return_blob(SL_DATA_BINARY, ep, sizeof(ep), nullptr, pcbEncryptedPID, ppbEncryptedPID);
}

static WINAPI HRESULT tt_SLRegisterPlugin(HSLC hSLC, LPCWSTR pwszServiceName, LPCWSTR pwszPluginPath, DWORD dwFlags)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pwszServiceName || !pwszPluginPath) return E_INVALIDARG;

    std::u16string svc, path;
    if (!read_wstr(pwszServiceName, svc) || !read_wstr(pwszPluginPath, path)) return E_POINTER;
    if (svc.empty() || path.empty()) return E_INVALIDARG;

    std::u16string key = ascii_lower(svc);
    pthread_mutex_lock(&sl_lock);
    sl_plugins[key] = SLPluginEntry{ std::move(path), dwFlags };
    pthread_mutex_unlock(&sl_lock);
    return S_OK;
}

static WINAPI HRESULT tt_SLUnregisterPlugin(HSLC hSLC, LPCWSTR pwszServiceName)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pwszServiceName) return E_INVALIDARG;

    std::u16string svc;
    if (!read_wstr(pwszServiceName, svc)) return E_POINTER;
    if (svc.empty()) return E_INVALIDARG;

    std::u16string key = ascii_lower(svc);
    pthread_mutex_lock(&sl_lock);
    size_t erased = sl_plugins.erase(key);
    pthread_mutex_unlock(&sl_lock);
    return erased ? S_OK : SL_E_VALUE_NOT_FOUND;
}

static WINAPI HRESULT tt_SLCallServer(HSLC hSLC, DWORD dwRequestType, UINT cbRequest, const BYTE *pbRequest,
                                      UINT *pcbResponse, BYTE **ppbResponse)
{
    (void)dwRequestType;
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (cbRequest > SL_MAX_BLOB_BYTES || (cbRequest > 0 && !pbRequest)) return E_INVALIDARG;
    if (cbRequest > 0 && !tt_mem_readable(pbRequest, cbRequest)) return E_POINTER;
    if (pcbResponse && !tt_mem_writable(pcbResponse, sizeof(UINT))) return E_POINTER;
    if (ppbResponse && !tt_mem_writable(ppbResponse, sizeof(BYTE *))) return E_POINTER;
    if (pcbResponse) store_u32(pcbResponse, 0);
    if (ppbResponse) store_ptr(ppbResponse, nullptr);
    return E_NOTIMPL;
}

TT_EXPORTS("slc", licensing_slc,
    TT_X(SLOpen),
    TT_X(SLClose),
    TT_X(SLGetWindowsInformation),
    TT_X(SLGetWindowsInformationDWORD),
    TT_X(SLGetPolicyInformation),
    TT_X(SLGetPolicyInformationDWORD),
    TT_X(SLGetLicensingStatusInformation),
    TT_X(SLGetProductSkuInformation),
    TT_X(SLGetSLIDList),
    TT_X(SLInstallLicense),
    TT_X(SLUninstallLicense),
    TT_X(SLGetLicense),
    TT_X(SLGetLicenseFileId),
    TT_X(SLGetLicenseInformation),
    TT_X(SLInstallProofOfPurchase),
    TT_X(SLUninstallProofOfPurchase),
    TT_X(SLGetPKeyId),
    TT_X(SLGetPKeyInformation),
    TT_X(SLConsumeRight),
    TT_X(SLConsumeWindowsRight),
    TT_X(SLGetServiceInformation),
    TT_X(SLGenerateOfflineInstallationId),
    TT_X(SLDepositOfflineConfirmationId),
    TT_X(SLRegisterEvent),
    TT_X(SLUnregisterEvent),
    TT_X(SLFireEvent),
    TT_X(SLRegisterWindowsEvent),
    TT_X(SLUnregisterWindowsEvent),
    TT_X(SLReArmWindows))

TT_EXPORTS("sppc", licensing_sppc,
    TT_X(SLOpen),
    TT_X(SLClose),
    TT_X(SLGetPolicyInformation),
    TT_X(SLGetPolicyInformationDWORD),
    TT_X(SLGetLicensingStatusInformation),
    TT_X(SLGetApplicationInformation),
    TT_X(SLGetProductSkuInformation),
    TT_X(SLGetSLIDList),
    TT_X(SLPersistApplicationPolicies),
    TT_X(SLInstallLicense),
    TT_X(SLUninstallLicense),
    TT_X(SLGetLicense),
    TT_X(SLGetLicenseFileId),
    TT_X(SLGetLicenseInformation),
    TT_X(SLInstallProofOfPurchase),
    TT_X(SLInstallProofOfPurchaseEx),
    TT_X(SLUninstallProofOfPurchase),
    TT_X(SLGetPKeyId),
    TT_X(SLGetPKeyInformation),
    TT_X(SLGetInstalledProductKeyIds),
    TT_X(SLSetCurrentProductKey),
    TT_X(SLConsumeRight),
    TT_X(SLGetServiceInformation),
    TT_X(SLGetApplicationPolicy),
    TT_X(SLLoadApplicationPolicies),
    TT_X(SLUnloadApplicationPolicies),
    TT_X(SLPersistRTSPayloadOverride),
    TT_X(SLGenerateOfflineInstallationId),
    TT_X(SLGenerateOfflineInstallationIdEx),
    TT_X(SLDepositOfflineConfirmationId),
    TT_X(SLDepositOfflineConfirmationIdEx),
    TT_X(SLDepositMigrationBlob),
    TT_X(SLGatherMigrationBlob),
    TT_X(SLGatherMigrationBlobEx),
    TT_X(SLDepositStoreToken),
    TT_X(SLRegisterEvent),
    TT_X(SLUnregisterEvent),
    TT_X(SLFireEvent),
    TT_X(SLGetGenuineInformation),
    TT_X(SLSetGenuineInformation),
    TT_X(SLIsGenuineLocalEx),
    TT_X(SLGetAuthenticationResult),
    TT_X(SLSetAuthenticationData),
    TT_X(SLReArm),
    TT_X(SLGetActiveLicenseInfo),
    TT_X(SLGetEncryptedPIDEx),
    TT_X(SLRegisterPlugin),
    TT_X(SLUnregisterPlugin),
    TT_X(SLCallServer))

/* ==================================================================
 *  amsi.dll (Antimalware Scan Interface)
 * ================================================================== */

namespace {

typedef void *HAMSICONTEXT;
typedef void *HAMSISESSION;

enum AMSI_RESULT : DWORD {
    AMSI_RESULT_CLEAN                  = 0x0000,
    AMSI_RESULT_NOT_DETECTED           = 0x0001,
    AMSI_RESULT_BLOCKED_BY_ADMIN_START = 0x4000,
    AMSI_RESULT_BLOCKED_BY_ADMIN_END   = 0x4fff,
    AMSI_RESULT_DETECTED               = 0x8000,
};
static_assert(sizeof(AMSI_RESULT) == 4);

struct AmsiContext {
    std::u16string app_name;
    std::unordered_set<uintptr_t> sessions;
};

pthread_mutex_t amsi_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, AmsiContext> amsi_contexts;
uint32_t amsi_next_ctx = 1;
uint32_t amsi_next_sess = 1;

bool amsi_validate(HAMSICONTEXT ctx, HAMSISESSION sess)
{
    if (!ctx) return false;
    pthread_mutex_lock(&amsi_lock);
    auto it = amsi_contexts.find((uintptr_t)ctx);
    bool ok = it != amsi_contexts.end() &&
              (!sess || it->second.sessions.find((uintptr_t)sess) != it->second.sessions.end());
    pthread_mutex_unlock(&amsi_lock);
    return ok;
}

} /* anonymous namespace */

static WINAPI HRESULT tt_AmsiInitialize(LPCWSTR appName, HAMSICONTEXT *amsiContext)
{
    if (!appName || !amsiContext) return E_INVALIDARG;
    if (!tt_mem_writable(amsiContext, sizeof(HAMSICONTEXT))) return E_POINTER;
    std::u16string name;
    if (!read_wstr(appName, name)) return E_POINTER;
    if (name.empty()) return E_INVALIDARG;

    pthread_mutex_lock(&amsi_lock);
    uintptr_t token = 0;
    for (uint32_t tries = 0; tries < 0x10000u; tries++) {
        uint32_t id = amsi_next_ctx++;
        if (id == 0) id = amsi_next_ctx++;
        uintptr_t cand = (uintptr_t)(0x414D0000u ^ (id & 0xFFFFu));
        if (id > 0xFFFFu) cand = (uintptr_t)(0x41000000u | (id & 0x00FFFFFFu));
        if (cand && amsi_contexts.find(cand) == amsi_contexts.end()) {
            amsi_contexts.emplace(cand, AmsiContext{ std::move(name), {} });
            token = cand;
            break;
        }
    }
    pthread_mutex_unlock(&amsi_lock);
    if (!token) return E_OUTOFMEMORY;
    store_ptr(amsiContext, (HAMSICONTEXT)token);
    TT_TRACE("amsi: AmsiInitialize -> %p\n", (void *)token);
    return S_OK;
}

static WINAPI void tt_AmsiUninitialize(HAMSICONTEXT amsiContext)
{
    if (!amsiContext) return;
    pthread_mutex_lock(&amsi_lock);
    amsi_contexts.erase((uintptr_t)amsiContext);
    pthread_mutex_unlock(&amsi_lock);
    TT_TRACE("amsi: AmsiUninitialize(%p)\n", amsiContext);
}

static WINAPI HRESULT tt_AmsiOpenSession(HAMSICONTEXT amsiContext, HAMSISESSION *amsiSession)
{
    if (!amsiContext || !amsiSession) return E_INVALIDARG;
    if (!tt_mem_writable(amsiSession, sizeof(HAMSISESSION))) return E_POINTER;

    pthread_mutex_lock(&amsi_lock);
    auto it = amsi_contexts.find((uintptr_t)amsiContext);
    if (it == amsi_contexts.end()) {
        pthread_mutex_unlock(&amsi_lock);
        return E_INVALIDARG;
    }
    uintptr_t token = 0;
    for (uint32_t tries = 0; tries < 0x10000u; tries++) {
        uint32_t id = amsi_next_sess++;
        if (id == 0) id = amsi_next_sess++;
        uintptr_t cand = (uintptr_t)(0x41530000u ^ (id & 0xFFFFu));
        if (id > 0xFFFFu) cand = (uintptr_t)(0x42000000u | (id & 0x00FFFFFFu));
        if (cand && it->second.sessions.find(cand) == it->second.sessions.end()) {
            it->second.sessions.insert(cand);
            token = cand;
            break;
        }
    }
    pthread_mutex_unlock(&amsi_lock);
    if (!token) return E_OUTOFMEMORY;
    store_ptr(amsiSession, (HAMSISESSION)token);
    TT_TRACE("amsi: AmsiOpenSession(%p) -> %p\n", amsiContext, (void *)token);
    return S_OK;
}

static WINAPI void tt_AmsiCloseSession(HAMSICONTEXT amsiContext, HAMSISESSION amsiSession)
{
    if (!amsiContext || !amsiSession) return;
    pthread_mutex_lock(&amsi_lock);
    auto it = amsi_contexts.find((uintptr_t)amsiContext);
    if (it != amsi_contexts.end()) it->second.sessions.erase((uintptr_t)amsiSession);
    pthread_mutex_unlock(&amsi_lock);
    TT_TRACE("amsi: AmsiCloseSession(%p, %p)\n", amsiContext, amsiSession);
}

static WINAPI HRESULT tt_AmsiScanBuffer(HAMSICONTEXT amsiContext, void *buffer, ULONG length,
                                        LPCWSTR contentName, HAMSISESSION amsiSession, AMSI_RESULT *result)
{
    if (!amsiContext || !buffer || !length || !result) return E_INVALIDARG;
    if (!tt_mem_writable(result, sizeof(AMSI_RESULT))) return E_POINTER;
    if (!tt_mem_readable(buffer, length)) return E_POINTER;
    if (contentName && !probe_wstr(contentName)) return E_POINTER;
    if (!amsi_validate(amsiContext, amsiSession)) return E_INVALIDARG;

    store_u32(result, AMSI_RESULT_NOT_DETECTED);
    return S_OK;
}

static WINAPI HRESULT tt_AmsiScanString(HAMSICONTEXT amsiContext, LPCWSTR string, LPCWSTR contentName,
                                        HAMSISESSION amsiSession, AMSI_RESULT *result)
{
    if (!amsiContext || !string || !result) return E_INVALIDARG;
    if (!tt_mem_writable(result, sizeof(AMSI_RESULT))) return E_POINTER;
    if (!probe_wstr(string)) return E_POINTER;
    if (contentName && !probe_wstr(contentName)) return E_POINTER;
    if (!amsi_validate(amsiContext, amsiSession)) return E_INVALIDARG;

    store_u32(result, AMSI_RESULT_NOT_DETECTED);
    return S_OK;
}

static WINAPI HRESULT tt_AmsiNotifyOperation(HAMSICONTEXT amsiContext, void *buffer, ULONG length,
                                             LPCWSTR contentName, AMSI_RESULT *result)
{
    if (!amsiContext || !buffer || !length || !result) return E_INVALIDARG;
    if (!tt_mem_writable(result, sizeof(AMSI_RESULT))) return E_POINTER;
    if (!tt_mem_readable(buffer, length)) return E_POINTER;
    if (contentName && !probe_wstr(contentName)) return E_POINTER;
    if (!amsi_validate(amsiContext, nullptr)) return E_INVALIDARG;

    store_u32(result, AMSI_RESULT_NOT_DETECTED);
    return S_OK;
}

TT_EXPORTS("amsi", licensing_amsi,
    TT_X(AmsiInitialize),
    TT_X(AmsiUninitialize),
    TT_X(AmsiOpenSession),
    TT_X(AmsiCloseSession),
    TT_X(AmsiScanBuffer),
    TT_X(AmsiScanString),
    TT_X(AmsiNotifyOperation))

/* ==================================================================
 *  wldp.dll (Windows Lockdown Policy)
 * ================================================================== */

namespace {

constexpr DWORD WLDP_LOCKDOWN_DEFINED_FLAG         = 0x80000000u;
constexpr DWORD WLDP_HOST_INFORMATION_REVISION     = 1u;
constexpr HRESULT HRESULT_FROM_NT_SUCCESS          = (HRESULT)0x10000000;
constexpr HRESULT HRESULT_INVALID_HANDLE_          = (HRESULT)0x80070006;

enum WLDP_HOST_ID : DWORD {
    WLDP_HOST_ID_UNKNOWN    = 0,
    WLDP_HOST_ID_GLOBAL     = 1,
    WLDP_HOST_ID_VBA        = 2,
    WLDP_HOST_ID_WSH        = 3,
    WLDP_HOST_ID_POWERSHELL = 4,
    WLDP_HOST_ID_IE         = 5,
    WLDP_HOST_ID_MSI        = 6,
    WLDP_HOST_ID_ALL        = 7,
    WLDP_HOST_ID_MAX        = 8,
};

enum WLDP_WINDOWS_LOCKDOWN_MODE : DWORD {
    WLDP_WINDOWS_LOCKDOWN_MODE_UNLOCKED = 0,
    WLDP_WINDOWS_LOCKDOWN_MODE_TRIAL    = 1,
    WLDP_WINDOWS_LOCKDOWN_MODE_LOCKED   = 2,
    WLDP_WINDOWS_LOCKDOWN_MODE_MAX      = 3,
};

struct WLDP_HOST_INFORMATION {
    DWORD        dwRevision;
    DWORD        dwHostId;
    const WCHAR *szSource;
    HANDLE       hSource;
};
static_assert(sizeof(WLDP_HOST_INFORMATION) == (TT_64 ? 24 : 16), "WLDP_HOST_INFORMATION ABI size");
static_assert(offsetof(WLDP_HOST_INFORMATION, dwRevision) == 0);
static_assert(offsetof(WLDP_HOST_INFORMATION, dwHostId) == 4);
static_assert(offsetof(WLDP_HOST_INFORMATION, szSource) == 8);
static_assert(offsetof(WLDP_HOST_INFORMATION, hSource) == (TT_64 ? 16 : 12));

HRESULT wldp_read_host_info(const WLDP_HOST_INFORMATION *info, WLDP_HOST_INFORMATION *out)
{
    if (!tt_mem_readable(info, sizeof(WLDP_HOST_INFORMATION))) return E_POINTER;
    memcpy(out, info, sizeof(WLDP_HOST_INFORMATION));
    if (out->dwRevision != WLDP_HOST_INFORMATION_REVISION || out->dwHostId >= WLDP_HOST_ID_MAX)
        return E_INVALIDARG;
    if (out->szSource && !probe_wstr(out->szSource)) return E_POINTER;
    return S_OK;
}

} /* anonymous namespace */

static WINAPI HRESULT tt_WldpQueryWindowsLockdownMode(WLDP_WINDOWS_LOCKDOWN_MODE *lockdownMode)
{
    if (!lockdownMode) return E_INVALIDARG;
    if (!tt_mem_writable(lockdownMode, sizeof(WLDP_WINDOWS_LOCKDOWN_MODE))) return E_POINTER;
    store_u32(lockdownMode, WLDP_WINDOWS_LOCKDOWN_MODE_UNLOCKED);
    return S_OK;
}

static WINAPI HRESULT tt_WldpGetLockdownPolicy(const WLDP_HOST_INFORMATION *hostInformation, DWORD *lockdownState, DWORD lockdownFlags)
{
    if (!lockdownState || lockdownFlags != 0) return E_INVALIDARG;
    if (!tt_mem_writable(lockdownState, sizeof(DWORD))) return E_POINTER;
    if (hostInformation) {
        WLDP_HOST_INFORMATION hi = {};
        HRESULT hr = wldp_read_host_info(hostInformation, &hi);
        if (hr != S_OK) return hr;
        store_u32(lockdownState, WLDP_LOCKDOWN_DEFINED_FLAG);
        return S_OK;
    }
    /* Standard Windows 10 behavior when hostInformation is NULL:
     * sets *lockdownState = WLDP_LOCKDOWN_DEFINED_FLAG and returns HRESULT_FROM_NT(STATUS_SUCCESS) (0x10000000). */
    store_u32(lockdownState, WLDP_LOCKDOWN_DEFINED_FLAG);
    return HRESULT_FROM_NT_SUCCESS;
}

static WINAPI HRESULT tt_WldpIsDynamicCodePolicyEnabled(BOOL *isEnabled)
{
    if (!isEnabled) return E_INVALIDARG;
    if (!tt_mem_writable(isEnabled, sizeof(BOOL))) return E_POINTER;
    store_u32(isEnabled, FALSE);
    return S_OK;
}

static WINAPI HRESULT tt_WldpQueryDynamicCodeTrust(HANDLE fileHandle, void *baseImage, ULONG imageSize)
{
    /* Exactly one of fileHandle or baseImage must be specified. */
    if ((!fileHandle && !baseImage) || (fileHandle && baseImage)) return E_INVALIDARG;
    if (fileHandle) {
        if (fileHandle == INVALID_HANDLE_VALUE) return E_INVALIDARG;
        if (!is_valid_file_handle(fileHandle)) return HRESULT_INVALID_HANDLE_;
    } else {
        if (imageSize == 0) return E_INVALIDARG;
        if (!tt_mem_readable(baseImage, imageSize)) return E_POINTER;
    }
    /* Unlocked desktop mode (no WDAC/Device Guard enforcement): dynamic code is trusted. */
    return S_OK;
}

static WINAPI HRESULT tt_WldpSetDynamicCodeTrust(HANDLE fileHandle)
{
    if (!fileHandle || fileHandle == INVALID_HANDLE_VALUE) return E_INVALIDARG;
    if (!is_valid_file_handle(fileHandle)) return HRESULT_INVALID_HANDLE_;
    return S_OK;
}

static WINAPI HRESULT tt_WldpIsClassInApprovedList(const GUID *classId, const WLDP_HOST_INFORMATION *hostInformation,
                                                   BOOL *isApproved, ULONG reserved)
{
    if (!classId || !hostInformation || !isApproved || reserved != 0) return E_INVALIDARG;
    GUID clsid = {};
    if (!read_guid(classId, &clsid)) return E_POINTER;
    WLDP_HOST_INFORMATION hi = {};
    HRESULT hr = wldp_read_host_info(hostInformation, &hi);
    if (hr != S_OK) return hr;
    if (!tt_mem_writable(isApproved, sizeof(BOOL))) return E_POINTER;
    store_u32(isApproved, TRUE);
    return S_OK;
}

TT_EXPORTS("wldp", licensing_wldp,
    TT_X(WldpQueryWindowsLockdownMode),
    TT_X(WldpGetLockdownPolicy),
    TT_X(WldpIsDynamicCodePolicyEnabled),
    TT_X(WldpQueryDynamicCodeTrust),
    TT_X(WldpSetDynamicCodeTrust),
    TT_X(WldpIsClassInApprovedList))

/* ==================================================================
 *  apphelp.dll (Application Compatibility Client)
 * ================================================================== */

namespace {

typedef void *HSDB;
typedef void *PDB;
typedef DWORD TAGREF;
typedef DWORD TAGID;

constexpr DWORD SDB_MAX_EXES_          = 16;
constexpr DWORD SDB_MAX_LAYERS_        = 8;
constexpr DWORD SDB_MAX_SDBS_          = 16;
constexpr DWORD HID_DATABASE_FULLPATH_ = 0x00000002u;
constexpr DWORD SDB_PATH_DOS_          = 0u;
constexpr DWORD SDB_PATH_NT_           = 1u;
constexpr DWORD SDB_MAGIC_             = 0x66626473u; /* 'sdbf' */
constexpr size_t SDB_HEADER_SIZE_      = 12u;
constexpr size_t MAX_SDB_FILE_BYTES_   = 32u * 1024u * 1024u;
constexpr DWORD GPLK_USER_             = 1u;
constexpr DWORD GPLK_MACHINE_          = 2u;

static const char16_t APPCOMPAT_LAYERS_KEY[] = u"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers";

typedef LONG (WINAPI *apphelp_reg_create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *apphelp_reg_open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *apphelp_reg_query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *apphelp_reg_set_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *apphelp_reg_delval_t)(HANDLE, const WCHAR *);
typedef LONG (WINAPI *apphelp_reg_close_t)(HANDLE);

struct SDBQUERYRESULT_ {
    TAGREF atrExes[SDB_MAX_EXES_];
    DWORD  adwExeFlags[SDB_MAX_EXES_];
    TAGREF atrLayers[SDB_MAX_LAYERS_];
    DWORD  dwLayerFlags;
    TAGREF trApphelp;
    DWORD  dwExeCount;
    DWORD  dwLayerCount;
    GUID   guidID;
    DWORD  dwFlags;
    DWORD  dwCustomSDBMap;
    GUID   rgGuidDB[SDB_MAX_SDBS_];
};
static_assert(sizeof(SDBQUERYRESULT_) == 456, "SDBQUERYRESULT ABI size");
static_assert(offsetof(SDBQUERYRESULT_, atrExes) == 0);
static_assert(offsetof(SDBQUERYRESULT_, adwExeFlags) == 64);
static_assert(offsetof(SDBQUERYRESULT_, atrLayers) == 128);
static_assert(offsetof(SDBQUERYRESULT_, dwLayerFlags) == 160);
static_assert(offsetof(SDBQUERYRESULT_, trApphelp) == 164);
static_assert(offsetof(SDBQUERYRESULT_, dwExeCount) == 168);
static_assert(offsetof(SDBQUERYRESULT_, dwLayerCount) == 172);
static_assert(offsetof(SDBQUERYRESULT_, guidID) == 176);
static_assert(offsetof(SDBQUERYRESULT_, dwFlags) == 192);
static_assert(offsetof(SDBQUERYRESULT_, dwCustomSDBMap) == 196);
static_assert(offsetof(SDBQUERYRESULT_, rgGuidDB) == 200);

struct SdbEntry {
    DWORD flags;
    std::u16string path;
    std::unordered_map<TAGREF, std::u16string> active_matches;
};

struct PdbEntry {
    std::u16string path;
    std::vector<BYTE> data;
    bool for_write = false;
};

pthread_mutex_t sdb_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, SdbEntry> sdb_handles;
uint32_t sdb_next_id = 1;

pthread_mutex_t pdb_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, PdbEntry> pdb_handles;
uint32_t pdb_next_id = 1;

pthread_mutex_t perm_layer_lock = PTHREAD_MUTEX_INITIALIZER;
constexpr DWORD PERM_LAYER_VALID_FLAGS_ = 0x7u; /* 0x1: '!', 0x2: '#', 0x4: '~' */

bool sdb_valid_handle(HSDB hsdb)
{
    if (!hsdb) return false;
    pthread_mutex_lock(&sdb_lock);
    bool ok = sdb_handles.find((uintptr_t)hsdb) != sdb_handles.end();
    pthread_mutex_unlock(&sdb_lock);
    return ok;
}

bool u16_ascii_ieq(const std::u16string &a, const std::u16string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + 32);
        if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + 32);
        if (ca != cb) return false;
    }
    return true;
}

bool is_wspace(char16_t c)
{
    return c == u' ' || c == u'\t' || c == u'\r' || c == u'\n';
}

void split_layer_tokens(const std::u16string &src, std::vector<std::u16string> &out)
{
    size_t i = 0, n = src.size();
    while (i < n) {
        while (i < n && is_wspace(src[i])) i++;
        size_t start = i;
        while (i < n && !is_wspace(src[i])) i++;
        if (i > start) {
            std::u16string tok = src.substr(start, i - start);
            bool dup = false;
            for (const auto &e : out) {
                if (u16_ascii_ieq(e, tok)) { dup = true; break; }
            }
            if (!dup) out.push_back(std::move(tok));
        }
    }
}

std::u16string join_layer_tokens(const std::vector<std::u16string> &tokens)
{
    std::u16string out;
    for (size_t i = 0; i < tokens.size(); i++) {
        if (i) out.push_back(u' ');
        out.append(tokens[i]);
    }
    return out;
}

bool read_perm_layers_hive(HANDLE root, const std::u16string &exe_path, std::vector<std::u16string> &tokens)
{
    auto ropen = (apphelp_reg_open_t)tt_builtin_lookup("advapi32", "RegOpenKeyExW");
    auto rquery = (apphelp_reg_query_t)tt_builtin_lookup("advapi32", "RegQueryValueExW");
    auto rclose = (apphelp_reg_close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    if (!ropen || !rquery || !rclose) return false;
    HANDLE hk = nullptr;
    if (ropen(root, (const WCHAR *)APPCOMPAT_LAYERS_KEY, 0, 0x20019 /* KEY_READ */, &hk) != 0)
        return false;
    DWORD rtype = 0, cb = 0;
    bool found = false;
    if (rquery(hk, (const WCHAR *)exe_path.c_str(), nullptr, &rtype, nullptr, &cb) == 0 &&
        (rtype == 1 /* REG_SZ */ || rtype == 2 /* REG_EXPAND_SZ */) && cb >= sizeof(WCHAR) && cb <= 65536u) {
        size_t wcnt = cb / sizeof(WCHAR);
        std::vector<WCHAR> buf(wcnt + 1, 0);
        if (rquery(hk, (const WCHAR *)exe_path.c_str(), nullptr, &rtype, (BYTE *)buf.data(), &cb) == 0 &&
            (rtype == 1 || rtype == 2) && cb >= sizeof(WCHAR)) {
            size_t got = std::min<size_t>(cb / sizeof(WCHAR), wcnt);
            buf[got] = 0;
            size_t slen = 0;
            while (slen < got && buf[slen] != 0) slen++;
            std::u16string s((const char16_t *)buf.data(), slen);
            size_t before = tokens.size();
            split_layer_tokens(s, tokens);
            found = tokens.size() > before;
        }
    }
    rclose(hk);
    return found;
}

std::u16string normalize_sdb_path(const std::u16string &raw, DWORD path_type)
{
    if (path_type == SDB_PATH_NT_) {
        static const char16_t nt_pfx[] = u"\\??\\";
        static const char16_t dosdev_pfx[] = u"\\DosDevices\\";
        static const char16_t unc_pfx[] = u"UNC\\";
        static const char16_t sysroot[] = u"\\SystemRoot\\";
        auto strip_dev = [&](size_t plen) -> std::u16string {
            std::u16string rest = raw.substr(plen);
            if (rest.size() >= 4 && u16_ascii_ieq(rest.substr(0, 4), unc_pfx))
                return std::u16string(u"\\\\") + rest.substr(4);
            return rest;
        };
        if (raw.size() >= 4 && u16_ascii_ieq(raw.substr(0, 4), nt_pfx))
            return strip_dev(4);
        constexpr size_t ddlen = sizeof(dosdev_pfx) / sizeof(dosdev_pfx[0]) - 1;
        if (raw.size() >= ddlen && u16_ascii_ieq(raw.substr(0, ddlen), dosdev_pfx))
            return strip_dev(ddlen);
        constexpr size_t srlen = sizeof(sysroot) / sizeof(sysroot[0]) - 1;
        if (raw.size() >= srlen && u16_ascii_ieq(raw.substr(0, srlen), sysroot))
            return std::u16string(u"C:\\Windows\\") + raw.substr(srlen);
    }
    return raw;
}

bool set_perm_layer_keys_locked(const std::u16string &exe_path, const std::vector<std::u16string> &tokens, BOOL machine)
{
    HANDLE root = machine ? (HANDLE)(ULONG_PTR)0x80000002 /* HKLM */ : (HANDLE)(ULONG_PTR)0x80000001 /* HKCU */;
    if (tokens.empty()) {
        auto ropen = (apphelp_reg_open_t)tt_builtin_lookup("advapi32", "RegOpenKeyExW");
        auto rdel = (apphelp_reg_delval_t)tt_builtin_lookup("advapi32", "RegDeleteValueW");
        auto rclose = (apphelp_reg_close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
        if (!ropen || !rdel || !rclose) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return false; }
        HANDLE hk = nullptr;
        LONG r = ropen(root, (const WCHAR *)APPCOMPAT_LAYERS_KEY, 0, 0x0002 /* KEY_SET_VALUE */, &hk);
        if (r == 2 /* ERROR_FILE_NOT_FOUND */) return true;
        if (r != 0) { tt_set_last_error((DWORD)r); return false; }
        r = rdel(hk, (const WCHAR *)exe_path.c_str());
        rclose(hk);
        if (r != 0 && r != 2 /* ERROR_FILE_NOT_FOUND */) { tt_set_last_error((DWORD)r); return false; }
        return true;
    }

    std::u16string joined = join_layer_tokens(tokens);
    auto rcreate = (apphelp_reg_create_t)tt_builtin_lookup("advapi32", "RegCreateKeyExW");
    auto rset = (apphelp_reg_set_t)tt_builtin_lookup("advapi32", "RegSetValueExW");
    auto rclose = (apphelp_reg_close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    if (!rcreate || !rset || !rclose) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return false; }
    HANDLE hk = nullptr;
    LONG r = rcreate(root, (const WCHAR *)APPCOMPAT_LAYERS_KEY, 0, nullptr, 0, 0x0002 /* KEY_SET_VALUE */, nullptr, &hk, nullptr);
    if (r != 0) { tt_set_last_error((DWORD)r); return false; }
    r = rset(hk, (const WCHAR *)exe_path.c_str(), 0, 1 /* REG_SZ */,
             (const BYTE *)joined.c_str(), (DWORD)((joined.size() + 1) * sizeof(WCHAR)));
    rclose(hk);
    if (r != 0) { tt_set_last_error((DWORD)r); return false; }
    return true;
}

bool sdb_parse_tag_header(const std::vector<BYTE> &data, size_t off, size_t limit,
                          WORD *out_tag, size_t *out_hdr_len, size_t *out_data_len)
{
    if (limit > data.size() || off > limit || limit - off < 2) return false;
    WORD tag = 0;
    memcpy(&tag, data.data() + off, sizeof(WORD));
    WORD ttype = tag & 0xF000u;
    size_t hdr = 2, dlen = 0;
    switch (ttype) {
    case 0x1000u: dlen = 0; break; /* TAG_TYPE_NULL */
    case 0x2000u: dlen = 1; break; /* TAG_TYPE_BYTE */
    case 0x3000u: dlen = 2; break; /* TAG_TYPE_WORD */
    case 0x4000u: dlen = 4; break; /* TAG_TYPE_DWORD */
    case 0x5000u: dlen = 8; break; /* TAG_TYPE_QWORD */
    case 0x6000u: dlen = 4; break; /* TAG_TYPE_STRINGREF */
    case 0x7000u:                  /* TAG_TYPE_LIST */
    case 0x8000u:                  /* TAG_TYPE_STRING */
    case 0x9000u: {                /* TAG_TYPE_BINARY */
        if (limit - off < 6) return false;
        DWORD sz = 0;
        memcpy(&sz, data.data() + off + 2, sizeof(DWORD));
        hdr = 6;
        dlen = (size_t)sz;
        break;
    }
    default:
        return false;
    }
    if (limit - off < hdr || (limit - off) - hdr < dlen) return false;
    if (out_tag) *out_tag = tag;
    if (out_hdr_len) *out_hdr_len = hdr;
    if (out_data_len) *out_data_len = dlen;
    return true;
}

PDB pdb_register(PdbEntry &&entry)
{
    pthread_mutex_lock(&pdb_lock);
    uintptr_t token = 0;
    for (uint32_t tries = 0; tries < 0x10000u; tries++) {
        uint32_t id = pdb_next_id++;
        if (id == 0) id = pdb_next_id++;
        uintptr_t cand = (uintptr_t)(0x50440000u ^ (id & 0xFFFFu));
        if (id > 0xFFFFu) cand = (uintptr_t)(0x51000000u | (id & 0x00FFFFFFu));
        if (cand && pdb_handles.find(cand) == pdb_handles.end()) {
            pdb_handles.emplace(cand, std::move(entry));
            token = cand;
            break;
        }
    }
    pthread_mutex_unlock(&pdb_lock);
    return (PDB)token;
}

} /* anonymous namespace */

static WINAPI BOOL tt_ApphelpCheckShellObject(const GUID *clsid, BOOL shim, ULONGLONG *flags)
{
    (void)shim;
    if (!clsid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    GUID g = {};
    if (!read_guid(clsid, &g)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (flags) {
        if (!tt_mem_writable(flags, sizeof(ULONGLONG))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        store_u64(flags, 0);
    }
    return TRUE;
}

static WINAPI HSDB tt_SdbInitDatabase(DWORD flags, LPCWSTR path)
{
    std::u16string db_path;
    if (path) {
        if (!read_wstr(path, db_path)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
        if (db_path.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    } else if (flags & HID_DATABASE_FULLPATH_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }

    pthread_mutex_lock(&sdb_lock);
    uintptr_t token = 0;
    for (uint32_t tries = 0; tries < 0x10000u; tries++) {
        uint32_t id = sdb_next_id++;
        if (id == 0) id = sdb_next_id++;
        uintptr_t cand = (uintptr_t)(0x53440000u ^ (id & 0xFFFFu));
        if (id > 0xFFFFu) cand = (uintptr_t)(0x54000000u | (id & 0x00FFFFFFu));
        if (cand && sdb_handles.find(cand) == sdb_handles.end()) {
            sdb_handles.emplace(cand, SdbEntry{ flags, std::move(db_path), {} });
            token = cand;
            break;
        }
    }
    pthread_mutex_unlock(&sdb_lock);
    if (!token) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return nullptr; }
    TT_TRACE("apphelp: SdbInitDatabase(0x%x) -> %p\n", flags, (void *)token);
    return (HSDB)token;
}

static WINAPI void tt_SdbReleaseDatabase(HSDB hsdb)
{
    if (!hsdb) return;
    pthread_mutex_lock(&sdb_lock);
    sdb_handles.erase((uintptr_t)hsdb);
    pthread_mutex_unlock(&sdb_lock);
    TT_TRACE("apphelp: SdbReleaseDatabase(%p)\n", hsdb);
}

static WINAPI BOOL tt_SdbGetMatchingExe(HSDB hsdb, LPCWSTR path, LPCWSTR module_name, LPCWSTR env,
                                        DWORD flags, SDBQUERYRESULT_ *result)
{
    (void)flags;
    if (!path || !result) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (hsdb && !sdb_valid_handle(hsdb)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }

    bool exe_empty = false;
    if (!probe_wstr(path, &exe_empty)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (exe_empty) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }

    if (module_name && !probe_wstr(module_name)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (env && !tt_mem_readable(env, sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!tt_mem_writable(result, sizeof(SDBQUERYRESULT_))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    memset(result, 0, sizeof(SDBQUERYRESULT_));
    /* No matching shim entry in clean system database. */
    return FALSE;
}

static WINAPI void tt_SdbReleaseMatchingExe(HSDB hsdb, TAGREF trExe)
{
    if (!hsdb || !trExe) return;
    pthread_mutex_lock(&sdb_lock);
    auto it = sdb_handles.find((uintptr_t)hsdb);
    if (it != sdb_handles.end()) it->second.active_matches.erase(trExe);
    pthread_mutex_unlock(&sdb_lock);
    TT_TRACE("apphelp: SdbReleaseMatchingExe(%p, 0x%x)\n", hsdb, trExe);
}

static WINAPI PDB tt_SdbOpenDatabase(LPCWSTR path, DWORD type)
{
    if (!path) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (type != SDB_PATH_DOS_ && type != SDB_PATH_NT_) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::u16string raw_path;
    if (!read_wstr(path, raw_path)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    if (raw_path.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::u16string open_path = normalize_sdb_path(raw_path, type);
    if (open_path.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }

    typedef HANDLE (WINAPI *create_file_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *get_size_ex_t)(HANDLE, int64_t *);
    typedef BOOL (WINAPI *read_file_t)(HANDLE, void *, DWORD, DWORD *, void *);
    typedef BOOL (WINAPI *close_handle_t)(HANDLE);
    auto fn_create = (create_file_t)tt_builtin_lookup("kernel32", "CreateFileW");
    auto fn_size = (get_size_ex_t)tt_builtin_lookup("kernel32", "GetFileSizeEx");
    auto fn_read = (read_file_t)tt_builtin_lookup("kernel32", "ReadFile");
    auto fn_close = (close_handle_t)tt_builtin_lookup("kernel32", "CloseHandle");
    if (!fn_create || !fn_size || !fn_read || !fn_close) {
        tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
        return nullptr;
    }

    HANDLE hf = fn_create((const WCHAR *)open_path.c_str(), 0x80000000u /* GENERIC_READ */,
                          3 /* FILE_SHARE_READ | FILE_SHARE_WRITE */, nullptr,
                          3 /* OPEN_EXISTING */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (!hf || hf == INVALID_HANDLE_VALUE) return nullptr;

    int64_t fsz = 0;
    if (!fn_size(hf, &fsz) || fsz < (int64_t)SDB_HEADER_SIZE_ || (uint64_t)fsz > MAX_SDB_FILE_BYTES_) {
        fn_close(hf);
        tt_set_last_error(ERROR_INVALID_DATA);
        return nullptr;
    }

    std::vector<BYTE> data((size_t)fsz);
    size_t got_total = 0;
    while (got_total < data.size()) {
        DWORD chunk = (DWORD)std::min<size_t>(data.size() - got_total, 65536u);
        DWORD got = 0;
        if (!fn_read(hf, data.data() + got_total, chunk, &got, nullptr)) {
            fn_close(hf);
            tt_set_last_error(ERROR_INVALID_DATA);
            return nullptr;
        }
        if (got == 0) break;
        got_total += got;
    }
    fn_close(hf);
    if (got_total < SDB_HEADER_SIZE_) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return nullptr;
    }
    data.resize(got_total);

    DWORD magic = 0;
    memcpy(&magic, data.data() + 8, sizeof(DWORD));
    if (magic != SDB_MAGIC_) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return nullptr;
    }

    PDB pdb = pdb_register(PdbEntry{ std::move(open_path), std::move(data), false });
    if (!pdb) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return nullptr; }
    TT_TRACE("apphelp: SdbOpenDatabase -> %p\n", pdb);
    return pdb;
}

static WINAPI PDB tt_SdbCreateDatabase(LPCWSTR path, DWORD type)
{
    if (!path) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (type != SDB_PATH_DOS_ && type != SDB_PATH_NT_) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::u16string raw_path;
    if (!read_wstr(path, raw_path)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    if (raw_path.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::u16string open_path = normalize_sdb_path(raw_path, type);
    if (open_path.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }

    typedef HANDLE (WINAPI *create_file_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *write_file_t)(HANDLE, const void *, DWORD, DWORD *, void *);
    typedef BOOL (WINAPI *close_handle_t)(HANDLE);
    auto fn_create = (create_file_t)tt_builtin_lookup("kernel32", "CreateFileW");
    auto fn_write = (write_file_t)tt_builtin_lookup("kernel32", "WriteFile");
    auto fn_close = (close_handle_t)tt_builtin_lookup("kernel32", "CloseHandle");
    if (!fn_create || !fn_write || !fn_close) {
        tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
        return nullptr;
    }

    HANDLE hf = fn_create((const WCHAR *)open_path.c_str(), 0xC0000000u /* GENERIC_READ | GENERIC_WRITE */,
                          1 /* FILE_SHARE_READ */, nullptr, 2 /* CREATE_ALWAYS */,
                          0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (!hf || hf == INVALID_HANDLE_VALUE) return nullptr;

    DWORD hdr[3] = { 2u, 1u, SDB_MAGIC_ };
    DWORD written = 0;
    BOOL wok = fn_write(hf, hdr, sizeof(hdr), &written, nullptr);
    DWORD werr = wok ? 0 : tt_get_last_error();
    fn_close(hf);
    if (!wok || written != sizeof(hdr)) {
        tt_set_last_error(werr ? werr : 29 /* ERROR_WRITE_FAULT */);
        return nullptr;
    }

    std::vector<BYTE> data(sizeof(hdr));
    memcpy(data.data(), hdr, sizeof(hdr));
    PDB pdb = pdb_register(PdbEntry{ std::move(open_path), std::move(data), true });
    if (!pdb) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return nullptr; }
    TT_TRACE("apphelp: SdbCreateDatabase -> %p\n", pdb);
    return pdb;
}

static WINAPI void tt_SdbCloseDatabase(PDB pdb)
{
    if (!pdb) return;
    pthread_mutex_lock(&pdb_lock);
    pdb_handles.erase((uintptr_t)pdb);
    pthread_mutex_unlock(&pdb_lock);
    TT_TRACE("apphelp: SdbCloseDatabase(%p)\n", pdb);
}

static WINAPI TAGID tt_SdbGetFirstChild(PDB pdb, TAGID parent)
{
    if (!pdb) return 0;
    pthread_mutex_lock(&pdb_lock);
    auto it = pdb_handles.find((uintptr_t)pdb);
    if (it == pdb_handles.end()) {
        pthread_mutex_unlock(&pdb_lock);
        return 0;
    }
    const std::vector<BYTE> &d = it->second.data;
    TAGID result = 0;
    if (d.size() >= SDB_HEADER_SIZE_) {
        size_t child_off = 0, child_limit = 0;
        bool valid_parent = false;
        if (parent == 0 /* TAGID_ROOT */) {
            child_off = SDB_HEADER_SIZE_;
            child_limit = d.size();
            valid_parent = true;
        } else if ((size_t)parent >= SDB_HEADER_SIZE_ && (size_t)parent < d.size()) {
            WORD ptag = 0;
            size_t phdr = 0, pdlen = 0;
            if (sdb_parse_tag_header(d, (size_t)parent, d.size(), &ptag, &phdr, &pdlen) &&
                (ptag & 0xF000u) == 0x7000u /* TAG_TYPE_LIST */ && pdlen > 0) {
                child_off = (size_t)parent + phdr;
                child_limit = child_off + pdlen;
                valid_parent = true;
            }
        }
        if (valid_parent && sdb_parse_tag_header(d, child_off, child_limit, nullptr, nullptr, nullptr) &&
            child_off <= 0xFFFFFFFFu) {
            result = (TAGID)child_off;
        }
    }
    pthread_mutex_unlock(&pdb_lock);
    return result;
}

static WINAPI BOOL tt_SdbGetPermLayerKeys(LPCWSTR path, LPWSTR layers, DWORD *size, DWORD flags)
{
    if (!path || !size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(size, sizeof(DWORD))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::u16string exe_path;
    if (!read_wstr(path, exe_path)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (exe_path.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags == 0 || (flags & ~(GPLK_USER_ | GPLK_MACHINE_))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::vector<std::u16string> tokens;
    pthread_mutex_lock(&perm_layer_lock);
    if (flags & GPLK_MACHINE_)
        read_perm_layers_hive((HANDLE)(ULONG_PTR)0x80000002 /* HKLM */, exe_path, tokens);
    if (flags & GPLK_USER_)
        read_perm_layers_hive((HANDLE)(ULONG_PTR)0x80000001 /* HKCU */, exe_path, tokens);
    pthread_mutex_unlock(&perm_layer_lock);

    if (tokens.empty()) {
        store_u32(size, 0);
        tt_set_last_error(2 /* ERROR_FILE_NOT_FOUND */);
        return FALSE;
    }

    std::u16string joined = join_layer_tokens(tokens);
    DWORD need = (DWORD)((joined.size() + 1) * sizeof(WCHAR));
    DWORD cap = 0;
    memcpy(&cap, size, sizeof(DWORD));
    if (!layers || cap < need) {
        store_u32(size, need);
        tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */);
        return FALSE;
    }
    if (!tt_mem_writable(layers, need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    store_u32(size, need);
    memcpy(layers, joined.c_str(), need);
    return TRUE;
}

static WINAPI BOOL tt_SdbSetPermLayerKeys(LPCWSTR path, LPCWSTR layers, BOOL machine)
{
    if (!path) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string exe_path;
    if (!read_wstr(path, exe_path)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (exe_path.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }

    std::vector<std::u16string> tokens;
    if (layers) {
        std::u16string raw_layers;
        if (!read_wstr(layers, raw_layers)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        split_layer_tokens(raw_layers, tokens);
    }

    pthread_mutex_lock(&perm_layer_lock);
    bool ok = set_perm_layer_keys_locked(exe_path, tokens, machine);
    pthread_mutex_unlock(&perm_layer_lock);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_SetPermLayerState(LPCWSTR path, LPCWSTR layer, DWORD flags, BOOL machine, BOOL set)
{
    if (!path) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags & ~PERM_LAYER_VALID_FLAGS_) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string exe_path, tok;
    if (!read_wstr(path, exe_path)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (exe_path.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (layer) {
        if (!read_wstr(layer, tok)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        for (char16_t c : tok) {
            if (is_wspace(c)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        }
    }
    if (tok.empty() && flags == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }

    static const struct { DWORD bit; char16_t ch; } signifiers[] = {
        { 0x1u, u'!' }, { 0x2u, u'#' }, { 0x4u, u'~' },
    };

    HANDLE root = machine ? (HANDLE)(ULONG_PTR)0x80000002 /* HKLM */ : (HANDLE)(ULONG_PTR)0x80000001 /* HKCU */;
    pthread_mutex_lock(&perm_layer_lock);
    std::vector<std::u16string> tokens;
    read_perm_layers_hive(root, exe_path, tokens);

    auto toggle_token = [&](const std::u16string &t, bool front) {
        if (set) {
            for (const auto &e : tokens) {
                if (u16_ascii_ieq(e, t)) return;
            }
            if (front) tokens.insert(tokens.begin(), t);
            else tokens.push_back(t);
        } else {
            std::vector<std::u16string> kept;
            kept.reserve(tokens.size());
            for (auto &e : tokens) {
                if (!u16_ascii_ieq(e, t)) kept.push_back(std::move(e));
            }
            tokens = std::move(kept);
        }
    };

    for (const auto &sg : signifiers) {
        if (flags & sg.bit) toggle_token(std::u16string(1, sg.ch), true);
    }
    if (!tok.empty()) toggle_token(tok, false);

    bool ok = set_perm_layer_keys_locked(exe_path, tokens, machine);
    pthread_mutex_unlock(&perm_layer_lock);
    return ok ? TRUE : FALSE;
}

static WINAPI BOOL tt_ShimFlushCache(HWND hwnd, HINSTANCE hinst, LPCSTR cmdline, int show)
{
    (void)hwnd;
    (void)hinst;
    (void)cmdline;
    (void)show;
    pthread_mutex_lock(&sdb_lock);
    for (auto &kv : sdb_handles) kv.second.active_matches.clear();
    pthread_mutex_unlock(&sdb_lock);
    TT_TRACE("apphelp: ShimFlushCache(%p, %p, %p, %d)\n", hwnd, hinst, cmdline, show);
    return TRUE;
}

static WINAPI void tt_SdbGetAppPatchDir(HSDB hsdb, WCHAR *path, DWORD size)
{
    if (hsdb && !sdb_valid_handle(hsdb)) return;
    if (!path || !size) return;
    static const char16_t dir[] = u"C:\\Windows\\AppPatch";
    constexpr size_t len = sizeof(dir) / sizeof(dir[0]) - 1;
    if ((size_t)size <= len) {
        /* Per MSDN/ReactOS: buffer too small -> write empty string. */
        if (!tt_mem_writable(path, sizeof(WCHAR))) return;
        char16_t nul = 0;
        memcpy(path, &nul, sizeof(WCHAR));
        return;
    }
    if (!tt_mem_writable(path, (len + 1) * sizeof(WCHAR))) return;
    memcpy(path, dir, (len + 1) * sizeof(WCHAR));
}

static WINAPI BOOL tt_ApphelpCheckRunAppEx(HANDLE FileHandle, void *Unk1, void *Unk2, LPCWSTR ApplicationName,
                                           void *Environment, USHORT ExeType, ULONG *Reason,
                                           void **SdbQueryAppCompatData, ULONG *SdbQueryAppCompatDataSize,
                                           void **SxsData, ULONG *SxsDataSize, ULONG *FusionFlags,
                                           ULONG64 *SomeFlag1, ULONG *SomeFlag2)
{
    (void)Unk1; (void)Unk2; (void)Environment; (void)ExeType;
    bool has_file = (FileHandle != nullptr && FileHandle != INVALID_HANDLE_VALUE);
    if (has_file && !is_valid_file_handle(FileHandle)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    bool has_app = false;
    if (ApplicationName) {
        bool app_empty = false;
        if (!probe_wstr(ApplicationName, &app_empty)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        has_app = !app_empty;
    }
    if (!has_file && !has_app) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }

    if ((Reason && !tt_mem_writable(Reason, sizeof(ULONG))) ||
        (SdbQueryAppCompatData && !tt_mem_writable(SdbQueryAppCompatData, sizeof(void *))) ||
        (SdbQueryAppCompatDataSize && !tt_mem_writable(SdbQueryAppCompatDataSize, sizeof(ULONG))) ||
        (SxsData && !tt_mem_writable(SxsData, sizeof(void *))) ||
        (SxsDataSize && !tt_mem_writable(SxsDataSize, sizeof(ULONG))) ||
        (FusionFlags && !tt_mem_writable(FusionFlags, sizeof(ULONG))) ||
        (SomeFlag1 && !tt_mem_writable(SomeFlag1, sizeof(ULONG64))) ||
        (SomeFlag2 && !tt_mem_writable(SomeFlag2, sizeof(ULONG)))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    if (Reason)                    store_u32(Reason, 0);
    if (SdbQueryAppCompatData)     store_ptr(SdbQueryAppCompatData, nullptr);
    if (SdbQueryAppCompatDataSize) store_u32(SdbQueryAppCompatDataSize, 0);
    if (SxsData)                   store_ptr(SxsData, nullptr);
    if (SxsDataSize)               store_u32(SxsDataSize, 0);
    if (FusionFlags)               store_u32(FusionFlags, 0);
    if (SomeFlag1)                 store_u64(SomeFlag1, 0);
    if (SomeFlag2)                 store_u32(SomeFlag2, 0);
    return TRUE;
}

static WINAPI BOOL tt_ApphelpCheckInstallShieldPackage(void *ptr, LPCWSTR path)
{
    (void)ptr;
    if (path && !probe_wstr(path)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_ApphelpCheckMsiPackage(void *ptr, LPCWSTR path)
{
    (void)ptr;
    if (path && !probe_wstr(path)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

TT_EXPORTS("apphelp", licensing_apphelp,
    TT_X(ApphelpCheckShellObject),
    TT_X(SdbInitDatabase),
    TT_X(SdbReleaseDatabase),
    TT_X(SdbOpenDatabase),
    TT_X(SdbCreateDatabase),
    TT_X(SdbCloseDatabase),
    TT_X(SdbGetFirstChild),
    TT_X(SdbGetPermLayerKeys),
    TT_X(SdbSetPermLayerKeys),
    TT_X(SetPermLayerState),
    TT_X(ShimFlushCache),
    TT_X(SdbGetMatchingExe),
    TT_X(SdbReleaseMatchingExe),
    TT_X(SdbGetAppPatchDir),
    TT_X(ApphelpCheckRunAppEx),
    TT_X(ApphelpCheckInstallShieldPackage),
    TT_X(ApphelpCheckMsiPackage))
