/*
 * Licensing & System Integrity builtins:
 *   - slc.dll, sppc.dll (Software Licensing Client / Software Protection Platform Client)
 *   - amsi.dll (Antimalware Scan Interface)
 *   - wldp.dll (Windows Lockdown Policy)
 * (apphelp.dll lives in src/apphelp.cpp.)
 *
 * Every export validates untrusted caller pointers (tt_mem_readable / tt_mem_writable),
 * reads/writes caller buffers alignment-safely via memcpy, tracks handles under mutexes,
 * and returns honest Windows HRESULTs / Win32 error codes.
 */
#include "titania.h"
#include "fingerprint.h"
#include "nt_internal.h"
#include "com.h"
#include "util/guest_copy.h"
#include "util/guid_hash.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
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

bool store_u32(void *p, DWORD v) { return tt_poke_copy(p, &v, sizeof(DWORD)); }
bool store_ptr(void *p, void *v) { return tt_poke_copy(p, &v, sizeof(void *)); }

bool is_valid_file_handle(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) return false;
    typedef DWORD (WINAPI *GetFileType_t)(HANDLE);
    static void *s_get_type = nullptr;
    auto get_type = (GetFileType_t)tt_cached_builtin(&s_get_type, "kernel32", "GetFileType");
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

/* Safe, alignment-agnostic, unbounded UTF-16LE string reader (OOM-safe under -fno-exceptions). */
bool read_wstr(const WCHAR *s, std::u16string &out)
{
    return tt_peek_guest_wstr(s, out);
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
constexpr HRESULT SL_E_NOT_SUPPORTED              = (HRESULT)0xC004F016;
constexpr HRESULT SL_E_DATATYPE_MISMATCHED        = (HRESULT)0xC004F01E;
constexpr HRESULT SL_E_REARM_COUNT_EXCEEDED       = (HRESULT)0xC004D307;
constexpr HRESULT SL_HRESULT_INVALID_HANDLE       = (HRESULT)0x80070006;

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

struct SLLicenseEntry {
    SLID id;
    std::vector<BYTE> blob;
    std::u16string name;
    std::u16string description;
    uint64_t gen = 0;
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
    uint64_t gen = 0;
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
pthread_mutex_t sl_ev_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<uintptr_t> sl_handles;
std::unordered_set<uintptr_t> sl_consumed_handles;
uint32_t sl_next_id = 1;

std::unordered_map<GUID, SLLicenseEntry, tt::GuidHash> sl_licenses;
std::unordered_map<GUID, SLPKeyEntry, tt::GuidHash> sl_pkeys;
std::unordered_map<GUID, SLID, tt::GuidHash> sl_current_pkey;
uint64_t sl_entry_gen = 0;
bool sl_default_pkey_uninstalled = false;

std::unordered_map<uintptr_t, SLPolicyCtxEntry> sl_policy_handles;
uint32_t sl_next_policy_id = 1;

std::vector<SLEventRegEntry> sl_events;
std::unordered_map<GUID, std::unordered_map<std::u16string, SLGenuineValue>, tt::GuidHash> sl_genuine_store;
std::unordered_map<uintptr_t, std::vector<BYTE>> sl_auth_data;
std::unordered_map<GUID, std::u16string, tt::GuidHash> sl_offline_iids;
std::unordered_map<GUID, std::u16string, tt::GuidHash> sl_offline_cids;
std::unordered_map<GUID, std::vector<BYTE>, tt::GuidHash> sl_rts_overrides;
std::vector<std::vector<BYTE>> sl_store_tokens;
std::unordered_map<std::u16string, SLPluginEntry> sl_plugins;
std::unordered_map<GUID, std::vector<BYTE>, tt::GuidHash> sl_sam_licenses;
std::unordered_set<GUID, tt::GuidHash> sl_activation_in_progress;
DWORD sl_remaining_rearms = 1001u;

std::u16string ascii_lower(const std::u16string &s)
{
    std::u16string r = s;
    for (char16_t &c : r) {
        if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
    }
    return r;
}

struct SLGuidHasher {
    uint64_t h1, h2;
    size_t idx = 0;
    explicit SLGuidHasher(uint64_t domain_seed) noexcept
        : h1(0xCBF29CE484222325ULL ^ domain_seed),
          h2(0x84222325CBF29CE4ULL ^ (domain_seed * 0x100000001B3ULL)) {}
    void feed(const void *data, size_t len) noexcept
    {
        const uint8_t *p = (const uint8_t *)data;
        for (size_t i = 0; i < len; i++, idx++) {
            h1 ^= p[i];
            h1 *= 0x100000001B3ULL;
            h2 ^= (uint64_t)(p[i] ^ (uint8_t)(idx & 0xFF));
            h2 *= 0x9E3779B185EBCA87ULL;
            h2 ^= (h2 >> 29);
        }
    }
    void feed_u16_lower(const std::u16string &s) noexcept
    {
        for (char16_t c : s) {
            if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
            uint8_t b[2] = { (uint8_t)(c & 0xFFu), (uint8_t)((c >> 8) & 0xFFu) };
            feed(b, 2);
        }
    }
    bool feed_guest(const BYTE *src, size_t len) noexcept
    {
        BYTE chunk[4096];
        size_t off = 0;
        while (off < len) {
            size_t take = len - off;
            if (take > sizeof chunk) take = sizeof chunk;
            if (!tt_probe_peek_copy(chunk, src + off, take)) return false;
            feed(chunk, take);
            off += take;
        }
        return true;
    }
    SLID finish() const noexcept
    {
        uint8_t raw[16] = {};
        memcpy(raw, &h1, 8);
        memcpy(raw + 8, &h2, 8);
        raw[7] = (uint8_t)((raw[7] & 0x0Fu) | 0x50u);
        raw[8] = (uint8_t)((raw[8] & 0x3Fu) | 0x80u);
        SLID g = {};
        memcpy(&g, raw, 16);
        return g;
    }
};

SLID sl_derive_guid(uint64_t domain_seed, const void *data, size_t len)
{
    SLGuidHasher h(domain_seed);
    h.feed(data, len);
    return h.finish();
}

HRESULT sl_copy_guest_blob(const BYTE *src, UINT cb, std::vector<BYTE> &out)
{
    out.clear();
    if (!cb) return S_OK;
    if (!tt::try_vec_grow(out, cb)) return E_OUTOFMEMORY;
    out.resize(cb);
    if (!tt_probe_peek_copy(out.data(), src, cb)) {
        out.clear();
        return E_POINTER;
    }
    return S_OK;
}

bool sl_copy_vec_oom(const std::vector<BYTE> &src, std::vector<BYTE> &dst)
{
    dst.clear();
    if (src.empty()) return true;
    if (!tt::try_vec_grow(dst, src.size())) return false;
    dst.assign(src.begin(), src.end());
    return true;
}

void sl_close_handle_unlocked(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) return;
    /* Brief lock/unlock barrier ensures no concurrent SLFireEvent (holding sl_ev_lock)
     * is still using this duplicated handle before CloseHandle. */
    pthread_mutex_lock(&sl_ev_lock);
    pthread_mutex_unlock(&sl_ev_lock);
    typedef BOOL (WINAPI *CloseHandle_t)(HANDLE);
    static void *s_close_handle = nullptr;
    auto close_handle = (CloseHandle_t)tt_cached_builtin(&s_close_handle, "kernel32", "CloseHandle");
    if (close_handle) {
        DWORD saved = tt_get_last_error();
        close_handle(h);
        tt_set_last_error(saved);
    }
}

void sl_close_handles_unlocked(const std::vector<HANDLE> &handles)
{
    if (handles.empty()) return;
    /* Brief lock/unlock barrier ensures no concurrent SLFireEvent (holding sl_ev_lock)
     * is still using any of these duplicated handles before CloseHandle. */
    pthread_mutex_lock(&sl_ev_lock);
    pthread_mutex_unlock(&sl_ev_lock);
    typedef BOOL (WINAPI *CloseHandle_t)(HANDLE);
    static void *s_close_handles = nullptr;
    auto close_handle = (CloseHandle_t)tt_cached_builtin(&s_close_handles, "kernel32", "CloseHandle");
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
    HANDLE self = (HANDLE)(intptr_t)-1;
    HANDLE dup = nullptr;
    DWORD saved = tt_get_last_error();
    bool ok = tt_duplicate_handle_internal(self, src, self, &dup, 0x0002u /* EVENT_MODIFY_STATE */, FALSE, 0);
    tt_set_last_error(saved);
    if (!ok || !dup) return false;
    *out_dup = dup;
    return true;
}

bool is_valid_event_handle(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) return false;
    return (bool)tt::handle(h, TT_OBJ_EVENT);
}

WINAPI __attribute__((no_stack_protector)) bool sl_valid_handle(HSLC h)
{
    if (!h) return false;
    pthread_mutex_lock(&sl_lock);
    bool ok = sl_handles.find((uintptr_t)h) != sl_handles.end();
    pthread_mutex_unlock(&sl_lock);
    return ok;
}

bool sl_compute_pkey_id(const std::u16string &alg, const std::u16string &key,
                        const BYTE *extra, UINT cb_extra, bool extra_is_guest, SLID *out)
{
    SLGuidHasher h(0x504B455949443031ULL);
    h.feed_u16_lower(alg);
    uint16_t sep = 0;
    h.feed(&sep, 2);
    h.feed_u16_lower(key);
    h.feed(&sep, 2);
    if (cb_extra && extra) {
        if (extra_is_guest) {
            if (!h.feed_guest(extra, cb_extra)) return false;
        } else {
            h.feed(extra, cb_extra);
        }
    }
    *out = h.finish();
    return true;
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
WINAPI HRESULT sl_return_blob(SLDATATYPE type, const void *data, UINT size, SLDATATYPE *peDataType, UINT *pcbValue, BYTE **ppbValue)
{
    if (size && !tt::can_alloc_hw(size)) return E_OUTOFMEMORY;
    BYTE *buf = (BYTE *)tt_local_alloc(size ? size : 1, false);
    if (!buf) return E_OUTOFMEMORY;
    if (size) memcpy(buf, data, size);
    if ((peDataType && !store_u32(peDataType, (DWORD)type)) ||
        !store_u32(pcbValue, size) ||
        !store_ptr(ppbValue, buf)) {
        tt_heap_free(buf);
        return E_POINTER;
    }
    return S_OK;
}

WINAPI HRESULT sl_return_sz(const char16_t *s, SLDATATYPE *peDataType, UINT *pcbValue, BYTE **ppbValue)
{
    size_t len = 0;
    while (s[len]) len++;
    size_t chars = 0, bytes = 0;
    if (!tt::checked_add(len, (size_t)1, &chars) ||
        !tt::checked_mul(chars, sizeof(char16_t), &bytes) || bytes > UINT32_MAX)
        return E_OUTOFMEMORY;
    return sl_return_blob(SL_DATA_SZ, s, (UINT)bytes, peDataType, pcbValue, ppbValue);
}

WINAPI HRESULT sl_return_dword(DWORD v, SLDATATYPE *peDataType, UINT *pcbValue, BYTE **ppbValue)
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
    if (name.size() * 2 <= 0xFFFEu) {
        std::vector<WCHAR> tmp(name.begin(), name.end());
        UNICODE_STRING u = {};
        u.Length = (USHORT)(tmp.size() * 2);
        u.MaximumLength = u.Length;
        u.Buffer = tmp.data();
        ULONG type = 0, need = 0;
        NTSTATUS st = tt_nt_query_license_value_internal(&u, &type, nullptr, 0, &need);
        if (st == 0 || st == (NTSTATUS)0xC0000023 /* STATUS_BUFFER_TOO_SMALL */) {
            out_data.resize(need);
            ULONG got = 0;
            if (need == 0 || tt_nt_query_license_value_internal(&u, &type, out_data.data(), need, &got) == 0) {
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
    if (tt::try_hash_insert_probe(sl_handles)) {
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
    }
    pthread_mutex_unlock(&sl_lock);
    if (!token) return E_OUTOFMEMORY;
    if (!store_ptr(phSLC, (HSLC)token)) {
        pthread_mutex_lock(&sl_lock);
        sl_handles.erase(token);
        pthread_mutex_unlock(&sl_lock);
        return E_POINTER;
    }
    TT_TRACE("slc: SLOpen -> %p\n", (void *)token);
    return S_OK;
}

static WINAPI HRESULT tt_SLClose(HSLC hSLC)
{
    /* Win11 26100: SLClose(NULL) is a no-op returning S_OK on both slc.dll and sppc.dll. */
    if (!hSLC) return S_OK;
    std::vector<HANDLE> to_close;
    size_t erased = 0;
    pthread_mutex_lock(&sl_lock);
    erased = sl_handles.erase((uintptr_t)hSLC);
    if (erased) {
        sl_consumed_handles.erase((uintptr_t)hSLC);
        sl_auth_data.erase((uintptr_t)hSLC);
        for (;;) {
            HANDLE single = nullptr;
            bool more = false;
            for (auto it = sl_events.begin(); it != sl_events.end(); ) {
                if (it->hSLC == hSLC) {
                    HANDLE dup = it->dup_handle;
                    it = sl_events.erase(it);
                    if (dup) {
                        if (tt::try_vec_grow(to_close, to_close.size() + 1u)) {
                            to_close.push_back(dup);
                        } else {
                            single = dup;
                            more = true;
                            break;
                        }
                    }
                } else {
                    ++it;
                }
            }
            if (!more) break;
            pthread_mutex_unlock(&sl_lock);
            sl_close_handle_unlocked(single);
            pthread_mutex_lock(&sl_lock);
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
    if (name.empty()) return (HRESULT)0xD000000Du; /* HRESULT_FROM_NT(STATUS_INVALID_PARAMETER) */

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
    if (name.empty()) return (HRESULT)0xD000000Du; /* HRESULT_FROM_NT(STATUS_INVALID_PARAMETER) */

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
    if (!pwszValueName || !pcbValue || !ppbValue) return E_INVALIDARG;
    if (!tt_mem_writable(pcbValue, sizeof(UINT)) || !tt_mem_writable(ppbValue, sizeof(BYTE *))) return E_POINTER;
    if (peDataType && !tt_mem_writable(peDataType, sizeof(SLDATATYPE))) return E_POINTER;
    if (!probe_wstr(pwszValueName)) return E_POINTER;
    /* Win11 26100: policy queries on an HSLC require a right consumed via SLConsumeRight. */
    pthread_mutex_lock(&sl_lock);
    bool granted = sl_consumed_handles.find((uintptr_t)hSLC) != sl_consumed_handles.end();
    pthread_mutex_unlock(&sl_lock);
    if (!granted) return SL_E_RIGHT_NOT_GRANTED;
    return tt_SLGetWindowsInformation(pwszValueName, peDataType, pcbValue, ppbValue);
}

static WINAPI HRESULT tt_SLGetPolicyInformationDWORD(HSLC hSLC, LPCWSTR pwszValueName, DWORD *pdwValue)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pwszValueName || !pdwValue) return E_INVALIDARG;
    if (!tt_mem_writable(pdwValue, sizeof(DWORD))) return E_POINTER;
    if (!probe_wstr(pwszValueName)) return E_POINTER;
    pthread_mutex_lock(&sl_lock);
    bool granted = sl_consumed_handles.find((uintptr_t)hSLC) != sl_consumed_handles.end();
    pthread_mutex_unlock(&sl_lock);
    if (!granted) return SL_E_RIGHT_NOT_GRANTED;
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
        return SL_E_PRODUCT_SKU_NOT_INSTALLED;

    SL_LICENSING_STATUS *st = (SL_LICENSING_STATUS *)tt_local_alloc(sizeof(SL_LICENSING_STATUS), true);
    if (!st) return E_OUTOFMEMORY;
    st->SkuId                = WINDOWS_PRO_SKU_ID;
    st->eStatus              = SL_LICENSING_STATUS_LICENSED;
    st->dwGraceTime          = 0;
    st->dwTotalGraceDays     = 0;
    st->hrReason             = S_OK;
    st->qwValidityExpiration = 0;

    if (!store_u32(pnStatusCount, 1) || !store_ptr(ppLicensingStatus, st)) {
        tt_heap_free(st);
        return E_POINTER;
    }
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

    if (ascii_ieq(name, u"Description"))            return sl_return_sz(u"Windows Operating System", peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"Version"))                return sl_return_sz(u"10.0." TT_WIN_BUILD_U16 u"." TT_FP_U16(TT_FP_STR(TT_WIN_UBR)), peDataType, pcbValue, ppbValue);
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
        bool oom = false;
        pthread_mutex_lock(&sl_lock);
        if (!tt::try_vec_grow(results, sl_licenses.size())) oom = true;
        else for (const auto &kv : sl_licenses) results.push_back(kv.first);
        pthread_mutex_unlock(&sl_lock);
        if (oom) return E_OUTOFMEMORY;
    } else if (eReturnIdType == SL_ID_PKEY && query_matches()) {
        bool oom = false;
        pthread_mutex_lock(&sl_lock);
        size_t need = sl_pkeys.size() + (sl_default_pkey_uninstalled ? 0u : 1u);
        if (!tt::try_vec_grow(results, need)) {
            oom = true;
        } else {
            if (!sl_default_pkey_uninstalled) results.push_back(WINDOWS_PRO_PKEY_ID);
            for (const auto &kv : sl_pkeys) {
                if (!(kv.first == WINDOWS_PRO_PKEY_ID)) results.push_back(kv.first);
            }
        }
        pthread_mutex_unlock(&sl_lock);
        if (oom) return E_OUTOFMEMORY;
    }

    if (results.empty()) return SL_E_VALUE_NOT_FOUND;

    size_t bytes = 0;
    if (__builtin_mul_overflow(results.size(), sizeof(SLID), &bytes)) return E_OUTOFMEMORY;
    SLID *out = (SLID *)tt_local_alloc(bytes, false);
    if (!out) return E_OUTOFMEMORY;
    memcpy(out, results.data(), bytes);
    if (!store_u32(pnReturnIds, (UINT)results.size()) || !store_ptr(ppReturnIds, out)) {
        tt_heap_free(out);
        return E_POINTER;
    }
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
    if (cbLicenseBlob == 0 || !pbLicenseBlob) return E_INVALIDARG;
    if (!tt_mem_readable(pbLicenseBlob, cbLicenseBlob)) return E_POINTER;
    if (pLicenseFileId && !tt_mem_writable(pLicenseFileId, sizeof(SLID))) return E_POINTER;

    std::vector<BYTE> blob;
    HRESULT cpy_hr = sl_copy_guest_blob(pbLicenseBlob, cbLicenseBlob, blob);
    if (cpy_hr != S_OK) return cpy_hr;
    SLID id = sl_derive_guid(0x4C4943454E534531ULL, blob.data(), blob.size());

    SLLicenseEntry entry;
    entry.id          = id;
    entry.blob        = std::move(blob);
    entry.name        = u"Installed License";
    entry.description = u"Software Licensing XML License";

    bool existed = false;
    uint64_t gen = 0;
    SLLicenseEntry prev_entry;
    pthread_mutex_lock(&sl_lock);
    auto it = sl_licenses.find(id);
    if (it == sl_licenses.end()) {
        if (!tt::try_hash_insert_probe(sl_licenses)) {
            pthread_mutex_unlock(&sl_lock);
            return E_OUTOFMEMORY;
        }
        gen = ++sl_entry_gen;
        entry.gen = gen;
        sl_licenses.emplace(id, std::move(entry));
    } else {
        existed = true;
        gen = ++sl_entry_gen;
        entry.gen = gen;
        prev_entry = std::move(it->second);
        it->second = std::move(entry);
    }
    pthread_mutex_unlock(&sl_lock);

    if (pLicenseFileId && !tt_poke_copy(pLicenseFileId, &id, sizeof(SLID))) {
        SLLicenseEntry drop;
        pthread_mutex_lock(&sl_lock);
        auto rit = sl_licenses.find(id);
        if (rit != sl_licenses.end() && rit->second.gen == gen) {
            drop = std::move(rit->second);
            if (existed) rit->second = std::move(prev_entry);
            else sl_licenses.erase(rit);
        }
        pthread_mutex_unlock(&sl_lock);
        return E_POINTER;
    }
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
    bool found = false, oom = false;
    pthread_mutex_lock(&sl_lock);
    auto it = sl_licenses.find(id);
    if (it != sl_licenses.end()) {
        found = true;
        if (!sl_copy_vec_oom(it->second.blob, copy)) oom = true;
    }
    pthread_mutex_unlock(&sl_lock);
    if (!found) return SL_E_LICENSE_FILE_NOT_INSTALLED;
    if (oom) return E_OUTOFMEMORY;

    return sl_return_blob(SL_DATA_BINARY, copy.empty() ? nullptr : copy.data(), (UINT)copy.size(),
                          nullptr, pcbLicenseFile, ppbLicenseFile);
}

static WINAPI HRESULT tt_SLGetLicenseFileId(HSLC hSLC, UINT cbLicenseBlob, const BYTE *pbLicenseBlob, SLID *pLicenseFileId)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (cbLicenseBlob == 0 || !pbLicenseBlob || !pLicenseFileId)
        return E_INVALIDARG;
    if (!tt_mem_readable(pbLicenseBlob, cbLicenseBlob)) return E_POINTER;
    if (!tt_mem_writable(pLicenseFileId, sizeof(SLID))) return E_POINTER;

    SLGuidHasher h(0x4C4943454E534531ULL);
    if (!h.feed_guest(pbLicenseBlob, cbLicenseBlob)) return E_POINTER;
    SLID id = h.finish();

    pthread_mutex_lock(&sl_lock);
    bool found = sl_licenses.find(id) != sl_licenses.end();
    pthread_mutex_unlock(&sl_lock);
    if (!found) return SL_E_LICENSE_FILE_NOT_INSTALLED;

    if (!tt_poke_copy(pLicenseFileId, &id, sizeof(SLID))) return E_POINTER;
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

    std::u16string ename, edesc;
    std::vector<BYTE> eblob;
    DWORD esize = 0;
    bool found = false, oom = false;
    bool want_blob = ascii_ieq(name, u"LicenseData");
    pthread_mutex_lock(&sl_lock);
    auto it = sl_licenses.find(id);
    if (it != sl_licenses.end()) {
        found = true;
        ename = it->second.name;
        edesc = it->second.description;
        esize = (DWORD)it->second.blob.size();
        if (want_blob && !sl_copy_vec_oom(it->second.blob, eblob)) oom = true;
    }
    pthread_mutex_unlock(&sl_lock);
    if (!found) return SL_E_VALUE_NOT_FOUND;
    if (oom) return E_OUTOFMEMORY;

    if (ascii_ieq(name, u"Name"))        return sl_return_sz(ename.c_str(), peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"Description")) return sl_return_sz(edesc.c_str(), peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"Type"))        return sl_return_sz(u"msft:sl/EUL/STORE", peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"Size"))        return sl_return_dword(esize, peDataType, pcbValue, ppbValue);
    if (want_blob)
        return sl_return_blob(SL_DATA_BINARY, eblob.empty() ? nullptr : eblob.data(),
                              (UINT)eblob.size(), peDataType, pcbValue, ppbValue);
    return SL_E_VALUE_NOT_FOUND;
}

/* ---- Proof of Purchase / Product Keys ---- */

static WINAPI HRESULT sl_install_pkey_impl(HSLC hSLC, const SLID *pApplicationId, const SLID *pProductSkuId,
                                    LPCWSTR pwszPKeyAlgorithm, LPCWSTR pwszPKeyString,
                                    UINT cbPKeySpecificData, const BYTE *pbPKeySpecificData, SLID *pPkeyId)
{
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pwszPKeyAlgorithm || !pwszPKeyString || !pPkeyId) return E_INVALIDARG;
    if (cbPKeySpecificData > 0 && !pbPKeySpecificData)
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
    HRESULT cpy_hr = sl_copy_guest_blob(pbPKeySpecificData, cbPKeySpecificData, extra);
    if (cpy_hr != S_OK) return cpy_hr;

    SLID pkid = {};
    sl_compute_pkey_id(alg, key, extra.empty() ? nullptr : extra.data(), (UINT)extra.size(), false, &pkid);
    SLPKeyEntry entry;
    entry.id            = pkid;
    entry.app_id        = app_id;
    entry.sku_id        = sku_id;
    entry.algorithm     = std::move(alg);
    entry.partial_key   = sl_extract_partial_key(key);
    entry.key_string    = std::move(key);
    entry.channel       = u"Retail";
    entry.specific_data = std::move(extra);

    bool existed_pk = false, had_cur = false, prev_uninstalled = false;
    SLID prev_cur = {};
    uint64_t gen = 0;
    SLPKeyEntry prev_pk;
    pthread_mutex_lock(&sl_lock);
    auto pit = sl_pkeys.find(pkid);
    auto cit = sl_current_pkey.find(sku_id);
    size_t n1 = 0, n2 = 0, total = 0;
    if ((pit == sl_pkeys.end() && !tt::hash_insert_probe_bytes(sl_pkeys, &n1)) ||
        (cit == sl_current_pkey.end() && !tt::hash_insert_probe_bytes(sl_current_pkey, &n2)) ||
        __builtin_add_overflow(n1, n2, &total) ||
        (total && !tt::try_alloc_probe(total))) {
        pthread_mutex_unlock(&sl_lock);
        return E_OUTOFMEMORY;
    }
    gen = ++sl_entry_gen;
    entry.gen = gen;
    if (pit == sl_pkeys.end()) {
        sl_pkeys.emplace(pkid, std::move(entry));
    } else {
        existed_pk = true;
        prev_pk = std::move(pit->second);
        pit->second = std::move(entry);
    }
    if (cit == sl_current_pkey.end()) {
        sl_current_pkey.emplace(sku_id, pkid);
    } else {
        had_cur = true;
        prev_cur = cit->second;
        cit->second = pkid;
    }
    prev_uninstalled = sl_default_pkey_uninstalled;
    if (pkid == WINDOWS_PRO_PKEY_ID) sl_default_pkey_uninstalled = false;
    pthread_mutex_unlock(&sl_lock);

    if (!tt_poke_copy(pPkeyId, &pkid, sizeof(SLID))) {
        SLPKeyEntry drop;
        pthread_mutex_lock(&sl_lock);
        auto rpit = sl_pkeys.find(pkid);
        if (rpit != sl_pkeys.end() && rpit->second.gen == gen) {
            drop = std::move(rpit->second);
            if (existed_pk) rpit->second = std::move(prev_pk);
            else sl_pkeys.erase(rpit);
            auto rcit = sl_current_pkey.find(sku_id);
            if (rcit != sl_current_pkey.end() && rcit->second == pkid) {
                if (had_cur) rcit->second = prev_cur;
                else sl_current_pkey.erase(rcit);
            }
            if (pkid == WINDOWS_PRO_PKEY_ID) sl_default_pkey_uninstalled = prev_uninstalled;
        }
        pthread_mutex_unlock(&sl_lock);
        return E_POINTER;
    }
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
    if (cbPKeySpecificData > 0 && !pbPKeySpecificData)
        return E_INVALIDARG;
    if (!tt_mem_writable(pPKeyId, sizeof(SLID))) return E_POINTER;
    if (cbPKeySpecificData > 0 && !tt_mem_readable(pbPKeySpecificData, cbPKeySpecificData)) return E_POINTER;

    std::u16string alg, key;
    if (!read_wstr(pwszPKeyAlgorithm, alg) || !read_wstr(pwszPKeyString, key)) return E_POINTER;
    if (alg.empty() || key.empty()) return E_INVALIDARG;

    SLID pkid = {};
    if (!sl_compute_pkey_id(alg, key, pbPKeySpecificData, cbPKeySpecificData, true, &pkid)) return E_POINTER;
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

    /* Win11 26100: unsupported PKey property names return SL_E_NOT_SUPPORTED before PKey lookup. */
    bool known_prop = ascii_ieq(name, u"PartialProductKey") || ascii_ieq(name, u"Channel") ||
                      ascii_ieq(name, u"Algorithm") || ascii_ieq(name, u"Description") ||
                      ascii_ieq(name, u"ProductKeyType") || ascii_ieq(name, u"DigitalProductId") ||
                      ascii_ieq(name, u"DigitalProductId4");
    if (!known_prop) return SL_E_NOT_SUPPORTED;

    bool want_partial = ascii_ieq(name, u"PartialProductKey");
    bool want_channel = ascii_ieq(name, u"Channel");
    bool want_alg     = ascii_ieq(name, u"Algorithm");
    SLID eid = {};
    std::u16string prop_val;
    bool found = false, oom = false;
    auto copy_str = [&](const char16_t *p, size_t n) {
        if (!tt::try_str_reserve(prop_val, n)) { oom = true; return; }
        prop_val.assign(p, n);
    };
    pthread_mutex_lock(&sl_lock);
    auto it = sl_pkeys.find(pkid);
    if (it != sl_pkeys.end()) {
        eid = it->second.id;
        if (want_partial) copy_str(it->second.partial_key.data(), it->second.partial_key.size());
        else if (want_channel) copy_str(it->second.channel.data(), it->second.channel.size());
        else if (want_alg) copy_str(it->second.algorithm.data(), it->second.algorithm.size());
        found = true;
    } else if (pkid == WINDOWS_PRO_PKEY_ID && !sl_default_pkey_uninstalled) {
        eid = WINDOWS_PRO_PKEY_ID;
        if (want_partial) copy_str(u"3V66T", 5);
        else if (want_channel) copy_str(u"Retail", 6);
        else if (want_alg) copy_str(u"msft:rm/algorithm/pkey/2009", 27);
        found = true;
    }
    pthread_mutex_unlock(&sl_lock);
    if (!found) return SL_E_PKEY_NOT_INSTALLED;
    if (oom) return E_OUTOFMEMORY;

    if (want_partial || want_channel || want_alg) return sl_return_sz(prop_val.c_str(), peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"Description"))       return sl_return_sz(u"Windows(R) Operating System, RETAIL channel", peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"ProductKeyType"))    return sl_return_sz(u"Retail", peDataType, pcbValue, ppbValue);
    if (ascii_ieq(name, u"DigitalProductId") || ascii_ieq(name, u"DigitalProductId4")) {
        BYTE dpid[164] = {};
        DWORD sz = sizeof(dpid);
        memcpy(dpid, &sz, sizeof(sz));
        memcpy(dpid + 8, &eid, sizeof(SLID));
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
    bool oom = false;
    pthread_mutex_lock(&sl_lock);
    if (!tt::try_vec_grow(ids, sl_pkeys.size() + 1u)) {
        oom = true;
    } else {
        if (sku_id == WINDOWS_PRO_SKU_ID && !sl_default_pkey_uninstalled)
            ids.push_back(WINDOWS_PRO_PKEY_ID);
        for (const auto &kv : sl_pkeys) {
            if (kv.second.sku_id == sku_id && !(kv.first == WINDOWS_PRO_PKEY_ID && !sl_default_pkey_uninstalled))
                ids.push_back(kv.first);
        }
    }
    pthread_mutex_unlock(&sl_lock);
    if (oom) return E_OUTOFMEMORY;

    if (ids.empty()) return SL_E_VALUE_NOT_FOUND;

    size_t bytes = 0;
    if (__builtin_mul_overflow(ids.size(), sizeof(SLID), &bytes)) return E_OUTOFMEMORY;
    SLID *out = (SLID *)tt_local_alloc(bytes, false);
    if (!out) return E_OUTOFMEMORY;
    memcpy(out, ids.data(), bytes);
    if (!store_u32(pnProductKeyIds, (UINT)ids.size()) || !store_ptr(ppProductKeyIds, out)) {
        tt_heap_free(out);
        return E_POINTER;
    }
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
    bool oom = false;
    if (exists) {
        if (sl_current_pkey.find(sku_id) == sl_current_pkey.end() && !tt::try_hash_insert_probe(sl_current_pkey))
            oom = true;
        else
            sl_current_pkey[sku_id] = pkid;
    }
    pthread_mutex_unlock(&sl_lock);
    if (oom) return E_OUTOFMEMORY;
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
        return SL_E_PRODUCT_SKU_NOT_INSTALLED;
    HRESULT hr = E_INVALIDARG;
    pthread_mutex_lock(&sl_lock);
    if (sl_handles.find((uintptr_t)hSLC) != sl_handles.end()) {
        if (sl_consumed_handles.find((uintptr_t)hSLC) != sl_consumed_handles.end()) {
            hr = S_OK;
        } else if (!tt::try_hash_insert_probe(sl_consumed_handles)) {
            hr = E_OUTOFMEMORY;
        } else {
            sl_consumed_handles.insert((uintptr_t)hSLC);
            hr = S_OK;
        }
    }
    pthread_mutex_unlock(&sl_lock);
    return hr;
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

    if (ascii_ieq(name, u"Version") || ascii_ieq(name, u"ServiceVersion"))
        return sl_return_sz(u"10.0." TT_WIN_BUILD_U16 u"." TT_FP_U16(TT_FP_STR(TT_WIN_UBR)), peDataType, pcbValue, ppbValue);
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
    if (tt::try_hash_insert_probe(sl_policy_handles)) {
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
    }
    pthread_mutex_unlock(&sl_lock);
    if (!token) return E_OUTOFMEMORY;
    if (!store_ptr(phPolicyContext, (HSLP)token)) {
        pthread_mutex_lock(&sl_lock);
        sl_policy_handles.erase(token);
        pthread_mutex_unlock(&sl_lock);
        return E_POINTER;
    }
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

    std::vector<BYTE> v;
    if (!tt::try_vec_grow(v, 3u)) return E_OUTOFMEMORY;
    v.assign(data, data + 3);

    pthread_mutex_lock(&sl_lock);
    if (sl_rts_overrides.find(sku_id) == sl_rts_overrides.end() && !tt::try_hash_insert_probe(sl_rts_overrides)) {
        pthread_mutex_unlock(&sl_lock);
        return E_OUTOFMEMORY;
    }
    sl_rts_overrides[sku_id] = std::move(v);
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
    if (hdr.cbSize < sizeof(SL_ACTIVATION_INFO_HEADER)) return E_INVALIDARG;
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

    std::u16string old_iid;
    bool stored = false;
    pthread_mutex_lock(&sl_lock);
    auto it = sl_offline_iids.find(sku_id);
    if (it != sl_offline_iids.end()) {
        old_iid = std::move(it->second);
        it->second = std::move(iid);
        stored = true;
    } else if (tt::try_hash_insert_probe(sl_offline_iids)) {
        sl_offline_iids.emplace(sku_id, std::move(iid));
        stored = true;
    }
    pthread_mutex_unlock(&sl_lock);
    if (!stored) {
        tt_heap_free(buf);
        return E_OUTOFMEMORY;
    }

    if (!store_ptr(ppwszInstallationId, buf)) {
        tt_heap_free(buf);
        return E_POINTER;
    }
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

    std::u16string old_iid, old_cid;
    bool stored = false;
    pthread_mutex_lock(&sl_lock);
    auto iit = sl_offline_iids.find(sku_id);
    auto cit = sl_offline_cids.find(sku_id);
    bool need_i = (iit == sl_offline_iids.end());
    bool need_c = (cit == sl_offline_cids.end());
    size_t n1 = 0, n2 = 0, total = 0;
    if ((!need_i || tt::hash_insert_probe_bytes(sl_offline_iids, &n1)) &&
        (!need_c || tt::hash_insert_probe_bytes(sl_offline_cids, &n2)) &&
        !__builtin_add_overflow(n1, n2, &total) &&
        (!total || tt::try_alloc_probe(total))) {
        if (need_i) sl_offline_iids.emplace(sku_id, std::move(iid));
        else { old_iid = std::move(iit->second); iit->second = std::move(iid); }
        if (need_c) sl_offline_cids.emplace(sku_id, std::move(cid));
        else { old_cid = std::move(cit->second); cit->second = std::move(cid); }
        stored = true;
    }
    pthread_mutex_unlock(&sl_lock);
    return stored ? S_OK : E_OUTOFMEMORY;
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
    static void *s_write_file = nullptr;
    auto write_file = (WriteFile_t)tt_cached_builtin(&s_write_file, "kernel32", "WriteFile");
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
    static void *s_read_file = nullptr;
    auto read_file = (ReadFile_t)tt_cached_builtin(&s_read_file, "kernel32", "ReadFile");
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
    if (cbValue == 0 || !pbValue) return E_INVALIDARG;
    if (!tt_mem_readable(pbValue, cbValue)) return E_POINTER;

    std::vector<BYTE> tok;
    HRESULT cpy_hr = sl_copy_guest_blob(pbValue, cbValue, tok);
    if (cpy_hr != S_OK) return cpy_hr;
    pthread_mutex_lock(&sl_lock);
    if (!tt::try_vec_grow(sl_store_tokens, sl_store_tokens.size() + 1)) {
        pthread_mutex_unlock(&sl_lock);
        return E_OUTOFMEMORY;
    }
    sl_store_tokens.push_back(std::move(tok));
    pthread_mutex_unlock(&sl_lock);
    return S_OK;
}

/* ---- Event Registration & Firing ---- */

static WINAPI HRESULT sl_register_event_impl(HSLC hSLC, LPCWSTR pwszEventId, const SLID *pApplicationId, HANDLE hEvent)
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
    HANDLE to_close = nullptr;
    HRESULT hr = S_OK;
    pthread_mutex_lock(&sl_lock);
    if (hSLC && sl_handles.find((uintptr_t)hSLC) == sl_handles.end()) {
        to_close = dup;
        hr = E_INVALIDARG;
    } else {
        bool exists = false;
        for (auto &e : sl_events) {
            if (e.event_id == key && e.app_id == app_id && e.client_handle == hEvent && e.hSLC == hSLC) {
                /* Replace duplicated handle in case client recycled the numeric handle value. */
                to_close = e.dup_handle;
                e.dup_handle = dup;
                exists = true;
                break;
            }
        }
        if (!exists) {
            if (!tt::try_vec_grow(sl_events, sl_events.size() + 1u)) {
                to_close = dup;
                hr = E_OUTOFMEMORY;
            } else {
                sl_events.push_back(SLEventRegEntry{ hSLC, std::move(key), app_id, hEvent, dup });
            }
        }
    }
    pthread_mutex_unlock(&sl_lock);
    sl_close_handle_unlocked(to_close);
    return hr;
}

static WINAPI HRESULT sl_unregister_event_impl(HSLC hSLC, LPCWSTR pwszEventId, const SLID *pApplicationId, HANDLE hEvent)
{
    if (hSLC && !sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pwszEventId || !pApplicationId || !hEvent || hEvent == INVALID_HANDLE_VALUE) return E_INVALIDARG;

    GUID app_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    std::u16string ev_id;
    if (!read_wstr(pwszEventId, ev_id)) return E_POINTER;
    if (ev_id.empty()) return E_INVALIDARG;

    std::u16string key = ascii_lower(ev_id);
    HANDLE to_close = nullptr;
    bool removed = false;
    pthread_mutex_lock(&sl_lock);
    for (auto it = sl_events.begin(); it != sl_events.end(); ++it) {
        if (it->event_id == key && it->app_id == app_id && it->client_handle == hEvent &&
            (!hSLC || it->hSLC == hSLC || it->hSLC == nullptr)) {
            to_close = it->dup_handle;
            sl_events.erase(it);
            removed = true;
            break;
        }
    }
    pthread_mutex_unlock(&sl_lock);
    sl_close_handle_unlocked(to_close);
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

    /* Hold sl_ev_lock across snapshot + SetEvent so SLUnregisterEvent/SLClose
     * cannot CloseHandle any dup_handle while we are signaling it. Lock order:
     * sl_ev_lock -> sl_lock (never reversed). */
    pthread_mutex_lock(&sl_ev_lock);
    pthread_mutex_lock(&sl_lock);
    bool oom = false;
    for (const auto &e : sl_events) {
        if (e.event_id == key && e.app_id == app_id && e.dup_handle) {
            if (!tt::try_vec_grow(to_signal, to_signal.size() + 1u)) { oom = true; break; }
            to_signal.push_back(e.dup_handle);
        }
    }
    pthread_mutex_unlock(&sl_lock);
    if (oom) {
        pthread_mutex_unlock(&sl_ev_lock);
        return E_OUTOFMEMORY;
    }

    typedef BOOL (WINAPI *SetEvent_t)(HANDLE);
    static void *s_set_event = nullptr;
    auto set_event = (SetEvent_t)tt_cached_builtin(&s_set_event, "kernel32", "SetEvent");
    if (set_event && !to_signal.empty()) {
        DWORD saved = tt_get_last_error();
        for (HANDLE h : to_signal) set_event(h);
        tt_set_last_error(saved);
    }
    pthread_mutex_unlock(&sl_ev_lock);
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
    bool found = false, oom = false;
    pthread_mutex_lock(&sl_lock);
    auto ait = sl_genuine_store.find(app_id);
    if (ait != sl_genuine_store.end()) {
        auto vit = ait->second.find(key);
        if (vit != ait->second.end()) {
            val.type = vit->second.type;
            if (!sl_copy_vec_oom(vit->second.data, val.data)) oom = true;
            found = true;
        }
    }
    pthread_mutex_unlock(&sl_lock);
    if (oom) return E_OUTOFMEMORY;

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
    return SL_E_NOT_SUPPORTED;
}

static WINAPI HRESULT tt_SLSetGenuineInformation(const SLID *pAppId, LPCWSTR pwszValueName,
                                                 SLDATATYPE eDataType, UINT cbValue, const BYTE *pbValue)
{
    if (!pAppId || !pwszValueName) return E_INVALIDARG;
    if (cbValue > 0 && !pbValue) return E_INVALIDARG;
    if (cbValue > 0 && !tt_mem_readable(pbValue, cbValue)) return E_POINTER;

    GUID app_id = {};
    if (!read_guid(pAppId, &app_id)) return E_POINTER;
    std::u16string name;
    if (!read_wstr(pwszValueName, name)) return E_POINTER;
    if (name.empty()) return E_INVALIDARG;

    std::vector<BYTE> data;
    HRESULT cpy_hr = sl_copy_guest_blob(pbValue, cbValue, data);
    if (cpy_hr != S_OK) return cpy_hr;

    std::u16string key = ascii_lower(name);
    pthread_mutex_lock(&sl_lock);
    auto ait = sl_genuine_store.find(app_id);
    if (ait == sl_genuine_store.end()) {
        size_t inner_need = 0;
        std::unordered_map<std::u16string, SLGenuineValue> tmp;
        if (!tt::hash_insert_probe_bytes(tmp, &inner_need) ||
            !tt::try_hash_insert_probe(sl_genuine_store, inner_need)) {
            pthread_mutex_unlock(&sl_lock);
            return E_OUTOFMEMORY;
        }
        ait = sl_genuine_store.emplace(app_id, std::unordered_map<std::u16string, SLGenuineValue>{}).first;
        ait->second.emplace(std::move(key), SLGenuineValue{ eDataType, std::move(data) });
    } else {
        auto vit = ait->second.find(key);
        if (vit != ait->second.end()) {
            vit->second = SLGenuineValue{ eDataType, std::move(data) };
        } else {
            if (!tt::try_hash_insert_probe(ait->second)) {
                pthread_mutex_unlock(&sl_lock);
                return E_OUTOFMEMORY;
            }
            ait->second.emplace(std::move(key), SLGenuineValue{ eDataType, std::move(data) });
        }
    }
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
        return SL_E_PRODUCT_SKU_NOT_INSTALLED;
    }

    store_u32(pGenuineState, SL_GEN_STATE_IS_GENUINE);
    return S_OK;
}

static WINAPI HRESULT tt_SLSetAuthenticationData(HSLC hSLC, UINT cbValue, const BYTE *pbValue)
{
    if (!hSLC) return E_INVALIDARG;
    if (cbValue > 0 && !pbValue) return E_INVALIDARG;
    if (cbValue > 0 && !tt_mem_readable(pbValue, cbValue)) return E_POINTER;

    std::vector<BYTE> data;
    HRESULT cpy_hr = sl_copy_guest_blob(pbValue, cbValue, data);
    if (cpy_hr != S_OK) return cpy_hr;

    pthread_mutex_lock(&sl_lock);
    if (sl_handles.find((uintptr_t)hSLC) == sl_handles.end()) {
        pthread_mutex_unlock(&sl_lock);
        return E_INVALIDARG;
    }
    if (sl_auth_data.find((uintptr_t)hSLC) == sl_auth_data.end() && !tt::try_hash_insert_probe(sl_auth_data)) {
        pthread_mutex_unlock(&sl_lock);
        return E_OUTOFMEMORY;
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
    bool found = false, oom = false;
    pthread_mutex_lock(&sl_lock);
    auto it = sl_auth_data.find((uintptr_t)hSLC);
    if (it != sl_auth_data.end()) {
        if (!sl_copy_vec_oom(it->second, copy)) oom = true;
        found = true;
    }
    pthread_mutex_unlock(&sl_lock);
    if (oom) return E_OUTOFMEMORY;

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
    auto it = sl_plugins.find(key);
    if (it != sl_plugins.end()) {
        it->second = SLPluginEntry{ std::move(path), dwFlags };
    } else {
        if (!tt::try_hash_insert_probe(sl_plugins)) {
            pthread_mutex_unlock(&sl_lock);
            return E_OUTOFMEMORY;
        }
        sl_plugins.emplace(std::move(key), SLPluginEntry{ std::move(path), dwFlags });
    }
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
    if (cbRequest > 0 && !pbRequest) return E_INVALIDARG;
    if (cbRequest > 0 && !tt_mem_readable(pbRequest, cbRequest)) return E_POINTER;
    if (pcbResponse && !tt_mem_writable(pcbResponse, sizeof(UINT))) return E_POINTER;
    if (ppbResponse && !tt_mem_writable(ppbResponse, sizeof(BYTE *))) return E_POINTER;
    if (pcbResponse) store_u32(pcbResponse, 0);
    if (ppbResponse) store_ptr(ppbResponse, nullptr);
    return E_NOTIMPL;
}

static WINAPI HRESULT tt_SLGetInstalledSAMLicenseApplications(UINT *pnReturnedAppIds, SLID **ppReturnedAppIds)
{
    if (!pnReturnedAppIds || !ppReturnedAppIds) return E_INVALIDARG;
    if (!tt_mem_writable(pnReturnedAppIds, sizeof(UINT)) || !tt_mem_writable(ppReturnedAppIds, sizeof(SLID *)))
        return E_POINTER;
    store_u32(pnReturnedAppIds, 0);
    store_ptr(ppReturnedAppIds, nullptr);

    std::vector<SLID> ids;
    bool oom = false;
    pthread_mutex_lock(&sl_lock);
    if (!tt::try_vec_grow(ids, sl_sam_licenses.size())) {
        oom = true;
    } else {
        for (const auto &kv : sl_sam_licenses) ids.push_back(kv.first);
    }
    pthread_mutex_unlock(&sl_lock);
    if (oom) return E_OUTOFMEMORY;

    if (ids.empty()) return S_OK;
    size_t bytes_sz = 0;
    if (!tt::checked_mul(ids.size(), sizeof(SLID), &bytes_sz) || bytes_sz > UINT32_MAX) return E_OUTOFMEMORY;
    UINT bytes = (UINT)bytes_sz;
    BYTE *buf = nullptr;
    UINT out_bytes = 0;
    HRESULT hr = sl_return_blob(SL_DATA_BINARY, ids.data(), bytes, nullptr, &out_bytes, &buf);
    if (hr < 0) return hr;
    if (!store_u32(pnReturnedAppIds, (UINT)ids.size()) || !store_ptr(ppReturnedAppIds, buf)) {
        tt_heap_free(buf);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_SLInstallSAMLicense(const SLID *pApplicationId, UINT cbXmlLicenseData, const BYTE *pbXmlLicenseData)
{
    if (!pApplicationId || !cbXmlLicenseData || !pbXmlLicenseData)
        return E_INVALIDARG;
    SLID app_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    if (is_null_guid(app_id)) return E_INVALIDARG;
    if (!tt_mem_readable(pbXmlLicenseData, cbXmlLicenseData)) return E_POINTER;

    std::vector<BYTE> data;
    HRESULT cpy_hr = sl_copy_guest_blob(pbXmlLicenseData, cbXmlLicenseData, data);
    if (cpy_hr != S_OK) return cpy_hr;
    pthread_mutex_lock(&sl_lock);
    if (sl_sam_licenses.find(app_id) == sl_sam_licenses.end() && !tt::try_hash_insert_probe(sl_sam_licenses)) {
        pthread_mutex_unlock(&sl_lock);
        return E_OUTOFMEMORY;
    }
    sl_sam_licenses[app_id] = std::move(data);
    pthread_mutex_unlock(&sl_lock);
    return S_OK;
}

static WINAPI HRESULT tt_SLGetSAMLicense(const SLID *pApplicationId, UINT *pcbXmlLicenseData, BYTE **ppbXmlLicenseData)
{
    if (!pApplicationId || !pcbXmlLicenseData || !ppbXmlLicenseData) return E_INVALIDARG;
    if (!tt_mem_writable(pcbXmlLicenseData, sizeof(UINT)) || !tt_mem_writable(ppbXmlLicenseData, sizeof(BYTE *)))
        return E_POINTER;
    SLID app_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    if (is_null_guid(app_id)) return E_INVALIDARG;

    std::vector<BYTE> copy;
    bool found = false, oom = false;
    pthread_mutex_lock(&sl_lock);
    auto it = sl_sam_licenses.find(app_id);
    if (it != sl_sam_licenses.end()) {
        if (!sl_copy_vec_oom(it->second, copy)) oom = true;
        found = true;
    }
    pthread_mutex_unlock(&sl_lock);
    if (oom) return E_OUTOFMEMORY;
    if (!found) {
        store_u32(pcbXmlLicenseData, 0);
        store_ptr(ppbXmlLicenseData, nullptr);
        return SL_E_LICENSE_FILE_NOT_INSTALLED;
    }
    return sl_return_blob(SL_DATA_BINARY, copy.data(), (UINT)copy.size(), nullptr, pcbXmlLicenseData, ppbXmlLicenseData);
}

static WINAPI HRESULT tt_SLUninstallSAMLicense(const SLID *pApplicationId)
{
    if (!pApplicationId) return E_INVALIDARG;
    SLID app_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    if (is_null_guid(app_id)) return E_INVALIDARG;

    pthread_mutex_lock(&sl_lock);
    size_t erased = sl_sam_licenses.erase(app_id);
    pthread_mutex_unlock(&sl_lock);
    return erased ? S_OK : SL_E_LICENSE_FILE_NOT_INSTALLED;
}

static WINAPI HRESULT tt_SLpGetGenuineLocal(const SLID *pAppId, SL_GENUINE_STATE *pGenuineState, void *pUIOptions)
{
    (void)pUIOptions;
    return tt_SLIsGenuineLocalEx(pAppId, nullptr, pGenuineState);
}

static WINAPI HRESULT tt_SLIsWindowsGenuineLocal(SL_GENUINE_STATE *pGenuineState)
{
    return tt_SLIsGenuineLocalEx(&WINDOWS_APP_ID, nullptr, pGenuineState);
}

static WINAPI HRESULT tt_SLpUpdateComponentTokens(DWORD dwFlags)
{
    (void)dwFlags;
    return S_OK;
}

static WINAPI HRESULT tt_SLpGetMachineUGUID(GUID *pMachineUGuid)
{
    if (!pMachineUGuid) return E_INVALIDARG;
    if (!tt_mem_writable(pMachineUGuid, sizeof(GUID))) return E_POINTER;
    SLID ug = sl_derive_guid(0x4D41434855474944ULL, &WINDOWS_PRO_SKU_ID, sizeof(WINDOWS_PRO_SKU_ID));
    memcpy(pMachineUGuid, &ug, sizeof(GUID));
    return S_OK;
}

static WINAPI HRESULT tt_SLpGetGenuineBlob(const SLID *pAppId, DWORD dwFlags, const BYTE *pbChallenge, UINT cbChallenge,
                                           UINT *pcbBlob, BYTE **ppbBlob)
{
    (void)dwFlags;
    if (!pAppId || !pcbBlob || !ppbBlob) return E_INVALIDARG;
    if (!tt_mem_writable(pcbBlob, sizeof(UINT)) || !tt_mem_writable(ppbBlob, sizeof(BYTE *))) return E_POINTER;
    SLID app_id = {};
    if (!read_guid(pAppId, &app_id)) return E_POINTER;
    if (cbChallenge > 0 && !pbChallenge) return E_INVALIDARG;
    if (cbChallenge > 0 && !tt_mem_readable(pbChallenge, cbChallenge)) return E_POINTER;
    if (!(app_id == WINDOWS_APP_ID)) {
        store_u32(pcbBlob, 0);
        store_ptr(ppbBlob, nullptr);
        return SL_E_VALUE_NOT_FOUND;
    }
    BYTE blob[32] = {};
    SLID g1 = sl_derive_guid(0x47454E424C4F4231ULL, &app_id, sizeof(app_id));
    SLID g2 = sl_derive_guid(0x47454E424C4F4232ULL,
                             (pbChallenge && cbChallenge) ? (const void *)pbChallenge : (const void *)&app_id,
                             (pbChallenge && cbChallenge) ? (cbChallenge < 64u ? cbChallenge : 64u) : sizeof(app_id));
    memcpy(blob, &g1, 16);
    memcpy(blob + 16, &g2, 16);
    return sl_return_blob(SL_DATA_BINARY, blob, sizeof(blob), nullptr, pcbBlob, ppbBlob);
}

static WINAPI HRESULT tt_SLpBeginGenuineTicketTransaction(const SLID *pAppId, LPCWSTR pwszServerUrl, DWORD dwFlags,
                                                          const BYTE *pbPreviousResponse, UINT cbPreviousResponse,
                                                          UINT *pcbRequest, BYTE **ppbRequest)
{
    (void)dwFlags;
    if (!pAppId || !pcbRequest || !ppbRequest) return E_INVALIDARG;
    if (!tt_mem_writable(pcbRequest, sizeof(UINT)) || !tt_mem_writable(ppbRequest, sizeof(BYTE *))) return E_POINTER;
    store_u32(pcbRequest, 0);
    store_ptr(ppbRequest, nullptr);
    SLID app_id = {};
    if (!read_guid(pAppId, &app_id)) return E_POINTER;
    if (pwszServerUrl && !probe_wstr(pwszServerUrl)) return E_POINTER;
    if (cbPreviousResponse > 0 && !pbPreviousResponse) return E_INVALIDARG;
    if (cbPreviousResponse > 0 && !tt_mem_readable(pbPreviousResponse, cbPreviousResponse)) return E_POINTER;
    return E_NOTIMPL;
}

static WINAPI HRESULT tt_SLpAuthenticateGenuineTicketResponse(const BYTE *pbResponse, UINT cbResponse,
                                                              const BYTE *pbPreviousResponse, UINT cbPreviousResponse,
                                                              LPCWSTR pwszServerUrl)
{
    if (!pbResponse || !cbResponse) return E_INVALIDARG;
    if (!tt_mem_readable(pbResponse, cbResponse)) return E_POINTER;
    if (cbPreviousResponse > 0 && !pbPreviousResponse) return E_INVALIDARG;
    if (cbPreviousResponse > 0 && !tt_mem_readable(pbPreviousResponse, cbPreviousResponse)) return E_POINTER;
    if (pwszServerUrl && !probe_wstr(pwszServerUrl)) return E_POINTER;
    return E_NOTIMPL;
}

static WINAPI HRESULT tt_SLpCheckProductKey(LPCWSTR pwszPKeyAlgorithm, LPCWSTR pwszPKeyString,
                                            UINT cbPKeySpecificData, const BYTE *pbPKeySpecificData, SLID *pPKeyId)
{
    if (!pwszPKeyAlgorithm || !pwszPKeyString) return E_INVALIDARG;
    std::u16string alg, key;
    if (!read_wstr(pwszPKeyAlgorithm, alg) || !read_wstr(pwszPKeyString, key)) return E_POINTER;
    if (alg.empty() || key.empty()) return E_INVALIDARG;
    if (cbPKeySpecificData > 0 && !pbPKeySpecificData) return E_INVALIDARG;
    if (cbPKeySpecificData > 0 && !tt_mem_readable(pbPKeySpecificData, cbPKeySpecificData)) return E_POINTER;
    if (pPKeyId) {
        if (!tt_mem_writable(pPKeyId, sizeof(SLID))) return E_POINTER;
        SLID id = sl_derive_guid(0x504B455943484B31ULL, key.data(), key.size() * sizeof(char16_t));
        memcpy(pPKeyId, &id, sizeof(SLID));
    }
    return S_OK;
}

static WINAPI HRESULT tt_SLpGetLicenseAcquisitionInfo(HSLC hSLC, const SLID *pApplicationId, const SLID *pProductSkuId,
                                                      DWORD dwFlags, UINT *pcbInfo, BYTE **ppbInfo)
{
    (void)dwFlags;
    if (!sl_valid_handle(hSLC)) return E_INVALIDARG;
    if (!pApplicationId || !pcbInfo || !ppbInfo) return E_INVALIDARG;
    if (!tt_mem_writable(pcbInfo, sizeof(UINT)) || !tt_mem_writable(ppbInfo, sizeof(BYTE *))) return E_POINTER;
    store_u32(pcbInfo, 0);
    store_ptr(ppbInfo, nullptr);
    SLID app_id = {}, sku_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    if (pProductSkuId && !read_guid(pProductSkuId, &sku_id)) return E_POINTER;
    if (!(app_id == WINDOWS_APP_ID)) return SL_E_VALUE_NOT_FOUND;
    static constexpr char16_t acq_xml[] = u"<LicenseAcquisitionInfo Status=\"Licensed\"/>";
    return sl_return_sz(acq_xml, nullptr, pcbInfo, ppbInfo);
}

static WINAPI HRESULT tt_SLpVLActivateProduct(HSLC hSLC, const SLID *pApplicationId, const SLID *pProductSkuId,
                                              const BYTE *pbData, UINT cbData, DWORD dwFlags)
{
    (void)dwFlags;
    if (!sl_valid_handle(hSLC) || !pApplicationId) return E_INVALIDARG;
    SLID app_id = {}, sku_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    if (pProductSkuId && !read_guid(pProductSkuId, &sku_id)) return E_POINTER;
    if (cbData > 0 && !pbData) return E_INVALIDARG;
    if (cbData > 0 && !tt_mem_readable(pbData, cbData)) return E_POINTER;
    return E_NOTIMPL;
}

static WINAPI HRESULT tt_SLpIAActivateProduct(HSLC hSLC, const SLID *pApplicationId, const SLID *pProductSkuId,
                                              const BYTE *pbData, UINT cbData, DWORD dwFlags)
{
    return tt_SLpVLActivateProduct(hSLC, pApplicationId, pProductSkuId, pbData, cbData, dwFlags);
}

static WINAPI HRESULT tt_SLpSetActivationInProgress(HSLC hSLC, const SLID *pApplicationId)
{
    if (!sl_valid_handle(hSLC) || !pApplicationId) return E_INVALIDARG;
    SLID app_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    if (is_null_guid(app_id)) return E_INVALIDARG;
    pthread_mutex_lock(&sl_lock);
    if (sl_activation_in_progress.find(app_id) == sl_activation_in_progress.end() &&
        !tt::try_hash_insert_probe(sl_activation_in_progress)) {
        pthread_mutex_unlock(&sl_lock);
        return E_OUTOFMEMORY;
    }
    sl_activation_in_progress.insert(app_id);
    pthread_mutex_unlock(&sl_lock);
    return S_OK;
}

static WINAPI HRESULT tt_SLpClearActivationInProgress(HSLC hSLC, const SLID *pApplicationId)
{
    if (!sl_valid_handle(hSLC) || !pApplicationId) return E_INVALIDARG;
    SLID app_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    if (is_null_guid(app_id)) return E_INVALIDARG;
    pthread_mutex_lock(&sl_lock);
    sl_activation_in_progress.erase(app_id);
    pthread_mutex_unlock(&sl_lock);
    return S_OK;
}

static WINAPI HRESULT tt_SLpDepositDownlevelGenuineTicket(const BYTE *pbTicket, UINT cbTicket)
{
    if (!pbTicket || !cbTicket) return E_INVALIDARG;
    if (!tt_mem_readable(pbTicket, cbTicket)) return E_POINTER;
    return S_OK;
}

static WINAPI HRESULT tt_SLpDepositTokenActivationResponse(HSLC hSLC, const SLID *pApplicationId,
                                                           const BYTE *pbChallenge, UINT cbChallenge,
                                                           const BYTE *pbResponse, UINT cbResponse)
{
    if (!sl_valid_handle(hSLC) || !pApplicationId) return E_INVALIDARG;
    SLID app_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    if (cbChallenge > 0 && !pbChallenge) return E_INVALIDARG;
    if (cbChallenge > 0 && !tt_mem_readable(pbChallenge, cbChallenge)) return E_POINTER;
    if (!pbResponse || !cbResponse) return E_INVALIDARG;
    if (!tt_mem_readable(pbResponse, cbResponse)) return E_POINTER;
    return E_NOTIMPL;
}

static WINAPI HRESULT tt_SLpGenerateTokenActivationChallenge(HSLC hSLC, const SLID *pApplicationId,
                                                             UINT *pcbChallenge, BYTE **ppbChallenge)
{
    if (!sl_valid_handle(hSLC) || !pApplicationId || !pcbChallenge || !ppbChallenge) return E_INVALIDARG;
    if (!tt_mem_writable(pcbChallenge, sizeof(UINT)) || !tt_mem_writable(ppbChallenge, sizeof(BYTE *))) return E_POINTER;
    store_u32(pcbChallenge, 0);
    store_ptr(ppbChallenge, nullptr);
    SLID app_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    return E_NOTIMPL;
}

static WINAPI HRESULT tt_SLpGetMSPidInformation(HSLC hSLC, const SLID *pPKeyId, LPCWSTR pwszValueName,
                                                SLDATATYPE *peDataType, UINT *pcbValue, BYTE **ppbValue)
{
    return tt_SLGetPKeyInformation(hSLC, pPKeyId, pwszValueName, peDataType, pcbValue, ppbValue);
}

static WINAPI HRESULT tt_SLpGetTokenActivationGrantInfo(HSLC hSLC, const SLID *pApplicationId,
                                                        UINT *pcbGrantInfo, BYTE **ppbGrantInfo)
{
    if (!sl_valid_handle(hSLC) || !pApplicationId || !pcbGrantInfo || !ppbGrantInfo) return E_INVALIDARG;
    if (!tt_mem_writable(pcbGrantInfo, sizeof(UINT)) || !tt_mem_writable(ppbGrantInfo, sizeof(BYTE *))) return E_POINTER;
    store_u32(pcbGrantInfo, 0);
    store_ptr(ppbGrantInfo, nullptr);
    SLID app_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    return SL_E_VALUE_NOT_FOUND;
}

static WINAPI HRESULT tt_SLpIsCurrentInstalledProductKeyDefaultKey(HSLC hSLC, const SLID *pApplicationId, BOOL *pfIsDefault)
{
    if (!sl_valid_handle(hSLC) || !pApplicationId || !pfIsDefault) return E_INVALIDARG;
    if (!tt_mem_writable(pfIsDefault, sizeof(BOOL))) return E_POINTER;
    SLID app_id = {};
    if (!read_guid(pApplicationId, &app_id)) return E_POINTER;
    if (!(app_id == WINDOWS_APP_ID)) {
        store_u32(pfIsDefault, FALSE);
        return SL_E_VALUE_NOT_FOUND;
    }
    pthread_mutex_lock(&sl_lock);
    auto it = sl_current_pkey.find(WINDOWS_PRO_SKU_ID);
    BOOL is_def = (it == sl_current_pkey.end())
        ? (!sl_default_pkey_uninstalled ? TRUE : FALSE)
        : ((it->second == WINDOWS_PRO_PKEY_ID) ? TRUE : FALSE);
    pthread_mutex_unlock(&sl_lock);
    store_u32(pfIsDefault, is_def);
    return S_OK;
}

static WINAPI HRESULT tt_SLpProcessVMPipeMessage(const BYTE *pbRequest, UINT cbRequest, UINT *pcbResponse, BYTE **ppbResponse)
{
    if (!pbRequest || !cbRequest || !pcbResponse || !ppbResponse) return E_INVALIDARG;
    if (!tt_mem_readable(pbRequest, cbRequest)) return E_POINTER;
    if (!tt_mem_writable(pcbResponse, sizeof(UINT)) || !tt_mem_writable(ppbResponse, sizeof(BYTE *))) return E_POINTER;
    store_u32(pcbResponse, 0);
    store_ptr(ppbResponse, nullptr);
    return E_NOTIMPL;
}

static DWORD sl_worker_trigger_count = 0;
static DWORD sl_worker_last_flags = 0;

static WINAPI HRESULT tt_SLpTriggerServiceWorker(DWORD dwFlags)
{
    if (dwFlags & ~0x0000FFFFu) return E_INVALIDARG;
    std::vector<HANDLE> to_signal;
    pthread_mutex_lock(&sl_ev_lock);
    pthread_mutex_lock(&sl_lock);
    if (!tt::try_vec_grow(to_signal, sl_events.size())) {
        pthread_mutex_unlock(&sl_lock);
        pthread_mutex_unlock(&sl_ev_lock);
        return E_OUTOFMEMORY;
    }
    sl_worker_trigger_count++;
    sl_worker_last_flags = dwFlags;
    for (const auto &e : sl_events) {
        if (e.dup_handle && (e.event_id == u"msft:spp/statechange/1.0" ||
                             e.event_id == u"msft:rm/algorithm/flags/1.0"))
            to_signal.push_back(e.dup_handle);
    }
    pthread_mutex_unlock(&sl_lock);
    typedef BOOL (WINAPI *SetEvent_t)(HANDLE);
    static void *s_set_ev = nullptr;
    auto set_ev = (SetEvent_t)tt_cached_builtin(&s_set_ev, "kernel32", "SetEvent");
    if (set_ev && !to_signal.empty()) {
        DWORD saved = tt_get_last_error();
        for (HANDLE h : to_signal) set_ev(h);
        tt_set_last_error(saved);
    }
    pthread_mutex_unlock(&sl_ev_lock);
    return S_OK;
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
    TT_X(SLReArmWindows),
    TT_X(SLGetInstalledSAMLicenseApplications),
    TT_X(SLGetSAMLicense),
    TT_X(SLInstallSAMLicense),
    TT_X(SLUninstallSAMLicense),
    TT_X(SLpAuthenticateGenuineTicketResponse),
    TT_X(SLpBeginGenuineTicketTransaction),
    TT_X(SLpCheckProductKey),
    TT_X(SLpGetGenuineBlob),
    TT_X(SLpGetGenuineLocal),
    TT_X(SLpGetLicenseAcquisitionInfo),
    TT_X(SLpGetMachineUGUID),
    TT_X(SLpVLActivateProduct),
    TT_X(SLDepositOfflineConfirmationIdEx),
    TT_X(SLGenerateOfflineInstallationIdEx),
    TT_X(SLGetApplicationInformation),
    TT_X(SLGetGenuineInformation),
    TT_X(SLGetInstalledProductKeyIds),
    TT_X(SLSetCurrentProductKey),
    TT_X(SLSetGenuineInformation),
    TT_X(SLIsWindowsGenuineLocal),
    TT_X(SLpUpdateComponentTokens))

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
    TT_X(SLCallServer),
    TT_X(SLpAuthenticateGenuineTicketResponse),
    TT_X(SLpBeginGenuineTicketTransaction),
    TT_X(SLpClearActivationInProgress),
    TT_X(SLpDepositDownlevelGenuineTicket),
    TT_X(SLpDepositTokenActivationResponse),
    TT_X(SLpGenerateTokenActivationChallenge),
    TT_X(SLpGetGenuineBlob),
    TT_X(SLpGetGenuineLocal),
    TT_X(SLpGetLicenseAcquisitionInfo),
    TT_X(SLpGetMSPidInformation),
    TT_X(SLpGetMachineUGUID),
    TT_X(SLpGetTokenActivationGrantInfo),
    TT_X(SLpIAActivateProduct),
    TT_X(SLpIsCurrentInstalledProductKeyDefaultKey),
    TT_X(SLpProcessVMPipeMessage),
    TT_X(SLpSetActivationInProgress),
    TT_X(SLpTriggerServiceWorker),
    TT_X(SLpVLActivateProduct))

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
    if (tt::try_hash_insert_probe(amsi_contexts)) {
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
    }
    pthread_mutex_unlock(&amsi_lock);
    if (!token) return E_OUTOFMEMORY;
    if (!store_ptr(amsiContext, (HAMSICONTEXT)token)) {
        AmsiContext dropped;
        pthread_mutex_lock(&amsi_lock);
        auto it = amsi_contexts.find(token);
        if (it != amsi_contexts.end()) {
            dropped = std::move(it->second);
            amsi_contexts.erase(it);
        }
        pthread_mutex_unlock(&amsi_lock);
        return E_POINTER;
    }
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
    if (tt::try_hash_insert_probe(it->second.sessions)) {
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
    }
    pthread_mutex_unlock(&amsi_lock);
    if (!token) return E_OUTOFMEMORY;
    if (!store_ptr(amsiSession, (HAMSISESSION)token)) {
        pthread_mutex_lock(&amsi_lock);
        auto cit = amsi_contexts.find((uintptr_t)amsiContext);
        if (cit != amsi_contexts.end()) cit->second.sessions.erase(token);
        pthread_mutex_unlock(&amsi_lock);
        return E_POINTER;
    }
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

static WINAPI HRESULT tt_AmsiUacInitialize(LPCWSTR appName, HAMSICONTEXT *amsiContext)
{
    return tt_AmsiInitialize(appName, amsiContext);
}

static WINAPI void tt_AmsiUacUninitialize(HAMSICONTEXT amsiContext)
{
    tt_AmsiUninitialize(amsiContext);
}

static WINAPI HRESULT tt_AmsiUacScan(HAMSICONTEXT amsiContext, const void *requestContext, AMSI_RESULT *result)
{
    if (!amsiContext || !requestContext || !result) return E_INVALIDARG;
    if (!tt_mem_writable(result, sizeof(AMSI_RESULT))) return E_POINTER;
    ULONG ctx_len = 0;
    if (!tt_peek_copy(&ctx_len, requestContext, sizeof(ULONG))) return E_POINTER;
    if (ctx_len < sizeof(ULONG)) return E_INVALIDARG;
    if (!tt_mem_readable(requestContext, ctx_len)) return E_POINTER;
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
    TT_X(AmsiNotifyOperation),
    TT_X(AmsiUacInitialize),
    TT_X(AmsiUacScan),
    TT_X(AmsiUacUninitialize))

/* ==================================================================
 *  wldp.dll (Windows Lockdown Policy)
 * ================================================================== */

namespace {

constexpr DWORD WLDP_LOCKDOWN_DEFINED_FLAG         = 0x80000000u;
constexpr DWORD WLDP_HOST_INFORMATION_REVISION     = 1u;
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

struct WLDP_DEVICE_SECURITY_INFORMATION {
    DWORD  UnlockIdSize;
    BYTE  *UnlockId;
    DWORD  ManufacturerIDLength;
    WCHAR *ManufacturerID;
};
static_assert(sizeof(WLDP_DEVICE_SECURITY_INFORMATION) == (TT_64 ? 32 : 16), "WLDP_DEVICE_SECURITY_INFORMATION ABI size");
static_assert(offsetof(WLDP_DEVICE_SECURITY_INFORMATION, UnlockIdSize) == 0);
static_assert(offsetof(WLDP_DEVICE_SECURITY_INFORMATION, UnlockId) == (TT_64 ? 8 : 4));
static_assert(offsetof(WLDP_DEVICE_SECURITY_INFORMATION, ManufacturerIDLength) == (TT_64 ? 16 : 8));
static_assert(offsetof(WLDP_DEVICE_SECURITY_INFORMATION, ManufacturerID) == (TT_64 ? 24 : 12));

struct WLDP_UNICODE_STRING_ {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
};
static_assert(sizeof(WLDP_UNICODE_STRING_) == (TT_64 ? 16 : 8), "WLDP_UNICODE_STRING ABI size");

enum WLDP_WINDOWS_LOCKDOWN_RESTRICTION : DWORD {
    WLDP_WINDOWS_LOCKDOWN_RESTRICTION_NONE        = 0,
    WLDP_WINDOWS_LOCKDOWN_RESTRICTION_NOUNTRUSTED = 1,
    WLDP_WINDOWS_LOCKDOWN_RESTRICTION_NOLOCKDOWN  = 2,
    WLDP_WINDOWS_LOCKDOWN_RESTRICTION_MAX         = 3,
};

enum WLDP_EXECUTION_POLICY : DWORD {
    WLDP_EXECUTION_POLICY_BLOCKED         = 0,
    WLDP_EXECUTION_POLICY_ALLOWED         = 1,
    WLDP_EXECUTION_POLICY_REQUIRE_SANDBOX = 2,
};

constexpr HRESULT HRESULT_NOT_FOUND_           = (HRESULT)0x80070490;
constexpr HRESULT HRESULT_NT_INVALID_PARAM_    = (HRESULT)0xD000000D;
constexpr DWORD   WLDP_POLICY_SETTING_AV_PERF_MODE_ = 1000u;

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

void wldp_raise_av(ULONG_PTR is_write, const void *addr)
{
    ULONG_PTR info[2] = { is_write, (ULONG_PTR)addr };
    tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
}

/* Standard WLDP_HOST_* GUIDs from Windows 11 SDK wldp.h. */
TT_GUID(WLDP_HOST_RUNDLL32_GUID,  0x9c205a39, 0x1250, 0x487d, 0xab, 0xd7, 0xe8, 0x31, 0xc6, 0x29, 0x05, 0x39);
TT_GUID(WLDP_HOST_SVCHOST_GUID,   0x39d10d90, 0x2413, 0x4821, 0x8f, 0x2a, 0x18, 0x72, 0x5a, 0x5b, 0x26, 0x51);
TT_GUID(WLDP_HOST_CMD_GUID,       0x5baea1d6, 0x6f1c, 0x488e, 0x84, 0x90, 0x34, 0x7f, 0xa5, 0xc5, 0x06, 0x7f);
TT_GUID(WLDP_HOST_POWERSHELL_GUID,0x8e9aaa7c, 0x198b, 0x4879, 0xae, 0x41, 0xa5, 0x0d, 0x47, 0xad, 0x64, 0x58);
TT_GUID(WLDP_HOST_PYTHON_GUID,    0xbfd557ef, 0x2448, 0x42ec, 0x81, 0x0b, 0x0d, 0x9f, 0x09, 0x35, 0x2d, 0x4a);
TT_GUID(WLDP_HOST_VBA_GUID,       0xd4d44341, 0x37be, 0x4a35, 0x82, 0xb0, 0x75, 0x9f, 0x73, 0x16, 0x6f, 0x05);
TT_GUID(WLDP_HOST_WSH_GUID,       0xd30b84c5, 0x29ce, 0x4ff3, 0x86, 0xec, 0xa3, 0x00, 0x07, 0xa8, 0x2e, 0x49);
TT_GUID(WLDP_HOST_JS_GUID,        0x5629f0d5, 0x1cca, 0x4fed, 0xa1, 0xa3, 0x36, 0xa8, 0xc1, 0x8d, 0x74, 0xc0);
TT_GUID(WLDP_HOST_HTML_GUID,      0xb35a71b6, 0xfe56, 0x48d6, 0x95, 0x43, 0x2d, 0xff, 0x0e, 0xcd, 0xed, 0x66);
TT_GUID(WLDP_HOST_XML_GUID,       0x5594be58, 0xc6bf, 0x4295, 0x82, 0xf4, 0xd4, 0x94, 0xd2, 0x0e, 0x3a, 0x36);
TT_GUID(WLDP_HOST_MSI_GUID,       0x624eb611, 0x6e7e, 0x4eec, 0x9b, 0xfe, 0xf0, 0xec, 0xdb, 0xfc, 0xf3, 0x90);
TT_GUID(WLDP_HOST_OTHER_GUID,     0x626cbec3, 0xe1fa, 0x4227, 0x98, 0x00, 0xed, 0x21, 0x02, 0x74, 0xcf, 0x7c);

bool wldp_is_known_host(const GUID &g)
{
    return g == WLDP_HOST_CMD_GUID || g == WLDP_HOST_POWERSHELL_GUID ||
           g == WLDP_HOST_PYTHON_GUID || g == WLDP_HOST_VBA_GUID ||
           g == WLDP_HOST_WSH_GUID || g == WLDP_HOST_JS_GUID ||
           g == WLDP_HOST_HTML_GUID || g == WLDP_HOST_XML_GUID ||
           g == WLDP_HOST_MSI_GUID || g == WLDP_HOST_OTHER_GUID ||
           g == WLDP_HOST_RUNDLL32_GUID || g == WLDP_HOST_SVCHOST_GUID;
}

pthread_mutex_t wldp_lock = PTHREAD_MUTEX_INITIALIZER;
DWORD g_wldp_restriction = WLDP_WINDOWS_LOCKDOWN_RESTRICTION_NONE;
BOOL  g_wldp_dev_mode    = FALSE;
BOOL  g_wldp_prod_config = TRUE;
BOOL  g_wldp_wcos_prod   = TRUE;

bool wldp_read_unicode_string(const WLDP_UNICODE_STRING_ *us, std::u16string &out)
{
    out.clear();
    if (!us || !tt_mem_readable(us, sizeof(WLDP_UNICODE_STRING_))) return false;
    WLDP_UNICODE_STRING_ tmp{};
    memcpy(&tmp, us, sizeof(tmp));
    if (tmp.Length == 0) return true;
    if ((tmp.Length & 1u) || tmp.Length > tmp.MaximumLength || !tmp.Buffer) return false;
    if (!tt_mem_readable(tmp.Buffer, tmp.Length)) return false;
    out.resize(tmp.Length / sizeof(WCHAR));
    memcpy(out.data(), tmp.Buffer, tmp.Length);
    return true;
}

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
    /* Win11 26100: dereferences output pointer without NULL check -> STATUS_ACCESS_VIOLATION. */
    if (!lockdownMode) { wldp_raise_av(1, nullptr); return E_POINTER; }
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
    }
    /* also without host information: S_OK on Win11 26100 (Wine's wldp.c 44 expects an older 0x10000000) */
    store_u32(lockdownState, WLDP_LOCKDOWN_DEFINED_FLAG);
    return S_OK;
}

static WINAPI HRESULT tt_WldpIsDynamicCodePolicyEnabled(BOOL *isEnabled)
{
    /* Win11 26100: dereferences output pointer without NULL check -> STATUS_ACCESS_VIOLATION. */
    if (!isEnabled) { wldp_raise_av(1, nullptr); return E_POINTER; }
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
#if defined(__i386__)
        /* Win11 26100 WoW64 returns HRESULT_FROM_NT(STATUS_INVALID_INFO_CLASS) for in-memory queries. */
        return (HRESULT)0xD0000003u;
#endif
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

static WINAPI HRESULT tt_WldpSetDynamicCodeTrust2(HANDLE fileHandle, const BYTE *pbHash, DWORD cbHash)
{
    if (!fileHandle || fileHandle == INVALID_HANDLE_VALUE) return E_INVALIDARG;
    if (!is_valid_file_handle(fileHandle)) return HRESULT_INVALID_HANDLE_;
    if (cbHash > 0) {
        if (!pbHash) return E_INVALIDARG;
        if (!tt_mem_readable(pbHash, cbHash)) return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_WldpIsClassInApprovedList(const GUID *classId, const WLDP_HOST_INFORMATION *hostInformation,
                                                   BOOL *isApproved, ULONG reserved)
{
    if (!classId || !hostInformation || reserved != 0) return E_INVALIDARG;
    /* Win11 26100: dereferences isApproved without NULL check -> STATUS_ACCESS_VIOLATION. */
    if (!isApproved) { wldp_raise_av(1, nullptr); return E_POINTER; }
    GUID clsid = {};
    if (!read_guid(classId, &clsid)) return E_POINTER;
    WLDP_HOST_INFORMATION hi = {};
    HRESULT hr = wldp_read_host_info(hostInformation, &hi);
    if (hr != S_OK) return hr;
    if (!tt_mem_writable(isApproved, sizeof(BOOL))) return E_POINTER;
    store_u32(isApproved, TRUE);
    return S_OK;
}

static WINAPI HRESULT tt_WldpIsAppApprovedByPolicy(const WCHAR *packageFamilyName, ULONGLONG packageVersion)
{
    (void)packageVersion;
    if (!packageFamilyName) return E_INVALIDARG;
    bool empty = false;
    if (!probe_wstr(packageFamilyName, &empty)) return E_POINTER;
    if (empty) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_WldpIsProductionConfiguration(BOOL *isProduction)
{
    if (!isProduction) return E_INVALIDARG;
    if (!tt_mem_writable(isProduction, sizeof(BOOL))) return E_POINTER;
    pthread_mutex_lock(&wldp_lock);
    BOOL v = g_wldp_prod_config;
    pthread_mutex_unlock(&wldp_lock);
    store_u32(isProduction, v);
    return S_OK;
}

static WINAPI HRESULT tt_WldpIsWcosProductionConfiguration(BOOL *isProduction)
{
    if (!isProduction) return E_INVALIDARG;
    if (!tt_mem_writable(isProduction, sizeof(BOOL))) return E_POINTER;
    pthread_mutex_lock(&wldp_lock);
    BOOL v = g_wldp_wcos_prod;
    pthread_mutex_unlock(&wldp_lock);
    store_u32(isProduction, v);
    return S_OK;
}

static WINAPI HRESULT tt_WldpIsProductionConfigurationInProc(BOOL *isProduction)
{
    return tt_WldpIsProductionConfiguration(isProduction);
}

static WINAPI HRESULT tt_WldpResetProductionConfiguration(void)
{
    pthread_mutex_lock(&wldp_lock);
    g_wldp_prod_config = TRUE;
    pthread_mutex_unlock(&wldp_lock);
    return S_OK;
}

static WINAPI HRESULT tt_WldpResetWcosProductionConfiguration(void)
{
    pthread_mutex_lock(&wldp_lock);
    g_wldp_wcos_prod = TRUE;
    pthread_mutex_unlock(&wldp_lock);
    return S_OK;
}

static WINAPI HRESULT tt_WldpQueryPolicySettingEnabled(DWORD setting, BOOL *enabled)
{
    if (!enabled) return E_INVALIDARG;
    if (!tt_mem_writable(enabled, sizeof(BOOL))) return E_POINTER;
    if (setting != WLDP_POLICY_SETTING_AV_PERF_MODE_) return HRESULT_NT_INVALID_PARAM_;
    store_u32(enabled, FALSE);
    return S_OK;
}

static WINAPI HRESULT tt_WldpQueryPolicySettingEnabled2(const WCHAR *settingName, BOOL *enabled)
{
    if (!settingName || !enabled) return E_INVALIDARG;
    bool empty = false;
    if (!probe_wstr(settingName, &empty)) return E_POINTER;
    if (empty) return E_INVALIDARG;
    if (!tt_mem_writable(enabled, sizeof(BOOL))) return E_POINTER;
    store_u32(enabled, FALSE);
    return S_OK;
}

static WINAPI HRESULT tt_WldpQueryPolicySettingEnabledInternal(DWORD setting, BOOL *enabled)
{
    return tt_WldpQueryPolicySettingEnabled(setting, enabled);
}

static WINAPI HRESULT tt_WldpQueryWindowsLockdownRestriction(WLDP_WINDOWS_LOCKDOWN_RESTRICTION *restriction)
{
    if (!restriction) return E_INVALIDARG;
    if (!tt_mem_writable(restriction, sizeof(DWORD))) return E_POINTER;
    pthread_mutex_lock(&wldp_lock);
    DWORD v = g_wldp_restriction;
    pthread_mutex_unlock(&wldp_lock);
    store_u32(restriction, v);
    return S_OK;
}

static WINAPI HRESULT tt_WldpSetWindowsLockdownRestriction(WLDP_WINDOWS_LOCKDOWN_RESTRICTION restriction)
{
    if (restriction >= WLDP_WINDOWS_LOCKDOWN_RESTRICTION_MAX) return E_INVALIDARG;
    pthread_mutex_lock(&wldp_lock);
    g_wldp_restriction = (DWORD)restriction;
    pthread_mutex_unlock(&wldp_lock);
    return S_OK;
}

static WINAPI HRESULT tt_WldpTraceLoggingWDACBlockDialogShown(void)
{
    return S_OK;
}

static WINAPI HRESULT tt_WldpAddDeveloperCertificateForDynamicCodeTrust(const BYTE *pbCert, DWORD cbCert)
{
    if (!pbCert || cbCert == 0) return E_INVALIDARG;
    if (!tt_mem_readable(pbCert, cbCert)) return E_POINTER;
    return S_OK;
}

static WINAPI HRESULT tt_WldpCheckDeviceEncryptionNotStarted(BOOL *notStarted)
{
    if (!notStarted) return E_INVALIDARG;
    if (!tt_mem_writable(notStarted, sizeof(BOOL))) return E_POINTER;
    store_u32(notStarted, TRUE);
    return S_OK;
}

static WINAPI HRESULT tt_WldpCheckRetailConfiguration(BOOL *isRetail)
{
    if (!isRetail) return E_INVALIDARG;
    if (!tt_mem_writable(isRetail, sizeof(BOOL))) return E_POINTER;
    store_u32(isRetail, TRUE);
    return S_OK;
}

static WINAPI HRESULT tt_WldpCheckWcosDeviceEncryptionSecure(BOOL *isSecure)
{
    if (!isSecure) return E_INVALIDARG;
    if (!tt_mem_writable(isSecure, sizeof(BOOL))) return E_POINTER;
    store_u32(isSecure, FALSE);
    return S_OK;
}

static WINAPI HRESULT tt_WldpDisableDeveloperMode(void)
{
    pthread_mutex_lock(&wldp_lock);
    g_wldp_dev_mode = FALSE;
    pthread_mutex_unlock(&wldp_lock);
    return S_OK;
}

static WINAPI HRESULT tt_WldpEnableDeveloperMode(void)
{
    pthread_mutex_lock(&wldp_lock);
    g_wldp_dev_mode = TRUE;
    pthread_mutex_unlock(&wldp_lock);
    return S_OK;
}

static WINAPI HRESULT tt_WldpIsAllowedEntryPoint(const GUID *hostId, const WCHAR *entryPoint, BOOL *isAllowed)
{
    if (!entryPoint || !isAllowed) return E_INVALIDARG;
    GUID g{};
    if (hostId && !read_guid(hostId, &g)) return E_POINTER;
    if (!probe_wstr(entryPoint)) return E_POINTER;
    if (!tt_mem_writable(isAllowed, sizeof(BOOL))) return E_POINTER;
    store_u32(isAllowed, TRUE);
    return S_OK;
}

static WINAPI HRESULT tt_WldpIsDebugAllowed(const GUID *hostId, BOOL *isAllowed)
{
    if (!isAllowed) return E_INVALIDARG;
    GUID g{};
    if (hostId && !read_guid(hostId, &g)) return E_POINTER;
    if (!tt_mem_writable(isAllowed, sizeof(BOOL))) return E_POINTER;
    store_u32(isAllowed, TRUE);
    return S_OK;
}

static WINAPI HRESULT tt_WldpQueryDeviceSecurityInformation(WLDP_DEVICE_SECURITY_INFORMATION *info, DWORD size, DWORD *returnLength)
{
    if (!info && !returnLength) return E_INVALIDARG;
    if (returnLength) {
        if (!tt_mem_writable(returnLength, sizeof(DWORD))) return E_POINTER;
        /* Win11 26100 unlocked desktop: 0 device security entries -> *returnLength = 0, S_OK. */
        store_u32(returnLength, 0u);
    }
    if (info && size > 0) {
        if (!tt_mem_writable(info, size)) return E_POINTER;
        if (size >= sizeof(WLDP_DEVICE_SECURITY_INFORMATION)) {
            WLDP_DEVICE_SECURITY_INFORMATION out{};
            memcpy(info, &out, sizeof(out));
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_WldpQuerySecurityPolicy(const WLDP_UNICODE_STRING_ *provider,
                                                 const WLDP_UNICODE_STRING_ *key,
                                                 const WLDP_UNICODE_STRING_ *valueName,
                                                 DWORD *valueType,
                                                 void *value,
                                                 DWORD *valueSize)
{
    if (!provider || !key || !valueName || !valueType || !valueSize) return E_INVALIDARG;
    std::u16string s_prov, s_key, s_val;
    if (!wldp_read_unicode_string(provider, s_prov) ||
        !wldp_read_unicode_string(key, s_key) ||
        !wldp_read_unicode_string(valueName, s_val)) {
        return E_POINTER;
    }
    if (s_prov.empty() || s_key.empty() || s_val.empty()) return E_INVALIDARG;
    if (!tt_mem_writable(valueType, sizeof(DWORD)) || !tt_mem_writable(valueSize, sizeof(DWORD)))
        return E_POINTER;
    DWORD cap = 0;
    memcpy(&cap, valueSize, sizeof(DWORD));
    if (value && cap > 0 && !tt_mem_writable(value, cap)) return E_POINTER;
    store_u32(valueType, 0);
    store_u32(valueSize, 0);
    /* Win11 26100: kernel CI returns STATUS_INVALID_PARAMETER -> HRESULT_FROM_NT (0xD000000D). */
    return HRESULT_NT_INVALID_PARAM_;
}

static WINAPI HRESULT tt_WldpCanExecuteBuffer(const GUID *host, DWORD options, const BYTE *buffer, ULONG bufferSize,
                                              const WCHAR *auditInfo, WLDP_EXECUTION_POLICY *result)
{
    if (!host || !result || !buffer || bufferSize == 0 || (options & ~1u)) return E_INVALIDARG;
    GUID g{};
    if (!read_guid(host, &g)) return E_POINTER;
    if (!wldp_is_known_host(g)) return E_INVALIDARG;
    if (!tt_mem_readable(buffer, bufferSize)) return E_POINTER;
    if (auditInfo && !probe_wstr(auditInfo)) return E_POINTER;
    if (!tt_mem_writable(result, sizeof(DWORD))) return E_POINTER;
    store_u32(result, WLDP_EXECUTION_POLICY_ALLOWED);
    return S_OK;
}

static WINAPI HRESULT tt_WldpCanExecuteFile(const GUID *host, DWORD options, HANDLE fileHandle,
                                            const WCHAR *auditInfo, WLDP_EXECUTION_POLICY *result)
{
    if (!host || !result || !fileHandle || fileHandle == INVALID_HANDLE_VALUE || (options & ~1u)) return E_INVALIDARG;
    GUID g{};
    if (!read_guid(host, &g)) return E_POINTER;
    if (!wldp_is_known_host(g)) return E_INVALIDARG;
    if (!is_valid_file_handle(fileHandle)) return HRESULT_INVALID_HANDLE_;
    if (auditInfo && !probe_wstr(auditInfo)) return E_POINTER;
    if (!tt_mem_writable(result, sizeof(DWORD))) return E_POINTER;
    store_u32(result, WLDP_EXECUTION_POLICY_ALLOWED);
    return S_OK;
}

static WINAPI HRESULT tt_WldpCanExecuteStream(const GUID *host, DWORD options, void *stream,
                                              const WCHAR *auditInfo, WLDP_EXECUTION_POLICY *result)
{
    if (!host || !stream || !result || (options & ~1u)) return E_INVALIDARG;
    GUID g{};
    if (!read_guid(host, &g)) return E_POINTER;
    if (!wldp_is_known_host(g)) return E_INVALIDARG;
    if (!tt_mem_readable(stream, sizeof(void *))) return E_POINTER;
    if (auditInfo && !probe_wstr(auditInfo)) return E_POINTER;
    if (!tt_mem_writable(result, sizeof(DWORD))) return E_POINTER;
    store_u32(result, WLDP_EXECUTION_POLICY_ALLOWED);
    return S_OK;
}

static WINAPI HRESULT tt_WldpGetApplicationSettingBoolean(const WCHAR *id, const WCHAR *setting, BOOL *result)
{
    if (!id || !setting || !result) return E_INVALIDARG;
    bool e1 = false, e2 = false;
    if (!probe_wstr(id, &e1) || !probe_wstr(setting, &e2)) return E_POINTER;
    if (e1 || e2) return E_INVALIDARG;
    if (!tt_mem_writable(result, sizeof(BOOL))) return E_POINTER;
    store_u32(result, FALSE);
    return HRESULT_NOT_FOUND_;
}

static WINAPI HRESULT tt_WldpGetApplicationSettingStringList(const WCHAR *id, const WCHAR *setting, SIZE_T dataCount,
                                                             SIZE_T *requiredCount, WCHAR *result)
{
    if (!id || !setting || !requiredCount) return E_INVALIDARG;
    bool e1 = false, e2 = false;
    if (!probe_wstr(id, &e1) || !probe_wstr(setting, &e2)) return E_POINTER;
    if (e1 || e2) return E_INVALIDARG;
    if (!tt_mem_writable(requiredCount, sizeof(SIZE_T))) return E_POINTER;
    if (dataCount > 0 && result) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)dataCount, sizeof(WCHAR), &bytes) || !tt_mem_writable(result, bytes))
            return E_POINTER;
        WCHAR nul = 0;
        memcpy(result, &nul, sizeof(WCHAR));
    }
    SIZE_T zero = 0;
    memcpy(requiredCount, &zero, sizeof(SIZE_T));
    return HRESULT_NOT_FOUND_;
}

static WINAPI HRESULT tt_WldpGetApplicationSettingStringSet(const WCHAR *id, const WCHAR *setting, SIZE_T dataCount,
                                                            SIZE_T *requiredCount, WCHAR *result)
{
    return tt_WldpGetApplicationSettingStringList(id, setting, dataCount, requiredCount, result);
}

static WINAPI HRESULT tt_WldpResetHvciAuditStatus(void)
{
    return S_OK;
}

TT_EXPORTS("wldp", licensing_wldp,
    TT_X(WldpAddDeveloperCertificateForDynamicCodeTrust),
    TT_X(WldpCanExecuteBuffer),
    TT_X(WldpCanExecuteFile),
    TT_X(WldpCanExecuteStream),
    TT_X(WldpCheckDeviceEncryptionNotStarted),
    TT_X(WldpCheckRetailConfiguration),
    TT_X(WldpCheckWcosDeviceEncryptionSecure),
    TT_X(WldpDisableDeveloperMode),
    TT_X(WldpEnableDeveloperMode),
    TT_X(WldpGetApplicationSettingBoolean),
    TT_X(WldpGetApplicationSettingStringList),
    TT_X(WldpGetApplicationSettingStringSet),
    TT_X(WldpGetLockdownPolicy),
    TT_X(WldpIsAllowedEntryPoint),
    TT_X(WldpIsAppApprovedByPolicy),
    TT_X(WldpIsClassInApprovedList),
    TT_X(WldpIsDebugAllowed),
    TT_X(WldpIsDynamicCodePolicyEnabled),
    TT_X(WldpIsProductionConfiguration),
    TT_X(WldpIsProductionConfigurationInProc),
    TT_X(WldpIsWcosProductionConfiguration),
    TT_X(WldpQueryDeviceSecurityInformation),
    TT_X(WldpQueryDynamicCodeTrust),
    TT_X(WldpQueryPolicySettingEnabled),
    TT_X(WldpQueryPolicySettingEnabled2),
    TT_X(WldpQueryPolicySettingEnabledInternal),
    TT_X(WldpQuerySecurityPolicy),
    TT_X(WldpQueryWindowsLockdownMode),
    TT_X(WldpQueryWindowsLockdownRestriction),
    TT_X(WldpResetHvciAuditStatus),
    TT_X(WldpResetProductionConfiguration),
    TT_X(WldpResetWcosProductionConfiguration),
    TT_X(WldpSetDynamicCodeTrust),
    TT_X(WldpSetDynamicCodeTrust2),
    TT_X(WldpSetWindowsLockdownRestriction),
    TT_X(WldpTraceLoggingWDACBlockDialogShown))

/* ============================================================================
 * wscapi.dll — Windows Security Center API
 * ============================================================================ */

static WINAPI HRESULT tt_WscGetSecurityProviderHealth(DWORD providers, DWORD *health)
{
    if (!health || !tt_mem_writable(health, sizeof(DWORD))) return E_POINTER;
    if (!providers || (providers & ~0x7Fu)) return E_INVALIDARG;
    DWORD good = 0;   /* WSC_SECURITY_PROVIDER_HEALTH_GOOD */
    memcpy(health, &good, sizeof good);
    return S_OK;
}

static WINAPI HRESULT tt_WscRegisterForChanges(void *reserved, HANDLE *reg, void *cb, void *ctx)
{
    (void)ctx;
    if (reserved) return E_INVALIDARG;
    if (!reg || !tt_mem_writable(reg, sizeof(HANDLE))) return E_POINTER;
    if (!cb) return E_INVALIDARG;
    static uint32_t next_id = 0;
    uintptr_t h = (uintptr_t)0x57534300u + (uintptr_t)(__atomic_add_fetch(&next_id, 1u, __ATOMIC_RELAXED) & 0xFFFFu);
    HANDLE hv = (HANDLE)h;
    memcpy(reg, &hv, sizeof hv);
    return S_OK;
}

static WINAPI HRESULT tt_WscUnRegisterChanges(HANDLE reg)
{
    return reg ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_WscQueryAntiMalwareUri(void)
{
    return S_OK;
}

TT_EXPORTS("wscapi", licensing_wscapi,
    TT_X(WscGetSecurityProviderHealth),
    TT_X(WscRegisterForChanges),
    TT_X(WscUnRegisterChanges),
    TT_X(WscQueryAntiMalwareUri))

