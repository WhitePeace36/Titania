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

bool write_u32(void *p, DWORD v)
{
    if (!p || !tt_mem_writable(p, sizeof(DWORD))) return false;
    memcpy(p, &v, sizeof(DWORD));
    return true;
}

bool write_u64(void *p, UINT64 v)
{
    if (!p || !tt_mem_writable(p, sizeof(UINT64))) return false;
    memcpy(p, &v, sizeof(UINT64));
    return true;
}

bool write_ptr(void *p, void *v)
{
    if (!p || !tt_mem_writable(p, sizeof(void *))) return false;
    memcpy(p, &v, sizeof(void *));
    return true;
}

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

/* Safe, alignment-agnostic UTF-16LE string reader (probing page-by-page without faulting). */
bool read_wstr(const WCHAR *s, std::u16string &out, size_t max_chars = 16384)
{
    out.clear();
    if (!s) return false;
    const uint8_t *p = (const uint8_t *)s;
    while (out.size() < max_chars) {
        uintptr_t addr = (uintptr_t)p;
        size_t page_rem = 4096 - (addr & 4095);
        size_t bytes = page_rem >= 2 ? (page_rem & ~(size_t)1) : 2;
        size_t cap_bytes = (max_chars - out.size()) * 2;
        if (bytes > cap_bytes) bytes = cap_bytes;
        if (!tt_mem_readable(p, bytes)) return false;
        for (size_t i = 0; i < bytes; i += 2) {
            char16_t ch;
            memcpy(&ch, p + i, 2);
            if (ch == 0) return true;
            out.push_back(ch);
        }
        p += bytes;
    }
    return false;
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

constexpr HRESULT SL_E_RIGHT_NOT_CONSUMED        = (HRESULT)0xC004F002;
constexpr HRESULT SL_E_VALUE_NOT_FOUND           = (HRESULT)0xC004F012;
constexpr HRESULT SL_E_RIGHT_NOT_GRANTED         = (HRESULT)0xC004F013;
constexpr HRESULT SL_E_DATATYPE_MISMATCHED       = (HRESULT)0xC004F01E;

/* Standard Windows OS Application ID {55c92734-d682-4d71-983e-d6ec3f16059f}
 * and Windows 10 Professional Retail SKU ID {4de7cb65-cdf1-4de9-8ae8-e3cce27b9f2c}. */
TT_GUID(WINDOWS_APP_ID,     0x55c92734, 0xd682, 0x4d71, 0x98, 0x3e, 0xd6, 0xec, 0x3f, 0x16, 0x05, 0x9f);
TT_GUID(WINDOWS_PRO_SKU_ID, 0x4de7cb65, 0xcdf1, 0x4de9, 0x8a, 0xe8, 0xe3, 0xcc, 0xe2, 0x7b, 0x9f, 0x2c);

pthread_mutex_t sl_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<uintptr_t> sl_handles;
uint32_t sl_next_id = 1;

bool sl_valid_handle(HSLC h)
{
    if (!h) return false;
    pthread_mutex_lock(&sl_lock);
    bool ok = sl_handles.find((uintptr_t)h) != sl_handles.end();
    pthread_mutex_unlock(&sl_lock);
    return ok;
}

/* Helper to allocate a LocalAlloc buffer (freed by caller via LocalFree) and copy payload. */
HRESULT sl_return_blob(SLDATATYPE type, const void *data, UINT size, SLDATATYPE *peDataType, UINT *pcbValue, BYTE **ppbValue)
{
    BYTE *buf = (BYTE *)tt_local_alloc(size ? size : 1, false);
    if (!buf) return E_OUTOFMEMORY;
    if (size) memcpy(buf, data, size);
    if (peDataType) write_u32(peDataType, (DWORD)type);
    write_u32(pcbValue, size);
    write_ptr(ppbValue, buf);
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
    write_ptr(phSLC, (HSLC)token);
    TT_TRACE("slc: SLOpen -> %p\n", (void *)token);
    return S_OK;
}

static WINAPI HRESULT tt_SLClose(HSLC hSLC)
{
    if (!hSLC) return E_INVALIDARG;
    pthread_mutex_lock(&sl_lock);
    size_t erased = sl_handles.erase((uintptr_t)hSLC);
    pthread_mutex_unlock(&sl_lock);
    if (!erased) return E_INVALIDARG;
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
    write_u32(pdwValue, val);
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
    if (pwszRightName) {
        std::u16string right_name;
        if (!read_wstr(pwszRightName, right_name)) return E_POINTER;
    }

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

    write_u32(pnStatusCount, 1);
    write_ptr(ppLicensingStatus, st);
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
        ascii_ieq(name, u"RemainingSkuReArmCount")) return sl_return_dword(1001u, peDataType, pcbValue, ppbValue);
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
    if (ascii_ieq(name, u"PartialProductKey")) return sl_return_sz(u"3V66T", peDataType, pcbValue, ppbValue);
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
        if (!has_qid) return true;
        if (eQueryIdType == SL_ID_APPLICATION) return qid == WINDOWS_APP_ID;
        if (eQueryIdType == SL_ID_PRODUCT_SKU) return qid == WINDOWS_PRO_SKU_ID;
        return false;
    };

    const SLID *result_id = nullptr;
    if (eReturnIdType == SL_ID_APPLICATION && query_matches())
        result_id = &WINDOWS_APP_ID;
    else if (eReturnIdType == SL_ID_PRODUCT_SKU && query_matches())
        result_id = &WINDOWS_PRO_SKU_ID;
    else
        return SL_E_VALUE_NOT_FOUND;

    SLID *out = (SLID *)tt_local_alloc(sizeof(SLID), false);
    if (!out) return E_OUTOFMEMORY;
    memcpy(out, result_id, sizeof(SLID));
    write_u32(pnReturnIds, 1);
    write_ptr(ppReturnIds, out);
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

TT_EXPORTS("slc", licensing_slc,
    TT_X(SLOpen),
    TT_X(SLClose),
    TT_X(SLGetWindowsInformation),
    TT_X(SLGetWindowsInformationDWORD),
    TT_X(SLGetPolicyInformation),
    TT_X(SLGetPolicyInformationDWORD),
    TT_X(SLGetLicensingStatusInformation),
    TT_X(SLGetApplicationInformation),
    TT_X(SLGetProductSkuInformation),
    TT_X(SLGetSLIDList))

TT_EXPORTS("sppc", licensing_sppc,
    TT_X(SLOpen),
    TT_X(SLClose),
    TT_X(SLGetWindowsInformation),
    TT_X(SLGetWindowsInformationDWORD),
    TT_X(SLGetPolicyInformation),
    TT_X(SLGetPolicyInformationDWORD),
    TT_X(SLGetLicensingStatusInformation),
    TT_X(SLGetApplicationInformation),
    TT_X(SLGetProductSkuInformation),
    TT_X(SLGetSLIDList),
    TT_X(SLPersistApplicationPolicies))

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
    write_ptr(amsiContext, (HAMSICONTEXT)token);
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
    write_ptr(amsiSession, (HAMSISESSION)token);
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
    if (contentName) {
        std::u16string cname;
        if (!read_wstr(contentName, cname)) return E_POINTER;
    }
    if (!amsi_validate(amsiContext, amsiSession)) return E_INVALIDARG;

    write_u32(result, AMSI_RESULT_NOT_DETECTED);
    return S_OK;
}

static WINAPI HRESULT tt_AmsiScanString(HAMSICONTEXT amsiContext, LPCWSTR string, LPCWSTR contentName,
                                        HAMSISESSION amsiSession, AMSI_RESULT *result)
{
    if (!amsiContext || !string || !result) return E_INVALIDARG;
    if (!tt_mem_writable(result, sizeof(AMSI_RESULT))) return E_POINTER;
    std::u16string text;
    if (!read_wstr(string, text)) return E_POINTER;
    if (contentName) {
        std::u16string cname;
        if (!read_wstr(contentName, cname)) return E_POINTER;
    }
    if (!amsi_validate(amsiContext, amsiSession)) return E_INVALIDARG;

    write_u32(result, AMSI_RESULT_NOT_DETECTED);
    return S_OK;
}

static WINAPI HRESULT tt_AmsiNotifyOperation(HAMSICONTEXT amsiContext, void *buffer, ULONG length,
                                             LPCWSTR contentName, AMSI_RESULT *result)
{
    if (!amsiContext || !buffer || !length || !result) return E_INVALIDARG;
    if (!tt_mem_writable(result, sizeof(AMSI_RESULT))) return E_POINTER;
    if (!tt_mem_readable(buffer, length)) return E_POINTER;
    if (contentName) {
        std::u16string cname;
        if (!read_wstr(contentName, cname)) return E_POINTER;
    }
    if (!amsi_validate(amsiContext, nullptr)) return E_INVALIDARG;

    write_u32(result, AMSI_RESULT_NOT_DETECTED);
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

constexpr DWORD WLDP_LOCKDOWN_UNDEFINED            = 0x00000000u;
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
    if (out->szSource) {
        std::u16string src;
        if (!read_wstr(out->szSource, src)) return E_POINTER;
    }
    return S_OK;
}

} /* anonymous namespace */

static WINAPI HRESULT tt_WldpQueryWindowsLockdownMode(WLDP_WINDOWS_LOCKDOWN_MODE *lockdownMode)
{
    if (!lockdownMode) return E_INVALIDARG;
    if (!tt_mem_writable(lockdownMode, sizeof(WLDP_WINDOWS_LOCKDOWN_MODE))) return E_POINTER;
    write_u32(lockdownMode, WLDP_WINDOWS_LOCKDOWN_MODE_UNLOCKED);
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
        write_u32(lockdownState, WLDP_LOCKDOWN_DEFINED_FLAG);
        return S_OK;
    }
    /* Standard Windows 10 behavior when hostInformation is NULL:
     * sets *lockdownState = WLDP_LOCKDOWN_DEFINED_FLAG and returns HRESULT_FROM_NT(STATUS_SUCCESS) (0x10000000). */
    write_u32(lockdownState, WLDP_LOCKDOWN_DEFINED_FLAG);
    return HRESULT_FROM_NT_SUCCESS;
}

static WINAPI HRESULT tt_WldpIsDynamicCodePolicyEnabled(BOOL *isEnabled)
{
    if (!isEnabled) return E_INVALIDARG;
    if (!tt_mem_writable(isEnabled, sizeof(BOOL))) return E_POINTER;
    write_u32(isEnabled, FALSE);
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
    write_u32(isApproved, TRUE);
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
typedef DWORD TAGREF;

constexpr DWORD SDB_MAX_EXES_          = 16;
constexpr DWORD SDB_MAX_LAYERS_        = 8;
constexpr DWORD SDB_MAX_SDBS_          = 16;
constexpr DWORD HID_DATABASE_FULLPATH_ = 0x10000000u;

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
};

pthread_mutex_t sdb_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, SdbEntry> sdb_handles;
uint32_t sdb_next_id = 1;

bool sdb_valid_handle(HSDB hsdb)
{
    if (!hsdb) return false;
    pthread_mutex_lock(&sdb_lock);
    bool ok = sdb_handles.find((uintptr_t)hsdb) != sdb_handles.end();
    pthread_mutex_unlock(&sdb_lock);
    return ok;
}

} /* anonymous namespace */

static WINAPI BOOL tt_ApphelpCheckShellObject(const GUID *clsid, BOOL shim, ULONGLONG *flags)
{
    (void)shim;
    if (!clsid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    GUID g = {};
    if (!read_guid(clsid, &g)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (flags) {
        if (!write_u64(flags, 0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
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
            sdb_handles.emplace(cand, SdbEntry{ flags, std::move(db_path) });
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

    std::u16string exe_path;
    if (!read_wstr(path, exe_path)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (exe_path.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }

    if (module_name) {
        std::u16string mod;
        if (!read_wstr(module_name, mod)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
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
    (void)hsdb;
    (void)trExe;
}

static WINAPI void tt_SdbGetAppPatchDir(HSDB hsdb, WCHAR *path, DWORD size)
{
    if (hsdb && !sdb_valid_handle(hsdb)) return;
    if (!path || !size) return;
    if (!tt_mem_writable(path, (size_t)size * sizeof(WCHAR))) return;
    static const char16_t dir[] = u"C:\\Windows\\AppPatch";
    size_t len = sizeof(dir) / sizeof(dir[0]) - 1;
    size_t copy = len < (size_t)(size - 1) ? len : (size_t)(size - 1);
    if (copy) memcpy(path, dir, copy * sizeof(WCHAR));
    char16_t nul = 0;
    memcpy((uint8_t *)path + copy * sizeof(WCHAR), &nul, sizeof(WCHAR));
}

static WINAPI BOOL tt_ApphelpCheckRunAppEx(HANDLE FileHandle, void *Unk1, void *Unk2, LPCWSTR ApplicationName,
                                           void *Environment, USHORT ExeType, ULONG *Reason,
                                           void **SdbQueryAppCompatData, ULONG *SdbQueryAppCompatDataSize,
                                           void **SxsData, ULONG *SxsDataSize, ULONG *FusionFlags,
                                           ULONG64 *SomeFlag1, ULONG *SomeFlag2)
{
    (void)Unk1; (void)Unk2; (void)Environment; (void)ExeType;
    if (!FileHandle && !ApplicationName) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (FileHandle == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (FileHandle && !is_valid_file_handle(FileHandle)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (ApplicationName) {
        std::u16string app;
        if (!read_wstr(ApplicationName, app)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        if (app.empty() && !FileHandle) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }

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

    if (Reason)                    write_u32(Reason, 0);
    if (SdbQueryAppCompatData)     write_ptr(SdbQueryAppCompatData, nullptr);
    if (SdbQueryAppCompatDataSize) write_u32(SdbQueryAppCompatDataSize, 0);
    if (SxsData)                   write_ptr(SxsData, nullptr);
    if (SxsDataSize)               write_u32(SxsDataSize, 0);
    if (FusionFlags)               write_u32(FusionFlags, 0);
    if (SomeFlag1)                 write_u64(SomeFlag1, 0);
    if (SomeFlag2)                 write_u32(SomeFlag2, 0);
    return TRUE;
}

static WINAPI BOOL tt_ApphelpCheckInstallShieldPackage(void *ptr, LPCWSTR path)
{
    (void)ptr;
    if (path) {
        std::u16string p;
        if (!read_wstr(path, p)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    return TRUE;
}

static WINAPI BOOL tt_ApphelpCheckMsiPackage(void *ptr, LPCWSTR path)
{
    (void)ptr;
    if (path) {
        std::u16string p;
        if (!read_wstr(path, p)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    return TRUE;
}

TT_EXPORTS("apphelp", licensing_apphelp,
    TT_X(ApphelpCheckShellObject),
    TT_X(SdbInitDatabase),
    TT_X(SdbReleaseDatabase),
    TT_X(SdbGetMatchingExe),
    TT_X(SdbReleaseMatchingExe),
    TT_X(SdbGetAppPatchDir),
    TT_X(ApphelpCheckRunAppEx),
    TT_X(ApphelpCheckInstallShieldPackage),
    TT_X(ApphelpCheckMsiPackage))
