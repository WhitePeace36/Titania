/*
 * ntdll PropertySet, Registry Transaction (RXact), and legacy PlugPlay exports
 * (Wave 6, tests/ntdll_wave6_534.c):
 *
 *   propset    PropertyLengthAsVariant, RtlConvertPropertyToVariant, RtlConvertVariantToProperty,
 *              RtlGuidToPropertySetName, RtlPropertySetNameToGuid, RtlCreatePropertySet,
 *              RtlClosePropertySet, RtlFlushPropertySet, RtlQueryPropertySet,
 *              RtlSetPropertySetClassId, RtlSetPropertyClassId, RtlSetProperties,
 *              RtlQueryProperties, RtlEnumerateProperties, RtlSetPropertyNames,
 *              RtlQueryPropertyNames
 *   rxact      RtlInitializeRXact, RtlStartRXact, RtlAddActionToRXact,
 *              RtlAddAttributeActionToRXact, RtlApplyRXact, RtlApplyRXactNoFlush, RtlAbortRXact
 *   plugplay   NtGetPlugPlayEvent, ZwGetPlugPlayEvent
 */
#include "titania.h"
#include "com.h"
#include <algorithm>
#include <map>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

/* Named namespace for COM-like allocator interface (never anonymous, prevents GCC IPA devirt). */
namespace tt_ntdll_propset {

struct PMemoryAllocator_ {
    virtual void *WINAPI Allocate(ULONG cbSize) = 0;
    virtual void  WINAPI Free(void *pv) = 0;
};

struct SERIALIZEDPROPERTYVALUE_ {
    DWORD dwType;
    BYTE rgb[1];
};
static_assert(offsetof(SERIALIZEDPROPERTYVALUE_, dwType) == 0, "SPV.dwType");
static_assert(offsetof(SERIALIZEDPROPERTYVALUE_, rgb) == 4, "SPV.rgb");

struct PROPVARIANT_ {
    USHORT vt, r1, r2, r3;
    union {
        char cVal;
        BYTE bVal;
        short iVal;
        USHORT uiVal;
        LONG lVal;
        ULONG ulVal;
        alignas(8) int64_t hVal;
        alignas(8) uint64_t uhVal;
        float fltVal;
        alignas(8) double dblVal;
        char *pszVal;
        WCHAR *pwszVal;
        GUID *puuid;
        struct { ULONG cb; BYTE *p; } blob;
    };
};
static_assert(offsetof(PROPVARIANT_, hVal) == 8, "PROPVARIANT.hVal offset");
static_assert(sizeof(PROPVARIANT_) == (TT_64 ? 24 : 16), "PROPVARIANT size");

struct PROPSPEC_ {
    ULONG ulKind;
    union {
        ULONG propid;
        WCHAR *lpwstr;
    };
};
static_assert(sizeof(PROPSPEC_) == (TT_64 ? 16 : 8), "PROPSPEC size");

struct STATPROPSTG_ {
    WCHAR *lpwstrName;
    ULONG propid;
    USHORT vt;
};
static_assert(sizeof(STATPROPSTG_) == (TT_64 ? 16 : 12), "STATPROPSTG size");

struct FILETIME_ {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};
static_assert(sizeof(FILETIME_) == 8, "FILETIME size");

struct STATPROPSETSTG_ {
    GUID fmtid;
    GUID clsid;
    DWORD grfFlags;
    FILETIME_ mtime;
    FILETIME_ ctime;
    FILETIME_ atime;
    DWORD dwOSVersion;
};
static_assert(sizeof(STATPROPSETSTG_) == 0x40, "STATPROPSETSTG size");

/* Exact Windows _RTL_RXACT_LOG and _RTL_RXACT_CONTEXT ABI layouts */
struct RTL_RXACT_LOG_ {
    ULONG OperationCount;
    ULONG LogSize;
    ULONG LogSizeInUse;
};
static_assert(sizeof(RTL_RXACT_LOG_) == 12, "RTL_RXACT_LOG size");

struct RTL_RXACT_CONTEXT_ {
    HANDLE RootRegistryKey;             /* +0x00 (x86 & x64) */
    HANDLE RXactKey;                    /* +0x04 (x86) / +0x08 (x64) */
    BOOLEAN HandlesValid;               /* +0x08 (x86) / +0x10 (x64) */
    RTL_RXACT_LOG_ *RXactLog;           /* +0x0C (x86) / +0x18 (x64) */
    ULONG KeyCount;                     /* +0x10 (x86) / +0x20 (x64) */
    HANDLE *KeyHandles;                 /* +0x14 (x86) / +0x28 (x64) */
};
static_assert(offsetof(RTL_RXACT_CONTEXT_, RXactKey) == (TT_64 ? 0x08 : 0x04), "RTL_RXACT_CONTEXT.RXactKey");
static_assert(offsetof(RTL_RXACT_CONTEXT_, HandlesValid) == (TT_64 ? 0x10 : 0x08), "RTL_RXACT_CONTEXT.HandlesValid");
static_assert(offsetof(RTL_RXACT_CONTEXT_, RXactLog) == (TT_64 ? 0x18 : 0x0C), "RTL_RXACT_CONTEXT.RXactLog");
static_assert(offsetof(RTL_RXACT_CONTEXT_, KeyCount) == (TT_64 ? 0x20 : 0x10), "RTL_RXACT_CONTEXT.KeyCount");
static_assert(offsetof(RTL_RXACT_CONTEXT_, KeyHandles) == (TT_64 ? 0x28 : 0x14), "RTL_RXACT_CONTEXT.KeyHandles");
static_assert(sizeof(RTL_RXACT_CONTEXT_) == (TT_64 ? 0x30 : 0x18), "RTL_RXACT_CONTEXT size");

struct OBJECT_ATTRIBUTES_ {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
};
static_assert(sizeof(OBJECT_ATTRIBUTES_) == (TT_64 ? 0x30 : 0x18), "OBJECT_ATTRIBUTES size");

} // namespace tt_ntdll_propset

using namespace tt_ntdll_propset;

namespace {

constexpr NTSTATUS ST_SUCCESS                 = 0;
constexpr NTSTATUS ST_RXACT_STATE_CREATED     = (NTSTATUS)0x4000000A;
constexpr NTSTATUS ST_NOT_IMPLEMENTED         = (NTSTATUS)0xC0000002;
constexpr NTSTATUS ST_ACCESS_VIOLATION        = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_HANDLE          = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_INVALID_PARAMETER       = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_NO_MEMORY               = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL        = (NTSTATUS)0xC0000023;
constexpr NTSTATUS ST_RXACT_INVALID_STATE     = (NTSTATUS)0xC000011B;
constexpr NTSTATUS ST_NOT_SUPPORTED           = (NTSTATUS)0xC00000BB;

constexpr ULONG PRSPEC_LPWSTR_ = 0;
constexpr ULONG PRSPEC_PROPID_ = 1;
constexpr ULONG PID_FIRST_USABLE_ = 2;

enum : USHORT {
    VT_EMPTY_ = 0, VT_NULL_ = 1, VT_I2_ = 2, VT_I4_ = 3, VT_R4_ = 4, VT_R8_ = 5,
    VT_CY_ = 6, VT_DATE_ = 7, VT_BSTR_ = 8, VT_ERROR_ = 10, VT_BOOL_ = 11,
    VT_I1_ = 16, VT_UI1_ = 17, VT_UI2_ = 18, VT_UI4_ = 19, VT_I8_ = 20, VT_UI8_ = 21,
    VT_INT_ = 22, VT_UINT_ = 23, VT_LPSTR_ = 30, VT_LPWSTR_ = 31, VT_FILETIME_ = 64,
    VT_BLOB_ = 65, VT_CLSID_ = 72
};

enum RXACT_OP_ : ULONG {
    RXACT_OP_DELETE = 1,
    RXACT_OP_SET_VALUE = 2,
    RXACT_OP_DELETE_ATTR = 3,
    RXACT_OP_SET_ATTR = 4,
};

TT_GUID(FMTID_SummaryInfo_,    0xF29F85E0, 0x4FF9, 0x1068, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9);
TT_GUID(FMTID_DocSummaryInfo_, 0xD5CDD502, 0x2E9C, 0x101B, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE);
TT_GUID(FMTID_UserDefined_,    0xD5CDD505, 0x2E9C, 0x101B, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE);

const char PROP_B32[] = "abcdefghijklmnopqrstuvwxyz012345";
const WCHAR SUMMARY_NAME[] = { 5, 'S','u','m','m','a','r','y','I','n','f','o','r','m','a','t','i','o','n', 0 };
const WCHAR DOCSUM_NAME[]  = { 5, 'D','o','c','u','m','e','n','t','S','u','m','m','a','r','y','I','n','f','o','r','m','a','t','i','o','n', 0 };

constexpr size_t MAX_PROP_BYTES = 16u << 20;
constexpr size_t MAX_PROP_WCHARS = 8u << 20;
constexpr ULONG  MAX_PROP_BATCH = 65536u;

#define API(var, dll, name, ...) \
    typedef __VA_ARGS__; \
    static void *var##_slot_ = nullptr; \
    name##_t var = (name##_t)tt_cached_builtin(&var##_slot_, dll, #name)

inline bool guid_eq(const GUID &a, const GUID &b) { return memcmp(&a, &b, sizeof(GUID)) == 0; }

inline WCHAR ascii_lower(WCHAR c) { return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + 32) : c; }

bool wcs_ieq_n(const WCHAR *a, size_t n, const WCHAR *lit)
{
    size_t i = 0;
    for (; lit[i] != 0; i++) {
        if (i >= n) return false;
        if (ascii_lower(a[i]) != ascii_lower(lit[i])) return false;
    }
    return i == n;
}

std::u16string to_lower_u16(const std::u16string &s)
{
    std::u16string r = s;
    for (char16_t &c : r) {
        if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
    }
    return r;
}

void *pma_alloc(PMemoryAllocator_ *pma, ULONG cb)
{
    if (!cb) cb = 1;
    if (pma) {
        NTSTATUS pst = 0;
        void *vtbl = nullptr;
        void *alloc_fn = nullptr;
        if (!tt_probe_read_val((void *const *)pma, &vtbl, &pst) || !vtbl ||
            !tt_probe_read_val((void *const *)vtbl, &alloc_fn, &pst) || !alloc_fn)
            return nullptr;
        tt::AppCall app;
        return pma->Allocate(cb);
    }
    return tt_heap_alloc(cb, true);
}

/* Safely probe a guest VT_BSTR (4-byte byte-length prefix at bstr - 4 plus UTF-16 payload). */
bool probe_bstr_wlen(const WCHAR *bstr, UINT *out_wlen)
{
    if (!bstr || (uintptr_t)bstr < 4u) return false;
    NTSTATUS pst = 0;
    UINT byte_len = 0;
    if (!tt_probe_read_val(reinterpret_cast<const UINT *>(reinterpret_cast<const BYTE *>(bstr) - 4u),
                           &byte_len, &pst))
        return false;
    UINT wlen = byte_len / 2u;
    if (wlen > MAX_PROP_WCHARS) return false;
    if (wlen > 0 && !tt_probe_read_range(bstr, (size_t)wlen * sizeof(WCHAR), &pst))
        return false;
    *out_wlen = wlen;
    return true;
}

void pv_free_owned(PROPVARIANT_ &v)
{
    switch (v.vt) {
    case VT_LPSTR_:  if (v.pszVal) tt_heap_free(v.pszVal); break;
    case VT_LPWSTR_: if (v.pwszVal) tt_heap_free(v.pwszVal); break;
    case VT_BLOB_:   if (v.blob.p) tt_heap_free(v.blob.p); break;
    case VT_CLSID_:  if (v.puuid) tt_heap_free(v.puuid); break;
    case VT_BSTR_:
        if (v.pwszVal) {
            API(sfs, "oleaut32", SysFreeString, void (WINAPI *SysFreeString_t)(WCHAR *));
            if (sfs) sfs(v.pwszVal);
        }
        break;
    default: break;
    }
    memset(&v, 0, sizeof(v));
}

bool pv_clone(const PROPVARIANT_ &src, PROPVARIANT_ &dst)
{
    memset(&dst, 0, sizeof(dst));
    dst.vt = src.vt;
    NTSTATUS pst = 0;
    switch (src.vt) {
    case VT_EMPTY_: case VT_NULL_: return true;
    case VT_I1_: case VT_UI1_: dst.bVal = src.bVal; return true;
    case VT_I2_: case VT_UI2_: case VT_BOOL_: dst.iVal = src.iVal; return true;
    case VT_I4_: case VT_UI4_: case VT_R4_: case VT_ERROR_: case VT_INT_: case VT_UINT_:
        dst.lVal = src.lVal; return true;
    case VT_I8_: case VT_UI8_: case VT_R8_: case VT_CY_: case VT_DATE_: case VT_FILETIME_:
        dst.uhVal = src.uhVal; return true;
    case VT_CLSID_: {
        if (!src.puuid) return true;
        GUID g = {};
        if (!tt_probe_read_val(src.puuid, &g, &pst)) return false;
        auto *p = static_cast<GUID *>(tt_heap_alloc(sizeof(GUID), false));
        if (!p) return false;
        memcpy(p, &g, sizeof(GUID));
        dst.puuid = p;
        return true;
    }
    case VT_LPSTR_: {
        if (!src.pszVal) return true;
        size_t len = 0;
        if (!tt_safe_cstrnlen(src.pszVal, MAX_PROP_BYTES, &len)) return false;
        auto *p = static_cast<char *>(tt_heap_alloc(len + 1, false));
        if (!p) return false;
        memcpy(p, src.pszVal, len);
        p[len] = '\0';
        dst.pszVal = p;
        return true;
    }
    case VT_LPWSTR_: {
        if (!src.pwszVal) return true;
        size_t len = 0;
        if (!tt_safe_wcsnlen(src.pwszVal, MAX_PROP_WCHARS, &len)) return false;
        auto *p = static_cast<WCHAR *>(tt_heap_alloc((len + 1) * sizeof(WCHAR), false));
        if (!p) return false;
        memcpy(p, src.pwszVal, len * sizeof(WCHAR));
        p[len] = 0;
        dst.pwszVal = p;
        return true;
    }
    case VT_BLOB_: {
        if (src.blob.cb > MAX_PROP_BYTES) return false;
        dst.blob.cb = src.blob.cb;
        if (src.blob.cb == 0) return true;
        if (!src.blob.p || !tt_probe_read_range(src.blob.p, src.blob.cb, &pst)) return false;
        auto *p = static_cast<BYTE *>(tt_heap_alloc(src.blob.cb, false));
        if (!p) return false;
        memcpy(p, src.blob.p, src.blob.cb);
        dst.blob.p = p;
        return true;
    }
    case VT_BSTR_: {
        if (!src.pwszVal) return true;
        UINT n = 0;
        if (!probe_bstr_wlen(src.pwszVal, &n)) return false;
        API(salloc, "oleaut32", SysAllocStringLen, WCHAR *(WINAPI *SysAllocStringLen_t)(const WCHAR *, UINT));
        if (!salloc) return false;
        dst.pwszVal = salloc(src.pwszVal, n);
        return dst.pwszVal != nullptr;
    }
    default:
        /* Preserve scalar bytes for unknown simple types without aliasing caller pointers. */
        dst.uhVal = src.uhVal;
        return true;
    }
}

/* ================================================================== In-memory NTPROP handle store */

struct NtPropSetObj {
    GUID fmtid = {};
    GUID clsid = {};
    ULONG flags = 0;
    ULONG codepage = 1200;
    ULONG locale_id = 0;
    FILETIME_ ctime = {};
    FILETIME_ mtime = {};
    FILETIME_ atime = {};
    std::map<ULONG, PROPVARIANT_> props;
    std::map<ULONG, std::u16string> names;

    ~NtPropSetObj()
    {
        for (auto &kv : props) pv_free_owned(kv.second);
    }

    ULONG find_name_id(const std::u16string &name) const
    {
        std::u16string key = to_lower_u16(name);
        for (const auto &kv : names) {
            if (to_lower_u16(kv.second) == key) return kv.first;
        }
        return 0;
    }

    ULONG alloc_propid(ULONG first_hint) const
    {
        ULONG id = first_hint >= PID_FIRST_USABLE_ ? first_hint : PID_FIRST_USABLE_;
        while (props.count(id) || names.count(id)) {
            if (id == 0x7FFFFFFFu) return 0;
            id++;
        }
        return id;
    }
};

pthread_mutex_t g_propset_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<NtPropSetObj *> g_propsets;

NtPropSetObj *lookup_propset_locked(void *np)
{
    auto *p = static_cast<NtPropSetObj *>(np);
    return (p && g_propsets.count(p)) ? p : nullptr;
}

/* ================================================================== RXact transaction state store */

struct RxactAction {
    ULONG op = 0;
    std::u16string subkey;
    HANDLE key_handle = nullptr;
    std::u16string value_name;
    ULONG value_type = 0;
    std::vector<BYTE> value_data;
};

struct RxactState {
    RTL_RXACT_CONTEXT_ *ctx = nullptr;
    bool in_tx = false;
    RTL_RXACT_LOG_ *owned_log = nullptr;
    std::vector<RxactAction> actions;
};

pthread_mutex_t g_rxact_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<RTL_RXACT_CONTEXT_ *, RxactState> g_rxacts;

} // namespace

/* ================================================================== PropertySet: GUID <-> Name */

static WINAPI ULONG tt_RtlGuidToPropertySetName(const GUID *pguid, WCHAR *oszName)
{
    NTSTATUS pst = 0;
    if (!pguid || !oszName) return 0;
    GUID g = {};
    if (!tt_probe_read_val(pguid, &g, &pst)) return 0;

    if (guid_eq(g, FMTID_SummaryInfo_)) {
        constexpr ULONG len = 19; /* L"\005SummaryInformation" */
        if (!tt_probe_write_range(oszName, (len + 1) * sizeof(WCHAR), &pst)) return 0;
        memcpy(oszName, SUMMARY_NAME, (len + 1) * sizeof(WCHAR));
        return len;
    }
    if (guid_eq(g, FMTID_DocSummaryInfo_) || guid_eq(g, FMTID_UserDefined_)) {
        constexpr ULONG len = 27; /* L"\005DocumentSummaryInformation" */
        if (!tt_probe_write_range(oszName, (len + 1) * sizeof(WCHAR), &pst)) return 0;
        memcpy(oszName, DOCSUM_NAME, (len + 1) * sizeof(WCHAR));
        return len;
    }

    constexpr ULONG len = 27; /* 1 prefix + 26 base32 chars */
    if (!tt_probe_write_range(oszName, (len + 1) * sizeof(WCHAR), &pst)) return 0;

    WCHAR out[28] = {};
    out[0] = 5;
    const BYTE *b = reinterpret_cast<const BYTE *>(&g);
    int idx = 1;
    for (int bit = 0; bit < 128; bit += 5) {
        unsigned v = 0;
        for (int k = 0; k < 5 && bit + k < 128; k++)
            v |= ((b[(bit + k) / 8] >> ((bit + k) % 8)) & 1u) << k;
        WCHAR c = (WCHAR)PROP_B32[v];
        if (!(bit % 8) && c >= 'a' && c <= 'z') c = (WCHAR)(c - 32);
        out[idx++] = c;
    }
    out[27] = 0;
    memcpy(oszName, out, sizeof(out));
    return len;
}

static WINAPI NTSTATUS tt_RtlPropertySetNameToGuid(ULONG cwcName, const WCHAR *oszName, GUID *pguid)
{
    NTSTATUS pst = 0;
    if (!oszName || !pguid) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(pguid, sizeof(GUID), &pst)) return pst;
    if (cwcName == 0 || cwcName > 256) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(oszName, (size_t)cwcName * sizeof(WCHAR), &pst)) return pst;

    if (wcs_ieq_n(oszName, cwcName, SUMMARY_NAME)) {
        memcpy(pguid, &FMTID_SummaryInfo_, sizeof(GUID));
        return ST_SUCCESS;
    }
    if (wcs_ieq_n(oszName, cwcName, DOCSUM_NAME)) {
        memcpy(pguid, &FMTID_DocSummaryInfo_, sizeof(GUID));
        return ST_SUCCESS;
    }
    if (cwcName != 27 || oszName[0] != 5) return ST_INVALID_PARAMETER;

    BYTE b[17] = {};
    for (int i = 0; i < 26; i++) {
        WCHAR c = ascii_lower(oszName[1 + i]);
        const char *p = (c > 0 && c < 0x80) ? strchr(PROP_B32, (char)c) : nullptr;
        if (!p) return ST_INVALID_PARAMETER;
        unsigned v = (unsigned)(p - PROP_B32);
        for (int k = 0; k < 5; k++) {
            int bit = i * 5 + k;
            if (bit < 136 && ((v >> k) & 1u)) b[bit / 8] |= (BYTE)(1u << (bit % 8));
        }
    }
    memcpy(pguid, b, sizeof(GUID));
    return ST_SUCCESS;
}

/* ================================================================== PropertySet: Serialization */

static WINAPI ULONG tt_PropertyLengthAsVariant(const SERIALIZEDPROPERTYVALUE_ *pProp, ULONG cbProp,
                                               USHORT CodePage, BYTE bReserved)
{
    (void)CodePage;
    (void)bReserved;
    NTSTATUS pst = 0;
    if (!pProp || cbProp < 4) return 0;
    if (!tt_probe_read_range(pProp, cbProp, &pst)) return 0;

    DWORD dwType = 0;
    memcpy(&dwType, &pProp->dwType, 4);
    USHORT vt = (USHORT)(dwType & 0xFFFFu);
    const BYTE *d = pProp->rgb;
    ULONG rem = cbProp - 4u;
    ULONG base = (ULONG)sizeof(PROPVARIANT_);

    switch (vt) {
    case VT_EMPTY_: case VT_NULL_:
        return base;
    case VT_I1_: case VT_UI1_:
        return rem >= 1 ? base : 0;
    case VT_I2_: case VT_UI2_: case VT_BOOL_:
        return rem >= 2 ? base : 0;
    case VT_I4_: case VT_UI4_: case VT_R4_: case VT_ERROR_: case VT_INT_: case VT_UINT_:
        return rem >= 4 ? base : 0;
    case VT_I8_: case VT_UI8_: case VT_R8_: case VT_CY_: case VT_DATE_: case VT_FILETIME_:
        return rem >= 8 ? base : 0;
    case VT_CLSID_:
        return rem >= sizeof(GUID) ? base + (ULONG)sizeof(GUID) : 0;
    case VT_LPSTR_:
    case VT_BLOB_:
    case VT_BSTR_: {
        if (rem < 4) return 0;
        DWORD n = 0;
        memcpy(&n, d, 4);
        if (n > rem - 4u || n > MAX_PROP_BYTES) return 0;
        uint64_t total = (uint64_t)base + (uint64_t)n;
        return total <= 0x7FFFFFFFull ? (ULONG)total : 0;
    }
    case VT_LPWSTR_: {
        if (rem < 4) return 0;
        DWORD n = 0;
        memcpy(&n, d, 4);
        if (n > MAX_PROP_WCHARS || (uint64_t)n * 2ull > (uint64_t)(rem - 4u)) return 0;
        uint64_t total = (uint64_t)base + (uint64_t)n * 2ull;
        return total <= 0x7FFFFFFFull ? (ULONG)total : 0;
    }
    default:
        return 0;
    }
}

static WINAPI BOOLEAN tt_RtlConvertPropertyToVariant(const SERIALIZEDPROPERTYVALUE_ *pProp, USHORT CodePage,
                                                     PROPVARIANT_ *pvar, PMemoryAllocator_ *pma)
{
    NTSTATUS pst = 0;
    if (!pProp || !pvar) return FALSE;
    if (!tt_probe_read_range(pProp, 4, &pst)) return FALSE;
    if (!tt_probe_write_range(pvar, sizeof(*pvar), &pst)) return FALSE;

    memset(pvar, 0, sizeof(*pvar));
    DWORD dwType = 0;
    memcpy(&dwType, &pProp->dwType, 4);
    pvar->vt = (USHORT)(dwType & 0xFFFFu);
    const BYTE *d = pProp->rgb;

    switch (pvar->vt) {
    case VT_EMPTY_: case VT_NULL_:
        return TRUE;
    case VT_I1_: case VT_UI1_:
        if (!tt_probe_read_range(d, 1, &pst)) { pvar->vt = VT_EMPTY_; return FALSE; }
        pvar->bVal = d[0];
        return TRUE;
    case VT_I2_: case VT_UI2_: case VT_BOOL_:
        if (!tt_probe_read_range(d, 2, &pst)) { pvar->vt = VT_EMPTY_; return FALSE; }
        memcpy(&pvar->iVal, d, 2);
        return TRUE;
    case VT_I4_: case VT_UI4_: case VT_R4_: case VT_ERROR_: case VT_INT_: case VT_UINT_:
        if (!tt_probe_read_range(d, 4, &pst)) { pvar->vt = VT_EMPTY_; return FALSE; }
        memcpy(&pvar->lVal, d, 4);
        return TRUE;
    case VT_I8_: case VT_UI8_: case VT_R8_: case VT_CY_: case VT_DATE_: case VT_FILETIME_:
        if (!tt_probe_read_range(d, 8, &pst)) { pvar->vt = VT_EMPTY_; return FALSE; }
        memcpy(&pvar->uhVal, d, 8);
        return TRUE;
    case VT_CLSID_: {
        if (!tt_probe_read_range(d, sizeof(GUID), &pst)) { pvar->vt = VT_EMPTY_; return FALSE; }
        auto *g = static_cast<GUID *>(pma_alloc(pma, sizeof(GUID)));
        if (!g) { pvar->vt = VT_EMPTY_; return FALSE; }
        memcpy(g, d, sizeof(GUID));
        pvar->puuid = g;
        return TRUE;
    }
    case VT_LPSTR_: {
        if (!tt_probe_read_range(d, 4, &pst)) { pvar->vt = VT_EMPTY_; return FALSE; }
        DWORD n = 0;
        memcpy(&n, d, 4);
        if (n > MAX_PROP_BYTES || (n && !tt_probe_read_range(d + 4, n, &pst))) {
            pvar->vt = VT_EMPTY_;
            return FALSE;
        }
        auto *s = static_cast<char *>(pma_alloc(pma, n ? n : 1));
        if (!s) { pvar->vt = VT_EMPTY_; return FALSE; }
        if (n) memcpy(s, d + 4, n);
        s[n ? n - 1 : 0] = '\0';
        pvar->pszVal = s;
        return TRUE;
    }
    case VT_LPWSTR_: {
        if (!tt_probe_read_range(d, 4, &pst)) { pvar->vt = VT_EMPTY_; return FALSE; }
        DWORD n = 0;
        memcpy(&n, d, 4);
        if (n > MAX_PROP_WCHARS || (n && !tt_probe_read_range(d + 4, (size_t)n * sizeof(WCHAR), &pst))) {
            pvar->vt = VT_EMPTY_;
            return FALSE;
        }
        auto *s = static_cast<WCHAR *>(pma_alloc(pma, (n ? n : 1) * (ULONG)sizeof(WCHAR)));
        if (!s) { pvar->vt = VT_EMPTY_; return FALSE; }
        if (n) memcpy(s, d + 4, (size_t)n * sizeof(WCHAR));
        s[n ? n - 1 : 0] = 0;
        pvar->pwszVal = s;
        return TRUE;
    }
    case VT_BLOB_: {
        if (!tt_probe_read_range(d, 4, &pst)) { pvar->vt = VT_EMPTY_; return FALSE; }
        DWORD n = 0;
        memcpy(&n, d, 4);
        if (n > MAX_PROP_BYTES || (n && !tt_probe_read_range(d + 4, n, &pst))) {
            pvar->vt = VT_EMPTY_;
            return FALSE;
        }
        BYTE *b = n ? static_cast<BYTE *>(pma_alloc(pma, n)) : nullptr;
        if (n && !b) { pvar->vt = VT_EMPTY_; return FALSE; }
        if (n) memcpy(b, d + 4, n);
        pvar->blob.cb = n;
        pvar->blob.p = b;
        return TRUE;
    }
    case VT_BSTR_: {
        if (!tt_probe_read_range(d, 4, &pst)) { pvar->vt = VT_EMPTY_; return FALSE; }
        DWORD n = 0;
        memcpy(&n, d, 4);
        if (n > MAX_PROP_BYTES || (n && !tt_probe_read_range(d + 4, n, &pst))) {
            pvar->vt = VT_EMPTY_;
            return FALSE;
        }
        API(salloc, "oleaut32", SysAllocStringLen, WCHAR *(WINAPI *SysAllocStringLen_t)(const WCHAR *, UINT));
        if (!salloc) { pvar->vt = VT_EMPTY_; return FALSE; }
        if (n == 0) {
            pvar->pwszVal = nullptr;
            return TRUE;
        }
        if (CodePage == 1200) {
            UINT wlen = n / 2u;
            const auto *ws = reinterpret_cast<const WCHAR *>(d + 4);
            if (wlen > 0 && ws[wlen - 1] == 0) wlen--;
            pvar->pwszVal = salloc(ws, wlen);
            if (!pvar->pwszVal) { pvar->vt = VT_EMPTY_; return FALSE; }
            return TRUE;
        }
        UINT cp = CodePage ? (UINT)CodePage : 0u;
        int slen = (int)n;
        if (slen > 0 && d[4 + slen - 1] == 0) slen--;
        if (slen == 0) {
            WCHAR empty = 0;
            pvar->pwszVal = salloc(&empty, 0);
            if (!pvar->pwszVal) { pvar->vt = VT_EMPTY_; return FALSE; }
            return TRUE;
        }
        API(mb2wc, "kernel32", MultiByteToWideChar, int (WINAPI *MultiByteToWideChar_t)(UINT, DWORD, const char *, int, WCHAR *, int));
        if (!mb2wc) { pvar->vt = VT_EMPTY_; return FALSE; }
        int wn = mb2wc(cp, 0, reinterpret_cast<const char *>(d + 4), slen, nullptr, 0);
        if (wn <= 0) { pvar->vt = VT_EMPTY_; return FALSE; }
        std::vector<WCHAR> tmp((size_t)wn + 1, 0);
        if (mb2wc(cp, 0, reinterpret_cast<const char *>(d + 4), slen, tmp.data(), wn) <= 0) {
            pvar->vt = VT_EMPTY_;
            return FALSE;
        }
        pvar->pwszVal = salloc(tmp.data(), (UINT)wn);
        if (!pvar->pwszVal) { pvar->vt = VT_EMPTY_; return FALSE; }
        return TRUE;
    }
    default:
        pvar->vt = VT_EMPTY_;
        return FALSE;
    }
}

static WINAPI SERIALIZEDPROPERTYVALUE_ *tt_RtlConvertVariantToProperty(
    const PROPVARIANT_ *pvar, USHORT CodePage, SERIALIZEDPROPERTYVALUE_ *pprop,
    ULONG *pcb, ULONG pid, BOOLEAN fReserved, ULONG *pcIndirect)
{
    (void)pid;
    (void)fReserved;
    NTSTATUS pst = 0;
    if (!pvar || !pcb) return nullptr;
    if (!tt_probe_write_range(pcb, sizeof(ULONG), &pst)) return nullptr;
    if (pcIndirect && !tt_probe_write_range(pcIndirect, sizeof(ULONG), &pst)) return nullptr;

    PROPVARIANT_ v = {};
    if (!tt_probe_read_val(pvar, &v, &pst)) return nullptr;

    uint64_t need = 4; /* dwType */
    size_t str_len = 0;
    std::vector<char> bstr_mb;
    UINT bstr_wlen = 0;

    switch (v.vt) {
    case VT_EMPTY_: case VT_NULL_: break;
    case VT_I1_: case VT_UI1_:
    case VT_I2_: case VT_UI2_: case VT_BOOL_:
    case VT_I4_: case VT_UI4_: case VT_R4_: case VT_ERROR_: case VT_INT_: case VT_UINT_:
        need += 4;
        break;
    case VT_I8_: case VT_UI8_: case VT_R8_: case VT_CY_: case VT_DATE_: case VT_FILETIME_:
        need += 8;
        break;
    case VT_CLSID_:
        if (!v.puuid || !tt_probe_read_range(v.puuid, sizeof(GUID), &pst)) return nullptr;
        need += sizeof(GUID);
        break;
    case VT_LPSTR_: {
        if (v.pszVal) {
            if (!tt_safe_cstrnlen(v.pszVal, MAX_PROP_BYTES, &str_len)) return nullptr;
            uint64_t n = (uint64_t)str_len + 1ull;
            need += 4ull + ((n + 3ull) & ~3ull);
        } else {
            need += 4ull;
        }
        break;
    }
    case VT_LPWSTR_: {
        if (v.pwszVal) {
            if (!tt_safe_wcsnlen(v.pwszVal, MAX_PROP_WCHARS, &str_len)) return nullptr;
            uint64_t n = (uint64_t)str_len + 1ull;
            need += 4ull + (((n * 2ull) + 3ull) & ~3ull);
        } else {
            need += 4ull;
        }
        break;
    }
    case VT_BLOB_: {
        if (v.blob.cb > MAX_PROP_BYTES) return nullptr;
        if (v.blob.cb > 0 && (!v.blob.p || !tt_probe_read_range(v.blob.p, v.blob.cb, &pst))) return nullptr;
        need += 4ull + (((uint64_t)v.blob.cb + 3ull) & ~3ull);
        break;
    }
    case VT_BSTR_: {
        if (v.pwszVal) {
            if (!probe_bstr_wlen(v.pwszVal, &bstr_wlen)) return nullptr;
            if (CodePage == 1200) {
                uint64_t bytes = ((uint64_t)bstr_wlen + 1ull) * 2ull;
                need += 4ull + ((bytes + 3ull) & ~3ull);
            } else {
                UINT cp = CodePage ? (UINT)CodePage : 0u;
                API(wc2mb, "kernel32", WideCharToMultiByte,
                    int (WINAPI *WideCharToMultiByte_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *));
                if (!wc2mb) return nullptr;
                int mb = bstr_wlen ? wc2mb(cp, 0, v.pwszVal, (int)bstr_wlen, nullptr, 0, nullptr, nullptr) : 0;
                if (bstr_wlen && mb <= 0) return nullptr;
                bstr_mb.assign((size_t)mb + 1, 0);
                if (mb > 0) wc2mb(cp, 0, v.pwszVal, (int)bstr_wlen, bstr_mb.data(), mb, nullptr, nullptr);
                uint64_t bytes = (uint64_t)bstr_mb.size();
                if (bytes > MAX_PROP_BYTES) return nullptr;
                need += 4ull + ((bytes + 3ull) & ~3ull);
            }
        } else {
            need += 4ull;
        }
        break;
    }
    default:
        return nullptr;
    }

    if (need > 0x7FFFFFFFull) return nullptr;
    ULONG cur_cb = 0;
    memcpy(&cur_cb, pcb, sizeof(cur_cb));
    ULONG req_cb = (ULONG)need;
    if (!pprop || cur_cb < req_cb) {
        memcpy(pcb, &req_cb, sizeof(req_cb));
        return nullptr;
    }
    if (!tt_probe_write_range(pprop, req_cb, &pst)) return nullptr;

    memcpy(pcb, &req_cb, sizeof(req_cb));
    memset(pprop, 0, req_cb);
    pprop->dwType = v.vt;
    BYTE *d = pprop->rgb;

    switch (v.vt) {
    case VT_EMPTY_: case VT_NULL_: break;
    case VT_I1_: case VT_UI1_: d[0] = v.bVal; break;
    case VT_I2_: case VT_UI2_: case VT_BOOL_: memcpy(d, &v.iVal, 2); break;
    case VT_I4_: case VT_UI4_: case VT_R4_: case VT_ERROR_: case VT_INT_: case VT_UINT_: memcpy(d, &v.lVal, 4); break;
    case VT_I8_: case VT_UI8_: case VT_R8_: case VT_CY_: case VT_DATE_: case VT_FILETIME_: memcpy(d, &v.uhVal, 8); break;
    case VT_CLSID_: memcpy(d, v.puuid, sizeof(GUID)); break;
    case VT_LPSTR_: {
        DWORD n = v.pszVal ? (DWORD)(str_len + 1) : 0;
        memcpy(d, &n, 4);
        if (n) {
            memcpy(d + 4, v.pszVal, str_len);
            d[4 + str_len] = '\0';
        }
        break;
    }
    case VT_LPWSTR_: {
        DWORD n = v.pwszVal ? (DWORD)(str_len + 1) : 0;
        memcpy(d, &n, 4);
        if (n) {
            memcpy(d + 4, v.pwszVal, str_len * sizeof(WCHAR));
            WCHAR nul = 0;
            memcpy(d + 4 + str_len * sizeof(WCHAR), &nul, sizeof(WCHAR));
        }
        break;
    }
    case VT_BLOB_: {
        DWORD n = v.blob.cb;
        memcpy(d, &n, 4);
        if (n) memcpy(d + 4, v.blob.p, n);
        break;
    }
    case VT_BSTR_: {
        if (!v.pwszVal) {
            DWORD n = 0;
            memcpy(d, &n, 4);
        } else if (CodePage == 1200) {
            DWORD bytes = (bstr_wlen + 1u) * 2u;
            memcpy(d, &bytes, 4);
            if (bstr_wlen) memcpy(d + 4, v.pwszVal, (size_t)bstr_wlen * sizeof(WCHAR));
            WCHAR nul = 0;
            memcpy(d + 4 + (size_t)bstr_wlen * sizeof(WCHAR), &nul, sizeof(WCHAR));
        } else {
            DWORD bytes = (DWORD)bstr_mb.size();
            memcpy(d, &bytes, 4);
            if (bytes) memcpy(d + 4, bstr_mb.data(), bytes);
        }
        break;
    }
    default: break;
    }

    return reinterpret_cast<SERIALIZEDPROPERTYVALUE_ *>(reinterpret_cast<BYTE *>(pprop) + req_cb);
}

/* ================================================================== PropertySet: NTPROP handle API */

static WINAPI NTSTATUS tt_RtlCreatePropertySet(void *ms, USHORT Flags, const GUID *pguid, const GUID *pclsid,
                                               void *pfnMappedStream, ULONG ulOpenMode, ULONG ulCodePage,
                                               ULONG ulLocaleId, void **pnp)
{
    (void)ms;
    (void)pfnMappedStream;
    (void)ulOpenMode;
    NTSTATUS pst = 0;
    if (!pnp) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(pnp, sizeof(void *), &pst)) return pst;
    void *nil = nullptr;
    memcpy(pnp, &nil, sizeof(nil));

    GUID fmtid = {};
    if (pguid) {
        if (!tt_probe_read_val(pguid, &fmtid, &pst)) return pst;
    }
    GUID clsid = {};
    if (pclsid) {
        if (!tt_probe_read_val(pclsid, &clsid, &pst)) return pst;
    }

    auto *obj = new (std::nothrow) NtPropSetObj();
    if (!obj) return ST_NO_MEMORY;
    obj->fmtid = fmtid;
    obj->clsid = clsid;
    obj->flags = Flags;
    obj->codepage = ulCodePage ? ulCodePage : 1200u;
    obj->locale_id = ulLocaleId;

    {
        tt::ScopedLock l(g_propset_lock);
        g_propsets.insert(obj);
    }
    void *out = obj;
    memcpy(pnp, &out, sizeof(out));
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlClosePropertySet(void *np)
{
    NtPropSetObj *obj = nullptr;
    {
        tt::ScopedLock l(g_propset_lock);
        obj = lookup_propset_locked(np);
        if (!obj) return ST_INVALID_HANDLE;
        g_propsets.erase(obj);
    }
    delete obj;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlFlushPropertySet(void *np)
{
    tt::ScopedLock l(g_propset_lock);
    if (!lookup_propset_locked(np)) return ST_INVALID_HANDLE;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlQueryPropertySet(void *np, STATPROPSETSTG_ *pstatpsstg)
{
    NTSTATUS pst = 0;
    if (!pstatpsstg) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(pstatpsstg, sizeof(*pstatpsstg), &pst)) return pst;

    tt::ScopedLock l(g_propset_lock);
    NtPropSetObj *obj = lookup_propset_locked(np);
    if (!obj) return ST_INVALID_HANDLE;

    STATPROPSETSTG_ st = {};
    st.fmtid = obj->fmtid;
    st.clsid = obj->clsid;
    st.grfFlags = obj->flags;
    st.ctime = obj->ctime;
    st.mtime = obj->mtime;
    st.atime = obj->atime;
    st.dwOSVersion = 0x0002000Au; /* Win32 NT */
    memcpy(pstatpsstg, &st, sizeof(st));
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlSetPropertySetClassId(void *np, const GUID *pclsid)
{
    NTSTATUS pst = 0;
    if (!pclsid) return ST_INVALID_PARAMETER;
    GUID g = {};
    if (!tt_probe_read_val(pclsid, &g, &pst)) return pst;

    tt::ScopedLock l(g_propset_lock);
    NtPropSetObj *obj = lookup_propset_locked(np);
    if (!obj) return ST_INVALID_HANDLE;
    obj->clsid = g;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlSetPropertyClassId(void *np, const GUID *pclsid)
{
    return tt_RtlSetPropertySetClassId(np, pclsid);
}

static WINAPI NTSTATUS tt_RtlSetProperties(void *np, ULONG cprop, const PROPSPEC_ *rgpspec,
                                           ULONG propidNameFirst, ULONG *rgpropid, const PROPVARIANT_ *rgpropvar)
{
    NTSTATUS pst = 0;
    if (cprop > MAX_PROP_BATCH) return ST_INVALID_PARAMETER;
    if (cprop > 0 && (!rgpspec || !rgpropvar)) return ST_INVALID_PARAMETER;
    if (cprop > 0) {
        if (!tt_probe_read_range(rgpspec, (size_t)cprop * sizeof(PROPSPEC_), &pst)) return pst;
        if (!tt_probe_read_range(rgpropvar, (size_t)cprop * sizeof(PROPVARIANT_), &pst)) return pst;
        if (rgpropid && !tt_probe_write_range(rgpropid, (size_t)cprop * sizeof(ULONG), &pst)) return pst;
    }

    tt::ScopedLock l(g_propset_lock);
    NtPropSetObj *obj = lookup_propset_locked(np);
    if (!obj) return ST_INVALID_HANDLE;

    for (ULONG i = 0; i < cprop; i++) {
        PROPSPEC_ spec = {};
        memcpy(&spec, &rgpspec[i], sizeof(spec));
        PROPVARIANT_ val = {};
        memcpy(&val, &rgpropvar[i], sizeof(val));

        ULONG pid = 0;
        bool named_miss = false;
        bool new_name = false;
        std::u16string pending_name;
        if (spec.ulKind == PRSPEC_PROPID_) {
            pid = spec.propid;
        } else if (spec.ulKind == PRSPEC_LPWSTR_) {
            if (!spec.lpwstr) return ST_INVALID_PARAMETER;
            size_t wlen = 0;
            if (!tt_safe_wcsnlen(spec.lpwstr, 4096, &wlen)) return ST_ACCESS_VIOLATION;
            std::u16string nm(reinterpret_cast<const char16_t *>(spec.lpwstr), wlen);
            pid = obj->find_name_id(nm);
            if (pid == 0) {
                if (val.vt == VT_EMPTY_) {
                    named_miss = true;
                } else {
                    pid = obj->alloc_propid(propidNameFirst);
                    if (pid == 0) return ST_NO_MEMORY;
                    pending_name = std::move(nm);
                    new_name = true;
                }
            }
        } else {
            return ST_INVALID_PARAMETER;
        }

        if (val.vt == VT_EMPTY_) {
            if (!named_miss) {
                auto it = obj->props.find(pid);
                if (it != obj->props.end()) {
                    pv_free_owned(it->second);
                    obj->props.erase(it);
                }
            }
        } else {
            PROPVARIANT_ cloned = {};
            if (!pv_clone(val, cloned)) return ST_NO_MEMORY;
            if (new_name) obj->names[pid] = std::move(pending_name);
            auto it = obj->props.find(pid);
            if (it != obj->props.end()) pv_free_owned(it->second);
            obj->props[pid] = cloned;
        }

        if (rgpropid) memcpy(&rgpropid[i], &pid, sizeof(pid));
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlQueryProperties(void *np, ULONG cprop, const PROPSPEC_ *rgpspec,
                                             ULONG *rgpropid, PROPVARIANT_ *rgpropvar, ULONG *pcpropFound)
{
    NTSTATUS pst = 0;
    if (pcpropFound) {
        if (!tt_probe_write_range(pcpropFound, sizeof(ULONG), &pst)) return pst;
        ULONG z = 0;
        memcpy(pcpropFound, &z, sizeof(z));
    }
    if (cprop > MAX_PROP_BATCH) return ST_INVALID_PARAMETER;
    if (cprop > 0 && (!rgpspec || !rgpropvar)) return ST_INVALID_PARAMETER;
    if (cprop > 0) {
        if (!tt_probe_read_range(rgpspec, (size_t)cprop * sizeof(PROPSPEC_), &pst)) return pst;
        if (!tt_probe_write_range(rgpropvar, (size_t)cprop * sizeof(PROPVARIANT_), &pst)) return pst;
        if (rgpropid && !tt_probe_write_range(rgpropid, (size_t)cprop * sizeof(ULONG), &pst)) return pst;
    }

    tt::ScopedLock l(g_propset_lock);
    NtPropSetObj *obj = lookup_propset_locked(np);
    if (!obj) return ST_INVALID_HANDLE;

    auto cleanup_partial = [&](ULONG done) {
        for (ULONG j = 0; j < done; j++) {
            PROPVARIANT_ prev = {};
            memcpy(&prev, &rgpropvar[j], sizeof(prev));
            pv_free_owned(prev);
            memcpy(&rgpropvar[j], &prev, sizeof(prev));
        }
    };

    ULONG found = 0;
    for (ULONG i = 0; i < cprop; i++) {
        PROPSPEC_ spec = {};
        memcpy(&spec, &rgpspec[i], sizeof(spec));
        PROPVARIANT_ out = {};

        ULONG pid = 0;
        if (spec.ulKind == PRSPEC_PROPID_) {
            pid = spec.propid;
        } else if (spec.ulKind == PRSPEC_LPWSTR_) {
            if (!spec.lpwstr) { cleanup_partial(i); return ST_INVALID_PARAMETER; }
            size_t wlen = 0;
            if (!tt_safe_wcsnlen(spec.lpwstr, 4096, &wlen)) { cleanup_partial(i); return ST_ACCESS_VIOLATION; }
            std::u16string nm(reinterpret_cast<const char16_t *>(spec.lpwstr), wlen);
            pid = obj->find_name_id(nm);
        } else {
            cleanup_partial(i);
            return ST_INVALID_PARAMETER;
        }

        if (rgpropid) memcpy(&rgpropid[i], &pid, sizeof(pid));

        auto it = obj->props.find(pid);
        if (it != obj->props.end()) {
            if (!pv_clone(it->second, out)) { cleanup_partial(i); return ST_NO_MEMORY; }
            found++;
        }
        memcpy(&rgpropvar[i], &out, sizeof(out));
    }
    if (pcpropFound) memcpy(pcpropFound, &found, sizeof(found));
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlEnumerateProperties(void *np, ULONG Flags, ULONG *pkey,
                                                 ULONG *pcprop, STATPROPSTG_ *rgstat)
{
    (void)Flags;
    NTSTATUS pst = 0;
    if (!pkey || !pcprop) return ST_INVALID_PARAMETER;
    ULONG key = 0, want = 0;
    if (!tt_probe_read_val(pkey, &key, &pst) || !tt_probe_write_range(pkey, sizeof(ULONG), &pst)) return pst;
    if (!tt_probe_read_val(pcprop, &want, &pst) || !tt_probe_write_range(pcprop, sizeof(ULONG), &pst)) return pst;
    if (want > MAX_PROP_BATCH) return ST_INVALID_PARAMETER;
    if (want > 0 && rgstat && !tt_probe_write_range(rgstat, (size_t)want * sizeof(STATPROPSTG_), &pst)) return pst;

    tt::ScopedLock l(g_propset_lock);
    NtPropSetObj *obj = lookup_propset_locked(np);
    if (!obj) return ST_INVALID_HANDLE;

    ULONG idx = 0, got = 0;
    for (const auto &kv : obj->props) {
        if (idx < key) { idx++; continue; }
        if (got >= want) break;
        if (rgstat) {
            STATPROPSTG_ st = {};
            st.propid = kv.first;
            st.vt = kv.second.vt;
            auto nit = obj->names.find(kv.first);
            if (nit != obj->names.end()) {
                size_t n = nit->second.size();
                auto *ws = static_cast<WCHAR *>(tt_heap_alloc((n + 1) * sizeof(WCHAR), false));
                if (!ws) {
                    for (ULONG j = 0; j < got; j++) {
                        STATPROPSTG_ prev = {};
                        memcpy(&prev, &rgstat[j], sizeof(prev));
                        if (prev.lpwstrName) tt_heap_free(prev.lpwstrName);
                        memset(&prev, 0, sizeof(prev));
                        memcpy(&rgstat[j], &prev, sizeof(prev));
                    }
                    return ST_NO_MEMORY;
                }
                memcpy(ws, nit->second.data(), n * sizeof(WCHAR));
                ws[n] = 0;
                st.lpwstrName = ws;
            }
            memcpy(&rgstat[got], &st, sizeof(st));
        }
        got++;
        idx++;
    }
    ULONG next_key = key + got;
    memcpy(pkey, &next_key, sizeof(next_key));
    memcpy(pcprop, &got, sizeof(got));
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlSetPropertyNames(void *np, ULONG cprop, const ULONG *rgpropid,
                                              const WCHAR *const *rglpwstrName)
{
    NTSTATUS pst = 0;
    if (cprop > MAX_PROP_BATCH) return ST_INVALID_PARAMETER;
    if (cprop > 0 && (!rgpropid || !rglpwstrName)) return ST_INVALID_PARAMETER;
    if (cprop > 0) {
        if (!tt_probe_read_range(rgpropid, (size_t)cprop * sizeof(ULONG), &pst)) return pst;
        if (!tt_probe_read_range(rglpwstrName, (size_t)cprop * sizeof(WCHAR *), &pst)) return pst;
    }

    tt::ScopedLock l(g_propset_lock);
    NtPropSetObj *obj = lookup_propset_locked(np);
    if (!obj) return ST_INVALID_HANDLE;

    for (ULONG i = 0; i < cprop; i++) {
        ULONG pid = 0;
        memcpy(&pid, &rgpropid[i], sizeof(pid));
        const WCHAR *ws = nullptr;
        memcpy(&ws, &rglpwstrName[i], sizeof(ws));
        if (!ws) {
            obj->names.erase(pid);
        } else {
            size_t wlen = 0;
            if (!tt_safe_wcsnlen(ws, 4096, &wlen)) return ST_ACCESS_VIOLATION;
            obj->names[pid] = std::u16string(reinterpret_cast<const char16_t *>(ws), wlen);
        }
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlQueryPropertyNames(void *np, ULONG cprop, const ULONG *rgpropid, WCHAR **rglpwstrName)
{
    NTSTATUS pst = 0;
    if (cprop > MAX_PROP_BATCH) return ST_INVALID_PARAMETER;
    if (cprop > 0 && (!rgpropid || !rglpwstrName)) return ST_INVALID_PARAMETER;
    if (cprop > 0) {
        if (!tt_probe_read_range(rgpropid, (size_t)cprop * sizeof(ULONG), &pst)) return pst;
        if (!tt_probe_write_range(rglpwstrName, (size_t)cprop * sizeof(WCHAR *), &pst)) return pst;
    }

    tt::ScopedLock l(g_propset_lock);
    NtPropSetObj *obj = lookup_propset_locked(np);
    if (!obj) return ST_INVALID_HANDLE;

    for (ULONG i = 0; i < cprop; i++) {
        ULONG pid = 0;
        memcpy(&pid, &rgpropid[i], sizeof(pid));
        WCHAR *out = nullptr;
        auto it = obj->names.find(pid);
        if (it != obj->names.end()) {
            size_t n = it->second.size();
            out = static_cast<WCHAR *>(tt_heap_alloc((n + 1) * sizeof(WCHAR), false));
            if (!out) {
                for (ULONG j = 0; j < i; j++) {
                    WCHAR *prev = nullptr;
                    memcpy(&prev, &rglpwstrName[j], sizeof(prev));
                    if (prev) tt_heap_free(prev);
                    WCHAR *nil = nullptr;
                    memcpy(&rglpwstrName[j], &nil, sizeof(nil));
                }
                return ST_NO_MEMORY;
            }
            memcpy(out, it->second.data(), n * sizeof(WCHAR));
            out[n] = 0;
        }
        memcpy(&rglpwstrName[i], &out, sizeof(out));
    }
    return ST_SUCCESS;
}

/* ================================================================== Registry Transactions (RXact) */

static WINAPI NTSTATUS tt_RtlInitializeRXact(HANDLE RootDirectory, BOOLEAN Commit, RTL_RXACT_CONTEXT_ **OutContext)
{
    (void)Commit;
    NTSTATUS pst = 0;
    if (!OutContext) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(OutContext, sizeof(void *), &pst)) return pst;
    RTL_RXACT_CONTEXT_ *nil = nullptr;
    memcpy(OutContext, &nil, sizeof(nil));
    if (!RootDirectory) return ST_INVALID_HANDLE;

    API(nt_create_key, "ntdll", NtCreateKey,
        NTSTATUS (WINAPI *NtCreateKey_t)(HANDLE *, DWORD, OBJECT_ATTRIBUTES_ *, ULONG, UNICODE_STRING *, ULONG, ULONG *));
    if (!nt_create_key) return ST_NOT_SUPPORTED;

    WCHAR rxact_name_buf[6] = { 'R', 'X', 'A', 'C', 'T', 0 };
    UNICODE_STRING rxact_name = {};
    rxact_name.Length = 10;
    rxact_name.MaximumLength = 12;
    rxact_name.Buffer = rxact_name_buf;
    OBJECT_ATTRIBUTES_ oa = {};
    oa.Length = sizeof(oa);
    oa.RootDirectory = RootDirectory;
    oa.ObjectName = &rxact_name;
    oa.Attributes = 0x40 /* OBJ_CASE_INSENSITIVE */;

    HANDLE rx_key = nullptr;
    ULONG disp = 0;
    NTSTATUS st = nt_create_key(&rx_key, 0x000F003Fu /* KEY_ALL_ACCESS */, &oa, 0, nullptr, 0, &disp);
    if (st < 0) return st;

    auto *ctx = static_cast<RTL_RXACT_CONTEXT_ *>(tt_heap_alloc(sizeof(RTL_RXACT_CONTEXT_), true));
    if (!ctx) {
        API(nt_close, "ntdll", NtClose, NTSTATUS (WINAPI *NtClose_t)(HANDLE));
        if (nt_close) nt_close(rx_key);
        return ST_NO_MEMORY;
    }
    ctx->RootRegistryKey = RootDirectory;
    ctx->RXactKey = rx_key;
    ctx->HandlesValid = TRUE;
    ctx->RXactLog = nullptr;
    ctx->KeyCount = 0;
    ctx->KeyHandles = nullptr;

    {
        tt::ScopedLock l(g_rxact_lock);
        g_rxacts[ctx] = RxactState{ ctx, false, nullptr, {} };
    }
    memcpy(OutContext, &ctx, sizeof(ctx));
    return (disp == 1 /* REG_CREATED_NEW_KEY */) ? ST_RXACT_STATE_CREATED : ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlStartRXact(RTL_RXACT_CONTEXT_ *Context)
{
    if (!Context) return ST_INVALID_PARAMETER;
    tt::ScopedLock l(g_rxact_lock);
    auto it = g_rxacts.find(Context);
    if (it == g_rxacts.end()) return ST_INVALID_PARAMETER;
    if (it->second.in_tx) return ST_RXACT_INVALID_STATE;

    auto *log = static_cast<RTL_RXACT_LOG_ *>(tt_heap_alloc(sizeof(RTL_RXACT_LOG_), true));
    if (!log) return ST_NO_MEMORY;
    log->OperationCount = 0;
    log->LogSize = sizeof(RTL_RXACT_LOG_);
    log->LogSizeInUse = sizeof(RTL_RXACT_LOG_);

    it->second.owned_log = log;
    Context->RXactLog = log;
    it->second.in_tx = true;
    it->second.actions.clear();
    return ST_SUCCESS;
}

static NTSTATUS rxact_add_common(RTL_RXACT_CONTEXT_ *Context, ULONG Operation,
                                 const UNICODE_STRING *SubKeyName, HANDLE KeyHandle,
                                 const UNICODE_STRING *AttributeName, ULONG NewKeyType,
                                 const void *NewKeyValue, ULONG NewKeyValueLength)
{
    NTSTATUS pst = 0;
    if (!Context) return ST_INVALID_PARAMETER;
    if (Operation < RXACT_OP_DELETE || Operation > RXACT_OP_SET_ATTR) return ST_INVALID_PARAMETER;
    if (NewKeyValueLength > MAX_PROP_BYTES) return ST_INVALID_PARAMETER;

    /* Windows/ReactOS callers pass INVALID_HANDLE_VALUE (-1) to indicate no pre-opened handle. */
    if (KeyHandle == (HANDLE)(LONG_PTR)-1) KeyHandle = nullptr;

    std::u16string subkey;
    if (SubKeyName) {
        if (!tt_probe_unicode_string(SubKeyName, subkey, &pst)) return pst;
        if (subkey.size() > 32766u) return ST_INVALID_PARAMETER;
    }
    std::u16string attr;
    if (AttributeName) {
        if (!tt_probe_unicode_string(AttributeName, attr, &pst)) return pst;
        if (attr.size() > 32766u) return ST_INVALID_PARAMETER;
    }
    if (subkey.empty() && !KeyHandle) return ST_INVALID_PARAMETER;

    std::vector<BYTE> data;
    if (Operation == RXACT_OP_SET_VALUE || Operation == RXACT_OP_SET_ATTR) {
        if (NewKeyValueLength > 0) {
            if (!NewKeyValue) return ST_INVALID_PARAMETER;
            if (!tt_probe_read_range(NewKeyValue, NewKeyValueLength, &pst)) return pst;
            data.resize(NewKeyValueLength);
            memcpy(data.data(), NewKeyValue, NewKeyValueLength);
        }
    }

    tt::ScopedLock l(g_rxact_lock);
    auto it = g_rxacts.find(Context);
    if (it == g_rxacts.end()) return ST_INVALID_PARAMETER;
    if (!it->second.in_tx) return ST_RXACT_INVALID_STATE;

    RxactAction act;
    act.op = Operation;
    act.subkey = std::move(subkey);
    act.key_handle = KeyHandle;
    act.value_name = std::move(attr);
    act.value_type = NewKeyType;
    act.value_data = std::move(data);
    it->second.actions.push_back(std::move(act));

    if (RTL_RXACT_LOG_ *log = it->second.owned_log) {
        log->OperationCount++;
        ULONG add = NewKeyValueLength + 32u;
        if (log->LogSizeInUse <= 0x7FFFFFFFu - add) {
            log->LogSizeInUse += add;
            if (log->LogSize < log->LogSizeInUse)
                log->LogSize = log->LogSizeInUse;
        }
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlAddActionToRXact(RTL_RXACT_CONTEXT_ *Context, ULONG Operation,
                                              const UNICODE_STRING *SubKeyName, ULONG NewKeyType,
                                              const void *NewKeyValue, ULONG NewKeyValueLength)
{
    if (Operation != RXACT_OP_DELETE && Operation != RXACT_OP_SET_VALUE)
        return ST_INVALID_PARAMETER;
    return rxact_add_common(Context, Operation, SubKeyName, nullptr, nullptr, NewKeyType, NewKeyValue, NewKeyValueLength);
}

static WINAPI NTSTATUS tt_RtlAddAttributeActionToRXact(RTL_RXACT_CONTEXT_ *Context, ULONG Operation,
                                                       const UNICODE_STRING *SubKeyName, HANDLE KeyHandle,
                                                       const UNICODE_STRING *AttributeName, ULONG NewKeyType,
                                                       const void *NewKeyValue, ULONG NewKeyValueLength)
{
    return rxact_add_common(Context, Operation, SubKeyName, KeyHandle, AttributeName, NewKeyType, NewKeyValue, NewKeyValueLength);
}

static NTSTATUS rxact_apply_impl(RTL_RXACT_CONTEXT_ *Context, bool flush)
{
    if (!Context) return ST_INVALID_PARAMETER;

    HANDLE root_key = nullptr;
    std::vector<RxactAction> ops;
    {
        tt::ScopedLock l(g_rxact_lock);
        auto it = g_rxacts.find(Context);
        if (it == g_rxacts.end()) return ST_INVALID_PARAMETER;
        if (!it->second.in_tx) return ST_RXACT_INVALID_STATE;
        root_key = Context->RootRegistryKey;
        ops.swap(it->second.actions);
        it->second.in_tx = false;
        if (it->second.owned_log) {
            tt_heap_free(it->second.owned_log);
            it->second.owned_log = nullptr;
        }
        Context->RXactLog = nullptr;
    }

    API(nt_create_key, "ntdll", NtCreateKey,
        NTSTATUS (WINAPI *NtCreateKey_t)(HANDLE *, DWORD, OBJECT_ATTRIBUTES_ *, ULONG, UNICODE_STRING *, ULONG, ULONG *));
    API(nt_open_key, "ntdll", NtOpenKey,
        NTSTATUS (WINAPI *NtOpenKey_t)(HANDLE *, DWORD, OBJECT_ATTRIBUTES_ *));
    API(nt_set_val, "ntdll", NtSetValueKey,
        NTSTATUS (WINAPI *NtSetValueKey_t)(HANDLE, UNICODE_STRING *, ULONG, ULONG, const void *, ULONG));
    API(nt_del_key, "ntdll", NtDeleteKey,
        NTSTATUS (WINAPI *NtDeleteKey_t)(HANDLE));
    API(nt_del_val, "ntdll", NtDeleteValueKey,
        NTSTATUS (WINAPI *NtDeleteValueKey_t)(HANDLE, UNICODE_STRING *));
    API(nt_flush_key, "ntdll", NtFlushKey,
        NTSTATUS (WINAPI *NtFlushKey_t)(HANDLE));
    API(nt_close, "ntdll", NtClose,
        NTSTATUS (WINAPI *NtClose_t)(HANDLE));

    if (!nt_create_key || !nt_open_key || !nt_set_val || !nt_del_key || !nt_del_val || !nt_close)
        return ST_NOT_SUPPORTED;

    NTSTATUS final_st = ST_SUCCESS;
    for (const auto &act : ops) {
        /* Allocate string/value bounce buffers in guest heap so Nt*Key probes succeed on both x64 and i386. */
        size_t key_bytes = (act.subkey.size() + 1) * sizeof(WCHAR);
        size_t val_bytes = (act.value_name.size() + 1) * sizeof(WCHAR);
        size_t data_bytes = act.value_data.size();
        auto *key_buf = static_cast<WCHAR *>(tt_heap_alloc(key_bytes, true));
        auto *val_buf = static_cast<WCHAR *>(tt_heap_alloc(val_bytes, true));
        BYTE *data_buf = data_bytes ? static_cast<BYTE *>(tt_heap_alloc(data_bytes, false)) : nullptr;
        if (!key_buf || !val_buf || (data_bytes && !data_buf)) {
            if (key_buf) tt_heap_free(key_buf);
            if (val_buf) tt_heap_free(val_buf);
            if (data_buf) tt_heap_free(data_buf);
            if (final_st == ST_SUCCESS) final_st = ST_NO_MEMORY;
            continue;
        }
        if (!act.subkey.empty()) memcpy(key_buf, act.subkey.data(), act.subkey.size() * sizeof(WCHAR));
        if (!act.value_name.empty()) memcpy(val_buf, act.value_name.data(), act.value_name.size() * sizeof(WCHAR));
        if (data_bytes) memcpy(data_buf, act.value_data.data(), data_bytes);

        UNICODE_STRING key_us = {};
        key_us.Length = (USHORT)(act.subkey.size() * sizeof(WCHAR));
        key_us.MaximumLength = (USHORT)key_bytes;
        key_us.Buffer = key_buf;
        UNICODE_STRING val_us = {};
        val_us.Length = (USHORT)(act.value_name.size() * sizeof(WCHAR));
        val_us.MaximumLength = (USHORT)val_bytes;
        val_us.Buffer = val_buf;

        if (act.op == RXACT_OP_SET_VALUE || act.op == RXACT_OP_SET_ATTR) {
            HANDLE h = act.key_handle;
            bool opened = false;
            if (!h) {
                OBJECT_ATTRIBUTES_ oa = {};
                oa.Length = sizeof(oa);
                oa.RootDirectory = root_key;
                oa.ObjectName = &key_us;
                oa.Attributes = 0x40 /* OBJ_CASE_INSENSITIVE */;
                ULONG disp = 0;
                NTSTATUS st = nt_create_key(&h, 0x000F003Fu /* KEY_ALL_ACCESS */, &oa, 0, nullptr, 0, &disp);
                if (st < 0) {
                    if (final_st == ST_SUCCESS) final_st = st;
                    tt_heap_free(key_buf);
                    tt_heap_free(val_buf);
                    if (data_buf) tt_heap_free(data_buf);
                    continue;
                }
                opened = true;
            }
            NTSTATUS st = nt_set_val(h, &val_us, 0, act.value_type, data_buf, (ULONG)data_bytes);
            if (st < 0 && final_st == ST_SUCCESS) final_st = st;
            if (opened) nt_close(h);
        } else if (act.op == RXACT_OP_DELETE || act.op == RXACT_OP_DELETE_ATTR) {
            bool del_value = (act.op == RXACT_OP_DELETE_ATTR) || !act.value_name.empty();
            HANDLE h = act.key_handle;
            bool opened = false;
            if (!h) {
                OBJECT_ATTRIBUTES_ oa = {};
                oa.Length = sizeof(oa);
                oa.RootDirectory = root_key;
                oa.ObjectName = &key_us;
                oa.Attributes = 0x40 /* OBJ_CASE_INSENSITIVE */;
                DWORD acc = del_value ? 0x0002u /* KEY_SET_VALUE */ : 0x00010000u /* DELETE */;
                NTSTATUS st = nt_open_key(&h, acc, &oa);
                if (st < 0) {
                    if (final_st == ST_SUCCESS) final_st = st;
                    tt_heap_free(key_buf);
                    tt_heap_free(val_buf);
                    if (data_buf) tt_heap_free(data_buf);
                    continue;
                }
                opened = true;
            }
            NTSTATUS st = del_value ? nt_del_val(h, &val_us) : nt_del_key(h);
            if (st < 0 && final_st == ST_SUCCESS) final_st = st;
            if (opened) nt_close(h);
        }

        tt_heap_free(key_buf);
        tt_heap_free(val_buf);
        if (data_buf) tt_heap_free(data_buf);
    }

    if (flush && nt_flush_key && root_key) nt_flush_key(root_key);
    return final_st;
}

static WINAPI NTSTATUS tt_RtlApplyRXact(RTL_RXACT_CONTEXT_ *Context)
{
    return rxact_apply_impl(Context, true);
}

static WINAPI NTSTATUS tt_RtlApplyRXactNoFlush(RTL_RXACT_CONTEXT_ *Context)
{
    return rxact_apply_impl(Context, false);
}

static WINAPI NTSTATUS tt_RtlAbortRXact(RTL_RXACT_CONTEXT_ *Context)
{
    if (!Context) return ST_INVALID_PARAMETER;
    tt::ScopedLock l(g_rxact_lock);
    auto it = g_rxacts.find(Context);
    if (it == g_rxacts.end()) return ST_INVALID_PARAMETER;
    if (!it->second.in_tx) return ST_RXACT_INVALID_STATE;
    it->second.actions.clear();
    it->second.in_tx = false;
    if (it->second.owned_log) {
        tt_heap_free(it->second.owned_log);
        it->second.owned_log = nullptr;
    }
    Context->RXactLog = nullptr;
    return ST_SUCCESS;
}

/* ================================================================== Legacy PlugPlay */

static WINAPI NTSTATUS tt_NtGetPlugPlayEvent(ULONG Reserved1, ULONG Reserved2, void *Buffer, ULONG BufferSize)
{
    if (Reserved1 != 0 || Reserved2 != 0) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (BufferSize > 0 && !tt_probe_write_range(Buffer, BufferSize, &pst)) return pst;
    if (!Buffer) return ST_INVALID_PARAMETER;
    if (BufferSize < 0x38u) return ST_BUFFER_TOO_SMALL;
    /* Legacy pre-Win10 kernel PnP event pump is not present on modern Windows. */
    return ST_NOT_IMPLEMENTED;
}

TT_EXPORTS("ntdll", ntdll_propset,
    TT_X(PropertyLengthAsVariant),
    TT_X(RtlClosePropertySet),
    TT_X(RtlConvertPropertyToVariant),
    TT_X(RtlConvertVariantToProperty),
    TT_X(RtlCreatePropertySet),
    TT_X(RtlEnumerateProperties),
    TT_X(RtlFlushPropertySet),
    TT_X(RtlGuidToPropertySetName),
    TT_X(RtlPropertySetNameToGuid),
    TT_X(RtlQueryProperties),
    TT_X(RtlQueryPropertyNames),
    TT_X(RtlQueryPropertySet),
    TT_X(RtlSetProperties),
    TT_X(RtlSetPropertyClassId),
    TT_X(RtlSetPropertyNames),
    TT_X(RtlSetPropertySetClassId),
    TT_X(RtlAbortRXact),
    TT_X(RtlAddActionToRXact),
    TT_X(RtlAddAttributeActionToRXact),
    TT_X(RtlApplyRXact),
    TT_X(RtlApplyRXactNoFlush),
    TT_X(RtlInitializeRXact),
    TT_X(RtlStartRXact),
    /* Legacy pre-Win8 non-syscall PnP export: kept without a Zw* alias (excluded in
     * ntdll_has_zw_alias) so Zw* exports remain strictly the 474 Win10 22H2 syscalls. */
    TT_X(NtGetPlugPlayEvent))
