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
 */
#include "titania.h"
#include "util/keep_last_error.h"
#include "nt_internal.h"
#include "com.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/oleaut_decl.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <limits.h>
#include <map>
#include <new>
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
    void *vtbl;
};

struct PMemoryAllocatorVtbl_ {
#if TT_64
    void *(WINAPI *Allocate)(void *This, ULONG cbSize);
    void  (WINAPI *Free)(void *This, void *pv);
#else
    void *(__attribute__((thiscall)) *Allocate)(void *This, ULONG cbSize);
    void  (__attribute__((thiscall)) *Free)(void *This, void *pv);
#endif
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
constexpr NTSTATUS ST_RXACT_STATE_CREATED     = (NTSTATUS)0x40000004;
constexpr NTSTATUS ST_NOT_IMPLEMENTED         = (NTSTATUS)0xC0000002;
constexpr NTSTATUS ST_ACCESS_VIOLATION        = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_HANDLE          = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_INVALID_PARAMETER       = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_NO_MEMORY               = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL        = (NTSTATUS)0xC0000023;
constexpr NTSTATUS ST_RXACT_INVALID_STATE     = (NTSTATUS)0xC000011C;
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

bool probe_cstr_len(const char *s, size_t *out)
{
    size_t len = 0;
    NTSTATUS pst = 0;
    if (!s || !tt_peek_len(s, &len)) return false;
    if (!tt_probe_read_range(s, len + 1, &pst)) return false;
    *out = len;
    return true;
}

bool probe_wstr_len(const WCHAR *s, size_t *out)
{
    size_t len = 0, bytes = 0;
    NTSTATUS pst = 0;
    if (!s || !tt_peek_len(s, &len)) return false;
    if (!tt::checked_mul(len + 1, sizeof(WCHAR), &bytes) || !tt_probe_read_range(s, bytes, &pst)) return false;
    *out = len;
    return true;
}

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
            !tt_probe_read_val((void *const *)vtbl, &alloc_fn, &pst) ||
            !tt_code_callable(alloc_fn))
            return nullptr;
        auto fn = reinterpret_cast<decltype(PMemoryAllocatorVtbl_::Allocate)>(alloc_fn);
        void *p = nullptr;
        {
            tt::AppCall app;
            p = fn(pma, cb);
        }
        if (!p || !tt_mem_writable(p, cb)) return nullptr;
        return p;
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
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)wlen, sizeof(WCHAR), &bytes)) return false;
    if (bytes > 0 && !tt_probe_read_range(bstr, bytes, &pst))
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
        if (v.pwszVal) tt_SysFreeString(v.pwszVal);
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
        if (!probe_cstr_len(src.pszVal, &len)) return false;
        auto *p = static_cast<char *>(tt_heap_alloc(len + 1, false));
        if (!p) return false;
        if (len && !tt_peek_copy(p, src.pszVal, len)) { tt_heap_free(p); return false; }
        p[len] = '\0';
        dst.pszVal = p;
        return true;
    }
    case VT_LPWSTR_: {
        if (!src.pwszVal) return true;
        size_t len = 0, bytes = 0;
        if (!probe_wstr_len(src.pwszVal, &len) || !tt::checked_mul(len + 1, sizeof(WCHAR), &bytes)) return false;
        auto *p = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
        if (!p) return false;
        if (len && !tt_peek_copy(p, src.pwszVal, len * sizeof(WCHAR))) { tt_heap_free(p); return false; }
        p[len] = 0;
        dst.pwszVal = p;
        return true;
    }
    case VT_BLOB_: {
        dst.blob.cb = src.blob.cb;
        if (src.blob.cb == 0) return true;
        if (!src.blob.p || !tt_probe_read_range(src.blob.p, src.blob.cb, &pst)) return false;
        auto *p = static_cast<BYTE *>(tt_heap_alloc(src.blob.cb, false));
        if (!p) return false;
        if (!tt_peek_copy(p, src.blob.p, src.blob.cb)) { tt_heap_free(p); return false; }
        dst.blob.p = p;
        return true;
    }
    case VT_BSTR_: {
        if (!src.pwszVal) return true;
        UINT n = 0;
        if (!probe_bstr_wlen(src.pwszVal, &n)) return false;
        WCHAR *b = tt_alloc_bstr(nullptr, n);
        if (!b) return false;
        if (n && !tt_peek_copy(b, src.pwszVal, (size_t)n * sizeof(WCHAR))) {
            tt_SysFreeString(b);
            return false;
        }
        dst.pwszVal = b;
        return true;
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

template <typename T>
struct FallibleArr {
    T *p = nullptr;
    size_t n = 0;
    ~FallibleArr() { delete[] p; }
    bool alloc(size_t k)
    {
        if (!k) return true;
        p = new (std::nothrow) T[k]();
        if (!p) return false;
        n = k;
        return true;
    }
    T &operator[](size_t i) { return p[i]; }
    const T &operator[](size_t i) const { return p[i]; }
};

struct RxactAction {
    ULONG op = 0;
    std::u16string subkey;
    HANDLE key_handle = nullptr;
    std::u16string value_name;
    ULONG value_type = 0;
    tt::TryBuf value_data;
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
        if (!tt_poke_copy(oszName, SUMMARY_NAME, (len + 1) * sizeof(WCHAR))) return 0;
        return len;
    }
    if (guid_eq(g, FMTID_DocSummaryInfo_) || guid_eq(g, FMTID_UserDefined_)) {
        constexpr ULONG len = 27; /* L"\005DocumentSummaryInformation" */
        if (!tt_probe_write_range(oszName, (len + 1) * sizeof(WCHAR), &pst)) return 0;
        if (!tt_poke_copy(oszName, DOCSUM_NAME, (len + 1) * sizeof(WCHAR))) return 0;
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
    if (!tt_poke_copy(oszName, out, sizeof(out))) return 0;
    return len;
}

static WINAPI NTSTATUS tt_RtlPropertySetNameToGuid(ULONG cwcName, const WCHAR *oszName, GUID *pguid)
{
    NTSTATUS pst = 0;
    if (!oszName || !pguid) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(pguid, sizeof(GUID), &pst)) return pst;
    if (cwcName == 0 || cwcName > 256) return ST_INVALID_PARAMETER;
    if (!tt_probe_read_range(oszName, (size_t)cwcName * sizeof(WCHAR), &pst)) return pst;
    WCHAR name_buf[256] = {};
    if (!tt_peek_copy(name_buf, oszName, (size_t)cwcName * sizeof(WCHAR))) return ST_ACCESS_VIOLATION;

    if (wcs_ieq_n(name_buf, cwcName, SUMMARY_NAME)) {
        if (!tt_poke_copy(pguid, &FMTID_SummaryInfo_, sizeof(GUID))) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    if (wcs_ieq_n(name_buf, cwcName, DOCSUM_NAME)) {
        if (!tt_poke_copy(pguid, &FMTID_DocSummaryInfo_, sizeof(GUID))) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    if (cwcName != 27 || name_buf[0] != 5) return ST_INVALID_PARAMETER;

    BYTE b[17] = {};
    for (int i = 0; i < 26; i++) {
        WCHAR c = ascii_lower(name_buf[1 + i]);
        const char *p = (c > 0 && c < 0x80) ? strchr(PROP_B32, (char)c) : nullptr;
        if (!p) return ST_INVALID_PARAMETER;
        unsigned v = (unsigned)(p - PROP_B32);
        for (int k = 0; k < 5; k++) {
            int bit = i * 5 + k;
            if (bit < 136 && ((v >> k) & 1u)) b[bit / 8] |= (BYTE)(1u << (bit % 8));
        }
    }
    if (!tt_poke_copy(pguid, b, sizeof(GUID))) return ST_ACCESS_VIOLATION;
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
    if (!tt_peek_copy(&dwType, &pProp->dwType, 4)) return 0;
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
        if (!tt_peek_copy(&n, d, 4)) return 0;
        if (n > rem - 4u) return 0;
        uint64_t total = (uint64_t)base + (uint64_t)n;
        return total <= 0x7FFFFFFFull ? (ULONG)total : 0;
    }
    case VT_LPWSTR_: {
        if (rem < 4) return 0;
        DWORD n = 0;
        if (!tt_peek_copy(&n, d, 4)) return 0;
        if ((uint64_t)n * 2ull > (uint64_t)(rem - 4u)) return 0;
        uint64_t total = (uint64_t)base + (uint64_t)n * 2ull;
        return total <= 0x7FFFFFFFull ? (ULONG)total : 0;
    }
    default:
        return 0;
    }
}

static bool propset_guest_memmove(void *dst, const void *src, size_t n)
{
    if (!n) return true;
    BYTE tmp[1024];
    uintptr_t d = (uintptr_t)dst, s = (uintptr_t)src;
    if (d > s && d - s < n) {
        size_t rem = n;
        while (rem > 0) {
            size_t ch = rem < sizeof(tmp) ? rem : sizeof(tmp);
            rem -= ch;
            if (!tt_peek_copy(tmp, (const BYTE *)src + rem, ch) ||
                !tt_poke_copy((BYTE *)dst + rem, tmp, ch))
                return false;
        }
        return true;
    }
    for (size_t off = 0; off < n; ) {
        size_t ch = (n - off) < sizeof(tmp) ? (n - off) : sizeof(tmp);
        if (!tt_peek_copy(tmp, (const BYTE *)src + off, ch) ||
            !tt_poke_copy((BYTE *)dst + off, tmp, ch))
            return false;
        off += ch;
    }
    return true;
}

static WINAPI BOOLEAN tt_RtlConvertPropertyToVariant(const SERIALIZEDPROPERTYVALUE_ *pProp, USHORT CodePage,
                                                     PROPVARIANT_ *pvar, PMemoryAllocator_ *pma)
{
    NTSTATUS pst = 0;
    if (!pProp || !pvar) return FALSE;
    if (!tt_probe_read_range(pProp, 4, &pst)) return FALSE;
    if (!tt_probe_write_range(pvar, sizeof(*pvar), &pst)) return FALSE;

    if (!tt_poke_zero(pvar, sizeof(*pvar))) return FALSE;
    DWORD dwType = 0;
    if (!tt_peek_copy(&dwType, &pProp->dwType, 4)) return FALSE;
    PROPVARIANT_ local = {};
    local.vt = (USHORT)(dwType & 0xFFFFu);
    const BYTE *d = pProp->rgb;

    switch (local.vt) {
    case VT_EMPTY_: case VT_NULL_:
        return tt_poke_copy(pvar, &local, sizeof(local)) ? TRUE : FALSE;
    case VT_I1_: case VT_UI1_:
        if (!tt_probe_read_range(d, 1, &pst) || !tt_peek_copy(&local.bVal, d, 1)) return FALSE;
        return tt_poke_copy(pvar, &local, sizeof(local)) ? TRUE : FALSE;
    case VT_I2_: case VT_UI2_: case VT_BOOL_:
        if (!tt_probe_read_range(d, 2, &pst) || !tt_peek_copy(&local.iVal, d, 2)) return FALSE;
        return tt_poke_copy(pvar, &local, sizeof(local)) ? TRUE : FALSE;
    case VT_I4_: case VT_UI4_: case VT_R4_: case VT_ERROR_: case VT_INT_: case VT_UINT_:
        if (!tt_probe_read_range(d, 4, &pst) || !tt_peek_copy(&local.lVal, d, 4)) return FALSE;
        return tt_poke_copy(pvar, &local, sizeof(local)) ? TRUE : FALSE;
    case VT_I8_: case VT_UI8_: case VT_R8_: case VT_CY_: case VT_DATE_: case VT_FILETIME_:
        if (!tt_probe_read_range(d, 8, &pst) || !tt_peek_copy(&local.uhVal, d, 8)) return FALSE;
        return tt_poke_copy(pvar, &local, sizeof(local)) ? TRUE : FALSE;
    case VT_CLSID_: {
        GUID tmp = {};
        if (!tt_probe_read_range(d, sizeof(GUID), &pst) || !tt_peek_copy(&tmp, d, sizeof(GUID))) return FALSE;
        auto *g = static_cast<GUID *>(pma_alloc(pma, sizeof(GUID)));
        if (!g) return FALSE;
        local.puuid = g;
        if (!tt_mem_writable(g, sizeof(GUID)) || !tt_poke_copy(g, &tmp, sizeof(GUID)) ||
            !tt_poke_copy(pvar, &local, sizeof(local))) {
            if (!pma) tt_heap_free(g);
            return FALSE;
        }
        return TRUE;
    }
    case VT_LPSTR_: {
        DWORD n = 0;
        if (!tt_probe_read_range(d, 4, &pst) || !tt_peek_copy(&n, d, 4)) return FALSE;
        if (n && !tt_probe_read_range(d + 4, n, &pst)) return FALSE;
        ULONG alloc_sz = n ? n : 1u;
        auto *s = static_cast<char *>(pma_alloc(pma, alloc_sz));
        if (!s) return FALSE;
        char nul = '\0';
        local.pszVal = s;
        if (!tt_mem_writable(s, alloc_sz) || !propset_guest_memmove(s, d + 4, n) ||
            !tt_poke_copy(s + (n ? n - 1 : 0), &nul, sizeof(nul)) ||
            !tt_poke_copy(pvar, &local, sizeof(local))) {
            if (!pma) tt_heap_free(s);
            return FALSE;
        }
        return TRUE;
    }
    case VT_LPWSTR_: {
        DWORD n = 0;
        if (!tt_probe_read_range(d, 4, &pst) || !tt_peek_copy(&n, d, 4)) return FALSE;
        size_t total_b = 0;
        uint64_t alloc_b64 = (uint64_t)(n ? n : 1u) * (uint64_t)sizeof(WCHAR);
        if (alloc_b64 > UINT32_MAX || !tt::checked_mul((size_t)n, sizeof(WCHAR), &total_b) ||
            (total_b && !tt_probe_read_range(d + 4, total_b, &pst)))
            return FALSE;
        ULONG alloc_bytes = (ULONG)alloc_b64;
        auto *s = static_cast<WCHAR *>(pma_alloc(pma, alloc_bytes));
        if (!s) return FALSE;
        WCHAR nul = 0;
        local.pwszVal = s;
        if (!tt_mem_writable(s, alloc_bytes) || !propset_guest_memmove(s, d + 4, total_b) ||
            !tt_poke_copy(s + (n ? n - 1 : 0), &nul, sizeof(nul)) ||
            !tt_poke_copy(pvar, &local, sizeof(local))) {
            if (!pma) tt_heap_free(s);
            return FALSE;
        }
        return TRUE;
    }
    case VT_BLOB_: {
        DWORD n = 0;
        if (!tt_probe_read_range(d, 4, &pst) || !tt_peek_copy(&n, d, 4)) return FALSE;
        if (n && !tt_probe_read_range(d + 4, n, &pst)) return FALSE;
        BYTE *b = n ? static_cast<BYTE *>(pma_alloc(pma, n)) : nullptr;
        if (n && !b) return FALSE;
        local.blob.cb = n;
        local.blob.p = b;
        if ((n && !tt_mem_writable(b, n)) || !propset_guest_memmove(b, d + 4, n) ||
            !tt_poke_copy(pvar, &local, sizeof(local))) {
            if (!pma && b) tt_heap_free(b);
            return FALSE;
        }
        return TRUE;
    }
    case VT_BSTR_: {
        DWORD n = 0;
        if (!tt_probe_read_range(d, 4, &pst) || !tt_peek_copy(&n, d, 4)) return FALSE;
        if (n && !tt_probe_read_range(d + 4, n, &pst)) return FALSE;
        if (n == 0) {
            local.pwszVal = nullptr;
            return tt_poke_copy(pvar, &local, sizeof(local)) ? TRUE : FALSE;
        }
        tt::TryBuf staged;
        if (!staged.resize(n) || !tt_peek_copy(staged.bytes(), d + 4, n)) return FALSE;
        WCHAR *bstr = nullptr;
        if (CodePage == 1200) {
            UINT wlen = n / 2u;
            const auto *ws = reinterpret_cast<const WCHAR *>(staged.bytes());
            if (wlen > 0 && ws[wlen - 1] == 0) wlen--;
            bstr = tt_alloc_bstr(ws, wlen);
            if (!bstr) return FALSE;
        } else {
            if (n > (DWORD)INT_MAX) return FALSE;
            UINT cp = CodePage ? (UINT)CodePage : 0u;
            int slen = (int)n;
            if (slen > 0 && staged.bytes()[slen - 1] == 0) slen--;
            if (slen == 0) {
                WCHAR empty = 0;
                bstr = tt_alloc_bstr(&empty, 0);
                if (!bstr) return FALSE;
            } else {
                tt::KeepLastError keep;
                API(mb2wc, "kernel32", MultiByteToWideChar, int (WINAPI *MultiByteToWideChar_t)(UINT, DWORD, const char *, int, WCHAR *, int));
                if (!mb2wc) return FALSE;
                int wn = mb2wc(cp, 0, staged.data(), slen, nullptr, 0);
                if (wn <= 0) return FALSE;
                size_t wbytes = 0;
                if (!tt::checked_mul((size_t)wn + 1u, sizeof(WCHAR), &wbytes)) return FALSE;
                WCHAR *tmp = static_cast<WCHAR *>(calloc(1, wbytes));
                if (!tmp) return FALSE;
                if (mb2wc(cp, 0, staged.data(), slen, tmp, wn) <= 0) {
                    free(tmp);
                    return FALSE;
                }
                bstr = tt_alloc_bstr(tmp, (size_t)wn);
                free(tmp);
                if (!bstr) return FALSE;
            }
        }
        local.pwszVal = bstr;
        if (!tt_poke_copy(pvar, &local, sizeof(local))) {
            tt_SysFreeString(bstr);
            return FALSE;
        }
        return TRUE;
    }
    default:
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
    GUID clsid_snap = {};
    std::string astr_snap;
    std::u16string wstr_snap;
    tt::TryBuf blob_snap;
    char *bstr_mb = nullptr;
    size_t bstr_mb_len = 0;
    struct FreeBstrMb { char **p; ~FreeBstrMb() { free(*p); } } bstr_mb_g{ &bstr_mb };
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
        if (!v.puuid || !tt_probe_read_range(v.puuid, sizeof(GUID), &pst) ||
            !tt_peek_copy(&clsid_snap, v.puuid, sizeof(GUID))) return nullptr;
        need += sizeof(GUID);
        break;
    case VT_LPSTR_: {
        if (v.pszVal) {
            if (!probe_cstr_len(v.pszVal, &str_len)) return nullptr;
            if (!tt::try_str_reset_resize(astr_snap, str_len)) return nullptr;
            if (str_len && !tt_peek_copy(astr_snap.data(), v.pszVal, str_len)) return nullptr;
            uint64_t n = (uint64_t)str_len + 1ull;
            need += 4ull + ((n + 3ull) & ~3ull);
        } else {
            need += 4ull;
        }
        break;
    }
    case VT_LPWSTR_: {
        if (v.pwszVal) {
            if (!probe_wstr_len(v.pwszVal, &str_len)) return nullptr;
            uint64_t n = (uint64_t)str_len + 1ull;
            if (n > (0x7FFFFFFFull / 2ull)) return nullptr;
            if (!tt::try_str_reset_resize(wstr_snap, str_len)) return nullptr;
            if (str_len && !tt_peek_copy(wstr_snap.data(), v.pwszVal, str_len * sizeof(WCHAR))) return nullptr;
            need += 4ull + (((n * 2ull) + 3ull) & ~3ull);
        } else {
            need += 4ull;
        }
        break;
    }
    case VT_BLOB_: {
        if (v.blob.cb > 0) {
            if (!v.blob.p || !tt_probe_read_range(v.blob.p, v.blob.cb, &pst)) return nullptr;
            if (!blob_snap.resize(v.blob.cb) || !tt_peek_copy(blob_snap.data(), v.blob.p, v.blob.cb)) return nullptr;
        }
        need += 4ull + (((uint64_t)v.blob.cb + 3ull) & ~3ull);
        break;
    }
    case VT_BSTR_: {
        if (v.pwszVal) {
            if (!probe_bstr_wlen(v.pwszVal, &bstr_wlen)) return nullptr;
            if (!tt::try_str_reset_resize(wstr_snap, bstr_wlen)) return nullptr;
            if (bstr_wlen && !tt_peek_copy(wstr_snap.data(), v.pwszVal, (size_t)bstr_wlen * sizeof(WCHAR))) return nullptr;
            if (CodePage == 1200) {
                uint64_t bytes = ((uint64_t)bstr_wlen + 1ull) * 2ull;
                need += 4ull + ((bytes + 3ull) & ~3ull);
            } else {
                if (bstr_wlen > (UINT)INT_MAX) return nullptr;
                UINT cp = CodePage ? (UINT)CodePage : 0u;
                tt::KeepLastError keep;
                API(wc2mb, "kernel32", WideCharToMultiByte,
                    int (WINAPI *WideCharToMultiByte_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *));
                if (!wc2mb) return nullptr;
                const WCHAR *wsrc = reinterpret_cast<const WCHAR *>(wstr_snap.data());
                int mb = bstr_wlen ? wc2mb(cp, 0, wsrc, (int)bstr_wlen, nullptr, 0, nullptr, nullptr) : 0;
                if (bstr_wlen && mb <= 0) return nullptr;
                bstr_mb_len = (size_t)mb + 1u;
                bstr_mb = static_cast<char *>(calloc(1, bstr_mb_len));
                if (!bstr_mb) return nullptr;
                if (mb > 0) wc2mb(cp, 0, wsrc, (int)bstr_wlen, bstr_mb, mb, nullptr, nullptr);
                uint64_t bytes = (uint64_t)bstr_mb_len;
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
    if (!tt_peek_copy(&cur_cb, pcb, sizeof(cur_cb))) return nullptr;
    ULONG req_cb = (ULONG)need;
    if (!pprop || cur_cb < req_cb) {
        tt_poke_copy(pcb, &req_cb, sizeof(req_cb));
        return nullptr;
    }
    if (!tt_probe_write_range(pprop, req_cb, &pst)) return nullptr;

    tt::TryBuf out;
    if (!out.resize(req_cb)) return nullptr;
    DWORD dw_type = v.vt;
    memcpy(out.bytes(), &dw_type, 4);
    BYTE *d = out.bytes() + 4;

    switch (v.vt) {
    case VT_EMPTY_: case VT_NULL_: break;
    case VT_I1_: case VT_UI1_: d[0] = v.bVal; break;
    case VT_I2_: case VT_UI2_: case VT_BOOL_: memcpy(d, &v.iVal, 2); break;
    case VT_I4_: case VT_UI4_: case VT_R4_: case VT_ERROR_: case VT_INT_: case VT_UINT_: memcpy(d, &v.lVal, 4); break;
    case VT_I8_: case VT_UI8_: case VT_R8_: case VT_CY_: case VT_DATE_: case VT_FILETIME_: memcpy(d, &v.uhVal, 8); break;
    case VT_CLSID_: memcpy(d, &clsid_snap, sizeof(GUID)); break;
    case VT_LPSTR_: {
        DWORD n = v.pszVal ? (DWORD)(str_len + 1) : 0;
        memcpy(d, &n, 4);
        if (n && str_len) memcpy(d + 4, astr_snap.data(), str_len);
        break;
    }
    case VT_LPWSTR_: {
        DWORD n = v.pwszVal ? (DWORD)(str_len + 1) : 0;
        memcpy(d, &n, 4);
        if (n && str_len) memcpy(d + 4, wstr_snap.data(), str_len * sizeof(WCHAR));
        break;
    }
    case VT_BLOB_: {
        DWORD n = v.blob.cb;
        memcpy(d, &n, 4);
        if (n) memcpy(d + 4, blob_snap.data(), n);
        break;
    }
    case VT_BSTR_: {
        if (!v.pwszVal) {
            DWORD n = 0;
            memcpy(d, &n, 4);
        } else if (CodePage == 1200) {
            DWORD bytes = (bstr_wlen + 1u) * 2u;
            memcpy(d, &bytes, 4);
            if (bstr_wlen) memcpy(d + 4, wstr_snap.data(), (size_t)bstr_wlen * sizeof(WCHAR));
        } else {
            DWORD bytes = (DWORD)bstr_mb_len;
            memcpy(d, &bytes, 4);
            if (bytes && bstr_mb) memcpy(d + 4, bstr_mb, bytes);
        }
        break;
    }
    default: break;
    }

    if (!tt_poke_copy(pprop, out.data(), req_cb)) return nullptr;
    if (!tt_poke_copy(pcb, &req_cb, sizeof(req_cb))) return nullptr;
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
    if (!tt_poke_copy(pnp, &nil, sizeof(nil))) return ST_ACCESS_VIOLATION;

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

    bool inserted = false;
    {
        tt::SysvScopedLock l(g_propset_lock);
        if (tt::try_hash_insert_probe(g_propsets)) {
            g_propsets.insert(obj);
            inserted = true;
        }
    }
    if (!inserted) {
        delete obj;
        return ST_NO_MEMORY;
    }
    void *out = obj;
    if (!tt_poke_copy(pnp, &out, sizeof(out))) {
        bool erased = false;
        {
            tt::SysvScopedLock l(g_propset_lock);
            erased = (g_propsets.erase(obj) != 0);
        }
        if (erased) delete obj;
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlClosePropertySet(void *np)
{
    NtPropSetObj *obj = nullptr;
    {
        tt::SysvScopedLock l(g_propset_lock);
        obj = lookup_propset_locked(np);
        if (!obj) return ST_INVALID_HANDLE;
        g_propsets.erase(obj);
    }
    delete obj;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlFlushPropertySet(void *np)
{
    tt::SysvScopedLock l(g_propset_lock);
    if (!lookup_propset_locked(np)) return ST_INVALID_HANDLE;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlQueryPropertySet(void *np, STATPROPSETSTG_ *pstatpsstg)
{
    NTSTATUS pst = 0;
    if (!pstatpsstg) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(pstatpsstg, sizeof(*pstatpsstg), &pst)) return pst;

    STATPROPSETSTG_ st = {};
    {
        tt::SysvScopedLock l(g_propset_lock);
        NtPropSetObj *obj = lookup_propset_locked(np);
        if (!obj) return ST_INVALID_HANDLE;
        st.fmtid = obj->fmtid;
        st.clsid = obj->clsid;
        st.grfFlags = obj->flags;
        st.ctime = obj->ctime;
        st.mtime = obj->mtime;
        st.atime = obj->atime;
        st.dwOSVersion = 0x0002000Au; /* Win32 NT */
    }
    if (!tt_poke_copy(pstatpsstg, &st, sizeof(st))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlSetPropertySetClassId(void *np, const GUID *pclsid)
{
    NTSTATUS pst = 0;
    if (!pclsid) return ST_INVALID_PARAMETER;
    GUID g = {};
    if (!tt_probe_read_val(pclsid, &g, &pst)) return pst;

    tt::SysvScopedLock l(g_propset_lock);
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
    if (cprop > 0 && (!rgpspec || !rgpropvar)) return ST_INVALID_PARAMETER;
    if (cprop > 0) {
        size_t b1 = 0, b2 = 0, b3 = 0;
        if (!tt::checked_mul((size_t)cprop, sizeof(PROPSPEC_), &b1) ||
            !tt::checked_mul((size_t)cprop, sizeof(PROPVARIANT_), &b2) ||
            !tt::checked_mul((size_t)cprop, sizeof(ULONG), &b3))
            return ST_INVALID_PARAMETER;
        if (!tt_probe_read_range(rgpspec, b1, &pst)) return pst;
        if (!tt_probe_read_range(rgpropvar, b2, &pst)) return pst;
        if (rgpropid && !tt_probe_write_range(rgpropid, b3, &pst)) return pst;
    }

    struct SetItem {
        bool is_propid = false;
        ULONG propid = 0;
        std::u16string name;
        bool is_empty = false;
        PROPVARIANT_ cloned = {};
        NTSTATUS err = ST_SUCCESS;
    };
    FallibleArr<SetItem> items;
    if (!items.alloc(cprop)) return ST_NO_MEMORY;
    size_t n_items = 0;
    auto free_items = [&]() {
        for (size_t i = 0; i < n_items; i++) pv_free_owned(items[i].cloned);
    };
    for (ULONG i = 0; i < cprop; i++) {
        PROPSPEC_ spec = {};
        if (!tt_peek_copy(&spec, &rgpspec[i], sizeof(spec))) { free_items(); return ST_ACCESS_VIOLATION; }
        PROPVARIANT_ val = {};
        if (!tt_peek_copy(&val, &rgpropvar[i], sizeof(val))) { free_items(); return ST_ACCESS_VIOLATION; }
        SetItem &item = items[n_items++];
        if (spec.ulKind == PRSPEC_PROPID_) {
            item.is_propid = true;
            item.propid = spec.propid;
        } else if (spec.ulKind == PRSPEC_LPWSTR_) {
            if (!spec.lpwstr) { item.err = ST_INVALID_PARAMETER; break; }
            size_t wlen = 0;
            if (!probe_wstr_len(spec.lpwstr, &wlen)) { item.err = ST_ACCESS_VIOLATION; break; }
            if (!tt::try_str_reset_resize(item.name, wlen)) { item.err = ST_NO_MEMORY; break; }
            if (wlen && !tt_peek_copy(item.name.data(), spec.lpwstr, wlen * sizeof(WCHAR))) { item.err = ST_ACCESS_VIOLATION; break; }
        } else {
            item.err = ST_INVALID_PARAMETER;
            break;
        }
        if (val.vt == VT_EMPTY_) {
            item.is_empty = true;
        } else if (!pv_clone(val, item.cloned)) {
            item.err = ST_NO_MEMORY;
            break;
        }
    }

    FallibleArr<ULONG> out_ids;
    if (rgpropid && !out_ids.alloc(n_items)) { free_items(); return ST_NO_MEMORY; }
    size_t n_out_ids = 0;
    NTSTATUS res = ST_SUCCESS;
    {
        tt::SysvScopedLock l(g_propset_lock);
        NtPropSetObj *obj = lookup_propset_locked(np);
        if (!obj) {
            res = ST_INVALID_HANDLE;
        } else {
            for (size_t idx = 0; idx < n_items; idx++) {
                auto &item = items[idx];
                if (item.err != ST_SUCCESS) { res = item.err; break; }
                ULONG pid = 0;
                bool named_miss = false;
                bool new_name = false;
                if (item.is_propid) {
                    pid = item.propid;
                } else {
                    pid = obj->find_name_id(item.name);
                    if (pid == 0) {
                        if (item.is_empty) {
                            named_miss = true;
                        } else {
                            pid = obj->alloc_propid(propidNameFirst);
                            if (pid == 0) { res = ST_NO_MEMORY; break; }
                            new_name = true;
                        }
                    }
                }
                if (item.is_empty) {
                    if (!named_miss) {
                        auto it = obj->props.find(pid);
                        if (it != obj->props.end()) {
                            pv_free_owned(it->second);
                            obj->props.erase(it);
                        }
                    }
                } else {
                    auto it = obj->props.find(pid);
                    size_t need_bytes = 0;
                    if (new_name && obj->names.find(pid) == obj->names.end())
                        need_bytes += sizeof(decltype(obj->names)::value_type) + 64u;
                    if (it == obj->props.end())
                        need_bytes += sizeof(decltype(obj->props)::value_type) + 64u;
                    if (need_bytes && !tt::try_alloc_probe(need_bytes)) {
                        res = ST_NO_MEMORY;
                        break;
                    }
                    if (new_name) obj->names[pid] = std::move(item.name);
                    if (it != obj->props.end()) {
                        pv_free_owned(it->second);
                        it->second = item.cloned;
                    } else {
                        obj->props.emplace(pid, item.cloned);
                    }
                    memset(&item.cloned, 0, sizeof(item.cloned));
                }
                if (rgpropid) out_ids[n_out_ids++] = pid;
            }
        }
    }
    free_items();
    if (rgpropid) {
        for (size_t i = 0; i < n_out_ids; i++)
            if (!tt_poke_copy(&rgpropid[i], &out_ids[i], sizeof(ULONG))) return ST_ACCESS_VIOLATION;
    }
    return res;
}

static WINAPI NTSTATUS tt_RtlQueryProperties(void *np, ULONG cprop, const PROPSPEC_ *rgpspec,
                                             ULONG *rgpropid, PROPVARIANT_ *rgpropvar, ULONG *pcpropFound)
{
    NTSTATUS pst = 0;
    if (pcpropFound) {
        if (!tt_probe_write_range(pcpropFound, sizeof(ULONG), &pst)) return pst;
        ULONG z = 0;
        if (!tt_poke_copy(pcpropFound, &z, sizeof(z))) return ST_ACCESS_VIOLATION;
    }
    if (cprop > 0 && (!rgpspec || !rgpropvar)) return ST_INVALID_PARAMETER;
    if (cprop > 0) {
        size_t b1 = 0, b2 = 0, b3 = 0;
        if (!tt::checked_mul((size_t)cprop, sizeof(PROPSPEC_), &b1) ||
            !tt::checked_mul((size_t)cprop, sizeof(PROPVARIANT_), &b2) ||
            !tt::checked_mul((size_t)cprop, sizeof(ULONG), &b3))
            return ST_INVALID_PARAMETER;
        if (!tt_probe_read_range(rgpspec, b1, &pst)) return pst;
        if (!tt_probe_write_range(rgpropvar, b2, &pst)) return pst;
        if (rgpropid && !tt_probe_write_range(rgpropid, b3, &pst)) return pst;
    }

    struct QueryReq {
        bool is_propid = false;
        ULONG propid = 0;
        std::u16string name;
        NTSTATUS err = ST_SUCCESS;
    };
    FallibleArr<QueryReq> reqs;
    if (!reqs.alloc(cprop)) return ST_NO_MEMORY;
    size_t n_reqs = 0;
    for (ULONG i = 0; i < cprop; i++) {
        PROPSPEC_ spec = {};
        if (!tt_peek_copy(&spec, &rgpspec[i], sizeof(spec))) return ST_ACCESS_VIOLATION;
        QueryReq &q = reqs[n_reqs++];
        if (spec.ulKind == PRSPEC_PROPID_) {
            q.is_propid = true;
            q.propid = spec.propid;
        } else if (spec.ulKind == PRSPEC_LPWSTR_) {
            if (!spec.lpwstr) { q.err = ST_INVALID_PARAMETER; break; }
            size_t wlen = 0;
            if (!probe_wstr_len(spec.lpwstr, &wlen)) { q.err = ST_ACCESS_VIOLATION; break; }
            if (!tt::try_str_reset_resize(q.name, wlen)) { q.err = ST_NO_MEMORY; break; }
            if (wlen && !tt_peek_copy(q.name.data(), spec.lpwstr, wlen * sizeof(WCHAR))) { q.err = ST_ACCESS_VIOLATION; break; }
        } else {
            q.err = ST_INVALID_PARAMETER;
            break;
        }
    }

    struct QuerySnap {
        ULONG pid = 0;
        bool present = false;
        PROPVARIANT_ raw = {};
        GUID guid = {};
        std::string astr;
        std::u16string wstr;
        tt::TryBuf blob;
        bool has_ptr = false;
    };
    FallibleArr<QuerySnap> snaps;
    if (!snaps.alloc(n_reqs)) return ST_NO_MEMORY;
    size_t n_snaps = 0;
    NTSTATUS res = ST_SUCCESS;
    {
        tt::SysvScopedLock l(g_propset_lock);
        NtPropSetObj *obj = lookup_propset_locked(np);
        if (!obj) return ST_INVALID_HANDLE;

        for (size_t qi = 0; qi < n_reqs; qi++) {
            const auto &q = reqs[qi];
            if (q.err != ST_SUCCESS) { res = q.err; break; }
            QuerySnap &s = snaps[n_snaps++];
            s.pid = q.is_propid ? q.propid : obj->find_name_id(q.name);
            auto it = obj->props.find(s.pid);
            if (it != obj->props.end()) {
                s.present = true;
                s.raw = it->second;
                switch (s.raw.vt) {
                case VT_CLSID_:
                    if (s.raw.puuid) { memcpy(&s.guid, s.raw.puuid, sizeof(GUID)); s.has_ptr = true; }
                    break;
                case VT_LPSTR_:
                    if (s.raw.pszVal) {
                        size_t alen = strlen(s.raw.pszVal);
                        if (!tt::try_str_reserve(s.astr, alen)) { res = ST_NO_MEMORY; break; }
                        s.astr.assign(s.raw.pszVal, alen);
                        s.has_ptr = true;
                    }
                    break;
                case VT_LPWSTR_:
                    if (s.raw.pwszVal) {
                        size_t n = 0;
                        while (s.raw.pwszVal[n]) n++;
                        if (!tt::try_str_reserve(s.wstr, n)) { res = ST_NO_MEMORY; break; }
                        s.wstr.assign(reinterpret_cast<const char16_t *>(s.raw.pwszVal), n);
                        s.has_ptr = true;
                    }
                    break;
                case VT_BLOB_:
                    if (s.raw.blob.cb > 0 && s.raw.blob.p) {
                        if (!s.blob.append(s.raw.blob.p, s.raw.blob.cb)) { res = ST_NO_MEMORY; break; }
                        s.has_ptr = true;
                    }
                    break;
                case VT_BSTR_:
                    if (s.raw.pwszVal) {
                        UINT blen = 0;
                        memcpy(&blen, reinterpret_cast<const BYTE *>(s.raw.pwszVal) - 4u, sizeof(blen));
                        size_t wn = blen / 2u;
                        if (!tt::try_str_reserve(s.wstr, wn)) { res = ST_NO_MEMORY; break; }
                        s.wstr.assign(reinterpret_cast<const char16_t *>(s.raw.pwszVal), wn);
                        s.has_ptr = true;
                    }
                    break;
                default: break;
                }
                if (res != ST_SUCCESS) break;
            }
        }
    }
    if (res != ST_SUCCESS) {
        if (rgpropid) {
            for (size_t i = 0; i < n_snaps; i++) tt_poke_copy(&rgpropid[i], &snaps[i].pid, sizeof(ULONG));
        }
        PROPVARIANT_ zero = {};
        for (size_t i = 0; i < n_snaps; i++) tt_poke_copy(&rgpropvar[i], &zero, sizeof(zero));
        return res;
    }

    FallibleArr<PROPVARIANT_> out_vars;
    if (!out_vars.alloc(n_snaps)) return ST_NO_MEMORY;
    ULONG found = 0;
    for (size_t i = 0; i < n_snaps; i++) {
        const auto &s = snaps[i];
        PROPVARIANT_ out = {};
        if (s.present) {
            out.vt = s.raw.vt;
            bool ok = true;
            switch (s.raw.vt) {
            case VT_EMPTY_: case VT_NULL_: break;
            case VT_I1_: case VT_UI1_: out.bVal = s.raw.bVal; break;
            case VT_I2_: case VT_UI2_: case VT_BOOL_: out.iVal = s.raw.iVal; break;
            case VT_I4_: case VT_UI4_: case VT_R4_: case VT_ERROR_: case VT_INT_: case VT_UINT_:
                out.lVal = s.raw.lVal; break;
            case VT_CLSID_:
                if (s.has_ptr) {
                    auto *p = static_cast<GUID *>(tt_heap_alloc(sizeof(GUID), false));
                    if (!p) ok = false; else { memcpy(p, &s.guid, sizeof(GUID)); out.puuid = p; }
                }
                break;
            case VT_LPSTR_:
                if (s.has_ptr) {
                    auto *p = static_cast<char *>(tt_heap_alloc(s.astr.size() + 1, false));
                    if (!p) ok = false; else { memcpy(p, s.astr.data(), s.astr.size()); p[s.astr.size()] = '\0'; out.pszVal = p; }
                }
                break;
            case VT_LPWSTR_:
                if (s.has_ptr) {
                    auto *p = static_cast<WCHAR *>(tt_heap_alloc((s.wstr.size() + 1) * sizeof(WCHAR), false));
                    if (!p) ok = false; else { memcpy(p, s.wstr.data(), s.wstr.size() * sizeof(WCHAR)); p[s.wstr.size()] = 0; out.pwszVal = p; }
                }
                break;
            case VT_BLOB_:
                out.blob.cb = s.raw.blob.cb;
                if (s.has_ptr) {
                    auto *p = static_cast<BYTE *>(tt_heap_alloc(s.blob.size(), false));
                    if (!p) ok = false; else { memcpy(p, s.blob.data(), s.blob.size()); out.blob.p = p; }
                }
                break;
            case VT_BSTR_:
                if (s.has_ptr) {
                    out.pwszVal = tt_alloc_bstr(s.wstr);
                    if (!out.pwszVal) ok = false;
                }
                break;
            default:
                out.uhVal = s.raw.uhVal;
                break;
            }
            if (!ok) {
                for (size_t j = 0; j < i; j++) pv_free_owned(out_vars[j]);
                if (rgpropid) {
                    for (size_t j = 0; j <= i; j++) tt_poke_copy(&rgpropid[j], &snaps[j].pid, sizeof(ULONG));
                }
                PROPVARIANT_ zero = {};
                for (size_t j = 0; j < i; j++) tt_poke_copy(&rgpropvar[j], &zero, sizeof(zero));
                return ST_NO_MEMORY;
            }
            found++;
        }
        out_vars[i] = out;
    }
    auto rollback_query = [&](size_t written_vars) {
        PROPVARIANT_ zero = {};
        for (size_t j = 0; j < written_vars; j++) tt_poke_copy(&rgpropvar[j], &zero, sizeof(zero));
        for (size_t j = 0; j < n_snaps; j++) pv_free_owned(out_vars[j]);
        if (pcpropFound) { ULONG z = 0; tt_poke_copy(pcpropFound, &z, sizeof(z)); }
    };
    if (rgpropid) {
        for (size_t i = 0; i < n_snaps; i++) {
            if (!tt_poke_copy(&rgpropid[i], &snaps[i].pid, sizeof(ULONG))) {
                rollback_query(0);
                return ST_ACCESS_VIOLATION;
            }
        }
    }
    for (size_t i = 0; i < n_snaps; i++) {
        if (!tt_poke_copy(&rgpropvar[i], &out_vars[i], sizeof(PROPVARIANT_))) {
            rollback_query(i);
            return ST_ACCESS_VIOLATION;
        }
    }
    if (pcpropFound && !tt_poke_copy(pcpropFound, &found, sizeof(found))) {
        rollback_query(n_snaps);
        return ST_ACCESS_VIOLATION;
    }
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
    size_t stat_b = 0;
    if (want > 0 && rgstat && (!tt::checked_mul((size_t)want, sizeof(STATPROPSTG_), &stat_b) ||
                               !tt_probe_write_range(rgstat, stat_b, &pst)))
        return pst ? pst : ST_INVALID_PARAMETER;

    struct EnumSnap {
        ULONG propid = 0;
        WORD vt = 0;
        bool has_name = false;
        std::u16string name;
    };
    std::vector<EnumSnap> snaps;
    ULONG got = 0;
    NTSTATUS enum_err = ST_SUCCESS;
    {
        tt::SysvScopedLock l(g_propset_lock);
        NtPropSetObj *obj = lookup_propset_locked(np);
        if (!obj) return ST_INVALID_HANDLE;

        ULONG idx = 0;
        for (const auto &kv : obj->props) {
            if (idx < key) { idx++; continue; }
            if (got >= want) break;
            if (rgstat) {
                EnumSnap es;
                es.propid = kv.first;
                es.vt = kv.second.vt;
                auto nit = obj->names.find(kv.first);
                if (nit != obj->names.end()) {
                    es.has_name = true;
                    if (!tt::try_str_reserve(es.name, nit->second.size())) { enum_err = ST_NO_MEMORY; break; }
                    es.name = nit->second;
                }
                if (!tt::try_vec_grow(snaps, snaps.size() + 1)) { enum_err = ST_NO_MEMORY; break; }
                snaps.push_back(std::move(es));
            }
            got++;
            idx++;
        }
    }
    if (enum_err != ST_SUCCESS) return enum_err;
    FallibleArr<STATPROPSTG_> out;
    if (rgstat) {
        if (!out.alloc(snaps.size())) return ST_NO_MEMORY;
        for (size_t i = 0; i < snaps.size(); i++) {
            out[i].propid = snaps[i].propid;
            out[i].vt = snaps[i].vt;
            if (snaps[i].has_name) {
                size_t n = snaps[i].name.size();
                auto *ws = static_cast<WCHAR *>(tt_heap_alloc((n + 1) * sizeof(WCHAR), false));
                if (!ws) {
                    for (size_t j = 0; j < i; j++) {
                        if (out[j].lpwstrName) tt_heap_free(out[j].lpwstrName);
                    }
                    STATPROPSTG_ zero = {};
                    for (size_t j = 0; j < i; j++) tt_poke_copy(&rgstat[j], &zero, sizeof(zero));
                    return ST_NO_MEMORY;
                }
                memcpy(ws, snaps[i].name.data(), n * sizeof(WCHAR));
                ws[n] = 0;
                out[i].lpwstrName = ws;
            }
        }
        auto rollback_enum = [&](size_t written_stats) {
            STATPROPSTG_ zero = {};
            for (size_t j = 0; j < written_stats; j++) tt_poke_copy(&rgstat[j], &zero, sizeof(zero));
            for (size_t j = 0; j < snaps.size(); j++) {
                if (out[j].lpwstrName) tt_heap_free(out[j].lpwstrName);
            }
        };
        for (size_t i = 0; i < snaps.size(); i++) {
            if (!tt_poke_copy(&rgstat[i], &out[i], sizeof(STATPROPSTG_))) {
                rollback_enum(i);
                return ST_ACCESS_VIOLATION;
            }
        }
        ULONG next_key = key + got;
        if (!tt_poke_copy(pkey, &next_key, sizeof(next_key))) {
            rollback_enum(snaps.size());
            return ST_ACCESS_VIOLATION;
        }
        if (!tt_poke_copy(pcprop, &got, sizeof(got))) {
            tt_poke_copy(pkey, &key, sizeof(key));
            rollback_enum(snaps.size());
            return ST_ACCESS_VIOLATION;
        }
        return ST_SUCCESS;
    }
    ULONG next_key = key + got;
    if (!tt_poke_copy(pkey, &next_key, sizeof(next_key))) return ST_ACCESS_VIOLATION;
    if (!tt_poke_copy(pcprop, &got, sizeof(got))) {
        tt_poke_copy(pkey, &key, sizeof(key));
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlSetPropertyNames(void *np, ULONG cprop, const ULONG *rgpropid,
                                              const WCHAR *const *rglpwstrName)
{
    NTSTATUS pst = 0;
    if (cprop > 0 && (!rgpropid || !rglpwstrName)) return ST_INVALID_PARAMETER;
    if (cprop > 0) {
        size_t b1 = 0, b2 = 0;
        if (!tt::checked_mul((size_t)cprop, sizeof(ULONG), &b1) ||
            !tt::checked_mul((size_t)cprop, sizeof(WCHAR *), &b2))
            return ST_INVALID_PARAMETER;
        if (!tt_probe_read_range(rgpropid, b1, &pst)) return pst;
        if (!tt_probe_read_range(rglpwstrName, b2, &pst)) return pst;
    }

    struct NameItem {
        ULONG pid = 0;
        bool erase = false;
        std::u16string name;
        NTSTATUS err = ST_SUCCESS;
    };
    FallibleArr<NameItem> items;
    if (!items.alloc(cprop)) return ST_NO_MEMORY;
    size_t n_items = 0;
    for (ULONG i = 0; i < cprop; i++) {
        NameItem &item = items[n_items++];
        memcpy(&item.pid, &rgpropid[i], sizeof(item.pid));
        const WCHAR *ws = nullptr;
        memcpy(&ws, &rglpwstrName[i], sizeof(ws));
        if (!ws) {
            item.erase = true;
        } else {
            size_t wlen = 0;
            if (!probe_wstr_len(ws, &wlen)) {
                item.err = ST_ACCESS_VIOLATION;
                break;
            }
            if (!tt::try_str_reserve(item.name, wlen)) {
                item.err = ST_NO_MEMORY;
                break;
            }
            item.name.assign(reinterpret_cast<const char16_t *>(ws), wlen);
        }
    }

    tt::SysvScopedLock l(g_propset_lock);
    NtPropSetObj *obj = lookup_propset_locked(np);
    if (!obj) return ST_INVALID_HANDLE;

    for (size_t i = 0; i < n_items; i++) {
        auto &item = items[i];
        if (item.err != ST_SUCCESS) return item.err;
        if (item.erase) obj->names.erase(item.pid);
        else {
            auto it = obj->names.find(item.pid);
            if (it != obj->names.end()) {
                it->second = std::move(item.name);
            } else {
                if (!tt::try_alloc_probe(sizeof(decltype(obj->names)::value_type) + 64u))
                    return ST_NO_MEMORY;
                obj->names.emplace(item.pid, std::move(item.name));
            }
        }
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlQueryPropertyNames(void *np, ULONG cprop, const ULONG *rgpropid, WCHAR **rglpwstrName)
{
    NTSTATUS pst = 0;
    if (cprop > 0 && (!rgpropid || !rglpwstrName)) return ST_INVALID_PARAMETER;
    if (cprop > 0) {
        size_t b1 = 0, b2 = 0;
        if (!tt::checked_mul((size_t)cprop, sizeof(ULONG), &b1) ||
            !tt::checked_mul((size_t)cprop, sizeof(WCHAR *), &b2))
            return ST_INVALID_PARAMETER;
        if (!tt_probe_read_range(rgpropid, b1, &pst)) return pst;
        if (!tt_probe_write_range(rglpwstrName, b2, &pst)) return pst;
    }

    FallibleArr<ULONG> pids;
    if (!pids.alloc(cprop)) return ST_NO_MEMORY;
    if (cprop > 0 && !tt_peek_copy(pids.p, rgpropid, (size_t)cprop * sizeof(ULONG))) return ST_ACCESS_VIOLATION;

    FallibleArr<std::pair<bool, std::u16string>> found_names;
    if (!found_names.alloc(cprop)) return ST_NO_MEMORY;
    NTSTATUS qn_err = ST_SUCCESS;
    {
        tt::SysvScopedLock l(g_propset_lock);
        NtPropSetObj *obj = lookup_propset_locked(np);
        if (!obj) return ST_INVALID_HANDLE;
        for (ULONG i = 0; i < cprop; i++) {
            auto it = obj->names.find(pids[i]);
            if (it != obj->names.end()) {
                if (!tt::try_str_reserve(found_names[i].second, it->second.size())) { qn_err = ST_NO_MEMORY; break; }
                found_names[i].first = true;
                found_names[i].second = it->second;
            }
        }
    }
    if (qn_err != ST_SUCCESS) return qn_err;

    FallibleArr<WCHAR *> outs;
    if (!outs.alloc(cprop)) return ST_NO_MEMORY;
    for (ULONG i = 0; i < cprop; i++) {
        if (found_names[i].first) {
            size_t n = found_names[i].second.size();
            WCHAR *out = static_cast<WCHAR *>(tt_heap_alloc((n + 1) * sizeof(WCHAR), false));
            if (!out) {
                for (ULONG j = 0; j < i; j++) {
                    if (outs[j]) tt_heap_free(outs[j]);
                    WCHAR *nil = nullptr;
                    tt_poke_copy(&rglpwstrName[j], &nil, sizeof(nil));
                }
                return ST_NO_MEMORY;
            }
            memcpy(out, found_names[i].second.data(), n * sizeof(WCHAR));
            out[n] = 0;
            outs[i] = out;
        }
    }
    for (ULONG i = 0; i < cprop; i++) {
        if (!tt_poke_copy(&rglpwstrName[i], &outs[i], sizeof(WCHAR *))) {
            WCHAR *nil = nullptr;
            for (ULONG j = 0; j < i; j++) tt_poke_copy(&rglpwstrName[j], &nil, sizeof(nil));
            for (ULONG j = 0; j < cprop; j++) if (outs[j]) tt_heap_free(outs[j]);
            return ST_ACCESS_VIOLATION;
        }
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
    if (!tt_poke_copy(OutContext, &nil, sizeof(nil))) return ST_ACCESS_VIOLATION;
    if (!RootDirectory) return ST_INVALID_HANDLE;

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
    NTSTATUS st = tt_nt_create_key_internal(&rx_key, 0x000F003Fu /* KEY_ALL_ACCESS */, &oa, 0, nullptr, 0, &disp, false, true);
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

    if (!tt_poke_copy(OutContext, &ctx, sizeof(ctx))) {
        tt_heap_free(ctx);
        API(nt_close, "ntdll", NtClose, NTSTATUS (WINAPI *NtClose_t)(HANDLE));
        if (nt_close) nt_close(rx_key);
        return ST_ACCESS_VIOLATION;
    }
    return (disp == 1 /* REG_CREATED_NEW_KEY */) ? ST_RXACT_STATE_CREATED : ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlStartRXact(RTL_RXACT_CONTEXT_ *Context)
{
    NTSTATUS pst = 0;
    if (!Context) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(Context, sizeof(*Context), &pst)) return pst;
    RTL_RXACT_CONTEXT_ snap = {};
    if (!tt_peek_copy(&snap, Context, sizeof(snap))) return ST_ACCESS_VIOLATION;
    if (!snap.HandlesValid || !snap.RXactKey) return ST_INVALID_PARAMETER;
    {
        tt::SysvScopedLock l(g_rxact_lock);
        if (g_rxacts.count(Context)) return ST_RXACT_INVALID_STATE;
    }
    RTL_RXACT_LOG_ *log = static_cast<RTL_RXACT_LOG_ *>(tt_heap_alloc(sizeof(RTL_RXACT_LOG_), true));
    if (!log) return ST_NO_MEMORY;
    log->OperationCount = 0;
    log->LogSize = sizeof(RTL_RXACT_LOG_);
    log->LogSizeInUse = sizeof(RTL_RXACT_LOG_);
    NTSTATUS st = ST_SUCCESS;
    {
        tt::SysvScopedLock l(g_rxact_lock);
        if (g_rxacts.count(Context)) st = ST_RXACT_INVALID_STATE;
        else if (!tt::try_hash_insert_probe(g_rxacts)) st = ST_NO_MEMORY;
        else g_rxacts.emplace(Context, RxactState{ Context, true, log, {} });
    }
    if (st != ST_SUCCESS) {
        tt_heap_free(log);
        return st;
    }
    if (!tt_poke_copy(&Context->RXactLog, &log, sizeof(log))) {
        RxactState dropped;
        bool owned = false;
        {
            tt::SysvScopedLock l(g_rxact_lock);
            auto it = g_rxacts.find(Context);
            if (it != g_rxacts.end() && it->second.owned_log == log) {
                dropped = std::move(it->second);
                g_rxacts.erase(it);
                owned = true;
            }
        }
        if (owned) tt_heap_free(log);
        return ST_ACCESS_VIOLATION;
    }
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

    tt::TryBuf data;
    if (Operation == RXACT_OP_SET_VALUE || Operation == RXACT_OP_SET_ATTR) {
        if (NewKeyValueLength > 0) {
            if (!NewKeyValue) return ST_INVALID_PARAMETER;
            if (!tt_probe_read_range(NewKeyValue, NewKeyValueLength, &pst)) return pst;
            BYTE chunk[2048];
            for (ULONG off = 0; off < NewKeyValueLength; ) {
                ULONG take = std::min<ULONG>(NewKeyValueLength - off, (ULONG)sizeof(chunk));
                if (!tt_peek_copy(chunk, static_cast<const BYTE *>(NewKeyValue) + off, take))
                    return ST_ACCESS_VIOLATION;
                if (!data.append(chunk, take)) return ST_NO_MEMORY;
                off += take;
            }
        }
    }

    RTL_RXACT_CONTEXT_ snap = {};
    if (!tt_probe_read_val(Context, &snap, &pst)) return pst;

    tt::SysvScopedLock l(g_rxact_lock);
    auto it = g_rxacts.find(Context);
    if (it == g_rxacts.end())
        return (snap.HandlesValid && snap.RXactKey) ? ST_RXACT_INVALID_STATE : ST_INVALID_PARAMETER;
    if (!it->second.in_tx) return ST_RXACT_INVALID_STATE;
    if (!tt::try_vec_grow(it->second.actions, it->second.actions.size() + 1))
        return ST_NO_MEMORY;

    if (RTL_RXACT_LOG_ *log = it->second.owned_log) {
        RTL_RXACT_LOG_ lcopy = {};
        if (!tt_peek_copy(&lcopy, log, sizeof(lcopy))) return ST_ACCESS_VIOLATION;
        lcopy.OperationCount++;
        uint64_t add = (uint64_t)NewKeyValueLength + 32ull;
        if ((uint64_t)lcopy.LogSizeInUse + add <= 0x7FFFFFFFull) {
            lcopy.LogSizeInUse = (ULONG)((uint64_t)lcopy.LogSizeInUse + add);
            if (lcopy.LogSize < lcopy.LogSizeInUse)
                lcopy.LogSize = lcopy.LogSizeInUse;
        }
        if (!tt_poke_copy(log, &lcopy, sizeof(lcopy))) return ST_ACCESS_VIOLATION;
    }

    RxactAction act;
    act.op = Operation;
    act.subkey = std::move(subkey);
    act.key_handle = KeyHandle;
    act.value_name = std::move(attr);
    act.value_type = NewKeyType;
    act.value_data = std::move(data);
    it->second.actions.push_back(std::move(act));
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlAddActionToRXact(RTL_RXACT_CONTEXT_ *Context, ULONG Operation,
                                              const UNICODE_STRING *SubKeyName, ULONG NewKeyType,
                                              const void *NewKeyValue, ULONG NewKeyValueLength)
{
    if (Operation != RXACT_OP_DELETE && Operation != RXACT_OP_SET_VALUE)
        return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!Context) return ST_INVALID_PARAMETER;
    RTL_RXACT_CONTEXT_ snap = {};
    if (!tt_probe_read_val(Context, &snap, &pst)) return pst;
    bool started;
    {
        tt::SysvScopedLock l(g_rxact_lock);
        started = g_rxacts.count(Context);
    }
    if (!started && snap.HandlesValid && snap.RXactKey) {   /* as rxact_apply_impl (CONST-175) */
        tt_raise_av(false, (const void *)offsetof(RTL_RXACT_LOG_, LogSizeInUse));
        return ST_ACCESS_VIOLATION;
    }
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
    NTSTATUS pst = 0;
    if (!Context) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(Context, sizeof(*Context), &pst)) return pst;

    RTL_RXACT_CONTEXT_ snap = {};
    if (!tt_peek_copy(&snap, Context, sizeof(snap))) return ST_ACCESS_VIOLATION;
    HANDLE root_key = snap.RootRegistryKey;
    std::vector<RxactAction> ops;
    RTL_RXACT_LOG_ *old_log = nullptr;
    bool started = false;
    {
        tt::SysvScopedLock l(g_rxact_lock);
        auto it = g_rxacts.find(Context);
        if (it == g_rxacts.end() && !(snap.HandlesValid && snap.RXactKey)) return ST_INVALID_PARAMETER;
        started = it != g_rxacts.end() && it->second.in_tx;
        if (started) {
            ops.swap(it->second.actions);
            old_log = it->second.owned_log;
            g_rxacts.erase(it);
        }
    }
    if (!started) {   /* Win11 26100 reads the log of a transaction that is not started, a NULL pointer, unchecked */
        tt_raise_av(false, (const void *)(flush ? offsetof(RTL_RXACT_LOG_, LogSizeInUse) : offsetof(RTL_RXACT_LOG_, OperationCount)));
        return ST_ACCESS_VIOLATION;
    }
    if (old_log) tt_heap_free(old_log);
    void *nil = nullptr;
    if (!tt_poke_copy(&Context->RXactLog, &nil, sizeof nil)) return ST_ACCESS_VIOLATION;

    API(nt_del_key, "ntdll", NtDeleteKey,
        NTSTATUS (WINAPI *NtDeleteKey_t)(HANDLE));
    API(nt_flush_key, "ntdll", NtFlushKey,
        NTSTATUS (WINAPI *NtFlushKey_t)(HANDLE));
    API(nt_close, "ntdll", NtClose,
        NTSTATUS (WINAPI *NtClose_t)(HANDLE));

    if (!nt_del_key || !nt_close)
        return ST_NOT_SUPPORTED;

    NTSTATUS final_st = ST_SUCCESS;
    for (const auto &act : ops) {
        UNICODE_STRING key_us = {};
        key_us.Length = (USHORT)(act.subkey.size() * sizeof(WCHAR));
        key_us.MaximumLength = (USHORT)((act.subkey.size() + 1) * sizeof(WCHAR));
        key_us.Buffer = const_cast<WCHAR *>(reinterpret_cast<const WCHAR *>(act.subkey.c_str()));
        UNICODE_STRING val_us = {};
        val_us.Length = (USHORT)(act.value_name.size() * sizeof(WCHAR));
        val_us.MaximumLength = (USHORT)((act.value_name.size() + 1) * sizeof(WCHAR));
        val_us.Buffer = const_cast<WCHAR *>(reinterpret_cast<const WCHAR *>(act.value_name.c_str()));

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
                NTSTATUS st = tt_nt_create_key_internal(&h, 0x000F003Fu /* KEY_ALL_ACCESS */, &oa, 0, nullptr, 0, &disp, false, true);
                if (st < 0) {
                    if (final_st == ST_SUCCESS) final_st = st;
                    continue;
                }
                opened = true;
            }
            const void *data_ptr = act.value_data.size() ? act.value_data.data() : nullptr;
            NTSTATUS st = tt_nt_set_value_key_internal(h, &val_us, 0, act.value_type, data_ptr, (ULONG)act.value_data.size(), false);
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
                NTSTATUS st = tt_nt_open_key_ex_internal(&h, acc, &oa, 0, false);
                if (st < 0) {
                    if (final_st == ST_SUCCESS) final_st = st;
                    continue;
                }
                opened = true;
            }
            NTSTATUS st = del_value ? tt_nt_delete_value_key_internal(h, &val_us) : nt_del_key(h);
            if (st < 0 && final_st == ST_SUCCESS) final_st = st;
            if (opened) nt_close(h);
        }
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
    NTSTATUS pst = 0;
    if (!Context) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(Context, sizeof(*Context), &pst)) return pst;
    RTL_RXACT_CONTEXT_ snap = {};
    if (!tt_peek_copy(&snap, Context, sizeof(snap))) return ST_ACCESS_VIOLATION;
    RTL_RXACT_LOG_ *old_log = nullptr;
    {
        tt::SysvScopedLock l(g_rxact_lock);
        auto it = g_rxacts.find(Context);
        if (it == g_rxacts.end())
            return (snap.HandlesValid && snap.RXactKey) ? ST_RXACT_INVALID_STATE : ST_INVALID_PARAMETER;
        if (!it->second.in_tx) return ST_RXACT_INVALID_STATE;
        old_log = it->second.owned_log;
        g_rxacts.erase(it);
    }
    if (old_log) tt_heap_free(old_log);
    void *nil = nullptr;
    if (!tt_poke_copy(&Context->RXactLog, &nil, sizeof nil)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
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
    TT_X(RtlStartRXact))
