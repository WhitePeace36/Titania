/*
 * propsys.dll: Windows Property System.
 *
 * Implements the in-memory property store (PSCreateMemoryPropertyStore: IPropertyStore,
 * IPropertyStoreCache, INamedPropertyStore, plus DllGetClassObject for CLSID_InMemoryPropertyStore),
 * PROPVARIANT initializers (InitPropVariantFromCLSID, InitPropVariantFromStringVector,
 * InitPropVariantFromBuffer, InitPropVariantFromGUIDAsString, InitVariantFromGUIDAsString),
 * PROPVARIANT / VARIANT comparisons (VariantCompare, PropVariantCompareEx), property-key name and
 * string conversions (PSGetPropertyKeyFromName, PSGetNameFromPropertyKey, PSPropertyKeyFromString,
 * PSStringFromPropertyKey), and PropVariantTo* helpers (complementing the numeric converters in
 * src/mfplat.cpp).
 */
#include "titania.h"
#include "com.h"
#include <ctype.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits>
#include <string>
#include <vector>

/* COM interfaces outside anonymous namespace (CLAUDE.md) */
struct IPropertyStore_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(DWORD *cProps) = 0;
    virtual HRESULT WINAPI GetAt(DWORD iProp, PROPERTYKEY *pkey) = 0;
    virtual HRESULT WINAPI GetValue(const PROPERTYKEY *key, PROPVARIANT *pv) = 0;
    virtual HRESULT WINAPI SetValue(const PROPERTYKEY *key, const PROPVARIANT *pv) = 0;
    virtual HRESULT WINAPI Commit() = 0;
};

struct IPropertyStoreCache_ : IPropertyStore_ {
    virtual HRESULT WINAPI GetState(const PROPERTYKEY *key, DWORD *pstate) = 0;
    virtual HRESULT WINAPI GetValueAndState(const PROPERTYKEY *key, PROPVARIANT *pv, DWORD *pstate) = 0;
    virtual HRESULT WINAPI SetState(const PROPERTYKEY *key, DWORD state) = 0;
    virtual HRESULT WINAPI SetValueAndState(const PROPERTYKEY *key, const PROPVARIANT *pv, DWORD state) = 0;
};

struct INamedPropertyStore_ : tt::IUnknown {
    virtual HRESULT WINAPI GetNamedValue(const WCHAR *pszName, PROPVARIANT *ppropvar) = 0;
    virtual HRESULT WINAPI SetNamedValue(const WCHAR *pszName, const PROPVARIANT *propvar) = 0;
    virtual HRESULT WINAPI GetNameCount(DWORD *pdwCount) = 0;
    virtual HRESULT WINAPI GetNameAt(DWORD iProp, WCHAR **pbstrName) = 0;
};

struct IClassFactory_ps : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID *riid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};

struct IPropertyDescription_ : tt::IUnknown {
    virtual HRESULT WINAPI GetPropertyKey(PROPERTYKEY *pkey) = 0;
    virtual HRESULT WINAPI GetCanonicalName(WCHAR **ppszName) = 0;
    virtual HRESULT WINAPI GetPropertyType(USHORT *pvartype) = 0;
    virtual HRESULT WINAPI GetDisplayName(WCHAR **ppszName) = 0;
    virtual HRESULT WINAPI GetEditInvitation(WCHAR **ppszInvite) = 0;
    virtual HRESULT WINAPI GetTypeFlags(DWORD mask, DWORD *ppdtFlags) = 0;
    virtual HRESULT WINAPI GetViewFlags(DWORD *ppdvFlags) = 0;
    virtual HRESULT WINAPI GetDefaultColumnWidth(UINT *pcxChars) = 0;
    virtual HRESULT WINAPI GetDisplayType(int *pdisplaytype) = 0;
    virtual HRESULT WINAPI GetColumnState(DWORD *pcsFlags) = 0;
    virtual HRESULT WINAPI GetGroupingRange(int *pgr) = 0;
    virtual HRESULT WINAPI GetRelativeDescriptionType(int *prdt) = 0;
    virtual HRESULT WINAPI GetRelativeDescription(const PROPVARIANT *pv1, const PROPVARIANT *pv2, WCHAR **d1, WCHAR **d2) = 0;
    virtual HRESULT WINAPI GetSortDescription(int *psd) = 0;
    virtual HRESULT WINAPI GetSortDescriptionLabel(BOOL fDescending, WCHAR **ppszDescription) = 0;
    virtual HRESULT WINAPI GetAggregationType(int *paggtype) = 0;
    virtual HRESULT WINAPI GetConditionType(int *pcontype, int *popDefault) = 0;
    virtual HRESULT WINAPI GetEnumTypeList(const GUID *riid, void **ppv) = 0;
    virtual HRESULT WINAPI CoerceToCanonicalValue(PROPVARIANT *ppropvar) = 0;
    virtual HRESULT WINAPI FormatForDisplay(const PROPVARIANT *propvar, DWORD pdfFlags, WCHAR **ppszDisplay) = 0;
    virtual HRESULT WINAPI IsValueCanonical(const PROPVARIANT *propvar) = 0;
};

struct IPropertyDescription2_ : IPropertyDescription_ {
    virtual HRESULT WINAPI GetImageReferenceForValue(const PROPVARIANT *propvar, WCHAR **ppszImageRes) = 0;
};

struct IPropertyDescriptionList_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(UINT *pcElem) = 0;
    virtual HRESULT WINAPI GetAt(UINT iElem, const GUID *riid, void **ppv) = 0;
};

struct IPropertySystem_ : tt::IUnknown {
    virtual HRESULT WINAPI GetPropertyDescription(const PROPERTYKEY *propkey, const GUID *riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetPropertyDescriptionByName(const WCHAR *pszCanonicalName, const GUID *riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetPropertyDescriptionListFromString(const WCHAR *pszPropList, const GUID *riid, void **ppv) = 0;
    virtual HRESULT WINAPI EnumeratePropertyDescriptions(int filterOn, const GUID *riid, void **ppv) = 0;
    virtual HRESULT WINAPI FormatForDisplay(const PROPERTYKEY *key, const PROPVARIANT *propvar, DWORD pdff, WCHAR *pszText, DWORD cchText) = 0;
    virtual HRESULT WINAPI FormatForDisplayAlloc(const PROPERTYKEY *key, const PROPVARIANT *propvar, DWORD pdff, WCHAR **ppszDisplay) = 0;
    virtual HRESULT WINAPI RegisterPropertySchema(const WCHAR *pszPath) = 0;
    virtual HRESULT WINAPI UnregisterPropertySchema(const WCHAR *pszPath) = 0;
    virtual HRESULT WINAPI RefreshPropertySchema() = 0;
};

struct PROPSPEC_ps { ULONG ulKind; union { ULONG propid; WCHAR *lpwstr; }; };
struct STATPROPSTG_ps { WCHAR *lpwstrName; ULONG propid; USHORT vt; };
struct FILETIME_ps { DWORD dwLowDateTime; DWORD dwHighDateTime; };
struct STATPROPSETSTG_ps { GUID fmtid, clsid; DWORD grfFlags; FILETIME_ps mtime, ctime, atime; DWORD dwOSVersion; };

struct IEnumSTATPROPSTG_ps : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, STATPROPSTG_ps *out, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumSTATPROPSTG_ps **out) = 0;
};

struct IPropertyStorage_ps : tt::IUnknown {
    virtual HRESULT WINAPI ReadMultiple(ULONG n, const PROPSPEC_ps *spec, PROPVARIANT *out) = 0;
    virtual HRESULT WINAPI WriteMultiple(ULONG n, const PROPSPEC_ps *spec, const PROPVARIANT *in, ULONG first) = 0;
    virtual HRESULT WINAPI DeleteMultiple(ULONG n, const PROPSPEC_ps *spec) = 0;
    virtual HRESULT WINAPI ReadPropertyNames(ULONG n, const ULONG *ids, WCHAR **names) = 0;
    virtual HRESULT WINAPI WritePropertyNames(ULONG n, const ULONG *ids, WCHAR *const *names) = 0;
    virtual HRESULT WINAPI DeletePropertyNames(ULONG n, const ULONG *ids) = 0;
    virtual HRESULT WINAPI Commit(DWORD flags) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI Enum(IEnumSTATPROPSTG_ps **out) = 0;
    virtual HRESULT WINAPI SetTimes(const FILETIME_ps *c, const FILETIME_ps *a, const FILETIME_ps *m) = 0;
    virtual HRESULT WINAPI SetClass(const GUID &clsid) = 0;
    virtual HRESULT WINAPI Stat(STATPROPSETSTG_ps *st) = 0;
};

struct IEnumSTATPROPSETSTG_ps : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, STATPROPSETSTG_ps *out, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumSTATPROPSETSTG_ps **out) = 0;
};

struct IPropertySetStorage_ps : tt::IUnknown {
    virtual HRESULT WINAPI Create(const GUID &fmtid, const GUID *clsid, DWORD flags, DWORD mode, IPropertyStorage_ps **out) = 0;
    virtual HRESULT WINAPI Open(const GUID &fmtid, DWORD mode, IPropertyStorage_ps **out) = 0;
    virtual HRESULT WINAPI Delete(const GUID &fmtid) = 0;
    virtual HRESULT WINAPI Enum(IEnumSTATPROPSETSTG_ps **out) = 0;
};

namespace {

constexpr HRESULT E_POINTER_ = (HRESULT)0x80004003;
constexpr HRESULT E_INVALIDARG_ = (HRESULT)0x80070057;
constexpr HRESULT E_OUTOFMEMORY_ = (HRESULT)0x8007000E;
constexpr HRESULT E_FAIL_ = (HRESULT)0x80004005;
constexpr HRESULT E_NOINTERFACE_ = (HRESULT)0x80004002;
constexpr HRESULT CLASS_E_NOAGGREGATION_ = (HRESULT)0x80040110;
constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_ = (HRESULT)0x80040111;
constexpr HRESULT TYPE_E_ELEMENTNOTFOUND_ = (HRESULT)0x8002802B;
constexpr HRESULT DISP_E_TYPEMISMATCH_ = (HRESULT)0x80020005;
constexpr HRESULT HRESULT_INSUFFICIENT_BUFFER_ = (HRESULT)0x8007007A;
constexpr HRESULT HRESULT_ARITH_OVERFLOW_ = (HRESULT)0x80070216;
constexpr USHORT VT_FILETIME_ = 64;

/* PropVariantCompareEx flags & units */
constexpr int PVCU_DEFAULT_ = 0;
constexpr int PVCU_SECOND_ = 1;
constexpr int PVCU_MINUTE_ = 2;
constexpr int PVCU_HOUR_ = 3;
constexpr int PVCU_DAY_ = 4;
constexpr int PVCU_MONTH_ = 5;
constexpr int PVCU_YEAR_ = 6;

constexpr int PVCF_TREATEMPTYASGREATERTHAN_ = 0x00000001;
constexpr int PVCF_USESTRCMP_ = 0x00000002;
constexpr int PVCF_USESTRCMPC_ = 0x00000004;
constexpr int PVCF_USESTRCMPI_ = 0x00000008;
constexpr int PVCF_USESTRCMPIC_ = 0x00000010;
constexpr int PVCF_DIGITSASNUMBERS_CASESENSITIVE_ = 0x00000040;

constexpr DWORD PSC_NORMAL_ = 0;

TT_GUID(IID_IPropertyStore_, 0x886D8EEB, 0x8CF2, 0x4446, 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99);
TT_GUID(IID_IPropertyStoreCache_, 0x3017056D, 0x9A91, 0x4E90, 0x93, 0x7D, 0x74, 0x6C, 0x72, 0xAB, 0xBF, 0x4F);
TT_GUID(IID_INamedPropertyStore_, 0x71604B0F, 0x97B0, 0x4764, 0x85, 0x77, 0x2F, 0x13, 0xE9, 0x8A, 0x14, 0x22);
TT_GUID(IID_IClassFactory_ps, 0x00000001, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPropertySetStorage_ps, 0x0000013A, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPropertyDescription_, 0x6F79D558, 0x3E96, 0x4549, 0xA1, 0xD1, 0x7D, 0x75, 0xD2, 0x28, 0x88, 0x14);
TT_GUID(IID_IPropertyDescription2_, 0x57D2EDED, 0x5062, 0x400E, 0xB1, 0x07, 0x5D, 0xAE, 0x79, 0xFE, 0x57, 0xA6);
TT_GUID(IID_IPropertyDescriptionList_, 0x1F9FC1D0, 0xC39B, 0x4B26, 0x81, 0x7F, 0x01, 0x19, 0x67, 0xD3, 0x44, 0x0E);
TT_GUID(IID_IPropertySystem_, 0xCA724E8A, 0xC3E6, 0x442B, 0x88, 0xA4, 0x6F, 0xB0, 0xDB, 0x80, 0x35, 0xA3);
TT_GUID(CLSID_InMemoryPropertyStore_, 0x9A02E012, 0x6303, 0x4E1E, 0xB9, 0xA1, 0x63, 0x0F, 0x80, 0x25, 0x92, 0xC5);
TT_GUID(CLSID_PropertySystem_, 0xB8967F85, 0x58AE, 0x4F46, 0x9F, 0xB2, 0x5D, 0x79, 0x04, 0x79, 0x8F, 0x4B);
TT_GUID(FMTID_NamedProperties_, 0xD5CDD505, 0x2E9C, 0x101B, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE);

constexpr HRESULT INPLACE_S_TRUNCATED_ = (HRESULT)0x000401A0;
constexpr HRESULT STG_E_FILENOTFOUND_ = (HRESULT)0x80030002;
constexpr HRESULT STG_E_ACCESSDENIED_ = (HRESULT)0x80030005;

/* Windows ABI PROPVARIANT / VARIANT (pinned for x64 and i386; alignas(8) matches MSVC i386). */
struct PV {
    USHORT vt, r1, r2, r3;
    union {
        signed char cVal;
        BYTE bVal;
        short iVal;
        USHORT uiVal;
        LONG lVal;
        ULONG ulVal;
        alignas(8) int64_t hVal;
        alignas(8) uint64_t uhVal;
        float fltVal;
        alignas(8) double dblVal;
        short boolVal;
        char *pszVal;
        WCHAR *pwszVal;
        GUID *puuid;
        void *punkVal;
        struct { ULONG cElems; void *pElems; } ca;
        struct { ULONG cbSize; BYTE *pBlobData; } blob;
    };
};
static_assert(sizeof(PV) == (TT_64 ? 24 : 16), "PROPVARIANT size");
static_assert(offsetof(PV, hVal) == 8 && offsetof(PV, ca) == 8, "PROPVARIANT union offset");

struct VAR {
    USHORT vt, r1, r2, r3;
    union {
        signed char cVal;
        BYTE bVal;
        short iVal;
        USHORT uiVal;
        LONG lVal;
        ULONG ulVal;
        alignas(8) int64_t llVal;
        alignas(8) uint64_t ullVal;
        float fltVal;
        alignas(8) double dblVal;
        short boolVal;
        WCHAR *bstrVal;
        void *byref;
        struct { void *pvRecord; void *pRecInfo; } brecord;
    };
};
static_assert(sizeof(VAR) == (TT_64 ? 24 : 16), "VARIANT size");
static_assert(offsetof(VAR, llVal) == 8, "VARIANT union offset");
static_assert(sizeof(PROPERTYKEY) == 20 && offsetof(PROPERTYKEY, pid) == 16, "PROPERTYKEY ABI");

struct DEC {
    USHORT wReserved;
    BYTE scale;
    BYTE sign;
    ULONG Hi32;
    alignas(8) uint64_t Lo64;
};
static_assert(sizeof(DEC) == 16, "DECIMAL size");

template <class F> F lookup_api(const char *dll, const char *name) { return (F)tt_builtin_lookup(dll, name); }

void *co_alloc(size_t n) { return tt_heap_alloc(n ? n : 1, false); }
void co_free(void *p) { if (p) tt_heap_free(p); }

HRESULT pv_clear(PROPVARIANT *p)
{
    typedef HRESULT (WINAPI *fn_t)(PROPVARIANT *);
    static const fn_t fn = lookup_api<fn_t>("ole32", "PropVariantClear");
    return fn(p);
}

HRESULT pv_copy(PROPVARIANT *dst, const PROPVARIANT *src)
{
    typedef HRESULT (WINAPI *fn_t)(PROPVARIANT *, const PROPVARIANT *);
    static const fn_t fn = lookup_api<fn_t>("ole32", "PropVariantCopy");
    return fn(dst, src);
}

WCHAR *bstr_alloc_len(const WCHAR *s, UINT len)
{
    typedef WCHAR *(WINAPI *fn_t)(const WCHAR *, UINT);
    static const fn_t fn = lookup_api<fn_t>("oleaut32", "SysAllocStringLen");
    return fn(s, len);
}

UINT bstr_len(const WCHAR *s)
{
    typedef UINT (WINAPI *fn_t)(const WCHAR *);
    static const fn_t fn = lookup_api<fn_t>("oleaut32", "SysStringLen");
    return s ? fn(s) : 0;
}

HRESULT var_clear(void *v)
{
    typedef HRESULT (WINAPI *fn_t)(void *);
    static const fn_t fn = lookup_api<fn_t>("oleaut32", "VariantClear");
    return fn(v);
}

HRESULT var_copy_ind(void *dst, const void *src)
{
    typedef HRESULT (WINAPI *fn_t)(void *, const void *);
    static const fn_t fn = lookup_api<fn_t>("oleaut32", "VariantCopyInd");
    return fn(dst, src);
}

HRESULT var_change_type(void *dst, const void *src, USHORT flags, USHORT vt)
{
    typedef HRESULT (WINAPI *fn_t)(void *, const void *, USHORT, USHORT);
    static const fn_t fn = lookup_api<fn_t>("oleaut32", "VariantChangeType");
    return fn(dst, src, flags, vt);
}

void *sa_create_vector(USHORT vt, LONG lbound, ULONG count)
{
    typedef void *(WINAPI *fn_t)(USHORT, LONG, ULONG);
    static const fn_t fn = lookup_api<fn_t>("oleaut32", "SafeArrayCreateVector");
    return fn(vt, lbound, count);
}

HRESULT sa_access(void *psa, void **data)
{
    typedef HRESULT (WINAPI *fn_t)(void *, void **);
    static const fn_t fn = lookup_api<fn_t>("oleaut32", "SafeArrayAccessData");
    return fn(psa, data);
}

HRESULT sa_unaccess(void *psa)
{
    typedef HRESULT (WINAPI *fn_t)(void *);
    static const fn_t fn = lookup_api<fn_t>("oleaut32", "SafeArrayUnaccessData");
    return fn(psa);
}

HRESULT sa_destroy(void *psa)
{
    typedef HRESULT (WINAPI *fn_t)(void *);
    static const fn_t fn = lookup_api<fn_t>("oleaut32", "SafeArrayDestroy");
    return fn(psa);
}

UINT sa_get_dim(void *psa)
{
    typedef UINT (WINAPI *fn_t)(void *);
    static const fn_t fn = lookup_api<fn_t>("oleaut32", "SafeArrayGetDim");
    return fn(psa);
}

UINT sa_get_elemsize(void *psa)
{
    typedef UINT (WINAPI *fn_t)(void *);
    static const fn_t fn = lookup_api<fn_t>("oleaut32", "SafeArrayGetElemsize");
    return fn(psa);
}

HRESULT sa_get_lbound(void *psa, UINT dim, LONG *out)
{
    typedef HRESULT (WINAPI *fn_t)(void *, UINT, LONG *);
    static const fn_t fn = lookup_api<fn_t>("oleaut32", "SafeArrayGetLBound");
    return fn(psa, dim, out);
}

HRESULT sa_get_ubound(void *psa, UINT dim, LONG *out)
{
    typedef HRESULT (WINAPI *fn_t)(void *, UINT, LONG *);
    static const fn_t fn = lookup_api<fn_t>("oleaut32", "SafeArrayGetUBound");
    return fn(psa, dim, out);
}

HRESULT sa_copy(void *psa, void **out)
{
    typedef HRESULT (WINAPI *fn_t)(void *, void **);
    static const fn_t fn = lookup_api<fn_t>("oleaut32", "SafeArrayCopy");
    return fn(psa, out);
}

struct SYSTEMTIME_ps { WORD y, m, dow, d, hh, mm, ss, ms; };

bool ft_to_date(const FILETIME_ps *ft, double *out)
{
    typedef BOOL (WINAPI *ft2st_t)(const FILETIME_ps *, SYSTEMTIME_ps *);
    typedef INT (WINAPI *st2vt_t)(const SYSTEMTIME_ps *, double *);
    static const ft2st_t ft2st = lookup_api<ft2st_t>("kernel32", "FileTimeToSystemTime");
    static const st2vt_t st2vt = lookup_api<st2vt_t>("oleaut32", "SystemTimeToVariantTime");
    SYSTEMTIME_ps st = {};
    if (!ft2st(ft, &st)) return false;
    return st2vt(&st, out) != 0;
}

bool date_to_ft(double d, FILETIME_ps *out)
{
    typedef INT (WINAPI *vt2st_t)(double, SYSTEMTIME_ps *);
    typedef BOOL (WINAPI *st2ft_t)(const SYSTEMTIME_ps *, FILETIME_ps *);
    static const vt2st_t vt2st = lookup_api<vt2st_t>("oleaut32", "VariantTimeToSystemTime");
    static const st2ft_t st2ft = lookup_api<st2ft_t>("kernel32", "SystemTimeToFileTime");
    SYSTEMTIME_ps st = {};
    if (!vt2st(d, &st)) return false;
    return st2ft(&st, out) != 0;
}

PV read_pv(const PROPVARIANT *p)
{
    PV v = {};
    if (p) memcpy(&v, p, sizeof v);
    return v;
}

void write_pv(PROPVARIANT *dst, const PV &v) { memcpy(dst, &v, sizeof v); }

VAR read_var(const void *p)
{
    VAR v = {};
    if (p) memcpy(&v, p, sizeof v);
    return v;
}

GUID read_guid(const GUID *p)
{
    GUID g = {};
    if (p) memcpy(&g, p, sizeof g);
    return g;
}

PROPERTYKEY read_pkey(const PROPERTYKEY *p)
{
    PROPERTYKEY k = {};
    if (p) memcpy(&k, p, sizeof k);
    return k;
}

/* ---- GUID / PROPERTYKEY string helpers */

void format_guid_w(const GUID &g, WCHAR out[39])
{
    char tmp[40];
    snprintf(tmp, sizeof tmp, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
             (unsigned)g.d1, (unsigned)g.d2, (unsigned)g.d3,
             (unsigned)g.d4[0], (unsigned)g.d4[1], (unsigned)g.d4[2], (unsigned)g.d4[3],
             (unsigned)g.d4[4], (unsigned)g.d4[5], (unsigned)g.d4[6], (unsigned)g.d4[7]);
    for (int i = 0; i < 39; i++) out[i] = (WCHAR)(unsigned char)tmp[i];
}

int hex_val(WCHAR c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool parse_hex_u32(const WCHAR *s, int digits, uint32_t *out)
{
    uint32_t v = 0;
    for (int i = 0; i < digits; i++) {
        int h = hex_val(s[i]);
        if (h < 0) return false;
        v = (v << 4) | (uint32_t)h;
    }
    *out = v;
    return true;
}

/* Parse "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}" (38 chars). */
bool parse_braced_guid(const WCHAR *s, GUID *out)
{
    if (!s || s[0] != '{') return false;
    for (int i = 1; i < 38; i++) if (!s[i]) return false;
    if (s[9] != '-' || s[14] != '-' || s[19] != '-' || s[24] != '-' || s[37] != '}') return false;
    uint32_t d1, d2, d3;
    if (!parse_hex_u32(s + 1, 8, &d1) || !parse_hex_u32(s + 10, 4, &d2) || !parse_hex_u32(s + 15, 4, &d3))
        return false;
    GUID g = {};
    g.d1 = d1; g.d2 = (WORD)d2; g.d3 = (WORD)d3;
    static const int pos[8] = { 20, 22, 25, 27, 29, 31, 33, 35 };
    for (int i = 0; i < 8; i++) {
        uint32_t b;
        if (!parse_hex_u32(s + pos[i], 2, &b)) return false;
        g.d4[i] = (BYTE)b;
    }
    *out = g;
    return true;
}

bool parse_guid_any(const WCHAR *s, GUID *out)
{
    if (!s) return false;
    if (s[0] == '{') return parse_braced_guid(s, out) && s[38] == 0;
    /* Also accept unbraced 36-char GUID */
    WCHAR buf[39];
    buf[0] = '{';
    for (int i = 0; i < 36; i++) {
        if (!s[i]) return false;
        buf[i + 1] = s[i];
    }
    if (s[36] != 0) return false;
    buf[37] = '}'; buf[38] = 0;
    return parse_braced_guid(buf, out);
}

int wcsicmp_ascii(const WCHAR *a, const WCHAR *b)
{
    for (;;) {
        WCHAR ca = *a++, cb = *b++;
        if (ca >= 'A' && ca <= 'Z') ca += 'a' - 'A';
        if (cb >= 'A' && cb <= 'Z') cb += 'a' - 'A';
        if (ca != cb || !ca) return (int)ca - (int)cb;
    }
}

int wcscmp_w(const WCHAR *a, const WCHAR *b)
{
    for (;;) {
        WCHAR ca = *a++, cb = *b++;
        if (ca != cb || !ca) return ca < cb ? -1 : (ca > cb ? 1 : 0);
    }
}

int wcsicmp_w(const WCHAR *a, const WCHAR *b)
{
    int r = wcsicmp_ascii(a, b);
    return r < 0 ? -1 : (r > 0 ? 1 : 0);
}

/* Logical string compare (PVCF_DIGITSASNUMBERS / StrCmpLogicalW semantics for digits). */
int wcscmp_logical(const WCHAR *a, const WCHAR *b, bool case_sensitive)
{
    while (*a && *b) {
        if (*a >= '0' && *a <= '9' && *b >= '0' && *b <= '9') {
            const WCHAR *za = a, *zb = b;
            while (*a == '0') a++;
            while (*b == '0') b++;
            const WCHAR *da = a, *db = b;
            while (*a >= '0' && *a <= '9') a++;
            while (*b >= '0' && *b <= '9') b++;
            size_t la = (size_t)(a - da), lb = (size_t)(b - db);
            if (la != lb) return la < lb ? -1 : 1;
            for (size_t i = 0; i < la; i++) if (da[i] != db[i]) return da[i] < db[i] ? -1 : 1;
            if ((a - za) != (b - zb)) return (a - za) > (b - zb) ? -1 : 1;
        } else {
            WCHAR ca = *a++, cb = *b++;
            if (!case_sensitive) {
                if (ca >= 'A' && ca <= 'Z') ca += 'a' - 'A';
                if (cb >= 'A' && cb <= 'Z') cb += 'a' - 'A';
            }
            if (ca != cb) return ca < cb ? -1 : 1;
        }
    }
    return *a == *b ? 0 : (*a ? 1 : -1);
}

/* ---- Known Windows System.* property schema table */

struct SysProp {
    const char16_t *name;
    PROPERTYKEY key;
    USHORT vt;
};

#define MKKEY(d1, d2, d3, b0, b1, b2, b3, b4, b5, b6, b7, pid) \
    { { d1, d2, d3, { b0, b1, b2, b3, b4, b5, b6, b7 } }, pid }

static const SysProp k_sys_props[] = {
    /* AppUserModel (Chromium, Battle.net, Electron, Shell shortcuts & taskbar) */
    { u"System.AppUserModel.RelaunchCommand",                MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 2), VT_LPWSTR },
    { u"System.AppUserModel.RelaunchIconResource",           MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 3), VT_LPWSTR },
    { u"System.AppUserModel.RelaunchDisplayNameResource",    MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 4), VT_LPWSTR },
    { u"System.AppUserModel.ID",                             MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 5), VT_LPWSTR },
    { u"System.AppUserModel.IsDestListSeparator",            MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 6), VT_BOOL },
    { u"System.AppUserModel.ExcludeFromShowInNewInstall",    MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 8), VT_BOOL },
    { u"System.AppUserModel.PreventPinning",                 MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 9), VT_BOOL },
    { u"System.AppUserModel.IsDualMode",                     MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 11), VT_BOOL },
    { u"System.AppUserModel.StartPinOption",                 MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 12), VT_UI4 },
    { u"System.AppUserModel.ToastActivatorCLSID",            MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 26), VT_CLSID },
    { u"System.AppUserModel.VisualElementsManifestHintPath", MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 31), VT_LPWSTR },
    { u"System.AppUserModel.UninstallCommand",               MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 37), VT_LPWSTR },
    { u"System.AppUserModel.SettingsCommand",                MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 38), VT_LPWSTR },
    /* Core Shell / Summary / File / Link / Media properties */
    { u"System.Title",                                       MKKEY(0xF29F85E0, 0x4FF9, 0x1068, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9, 2), VT_LPWSTR },
    { u"System.Subject",                                     MKKEY(0xF29F85E0, 0x4FF9, 0x1068, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9, 3), VT_LPWSTR },
    { u"System.Author",                                      MKKEY(0xF29F85E0, 0x4FF9, 0x1068, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9, 4), (USHORT)(VT_VECTOR | VT_LPWSTR) },
    { u"System.Keywords",                                    MKKEY(0xF29F85E0, 0x4FF9, 0x1068, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9, 5), (USHORT)(VT_VECTOR | VT_LPWSTR) },
    { u"System.Comment",                                     MKKEY(0xF29F85E0, 0x4FF9, 0x1068, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9, 6), VT_LPWSTR },
    { u"System.Category",                                    MKKEY(0xD5CDD502, 0x2E9C, 0x101B, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE, 2), (USHORT)(VT_VECTOR | VT_LPWSTR) },
    { u"System.Company",                                     MKKEY(0xD5CDD502, 0x2E9C, 0x101B, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE, 15), VT_LPWSTR },
    { u"System.ItemNameDisplay",                             MKKEY(0xB725F130, 0x47EF, 0x101A, 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB, 0xAC, 10), VT_LPWSTR },
    { u"System.Size",                                        MKKEY(0xB725F130, 0x47EF, 0x101A, 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB, 0xAC, 12), VT_UI8 },
    { u"System.DateModified",                                MKKEY(0xB725F130, 0x47EF, 0x101A, 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB, 0xAC, 14), VT_FILETIME_ },
    { u"System.DateCreated",                                 MKKEY(0xB725F130, 0x47EF, 0x101A, 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB, 0xAC, 15), VT_FILETIME_ },
    { u"System.ItemPathDisplay",                             MKKEY(0xE3E0584C, 0xB788, 0x4A5A, 0xBB, 0x20, 0x7F, 0x5A, 0x44, 0xC9, 0xAC, 0xDD, 7), VT_LPWSTR },
    { u"System.ItemType",                                    MKKEY(0x28636AA6, 0x953D, 0x11D2, 0xB5, 0xD6, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0xD0, 11), VT_LPWSTR },
    { u"System.FileName",                                    MKKEY(0x41CF5AE0, 0xF75A, 0x4806, 0xBD, 0x87, 0x59, 0xC7, 0xD9, 0x24, 0x8E, 0xB9, 100), VT_LPWSTR },
    { u"System.FileExtension",                               MKKEY(0xE4F10A3C, 0x49E6, 0x405D, 0x82, 0x88, 0xA2, 0x3B, 0xD4, 0xEE, 0xAA, 0x6C, 100), VT_LPWSTR },
    { u"System.MIMEType",                                    MKKEY(0x0B63E350, 0x9CCC, 0x11D0, 0xBC, 0xDB, 0x00, 0x80, 0x5F, 0xCC, 0xCE, 0x04, 5), VT_LPWSTR },
    { u"System.Link.TargetParsingPath",                      MKKEY(0xB9B4B3FC, 0x2B51, 0x4A42, 0xB5, 0xD8, 0x32, 0x41, 0x46, 0xAF, 0xCF, 0x25, 2), VT_LPWSTR },
    { u"System.Link.Arguments",                              MKKEY(0x436F2667, 0x14E2, 0x4FEB, 0xB3, 0x0A, 0x14, 0x6C, 0x53, 0xB5, 0xB6, 0x74, 100), VT_LPWSTR },
    { u"System.Media.Duration",                              MKKEY(0x64440490, 0x4C8B, 0x11D1, 0x8B, 0x70, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 3), VT_UI8 },
    { u"System.Audio.SampleRate",                            MKKEY(0x64440490, 0x4C8B, 0x11D1, 0x8B, 0x80, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 5), VT_UI4 },
    { u"System.Audio.ChannelCount",                          MKKEY(0x64440490, 0x4C8B, 0x11D1, 0x8B, 0x80, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 7), VT_UI4 },
    { u"System.Video.FrameWidth",                            MKKEY(0x64440491, 0x4C8B, 0x11D1, 0x8B, 0x70, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 3), VT_UI4 },
    { u"System.Video.FrameHeight",                           MKKEY(0x64440491, 0x4C8B, 0x11D1, 0x8B, 0x70, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 4), VT_UI4 },
    { u"System.Video.FrameRate",                             MKKEY(0x64440491, 0x4C8B, 0x11D1, 0x8B, 0x70, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 6), VT_UI4 },
    /* Devices / PnP / Bluetooth / AEP properties */
    { u"System.Devices.ContainerId",                         MKKEY(0x8C7ED206, 0x3F8A, 0x4827, 0xB3, 0xAB, 0xAE, 0x9E, 0x1F, 0xAE, 0xFC, 0x6C, 2), VT_CLSID },
    { u"System.Devices.InterfaceClassGuid",                  MKKEY(0x026E516E, 0xB814, 0x414B, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22, 4), VT_CLSID },
    { u"System.Devices.InterfaceEnabled",                    MKKEY(0x026E516E, 0xB814, 0x414B, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22, 3), VT_BOOL },
    { u"System.Devices.DeviceInstanceId",                    MKKEY(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 256), VT_LPWSTR },
    { u"System.Devices.ClassGuid",                           MKKEY(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 10), VT_CLSID },
    { u"System.Devices.CompatibleIds",                       MKKEY(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 4), (USHORT)(VT_VECTOR | VT_LPWSTR) },
    { u"System.Devices.HardwareIds",                         MKKEY(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 3), (USHORT)(VT_VECTOR | VT_LPWSTR) },
    { u"System.Devices.DeviceCapabilities",                  MKKEY(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 17), VT_UI4 },
    { u"System.Devices.DeviceManufacturer",                  MKKEY(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 13), VT_LPWSTR },
    { u"System.Devices.DeviceHasProblem",                    MKKEY(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 6), VT_BOOL },
    { u"System.Devices.Parent",                              MKKEY(0x4340A6C5, 0x93FA, 0x4706, 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7, 8), VT_LPWSTR },
    { u"System.Devices.Category",                            MKKEY(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 91), (USHORT)(VT_VECTOR | VT_LPWSTR) },
    { u"System.Devices.CategoryIds",                         MKKEY(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 90), (USHORT)(VT_VECTOR | VT_LPWSTR) },
    { u"System.Devices.CategoryPlural",                      MKKEY(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 92), (USHORT)(VT_VECTOR | VT_LPWSTR) },
    { u"System.Devices.Connected",                           MKKEY(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 55), VT_BOOL },
    { u"System.Devices.GlyphIcon",                           MKKEY(0x51236583, 0x0C4A, 0x4FE8, 0xB8, 0x1F, 0x16, 0x6A, 0xEC, 0x13, 0xF5, 0x10, 123), VT_LPWSTR },
    { u"System.Devices.DevObjectType",                       MKKEY(0x13673F42, 0xA3D6, 0x49F6, 0xB4, 0xDA, 0xAE, 0x46, 0xE0, 0xC5, 0x23, 0x7C, 2), VT_UI4 },
    { u"System.Devices.Manufacturer",                        MKKEY(0x656A3BB3, 0xECC0, 0x43FD, 0x84, 0x77, 0x4A, 0xE0, 0x40, 0x4A, 0x96, 0xCD, 8192), VT_LPWSTR },
    { u"System.Devices.ModelName",                           MKKEY(0x656A3BB3, 0xECC0, 0x43FD, 0x84, 0x77, 0x4A, 0xE0, 0x40, 0x4A, 0x96, 0xCD, 8194), VT_LPWSTR },
    { u"System.DeviceInterface.Bluetooth.DeviceAddress",     MKKEY(0x2BD67D8B, 0x8BEB, 0x48D5, 0x87, 0xE0, 0x6C, 0xDA, 0x34, 0x28, 0x04, 0x0A, 1), VT_LPWSTR },
    { u"System.Devices.Aep.AepId",                           MKKEY(0x3B2CE006, 0x5E61, 0x4FDE, 0xBA, 0xB8, 0x9B, 0x8A, 0xAC, 0x9B, 0x26, 0xDF, 8), VT_LPWSTR },
    { u"System.Devices.Aep.ProtocolId",                      MKKEY(0x3B2CE006, 0x5E61, 0x4FDE, 0xBA, 0xB8, 0x9B, 0x8A, 0xAC, 0x9B, 0x26, 0xDF, 5), VT_CLSID },
    { u"System.Devices.Aep.IsPaired",                        MKKEY(0xA35996AB, 0x11CF, 0x4935, 0x8B, 0x61, 0xA6, 0x76, 0x10, 0x81, 0xEC, 0xDF, 16), VT_BOOL },
    { u"System.Devices.Aep.IsConnected",                     MKKEY(0xA35996AB, 0x11CF, 0x4935, 0x8B, 0x61, 0xA6, 0x76, 0x10, 0x81, 0xEC, 0xDF, 7), VT_BOOL },
    { u"System.Devices.Aep.Bluetooth.Le.AddressType",        MKKEY(0x995EF0B0, 0x7EB3, 0x4A8B, 0xB9, 0xCE, 0x06, 0x8B, 0xB3, 0xF4, 0xAF, 0x69, 4), VT_UI1 },
    { u"System.Devices.Aep.DeviceAddress",                   MKKEY(0xA35996AB, 0x11CF, 0x4935, 0x8B, 0x61, 0xA6, 0x76, 0x10, 0x81, 0xEC, 0xDF, 12), VT_LPWSTR },
    { u"System.Devices.AepContainer.IsPaired",               MKKEY(0x0BBA1EDE, 0x7566, 0x4F47, 0x90, 0xEC, 0x25, 0xFC, 0x56, 0x7C, 0xED, 0x2A, 4), VT_BOOL },
    { u"System.Devices.AepService.ProtocolId",               MKKEY(0xC9C141A9, 0x1B4C, 0x4F17, 0xA9, 0xD1, 0xF2, 0x98, 0x53, 0x8C, 0xAD, 0xB8, 5), VT_CLSID },
};
#undef MKKEY

const SysProp *find_sys_prop_by_key(const PROPERTYKEY &k)
{
    for (const auto &e : k_sys_props) if (e.key == k) return &e;
    return nullptr;
}

const SysProp *find_sys_prop_by_name(const WCHAR *name)
{
    if (!name || !*name) return nullptr;
    for (const auto &e : k_sys_props) if (!wcsicmp_ascii((const WCHAR *)e.name, name)) return &e;
    return nullptr;
}

pthread_mutex_t schema_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<std::u16string> registered_schemas;

/* ---- In-memory property store (IPropertyStore + IPropertyStoreCache + INamedPropertyStore) */

class MemoryPropertyStore;
struct NamedStoreTearOff final : INamedPropertyStore_ {
    MemoryPropertyStore *owner;
    explicit NamedStoreTearOff(MemoryPropertyStore *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetNamedValue(const WCHAR *pszName, PROPVARIANT *pv) override;
    HRESULT WINAPI SetNamedValue(const WCHAR *pszName, const PROPVARIANT *pv) override;
    HRESULT WINAPI GetNameCount(DWORD *pdwCount) override;
    HRESULT WINAPI GetNameAt(DWORD iProp, WCHAR **pbstrName) override;
};

class MemoryPropertyStore final : public IPropertyStoreCache_ {
    struct Entry {
        PROPERTYKEY key;
        PROPVARIANT val;
        DWORD state;
    };
    struct NamedEntry {
        std::u16string name;
        PROPVARIANT val;
    };
    LONG refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<Entry> items_;
    std::vector<NamedEntry> named_;
    NamedStoreTearOff named_iface_{ this };

    ~MemoryPropertyStore()
    {
        for (auto &e : items_) pv_clear(&e.val);
        for (auto &n : named_) pv_clear(&n.val);
        pthread_mutex_destroy(&lock_);
    }

    Entry *find_locked(const PROPERTYKEY &k)
    {
        for (auto &e : items_) if (e.key == k) return &e;
        return nullptr;
    }

    NamedEntry *find_named_locked(const WCHAR *name)
    {
        for (auto &n : named_) if (!wcsicmp_ascii((const WCHAR *)n.name.c_str(), name)) return &n;
        return nullptr;
    }

public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER_;
        GUID g = read_guid(&iid);
        if (g == IID_IUnknown || g == IID_IPropertyStore_ || g == IID_IPropertyStoreCache_) {
            *out = static_cast<IPropertyStoreCache_ *>(this);
            AddRef();
            return S_OK;
        }
        if (g == IID_INamedPropertyStore_) {
            *out = static_cast<INamedPropertyStore_ *>(&named_iface_);
            AddRef();
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE_;
    }

    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }

    HRESULT WINAPI GetCount(DWORD *cProps) override
    {
        if (!cProps) return E_POINTER_;
        pthread_mutex_lock(&lock_);
        DWORD n = (DWORD)items_.size();
        pthread_mutex_unlock(&lock_);
        memcpy(cProps, &n, sizeof n);
        return S_OK;
    }

    HRESULT WINAPI GetAt(DWORD iProp, PROPERTYKEY *pkey) override
    {
        if (!pkey) return E_POINTER_;
        pthread_mutex_lock(&lock_);
        HRESULT hr = E_INVALIDARG_;
        if (iProp < items_.size()) {
            memcpy(pkey, &items_[iProp].key, sizeof(PROPERTYKEY));
            hr = S_OK;
        }
        pthread_mutex_unlock(&lock_);
        return hr;
    }

    HRESULT WINAPI GetValue(const PROPERTYKEY *key, PROPVARIANT *pv) override
    {
        if (!pv) return E_POINTER_;
        PV empty = {};
        if (!key) { write_pv(pv, empty); return E_POINTER_; }
        PROPERTYKEY k = read_pkey(key);
        if (k.fmtid == FMTID_NamedProperties_) { write_pv(pv, empty); return E_FAIL_; }
        pthread_mutex_lock(&lock_);
        Entry *e = find_locked(k);
        HRESULT hr = S_OK;
        if (e) {
            PROPVARIANT tmp = {};
            hr = pv_copy(&tmp, &e->val);
            if (hr >= 0) memcpy(pv, &tmp, sizeof tmp);
            else write_pv(pv, empty);
        } else {
            write_pv(pv, empty);
        }
        pthread_mutex_unlock(&lock_);
        return hr;
    }

    HRESULT WINAPI SetValue(const PROPERTYKEY *key, const PROPVARIANT *pv) override
    {
        if (!key || !pv) return E_POINTER_;
        PROPERTYKEY k = read_pkey(key);
        if (k.fmtid == FMTID_NamedProperties_) return E_FAIL_;
        PROPVARIANT src = {}, tmp = {};
        memcpy(&src, pv, sizeof src);
        HRESULT hr = pv_copy(&tmp, &src);
        if (hr < 0) return hr;
        PROPVARIANT old = {};
        bool has_old = false;
        pthread_mutex_lock(&lock_);
        Entry *e = find_locked(k);
        if (e) {
            old = e->val;
            has_old = true;
            e->val = tmp;
        } else {
            items_.push_back({ k, tmp, PSC_NORMAL_ });
        }
        pthread_mutex_unlock(&lock_);
        if (has_old) pv_clear(&old);
        return S_OK;
    }

    HRESULT WINAPI Commit() override { return S_OK; }

    HRESULT WINAPI GetState(const PROPERTYKEY *key, DWORD *pstate) override
    {
        if (!pstate) return E_POINTER_;
        DWORD st = PSC_NORMAL_;
        if (!key) { memcpy(pstate, &st, sizeof st); return E_POINTER_; }
        PROPERTYKEY k = read_pkey(key);
        if (k.fmtid == FMTID_NamedProperties_) { memcpy(pstate, &st, sizeof st); return E_FAIL_; }
        pthread_mutex_lock(&lock_);
        Entry *e = find_locked(k);
        HRESULT hr = TYPE_E_ELEMENTNOTFOUND_;
        if (e) { st = e->state; hr = S_OK; }
        pthread_mutex_unlock(&lock_);
        memcpy(pstate, &st, sizeof st);
        return hr;
    }

    HRESULT WINAPI GetValueAndState(const PROPERTYKEY *key, PROPVARIANT *pv, DWORD *pstate) override
    {
        if (!pv || !pstate) return E_POINTER_;
        PV empty = {};
        DWORD st = PSC_NORMAL_;
        if (!key) { write_pv(pv, empty); memcpy(pstate, &st, sizeof st); return E_POINTER_; }
        PROPERTYKEY k = read_pkey(key);
        if (k.fmtid == FMTID_NamedProperties_) { write_pv(pv, empty); memcpy(pstate, &st, sizeof st); return E_FAIL_; }
        pthread_mutex_lock(&lock_);
        Entry *e = find_locked(k);
        HRESULT hr = TYPE_E_ELEMENTNOTFOUND_;
        if (e) {
            PROPVARIANT tmp = {};
            hr = pv_copy(&tmp, &e->val);
            if (hr >= 0) { memcpy(pv, &tmp, sizeof tmp); st = e->state; }
        }
        pthread_mutex_unlock(&lock_);
        if (hr < 0) write_pv(pv, empty);
        memcpy(pstate, &st, sizeof st);
        return hr;
    }

    HRESULT WINAPI SetState(const PROPERTYKEY *key, DWORD state) override
    {
        if (!key) return E_POINTER_;
        PROPERTYKEY k = read_pkey(key);
        if (k.fmtid == FMTID_NamedProperties_) return E_FAIL_;
        pthread_mutex_lock(&lock_);
        Entry *e = find_locked(k);
        HRESULT hr = TYPE_E_ELEMENTNOTFOUND_;
        if (e) { e->state = state; hr = S_OK; }
        pthread_mutex_unlock(&lock_);
        return hr;
    }

    HRESULT WINAPI SetValueAndState(const PROPERTYKEY *key, const PROPVARIANT *pv, DWORD state) override
    {
        if (!key) return E_POINTER_;
        PROPERTYKEY k = read_pkey(key);
        if (k.fmtid == FMTID_NamedProperties_) return E_FAIL_;
        PROPVARIANT tmp = {};
        if (pv) {
            PROPVARIANT src = {};
            memcpy(&src, pv, sizeof src);
            HRESULT hr = pv_copy(&tmp, &src);
            if (hr < 0) return hr;
        }
        PROPVARIANT old = {};
        bool has_old = false;
        pthread_mutex_lock(&lock_);
        Entry *e = find_locked(k);
        if (e) {
            old = e->val;
            has_old = true;
            e->val = tmp;
            e->state = state;
        } else {
            items_.push_back({ k, tmp, state });
        }
        pthread_mutex_unlock(&lock_);
        if (has_old) pv_clear(&old);
        return S_OK;
    }

    /* INamedPropertyStore backing methods (called via NamedStoreTearOff) */
    HRESULT get_named_value(const WCHAR *pszName, PROPVARIANT *pv)
    {
        if (!pv) return E_POINTER_;
        PV empty = {};
        if (!pszName) { write_pv(pv, empty); return E_INVALIDARG_; }
        pthread_mutex_lock(&lock_);
        NamedEntry *e = find_named_locked(pszName);
        HRESULT hr = S_OK;
        if (e) {
            PROPVARIANT tmp = {};
            hr = pv_copy(&tmp, &e->val);
            if (hr >= 0) memcpy(pv, &tmp, sizeof tmp);
            else write_pv(pv, empty);
        } else {
            write_pv(pv, empty);
        }
        pthread_mutex_unlock(&lock_);
        return hr;
    }

    HRESULT set_named_value(const WCHAR *pszName, const PROPVARIANT *pv)
    {
        if (!pszName || !pv) return E_INVALIDARG_;
        PROPVARIANT src = {}, tmp = {};
        memcpy(&src, pv, sizeof src);
        if (src.vt != VT_EMPTY) {
            HRESULT hr = pv_copy(&tmp, &src);
            if (hr < 0) return hr;
        }
        PROPVARIANT old = {};
        bool has_old = false;
        pthread_mutex_lock(&lock_);
        NamedEntry *e = find_named_locked(pszName);
        if (src.vt == VT_EMPTY) {
            if (e) {
                old = e->val;
                has_old = true;
                named_.erase(named_.begin() + (e - named_.data()));
            }
        } else if (e) {
            old = e->val;
            has_old = true;
            e->val = tmp;
        } else {
            named_.push_back({ std::u16string((const char16_t *)pszName, tt_wcslen(pszName)), tmp });
        }
        pthread_mutex_unlock(&lock_);
        if (has_old) pv_clear(&old);
        return S_OK;
    }

    HRESULT get_name_count(DWORD *pdwCount)
    {
        if (!pdwCount) return E_POINTER_;
        pthread_mutex_lock(&lock_);
        DWORD n = (DWORD)named_.size();
        pthread_mutex_unlock(&lock_);
        memcpy(pdwCount, &n, sizeof n);
        return S_OK;
    }

    HRESULT get_name_at(DWORD iProp, WCHAR **pbstrName)
    {
        if (!pbstrName) return E_POINTER_;
        *pbstrName = nullptr;
        pthread_mutex_lock(&lock_);
        HRESULT hr = E_INVALIDARG_;
        if (iProp < named_.size()) {
            const auto &s = named_[iProp].name;
            WCHAR *b = bstr_alloc_len((const WCHAR *)s.c_str(), (UINT)s.size());
            if (b) { *pbstrName = b; hr = S_OK; }
            else hr = E_OUTOFMEMORY_;
        }
        pthread_mutex_unlock(&lock_);
        return hr;
    }
};

HRESULT WINAPI NamedStoreTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI NamedStoreTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI NamedStoreTearOff::Release() { return owner->Release(); }
HRESULT WINAPI NamedStoreTearOff::GetNamedValue(const WCHAR *pszName, PROPVARIANT *pv) { return owner->get_named_value(pszName, pv); }
HRESULT WINAPI NamedStoreTearOff::SetNamedValue(const WCHAR *pszName, const PROPVARIANT *pv) { return owner->set_named_value(pszName, pv); }
HRESULT WINAPI NamedStoreTearOff::GetNameCount(DWORD *pdwCount) { return owner->get_name_count(pdwCount); }
HRESULT WINAPI NamedStoreTearOff::GetNameAt(DWORD iProp, WCHAR **pbstrName) { return owner->get_name_at(iProp, pbstrName); }

class MemStoreFactory final : public IClassFactory_ps {
    LONG refs_ = 1;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER_;
        GUID g = read_guid(&iid);
        if (g == IID_IUnknown || g == IID_IClassFactory_ps) { *out = static_cast<IClassFactory_ps *>(this); AddRef(); return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID *riid, void **out) override
    {
        if (!out) return E_POINTER_;
        *out = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION_;
        if (!riid) return E_INVALIDARG_;
        MemoryPropertyStore *s = new MemoryPropertyStore();
        HRESULT hr = s->QueryInterface(*riid, out);
        s->Release();
        return hr;
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};

/* ---- Numeric & comparison helpers for VariantCompare / PropVariantCompareEx */

enum class NumKind { None, Signed, Unsigned, Float };

struct NumVal {
    NumKind kind = NumKind::None;
    int64_t s = 0;
    uint64_t u = 0;
    double d = 0.0;
};

NumVal pv_as_num(const PV &v)
{
    switch (v.vt) {
    case VT_I1: return { NumKind::Signed, v.cVal, 0, (double)v.cVal };
    case VT_UI1: return { NumKind::Unsigned, 0, v.bVal, (double)v.bVal };
    case VT_I2: return { NumKind::Signed, v.iVal, 0, (double)v.iVal };
    case VT_UI2: return { NumKind::Unsigned, 0, v.uiVal, (double)v.uiVal };
    case VT_I4: case VT_INT: case VT_ERROR: return { NumKind::Signed, v.lVal, 0, (double)v.lVal };
    case VT_UI4: case VT_UINT: return { NumKind::Unsigned, 0, v.ulVal, (double)v.ulVal };
    case VT_I8: return { NumKind::Signed, v.hVal, 0, (double)v.hVal };
    case VT_UI8: return { NumKind::Unsigned, 0, v.uhVal, (double)v.uhVal };
    case VT_BOOL: return { NumKind::Signed, v.boolVal ? -1 : 0, 0, v.boolVal ? -1.0 : 0.0 };
    case VT_R4: return { NumKind::Float, 0, 0, (double)v.fltVal };
    case VT_R8: case VT_DATE: return { NumKind::Float, 0, 0, v.dblVal };
    case VT_CY: return { NumKind::Float, 0, 0, (double)v.hVal / 10000.0 };
    default: return {};
    }
}

NumVal var_as_num(const VAR &v)
{
    if (v.vt == VT_DECIMAL) {
        DEC dec = {};
        memcpy(&dec, &v, sizeof dec);
        double hi = (double)dec.Hi32 * 18446744073709551616.0;
        double mag = hi + (double)dec.Lo64;
        for (BYTE i = 0; i < dec.scale; i++) mag /= 10.0;
        if (dec.sign & 0x80) mag = -mag;
        return { NumKind::Float, 0, 0, mag };
    }
    PV pv = {};
    memcpy(&pv, &v, sizeof pv);
    return pv_as_num(pv);
}

int cmp_num(const NumVal &a, const NumVal &b)
{
    if (a.kind == NumKind::Float || b.kind == NumKind::Float) {
        double da = a.kind == NumKind::Float ? a.d : (a.kind == NumKind::Signed ? (double)a.s : (double)a.u);
        double db = b.kind == NumKind::Float ? b.d : (b.kind == NumKind::Signed ? (double)b.s : (double)b.u);
        if (isnan(da) && isnan(db)) return 0;
        if (isnan(da)) return -1;
        if (isnan(db)) return 1;
        return da < db ? -1 : (da > db ? 1 : 0);
    }
    if (a.kind == NumKind::Signed && b.kind == NumKind::Signed) return a.s < b.s ? -1 : (a.s > b.s ? 1 : 0);
    if (a.kind == NumKind::Unsigned && b.kind == NumKind::Unsigned) return a.u < b.u ? -1 : (a.u > b.u ? 1 : 0);
    if (a.kind == NumKind::Signed) {
        if (a.s < 0) return -1;
        return (uint64_t)a.s < b.u ? -1 : ((uint64_t)a.s > b.u ? 1 : 0);
    }
    if (b.s < 0) return 1;
    return a.u < (uint64_t)b.s ? -1 : (a.u > (uint64_t)b.s ? 1 : 0);
}

bool parse_wstr_num(const WCHAR *s, NumKind target, NumVal *out)
{
    if (!s) return false;
    char *u = tt_w2u(s, -1);
    if (!u) return false;
    char *p = u;
    while (*p == ' ' || *p == '\t') p++;
    bool ok = false;
    if (*p) {
        char *end = nullptr;
        if (target == NumKind::Float) {
            double d = strtod(p, &end);
            while (end && (*end == ' ' || *end == '\t')) end++;
            if (end && end != p && !*end) { *out = { NumKind::Float, 0, 0, d }; ok = true; }
        } else if (target == NumKind::Unsigned && *p != '-') {
            unsigned long long uv = strtoull(p, &end, 10);
            while (end && (*end == ' ' || *end == '\t')) end++;
            if (end && end != p && !*end) { *out = { NumKind::Unsigned, 0, (uint64_t)uv, (double)uv }; ok = true; }
        } else {
            long long sv = strtoll(p, &end, 10);
            while (end && (*end == ' ' || *end == '\t')) end++;
            if (end && end != p && !*end) { *out = { NumKind::Signed, (int64_t)sv, 0, (double)sv }; ok = true; }
        }
    }
    free(u);
    return ok;
}

std::u16string pv_to_u16(const PV &v, bool *ok)
{
    *ok = true;
    char buf[64];
    switch (v.vt) {
    case VT_EMPTY: case VT_NULL: return {};
    case VT_LPWSTR: case VT_BSTR:
        return v.pwszVal ? std::u16string((const char16_t *)v.pwszVal, tt_wcslen(v.pwszVal)) : std::u16string();
    case VT_LPSTR: {
        if (!v.pszVal) return {};
        WCHAR *w = tt_u2w(v.pszVal, -1);
        std::u16string r = w ? std::u16string((const char16_t *)w, tt_wcslen(w)) : std::u16string();
        free(w);
        return r;
    }
    case VT_I1: snprintf(buf, sizeof buf, "%d", (int)v.cVal); break;
    case VT_UI1: snprintf(buf, sizeof buf, "%u", (unsigned)v.bVal); break;
    case VT_I2: snprintf(buf, sizeof buf, "%d", (int)v.iVal); break;
    case VT_UI2: snprintf(buf, sizeof buf, "%u", (unsigned)v.uiVal); break;
    case VT_I4: case VT_INT: snprintf(buf, sizeof buf, "%d", (int)v.lVal); break;
    case VT_UI4: case VT_UINT: snprintf(buf, sizeof buf, "%u", (unsigned)v.ulVal); break;
    case VT_I8: snprintf(buf, sizeof buf, "%lld", (long long)v.hVal); break;
    case VT_UI8: snprintf(buf, sizeof buf, "%llu", (unsigned long long)v.uhVal); break;
    case VT_R4: snprintf(buf, sizeof buf, "%g", (double)v.fltVal); break;
    case VT_R8: snprintf(buf, sizeof buf, "%g", v.dblVal); break;
    case VT_BOOL: snprintf(buf, sizeof buf, "%s", v.boolVal ? "true" : "false"); break;
    case VT_CLSID: {
        if (!v.puuid) return {};
        WCHAR gw[39];
        format_guid_w(read_guid(v.puuid), gw);
        return std::u16string((const char16_t *)gw, 38);
    }
    case VT_DECIMAL: {
        DEC dec = {};
        memcpy(&dec, &v, sizeof dec);
        double hi = (double)dec.Hi32 * 18446744073709551616.0;
        double mag = hi + (double)dec.Lo64;
        for (BYTE i = 0; i < dec.scale; i++) mag /= 10.0;
        if (dec.sign & 0x80) mag = -mag;
        snprintf(buf, sizeof buf, "%g", mag);
        break;
    }
    case VT_VECTOR | VT_LPWSTR:
    case VT_VECTOR | VT_BSTR: {
        std::u16string out;
        WCHAR *const *arr = (WCHAR *const *)v.ca.pElems;
        for (ULONG i = 0; i < v.ca.cElems; i++) {
            if (i) out += u"; ";
            const WCHAR *s = arr ? arr[i] : nullptr;
            if (s) out.append((const char16_t *)s, tt_wcslen(s));
        }
        return out;
    }
    default: *ok = false; return {};
    }
    std::u16string out;
    for (const char *p = buf; *p; p++) out.push_back((char16_t)(unsigned char)*p);
    return out;
}

bool pv_is_empty(const PV &v)
{
    if (v.vt == VT_EMPTY || v.vt == VT_NULL) return true;
    if (v.vt == VT_CLSID && !v.puuid) return true;
    if ((v.vt & VT_VECTOR) && v.ca.cElems == 0) return true;
    return false;
}

uint64_t ft_unit_div(int unit)
{
    constexpr uint64_t SEC = 10000000ull;
    switch (unit) {
    case PVCU_SECOND_: return SEC;
    case PVCU_MINUTE_: return SEC * 60ull;
    case PVCU_HOUR_: return SEC * 3600ull;
    case PVCU_DAY_: return SEC * 86400ull;
    case PVCU_MONTH_: return SEC * 86400ull * 30ull;
    case PVCU_YEAR_: return SEC * 86400ull * 365ull;
    default: return 1ull;
    }
}

int cmp_wstr_flags(const WCHAR *a, const WCHAR *b, int flags)
{
    if (!a) a = (const WCHAR *)u"";
    if (!b) b = (const WCHAR *)u"";
    if (flags & PVCF_DIGITSASNUMBERS_CASESENSITIVE_) return wcscmp_logical(a, b, true);
    if (flags & (PVCF_USESTRCMP_ | PVCF_USESTRCMPC_)) return wcscmp_w(a, b);
    if (flags & (PVCF_USESTRCMPI_ | PVCF_USESTRCMPIC_)) return wcsicmp_w(a, b);
    /* Default PropVariantCompareEx string mode: case-insensitive */
    return wcsicmp_w(a, b);
}

}   /* namespace */

/* ================================================================== exports */

static WINAPI HRESULT tt_PSCreateMemoryPropertyStore(const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER_;
    *ppv = nullptr;
    if (!riid) return E_INVALIDARG_;
    MemoryPropertyStore *store = new MemoryPropertyStore();
    HRESULT hr = store->QueryInterface(*riid, ppv);
    store->Release();
    return hr;
}

static WINAPI HRESULT tt_InitPropVariantFromCLSID(const GUID *clsid, PROPVARIANT *ppropvar)
{
    if (!ppropvar) return E_POINTER_;
    PV pv = {};
    write_pv(ppropvar, pv);
    if (!clsid) return E_INVALIDARG_;
    GUID *copy = (GUID *)co_alloc(sizeof(GUID));
    if (!copy) return E_OUTOFMEMORY_;
    memcpy(copy, clsid, sizeof(GUID));
    pv.vt = VT_CLSID;
    pv.puuid = copy;
    write_pv(ppropvar, pv);
    return S_OK;
}

static WINAPI HRESULT tt_InitPropVariantFromStringVector(const WCHAR *const *strs, ULONG count, PROPVARIANT *ppropvar)
{
    if (!ppropvar) return E_POINTER_;
    PV pv = {};
    write_pv(ppropvar, pv);
    if (count > 0 && !strs) return E_INVALIDARG_;
    if (count > (SIZE_MAX / sizeof(WCHAR *))) return E_OUTOFMEMORY_;
    WCHAR **elems = nullptr;
    if (count > 0) {
        elems = (WCHAR **)co_alloc((size_t)count * sizeof(WCHAR *));
        if (!elems) return E_OUTOFMEMORY_;
        memset(elems, 0, (size_t)count * sizeof(WCHAR *));
        for (ULONG i = 0; i < count; i++) {
            const WCHAR *s = strs[i] ? strs[i] : (const WCHAR *)u"";
            WCHAR *dup = tt_co_wcsdup(s);
            if (!dup) {
                for (ULONG j = 0; j < i; j++) co_free(elems[j]);
                co_free(elems);
                return E_OUTOFMEMORY_;
            }
            elems[i] = dup;
        }
    }
    pv.vt = VT_VECTOR | VT_LPWSTR;
    pv.ca.cElems = count;
    pv.ca.pElems = elems;
    write_pv(ppropvar, pv);
    return S_OK;
}

static WINAPI HRESULT tt_InitPropVariantFromBuffer(const void *buf, UINT cb, PROPVARIANT *ppropvar)
{
    if (!ppropvar) return E_POINTER_;
    PV pv = {};
    write_pv(ppropvar, pv);
    if (cb > 0 && !buf) return E_INVALIDARG_;
    BYTE *copy = (BYTE *)co_alloc(cb);
    if (!copy) return E_OUTOFMEMORY_;
    if (cb > 0) memcpy(copy, buf, cb);
    pv.vt = VT_VECTOR | VT_UI1;
    pv.ca.cElems = cb;
    pv.ca.pElems = copy;
    write_pv(ppropvar, pv);
    return S_OK;
}

static WINAPI HRESULT tt_InitPropVariantFromGUIDAsString(const GUID *guid, PROPVARIANT *ppropvar)
{
    if (!ppropvar) return E_POINTER_;
    PV pv = {};
    write_pv(ppropvar, pv);
    if (!guid) return E_FAIL_;
    WCHAR *s = (WCHAR *)co_alloc(39 * sizeof(WCHAR));
    if (!s) return E_OUTOFMEMORY_;
    format_guid_w(read_guid(guid), s);
    pv.vt = VT_LPWSTR;
    pv.pwszVal = s;
    write_pv(ppropvar, pv);
    return S_OK;
}

static WINAPI HRESULT tt_InitVariantFromGUIDAsString(const GUID *guid, void *pvar)
{
    if (!pvar) return E_POINTER_;
    VAR v = {};
    memcpy(pvar, &v, sizeof v);
    if (!guid) return E_FAIL_;
    WCHAR gw[39];
    format_guid_w(read_guid(guid), gw);
    WCHAR *b = bstr_alloc_len(gw, 38);
    if (!b) return E_OUTOFMEMORY_;
    v.vt = VT_BSTR;
    v.bstrVal = b;
    memcpy(pvar, &v, sizeof v);
    return S_OK;
}

static WINAPI HRESULT tt_InitVariantFromBuffer(const void *buf, UINT cb, void *pvar)
{
    if (!pvar) return E_POINTER_;
    VAR v = {};
    memcpy(pvar, &v, sizeof v);
    if (cb > 0 && !buf) return E_INVALIDARG_;
    void *psa = sa_create_vector(VT_UI1, 0, cb);
    if (!psa) return E_OUTOFMEMORY_;
    if (cb > 0) {
        void *data = nullptr;
        HRESULT hr = sa_access(psa, &data);
        if (hr < 0) { sa_destroy(psa); return hr; }
        memcpy(data, buf, cb);
        hr = sa_unaccess(psa);
        if (hr < 0) { sa_destroy(psa); return hr; }
    }
    v.vt = (USHORT)(VT_ARRAY | VT_UI1);
    v.byref = psa;
    memcpy(pvar, &v, sizeof v);
    return S_OK;
}

static WINAPI HRESULT tt_InitVariantFromFileTime(const FILETIME_ps *pft, void *pvar)
{
    if (!pvar) return E_POINTER_;
    VAR v = {};
    memcpy(pvar, &v, sizeof v);
    if (!pft) return E_INVALIDARG_;
    FILETIME_ps ft = {};
    memcpy(&ft, pft, sizeof ft);
    double date = 0.0;
    if (!ft_to_date(&ft, &date)) return E_INVALIDARG_;
    v.vt = VT_DATE;
    v.dblVal = date;
    memcpy(pvar, &v, sizeof v);
    return S_OK;
}

static WINAPI INT tt_PropVariantCompareEx(const PROPVARIANT *p1, const PROPVARIANT *p2, INT unit, INT flags)
{
    PV v1 = read_pv(p1), v2 = read_pv(p2);
    bool e1 = pv_is_empty(v1), e2 = pv_is_empty(v2);
    if (e1 && e2) return 0;
    if (e1) return (flags & PVCF_TREATEMPTYASGREATERTHAN_) ? 1 : -1;
    if (e2) return (flags & PVCF_TREATEMPTYASGREATERTHAN_) ? -1 : 1;

    /* FILETIME */
    if (v1.vt == VT_FILETIME_ && v2.vt == VT_FILETIME_) {
        uint64_t div = ft_unit_div(unit);
        uint64_t t1 = v1.uhVal / div, t2 = v2.uhVal / div;
        return t1 < t2 ? -1 : (t1 > t2 ? 1 : 0);
    }

    /* CLSID (also accepts GUID string on rhs) */
    if (v1.vt == VT_CLSID) {
        GUID g1 = read_guid(v1.puuid), g2 = {};
        if (v2.vt == VT_CLSID) {
            g2 = read_guid(v2.puuid);
        } else if ((v2.vt == VT_LPWSTR || v2.vt == VT_BSTR) && v2.pwszVal) {
            if (!parse_guid_any(v2.pwszVal, &g2)) return -1;
        } else {
            return -1;
        }
        int r = memcmp(&g1, &g2, sizeof g1);
        return r < 0 ? -1 : (r > 0 ? 1 : 0);
    }

    /* Byte vectors / BLOB */
    if ((v1.vt == (VT_VECTOR | VT_UI1) || v1.vt == VT_BLOB) && v2.vt == v1.vt) {
        ULONG n1 = v1.ca.cElems, n2 = v2.ca.cElems;
        ULONG m = n1 < n2 ? n1 : n2;
        int r = (m && v1.ca.pElems && v2.ca.pElems) ? memcmp(v1.ca.pElems, v2.ca.pElems, m) : 0;
        if (r) return r < 0 ? -1 : 1;
        return n1 < n2 ? -1 : (n1 > n2 ? 1 : 0);
    }

    /* String vectors */
    if (v1.vt == (VT_VECTOR | VT_LPWSTR) && v2.vt == (VT_VECTOR | VT_LPWSTR)) {
        ULONG n1 = v1.ca.cElems, n2 = v2.ca.cElems;
        ULONG m = n1 < n2 ? n1 : n2;
        WCHAR *const *a1 = (WCHAR *const *)v1.ca.pElems;
        WCHAR *const *a2 = (WCHAR *const *)v2.ca.pElems;
        for (ULONG i = 0; i < m; i++) {
            int r = cmp_wstr_flags(a1 ? a1[i] : nullptr, a2 ? a2[i] : nullptr, flags);
            if (r) return r;
        }
        return n1 < n2 ? -1 : (n1 > n2 ? 1 : 0);
    }

    /* Numeric (and numeric vs string conversion) */
    NumVal n1 = pv_as_num(v1), n2 = pv_as_num(v2);
    if (n1.kind != NumKind::None) {
        if (n2.kind != NumKind::None) return cmp_num(n1, n2);
        if (v2.vt == VT_LPWSTR || v2.vt == VT_BSTR) {
            NumVal parsed;
            if (parse_wstr_num(v2.pwszVal, n1.kind, &parsed)) return cmp_num(n1, parsed);
        } else if (v2.vt == VT_LPSTR && v2.pszVal) {
            WCHAR *w = tt_u2w(v2.pszVal, -1);
            NumVal parsed;
            bool ok = w && parse_wstr_num(w, n1.kind, &parsed);
            free(w);
            if (ok) return cmp_num(n1, parsed);
        }
        return -1;
    }

    /* Strings (coerce rhs to string like Windows PropVariantChangeType) */
    if (v1.vt == VT_LPWSTR || v1.vt == VT_BSTR || v1.vt == VT_LPSTR) {
        bool ok1 = false, ok2 = false;
        std::u16string s1 = pv_to_u16(v1, &ok1);
        std::u16string s2 = pv_to_u16(v2, &ok2);
        if (!ok1 || !ok2) return -1;
        return cmp_wstr_flags((const WCHAR *)s1.c_str(), (const WCHAR *)s2.c_str(), flags);
    }

    return -1;
}

static WINAPI INT tt_VariantCompare(const void *p1, const void *p2)
{
    VAR v1 = read_var(p1), v2 = read_var(p2);
    bool e1 = (v1.vt == VT_EMPTY || v1.vt == VT_NULL);
    bool e2 = (v2.vt == VT_EMPTY || v2.vt == VT_NULL);
    if (e1 && e2) return 0;
    if (e1) return -1;
    if (e2) return 1;

    NumVal n1 = var_as_num(v1), n2 = var_as_num(v2);
    if (n1.kind != NumKind::None && n2.kind != NumKind::None) return cmp_num(n1, n2);

    if (v1.vt == VT_BSTR && v2.vt == VT_BSTR) {
        const WCHAR *a = v1.bstrVal ? v1.bstrVal : (const WCHAR *)u"";
        const WCHAR *b = v2.bstrVal ? v2.bstrVal : (const WCHAR *)u"";
        return wcscmp_w(a, b);
    }

    if (v1.vt == VT_BSTR && n2.kind != NumKind::None) {
        NumVal parsed;
        if (parse_wstr_num(v1.bstrVal, n2.kind, &parsed)) return cmp_num(parsed, n2);
        return 1;
    }
    if (n1.kind != NumKind::None && v2.vt == VT_BSTR) {
        NumVal parsed;
        if (parse_wstr_num(v2.bstrVal, n1.kind, &parsed)) return cmp_num(n1, parsed);
        return -1;
    }

    return -1;
}

static WINAPI HRESULT tt_PSGetPropertyKeyFromName(const WCHAR *name, PROPERTYKEY *pkey)
{
    if (!name || !pkey) return E_POINTER_;
    PROPERTYKEY zero = {};
    memcpy(pkey, &zero, sizeof zero);
    for (const auto &e : k_sys_props) {
        if (!wcsicmp_ascii((const WCHAR *)e.name, name)) {
            memcpy(pkey, &e.key, sizeof(PROPERTYKEY));
            return S_OK;
        }
    }
    return TYPE_E_ELEMENTNOTFOUND_;
}

static WINAPI HRESULT tt_PSGetNameFromPropertyKey(const PROPERTYKEY *pkey, WCHAR **name)
{
    if (!name) return E_POINTER_;
    *name = nullptr;
    if (!pkey) return E_INVALIDARG_;
    PROPERTYKEY k = read_pkey(pkey);
    for (const auto &e : k_sys_props) {
        if (e.key == k) {
            WCHAR *dup = tt_co_wcsdup((const WCHAR *)e.name);
            if (!dup) return E_OUTOFMEMORY_;
            *name = dup;
            return S_OK;
        }
    }
    return TYPE_E_ELEMENTNOTFOUND_;
}

static WINAPI HRESULT tt_PSStringFromPropertyKey(const PROPERTYKEY *pkey, WCHAR *psz, UINT cch)
{
    if (!psz) return E_POINTER_;
    if (cch == 0) return HRESULT_INSUFFICIENT_BUFFER_;
    if (!pkey) { psz[0] = 0; return HRESULT_INSUFFICIENT_BUFFER_; }
    PROPERTYKEY k = read_pkey(pkey);
    WCHAR gw[39];
    format_guid_w(k.fmtid, gw);
    char pid_s[16];
    int pid_n = snprintf(pid_s, sizeof pid_s, "%u", (unsigned)k.pid);
    UINT total = 38 + 1 + (UINT)pid_n;   /* "{...} <pid>" */
    if (cch < total + 1) {
        psz[0] = 0;
        return HRESULT_INSUFFICIENT_BUFFER_;
    }
    memcpy(psz, gw, 38 * sizeof(WCHAR));
    psz[38] = ' ';
    for (int i = 0; i <= pid_n; i++) psz[39 + i] = (WCHAR)(unsigned char)pid_s[i];
    return S_OK;
}

static WINAPI HRESULT tt_PSPropertyKeyFromString(const WCHAR *psz, PROPERTYKEY *pkey)
{
    if (!psz || !pkey) return E_POINTER_;
    PROPERTYKEY k = {};
    memcpy(pkey, &k, sizeof k);
    if (!parse_braced_guid(psz, &k.fmtid)) return E_INVALIDARG_;
    const WCHAR *p = psz + 38;
    if (!*p) return E_INVALIDARG_;
    bool has_comma = false, has_minus = false;
    while (*p == ' ' || *p == ',') {
        if (*p == ',') {
            if (has_comma) { memcpy(pkey, &k, sizeof k); return S_OK; }
            has_comma = true;
        }
        p++;
    }
    if (!*p) return E_INVALIDARG_;
    if (has_comma) {
        if (*p == '-') { has_minus = true; p++; }
    } else {
        if (*p == '-') p++;
        while (*p == ' ') p++;
        if (*p == '-') { has_minus = true; p++; }
        while (*p == ' ') p++;
    }
    if (*p < '0' || *p > '9') return E_INVALIDARG_;
    DWORD pid = 0;
    while (*p >= '0' && *p <= '9') {
        pid = pid * 10u + (DWORD)(*p - '0');
        p++;
    }
    if (has_minus) pid = 0u - pid;
    k.pid = pid;
    memcpy(pkey, &k, sizeof k);
    return S_OK;
}

static WINAPI HRESULT tt_PropVariantToGUID(const PROPVARIANT *ppropvar, GUID *guid)
{
    if (!ppropvar || !guid) return E_INVALIDARG_;
    GUID g = {};
    memcpy(guid, &g, sizeof g);
    PV v = read_pv(ppropvar);
    if (v.vt == VT_CLSID) {
        if (!v.puuid) return E_INVALIDARG_;
        memcpy(guid, v.puuid, sizeof(GUID));
        return S_OK;
    }
    if (v.vt == (VT_VECTOR | VT_UI1) || v.vt == VT_BLOB) {
        if (v.ca.cElems != sizeof(GUID) || !v.ca.pElems) return E_INVALIDARG_;
        memcpy(guid, v.ca.pElems, sizeof(GUID));
        return S_OK;
    }
    if ((v.vt == VT_LPWSTR || v.vt == VT_BSTR) && v.pwszVal) {
        if (!parse_guid_any(v.pwszVal, &g)) return E_INVALIDARG_;
        memcpy(guid, &g, sizeof g);
        return S_OK;
    }
    if (v.vt == VT_LPSTR && v.pszVal) {
        WCHAR *w = tt_u2w(v.pszVal, -1);
        bool ok = w && parse_guid_any(w, &g);
        free(w);
        if (!ok) return E_INVALIDARG_;
        memcpy(guid, &g, sizeof g);
        return S_OK;
    }
    return E_INVALIDARG_;
}

static WINAPI HRESULT tt_PropVariantToString(const PROPVARIANT *ppropvar, WCHAR *psz, UINT cch)
{
    if (!psz || !cch) return E_INVALIDARG_;
    psz[0] = 0;
    if (!ppropvar) return E_INVALIDARG_;
    PV v = read_pv(ppropvar);
    if (v.vt == VT_EMPTY || v.vt == VT_NULL) return S_OK;
    bool ok = false;
    std::u16string s = pv_to_u16(v, &ok);
    if (!ok) return DISP_E_TYPEMISMATCH_;
    if (s.size() + 1 <= cch) {
        memcpy(psz, s.c_str(), (s.size() + 1) * sizeof(WCHAR));
        return S_OK;
    }
    memcpy(psz, s.c_str(), (cch - 1) * sizeof(WCHAR));
    psz[cch - 1] = 0;
    return HRESULT_INSUFFICIENT_BUFFER_;
}

static WINAPI HRESULT tt_PropVariantToStringAlloc(const PROPVARIANT *ppropvar, WCHAR **ppszOut)
{
    if (!ppszOut) return E_POINTER_;
    *ppszOut = nullptr;
    if (!ppropvar) return E_INVALIDARG_;
    PV v = read_pv(ppropvar);
    if (v.vt == VT_EMPTY || v.vt == VT_NULL) {
        *ppszOut = tt_co_wcsdup((const WCHAR *)u"");
        return *ppszOut ? S_OK : E_OUTOFMEMORY_;
    }
    bool ok = false;
    std::u16string s = pv_to_u16(v, &ok);
    if (!ok) return DISP_E_TYPEMISMATCH_;
    *ppszOut = tt_co_wcsdup((const WCHAR *)s.c_str());
    return *ppszOut ? S_OK : E_OUTOFMEMORY_;
}

static WINAPI const WCHAR *tt_PropVariantToStringWithDefault(const PROPVARIANT *ppropvar, const WCHAR *pszDefault)
{
    if (!ppropvar) return pszDefault;
    PV v = read_pv(ppropvar);
    if ((v.vt == VT_LPWSTR || v.vt == VT_BSTR) && v.pwszVal) return v.pwszVal;
    if (v.vt == VT_BSTR && !v.pwszVal) return (const WCHAR *)u"";
    return pszDefault;
}

static WINAPI HRESULT tt_PropVariantToBuffer(const PROPVARIANT *ppropvar, void *pv, UINT cb)
{
    if (!ppropvar || (!pv && cb)) return E_INVALIDARG_;
    PV v = read_pv(ppropvar);
    if (v.vt != (VT_VECTOR | VT_UI1) && v.vt != VT_BLOB) return E_INVALIDARG_;
    if (v.ca.cElems < cb) return E_FAIL_;
    if (cb > 0) {
        if (!v.ca.pElems) return E_FAIL_;
        memcpy(pv, v.ca.pElems, cb);
    }
    return S_OK;
}

static WINAPI ULONG tt_PropVariantGetElementCount(const PROPVARIANT *ppropvar)
{
    if (!ppropvar) return 0;
    PV v = read_pv(ppropvar);
    if (v.vt == VT_EMPTY || v.vt == VT_NULL) return 0;
    if (v.vt & VT_VECTOR) return v.ca.cElems;
    return 1;
}

static WINAPI HRESULT tt_PropVariantGetStringElem(const PROPVARIANT *ppropvar, ULONG idx, WCHAR **ppszVal)
{
    if (!ppszVal) return E_POINTER_;
    *ppszVal = nullptr;
    if (!ppropvar) return E_INVALIDARG_;
    PV v = read_pv(ppropvar);
    if (v.vt == (VT_VECTOR | VT_LPWSTR) || v.vt == (VT_VECTOR | VT_BSTR)) {
        if (idx >= v.ca.cElems || !v.ca.pElems) return E_INVALIDARG_;
        const WCHAR *s = ((WCHAR *const *)v.ca.pElems)[idx];
        *ppszVal = tt_co_wcsdup(s ? s : (const WCHAR *)u"");
        return *ppszVal ? S_OK : E_OUTOFMEMORY_;
    }
    if (idx != 0) return E_INVALIDARG_;
    if (v.vt == VT_LPWSTR || v.vt == VT_BSTR) {
        *ppszVal = tt_co_wcsdup(v.pwszVal ? v.pwszVal : (const WCHAR *)u"");
        return *ppszVal ? S_OK : E_OUTOFMEMORY_;
    }
    return DISP_E_TYPEMISMATCH_;
}

static WINAPI HRESULT tt_PropVariantToStringVectorAlloc(const PROPVARIANT *ppropvar, WCHAR ***prgsz, ULONG *pcElem)
{
    if (!prgsz || !pcElem) return E_POINTER_;
    *prgsz = nullptr;
    *pcElem = 0;
    if (!ppropvar) return E_INVALIDARG_;
    PV v = read_pv(ppropvar);
    if (v.vt == (VT_VECTOR | VT_LPWSTR) || v.vt == (VT_VECTOR | VT_BSTR)) {
        ULONG n = v.ca.cElems;
        if (n == 0) return S_OK;
        if (!v.ca.pElems) return E_INVALIDARG_;
        if (n > (SIZE_MAX / sizeof(WCHAR *))) return E_OUTOFMEMORY_;
        WCHAR **arr = (WCHAR **)co_alloc((size_t)n * sizeof(WCHAR *));
        if (!arr) return E_OUTOFMEMORY_;
        WCHAR *const *src = (WCHAR *const *)v.ca.pElems;
        for (ULONG i = 0; i < n; i++) {
            arr[i] = tt_co_wcsdup(src[i] ? src[i] : (const WCHAR *)u"");
            if (!arr[i]) {
                for (ULONG j = 0; j < i; j++) co_free(arr[j]);
                co_free(arr);
                return E_OUTOFMEMORY_;
            }
        }
        *prgsz = arr;
        *pcElem = n;
        return S_OK;
    }
    if (v.vt == VT_LPWSTR || v.vt == VT_BSTR) {
        WCHAR **arr = (WCHAR **)co_alloc(sizeof(WCHAR *));
        if (!arr) return E_OUTOFMEMORY_;
        arr[0] = tt_co_wcsdup(v.pwszVal ? v.pwszVal : (const WCHAR *)u"");
        if (!arr[0]) { co_free(arr); return E_OUTOFMEMORY_; }
        *prgsz = arr;
        *pcElem = 1;
        return S_OK;
    }
    return DISP_E_TYPEMISMATCH_;
}

static WINAPI HRESULT tt_PropVariantToStringVector(const PROPVARIANT *ppropvar, WCHAR **prgsz, ULONG crgsz, ULONG *pcElem)
{
    if (!pcElem) return E_POINTER_;
    *pcElem = 0;
    if (!ppropvar || (!prgsz && crgsz)) return E_INVALIDARG_;
    PV v = read_pv(ppropvar);
    if (v.vt == (VT_VECTOR | VT_LPWSTR) || v.vt == (VT_VECTOR | VT_BSTR)) {
        if (v.ca.cElems > 0 && !v.ca.pElems) return E_INVALIDARG_;
        ULONG n = v.ca.cElems < crgsz ? v.ca.cElems : crgsz;
        WCHAR *const *src = (WCHAR *const *)v.ca.pElems;
        for (ULONG i = 0; i < n; i++) {
            const WCHAR *s = src[i] ? src[i] : (const WCHAR *)u"";
            prgsz[i] = tt_co_wcsdup(s);
            if (!prgsz[i]) {
                for (ULONG j = 0; j < i; j++) { co_free(prgsz[j]); prgsz[j] = nullptr; }
                return E_OUTOFMEMORY_;
            }
        }
        *pcElem = n;
        return S_OK;
    }
    if (v.vt == VT_LPWSTR || v.vt == VT_BSTR) {
        if (crgsz == 0) return S_OK;
        prgsz[0] = tt_co_wcsdup(v.pwszVal ? v.pwszVal : (const WCHAR *)u"");
        if (!prgsz[0]) return E_OUTOFMEMORY_;
        *pcElem = 1;
        return S_OK;
    }
    return DISP_E_TYPEMISMATCH_;
}

static WINAPI HRESULT tt_PropVariantToInt16(const PROPVARIANT *p, SHORT *out)
{
    if (!p || !out) return E_INVALIDARG_;
    *out = 0;
    typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, LONGLONG *);
    static const fn_t to64 = lookup_api<fn_t>("propsys", "PropVariantToInt64");
    LONGLONG v = 0;
    HRESULT hr = to64(p, &v);
    if (hr < 0) return hr;
    if (v < -32768LL || v > 32767LL) return HRESULT_ARITH_OVERFLOW_;
    *out = (SHORT)v;
    return S_OK;
}

static WINAPI HRESULT tt_PropVariantToUInt16(const PROPVARIANT *p, USHORT *out)
{
    if (!p || !out) return E_INVALIDARG_;
    *out = 0;
    typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, ULONGLONG *);
    static const fn_t to64 = lookup_api<fn_t>("propsys", "PropVariantToUInt64");
    ULONGLONG v = 0;
    HRESULT hr = to64(p, &v);
    if (hr < 0) return hr;
    if (v > 0xFFFFull) return HRESULT_ARITH_OVERFLOW_;
    *out = (USHORT)v;
    return S_OK;
}

static WINAPI ULONG tt_PropVariantToUInt32WithDefault(const PROPVARIANT *p, ULONG ulDefault)
{
    if (!p) return ulDefault;
    PV pv = read_pv(p);
    if (pv.vt == VT_EMPTY || pv.vt == VT_NULL) return ulDefault;
    typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, ULONG *);
    static const fn_t to32 = lookup_api<fn_t>("propsys", "PropVariantToUInt32");
    ULONG v = 0;
    return to32(p, &v) >= 0 ? v : ulDefault;
}

static WINAPI HRESULT tt_PropVariantToFileTime(const PROPVARIANT *p, DWORD flags, void *ftOut)
{
    (void)flags;
    if (!p || !ftOut) return E_INVALIDARG_;
    uint64_t zero = 0;
    memcpy(ftOut, &zero, sizeof zero);
    PV v = read_pv(p);
    if (v.vt == VT_FILETIME_) {
        memcpy(ftOut, &v.uhVal, sizeof v.uhVal);
        return S_OK;
    }
    if (v.vt == VT_DATE) {
        FILETIME_ps ft = {};
        if (!date_to_ft(v.dblVal, &ft)) return E_INVALIDARG_;
        memcpy(ftOut, &ft, sizeof ft);
        return S_OK;
    }
    return DISP_E_TYPEMISMATCH_;
}

static WINAPI HRESULT tt_PropVariantToBSTR(const PROPVARIANT *ppropvar, WCHAR **pbstrOut)
{
    if (!pbstrOut) return E_POINTER_;
    *pbstrOut = nullptr;
    if (!ppropvar) return E_INVALIDARG_;
    PV v = read_pv(ppropvar);
    if (v.vt == VT_EMPTY || v.vt == VT_NULL) {
        *pbstrOut = bstr_alloc_len((const WCHAR *)u"", 0);
        return *pbstrOut ? S_OK : E_OUTOFMEMORY_;
    }
    if (v.vt == VT_BSTR) {
        UINT len = bstr_len(v.pwszVal);
        *pbstrOut = bstr_alloc_len(v.pwszVal ? v.pwszVal : (const WCHAR *)u"", len);
        return *pbstrOut ? S_OK : E_OUTOFMEMORY_;
    }
    bool ok = false;
    std::u16string s = pv_to_u16(v, &ok);
    if (!ok) return DISP_E_TYPEMISMATCH_;
    *pbstrOut = bstr_alloc_len((const WCHAR *)s.c_str(), (UINT)s.size());
    return *pbstrOut ? S_OK : E_OUTOFMEMORY_;
}

static WINAPI HRESULT tt_PropVariantToUInt32Vector(const PROPVARIANT *ppropvar, ULONG *prgn, ULONG crgn, ULONG *pcElem)
{
    if (!pcElem) return E_POINTER_;
    *pcElem = 0;
    if (!ppropvar || (!prgn && crgn)) return E_INVALIDARG_;
    PV v = read_pv(ppropvar);
    if (v.vt == (VT_VECTOR | VT_UI4)) {
        ULONG n = v.ca.cElems;
        if (n > 0 && !v.ca.pElems) return E_INVALIDARG_;
        if (n > crgn) return HRESULT_INSUFFICIENT_BUFFER_;
        if (n > 0) memcpy(prgn, v.ca.pElems, (size_t)n * sizeof(ULONG));
        *pcElem = n;
        return S_OK;
    }
    if (v.vt == (VT_ARRAY | VT_UI4)) {
        void *psa = v.punkVal;
        if (!psa || sa_get_dim(psa) != 1 || sa_get_elemsize(psa) != sizeof(ULONG)) return E_INVALIDARG_;
        LONG lb = 0, ub = -1;
        HRESULT hr = sa_get_lbound(psa, 1, &lb);
        if (hr < 0) return hr;
        hr = sa_get_ubound(psa, 1, &ub);
        if (hr < 0) return hr;
        int64_t diff = (int64_t)ub - (int64_t)lb + 1;
        if (diff < 0 || diff > 0xFFFFFFFFLL) return E_INVALIDARG_;
        ULONG n = (ULONG)diff;
        if (n > crgn) return HRESULT_INSUFFICIENT_BUFFER_;
        if (n > 0) {
            void *data = nullptr;
            hr = sa_access(psa, &data);
            if (hr < 0) return hr;
            memcpy(prgn, data, (size_t)n * sizeof(ULONG));
            sa_unaccess(psa);
        }
        *pcElem = n;
        return S_OK;
    }
    return E_INVALIDARG_;
}

static size_t scalar_elem_size(USHORT vt)
{
    switch (vt) {
    case VT_I1: case VT_UI1: return 1;
    case VT_I2: case VT_UI2: case VT_BOOL: return 2;
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR: return 4;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: return 8;
    default: return 0;
    }
}

static WINAPI HRESULT tt_PropVariantToVariant(const PROPVARIANT *pPropVar, void *pVar)
{
    if (!pPropVar || !pVar) return E_INVALIDARG_;
    PV v = read_pv(pPropVar);
    VAR out = {};
    memcpy(pVar, &out, sizeof out);

    switch (v.vt) {
    case VT_EMPTY: case VT_NULL:
        out.vt = v.vt;
        memcpy(pVar, &out, sizeof out);
        return S_OK;
    case VT_I1: case VT_UI1: case VT_I2: case VT_UI2:
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT:
    case VT_I8: case VT_UI8: case VT_R4: case VT_R8:
    case VT_CY: case VT_DATE: case VT_BOOL: case VT_ERROR:
        memcpy(&out, &v, sizeof out);
        memcpy(pVar, &out, sizeof out);
        return S_OK;
    case VT_DECIMAL: {
        DEC dec = {};
        memcpy(&dec, &v, sizeof dec);
        memcpy(pVar, &dec, sizeof dec);
        return S_OK;
    }
    case VT_BSTR: {
        UINT len = bstr_len(v.pwszVal);
        WCHAR *b = bstr_alloc_len(v.pwszVal ? v.pwszVal : (const WCHAR *)u"", len);
        if (!b) return E_OUTOFMEMORY_;
        out.vt = VT_BSTR; out.bstrVal = b;
        memcpy(pVar, &out, sizeof out);
        return S_OK;
    }
    case VT_LPWSTR: {
        const WCHAR *s = v.pwszVal ? v.pwszVal : (const WCHAR *)u"";
        WCHAR *b = bstr_alloc_len(s, (UINT)tt_wcslen(s));
        if (!b) return E_OUTOFMEMORY_;
        out.vt = VT_BSTR; out.bstrVal = b;
        memcpy(pVar, &out, sizeof out);
        return S_OK;
    }
    case VT_LPSTR: {
        WCHAR *w = v.pszVal ? tt_u2w(v.pszVal, -1) : nullptr;
        const WCHAR *s = w ? w : (const WCHAR *)u"";
        WCHAR *b = bstr_alloc_len(s, (UINT)tt_wcslen(s));
        free(w);
        if (!b) return E_OUTOFMEMORY_;
        out.vt = VT_BSTR; out.bstrVal = b;
        memcpy(pVar, &out, sizeof out);
        return S_OK;
    }
    case VT_CLSID:
        if (!v.puuid) return E_INVALIDARG_;
        return tt_InitVariantFromGUIDAsString(v.puuid, pVar);
    case VT_FILETIME_: {
        FILETIME_ps ft = {};
        memcpy(&ft, &v.uhVal, sizeof ft);
        return tt_InitVariantFromFileTime(&ft, pVar);
    }
    case VT_UNKNOWN: case VT_DISPATCH:
        if (v.punkVal) static_cast<tt::IUnknown *>(v.punkVal)->AddRef();
        out.vt = v.vt; out.byref = v.punkVal;
        memcpy(pVar, &out, sizeof out);
        return S_OK;
    case VT_BLOB:
        return tt_InitVariantFromBuffer(v.blob.pBlobData, v.blob.cbSize, pVar);
    default:
        break;
    }

    if ((v.vt & (VT_ARRAY | VT_VECTOR | VT_BYREF)) == VT_ARRAY) {
        void *psa_copy = nullptr;
        if (v.punkVal) {
            HRESULT hr = sa_copy(v.punkVal, &psa_copy);
            if (hr < 0) return hr;
        }
        out.vt = v.vt;
        out.byref = psa_copy;
        memcpy(pVar, &out, sizeof out);
        return S_OK;
    }

    if ((v.vt & (VT_ARRAY | VT_VECTOR | VT_BYREF)) == VT_VECTOR) {
        USHORT elem_vt = v.vt & VT_TYPEMASK;
        ULONG count = v.ca.cElems;
        if (count > 0 && !v.ca.pElems) return E_INVALIDARG_;
        size_t esz = scalar_elem_size(elem_vt);
        if (esz > 0) {
            void *psa = sa_create_vector(elem_vt, 0, count);
            if (!psa) return E_OUTOFMEMORY_;
            if (count > 0) {
                void *data = nullptr;
                HRESULT hr = sa_access(psa, &data);
                if (hr < 0) { sa_destroy(psa); return hr; }
                memcpy(data, v.ca.pElems, (size_t)count * esz);
                sa_unaccess(psa);
            }
            out.vt = (USHORT)(VT_ARRAY | elem_vt);
            out.byref = psa;
            memcpy(pVar, &out, sizeof out);
            return S_OK;
        }
        if (elem_vt == VT_LPWSTR || elem_vt == VT_BSTR || elem_vt == VT_LPSTR || elem_vt == VT_CLSID) {
            void *psa = sa_create_vector(VT_BSTR, 0, count);
            if (!psa) return E_OUTOFMEMORY_;
            if (count > 0) {
                void *data = nullptr;
                HRESULT hr = sa_access(psa, &data);
                if (hr < 0) { sa_destroy(psa); return hr; }
                WCHAR **dst = (WCHAR **)data;
                for (ULONG i = 0; i < count; i++) {
                    WCHAR *b = nullptr;
                    if (elem_vt == VT_LPWSTR) {
                        const WCHAR *s = ((WCHAR *const *)v.ca.pElems)[i];
                        b = bstr_alloc_len(s ? s : (const WCHAR *)u"", s ? (UINT)tt_wcslen(s) : 0);
                    } else if (elem_vt == VT_BSTR) {
                        const WCHAR *s = ((WCHAR *const *)v.ca.pElems)[i];
                        b = bstr_alloc_len(s ? s : (const WCHAR *)u"", bstr_len(s));
                    } else if (elem_vt == VT_LPSTR) {
                        const char *s = ((char *const *)v.ca.pElems)[i];
                        WCHAR *w = s ? tt_u2w(s, -1) : nullptr;
                        b = bstr_alloc_len(w ? w : (const WCHAR *)u"", w ? (UINT)tt_wcslen(w) : 0);
                        free(w);
                    } else {
                        WCHAR gw[39];
                        format_guid_w(((const GUID *)v.ca.pElems)[i], gw);
                        b = bstr_alloc_len(gw, 38);
                    }
                    if (!b) { sa_unaccess(psa); sa_destroy(psa); return E_OUTOFMEMORY_; }
                    dst[i] = b;
                }
                sa_unaccess(psa);
            }
            out.vt = (USHORT)(VT_ARRAY | VT_BSTR);
            out.byref = psa;
            memcpy(pVar, &out, sizeof out);
            return S_OK;
        }
        if (elem_vt == VT_FILETIME_) {
            void *psa = sa_create_vector(VT_DATE, 0, count);
            if (!psa) return E_OUTOFMEMORY_;
            if (count > 0) {
                void *data = nullptr;
                HRESULT hr = sa_access(psa, &data);
                if (hr < 0) { sa_destroy(psa); return hr; }
                double *dst = (double *)data;
                const FILETIME_ps *src = (const FILETIME_ps *)v.ca.pElems;
                for (ULONG i = 0; i < count; i++) {
                    if (!ft_to_date(&src[i], &dst[i])) {
                        sa_unaccess(psa); sa_destroy(psa); return E_INVALIDARG_;
                    }
                }
                sa_unaccess(psa);
            }
            out.vt = (USHORT)(VT_ARRAY | VT_DATE);
            out.byref = psa;
            memcpy(pVar, &out, sizeof out);
            return S_OK;
        }
    }
    return E_INVALIDARG_;
}

static WINAPI HRESULT tt_VariantToPropVariant(const void *pVar, PROPVARIANT *pPropVar)
{
    if (!pVar || !pPropVar) return E_INVALIDARG_;
    VAR src = read_var(pVar);
    VAR ind = {};
    bool owns_ind = false;
    if (src.vt & VT_BYREF) {
        HRESULT hr = var_copy_ind(&ind, pVar);
        if (hr < 0) { PV empty = {}; write_pv(pPropVar, empty); return hr; }
        src = ind;
        owns_ind = true;
    }
    PV empty = {};
    write_pv(pPropVar, empty);

    PV out = {};
    HRESULT hr = S_OK;
    switch (src.vt) {
    case VT_EMPTY: case VT_NULL:
        out.vt = src.vt;
        write_pv(pPropVar, out);
        break;
    case VT_I1: case VT_UI1: case VT_I2: case VT_UI2:
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT:
    case VT_I8: case VT_UI8: case VT_R4: case VT_R8:
    case VT_CY: case VT_DATE: case VT_BOOL: case VT_ERROR:
        memcpy(&out, &src, sizeof out);
        write_pv(pPropVar, out);
        break;
    case VT_DECIMAL: {
        DEC dec = {};
        memcpy(&dec, &src, sizeof dec);
        memcpy(pPropVar, &dec, sizeof dec);
        break;
    }
    case VT_BSTR: {
        UINT len = bstr_len(src.bstrVal);
        WCHAR *b = bstr_alloc_len(src.bstrVal ? src.bstrVal : (const WCHAR *)u"", len);
        if (!b) { hr = E_OUTOFMEMORY_; break; }
        out.vt = VT_BSTR;
        out.pwszVal = b;
        write_pv(pPropVar, out);
        break;
    }
    case VT_UNKNOWN: case VT_DISPATCH:
        if (src.byref) static_cast<tt::IUnknown *>(src.byref)->AddRef();
        out.vt = src.vt;
        out.punkVal = src.byref;
        write_pv(pPropVar, out);
        break;
    default:
        if ((src.vt & (VT_ARRAY | VT_VECTOR | VT_BYREF)) == VT_ARRAY) {
            void *psa = src.byref;
            if (!psa || sa_get_dim(psa) != 1) { hr = E_INVALIDARG_; break; }
            USHORT elem_vt = src.vt & VT_TYPEMASK;
            LONG lb = 0, ub = -1;
            hr = sa_get_lbound(psa, 1, &lb);
            if (hr >= 0) hr = sa_get_ubound(psa, 1, &ub);
            if (hr < 0) break;
            int64_t diff = (int64_t)ub - (int64_t)lb + 1;
            if (diff < 0 || diff > 0xFFFFFFFFLL) { hr = E_INVALIDARG_; break; }
            ULONG count = (ULONG)diff;
            size_t esz = scalar_elem_size(elem_vt);
            if (esz > 0) {
                if (sa_get_elemsize(psa) != esz) { hr = E_INVALIDARG_; break; }
                if (count > SIZE_MAX / esz) { hr = E_OUTOFMEMORY_; break; }
                void *copy = count > 0 ? co_alloc((size_t)count * esz) : nullptr;
                if (count > 0 && !copy) { hr = E_OUTOFMEMORY_; break; }
                if (count > 0) {
                    void *data = nullptr;
                    hr = sa_access(psa, &data);
                    if (hr < 0) { co_free(copy); break; }
                    memcpy(copy, data, (size_t)count * esz);
                    sa_unaccess(psa);
                }
                out.vt = (USHORT)(VT_VECTOR | elem_vt);
                out.ca.cElems = count;
                out.ca.pElems = copy;
                write_pv(pPropVar, out);
            } else if (elem_vt == VT_BSTR) {
                if (sa_get_elemsize(psa) != sizeof(WCHAR *)) { hr = E_INVALIDARG_; break; }
                if (count > SIZE_MAX / sizeof(WCHAR *)) { hr = E_OUTOFMEMORY_; break; }
                WCHAR **elems = count > 0 ? (WCHAR **)co_alloc((size_t)count * sizeof(WCHAR *)) : nullptr;
                if (count > 0 && !elems) { hr = E_OUTOFMEMORY_; break; }
                if (count > 0) {
                    void *data = nullptr;
                    hr = sa_access(psa, &data);
                    if (hr < 0) { co_free(elems); break; }
                    WCHAR *const *sarr = (WCHAR *const *)data;
                    for (ULONG i = 0; i < count; i++) {
                        elems[i] = tt_co_wcsdup(sarr[i] ? sarr[i] : (const WCHAR *)u"");
                        if (!elems[i]) {
                            for (ULONG j = 0; j < i; j++) co_free(elems[j]);
                            sa_unaccess(psa);
                            co_free(elems);
                            hr = E_OUTOFMEMORY_;
                            break;
                        }
                    }
                    if (hr >= 0) sa_unaccess(psa);
                }
                if (hr >= 0) {
                    out.vt = (USHORT)(VT_VECTOR | VT_LPWSTR);
                    out.ca.cElems = count;
                    out.ca.pElems = elems;
                    write_pv(pPropVar, out);
                }
            } else {
                hr = E_INVALIDARG_;
            }
        } else {
            hr = E_INVALIDARG_;
        }
        break;
    }

    if (owns_ind) var_clear(&ind);
    return hr;
}

static HRESULT pv_change_type_staged(PROPVARIANT *dst, const PROPVARIANT *ppropvarSrc, USHORT vt)
{
    PV empty = {};
    write_pv(dst, empty);
    PV src = read_pv(ppropvarSrc);
    if (src.vt == vt) return pv_copy(dst, ppropvarSrc);
    if (vt == VT_EMPTY || vt == VT_NULL) {
        PV d = {}; d.vt = vt;
        write_pv(dst, d);
        return S_OK;
    }
    if (vt == VT_LPWSTR) {
        WCHAR *s = nullptr;
        HRESULT hr = tt_PropVariantToStringAlloc(ppropvarSrc, &s);
        if (hr < 0) return hr;
        PV d = {}; d.vt = VT_LPWSTR; d.pwszVal = s;
        write_pv(dst, d);
        return S_OK;
    }
    if (vt == VT_BSTR) {
        WCHAR *b = nullptr;
        HRESULT hr = tt_PropVariantToBSTR(ppropvarSrc, &b);
        if (hr < 0) return hr;
        PV d = {}; d.vt = VT_BSTR; d.pwszVal = b;
        write_pv(dst, d);
        return S_OK;
    }
    if (vt == VT_LPSTR) {
        WCHAR *w = nullptr;
        HRESULT hr = tt_PropVariantToStringAlloc(ppropvarSrc, &w);
        if (hr < 0) return hr;
        char *u = tt_w2u(w, -1);
        co_free(w);
        if (!u) return E_OUTOFMEMORY_;
        size_t len = strlen(u) + 1;
        char *copy = (char *)co_alloc(len);
        if (!copy) { free(u); return E_OUTOFMEMORY_; }
        memcpy(copy, u, len);
        free(u);
        PV d = {}; d.vt = VT_LPSTR; d.pszVal = copy;
        write_pv(dst, d);
        return S_OK;
    }
    if (vt == VT_CLSID) {
        GUID g = {};
        HRESULT hr = tt_PropVariantToGUID(ppropvarSrc, &g);
        if (hr < 0) return hr;
        return tt_InitPropVariantFromCLSID(&g, dst);
    }
    if (vt == VT_BOOL) {
        typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, BOOL *);
        static const fn_t to_bool = lookup_api<fn_t>("propsys", "PropVariantToBoolean");
        BOOL b = FALSE;
        HRESULT hr = to_bool(ppropvarSrc, &b);
        if (hr < 0) return hr;
        PV d = {}; d.vt = VT_BOOL; d.boolVal = b ? -1 : 0;
        write_pv(dst, d);
        return S_OK;
    }
    if (vt == VT_FILETIME_) {
        FILETIME_ps ft = {};
        HRESULT hr = tt_PropVariantToFileTime(ppropvarSrc, 0, &ft);
        if (hr < 0) return hr;
        PV d = {}; d.vt = VT_FILETIME_;
        memcpy(&d.uhVal, &ft, sizeof ft);
        write_pv(dst, d);
        return S_OK;
    }
    if (vt == VT_DATE && src.vt == VT_FILETIME_) {
        FILETIME_ps ft = {};
        memcpy(&ft, &src.uhVal, sizeof ft);
        double date = 0.0;
        if (!ft_to_date(&ft, &date)) return E_INVALIDARG_;
        PV d = {}; d.vt = VT_DATE; d.dblVal = date;
        write_pv(dst, d);
        return S_OK;
    }
    if (vt == VT_I1 || vt == VT_I2 || vt == VT_I4 || vt == VT_INT || vt == VT_I8) {
        typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, LONGLONG *);
        static const fn_t to64 = lookup_api<fn_t>("propsys", "PropVariantToInt64");
        LONGLONG v = 0;
        HRESULT hr = to64(ppropvarSrc, &v);
        if (hr < 0) return hr;
        PV d = {}; d.vt = vt;
        if (vt == VT_I1) { if (v < -128 || v > 127) return HRESULT_ARITH_OVERFLOW_; d.cVal = (signed char)v; }
        else if (vt == VT_I2) { if (v < -32768 || v > 32767) return HRESULT_ARITH_OVERFLOW_; d.iVal = (short)v; }
        else if (vt == VT_I4 || vt == VT_INT) { if (v < -2147483648LL || v > 2147483647LL) return HRESULT_ARITH_OVERFLOW_; d.lVal = (LONG)v; }
        else { d.hVal = v; }
        write_pv(dst, d);
        return S_OK;
    }
    if (vt == VT_UI1 || vt == VT_UI2 || vt == VT_UI4 || vt == VT_UINT || vt == VT_UI8) {
        typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, ULONGLONG *);
        static const fn_t to64 = lookup_api<fn_t>("propsys", "PropVariantToUInt64");
        ULONGLONG v = 0;
        HRESULT hr = to64(ppropvarSrc, &v);
        if (hr < 0) return hr;
        PV d = {}; d.vt = vt;
        if (vt == VT_UI1) { if (v > 0xFFull) return HRESULT_ARITH_OVERFLOW_; d.bVal = (BYTE)v; }
        else if (vt == VT_UI2) { if (v > 0xFFFFull) return HRESULT_ARITH_OVERFLOW_; d.uiVal = (USHORT)v; }
        else if (vt == VT_UI4 || vt == VT_UINT) { if (v > 0xFFFFFFFFull) return HRESULT_ARITH_OVERFLOW_; d.ulVal = (ULONG)v; }
        else { d.uhVal = v; }
        write_pv(dst, d);
        return S_OK;
    }
    if (vt == VT_R4 || vt == VT_R8) {
        typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, double *);
        static const fn_t tod = lookup_api<fn_t>("propsys", "PropVariantToDouble");
        double v = 0.0;
        HRESULT hr = tod(ppropvarSrc, &v);
        if (hr < 0) return hr;
        PV d = {}; d.vt = vt;
        if (vt == VT_R4) d.fltVal = (float)v; else d.dblVal = v;
        write_pv(dst, d);
        return S_OK;
    }
    if (vt == (VT_VECTOR | VT_LPWSTR)) {
        if (src.vt == VT_LPWSTR || src.vt == VT_BSTR) {
            const WCHAR *s = src.pwszVal ? src.pwszVal : (const WCHAR *)u"";
            return tt_InitPropVariantFromStringVector(&s, 1, dst);
        }
        if (src.vt == (VT_VECTOR | VT_BSTR)) {
            return tt_InitPropVariantFromStringVector((const WCHAR *const *)src.ca.pElems, src.ca.cElems, dst);
        }
    }
    if (vt == (VT_VECTOR | VT_UI1) && src.vt == VT_BLOB) {
        return tt_InitPropVariantFromBuffer(src.blob.pBlobData, src.blob.cbSize, dst);
    }

    /* Fallback via OLE Automation VariantChangeType */
    VAR vsrc = {}, vdst = {};
    HRESULT hr = tt_PropVariantToVariant(ppropvarSrc, &vsrc);
    if (hr < 0) return hr;
    hr = var_change_type(&vdst, &vsrc, 0, vt);
    var_clear(&vsrc);
    if (hr < 0) return hr;
    hr = tt_VariantToPropVariant(&vdst, dst);
    var_clear(&vdst);
    return hr;
}

static WINAPI HRESULT tt_PropVariantChangeType(PROPVARIANT *ppropvarDest, const PROPVARIANT *ppropvarSrc, int flags, USHORT vt)
{
    (void)flags;
    if (!ppropvarDest || !ppropvarSrc) return E_INVALIDARG_;
    PROPVARIANT tmp = {};
    HRESULT hr = pv_change_type_staged(&tmp, ppropvarSrc, vt);
    if (ppropvarDest == ppropvarSrc) {
        if (hr < 0) return hr;
        pv_clear(ppropvarDest);
        memcpy(ppropvarDest, &tmp, sizeof tmp);
        return S_OK;
    }
    if (hr < 0) {
        PV empty = {};
        write_pv(ppropvarDest, empty);
        return hr;
    }
    memcpy(ppropvarDest, &tmp, sizeof tmp);
    return S_OK;
}

static WINAPI HRESULT tt_VariantToGUID(const void *pvar, GUID *pguid)
{
    if (!pvar || !pguid) return E_INVALIDARG_;
    GUID g = {};
    memcpy(pguid, &g, sizeof g);
    VAR v = read_var(pvar);
    VAR ind = {};
    bool owns_ind = false;
    if (v.vt & VT_BYREF) {
        HRESULT hr = var_copy_ind(&ind, pvar);
        if (hr < 0) return hr;
        v = ind;
        owns_ind = true;
    }
    HRESULT hr = E_INVALIDARG_;
    if (v.vt == VT_BSTR && v.bstrVal) {
        if (parse_guid_any(v.bstrVal, &g)) {
            memcpy(pguid, &g, sizeof g);
            hr = S_OK;
        }
    } else if (v.vt == (VT_ARRAY | VT_UI1) && v.byref && sa_get_dim(v.byref) == 1 && sa_get_elemsize(v.byref) == 1) {
        LONG lb = 0, ub = -1;
        if (sa_get_lbound(v.byref, 1, &lb) >= 0 && sa_get_ubound(v.byref, 1, &ub) >= 0 && ((int64_t)ub - (int64_t)lb + 1) == (int64_t)sizeof(GUID)) {
            void *data = nullptr;
            if (sa_access(v.byref, &data) >= 0) {
                memcpy(pguid, data, sizeof(GUID));
                sa_unaccess(v.byref);
                hr = S_OK;
            }
        }
    }
    if (owns_ind) var_clear(&ind);
    return hr;
}

static WINAPI HRESULT tt_VariantToString(const void *pvar, WCHAR *pszBuf, UINT cchBuf)
{
    if (!pszBuf || !cchBuf) return E_INVALIDARG_;
    pszBuf[0] = 0;
    if (!pvar) return E_INVALIDARG_;
    PROPVARIANT pv = {};
    HRESULT hr = tt_VariantToPropVariant(pvar, &pv);
    if (hr < 0) return hr;
    hr = tt_PropVariantToString(&pv, pszBuf, cchBuf);
    pv_clear(&pv);
    return hr;
}

static WINAPI const WCHAR *tt_VariantToStringWithDefault(const void *pvar, const WCHAR *pszDefault)
{
    if (!pvar) return pszDefault;
    VAR v = read_var(pvar);
    if (v.vt == (VT_BYREF | VT_VARIANT) && v.byref) v = read_var(v.byref);
    if (v.vt == VT_BSTR) return v.bstrVal ? v.bstrVal : (const WCHAR *)u"";
    if (v.vt == (VT_BYREF | VT_BSTR) && v.byref) {
        WCHAR *b = *(WCHAR *const *)v.byref;
        return b ? b : (const WCHAR *)u"";
    }
    return pszDefault;
}

/* ---- Property Description / Property Description List / Property System COM objects */

namespace {

static const WCHAR *display_name_of(const SysProp *prop)
{
    const WCHAR *s = (const WCHAR *)prop->name;
    const WCHAR *last = s;
    for (const WCHAR *p = s; *p; p++) if (*p == '.') last = p + 1;
    return *last ? last : s;
}

class PropertyDescriptionImpl final : public IPropertyDescription2_ {
    LONG refs_ = 1;
    const SysProp *prop_;
public:
    explicit PropertyDescriptionImpl(const SysProp *p) : prop_(p) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER_;
        GUID g = read_guid(&iid);
        if (g == IID_IUnknown || g == IID_IPropertyDescription_ || g == IID_IPropertyDescription2_) {
            *out = static_cast<IPropertyDescription2_ *>(this);
            AddRef();
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }

    HRESULT WINAPI GetPropertyKey(PROPERTYKEY *pkey) override
    {
        if (!pkey) return E_POINTER_;
        memcpy(pkey, &prop_->key, sizeof(PROPERTYKEY));
        return S_OK;
    }
    HRESULT WINAPI GetCanonicalName(WCHAR **ppszName) override
    {
        if (!ppszName) return E_POINTER_;
        *ppszName = tt_co_wcsdup((const WCHAR *)prop_->name);
        return *ppszName ? S_OK : E_OUTOFMEMORY_;
    }
    HRESULT WINAPI GetPropertyType(USHORT *pvartype) override
    {
        if (!pvartype) return E_POINTER_;
        *pvartype = prop_->vt;
        return S_OK;
    }
    HRESULT WINAPI GetDisplayName(WCHAR **ppszName) override
    {
        if (!ppszName) return E_POINTER_;
        *ppszName = tt_co_wcsdup(display_name_of(prop_));
        return *ppszName ? S_OK : E_OUTOFMEMORY_;
    }
    HRESULT WINAPI GetEditInvitation(WCHAR **ppszInvite) override
    {
        if (!ppszInvite) return E_POINTER_;
        std::u16string inv = u"Specify ";
        inv += (const char16_t *)display_name_of(prop_);
        *ppszInvite = tt_co_wcsdup((const WCHAR *)inv.c_str());
        return *ppszInvite ? S_OK : E_OUTOFMEMORY_;
    }
    HRESULT WINAPI GetTypeFlags(DWORD mask, DWORD *ppdtFlags) override
    {
        if (!ppdtFlags) return E_POINTER_;
        DWORD flags = (prop_->vt & VT_VECTOR) ? 0x1u /* PDTF_MULTIPLEVALUES */ : 0u;
        *ppdtFlags = flags & mask;
        return S_OK;
    }
    HRESULT WINAPI GetViewFlags(DWORD *ppdvFlags) override
    {
        if (!ppdvFlags) return E_POINTER_;
        *ppdvFlags = 0;
        return S_OK;
    }
    HRESULT WINAPI GetDefaultColumnWidth(UINT *pcxChars) override
    {
        if (!pcxChars) return E_POINTER_;
        *pcxChars = 20;
        return S_OK;
    }
    HRESULT WINAPI GetDisplayType(int *pdisplaytype) override
    {
        if (!pdisplaytype) return E_POINTER_;
        if (prop_->vt == VT_BOOL) *pdisplaytype = 2; /* PDDT_BOOLEAN */
        else if (prop_->vt == VT_FILETIME_ || prop_->vt == VT_DATE) *pdisplaytype = 3; /* PDDT_DATETIME */
        else if (prop_->vt == VT_UI1 || prop_->vt == VT_UI4 || prop_->vt == VT_UI8 || prop_->vt == VT_I4 || prop_->vt == VT_I8) *pdisplaytype = 1; /* PDDT_NUMBER */
        else *pdisplaytype = 0; /* PDDT_STRING */
        return S_OK;
    }
    HRESULT WINAPI GetColumnState(DWORD *pcsFlags) override
    {
        if (!pcsFlags) return E_POINTER_;
        if (prop_->vt == VT_FILETIME_ || prop_->vt == VT_DATE) *pcsFlags = 3; /* SHCOLSTATE_TYPE_DATE */
        else if (prop_->vt == VT_UI1 || prop_->vt == VT_UI4 || prop_->vt == VT_UI8 || prop_->vt == VT_I4 || prop_->vt == VT_I8) *pcsFlags = 2; /* SHCOLSTATE_TYPE_INT */
        else *pcsFlags = 1; /* SHCOLSTATE_TYPE_STR */
        return S_OK;
    }
    HRESULT WINAPI GetGroupingRange(int *pgr) override
    {
        if (!pgr) return E_POINTER_;
        *pgr = 0; /* PDGR_DISCRETE */
        return S_OK;
    }
    HRESULT WINAPI GetRelativeDescriptionType(int *prdt) override
    {
        if (!prdt) return E_POINTER_;
        *prdt = 0; /* PDRDT_GENERAL */
        return S_OK;
    }
    HRESULT WINAPI GetRelativeDescription(const PROPVARIANT *pv1, const PROPVARIANT *pv2, WCHAR **d1, WCHAR **d2) override
    {
        if (!d1 || !d2) return E_POINTER_;
        *d1 = nullptr; *d2 = nullptr;
        if (!pv1 || !pv2) return E_INVALIDARG_;
        HRESULT hr = FormatForDisplay(pv1, 0, d1);
        if (hr < 0) return hr;
        hr = FormatForDisplay(pv2, 0, d2);
        if (hr < 0) { co_free(*d1); *d1 = nullptr; }
        return hr;
    }
    HRESULT WINAPI GetSortDescription(int *psd) override
    {
        if (!psd) return E_POINTER_;
        *psd = 0; /* PDSD_GENERAL */
        return S_OK;
    }
    HRESULT WINAPI GetSortDescriptionLabel(BOOL fDescending, WCHAR **ppszDescription) override
    {
        if (!ppszDescription) return E_POINTER_;
        *ppszDescription = tt_co_wcsdup((const WCHAR *)(fDescending ? u"Z - A" : u"A - Z"));
        return *ppszDescription ? S_OK : E_OUTOFMEMORY_;
    }
    HRESULT WINAPI GetAggregationType(int *paggtype) override
    {
        if (!paggtype) return E_POINTER_;
        *paggtype = 0; /* PDAT_DEFAULT */
        return S_OK;
    }
    HRESULT WINAPI GetConditionType(int *pcontype, int *popDefault) override
    {
        if (!pcontype || !popDefault) return E_POINTER_;
        if (prop_->vt == VT_BOOL) *pcontype = 4; /* PDCT_BOOLEAN */
        else if (prop_->vt == VT_FILETIME_ || prop_->vt == VT_DATE) *pcontype = 3; /* PDCT_DATETIME */
        else if (prop_->vt == VT_UI1 || prop_->vt == VT_UI4 || prop_->vt == VT_UI8 || prop_->vt == VT_I4 || prop_->vt == VT_I8) *pcontype = 5; /* PDCT_NUMBER */
        else *pcontype = 1; /* PDCT_STRING */
        *popDefault = 1; /* COP_EQUAL */
        return S_OK;
    }
    HRESULT WINAPI GetEnumTypeList(const GUID *, void **ppv) override
    {
        if (!ppv) return E_POINTER_;
        *ppv = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI CoerceToCanonicalValue(PROPVARIANT *ppropvar) override
    {
        if (!ppropvar) return E_POINTER_;
        PV cur = read_pv(ppropvar);
        if (cur.vt == VT_EMPTY || cur.vt == VT_NULL || cur.vt == prop_->vt) return S_OK;
        PROPVARIANT dst = {};
        HRESULT hr = tt_PropVariantChangeType(&dst, ppropvar, 0, prop_->vt);
        if (hr < 0) {
            pv_clear(ppropvar);
            return hr;
        }
        pv_clear(ppropvar);
        memcpy(ppropvar, &dst, sizeof dst);
        return S_OK;
    }
    HRESULT WINAPI FormatForDisplay(const PROPVARIANT *propvar, DWORD pdfFlags, WCHAR **ppszDisplay) override
    {
        (void)pdfFlags;
        if (!ppszDisplay) return E_POINTER_;
        *ppszDisplay = nullptr;
        if (!propvar) return E_INVALIDARG_;
        return tt_PropVariantToStringAlloc(propvar, ppszDisplay);
    }
    HRESULT WINAPI IsValueCanonical(const PROPVARIANT *propvar) override
    {
        if (!propvar) return E_INVALIDARG_;
        PV v = read_pv(propvar);
        return (v.vt == VT_EMPTY || v.vt == prop_->vt) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetImageReferenceForValue(const PROPVARIANT *, WCHAR **ppszImageRes) override
    {
        if (!ppszImageRes) return E_POINTER_;
        *ppszImageRes = nullptr;
        return E_NOTIMPL;
    }
};

class PropertyDescriptionListImpl final : public IPropertyDescriptionList_ {
    LONG refs_ = 1;
    std::vector<const SysProp *> items_;
public:
    explicit PropertyDescriptionListImpl(std::vector<const SysProp *> items) : items_(std::move(items)) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER_;
        GUID g = read_guid(&iid);
        if (g == IID_IUnknown || g == IID_IPropertyDescriptionList_) {
            *out = static_cast<IPropertyDescriptionList_ *>(this);
            AddRef();
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI GetCount(UINT *pcElem) override
    {
        if (!pcElem) return E_POINTER_;
        *pcElem = (UINT)items_.size();
        return S_OK;
    }
    HRESULT WINAPI GetAt(UINT iElem, const GUID *riid, void **ppv) override
    {
        if (!ppv) return E_POINTER_;
        *ppv = nullptr;
        if (!riid || iElem >= items_.size()) return E_INVALIDARG_;
        PropertyDescriptionImpl *d = new PropertyDescriptionImpl(items_[iElem]);
        HRESULT hr = d->QueryInterface(*riid, ppv);
        d->Release();
        return hr;
    }
};

HRESULT make_prop_desc(const SysProp *p, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER_;
    *ppv = nullptr;
    if (!riid) return E_INVALIDARG_;
    if (!p) return TYPE_E_ELEMENTNOTFOUND_;
    PropertyDescriptionImpl *d = new PropertyDescriptionImpl(p);
    HRESULT hr = d->QueryInterface(*riid, ppv);
    d->Release();
    return hr;
}

const SysProp *resolve_prop_token(const WCHAR *tok)
{
    if (!tok || !*tok) return nullptr;
    if (const SysProp *p = find_sys_prop_by_name(tok)) return p;
    PROPERTYKEY k = {};
    if (tt_PSPropertyKeyFromString(tok, &k) == S_OK) return find_sys_prop_by_key(k);
    return nullptr;
}

HRESULT parse_prop_desc_list(const WCHAR *pszPropList, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER_;
    *ppv = nullptr;
    if (!pszPropList || !riid) return E_INVALIDARG_;
    const WCHAR *p = pszPropList;
    while (*p == ' ' || *p == '\t') p++;
    /* Strip optional "prop:" prefix (case-insensitive) */
    if ((p[0] == 'p' || p[0] == 'P') && (p[1] == 'r' || p[1] == 'R') &&
        (p[2] == 'o' || p[2] == 'O') && (p[3] == 'p' || p[3] == 'P') && p[4] == ':')
        p += 5;

    std::vector<const SysProp *> items;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ';') p++;
        if (!*p) break;
        /* Skip leading property-list display/sort modifiers (*, -, +, ~, ^, |) */
        while (*p == '*' || *p == '-' || *p == '+' || *p == '~' || *p == '^' || *p == '|') p++;
        const WCHAR *start = p;
        while (*p && *p != ';') p++;
        const WCHAR *end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
        if (end == start) continue;
        std::u16string tok((const char16_t *)start, (size_t)(end - start));
        const SysProp *sp = resolve_prop_token((const WCHAR *)tok.c_str());
        if (!sp) return TYPE_E_ELEMENTNOTFOUND_;
        items.push_back(sp);
    }

    PropertyDescriptionListImpl *list = new PropertyDescriptionListImpl(std::move(items));
    HRESULT hr = list->QueryInterface(*riid, ppv);
    list->Release();
    return hr;
}

HRESULT register_schema_impl(const WCHAR *pszPath)
{
    if (!pszPath || !*pszPath) return E_INVALIDARG_;
    std::u16string path((const char16_t *)pszPath, tt_wcslen(pszPath));
    pthread_mutex_lock(&schema_lock);
    bool exists = false;
    for (const auto &s : registered_schemas) {
        if (!wcsicmp_ascii((const WCHAR *)s.c_str(), pszPath)) { exists = true; break; }
    }
    if (!exists) registered_schemas.push_back(std::move(path));
    pthread_mutex_unlock(&schema_lock);
    return S_OK;
}

HRESULT unregister_schema_impl(const WCHAR *pszPath)
{
    if (!pszPath || !*pszPath) return E_INVALIDARG_;
    pthread_mutex_lock(&schema_lock);
    for (auto it = registered_schemas.begin(); it != registered_schemas.end(); ++it) {
        if (!wcsicmp_ascii((const WCHAR *)it->c_str(), pszPath)) {
            registered_schemas.erase(it);
            break;
        }
    }
    pthread_mutex_unlock(&schema_lock);
    return S_OK;
}

class PropertySystemImpl final : public IPropertySystem_ {
    LONG refs_ = 1;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER_;
        GUID g = read_guid(&iid);
        if (g == IID_IUnknown || g == IID_IPropertySystem_) {
            *out = static_cast<IPropertySystem_ *>(this);
            AddRef();
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI GetPropertyDescription(const PROPERTYKEY *propkey, const GUID *riid, void **ppv) override
    {
        if (!ppv) return E_POINTER_;
        *ppv = nullptr;
        if (!propkey || !riid) return E_INVALIDARG_;
        return make_prop_desc(find_sys_prop_by_key(read_pkey(propkey)), riid, ppv);
    }
    HRESULT WINAPI GetPropertyDescriptionByName(const WCHAR *pszCanonicalName, const GUID *riid, void **ppv) override
    {
        if (!ppv) return E_POINTER_;
        *ppv = nullptr;
        if (!pszCanonicalName || !riid) return E_INVALIDARG_;
        return make_prop_desc(resolve_prop_token(pszCanonicalName), riid, ppv);
    }
    HRESULT WINAPI GetPropertyDescriptionListFromString(const WCHAR *pszPropList, const GUID *riid, void **ppv) override
    {
        return parse_prop_desc_list(pszPropList, riid, ppv);
    }
    HRESULT WINAPI EnumeratePropertyDescriptions(int filterOn, const GUID *riid, void **ppv) override
    {
        (void)filterOn;
        if (!ppv) return E_POINTER_;
        *ppv = nullptr;
        if (!riid) return E_INVALIDARG_;
        std::vector<const SysProp *> all;
        all.reserve(sizeof k_sys_props / sizeof k_sys_props[0]);
        for (const auto &e : k_sys_props) all.push_back(&e);
        PropertyDescriptionListImpl *list = new PropertyDescriptionListImpl(std::move(all));
        HRESULT hr = list->QueryInterface(*riid, ppv);
        list->Release();
        return hr;
    }
    HRESULT WINAPI FormatForDisplay(const PROPERTYKEY *key, const PROPVARIANT *propvar, DWORD pdff, WCHAR *pszText, DWORD cchText) override
    {
        (void)pdff;
        if (!pszText || !cchText) return E_INVALIDARG_;
        pszText[0] = 0;
        if (!key || !propvar) return E_INVALIDARG_;
        HRESULT hr = tt_PropVariantToString(propvar, pszText, (UINT)cchText);
        if (hr == HRESULT_INSUFFICIENT_BUFFER_) return INPLACE_S_TRUNCATED_;
        return hr;
    }
    HRESULT WINAPI FormatForDisplayAlloc(const PROPERTYKEY *key, const PROPVARIANT *propvar, DWORD pdff, WCHAR **ppszDisplay) override
    {
        (void)pdff;
        if (!ppszDisplay) return E_POINTER_;
        *ppszDisplay = nullptr;
        if (!key || !propvar) return E_INVALIDARG_;
        return tt_PropVariantToStringAlloc(propvar, ppszDisplay);
    }
    HRESULT WINAPI RegisterPropertySchema(const WCHAR *pszPath) override { return register_schema_impl(pszPath); }
    HRESULT WINAPI UnregisterPropertySchema(const WCHAR *pszPath) override { return unregister_schema_impl(pszPath); }
    HRESULT WINAPI RefreshPropertySchema() override { return S_OK; }
};

class PropSystemFactory final : public IClassFactory_ps {
    LONG refs_ = 1;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER_;
        GUID g = read_guid(&iid);
        if (g == IID_IUnknown || g == IID_IClassFactory_ps) { *out = static_cast<IClassFactory_ps *>(this); AddRef(); return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID *riid, void **out) override
    {
        if (!out) return E_POINTER_;
        *out = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION_;
        if (!riid) return E_INVALIDARG_;
        PropertySystemImpl *ps = new PropertySystemImpl();
        HRESULT hr = ps->QueryInterface(*riid, out);
        ps->Release();
        return hr;
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};

/* IPropertyStore adapter over an IPropertySetStorage (strictly unlocked COM calls) */
class PropSetStoreAdapter final : public IPropertyStore_ {
    LONG refs_ = 1;
    IPropertySetStorage_ps *pss_;
    DWORD mode_;

    ~PropSetStoreAdapter()
    {
        if (pss_) pss_->Release();
    }

    std::vector<PROPERTYKEY> collect_keys()
    {
        std::vector<PROPERTYKEY> keys;
        IEnumSTATPROPSETSTG_ps *enum_sets = nullptr;
        if (!pss_ || pss_->Enum(&enum_sets) < 0 || !enum_sets) return keys;
        STATPROPSETSTG_ps set_st = {};
        ULONG got = 0;
        while (enum_sets->Next(1, &set_st, &got) == S_OK && got == 1) {
            IPropertyStorage_ps *pstg = nullptr;
            if (pss_->Open(set_st.fmtid, 0x10 /* STGM_READ | STGM_SHARE_EXCLUSIVE */, &pstg) >= 0 && pstg) {
                IEnumSTATPROPSTG_ps *enum_props = nullptr;
                if (pstg->Enum(&enum_props) >= 0 && enum_props) {
                    STATPROPSTG_ps prop_st = {};
                    ULONG pgot = 0;
                    while (enum_props->Next(1, &prop_st, &pgot) == S_OK && pgot == 1) {
                        if (prop_st.lpwstrName) co_free(prop_st.lpwstrName);
                        if (prop_st.propid >= 2) {
                            PROPERTYKEY k = {};
                            k.fmtid = set_st.fmtid;
                            k.pid = prop_st.propid;
                            keys.push_back(k);
                        }
                    }
                    enum_props->Release();
                }
                pstg->Release();
            }
        }
        enum_sets->Release();
        return keys;
    }

public:
    PropSetStoreAdapter(IPropertySetStorage_ps *pss, DWORD mode) : pss_(pss), mode_(mode)
    {
        if (pss_) pss_->AddRef();
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER_;
        GUID g = read_guid(&iid);
        if (g == IID_IUnknown || g == IID_IPropertyStore_) {
            *out = static_cast<IPropertyStore_ *>(this);
            AddRef();
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }

    HRESULT WINAPI GetCount(DWORD *cProps) override
    {
        if (!cProps) return E_POINTER_;
        std::vector<PROPERTYKEY> keys = collect_keys();
        DWORD n = (DWORD)keys.size();
        memcpy(cProps, &n, sizeof n);
        return S_OK;
    }
    HRESULT WINAPI GetAt(DWORD iProp, PROPERTYKEY *pkey) override
    {
        if (!pkey) return E_POINTER_;
        std::vector<PROPERTYKEY> keys = collect_keys();
        if (iProp >= keys.size()) return E_INVALIDARG_;
        memcpy(pkey, &keys[iProp], sizeof(PROPERTYKEY));
        return S_OK;
    }
    HRESULT WINAPI GetValue(const PROPERTYKEY *key, PROPVARIANT *pv) override
    {
        if (!pv) return E_POINTER_;
        PV empty = {};
        write_pv(pv, empty);
        if (!key) return E_POINTER_;
        PROPERTYKEY k = read_pkey(key);
        IPropertyStorage_ps *pstg = nullptr;
        HRESULT hr = pss_->Open(k.fmtid, 0x10 /* STGM_READ | STGM_SHARE_EXCLUSIVE */, &pstg);
        if (hr == STG_E_FILENOTFOUND_) return S_OK;
        if (hr < 0 || !pstg) return hr < 0 ? hr : E_FAIL_;
        PROPSPEC_ps spec = {};
        spec.ulKind = 1; /* PRSPEC_PROPID */
        spec.propid = k.pid;
        hr = pstg->ReadMultiple(1, &spec, pv);
        pstg->Release();
        return (hr == S_FALSE) ? S_OK : hr;
    }
    HRESULT WINAPI SetValue(const PROPERTYKEY *key, const PROPVARIANT *pv) override
    {
        if (!key || !pv) return E_POINTER_;
        if ((mode_ & 3u) == 0) return STG_E_ACCESSDENIED_;
        PROPERTYKEY k = read_pkey(key);
        DWORD open_mode = 0x12; /* STGM_READWRITE | STGM_SHARE_EXCLUSIVE */
        IPropertyStorage_ps *pstg = nullptr;
        HRESULT hr = pss_->Open(k.fmtid, open_mode, &pstg);
        if (hr == STG_E_FILENOTFOUND_) {
            hr = pss_->Create(k.fmtid, nullptr, 0, open_mode, &pstg);
        }
        if (hr < 0 || !pstg) return hr < 0 ? hr : E_FAIL_;
        PROPSPEC_ps spec = {};
        spec.ulKind = 1; /* PRSPEC_PROPID */
        spec.propid = k.pid;
        PV v = read_pv(pv);
        if (v.vt == VT_EMPTY) hr = pstg->DeleteMultiple(1, &spec);
        else hr = pstg->WriteMultiple(1, &spec, pv, 2);
        if (hr >= 0) pstg->Commit(0);
        pstg->Release();
        return hr;
    }
    HRESULT WINAPI Commit() override { return S_OK; }
};

}   /* namespace */

static WINAPI HRESULT tt_PSCreatePropertyStoreFromPropertySetStorage(tt::IUnknown *ppss, DWORD grfMode, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER_;
    *ppv = nullptr;
    if (!ppss || !riid) return E_INVALIDARG_;
    IPropertySetStorage_ps *pss = nullptr;
    HRESULT hr = ppss->QueryInterface(IID_IPropertySetStorage_ps, (void **)&pss);
    if (hr < 0 || !pss) return hr < 0 ? hr : E_NOINTERFACE_;
    PropSetStoreAdapter *store = new PropSetStoreAdapter(pss, grfMode);
    pss->Release();
    hr = store->QueryInterface(*riid, ppv);
    store->Release();
    return hr;
}

static WINAPI HRESULT tt_PSCreatePropertyStoreFromObject(tt::IUnknown *punk, DWORD grfMode, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER_;
    *ppv = nullptr;
    if (!punk || !riid) return E_INVALIDARG_;
    GUID target = read_guid(riid);

    /* If punk already implements IPropertyStore (or caller directly asks for IPropertyStoreCache /
     * INamedPropertyStore on it), return it directly without wrapping (M3). */
    IPropertyStore_ *ps = nullptr;
    if (punk->QueryInterface(IID_IPropertyStore_, (void **)&ps) >= 0 && ps) {
        HRESULT hr = ps->QueryInterface(target, ppv);
        ps->Release();
        return hr;
    }
    if (target == IID_IPropertyStoreCache_ || target == IID_INamedPropertyStore_) {
        HRESULT hr = punk->QueryInterface(target, ppv);
        if (hr >= 0 && *ppv) return S_OK;
    }

    IPropertySetStorage_ps *pss = nullptr;
    if (punk->QueryInterface(IID_IPropertySetStorage_ps, (void **)&pss) >= 0 && pss) {
        HRESULT hr = tt_PSCreatePropertyStoreFromPropertySetStorage(pss, grfMode, riid, ppv);
        pss->Release();
        return hr;
    }
    return E_NOINTERFACE_;
}

static WINAPI HRESULT tt_PSGetPropertySystem(const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER_;
    *ppv = nullptr;
    if (!riid) return E_INVALIDARG_;
    PropertySystemImpl *ps = new PropertySystemImpl();
    HRESULT hr = ps->QueryInterface(*riid, ppv);
    ps->Release();
    return hr;
}

static WINAPI HRESULT tt_PSGetPropertyDescription(const PROPERTYKEY *propkey, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER_;
    *ppv = nullptr;
    if (!propkey || !riid) return E_INVALIDARG_;
    return make_prop_desc(find_sys_prop_by_key(read_pkey(propkey)), riid, ppv);
}

static WINAPI HRESULT tt_PSGetPropertyDescriptionByName(const WCHAR *pszCanonicalName, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER_;
    *ppv = nullptr;
    if (!pszCanonicalName || !riid) return E_INVALIDARG_;
    return make_prop_desc(resolve_prop_token(pszCanonicalName), riid, ppv);
}

static WINAPI HRESULT tt_PSGetPropertyDescriptionListFromString(const WCHAR *pszPropList, const GUID *riid, void **ppv)
{
    return parse_prop_desc_list(pszPropList, riid, ppv);
}

static WINAPI HRESULT tt_PSRegisterPropertySchema(const WCHAR *pszPath) { return register_schema_impl(pszPath); }
static WINAPI HRESULT tt_PSUnregisterPropertySchema(const WCHAR *pszPath) { return unregister_schema_impl(pszPath); }
static WINAPI HRESULT tt_PSRefreshPropertySchema() { return S_OK; }

static HRESULT create_mem_store(const GUID &iid, void **out)
{
    MemoryPropertyStore *s = new MemoryPropertyStore();
    HRESULT hr = s->QueryInterface(iid, out);
    s->Release();
    return hr;
}
TT_COM_CLASS(InMemoryPropertyStore, CLSID_InMemoryPropertyStore_, create_mem_store)

static HRESULT create_prop_system(const GUID &iid, void **out)
{
    PropertySystemImpl *ps = new PropertySystemImpl();
    HRESULT hr = ps->QueryInterface(iid, out);
    ps->Release();
    return hr;
}
TT_COM_CLASS(PropertySystem, CLSID_PropertySystem_, create_prop_system)

static WINAPI HRESULT tt_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER_;
    *ppv = nullptr;
    if (!rclsid || !riid) return E_INVALIDARG_;
    GUID clsid = read_guid(rclsid);
    if (clsid == CLSID_InMemoryPropertyStore_) {
        MemStoreFactory *f = new MemStoreFactory();
        HRESULT hr = f->QueryInterface(*riid, ppv);
        f->Release();
        return hr;
    }
    if (clsid == CLSID_PropertySystem_) {
        PropSystemFactory *f = new PropSystemFactory();
        HRESULT hr = f->QueryInterface(*riid, ppv);
        f->Release();
        return hr;
    }
    return CLASS_E_CLASSNOTAVAILABLE_;
}

static WINAPI HRESULT tt_DllCanUnloadNow() { return S_OK; }

TT_EXPORTS("propsys", propsys,
    TT_X(PSCreateMemoryPropertyStore),
    TT_X(PSCreatePropertyStoreFromObject),
    TT_X(PSCreatePropertyStoreFromPropertySetStorage),
    TT_X(PSGetPropertySystem),
    TT_X(PSGetPropertyDescription),
    TT_X(PSGetPropertyDescriptionByName),
    TT_X(PSGetPropertyDescriptionListFromString),
    TT_X(PSRegisterPropertySchema),
    TT_X(PSUnregisterPropertySchema),
    TT_X(PSRefreshPropertySchema),
    TT_X(InitPropVariantFromCLSID),
    TT_X(InitPropVariantFromStringVector),
    TT_X(InitPropVariantFromBuffer),
    TT_X(InitPropVariantFromGUIDAsString),
    TT_X(InitVariantFromGUIDAsString),
    TT_X(InitVariantFromBuffer),
    TT_X(InitVariantFromFileTime),
    TT_X(PropVariantCompareEx),
    TT_X(VariantCompare),
    TT_X(PSGetPropertyKeyFromName),
    TT_X(PSGetNameFromPropertyKey),
    TT_X(PSStringFromPropertyKey),
    TT_X(PSPropertyKeyFromString),
    TT_X(PropVariantToGUID),
    TT_X(PropVariantToString),
    TT_X(PropVariantToStringAlloc),
    TT_X(PropVariantToStringWithDefault),
    TT_X(PropVariantToBSTR),
    TT_X(PropVariantToBuffer),
    TT_X(PropVariantGetElementCount),
    TT_X(PropVariantGetStringElem),
    TT_X(PropVariantToStringVectorAlloc),
    TT_X(PropVariantToStringVector),
    TT_X(PropVariantToUInt32Vector),
    TT_X(PropVariantToInt16),
    TT_X(PropVariantToUInt16),
    TT_X(PropVariantToUInt32WithDefault),
    TT_X(PropVariantToFileTime),
    TT_X(PropVariantToVariant),
    TT_X(VariantToPropVariant),
    TT_X(PropVariantChangeType),
    TT_X(VariantToGUID),
    TT_X(VariantToString),
    TT_X(VariantToStringWithDefault),
    TT_X(DllGetClassObject),
    TT_X(DllCanUnloadNow))
