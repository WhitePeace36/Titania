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
TT_GUID(CLSID_InMemoryPropertyStore_, 0x9A02E012, 0x6303, 0x4E1E, 0xB9, 0xA1, 0x63, 0x0F, 0x80, 0x25, 0x92, 0xC5);
TT_GUID(FMTID_NamedProperties_, 0xD5CDD505, 0x2E9C, 0x101B, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE);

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
};

#define MKKEY(d1, d2, d3, b0, b1, b2, b3, b4, b5, b6, b7, pid) \
    { { d1, d2, d3, { b0, b1, b2, b3, b4, b5, b6, b7 } }, pid }

static const SysProp k_sys_props[] = {
    /* AppUserModel (Chromium, Battle.net, Electron, Shell shortcuts & taskbar) */
    { u"System.AppUserModel.RelaunchCommand",                MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 2) },
    { u"System.AppUserModel.RelaunchIconResource",           MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 3) },
    { u"System.AppUserModel.RelaunchDisplayNameResource",    MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 4) },
    { u"System.AppUserModel.ID",                             MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 5) },
    { u"System.AppUserModel.IsDestListSeparator",            MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 6) },
    { u"System.AppUserModel.ExcludeFromShowInNewInstall",    MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 8) },
    { u"System.AppUserModel.PreventPinning",                 MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 9) },
    { u"System.AppUserModel.IsDualMode",                     MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 11) },
    { u"System.AppUserModel.StartPinOption",                 MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 12) },
    { u"System.AppUserModel.ToastActivatorCLSID",            MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 26) },
    { u"System.AppUserModel.VisualElementsManifestHintPath", MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 31) },
    { u"System.AppUserModel.UninstallCommand",               MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 37) },
    { u"System.AppUserModel.SettingsCommand",                MKKEY(0x9F4C2855, 0x9F79, 0x4B39, 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3, 38) },
    /* Core Shell / Summary / File / Link / Media properties */
    { u"System.Title",                                       MKKEY(0xF29F85E0, 0x4FF9, 0x1068, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9, 2) },
    { u"System.Subject",                                     MKKEY(0xF29F85E0, 0x4FF9, 0x1068, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9, 3) },
    { u"System.Author",                                      MKKEY(0xF29F85E0, 0x4FF9, 0x1068, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9, 4) },
    { u"System.Keywords",                                    MKKEY(0xF29F85E0, 0x4FF9, 0x1068, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9, 5) },
    { u"System.Comment",                                     MKKEY(0xF29F85E0, 0x4FF9, 0x1068, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9, 6) },
    { u"System.Category",                                    MKKEY(0xD5CDD502, 0x2E9C, 0x101B, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE, 2) },
    { u"System.Company",                                     MKKEY(0xD5CDD502, 0x2E9C, 0x101B, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE, 15) },
    { u"System.ItemNameDisplay",                             MKKEY(0xB725F130, 0x47EF, 0x101A, 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB, 0xAC, 10) },
    { u"System.Size",                                        MKKEY(0xB725F130, 0x47EF, 0x101A, 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB, 0xAC, 12) },
    { u"System.DateModified",                                MKKEY(0xB725F130, 0x47EF, 0x101A, 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB, 0xAC, 14) },
    { u"System.DateCreated",                                 MKKEY(0xB725F130, 0x47EF, 0x101A, 0xA5, 0xF1, 0x02, 0x60, 0x8C, 0x9E, 0xEB, 0xAC, 15) },
    { u"System.ItemPathDisplay",                             MKKEY(0xE3E0584C, 0xB788, 0x4A5A, 0xBB, 0x20, 0x7F, 0x5A, 0x44, 0xC9, 0xAC, 0xDD, 7) },
    { u"System.ItemType",                                    MKKEY(0x28636AA6, 0x953D, 0x11D2, 0xB5, 0xD6, 0x00, 0xC0, 0x4F, 0xD9, 0x18, 0xD0, 11) },
    { u"System.FileName",                                    MKKEY(0x41CF5AE0, 0xF75A, 0x4806, 0xBD, 0x87, 0x59, 0xC7, 0xD9, 0x24, 0x8E, 0xB9, 100) },
    { u"System.FileExtension",                               MKKEY(0xE4F10A3C, 0x49E6, 0x405D, 0x82, 0x88, 0xA2, 0x3B, 0xD4, 0xEE, 0xAA, 0x6C, 100) },
    { u"System.MIMEType",                                    MKKEY(0x0B63E350, 0x9CCC, 0x11D0, 0xBC, 0xDB, 0x00, 0x80, 0x5F, 0xCC, 0xCE, 0x04, 5) },
    { u"System.Link.TargetParsingPath",                      MKKEY(0xB9B4B3FC, 0x2B51, 0x4A42, 0xB5, 0xD8, 0x32, 0x41, 0x46, 0xAF, 0xCF, 0x25, 2) },
    { u"System.Link.Arguments",                              MKKEY(0x436F2667, 0x14E2, 0x4FEB, 0xB3, 0x0A, 0x14, 0x6C, 0x53, 0xB5, 0xB6, 0x74, 100) },
    { u"System.Media.Duration",                              MKKEY(0x64440490, 0x4C8B, 0x11D1, 0x8B, 0x70, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 3) },
    { u"System.Audio.SampleRate",                            MKKEY(0x64440490, 0x4C8B, 0x11D1, 0x8B, 0x80, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 5) },
    { u"System.Audio.ChannelCount",                          MKKEY(0x64440490, 0x4C8B, 0x11D1, 0x8B, 0x80, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 7) },
    { u"System.Video.FrameWidth",                            MKKEY(0x64440491, 0x4C8B, 0x11D1, 0x8B, 0x70, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 3) },
    { u"System.Video.FrameHeight",                           MKKEY(0x64440491, 0x4C8B, 0x11D1, 0x8B, 0x70, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 4) },
    { u"System.Video.FrameRate",                             MKKEY(0x64440491, 0x4C8B, 0x11D1, 0x8B, 0x70, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 6) },
    /* Devices / PnP / Bluetooth / AEP properties */
    { u"System.Devices.ContainerId",                         MKKEY(0x8C7ED206, 0x3F8A, 0x4827, 0xB3, 0xAB, 0xAE, 0x9E, 0x1F, 0xAE, 0xFC, 0x6C, 2) },
    { u"System.Devices.InterfaceClassGuid",                  MKKEY(0x026E516E, 0xB814, 0x414B, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22, 4) },
    { u"System.Devices.InterfaceEnabled",                    MKKEY(0x026E516E, 0xB814, 0x414B, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22, 3) },
    { u"System.Devices.DeviceInstanceId",                    MKKEY(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 256) },
    { u"System.Devices.ClassGuid",                           MKKEY(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 10) },
    { u"System.Devices.CompatibleIds",                       MKKEY(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 4) },
    { u"System.Devices.HardwareIds",                         MKKEY(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 3) },
    { u"System.Devices.DeviceCapabilities",                  MKKEY(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 17) },
    { u"System.Devices.DeviceManufacturer",                  MKKEY(0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 13) },
    { u"System.Devices.DeviceHasProblem",                    MKKEY(0x540B947E, 0x8B40, 0x45BC, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2, 6) },
    { u"System.Devices.Parent",                              MKKEY(0x4340A6C5, 0x93FA, 0x4706, 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7, 8) },
    { u"System.Devices.Category",                            MKKEY(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 91) },
    { u"System.Devices.CategoryIds",                         MKKEY(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 90) },
    { u"System.Devices.CategoryPlural",                      MKKEY(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 92) },
    { u"System.Devices.Connected",                           MKKEY(0x78C34FC8, 0x104A, 0x4ACA, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57, 55) },
    { u"System.Devices.GlyphIcon",                           MKKEY(0x51236583, 0x0C4A, 0x4FE8, 0xB8, 0x1F, 0x16, 0x6A, 0xEC, 0x13, 0xF5, 0x10, 123) },
    { u"System.Devices.DevObjectType",                       MKKEY(0x13673F42, 0xA3D6, 0x49F6, 0xB4, 0xDA, 0xAE, 0x46, 0xE0, 0xC5, 0x23, 0x7C, 2) },
    { u"System.Devices.Manufacturer",                        MKKEY(0x656A3BB3, 0xECC0, 0x43FD, 0x84, 0x77, 0x4A, 0xE0, 0x40, 0x4A, 0x96, 0xCD, 8192) },
    { u"System.Devices.ModelName",                           MKKEY(0x656A3BB3, 0xECC0, 0x43FD, 0x84, 0x77, 0x4A, 0xE0, 0x40, 0x4A, 0x96, 0xCD, 8194) },
    { u"System.DeviceInterface.Bluetooth.DeviceAddress",     MKKEY(0x2BD67D8B, 0x8BEB, 0x48D5, 0x87, 0xE0, 0x6C, 0xDA, 0x34, 0x28, 0x04, 0x0A, 1) },
    { u"System.Devices.Aep.AepId",                           MKKEY(0x3B2CE006, 0x5E61, 0x4FDE, 0xBA, 0xB8, 0x9B, 0x8A, 0xAC, 0x9B, 0x26, 0xDF, 8) },
    { u"System.Devices.Aep.ProtocolId",                      MKKEY(0x3B2CE006, 0x5E61, 0x4FDE, 0xBA, 0xB8, 0x9B, 0x8A, 0xAC, 0x9B, 0x26, 0xDF, 5) },
    { u"System.Devices.Aep.IsPaired",                        MKKEY(0xA35996AB, 0x11CF, 0x4935, 0x8B, 0x61, 0xA6, 0x76, 0x10, 0x81, 0xEC, 0xDF, 16) },
    { u"System.Devices.Aep.IsConnected",                     MKKEY(0xA35996AB, 0x11CF, 0x4935, 0x8B, 0x61, 0xA6, 0x76, 0x10, 0x81, 0xEC, 0xDF, 7) },
    { u"System.Devices.Aep.Bluetooth.Le.AddressType",        MKKEY(0x995EF0B0, 0x7EB3, 0x4A8B, 0xB9, 0xCE, 0x06, 0x8B, 0xB3, 0xF4, 0xAF, 0x69, 4) },
    { u"System.Devices.Aep.DeviceAddress",                   MKKEY(0xA35996AB, 0x11CF, 0x4935, 0x8B, 0x61, 0xA6, 0x76, 0x10, 0x81, 0xEC, 0xDF, 12) },
    { u"System.Devices.AepContainer.IsPaired",               MKKEY(0x0BBA1EDE, 0x7566, 0x4F47, 0x90, 0xEC, 0x25, 0xFC, 0x56, 0x7C, 0xED, 0x2A, 4) },
    { u"System.Devices.AepService.ProtocolId",               MKKEY(0xC9C141A9, 0x1B4C, 0x4F17, 0xA9, 0xD1, 0xF2, 0x98, 0x53, 0x8C, 0xAD, 0xB8, 5) },
};
#undef MKKEY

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
    if (v.vt == (VT_VECTOR | VT_LPWSTR)) {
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
    if (v.vt == (VT_VECTOR | VT_LPWSTR)) {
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
    if (v.vt == (VT_VECTOR | VT_LPWSTR)) {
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
    return DISP_E_TYPEMISMATCH_;
}

static HRESULT create_mem_store(const GUID &iid, void **out)
{
    MemoryPropertyStore *s = new MemoryPropertyStore();
    HRESULT hr = s->QueryInterface(iid, out);
    s->Release();
    return hr;
}
TT_COM_CLASS(InMemoryPropertyStore, CLSID_InMemoryPropertyStore_, create_mem_store)

static WINAPI HRESULT tt_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER_;
    *ppv = nullptr;
    if (!rclsid || !riid) return E_INVALIDARG_;
    if (read_guid(rclsid) == CLSID_InMemoryPropertyStore_) {
        MemStoreFactory *f = new MemStoreFactory();
        HRESULT hr = f->QueryInterface(*riid, ppv);
        f->Release();
        return hr;
    }
    return CLASS_E_CLASSNOTAVAILABLE_;
}

static WINAPI HRESULT tt_DllCanUnloadNow() { return S_OK; }

TT_EXPORTS("propsys", propsys,
    TT_X(PSCreateMemoryPropertyStore),
    TT_X(InitPropVariantFromCLSID),
    TT_X(InitPropVariantFromStringVector),
    TT_X(InitPropVariantFromBuffer),
    TT_X(InitPropVariantFromGUIDAsString),
    TT_X(InitVariantFromGUIDAsString),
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
    TT_X(PropVariantToBuffer),
    TT_X(PropVariantGetElementCount),
    TT_X(PropVariantGetStringElem),
    TT_X(PropVariantToStringVectorAlloc),
    TT_X(PropVariantToStringVector),
    TT_X(PropVariantToInt16),
    TT_X(PropVariantToUInt16),
    TT_X(PropVariantToUInt32WithDefault),
    TT_X(PropVariantToFileTime),
    TT_X(DllGetClassObject),
    TT_X(DllCanUnloadNow))
