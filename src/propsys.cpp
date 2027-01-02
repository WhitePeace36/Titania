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
#include "util/guid.h"
#include "util/c_locale.h"
#include "com.h"
#include "com_server.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/unwind_undo.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/com_publish.h"
/* NULL-check before tt_probe_out_ptr_ms preserves BB0 shrink-wrapping and satisfies audit_guardrails _c20_zero_re */
template <class T>
static inline __attribute__((always_inline)) bool zero_out(T **out)
{
    return out && tt::com_clear(out);
}
#include "util/istream_read.h"
#include "util/keep_errno.h"
#include "util/oleaut_decl.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <ctype.h>
#include <limits.h>
#include <locale.h>
#include <math.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits>
#include <new>
#include <string>
#include <vector>

#define TT_NOSP __attribute__((no_stack_protector))

#define TT_COM_DELETE_THIS() do { \
    using tt_self_t_ = decltype(this); \
    struct tt_del_ { [[gnu::noinline, gnu::cold]] static void WINAPI run(tt_self_t_ p) { delete p; } }; \
    tt_del_::run(this); \
} while (0)

/* External-linkage COM interfaces for IPersistStream & WinRT PropertyValue interop */
struct ISeqStream_ps : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
};
typedef void *HSTRING_ps;
struct alignas(8) WinRtDateTime_ps { int64_t UniversalTime; };
struct alignas(8) WinRtTimeSpan_ps { int64_t Duration; };
struct WinRtPoint_ps { float X, Y; };
struct WinRtSize_ps { float Width, Height; };
struct WinRtRect_ps { float X, Y, Width, Height; };
struct IInspectable_ps : tt::IUnknown {
    virtual HRESULT WINAPI GetIids(ULONG *iidCount, GUID **iids) = 0;
    virtual HRESULT WINAPI GetRuntimeClassName(HSTRING_ps *className) = 0;
    virtual HRESULT WINAPI GetTrustLevel(int32_t *trustLevel) = 0;
};
struct IPropertyValue_ps : IInspectable_ps {
    virtual HRESULT WINAPI get_Type(int32_t *value) = 0;
    virtual HRESULT WINAPI get_IsNumericScalar(uint8_t *value) = 0;
    virtual HRESULT WINAPI GetUInt8(uint8_t *value) = 0;
    virtual HRESULT WINAPI GetInt16(int16_t *value) = 0;
    virtual HRESULT WINAPI GetUInt16(uint16_t *value) = 0;
    virtual HRESULT WINAPI GetInt32(int32_t *value) = 0;
    virtual HRESULT WINAPI GetUInt32(uint32_t *value) = 0;
    virtual HRESULT WINAPI GetInt64(int64_t *value) = 0;
    virtual HRESULT WINAPI GetUInt64(uint64_t *value) = 0;
    virtual HRESULT WINAPI GetSingle(float *value) = 0;
    virtual HRESULT WINAPI GetDouble(double *value) = 0;
    virtual HRESULT WINAPI GetChar16(WCHAR *value) = 0;
    virtual HRESULT WINAPI GetBoolean(uint8_t *value) = 0;
    virtual HRESULT WINAPI GetString(HSTRING_ps *value) = 0;
    virtual HRESULT WINAPI GetGuid(GUID *value) = 0;
    virtual HRESULT WINAPI GetDateTime(WinRtDateTime_ps *value) = 0;
    virtual HRESULT WINAPI GetTimeSpan(WinRtTimeSpan_ps *value) = 0;
    virtual HRESULT WINAPI GetPoint(WinRtPoint_ps *value) = 0;
    virtual HRESULT WINAPI GetSize(WinRtSize_ps *value) = 0;
    virtual HRESULT WINAPI GetRect(WinRtRect_ps *value) = 0;
    virtual HRESULT WINAPI GetUInt8Array(uint32_t *sz, uint8_t **val) = 0;
    virtual HRESULT WINAPI GetInt16Array(uint32_t *sz, int16_t **val) = 0;
    virtual HRESULT WINAPI GetUInt16Array(uint32_t *sz, uint16_t **val) = 0;
    virtual HRESULT WINAPI GetInt32Array(uint32_t *sz, int32_t **val) = 0;
    virtual HRESULT WINAPI GetUInt32Array(uint32_t *sz, uint32_t **val) = 0;
    virtual HRESULT WINAPI GetInt64Array(uint32_t *sz, int64_t **val) = 0;
    virtual HRESULT WINAPI GetUInt64Array(uint32_t *sz, uint64_t **val) = 0;
    virtual HRESULT WINAPI GetSingleArray(uint32_t *sz, float **val) = 0;
    virtual HRESULT WINAPI GetDoubleArray(uint32_t *sz, double **val) = 0;
    virtual HRESULT WINAPI GetChar16Array(uint32_t *sz, WCHAR **val) = 0;
    virtual HRESULT WINAPI GetBooleanArray(uint32_t *sz, uint8_t **val) = 0;
    virtual HRESULT WINAPI GetStringArray(uint32_t *sz, HSTRING_ps **val) = 0;
    virtual HRESULT WINAPI GetInspectableArray(uint32_t *sz, IInspectable_ps ***val) = 0;
    virtual HRESULT WINAPI GetGuidArray(uint32_t *sz, GUID **val) = 0;
    virtual HRESULT WINAPI GetDateTimeArray(uint32_t *sz, WinRtDateTime_ps **val) = 0;
    virtual HRESULT WINAPI GetTimeSpanArray(uint32_t *sz, WinRtTimeSpan_ps **val) = 0;
    virtual HRESULT WINAPI GetPointArray(uint32_t *sz, WinRtPoint_ps **val) = 0;
    virtual HRESULT WINAPI GetSizeArray(uint32_t *sz, WinRtSize_ps **val) = 0;
    virtual HRESULT WINAPI GetRectArray(uint32_t *sz, WinRtRect_ps **val) = 0;
};
struct IPropertyValueStatics_ps : IInspectable_ps {
    virtual HRESULT WINAPI CreateEmpty(IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateUInt8(uint8_t value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateInt16(int16_t value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateUInt16(uint16_t value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateInt32(int32_t value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateUInt32(uint32_t value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateInt64(int64_t value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateUInt64(uint64_t value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateSingle(float value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateDouble(double value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateChar16(WCHAR value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateBoolean(uint8_t value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateString(HSTRING_ps value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateInspectable(IInspectable_ps *value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateGuid(GUID value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateDateTime(WinRtDateTime_ps value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateTimeSpan(WinRtTimeSpan_ps value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreatePoint(WinRtPoint_ps value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateSize(WinRtSize_ps value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateRect(WinRtRect_ps value, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateUInt8Array(uint32_t sz, const uint8_t *val, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateInt16Array(uint32_t sz, const int16_t *val, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateUInt16Array(uint32_t sz, const uint16_t *val, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateInt32Array(uint32_t sz, const int32_t *val, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateUInt32Array(uint32_t sz, const uint32_t *val, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateInt64Array(uint32_t sz, const int64_t *val, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateUInt64Array(uint32_t sz, const uint64_t *val, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateSingleArray(uint32_t sz, const float *val, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateDoubleArray(uint32_t sz, const double *val, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateChar16Array(uint32_t sz, const WCHAR *val, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateBooleanArray(uint32_t sz, const uint8_t *val, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateStringArray(uint32_t sz, const HSTRING_ps *val, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateInspectableArray(uint32_t sz, IInspectable_ps *const *val, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateGuidArray(uint32_t sz, const GUID *val, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateDateTimeArray(uint32_t sz, const WinRtDateTime_ps *val, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateTimeSpanArray(uint32_t sz, const WinRtTimeSpan_ps *val, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreatePointArray(uint32_t sz, const WinRtPoint_ps *val, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateSizeArray(uint32_t sz, const WinRtSize_ps *val, IInspectable_ps **pv) = 0;
    virtual HRESULT WINAPI CreateRectArray(uint32_t sz, const WinRtRect_ps *val, IInspectable_ps **pv) = 0;
};

/* COM interfaces outside anonymous namespace (CLAUDE.md) */
using tt::StackGuid;
template <class Fn>
static inline HRESULT with_sg(const GUID &src, Fn &&fn)
{
    StackGuid sg(src);
    if (!sg) return E_OUTOFMEMORY;
    return fn(static_cast<const GUID &>(sg));
}

static inline double ps_c_strtod(const char *s, char **end) noexcept
{
    tt::KeepErrno ke;
    locale_t loc = tt_c_numeric_locale();
    return loc ? strtod_l(s, end, loc) : strtod(s, end);
}

static __attribute__((format(printf, 3, 4))) int ps_c_snprintf(char *buf, size_t sz, const char *fmt, ...) noexcept
{
    locale_t loc = tt_c_numeric_locale();
    locale_t prev = loc ? uselocale(loc) : (locale_t)0;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sz, fmt, ap);
    va_end(ap);
    if (prev) uselocale(prev);
    return n;
}

static inline bool ps_read_wstr_unbounded(const WCHAR *s, std::u16string &out)
{
    out.clear();
    if (!s) return false;
    size_t len = 0, bytes = 0;
    if (!tt_peek_len(s, &len) || !tt::checked_mul(len, sizeof(WCHAR), &bytes)) return false;
    if (len) {
        if (!tt::try_str_reset_resize(out, len)) return false;
        if (!tt_peek_copy(&out[0], s, bytes)) { out.clear(); return false; }
    }
    return true;
}

struct IPropertyBag_ps : tt::IUnknown {
    virtual HRESULT WINAPI Read(const WCHAR *pszPropName, PROPVARIANT *pVar, void *pErrorLog) = 0;
    virtual HRESULT WINAPI Write(const WCHAR *pszPropName, PROPVARIANT *pVar) = 0;
};
struct POINTL_ps { LONG x; LONG y; };
struct POINTS_ps { SHORT x; SHORT y; };
struct RECTL_ps { LONG left; LONG top; LONG right; LONG bottom; };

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

struct IPersistSerializedPropStorage_ : tt::IUnknown {
    virtual HRESULT WINAPI SetFlags(DWORD flags) = 0;
    virtual HRESULT WINAPI SetPropertyStorage(const void *psps, DWORD cb) = 0;
    virtual HRESULT WINAPI GetPropertyStorage(void **ppsps, DWORD *pcb) = 0;
};

struct IPersistSerializedPropStorage2 : IPersistSerializedPropStorage_ {
    virtual HRESULT WINAPI GetPropertyStorageSize(DWORD *pcb) = 0;
    virtual HRESULT WINAPI GetPropertyStorageBuffer(void *psps, DWORD cb, DWORD *pcbWritten) = 0;
};

struct IPropertyStoreCapabilities : tt::IUnknown {
    virtual HRESULT WINAPI IsPropertyWritable(const PROPERTYKEY *key) = 0;
};

struct IInitializeWithFile : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(const WCHAR *pszFilePath, DWORD grfMode) = 0;
};

struct IInitializeWithStream : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(tt::IUnknown *pstream, DWORD grfMode) = 0;
};

struct IPropertyStoreFactory : tt::IUnknown {
    virtual HRESULT WINAPI GetPropertyStore(DWORD flags, tt::IUnknown *pUnkFactory, const GUID *riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetPropertyStoreForKeys(const PROPERTYKEY *rgKeys, UINT cKeys, DWORD flags, const GUID *riid, void **ppv) = 0;
};

struct IDelayedPropertyStoreFactory : IPropertyStoreFactory {
    virtual HRESULT WINAPI GetDelayedPropertyStore(DWORD flags, DWORD dwStoreId, const GUID *riid, void **ppv) = 0;
};

struct IPropertyEnumType : tt::IUnknown {
    virtual HRESULT WINAPI GetEnumType(DWORD *penumtype) = 0;
    virtual HRESULT WINAPI GetValue(PROPVARIANT *ppropvar) = 0;
    virtual HRESULT WINAPI GetRangeMinValue(PROPVARIANT *ppropvar) = 0;
    virtual HRESULT WINAPI GetRangeSetValue(PROPVARIANT *ppropvar) = 0;
    virtual HRESULT WINAPI GetDisplayText(WCHAR **ppszDisplay) = 0;
};

struct IPropertyEnumType2 : IPropertyEnumType {
    virtual HRESULT WINAPI GetImageReference(WCHAR **ppszImageRes) = 0;
};

struct IPropertyEnumTypeList : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(UINT *pctypes) = 0;
    virtual HRESULT WINAPI GetAt(UINT itype, const GUID *riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetConditionAt(UINT nIndex, const GUID *riid, void **ppv) = 0;
    virtual HRESULT WINAPI FindMatchingIndex(const PROPVARIANT *propvarCmp, UINT *pnIndex) = 0;
};

struct IPropertySystemChangeNotify : tt::IUnknown {
    virtual HRESULT WINAPI SchemaRefreshed() = 0;
};

struct ICreateObject : tt::IUnknown {
    virtual HRESULT WINAPI CreateObject(const GUID *clsid, tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv) = 0;
};

struct IClassFactory_ps : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID *riid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};

struct IPersistStream_ps : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(void *pStm) = 0;
    virtual HRESULT WINAPI Save(void *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(ULONGLONG *pcbSize) = 0;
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

struct IPropertyDescriptionSearchInfo : IPropertyDescription_ {
    virtual HRESULT WINAPI GetSearchInfoFlags(DWORD *ppdsiFlags) = 0;
    virtual HRESULT WINAPI GetColumnIndexType(DWORD *ppdciType) = 0;
    virtual HRESULT WINAPI GetProjectionString(WCHAR **ppszProjection) = 0;
    virtual HRESULT WINAPI GetMaxSize(UINT *pcbMaxSize) = 0;
};

struct IPropertyDescriptionAliasInfo : IPropertyDescription_ {
    virtual HRESULT WINAPI GetSortByAlias(const GUID *riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetAdditionalSortByAliases(const GUID *riid, void **ppv) = 0;
};

struct IPropertyDescriptionRelatedPropertyInfo : IPropertyDescription_ {
    virtual HRESULT WINAPI GetRelatedProperty(const WCHAR *ppszRelationshipName, const GUID *riid, void **ppv) = 0;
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
TT_GUID(IID_IPersistSerializedPropStorage2, 0x77EFFA68, 0x4F98, 0x4366, 0xBA, 0x72, 0x57, 0x3B, 0x3D, 0x88, 0x05, 0x71);
TT_GUID(IID_IPropertyStoreCapabilities, 0xC8E2D566, 0x186E, 0x4D49, 0xBF, 0x41, 0x69, 0x09, 0xEA, 0xD5, 0x6A, 0xCC);
TT_GUID(IID_IInitializeWithFile, 0xB7D14566, 0x0509, 0x4CCE, 0xA7, 0x1F, 0x0A, 0x55, 0x42, 0x33, 0xBD, 0x9B);
TT_GUID(IID_IInitializeWithStream, 0xB824B49D, 0x22AC, 0x4161, 0xAC, 0x8A, 0x99, 0x16, 0xE8, 0xFA, 0x3F, 0x7F);
TT_GUID(IID_IPropertyStoreFactory, 0xBC110B6D, 0x57E8, 0x4148, 0xA9, 0xC6, 0x91, 0x01, 0x5A, 0xB2, 0xF3, 0xA5);
TT_GUID(IID_IDelayedPropertyStoreFactory, 0x40D4577F, 0xE237, 0x4BDB, 0xBD, 0x69, 0x58, 0xF0, 0x89, 0x43, 0x1B, 0x6A);
TT_GUID(IID_IPropertyEnumType, 0x11E1FBF9, 0x2D56, 0x4A6B, 0x8D, 0xB3, 0x7C, 0xD1, 0x93, 0xA4, 0x71, 0xF2);
TT_GUID(IID_IPropertyEnumType2, 0x9B6E051C, 0x5DDD, 0x4321, 0x90, 0x70, 0xFE, 0x2A, 0xCB, 0x55, 0xE7, 0x94);
TT_GUID(IID_IPropertyEnumTypeList, 0xA99400F4, 0x3D84, 0x4557, 0x94, 0xBA, 0x12, 0x42, 0xFB, 0x2C, 0xC9, 0xA6);
TT_GUID(IID_IPropertyDescriptionSearchInfo, 0x078F91BD, 0x29A2, 0x440F, 0x92, 0x4E, 0x46, 0xA2, 0x91, 0x52, 0x45, 0x20);
TT_GUID(IID_IPropertyDescriptionAliasInfo, 0xF67104FC, 0x2AF9, 0x46FD, 0xB3, 0x2D, 0x24, 0x3C, 0x14, 0x04, 0xF3, 0xD1);
TT_GUID(IID_IPropertyDescriptionRelatedPropertyInfo, 0x507393F4, 0x2A3D, 0x4A60, 0xB5, 0x9E, 0xD9, 0xC7, 0x57, 0x16, 0xC2, 0xDD);
TT_GUID(IID_IPropertySystemChangeNotify, 0xFA955FD9, 0x38BE, 0x4879, 0xA6, 0xCE, 0x82, 0x4C, 0xF5, 0x2D, 0x60, 0x9F);
TT_GUID(IID_ICreateObject, 0x75121952, 0xE0D0, 0x43E5, 0x93, 0x80, 0x1D, 0x80, 0x48, 0x3A, 0xCF, 0x72);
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

#define PS_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })

void *co_alloc(size_t n) { return tt_CoTaskMemAlloc(n ? n : 1); }
void co_free(void *p) { if (p) tt_CoTaskMemFree(p); }

HRESULT pv_clear(PROPVARIANT *p) { return tt_PropVariantClear(p); }

HRESULT pv_copy(PROPVARIANT *dst, const PROPVARIANT *src) { return tt_PropVariantCopy(dst, src); }

constexpr size_t kMaxBstrChars = (UINT32_MAX - 6u) / 2u;

static bool safe_read_bstr_len(const WCHAR *s, UINT &out_chars)
{
    out_chars = 0;
    if (!s) return true;
    uintptr_t addr = (uintptr_t)s;
    if (addr < sizeof(DWORD)) return false;
    const BYTE *hdr = (const BYTE *)(addr - sizeof(DWORD));
    DWORD cb = 0;
    if (!tt_peek_copy(&cb, hdr, sizeof(cb))) return false;
    if ((cb & 1u) != 0 || cb / sizeof(WCHAR) > kMaxBstrChars) return false;
    if (cb > 0 && !tt_mem_readable(s, cb)) return false;
    out_chars = (UINT)(cb / sizeof(WCHAR));
    return true;
}

static void ps_com_rel(void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }

HRESULT var_clear(void *v) { return tt_VariantClear((VARIANT *)v); }

HRESULT var_copy_ind(void *dst, const void *src) { return tt_VariantCopyInd((VARIANT *)dst, (const VARIANT *)src); }

WINAPI TT_NOSP HRESULT var_change_type(void *dst, const void *src, USHORT flags, USHORT vt)
{
    typedef HRESULT (WINAPI *fn_t)(void *, const void *, USHORT, USHORT);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "oleaut32", "VariantChangeType");
    return fn ? fn(dst, src, flags, vt) : E_FAIL_;
}

WINAPI TT_NOSP void *sa_create_vector(USHORT vt, LONG lbound, ULONG count)
{
    typedef void *(WINAPI *fn_t)(USHORT, LONG, ULONG);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "oleaut32", "SafeArrayCreateVector");
    return fn ? fn(vt, lbound, count) : nullptr;
}

WINAPI TT_NOSP HRESULT sa_access(void *psa, void **data)
{
    typedef HRESULT (WINAPI *fn_t)(void *, void **);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "oleaut32", "SafeArrayAccessData");
    return fn ? fn(psa, data) : E_FAIL_;
}

WINAPI TT_NOSP HRESULT sa_unaccess(void *psa)
{
    typedef HRESULT (WINAPI *fn_t)(void *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "oleaut32", "SafeArrayUnaccessData");
    return fn ? fn(psa) : E_FAIL_;
}

WINAPI TT_NOSP HRESULT sa_destroy(void *psa)
{
    typedef HRESULT (WINAPI *fn_t)(void *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "oleaut32", "SafeArrayDestroy");
    return fn ? fn(psa) : E_FAIL_;
}

WINAPI TT_NOSP UINT sa_get_dim(void *psa)
{
    typedef UINT (WINAPI *fn_t)(void *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "oleaut32", "SafeArrayGetDim");
    return fn ? fn(psa) : 0;
}

WINAPI TT_NOSP UINT sa_get_elemsize(void *psa)
{
    typedef UINT (WINAPI *fn_t)(void *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "oleaut32", "SafeArrayGetElemsize");
    return fn ? fn(psa) : 0;
}

WINAPI TT_NOSP HRESULT sa_get_lbound(void *psa, UINT dim, LONG *out)
{
    typedef HRESULT (WINAPI *fn_t)(void *, UINT, LONG *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "oleaut32", "SafeArrayGetLBound");
    return fn ? fn(psa, dim, out) : E_FAIL_;
}

WINAPI TT_NOSP HRESULT sa_get_ubound(void *psa, UINT dim, LONG *out)
{
    typedef HRESULT (WINAPI *fn_t)(void *, UINT, LONG *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "oleaut32", "SafeArrayGetUBound");
    return fn ? fn(psa, dim, out) : E_FAIL_;
}

WINAPI TT_NOSP HRESULT sa_copy(void *psa, void **out)
{
    typedef HRESULT (WINAPI *fn_t)(void *, void **);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "oleaut32", "SafeArrayCopy");
    return fn ? fn(psa, out) : E_FAIL_;
}

struct SYSTEMTIME_ps { WORD y, m, dow, d, hh, mm, ss, ms; };

WINAPI TT_NOSP bool ft_to_date(const FILETIME_ps *ft, double *out)
{
    typedef BOOL (WINAPI *ft2st_t)(const FILETIME_ps *, SYSTEMTIME_ps *);
    typedef INT (WINAPI *st2vt_t)(const SYSTEMTIME_ps *, double *);
    static void *ft2st_slot, *st2vt_slot;
    auto ft2st = (ft2st_t)tt_cached_builtin(&ft2st_slot, "kernel32", "FileTimeToSystemTime");
    auto st2vt = (st2vt_t)tt_cached_builtin(&st2vt_slot, "oleaut32", "SystemTimeToVariantTime");
    SYSTEMTIME_ps st = {};
    if (!ft2st || !st2vt || !ft2st(ft, &st)) return false;
    return st2vt(&st, out) != 0;
}

WINAPI TT_NOSP bool date_to_ft(double d, FILETIME_ps *out)
{
    typedef INT (WINAPI *vt2st_t)(double, SYSTEMTIME_ps *);
    typedef BOOL (WINAPI *st2ft_t)(const SYSTEMTIME_ps *, FILETIME_ps *);
    static void *vt2st_slot, *st2ft_slot;
    auto vt2st = (vt2st_t)tt_cached_builtin(&vt2st_slot, "oleaut32", "VariantTimeToSystemTime");
    auto st2ft = (st2ft_t)tt_cached_builtin(&st2ft_slot, "kernel32", "SystemTimeToFileTime");
    SYSTEMTIME_ps st = {};
    if (!vt2st || !st2ft || !vt2st(d, &st)) return false;
    return st2ft(&st, out) != 0;
}

bool try_read_pv(const PROPVARIANT *p, PV *out) { return p && tt_probe_peek_copy(out, p, sizeof(*out)); }
bool try_write_pv(PROPVARIANT *dst, const PV &v) { return dst && tt_probe_poke_copy(dst, &v, sizeof(v)); }
bool try_read_var(const void *p, VAR *out) { return p && tt_probe_peek_copy(out, p, sizeof(*out)); }
bool try_read_guid(const GUID *p, GUID *out) { return p && tt_probe_peek_copy(out, p, sizeof(*out)); }
bool try_read_pkey(const PROPERTYKEY *p, PROPERTYKEY *out) { return p && tt_probe_peek_copy(out, p, sizeof(*out)); }

PV read_pv(const PROPVARIANT *p)
{
    PV v = {};
    if (p) tt_probe_peek_copy(&v, p, sizeof v);
    return v;
}

void write_pv(PROPVARIANT *dst, const PV &v) { if (dst) tt_probe_poke_copy(dst, &v, sizeof v); }

VAR read_var(const void *p)
{
    VAR v = {};
    if (p) tt_probe_peek_copy(&v, p, sizeof v);
    return v;
}

GUID read_guid(const GUID *p)
{
    GUID g = {};
    if (p) tt_probe_peek_copy(&g, p, sizeof g);
    return g;
}

PROPERTYKEY read_pkey(const PROPERTYKEY *p)
{
    PROPERTYKEY k = {};
    if (p) tt_probe_peek_copy(&k, p, sizeof k);
    return k;
}

/* ---- GUID / PROPERTYKEY string helpers */

void format_guid_w(const GUID &g, WCHAR out[39]) { tt_guid_format_w(g, out, 39, true, true); }

bool parse_hex_u32(const WCHAR *s, int digits, uint32_t *out) { return tt_guid_parse_hex(s, static_cast<size_t>(digits), out); }

/* Parse "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}" (38-char prefix). */
bool parse_braced_guid(const WCHAR *s, GUID *out)
{
    if (!s) return false;
    for (int i = 0; i < 38; i++) if (!s[i]) return false;
    return tt_guid_parse_w(s, 38u, out, TT_GUID_BRACED_ONLY);
}

bool parse_guid_any(const WCHAR *s, GUID *out) { return tt_guid_parse_w(s, out, TT_GUID_BRACES_OPT); }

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
    { u"System.ItemName",                                    MKKEY(0x6B8DA074, 0x3B5C, 0x43BC, 0x88, 0x6F, 0x0A, 0x2C, 0xDC, 0xE0, 0x0B, 0x6F, 100), VT_LPWSTR },
    { u"System.Rating",                                      MKKEY(0x64440492, 0x4C8B, 0x11D1, 0x8B, 0x70, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03, 9), VT_UI4 },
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

/* ---- In-memory property store (IPropertyStore + IPropertyStoreCache + INamedPropertyStore + IPersistSerializedPropStorage) */

const GUID IID_IPersistSerializedPropStorage_ = { 0xE318AD57, 0x0AA0, 0x450F, { 0xAC, 0xA5, 0x6F, 0xAB, 0x71, 0x03, 0xD9, 0x17 } };
const GUID IID_IPersistStream_ps = { 0x00000109, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

class MemoryPropertyStore;
struct PersistStreamTearOff final : IPersistStream_ps {
    MemoryPropertyStore *owner;
    explicit PersistStreamTearOff(MemoryPropertyStore *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetClassID(GUID *pClassID) override;
    HRESULT WINAPI IsDirty() override;
    HRESULT WINAPI Load(void *pStm) override;
    HRESULT WINAPI Save(void *pStm, BOOL fClearDirty) override;
    HRESULT WINAPI GetSizeMax(ULONGLONG *pcbSize) override;
};
struct SerializedStoreTearOff final : IPersistSerializedPropStorage2 {
    MemoryPropertyStore *owner;
    explicit SerializedStoreTearOff(MemoryPropertyStore *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetFlags(DWORD flags) override;
    HRESULT WINAPI SetPropertyStorage(const void *psps, DWORD cb) override;
    HRESULT WINAPI GetPropertyStorage(void **ppsps, DWORD *pcb) override;
    HRESULT WINAPI GetPropertyStorageSize(DWORD *pcb) override;
    HRESULT WINAPI GetPropertyStorageBuffer(void *psps, DWORD cb, DWORD *pcbWritten) override;
};
struct CapabilitiesTearOff final : IPropertyStoreCapabilities {
    MemoryPropertyStore *owner;
    explicit CapabilitiesTearOff(MemoryPropertyStore *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI IsPropertyWritable(const PROPERTYKEY *key) override;
};
struct InitFileTearOff final : IInitializeWithFile {
    MemoryPropertyStore *owner;
    explicit InitFileTearOff(MemoryPropertyStore *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Initialize(const WCHAR *pszFilePath, DWORD grfMode) override;
};
struct InitStreamTearOff final : IInitializeWithStream {
    MemoryPropertyStore *owner;
    explicit InitStreamTearOff(MemoryPropertyStore *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Initialize(tt::IUnknown *pstream, DWORD grfMode) override;
};
struct StoreFactoryTearOff final : IDelayedPropertyStoreFactory {
    MemoryPropertyStore *owner;
    explicit StoreFactoryTearOff(MemoryPropertyStore *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetPropertyStore(DWORD flags, tt::IUnknown *pUnkFactory, const GUID *riid, void **ppv) override;
    HRESULT WINAPI GetPropertyStoreForKeys(const PROPERTYKEY *rgKeys, UINT cKeys, DWORD flags, const GUID *riid, void **ppv) override;
    HRESULT WINAPI GetDelayedPropertyStore(DWORD flags, DWORD dwStoreId, const GUID *riid, void **ppv) override;
};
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
    /* Refcounted immutable PROPVARIANT box so GetValue* copies off-lock without COM/HeapLock deadlock */
    struct PvBox {
        LONG refs = 1;
        PROPVARIANT val = {};
        void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
        void unpin()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                PROPVARIANT v = val;
                delete this;
                pv_clear(&v);
            }
        }
        static void unpin_cb(void *p) { static_cast<PvBox *>(p)->unpin(); }
        static PvBox *make_copy(const PROPVARIANT *src, HRESULT *hr_out)
        {
            PROPVARIANT tmp = {};
            HRESULT hr = pv_copy(&tmp, src);
            if (hr < 0) { *hr_out = hr; return nullptr; }
            auto *b = new (std::nothrow) PvBox();
            if (!b) { pv_clear(&tmp); *hr_out = E_OUTOFMEMORY_; return nullptr; }
            b->val = tmp;
            *hr_out = S_OK;
            return b;
        }
        static PvBox *adopt(PROPVARIANT &owned)
        {
            auto *b = new (std::nothrow) PvBox();
            if (!b) { pv_clear(&owned); return nullptr; }
            b->val = owned;
            memset(&owned, 0, sizeof(owned));
            return b;
        }
    };
    struct Entry {
        PROPERTYKEY key;
        PvBox *val;
        DWORD state;
    };
    struct NamedEntry {
        std::u16string name;
        PvBox *val;
    };
    LONG refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<Entry> items_;
    std::vector<NamedEntry> named_;
    DWORD persist_flags_ = 0;
    bool dirty_ = false;
    bool initialized_ = false;
    std::u16string init_file_;
    DWORD init_mode_ = 0;
    tt::IUnknown *init_stream_ = nullptr;
    SerializedStoreTearOff serialized_iface_{ this };
    NamedStoreTearOff named_iface_{ this };
    PersistStreamTearOff persist_stream_iface_{ this };
    CapabilitiesTearOff caps_iface_{ this };
    InitFileTearOff init_file_iface_{ this };
    InitStreamTearOff init_stream_iface_{ this };
    StoreFactoryTearOff factory_iface_{ this };

    static void destroy_cb(void *x)
    {
        auto *self = static_cast<MemoryPropertyStore *>(x);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb);
            if (auto *s = self->init_stream_) { self->init_stream_ = nullptr; tt::com_release_safe(s); }
            while (!self->items_.empty()) {
                PvBox *b = self->items_.back().val;
                self->items_.pop_back();
                if (b) b->unpin();
            }
            while (!self->named_.empty()) {
                PvBox *b = self->named_.back().val;
                self->named_.pop_back();
                if (b) b->unpin();
            }
            cont.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(MemoryPropertyStore *p) { destroy_cb(p); }

    ~MemoryPropertyStore()
    {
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
    static inline bool guid_eq(const GUID &a, const GUID &b)
    {
        uint64_t a0, a1, b0, b1;
        memcpy(&a0, &a, 8); memcpy(&a1, (const char *)&a + 8, 8);
        memcpy(&b0, &b, 8); memcpy(&b1, (const char *)&b + 8, 8);
        return ((a0 ^ b0) | (a1 ^ b1)) == 0;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!zero_out(out)) return E_POINTER_;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG_;
        GUID g = *piid;
        void *iface = nullptr;
        if (guid_eq(g, IID_IUnknown) || guid_eq(g, IID_IPersistSerializedPropStorage_) || guid_eq(g, IID_IPersistSerializedPropStorage2))
            iface = static_cast<IPersistSerializedPropStorage2 *>(&serialized_iface_);
        else if (guid_eq(g, IID_IPropertyStore_) || guid_eq(g, IID_IPropertyStoreCache_))
            iface = static_cast<IPropertyStoreCache_ *>(this);
        else if (guid_eq(g, IID_INamedPropertyStore_))
            iface = static_cast<INamedPropertyStore_ *>(&named_iface_);
        else if (guid_eq(g, IID_IPersistStream_ps))
            iface = static_cast<IPersistStream_ps *>(&persist_stream_iface_);
        else if (guid_eq(g, IID_IPropertyStoreCapabilities))
            iface = static_cast<IPropertyStoreCapabilities *>(&caps_iface_);
        else if (guid_eq(g, IID_IInitializeWithFile))
            iface = static_cast<IInitializeWithFile *>(&init_file_iface_);
        else if (guid_eq(g, IID_IInitializeWithStream))
            iface = static_cast<IInitializeWithStream *>(&init_stream_iface_);
        else if (guid_eq(g, IID_IPropertyStoreFactory) || guid_eq(g, IID_IDelayedPropertyStoreFactory))
            iface = static_cast<IDelayedPropertyStoreFactory *>(&factory_iface_);
        if (iface) return tt::com_publish(out, iface, this);
        return tt_com_qi_ftm(static_cast<IPersistSerializedPropStorage2 *>(&serialized_iface_), g, out, true);
    }

    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy_cold(this);
        return (ULONG)r;
    }

    [[gnu::noinline]] HRESULT WINAPI TT_NOSP GetCount(DWORD *cProps) override
    {
        if (!cProps || !tt_mem_writable(cProps, sizeof(DWORD))) return E_POINTER_;
        DWORD n = 0;
        { tt::ScopedLock lk(lock_); n = (DWORD)items_.size(); }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cProps), n) ? S_OK : E_POINTER_;
    }

    HRESULT WINAPI GetAt(DWORD iProp, PROPERTYKEY *pkey) override
    {
        if (!pkey || !tt_mem_writable(pkey, sizeof(PROPERTYKEY))) return E_POINTER_;
        PROPERTYKEY k{};
        HRESULT hr = E_INVALIDARG_;
        {
            tt::SysvScopedLock lk(lock_);
            if (iProp < items_.size()) {
                k = items_[iProp].key;
                hr = S_OK;
            }
        }
        if (hr >= 0 && !tt_probe_poke_copy(pkey, &k, sizeof k)) return E_POINTER_;
        return hr;
    }

    HRESULT WINAPI GetValue(const PROPERTYKEY *key, PROPVARIANT *pv) override
    {
        if (!pv || !tt_mem_writable(pv, sizeof(PROPVARIANT))) return E_POINTER_;
        PV empty = {};
        PROPERTYKEY k{};
        if (!try_read_pkey(key, &k)) { write_pv(pv, empty); return E_POINTER_; }
        if (k.fmtid == FMTID_NamedProperties_) { write_pv(pv, empty); return E_FAIL_; }
        PvBox *box = nullptr;
        {
            tt::SysvScopedLock lk(lock_);
            Entry *e = find_locked(k);
            if (e && e->val) { box = e->val; box->pin(); }
        }
        PROPVARIANT tmp = {};
        bool have = false;
        HRESULT hr = S_OK;
        if (box) {
            tt::UnwindUndo box_undo(static_cast<void *>(box), PvBox::unpin_cb);
            hr = pv_copy(&tmp, &box->val);
            have = (hr >= 0);
            box_undo.end();
            box->unpin();
        }
        if (have) {
            if (!tt_probe_poke_copy(pv, &tmp, sizeof tmp)) {
                pv_clear(&tmp);
                return E_POINTER_;
            }
        } else {
            if (!try_write_pv(pv, empty)) return E_POINTER_;
        }
        return hr;
    }

    HRESULT WINAPI SetValue(const PROPERTYKEY *key, const PROPVARIANT *pv) override
    {
        if (!key || !pv || !tt_mem_readable(key, sizeof(PROPERTYKEY)) || !tt_mem_readable(pv, sizeof(PROPVARIANT))) return E_POINTER_;
        PROPERTYKEY k = read_pkey(key);
        if (k.fmtid == FMTID_NamedProperties_) return E_FAIL_;
        { tt::SysvScopedLock lk(lock_); if (persist_flags_ & 1u /* FPSPS_READONLY */) return STG_E_ACCESSDENIED_; }
        PROPVARIANT src = {};
        memcpy(&src, pv, sizeof src);
        HRESULT hr = S_OK;
        PvBox *nb = PvBox::make_copy(&src, &hr);
        if (hr < 0) return hr;
        PvBox *old = nullptr;
        bool ro = false, oom = false;
        {
            tt::SysvScopedLock lk(lock_);
            if (persist_flags_ & 1u /* FPSPS_READONLY */) {
                ro = true;
            } else {
                Entry *e = find_locked(k);
                if (e) {
                    old = e->val;
                    e->val = nb;
                    dirty_ = true;
                } else if (!tt::try_vec_grow(items_, items_.size() + 1)) {
                    oom = true;
                } else {
                    items_.push_back({ k, nb, PSC_NORMAL_ });
                    dirty_ = true;
                }
            }
        }
        if (ro) { if (nb) nb->unpin(); return STG_E_ACCESSDENIED_; }
        if (oom) { if (nb) nb->unpin(); return E_OUTOFMEMORY_; }
        if (old) old->unpin();
        return S_OK;
    }

    HRESULT WINAPI Commit() override { return S_OK; }

    HRESULT WINAPI TT_NOSP GetState(const PROPERTYKEY *key, DWORD *pstate) override
    {
        if (!pstate || !tt_mem_writable(pstate, sizeof(DWORD))) return E_POINTER_;
        DWORD st = PSC_NORMAL_;
        if (!key || !tt_mem_readable(key, sizeof(PROPERTYKEY))) { (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pstate), st); return E_POINTER_; }
        PROPERTYKEY k = read_pkey(key);
        if (k.fmtid == FMTID_NamedProperties_) { (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pstate), st); return E_FAIL_; }
        HRESULT hr = TYPE_E_ELEMENTNOTFOUND_;
        {
            tt::ScopedLock lk(lock_);
            Entry *e = find_locked(k);
            if (e) { st = e->state; hr = S_OK; }
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pstate), st) ? hr : E_POINTER_;
    }

    HRESULT WINAPI GetValueAndState(const PROPERTYKEY *key, PROPVARIANT *pv, DWORD *pstate) override
    {
        if (!pv || !pstate || !tt_mem_writable(pv, sizeof(PROPVARIANT)) || !tt_mem_writable(pstate, sizeof(DWORD))) return E_POINTER_;
        PV empty = {};
        DWORD st = PSC_NORMAL_;
        if (!key || !tt_mem_readable(key, sizeof(PROPERTYKEY))) {
            (void)try_write_pv(pv, empty);
            (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pstate), st);
            return E_POINTER_;
        }
        PROPERTYKEY k = read_pkey(key);
        if (k.fmtid == FMTID_NamedProperties_) {
            (void)try_write_pv(pv, empty);
            (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pstate), st);
            return E_FAIL_;
        }
        PvBox *box = nullptr;
        DWORD found_st = PSC_NORMAL_;
        bool found = false;
        {
            tt::SysvScopedLock lk(lock_);
            Entry *e = find_locked(k);
            if (e) {
                found = true;
                found_st = e->state;
                box = e->val;
                if (box) box->pin();
            }
        }
        PROPVARIANT tmp = {};
        bool have = false;
        HRESULT hr = TYPE_E_ELEMENTNOTFOUND_;
        if (found) {
            if (box) {
                tt::UnwindUndo box_undo(static_cast<void *>(box), PvBox::unpin_cb);
                hr = pv_copy(&tmp, &box->val);
                box_undo.end();
                box->unpin();
                if (hr >= 0) { have = true; st = found_st; }
            } else {
                hr = S_OK;
                st = found_st;
            }
        }
        if (have) {
            if (!tt_mem_writable(pstate, sizeof(DWORD)) || !tt_probe_poke_copy(pv, &tmp, sizeof tmp)) {
                pv_clear(&tmp);
                return E_POINTER_;
            }
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pstate), st)) {
                (void)try_write_pv(pv, empty);
                pv_clear(&tmp);
                return E_POINTER_;
            }
            return hr;
        }
        if (!try_write_pv(pv, empty) || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pstate), st))
            return E_POINTER_;
        return hr;
    }

    HRESULT WINAPI TT_NOSP SetState(const PROPERTYKEY *key, DWORD state) override
    {
        if (!key || !tt_mem_readable(key, sizeof(PROPERTYKEY))) return E_POINTER_;
        PROPERTYKEY k = read_pkey(key);
        if (k.fmtid == FMTID_NamedProperties_) return E_FAIL_;
        HRESULT hr = TYPE_E_ELEMENTNOTFOUND_;
        {
            tt::ScopedLock lk(lock_);
            Entry *e = find_locked(k);
            if (e) { e->state = state; hr = S_OK; }
        }
        return hr;
    }

    HRESULT WINAPI SetValueAndState(const PROPERTYKEY *key, const PROPVARIANT *pv, DWORD state) override
    {
        if (!key || !tt_mem_readable(key, sizeof(PROPERTYKEY))) return E_POINTER_;
        PROPERTYKEY k = read_pkey(key);
        if (k.fmtid == FMTID_NamedProperties_) return E_FAIL_;
        { tt::SysvScopedLock lk(lock_); if (persist_flags_ & 1u /* FPSPS_READONLY */) return STG_E_ACCESSDENIED_; }
        PvBox *nb = nullptr;
        if (pv) {
            if (!tt_mem_readable(pv, sizeof(PROPVARIANT))) return E_POINTER_;
            PROPVARIANT src = {};
            memcpy(&src, pv, sizeof src);
            HRESULT hr = S_OK;
            nb = PvBox::make_copy(&src, &hr);
            if (hr < 0) return hr;
        }
        PvBox *old = nullptr;
        bool ro = false, oom = false;
        {
            tt::SysvScopedLock lk(lock_);
            if (persist_flags_ & 1u /* FPSPS_READONLY */) {
                ro = true;
            } else {
                Entry *e = find_locked(k);
                if (e) {
                    old = e->val;
                    e->val = nb;
                    e->state = state;
                    dirty_ = true;
                } else if (!tt::try_vec_grow(items_, items_.size() + 1)) {
                    oom = true;
                } else {
                    items_.push_back({ k, nb, state });
                    dirty_ = true;
                }
            }
        }
        if (ro) { if (nb) nb->unpin(); return STG_E_ACCESSDENIED_; }
        if (oom) { if (nb) nb->unpin(); return E_OUTOFMEMORY_; }
        if (old) old->unpin();
        return S_OK;
    }

    /* INamedPropertyStore backing methods (called via NamedStoreTearOff) */
    HRESULT get_named_value(const WCHAR *pszName, PROPVARIANT *pv)
    {
        if (!pv || !tt_mem_writable(pv, sizeof(PROPVARIANT))) return E_POINTER_;
        PV empty = {};
        std::u16string name;
        if (!pszName || !tt_read_guest_wstr(pszName, name)) { write_pv(pv, empty); return E_INVALIDARG_; }
        PvBox *box = nullptr;
        {
            tt::SysvScopedLock lk(lock_);
            NamedEntry *e = find_named_locked((const WCHAR *)name.c_str());
            if (e && e->val) { box = e->val; box->pin(); }
        }
        PROPVARIANT tmp = {};
        bool have = false;
        HRESULT hr = S_OK;
        if (box) {
            tt::UnwindUndo box_undo(static_cast<void *>(box), PvBox::unpin_cb);
            hr = pv_copy(&tmp, &box->val);
            have = (hr >= 0);
            box_undo.end();
            box->unpin();
        }
        if (have) {
            if (!tt_probe_poke_copy(pv, &tmp, sizeof tmp)) {
                pv_clear(&tmp);
                return E_POINTER_;
            }
        } else {
            if (!try_write_pv(pv, empty)) return E_POINTER_;
        }
        return hr;
    }

    HRESULT set_named_value(const WCHAR *pszName, const PROPVARIANT *pv)
    {
        if (!pszName || !pv) return E_INVALIDARG_;
        if (!tt_mem_readable(pv, sizeof(PROPVARIANT))) return E_POINTER_;
        { tt::SysvScopedLock lk(lock_); if (persist_flags_ & 1u /* FPSPS_READONLY */) return STG_E_ACCESSDENIED_; }
        std::u16string name;
        if (!tt_read_guest_wstr(pszName, name)) return E_INVALIDARG_;
        PROPVARIANT src = {};
        memcpy(&src, pv, sizeof src);
        PvBox *nb = nullptr;
        if (src.vt != VT_EMPTY) {
            HRESULT hr = S_OK;
            nb = PvBox::make_copy(&src, &hr);
            if (hr < 0) return hr;
        }
        PvBox *old = nullptr;
        bool ro = false, oom = false;
        {
            tt::SysvScopedLock lk(lock_);
            if (persist_flags_ & 1u /* FPSPS_READONLY */) {
                ro = true;
            } else {
                NamedEntry *e = find_named_locked((const WCHAR *)name.c_str());
                if (src.vt == VT_EMPTY) {
                    if (e) {
                        old = e->val;
                        named_.erase(named_.begin() + (e - named_.data()));
                    }
                    dirty_ = true;
                } else if (e) {
                    old = e->val;
                    e->val = nb;
                    dirty_ = true;
                } else if (!tt::try_vec_grow(named_, named_.size() + 1)) {
                    oom = true;
                } else {
                    named_.push_back({ std::move(name), nb });
                    dirty_ = true;
                }
            }
        }
        if (ro) { if (nb) nb->unpin(); return STG_E_ACCESSDENIED_; }
        if (oom) { if (nb) nb->unpin(); return E_OUTOFMEMORY_; }
        if (old) old->unpin();
        return S_OK;
    }

    HRESULT get_name_count(DWORD *pdwCount)
    {
        if (!pdwCount || !tt_mem_writable(pdwCount, sizeof(DWORD))) return E_POINTER_;
        DWORD n = 0;
        { tt::ScopedLock lk(lock_); n = (DWORD)named_.size(); }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdwCount), n) ? S_OK : E_POINTER_;
    }

    HRESULT get_name_at(DWORD iProp, WCHAR **pbstrName)
    {
        if (!tt::com_clear(pbstrName)) return E_POINTER_;
        std::u16string s;
        bool found = false, oom = false;
        {
            tt::SysvScopedLock lk(lock_);
            if (iProp < named_.size()) {
                if (!tt::try_str_reserve(s, named_[iProp].name.size())) oom = true;
                else {
                    s = named_[iProp].name;
                    found = true;
                }
            }
        }
        if (oom) return E_OUTOFMEMORY_;
        if (!found) return E_INVALIDARG_;
        WCHAR *b = tt_alloc_bstr(s);
        if (!b) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pbstrName), b)) { tt_SysFreeString(b); return E_POINTER_; }
        return S_OK;
    }
    void init_persist_flags(DWORD flags) { persist_flags_ = flags; }
    HRESULT set_persist_flags(DWORD flags)
    {
        if (flags & ~3u) return E_INVALIDARG_;
        tt::ScopedLock lk(lock_);
        persist_flags_ = flags;
        return S_OK;
    }

    static void append_u32(std::vector<BYTE> &b, DWORD v)
    {
        const BYTE *p = (const BYTE *)&v;
        b.insert(b.end(), p, p + 4);
    }
    static void append_bytes(std::vector<BYTE> &b, const void *p, size_t n)
    {
        const BYTE *s = (const BYTE *)p;
        b.insert(b.end(), s, s + n);
        while (b.size() & 3u) b.push_back(0);
    }
    static bool encode_pv(std::vector<BYTE> &val_buf, const PROPVARIANT &src)
    {
        PV pv = read_pv(&src);
        DWORD vt_hdr = (DWORD)pv.vt;
        if (!tt::try_vec_grow(val_buf, val_buf.size() + 20u)) return false;
        append_u32(val_buf, vt_hdr);
        switch (pv.vt) {
        case VT_EMPTY: case VT_NULL: return true;
        case VT_UI1: case VT_I1: { DWORD v = pv.bVal; append_u32(val_buf, v); return true; }
        case VT_I2: case VT_UI2: case VT_BOOL: { DWORD v = (USHORT)pv.uiVal; append_u32(val_buf, v); return true; }
        case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_R4: { append_u32(val_buf, pv.ulVal); return true; }
        case VT_I8: case VT_UI8: case VT_R8: case VT_DATE: case VT_FILETIME_: { append_bytes(val_buf, &pv.uhVal, 8); return true; }
        case VT_CLSID: { if (!pv.puuid) return false; append_bytes(val_buf, pv.puuid, 16); return true; }
        case VT_BLOB: {
            DWORD cb = pv.blob.cbSize;
            if (cb && !pv.blob.pBlobData) return false;
            size_t padded = 0, need = 0;
            if (__builtin_add_overflow((size_t)cb, (size_t)3, &padded)) return false;
            padded &= ~(size_t)3;
            if (__builtin_add_overflow(val_buf.size() + 4u, padded, &need) || need > UINT32_MAX || !tt::try_vec_grow(val_buf, need))
                return false;
            append_u32(val_buf, cb);
            if (cb) append_bytes(val_buf, pv.blob.pBlobData, cb);
            return true;
        }
        case VT_LPWSTR: {
            const WCHAR *ws = pv.pwszVal ? pv.pwszVal : (const WCHAR *)u"";
            size_t wlen = tt_wcslen(ws);
            size_t cch_sz = 0, raw_bytes = 0, padded = 0, need = 0;
            if (__builtin_add_overflow(wlen, (size_t)1, &cch_sz) || cch_sz > UINT32_MAX ||
                !tt::checked_mul(cch_sz, (size_t)2, &raw_bytes) ||
                __builtin_add_overflow(raw_bytes, (size_t)3, &padded))
                return false;
            padded &= ~(size_t)3;
            if (__builtin_add_overflow(val_buf.size() + 4u, padded, &need) || need > UINT32_MAX || !tt::try_vec_grow(val_buf, need))
                return false;
            DWORD cch = (DWORD)cch_sz;
            append_u32(val_buf, cch);
            append_bytes(val_buf, ws, raw_bytes);
            return true;
        }
        default: return false;
        }
    }
    static bool decode_pv(const BYTE *buf, size_t len, PROPVARIANT &dst)
    {
        if (len < 4) return false;
        DWORD vt_hdr = 0;
        memcpy(&vt_hdr, buf, 4);
        USHORT vt = (USHORT)(vt_hdr & 0xFFFFu);
        const BYTE *p = buf + 4;
        size_t rem = len - 4;
        PV pv = {};
        pv.vt = vt;
        switch (vt) {
        case VT_EMPTY: case VT_NULL: write_pv(&dst, pv); return true;
        case VT_UI1: case VT_I1: if (rem < 1) return false; pv.bVal = p[0]; write_pv(&dst, pv); return true;
        case VT_I2: case VT_UI2: case VT_BOOL: if (rem < 2) return false; memcpy(&pv.uiVal, p, 2); write_pv(&dst, pv); return true;
        case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_R4: if (rem < 4) return false; memcpy(&pv.ulVal, p, 4); write_pv(&dst, pv); return true;
        case VT_I8: case VT_UI8: case VT_R8: case VT_DATE: case VT_FILETIME_: if (rem < 8) return false; memcpy(&pv.uhVal, p, 8); write_pv(&dst, pv); return true;
        case VT_CLSID: {
            if (rem < 16) return false;
            GUID *g = (GUID *)co_alloc(sizeof(GUID));
            if (!g) return false;
            memcpy(g, p, 16);
            pv.puuid = g;
            write_pv(&dst, pv);
            return true;
        }
        case VT_BLOB: {
            if (rem < 4) return false;
            DWORD cb = 0;
            memcpy(&cb, p, 4);
            if (cb > rem - 4) return false;
            BYTE *d = cb ? (BYTE *)co_alloc(cb) : nullptr;
            if (cb && !d) return false;
            if (cb) memcpy(d, p + 4, cb);
            pv.blob.cbSize = cb;
            pv.blob.pBlobData = d;
            write_pv(&dst, pv);
            return true;
        }
        case VT_LPWSTR: {
            if (rem < 4) return false;
            DWORD cch = 0;
            memcpy(&cch, p, 4);
            if (!cch || (size_t)cch > (rem - 4) / 2) return false;
            WCHAR *ws = (WCHAR *)co_alloc((size_t)cch * sizeof(WCHAR));
            if (!ws) return false;
            memcpy(ws, p + 4, (size_t)cch * sizeof(WCHAR));
            ws[cch - 1] = 0;
            pv.pwszVal = ws;
            write_pv(&dst, pv);
            return true;
        }
        default: return false;
        }
    }

    HRESULT serialize_locked(std::vector<BYTE> &out)
    {
        out.clear();
        if (items_.empty() && named_.empty()) return S_OK;
        /* Group integer-ID properties by fmtid in [MS-PROPSTORE] 1SPS format */
        std::vector<GUID> fmts;
        for (const auto &e : items_) {
            bool seen = false;
            for (const auto &g : fmts) if (g == e.key.fmtid) { seen = true; break; }
            if (!seen) {
                if (!tt::try_vec_grow(fmts, fmts.size() + 1)) return E_OUTOFMEMORY_;
                fmts.push_back(e.key.fmtid);
            }
        }
        auto ensure_room = [&](size_t extra) -> bool {
            size_t need = 0;
            return !__builtin_add_overflow(out.size(), extra, &need) && need <= UINT32_MAX && tt::try_vec_grow(out, need);
        };
        for (const auto &fmt : fmts) {
            if (!ensure_room(24u)) return E_OUTOFMEMORY_;
            size_t blk_start = out.size();
            append_u32(out, 0);                 /* cbStorageSize placeholder */
            append_u32(out, 0x53505331u);       /* '1SPS' */
            out.insert(out.end(), (const BYTE *)&fmt, (const BYTE *)&fmt + 16);
            for (const auto &e : items_) {
                if (!(e.key.fmtid == fmt)) continue;
                std::vector<BYTE> vbuf;
                PROPVARIANT empty_pv = {};
                if (!encode_pv(vbuf, e.val ? e.val->val : empty_pv)) continue;
                size_t rec_len = 0;
                if (__builtin_add_overflow((size_t)9, vbuf.size(), &rec_len) || rec_len > UINT32_MAX || !ensure_room(rec_len))
                    return E_OUTOFMEMORY_;
                DWORD rec_sz = (DWORD)rec_len;
                /* [MS-PROPSTORE] 2.3.2: Serialized Property Value records are not 4-byte padded. */
                append_u32(out, rec_sz);
                append_u32(out, e.key.pid);
                out.push_back(0);               /* reserved byte */
                out.insert(out.end(), vbuf.begin(), vbuf.end());
            }
            if (!ensure_room(4u)) return E_OUTOFMEMORY_;
            append_u32(out, 0);                 /* value list terminator */
            DWORD blk_sz = (DWORD)(out.size() - blk_start);
            memcpy(out.data() + blk_start, &blk_sz, 4);
        }
        if (!named_.empty()) {
            if (!ensure_room(24u)) return E_OUTOFMEMORY_;
            size_t blk_start = out.size();
            append_u32(out, 0);
            append_u32(out, 0x53505331u);
            out.insert(out.end(), (const BYTE *)&FMTID_NamedProperties_, (const BYTE *)&FMTID_NamedProperties_ + 16);
            for (const auto &n : named_) {
                std::vector<BYTE> vbuf;
                PROPVARIANT empty_pv = {};
                if (!encode_pv(vbuf, n.val ? n.val->val : empty_pv)) continue;
                size_t name_bytes = 0, rec_len = 0;
                if (!tt::checked_mul(n.name.size() + 1u, (size_t)2, &name_bytes) || name_bytes > UINT32_MAX ||
                    __builtin_add_overflow((size_t)9, name_bytes, &rec_len) ||
                    __builtin_add_overflow(rec_len, vbuf.size(), &rec_len) || rec_len > UINT32_MAX ||
                    !ensure_room(rec_len))
                    return E_OUTOFMEMORY_;
                DWORD cb_name = (DWORD)name_bytes;
                DWORD rec_sz = (DWORD)rec_len;
                /* [MS-PROPSTORE] 2.3.1: String-name value records are not 4-byte padded. */
                append_u32(out, rec_sz);
                append_u32(out, cb_name);
                out.push_back(0);
                out.insert(out.end(), (const BYTE *)n.name.c_str(), (const BYTE *)n.name.c_str() + cb_name);
                out.insert(out.end(), vbuf.begin(), vbuf.end());
            }
            if (!ensure_room(4u)) return E_OUTOFMEMORY_;
            append_u32(out, 0);
            DWORD blk_sz = (DWORD)(out.size() - blk_start);
            memcpy(out.data() + blk_start, &blk_sz, 4);
        }
        if (!ensure_room(4u)) return E_OUTOFMEMORY_;
        append_u32(out, 0);                     /* storage stream terminator */
        return S_OK;
    }

    HRESULT set_property_storage(const void *psps, DWORD cb)
    {
        if (!psps && cb > 0) return E_POINTER_;
        if (cb == 0) {
            std::vector<Entry> old_items;
            std::vector<NamedEntry> old_named;
            {
                tt::SysvScopedLock lk(lock_);
                old_items.swap(items_);
                old_named.swap(named_);
            }
            for (auto &e : old_items) if (e.val) e.val->unpin();
            for (auto &n : old_named) if (n.val) n.val->unpin();
            return S_OK;
        }
        if (!tt_mem_readable(psps, cb)) return E_POINTER_;
        const BYTE *p = (const BYTE *)psps;
        size_t off = 0;
        std::vector<Entry> new_items;
        std::vector<NamedEntry> new_named;
        bool parsed_any = false;
        while (cb - off >= 4) {
            DWORD blk_sz = 0;
            memcpy(&blk_sz, p + off, 4);
            if (blk_sz == 0) { parsed_any = true; break; }
            if (blk_sz < 28 || blk_sz > cb - off) { parsed_any = false; break; }
            DWORD magic = 0;
            memcpy(&magic, p + off + 4, 4);
            if (magic != 0x53505331u) { parsed_any = false; break; }
            GUID fmt = {};
            memcpy(&fmt, p + off + 8, 16);
            bool is_named = (fmt == FMTID_NamedProperties_);
            size_t voff = off + 24;
            size_t blk_end = off + blk_sz;
            bool ok = true;
            bool saw_term = false;
            while (blk_end - voff >= 4) {
                DWORD rec_sz = 0;
                memcpy(&rec_sz, p + voff, 4);
                if (rec_sz == 0) { saw_term = true; break; }
                if (rec_sz < 13 || rec_sz > blk_end - voff) { ok = false; break; }
                if (is_named) {
                    DWORD cb_name = 0;
                    memcpy(&cb_name, p + voff + 4, 4);
                    if (cb_name < 2 || (cb_name & 1u) || cb_name > rec_sz - 9) { ok = false; break; }
                    std::u16string nm;
                    if (!tt::try_str_reset_resize(nm, cb_name / 2)) { ok = false; break; }
                    memcpy(nm.data(), p + voff + 9, cb_name);
                    while (!nm.empty() && nm.back() == 0) nm.pop_back();
                    PROPVARIANT val = {};
                    if (!decode_pv(p + voff + 9 + cb_name, rec_sz - 9 - cb_name, val)) { ok = false; break; }
                    PvBox *box = PvBox::adopt(val);
                    if (!box) { ok = false; break; }
                    new_named.push_back({ std::move(nm), box });
                } else {
                    DWORD pid = 0;
                    memcpy(&pid, p + voff + 4, 4);
                    PROPVARIANT val = {};
                    if (!decode_pv(p + voff + 9, rec_sz - 9, val)) { ok = false; break; }
                    PvBox *box = PvBox::adopt(val);
                    if (!box) { ok = false; break; }
                    new_items.push_back({ { fmt, pid }, box, PSC_NORMAL_ });
                }
                voff += rec_sz;
            }
            if (!ok || !saw_term) { parsed_any = false; break; }
            parsed_any = true;
            off += blk_sz;
        }
        if (!parsed_any) {
            for (auto &e : new_items) if (e.val) e.val->unpin();
            for (auto &n : new_named) if (n.val) n.val->unpin();
            return (HRESULT)0x8007000Du; /* HRESULT_FROM_WIN32(ERROR_INVALID_DATA) */
        }
        std::vector<Entry> old_items;
        std::vector<NamedEntry> old_named;
        {
            tt::SysvScopedLock lk(lock_);
            old_items.swap(items_);
            old_named.swap(named_);
            items_.swap(new_items);
            named_.swap(new_named);
        }
        for (auto &e : old_items) if (e.val) e.val->unpin();
        for (auto &n : old_named) if (n.val) n.val->unpin();
        return S_OK;
    }

    bool is_dirty()
    {
        tt::ScopedLock lk(lock_);
        return dirty_;
    }

    HRESULT save_to_stream(void *pStm, BOOL fClearDirty)
    {
        if (!pStm || !tt_probe_com_slots(pStm, { 4 }, true)) return E_INVALIDARG_;
        tt::BoxVec<BYTE> box;   /* lives across the stream's Write */
        if (!box.v) return E_OUTOFMEMORY_;
        std::vector<BYTE> &data = *box.v;
        HRESULT hr;
        { tt::SysvScopedLock lk(lock_); hr = serialize_locked(data); }
        if (hr < 0) return hr;
        if (data.empty()) {
            DWORD zero = 0;
            if (!tt::try_vec_grow(data, 4)) return E_OUTOFMEMORY_;
            data.resize(4);
            memcpy(data.data(), &zero, 4);
        }
        tt::SelfPin<MemoryPropertyStore> self_pin(this);
        hr = tt_istream_write_exact(pStm, data.data(), data.size(), nullptr,
                                    (HRESULT)0x8003001Du /* STG_E_WRITEFAULT */, false, true);
        if (hr < 0) return hr;
        if (fClearDirty) {
            tt::SysvScopedLock lk(lock_);
            dirty_ = false;
        }
        return S_OK;
    }

    HRESULT load_from_stream(void *pStm)
    {
        if (!pStm || !tt_probe_com_slots(pStm, { 3 }, true)) return E_INVALIDARG_;
        tt::SelfPin<MemoryPropertyStore> self_pin(this);
        /* Read [MS-PROPSTORE] 1SPS storage blocks until the 4-byte 0 terminator */
        tt::Box<tt::TryBuf> buf_box;
        if (!buf_box) return E_OUTOFMEMORY_;
        tt::TryBuf &buf = *buf_box;
        for (;;) {
            DWORD blk_sz = 0;
            size_t got = 0;
            HRESULT rhr = tt_istream_read_exact(pStm, &blk_sz, 4, &got, S_OK, false, true);
            if (rhr < 0) return rhr;
            if (got == 0) break;
            if (got < 4) return (HRESULT)0x8003001Eu /* STG_E_READFAULT */;
            if (!buf.append(&blk_sz, 4)) return E_OUTOFMEMORY_;
            if (blk_sz == 0) break;
            if (blk_sz < 24) return E_INVALIDARG_;
            size_t rem = blk_sz - 4;
            size_t expect = 0;
            if (!tt::checked_add(buf.size(), rem, &expect)) return E_OUTOFMEMORY_;
            rhr = tt_istream_read_all(pStm, buf, rem, true);
            if (rhr < 0) return rhr;
            if (buf.size() < expect) return (HRESULT)0x8003001Eu /* STG_E_READFAULT */;
        }
        HRESULT hr = S_OK;
        if (buf.size() <= 4) {
            hr = set_property_storage(nullptr, 0);
        } else {
            if (buf.size() > 0xFFFFFFFFu) return E_OUTOFMEMORY_;
            hr = set_property_storage(buf.data(), (DWORD)buf.size());
        }
        if (hr >= 0) {
            tt::SysvScopedLock lk(lock_);
            dirty_ = false;
        }
        return hr;
    }

    HRESULT get_property_storage(void **ppsps, DWORD *pcb)
    {
        if (!ppsps || !pcb) return E_POINTER_;
        if (!tt_mem_writable(ppsps, sizeof(*ppsps)) || !tt_mem_writable(pcb, sizeof(*pcb))) return E_POINTER_;
        if (!tt::com_clear(ppsps) || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcb), 0u)) return E_POINTER_;
        std::vector<BYTE> data;
        HRESULT hr;
        { tt::SysvScopedLock lk(lock_); hr = serialize_locked(data); }
        if (hr < 0) return hr;
        if (data.empty()) return S_OK;
        void *buf = co_alloc(data.size());
        if (!buf) return E_OUTOFMEMORY_;
        memcpy(buf, data.data(), data.size());
        if (!tt_mem_writable(pcb, sizeof(*pcb)) || !tt::com_poke_ptr_ms(ppsps, buf)) {
            co_free(buf);
            return E_POINTER_;
        }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcb), (DWORD)data.size())) {
            (void)tt::com_clear(ppsps);
            co_free(buf);
            return E_POINTER_;
        }
        return S_OK;
    }

    HRESULT get_property_storage_size(DWORD *pcb)
    {
        if (!pcb || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcb), 0u)) return E_POINTER_;
        std::vector<BYTE> data;
        HRESULT hr;
        { tt::SysvScopedLock lk(lock_); hr = serialize_locked(data); }
        if (hr < 0) return hr;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcb), (DWORD)data.size()) ? S_OK : E_POINTER_;
    }

    HRESULT get_property_storage_buffer(void *psps, DWORD cb, DWORD *pcbWritten)
    {
        if (!pcbWritten || !tt_mem_writable(pcbWritten, sizeof(*pcbWritten))) return E_POINTER_;
        if (cb > 0 && (!psps || !tt_mem_writable(psps, cb))) return E_POINTER_;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbWritten), 0u)) return E_POINTER_;
        std::vector<BYTE> data;
        HRESULT hr;
        { tt::SysvScopedLock lk(lock_); hr = serialize_locked(data); }
        if (hr < 0) return hr;
        if (data.size() > cb) return HRESULT_INSUFFICIENT_BUFFER_;
        if (!data.empty() && !tt_probe_poke_copy(psps, data.data(), data.size())) return E_POINTER_;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbWritten), (DWORD)data.size()) ? S_OK : E_POINTER_;
    }

    HRESULT is_property_writable(const PROPERTYKEY *key)
    {
        if (!key || !tt_mem_readable(key, sizeof(*key))) return E_POINTER_;
        bool ro = false;
        { tt::ScopedLock lk(lock_); ro = (persist_flags_ & 1u /* FPSPS_READONLY */) != 0; }
        return ro ? S_FALSE : S_OK;
    }

    HRESULT init_with_file(const WCHAR *pszFilePath, DWORD grfMode)
    {
        std::u16string local_path;
        bool oom = false;
        if (!pszFilePath || !tt_peek_guest_wstr(pszFilePath, local_path, false, &oom))
            return oom ? E_OUTOFMEMORY_ : E_INVALIDARG_;
        if (local_path.empty()) return E_INVALIDARG_;
        tt::SysvScopedLock lk(lock_);
        if (initialized_) return (HRESULT)0x800704DF /* HRESULT_FROM_WIN32(ERROR_ALREADY_INITIALIZED) */;
        initialized_ = true;
        init_file_ = std::move(local_path);
        init_mode_ = grfMode;
        if ((grfMode & 3u) == 0 /* STGM_READ */) persist_flags_ |= 1u;
        return S_OK;
    }

    HRESULT init_with_stream(tt::IUnknown *pstream, DWORD grfMode)
    {
        if (!pstream || !tt_probe_com_slots(pstream, { 1, 2 }, false)) return E_INVALIDARG_;
        tt::SelfPin<MemoryPropertyStore> self_pin(this);
        { tt::AppCall app; pstream->AddRef(); }
        bool already = false;
        {
            tt::SysvScopedLock lk(lock_);
            if (initialized_) {
                already = true;
            } else {
                initialized_ = true;
                init_mode_ = grfMode;
                init_stream_ = pstream;
                if ((grfMode & 3u) == 0 /* STGM_READ */) persist_flags_ |= 1u;
            }
        }
        if (already) {
            tt::com_release_safe(pstream);
            return (HRESULT)0x800704DF /* HRESULT_FROM_WIN32(ERROR_ALREADY_INITIALIZED) */;
        }
        return S_OK;
    }

    HRESULT create_store_from_factory(const PROPERTYKEY *rgKeys, UINT cKeys, DWORD flags, tt::IUnknown *pUnkFactory, const GUID *riid, void **ppv)
    {
        if (!tt::com_clear(ppv)) return E_POINTER_;
        GUID target_iid{};
        if (!riid || !tt_peek_copy(&target_iid, riid, sizeof target_iid)) return E_INVALIDARG_;
        if (pUnkFactory && !tt_probe_com_slots(pUnkFactory, { 0 }, false)) return E_INVALIDARG_;
        tt::BoxVec<PROPERTYKEY> keys;
        if (!keys.v) return E_OUTOFMEMORY_;
        if (cKeys > 0) {
            if (!rgKeys) return E_INVALIDARG_;
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)cKeys, sizeof(PROPERTYKEY), &bytes) || !tt_mem_readable(rgKeys, bytes))
                return E_INVALIDARG_;
            if (!tt::try_vec_grow(*keys.v, cKeys)) return E_OUTOFMEMORY_;
            for (UINT i = 0; i < cKeys; i++) keys.v->push_back(read_pkey(&rgKeys[i]));
        }
        tt::SelfPin<MemoryPropertyStore> self_pin(this);
        if (pUnkFactory) {
            ICreateObject *co = nullptr;
            HRESULT qhr = with_sg(IID_ICreateObject, [&](const GUID &g) { tt::AppCall app; return pUnkFactory->QueryInterface(g, (void **)&co); });
            if (qhr == S_OK && co) {
                if (tt_probe_com_slots(co, { 3 }, false)) {
                    tt::UnwindUndo co_undo(static_cast<void *>(co), ps_com_rel);
                    HRESULT chr = with_sg(CLSID_InMemoryPropertyStore_, [&](const GUID &g) { tt::AppCall app; return co->CreateObject(&g, nullptr, riid, ppv); });
                    co_undo.end();
                    tt::com_release_safe(co);
                    void *got = nullptr;
                    if (chr >= 0 && tt_peek_ptr(ppv, &got) && got) return chr;
                    if (!tt::com_clear(ppv)) return E_POINTER_;
                } else {
                    tt::com_release_safe(co);
                }
            }
        }
        MemoryPropertyStore *copy = new (std::nothrow) MemoryPropertyStore();
        if (!copy) return E_OUTOFMEMORY_;
        /* Snapshot matching values into host memory under lock_ (never call pv_copy/guest HeapLock under lock_). */
        std::vector<std::pair<PROPERTYKEY, std::vector<BYTE>>> encoded;
        bool oom = false;
        {
            tt::SysvScopedLock lk(lock_);
            PROPVARIANT empty_pv = {};
            for (const auto &e : items_) {
                if (!keys.v->empty()) {
                    bool match = false;
                    for (const auto &k : *keys.v) {
                        if (k == e.key) { match = true; break; }
                    }
                    if (!match) continue;
                }
                std::vector<BYTE> vbuf;
                if (encode_pv(vbuf, e.val ? e.val->val : empty_pv)) {
                    if (!tt::try_vec_grow(encoded, encoded.size() + 1)) { oom = true; break; }
                    encoded.push_back({ e.key, std::move(vbuf) });
                }
            }
        }
        if (oom) { copy->Release(); return E_OUTOFMEMORY_; }
        for (const auto &kv : encoded) {
            PROPVARIANT tmp = {};
            if (decode_pv(kv.second.data(), kv.second.size(), tmp)) {
                copy->SetValue(&kv.first, &tmp);
                pv_clear(&tmp);
            }
        }
        if (!(flags & 2u /* GPS_READWRITE */)) copy->init_persist_flags(1u /* FPSPS_READONLY */);
        void *res = nullptr;
        HRESULT hr = copy->QueryInterface(target_iid, &res);
        copy->Release();
        if (hr < 0) return hr;
        return tt::com_publish_guest_owned(ppv, static_cast<tt::IUnknown *>(res));
    }
};

HRESULT WINAPI TT_NOSP SerializedStoreTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI SerializedStoreTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI SerializedStoreTearOff::Release() { return owner->Release(); }
HRESULT WINAPI SerializedStoreTearOff::SetFlags(DWORD flags) { return owner->set_persist_flags(flags); }
HRESULT WINAPI SerializedStoreTearOff::SetPropertyStorage(const void *psps, DWORD cb) { return owner->set_property_storage(psps, cb); }
HRESULT WINAPI SerializedStoreTearOff::GetPropertyStorage(void **ppsps, DWORD *pcb) { return owner->get_property_storage(ppsps, pcb); }
HRESULT WINAPI SerializedStoreTearOff::GetPropertyStorageSize(DWORD *pcb) { return owner->get_property_storage_size(pcb); }
HRESULT WINAPI SerializedStoreTearOff::GetPropertyStorageBuffer(void *psps, DWORD cb, DWORD *pcbWritten) { return owner->get_property_storage_buffer(psps, cb, pcbWritten); }

HRESULT WINAPI TT_NOSP CapabilitiesTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI CapabilitiesTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI CapabilitiesTearOff::Release() { return owner->Release(); }
HRESULT WINAPI CapabilitiesTearOff::IsPropertyWritable(const PROPERTYKEY *key) { return owner->is_property_writable(key); }

HRESULT WINAPI TT_NOSP InitFileTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI InitFileTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI InitFileTearOff::Release() { return owner->Release(); }
HRESULT WINAPI InitFileTearOff::Initialize(const WCHAR *pszFilePath, DWORD grfMode) { return owner->init_with_file(pszFilePath, grfMode); }

HRESULT WINAPI TT_NOSP InitStreamTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI InitStreamTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI InitStreamTearOff::Release() { return owner->Release(); }
HRESULT WINAPI InitStreamTearOff::Initialize(tt::IUnknown *pstream, DWORD grfMode) { return owner->init_with_stream(pstream, grfMode); }

HRESULT WINAPI TT_NOSP StoreFactoryTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI StoreFactoryTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI StoreFactoryTearOff::Release() { return owner->Release(); }
HRESULT WINAPI StoreFactoryTearOff::GetPropertyStore(DWORD flags, tt::IUnknown *pUnkFactory, const GUID *riid, void **ppv) { return owner->create_store_from_factory(nullptr, 0, flags, pUnkFactory, riid, ppv); }
HRESULT WINAPI StoreFactoryTearOff::GetPropertyStoreForKeys(const PROPERTYKEY *rgKeys, UINT cKeys, DWORD flags, const GUID *riid, void **ppv) { return owner->create_store_from_factory(rgKeys, cKeys, flags, nullptr, riid, ppv); }
HRESULT WINAPI StoreFactoryTearOff::GetDelayedPropertyStore(DWORD flags, DWORD, const GUID *riid, void **ppv) { return owner->create_store_from_factory(nullptr, 0, flags, nullptr, riid, ppv); }

HRESULT WINAPI TT_NOSP NamedStoreTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI NamedStoreTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI NamedStoreTearOff::Release() { return owner->Release(); }
HRESULT WINAPI NamedStoreTearOff::GetNamedValue(const WCHAR *pszName, PROPVARIANT *pv) { return owner->get_named_value(pszName, pv); }
HRESULT WINAPI NamedStoreTearOff::SetNamedValue(const WCHAR *pszName, const PROPVARIANT *pv) { return owner->set_named_value(pszName, pv); }
HRESULT WINAPI NamedStoreTearOff::GetNameCount(DWORD *pdwCount) { return owner->get_name_count(pdwCount); }
HRESULT WINAPI NamedStoreTearOff::GetNameAt(DWORD iProp, WCHAR **pbstrName) { return owner->get_name_at(iProp, pbstrName); }

HRESULT WINAPI TT_NOSP PersistStreamTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI PersistStreamTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI PersistStreamTearOff::Release() { return owner->Release(); }
HRESULT WINAPI PersistStreamTearOff::GetClassID(GUID *pClassID)
{
    if (!pClassID || !tt_probe_poke_copy(pClassID, &CLSID_InMemoryPropertyStore_, sizeof(GUID))) return E_POINTER_;
    return S_OK;
}
HRESULT WINAPI PersistStreamTearOff::IsDirty() { return owner->is_dirty() ? S_OK : S_FALSE; }
HRESULT WINAPI PersistStreamTearOff::Load(void *pStm) { return owner->load_from_stream(pStm); }
HRESULT WINAPI PersistStreamTearOff::Save(void *pStm, BOOL fClearDirty) { return owner->save_to_stream(pStm, fClearDirty); }
HRESULT WINAPI PersistStreamTearOff::GetSizeMax(ULONGLONG *pcbSize)
{
    if (!pcbSize || !tt_mem_writable(pcbSize, sizeof(*pcbSize))) return E_POINTER_;
    DWORD sz = 0;
    HRESULT hr = owner->get_property_storage_size(&sz);
    if (hr < 0) return hr;
    ULONGLONG val = sz ? (ULONGLONG)sz : 4ull;
    return tt_probe_poke_copy(pcbSize, &val, sizeof(val)) ? S_OK : E_POINTER_;
}

class MemStoreFactory final : public IClassFactory_ps {
    LONG refs_ = 1;
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER_;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER_;
        GUID g = read_guid(piid);
        if (g == IID_IUnknown || g == IID_IClassFactory_ps)
            return tt::com_publish(out, static_cast<IClassFactory_ps *>(this), this);
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID *riid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER_;
        if (outer) return CLASS_E_NOAGGREGATION_;
        if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
        GUID g = read_guid(riid);
        MemoryPropertyStore *s = new (std::nothrow) MemoryPropertyStore();
        if (!s) return E_OUTOFMEMORY_;
        HRESULT hr = s->QueryInterface(g, out);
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
    std::u16string ws;
    if (!tt_peek_guest_wstr(s, ws)) return false;
    tt::KeepErrno ke;
    char *u = tt_w2u((const WCHAR *)ws.c_str(), -1);
    if (!u) return false;
    char *p = u;
    while (*p == ' ' || *p == '\t') p++;
    bool ok = false;
    if (*p) {
        char *end = nullptr;
        if (target == NumKind::Float) {
            double d = ps_c_strtod(p, &end);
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
    case VT_LPWSTR: case VT_BSTR: {
        if (!v.pwszVal) return {};
        std::u16string r;
        if (!tt_peek_guest_wstr(v.pwszVal, r)) { *ok = false; return {}; }
        return r;
    }
    case VT_LPSTR: {
        if (!v.pszVal) return {};
        std::string s;
        if (!tt_peek_guest_astr(v.pszVal, s)) { *ok = false; return {}; }
        WCHAR *w = tt_u2w(s.c_str(), -1);
        if (!w) { *ok = false; return {}; }
        std::u16string r;
        size_t wn = tt_wcslen(w);
        if (!tt::try_str_reset_resize(r, wn)) { free(w); *ok = false; return {}; }
        if (wn) memcpy(&r[0], w, wn * sizeof(WCHAR));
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
    case VT_R4: ps_c_snprintf(buf, sizeof buf, "%g", (double)v.fltVal); break;
    case VT_R8: ps_c_snprintf(buf, sizeof buf, "%g", v.dblVal); break;
    case VT_BOOL: snprintf(buf, sizeof buf, "%d", (int)v.boolVal); break;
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
        ps_c_snprintf(buf, sizeof buf, "%g", mag);
        break;
    }
    case VT_VECTOR | VT_LPWSTR:
    case VT_VECTOR | VT_BSTR: {
        std::u16string out;
        WCHAR *const *arr = (WCHAR *const *)v.ca.pElems;
        for (ULONG i = 0; i < v.ca.cElems; i++) {
            const WCHAR *s = nullptr;
            if (arr && !tt_peek_copy(&s, arr + i, sizeof(s))) { *ok = false; return {}; }
            std::u16string elem;
            if (s && !tt_peek_guest_wstr(s, elem)) { *ok = false; return {}; }
            size_t add = (i ? 2u : 0u), want = 0;
            if (!tt::checked_add(add, elem.size(), &add) || !tt::checked_add(out.size(), add, &want) ||
                !tt::try_str_reserve(out, want)) { *ok = false; return {}; }
            if (i) out += u"; ";
            if (!elem.empty()) out.append(elem);
        }
        return out;
    }
    case VT_VECTOR | VT_I1: case VT_VECTOR | VT_UI1:
    case VT_VECTOR | VT_I2: case VT_VECTOR | VT_UI2:
    case VT_VECTOR | VT_I4: case VT_VECTOR | VT_UI4:
    case VT_VECTOR | VT_I8: case VT_VECTOR | VT_UI8:
    case VT_VECTOR | VT_R4: case VT_VECTOR | VT_R8: {
        std::u16string out;
        USHORT elem_vt = v.vt & VT_TYPEMASK;
        const BYTE *p = (const BYTE *)v.ca.pElems;
        for (ULONG i = 0; i < v.ca.cElems; i++) {
            char b2[64] = {};
            if (p) {
                switch (elem_vt) {
                case VT_I1: { signed char val = 0; if (!tt_peek_copy(&val, p + (size_t)i, 1)) { *ok = false; return {}; } snprintf(b2, sizeof b2, "%d", (int)val); break; }
                case VT_UI1: { BYTE val = 0; if (!tt_peek_copy(&val, p + (size_t)i, 1)) { *ok = false; return {}; } snprintf(b2, sizeof b2, "%u", (unsigned)val); break; }
                case VT_I2: { short val = 0; if (!tt_peek_copy(&val, (const short *)p + i, 2)) { *ok = false; return {}; } snprintf(b2, sizeof b2, "%d", (int)val); break; }
                case VT_UI2: { USHORT val = 0; if (!tt_peek_copy(&val, (const USHORT *)p + i, 2)) { *ok = false; return {}; } snprintf(b2, sizeof b2, "%u", (unsigned)val); break; }
                case VT_I4: { LONG val = 0; if (!tt_peek_copy(&val, (const LONG *)p + i, 4)) { *ok = false; return {}; } snprintf(b2, sizeof b2, "%d", (int)val); break; }
                case VT_UI4: { ULONG val = 0; if (!tt_peek_copy(&val, (const ULONG *)p + i, 4)) { *ok = false; return {}; } snprintf(b2, sizeof b2, "%u", (unsigned)val); break; }
                case VT_I8: { int64_t val = 0; if (!tt_peek_copy(&val, (const int64_t *)p + i, 8)) { *ok = false; return {}; } snprintf(b2, sizeof b2, "%lld", (long long)val); break; }
                case VT_UI8: { uint64_t val = 0; if (!tt_peek_copy(&val, (const uint64_t *)p + i, 8)) { *ok = false; return {}; } snprintf(b2, sizeof b2, "%llu", (unsigned long long)val); break; }
                case VT_R4: { float val = 0; if (!tt_peek_copy(&val, (const float *)p + i, 4)) { *ok = false; return {}; } ps_c_snprintf(b2, sizeof b2, "%g", (double)val); break; }
                case VT_R8: { double val = 0; if (!tt_peek_copy(&val, (const double *)p + i, 8)) { *ok = false; return {}; } ps_c_snprintf(b2, sizeof b2, "%g", val); break; }
                }
            }
            size_t blen = strlen(b2), add = (i ? 2u : 0u), want = 0;
            if (!tt::checked_add(add, blen, &add) || !tt::checked_add(out.size(), add, &want) ||
                !tt::try_str_reserve(out, want)) { *ok = false; return {}; }
            if (i) out += u"; ";
            for (size_t k = 0; k < blen; k++) out.push_back((char16_t)(unsigned char)b2[k]);
        }
        return out;
    }
    case VT_FILETIME_: {
        struct SYSTIME_ { WORD y, m, dow, d, hh, mm, ss, ms; } st = {};
        typedef BOOL (WINAPI *ft2st_t)(const void *, void *);
        static void *slot;
        auto fn = (ft2st_t)tt_cached_builtin(&slot, "kernel32", "FileTimeToSystemTime");
        if (!fn || !fn(&v.uhVal, &st)) { *ok = false; return {}; }
        snprintf(buf, sizeof buf, "%04u/%02u/%02u:%02u:%02u:%02u.%03u",
                 st.y, st.m, st.d, st.hh, st.mm, st.ss, st.ms);
        break;
    }
    case VT_DATE: {
        struct SYSTIME_ { WORD y, m, dow, d, hh, mm, ss, ms; } st = {};
        typedef INT (WINAPI *vt2st_t)(double, void *);
        static void *slot;
        auto fn = (vt2st_t)tt_cached_builtin(&slot, "oleaut32", "VariantTimeToSystemTime");
        if (!fn || !fn(v.dblVal, &st)) { *ok = false; return {}; }
        snprintf(buf, sizeof buf, "%04u/%02u/%02u:%02u:%02u:%02u.%03u",
                 st.y, st.m, st.d, st.hh, st.mm, st.ss, st.ms);
        break;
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
    if ((v.vt & (VT_ARRAY | VT_BYREF)) == VT_ARRAY) {
        void *psa = v.punkVal;
        if (!psa || sa_get_dim(psa) != 1) return true;
        LONG lb = 0, ub = -1;
        if (sa_get_lbound(psa, 1, &lb) < 0 || sa_get_ubound(psa, 1, &ub) < 0 || ub < lb) return true;
    }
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
    if (flags & PVCF_USESTRCMP_) {   /* StrCmp sorts as the locale does ("hello" before "Hello"), StrCmpC by code */
        typedef int (WINAPI *cmp_t)(const WCHAR *, const WCHAR *);
        static void *slot;
        auto cmp = (cmp_t)tt_cached_builtin(&slot, "shlwapi", "StrCmpW");
        return cmp ? cmp(a, b) : wcscmp_w(a, b);
    }
    if (flags & PVCF_USESTRCMPC_) return wcscmp_w(a, b);
    if (flags & (PVCF_USESTRCMPI_ | PVCF_USESTRCMPIC_)) return wcsicmp_w(a, b);
    /* Default PropVariantCompareEx string mode: case-insensitive */
    return wcsicmp_w(a, b);
}

}   /* namespace */

/* ================================================================== exports */

static WINAPI HRESULT tt_PSCreateMemoryPropertyStore(const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER_;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG_;
    GUID target = {};
    memcpy(&target, riid, sizeof(target));
    MemoryPropertyStore *store = new (std::nothrow) MemoryPropertyStore();
    if (!store) return E_OUTOFMEMORY_;
    HRESULT hr = store->QueryInterface(target, ppv);
    store->Release();
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_InitPropVariantFromCLSID(const GUID *clsid, PROPVARIANT *ppropvar)
{
    PV pv = {};
    if (!try_write_pv(ppropvar, pv)) return E_POINTER_;
    if (!clsid) return E_INVALIDARG_;
    GUID g = {};
    if (!try_read_guid(clsid, &g)) return E_POINTER_;
    GUID *copy = (GUID *)co_alloc(sizeof(GUID));
    if (!copy) return E_OUTOFMEMORY_;
    memcpy(copy, &g, sizeof(GUID));
    pv.vt = VT_CLSID;
    pv.puuid = copy;
    if (!try_write_pv(ppropvar, pv)) { co_free(copy); return E_POINTER_; }
    return S_OK;
}

static WINAPI HRESULT tt_InitPropVariantFromStringVector(const WCHAR *const *strs, ULONG count, PROPVARIANT *ppropvar)
{
    PV pv = {};
    if (!try_write_pv(ppropvar, pv)) return E_POINTER_;
    if (count > 0 && !strs) return E_INVALIDARG_;
    if (count > (SIZE_MAX / sizeof(WCHAR *))) return HRESULT_ARITH_OVERFLOW_;
    if (count > 0 && !tt_mem_readable(strs, (size_t)count * sizeof(WCHAR *))) return E_POINTER_;
    WCHAR **elems = (WCHAR **)co_alloc((size_t)count * sizeof(WCHAR *));
    if (!elems) return E_OUTOFMEMORY_;
    if (count > 0) {
        memset(elems, 0, (size_t)count * sizeof(WCHAR *));
        for (ULONG i = 0; i < count; i++) {
            const WCHAR *s = nullptr;
            if (!tt_peek_copy(&s, strs + i, sizeof s)) {
                for (ULONG j = 0; j < i; j++) co_free(elems[j]);
                co_free(elems);
                return E_POINTER_;
            }
            size_t slen = 0;
            if (s && !tt_safe_cwcsnlen(s, 32u * 1024u * 1024u, &slen)) {
                for (ULONG j = 0; j < i; j++) co_free(elems[j]);
                co_free(elems);
                return E_POINTER_;
            }
            WCHAR *dup = tt_co_wcsdup(s ? s : (const WCHAR *)u"");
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
    if (!try_write_pv(ppropvar, pv)) {
        for (ULONG j = 0; j < count; j++) co_free(elems[j]);
        co_free(elems);
        return E_POINTER_;
    }
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_InitPropVariantFromBuffer(const void *buf, UINT cb, PROPVARIANT *ppropvar)
{
    PV pv = {};
    if (!try_write_pv(ppropvar, pv)) return E_POINTER_;
    if (cb > 0 && !buf) return E_INVALIDARG_;
    if (cb > 0 && !tt_mem_readable(buf, cb)) return E_POINTER_;
    BYTE *copy = (BYTE *)co_alloc(cb);
    if (!copy) { tt_set_last_nt_error((NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */); return E_OUTOFMEMORY_; }
    if (cb > 0 && !tt_peek_copy(copy, buf, cb)) { co_free(copy); return E_POINTER_; }
    pv.vt = VT_VECTOR | VT_UI1;
    pv.ca.cElems = cb;
    pv.ca.pElems = copy;
    if (!try_write_pv(ppropvar, pv)) { co_free(copy); return E_POINTER_; }
    return S_OK;
}

static WINAPI HRESULT tt_InitPropVariantFromGUIDAsString(const GUID *guid, PROPVARIANT *ppropvar)
{
    PV pv = {};
    if (!try_write_pv(ppropvar, pv)) return E_POINTER_;
    if (!guid) return E_FAIL_;
    GUID g = {};
    if (!try_read_guid(guid, &g)) return E_POINTER_;
    WCHAR *s = (WCHAR *)co_alloc(39 * sizeof(WCHAR));
    if (!s) return E_OUTOFMEMORY_;
    format_guid_w(g, s);
    pv.vt = VT_LPWSTR;
    pv.pwszVal = s;
    if (!try_write_pv(ppropvar, pv)) { co_free(s); return E_POINTER_; }
    return S_OK;
}

static WINAPI HRESULT tt_InitVariantFromGUIDAsString(const GUID *guid, void *pvar)
{
    VAR v = {};
    if (!pvar || !tt_poke_copy(pvar, &v, sizeof v)) return E_POINTER_;
    if (!guid) return E_FAIL_;
    GUID g = {};
    if (!try_read_guid(guid, &g)) return E_POINTER_;
    WCHAR gw[39];
    format_guid_w(g, gw);
    WCHAR *b = tt_alloc_bstr(gw, 38);
    if (!b) return E_OUTOFMEMORY_;
    v.vt = VT_BSTR;
    v.bstrVal = b;
    if (!tt_poke_copy(pvar, &v, sizeof v)) { tt_SysFreeString(b); return E_POINTER_; }
    tt_set_last_error(0);
    return S_OK;
}

static WINAPI HRESULT tt_InitVariantFromBuffer(const void *buf, UINT cb, void *pvar)
{
    VAR v = {};
    if (!pvar || !tt_poke_copy(pvar, &v, sizeof v)) return E_POINTER_;
    if (cb > 0 && (!buf || !tt_mem_readable(buf, cb))) return E_INVALIDARG_;
    void *psa = sa_create_vector(VT_UI1, 0, cb);
    if (!psa) { tt_set_last_nt_error((NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */); return E_OUTOFMEMORY_; }
    if (cb > 0) {
        void *data = nullptr;
        HRESULT hr = sa_access(psa, &data);
        if (hr < 0) { sa_destroy(psa); return hr; }
        if (!tt_peek_copy(data, buf, cb)) { sa_unaccess(psa); sa_destroy(psa); return E_INVALIDARG_; }
        hr = sa_unaccess(psa);
        if (hr < 0) { sa_destroy(psa); return hr; }
    }
    v.vt = (USHORT)(VT_ARRAY | VT_UI1);
    v.byref = psa;
    if (!tt_poke_copy(pvar, &v, sizeof v)) { sa_destroy(psa); return E_POINTER_; }
    tt_set_last_error(0);
    return S_OK;
}

static WINAPI HRESULT tt_InitVariantFromFileTime(const FILETIME_ps *pft, void *pvar)
{
    VAR v = {};
    if (!pvar || !tt_poke_copy(pvar, &v, sizeof v)) return E_POINTER_;
    if (!pft) return E_INVALIDARG_;
    FILETIME_ps ft = {};
    if (!tt_peek_copy(&ft, pft, sizeof ft)) return E_POINTER_;
    double date = 0.0;
    if (!ft_to_date(&ft, &date)) return E_INVALIDARG_;
    v.vt = VT_DATE;
    v.dblVal = date;
    return tt_poke_copy(pvar, &v, sizeof v) ? S_OK : E_POINTER_;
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
            std::u16string s2;
            if (!tt_peek_guest_wstr(v2.pwszVal, s2) || !parse_guid_any((const WCHAR *)s2.c_str(), &g2)) return -1;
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
        if (m && v1.ca.pElems && v2.ca.pElems) {
            BYTE b1[256], b2[256];
            for (ULONG off = 0; off < m; ) {
                ULONG chunk = (m - off > (ULONG)sizeof b1) ? (ULONG)sizeof b1 : (m - off);
                bool ok1 = tt_peek_copy(b1, (const BYTE *)v1.ca.pElems + off, chunk);
                bool ok2 = tt_peek_copy(b2, (const BYTE *)v2.ca.pElems + off, chunk);
                if (!ok1 || !ok2) return ok1 == ok2 ? 0 : (ok1 ? 1 : -1);
                int r = memcmp(b1, b2, chunk);
                if (r) return r < 0 ? -1 : 1;
                off += chunk;
            }
        }
        return n1 < n2 ? -1 : (n1 > n2 ? 1 : 0);
    }

    /* String vectors */
    if (v1.vt == (VT_VECTOR | VT_LPWSTR) && v2.vt == (VT_VECTOR | VT_LPWSTR)) {
        ULONG n1 = v1.ca.cElems, n2 = v2.ca.cElems;
        ULONG m = n1 < n2 ? n1 : n2;
        WCHAR *const *a1 = (WCHAR *const *)v1.ca.pElems;
        WCHAR *const *a2 = (WCHAR *const *)v2.ca.pElems;
        for (ULONG i = 0; i < m; i++) {
            const WCHAR *p1_s = nullptr, *p2_s = nullptr;
            if (a1 && !tt_peek_copy(&p1_s, a1 + i, sizeof(p1_s))) return -1;
            if (a2 && !tt_peek_copy(&p2_s, a2 + i, sizeof(p2_s))) return -1;
            std::u16string s1, s2;
            if (p1_s && !tt_peek_guest_wstr(p1_s, s1)) return -1;
            if (p2_s && !tt_peek_guest_wstr(p2_s, s2)) return -1;
            int r = cmp_wstr_flags((const WCHAR *)s1.c_str(), (const WCHAR *)s2.c_str(), flags);
            if (r) return r;
        }
        return n1 < n2 ? -1 : (n1 > n2 ? 1 : 0);
    }

    /* Numeric (and numeric vs string conversion) */
    NumVal n1 = pv_as_num(v1), n2 = pv_as_num(v2);
    if (n1.kind != NumKind::None) {
        if (n2.kind != NumKind::None) {
            /* Windows coerces rhs to lhs's type first; out-of-range rhs fails conversion -> -1 */
            auto fits_vt = [](USHORT dst_vt, const NumVal &n) -> bool {
                auto in_s = [&](int64_t lo, int64_t hi) {
                    if (n.kind == NumKind::Signed) return n.s >= lo && n.s <= hi;
                    if (n.kind == NumKind::Unsigned) return n.u <= (uint64_t)hi;
                    return n.d >= (double)lo && n.d <= (double)hi;
                };
                auto in_u = [&](uint64_t hi) {
                    if (n.kind == NumKind::Signed) return n.s >= 0 && (uint64_t)n.s <= hi;
                    if (n.kind == NumKind::Unsigned) return n.u <= hi;
                    return n.d >= 0.0 && n.d <= (double)hi;
                };
                switch (dst_vt) {
                case VT_I1: return in_s(-128, 127);
                case VT_I2: return in_s(-32768, 32767);
                case VT_I4: case VT_INT: return in_s(-2147483648LL, 2147483647LL);
                case VT_I8:
                    if (n.kind == NumKind::Signed) return true;
                    if (n.kind == NumKind::Unsigned) return n.u <= (uint64_t)INT64_MAX;
                    return n.d >= -9223372036854775808.0 && n.d < 9223372036854775808.0;
                case VT_UI1: return in_u(0xFFu);
                case VT_UI2: return in_u(0xFFFFu);
                case VT_UI4: case VT_UINT: return in_u(0xFFFFFFFFu);
                case VT_UI8:
                    if (n.kind == NumKind::Signed) return n.s >= 0;
                    if (n.kind == NumKind::Unsigned) return true;
                    return n.d >= 0.0 && n.d < 18446744073709551616.0;
                default: return true;
                }
            };
            if (!fits_vt(v1.vt, n2)) return -1;
            return cmp_num(n1, n2);
        }
        if (v2.vt == VT_LPWSTR || v2.vt == VT_BSTR) {
            NumVal parsed;
            if (parse_wstr_num(v2.pwszVal, n1.kind, &parsed)) return cmp_num(n1, parsed);
            return (int)v1.vt - (int)v2.vt;
        } else if (v2.vt == VT_LPSTR && v2.pszVal) {
            std::string s2;
            if (!tt_peek_guest_astr(v2.pszVal, s2)) return (int)v1.vt - (int)v2.vt;
            WCHAR *w = tt_u2w(s2.c_str(), -1);
            NumVal parsed;
            bool ok = w && parse_wstr_num(w, n1.kind, &parsed);
            free(w);
            if (ok) return cmp_num(n1, parsed);
            return (int)v1.vt - (int)v2.vt;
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
    if (v1.vt == VT_INT || v1.vt == VT_UINT || v2.vt == VT_INT || v2.vt == VT_UINT) return 0;
    if ((v1.vt == VT_I1 || v2.vt == VT_I1) && v1.vt != v2.vt) return 0;

    NumVal n1 = var_as_num(v1), n2 = var_as_num(v2);
    if (n1.kind != NumKind::None && n2.kind != NumKind::None) return cmp_num(n1, n2);

    if (v1.vt == VT_BSTR && v2.vt == VT_BSTR) {
        std::u16string a, b;
        if (v1.bstrVal && !tt_peek_guest_wstr(v1.bstrVal, a)) return 0;
        if (v2.bstrVal && !tt_peek_guest_wstr(v2.bstrVal, b)) return 0;
        return wcscmp_w((const WCHAR *)a.c_str(), (const WCHAR *)b.c_str());
    }

    return 0;
}

static WINAPI TT_NOSP HRESULT tt_PSGetPropertyKeyFromName(const WCHAR *name, PROPERTYKEY *pkey)
{
    if (!pkey) return E_POINTER_;
    if (!name) return tt_com_apartment() < 0 ? (HRESULT)0x800401F0 /* CO_E_NOTINITIALIZED */ : E_POINTER_;
    if (!tt_mem_writable(pkey, sizeof(*pkey)) || !tt_poke_zero(pkey, sizeof(*pkey))) return E_POINTER_;
    if (tt_com_apartment() < 0) return (HRESULT)0x800401F0 /* CO_E_NOTINITIALIZED */;
    uint16_t c0 = 0;
    if (!tt_peek_u16(name, &c0)) return E_POINTER_;
    for (const auto &e : k_sys_props) {
        const WCHAR *a = (const WCHAR *)e.name;
        if (a[0] != c0) continue;
        size_t i = 0;
        bool eq = true;
        for (;;) {
            uint16_t gc = 0;
            if (!tt_peek_u16(name + i, &gc)) return E_POINTER_;
            if (a[i] != gc) { eq = false; break; }
            if (!gc) break;
            i++;
        }
        if (eq) /* Windows: canonical names are case-sensitive */
            return tt_poke_copy(pkey, &e.key, sizeof(PROPERTYKEY)) ? S_OK : E_POINTER_;
    }
    return TYPE_E_ELEMENTNOTFOUND_;
}

static WINAPI HRESULT tt_PSGetNameFromPropertyKey(const PROPERTYKEY *pkey, WCHAR **name)
{
    if (!tt::com_clear(name)) return E_POINTER_;
    if (!pkey || !tt_mem_readable(pkey, sizeof(*pkey))) return E_INVALIDARG_;
    if (tt_com_apartment() < 0) return (HRESULT)0x800401F0 /* CO_E_NOTINITIALIZED */;
    PROPERTYKEY k = read_pkey(pkey);
    for (const auto &e : k_sys_props) {
        if (e.key == k) {
            WCHAR *dup = tt_co_wcsdup((const WCHAR *)e.name);
            if (!dup) return E_OUTOFMEMORY_;
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(name), dup)) {
                co_free(dup);
                return E_POINTER_;
            }
            return S_OK;
        }
    }
    return TYPE_E_ELEMENTNOTFOUND_;
}

static WINAPI HRESULT tt_PSStringFromPropertyKey(const PROPERTYKEY *pkey, WCHAR *psz, UINT cch)
{
    if (!psz) return E_POINTER_;
    if (cch <= 40 /* GUIDSTRING_MAX + 1 */) return HRESULT_INSUFFICIENT_BUFFER_;
    if (!pkey) {
        WCHAR z = 0;
        if (!tt_probe_poke_copy(psz, &z, sizeof z)) return E_POINTER_;
        return HRESULT_INSUFFICIENT_BUFFER_;
    }
    if (!tt_mem_readable(pkey, sizeof(*pkey))) return E_INVALIDARG_;
    PROPERTYKEY k = read_pkey(pkey);
    WCHAR gw[39];
    format_guid_w(k.fmtid, gw);
    char pid_s[16];
    int pid_n = snprintf(pid_s, sizeof pid_s, "%u", (unsigned)k.pid);
    if (pid_n <= 0 || pid_n >= (int)sizeof(pid_s)) return E_FAIL_;
    UINT total = 38 + 1 + (UINT)pid_n;   /* "{...} <pid>" */
    UINT write_cch = (cch < total + 1) ? cch : (total + 1);
    if (!tt_mem_writable(psz, (size_t)write_cch * sizeof(WCHAR))) return E_POINTER_;
    WCHAR out_buf[64] = {};
    if (cch < total + 1) {
        memcpy(out_buf, gw, 38 * sizeof(WCHAR));
        out_buf[38] = ' ';
        out_buf[39] = 0;
        for (UINT i = 0; i < cch - 40 && i + 1 < (UINT)pid_n; i++)
            out_buf[40 + i] = (WCHAR)(unsigned char)pid_s[pid_n - 2 - (int)i];
        out_buf[0] = 0;
        if (!tt_probe_poke_copy(psz, out_buf, (size_t)write_cch * sizeof(WCHAR))) return E_POINTER_;
        return HRESULT_INSUFFICIENT_BUFFER_;
    }
    memcpy(out_buf, gw, 38 * sizeof(WCHAR));
    out_buf[38] = ' ';
    for (int i = 0; i <= pid_n; i++) out_buf[39 + i] = (WCHAR)(unsigned char)pid_s[i];
    return tt_probe_poke_copy(psz, out_buf, (size_t)(total + 1) * sizeof(WCHAR)) ? S_OK : E_POINTER_;
}

static WINAPI HRESULT tt_PSPropertyKeyFromString(const WCHAR *psz, PROPERTYKEY *pkey)
{
    if (!psz || !pkey || !tt_mem_writable(pkey, sizeof(*pkey))) return E_POINTER_;
    PROPERTYKEY k = {};
    if (!tt_probe_poke_copy(pkey, &k, sizeof k)) return E_POINTER_;
    std::u16string s;
    if (!ps_read_wstr_unbounded(psz, s)) return E_INVALIDARG_;
    const WCHAR *str = (const WCHAR *)s.c_str();
    const size_t slen = s.size();
    /* Incremental GUID parse: Windows writes each completed field into pkey->fmtid even on failure */
    uint32_t tmp = 0;
    if (slen < 1 || str[0] != '{') return E_INVALIDARG_;
    if (slen < 9 || !parse_hex_u32(str + 1, 8, &tmp)) return E_INVALIDARG_;
    k.fmtid.d1 = tmp;
    if (slen < 15 || str[9] != '-' || !parse_hex_u32(str + 10, 4, &tmp) || str[14] != '-') { (void)tt_probe_poke_copy(pkey, &k, sizeof k); return E_INVALIDARG_; }
    k.fmtid.d2 = (WORD)tmp;
    if (slen < 20 || !parse_hex_u32(str + 15, 4, &tmp) || str[19] != '-') { (void)tt_probe_poke_copy(pkey, &k, sizeof k); return E_INVALIDARG_; }
    k.fmtid.d3 = (WORD)tmp;
    if (slen < 22 || !parse_hex_u32(str + 20, 2, &tmp)) { (void)tt_probe_poke_copy(pkey, &k, sizeof k); return E_INVALIDARG_; }
    k.fmtid.d4[0] = (BYTE)tmp;
    if (slen < 25 || !parse_hex_u32(str + 22, 2, &tmp) || str[24] != '-') { (void)tt_probe_poke_copy(pkey, &k, sizeof k); return E_INVALIDARG_; }
    k.fmtid.d4[1] = (BYTE)tmp;
    for (int i = 0; i < 5; i++) {
        if (slen < (size_t)(27 + i * 2) || !parse_hex_u32(str + 25 + i * 2, 2, &tmp)) { (void)tt_probe_poke_copy(pkey, &k, sizeof k); return E_INVALIDARG_; }
        k.fmtid.d4[2 + i] = (BYTE)tmp;
    }
    if (slen < 38 || !parse_hex_u32(str + 35, 2, &tmp) || str[37] != '}') { (void)tt_probe_poke_copy(pkey, &k, sizeof k); return E_INVALIDARG_; }
    k.fmtid.d4[7] = (BYTE)tmp;

    const WCHAR *p = str + 38;
    while (*p == ' ') p++;
    if (!*p) { (void)tt_probe_poke_copy(pkey, &k, sizeof k); return E_INVALIDARG_; }

    bool has_minus = false;
    if (*p == ',') {
        p++;
        while (*p == ' ') p++;
        if (*p == '-') { has_minus = true; p++; }
    } else if (*p == '-') {
        p++;
        while (*p == ' ') p++;
        if (*p == '-') { has_minus = true; p++; }
    }
    DWORD pid = 0;
    while (*p >= '0' && *p <= '9') {
        pid = pid * 10u + (DWORD)(*p - '0');
        p++;
    }
    if (has_minus) pid = 0u - pid;
    k.pid = pid;
    return tt_probe_poke_copy(pkey, &k, sizeof k) ? S_OK : E_POINTER_;
}

static WINAPI HRESULT tt_PropVariantToGUID(const PROPVARIANT *ppropvar, GUID *guid)
{
    if (!ppropvar || !guid) return E_INVALIDARG_;
    GUID g = {};
    if (!tt_poke_copy(guid, &g, sizeof g)) return E_POINTER_;
    PV v = {};
    if (!try_read_pv(ppropvar, &v)) return E_POINTER_;
    if (v.vt == VT_EMPTY || v.vt == VT_NULL) return S_OK;
    if (v.vt == VT_CLSID) {
        if (!v.puuid || !try_read_guid(v.puuid, &g)) return E_INVALIDARG_;
        return tt_poke_copy(guid, &g, sizeof g) ? S_OK : E_POINTER_;
    }
    if (v.vt == (VT_VECTOR | VT_UI1) || v.vt == VT_BLOB) {
        if (v.ca.cElems != sizeof(GUID) || !v.ca.pElems || !tt_peek_copy(&g, v.ca.pElems, sizeof g)) return E_INVALIDARG_;
        return tt_poke_copy(guid, &g, sizeof g) ? S_OK : E_POINTER_;
    }
    if (v.vt == (VT_ARRAY | VT_UI1) && v.punkVal && sa_get_dim(v.punkVal) == 1 && sa_get_elemsize(v.punkVal) == 1) {
        LONG lb = 0, ub = -1;
        if (sa_get_lbound(v.punkVal, 1, &lb) >= 0 && sa_get_ubound(v.punkVal, 1, &ub) >= 0 &&
            ((int64_t)ub - (int64_t)lb + 1) == (int64_t)sizeof(GUID)) {
            void *data = nullptr;
            if (sa_access(v.punkVal, &data) >= 0) {
                bool ok = data && tt_peek_copy(&g, data, sizeof g);
                sa_unaccess(v.punkVal);
                if (ok) return tt_poke_copy(guid, &g, sizeof g) ? S_OK : E_POINTER_;
            }
        }
        return E_INVALIDARG_;
    }
    if ((v.vt == VT_LPWSTR || v.vt == VT_BSTR) && v.pwszVal) {
        size_t slen = 0;
        if (!tt_safe_cwcsnlen(v.pwszVal, 39, &slen) || slen != 38) return E_INVALIDARG_;
        WCHAR tmp[39];
        if (!tt_peek_copy(tmp, v.pwszVal, sizeof tmp) || !parse_braced_guid(tmp, &g) || tmp[38] != 0) return E_INVALIDARG_;
        return tt_poke_copy(guid, &g, sizeof g) ? S_OK : E_POINTER_;
    }
    if (v.vt == VT_LPSTR && v.pszVal) {
        std::string snap;
        if (tt_peek_cstr_u8(v.pszVal, snap, 64, false) != TT_PROBE_STR_OK) return E_INVALIDARG_;
        WCHAR *w = tt_u2w(snap.c_str(), (int)snap.size());
        bool ok = w && tt_wcslen(w) == 38 && parse_braced_guid(w, &g);
        free(w);
        if (!ok) return E_INVALIDARG_;
        return tt_poke_copy(guid, &g, sizeof g) ? S_OK : E_POINTER_;
    }
    return E_INVALIDARG_;
}

static WINAPI HRESULT tt_PropVariantToString(const PROPVARIANT *ppropvar, WCHAR *psz, UINT cch)
{
    if (!psz) return E_INVALIDARG_;
    if (tt_mem_writable(psz, sizeof(WCHAR))) { WCHAR z = 0; tt_poke_copy(psz, &z, sizeof z); }
    if (!cch) return E_INVALIDARG_;
    if (!ppropvar) return E_INVALIDARG_;
    PV v = {};
    if (!try_read_pv(ppropvar, &v)) return E_POINTER_;
    if (v.vt == VT_EMPTY || v.vt == VT_NULL) return S_OK;
    bool ok = false;
    std::u16string s = pv_to_u16(v, &ok);
    if (!ok) return DISP_E_TYPEMISMATCH_;
    if (s.size() + 1 <= cch) {
        size_t bytes = (s.size() + 1) * sizeof(WCHAR);
        if (!tt_mem_writable(psz, bytes)) return E_POINTER_;
        return tt_poke_copy(psz, s.c_str(), bytes) ? S_OK : E_POINTER_;
    }
    size_t full_bytes = 0;
    if (!tt::checked_mul((size_t)cch, sizeof(WCHAR), &full_bytes) || !tt_mem_writable(psz, full_bytes)) return E_POINTER_;
    if (cch > 1 && !tt_poke_copy(psz, s.c_str(), (cch - 1) * sizeof(WCHAR))) return E_POINTER_;
    WCHAR z = 0;
    if (!tt_poke_copy(psz + cch - 1, &z, sizeof z)) return E_POINTER_;
    return HRESULT_INSUFFICIENT_BUFFER_;
}

static WINAPI __attribute__((noinline)) HRESULT tt_PropVariantToStringAlloc(const PROPVARIANT *ppropvar, WCHAR **ppszOut)
{
    if (!tt::com_clear(ppszOut)) return E_POINTER_;
    if (!ppropvar) return E_INVALIDARG_;
    PV v = {};
    if (!try_read_pv(ppropvar, &v)) return E_POINTER_;
    if (v.vt == VT_EMPTY || v.vt == VT_NULL) {
        WCHAR *dup = tt_co_wcsdup((const WCHAR *)u"");
        if (!dup) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszOut), dup)) { co_free(dup); return E_POINTER_; }
        return S_OK;
    }
    bool ok = false;
    std::u16string s = pv_to_u16(v, &ok);
    if (!ok) return DISP_E_TYPEMISMATCH_;
    WCHAR *dup = tt_co_wcsdup((const WCHAR *)s.c_str());
    if (!dup) return E_OUTOFMEMORY_;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszOut), dup)) { co_free(dup); return E_POINTER_; }
    return S_OK;
}

static const WCHAR *guest_empty_wstr()
{
    static WCHAR *g_empty = nullptr;
    WCHAR *p = __atomic_load_n(&g_empty, __ATOMIC_ACQUIRE);
    if (__builtin_expect(p != nullptr, 1)) return p;
    WCHAR *n = static_cast<WCHAR *>(tt_heap_alloc(sizeof(WCHAR), true));
    if (!n) return nullptr;
    WCHAR *exp = nullptr;
    if (!__atomic_compare_exchange_n(&g_empty, &exp, n, false, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) {
        tt_heap_free(n);
        return exp;
    }
    return n;
}

static WINAPI const WCHAR *tt_PropVariantToStringWithDefault(const PROPVARIANT *ppropvar, const WCHAR *pszDefault)
{
    PV v = {};
    if (!try_read_pv(ppropvar, &v)) return pszDefault;
    if ((v.vt == VT_LPWSTR || v.vt == VT_BSTR) && v.pwszVal) return v.pwszVal;
    if (v.vt == VT_BSTR && !v.pwszVal) {
        const WCHAR *e = guest_empty_wstr();
        return e ? e : pszDefault;
    }
    return pszDefault;
}

static WINAPI HRESULT tt_PropVariantToBuffer(const PROPVARIANT *ppropvar, void *pv, UINT cb)
{
    if (!ppropvar || (!pv && cb)) return E_INVALIDARG_;
    PV v = {};
    if (!try_read_pv(ppropvar, &v)) return E_POINTER_;
    if (v.vt == (VT_ARRAY | VT_UI1)) {
        void *psa = v.punkVal;
        if (!psa || sa_get_dim(psa) != 1 || sa_get_elemsize(psa) != 1) return E_INVALIDARG_;
        LONG lb = 0, ub = -1;
        if (sa_get_lbound(psa, 1, &lb) < 0 || sa_get_ubound(psa, 1, &ub) < 0) return E_FAIL_;
        int64_t diff = (int64_t)ub - (int64_t)lb + 1;
        if (diff < (int64_t)cb) return E_FAIL_;
        if (cb > 0) {
            void *data = nullptr;
            HRESULT hr = sa_access(psa, &data);
            if (hr < 0) return hr;
            if (!data) { sa_unaccess(psa); return E_FAIL_; }
            bool ok = tt_copy_guest(pv, data, cb);
            sa_unaccess(psa);
            if (!ok) return E_POINTER_;
        }
        return S_OK;
    }
    if (v.vt != (VT_VECTOR | VT_UI1) && v.vt != VT_BLOB) return E_INVALIDARG_;
    if (v.ca.cElems < cb) return E_FAIL_;
    if (cb > 0) {
        if (!v.ca.pElems || !tt_mem_readable(v.ca.pElems, cb)) return E_FAIL_;
        if (!tt_copy_guest(pv, v.ca.pElems, cb)) return E_POINTER_;
    }
    return S_OK;
}

static WINAPI ULONG tt_PropVariantGetElementCount(const PROPVARIANT *ppropvar)
{
    PV v = {};
    if (!try_read_pv(ppropvar, &v)) return 0;
    if (v.vt == VT_EMPTY || v.vt == VT_NULL) return 0;
    if (v.vt & VT_VECTOR) return v.ca.cElems;
    if ((v.vt & (VT_ARRAY | VT_BYREF)) == VT_ARRAY) {   /* VT_BYREF: a SAFEARRAY **, not one (L1) */
        void *psa = v.punkVal;
        if (!psa || sa_get_dim(psa) != 1) return 0;
        LONG lb = 0, ub = -1;
        if (sa_get_lbound(psa, 1, &lb) < 0 || sa_get_ubound(psa, 1, &ub) < 0 || ub < lb) return 0;
        return (ULONG)((int64_t)ub - (int64_t)lb + 1);
    }
    return 1;
}

static WINAPI HRESULT tt_PropVariantGetStringElem(const PROPVARIANT *ppropvar, ULONG idx, WCHAR **ppszVal)
{
    if (!tt::com_clear(ppszVal)) return E_POINTER_;
    if (!ppropvar) return E_INVALIDARG_;
    PV v = {};
    if (!try_read_pv(ppropvar, &v)) return E_POINTER_;
    if (v.vt == (VT_VECTOR | VT_LPWSTR) || v.vt == (VT_VECTOR | VT_BSTR)) {
        if (idx >= v.ca.cElems || !v.ca.pElems) return E_INVALIDARG_;
        const WCHAR *s = nullptr;
        if (!tt_peek_copy(&s, (WCHAR *const *)v.ca.pElems + idx, sizeof s)) return E_POINTER_;
        size_t slen = 0;
        if (s && !tt_safe_cwcsnlen(s, 32u * 1024u * 1024u, &slen)) return E_POINTER_;
        WCHAR *dup = tt_co_wcsdup(s ? s : (const WCHAR *)u"");
        if (!dup) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszVal), dup)) { co_free(dup); return E_POINTER_; }
        return S_OK;
    }
    if (v.vt == (VT_ARRAY | VT_BSTR)) {
        void *psa = v.punkVal;
        if (!psa || sa_get_dim(psa) != 1 || sa_get_elemsize(psa) != sizeof(WCHAR *)) return E_INVALIDARG_;
        LONG lb = 0, ub = -1;
        if (sa_get_lbound(psa, 1, &lb) < 0 || sa_get_ubound(psa, 1, &ub) < 0) return E_INVALIDARG_;
        uint64_t count = (ub >= lb) ? (uint64_t)((int64_t)ub - (int64_t)lb + 1) : 0;
        if ((uint64_t)idx >= count) return E_INVALIDARG_;
        /* Windows checks idx < count first, then passes idx to SafeArrayGetElement (DISP_E_BADINDEX if < lbound) */
        if ((int64_t)idx < (int64_t)lb || (int64_t)idx > (int64_t)ub) return (HRESULT)0x8002000B; /* DISP_E_BADINDEX */
        void *data = nullptr;
        if (sa_access(psa, &data) < 0) return E_INVALIDARG_;
        if (!data) { sa_unaccess(psa); return E_INVALIDARG_; }   /* the access still locked it (M1) */
        const WCHAR *s = nullptr;
        size_t slen = 0;
        bool ok = tt_peek_copy(&s, (WCHAR *const *)data + (size_t)((int64_t)idx - (int64_t)lb), sizeof s) &&
                  (!s || tt_safe_cwcsnlen(s, 32u * 1024u * 1024u, &slen));
        WCHAR *dup = ok ? tt_co_wcsdup(s ? s : (const WCHAR *)u"") : nullptr;
        sa_unaccess(psa);
        if (!ok) return E_POINTER_;
        if (!dup) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszVal), dup)) { co_free(dup); return E_POINTER_; }
        return S_OK;
    }
    if (idx != 0) return E_INVALIDARG_;
    if (v.vt == VT_LPWSTR || v.vt == VT_BSTR) {
        size_t slen = 0;
        if (v.pwszVal && !tt_safe_cwcsnlen(v.pwszVal, 32u * 1024u * 1024u, &slen)) return E_POINTER_;
        WCHAR *dup = tt_co_wcsdup(v.pwszVal ? v.pwszVal : (const WCHAR *)u"");
        if (!dup) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszVal), dup)) { co_free(dup); return E_POINTER_; }
        return S_OK;
    }
    return E_INVALIDARG_;
}

static WINAPI HRESULT tt_PropVariantToStringVectorAlloc(const PROPVARIANT *ppropvar, WCHAR ***prgsz, ULONG *pcElem)
{
    if (!prgsz || !pcElem || !tt_mem_writable(prgsz, sizeof(*prgsz)) || !tt_mem_writable(pcElem, sizeof(*pcElem)) ||
        !tt::com_clear(prgsz) || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcElem), 0u))
        return E_POINTER_;
    if (!ppropvar) return E_INVALIDARG_;
    PV v = {};
    if (!try_read_pv(ppropvar, &v)) return E_POINTER_;
    auto publish = [&](WCHAR **arr, ULONG n) -> HRESULT {
        if (!tt_mem_writable(pcElem, sizeof(*pcElem)) || !tt::com_poke_ptr_ms(reinterpret_cast<void **>(prgsz), arr)) {
            for (ULONG j = 0; j < n; j++) co_free(arr[j]);
            co_free(arr);
            return E_POINTER_;
        }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcElem), n)) {
            (void)tt::com_clear(prgsz);
            for (ULONG j = 0; j < n; j++) co_free(arr[j]);
            co_free(arr);
            return E_POINTER_;
        }
        return S_OK;
    };
    if (v.vt == (VT_VECTOR | VT_LPWSTR) || v.vt == (VT_VECTOR | VT_BSTR)) {
        ULONG n = v.ca.cElems;
        if (n == 0) return S_OK;
        if (!v.ca.pElems) return E_INVALIDARG_;
        if (n > (SIZE_MAX / sizeof(WCHAR *))) return E_OUTOFMEMORY_;
        if (!tt_mem_readable(v.ca.pElems, (size_t)n * sizeof(WCHAR *))) return E_POINTER_;
        WCHAR **arr = (WCHAR **)co_alloc((size_t)n * sizeof(WCHAR *));
        if (!arr) return E_OUTOFMEMORY_;
        WCHAR *const *src = (WCHAR *const *)v.ca.pElems;
        for (ULONG i = 0; i < n; i++) {
            const WCHAR *s = nullptr;
            size_t slen = 0;
            if (!tt_peek_copy(&s, src + i, sizeof s) || (s && !tt_safe_cwcsnlen(s, 32u * 1024u * 1024u, &slen))) {
                for (ULONG j = 0; j < i; j++) co_free(arr[j]);
                co_free(arr);
                return E_POINTER_;
            }
            arr[i] = tt_co_wcsdup(s ? s : (const WCHAR *)u"");
            if (!arr[i]) {
                for (ULONG j = 0; j < i; j++) co_free(arr[j]);
                co_free(arr);
                return E_OUTOFMEMORY_;
            }
        }
        return publish(arr, n);
    }
    if (v.vt == (VT_ARRAY | VT_BSTR)) {
        void *psa = v.punkVal;
        if (!psa || sa_get_dim(psa) != 1 || sa_get_elemsize(psa) != sizeof(WCHAR *)) return E_INVALIDARG_;
        LONG lb = 0, ub = -1;
        if (sa_get_lbound(psa, 1, &lb) < 0 || sa_get_ubound(psa, 1, &ub) < 0) return E_INVALIDARG_;
        if (ub < lb) return S_OK;
        if (lb) return (HRESULT)0x8002000B;   /* DISP_E_BADINDEX: Windows reads from index 0 whatever the lower bound is */
        uint64_t cnt = (uint64_t)((int64_t)ub - (int64_t)lb + 1);
        if (cnt > UINT32_MAX || cnt > (SIZE_MAX / sizeof(WCHAR *))) return E_OUTOFMEMORY_;
        ULONG n = (ULONG)cnt;
        void *data = nullptr;
        if (sa_access(psa, &data) < 0) return E_INVALIDARG_;
        if (!data) { sa_unaccess(psa); return E_INVALIDARG_; }   /* the access still locked it (M1) */
        WCHAR **arr = (WCHAR **)co_alloc((size_t)n * sizeof(WCHAR *));
        if (!arr) { sa_unaccess(psa); return E_OUTOFMEMORY_; }
        WCHAR *const *src = (WCHAR *const *)data;
        for (ULONG i = 0; i < n; i++) {
            const WCHAR *s = nullptr;
            size_t slen = 0;
            if (!tt_peek_copy(&s, src + i, sizeof s) || (s && !tt_safe_cwcsnlen(s, 32u * 1024u * 1024u, &slen))) {
                for (ULONG j = 0; j < i; j++) co_free(arr[j]);
                co_free(arr);
                sa_unaccess(psa);
                return E_POINTER_;
            }
            arr[i] = tt_co_wcsdup(s ? s : (const WCHAR *)u"");
            if (!arr[i]) {
                for (ULONG j = 0; j < i; j++) co_free(arr[j]);
                co_free(arr);
                sa_unaccess(psa);
                return E_OUTOFMEMORY_;
            }
        }
        sa_unaccess(psa);
        return publish(arr, n);
    }
    if (v.vt == VT_LPWSTR || v.vt == VT_BSTR) {
        size_t slen = 0;
        if (v.pwszVal && !tt_safe_cwcsnlen(v.pwszVal, 32u * 1024u * 1024u, &slen)) return E_POINTER_;
        WCHAR **arr = (WCHAR **)co_alloc(sizeof(WCHAR *));
        if (!arr) return E_OUTOFMEMORY_;
        arr[0] = tt_co_wcsdup(v.pwszVal ? v.pwszVal : (const WCHAR *)u"");
        if (!arr[0]) { co_free(arr); return E_OUTOFMEMORY_; }
        return publish(arr, 1);
    }
    return DISP_E_TYPEMISMATCH_;
}

static WINAPI HRESULT tt_PropVariantToStringVector(const PROPVARIANT *ppropvar, WCHAR **prgsz, ULONG crgsz, ULONG *pcElem)
{
    if (!pcElem || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcElem), 0u)) return E_POINTER_;
    if (!ppropvar || (!prgsz && crgsz)) return E_INVALIDARG_;
    PV v = {};
    if (!try_read_pv(ppropvar, &v)) return E_POINTER_;
    auto free_staged = [](std::vector<WCHAR *> &staged) {
        for (WCHAR *p : staged) co_free(p);
    };
    auto commit_staged = [&](std::vector<WCHAR *> &staged) -> HRESULT {
        ULONG n = (ULONG)staged.size();
        size_t bytes = n * sizeof(WCHAR *);
        if (!tt_mem_writable(prgsz, bytes) || !tt_mem_writable(pcElem, sizeof(*pcElem)) ||
            !tt_probe_poke_copy(prgsz, staged.data(), bytes)) {
            free_staged(staged);
            return E_POINTER_;
        }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcElem), n)) {
            tt_poke_zero(prgsz, bytes);
            free_staged(staged);
            return E_POINTER_;
        }
        return S_OK;
    };
    if (v.vt == (VT_VECTOR | VT_LPWSTR) || v.vt == (VT_VECTOR | VT_BSTR)) {
        if (v.ca.cElems > 0 && !v.ca.pElems) return E_INVALIDARG_;
        ULONG n = v.ca.cElems < crgsz ? v.ca.cElems : crgsz;
        if (!n) return S_OK;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(WCHAR *), &bytes)) return E_OUTOFMEMORY_;
        if (!tt_mem_readable(v.ca.pElems, bytes) || !tt_mem_writable(prgsz, bytes))
            return E_POINTER_;
        std::vector<WCHAR *> staged;
        if (!tt::try_vec_grow(staged, n)) return E_OUTOFMEMORY_;
        WCHAR *const *src = (WCHAR *const *)v.ca.pElems;
        for (ULONG i = 0; i < n; i++) {
            const WCHAR *s = nullptr;
            size_t slen = 0;
            if (!tt_peek_copy(&s, src + i, sizeof s) || (s && !tt_safe_cwcsnlen(s, 32u * 1024u * 1024u, &slen))) {
                free_staged(staged);
                return E_POINTER_;
            }
            WCHAR *dup = tt_co_wcsdup(s ? s : (const WCHAR *)u"");
            if (!dup) {
                free_staged(staged);
                return E_OUTOFMEMORY_;
            }
            staged.push_back(dup);
        }
        return commit_staged(staged);
    }
    if (v.vt == (VT_ARRAY | VT_BSTR)) {
        void *psa = v.punkVal;
        if (!psa || sa_get_dim(psa) != 1 || sa_get_elemsize(psa) != sizeof(WCHAR *)) return E_INVALIDARG_;
        LONG lb = 0, ub = -1;
        if (sa_get_lbound(psa, 1, &lb) < 0 || sa_get_ubound(psa, 1, &ub) < 0) return E_INVALIDARG_;
        if (ub < lb) return S_OK;
        uint64_t cnt = (uint64_t)((int64_t)ub - (int64_t)lb + 1);
        ULONG n = cnt < crgsz ? (ULONG)cnt : crgsz;
        if (!n) return S_OK;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(WCHAR *), &bytes)) return E_OUTOFMEMORY_;
        if (!tt_mem_writable(prgsz, bytes)) return E_POINTER_;
        std::vector<WCHAR *> staged;
        if (!tt::try_vec_grow(staged, n)) return E_OUTOFMEMORY_;
        void *data = nullptr;
        if (sa_access(psa, &data) < 0) return E_INVALIDARG_;
        if (!data) { sa_unaccess(psa); return E_INVALIDARG_; }   /* the access still locked it (M1) */
        WCHAR *const *src = (WCHAR *const *)data;
        for (ULONG i = 0; i < n; i++) {
            const WCHAR *s = nullptr;
            size_t slen = 0;
            if (!tt_peek_copy(&s, src + i, sizeof s) || (s && !tt_safe_cwcsnlen(s, 32u * 1024u * 1024u, &slen))) {
                free_staged(staged);
                sa_unaccess(psa);
                return E_POINTER_;
            }
            WCHAR *dup = tt_co_wcsdup(s ? s : (const WCHAR *)u"");
            if (!dup) {
                free_staged(staged);
                sa_unaccess(psa);
                return E_OUTOFMEMORY_;
            }
            staged.push_back(dup);
        }
        sa_unaccess(psa);
        return commit_staged(staged);
    }
    if (v.vt == VT_LPWSTR || v.vt == VT_BSTR) {
        if (crgsz == 0) return S_OK;
        size_t slen = 0;
        if (v.pwszVal && !tt_safe_cwcsnlen(v.pwszVal, 32u * 1024u * 1024u, &slen)) return E_POINTER_;
        if (!tt_mem_writable(prgsz, sizeof(WCHAR *)) || !tt_mem_writable(pcElem, sizeof(*pcElem))) return E_POINTER_;
        WCHAR *dup = tt_co_wcsdup(v.pwszVal ? v.pwszVal : (const WCHAR *)u"");
        if (!dup) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(prgsz), dup)) { co_free(dup); return E_POINTER_; }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcElem), 1u)) {
            (void)tt::com_clear(prgsz);
            co_free(dup);
            return E_POINTER_;
        }
        return S_OK;
    }
    return DISP_E_TYPEMISMATCH_;
}

static WINAPI TT_NOSP HRESULT tt_PropVariantToInt16(const PROPVARIANT *p, SHORT *out)
{
    if (!p || !out) return E_INVALIDARG_;
    SHORT z = 0;
    if (!tt_mem_readable(p, sizeof(PV)) || !tt_poke_copy(out, &z, sizeof z)) return E_POINTER_;
    typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, LONGLONG *);
    static void *slot;
    auto to64 = (fn_t)tt_cached_builtin(&slot, "propsys", "PropVariantToInt64");
    LONGLONG v = 0;
    HRESULT hr = to64 ? to64(p, &v) : E_FAIL_;
    if (hr < 0) return hr;
    if (v < -32768LL || v > 32767LL) return HRESULT_ARITH_OVERFLOW_;
    SHORT sv = (SHORT)v;
    return tt_poke_copy(out, &sv, sizeof sv) ? S_OK : E_POINTER_;
}

static WINAPI TT_NOSP HRESULT tt_PropVariantToUInt16(const PROPVARIANT *p, USHORT *out)
{
    if (!p || !out) return E_INVALIDARG_;
    USHORT z = 0;
    if (!tt_mem_readable(p, sizeof(PV)) || !tt_poke_copy(out, &z, sizeof z)) return E_POINTER_;
    typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, ULONGLONG *);
    static void *slot;
    auto to64 = (fn_t)tt_cached_builtin(&slot, "propsys", "PropVariantToUInt64");
    ULONGLONG v = 0;
    HRESULT hr = to64 ? to64(p, &v) : E_FAIL_;
    if (hr < 0) return hr;
    if (v > 0xFFFFull) return HRESULT_ARITH_OVERFLOW_;
    USHORT uv = (USHORT)v;
    return tt_poke_copy(out, &uv, sizeof uv) ? S_OK : E_POINTER_;
}

static WINAPI TT_NOSP ULONG tt_PropVariantToUInt32WithDefault(const PROPVARIANT *p, ULONG ulDefault)
{
    PV pv = {};
    if (!try_read_pv(p, &pv)) return ulDefault;
    if (pv.vt == VT_EMPTY) return ulDefault;
    if (pv.vt == VT_NULL) return 0;
    typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, ULONG *);
    static void *slot;
    auto to32 = (fn_t)tt_cached_builtin(&slot, "propsys", "PropVariantToUInt32");
    ULONG v = 0;
    return (to32 && to32(p, &v) >= 0) ? v : ulDefault;
}

static WINAPI TT_NOSP HRESULT tt_PropVariantToFileTime(const PROPVARIANT *p, DWORD flags, void *ftOut)
{
    (void)flags;
    if (!p || !ftOut) return E_INVALIDARG_;
    PV v = {};
    if (!try_read_pv(p, &v)) return E_POINTER_;
    if (v.vt == VT_EMPTY || v.vt == VT_NULL) return E_INVALIDARG_;
    uint64_t zero = 0;
    if (!tt_poke_copy(ftOut, &zero, sizeof zero)) return E_POINTER_;
    if (v.vt == VT_FILETIME_) {
        return tt_poke_copy(ftOut, &v.uhVal, sizeof v.uhVal) ? S_OK : E_POINTER_;
    }
    if (v.vt == VT_DATE) {
        FILETIME_ps ft = {};
        if (!date_to_ft(v.dblVal, &ft)) return E_INVALIDARG_;
        return tt_poke_copy(ftOut, &ft, sizeof ft) ? S_OK : E_POINTER_;
    }
    return DISP_E_TYPEMISMATCH_;
}

static WINAPI HRESULT tt_PropVariantToBSTR(const PROPVARIANT *ppropvar, WCHAR **pbstrOut)
{
    if (!tt::com_clear(pbstrOut)) return E_POINTER_;
    if (!ppropvar) return E_INVALIDARG_;
    PV v = {};
    if (!try_read_pv(ppropvar, &v)) return E_POINTER_;
    if (v.vt == VT_EMPTY || v.vt == VT_NULL) {
        WCHAR *b = tt_alloc_bstr((const WCHAR *)u"", 0);
        if (!b) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pbstrOut), b)) { tt_SysFreeString(b); return E_POINTER_; }
        tt_set_last_error(0);
        return S_OK;
    }
    if (v.vt == VT_BSTR) {
        size_t slen = 0;
        if (v.pwszVal && !tt_safe_cwcsnlen(v.pwszVal, 32u * 1024u * 1024u, &slen)) return E_POINTER_;
        const WCHAR *s = v.pwszVal ? v.pwszVal : (const WCHAR *)u"";
        WCHAR *b = slen <= kMaxBstrChars ? tt_alloc_bstr(s, slen) : nullptr;
        if (!b) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pbstrOut), b)) { tt_SysFreeString(b); return E_POINTER_; }
        tt_set_last_error(0);
        return S_OK;
    }
    if (v.vt == VT_BOOL) {
        const WCHAR *s = v.boolVal ? (const WCHAR *)u"1" : (const WCHAR *)u"0";
        WCHAR *b = tt_alloc_bstr(s, 1);
        if (!b) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pbstrOut), b)) { tt_SysFreeString(b); return E_POINTER_; }
        tt_set_last_error(0);
        return S_OK;
    }
    bool ok = false;
    std::u16string s = pv_to_u16(v, &ok);
    if (!ok) return DISP_E_TYPEMISMATCH_;
    WCHAR *b = tt_alloc_bstr(s);
    if (!b) return E_OUTOFMEMORY_;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pbstrOut), b)) { tt_SysFreeString(b); return E_POINTER_; }
    tt_set_last_error(0);
    return S_OK;
}

static WINAPI HRESULT tt_PropVariantToUInt32Vector(const PROPVARIANT *ppropvar, ULONG *prgn, ULONG crgn, ULONG *pcElem)
{
    if (!pcElem || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcElem), 0u)) return E_POINTER_;
    if (!ppropvar || (!prgn && crgn)) return E_INVALIDARG_;
    PV v = {};
    if (!try_read_pv(ppropvar, &v)) return E_POINTER_;
    if (v.vt == (VT_VECTOR | VT_UI4)) {
        ULONG n = v.ca.cElems;
        if (n > 0 && !v.ca.pElems) return E_INVALIDARG_;
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(ULONG), &bytes)) return E_INVALIDARG_;
        if (n > crgn) return HRESULT_INSUFFICIENT_BUFFER_;
        if (n > 0 && (!tt_mem_writable(pcElem, sizeof(*pcElem)) || !tt_copy_guest(prgn, v.ca.pElems, bytes)))
            return E_POINTER_;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcElem), n) ? S_OK : E_POINTER_;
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
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(ULONG), &bytes)) return E_INVALIDARG_;
        if (n > crgn) return HRESULT_INSUFFICIENT_BUFFER_;
        if (n > 0) {
            if (!tt_mem_writable(prgn, bytes) || !tt_mem_writable(pcElem, sizeof(*pcElem))) return E_POINTER_;
            void *data = nullptr;
            hr = sa_access(psa, &data);
            if (hr < 0) return hr;
            if (!data) { sa_unaccess(psa); return E_INVALIDARG_; }
            bool ok = tt_copy_guest(prgn, data, bytes);
            sa_unaccess(psa);
            if (!ok) return E_POINTER_;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcElem), n) ? S_OK : E_POINTER_;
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

static WCHAR *lpstr_to_bstr(const char *s, size_t len)
{
    if (!s || len == 0) return tt_alloc_bstr((const WCHAR *)u"", 0);
    if (len > (size_t)INT_MAX) return nullptr;
    int need = tt_acp_to_utf16(s, (int)len, nullptr, 0);
    if (need < 0) return nullptr;
    if (need == 0) return tt_alloc_bstr((const WCHAR *)u"", 0);
    WCHAR *b = (size_t)need <= kMaxBstrChars ? tt_alloc_bstr(nullptr, (size_t)need) : nullptr;
    if (!b) return nullptr;
    int got = tt_acp_to_utf16(s, (int)len, b, need);
    if (got < 0) { tt_SysFreeString(b); return nullptr; }
    if (got != need) {
        WCHAR *b2 = tt_alloc_bstr(b, (size_t)got);
        tt_SysFreeString(b);
        return b2;
    }
    b[got] = 0;
    return b;
}

static WINAPI HRESULT tt_PropVariantToVariant(const PROPVARIANT *pPropVar, void *pVar)
{
    if (!pPropVar || !pVar || !tt_mem_readable(pPropVar, sizeof(PV)) || !tt_mem_writable(pVar, sizeof(VAR)))
        return E_INVALIDARG_;
    PV v = read_pv(pPropVar);
    VAR out = {};
    if (!tt_probe_poke_copy(pVar, &out, sizeof out)) return E_POINTER_;

    switch (v.vt) {
    case VT_EMPTY: case VT_NULL:
        out.vt = v.vt;
        return tt_probe_poke_copy(pVar, &out, sizeof out) ? S_OK : E_POINTER_;
    case VT_I1: case VT_UI1: case VT_I2: case VT_UI2:
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT:
    case VT_I8: case VT_UI8: case VT_R4: case VT_R8:
    case VT_CY: case VT_DATE: case VT_BOOL: case VT_ERROR:
        memcpy(&out, &v, sizeof out);
        return tt_probe_poke_copy(pVar, &out, sizeof out) ? S_OK : E_POINTER_;
    case VT_DECIMAL: {
        DEC dec = {};
        memcpy(&dec, &v, sizeof dec);
        return tt_probe_poke_copy(pVar, &dec, sizeof dec) ? S_OK : E_POINTER_;
    }
    case VT_BSTR: {
        UINT len = 0;
        if (!safe_read_bstr_len(v.pwszVal, len)) return E_INVALIDARG_;
        WCHAR *b = tt_alloc_bstr(v.pwszVal ? v.pwszVal : (const WCHAR *)u"", len);
        if (!b) return E_OUTOFMEMORY_;
        out.vt = VT_BSTR; out.bstrVal = b;
        if (!tt_probe_poke_copy(pVar, &out, sizeof out)) { tt_SysFreeString(b); return E_POINTER_; }
        return S_OK;
    }
    case VT_LPWSTR: {
        size_t len = 0;
        if (v.pwszVal && !tt_peek_len(v.pwszVal, &len)) return E_INVALIDARG_;
        if (len > (size_t)UINT_MAX) return E_OUTOFMEMORY_;
        const WCHAR *s = v.pwszVal ? v.pwszVal : (const WCHAR *)u"";
        WCHAR *b = len <= kMaxBstrChars ? tt_alloc_bstr(s, len) : nullptr;
        if (!b) return E_OUTOFMEMORY_;
        out.vt = VT_BSTR; out.bstrVal = b;
        if (!tt_probe_poke_copy(pVar, &out, sizeof out)) { tt_SysFreeString(b); return E_POINTER_; }
        return S_OK;
    }
    case VT_LPSTR: {
        size_t len = 0;
        if (v.pszVal && !tt_peek_len(v.pszVal, &len)) return E_INVALIDARG_;
        WCHAR *b = lpstr_to_bstr(v.pszVal, len);
        if (!b) return E_OUTOFMEMORY_;
        out.vt = VT_BSTR; out.bstrVal = b;
        if (!tt_probe_poke_copy(pVar, &out, sizeof out)) { tt_SysFreeString(b); return E_POINTER_; }
        return S_OK;
    }
    case VT_CLSID: {
        if (!v.puuid || !tt_mem_readable(v.puuid, sizeof(GUID))) return E_INVALIDARG_;
        HRESULT hr = tt_InitVariantFromGUIDAsString(v.puuid, pVar);
        return hr == S_OK ? (HRESULT)39 : hr;
    }
    case VT_FILETIME_: {
        FILETIME_ps ft = {};
        memcpy(&ft, &v.uhVal, sizeof ft);
        return tt_InitVariantFromFileTime(&ft, pVar);
    }
    case VT_UNKNOWN: case VT_DISPATCH:
        if (v.punkVal) {
            if (!tt_probe_com_slots(v.punkVal, { 1 }, false)) return E_INVALIDARG_;
            tt::AppCall app;
            static_cast<tt::IUnknown *>(v.punkVal)->AddRef();
        }
        out.vt = v.vt; out.byref = v.punkVal;
        if (!tt_probe_poke_copy(pVar, &out, sizeof out)) {
            if (v.punkVal) tt::com_release_safe(static_cast<tt::IUnknown *>(v.punkVal));
            return E_POINTER_;
        }
        return S_OK;
    case VT_BLOB:
        if (v.blob.cbSize > 0 && (!v.blob.pBlobData || !tt_mem_readable(v.blob.pBlobData, v.blob.cbSize)))
            return E_INVALIDARG_;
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
        if (!tt_probe_poke_copy(pVar, &out, sizeof out)) {
            if (psa_copy) sa_destroy(psa_copy);
            return E_POINTER_;
        }
        return S_OK;
    }

    if ((v.vt & (VT_ARRAY | VT_VECTOR | VT_BYREF)) == VT_VECTOR) {
        USHORT elem_vt = v.vt & VT_TYPEMASK;
        ULONG count = v.ca.cElems;
        if (count > 0 && !v.ca.pElems) return E_INVALIDARG_;
        size_t esz = scalar_elem_size(elem_vt);
        if (esz > 0) {
            size_t total_bytes = 0;
            if (count > 0 && (!tt::checked_mul((size_t)count, esz, &total_bytes) || !tt_mem_readable(v.ca.pElems, total_bytes)))
                return E_INVALIDARG_;
            void *psa = sa_create_vector(elem_vt, 0, count);
            if (!psa) return E_OUTOFMEMORY_;
            if (count > 0) {
                void *data = nullptr;
                HRESULT hr = sa_access(psa, &data);
                if (hr < 0) { sa_destroy(psa); return hr; }
                memcpy(data, v.ca.pElems, total_bytes);
                sa_unaccess(psa);
            }
            out.vt = (USHORT)(VT_ARRAY | elem_vt);
            out.byref = psa;
            if (!tt_probe_poke_copy(pVar, &out, sizeof out)) { sa_destroy(psa); return E_POINTER_; }
            return S_OK;
        }
        if (elem_vt == VT_LPWSTR || elem_vt == VT_BSTR || elem_vt == VT_LPSTR || elem_vt == VT_CLSID) {
            size_t elem_sz = (elem_vt == VT_CLSID) ? sizeof(GUID) : sizeof(void *);
            size_t arr_bytes = 0;
            if (count > 0 && (!tt::checked_mul((size_t)count, elem_sz, &arr_bytes) || !tt_mem_readable(v.ca.pElems, arr_bytes)))
                return E_INVALIDARG_;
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
                        size_t slen = 0;
                        if (s && !tt_peek_len(s, &slen)) { sa_unaccess(psa); sa_destroy(psa); return E_INVALIDARG_; }
                        if (slen > kMaxBstrChars) { sa_unaccess(psa); sa_destroy(psa); return E_OUTOFMEMORY_; }
                        b = tt_alloc_bstr(s ? s : (const WCHAR *)u"", slen);
                    } else if (elem_vt == VT_BSTR) {
                        const WCHAR *s = ((WCHAR *const *)v.ca.pElems)[i];
                        UINT blen = 0;
                        if (!safe_read_bstr_len(s, blen)) { sa_unaccess(psa); sa_destroy(psa); return E_INVALIDARG_; }
                        b = tt_alloc_bstr(s ? s : (const WCHAR *)u"", blen);
                    } else if (elem_vt == VT_LPSTR) {
                        const char *s = ((char *const *)v.ca.pElems)[i];
                        size_t slen = 0;
                        if (s && !tt_peek_len(s, &slen)) { sa_unaccess(psa); sa_destroy(psa); return E_INVALIDARG_; }
                        b = lpstr_to_bstr(s, slen);
                    } else {
                        WCHAR gw[39];
                        format_guid_w(((const GUID *)v.ca.pElems)[i], gw);
                        b = tt_alloc_bstr(gw, 38);
                    }
                    if (!b) { sa_unaccess(psa); sa_destroy(psa); return E_OUTOFMEMORY_; }
                    dst[i] = b;
                }
                sa_unaccess(psa);
            }
            out.vt = (USHORT)(VT_ARRAY | VT_BSTR);
            out.byref = psa;
            if (!tt_probe_poke_copy(pVar, &out, sizeof out)) { sa_destroy(psa); return E_POINTER_; }
            return S_OK;
        }
        if (elem_vt == VT_FILETIME_) {
            size_t arr_bytes = 0;
            if (count > 0 && (!tt::checked_mul((size_t)count, sizeof(FILETIME_ps), &arr_bytes) || !tt_mem_readable(v.ca.pElems, arr_bytes)))
                return E_INVALIDARG_;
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
            if (!tt_probe_poke_copy(pVar, &out, sizeof out)) { sa_destroy(psa); return E_POINTER_; }
            return S_OK;
        }
    }
    if (v.vt == 0xFFFF /* VT_ILLEGAL */ || (v.vt & VT_TYPEMASK) > 73) return E_OUTOFMEMORY_;
    return E_INVALIDARG_;
}

static WINAPI HRESULT tt_VariantToPropVariant(const void *pVar, PROPVARIANT *pPropVar)
{
    if (!pVar || !pPropVar || !tt_mem_readable(pVar, sizeof(VAR)) || !tt_mem_writable(pPropVar, sizeof(PV)))
        return E_INVALIDARG_;
    VAR src = read_var(pVar);
    VAR ind = {};
    bool owns_ind = false;
    if (src.vt == 0xFFFF /* VT_ILLEGAL */) {
        PV empty = {};
        (void)try_write_pv(pPropVar, empty);
        return (HRESULT)0x80028CA0; /* TYPE_E_TYPEMISMATCH */
    }
    if ((src.vt & ~(USHORT)(VT_TYPEMASK | VT_ARRAY | VT_BYREF)) != 0 || (src.vt & VT_TYPEMASK) > 38) {
        PV empty = {};
        (void)try_write_pv(pPropVar, empty);
        return (HRESULT)0x80020008; /* DISP_E_BADVARTYPE */
    }
    if (src.vt & VT_BYREF) {
        HRESULT hr = var_copy_ind(&ind, pVar);
        if (hr < 0) { PV empty = {}; (void)try_write_pv(pPropVar, empty); return hr; }
        src = ind;
        owns_ind = true;
    }
    PV empty = {};
    if (!try_write_pv(pPropVar, empty)) { if (owns_ind) var_clear(&ind); return E_POINTER_; }

    PV out = {};
    HRESULT hr = S_OK;
    switch (src.vt) {
    case VT_EMPTY: case VT_NULL:
        out.vt = src.vt;
        if (!try_write_pv(pPropVar, out)) hr = E_POINTER_;
        break;
    case VT_I1: case VT_UI1: case VT_I2: case VT_UI2:
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT:
    case VT_I8: case VT_UI8: case VT_R4: case VT_R8:
    case VT_CY: case VT_DATE: case VT_BOOL: case VT_ERROR:
        memcpy(&out, &src, sizeof out);
        if (!try_write_pv(pPropVar, out)) hr = E_POINTER_;
        break;
    case VT_DECIMAL: {
        DEC dec = {};
        memcpy(&dec, &src, sizeof dec);
        if (!tt_probe_poke_copy(pPropVar, &dec, sizeof dec)) hr = E_POINTER_;
        break;
    }
    case VT_BSTR: {
        UINT len = 0;
        if (!safe_read_bstr_len(src.bstrVal, len)) { hr = E_INVALIDARG_; break; }
        WCHAR *b = tt_alloc_bstr(src.bstrVal ? src.bstrVal : (const WCHAR *)u"", len);
        if (!b) { hr = E_OUTOFMEMORY_; break; }
        out.vt = VT_BSTR;
        out.pwszVal = b;
        if (!try_write_pv(pPropVar, out)) { tt_SysFreeString(b); hr = E_POINTER_; }
        break;
    }
    case VT_UNKNOWN: case VT_DISPATCH:
        if (src.byref) {
            if (!tt_probe_com_slots(src.byref, { 1 }, false)) { hr = E_INVALIDARG_; break; }
            tt::AppCall app;
            static_cast<tt::IUnknown *>(src.byref)->AddRef();
        }
        out.vt = src.vt;
        out.punkVal = src.byref;
        if (!try_write_pv(pPropVar, out)) {
            if (src.byref) tt::com_release_safe(static_cast<tt::IUnknown *>(src.byref));
            hr = E_POINTER_;
        }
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
                    if (!data) { sa_unaccess(psa); co_free(copy); hr = E_INVALIDARG_; break; }
                    memcpy(copy, data, (size_t)count * esz);
                    sa_unaccess(psa);
                }
                out.vt = (USHORT)(VT_VECTOR | elem_vt);
                out.ca.cElems = count;
                out.ca.pElems = copy;
                if (!try_write_pv(pPropVar, out)) { co_free(copy); hr = E_POINTER_; }
            } else if (elem_vt == VT_BSTR) {
                if (sa_get_elemsize(psa) != sizeof(WCHAR *)) { hr = E_INVALIDARG_; break; }
                if (count > SIZE_MAX / sizeof(WCHAR *)) { hr = E_OUTOFMEMORY_; break; }
                WCHAR **elems = count > 0 ? (WCHAR **)co_alloc((size_t)count * sizeof(WCHAR *)) : nullptr;
                if (count > 0 && !elems) { hr = E_OUTOFMEMORY_; break; }
                if (count > 0) {
                    void *data = nullptr;
                    hr = sa_access(psa, &data);
                    if (hr < 0) { co_free(elems); break; }
                    if (!data) { sa_unaccess(psa); co_free(elems); hr = E_INVALIDARG_; break; }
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
                    if (!try_write_pv(pPropVar, out)) {
                        for (ULONG j = 0; j < count; j++) co_free(elems[j]);
                        co_free(elems);
                        hr = E_POINTER_;
                    }
                }
            } else {
                hr = E_INVALIDARG_;
            }
        } else {
            hr = (src.vt == 0xFFFF /* VT_ILLEGAL */) ? (HRESULT)0x80028CA0 /* TYPE_E_TYPEMISMATCH */
                                                     : (HRESULT)0x80020008 /* DISP_E_BADVARTYPE */;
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
        BOOL b = FALSE;
        if (src.vt != VT_EMPTY && src.vt != VT_NULL) {
            typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, BOOL *);
            static void *slot;
            auto to_bool = (fn_t)tt_cached_builtin(&slot, "propsys", "PropVariantToBoolean");
            HRESULT hr = to_bool ? to_bool(ppropvarSrc, &b) : E_FAIL_;
            if (hr < 0) return hr;
        }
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
        LONGLONG v = 0;
        if (src.vt == VT_EMPTY || src.vt == VT_NULL) {
            v = 0;
        } else {
            typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, LONGLONG *);
            static void *slot;
            auto to64 = (fn_t)tt_cached_builtin(&slot, "propsys", "PropVariantToInt64");
            HRESULT hr = to64 ? to64(ppropvarSrc, &v) : E_FAIL_;
            if (hr < 0) return hr;
        }
        PV d = {}; d.vt = vt;
        if (vt == VT_I1) { if (v < -128 || v > 127) return HRESULT_ARITH_OVERFLOW_; d.cVal = (signed char)v; }
        else if (vt == VT_I2) { if (v < -32768 || v > 32767) return HRESULT_ARITH_OVERFLOW_; d.iVal = (short)v; }
        else if (vt == VT_I4 || vt == VT_INT) { if (v < -2147483648LL || v > 2147483647LL) return HRESULT_ARITH_OVERFLOW_; d.lVal = (LONG)v; }
        else { d.hVal = v; }
        write_pv(dst, d);
        return S_OK;
    }
    if (vt == VT_UI1 || vt == VT_UI2 || vt == VT_UI4 || vt == VT_UINT || vt == VT_UI8) {
        ULONGLONG v = 0;
        if (src.vt == VT_EMPTY || src.vt == VT_NULL) {
            v = 0;
        } else if (src.vt == VT_LPSTR || src.vt == VT_LPWSTR || src.vt == VT_BSTR) {
            std::string s8;
            if (src.vt == VT_LPSTR) {
                if (!src.pszVal) return (HRESULT)0x80028CA0 /* TYPE_E_TYPEMISMATCH */;
                s8 = src.pszVal;
            } else {
                if (!src.pwszVal) return (HRESULT)0x80028CA0 /* TYPE_E_TYPEMISMATCH */;
                char *u = tt_w2u(src.pwszVal, -1);
                if (!u) return E_OUTOFMEMORY_;
                s8 = u; free(u);
            }
            const char *p = s8.c_str();
            while (*p == ' ' || *p == '\t') p++;
            if (*p == '-') return (HRESULT)0x80028CA0 /* TYPE_E_TYPEMISMATCH */;
            if (*p == '+') p++;
            int base = 10;
            if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) { base = 16; p += 2; }
            auto is_dig = [&](unsigned char c) {
                if (c >= '0' && c <= '9') return true;
                return base == 16 && ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'));
            };
            if (!is_dig((unsigned char)*p)) return (HRESULT)0x80028CA0 /* TYPE_E_TYPEMISMATCH */;
            if (base == 16 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
                return (HRESULT)0x80028CA0 /* TYPE_E_TYPEMISMATCH */;
            tt::KeepErrno ke;
            char *end = nullptr;
            errno = 0;
            unsigned long long uv = strtoull(p, &end, base);
            if (end == p) return (HRESULT)0x80028CA0 /* TYPE_E_TYPEMISMATCH */;
            while (*end == ' ' || *end == '\t') end++;
            if (*end) return (HRESULT)0x80028CA0 /* TYPE_E_TYPEMISMATCH */;
            if (errno == ERANGE) return HRESULT_ARITH_OVERFLOW_;
            v = (ULONGLONG)uv;
        } else {
            typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, ULONGLONG *);
            static void *slot;
            auto to64 = (fn_t)tt_cached_builtin(&slot, "propsys", "PropVariantToUInt64");
            HRESULT hr = to64 ? to64(ppropvarSrc, &v) : E_FAIL_;
            if (hr < 0) return hr;
        }
        PV d = {}; d.vt = vt;
        if (vt == VT_UI1) { if (v > 0xFFull) return HRESULT_ARITH_OVERFLOW_; d.bVal = (BYTE)v; }
        else if (vt == VT_UI2) { if (v > 0xFFFFull) return HRESULT_ARITH_OVERFLOW_; d.uiVal = (USHORT)v; }
        else if (vt == VT_UI4 || vt == VT_UINT) { if (v > 0xFFFFFFFFull) return HRESULT_ARITH_OVERFLOW_; d.ulVal = (ULONG)v; }
        else { d.uhVal = v; }
        write_pv(dst, d);
        return S_OK;
    }
    if (vt == VT_R4 || vt == VT_R8) {
        double v = 0.0;
        if (src.vt != VT_EMPTY && src.vt != VT_NULL) {
            typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, double *);
            static void *slot;
            auto tod = (fn_t)tt_cached_builtin(&slot, "propsys", "PropVariantToDouble");
            HRESULT hr = tod ? tod(ppropvarSrc, &v) : E_FAIL_;
            if (hr < 0) return hr;
        }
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
    if (hr < 0) return (hr == (HRESULT)0x80020008 /* DISP_E_BADVARTYPE */) ? E_INVALIDARG_ : hr;
    hr = tt_VariantToPropVariant(&vdst, dst);
    var_clear(&vdst);
    return hr;
}

static WINAPI HRESULT tt_PropVariantChangeType(PROPVARIANT *ppropvarDest, const PROPVARIANT *ppropvarSrc, int flags, USHORT vt)
{
    if (!ppropvarDest || !ppropvarSrc) return E_INVALIDARG_;
    if (!tt_mem_writable(ppropvarDest, sizeof(PV)) || !tt_mem_readable(ppropvarSrc, sizeof(PV))) return E_POINTER_;
    if ((flags & ~0x1F) != 0) {
        if (ppropvarDest != ppropvarSrc) {
            PV empty = {};
            write_pv(ppropvarDest, empty);
        }
        return E_INVALIDARG_;
    }
    PROPVARIANT tmp = {};
    HRESULT hr = pv_change_type_staged(&tmp, ppropvarSrc, vt);
    if (ppropvarDest == ppropvarSrc) {
        if (hr < 0) return hr;
        pv_clear(ppropvarDest);
        if (!tt_probe_poke_copy(ppropvarDest, &tmp, sizeof tmp)) { pv_clear(&tmp); return E_POINTER_; }
        return S_OK;
    }
    if (hr < 0) {
        PV empty = {};
        (void)try_write_pv(ppropvarDest, empty);
        return hr;
    }
    if (!tt_probe_poke_copy(ppropvarDest, &tmp, sizeof tmp)) { pv_clear(&tmp); return E_POINTER_; }
    return S_OK;
}

static WINAPI HRESULT tt_VariantToGUID(const void *pvar, GUID *pguid)
{
    if (!pvar || !pguid) return E_INVALIDARG_;
    GUID g = {};
    if (!tt_poke_copy(pguid, &g, sizeof g)) return E_POINTER_;
    VAR v = {};
    if (!try_read_var(pvar, &v)) return E_POINTER_;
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
        size_t slen = 0;
        WCHAR tmp[39];
        if (tt_safe_cwcsnlen(v.bstrVal, 39, &slen) && slen == 38 &&
            tt_peek_copy(tmp, v.bstrVal, sizeof tmp) && parse_braced_guid(tmp, &g) && tmp[38] == 0) {
            hr = tt_poke_copy(pguid, &g, sizeof g) ? S_OK : E_POINTER_;
        } else {
            hr = (HRESULT)0x80004005u;   /* E_FAIL */
        }
    } else if (v.vt == (VT_ARRAY | VT_UI1) && v.byref && sa_get_dim(v.byref) == 1 && sa_get_elemsize(v.byref) == 1) {
        LONG lb = 0, ub = -1;
        if (sa_get_lbound(v.byref, 1, &lb) >= 0 && sa_get_ubound(v.byref, 1, &ub) >= 0 && ((int64_t)ub - (int64_t)lb + 1) == (int64_t)sizeof(GUID)) {
            void *data = nullptr;
            if (sa_access(v.byref, &data) >= 0) {
                bool ok = data && tt_peek_copy(&g, data, sizeof g);
                sa_unaccess(v.byref);
                if (ok) hr = tt_poke_copy(pguid, &g, sizeof g) ? S_OK : E_POINTER_;
            }
        }
    }
    if (owns_ind) var_clear(&ind);
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_VariantToString(const void *pvar, WCHAR *pszBuf, UINT cchBuf)
{
    if (!pszBuf) return E_INVALIDARG_;
    if (tt_mem_writable(pszBuf, sizeof(WCHAR))) { WCHAR z = 0; tt_poke_copy(pszBuf, &z, sizeof z); }
    if (!cchBuf) return E_INVALIDARG_;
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
    VAR v = {};
    if (!try_read_var(pvar, &v)) return pszDefault;
    if (v.vt == (VT_BYREF | VT_VARIANT)) {
        if (!v.byref || !try_read_var(v.byref, &v)) return pszDefault;
    }
    if (v.vt == VT_BSTR) {
        if (v.bstrVal) return v.bstrVal;
        const WCHAR *e = guest_empty_wstr();
        return e ? e : pszDefault;
    }
    if (v.vt == (VT_BYREF | VT_BSTR) && v.byref) {
        WCHAR *b = nullptr;
        if (!tt_peek_copy(&b, v.byref, sizeof b)) return pszDefault;
        if (b) return b;
        const WCHAR *e = guest_empty_wstr();
        return e ? e : pszDefault;
    }
    return pszDefault;
}

/* ---- Property Description / Property Description List / Property System COM objects */

namespace tt_propsys_com {

struct EnumTypeEntry {
    DWORD type;                 /* PROPENUMTYPE: 0=DISCRETE, 1=RANGED, 2=DEFAULT, 3=ENDRANGE */
    PROPVARIANT value;
    PROPVARIANT min_val;
    PROPVARIANT set_val;
    std::u16string display;
    std::u16string image_ref;
};

class PropertyEnumTypeImpl final : public IPropertyEnumType2 {
    LONG refs_ = 1;
    EnumTypeEntry e_;
    ~PropertyEnumTypeImpl()
    {
        pv_clear(&e_.value);
        pv_clear(&e_.min_val);
        pv_clear(&e_.set_val);
    }
public:
    explicit PropertyEnumTypeImpl(EnumTypeEntry &&e) : e_(std::move(e)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER_;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG_;
        if (*piid == IID_IUnknown || *piid == IID_IPropertyEnumType || *piid == IID_IPropertyEnumType2)
            return tt::com_publish(out, static_cast<IPropertyEnumType2 *>(this), this);
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI GetEnumType(DWORD *penumtype) override
    {
        if (!penumtype || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(penumtype), e_.type)) return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI GetValue(PROPVARIANT *ppropvar) override
    {
        if (!ppropvar || !tt_mem_writable(ppropvar, sizeof(*ppropvar))) return E_POINTER_;
        return pv_copy(ppropvar, &e_.value);
    }
    HRESULT WINAPI GetRangeMinValue(PROPVARIANT *ppropvar) override
    {
        if (!ppropvar || !tt_mem_writable(ppropvar, sizeof(*ppropvar))) return E_POINTER_;
        return pv_copy(ppropvar, &e_.min_val);
    }
    HRESULT WINAPI GetRangeSetValue(PROPVARIANT *ppropvar) override
    {
        if (!ppropvar || !tt_mem_writable(ppropvar, sizeof(*ppropvar))) return E_POINTER_;
        return pv_copy(ppropvar, &e_.set_val);
    }
    HRESULT WINAPI GetDisplayText(WCHAR **ppszDisplay) override
    {
        if (!tt::com_clear(ppszDisplay)) return E_POINTER_;
        WCHAR *s = tt_co_wcsdup((const WCHAR *)e_.display.c_str());
        if (!s) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszDisplay), s)) { co_free(s); return E_POINTER_; }
        return S_OK;
    }
    HRESULT WINAPI GetImageReference(WCHAR **ppszImageRes) override
    {
        if (!tt::com_clear(ppszImageRes)) return E_POINTER_;
        if (e_.image_ref.empty()) return E_FAIL_;
        WCHAR *s = tt_co_wcsdup((const WCHAR *)e_.image_ref.c_str());
        if (!s) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszImageRes), s)) { co_free(s); return E_POINTER_; }
        return S_OK;
    }
};

constexpr GUID IID_IPersist_ps_  = { 0x0000010c, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
constexpr GUID IID_ICondition_   = { 0x0fc988d4, 0xc935, 0x4b97, { 0xa9, 0x73, 0x46, 0x28, 0x2e, 0xa1, 0x75, 0xc8 } };
constexpr GUID IID_ICondition2_  = { 0x0db8851d, 0x2e5b, 0x47eb, { 0x92, 0x08, 0xd2, 0x8c, 0x32, 0x5a, 0x01, 0xd7 } };
constexpr GUID CLSID_LeafCondition_ = { 0x522e34a4, 0x07f7, 0x40a1, { 0x94, 0xd0, 0x1b, 0xfe, 0x83, 0x2e, 0xf3, 0xbf } };

struct ICondition_ : IPersistStream_ps {
    virtual HRESULT WINAPI GetConditionType(int *pNodeType) = 0;
    virtual HRESULT WINAPI GetSubConditions(const GUID *riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetComparisonInfo(WCHAR **ppszPropertyName, int *pcop, PROPVARIANT *ppropvar) = 0;
    virtual HRESULT WINAPI GetValueType(WCHAR **ppszValueTypeName) = 0;
    virtual HRESULT WINAPI GetValueNormalization(WCHAR **ppszNormalization) = 0;
    virtual HRESULT WINAPI GetInputTerms(void **ppPropertyTerm, void **ppOperationTerm, void **ppValueTerm) = 0;
    virtual HRESULT WINAPI Clone(ICondition_ **ppc) = 0;
};

struct ICondition2_ : ICondition_ {
    virtual HRESULT WINAPI GetLocale(WCHAR **ppszLocaleName) = 0;
    virtual HRESULT WINAPI GetLeafConditionInfo(PROPERTYKEY *ppropkey, int *pcop, PROPVARIANT *ppropvar) = 0;
};

class LeafConditionImpl final : public ICondition2_ {
    LONG refs_ = 1;
    PROPERTYKEY key_ = {};
    std::u16string prop_name_;
    int op_ = 1; /* COP_EQUAL */
    PROPVARIANT val_ = {};
    ~LeafConditionImpl() { pv_clear(&val_); }
public:
    LeafConditionImpl(const PROPERTYKEY &key, std::u16string name, int op, PROPVARIANT &&val)
        : key_(key), prop_name_(std::move(name)), op_(op), val_(val) {}

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER_;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG_;
        GUID g = read_guid(piid);
        if (g == IID_IUnknown || g == IID_IPersist_ps_ || g == IID_IPersistStream_ps ||
            g == IID_ICondition_ || g == IID_ICondition2_)
            return tt::com_publish(out, static_cast<ICondition2_ *>(this), this);
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI GetClassID(GUID *pClassID) override
    {
        if (!pClassID || !tt_probe_poke_copy(pClassID, &CLSID_LeafCondition_, sizeof(GUID))) return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI IsDirty() override { return S_FALSE; }
    HRESULT WINAPI Load(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI Save(void *, BOOL) override { return E_NOTIMPL; }
    HRESULT WINAPI GetSizeMax(ULONGLONG *pcbSize) override
    {
        static constexpr ULONGLONG kZero = 0;
        if (!pcbSize || !tt_probe_poke_copy(pcbSize, &kZero, sizeof(kZero))) return E_POINTER_;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetConditionType(int *pNodeType) override
    {
        if (!pNodeType || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pNodeType), 3u /* CT_LEAF_CONDITION */)) return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI GetSubConditions(const GUID *riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER_;
        if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
        return E_FAIL_;
    }
    HRESULT WINAPI GetComparisonInfo(WCHAR **ppszPropertyName, int *pcop, PROPVARIANT *ppropvar) override
    {
        if ((ppszPropertyName && !tt_mem_writable(ppszPropertyName, sizeof(*ppszPropertyName))) ||
            (pcop && !tt_mem_writable(pcop, sizeof(*pcop))) ||
            (ppropvar && !tt_mem_writable(ppropvar, sizeof(*ppropvar))))
            return E_POINTER_;
        PV empty = {};
        if ((ppszPropertyName && !zero_out(ppszPropertyName)) ||
            (pcop && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcop), 0u)) ||
            (ppropvar && !try_write_pv(ppropvar, empty)))
            return E_POINTER_;
        int op = op_;
        WCHAR *nm = nullptr;
        if (ppszPropertyName) {
            nm = tt_co_wcsdup((const WCHAR *)prop_name_.c_str());
            if (!nm) return E_OUTOFMEMORY_;
        }
        tt::UnwindUndo nm_undo(static_cast<void *>(nm), [](void *p) { if (p) co_free(p); });
        PROPVARIANT pv = {};
        if (ppropvar) {
            HRESULT hr = pv_copy(&pv, &val_);
            if (hr < 0) {
                nm_undo.end();
                if (nm) co_free(nm);
                return hr;
            }
        }
        auto fail_out = [&]() -> HRESULT {
            if (ppszPropertyName) (void)tt::com_clear(ppszPropertyName);
            if (pcop) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcop), 0u);
            if (ppropvar) (void)try_write_pv(ppropvar, empty);
            nm_undo.end();
            if (nm) co_free(nm);
            if (ppropvar) pv_clear(&pv);
            return E_POINTER_;
        };
        if ((ppszPropertyName && !tt_mem_writable(ppszPropertyName, sizeof(*ppszPropertyName))) ||
            (pcop && !tt_mem_writable(pcop, sizeof(*pcop))) ||
            (ppropvar && !tt_mem_writable(ppropvar, sizeof(*ppropvar))))
            return fail_out();
        if ((pcop && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcop), (uint32_t)op)) ||
            (ppszPropertyName && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszPropertyName), nm)) ||
            (ppropvar && !tt_probe_poke_copy(ppropvar, &pv, sizeof(pv))))
            return fail_out();
        nm_undo.end();
        return S_OK;
    }
    HRESULT WINAPI GetValueType(WCHAR **ppszValueTypeName) override
    {
        if (!tt::com_clear(ppszValueTypeName)) return E_POINTER_;
        PV v = read_pv(&val_);
        const char16_t *tn = (v.vt == VT_BOOL) ? u"System.StructuredQueryType.Boolean"
                           : (v.vt == VT_LPWSTR) ? u"System.StructuredQueryType.String"
                           : u"System.StructuredQueryType.Integer";
        WCHAR *s = tt_co_wcsdup((const WCHAR *)tn);
        if (!s) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszValueTypeName), s)) { co_free(s); return E_POINTER_; }
        return S_OK;
    }
    HRESULT WINAPI GetValueNormalization(WCHAR **ppszNormalization) override
    {
        if (!tt::com_clear(ppszNormalization)) return E_POINTER_;
        return tt_PropVariantToStringAlloc(&val_, ppszNormalization);
    }
    HRESULT WINAPI TT_NOSP GetInputTerms(void **ppPropertyTerm, void **ppOperationTerm, void **ppValueTerm) override
    {
        if ((ppPropertyTerm && !tt_mem_writable(ppPropertyTerm, sizeof(*ppPropertyTerm))) ||
            (ppOperationTerm && !tt_mem_writable(ppOperationTerm, sizeof(*ppOperationTerm))) ||
            (ppValueTerm && !tt_mem_writable(ppValueTerm, sizeof(*ppValueTerm))))
            return E_POINTER_;
        if ((ppPropertyTerm && !zero_out(ppPropertyTerm)) ||
            (ppOperationTerm && !zero_out(ppOperationTerm)) ||
            (ppValueTerm && !zero_out(ppValueTerm)))
            return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI Clone(ICondition_ **ppc) override
    {
        if (!tt::com_clear(ppc)) return E_POINTER_;
        PROPVARIANT cp = {};
        HRESULT hr = pv_copy(&cp, &val_);
        if (hr < 0) return hr;
        auto *c = new (std::nothrow) LeafConditionImpl(key_, prop_name_, op_, std::move(cp));
        if (!c) { pv_clear(&cp); return E_OUTOFMEMORY_; }
        return tt::com_publish_owned(ppc, static_cast<ICondition_ *>(c), c);
    }
    HRESULT WINAPI GetLocale(WCHAR **ppszLocaleName) override
    {
        if (!tt::com_clear(ppszLocaleName)) return E_POINTER_;
        WCHAR *s = tt_co_wcsdup((const WCHAR *)u"");
        if (!s) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszLocaleName), s)) { co_free(s); return E_POINTER_; }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetLeafConditionInfo(PROPERTYKEY *ppropkey, int *pcop, PROPVARIANT *ppropvar) override
    {
        if ((ppropkey && !tt_mem_writable(ppropkey, sizeof(*ppropkey))) ||
            (pcop && !tt_mem_writable(pcop, sizeof(*pcop))) ||
            (ppropvar && !tt_mem_writable(ppropvar, sizeof(*ppropvar))))
            return E_POINTER_;
        PROPERTYKEY key = key_;
        int op = op_;
        PROPVARIANT pv = {};
        if (ppropvar) {
            HRESULT hr = pv_copy(&pv, &val_);
            if (hr < 0) return hr;
        }
        auto fail_out = [&]() -> HRESULT {
            if (ppropvar) pv_clear(&pv);
            return E_POINTER_;
        };
        if ((ppropkey && !tt_mem_writable(ppropkey, sizeof(*ppropkey))) ||
            (pcop && !tt_mem_writable(pcop, sizeof(*pcop))) ||
            (ppropvar && !tt_mem_writable(ppropvar, sizeof(*ppropvar))))
            return fail_out();
        if ((pcop && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcop), (uint32_t)op)) ||
            (ppropkey && !tt_probe_poke_copy(ppropkey, &key, sizeof(key))) ||
            (ppropvar && !tt_probe_poke_copy(ppropvar, &pv, sizeof(pv))))
            return fail_out();
        return S_OK;
    }
};

class PropertyEnumTypeListImpl final : public IPropertyEnumTypeList {
    LONG refs_ = 1;
    const SysProp *prop_ = nullptr;
    std::vector<EnumTypeEntry> entries_;
    ~PropertyEnumTypeListImpl()
    {
        for (auto &e : entries_) {
            pv_clear(&e.value);
            pv_clear(&e.min_val);
            pv_clear(&e.set_val);
        }
    }
    static PROPVARIANT make_ui4_pv(ULONG v) { PROPVARIANT p = {}; PV x = {}; x.vt = VT_UI4; x.ulVal = v; write_pv(&p, x); return p; }
    static PROPVARIANT make_ui8_pv(uint64_t v) { PROPVARIANT p = {}; PV x = {}; x.vt = VT_UI8; x.uhVal = v; write_pv(&p, x); return p; }
    static PROPVARIANT make_bool_pv(bool b) { PROPVARIANT p = {}; PV x = {}; x.vt = VT_BOOL; x.boolVal = b ? -1 : 0; write_pv(&p, x); return p; }
public:
    explicit PropertyEnumTypeListImpl(const SysProp *prop) : prop_(prop)
    {
        if (!prop) return;
        if (!wcsicmp_ascii((const WCHAR *)prop->name, (const WCHAR *)u"System.Rating")) {
            static const struct { ULONG v; const char16_t *t; const char16_t *img; } kR[] = {
                { 0, u"Unrated", u"imageres.dll,-1020" },
                { 1, u"1 Star",  u"imageres.dll,-1021" },
                { 25, u"2 Stars", u"imageres.dll,-1022" },
                { 50, u"3 Stars", u"imageres.dll,-1023" },
                { 75, u"4 Stars", u"imageres.dll,-1024" },
                { 99, u"5 Stars", u"imageres.dll,-1025" },
            };
            for (const auto &r : kR) {
                EnumTypeEntry e = {};
                e.type = 0; /* PET_DISCRETEVALUE */
                e.value = make_ui4_pv(r.v);
                e.display = r.t;
                e.image_ref = r.img;
                entries_.push_back(std::move(e));
            }
        } else if (!wcsicmp_ascii((const WCHAR *)prop->name, (const WCHAR *)u"System.Size")) {
            static const struct { uint64_t mn; const char16_t *t; } kS[] = {
                { 0, u"Empty" },
                { 1, u"Tiny" },
                { 16384, u"Small" },
                { 1048576, u"Medium" },
                { 134217728, u"Large" },
            };
            for (const auto &s : kS) {
                EnumTypeEntry e = {};
                e.type = 1; /* PET_RANGEDVALUE */
                e.min_val = make_ui8_pv(s.mn);
                e.set_val = make_ui8_pv(s.mn);
                e.display = s.t;
                entries_.push_back(std::move(e));
            }
        } else if (prop->vt == VT_BOOL) {
            EnumTypeEntry e0 = {}, e1 = {};
            e0.type = 0; e0.value = make_bool_pv(false); e0.display = u"No";
            e1.type = 0; e1.value = make_bool_pv(true);  e1.display = u"Yes";
            entries_.push_back(std::move(e0));
            entries_.push_back(std::move(e1));
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER_;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG_;
        if (*piid == IID_IUnknown || *piid == IID_IPropertyEnumTypeList)
            return tt::com_publish(out, static_cast<IPropertyEnumTypeList *>(this), this);
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI GetCount(UINT *pctypes) override
    {
        if (!pctypes || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pctypes), (UINT)entries_.size())) return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI GetAt(UINT itype, const GUID *riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER_;
        if (!riid || !tt_mem_readable(riid, sizeof(GUID)) || itype >= entries_.size()) return E_INVALIDARG_;
        EnumTypeEntry copy = {};
        copy.type = entries_[itype].type;
        copy.display = entries_[itype].display;
        copy.image_ref = entries_[itype].image_ref;
        if (pv_copy(&copy.value, &entries_[itype].value) < 0 ||
            pv_copy(&copy.min_val, &entries_[itype].min_val) < 0 ||
            pv_copy(&copy.set_val, &entries_[itype].set_val) < 0) {
            pv_clear(&copy.value); pv_clear(&copy.min_val); pv_clear(&copy.set_val);
            return E_OUTOFMEMORY_;
        }
        auto *item = new (std::nothrow) PropertyEnumTypeImpl(std::move(copy));
        if (!item) {
            pv_clear(&copy.value); pv_clear(&copy.min_val); pv_clear(&copy.set_val);
            return E_OUTOFMEMORY_;
        }
        HRESULT hr = item->QueryInterface(*riid, ppv);
        item->Release();
        return hr;
    }
    HRESULT WINAPI GetConditionAt(UINT nIndex, const GUID *riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER_;
        if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
        if (nIndex >= entries_.size()) return (HRESULT)0x80028CA1 /* TYPE_E_OUTOFBOUNDS */;
        const EnumTypeEntry &e = entries_[nIndex];
        PROPVARIANT val = {};
        const PROPVARIANT *src = (e.type == 1) ? &e.min_val : &e.value;
        HRESULT hr = pv_copy(&val, src);
        if (hr < 0) return hr;
        PROPERTYKEY key = prop_ ? prop_->key : PROPERTYKEY{};
        std::u16string pname = (prop_ && prop_->name) ? std::u16string(prop_->name) : std::u16string();
        int op = (e.type == 1) ? 6 /* COP_GREATERTHANOREQUAL */ : 1 /* COP_EQUAL */;
        auto *cond = new (std::nothrow) LeafConditionImpl(key, std::move(pname), op, std::move(val));
        if (!cond) { pv_clear(&val); return E_OUTOFMEMORY_; }
        hr = cond->QueryInterface(*riid, ppv);
        cond->Release();
        return hr;
    }
    HRESULT image_ref_for_value(const PROPVARIANT *pv, WCHAR **ppszImageRes)
    {
        UINT idx = 0;
        if (FindMatchingIndex(pv, &idx) != S_OK || idx >= entries_.size() || entries_[idx].image_ref.empty())
            return TYPE_E_ELEMENTNOTFOUND_;
        WCHAR *s = tt_co_wcsdup((const WCHAR *)entries_[idx].image_ref.c_str());
        if (!s) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszImageRes), s)) { co_free(s); return E_POINTER_; }
        return S_OK;
    }
    HRESULT WINAPI FindMatchingIndex(const PROPVARIANT *propvarCmp, UINT *pnIndex) override
    {
        if (!pnIndex || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pnIndex), 0u)) return E_POINTER_;
        if (!propvarCmp || !tt_mem_readable(propvarCmp, sizeof(*propvarCmp))) return E_INVALIDARG_;
        for (UINT i = 0; i < (UINT)entries_.size(); i++) {
            const PROPVARIANT *target = entries_[i].type == 1 ? &entries_[i].min_val : &entries_[i].value;
            if (tt_PropVariantCompareEx(propvarCmp, target, 0, 0) == 0)
                return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pnIndex), i) ? S_OK : E_POINTER_;
        }
        return E_INVALIDARG_;
    }
};

} /* namespace tt_propsys_com */

namespace {

static const WCHAR *display_name_of(const SysProp *prop)
{
    const WCHAR *s = (const WCHAR *)prop->name;
    const WCHAR *last = s;
    for (const WCHAR *p = s; *p; p++) if (*p == '.') last = p + 1;
    return *last ? last : s;
}

class PropertyDescriptionImpl;

template <typename BaseIface>
struct PropDescFwd : BaseIface {
    PropertyDescriptionImpl *owner;
    explicit PropDescFwd(PropertyDescriptionImpl *o) : owner(o) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetPropertyKey(PROPERTYKEY *pkey) override;
    HRESULT WINAPI GetCanonicalName(WCHAR **ppszName) override;
    HRESULT WINAPI GetPropertyType(USHORT *pvartype) override;
    HRESULT WINAPI GetDisplayName(WCHAR **ppszName) override;
    HRESULT WINAPI GetEditInvitation(WCHAR **ppszInvite) override;
    HRESULT WINAPI GetTypeFlags(DWORD mask, DWORD *ppdtFlags) override;
    HRESULT WINAPI GetViewFlags(DWORD *ppdvFlags) override;
    HRESULT WINAPI GetDefaultColumnWidth(UINT *pcxChars) override;
    HRESULT WINAPI GetDisplayType(int *pdisplaytype) override;
    HRESULT WINAPI GetColumnState(DWORD *pcsFlags) override;
    HRESULT WINAPI GetGroupingRange(int *pgr) override;
    HRESULT WINAPI GetRelativeDescriptionType(int *prdt) override;
    HRESULT WINAPI TT_NOSP GetRelativeDescription(const PROPVARIANT *pv1, const PROPVARIANT *pv2, WCHAR **d1, WCHAR **d2) override;
    HRESULT WINAPI GetSortDescription(int *psd) override;
    HRESULT WINAPI GetSortDescriptionLabel(BOOL fDescending, WCHAR **ppszDescription) override;
    HRESULT WINAPI GetAggregationType(int *paggtype) override;
    HRESULT WINAPI GetConditionType(int *pcontype, int *popDefault) override;
    HRESULT WINAPI GetEnumTypeList(const GUID *riid, void **ppv) override;
    HRESULT WINAPI TT_NOSP CoerceToCanonicalValue(PROPVARIANT *ppropvar) override;
    HRESULT WINAPI FormatForDisplay(const PROPVARIANT *propvar, DWORD pdfFlags, WCHAR **ppszDisplay) override;
    HRESULT WINAPI TT_NOSP IsValueCanonical(const PROPVARIANT *propvar) override;
};

struct PropDescSearchInfoTearOff final : PropDescFwd<IPropertyDescriptionSearchInfo> {
    using PropDescFwd::PropDescFwd;
    HRESULT WINAPI GetSearchInfoFlags(DWORD *ppdsiFlags) override;
    HRESULT WINAPI GetColumnIndexType(DWORD *ppdciType) override;
    HRESULT WINAPI GetProjectionString(WCHAR **ppszProjection) override;
    HRESULT WINAPI GetMaxSize(UINT *pcbMaxSize) override;
};

struct PropDescAliasInfoTearOff final : PropDescFwd<IPropertyDescriptionAliasInfo> {
    using PropDescFwd::PropDescFwd;
    HRESULT WINAPI GetSortByAlias(const GUID *riid, void **ppv) override;
    HRESULT WINAPI GetAdditionalSortByAliases(const GUID *riid, void **ppv) override;
};

struct PropDescRelatedTearOff final : PropDescFwd<IPropertyDescriptionRelatedPropertyInfo> {
    using PropDescFwd::PropDescFwd;
    HRESULT WINAPI GetRelatedProperty(const WCHAR *ppszRelationshipName, const GUID *riid, void **ppv) override;
};

class PropertyDescriptionImpl final : public IPropertyDescription2_ {
    LONG refs_ = 1;
    const SysProp *prop_;
    PropDescSearchInfoTearOff search_info_{ this };
    PropDescAliasInfoTearOff alias_info_{ this };
    PropDescRelatedTearOff related_info_{ this };
public:
    explicit PropertyDescriptionImpl(const SysProp *p) : prop_(p) {}
    const SysProp *prop() const { return prop_; }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER_;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_peek_copy(&g, piid, sizeof g)) return E_INVALIDARG_;
        void *res = nullptr;
        if (g == IID_IUnknown || g == IID_IPropertyDescription_ || g == IID_IPropertyDescription2_)
            res = static_cast<IPropertyDescription2_ *>(this);
        else if (g == IID_IPropertyDescriptionSearchInfo)
            res = static_cast<IPropertyDescriptionSearchInfo *>(&search_info_);
        else if (g == IID_IPropertyDescriptionAliasInfo)
            res = static_cast<IPropertyDescriptionAliasInfo *>(&alias_info_);
        else if (g == IID_IPropertyDescriptionRelatedPropertyInfo)
            res = static_cast<IPropertyDescriptionRelatedPropertyInfo *>(&related_info_);
        if (!res) return E_NOINTERFACE_;
        return tt::com_publish(out, res, this);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }

    HRESULT WINAPI GetPropertyKey(PROPERTYKEY *pkey) override
    {
        if (!pkey || !tt_probe_poke_copy(pkey, &prop_->key, sizeof(PROPERTYKEY)))
            return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI GetCanonicalName(WCHAR **ppszName) override
    {
        if (!zero_out(ppszName)) return E_POINTER_;
        WCHAR *s = tt_co_wcsdup((const WCHAR *)prop_->name);
        if (!s) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszName), s)) { co_free(s); return E_POINTER_; }
        return S_OK;
    }
    HRESULT WINAPI GetPropertyType(USHORT *pvartype) override
    {
        if (!pvartype || !tt_probe_poke_copy(pvartype, &prop_->vt, sizeof(*pvartype)))
            return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI GetDisplayName(WCHAR **ppszName) override
    {
        if (!zero_out(ppszName)) return E_POINTER_;
        WCHAR *s = tt_co_wcsdup(display_name_of(prop_));
        if (!s) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszName), s)) { co_free(s); return E_POINTER_; }
        return S_OK;
    }
    HRESULT WINAPI GetEditInvitation(WCHAR **ppszInvite) override
    {
        if (!tt::com_clear(ppszInvite)) return E_POINTER_;
        std::u16string inv = u"Specify ";
        inv += (const char16_t *)display_name_of(prop_);
        WCHAR *s = tt_co_wcsdup((const WCHAR *)inv.c_str());
        if (!s) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszInvite), s)) { co_free(s); return E_POINTER_; }
        return S_OK;
    }
    HRESULT WINAPI GetTypeFlags(DWORD mask, DWORD *ppdtFlags) override
    {
        if (!ppdtFlags) return E_POINTER_;
        DWORD flags = (prop_->vt & VT_VECTOR) ? 0x1u /* PDTF_MULTIPLEVALUES */ : 0u;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ppdtFlags), flags & mask) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI GetViewFlags(DWORD *ppdvFlags) override
    {
        if (!ppdvFlags || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ppdvFlags), 0u))
            return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI GetDefaultColumnWidth(UINT *pcxChars) override
    {
        if (!pcxChars || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcxChars), 20u))
            return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI GetDisplayType(int *pdisplaytype) override
    {
        if (!pdisplaytype) return E_POINTER_;
        int dt = 0; /* PDDT_STRING */
        if (prop_->vt == VT_BOOL) dt = 2; /* PDDT_BOOLEAN */
        else if (prop_->vt == VT_FILETIME_ || prop_->vt == VT_DATE) dt = 3; /* PDDT_DATETIME */
        else if (prop_->vt == VT_UI1 || prop_->vt == VT_UI4 || prop_->vt == VT_UI8 || prop_->vt == VT_I4 || prop_->vt == VT_I8) dt = 1; /* PDDT_NUMBER */
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdisplaytype), (uint32_t)dt) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI GetColumnState(DWORD *pcsFlags) override
    {
        if (!pcsFlags) return E_POINTER_;
        DWORD cs = 1; /* SHCOLSTATE_TYPE_STR */
        if (prop_->vt == VT_FILETIME_ || prop_->vt == VT_DATE) cs = 3; /* SHCOLSTATE_TYPE_DATE */
        else if (prop_->vt == VT_UI1 || prop_->vt == VT_UI4 || prop_->vt == VT_UI8 || prop_->vt == VT_I4 || prop_->vt == VT_I8) cs = 2; /* SHCOLSTATE_TYPE_INT */
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcsFlags), cs) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI GetGroupingRange(int *pgr) override
    {
        if (!pgr || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pgr), 0u /* PDGR_DISCRETE */))
            return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI GetRelativeDescriptionType(int *prdt) override
    {
        if (!prdt || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(prdt), 0u /* PDRDT_GENERAL */))
            return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetRelativeDescription(const PROPVARIANT *pv1, const PROPVARIANT *pv2, WCHAR **d1, WCHAR **d2) override
    {
        if (!d1 || !d2 || !tt_mem_writable(d1, sizeof(*d1)) || !tt_mem_writable(d2, sizeof(*d2))) return E_POINTER_;
        if (!zero_out(d1) || !zero_out(d2)) return E_POINTER_;
        if (!pv1 || !pv2) return E_INVALIDARG_;
        WCHAR *s1 = nullptr, *s2 = nullptr;
        HRESULT hr = FormatForDisplay(pv1, 0, &s1);
        if (hr < 0) return hr;
        hr = FormatForDisplay(pv2, 0, &s2);
        if (hr < 0) { co_free(s1); return hr; }
        if (!tt_mem_writable(d2, sizeof(*d2)) || !tt::com_poke_ptr_ms(reinterpret_cast<void **>(d1), s1)) {
            co_free(s1); co_free(s2);
            return E_POINTER_;
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(d2), s2)) {
            (void)tt::com_clear(d1);
            co_free(s1); co_free(s2);
            return E_POINTER_;
        }
        return S_OK;
    }
    HRESULT WINAPI GetSortDescription(int *psd) override
    {
        if (!psd || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(psd), 0u /* PDSD_GENERAL */))
            return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI GetSortDescriptionLabel(BOOL fDescending, WCHAR **ppszDescription) override
    {
        if (!zero_out(ppszDescription)) return E_POINTER_;
        WCHAR *s = tt_co_wcsdup((const WCHAR *)(fDescending ? u"Z - A" : u"A - Z"));
        if (!s) return E_OUTOFMEMORY_;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszDescription), s)) { co_free(s); return E_POINTER_; }
        return S_OK;
    }
    HRESULT WINAPI GetAggregationType(int *paggtype) override
    {
        if (!paggtype || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(paggtype), 0u /* PDAT_DEFAULT */))
            return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI GetConditionType(int *pcontype, int *popDefault) override
    {
        if (!pcontype || !popDefault ||
            !tt_mem_writable(pcontype, sizeof(*pcontype)) || !tt_mem_writable(popDefault, sizeof(*popDefault)))
            return E_POINTER_;
        int ct = 1; /* PDCT_STRING */
        if (prop_->vt == VT_BOOL) ct = 4; /* PDCT_BOOLEAN */
        else if (prop_->vt == VT_FILETIME_ || prop_->vt == VT_DATE) ct = 3; /* PDCT_DATETIME */
        else if (prop_->vt == VT_UI1 || prop_->vt == VT_UI4 || prop_->vt == VT_UI8 || prop_->vt == VT_I4 || prop_->vt == VT_I8) ct = 5; /* PDCT_NUMBER */
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcontype), (uint32_t)ct) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(popDefault), 1u /* COP_EQUAL */))
            return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI GetEnumTypeList(const GUID *riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER_;
        GUID g{};
        if (!riid || !tt_peek_copy(&g, riid, sizeof g)) return E_INVALIDARG_;
        auto *list = new (std::nothrow) tt_propsys_com::PropertyEnumTypeListImpl(prop_);
        if (!list) return E_OUTOFMEMORY_;
        HRESULT hr = list->QueryInterface(g, ppv);
        list->Release();
        return hr;
    }
    HRESULT WINAPI TT_NOSP CoerceToCanonicalValue(PROPVARIANT *ppropvar) override
    {
        if (!ppropvar || !tt_mem_writable(ppropvar, sizeof(PV))) return E_POINTER_;
        PV cur = {};
        if (!try_read_pv(ppropvar, &cur)) return E_POINTER_;
        if (cur.vt == VT_EMPTY || cur.vt == VT_NULL || cur.vt == prop_->vt) return S_OK;
        PROPVARIANT dst = {};
        HRESULT hr = tt_PropVariantChangeType(&dst, ppropvar, 0, prop_->vt);
        if (hr < 0) {
            pv_clear(ppropvar);
            return hr;
        }
        pv_clear(ppropvar);
        if (!tt_probe_poke_copy(ppropvar, &dst, sizeof dst)) {
            pv_clear(&dst);
            return E_POINTER_;
        }
        return S_OK;
    }
    HRESULT WINAPI FormatForDisplay(const PROPVARIANT *propvar, DWORD pdfFlags, WCHAR **ppszDisplay) override
    {
        (void)pdfFlags;
        if (!tt::com_clear(ppszDisplay)) return E_POINTER_;
        if (!propvar) return E_INVALIDARG_;
        return tt_PropVariantToStringAlloc(propvar, ppszDisplay);
    }
    HRESULT WINAPI TT_NOSP IsValueCanonical(const PROPVARIANT *propvar) override
    {
        if (!propvar) return E_INVALIDARG_;
        PV v = {};
        if (!try_read_pv(propvar, &v)) return E_POINTER_;
        return (v.vt == VT_EMPTY || v.vt == prop_->vt) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetImageReferenceForValue(const PROPVARIANT *propvar, WCHAR **ppszImageRes) override
    {
        if (!tt::com_clear(ppszImageRes)) return E_POINTER_;
        if (!propvar || !tt_mem_readable(propvar, sizeof(*propvar))) return E_INVALIDARG_;
        auto *list = new (std::nothrow) tt_propsys_com::PropertyEnumTypeListImpl(prop_);
        if (!list) return E_OUTOFMEMORY_;
        HRESULT hr = list->image_ref_for_value(propvar, ppszImageRes);
        list->Release();
        return hr;
    }
};

template <typename B> HRESULT WINAPI TT_NOSP PropDescFwd<B>::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
template <typename B> ULONG WINAPI PropDescFwd<B>::AddRef() { return owner->AddRef(); }
template <typename B> ULONG WINAPI PropDescFwd<B>::Release() { return owner->Release(); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::GetPropertyKey(PROPERTYKEY *p) { return owner->GetPropertyKey(p); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::GetCanonicalName(WCHAR **p) { return owner->GetCanonicalName(p); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::GetPropertyType(USHORT *p) { return owner->GetPropertyType(p); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::GetDisplayName(WCHAR **p) { return owner->GetDisplayName(p); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::GetEditInvitation(WCHAR **p) { return owner->GetEditInvitation(p); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::GetTypeFlags(DWORD m, DWORD *p) { return owner->GetTypeFlags(m, p); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::GetViewFlags(DWORD *p) { return owner->GetViewFlags(p); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::GetDefaultColumnWidth(UINT *p) { return owner->GetDefaultColumnWidth(p); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::GetDisplayType(int *p) { return owner->GetDisplayType(p); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::GetColumnState(DWORD *p) { return owner->GetColumnState(p); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::GetGroupingRange(int *p) { return owner->GetGroupingRange(p); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::GetRelativeDescriptionType(int *p) { return owner->GetRelativeDescriptionType(p); }
template <typename B> HRESULT WINAPI TT_NOSP PropDescFwd<B>::GetRelativeDescription(const PROPVARIANT *a, const PROPVARIANT *b, WCHAR **c, WCHAR **d) { return owner->GetRelativeDescription(a, b, c, d); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::GetSortDescription(int *p) { return owner->GetSortDescription(p); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::GetSortDescriptionLabel(BOOL f, WCHAR **p) { return owner->GetSortDescriptionLabel(f, p); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::GetAggregationType(int *p) { return owner->GetAggregationType(p); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::GetConditionType(int *a, int *b) { return owner->GetConditionType(a, b); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::GetEnumTypeList(const GUID *r, void **p) { return owner->GetEnumTypeList(r, p); }
template <typename B> HRESULT WINAPI TT_NOSP PropDescFwd<B>::CoerceToCanonicalValue(PROPVARIANT *p) { return owner->CoerceToCanonicalValue(p); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::FormatForDisplay(const PROPVARIANT *a, DWORD f, WCHAR **p) { return owner->FormatForDisplay(a, f, p); }
template <typename B> HRESULT WINAPI PropDescFwd<B>::IsValueCanonical(const PROPVARIANT *p) { return owner->IsValueCanonical(p); }

HRESULT WINAPI PropDescSearchInfoTearOff::GetSearchInfoFlags(DWORD *ppdsiFlags)
{
    if (!ppdsiFlags) return E_POINTER_;
    USHORT vt = owner->prop()->vt;
    DWORD fl = (vt == VT_LPWSTR || vt == (VT_VECTOR | VT_LPWSTR)) ? 3u /* PDSIF_ININVERTEDINDEX | PDSIF_ISCOLUMN */ : 2u /* PDSIF_ISCOLUMN */;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ppdsiFlags), fl) ? S_OK : E_POINTER_;
}
HRESULT WINAPI PropDescSearchInfoTearOff::GetColumnIndexType(DWORD *ppdciType)
{
    if (!ppdciType || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(ppdciType), 1u /* PDCIT_ONDISK */))
        return E_POINTER_;
    return S_OK;
}
HRESULT WINAPI PropDescSearchInfoTearOff::GetProjectionString(WCHAR **ppszProjection)
{
    if (!zero_out(ppszProjection)) return E_POINTER_;
    WCHAR *s = tt_co_wcsdup((const WCHAR *)owner->prop()->name);
    if (!s) return E_OUTOFMEMORY_;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszProjection), s)) { co_free(s); return E_POINTER_; }
    return S_OK;
}
HRESULT WINAPI PropDescSearchInfoTearOff::GetMaxSize(UINT *pcbMaxSize)
{
    if (!pcbMaxSize) return E_POINTER_;
    USHORT vt = owner->prop()->vt;
    UINT sz = (vt == VT_LPWSTR || vt == (VT_VECTOR | VT_LPWSTR)) ? 512u : 16u;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcbMaxSize), sz) ? S_OK : E_POINTER_;
}

class PropertyDescriptionListImpl;
HRESULT make_prop_desc(const SysProp *p, const GUID *riid, void **ppv);

HRESULT WINAPI PropDescAliasInfoTearOff::GetSortByAlias(const GUID *riid, void **ppv)
{
    if (!zero_out(ppv)) return E_POINTER_;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    const WCHAR *nm = (const WCHAR *)owner->prop()->name;
    if (!wcsicmp_ascii(nm, (const WCHAR *)u"System.ItemName") || !wcsicmp_ascii(nm, (const WCHAR *)u"System.FileName"))
        return make_prop_desc(find_sys_prop_by_name((const WCHAR *)u"System.ItemNameDisplay"), riid, ppv);
    return E_FAIL_;
}

HRESULT WINAPI PropDescRelatedTearOff::GetRelatedProperty(const WCHAR *ppszRelationshipName, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER_;
    std::u16string rel;
    bool oom = false;
    if (!ppszRelationshipName || !tt_peek_guest_wstr(ppszRelationshipName, rel, false, &oom))
        return oom ? E_OUTOFMEMORY_ : E_INVALIDARG_;
    if (rel.empty()) return E_INVALIDARG_;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    const WCHAR *rn = (const WCHAR *)rel.c_str();
    if (!wcsicmp_ascii(rn, (const WCHAR *)u"System.RelatedProperty.Text") ||
        !wcsicmp_ascii(rn, (const WCHAR *)u"System.RelatedProperty.PreviewTitle"))
        return make_prop_desc(find_sys_prop_by_name((const WCHAR *)u"System.ItemNameDisplay"), riid, ppv);
    return TYPE_E_ELEMENTNOTFOUND_;
}

class PropertyDescriptionListImpl final : public IPropertyDescriptionList_ {
    LONG refs_ = 1;
    std::vector<const SysProp *> items_;
public:
    explicit PropertyDescriptionListImpl(std::vector<const SysProp *> items) : items_(std::move(items)) {}

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER_;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_peek_copy(&g, piid, sizeof g)) return E_POINTER_;
        if (g == IID_IUnknown || g == IID_IPropertyDescriptionList_)
            return tt::com_publish(out, static_cast<IPropertyDescriptionList_ *>(this), this);
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI GetCount(UINT *pcElem) override
    {
        if (!pcElem || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcElem), (UINT)items_.size()))
            return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI GetAt(UINT iElem, const GUID *riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER_;
        GUID g{};
        if (!riid || !tt_peek_copy(&g, riid, sizeof g) || iElem >= items_.size()) return E_INVALIDARG_;
        PropertyDescriptionImpl *d = new (std::nothrow) PropertyDescriptionImpl(items_[iElem]);
        if (!d) return E_OUTOFMEMORY_;
        HRESULT hr = d->QueryInterface(g, ppv);
        d->Release();
        return hr;
    }
};

HRESULT make_prop_desc(const SysProp *p, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER_;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    if (!p) return TYPE_E_ELEMENTNOTFOUND_;
    GUID g = read_guid(riid);
    PropertyDescriptionImpl *d = new (std::nothrow) PropertyDescriptionImpl(p);
    if (!d) return E_OUTOFMEMORY_;
    HRESULT hr = d->QueryInterface(g, ppv);
    d->Release();
    return hr;
}

HRESULT WINAPI PropDescAliasInfoTearOff::GetAdditionalSortByAliases(const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER_;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    std::vector<const SysProp *> aliases;
    if (const SysProp *d = find_sys_prop_by_name((const WCHAR *)u"System.ItemNameDisplay"))
        aliases.push_back(d);
    auto *list = new (std::nothrow) PropertyDescriptionListImpl(std::move(aliases));
    if (!list) return E_OUTOFMEMORY_;
    HRESULT hr = list->QueryInterface(*riid, ppv);
    list->Release();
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
    if (!tt::com_clear(ppv)) return E_POINTER_;
    if (!pszPropList || !riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    std::u16string list_buf;
    if (!ps_read_wstr_unbounded(pszPropList, list_buf)) return E_INVALIDARG_;
    GUID target_iid = read_guid(riid);
    const WCHAR *p = (const WCHAR *)list_buf.c_str();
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

    PropertyDescriptionListImpl *list = new (std::nothrow) PropertyDescriptionListImpl(std::move(items));
    if (!list) return E_OUTOFMEMORY_;
    HRESULT hr = list->QueryInterface(target_iid, ppv);
    list->Release();
    return hr;
}

HRESULT register_schema_impl(const WCHAR *pszPath)
{
    std::u16string path;
    if (!pszPath || !tt_read_guest_wstr(pszPath, path) || path.empty()) return E_INVALIDARG_;
    tt::SysvScopedLock lk(schema_lock);
    bool exists = false;
    for (const auto &s : registered_schemas) {
        if (!wcsicmp_ascii((const WCHAR *)s.c_str(), (const WCHAR *)path.c_str())) { exists = true; break; }
    }
    if (!exists) {
        if (!tt::try_vec_grow(registered_schemas, registered_schemas.size() + 1)) return E_OUTOFMEMORY_;
        registered_schemas.push_back(std::move(path));
    }
    return S_OK;
}

HRESULT unregister_schema_impl(const WCHAR *pszPath)
{
    std::u16string path;
    if (!pszPath || !tt_read_guest_wstr(pszPath, path) || path.empty()) return E_INVALIDARG_;
    tt::SysvScopedLock lk(schema_lock);
    for (auto it = registered_schemas.begin(); it != registered_schemas.end(); ++it) {
        if (!wcsicmp_ascii((const WCHAR *)it->c_str(), (const WCHAR *)path.c_str())) {
            registered_schemas.erase(it);
            break;
        }
    }
    return S_OK;
}

static volatile LONG g_schema_refresh_gen = 0;

class PropertySystemImpl;

struct PropSysChangeNotifyTearOff final : IPropertySystemChangeNotify {
    PropertySystemImpl *owner;
    explicit PropSysChangeNotifyTearOff(PropertySystemImpl *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SchemaRefreshed() override
    {
        __atomic_add_fetch(&g_schema_refresh_gen, 1, __ATOMIC_ACQ_REL);
        return S_OK;
    }
};

struct PropSysCreateObjectTearOff final : ICreateObject {
    PropertySystemImpl *owner;
    explicit PropSysCreateObjectTearOff(PropertySystemImpl *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI TT_NOSP CreateObject(const GUID *clsid, tt::IUnknown *pUnkOuter, const GUID *riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER_;
        if (!clsid || !tt_mem_readable(clsid, sizeof(GUID)) || !riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
        typedef HRESULT (WINAPI *cci_t)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
        static void *slot;
        auto fn = (cci_t)tt_cached_builtin(&slot, "ole32", "CoCreateInstance");
        if (!fn) return E_FAIL_;
        return fn(clsid, pUnkOuter, 0x17u /* CLSCTX_ALL */, riid, ppv);
    }
};

struct PropSysStoreFactoryTearOff final : IDelayedPropertyStoreFactory {
    PropertySystemImpl *owner;
    explicit PropSysStoreFactoryTearOff(PropertySystemImpl *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetPropertyStore(DWORD flags, tt::IUnknown *pUnkFactory, const GUID *riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER_;
        if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
        GUID target = read_guid(riid);
        if (pUnkFactory) {
            if (!tt_probe_com_iface(pUnkFactory, 3, true)) return E_INVALIDARG_;
            ICreateObject *co = nullptr;
            HRESULT qhr = with_sg(IID_ICreateObject, [&](const GUID &g) { tt::AppCall app; return pUnkFactory->QueryInterface(g, (void **)&co); });
            if (qhr == S_OK && co) {
                HRESULT hr = E_FAIL_;
                if (tt_probe_com_iface(co, 4, true)) {
                    tt::UnwindUndo co_undo(static_cast<void *>(co), ps_com_rel);
                    hr = with_sg(CLSID_InMemoryPropertyStore_, [&](const GUID &g) { tt::AppCall app; return co->CreateObject(&g, nullptr, riid, ppv); });
                    co_undo.end();
                }
                tt::com_release_safe(co);
                void *got = nullptr;
                if (hr >= 0 && tt_peek_ptr(ppv, &got) && got) return hr;
                if (!tt::com_clear(ppv)) return E_POINTER_;
            }
        }
        auto *s = new (std::nothrow) MemoryPropertyStore();
        if (!s) return E_OUTOFMEMORY_;
        if (!(flags & 2u /* GPS_READWRITE */)) s->init_persist_flags(1u);
        void *res = nullptr;
        HRESULT hr = s->QueryInterface(target, &res);
        s->Release();
        if (hr < 0) return hr;
        return tt::com_publish_guest_owned(ppv, static_cast<tt::IUnknown *>(res));
    }
    HRESULT WINAPI GetPropertyStoreForKeys(const PROPERTYKEY *rgKeys, UINT cKeys, DWORD flags, const GUID *riid, void **ppv) override
    {
        size_t bytes = 0;
        if (cKeys > 0 && (!rgKeys || !tt::checked_mul((size_t)cKeys, sizeof(PROPERTYKEY), &bytes) || !tt_mem_readable(rgKeys, bytes))) {
            if (ppv) (void)tt::com_clear(ppv);
            return E_INVALIDARG_;
        }
        return GetPropertyStore(flags, nullptr, riid, ppv);
    }
    HRESULT WINAPI GetDelayedPropertyStore(DWORD flags, DWORD, const GUID *riid, void **ppv) override
    {
        return GetPropertyStore(flags, nullptr, riid, ppv);
    }
};

class PropertySystemImpl final : public IPropertySystem_ {
    LONG refs_ = 1;
    PropSysChangeNotifyTearOff change_notify_{ this };
    PropSysCreateObjectTearOff create_object_{ this };
    PropSysStoreFactoryTearOff store_factory_{ this };
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER_;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_peek_copy(&g, piid, sizeof g)) return E_INVALIDARG_;
        void *res = nullptr;
        if (g == IID_IUnknown || g == IID_IPropertySystem_)
            res = static_cast<IPropertySystem_ *>(this);
        else if (g == IID_IPropertySystemChangeNotify)
            res = static_cast<IPropertySystemChangeNotify *>(&change_notify_);
        else if (g == IID_ICreateObject)
            res = static_cast<ICreateObject *>(&create_object_);
        else if (g == IID_IPropertyStoreFactory || g == IID_IDelayedPropertyStoreFactory)
            res = static_cast<IDelayedPropertyStoreFactory *>(&store_factory_);
        if (res)
            return tt::com_publish(out, res, this);
        return tt_com_qi_ftm(this, g, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI GetPropertyDescription(const PROPERTYKEY *propkey, const GUID *riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER_;
        PROPERTYKEY pk{};
        GUID g{};
        if (!propkey || !riid || !tt_peek_copy(&pk, propkey, sizeof pk) || !tt_peek_copy(&g, riid, sizeof g))
            return E_INVALIDARG_;
        return make_prop_desc(find_sys_prop_by_key(pk), &g, ppv);
    }
    HRESULT WINAPI GetPropertyDescriptionByName(const WCHAR *pszCanonicalName, const GUID *riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER_;
        GUID g{};
        std::u16string name;
        if (!pszCanonicalName || !riid || !tt_peek_copy(&g, riid, sizeof g) || !tt_read_guest_wstr(pszCanonicalName, name))
            return E_INVALIDARG_;
        return make_prop_desc(resolve_prop_token((const WCHAR *)name.c_str()), &g, ppv);
    }
    HRESULT WINAPI GetPropertyDescriptionListFromString(const WCHAR *pszPropList, const GUID *riid, void **ppv) override
    {
        return parse_prop_desc_list(pszPropList, riid, ppv);
    }
    HRESULT WINAPI EnumeratePropertyDescriptions(int filterOn, const GUID *riid, void **ppv) override
    {
        (void)filterOn;
        if (!tt::com_clear(ppv)) return E_POINTER_;
        GUID g{};
        if (!riid || !tt_peek_copy(&g, riid, sizeof g)) return E_INVALIDARG_;
        std::vector<const SysProp *> all;
        constexpr size_t n_sys = sizeof k_sys_props / sizeof k_sys_props[0];
        if (!tt::try_vec_grow(all, n_sys)) return E_OUTOFMEMORY_;
        for (const auto &e : k_sys_props) all.push_back(&e);
        PropertyDescriptionListImpl *list = new (std::nothrow) PropertyDescriptionListImpl(std::move(all));
        if (!list) return E_OUTOFMEMORY_;
        HRESULT hr = list->QueryInterface(g, ppv);
        list->Release();
        return hr;
    }
    HRESULT WINAPI TT_NOSP FormatForDisplay(const PROPERTYKEY *key, const PROPVARIANT *propvar, DWORD pdff, WCHAR *pszText, DWORD cchText) override
    {
        (void)pdff;
        if (!pszText || !cchText) return E_INVALIDARG_;
        WCHAR z = 0;
        if (!tt_probe_poke_copy(pszText, &z, sizeof z)) return E_POINTER_;
        if (!key || !propvar) return E_INVALIDARG_;
        PROPERTYKEY pk{};
        if (!tt_peek_copy(&pk, key, sizeof pk)) return E_POINTER_;
        HRESULT hr = tt_PropVariantToString(propvar, pszText, (UINT)cchText);
        if (hr == HRESULT_INSUFFICIENT_BUFFER_) return INPLACE_S_TRUNCATED_;
        return hr;
    }
    HRESULT WINAPI TT_NOSP FormatForDisplayAlloc(const PROPERTYKEY *key, const PROPVARIANT *propvar, DWORD pdff, WCHAR **ppszDisplay) override
    {
        (void)pdff;
        if (!tt::com_clear(ppszDisplay)) return E_POINTER_;
        if (!key || !propvar) return E_INVALIDARG_;
        PROPERTYKEY pk{};
        if (!tt_peek_copy(&pk, key, sizeof pk)) return E_POINTER_;
        return tt_PropVariantToStringAlloc(propvar, ppszDisplay);
    }
    HRESULT WINAPI RegisterPropertySchema(const WCHAR *pszPath) override { return register_schema_impl(pszPath); }
    HRESULT WINAPI UnregisterPropertySchema(const WCHAR *pszPath) override { return unregister_schema_impl(pszPath); }
    HRESULT WINAPI RefreshPropertySchema() override { __atomic_add_fetch(&g_schema_refresh_gen, 1, __ATOMIC_ACQ_REL); return S_OK; }
};

HRESULT WINAPI TT_NOSP PropSysChangeNotifyTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI PropSysChangeNotifyTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI PropSysChangeNotifyTearOff::Release() { return owner->Release(); }
HRESULT WINAPI TT_NOSP PropSysCreateObjectTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI PropSysCreateObjectTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI PropSysCreateObjectTearOff::Release() { return owner->Release(); }
HRESULT WINAPI TT_NOSP PropSysStoreFactoryTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI PropSysStoreFactoryTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI PropSysStoreFactoryTearOff::Release() { return owner->Release(); }

class PropSystemFactory final : public IClassFactory_ps {
    LONG refs_ = 1;
public:
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER_;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER_;
        GUID g = read_guid(piid);
        if (g == IID_IUnknown || g == IID_IClassFactory_ps)
            return tt::com_publish(out, static_cast<IClassFactory_ps *>(this), this);
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID *riid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER_;
        if (outer) return CLASS_E_NOAGGREGATION_;
        if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
        GUID g = read_guid(riid);
        PropertySystemImpl *ps = new (std::nothrow) PropertySystemImpl();
        if (!ps) return E_OUTOFMEMORY_;
        HRESULT hr = ps->QueryInterface(g, out);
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

    static void release_safe(void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }
    static void delete_trybuf(void *p) { delete static_cast<tt::TryBuf *>(p); }

    ~PropSetStoreAdapter()
    {
        release_safe(pss_);
    }

    HRESULT collect_keys(tt::TryBuf **keys_out)
    {
        *keys_out = nullptr;
        if (!tt_probe_com_iface(pss_, 7, true)) return S_OK;
        auto *buf = new (std::nothrow) tt::TryBuf();
        if (!buf) return E_OUTOFMEMORY_;
        tt::UnwindUndo buf_undo(buf, delete_trybuf);
        tt::CallRefs refs;
        IEnumSTATPROPSETSTG_ps *enum_sets = nullptr;
        HRESULT ehr;
        { tt::AppCall app; ehr = pss_->Enum(&enum_sets); }
        if (ehr < 0 || !enum_sets) {
            buf_undo.end();
            *keys_out = buf;
            return S_OK;
        }
        refs.hold(enum_sets, release_safe);
        if (!tt_probe_com_iface(enum_sets, 4, true)) {
            buf_undo.end();
            *keys_out = buf;
            return S_OK;
        }
        HRESULT hr = S_OK;
        while (hr == S_OK) {
            STATPROPSETSTG_ps set_st = {};
            ULONG got = 0;
            HRESULT nhr;
            { tt::AppCall app; nhr = enum_sets->Next(1, &set_st, &got); }
            if (nhr != S_OK || got != 1) break;
            IPropertyStorage_ps *pstg = nullptr;
            HRESULT ohr;
            { tt::AppCall app; ohr = pss_->Open(set_st.fmtid, 0x10 /* STGM_READ | STGM_SHARE_EXCLUSIVE */, &pstg); }
            if (ohr >= 0 && pstg) {
                refs.hold(pstg, release_safe);
                if (tt_probe_com_iface(pstg, 12, true)) {
                    IEnumSTATPROPSTG_ps *enum_props = nullptr;
                    HRESULT pehr;
                    { tt::AppCall app; pehr = pstg->Enum(&enum_props); }
                    if (pehr >= 0 && enum_props) {
                        refs.hold(enum_props, release_safe);
                        if (tt_probe_com_iface(enum_props, 4, true)) {
                            for (;;) {
                                STATPROPSTG_ps prop_st = {};
                                ULONG pgot = 0;
                                HRESULT pnhr;
                                { tt::AppCall app; pnhr = enum_props->Next(1, &prop_st, &pgot); }
                                if (pnhr != S_OK || pgot != 1) break;
                                if (prop_st.lpwstrName) co_free(prop_st.lpwstrName);
                                if (prop_st.propid >= 2) {
                                    if (buf->size() / sizeof(PROPERTYKEY) >= (size_t)UINT32_MAX) {
                                        hr = E_OUTOFMEMORY_;
                                        break;
                                    }
                                    PROPERTYKEY k = {};
                                    k.fmtid = set_st.fmtid;
                                    k.pid = prop_st.propid;
                                    if (!buf->append(&k, sizeof(k))) {
                                        hr = E_OUTOFMEMORY_;
                                        break;
                                    }
                                }
                            }
                        }
                        refs.undo(enum_props);
                    }
                }
                refs.undo(pstg);
            }
        }
        buf_undo.end();
        if (hr < 0) {
            delete buf;
            return hr;
        }
        *keys_out = buf;
        return S_OK;
    }

public:
    /* Adopts caller's ref on pss so no guest COM call runs inside new. */
    PropSetStoreAdapter(IPropertySetStorage_ps *pss, DWORD mode) : pss_(pss), mode_(mode) {}

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER_;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER_;
        GUID g = read_guid(piid);
        if (g == IID_IUnknown || g == IID_IPropertyStore_)
            return tt::com_publish(out, static_cast<IPropertyStore_ *>(this), this);
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }

    HRESULT WINAPI GetCount(DWORD *cProps) override
    {
        if (!cProps || !tt_mem_writable(cProps, sizeof(*cProps))) return E_POINTER_;
        tt::SelfPin<PropSetStoreAdapter> pin(this);
        tt::TryBuf *keys = nullptr;
        HRESULT hr = collect_keys(&keys);
        if (hr < 0) return hr;
        DWORD n = keys ? (DWORD)(keys->size() / sizeof(PROPERTYKEY)) : 0;
        delete keys;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cProps), n) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI GetAt(DWORD iProp, PROPERTYKEY *pkey) override
    {
        if (!pkey || !tt_mem_writable(pkey, sizeof(*pkey))) return E_POINTER_;
        tt::SelfPin<PropSetStoreAdapter> pin(this);
        tt::TryBuf *keys = nullptr;
        HRESULT hr = collect_keys(&keys);
        if (hr < 0) return hr;
        size_t count = keys ? (keys->size() / sizeof(PROPERTYKEY)) : 0;
        if (iProp >= count) {
            delete keys;
            return E_INVALIDARG_;
        }
        PROPERTYKEY k = {};
        memcpy(&k, keys->data() + (size_t)iProp * sizeof(PROPERTYKEY), sizeof(PROPERTYKEY));
        delete keys;
        return tt_probe_poke_copy(pkey, &k, sizeof k) ? S_OK : E_POINTER_;
    }
    HRESULT WINAPI GetValue(const PROPERTYKEY *key, PROPVARIANT *pv) override
    {
        if (!pv || !tt_mem_writable(pv, sizeof(PV))) return E_POINTER_;
        PV empty = {};
        write_pv(pv, empty);
        if (!key || !tt_mem_readable(key, sizeof(*key))) return E_POINTER_;
        if (!tt_probe_com_iface(pss_, 7, true)) return E_FAIL_;
        tt::SelfPin<PropSetStoreAdapter> pin(this);
        PROPERTYKEY k = read_pkey(key);
        IPropertyStorage_ps *pstg = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = pss_->Open(k.fmtid, 0x10 /* STGM_READ | STGM_SHARE_EXCLUSIVE */, &pstg); }
        if (hr == STG_E_FILENOTFOUND_) return S_OK;
        if (hr < 0 || !pstg) return hr < 0 ? hr : E_FAIL_;
        tt::CallRefs refs;
        refs.hold(pstg, release_safe);
        if (!tt_probe_com_iface(pstg, 4, true)) return E_FAIL_;
        PROPSPEC_ps spec = {};
        spec.ulKind = 1; /* PRSPEC_PROPID */
        spec.propid = k.pid;
        { tt::AppCall app; hr = pstg->ReadMultiple(1, &spec, pv); }
        return (hr == S_FALSE) ? S_OK : hr;
    }
    HRESULT WINAPI SetValue(const PROPERTYKEY *key, const PROPVARIANT *pv) override
    {
        if (!key || !pv) return E_POINTER_;
        PROPERTYKEY k = {};
        PV v = {};
        if (!try_read_pkey(key, &k) || !try_read_pv(pv, &v)) return E_POINTER_;
        if ((mode_ & 3u) == 0) return STG_E_ACCESSDENIED_;
        if (!tt_probe_com_iface(pss_, 7, true)) return E_FAIL_;
        tt::SelfPin<PropSetStoreAdapter> pin(this);
        PROPVARIANT pv_snap = {};
        write_pv(&pv_snap, v);
        DWORD open_mode = 0x12; /* STGM_READWRITE | STGM_SHARE_EXCLUSIVE */
        IPropertyStorage_ps *pstg = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = pss_->Open(k.fmtid, open_mode, &pstg); }
        if (hr == STG_E_FILENOTFOUND_) {
            { tt::AppCall app; hr = pss_->Create(k.fmtid, nullptr, 0, open_mode, &pstg); }
        }
        if (hr < 0 || !pstg) return hr < 0 ? hr : E_FAIL_;
        tt::CallRefs refs;
        refs.hold(pstg, release_safe);
        if (!tt_probe_com_iface(pstg, 10, true)) return E_FAIL_;
        PROPSPEC_ps spec = {};
        spec.ulKind = 1; /* PRSPEC_PROPID */
        spec.propid = k.pid;
        if (v.vt == VT_EMPTY) { tt::AppCall app; hr = pstg->DeleteMultiple(1, &spec); }
        else { tt::AppCall app; hr = pstg->WriteMultiple(1, &spec, &pv_snap, 2); }
        if (hr >= 0) {
            tt::AppCall app;
            HRESULT saved = pstg->Commit(0);
            if (saved < 0) hr = saved;
        }
        return hr;
    }
    HRESULT WINAPI Commit() override { return S_OK; }
};

}   /* namespace */

static HRESULT ps_create_store_from_pss(tt::IUnknown *ppss, DWORD grfMode, const GUID &target, void **ppv)
{
    if (!tt_probe_com_iface(ppss, 3, true)) return E_INVALIDARG_;
    IPropertySetStorage_ps *pss = nullptr;
    HRESULT hr = with_sg(IID_IPropertySetStorage_ps, [&](const GUID &g) { tt::AppCall app; return ppss->QueryInterface(g, (void **)&pss); });
    if (hr < 0 || !pss) return hr < 0 ? hr : E_NOINTERFACE_;
    if (!tt_probe_com_iface(pss, 7, true)) {
        tt::com_release_safe(pss);
        return E_INVALIDARG_;
    }
    PropSetStoreAdapter *store = new (std::nothrow) PropSetStoreAdapter(pss, grfMode);
    if (!store) { tt::com_release_safe(pss); return E_OUTOFMEMORY_; }
    void *res = nullptr;
    hr = store->QueryInterface(target, &res);
    store->Release();
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(ppv, static_cast<tt::IUnknown *>(res));
}

static WINAPI HRESULT tt_PSCreatePropertyStoreFromPropertySetStorage(tt::IUnknown *ppss, DWORD grfMode, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER_;
    if (!tt_probe_com_iface(ppss, 3, true) || !riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG_;
    GUID target = read_guid(riid);
    return ps_create_store_from_pss(ppss, grfMode, target, ppv);
}

static WINAPI HRESULT tt_PSCreatePropertyStoreFromObject(tt::IUnknown *punk, DWORD grfMode, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER_;
    if (!punk) return E_POINTER_;
    if (!tt_probe_com_iface(punk, 3, true) || !riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG_;
    GUID target = read_guid(riid);

    /* If punk already implements IPropertyStore (or caller directly asks for IPropertyStoreCache /
     * INamedPropertyStore on it), return it directly without wrapping (M3). */
    IPropertyStore_ *ps = nullptr;
    HRESULT qhr = with_sg(IID_IPropertyStore_, [&](const GUID &g) { tt::AppCall app; return punk->QueryInterface(g, (void **)&ps); });
    if (qhr >= 0 && ps) {
        HRESULT hr = E_FAIL_;
        if (tt_probe_com_iface(ps, 3, true)) {
            tt::UnwindUndo ps_undo(static_cast<void *>(ps), ps_com_rel);
            { tt::AppCall app; hr = ps->QueryInterface(target, ppv); }
            ps_undo.end();
            tt::com_release_safe(ps);
        }
        return hr;
    }
    if (target == IID_IPropertyStoreCache_ || target == IID_INamedPropertyStore_) {
        HRESULT hr;
        { tt::AppCall app; hr = punk->QueryInterface(target, ppv); }
        void *got = nullptr;
        if (hr >= 0 && tt_peek_ptr(ppv, &got) && got) return S_OK;
        if (!tt::com_clear(ppv)) return E_POINTER_;
    }

    IPropertySetStorage_ps *pss = nullptr;
    qhr = with_sg(IID_IPropertySetStorage_ps, [&](const GUID &g) { tt::AppCall app; return punk->QueryInterface(g, (void **)&pss); });
    if (qhr >= 0 && pss) {
        tt::UnwindUndo pss_undo(static_cast<void *>(pss), ps_com_rel);
        HRESULT hr = ps_create_store_from_pss(pss, grfMode, target, ppv);
        pss_undo.end();
        tt::com_release_safe(pss);
        return hr;
    }
    return E_NOINTERFACE_;
}

static WINAPI HRESULT tt_PSGetPropertySystem(const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER_;
    if (!riid) return E_INVALIDARG_;
    if (tt_com_apartment() < 0) return (HRESULT)0x800401F0 /* CO_E_NOTINITIALIZED */;
    if (!tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    GUID target = read_guid(riid);
    PropertySystemImpl *ps = new (std::nothrow) PropertySystemImpl();
    if (!ps) return E_OUTOFMEMORY_;
    HRESULT hr = ps->QueryInterface(target, ppv);
    ps->Release();
    return hr;
}

static WINAPI HRESULT tt_PSGetPropertyDescription(const PROPERTYKEY *propkey, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER_;
    if (!propkey || !riid) return E_INVALIDARG_;
    if (tt_com_apartment() < 0) return (HRESULT)0x800401F0 /* CO_E_NOTINITIALIZED */;
    if (!tt_mem_readable(propkey, sizeof(PROPERTYKEY)) || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    PROPERTYKEY k = read_pkey(propkey);
    GUID g = read_guid(riid);
    return make_prop_desc(find_sys_prop_by_key(k), &g, ppv);
}

static WINAPI HRESULT tt_PSGetPropertyDescriptionByName(const WCHAR *pszCanonicalName, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER_;
    if (tt_com_apartment() < 0) return (HRESULT)0x800401F0 /* CO_E_NOTINITIALIZED */;
    if (!pszCanonicalName || !riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    std::u16string nm;
    if (!ps_read_wstr_unbounded(pszCanonicalName, nm)) return E_INVALIDARG_;
    GUID g = read_guid(riid);
    return make_prop_desc(resolve_prop_token((const WCHAR *)nm.c_str()), &g, ppv);
}

static WINAPI HRESULT tt_PSGetPropertyDescriptionListFromString(const WCHAR *pszPropList, const GUID *riid, void **ppv)
{
    if (!zero_out(ppv)) return E_POINTER_;
    if (!pszPropList || !riid) return E_INVALIDARG_;
    if (tt_com_apartment() < 0) return (HRESULT)0x800401F0 /* CO_E_NOTINITIALIZED */;
    return parse_prop_desc_list(pszPropList, riid, ppv);
}

static WINAPI HRESULT tt_PSRegisterPropertySchema(const WCHAR *pszPath)
{
    if (tt_com_apartment() < 0) return (HRESULT)0x800401F0 /* CO_E_NOTINITIALIZED */;
    return register_schema_impl(pszPath);
}
static WINAPI HRESULT tt_PSUnregisterPropertySchema(const WCHAR *pszPath)
{
    if (tt_com_apartment() < 0) return (HRESULT)0x800401F0 /* CO_E_NOTINITIALIZED */;
    return unregister_schema_impl(pszPath);
}
static WINAPI TT_NOSP HRESULT tt_PSRefreshPropertySchema()
{
    typedef HRESULT (WINAPI *cgat_t)(int *, int *);
    static void *slot;
    auto fn = (cgat_t)tt_cached_builtin(&slot, "ole32", "CoGetApartmentType");
    if (fn) {
        int apt = 0, qual = 0;
        if (fn(&apt, &qual) == (HRESULT)0x800401F0 /* CO_E_NOTINITIALIZED */)
            return (HRESULT)0x800401F0;
    }
    return S_OK;
}

/* ==================================================================
 * Extended propsys.dll helpers (Topic 468): Clear*, Init*Vector/Array,
 * PropVariantGet/To*, VariantGet/To*, StgSerialize/Deserialize, PS*
 * ================================================================== */

namespace tt_propsys_ext {

struct IObjectWithPropertyKey_ps : tt::IUnknown {
    virtual HRESULT WINAPI SetPropertyKey(const PROPERTYKEY *key) = 0;
    virtual HRESULT WINAPI GetPropertyKey(PROPERTYKEY *pkey) = 0;
};

struct IPropertyChange_ps : IObjectWithPropertyKey_ps {
    virtual HRESULT WINAPI ApplyToPropVariant(const PROPVARIANT *propvarIn, PROPVARIANT *ppropvarOut) = 0;
};

struct IPropertyChangeArray_ps : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(UINT *pcOperations) = 0;
    virtual HRESULT WINAPI GetAt(UINT iIndex, const GUID *riid, void **ppv) = 0;
    virtual HRESULT WINAPI InsertAt(UINT iIndex, IPropertyChange_ps *ppropChange) = 0;
    virtual HRESULT WINAPI Append(IPropertyChange_ps *ppropChange) = 0;
    virtual HRESULT WINAPI AppendOrReplace(IPropertyChange_ps *ppropChange) = 0;
    virtual HRESULT WINAPI RemoveAt(UINT iIndex) = 0;
    virtual HRESULT WINAPI IsKeyInArray(const PROPERTYKEY *key) = 0;
};

TT_GUID(IID_IObjectWithPropertyKey_ps, 0xFC0CA0A7, 0xC316, 0x4FD2, 0x90, 0x31, 0x3E, 0x62, 0x8E, 0x6D, 0x4F, 0x23);
TT_GUID(IID_IPropertyChange_ps,        0xF917BC8A, 0x1BBA, 0x4478, 0xA2, 0x45, 0x1B, 0xDE, 0x03, 0xEB, 0x94, 0x31);
TT_GUID(IID_IPropertyChangeArray_ps,   0x380F5CAD, 0x1B5E, 0x42F2, 0x80, 0x5D, 0x63, 0x7F, 0xD3, 0x92, 0xD3, 0x1E);

class SimplePropertyChange final : public IPropertyChange_ps {
    LONG refs_ = 1;
    DWORD flags_ = 0;
    PROPERTYKEY key_ = {};
    PROPVARIANT val_ = {};
public:
    SimplePropertyChange(DWORD flags, const PROPERTYKEY &k, PROPVARIANT owned_val)
        : flags_(flags), key_(k), val_(owned_val) {}
    ~SimplePropertyChange() { pv_clear(&val_); }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!tt::com_clear(ppv)) return E_POINTER_;
        const GUID *piid = tt_refiid_ptr(riid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER_;
        if (*piid == IID_IUnknown || *piid == IID_IObjectWithPropertyKey_ps || *piid == IID_IPropertyChange_ps)
            return tt::com_publish(ppv, static_cast<IPropertyChange_ps *>(this), this);
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override {
        ULONG r = (ULONG)__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) TT_COM_DELETE_THIS();
        return r;
    }
    HRESULT WINAPI TT_NOSP SetPropertyKey(const PROPERTYKEY *key) override {
        if (!key || !tt_mem_readable(key, sizeof(*key))) return E_INVALIDARG_;
        key_ = read_pkey(key);
        return S_OK;
    }
    HRESULT WINAPI GetPropertyKey(PROPERTYKEY *pkey) override {
        if (!pkey || !tt_probe_poke_copy(pkey, &key_, sizeof(key_))) return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP ApplyToPropVariant(const PROPVARIANT *propvarIn, PROPVARIANT *ppropvarOut) override {
        if (!propvarIn || !ppropvarOut || !tt_mem_readable(propvarIn, sizeof(PV)) || !tt_mem_writable(ppropvarOut, sizeof(PV)))
            return E_INVALIDARG_;
        PV empty = {};
        write_pv(ppropvarOut, empty);
        if (flags_ == 0 /* PKA_SET */) return pv_copy(ppropvarOut, &val_);
        if (flags_ == 2 /* PKA_DELETE */) return S_OK;
        return pv_copy(ppropvarOut, propvarIn);
    }
};

class PropertyChangeArrayImpl final : public IPropertyChangeArray_ps {
    LONG refs_ = 1;
    std::vector<IPropertyChange_ps *> items_;   /* every call into an item can come back and change this list */

    static void drop(IPropertyChange_ps *p) { tt::com_release_safe(p); }
    /* item i has the key k; the item is held while it is called */
    bool has_key(size_t i, const PROPERTYKEY &k)
    {
        IPropertyChange_ps *it = items_[i];
        if (!tt_probe_com_iface(it, 5, true) || !tt::com_addref_safe(it)) return false;
        tt::UnwindUndo it_undo(static_cast<void *>(it), ps_com_rel);
        PROPERTYKEY ek{};
        HRESULT hr;
        { tt::AppCall app; hr = it->GetPropertyKey(&ek); }
        it_undo.end();
        tt::com_release_safe(it);
        return hr >= 0 && ek.pid == k.pid && ek.fmtid == k.fmtid;
    }
public:
    ~PropertyChangeArrayImpl()
    {
        while (!items_.empty()) {
            std::vector<IPropertyChange_ps *> doomed;
            doomed.swap(items_);
            for (auto *p : doomed) drop(p);
        }
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        if (!tt::com_clear(ppv)) return E_POINTER_;
        const GUID *piid = tt_refiid_ptr(riid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER_;
        if (*piid == IID_IUnknown || *piid == IID_IPropertyChangeArray_ps)
            return tt::com_publish(ppv, static_cast<IPropertyChangeArray_ps *>(this), this);
        return E_NOINTERFACE_;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override {
        ULONG r = (ULONG)__atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) TT_COM_DELETE_THIS();
        return r;
    }
    HRESULT WINAPI GetCount(UINT *pcOperations) override {
        if (!pcOperations || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcOperations), (UINT)items_.size())) return E_POINTER_;
        return S_OK;
    }
    HRESULT WINAPI GetAt(UINT iIndex, const GUID *riid, void **ppv) override {
        if (!tt::com_clear(ppv)) return E_POINTER_;
        if (!riid || !tt_mem_readable(riid, sizeof(*riid)) || iIndex >= items_.size()) return E_INVALIDARG_;
        GUID target = read_guid(riid);
        IPropertyChange_ps *it = items_[iIndex];
        if (!tt::com_addref_safe(it)) return E_FAIL_;
        tt::UnwindUndo it_undo(static_cast<void *>(it), ps_com_rel);
        HRESULT hr;
        { tt::AppCall app; hr = it->QueryInterface(target, ppv); }
        it_undo.end();
        tt::com_release_safe(it);
        return hr;
    }
    HRESULT WINAPI InsertAt(UINT iIndex, IPropertyChange_ps *ppropChange) override {
        if (!tt_probe_com_iface(ppropChange, 5, true) || iIndex > items_.size()) return E_INVALIDARG_;
        tt::SelfPin<PropertyChangeArrayImpl> self_pin(this);
        if (!tt::com_addref_safe(ppropChange)) return E_INVALIDARG_;
        if (iIndex > items_.size()) { drop(ppropChange); return E_INVALIDARG_; }
        items_.insert(items_.begin() + iIndex, ppropChange);
        return S_OK;
    }
    HRESULT WINAPI Append(IPropertyChange_ps *ppropChange) override {
        if (!tt_probe_com_iface(ppropChange, 5, true)) return E_INVALIDARG_;
        tt::SelfPin<PropertyChangeArrayImpl> self_pin(this);
        if (!tt::com_addref_safe(ppropChange)) return E_INVALIDARG_;
        items_.push_back(ppropChange);
        return S_OK;
    }
    HRESULT WINAPI AppendOrReplace(IPropertyChange_ps *ppropChange) override {
        if (!tt_probe_com_iface(ppropChange, 5, true)) return E_INVALIDARG_;
        tt::SelfPin<PropertyChangeArrayImpl> self_pin(this);
        PROPERTYKEY k{};
        HRESULT ghr;
        { tt::AppCall app; ghr = ppropChange->GetPropertyKey(&k); }
        if (ghr >= 0) {
            for (size_t i = 0; i < items_.size(); i++) {
                IPropertyChange_ps *old = items_[i];
                if (!has_key(i, k)) continue;
                if (!tt::com_addref_safe(ppropChange)) return E_INVALIDARG_;
                if (i >= items_.size() || items_[i] != old) { drop(ppropChange); break; }   /* gone meanwhile: append */
                items_[i] = ppropChange;
                drop(old);
                return S_OK;
            }
        }
        return Append(ppropChange);
    }
    HRESULT WINAPI RemoveAt(UINT iIndex) override {
        if (iIndex >= items_.size()) return E_INVALIDARG_;
        IPropertyChange_ps *it = items_[iIndex];
        items_.erase(items_.begin() + iIndex);
        drop(it);
        return S_OK;
    }
    HRESULT WINAPI IsKeyInArray(const PROPERTYKEY *key) override {
        if (!key || !tt_mem_readable(key, sizeof(*key))) return E_INVALIDARG_;
        PROPERTYKEY k = read_pkey(key);
        tt::SelfPin<PropertyChangeArrayImpl> self_pin(this);
        HRESULT hr = E_FAIL_;
        for (size_t i = 0; i < items_.size(); i++)
            if (has_key(i, k)) { hr = S_OK; break; }
        return hr;
    }
};

struct STRRET_ps {
    UINT uType; /* 0=WSTR, 1=OFFSET, 2=CSTR */
    union {
        WCHAR *pOleStr;
        UINT   uOffset;
        char   cStr[260];
    };
};
constexpr size_t STRRET_HDR_SIZE = offsetof(STRRET_ps, pOleStr) + sizeof(WCHAR *); /* 16 on x64, 8 on i386 */
static_assert(STRRET_HDR_SIZE == (TT_64 ? 16 : 8), "STRRET header ABI size");
static_assert(sizeof(STRRET_ps) == (TT_64 ? 272 : 264), "STRRET ABI size");

} // namespace tt_propsys_ext

static WINAPI void tt_GetProxyDllInfo(void **aInfo, void **aId)
{
    if (aInfo) (void)tt::com_clear(aInfo);
    if (aId) (void)tt::com_clear(aId);
}

static WINAPI void tt_ClearPropVariantArray(PROPVARIANT *rgPropVar, UINT cVars)
{
    if (!rgPropVar || !cVars) return;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)cVars, sizeof(PV), &bytes) || !tt_mem_writable(rgPropVar, bytes)) return;
    for (UINT i = 0; i < cVars; i++) pv_clear(&rgPropVar[i]);
}

static WINAPI void tt_ClearVariantArray(void *pvars, UINT cvars)
{
    if (!pvars || !cvars) return;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)cvars, sizeof(VAR), &bytes) || !tt_mem_writable(pvars, bytes)) return;
    BYTE *b = (BYTE *)pvars;
    for (UINT i = 0; i < cvars; i++) var_clear(b + i * sizeof(VAR));
}

/* ---- InitPropVariantFrom* ---- */

template <class T, USHORT VT_ELEM>
static HRESULT init_pv_vec_raw(const T *elems, ULONG count, PROPVARIANT *ppropvar)
{
    PV pv = {};
    if (!try_write_pv(ppropvar, pv)) return E_POINTER_;
    if (count > 0 && !elems) return E_INVALIDARG_;
    size_t bytes = 0;
    if (count > 0) {
        if (!tt::checked_mul((size_t)count, sizeof(T), &bytes) || !tt_mem_readable(elems, bytes))
            return E_INVALIDARG_;
    }
    void *copy = co_alloc(bytes);
    if (!copy) return E_OUTOFMEMORY_;
    if (bytes > 0) memcpy(copy, elems, bytes);
    pv.vt = (USHORT)(VT_VECTOR | VT_ELEM);
    pv.ca.cElems = count;
    pv.ca.pElems = copy;
    if (!try_write_pv(ppropvar, pv)) { co_free(copy); return E_POINTER_; }
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_InitPropVariantFromFileTime(const FILETIME_ps *pft, PROPVARIANT *ppropvar)
{
    PV pv = {};
    if (!try_write_pv(ppropvar, pv)) return E_POINTER_;
    if (!pft || !tt_mem_readable(pft, sizeof(*pft))) return E_INVALIDARG_;
    pv.vt = VT_FILETIME_;
    memcpy(&pv.uhVal, pft, sizeof(*pft));
    return try_write_pv(ppropvar, pv) ? S_OK : E_POINTER_;
}

static WINAPI TT_NOSP HRESULT tt_InitPropVariantFromBooleanVector(const BOOL *prgf, ULONG cElems, PROPVARIANT *ppropvar)
{
    if (!ppropvar) return E_POINTER_;
    PV pv = {};
    if (!try_write_pv(ppropvar, pv)) return E_POINTER_;
    if (cElems > 0) {
        size_t in_bytes = 0;
        if (!prgf || !tt::checked_mul((size_t)cElems, sizeof(BOOL), &in_bytes) || !tt_mem_readable(prgf, in_bytes))
            return E_INVALIDARG_;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)cElems, sizeof(SHORT), &bytes)) return E_OUTOFMEMORY_;
    SHORT *copy = (SHORT *)co_alloc(bytes);
    if (!copy) return E_OUTOFMEMORY_;
    for (ULONG i = 0; i < cElems; i++) copy[i] = prgf[i] ? (SHORT)-1 : (SHORT)0;
    pv.vt = (USHORT)(VT_VECTOR | VT_BOOL);
    pv.ca.cElems = cElems;
    pv.ca.pElems = copy;
    if (!try_write_pv(ppropvar, pv)) { co_free(copy); return E_POINTER_; }
    return S_OK;
}

static WINAPI HRESULT tt_InitPropVariantFromInt16Vector(const SHORT *p, ULONG c, PROPVARIANT *pv)        { return init_pv_vec_raw<SHORT, VT_I2>(p, c, pv); }
static WINAPI HRESULT tt_InitPropVariantFromUInt16Vector(const USHORT *p, ULONG c, PROPVARIANT *pv)      { return init_pv_vec_raw<USHORT, VT_UI2>(p, c, pv); }
static WINAPI HRESULT tt_InitPropVariantFromInt32Vector(const LONG *p, ULONG c, PROPVARIANT *pv)         { return init_pv_vec_raw<LONG, VT_I4>(p, c, pv); }
static WINAPI HRESULT tt_InitPropVariantFromUInt32Vector(const ULONG *p, ULONG c, PROPVARIANT *pv)       { return init_pv_vec_raw<ULONG, VT_UI4>(p, c, pv); }
static WINAPI HRESULT tt_InitPropVariantFromInt64Vector(const int64_t *p, ULONG c, PROPVARIANT *pv)      { return init_pv_vec_raw<int64_t, VT_I8>(p, c, pv); }
static WINAPI HRESULT tt_InitPropVariantFromUInt64Vector(const uint64_t *p, ULONG c, PROPVARIANT *pv)    { return init_pv_vec_raw<uint64_t, VT_UI8>(p, c, pv); }
static WINAPI HRESULT tt_InitPropVariantFromDoubleVector(const double *p, ULONG c, PROPVARIANT *pv)      { return init_pv_vec_raw<double, VT_R8>(p, c, pv); }
static WINAPI HRESULT tt_InitPropVariantFromFileTimeVector(const FILETIME_ps *p, ULONG c, PROPVARIANT *pv){ return init_pv_vec_raw<FILETIME_ps, VT_FILETIME_>(p, c, pv); }

static WINAPI HRESULT tt_InitPropVariantFromStringAsVector(const WCHAR *psz, PROPVARIANT *ppropvar)
{
    PV empty = {};
    if (!try_write_pv(ppropvar, empty)) return E_POINTER_;
    if (!psz) return S_OK;
    size_t len = 0;
    if (!tt_peek_len(psz, &len)) return E_INVALIDARG_;
    if (len == 0) {
        empty.vt = VT_VECTOR | VT_LPWSTR;
        return try_write_pv(ppropvar, empty) ? S_OK : E_POINTER_;
    }
    std::vector<std::u16string> parts;
    size_t pos = 0;
    while (pos <= len) {
        size_t semi = pos;
        while (semi < len && psz[semi] != ';') semi++;
        size_t a = pos, b = semi;
        while (a < b && (psz[a] == ' ' || psz[a] == '\t')) a++;
        while (b > a && (psz[b - 1] == ' ' || psz[b - 1] == '\t')) b--;
        if (b > a) {
            if (parts.size() >= (size_t)UINT32_MAX) return E_OUTOFMEMORY_;
            if (parts.size() == parts.capacity()) {
                size_t next = parts.capacity() ? parts.capacity() * 2 : 16;
                size_t vbytes = 0;
                if (!tt::checked_mul(next, sizeof(std::u16string), &vbytes) || !tt::try_alloc_probe(vbytes))
                    return E_OUTOFMEMORY_;
            }
            size_t tok_len = b - a, tok_bytes = 0;
            if (tok_len > 7 && (!tt::checked_mul(tok_len + 1, sizeof(char16_t), &tok_bytes) || !tt::try_alloc_probe(tok_bytes)))
                return E_OUTOFMEMORY_;
            parts.emplace_back((const char16_t *)psz + a, tok_len);
        }
        pos = semi + 1;
    }
    if (parts.empty()) {
        empty.vt = VT_VECTOR | VT_LPWSTR;
        return try_write_pv(ppropvar, empty) ? S_OK : E_POINTER_;
    }
    size_t ptr_bytes = 0;
    if (!tt::checked_mul(parts.size(), sizeof(const WCHAR *), &ptr_bytes) || !tt::try_alloc_probe(ptr_bytes))
        return E_OUTOFMEMORY_;
    std::vector<const WCHAR *> ptrs;
    ptrs.reserve(parts.size());
    for (auto &s : parts) ptrs.push_back((const WCHAR *)s.c_str());
    return tt_InitPropVariantFromStringVector(ptrs.data(), (ULONG)ptrs.size(), ppropvar);
}

static WINAPI HRESULT tt_InitPropVariantFromResource(HANDLE hinst, UINT id, PROPVARIANT *ppropvar)
{
    PV empty = {};
    if (!try_write_pv(ppropvar, empty)) return E_POINTER_;
    typedef int (WINAPI *load_str_t)(HANDLE, UINT, WCHAR *, int);
    static void *slot;
    auto pLoad = (load_str_t)tt_cached_builtin(&slot, "user32", "LoadStringW");
    if (!pLoad) return E_FAIL_;
    WCHAR buf[1024] = {};
    int n = pLoad(hinst, id, buf, 1024);
    if (n <= 0) return (HRESULT)0x80070716u; /* HRESULT_FROM_WIN32(ERROR_RESOURCE_NAME_NOT_FOUND) */
    WCHAR *copy = (WCHAR *)co_alloc(((size_t)n + 1) * sizeof(WCHAR));
    if (!copy) return E_OUTOFMEMORY_;
    memcpy(copy, buf, (size_t)n * sizeof(WCHAR));
    copy[n] = 0;
    empty.vt = VT_LPWSTR;
    empty.pwszVal = copy;
    if (!try_write_pv(ppropvar, empty)) { co_free(copy); return E_POINTER_; }
    return S_OK;
}

static WINAPI HRESULT tt_InitPropVariantFromStrRet(void *pstrret_raw, const void *pidl, PROPVARIANT *ppropvar)
{
    PV empty = {};
    if (!try_write_pv(ppropvar, empty)) return E_POINTER_;
    if (!pstrret_raw || !tt_mem_readable(pstrret_raw, tt_propsys_ext::STRRET_HDR_SIZE)) return E_INVALIDARG_;
    auto *sr = (tt_propsys_ext::STRRET_ps *)pstrret_raw;
    UINT utype = sr->uType;
    if (utype == 0 /* STRRET_WSTR */) {
        const WCHAR *ws = sr->pOleStr;
        if (!ws) return E_INVALIDARG_;
        std::u16string wsnap;
        bool oom = false;
        if (!tt_peek_guest_wstr(ws, wsnap, false, &oom)) return oom ? E_OUTOFMEMORY_ : E_INVALIDARG_;
        size_t wchars = 0, wbytes = 0;
        if (!tt::checked_add(wsnap.size(), (size_t)1u, &wchars) ||
            !tt::checked_mul(wchars, sizeof(WCHAR), &wbytes)) return E_OUTOFMEMORY_;
        WCHAR *copy = (WCHAR *)co_alloc(wbytes);
        if (!copy) return E_OUTOFMEMORY_;
        memcpy(copy, wsnap.c_str(), wbytes);
        empty.vt = VT_LPWSTR;
        empty.pwszVal = copy;
        if (!try_write_pv(ppropvar, empty)) { co_free(copy); return E_POINTER_; }
        return S_OK;
    }
    const char *csrc = nullptr;
    if (utype == 1 /* STRRET_OFFSET */) {
        if (!pidl) return E_INVALIDARG_;
        csrc = (const char *)pidl + sr->uOffset;
    } else if (utype == 2 /* STRRET_CSTR */) {
        if (!tt_mem_readable(sr, sizeof(*sr))) return E_INVALIDARG_;
        csrc = sr->cStr;
    } else {
        return E_INVALIDARG_;
    }
    size_t clen = 0;
    if (!tt_safe_cstrnlen(csrc, 0x3FFFFFFF, &clen)) return E_INVALIDARG_;
    tt::guest_array<char> snap(clen);
    if (!snap.p) return E_OUTOFMEMORY_;
    if (clen && !snap.read(csrc, clen)) return E_INVALIDARG_;
    int wneed = clen ? tt_acp_to_utf16(snap.p, (int)clen, nullptr, 0) : 0;
    if (wneed < 0) wneed = 0;
    WCHAR *copy = (WCHAR *)co_alloc(((size_t)wneed + 1) * sizeof(WCHAR));
    if (!copy) return E_OUTOFMEMORY_;
    int got = (wneed > 0) ? tt_acp_to_utf16(snap.p, (int)clen, copy, wneed) : 0;
    if (got < 0) got = 0;
    if (got > wneed) got = wneed;
    memset(copy + got, 0, ((size_t)(wneed - got) + 1) * sizeof(WCHAR));
    empty.vt = VT_LPWSTR;
    empty.pwszVal = copy;
    if (!try_write_pv(ppropvar, empty)) { co_free(copy); return E_POINTER_; }
    return S_OK;
}

static WINAPI HRESULT tt_InitPropVariantFromPropVariantVectorElem(const PROPVARIANT *in, ULONG iElem, PROPVARIANT *out)
{
    PV empty = {};
    if (!try_write_pv(out, empty)) return E_POINTER_;
    if (!in || !tt_mem_readable(in, sizeof(PV))) return E_INVALIDARG_;
    PV v = read_pv(in);
    if (!(v.vt & (VT_VECTOR | VT_ARRAY))) {
        if (iElem != 0) return E_INVALIDARG_;
        return pv_copy(out, in);
    }
    USHORT base = (USHORT)(v.vt & ~(VT_VECTOR | VT_ARRAY));
    if (v.vt & VT_VECTOR) {
        if (iElem >= v.ca.cElems || !v.ca.pElems) return E_INVALIDARG_;
        if (base == VT_LPWSTR) {
            WCHAR *const *arr = (WCHAR *const *)v.ca.pElems;
            const WCHAR *s = nullptr;
            if (!tt_peek_copy(&s, arr + iElem, sizeof(WCHAR *))) return E_INVALIDARG_;
            std::u16string wsnap;
            if (s) {
                bool oom = false;
                if (!tt_peek_guest_wstr(s, wsnap, false, &oom)) return oom ? E_OUTOFMEMORY_ : E_INVALIDARG_;
            }
            size_t wchars = 0, wbytes = 0;
            if (!tt::checked_add(wsnap.size(), (size_t)1u, &wchars) ||
                !tt::checked_mul(wchars, sizeof(WCHAR), &wbytes)) return E_OUTOFMEMORY_;
            WCHAR *copy = (WCHAR *)co_alloc(wbytes);
            if (!copy) return E_OUTOFMEMORY_;
            memcpy(copy, wsnap.c_str(), wbytes);
            empty.vt = VT_LPWSTR; empty.pwszVal = copy;
            if (!try_write_pv(out, empty)) { co_free(copy); return E_POINTER_; }
            return S_OK;
        }
        if (base == VT_BSTR) {
            size_t ptr_off = 0;
            if (!tt::checked_mul((size_t)iElem, sizeof(WCHAR *), &ptr_off)) return E_INVALIDARG_;
            const BYTE *slot = (const BYTE *)v.ca.pElems + ptr_off;
            if (!tt_mem_readable(slot, sizeof(WCHAR *))) return E_INVALIDARG_;
            WCHAR *s = nullptr;
            memcpy(&s, slot, sizeof(s));
            UINT blen = 0;
            if (!safe_read_bstr_len(s, blen)) return E_INVALIDARG_;
            WCHAR *b = tt_alloc_bstr(s ? s : (const WCHAR *)u"", blen);
            if (!b) return E_OUTOFMEMORY_;
            empty.vt = VT_BSTR; empty.pwszVal = b;
            if (!try_write_pv(out, empty)) { tt_SysFreeString(b); return E_POINTER_; }
            return S_OK;
        }
        size_t esz = (base == VT_FILETIME_) ? 8 : scalar_elem_size(base);
        size_t elem_off = 0;
        if (!esz || !tt::checked_mul((size_t)iElem, esz, &elem_off)) return E_INVALIDARG_;
        const BYTE *src = (const BYTE *)v.ca.pElems + elem_off;
        if (!tt_mem_readable(src, esz)) return E_INVALIDARG_;
        empty.vt = base;
        memcpy(&empty.uhVal, src, esz);
        return try_write_pv(out, empty) ? S_OK : E_POINTER_;
    }
    /* VT_ARRAY */
    void *psa = v.punkVal;
    if (!psa || sa_get_dim(psa) != 1) return E_INVALIDARG_;
    LONG lb = 0, ub = -1;
    if (sa_get_lbound(psa, 1, &lb) < 0 || sa_get_ubound(psa, 1, &ub) < 0) return E_INVALIDARG_;
    if ((int64_t)iElem > (int64_t)ub - (int64_t)lb) return E_INVALIDARG_;
    size_t esz = sa_get_elemsize(psa);
    size_t elem_off = 0;
    if (!esz || !tt::checked_mul((size_t)iElem, esz, &elem_off)) return E_INVALIDARG_;
    void *data = nullptr;
    if (sa_access(psa, &data) < 0) return E_INVALIDARG_;
    if (!data) { sa_unaccess(psa); return E_INVALIDARG_; }
    tt::UnwindUndo sa_undo(psa, [](void *p) { if (p) sa_unaccess(p); });
    HRESULT hr = S_OK;
    const BYTE *src = (const BYTE *)data + elem_off;
    if (base == VT_BSTR) {
        WCHAR *s = *(WCHAR *const *)src;
        UINT blen = 0;
        if (!safe_read_bstr_len(s, blen)) {
            hr = E_INVALIDARG_;
        } else {
            WCHAR *b = tt_alloc_bstr(s ? s : (const WCHAR *)u"", blen);
            if (!b) {
                hr = E_OUTOFMEMORY_;
            } else {
                empty.vt = VT_BSTR; empty.pwszVal = b;
                if (!try_write_pv(out, empty)) { tt_SysFreeString(b); hr = E_POINTER_; }
            }
        }
    } else if (base == VT_VARIANT) {
        hr = tt_VariantToPropVariant(src, out);
    } else if (esz > 0 && esz <= 8) {
        empty.vt = base;
        memcpy(&empty.uhVal, src, esz);
        if (!try_write_pv(out, empty)) hr = E_POINTER_;
    } else {
        hr = E_INVALIDARG_;
    }
    sa_undo.end();
    sa_unaccess(psa);
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_InitPropVariantVectorFromPropVariant(const PROPVARIANT *single, PROPVARIANT *vec)
{
    PV empty = {};
    if (!try_write_pv(vec, empty)) return E_POINTER_;
    if (!single || !tt_mem_readable(single, sizeof(PV))) return E_INVALIDARG_;
    PV v = read_pv(single);
    if (v.vt == VT_EMPTY) return S_OK;
    if (v.vt & (VT_VECTOR | VT_ARRAY)) return E_INVALIDARG_;
    if (v.vt == VT_LPWSTR) {
        const WCHAR *s = v.pwszVal ? v.pwszVal : (const WCHAR *)u"";
        return tt_InitPropVariantFromStringVector(&s, 1, vec);
    }
    size_t esz = (v.vt == VT_FILETIME_) ? 8 : scalar_elem_size(v.vt);
    if (!esz) return E_INVALIDARG_;
    void *copy = co_alloc(esz);
    if (!copy) return E_OUTOFMEMORY_;
    memcpy(copy, &v.uhVal, esz);
    empty.vt = (USHORT)(VT_VECTOR | v.vt);
    empty.ca.cElems = 1;
    empty.ca.pElems = copy;
    if (!try_write_pv(vec, empty)) { co_free(copy); return E_POINTER_; }
    return S_OK;
}

/* ---- InitVariantFrom*Array ---- */

template <class T, USHORT VT_ELEM>
static HRESULT init_var_arr_raw(const T *elems, ULONG count, void *pvar)
{
    VAR v = {};
    if (!pvar || !tt_probe_poke_copy(pvar, &v, sizeof v)) return E_POINTER_;
    if (count > 0 && !elems) return E_INVALIDARG_;
    size_t bytes = 0;
    if (count > 0 && (!tt::checked_mul((size_t)count, sizeof(T), &bytes) || !tt_mem_readable(elems, bytes)))
        return E_INVALIDARG_;
    void *psa = sa_create_vector(VT_ELEM, 0, count);
    if (!psa) return E_OUTOFMEMORY_;
    if (count > 0) {
        void *data = nullptr;
        HRESULT hr = sa_access(psa, &data);
        if (hr < 0) { sa_destroy(psa); return hr; }
        memcpy(data, elems, bytes);
        sa_unaccess(psa);
    }
    v.vt = (USHORT)(VT_ARRAY | VT_ELEM);
    v.byref = psa;
    if (!tt_probe_poke_copy(pvar, &v, sizeof v)) { sa_destroy(psa); return E_POINTER_; }
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_InitVariantFromBooleanArray(const BOOL *prgf, ULONG cElems, void *pvar)
{
    if (!pvar) return E_POINTER_;
    VAR v = {};
    if (!tt_probe_poke_copy(pvar, &v, sizeof v)) return E_POINTER_;
    if (cElems > 0) {
        size_t in_bytes = 0;
        if (!prgf || !tt::checked_mul((size_t)cElems, sizeof(BOOL), &in_bytes) || !tt_mem_readable(prgf, in_bytes))
            return E_INVALIDARG_;
    }
    void *psa = sa_create_vector(VT_BOOL, 0, cElems);
    if (!psa) return E_OUTOFMEMORY_;
    if (cElems > 0) {
        void *data = nullptr;
        HRESULT hr = sa_access(psa, &data);
        if (hr < 0) { sa_destroy(psa); return hr; }
        SHORT *dst = (SHORT *)data;
        for (ULONG i = 0; i < cElems; i++) dst[i] = prgf[i] ? (SHORT)-1 : (SHORT)0;
        sa_unaccess(psa);
    }
    v.vt = (USHORT)(VT_ARRAY | VT_BOOL);
    v.byref = psa;
    if (!tt_probe_poke_copy(pvar, &v, sizeof v)) { sa_destroy(psa); return E_POINTER_; }
    return S_OK;
}

static WINAPI HRESULT tt_InitVariantFromInt16Array(const SHORT *p, ULONG c, void *v)     { return init_var_arr_raw<SHORT, VT_I2>(p, c, v); }
static WINAPI HRESULT tt_InitVariantFromUInt16Array(const USHORT *p, ULONG c, void *v)   { return init_var_arr_raw<USHORT, VT_UI2>(p, c, v); }
static WINAPI HRESULT tt_InitVariantFromInt32Array(const LONG *p, ULONG c, void *v)      { return init_var_arr_raw<LONG, VT_I4>(p, c, v); }
static WINAPI HRESULT tt_InitVariantFromUInt32Array(const ULONG *p, ULONG c, void *v)    { return init_var_arr_raw<ULONG, VT_UI4>(p, c, v); }
static WINAPI HRESULT tt_InitVariantFromInt64Array(const int64_t *p, ULONG c, void *v)   { return init_var_arr_raw<int64_t, VT_I8>(p, c, v); }
static WINAPI HRESULT tt_InitVariantFromUInt64Array(const uint64_t *p, ULONG c, void *v) { return init_var_arr_raw<uint64_t, VT_UI8>(p, c, v); }
static WINAPI HRESULT tt_InitVariantFromDoubleArray(const double *p, ULONG c, void *v)   { return init_var_arr_raw<double, VT_R8>(p, c, v); }

static WINAPI TT_NOSP HRESULT tt_InitVariantFromFileTimeArray(const FILETIME_ps *prgf, ULONG cElems, void *pvar)
{
    VAR v = {};
    if (!pvar || !tt_probe_poke_copy(pvar, &v, sizeof v)) return E_POINTER_;
    if (cElems > 0) {
        size_t in_bytes = 0;
        if (!prgf || !tt::checked_mul((size_t)cElems, sizeof(FILETIME_ps), &in_bytes) || !tt_mem_readable(prgf, in_bytes))
            return E_INVALIDARG_;
    }
    void *psa = sa_create_vector(VT_DATE, 0, cElems);
    if (!psa) return E_OUTOFMEMORY_;
    if (cElems > 0) {
        void *data = nullptr;
        HRESULT hr = sa_access(psa, &data);
        if (hr < 0) { sa_destroy(psa); return hr; }
        double *dst = (double *)data;
        for (ULONG i = 0; i < cElems; i++) {
            double d = 0.0;
            if (!ft_to_date(&prgf[i], &d)) { sa_unaccess(psa); sa_destroy(psa); return E_INVALIDARG_; }
            dst[i] = d;
        }
        sa_unaccess(psa);
    }
    v.vt = (USHORT)(VT_ARRAY | VT_DATE);
    v.byref = psa;
    if (!tt_probe_poke_copy(pvar, &v, sizeof v)) { sa_destroy(psa); return E_POINTER_; }
    return S_OK;
}

static WINAPI HRESULT tt_InitVariantFromStringArray(const WCHAR *const *strs, ULONG cElems, void *pvar)
{
    VAR v = {};
    if (!pvar || !tt_probe_poke_copy(pvar, &v, sizeof v)) return E_POINTER_;
    if (cElems > 0) {
        size_t in_bytes = 0;
        if (!strs || !tt::checked_mul((size_t)cElems, sizeof(WCHAR *), &in_bytes) || !tt_mem_readable(strs, in_bytes))
            return E_INVALIDARG_;
    }
    void *psa = sa_create_vector(VT_BSTR, 0, cElems);
    if (!psa) return E_OUTOFMEMORY_;
    if (cElems > 0) {
        void *data = nullptr;
        HRESULT hr = sa_access(psa, &data);
        if (hr < 0) { sa_destroy(psa); return hr; }
        WCHAR **dst = (WCHAR **)data;
        for (ULONG i = 0; i < cElems; i++) {
            const WCHAR *s = nullptr;
            if (!tt_peek_copy(&s, &strs[i], sizeof s)) { sa_unaccess(psa); sa_destroy(psa); return E_INVALIDARG_; }
            std::u16string snap;
            bool oom = false;
            if (s && !tt_peek_guest_wstr(s, snap, false, &oom)) {
                sa_unaccess(psa); sa_destroy(psa);
                return oom ? E_OUTOFMEMORY_ : E_INVALIDARG_;
            }
            dst[i] = snap.size() <= kMaxBstrChars ? tt_alloc_bstr((const WCHAR *)snap.c_str(), snap.size()) : nullptr;
            if (!dst[i]) { sa_unaccess(psa); sa_destroy(psa); return E_OUTOFMEMORY_; }
        }
        sa_unaccess(psa);
    }
    v.vt = (USHORT)(VT_ARRAY | VT_BSTR);
    v.byref = psa;
    if (!tt_probe_poke_copy(pvar, &v, sizeof v)) { sa_destroy(psa); return E_POINTER_; }
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_InitVariantFromResource(HANDLE hinst, UINT id, void *pvar)
{
    if (!pvar || !tt_mem_writable(pvar, sizeof(VAR)) || !tt_poke_zero(pvar, sizeof(VAR))) return E_POINTER_;
    PROPVARIANT pv = {};
    HRESULT hr = tt_InitPropVariantFromResource(hinst, id, &pv);
    if (hr < 0) return hr;
    hr = tt_PropVariantToVariant(&pv, pvar);
    pv_clear(&pv);
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_InitVariantFromStrRet(void *pstrret, const void *pidl, void *pvar)
{
    if (!pvar || !tt_mem_writable(pvar, sizeof(VAR)) || !tt_poke_zero(pvar, sizeof(VAR))) return E_POINTER_;
    PROPVARIANT pv = {};
    HRESULT hr = tt_InitPropVariantFromStrRet(pstrret, pidl, &pv);
    if (hr < 0) return hr;
    hr = tt_PropVariantToVariant(&pv, pvar);
    pv_clear(&pv);
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_InitVariantFromVariantArrayElem(const void *varIn, ULONG iElem, void *varOut)
{
    VAR empty = {};
    if (!varOut || !tt_probe_poke_copy(varOut, &empty, sizeof empty)) return E_POINTER_;
    if (!varIn || !tt_mem_readable(varIn, sizeof(VAR))) return E_INVALIDARG_;
    PROPVARIANT pv = {}, elem = {};
    HRESULT hr = tt_VariantToPropVariant(varIn, &pv);
    if (hr < 0) return hr;
    hr = tt_InitPropVariantFromPropVariantVectorElem(&pv, iElem, &elem);
    pv_clear(&pv);
    if (hr < 0) return hr;
    hr = tt_PropVariantToVariant(&elem, varOut);
    pv_clear(&elem);
    return hr;
}

/* ---- Internal PropVariant scalar converters (calling existing mfplat/propsys exports) ---- */

static WINAPI TT_NOSP HRESULT pv_to_bool(const PROPVARIANT *p, BOOL *o)
{
    typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, BOOL *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "propsys", "PropVariantToBoolean");
    return fn ? fn(p, o) : E_FAIL_;
}
static WINAPI TT_NOSP HRESULT pv_to_i16(const PROPVARIANT *p, SHORT *o)   { return tt_PropVariantToInt16(p, o); }
static WINAPI TT_NOSP HRESULT pv_to_u16(const PROPVARIANT *p, USHORT *o)  { return tt_PropVariantToUInt16(p, o); }
static WINAPI TT_NOSP HRESULT pv_to_i32(const PROPVARIANT *p, LONG *o)
{
    typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, LONG *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "propsys", "PropVariantToInt32");
    return fn ? fn(p, o) : E_FAIL_;
}
static WINAPI TT_NOSP HRESULT pv_to_u32(const PROPVARIANT *p, ULONG *o)
{
    typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, ULONG *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "propsys", "PropVariantToUInt32");
    return fn ? fn(p, o) : E_FAIL_;
}
static WINAPI TT_NOSP HRESULT pv_to_i64(const PROPVARIANT *p, int64_t *o)
{
    typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, int64_t *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "propsys", "PropVariantToInt64");
    return fn ? fn(p, o) : E_FAIL_;
}
static WINAPI TT_NOSP HRESULT pv_to_u64(const PROPVARIANT *p, uint64_t *o)
{
    typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, uint64_t *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "propsys", "PropVariantToUInt64");
    return fn ? fn(p, o) : E_FAIL_;
}
static WINAPI TT_NOSP HRESULT pv_to_dbl(const PROPVARIANT *p, double *o)
{
    typedef HRESULT (WINAPI *fn_t)(const PROPVARIANT *, double *);
    static void *slot;
    auto fn = (fn_t)tt_cached_builtin(&slot, "propsys", "PropVariantToDouble");
    return fn ? fn(p, o) : E_FAIL_;
}
static WINAPI TT_NOSP HRESULT pv_to_ft(const PROPVARIANT *p, FILETIME_ps *o) { return tt_PropVariantToFileTime(p, 0, o); }

/* ---- PropVariantGet*Elem ---- */

template <class T, HRESULT (WINAPI *Conv)(const PROPVARIANT *, T *)>
static WINAPI TT_NOSP HRESULT pv_get_elem_t(const PROPVARIANT *p, ULONG idx, T *out)
{
    if (!out || !tt_mem_writable(out, sizeof(T)) || !tt_poke_zero(out, sizeof(T))) return E_POINTER_;
    PROPVARIANT elem = {};
    HRESULT hr = tt_InitPropVariantFromPropVariantVectorElem(p, idx, &elem);
    if (hr < 0) return hr;
    hr = Conv(&elem, out);
    pv_clear(&elem);
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_PropVariantGetBooleanElem(const PROPVARIANT *p, ULONG i, BOOL *o)        { return pv_get_elem_t<BOOL, pv_to_bool>(p, i, o); }
static WINAPI TT_NOSP HRESULT tt_PropVariantGetInt16Elem(const PROPVARIANT *p, ULONG i, SHORT *o)         { return pv_get_elem_t<SHORT, pv_to_i16>(p, i, o); }
static WINAPI TT_NOSP HRESULT tt_PropVariantGetUInt16Elem(const PROPVARIANT *p, ULONG i, USHORT *o)       { return pv_get_elem_t<USHORT, pv_to_u16>(p, i, o); }
static WINAPI TT_NOSP HRESULT tt_PropVariantGetInt32Elem(const PROPVARIANT *p, ULONG i, LONG *o)          { return pv_get_elem_t<LONG, pv_to_i32>(p, i, o); }
static WINAPI TT_NOSP HRESULT tt_PropVariantGetUInt32Elem(const PROPVARIANT *p, ULONG i, ULONG *o)        { return pv_get_elem_t<ULONG, pv_to_u32>(p, i, o); }
static WINAPI TT_NOSP HRESULT tt_PropVariantGetInt64Elem(const PROPVARIANT *p, ULONG i, int64_t *o)       { return pv_get_elem_t<int64_t, pv_to_i64>(p, i, o); }
static WINAPI TT_NOSP HRESULT tt_PropVariantGetUInt64Elem(const PROPVARIANT *p, ULONG i, uint64_t *o)     { return pv_get_elem_t<uint64_t, pv_to_u64>(p, i, o); }
static WINAPI TT_NOSP HRESULT tt_PropVariantGetDoubleElem(const PROPVARIANT *p, ULONG i, double *o)       { return pv_get_elem_t<double, pv_to_dbl>(p, i, o); }
static WINAPI TT_NOSP HRESULT tt_PropVariantGetFileTimeElem(const PROPVARIANT *p, ULONG i, FILETIME_ps *o){ return pv_get_elem_t<FILETIME_ps, pv_to_ft>(p, i, o); }

/* ---- PropVariantTo*Vector & VectorAlloc ---- */

template <class T, HRESULT (WINAPI *Conv)(const PROPVARIANT *, T *)>
static HRESULT pv_to_vec_t(const PROPVARIANT *p, T *prgn, ULONG crgn, ULONG *pcElem)
{
    if (!pcElem || !tt::com_poke_u32_ms(pcElem, 0)) return E_POINTER_;
    if (!p || !tt_mem_readable(p, sizeof(PV)) || (!prgn && crgn)) return E_INVALIDARG_;
    PV v = read_pv(p);
    if (v.vt == VT_EMPTY) return S_OK;
    ULONG n = tt_PropVariantGetElementCount(p);
    if (n > crgn) return HRESULT_INSUFFICIENT_BUFFER_;
    if (n > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(T), &bytes) || !tt_mem_writable(prgn, bytes))
            return E_INVALIDARG_;
        for (ULONG i = 0; i < n; i++) {
            HRESULT hr = pv_get_elem_t<T, Conv>(p, i, &prgn[i]);
            if (hr < 0) return hr;
        }
    }
    return tt::com_poke_u32_ms(pcElem, n) ? S_OK : E_POINTER_;
}

template <class T, HRESULT (WINAPI *Conv)(const PROPVARIANT *, T *)>
static inline __attribute__((always_inline)) HRESULT pv_to_vec_alloc_t(const PROPVARIANT *p, T **pprgn, ULONG *pcElem)
{
    if (!pprgn || !tt_mem_writable(pprgn, sizeof(T *)) || !pcElem || !tt_mem_writable(pcElem, sizeof(ULONG)))
        return E_POINTER_;
    if (!tt::com_clear(pprgn) || !tt::com_poke_u32_ms(pcElem, 0)) return E_POINTER_;
    if (!p || !tt_mem_readable(p, sizeof(PV))) return E_INVALIDARG_;
    PV v = read_pv(p);
    if (v.vt == VT_EMPTY) return S_OK;
    ULONG n = tt_PropVariantGetElementCount(p);
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(T), &bytes)) return E_OUTOFMEMORY_;
    T *arr = (T *)co_alloc(bytes);
    if (!arr) return E_OUTOFMEMORY_;
    ULONG got = 0;
    HRESULT hr = pv_to_vec_t<T, Conv>(p, arr, n, &got);
    if (hr < 0) { co_free(arr); return hr; }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pprgn), arr)) { co_free(arr); return E_POINTER_; }
    if (!tt::com_poke_u32_ms(pcElem, got)) {
        (void)tt::com_clear(pprgn);
        co_free(arr);
        return E_POINTER_;
    }
    return S_OK;
}

static WINAPI HRESULT tt_PropVariantToBooleanVector(const PROPVARIANT *p, BOOL *a, ULONG c, ULONG *n)             { return pv_to_vec_t<BOOL, pv_to_bool>(p, a, c, n); }
static WINAPI HRESULT tt_PropVariantToBooleanVectorAlloc(const PROPVARIANT *p, BOOL **a, ULONG *n)                { return pv_to_vec_alloc_t<BOOL, pv_to_bool>(p, a, n); }
static WINAPI HRESULT tt_PropVariantToInt16Vector(const PROPVARIANT *p, SHORT *a, ULONG c, ULONG *n)              { return pv_to_vec_t<SHORT, pv_to_i16>(p, a, c, n); }
static WINAPI HRESULT tt_PropVariantToInt16VectorAlloc(const PROPVARIANT *p, SHORT **a, ULONG *n)                 { return pv_to_vec_alloc_t<SHORT, pv_to_i16>(p, a, n); }
static WINAPI HRESULT tt_PropVariantToUInt16Vector(const PROPVARIANT *p, USHORT *a, ULONG c, ULONG *n)            { return pv_to_vec_t<USHORT, pv_to_u16>(p, a, c, n); }
static WINAPI HRESULT tt_PropVariantToUInt16VectorAlloc(const PROPVARIANT *p, USHORT **a, ULONG *n)               { return pv_to_vec_alloc_t<USHORT, pv_to_u16>(p, a, n); }
static WINAPI HRESULT tt_PropVariantToInt32Vector(const PROPVARIANT *p, LONG *a, ULONG c, ULONG *n)               { return pv_to_vec_t<LONG, pv_to_i32>(p, a, c, n); }
static WINAPI HRESULT tt_PropVariantToInt32VectorAlloc(const PROPVARIANT *p, LONG **a, ULONG *n)                  { return pv_to_vec_alloc_t<LONG, pv_to_i32>(p, a, n); }
static WINAPI HRESULT tt_PropVariantToUInt32VectorAlloc(const PROPVARIANT *p, ULONG **a, ULONG *n)                { return pv_to_vec_alloc_t<ULONG, pv_to_u32>(p, a, n); }
static WINAPI HRESULT tt_PropVariantToInt64Vector(const PROPVARIANT *p, int64_t *a, ULONG c, ULONG *n)            { return pv_to_vec_t<int64_t, pv_to_i64>(p, a, c, n); }
static WINAPI HRESULT tt_PropVariantToInt64VectorAlloc(const PROPVARIANT *p, int64_t **a, ULONG *n)               { return pv_to_vec_alloc_t<int64_t, pv_to_i64>(p, a, n); }
static WINAPI HRESULT tt_PropVariantToUInt64Vector(const PROPVARIANT *p, uint64_t *a, ULONG c, ULONG *n)          { return pv_to_vec_t<uint64_t, pv_to_u64>(p, a, c, n); }
static WINAPI HRESULT tt_PropVariantToUInt64VectorAlloc(const PROPVARIANT *p, uint64_t **a, ULONG *n)             { return pv_to_vec_alloc_t<uint64_t, pv_to_u64>(p, a, n); }
static WINAPI HRESULT tt_PropVariantToDoubleVector(const PROPVARIANT *p, double *a, ULONG c, ULONG *n)            { return pv_to_vec_t<double, pv_to_dbl>(p, a, c, n); }
static WINAPI HRESULT tt_PropVariantToDoubleVectorAlloc(const PROPVARIANT *p, double **a, ULONG *n)               { return pv_to_vec_alloc_t<double, pv_to_dbl>(p, a, n); }
static WINAPI HRESULT tt_PropVariantToFileTimeVector(const PROPVARIANT *p, FILETIME_ps *a, ULONG c, ULONG *n)     { return pv_to_vec_t<FILETIME_ps, pv_to_ft>(p, a, c, n); }
static WINAPI HRESULT tt_PropVariantToFileTimeVectorAlloc(const PROPVARIANT *p, FILETIME_ps **a, ULONG *n)        { return pv_to_vec_alloc_t<FILETIME_ps, pv_to_ft>(p, a, n); }

/* ---- PropVariantTo*WithDefault & StrRet ---- */

static bool pv_is_empty(const PROPVARIANT *p)
{
    if (!p || !tt_mem_readable(p, sizeof(PV))) return true;
    USHORT vt = read_pv(p).vt;
    return vt == VT_EMPTY || vt == VT_NULL;
}

static bool var_is_empty(const void *p)
{
    if (!p || !tt_mem_readable(p, sizeof(VAR))) return true;
    VAR v{}; memcpy(&v, p, sizeof v);
    return v.vt == VT_EMPTY || v.vt == VT_NULL;
}

static WINAPI TT_NOSP BOOL     tt_PropVariantToBooleanWithDefault(const PROPVARIANT *p, BOOL def)         { if (pv_is_empty(p)) return def; BOOL v = def; return (pv_to_bool(p, &v) >= 0) ? v : def; }
static WINAPI TT_NOSP SHORT    tt_PropVariantToInt16WithDefault(const PROPVARIANT *p, SHORT def)          { if (pv_is_empty(p)) return def; SHORT v = def; return (pv_to_i16(p, &v) >= 0) ? v : def; }
static WINAPI TT_NOSP USHORT   tt_PropVariantToUInt16WithDefault(const PROPVARIANT *p, USHORT def)        { if (pv_is_empty(p)) return def; USHORT v = def; return (pv_to_u16(p, &v) >= 0) ? v : def; }
static WINAPI TT_NOSP LONG     tt_PropVariantToInt32WithDefault(const PROPVARIANT *p, LONG def)           { if (pv_is_empty(p)) return def; LONG v = def; return (pv_to_i32(p, &v) >= 0) ? v : def; }
static WINAPI TT_NOSP int64_t  tt_PropVariantToInt64WithDefault(const PROPVARIANT *p, int64_t def)        { if (pv_is_empty(p)) return def; int64_t v = def; return (pv_to_i64(p, &v) >= 0) ? v : def; }
static WINAPI TT_NOSP uint64_t tt_PropVariantToUInt64WithDefault(const PROPVARIANT *p, uint64_t def)      { if (pv_is_empty(p)) return def; uint64_t v = def; return (pv_to_u64(p, &v) >= 0) ? v : def; }
static WINAPI TT_NOSP double   tt_PropVariantToDoubleWithDefault(const PROPVARIANT *p, double def)        { if (pv_is_empty(p)) return def; double v = def; return (pv_to_dbl(p, &v) >= 0) ? v : def; }

static WINAPI TT_NOSP HRESULT tt_PropVariantToStrRet(const PROPVARIANT *p, void *pstrret_raw)
{
    if (!pstrret_raw || !tt_mem_writable(pstrret_raw, tt_propsys_ext::STRRET_HDR_SIZE)) return E_POINTER_;
    WCHAR *s = nullptr;
    HRESULT hr = tt_PropVariantToStringAlloc(p, &s);
    if (hr < 0) return hr;
    struct StrRetHdr { UINT uType; WCHAR *pOleStr; } hdr = { 0 /* STRRET_WSTR */, s };
    static_assert(sizeof(StrRetHdr) == tt_propsys_ext::STRRET_HDR_SIZE, "StrRetHdr ABI size");
    if (!tt_poke_copy(pstrret_raw, &hdr, sizeof(hdr))) {
        co_free(s);
        return E_POINTER_;
    }
    return S_OK;
}

/* ---- VariantGet* & VariantTo* (delegating through VariantToPropVariant) ---- */

static WINAPI TT_NOSP ULONG tt_VariantGetElementCount(const void *pvar)
{
    if (!pvar || !tt_mem_readable(pvar, sizeof(VAR))) return 0;
    PROPVARIANT pv = {};
    if (tt_VariantToPropVariant(pvar, &pv) < 0) return 0;
    ULONG n = tt_PropVariantGetElementCount(&pv);
    pv_clear(&pv);
    return n;
}

template <class T, HRESULT (WINAPI *PvConv)(const PROPVARIANT *, T *)>
static WINAPI TT_NOSP HRESULT var_to_scalar_t(const void *pvar, T *out)
{
    T zero{};
    if (!out || !tt_probe_poke_copy(out, &zero, sizeof(T))) return E_POINTER_;
    if (!pvar || !tt_mem_readable(pvar, sizeof(VAR))) return E_INVALIDARG_;
    PROPVARIANT pv = {};
    HRESULT hr = tt_VariantToPropVariant(pvar, &pv);
    if (hr < 0) return hr;
    T tmp{};
    hr = PvConv(&pv, &tmp);
    pv_clear(&pv);
    if (hr < 0) return hr;
    return tt_probe_poke_copy(out, &tmp, sizeof(T)) ? hr : E_POINTER_;
}

template <class T, HRESULT (WINAPI *PvConv)(const PROPVARIANT *, T *)>
static WINAPI TT_NOSP HRESULT var_get_elem_t(const void *pvar, ULONG idx, T *out)
{
    if (!out || !tt_mem_writable(out, sizeof(T)) || !tt_poke_zero(out, sizeof(T))) return E_POINTER_;
    if (!pvar || !tt_mem_readable(pvar, sizeof(VAR))) return E_INVALIDARG_;
    PROPVARIANT pv = {};
    HRESULT hr = tt_VariantToPropVariant(pvar, &pv);
    if (hr < 0) return hr;
    T tmp{};
    hr = pv_get_elem_t<T, PvConv>(&pv, idx, &tmp);
    pv_clear(&pv);
    if (hr < 0) return hr;
    return tt_poke_copy(out, &tmp, sizeof(T)) ? hr : E_POINTER_;
}

template <class T, HRESULT (WINAPI *PvConv)(const PROPVARIANT *, T *)>
static HRESULT var_to_arr_t(const void *pvar, T *prgn, ULONG crgn, ULONG *pcElem)
{
    if (!pcElem || !tt::com_poke_u32_ms(pcElem, 0)) return E_POINTER_;
    if (!pvar || !tt_mem_readable(pvar, sizeof(VAR))) return E_INVALIDARG_;
    PROPVARIANT pv = {};
    HRESULT hr = tt_VariantToPropVariant(pvar, &pv);
    if (hr < 0) return hr;
    hr = pv_to_vec_t<T, PvConv>(&pv, prgn, crgn, pcElem);
    pv_clear(&pv);
    return hr;
}

template <class T, HRESULT (WINAPI *PvConv)(const PROPVARIANT *, T *)>
static HRESULT var_to_arr_alloc_t(const void *pvar, T **pprgn, ULONG *pcElem)
{
    if (!pprgn || !tt_mem_writable(pprgn, sizeof(T *)) || !pcElem || !tt_mem_writable(pcElem, sizeof(ULONG)))
        return E_POINTER_;
    if (!tt::com_clear(pprgn) || !tt::com_poke_u32_ms(pcElem, 0)) return E_POINTER_;
    if (!pvar || !tt_mem_readable(pvar, sizeof(VAR))) return E_INVALIDARG_;
    PROPVARIANT pv = {};
    HRESULT hr = tt_VariantToPropVariant(pvar, &pv);
    if (hr < 0) return hr;
    hr = pv_to_vec_alloc_t<T, PvConv>(&pv, pprgn, pcElem);
    pv_clear(&pv);
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_VariantGetBooleanElem(const void *v, ULONG i, BOOL *o)     { return var_get_elem_t<BOOL, pv_to_bool>(v, i, o); }
static WINAPI TT_NOSP HRESULT tt_VariantGetInt16Elem(const void *v, ULONG i, SHORT *o)      { return var_get_elem_t<SHORT, pv_to_i16>(v, i, o); }
static WINAPI TT_NOSP HRESULT tt_VariantGetUInt16Elem(const void *v, ULONG i, USHORT *o)    { return var_get_elem_t<USHORT, pv_to_u16>(v, i, o); }
static WINAPI TT_NOSP HRESULT tt_VariantGetInt32Elem(const void *v, ULONG i, LONG *o)       { return var_get_elem_t<LONG, pv_to_i32>(v, i, o); }
static WINAPI TT_NOSP HRESULT tt_VariantGetUInt32Elem(const void *v, ULONG i, ULONG *o)     { return var_get_elem_t<ULONG, pv_to_u32>(v, i, o); }
static WINAPI TT_NOSP HRESULT tt_VariantGetInt64Elem(const void *v, ULONG i, int64_t *o)    { return var_get_elem_t<int64_t, pv_to_i64>(v, i, o); }
static WINAPI TT_NOSP HRESULT tt_VariantGetUInt64Elem(const void *v, ULONG i, uint64_t *o)  { return var_get_elem_t<uint64_t, pv_to_u64>(v, i, o); }
static WINAPI TT_NOSP HRESULT tt_VariantGetDoubleElem(const void *v, ULONG i, double *o)    { return var_get_elem_t<double, pv_to_dbl>(v, i, o); }

static WINAPI TT_NOSP HRESULT tt_VariantGetStringElem(const void *pvar, ULONG idx, WCHAR **ppszVal)
{
    if (!tt::com_clear(ppszVal)) return E_POINTER_;
    if (!pvar || !tt_mem_readable(pvar, sizeof(VAR))) return E_INVALIDARG_;
    PROPVARIANT pv = {};
    HRESULT hr = tt_VariantToPropVariant(pvar, &pv);
    if (hr < 0) return hr;
    hr = tt_PropVariantGetStringElem(&pv, idx, ppszVal);
    pv_clear(&pv);
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_VariantToBoolean(const void *v, BOOL *o)      { return var_to_scalar_t<BOOL, pv_to_bool>(v, o); }
static WINAPI TT_NOSP HRESULT tt_VariantToInt16(const void *v, SHORT *o)       { return var_to_scalar_t<SHORT, pv_to_i16>(v, o); }
static WINAPI TT_NOSP HRESULT tt_VariantToUInt16(const void *v, USHORT *o)     { return var_to_scalar_t<USHORT, pv_to_u16>(v, o); }
static WINAPI TT_NOSP HRESULT tt_VariantToInt32(const void *v, LONG *o)        { return var_to_scalar_t<LONG, pv_to_i32>(v, o); }
static WINAPI TT_NOSP HRESULT tt_VariantToUInt32(const void *v, ULONG *o)      { return var_to_scalar_t<ULONG, pv_to_u32>(v, o); }
static WINAPI TT_NOSP HRESULT tt_VariantToInt64(const void *v, int64_t *o)     { return var_to_scalar_t<int64_t, pv_to_i64>(v, o); }
static WINAPI TT_NOSP HRESULT tt_VariantToUInt64(const void *v, uint64_t *o)   { return var_to_scalar_t<uint64_t, pv_to_u64>(v, o); }
static WINAPI TT_NOSP HRESULT tt_VariantToDouble(const void *v, double *o)     { return var_to_scalar_t<double, pv_to_dbl>(v, o); }

static WINAPI TT_NOSP BOOL     tt_VariantToBooleanWithDefault(const void *v, BOOL def)       { if (var_is_empty(v)) return def; BOOL x = def; return (tt_VariantToBoolean(v, &x) >= 0) ? x : def; }
static WINAPI TT_NOSP SHORT    tt_VariantToInt16WithDefault(const void *v, SHORT def)        { if (var_is_empty(v)) return def; SHORT x = def; return (tt_VariantToInt16(v, &x) >= 0) ? x : def; }
static WINAPI TT_NOSP USHORT   tt_VariantToUInt16WithDefault(const void *v, USHORT def)      { if (var_is_empty(v)) return def; USHORT x = def; return (tt_VariantToUInt16(v, &x) >= 0) ? x : def; }
static WINAPI TT_NOSP LONG     tt_VariantToInt32WithDefault(const void *v, LONG def)         { if (var_is_empty(v)) return def; LONG x = def; return (tt_VariantToInt32(v, &x) >= 0) ? x : def; }
static WINAPI TT_NOSP ULONG    tt_VariantToUInt32WithDefault(const void *v, ULONG def)       { if (var_is_empty(v)) return def; ULONG x = def; return (tt_VariantToUInt32(v, &x) >= 0) ? x : def; }
static WINAPI TT_NOSP int64_t  tt_VariantToInt64WithDefault(const void *v, int64_t def)      { if (var_is_empty(v)) return def; int64_t x = def; return (tt_VariantToInt64(v, &x) >= 0) ? x : def; }
static WINAPI TT_NOSP uint64_t tt_VariantToUInt64WithDefault(const void *v, uint64_t def)    { if (var_is_empty(v)) return def; uint64_t x = def; return (tt_VariantToUInt64(v, &x) >= 0) ? x : def; }
static WINAPI TT_NOSP double   tt_VariantToDoubleWithDefault(const void *v, double def)      { if (var_is_empty(v)) return def; double x = def; return (tt_VariantToDouble(v, &x) >= 0) ? x : def; }

static WINAPI HRESULT tt_VariantToBooleanArray(const void *v, BOOL *a, ULONG c, ULONG *n)          { return var_to_arr_t<BOOL, pv_to_bool>(v, a, c, n); }
static WINAPI HRESULT tt_VariantToBooleanArrayAlloc(const void *v, BOOL **a, ULONG *n)             { return var_to_arr_alloc_t<BOOL, pv_to_bool>(v, a, n); }
static WINAPI HRESULT tt_VariantToInt16Array(const void *v, SHORT *a, ULONG c, ULONG *n)           { return var_to_arr_t<SHORT, pv_to_i16>(v, a, c, n); }
static WINAPI HRESULT tt_VariantToInt16ArrayAlloc(const void *v, SHORT **a, ULONG *n)              { return var_to_arr_alloc_t<SHORT, pv_to_i16>(v, a, n); }
static WINAPI HRESULT tt_VariantToUInt16Array(const void *v, USHORT *a, ULONG c, ULONG *n)         { return var_to_arr_t<USHORT, pv_to_u16>(v, a, c, n); }
static WINAPI HRESULT tt_VariantToUInt16ArrayAlloc(const void *v, USHORT **a, ULONG *n)            { return var_to_arr_alloc_t<USHORT, pv_to_u16>(v, a, n); }
static WINAPI HRESULT tt_VariantToInt32Array(const void *v, LONG *a, ULONG c, ULONG *n)            { return var_to_arr_t<LONG, pv_to_i32>(v, a, c, n); }
static WINAPI HRESULT tt_VariantToInt32ArrayAlloc(const void *v, LONG **a, ULONG *n)               { return var_to_arr_alloc_t<LONG, pv_to_i32>(v, a, n); }
static WINAPI HRESULT tt_VariantToUInt32Array(const void *v, ULONG *a, ULONG c, ULONG *n)          { return var_to_arr_t<ULONG, pv_to_u32>(v, a, c, n); }
static WINAPI HRESULT tt_VariantToUInt32ArrayAlloc(const void *v, ULONG **a, ULONG *n)             { return var_to_arr_alloc_t<ULONG, pv_to_u32>(v, a, n); }
static WINAPI HRESULT tt_VariantToInt64Array(const void *v, int64_t *a, ULONG c, ULONG *n)         { return var_to_arr_t<int64_t, pv_to_i64>(v, a, c, n); }
static WINAPI HRESULT tt_VariantToInt64ArrayAlloc(const void *v, int64_t **a, ULONG *n)            { return var_to_arr_alloc_t<int64_t, pv_to_i64>(v, a, n); }
static WINAPI HRESULT tt_VariantToUInt64Array(const void *v, uint64_t *a, ULONG c, ULONG *n)       { return var_to_arr_t<uint64_t, pv_to_u64>(v, a, c, n); }
static WINAPI HRESULT tt_VariantToUInt64ArrayAlloc(const void *v, uint64_t **a, ULONG *n)          { return var_to_arr_alloc_t<uint64_t, pv_to_u64>(v, a, n); }
static WINAPI HRESULT tt_VariantToDoubleArray(const void *v, double *a, ULONG c, ULONG *n)         { return var_to_arr_t<double, pv_to_dbl>(v, a, c, n); }
static WINAPI HRESULT tt_VariantToDoubleArrayAlloc(const void *v, double **a, ULONG *n)            { return var_to_arr_alloc_t<double, pv_to_dbl>(v, a, n); }

static WINAPI TT_NOSP HRESULT tt_VariantToStringAlloc(const void *pvar, WCHAR **ppszOut)
{
    if (!tt::com_clear(ppszOut)) return E_POINTER_;
    if (!pvar || !tt_mem_readable(pvar, sizeof(VAR))) return E_INVALIDARG_;
    PROPVARIANT pv = {};
    HRESULT hr = tt_VariantToPropVariant(pvar, &pv);
    if (hr < 0) return hr;
    hr = tt_PropVariantToStringAlloc(&pv, ppszOut);
    pv_clear(&pv);
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_VariantToStringArray(const void *pvar, WCHAR **prgsz, ULONG crgsz, ULONG *pcElem)
{
    if (!pcElem || !tt::com_poke_u32_ms(pcElem, 0)) return E_POINTER_;
    if (!pvar || !tt_mem_readable(pvar, sizeof(VAR))) return E_INVALIDARG_;
    PROPVARIANT pv = {};
    HRESULT hr = tt_VariantToPropVariant(pvar, &pv);
    if (hr < 0) return hr;
    hr = tt_PropVariantToStringVector(&pv, prgsz, crgsz, pcElem);
    pv_clear(&pv);
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_VariantToStringArrayAlloc(const void *pvar, WCHAR ***prgsz, ULONG *pcElem)
{
    if (!prgsz || !tt_mem_writable(prgsz, sizeof(WCHAR **)) || !pcElem || !tt_mem_writable(pcElem, sizeof(ULONG)))
        return E_POINTER_;
    if (!tt::com_clear(prgsz) || !tt::com_poke_u32_ms(pcElem, 0)) return E_POINTER_;
    if (!pvar || !tt_mem_readable(pvar, sizeof(VAR))) return E_INVALIDARG_;
    PROPVARIANT pv = {};
    HRESULT hr = tt_VariantToPropVariant(pvar, &pv);
    if (hr < 0) return hr;
    hr = tt_PropVariantToStringVectorAlloc(&pv, prgsz, pcElem);
    pv_clear(&pv);
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_VariantToStrRet(const void *pvar, void *pstrret)
{
    if (!pstrret || !tt_mem_writable(pstrret, tt_propsys_ext::STRRET_HDR_SIZE)) return E_POINTER_;
    if (!pvar || !tt_mem_readable(pvar, sizeof(VAR))) return E_INVALIDARG_;
    PROPVARIANT pv = {};
    HRESULT hr = tt_VariantToPropVariant(pvar, &pv);
    if (hr < 0) return hr;
    hr = tt_PropVariantToStrRet(&pv, pstrret);
    pv_clear(&pv);
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_VariantToBuffer(const void *pvar, void *buf, UINT cb)
{
    if (!pvar || !tt_mem_readable(pvar, sizeof(VAR))) return E_INVALIDARG_;
    if (cb && (!buf || !tt_mem_writable(buf, cb))) return E_INVALIDARG_;
    PROPVARIANT pv = {};
    HRESULT hr = tt_VariantToPropVariant(pvar, &pv);
    if (hr < 0) return hr;
    hr = tt_PropVariantToBuffer(&pv, buf, cb);
    pv_clear(&pv);
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_VariantToFileTime(const void *pvar, DWORD flags, FILETIME_ps *pftOut)
{
    FILETIME_ps zero{};
    if (!pftOut || !tt_probe_poke_copy(pftOut, &zero, sizeof(zero))) return E_POINTER_;
    if (!pvar || !tt_mem_readable(pvar, sizeof(VAR))) return E_INVALIDARG_;
    PROPVARIANT pv = {};
    HRESULT hr = tt_VariantToPropVariant(pvar, &pv);
    if (hr < 0) return hr;
    hr = tt_PropVariantToFileTime(&pv, flags, pftOut);
    pv_clear(&pv);
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_VariantToDosDateTime(const void *pvar, WORD *pwDate, WORD *pwTime)
{
    if (!pwDate || !tt_mem_writable(pwDate, sizeof(WORD)) || !pwTime || !tt_mem_writable(pwTime, sizeof(WORD)))
        return E_POINTER_;
    WORD zero = 0;
    if (!tt_probe_poke_copy(pwDate, &zero, sizeof(zero)) || !tt_probe_poke_copy(pwTime, &zero, sizeof(zero)))
        return E_POINTER_;
    FILETIME_ps ft{};
    HRESULT hr = tt_VariantToFileTime(pvar, 0, &ft);
    if (hr < 0) return hr;
    typedef BOOL (WINAPI *ft_to_dos_t)(const FILETIME_ps *, WORD *, WORD *);
    static void *slot;
    auto pConv = (ft_to_dos_t)tt_cached_builtin(&slot, "kernel32", "FileTimeToDosDateTime");
    WORD d = 0, t = 0;
    if (!pConv || !pConv(&ft, &d, &t)) return E_FAIL_;
    if (!tt_probe_poke_copy(pwDate, &d, sizeof(d)) || !tt_probe_poke_copy(pwTime, &t, sizeof(t)))
        return E_POINTER_;
    return S_OK;
}

/* ---- StgSerializePropVariant / StgDeserializePropVariant ---- */

static WINAPI HRESULT tt_StgSerializePropVariant(const PROPVARIANT *ppropvar, void **ppProp, ULONG *pcb)
{
    if (!ppProp || !tt_mem_writable(ppProp, sizeof(*ppProp)) || !pcb || !tt_mem_writable(pcb, sizeof(*pcb)))
        return E_POINTER_;
    if (!tt::com_clear(ppProp) || !tt::com_poke_u32_ms(pcb, 0)) return E_POINTER_;
    if (!ppropvar || !tt_mem_readable(ppropvar, sizeof(PV))) return E_INVALIDARG_;
    PV v = read_pv(ppropvar);
    size_t total = 4;
    size_t wlen = 0;
    switch (v.vt) {
    case VT_EMPTY: case VT_NULL:
        break;
    case VT_I2: case VT_UI2: case VT_BOOL:
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR:
        total = 8;
        break;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: case VT_FILETIME_:
        total = 12;
        break;
    case VT_CLSID:
        if (!v.puuid || !tt_mem_readable(v.puuid, sizeof(GUID))) return E_INVALIDARG_;
        total = 4 + sizeof(GUID);
        break;
    case VT_LPWSTR: {
        if (v.pwszVal && !tt_peek_len(v.pwszVal, &wlen)) return E_INVALIDARG_;
        size_t chars = 0, payload = 0, padded = 0;
        if (!tt::checked_add(wlen, (size_t)1, &chars) ||
            !tt::checked_mul(chars, sizeof(WCHAR), &payload) ||
            !tt::checked_add(payload, (size_t)3, &padded))
            return E_OUTOFMEMORY_;
        padded &= ~(size_t)3u;
        if (!tt::checked_add((size_t)8, padded, &total) || total > (size_t)UINT32_MAX) return E_OUTOFMEMORY_;
        break;
    }
    case VT_BLOB: {
        uint32_t cb = v.blob.cbSize;
        if (cb && (!v.blob.pBlobData || !tt_mem_readable(v.blob.pBlobData, cb))) return E_INVALIDARG_;
        size_t padded = 0;
        if (!tt::checked_add((size_t)cb, (size_t)3, &padded)) return E_OUTOFMEMORY_;
        padded &= ~(size_t)3u;
        if (!tt::checked_add((size_t)8, padded, &total) || total > (size_t)UINT32_MAX) return E_OUTOFMEMORY_;
        break;
    }
    default:
        return (HRESULT)0x80030057u; /* STG_E_INVALIDPARAMETER */
    }
    BYTE *mem = (BYTE *)co_alloc(total);
    if (!mem) return E_OUTOFMEMORY_;
    memset(mem, 0, total);
    uint32_t vt32 = (uint32_t)v.vt;
    memcpy(mem, &vt32, 4);
    switch (v.vt) {
    case VT_EMPTY: case VT_NULL:
        break;
    case VT_I2: case VT_UI2: case VT_BOOL:
        memcpy(mem + 4, &v.uiVal, 2);
        break;
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR:
        memcpy(mem + 4, &v.ulVal, 4);
        break;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: case VT_FILETIME_:
        memcpy(mem + 4, &v.uhVal, 8);
        break;
    case VT_CLSID:
        memcpy(mem + 4, v.puuid, sizeof(GUID));
        break;
    case VT_LPWSTR: {
        uint32_t chars = (uint32_t)(wlen + 1);
        memcpy(mem + 4, &chars, 4);
        if (wlen) memcpy(mem + 8, v.pwszVal, wlen * sizeof(WCHAR));
        break;
    }
    case VT_BLOB: {
        uint32_t cb = v.blob.cbSize;
        memcpy(mem + 4, &cb, 4);
        if (cb) memcpy(mem + 8, v.blob.pBlobData, cb);
        break;
    }
    }
    if (!tt::com_poke_ptr_ms(ppProp, mem)) { co_free(mem); return E_POINTER_; }
    if (!tt::com_poke_u32_ms(pcb, (ULONG)total)) {
        (void)tt::com_clear(ppProp);
        co_free(mem);
        return E_POINTER_;
    }
    return S_OK;
}

static WINAPI HRESULT tt_StgDeserializePropVariant(const void *pProp, ULONG cbMax, PROPVARIANT *ppropvar)
{
    PV empty = {};
    if (!try_write_pv(ppropvar, empty)) return E_POINTER_;
    if (!pProp || cbMax < 4 || !tt_mem_readable(pProp, cbMax)) return E_INVALIDARG_;
    const BYTE *b = (const BYTE *)pProp;
    uint32_t vt = 0;
    memcpy(&vt, b, 4);
    if (vt > 0xFFFFu) return E_INVALIDARG_;
    switch ((USHORT)vt) {
    case VT_EMPTY: case VT_NULL:
        empty.vt = (USHORT)vt;
        return try_write_pv(ppropvar, empty) ? S_OK : E_POINTER_;
    case VT_I2: case VT_UI2: case VT_BOOL:
        if (cbMax < 8) return E_INVALIDARG_;
        empty.vt = (USHORT)vt;
        memcpy(&empty.uiVal, b + 4, 2);
        return try_write_pv(ppropvar, empty) ? S_OK : E_POINTER_;
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR:
        if (cbMax < 8) return E_INVALIDARG_;
        empty.vt = (USHORT)vt;
        memcpy(&empty.ulVal, b + 4, 4);
        return try_write_pv(ppropvar, empty) ? S_OK : E_POINTER_;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: case VT_FILETIME_:
        if (cbMax < 12) return E_INVALIDARG_;
        empty.vt = (USHORT)vt;
        memcpy(&empty.uhVal, b + 4, 8);
        return try_write_pv(ppropvar, empty) ? S_OK : E_POINTER_;
    case VT_CLSID: {
        if (cbMax < 4 + sizeof(GUID)) return E_INVALIDARG_;
        GUID g{}; memcpy(&g, b + 4, sizeof(GUID));
        return tt_InitPropVariantFromCLSID(&g, ppropvar);
    }
    case VT_LPWSTR: {
        if (cbMax < 8) return E_INVALIDARG_;
        uint32_t chars = 0; memcpy(&chars, b + 4, 4);
        size_t bytes = 0;
        if (chars == 0 || !tt::checked_mul((size_t)chars, sizeof(WCHAR), &bytes) || bytes > cbMax - 8)
            return E_INVALIDARG_;
        WCHAR *s = (WCHAR *)co_alloc(bytes);
        if (!s) return E_OUTOFMEMORY_;
        memcpy(s, b + 8, bytes);
        s[chars - 1] = 0;
        empty.vt = VT_LPWSTR;
        empty.pwszVal = s;
        if (!try_write_pv(ppropvar, empty)) { co_free(s); return E_POINTER_; }
        return S_OK;
    }
    case VT_BLOB: {
        if (cbMax < 8) return E_INVALIDARG_;
        uint32_t cb = 0; memcpy(&cb, b + 4, 4);
        if (cb > cbMax - 8) return E_INVALIDARG_;
        BYTE *d = (BYTE *)co_alloc(cb);
        if (!d) return E_OUTOFMEMORY_;
        if (cb) memcpy(d, b + 8, cb);
        empty.vt = VT_BLOB;
        empty.blob.cbSize = cb;
        empty.blob.pBlobData = d;
        if (!try_write_pv(ppropvar, empty)) { co_free(d); return E_POINTER_; }
        return S_OK;
    }
    default:
        return E_INVALIDARG_;
    }
}

/* ---- Additional PS* helpers ---- */

static WINAPI HRESULT tt_PSEnumeratePropertyDescriptions(int filterOn, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER_;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG_;
    PropertySystemImpl *ps = new (std::nothrow) PropertySystemImpl();
    if (!ps) return E_OUTOFMEMORY_;
    HRESULT hr = ps->EnumeratePropertyDescriptions(filterOn, riid, ppv);
    ps->Release();
    return hr;
}

static WINAPI HRESULT tt_PSFormatForDisplay(const PROPERTYKEY *key, const PROPVARIANT *pv, DWORD pdff, WCHAR *pszText, DWORD cchText)
{
    if (!key || !pv || !pszText || !cchText) return E_INVALIDARG_;
    PropertySystemImpl *ps = new (std::nothrow) PropertySystemImpl();
    if (!ps) return E_OUTOFMEMORY_;
    HRESULT hr = ps->FormatForDisplay(key, pv, pdff, pszText, cchText);
    ps->Release();
    return hr;
}

static WINAPI HRESULT tt_PSFormatForDisplayAlloc(const PROPERTYKEY *key, const PROPVARIANT *pv, DWORD pdff, WCHAR **ppszDisplay)
{
    if (!tt::com_clear(ppszDisplay)) return E_POINTER_;
    if (!key || !pv) return E_INVALIDARG_;
    PropertySystemImpl *ps = new (std::nothrow) PropertySystemImpl();
    if (!ps) return E_OUTOFMEMORY_;
    HRESULT hr = ps->FormatForDisplayAlloc(key, pv, pdff, ppszDisplay);
    ps->Release();
    return hr;
}

static WINAPI HRESULT tt_PSFormatPropertyValue(IPropertyStore_ *pps, IPropertyDescription_ *ppd, DWORD pdff, WCHAR **ppszDisplay)
{
    if (!tt::com_clear(ppszDisplay)) return E_POINTER_;
    if (!tt_probe_com_slots(pps, { 5 }, false) || !tt_probe_com_slots(ppd, { 3, 22 }, false)) return E_INVALIDARG_;
    struct FmtBuf { PROPERTYKEY key; PROPVARIANT pv; };
    auto *fb = (FmtBuf *)tt_heap_alloc(sizeof(FmtBuf), true);
    if (!fb) return E_OUTOFMEMORY_;
    HRESULT hr;
    {
        tt::UnwindUndo alloc_undo(fb, tt_heap_free);
        { tt::AppCall app; hr = ppd->GetPropertyKey(&fb->key); }
        if (hr >= 0) { tt::AppCall app; hr = pps->GetValue(&fb->key, &fb->pv); }
        alloc_undo.end();
    }
    if (hr < 0) { tt_heap_free(fb); return hr; }
    {
        tt::UnwindUndo pv_undo(fb, [](void *p) {
            auto *b = static_cast<FmtBuf *>(p);
            PROPVARIANT tmp = b->pv;
            tt_heap_free(b);
            pv_clear(&tmp);
        });
        { tt::AppCall app; hr = ppd->FormatForDisplay(&fb->pv, pdff, ppszDisplay); }
        pv_undo.end();
    }
    PROPVARIANT tmp = fb->pv;
    tt_heap_free(fb);
    pv_clear(&tmp);
    return hr;
}

static WINAPI HRESULT tt_PSCoerceToCanonicalValue(const PROPERTYKEY *key, PROPVARIANT *ppropvar)
{
    if (!key || !ppropvar || !tt_mem_readable(key, sizeof(*key)) || !tt_mem_writable(ppropvar, sizeof(PV)))
        return E_INVALIDARG_;
    IPropertyDescription_ *pd = nullptr;
    HRESULT hr = tt_PSGetPropertyDescription(key, &IID_IPropertyDescription_, (void **)&pd);
    if (hr < 0 || !pd) return S_OK;
    hr = pd->CoerceToCanonicalValue(ppropvar);
    pd->Release();
    return hr;
}

static WINAPI HRESULT tt_PSGetPropertyValue(IPropertyStore_ *pps, IPropertyDescription_ *ppd, PROPVARIANT *ppropvar)
{
    PV empty = {};
    if (!try_write_pv(ppropvar, empty)) return E_POINTER_;
    if (!tt_probe_com_slots(pps, { 5 }, false) || !tt_probe_com_slots(ppd, { 3 }, false)) return E_INVALIDARG_;
    PROPERTYKEY key{};
    HRESULT hr;
    { tt::AppCall app; hr = ppd->GetPropertyKey(&key); }
    if (hr < 0) return hr;
    tt::AppCall app;
    return pps->GetValue(&key, ppropvar);
}

static WINAPI HRESULT tt_PSSetPropertyValue(IPropertyStore_ *pps, IPropertyDescription_ *ppd, const PROPVARIANT *propvar)
{
    if (!tt_probe_com_slots(pps, { 6 }, false) || !tt_probe_com_slots(ppd, { 3 }, false) ||
        !propvar || !tt_mem_readable(propvar, sizeof(PV)))
        return E_INVALIDARG_;
    PROPERTYKEY key{};
    HRESULT hr;
    { tt::AppCall app; hr = ppd->GetPropertyKey(&key); }
    if (hr < 0) return hr;
    tt::AppCall app;
    return pps->SetValue(&key, propvar);
}

static WINAPI HRESULT tt_PSCreateAdapterFromPropertyStore(IPropertyStore_ *pps, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER_;
    if (!tt_probe_com_slots(pps, { 0 }, false) || !riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG_;
    tt::AppCall app;
    return pps->QueryInterface(*riid, ppv);
}

static WINAPI HRESULT tt_PSCreateMultiplexPropertyStore(tt::IUnknown **prgpunkStores, DWORD cStores, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER_;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG_;
    GUID target = read_guid(riid);
    if (cStores) {
        if (!prgpunkStores) return E_INVALIDARG_;
        size_t in_bytes = 0;
        if (!tt::checked_mul((size_t)cStores, sizeof(void *), &in_bytes) ||
            !tt_mem_readable(prgpunkStores, in_bytes))
            return E_INVALIDARG_;
    }
    MemoryPropertyStore *m = new (std::nothrow) MemoryPropertyStore();
    if (!m) return E_OUTOFMEMORY_;
    tt::CallRefs refs;
    refs.hold(m, ps_com_rel);
    for (DWORD i = 0; i < cStores; i++) {
        void *store_raw = nullptr;
        if (!tt_peek_ptr(prgpunkStores + i, &store_raw)) return E_INVALIDARG_;
        tt::IUnknown *store_unk = static_cast<tt::IUnknown *>(store_raw);
        if (!store_unk) continue;
        if (!tt_probe_com_slots(store_unk, { 0 }, false)) return E_INVALIDARG_;
        IPropertyStore_ *ps = nullptr;
        HRESULT qhr = with_sg(IID_IPropertyStore_, [&](const GUID &g) { tt::AppCall app; return store_unk->QueryInterface(g, (void **)&ps); });
        if (qhr >= 0 && ps) {
            refs.hold(ps, ps_com_rel);
            if (tt_probe_com_slots(ps, { 3, 4, 5 }, false)) {
                DWORD cnt = 0;
                HRESULT chr = E_FAIL;
                { tt::AppCall app; chr = ps->GetCount(&cnt); }
                if (chr >= 0) {
                    for (DWORD j = 0; j < cnt; j++) {
                        PROPERTYKEY k{};
                        HRESULT ahr = E_FAIL;
                        { tt::AppCall app; ahr = ps->GetAt(j, &k); }
                        if (ahr < 0) return ahr;
                        PROPVARIANT cur = {};
                        m->GetValue(&k, &cur);
                        PV cv = read_pv(&cur);
                        pv_clear(&cur);
                        if (cv.vt == VT_EMPTY) {
                            PROPVARIANT val = {};
                            HRESULT vhr = E_FAIL;
                            { tt::AppCall app; vhr = ps->GetValue(&k, &val); }
                            if (vhr >= 0) {
                                HRESULT shr = m->SetValue(&k, &val);
                                pv_clear(&val);
                                if (shr < 0) return shr;
                            }
                        }
                    }
                }
            }
            refs.undo(ps);
        }
    }
    void *res = nullptr;
    HRESULT hr = m->QueryInterface(target, &res);
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(ppv, static_cast<tt::IUnknown *>(res));
}

static WINAPI HRESULT tt_PSCreateDelayedMultiplexPropertyStore(DWORD flags, void *pdpsf, const DWORD *rgStoreIds,
                                                              DWORD cStores, const GUID *riid, void **ppv)
{
    (void)flags; (void)pdpsf; (void)rgStoreIds; (void)cStores;
    if (!tt::com_clear(ppv)) return E_POINTER_;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG_;
    return tt_PSCreateMemoryPropertyStore(riid, ppv);
}

static WINAPI HRESULT tt_PSCreateSimplePropertyChange(DWORD flags, const PROPERTYKEY *key, const PROPVARIANT *propvar,
                                                     const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER_;
    if (!key || !riid || !tt_mem_readable(key, sizeof(*key)) || !tt_mem_readable(riid, sizeof(*riid)))
        return E_INVALIDARG_;
    if (propvar && !tt_mem_readable(propvar, sizeof(PV))) return E_INVALIDARG_;
    PROPVARIANT copied = {};
    if (propvar) {
        HRESULT chr = pv_copy(&copied, propvar);
        if (chr < 0) return chr;
    }
    auto *chg = new (std::nothrow) tt_propsys_ext::SimplePropertyChange(flags, read_pkey(key), copied);
    if (!chg) { pv_clear(&copied); return E_OUTOFMEMORY_; }
    HRESULT hr = chg->QueryInterface(*riid, ppv);
    chg->Release();
    return hr;
}

static WINAPI HRESULT tt_PSCreatePropertyChangeArray(const PROPERTYKEY *rgpropkey, const DWORD *rgflags,
                                                    const PROPVARIANT *rgpropvar, UINT cChanges,
                                                    const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER_;
    if (!riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG_;
    if (cChanges > 0) {
        if (!rgpropkey || !rgflags || !rgpropvar) return E_INVALIDARG_;
        size_t kbytes = 0, fbytes = 0, vbytes = 0;
        if (!tt::checked_mul((size_t)cChanges, sizeof(PROPERTYKEY), &kbytes) ||
            !tt::checked_mul((size_t)cChanges, sizeof(DWORD), &fbytes) ||
            !tt::checked_mul((size_t)cChanges, sizeof(PV), &vbytes) ||
            !tt_mem_readable(rgpropkey, kbytes) ||
            !tt_mem_readable(rgflags, fbytes) ||
            !tt_mem_readable(rgpropvar, vbytes))
            return E_INVALIDARG_;
    }
    auto *arr = new (std::nothrow) tt_propsys_ext::PropertyChangeArrayImpl();
    if (!arr) return E_OUTOFMEMORY_;
    tt::UnwindUndo arr_undo(arr, [](void *p) { if (p) static_cast<tt_propsys_ext::PropertyChangeArrayImpl *>(p)->Release(); });
    for (UINT i = 0; i < cChanges; i++) {
        PROPVARIANT copied = {};
        HRESULT chr = pv_copy(&copied, &rgpropvar[i]);
        if (chr < 0) { arr_undo.end(); arr->Release(); return chr; }
        auto *c = new (std::nothrow) tt_propsys_ext::SimplePropertyChange(rgflags[i], read_pkey(&rgpropkey[i]), copied);
        if (!c) { pv_clear(&copied); arr_undo.end(); arr->Release(); return E_OUTOFMEMORY_; }
        arr->Append(c);
        c->Release();
    }
    arr_undo.end();
    HRESULT hr = arr->QueryInterface(*riid, ppv);
    arr->Release();
    return hr;
}

static WINAPI HRESULT tt_PSGetItemPropertyHandler(tt::IUnknown *punkItem, BOOL fReadWrite, const GUID *riid, void **ppv)
{
    (void)fReadWrite;
    if (!tt::com_clear(ppv)) return E_POINTER_;
    if (!tt_probe_com_iface(punkItem, 3, true) || !riid || !tt_mem_readable(riid, sizeof(*riid))) return E_INVALIDARG_;
    HRESULT hr;
    { tt::AppCall app; hr = punkItem->QueryInterface(*riid, ppv); }
    if (hr >= 0) return hr;
    return tt_PSCreateMemoryPropertyStore(riid, ppv);
}

static WINAPI HRESULT tt_PSGetItemPropertyHandlerWithCreateObject(tt::IUnknown *punkItem, BOOL fReadWrite,
                                                                  tt::IUnknown *punkCreateObject,
                                                                  const GUID *riid, void **ppv)
{
    (void)punkCreateObject;
    return tt_PSGetItemPropertyHandler(punkItem, fReadWrite, riid, ppv);
}

static WINAPI HRESULT tt_PSGetPropertyFromPropertyStorage(const void *psps, DWORD cb, const PROPERTYKEY *rpkey, PROPVARIANT *ppropvar)
{
    PV empty = {};
    if (!try_write_pv(ppropvar, empty)) return E_POINTER_;
    if (!psps || !cb || !rpkey || !tt_mem_readable(psps, cb) || !tt_mem_readable(rpkey, sizeof(*rpkey)))
        return E_INVALIDARG_;
    MemoryPropertyStore *store = new (std::nothrow) MemoryPropertyStore();
    if (!store) return E_OUTOFMEMORY_;
    HRESULT hr = store->set_property_storage(psps, cb);
    if (hr >= 0) hr = store->GetValue(rpkey, ppropvar);
    store->Release();
    return hr;
}

static WINAPI HRESULT tt_PSGetNamedPropertyFromPropertyStorage(const void *psps, DWORD cb, const WCHAR *pszName, PROPVARIANT *ppropvar)
{
    PV empty = {};
    if (!try_write_pv(ppropvar, empty)) return E_POINTER_;
    if (!psps || !cb || !pszName || !tt_mem_readable(psps, cb)) return E_INVALIDARG_;
    std::u16string name;
    bool oom = false;
    if (!tt_peek_guest_wstr(pszName, name, false, &oom))
        return oom ? E_OUTOFMEMORY_ : E_INVALIDARG_;
    if (name.empty()) return E_INVALIDARG_;
    MemoryPropertyStore *store = new (std::nothrow) MemoryPropertyStore();
    if (!store) return E_OUTOFMEMORY_;
    HRESULT hr = store->set_property_storage(psps, cb);
    if (hr >= 0) hr = store->get_named_value((const WCHAR *)name.c_str(), ppropvar);
    store->Release();
    return hr;
}

static WINAPI HRESULT tt_PSLookupPropertyHandlerCLSID(const WCHAR *pszFilePath, GUID *pclsid)
{
    GUID zero{};
    if (!pclsid || !tt_probe_poke_copy(pclsid, &zero, sizeof(zero))) return E_POINTER_;
    if (!pszFilePath) return E_INVALIDARG_;
    std::u16string path;
    bool oom = false;
    if (!tt_peek_guest_wstr(pszFilePath, path, false, &oom))
        return oom ? E_OUTOFMEMORY_ : E_INVALIDARG_;
    if (path.empty()) return E_INVALIDARG_;
    return (HRESULT)0x80040154u; /* REGDB_E_CLASSNOTREG */
}

static HRESULT create_mem_store(const GUID &iid, void **out)
{
    MemoryPropertyStore *s = new (std::nothrow) MemoryPropertyStore();
    if (!s) return E_OUTOFMEMORY_;
    HRESULT hr = s->QueryInterface(iid, out);
    s->Release();
    return hr;
}
TT_COM_CLASS(InMemoryPropertyStore, CLSID_InMemoryPropertyStore_, create_mem_store)

static HRESULT create_prop_system(const GUID &iid, void **out)
{
    PropertySystemImpl *ps = new (std::nothrow) PropertySystemImpl();
    if (!ps) return E_OUTOFMEMORY_;
    HRESULT hr = ps->QueryInterface(iid, out);
    ps->Release();
    return hr;
}
TT_COM_CLASS(PropertySystem, CLSID_PropertySystem_, create_prop_system)

static WINAPI HRESULT tt_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER_;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG_;
    GUID clsid = read_guid(rclsid);
    if (clsid == CLSID_InMemoryPropertyStore_) {
        MemStoreFactory *f = new (std::nothrow) MemStoreFactory();
        if (!f) return E_OUTOFMEMORY_;
        HRESULT hr = f->QueryInterface(*riid, ppv);
        f->Release();
        return hr;
    }
    if (clsid == CLSID_PropertySystem_) {
        PropSystemFactory *f = new (std::nothrow) PropSystemFactory();
        if (!f) return E_OUTOFMEMORY_;
        HRESULT hr = f->QueryInterface(*riid, ppv);
        f->Release();
        return hr;
    }
    return CLASS_E_CLASSNOTAVAILABLE_;
}

static WINAPI HRESULT tt_DllCanUnloadNow() { return S_OK; }
static WINAPI HRESULT tt_DllRegisterServer() { return S_OK; }
static WINAPI HRESULT tt_DllUnregisterServer() { return S_OK; }

/* ================================================================== Win26100 PROPSYS Extensions (39) */

static HRESULT pb_read_var(IPropertyBag_ps *bag, const WCHAR *name, USHORT vt, PROPVARIANT *out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke_zero(out, sizeof(*out))) return E_INVALIDARG;
    size_t nlen = 0;
    if (!bag || !name || !tt_peek_len(name, &nlen) || !tt_probe_com_slots(bag, { 3 }, false))
        return E_INVALIDARG;
    PROPVARIANT tmp{};
    tmp.vt = vt;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = bag->Read(name, &tmp, nullptr); }
    if (hr < 0) return hr;
    if (vt != VT_EMPTY && tmp.vt != vt) {
        PROPVARIANT conv{};
        HRESULT chr = tt_PropVariantChangeType(&conv, &tmp, 0, vt);
        tt_VariantClear((VARIANT *)&tmp);
        if (chr < 0) return chr;
        tmp = conv;
    }
    if (!tt_poke_copy(out, &tmp, sizeof(tmp))) {
        tt_VariantClear((VARIANT *)&tmp);
        return E_POINTER_;
    }
    return S_OK;
}
static HRESULT pb_write_var(IPropertyBag_ps *bag, const WCHAR *name, PROPVARIANT *var)
{
    size_t nlen = 0;
    if (!bag || !name || !var || !tt_peek_len(name, &nlen) || !tt_probe_com_slots(bag, { 4 }, false))
        return E_INVALIDARG;
    tt::AppCall app;
    return bag->Write(name, var);
}
static void pb_var_clear(PROPVARIANT *v)
{
    tt_VariantClear((VARIANT *)v);
}

static WINAPI HRESULT tt_PSPropertyBag_ReadType(IPropertyBag_ps *bag, const WCHAR *name, PROPVARIANT *pvar, USHORT vt)
{
    if (!pvar || !tt_mem_writable(pvar, sizeof(*pvar))) return E_INVALIDARG;
    return pb_read_var(bag, name, vt, pvar);
}
static WINAPI HRESULT tt_PSPropertyBag_Delete(IPropertyBag_ps *bag, const WCHAR *name)
{
    PROPVARIANT empty{};
    empty.vt = VT_EMPTY;
    return pb_write_var(bag, name, &empty);
}
static WINAPI HRESULT tt_PSPropertyBag_ReadBOOL(IPropertyBag_ps *bag, const WCHAR *name, BOOL *val)
{
    if (!val || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(val), FALSE)) return E_INVALIDARG;
    PROPVARIANT v{};
    HRESULT hr = pb_read_var(bag, name, VT_BOOL, &v);
    if (hr >= 0) {
        BOOL b = v.boolVal ? TRUE : FALSE;
        pb_var_clear(&v);
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(val), (uint32_t)b)) return E_POINTER_;
    }
    return hr;
}
static WINAPI HRESULT tt_PSPropertyBag_WriteBOOL(IPropertyBag_ps *bag, const WCHAR *name, BOOL val)
{
    PROPVARIANT v{}; v.vt = VT_BOOL; v.boolVal = val ? -1 : 0;
    return pb_write_var(bag, name, &v);
}
static WINAPI HRESULT tt_PSPropertyBag_ReadDWORD(IPropertyBag_ps *bag, const WCHAR *name, DWORD *val)
{
    if (!val || !tt::com_poke_u32_ms(val, 0)) return E_INVALIDARG;
    PROPVARIANT v{};
    HRESULT hr = pb_read_var(bag, name, VT_UI4, &v);
    if (hr >= 0) {
        DWORD d = v.ulVal;
        pb_var_clear(&v);
        if (!tt::com_poke_u32_ms(val, d)) return E_POINTER_;
    }
    return hr;
}
static WINAPI HRESULT tt_PSPropertyBag_WriteDWORD(IPropertyBag_ps *bag, const WCHAR *name, DWORD val)
{
    PROPVARIANT v{}; v.vt = VT_UI4; v.ulVal = val;
    return pb_write_var(bag, name, &v);
}
static WINAPI HRESULT tt_PSPropertyBag_ReadInt(IPropertyBag_ps *bag, const WCHAR *name, int *val)
{
    if (!val || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(val), 0)) return E_INVALIDARG;
    PROPVARIANT v{};
    HRESULT hr = pb_read_var(bag, name, VT_I4, &v);
    if (hr >= 0) {
        uint32_t d = (uint32_t)v.lVal;
        pb_var_clear(&v);
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(val), d)) return E_POINTER_;
    }
    return hr;
}
static WINAPI HRESULT tt_PSPropertyBag_WriteInt(IPropertyBag_ps *bag, const WCHAR *name, int val)
{
    PROPVARIANT v{}; v.vt = VT_I4; v.lVal = (LONG)val;
    return pb_write_var(bag, name, &v);
}
static WINAPI HRESULT tt_PSPropertyBag_ReadLONG(IPropertyBag_ps *bag, const WCHAR *name, LONG *val)
{
    if (!val || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(val), 0)) return E_INVALIDARG;
    PROPVARIANT v{};
    HRESULT hr = pb_read_var(bag, name, VT_I4, &v);
    if (hr >= 0) {
        uint32_t d = (uint32_t)v.lVal;
        pb_var_clear(&v);
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(val), d)) return E_POINTER_;
    }
    return hr;
}
static WINAPI HRESULT tt_PSPropertyBag_WriteLONG(IPropertyBag_ps *bag, const WCHAR *name, LONG val)
{
    PROPVARIANT v{}; v.vt = VT_I4; v.lVal = val;
    return pb_write_var(bag, name, &v);
}
static WINAPI HRESULT tt_PSPropertyBag_ReadSHORT(IPropertyBag_ps *bag, const WCHAR *name, SHORT *val)
{
    SHORT zero = 0;
    if (!val || !tt_probe_poke_copy(val, &zero, sizeof(zero))) return E_INVALIDARG;
    PROPVARIANT v{};
    HRESULT hr = pb_read_var(bag, name, VT_I2, &v);
    if (hr >= 0) {
        SHORT s = v.boolVal;
        pb_var_clear(&v);
        if (!tt_probe_poke_copy(val, &s, sizeof(s))) return E_POINTER_;
    }
    return hr;
}
static WINAPI HRESULT tt_PSPropertyBag_WriteSHORT(IPropertyBag_ps *bag, const WCHAR *name, SHORT val)
{
    PROPVARIANT v{}; v.vt = VT_I2; v.boolVal = val;
    return pb_write_var(bag, name, &v);
}
static WINAPI HRESULT tt_PSPropertyBag_ReadULONGLONG(IPropertyBag_ps *bag, const WCHAR *name, ULONGLONG *val)
{
    ULONGLONG zero = 0;
    if (!val || !tt_probe_poke_copy(val, &zero, sizeof(zero))) return E_INVALIDARG;
    PROPVARIANT v{};
    HRESULT hr = pb_read_var(bag, name, VT_UI8, &v);
    if (hr >= 0) {
        ULONGLONG u = v.uhVal;
        pb_var_clear(&v);
        if (!tt_probe_poke_copy(val, &u, sizeof(u))) return E_POINTER_;
    }
    return hr;
}
static WINAPI HRESULT tt_PSPropertyBag_WriteULONGLONG(IPropertyBag_ps *bag, const WCHAR *name, ULONGLONG val)
{
    PROPVARIANT v{}; v.vt = VT_UI8; v.uhVal = val;
    return pb_write_var(bag, name, &v);
}
static WINAPI HRESULT tt_PSPropertyBag_ReadBSTR(IPropertyBag_ps *bag, const WCHAR *name, WCHAR **val)
{
    if (!tt::com_clear(val)) return E_INVALIDARG;
    PROPVARIANT v{};
    HRESULT hr = pb_read_var(bag, name, VT_BSTR, &v);
    if (hr >= 0 && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(val), v.pwszVal)) {
        pb_var_clear(&v);
        return E_POINTER_;
    }
    return hr;
}
static WINAPI HRESULT tt_PSPropertyBag_WriteBSTR(IPropertyBag_ps *bag, const WCHAR *name, WCHAR *val)
{
    PROPVARIANT v{}; v.vt = VT_BSTR; v.pwszVal = val;
    return pb_write_var(bag, name, &v);
}
static WINAPI HRESULT tt_PSPropertyBag_ReadStr(IPropertyBag_ps *bag, const WCHAR *name, WCHAR *buf, int cch)
{
    size_t bytes = 0;
    if (!buf || cch <= 0 || !tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
        return E_INVALIDARG;
    WCHAR nul = 0;
    if (!tt_poke_copy(buf, &nul, sizeof nul)) return E_POINTER_;
    PROPVARIANT v{};
    HRESULT hr = pb_read_var(bag, name, VT_BSTR, &v);
    if (hr < 0) return hr;
    if (v.pwszVal) {
        std::u16string snap;
        bool oom = false;
        if (!tt_peek_guest_wstr(v.pwszVal, snap, false, &oom)) {
            pb_var_clear(&v);
            return oom ? E_OUTOFMEMORY : E_POINTER_;
        }
        size_t max_copy = (size_t)cch - 1;
        size_t copy = snap.size() < max_copy ? snap.size() : max_copy;
        if ((copy && !tt_poke_copy(buf, snap.data(), copy * sizeof(WCHAR))) ||
            !tt_poke_copy(buf + copy, &nul, sizeof nul)) {
            pb_var_clear(&v);
            return E_POINTER_;
        }
    }
    pb_var_clear(&v);
    return S_OK;
}
static WINAPI HRESULT tt_PSPropertyBag_ReadStrAlloc(IPropertyBag_ps *bag, const WCHAR *name, WCHAR **ppsz)
{
    if (!tt::com_clear(ppsz)) return E_INVALIDARG;
    PROPVARIANT v{};
    HRESULT hr = pb_read_var(bag, name, VT_BSTR, &v);
    if (hr < 0) return hr;
    size_t n = 0;
    if (v.pwszVal && !tt_peek_len(v.pwszVal, &n)) { pb_var_clear(&v); return E_POINTER_; }
    size_t alloc_chars = 0, alloc_bytes = 0;
    if (!tt::checked_add(n, (size_t)1, &alloc_chars) || !tt::checked_mul(alloc_chars, sizeof(WCHAR), &alloc_bytes)) {
        pb_var_clear(&v);
        return E_OUTOFMEMORY;
    }
    WCHAR *out = (WCHAR *)tt_CoTaskMemAlloc(alloc_bytes);
    if (!out) { pb_var_clear(&v); return E_OUTOFMEMORY; }
    if (n && !tt_probe_peek_copy(out, v.pwszVal, n * sizeof(WCHAR))) {
        tt_CoTaskMemFree(out);
        pb_var_clear(&v);
        return E_POINTER_;
    }
    out[n] = 0;
    pb_var_clear(&v);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppsz), out)) {
        tt_CoTaskMemFree(out);
        return E_POINTER_;
    }
    return S_OK;
}
static WINAPI HRESULT tt_PSPropertyBag_WriteStr(IPropertyBag_ps *bag, const WCHAR *name, const WCHAR *val)
{
    WCHAR *b = nullptr;
    if (val) {
        size_t len = 0;
        if (!tt_peek_len(val, &len)) return E_INVALIDARG;
        if (len > kMaxBstrChars) return E_OUTOFMEMORY;
        b = tt_alloc_bstr(val, len);
        if (!b) return E_OUTOFMEMORY;
    }
    tt::UnwindUndo b_undo(b, [](void *p) { if (p) tt_SysFreeString(static_cast<WCHAR *>(p)); });
    PROPVARIANT v{}; v.vt = VT_BSTR; v.pwszVal = b;
    HRESULT hr = pb_write_var(bag, name, &v);
    b_undo.end();
    if (b) tt_SysFreeString(b);
    return hr;
}
static WINAPI HRESULT tt_PSPropertyBag_ReadGUID(IPropertyBag_ps *bag, const WCHAR *name, GUID *val)
{
    GUID zero{};
    if (!val || !tt_probe_poke_copy(val, &zero, sizeof(zero))) return E_INVALIDARG;
    WCHAR buf[64] = {};
    HRESULT hr = tt_PSPropertyBag_ReadStr(bag, name, buf, 64);
    if (hr < 0) return hr;
    auto fn = PS_API("ole32", "CLSIDFromString", HRESULT (WINAPI *)(const WCHAR *, GUID *));
    if (!fn) return E_NOTIMPL;
    GUID g{};
    hr = fn(buf, &g);
    if (hr < 0) return hr;
    return tt_probe_poke_copy(val, &g, sizeof(g)) ? hr : E_POINTER_;
}
static WINAPI HRESULT tt_PSPropertyBag_WriteGUID(IPropertyBag_ps *bag, const WCHAR *name, const GUID *val)
{
    if (!val || !tt_mem_readable(val, sizeof(*val))) return E_INVALIDARG;
    WCHAR buf[64] = {};
    auto fn = PS_API("ole32", "StringFromGUID2", int (WINAPI *)(const GUID *, WCHAR *, int));
    if (!fn || !fn(val, buf, 64)) return E_FAIL;
    return tt_PSPropertyBag_WriteStr(bag, name, buf);
}
static WINAPI HRESULT tt_PSPropertyBag_ReadPropertyKey(IPropertyBag_ps *bag, const WCHAR *name, PROPERTYKEY *val)
{
    PROPERTYKEY zero{};
    if (!val || !tt_probe_poke_copy(val, &zero, sizeof(zero))) return E_INVALIDARG;
    WCHAR buf[128] = {};
    HRESULT hr = tt_PSPropertyBag_ReadStr(bag, name, buf, 128);
    if (hr < 0) return hr;
    PROPERTYKEY pk{};
    hr = tt_PSPropertyKeyFromString(buf, &pk);
    if (hr < 0) return hr;
    return tt_probe_poke_copy(val, &pk, sizeof(pk)) ? hr : E_POINTER_;
}
static WINAPI HRESULT tt_PSPropertyBag_WritePropertyKey(IPropertyBag_ps *bag, const WCHAR *name, const PROPERTYKEY *val)
{
    if (!val || !tt_mem_readable(val, sizeof(*val))) return E_INVALIDARG;
    WCHAR buf[128] = {};
    HRESULT hr = tt_PSStringFromPropertyKey(val, buf, 128);
    if (hr < 0) return hr;
    return tt_PSPropertyBag_WriteStr(bag, name, buf);
}
static bool pb_subname(const WCHAR *name, const char *sfx, std::u16string &out)
{
    out.clear();
    size_t len = 0;
    if (!name || !tt_peek_len(name, &len)) return false;
    size_t sfx_len = strlen(sfx), need = 0, name_bytes = 0;
    if (!tt::checked_add(len, sfx_len, &need) || need > out.max_size() ||
        !tt::checked_mul(len, sizeof(char16_t), &name_bytes))
        return false;
    if (need > out.capacity()) {
        std::u16string().swap(out);
        size_t sso2 = out.capacity() * 2, cap = need < sso2 ? sso2 : need, ac = 0, ab = 0;
        if (!tt::checked_add(cap, (size_t)1, &ac) || !tt::checked_mul(ac, sizeof(char16_t), &ab) ||
            !tt::try_alloc_probe(ab))
            return false;
    }
    out.resize(need);
    if (name_bytes && !tt_peek_copy(out.data(), name, name_bytes)) { out.clear(); return false; }
    for (size_t i = 0; i < sfx_len; i++) out[len + i] = (char16_t)(unsigned char)sfx[i];
    return true;
}
static WINAPI HRESULT tt_PSPropertyBag_ReadPOINTL(IPropertyBag_ps *bag, const WCHAR *name, POINTL_ps *val)
{
    POINTL_ps pt{};
    if (!val || !tt_probe_poke_copy(val, &pt, sizeof(pt))) return E_INVALIDARG;
    std::u16string nx, ny;
    if (!pb_subname(name, ".x", nx) || !pb_subname(name, ".y", ny)) return E_INVALIDARG;
    HRESULT hr = tt_PSPropertyBag_ReadLONG(bag, (const WCHAR *)nx.c_str(), &pt.x);
    if (hr >= 0) hr = tt_PSPropertyBag_ReadLONG(bag, (const WCHAR *)ny.c_str(), &pt.y);
    if (hr < 0) return hr;
    return tt_probe_poke_copy(val, &pt, sizeof(pt)) ? S_OK : E_POINTER_;
}
static WINAPI HRESULT tt_PSPropertyBag_WritePOINTL(IPropertyBag_ps *bag, const WCHAR *name, const POINTL_ps *val)
{
    if (!val || !tt_mem_readable(val, sizeof(*val))) return E_INVALIDARG;
    std::u16string nx, ny;
    if (!pb_subname(name, ".x", nx) || !pb_subname(name, ".y", ny)) return E_INVALIDARG;
    HRESULT hr = tt_PSPropertyBag_WriteLONG(bag, (const WCHAR *)nx.c_str(), val->x);
    if (hr >= 0) hr = tt_PSPropertyBag_WriteLONG(bag, (const WCHAR *)ny.c_str(), val->y);
    return hr;
}
static WINAPI HRESULT tt_PSPropertyBag_ReadPOINTS(IPropertyBag_ps *bag, const WCHAR *name, POINTS_ps *val)
{
    POINTS_ps pt{};
    if (!val || !tt_probe_poke_copy(val, &pt, sizeof(pt))) return E_INVALIDARG;
    std::u16string nx, ny;
    if (!pb_subname(name, ".x", nx) || !pb_subname(name, ".y", ny)) return E_INVALIDARG;
    HRESULT hr = tt_PSPropertyBag_ReadSHORT(bag, (const WCHAR *)nx.c_str(), &pt.x);
    if (hr >= 0) hr = tt_PSPropertyBag_ReadSHORT(bag, (const WCHAR *)ny.c_str(), &pt.y);
    if (hr < 0) return hr;
    return tt_probe_poke_copy(val, &pt, sizeof(pt)) ? S_OK : E_POINTER_;
}
static WINAPI HRESULT tt_PSPropertyBag_WritePOINTS(IPropertyBag_ps *bag, const WCHAR *name, const POINTS_ps *val)
{
    if (!val || !tt_mem_readable(val, sizeof(*val))) return E_INVALIDARG;
    std::u16string nx, ny;
    if (!pb_subname(name, ".x", nx) || !pb_subname(name, ".y", ny)) return E_INVALIDARG;
    HRESULT hr = tt_PSPropertyBag_WriteSHORT(bag, (const WCHAR *)nx.c_str(), val->x);
    if (hr >= 0) hr = tt_PSPropertyBag_WriteSHORT(bag, (const WCHAR *)ny.c_str(), val->y);
    return hr;
}
static WINAPI HRESULT tt_PSPropertyBag_ReadRECTL(IPropertyBag_ps *bag, const WCHAR *name, RECTL_ps *val)
{
    RECTL_ps rc{};
    if (!val || !tt_probe_poke_copy(val, &rc, sizeof(rc))) return E_INVALIDARG;
    std::u16string nl, nt, nr, nb;
    if (!pb_subname(name, ".left", nl) || !pb_subname(name, ".top", nt) ||
        !pb_subname(name, ".right", nr) || !pb_subname(name, ".bottom", nb)) return E_INVALIDARG;
    HRESULT hr = tt_PSPropertyBag_ReadLONG(bag, (const WCHAR *)nl.c_str(), &rc.left);
    if (hr >= 0) hr = tt_PSPropertyBag_ReadLONG(bag, (const WCHAR *)nt.c_str(), &rc.top);
    if (hr >= 0) hr = tt_PSPropertyBag_ReadLONG(bag, (const WCHAR *)nr.c_str(), &rc.right);
    if (hr >= 0) hr = tt_PSPropertyBag_ReadLONG(bag, (const WCHAR *)nb.c_str(), &rc.bottom);
    if (hr < 0) return hr;
    return tt_probe_poke_copy(val, &rc, sizeof(rc)) ? S_OK : E_POINTER_;
}
static WINAPI HRESULT tt_PSPropertyBag_WriteRECTL(IPropertyBag_ps *bag, const WCHAR *name, const RECTL_ps *val)
{
    if (!val || !tt_mem_readable(val, sizeof(*val))) return E_INVALIDARG;
    std::u16string nl, nt, nr, nb;
    if (!pb_subname(name, ".left", nl) || !pb_subname(name, ".top", nt) ||
        !pb_subname(name, ".right", nr) || !pb_subname(name, ".bottom", nb)) return E_INVALIDARG;
    HRESULT hr = tt_PSPropertyBag_WriteLONG(bag, (const WCHAR *)nl.c_str(), val->left);
    if (hr >= 0) hr = tt_PSPropertyBag_WriteLONG(bag, (const WCHAR *)nt.c_str(), val->top);
    if (hr >= 0) hr = tt_PSPropertyBag_WriteLONG(bag, (const WCHAR *)nr.c_str(), val->right);
    if (hr >= 0) hr = tt_PSPropertyBag_WriteLONG(bag, (const WCHAR *)nb.c_str(), val->bottom);
    return hr;
}
static WINAPI HRESULT tt_PSPropertyBag_ReadUnknown(IPropertyBag_ps *bag, const WCHAR *name, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    PROPVARIANT v{};
    HRESULT hr = pb_read_var(bag, name, VT_UNKNOWN, &v);
    if (hr < 0) return hr;
    if (!v.punkVal) return E_FAIL;
    if (!tt_probe_com_slots(v.punkVal, { 0 }, false)) {
        tt::com_release_safe(static_cast<tt::IUnknown *>(v.punkVal));
        return E_INVALIDARG;
    }
    tt::UnwindUndo punk_undo(v.punkVal, ps_com_rel);
    { tt::AppCall app; hr = ((tt::IUnknown *)v.punkVal)->QueryInterface(*riid, ppv); }
    punk_undo.end();
    tt::com_release_safe(static_cast<tt::IUnknown *>(v.punkVal));
    return hr;
}
static WINAPI HRESULT tt_PSPropertyBag_WriteUnknown(IPropertyBag_ps *bag, const WCHAR *name, tt::IUnknown *punk)
{
    PROPVARIANT v{}; v.vt = VT_UNKNOWN; v.punkVal = punk;
    return pb_write_var(bag, name, &v);
}
static WINAPI HRESULT tt_PSPropertyBag_ReadStream(IPropertyBag_ps *bag, const WCHAR *name, void **ppstm)
{
    static constexpr GUID kIStream = { 0x0000000c, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    return tt_PSPropertyBag_ReadUnknown(bag, name, &kIStream, ppstm);
}
static WINAPI HRESULT tt_PSPropertyBag_WriteStream(IPropertyBag_ps *bag, const WCHAR *name, tt::IUnknown *pstm)
{
    return tt_PSPropertyBag_WriteUnknown(bag, name, pstm);
}
static WINAPI HRESULT tt_PSGetImageReferenceForValue(const PROPERTYKEY *propkey, const PROPVARIANT *pv, WCHAR **ppszImageRes)
{
    if (!tt::com_clear(ppszImageRes)) return E_POINTER;
    if (!propkey || !pv || !tt_mem_readable(propkey, sizeof(*propkey)) || !tt_mem_readable(pv, sizeof(*pv))) return E_INVALIDARG;
    const SysProp *sp = find_sys_prop_by_key(read_pkey(propkey));
    if (!sp) return TYPE_E_ELEMENTNOTFOUND_;
    auto *list = new (std::nothrow) tt_propsys_com::PropertyEnumTypeListImpl(sp);
    if (!list) return E_OUTOFMEMORY_;
    HRESULT hr = list->image_ref_for_value(pv, ppszImageRes);
    list->Release();
    return hr;
}
static constexpr GUID IID_IPropertyValueStatics_ps_ = { 0x629bdbc8, 0xd932, 0x4ff4, { 0x96, 0xb9, 0x8d, 0x96, 0xc5, 0xc1, 0xe8, 0x58 } };
static constexpr GUID IID_IPropertyValue_ps_        = { 0x4bd682dd, 0x7554, 0x40e9, { 0x9a, 0x9b, 0x82, 0x65, 0x4e, 0xde, 0x7e, 0x62 } };

static WINAPI HRESULT tt_PropVariantToWinRTPropertyValue(const PROPVARIANT *pv_in, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!pv_in || !riid || !tt_mem_readable(pv_in, sizeof(*pv_in)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;

    PV pv{};
    memcpy(&pv, pv_in, sizeof(pv));
    GUID want_iid{};
    memcpy(&want_iid, riid, sizeof(want_iid));

    if (pv.vt == VT_EMPTY || pv.vt == VT_NULL) return S_OK; /* Win11 26100 S141-RP-02: S_OK + *ppv=NULL */

    if (pv.vt == VT_UNKNOWN || pv.vt == VT_DISPATCH) {
        if (!pv.punkVal) return E_INVALIDARG;
        if (!tt_probe_com_slots(pv.punkVal, { 0 }, false)) return E_INVALIDARG;
        return with_sg(want_iid, [&](const GUID &g) { tt::AppCall app; return static_cast<tt::IUnknown *>(pv.punkVal)->QueryInterface(g, ppv); });
    }

    auto pWinCreateStr = PS_API("combase", "WindowsCreateString", HRESULT (WINAPI *)(const WCHAR *, uint32_t, HSTRING_ps *));
    auto pWinDelStr    = PS_API("combase", "WindowsDeleteString", HRESULT (WINAPI *)(HSTRING_ps));
    auto pRoGetFactory = PS_API("combase", "RoGetActivationFactory", HRESULT (WINAPI *)(HSTRING_ps, const GUID *, void **));
    if (!pWinCreateStr || !pWinDelStr || !pRoGetFactory) return E_NOTIMPL;

    static const char16_t kCls[] = u"Windows.Foundation.PropertyValue";
    HSTRING_ps hcls = nullptr;
    HRESULT hr = pWinCreateStr((const WCHAR *)kCls, (uint32_t)(std::size(kCls) - 1), &hcls);
    if (hr < 0) return hr;
    IPropertyValueStatics_ps *fac = nullptr;
    hr = with_sg(IID_IPropertyValueStatics_ps_, [&](const GUID &g) { return pRoGetFactory(hcls, &g, (void **)&fac); });
    pWinDelStr(hcls);
    if (hr < 0 || !fac) return hr < 0 ? hr : E_FAIL;
    tt::CallRefs refs;
    refs.hold(fac, ps_com_rel);

    IInspectable_ps *obj = nullptr;
    switch (pv.vt) {
    case VT_UI1: hr = fac->CreateUInt8(pv.bVal, &obj); break;
    case VT_I2:  hr = fac->CreateInt16(pv.iVal, &obj); break;
    case VT_UI2: hr = fac->CreateUInt16(pv.uiVal, &obj); break;
    case VT_I4: case VT_INT:   hr = fac->CreateInt32(pv.lVal, &obj); break;
    case VT_UI4: case VT_UINT: hr = fac->CreateUInt32(pv.ulVal, &obj); break;
    case VT_I8:  hr = fac->CreateInt64(pv.hVal, &obj); break;
    case VT_UI8: hr = fac->CreateUInt64(pv.uhVal, &obj); break;
    case VT_R4:  hr = fac->CreateSingle(pv.fltVal, &obj); break;
    case VT_R8:  hr = fac->CreateDouble(pv.dblVal, &obj); break;
    case VT_BOOL: hr = fac->CreateBoolean(pv.boolVal ? 1 : 0, &obj); break;
    case VT_LPWSTR: case VT_BSTR: {
        std::u16string ws;
        if (pv.pwszVal && !tt_read_guest_wstr(pv.pwszVal, ws)) return E_INVALIDARG;
        HSTRING_ps hs = nullptr;
        hr = pWinCreateStr((const WCHAR *)ws.c_str(), (uint32_t)ws.size(), &hs);
        if (hr >= 0) { hr = fac->CreateString(hs, &obj); pWinDelStr(hs); }
        break;
    }
    case VT_LPSTR: {
        std::string as;
        if (pv.pszVal && !tt_read_guest_astr(pv.pszVal, as)) return E_INVALIDARG;
        tt::A16 wa(as.c_str());
        static const WCHAR kEmptyW = 0;
        const WCHAR *wp = wa.c_str() ? wa.c_str() : &kEmptyW;
        HSTRING_ps hs = nullptr;
        hr = pWinCreateStr(wp, (uint32_t)tt_wcslen(wp), &hs);
        if (hr >= 0) { hr = fac->CreateString(hs, &obj); pWinDelStr(hs); }
        break;
    }
    case VT_CLSID: {
        if (!pv.puuid || !tt_mem_readable(pv.puuid, sizeof(GUID))) return E_INVALIDARG;
        GUID g{};
        memcpy(&g, pv.puuid, sizeof(g));
        hr = fac->CreateGuid(g, &obj);
        break;
    }
    case 64 /* VT_FILETIME */: {
        WinRtDateTime_ps dt{ pv.hVal };
        hr = fac->CreateDateTime(dt, &obj);
        break;
    }
    case VT_VECTOR | VT_UI1:
        if (pv.ca.cElems && (!pv.ca.pElems || !tt_mem_readable(pv.ca.pElems, pv.ca.cElems))) return E_INVALIDARG;
        hr = fac->CreateUInt8Array(pv.ca.cElems, (const uint8_t *)pv.ca.pElems, &obj);
        break;
    case VT_VECTOR | VT_I2: {
        size_t nb = 0;
        if (pv.ca.cElems && (!pv.ca.pElems || !tt::checked_mul((size_t)pv.ca.cElems, 2u, &nb) || !tt_mem_readable(pv.ca.pElems, nb))) return E_INVALIDARG;
        hr = fac->CreateInt16Array(pv.ca.cElems, (const int16_t *)pv.ca.pElems, &obj);
        break;
    }
    case VT_VECTOR | VT_UI2: {
        size_t nb = 0;
        if (pv.ca.cElems && (!pv.ca.pElems || !tt::checked_mul((size_t)pv.ca.cElems, 2u, &nb) || !tt_mem_readable(pv.ca.pElems, nb))) return E_INVALIDARG;
        hr = fac->CreateUInt16Array(pv.ca.cElems, (const uint16_t *)pv.ca.pElems, &obj);
        break;
    }
    case VT_VECTOR | VT_I4: {
        size_t nb = 0;
        if (pv.ca.cElems && (!pv.ca.pElems || !tt::checked_mul((size_t)pv.ca.cElems, 4u, &nb) || !tt_mem_readable(pv.ca.pElems, nb))) return E_INVALIDARG;
        hr = fac->CreateInt32Array(pv.ca.cElems, (const int32_t *)pv.ca.pElems, &obj);
        break;
    }
    case VT_VECTOR | VT_UI4: {
        size_t nb = 0;
        if (pv.ca.cElems && (!pv.ca.pElems || !tt::checked_mul((size_t)pv.ca.cElems, 4u, &nb) || !tt_mem_readable(pv.ca.pElems, nb))) return E_INVALIDARG;
        hr = fac->CreateUInt32Array(pv.ca.cElems, (const uint32_t *)pv.ca.pElems, &obj);
        break;
    }
    case VT_VECTOR | VT_I8: {
        size_t nb = 0;
        if (pv.ca.cElems && (!pv.ca.pElems || !tt::checked_mul((size_t)pv.ca.cElems, 8u, &nb) || !tt_mem_readable(pv.ca.pElems, nb))) return E_INVALIDARG;
        hr = fac->CreateInt64Array(pv.ca.cElems, (const int64_t *)pv.ca.pElems, &obj);
        break;
    }
    case VT_VECTOR | VT_UI8: {
        size_t nb = 0;
        if (pv.ca.cElems && (!pv.ca.pElems || !tt::checked_mul((size_t)pv.ca.cElems, 8u, &nb) || !tt_mem_readable(pv.ca.pElems, nb))) return E_INVALIDARG;
        hr = fac->CreateUInt64Array(pv.ca.cElems, (const uint64_t *)pv.ca.pElems, &obj);
        break;
    }
    case VT_VECTOR | VT_R4: {
        size_t nb = 0;
        if (pv.ca.cElems && (!pv.ca.pElems || !tt::checked_mul((size_t)pv.ca.cElems, 4u, &nb) || !tt_mem_readable(pv.ca.pElems, nb))) return E_INVALIDARG;
        hr = fac->CreateSingleArray(pv.ca.cElems, (const float *)pv.ca.pElems, &obj);
        break;
    }
    case VT_VECTOR | VT_R8: {
        size_t nb = 0;
        if (pv.ca.cElems && (!pv.ca.pElems || !tt::checked_mul((size_t)pv.ca.cElems, 8u, &nb) || !tt_mem_readable(pv.ca.pElems, nb))) return E_INVALIDARG;
        hr = fac->CreateDoubleArray(pv.ca.cElems, (const double *)pv.ca.pElems, &obj);
        break;
    }
    case VT_VECTOR | VT_BOOL: {
        size_t nb = 0;
        if (pv.ca.cElems && (!pv.ca.pElems || !tt::checked_mul((size_t)pv.ca.cElems, 2u, &nb) || !tt_mem_readable(pv.ca.pElems, nb))) return E_INVALIDARG;
        std::vector<uint8_t> bools;
        if (!tt::try_vec_grow(bools, pv.ca.cElems)) return E_OUTOFMEMORY;
        const short *src = (const short *)pv.ca.pElems;
        for (ULONG i = 0; i < pv.ca.cElems; i++) bools.push_back(src[i] ? 1 : 0);
        hr = fac->CreateBooleanArray(pv.ca.cElems, bools.empty() ? nullptr : bools.data(), &obj);
        break;
    }
    case VT_VECTOR | VT_CLSID: {
        size_t nb = 0;
        if (pv.ca.cElems && (!pv.ca.pElems || !tt::checked_mul((size_t)pv.ca.cElems, 16u, &nb) || !tt_mem_readable(pv.ca.pElems, nb))) return E_INVALIDARG;
        hr = fac->CreateGuidArray(pv.ca.cElems, (const GUID *)pv.ca.pElems, &obj);
        break;
    }
    case VT_VECTOR | 64 /* VT_FILETIME */: {
        size_t nb = 0;
        if (pv.ca.cElems && (!pv.ca.pElems || !tt::checked_mul((size_t)pv.ca.cElems, 8u, &nb) || !tt_mem_readable(pv.ca.pElems, nb))) return E_INVALIDARG;
        hr = fac->CreateDateTimeArray(pv.ca.cElems, (const WinRtDateTime_ps *)pv.ca.pElems, &obj);
        break;
    }
    case VT_VECTOR | VT_LPWSTR:
    case VT_VECTOR | VT_BSTR: {
        size_t nb = 0;
        if (pv.ca.cElems && (!pv.ca.pElems || !tt::checked_mul((size_t)pv.ca.cElems, sizeof(WCHAR *), &nb) || !tt_mem_readable(pv.ca.pElems, nb))) return E_INVALIDARG;
        std::vector<HSTRING_ps> hs_arr;
        if (!tt::try_vec_grow(hs_arr, pv.ca.cElems)) return E_OUTOFMEMORY;
        WCHAR *const *ptrs = (WCHAR *const *)pv.ca.pElems;
        hr = S_OK;
        for (ULONG i = 0; i < pv.ca.cElems; i++) {
            std::u16string ws;
            if (ptrs[i] && !tt_read_guest_wstr(ptrs[i], ws)) { hr = E_INVALIDARG; break; }
            HSTRING_ps hs = nullptr;
            hr = pWinCreateStr((const WCHAR *)ws.c_str(), (uint32_t)ws.size(), &hs);
            if (hr < 0) break;
            hs_arr.push_back(hs);
        }
        if (hr >= 0) hr = fac->CreateStringArray((uint32_t)hs_arr.size(), hs_arr.empty() ? nullptr : hs_arr.data(), &obj);
        for (HSTRING_ps hs : hs_arr) pWinDelStr(hs);
        break;
    }
    default:
        return E_INVALIDARG;
    }
    if (hr < 0 || !obj) return hr < 0 ? hr : E_FAIL;
    refs.hold(obj, ps_com_rel);
    return with_sg(want_iid, [&](const GUID &g) { return obj->QueryInterface(g, ppv); });
}

static WINAPI HRESULT tt_WinRTPropertyValueToPropVariant(tt::IUnknown *punk, PROPVARIANT *pv_out)
{
    if (!pv_out || !tt_mem_writable(pv_out, sizeof(*pv_out)) || !tt_poke_zero(pv_out, sizeof(*pv_out))) return E_INVALIDARG;
    if (!punk) return S_OK; /* NULL WinRT IInspectable -> VT_EMPTY */
    if (!tt_probe_com_slots(punk, { 0, 1 }, false)) return E_INVALIDARG;

    IPropertyValue_ps *ipv = nullptr;
    HRESULT hr = with_sg(IID_IPropertyValue_ps_, [&](const GUID &g) { tt::AppCall app; return punk->QueryInterface(g, (void **)&ipv); });
    if (hr < 0 || !ipv) {
        PV out{};
        out.vt = VT_UNKNOWN;
        out.punkVal = punk;
        { tt::AppCall app; punk->AddRef(); }
        if (!tt_mem_writable(pv_out, sizeof(out)) || !tt_poke_copy(pv_out, &out, sizeof(out))) {
            tt::com_release_safe(punk);
            return E_POINTER;
        }
        return S_OK;
    }
    tt::CallRefs refs;
    refs.hold(ipv, ps_com_rel);
    if (!tt_probe_com_slots(ipv, { 6 }, true)) return E_INVALIDARG;

    int32_t ptype = 0;
    { tt::AppCall app; hr = ipv->get_Type(&ptype); }
    if (hr < 0) return hr;

    /* the IPropertyValue slot of the getter for each type handled below (get_Type is 6) */
    size_t slot = ptype >= 1 && ptype <= 12 ? (size_t)ptype + 7 : ptype == 14 ? 21 : ptype == 15 ? 22 : ptype == 16 ? 20
                : ptype >= 1025 && ptype <= 1036 ? (size_t)ptype - 999 : ptype == 1038 ? 40 : ptype == 1040 ? 39 : 0;
    if (slot && !tt_probe_com_slots(ipv, { slot }, false)) return E_INVALIDARG;

    auto pWinGetRaw = PS_API("combase", "WindowsGetStringRawBuffer", const WCHAR *(WINAPI *)(HSTRING_ps, uint32_t *));
    auto pWinDelStr = PS_API("combase", "WindowsDeleteString", HRESULT (WINAPI *)(HSTRING_ps));

    PV out{};
    switch (ptype) {
    case 0 /* Empty */: out.vt = VT_EMPTY; hr = S_OK; break;
    case 1 /* UInt8 */:  out.vt = VT_UI1;  { tt::AppCall app; hr = ipv->GetUInt8(&out.bVal); } break;
    case 2 /* Int16 */:  out.vt = VT_I2;   { tt::AppCall app; hr = ipv->GetInt16(&out.iVal); } break;
    case 3 /* UInt16 */: out.vt = VT_UI2;  { tt::AppCall app; hr = ipv->GetUInt16(&out.uiVal); } break;
    case 4 /* Int32 */:  out.vt = VT_I4;   { tt::AppCall app; hr = ipv->GetInt32(&out.lVal); } break;
    case 5 /* UInt32 */: out.vt = VT_UI4;  { tt::AppCall app; hr = ipv->GetUInt32(&out.ulVal); } break;
    case 6 /* Int64 */:  out.vt = VT_I8;   { tt::AppCall app; hr = ipv->GetInt64(&out.hVal); } break;
    case 7 /* UInt64 */: out.vt = VT_UI8;  { tt::AppCall app; hr = ipv->GetUInt64(&out.uhVal); } break;
    case 8 /* Single */: out.vt = VT_R4;   { tt::AppCall app; hr = ipv->GetSingle(&out.fltVal); } break;
    case 9 /* Double */: out.vt = VT_R8;   { tt::AppCall app; hr = ipv->GetDouble(&out.dblVal); } break;
    case 10 /* Char16 */: out.vt = VT_UI2; { tt::AppCall app; hr = ipv->GetChar16(&out.uiVal); } break;
    case 11 /* Boolean */: {
        uint8_t bv = 0;
        { tt::AppCall app; hr = ipv->GetBoolean(&bv); }
        out.vt = VT_BOOL; out.boolVal = bv ? -1 : 0;
        break;
    }
    case 12 /* String */: {
        if (!pWinGetRaw || !pWinDelStr) return E_NOTIMPL;
        HSTRING_ps hs = nullptr;
        { tt::AppCall app; hr = ipv->GetString(&hs); }
        if (hr >= 0) {
            uint32_t slen = 0;
            const WCHAR *raw = pWinGetRaw(hs, &slen);
            size_t chars = 0, bytes = 0;
            WCHAR *copy = (tt::checked_add((size_t)slen, (size_t)1, &chars) &&
                           tt::checked_mul(chars, sizeof(WCHAR), &bytes))
                ? (WCHAR *)tt_CoTaskMemAlloc(bytes)
                : nullptr;
            if (copy) {
                if (slen && raw) memcpy(copy, raw, (size_t)slen * sizeof(WCHAR));
                copy[slen] = 0;
                out.vt = VT_LPWSTR;
                out.pwszVal = copy;
            } else {
                hr = E_OUTOFMEMORY;
            }
            pWinDelStr(hs);
        }
        break;
    }
    case 14 /* DateTime */: {
        WinRtDateTime_ps dt{};
        { tt::AppCall app; hr = ipv->GetDateTime(&dt); }
        out.vt = 64 /* VT_FILETIME */; out.hVal = dt.UniversalTime;
        break;
    }
    case 15 /* TimeSpan */: {
        WinRtTimeSpan_ps ts{};
        { tt::AppCall app; hr = ipv->GetTimeSpan(&ts); }
        out.vt = VT_I8; out.hVal = ts.Duration;
        break;
    }
    case 16 /* Guid */: {
        GUID g{};
        { tt::AppCall app; hr = ipv->GetGuid(&g); }
        if (hr >= 0) {
            GUID *gp = (GUID *)tt_CoTaskMemAlloc(sizeof(GUID));
            if (!gp) return E_OUTOFMEMORY;
            memcpy(gp, &g, sizeof(g));
            out.vt = VT_CLSID; out.puuid = gp;
        }
        break;
    }
    case 1025 /* UInt8Array */: {
        uint32_t cnt = 0; uint8_t *p = nullptr;
        { tt::AppCall app; hr = ipv->GetUInt8Array(&cnt, &p); }
        out.vt = VT_VECTOR | VT_UI1; out.ca.cElems = cnt; out.ca.pElems = p;
        break;
    }
    case 1026 /* Int16Array */: {
        uint32_t cnt = 0; int16_t *p = nullptr;
        { tt::AppCall app; hr = ipv->GetInt16Array(&cnt, &p); }
        out.vt = VT_VECTOR | VT_I2; out.ca.cElems = cnt; out.ca.pElems = p;
        break;
    }
    case 1027 /* UInt16Array */: {
        uint32_t cnt = 0; uint16_t *p = nullptr;
        { tt::AppCall app; hr = ipv->GetUInt16Array(&cnt, &p); }
        out.vt = VT_VECTOR | VT_UI2; out.ca.cElems = cnt; out.ca.pElems = p;
        break;
    }
    case 1028 /* Int32Array */: {
        uint32_t cnt = 0; int32_t *p = nullptr;
        { tt::AppCall app; hr = ipv->GetInt32Array(&cnt, &p); }
        out.vt = VT_VECTOR | VT_I4; out.ca.cElems = cnt; out.ca.pElems = p;
        break;
    }
    case 1029 /* UInt32Array */: {
        uint32_t cnt = 0; uint32_t *p = nullptr;
        { tt::AppCall app; hr = ipv->GetUInt32Array(&cnt, &p); }
        out.vt = VT_VECTOR | VT_UI4; out.ca.cElems = cnt; out.ca.pElems = p;
        break;
    }
    case 1030 /* Int64Array */: {
        uint32_t cnt = 0; int64_t *p = nullptr;
        { tt::AppCall app; hr = ipv->GetInt64Array(&cnt, &p); }
        out.vt = VT_VECTOR | VT_I8; out.ca.cElems = cnt; out.ca.pElems = p;
        break;
    }
    case 1031 /* UInt64Array */: {
        uint32_t cnt = 0; uint64_t *p = nullptr;
        { tt::AppCall app; hr = ipv->GetUInt64Array(&cnt, &p); }
        out.vt = VT_VECTOR | VT_UI8; out.ca.cElems = cnt; out.ca.pElems = p;
        break;
    }
    case 1032 /* SingleArray */: {
        uint32_t cnt = 0; float *p = nullptr;
        { tt::AppCall app; hr = ipv->GetSingleArray(&cnt, &p); }
        out.vt = VT_VECTOR | VT_R4; out.ca.cElems = cnt; out.ca.pElems = p;
        break;
    }
    case 1033 /* DoubleArray */: {
        uint32_t cnt = 0; double *p = nullptr;
        { tt::AppCall app; hr = ipv->GetDoubleArray(&cnt, &p); }
        out.vt = VT_VECTOR | VT_R8; out.ca.cElems = cnt; out.ca.pElems = p;
        break;
    }
    case 1035 /* BooleanArray */: {
        uint32_t cnt = 0; uint8_t *p = nullptr;
        { tt::AppCall app; hr = ipv->GetBooleanArray(&cnt, &p); }
        if (hr >= 0) {
            if (cnt && (!p || !tt_mem_readable(p, cnt))) return E_FAIL;
            size_t bytes = 0;
            short *dst = nullptr;
            if (cnt) {
                if (!tt::checked_mul((size_t)cnt, sizeof(short), &bytes) ||
                    !(dst = (short *)tt_CoTaskMemAlloc(bytes))) {
                    tt_CoTaskMemFree(p);
                    return E_OUTOFMEMORY;
                }
            }
            for (uint32_t i = 0; i < cnt; i++) dst[i] = p[i] ? -1 : 0;
            tt_CoTaskMemFree(p);
            out.vt = VT_VECTOR | VT_BOOL; out.ca.cElems = cnt; out.ca.pElems = dst;
        }
        break;
    }
    case 1036 /* StringArray */: {
        if (!pWinGetRaw || !pWinDelStr) return E_NOTIMPL;
        uint32_t cnt = 0; HSTRING_ps *p = nullptr;
        { tt::AppCall app; hr = ipv->GetStringArray(&cnt, &p); }
        if (hr >= 0) {
            size_t ptr_bytes = 0;
            if (cnt && (!p || !tt::checked_mul((size_t)cnt, sizeof(*p), &ptr_bytes) || !tt_mem_readable(p, ptr_bytes))) return E_FAIL;
            WCHAR **dst = nullptr;
            if (cnt) {
                if (!tt::checked_mul((size_t)cnt, sizeof(WCHAR *), &ptr_bytes) ||
                    !(dst = (WCHAR **)tt_CoTaskMemAlloc(ptr_bytes))) {
                    for (uint32_t i = 0; i < cnt; i++) pWinDelStr(p[i]);
                    tt_CoTaskMemFree(p);
                    return E_OUTOFMEMORY;
                }
            }
            bool ok = true;
            for (uint32_t i = 0; i < cnt; i++) {
                uint32_t slen = 0;
                const WCHAR *raw = pWinGetRaw(p[i], &slen);
                size_t chars = 0, sbytes = 0;
                WCHAR *copy = (tt::checked_add((size_t)slen, (size_t)1, &chars) &&
                               tt::checked_mul(chars, sizeof(WCHAR), &sbytes))
                    ? (WCHAR *)tt_CoTaskMemAlloc(sbytes)
                    : nullptr;
                if (!copy) {
                    for (uint32_t j = 0; j < i; j++) tt_CoTaskMemFree(dst[j]);
                    tt_CoTaskMemFree(dst);
                    ok = false;
                    break;
                }
                if (slen && raw) memcpy(copy, raw, (size_t)slen * sizeof(WCHAR));
                copy[slen] = 0;
                dst[i] = copy;
            }
            for (uint32_t i = 0; i < cnt; i++) pWinDelStr(p[i]);
            tt_CoTaskMemFree(p);
            if (!ok) return E_OUTOFMEMORY;
            out.vt = VT_VECTOR | VT_LPWSTR; out.ca.cElems = cnt; out.ca.pElems = dst;
        }
        break;
    }
    case 1038 /* DateTimeArray */: {
        uint32_t cnt = 0; WinRtDateTime_ps *p = nullptr;
        { tt::AppCall app; hr = ipv->GetDateTimeArray(&cnt, &p); }
        out.vt = VT_VECTOR | 64 /* VT_FILETIME */; out.ca.cElems = cnt; out.ca.pElems = p;
        break;
    }
    case 1040 /* GuidArray */: {
        uint32_t cnt = 0; GUID *p = nullptr;
        { tt::AppCall app; hr = ipv->GetGuidArray(&cnt, &p); }
        out.vt = VT_VECTOR | VT_CLSID; out.ca.cElems = cnt; out.ca.pElems = p;
        break;
    }
    default:
        return E_INVALIDARG;
    }
    if (hr < 0) return hr;
    if (!tt_mem_writable(pv_out, sizeof(out)) || !tt_poke_copy(pv_out, &out, sizeof(out))) {
        PROPVARIANT tmp{};
        memcpy(&tmp, &out, sizeof(tmp));
        pv_clear(&tmp);
        return E_POINTER;
    }
    return S_OK;
}
static WINAPI HRESULT tt_SHGetPropertyStoreForWindow(HWND hwnd, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    auto fn = PS_API("shell32", "SHGetPropertyStoreForWindow", HRESULT (WINAPI *)(HWND, const GUID *, void **));
    return fn ? fn(hwnd, riid, ppv) : E_NOTIMPL;
}

TT_EXPORTS("propsys", propsys,
    TT_X(GetProxyDllInfo),
    TT_X(ClearPropVariantArray),
    TT_X(ClearVariantArray),
    TT_X(PSCreateMemoryPropertyStore),
    TT_X(PSCreatePropertyStoreFromObject),
    TT_X(PSCreatePropertyStoreFromPropertySetStorage),
    TT_X(PSCreateAdapterFromPropertyStore),
    TT_X(PSCreateMultiplexPropertyStore),
    TT_X(PSCreateDelayedMultiplexPropertyStore),
    TT_X(PSCreateSimplePropertyChange),
    TT_X(PSCreatePropertyChangeArray),
    TT_X(PSGetPropertySystem),
    TT_X(PSGetPropertyDescription),
    TT_X(PSGetPropertyDescriptionByName),
    TT_X(PSGetPropertyDescriptionListFromString),
    TT_X(PSEnumeratePropertyDescriptions),
    TT_X(PSCoerceToCanonicalValue),
    TT_X(PSFormatForDisplay),
    TT_X(PSFormatForDisplayAlloc),
    TT_X(PSFormatPropertyValue),
    TT_X(PSGetPropertyValue),
    TT_X(PSSetPropertyValue),
    TT_X(PSGetItemPropertyHandler),
    TT_X(PSGetItemPropertyHandlerWithCreateObject),
    TT_X(PSGetPropertyFromPropertyStorage),
    TT_X(PSGetNamedPropertyFromPropertyStorage),
    TT_X(PSLookupPropertyHandlerCLSID),
    TT_X(PSRegisterPropertySchema),
    TT_X(PSUnregisterPropertySchema),
    TT_X(PSRefreshPropertySchema),
    TT_X(InitPropVariantFromCLSID),
    TT_X(InitPropVariantFromFileTime),
    TT_X(InitPropVariantFromBooleanVector),
    TT_X(InitPropVariantFromInt16Vector),
    TT_X(InitPropVariantFromUInt16Vector),
    TT_X(InitPropVariantFromInt32Vector),
    TT_X(InitPropVariantFromUInt32Vector),
    TT_X(InitPropVariantFromInt64Vector),
    TT_X(InitPropVariantFromUInt64Vector),
    TT_X(InitPropVariantFromDoubleVector),
    TT_X(InitPropVariantFromFileTimeVector),
    TT_X(InitPropVariantFromStringVector),
    TT_X(InitPropVariantFromStringAsVector),
    TT_X(InitPropVariantFromPropVariantVectorElem),
    TT_X(InitPropVariantVectorFromPropVariant),
    TT_X(InitPropVariantFromResource),
    TT_X(InitPropVariantFromStrRet),
    TT_X(InitPropVariantFromBuffer),
    TT_X(InitPropVariantFromGUIDAsString),
    TT_X(InitVariantFromGUIDAsString),
    TT_X(InitVariantFromBuffer),
    TT_X(InitVariantFromFileTime),
    TT_X(InitVariantFromBooleanArray),
    TT_X(InitVariantFromInt16Array),
    TT_X(InitVariantFromUInt16Array),
    TT_X(InitVariantFromInt32Array),
    TT_X(InitVariantFromUInt32Array),
    TT_X(InitVariantFromInt64Array),
    TT_X(InitVariantFromUInt64Array),
    TT_X(InitVariantFromDoubleArray),
    TT_X(InitVariantFromFileTimeArray),
    TT_X(InitVariantFromStringArray),
    TT_X(InitVariantFromResource),
    TT_X(InitVariantFromStrRet),
    TT_X(InitVariantFromVariantArrayElem),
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
    TT_X(PropVariantToStrRet),
    TT_X(PropVariantToBSTR),
    TT_X(PropVariantToBuffer),
    TT_X(PropVariantGetElementCount),
    TT_X(PropVariantGetBooleanElem),
    TT_X(PropVariantGetInt16Elem),
    TT_X(PropVariantGetUInt16Elem),
    TT_X(PropVariantGetInt32Elem),
    TT_X(PropVariantGetUInt32Elem),
    TT_X(PropVariantGetInt64Elem),
    TT_X(PropVariantGetUInt64Elem),
    TT_X(PropVariantGetDoubleElem),
    TT_X(PropVariantGetFileTimeElem),
    TT_X(PropVariantGetStringElem),
    TT_X(PropVariantToBooleanVector),
    TT_X(PropVariantToBooleanVectorAlloc),
    TT_X(PropVariantToInt16Vector),
    TT_X(PropVariantToInt16VectorAlloc),
    TT_X(PropVariantToUInt16Vector),
    TT_X(PropVariantToUInt16VectorAlloc),
    TT_X(PropVariantToInt32Vector),
    TT_X(PropVariantToInt32VectorAlloc),
    TT_X(PropVariantToUInt32Vector),
    TT_X(PropVariantToUInt32VectorAlloc),
    TT_X(PropVariantToInt64Vector),
    TT_X(PropVariantToInt64VectorAlloc),
    TT_X(PropVariantToUInt64Vector),
    TT_X(PropVariantToUInt64VectorAlloc),
    TT_X(PropVariantToDoubleVector),
    TT_X(PropVariantToDoubleVectorAlloc),
    TT_X(PropVariantToFileTimeVector),
    TT_X(PropVariantToFileTimeVectorAlloc),
    TT_X(PropVariantToStringVectorAlloc),
    TT_X(PropVariantToStringVector),
    TT_X(PropVariantToInt16),
    TT_X(PropVariantToUInt16),
    TT_X(PropVariantToBooleanWithDefault),
    TT_X(PropVariantToInt16WithDefault),
    TT_X(PropVariantToUInt16WithDefault),
    TT_X(PropVariantToInt32WithDefault),
    TT_X(PropVariantToUInt32WithDefault),
    TT_X(PropVariantToInt64WithDefault),
    TT_X(PropVariantToUInt64WithDefault),
    TT_X(PropVariantToDoubleWithDefault),
    TT_X(PropVariantToFileTime),
    TT_X(PropVariantToVariant),
    TT_X(VariantToPropVariant),
    TT_X(PropVariantChangeType),
    TT_X(StgSerializePropVariant),
    TT_X(StgDeserializePropVariant),
    TT_X(VariantGetElementCount),
    TT_X(VariantGetBooleanElem),
    TT_X(VariantGetInt16Elem),
    TT_X(VariantGetUInt16Elem),
    TT_X(VariantGetInt32Elem),
    TT_X(VariantGetUInt32Elem),
    TT_X(VariantGetInt64Elem),
    TT_X(VariantGetUInt64Elem),
    TT_X(VariantGetDoubleElem),
    TT_X(VariantGetStringElem),
    TT_X(VariantToBoolean),
    TT_X(VariantToInt16),
    TT_X(VariantToUInt16),
    TT_X(VariantToInt32),
    TT_X(VariantToUInt32),
    TT_X(VariantToInt64),
    TT_X(VariantToUInt64),
    TT_X(VariantToDouble),
    TT_X(VariantToBooleanWithDefault),
    TT_X(VariantToInt16WithDefault),
    TT_X(VariantToUInt16WithDefault),
    TT_X(VariantToInt32WithDefault),
    TT_X(VariantToUInt32WithDefault),
    TT_X(VariantToInt64WithDefault),
    TT_X(VariantToUInt64WithDefault),
    TT_X(VariantToDoubleWithDefault),
    TT_X(VariantToBooleanArray),
    TT_X(VariantToBooleanArrayAlloc),
    TT_X(VariantToInt16Array),
    TT_X(VariantToInt16ArrayAlloc),
    TT_X(VariantToUInt16Array),
    TT_X(VariantToUInt16ArrayAlloc),
    TT_X(VariantToInt32Array),
    TT_X(VariantToInt32ArrayAlloc),
    TT_X(VariantToUInt32Array),
    TT_X(VariantToUInt32ArrayAlloc),
    TT_X(VariantToInt64Array),
    TT_X(VariantToInt64ArrayAlloc),
    TT_X(VariantToUInt64Array),
    TT_X(VariantToUInt64ArrayAlloc),
    TT_X(VariantToDoubleArray),
    TT_X(VariantToDoubleArrayAlloc),
    TT_X(VariantToStringArray),
    TT_X(VariantToStringArrayAlloc),
    TT_X(VariantToStringAlloc),
    TT_X(VariantToStrRet),
    TT_X(VariantToBuffer),
    TT_X(VariantToDosDateTime),
    TT_X(VariantToFileTime),
    TT_X(VariantToGUID),
    TT_X(VariantToString),
    TT_X(VariantToStringWithDefault),
    TT_X(DllGetClassObject),
    TT_X(DllCanUnloadNow),
    TT_X(DllRegisterServer),
    TT_X(DllUnregisterServer),
    TT_X(PSGetImageReferenceForValue),
    TT_X(PropVariantToWinRTPropertyValue),
    TT_X(WinRTPropertyValueToPropVariant),
    TT_X(SHGetPropertyStoreForWindow),
    TT_X(PSPropertyBag_Delete),
    TT_X(PSPropertyBag_ReadBOOL), TT_X(PSPropertyBag_WriteBOOL),
    TT_X(PSPropertyBag_ReadBSTR), TT_X(PSPropertyBag_WriteBSTR),
    TT_X(PSPropertyBag_ReadDWORD), TT_X(PSPropertyBag_WriteDWORD),
    TT_X(PSPropertyBag_ReadGUID), TT_X(PSPropertyBag_WriteGUID),
    TT_X(PSPropertyBag_ReadInt), TT_X(PSPropertyBag_WriteInt),
    TT_X(PSPropertyBag_ReadLONG), TT_X(PSPropertyBag_WriteLONG),
    TT_X(PSPropertyBag_ReadPOINTL), TT_X(PSPropertyBag_WritePOINTL),
    TT_X(PSPropertyBag_ReadPOINTS), TT_X(PSPropertyBag_WritePOINTS),
    TT_X(PSPropertyBag_ReadPropertyKey), TT_X(PSPropertyBag_WritePropertyKey),
    TT_X(PSPropertyBag_ReadRECTL), TT_X(PSPropertyBag_WriteRECTL),
    TT_X(PSPropertyBag_ReadSHORT), TT_X(PSPropertyBag_WriteSHORT),
    TT_X(PSPropertyBag_ReadStr), TT_X(PSPropertyBag_ReadStrAlloc), TT_X(PSPropertyBag_WriteStr),
    TT_X(PSPropertyBag_ReadStream), TT_X(PSPropertyBag_WriteStream),
    TT_X(PSPropertyBag_ReadType),
    TT_X(PSPropertyBag_ReadULONGLONG), TT_X(PSPropertyBag_WriteULONGLONG),
    TT_X(PSPropertyBag_ReadUnknown), TT_X(PSPropertyBag_WriteUnknown))
